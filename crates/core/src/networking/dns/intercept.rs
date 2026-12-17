use std::collections::{BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use super::{
    DnsHosts, DnsQuestion, TYPE_A, TYPE_AAAA, TYPE_HTTPS, normalized_domain_suffix, normalized_host,
};
use crate::networking::routing::{RouteMatch, RouteTarget};

const BASE: u32 = 0xc612_0000;
const POOL_SIZE: usize = 16_384;
const ANSWER_TTL: u32 = 300;
const BLOCKED_TTL: u32 = 10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainVerdict {
    pub matched: Option<RouteMatch>,
    pub version: u64,
}

impl DomainVerdict {
    pub fn rejects(&self) -> bool {
        self.matched
            .is_some_and(|matched| matched.action == RouteTarget::Reject)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyntheticEntry {
    pub domain: String,
    pub verdict: Option<DomainVerdict>,
}

#[derive(Debug)]
struct Slot {
    domain: Arc<str>,
    stamp: u64,
    verdict: Option<DomainVerdict>,
    rejected: Option<u64>,
}

#[derive(Default, Debug)]
struct PoolState {
    domains: HashMap<Arc<str>, usize>,
    entries: Vec<Slot>,
    lru: BTreeSet<(u64, usize)>,
    clock: u64,
}

impl PoolState {
    fn touch(&mut self, index: usize) {
        let stamp = &mut self.entries[index].stamp;
        self.lru.remove(&(*stamp, index));
        self.clock += 1;
        *stamp = self.clock;
        self.lru.insert((*stamp, index));
    }
}

#[derive(Clone, Debug)]
pub struct SyntheticAddressPool {
    state: Arc<Mutex<PoolState>>,
    capacity: usize,
}

impl Default for SyntheticAddressPool {
    fn default() -> Self {
        Self::with_capacity(POOL_SIZE)
    }
}

impl SyntheticAddressPool {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            state: Arc::default(),
            capacity: capacity.clamp(1, POOL_SIZE),
        }
    }

    fn lock(&self) -> MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn is_synthetic(ip: IpAddr) -> bool {
        matches!(ip.to_canonical(), IpAddr::V4(v4) if u32::from(v4) & 0xfffe_0000 == BASE)
    }

    fn index(ip: IpAddr) -> Option<usize> {
        let IpAddr::V4(ip) = ip.to_canonical() else {
            return None;
        };
        Some(u32::from(ip).checked_sub(BASE + 1)? as usize)
    }

    pub fn allocate(&self, domain: &str) -> Option<Ipv4Addr> {
        self.allocate_with(domain, None)
    }

    pub fn allocate_with(&self, domain: &str, verdict: Option<DomainVerdict>) -> Option<Ipv4Addr> {
        let domain = normalized_host(domain)?;
        let mut state = self.lock();
        let index = if let Some(&index) = state.domains.get(domain.as_str()) {
            index
        } else {
            let domain = Arc::<str>::from(domain);
            let slot = Slot {
                domain: domain.clone(),
                stamp: 0,
                verdict: None,
                rejected: None,
            };
            let index = if state.entries.len() == self.capacity {
                let (_, index) = state.lru.pop_first()?;
                let expired = std::mem::replace(&mut state.entries[index], slot);
                state.domains.remove(&expired.domain);
                index
            } else {
                state.entries.push(slot);
                state.entries.len() - 1
            };
            state.domains.insert(domain, index);
            index
        };
        if verdict.is_some() {
            state.entries[index].verdict = verdict;
        }
        state.touch(index);
        Some(Ipv4Addr::from(BASE + index as u32 + 1))
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.entry(ip).map(|entry| entry.domain)
    }

    pub fn entry(&self, ip: IpAddr) -> Option<SyntheticEntry> {
        let index = Self::index(ip)?;
        let mut state = self.lock();
        let slot = state.entries.get(index)?;
        let entry = SyntheticEntry {
            domain: slot.domain.to_string(),
            verdict: slot.verdict,
        };
        state.touch(index);
        Some(entry)
    }

    pub fn cache_verdict(&self, ip: IpAddr, verdict: DomainVerdict) {
        if let Some(index) = Self::index(ip)
            && let Some(slot) = self.lock().entries.get_mut(index)
        {
            slot.verdict = Some(verdict);
        }
    }

    pub fn mark_rejected(&self, ip: IpAddr, version: u64) {
        if let Some(index) = Self::index(ip)
            && let Some(slot) = self.lock().entries.get_mut(index)
        {
            slot.rejected = Some(version);
        }
    }

    pub fn is_reject_marked(&self, ip: IpAddr, version: u64) -> bool {
        Self::index(ip).is_some_and(|index| {
            self.lock()
                .entries
                .get(index)
                .is_some_and(|slot| slot.rejected == Some(version))
        })
    }

    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn reset(&self) {
        *self.lock() = PoolState::default();
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Interception {
    pub answer: Vec<u8>,
    pub rejected: Option<(String, RouteMatch)>,
}

#[derive(Clone, Debug, Default)]
pub struct DnsInterceptor {
    pool: SyntheticAddressPool,
    excluded: Arc<HashSet<String>>,
    hosts: DnsHosts,
}

impl DnsInterceptor {
    pub fn with_excluded_suffixes(
        mut self,
        suffixes: impl IntoIterator<Item = impl AsRef<str>>,
    ) -> Self {
        self.excluded = Arc::new(
            suffixes
                .into_iter()
                .filter_map(|s| normalized_domain_suffix(s.as_ref()))
                .collect(),
        );
        self
    }

    pub fn with_hosts(mut self, hosts: DnsHosts) -> Self {
        self.hosts = hosts;
        self
    }

    pub fn with_pool(mut self, pool: SyntheticAddressPool) -> Self {
        self.pool = pool;
        self
    }

    pub fn pool(&self) -> &SyntheticAddressPool {
        &self.pool
    }

    pub fn lookup(&self, ip: IpAddr) -> Option<String> {
        self.pool.lookup(ip)
    }

    pub fn reset(&self) {
        self.pool.reset();
    }

    fn excluded(&self, domain: &str) -> bool {
        self.excluded.contains(domain)
            || domain
                .match_indices('.')
                .any(|(i, _)| self.excluded.contains(&domain[i + 1..]))
    }

    pub fn intercept(
        &self,
        payload: &[u8],
        judge: impl FnOnce(&str) -> DomainVerdict,
    ) -> Option<Interception> {
        let query = DnsQuestion::parse(payload).ok()?;
        let domain = query.domain.as_str();
        let answered = |answer| {
            Some(Interception {
                answer,
                rejected: None,
            })
        };
        if domain == "_dns.resolver.arpa"
            || (domain == "gateway.anywhere.invalid" && query.qtype == 16)
            || query.qtype == TYPE_HTTPS
        {
            return answered(query.answer(&[], ANSWER_TTL));
        }
        let verdict = judge(domain);
        if let Some(matched) = verdict.matched.filter(|_| verdict.rejects()) {
            let zero = match query.qtype {
                TYPE_A => Some(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                TYPE_AAAA => Some(IpAddr::V6(Ipv6Addr::UNSPECIFIED)),
                _ => None,
            };
            return Some(Interception {
                answer: query.answer(zero.as_slice(), BLOCKED_TTL),
                rejected: Some((query.domain.clone(), matched)),
            });
        }
        match query.qtype {
            TYPE_AAAA => answered(query.answer(&[], ANSWER_TTL)),
            TYPE_A if self.excluded(domain) => {
                answered(query.answer(self.hosts.addresses(domain)?, ANSWER_TTL))
            }
            TYPE_A => answered(query.answer(
                &[self.pool.allocate_with(domain, Some(verdict))?.into()],
                ANSWER_TTL,
            )),
            _ => None,
        }
    }
}
