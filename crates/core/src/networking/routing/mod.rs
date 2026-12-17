mod binary;
mod cidr;
mod domain;
mod model;

use std::net::IpAddr;

pub use binary::{RoutingPayload, RoutingVersion, encode, encode_version};
use cidr::{CidrTrie, address_bits};
use domain::DomainMatcher;
use model::lowercase;
pub use model::{DomainRule, DomainRuleType, RouteTarget, RoutingEntry, RoutingTier};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum RoutingScope {
    #[default]
    AllRules,
    AdBlockOnly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteMatch {
    pub tier: RoutingTier,
    pub action: RouteTarget,
    pub entry_index: usize,
}

#[derive(Debug, Default)]
pub struct TieredRouteMatcher {
    tiers: [TierMatcher; RoutingTier::ALL.len()],
    actions: Vec<RouteTarget>,
}

#[derive(Debug, Default)]
struct TierMatcher {
    domains: DomainMatcher,
    ipv4: CidrTrie,
    ipv6: CidrTrie,
}

impl TieredRouteMatcher {
    pub fn from_entries(entries: &[RoutingEntry]) -> Self {
        Self::with_scope(entries, RoutingScope::AllRules)
    }

    pub fn with_scope(entries: &[RoutingEntry], scope: RoutingScope) -> Self {
        let tiers = RoutingTier::ALL.map(|tier| {
            let mut table = TierMatcher::default();
            let mut suffixes = Vec::new();
            let mut keywords = Vec::new();
            for (index, entry) in entries.iter().enumerate() {
                if entry.tier != tier
                    || (scope == RoutingScope::AdBlockOnly
                        && (tier != RoutingTier::AdBlock || entry.action != RouteTarget::Reject))
                {
                    continue;
                }
                for rule in &entry.rules {
                    let Some(value) = rule.wire_value() else {
                        continue;
                    };
                    match rule.kind {
                        DomainRuleType::IpCidr => table.ipv4.insert(&value, false, index),
                        DomainRuleType::IpCidr6 => table.ipv6.insert(&value, true, index),
                        DomainRuleType::DomainSuffix => suffixes.push((value, index)),
                        DomainRuleType::DomainKeyword => keywords.push((value, index)),
                        DomainRuleType::ProcessName => {}
                    }
                }
            }
            table.domains = DomainMatcher::build(&suffixes, &keywords);
            table
        });
        Self {
            tiers,
            actions: entries.iter().map(|entry| entry.action).collect(),
        }
    }

    pub fn has_rules(&self) -> bool {
        self.tiers
            .iter()
            .any(|tier| !tier.domains.is_empty() || !tier.ipv4.is_empty() || !tier.ipv6.is_empty())
    }

    pub fn match_domain(&self, host: &str) -> Option<RouteMatch> {
        let host = lowercase(host);
        self.lookup(|tier| tier.domains.lookup(host.as_bytes()))
    }

    pub fn match_ip(&self, ip: IpAddr) -> Option<RouteMatch> {
        let bits = address_bits(ip);
        self.lookup(|tier| match ip {
            IpAddr::V4(_) => tier.ipv4.lookup(bits),
            IpAddr::V6(_) => tier.ipv6.lookup(bits),
        })
    }

    fn lookup(&self, find: impl Fn(&TierMatcher) -> Option<usize>) -> Option<RouteMatch> {
        RoutingTier::ALL
            .into_iter()
            .zip(&self.tiers)
            .find_map(|(tier, table)| {
                let entry_index = find(table)?;
                Some(RouteMatch {
                    tier,
                    action: self.actions[entry_index],
                    entry_index,
                })
            })
    }
}
