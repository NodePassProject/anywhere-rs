use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use super::cancellation::Cancellation;

static LEDGER: LazyLock<Ledger> = LazyLock::new(Ledger::default);

#[derive(Default)]
struct Ledger {
    next: AtomicU64,
    entries: Mutex<HashMap<u64, (IpAddr, Weak<Cancellation>)>>,
}

impl Ledger {
    fn entries(&self) -> std::sync::MutexGuard<'_, HashMap<u64, (IpAddr, Weak<Cancellation>)>> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[derive(Debug)]
pub(super) struct Enrollment(u64);

impl Enrollment {
    pub(super) fn new(
        local: std::io::Result<SocketAddr>,
        cancellation: &Arc<Cancellation>,
    ) -> Option<Self> {
        let local = local.ok()?.ip().to_canonical();
        if local.is_unspecified() {
            return None;
        }
        let id = LEDGER.next.fetch_add(1, Ordering::Relaxed);
        LEDGER
            .entries()
            .insert(id, (local, Arc::downgrade(cancellation)));
        Some(Self(id))
    }
}

impl Drop for Enrollment {
    fn drop(&mut self) {
        LEDGER.entries().remove(&self.0);
    }
}

pub fn abandon_stranded() -> usize {
    let Some(assigned) = assigned_addresses() else {
        return 0;
    };
    let stranded: Vec<_> = {
        let mut entries = LEDGER.entries();
        let ids: Vec<_> = entries
            .iter()
            .filter(|(_, (local, _))| !assigned.contains(local))
            .map(|(id, _)| *id)
            .collect();
        ids.iter()
            .filter_map(|id| entries.remove(id))
            .filter_map(|(_, cancellation)| cancellation.upgrade())
            .collect()
    };
    for cancellation in &stranded {
        cancellation.lose();
    }
    stranded.len()
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn assigned_addresses() -> Option<HashSet<IpAddr>> {
    let addresses = nix::ifaddrs::getifaddrs().ok()?;
    Some(
        addresses
            .filter_map(|interface| interface.address)
            .filter_map(|address| {
                address
                    .as_sockaddr_in()
                    .map(|v4| IpAddr::V4(v4.ip()))
                    .or_else(|| address.as_sockaddr_in6().map(|v6| IpAddr::V6(v6.ip())))
            })
            .map(|ip| ip.to_canonical())
            .collect(),
    )
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn assigned_addresses() -> Option<HashSet<IpAddr>> {
    None
}
