use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use anywhere_runtime::monotonic_clock::Instant;

use crate::models::ProxyConfiguration;

const MAX_ENTRIES: usize = 256;

static CACHE: LazyLock<Mutex<HashMap<CacheKey, Arc<Ticket>>>> = LazyLock::new(Mutex::default);

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct CacheKey(blake3::Hash);

pub(super) struct Ticket {
    pub(super) pfs: [u8; 64],
    pub(super) data: [u8; 16],
    expires: Instant,
}

impl CacheKey {
    pub(super) fn new(proxy: &ProxyConfiguration, fingerprint: blake3::Hash) -> Self {
        let mut key = blake3::Hasher::new();
        key.update(fingerprint.as_bytes());
        key.update(&proxy.server_port.to_be_bytes());
        key.update(proxy.server_address.to_ascii_lowercase().as_bytes());
        Self(key.finalize())
    }

    pub(super) fn lookup(self) -> Option<Arc<Ticket>> {
        let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        let ticket = cache.get(&self)?;
        if ticket.expires <= Instant::now() {
            cache.remove(&self);
            return None;
        }
        Some(ticket.clone())
    }

    pub(super) fn store(self, pfs: [u8; 64], data: [u8; 16]) {
        let seconds = u16::from_be_bytes([data[0], data[1]]);
        if seconds == 0 {
            return;
        }
        let now = Instant::now();
        let expires = now + Duration::from_secs(u64::from(seconds));
        let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        cache.retain(|_, ticket| ticket.expires > now);
        if cache.len() >= MAX_ENTRIES
            && !cache.contains_key(&self)
            && let Some(&key) = cache
                .iter()
                .min_by_key(|(_, ticket)| ticket.expires)
                .map(|(key, _)| key)
        {
            cache.remove(&key);
        }
        cache.insert(self, Arc::new(Ticket { pfs, data, expires }));
    }

    pub(super) fn invalidate(self, old: &Arc<Ticket>) {
        let mut cache = CACHE.lock().unwrap_or_else(PoisonError::into_inner);
        if cache
            .get(&self)
            .is_some_and(|ticket| Arc::ptr_eq(ticket, old))
        {
            cache.remove(&self);
        }
    }
}

pub fn clear_session_cache() {
    CACHE.lock().unwrap_or_else(PoisonError::into_inner).clear();
}
