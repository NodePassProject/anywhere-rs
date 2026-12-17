mod intercept;
mod message;
mod policy;
mod resolver;
mod upstream;

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::{AnywhereError, DnsError, Error};

pub use intercept::{
    DnsInterceptor, DomainVerdict, Interception, SyntheticAddressPool, SyntheticEntry,
};
pub use message::{
    DnsAnswer, DnsQuestion, TYPE_A, TYPE_AAAA, TYPE_HTTPS, build_query, parse_response,
};
pub use policy::{DnsPolicy, query_server, query_server_ech};
pub use resolver::{DnsFamily, DnsResolver};
pub use upstream::DnsUpstream;

fn failed(host: &str, detail: impl Into<String>) -> Error {
    AnywhereError::Dns(DnsError::ResolutionFailed {
        host: Some(host.into()),
        detail: Some(detail.into()),
    })
    .into()
}

fn malformed() -> Error {
    AnywhereError::Dns(DnsError::MalformedResponse).into()
}

fn bare(host: &str) -> &str {
    let host = host.trim();
    host.strip_prefix('[')
        .and_then(|name| name.strip_suffix(']'))
        .unwrap_or(host)
}

fn valid_label(label: &[u8]) -> bool {
    (1..=63).contains(&label.len())
        && !label.starts_with(b"-")
        && !label.ends_with(b"-")
        && label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub fn normalized_host(host: &str) -> Option<String> {
    let host = host.trim();
    let host = host.strip_suffix('.').unwrap_or(host);
    (host.len() <= 253
        && host.split('.').all(|s| valid_label(s.as_bytes()))
        && host.parse::<IpAddr>().is_err())
    .then(|| host.to_ascii_lowercase())
}

pub fn normalized_domain_suffix(suffix: &str) -> Option<String> {
    let suffix = suffix.trim();
    normalized_host(
        suffix
            .strip_prefix("*.")
            .or_else(|| suffix.strip_prefix("+."))
            .or_else(|| suffix.strip_prefix('.'))
            .unwrap_or(suffix),
    )
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DnsHosts(Arc<HashMap<String, Vec<IpAddr>>>);

impl DnsHosts {
    pub fn addresses(&self, host: &str) -> Option<&[IpAddr]> {
        self.0.get(&normalized_host(bare(host))?).map(Vec::as_slice)
    }
}

impl<S: AsRef<str>> FromIterator<(S, IpAddr)> for DnsHosts {
    fn from_iter<I: IntoIterator<Item = (S, IpAddr)>>(mappings: I) -> Self {
        let mut table = HashMap::<String, Vec<IpAddr>>::new();
        for (name, ip) in mappings {
            if let Some(name) = normalized_host(name.as_ref()) {
                let entry = table.entry(name).or_default();
                if !entry.contains(&ip) {
                    entry.push(ip);
                }
            }
        }
        for ips in table.values_mut() {
            ips.sort_by_key(IpAddr::is_ipv6);
        }
        Self(Arc::new(table))
    }
}
