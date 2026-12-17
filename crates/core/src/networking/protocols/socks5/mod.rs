mod client;
mod configuration;
mod udp;

pub(super) use client::Socks5Client;
pub use configuration::Socks5Configuration;

use crate::{AnywhereError, Error, ProxyError, Wire};

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::Socks5, reason).into()
}

fn violation(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}
