mod export;
mod parse;
mod xhttp;

use super::{OutboundProtocol, ProxyConfiguration};
use crate::{AnywhereError, Error, ProxyError, Result, Wire};

type LinkResult<T> = Result<T, &'static str>;

fn invalid(wire: Wire, detail: &str) -> Error {
    AnywhereError::Proxy(
        wire,
        ProxyError::InvalidConfiguration {
            detail: detail.into(),
        },
    )
    .into()
}

fn valid_host(host: &str) -> bool {
    if host.contains(':') {
        return host.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && !host.contains(['[', ']', '/', '\\', '@', '#', '?', '%'])
        && !host.chars().any(|c| c.is_control() || c.is_whitespace())
}

impl ProxyConfiguration {
    pub fn from_share_link(text: &str) -> Result<Self> {
        Self::parse_link(text, false)
    }

    pub fn from_subscription_entry(text: &str) -> Result<Self> {
        Self::parse_link(text, true)
    }

    fn parse_link(text: &str, subscription: bool) -> Result<Self> {
        let (scheme, body) = text
            .trim()
            .split_once("://")
            .ok_or_else(|| invalid(Wire::Direct, "missing proxy share link scheme"))?;
        let mut default_port = None;
        let protocol = match scheme {
            "nowhere" => OutboundProtocol::Nowhere,
            "vless" => OutboundProtocol::Vless,
            "hy2" | "hysteria2" => OutboundProtocol::Hysteria,
            "trojan" => OutboundProtocol::Trojan,
            "anytls" => OutboundProtocol::AnyTls,
            "ss" => OutboundProtocol::Shadowsocks,
            "socks" | "socks5" => OutboundProtocol::Socks5,
            "rfc" => OutboundProtocol::Rfc,
            "direct" => OutboundProtocol::Direct,
            "http" | "https" if subscription => {
                default_port = Some(if scheme == "https" { 443 } else { 80 });
                OutboundProtocol::Rfc
            }
            _ => return Err(invalid(Wire::Direct, "unsupported proxy share link scheme")),
        };
        parse::configuration(protocol, body, default_port)
            .map_err(|detail| invalid(protocol.wire(), detail))
    }

    pub fn to_share_link(&self) -> Result<String> {
        export::configuration(self)
            .map_err(|detail| invalid(self.outbound_protocol().wire(), detail))
    }
}
