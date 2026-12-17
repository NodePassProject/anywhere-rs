use std::borrow::Cow;
use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LogScope(Cow<'static, str>);

impl LogScope {
    pub const ANY_TLS: Self = Self::named("AnyTLS");
    pub const DNS: Self = Self::named("DNS");
    pub const GATEWAY: Self = Self::named("Gateway");
    pub const IPC: Self = Self::named("IPC");
    pub const LATENCY: Self = Self::named("Latency");
    pub const PARSE: Self = Self::named("Parse");
    pub const QUIC: Self = Self::named("QUIC");
    pub const QUIC_TLS: Self = Self::named("QUIC-TLS");
    pub const REALITY: Self = Self::named("Reality");
    pub const ROUTING: Self = Self::named("Routing");
    pub const SETTINGS: Self = Self::named("Settings");
    pub const STORE: Self = Self::named("Store");
    pub const TCP: Self = Self::named("TCP");
    pub const TLS: Self = Self::named("TLS");
    pub const TRANSPORT: Self = Self::named("Transport");
    pub const TUN: Self = Self::named("TUN");
    pub const TUNNEL: Self = Self::named("Tunnel");
    pub const TUNNEL_STACK: Self = Self::named("TunnelStack");
    pub const UDP: Self = Self::named("UDP");
    pub const VPN: Self = Self::named("VPN");

    pub const fn named(raw_value: &'static str) -> Self {
        Self(Cow::Borrowed(raw_value))
    }

    pub fn new(raw_value: impl Into<String>) -> Self {
        Self(Cow::Owned(raw_value.into()))
    }

    pub fn raw_value(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for LogScope {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}
