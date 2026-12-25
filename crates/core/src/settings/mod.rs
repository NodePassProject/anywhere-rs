mod snapshot;
mod tunnel;

pub use snapshot::SettingsSnapshot;
pub use tunnel::{
    DEFAULT_DNS_DOH_URL, DEFAULT_DNS_UDP_SERVER, DnsMode, FallbackDnsMode, HostMapping,
    NetworkContext, PowerMode, ProxyDns, ProxyMode, QuicPolicy, TunnelSettings,
};
