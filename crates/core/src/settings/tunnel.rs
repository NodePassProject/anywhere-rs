use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::snapshot::migrate;
use crate::models::ProxyConfiguration;
use crate::networking::dns::{DnsHosts, DnsUpstream, normalized_host};
use crate::networking::protocols::tls::CertificatePolicy;
use crate::utilities::uuid::Uuid;

pub const DEFAULT_DNS_UDP_SERVER: &str = "1.1.1.1";
pub const DEFAULT_DNS_DOH_URL: &str = "https://cloudflare-dns.com/dns-query";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProxyMode {
    StrictGlobal,
    Global,
    #[default]
    Routed,
    Direct,
    StrictDirect,
}

impl ProxyMode {
    pub const fn follows_routing_rules(self) -> bool {
        matches!(self, Self::Routed)
    }

    pub const fn applies_purify(self) -> bool {
        !matches!(self, Self::StrictGlobal | Self::StrictDirect)
    }

    pub const fn sends_directly(self) -> bool {
        matches!(self, Self::Direct | Self::StrictDirect)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PowerMode {
    #[default]
    Blaze,
    Breeze,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuicPolicy {
    #[default]
    Automatic,
    Blocked,
    Unblocked,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DnsMode {
    #[default]
    System,
    #[serde(alias = "plain")]
    Udp,
    Doh,
    Dot,
}

impl DnsMode {
    pub fn upstream(self, udp_server: &str, doh_url: &str) -> DnsUpstream {
        match self {
            Self::System => DnsUpstream::System,
            Self::Udp => DnsUpstream::parse_udp(udp_server)
                .unwrap_or_else(|| DnsUpstream::Udp(([1, 1, 1, 1], 53).into())),
            Self::Doh => DnsUpstream::parse_doh(doh_url)
                .unwrap_or_else(|| DnsUpstream::Doh(DEFAULT_DNS_DOH_URL.into())),
            Self::Dot => DnsUpstream::parse_dot(udp_server).unwrap_or_else(|| DnsUpstream::Dot {
                host: DEFAULT_DNS_UDP_SERVER.into(),
                port: 853,
            }),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct ProxyDns {
    pub mode: DnsMode,
    pub udp_server: String,
    #[serde(rename = "dohURL")]
    pub doh_url: String,
}

impl Default for ProxyDns {
    fn default() -> Self {
        Self {
            mode: DnsMode::System,
            udp_server: DEFAULT_DNS_UDP_SERVER.into(),
            doh_url: DEFAULT_DNS_DOH_URL.into(),
        }
    }
}

impl ProxyDns {
    pub fn upstream(&self) -> DnsUpstream {
        self.mode.upstream(&self.udp_server, &self.doh_url)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FallbackDnsMode {
    #[default]
    Default,
    #[serde(alias = "plain")]
    Udp,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct HostMapping {
    pub host: String,
    pub address: String,
}

impl HostMapping {
    pub fn normalized(&self) -> Option<(String, IpAddr)> {
        let address = self.address.trim();
        let bare = address
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .unwrap_or(address);
        Some((normalized_host(&self.host)?, bare.parse().ok()?))
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct NetworkContext {
    #[serde(rename = "isWiFi")]
    pub is_wifi: bool,
    pub is_cellular: bool,
    pub is_behind_gateway: bool,
    pub ssid: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct TunnelSettings {
    pub allow_insecure: bool,
    #[serde(rename = "trustedCertificateSHA256s")]
    pub trusted_certificate_sha256s: Vec<String>,
    #[serde(rename = "fallbackDNSMode")]
    pub fallback_dns_mode: FallbackDnsMode,
    #[serde(rename = "fallbackDNSServer")]
    pub fallback_dns_server: String,
    pub tunnel_included_routes: Vec<String>,
    pub tunnel_excluded_routes: Vec<String>,
    pub proxy_server_addresses: Vec<String>,
    pub bypass_country_code: String,
    pub quic_policy: QuicPolicy,
    #[serde(rename = "blockUDP")]
    pub block_udp: bool,
    #[serde(rename = "blockWebRTC")]
    pub block_webrtc: bool,
    #[serde(rename = "preventDNSLeak")]
    pub prevent_dns_leak: bool,
    pub synthetic_address_excluded_domain_suffixes: Vec<String>,
    pub proxy_mode: ProxyMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cellular_proxy_mode: Option<ProxyMode>,
    pub ssid_proxy_modes: BTreeMap<String, ProxyMode>,
    pub gateway_detection_enabled: bool,
    #[serde(rename = "proxyDNSMode")]
    pub proxy_dns_mode: DnsMode,
    #[serde(rename = "proxyDNSUDPServer", alias = "proxyDNSPlainServer")]
    pub proxy_dns_udp_server: String,
    #[serde(rename = "proxyDNSDoHURL")]
    pub proxy_dns_doh_url: String,
    #[serde(rename = "subscriptionProxyDNS")]
    pub subscription_proxy_dns: BTreeMap<Uuid, ProxyDns>,
    #[serde(rename = "echDNSMode")]
    pub ech_dns_mode: DnsMode,
    #[serde(rename = "echDNSUDPServer", alias = "echDNSPlainServer")]
    pub ech_dns_udp_server: String,
    #[serde(rename = "echDNSDoHURL")]
    pub ech_dns_doh_url: String,
    #[serde(rename = "requestDNSMode")]
    pub request_dns_mode: DnsMode,
    #[serde(rename = "requestDNSUDPServer")]
    pub request_dns_udp_server: String,
    #[serde(rename = "requestDNSDoHURL")]
    pub request_dns_doh_url: String,
    pub host_mappings: Vec<HostMapping>,
    pub power_mode: PowerMode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legacy_default_target_id: Option<Uuid>,
}

impl Default for TunnelSettings {
    fn default() -> Self {
        Self {
            allow_insecure: false,
            trusted_certificate_sha256s: Vec::new(),
            fallback_dns_mode: FallbackDnsMode::Default,
            fallback_dns_server: DEFAULT_DNS_UDP_SERVER.into(),
            tunnel_included_routes: Vec::new(),
            tunnel_excluded_routes: Vec::new(),
            proxy_server_addresses: Vec::new(),
            bypass_country_code: String::new(),
            quic_policy: QuicPolicy::Blocked,
            block_udp: false,
            block_webrtc: true,
            prevent_dns_leak: false,
            synthetic_address_excluded_domain_suffixes: Vec::new(),
            proxy_mode: ProxyMode::Routed,
            cellular_proxy_mode: None,
            ssid_proxy_modes: BTreeMap::new(),
            gateway_detection_enabled: false,
            proxy_dns_mode: DnsMode::System,
            proxy_dns_udp_server: DEFAULT_DNS_UDP_SERVER.into(),
            proxy_dns_doh_url: DEFAULT_DNS_DOH_URL.into(),
            subscription_proxy_dns: BTreeMap::new(),
            ech_dns_mode: DnsMode::System,
            ech_dns_udp_server: DEFAULT_DNS_UDP_SERVER.into(),
            ech_dns_doh_url: DEFAULT_DNS_DOH_URL.into(),
            request_dns_mode: DnsMode::System,
            request_dns_udp_server: DEFAULT_DNS_UDP_SERVER.into(),
            request_dns_doh_url: DEFAULT_DNS_DOH_URL.into(),
            host_mappings: Vec::new(),
            power_mode: PowerMode::Blaze,
            legacy_default_target_id: None,
        }
    }
}

impl TunnelSettings {
    pub fn from_json(json: &str) -> serde_json::Result<Self> {
        let mut values = serde_json::from_str(json)?;
        migrate(&mut values)?;
        serde_json::from_value(serde_json::Value::Object(values))
    }

    pub fn effective_proxy_mode(&self, network: &NetworkContext) -> ProxyMode {
        if self.gateway_detection_enabled && network.is_behind_gateway {
            return ProxyMode::StrictDirect;
        }
        if network.is_wifi
            && let Some(mode) = network
                .ssid
                .as_ref()
                .and_then(|ssid| self.ssid_proxy_modes.get(ssid))
        {
            return *mode;
        }
        if network.is_cellular
            && let Some(mode) = self.cellular_proxy_mode
        {
            return mode;
        }
        self.proxy_mode
    }

    pub fn proxy_dns_upstream(&self) -> DnsUpstream {
        self.proxy_dns_mode
            .upstream(&self.proxy_dns_udp_server, &self.proxy_dns_doh_url)
    }

    pub fn subscription_proxy_dns_upstreams(&self) -> BTreeMap<Uuid, DnsUpstream> {
        self.subscription_proxy_dns
            .iter()
            .map(|(id, dns)| (*id, dns.upstream()))
            .collect()
    }

    pub fn ech_dns_upstream(&self) -> DnsUpstream {
        self.ech_dns_mode
            .upstream(&self.ech_dns_udp_server, &self.ech_dns_doh_url)
    }

    pub fn request_dns_upstream(&self) -> DnsUpstream {
        self.request_dns_mode
            .upstream(&self.request_dns_udp_server, &self.request_dns_doh_url)
    }

    pub fn fallback_dns_upstream(&self) -> DnsUpstream {
        match self.fallback_dns_mode {
            FallbackDnsMode::Default => DnsUpstream::System,
            FallbackDnsMode::Udp => {
                DnsMode::Udp.upstream(&self.fallback_dns_server, DEFAULT_DNS_DOH_URL)
            }
        }
    }

    pub fn dns_forwarding_server(&self) -> IpAddr {
        match self.fallback_dns_upstream() {
            DnsUpstream::Udp(address) if address.is_ipv4() => address.ip(),
            _ => IpAddr::from([1, 1, 1, 1]),
        }
    }

    pub fn dns_hosts(&self) -> DnsHosts {
        self.host_mappings
            .iter()
            .filter_map(HostMapping::normalized)
            .collect()
    }

    pub fn apply_certificate_policy(&self, policy: &CertificatePolicy) {
        policy.apply(
            self.allow_insecure,
            self.trusted_certificate_sha256s.clone(),
        );
    }

    pub fn apply_global_allow_insecure(
        &self,
        configuration: ProxyConfiguration,
    ) -> ProxyConfiguration {
        if !self.allow_insecure {
            return configuration;
        }
        configuration.map_tls_configurations(&|mut tls| {
            tls.allow_insecure = true;
            tls
        })
    }
}
