use anywhere_core::networking::dns::DnsUpstream;
use anywhere_core::settings::{DEFAULT_DNS_DOH_URL, DEFAULT_DNS_UDP_SERVER, DnsMode, ProxyDns};
use anywhere_core::utilities::base64;
use serde::{Deserialize, Deserializer, Serialize};

use crate::{ProxyConfiguration, Timestamp, Uuid};

#[derive(Clone, Copy, Debug, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Revision {
    pub updated_at: Timestamp,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deleted_at: Option<Timestamp>,
}

impl Revision {
    pub fn new(updated_at: Timestamp) -> Self {
        Self {
            updated_at,
            deleted_at: None,
        }
    }

    pub fn touch(&mut self, now: Timestamp) {
        let stamp = self
            .updated_at
            .latest(self.deleted_at.unwrap_or(Timestamp::DISTANT_PAST));
        self.updated_at = now.latest(stamp.adding(0.001));
    }
}

impl<'de> Deserialize<'de> for Revision {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Stored {
            updated_at: Option<Timestamp>,
            deleted_at: Option<Timestamp>,
        }
        let stored = Stored::deserialize(deserializer)?;
        Ok(Self {
            updated_at: stored
                .updated_at
                .or(stored.deleted_at)
                .unwrap_or(Timestamp::DISTANT_PAST),
            deleted_at: stored.deleted_at,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyChain {
    #[serde(default = "Uuid::random")]
    pub id: Uuid,
    pub name: String,
    #[serde(default)]
    pub proxy_ids: Vec<Uuid>,
    #[serde(flatten)]
    pub revision: Revision,
}

impl ProxyChain {
    pub fn new(name: impl Into<String>, proxy_ids: Vec<Uuid>) -> Self {
        Self {
            id: Uuid::random(),
            name: name.into(),
            proxy_ids,
            revision: Revision::new(Timestamp::now()),
        }
    }

    pub fn resolve_proxies<'a>(
        &self,
        pool: &'a [ProxyConfiguration],
    ) -> Vec<&'a ProxyConfiguration> {
        self.proxy_ids
            .iter()
            .filter_map(|id| pool.iter().find(|p| p.id == *id && p.deleted_at.is_none()))
            .collect()
    }

    pub fn resolve_composite(&self, pool: &[ProxyConfiguration]) -> Option<ProxyConfiguration> {
        if self.revision.deleted_at.is_some() || self.proxy_ids.len() < 2 {
            return None;
        }
        let configs = self.resolve_proxies(pool);
        if configs.len() != self.proxy_ids.len() {
            return None;
        }
        let (exit, hops) = configs.split_last()?;
        Some(ProxyConfiguration {
            id: self.id,
            name: self.name.clone(),
            server_address: exit.server_address.clone(),
            server_port: exit.server_port,
            outbound: exit.outbound.clone(),
            chain: Some(hops.iter().copied().cloned().collect()),
            resolved_ip: None,
            subscription_id: None,
            updated_at: configs
                .iter()
                .fold(self.revision.updated_at, |t, p| t.latest(p.updated_at)),
            deleted_at: None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyGroupKind {
    Servers,
    Chains,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ProxyGroup {
    #[serde(default = "Uuid::random")]
    pub id: Uuid,
    pub name: String,
    pub kind: ProxyGroupKind,
    #[serde(default)]
    pub member_ids: Vec<Uuid>,
    #[serde(flatten)]
    pub revision: Revision,
}

impl ProxyGroup {
    pub fn new(name: impl Into<String>, kind: ProxyGroupKind) -> Self {
        Self {
            id: Uuid::random(),
            name: name.into(),
            kind,
            member_ids: Vec::new(),
            revision: Revision::new(Timestamp::now()),
        }
    }

    pub fn add_member(&mut self, member: Uuid) -> bool {
        if self.member_ids.contains(&member) {
            return false;
        }
        self.member_ids.push(member);
        self.revision.touch(Timestamp::now());
        true
    }

    pub fn remove_member(&mut self, member: Uuid) -> bool {
        let before = self.member_ids.len();
        self.member_ids.retain(|id| *id != member);
        if self.member_ids.len() == before {
            return false;
        }
        self.revision.touch(Timestamp::now());
        true
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SubscriptionMetadata {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub upload: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub download: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub total: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expire: Option<Timestamp>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "icon")]
    pub icon_light: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "icon")]
    pub icon_dark: Option<Vec<u8>>,
}

impl SubscriptionMetadata {
    pub(crate) fn fill_usage(&mut self, fallback: &Self) {
        self.upload = self.upload.or(fallback.upload);
        self.download = self.download.or(fallback.download);
        self.total = self.total.or(fallback.total);
        self.expire = self.expire.or(fallback.expire);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SubscriptionDns {
    pub mode: DnsMode,
    pub udp_server: String,
    pub doh_url: String,
}

impl Default for SubscriptionDns {
    fn default() -> Self {
        Self {
            mode: DnsMode::System,
            udp_server: DEFAULT_DNS_UDP_SERVER.into(),
            doh_url: DEFAULT_DNS_DOH_URL.into(),
        }
    }
}

impl SubscriptionDns {
    pub fn upstream(&self) -> DnsUpstream {
        self.mode.upstream(&self.udp_server, &self.doh_url)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Subscription {
    #[serde(default = "Uuid::random")]
    pub id: Uuid,
    pub name: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_update: Option<Timestamp>,
    #[serde(default)]
    pub is_name_customized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dns: Option<SubscriptionDns>,
    #[serde(rename = "proxyDNS", skip_serializing_if = "Option::is_none")]
    pub proxy_dns: Option<ProxyDns>,
    #[serde(rename = "isProxyDNSCustomized", default)]
    pub is_proxy_dns_customized: bool,
    #[serde(flatten)]
    pub metadata: SubscriptionMetadata,
    #[serde(flatten)]
    pub revision: Revision,
}

impl Subscription {
    pub fn new(name: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            id: Uuid::random(),
            name: name.into(),
            url: url.into(),
            last_update: None,
            is_name_customized: false,
            dns: None,
            proxy_dns: None,
            is_proxy_dns_customized: false,
            metadata: SubscriptionMetadata::default(),
            revision: Revision::new(Timestamp::now()),
        }
    }

    pub fn rename(&mut self, name: impl Into<String>) {
        self.name = name.into();
        self.is_name_customized = true;
        self.revision.touch(Timestamp::now());
    }
}

pub(crate) fn decode_icon(value: &str) -> Option<Vec<u8>> {
    decode_icon_within(value, 256 * 1024)
}

pub(crate) fn decode_icon_within(value: &str, limit: usize) -> Option<Vec<u8>> {
    let filtered: String = value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
        .take(limit.div_ceil(3) * 4 + 1)
        .collect();
    if filtered.is_empty() || !filtered.len().is_multiple_of(4) {
        return None;
    }
    base64::decode(&filtered).filter(|data| data.len() <= limit)
}

pub(crate) mod icon {
    use anywhere_core::utilities::base64;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_str(&base64::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|s| {
                base64::decode(&s).ok_or_else(|| serde::de::Error::custom("invalid base64 icon"))
            })
            .transpose()
    }
}
