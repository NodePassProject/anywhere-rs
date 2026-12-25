use std::collections::{HashMap, HashSet, VecDeque};
use std::fmt;

use anywhere_core::settings::ProxyDns;
use anywhere_core::utilities::base64;

use crate::models::decode_icon;
use crate::{
    ProxyConfiguration, Subscription, SubscriptionMetadata, Timestamp, Uuid, ajson, clash,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ImportError {
    InvalidAjson(String),
    UnsupportedVersion(i64),
    InvalidYaml(String),
    MissingProxies,
    NoConfigurations,
    DeletedSubscription,
}

impl fmt::Display for ImportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidAjson(detail) => write!(f, "Invalid AJSON: {detail}"),
            Self::UnsupportedVersion(version) => write!(f, "Unsupported AJSON version: {version}"),
            Self::InvalidYaml(detail) => write!(f, "Invalid Clash YAML: {detail}"),
            Self::MissingProxies => f.write_str("Missing 'proxies' array"),
            Self::NoConfigurations => f.write_str("No valid configurations found in subscription"),
            Self::DeletedSubscription => f.write_str("Subscription was deleted"),
        }
    }
}

impl std::error::Error for ImportError {}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SubscriptionDocument {
    pub configurations: Vec<ProxyConfiguration>,
    pub stable_keys: HashMap<Uuid, String>,
    pub skipped_count: usize,
    pub name: Option<String>,
    pub metadata: SubscriptionMetadata,
    pub proxy_dns: Option<ProxyDns>,
}

impl SubscriptionDocument {
    pub fn stable_ids(&self, namespace: Uuid) -> HashMap<Uuid, Uuid> {
        self.stable_keys
            .iter()
            .map(|(&id, key)| (id, Uuid::name_based(namespace, key)))
            .collect()
    }

    pub fn into_file_configurations(mut self) -> Vec<ProxyConfiguration> {
        for config in &mut self.configurations {
            if let Some(key) = self.stable_keys.get(&config.id) {
                config.id = Uuid::name_based(ajson::FILE_NAMESPACE, key);
            }
        }
        self.configurations
    }

    fn apply_headers<'a>(&mut self, headers: impl IntoIterator<Item = (&'a str, &'a str)>) {
        let mut metadata = SubscriptionMetadata::default();
        for (key, value) in headers {
            match key.to_ascii_lowercase().as_str() {
                "profile-title" if self.name.is_none() => {
                    let name = value
                        .strip_prefix("base64:")
                        .and_then(base64::decode)
                        .and_then(|bytes| String::from_utf8(bytes).ok())
                        .unwrap_or_else(|| value.into());
                    self.name = (!name.trim().is_empty()).then_some(name);
                }
                "subscription-userinfo" => {
                    for item in value.split(';') {
                        let Some((key, value)) = item.split_once('=') else {
                            continue;
                        };
                        let value = value.trim();
                        match key.trim() {
                            "upload" => metadata.upload = value.parse().ok(),
                            "download" => metadata.download = value.parse().ok(),
                            "total" => metadata.total = value.parse().ok(),
                            "expire" => {
                                metadata.expire = value
                                    .parse::<f64>()
                                    .ok()
                                    .filter(|v| v.is_finite())
                                    .map(epoch_seconds)
                            }
                            _ => {}
                        }
                    }
                }
                "aw-icon-light" if self.metadata.icon_light.is_none() => {
                    self.metadata.icon_light = decode_icon(value)
                }
                "aw-icon-dark" if self.metadata.icon_dark.is_none() => {
                    self.metadata.icon_dark = decode_icon(value)
                }
                _ => {}
            }
        }
        self.metadata.fill_usage(&metadata);
    }
}

pub(crate) fn epoch_seconds(seconds: f64) -> Timestamp {
    Timestamp::new(seconds - Timestamp::REFERENCE_EPOCH_SECONDS as f64)
}

pub fn parse_subscription<'a>(
    body: &[u8],
    headers: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<SubscriptionDocument, ImportError> {
    let text = std::str::from_utf8(body)
        .map_err(|_| ImportError::NoConfigurations)?
        .trim_start_matches('\u{feff}');
    let mut document = if ajson::looks_like_document(text) {
        ajson::parse(text)?
    } else {
        let decoded = base64::decode(text)
            .or_else(|| base64::decode_url(text.trim()))
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|body| body.contains("://"));
        let text = decoded.as_deref().unwrap_or(text);
        if text.contains("proxies:") {
            clash::parse(text)?
        } else {
            let mut document = SubscriptionDocument::default();
            for link in text
                .split(['\n', '\r'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                match ProxyConfiguration::from_subscription_entry(link) {
                    Ok(config) => document.configurations.push(config),
                    Err(_) => document.skipped_count += 1,
                }
            }
            document
        }
    };
    if document.configurations.is_empty() {
        return Err(ImportError::NoConfigurations);
    }
    document.apply_headers(headers);
    Ok(document)
}

impl Subscription {
    pub fn apply_refresh(
        &mut self,
        document: SubscriptionDocument,
        pool: &mut Vec<ProxyConfiguration>,
        now: Timestamp,
    ) -> Result<Vec<Uuid>, ImportError> {
        self.merge(document, pool, now, false)
    }

    pub(crate) fn merge(
        &mut self,
        mut document: SubscriptionDocument,
        pool: &mut Vec<ProxyConfiguration>,
        now: Timestamp,
        keep_tombstones: bool,
    ) -> Result<Vec<Uuid>, ImportError> {
        if self.revision.deleted_at.is_some() {
            return Err(ImportError::DeletedSubscription);
        }
        if document.configurations.is_empty() {
            return Err(ImportError::NoConfigurations);
        }
        let stable = document.stable_ids(self.id);
        let claimed: HashSet<_> = stable.values().copied().collect();
        let mut by_name: HashMap<&str, VecDeque<Uuid>> = HashMap::new();
        let mut previous = HashMap::new();
        for old in pool
            .iter()
            .filter(|p| p.subscription_id == Some(self.id) || p.deleted_at.is_some())
        {
            previous.entry(old.id).or_insert(old);
            if old.deleted_at.is_none() && !claimed.contains(&old.id) {
                by_name.entry(&old.name).or_default().push_back(old.id);
            }
        }
        let mut incoming = HashSet::new();
        for config in &mut document.configurations {
            config.id = stable
                .get(&config.id)
                .copied()
                .or_else(|| by_name.get_mut(config.name.as_str())?.pop_front())
                .unwrap_or(config.id);
            config.subscription_id = Some(self.id);
            config.updated_at = match previous.get(&config.id) {
                Some(old) if old.deleted_at.is_none() && old.content_equals(config) => {
                    old.updated_at
                }
                Some(old) => now.latest(
                    old.updated_at
                        .latest(old.deleted_at.unwrap_or(Timestamp::DISTANT_PAST))
                        .adding(0.001),
                ),
                None => now,
            };
            incoming.insert(config.id);
        }
        let mut removed = Vec::new();
        pool.retain_mut(|old| {
            if old.deleted_at.is_some() {
                return !incoming.contains(&old.id);
            }
            if old.subscription_id != Some(self.id) {
                return true;
            }
            if !incoming.contains(&old.id) {
                removed.push(old.id);
                if keep_tombstones {
                    crate::catalog::redact(old, now);
                    return true;
                }
            }
            false
        });
        pool.extend(document.configurations);
        if let Some(name) = document.name
            && !self.is_name_customized
        {
            self.name = name;
        }
        if !self.is_proxy_dns_customized {
            self.proxy_dns = document.proxy_dns;
        }
        document.metadata.fill_usage(&self.metadata);
        self.metadata = document.metadata;
        self.last_update = Some(now);
        self.revision.touch(now);
        Ok(removed)
    }
}
