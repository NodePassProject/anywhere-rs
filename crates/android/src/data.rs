use std::collections::{BTreeMap, HashMap};

use anywhere_core::networking::routing::{DomainRule, DomainRuleType, encode};
use anywhere_data::{
    ImportError, MAX_BODY_BYTES, Module, ModuleDocument, ProxyChain, ProxyConfiguration,
    RoutingRuleSet, RuleSetImportRoute, Subscription, Timestamp, parse_subscription,
};
use serde::Serialize;
use serde::de::DeserializeOwned;

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum DataError {
    #[error("Invalid URL")]
    InvalidUrl,
    #[error("HTTP {code}")]
    HttpStatus { code: u16 },
    #[error("No valid configurations")]
    NoConfigurations,
    #[error("The content is not UTF-8 text")]
    InvalidText,
    #[error("Rule set is too large")]
    TooManyRules,
    #[error("The module has no rule sets")]
    EmptyModule,
    #[error("Module is too large")]
    ModuleTooLarge,
    #[error("{reason}")]
    Invalid { reason: String },
}

fn invalid(error: impl std::fmt::Display) -> DataError {
    DataError::Invalid {
        reason: error.to_string(),
    }
}

impl From<anywhere_data::DataError> for DataError {
    fn from(error: anywhere_data::DataError) -> Self {
        use anywhere_data::DataError as Source;
        match error {
            Source::InvalidUrl => Self::InvalidUrl,
            Source::HttpStatus(code) => Self::HttpStatus { code },
            Source::Import(ImportError::NoConfigurations) => Self::NoConfigurations,
            Source::InvalidText => Self::InvalidText,
            Source::TooManyRules => Self::TooManyRules,
            Source::EmptyModule => Self::EmptyModule,
            Source::ModuleTooLarge => Self::ModuleTooLarge,
            error => invalid(error),
        }
    }
}

impl From<ImportError> for DataError {
    fn from(error: ImportError) -> Self {
        anywhere_data::DataError::from(error).into()
    }
}

fn read<T: DeserializeOwned>(json: &str) -> Result<T, DataError> {
    serde_json::from_str(json).map_err(invalid)
}

fn read_all<T: DeserializeOwned>(items: &[String]) -> Vec<T> {
    items
        .iter()
        .filter_map(|item| serde_json::from_str(item).ok())
        .collect()
}

fn write(value: &impl Serialize) -> Result<String, DataError> {
    serde_json::to_string(value).map_err(invalid)
}

#[derive(Debug, uniffi::Record)]
pub struct DownloadRequest {
    pub url: String,
    pub headers: HashMap<String, String>,
    pub redirects: u32,
}

impl From<anywhere_data::DownloadRequest> for DownloadRequest {
    fn from(request: anywhere_data::DownloadRequest) -> Self {
        Self {
            url: request.url,
            headers: request.headers.into_iter().collect(),
            redirects: request.redirects,
        }
    }
}

impl From<DownloadRequest> for anywhere_data::DownloadRequest {
    fn from(request: DownloadRequest) -> Self {
        Self {
            url: request.url,
            headers: request.headers.into_iter().collect(),
            redirects: request.redirects,
        }
    }
}

#[uniffi::export]
pub fn max_download_bytes() -> u64 {
    MAX_BODY_BYTES as u64
}

#[uniffi::export]
pub fn subscription_request(url: &str, hwid: Option<String>) -> Result<DownloadRequest, DataError> {
    Ok(anywhere_data::DownloadRequest::subscription(url, hwid.as_deref())?.into())
}

#[uniffi::export]
pub fn rule_set_request(url: &str) -> Result<DownloadRequest, DataError> {
    Ok(anywhere_data::DownloadRequest::rule_set(url)?.into())
}

#[uniffi::export]
pub fn module_request(url: &str) -> Result<DownloadRequest, DataError> {
    Ok(anywhere_data::DownloadRequest::module(url)?.into())
}

#[uniffi::export]
pub fn next_request(
    request: DownloadRequest,
    status: u16,
    location: Option<String>,
) -> Result<Option<DownloadRequest>, DataError> {
    let next = anywhere_data::DownloadRequest::from(request).next(status, location.as_deref())?;
    Ok(next.map(Into::into))
}

#[uniffi::export]
pub fn request_file_name(request: DownloadRequest) -> Option<String> {
    anywhere_data::DownloadRequest::from(request).file_name()
}

#[derive(uniffi::Record)]
pub struct ImportedProfiles {
    pub name: Option<String>,
    pub configurations: Vec<String>,
    pub skipped_count: u64,
}

impl std::fmt::Debug for ImportedProfiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportedProfiles")
            .field("configurations", &self.configurations.len())
            .field("skipped_count", &self.skipped_count)
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
pub fn import_profiles(body: Vec<u8>) -> Result<ImportedProfiles, DataError> {
    if body.len() > MAX_BODY_BYTES {
        return Err(invalid("subscription &body too large"));
    }
    let mut document = parse_subscription(&body, [])?;
    let name = document.name.take();
    let skipped_count = document.skipped_count as u64;
    let configurations = document
        .into_file_configurations()
        .iter()
        .map(write)
        .collect::<Result<_, _>>()?;
    Ok(ImportedProfiles {
        name,
        configurations,
        skipped_count,
    })
}

#[derive(uniffi::Record)]
pub struct SubscriptionUpdate {
    pub subscription: String,
    pub configurations: Vec<String>,
}

impl std::fmt::Debug for SubscriptionUpdate {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SubscriptionUpdate")
            .field("configurations", &self.configurations.len())
            .finish_non_exhaustive()
    }
}

#[uniffi::export]
pub fn add_subscription(
    url: &str,
    body: Vec<u8>,
    headers: HashMap<String, String>,
) -> Result<SubscriptionUpdate, DataError> {
    let name = anywhere_data::DownloadRequest::subscription(url, None)?
        .host()
        .unwrap_or_default();
    apply_subscription(
        Subscription::new(name, url.trim()),
        Vec::new(),
        &body,
        &headers,
    )
}

#[uniffi::export]
pub fn refresh_subscription(
    subscription: &str,
    configurations: Vec<String>,
    body: Vec<u8>,
    headers: HashMap<String, String>,
) -> Result<SubscriptionUpdate, DataError> {
    apply_subscription(
        read(subscription)?,
        read_all(&configurations),
        &body,
        &headers,
    )
}

fn apply_subscription(
    mut subscription: Subscription,
    mut pool: Vec<ProxyConfiguration>,
    body: &[u8],
    headers: &HashMap<String, String>,
) -> Result<SubscriptionUpdate, DataError> {
    let headers = headers
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()));
    let document = parse_subscription(body, headers)?;
    subscription.apply_refresh(document, &mut pool, Timestamp::now())?;
    Ok(SubscriptionUpdate {
        subscription: write(&subscription)?,
        configurations: pool
            .iter()
            .filter(|proxy| proxy.deleted_at.is_none())
            .map(write)
            .collect::<Result<_, _>>()?,
    })
}

#[derive(Debug, uniffi::Record)]
pub struct RoutingRule {
    pub kind: u8,
    pub value: String,
}

impl From<DomainRule> for RoutingRule {
    fn from(rule: DomainRule) -> Self {
        Self {
            kind: rule.kind as u8,
            value: rule.value,
        }
    }
}

fn domain_rules(rules: Vec<RoutingRule>) -> Vec<DomainRule> {
    rules
        .into_iter()
        .filter_map(|rule| {
            Some(DomainRule {
                kind: DomainRuleType::try_from(rule.kind).ok()?,
                value: rule.value,
            })
        })
        .collect()
}

#[derive(Debug, uniffi::Record)]
pub struct RuleSetDocument {
    pub name: String,
    pub rules: Vec<RoutingRule>,
    pub assignment: Option<String>,
    pub icon_light: Option<Vec<u8>>,
    pub icon_dark: Option<Vec<u8>>,
}

#[uniffi::export]
pub fn read_rule_set(body: Vec<u8>) -> Result<RuleSetDocument, DataError> {
    let set = RoutingRuleSet::read(&body)?;
    Ok(RuleSetDocument {
        name: set.name,
        rules: set.rules.into_iter().map(Into::into).collect(),
        assignment: set.routing.assignment_id().map(str::to_owned),
        icon_light: set.icon_light,
        icon_dark: set.icon_dark,
    })
}

#[uniffi::export]
pub fn write_rule_set(document: RuleSetDocument) -> String {
    RoutingRuleSet {
        name: document.name,
        rules: domain_rules(document.rules),
        routing: RuleSetImportRoute::Default,
        icon_light: document.icon_light,
        icon_dark: document.icon_dark,
    }
    .encode()
}

#[derive(Debug, uniffi::Record)]
pub struct ModuleUpdate {
    pub module: String,
    pub assignments: HashMap<String, String>,
}

impl ModuleUpdate {
    fn new(module: &Module, assignments: BTreeMap<String, String>) -> Result<Self, DataError> {
        Ok(Self {
            module: write(module)?,
            assignments: assignments.into_iter().collect(),
        })
    }
}

fn module_document(body: &[u8]) -> Result<ModuleDocument, DataError> {
    let text = std::str::from_utf8(body).map_err(|_| DataError::InvalidText)?;
    Ok(ModuleDocument::parse(text))
}

#[uniffi::export]
pub fn read_module(
    body: Vec<u8>,
    fallback_name: &str,
    subscription_url: Option<String>,
) -> Result<ModuleUpdate, DataError> {
    let (module, assignments) = Module::new(
        module_document(&body)?,
        fallback_name,
        subscription_url,
        Timestamp::now(),
    )?;
    ModuleUpdate::new(&module, assignments)
}

#[uniffi::export]
pub fn refresh_module(module: &str, body: Vec<u8>) -> Result<ModuleUpdate, DataError> {
    let mut module: Module = read(module)?;
    let assignments = module.refresh(module_document(&body)?, Timestamp::now())?;
    ModuleUpdate::new(&module, assignments)
}

#[derive(Debug, uniffi::Record)]
pub struct RoutingSet {
    pub id: String,
    pub name: String,
    pub rules: Vec<RoutingRule>,
}

impl From<RoutingSet> for anywhere_data::RoutingSet {
    fn from(set: RoutingSet) -> Self {
        Self {
            id: set.id,
            name: set.name,
            rules: domain_rules(set.rules),
        }
    }
}

#[derive(Debug, uniffi::Record)]
pub struct RoutingModule {
    pub name: String,
    pub rule_sets: Vec<RoutingSet>,
}

#[derive(Debug, uniffi::Record)]
pub struct RoutingSources {
    pub modules: Vec<RoutingModule>,
    pub ad_block: Vec<RoutingRule>,
    pub custom: Vec<RoutingSet>,
    pub services: Vec<RoutingSet>,
    pub country_bypass_name: String,
    pub country_bypass: Vec<RoutingRule>,
}

#[uniffi::export]
pub fn compile_routing(
    sources: RoutingSources,
    assignments: HashMap<String, String>,
    configurations: Vec<String>,
    chains: Vec<String>,
) -> Result<Vec<u8>, DataError> {
    let sets = |sets: Vec<RoutingSet>| sets.into_iter().map(Into::into).collect();
    let sources = anywhere_data::RoutingSources {
        modules: sources
            .modules
            .into_iter()
            .map(|module| anywhere_data::RoutingModule {
                name: module.name,
                rule_sets: sets(module.rule_sets),
            })
            .collect(),
        ad_block: domain_rules(sources.ad_block),
        custom: sets(sources.custom),
        services: sets(sources.services),
        country_bypass_name: sources.country_bypass_name,
        country_bypass: domain_rules(sources.country_bypass),
    };
    let payload = sources
        .compile(
            &assignments.into_iter().collect(),
            &read_all::<ProxyConfiguration>(&configurations),
            &read_all::<ProxyChain>(&chains),
        )
        .map_err(invalid)?;
    encode(&payload.configuration_json, &payload.entries)
        .map_err(|error| invalid(error.failure_description()))
}
