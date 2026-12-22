use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::tunnel::{DEFAULT_DNS_DOH_URL, DEFAULT_DNS_UDP_SERVER};
use super::{DnsMode, QuicPolicy, TunnelSettings};
use crate::networking::dns::DnsUpstream;
use crate::utilities::uuid::Uuid;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
pub struct SettingsSnapshot {
    #[serde(flatten)]
    pub tunnel: TunnelSettings,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_configuration_id: Option<Uuid>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected_chain_id: Option<Uuid>,
    #[serde(rename = "subscriptionDNSMode")]
    pub subscription_dns_mode: DnsMode,
    #[serde(rename = "subscriptionDNSUDPServer")]
    pub subscription_dns_udp_server: String,
    #[serde(rename = "subscriptionDNSDoHURL")]
    pub subscription_dns_doh_url: String,
    #[serde(rename = "remnawaveHWIDEnabled")]
    pub remnawave_hwid_enabled: bool,
    #[serde(rename = "remnawaveHWID", skip_serializing_if = "Option::is_none")]
    pub remnawave_hwid: Option<String>,
    pub rule_set_assignments: BTreeMap<String, String>,
}

impl Default for SettingsSnapshot {
    fn default() -> Self {
        Self {
            tunnel: TunnelSettings {
                quic_policy: QuicPolicy::Automatic,
                ..TunnelSettings::default()
            },
            selected_configuration_id: None,
            selected_chain_id: None,
            subscription_dns_mode: DnsMode::System,
            subscription_dns_udp_server: DEFAULT_DNS_UDP_SERVER.into(),
            subscription_dns_doh_url: DEFAULT_DNS_DOH_URL.into(),
            remnawave_hwid_enabled: false,
            remnawave_hwid: None,
            rule_set_assignments: BTreeMap::new(),
        }
    }
}

impl SettingsSnapshot {
    pub fn from_json(json: &str) -> serde_json::Result<Self> {
        Self::from_preferences(serde_json::from_str(json)?)
    }

    pub fn from_preferences(mut values: Map<String, Value>) -> serde_json::Result<Self> {
        migrate(&mut values)?;
        values
            .entry("quicPolicy")
            .or_insert_with(|| "automatic".into());
        values.retain(|key, value| {
            let entry = Map::from_iter([(key.clone(), value.clone())]);
            serde_json::from_value::<Self>(Value::Object(entry)).is_ok()
        });
        serde_json::from_value(Value::Object(values))
    }

    pub fn tunnel_settings(&self) -> TunnelSettings {
        let mut tunnel = self.tunnel.clone();
        tunnel.legacy_default_target_id = self.selected_chain_id.or(self.selected_configuration_id);
        tunnel
    }

    pub fn subscription_dns_upstream(&self) -> DnsUpstream {
        self.subscription_dns_mode.upstream(
            &self.subscription_dns_udp_server,
            &self.subscription_dns_doh_url,
        )
    }

    pub fn set_hwid_enabled(&mut self, enabled: bool) {
        if enabled && (!self.remnawave_hwid_enabled || self.remnawave_hwid.is_none()) {
            self.remnawave_hwid = Some(Uuid::random().lowercase_string());
        }
        self.remnawave_hwid_enabled = enabled;
    }

    pub fn hwid_header(&self) -> Option<&str> {
        self.remnawave_hwid
            .as_deref()
            .filter(|_| self.remnawave_hwid_enabled)
    }

    pub fn merge(&mut self, changes: Map<String, Value>) -> serde_json::Result<()> {
        let Value::Object(mut values) = serde_json::to_value(&*self)? else {
            unreachable!()
        };
        for (key, value) in changes {
            if value.is_null() {
                values.remove(&key);
            } else {
                values.insert(key, value);
            }
        }
        *self = Self::from_preferences(values)?;
        Ok(())
    }

    pub fn changed_keys(&self, other: &Self) -> serde_json::Result<BTreeSet<String>> {
        let Value::Object(left) = serde_json::to_value(self)? else {
            unreachable!()
        };
        let Value::Object(right) = serde_json::to_value(other)? else {
            unreachable!()
        };
        Ok(left
            .keys()
            .chain(right.keys())
            .filter(|key| left.get(*key) != right.get(*key))
            .cloned()
            .collect())
    }
}

pub(super) fn migrate(values: &mut Map<String, Value>) -> serde_json::Result<()> {
    values.retain(|_, value| !value.is_null());
    for name in ["proxy", "ech", "localRequest", "subscription"] {
        if let Some(server) = values.remove(&format!("{name}DNSPlainServer")) {
            values
                .entry(format!("{name}DNSUDPServer"))
                .or_insert(server);
        }
    }
    if let Some(Value::Bool(blocked)) = values.remove("blockQuicEnabled") {
        values
            .entry("quicPolicy")
            .or_insert_with(|| Value::from(if blocked { "blocked" } else { "unblocked" }));
    }
    if let Some(identifier) = values.remove("identifier") {
        values.entry("remnawaveHWID").or_insert(identifier);
    }
    for key in [
        "trustedSSIDs",
        "ssidProxyModes",
        "hostMappings",
        "tunnelIncludedRoutes",
        "tunnelExcludedRoutes",
        "proxyServerAddresses",
        "syntheticAddressExcludedDomainSuffixes",
        "ruleSetAssignments",
    ] {
        if let Some(Value::String(encoded)) = values.get(key) {
            values.insert(key.into(), serde_json::from_str(encoded)?);
        }
    }
    if let Some(Value::Array(ssids)) = values.remove("trustedSSIDs") {
        values.entry("ssidProxyModes").or_insert_with(|| {
            Value::Object(
                ssids
                    .into_iter()
                    .filter_map(|v| Some((v.as_str()?.into(), Value::from("direct"))))
                    .collect(),
            )
        });
    }
    if let Some(Value::Array(entries)) = values.get("ssidProxyModes") {
        let modes = entries
            .iter()
            .filter_map(|v| Some((v.get("ssid")?.as_str()?.into(), v.get("proxyMode")?.clone())))
            .collect();
        values.insert("ssidProxyModes".into(), Value::Object(modes));
    }
    let trusted = values.remove("alwaysTrustCellular") == Some(Value::Bool(true));
    let untrusted = values.remove("alwaysUntrustCellular") == Some(Value::Bool(true));
    if trusted || untrusted {
        values
            .entry("cellularProxyMode")
            .or_insert_with(|| Value::from(if trusted { "direct" } else { "global" }));
    }
    for key in [
        "ipRuleDNSMode",
        "ipRuleDNSPlainServer",
        "ipRuleDNSDoHURL",
        "reflectionEnabled",
        "reflectionAddresses",
    ] {
        values.remove(key);
    }
    Ok(())
}
