use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use super::timestamp::Timestamp;
use super::transport_configurations::{TlsConfiguration, TlsFingerprint, TlsVersion};
use crate::networking::protocols::anytls::AnyTlsConfiguration;
use crate::networking::protocols::hysteria::HysteriaConfiguration;
use crate::networking::protocols::nowhere::{
    APPLICATION_PROTOCOL, NowhereConfiguration, NowhereMorphCipher, NowhereMorphGrade,
    NowhereNetwork,
};
use crate::networking::protocols::rfc::RfcConfiguration;
use crate::networking::protocols::shadowsocks::ShadowsocksConfiguration;
use crate::networking::protocols::socks5::Socks5Configuration;
use crate::networking::protocols::trojan::TrojanConfiguration;
use crate::networking::protocols::vless::{
    VlessConfiguration, XraySecurityLayer, XrayTransportLayer,
};
use crate::networking::transport::DialResolution;
use crate::utilities::uuid::Uuid;
use crate::{AnywhereError, ProxyError, Result, Wire};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutboundProtocol {
    Nowhere,
    Vless,
    Hysteria,
    Trojan,
    AnyTls,
    Shadowsocks,
    Socks5,
    Rfc,
    Direct,
}

impl OutboundProtocol {
    pub const ALL: [Self; 9] = [
        Self::Nowhere,
        Self::Vless,
        Self::Hysteria,
        Self::Trojan,
        Self::AnyTls,
        Self::Shadowsocks,
        Self::Socks5,
        Self::Rfc,
        Self::Direct,
    ];

    pub const fn raw(self) -> &'static str {
        match self {
            Self::Nowhere => "nowhere",
            Self::Vless => "vless",
            Self::Hysteria => "hysteria",
            Self::Trojan => "trojan",
            Self::AnyTls => "anytls",
            Self::Shadowsocks => "shadowsocks",
            Self::Socks5 => "socks5",
            Self::Rfc => "rfc",
            Self::Direct => "direct",
        }
    }

    pub fn from_raw(value: &str) -> Option<Self> {
        if value == "hysteria2" {
            return Some(Self::Hysteria);
        }
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.raw() == value)
    }

    pub const fn display_name(self) -> &'static str {
        self.wire().raw_value()
    }

    pub const fn wire(self) -> Wire {
        match self {
            Self::Nowhere => Wire::Nowhere,
            Self::Vless => Wire::Vless,
            Self::Hysteria => Wire::Hysteria,
            Self::Trojan => Wire::Trojan,
            Self::AnyTls => Wire::AnyTls,
            Self::Shadowsocks => Wire::Shadowsocks,
            Self::Socks5 => Wire::Socks5,
            Self::Rfc => Wire::Rfc,
            Self::Direct => Wire::Direct,
        }
    }

    pub const fn initial_data_policy(self) -> InitialDataPolicy {
        match self {
            Self::Nowhere | Self::Vless => InitialDataPolicy::Unbounded,
            _ => InitialDataPolicy::None,
        }
    }

    pub const fn upstream_command(
        self,
        downstream: ProxyEndpointCommand,
    ) -> Option<ProxyEndpointCommand> {
        match self {
            Self::Nowhere | Self::Hysteria => Some(ProxyEndpointCommand::Udp),
            Self::Vless | Self::Trojan | Self::AnyTls | Self::Socks5 => {
                Some(ProxyEndpointCommand::Tcp)
            }
            Self::Shadowsocks | Self::Direct => Some(downstream),
            Self::Rfc => match downstream {
                ProxyEndpointCommand::Tcp => Some(ProxyEndpointCommand::Tcp),
                ProxyEndpointCommand::Udp => None,
            },
        }
    }
}

impl Serialize for OutboundProtocol {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.raw())
    }
}

impl<'de> Deserialize<'de> for OutboundProtocol {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::from_raw(&raw)
            .ok_or_else(|| serde::de::Error::custom(format!("unknown outbound protocol: {raw}")))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InitialDataPolicy {
    None,
    Unbounded,
}

impl InitialDataPolicy {
    pub const fn prefix_len(self, available: usize) -> usize {
        match self {
            Self::None => 0,
            Self::Unbounded => available,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProxyEndpointCommand {
    Tcp,
    Udp,
}

impl ProxyEndpointCommand {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum GenericSecurityLayer {
    Tls(TlsConfiguration),
    #[default]
    None,
}

impl GenericSecurityLayer {
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Tls(_) => "tls",
            Self::None => "none",
        }
    }

    pub fn tls_configuration(&self) -> Option<&TlsConfiguration> {
        match self {
            Self::Tls(configuration) => Some(configuration),
            Self::None => None,
        }
    }

    fn map_tls(self, transform: &impl Fn(TlsConfiguration) -> TlsConfiguration) -> Self {
        match self {
            Self::Tls(configuration) => Self::Tls(transform(configuration)),
            Self::None => Self::None,
        }
    }
}

impl Serialize for GenericSecurityLayer {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("type", self.tag())?;
        if let Self::Tls(configuration) = self {
            map.serialize_entry("tls", configuration)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for GenericSecurityLayer {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        #[derive(Deserialize)]
        struct Stored {
            #[serde(default, rename = "type")]
            kind: Option<String>,
            #[serde(default)]
            tls: Option<TlsConfiguration>,
        }

        let stored = Stored::deserialize(deserializer)?;
        match stored.kind.as_deref() {
            Some("tls") => stored
                .tls
                .map(Self::Tls)
                .ok_or_else(|| D::Error::custom("missing TLS configuration")),
            Some("none") => Ok(Self::None),
            other => Err(D::Error::custom(format!(
                "unsupported security layer: {}",
                other.unwrap_or("null")
            ))),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outbound {
    Nowhere(NowhereConfiguration),
    Vless(VlessConfiguration),
    Hysteria(HysteriaConfiguration),
    Trojan(TrojanConfiguration),
    AnyTls(AnyTlsConfiguration),
    Shadowsocks(ShadowsocksConfiguration),
    Socks5(Socks5Configuration),
    Rfc(RfcConfiguration),
    Direct,
}

impl Outbound {
    pub const fn outbound_protocol(&self) -> OutboundProtocol {
        match self {
            Self::Nowhere(_) => OutboundProtocol::Nowhere,
            Self::Vless(_) => OutboundProtocol::Vless,
            Self::Hysteria(_) => OutboundProtocol::Hysteria,
            Self::Trojan(_) => OutboundProtocol::Trojan,
            Self::AnyTls(_) => OutboundProtocol::AnyTls,
            Self::Shadowsocks(_) => OutboundProtocol::Shadowsocks,
            Self::Socks5(_) => OutboundProtocol::Socks5,
            Self::Rfc(_) => OutboundProtocol::Rfc,
            Self::Direct => OutboundProtocol::Direct,
        }
    }

    fn decode<E: serde::de::Error>(mut object: Map<String, Value>) -> Result<Self, E> {
        fn payload<T: serde::de::DeserializeOwned, E: serde::de::Error>(
            object: &mut Map<String, Value>,
            key: &str,
        ) -> Result<T, E> {
            let value = object
                .remove(key)
                .filter(|value| !value.is_null())
                .ok_or_else(|| E::custom(format!("missing {key} outbound configuration")))?;
            serde_json::from_value(value).map_err(E::custom)
        }

        let raw = match object.get("protocol") {
            Some(Value::String(raw)) => raw.clone(),
            Some(Value::Number(number)) => number.to_string(),
            Some(Value::Bool(flag)) => flag.to_string(),
            _ => return Err(E::custom("missing outbound protocol")),
        };
        let protocol = OutboundProtocol::from_raw(&raw)
            .ok_or_else(|| E::custom(format!("unknown outbound protocol: {raw}")))?;
        Ok(match protocol {
            OutboundProtocol::Nowhere => {
                if let Some(Value::Object(saved)) = object.get_mut("nowhere") {
                    saved
                        .entry("grade")
                        .or_insert_with(|| NowhereMorphGrade::Full.raw().into());
                    saved
                        .entry("cipher")
                        .or_insert_with(|| NowhereMorphCipher::Chacha.raw().into());
                }
                Self::Nowhere(payload(&mut object, "nowhere")?)
            }
            OutboundProtocol::Vless => Self::Vless(payload(&mut object, "vless")?),
            OutboundProtocol::Hysteria => Self::Hysteria(payload(&mut object, "hysteria")?),
            OutboundProtocol::Trojan => Self::Trojan(payload(&mut object, "trojan")?),
            OutboundProtocol::AnyTls => Self::AnyTls(payload(&mut object, "anytls")?),
            OutboundProtocol::Shadowsocks => {
                Self::Shadowsocks(payload(&mut object, "shadowsocks")?)
            }
            OutboundProtocol::Socks5 => Self::Socks5(payload(&mut object, "socks5")?),
            OutboundProtocol::Rfc => Self::Rfc(payload(&mut object, "rfc")?),
            OutboundProtocol::Direct => Self::Direct,
        })
    }
}

impl Serialize for Outbound {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(Some(2))?;
        map.serialize_entry("protocol", &self.outbound_protocol())?;
        match self {
            Self::Nowhere(configuration) => map.serialize_entry("nowhere", configuration)?,
            Self::Vless(configuration) => map.serialize_entry("vless", configuration)?,
            Self::Hysteria(configuration) => map.serialize_entry("hysteria", configuration)?,
            Self::Trojan(configuration) => map.serialize_entry("trojan", configuration)?,
            Self::AnyTls(configuration) => map.serialize_entry("anytls", configuration)?,
            Self::Shadowsocks(configuration) => {
                map.serialize_entry("shadowsocks", configuration)?;
            }
            Self::Socks5(configuration) => map.serialize_entry("socks5", configuration)?,
            Self::Rfc(configuration) => map.serialize_entry("rfc", configuration)?,
            Self::Direct => map.serialize_entry("direct", &Map::new())?,
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for Outbound {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::decode(Map::deserialize(deserializer)?)
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct ProxyConfiguration {
    pub id: Uuid,
    pub name: String,
    pub server_address: String,
    pub server_port: u16,
    pub resolved_ip: Option<String>,
    pub subscription_id: Option<Uuid>,
    pub outbound: Outbound,
    pub chain: Option<Vec<ProxyConfiguration>>,
    pub updated_at: Timestamp,
    pub deleted_at: Option<Timestamp>,
}

impl ProxyConfiguration {
    pub fn new(
        name: impl Into<String>,
        server_address: impl Into<String>,
        server_port: u16,
        outbound: Outbound,
    ) -> Self {
        Self {
            id: Uuid::random(),
            name: name.into(),
            server_address: server_address.into(),
            server_port,
            resolved_ip: None,
            subscription_id: None,
            outbound,
            chain: None,
            updated_at: Timestamp::now(),
            deleted_at: None,
        }
    }

    pub fn from_json(json: &str) -> serde_json::Result<Self> {
        serde_json::from_str(json)
    }

    pub fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    pub fn connect_address(&self) -> &str {
        self.resolved_ip.as_deref().unwrap_or(&self.server_address)
    }

    pub const fn dial_resolution(&self) -> DialResolution {
        DialResolution::Proxies(self.subscription_id)
    }

    pub const fn outbound_protocol(&self) -> OutboundProtocol {
        self.outbound.outbound_protocol()
    }

    pub const fn is_direct(&self) -> bool {
        matches!(self.outbound, Outbound::Direct)
    }

    pub const fn nowhere(&self) -> Option<&NowhereConfiguration> {
        match &self.outbound {
            Outbound::Nowhere(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub const fn vless(&self) -> Option<&VlessConfiguration> {
        match &self.outbound {
            Outbound::Vless(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub const fn hysteria(&self) -> Option<&HysteriaConfiguration> {
        match &self.outbound {
            Outbound::Hysteria(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub const fn trojan(&self) -> Option<&TrojanConfiguration> {
        match &self.outbound {
            Outbound::Trojan(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub const fn anytls(&self) -> Option<&AnyTlsConfiguration> {
        match &self.outbound {
            Outbound::AnyTls(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub const fn shadowsocks(&self) -> Option<&ShadowsocksConfiguration> {
        match &self.outbound {
            Outbound::Shadowsocks(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub const fn socks5(&self) -> Option<&Socks5Configuration> {
        match &self.outbound {
            Outbound::Socks5(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub const fn rfc(&self) -> Option<&RfcConfiguration> {
        match &self.outbound {
            Outbound::Rfc(configuration) => Some(configuration),
            _ => None,
        }
    }

    pub fn generic_security_layer(&self) -> GenericSecurityLayer {
        match &self.outbound {
            Outbound::Nowhere(_) => GenericSecurityLayer::Tls(TlsConfiguration {
                alpn: Some(vec![APPLICATION_PROTOCOL.into()]),
                min_version: Some(TlsVersion::Tls13),
                max_version: Some(TlsVersion::Tls13),
                ..TlsConfiguration::new(self.server_address.clone(), TlsFingerprint::DEFAULT)
            }),
            Outbound::Trojan(configuration) => configuration.security_layer.clone(),
            Outbound::AnyTls(configuration) => configuration.security_layer.clone(),
            Outbound::Rfc(configuration) => configuration.security_layer.clone(),
            _ => GenericSecurityLayer::None,
        }
    }

    pub fn display_network_tag(&self) -> Option<String> {
        match &self.outbound {
            Outbound::Nowhere(configuration) => Some(configuration.network.raw().to_uppercase()),
            Outbound::Vless(configuration) => {
                configuration.display_network_tag().map(str::to_owned)
            }
            Outbound::Hysteria(_) => Some("UDP".into()),
            Outbound::Trojan(_) | Outbound::AnyTls(_) | Outbound::Rfc(_) => Some("TCP".into()),
            Outbound::Shadowsocks(_) | Outbound::Socks5(_) | Outbound::Direct => None,
        }
    }

    pub fn display_transport_layer_tag(&self) -> Option<&'static str> {
        self.vless()
            .and_then(VlessConfiguration::display_transport_layer_tag)
    }

    pub fn display_endpoint(&self) -> String {
        if self.is_direct() {
            self.outbound_protocol().display_name().into()
        } else {
            format!("{}:{}", self.server_address, self.server_port)
        }
    }

    pub fn display_security_layer_tag(&self) -> Option<&'static str> {
        match &self.outbound {
            Outbound::Nowhere(_) | Outbound::Hysteria(_) => Some("TLS"),
            Outbound::Vless(configuration) => configuration.display_security_layer_tag(),
            Outbound::Trojan(_) | Outbound::AnyTls(_) | Outbound::Rfc(_) => self
                .generic_security_layer()
                .tls_configuration()
                .map(|_| "TLS"),
            Outbound::Shadowsocks(_) | Outbound::Socks5(_) | Outbound::Direct => None,
        }
    }

    pub fn nowhere_network(&self) -> NowhereNetwork {
        self.nowhere()
            .map_or(NowhereNetwork::Tcp, |configuration| configuration.network)
    }

    pub fn nowhere_morph(&self) -> bool {
        self.nowhere()
            .is_some_and(|configuration| configuration.morph)
    }

    pub fn has_vision_flow(&self) -> bool {
        self.vless()
            .is_some_and(VlessConfiguration::has_vision_flow)
    }

    pub fn xray_transport_layer(&self) -> &XrayTransportLayer {
        self.vless()
            .map_or(&XrayTransportLayer::Raw, |configuration| {
                &configuration.transport
            })
    }

    pub fn xray_security_layer(&self) -> &XraySecurityLayer {
        self.vless()
            .map_or(&XraySecurityLayer::None, |configuration| {
                &configuration.security
            })
    }

    pub fn is_xhttp_over_http3(&self) -> bool {
        self.vless()
            .is_some_and(VlessConfiguration::is_xhttp_over_http3)
    }

    pub fn is_quic_transport(&self) -> bool {
        match &self.outbound {
            Outbound::Nowhere(configuration) => configuration.network == NowhereNetwork::Udp,
            Outbound::Hysteria(_) => true,
            Outbound::Vless(configuration) => configuration.is_xhttp_over_http3(),
            _ => false,
        }
    }

    pub fn dials_over_quic(&self) -> bool {
        Self::chain_dials_over_quic(
            self.chain.as_deref().unwrap_or_default(),
            self.is_quic_transport(),
        )
    }

    pub fn chain_dials_over_quic(chain: &[Self], terminal_is_quic: bool) -> bool {
        chain
            .first()
            .map_or(terminal_is_quic, Self::is_quic_transport)
    }

    pub fn dials_own_chain(&self) -> bool {
        match &self.outbound {
            Outbound::AnyTls(_) | Outbound::Rfc(_) | Outbound::Hysteria(_) | Outbound::Direct => {
                true
            }
            Outbound::Nowhere(_) => self.is_quic_transport(),
            Outbound::Vless(configuration) => {
                matches!(configuration.transport, XrayTransportLayer::XHttp(_))
            }
            Outbound::Trojan(_) | Outbound::Shadowsocks(_) | Outbound::Socks5(_) => false,
        }
    }

    pub fn upstream_command(
        &self,
        downstream: ProxyEndpointCommand,
    ) -> Option<ProxyEndpointCommand> {
        if self.is_xhttp_over_http3() {
            return Some(ProxyEndpointCommand::Udp);
        }
        if let Some(nowhere) = self.nowhere() {
            return Some(match nowhere.network {
                NowhereNetwork::Udp => ProxyEndpointCommand::Udp,
                NowhereNetwork::Tcp => ProxyEndpointCommand::Tcp,
            });
        }
        self.outbound_protocol().upstream_command(downstream)
    }

    pub(crate) fn route(&self) -> (&Self, &[Self]) {
        let chain = self.chain.as_deref().unwrap_or_default();
        match chain.split_last() {
            Some(parts) if self.is_direct() => parts,
            _ => (self, chain),
        }
    }

    pub(crate) fn unsupported_udp_hop(&self) -> Option<&Self> {
        let (exit, prefix) = self.route();
        match exit.outbound {
            Outbound::Rfc(_) => Some(exit),
            Outbound::Socks5(_) => prefix
                .iter()
                .rev()
                .find(|hop| hop.socks5().is_none())
                .filter(|hop| {
                    matches!(
                        hop.outbound,
                        Outbound::Rfc(_) | Outbound::Shadowsocks(_) | Outbound::Direct
                    )
                }),
            _ => None,
        }
    }

    pub fn relays_udp(&self) -> bool {
        self.chain_commands(ProxyEndpointCommand::Udp).is_ok()
    }

    pub fn chain_commands(
        &self,
        final_command: ProxyEndpointCommand,
    ) -> Result<Vec<ProxyEndpointCommand>> {
        if final_command == ProxyEndpointCommand::Udp
            && let Some(hop) = self.unsupported_udp_hop()
        {
            return Err(cannot_carry(hop.outbound_protocol(), final_command));
        }
        let endpoint_command = self
            .upstream_command(final_command)
            .ok_or_else(|| cannot_carry(self.outbound_protocol(), final_command))?;
        Self::chain_hop_commands(self.chain.as_deref().unwrap_or_default(), endpoint_command)
    }

    pub fn chain_hop_commands(
        hops: &[Self],
        endpoint_command: ProxyEndpointCommand,
    ) -> Result<Vec<ProxyEndpointCommand>> {
        let mut commands = vec![ProxyEndpointCommand::Tcp; hops.len()];
        let Some(last) = commands.last_mut() else {
            return Ok(commands);
        };
        *last = endpoint_command;
        for index in (0..hops.len() - 1).rev() {
            let carried = commands[index + 1];
            commands[index] = hops[index + 1]
                .upstream_command(carried)
                .ok_or_else(|| cannot_carry(hops[index + 1].outbound_protocol(), carried))?;
        }
        Ok(commands)
    }

    pub fn map_tls_configurations(
        mut self,
        transform: &impl Fn(TlsConfiguration) -> TlsConfiguration,
    ) -> Self {
        self.outbound = match self.outbound {
            Outbound::Vless(mut configuration) => {
                if let XraySecurityLayer::Tls(tls) = configuration.security {
                    configuration.security = XraySecurityLayer::Tls(transform(tls));
                }
                Outbound::Vless(configuration)
            }
            Outbound::Trojan(mut configuration) => {
                configuration.security_layer = configuration.security_layer.map_tls(transform);
                Outbound::Trojan(configuration)
            }
            Outbound::AnyTls(mut configuration) => {
                configuration.security_layer = configuration.security_layer.map_tls(transform);
                Outbound::AnyTls(configuration)
            }
            Outbound::Rfc(mut configuration) => {
                configuration.security_layer = configuration.security_layer.map_tls(transform);
                Outbound::Rfc(configuration)
            }
            other => other,
        };
        self.chain = self.chain.map(|chain| {
            chain
                .into_iter()
                .map(|hop| hop.map_tls_configurations(transform))
                .collect()
        });
        self
    }

    pub fn with_chain(mut self, chain: Option<Vec<Self>>) -> Self {
        self.chain = chain;
        self
    }

    pub fn with_resolved_ip(mut self, resolved_ip: Option<String>) -> Self {
        self.resolved_ip = resolved_ip;
        self
    }

    pub fn content_equals(&self, other: &Self) -> bool {
        self.name == other.name
            && self.server_address == other.server_address
            && self.server_port == other.server_port
            && self.outbound == other.outbound
            && self.chain == other.chain
    }
}

fn cannot_carry(protocol: OutboundProtocol, command: ProxyEndpointCommand) -> crate::Error {
    AnywhereError::Proxy(
        protocol.wire(),
        ProxyError::Unsupported {
            feature: format!("{} traffic", command.name()),
        },
    )
    .into()
}

impl Serialize for ProxyConfiguration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("id", &self.id)?;
        map.serialize_entry("name", &self.name)?;
        map.serialize_entry("serverAddress", &self.server_address)?;
        map.serialize_entry("serverPort", &self.server_port)?;
        if let Some(resolved_ip) = &self.resolved_ip {
            map.serialize_entry("resolvedIP", resolved_ip)?;
        }
        if let Some(subscription_id) = &self.subscription_id {
            map.serialize_entry("subscriptionId", subscription_id)?;
        }
        map.serialize_entry("outbound", &self.outbound)?;
        if let Some(chain) = &self.chain {
            map.serialize_entry("chain", chain)?;
        }
        map.serialize_entry("updatedAt", &self.updated_at)?;
        if let Some(deleted_at) = &self.deleted_at {
            map.serialize_entry("deletedAt", deleted_at)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for ProxyConfiguration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        fn text(value: Value) -> Option<String> {
            match value {
                Value::String(text) => Some(text),
                Value::Number(number) => Some(number.to_string()),
                Value::Bool(flag) => Some(flag.to_string()),
                _ => None,
            }
        }

        let mut object = Map::deserialize(deserializer)?;
        let mut present = |key: &str| object.remove(key).filter(|value| !value.is_null());

        let server_address = present("serverAddress")
            .and_then(text)
            .ok_or_else(|| D::Error::custom("missing serverAddress"))?;
        let server_port = present("serverPort")
            .ok_or_else(|| D::Error::custom("missing serverPort"))
            .and_then(|value| serde_json::from_value(value).map_err(D::Error::custom))?;
        let outbound = match present("outbound") {
            Some(Value::Object(outbound)) => Outbound::decode(outbound)?,
            Some(_) => return Err(D::Error::custom("outbound is not an object")),
            None => return Err(D::Error::custom("missing outbound")),
        };
        let timestamp = |value: Option<Value>| {
            value
                .map(|value| serde_json::from_value::<Timestamp>(value).map_err(D::Error::custom))
                .transpose()
        };
        let deleted_at = timestamp(present("deletedAt"))?;
        let updated_at = timestamp(present("updatedAt"))?;
        let chain = present("chain")
            .map(|value| serde_json::from_value(value).map_err(D::Error::custom))
            .transpose()?;
        let uuid = |value: Option<Value>| value.and_then(text).and_then(|text| Uuid::parse(&text));

        Ok(Self {
            id: uuid(present("id")).unwrap_or_else(Uuid::random),
            name: present("name")
                .and_then(text)
                .unwrap_or_else(|| "Untitled".into()),
            server_address,
            server_port,
            resolved_ip: present("resolvedIP").and_then(text),
            subscription_id: uuid(present("subscriptionId")),
            outbound,
            chain,
            updated_at: updated_at.or(deleted_at).unwrap_or(Timestamp::DISTANT_PAST),
            deleted_at,
        })
    }
}
