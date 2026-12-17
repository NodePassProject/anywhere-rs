use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::utilities::ordered_map::OrderedMap;
use crate::utilities::{base64, hex};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsFingerprint {
    Chrome155,
    Chrome133,
    Chrome120,
    Chrome106,
    Firefox148,
    Firefox120,
    Safari26,
    Safari16,
    Edge106,
    Edge85,
    Ios14,
    Android11,
    Qq11,
    Browser360,
    Plain,
    Random,
}

impl TlsFingerprint {
    pub const DEFAULT: Self = Self::Chrome155;

    pub const ALL: [Self; 16] = [
        Self::Chrome155,
        Self::Chrome133,
        Self::Chrome120,
        Self::Chrome106,
        Self::Firefox148,
        Self::Firefox120,
        Self::Safari26,
        Self::Safari16,
        Self::Edge106,
        Self::Edge85,
        Self::Ios14,
        Self::Android11,
        Self::Qq11,
        Self::Browser360,
        Self::Plain,
        Self::Random,
    ];

    pub const fn raw(self) -> &'static str {
        match self {
            Self::Chrome155 => "chrome_155",
            Self::Chrome133 => "chrome_133",
            Self::Chrome120 => "chrome_120",
            Self::Chrome106 => "chrome_106",
            Self::Firefox148 => "firefox_148",
            Self::Firefox120 => "firefox_120",
            Self::Safari26 => "safari_26",
            Self::Safari16 => "safari_16",
            Self::Edge106 => "edge_106",
            Self::Edge85 => "edge_85",
            Self::Ios14 => "ios_14",
            Self::Android11 => "android_11",
            Self::Qq11 => "qq_11",
            Self::Browser360 => "360_7",
            Self::Plain => "plain",
            Self::Random => "random",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome155 => "Chrome 155",
            Self::Chrome133 => "Chrome 133",
            Self::Chrome120 => "Chrome 120",
            Self::Chrome106 => "Chrome 106",
            Self::Firefox148 => "Firefox 148",
            Self::Firefox120 => "Firefox 120",
            Self::Safari26 => "Safari 26.3",
            Self::Safari16 => "Safari 16",
            Self::Edge106 => "Edge 106",
            Self::Edge85 => "Edge 85",
            Self::Ios14 => "iOS 14",
            Self::Android11 => "Android 11",
            Self::Qq11 => "QQ 11",
            Self::Browser360 => "360 Browser",
            Self::Plain => "Plain",
            Self::Random => "Random",
        }
    }

    pub const fn without_post_quantum(self) -> Self {
        match self {
            Self::Chrome155 | Self::Chrome133 | Self::Safari26 => Self::Chrome120,
            Self::Firefox148 => Self::Firefox120,
            other => other,
        }
    }

    pub fn offers_post_quantum_key_share(self) -> bool {
        self.without_post_quantum() != self
    }

    pub fn from_import_value(value: &str) -> Option<Self> {
        if let Some(found) = Self::ALL
            .into_iter()
            .find(|candidate| candidate.raw() == value)
        {
            return Some(found);
        }
        match value.to_lowercase().as_str() {
            "chrome" => Some(Self::Chrome155),
            "firefox" => Some(Self::Firefox148),
            "safari" => Some(Self::Safari26),
            "edge" => Some(Self::Edge106),
            _ => None,
        }
    }

    pub fn from_link_value(value: Option<&str>) -> Self {
        match value {
            None | Some("") => Self::Plain,
            Some(value) => Self::from_import_value(value).unwrap_or(Self::DEFAULT),
        }
    }

    pub fn from_stored_value(value: &str) -> Self {
        if value == "non_browser" {
            return Self::Plain;
        }
        Self::from_import_value(value).unwrap_or(Self::DEFAULT)
    }

    pub const fn is_concrete(self) -> bool {
        self.is_offered() && !matches!(self, Self::Random | Self::Plain)
    }

    pub const fn is_offered(self) -> bool {
        !matches!(self, Self::Android11 | Self::Qq11 | Self::Browser360)
    }
}

impl Serialize for TlsFingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.raw())
    }
}

impl<'de> Deserialize<'de> for TlsFingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self::from_stored_value(&value))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TlsVersion {
    Tls12,
    Tls13,
}

impl TlsVersion {
    pub const fn value(self) -> u16 {
        match self {
            Self::Tls12 => 0x0303,
            Self::Tls13 => 0x0304,
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Tls12 => "TLS 1.2",
            Self::Tls13 => "TLS 1.3",
        }
    }

    pub const fn url_value(self) -> &'static str {
        match self {
            Self::Tls12 => "1.2",
            Self::Tls13 => "1.3",
        }
    }

    pub const fn from_wire_value(value: i64) -> Option<Self> {
        match value {
            0x0301..=0x0303 => Some(Self::Tls12),
            0x0304 => Some(Self::Tls13),
            _ => None,
        }
    }

    pub fn from_url_value(value: &str) -> Option<Self> {
        match value {
            "1.0" | "1.1" | "1.2" => Some(Self::Tls12),
            "1.3" => Some(Self::Tls13),
            _ => None,
        }
    }
}

impl Serialize for TlsVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(self.value())
    }
}

impl<'de> Deserialize<'de> for TlsVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Stored {
            Wire(i64),
            Name(String),
        }

        let unknown = |shown: &dyn std::fmt::Display| {
            serde::de::Error::custom(format!("unknown TLS version: {shown}"))
        };
        match Stored::deserialize(deserializer)? {
            Stored::Wire(value) => Self::from_wire_value(value).ok_or_else(|| unknown(&value)),
            Stored::Name(name) => match name.as_str() {
                "tls12" => Ok(Self::Tls12),
                "tls13" => Ok(Self::Tls13),
                other => other
                    .parse()
                    .ok()
                    .and_then(Self::from_wire_value)
                    .ok_or_else(|| unknown(&other)),
            },
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", from = "StoredTlsConfiguration")]
pub struct TlsConfiguration {
    pub server_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alpn: Option<Vec<String>>,
    #[serde(rename = "insecureSkipVerify")]
    pub allow_insecure: bool,
    pub fingerprint: TlsFingerprint,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_version: Option<TlsVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_version: Option<TlsVersion>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ech_config: Option<String>,
    pub ech_enabled: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredTlsConfiguration {
    server_name: String,
    #[serde(default)]
    alpn: Option<Vec<String>>,
    #[serde(default, rename = "insecureSkipVerify", alias = "allowInsecure")]
    allow_insecure: bool,
    #[serde(default = "chrome_120")]
    fingerprint: TlsFingerprint,
    #[serde(default)]
    min_version: Option<TlsVersion>,
    #[serde(default)]
    max_version: Option<TlsVersion>,
    #[serde(default)]
    ech_config: Option<String>,
    #[serde(default)]
    ech_enabled: Option<bool>,
}

fn chrome_120() -> TlsFingerprint {
    TlsFingerprint::Chrome120
}

impl From<StoredTlsConfiguration> for TlsConfiguration {
    fn from(stored: StoredTlsConfiguration) -> Self {
        Self {
            ech_enabled: stored.ech_enabled.unwrap_or(stored.ech_config.is_some()),
            server_name: stored.server_name,
            alpn: stored.alpn,
            allow_insecure: stored.allow_insecure,
            fingerprint: stored.fingerprint,
            min_version: stored.min_version,
            max_version: stored.max_version,
            ech_config: stored.ech_config,
        }
    }
}

impl TlsConfiguration {
    pub fn new(server_name: impl Into<String>) -> Self {
        Self {
            server_name: server_name.into(),
            alpn: None,
            allow_insecure: false,
            fingerprint: TlsFingerprint::Chrome120,
            min_version: None,
            max_version: None,
            ech_config: None,
            ech_enabled: false,
        }
    }

    pub fn ech_is_opportunistic(&self) -> bool {
        self.ech_enabled && self.ech_config.is_none()
    }

    pub fn ech_query_value(&self) -> Option<&str> {
        self.ech_config.as_deref().filter(|value| !value.is_empty())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RealityConfiguration {
    pub server_name: String,
    #[serde(with = "base64_url_bytes")]
    pub public_key: Vec<u8>,
    #[serde(with = "hex_bytes")]
    pub short_id: Vec<u8>,
    #[serde(default = "default_reality_fingerprint")]
    pub fingerprint: TlsFingerprint,
}

fn default_reality_fingerprint() -> TlsFingerprint {
    TlsFingerprint::DEFAULT
}

mod base64_url_bytes {
    use super::*;

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&base64::encode_url(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        let key = base64::decode_url(&text)
            .filter(|key| {
                key.len() == 32
                    && base64::encode_url(key) == text.trim_end_matches('=')
                    && text.len() <= 44
            })
            .ok_or_else(|| serde::de::Error::custom("invalid Reality public key"))?;
        Ok(key)
    }
}

mod hex_bytes {
    use super::*;

    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&hex::encode(bytes))
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let text = String::deserialize(deserializer)?;
        if text.len() > 16 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(serde::de::Error::custom("invalid Reality short ID"));
        }
        hex::decode(&text).ok_or_else(|| serde::de::Error::custom("invalid Reality short ID"))
    }
}

fn root_path() -> String {
    "/".into()
}

fn early_data_header_name() -> String {
    "Sec-WebSocket-Protocol".into()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WebSocketConfiguration {
    pub host: String,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub headers: OrderedMap,
    #[serde(default)]
    pub max_early_data: i32,
    #[serde(default = "early_data_header_name")]
    pub early_data_header_name: String,
    #[serde(default)]
    pub heartbeat_period: u32,
}

impl WebSocketConfiguration {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            path: root_path(),
            headers: OrderedMap::new(),
            max_early_data: 0,
            early_data_header_name: early_data_header_name(),
            heartbeat_period: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HttpUpgradeConfiguration {
    pub host: String,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub headers: OrderedMap,
}

impl HttpUpgradeConfiguration {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            path: root_path(),
            headers: OrderedMap::new(),
        }
    }
}
