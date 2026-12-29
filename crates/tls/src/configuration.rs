use serde::{Deserialize, Deserializer, Serialize, Serializer};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TlsFingerprint {
    Chrome155,
    Chrome133,
    Firefox148,
    Safari26,
    Plain,
}

impl TlsFingerprint {
    pub const DEFAULT: Self = Self::Chrome155;

    pub const ALL: [Self; 4] = [
        Self::Chrome155,
        Self::Chrome133,
        Self::Firefox148,
        Self::Safari26,
    ];

    pub const fn raw(self) -> &'static str {
        match self {
            Self::Chrome155 => "chrome_155",
            Self::Chrome133 => "chrome_133",
            Self::Firefox148 => "firefox_148",
            Self::Safari26 => "safari_26",
            Self::Plain => "plain",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Chrome155 => "Chrome 155",
            Self::Chrome133 => "Chrome 133",
            Self::Firefox148 => "Firefox 148",
            Self::Safari26 => "Safari 26.3",
            Self::Plain => "Plain",
        }
    }

    pub const fn sends_hybrid_key_share(self) -> bool {
        !matches!(self, Self::Plain)
    }

    pub fn from_import_value(value: &str) -> Option<Self> {
        if let Some(found) = Self::ALL
            .into_iter()
            .find(|candidate| candidate.raw() == value)
        {
            return Some(found);
        }
        match value.to_lowercase().as_str() {
            "chrome" | "chrome_120" | "chrome_106" => Some(Self::Chrome155),
            "firefox" | "firefox_120" => Some(Self::Firefox148),
            "safari" | "ios" => Some(Self::Safari26),
            "edge" | "edge_106" => Some(Self::Chrome155),
            "plain" => Some(Self::DEFAULT),
            _ => None,
        }
    }

    pub fn from_link_value(value: Option<&str>) -> Self {
        value
            .and_then(Self::from_import_value)
            .unwrap_or(Self::DEFAULT)
    }
}

impl Serialize for TlsFingerprint {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.raw())
    }
}

impl<'de> Deserialize<'de> for TlsFingerprint {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|value| Self::from_link_value(Some(&value)))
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
    #[serde(default = "default_fingerprint")]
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

fn default_fingerprint() -> TlsFingerprint {
    TlsFingerprint::DEFAULT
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
    pub fn new(server_name: impl Into<String>, fingerprint: TlsFingerprint) -> Self {
        Self {
            server_name: server_name.into(),
            alpn: None,
            allow_insecure: false,
            fingerprint,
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
