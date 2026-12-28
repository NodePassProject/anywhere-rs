pub use anywhere_tls::{TlsConfiguration, TlsFingerprint, TlsVersion};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::utilities::ordered_map::OrderedMap;
use crate::utilities::{base64, hex};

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
