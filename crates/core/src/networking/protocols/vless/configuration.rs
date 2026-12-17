use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::Value;

use super::grpc::GrpcConfiguration;
use crate::models::{
    HttpUpgradeConfiguration, RealityConfiguration, TlsConfiguration, WebSocketConfiguration,
    XHttpConfiguration,
};
use crate::utilities::uuid::Uuid;

pub const VISION_FLOW: &str = "xtls-rprx-vision";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum XrayTransportLayer {
    #[default]
    Raw,
    Ws(WebSocketConfiguration),
    HttpUpgrade(HttpUpgradeConfiguration),
    Grpc(GrpcConfiguration),
    XHttp(Box<XHttpConfiguration>),
}

impl XrayTransportLayer {
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Ws(_) => "ws",
            Self::HttpUpgrade(_) => "httpupgrade",
            Self::Grpc(_) => "grpc",
            Self::XHttp(_) => "xhttp",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum XraySecurityLayer {
    #[default]
    None,
    Tls(TlsConfiguration),
    Reality(RealityConfiguration),
}

impl XraySecurityLayer {
    pub const fn tag(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Tls(_) => "tls",
            Self::Reality(_) => "reality",
        }
    }

    pub fn server_name<'a>(&'a self, fallback: &'a str) -> &'a str {
        match self {
            Self::Tls(configuration) => &configuration.server_name,
            Self::Reality(configuration) => &configuration.server_name,
            Self::None => fallback,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VlessConfiguration {
    pub uuid: Uuid,
    pub encryption: String,
    pub flow: Option<String>,
    pub transport: XrayTransportLayer,
    pub security: XraySecurityLayer,
}

impl VlessConfiguration {
    pub fn new(uuid: Uuid) -> Self {
        Self {
            uuid,
            encryption: "none".into(),
            flow: None,
            transport: XrayTransportLayer::Raw,
            security: XraySecurityLayer::None,
        }
    }

    pub fn has_vision_flow(&self) -> bool {
        self.flow
            .as_deref()
            .is_some_and(|flow| flow.to_lowercase().contains("vision"))
    }

    pub fn is_vision_flow(&self) -> bool {
        self.flow.as_deref() == Some(VISION_FLOW)
    }

    pub fn has_encryption(&self) -> bool {
        !self.encryption.is_empty() && self.encryption != "none"
    }

    pub fn transport_supports_vision(&self) -> bool {
        self.has_encryption() || self.transport == XrayTransportLayer::Raw
    }

    pub fn is_xhttp_over_http3(&self) -> bool {
        let (XrayTransportLayer::XHttp(_), XraySecurityLayer::Tls(tls)) =
            (&self.transport, &self.security)
        else {
            return false;
        };
        matches!(tls.alpn.as_deref(), Some([only]) if only.eq_ignore_ascii_case("h3"))
    }

    pub fn display_network_tag(&self) -> Option<&'static str> {
        match self.transport {
            XrayTransportLayer::XHttp(_) => None,
            _ => Some("TCP"),
        }
    }

    pub fn display_transport_layer_tag(&self) -> Option<&'static str> {
        match self.transport {
            XrayTransportLayer::Raw => None,
            XrayTransportLayer::Ws(_) => Some("WebSocket"),
            XrayTransportLayer::HttpUpgrade(_) => Some("HTTP Upgrade"),
            XrayTransportLayer::Grpc(_) => Some("gRPC"),
            XrayTransportLayer::XHttp(_) => Some("XHTTP"),
        }
    }

    pub fn display_security_layer_tag(&self) -> Option<&'static str> {
        match self.security {
            XraySecurityLayer::None => None,
            XraySecurityLayer::Tls(_) => Some("TLS"),
            XraySecurityLayer::Reality(_) => Some("Reality"),
        }
    }
}

impl Serialize for VlessConfiguration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("uuid", &self.uuid)?;
        map.serialize_entry("encryption", &self.encryption)?;
        if let Some(flow) = &self.flow {
            map.serialize_entry("flow", flow)?;
        }
        map.serialize_entry("transport", self.transport.tag())?;
        match &self.transport {
            XrayTransportLayer::Raw => {}
            XrayTransportLayer::Ws(configuration) => {
                map.serialize_entry("websocket", configuration)?
            }
            XrayTransportLayer::HttpUpgrade(configuration) => {
                map.serialize_entry("httpUpgrade", configuration)?;
            }
            XrayTransportLayer::Grpc(configuration) => {
                map.serialize_entry("grpc", configuration)?
            }
            XrayTransportLayer::XHttp(configuration) => {
                map.serialize_entry("xhttp", configuration)?
            }
        }
        map.serialize_entry("security", self.security.tag())?;
        match &self.security {
            XraySecurityLayer::None => {}
            XraySecurityLayer::Tls(configuration) => map.serialize_entry("tls", configuration)?,
            XraySecurityLayer::Reality(configuration) => {
                map.serialize_entry("reality", configuration)?;
            }
        }
        map.end()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct StoredVlessConfiguration {
    #[serde(default)]
    uuid: Option<String>,
    #[serde(default)]
    encryption: Option<String>,
    #[serde(default)]
    flow: Option<String>,
    #[serde(default)]
    transport: Option<String>,
    #[serde(default)]
    websocket: Option<Value>,
    #[serde(default)]
    http_upgrade: Option<Value>,
    #[serde(default)]
    grpc: Option<Value>,
    #[serde(default)]
    xhttp: Option<Value>,
    #[serde(default)]
    security: Option<String>,
    #[serde(default)]
    tls: Option<Value>,
    #[serde(default)]
    reality: Option<Value>,
}

impl<'de> Deserialize<'de> for VlessConfiguration {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use serde::de::Error;

        fn layer<T, L, E: Error>(payload: Option<Value>, wrap: impl FnOnce(T) -> L) -> Result<L, E>
        where
            T: serde::de::DeserializeOwned,
        {
            let value = payload.ok_or_else(|| E::custom("missing VLESS layer configuration"))?;
            serde_json::from_value(value).map(wrap).map_err(E::custom)
        }

        let stored = StoredVlessConfiguration::deserialize(deserializer)?;
        let uuid_text = stored
            .uuid
            .ok_or_else(|| D::Error::custom("missing VLESS uuid"))?;
        let uuid = Uuid::parse(&uuid_text)
            .ok_or_else(|| D::Error::custom(format!("invalid VLESS uuid: {uuid_text}")))?;
        let transport = match stored.transport.as_deref() {
            Some("ws") => layer(stored.websocket, XrayTransportLayer::Ws)?,
            Some("httpupgrade") => layer(stored.http_upgrade, XrayTransportLayer::HttpUpgrade)?,
            Some("grpc") => layer(stored.grpc, XrayTransportLayer::Grpc)?,
            Some("xhttp") => layer(stored.xhttp, |configuration| {
                XrayTransportLayer::XHttp(Box::new(configuration))
            })?,
            None | Some("raw" | "tcp") => XrayTransportLayer::Raw,
            Some(_) => return Err(D::Error::custom("unknown VLESS transport")),
        };
        let security = match stored.security.as_deref() {
            Some("tls") => layer(stored.tls, XraySecurityLayer::Tls)?,
            Some("reality") => layer(stored.reality, XraySecurityLayer::Reality)?,
            None | Some("none") => XraySecurityLayer::None,
            Some(_) => return Err(D::Error::custom("unknown VLESS security layer")),
        };
        Ok(Self {
            uuid,
            encryption: stored.encryption.unwrap_or_else(|| "none".into()),
            flow: stored.flow,
            transport,
            security,
        })
    }
}
