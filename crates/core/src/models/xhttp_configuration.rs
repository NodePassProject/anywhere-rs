use serde::{Deserialize, Serialize};

use super::transport_configurations::{RealityConfiguration, TlsConfiguration};
use crate::networking::protocols::vless::XraySecurityLayer;
use crate::utilities::ordered_map::OrderedMap;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum XHttpMode {
    #[default]
    #[serde(rename = "auto")]
    Auto,
    #[serde(rename = "stream-one")]
    StreamOne,
    #[serde(rename = "packet-up")]
    PacketUp,
    #[serde(rename = "stream-up")]
    StreamUp,
}

impl XHttpMode {
    pub const fn raw(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::StreamOne => "stream-one",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::StreamOne => "Stream One",
            Self::PacketUp => "Packet Up",
            Self::StreamUp => "Stream Up",
        }
    }

    pub fn from_raw(value: &str) -> Self {
        match value {
            "stream-one" => Self::StreamOne,
            "packet-up" => Self::PacketUp,
            "stream-up" => Self::StreamUp,
            _ => Self::Auto,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum XHttpPlacement {
    Path,
    Query,
    Header,
    Cookie,
    QueryInHeader,
    Body,
}

impl XHttpPlacement {
    pub const fn raw(self) -> &'static str {
        match self {
            Self::Path => "path",
            Self::Query => "query",
            Self::Header => "header",
            Self::Cookie => "cookie",
            Self::QueryInHeader => "queryInHeader",
            Self::Body => "body",
        }
    }

    pub fn from_raw(value: Option<&str>, default: Self) -> Self {
        match value {
            Some("path") => Self::Path,
            Some("query") => Self::Query,
            Some("header") => Self::Header,
            Some("cookie") => Self::Cookie,
            Some("queryInHeader") => Self::QueryInHeader,
            Some("body") => Self::Body,
            _ => default,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum XHttpPaddingMethod {
    #[default]
    #[serde(rename = "repeat-x")]
    RepeatX,
    #[serde(rename = "tokenish")]
    Tokenish,
}

impl XHttpPaddingMethod {
    pub const fn raw(self) -> &'static str {
        match self {
            Self::RepeatX => "repeat-x",
            Self::Tokenish => "tokenish",
        }
    }

    pub fn from_raw(value: &str) -> Self {
        match value {
            "tokenish" => Self::Tokenish,
            _ => Self::RepeatX,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct XHttpXmuxRange {
    #[serde(default)]
    pub from: i32,
    #[serde(default)]
    pub to: i32,
}

impl XHttpXmuxRange {
    pub const ZERO: Self = Self { from: 0, to: 0 };

    pub const fn new(from: i32, to: i32) -> Self {
        Self { from, to }
    }

    pub const fn is_zero(self) -> bool {
        self.from == 0 && self.to == 0
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct XHttpXmuxConfiguration {
    pub max_concurrency: XHttpXmuxRange,
    pub max_connections: XHttpXmuxRange,
    pub c_max_reuse_times: XHttpXmuxRange,
    pub h_max_request_times: XHttpXmuxRange,
    pub h_max_reusable_secs: XHttpXmuxRange,
    pub h_keep_alive_period: i32,
}

impl XHttpXmuxConfiguration {
    pub const DISABLED: Self = Self {
        max_concurrency: XHttpXmuxRange::ZERO,
        max_connections: XHttpXmuxRange::ZERO,
        c_max_reuse_times: XHttpXmuxRange::ZERO,
        h_max_request_times: XHttpXmuxRange::ZERO,
        h_max_reusable_secs: XHttpXmuxRange::ZERO,
        h_keep_alive_period: 0,
    };

    pub const CONNECTION_SPREAD_DEFAULT: Self = Self {
        max_concurrency: XHttpXmuxRange::ZERO,
        max_connections: XHttpXmuxRange::new(3, 3),
        c_max_reuse_times: XHttpXmuxRange::ZERO,
        h_max_request_times: XHttpXmuxRange::new(600, 900),
        h_max_reusable_secs: XHttpXmuxRange::new(1800, 3000),
        h_keep_alive_period: 0,
    };

    pub fn is_enabled(&self) -> bool {
        *self != Self::DISABLED
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XHttpDownloadSettings {
    pub server_address: String,
    pub server_port: u16,
    pub security: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls: Option<TlsConfiguration>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<RealityConfiguration>,
    pub xhttp: XHttpConfiguration,
}

impl XHttpDownloadSettings {
    pub fn xray_security_layer(&self) -> XraySecurityLayer {
        match (self.security.as_str(), &self.tls, &self.reality) {
            ("tls", Some(tls), _) => XraySecurityLayer::Tls(tls.clone()),
            ("reality", _, Some(reality)) => XraySecurityLayer::Reality(reality.clone()),
            _ => XraySecurityLayer::None,
        }
    }
}

fn root_path() -> String {
    "/".into()
}

fn sc_max_each_post_bytes() -> i32 {
    1_000_000
}

fn sc_min_posts_interval_ms() -> i32 {
    30
}

fn x_padding_bytes_from() -> i32 {
    100
}

fn x_padding_bytes_to() -> i32 {
    1000
}

fn x_padding_key() -> String {
    "x_padding".into()
}

fn x_padding_header() -> String {
    "X-Padding".into()
}

fn query_in_header() -> XHttpPlacement {
    XHttpPlacement::QueryInHeader
}

fn post() -> String {
    "POST".into()
}

fn path_placement() -> XHttpPlacement {
    XHttpPlacement::Path
}

fn body_placement() -> XHttpPlacement {
    XHttpPlacement::Body
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct XHttpConfiguration {
    pub host: String,
    #[serde(default = "root_path")]
    pub path: String,
    #[serde(default)]
    pub mode: XHttpMode,
    #[serde(default)]
    pub headers: OrderedMap,
    #[serde(default, rename = "noGRPCHeader")]
    pub no_grpc_header: bool,
    #[serde(default = "sc_max_each_post_bytes")]
    pub sc_max_each_post_bytes: i32,
    #[serde(default = "sc_min_posts_interval_ms")]
    pub sc_min_posts_interval_ms: i32,
    #[serde(default = "x_padding_bytes_from")]
    pub x_padding_bytes_from: i32,
    #[serde(default = "x_padding_bytes_to")]
    pub x_padding_bytes_to: i32,
    #[serde(default)]
    pub x_padding_obfs_mode: bool,
    #[serde(default = "x_padding_key")]
    pub x_padding_key: String,
    #[serde(default = "x_padding_header")]
    pub x_padding_header: String,
    #[serde(default = "query_in_header")]
    pub x_padding_placement: XHttpPlacement,
    #[serde(default)]
    pub x_padding_method: XHttpPaddingMethod,
    #[serde(default = "post", rename = "uplinkHTTPMethod")]
    pub uplink_http_method: String,
    #[serde(
        default = "path_placement",
        rename = "sessionIDPlacement",
        alias = "sessionPlacement"
    )]
    pub session_placement: XHttpPlacement,
    #[serde(default, rename = "sessionIDKey", alias = "sessionKey")]
    pub session_key: String,
    #[serde(default = "path_placement")]
    pub seq_placement: XHttpPlacement,
    #[serde(default)]
    pub seq_key: String,
    #[serde(default = "body_placement")]
    pub uplink_data_placement: XHttpPlacement,
    #[serde(default)]
    pub uplink_data_key: String,
    #[serde(default)]
    pub uplink_chunk_size: i32,
    #[serde(default, rename = "sessionIDTable", alias = "sessionIdTable")]
    pub session_id_table: String,
    #[serde(default, rename = "sessionIDLengthFrom", alias = "sessionIdLengthFrom")]
    pub session_id_length_from: i32,
    #[serde(default, rename = "sessionIDLengthTo", alias = "sessionIdLengthTo")]
    pub session_id_length_to: i32,
    #[serde(
        default,
        rename = "_downloadSettings",
        alias = "downloadSettings",
        skip_serializing_if = "Option::is_none"
    )]
    pub download_settings: Option<Box<XHttpDownloadSettings>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmux: Option<XHttpXmuxConfiguration>,
}

impl XHttpConfiguration {
    pub fn new(host: impl Into<String>) -> Self {
        Self {
            host: host.into(),
            path: root_path(),
            mode: XHttpMode::Auto,
            headers: OrderedMap::new(),
            no_grpc_header: false,
            sc_max_each_post_bytes: sc_max_each_post_bytes(),
            sc_min_posts_interval_ms: sc_min_posts_interval_ms(),
            x_padding_bytes_from: x_padding_bytes_from(),
            x_padding_bytes_to: x_padding_bytes_to(),
            x_padding_obfs_mode: false,
            x_padding_key: x_padding_key(),
            x_padding_header: x_padding_header(),
            x_padding_placement: XHttpPlacement::QueryInHeader,
            x_padding_method: XHttpPaddingMethod::RepeatX,
            uplink_http_method: post(),
            session_placement: XHttpPlacement::Path,
            session_key: String::new(),
            seq_placement: XHttpPlacement::Path,
            seq_key: String::new(),
            uplink_data_placement: XHttpPlacement::Body,
            uplink_data_key: String::new(),
            uplink_chunk_size: 0,
            session_id_table: String::new(),
            session_id_length_from: 0,
            session_id_length_to: 0,
            download_settings: None,
            xmux: None,
        }
    }

    pub fn effective_xmux(&self) -> XHttpXmuxConfiguration {
        self.xmux
            .filter(XHttpXmuxConfiguration::is_enabled)
            .unwrap_or(XHttpXmuxConfiguration::CONNECTION_SPREAD_DEFAULT)
    }

    pub fn normalized_path(&self) -> String {
        let path_only = self.path.split('?').next().unwrap_or_default();
        let mut path = if path_only.starts_with('/') {
            path_only.to_owned()
        } else {
            format!("/{path_only}")
        };
        let in_path = self.session_placement == XHttpPlacement::Path
            || self.seq_placement == XHttpPlacement::Path;
        if in_path && !path.ends_with('/') {
            path.push('/');
        }
        path
    }

    pub fn normalized_query(&self) -> &str {
        self.path.split_once('?').map_or("", |(_, query)| query)
    }

    pub fn normalized_session_key(&self) -> &str {
        Self::normalized_key(
            &self.session_key,
            self.session_placement,
            "X-Session",
            "x_session",
        )
    }

    pub fn normalized_seq_key(&self) -> &str {
        Self::normalized_key(&self.seq_key, self.seq_placement, "X-Seq", "x_seq")
    }

    fn normalized_key<'a>(
        key: &'a str,
        placement: XHttpPlacement,
        header: &'static str,
        field: &'static str,
    ) -> &'a str {
        if !key.is_empty() {
            return key;
        }
        match placement {
            XHttpPlacement::Header => header,
            XHttpPlacement::Cookie | XHttpPlacement::Query => field,
            XHttpPlacement::Path | XHttpPlacement::QueryInHeader | XHttpPlacement::Body => "",
        }
    }
}
