use serde_json::{Map, Value, json};

use crate::models::{
    RealityConfiguration, TlsConfiguration, TlsFingerprint, XHttpConfiguration,
    XHttpDownloadSettings, XHttpMode, XHttpPaddingMethod, XHttpPlacement, XHttpXmuxConfiguration,
    XHttpXmuxRange,
};
use crate::utilities::{base64, hex};

fn integer(value: &Value) -> Option<i32> {
    let number = value.as_f64()?;
    (number.fract() == 0.0 && (i32::MIN as f64..=i32::MAX as f64).contains(&number))
        .then_some(number as i32)
}

fn range(value: &Value) -> XHttpXmuxRange {
    if value.is_object() {
        let from = integer(&value["from"]).unwrap_or_default();
        let to = integer(&value["to"]).unwrap_or(from);
        return XHttpXmuxRange::new(from, to.max(from));
    }
    let text = value.as_str().unwrap_or_default().trim();
    if let Some((low, high)) = text.split_once('-')
        && let (Ok(from), Ok(to)) = (low.trim().parse::<i32>(), high.trim().parse::<i32>())
    {
        return XHttpXmuxRange::new(from, to.max(from));
    }
    let n = integer(value)
        .or_else(|| text.parse().ok())
        .unwrap_or_default();
    XHttpXmuxRange::new(n, n)
}

fn parse_xmux(value: &Value) -> Option<XHttpXmuxConfiguration> {
    value.as_object()?;
    Some(XHttpXmuxConfiguration {
        max_concurrency: range(&value["maxConcurrency"]),
        max_connections: range(&value["maxConnections"]),
        c_max_reuse_times: range(&value["cMaxReuseTimes"]),
        h_max_request_times: range(&value["hMaxRequestTimes"]),
        h_max_reusable_secs: range(&value["hMaxReusableSecs"]),
        h_keep_alive_period: integer(&value["hKeepAlivePeriod"]).unwrap_or_default(),
    })
}

fn xmux_json(xmux: XHttpXmuxConfiguration) -> Value {
    let mut fields = Map::new();
    for (key, range) in [
        ("maxConcurrency", xmux.max_concurrency),
        ("maxConnections", xmux.max_connections),
        ("cMaxReuseTimes", xmux.c_max_reuse_times),
        ("hMaxRequestTimes", xmux.h_max_request_times),
        ("hMaxReusableSecs", xmux.h_max_reusable_secs),
    ] {
        if !range.is_zero() {
            let value = if range.from == range.to {
                range.from.into()
            } else {
                format!("{}-{}", range.from, range.to).into()
            };
            fields.insert(key.into(), value);
        }
    }
    if xmux.h_keep_alive_period != 0 {
        fields.insert("hKeepAlivePeriod".into(), xmux.h_keep_alive_period.into());
    }
    Value::Object(fields)
}

fn uplink_defaults(placement: XHttpPlacement) -> (&'static str, i32) {
    match placement {
        XHttpPlacement::Header => ("X-Data", 4096),
        XHttpPlacement::Cookie => ("x_data", 3072),
        _ => ("", 0),
    }
}

impl XHttpConfiguration {
    pub fn parse_from_json(
        json: &Value,
        server_address: &str,
        tls_server_name: Option<&str>,
        reality_server_name: Option<&str>,
        download_settings: Option<XHttpDownloadSettings>,
    ) -> Self {
        let string = |key: &str| json[key].as_str();
        let flag = |key: &str| {
            json[key]
                .as_bool()
                .unwrap_or_else(|| integer(&json[key]) == Some(1))
        };
        let upper = |key: &str| integer(&json[key]["to"]).or_else(|| integer(&json[key]));
        let host = string("host")
            .or(tls_server_name)
            .or(reality_server_name)
            .unwrap_or(server_address);
        let defaults = Self::new(host);
        let padding = match json.get("xPaddingBytes").map(range) {
            Some(r) if !r.is_zero() => r,
            Some(_) => {
                XHttpXmuxRange::new(defaults.x_padding_bytes_from, defaults.x_padding_bytes_to)
            }
            None => XHttpXmuxRange::new(
                integer(&json["xPaddingBytesFrom"]).unwrap_or(defaults.x_padding_bytes_from),
                integer(&json["xPaddingBytesTo"]).unwrap_or(defaults.x_padding_bytes_to),
            ),
        };
        let length = range(&json["sessionIDLength"]);
        let placement =
            XHttpPlacement::from_raw(string("uplinkDataPlacement"), XHttpPlacement::Body);
        let (data_key, chunk_size) = uplink_defaults(placement);
        let headers = json["headers"]
            .as_object()
            .and_then(|headers| {
                headers
                    .iter()
                    .map(|(key, value)| Some((key, value.as_str()?)))
                    .collect::<Option<_>>()
            })
            .unwrap_or_default();
        Self {
            host: defaults.host,
            path: string("path").unwrap_or("/").into(),
            mode: XHttpMode::from_raw(string("mode").unwrap_or_default()),
            headers,
            no_grpc_header: flag("noGRPCHeader"),
            sc_max_each_post_bytes: upper("scMaxEachPostBytes")
                .unwrap_or(defaults.sc_max_each_post_bytes),
            sc_min_posts_interval_ms: upper("scMinPostsIntervalMs")
                .unwrap_or(defaults.sc_min_posts_interval_ms),
            x_padding_bytes_from: padding.from,
            x_padding_bytes_to: padding.to,
            x_padding_obfs_mode: flag("xPaddingObfsMode"),
            x_padding_key: string("xPaddingKey")
                .map(String::from)
                .unwrap_or(defaults.x_padding_key),
            x_padding_header: string("xPaddingHeader")
                .map(String::from)
                .unwrap_or(defaults.x_padding_header),
            x_padding_placement: XHttpPlacement::from_raw(
                string("xPaddingPlacement"),
                defaults.x_padding_placement,
            ),
            x_padding_method: XHttpPaddingMethod::from_raw(
                string("xPaddingMethod").unwrap_or_default(),
            ),
            uplink_http_method: string("uplinkHTTPMethod")
                .map(String::from)
                .unwrap_or(defaults.uplink_http_method),
            session_placement: XHttpPlacement::from_raw(
                string("sessionIDPlacement").or_else(|| string("sessionPlacement")),
                XHttpPlacement::Path,
            ),
            session_key: string("sessionIDKey")
                .or_else(|| string("sessionKey"))
                .unwrap_or_default()
                .into(),
            seq_placement: XHttpPlacement::from_raw(string("seqPlacement"), XHttpPlacement::Path),
            seq_key: string("seqKey").unwrap_or_default().into(),
            uplink_data_placement: placement,
            uplink_data_key: string("uplinkDataKey").unwrap_or(data_key).into(),
            uplink_chunk_size: integer(&json["uplinkChunkSize"]).unwrap_or(chunk_size),
            session_id_table: string("sessionIDTable").unwrap_or_default().into(),
            session_id_length_from: length.from,
            session_id_length_to: length.to,
            download_settings: download_settings.map(Box::new),
            xmux: parse_xmux(&json["xmux"]),
        }
    }

    fn advanced_fields(&self, inherited: &Self) -> Map<String, Value> {
        let mut fields = Map::new();
        macro_rules! changed {
            ($name:literal, $field:ident) => {
                if self.$field != inherited.$field {
                    fields.insert($name.into(), json!(self.$field));
                }
            };
        }
        changed!("headers", headers);
        changed!("noGRPCHeader", no_grpc_header);
        changed!("scMaxEachPostBytes", sc_max_each_post_bytes);
        changed!("scMinPostsIntervalMs", sc_min_posts_interval_ms);
        if self.x_padding_bytes_from != inherited.x_padding_bytes_from
            || self.x_padding_bytes_to != inherited.x_padding_bytes_to
        {
            fields.insert(
                "xPaddingBytes".into(),
                json!({"from": self.x_padding_bytes_from, "to": self.x_padding_bytes_to}),
            );
        }
        changed!("xPaddingObfsMode", x_padding_obfs_mode);
        changed!("xPaddingKey", x_padding_key);
        changed!("xPaddingHeader", x_padding_header);
        changed!("xPaddingPlacement", x_padding_placement);
        changed!("xPaddingMethod", x_padding_method);
        changed!("uplinkHTTPMethod", uplink_http_method);
        changed!("sessionIDPlacement", session_placement);
        changed!("sessionIDKey", session_key);
        changed!("seqPlacement", seq_placement);
        changed!("seqKey", seq_key);
        changed!("sessionIDTable", session_id_table);
        if self.session_id_length_from != inherited.session_id_length_from
            || self.session_id_length_to != inherited.session_id_length_to
        {
            fields.insert(
                "sessionIDLength".into(),
                json!({"from": self.session_id_length_from, "to": self.session_id_length_to}),
            );
        }
        changed!("uplinkDataPlacement", uplink_data_placement);
        let (key, size) = uplink_defaults(self.uplink_data_placement);
        let (parent_key, parent_size) = uplink_defaults(inherited.uplink_data_placement);
        let implicit_key = if inherited.uplink_data_key == parent_key {
            key
        } else {
            &inherited.uplink_data_key
        };
        let implicit_size = if inherited.uplink_chunk_size == parent_size {
            size
        } else {
            inherited.uplink_chunk_size
        };
        if self.uplink_data_key != implicit_key {
            fields.insert("uplinkDataKey".into(), json!(self.uplink_data_key));
        }
        if self.uplink_chunk_size != implicit_size {
            fields.insert("uplinkChunkSize".into(), self.uplink_chunk_size.into());
        }
        if let Some(xmux) = self.xmux {
            fields.insert("xmux".into(), xmux_json(xmux));
        }
        fields
    }

    pub(super) fn link_extra(&self) -> Option<String> {
        let mut fields = self.advanced_fields(&Self::new(""));
        if let Some(download) = &self.download_settings {
            fields.insert("downloadSettings".into(), download.link_json(self));
        }
        (!fields.is_empty()).then(|| Value::Object(fields).to_string())
    }
}

fn download_tls(settings: &Value, fallback: &str) -> TlsConfiguration {
    let server_name = settings["serverName"]
        .as_str()
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback);
    let alpn = match &settings["alpn"] {
        Value::Array(list) => list
            .iter()
            .filter_map(Value::as_str)
            .map(String::from)
            .collect::<Vec<_>>(),
        Value::String(list) if !list.is_empty() => list.split(',').map(String::from).collect(),
        _ => Vec::new(),
    };
    let ech_config = settings["ech"]
        .as_str()
        .filter(|s| !s.is_empty())
        .map(String::from);
    TlsConfiguration {
        alpn: (!alpn.is_empty()).then_some(alpn),
        ech_enabled: ech_config.is_some(),
        ech_config,
        ..TlsConfiguration::new(
            server_name,
            TlsFingerprint::from_link_value(settings["fingerprint"].as_str()),
        )
    }
}

fn download_reality(settings: &Value, address: &str) -> Option<RealityConfiguration> {
    let key = settings["publicKey"].as_str()?;
    let public_key = base64::decode_url(key)
        .or_else(|| base64::decode(key))
        .filter(|key| key.len() == 32)?;
    let short_id = hex::decode(settings["shortId"].as_str().unwrap_or_default())
        .filter(|sid| sid.len() <= 8)?;
    Some(RealityConfiguration {
        server_name: settings["serverName"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(address)
            .into(),
        fingerprint: TlsFingerprint::from_link_value(settings["fingerprint"].as_str()),
        public_key,
        short_id,
    })
}

impl XHttpDownloadSettings {
    pub fn parse_from_json(json: &Value, parent_extra: &Value) -> Option<Self> {
        let address = json["address"]
            .as_str()
            .or_else(|| json["server"].as_str())
            .filter(|s| !s.is_empty())?;
        let port = integer(&json["port"])
            .and_then(|n| u16::try_from(n).ok())
            .or_else(|| json["port"].as_str()?.parse().ok())
            .filter(|port| *port != 0)?;
        let mut security = json["security"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("none")
            .to_ascii_lowercase();
        let mut tls = None;
        let mut reality = None;
        match security.as_str() {
            "tls" => tls = Some(download_tls(&json["tlsSettings"], address)),
            "reality" => reality = Some(download_reality(&json["realitySettings"], address)?),
            _ if json.get("security").is_none() => {
                if let Some(name) = ["servername", "serverName", "sni"]
                    .into_iter()
                    .find_map(|key| json[key].as_str().filter(|s| !s.is_empty()))
                {
                    security = "tls".into();
                    tls = Some(download_tls(&Value::Null, name));
                }
            }
            _ => {}
        }
        let mut merged: Map<_, _> = parent_extra
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(key, _)| !matches!(key.as_str(), "xmux" | "downloadSettings"))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        for key in ["host", "path"] {
            if let Some(s) = json[key].as_str().filter(|s| !s.is_empty()) {
                merged.insert(key.into(), s.into());
            }
        }
        if let Some(own) = json["xhttpSettings"]
            .as_object()
            .or_else(|| json["splithttpSettings"].as_object())
        {
            merged.extend(own.clone());
        }
        let xhttp = XHttpConfiguration::parse_from_json(
            &Value::Object(merged),
            address,
            tls.as_ref().map(|t| t.server_name.as_str()),
            reality.as_ref().map(|r| r.server_name.as_str()),
            None,
        );
        Some(Self {
            server_address: address.into(),
            server_port: port,
            security,
            tls,
            reality,
            xhttp,
        })
    }

    fn link_json(&self, parent: &XHttpConfiguration) -> Value {
        let mut settings = self.xhttp.advanced_fields(parent);
        settings.insert("host".into(), json!(self.xhttp.host));
        if self.xhttp.path != "/" {
            settings.insert("path".into(), json!(self.xhttp.path));
        }
        if self.xhttp.mode != XHttpMode::Auto {
            settings.insert("mode".into(), json!(self.xhttp.mode));
        }
        let mut value = json!({
            "address": self.server_address,
            "port": self.server_port,
            "security": self.security,
            "xhttpSettings": settings,
        });
        if let Some(tls) = &self.tls {
            let mut fields =
                json!({ "serverName": tls.server_name, "fingerprint": tls.fingerprint });
            if let Some(alpn) = &tls.alpn {
                fields["alpn"] = json!(alpn);
            }
            if let Some(ech) = tls.ech_query_value() {
                fields["ech"] = ech.into();
            }
            value["tlsSettings"] = fields;
        }
        if let Some(reality) = &self.reality {
            value["realitySettings"] = json!(reality);
        }
        value
    }
}
