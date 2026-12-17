use anywhere_core::models::{
    GenericSecurityLayer, HttpUpgradeConfiguration, Outbound, RealityConfiguration,
    TlsConfiguration, TlsFingerprint, TlsVersion, WebSocketConfiguration, XHttpConfiguration,
    XHttpDownloadSettings, XHttpMode,
};
use anywhere_core::networking::protocols::anytls::AnyTlsConfiguration;
use anywhere_core::networking::protocols::hysteria::{
    HysteriaConfiguration, HysteriaCongestionControl as Congestion, HysteriaObfuscation,
};
use anywhere_core::networking::protocols::nowhere::{
    NowhereConfiguration, NowhereMorphCipher, NowhereMorphGrade, NowhereMorphPrelude,
    NowhereNetwork,
};
use anywhere_core::networking::protocols::rfc::RfcConfiguration;
use anywhere_core::networking::protocols::shadowsocks::ShadowsocksConfiguration;
use anywhere_core::networking::protocols::socks5::Socks5Configuration;
use anywhere_core::networking::protocols::tls::ech;
use anywhere_core::networking::protocols::trojan::TrojanConfiguration;
use anywhere_core::networking::protocols::vless::{
    VlessConfiguration, XraySecurityLayer, XrayTransportLayer, grpc::GrpcConfiguration,
};
use anywhere_core::utilities::{hex, ordered_map::OrderedMap};

use super::{Fields, Invalid, Parsed, Value};
use crate::{ProxyConfiguration, Uuid};

pub(super) fn parse(fields: Fields<'_>) -> Parsed<ProxyConfiguration> {
    let name = fields.required("name")?;
    let protocol = fields.required("protocol")?;
    if protocol == "direct" {
        return Ok(ProxyConfiguration::new(name, "", 0, Outbound::Direct));
    }
    let address = fields.required("server")?.trim();
    let server = address
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(address);
    let port = fields
        .integer("port")?
        .and_then(|v| u16::try_from(v).ok())
        .ok_or(Invalid)?;
    if server.is_empty() || port == 0 {
        return Err(Invalid);
    }
    let outbound = match protocol {
        "nowhere" => Outbound::Nowhere(NowhereConfiguration {
            key: fields.required("key")?.into(),
            network: fields
                .enumeration("network", NowhereNetwork::from_raw)?
                .unwrap_or_default(),
            morph: fields.boolean("morph")?.unwrap_or(true),
            morph_prelude: fields
                .enumeration("morphPrelude", NowhereMorphPrelude::from_raw)?
                .unwrap_or_default(),
            cipher: fields
                .enumeration("cipher", NowhereMorphCipher::from_raw)?
                .unwrap_or(NowhereMorphCipher::DEFAULT),
            grade: fields
                .enumeration("grade", NowhereMorphGrade::from_raw)?
                .unwrap_or(NowhereMorphGrade::DEFAULT),
        }),
        "vless" => {
            let uuid = Uuid::from_vless_string(fields.required("uuid")?).ok_or(Invalid)?;
            let security = match fields.layer("security", "none")? {
                ("none", _) => XraySecurityLayer::None,
                ("tls", layer) => XraySecurityLayer::Tls(parse_tls(layer, server)?),
                ("reality", layer) => XraySecurityLayer::Reality(parse_reality(layer)?),
                _ => return Err(Invalid),
            };
            Outbound::Vless(VlessConfiguration {
                uuid,
                encryption: fields.non_empty("encryption")?.unwrap_or("none").into(),
                flow: fields.non_empty("flow")?.map(str::to_owned),
                transport: parse_transport(fields, server, &security)?,
                security,
            })
        }
        "hysteria" => Outbound::Hysteria(parse_hysteria(fields, server)?),
        "trojan" => Outbound::Trojan(TrojanConfiguration {
            password: fields.required("password")?.into(),
            security_layer: generic_security(fields, server)?,
        }),
        "anytls" => {
            let mut config = AnyTlsConfiguration::new(
                fields.required("password")?,
                generic_security(fields, server)?,
            );
            config.idle_check_interval = fields
                .int("idleCheckInterval")?
                .unwrap_or(config.idle_check_interval);
            config.idle_timeout = fields.int("idleTimeout")?.unwrap_or(config.idle_timeout);
            config.min_idle_session = fields
                .int("minIdleSession")?
                .unwrap_or(config.min_idle_session);
            Outbound::AnyTls(config)
        }
        "shadowsocks" => {
            let config = ShadowsocksConfiguration {
                method: fields.required("method")?.into(),
                password: fields.string("password")?.unwrap_or_default().into(),
            };
            config.cipher().ok_or(Invalid)?;
            Outbound::Shadowsocks(config)
        }
        "socks5" => Outbound::Socks5(Socks5Configuration {
            username: fields.non_empty("username")?.map(str::to_owned),
            password: fields.string("password")?.map(str::to_owned),
        }),
        "rfc" => {
            let username = fields.non_empty("username")?;
            if username.is_some_and(|name| name.contains(':')) {
                return Err(Invalid);
            }
            Outbound::Rfc(RfcConfiguration {
                username: username.map(str::to_owned),
                password: fields.string("password")?.map(str::to_owned),
                security_layer: generic_security(fields, server)?,
            })
        }
        _ => return Err(Invalid),
    };
    Ok(ProxyConfiguration::new(name, server, port, outbound))
}

fn parse_hysteria(fields: Fields<'_>, server: &str) -> Parsed<HysteriaConfiguration> {
    let up = fields.int("upMbps")?;
    let down = fields.int("downMbps")?;
    let congestion = match fields.string("congestion")? {
        Some("brutal") => Congestion::Brutal,
        Some("bbr") => Congestion::Bbr,
        None if up.is_some() || down.is_some() => Congestion::Brutal,
        None => Congestion::Bbr,
        _ => return Err(Invalid),
    };
    let obfs = if let Some(raw) = fields.optional("obfs", Value::object)? {
        let obfs = Fields(raw);
        Some(
            HysteriaObfuscation::make(
                Some(obfs.required("type")?),
                obfs.string("password")?,
                obfs.int("minPacketSize")?,
                obfs.int("maxPacketSize")?,
            )
            .ok_or(Invalid)?,
        )
    } else {
        None
    };
    Ok(HysteriaConfiguration::clamped(
        fields.required("password")?,
        congestion,
        up.unwrap_or(Congestion::UPLOAD_MBPS_DEFAULT),
        down.unwrap_or(Congestion::DOWNLOAD_MBPS_DEFAULT),
        obfs,
        fields.non_empty("sni")?.unwrap_or(server),
    ))
}

fn generic_security(fields: Fields<'_>, server: &str) -> Parsed<GenericSecurityLayer> {
    match fields.layer("security", "tls")? {
        ("none", _) => Ok(GenericSecurityLayer::None),
        ("tls", layer) => Ok(GenericSecurityLayer::Tls(parse_tls(layer, server)?)),
        _ => Err(Invalid),
    }
}

fn fingerprint(fields: Fields<'_>) -> Parsed<TlsFingerprint> {
    let fingerprint = fields
        .enumeration("fingerprint", TlsFingerprint::from_import_value)?
        .unwrap_or(TlsFingerprint::DEFAULT);
    match fingerprint {
        TlsFingerprint::Chrome155
        | TlsFingerprint::Chrome133
        | TlsFingerprint::Chrome120
        | TlsFingerprint::Chrome106
        | TlsFingerprint::Firefox148
        | TlsFingerprint::Firefox120
        | TlsFingerprint::Safari26
        | TlsFingerprint::Edge106
        | TlsFingerprint::Plain => Ok(fingerprint),
        _ => Err(Invalid),
    }
}

fn parse_tls(fields: Fields<'_>, server: &str) -> Parsed<TlsConfiguration> {
    let (ech_enabled, ech_config) = match fields.get("ech") {
        None => (false, None),
        Some(Value::Bool(enabled)) => (*enabled, None),
        Some(Value::String(config)) if ech::resolve_immediate(Some(config)).is_some() => {
            (true, Some(config.clone()))
        }
        _ => return Err(Invalid),
    };
    let alpn = fields.optional("alpn", |v| match v {
        Value::Array(values) => values
            .iter()
            .map(|v| v.string().map(str::to_owned))
            .collect::<Option<Vec<_>>>(),
        _ => None,
    })?;
    Ok(TlsConfiguration {
        server_name: fields.non_empty("sni")?.unwrap_or(server).into(),
        alpn: alpn.filter(|a| !a.is_empty()),
        allow_insecure: fields.boolean("insecure")?.unwrap_or(false),
        fingerprint: fingerprint(fields)?,
        min_version: fields.enumeration("minVersion", TlsVersion::from_url_value)?,
        max_version: fields.enumeration("maxVersion", TlsVersion::from_url_value)?,
        ech_config,
        ech_enabled,
    })
}

fn parse_reality(fields: Fields<'_>) -> Parsed<RealityConfiguration> {
    let public_key = ech::decode_base64(fields.required("publicKey")?)
        .filter(|k| k.len() == 32)
        .ok_or(Invalid)?;
    let short_id = hex::decode(fields.string("shortId")?.unwrap_or_default())
        .filter(|v| v.len() <= 8)
        .ok_or(Invalid)?;
    Ok(RealityConfiguration {
        server_name: fields.required("sni")?.into(),
        public_key,
        short_id,
        fingerprint: fingerprint(fields)?,
    })
}

fn parse_transport(
    proxy: Fields<'_>,
    server: &str,
    security: &XraySecurityLayer,
) -> Parsed<XrayTransportLayer> {
    let (kind, fields) = proxy.layer("transport", "raw")?;
    Ok(match kind {
        "raw" => XrayTransportLayer::Raw,
        "ws" | "httpupgrade" => {
            let host = fields.non_empty("host")?.unwrap_or(server).into();
            let path = fields.non_empty("path")?.unwrap_or("/").into();
            let headers = fields
                .optional("headers", |v| {
                    v.object()?
                        .iter()
                        .map(|(key, value)| Some((key, value.string()?)))
                        .collect::<Option<OrderedMap>>()
                })?
                .unwrap_or_default();
            if kind == "ws" {
                XrayTransportLayer::Ws(WebSocketConfiguration {
                    host,
                    path,
                    headers,
                    max_early_data: fields.int("maxEarlyData")?.unwrap_or_default(),
                    early_data_header_name: fields
                        .non_empty("earlyDataHeaderName")?
                        .unwrap_or("Sec-WebSocket-Protocol")
                        .into(),
                    heartbeat_period: fields
                        .integer("heartbeatPeriod")?
                        .unwrap_or_default()
                        .try_into()
                        .map_err(|_| Invalid)?,
                })
            } else {
                XrayTransportLayer::HttpUpgrade(HttpUpgradeConfiguration {
                    host,
                    path,
                    headers,
                })
            }
        }
        "grpc" => XrayTransportLayer::Grpc(GrpcConfiguration {
            service_name: fields.string("serviceName")?.unwrap_or_default().into(),
            authority: fields.string("authority")?.unwrap_or_default().into(),
            multi_mode: fields.boolean("multiMode")?.unwrap_or(false),
            user_agent: fields.string("userAgent")?.unwrap_or_default().into(),
            initial_windows_size: fields.int("initialWindowsSize")?.unwrap_or_default(),
            idle_timeout: fields.int("idleTimeout")?.unwrap_or_default(),
            health_check_timeout: fields.int("healthCheckTimeout")?.unwrap_or_default(),
            permit_without_stream: fields.boolean("permitWithoutStream")?.unwrap_or(false),
        }),
        "xhttp" => {
            if let Some(mode) = fields.string("mode")?
                && XHttpMode::from_raw(mode).raw() != mode
            {
                return Err(Invalid);
            }
            let mut json = serde_json::to_value(fields.0).map_err(|_| Invalid)?;
            json.as_object_mut().ok_or(Invalid)?.remove("type");
            let download = json.get("downloadSettings").and_then(|settings| {
                let mut parent = json.clone();
                let fields = parent.as_object_mut()?;
                for key in ["host", "path", "mode"] {
                    fields.remove(key);
                }
                XHttpDownloadSettings::parse_from_json(settings, &parent)
            });
            let (tls, reality) = match security {
                XraySecurityLayer::Tls(config) => (Some(config.server_name.as_str()), None),
                XraySecurityLayer::Reality(config) => (None, Some(config.server_name.as_str())),
                XraySecurityLayer::None => (None, None),
            };
            XrayTransportLayer::XHttp(Box::new(XHttpConfiguration::parse_from_json(
                &json, server, tls, reality, download,
            )))
        }
        _ => return Err(Invalid),
    })
}
