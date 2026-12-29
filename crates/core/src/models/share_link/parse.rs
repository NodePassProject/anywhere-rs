use std::collections::HashMap;
use std::ops::RangeInclusive;

use serde_json::Value;

use super::{LinkResult, valid_host};
use crate::models::{
    GenericSecurityLayer, HttpUpgradeConfiguration, Outbound, OutboundProtocol, ProxyConfiguration,
    RealityConfiguration, TlsConfiguration, TlsFingerprint, TlsVersion, WebSocketConfiguration,
    XHttpConfiguration, XHttpDownloadSettings, XHttpMode,
};
use crate::networking::protocols::anytls::AnyTlsConfiguration;
use crate::networking::protocols::hysteria::{
    HysteriaConfiguration, HysteriaCongestionControl as Congestion, HysteriaObfuscation,
};
use crate::networking::protocols::nowhere::{
    NowhereConfiguration, NowhereMorphCipher, NowhereMorphGrade, NowhereNetwork,
};
use crate::networking::protocols::rfc::RfcConfiguration;
use crate::networking::protocols::shadowsocks::ShadowsocksConfiguration;
use crate::networking::protocols::socks5::Socks5Configuration;
use crate::networking::protocols::tls::ech::ech_settings;
use crate::networking::protocols::trojan::TrojanConfiguration;
use crate::networking::protocols::vless::grpc::GrpcConfiguration;
use crate::networking::protocols::vless::{
    VlessConfiguration, XraySecurityLayer, XrayTransportLayer,
};
use crate::utilities::uuid::Uuid;
use crate::utilities::{base64, hex};

fn decode(value: &str) -> LinkResult<String> {
    let mut input = value.bytes();
    let mut output = Vec::with_capacity(value.len());
    while let Some(byte) = input.next() {
        if byte == b'%' {
            let mut digit = || {
                input
                    .next()
                    .and_then(|b| char::from(b).to_digit(16))
                    .ok_or("invalid percent encoding")
            };
            output.push((digit()? * 16 + digit()?) as u8);
        } else {
            output.push(byte);
        }
    }
    String::from_utf8(output).map_err(|_| "invalid UTF-8 encoding")
}

fn base64_text(text: &str) -> LinkResult<String> {
    let text = decode(text)?;
    if text.bytes().any(|byte| byte.is_ascii_whitespace())
        || (text.ends_with('=') && (!text.len().is_multiple_of(4) || text.ends_with("===")))
    {
        return Err("invalid base64 encoding");
    }
    base64::decode_url(&text)
        .or_else(|| base64::decode(&text))
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .ok_or("invalid base64 encoding")
}

fn fragment(body: &str) -> LinkResult<(&str, Option<String>)> {
    match body.rsplit_once('#') {
        Some((body, name)) => Ok((body, Some(decode(name)?))),
        None => Ok((body, None)),
    }
}

fn endpoint(server: &str, default_port: Option<u16>) -> LinkResult<(String, u16)> {
    let server = decode(server)?;
    let (host, raw_port) = if let Some(rest) = server.strip_prefix('[') {
        let (host, suffix) = rest.split_once(']').ok_or("missing IPv6 closing bracket")?;
        if !host.contains(':') {
            return Err("brackets require an IPv6 address");
        }
        let port = if suffix.is_empty() {
            None
        } else {
            Some(suffix.strip_prefix(':').ok_or("invalid IPv6 endpoint")?)
        };
        (host, port)
    } else {
        server
            .rsplit_once(':')
            .map_or((server.as_str(), None), |(host, port)| (host, Some(port)))
    };
    if !valid_host(host) {
        return Err("invalid server host");
    }
    let port = match raw_port {
        Some(value) if value.bytes().all(|b| b.is_ascii_digit()) => value.parse::<u16>().ok(),
        Some(_) => None,
        None => default_port,
    }
    .filter(|port| *port != 0)
    .ok_or("missing or invalid server port")?;
    Ok((host.into(), port))
}

struct Query<'a>(HashMap<&'a str, String>);

impl<'a> Query<'a> {
    fn parse(raw: &'a str, nowhere: bool) -> LinkResult<Self> {
        let mut fields = HashMap::new();
        for part in raw.split('&') {
            let pair = part.split_once('=');
            if nowhere {
                let key = pair.map_or(part, |(key, _)| key);
                if !matches!(key, "net" | "morph" | "grade" | "cipher") || fields.contains_key(key)
                {
                    continue;
                }
                if pair.is_none() {
                    return Err("missing Nowhere parameter value");
                }
            }
            if let Some((key, value)) = pair {
                fields.insert(key, decode(value)?);
            }
        }
        Ok(Self(fields))
    }

    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(String::as_str)
    }

    fn nonempty(&self, key: &str) -> Option<&str> {
        self.get(key).filter(|v| !v.is_empty())
    }

    fn number(&self, key: &str) -> Option<i32> {
        self.get(key)?.parse().ok()
    }

    fn tls(&self, host: &str, vless: bool) -> TlsConfiguration {
        let server_name = if vless {
            self.get("sni")
        } else {
            self.nonempty("sni").or_else(|| self.nonempty("peer"))
        }
        .unwrap_or(host);
        let alpn: Vec<_> = self
            .get("alpn")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .collect();
        let (ech_config, ech_enabled) = ech_settings(self.get("ech"));
        let mut tls = TlsConfiguration {
            alpn: (!alpn.is_empty()).then_some(alpn),
            ech_config,
            ech_enabled,
            ..TlsConfiguration::new(server_name, TlsFingerprint::from_link_value(self.get("fp")))
        };
        if vless {
            tls.allow_insecure = matches!(self.get("allowInsecure"), Some("true" | "1"));
            tls.min_version = self.get("minVersion").and_then(TlsVersion::from_url_value);
            tls.max_version = self.get("maxVersion").and_then(TlsVersion::from_url_value);
        }
        tls
    }

    fn nowhere(&self, user: &str) -> LinkResult<NowhereConfiguration> {
        if user.contains(':') {
            return Err("invalid Nowhere key encoding");
        }
        let mut config = NowhereConfiguration::new(decode(user)?).ok_or("missing Nowhere key")?;
        if let Some(net) = self.get("net") {
            config.network = NowhereNetwork::from_raw(net).ok_or("invalid Nowhere network")?;
        }
        config.morph = match self.get("morph") {
            None | Some("1") => true,
            Some("0") => false,
            _ => return Err("invalid Nowhere morph"),
        };
        if let Some(cipher) = self.get("cipher") {
            config.cipher = NowhereMorphCipher::from_raw(cipher).ok_or("invalid Nowhere cipher")?;
        }
        if let Some(grade) = self.get("grade") {
            config.grade = NowhereMorphGrade::from_raw(grade).ok_or("invalid Nowhere grade")?;
        }
        Ok(config)
    }

    fn hysteria(&self, user: &str, host: &str) -> LinkResult<HysteriaConfiguration> {
        let password = decode(user)?;
        if password.is_empty() {
            return Err("missing Hysteria password");
        }
        let obfuscation = self
            .nonempty("obfs")
            .map(|kind| {
                HysteriaObfuscation::make(
                    Some(kind),
                    self.get("obfs-password"),
                    self.number("obfs-min-packet-size"),
                    self.number("obfs-max-packet-size"),
                )
                .ok_or("unsupported Hysteria obfuscation")
            })
            .transpose()?;
        let bandwidth = |key, default, range: RangeInclusive<i32>| match self.get(key) {
            None => Ok(default),
            Some(_) => self
                .number(key)
                .filter(|n| range.contains(n))
                .ok_or("invalid Hysteria bandwidth"),
        };
        let control = if self.get("upmbps").is_some() || self.get("downmbps").is_some() {
            Congestion::Brutal
        } else {
            Congestion::Bbr
        };
        Ok(HysteriaConfiguration::clamped(
            password,
            control,
            bandwidth(
                "upmbps",
                Congestion::UPLOAD_MBPS_DEFAULT,
                Congestion::UPLOAD_MBPS_RANGE,
            )?,
            bandwidth(
                "downmbps",
                Congestion::DOWNLOAD_MBPS_DEFAULT,
                Congestion::DOWNLOAD_MBPS_RANGE,
            )?,
            obfuscation,
            self.nonempty("sni").unwrap_or(host),
        ))
    }

    fn reality(&self) -> LinkResult<RealityConfiguration> {
        let server_name = self.nonempty("sni").ok_or("missing Reality server name")?;
        let key = self.nonempty("pbk").ok_or("missing Reality public key")?;
        let public_key = base64::decode_url(key)
            .filter(|bytes| {
                bytes.len() == 32
                    && key.len() <= 44
                    && base64::encode_url(bytes) == key.trim_end_matches('=')
            })
            .ok_or("invalid Reality public key")?;
        let sid = self.get("sid").unwrap_or_default();
        if sid.len() > 16 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid Reality short ID");
        }
        Ok(RealityConfiguration {
            server_name: server_name.into(),
            public_key,
            short_id: hex::decode(sid).ok_or("invalid Reality short ID")?,
            fingerprint: TlsFingerprint::from_link_value(self.get("fp")),
        })
    }

    fn vless(&self, user: &str, host: &str) -> LinkResult<VlessConfiguration> {
        let uuid = Uuid::parse(user).ok_or("invalid VLESS UUID")?;
        let security = match self.get("security") {
            Some("tls") => XraySecurityLayer::Tls(self.tls(host, true)),
            Some("reality") => XraySecurityLayer::Reality(self.reality()?),
            None | Some("" | "none") => XraySecurityLayer::None,
            Some(_) => return Err("unsupported VLESS security layer"),
        };
        let path = || {
            let path = self.get("path").unwrap_or("/");
            if path.starts_with("%2F") || path.starts_with("%2f") {
                decode(path).unwrap_or_else(|_| path.into())
            } else {
                path.into()
            }
        };
        let transport_host = self.get("host").unwrap_or(host);
        let transport = match self.get("type") {
            Some("ws") => XrayTransportLayer::Ws(WebSocketConfiguration {
                path: path(),
                max_early_data: self.number("ed").unwrap_or_default(),
                ..WebSocketConfiguration::new(transport_host)
            }),
            Some("httpupgrade") => {
                let mut path = path();
                if !path.starts_with('/') {
                    path.insert(0, '/');
                }
                XrayTransportLayer::HttpUpgrade(HttpUpgradeConfiguration {
                    path,
                    ..HttpUpgradeConfiguration::new(transport_host)
                })
            }
            Some("grpc") => XrayTransportLayer::Grpc(GrpcConfiguration {
                service_name: self.get("serviceName").unwrap_or_default().into(),
                authority: self.get("authority").unwrap_or_default().into(),
                multi_mode: self
                    .get("mode")
                    .is_some_and(|v| v.eq_ignore_ascii_case("multi")),
                user_agent: self.get("userAgent").unwrap_or_default().into(),
                initial_windows_size: self.number("initial_windows_size").unwrap_or_default(),
                idle_timeout: self.number("idle_timeout").unwrap_or_default(),
                health_check_timeout: self.number("health_check_timeout").unwrap_or_default(),
                permit_without_stream: self
                    .get("permit_without_stream")
                    .is_some_and(|v| !matches!(v, "false" | "0")),
            }),
            Some("xhttp") => {
                let extra: Value = self
                    .nonempty("extra")
                    .and_then(|s| {
                        serde_json::from_str(s)
                            .ok()
                            .or_else(|| serde_json::from_str(&decode(s).ok()?).ok())
                    })
                    .unwrap_or_default();
                let download =
                    XHttpDownloadSettings::parse_from_json(&extra["downloadSettings"], &extra);
                let mut xhttp =
                    XHttpConfiguration::parse_from_json(&extra, host, None, None, download);
                xhttp.host = self
                    .get("host")
                    .unwrap_or_else(|| security.server_name(host))
                    .into();
                xhttp.path = path();
                xhttp.mode = XHttpMode::from_raw(self.get("mode").unwrap_or_default());
                XrayTransportLayer::XHttp(Box::new(xhttp))
            }
            None | Some("" | "raw" | "tcp") => XrayTransportLayer::Raw,
            Some(_) => return Err("unsupported VLESS transport"),
        };
        Ok(VlessConfiguration {
            uuid,
            security,
            transport,
            encryption: self.get("encryption").unwrap_or("none").into(),
            flow: self.get("flow").map(String::from),
        })
    }
}

fn credentials(user: Option<&str>, rfc: bool) -> LinkResult<(Option<String>, Option<String>)> {
    let Some(user) = user else {
        return Ok((None, None));
    };
    let (name, password) = match user.split_once(':') {
        Some((name, password)) => (decode(name)?, Some(decode(password)?)),
        None => (decode(user)?, None),
    };
    if rfc {
        if name.contains(':') {
            return Err("RFC username may not contain a colon");
        }
        if name.is_empty() && password.as_deref().unwrap_or_default().is_empty() {
            return Ok((None, None));
        }
    }
    Ok((Some(name), password))
}

fn shadowsocks(body: &str, name: String) -> LinkResult<ProxyConfiguration> {
    let authority = body
        .split_once('?')
        .map_or(body, |(authority, _)| authority);
    let decoded;
    let (method, password, server) = if let Some((user, server)) = authority.rsplit_once('@') {
        let (method, password) = if let Some((method, password)) = user.split_once(':') {
            (method, decode(password)?)
        } else {
            let user = decode(user)?;
            decoded = if user.contains(':') {
                user
            } else {
                base64_text(&user)?
            };
            let (method, password) = decoded
                .split_once(':')
                .ok_or("invalid Shadowsocks credentials")?;
            (method, password.to_owned())
        };
        (
            method,
            password,
            server.split_once('/').map_or(server, |(s, _)| s),
        )
    } else {
        decoded = base64_text(authority)?;
        let (user, server) = decoded
            .rsplit_once('@')
            .ok_or("missing Shadowsocks endpoint")?;
        let (method, password) = user
            .split_once(':')
            .ok_or("invalid Shadowsocks credentials")?;
        (method, password.to_owned(), server)
    };
    let (host, port) = endpoint(server, None)?;
    let config = ShadowsocksConfiguration {
        method: method.into(),
        password,
    };
    config.cipher().ok_or("unsupported Shadowsocks method")?;
    Ok(ProxyConfiguration::new(
        name,
        host,
        port,
        Outbound::Shadowsocks(config),
    ))
}

pub(super) fn configuration(
    protocol: OutboundProtocol,
    body: &str,
    default_port: Option<u16>,
) -> LinkResult<ProxyConfiguration> {
    use OutboundProtocol as Protocol;

    let (mut body, mut name) = fragment(body)?;
    let decoded;
    if protocol == Protocol::Vless && !body.contains('@') {
        decoded = base64_text(body)?;
        let (inner, inner_name) = fragment(&decoded)?;
        body = inner;
        name = name.or(inner_name);
    }
    let name = name.unwrap_or_else(|| {
        match protocol {
            Protocol::Nowhere => "Nowhere",
            Protocol::Direct => "Direct",
            _ => "Untitled",
        }
        .into()
    });
    if protocol == Protocol::Direct {
        return Ok(ProxyConfiguration::new(name, "", 0, Outbound::Direct));
    }
    if protocol == Protocol::Shadowsocks {
        return shadowsocks(body, name);
    }
    let (authority, raw_query) = body.split_once('?').unwrap_or((body, ""));
    if default_port.is_some()
        && authority
            .strip_suffix('/')
            .unwrap_or(authority)
            .contains('/')
    {
        return Err("HTTP proxy URL may not carry a path");
    }
    let (user, server) = match authority.rsplit_once('@') {
        Some((user, server)) => (Some(user), server),
        None if matches!(protocol, Protocol::Socks5 | Protocol::Rfc) => (None, authority),
        None => return Err("missing credentials separator"),
    };
    let server = match server.split_once('/') {
        Some(_) if protocol == Protocol::Nowhere => return Err("invalid Nowhere endpoint"),
        Some((server, _)) => server,
        None => server,
    };
    let (host, port) = endpoint(server, default_port)?;
    let query = Query::parse(raw_query, protocol == Protocol::Nowhere)?;
    let secret = user.unwrap_or_default();
    let tls = || GenericSecurityLayer::Tls(query.tls(&host, false));
    let outbound = match protocol {
        Protocol::Nowhere => Outbound::Nowhere(query.nowhere(secret)?),
        Protocol::Vless => Outbound::Vless(query.vless(secret, &host)?),
        Protocol::Hysteria => Outbound::Hysteria(query.hysteria(secret, &host)?),
        Protocol::Trojan => Outbound::Trojan(TrojanConfiguration {
            password: decode(secret)?,
            security_layer: tls(),
        }),
        Protocol::AnyTls => {
            let mut config = AnyTlsConfiguration::new(decode(secret)?, tls());
            config.idle_check_interval = query.number("ici").unwrap_or(config.idle_check_interval);
            config.idle_timeout = query.number("it").unwrap_or(config.idle_timeout);
            config.min_idle_session = query.number("mis").unwrap_or(config.min_idle_session);
            Outbound::AnyTls(config)
        }
        Protocol::Socks5 => {
            let (username, password) = credentials(user, false)?;
            Outbound::Socks5(Socks5Configuration { username, password })
        }
        Protocol::Rfc => {
            let (username, password) = credentials(user, true)?;
            let secure =
                default_port.map_or(query.get("security") != Some("none"), |port| port == 443);
            let security_layer = if secure {
                tls()
            } else {
                GenericSecurityLayer::None
            };
            Outbound::Rfc(RfcConfiguration {
                username,
                password,
                security_layer,
            })
        }
        Protocol::Direct | Protocol::Shadowsocks => unreachable!(),
    };
    Ok(ProxyConfiguration::new(name, host, port, outbound))
}
