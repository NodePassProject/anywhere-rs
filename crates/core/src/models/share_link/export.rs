use super::{LinkResult, valid_host};
use crate::models::{
    GenericSecurityLayer, Outbound, ProxyConfiguration, TlsConfiguration, TlsFingerprint, XHttpMode,
};
use crate::networking::protocols::anytls::AnyTlsConfiguration;
use crate::networking::protocols::hysteria::{HysteriaCongestionControl, HysteriaObfuscation};
use crate::networking::protocols::vless::{
    VlessConfiguration, XraySecurityLayer, XrayTransportLayer,
};
use crate::utilities::{base64, hex};

fn encode(value: &str) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut output = String::with_capacity(value.len());
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(char::from(byte));
        } else {
            output.push('%');
            output.push(char::from(DIGITS[usize::from(byte >> 4)]));
            output.push(char::from(DIGITS[usize::from(byte & 15)]));
        }
    }
    output
}

fn credentials(username: Option<&str>, password: Option<&str>) -> Option<String> {
    match (username, password) {
        (None, None) => None,
        (Some(name), None) => Some(encode(name)),
        (name, Some(password)) => Some(format!(
            "{}:{}",
            encode(name.unwrap_or_default()),
            encode(password)
        )),
    }
}

#[derive(Default)]
struct Query(String);

impl Query {
    fn push(&mut self, key: &str, value: &str) {
        self.0.push(if self.0.is_empty() { '?' } else { '&' });
        self.0.push_str(key);
        self.0.push('=');
        self.0.push_str(&encode(value));
    }

    fn nondefault(&mut self, key: &str, value: &str, default: &str) {
        if value != default {
            self.push(key, value);
        }
    }

    fn number(&mut self, key: &str, value: i32, default: i32) {
        if value != default {
            self.push(key, &value.to_string());
        }
    }

    fn tls(&mut self, host: &str, tls: &TlsConfiguration) {
        self.nondefault("sni", &tls.server_name, host);
        if let Some(alpn) = tls.alpn.as_ref().filter(|list| !list.is_empty()) {
            self.push("alpn", &alpn.join(","));
        }
        self.nondefault("fp", tls.fingerprint.raw(), TlsFingerprint::Plain.raw());
        if let Some(ech) = tls.ech_query_value() {
            self.push("ech", ech);
        } else if tls.ech_is_opportunistic() {
            self.push("ech", "1");
        }
    }

    fn vless(&mut self, host: &str, config: &VlessConfiguration) -> LinkResult<()> {
        self.nondefault("encryption", &config.encryption, "none");
        if let Some(flow) = &config.flow {
            self.push("flow", flow);
        }
        self.push("security", config.security.tag());
        self.nondefault("type", config.transport.tag(), "raw");
        match &config.security {
            XraySecurityLayer::Tls(tls) => {
                self.tls(host, tls);
                if tls.allow_insecure {
                    self.push("allowInsecure", "1");
                }
                if let Some(version) = tls.min_version {
                    self.push("minVersion", version.url_value());
                }
                if let Some(version) = tls.max_version {
                    self.push("maxVersion", version.url_value());
                }
            }
            XraySecurityLayer::Reality(reality) => {
                if reality.server_name.is_empty()
                    || reality.public_key.len() != 32
                    || reality.short_id.len() > 8
                {
                    return Err("invalid Reality configuration");
                }
                self.push("sni", &reality.server_name);
                self.push("pbk", &base64::encode_url(&reality.public_key));
                self.nondefault("sid", &hex::encode(&reality.short_id), "");
                self.nondefault("fp", reality.fingerprint.raw(), TlsFingerprint::Plain.raw());
            }
            XraySecurityLayer::None => {}
        }
        match &config.transport {
            XrayTransportLayer::Raw => {}
            XrayTransportLayer::Ws(ws) => {
                self.nondefault("host", &ws.host, host);
                self.nondefault("path", &ws.path, "/");
                self.number("ed", ws.max_early_data, 0);
            }
            XrayTransportLayer::HttpUpgrade(upgrade) => {
                self.nondefault("host", &upgrade.host, host);
                self.nondefault("path", &upgrade.path, "/");
            }
            XrayTransportLayer::Grpc(grpc) => {
                self.nondefault("serviceName", &grpc.service_name, "");
                self.nondefault("authority", &grpc.authority, "");
                if grpc.multi_mode {
                    self.push("mode", "multi");
                }
                self.nondefault("userAgent", &grpc.user_agent, "");
                self.number("initial_windows_size", grpc.initial_windows_size, 0);
                self.number("idle_timeout", grpc.idle_timeout, 0);
                self.number("health_check_timeout", grpc.health_check_timeout, 0);
                if grpc.permit_without_stream {
                    self.push("permit_without_stream", "true");
                }
            }
            XrayTransportLayer::XHttp(xhttp) => {
                self.nondefault("host", &xhttp.host, config.security.server_name(host));
                self.nondefault("path", &xhttp.path, "/");
                self.nondefault("mode", xhttp.mode.raw(), XHttpMode::Auto.raw());
                if let Some(extra) = xhttp.link_extra() {
                    self.push("extra", &extra);
                }
            }
        }
        Ok(())
    }
}

pub(super) fn configuration(proxy: &ProxyConfiguration) -> LinkResult<String> {
    let host = proxy.server_address.as_str();
    if !proxy.is_direct() && (!valid_host(host) || proxy.server_port == 0) {
        return Err("invalid server endpoint");
    }
    let mut query = Query::default();
    let (scheme, user, path) = match &proxy.outbound {
        Outbound::Direct => return Ok(format!("direct://#{}", encode(&proxy.name))),
        Outbound::Nowhere(config) => {
            if config.key.is_empty() {
                return Err("missing Nowhere key");
            }
            query.push("net", config.network.raw());
            query.push("morph", if config.morph { "1" } else { "0" });
            if config.morph {
                query.push("grade", config.grade.raw());
                query.push("cipher", config.cipher.raw());
            }
            ("nowhere", Some(encode(&config.key)), "")
        }
        Outbound::Vless(config) => {
            query.vless(host, config)?;
            ("vless", Some(config.uuid.lowercase_string()), "/")
        }
        Outbound::Hysteria(config) => {
            if config.password.is_empty() {
                return Err("missing Hysteria password");
            }
            if config.congestion_control == HysteriaCongestionControl::Brutal {
                if !HysteriaCongestionControl::UPLOAD_MBPS_RANGE.contains(&config.upload_mbps)
                    || !HysteriaCongestionControl::DOWNLOAD_MBPS_RANGE
                        .contains(&config.download_mbps)
                {
                    return Err("invalid Hysteria bandwidth");
                }
                query.push("upmbps", &config.upload_mbps.to_string());
                query.push("downmbps", &config.download_mbps.to_string());
            }
            if let Some(obfs) = &config.obfuscation {
                query.push("obfs", obfs.type_tag());
                query.push("obfs-password", obfs.password());
                if let HysteriaObfuscation::Gecko {
                    min_packet_size,
                    max_packet_size,
                    ..
                } = obfs
                {
                    query.push("obfs-min-packet-size", &min_packet_size.to_string());
                    query.push("obfs-max-packet-size", &max_packet_size.to_string());
                }
            }
            query.nondefault("sni", &config.server_name, host);
            ("hysteria2", Some(encode(&config.password)), "/")
        }
        Outbound::Trojan(config) => {
            query.tls(
                host,
                config.tls_configuration().ok_or("Trojan requires TLS")?,
            );
            ("trojan", Some(encode(&config.password)), "")
        }
        Outbound::AnyTls(config) => {
            query.tls(
                host,
                config.tls_configuration().ok_or("AnyTLS requires TLS")?,
            );
            let defaults = AnyTlsConfiguration::new("", GenericSecurityLayer::None);
            query.number(
                "ici",
                config.idle_check_interval,
                defaults.idle_check_interval,
            );
            query.number("it", config.idle_timeout, defaults.idle_timeout);
            query.number("mis", config.min_idle_session, defaults.min_idle_session);
            ("anytls", Some(encode(&config.password)), "")
        }
        Outbound::Shadowsocks(config) => {
            config.cipher().ok_or("unsupported Shadowsocks method")?;
            let user = format!("{}:{}", config.method, config.password);
            let encoded = base64::encode(user.as_bytes());
            ("ss", Some(encoded.trim_end_matches('=').into()), "/")
        }
        Outbound::Socks5(config) => (
            "socks5",
            credentials(config.username.as_deref(), config.password.as_deref()),
            "",
        ),
        Outbound::Rfc(config) => {
            if config
                .username
                .as_ref()
                .is_some_and(|name| name.contains(':'))
            {
                return Err("RFC username may not contain a colon");
            }
            match &config.security_layer {
                GenericSecurityLayer::None => query.push("security", "none"),
                GenericSecurityLayer::Tls(tls) => query.tls(host, tls),
            }
            (
                "rfc",
                credentials(config.username.as_deref(), config.password.as_deref()),
                "",
            )
        }
    };
    let mut link = format!("{scheme}://");
    if let Some(user) = user {
        link.push_str(&user);
        link.push('@');
    }
    if host.contains(':') {
        link.push('[');
        link.push_str(host);
        link.push(']');
    } else {
        link.push_str(host);
    }
    link.push(':');
    link.push_str(&proxy.server_port.to_string());
    link.push_str(path);
    link.push_str(&query.0);
    link.push('#');
    link.push_str(&encode(&proxy.name));
    Ok(link)
}
