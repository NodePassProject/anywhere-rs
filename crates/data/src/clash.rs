use anywhere_core::models::{
    GenericSecurityLayer, HttpUpgradeConfiguration, Outbound, RealityConfiguration,
    TlsConfiguration, TlsFingerprint, WebSocketConfiguration,
};
use anywhere_core::networking::protocols::anytls::AnyTlsConfiguration;
use anywhere_core::networking::protocols::hysteria::{
    HysteriaConfiguration, HysteriaCongestionControl as Congestion, HysteriaObfuscation,
};
use anywhere_core::networking::protocols::rfc::RfcConfiguration;
use anywhere_core::networking::protocols::shadowsocks::ShadowsocksConfiguration;
use anywhere_core::networking::protocols::socks5::Socks5Configuration;
use anywhere_core::networking::protocols::tls::ech;
use anywhere_core::networking::protocols::trojan::TrojanConfiguration;
use anywhere_core::networking::protocols::vless::{
    VlessConfiguration, XraySecurityLayer, XrayTransportLayer,
};
use anywhere_core::utilities::{hex, ordered_map::OrderedMap};
use saphyr::{Yaml, YamlLoader};
use saphyr_parser::{Event, Parser, ScalarStyle, SpannedEventReceiver};

use crate::{ImportError, ProxyConfiguration, SubscriptionDocument, Uuid};

pub fn parse(text: &str) -> Result<SubscriptionDocument, ImportError> {
    let mut loader = YamlLoader::<Yaml>::default();
    let mut depth = 0;
    for event in Parser::new_from_str(text) {
        let (mut event, span) = event.map_err(|e| ImportError::InvalidYaml(e.to_string()))?;
        match &mut event {
            Event::MappingStart(..) | Event::SequenceStart(..) => {
                depth += 1;
                if depth > 64 {
                    return Err(ImportError::InvalidYaml("nesting limit exceeded".into()));
                }
            }
            Event::MappingEnd | Event::SequenceEnd => depth -= 1,
            Event::Scalar(_, style, _, tag) => {
                *style = ScalarStyle::DoubleQuoted;
                *tag = None;
            }
            _ => {}
        }
        loader.on_event(event, span);
        if let Some(error) = loader.error() {
            return Err(ImportError::InvalidYaml(error.to_string()));
        }
    }
    let documents = loader.into_documents();
    let [root] = documents.as_slice() else {
        return Err(ImportError::InvalidYaml("expected one document".into()));
    };
    if !root.is_mapping() {
        return Err(ImportError::InvalidYaml("root is not a mapping".into()));
    }
    let proxies = root
        .as_mapping_get("proxies")
        .and_then(Yaml::as_sequence)
        .ok_or(ImportError::MissingProxies)?;
    let configurations: Vec<_> = proxies
        .iter()
        .filter_map(|proxy| Node(proxy).parse())
        .collect();
    Ok(SubscriptionDocument {
        skipped_count: proxies.len() - configurations.len(),
        configurations,
        ..SubscriptionDocument::default()
    })
}

#[derive(Clone, Copy)]
struct Node<'a>(&'a Yaml<'a>);

impl<'a> Node<'a> {
    fn option(self, key: &str) -> Option<Self> {
        self.0
            .as_mapping_get(key)
            .filter(|v| v.is_mapping())
            .map(Self)
    }

    fn string(self, key: &str) -> Option<&'a str> {
        self.0
            .as_mapping_get(key)?
            .as_str()
            .filter(|s| !s.is_empty())
    }

    fn integer(self, key: &str) -> Option<i32> {
        self.string(key)?.parse().ok()
    }

    fn enabled(self, key: &str) -> bool {
        self.string(key).is_some_and(|s| {
            s.eq_ignore_ascii_case("yes") || s.eq_ignore_ascii_case("true") || s == "1"
        })
    }

    fn parse(self) -> Option<ProxyConfiguration> {
        let name = self.string("name")?;
        let kind = self.string("type")?;
        if kind == "direct" {
            return Some(ProxyConfiguration::new(name, "", 0, Outbound::Direct));
        }
        let server = self.string("server")?;
        let port = self
            .string("port")?
            .parse::<u16>()
            .ok()
            .filter(|p| *p > 0)?;
        let network = self.string("network");
        let outbound = match kind {
            "vless" => Outbound::Vless(self.vless(server)?),
            "hysteria2" => Outbound::Hysteria(self.hysteria(server)?),
            "trojan" => {
                if network.unwrap_or("tcp") != "tcp"
                    || self.option("reality-opts").is_some()
                    || self.option("grpc-opts").is_some()
                    || self.option("ss-opts").is_some_and(|o| o.enabled("enabled"))
                {
                    return None;
                }
                Outbound::Trojan(TrojanConfiguration {
                    password: self.string("password")?.into(),
                    security_layer: GenericSecurityLayer::Tls(self.tls(server)),
                })
            }
            "anytls" => {
                let mut config = AnyTlsConfiguration::new(
                    self.string("password").unwrap_or_default(),
                    GenericSecurityLayer::Tls(self.tls(server)),
                );
                config.idle_check_interval = self
                    .integer("idle-session-check-interval")
                    .unwrap_or(config.idle_check_interval);
                config.idle_timeout = self
                    .integer("idle-session-timeout")
                    .unwrap_or(config.idle_timeout);
                config.min_idle_session = self
                    .integer("min-idle-session")
                    .unwrap_or(config.min_idle_session);
                Outbound::AnyTls(config)
            }
            "ss" => {
                if network
                    .or_else(|| self.string("plugin-opts-network"))
                    .unwrap_or("tcp")
                    != "tcp"
                    || self.enabled("tls")
                    || self.string("plugin").is_some()
                {
                    return None;
                }
                let config = ShadowsocksConfiguration {
                    password: self.string("password")?.into(),
                    method: self.string("cipher")?.into(),
                };
                config.cipher()?;
                Outbound::Shadowsocks(config)
            }
            "socks5" | "socks" if !self.enabled("tls") => Outbound::Socks5(Socks5Configuration {
                username: self
                    .string("username")
                    .or_else(|| self.string("user"))
                    .map(str::to_owned),
                password: self
                    .string("password")
                    .or_else(|| self.string("pass"))
                    .map(str::to_owned),
            }),
            "http" => {
                let username = self.string("username");
                if username.is_some_and(|u| u.contains(':')) {
                    return None;
                }
                Outbound::Rfc(RfcConfiguration {
                    username: username.map(str::to_owned),
                    password: self.string("password").map(str::to_owned),
                    security_layer: if self.enabled("tls") {
                        GenericSecurityLayer::Tls(self.tls(server))
                    } else {
                        GenericSecurityLayer::None
                    },
                })
            }
            _ => return None,
        };
        Some(ProxyConfiguration::new(name, server, port, outbound))
    }

    fn tls(self, server: &str) -> TlsConfiguration {
        let name = self
            .string("servername")
            .or_else(|| self.string("sni"))
            .unwrap_or(server);
        let mut tls = TlsConfiguration::new(name);
        tls.fingerprint = match self.string("client-fingerprint") {
            Some(v) if v.eq_ignore_ascii_case("ios") => TlsFingerprint::Chrome120,
            Some(v) if v.eq_ignore_ascii_case("random") => TlsFingerprint::DEFAULT,
            value => TlsFingerprint::from_link_value(value),
        };
        if let Some(list) = self.0.as_mapping_get("alpn").and_then(Yaml::as_sequence) {
            let alpn: Vec<_> = list
                .iter()
                .filter_map(Yaml::as_str)
                .map(str::to_owned)
                .collect();
            tls.alpn = (!alpn.is_empty()).then_some(alpn);
        }
        if let Some(ech) = self.option("ech-opts")
            && ech.enabled("enable")
        {
            tls.ech_enabled = true;
            tls.ech_config = ech.string("config").map(str::to_owned);
        }
        tls
    }

    fn vless(self, server: &str) -> Option<VlessConfiguration> {
        let uuid = Uuid::from_vless_string(self.string("uuid")?)?;
        let transport = match self.string("network") {
            Some("h2" | "grpc") => return None,
            Some("ws") => self.websocket(server),
            _ => XrayTransportLayer::Raw,
        };
        let security = if let Some(reality) = self.option("reality-opts") {
            let public_key =
                ech::decode_base64(reality.string("public-key")?).filter(|pk| pk.len() == 32)?;
            let tls = self.tls(server);
            XraySecurityLayer::Reality(RealityConfiguration {
                server_name: tls.server_name,
                public_key,
                short_id: reality
                    .string("short-id")
                    .and_then(hex::decode)
                    .unwrap_or_default(),
                fingerprint: tls.fingerprint,
            })
        } else if self.enabled("tls") {
            let mut tls = self.tls(server);
            tls.allow_insecure = self.enabled("skip-cert-verify");
            XraySecurityLayer::Tls(tls)
        } else {
            XraySecurityLayer::None
        };
        Some(VlessConfiguration {
            uuid,
            transport,
            security,
            encryption: self.string("encryption").unwrap_or("none").into(),
            flow: self.string("flow").map(str::to_owned),
        })
    }

    fn websocket(self, server: &str) -> XrayTransportLayer {
        let Some(ws) = self.option("ws-opts") else {
            return XrayTransportLayer::Ws(WebSocketConfiguration::new(server));
        };
        let mut headers = OrderedMap::new();
        if let Some(map) = ws.0.as_mapping_get("headers").and_then(Yaml::as_mapping) {
            for (key, value) in map {
                if let (Some(key), Some(value)) = (key.as_str(), value.as_str()) {
                    headers.insert(key, value);
                }
            }
        }
        let host = headers.get("Host").unwrap_or(server).to_owned();
        let path = ws.string("path").unwrap_or("/").to_owned();
        if ws.enabled("v2ray-http-upgrade") {
            XrayTransportLayer::HttpUpgrade(HttpUpgradeConfiguration {
                host,
                path,
                headers,
            })
        } else {
            XrayTransportLayer::Ws(WebSocketConfiguration {
                host,
                path,
                headers,
                max_early_data: ws.integer("max-early-data").unwrap_or_default(),
                early_data_header_name: ws
                    .string("early-data-header-name")
                    .unwrap_or("Sec-WebSocket-Protocol")
                    .into(),
                heartbeat_period: 0,
            })
        }
    }

    fn hysteria(self, server: &str) -> Option<HysteriaConfiguration> {
        let obfs = if let Some(kind) = self.string("obfs") {
            Some(HysteriaObfuscation::make(
                Some(kind),
                self.string("obfs-password")
                    .or_else(|| self.string("obfs_password")),
                self.integer("obfs-min-packet-size")
                    .or_else(|| self.integer("obfs_min_packet_size")),
                self.integer("obfs-max-packet-size")
                    .or_else(|| self.integer("obfs_max_packet_size")),
            )?)
        } else {
            None
        };
        let up = self.string("up");
        let down = self.string("down");
        let mbps = |value: &str| value.split_whitespace().next()?.parse::<i32>().ok();
        let congestion = if up.is_some() || down.is_some() {
            Congestion::Brutal
        } else {
            Congestion::Bbr
        };
        Some(HysteriaConfiguration::clamped(
            self.string("password").unwrap_or_default(),
            congestion,
            up.and_then(mbps).unwrap_or(Congestion::UPLOAD_MBPS_DEFAULT),
            down.and_then(mbps)
                .unwrap_or(Congestion::DOWNLOAD_MBPS_DEFAULT),
            obfs,
            self.string("sni")
                .or_else(|| self.string("servername"))
                .unwrap_or(server),
        ))
    }
}
