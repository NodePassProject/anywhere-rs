mod proxy;
mod value;

use std::collections::HashSet;

use anywhere_core::networking::dns::DnsUpstream;
use anywhere_core::settings::{DnsMode, ProxyDns};

use crate::models::decode_icon;
use crate::subscription::epoch_seconds;
use crate::{ImportError, ProxyConfiguration, SubscriptionDocument, SubscriptionMetadata, Uuid};
use value::{Object, Value};

pub const VERSION: i64 = 1;
pub const FORMAT_HEADER_VALUE: &str = "ajson/1";
pub const FILE_NAMESPACE: Uuid = Uuid::from_bytes([
    0xf1, 0xc6, 0x91, 0x33, 0x42, 0xaf, 0x48, 0x91, 0xac, 0xb0, 0xed, 0x5f, 0x50, 0x04, 0x81, 0x7a,
]);

pub fn looks_like_document(mut text: &str) -> bool {
    loop {
        text = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
        if let Some(rest) = text.strip_prefix("//") {
            let Some((_, next)) = rest.split_once([
                '\n', '\r', '\u{b}', '\u{c}', '\u{85}', '\u{2028}', '\u{2029}',
            ]) else {
                return false;
            };
            text = next;
        } else if let Some(rest) = text.strip_prefix("/*") {
            let Some((_, next)) = rest.split_once("*/") else {
                return false;
            };
            text = next;
        } else {
            return text.starts_with('{');
        }
    }
}

pub fn parse(text: &str) -> Result<SubscriptionDocument, ImportError> {
    let root: Value =
        json5::from_str(text).map_err(|e| ImportError::InvalidAjson(e.to_string()))?;
    let root = root
        .object()
        .ok_or_else(|| ImportError::InvalidAjson("root is not an object".into()))?;
    let version = root
        .get("anywhere")
        .and_then(Value::integer)
        .ok_or_else(|| ImportError::InvalidAjson("missing 'anywhere' version".into()))?;
    if !(1..=VERSION).contains(&version) {
        return Err(ImportError::UnsupportedVersion(version));
    }
    let Some(Value::Array(entries)) = root.get("proxies") else {
        return Err(ImportError::MissingProxies);
    };
    let templates = root.get("templates").and_then(Value::object);
    let usage = |key: &str| root.get("usage")?.object()?.get(key)?.integer();
    let icon = |key: &str| decode_icon(root.get("icon")?.object()?.get(key)?.string()?);
    let mut result = SubscriptionDocument {
        name: root
            .get("name")
            .and_then(Value::string)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned),
        metadata: SubscriptionMetadata {
            upload: usage("upload"),
            download: usage("download"),
            total: usage("total"),
            expire: usage("expire").map(|n| epoch_seconds(n as f64)),
            icon_light: icon("light"),
            icon_dark: icon("dark"),
        },
        proxy_dns: parse_proxy_dns(Fields(root)).ok().flatten(),
        ..SubscriptionDocument::default()
    };
    let mut seen = HashSet::new();
    for entry in entries {
        let Ok((config, key)) = parse_entry(entry, templates) else {
            continue;
        };
        if let Some(key) = key {
            if !seen.insert(key) {
                continue;
            }
            result.stable_keys.insert(config.id, key.into());
        }
        result.configurations.push(config);
    }
    result.skipped_count = entries.len() - result.configurations.len();
    Ok(result)
}

fn parse_proxy_dns(root: Fields) -> Parsed<Option<ProxyDns>> {
    if root.get("dns").is_none() {
        return Ok(None);
    }
    let (kind, fields) = root.layer("dns", "")?;
    let server = || fields.required("server").map(str::trim);
    Ok(Some(match kind {
        "system" => ProxyDns::default(),
        "udp" => ProxyDns {
            mode: DnsMode::Udp,
            udp_server: server()
                .ok()
                .filter(|server| DnsUpstream::parse_udp(server).is_some())
                .ok_or(Invalid)?
                .into(),
            ..ProxyDns::default()
        },
        "doh" => ProxyDns {
            mode: DnsMode::Doh,
            doh_url: server()
                .ok()
                .filter(|server| DnsUpstream::parse_doh(server).is_some())
                .ok_or(Invalid)?
                .into(),
            ..ProxyDns::default()
        },
        _ => return Err(Invalid),
    }))
}

fn parse_entry<'a>(
    entry: &'a Value,
    templates: Option<&Object>,
) -> Parsed<(ProxyConfiguration, Option<&'a str>)> {
    let parse_link =
        |link: &str| ProxyConfiguration::from_subscription_entry(link.trim()).map_err(|_| Invalid);
    if let Some(link) = entry.string() {
        return Ok((parse_link(link)?, None));
    }
    let fields = Fields(entry.object().ok_or(Invalid)?);
    let key = fields.non_empty("id")?;
    let config = if let Some(link) = fields.string("link")? {
        let mut config = parse_link(link)?;
        if let Some(name) = fields.non_empty("name")? {
            config.name = name.into();
        }
        config
    } else if let Some(name) = fields.string("use")? {
        let template = templates
            .and_then(|t| t.get(name))
            .and_then(Value::object)
            .ok_or(Invalid)?;
        let mut merged = fields.0.clone();
        merge_missing(&mut merged, template, true);
        proxy::parse(Fields(&merged))?
    } else {
        proxy::parse(fields)?
    };
    Ok((config, key))
}

fn merge_missing(fields: &mut Object, template: &Object, top_level: bool) {
    for (key, inherited) in template {
        if top_level && matches!(key.as_str(), "id" | "use" | "link") {
            continue;
        }
        match (fields.get_mut(key), inherited) {
            (Some(Value::Object(fields)), Value::Object(template)) => {
                merge_missing(fields, template, false)
            }
            (None, _) => {
                fields.insert(key.clone(), inherited.clone());
            }
            _ => {}
        }
    }
}

struct Invalid;
type Parsed<T> = Result<T, Invalid>;

#[derive(Clone, Copy)]
struct Fields<'a>(&'a Object);

impl<'a> Fields<'a> {
    fn get(self, key: &str) -> Option<&'a Value> {
        self.0.get(key).filter(|v| !matches!(v, Value::Null))
    }

    fn optional<T>(
        self,
        key: &str,
        parse: impl FnOnce(&'a Value) -> Option<T>,
    ) -> Parsed<Option<T>> {
        self.get(key).map(|v| parse(v).ok_or(Invalid)).transpose()
    }

    fn string(self, key: &str) -> Parsed<Option<&'a str>> {
        self.optional(key, Value::string)
    }

    fn non_empty(self, key: &str) -> Parsed<Option<&'a str>> {
        Ok(self.string(key)?.filter(|s| !s.is_empty()))
    }

    fn required(self, key: &str) -> Parsed<&'a str> {
        self.non_empty(key)?.ok_or(Invalid)
    }

    fn integer(self, key: &str) -> Parsed<Option<i64>> {
        self.optional(key, Value::integer)
    }

    fn int(self, key: &str) -> Parsed<Option<i32>> {
        Ok(self
            .integer(key)?
            .map(|i| i.clamp(i32::MIN.into(), i32::MAX.into()) as i32))
    }

    fn boolean(self, key: &str) -> Parsed<Option<bool>> {
        self.optional(key, |v| match v {
            Value::Bool(b) => Some(*b),
            _ => None,
        })
    }

    fn enumeration<T>(self, key: &str, parse: impl FnOnce(&str) -> Option<T>) -> Parsed<Option<T>> {
        self.optional(key, |v| parse(v.string()?))
    }

    fn layer(self, key: &str, default: &'static str) -> Parsed<(&'a str, Fields<'a>)> {
        static EMPTY: Object = Object::new();
        match self.get(key) {
            None => Ok((default, Fields(&EMPTY))),
            Some(Value::String(tag)) => Ok((tag, Fields(&EMPTY))),
            Some(Value::Object(obj)) => Ok((Fields(obj).required("type")?, Fields(obj))),
            _ => Err(Invalid),
        }
    }
}
