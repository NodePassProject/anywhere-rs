use std::collections::HashMap;

use serde_json::value::RawValue;

use super::{
    DomainRule, DomainRuleType, RouteTarget, RoutingEntry, RoutingTier, TieredRouteMatcher,
};
use crate::models::ProxyConfiguration;
use crate::utilities::uuid::Uuid;
use crate::{BinaryPayloadError, RoutingError};

const MALFORMED: RoutingError = RoutingError::PayloadCorrupted(BinaryPayloadError::Malformed);
const TRUNCATED: RoutingError = RoutingError::PayloadCorrupted(BinaryPayloadError::Truncated);
const LEGACY_TIERS: [RoutingTier; 4] = [
    RoutingTier::User,
    RoutingTier::AdBlock,
    RoutingTier::BuiltIn,
    RoutingTier::Bypass,
];
const MAX_NAME_LENGTH: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoutingVersion {
    Arb1,
    Arb2,
}

impl RoutingVersion {
    fn tiers(self) -> &'static [RoutingTier] {
        match self {
            Self::Arb1 => &LEGACY_TIERS,
            Self::Arb2 => &RoutingTier::ALL,
        }
    }

    fn action_code(self, action: RouteTarget) -> Result<u8, RoutingError> {
        let raw = match action {
            RouteTarget::Default => 0_u8,
            RouteTarget::DefaultProxy => 1,
            RouteTarget::Direct => 2,
            RouteTarget::Reject => 3,
            RouteTarget::Proxy(_) => 4,
        };
        match self {
            Self::Arb1 => raw.checked_sub(2).ok_or(MALFORMED),
            Self::Arb2 => Ok(raw),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingPayload {
    pub version: RoutingVersion,
    pub configuration_json: Vec<u8>,
    pub entries: Vec<RoutingEntry>,
}

impl RoutingPayload {
    pub fn decode(bytes: &[u8]) -> Result<Self, RoutingError> {
        Self::decode_with_legacy_default(bytes, None)
    }

    pub fn decode_with_legacy_default(
        bytes: &[u8],
        legacy_default: Option<Uuid>,
    ) -> Result<Self, RoutingError> {
        let mut reader = Reader(bytes);
        let version = match reader.array()? {
            b"ARB1" => RoutingVersion::Arb1,
            b"ARB2" => RoutingVersion::Arb2,
            [b'A', b'R', b'B', _] => {
                return Err(RoutingError::PayloadCorrupted(
                    BinaryPayloadError::UnsupportedVersion,
                ));
            }
            _ => return Err(RoutingError::PayloadCorrupted(BinaryPayloadError::BadMagic)),
        };
        let config_len = reader.count(1)?;
        let configuration_json = reader.take(config_len)?;
        validate_config(configuration_json)?;
        let entry_count = reader.count(6)?;
        let mut entries = Vec::new();
        for _ in 0..entry_count {
            let tier = *version
                .tiers()
                .get(reader.byte()? as usize)
                .ok_or(MALFORMED)?;
            let action = reader.action(version, legacy_default)?;
            let count = reader.count(3)?;
            let mut rules = Vec::with_capacity(count.min(4096));
            for _ in 0..count {
                let raw = reader.byte()?;
                let bytes = reader.value()?;
                if let Ok(kind) = DomainRuleType::try_from(raw) {
                    let value = str::from_utf8(bytes).map_err(|_| MALFORMED)?.to_owned();
                    rules.push(DomainRule { kind, value });
                }
            }
            entries.push(RoutingEntry {
                tier,
                action,
                rules,
                name: String::new(),
            });
        }
        if version == RoutingVersion::Arb2 || !reader.0.is_empty() {
            if reader.count(2)? != entries.len() {
                return Err(MALFORMED);
            }
            for entry in &mut entries {
                entry.name = str::from_utf8(reader.value()?)
                    .map_err(|_| MALFORMED)?
                    .to_owned();
            }
        }
        if !reader.0.is_empty() {
            return Err(MALFORMED);
        }
        let mut payload = Self {
            version,
            configuration_json: configuration_json.to_owned(),
            entries,
        };
        if version == RoutingVersion::Arb1 {
            let configurations = payload.configurations();
            for entry in &mut payload.entries {
                if let RouteTarget::Proxy(id) = entry.action
                    && !configurations.contains_key(&id)
                {
                    entry.action = RouteTarget::Default;
                }
            }
        }
        Ok(payload)
    }

    pub fn matcher(&self) -> TieredRouteMatcher {
        TieredRouteMatcher::from_entries(&self.entries)
    }

    pub fn configurations(&self) -> HashMap<Uuid, ProxyConfiguration> {
        let raw: HashMap<String, &RawValue> =
            serde_json::from_slice(&self.configuration_json).unwrap_or_default();
        raw.into_iter()
            .filter_map(|(key, value)| {
                Some((Uuid::parse(&key)?, serde_json::from_str(value.get()).ok()?))
            })
            .collect()
    }
}

fn validate_config(bytes: &[u8]) -> Result<(), RoutingError> {
    if !bytes.is_empty() {
        let json: &RawValue = serde_json::from_slice(bytes).map_err(|_| MALFORMED)?;
        if !json.get().starts_with('{') {
            return Err(MALFORMED);
        }
    }
    Ok(())
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], RoutingError> {
        self.0.split_off(..len).ok_or(TRUNCATED)
    }

    fn array<const N: usize>(&mut self) -> Result<&'a [u8; N], RoutingError> {
        let (head, tail) = self.0.split_first_chunk().ok_or(TRUNCATED)?;
        self.0 = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, RoutingError> {
        Ok(self.array::<1>()?[0])
    }

    fn count(&mut self, min_width: usize) -> Result<usize, RoutingError> {
        let count = i32::from_le_bytes(*self.array()?);
        let count = usize::try_from(count).map_err(|_| MALFORMED)?;
        if count > self.0.len() / min_width {
            return Err(TRUNCATED);
        }
        Ok(count)
    }

    fn value(&mut self) -> Result<&'a [u8], RoutingError> {
        let len = u16::from_le_bytes(*self.array()?);
        self.take(len as usize)
    }

    fn action(
        &mut self,
        version: RoutingVersion,
        legacy_default: Option<Uuid>,
    ) -> Result<RouteTarget, RoutingError> {
        let raw = self.byte()?;
        let code = match version {
            RoutingVersion::Arb1 => raw.checked_add(2).ok_or(MALFORMED)?,
            RoutingVersion::Arb2 => raw,
        };
        match code {
            0 => Ok(RouteTarget::Default),
            1 => Ok(RouteTarget::DefaultProxy),
            2 => Ok(RouteTarget::Direct),
            3 => Ok(RouteTarget::Reject),
            4 => {
                let id = Uuid::from_bytes(*self.array()?);
                if version == RoutingVersion::Arb1 && legacy_default == Some(id) {
                    Ok(RouteTarget::Default)
                } else {
                    Ok(RouteTarget::Proxy(id))
                }
            }
            _ => Err(MALFORMED),
        }
    }
}

pub fn encode(
    configuration_json: &[u8],
    entries: &[RoutingEntry],
) -> Result<Vec<u8>, RoutingError> {
    encode_version(RoutingVersion::Arb2, configuration_json, entries)
}

pub fn encode_version(
    version: RoutingVersion,
    configuration_json: &[u8],
    entries: &[RoutingEntry],
) -> Result<Vec<u8>, RoutingError> {
    let config_len = i32::try_from(configuration_json.len()).map_err(|_| MALFORMED)?;
    let count = i32::try_from(entries.len()).map_err(|_| MALFORMED)?;
    validate_config(configuration_json)?;
    let mut bytes = Vec::new();
    bytes.extend_from_slice(match version {
        RoutingVersion::Arb1 => b"ARB1",
        RoutingVersion::Arb2 => b"ARB2",
    });
    bytes.extend_from_slice(&config_len.to_le_bytes());
    bytes.extend_from_slice(configuration_json);
    bytes.extend_from_slice(&count.to_le_bytes());
    for entry in entries {
        let tier = version
            .tiers()
            .iter()
            .position(|&tier| tier == entry.tier)
            .ok_or(MALFORMED)?;
        bytes.push(tier as u8);
        bytes.push(version.action_code(entry.action)?);
        if let RouteTarget::Proxy(id) = entry.action {
            bytes.extend_from_slice(id.as_bytes());
        }
        let offset = bytes.len();
        bytes.extend_from_slice(&[0; 4]);
        let mut kept = 0_i32;
        for rule in &entry.rules {
            let Some(value) = rule.wire_value() else {
                continue;
            };
            bytes.push(rule.kind as u8);
            bytes.extend_from_slice(&(value.len() as u16).to_le_bytes());
            bytes.extend_from_slice(value.as_bytes());
            kept = kept.checked_add(1).ok_or(MALFORMED)?;
        }
        bytes[offset..offset + 4].copy_from_slice(&kept.to_le_bytes());
    }
    if version == RoutingVersion::Arb2 {
        bytes.extend_from_slice(&count.to_le_bytes());
        for entry in entries {
            let end = entry
                .name
                .char_indices()
                .nth(MAX_NAME_LENGTH)
                .map_or(entry.name.len(), |(i, _)| i);
            bytes.extend_from_slice(&(end as u16).to_le_bytes());
            bytes.extend_from_slice(&entry.name.as_bytes()[..end]);
        }
    }
    Ok(bytes)
}
