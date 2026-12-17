use std::borrow::Cow;
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

use crate::utilities::uuid::Uuid;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum DomainRuleType {
    IpCidr = 0,
    IpCidr6 = 1,
    DomainSuffix = 2,
    DomainKeyword = 3,
    ProcessName = 4,
}

impl TryFrom<u8> for DomainRuleType {
    type Error = &'static str;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::IpCidr),
            1 => Ok(Self::IpCidr6),
            2 => Ok(Self::DomainSuffix),
            3 => Ok(Self::DomainKeyword),
            4 => Ok(Self::ProcessName),
            _ => Err("unknown routing rule type"),
        }
    }
}

impl Serialize for DomainRuleType {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self as u8)
    }
}

impl<'de> Deserialize<'de> for DomainRuleType {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RuleType;

        impl de::Visitor<'_> for RuleType {
            type Value = DomainRuleType;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a routing rule type ID or legacy name")
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Self::Value, E> {
                let raw = u8::try_from(value).map_err(E::custom)?;
                DomainRuleType::try_from(raw).map_err(E::custom)
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Self::Value, E> {
                match value {
                    "ipCIDR" => Ok(DomainRuleType::IpCidr),
                    "ipCIDR6" => Ok(DomainRuleType::IpCidr6),
                    "domain" | "domainSuffix" => Ok(DomainRuleType::DomainSuffix),
                    "domainKeyword" => Ok(DomainRuleType::DomainKeyword),
                    _ => self.visit_u64(value.parse().map_err(E::custom)?),
                }
            }
        }

        deserializer.deserialize_any(RuleType)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomainRule {
    #[serde(rename = "type")]
    pub kind: DomainRuleType,
    pub value: String,
}

impl DomainRule {
    pub fn new(kind: DomainRuleType, value: impl Into<String>) -> Self {
        let mut value = value.into();
        match kind {
            DomainRuleType::IpCidr if !value.contains('/') => value.push_str("/32"),
            DomainRuleType::IpCidr6 if !value.contains('/') => value.push_str("/128"),
            DomainRuleType::ProcessName
                if value
                    .as_bytes()
                    .last_chunk::<4>()
                    .is_some_and(|suffix| suffix.eq_ignore_ascii_case(b".app")) =>
            {
                value.truncate(value.len() - 4)
            }
            _ => {}
        }
        Self { kind, value }
    }

    pub(super) fn wire_value(&self) -> Option<Cow<'_, str>> {
        let value = match self.kind {
            DomainRuleType::IpCidr | DomainRuleType::IpCidr6 => Cow::Borrowed(self.value.as_str()),
            _ => lowercase(&self.value),
        };
        (value.len() <= u16::MAX as usize).then_some(value)
    }
}

pub(super) fn lowercase(value: &str) -> Cow<'_, str> {
    if value
        .bytes()
        .any(|b| b.is_ascii_uppercase() || !b.is_ascii())
    {
        Cow::Owned(value.to_lowercase())
    } else {
        Cow::Borrowed(value)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum RouteTarget {
    #[default]
    Default,
    DefaultProxy,
    Direct,
    Reject,
    Proxy(Uuid),
}

impl RouteTarget {
    pub fn configuration_id(self) -> Option<Uuid> {
        match self {
            Self::Proxy(id) => Some(id),
            _ => None,
        }
    }

    pub fn resolved_against(self, default_target: Self) -> Self {
        match self {
            Self::Default | Self::DefaultProxy => default_target,
            _ => self,
        }
    }

    pub fn storage_key(self) -> String {
        match self {
            Self::Default => "default".into(),
            Self::DefaultProxy => "default-proxy".into(),
            Self::Direct => "direct".into(),
            Self::Reject => "reject".into(),
            Self::Proxy(id) => format!("proxy:{id}"),
        }
    }

    pub fn from_storage_key(raw: &str) -> Option<Self> {
        match raw {
            "default" => Some(Self::Default),
            "default-proxy" => Some(Self::DefaultProxy),
            "direct" => Some(Self::Direct),
            "reject" => Some(Self::Reject),
            _ => Uuid::parse(raw.strip_prefix("proxy:")?).map(Self::Proxy),
        }
    }
}

impl Serialize for RouteTarget {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.storage_key())
    }
}

impl<'de> Deserialize<'de> for RouteTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let key = String::deserialize(deserializer)?;
        Self::from_storage_key(&key).ok_or_else(|| de::Error::custom("invalid route target"))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum RoutingTier {
    AdBlock = 0,
    BuiltIn = 1,
    User = 2,
    Neutral = 3,
    Bypass = 4,
}

impl RoutingTier {
    pub const ALL: [Self; 5] = [
        Self::AdBlock,
        Self::BuiltIn,
        Self::User,
        Self::Neutral,
        Self::Bypass,
    ];
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoutingEntry {
    pub tier: RoutingTier,
    pub action: RouteTarget,
    pub name: String,
    pub rules: Vec<DomainRule>,
}

impl RoutingEntry {
    pub fn new(
        origin: RoutingTier,
        action: RouteTarget,
        name: impl Into<String>,
        rules: Vec<DomainRule>,
    ) -> Self {
        let (tier, action) = match (origin, action) {
            (RoutingTier::Bypass, _) => (RoutingTier::Bypass, RouteTarget::Direct),
            (_, RouteTarget::Default) => (RoutingTier::Neutral, RouteTarget::Default),
            _ => (origin, action),
        };
        Self {
            tier,
            action,
            name: name.into(),
            rules,
        }
    }
}
