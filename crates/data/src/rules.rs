use std::fmt::Write;

use anywhere_core::networking::routing::{DomainRule, DomainRuleType};
use anywhere_core::utilities::base64;

use crate::DataError;
use crate::models::decode_icon;

pub const MAX_RULE_COUNT: usize = 200_000;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum RuleSetImportRoute {
    #[default]
    Default = 0,
    Direct = 1,
    Reject = 2,
}

impl RuleSetImportRoute {
    pub fn assignment_id(self) -> Option<&'static str> {
        match self {
            Self::Default => None,
            Self::Direct => Some("DIRECT"),
            Self::Reject => Some("REJECT"),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingRuleSet {
    pub name: String,
    pub rules: Vec<DomainRule>,
    pub routing: RuleSetImportRoute,
    pub icon_light: Option<Vec<u8>>,
    pub icon_dark: Option<Vec<u8>>,
}

impl RoutingRuleSet {
    pub fn read(body: &[u8]) -> Result<Self, DataError> {
        let text = std::str::from_utf8(body).map_err(|_| DataError::InvalidText)?;
        let parsed = Self::parse(text.trim_start_matches('\u{feff}'));
        if parsed.rules.len() > MAX_RULE_COUNT {
            return Err(DataError::TooManyRules);
        }
        Ok(parsed)
    }

    pub fn parse(text: &str) -> Self {
        let mut result = Self::default();
        for line in text.split(['\n', '\r']).map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            if let Some((key, value)) = line.split_once('=') {
                let value = value.trim();
                match key.trim().to_ascii_lowercase().as_str() {
                    "name" => result.name = value.into(),
                    "routing" => {
                        result.routing = match value.parse::<u8>() {
                            Ok(0) => RuleSetImportRoute::Default,
                            Ok(1) => RuleSetImportRoute::Direct,
                            Ok(2) => RuleSetImportRoute::Reject,
                            _ => result.routing,
                        }
                    }
                    "icon-light" => result.icon_light = decode_icon(value),
                    "icon-dark" => result.icon_dark = decode_icon(value),
                    _ => {
                        result.parse_rule(line);
                    }
                }
            } else {
                result.parse_rule(line);
            }
        }
        result
    }

    fn parse_rule(&mut self, line: &str) {
        if let Some((prefix, value)) = line.split_once(',')
            && let Ok(raw) = prefix.trim().parse::<u8>()
            && let Ok(kind) = DomainRuleType::try_from(raw)
            && !value.trim().is_empty()
        {
            self.rules.push(DomainRule::new(kind, value.trim()));
        }
    }

    pub fn encode(&self) -> String {
        let name = self.name.replace(['\r', '\n'], " ");
        let mut text = format!("name = {}\n", name.trim());
        if self.routing != RuleSetImportRoute::Default {
            writeln!(text, "routing = {}", self.routing as u8).unwrap();
        }
        for (key, icon) in [
            ("icon-light", &self.icon_light),
            ("icon-dark", &self.icon_dark),
        ] {
            if let Some(bytes) = icon {
                writeln!(text, "{key} = {}", base64::encode(bytes)).unwrap();
            }
        }
        if !self.rules.is_empty() {
            text.push('\n');
        }
        for rule in &self.rules {
            writeln!(
                text,
                "{}, {}",
                rule.kind as u8,
                rule.value.replace(['\r', '\n'], " ")
            )
            .unwrap();
        }
        text
    }
}
