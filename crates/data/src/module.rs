use std::collections::{BTreeMap, HashMap, VecDeque};

use anywhere_core::networking::routing::DomainRule;
use serde::{Deserialize, Serialize};

use crate::catalog::skipping_invalid;
use crate::models::{decode_icon_within, icon};
use crate::{DataError, MAX_RULE_COUNT, Revision, RoutingRuleSet, Timestamp, Uuid};

const MAX_RULE_SETS: usize = 64;
const MAX_ICON_BYTES: usize = 64 * 1024;
const MAX_ENCODED_BYTES: usize = 900_000;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ModuleDocument {
    pub name: String,
    pub description: Option<String>,
    pub icon_light: Option<Vec<u8>>,
    pub icon_dark: Option<Vec<u8>>,
    pub rule_sets: Vec<RoutingRuleSet>,
}

#[derive(Clone, Copy)]
enum Section {
    Module,
    Routing,
    Mitm,
}

impl Section {
    fn opened_by(line: &str) -> Option<Self> {
        let name = line.strip_prefix('[')?.strip_suffix(']')?;
        match name.trim().to_ascii_lowercase().as_str() {
            "module" => Some(Self::Module),
            "routing" => Some(Self::Routing),
            "mitm" => Some(Self::Mitm),
            _ => None,
        }
    }
}

fn is_content(line: &str) -> bool {
    !line.is_empty() && !line.starts_with('#') && !line.starts_with("//")
}

impl ModuleDocument {
    pub fn parse(text: &str) -> Self {
        let mut document = Self::default();
        let mut section = Section::Module;
        let mut body = Vec::new();
        let mut routing_count = 0;
        for line in text
            .trim_start_matches('\u{feff}')
            .split(['\n', '\r'])
            .map(str::trim)
        {
            if let Some(next) = Section::opened_by(line) {
                document.close(section, &body, &mut routing_count);
                section = next;
                body.clear();
            } else if is_content(line) {
                body.push(line);
            }
        }
        document.close(section, &body, &mut routing_count);
        document
    }

    fn close(&mut self, section: Section, body: &[&str], routing_count: &mut usize) {
        match section {
            Section::Module => self.read_headers(body),
            Section::Routing if !body.is_empty() => {
                *routing_count += 1;
                let mut set = RoutingRuleSet::parse(&body.join("\n"));
                if set.name.is_empty() {
                    set.name = format!("Routing {routing_count}");
                }
                self.rule_sets.push(set);
            }
            Section::Routing | Section::Mitm => {}
        }
    }

    fn read_headers(&mut self, body: &[&str]) {
        for (key, value) in body.iter().filter_map(|line| line.split_once('=')) {
            let value = value.trim();
            match key.trim().to_ascii_lowercase().as_str() {
                "name" => self.name = value.into(),
                "description" => {
                    self.description = (!value.is_empty()).then(|| value.into());
                }
                "icon-light" => self.icon_light = decode_icon_within(value, MAX_ICON_BYTES),
                "icon-dark" => self.icon_dark = decode_icon_within(value, MAX_ICON_BYTES),
                _ => {}
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleRuleSet {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default, deserialize_with = "skipping_invalid")]
    pub rules: Vec<DomainRule>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Module {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(rename = "subscriptionURL", skip_serializing_if = "Option::is_none")]
    pub subscription_url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "icon")]
    pub icon_light: Option<Vec<u8>>,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "icon")]
    pub icon_dark: Option<Vec<u8>>,
    #[serde(default, deserialize_with = "skipping_invalid")]
    pub routing_rule_sets: Vec<ModuleRuleSet>,
    #[serde(flatten)]
    pub revision: Revision,
}

fn enabled() -> bool {
    true
}

pub type ModuleAssignments = BTreeMap<String, String>;

impl Module {
    pub fn new(
        document: ModuleDocument,
        fallback_name: &str,
        subscription_url: Option<String>,
        now: Timestamp,
    ) -> Result<(Self, ModuleAssignments), DataError> {
        let mut module = Self {
            id: Uuid::random().to_string(),
            name: if document.name.is_empty() {
                fallback_name.into()
            } else {
                document.name.clone()
            },
            description: None,
            enabled: true,
            subscription_url,
            icon_light: None,
            icon_dark: None,
            routing_rule_sets: Vec::new(),
            revision: Revision::new(now),
        };
        let assignments = module.replace_content(document)?;
        Ok((module, assignments))
    }

    pub fn refresh(
        &mut self,
        document: ModuleDocument,
        now: Timestamp,
    ) -> Result<ModuleAssignments, DataError> {
        let mut next = self.clone();
        let assignments = next.replace_content(document)?;
        if next != *self {
            next.revision.touch(now);
            *self = next;
        }
        Ok(assignments)
    }

    fn replace_content(
        &mut self,
        document: ModuleDocument,
    ) -> Result<ModuleAssignments, DataError> {
        if document.rule_sets.is_empty() {
            return Err(DataError::EmptyModule);
        }
        if document.rule_sets.len() > MAX_RULE_SETS
            || document
                .rule_sets
                .iter()
                .any(|set| set.rules.len() > MAX_RULE_COUNT)
        {
            return Err(DataError::ModuleTooLarge);
        }
        let mut previous: HashMap<String, VecDeque<String>> = HashMap::new();
        for set in std::mem::take(&mut self.routing_rule_sets) {
            previous.entry(set.name).or_default().push_back(set.id);
        }
        let mut assignments = BTreeMap::new();
        for set in document.rule_sets {
            let kept = previous.get_mut(&set.name).and_then(|ids| ids.pop_front());
            let id = kept.unwrap_or_else(|| {
                let id = Uuid::random().to_string();
                if let Some(assignment) = set.routing.assignment_id() {
                    assignments.insert(id.clone(), assignment.into());
                }
                id
            });
            self.routing_rule_sets.push(ModuleRuleSet {
                id,
                name: set.name,
                rules: set.rules,
            });
        }
        self.description = document.description;
        self.icon_light = document.icon_light;
        self.icon_dark = document.icon_dark;
        let encoded = serde_json::to_vec(self).map_err(|_| DataError::ModuleTooLarge)?;
        if encoded.len() > MAX_ENCODED_BYTES {
            return Err(DataError::ModuleTooLarge);
        }
        Ok(assignments)
    }
}
