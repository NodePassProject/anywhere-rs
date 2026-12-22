use std::collections::BTreeMap;

use anywhere_core::networking::routing::{
    DomainRule, RouteTarget, RoutingEntry, RoutingPayload, RoutingTier, RoutingVersion,
};
use serde_json::{Map, Value};

use crate::{ProxyChain, ProxyConfiguration, Uuid};

pub const AD_BLOCK: &str = "ADBlock";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Policy {
    Proxy,
    Direct,
    Reject,
}

impl Policy {
    pub const ALL: [Self; 3] = [Self::Proxy, Self::Direct, Self::Reject];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Proxy => "PROXY",
            Self::Direct => "DIRECT",
            Self::Reject => "REJECT",
        }
    }

    fn named(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|policy| policy.name() == name)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Assignment {
    Policy(Policy),
    Proxy(Uuid),
}

impl Assignment {
    pub fn parse(stored: &str) -> Option<Self> {
        Policy::named(stored)
            .map(Self::Policy)
            .or_else(|| Uuid::parse(stored).map(Self::Proxy))
    }

    pub fn stored(self) -> String {
        match self {
            Self::Policy(policy) => policy.name().to_owned(),
            Self::Proxy(id) => id.to_string(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingSet {
    pub id: String,
    pub name: String,
    pub rules: Vec<DomainRule>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingModule {
    pub name: String,
    pub rule_sets: Vec<RoutingSet>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RoutingSources {
    pub modules: Vec<RoutingModule>,
    pub ad_block: Vec<DomainRule>,
    pub custom: Vec<RoutingSet>,
    pub services: Vec<RoutingSet>,
    pub country_bypass_name: String,
    pub country_bypass: Vec<DomainRule>,
}

impl RoutingSources {
    pub fn compile(
        self,
        assignments: &BTreeMap<String, String>,
        pool: &[ProxyConfiguration],
        chains: &[ProxyChain],
    ) -> serde_json::Result<RoutingPayload> {
        let mut compiler = Compiler {
            assignments,
            pool,
            chains,
            targets: Map::new(),
            entries: Vec::new(),
        };
        for module in self.modules.into_iter().rev() {
            for mut set in module.rule_sets.into_iter().rev() {
                set.name = format!("{} · {}", module.name, set.name);
                compiler.add(RoutingTier::User, set)?;
            }
        }
        if assignments.contains_key(AD_BLOCK) {
            let set = RoutingSet {
                id: AD_BLOCK.into(),
                name: AD_BLOCK.into(),
                rules: self.ad_block,
            };
            compiler.add(RoutingTier::AdBlock, set)?;
        }
        for set in self.custom.into_iter().rev() {
            compiler.add(RoutingTier::User, set)?;
        }
        for set in self.services.into_iter().rev() {
            compiler.add(RoutingTier::BuiltIn, set)?;
        }
        if !self.country_bypass.is_empty() {
            compiler.entries.push(RoutingEntry::new(
                RoutingTier::Bypass,
                RouteTarget::Direct,
                self.country_bypass_name,
                self.country_bypass,
            ));
        }
        Ok(RoutingPayload {
            version: RoutingVersion::Arb2,
            configuration_json: serde_json::to_vec(&Value::Object(compiler.targets))?,
            entries: compiler.entries,
        })
    }
}

struct Compiler<'a> {
    assignments: &'a BTreeMap<String, String>,
    pool: &'a [ProxyConfiguration],
    chains: &'a [ProxyChain],
    targets: Map<String, Value>,
    entries: Vec<RoutingEntry>,
}

impl Compiler<'_> {
    fn add(&mut self, tier: RoutingTier, set: RoutingSet) -> serde_json::Result<()> {
        if set.rules.is_empty() {
            return Ok(());
        }
        let action = match self.assignments.get(&set.id) {
            None => RouteTarget::Default,
            Some(stored) => match Assignment::parse(stored) {
                Some(Assignment::Policy(Policy::Proxy)) => RouteTarget::DefaultProxy,
                Some(Assignment::Policy(Policy::Direct)) => RouteTarget::Direct,
                Some(Assignment::Policy(Policy::Reject)) => RouteTarget::Reject,
                Some(Assignment::Proxy(id)) => {
                    let Some(configuration) = self.resolve(id) else {
                        return Ok(());
                    };
                    let configuration = serde_json::to_value(configuration)?;
                    self.targets.insert(stored.clone(), configuration);
                    RouteTarget::Proxy(id)
                }
                None => return Ok(()),
            },
        };
        self.entries
            .push(RoutingEntry::new(tier, action, set.name, set.rules));
        Ok(())
    }

    fn resolve(&self, id: Uuid) -> Option<ProxyConfiguration> {
        self.pool
            .iter()
            .find(|proxy| proxy.id == id && proxy.deleted_at.is_none())
            .cloned()
            .or_else(|| {
                let chain = self.chains.iter().find(|chain| chain.id == id)?;
                chain.resolve_composite(self.pool)
            })
    }
}
