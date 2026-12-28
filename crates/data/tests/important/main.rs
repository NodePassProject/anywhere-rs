mod rule_set;

use anywhere_core::networking::routing::{DomainRule, DomainRuleType};
use anywhere_data::Timestamp;

fn at(seconds: f64) -> Timestamp {
    Timestamp::new(seconds)
}

fn suffix(domain: &str) -> DomainRule {
    DomainRule::new(DomainRuleType::DomainSuffix, domain)
}
