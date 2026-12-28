use anywhere_core::networking::routing::{DomainRule, DomainRuleType};
use anywhere_data::{
    DataError, Module, ModuleAssignments, ModuleDocument, RoutingRuleSet, RuleSetImportRoute,
};

use crate::{at, suffix};

#[test]
fn rule_set_text_is_read_line_by_line() {
    let text = "\u{feff}# comment\r\n\
        name = My rules\r\n\
        Routing = 2\r\n\
        icon-light = AAEC\r\n\
        // comment\r\n\
        2, Example.com\r\n\
        3,tracker\n\
        0, 10.0.0.1\n\
        1,2001:db8::/32\n\
        4, Safari.app\n\
        9, of a future version\n\
        2,\n\
        not a rule\n";

    let parsed = RoutingRuleSet::read(text.as_bytes()).unwrap();

    assert_eq!(parsed.name, "My rules");
    assert_eq!(parsed.routing, RuleSetImportRoute::Reject);
    assert_eq!(parsed.icon_light.as_deref(), Some(&[0, 1, 2][..]));
    assert_eq!(parsed.icon_dark, None);
    let rule = |kind, value: &str| DomainRule {
        kind,
        value: value.into(),
    };
    assert_eq!(
        parsed.rules,
        [
            rule(DomainRuleType::DomainSuffix, "Example.com"),
            rule(DomainRuleType::DomainKeyword, "tracker"),
            rule(DomainRuleType::IpCidr, "10.0.0.1/32"),
            rule(DomainRuleType::IpCidr6, "2001:db8::/32"),
            rule(DomainRuleType::ProcessName, "Safari"),
        ]
    );
    assert_eq!(
        RoutingRuleSet::read(&[0xff, 0xfe]),
        Err(DataError::InvalidText)
    );
}

#[test]
fn exported_rule_set_reads_back_unchanged() {
    let exported = RoutingRuleSet {
        name: "Exported".into(),
        rules: vec![
            suffix("example.com"),
            DomainRule::new(DomainRuleType::DomainKeyword, "tracker"),
            DomainRule::new(DomainRuleType::IpCidr, "10.0.0.0/8"),
            DomainRule::new(DomainRuleType::IpCidr6, "2001:db8::/32"),
            DomainRule::new(DomainRuleType::ProcessName, "Safari"),
        ],
        routing: RuleSetImportRoute::Direct,
        icon_light: Some(vec![1, 2, 3, 4]),
        icon_dark: Some(vec![5]),
    };

    assert_eq!(RoutingRuleSet::parse(&exported.encode()), exported);
    let plain = RoutingRuleSet {
        name: "Plain".into(),
        ..RoutingRuleSet::default()
    };
    assert_eq!(RoutingRuleSet::parse(&plain.encode()), plain);
}

const MODULE: &str = "\
[Module]
name = Streaming
description = Routes for streaming
[Routing]
name = Video
routing = 1
2, video.example
[MITM]
hostname = video.example
2, not.a.routing.rule
[routing]
2, music.example
[Routing]
";

#[test]
fn module_sections_become_rule_sets() {
    let document = ModuleDocument::parse(MODULE);

    assert_eq!(document.name, "Streaming");
    assert_eq!(
        document.description.as_deref(),
        Some("Routes for streaming")
    );
    assert_eq!(
        document.rule_sets,
        [
            RoutingRuleSet {
                name: "Video".into(),
                rules: vec![suffix("video.example")],
                routing: RuleSetImportRoute::Direct,
                ..RoutingRuleSet::default()
            },
            RoutingRuleSet {
                name: "Routing 2".into(),
                rules: vec![suffix("music.example")],
                ..RoutingRuleSet::default()
            },
        ]
    );
}

#[test]
fn module_refresh_keeps_the_identity_of_its_rule_sets() {
    let (mut module, assignments) =
        Module::new(ModuleDocument::parse(MODULE), "Fallback", None, at(0.0)).unwrap();
    let ids: Vec<_> = module
        .routing_rule_sets
        .iter()
        .map(|set| set.id.clone())
        .collect();
    assert_eq!(module.name, "Streaming");
    assert_eq!(
        assignments,
        ModuleAssignments::from([(ids[0].clone(), "DIRECT".into())])
    );

    let updated = "[Routing]\nname = Video\nrouting = 2\n2, video.example\n2, clips.example\n\
                   [Routing]\nname = Ads\nrouting = 2\n2, ads.example\n";
    let assignments = module
        .refresh(ModuleDocument::parse(updated), at(10.0))
        .unwrap();

    let [video, ads] = &module.routing_rule_sets[..] else {
        panic!("expected two rule sets");
    };
    assert_eq!(video.id, ids[0]);
    assert_eq!(
        video.rules,
        [suffix("video.example"), suffix("clips.example")]
    );
    assert!(!ids.contains(&ads.id));
    assert_eq!(
        assignments,
        ModuleAssignments::from([(ads.id.clone(), "REJECT".into())])
    );
    assert_eq!(module.revision.updated_at, at(10.0));

    let assignments = module
        .refresh(ModuleDocument::parse(updated), at(20.0))
        .unwrap();
    assert!(assignments.is_empty());
    assert_eq!(module.revision.updated_at, at(10.0));

    let empty = ModuleDocument::parse("[Module]\nname = Empty\n");
    assert_eq!(module.refresh(empty, at(30.0)), Err(DataError::EmptyModule));
    assert_eq!(module.routing_rule_sets.len(), 2);
}
