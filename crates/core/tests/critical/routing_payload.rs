use anywhere_core::models::{Outbound, ProxyConfiguration};
use anywhere_core::networking::routing::{
    DomainRule, DomainRuleType, RouteTarget, RoutingEntry, RoutingPayload, RoutingTier,
    RoutingVersion, encode, encode_version,
};
use anywhere_core::utilities::uuid::Uuid;
use anywhere_core::{BinaryPayloadError, RoutingError};
use anywhere_test_support::SeededRandom;

const PROXY: Uuid = Uuid::from_bytes([0xab; 16]);

struct Fixture(Vec<u8>);

impl Fixture {
    fn new(magic: &[u8; 4], configuration: &[u8], entries: i32) -> Self {
        let mut bytes = magic.to_vec();
        bytes.extend((configuration.len() as i32).to_le_bytes());
        bytes.extend(configuration);
        bytes.extend(entries.to_le_bytes());
        Self(bytes)
    }

    fn entry(mut self, tier: u8, action: &[u8], rules: &[(u8, &str)]) -> Self {
        self.0.push(tier);
        self.0.extend(action);
        self.0.extend((rules.len() as i32).to_le_bytes());
        for (kind, value) in rules {
            self.0.push(*kind);
            self.0.extend((value.len() as u16).to_le_bytes());
            self.0.extend(value.as_bytes());
        }
        self
    }

    fn names(mut self, names: &[&str]) -> Vec<u8> {
        self.0.extend((names.len() as i32).to_le_bytes());
        for name in names {
            self.0.extend((name.len() as u16).to_le_bytes());
            self.0.extend(name.as_bytes());
        }
        self.0
    }
}

fn proxy_action() -> Vec<u8> {
    [&[4][..], &PROXY.as_bytes()[..]].concat()
}

fn rule(kind: DomainRuleType, value: &str) -> DomainRule {
    DomainRule {
        kind,
        value: value.into(),
    }
}

fn entry(
    tier: RoutingTier,
    action: RouteTarget,
    name: &str,
    rules: Vec<DomainRule>,
) -> RoutingEntry {
    RoutingEntry {
        tier,
        action,
        name: name.into(),
        rules,
    }
}

fn current_payload() -> (Vec<u8>, Vec<RoutingEntry>) {
    let bytes = Fixture::new(b"ARB2", b"{}", 5)
        .entry(0, &[3], &[(2, "ads.example"), (3, "tracker")])
        .entry(1, &[2], &[(0, "192.0.2.0/24"), (1, "2001:db8::/32")])
        .entry(2, &proxy_action(), &[(2, "example.com"), (4, "safari")])
        .entry(3, &[0], &[(2, "neutral.example")])
        .entry(4, &[1], &[])
        .names(&["Ads", "Service", "Mine · 我的", "", "Bypass"]);
    let entries = vec![
        entry(
            RoutingTier::AdBlock,
            RouteTarget::Reject,
            "Ads",
            vec![
                rule(DomainRuleType::DomainSuffix, "ads.example"),
                rule(DomainRuleType::DomainKeyword, "tracker"),
            ],
        ),
        entry(
            RoutingTier::BuiltIn,
            RouteTarget::Direct,
            "Service",
            vec![
                rule(DomainRuleType::IpCidr, "192.0.2.0/24"),
                rule(DomainRuleType::IpCidr6, "2001:db8::/32"),
            ],
        ),
        entry(
            RoutingTier::User,
            RouteTarget::Proxy(PROXY),
            "Mine · 我的",
            vec![
                rule(DomainRuleType::DomainSuffix, "example.com"),
                rule(DomainRuleType::ProcessName, "safari"),
            ],
        ),
        entry(
            RoutingTier::Neutral,
            RouteTarget::Default,
            "",
            vec![rule(DomainRuleType::DomainSuffix, "neutral.example")],
        ),
        entry(
            RoutingTier::Bypass,
            RouteTarget::DefaultProxy,
            "Bypass",
            Vec::new(),
        ),
    ];
    (bytes, entries)
}

#[test]
fn current_payload_decodes_and_encodes_byte_for_byte() {
    let (bytes, entries) = current_payload();

    let payload = RoutingPayload::decode(&bytes).unwrap();
    assert_eq!(payload.version, RoutingVersion::Arb2);
    assert_eq!(payload.configuration_json, b"{}");
    assert_eq!(payload.entries, entries);

    assert_eq!(encode(b"{}", &entries).unwrap(), bytes);
}

#[test]
fn encoding_normalizes_what_the_matcher_compares() {
    let entries = [entry(
        RoutingTier::User,
        RouteTarget::Direct,
        "",
        vec![
            rule(DomainRuleType::DomainSuffix, "Example.COM"),
            rule(DomainRuleType::IpCidr6, "2001:DB8::/32"),
        ],
    )];

    let payload = RoutingPayload::decode(&encode(b"", &entries).unwrap()).unwrap();

    assert_eq!(payload.entries[0].rules[0].value, "example.com");
    assert_eq!(payload.entries[0].rules[1].value, "2001:DB8::/32");
    let matcher = payload.matcher();
    assert!(matcher.match_domain("www.example.com").is_some());
    assert!(matcher.match_ip("2001:db8::1".parse().unwrap()).is_some());
}

#[test]
fn proxies_travel_with_the_payload() {
    let mut proxy = ProxyConfiguration::new("Exit", "203.0.113.9", 1080, Outbound::Direct);
    proxy.id = PROXY;
    let configuration = format!(r#"{{"{PROXY}":{},"not-an-id":{{}}}}"#, proxy.to_json());

    let bytes = encode(configuration.as_bytes(), &[]).unwrap();
    let configurations = RoutingPayload::decode(&bytes).unwrap().configurations();

    assert_eq!(configurations.len(), 1);
    assert!(configurations[&PROXY].content_equals(&proxy));
}

#[test]
fn legacy_payload_maps_its_tiers_and_default_target() {
    let other = Uuid::from_bytes([0xcd; 16]);
    let mut proxy = ProxyConfiguration::new("Exit", "203.0.113.9", 1080, Outbound::Direct);
    proxy.id = PROXY;
    let configuration = format!(r#"{{"{PROXY}":{}}}"#, proxy.to_json());
    let legacy_proxy = |id: Uuid| [&[2][..], &id.as_bytes()[..]].concat();
    let rules = [(2, "example.com")];
    let mut bytes = Fixture::new(b"ARB1", configuration.as_bytes(), 5)
        .entry(0, &[0], &rules)
        .entry(1, &[1], &rules)
        .entry(2, &legacy_proxy(PROXY), &rules)
        .entry(3, &[0], &rules)
        .entry(0, &legacy_proxy(other), &rules)
        .0;

    let decode = |bytes: &[u8], default| {
        let payload = RoutingPayload::decode_with_legacy_default(bytes, default).unwrap();
        assert_eq!(payload.version, RoutingVersion::Arb1);
        let routes: Vec<_> = payload
            .entries
            .iter()
            .map(|entry| (entry.tier, entry.action))
            .collect();
        (routes, payload.entries)
    };

    let (routes, entries) = decode(&bytes, None);
    assert_eq!(
        routes,
        [
            (RoutingTier::User, RouteTarget::Direct),
            (RoutingTier::AdBlock, RouteTarget::Reject),
            (RoutingTier::BuiltIn, RouteTarget::Proxy(PROXY)),
            (RoutingTier::Bypass, RouteTarget::Direct),
            (RoutingTier::User, RouteTarget::Default),
        ]
    );
    assert!(entries.iter().all(|entry| entry.name.is_empty()));

    let (routes, _) = decode(&bytes, Some(PROXY));
    assert_eq!(routes[2], (RoutingTier::BuiltIn, RouteTarget::Default));

    bytes = Fixture(bytes).names(&["a", "b", "c", "d", "e"]);
    let (_, entries) = decode(&bytes, None);
    assert_eq!(entries[4].name, "e");
    assert_eq!(
        encode_version(
            RoutingVersion::Arb1,
            configuration.as_bytes(),
            &entries[..4]
        )
        .unwrap(),
        Fixture::new(b"ARB1", configuration.as_bytes(), 4)
            .entry(0, &[0], &rules)
            .entry(1, &[1], &rules)
            .entry(2, &legacy_proxy(PROXY), &rules)
            .entry(3, &[0], &rules)
            .0
    );
}

#[test]
fn rule_kinds_from_a_newer_app_are_skipped() {
    let bytes = Fixture::new(b"ARB2", b"", 1)
        .entry(2, &[2], &[(9, "from the future"), (2, "example.com")])
        .names(&["Mixed"]);

    let payload = RoutingPayload::decode(&bytes).unwrap();

    assert_eq!(
        payload.entries[0].rules,
        [rule(DomainRuleType::DomainSuffix, "example.com")]
    );
}

#[test]
fn damaged_payload_is_refused() {
    let (bytes, _) = current_payload();
    let corrupted = |error| Err(RoutingError::PayloadCorrupted(error));

    for len in 0..bytes.len() {
        assert!(
            RoutingPayload::decode(&bytes[..len]).is_err(),
            "prefix of {len}"
        );
    }
    assert!(RoutingPayload::decode(&[&bytes[..], &[0][..]].concat()).is_err());
    assert_eq!(
        RoutingPayload::decode(&[&b"XRB2"[..], &bytes[4..]].concat()),
        corrupted(BinaryPayloadError::BadMagic)
    );
    assert_eq!(
        RoutingPayload::decode(&[&b"ARB9"[..], &bytes[4..]].concat()),
        corrupted(BinaryPayloadError::UnsupportedVersion)
    );
    for configuration in [&b"[]"[..], b"{", b"null"] {
        let bytes = Fixture::new(b"ARB2", configuration, 0).names(&[]);
        assert!(RoutingPayload::decode(&bytes).is_err());
    }
    for (tier, action) in [(5, 2), (0, 5)] {
        let bytes = Fixture::new(b"ARB2", b"", 1)
            .entry(tier, &[action], &[])
            .names(&[""]);
        assert!(RoutingPayload::decode(&bytes).is_err());
    }
    assert!(RoutingPayload::decode(&Fixture::new(b"ARB2", b"", -1).names(&[])).is_err());

    let mut random = SeededRandom::new(11);
    for _ in 0..20_000 {
        let mut damaged = bytes.clone();
        for _ in 0..=random.below(3) {
            let index = random.below(damaged.len());
            damaged[index] = random.next_u64() as u8;
        }
        if let Ok(payload) = RoutingPayload::decode(&damaged) {
            payload.matcher().match_domain("www.example.com");
        }
    }
}
