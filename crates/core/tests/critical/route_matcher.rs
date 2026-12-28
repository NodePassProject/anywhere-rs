use std::net::IpAddr;

use anywhere_core::networking::routing::{
    DomainRule, DomainRuleType, RouteTarget, RoutingEntry, RoutingScope, RoutingTier,
    TieredRouteMatcher,
};
use anywhere_core::utilities::uuid::Uuid;
use anywhere_test_support::SeededRandom;

use DomainRuleType::{DomainKeyword, DomainSuffix, IpCidr, IpCidr6};
use RouteTarget::{Direct, Reject};

fn entry(tier: RoutingTier, action: RouteTarget, rules: &[(DomainRuleType, &str)]) -> RoutingEntry {
    RoutingEntry {
        tier,
        action,
        name: String::new(),
        rules: rules
            .iter()
            .map(|(kind, value)| DomainRule::new(*kind, *value))
            .collect(),
    }
}

fn user(action: RouteTarget, rules: &[(DomainRuleType, &str)]) -> RoutingEntry {
    entry(RoutingTier::User, action, rules)
}

fn proxy(number: u8) -> RouteTarget {
    RouteTarget::Proxy(Uuid::from_bytes([number; 16]))
}

fn domain(matcher: &TieredRouteMatcher, host: &str) -> Option<RouteTarget> {
    matcher.match_domain(host).map(|matched| matched.action)
}

fn address(matcher: &TieredRouteMatcher, ip: &str) -> Option<RouteTarget> {
    let matched = matcher.match_ip(ip.parse().unwrap());
    matched.map(|matched| matched.action)
}

#[test]
fn suffix_rules_match_whole_labels_only() {
    let matcher =
        TieredRouteMatcher::from_entries(&[user(Reject, &[(DomainSuffix, "Example.com")])]);

    for host in [
        "example.com",
        "www.example.com",
        "A.B.EXAMPLE.COM",
        "example.com.",
    ] {
        assert_eq!(domain(&matcher, host), Some(Reject), "{host}");
    }
    for host in [
        "notexample.com",
        "example.com.evil.net",
        "example.org",
        "com",
    ] {
        assert_eq!(domain(&matcher, host), None, "{host}");
    }
}

#[test]
fn most_specific_suffix_wins() {
    let matcher = TieredRouteMatcher::from_entries(&[
        user(proxy(1), &[(DomainSuffix, "api.example.com")]),
        user(Direct, &[(DomainSuffix, "com")]),
        user(Reject, &[(DomainSuffix, "example.com")]),
    ]);

    assert_eq!(domain(&matcher, "other.com"), Some(Direct));
    assert_eq!(domain(&matcher, "www.example.com"), Some(Reject));
    assert_eq!(domain(&matcher, "v2.api.example.com"), Some(proxy(1)));
}

#[test]
fn suffix_outranks_keyword_and_the_longest_keyword_wins() {
    let matcher = TieredRouteMatcher::from_entries(&[
        user(Reject, &[(DomainKeyword, "google")]),
        user(Direct, &[(DomainSuffix, "google.com")]),
        user(proxy(1), &[(DomainKeyword, "ads")]),
        user(proxy(2), &[(DomainKeyword, "adservice")]),
    ]);

    assert_eq!(domain(&matcher, "www.google.com"), Some(Direct));
    assert_eq!(domain(&matcher, "googlevideo.net"), Some(Reject));
    assert_eq!(domain(&matcher, "ads.example.net"), Some(proxy(1)));
    assert_eq!(domain(&matcher, "adservice.example.net"), Some(proxy(2)));
    assert_eq!(domain(&matcher, "example.net"), None);
}

#[test]
fn longest_prefix_wins_for_addresses() {
    let matcher = TieredRouteMatcher::from_entries(&[
        user(
            Direct,
            &[(IpCidr, "10.0.0.0/8"), (IpCidr6, "2001:db8::/32")],
        ),
        user(
            Reject,
            &[(IpCidr, "10.1.0.0/16"), (IpCidr6, "2001:db8:1::/48")],
        ),
        user(
            proxy(1),
            &[(IpCidr, "10.1.2.3"), (IpCidr6, "2001:db8:1::9")],
        ),
    ]);

    assert_eq!(address(&matcher, "10.200.0.1"), Some(Direct));
    assert_eq!(address(&matcher, "10.1.200.1"), Some(Reject));
    assert_eq!(address(&matcher, "10.1.2.3"), Some(proxy(1)));
    assert_eq!(address(&matcher, "10.1.2.4"), Some(Reject));
    assert_eq!(address(&matcher, "11.0.0.1"), None);
    assert_eq!(address(&matcher, "2001:db8:2::1"), Some(Direct));
    assert_eq!(address(&matcher, "2001:db8:1::1"), Some(Reject));
    assert_eq!(address(&matcher, "2001:db8:1::9"), Some(proxy(1)));
    assert_eq!(address(&matcher, "2001:db9::1"), None);
}

#[test]
fn later_entry_replaces_an_earlier_one_for_the_same_pattern() {
    let rules = [
        (DomainSuffix, "example.com"),
        (DomainKeyword, "tracker"),
        (IpCidr, "192.0.2.0/24"),
        (IpCidr6, "2001:db8::/32"),
    ];
    let matcher = TieredRouteMatcher::from_entries(&[user(Direct, &rules), user(Reject, &rules)]);

    assert_eq!(domain(&matcher, "example.com"), Some(Reject));
    assert_eq!(domain(&matcher, "tracker.net"), Some(Reject));
    assert_eq!(address(&matcher, "192.0.2.1"), Some(Reject));
    assert_eq!(address(&matcher, "2001:db8::1"), Some(Reject));
}

#[test]
fn tiers_are_consulted_in_precedence_order() {
    let rules = [(DomainSuffix, "example.com"), (IpCidr, "192.0.2.0/24")];
    let mut entries: Vec<_> = [
        RoutingTier::Bypass,
        RoutingTier::Neutral,
        RoutingTier::User,
        RoutingTier::BuiltIn,
        RoutingTier::AdBlock,
    ]
    .into_iter()
    .map(|tier| entry(tier, proxy(tier as u8), &rules))
    .collect();

    while let Some(winner) = entries.last().map(|entry| entry.tier) {
        let matcher = TieredRouteMatcher::from_entries(&entries);
        let by_domain = matcher.match_domain("example.com").unwrap();
        let by_address = matcher.match_ip("192.0.2.1".parse().unwrap()).unwrap();
        assert_eq!(by_domain, by_address);
        assert_eq!(by_domain.tier, winner);
        assert_eq!(by_domain.action, proxy(winner as u8));
        assert_eq!(by_domain.entry_index, entries.len() - 1);
        entries.pop();
    }
}

#[test]
fn broader_rule_of_a_higher_tier_beats_a_narrower_one_below() {
    let matcher = TieredRouteMatcher::from_entries(&[
        user(
            Direct,
            &[(DomainSuffix, "ads.example.com"), (IpCidr, "192.0.2.7")],
        ),
        entry(
            RoutingTier::AdBlock,
            Reject,
            &[(DomainKeyword, "ads"), (IpCidr, "192.0.0.0/8")],
        ),
    ]);

    assert_eq!(domain(&matcher, "ads.example.com"), Some(Reject));
    assert_eq!(address(&matcher, "192.0.2.7"), Some(Reject));
}

#[test]
fn ad_block_scope_keeps_only_ad_block_rejections() {
    let entries = [
        entry(
            RoutingTier::AdBlock,
            Reject,
            &[(DomainSuffix, "ads.example")],
        ),
        entry(
            RoutingTier::AdBlock,
            Direct,
            &[(DomainSuffix, "allowed.example")],
        ),
        user(Reject, &[(DomainSuffix, "blocked.example")]),
        user(proxy(1), &[(IpCidr, "192.0.2.0/24")]),
    ];

    let scoped = TieredRouteMatcher::with_scope(&entries, RoutingScope::AdBlockOnly);
    assert_eq!(domain(&scoped, "ads.example"), Some(Reject));
    assert_eq!(domain(&scoped, "allowed.example"), None);
    assert_eq!(domain(&scoped, "blocked.example"), None);
    assert_eq!(address(&scoped, "192.0.2.1"), None);

    let without_ad_block = TieredRouteMatcher::with_scope(&entries[1..], RoutingScope::AdBlockOnly);
    assert!(!without_ad_block.has_rules());
    assert!(TieredRouteMatcher::from_entries(&entries[1..]).has_rules());
}

#[test]
fn unusable_rules_match_nothing() {
    let matcher = TieredRouteMatcher::from_entries(&[user(
        Reject,
        &[
            (IpCidr, "10.0.0.0/33"),
            (IpCidr, "not-an-address"),
            (IpCidr, "2001:db8::/32"),
            (IpCidr6, "10.0.0.0/8"),
            (IpCidr6, "2001:db8::/129"),
            (DomainRuleType::ProcessName, "Safari.app"),
        ],
    )]);

    assert!(!matcher.has_rules());
    assert_eq!(address(&matcher, "10.0.0.1"), None);
    assert_eq!(address(&matcher, "2001:db8::1"), None);
    assert_eq!(domain(&matcher, "safari"), None);
}

struct LinearScan<'a>(&'a [RoutingEntry]);

impl LinearScan<'_> {
    fn rules(
        &self,
        tier: RoutingTier,
        kind: DomainRuleType,
    ) -> impl Iterator<Item = (usize, &str)> {
        self.0
            .iter()
            .enumerate()
            .filter(move |(_, entry)| entry.tier == tier)
            .flat_map(move |(index, entry)| {
                entry
                    .rules
                    .iter()
                    .filter(move |rule| rule.kind == kind)
                    .map(move |rule| (index, rule.value.as_str()))
            })
    }

    fn domain(&self, host: &str) -> Option<usize> {
        let host = host.to_lowercase();
        RoutingTier::ALL.into_iter().find_map(|tier| {
            let suffix = self
                .rules(tier, DomainSuffix)
                .filter(|(_, suffix)| host == *suffix || host.ends_with(&format!(".{suffix}")))
                .max_by_key(|(index, suffix)| (suffix.split('.').count(), *index));
            let keyword = || {
                self.rules(tier, DomainKeyword)
                    .filter(|(_, keyword)| host.contains(keyword))
                    .max_by_key(|(index, keyword)| (keyword.len(), *index))
            };
            suffix.or_else(keyword).map(|(index, _)| index)
        })
    }

    fn address(&self, ip: IpAddr) -> Option<usize> {
        let (kind, width, bits) = match ip {
            IpAddr::V4(ip) => (IpCidr, 32, u128::from(ip.to_bits())),
            IpAddr::V6(ip) => (IpCidr6, 128, ip.to_bits()),
        };
        RoutingTier::ALL.into_iter().find_map(|tier| {
            self.rules(tier, kind)
                .filter_map(|(index, cidr)| {
                    let (network, prefix) = cidr.split_once('/')?;
                    let prefix: u32 = prefix.parse().ok()?;
                    let network = match network.parse().ok()? {
                        IpAddr::V4(network) => u128::from(network.to_bits()),
                        IpAddr::V6(network) => network.to_bits(),
                    };
                    let contained = prefix == 0 || (network ^ bits) >> (width - prefix) == 0;
                    contained.then_some((prefix, index))
                })
                .max()
                .map(|(_, index)| index)
        })
    }
}

const LABELS: [&str; 12] = [
    "a", "ad", "ads", "api", "cdn", "com", "example", "google", "net", "track", "www", "x",
];
const KEYWORDS: [&str; 8] = ["a", "ad", "ads", "oogl", "track", "example.c", "w", "dn"];

fn random_host(random: &mut SeededRandom) -> String {
    let labels: Vec<_> = (0..=random.below(4))
        .map(|_| *random.pick(&LABELS))
        .collect();
    labels.join(".")
}

fn random_ipv4(random: &mut SeededRandom) -> String {
    let octets: Vec<_> = (0..4).map(|_| random.below(3).to_string()).collect();
    octets.join(".")
}

fn random_ipv6(random: &mut SeededRandom) -> String {
    let groups: Vec<_> = (0..4).map(|_| random.below(3).to_string()).collect();
    format!(
        "2001:db8:{}::{}",
        groups[..2].join(":"),
        groups[2..].join(":")
    )
}

fn random_entries(random: &mut SeededRandom) -> Vec<RoutingEntry> {
    (0..12)
        .map(|index| {
            let rules = (0..6)
                .map(|_| match random.below(4) {
                    0 => DomainRule::new(DomainSuffix, random_host(random)),
                    1 => DomainRule::new(DomainKeyword, *random.pick(&KEYWORDS)),
                    2 => {
                        let prefix = [0, 8, 16, 24, 30, 32][random.below(6)];
                        DomainRule::new(IpCidr, format!("{}/{prefix}", random_ipv4(random)))
                    }
                    _ => {
                        let prefix = [0, 32, 48, 64, 112, 128][random.below(6)];
                        DomainRule::new(IpCidr6, format!("{}/{prefix}", random_ipv6(random)))
                    }
                })
                .collect();
            RoutingEntry {
                tier: *random.pick(&RoutingTier::ALL),
                action: proxy(index),
                name: String::new(),
                rules,
            }
        })
        .collect()
}

#[test]
fn matches_agree_with_a_linear_scan() {
    let mut random = SeededRandom::new(10);
    for _ in 0..200 {
        let entries = random_entries(&mut random);
        let matcher = TieredRouteMatcher::from_entries(&entries);
        let reference = LinearScan(&entries);
        for _ in 0..100 {
            let mut host = random_host(&mut random);
            if random.chance(1, 4) {
                host = host.to_uppercase();
            }
            assert_eq!(
                matcher
                    .match_domain(&host)
                    .map(|matched| matched.entry_index),
                reference.domain(&host),
                "{host} against {entries:?}"
            );
            for ip in [random_ipv4(&mut random), random_ipv6(&mut random)] {
                let ip: IpAddr = ip.parse().unwrap();
                assert_eq!(
                    matcher.match_ip(ip).map(|matched| matched.entry_index),
                    reference.address(ip),
                    "{ip} against {entries:?}"
                );
            }
        }
    }
}
