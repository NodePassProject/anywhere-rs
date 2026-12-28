use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anywhere_core::networking::dns::{
    DnsHosts, DnsInterceptor, DomainVerdict, SyntheticAddressPool,
};
use anywhere_core::networking::routing::{RouteMatch, RouteTarget, RoutingTier};
use anywhere_test_support::dns::{self, Message};

const UNMATCHED: DomainVerdict = DomainVerdict {
    matched: None,
    version: 1,
};

fn rejected() -> DomainVerdict {
    DomainVerdict {
        matched: Some(RouteMatch {
            tier: RoutingTier::AdBlock,
            action: RouteTarget::Reject,
            entry_index: 3,
        }),
        version: 1,
    }
}

fn resolve(interceptor: &DnsInterceptor, domain: &str, kind: u16) -> Option<Message> {
    let interception = interceptor.intercept(&dns::query(9, domain, kind), |_| UNMATCHED)?;
    assert_eq!(interception.rejected, None);
    let answer = Message::parse(&interception.answer);
    assert!(answer.is_response());
    assert_eq!(
        (answer.id, answer.kind, answer.response_code()),
        (9, kind, 0)
    );
    Some(answer)
}

#[test]
fn address_query_is_answered_with_a_stable_synthetic_address() {
    let interceptor = DnsInterceptor::default();

    let first = resolve(&interceptor, "example.com", dns::A)
        .unwrap()
        .addresses();
    let second = resolve(&interceptor, "other.example", dns::A)
        .unwrap()
        .addresses();
    let again = resolve(&interceptor, "EXAMPLE.com", dns::A)
        .unwrap()
        .addresses();

    assert_eq!(first.len(), 1);
    assert!(SyntheticAddressPool::is_synthetic(first[0]));
    assert_eq!(first, again);
    assert_ne!(first, second);
    assert_eq!(interceptor.lookup(first[0]).as_deref(), Some("example.com"));
    assert_eq!(
        interceptor.lookup(second[0]).as_deref(),
        Some("other.example")
    );
}

#[test]
fn ipv6_and_https_queries_get_empty_answers() {
    let interceptor = DnsInterceptor::default();

    for kind in [dns::AAAA, dns::HTTPS] {
        let answer = resolve(&interceptor, "example.com", kind).unwrap();
        assert!(answer.answers.is_empty());
    }
    assert!(interceptor.pool().is_empty());
}

#[test]
fn rejected_domain_resolves_to_the_unspecified_address() {
    let interceptor = DnsInterceptor::default();
    let unspecified: [(u16, IpAddr); 2] = [
        (dns::A, Ipv4Addr::UNSPECIFIED.into()),
        (dns::AAAA, Ipv6Addr::UNSPECIFIED.into()),
    ];

    for (kind, address) in unspecified {
        let query = dns::query(9, "ads.example", kind);
        let interception = interceptor.intercept(&query, |_| rejected()).unwrap();
        assert_eq!(Message::parse(&interception.answer).addresses(), [address]);
        assert_eq!(
            interception.rejected,
            Some(("ads.example".into(), rejected().matched.unwrap()))
        );
    }
    assert!(interceptor.pool().is_empty());
}

#[test]
fn excluded_suffix_is_left_to_the_real_resolver() {
    let printer: IpAddr = Ipv4Addr::new(192, 168, 1, 9).into();
    let interceptor = DnsInterceptor::default()
        .with_excluded_suffixes(["*.lan", "corp.example"])
        .with_hosts(DnsHosts::from_iter([("printer.lan", printer)]));

    assert_eq!(
        resolve(&interceptor, "printer.lan", dns::A)
            .unwrap()
            .addresses(),
        [printer]
    );
    assert_eq!(resolve(&interceptor, "nas.lan", dns::A), None);
    assert_eq!(resolve(&interceptor, "git.corp.example", dns::A), None);
    assert_eq!(resolve(&interceptor, "corp.example", dns::A), None);
    let outside = resolve(&interceptor, "notcorp.example", dns::A)
        .unwrap()
        .addresses();
    assert!(SyntheticAddressPool::is_synthetic(outside[0]));
    assert_eq!(interceptor.pool().len(), 1);
}

#[test]
fn anything_but_an_address_question_is_passed_through() {
    let interceptor = DnsInterceptor::default();
    let query = dns::query(9, "example.com", dns::A);
    let response = Message::answering(&query, []).encode();

    assert_eq!(resolve(&interceptor, "example.com", dns::TXT), None);
    for payload in [&response[..], b"not dns", &query[..query.len() - 1], &[]] {
        assert_eq!(interceptor.intercept(payload, |_| UNMATCHED), None);
    }
}

#[test]
fn full_pool_reassigns_the_least_recently_used_address() {
    let pool = SyntheticAddressPool::with_capacity(3);
    let a = pool.allocate("a.example").unwrap();
    let b = pool.allocate("b.example").unwrap();
    let c = pool.allocate("c.example").unwrap();
    assert_eq!(pool.lookup(a.into()).as_deref(), Some("a.example"));
    assert_eq!(pool.allocate("b.example"), Some(b));

    let d = pool.allocate("d.example").unwrap();

    assert_eq!(d, c);
    assert_eq!(pool.lookup(c.into()).as_deref(), Some("d.example"));
    assert_eq!(pool.lookup(a.into()).as_deref(), Some("a.example"));
    assert_eq!(pool.lookup(b.into()).as_deref(), Some("b.example"));
    assert_eq!(pool.len(), 3);

    pool.reset();
    assert_eq!(pool.lookup(a.into()), None);
}

#[test]
fn synthetic_range_is_exactly_the_benchmarking_network() {
    let inside = [
        "198.18.0.0",
        "198.18.0.1",
        "198.19.255.255",
        "::ffff:198.18.0.1",
    ];
    let outside = ["198.17.255.255", "198.20.0.0", "10.0.0.1", "2001:db8::1"];

    for address in inside {
        assert!(
            SyntheticAddressPool::is_synthetic(address.parse().unwrap()),
            "{address}"
        );
    }
    for address in outside {
        assert!(
            !SyntheticAddressPool::is_synthetic(address.parse().unwrap()),
            "{address}"
        );
    }
    let pool = SyntheticAddressPool::default();
    let assigned = pool.allocate("example.com").unwrap();
    assert_eq!(
        pool.lookup(assigned.to_ipv6_mapped().into()).as_deref(),
        Some("example.com")
    );
    for unassigned in ["198.18.0.0", "198.18.0.2", "198.19.255.255"] {
        assert_eq!(pool.lookup(unassigned.parse().unwrap()), None);
    }
}
