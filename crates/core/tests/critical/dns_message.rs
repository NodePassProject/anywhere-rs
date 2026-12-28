use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use anywhere_core::networking::dns::{
    DnsQuestion, TYPE_A, TYPE_AAAA, TYPE_HTTPS, build_query, parse_response,
};
use anywhere_test_support::SeededRandom;
use anywhere_test_support::dns::{self, Message, Record};

fn v4(last: u8) -> IpAddr {
    Ipv4Addr::new(203, 0, 113, last).into()
}

fn v6(last: u16) -> IpAddr {
    Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last).into()
}

#[test]
fn question_is_read_and_answered_for_an_independent_client() {
    let addresses = [v4(1), v6(1), v4(2), v6(2)];

    let query = dns::query(0x1234, "WWW.Example.com", dns::A);
    let question = DnsQuestion::parse(&query).unwrap();
    assert_eq!(question.id, 0x1234);
    assert_eq!(question.domain, "www.example.com");
    assert_eq!(question.qtype, TYPE_A);
    let answer = Message::parse(&question.answer(&addresses, 300));
    assert!(answer.is_response());
    assert_eq!(answer.response_code(), 0);
    assert_eq!((answer.id, answer.kind), (0x1234, dns::A));
    assert_eq!(answer.domain.to_lowercase(), "www.example.com");
    assert_eq!(answer.addresses(), [v4(1), v4(2)]);
    assert!(answer.answers.iter().all(|record| record.ttl == 300));

    let query = dns::query(0x4321, "www.example.com", dns::AAAA);
    let question = DnsQuestion::parse(&query).unwrap();
    let answer = Message::parse(&question.answer(&addresses, 300));
    assert_eq!(answer.addresses(), [v6(1), v6(2)]);
}

#[test]
fn answer_is_truncated_at_the_size_the_client_accepts() {
    let addresses: Vec<_> = (0..60).map(v4).collect();

    let query = dns::query(1, "example.com", dns::A);
    let answer = DnsQuestion::parse(&query).unwrap().answer(&addresses, 300);
    assert!(answer.len() <= 512);
    let answer = Message::parse(&answer);
    assert!(answer.is_truncated());
    assert_eq!(answer.addresses(), addresses[..answer.answers.len()]);
    assert!(!answer.answers.is_empty());

    let query = dns::query_accepting(1, "example.com", dns::A, 1232);
    let answer = DnsQuestion::parse(&query).unwrap().answer(&addresses, 300);
    let answer = Message::parse(&answer);
    assert!(!answer.is_truncated());
    assert_eq!(answer.addresses(), addresses);
}

#[test]
fn upstream_query_is_readable_by_an_independent_server() {
    for kind in [TYPE_A, TYPE_AAAA, TYPE_HTTPS] {
        let query = Message::parse(&build_query("Example.COM.", kind, 7).unwrap());
        assert!(!query.is_response());
        assert_eq!(query.flags & 0x0100, 0x0100);
        assert_eq!((query.id, query.kind), (7, kind));
        assert_eq!(query.domain, "example.com");
    }
    assert!(build_query("not a name", TYPE_A, 7).is_err());
}

#[test]
fn response_follows_aliases_and_takes_the_shortest_lifetime() {
    let query = build_query("www.example.com", TYPE_A, 7).unwrap();
    let question = DnsQuestion::parse(&query).unwrap();
    let resolve = |alias_ttl| {
        let records = [
            Record::alias("www.example.com", 600, "cdn.example.net"),
            Record::alias("cdn.example.net", alias_ttl, "edge.example.net"),
            Record::address("edge.example.net", 300, v4(1)),
            Record::address("edge.example.net", 30, v4(2)),
            Record::address("edge.example.net", 5, v6(1)),
            Record::address("elsewhere.example.net", 1, v4(3)),
        ];
        parse_response(&Message::answering(&query, records).encode(), &question).unwrap()
    };

    let answer = resolve(60);
    assert_eq!(answer.addresses, [v4(1), v4(2)]);
    assert_eq!(answer.ttl, 30);
    assert_eq!(answer.ech_config_list, None);
    assert_eq!(resolve(20).ttl, 20);
}

#[test]
fn response_to_another_question_is_rejected() {
    let query = build_query("example.com", TYPE_A, 7).unwrap();
    let question = DnsQuestion::parse(&query).unwrap();
    let record = Record::address("example.com", 60, v4(1));
    let genuine = Message::answering(&query, [record.clone()]);
    assert!(parse_response(&genuine.encode(), &question).is_ok());

    let forgeries = [
        Message {
            id: 8,
            ..genuine.clone()
        },
        Message {
            domain: "example.org".into(),
            ..genuine.clone()
        },
        Message {
            kind: dns::AAAA,
            ..genuine.clone()
        },
        Message {
            flags: genuine.flags & 0x7fff,
            ..genuine.clone()
        },
        Message::failing(&query, 3),
        Message::answering(
            &query,
            [
                Record::alias("example.com", 60, "loop.example.com"),
                Record::alias("loop.example.com", 60, "example.com"),
            ],
        ),
    ];
    for forgery in forgeries {
        let result = parse_response(&forgery.encode(), &question);
        assert!(result.is_err(), "{forgery:?}");
    }
}

#[test]
fn malformed_messages_are_refused_without_panicking() {
    let query = build_query("www.example.com", TYPE_A, 7).unwrap();
    let question = DnsQuestion::parse(&query).unwrap();
    let response = question.answer(&[v4(1), v4(2)], 300);
    assert!(parse_response(&response, &question).is_ok());

    for len in 0..response.len() {
        assert!(parse_response(&response[..len], &question).is_err());
    }
    for len in 0..query.len() {
        assert!(DnsQuestion::parse(&query[..len]).is_err());
    }
    let owner = query.len();
    for pointer in [owner, owner + 2, response.len(), 0] {
        let mut looping = response.clone();
        looping[owner..owner + 2].copy_from_slice(&(0xc000 | pointer as u16).to_be_bytes());
        assert!(parse_response(&looping, &question).is_err());
    }

    let mut random = SeededRandom::new(12);
    for _ in 0..20_000 {
        let mut damaged = response.clone();
        for _ in 0..=random.below(3) {
            let index = random.below(damaged.len());
            damaged[index] = random.next_u64() as u8;
        }
        let _ = parse_response(&damaged, &question);
        let _ = DnsQuestion::parse(&damaged).map(|question| question.answer(&[v4(1)], 1));
    }
}
