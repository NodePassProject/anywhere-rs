use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use anywhere_core::networking::dns::{DnsFamily, DnsHosts, DnsPolicy, DnsResolver, DnsUpstream};
use anywhere_core::networking::transport::Dialer;
use anywhere_test_support::dns::{self, Message, Record};
use tokio::net::UdpSocket;

const REAL_V4: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const REAL_V6: Ipv6Addr = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 7);
const SYNTHETIC: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 5);

struct Server {
    upstream: DnsUpstream,
    queries: Arc<AtomicUsize>,
}

impl Server {
    async fn start(respond: impl Fn(&[u8]) -> Message + Send + 'static) -> Self {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = socket.local_addr().unwrap();
        let queries = Arc::new(AtomicUsize::new(0));
        let counter = queries.clone();
        tokio::spawn(async move {
            let mut buffer = [0; 1500];
            while let Ok((len, client)) = socket.recv_from(&mut buffer).await {
                counter.fetch_add(1, Ordering::Relaxed);
                let response = respond(&buffer[..len]).encode();
                socket.send_to(&response, client).await.unwrap();
            }
        });
        Self {
            upstream: DnsUpstream::Udp(address),
            queries,
        }
    }

    async fn authoritative() -> Self {
        Self::start(|query| {
            let question = Message::parse(query);
            let answers = match (question.domain.as_str(), question.kind) {
                ("example.com", dns::A) => vec![
                    Record::address("example.com", 60, SYNTHETIC),
                    Record::address("example.com", 60, REAL_V4),
                ],
                ("example.com", dns::AAAA) => vec![Record::address("example.com", 60, REAL_V6)],
                _ => Vec::new(),
            };
            Message::answering(query, answers)
        })
        .await
    }

    fn queries(&self) -> usize {
        self.queries.load(Ordering::Relaxed)
    }
}

#[tokio::test]
async fn resolves_both_families_ipv4_first_without_synthetic_addresses() {
    let server = Server::authoritative().await;
    let resolver = DnsResolver::new(Dialer::system(), server.upstream.clone());

    let both = resolver.resolve("example.com").await.unwrap();
    let ipv6 = resolver
        .resolve_family("Example.com.", DnsFamily::Ipv6)
        .await
        .unwrap();

    assert_eq!(both, [IpAddr::from(REAL_V4), IpAddr::from(REAL_V6)]);
    assert_eq!(ipv6, [IpAddr::from(REAL_V6)]);
    assert!(resolver.resolve("missing.example").await.is_err());
}

#[tokio::test]
async fn answers_are_cached_until_the_network_changes() {
    let server = Server::authoritative().await;
    let resolver = DnsResolver::new(Dialer::system(), server.upstream.clone());

    let first = resolver.resolve("example.com").await.unwrap();
    assert_eq!(resolver.resolve("example.com").await.unwrap(), first);
    assert_eq!(server.queries(), 2);

    resolver.network_changed();
    assert_eq!(resolver.resolve("example.com").await.unwrap(), first);
    assert_eq!(server.queries(), 4);
}

#[tokio::test]
async fn host_mappings_and_literals_bypass_the_upstream() {
    let server = Server::authoritative().await;
    let mapped: IpAddr = Ipv4Addr::new(192, 168, 1, 9).into();
    let resolver = DnsResolver::new(Dialer::system(), server.upstream.clone())
        .with_hosts(DnsHosts::from_iter([("example.com", mapped)]));

    assert_eq!(resolver.resolve("example.com").await.unwrap(), [mapped]);
    assert_eq!(
        resolver.resolve("192.0.2.1").await.unwrap(),
        [IpAddr::from([192, 0, 2, 1])]
    );
    assert_eq!(
        resolver.resolve("[2001:db8::7]").await.unwrap(),
        [IpAddr::from(REAL_V6)]
    );
    assert_eq!(server.queries(), 0);
}

#[tokio::test]
async fn failing_upstream_falls_through_to_the_next() {
    let broken = Server::start(|query| Message::failing(query, 2)).await;
    let working = Server::authoritative().await;
    let policy = DnsPolicy::new([broken.upstream.clone(), working.upstream.clone()]);
    let resolver = DnsResolver::with_policy(Dialer::system(), policy);

    let addresses = resolver
        .resolve_family("example.com", DnsFamily::Ipv4)
        .await
        .unwrap();

    assert_eq!(addresses, [IpAddr::from(REAL_V4)]);
    assert_eq!((broken.queries(), working.queries()), (1, 1));
}
