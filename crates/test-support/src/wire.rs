use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::ops::BitOr;

const ICMP: u8 = 1;
const TCP: u8 = 6;
const UDP: u8 = 17;
const ICMPV6: u8 = 58;
const HOP_LIMIT: u8 = 64;
const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP_HEADER: usize = 20;
const UDP_HEADER: usize = 8;
const ICMP_HEADER: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    V4,
    V6,
}

impl Family {
    pub const ALL: [Self; 2] = [Self::V4, Self::V6];
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Flow {
    pub client: SocketAddr,
    pub server: SocketAddr,
}

impl Flow {
    pub fn new(family: Family) -> Self {
        match family {
            Family::V4 => Self::between(([10, 8, 0, 2], 50_000), ([93, 184, 216, 34], 443)),
            Family::V6 => Self::between(
                (Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2), 50_000),
                (Ipv6Addr::new(0x2606, 0x2800, 0x220, 1, 0, 0, 0, 1), 443),
            ),
        }
    }

    pub fn between(client: impl Into<SocketAddr>, server: impl Into<SocketAddr>) -> Self {
        Self {
            client: client.into(),
            server: server.into(),
        }
    }

    pub fn from_port(mut self, port: u16) -> Self {
        self.client.set_port(port);
        self
    }

    pub fn to_port(mut self, port: u16) -> Self {
        self.server.set_port(port);
        self
    }

    pub fn to(mut self, server: impl Into<SocketAddr>) -> Self {
        self.server = server.into();
        self
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpFlags(u8);

impl TcpFlags {
    pub const FIN: Self = Self(0x01);
    pub const SYN: Self = Self(0x02);
    pub const RST: Self = Self(0x04);
    pub const PSH: Self = Self(0x08);
    pub const ACK: Self = Self(0x10);

    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }
}

impl BitOr for TcpFlags {
    type Output = Self;

    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TcpSegment {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub sequence: u32,
    pub acknowledgment: u32,
    pub flags: TcpFlags,
    pub window: u16,
    pub options: Vec<u8>,
    pub payload: Vec<u8>,
}

impl TcpSegment {
    pub fn new(source: SocketAddr, destination: SocketAddr, flags: TcpFlags) -> Self {
        Self {
            source,
            destination,
            sequence: 0,
            acknowledgment: 0,
            flags,
            window: u16::MAX,
            options: Vec::new(),
            payload: Vec::new(),
        }
    }

    pub fn sequence_len(&self) -> u32 {
        let control = self.flags.contains(TcpFlags::SYN) || self.flags.contains(TcpFlags::FIN);
        self.payload.len() as u32 + u32::from(control)
    }

    pub fn encode(&self) -> Vec<u8> {
        assert!(
            self.options.len().is_multiple_of(4),
            "TCP options must be padded to 32-bit words"
        );
        let header_len = TCP_HEADER + self.options.len();
        let mut segment = Vec::with_capacity(header_len + self.payload.len());
        segment.extend(self.source.port().to_be_bytes());
        segment.extend(self.destination.port().to_be_bytes());
        segment.extend(self.sequence.to_be_bytes());
        segment.extend(self.acknowledgment.to_be_bytes());
        segment.push(((header_len / 4) << 4) as u8);
        segment.push(self.flags.0);
        segment.extend(self.window.to_be_bytes());
        segment.extend([0; 4]);
        segment.extend(&self.options);
        segment.extend(&self.payload);
        let (source, destination) = (self.source.ip(), self.destination.ip());
        let checksum = fold(sum(
            pseudo_header(source, destination, TCP, segment.len()),
            &segment,
        ));
        segment[16..18].copy_from_slice(&checksum.to_be_bytes());
        encapsulate(source, destination, TCP, &segment)
    }

    #[track_caller]
    pub fn decode(packet: &[u8]) -> Self {
        match Packet::decode(packet) {
            Packet::Tcp(segment) => segment,
            other => panic!("expected a TCP segment, found {other:?}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpDatagram {
    pub source: SocketAddr,
    pub destination: SocketAddr,
    pub payload: Vec<u8>,
}

impl UdpDatagram {
    pub fn new(source: SocketAddr, destination: SocketAddr, payload: impl Into<Vec<u8>>) -> Self {
        Self {
            source,
            destination,
            payload: payload.into(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut datagram = Vec::with_capacity(UDP_HEADER + self.payload.len());
        datagram.extend(self.source.port().to_be_bytes());
        datagram.extend(self.destination.port().to_be_bytes());
        datagram.extend(((UDP_HEADER + self.payload.len()) as u16).to_be_bytes());
        datagram.extend([0; 2]);
        datagram.extend(&self.payload);
        let (source, destination) = (self.source.ip(), self.destination.ip());
        let checksum = match fold(sum(
            pseudo_header(source, destination, UDP, datagram.len()),
            &datagram,
        )) {
            0 => u16::MAX,
            checksum => checksum,
        };
        datagram[6..8].copy_from_slice(&checksum.to_be_bytes());
        encapsulate(source, destination, UDP, &datagram)
    }

    #[track_caller]
    pub fn decode(packet: &[u8]) -> Self {
        match Packet::decode(packet) {
            Packet::Udp(datagram) => datagram,
            other => panic!("expected a UDP datagram, found {other:?}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcmpMessage {
    pub source: IpAddr,
    pub destination: IpAddr,
    pub kind: u8,
    pub code: u8,
    pub body: Vec<u8>,
}

impl IcmpMessage {
    #[track_caller]
    pub fn decode(packet: &[u8]) -> Self {
        match Packet::decode(packet) {
            Packet::Icmp(message) => message,
            other => panic!("expected an ICMP message, found {other:?}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Packet {
    Tcp(TcpSegment),
    Udp(UdpDatagram),
    Icmp(IcmpMessage),
}

impl Packet {
    #[track_caller]
    pub fn decode(packet: &[u8]) -> Self {
        let (source, destination, protocol, payload) = decapsulate(packet);
        let pseudo = pseudo_header(source, destination, protocol, payload.len());
        match protocol {
            TCP => {
                assert!(payload.len() >= TCP_HEADER, "truncated TCP header");
                let header_len = usize::from(payload[12] >> 4) * 4;
                assert!(
                    (TCP_HEADER..=payload.len()).contains(&header_len),
                    "invalid TCP data offset"
                );
                assert_eq!(fold(sum(pseudo, payload)), 0, "TCP checksum");
                Self::Tcp(TcpSegment {
                    source: SocketAddr::new(source, word(payload, 0)),
                    destination: SocketAddr::new(destination, word(payload, 2)),
                    sequence: long(payload, 4),
                    acknowledgment: long(payload, 8),
                    flags: TcpFlags(payload[13] & 0x3f),
                    window: word(payload, 14),
                    options: payload[TCP_HEADER..header_len].to_vec(),
                    payload: payload[header_len..].to_vec(),
                })
            }
            UDP => {
                assert!(payload.len() >= UDP_HEADER, "truncated UDP header");
                assert_eq!(usize::from(word(payload, 4)), payload.len(), "UDP length");
                if word(payload, 6) == 0 {
                    assert!(source.is_ipv4(), "IPv6 requires a UDP checksum");
                } else {
                    assert_eq!(fold(sum(pseudo, payload)), 0, "UDP checksum");
                }
                Self::Udp(UdpDatagram {
                    source: SocketAddr::new(source, word(payload, 0)),
                    destination: SocketAddr::new(destination, word(payload, 2)),
                    payload: payload[UDP_HEADER..].to_vec(),
                })
            }
            ICMP | ICMPV6 => {
                assert!(payload.len() >= ICMP_HEADER, "truncated ICMP header");
                assert_eq!(protocol == ICMPV6, source.is_ipv6(), "ICMP version");
                let seed = if protocol == ICMPV6 { pseudo } else { 0 };
                assert_eq!(fold(sum(seed, payload)), 0, "ICMP checksum");
                Self::Icmp(IcmpMessage {
                    source,
                    destination,
                    kind: payload[0],
                    code: payload[1],
                    body: payload[ICMP_HEADER..].to_vec(),
                })
            }
            other => panic!("unexpected IP protocol {other}"),
        }
    }
}

fn word(bytes: &[u8], offset: usize) -> u16 {
    u16::from_be_bytes([bytes[offset], bytes[offset + 1]])
}

fn long(bytes: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn sum(seed: u64, bytes: &[u8]) -> u64 {
    bytes.chunks(2).fold(seed, |total, pair| {
        total + u64::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]))
    })
}

fn fold(mut total: u64) -> u16 {
    while total > 0xffff {
        total = (total & 0xffff) + (total >> 16);
    }
    !(total as u16)
}

fn pseudo_header(source: IpAddr, destination: IpAddr, protocol: u8, len: usize) -> u64 {
    let addresses = match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            sum(sum(0, &source.octets()), &destination.octets())
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            sum(sum(0, &source.octets()), &destination.octets())
        }
        _ => panic!("source and destination belong to different address families"),
    };
    addresses + u64::from(protocol) + len as u64
}

fn encapsulate(source: IpAddr, destination: IpAddr, protocol: u8, payload: &[u8]) -> Vec<u8> {
    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let mut packet = vec![0x45, 0];
            packet.extend(((IPV4_HEADER + payload.len()) as u16).to_be_bytes());
            packet.extend([0, 0, 0x40, 0, HOP_LIMIT, protocol, 0, 0]);
            packet.extend(source.octets());
            packet.extend(destination.octets());
            let checksum = fold(sum(0, &packet));
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            packet.extend(payload);
            packet
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let mut packet = vec![0x60, 0, 0, 0];
            packet.extend((payload.len() as u16).to_be_bytes());
            packet.extend([protocol, HOP_LIMIT]);
            packet.extend(source.octets());
            packet.extend(destination.octets());
            packet.extend(payload);
            packet
        }
        _ => panic!("source and destination belong to different address families"),
    }
}

#[track_caller]
fn decapsulate(packet: &[u8]) -> (IpAddr, IpAddr, u8, &[u8]) {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => {
            assert!(packet.len() >= IPV4_HEADER, "truncated IPv4 header");
            assert_eq!(packet[0], 0x45, "IPv4 header without options");
            assert_eq!(usize::from(word(packet, 2)), packet.len(), "IPv4 length");
            assert_eq!(fold(sum(0, &packet[..IPV4_HEADER])), 0, "IPv4 checksum");
            let source: [u8; 4] = packet[12..16].try_into().unwrap();
            let destination: [u8; 4] = packet[16..20].try_into().unwrap();
            (
                source.into(),
                destination.into(),
                packet[9],
                &packet[IPV4_HEADER..],
            )
        }
        Some(6) => {
            assert!(packet.len() >= IPV6_HEADER, "truncated IPv6 header");
            assert_eq!(
                usize::from(word(packet, 4)) + IPV6_HEADER,
                packet.len(),
                "IPv6 length"
            );
            let source: [u8; 16] = packet[8..24].try_into().unwrap();
            let destination: [u8; 16] = packet[24..40].try_into().unwrap();
            (
                source.into(),
                destination.into(),
                packet[6],
                &packet[IPV6_HEADER..],
            )
        }
        _ => panic!("not an IP packet"),
    }
}
