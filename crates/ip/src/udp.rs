use std::{
    net::{IpAddr, SocketAddr},
    ops::Range,
    sync::Arc,
};

use crate::{
    checksum,
    packet::{OutboundPacket, allocate},
    wire::{
        HOP_LIMIT,
        icmp::{self, Message},
        ipv4::{self, Ipv4Header},
        ipv6::{self, Ipv6Header},
        protocol,
        udp::{self, UdpHeader},
        write_u16,
    },
};

#[derive(Clone, Debug)]
pub struct InboundDatagram {
    source: SocketAddr,
    destination: SocketAddr,
    packet: Box<[u8]>,
    payload: Range<usize>,
}

impl InboundDatagram {
    pub(crate) fn new(
        source: SocketAddr,
        destination: SocketAddr,
        packet: &[u8],
        payload: Range<usize>,
    ) -> Self {
        Self {
            source,
            destination,
            packet: packet.into(),
            payload,
        }
    }

    pub fn source(&self) -> SocketAddr {
        self.source
    }

    pub fn destination(&self) -> SocketAddr {
        self.destination
    }

    pub fn payload(&self) -> &[u8] {
        &self.packet[self.payload.clone()]
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unreachable {
    Network,
    Host,
    Port,
}

impl Unreachable {
    fn code_v4(self) -> u8 {
        match self {
            Self::Network => 0,
            Self::Host => 1,
            Self::Port => 3,
        }
    }

    fn code_v6(self) -> u8 {
        match self {
            Self::Network => 0,
            Self::Host => 3,
            Self::Port => 4,
        }
    }
}

impl OutboundPacket {
    pub fn datagram(payload: &[u8], source: SocketAddr, destination: SocketAddr) -> Option<Self> {
        Self::datagram_with(source, destination, payload.len(), |buffer| {
            buffer.copy_from_slice(payload);
            Some(payload.len())
        })
    }

    pub fn datagram_with(
        source: SocketAddr,
        destination: SocketAddr,
        capacity: usize,
        fill: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) -> Option<Self> {
        let header_len = match (source.ip(), destination.ip()) {
            (IpAddr::V4(_), IpAddr::V4(_)) => ipv4::HEADER_LEN,
            (IpAddr::V6(_), IpAddr::V6(_)) => ipv6::HEADER_LEN,
            _ => return None,
        };
        let limit = usize::from(u16::MAX) - udp::HEADER_LEN - (ipv6::HEADER_LEN - header_len);
        if capacity > limit {
            return None;
        }
        let transport = header_len + udp::HEADER_LEN;
        let mut buffer = allocate(transport + capacity);
        let bytes = Arc::get_mut(&mut buffer)?;
        let filled = fill(&mut bytes[transport..])?.min(capacity);
        let udp_len = udp::HEADER_LEN + filled;
        UdpHeader {
            source_port: source.port(),
            destination_port: destination.port(),
            total_len: udp_len,
        }
        .write(&mut bytes[header_len..]);
        match (source.ip(), destination.ip()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                Ipv4Header::new(header_len + udp_len, protocol::UDP, source, destination)
                    .write(bytes);
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                Ipv6Header::new(udp_len, protocol::UDP, source, destination).write(bytes);
                let datagram = &mut bytes[header_len..header_len + udp_len];
                let pseudo_header = checksum::pseudo_header(
                    &source.octets(),
                    &destination.octets(),
                    protocol::UDP,
                    udp_len as u16,
                );
                let value = checksum::finish(pseudo_header + u64::from(checksum::sum(datagram)));
                datagram[6..8].copy_from_slice(if value == [0, 0] {
                    &[0xFF, 0xFF]
                } else {
                    &value
                });
            }
            _ => return None,
        }
        Some(Self::from_buffer(buffer, 0, header_len + udp_len))
    }

    pub fn unreachable(reason: Unreachable, datagram: &InboundDatagram) -> Option<Self> {
        match (datagram.source.ip(), datagram.destination.ip()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => Some(
                Message {
                    kind: icmp::v4::UNREACHABLE,
                    code: reason.code_v4(),
                    parameter: 0,
                }
                .error_v4(&datagram.packet, destination, source),
            ),
            (IpAddr::V6(source), IpAddr::V6(destination)) => Some(
                Message {
                    kind: icmp::v6::UNREACHABLE,
                    code: reason.code_v6(),
                    parameter: 0,
                }
                .error_v6(&datagram.packet, destination, source),
            ),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct DatagramTemplate {
    prototype: [u8; ipv6::HEADER_LEN + udp::HEADER_LEN],
    header_len: usize,
    fixed_sum: u64,
}

impl DatagramTemplate {
    pub fn new(source: SocketAddr, destination: SocketAddr) -> Option<Self> {
        let mut prototype = [0u8; ipv6::HEADER_LEN + udp::HEADER_LEN];
        let network_len = match (source.ip(), destination.ip()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                prototype[0] = 0x45;
                prototype[8] = HOP_LIMIT;
                prototype[9] = protocol::UDP;
                prototype[12..16].copy_from_slice(&source.octets());
                prototype[16..20].copy_from_slice(&destination.octets());
                ipv4::HEADER_LEN
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                prototype[0] = 0x60;
                prototype[6] = protocol::UDP;
                prototype[7] = HOP_LIMIT;
                prototype[8..24].copy_from_slice(&source.octets());
                prototype[24..40].copy_from_slice(&destination.octets());
                ipv6::HEADER_LEN
            }
            _ => return None,
        };
        write_u16(&mut prototype, network_len, source.port());
        write_u16(&mut prototype, network_len + 2, destination.port());
        let fixed_sum = if network_len == ipv6::HEADER_LEN {
            u64::from(checksum::sum(&prototype[8..ipv6::HEADER_LEN + 4]))
                + checksum::word(u16::from(protocol::UDP))
        } else {
            u64::from(checksum::sum(&prototype[..ipv4::HEADER_LEN]))
        };
        Some(Self {
            prototype,
            header_len: network_len + udp::HEADER_LEN,
            fixed_sum,
        })
    }

    pub fn header_len(&self) -> usize {
        self.header_len
    }

    pub fn max_payload_len(&self) -> usize {
        usize::from(u16::MAX) - udp::HEADER_LEN - (ipv6::HEADER_LEN - self.network_len())
    }

    pub fn needs_payload_sum(&self) -> bool {
        self.network_len() == ipv6::HEADER_LEN
    }

    pub fn payload_sum(payload: &[u8]) -> u16 {
        u16::from_be_bytes(checksum::sum(payload).to_ne_bytes())
    }

    pub fn write(&self, header: &mut [u8], payload: &[u8]) -> bool {
        let payload_sum = if self.needs_payload_sum() {
            Self::payload_sum(payload)
        } else {
            0
        };
        self.write_with_sum(header, payload.len(), payload_sum)
    }

    pub fn write_with_sum(&self, header: &mut [u8], payload_len: usize, payload_sum: u16) -> bool {
        if payload_len > self.max_payload_len() || header.len() < self.header_len {
            return false;
        }
        let network_len = self.network_len();
        let header = &mut header[..self.header_len];
        header.copy_from_slice(&self.prototype[..self.header_len]);
        let udp_len = (udp::HEADER_LEN + payload_len) as u16;
        write_u16(header, network_len + 4, udp_len);
        if network_len == ipv6::HEADER_LEN {
            write_u16(header, 4, udp_len);
            let value = checksum::finish(
                self.fixed_sum + 2 * checksum::word(udp_len) + checksum::word(payload_sum),
            );
            header[network_len + 6..].copy_from_slice(if value == [0, 0] {
                &[0xFF, 0xFF]
            } else {
                &value
            });
        } else {
            let total_len = udp_len + ipv4::HEADER_LEN as u16;
            let identification = ipv4::next_identification();
            write_u16(header, 2, total_len);
            write_u16(header, 4, identification);
            let value = checksum::finish(
                self.fixed_sum + checksum::word(total_len) + checksum::word(identification),
            );
            header[10..12].copy_from_slice(&value);
        }
        true
    }

    fn network_len(&self) -> usize {
        self.header_len - udp::HEADER_LEN
    }
}
