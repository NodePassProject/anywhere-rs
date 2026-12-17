use std::net::{Ipv4Addr, Ipv6Addr};

use super::{
    ipv4::{self, Ipv4Header},
    ipv6::{self, Ipv6Header},
    protocol, write_u32,
};
use crate::{checksum, packet::OutboundPacket};

pub(crate) const HEADER_LEN: usize = 8;

pub(crate) mod v4 {
    pub(crate) const ECHO_REPLY: u8 = 0;
    pub(crate) const UNREACHABLE: u8 = 3;
    pub(crate) const ECHO_REQUEST: u8 = 8;
    pub(crate) const PROTOCOL_UNREACHABLE: u8 = 2;
}

pub(crate) mod v6 {
    pub(crate) const UNREACHABLE: u8 = 1;
    pub(crate) const PARAMETER_PROBLEM: u8 = 4;
    pub(crate) const ECHO_REQUEST: u8 = 128;
    pub(crate) const ECHO_REPLY: u8 = 129;
    pub(crate) const UNRECOGNIZED_NEXT_HEADER: u8 = 1;
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Message {
    pub(crate) kind: u8,
    pub(crate) code: u8,
    pub(crate) parameter: u32,
}

impl Message {
    pub(crate) fn error_v4(
        self,
        quoting: &[u8],
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> OutboundPacket {
        let quoted = &quoting[..quoting.len().min(ipv4::HEADER_LEN + 8)];
        let length = ipv4::HEADER_LEN + HEADER_LEN + quoted.len();
        OutboundPacket::build(length, |packet| {
            Ipv4Header::new(length, protocol::ICMP, source, destination).write(packet);
            self.write(&mut packet[ipv4::HEADER_LEN..], quoted);
            store_checksum(packet, ipv4::HEADER_LEN, 0);
        })
    }

    pub(crate) fn error_v6(
        self,
        quoting: &[u8],
        source: Ipv6Addr,
        destination: Ipv6Addr,
    ) -> OutboundPacket {
        let limit = ipv6::MINIMUM_MTU - ipv6::HEADER_LEN - HEADER_LEN;
        let quoted = &quoting[..quoting.len().min(limit)];
        let payload_len = HEADER_LEN + quoted.len();
        OutboundPacket::build(ipv6::HEADER_LEN + payload_len, |packet| {
            Ipv6Header::new(payload_len, protocol::ICMPV6, source, destination).write(packet);
            self.write(&mut packet[ipv6::HEADER_LEN..], quoted);
            store_checksum_v6(packet, source, destination);
        })
    }

    fn write(self, message: &mut [u8], quoted: &[u8]) {
        message[0] = self.kind;
        message[1] = self.code;
        write_u32(message, 4, self.parameter);
        message[HEADER_LEN..HEADER_LEN + quoted.len()].copy_from_slice(quoted);
    }
}

pub(crate) fn store_checksum(packet: &mut [u8], start: usize, pseudo_header: u64) {
    packet[start + 2..start + 4].fill(0);
    let checksum = checksum::finish(pseudo_header + u64::from(checksum::sum(&packet[start..])));
    packet[start + 2..start + 4].copy_from_slice(&checksum);
}

pub(crate) fn store_checksum_v6(packet: &mut [u8], source: Ipv6Addr, destination: Ipv6Addr) {
    let length = (packet.len() - ipv6::HEADER_LEN) as u16;
    let pseudo_header = checksum::pseudo_header(
        &source.octets(),
        &destination.octets(),
        protocol::ICMPV6,
        length,
    );
    store_checksum(packet, ipv6::HEADER_LEN, pseudo_header);
}
