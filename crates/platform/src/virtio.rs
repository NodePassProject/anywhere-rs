use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::os::fd::OwnedFd;

use anywhere_engine::OutboundPacket;
use rustix::io::writev;

use super::BATCH;

pub(super) const HEADER_LEN: usize = 10;
const IPV4_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_HEADER_LEN: usize = 20;
const TCP_CHECKSUM_OFFSET: usize = 16;
const TCP_PROTOCOL: u8 = 6;
const NEEDS_CHECKSUM: u8 = 1;
const DATA_VALID: u8 = 2;
const GSO_NONE: u8 = 0;
const GSO_TCPV4: u8 = 1;
const GSO_TCPV6: u8 = 4;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;

pub(super) fn is_supported(frame: &[u8]) -> bool {
    if frame.len() <= HEADER_LEN || frame[0] & !(NEEDS_CHECKSUM | DATA_VALID) != 0 {
        return false;
    }
    match (frame[1], frame[HEADER_LEN] >> 4) {
        (GSO_NONE, _) => true,
        (GSO_TCPV4, 4) | (GSO_TCPV6, 6) => frame[4..6] != [0, 0],
        _ => false,
    }
}

pub(super) fn write(fd: &OwnedFd, pending: &VecDeque<OutboundPacket>) -> io::Result<usize> {
    let first = pending[0].as_bytes();
    let ip_header_len = match first.first() {
        Some(0x45)
            if first.len() > IPV4_HEADER_LEN + TCP_HEADER_LEN && first[9] == TCP_PROTOCOL =>
        {
            IPV4_HEADER_LEN
        }
        Some(0x60)
            if first.len() > IPV6_HEADER_LEN + TCP_HEADER_LEN && first[6] == TCP_PROTOCOL =>
        {
            IPV6_HEADER_LEN
        }
        _ => 0,
    };
    if pending.len() == 1
        || ip_header_len == 0
        || first[ip_header_len + 12..ip_header_len + 14] != [0x50, ACK]
    {
        return write_packet(fd, first);
    }

    let offset = ip_header_len + TCP_HEADER_LEN;
    let sequence = u32::from_be_bytes(
        first[ip_header_len + 4..ip_header_len + 8]
            .try_into()
            .unwrap(),
    );
    let mut slices = [IoSlice::new(&[]); BATCH + 1];
    let mut count = 1;
    let mut len = first.len();
    let mut push = false;
    for next in pending.iter().skip(1).take(BATCH - 1) {
        if next.len() <= offset
            || next.len() > first.len()
            || len + next.len() - offset > u16::MAX as usize
            || !same_headers(first, next, ip_header_len)
            || next[ip_header_len + 4..ip_header_len + 8]
                != sequence.wrapping_add((len - offset) as u32).to_be_bytes()
        {
            break;
        }
        count += 1;
        slices[count] = IoSlice::new(&next[offset..]);
        len += next.len() - offset;
        push = next[ip_header_len + 13] & PSH != 0;
        if push || next.len() != first.len() {
            break;
        }
    }
    if count == 1 {
        return write_packet(fd, first);
    }

    let mut header = [0; HEADER_LEN + IPV6_HEADER_LEN + TCP_HEADER_LEN];
    header[0] = NEEDS_CHECKSUM;
    header[1] = if ip_header_len == IPV4_HEADER_LEN {
        GSO_TCPV4
    } else {
        GSO_TCPV6
    };
    header[2..4].copy_from_slice(&(offset as u16).to_ne_bytes());
    header[4..6].copy_from_slice(&((first.len() - offset) as u16).to_ne_bytes());
    header[6..8].copy_from_slice(&(ip_header_len as u16).to_ne_bytes());
    header[8..10].copy_from_slice(&(TCP_CHECKSUM_OFFSET as u16).to_ne_bytes());
    let packet = &mut header[HEADER_LEN..HEADER_LEN + offset];
    packet.copy_from_slice(&first[..offset]);
    if push {
        packet[ip_header_len + 13] |= PSH;
    }
    update_lengths(packet, ip_header_len, len);
    slices[0] = IoSlice::new(&header[..HEADER_LEN + offset]);
    slices[1] = IoSlice::new(&first[offset..]);
    write_frame(fd, &slices[..=count], len)?;
    Ok(count)
}

fn write_packet(fd: &OwnedFd, packet: &[u8]) -> io::Result<usize> {
    let slices = [IoSlice::new(&[0; HEADER_LEN]), IoSlice::new(packet)];
    write_frame(fd, &slices, packet.len())?;
    Ok(1)
}

fn write_frame(fd: &OwnedFd, slices: &[IoSlice<'_>], len: usize) -> io::Result<()> {
    if writev(fd, slices)? != HEADER_LEN + len {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial TUN frame write",
        ));
    }
    Ok(())
}

fn same_headers(first: &[u8], next: &[u8], ip_header_len: usize) -> bool {
    let network = if ip_header_len == IPV4_HEADER_LEN {
        first[..2] == next[..2] && first[4..10] == next[4..10] && first[12..20] == next[12..20]
    } else {
        first[..4] == next[..4] && first[6..40] == next[6..40]
    };
    let first = &first[ip_header_len..];
    let next = &next[ip_header_len..];
    network
        && first[..4] == next[..4]
        && first[8..13] == next[8..13]
        && next[13] & !PSH == ACK
        && first[14..16] == next[14..16]
        && first[18..20] == next[18..20]
}

fn update_lengths(packet: &mut [u8], ip_header_len: usize, len: usize) {
    let tcp_len = (len - ip_header_len) as u16;
    let addresses = if ip_header_len == IPV4_HEADER_LEN {
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet[10..12].fill(0);
        let checksum = !ones_complement_sum(&packet[..ip_header_len], 0);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        &packet[12..20]
    } else {
        packet[4..6].copy_from_slice(&tcp_len.to_be_bytes());
        &packet[8..40]
    };
    let seed = ones_complement_sum(addresses, u32::from(tcp_len) + u32::from(TCP_PROTOCOL));
    let checksum = ip_header_len + TCP_CHECKSUM_OFFSET;
    packet[checksum..checksum + 2].copy_from_slice(&seed.to_be_bytes());
}

fn ones_complement_sum(bytes: &[u8], mut sum: u32) -> u16 {
    for pair in bytes.as_chunks::<2>().0 {
        sum += u32::from(u16::from_be_bytes(*pair));
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}
