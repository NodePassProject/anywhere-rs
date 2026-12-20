use std::collections::VecDeque;
use std::io::{self, IoSlice};
use std::os::fd::OwnedFd;

use anywhere_engine::OutboundPacket;
use rustix::io::writev;

use super::BATCH;

pub(super) const HEADER_LENGTH: usize = 10;
const TCP_HEADER_LENGTH: usize = 20;
const NEEDS_CHECKSUM: u8 = 1;
const DATA_VALID: u8 = 2;
const TCP_IPV4: u8 = 1;
const TCP_IPV6: u8 = 4;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;

pub(super) fn validate(frame: &[u8]) -> io::Result<()> {
    if frame.len() <= HEADER_LENGTH || frame[0] & !(NEEDS_CHECKSUM | DATA_VALID) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid virtio header",
        ));
    }
    if frame[1] == 0 {
        return Ok(());
    }
    match (frame[1], frame[HEADER_LENGTH] >> 4) {
        (TCP_IPV4, 4) | (TCP_IPV6, 6) if frame[4..6] != [0, 0] => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported TUN segmentation",
        )),
    }
}

pub(super) fn write(fd: &OwnedFd, pending: &VecDeque<OutboundPacket>) -> io::Result<usize> {
    let first = pending[0].as_bytes();
    let ip_header_length = match first.first() {
        Some(0x45) if first.len() > 20 + TCP_HEADER_LENGTH && first[9] == 6 => 20,
        Some(0x60) if first.len() > 40 + TCP_HEADER_LENGTH && first[6] == 6 => 40,
        _ => 0,
    };
    if pending.len() == 1
        || ip_header_length == 0
        || first[ip_header_length + 12..ip_header_length + 14] != [0x50, ACK]
    {
        return write_packet(fd, first);
    }

    let offset = ip_header_length + TCP_HEADER_LENGTH;
    let sequence = u32::from_be_bytes(
        first[ip_header_length + 4..ip_header_length + 8]
            .try_into()
            .unwrap(),
    );
    let mut slices = [IoSlice::new(&[]); BATCH + 1];
    let mut count = 1;
    let mut length = first.len();
    let mut push = false;
    for next in pending.iter().skip(1).take(BATCH - 1) {
        if next.len() <= offset
            || next.len() > first.len()
            || length + next.len() - offset > u16::MAX as usize
            || !same_headers(first, next, ip_header_length)
            || next[ip_header_length + 4..ip_header_length + 8]
                != sequence
                    .wrapping_add((length - offset) as u32)
                    .to_be_bytes()
        {
            break;
        }
        count += 1;
        slices[count] = IoSlice::new(&next[offset..]);
        length += next.len() - offset;
        push = next[ip_header_length + 13] & PSH != 0;
        if push || next.len() != first.len() {
            break;
        }
    }
    if count == 1 {
        return write_packet(fd, first);
    }

    let mut header = [0; HEADER_LENGTH + 40 + TCP_HEADER_LENGTH];
    header[0] = NEEDS_CHECKSUM;
    header[1] = if ip_header_length == 20 {
        TCP_IPV4
    } else {
        TCP_IPV6
    };
    header[2..4].copy_from_slice(&(offset as u16).to_ne_bytes());
    header[4..6].copy_from_slice(&((first.len() - offset) as u16).to_ne_bytes());
    header[6..8].copy_from_slice(&(ip_header_length as u16).to_ne_bytes());
    header[8..10].copy_from_slice(&16u16.to_ne_bytes());
    let packet = &mut header[HEADER_LENGTH..HEADER_LENGTH + offset];
    packet.copy_from_slice(&first[..offset]);
    if push {
        packet[ip_header_length + 13] |= PSH;
    }
    update_lengths(packet, ip_header_length, length);
    slices[0] = IoSlice::new(&header[..HEADER_LENGTH + offset]);
    slices[1] = IoSlice::new(&first[offset..]);
    write_frame(fd, &slices[..=count], length)?;
    Ok(count)
}

fn write_packet(fd: &OwnedFd, packet: &[u8]) -> io::Result<usize> {
    let slices = [IoSlice::new(&[0; HEADER_LENGTH]), IoSlice::new(packet)];
    write_frame(fd, &slices, packet.len())?;
    Ok(1)
}

fn write_frame(fd: &OwnedFd, slices: &[IoSlice<'_>], length: usize) -> io::Result<()> {
    if writev(fd, slices)? != HEADER_LENGTH + length {
        return Err(io::Error::new(
            io::ErrorKind::WriteZero,
            "partial TUN frame write",
        ));
    }
    Ok(())
}

fn same_headers(first: &[u8], next: &[u8], ip_header_length: usize) -> bool {
    let network = if ip_header_length == 20 {
        first[..2] == next[..2] && first[4..10] == next[4..10] && first[12..20] == next[12..20]
    } else {
        first[..4] == next[..4] && first[6..40] == next[6..40]
    };
    let first = &first[ip_header_length..];
    let next = &next[ip_header_length..];
    network
        && first[..4] == next[..4]
        && first[8..13] == next[8..13]
        && next[13] & !PSH == ACK
        && first[14..16] == next[14..16]
        && first[18..20] == next[18..20]
}

fn update_lengths(packet: &mut [u8], ip_header_length: usize, length: usize) {
    let tcp_length = (length - ip_header_length) as u16;
    let addresses = if ip_header_length == 20 {
        packet[2..4].copy_from_slice(&(length as u16).to_be_bytes());
        packet[10..12].fill(0);
        let checksum = !ones_complement_sum(&packet[..ip_header_length], 0);
        packet[10..12].copy_from_slice(&checksum.to_be_bytes());
        &packet[12..20]
    } else {
        packet[4..6].copy_from_slice(&tcp_length.to_be_bytes());
        &packet[8..40]
    };
    let seed = ones_complement_sum(addresses, u32::from(tcp_length) + 6);
    packet[ip_header_length + 16..ip_header_length + 18].copy_from_slice(&seed.to_be_bytes());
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
