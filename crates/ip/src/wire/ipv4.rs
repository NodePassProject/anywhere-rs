use std::{
    net::Ipv4Addr,
    sync::atomic::{AtomicU16, Ordering},
};

use super::{HOP_LIMIT, read_u16, write_u16};
use crate::checksum;

pub(crate) const HEADER_LEN: usize = 20;

#[derive(Clone, Copy, Debug)]
pub(crate) struct Ipv4Header {
    pub(crate) header_len: usize,
    pub(crate) type_of_service: u8,
    pub(crate) total_len: usize,
    pub(crate) identification: u16,
    pub(crate) fragment_field: u16,
    pub(crate) time_to_live: u8,
    pub(crate) protocol: u8,
    pub(crate) source: Ipv4Addr,
    pub(crate) destination: Ipv4Addr,
}

impl Ipv4Header {
    pub(crate) fn new(
        total_len: usize,
        protocol: u8,
        source: Ipv4Addr,
        destination: Ipv4Addr,
    ) -> Self {
        Self {
            header_len: HEADER_LEN,
            type_of_service: 0,
            total_len,
            identification: next_identification(),
            fragment_field: 0,
            time_to_live: HOP_LIMIT,
            protocol,
            source,
            destination,
        }
    }

    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN || bytes[0] >> 4 != 4 {
            return None;
        }
        let header_len = usize::from(bytes[0] & 0x0F) * 4;
        let total_len = usize::from(read_u16(bytes, 2));
        if header_len < HEADER_LEN || total_len < header_len || total_len > bytes.len() {
            return None;
        }
        Some(Self {
            header_len,
            type_of_service: bytes[1],
            total_len,
            identification: read_u16(bytes, 4),
            fragment_field: read_u16(bytes, 6),
            time_to_live: bytes[8],
            protocol: bytes[9],
            source: Ipv4Addr::new(bytes[12], bytes[13], bytes[14], bytes[15]),
            destination: Ipv4Addr::new(bytes[16], bytes[17], bytes[18], bytes[19]),
        })
    }

    pub(crate) fn is_fragment(&self) -> bool {
        self.fragment_field & 0x3FFF != 0
    }

    pub(crate) fn has_options(&self) -> bool {
        self.header_len > HEADER_LEN
    }

    pub(crate) fn write(&self, bytes: &mut [u8]) {
        let header = &mut bytes[..HEADER_LEN];
        header[0] = 0x45;
        header[1] = self.type_of_service;
        write_u16(header, 2, self.total_len as u16);
        write_u16(header, 4, self.identification);
        write_u16(header, 6, self.fragment_field);
        header[8] = self.time_to_live;
        header[9] = self.protocol;
        header[10..12].fill(0);
        header[12..16].copy_from_slice(&self.source.octets());
        header[16..20].copy_from_slice(&self.destination.octets());
        let checksum = checksum::finish(u64::from(checksum::sum(header)));
        header[10..12].copy_from_slice(&checksum);
    }
}

pub(crate) fn next_identification() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}
