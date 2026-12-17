use std::ops::Range;

use crate::{coding::Reader, id::ConnectionId};

pub(crate) const FORM_BIT: u8 = 0x80;
pub(crate) const FIXED_BIT: u8 = 0x40;
pub(crate) const KEY_PHASE_BIT: u8 = 0x04;
pub(crate) const LONG_RESERVED_BITS: u8 = 0x0C;
pub(crate) const SHORT_RESERVED_BITS: u8 = 0x18;
pub(crate) const PACKET_NUMBER_LENGTH_MASK: u8 = 0x03;
pub(crate) const MIN_INITIAL_DESTINATION_ID_LEN: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PacketType {
    Initial,
    ZeroRtt,
    Handshake,
    Retry,
    VersionNegotiation,
    OneRtt,
}

impl PacketType {
    pub(crate) const fn long_header_bits(self) -> u8 {
        match self {
            Self::ZeroRtt => 0x01,
            Self::Handshake => 0x02,
            Self::Retry => 0x03,
            Self::Initial | Self::VersionNegotiation | Self::OneRtt => 0x00,
        }
    }

    pub(crate) const fn from_long_first_byte(byte: u8) -> Self {
        match (byte >> 4) & 0x03 {
            0x00 => Self::Initial,
            0x01 => Self::ZeroRtt,
            0x02 => Self::Handshake,
            _ => Self::Retry,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Version(pub(crate) u32);

impl Version {
    pub(crate) const NEGOTIATION: Self = Self(0);
    pub(crate) const V1: Self = Self(1);
    pub(crate) const V2: Self = Self(0x6B33_43CF);
}

#[derive(Clone, Debug)]
pub(crate) struct PacketHeader {
    pub(crate) packet_type: PacketType,
    pub(crate) version: Version,
    pub(crate) destination_id: ConnectionId,
    pub(crate) source_id: ConnectionId,
    pub(crate) token_range: Range<usize>,
    pub(crate) payload_length: usize,
    pub(crate) packet_number_offset: usize,
    pub(crate) first_byte: u8,
}

impl PacketHeader {
    pub(crate) fn has_fixed_bit(&self) -> bool {
        self.first_byte & FIXED_BIT != 0
    }

    pub(crate) fn packet_end(&self) -> usize {
        self.packet_number_offset + self.payload_length
    }

    pub(crate) fn parse(bytes: &[u8], short_header_destination_id_length: usize) -> Option<Self> {
        let first_byte = *bytes.first()?;
        if first_byte & FORM_BIT == 0 {
            let packet_number_offset = 1 + short_header_destination_id_length;
            return Some(Self {
                packet_type: PacketType::OneRtt,
                version: Version::NEGOTIATION,
                destination_id: ConnectionId::new(bytes.get(1..packet_number_offset)?)?,
                source_id: ConnectionId::EMPTY,
                token_range: 0..0,
                payload_length: 0,
                packet_number_offset,
                first_byte,
            });
        }
        let mut reader = Reader::new(bytes);
        reader.read_u8().ok()?;
        let version = Version(reader.read_u32().ok()?);
        let mut connection_id = || {
            let length = usize::from(reader.read_u8().ok()?);
            ConnectionId::new(reader.read_bytes(length).ok()?)
        };
        let destination_id = connection_id()?;
        let source_id = connection_id()?;
        let header = |packet_type, token_range, payload_length, packet_number_offset| Self {
            packet_type,
            version,
            destination_id,
            source_id,
            token_range,
            payload_length,
            packet_number_offset,
            first_byte,
        };
        if version == Version::NEGOTIATION {
            return Some(header(
                PacketType::VersionNegotiation,
                0..0,
                reader.remaining(),
                reader.position(),
            ));
        }
        let packet_type = PacketType::from_long_first_byte(first_byte);
        let mut token_range = 0..0;
        match packet_type {
            PacketType::Initial => {
                let token_length = usize::try_from(reader.read_varint().ok()?).ok()?;
                let start = reader.position();
                reader.read_bytes(token_length).ok()?;
                token_range = start..reader.position();
            }
            PacketType::Retry => {
                return Some(header(
                    PacketType::Retry,
                    reader.position()..bytes.len(),
                    reader.remaining(),
                    reader.position(),
                ));
            }
            _ => {}
        }
        let length = usize::try_from(reader.read_varint().ok()?).ok()?;
        if length == 0 || length > reader.remaining() {
            return None;
        }
        Some(header(packet_type, token_range, length, reader.position()))
    }
}

pub(crate) mod packet_number {
    pub(crate) const MAX: u64 = (1 << 62) - 1;

    pub(crate) fn encoded_len(packet_number: u64, largest_acknowledged: Option<u64>) -> usize {
        let unacknowledged = match largest_acknowledged {
            Some(largest) => packet_number.saturating_sub(largest),
            None => packet_number + 1,
        };
        match unacknowledged.saturating_mul(2) {
            0..=0xFF => 1,
            0x100..=0xFFFF => 2,
            0x1_0000..=0xFF_FFFF => 3,
            _ => 4,
        }
    }

    pub(crate) fn decode(truncated: u32, length: usize, largest_received: Option<u64>) -> u64 {
        let Some(largest_received) = largest_received else {
            return u64::from(truncated);
        };
        let expected = largest_received + 1;
        let window = 1u64 << (length * 8);
        let half_window = window / 2;
        let candidate = (expected & !(window - 1)) | u64::from(truncated);
        if candidate + half_window <= expected && candidate + window <= MAX {
            candidate + window
        } else if candidate > expected + half_window && candidate >= window {
            candidate - window
        } else {
            candidate
        }
    }
}
