use std::{error::Error, fmt};

use super::{
    frame::{Frame, read_frame},
    header::{FORM_BIT, Version, packet_number},
};
use crate::{
    coding::{DecodeError, Reader},
    crypto::{PacketKeys, TAG_LEN},
    id::ConnectionId,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CryptoFragment {
    pub offset: usize,
    pub data: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PeekError {
    NotInitial,
    UnexpectedPacketType,
    Malformed,
    ProtectionFailed,
}

impl fmt::Display for PeekError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::NotInitial => "not a long header packet of a supported QUIC version",
            Self::UnexpectedPacketType => "the first packet is not an Initial packet",
            Self::Malformed => "malformed long header",
            Self::ProtectionFailed => "packet protection could not be removed",
        })
    }
}

impl Error for PeekError {}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialPeek {
    pub version: u32,
    pub destination_id: ConnectionId,
    pub crypto_fragments: Vec<CryptoFragment>,
}

const MAX_FRAGMENT_OFFSET: u64 = i32::MAX as u64;

impl InitialPeek {
    pub fn has_supported_long_header(datagram: &[u8]) -> bool {
        match datagram {
            [first, version @ ..] if first & FORM_BIT != 0 => version
                .first_chunk()
                .is_some_and(|version| is_supported(Version(u32::from_be_bytes(*version)))),
            _ => false,
        }
    }

    pub fn parse(datagram: &[u8]) -> Result<Self, PeekError> {
        if !Self::has_supported_long_header(datagram) {
            return Err(PeekError::NotInitial);
        }
        let mut packet = datagram.to_vec();
        let first = LongHeader::parse(&packet).map_err(|_| PeekError::Malformed)?;
        if !first.is_initial {
            return Err(PeekError::UnexpectedPacketType);
        }
        let (keys, _) = PacketKeys::initial(&first.destination_id, first.version, false);
        let mut crypto_fragments = Vec::new();
        let mut header = first.clone();
        let mut start = 0;
        loop {
            let end = start + header.packet_end;
            if header.is_initial {
                let collected = collect_crypto_frames(
                    &mut packet[start..end],
                    &header,
                    &keys,
                    &mut crypto_fragments,
                );
                match collected {
                    Ok(()) => {}
                    Err(error) if start == 0 => return Err(error),
                    Err(_) => break,
                }
            }
            start = end;
            let next = packet
                .get(start..)
                .filter(|rest| rest.first().is_some_and(|byte| byte & FORM_BIT != 0))
                .and_then(|rest| LongHeader::parse(rest).ok())
                .filter(|next| next.version == first.version);
            match next {
                Some(next) => header = next,
                None => break,
            }
        }
        Ok(Self {
            version: first.version.0,
            destination_id: first.destination_id,
            crypto_fragments,
        })
    }
}

fn is_supported(version: Version) -> bool {
    version == Version::V1 || version == Version::V2
}

fn collect_crypto_frames(
    packet: &mut [u8],
    header: &LongHeader,
    keys: &PacketKeys,
    fragments: &mut Vec<CryptoFragment>,
) -> Result<(), PeekError> {
    let unprotected = keys
        .unprotect_header(packet, header.packet_number_offset)
        .ok_or(PeekError::Malformed)?;
    let payload_start = header.packet_number_offset + unprotected.packet_number_length;
    if payload_start + TAG_LEN > packet.len() {
        return Err(PeekError::Malformed);
    }
    let number = packet_number::decode(
        unprotected.truncated_packet_number,
        unprotected.packet_number_length,
        None,
    );
    let (associated_data, payload) = packet.split_at_mut(payload_start);
    let length = keys
        .open(number, associated_data, payload)
        .ok_or(PeekError::ProtectionFailed)?;
    let mut reader = Reader::new(&payload[..length]);
    while !reader.is_empty() {
        let Ok(frame) = read_frame(&mut reader) else {
            break;
        };
        if let Frame::Crypto { offset, data } = frame
            && offset <= MAX_FRAGMENT_OFFSET
        {
            fragments.push(CryptoFragment {
                offset: offset as usize,
                data: data.to_vec(),
            });
        }
    }
    Ok(())
}

#[derive(Clone, Debug)]
struct LongHeader {
    version: Version,
    is_initial: bool,
    destination_id: ConnectionId,
    packet_number_offset: usize,
    packet_end: usize,
}

impl LongHeader {
    fn parse(bytes: &[u8]) -> Result<Self, DecodeError> {
        let mut reader = Reader::new(bytes);
        let first_byte = reader.read_u8()?;
        let version = Version(reader.read_u32()?);
        let destination_length = usize::from(reader.read_u8()?);
        let destination_id =
            ConnectionId::new(reader.read_bytes(destination_length)?).ok_or(DecodeError)?;
        let source_length = usize::from(reader.read_u8()?);
        ConnectionId::new(reader.read_bytes(source_length)?).ok_or(DecodeError)?;

        let type_bits = (first_byte >> 4) & 0x03;
        let (initial_bits, retry_bits) = if version == Version::V2 {
            (0x01, 0x00)
        } else {
            (0x00, 0x03)
        };
        if type_bits == retry_bits {
            return Err(DecodeError);
        }
        let is_initial = type_bits == initial_bits;
        if is_initial {
            let token_length = usize::try_from(reader.read_varint()?).map_err(|_| DecodeError)?;
            reader.read_bytes(token_length)?;
        }
        let length = usize::try_from(reader.read_varint()?).map_err(|_| DecodeError)?;
        if length == 0 || length > reader.remaining() {
            return Err(DecodeError);
        }
        Ok(Self {
            version,
            is_initial,
            destination_id,
            packet_number_offset: reader.position(),
            packet_end: reader.position() + length,
        })
    }
}
