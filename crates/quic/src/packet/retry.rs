use super::header::{FORM_BIT, PacketHeader, PacketType, Version};
use crate::{crypto::TAG_LEN, id::StatelessResetToken};

pub(crate) const MIN_STATELESS_RESET_LEN: usize = 21;

pub(crate) fn retry_token<'a>(packet: &'a [u8], header: &PacketHeader) -> Option<&'a [u8]> {
    if header.packet_type != PacketType::Retry || header.version == Version::NEGOTIATION {
        return None;
    }
    let token_end = packet.len().checked_sub(TAG_LEN)?;
    let token = packet.get(header.token_range.start..token_end)?;
    (!token.is_empty()).then_some(token)
}

pub(crate) fn negotiated_versions(packet: &[u8], header: &PacketHeader) -> Option<Vec<u32>> {
    if header.packet_type != PacketType::VersionNegotiation {
        return None;
    }
    let (versions, remainder) = packet[header.packet_number_offset..].as_chunks::<4>();
    remainder
        .is_empty()
        .then(|| versions.iter().copied().map(u32::from_be_bytes).collect())
}

pub(crate) fn stateless_reset_token(datagram: &[u8]) -> Option<StatelessResetToken> {
    if datagram.len() < MIN_STATELESS_RESET_LEN || datagram[0] & FORM_BIT != 0 {
        return None;
    }
    StatelessResetToken::from_slice(&datagram[datagram.len() - StatelessResetToken::LEN..])
}
