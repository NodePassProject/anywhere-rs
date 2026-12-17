use super::header::{FIXED_BIT, FORM_BIT, KEY_PHASE_BIT, PacketType, Version};
use crate::{
    coding::Writer,
    crypto::{PacketKeys, TAG_LEN},
    id::ConnectionId,
    varint,
};

const LENGTH_FIELD_SIZE: usize = 2;
const MIN_SAMPLED_BYTES: usize = 4;
const MAX_LONG_HEADER_PACKET_LENGTH: usize = (1 << 14) - 1;

#[derive(Debug)]
pub(crate) struct PacketBuilder<'a> {
    writer: Writer<'a>,
    is_long: bool,
    packet_number: u64,
    packet_number_length: usize,
    packet_number_offset: usize,
    length_field_offset: usize,
    payload_offset: usize,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct PacketSpec<'a> {
    pub(crate) packet_type: PacketType,
    pub(crate) version: Version,
    pub(crate) destination_id: &'a ConnectionId,
    pub(crate) source_id: &'a ConnectionId,
    pub(crate) token: &'a [u8],
    pub(crate) packet_number: u64,
    pub(crate) packet_number_length: usize,
    pub(crate) key_phase: bool,
}

impl<'a> PacketBuilder<'a> {
    pub(crate) fn new(buffer: &'a mut [u8], spec: PacketSpec<'_>) -> Option<Self> {
        debug_assert!((1..=4).contains(&spec.packet_number_length));
        let is_long = spec.packet_type != PacketType::OneRtt;
        let capacity = if is_long {
            buffer.len().min(MAX_LONG_HEADER_PACKET_LENGTH)
        } else {
            buffer.len()
        };
        if capacity <= TAG_LEN {
            return None;
        }
        let mut writer = Writer::with_reserved_tail(&mut buffer[..capacity], TAG_LEN);
        let packet_number_bits = (spec.packet_number_length - 1) as u8;
        let mut length_field_offset = 0;
        if is_long {
            let first_byte = FORM_BIT
                | FIXED_BIT
                | spec.packet_type.long_header_bits() << 4
                | packet_number_bits;
            writer.put_u8(first_byte)?;
            writer.put_u32(spec.version.0)?;
            writer.put_u8(spec.destination_id.len() as u8)?;
            writer.put_bytes(spec.destination_id.as_bytes())?;
            writer.put_u8(spec.source_id.len() as u8)?;
            writer.put_bytes(spec.source_id.as_bytes())?;
            if spec.packet_type == PacketType::Initial {
                writer.put_varint(spec.token.len() as u64)?;
                writer.put_bytes(spec.token)?;
            }
            length_field_offset = writer.len();
            writer.put_varint_sized(0, LENGTH_FIELD_SIZE)?;
        } else {
            let key_phase = if spec.key_phase { KEY_PHASE_BIT } else { 0 };
            writer.put_u8(FIXED_BIT | key_phase | packet_number_bits)?;
            writer.put_bytes(spec.destination_id.as_bytes())?;
        }
        let packet_number_offset = writer.len();
        if writer.remaining() < (spec.packet_number_length + 1).max(MIN_SAMPLED_BYTES) {
            return None;
        }
        let truncated = spec.packet_number.to_be_bytes();
        writer.put_bytes(&truncated[truncated.len() - spec.packet_number_length..])?;
        let payload_offset = writer.len();
        Some(Self {
            writer,
            is_long,
            packet_number: spec.packet_number,
            packet_number_length: spec.packet_number_length,
            packet_number_offset,
            length_field_offset,
            payload_offset,
        })
    }

    pub(crate) fn writer(&mut self) -> &mut Writer<'a> {
        &mut self.writer
    }

    pub(crate) fn remaining(&self) -> usize {
        self.writer.remaining()
    }

    fn frame_length(&self) -> usize {
        self.writer.len() - self.payload_offset
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.frame_length() == 0
    }

    fn packet_length(&self) -> usize {
        self.writer.len() + TAG_LEN
    }

    fn min_padding(&self) -> usize {
        MIN_SAMPLED_BYTES.saturating_sub(self.packet_number_length + self.frame_length())
    }

    pub(crate) fn pad_to(&mut self, packet_length: usize) -> usize {
        let count = packet_length
            .saturating_sub(self.packet_length())
            .max(self.min_padding())
            .min(self.remaining());
        self.writer.write_padding(count);
        count
    }

    pub(crate) fn finish(mut self, keys: &PacketKeys) -> usize {
        let padding = self.min_padding();
        self.writer.write_padding(padding);
        let total = self.packet_length();
        let packet = &mut self.writer.buffer_mut()[..total];
        if self.is_long {
            let length = (total - self.packet_number_offset) as u64;
            varint::write(
                length,
                &mut packet[self.length_field_offset..][..LENGTH_FIELD_SIZE],
            );
        }
        let (header, payload) = packet.split_at_mut(self.payload_offset);
        keys.seal(self.packet_number, header, payload);
        keys.protect_header(packet, self.packet_number_offset, self.packet_number_length);
        total
    }
}
