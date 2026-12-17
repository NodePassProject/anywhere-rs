use std::sync::Arc;

use crate::{
    crypto::{EncryptionLevel, PacketKeys},
    packet::packet_number,
    path::Path,
    recovery::{AckTracker, SentPacketTracker},
    stream::{ReceiveBuffer, SendBuffer},
    time::{self, Nanos},
};

const MAX_BUFFERED_PACKETS: usize = 4;
const CRYPTO_CHUNK_CAPACITY: u64 = 1024;

pub(super) const MAX_REORDERED_CRYPTO_DATA: u64 = 65536;

#[derive(Debug)]
pub(super) struct BufferedPacket {
    pub(super) bytes: Vec<u8>,
    pub(super) path: Path,
    pub(super) datagram_length: usize,
    pub(super) received_at: Nanos,
}

#[derive(Debug)]
pub(super) struct PacketNumberSpace {
    pub(super) level: EncryptionLevel,
    pub(super) read_keys: Option<Arc<PacketKeys>>,
    pub(super) write_keys: Option<Arc<PacketKeys>>,
    pub(super) next_packet_number: u64,
    pub(super) sent: SentPacketTracker,
    pub(super) ack_tracker: AckTracker,
    pub(super) crypto_send: SendBuffer,
    pub(super) crypto_receive: ReceiveBuffer,
    pub(super) buffered_packets: Vec<BufferedPacket>,
    pub(super) non_ack_eliciting_start: Nanos,
    pub(super) last_sent_at: Nanos,
    crypto_chunk_starts: Vec<u64>,
    crypto_chunk_end: u64,
}

impl PacketNumberSpace {
    pub(super) fn new(level: EncryptionLevel) -> Self {
        Self {
            level,
            read_keys: None,
            write_keys: None,
            next_packet_number: 0,
            sent: SentPacketTracker::default(),
            ack_tracker: AckTracker::default(),
            crypto_send: SendBuffer::default(),
            crypto_receive: ReceiveBuffer::default(),
            buffered_packets: Vec::new(),
            non_ack_eliciting_start: time::NEVER,
            last_sent_at: time::NEVER,
            crypto_chunk_starts: Vec::new(),
            crypto_chunk_end: 0,
        }
    }

    pub(super) fn is_application(&self) -> bool {
        self.level == EncryptionLevel::Application
    }

    pub(super) fn max_crypto_offset(&self) -> u64 {
        match self.level {
            EncryptionLevel::Initial | EncryptionLevel::Handshake => 65536,
            EncryptionLevel::Application => 4 * 1024 * 1024,
        }
    }

    pub(super) fn packet_number_length(&self) -> usize {
        packet_number::encoded_len(self.next_packet_number, self.sent.largest_acknowledged())
    }

    pub(super) fn has_pending_crypto_data(&self) -> bool {
        self.crypto_send.has_pending_data()
    }

    pub(super) fn crypto_chunk_starts(&self) -> &[u64] {
        &self.crypto_chunk_starts
    }

    pub(super) fn append_crypto_data(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let offset = self.crypto_send.end_offset();
        let length = data.len() as u64;
        if self.level == EncryptionLevel::Initial
            && (self.crypto_chunk_starts.is_empty() || self.crypto_chunk_end - offset < length)
        {
            self.crypto_chunk_starts.push(offset);
            self.crypto_chunk_end = offset + length.max(CRYPTO_CHUNK_CAPACITY);
        }
        self.crypto_send.append(data);
    }

    pub(super) fn buffer(
        &mut self,
        packet: &[u8],
        path: Path,
        datagram_length: usize,
        received_at: Nanos,
    ) {
        if self.buffered_packets.len() < MAX_BUFFERED_PACKETS {
            self.buffered_packets.push(BufferedPacket {
                bytes: packet.to_vec(),
                path,
                datagram_length,
                received_at,
            });
        }
    }

    fn discard(&mut self, state: &mut crate::congestion::State) {
        self.sent.remove_all(state);
        self.read_keys = None;
        self.write_keys = None;
        self.buffered_packets = Vec::new();
        self.last_sent_at = time::NEVER;
    }
}

#[derive(Debug)]
pub(super) struct Spaces {
    pub(super) initial: Option<Box<PacketNumberSpace>>,
    pub(super) handshake: Option<Box<PacketNumberSpace>>,
    pub(super) application: PacketNumberSpace,
}

impl Spaces {
    pub(super) fn new() -> Self {
        Self {
            initial: Some(Box::new(PacketNumberSpace::new(EncryptionLevel::Initial))),
            handshake: Some(Box::new(PacketNumberSpace::new(EncryptionLevel::Handshake))),
            application: PacketNumberSpace::new(EncryptionLevel::Application),
        }
    }

    pub(super) fn get(&self, level: EncryptionLevel) -> Option<&PacketNumberSpace> {
        match level {
            EncryptionLevel::Initial => self.initial.as_deref(),
            EncryptionLevel::Handshake => self.handshake.as_deref(),
            EncryptionLevel::Application => Some(&self.application),
        }
    }

    pub(super) fn get_mut(&mut self, level: EncryptionLevel) -> Option<&mut PacketNumberSpace> {
        match level {
            EncryptionLevel::Initial => self.initial.as_deref_mut(),
            EncryptionLevel::Handshake => self.handshake.as_deref_mut(),
            EncryptionLevel::Application => Some(&mut self.application),
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &PacketNumberSpace> {
        self.initial
            .as_deref()
            .into_iter()
            .chain(self.handshake.as_deref())
            .chain(std::iter::once(&self.application))
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut PacketNumberSpace> {
        self.initial
            .as_deref_mut()
            .into_iter()
            .chain(self.handshake.as_deref_mut())
            .chain(std::iter::once(&mut self.application))
    }

    pub(super) fn discard(
        &mut self,
        level: EncryptionLevel,
        state: &mut crate::congestion::State,
    ) -> bool {
        let space = match level {
            EncryptionLevel::Initial => self.initial.take(),
            EncryptionLevel::Handshake => self.handshake.take(),
            EncryptionLevel::Application => None,
        };
        match space {
            Some(mut space) => {
                space.discard(state);
                true
            }
            None => false,
        }
    }

    pub(super) fn is_packet_number_exhausted(&self) -> bool {
        self.iter()
            .any(|space| space.next_packet_number > packet_number::MAX)
    }
}
