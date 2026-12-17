use bytes::Bytes;

use super::{Connection, ConnectionState, send::PacketFlags};
use crate::{crypto::TAG_LEN, error::Error, packet::PacketBuilder, varint};

const SHORT_HEADER_OVERHEAD: usize = 1 + 4 + TAG_LEN;

fn frame_length(payload_length: usize) -> usize {
    1 + varint::encoded_len(payload_length as u64) + payload_length
}

impl Connection {
    pub fn max_datagram_payload_size(&self) -> usize {
        if self.peer_max_datagram_frame_size == 0 {
            return 0;
        }
        let packet_overhead = SHORT_HEADER_OVERHEAD + self.active.connection_id.id.len();
        let packet_room = self
            .path_max_send_udp_payload_size()
            .saturating_sub(packet_overhead);
        let frame_limit = usize::try_from(self.peer_max_datagram_frame_size)
            .unwrap_or(usize::MAX)
            .min(packet_room);
        if frame_limit < 2 {
            return 0;
        }
        let mut payload = frame_limit - 2;
        while frame_length(payload) > frame_limit {
            payload -= 1;
        }
        payload
    }

    pub fn pending_datagram_count(&self) -> usize {
        self.pending_datagrams.len()
    }

    pub fn send_datagram(&mut self, datagram: Bytes) -> Result<(), Error> {
        self.send_datagrams(vec![datagram])
    }

    pub fn send_datagrams(&mut self, datagrams: Vec<Bytes>) -> Result<(), Error> {
        if datagrams.is_empty() {
            return Ok(());
        }
        if self.state != ConnectionState::Established {
            return Err(Error::InvalidState);
        }
        if self.peer_max_datagram_frame_size == 0 {
            return Err(Error::DatagramUnsupported);
        }
        let limit = self.max_datagram_payload_size();
        let frame_limit = self.peer_max_datagram_frame_size;
        let is_too_large = |datagram: &Bytes| {
            datagram.len() > limit || frame_length(datagram.len()) as u64 > frame_limit
        };
        if datagrams.iter().any(is_too_large) {
            return Err(Error::DatagramTooLarge);
        }
        let room = self
            .settings
            .max_pending_datagrams
            .saturating_sub(self.pending_datagrams.len());
        if datagrams.len() > room {
            return Err(Error::SendBufferFull);
        }
        self.pending_datagrams.extend(datagrams);
        Ok(())
    }

    pub(super) fn write_datagram_frames(
        &mut self,
        builder: &mut PacketBuilder<'_>,
        flags: &mut PacketFlags,
    ) {
        let limit = self.max_datagram_payload_size();
        while let Some(datagram) = self.pending_datagrams.front() {
            if datagram.len() <= limit {
                if !builder.writer().write_datagram(datagram) {
                    break;
                }
                flags.is_ack_eliciting = true;
                flags.is_pto_eliciting = true;
            }
            self.pending_datagrams.pop_front();
        }
    }
}
