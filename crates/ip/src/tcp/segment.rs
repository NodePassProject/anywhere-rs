use std::sync::Arc;

use super::template::{Fields, PacketTemplate};
use crate::{
    checksum,
    packet::{OutboundPacket, allocate},
    wire::{
        ipv6,
        tcp::{self, Flags},
    },
};

pub(crate) const HEADROOM: usize = ipv6::HEADER_LEN + tcp::HEADER_LEN;

#[derive(Debug)]
pub(crate) struct Segment {
    pub(crate) sequence: u32,
    pub(crate) flags: Flags,
    buffer: Option<Arc<[u8]>>,
    len: usize,
    payload_sum: u16,
}

impl Segment {
    pub(crate) fn control(sequence: u32, flags: Flags) -> Self {
        Self {
            sequence,
            flags,
            buffer: None,
            len: 0,
            payload_sum: 0,
        }
    }

    pub(crate) fn with_payload(
        sequence: u32,
        flags: Flags,
        payload: &[u8],
        mut buffer: Arc<[u8]>,
    ) -> Self {
        Arc::make_mut(&mut buffer)[HEADROOM..HEADROOM + payload.len()].copy_from_slice(payload);
        Self::filled(buffer, payload.len()).at(sequence, flags)
    }

    pub(crate) fn filled(buffer: Arc<[u8]>, len: usize) -> Self {
        let payload_sum = checksum::sum(&buffer[HEADROOM..HEADROOM + len]);
        Self {
            sequence: 0,
            flags: Flags::NONE,
            buffer: Some(buffer),
            len,
            payload_sum,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn sequence_len(&self) -> u32 {
        self.len as u32 + u32::from(self.flags.intersects(Flags::SYN | Flags::FIN))
    }

    pub(crate) fn end(&self) -> u32 {
        self.sequence.wrapping_add(self.sequence_len())
    }

    pub(crate) fn spare(&self) -> usize {
        self.buffer
            .as_ref()
            .map_or(0, |buffer| buffer.len() - HEADROOM - self.len)
    }

    pub(crate) fn payload(&self) -> &[u8] {
        self.buffer
            .as_ref()
            .map(|buffer| &buffer[HEADROOM..HEADROOM + self.len])
            .unwrap_or_default()
    }

    pub(crate) fn append(&mut self, payload: &[u8]) {
        let start = HEADROOM + self.len;
        let Some(bytes) = self.unique() else {
            return;
        };
        bytes[start..start + payload.len()].copy_from_slice(payload);
        if self.len.is_multiple_of(2) {
            self.payload_sum =
                checksum::fold(u64::from(self.payload_sum) + u64::from(checksum::sum(payload)));
            self.len += payload.len();
        } else {
            self.resize(self.len + payload.len());
        }
    }

    pub(crate) fn split_off(&mut self, at: usize) -> Self {
        let mut flags = Flags::NONE;
        for flag in [Flags::PSH, Flags::FIN] {
            if self.flags.contains(flag) {
                self.flags.remove(flag);
                flags.insert(flag);
            }
        }
        let remainder = &self.payload()[at..];
        let tail = Self::with_payload(
            self.sequence.wrapping_add(at as u32),
            flags,
            remainder,
            buffer(remainder.len()),
        );
        self.resize(at);
        tail
    }

    pub(crate) fn drop_prefix(&mut self, count: usize) {
        let remaining = self.len.saturating_sub(count);
        self.sequence = self.sequence.wrapping_add(count as u32);
        if remaining > 0
            && count > 0
            && let Some(buffer) = self.buffer.as_mut()
        {
            let source = HEADROOM + count..HEADROOM + count + remaining;
            match Arc::get_mut(buffer) {
                Some(bytes) => bytes.copy_within(source, HEADROOM),
                None => {
                    let mut copy = allocate(buffer.len());
                    if let Some(bytes) = Arc::get_mut(&mut copy) {
                        bytes[HEADROOM..HEADROOM + remaining].copy_from_slice(&buffer[source]);
                    }
                    *buffer = copy;
                }
            }
        }
        self.resize(remaining);
    }

    pub(crate) fn packet(
        &mut self,
        template: &PacketTemplate,
        fields: &Fields<'_>,
    ) -> OutboundPacket {
        let (len, payload_sum) = (self.len, self.payload_sum);
        let Some(buffer) = self.buffer.as_mut() else {
            return template.control(fields);
        };
        make_unique(buffer, len);
        let offset = HEADROOM - tcp::HEADER_LEN - template.header_len();
        let total = HEADROOM - offset + len;
        if let Some(bytes) = Arc::get_mut(buffer) {
            template.encode(&mut bytes[offset..offset + total], fields, len, payload_sum);
        }
        OutboundPacket::from_buffer(Arc::clone(buffer), offset, total)
    }

    fn at(mut self, sequence: u32, flags: Flags) -> Self {
        self.sequence = sequence;
        self.flags = flags;
        self
    }

    fn resize(&mut self, len: usize) {
        self.len = len;
        self.payload_sum = checksum::sum(self.payload());
    }

    fn unique(&mut self) -> Option<&mut [u8]> {
        let len = self.len;
        let buffer = self.buffer.as_mut()?;
        make_unique(buffer, len);
        Arc::get_mut(buffer)
    }
}

pub(crate) fn buffer(capacity: usize) -> Arc<[u8]> {
    allocate(HEADROOM + capacity)
}

fn make_unique(buffer: &mut Arc<[u8]>, len: usize) {
    if Arc::get_mut(buffer).is_some() {
        return;
    }
    let mut copy = allocate(buffer.len());
    if let Some(bytes) = Arc::get_mut(&mut copy) {
        bytes[HEADROOM..HEADROOM + len].copy_from_slice(&buffer[HEADROOM..HEADROOM + len]);
    }
    *buffer = copy;
}
// Reuse only acknowledged buffers of this connection that the output queue has released.
#[derive(Debug, Default)]
pub(crate) struct Buffers(Vec<Arc<[u8]>>);

impl Buffers {
    pub(crate) fn recycle(&mut self, segment: Segment) {
        if cfg!(any(target_os = "linux", test))
            && self.0.len() < 64
            && let Some(bytes) = segment.buffer
            && bytes.len() <= 2048
            && Arc::strong_count(&bytes) == 1
        {
            self.0.push(bytes);
        }
    }

    pub(crate) fn take(&mut self, capacity: usize) -> Arc<[u8]> {
        self.0
            .pop()
            .filter(|bytes| bytes.len() == HEADROOM + capacity)
            .unwrap_or_else(|| buffer(capacity))
    }

    pub(crate) fn take_batch(&mut self, capacity: usize, count: usize) -> Vec<Arc<[u8]>> {
        if self.0.is_empty() {
            return Vec::new();
        }
        let mut buffers = Vec::with_capacity(count);
        while buffers.len() < count && !self.0.is_empty() {
            buffers.push(self.take(capacity));
        }
        buffers
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recycling_is_bounded_and_skips_live_packets() {
        let mut pool = Buffers::default();
        let mut segment = Segment::with_payload(0, Flags::ACK, b"old", buffer(1460));
        let Some(saved) = &segment.buffer else {
            unreachable!()
        };
        let saved = saved.clone();
        segment.append(b"tail");
        assert_eq!(&saved[HEADROOM..HEADROOM + 3], b"old");
        assert_eq!(segment.payload(), b"oldtail");
        pool.recycle(Segment::filled(saved.clone(), 3));
        assert!(pool.0.is_empty());
        let Some(bytes) = &segment.buffer else {
            unreachable!()
        };
        let ptr = bytes.as_ptr();
        pool.recycle(segment);
        assert_eq!(pool.take(1460).as_ptr(), ptr);
        for _ in 0..100 {
            pool.recycle(Segment::filled(buffer(1460), 1460));
        }
        assert_eq!(pool.0.len(), 64);
        assert_eq!(pool.take(1440).len(), HEADROOM + 1440);
    }
}
