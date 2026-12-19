use std::{collections::VecDeque, mem};

use super::tuning::MAX_PACKET_LEN;

#[derive(Debug, Default)]
pub(crate) struct ReceiveBuffer {
    sealed: VecDeque<Vec<u8>>,
    tail: Vec<u8>,
    unsealed_since: Option<u32>,
    /// A delivered chunk the reader gave back, to receive into next instead of
    /// a fresh allocation.
    spare: Vec<u8>,
    spare_since: Option<u32>,
}

impl ReceiveBuffer {
    pub(crate) fn unsealed_since(&self) -> Option<u32> {
        self.unsealed_since
    }

    pub(crate) fn unread_len(&self) -> usize {
        self.sealed.iter().map(Vec::len).sum::<usize>() + self.tail.len()
    }

    pub(crate) fn has_readable(&self, flushing: bool) -> bool {
        !self.sealed.is_empty() || (flushing && !self.tail.is_empty())
    }

    pub(crate) fn append(
        &mut self,
        bytes: &[u8],
        push: bool,
        ticks: u32,
        limit: usize,
        segment_size: usize,
    ) {
        if bytes.is_empty() {
            return;
        }
        let limit = limit.max(segment_size * 2);
        if !self.tail.is_empty() && self.tail.len() + bytes.len() > limit {
            self.seal();
        }
        if self.tail.capacity() == 0 {
            let capacity = if push {
                bytes.len()
            } else {
                limit.max(bytes.len())
            };
            if self.spare.capacity() >= capacity {
                self.tail = mem::take(&mut self.spare);
                self.spare_since = None;
            } else {
                self.tail.reserve_exact(capacity);
            }
        }
        self.tail.extend_from_slice(bytes);
        if push || self.tail.len() + segment_size > limit {
            self.seal();
        } else if self.unsealed_since.is_none() {
            self.unsealed_since = Some(ticks);
        }
    }

    pub(crate) fn seal(&mut self) {
        if !self.tail.is_empty() {
            self.sealed.push_back(mem::take(&mut self.tail));
        }
        self.unsealed_since = None;
    }

    pub(crate) fn next(&mut self, flushing: bool) -> Option<Vec<u8>> {
        if let Some(chunk) = self.sealed.pop_front() {
            return Some(chunk);
        }
        if !flushing || self.tail.is_empty() {
            return None;
        }
        self.unsealed_since = None;
        Some(mem::take(&mut self.tail))
    }

    /// Keeps `chunk`'s allocation for the data that arrives next, but only while
    /// more is already buffered. A spare that is not used within
    /// `SPARE_LIFETIME` ticks is released, so a stream that has gone quiet
    /// keeps no memory.
    pub(crate) fn recycle(&mut self, mut chunk: Vec<u8>, ticks: u32) {
        if chunk.capacity() > self.spare.capacity()
            && chunk.capacity() <= 2 * MAX_PACKET_LEN
            && (!self.tail.is_empty() || !self.sealed.is_empty())
        {
            chunk.clear();
            self.spare = chunk;
            self.spare_since = Some(ticks);
        }
    }

    pub(crate) fn spare_since(&self) -> Option<u32> {
        self.spare_since
    }

    pub(crate) fn release_spare(&mut self) {
        self.spare = Vec::new();
        self.spare_since = None;
    }

    pub(crate) fn clear(&mut self) {
        *self = Self::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMIT: usize = 4096;
    const SEGMENT: usize = 1000;

    #[test]
    fn recycled_chunk_receives_again_while_data_is_buffered() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; 3000], false, 0, LIMIT, SEGMENT);
        buffer.append(&[2; 100], true, 0, LIMIT, SEGMENT);
        let chunk = buffer.next(false).unwrap();
        let address = chunk.as_ptr();
        buffer.append(&[3; 100], false, 0, LIMIT, SEGMENT);
        buffer.recycle(chunk, 7);
        assert_eq!(buffer.spare_since(), Some(7));
        buffer.seal();
        assert_eq!(buffer.next(false).unwrap(), [3; 100]);
        buffer.append(&[4; 200], false, 1, LIMIT, SEGMENT);
        assert_eq!(buffer.spare_since(), None);
        buffer.seal();
        let reused = buffer.next(false).unwrap();
        assert_eq!(reused, [4; 200]);
        assert_eq!(reused.as_ptr(), address);
    }

    #[test]
    fn quiet_stream_keeps_no_spare() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; 3000], false, 0, LIMIT, SEGMENT);
        buffer.seal();
        let chunk = buffer.next(false).unwrap();
        buffer.recycle(chunk, 0);
        assert_eq!(buffer.spare_since(), None);
        assert_eq!(buffer.spare.capacity(), 0);
    }

    #[test]
    fn released_spare_frees_its_memory() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; 3000], false, 0, LIMIT, SEGMENT);
        buffer.seal();
        let chunk = buffer.next(false).unwrap();
        buffer.append(&[2; 10], false, 0, LIMIT, SEGMENT);
        buffer.recycle(chunk, 3);
        assert!(buffer.spare.capacity() >= 3000);
        buffer.release_spare();
        assert_eq!(buffer.spare_since(), None);
        assert_eq!(buffer.spare.capacity(), 0);
    }

    #[test]
    fn larger_chunk_replaces_small_spare() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; 10], false, 0, LIMIT, SEGMENT);
        buffer.recycle(Vec::with_capacity(16), 0);
        buffer.recycle(Vec::with_capacity(LIMIT), 1);
        assert!(buffer.spare.capacity() >= LIMIT);
        assert_eq!(buffer.spare_since(), Some(1));
    }
}
