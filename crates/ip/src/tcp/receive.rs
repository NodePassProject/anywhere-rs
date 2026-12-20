use std::{collections::VecDeque, mem};

use super::tuning::{MAX_PACKET_LEN, SPARE_CHUNKS};

#[derive(Debug, Default)]
pub(crate) struct ReceiveBuffer {
    sealed: VecDeque<Vec<u8>>,
    tail: Vec<u8>,
    unsealed_since: Option<u32>,
    spares: Vec<Vec<u8>>,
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
            match self
                .spares
                .iter()
                .rposition(|spare| spare.capacity() >= capacity)
            {
                Some(index) => {
                    self.tail = self.spares.swap_remove(index);
                    self.spare_since = (!self.spares.is_empty()).then_some(ticks);
                }
                None => self.tail.reserve_exact(capacity),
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

    pub(crate) fn recycle(&mut self, mut chunk: Vec<u8>, ticks: u32) {
        let buffered = !self.tail.is_empty() || !self.sealed.is_empty();
        if chunk.capacity() == 0
            || chunk.capacity() > 2 * MAX_PACKET_LEN
            || !(buffered || chunk.len() * 2 >= chunk.capacity())
        {
            return;
        }
        chunk.clear();
        if self.spares.len() < SPARE_CHUNKS {
            self.spares.push(chunk);
        } else if let Some(smallest) = self
            .spares
            .iter_mut()
            .min_by_key(|spare| spare.capacity())
            .filter(|smallest| smallest.capacity() < chunk.capacity())
        {
            *smallest = chunk;
        } else {
            return;
        }
        self.spare_since = Some(ticks);
    }

    pub(crate) fn spare_since(&self) -> Option<u32> {
        self.spare_since
    }

    pub(crate) fn release_spare(&mut self) {
        self.spares = Vec::new();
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
        buffer.append(&[1; 1000], false, 0, LIMIT, SEGMENT);
        buffer.seal();
        let chunk = buffer.next(false).unwrap();
        buffer.recycle(chunk, 0);
        assert_eq!(buffer.spare_since(), None);
        assert!(buffer.spares.is_empty());
    }

    #[test]
    fn full_chunk_is_kept_while_nothing_is_buffered() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; 3000], false, 0, LIMIT, SEGMENT);
        buffer.seal();
        let chunk = buffer.next(false).unwrap();
        let address = chunk.as_ptr();
        buffer.recycle(chunk, 4);
        assert_eq!(buffer.spare_since(), Some(4));
        buffer.append(&[2; 100], false, 5, LIMIT, SEGMENT);
        buffer.seal();
        let reused = buffer.next(false).unwrap();
        assert_eq!(reused.as_ptr(), address);
    }

    #[test]
    fn released_spare_frees_its_memory() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; 3000], false, 0, LIMIT, SEGMENT);
        buffer.seal();
        let chunk = buffer.next(false).unwrap();
        buffer.append(&[2; 10], false, 0, LIMIT, SEGMENT);
        buffer.recycle(chunk, 3);
        assert!(buffer.spares[0].capacity() >= 3000);
        buffer.release_spare();
        assert_eq!(buffer.spare_since(), None);
        assert!(buffer.spares.is_empty());
    }

    #[test]
    fn larger_chunk_replaces_smallest_spare_once_full() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; 10], false, 0, LIMIT, SEGMENT);
        buffer.recycle(Vec::with_capacity(16), 0);
        for _ in 1..SPARE_CHUNKS {
            buffer.recycle(Vec::with_capacity(LIMIT), 1);
        }
        buffer.recycle(Vec::with_capacity(LIMIT), 2);
        assert_eq!(buffer.spares.len(), SPARE_CHUNKS);
        assert!(buffer.spares.iter().all(|spare| spare.capacity() >= LIMIT));
        assert_eq!(buffer.spare_since(), Some(2));
        buffer.recycle(Vec::with_capacity(16), 3);
        assert!(buffer.spares.iter().all(|spare| spare.capacity() >= LIMIT));
        assert_eq!(buffer.spare_since(), Some(2));
    }

    #[test]
    fn lagging_reader_receives_into_every_returned_chunk() {
        let mut buffer = ReceiveBuffer::default();
        buffer.append(&[1; LIMIT], false, 0, LIMIT, SEGMENT);
        buffer.append(&[2; LIMIT], false, 0, LIMIT, SEGMENT);
        buffer.append(&[3; LIMIT], false, 0, LIMIT, SEGMENT);
        let first = buffer.next(false).unwrap();
        let second = buffer.next(false).unwrap();
        let addresses = [first.as_ptr(), second.as_ptr()];
        buffer.recycle(first, 1);
        buffer.recycle(second, 1);
        assert_eq!(buffer.spares.len(), 2);
        buffer.append(&[4; LIMIT], false, 2, LIMIT, SEGMENT);
        buffer.append(&[5; LIMIT], false, 2, LIMIT, SEGMENT);
        assert!(buffer.spares.is_empty());
        assert_eq!(buffer.spare_since(), None);
        buffer.seal();
        let mut reused = Vec::new();
        while let Some(chunk) = buffer.next(false) {
            reused.push(chunk.as_ptr());
        }
        assert!(addresses.iter().all(|address| reused.contains(address)));
    }
}
