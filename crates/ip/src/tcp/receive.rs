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
