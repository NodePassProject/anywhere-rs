use std::ops::Range;

use crate::range_set::RangeSet;

const COMPACTION_THRESHOLD: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Segment {
    pub(crate) offset: u64,
    pub(crate) length: usize,
    pub(crate) fin: bool,
}

impl Segment {
    fn range(&self) -> Range<u64> {
        self.offset..self.offset + self.length as u64
    }
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SendBuffer {
    storage: Vec<u8>,
    storage_start: usize,
    base_offset: u64,
    sent_offset: u64,
    acknowledged: RangeSet,
    lost: RangeSet,
    fin_offset: Option<u64>,
    is_fin_sent: bool,
    is_fin_acknowledged: bool,
    is_fin_lost: bool,
}

impl SendBuffer {
    pub(crate) fn sent_offset(&self) -> u64 {
        self.sent_offset
    }

    pub(crate) fn end_offset(&self) -> u64 {
        self.base_offset + self.buffered_bytes() as u64
    }

    pub(crate) fn buffered_bytes(&self) -> usize {
        self.storage.len() - self.storage_start
    }

    pub(crate) fn has_fin(&self) -> bool {
        self.fin_offset.is_some()
    }

    pub(crate) fn has_pending_data(&self) -> bool {
        !self.lost.is_empty()
            || self.sent_offset < self.end_offset()
            || (self.fin_offset.is_some() && (!self.is_fin_sent || self.is_fin_lost))
    }

    pub(crate) fn is_all_acknowledged(&self) -> bool {
        self.is_fin_acknowledged && self.buffered_bytes() == 0
    }

    pub(crate) fn append(&mut self, bytes: &[u8]) {
        debug_assert!(self.fin_offset.is_none());
        self.storage.extend_from_slice(bytes);
    }

    pub(crate) fn mark_fin(&mut self) {
        if self.fin_offset.is_none() {
            self.fin_offset = Some(self.end_offset());
        }
    }

    pub(crate) fn next_segment(&self) -> Option<Segment> {
        if let Some(range) = self.lost.first() {
            return Some(Segment {
                offset: range.start,
                length: (range.end - range.start) as usize,
                fin: self.is_fin_lost && self.fin_offset == Some(range.end),
            });
        }
        if self.is_fin_lost
            && let Some(offset) = self.fin_offset
        {
            return Some(Segment {
                offset,
                length: 0,
                fin: true,
            });
        }
        let end_offset = self.end_offset();
        if self.sent_offset < end_offset {
            return Some(Segment {
                offset: self.sent_offset,
                length: (end_offset - self.sent_offset) as usize,
                fin: self.fin_offset == Some(end_offset),
            });
        }
        match self.fin_offset {
            Some(offset) if !self.is_fin_sent && self.sent_offset == offset => Some(Segment {
                offset,
                length: 0,
                fin: true,
            }),
            _ => None,
        }
    }

    pub(crate) fn first_pending_run(&self) -> Option<(Range<u64>, bool)> {
        let end_offset = self.end_offset();
        let has_unsent_data = self.sent_offset < end_offset;
        let Some(first) = self.lost.first() else {
            return has_unsent_data.then_some((self.sent_offset..end_offset, false));
        };
        let end = if has_unsent_data && first.end == self.sent_offset {
            end_offset
        } else {
            first.end
        };
        let is_followed = self.lost.len() > 1 || (has_unsent_data && end != end_offset);
        Some((first.start..end, is_followed))
    }

    pub(crate) fn bytes(&self, offset: u64, length: usize) -> &[u8] {
        debug_assert!(offset >= self.base_offset && offset + length as u64 <= self.end_offset());
        let start = self.storage_start + (offset - self.base_offset) as usize;
        &self.storage[start..start + length]
    }

    pub(crate) fn mark_sent(&mut self, segment: Segment) {
        let range = segment.range();
        self.sent_offset = self.sent_offset.max(range.end);
        self.lost.remove(range);
        if segment.fin {
            self.is_fin_sent = true;
            self.is_fin_lost = false;
        }
    }

    fn retained(&self, offset: u64, length: usize) -> Range<u64> {
        offset.max(self.base_offset)..(offset + length as u64).max(self.base_offset)
    }

    fn acknowledged_prefix(&self) -> u64 {
        match self.acknowledged.first() {
            Some(first) if first.start <= self.base_offset => first.end.max(self.base_offset),
            _ => self.base_offset,
        }
    }

    pub(crate) fn mark_acknowledged(&mut self, offset: u64, length: usize, fin: bool) {
        if fin {
            self.is_fin_acknowledged = true;
            self.is_fin_lost = false;
        }
        let range = self.retained(offset, length);
        if !range.is_empty() {
            self.lost.remove(range.clone());
            self.acknowledged.insert(range);
        }
        let prefix = self.acknowledged_prefix();
        if prefix == self.base_offset {
            return;
        }
        self.storage_start += (prefix - self.base_offset) as usize;
        self.base_offset = prefix;
        self.acknowledged.remove_below(prefix);
        if self.storage_start > COMPACTION_THRESHOLD && self.storage_start * 2 >= self.storage.len()
        {
            self.storage.drain(..self.storage_start);
            self.storage_start = 0;
        }
    }

    pub(crate) fn mark_lost(&mut self, offset: u64, length: usize, fin: bool) {
        let range = self.retained(offset, length);
        if !range.is_empty() {
            let mut pending = RangeSet::from_range(range);
            for acknowledged in self.acknowledged.ranges() {
                pending.remove(acknowledged.clone());
            }
            for piece in pending.ranges() {
                self.lost.insert(piece.clone());
            }
        }
        if fin && !self.is_fin_acknowledged {
            self.is_fin_lost = true;
        }
    }

    pub(crate) fn discard_all(&mut self) {
        self.storage = Vec::new();
        self.storage_start = 0;
        self.base_offset = self.sent_offset;
        self.lost.clear();
        self.is_fin_lost = false;
    }
}
