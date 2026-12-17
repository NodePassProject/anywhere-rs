use std::collections::VecDeque;

use crate::{
    packet::AckFrame,
    range_set::RangeSet,
    time::{self, Nanos},
};

const MAX_RANGES: usize = AckFrame::MAX_RANGES + 1;
const MAX_DUPLICATE_RANGES: usize = 256;
const MAX_TRACKED_ACKS: usize = 32;

#[derive(Clone, Debug)]
pub(crate) struct AckTracker {
    received: RangeSet,
    seen: RangeSet,
    largest_received: Option<u64>,
    largest_received_at: Nanos,
    first_unacknowledged_at: Nanos,
    ack_eliciting_since_last_ack: usize,
    is_immediate_ack_required: bool,
    is_timer_cancelled: bool,
    largest_ack_eliciting_received: Option<u64>,
    sent_acks: VecDeque<(u64, u64)>,
}

impl Default for AckTracker {
    fn default() -> Self {
        Self {
            received: RangeSet::default(),
            seen: RangeSet::default(),
            largest_received: None,
            largest_received_at: time::NEVER,
            first_unacknowledged_at: time::NEVER,
            ack_eliciting_since_last_ack: 0,
            is_immediate_ack_required: false,
            is_timer_cancelled: false,
            largest_ack_eliciting_received: None,
            sent_acks: VecDeque::new(),
        }
    }
}

impl AckTracker {
    pub(crate) fn largest_received(&self) -> Option<u64> {
        self.largest_received
    }

    pub(crate) fn has_pending_ack(&self) -> bool {
        self.first_unacknowledged_at != time::NEVER
    }

    pub(crate) fn is_duplicate(&self, packet_number: u64) -> bool {
        self.seen.contains(packet_number)
    }

    pub(crate) fn record_received(
        &mut self,
        packet_number: u64,
        is_ack_eliciting: bool,
        now: Nanos,
        ack_threshold: usize,
    ) {
        self.seen.insert_value(packet_number);
        if self.seen.len() > MAX_DUPLICATE_RANGES {
            self.seen.fill_first_gap();
        }
        if is_ack_eliciting {
            if let Some(largest) = self.largest_ack_eliciting_received {
                let is_reordered = packet_number < largest;
                let leaves_gap = packet_number != largest + 1
                    && self.seen.first_missing_from(largest) < packet_number;
                if is_reordered || leaves_gap {
                    self.is_immediate_ack_required = true;
                }
            }
            if self
                .largest_ack_eliciting_received
                .is_none_or(|largest| largest < packet_number)
            {
                self.largest_ack_eliciting_received = Some(packet_number);
            }
            if self.first_unacknowledged_at == time::NEVER {
                self.first_unacknowledged_at = now;
            }
            self.ack_eliciting_since_last_ack += 1;
            if self.ack_eliciting_since_last_ack >= ack_threshold {
                self.is_immediate_ack_required = true;
            }
            self.is_timer_cancelled = false;
        }
        self.received.insert_value(packet_number);
        if self.received.len() > MAX_RANGES {
            self.received.remove_first();
        }
        if self
            .largest_received
            .is_none_or(|largest| largest < packet_number)
        {
            self.largest_received = Some(packet_number);
            self.largest_received_at = now;
        }
    }

    pub(crate) fn requires_ack(&self, max_ack_delay: Nanos, now: Nanos) -> bool {
        self.has_pending_ack()
            && (self.is_immediate_ack_required
                || time::elapsed(self.first_unacknowledged_at, max_ack_delay, now))
    }

    pub(crate) fn ack_delay_expiry(&self, max_ack_delay: Nanos) -> Nanos {
        if !self.has_pending_ack() || self.is_timer_cancelled {
            time::NEVER
        } else if self.is_immediate_ack_required {
            self.first_unacknowledged_at
        } else {
            self.first_unacknowledged_at.saturating_add(max_ack_delay)
        }
    }

    pub(crate) fn cancel_expired_timer(&mut self, max_ack_delay: Nanos, now: Nanos) {
        if !self.is_timer_cancelled && self.requires_ack(max_ack_delay, now) {
            self.is_timer_cancelled = true;
        }
    }

    pub(crate) fn make_ack_frame(
        &mut self,
        now: Nanos,
        ack_delay: Nanos,
        ack_delay_exponent: u64,
        includes_delay: bool,
    ) -> Option<AckFrame> {
        let delay = if self.is_immediate_ack_required {
            0
        } else {
            ack_delay
        };
        if !self.requires_ack(delay, now) {
            return None;
        }
        let largest_received = match self.largest_received {
            Some(largest) if !self.received.is_empty() => largest,
            _ => {
                self.commit_ack();
                return None;
            }
        };
        let mut frame = AckFrame {
            largest_acknowledged: largest_received,
            ack_delay: 0,
            first_range: 0,
            additional_ranges: Vec::new(),
        };
        let mut ranges = self.received.ranges().iter().rev().peekable();
        if let Some(first) = ranges.next_if(|first| first.end >= largest_received) {
            frame.first_range = largest_received - first.start;
        }
        let mut smallest = largest_received - frame.first_range;
        for range in ranges.take(AckFrame::MAX_RANGES) {
            let largest = range.end - 1;
            if smallest < largest + 2 {
                continue;
            }
            frame
                .additional_ranges
                .push((smallest - largest - 2, range.end - range.start - 1));
            smallest = range.start;
        }
        if includes_delay
            && self.largest_received_at != time::NEVER
            && now > self.largest_received_at
        {
            frame.ack_delay =
                ((now - self.largest_received_at) / time::MICROSECOND) >> ack_delay_exponent;
        }
        Some(frame)
    }

    pub(crate) fn commit_ack(&mut self) {
        self.is_immediate_ack_required = false;
        self.is_timer_cancelled = false;
        self.first_unacknowledged_at = time::NEVER;
        self.ack_eliciting_since_last_ack = 0;
    }

    pub(crate) fn on_ack_sent(&mut self, packet_number: u64, largest_acknowledged: u64) {
        self.sent_acks
            .push_front((packet_number, largest_acknowledged));
        self.sent_acks.truncate(MAX_TRACKED_ACKS);
    }

    pub(crate) fn on_ack_frame_acknowledged(&mut self, ack: &AckFrame) {
        let newest = self
            .sent_acks
            .iter()
            .position(|(packet_number, _)| ack.ranges().any(|range| range.contains(packet_number)));
        let Some(index) = newest else {
            return;
        };
        let (_, largest_acknowledged) = self.sent_acks[index];
        self.received.remove_below(largest_acknowledged + 1);
        self.sent_acks.truncate(index);
    }
}
