use crate::time::{self, Nanos};

#[derive(Clone, Debug)]
pub(crate) struct Pacer {
    next_send_time: Nanos,
    pending_bytes: usize,
    compensation: Nanos,
    is_holding: bool,
}

impl Default for Pacer {
    fn default() -> Self {
        Self {
            next_send_time: time::NEVER,
            pending_bytes: 0,
            compensation: 0,
            is_holding: false,
        }
    }
}

impl Pacer {
    pub(crate) fn expiry(&self) -> Nanos {
        if self.is_holding {
            self.next_send_time
        } else {
            time::NEVER
        }
    }

    pub(crate) fn admits_sending(&mut self, now: Nanos, send_quantum: usize) -> bool {
        let is_open = (self.next_send_time == time::NEVER || self.next_send_time <= now)
            && self.pending_bytes < send_quantum;
        self.is_holding = !is_open;
        is_open
    }

    pub(crate) fn cancel_expired(&mut self, now: Nanos) {
        if self.next_send_time == time::NEVER || self.next_send_time > now {
            return;
        }
        if self.is_holding {
            self.compensation = self.compensation.saturating_add(now - self.next_send_time);
        }
        self.next_send_time = time::NEVER;
        self.is_holding = false;
    }

    pub(crate) fn record_sent(&mut self, bytes: usize) {
        self.pending_bytes += bytes;
    }

    pub(crate) fn finish_batch(&mut self, now: Nanos, pacing_rate: u64, send_quantum: usize) {
        let pending = std::mem::take(&mut self.pending_bytes);
        if pending == 0 {
            return;
        }
        if pacing_rate == 0 {
            self.next_send_time = if pending >= send_quantum {
                now
            } else {
                time::NEVER
            };
            return;
        }
        let wait = u128::from(pending as u64) * u128::from(time::SECOND) / u128::from(pacing_rate);
        let mut wait = u64::try_from(wait).unwrap_or(u64::MAX);
        let discount = (wait / 2).min(self.compensation);
        wait -= discount;
        self.compensation -= discount;
        self.next_send_time = now.saturating_add(wait);
    }

    pub(crate) fn reset(&mut self) {
        *self = Self::default();
    }
}
