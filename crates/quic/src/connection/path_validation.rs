use std::collections::VecDeque;

use super::ids::RemoteConnectionId;
use crate::{
    path::Path,
    settings::Settings,
    time::{self, Nanos},
};

#[derive(Clone, Debug)]
pub(super) struct PathValidation {
    pub(super) connection_id: RemoteConnectionId,
    pub(super) path: Path,
    entries: VecDeque<(u64, Nanos)>,
    timeout: Nanos,
    started_at: Nanos,
    round: u32,
    probes_left: u32,
    is_timer_cancelled: bool,
}

impl PathValidation {
    const MAX_ENTRIES: usize = 8;
    const PROBES_PER_ROUND: u32 = 2;
    const MAX_ROUND: u32 = 10;

    pub(super) fn new(connection_id: RemoteConnectionId, path: Path, timeout: Nanos) -> Self {
        Self {
            connection_id,
            path,
            entries: VecDeque::new(),
            timeout,
            started_at: time::NEVER,
            round: 0,
            probes_left: Self::PROBES_PER_ROUND,
            is_timer_cancelled: false,
        }
    }

    pub(super) fn round(&self) -> u32 {
        self.round
    }

    pub(super) fn add_entry(&mut self, data: u64, expiry: Nanos, now: Nanos) {
        debug_assert!(self.probes_left > 0);
        if self.entries.is_empty() {
            self.started_at = now;
        }
        self.entries.push_back((data, expiry));
        if self.entries.len() > Self::MAX_ENTRIES {
            self.entries.pop_front();
        }
        self.is_timer_cancelled = false;
        self.probes_left = self.probes_left.saturating_sub(1);
    }

    pub(super) fn validates(&self, data: u64) -> bool {
        self.entries.iter().any(|(sent, _)| *sent == data)
    }

    fn last_expiry(&self) -> Option<Nanos> {
        self.entries.back().map(|(_, expiry)| *expiry)
    }

    pub(super) fn handle_entry_expiry(&mut self, now: Nanos) {
        if self.last_expiry().is_some_and(|expiry| expiry <= now) {
            self.round = (self.round + 1).min(Self::MAX_ROUND);
            self.probes_left = Self::PROBES_PER_ROUND;
        }
    }

    pub(super) fn should_send_probe(&self) -> bool {
        self.probes_left > 0
    }

    pub(super) fn has_timed_out(&self, now: Nanos) -> bool {
        match self.last_expiry() {
            Some(expiry) if self.started_at != time::NEVER => {
                self.started_at.saturating_add(self.timeout).max(expiry) <= now
            }
            _ => false,
        }
    }

    pub(super) fn next_expiry(&self) -> Nanos {
        match self.last_expiry() {
            Some(expiry) if !self.is_timer_cancelled => expiry,
            _ => time::NEVER,
        }
    }

    pub(super) fn cancel_expired_timer(&mut self, now: Nanos) {
        if self.next_expiry() <= now {
            self.is_timer_cancelled = true;
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct PmtuDiscovery {
    probes: Vec<u16>,
    index: usize,
    packets_sent: u32,
    expiry: Nanos,
    first_packet_number: u64,
    current_max_udp_payload_size: usize,
    hard_max_udp_payload_size: usize,
    min_failed_size: usize,
}

impl PmtuDiscovery {
    const MAX_PROBES_PER_SIZE: u32 = 3;

    pub(super) fn new(
        probes: &[u16],
        current_max_udp_payload_size: usize,
        hard_max_udp_payload_size: usize,
        first_packet_number: u64,
    ) -> Self {
        let probes = if probes.is_empty() {
            &Settings::DEFAULT_PMTUD_PROBES
        } else {
            probes
        };
        let mut discovery = Self {
            probes: probes.to_vec(),
            index: 0,
            packets_sent: 0,
            expiry: time::NEVER,
            first_packet_number,
            current_max_udp_payload_size,
            hard_max_udp_payload_size,
            min_failed_size: usize::MAX,
        };
        discovery.skip_unusable_probes();
        discovery
    }

    fn skip_unusable_probes(&mut self) {
        while let Some(probe) = self.probes.get(self.index).map(|probe| usize::from(*probe)) {
            let is_usable = probe > self.current_max_udp_payload_size
                && probe <= self.hard_max_udp_payload_size
                && probe < self.min_failed_size;
            if is_usable {
                break;
            }
            self.index += 1;
        }
    }

    pub(super) fn first_packet_number(&self) -> u64 {
        self.first_packet_number
    }

    pub(super) fn expiry(&self) -> Nanos {
        self.expiry
    }

    pub(super) fn is_finished(&self) -> bool {
        self.index >= self.probes.len()
    }

    pub(super) fn probe_length(&self) -> Option<usize> {
        self.probes.get(self.index).map(|probe| usize::from(*probe))
    }

    pub(super) fn requires_probe(&self) -> bool {
        self.expiry == time::NEVER
    }

    pub(super) fn probe_sent(&mut self, pto: Nanos, now: Nanos) {
        self.packets_sent += 1;
        let timeout = if self.packets_sent < Self::MAX_PROBES_PER_SIZE {
            pto
        } else {
            pto.saturating_mul(3)
        };
        self.expiry = now.saturating_add(timeout);
    }

    fn advance(&mut self) {
        self.index += 1;
        self.packets_sent = 0;
        self.expiry = time::NEVER;
        self.skip_unusable_probes();
    }

    pub(super) fn probe_succeeded(&mut self, size: usize) {
        self.current_max_udp_payload_size = self.current_max_udp_payload_size.max(size);
        if self
            .probe_length()
            .is_some_and(|length| length <= self.current_max_udp_payload_size)
        {
            self.advance();
        }
    }

    pub(super) fn handle_expiry(&mut self, now: Nanos) {
        if self.expiry == time::NEVER || self.expiry > now {
            return;
        }
        self.expiry = time::NEVER;
        if self.packets_sent < Self::MAX_PROBES_PER_SIZE {
            return;
        }
        if let Some(length) = self.probe_length() {
            self.min_failed_size = self.min_failed_size.min(length);
        }
        self.advance();
    }
}
