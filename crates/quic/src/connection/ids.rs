use std::collections::VecDeque;

use super::path_validation::MtuBlackHoleDetector;
use crate::{
    id::{ConnectionId, StatelessResetToken},
    path::Path,
    range_set::RangeSet,
    time::{self, Nanos},
};

#[derive(Clone, Debug)]
pub(super) struct LocalConnectionId {
    pub(super) id: ConnectionId,
    pub(super) sequence: u64,
    pub(super) token: StatelessResetToken,
    pub(super) retired_at: Option<Nanos>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct RemoteConnectionId {
    pub(super) id: ConnectionId,
    pub(super) sequence: u64,
    pub(super) token: Option<StatelessResetToken>,
}

impl RemoteConnectionId {
    fn is_consistent_with(
        &self,
        sequence: u64,
        id: &ConnectionId,
        token: &StatelessResetToken,
    ) -> bool {
        if self.sequence == sequence {
            self.id == *id && self.token == Some(*token)
        } else {
            self.id != *id
        }
    }
}

#[derive(Clone, Debug)]
pub(super) struct ActivePath {
    pub(super) connection_id: RemoteConnectionId,
    pub(super) path: Path,
    pub(super) is_validated: bool,
    pub(super) max_udp_payload_size: usize,
    pub(super) mtu_black_hole: MtuBlackHoleDetector,
}

#[derive(Clone, Debug)]
struct RetiredRemoteConnectionId {
    connection_id: RemoteConnectionId,
    path: Path,
    retired_at: Nanos,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Uniqueness {
    Conflict,
    New,
    Known,
}

#[derive(Clone, Debug, Default)]
pub(super) struct DestinationIdTracker {
    unused: VecDeque<RemoteConnectionId>,
    retired: VecDeque<RetiredRemoteConnectionId>,
    seen_sequences: RangeSet,
    retire_sequences_in_flight: RangeSet,
    pub(super) retire_prior_to: u64,
}

impl DestinationIdTracker {
    pub(super) const MAX_UNUSED: usize = 8;
    const MAX_RETIRED: usize = 2;
    const MAX_TRACKED_SEQUENCES: usize = 32;
    const MAX_RETIRE_SEQUENCES_IN_FLIGHT: u64 = Self::MAX_UNUSED as u64 * 2;

    pub(super) fn unused_count(&self) -> usize {
        self.unused.len()
    }

    pub(super) fn mark_seen(&mut self, sequence: u64) -> bool {
        if self.seen_sequences.contains(sequence) {
            return false;
        }
        self.seen_sequences.insert_value(sequence);
        if self.seen_sequences.len() > Self::MAX_TRACKED_SEQUENCES {
            self.seen_sequences.fill_first_gap();
        }
        true
    }

    pub(super) fn push_unused(&mut self, connection_id: RemoteConnectionId) {
        self.unused.push_back(connection_id);
    }

    pub(super) fn pop_unused(&mut self) -> Option<RemoteConnectionId> {
        self.unused.pop_front()
    }

    pub(super) fn retire_unused_prior_to(&mut self, sequence: u64) -> Vec<u64> {
        let mut retired = Vec::new();
        self.unused.retain(|candidate| {
            let is_retired = candidate.sequence < sequence;
            if is_retired {
                retired.push(candidate.sequence);
            }
            !is_retired
        });
        retired
    }

    pub(super) fn add_retired(
        &mut self,
        connection_id: RemoteConnectionId,
        path: Path,
        now: Nanos,
    ) {
        self.retired.push_back(RetiredRemoteConnectionId {
            connection_id,
            path,
            retired_at: now,
        });
        if self.retired.len() > Self::MAX_RETIRED {
            self.retired.pop_front();
        }
    }

    pub(super) fn remove_stale_retired(&mut self, timeout: Nanos, now: Nanos) {
        self.retired
            .retain(|retired| !time::elapsed(retired.retired_at, timeout, now));
    }

    pub(super) fn is_retired_path(&self, path: &Path) -> bool {
        self.retired.iter().any(|retired| retired.path == *path)
    }

    pub(super) fn track_retire_sequence(&mut self, sequence: u64) -> bool {
        if self.retire_sequences_in_flight.contains(sequence) {
            return false;
        }
        self.retire_sequences_in_flight.insert_value(sequence);
        true
    }

    pub(super) fn is_retire_sequence_limit_exceeded(&self) -> bool {
        self.retire_sequences_in_flight.total_len() > Self::MAX_RETIRE_SEQUENCES_IN_FLIGHT
    }

    pub(super) fn untrack_retire_sequence(&mut self, sequence: u64) {
        self.retire_sequences_in_flight
            .remove(sequence..sequence + 1);
    }

    pub(super) fn check_uniqueness<'a>(
        &'a self,
        in_use: impl IntoIterator<Item = &'a RemoteConnectionId>,
        sequence: u64,
        id: &ConnectionId,
        token: &StatelessResetToken,
    ) -> Uniqueness {
        let candidates = in_use
            .into_iter()
            .chain(&self.unused)
            .chain(self.retired.iter().map(|retired| &retired.connection_id));
        let mut result = Uniqueness::New;
        for candidate in candidates {
            if !candidate.is_consistent_with(sequence, id, token) {
                return Uniqueness::Conflict;
            }
            if candidate.id == *id {
                result = Uniqueness::Known;
            }
        }
        result
    }

    pub(super) fn next_retirement_expiry(&self) -> Nanos {
        self.retired
            .front()
            .map_or(time::NEVER, |retired| retired.retired_at)
    }
}
