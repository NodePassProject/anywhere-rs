use super::{AcknowledgementSummary, Controller, SentPacketInfo, State};
use crate::time::{self, Instant};

const PACING_GAIN_PERCENT: u64 = 125;
const MIN_QUANTUM_PACKETS: u64 = 10;

#[derive(Clone, Debug, Default)]
pub struct NewReno {
    pending_increase: u64,
}

impl NewReno {
    pub fn new() -> Self {
        Self::default()
    }
}

fn update_pacing(state: &mut State) {
    let rtt = if state.has_rtt_sample() {
        state.smoothed_rtt.max(1)
    } else {
        time::MILLISECOND
    };
    let window = state.congestion_window.max(1);
    state.pacing_rate = window
        .checked_mul(time::SECOND * PACING_GAIN_PERCENT / 100)
        .map_or(u64::MAX, |scaled| (scaled / rtt).max(1));
    let quantum = (state.pacing_rate / 1000).min(64 * 1024);
    state.send_quantum =
        quantum.max(MIN_QUANTUM_PACKETS * state.max_send_udp_payload_size as u64) as usize;
}

impl Controller for NewReno {
    fn reset(&mut self, state: &mut State, _now: Instant) {
        self.pending_increase = 0;
        update_pacing(state);
        state.send_quantum = MIN_QUANTUM_PACKETS as usize * state.max_send_udp_payload_size;
    }

    fn on_packet_acknowledged(
        &mut self,
        packet: &SentPacketInfo,
        state: &mut State,
        _now: Instant,
    ) {
        if state.is_in_congestion_recovery(packet.sent_at) {
            return;
        }
        let size = packet.size as u64;
        if state.congestion_window < state.slow_start_threshold {
            state.congestion_window = state.congestion_window.saturating_add(size);
        } else {
            let increase = state.max_send_udp_payload_size as u64 * size + self.pending_increase;
            self.pending_increase = increase % state.congestion_window;
            state.congestion_window += increase / state.congestion_window;
        }
        update_pacing(state);
    }

    fn on_congestion_event(
        &mut self,
        largest_lost_sent_at: Instant,
        _summary: &AcknowledgementSummary,
        state: &mut State,
        now: Instant,
    ) {
        if state.is_in_congestion_recovery(largest_lost_sent_at) {
            return;
        }
        state.congestion_recovery_start_time = Some(now);
        state.congestion_window =
            (state.congestion_window / 2).max(2 * state.max_send_udp_payload_size as u64);
        state.slow_start_threshold = state.congestion_window;
        self.pending_increase = 0;
        update_pacing(state);
    }

    fn on_persistent_congestion(&mut self, state: &mut State, _now: Instant) {
        state.congestion_window = 2 * state.max_send_udp_payload_size as u64;
        state.congestion_recovery_start_time = None;
        update_pacing(state);
    }
}
