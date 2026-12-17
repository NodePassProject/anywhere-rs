use super::{AcknowledgementSummary, Controller, SentPacketInfo, State};
use crate::time::{self, Instant, Nanos};

const SCALING: f64 = 0.4;
const BETA: f64 = 0.7;
const FAST_CONVERGENCE: f64 = 0.85;
const RENO_FRIENDLY_SLOPE: f64 = 3.0 * (1.0 - BETA) / (1.0 + BETA);
const MAX_TARGET_GROWTH: f64 = 1.5;
const PACING_GAIN: f64 = 1.25;
const MIN_QUANTUM_PACKETS: usize = 10;

#[derive(Clone, Debug, Default)]
pub struct Cubic {
    epoch: Option<Nanos>,
    last_maximum: f64,
    origin: f64,
    inflection_delay: f64,
    reno_window: f64,
    fractional_growth: f64,
    last_sent_at: Option<Nanos>,
}

impl Cubic {
    pub fn new() -> Self {
        Self::default()
    }

    fn update_pacing(state: &mut State) {
        let rtt = state.smoothed_rtt.max(time::MILLISECOND);
        state.set_pacing(
            PACING_GAIN * state.congestion_window as f64 * 1e9 / rtt as f64,
            MIN_QUANTUM_PACKETS,
        );
    }
}

impl Controller for Cubic {
    fn reset(&mut self, state: &mut State, _now: Instant) {
        self.epoch = None;
        self.last_maximum = 0.0;
        self.fractional_growth = 0.0;
        self.last_sent_at = None;
        Self::update_pacing(state);
    }

    fn on_packet_sent(&mut self, packet: &SentPacketInfo, state: &mut State, now: Instant) {
        let now = now.as_nanos();
        if state.bytes_in_flight == packet.size as u64
            && let (Some(last), Some(epoch)) = (self.last_sent_at, self.epoch)
        {
            self.epoch = Some(epoch.saturating_add(now.saturating_sub(last)));
        }
        self.last_sent_at = Some(now);
    }

    fn on_packet_acknowledged(&mut self, packet: &SentPacketInfo, state: &mut State, now: Instant) {
        if state.is_in_congestion_recovery(packet.sent_at) {
            return;
        }
        if state.congestion_window < state.slow_start_threshold {
            state.congestion_window = state.congestion_window.saturating_add(packet.size as u64);
            Self::update_pacing(state);
            return;
        }
        let segment = state.max_send_udp_payload_size as f64;
        let window = state.congestion_window as f64 / segment;
        let epoch = match self.epoch {
            Some(epoch) => epoch,
            None => {
                self.reno_window = window;
                self.origin = self.last_maximum.max(window);
                self.inflection_delay = ((self.origin - window) / SCALING).cbrt();
                self.epoch = Some(now.as_nanos());
                now.as_nanos()
            }
        };
        let elapsed = now.as_nanos().saturating_sub(epoch) as f64 / 1e9;
        let rtt = if state.min_rtt == time::NEVER {
            state.smoothed_rtt
        } else {
            state.min_rtt
        } as f64
            / 1e9;
        let delta = elapsed + rtt - self.inflection_delay;
        let target =
            window.max((SCALING * delta.powi(3) + self.origin).min(window * MAX_TARGET_GROWTH));
        let acknowledged = packet.size as f64 / segment;
        self.reno_window += RENO_FRIENDLY_SLOPE * acknowledged / self.reno_window.max(1.0);
        let increase =
            ((target - window) * acknowledged / window.max(1.0)).max(self.reno_window - window);
        self.fractional_growth += (increase * segment).max(0.0);
        let whole = self.fractional_growth as u64;
        self.fractional_growth -= whole as f64;
        state.congestion_window = state.congestion_window.saturating_add(whole);
        Self::update_pacing(state);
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
        let window = state.congestion_window as f64 / state.max_send_udp_payload_size as f64;
        self.last_maximum = if window < self.last_maximum {
            window * FAST_CONVERGENCE
        } else {
            window
        };
        self.epoch = None;
        self.fractional_growth = 0.0;
        state.congestion_recovery_start_time = Some(now);
        state.congestion_window = ((state.congestion_window as f64 * BETA) as u64)
            .max(2 * state.max_send_udp_payload_size as u64);
        state.slow_start_threshold = state.congestion_window;
        Self::update_pacing(state);
    }

    fn on_persistent_congestion(&mut self, state: &mut State, _now: Instant) {
        self.epoch = None;
        self.last_maximum = 0.0;
        self.fractional_growth = 0.0;
        state.congestion_window = 2 * state.max_send_udp_payload_size as u64;
        state.congestion_recovery_start_time = None;
        Self::update_pacing(state);
    }
}
