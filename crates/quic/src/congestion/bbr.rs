use super::{AcknowledgementSummary, Controller, SentPacketInfo, State};
use crate::{
    random,
    time::{self, Instant, Nanos, duration_nanos},
};

const HIGH_GAIN: f64 = 2.885;
const CYCLE_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const FIRST_CRUISE_PHASE: usize = 2;
const BANDWIDTH_WINDOW_ROUNDS: u64 = 10;
const FULL_BANDWIDTH_GROWTH: f64 = 1.25;
const FULL_BANDWIDTH_ROUNDS: u32 = 3;
const MIN_RTT_WINDOW: Nanos = 10 * time::SECOND;
const PROBE_RTT_DURATION: Nanos = 200 * time::MILLISECOND;
const MIN_WINDOW_PACKETS: usize = 4;
const WINDOW_GAIN: f64 = 2.0;
const PACING_QUANTUM_PACKETS: usize = 2;
const AGGREGATION_WINDOW_ROUNDS: u64 = 5;
const AGGREGATION_LIMIT: Nanos = 25 * time::MILLISECOND;
const AGGREGATION_EPOCH_LIMIT: u64 = 1 << 30;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Startup,
    Drain,
    ProbeBandwidth,
    ProbeRtt,
}

#[derive(Clone, Debug)]
pub struct Bbr {
    mode: Mode,
    bandwidth: u64,
    rounds: u64,
    next_round_delivered: u64,
    rates: Vec<(u64, u64)>,
    full_bandwidth: u64,
    plateau_rounds: u32,
    is_pipe_full: bool,
    min_rtt: Nanos,
    min_rtt_stamp: Nanos,
    cycle_index: usize,
    cycle_started: Nanos,
    probe_rtt_ends: Option<Nanos>,
    probe_rtt_round: u64,
    prior_window: u64,
    recovery_until: Option<Instant>,
    packet_conservation: bool,
    idle_restart: bool,
    aggregation_epoch_start: Nanos,
    aggregation_epoch_delivered: u64,
    aggregation_excess: (u64, u64),
    aggregation_rounds: u64,
}

impl Default for Bbr {
    fn default() -> Self {
        Self {
            mode: Mode::Startup,
            bandwidth: 0,
            rounds: 0,
            next_round_delivered: 0,
            rates: Vec::new(),
            full_bandwidth: 0,
            plateau_rounds: 0,
            is_pipe_full: false,
            min_rtt: time::NEVER,
            min_rtt_stamp: 0,
            cycle_index: 0,
            cycle_started: 0,
            probe_rtt_ends: None,
            probe_rtt_round: 0,
            prior_window: 0,
            recovery_until: None,
            packet_conservation: false,
            idle_restart: false,
            aggregation_epoch_start: 0,
            aggregation_epoch_delivered: 0,
            aggregation_excess: (0, 0),
            aggregation_rounds: 0,
        }
    }
}

fn initial_window(state: &State) -> u64 {
    State::initial_congestion_window(state.max_send_udp_payload_size)
}

fn min_window(state: &State) -> u64 {
    (MIN_WINDOW_PACKETS * state.max_send_udp_payload_size) as u64
}

impl Bbr {
    pub fn new() -> Self {
        Self::default()
    }

    fn target_window(&self, gain: f64, state: &State) -> u64 {
        if self.bandwidth == 0 || self.min_rtt == time::NEVER {
            return initial_window(state);
        }
        let bdp = gain * self.bandwidth as f64 * self.min_rtt as f64 / 1e9;
        (bdp as u64).saturating_add(3 * state.send_quantum as u64)
    }

    fn aggregation_allowance(&self) -> u64 {
        if !self.is_pipe_full || self.bandwidth == 0 {
            return 0;
        }
        let limit = (self.bandwidth as f64 * AGGREGATION_LIMIT as f64 / 1e9) as u64;
        self.aggregation_excess
            .0
            .max(self.aggregation_excess.1)
            .min(limit)
    }

    fn update_aggregation(
        &mut self,
        delivered: u64,
        is_new_round: bool,
        state: &State,
        now: Nanos,
    ) {
        if self.bandwidth == 0 {
            return;
        }
        if is_new_round {
            self.aggregation_rounds += 1;
            if self.aggregation_rounds >= AGGREGATION_WINDOW_ROUNDS {
                self.aggregation_rounds = 0;
                self.aggregation_excess = (0, self.aggregation_excess.0);
            }
        }
        let elapsed = now.saturating_sub(self.aggregation_epoch_start);
        let mut expected = (self.bandwidth as f64 * elapsed as f64 / 1e9) as u64;
        if self.aggregation_epoch_delivered <= expected
            || self.aggregation_epoch_delivered.saturating_add(delivered) >= AGGREGATION_EPOCH_LIMIT
        {
            self.aggregation_epoch_delivered = 0;
            self.aggregation_epoch_start = now;
            expected = 0;
        }
        self.aggregation_epoch_delivered =
            self.aggregation_epoch_delivered.saturating_add(delivered);
        let excess = self
            .aggregation_epoch_delivered
            .saturating_sub(expected)
            .min(state.congestion_window);
        self.aggregation_excess.0 = self.aggregation_excess.0.max(excess);
    }

    fn update_pacing(&self, state: &mut State) {
        let gain = match self.mode {
            Mode::Startup => HIGH_GAIN,
            Mode::Drain => 1.0 / HIGH_GAIN,
            Mode::ProbeBandwidth => CYCLE_GAINS[self.cycle_index],
            Mode::ProbeRtt => 1.0,
        };
        let rtt = state.smoothed_rtt.max(time::MILLISECOND);
        let estimate = if self.bandwidth > 0 {
            self.bandwidth as f64
        } else {
            initial_window(state) as f64 * 1e9 / rtt as f64
        };
        let rate = gain * estimate;
        if self.is_pipe_full || rate > state.pacing_rate as f64 || self.mode != Mode::Startup {
            state.set_pacing(rate, PACING_QUANTUM_PACKETS);
        }
    }

    fn enter_probe_bandwidth(&mut self, now: Nanos) {
        self.mode = Mode::ProbeBandwidth;
        let cruise_phases = (CYCLE_GAINS.len() - FIRST_CRUISE_PHASE) as u64;
        self.cycle_index = FIRST_CRUISE_PHASE + (random::next_u64() % cruise_phases) as usize;
        self.cycle_started = now;
    }

    fn update_bandwidth(&mut self, summary: &AcknowledgementSummary) -> bool {
        let Some(sample) = summary.delivery_rate else {
            return false;
        };
        let mut is_new_round = false;
        if sample.prior_delivered >= self.next_round_delivered {
            self.next_round_delivered = sample.total_delivered;
            self.rounds += 1;
            is_new_round = true;
            self.packet_conservation = false;
        }
        if !sample.is_application_limited || sample.bytes_per_second >= self.bandwidth {
            let rounds = self.rounds;
            self.rates
                .retain(|(round, _)| rounds - round < BANDWIDTH_WINDOW_ROUNDS);
            match self.rates.last_mut() {
                Some((round, rate)) if *round == rounds => {
                    *rate = (*rate).max(sample.bytes_per_second);
                }
                _ => self.rates.push((rounds, sample.bytes_per_second)),
            }
            self.bandwidth = self
                .rates
                .iter()
                .map(|(_, rate)| *rate)
                .max()
                .unwrap_or(sample.bytes_per_second);
        }
        if is_new_round && !sample.is_application_limited && !self.is_pipe_full {
            if self.bandwidth as f64 >= self.full_bandwidth as f64 * FULL_BANDWIDTH_GROWTH {
                self.full_bandwidth = self.bandwidth;
                self.plateau_rounds = 0;
            } else {
                self.plateau_rounds += 1;
                self.is_pipe_full = self.plateau_rounds >= FULL_BANDWIDTH_ROUNDS;
            }
        }
        is_new_round
    }

    fn advance_cycle(&mut self, summary: &AcknowledgementSummary, state: &State, now: Nanos) {
        let elapsed = now.saturating_sub(self.cycle_started);
        let round_time = if self.min_rtt == time::NEVER {
            state.smoothed_rtt
        } else {
            self.min_rtt
        };
        let gain = CYCLE_GAINS[self.cycle_index];
        let is_full_cycle = elapsed >= round_time;
        let advance = if gain > 1.0 {
            is_full_cycle
                && (summary.bytes_lost > 0
                    || state.bytes_in_flight >= self.target_window(gain, state))
        } else if gain < 1.0 {
            is_full_cycle || state.bytes_in_flight <= self.target_window(1.0, state)
        } else {
            is_full_cycle
        };
        if advance {
            self.cycle_index = (self.cycle_index + 1) % CYCLE_GAINS.len();
            self.cycle_started = now;
        }
    }
}

impl Controller for Bbr {
    fn reset(&mut self, state: &mut State, now: Instant) {
        let now = now.as_nanos();
        *self = Self {
            rates: std::mem::take(&mut self.rates),
            cycle_index: self.cycle_index,
            probe_rtt_round: self.probe_rtt_round,
            min_rtt_stamp: now,
            cycle_started: now,
            prior_window: state.congestion_window,
            aggregation_epoch_start: now,
            ..Self::default()
        };
        self.rates.clear();
        self.update_pacing(state);
    }

    fn on_packet_sent(&mut self, packet: &SentPacketInfo, state: &mut State, _now: Instant) {
        if state.bytes_in_flight == packet.size as u64 {
            self.idle_restart = true;
            if self.mode == Mode::ProbeBandwidth && self.bandwidth > 0 {
                state.set_pacing(self.bandwidth as f64, PACING_QUANTUM_PACKETS);
            }
        }
    }

    fn on_packet_acknowledged(
        &mut self,
        _packet: &SentPacketInfo,
        _state: &mut State,
        _now: Instant,
    ) {
    }

    fn on_acknowledgement_received(
        &mut self,
        summary: &AcknowledgementSummary,
        state: &mut State,
        now: Instant,
    ) {
        if summary.bytes_delivered == 0 {
            return;
        }
        let now = now.as_nanos();
        let is_new_round = self.update_bandwidth(summary);
        self.update_aggregation(summary.bytes_delivered, is_new_round, state, now);
        let is_min_rtt_expired = time::elapsed(self.min_rtt_stamp, MIN_RTT_WINDOW, now);
        if let Some(rtt) = summary.rtt {
            let sample = duration_nanos(rtt);
            if sample > 0 && (sample < self.min_rtt || is_min_rtt_expired) {
                self.min_rtt = sample;
                self.min_rtt_stamp = now;
            }
        }
        if is_min_rtt_expired && !self.idle_restart && self.mode != Mode::ProbeRtt {
            self.prior_window = self.prior_window.max(state.congestion_window);
            self.mode = Mode::ProbeRtt;
            self.probe_rtt_ends = None;
        }
        if self.mode == Mode::Startup && self.is_pipe_full {
            self.mode = Mode::Drain;
        }
        if self.mode == Mode::Drain && state.bytes_in_flight <= self.target_window(1.0, state) {
            self.enter_probe_bandwidth(now);
        }
        if self.mode == Mode::ProbeBandwidth {
            self.advance_cycle(summary, state, now);
        }
        if self.mode == Mode::ProbeRtt {
            if self.probe_rtt_ends.is_none() && state.bytes_in_flight <= min_window(state) {
                self.probe_rtt_ends = Some(now.saturating_add(PROBE_RTT_DURATION));
                self.probe_rtt_round = self.rounds;
            }
            if let Some(ends) = self.probe_rtt_ends
                && now >= ends
                && self.rounds > self.probe_rtt_round
            {
                self.min_rtt_stamp = now;
                state.congestion_window = state.congestion_window.max(self.prior_window);
                if self.is_pipe_full {
                    self.enter_probe_bandwidth(now);
                } else {
                    self.mode = Mode::Startup;
                }
            }
        }
        self.update_pacing(state);
        if let (Some(recovery), Some(sent)) =
            (self.recovery_until, summary.largest_acknowledged_sent_at)
            && sent > recovery
        {
            self.recovery_until = None;
            self.packet_conservation = false;
            state.congestion_window = state.congestion_window.max(self.prior_window);
        }
        if self.packet_conservation {
            state.congestion_window = state.congestion_window.max(
                state
                    .bytes_in_flight
                    .saturating_add(summary.bytes_delivered),
            );
        } else {
            let target = self
                .target_window(WINDOW_GAIN, state)
                .saturating_add(self.aggregation_allowance());
            let total_delivered = summary
                .delivery_rate
                .map_or(0, |sample| sample.total_delivered);
            let grown = state
                .congestion_window
                .saturating_add(summary.bytes_delivered);
            if self.is_pipe_full {
                state.congestion_window = target.min(grown);
            } else if state.congestion_window < target || total_delivered < initial_window(state) {
                state.congestion_window = grown;
            }
        }
        state.congestion_window = state.congestion_window.max(min_window(state));
        if self.mode == Mode::ProbeRtt {
            state.congestion_window = min_window(state);
        }
        self.idle_restart = false;
    }

    fn on_congestion_event(
        &mut self,
        _largest_lost_sent_at: Instant,
        summary: &AcknowledgementSummary,
        state: &mut State,
        now: Instant,
    ) {
        if self.recovery_until.is_none() {
            self.prior_window = state.congestion_window;
            self.packet_conservation = true;
            state.congestion_window = state
                .bytes_in_flight
                .saturating_add(summary.bytes_delivered);
        }
        self.recovery_until = Some(now);
        state.congestion_window = state
            .congestion_window
            .saturating_sub(summary.bytes_lost)
            .max(min_window(state));
    }

    fn on_persistent_congestion(&mut self, state: &mut State, now: Instant) {
        state.congestion_window = min_window(state);
        self.reset(state, now);
    }
}
