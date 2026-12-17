mod bbr;
mod brutal;
mod cubic;
mod new_reno;

use std::{any::Any, time::Duration};

pub use bbr::Bbr;
pub use brutal::Brutal;
pub use cubic::Cubic;
pub use new_reno::NewReno;

use crate::time::{self, Instant, Nanos};

pub(crate) const GRANULARITY: Nanos = time::MILLISECOND;

const DEFAULT_SEND_QUANTUM: usize = 64 * 1024;

#[derive(Clone, Debug)]
pub struct State {
    pub congestion_window: u64,
    pub slow_start_threshold: u64,
    pub pacing_rate: u64,
    pub send_quantum: usize,
    pub congestion_recovery_start_time: Option<Instant>,
    pub(crate) bytes_in_flight: u64,
    pub(crate) max_send_udp_payload_size: usize,
    pub(crate) latest_rtt: Nanos,
    pub(crate) min_rtt: Nanos,
    pub(crate) smoothed_rtt: Nanos,
    pub(crate) rtt_variance: Nanos,
    pub(crate) first_rtt_sample_time: Nanos,
    pub(crate) initial_rtt: Nanos,
}

impl State {
    pub(crate) fn new(initial_rtt: Nanos, max_send_udp_payload_size: usize) -> Self {
        Self {
            congestion_window: Self::initial_congestion_window(max_send_udp_payload_size),
            slow_start_threshold: u64::MAX,
            pacing_rate: 0,
            send_quantum: DEFAULT_SEND_QUANTUM,
            congestion_recovery_start_time: None,
            bytes_in_flight: 0,
            max_send_udp_payload_size,
            latest_rtt: 0,
            min_rtt: time::NEVER,
            smoothed_rtt: initial_rtt,
            rtt_variance: initial_rtt / 2,
            first_rtt_sample_time: time::NEVER,
            initial_rtt,
        }
    }

    pub fn initial_congestion_window(max_send_udp_payload_size: usize) -> u64 {
        let payload = max_send_udp_payload_size as u64;
        (10 * payload).min((2 * payload).max(14720))
    }

    pub fn bytes_in_flight(&self) -> u64 {
        self.bytes_in_flight
    }

    pub fn max_send_udp_payload_size(&self) -> usize {
        self.max_send_udp_payload_size
    }

    pub fn latest_rtt(&self) -> Duration {
        Duration::from_nanos(self.latest_rtt)
    }

    pub fn min_rtt(&self) -> Option<Duration> {
        (self.min_rtt != time::NEVER).then(|| Duration::from_nanos(self.min_rtt))
    }

    pub fn smoothed_rtt(&self) -> Duration {
        Duration::from_nanos(self.smoothed_rtt)
    }

    pub fn rtt_variance(&self) -> Duration {
        Duration::from_nanos(self.rtt_variance)
    }

    pub fn has_rtt_sample(&self) -> bool {
        self.first_rtt_sample_time != time::NEVER
    }

    pub fn first_rtt_sample_time(&self) -> Option<Instant> {
        time::deadline(self.first_rtt_sample_time)
    }

    pub fn is_in_congestion_recovery(&self, sent_at: Instant) -> bool {
        self.congestion_recovery_start_time
            .is_some_and(|start| sent_at <= start)
    }

    pub(crate) fn reset_congestion(&mut self) {
        self.congestion_window = Self::initial_congestion_window(self.max_send_udp_payload_size);
        self.slow_start_threshold = u64::MAX;
        self.congestion_recovery_start_time = None;
        self.bytes_in_flight = 0;
        self.pacing_rate = 0;
        self.send_quantum = DEFAULT_SEND_QUANTUM;
    }

    pub(crate) fn reset_recovery(&mut self) {
        self.latest_rtt = 0;
        self.min_rtt = time::NEVER;
        self.smoothed_rtt = self.initial_rtt;
        self.rtt_variance = self.initial_rtt / 2;
        self.first_rtt_sample_time = time::NEVER;
    }

    pub(crate) fn update_rtt(
        &mut self,
        sample: Nanos,
        ack_delay: Nanos,
        now: Nanos,
        is_handshake_confirmed: bool,
        peer_max_ack_delay: Nanos,
    ) {
        if self.min_rtt == time::NEVER {
            self.latest_rtt = sample;
            self.min_rtt = sample;
            self.smoothed_rtt = sample;
            self.rtt_variance = sample / 2;
            self.first_rtt_sample_time = now;
            return;
        }
        let mut delay = ack_delay;
        if is_handshake_confirmed {
            delay = delay.min(peer_max_ack_delay);
        } else if delay > 0 && sample >= self.min_rtt && sample < self.min_rtt.saturating_add(delay)
        {
            return;
        }
        self.latest_rtt = sample;
        self.min_rtt = self.min_rtt.min(sample);
        let mut adjusted = sample;
        if adjusted >= self.min_rtt.saturating_add(delay) {
            adjusted -= delay;
        }
        let difference = self.smoothed_rtt.abs_diff(adjusted);
        self.rtt_variance = (self
            .rtt_variance
            .saturating_mul(3)
            .saturating_add(difference))
            / 4;
        self.smoothed_rtt = (self.smoothed_rtt.saturating_mul(7).saturating_add(adjusted)) / 8;
    }

    pub(crate) fn pto(&self, max_ack_delay: Nanos) -> Nanos {
        self.smoothed_rtt
            .saturating_add(self.rtt_variance.saturating_mul(4).max(GRANULARITY))
            .saturating_add(max_ack_delay)
    }

    pub(crate) fn loss_delay(&self) -> Nanos {
        (self.latest_rtt.max(self.smoothed_rtt).saturating_mul(9) / 8).max(GRANULARITY)
    }

    fn set_pacing(&mut self, rate: f64, minimum_packets: usize) {
        self.pacing_rate = (rate as u64).max(1);
        let quantum = (self.pacing_rate / 1000).min(DEFAULT_SEND_QUANTUM as u64) as usize;
        self.send_quantum = quantum.max(minimum_packets * self.max_send_udp_payload_size);
    }
}

#[derive(Clone, Copy, Debug)]
pub struct SentPacketInfo {
    pub packet_number: u64,
    pub size: usize,
    pub sent_at: Instant,
    pub is_ack_eliciting: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct DeliveryRateSample {
    pub bytes_per_second: u64,
    pub prior_delivered: u64,
    pub total_delivered: u64,
    pub is_application_limited: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AcknowledgementSummary {
    pub bytes_delivered: u64,
    pub bytes_lost: u64,
    pub largest_acknowledged_sent_at: Option<Instant>,
    pub rtt: Option<Duration>,
    pub delivery_rate: Option<DeliveryRateSample>,
}

pub trait Controller: Any + Send {
    fn reset(&mut self, state: &mut State, now: Instant);

    fn on_packet_sent(&mut self, _packet: &SentPacketInfo, _state: &mut State, _now: Instant) {}

    fn on_packet_acknowledged(&mut self, packet: &SentPacketInfo, state: &mut State, now: Instant);

    fn on_packet_lost(&mut self, _packet: &SentPacketInfo, _state: &mut State, _now: Instant) {}

    fn on_congestion_event(
        &mut self,
        largest_lost_sent_at: Instant,
        summary: &AcknowledgementSummary,
        state: &mut State,
        now: Instant,
    );

    fn on_persistent_congestion(&mut self, state: &mut State, now: Instant);

    fn on_acknowledgement_received(
        &mut self,
        _summary: &AcknowledgementSummary,
        _state: &mut State,
        _now: Instant,
    ) {
    }
}
