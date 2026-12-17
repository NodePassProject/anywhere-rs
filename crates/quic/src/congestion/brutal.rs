use super::{AcknowledgementSummary, Controller, Cubic, SentPacketInfo, State};
use crate::time::{self, Instant};

const SLOT_COUNT: usize = 5;
const MIN_SAMPLE_COUNT: u64 = 50;
const MAX_COMPENSATED_LOSS: f64 = 0.2;
const MIN_WINDOW_PACKETS: usize = 10;
const MIN_WINDOW_WITHOUT_RTT: u64 = 10240;
const WINDOW_RTT_MULTIPLIER: f64 = 2.0;

#[derive(Clone, Copy, Debug)]
struct Slot {
    second: u64,
    acknowledged: u64,
    lost: u64,
}

const EMPTY_SLOT: Slot = Slot {
    second: u64::MAX,
    acknowledged: 0,
    lost: 0,
};

#[derive(Clone, Debug)]
pub struct Brutal {
    bytes_per_second: u64,
    slots: [Slot; SLOT_COUNT],
    fallback: Cubic,
}

impl Brutal {
    pub fn new(bytes_per_second: u64) -> Self {
        Self {
            bytes_per_second,
            slots: [EMPTY_SLOT; SLOT_COUNT],
            fallback: Cubic::new(),
        }
    }

    pub fn bytes_per_second(&self) -> u64 {
        self.bytes_per_second
    }

    pub fn set_bytes_per_second(&mut self, bytes_per_second: u64) {
        self.bytes_per_second = bytes_per_second;
    }

    fn record(&mut self, is_lost: bool, now: Instant) {
        let second = now.as_nanos() / time::SECOND;
        let slot = &mut self.slots[(second % SLOT_COUNT as u64) as usize];
        if slot.second != second {
            *slot = Slot {
                second,
                ..EMPTY_SLOT
            };
        }
        if is_lost {
            slot.lost += 1;
        } else {
            slot.acknowledged += 1;
        }
    }

    fn update(&self, state: &mut State, now: Instant) {
        if self.bytes_per_second == 0 {
            return;
        }
        let second = now.as_nanos() / time::SECOND;
        let (lost, acknowledged) = self
            .slots
            .iter()
            .filter(|slot| slot.second <= second && second - slot.second < SLOT_COUNT as u64)
            .fold((0, 0), |(lost, acknowledged), slot| {
                (lost + slot.lost, acknowledged + slot.acknowledged)
            });
        let count = lost + acknowledged;
        let loss = if count < MIN_SAMPLE_COUNT {
            0.0
        } else {
            (lost as f64 / count as f64).min(MAX_COMPENSATED_LOSS)
        };
        let rate = self.bytes_per_second as f64 / (1.0 - loss);
        let minimum = (MIN_WINDOW_PACKETS * state.max_send_udp_payload_size) as u64;
        state.congestion_window = if state.has_rtt_sample() {
            let window = rate * WINDOW_RTT_MULTIPLIER * state.smoothed_rtt as f64 / 1e9;
            minimum.max(window as u64)
        } else {
            minimum.max(MIN_WINDOW_WITHOUT_RTT)
        };
        state.set_pacing(rate, MIN_WINDOW_PACKETS);
    }
}

impl Controller for Brutal {
    fn reset(&mut self, state: &mut State, now: Instant) {
        self.slots = [EMPTY_SLOT; SLOT_COUNT];
        self.fallback.reset(state, now);
        self.update(state, now);
    }

    fn on_packet_sent(&mut self, packet: &SentPacketInfo, state: &mut State, now: Instant) {
        self.fallback.on_packet_sent(packet, state, now);
        self.update(state, now);
    }

    fn on_packet_acknowledged(&mut self, packet: &SentPacketInfo, state: &mut State, now: Instant) {
        self.record(false, now);
        if self.bytes_per_second == 0 {
            self.fallback.on_packet_acknowledged(packet, state, now);
        }
        self.update(state, now);
    }

    fn on_packet_lost(&mut self, _packet: &SentPacketInfo, state: &mut State, now: Instant) {
        self.record(true, now);
        self.update(state, now);
    }

    fn on_congestion_event(
        &mut self,
        largest_lost_sent_at: Instant,
        summary: &AcknowledgementSummary,
        state: &mut State,
        now: Instant,
    ) {
        if self.bytes_per_second == 0 {
            self.fallback
                .on_congestion_event(largest_lost_sent_at, summary, state, now);
        }
    }

    fn on_persistent_congestion(&mut self, state: &mut State, now: Instant) {
        if self.bytes_per_second == 0 {
            self.fallback.on_persistent_congestion(state, now);
        }
        self.update(state, now);
    }

    fn on_acknowledgement_received(
        &mut self,
        _summary: &AcknowledgementSummary,
        state: &mut State,
        now: Instant,
    ) {
        self.update(state, now);
    }
}
