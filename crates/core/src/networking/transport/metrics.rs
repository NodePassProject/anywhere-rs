use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anywhere_runtime::monotonic_clock::Instant;
use serde::{Deserialize, Serialize};

use crate::networking::routing::RouteTarget;
use crate::utilities::uuid::Uuid;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    pub dial_ms: Option<u32>,
    pub handshake_ms: Option<u32>,
    pub avg_dial_ms: Option<u32>,
    pub avg_handshake_ms: Option<u32>,
}

#[derive(Debug, Default)]
struct Samples {
    latest: Option<u32>,
    total: u128,
    count: u64,
}

impl Samples {
    fn add(&mut self, ms: u32) {
        self.latest = Some(ms);
        self.total += u128::from(ms);
        self.count += 1;
    }

    fn average(&self) -> Option<u32> {
        self.total
            .checked_div(u128::from(self.count))
            .map(|avg| avg as u32)
    }
}

#[derive(Debug, Default)]
struct Metrics {
    default_server: Option<Uuid>,
    generation: u64,
    dial: Samples,
    handshake: Samples,
}

impl Metrics {
    fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.dial = Samples::default();
        self.handshake = Samples::default();
    }
}

#[derive(Clone, Debug, Default)]
pub struct ConnectionMetrics(Arc<Mutex<Metrics>>);

impl ConnectionMetrics {
    fn state(&self) -> MutexGuard<'_, Metrics> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn set_default_server(&self, id: Option<Uuid>) {
        let mut state = self.state();
        if state.default_server != id {
            state.default_server = id;
            state.clear();
        }
    }

    pub fn begin_attempt(&self) -> Option<ConnectionAttempt> {
        let state = self.state();
        state.default_server?;
        Some(ConnectionAttempt(Arc::new(Attempt {
            metrics: self.clone(),
            generation: state.generation,
            start: Instant::now(),
            recorded: AtomicU8::new(0),
        })))
    }

    pub fn reset(&self) {
        self.state().clear();
    }

    pub fn snapshot(&self) -> ConnectionSnapshot {
        let state = self.state();
        ConnectionSnapshot {
            dial_ms: state.dial.latest,
            handshake_ms: state.handshake.latest,
            avg_dial_ms: state.dial.average(),
            avg_handshake_ms: state.handshake.average(),
        }
    }
}

#[derive(Debug)]
struct Attempt {
    metrics: ConnectionMetrics,
    generation: u64,
    start: Instant,
    recorded: AtomicU8,
}

#[derive(Clone, Debug)]
pub struct ConnectionAttempt(Arc<Attempt>);

impl ConnectionAttempt {
    const SERVER_RESPONSE: u8 = 1;
    const PAYLOAD: u8 = 2;

    pub fn note_server_response(&self) {
        self.record(Self::SERVER_RESPONSE);
    }

    pub fn note_payload(&self) {
        self.record(Self::PAYLOAD);
    }

    fn record(&self, milestone: u8) {
        if self.0.recorded.load(Ordering::Relaxed) & milestone != 0
            || self.0.recorded.fetch_or(milestone, Ordering::Relaxed) & milestone != 0
        {
            return;
        }
        let ms = self.0.start.elapsed().as_millis().min(i32::MAX as u128) as u32;
        let mut state = self.0.metrics.state();
        if state.generation != self.0.generation {
            return;
        }
        if milestone == Self::SERVER_RESPONSE {
            state.dial.add(ms);
        } else {
            state.handshake.add(ms);
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrafficCounts {
    pub bytes_in: u64,
    pub bytes_out: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficByteCounts {
    pub routes: HashMap<RouteTarget, TrafficCounts>,
}

impl TrafficByteCounts {
    pub fn total_bytes_in(&self) -> u64 {
        self.routes
            .values()
            .fold(0, |total, c| total.saturating_add(c.bytes_in))
    }

    pub fn total_bytes_out(&self) -> u64 {
        self.routes
            .values()
            .fold(0, |total, c| total.saturating_add(c.bytes_out))
    }
}

#[derive(Debug, Default)]
struct Counters {
    bytes_in: AtomicU64,
    bytes_out: AtomicU64,
}

#[derive(Debug)]
pub struct TrafficMeter {
    target: RouteTarget,
    counters: Arc<Counters>,
    closed: AtomicBool,
}

impl TrafficMeter {
    pub fn target(&self) -> RouteTarget {
        self.target
    }

    pub fn add_bytes_in(&self, count: u64) {
        if !self.closed.load(Ordering::Acquire) {
            self.counters.bytes_in.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn add_bytes_out(&self, count: u64) {
        if !self.closed.load(Ordering::Acquire) {
            self.counters.bytes_out.fetch_add(count, Ordering::Relaxed);
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

#[derive(Clone, Debug, Default)]
pub struct TrafficLedger(Arc<Mutex<HashMap<RouteTarget, Arc<Counters>>>>);

impl TrafficLedger {
    fn routes(&self) -> MutexGuard<'_, HashMap<RouteTarget, Arc<Counters>>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn open(&self, target: RouteTarget) -> TrafficMeter {
        TrafficMeter {
            target,
            counters: self.routes().entry(target).or_default().clone(),
            closed: AtomicBool::new(false),
        }
    }

    pub fn record(&self, target: RouteTarget, downloaded_bytes: u64, uploaded_bytes: u64) {
        if downloaded_bytes == 0 && uploaded_bytes == 0 {
            return;
        }
        let mut routes = self.routes();
        let counters = routes.entry(target).or_default();
        counters
            .bytes_in
            .fetch_add(downloaded_bytes, Ordering::Relaxed);
        counters
            .bytes_out
            .fetch_add(uploaded_bytes, Ordering::Relaxed);
    }

    pub fn snapshot(&self) -> TrafficByteCounts {
        let routes = self
            .routes()
            .iter()
            .filter_map(|(&target, counters)| {
                let counts = TrafficCounts {
                    bytes_in: counters.bytes_in.load(Ordering::Relaxed),
                    bytes_out: counters.bytes_out.load(Ordering::Relaxed),
                };
                (counts != TrafficCounts::default()).then_some((target, counts))
            })
            .collect();
        TrafficByteCounts { routes }
    }

    pub fn reset(&self) {
        self.routes().retain(|_, counters| {
            counters.bytes_in.store(0, Ordering::Relaxed);
            counters.bytes_out.store(0, Ordering::Relaxed);
            Arc::strong_count(counters) > 1
        });
    }
}
