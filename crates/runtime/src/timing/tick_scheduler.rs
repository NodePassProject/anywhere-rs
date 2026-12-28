use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use super::TimerPrecision;
use crate::monotonic_clock::{self, Instant};

const SOURCE_PRECISION: TimerPrecision = TimerPrecision::Relaxed;
const MINIMUM_REARM: Duration = Duration::from_secs(1);

pub trait DeadlineSource: Send + Sync {
    fn next_deadline(&self) -> Option<Duration>;
    fn fire(&self);
}

pub struct DeadlineRegistration {
    id: u64,
    scheduler: &'static TickScheduler,
    cancelled: AtomicBool,
}

impl DeadlineRegistration {
    pub fn poke(&self) {
        if !self.cancelled.load(Ordering::Acquire) {
            self.scheduler.poke(self.id);
        }
    }

    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.scheduler.unregister(self.id);
        }
    }
}

impl std::fmt::Debug for DeadlineRegistration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeadlineRegistration")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for TickScheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TickScheduler").finish_non_exhaustive()
    }
}

impl Drop for DeadlineRegistration {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub struct DeadlineToken {
    key: Key,
    scheduler: &'static TickScheduler,
    cancelled: AtomicBool,
}

impl DeadlineToken {
    pub fn cancel(&self) {
        if !self.cancelled.swap(true, Ordering::AcqRel) {
            self.scheduler.withdraw(self.key);
        }
    }
}

impl std::fmt::Debug for DeadlineToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeadlineToken")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

impl Drop for DeadlineToken {
    fn drop(&mut self) {
        self.cancel();
    }
}

pub struct TickScheduler {
    state: Mutex<State>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    timer: Option<std::os::fd::OwnedFd>,
    condvar: Condvar,
}

type Key = (Duration, u64);

type OneShot = Box<dyn FnOnce() + Send>;

enum Payload {
    OneShot(OneShot),
    Source { id: u64, generation: u64 },
}

struct Entry {
    precision: TimerPrecision,
    payload: Payload,
}

enum Due {
    OneShot(OneShot),
    Source(u64, Arc<dyn DeadlineSource>),
}

#[derive(Default)]
struct State {
    queue: BTreeMap<Key, Entry>,
    sources: HashMap<u64, Slot>,
    next_id: u64,
    next_sequence: u64,
}

impl State {
    fn head(&self) -> Option<(Duration, TimerPrecision)> {
        self.queue
            .first_key_value()
            .map(|(key, entry)| (key.0, entry.precision))
    }

    fn push(
        &mut self,
        scheduled_at: Duration,
        precision: TimerPrecision,
        payload: Payload,
    ) -> (Key, bool) {
        let sequence = self.next_sequence;
        self.next_sequence = sequence.wrapping_add(1);
        let became_head = self.head().is_none_or(|(head, _)| scheduled_at < head);
        let key = (scheduled_at, sequence);
        self.queue.insert(key, Entry { precision, payload });
        (key, became_head)
    }
}

struct Slot {
    source: Weak<dyn DeadlineSource>,
    generation: u64,
    queued_at: Option<Duration>,
}

impl TickScheduler {
    pub fn shared() -> Option<&'static Self> {
        static SHARED: OnceLock<TickScheduler> = OnceLock::new();
        static RUNNING: OnceLock<bool> = OnceLock::new();
        let scheduler = SHARED.get_or_init(Self::new);
        let running = RUNNING.get_or_init(|| {
            thread::Builder::new()
                .name("anywhere-tick".into())
                .spawn(move || scheduler.run())
                .is_ok()
        });
        running.then_some(scheduler)
    }

    fn new() -> Self {
        Self {
            state: Mutex::default(),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            timer: super::boottime_timer(rustix::time::TimerfdFlags::empty()).ok(),
            condvar: Condvar::new(),
        }
    }

    pub fn schedule(
        &'static self,
        deadline: Instant,
        precision: TimerPrecision,
        fire: impl FnOnce() + Send + 'static,
    ) -> DeadlineToken {
        let scheduled_at = precision.aligned(deadline.since_origin());
        let (key, became_head) =
            self.lock()
                .push(scheduled_at, precision, Payload::OneShot(Box::new(fire)));
        if became_head {
            self.wake();
        }
        DeadlineToken {
            key,
            scheduler: self,
            cancelled: AtomicBool::new(false),
        }
    }

    fn withdraw(&self, key: Key) {
        let (was_head, removed) = {
            let mut state = self.lock();
            let was_head = state
                .queue
                .first_key_value()
                .is_some_and(|(head, _)| *head == key);
            (was_head, state.queue.remove(&key))
        };
        drop(removed);
        if was_head {
            self.wake();
        }
    }

    pub fn register(&'static self, source: Weak<dyn DeadlineSource>) -> DeadlineRegistration {
        let id = {
            let mut state = self.lock();
            state.next_id = state.next_id.wrapping_add(1);
            let id = state.next_id;
            state.sources.insert(
                id,
                Slot {
                    source,
                    generation: 0,
                    queued_at: None,
                },
            );
            id
        };
        let registration = DeadlineRegistration {
            id,
            scheduler: self,
            cancelled: AtomicBool::new(false),
        };
        self.poke(id);
        registration
    }

    fn unregister(&self, id: u64) {
        let wake = {
            let mut state = self.lock();
            state.sources.remove(&id);
            let head = state.queue.first_entry().filter(|head| {
                matches!(head.get().payload, Payload::Source { id: queued, .. } if queued == id)
            });
            head.map(|head| head.remove()).is_some()
        };
        if wake {
            self.wake();
        }
    }

    fn poke(&self, id: u64) {
        let (source, queued_at) = {
            let state = self.lock();
            let Some(slot) = state.sources.get(&id) else {
                return;
            };
            (slot.source.upgrade(), slot.queued_at)
        };
        let Some(deadline) = source.and_then(|source| source.next_deadline()) else {
            return;
        };
        if queued_at.is_some_and(|queued_at| queued_at <= SOURCE_PRECISION.aligned(deadline)) {
            return;
        }
        self.requeue(id, Some(deadline), monotonic_clock::now(), true);
    }

    fn requeue(&self, id: u64, deadline: Option<Duration>, now: Duration, wake: bool) {
        let Some(deadline) = deadline else {
            return;
        };
        let mut scheduled_at = SOURCE_PRECISION.aligned(deadline);
        if scheduled_at <= now {
            scheduled_at = now + SOURCE_PRECISION.grid().unwrap_or(MINIMUM_REARM);
        }
        let became_head = {
            let mut guard = self.lock();
            let state = &mut *guard;
            let Some(slot) = state.sources.get_mut(&id) else {
                return;
            };
            slot.generation = slot.generation.wrapping_add(1);
            slot.queued_at = Some(scheduled_at);
            let generation = slot.generation;
            let payload = Payload::Source { id, generation };
            state.push(scheduled_at, SOURCE_PRECISION, payload).1
        };
        if wake && became_head {
            self.wake();
        }
    }

    fn run(&self) {
        let mut state = self.lock();
        loop {
            let head = state.head();
            if head.is_none_or(|(at, _)| at > monotonic_clock::now()) {
                state = self.sleep(state, head);
                continue;
            }
            drop(state);
            self.fire_due();
            state = self.lock();
        }
    }

    fn fire_due(&self) {
        let now = monotonic_clock::now();
        let due = {
            let mut guard = self.lock();
            let state = &mut *guard;
            let mut due = Vec::new();
            while let Some(head) = state.queue.first_entry()
                && head.key().0 <= now
            {
                let (id, generation) = match head.remove().payload {
                    Payload::OneShot(fire) => {
                        due.push(Due::OneShot(fire));
                        continue;
                    }
                    Payload::Source { id, generation } => (id, generation),
                };
                let Some(slot) = state.sources.get_mut(&id) else {
                    continue;
                };
                if slot.generation != generation {
                    continue;
                }
                slot.queued_at = None;
                match slot.source.upgrade() {
                    Some(source) => due.push(Due::Source(id, source)),
                    None => {
                        state.sources.remove(&id);
                    }
                }
            }
            due
        };
        for item in due {
            match item {
                Due::OneShot(fire) => fire(),
                Due::Source(id, source) => {
                    let mut deadline = source.next_deadline();
                    if deadline.is_some_and(|deadline| SOURCE_PRECISION.aligned(deadline) <= now) {
                        source.fire();
                        deadline = source.next_deadline();
                    }
                    self.requeue(id, deadline, now, false);
                }
            }
        }
    }

    fn sleep<'a>(
        &'a self,
        guard: MutexGuard<'a, State>,
        until: Option<(Duration, TimerPrecision)>,
    ) -> MutexGuard<'a, State> {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if let Some(timer) = &self.timer {
            let now = monotonic_clock::now();
            let remaining = until.map(|(until, _)| until.saturating_sub(now));
            let slack = until.map_or(Duration::ZERO, |(until, precision)| {
                precision.tolerance(until.saturating_sub(now))
            });
            let backstop = until.map(|(until, _)| until.saturating_add(slack));
            if super::set_timer(timer, backstop, rustix::time::TimerfdTimerFlags::ABSTIME).is_ok() {
                drop(guard);
                super::wait(timer, remaining, slack);
                return self.lock();
            }
        }
        match until {
            Some((until, _)) => {
                let timeout = until.saturating_sub(monotonic_clock::now());
                self.condvar
                    .wait_timeout(guard, timeout)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0
            }
            None => self
                .condvar
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner),
        }
    }

    fn wake(&self) {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if let Some(timer) = &self.timer {
            let _ = super::set_timer(
                timer,
                Some(Duration::ZERO),
                rustix::time::TimerfdTimerFlags::empty(),
            );
        }
        self.condvar.notify_one();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}
