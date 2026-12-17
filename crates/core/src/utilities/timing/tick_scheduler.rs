use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError, Weak};
use std::thread;
use std::time::Duration;

use crate::utilities::monotonic_clock;

const GRID: Duration = Duration::from_secs(1);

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

pub struct TickScheduler {
    state: Mutex<State>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    timer: Option<std::os::fd::OwnedFd>,
    condvar: Condvar,
}

#[derive(Default)]
struct State {
    heap: BinaryHeap<Reverse<Entry>>,
    sources: HashMap<u64, Slot>,
    next_id: u64,
    next_sequence: u64,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Entry {
    scheduled_at: Duration,
    sequence: u64,
    id: u64,
    generation: u64,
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
            let head = state.heap.peek().is_some_and(|Reverse(head)| head.id == id);
            if head {
                state.heap.pop();
            }
            head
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
        if queued_at.is_some_and(|queued_at| queued_at <= align(deadline)) {
            return;
        }
        self.requeue(id, Some(deadline), monotonic_clock::now(), true);
    }

    fn requeue(&self, id: u64, deadline: Option<Duration>, now: Duration, wake: bool) {
        let Some(deadline) = deadline else {
            return;
        };
        let mut scheduled_at = align(deadline);
        if scheduled_at <= now {
            scheduled_at = now + GRID;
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
            let sequence = state.next_sequence;
            state.next_sequence = sequence.wrapping_add(1);
            let became_head = state
                .heap
                .peek()
                .is_none_or(|Reverse(head)| scheduled_at < head.scheduled_at);
            state.heap.push(Reverse(Entry {
                scheduled_at,
                sequence,
                id,
                generation,
            }));
            became_head
        };
        if wake && became_head {
            self.wake();
        }
    }

    fn run(&self) {
        let mut state = self.lock();
        loop {
            let head = state.heap.peek().map(|Reverse(head)| head.scheduled_at);
            if head.is_none_or(|at| at > monotonic_clock::now()) {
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
            let mut due: Vec<(u64, Arc<dyn DeadlineSource>)> = Vec::new();
            while let Some(Reverse(head)) = state.heap.peek()
                && head.scheduled_at <= now
            {
                let Some(Reverse(entry)) = state.heap.pop() else {
                    break;
                };
                let Some(slot) = state.sources.get_mut(&entry.id) else {
                    continue;
                };
                if slot.generation != entry.generation {
                    continue;
                }
                slot.queued_at = None;
                match slot.source.upgrade() {
                    Some(source) => due.push((entry.id, source)),
                    None => {
                        state.sources.remove(&entry.id);
                    }
                }
            }
            due
        };
        for (id, source) in due {
            let mut deadline = source.next_deadline();
            if deadline.is_some_and(|deadline| align(deadline) <= now) {
                source.fire();
                deadline = source.next_deadline();
            }
            self.requeue(id, deadline, now, false);
        }
    }

    fn sleep<'a>(
        &'a self,
        guard: MutexGuard<'a, State>,
        until: Option<Duration>,
    ) -> MutexGuard<'a, State> {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if let Some(timer) = &self.timer {
            let remaining = until.map(|until| until.saturating_sub(monotonic_clock::now()));
            let slack = remaining.map_or(Duration::ZERO, super::tolerance);
            let backstop = until.map(|until| until.saturating_add(slack));
            if super::set_timer(timer, backstop, rustix::time::TimerfdTimerFlags::ABSTIME).is_ok() {
                drop(guard);
                super::wait(timer, remaining, slack);
                return self.lock();
            }
        }
        match until {
            Some(until) => {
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

fn align(deadline: Duration) -> Duration {
    let step = GRID.as_nanos();
    let remainder = deadline.as_nanos() % step;
    if remainder == 0 {
        return deadline;
    }
    deadline.saturating_add(Duration::from_nanos((step - remainder) as u64))
}
