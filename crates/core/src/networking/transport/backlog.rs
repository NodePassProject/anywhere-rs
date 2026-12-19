use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, OnceLock, PoisonError, RwLock};
use std::time::{Duration, Instant};

const SIGNAL_INTERVAL: Duration = Duration::from_millis(5);

type Hook = Arc<dyn Fn() + Send + Sync>;

static HOOK: RwLock<Option<Hook>> = RwLock::new(None);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static SIGNALLED_AT: AtomicU64 = AtomicU64::new(0);

fn elapsed_nanos() -> u64 {
    static START: OnceLock<Instant> = OnceLock::new();
    let elapsed = START.get_or_init(Instant::now).elapsed();
    u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX).max(1)
}

pub fn set_backlog_hook(hook: Option<Hook>) {
    let mut installed = HOOK.write().unwrap_or_else(PoisonError::into_inner);
    INSTALLED.store(hook.is_some(), Relaxed);
    *installed = hook;
}

fn claim(signalled_at: &AtomicU64, now: u64) -> bool {
    let last = signalled_at.load(Relaxed);
    let interval = u64::try_from(SIGNAL_INTERVAL.as_nanos()).unwrap_or(u64::MAX);
    if last != 0 && now.saturating_sub(last) < interval {
        return false;
    }
    signalled_at
        .compare_exchange(last, now, Relaxed, Relaxed)
        .is_ok()
}

pub fn note_backlog() {
    // Called for every full batch read from a busy device or socket: without a
    // hook there is nothing to signal, so skip reading the clock.
    if !INSTALLED.load(Relaxed) || !claim(&SIGNALLED_AT, elapsed_nanos()) {
        return;
    }
    let hook = HOOK.read().unwrap_or_else(PoisonError::into_inner).clone();
    if let Some(hook) = hook {
        hook();
    }
}
