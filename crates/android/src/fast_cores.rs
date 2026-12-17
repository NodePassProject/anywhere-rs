#[cfg(any(target_os = "android", target_os = "linux"))]
use std::fs;
#[cfg(any(target_os = "android", target_os = "linux"))]
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};

#[cfg(any(target_os = "android", target_os = "linux"))]
const MAX_CPUS: usize = 1024;

static ENABLED: AtomicBool = AtomicBool::new(true);

#[cfg(any(target_os = "android", target_os = "linux"))]
pub(crate) fn fast_cpus(root: &Path) -> Option<(usize, Vec<usize>)> {
    let count = fs::read_dir(root)
        .ok()?
        .filter_map(Result::ok)
        .filter(|entry| {
            entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("cpu"))
                .is_some_and(|index| !index.is_empty() && index.bytes().all(|b| b.is_ascii_digit()))
        })
        .count();
    if count == 0 || count > MAX_CPUS {
        return None;
    }
    let read = |path: &Path| -> Option<u64> { fs::read_to_string(path).ok()?.trim().parse().ok() };
    let capacities = (0..count)
        .map(|cpu| {
            let directory = root.join(format!("cpu{cpu}"));
            read(&directory.join("cpu_capacity"))
                .or_else(|| read(&directory.join("cpufreq/cpuinfo_max_freq")))
        })
        .collect::<Option<Vec<_>>>()?;
    let lowest = *capacities.iter().min()?;
    let fast: Vec<usize> = capacities
        .iter()
        .enumerate()
        .filter(|(_, capacity)| **capacity > lowest)
        .map(|(cpu, _)| cpu)
        .collect();
    (!fast.is_empty()).then_some((count, fast))
}

pub(crate) fn set_enabled(enabled: bool) {
    ENABLED.store(enabled, Relaxed);
    if !enabled {
        imp::release();
    }
}

pub(crate) fn enroll() {
    imp::enroll();
}

pub(crate) fn withdraw() {
    imp::withdraw();
}

pub(crate) fn note_behind() {
    if ENABLED.load(Relaxed) {
        imp::boost();
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
mod imp {
    use std::collections::HashSet;
    use std::path::Path;
    use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};
    use std::thread;
    use std::time::{Duration, Instant};

    use rustix::io::Errno;
    use rustix::thread::{CpuSet, Pid, gettid, sched_setaffinity};

    const HOLD: Duration = Duration::from_millis(250);

    struct Cores {
        all: CpuSet,
        fast: CpuSet,
        state: Mutex<State>,
    }

    struct State {
        threads: HashSet<Pid>,
        boosted: bool,
        behind_at: Instant,
    }

    fn cores() -> Option<&'static Cores> {
        static CORES: OnceLock<Option<Cores>> = OnceLock::new();
        CORES
            .get_or_init(|| {
                let (count, fast_cpus) = super::fast_cpus(Path::new("/sys/devices/system/cpu"))?;
                let mut all = CpuSet::new();
                let mut fast = CpuSet::new();
                for cpu in 0..count.min(CpuSet::MAX_CPU) {
                    all.set(cpu);
                }
                for cpu in fast_cpus.into_iter().filter(|cpu| *cpu < CpuSet::MAX_CPU) {
                    fast.set(cpu);
                }
                Some(Cores {
                    all,
                    fast,
                    state: Mutex::new(State {
                        threads: HashSet::new(),
                        boosted: false,
                        behind_at: Instant::now(),
                    }),
                })
            })
            .as_ref()
    }

    impl Cores {
        fn lock(&self) -> MutexGuard<'_, State> {
            self.state.lock().unwrap_or_else(PoisonError::into_inner)
        }
    }

    fn apply(state: &mut State, set: &CpuSet) {
        state
            .threads
            .retain(|tid| sched_setaffinity(Some(*tid), set) != Err(Errno::SRCH));
    }

    pub(super) fn enroll() {
        let Some(cores) = cores() else { return };
        let tid = gettid();
        let mut state = cores.lock();
        state.threads.insert(tid);
        if state.boosted {
            let _ = sched_setaffinity(Some(tid), &cores.fast);
        }
    }

    pub(super) fn withdraw() {
        let Some(cores) = cores() else { return };
        cores.lock().threads.remove(&gettid());
    }

    pub(super) fn release() {
        let Some(cores) = cores() else { return };
        let mut state = cores.lock();
        if state.boosted {
            apply(&mut state, &cores.all);
            state.boosted = false;
        }
    }

    pub(super) fn boost() {
        let Some(cores) = cores() else { return };
        let mut state = cores.lock();
        state.behind_at = Instant::now();
        if state.boosted {
            return;
        }
        state.boosted = true;
        apply(&mut state, &cores.fast);
        drop(state);
        let spawned = thread::Builder::new()
            .name("anywhere-cores".into())
            .spawn(move || {
                loop {
                    thread::sleep(HOLD);
                    let mut state = cores.lock();
                    if !state.boosted {
                        return;
                    }
                    if state.behind_at.elapsed() >= HOLD {
                        apply(&mut state, &cores.all);
                        state.boosted = false;
                        return;
                    }
                }
            });
        if spawned.is_err() {
            release();
        }
    }
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
mod imp {
    pub(super) fn enroll() {}

    pub(super) fn withdraw() {}

    pub(super) fn release() {}

    pub(super) fn boost() {}
}
