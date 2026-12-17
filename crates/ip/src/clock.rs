use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use crate::tcp::tuning::{COARSE_TIMER_GRANULARITY, COARSE_TIMER_THRESHOLD};

pub(crate) struct TickClock {
    source: Box<dyn Fn() -> Duration + Send + Sync>,
}

impl TickClock {
    pub(crate) const INTERVAL: Duration = Duration::from_millis(200);

    pub(crate) fn new(source: impl Fn() -> Duration + Send + Sync + 'static) -> Self {
        Self {
            source: Box::new(source),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn continuous() -> Self {
        use rustix::time::{ClockId, clock_gettime};
        Self::new(|| {
            let stamp = clock_gettime(ClockId::Boottime);
            Duration::new(stamp.tv_sec as u64, stamp.tv_nsec as u32)
        })
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn continuous() -> Self {
        let origin = std::time::Instant::now();
        Self::new(move || origin.elapsed())
    }

    pub(crate) fn elapsed(&self) -> Duration {
        (self.source)()
    }

    pub(crate) fn now(&self) -> u32 {
        Self::ticks(self.elapsed()) as u32
    }

    pub(crate) fn until(&self, tick: u32) -> Duration {
        let elapsed = self.elapsed();
        let current = Self::ticks(elapsed);
        let offset = i64::from(tick.wrapping_sub(current as u32) as i32);
        let target = current.saturating_add_signed(offset);
        Duration::from_millis(target.saturating_mul(Self::interval_millis()))
            .saturating_sub(elapsed)
    }

    pub(crate) fn align(start: u32, interval: u32) -> u32 {
        let deadline = start.wrapping_add(interval);
        if interval < COARSE_TIMER_THRESHOLD {
            return deadline;
        }
        deadline.wrapping_add(COARSE_TIMER_GRANULARITY - 1) / COARSE_TIMER_GRANULARITY
            * COARSE_TIMER_GRANULARITY
    }

    fn ticks(elapsed: Duration) -> u64 {
        (elapsed.as_millis() / u128::from(Self::interval_millis())) as u64
    }

    const fn interval_millis() -> u64 {
        Self::INTERVAL.as_millis() as u64
    }
}

pub(crate) struct Alarm {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    timer: Option<std::os::fd::OwnedFd>,
    condvar: Condvar,
}

impl Alarm {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            timer: rustix::time::timerfd_create(
                rustix::time::TimerfdClockId::Boottime,
                rustix::time::TimerfdFlags::CLOEXEC,
            )
            .ok(),
            condvar: Condvar::new(),
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) fn wait<'a, T>(
        &self,
        mutex: &'a Mutex<T>,
        guard: MutexGuard<'a, T>,
        timeout: Option<Duration>,
        slack: Duration,
    ) -> MutexGuard<'a, T> {
        use rustix::event::{PollFd, PollFlags, poll};
        if let Some(timer) = &self.timer
            && arm(timer, timeout.map(|timeout| timeout.saturating_add(slack))).is_ok()
        {
            drop(guard);
            let slack = u64::try_from(slack.as_nanos())
                .ok()
                .and_then(std::num::NonZeroU64::new);
            let _ = rustix::thread::set_current_timer_slack(slack);
            let timeout =
                timeout.and_then(|timeout| rustix::time::Timespec::try_from(timeout).ok());
            let mut fds = [PollFd::new(timer, PollFlags::IN)];
            if poll(&mut fds, timeout.as_ref()).is_ok_and(|ready| ready > 0) {
                let _ = rustix::io::read(timer, &mut [0; 8]);
            }
            return mutex.lock().unwrap_or_else(PoisonError::into_inner);
        }
        self.park(guard, timeout)
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub(crate) fn wait<'a, T>(
        &self,
        _: &'a Mutex<T>,
        guard: MutexGuard<'a, T>,
        timeout: Option<Duration>,
        _: Duration,
    ) -> MutexGuard<'a, T> {
        self.park(guard, timeout)
    }

    pub(crate) fn wake(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Some(timer) = &self.timer {
            let _ = arm(timer, Some(Duration::ZERO));
        }
        self.condvar.notify_all();
    }

    fn park<'a, T>(
        &self,
        guard: MutexGuard<'a, T>,
        timeout: Option<Duration>,
    ) -> MutexGuard<'a, T> {
        match timeout {
            Some(timeout) => {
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
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn arm(timer: &std::os::fd::OwnedFd, timeout: Option<Duration>) -> rustix::io::Result<()> {
    use rustix::time::{Itimerspec, TimerfdTimerFlags, Timespec, timerfd_settime};
    let it_value = match timeout {
        Some(timeout) => Timespec::try_from(timeout.max(Duration::from_nanos(1)))
            .map_err(|_| rustix::io::Errno::INVAL)?,
        None => Timespec::default(),
    };
    let spec = Itimerspec {
        it_interval: Timespec::default(),
        it_value,
    };
    timerfd_settime(timer, TimerfdTimerFlags::empty(), &spec).map(drop)
}
