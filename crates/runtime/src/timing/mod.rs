mod deadline_timer;
mod sleep;
mod tick_scheduler;

use std::time::Duration;

pub use self::deadline_timer::DeadlineTimer;
pub use self::sleep::{Elapsed, sleep, sleep_until, timeout};
pub use self::tick_scheduler::{
    DeadlineRegistration, DeadlineSource, DeadlineToken, TickScheduler,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerPrecision {
    Prompt,
    Relaxed,
}

impl TimerPrecision {
    pub fn tolerance(self, remaining: Duration) -> Duration {
        let (lower, upper) = match self {
            Self::Prompt => (Duration::from_millis(1), Duration::from_millis(25)),
            Self::Relaxed => (Duration::from_millis(100), Duration::from_secs(2)),
        };
        (remaining / 10).clamp(lower, upper)
    }

    pub fn grid(self) -> Option<Duration> {
        match self {
            Self::Prompt => None,
            Self::Relaxed => Some(Duration::from_secs(1)),
        }
    }

    pub fn aligned(self, at: Duration) -> Duration {
        let Some(grid) = self.grid() else {
            return at;
        };
        let step = grid.as_nanos();
        let remainder = at.as_nanos() % step;
        if remainder == 0 {
            return at;
        }
        at.saturating_add(Duration::from_nanos((step - remainder) as u64))
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn boottime_timer(flags: rustix::time::TimerfdFlags) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::time::{TimerfdClockId, TimerfdFlags, timerfd_create};
    Ok(timerfd_create(
        TimerfdClockId::Boottime,
        flags | TimerfdFlags::CLOEXEC,
    )?)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn wait(
    timer: impl std::os::fd::AsFd,
    timeout: Option<std::time::Duration>,
    slack: std::time::Duration,
) {
    use rustix::event::{PollFd, PollFlags, poll};
    use rustix::time::Timespec;
    let slack = u64::try_from(slack.as_nanos())
        .ok()
        .and_then(std::num::NonZeroU64::new);
    let _ = rustix::thread::set_current_timer_slack(slack);
    let timeout = timeout.and_then(|timeout| Timespec::try_from(timeout).ok());
    let mut fds = [PollFd::new(&timer, PollFlags::IN)];
    if poll(&mut fds, timeout.as_ref()).is_ok_and(|ready| ready > 0) {
        let _ = rustix::io::read(&timer, &mut [0; 8]);
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn set_timer(
    timer: impl std::os::fd::AsFd,
    value: Option<std::time::Duration>,
    flags: rustix::time::TimerfdTimerFlags,
) -> std::io::Result<()> {
    use rustix::time::{Itimerspec, Timespec, timerfd_settime};
    use std::time::Duration;
    let it_value = match value {
        Some(value) => {
            Timespec::try_from(value.max(Duration::from_nanos(1))).map_err(std::io::Error::other)?
        }
        None => Timespec::default(),
    };
    let spec = Itimerspec {
        it_interval: Timespec::default(),
        it_value,
    };
    timerfd_settime(timer, flags, &spec)?;
    Ok(())
}
