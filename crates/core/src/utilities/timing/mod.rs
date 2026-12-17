mod deadline_timer;
mod tick_scheduler;

pub(crate) use self::deadline_timer::DeadlineTimer;
pub use self::tick_scheduler::{DeadlineRegistration, DeadlineSource, TickScheduler};

#[cfg(any(target_os = "android", target_os = "linux"))]
fn boottime_timer(flags: rustix::time::TimerfdFlags) -> std::io::Result<std::os::fd::OwnedFd> {
    use rustix::time::{TimerfdClockId, TimerfdFlags, timerfd_create};
    Ok(timerfd_create(
        TimerfdClockId::Boottime,
        flags | TimerfdFlags::CLOEXEC,
    )?)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn tolerance(remaining: std::time::Duration) -> std::time::Duration {
    use std::time::Duration;
    (remaining / 10).clamp(Duration::from_millis(100), Duration::from_secs(2))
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
