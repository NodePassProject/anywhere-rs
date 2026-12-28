use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use tokio::sync::Notify;

use crate::monotonic_clock;

const DISARMED: u64 = u64::MAX;

#[derive(Debug)]
pub struct DeadlineTimer {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    timer: Option<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>>,
    armed: AtomicU64,
    changed: Notify,
}

impl Default for DeadlineTimer {
    fn default() -> Self {
        Self::new()
    }
}

impl DeadlineTimer {
    pub fn new() -> Self {
        Self {
            #[cfg(any(target_os = "android", target_os = "linux"))]
            timer: register().ok(),
            armed: AtomicU64::new(DISARMED),
            changed: Notify::new(),
        }
    }

    pub fn arm(&self, at: Duration) {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if let Some(timer) = &self.timer
            && super::set_timer(
                timer.get_ref(),
                Some(at),
                rustix::time::TimerfdTimerFlags::ABSTIME,
            )
            .is_ok()
        {
            return;
        }
        let nanos = u64::try_from(at.as_nanos()).unwrap_or(DISARMED);
        self.armed.store(nanos, Ordering::Release);
        self.changed.notify_one();
    }

    pub async fn expired(&self) {
        #[cfg(any(target_os = "android", target_os = "linux"))]
        if let Some(timer) = &self.timer {
            tokio::select! {
                () = fired(timer) => {}
                () = self.slept() => {}
            }
            return;
        }
        self.slept().await;
    }

    async fn slept(&self) {
        loop {
            let changed = self.changed.notified();
            let armed = self.armed.load(Ordering::Acquire);
            if armed == DISARMED {
                changed.await;
                continue;
            }
            let remaining = Duration::from_nanos(armed).saturating_sub(monotonic_clock::now());
            if remaining.is_zero() {
                if self
                    .armed
                    .compare_exchange(armed, DISARMED, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    return;
                }
                continue;
            }
            tokio::select! {
                () = changed => {}
                () = tokio::time::sleep(remaining) => {}
            }
        }
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
#[allow(
    deprecated,
    reason = "Private OwnedFd remains fixed until the timer registration is dropped"
)]
fn register() -> std::io::Result<tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>> {
    use tokio::io::{Interest, unix::AsyncFd};
    let timer = super::boottime_timer(rustix::time::TimerfdFlags::NONBLOCK)?;
    AsyncFd::with_interest(timer, Interest::READABLE)
}

#[cfg(any(target_os = "android", target_os = "linux"))]
async fn fired(timer: &tokio::io::unix::AsyncFd<std::os::fd::OwnedFd>) {
    loop {
        let Ok(mut ready) = timer.readable().await else {
            return std::future::pending().await;
        };
        if ready
            .try_io(|timer| Ok(rustix::io::read(timer.get_ref(), &mut [0; 8])?))
            .is_ok()
        {
            return;
        }
    }
}
