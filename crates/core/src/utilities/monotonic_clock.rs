use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn now() -> Duration {
    use rustix::time::{ClockId, clock_gettime};
    let stamp = clock_gettime(ClockId::Boottime);
    Duration::new(stamp.tv_sec as u64, stamp.tv_nsec as u32)
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub fn now() -> Duration {
    use std::sync::OnceLock;
    use std::time::Instant;
    static ORIGIN: OnceLock<Instant> = OnceLock::new();
    ORIGIN.get_or_init(Instant::now).elapsed()
}

pub fn nanoseconds() -> u64 {
    u64::try_from(now().as_nanos()).unwrap_or(u64::MAX)
}
