use std::{
    ops::{Add, Sub},
    sync::OnceLock,
    time::Duration,
};

pub(crate) type Nanos = u64;

pub(crate) const NEVER: Nanos = u64::MAX;
pub(crate) const MICROSECOND: Nanos = 1_000;
pub(crate) const MILLISECOND: Nanos = 1_000_000;
pub(crate) const SECOND: Nanos = 1_000_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Instant(Nanos);

impl Instant {
    pub const fn from_nanos(nanos: u64) -> Self {
        Self(nanos)
    }

    pub const fn as_nanos(self) -> u64 {
        self.0
    }

    pub fn now() -> Self {
        static ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
        Self(duration_nanos(
            ORIGIN.get_or_init(std::time::Instant::now).elapsed(),
        ))
    }

    pub fn duration_since(self, earlier: Self) -> Duration {
        Duration::from_nanos(self.0.saturating_sub(earlier.0))
    }
}

impl Add<Duration> for Instant {
    type Output = Self;

    fn add(self, duration: Duration) -> Self {
        Self(self.0.saturating_add(duration_nanos(duration)))
    }
}

impl Sub<Duration> for Instant {
    type Output = Self;

    fn sub(self, duration: Duration) -> Self {
        Self(self.0.saturating_sub(duration_nanos(duration)))
    }
}

pub(crate) fn duration_nanos(duration: Duration) -> Nanos {
    u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX)
}

pub(crate) fn elapsed(base: Nanos, duration: Nanos, now: Nanos) -> bool {
    base != NEVER && base.saturating_add(duration) <= now
}

pub(crate) fn not_elapsed(base: Nanos, duration: Nanos, now: Nanos) -> bool {
    base != NEVER && base.saturating_add(duration) > now
}

pub(crate) fn deadline(nanos: Nanos) -> Option<Instant> {
    (nanos != NEVER).then_some(Instant(nanos))
}
