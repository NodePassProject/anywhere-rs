use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::Notify;

use super::{TickScheduler, TimerPrecision};
use crate::monotonic_clock::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Elapsed;

impl fmt::Display for Elapsed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("deadline has elapsed")
    }
}

impl std::error::Error for Elapsed {}

pub async fn sleep(duration: Duration, precision: TimerPrecision) {
    sleep_until(Instant::now() + duration, precision).await;
}

pub async fn sleep_until(deadline: Instant, precision: TimerPrecision) {
    let Some(scheduler) = TickScheduler::shared() else {
        tokio::time::sleep(deadline.duration_since(Instant::now())).await;
        return;
    };
    let fired = Arc::new(Notify::new());
    let signal = fired.clone();
    let _token = scheduler.schedule(deadline, precision, move || signal.notify_one());
    fired.notified().await;
}

pub async fn timeout<F: Future>(
    duration: Duration,
    precision: TimerPrecision,
    future: F,
) -> Result<F::Output, Elapsed> {
    tokio::select! {
        biased;
        output = future => Ok(output),
        () = sleep(duration, precision) => Err(Elapsed),
    }
}
