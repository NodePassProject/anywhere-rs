use std::time::Duration;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum LatencyResult {
    Testing,
    Success(u32),
    Insecure,
    Failed,
}

impl LatencyResult {
    pub const TIMEOUT: Duration = Duration::from_secs(1);

    pub fn measured(elapsed: Duration) -> Self {
        if elapsed < Self::TIMEOUT {
            Self::Success(elapsed.as_millis() as u32)
        } else {
            Self::Failed
        }
    }
}
