use std::future::Future;
use std::time::Duration;

use crate::{AnywhereError, Error, Result, TlsError};

pub fn is_permanent(error: &Error) -> bool {
    matches!(
        error.root(),
        AnywhereError::Tls(TlsError::CertificateValidationFailed { .. })
    )
}

pub async fn retry_with_fast_stop<T, F, Fut>(
    max_attempts: u32,
    base_delay: Duration,
    mut operation: F,
) -> Result<T>
where
    F: FnMut(u32) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut attempt = 0;
    loop {
        if attempt > 0 {
            tokio::time::sleep(base_delay * attempt).await;
        }
        match operation(attempt).await {
            Ok(value) => return Ok(value),
            Err(error) if is_permanent(&error) || attempt + 1 >= max_attempts => {
                return Err(error);
            }
            Err(_) => attempt += 1,
        }
    }
}
