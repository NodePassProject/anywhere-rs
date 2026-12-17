mod client;
mod configuration;
mod http11;
mod pool;

pub(super) use client::RfcClient;
pub use configuration::{RfcConfiguration, basic_credentials};
pub(super) use pool::Pool;

use crate::{AnywhereError, Error, ProxyError, Wire};

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::Rfc, reason).into()
}
