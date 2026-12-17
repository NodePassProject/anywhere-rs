mod codec;
mod configuration;
mod transport;

pub use configuration::GrpcConfiguration;
pub use transport::connect;

use crate::{AnywhereError, Error, ProxyError, Wire};

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::Grpc, reason).into()
}

fn invalid(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}
