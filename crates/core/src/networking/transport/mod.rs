mod backlog;
mod byte_transport;
mod cancellation;
mod datagram_transport;
mod dial;
mod metrics;
mod path_ledger;
mod tcp_transport;
mod udp_batch;
mod udp_transport;

pub use backlog::{note_backlog, set_backlog_hook};
pub use byte_transport::{AnyByteTransport, BoxFuture, ByteTransport};
pub use datagram_transport::DatagramTransport;
pub use dial::{DialResolution, Dialer, Platform, SystemPlatform};
pub use metrics::{
    ConnectionAttempt, ConnectionMetrics, ConnectionSnapshot, TrafficByteCounts, TrafficCounts,
    TrafficLedger, TrafficMeter,
};
pub use path_ledger::abandon_stranded;
pub use tcp_transport::TcpTransport;
pub use udp_transport::{UdpDiagnostics, UdpSourcePort, UdpTransport};

use std::io;

use crate::{AnywhereError, Error, TransportError, TransportOperation};

pub const CONNECT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(16);
pub const MAX_RECEIVE_LEN: usize = 128 * 1024;

fn posix(operation: TransportOperation, error: &io::Error) -> TransportError {
    TransportError::Posix(operation, error.raw_os_error().unwrap_or(0))
}

fn transport_error(failure: TransportError) -> Error {
    AnywhereError::Transport(failure).into()
}
