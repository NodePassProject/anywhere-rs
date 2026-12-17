use std::{error::Error, fmt, io};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ConnectionError {
    Reset,
    Aborted,
    Closed,
}

impl fmt::Display for ConnectionError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Reset => "connection reset by peer",
            Self::Aborted => "connection aborted",
            Self::Closed => "connection closed",
        })
    }
}

impl Error for ConnectionError {}

impl From<ConnectionError> for io::Error {
    fn from(error: ConnectionError) -> Self {
        let kind = match error {
            ConnectionError::Reset => io::ErrorKind::ConnectionReset,
            ConnectionError::Aborted => io::ErrorKind::ConnectionAborted,
            ConnectionError::Closed => io::ErrorKind::NotConnected,
        };
        Self::new(kind, error)
    }
}
