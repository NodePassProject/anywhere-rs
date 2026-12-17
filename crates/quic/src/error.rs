use std::{borrow::Cow, error::Error as StdError, fmt, sync::Arc};

use crate::packet::FrameType;

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct TransportErrorCode(pub u64);

impl TransportErrorCode {
    pub const NO_ERROR: Self = Self(0x00);
    pub const INTERNAL_ERROR: Self = Self(0x01);
    pub const CONNECTION_REFUSED: Self = Self(0x02);
    pub const FLOW_CONTROL_ERROR: Self = Self(0x03);
    pub const STREAM_LIMIT_ERROR: Self = Self(0x04);
    pub const STREAM_STATE_ERROR: Self = Self(0x05);
    pub const FINAL_SIZE_ERROR: Self = Self(0x06);
    pub const FRAME_ENCODING_ERROR: Self = Self(0x07);
    pub const TRANSPORT_PARAMETER_ERROR: Self = Self(0x08);
    pub const CONNECTION_ID_LIMIT_ERROR: Self = Self(0x09);
    pub const PROTOCOL_VIOLATION: Self = Self(0x0A);
    pub const INVALID_TOKEN: Self = Self(0x0B);
    pub const APPLICATION_ERROR: Self = Self(0x0C);
    pub const CRYPTO_BUFFER_EXCEEDED: Self = Self(0x0D);
    pub const KEY_UPDATE_ERROR: Self = Self(0x0E);
    pub const AEAD_LIMIT_REACHED: Self = Self(0x0F);
    pub const NO_VIABLE_PATH: Self = Self(0x10);

    pub const fn crypto(alert: TlsAlert) -> Self {
        Self(0x100 | alert.0 as u64)
    }

    pub const fn tls_alert(self) -> Option<TlsAlert> {
        if self.0 >= 0x100 && self.0 <= 0x1FF {
            Some(TlsAlert(self.0 as u8))
        } else {
            None
        }
    }

    const fn name(self) -> Option<&'static str> {
        Some(match self {
            Self::NO_ERROR => "NO_ERROR",
            Self::INTERNAL_ERROR => "INTERNAL_ERROR",
            Self::CONNECTION_REFUSED => "CONNECTION_REFUSED",
            Self::FLOW_CONTROL_ERROR => "FLOW_CONTROL_ERROR",
            Self::STREAM_LIMIT_ERROR => "STREAM_LIMIT_ERROR",
            Self::STREAM_STATE_ERROR => "STREAM_STATE_ERROR",
            Self::FINAL_SIZE_ERROR => "FINAL_SIZE_ERROR",
            Self::FRAME_ENCODING_ERROR => "FRAME_ENCODING_ERROR",
            Self::TRANSPORT_PARAMETER_ERROR => "TRANSPORT_PARAMETER_ERROR",
            Self::CONNECTION_ID_LIMIT_ERROR => "CONNECTION_ID_LIMIT_ERROR",
            Self::PROTOCOL_VIOLATION => "PROTOCOL_VIOLATION",
            Self::INVALID_TOKEN => "INVALID_TOKEN",
            Self::APPLICATION_ERROR => "APPLICATION_ERROR",
            Self::CRYPTO_BUFFER_EXCEEDED => "CRYPTO_BUFFER_EXCEEDED",
            Self::KEY_UPDATE_ERROR => "KEY_UPDATE_ERROR",
            Self::AEAD_LIMIT_REACHED => "AEAD_LIMIT_REACHED",
            Self::NO_VIABLE_PATH => "NO_VIABLE_PATH",
            _ => return None,
        })
    }
}

impl fmt::Display for TransportErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(name) = self.name() {
            formatter.write_str(name)
        } else if let Some(alert) = self.tls_alert() {
            write!(formatter, "CRYPTO_ERROR({})", alert.0)
        } else {
            write!(formatter, "{:#x}", self.0)
        }
    }
}

impl fmt::Debug for TransportErrorCode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "TransportErrorCode({self})")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TlsAlert(pub u8);

impl TlsAlert {
    pub const UNEXPECTED_MESSAGE: Self = Self(10);
    pub const HANDSHAKE_FAILURE: Self = Self(40);
    pub const BAD_CERTIFICATE: Self = Self(42);
    pub const ILLEGAL_PARAMETER: Self = Self(47);
    pub const DECODE_ERROR: Self = Self(50);
    pub const INTERNAL_ERROR: Self = Self(80);
    pub const MISSING_EXTENSION: Self = Self(109);
    pub const NO_APPLICATION_PROTOCOL: Self = Self(120);
}

#[derive(Clone, Debug)]
pub struct TlsError {
    alert: TlsAlert,
    source: Option<Arc<dyn StdError + Send + Sync>>,
}

impl TlsError {
    pub fn new(alert: TlsAlert, source: impl Into<Box<dyn StdError + Send + Sync>>) -> Self {
        Self {
            alert,
            source: Some(Arc::from(source.into())),
        }
    }

    pub fn alert(&self) -> TlsAlert {
        self.alert
    }
}

impl From<TlsAlert> for TlsError {
    fn from(alert: TlsAlert) -> Self {
        Self {
            alert,
            source: None,
        }
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.source {
            Some(source) => write!(formatter, "TLS alert {}: {source}", self.alert.0),
            None => write!(formatter, "TLS alert {}", self.alert.0),
        }
    }
}

impl StdError for TlsError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn StdError + 'static))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Error {
    InvalidState,
    ExporterUnavailable,
    InvalidArgument,
    StreamNotFound,
    StreamSendClosed,
    StreamIdBlocked,
    ConnectionIdBlocked,
    SendBufferFull,
    DatagramUnsupported,
    DatagramTooLarge,
    MigrationDisabled,
    PathUnchanged,
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::InvalidState => "the connection is not in a state that allows this",
            Self::ExporterUnavailable => "the TLS provider does not export keying material",
            Self::InvalidArgument => "invalid argument",
            Self::StreamNotFound => "no such stream",
            Self::StreamSendClosed => "the sending side of the stream is closed",
            Self::StreamIdBlocked => "the peer's stream limit is reached",
            Self::ConnectionIdBlocked => "no unused destination connection ID is available",
            Self::SendBufferFull => "the send buffer is full",
            Self::DatagramUnsupported => "the peer does not accept datagrams",
            Self::DatagramTooLarge => "the datagram exceeds the peer's limit or the path MTU",
            Self::MigrationDisabled => "the peer disabled active migration",
            Self::PathUnchanged => "the local address is unchanged",
        })
    }
}

impl StdError for Error {}

#[derive(Clone, Debug)]
pub enum CloseReason {
    PeerTransportError {
        code: TransportErrorCode,
        frame_type: u64,
        reason: String,
    },
    PeerApplicationError {
        code: u64,
        reason: String,
    },
    LocalTransportError {
        code: TransportErrorCode,
        reason: String,
    },
    LocalApplicationError {
        code: u64,
        reason: String,
    },
    Tls(TlsError),
    IdleTimeout,
    HandshakeTimeout,
    StatelessReset,
    VersionNegotiation {
        offered_versions: Vec<u32>,
    },
    PacketNumberExhausted,
}

impl CloseReason {
    pub fn is_peer_initiated(&self) -> bool {
        matches!(
            self,
            Self::PeerTransportError { .. }
                | Self::PeerApplicationError { .. }
                | Self::StatelessReset
                | Self::VersionNegotiation { .. }
        )
    }
}

impl fmt::Display for CloseReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PeerTransportError { code, reason, .. } => {
                write!(formatter, "closed by peer: {code} {reason}")
            }
            Self::PeerApplicationError { code, reason } => {
                write!(formatter, "closed by peer application: {code:#x} {reason}")
            }
            Self::LocalTransportError { code, reason } => {
                write!(formatter, "closed locally: {code} {reason}")
            }
            Self::LocalApplicationError { code, reason } => {
                write!(formatter, "closed by application: {code:#x} {reason}")
            }
            Self::Tls(error) => error.fmt(formatter),
            Self::IdleTimeout => formatter.write_str("idle timeout"),
            Self::HandshakeTimeout => formatter.write_str("handshake timeout"),
            Self::StatelessReset => formatter.write_str("stateless reset"),
            Self::VersionNegotiation { offered_versions } => {
                write!(
                    formatter,
                    "version negotiation, peer offers {offered_versions:x?}"
                )
            }
            Self::PacketNumberExhausted => formatter.write_str("packet numbers exhausted"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct TransportError {
    pub(crate) code: TransportErrorCode,
    pub(crate) frame_type: Option<FrameType>,
    pub(crate) reason: Cow<'static, str>,
    pub(crate) tls: Option<TlsError>,
}

impl TransportError {
    pub(crate) fn new(code: TransportErrorCode, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            code,
            frame_type: None,
            reason: reason.into(),
            tls: None,
        }
    }

    pub(crate) fn in_frame(
        code: TransportErrorCode,
        frame_type: FrameType,
        reason: impl Into<Cow<'static, str>>,
    ) -> Self {
        Self {
            frame_type: Some(frame_type),
            ..Self::new(code, reason)
        }
    }

    pub(crate) fn tls(error: TlsError) -> Self {
        Self {
            code: TransportErrorCode::crypto(error.alert()),
            frame_type: None,
            reason: error.to_string().into(),
            tls: Some(error),
        }
    }
}
