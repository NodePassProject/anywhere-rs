use std::fmt;

pub use anywhere_tls::{EchError, RealityError, TlsError, TlsRecordError};

use super::log_scope::LogScope;

pub const EPIPE: i32 = 32;
pub const ECONNRESET: i32 = if cfg!(any(target_os = "linux", target_os = "android")) {
    104
} else {
    54
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnywhereError {
    Dns(DnsError),
    Proxy(Wire, ProxyError),
    Quic(QuicError),
    Routing(RoutingError),
    Transport(TransportError),
    Tls(TlsError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DnsError {
    ResolutionFailed {
        host: Option<String>,
        detail: Option<String>,
    },
    NoAddresses {
        host: String,
    },
    MalformedResponse,
    TimedOut {
        host: String,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyError {
    InvalidConfiguration {
        detail: String,
    },
    NotReady,
    HandshakeFailed {
        detail: String,
    },
    AuthenticationRequired,
    AuthenticationRejected {
        status: Option<i32>,
        detail: Option<String>,
    },
    TunnelRejected {
        detail: String,
    },
    ProtocolViolation {
        detail: String,
    },
    UpgradeFailed {
        detail: String,
    },
    RpcFailed {
        status: i32,
        method: String,
        message: Option<String>,
    },
    StreamClosed,
    ConnectionClosed {
        detail: Option<String>,
    },
    WebSocketClosed {
        code: u16,
        reason: String,
    },
    StreamReset {
        code: u32,
    },
    Goaway,
    StreamIdsExhausted,
    FlowRejected {
        code: u8,
    },
    OpenTimeout,
    Unsupported {
        feature: String,
    },
    DatagramTooLarge {
        max_frame: usize,
        header_size: usize,
    },
    PacketTooLarge,
    Cipher(CipherError),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CipherError {
    UnsupportedMethod(String),
    InvalidKey,
    EncryptionFailed,
    DecryptionFailed,
    StaleTimestamp,
    ReplayedSalt,
    MalformedHeader,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Wire {
    AnyTls,
    Direct,
    Grpc,
    Http11,
    Http2,
    Http3,
    HttpConnect,
    HttpUpgrade,
    Hysteria,
    Nowhere,
    Rfc,
    Shadowsocks,
    Socks5,
    Trojan,
    Vless,
    VlessEncryption,
    WebSocket,
    XHttp,
}

impl Wire {
    pub const fn raw_value(self) -> &'static str {
        match self {
            Self::AnyTls => "AnyTLS",
            Self::Direct => "Direct",
            Self::Grpc => "gRPC",
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
            Self::Http3 => "HTTP/3",
            Self::HttpConnect => "HTTP",
            Self::HttpUpgrade => "HTTPUpgrade",
            Self::Hysteria => "Hysteria",
            Self::Nowhere => "Nowhere",
            Self::Rfc => "RFC",
            Self::Shadowsocks => "Shadowsocks",
            Self::Socks5 => "SOCKS5",
            Self::Trojan => "Trojan",
            Self::Vless => "VLESS",
            Self::VlessEncryption => "VLESS Encryption",
            Self::WebSocket => "WebSocket",
            Self::XHttp => "XHTTP",
        }
    }
}

impl From<Wire> for LogScope {
    fn from(wire: Wire) -> Self {
        LogScope::named(wire.raw_value())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicError {
    ConnectionFailed { detail: String },
    HandshakeFailed { detail: String },
    StreamFailed { detail: String },
    StreamReset { application_code: u64 },
    StreamClosedWithError { application_code: u64 },
    DatagramTooLarge { limit: usize },
    DatagramQueueFull,
    TimedOut,
    Closed { graceful: bool },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RoutingError {
    RejectedByRule { host: String },
    Dropped,
    PayloadCorrupted(BinaryPayloadError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BinaryPayloadError {
    BadMagic,
    UnsupportedVersion,
    Truncated,
    Malformed,
}

impl BinaryPayloadError {
    pub const fn label(self) -> &'static str {
        match self {
            Self::BadMagic => "bad magic",
            Self::UnsupportedVersion => "unsupported version",
            Self::Truncated => "truncated",
            Self::Malformed => "malformed",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TransportError {
    Posix(TransportOperation, i32),
    NotConnected,
    ConnectionFailed {
        endpoint: Option<String>,
        detail: String,
    },
    TimedOut {
        operation: TransportOperation,
        endpoint: Option<String>,
        detail: Option<String>,
    },
    Terminated,
    WriteFailed {
        pending: usize,
        send_buffer: usize,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportOperation {
    Connect,
    Send,
    Receive,
    Close,
}

impl TransportOperation {
    const fn activity(self) -> &'static str {
        match self {
            Self::Connect => "connecting",
            Self::Send => "sending data",
            Self::Receive => "waiting for data",
            Self::Close => "closing",
        }
    }

    const fn preposition(self) -> &'static str {
        match self {
            Self::Connect | Self::Send => "to",
            Self::Receive => "from",
            Self::Close => "with",
        }
    }
}

impl AnywhereError {
    pub fn concise_description(&self) -> String {
        match self {
            Self::Dns(failure) => failure.failure_description(),
            Self::Proxy(_, failure) => failure.failure_description(),
            Self::Quic(failure) => failure.failure_description(),
            Self::Routing(failure) => failure.failure_description(),
            Self::Transport(failure) => failure.failure_description(),
            Self::Tls(failure) => failure.failure_description(),
        }
    }

    pub fn scope(&self) -> LogScope {
        match self {
            Self::Dns(_) => LogScope::DNS,
            Self::Proxy(wire, _) => LogScope::from(*wire),
            Self::Quic(_) => LogScope::QUIC,
            Self::Routing(_) => LogScope::ROUTING,
            Self::Transport(_) => LogScope::TRANSPORT,
            Self::Tls(_) => LogScope::TLS,
        }
    }

    pub fn posix_message(code: i32) -> String {
        let described = std::io::Error::from_raw_os_error(code).to_string();
        let message = described
            .rfind(" (os error")
            .map_or(described.as_str(), |end| &described[..end]);
        let mut characters = message.chars();
        match characters.next() {
            Some(first) => first.to_lowercase().chain(characters).collect(),
            None => String::new(),
        }
    }

    fn qualifier(parts: &[Option<String>]) -> String {
        let present: Vec<&str> = parts.iter().flatten().map(String::as_str).collect();
        if present.is_empty() {
            String::new()
        } else {
            format!(" ({})", present.join(", "))
        }
    }
}

impl fmt::Display for AnywhereError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}: {}",
            self.scope(),
            self.concise_description()
        )
    }
}

impl std::error::Error for AnywhereError {}

impl DnsError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::ResolutionFailed { host, detail } => {
                let mut description = String::from("resolution failed");
                if let Some(host) = host {
                    description.push_str(&format!(" for {host}"));
                }
                if let Some(detail) = detail {
                    description.push_str(&format!(" ({detail})"));
                }
                description
            }
            Self::NoAddresses { host } => format!("no addresses found for {host}"),
            Self::MalformedResponse => "server returned a malformed response".into(),
            Self::TimedOut { host } => format!("resolution timed out for {host}"),
        }
    }
}

impl TransportError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::Posix(operation, errno) => format!(
                "{} while {}",
                AnywhereError::posix_message(*errno),
                operation.activity()
            ),
            Self::NotConnected => "connection is not open".into(),
            Self::ConnectionFailed { endpoint, detail } => match endpoint {
                Some(endpoint) => format!("{detail} ({endpoint})"),
                None => detail.clone(),
            },
            Self::TimedOut {
                operation,
                endpoint,
                detail,
            } => {
                let mut description = format!("timed out {}", operation.activity());
                if let Some(endpoint) = endpoint {
                    description.push_str(&format!(" {} {endpoint}", operation.preposition()));
                }
                if let Some(detail) = detail {
                    description.push_str(&format!(" ({detail})"));
                }
                description
            }
            Self::Terminated => "transport terminated".into(),
            Self::WriteFailed {
                pending,
                send_buffer,
            } => format!(
                "downlink write failed ({pending} bytes pending, send buffer {send_buffer} bytes)"
            ),
        }
    }
}

impl QuicError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::ConnectionFailed { detail } | Self::HandshakeFailed { detail } => detail.clone(),
            Self::StreamFailed { detail } => format!("stream failed ({detail})"),
            Self::StreamReset { application_code } => {
                format!("stream reset by peer (application code {application_code})")
            }
            Self::StreamClosedWithError { application_code } => {
                format!("stream closed with an error (application code {application_code})")
            }
            Self::DatagramTooLarge { limit } => format!("datagram exceeds {limit} bytes"),
            Self::DatagramQueueFull => "datagram send queue is full".into(),
            Self::TimedOut => "connection timed out".into(),
            Self::Closed { graceful: true } => "connection closed".into(),
            Self::Closed { graceful: false } => "connection closed unexpectedly".into(),
        }
    }
}

impl ProxyError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::InvalidConfiguration { detail }
            | Self::HandshakeFailed { detail }
            | Self::ProtocolViolation { detail }
            | Self::UpgradeFailed { detail } => detail.clone(),
            Self::NotReady => "connection is not ready".into(),
            Self::AuthenticationRequired => "server requires authentication".into(),
            Self::AuthenticationRejected { status, detail } => format!(
                "authentication rejected{}",
                AnywhereError::qualifier(&[
                    status.map(|status| format!("status {status}")),
                    detail.clone()
                ])
            ),
            Self::TunnelRejected { detail } => format!("tunnel rejected ({detail})"),
            Self::RpcFailed {
                status,
                method,
                message,
            } => format!(
                "RPC {method} failed{}",
                AnywhereError::qualifier(&[Some(format!("status {status}")), message.clone()])
            ),
            Self::StreamClosed => "stream closed".into(),
            Self::ConnectionClosed { detail } => {
                detail.clone().unwrap_or_else(|| "connection closed".into())
            }
            Self::WebSocketClosed { code, reason } => format!(
                "closed by peer{}",
                AnywhereError::qualifier(&[
                    Some(format!("code {code}")),
                    (!reason.is_empty()).then(|| reason.clone())
                ])
            ),
            Self::StreamReset { code } => format!("stream reset (code {code})"),
            Self::Goaway => "server is closing the connection (GOAWAY)".into(),
            Self::StreamIdsExhausted => "stream IDs exhausted".into(),
            Self::FlowRejected { code } => {
                let label = match code {
                    1 => Some("invalid request"),
                    2 => Some("flow limit reached"),
                    3 => Some("destination unreachable"),
                    4 => Some("internal error"),
                    _ => None,
                };
                format!(
                    "server rejected the flow{}",
                    AnywhereError::qualifier(&[
                        label.map(str::to_owned),
                        Some(format!("code {code}"))
                    ])
                )
            }
            Self::OpenTimeout => "timed out opening a stream".into(),
            Self::Unsupported { feature } => format!("{feature} is not supported"),
            Self::DatagramTooLarge {
                max_frame,
                header_size,
            } => format!(
                "destination too large for datagram (max frame {max_frame}, header {header_size})"
            ),
            Self::PacketTooLarge => "packet exceeds datagram size limit".into(),
            Self::Cipher(failure) => failure.failure_description(),
        }
    }
}

impl CipherError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::UnsupportedMethod(name) => format!("unsupported cipher method {name}"),
            Self::InvalidKey => "invalid key material".into(),
            Self::EncryptionFailed => "encryption failed".into(),
            Self::DecryptionFailed => "decryption failed".into(),
            Self::StaleTimestamp => "stale timestamp (possible replay)".into(),
            Self::ReplayedSalt => "repeated request salt (possible replay)".into(),
            Self::MalformedHeader => "malformed cipher header".into(),
        }
    }
}

impl RoutingError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::RejectedByRule { host } => format!("{host} rejected by routing rule"),
            Self::Dropped => "dropped by routing policy".into(),
            Self::PayloadCorrupted(issue) => {
                format!("routing payload corrupted ({})", issue.label())
            }
        }
    }
}

impl AnywhereError {
    pub fn is_peer_close(&self) -> bool {
        matches!(
            self,
            Self::Transport(TransportError::Posix(_, EPIPE | ECONNRESET))
                | Self::Quic(QuicError::Closed { graceful: true })
                | Self::Proxy(
                    _,
                    ProxyError::StreamClosed
                        | ProxyError::ConnectionClosed { .. }
                        | ProxyError::Goaway
                        | ProxyError::WebSocketClosed { code: 1000, .. }
                )
        )
    }

    pub fn posix_errno(&self) -> Option<i32> {
        match self {
            Self::Transport(TransportError::Posix(_, errno)) => Some(*errno),
            _ => None,
        }
    }

    pub fn is_logged(&self) -> bool {
        !matches!(
            self,
            Self::Transport(TransportError::Posix(_, EPIPE) | TransportError::Terminated)
                | Self::Quic(QuicError::Closed { graceful: true })
                | Self::Routing(RoutingError::Dropped | RoutingError::RejectedByRule { .. })
                | Self::Tls(TlsError::HelloRetryRequest)
        )
    }

    pub fn is_termination(&self) -> bool {
        matches!(self, Self::Transport(TransportError::Terminated))
    }

    pub fn is_signal(&self) -> bool {
        !self.is_logged() && !self.is_peer_close()
    }
}
