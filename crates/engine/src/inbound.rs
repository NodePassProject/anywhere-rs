use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use anywhere_core::networking::transport::{ByteTransport, TcpTransport};
use anywhere_ip::{ConnectionError, PendingConnection, TcpStream};

const TLS_ALERT: [u8; 7] = [0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x31];

pub(crate) struct Socket {
    pub transport: Box<TcpTransport>,
    source: SocketAddr,
    destination: SocketAddr,
}

impl Socket {
    pub fn new(stream: tokio::net::TcpStream, destination: SocketAddr) -> io::Result<Self> {
        let mut source = stream.peer_addr()?;
        source.set_ip(source.ip().to_canonical());
        Ok(Self {
            transport: Box::new(TcpTransport::accepted(stream, source.to_string())?),
            source,
            destination,
        })
    }
}

pub(crate) enum Pending {
    Stack(PendingConnection),
    Socket(Socket),
}

impl Pending {
    pub fn source(&self) -> SocketAddr {
        match self {
            Self::Stack(pending) => pending.source(),
            Self::Socket(socket) => socket.source,
        }
    }

    pub fn destination(&self) -> SocketAddr {
        match self {
            Self::Stack(pending) => pending.destination(),
            Self::Socket(socket) => socket.destination,
        }
    }

    pub fn accept(self) -> Option<Inbound> {
        match self {
            Self::Stack(pending) => pending
                .accept()
                .map(|stream| Inbound::Stack(Arc::new(stream))),
            Self::Socket(socket) => Some(Inbound::Socket(socket)),
        }
    }

    pub fn reject(self, reset: bool) {
        if let Self::Stack(pending) = self {
            pending.reject(reset);
        }
    }
}

pub(crate) enum Inbound {
    Stack(Arc<TcpStream>),
    Socket(Socket),
}

impl Inbound {
    pub fn source(&self) -> SocketAddr {
        match self {
            Self::Stack(stream) => stream.source(),
            Self::Socket(socket) => socket.source,
        }
    }

    pub fn destination(&self) -> SocketAddr {
        match self {
            Self::Stack(stream) => stream.destination(),
            Self::Socket(socket) => socket.destination,
        }
    }

    pub fn is_open(&self) -> bool {
        match self {
            Self::Stack(stream) => stream.is_open(),
            Self::Socket(socket) => socket.transport.failure().is_none(),
        }
    }

    pub async fn receive(&self) -> Result<Option<Vec<u8>>, ConnectionError> {
        match self {
            Self::Stack(stream) => stream.receive().await,
            Self::Socket(socket) => socket
                .transport
                .receive()
                .await
                .map(|data| data.map(Vec::from))
                .map_err(|_| ConnectionError::Reset),
        }
    }

    pub fn consume(&self, count: usize) {
        if let Self::Stack(stream) = self {
            stream.consume(count);
        }
    }

    pub fn consume_chunk(&self, chunk: Vec<u8>) {
        if let Self::Stack(stream) = self {
            stream.consume_chunk(chunk);
        }
    }

    pub async fn fail_resolution(&self, tls: bool) {
        match self {
            Self::Stack(stream) => {
                if tls {
                    let _ = stream.try_send(&TLS_ALERT);
                }
                stream.close_discarding_received();
            }
            Self::Socket(socket) => {
                if tls && socket.transport.send_slice(&TLS_ALERT).await.is_ok() {
                    socket.transport.finish();
                }
            }
        }
    }

    pub fn finish(&self) {
        match self {
            Self::Stack(stream) => stream.shutdown_write(),
            Self::Socket(socket) => socket.transport.finish(),
        }
    }

    pub fn abort(&self) {
        match self {
            Self::Stack(stream) => stream.abort(),
            Self::Socket(socket) => socket.transport.cancel(),
        }
    }

    pub fn abandon(&self) {
        match self {
            Self::Stack(stream) => stream.abandon(),
            Self::Socket(socket) => socket.transport.cancel(),
        }
    }
}
