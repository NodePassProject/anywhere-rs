use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use bytes::Bytes;
use rustix::fd::AsFd;
use rustix::io::Errno;
use socket2::{Domain, Protocol, SockRef, Socket, Type};
use tokio::net::UdpSocket;

use super::cancellation::Cancellation;
use super::dial::{DialResolution, Dialer};
use super::path_ledger::Enrollment;
use super::{DatagramTransport, posix, transport_error, udp_batch};
use crate::{AnywhereError, DnsError, Result, TransportError, TransportOperation};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UdpDiagnostics {
    pub local_addr: SocketAddr,
    pub peer_addr: SocketAddr,
    pub shared_source_port: bool,
    pub sent_datagrams: u64,
    pub received_datagrams: u64,
    pub sendmmsg_calls: u64,
    pub recvmmsg_calls: u64,
    pub send_batch_error: Option<i32>,
    pub receive_batch_error: Option<i32>,
    pub gso_calls: u64,
    pub gso_error: Option<i32>,
}

#[derive(Debug, Default)]
struct Bindings {
    port: u16,
    peers: HashMap<SocketAddr, Weak<UdpSocket>>,
}

#[derive(Clone, Debug, Default)]
pub struct UdpSourcePort(Arc<Mutex<[Bindings; 2]>>);

#[derive(Debug)]
struct State {
    socket: Option<Arc<UdpSocket>>,
    failure: Option<TransportError>,
    diagnostics: UdpDiagnostics,
}

#[derive(Debug)]
pub struct UdpTransport {
    endpoint: String,
    state: Box<Mutex<State>>,
    cancellation: Arc<Cancellation>,
    _path: Option<Enrollment>,
}

impl UdpTransport {
    pub async fn connect(
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
    ) -> Result<Self> {
        Self::connect_inner(dialer, host, port, resolution, None).await
    }

    pub async fn connect_with_source_port(
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
        source: &UdpSourcePort,
    ) -> Result<Self> {
        Self::connect_inner(dialer, host, port, resolution, Some(source)).await
    }

    async fn connect_inner(
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
        source: Option<&UdpSourcePort>,
    ) -> Result<Self> {
        if port == 0 {
            return Err(transport_error(TransportError::ConnectionFailed {
                endpoint: None,
                detail: format!("invalid port {port}"),
            }));
        }
        let mut candidates = dialer.candidates(host, port, resolution).await?;
        let mut last = None;
        while let Some(peer) = candidates.next() {
            match open(dialer, peer, source) {
                Ok((socket, diagnostics)) => {
                    let cancellation = Arc::new(Cancellation::default());
                    let path = Enrollment::new(socket.local_addr(), &cancellation);
                    return Ok(Self {
                        endpoint: format!("{host}:{port}"),
                        state: Box::new(Mutex::new(State {
                            socket: Some(socket),
                            failure: None,
                            diagnostics,
                        })),
                        cancellation,
                        _path: path,
                    });
                }
                Err(error) => {
                    candidates.refused(&error);
                    last = Some(posix(TransportOperation::Connect, &error));
                }
            }
        }
        Err(match last {
            Some(failure) => transport_error(failure),
            None => AnywhereError::Dns(DnsError::NoAddresses { host: host.into() }).into(),
        })
    }

    pub fn endpoint_description(&self) -> &str {
        &self.endpoint
    }

    /// Asks for kernel socket buffers of this size; the kernel caps them at its own limits.
    pub fn enlarge_buffers(&self, bytes: usize) {
        if let Ok(socket) = self.active() {
            let socket = SockRef::from(&*socket);
            let _ = socket.set_recv_buffer_size(bytes);
            let _ = socket.set_send_buffer_size(bytes);
        }
    }

    pub fn forbid_fragmentation(&self) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if let Ok(socket) = self.active() {
            use nix::sys::socket::{setsockopt, sockopt::Ipv6DontFrag};
            use rustix::net::sockopt::{
                Ipv4PathMtuDiscovery, Ipv6PathMtuDiscovery, set_ip_mtu_discover,
                set_ipv6_mtu_discover,
            };

            let _ = set_ip_mtu_discover(&socket, Ipv4PathMtuDiscovery::PROBE);
            if socket.local_addr().is_ok_and(|local| local.is_ipv6()) {
                let _ = set_ipv6_mtu_discover(&socket, Ipv6PathMtuDiscovery::PROBE);
                let _ = setsockopt(&socket, Ipv6DontFrag, &true);
            }
        }
    }

    pub fn diagnostics(&self) -> UdpDiagnostics {
        self.lock().diagnostics
    }

    pub(crate) fn socket_addrs(&self) -> Result<(SocketAddr, SocketAddr)> {
        let socket = self.active()?;
        let failed = |error: io::Error| transport_error(posix(TransportOperation::Connect, &error));
        Ok((
            socket.local_addr().map_err(failed)?,
            socket.peer_addr().map_err(failed)?,
        ))
    }

    pub fn try_send(&self, datagram: &[u8]) -> Result<bool> {
        let socket = self.active()?;
        match SockRef::from(&*socket).send(datagram) {
            Ok(_) => {
                self.lock().diagnostics.sent_datagrams += 1;
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(error) => Err(self.fail(TransportOperation::Send, &error)),
        }
    }

    pub async fn send_batch(&self, mut datagrams: &[Bytes]) -> Result<()> {
        let socket = self.active()?;
        while !datagrams.is_empty() {
            tokio::select! {
                biased;
                () = self.cancellation.cancelled() => return Err(self.latched()),
                ready = socket.writable() => {
                    ready.map_err(|error| self.fail(TransportOperation::Send, &error))?;
                }
            }
            let sent = {
                let mut state = self.lock();
                if let Some(failure) = &state.failure {
                    return Err(transport_error(failure.clone()));
                }
                udp_batch::send(&socket, datagrams, &mut state.diagnostics)
            };
            match sent {
                Ok(count) => datagrams = &datagrams[count..],
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(err) => return Err(self.fail(TransportOperation::Send, &err)),
            }
        }
        Ok(())
    }

    pub async fn receive_batch(&self, limit: usize, datagrams: &mut Vec<Bytes>) -> Result<()> {
        let socket = self.active()?;
        let before = datagrams.len();
        loop {
            tokio::select! {
                biased;
                () = self.cancellation.cancelled() => return Err(self.latched()),
                ready = socket.readable() => {
                    ready.map_err(|error| self.fail(TransportOperation::Receive, &error))?;
                }
            }
            let received = {
                let mut state = self.lock();
                if let Some(failure) = &state.failure {
                    return Err(transport_error(failure.clone()));
                }
                udp_batch::receive(&socket, limit, datagrams, &mut state.diagnostics)
            };
            match received {
                Ok(()) => return Ok(()),
                Err(err)
                    if matches!(
                        err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) =>
                {
                    if datagrams.len() > before {
                        return Ok(());
                    }
                }
                Err(err) => {
                    let error = self.fail(TransportOperation::Receive, &err);
                    return if datagrams.len() > before {
                        Ok(())
                    } else {
                        Err(error)
                    };
                }
            }
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn active(&self) -> Result<Arc<UdpSocket>> {
        if self.cancellation.is_lost() {
            return Err(self.stranded());
        }
        let state = self.lock();
        if let Some(failure) = &state.failure {
            return Err(transport_error(failure.clone()));
        }
        state
            .socket
            .clone()
            .ok_or_else(|| transport_error(TransportError::NotConnected))
    }

    fn stranded(&self) -> crate::Error {
        self.fail(
            TransportOperation::Receive,
            &io::Error::from_raw_os_error(Errno::ADDRNOTAVAIL.raw_os_error()),
        )
    }

    fn latched(&self) -> crate::Error {
        if self.cancellation.is_lost() {
            return self.stranded();
        }
        transport_error(
            self.lock()
                .failure
                .clone()
                .unwrap_or(TransportError::Terminated),
        )
    }

    fn fail(&self, operation: TransportOperation, error: &io::Error) -> crate::Error {
        let dropped;
        let failure = {
            let mut state = self.lock();
            dropped = state.socket.take();
            state
                .failure
                .get_or_insert_with(|| posix(operation, error))
                .clone()
        };
        drop(dropped);
        self.cancellation.cancel();
        transport_error(failure)
    }
}

#[cfg(unix)]
fn share_port(socket: &Socket, shared: bool) -> io::Result<()> {
    socket.set_reuse_port(shared)
}

#[cfg(not(unix))]
fn share_port(_: &Socket, _: bool) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

fn open(
    dialer: &Dialer,
    peer: SocketAddr,
    source: Option<&UdpSourcePort>,
) -> io::Result<(Arc<UdpSocket>, UdpDiagnostics)> {
    let local = match peer.ip() {
        IpAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        IpAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = Socket::new(Domain::for_address(peer), Type::DGRAM, Some(Protocol::UDP))?;
    dialer.protect(socket.as_fd(), peer.ip())?;
    socket.set_nonblocking(true)?;
    let mut ports = source.map(|source| source.0.lock().unwrap_or_else(PoisonError::into_inner));
    let mut shared = ports.as_mut().and_then(|ports| {
        let bindings = &mut ports[usize::from(peer.is_ipv6())];
        bindings
            .peers
            .retain(|_, socket| socket.strong_count() != 0);
        if bindings.peers.contains_key(&peer)
            || (peer.is_ipv6() && socket.set_only_v6(true).is_err())
        {
            return None;
        }
        Some(bindings)
    });
    let previous = shared.as_ref().map_or(0, |bindings| bindings.port);
    let held = shared
        .as_ref()
        .and_then(|bindings| bindings.peers.values().find_map(Weak::upgrade));
    if held.is_some() {
        share_port(&socket, true)?;
    }
    if previous == 0
        || socket
            .bind(&SocketAddr::new(local, previous).into())
            .is_err()
    {
        if held.is_some() {
            share_port(&socket, false)?;
            shared = None;
        }
        socket.bind(&SocketAddr::new(local, 0).into())?;
    }
    if held.is_none() && shared.is_some() && share_port(&socket, true).is_err() {
        shared = None;
    }
    socket.connect(&peer.into())?;
    let socket = std::net::UdpSocket::from(socket);
    if previous != 0 {
        loop {
            match socket.recv(&mut [0]) {
                Ok(_) => continue,
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
    }
    let local_addr = socket.local_addr()?;
    let socket = Arc::new(UdpSocket::from_std(socket)?);
    let diagnostics = UdpDiagnostics {
        local_addr,
        peer_addr: peer,
        shared_source_port: shared.is_some(),
        sent_datagrams: 0,
        received_datagrams: 0,
        sendmmsg_calls: 0,
        recvmmsg_calls: 0,
        send_batch_error: None,
        receive_batch_error: None,
        gso_calls: 0,
        gso_error: None,
    };
    if let Some(bindings) = shared {
        bindings.port = local_addr.port();
        bindings.peers.insert(peer, Arc::downgrade(&socket));
    }
    Ok((socket, diagnostics))
}

impl DatagramTransport for UdpTransport {
    fn is_ready(&self) -> bool {
        let state = self.lock();
        state.socket.is_some() && state.failure.is_none()
    }

    async fn send(&self, datagram: Bytes) -> Result<()> {
        self.send_batch(std::slice::from_ref(&datagram)).await
    }

    async fn send_batch(&self, datagrams: &[Bytes]) -> Result<()> {
        UdpTransport::send_batch(self, datagrams).await
    }

    async fn receive(&self) -> Result<Bytes> {
        let mut datagrams = Vec::with_capacity(1);
        self.receive_batch(1, &mut datagrams).await?;
        datagrams
            .pop()
            .ok_or_else(|| transport_error(TransportError::NotConnected))
    }

    async fn receive_batch(&self, limit: usize, datagrams: &mut Vec<Bytes>) -> Result<()> {
        UdpTransport::receive_batch(self, limit, datagrams).await
    }

    fn cancel(&self) {
        let dropped = {
            let mut state = self.lock();
            state.failure.get_or_insert(TransportError::Terminated);
            state.socket.take()
        };
        drop(dropped);
        self.cancellation.cancel();
    }
}
