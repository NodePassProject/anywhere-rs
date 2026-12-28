use std::collections::{HashMap, VecDeque};
use std::mem;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use anywhere_quic::{
    CloseReason, Connection, ConnectionState, Event, Instant, Path, StreamId, TlsAlert, TlsError,
    TransportErrorCode,
};
use anywhere_runtime::monotonic_clock;
use anywhere_runtime::timing::{
    DeadlineRegistration, DeadlineSource, DeadlineTimer, TickScheduler,
};
use bytes::Bytes;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::time;

use super::path::{Carrier, Network};
use super::stream::StreamState;
use super::tls::HandshakeInfo;
use super::{connection_error, handshake_error, quic_error};
use crate::networking::transport::{DatagramTransport, Dialer};
use crate::utilities::log_buffer;
use crate::{AnywhereError, Error, LogScope, QuicError, Result};

const MAX_UNACCEPTED: usize = 1024;
const MAX_RECEIVED_DATAGRAMS: usize = 256;
const BATCH_SIZE: usize = 32;
const COARSE_TIMEOUT_HORIZON: u64 = 5_000_000_000;
const H3_NO_ERROR: u64 = 0x100;

pub(super) struct Session {
    pub engine: Connection,
    pub network: Option<Network>,
    pub streams: HashMap<StreamId, StreamState>,
    pub incoming: [VecDeque<StreamId>; 2],
    pub datagrams: VecDeque<Bytes>,
    pub wakeups: Wakeups,
    certificates: Option<Vec<Vec<u8>>>,
    armed_expiry: u64,
    coarse_expiry: Option<u64>,
    coarse_queued_expiry: u64,
}

#[derive(Default)]
pub(super) struct Wakeups {
    pub status: bool,
    pub credit: bool,
    pub accept: bool,
    pub datagram: bool,
    pub flush: bool,
    streams: Vec<Arc<Notify>>,
}

impl Wakeups {
    pub fn stream(&mut self, changed: &Arc<Notify>) {
        if !self
            .streams
            .last()
            .is_some_and(|last| Arc::ptr_eq(last, changed))
        {
            self.streams.push(changed.clone());
        }
    }
}

struct State {
    session: Result<Session>,
    close_packet: Option<(Path, Bytes)>,
}

/// Scratch space for writing one batch of packets.
struct Outgoing {
    buffer: Vec<u8>,
    packets: Vec<Bytes>,
    destinations: Vec<Path>,
}

pub(super) struct Shared {
    state: Mutex<State>,
    pub handshake: Arc<HandshakeInfo>,
    pub status: Notify,
    pub credit: Notify,
    pub accept: Notify,
    pub datagram: Notify,
    pub flush: Notify,
    /// Held while a batch is written and sent, so packets leave in the order they were written.
    sending: AsyncMutex<()>,
    timer: DeadlineTimer,
    coarse: Option<DeadlineRegistration>,
    shutdown: Notify,
    server_name: String,
    datagram_overflow: AtomicBool,
}

pub(super) fn timestamp() -> Instant {
    Instant::from_nanos(monotonic_clock::nanoseconds())
}

impl Shared {
    pub fn new(
        engine: Connection,
        handshake: Arc<HandshakeInfo>,
        network: Option<Network>,
        server_name: String,
    ) -> Arc<Self> {
        Arc::new_cyclic(|shared: &Weak<Self>| Self {
            state: Mutex::new(State {
                session: Ok(Session {
                    engine,
                    network,
                    streams: HashMap::new(),
                    incoming: Default::default(),
                    datagrams: VecDeque::new(),
                    wakeups: Wakeups::default(),
                    certificates: None,
                    armed_expiry: u64::MAX,
                    coarse_expiry: None,
                    coarse_queued_expiry: u64::MAX,
                }),
                close_packet: None,
            }),
            handshake,
            status: Notify::new(),
            credit: Notify::new(),
            accept: Notify::new(),
            datagram: Notify::new(),
            flush: Notify::new(),
            sending: AsyncMutex::new(()),
            timer: DeadlineTimer::new(),
            coarse: TickScheduler::shared().map(|scheduler| scheduler.register(shared.clone())),
            shutdown: Notify::new(),
            server_name,
            datagram_overflow: AtomicBool::new(false),
        })
    }

    pub fn note_datagram_overflow(&self) {
        if !self.datagram_overflow.swap(true, Ordering::Relaxed) {
            log_buffer::warning(
                LogScope::QUIC,
                "Datagram queue full",
                Some(self.server_name.clone()),
            );
        }
    }

    pub fn now(&self) -> Instant {
        timestamp()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn with<T>(&self, operation: impl FnOnce(&mut Session) -> Result<T>) -> Result<T> {
        let mut state = self.lock();
        let session = match &mut state.session {
            Ok(session) => session,
            Err(error) => return Err(error.clone()),
        };
        let result = operation(session);
        let wakeups = mem::take(&mut session.wakeups);
        drop(state);
        self.publish(wakeups);
        result
    }

    fn publish(&self, wakeups: Wakeups) {
        if wakeups.status {
            self.status.notify_waiters();
        }
        if wakeups.credit {
            self.credit.notify_waiters();
        }
        if wakeups.accept {
            self.accept.notify_waiters();
        }
        if wakeups.datagram {
            self.datagram.notify_waiters();
        }
        if wakeups.flush {
            self.flush.notify_one();
        }
        for changed in wakeups.streams {
            changed.notify_waiters();
        }
    }

    pub async fn wait<T>(
        &self,
        notify: &Notify,
        mut operation: impl FnMut(&mut Session) -> Result<Option<T>>,
    ) -> Result<T> {
        loop {
            let notified = notify.notified();
            if let Some(value) = self.with(&mut operation)? {
                return Ok(value);
            }
            notified.await;
        }
    }

    pub fn stop(&self, error: Error, close: Option<(u64, &str)>) {
        let mut state = self.lock();
        if state.session.is_err() {
            return;
        }
        let Ok(mut session) = std::mem::replace(&mut state.session, Err(error)) else {
            return;
        };
        let engine = &mut session.engine;
        if let Some((code, reason)) = close {
            engine.close(code, reason, self.now());
        }
        if engine.state() == ConnectionState::Closing {
            let mut packet = vec![0; engine.settings().max_send_udp_payload_size];
            if let Some(tx) = engine.write(&mut packet, self.now()) {
                packet.truncate(tx.len);
                state.close_packet = Some((tx.path, packet.into()));
            }
        }
        drop(state);
        if let Some(coarse) = &self.coarse {
            coarse.cancel();
        }
        self.shutdown.notify_one();
        self.status.notify_waiters();
        self.credit.notify_waiters();
        self.accept.notify_waiters();
        self.datagram.notify_waiters();
        for stream in session.streams.values() {
            stream.changed.notify_waiters();
        }
    }

    pub(super) fn events(&self, session: &mut Session) -> Result<()> {
        while let Some(event) = session.engine.poll_event() {
            match event {
                Event::HandshakeCompleted | Event::HandshakeConfirmed => {
                    session.wakeups.status = true;
                }
                Event::PeerVerificationRequested { certificates } => {
                    session.certificates = Some(certificates);
                }
                Event::StreamLimitUpdated { .. } => session.wakeups.credit = true,
                Event::StreamOpened(id) => {
                    let queue = &mut session.incoming[usize::from(id.is_bidirectional())];
                    if queue.len() >= MAX_UNACCEPTED {
                        session.engine.shutdown_stream(id, 0);
                    } else {
                        session.streams.insert(id, StreamState::new(id));
                        queue.push_back(id);
                        session.wakeups.accept = true;
                    }
                }
                Event::StreamData { id, data, fin } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.buffer.extend_from_slice(&data);
                        stream.eof |= fin;
                        session.wakeups.stream(&stream.changed);
                    } else {
                        session.engine.extend_receive_window(id, data.len());
                    }
                }
                Event::StreamWritable(id) => {
                    if let Some(stream) = session.streams.get(&id) {
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::StreamReset { id, error_code, .. } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.read_error = Some(QuicError::StreamReset {
                            application_code: error_code,
                        });
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::StreamSendingStopped { id, error_code } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.write_error = Some(QuicError::StreamClosedWithError {
                            application_code: error_code,
                        });
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::StreamClosed { id, .. } => {
                    if let Some(stream) = session.streams.get_mut(&id) {
                        stream.finished = true;
                        stream.eof = true;
                        session.wakeups.stream(&stream.changed);
                    }
                }
                Event::DatagramReceived(data) => {
                    if session.datagrams.len() == MAX_RECEIVED_DATAGRAMS {
                        session.datagrams.pop_front();
                    }
                    session.datagrams.push_back(data);
                    session.wakeups.datagram = true;
                }
                Event::ConnectionClosed(reason) => {
                    return Err(closed(reason, session.engine.is_handshake_complete()));
                }
                Event::PathValidated(path) => {
                    if let Some(network) = &mut session.network {
                        network.finish(path, Ok(()))?;
                    }
                }
                Event::PathValidationFailed(path) | Event::PathValidationAborted(path) => {
                    if let Some(network) = &mut session.network {
                        network.finish(
                            path,
                            Err(connection_error("migration path validation failed")),
                        )?;
                    }
                }
            }
        }
        Ok(())
    }

    async fn read(
        self: &Arc<Self>,
        transport: &Carrier<impl DatagramTransport>,
        dialer: &Dialer,
        name: &str,
    ) -> Result<()> {
        let mut packets = Vec::with_capacity(BATCH_SIZE);
        let mut outgoing = self.outgoing()?;
        loop {
            tokio::task::consume_budget().await;
            packets.clear();
            let (path, result) = transport.receive(BATCH_SIZE, &mut packets).await;
            if let Err(error) = result {
                if let Some(path) = path {
                    if !self.migrate_stranded(path, &error).await {
                        self.path_error(path, error)?;
                    }
                    continue;
                }
                return Err(error);
            }
            let certificates = self.with(|session| {
                let path = path.unwrap_or_else(|| session.engine.path());
                let now = self.now();
                for packet in &packets {
                    session.engine.receive(packet, path, now);
                    self.events(session)?;
                }
                session.wakeups.flush = true;
                Ok(session.certificates.take())
            })?;
            if let Some(chain) = certificates {
                self.verify_peer(chain, dialer.clone(), name.to_owned());
            }
            // Send what the batch made due, acknowledgments first, before reading on: a busy
            // receive path would otherwise hold them until the task yields to the writer. When
            // the writer is in the middle of a send, it sends them after that.
            if let Ok(_sending) = self.sending.try_lock() {
                self.transmit(transport, &mut outgoing).await?;
            }
        }
    }

    fn verify_peer(self: &Arc<Self>, chain: Vec<Vec<u8>>, dialer: Dialer, name: String) {
        let shared = Arc::downgrade(self);
        tokio::spawn(async move {
            let verification =
                tokio::task::spawn_blocking(move || dialer.verify_certificate_chain(&chain, &name))
                    .await;
            let Some(shared) = shared.upgrade() else {
                return;
            };
            let outcome = verification.map_err(handshake_error).and_then(|result| {
                let result =
                    result.map_err(|error| TlsError::new(TlsAlert::BAD_CERTIFICATE, error));
                shared.with(|session| {
                    session
                        .engine
                        .complete_peer_verification(result, shared.now())
                        .map_err(handshake_error)?;
                    session.wakeups.flush = true;
                    shared.events(session)
                })
            });
            if let Err(error) = outcome {
                shared.stop(error, None);
            }
        });
    }

    fn outgoing(&self) -> Result<Outgoing> {
        let size = self.with(|s| Ok(s.engine.settings().max_send_udp_payload_size))?;
        Ok(Outgoing {
            buffer: vec![0; size],
            packets: Vec::with_capacity(BATCH_SIZE),
            destinations: Vec::with_capacity(BATCH_SIZE),
        })
    }

    /// Writes up to one batch of the packets that are due and sends them. Returns how many were
    /// written. The caller holds `sending`.
    async fn transmit(
        &self,
        transport: &Carrier<impl DatagramTransport>,
        outgoing: &mut Outgoing,
    ) -> Result<usize> {
        let Outgoing {
            buffer,
            packets,
            destinations,
        } = outgoing;
        packets.clear();
        destinations.clear();
        let poke = self.with(|session| {
            let engine = &mut session.engine;
            let before = engine.state();
            let now = self.now();
            while packets.len() < BATCH_SIZE {
                let Some(tx) = engine.write(buffer, now) else {
                    break;
                };
                packets.push(Bytes::copy_from_slice(&buffer[..tx.len]));
                destinations.push(tx.path);
            }
            engine.finish_writing(now);
            session.wakeups.status |= before != engine.state();
            self.events(session)?;
            Ok(self.reschedule_timer(session))
        })?;
        if poke && let Some(coarse) = &self.coarse {
            coarse.poke();
        }
        let mut offset = 0;
        for paths in destinations.chunk_by(|a, b| a == b) {
            let path = paths[0];
            let end = offset + paths.len();
            if let Err(error) = transport.send(path, &packets[offset..end]).await {
                self.path_error(path, error)?;
            }
            offset = end;
        }
        Ok(packets.len())
    }

    async fn write(&self, transport: &Carrier<impl DatagramTransport>) -> Result<()> {
        let mut outgoing = self.outgoing()?;
        loop {
            tokio::task::consume_budget().await;
            let sent = {
                let _sending = self.sending.lock().await;
                self.transmit(transport, &mut outgoing).await?
            };
            if sent == 0 {
                self.flush.notified().await;
            }
        }
    }

    fn reschedule_timer(&self, session: &mut Session) -> bool {
        let expiry = session
            .engine
            .next_timeout()
            .map_or(u64::MAX, Instant::as_nanos);
        if expiry >= session.armed_expiry {
            return false;
        }
        session.armed_expiry = expiry;
        let remaining = expiry.saturating_sub(self.now().as_nanos());
        if remaining >= COARSE_TIMEOUT_HORIZON && self.coarse.is_some() {
            session.coarse_expiry = Some(expiry);
            if expiry < session.coarse_queued_expiry {
                session.coarse_queued_expiry = expiry;
                return true;
            }
        } else {
            session.coarse_expiry = None;
            self.timer.arm(Duration::from_nanos(expiry));
        }
        false
    }

    fn handle_timer_fired(&self, session: &mut Session) -> Result<()> {
        session.armed_expiry = u64::MAX;
        session.engine.handle_timeout(self.now());
        session.wakeups.flush = true;
        self.events(session)
    }

    async fn timers(&self) -> Result<()> {
        loop {
            self.timer.expired().await;
            self.with(|session| self.handle_timer_fired(session))?;
        }
    }

    pub async fn run(
        self: Arc<Self>,
        carrier: Carrier<impl DatagramTransport>,
        dialer: Dialer,
        name: String,
    ) {
        let outcome = tokio::select! {
            () = self.shutdown.notified() => Ok(()),
            result = self.read(&carrier, &dialer, &name) => result,
            result = self.write(&carrier) => result,
            result = self.timers() => result,
        };
        if let Err(error) = outcome {
            self.stop(error, None);
        }
        let packet = self.lock().close_packet.take();
        if let Some((path, packet)) = packet {
            let _ = time::timeout(Duration::from_millis(100), carrier.send(path, &[packet])).await;
        }
    }
}

impl DeadlineSource for Shared {
    fn next_deadline(&self) -> Option<Duration> {
        self.with(|session| {
            session.coarse_queued_expiry = session.coarse_expiry.unwrap_or(u64::MAX);
            Ok(session.coarse_expiry.map(Duration::from_nanos))
        })
        .ok()
        .flatten()
    }

    fn fire(&self) {
        let result = self.with(|session| {
            if session.coarse_expiry.take().is_none() {
                return Ok(());
            }
            self.handle_timer_fired(session)
        });
        if let Err(error) = result {
            self.stop(error, None);
        }
    }
}

fn closed(reason: CloseReason, established: bool) -> Error {
    match reason {
        CloseReason::HandshakeTimeout | CloseReason::IdleTimeout => quic_error(QuicError::TimedOut),
        CloseReason::Tls(error) => tls_failure(&error),
        _ if !established => handshake_error(reason),
        CloseReason::PeerApplicationError {
            code: 0 | H3_NO_ERROR,
            ..
        }
        | CloseReason::PeerTransportError {
            code: TransportErrorCode::NO_ERROR,
            ..
        } => quic_error(QuicError::Closed { graceful: true }),
        _ => quic_error(QuicError::Closed { graceful: false }),
    }
}

fn tls_failure(error: &TlsError) -> Error {
    let detail =
        std::error::Error::source(error).map_or_else(|| error.to_string(), ToString::to_string);
    let failure = if error.alert() == TlsAlert::BAD_CERTIFICATE {
        crate::TlsError::CertificateValidationFailed { detail }
    } else {
        crate::TlsError::HandshakeFailed { detail }
    };
    AnywhereError::Tls(failure).into()
}
