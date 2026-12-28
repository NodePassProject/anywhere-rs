use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use anywhere_ip::{
    Config, ConnectionError, Handler, InboundDatagram, OutboundPacket, PendingConnection, Stack,
    TcpStream, Verdict,
};
use anywhere_test_support::TcpPeer;

const STALL_LIMIT: Duration = Duration::from_secs(600);

struct Events {
    verdict: Verdict,
    output: Mutex<Vec<Vec<u8>>>,
    pending: Mutex<Vec<PendingConnection>>,
    datagrams: Mutex<Vec<InboundDatagram>>,
}

impl Handler for Events {
    fn output(&self, packets: Vec<OutboundPacket>) {
        let mut output = self.output.lock().unwrap();
        output.extend(packets.iter().map(|packet| packet.to_vec()));
    }

    fn accept(&self, connection: PendingConnection) {
        self.pending.lock().unwrap().push(connection);
    }

    fn datagrams(&self, datagrams: Vec<InboundDatagram>) {
        self.datagrams.lock().unwrap().extend(datagrams);
    }

    fn filter(&self, _: std::net::SocketAddr, _: std::net::SocketAddr) -> Verdict {
        self.verdict
    }
}

pub struct Harness {
    pub stack: Stack,
    events: Arc<Events>,
    elapsed: Arc<AtomicU64>,
}

impl Harness {
    pub fn new() -> Self {
        Self::filtering(Verdict::Accept)
    }

    pub fn filtering(verdict: Verdict) -> Self {
        let events = Arc::new(Events {
            verdict,
            output: Mutex::default(),
            pending: Mutex::default(),
            datagrams: Mutex::default(),
        });
        let elapsed = Arc::new(AtomicU64::new(0));
        let clock = elapsed.clone();
        let stack = Stack::with_clock(Config::default(), events.clone(), move || {
            Duration::from_millis(clock.load(Ordering::Relaxed))
        });
        Self {
            stack,
            events,
            elapsed,
        }
    }

    pub fn output(&self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.events.output.lock().unwrap())
    }

    pub fn pending(&self) -> Option<PendingConnection> {
        self.events.pending.lock().unwrap().pop()
    }

    pub fn datagrams(&self) -> Vec<InboundDatagram> {
        std::mem::take(&mut self.events.datagrams.lock().unwrap())
    }

    pub fn exchange(&self, peer: &mut TcpPeer, packets: impl IntoIterator<Item = Vec<u8>>) {
        let mut inbound: VecDeque<_> = packets.into_iter().collect();
        loop {
            for packet in self.output() {
                inbound.extend(peer.handle(&packet));
            }
            let Some(packet) = inbound.pop_front() else {
                return;
            };
            self.stack.input(&packet);
            peer.delivered(&packet);
        }
    }

    pub fn connect(&self, peer: &mut TcpPeer) -> TcpStream {
        let syn = peer.syn();
        self.exchange(peer, [syn]);
        self.pending()
            .expect("the handshake offers the connection")
            .accept()
            .expect("the connection is still open")
    }

    pub fn advance(&self, peer: &mut TcpPeer, duration: Duration) {
        let interval = Stack::TICK_INTERVAL.as_millis() as u64;
        for _ in 0..(duration.as_millis() as u64).div_ceil(interval) {
            self.elapsed.fetch_add(interval, Ordering::Relaxed);
            self.stack.tick();
            self.exchange(peer, []);
        }
    }

    pub fn advance_until(&self, peer: &mut TcpPeer, mut done: impl FnMut(&TcpPeer) -> bool) {
        let start = self.elapsed.load(Ordering::Relaxed);
        while !done(peer) {
            let waited = Duration::from_millis(self.elapsed.load(Ordering::Relaxed) - start);
            assert!(waited < STALL_LIMIT, "the connection made no progress");
            self.advance(peer, Stack::TICK_INTERVAL);
        }
    }

    pub fn read(&self, peer: &mut TcpPeer, stream: &TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        loop {
            self.advance(peer, Stack::TICK_INTERVAL);
            let ready = self.read_ready(peer, stream);
            if ready.is_empty() {
                return data;
            }
            data.extend(ready);
        }
    }

    pub fn read_ready(&self, peer: &mut TcpPeer, stream: &TcpStream) -> Vec<u8> {
        let mut data = Vec::new();
        while let Poll::Ready(Ok(Some(chunk))) = receive(stream) {
            data.extend_from_slice(&chunk);
            stream.consume_chunk(chunk);
            self.exchange(peer, []);
        }
        data
    }

    pub fn write(&self, peer: &mut TcpPeer, stream: &TcpStream, mut data: &[u8]) {
        let start = self.elapsed.load(Ordering::Relaxed);
        while !data.is_empty() {
            let accepted = stream.try_send(data).expect("the stream accepts data");
            data = &data[accepted..];
            self.exchange(peer, []);
            if accepted == 0 {
                let waited = Duration::from_millis(self.elapsed.load(Ordering::Relaxed) - start);
                assert!(waited < STALL_LIMIT, "the send buffer never drained");
                self.advance(peer, Stack::TICK_INTERVAL);
            }
        }
    }
}

pub fn receive(stream: &TcpStream) -> Poll<Result<Option<Vec<u8>>, ConnectionError>> {
    stream.poll_receive(&mut Context::from_waker(Waker::noop()))
}
