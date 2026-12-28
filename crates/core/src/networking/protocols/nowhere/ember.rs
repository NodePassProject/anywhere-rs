use std::collections::VecDeque;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use anywhere_runtime::monotonic_clock::Instant;
use anywhere_runtime::timing::{TimerPrecision, sleep_until, timeout};
use bytes::Bytes;
use tokio::sync::{Semaphore, SemaphorePermit, oneshot, watch};

use super::{closed, protocol, stream};
use crate::models::ProxyConfiguration;
use crate::networking::transport::{AnyByteTransport, ByteTransport, Dialer};

const LIMIT: usize = 8;
const SETUP_TIMEOUT: Duration = Duration::from_secs(20);
static SLOTS: Semaphore = Semaphore::const_new(LIMIT);

type Response = crate::Result<Bytes>;
type Transfer = oneshot::Sender<Handoff>;

struct Handoff {
    carrier: Carrier,
    reply: oneshot::Receiver<Response>,
    slot: SemaphorePermit<'static>,
}

struct Standby {
    publication: u64,
    expires: Instant,
    claim: oneshot::Sender<Transfer>,
}

#[derive(Default)]
struct Inventory {
    credit: f64,
    last: Option<Instant>,
    backoff: Duration,
    until: Option<Instant>,
    generation: u64,
    connecting: usize,
    publication: u64,
    ready: VecDeque<Standby>,
}

impl Inventory {
    fn demand(&mut self, now: Instant) -> usize {
        if let Some(last) = self.last.replace(now) {
            self.credit *= (-now.duration_since(last).as_secs_f64()).exp();
        }
        self.credit = (self.credit + 1.0).min(LIMIT as f64);
        self.ready
            .retain(|item| item.expires > now && !item.claim.is_closed());
        if self.until.is_some_and(|until| now < until) {
            return 0;
        }
        (self.credit.floor() as usize).saturating_sub(self.connecting + self.ready.len())
    }

    fn fail(&mut self, generation: u64) {
        let now = Instant::now();
        if generation != self.generation || self.until.is_some_and(|until| now < until) {
            return;
        }
        self.backoff = (self.backoff * 2).clamp(Duration::from_secs(3), Duration::from_secs(30));
        self.until = Some(now + self.backoff);
        self.generation = self.generation.wrapping_add(1);
    }

    fn publish(&mut self, expires: Instant) -> (u64, oneshot::Receiver<Transfer>) {
        if self.until.take().is_some() {
            self.generation = self.generation.wrapping_add(1);
        }
        self.backoff = Duration::ZERO;
        self.connecting -= 1;
        self.publication += 1;
        let publication = self.publication;
        let (claim, rx) = oneshot::channel();
        self.ready.push_back(Standby {
            publication,
            expires,
            claim,
        });
        (publication, rx)
    }
}

struct Node {
    config: ProxyConfiguration,
    revision: u64,
    lifetime: Duration,
    state: Mutex<Inventory>,
    retired: watch::Sender<bool>,
}

impl Node {
    fn lock(&self) -> MutexGuard<'_, Inventory> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn retire(&self) {
        self.retired.send_replace(true);
        self.lock().ready.clear();
    }

    fn current(&self, dialer: &Dialer) -> bool {
        !*self.retired.borrow() && self.revision == dialer.certificate_policy().revision()
    }
}

#[derive(Default)]
struct Registry(VecDeque<Arc<Node>>);

impl Drop for Registry {
    fn drop(&mut self) {
        for node in self.0.drain(..) {
            node.retire();
        }
    }
}

#[derive(Clone)]
pub(super) struct Ember(Option<Arc<Mutex<Registry>>>);

impl Default for Ember {
    fn default() -> Self {
        Self(Some(Arc::default()))
    }
}

impl Ember {
    pub(super) fn disable(&mut self) {
        self.0 = None;
    }

    pub(super) fn clear(&self) {
        if let Some(shared) = &self.0 {
            let old = std::mem::take(&mut *shared.lock().unwrap_or_else(PoisonError::into_inner));
            drop(old);
        }
    }

    pub(super) fn route(&self, config: &ProxyConfiguration, dialer: &Dialer) -> Option<Route> {
        let shared = self.0.as_ref()?;
        let mut registry = shared.lock().unwrap_or_else(PoisonError::into_inner);
        let nodes = &mut registry.0;
        nodes.retain(|entry| {
            if entry.current(dialer) {
                return true;
            }
            entry.retire();
            false
        });
        let node = if let Some(i) = nodes.iter().position(|node| node.config == *config) {
            nodes.remove(i)?
        } else {
            if nodes.len() >= super::pool::MAX_ROUTES
                && let Some(old) = nodes.pop_front()
            {
                old.retire();
            }
            Arc::new(Node {
                config: config.clone(),
                revision: dialer.certificate_policy().revision(),
                lifetime: protocol::standby_lifetime(&config.nowhere()?.key),
                state: Mutex::default(),
                retired: watch::channel(false).0,
            })
        };
        nodes.push_back(node.clone());
        Some(Route(node))
    }
}

pub(super) struct Route(Arc<Node>);

impl Route {
    pub(super) async fn claim(&self, dialer: &Dialer) -> Option<Claim> {
        let deadline = Instant::now() + dialer.connect_timeout();
        loop {
            let (receiver, publication) = {
                let mut inventory = self.0.lock();
                let entry = inventory.ready.pop_front()?;
                if Instant::now() >= entry.expires {
                    continue;
                }
                let (sender, receiver) = oneshot::channel();
                if entry.claim.send(sender).is_err() {
                    continue;
                }
                (receiver, inventory.publication)
            };
            if let Ok(Handoff {
                mut carrier,
                reply,
                slot,
            }) = receiver.await
            {
                drop(slot);
                let claim = Claim {
                    node: self.0.clone(),
                    transport: carrier.0.take(),
                    reply,
                    publication: Some(publication),
                    deadline,
                    failed: false,
                };
                if !self.0.current(dialer) {
                    return None;
                }
                return Some(claim);
            }
        }
    }

    pub(super) fn refill(&self, dialer: &Dialer) {
        let mut inventory = self.0.lock();
        if !self.0.current(dialer) {
            return;
        }
        let now = Instant::now();
        let count = inventory.demand(now);
        let slots = (0..count)
            .map_while(|_| SLOTS.try_acquire().ok())
            .collect::<Vec<_>>();
        inventory.connecting += slots.len();
        let generation = inventory.generation;
        drop(inventory);
        for slot in slots {
            let reservation = Reservation {
                node: self.0.clone(),
                publication: None,
            };
            let retired = self.0.retired.subscribe();
            let dialer = dialer.clone().with_attempt(None);
            tokio::spawn(reservation.run(dialer, generation, now, retired, slot));
        }
    }
}

struct Reservation {
    node: Arc<Node>,
    publication: Option<u64>,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        let mut inventory = self.node.lock();
        if let Some(id) = self.publication {
            inventory.ready.retain(|entry| entry.publication != id);
        } else {
            inventory.connecting -= 1;
        }
    }
}

struct Carrier(Option<AnyByteTransport>);

impl Drop for Carrier {
    fn drop(&mut self) {
        if let Some(transport) = self.0.take() {
            transport.cancel();
        }
    }
}

impl Reservation {
    async fn run(
        mut self,
        dialer: Dialer,
        generation: u64,
        now: Instant,
        mut retired: watch::Receiver<bool>,
        slot: SemaphorePermit<'static>,
    ) {
        let Some(carrier) = self.establish(&dialer, generation, now, &mut retired).await else {
            return;
        };
        let Some(transport) = carrier.0.as_ref().cloned() else {
            return;
        };
        let expires = Instant::now() + self.node.lifetime;
        let claimed = {
            let mut inventory = self.node.lock();
            if !self.node.current(&dialer) {
                return;
            }
            let (id, claimed) = inventory.publish(expires);
            self.publication = Some(id);
            claimed
        };
        let result = stream::receive_result(&transport);
        tokio::pin!(result);
        let Ok(sender) = tokio::select!(
            biased;
            _ = retired.changed() => return,
            _ = &mut result => return,
            _ = sleep_until(expires, TimerPrecision::Prompt) => return,
            result = claimed => result,
        ) else {
            return;
        };
        if Instant::now() >= expires || !self.node.current(&dialer) {
            return;
        }
        let (mut response, reader) = oneshot::channel();
        if sender
            .send(Handoff {
                carrier,
                reply: reader,
                slot,
            })
            .is_err()
        {
            return;
        }
        drop(self);
        tokio::select! {
            _ = response.closed() => {},
            pending = result => { let _ = response.send(pending); }
        }
    }

    async fn establish(
        &self,
        dialer: &Dialer,
        generation: u64,
        start: Instant,
        retired: &mut watch::Receiver<bool>,
    ) -> Option<Carrier> {
        let node = &self.node;
        if *retired.borrow() {
            return None;
        }
        let settings = node.config.nowhere()?;
        let setup = async {
            let (transport, auth) = stream::prepare(dialer, &node.config, settings, None).await?;
            let carrier = Carrier(Some(transport));
            carrier.0.as_ref().ok_or_else(closed)?.send(auth).await?;
            Ok::<_, crate::Error>(carrier)
        };
        let remaining = SETUP_TIMEOUT.saturating_sub(start.elapsed());
        tokio::select! {
            biased;
            _ = retired.changed() => None,
            result = timeout(remaining, TimerPrecision::Prompt, setup) => match result {
                Ok(Ok(carrier)) => Some(carrier),
                _ => {
                    node.lock().fail(generation);
                    None
                }
            }
        }
    }
}

pub(super) struct Claim {
    deadline: Instant,
    failed: bool,
    node: Arc<Node>,
    publication: Option<u64>,
    transport: Option<AnyByteTransport>,
    reply: oneshot::Receiver<Response>,
}

impl Claim {
    fn transport(&self) -> &AnyByteTransport {
        self.transport.as_ref().expect("active Ember claim")
    }

    pub(super) async fn send(&mut self, frame: Bytes) -> crate::Result<()> {
        let result = self.transport().send(frame).await;
        self.failed = result.is_err();
        result
    }

    pub(super) async fn receive_result(&mut self) -> crate::Result<Bytes> {
        let result = (&mut self.reply).await.unwrap_or_else(|_| Err(closed()));
        if result.is_ok() {
            self.publication = None;
        } else {
            self.failed = true;
        }
        result
    }

    pub(super) fn take(mut self) -> AnyByteTransport {
        self.transport.take().expect("active Ember claim")
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Some(transport) = self.transport.take() {
            transport.cancel();
        }
        if let Some(cutoff) = self.publication
            && (self.failed || Instant::now() >= self.deadline)
        {
            self.node
                .lock()
                .ready
                .retain(|item| item.publication > cutoff);
        }
    }
}
