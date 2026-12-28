use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use anywhere_runtime::monotonic_clock::Instant;
use anywhere_runtime::timing::{TimerPrecision, sleep};
use http::Version;
use tokio::sync::OnceCell;

use super::{Redial, invalid, violation};
use crate::crypto::random;
use crate::models::{XHttpConfiguration, XHttpXmuxConfiguration, XHttpXmuxRange};
use crate::networking::protocols::core::{
    AnyProxyConnection, TunneledTransport, handshake_timeout,
};
use crate::networking::protocols::quic::{
    QuicConfig, QuicConnection, QuicTuning, TunneledDatagrams,
};
use crate::networking::protocols::tls::{RealityClient, TlsClient};
use crate::networking::protocols::vless::{XraySecurityLayer, security_failure};
use crate::networking::protocols::{http2, http3};
use crate::networking::transport::{AnyByteTransport, DialResolution, Dialer, TcpTransport};
use crate::{Result, Wire};

const MAX_SLOTS: usize = 128;
const IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const SWEEP_INTERVAL: Duration = Duration::from_secs(30);

pub(super) struct Endpoint<'a> {
    pub address: &'a str,
    pub server: &'a str,
    pub port: u16,
    pub resolution: DialResolution,
    pub security: &'a XraySecurityLayer,
    pub settings: &'a XHttpConfiguration,
}

impl Endpoint<'_> {
    pub fn host(&self) -> &str {
        if !self.settings.host.is_empty() {
            return &self.settings.host;
        }
        self.settings
            .headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                let name = self.security.server_name(self.server);
                if name.is_empty() { self.server } else { name }
            })
    }

    pub fn version(&self) -> Version {
        match self.security {
            XraySecurityLayer::None => Version::HTTP_11,
            XraySecurityLayer::Reality(_) => Version::HTTP_2,
            XraySecurityLayer::Tls(tls) => match tls.alpn.as_deref() {
                Some([only]) if only.eq_ignore_ascii_case("http/1.1") => Version::HTTP_11,
                Some([only]) if only.eq_ignore_ascii_case("h3") => Version::HTTP_3,
                _ => Version::HTTP_2,
            },
        }
    }

    async fn transport(
        &self,
        dialer: &Dialer,
        tunnel: Option<AnyProxyConnection>,
        h2: bool,
    ) -> Result<AnyByteTransport> {
        let endpoint = tunnel
            .is_none()
            .then(|| format!("{}:{}", self.address, self.port));
        let transport = if let Some(tunnel) = tunnel {
            AnyByteTransport::new(TunneledTransport::new(tunnel))
        } else {
            AnyByteTransport::new(
                TcpTransport::connect(dialer, self.address, self.port, self.resolution)
                    .await
                    .map_err(|error| security_failure(self.security, error, endpoint.clone()))?,
            )
        };
        let protocol = if h2 { "h2" } else { "http/1.1" };
        let tls = match self.security {
            XraySecurityLayer::None => return Ok(transport),
            XraySecurityLayer::Tls(tls) => {
                let mut tls = tls.clone();
                tls.alpn = Some(vec![protocol.into()]);
                TlsClient::new(tls, dialer.clone())
                    .handshake_to(transport, endpoint)
                    .await?
            }
            XraySecurityLayer::Reality(config) => {
                RealityClient::new(config)?
                    .with_alpn(Some(protocol))
                    .handshake(dialer, transport, endpoint)
                    .await?
            }
        };
        match tls.negotiated_alpn() {
            Some(actual) if actual != protocol => return Err(violation("XHTTP ALPN mismatch")),
            None if h2 && !matches!(self.security, XraySecurityLayer::Reality(_)) => {
                return Err(violation("XHTTP server did not negotiate h2"));
            }
            _ => (),
        }
        Ok(AnyByteTransport::new(tls))
    }

    async fn quic(
        &self,
        dialer: &Dialer,
        tunnel: Option<AnyProxyConnection>,
    ) -> Result<http3::Client> {
        let name = self.security.server_name(self.server);
        let mut config = QuicConfig::new(
            if name.is_empty() { self.server } else { name },
            vec!["h3".into()],
        );
        config.tuning = QuicTuning::xhttp();
        if let XraySecurityLayer::Tls(tls) = self.security {
            config.allow_insecure = tls.allow_insecure;
        }
        let connection = if let Some(tunnel) = tunnel {
            QuicConnection::connect_over(dialer, TunneledDatagrams(tunnel), config).await?
        } else {
            QuicConnection::connect(dialer, self.address, self.port, self.resolution, config)
                .await?
        };
        http3::Client::connect(connection).await
    }
}

#[derive(PartialEq, Eq)]
struct Key {
    address: String,
    host: String,
    port: u16,
    resolution: DialResolution,
    security: XraySecurityLayer,
    policy: u64,
    limits: XHttpXmuxConfiguration,
}

fn sample(range: XHttpXmuxRange) -> usize {
    let lower = range.from.max(0) as usize;
    let upper = range.to.max(0) as usize;
    if upper > lower {
        lower + random::below((upper - lower) as u32) as usize
    } else {
        lower
    }
}

fn limit(range: XHttpXmuxRange) -> usize {
    match sample(range) {
        0 => usize::MAX,
        n => n,
    }
}

pub(super) enum Client {
    Http2(http2::Client),
    Http3(http3::Client),
}

impl Client {
    fn is_ready(&self) -> bool {
        match self {
            Self::Http2(client) => client.is_ready(),
            Self::Http3(client) => client.is_ready(),
        }
    }

    fn cancel(&self) {
        match self {
            Self::Http2(client) => client.cancel(),
            Self::Http3(client) => client.cancel(),
        }
    }
}

struct Slot {
    key: Key,
    client: OnceCell<Client>,
    expires: Option<Instant>,
    concurrency: usize,
    uses: AtomicUsize,
    requests: AtomicUsize,
    max_requests: usize,
    active: AtomicUsize,
    last_release: Mutex<Instant>,
}

impl Slot {
    fn new(key: Key) -> Self {
        let limits = key.limits;
        let lifetime = sample(limits.h_max_reusable_secs);
        Self {
            key,
            client: OnceCell::new(),
            expires: (lifetime > 0).then(|| Instant::now() + Duration::from_secs(lifetime as u64)),
            concurrency: limit(limits.max_concurrency),
            uses: AtomicUsize::new(limit(limits.c_max_reuse_times)),
            requests: AtomicUsize::new(0),
            max_requests: limit(limits.h_max_request_times),
            active: AtomicUsize::new(0),
            last_release: Mutex::new(Instant::now()),
        }
    }

    fn reusable(&self) -> bool {
        self.uses.load(Ordering::Relaxed) != 0
            && self.requests.load(Ordering::Relaxed) < self.max_requests
            && self
                .expires
                .is_none_or(|deadline| Instant::now() < deadline)
            && self.client.get().is_none_or(Client::is_ready)
            && (self.active.load(Ordering::Acquire) != 0
                || self
                    .last_release
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .elapsed()
                    < IDLE_TIMEOUT)
    }
}

pub(super) struct Lease {
    slot: Arc<Slot>,
    released: AtomicBool,
}

impl Lease {
    pub fn client(&self) -> &Client {
        self.slot.client.get().expect("connected carrier")
    }

    pub fn note_request(&self) {
        self.slot.requests.fetch_add(1, Ordering::Relaxed);
    }

    pub fn release(&self) {
        if !self.released.swap(true, Ordering::Relaxed) {
            *self
                .slot
                .last_release
                .lock()
                .unwrap_or_else(PoisonError::into_inner) = Instant::now();
            self.slot.active.fetch_sub(1, Ordering::Release);
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone)]
pub(super) enum Carrier {
    Http1(AnyByteTransport),
    Shared(Arc<Lease>),
}

#[derive(Default)]
struct Registry {
    slots: Vec<Arc<Slot>>,
    sweeping: bool,
}

#[derive(Clone, Default)]
pub(in crate::networking::protocols) struct Pool {
    registry: Arc<Mutex<Registry>>,
}

impl fmt::Debug for Pool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("XHttpPool").finish_non_exhaustive()
    }
}

impl Pool {
    pub(in crate::networking::protocols) fn clear(&self) {
        let slots = std::mem::take(
            &mut self
                .registry
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .slots,
        );
        for slot in slots {
            if let Some(client) = slot.client.get() {
                client.cancel();
            }
        }
    }

    fn sweep(&self) {
        let weak = Arc::downgrade(&self.registry);
        tokio::spawn(async move {
            loop {
                sleep(SWEEP_INTERVAL, TimerPrecision::Relaxed).await;
                let Some(registry) = weak.upgrade() else {
                    break;
                };
                let mut registry = registry.lock().unwrap_or_else(PoisonError::into_inner);
                registry.slots.retain(|slot| slot.reusable());
                if registry.slots.is_empty() {
                    registry.sweeping = false;
                    break;
                }
            }
        });
    }

    fn reserve(&self, key: Key, shared: bool) -> Arc<Lease> {
        let mut registry = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        if shared && !registry.sweeping {
            registry.sweeping = true;
            self.sweep();
        }
        let slots = &mut registry.slots;
        slots.retain(|slot| slot.reusable());
        let matching = slots.iter().filter(|slot| slot.key == key);
        let spread = sample(key.limits.max_connections);
        let ready = if shared && matching.clone().count() >= spread {
            matching
                .filter(|slot| slot.active.load(Ordering::Relaxed) < slot.concurrency)
                .min_by_key(|slot| slot.active.load(Ordering::Relaxed))
                .cloned()
        } else {
            None
        };
        let slot = ready.unwrap_or_else(|| {
            let slot = Arc::new(Slot::new(key));
            if shared {
                if slots.len() >= MAX_SLOTS {
                    let index = slots
                        .iter()
                        .position(|slot| slot.active.load(Ordering::Relaxed) == 0)
                        .unwrap_or(0);
                    slots.remove(index);
                }
                slots.push(slot.clone());
            }
            slot
        });
        slot.active.fetch_add(1, Ordering::Relaxed);
        slot.uses.fetch_sub(1, Ordering::Relaxed);
        Arc::new(Lease {
            slot,
            released: AtomicBool::new(false),
        })
    }

    pub(super) async fn open(
        &self,
        endpoint: &Endpoint<'_>,
        dialer: &Dialer,
        tunnel: Option<AnyProxyConnection>,
        redial: Option<&Redial>,
    ) -> Result<Carrier> {
        if endpoint.port == 0 || endpoint.address.is_empty() {
            return Err(invalid("invalid XHTTP endpoint"));
        }
        let version = endpoint.version();
        let direct = tunnel.is_none() && redial.is_none();
        let tunnel = match (tunnel, redial) {
            (None, Some(redial)) => Some(
                redial(
                    endpoint.server.to_owned(),
                    endpoint.port,
                    version == Version::HTTP_3,
                )
                .await?,
            ),
            (tunnel, _) => tunnel,
        };
        if version == Version::HTTP_11 {
            return handshake_timeout(
                dialer,
                Wire::XHttp,
                endpoint.transport(dialer, tunnel, false),
            )
            .await
            .map(Carrier::Http1);
        }
        let limits = endpoint.settings.effective_xmux();
        let lease = self.reserve(
            Key {
                address: endpoint.address.into(),
                host: endpoint.host().into(),
                port: endpoint.port,
                resolution: endpoint.resolution,
                security: endpoint.security.clone(),
                policy: dialer.certificate_policy().revision(),
                limits,
            },
            direct,
        );
        let keepalive = (limits.h_keep_alive_period > 0).then(|| {
            (
                Duration::from_secs(limits.h_keep_alive_period as u64),
                Duration::from_secs(10),
            )
        });
        lease
            .slot
            .client
            .get_or_try_init(|| async {
                if version == Version::HTTP_3 {
                    return endpoint.quic(dialer, tunnel).await.map(Client::Http3);
                }
                let transport = endpoint.transport(dialer, tunnel, true).await?;
                http2::Client::with_settings(transport, None, keepalive)
                    .await
                    .map(Client::Http2)
            })
            .await?;
        Ok(Carrier::Shared(lease))
    }
}
