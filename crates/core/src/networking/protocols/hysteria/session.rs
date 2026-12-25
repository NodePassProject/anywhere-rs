use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderValue, Request};
use tokio::time::Instant;

use super::obfuscation::Obfuscated;
use super::protocol;
use super::udp::Routes;
use super::{HysteriaCongestionControl, HysteriaObfuscation, error, invalid};
use crate::models::ProxyConfiguration;
use crate::networking::protocols::core::{
    AnyProxyConnection, Handshake, ProxyRequest, handshake_timeout,
};
use crate::networking::protocols::http3;
use crate::networking::protocols::quic::{
    QuicConfig, QuicCongestionControl, QuicConnection, QuicStream, QuicTuning, TunneledDatagrams,
};
use crate::networking::transport::{AnyByteTransport, ByteTransport, DatagramTransport, Dialer};
use crate::{ProxyError, Result, Traced, Wire};

const IDLE_TIMEOUT: Duration = Duration::from_secs(60);

pub(super) struct Inner {
    pub quic: QuicConnection,
    http: http3::Client,
    pub udp: Arc<Mutex<Routes>>,
    pub udp_supported: bool,
    last_used: Mutex<Instant>,
}

#[derive(Clone)]
pub(in crate::networking::protocols) struct Session(pub(super) Arc<Inner>);

impl Session {
    pub(super) async fn start(
        dialer: &Dialer,
        config: &ProxyConfiguration,
        tunnel: Option<AnyProxyConnection>,
    ) -> Result<Self> {
        let settings = config
            .hysteria()
            .ok_or_else(|| invalid("password not set"))?
            .runtime(config.connect_address(), config.server_port);
        if settings.password.is_empty() {
            return Err(invalid("empty password"));
        }
        if settings
            .obfuscation
            .as_ref()
            .is_some_and(|mode| mode.password().is_empty())
        {
            return Err(invalid("empty obfuscation password"));
        }
        let mut password = HeaderValue::from_str(&settings.password)
            .map_err(|_| invalid("invalid authentication header"))?;
        password.set_sensitive(true);
        let request = Request::post("https://hysteria/auth")
            .header("hysteria-auth", password)
            .header("hysteria-cc-rx", settings.client_rx_bytes_per_sec())
            .header("hysteria-padding", protocol::padding(256, 2047))
            .header("content-length", 0)
            .body(())
            .map_err(|_| invalid("invalid authentication request"))?;
        let server_name = if settings.sni.is_empty() {
            &config.server_address
        } else {
            &settings.sni
        };
        let mut options = QuicConfig::new(server_name, vec!["h3".into()]);
        options.datagrams = true;
        options.tuning = QuicTuning::hysteria(settings.congestion_control, settings.upload_mbps);
        let obfuscation = settings.obfuscation.as_ref();
        let resolution = config.dial_resolution();
        let quic = if let Some(tunnel) = tunnel {
            connect_over(dialer, TunneledDatagrams(tunnel), options, obfuscation).await?
        } else if let Some(config) = obfuscation {
            QuicConnection::connect_coded(
                dialer,
                &settings.proxy_host,
                settings.proxy_port,
                resolution,
                options,
                super::obfuscation::codec(config)?,
            )
            .await?
        } else {
            QuicConnection::connect(
                dialer,
                &settings.proxy_host,
                settings.proxy_port,
                resolution,
                options,
            )
            .await?
        };
        let http = http3::Client::connect(quic.clone()).await?;
        let response = http.request(request, true).await?.response().await?;
        if response.status().as_u16() != 233 {
            return Err(error(ProxyError::AuthenticationRejected {
                status: Some(i32::from(response.status().as_u16())),
                detail: None,
            }));
        }
        let header = |name: &str| {
            response
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or("")
        };
        let udp_supported = header("hysteria-udp").eq_ignore_ascii_case("true");
        if settings.congestion_control == HysteriaCongestionControl::Brutal {
            let server = header("hysteria-cc-rx");
            let client = settings.upload_bytes_per_sec();
            if server.eq_ignore_ascii_case("auto") || client == 0 {
                quic.set_congestion_control(QuicCongestionControl::Cubic)?;
            } else {
                let rx = server.parse::<u64>().unwrap_or(0);
                quic.set_brutal_bandwidth(if rx == 0 { client } else { client.min(rx) })?;
            }
        }
        let udp = Arc::new(Mutex::new(Routes::default()));
        if udp_supported {
            tokio::spawn(Routes::dispatch(udp.clone(), quic.clone()));
        }
        Ok(Self(Arc::new(Inner {
            quic,
            http,
            udp,
            udp_supported,
            last_used: Mutex::new(Instant::now()),
        })))
    }

    pub(super) fn is_ready(&self) -> bool {
        self.0.http.is_ready()
    }

    pub(super) fn expired(&self) -> bool {
        Arc::strong_count(&self.0) == 1
            && self
                .0
                .last_used
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed()
                >= IDLE_TIMEOUT
    }

    pub(super) fn close(&self) {
        self.0.http.cancel();
    }

    pub async fn open(
        &self,
        dialer: &Dialer,
        request: ProxyRequest<'_>,
    ) -> Result<AnyProxyConnection> {
        let (host, port) = request.destination();
        let subject = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let operation = match request {
            ProxyRequest::Tcp { .. } => "TCP open",
            ProxyRequest::Udp { .. } => "UDP open",
        };
        self.connect(dialer, request)
            .await
            .traced(Wire::Hysteria, operation, Some(subject))
    }

    async fn connect(
        &self,
        dialer: &Dialer,
        request: ProxyRequest<'_>,
    ) -> Result<AnyProxyConnection> {
        let (host, port) = request.destination();
        let address = protocol::destination(host, port)?;
        match request {
            ProxyRequest::Udp { .. } => self
                .0
                .udp
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .open(self.clone(), address),
            ProxyRequest::Tcp { initial_data, .. } => {
                handshake_timeout(dialer, Wire::Hysteria, async {
                    let stream = TcpStream {
                        stream: self.0.quic.open_bi().await?,
                        _session: self.clone(),
                    };
                    let mut handshake =
                        Handshake::new(Wire::Hysteria, AnyByteTransport::new(stream));
                    protocol::tcp_handshake(&mut handshake, &address).await?;
                    handshake.finish().with_initial_data(initial_data).await
                })
                .await
            }
        }
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        *self
            .0
            .last_used
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }
}

async fn connect_over(
    dialer: &Dialer,
    transport: impl DatagramTransport,
    options: QuicConfig,
    obfuscation: Option<&HysteriaObfuscation>,
) -> Result<QuicConnection> {
    if let Some(config) = obfuscation {
        QuicConnection::connect_over(dialer, Obfuscated::new(transport, config)?, options).await
    } else {
        QuicConnection::connect_over(dialer, transport, options).await
    }
}

struct TcpStream {
    stream: QuicStream,
    _session: Session,
}

impl ByteTransport for TcpStream {
    fn is_ready(&self) -> bool {
        self.stream.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.stream.send(data).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.stream.receive().await
    }

    fn cancel(&self) {
        self.stream.reset(0x100);
    }

    fn close(&self) {
        self.stream.close(0x100);
    }
}
