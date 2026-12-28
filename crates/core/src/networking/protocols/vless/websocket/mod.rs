mod frame;

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anywhere_runtime::timing::{TimerPrecision, sleep};
use bytes::Bytes;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;

use super::http_upgrade::Upgrade;
use crate::models::WebSocketConfiguration;
use crate::networking::transport::{AnyByteTransport, ByteTransport};
use crate::{AnywhereError, Error, ProxyError, Result, Traced, Wire};
use frame::{BINARY, CLOSE, PING, PONG, Reader, close_status, encode, violation};

fn error(reason: ProxyError) -> Error {
    AnywhereError::Proxy(Wire::WebSocket, reason).into()
}

pub async fn connect(
    transport: AnyByteTransport,
    settings: &WebSocketConfiguration,
    fallback_host: &str,
    mut initial_data: Bytes,
) -> Result<AnyByteTransport> {
    let limit = usize::try_from(settings.max_early_data).unwrap_or_default();
    let early = initial_data.split_to(initial_data.len().min(limit));
    let stream = Upgrade::WebSocket(settings, &early)
        .perform(transport, fallback_host)
        .await?;
    if !initial_data.is_empty() {
        stream
            .send(encode(BINARY, &initial_data))
            .await
            .inspect_err(|_| stream.cancel())
            .traced(Wire::Vless, "handshake", None)?;
    }
    let heartbeat = (settings.heartbeat_period > 0).then(|| {
        let transport = stream.clone();
        let period = Duration::from_secs(u64::from(settings.heartbeat_period));
        tokio::spawn(async move {
            loop {
                sleep(period, TimerPrecision::Relaxed).await;
                if transport.send(encode(PING, &[])).await.is_err() {
                    break;
                }
            }
        })
    });
    Ok(AnyByteTransport::new(WebSocket {
        transport: stream,
        reader: Mutex::default(),
        closed: AtomicBool::new(false),
        heartbeat,
    }))
}

struct WebSocket {
    transport: AnyByteTransport,
    reader: Mutex<Reader>,
    closed: AtomicBool,
    heartbeat: Option<JoinHandle<()>>,
}

impl WebSocket {
    fn close(&self) {
        self.closed.store(true, Ordering::Release);
        if let Some(heartbeat) = &self.heartbeat {
            heartbeat.abort();
        }
    }

    async fn read(&self) -> Result<Option<Bytes>> {
        let mut reader = self.reader.lock().await;
        while !self.closed.load(Ordering::Acquire) {
            match reader.extract()? {
                Some((PING, data)) => self.transport.send(encode(PONG, &data)).await?,
                Some((PONG, _)) => (),
                Some((CLOSE, data)) => {
                    let failure = close_status(&data)?;
                    self.close();
                    let _ = self.transport.send(encode(CLOSE, &data)).await;
                    return failure.map_or(Ok(None), Err);
                }
                Some((_, data)) if !data.is_empty() => return Ok(Some(data)),
                Some(_) => (),
                None => {
                    let Some(chunk) = self
                        .transport
                        .receive()
                        .await?
                        .filter(|bytes| !bytes.is_empty())
                    else {
                        self.close();
                        if reader.incomplete() {
                            return Err(violation("truncated WebSocket frame or message"));
                        }
                        break;
                    };
                    reader.push(chunk);
                }
            }
        }
        Ok(None)
    }
}

impl Drop for WebSocket {
    fn drop(&mut self) {
        self.close();
    }
}

impl ByteTransport for WebSocket {
    type Error = crate::Error;

    fn is_ready(&self) -> bool {
        !self.closed.load(Ordering::Acquire) && self.transport.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(error(ProxyError::StreamClosed));
        }
        self.transport
            .send(encode(BINARY, &data))
            .await
            .inspect_err(|_| self.cancel())
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.read().await.inspect_err(|_| self.cancel())
    }

    fn cancel(&self) {
        self.close();
        self.transport.cancel();
    }
}
