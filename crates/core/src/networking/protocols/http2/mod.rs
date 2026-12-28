mod io;
mod stream;

use std::future::poll_fn;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anywhere_runtime::timing::{TimerPrecision, sleep, timeout};
use bytes::Bytes;
use h2::client::{Builder, SendRequest};
use http::{Request, Version};
use tokio::sync::Mutex;
use tokio::task::AbortHandle;

use self::io::TransportIo;
use crate::networking::transport::AnyByteTransport;
use crate::{AnywhereError, Error, ProxyError, Result, Wire};
pub use stream::Stream;

const WINDOW: u32 = 4 * 1024 * 1024;

#[derive(Debug)]
struct Driver {
    task: AbortHandle,
    cancelled: AtomicBool,
}

impl Driver {
    fn is_ready(&self) -> bool {
        !self.cancelled.load(Ordering::Acquire) && !self.task.is_finished()
    }
}

impl Drop for Driver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

#[derive(Clone, Debug)]
pub struct Client {
    sender: Arc<Mutex<SendRequest<Bytes>>>,
    driver: Arc<Driver>,
}

impl Client {
    pub async fn connect(transport: AnyByteTransport) -> Result<Self> {
        Self::with_settings(transport, None, None).await
    }

    pub(super) async fn with_settings(
        transport: AnyByteTransport,
        window: Option<u32>,
        keepalive: Option<(Duration, Duration)>,
    ) -> Result<Self> {
        let (sender, mut connection) = Builder::new()
            .enable_push(false)
            .initial_max_send_streams(0)
            .initial_window_size(window.unwrap_or(WINDOW))
            .initial_connection_window_size(WINDOW * 4)
            .max_header_list_size(64 * 1024)
            .handshake(TransportIo::new(transport))
            .await
            .map_err(failure)?;
        let task = tokio::spawn(async move {
            if let (Some((interval, deadline)), Some(mut ping)) =
                (keepalive, connection.ping_pong())
            {
                let monitor = async move {
                    loop {
                        sleep(interval, TimerPrecision::Relaxed).await;
                        if !matches!(
                            timeout(
                                deadline,
                                TimerPrecision::Relaxed,
                                ping.ping(h2::Ping::opaque())
                            )
                            .await,
                            Ok(Ok(_))
                        ) {
                            break;
                        }
                    }
                };
                tokio::select! { _ = connection => {}, () = monitor => {} }
            } else {
                let _ = connection.await;
            }
        });
        Ok(Self {
            sender: Arc::new(Mutex::new(sender)),
            driver: Arc::new(Driver {
                task: task.abort_handle(),
                cancelled: AtomicBool::new(false),
            }),
        })
    }

    pub async fn request(&self, mut request: Request<()>, end_stream: bool) -> Result<Stream> {
        if !self.is_ready() {
            return Err(closed());
        }
        *request.version_mut() = Version::HTTP_2;
        let mut sender = self.sender.lock().await;
        poll_fn(|cx| sender.poll_ready(cx)).await.map_err(failure)?;
        let (response, send) = sender.send_request(request, end_stream).map_err(failure)?;
        Ok(Stream::new(self.driver.clone(), response, send))
    }

    pub fn is_ready(&self) -> bool {
        self.driver.is_ready()
    }

    pub fn cancel(&self) {
        self.driver.cancelled.store(true, Ordering::Release);
        self.driver.task.abort();
    }

    pub(super) fn is_idle(&self) -> bool {
        Arc::strong_count(&self.driver) == 1
    }
}

fn failure(err: h2::Error) -> Error {
    let reason = if err.is_go_away() {
        ProxyError::Goaway
    } else if err.is_reset() {
        ProxyError::StreamReset {
            code: err.reason().unwrap_or(h2::Reason::INTERNAL_ERROR).into(),
        }
    } else if err.is_io() {
        if let Some(source) = err
            .get_io()
            .and_then(|e| e.get_ref())
            .and_then(|e| e.downcast_ref::<Error>())
        {
            return source.clone();
        }
        ProxyError::ConnectionClosed {
            detail: Some(err.to_string()),
        }
    } else {
        ProxyError::ProtocolViolation {
            detail: err.to_string(),
        }
    };
    AnywhereError::Proxy(Wire::Http2, reason).into()
}

fn closed() -> Error {
    AnywhereError::Proxy(Wire::Http2, ProxyError::StreamClosed).into()
}
