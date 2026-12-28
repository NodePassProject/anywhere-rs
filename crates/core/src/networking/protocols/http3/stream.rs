use std::fmt;
use std::sync::{Mutex, PoisonError};

use bytes::{Buf, Bytes};
use h3::client::RequestStream;
use h3::error::Code;
use http::{HeaderMap, Response};
use tokio::sync::{Mutex as AsyncMutex, watch};

use super::transport::Io;
use super::{Client, closed, failure};
use crate::Result;
use crate::networking::transport::ByteTransport;

type Half = RequestStream<Io, Bytes>;

struct Reader {
    stream: Half,
    response: Option<Response<()>>,
    trailers: Option<HeaderMap>,
    data_done: bool,
    finished: bool,
}

impl Reader {
    async fn headers(&mut self) -> Result<&Response<()>> {
        if let Some(ref response) = self.response {
            return Ok(response);
        }
        loop {
            let response = self.stream.recv_response().await.map_err(failure)?;
            if !response.status().is_informational() {
                return Ok(self.response.insert(response));
            }
        }
    }

    async fn read(&mut self) -> Result<Option<Bytes>> {
        self.headers().await?;
        if !self.data_done {
            while let Some(mut data) = self.stream.recv_data().await.map_err(failure)? {
                if data.has_remaining() {
                    return Ok(Some(data.copy_to_bytes(data.remaining())));
                }
            }
            self.data_done = true;
        }
        if !self.finished {
            self.trailers = self.stream.recv_trailers().await.map_err(failure)?;
            self.finished = true;
        }
        Ok(None)
    }
}

pub struct Stream {
    client: Mutex<Option<Client>>,
    reader: AsyncMutex<Reader>,
    writer: AsyncMutex<Half>,
    cancelled: watch::Sender<bool>,
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Http3Stream")
            .field("is_ready", &self.is_ready())
            .finish()
    }
}

struct PendingWrite<'a>(Option<&'a Stream>);

impl Drop for PendingWrite<'_> {
    fn drop(&mut self) {
        if let Some(stream) = self.0 {
            stream.cancel();
        }
    }
}

impl Stream {
    pub(super) fn new(client: Client, stream: Half) -> Self {
        let (send, recv) = stream.split();
        Self {
            client: Mutex::new(Some(client)),
            reader: AsyncMutex::new(Reader {
                stream: recv,
                response: None,
                trailers: None,
                data_done: false,
                finished: false,
            }),
            writer: AsyncMutex::new(send),
            cancelled: watch::Sender::new(false),
        }
    }

    async fn run<T>(&self, operation: impl Future<Output = Result<T>>) -> Result<T> {
        let mut cancelled = self.cancelled.subscribe();
        let result = tokio::select! {
            biased;
            () = async { let _ = cancelled.wait_for(|&value| value).await; } => Err(closed()),
            result = operation => result,
        };
        if result.is_err() {
            self.cancel();
        }
        result
    }

    pub async fn response(&self) -> Result<Response<()>> {
        self.run(async { self.reader.lock().await.headers().await.cloned() })
            .await
    }

    pub async fn trailers(&self) -> Option<HeaderMap> {
        self.reader.lock().await.trailers.clone()
    }

    pub async fn send_data(&self, mut data: Bytes, end_stream: bool) -> Result<()> {
        self.run(async {
            let mut pending;
            let mut writer = self.writer.lock().await;
            pending = PendingWrite(Some(self));
            while !data.is_empty() {
                let chunk = data.split_to(data.len().min(64 * 1024));
                writer.send_data(chunk).await.map_err(failure)?;
            }
            if end_stream {
                writer.finish().await.map_err(failure)?;
            }
            pending.0.take();
            Ok(())
        })
        .await
    }
}

impl ByteTransport for Stream {
    type Error = crate::Error;

    fn is_ready(&self) -> bool {
        self.client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(Client::is_ready)
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.send_data(data, false).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.run(async { self.reader.lock().await.read().await })
            .await
    }

    fn cancel(&self) {
        self.cancelled.send_replace(true);
        if let Ok(mut writer) = self.writer.try_lock() {
            writer.stop_stream(Code::H3_REQUEST_CANCELLED);
        } else if let Ok(mut reader) = self.reader.try_lock() {
            reader.stream.stop_sending(Code::H3_REQUEST_CANCELLED);
        }
        self.client
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}
