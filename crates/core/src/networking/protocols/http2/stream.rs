use std::future::poll_fn;
use std::sync::{Arc, Mutex, PoisonError};

use bytes::Bytes;
use h2::client::ResponseFuture;
use h2::{Reason, RecvStream, SendStream};
use http::{HeaderMap, Response};
use tokio::sync::{Mutex as AsyncMutex, watch};

use super::{Driver, closed, failure};
use crate::Result;
use crate::networking::transport::ByteTransport;

#[derive(Debug)]
enum Reader {
    Pending(ResponseFuture),
    Open(Response<()>, RecvStream),
    Finished(Response<()>, Option<HeaderMap>),
    Cancelled,
}

impl Reader {
    async fn headers(&mut self) -> Result<&Response<()>> {
        if let Self::Pending(pending) = self {
            let (parts, body) = pending.await.map_err(failure)?.into_parts();
            *self = Self::Open(Response::from_parts(parts, ()), body);
        }
        match self {
            Self::Open(response, _) | Self::Finished(response, _) => Ok(response),
            Self::Cancelled => Err(closed()),
            Self::Pending(_) => unreachable!(),
        }
    }

    async fn read(&mut self) -> Result<Option<Bytes>> {
        self.headers().await?;
        let Self::Open(response, body) = self else {
            return Ok(None);
        };
        while let Some(data) = body.data().await {
            let data = data.map_err(failure)?;
            if !data.is_empty() {
                body.flow_control()
                    .release_capacity(data.len())
                    .map_err(failure)?;
                return Ok(Some(data));
            }
        }
        let trailers = body.trailers().await.map_err(failure)?;
        *self = Self::Finished(std::mem::take(response), trailers);
        Ok(None)
    }
}

#[derive(Debug)]
pub struct Stream {
    driver: Mutex<Option<Arc<Driver>>>,
    reader: AsyncMutex<Reader>,
    writer: AsyncMutex<SendStream<Bytes>>,
    cancelled: watch::Sender<bool>,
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
    pub(super) fn new(
        driver: Arc<Driver>,
        response: ResponseFuture,
        send: SendStream<Bytes>,
    ) -> Self {
        Self {
            driver: Mutex::new(Some(driver)),
            reader: AsyncMutex::new(Reader::Pending(response)),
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
        match &*self.reader.lock().await {
            Reader::Finished(_, trailers) => trailers.clone(),
            _ => None,
        }
    }

    pub async fn send_data(&self, mut data: Bytes, end_stream: bool) -> Result<()> {
        self.run(async {
            let mut pending;
            let mut sender = self.writer.lock().await;
            if data.is_empty() && end_stream {
                return sender.send_data(data, true).map_err(failure);
            }
            pending = PendingWrite(Some(self));
            while !data.is_empty() {
                sender.reserve_capacity(data.len().min(64 * 1024));
                while sender.capacity() == 0 {
                    poll_fn(|cx| sender.poll_capacity(cx))
                        .await
                        .ok_or_else(closed)?
                        .map_err(failure)?;
                }
                let chunk = data.split_to(data.len().min(sender.capacity()));
                sender
                    .send_data(chunk, end_stream && data.is_empty())
                    .map_err(failure)?;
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
        self.driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .is_some_and(|driver| driver.is_ready())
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
        if let Ok(mut sender) = self.writer.try_lock() {
            sender.send_reset(Reason::CANCEL);
        }
        if let Ok(mut reader) = self.reader.try_lock() {
            *reader = Reader::Cancelled;
        }
        self.driver
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }
}
