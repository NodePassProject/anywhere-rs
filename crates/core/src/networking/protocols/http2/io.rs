use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::Result;
use crate::networking::transport::{AnyByteTransport, BoxFuture, ByteTransport};

pub(super) struct TransportIo {
    transport: AnyByteTransport,
    read: Option<BoxFuture<'static, Result<Option<Bytes>>>>,
    write: Option<BoxFuture<'static, Result<()>>>,
    buffered: Bytes,
}

impl TransportIo {
    pub fn new(transport: AnyByteTransport) -> Self {
        Self {
            transport,
            read: None,
            write: None,
            buffered: Bytes::new(),
        }
    }
}

impl Drop for TransportIo {
    fn drop(&mut self) {
        self.transport.cancel();
    }
}

impl AsyncRead for TransportIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.buffered.is_empty() && buf.remaining() != 0 {
            let read = this.read.get_or_insert_with(|| {
                let transport = this.transport.clone();
                Box::pin(async move { transport.receive().await })
            });
            let result = ready!(read.as_mut().poll(cx));
            this.read = None;
            this.buffered = result.map_err(io::Error::other)?.unwrap_or_default();
        }
        let n = this.buffered.len().min(buf.remaining());
        buf.put_slice(&this.buffered.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for TransportIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        ready!(self.as_mut().poll_flush(cx))?;
        if !buf.is_empty() {
            let transport = self.transport.clone();
            let data = Bytes::copy_from_slice(buf);
            self.write = Some(Box::pin(async move { transport.send(data).await }));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Some(write) = &mut self.write {
            let result = ready!(write.as_mut().poll(cx));
            self.write = None;
            result.map_err(io::Error::other)?;
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.poll_flush(cx)
    }
}
