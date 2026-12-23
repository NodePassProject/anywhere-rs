use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;

use crate::Result;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

pub trait ByteTransport: Send + Sync + 'static {
    fn is_ready(&self) -> bool {
        true
    }

    fn send(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send;

    fn receive(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send;

    fn send_direct(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.send(data)
    }

    fn receive_direct(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.receive()
    }

    fn send_now(&self, _data: &[u8]) -> bool {
        false
    }

    fn cancel(&self);

    /// Ends the connection but still delivers what was sent. `cancel` has no effect afterwards.
    fn close(&self) {
        self.cancel();
    }
}

trait ErasedByteTransport: Send + Sync {
    fn is_ready(&self) -> bool;
    fn send_now(&self, data: &[u8]) -> bool;
    fn send(&self, data: Bytes) -> BoxFuture<'_, Result<()>>;
    fn receive(&self) -> BoxFuture<'_, Result<Option<Bytes>>>;
    fn send_direct(&self, data: Bytes) -> BoxFuture<'_, Result<()>>;
    fn receive_direct(&self) -> BoxFuture<'_, Result<Option<Bytes>>>;
    fn cancel(&self);
    fn close(&self);
}

impl<T: ByteTransport> ErasedByteTransport for T {
    fn is_ready(&self) -> bool {
        ByteTransport::is_ready(self)
    }

    fn send(&self, data: Bytes) -> BoxFuture<'_, Result<()>> {
        Box::pin(ByteTransport::send(self, data))
    }

    fn receive(&self) -> BoxFuture<'_, Result<Option<Bytes>>> {
        Box::pin(ByteTransport::receive(self))
    }

    fn send_direct(&self, data: Bytes) -> BoxFuture<'_, Result<()>> {
        Box::pin(ByteTransport::send_direct(self, data))
    }

    fn receive_direct(&self) -> BoxFuture<'_, Result<Option<Bytes>>> {
        Box::pin(ByteTransport::receive_direct(self))
    }

    fn send_now(&self, data: &[u8]) -> bool {
        ByteTransport::send_now(self, data)
    }

    fn cancel(&self) {
        ByteTransport::cancel(self);
    }

    fn close(&self) {
        ByteTransport::close(self);
    }
}

#[derive(Clone)]
pub struct AnyByteTransport(Arc<dyn ErasedByteTransport>);

impl AnyByteTransport {
    pub fn new(transport: impl ByteTransport) -> Self {
        Self(Arc::new(transport))
    }
}

impl ByteTransport for AnyByteTransport {
    fn is_ready(&self) -> bool {
        self.0.is_ready()
    }

    fn send(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.0.send(data)
    }

    fn receive(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.0.receive()
    }

    fn send_direct(&self, data: Bytes) -> impl Future<Output = Result<()>> + Send {
        self.0.send_direct(data)
    }

    fn receive_direct(&self) -> impl Future<Output = Result<Option<Bytes>>> + Send {
        self.0.receive_direct()
    }

    fn send_now(&self, data: &[u8]) -> bool {
        self.0.send_now(data)
    }

    fn cancel(&self) {
        self.0.cancel();
    }

    fn close(&self) {
        self.0.close();
    }
}

impl fmt::Debug for AnyByteTransport {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AnyByteTransport")
            .field("is_ready", &self.0.is_ready())
            .finish()
    }
}
