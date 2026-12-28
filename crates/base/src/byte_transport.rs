use std::future::Future;

use bytes::Bytes;

pub trait ByteTransport: Send + Sync + 'static {
    type Error: Send + 'static;

    fn is_ready(&self) -> bool {
        true
    }

    fn send(&self, data: Bytes) -> impl Future<Output = Result<(), Self::Error>> + Send;

    fn receive(&self) -> impl Future<Output = Result<Option<Bytes>, Self::Error>> + Send;

    fn send_direct(&self, data: Bytes) -> impl Future<Output = Result<(), Self::Error>> + Send {
        self.send(data)
    }

    fn receive_direct(&self) -> impl Future<Output = Result<Option<Bytes>, Self::Error>> + Send {
        self.receive()
    }

    fn send_now(&self, _data: &[u8]) -> bool {
        false
    }

    fn cancel(&self);
}
