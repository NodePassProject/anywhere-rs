use std::future::Future;

use bytes::Bytes;

use crate::Result;

pub trait DatagramTransport: Send + Sync + 'static {
    fn is_ready(&self) -> bool;

    fn send(&self, datagram: Bytes) -> impl Future<Output = Result<()>> + Send;

    fn send_batch(&self, datagrams: &[Bytes]) -> impl Future<Output = Result<()>> + Send {
        async move {
            for datagram in datagrams {
                self.send(datagram.clone()).await?;
            }
            Ok(())
        }
    }

    fn receive(&self) -> impl Future<Output = Result<Bytes>> + Send;

    fn receive_batch(
        &self,
        _limit: usize,
        datagrams: &mut Vec<Bytes>,
    ) -> impl Future<Output = Result<()>> + Send {
        async move {
            datagrams.push(self.receive().await?);
            Ok(())
        }
    }

    fn cancel(&self);
}
