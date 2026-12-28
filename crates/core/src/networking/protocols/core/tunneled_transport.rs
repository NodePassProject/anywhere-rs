use bytes::Bytes;

use super::proxy_connection::{AnyProxyConnection, ProxyConnection};
use crate::Result;
use crate::networking::transport::ByteTransport;

#[derive(Clone, Debug)]
pub struct TunneledTransport {
    tunnel: AnyProxyConnection,
}

impl TunneledTransport {
    pub fn new(tunnel: AnyProxyConnection) -> Self {
        Self { tunnel }
    }
}

impl ByteTransport for TunneledTransport {
    type Error = crate::Error;

    fn is_ready(&self) -> bool {
        self.tunnel.is_connected()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        self.tunnel.send_raw(data).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        self.tunnel.receive_raw().await
    }

    fn cancel(&self) {
        self.tunnel.cancel();
    }
}
