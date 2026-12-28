use std::sync::{Mutex, PoisonError};

use bytes::{Bytes, BytesMut};

use super::protocol::{COMMAND_TCP, build_request_header, password_key};
use crate::Result;
use crate::networking::protocols::core::ProxyConnection;
use crate::networking::transport::ByteTransport;

#[derive(Debug)]
pub struct TrojanConnection<T> {
    transport: T,
    send_turn: tokio::sync::Mutex<()>,
    pending_header: Mutex<Option<Vec<u8>>>,
}

impl<T: ByteTransport<Error = crate::Error>> TrojanConnection<T> {
    pub fn new(
        transport: T,
        password: &str,
        destination_host: &str,
        destination_port: u16,
    ) -> Self {
        let header = build_request_header(
            &password_key(password),
            COMMAND_TCP,
            destination_host,
            destination_port,
        );
        Self {
            transport,
            send_turn: tokio::sync::Mutex::new(()),
            pending_header: Mutex::new(Some(header)),
        }
    }
}

impl<T: ByteTransport<Error = crate::Error>> ProxyConnection for TrojanConnection<T> {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let header = self
            .pending_header
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        let payload = match header {
            Some(header) => {
                let mut joined = BytesMut::with_capacity(header.len() + data.len());
                joined.extend_from_slice(&header);
                joined.extend_from_slice(&data);
                joined.freeze()
            }
            None => data,
        };
        self.transport.send(payload).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        self.transport.receive().await
    }

    fn cancel(&self) {
        self.transport.cancel();
    }
}
