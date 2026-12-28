use std::sync::{Mutex, PoisonError};

use bytes::{Bytes, BytesMut};

use super::protocol::{
    COMMAND_UDP, PASSWORD_KEY_LEN, build_request_header, encode_udp_packet, password_key,
    try_decode_udp_packet,
};
use crate::Result;
use crate::networking::protocols::core::ProxyConnection;
use crate::networking::transport::ByteTransport;

#[derive(Debug)]
pub struct TrojanUdpConnection<T> {
    transport: T,
    password_key: [u8; PASSWORD_KEY_LEN],
    destination_host: String,
    destination_port: u16,
    send_turn: tokio::sync::Mutex<()>,
    header_sent: Mutex<bool>,
    receive_buffer: Mutex<BytesMut>,
}

impl<T: ByteTransport<Error = crate::Error>> TrojanUdpConnection<T> {
    pub fn new(
        transport: T,
        password: &str,
        destination_host: &str,
        destination_port: u16,
    ) -> Self {
        Self {
            transport,
            password_key: password_key(password),
            destination_host: destination_host.into(),
            destination_port,
            send_turn: tokio::sync::Mutex::new(()),
            header_sent: Mutex::new(false),
            receive_buffer: Mutex::new(BytesMut::new()),
        }
    }

    fn frame(&self, payload: &[u8]) -> Result<Bytes> {
        let mut header_sent = self
            .header_sent
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut framed = if *header_sent {
            Vec::with_capacity(payload.len() + 1 + 1 + self.destination_host.len() + 2 + 4)
        } else {
            build_request_header(
                &self.password_key,
                COMMAND_UDP,
                &self.destination_host,
                self.destination_port,
            )
        };
        encode_udp_packet(
            &self.destination_host,
            self.destination_port,
            payload,
            &mut framed,
        )?;
        *header_sent = true;
        Ok(Bytes::from(framed))
    }

    fn next_packet(&self) -> Result<Option<Bytes>> {
        let mut buffer = self
            .receive_buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let Some(packet) = try_decode_udp_packet(&buffer)? else {
            return Ok(None);
        };
        let mut consumed = buffer.split_to(packet.consumed);
        Ok(Some(consumed.split_off(packet.payload.start).freeze()))
    }
}

impl<T: ByteTransport<Error = crate::Error>> ProxyConnection for TrojanUdpConnection<T> {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let framed = self.frame(&data)?;
        self.transport.send(framed).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        loop {
            if let Some(payload) = self.next_packet()? {
                return Ok(Some(payload));
            }
            let Some(data) = self.transport.receive().await? else {
                return Ok(None);
            };
            if data.is_empty() {
                return Ok(None);
            }
            self.receive_buffer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(&data);
        }
    }

    fn cancel(&self) {
        self.receive_buffer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clear();
        self.transport.cancel();
    }
}
