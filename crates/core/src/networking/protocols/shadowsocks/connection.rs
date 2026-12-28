use std::sync::{Mutex, PoisonError};

use bytes::Bytes;

use super::aead::{ShadowsocksAeadReader, ShadowsocksAeadWriter};
use super::cipher::ShadowsocksCipher;
use super::configuration::ShadowsocksConfiguration;
use super::invalid_configuration;
use super::key_derivation::{decode_psk_list, derive_key};
use super::protocol::build_address_header;
use super::shadowsocks2022::Shadowsocks2022Connection;
use crate::Result;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection};
use crate::networking::transport::ByteTransport;

#[derive(Debug)]
struct SendState {
    address_header: Option<Vec<u8>>,
    writer: ShadowsocksAeadWriter,
}

#[derive(Debug)]
pub struct ShadowsocksConnection<T> {
    transport: T,
    is_plain: bool,
    send_turn: tokio::sync::Mutex<()>,
    send_state: Mutex<SendState>,
    reader: Mutex<ShadowsocksAeadReader>,
}

impl<T: ByteTransport<Error = crate::Error>> ShadowsocksConnection<T> {
    pub fn new(
        transport: T,
        cipher: ShadowsocksCipher,
        master_key: &[u8],
        address_header: Vec<u8>,
    ) -> Result<Self> {
        Ok(Self {
            transport,
            is_plain: cipher == ShadowsocksCipher::None,
            send_turn: tokio::sync::Mutex::new(()),
            send_state: Mutex::new(SendState {
                address_header: Some(address_header),
                writer: ShadowsocksAeadWriter::new(cipher, master_key)?,
            }),
            reader: Mutex::new(ShadowsocksAeadReader::new(cipher, master_key)),
        })
    }
}

impl<T: ByteTransport<Error = crate::Error>> ProxyConnection for ShadowsocksConnection<T> {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let sealed = {
            let mut state = self
                .send_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match state.address_header.take() {
                Some(header) => state.writer.seal(&[&header, &data])?,
                None if self.is_plain => data,
                None => state.writer.seal(&[&data])?,
            }
        };
        self.transport.send(sealed).await
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        loop {
            let Some(data) = self.transport.receive().await? else {
                return Ok(None);
            };
            if data.is_empty() {
                return Ok(None);
            }
            let plaintext = self
                .reader
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .open(data)?;
            if !plaintext.is_empty() {
                return Ok(Some(plaintext));
            }
        }
    }

    fn cancel(&self) {
        self.transport.cancel();
    }
}

pub fn open<T: ByteTransport<Error = crate::Error>>(
    transport: T,
    configuration: &ShadowsocksConfiguration,
    destination_host: &str,
    destination_port: u16,
) -> Result<AnyProxyConnection> {
    let cipher = configuration
        .cipher()
        .ok_or_else(|| invalid_configuration(format!("unknown method {}", configuration.method)))?;
    let address_header = build_address_header(destination_host, destination_port)?;
    if cipher.is_ss2022() {
        let psk_list = decode_psk_list(&configuration.password, cipher.key_len())
            .ok_or_else(|| invalid_configuration("malformed Shadowsocks 2022 PSK"))?;
        return Ok(AnyProxyConnection::new(Shadowsocks2022Connection::new(
            transport,
            cipher,
            psk_list,
            address_header,
        )));
    }
    let master_key = derive_key(&configuration.password, cipher.key_len());
    Ok(AnyProxyConnection::new(ShadowsocksConnection::new(
        transport,
        cipher,
        &master_key,
        address_header,
    )?))
}
