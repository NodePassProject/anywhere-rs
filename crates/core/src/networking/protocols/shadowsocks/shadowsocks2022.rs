use std::sync::{Mutex, OnceLock, PoisonError};

use bytes::Bytes;

use super::aead::{ChunkCipher, MAX_PAYLOAD_LEN};
use super::cipher::ShadowsocksCipher;
use super::cipher_error;
use super::key_derivation::{blake3_hash16, derive_identity_subkey, derive_session_key};
use crate::crypto::aead::TAG_LEN;
use crate::crypto::digest::constant_time_eq;
use crate::crypto::{aes, random};
use crate::networking::protocols::core::ProxyConnection;
use crate::networking::transport::ByteTransport;
use crate::utilities::unix_time;
use crate::{CipherError, Result};

pub(super) const HEADER_TYPE_CLIENT: u8 = 0;
pub(super) const HEADER_TYPE_SERVER: u8 = 1;
pub(super) const MAX_PADDING_LEN: usize = 900;
pub(super) const MAX_TIMESTAMP_DIFF: u64 = 30;
const COMPACT_THRESHOLD: usize = 4096;

pub(super) fn is_fresh(epoch: u64) -> bool {
    unix_time().abs_diff(epoch) <= MAX_TIMESTAMP_DIFF
}

#[derive(Debug)]
struct Keys {
    cipher: ShadowsocksCipher,
    psk_list: Vec<Vec<u8>>,
    psk_hashes: Vec<[u8; 16]>,
    request_salt: OnceLock<Vec<u8>>,
}

impl Keys {
    fn psk(&self) -> &[u8] {
        self.psk_list.last().map_or(&[], Vec::as_slice)
    }
}

#[derive(Debug)]
struct SendState {
    address_header: Option<Vec<u8>>,
    cipher: Option<ChunkCipher>,
}

impl SendState {
    fn seal(&mut self, keys: &Keys, payload: &[u8]) -> Result<Bytes> {
        if let Some(address_header) = self.address_header.take() {
            return self.build_request(keys, payload, &address_header);
        }
        let sealer = self
            .cipher
            .as_mut()
            .ok_or_else(|| cipher_error(CipherError::EncryptionFailed))?;
        let mut output =
            Vec::with_capacity(ChunkCipher::sealed_len(payload.len(), MAX_PAYLOAD_LEN));
        sealer.seal_chunks(&[payload], MAX_PAYLOAD_LEN, &mut output)?;
        Ok(Bytes::from(output))
    }

    fn build_request(
        &mut self,
        keys: &Keys,
        payload: &[u8],
        address_header: &[u8],
    ) -> Result<Bytes> {
        let key_len = keys.cipher.key_len();
        let salt = random::bytes(key_len);
        let session_key = derive_session_key(keys.psk(), &salt, key_len);
        let mut sealer = ChunkCipher::new(keys.cipher, &session_key)?;

        let first_payload_len = payload.len().min(0xFFFF - address_header.len() - 2);
        let padding_len = if first_payload_len < MAX_PADDING_LEN {
            random::below(MAX_PADDING_LEN as u32) as usize + 1
        } else {
            0
        };
        let variable_header_len = address_header.len() + 2 + padding_len + first_payload_len;
        let (first_payload, rest) = payload.split_at(first_payload_len);

        let mut output = Vec::with_capacity(
            salt.len()
                + (keys.psk_list.len() - 1) * aes::BLOCK_LEN
                + 11
                + TAG_LEN
                + variable_header_len
                + TAG_LEN
                + ChunkCipher::sealed_len(rest.len(), MAX_PAYLOAD_LEN),
        );
        output.extend_from_slice(&salt);

        for (index, psk_hash) in keys.psk_hashes.iter().enumerate() {
            let identity_subkey = derive_identity_subkey(&keys.psk_list[index], &salt, key_len);
            let header = aes::encrypt_block(&identity_subkey, psk_hash)
                .map_err(|_| cipher_error(CipherError::EncryptionFailed))?;
            output.extend_from_slice(&header);
        }

        let start = output.len();
        output.push(HEADER_TYPE_CLIENT);
        output.extend_from_slice(&unix_time().to_be_bytes());
        output.extend_from_slice(&(variable_header_len as u16).to_be_bytes());
        sealer.seal_tail(&mut output, start)?;

        let start = output.len();
        output.extend_from_slice(address_header);
        output.extend_from_slice(&(padding_len as u16).to_be_bytes());
        output.resize(output.len() + padding_len, 0);
        output.extend_from_slice(first_payload);
        sealer.seal_tail(&mut output, start)?;

        sealer.seal_chunks(&[rest], MAX_PAYLOAD_LEN, &mut output)?;

        let _ = keys.request_salt.set(salt);
        self.cipher = Some(sealer);
        Ok(Bytes::from(output))
    }
}

#[derive(Debug, Default)]
struct ReceiveState {
    cipher: Option<ChunkCipher>,
    buffer: Vec<u8>,
    head: usize,
    response_header_parsed: bool,
    pending_variable_header_len: Option<usize>,
    pending_payload_len: Option<usize>,
}

impl ReceiveState {
    fn available(&self) -> usize {
        self.buffer.len() - self.head
    }

    fn process(&mut self, keys: &Keys, data: &[u8]) -> Result<Bytes> {
        self.buffer.extend_from_slice(data);
        let mut output = Vec::with_capacity(self.available());

        let complete = match self.pending_variable_header_len {
            Some(length) => self.parse_variable_header(length, &mut output)?,
            None if self.response_header_parsed => true,
            None => self.parse_response_header(keys, &mut output)?,
        };
        if complete {
            self.open_chunks(&mut output)?;
        }

        if self.head > COMPACT_THRESHOLD {
            self.buffer.drain(..self.head);
            self.head = 0;
        } else if self.head > 0 && self.available() == 0 {
            self.buffer.clear();
            self.head = 0;
        }
        Ok(Bytes::from(output))
    }

    fn parse_response_header(&mut self, keys: &Keys, output: &mut Vec<u8>) -> Result<bool> {
        let key_len = keys.cipher.key_len();
        let fixed_header_len = 1 + 8 + key_len + 2;
        let sealed_len = fixed_header_len + TAG_LEN;
        if self.available() < key_len + sealed_len {
            return Ok(false);
        }

        let salt = &self.buffer[self.head..self.head + key_len];
        let session_key = derive_session_key(keys.psk(), salt, key_len);
        let mut opener = ChunkCipher::new(keys.cipher, &session_key)?;
        self.head += key_len;

        let mut header = Vec::with_capacity(fixed_header_len);
        opener.open_append(&self.buffer[self.head..self.head + sealed_len], &mut header)?;
        self.head += sealed_len;
        self.cipher = Some(opener);

        if header[0] != HEADER_TYPE_SERVER {
            return Err(cipher_error(CipherError::MalformedHeader));
        }
        let epoch = u64::from_be_bytes(header[1..9].try_into().unwrap_or_default());
        if !is_fresh(epoch) {
            return Err(cipher_error(CipherError::StaleTimestamp));
        }
        if let Some(request_salt) = keys.request_salt.get()
            && !constant_time_eq(&header[9..9 + key_len], request_salt)
        {
            return Err(cipher_error(CipherError::ReplayedSalt));
        }
        let variable_header_len = usize::from(u16::from_be_bytes([
            header[9 + key_len],
            header[10 + key_len],
        ]));
        self.parse_variable_header(variable_header_len, output)
    }

    fn parse_variable_header(&mut self, length: usize, output: &mut Vec<u8>) -> Result<bool> {
        let sealed_len = length + TAG_LEN;
        if self.available() < sealed_len {
            self.pending_variable_header_len = Some(length);
            return Ok(false);
        }
        let opener = self
            .cipher
            .as_mut()
            .ok_or_else(|| cipher_error(CipherError::DecryptionFailed))?;
        opener.open_append(&self.buffer[self.head..self.head + sealed_len], output)?;
        self.head += sealed_len;
        self.pending_variable_header_len = None;
        self.response_header_parsed = true;
        Ok(true)
    }

    fn open_chunks(&mut self, output: &mut Vec<u8>) -> Result<()> {
        let Some(opener) = self.cipher.as_mut() else {
            return Ok(());
        };
        loop {
            let remaining = &self.buffer[self.head..];
            let payload_len = match self.pending_payload_len {
                Some(length) => length,
                None => {
                    let Some(sealed) = remaining.get(..2 + TAG_LEN) else {
                        break;
                    };
                    let length = opener.open_length(sealed)?;
                    self.head += sealed.len();
                    self.pending_payload_len = Some(length);
                    length
                }
            };
            let Some(sealed) = self.buffer[self.head..].get(..payload_len + TAG_LEN) else {
                break;
            };
            opener.open_append(sealed, output)?;
            self.head += sealed.len();
            self.pending_payload_len = None;
        }
        Ok(())
    }
}

#[derive(Debug)]
pub struct Shadowsocks2022Connection<T> {
    transport: T,
    keys: Keys,
    send_turn: tokio::sync::Mutex<()>,
    send_state: Mutex<SendState>,
    receive_state: Mutex<ReceiveState>,
}

impl<T: ByteTransport<Error = crate::Error>> Shadowsocks2022Connection<T> {
    pub fn new(
        transport: T,
        cipher: ShadowsocksCipher,
        psk_list: Vec<Vec<u8>>,
        address_header: Vec<u8>,
    ) -> Self {
        let psk_hashes = psk_list
            .iter()
            .skip(1)
            .map(|psk| blake3_hash16(psk))
            .collect();
        Self {
            transport,
            keys: Keys {
                cipher,
                psk_list,
                psk_hashes,
                request_salt: OnceLock::new(),
            },
            send_turn: tokio::sync::Mutex::new(()),
            send_state: Mutex::new(SendState {
                address_header: Some(address_header),
                cipher: None,
            }),
            receive_state: Mutex::default(),
        }
    }
}

impl<T: ByteTransport<Error = crate::Error>> ProxyConnection for Shadowsocks2022Connection<T> {
    fn is_connected(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let sealed = self
            .send_state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .seal(&self.keys, &data)?;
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
                .receive_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .process(&self.keys, &data)?;
            if !plaintext.is_empty() {
                return Ok(Some(plaintext));
            }
        }
    }

    fn cancel(&self) {
        self.transport.cancel();
    }
}
