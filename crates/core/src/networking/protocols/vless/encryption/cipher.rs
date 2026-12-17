use blake3::hazmat::HasherExt;
use blake3::platform::{Platform, le_bytes_from_words_32};
use boring::symm::{Cipher, Crypter, Mode};

use super::error;
use crate::crypto::aead::{Aead, AeadAlgorithm, TAG_LEN};
use crate::{CipherError, Error, ProxyError, Result};

const IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];
const CHUNK_START: u8 = 1;
const CHUNK_END: u8 = 2;
const PARENT: u8 = 4;
const ROOT: u8 = 8;
const DERIVE_KEY_CONTEXT: u8 = 32;

fn hash_context(platform: Platform, data: &[u8], chunk: u64, root: u8) -> [u8; 32] {
    let mut cv = IV;
    if data.len() > blake3::CHUNK_LEN {
        let split = data.len().next_power_of_two() / 2;
        let (left, right) = data.split_at(split);
        let mut block = [0; 64];
        block[..32].copy_from_slice(&hash_context(platform, left, chunk, 0));
        let right_chunk = chunk + (split / blake3::CHUNK_LEN) as u64;
        block[32..].copy_from_slice(&hash_context(platform, right, right_chunk, 0));
        platform.compress_in_place(&mut cv, &block, 64, 0, DERIVE_KEY_CONTEXT | PARENT | root);
    } else {
        let mut rest = data;
        let mut flags = DERIVE_KEY_CONTEXT | CHUNK_START;
        while rest.len() > 64 {
            let (block, remaining) = rest.split_first_chunk::<64>().unwrap();
            platform.compress_in_place(&mut cv, block, 64, chunk, flags);
            rest = remaining;
            flags = DERIVE_KEY_CONTEXT;
        }
        let mut block = [0; 64];
        block[..rest.len()].copy_from_slice(rest);
        platform.compress_in_place(
            &mut cv,
            &block,
            rest.len() as u8,
            chunk,
            flags | CHUNK_END | root,
        );
    }
    le_bytes_from_words_32(&cv)
}

fn derive_key(context: &[u8], key: &[u8]) -> [u8; 32] {
    let context_key = hash_context(Platform::detect(), context, 0, ROOT);
    *blake3::Hasher::new_from_context_key(&context_key)
        .update(key)
        .finalize()
        .as_bytes()
}

fn encryption_failed() -> Error {
    error(ProxyError::Cipher(CipherError::EncryptionFailed))
}

fn decryption_failed() -> Error {
    error(ProxyError::Cipher(CipherError::DecryptionFailed))
}

pub(super) struct Ctr(Crypter);

impl Ctr {
    pub(super) fn new(key: &[u8], iv: &[u8; 16]) -> Result<Self> {
        let key = blake3::derive_key("VLESS", key);
        Crypter::new(Cipher::aes_256_ctr(), Mode::Encrypt, &key, Some(iv))
            .map(Self)
            .map_err(|_| encryption_failed())
    }

    pub(super) fn apply(&mut self, bytes: &mut [u8]) -> Result<()> {
        let mut stream = [0u8; 256];
        for chunk in bytes.chunks_mut(stream.len()) {
            let written = self
                .0
                .update(&[0; 256][..chunk.len()], &mut stream)
                .map_err(|_| encryption_failed())?;
            if written != chunk.len() {
                return Err(encryption_failed());
            }
            for (byte, mask) in chunk.iter_mut().zip(&stream) {
                *byte ^= mask;
            }
        }
        Ok(())
    }
}

pub(super) struct RecordCipher {
    aead: Aead,
    nonce: [u8; 12],
}

impl RecordCipher {
    pub(super) fn new(context: &[u8], key: &[u8]) -> Result<Self> {
        let aead = Aead::new(AeadAlgorithm::Aes256Gcm, &derive_key(context, key))
            .map_err(|_| error(ProxyError::Cipher(CipherError::InvalidKey)))?;
        Ok(Self {
            aead,
            nonce: [0; 12],
        })
    }

    fn advance(&mut self) {
        for octet in self.nonce.iter_mut().rev() {
            *octet = octet.wrapping_add(1);
            if *octet != 0 {
                break;
            }
        }
    }

    pub(super) fn seal_field(&mut self, plaintext: &[u8], out: &mut Vec<u8>) -> Result<()> {
        self.advance();
        self.aead
            .seal_append(&self.nonce, &[], plaintext, out)
            .map_err(|_| encryption_failed())
    }

    pub(super) fn open_field(&mut self, sealed: &[u8]) -> Result<Vec<u8>> {
        self.advance();
        self.aead
            .open(&self.nonce, &[], sealed)
            .map_err(|_| decryption_failed())
    }

    pub(super) fn open_server_key(&mut self, sealed: &[u8]) -> Result<Vec<u8>> {
        self.aead
            .open(&[255; 12], &[], sealed)
            .map_err(|_| decryption_failed())
    }

    pub(super) fn seal_record(
        &mut self,
        plaintext: &[u8],
        key: &[u8],
        out: &mut Vec<u8>,
    ) -> Result<()> {
        let start = out.len();
        let size = (plaintext.len() + TAG_LEN) as u16;
        let [high, low] = size.to_be_bytes();
        let header = [23, 3, 3, high, low];
        out.extend_from_slice(&header);
        self.advance();
        self.aead
            .seal_append(&self.nonce, &header, plaintext, out)
            .map_err(|_| encryption_failed())?;
        if self.nonce == [0; 12] {
            *self = Self::new(&out[start..], key)?;
        }
        Ok(())
    }

    pub(super) fn open_record(&mut self, frame: &mut [u8], key: &[u8]) -> Result<()> {
        self.advance();
        let next = if self.nonce == [0; 12] {
            Some(Self::new(frame, key)?)
        } else {
            None
        };
        let (header, payload) = frame.split_at_mut(5);
        let (encrypted, tag) = payload.split_at_mut(payload.len() - TAG_LEN);
        self.aead
            .open_in_place(&self.nonce, header, encrypted, tag)
            .map_err(|_| decryption_failed())?;
        if let Some(next) = next {
            *self = next;
        }
        Ok(())
    }
}
