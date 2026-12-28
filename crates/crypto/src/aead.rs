#![forbid(unsafe_code)]

use std::fmt;

use boring::aead::{AeadCtx, Algorithm};

use super::CryptoError;

pub const TAG_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AeadAlgorithm {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    XChaCha20Poly1305,
}

impl AeadAlgorithm {
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20Poly1305 | Self::XChaCha20Poly1305 => 32,
        }
    }

    pub const fn nonce_len(self) -> usize {
        match self {
            Self::Aes128Gcm | Self::Aes256Gcm | Self::ChaCha20Poly1305 => 12,
            Self::XChaCha20Poly1305 => 24,
        }
    }

    pub const fn aes_gcm(key_len: usize) -> Option<Self> {
        match key_len {
            16 => Some(Self::Aes128Gcm),
            32 => Some(Self::Aes256Gcm),
            _ => None,
        }
    }

    fn algorithm(self) -> Algorithm {
        match self {
            Self::Aes128Gcm => Algorithm::aes_128_gcm(),
            Self::Aes256Gcm => Algorithm::aes_256_gcm(),
            Self::ChaCha20Poly1305 => Algorithm::chacha20_poly1305(),
            Self::XChaCha20Poly1305 => Algorithm::xchacha20_poly1305(),
        }
    }
}

pub struct Aead {
    algorithm: AeadAlgorithm,
    context: AeadCtx,
}

impl Aead {
    pub fn new(algorithm: AeadAlgorithm, key: &[u8]) -> Result<Self, CryptoError> {
        if key.len() != algorithm.key_len() {
            return Err(CryptoError);
        }
        let context =
            AeadCtx::new(&algorithm.algorithm(), key, TAG_LEN).map_err(|_| CryptoError)?;
        Ok(Self { algorithm, context })
    }

    pub fn algorithm(&self) -> AeadAlgorithm {
        self.algorithm
    }

    pub fn seal_in_place(
        &mut self,
        nonce: &[u8],
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &mut [u8; TAG_LEN],
    ) -> Result<(), CryptoError> {
        let written = self
            .context
            .seal_in_place_mut(nonce, buffer, tag, associated_data)
            .map_err(|_| CryptoError)?;
        if written.len() == TAG_LEN {
            Ok(())
        } else {
            Err(CryptoError)
        }
    }

    pub fn open_in_place(
        &mut self,
        nonce: &[u8],
        associated_data: &[u8],
        buffer: &mut [u8],
        tag: &[u8],
    ) -> Result<(), CryptoError> {
        if tag.len() != TAG_LEN {
            return Err(CryptoError);
        }
        self.context
            .open_in_place_mut(nonce, buffer, tag, associated_data)
            .map_err(|_| CryptoError)
    }

    pub fn seal_append(
        &mut self,
        nonce: &[u8],
        associated_data: &[u8],
        plaintext: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<(), CryptoError> {
        let start = output.len();
        output.extend_from_slice(plaintext);
        let mut tag = [0u8; TAG_LEN];
        if let Err(error) =
            self.seal_in_place(nonce, associated_data, &mut output[start..], &mut tag)
        {
            output.truncate(start);
            return Err(error);
        }
        output.extend_from_slice(&tag);
        Ok(())
    }

    pub fn open_append(
        &mut self,
        nonce: &[u8],
        associated_data: &[u8],
        sealed: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<usize, CryptoError> {
        let Some(length) = sealed.len().checked_sub(TAG_LEN) else {
            return Err(CryptoError);
        };
        let (ciphertext, tag) = sealed.split_at(length);
        let start = output.len();
        output.extend_from_slice(ciphertext);
        if let Err(error) = self.open_in_place(nonce, associated_data, &mut output[start..], tag) {
            output.truncate(start);
            return Err(error);
        }
        Ok(length)
    }

    pub fn seal(
        &mut self,
        nonce: &[u8],
        associated_data: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut output = Vec::with_capacity(plaintext.len() + TAG_LEN);
        self.seal_append(nonce, associated_data, plaintext, &mut output)?;
        Ok(output)
    }

    pub fn open(
        &mut self,
        nonce: &[u8],
        associated_data: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let mut output = Vec::with_capacity(sealed.len().saturating_sub(TAG_LEN));
        self.open_append(nonce, associated_data, sealed, &mut output)?;
        Ok(output)
    }
}

impl fmt::Debug for Aead {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Aead")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

pub fn seal(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    Aead::new(algorithm, key)?.seal(nonce, associated_data, plaintext)
}

pub fn open(
    algorithm: AeadAlgorithm,
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    Aead::new(algorithm, key)?.open(nonce, associated_data, sealed)
}
