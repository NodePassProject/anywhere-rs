use std::sync::{Mutex, PoisonError};

use anywhere_crypto::chacha20;
use boring::symm::{Cipher, Crypter, Mode};

use super::{CipherSuite, HEADER_SAMPLE_LEN};

const AES_BLOCK_LEN: usize = 16;
const MASK_LEN: usize = 5;

pub(crate) enum HeaderKey {
    Aes(Mutex<Crypter>),
    ChaCha20([u8; chacha20::KEY_LEN]),
}

impl HeaderKey {
    pub(crate) fn new(suite: CipherSuite, key: &[u8]) -> Option<Self> {
        let cipher = match suite {
            CipherSuite::Aes128GcmSha256 => Cipher::aes_128_ecb(),
            CipherSuite::Aes256GcmSha384 => Cipher::aes_256_ecb(),
            CipherSuite::ChaCha20Poly1305Sha256 => {
                return Some(Self::ChaCha20(key.try_into().ok()?));
            }
        };
        let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, None).ok()?;
        crypter.pad(false);
        Some(Self::Aes(Mutex::new(crypter)))
    }

    pub(crate) fn mask(&self, sample: &[u8; HEADER_SAMPLE_LEN]) -> [u8; MASK_LEN] {
        let mut mask = [0u8; MASK_LEN];
        match self {
            Self::Aes(crypter) => {
                let mut block = [0u8; 2 * AES_BLOCK_LEN];
                let written = crypter
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .update(sample, &mut block)
                    .expect("an AES block always encrypts");
                assert_eq!(written, AES_BLOCK_LEN);
                mask.copy_from_slice(&block[..MASK_LEN]);
            }
            Self::ChaCha20(key) => {
                let (counter, nonce) = sample.split_at(HEADER_SAMPLE_LEN - chacha20::NONCE_LEN);
                let counter = u32::from_le_bytes(
                    counter
                        .try_into()
                        .expect("the block counter is the sample's first four bytes"),
                );
                let nonce = nonce
                    .try_into()
                    .expect("the nonce is the sample's last twelve bytes");
                chacha20::xor(key, nonce, counter, &mut mask);
            }
        }
        mask
    }
}
