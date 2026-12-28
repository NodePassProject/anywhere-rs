#![forbid(unsafe_code)]

use boring::derive::Deriver;
use boring::pkey::{Id, PKey, Private, Public};

use super::CryptoError;

pub const KEY_LEN: usize = 32;

const PRIVATE_KEY_PREFIX: [u8; 16] = [
    0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x04, 0x22, 0x04, 0x20,
];
const PUBLIC_KEY_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x6e, 0x03, 0x21, 0x00,
];

#[derive(Clone, PartialEq, Eq)]
pub struct KeyPair {
    pub private_key: [u8; KEY_LEN],
    pub public_key: [u8; KEY_LEN],
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyPair")
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

fn private_key(bytes: &[u8; KEY_LEN]) -> Result<PKey<Private>, CryptoError> {
    let mut encoded = Vec::with_capacity(PRIVATE_KEY_PREFIX.len() + KEY_LEN);
    encoded.extend_from_slice(&PRIVATE_KEY_PREFIX);
    encoded.extend_from_slice(bytes);
    PKey::private_key_from_pkcs8(&encoded).map_err(|_| CryptoError)
}

fn peer_key(bytes: &[u8; KEY_LEN]) -> Result<PKey<Public>, CryptoError> {
    let mut encoded = Vec::with_capacity(PUBLIC_KEY_PREFIX.len() + KEY_LEN);
    encoded.extend_from_slice(&PUBLIC_KEY_PREFIX);
    encoded.extend_from_slice(bytes);
    PKey::public_key_from_der(&encoded).map_err(|_| CryptoError)
}

fn raw_public_key(key: &PKey<Private>) -> Result<[u8; KEY_LEN], CryptoError> {
    let mut public_key = [0u8; KEY_LEN];
    let written = key
        .raw_public_key(&mut public_key)
        .map_err(|_| CryptoError)?;
    if written.len() != KEY_LEN {
        return Err(CryptoError);
    }
    Ok(public_key)
}

pub fn generate_key_pair() -> KeyPair {
    let key = PKey::generate(Id::X25519).expect("X25519 key generation");
    let mut private_key = [0u8; KEY_LEN];
    key.raw_private_key(&mut private_key)
        .expect("X25519 private key");
    KeyPair {
        public_key: raw_public_key(&key).expect("X25519 public key"),
        private_key,
    }
}

pub fn public_key_for(private: &[u8; KEY_LEN]) -> Result<[u8; KEY_LEN], CryptoError> {
    raw_public_key(&private_key(private)?)
}

pub fn key_agreement(
    private: &[u8; KEY_LEN],
    peer_public: &[u8; KEY_LEN],
) -> Result<[u8; KEY_LEN], CryptoError> {
    let private = private_key(private)?;
    let peer = peer_key(peer_public)?;
    let mut deriver = Deriver::new(&private).map_err(|_| CryptoError)?;
    deriver.set_peer(&peer).map_err(|_| CryptoError)?;
    let mut shared = [0u8; KEY_LEN];
    let written = deriver.derive(&mut shared).map_err(|_| CryptoError)?;
    if written != KEY_LEN {
        return Err(CryptoError);
    }
    Ok(shared)
}
