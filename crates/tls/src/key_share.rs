use boring::mlkem::{Algorithm, MlKemPrivateKey};

use anywhere_crypto::ecdh::{self, Curve};
use anywhere_crypto::{CryptoError, x25519};

pub const GROUP_SECP256R1: u16 = 0x0017;
pub const GROUP_SECP384R1: u16 = 0x0018;
pub const GROUP_SECP521R1: u16 = 0x0019;
pub const GROUP_X25519: u16 = 0x001D;
pub const GROUP_X25519_MLKEM768: u16 = 0x11EC;

pub enum KeyShare {
    X25519(x25519::KeyPair),
    Ecdh {
        group: u16,
        key_pair: ecdh::KeyPair,
    },
    Hybrid {
        x25519: x25519::KeyPair,
        mlkem: MlKemPrivateKey,
        key_exchange: Vec<u8>,
    },
}

impl std::fmt::Debug for KeyShare {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyShare")
            .field("group", &self.group())
            .finish_non_exhaustive()
    }
}

impl KeyShare {
    pub fn generate(group: u16) -> Result<Option<Self>, CryptoError> {
        let curve = match group {
            GROUP_X25519 => return Ok(Some(Self::X25519(x25519::generate_key_pair()))),
            GROUP_X25519_MLKEM768 => {
                let (public, mlkem) =
                    MlKemPrivateKey::generate(Algorithm::MlKem768).map_err(|_| CryptoError)?;
                let x25519 = x25519::generate_key_pair();
                let key_exchange = [public.as_bytes(), &x25519.public_key[..]].concat();
                return Ok(Some(Self::Hybrid {
                    x25519,
                    mlkem,
                    key_exchange,
                }));
            }
            GROUP_SECP256R1 => Curve::P256,
            GROUP_SECP384R1 => Curve::P384,
            GROUP_SECP521R1 => Curve::P521,
            _ => return Ok(None),
        };
        let key_pair = ecdh::KeyPair::generate(curve)?;
        Ok(Some(Self::Ecdh { group, key_pair }))
    }

    pub fn group(&self) -> u16 {
        match self {
            Self::X25519(_) => GROUP_X25519,
            Self::Ecdh { group, .. } => *group,
            Self::Hybrid { .. } => GROUP_X25519_MLKEM768,
        }
    }

    pub fn key_exchange(&self) -> &[u8] {
        match self {
            Self::X25519(key_pair) => &key_pair.public_key,
            Self::Ecdh { key_pair, .. } => key_pair.public_key(),
            Self::Hybrid { key_exchange, .. } => key_exchange,
        }
    }

    pub fn agree(&self, peer: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match self {
            Self::X25519(key_pair) => agree_x25519(key_pair, peer),
            Self::Ecdh { key_pair, .. } => key_pair.key_agreement(peer),
            Self::Hybrid { x25519, mlkem, .. } => {
                let (ciphertext, public) = peer
                    .split_at_checked(Algorithm::MlKem768.ciphertext_bytes())
                    .ok_or(CryptoError)?;
                let mut secret = mlkem
                    .decapsulate(ciphertext)
                    .map_err(|_| CryptoError)?
                    .to_vec();
                secret.extend_from_slice(&agree_x25519(x25519, public)?);
                Ok(secret)
            }
        }
    }
}

fn agree_x25519(key_pair: &x25519::KeyPair, peer: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let public = peer.try_into().map_err(|_| CryptoError)?;
    Ok(x25519::key_agreement(&key_pair.private_key, public)?.to_vec())
}
