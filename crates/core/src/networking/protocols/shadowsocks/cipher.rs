use crate::crypto::aead::{AeadAlgorithm, TAG_LEN};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ShadowsocksCipher {
    None,
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl ShadowsocksCipher {
    pub fn from_method(method: &str) -> Option<Self> {
        match method.to_lowercase().as_str() {
            "aes-128-gcm" => Some(Self::Aes128Gcm),
            "aes-256-gcm" => Some(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Some(Self::ChaCha20Poly1305),
            "none" | "plain" => Some(Self::None),
            "2022-blake3-aes-128-gcm" => Some(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Some(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Some(Self::Blake3ChaCha20Poly1305),
            _ => None,
        }
    }

    pub const fn key_len(self) -> usize {
        match self {
            Self::None => 0,
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => 16,
            Self::Aes256Gcm
            | Self::ChaCha20Poly1305
            | Self::Blake3Aes256Gcm
            | Self::Blake3ChaCha20Poly1305 => 32,
        }
    }

    pub const fn salt_len(self) -> usize {
        self.key_len()
    }

    pub const fn tag_len(self) -> usize {
        match self {
            Self::None => 0,
            _ => TAG_LEN,
        }
    }

    pub const fn nonce_len(self) -> usize {
        match self {
            Self::None => 0,
            _ => 12,
        }
    }

    pub const fn is_ss2022(self) -> bool {
        matches!(
            self,
            Self::Blake3Aes128Gcm | Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305
        )
    }

    pub const fn is_chacha(self) -> bool {
        matches!(self, Self::ChaCha20Poly1305 | Self::Blake3ChaCha20Poly1305)
    }

    pub(super) const fn aead_algorithm(self) -> Option<AeadAlgorithm> {
        match self {
            Self::None => None,
            Self::Aes128Gcm | Self::Blake3Aes128Gcm => Some(AeadAlgorithm::Aes128Gcm),
            Self::Aes256Gcm | Self::Blake3Aes256Gcm => Some(AeadAlgorithm::Aes256Gcm),
            Self::ChaCha20Poly1305 | Self::Blake3ChaCha20Poly1305 => {
                Some(AeadAlgorithm::ChaCha20Poly1305)
            }
        }
    }
}
