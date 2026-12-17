mod header;
mod keys;

use boring::{aead::Algorithm, hash::MessageDigest};

pub(crate) use keys::{PacketKeys, Unprotected, retry_integrity_tag_matches};

pub(crate) const TAG_LEN: usize = 16;
pub(crate) const NONCE_LEN: usize = 12;
pub(crate) const HEADER_SAMPLE_LEN: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl CipherSuite {
    pub const fn from_u16(value: u16) -> Option<Self> {
        match value {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub const fn as_u16(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    pub(crate) fn digest(self) -> MessageDigest {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => MessageDigest::sha256(),
            Self::Aes256GcmSha384 => MessageDigest::sha384(),
        }
    }

    pub(crate) const fn digest_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => 32,
            Self::Aes256GcmSha384 => 48,
        }
    }

    pub(crate) const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    pub(crate) fn aead(self) -> Algorithm {
        match self {
            Self::Aes128GcmSha256 => Algorithm::aes_128_gcm(),
            Self::Aes256GcmSha384 => Algorithm::aes_256_gcm(),
            Self::ChaCha20Poly1305Sha256 => Algorithm::chacha20_poly1305(),
        }
    }

    pub(crate) const fn confidentiality_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 23,
            Self::ChaCha20Poly1305Sha256 => 1 << 62,
        }
    }

    pub(crate) const fn integrity_limit(self) -> u64 {
        match self {
            Self::Aes128GcmSha256 | Self::Aes256GcmSha384 => 1 << 52,
            Self::ChaCha20Poly1305Sha256 => 1 << 36,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EncryptionLevel {
    Initial,
    Handshake,
    Application,
}
