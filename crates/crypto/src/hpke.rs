#![forbid(unsafe_code)]

use std::fmt;

use super::CryptoError;
use super::aead::{Aead, AeadAlgorithm};
use super::digest::{HashAlgorithm, hkdf_expand, hkdf_extract};
use super::x25519;

pub const TAG_LEN: usize = super::aead::TAG_LEN;
pub const ENCAPSULATED_KEY_LEN: usize = x25519::KEY_LEN;

const VERSION_LABEL: &[u8] = b"HPKE-v1";
const MODE_BASE: u8 = 0x00;
const NONCE_LEN: usize = 12;
const SHARED_SECRET_LEN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HpkeKem {
    X25519HkdfSha256,
}

impl HpkeKem {
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0020 => Some(Self::X25519HkdfSha256),
            _ => None,
        }
    }

    pub const fn id(self) -> u16 {
        match self {
            Self::X25519HkdfSha256 => 0x0020,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HpkeKdf {
    HkdfSha256,
    HkdfSha384,
    HkdfSha512,
}

impl HpkeKdf {
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::HkdfSha256),
            0x0002 => Some(Self::HkdfSha384),
            0x0003 => Some(Self::HkdfSha512),
            _ => None,
        }
    }

    pub const fn id(self) -> u16 {
        match self {
            Self::HkdfSha256 => 0x0001,
            Self::HkdfSha384 => 0x0002,
            Self::HkdfSha512 => 0x0003,
        }
    }

    const fn hash(self) -> HashAlgorithm {
        match self {
            Self::HkdfSha256 => HashAlgorithm::Sha256,
            Self::HkdfSha384 => HashAlgorithm::Sha384,
            Self::HkdfSha512 => HashAlgorithm::Sha512,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HpkeAead {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20Poly1305,
}

impl HpkeAead {
    pub const fn from_id(id: u16) -> Option<Self> {
        match id {
            0x0001 => Some(Self::Aes128Gcm),
            0x0002 => Some(Self::Aes256Gcm),
            0x0003 => Some(Self::ChaCha20Poly1305),
            _ => None,
        }
    }

    pub const fn id(self) -> u16 {
        match self {
            Self::Aes128Gcm => 0x0001,
            Self::Aes256Gcm => 0x0002,
            Self::ChaCha20Poly1305 => 0x0003,
        }
    }

    const fn algorithm(self) -> AeadAlgorithm {
        match self {
            Self::Aes128Gcm => AeadAlgorithm::Aes128Gcm,
            Self::Aes256Gcm => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }
}

fn suite_id(prefix: &str, ids: &[u16]) -> Vec<u8> {
    let mut output = Vec::with_capacity(prefix.len() + ids.len() * 2);
    output.extend_from_slice(prefix.as_bytes());
    for id in ids {
        output.extend_from_slice(&id.to_be_bytes());
    }
    output
}

fn labeled_extract(
    hash: HashAlgorithm,
    suite_id: &[u8],
    salt: &[u8],
    label: &str,
    input_key_material: &[u8],
) -> Vec<u8> {
    let labeled = [
        VERSION_LABEL,
        suite_id,
        label.as_bytes(),
        input_key_material,
    ]
    .concat();
    hkdf_extract(hash, salt, &labeled)
}

fn labeled_expand(
    hash: HashAlgorithm,
    suite_id: &[u8],
    pseudorandom_key: &[u8],
    label: &str,
    info: &[u8],
    output: &mut [u8],
) {
    let length = (output.len() as u16).to_be_bytes();
    let labeled = [&length, VERSION_LABEL, suite_id, label.as_bytes(), info].concat();
    hkdf_expand(hash, pseudorandom_key, &labeled, output);
}

struct Encapsulation {
    shared_secret: [u8; SHARED_SECRET_LEN],
    encapsulated_key: [u8; ENCAPSULATED_KEY_LEN],
}

fn encapsulate(
    kem: HpkeKem,
    recipient_public_key: &[u8; x25519::KEY_LEN],
    ephemeral_private_key: &[u8; x25519::KEY_LEN],
) -> Result<Encapsulation, CryptoError> {
    let hash = HashAlgorithm::Sha256;
    let kem_suite_id = suite_id("KEM", &[kem.id()]);

    let encapsulated_key = x25519::public_key_for(ephemeral_private_key)?;
    let shared_point = x25519::key_agreement(ephemeral_private_key, recipient_public_key)?;

    let kem_context = [encapsulated_key, *recipient_public_key].concat();
    let pseudorandom_key = labeled_extract(hash, &kem_suite_id, &[], "eae_prk", &shared_point);
    let mut shared_secret = [0u8; SHARED_SECRET_LEN];
    labeled_expand(
        hash,
        &kem_suite_id,
        &pseudorandom_key,
        "shared_secret",
        &kem_context,
        &mut shared_secret,
    );
    Ok(Encapsulation {
        shared_secret,
        encapsulated_key,
    })
}

pub struct HpkeSender {
    encapsulated_key: [u8; ENCAPSULATED_KEY_LEN],
    aead: Aead,
    base_nonce: [u8; NONCE_LEN],
    sequence: u64,
}

impl fmt::Debug for HpkeSender {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HpkeSender")
            .field("encapsulated_key", &self.encapsulated_key)
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

impl HpkeSender {
    pub fn setup_base(
        kem: HpkeKem,
        kdf: HpkeKdf,
        aead: HpkeAead,
        recipient_public_key: &[u8; x25519::KEY_LEN],
        info: &[u8],
    ) -> Result<Self, CryptoError> {
        let ephemeral = x25519::generate_key_pair();
        Self::setup_base_with_ephemeral(
            kem,
            kdf,
            aead,
            recipient_public_key,
            info,
            &ephemeral.private_key,
        )
    }

    fn setup_base_with_ephemeral(
        kem: HpkeKem,
        kdf: HpkeKdf,
        aead: HpkeAead,
        recipient_public_key: &[u8; x25519::KEY_LEN],
        info: &[u8],
        ephemeral_private_key: &[u8; x25519::KEY_LEN],
    ) -> Result<Self, CryptoError> {
        let encapsulation = encapsulate(kem, recipient_public_key, ephemeral_private_key)?;

        let hash = kdf.hash();
        let hpke_suite_id = suite_id("HPKE", &[kem.id(), kdf.id(), aead.id()]);
        let psk_id_hash = labeled_extract(hash, &hpke_suite_id, &[], "psk_id_hash", &[]);
        let info_hash = labeled_extract(hash, &hpke_suite_id, &[], "info_hash", info);
        let key_schedule_context = [&[MODE_BASE][..], &psk_id_hash, &info_hash].concat();

        let secret = labeled_extract(
            hash,
            &hpke_suite_id,
            &encapsulation.shared_secret,
            "secret",
            &[],
        );
        let algorithm = aead.algorithm();
        let mut key = vec![0u8; algorithm.key_len()];
        labeled_expand(
            hash,
            &hpke_suite_id,
            &secret,
            "key",
            &key_schedule_context,
            &mut key,
        );
        let mut base_nonce = [0u8; NONCE_LEN];
        labeled_expand(
            hash,
            &hpke_suite_id,
            &secret,
            "base_nonce",
            &key_schedule_context,
            &mut base_nonce,
        );

        Ok(Self {
            encapsulated_key: encapsulation.encapsulated_key,
            aead: Aead::new(algorithm, &key)?,
            base_nonce,
            sequence: 0,
        })
    }

    pub fn encapsulated_key(&self) -> &[u8; ENCAPSULATED_KEY_LEN] {
        &self.encapsulated_key
    }

    fn next_nonce(&self) -> [u8; NONCE_LEN] {
        let mut nonce = self.base_nonce;
        for (byte, counter) in nonce[NONCE_LEN - 8..]
            .iter_mut()
            .zip(self.sequence.to_be_bytes())
        {
            *byte ^= counter;
        }
        nonce
    }

    pub fn seal(
        &mut self,
        associated_data: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let next_sequence = self.sequence.checked_add(1).ok_or(CryptoError)?;
        let sealed = self
            .aead
            .seal(&self.next_nonce(), associated_data, plaintext)?;
        self.sequence = next_sequence;
        Ok(sealed)
    }
}
