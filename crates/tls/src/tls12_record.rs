use crate::key_derivation::{IV_LEN, record_nonce};
use crate::record_connection::{MAX_RECORD_PLAINTEXT, RECORD_HEADER_LEN, record_error};
use crate::tls12_key_derivation::{Tls12CipherSuite, Tls12Protection};
use crate::{Result, TlsRecordError};
use anywhere_crypto::CryptoError;
use anywhere_crypto::aead::{Aead, AeadAlgorithm, TAG_LEN};
use anywhere_crypto::cbc::{self, BLOCK_LEN};
use anywhere_crypto::digest::{HashAlgorithm, constant_time_eq, digest, hmac};
use anywhere_crypto::random;

pub(crate) const RECORD_VERSION: [u8; 2] = [0x03, 0x03];
const SALT_LEN: usize = 4;
const EXPLICIT_NONCE_LEN: usize = 8;
const PSEUDO_HEADER_LEN: usize = 13;
const MAX_PADDING_SCAN: usize = 256;

enum Protection {
    AesGcm {
        aead: Aead,
        salt: [u8; SALT_LEN],
    },
    ChaCha20Poly1305 {
        aead: Aead,
        iv: [u8; IV_LEN],
    },
    AesCbc {
        key: Vec<u8>,
        mac_key: Vec<u8>,
        mac: HashAlgorithm,
    },
}

pub(crate) struct Tls12Direction {
    protection: Protection,
    sequence: u64,
}

fn pseudo_header(
    sequence: u64,
    content_type: u8,
    version: [u8; 2],
    length: usize,
) -> [u8; PSEUDO_HEADER_LEN] {
    let mut header = [0u8; PSEUDO_HEADER_LEN];
    header[..8].copy_from_slice(&sequence.to_be_bytes());
    header[8] = content_type;
    header[9..11].copy_from_slice(&version);
    header[11..].copy_from_slice(&(length as u16).to_be_bytes());
    header
}

fn gcm_nonce(salt: &[u8; SALT_LEN], explicit: &[u8]) -> [u8; SALT_LEN + EXPLICIT_NONCE_LEN] {
    let mut nonce = [0u8; SALT_LEN + EXPLICIT_NONCE_LEN];
    nonce[..SALT_LEN].copy_from_slice(salt);
    nonce[SALT_LEN..].copy_from_slice(explicit);
    nonce
}

fn non_negative_mask(value: usize) -> usize {
    ((!value as isize) >> (usize::BITS - 1)) as usize
}

fn non_negative(value: usize) -> u8 {
    non_negative_mask(value) as u8
}

fn padding_to_remove(plaintext: &[u8]) -> (usize, u8) {
    let Some(&last) = plaintext.last() else {
        return (0, 0);
    };
    let length = plaintext.len();
    let padding = usize::from(last);
    let mut good = non_negative((length - 1).wrapping_sub(padding));
    for index in 0..length.min(MAX_PADDING_SCAN) {
        let covered = non_negative(padding.wrapping_sub(index));
        good &= !(covered & (last ^ plaintext[length - 1 - index]));
    }
    good &= good << 4;
    good &= good << 2;
    good &= good << 1;
    let good = ((good as i8) >> 7) as u8;
    (usize::from(last & good) + 1, good)
}

fn open_cbc(
    key: &[u8],
    mac_key: &[u8],
    mac: HashAlgorithm,
    sequence: u64,
    header: &[u8],
    body: &[u8],
    output: &mut Vec<u8>,
) -> Result<()> {
    let mac_len = mac.output_len();
    if body.len() < BLOCK_LEN + (mac_len + 1).next_multiple_of(BLOCK_LEN) {
        return Err(record_error(TlsRecordError::CiphertextTooShort));
    }
    if !body.len().is_multiple_of(BLOCK_LEN) {
        return Err(record_error(TlsRecordError::Malformed {
            detail: "CBC ciphertext not block-aligned".into(),
        }));
    }
    let (iv, ciphertext) = body.split_at(BLOCK_LEN);
    let mut iv_block = [0u8; BLOCK_LEN];
    iv_block.copy_from_slice(iv);
    let mut plaintext = Vec::with_capacity(ciphertext.len() + BLOCK_LEN);
    cbc::decrypt_append(key, &iv_block, ciphertext, &mut plaintext).map_err(|_| {
        record_error(TlsRecordError::Malformed {
            detail: "CBC decryption failed".into(),
        })
    })?;

    let (padding, padding_good) = padding_to_remove(&plaintext);
    let content_len = (plaintext.len() - mac_len).wrapping_sub(padding);
    let content_len = content_len & non_negative_mask(content_len);
    let (content, rest) = plaintext.split_at(content_len);
    let (received, trailing) = rest.split_at(mac_len);
    let expected = hmac(
        mac,
        mac_key,
        &[
            &pseudo_header(sequence, header[0], RECORD_VERSION, content_len),
            content,
        ],
    );
    std::hint::black_box(digest(mac, &[trailing]));
    let authentic = u8::from(constant_time_eq(&expected, received)) & (padding_good & 1);
    if authentic != 1 {
        return Err(record_error(TlsRecordError::MacVerificationFailed));
    }
    output.extend_from_slice(content);
    Ok(())
}

impl Tls12Direction {
    pub(crate) fn new(
        suite: Tls12CipherSuite,
        key: &[u8],
        iv: &[u8],
        mac_key: &[u8],
    ) -> Result<Self> {
        let unusable = || record_error(TlsRecordError::EncryptionFailed);
        if key.len() != suite.key_len() || mac_key.len() != suite.mac_len() {
            return Err(unusable());
        }
        let protection = match suite.protection() {
            Tls12Protection::AesGcm { key_len } => Protection::AesGcm {
                aead: AeadAlgorithm::aes_gcm(key_len)
                    .and_then(|algorithm| Aead::new(algorithm, key).ok())
                    .ok_or_else(unusable)?,
                salt: iv.try_into().map_err(|_| unusable())?,
            },
            Tls12Protection::ChaCha20Poly1305 => Protection::ChaCha20Poly1305 {
                aead: Aead::new(AeadAlgorithm::ChaCha20Poly1305, key).map_err(|_| unusable())?,
                iv: iv.try_into().map_err(|_| unusable())?,
            },
            Tls12Protection::AesCbc { mac, .. } => Protection::AesCbc {
                key: key.to_vec(),
                mac_key: mac_key.to_vec(),
                mac,
            },
        };
        Ok(Self {
            protection,
            sequence: 0,
        })
    }

    pub(crate) fn overhead(&self) -> usize {
        RECORD_HEADER_LEN
            + match &self.protection {
                Protection::AesGcm { .. } => EXPLICIT_NONCE_LEN + TAG_LEN,
                Protection::ChaCha20Poly1305 { .. } => TAG_LEN,
                Protection::AesCbc { mac, .. } => BLOCK_LEN + mac.output_len() + BLOCK_LEN,
            }
    }

    pub(crate) fn seal(
        &mut self,
        content: &[u8],
        content_type: u8,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        if content.len() > MAX_RECORD_PLAINTEXT {
            return Err(record_error(TlsRecordError::EncryptionFailed));
        }
        let start = output.len();
        if self.seal_body(content, content_type, output).is_err() {
            output.truncate(start);
            return Err(record_error(TlsRecordError::EncryptionFailed));
        }
        let length = (output.len() - start - RECORD_HEADER_LEN) as u16;
        output[start + 3..start + RECORD_HEADER_LEN].copy_from_slice(&length.to_be_bytes());
        self.sequence += 1;
        Ok(())
    }

    fn seal_body(
        &mut self,
        content: &[u8],
        content_type: u8,
        output: &mut Vec<u8>,
    ) -> std::result::Result<(), CryptoError> {
        let sequence = self.sequence;
        let additional = pseudo_header(sequence, content_type, RECORD_VERSION, content.len());
        output.extend_from_slice(&[content_type, RECORD_VERSION[0], RECORD_VERSION[1], 0, 0]);
        match &mut self.protection {
            Protection::AesGcm { aead, salt } => {
                let explicit = sequence.to_be_bytes();
                output.extend_from_slice(&explicit);
                aead.seal_append(&gcm_nonce(salt, &explicit), &additional, content, output)
            }
            Protection::ChaCha20Poly1305 { aead, iv } => {
                aead.seal_append(&record_nonce(iv, sequence), &additional, content, output)
            }
            Protection::AesCbc { key, mac_key, mac } => {
                let tag = hmac(*mac, mac_key, &[&additional, content]);
                let unpadded = content.len() + tag.len();
                let padding = BLOCK_LEN - unpadded % BLOCK_LEN;
                let mut plaintext = Vec::with_capacity(unpadded + padding);
                plaintext.extend_from_slice(content);
                plaintext.extend_from_slice(&tag);
                plaintext.resize(unpadded + padding, (padding - 1) as u8);
                let iv: [u8; BLOCK_LEN] = random::array();
                output.extend_from_slice(&iv);
                cbc::encrypt_append(key, &iv, &plaintext, output)
            }
        }
    }

    pub(crate) fn open(&mut self, header: &[u8], body: &[u8], output: &mut Vec<u8>) -> Result<()> {
        let start = output.len();
        let sequence = self.sequence;
        match &mut self.protection {
            Protection::AesGcm { aead, salt } => {
                let Some(length) = body.len().checked_sub(EXPLICIT_NONCE_LEN + TAG_LEN) else {
                    return Err(record_error(TlsRecordError::CiphertextTooShort));
                };
                let (explicit, sealed) = body.split_at(EXPLICIT_NONCE_LEN);
                aead.open_append(
                    &gcm_nonce(salt, explicit),
                    &pseudo_header(sequence, header[0], RECORD_VERSION, length),
                    sealed,
                    output,
                )
                .map_err(|_| record_error(TlsRecordError::AuthenticationFailed))?;
            }
            Protection::ChaCha20Poly1305 { aead, iv } => {
                let Some(length) = body.len().checked_sub(TAG_LEN) else {
                    return Err(record_error(TlsRecordError::CiphertextTooShort));
                };
                aead.open_append(
                    &record_nonce(iv, sequence),
                    &pseudo_header(sequence, header[0], RECORD_VERSION, length),
                    body,
                    output,
                )
                .map_err(|_| record_error(TlsRecordError::AuthenticationFailed))?;
            }
            Protection::AesCbc { key, mac_key, mac } => {
                open_cbc(key, mac_key, *mac, sequence, header, body, output)?;
            }
        }
        if output.len() - start > MAX_RECORD_PLAINTEXT {
            output.truncate(start);
            return Err(record_error(TlsRecordError::Malformed {
                detail: "record plaintext exceeds the limit".into(),
            }));
        }
        self.sequence += 1;
        Ok(())
    }
}
