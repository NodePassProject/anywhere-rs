use std::{
    fmt,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use boring::{
    aead::{AeadCtx, Algorithm},
    hash::MessageDigest,
    hkdf::HkdfSuite,
    memcmp,
};

use super::{CipherSuite, HEADER_SAMPLE_LEN, NONCE_LEN, TAG_LEN, header::HeaderKey};
use crate::{
    id::ConnectionId,
    packet::{FORM_BIT, PACKET_NUMBER_LENGTH_MASK, Version},
};

const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2C, 0xF7, 0xF5, 0x59, 0x34, 0xB3, 0x4D, 0x17, 0x9A, 0xE6, 0xA4, 0xC8, 0x0C, 0xAD,
    0xCC, 0xBB, 0x7F, 0x0A,
];

const INITIAL_SALT_V2: [u8; 20] = [
    0x0D, 0xED, 0xE3, 0xDE, 0xF7, 0x00, 0xA6, 0xDB, 0x81, 0x93, 0x81, 0xBE, 0x6E, 0x26, 0x9D, 0xCB,
    0xF9, 0xBD, 0x2E, 0xD9,
];

const RETRY_INTEGRITY_KEY: [u8; 16] = [
    0xBE, 0x0C, 0x69, 0x0B, 0x9F, 0x66, 0x57, 0x5A, 0x1D, 0x76, 0x6B, 0x54, 0xE3, 0x68, 0xC8, 0x4E,
];

const RETRY_INTEGRITY_NONCE: [u8; NONCE_LEN] = [
    0x46, 0x15, 0x99, 0xD3, 0x5D, 0x63, 0x2B, 0xF2, 0x23, 0x98, 0x25, 0xBB,
];

const MAX_SECRET_LEN: usize = 48;

fn expand_label(digest: MessageDigest, secret: &[u8], prefix: &str, label: &str, out: &mut [u8]) {
    const TLS13: &[u8] = b"tls13 ";
    let label_len = TLS13.len() + prefix.len() + label.len();
    let mut info = Vec::with_capacity(label_len + 4);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(label_len as u8);
    info.extend_from_slice(TLS13);
    info.extend_from_slice(prefix.as_bytes());
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    HkdfSuite::new(digest)
        .expand(secret, &info, out)
        .expect("HKDF output length is within bounds");
}

const fn label_prefix(version: Version) -> &'static str {
    if version.0 == Version::V2.0 {
        "quicv2 "
    } else {
        "quic "
    }
}

const fn initial_salt(version: Version) -> &'static [u8; 20] {
    if version.0 == Version::V2.0 {
        &INITIAL_SALT_V2
    } else {
        &INITIAL_SALT_V1
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct Unprotected {
    pub(crate) first_byte: u8,
    pub(crate) packet_number_length: usize,
    pub(crate) truncated_packet_number: u32,
}

pub(crate) struct PacketKeys {
    suite: CipherSuite,
    secret: [u8; MAX_SECRET_LEN],
    secret_len: usize,
    label_prefix: &'static str,
    key: Mutex<AeadCtx>,
    iv: [u8; NONCE_LEN],
    header: Arc<HeaderKey>,
}

impl fmt::Debug for PacketKeys {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PacketKeys")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl PacketKeys {
    pub(crate) fn new(suite: CipherSuite, secret: &[u8], version: Version) -> Option<Self> {
        if secret.len() < suite.digest_len() || secret.len() > MAX_SECRET_LEN {
            return None;
        }
        let prefix = label_prefix(version);
        let mut header_key = [0u8; 32];
        let header_key = &mut header_key[..suite.key_len()];
        expand_label(suite.digest(), secret, prefix, "hp", header_key);
        let header = HeaderKey::new(suite, header_key)?;
        Self::derive(suite, secret, prefix, Arc::new(header))
    }

    fn derive(
        suite: CipherSuite,
        secret: &[u8],
        label_prefix: &'static str,
        header: Arc<HeaderKey>,
    ) -> Option<Self> {
        let mut key = [0u8; 32];
        let key = &mut key[..suite.key_len()];
        expand_label(suite.digest(), secret, label_prefix, "key", key);
        let mut iv = [0u8; NONCE_LEN];
        expand_label(suite.digest(), secret, label_prefix, "iv", &mut iv);
        let mut stored = [0u8; MAX_SECRET_LEN];
        stored[..secret.len()].copy_from_slice(secret);
        Some(Self {
            suite,
            secret: stored,
            secret_len: secret.len(),
            label_prefix,
            key: Mutex::new(AeadCtx::new_default_tag(&suite.aead(), key).ok()?),
            iv,
            header,
        })
    }

    pub(crate) fn initial(
        destination_id: &ConnectionId,
        version: Version,
        is_client: bool,
    ) -> (Self, Self) {
        let digest = MessageDigest::sha256();
        let initial = HkdfSuite::new(digest)
            .extract(initial_salt(version), destination_id.as_bytes())
            .expect("HKDF extraction with SHA-256 always succeeds");
        let derive = |label| {
            let mut secret = [0u8; 32];
            expand_label(digest, &initial, "", label, &mut secret);
            Self::new(CipherSuite::Aes128GcmSha256, &secret, version)
                .expect("initial secrets always yield valid keys")
        };
        let (client, server) = (derive("client in"), derive("server in"));
        if is_client {
            (server, client)
        } else {
            (client, server)
        }
    }

    pub(crate) fn suite(&self) -> CipherSuite {
        self.suite
    }

    pub(crate) fn updated(&self) -> Self {
        let mut next = [0u8; MAX_SECRET_LEN];
        let next = &mut next[..self.suite.digest_len()];
        expand_label(
            self.suite.digest(),
            &self.secret[..self.secret_len],
            self.label_prefix,
            "ku",
            next,
        );
        Self::derive(
            self.suite,
            next,
            self.label_prefix,
            Arc::clone(&self.header),
        )
        .expect("an updated secret always yields valid keys")
    }

    fn nonce(&self, packet_number: u64) -> [u8; NONCE_LEN] {
        let mut nonce = self.iv;
        for (byte, mask) in nonce[NONCE_LEN - 8..]
            .iter_mut()
            .zip(packet_number.to_be_bytes())
        {
            *byte ^= mask;
        }
        nonce
    }

    fn context(&self) -> MutexGuard<'_, AeadCtx> {
        self.key.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn seal(&self, packet_number: u64, header: &[u8], payload: &mut [u8]) {
        let (message, tag) = payload.split_at_mut(payload.len() - TAG_LEN);
        let written = self
            .context()
            .seal_in_place_mut(&self.nonce(packet_number), message, tag, header)
            .expect("packet payloads are far below the AEAD input limit")
            .len();
        assert_eq!(written, TAG_LEN);
    }

    pub(crate) fn open(
        &self,
        packet_number: u64,
        header: &[u8],
        payload: &mut [u8],
    ) -> Option<usize> {
        let (message, tag) = payload.split_at_mut(payload.len().checked_sub(TAG_LEN)?);
        self.context()
            .open_in_place_mut(&self.nonce(packet_number), message, tag, header)
            .ok()
            .map(|()| message.len())
    }

    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let sample = sample[..HEADER_SAMPLE_LEN]
            .try_into()
            .expect("header protection samples are 16 bytes");
        self.header.mask(sample)
    }

    pub(crate) fn protect_header(
        &self,
        packet: &mut [u8],
        packet_number_offset: usize,
        packet_number_length: usize,
    ) {
        let mask = self.mask(&packet[packet_number_offset + 4..]);
        let first_byte_mask = if packet[0] & FORM_BIT != 0 {
            0x0F
        } else {
            0x1F
        };
        packet[0] ^= mask[0] & first_byte_mask;
        for (byte, mask) in packet[packet_number_offset..][..packet_number_length]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
        }
    }

    pub(crate) fn remove_header_protection(
        &self,
        header: &mut [u8],
        packet_number_offset: usize,
        sample: &[u8],
    ) -> Unprotected {
        let mask = self.mask(sample);
        let first_byte_mask = if header[0] & FORM_BIT != 0 {
            0x0F
        } else {
            0x1F
        };
        header[0] ^= mask[0] & first_byte_mask;
        let packet_number_length = usize::from(header[0] & PACKET_NUMBER_LENGTH_MASK) + 1;
        let mut truncated_packet_number = 0u32;
        for (byte, mask) in header[packet_number_offset..][..packet_number_length]
            .iter_mut()
            .zip(&mask[1..])
        {
            *byte ^= mask;
            truncated_packet_number = truncated_packet_number << 8 | u32::from(*byte);
        }
        Unprotected {
            first_byte: header[0],
            packet_number_length,
            truncated_packet_number,
        }
    }

    pub(crate) fn unprotect_header(
        &self,
        packet: &mut [u8],
        packet_number_offset: usize,
    ) -> Option<Unprotected> {
        let sample_offset = packet_number_offset + 4;
        let mut sample = [0u8; HEADER_SAMPLE_LEN];
        sample.copy_from_slice(packet.get(sample_offset..sample_offset + HEADER_SAMPLE_LEN)?);
        Some(self.remove_header_protection(
            &mut packet[..sample_offset],
            packet_number_offset,
            &sample,
        ))
    }
}

pub(crate) fn retry_integrity_tag_matches(
    retry_packet: &[u8],
    original_destination_id: &ConnectionId,
) -> bool {
    let Some(tag_start) = retry_packet.len().checked_sub(TAG_LEN) else {
        return false;
    };
    let (body, actual) = retry_packet.split_at(tag_start);
    let mut pseudo_packet = Vec::with_capacity(1 + original_destination_id.len() + body.len());
    pseudo_packet.push(original_destination_id.len() as u8);
    pseudo_packet.extend_from_slice(original_destination_id.as_bytes());
    pseudo_packet.extend_from_slice(body);
    let Ok(mut key) = AeadCtx::new_default_tag(&Algorithm::aes_128_gcm(), &RETRY_INTEGRITY_KEY)
    else {
        return false;
    };
    let mut expected = [0u8; TAG_LEN];
    let sealed = key.seal_in_place_mut(
        &RETRY_INTEGRITY_NONCE,
        &mut [],
        &mut expected,
        &pseudo_packet,
    );
    matches!(sealed, Ok(tag) if tag.len() == TAG_LEN) && memcmp::eq(&expected, actual)
}
