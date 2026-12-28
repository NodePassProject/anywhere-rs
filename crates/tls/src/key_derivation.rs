use anywhere_crypto::aead::AeadAlgorithm;
use anywhere_crypto::digest::{HashAlgorithm, digest, hkdf_expand, hkdf_extract, hmac};

pub const IV_LEN: usize = 12;

pub const HELLO_RETRY_REQUEST_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91,
    0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tls13CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13CipherSuite {
    pub const fn from_code(code: u16) -> Option<Self> {
        match code {
            0x1301 => Some(Self::Aes128GcmSha256),
            0x1302 => Some(Self::Aes256GcmSha384),
            0x1303 => Some(Self::ChaCha20Poly1305Sha256),
            _ => None,
        }
    }

    pub const fn code(self) -> u16 {
        match self {
            Self::Aes128GcmSha256 => 0x1301,
            Self::Aes256GcmSha384 => 0x1302,
            Self::ChaCha20Poly1305Sha256 => 0x1303,
        }
    }

    pub const fn hash(self) -> HashAlgorithm {
        match self {
            Self::Aes256GcmSha384 => HashAlgorithm::Sha384,
            Self::Aes128GcmSha256 | Self::ChaCha20Poly1305Sha256 => HashAlgorithm::Sha256,
        }
    }

    pub const fn aead(self) -> AeadAlgorithm {
        match self {
            Self::Aes128GcmSha256 => AeadAlgorithm::Aes128Gcm,
            Self::Aes256GcmSha384 => AeadAlgorithm::Aes256Gcm,
            Self::ChaCha20Poly1305Sha256 => AeadAlgorithm::ChaCha20Poly1305,
        }
    }

    pub fn transcript_hash(self, messages: &[u8]) -> Vec<u8> {
        digest(self.hash(), &[messages])
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct TrafficKeys {
    pub key: Vec<u8>,
    pub iv: [u8; IV_LEN],
}

impl std::fmt::Debug for TrafficKeys {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TrafficKeys")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct HandshakeSecrets {
    pub handshake_secret: Vec<u8>,
    pub client_traffic_secret: Vec<u8>,
    pub server_traffic_secret: Vec<u8>,
}

impl std::fmt::Debug for HandshakeSecrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HandshakeSecrets")
            .finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct ApplicationSecrets {
    pub client_traffic_secret: Vec<u8>,
    pub server_traffic_secret: Vec<u8>,
    pub exporter_master_secret: Vec<u8>,
}

impl std::fmt::Debug for ApplicationSecrets {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ApplicationSecrets")
            .finish_non_exhaustive()
    }
}

pub fn hkdf_expand_label(
    hash: HashAlgorithm,
    secret: &[u8],
    label: &str,
    context: &[u8],
    output: &mut [u8],
) {
    let mut info = Vec::with_capacity(2 + 1 + 6 + label.len() + 1 + context.len());
    info.extend_from_slice(&(output.len() as u16).to_be_bytes());
    info.push((6 + label.len()) as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(context.len() as u8);
    info.extend_from_slice(context);
    hkdf_expand(hash, secret, &info, output);
}

fn expand(hash: HashAlgorithm, secret: &[u8], label: &str, context: &[u8]) -> Vec<u8> {
    let mut output = vec![0u8; hash.output_len()];
    hkdf_expand_label(hash, secret, label, context, &mut output);
    output
}

fn derived(hash: HashAlgorithm, secret: &[u8]) -> Vec<u8> {
    expand(hash, secret, "derived", &digest(hash, &[]))
}

fn early_secret(suite: Tls13CipherSuite, psk: Option<&[u8]>) -> Vec<u8> {
    let hash = suite.hash();
    let zeros = vec![0u8; hash.output_len()];
    hkdf_extract(hash, &[], psk.unwrap_or(&zeros))
}

pub fn binder_key(suite: Tls13CipherSuite, psk: &[u8]) -> Vec<u8> {
    let hash = suite.hash();
    expand(
        hash,
        &early_secret(suite, Some(psk)),
        "res binder",
        &digest(hash, &[]),
    )
}

pub fn derive_handshake_secrets(
    suite: Tls13CipherSuite,
    shared_secret: &[u8],
    transcript_hash: &[u8],
) -> HandshakeSecrets {
    derive_resumed_handshake_secrets(suite, None, shared_secret, transcript_hash)
}

pub fn derive_resumed_handshake_secrets(
    suite: Tls13CipherSuite,
    psk: Option<&[u8]>,
    shared_secret: &[u8],
    transcript_hash: &[u8],
) -> HandshakeSecrets {
    let hash = suite.hash();
    let early_secret = early_secret(suite, psk);
    let handshake_secret = hkdf_extract(hash, &derived(hash, &early_secret), shared_secret);
    HandshakeSecrets {
        client_traffic_secret: expand(hash, &handshake_secret, "c hs traffic", transcript_hash),
        server_traffic_secret: expand(hash, &handshake_secret, "s hs traffic", transcript_hash),
        handshake_secret,
    }
}

pub fn derive_application_secrets(
    suite: Tls13CipherSuite,
    handshake_secret: &[u8],
    transcript_hash: &[u8],
) -> ApplicationSecrets {
    let hash = suite.hash();
    let zeros = vec![0u8; hash.output_len()];
    let master_secret = hkdf_extract(hash, &derived(hash, handshake_secret), &zeros);
    ApplicationSecrets {
        client_traffic_secret: expand(hash, &master_secret, "c ap traffic", transcript_hash),
        server_traffic_secret: expand(hash, &master_secret, "s ap traffic", transcript_hash),
        exporter_master_secret: expand(hash, &master_secret, "exp master", transcript_hash),
    }
}

pub fn resumption_master_secret(
    suite: Tls13CipherSuite,
    handshake_secret: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let hash = suite.hash();
    let zeros = vec![0u8; hash.output_len()];
    let master_secret = hkdf_extract(hash, &derived(hash, handshake_secret), &zeros);
    expand(hash, &master_secret, "res master", transcript_hash)
}

pub fn resumption_psk(
    suite: Tls13CipherSuite,
    resumption_master_secret: &[u8],
    nonce: &[u8],
) -> Vec<u8> {
    expand(suite.hash(), resumption_master_secret, "resumption", nonce)
}

pub fn traffic_keys(suite: Tls13CipherSuite, traffic_secret: &[u8]) -> TrafficKeys {
    let hash = suite.hash();
    let mut key = vec![0u8; suite.aead().key_len()];
    hkdf_expand_label(hash, traffic_secret, "key", &[], &mut key);
    let mut iv = [0u8; IV_LEN];
    hkdf_expand_label(hash, traffic_secret, "iv", &[], &mut iv);
    TrafficKeys { key, iv }
}

pub fn finished_verify_data(
    suite: Tls13CipherSuite,
    traffic_secret: &[u8],
    transcript_hash: &[u8],
) -> Vec<u8> {
    let hash = suite.hash();
    let finished_key = expand(hash, traffic_secret, "finished", &[]);
    hmac(hash, &finished_key, &[transcript_hash])
}

pub fn next_traffic_secret(suite: Tls13CipherSuite, traffic_secret: &[u8]) -> Vec<u8> {
    expand(suite.hash(), traffic_secret, "traffic upd", &[])
}

pub fn export_keying_material(
    suite: Tls13CipherSuite,
    exporter_master_secret: &[u8],
    label: &str,
    context: &[u8],
    output: &mut [u8],
) {
    let hash = suite.hash();
    let secret = expand(hash, exporter_master_secret, label, &digest(hash, &[]));
    hkdf_expand_label(hash, &secret, "exporter", &digest(hash, &[context]), output);
}

pub fn record_nonce(iv: &[u8; IV_LEN], sequence: u64) -> [u8; IV_LEN] {
    let mut nonce = *iv;
    for (byte, counter) in nonce[IV_LEN - 8..].iter_mut().zip(sequence.to_be_bytes()) {
        *byte ^= counter;
    }
    nonce
}

pub fn ech_accept_confirmation(
    suite: Tls13CipherSuite,
    inner_random: &[u8],
    transcript_hash: &[u8],
) -> [u8; 8] {
    let hash = suite.hash();
    let pseudorandom_key = hkdf_extract(hash, &[], inner_random);
    let mut confirmation = [0u8; 8];
    hkdf_expand_label(
        hash,
        &pseudorandom_key,
        "ech accept confirmation",
        transcript_hash,
        &mut confirmation,
    );
    confirmation
}
