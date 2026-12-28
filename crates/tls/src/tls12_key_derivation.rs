use anywhere_crypto::digest::{HashAlgorithm, digest, hmac};

pub const MASTER_SECRET_LEN: usize = 48;
pub const VERIFY_DATA_LEN: usize = 12;
pub const CLIENT_FINISHED_LABEL: &str = "client finished";
pub const SERVER_FINISHED_LABEL: &str = "server finished";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tls12KeyExchange {
    Ecdhe,
    Rsa,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Tls12Protection {
    AesGcm { key_len: usize },
    ChaCha20Poly1305,
    AesCbc { key_len: usize, mac: HashAlgorithm },
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tls12CipherSuite {
    code: u16,
    key_exchange: Tls12KeyExchange,
    protection: Tls12Protection,
    prf_hash: HashAlgorithm,
}

impl std::fmt::Debug for Tls12CipherSuite {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "Tls12CipherSuite(0x{:04x})", self.code)
    }
}

impl Tls12CipherSuite {
    pub const fn from_code(code: u16) -> Option<Self> {
        use HashAlgorithm::{Sha1, Sha256, Sha384};
        use Tls12KeyExchange::{Ecdhe, Rsa};
        use Tls12Protection::{AesGcm, ChaCha20Poly1305};

        let (key_exchange, protection, prf_hash) = match code {
            0xC02B => (Ecdhe, AesGcm { key_len: 16 }, Sha256),
            0xC02C => (Ecdhe, AesGcm { key_len: 32 }, Sha384),
            0xC02F => (Ecdhe, AesGcm { key_len: 16 }, Sha256),
            0xC030 => (Ecdhe, AesGcm { key_len: 32 }, Sha384),
            0xCCA9 => (Ecdhe, ChaCha20Poly1305, Sha256),
            0xCCA8 => (Ecdhe, ChaCha20Poly1305, Sha256),
            0xC009 => (Ecdhe, cbc(16, Sha1), Sha256),
            0xC00A => (Ecdhe, cbc(32, Sha1), Sha256),
            0xC013 => (Ecdhe, cbc(16, Sha1), Sha256),
            0xC014 => (Ecdhe, cbc(32, Sha1), Sha256),
            0xC023 => (Ecdhe, cbc(16, Sha256), Sha256),
            0xC024 => (Ecdhe, cbc(32, Sha384), Sha384),
            0xC027 => (Ecdhe, cbc(16, Sha256), Sha256),
            0xC028 => (Ecdhe, cbc(32, Sha384), Sha384),
            0x009C => (Rsa, AesGcm { key_len: 16 }, Sha256),
            0x009D => (Rsa, AesGcm { key_len: 32 }, Sha384),
            0x002F => (Rsa, cbc(16, Sha1), Sha256),
            0x0035 => (Rsa, cbc(32, Sha1), Sha256),
            0x003C => (Rsa, cbc(16, Sha256), Sha256),
            0x003D => (Rsa, cbc(32, Sha256), Sha256),
            _ => return None,
        };
        Some(Self {
            code,
            key_exchange,
            protection,
            prf_hash,
        })
    }

    pub const fn key_exchange(self) -> Tls12KeyExchange {
        self.key_exchange
    }

    pub const fn protection(self) -> Tls12Protection {
        self.protection
    }

    pub const fn prf_hash(self) -> HashAlgorithm {
        self.prf_hash
    }

    pub const fn mac_len(self) -> usize {
        match self.protection {
            Tls12Protection::AesCbc { mac, .. } => mac.output_len(),
            Tls12Protection::AesGcm { .. } | Tls12Protection::ChaCha20Poly1305 => 0,
        }
    }

    pub const fn key_len(self) -> usize {
        match self.protection {
            Tls12Protection::AesGcm { key_len } | Tls12Protection::AesCbc { key_len, .. } => {
                key_len
            }
            Tls12Protection::ChaCha20Poly1305 => 32,
        }
    }

    pub const fn iv_len(self) -> usize {
        match self.protection {
            Tls12Protection::AesGcm { .. } => 4,
            Tls12Protection::ChaCha20Poly1305 => 12,
            Tls12Protection::AesCbc { .. } => 16,
        }
    }

    pub fn transcript_hash(self, messages: &[u8]) -> Vec<u8> {
        digest(self.prf_hash, &[messages])
    }
}

const fn cbc(key_len: usize, mac: HashAlgorithm) -> Tls12Protection {
    Tls12Protection::AesCbc { key_len, mac }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Tls12KeyBlock {
    pub client_mac_key: Vec<u8>,
    pub server_mac_key: Vec<u8>,
    pub client_key: Vec<u8>,
    pub server_key: Vec<u8>,
    pub client_iv: Vec<u8>,
    pub server_iv: Vec<u8>,
}

impl std::fmt::Debug for Tls12KeyBlock {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Tls12KeyBlock")
            .finish_non_exhaustive()
    }
}

pub fn prf(hash: HashAlgorithm, secret: &[u8], label: &str, seed: &[&[u8]], output: &mut [u8]) {
    let mut labelled = Vec::with_capacity(1 + seed.len());
    labelled.push(label.as_bytes());
    labelled.extend_from_slice(seed);
    let mut chain = hmac(hash, secret, &labelled);
    let mut written = 0;
    while written < output.len() {
        let mut parts = Vec::with_capacity(1 + labelled.len());
        parts.push(chain.as_slice());
        parts.extend_from_slice(&labelled);
        let block = hmac(hash, secret, &parts);
        let count = block.len().min(output.len() - written);
        output[written..written + count].copy_from_slice(&block[..count]);
        written += count;
        chain = hmac(hash, secret, &[&chain]);
    }
}

pub fn master_secret(
    hash: HashAlgorithm,
    pre_master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> [u8; MASTER_SECRET_LEN] {
    let mut output = [0u8; MASTER_SECRET_LEN];
    prf(
        hash,
        pre_master_secret,
        "master secret",
        &[client_random, server_random],
        &mut output,
    );
    output
}

pub fn extended_master_secret(
    hash: HashAlgorithm,
    pre_master_secret: &[u8],
    session_hash: &[u8],
) -> [u8; MASTER_SECRET_LEN] {
    let mut output = [0u8; MASTER_SECRET_LEN];
    prf(
        hash,
        pre_master_secret,
        "extended master secret",
        &[session_hash],
        &mut output,
    );
    output
}

pub fn key_block(
    suite: Tls12CipherSuite,
    master_secret: &[u8],
    client_random: &[u8],
    server_random: &[u8],
) -> Tls12KeyBlock {
    let (mac_len, key_len, iv_len) = (suite.mac_len(), suite.key_len(), suite.iv_len());
    let mut block = vec![0u8; 2 * (mac_len + key_len + iv_len)];
    prf(
        suite.prf_hash(),
        master_secret,
        "key expansion",
        &[server_random, client_random],
        &mut block,
    );
    let mut rest = block.as_slice();
    let mut take = |count: usize| {
        let (taken, remaining) = rest.split_at(count);
        rest = remaining;
        taken.to_vec()
    };
    Tls12KeyBlock {
        client_mac_key: take(mac_len),
        server_mac_key: take(mac_len),
        client_key: take(key_len),
        server_key: take(key_len),
        client_iv: take(iv_len),
        server_iv: take(iv_len),
    }
}

pub fn finished_verify_data(
    hash: HashAlgorithm,
    master_secret: &[u8],
    label: &str,
    transcript_hash: &[u8],
) -> [u8; VERIFY_DATA_LEN] {
    let mut output = [0u8; VERIFY_DATA_LEN];
    prf(hash, master_secret, label, &[transcript_hash], &mut output);
    output
}
