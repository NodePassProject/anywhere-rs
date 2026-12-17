use crate::crypto::digest::{HashAlgorithm, digest, hkdf_expand, hkdf_extract};
use crate::utilities::base64;

const SUBKEY_INFO: &[u8] = b"ss-subkey";
const IDENTITY_SUBKEY_CONTEXT: &str = "shadowsocks 2022 identity subkey";
const SESSION_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";

pub(super) fn derive_key(password: &str, key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut previous: Vec<u8> = Vec::new();
    while key.len() < key_len {
        previous = digest(HashAlgorithm::Md5, &[&previous, password.as_bytes()]);
        key.extend_from_slice(&previous);
    }
    key.truncate(key_len);
    key
}

pub(super) fn derive_subkey(master_key: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let pseudorandom_key = hkdf_extract(HashAlgorithm::Sha1, salt, master_key);
    let mut subkey = vec![0u8; key_len];
    hkdf_expand(
        HashAlgorithm::Sha1,
        &pseudorandom_key,
        SUBKEY_INFO,
        &mut subkey,
    );
    subkey
}

pub(super) fn decode_psk_list(password: &str, key_len: usize) -> Option<Vec<Vec<u8>>> {
    password
        .split(':')
        .map(|part| base64::decode(part).filter(|psk| psk.len() == key_len))
        .collect()
}

pub(super) fn blake3_hash16(data: &[u8]) -> [u8; 16] {
    let mut output = [0u8; 16];
    output.copy_from_slice(&blake3::hash(data).as_bytes()[..16]);
    output
}

fn derive(context: &str, psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(psk);
    hasher.update(salt);
    let mut key = vec![0u8; key_len];
    hasher.finalize_xof().fill(&mut key);
    key
}

pub(super) fn derive_identity_subkey(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    derive(IDENTITY_SUBKEY_CONTEXT, psk, salt, key_len)
}

pub(super) fn derive_session_key(psk: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    derive(SESSION_SUBKEY_CONTEXT, psk, salt, key_len)
}
