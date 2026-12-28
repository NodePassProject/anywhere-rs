#![forbid(unsafe_code)]

use boring::hash::MessageDigest;
use boring::hkdf::HkdfSuite;
use boring::hmac::Hmac;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Md5,
    Sha1,
    Sha224,
    Sha256,
    Sha384,
    Sha512,
}

impl HashAlgorithm {
    pub const fn output_len(self) -> usize {
        match self {
            Self::Md5 => 16,
            Self::Sha1 => 20,
            Self::Sha224 => 28,
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    fn message_digest(self) -> MessageDigest {
        match self {
            Self::Md5 => MessageDigest::md5(),
            Self::Sha1 => MessageDigest::sha1(),
            Self::Sha224 => MessageDigest::sha224(),
            Self::Sha256 => MessageDigest::sha256(),
            Self::Sha384 => MessageDigest::sha384(),
            Self::Sha512 => MessageDigest::sha512(),
        }
    }
}

pub fn digest(algorithm: HashAlgorithm, parts: &[&[u8]]) -> Vec<u8> {
    let mut hasher = boring::hash::Hasher::new(algorithm.message_digest()).expect("digest context");
    for part in parts {
        hasher.update(part).expect("digest update");
    }
    hasher.finish().expect("digest output").to_vec()
}

pub fn hmac(algorithm: HashAlgorithm, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let mut context = Hmac::init(key, &algorithm.message_digest()).expect("HMAC context");
    for part in parts {
        context.update(part).expect("HMAC update");
    }
    context.finalize().expect("HMAC output")
}

pub fn hkdf_extract(algorithm: HashAlgorithm, salt: &[u8], input_key_material: &[u8]) -> Vec<u8> {
    HkdfSuite::new(algorithm.message_digest())
        .extract(salt, input_key_material)
        .expect("HKDF extract")
        .to_vec()
}

pub fn hkdf_expand(
    algorithm: HashAlgorithm,
    pseudorandom_key: &[u8],
    info: &[u8],
    output: &mut [u8],
) {
    HkdfSuite::new(algorithm.message_digest())
        .expand(pseudorandom_key, info, output)
        .expect("HKDF expand");
}

pub fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    left.len() == right.len() && boring::memcmp::eq(left, right)
}
