#![forbid(unsafe_code)]

use boring::hash::MessageDigest;
use boring::pkey::{Id, PKey, Public};
use boring::rsa::Padding;
use boring::sign::{RsaPssSaltlen, Verifier};
use boring::x509::X509;

pub const RSA_PKCS1_SHA1: u16 = 0x0201;
pub const ECDSA_SHA1: u16 = 0x0203;
pub const RSA_PKCS1_SHA256: u16 = 0x0401;
pub const RSA_PKCS1_SHA384: u16 = 0x0501;
pub const RSA_PKCS1_SHA512: u16 = 0x0601;
pub const ECDSA_SECP256R1_SHA256: u16 = 0x0403;
pub const ECDSA_SECP384R1_SHA384: u16 = 0x0503;
pub const ECDSA_SECP521R1_SHA512: u16 = 0x0603;
pub const RSA_PSS_RSAE_SHA256: u16 = 0x0804;
pub const RSA_PSS_RSAE_SHA384: u16 = 0x0805;
pub const RSA_PSS_RSAE_SHA512: u16 = 0x0806;
pub const ED25519: u16 = 0x0807;

pub const TLS13_HANDSHAKE_SCHEMES: [u16; 6] = [
    ECDSA_SECP256R1_SHA256,
    ECDSA_SECP384R1_SHA384,
    ECDSA_SECP521R1_SHA512,
    RSA_PSS_RSAE_SHA256,
    RSA_PSS_RSAE_SHA384,
    RSA_PSS_RSAE_SHA512,
];

#[derive(Clone, Copy, PartialEq, Eq)]
enum Family {
    RsaPkcs1,
    RsaPss,
    Ecdsa,
    Ed25519,
}

fn scheme(code: u16) -> Option<(Family, Option<MessageDigest>)> {
    Some(match code {
        RSA_PKCS1_SHA1 => (Family::RsaPkcs1, Some(MessageDigest::sha1())),
        RSA_PKCS1_SHA256 => (Family::RsaPkcs1, Some(MessageDigest::sha256())),
        RSA_PKCS1_SHA384 => (Family::RsaPkcs1, Some(MessageDigest::sha384())),
        RSA_PKCS1_SHA512 => (Family::RsaPkcs1, Some(MessageDigest::sha512())),
        ECDSA_SHA1 => (Family::Ecdsa, Some(MessageDigest::sha1())),
        ECDSA_SECP256R1_SHA256 => (Family::Ecdsa, Some(MessageDigest::sha256())),
        ECDSA_SECP384R1_SHA384 => (Family::Ecdsa, Some(MessageDigest::sha384())),
        ECDSA_SECP521R1_SHA512 => (Family::Ecdsa, Some(MessageDigest::sha512())),
        RSA_PSS_RSAE_SHA256 => (Family::RsaPss, Some(MessageDigest::sha256())),
        RSA_PSS_RSAE_SHA384 => (Family::RsaPss, Some(MessageDigest::sha384())),
        RSA_PSS_RSAE_SHA512 => (Family::RsaPss, Some(MessageDigest::sha512())),
        ED25519 => (Family::Ed25519, None),
        _ => return None,
    })
}

pub fn certificate_public_key(certificate_der: &[u8]) -> Option<PKey<Public>> {
    X509::from_der(certificate_der).ok()?.public_key().ok()
}

pub fn verify(key: &PKey<Public>, code: u16, message: &[u8], signature: &[u8]) -> bool {
    let Some((family, digest)) = scheme(code) else {
        return false;
    };
    let expected = match family {
        Family::RsaPkcs1 | Family::RsaPss => Id::RSA,
        Family::Ecdsa => Id::EC,
        Family::Ed25519 => Id::ED25519,
    };
    if key.id() != expected {
        return false;
    }
    let verified = (|| {
        let mut verifier = match digest {
            Some(digest) => Verifier::new(digest, key)?,
            None => Verifier::new_without_digest(key)?,
        };
        if let (Family::RsaPss, Some(digest)) = (family, digest) {
            verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
            verifier.set_rsa_pss_saltlen(RsaPssSaltlen::DIGEST_LENGTH)?;
            verifier.set_rsa_mgf1_md(digest)?;
        }
        verifier.verify_oneshot(signature, message)
    })();
    verified.unwrap_or(false)
}

pub fn verify_with_certificate(
    certificate_der: &[u8],
    code: u16,
    message: &[u8],
    signature: &[u8],
) -> bool {
    certificate_public_key(certificate_der)
        .is_some_and(|key| verify(&key, code, message, signature))
}
