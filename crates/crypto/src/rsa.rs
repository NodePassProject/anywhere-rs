#![forbid(unsafe_code)]

use boring::pkey::{HasPublic, PKeyRef};
use boring::rsa::Padding;

use super::CryptoError;
use super::signature::certificate_public_key;

pub fn encrypt_pkcs1<T: HasPublic>(
    key: &PKeyRef<T>,
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let rsa = key.rsa().map_err(|_| CryptoError)?;
    let mut output = vec![0u8; rsa.size() as usize];
    let written = rsa
        .public_encrypt(plaintext, &mut output, Padding::PKCS1)
        .map_err(|_| CryptoError)?;
    output.truncate(written);
    Ok(output)
}

pub fn encrypt_to_certificate(
    certificate_der: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    let key = certificate_public_key(certificate_der).ok_or(CryptoError)?;
    encrypt_pkcs1(&key, plaintext)
}
