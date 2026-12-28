#![forbid(unsafe_code)]

use boring::symm::{Cipher, Crypter, Mode};

use super::CryptoError;

pub const BLOCK_LEN: usize = 16;

fn ecb(key: &[u8]) -> Result<Cipher, CryptoError> {
    match key.len() {
        16 => Ok(Cipher::aes_128_ecb()),
        24 => Ok(Cipher::aes_192_ecb()),
        32 => Ok(Cipher::aes_256_ecb()),
        _ => Err(CryptoError),
    }
}

fn transform_block(
    key: &[u8],
    mode: Mode,
    block: &[u8; BLOCK_LEN],
) -> Result<[u8; BLOCK_LEN], CryptoError> {
    let mut crypter = Crypter::new(ecb(key)?, mode, key, None).map_err(|_| CryptoError)?;
    crypter.pad(false);
    let mut output = [0u8; BLOCK_LEN * 2];
    let written = crypter
        .update(block, &mut output)
        .map_err(|_| CryptoError)?;
    if written != BLOCK_LEN {
        return Err(CryptoError);
    }
    let mut result = [0u8; BLOCK_LEN];
    result.copy_from_slice(&output[..BLOCK_LEN]);
    Ok(result)
}

pub fn encrypt_block(key: &[u8], block: &[u8; BLOCK_LEN]) -> Result<[u8; BLOCK_LEN], CryptoError> {
    transform_block(key, Mode::Encrypt, block)
}

pub fn decrypt_block(key: &[u8], block: &[u8; BLOCK_LEN]) -> Result<[u8; BLOCK_LEN], CryptoError> {
    transform_block(key, Mode::Decrypt, block)
}
