#![forbid(unsafe_code)]

use boring::symm::{Cipher, Crypter, Mode};

use super::CryptoError;

pub const BLOCK_LEN: usize = 16;

fn cipher(key: &[u8]) -> Result<Cipher, CryptoError> {
    match key.len() {
        16 => Ok(Cipher::aes_128_cbc()),
        32 => Ok(Cipher::aes_256_cbc()),
        _ => Err(CryptoError),
    }
}

fn transform_append(
    key: &[u8],
    iv: &[u8; BLOCK_LEN],
    mode: Mode,
    input: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    if !input.len().is_multiple_of(BLOCK_LEN) {
        return Err(CryptoError);
    }
    let mut crypter = Crypter::new(cipher(key)?, mode, key, Some(iv)).map_err(|_| CryptoError)?;
    crypter.pad(false);
    let start = output.len();
    output.resize(start + input.len() + BLOCK_LEN, 0);
    match crypter.update(input, &mut output[start..]) {
        Ok(written) if written == input.len() => {
            output.truncate(start + written);
            Ok(())
        }
        _ => {
            output.truncate(start);
            Err(CryptoError)
        }
    }
}

pub fn encrypt_append(
    key: &[u8],
    iv: &[u8; BLOCK_LEN],
    plaintext: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    transform_append(key, iv, Mode::Encrypt, plaintext, output)
}

pub fn decrypt_append(
    key: &[u8],
    iv: &[u8; BLOCK_LEN],
    ciphertext: &[u8],
    output: &mut Vec<u8>,
) -> Result<(), CryptoError> {
    transform_append(key, iv, Mode::Decrypt, ciphertext, output)
}
