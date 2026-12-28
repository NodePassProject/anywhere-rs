pub mod aead;
pub mod aes;
pub mod cbc;
pub mod chacha20;
pub mod digest;
pub mod ec;
pub mod ecdh;
pub mod hpke;
pub mod random;
pub mod rsa;
pub mod signature;
pub mod x25519;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CryptoError;

impl std::fmt::Display for CryptoError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("cryptographic operation failed")
    }
}

impl std::error::Error for CryptoError {}
