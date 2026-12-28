use anywhere_crypto::x25519;

use crate::Result;

pub trait TlsCustomization: Send + Sync {
    fn authenticate(
        &self,
        client_hello: &mut [u8],
        random: &[u8; 32],
        key: &x25519::KeyPair,
    ) -> Result<Box<dyn TlsAuthentication>>;
}

pub trait TlsAuthentication: Send + Sync {
    fn session_id(&self) -> &[u8];

    fn verify(&self, leaf: &[u8]) -> bool;
}
