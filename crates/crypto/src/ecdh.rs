#![forbid(unsafe_code)]

use boring::bn::{BigNum, BigNumContext};
use boring::derive::Deriver;
use boring::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use boring::nid::Nid;
use boring::pkey::{PKey, Private};

use super::CryptoError;

const UNCOMPRESSED_POINT: u8 = 0x04;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Curve {
    P256,
    P384,
    P521,
}

impl Curve {
    pub const fn field_len(self) -> usize {
        match self {
            Self::P256 => 32,
            Self::P384 => 48,
            Self::P521 => 66,
        }
    }

    pub const fn public_key_len(self) -> usize {
        1 + 2 * self.field_len()
    }

    fn group(self) -> Result<EcGroup, CryptoError> {
        let name = match self {
            Self::P256 => Nid::X9_62_PRIME256V1,
            Self::P384 => Nid::SECP384R1,
            Self::P521 => Nid::SECP521R1,
        };
        EcGroup::from_curve_name(name).map_err(|_| CryptoError)
    }
}

pub struct KeyPair {
    curve: Curve,
    private_key: PKey<Private>,
    public_key: Vec<u8>,
}

impl std::fmt::Debug for KeyPair {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyPair")
            .field("curve", &self.curve)
            .field("public_key", &self.public_key)
            .finish_non_exhaustive()
    }
}

impl KeyPair {
    fn from_key(curve: Curve, group: &EcGroup, key: EcKey<Private>) -> Result<Self, CryptoError> {
        let mut context = BigNumContext::new().map_err(|_| CryptoError)?;
        let public_key = key
            .public_key()
            .to_bytes(group, PointConversionForm::UNCOMPRESSED, &mut context)
            .map_err(|_| CryptoError)?;
        if public_key.len() != curve.public_key_len() {
            return Err(CryptoError);
        }
        Ok(Self {
            curve,
            private_key: PKey::from_ec_key(key).map_err(|_| CryptoError)?,
            public_key,
        })
    }

    pub fn generate(curve: Curve) -> Result<Self, CryptoError> {
        let group = curve.group()?;
        let key = EcKey::generate(&group).map_err(|_| CryptoError)?;
        Self::from_key(curve, &group, key)
    }

    pub fn from_scalar(curve: Curve, scalar: &[u8]) -> Result<Self, CryptoError> {
        if scalar.len() != curve.field_len() {
            return Err(CryptoError);
        }
        let group = curve.group()?;
        let mut context = BigNumContext::new().map_err(|_| CryptoError)?;
        let private_number = BigNum::from_slice(scalar).map_err(|_| CryptoError)?;
        let mut point = EcPoint::new(&group).map_err(|_| CryptoError)?;
        point
            .mul_generator(&group, &private_number, &mut context)
            .map_err(|_| CryptoError)?;
        let key = EcKey::from_private_components(&group, &private_number, &point)
            .map_err(|_| CryptoError)?;
        key.check_key().map_err(|_| CryptoError)?;
        Self::from_key(curve, &group, key)
    }

    pub fn curve(&self) -> Curve {
        self.curve
    }

    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    pub fn key_agreement(&self, peer_public: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if peer_public.len() != self.curve.public_key_len() || peer_public[0] != UNCOMPRESSED_POINT
        {
            return Err(CryptoError);
        }
        let group = self.curve.group()?;
        let mut context = BigNumContext::new().map_err(|_| CryptoError)?;
        let point =
            EcPoint::from_bytes(&group, peer_public, &mut context).map_err(|_| CryptoError)?;
        let peer = EcKey::from_public_key(&group, &point).map_err(|_| CryptoError)?;
        peer.check_key().map_err(|_| CryptoError)?;
        let peer = PKey::from_ec_key(peer).map_err(|_| CryptoError)?;
        let mut deriver = Deriver::new(&self.private_key).map_err(|_| CryptoError)?;
        deriver.set_peer(&peer).map_err(|_| CryptoError)?;
        let shared = deriver.derive_to_vec().map_err(|_| CryptoError)?;
        if shared.len() != self.curve.field_len() {
            return Err(CryptoError);
        }
        Ok(shared)
    }
}
