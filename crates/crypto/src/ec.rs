#![forbid(unsafe_code)]

use std::cmp::Ordering;

use boring::bn::{BigNum, BigNumContext};
use boring::ec::{EcGroup, EcPoint, PointConversionForm};
use boring::nid::Nid;

pub const P256_SCALAR_LEN: usize = 32;
pub const P256_PUBLIC_KEY_LEN: usize = 65;

pub fn p256_public_key_from_scalar(scalar: &[u8]) -> Option<[u8; P256_PUBLIC_KEY_LEN]> {
    if scalar.len() != P256_SCALAR_LEN {
        return None;
    }
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1).ok()?;
    let mut context = BigNumContext::new().ok()?;
    let mut order = BigNum::new().ok()?;
    group.order(&mut order, &mut context).ok()?;
    let private_number = BigNum::from_slice(scalar).ok()?;
    if private_number.num_bits() == 0 || private_number.ucmp(&order) != Ordering::Less {
        return None;
    }
    let mut point = EcPoint::new(&group).ok()?;
    point
        .mul_generator(&group, &private_number, &mut context)
        .ok()?;
    point
        .to_bytes(&group, PointConversionForm::UNCOMPRESSED, &mut context)
        .ok()?
        .try_into()
        .ok()
}
