use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::hex;
use crate::crypto::digest::{HashAlgorithm, digest};
use crate::crypto::random;

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Uuid([u8; 16]);

impl Uuid {
    pub const NIL: Self = Self([0; 16]);

    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    pub fn random() -> Self {
        let mut bytes: [u8; 16] = random::array();
        bytes[6] = (bytes[6] & 0x0F) | 0x40;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Self(bytes)
    }

    pub fn parse(text: &str) -> Option<Self> {
        let characters = text.as_bytes();
        if characters.len() != 36 {
            return None;
        }
        let mut digits = String::with_capacity(32);
        for (position, character) in characters.iter().enumerate() {
            match position {
                8 | 13 | 18 | 23 if *character == b'-' => {}
                8 | 13 | 18 | 23 => return None,
                _ if character.is_ascii_hexdigit() => digits.push(char::from(*character)),
                _ => return None,
            }
        }
        Self::from_hex(&digits)
    }

    pub fn name_based(namespace: Self, name: &str) -> Self {
        let hash = digest(HashAlgorithm::Sha1, &[&namespace.0, name.as_bytes()]);
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&hash[..16]);
        bytes[6] = (bytes[6] & 0x0F) | 0x50;
        bytes[8] = (bytes[8] & 0x3F) | 0x80;
        Self(bytes)
    }

    pub fn from_vless_string(value: &str) -> Option<Self> {
        match value.len() {
            32 => Self::from_hex(value),
            33..=36 => Self::parse(value),
            1..=30 => Some(Self::name_based(Self::NIL, value)),
            _ => None,
        }
    }

    pub fn lowercase_string(&self) -> String {
        let digits = hex::encode(&self.0);
        format!(
            "{}-{}-{}-{}-{}",
            &digits[..8],
            &digits[8..12],
            &digits[12..16],
            &digits[16..20],
            &digits[20..]
        )
    }

    fn from_hex(digits: &str) -> Option<Self> {
        hex::decode(digits)?.try_into().ok().map(Self)
    }
}

impl fmt::Display for Uuid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.lowercase_string().to_ascii_uppercase())
    }
}

impl fmt::Debug for Uuid {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, formatter)
    }
}

impl Serialize for Uuid {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Uuid {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        Self::parse(&text).ok_or_else(|| serde::de::Error::custom(format!("invalid UUID: {text}")))
    }
}
