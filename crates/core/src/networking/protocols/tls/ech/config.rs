use crate::crypto::hpke::{HpkeAead, HpkeKdf, HpkeKem};
use crate::{AnywhereError, EchError, Error, Result, TlsError};

pub const ECH_EXTENSION_CODEPOINT: u16 = 0xFE0D;

const MAX_DNS_NAME_LEN: usize = 253;
const MAX_DNS_LABEL_LEN: usize = 63;
const MANDATORY_EXTENSION_BIT: u16 = 0x8000;

pub(super) fn ech_error(failure: EchError) -> Error {
    AnywhereError::Tls(TlsError::Ech(failure)).into()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EchCipherSuite {
    pub kdf_id: u16,
    pub aead_id: u16,
}

impl EchCipherSuite {
    fn is_supported(self) -> bool {
        HpkeAead::from_id(self.aead_id).is_some() && HpkeKdf::from_id(self.kdf_id).is_some()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchConfigExtension {
    pub kind: u16,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EchConfig {
    pub raw: Vec<u8>,
    pub version: u16,
    pub config_id: u8,
    pub kem_id: u16,
    pub public_key: Vec<u8>,
    pub cipher_suites: Vec<EchCipherSuite>,
    pub max_name_length: u8,
    pub public_name: String,
    pub extensions: Vec<EchConfigExtension>,
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    fn u8(&mut self) -> Option<u8> {
        self.bytes(1).map(|bytes| bytes[0])
    }

    fn u16(&mut self) -> Option<u16> {
        self.bytes(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn u8_prefixed(&mut self) -> Option<&'a [u8]> {
        let length = self.u8()?;
        self.bytes(usize::from(length))
    }

    fn u16_prefixed(&mut self) -> Option<&'a [u8]> {
        let length = self.u16()?;
        self.bytes(usize::from(length))
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl EchConfig {
    pub fn parse_list(data: &[u8]) -> Result<Vec<Self>> {
        let mut reader = Reader(data);
        let list_length = reader
            .u16()
            .ok_or_else(|| ech_error(EchError::MalformedConfigList))?;
        if usize::from(list_length) != reader.0.len() {
            return Err(ech_error(EchError::MalformedConfigList));
        }

        let malformed = || ech_error(EchError::MalformedConfig);
        let mut configs = Vec::new();
        while !reader.is_empty() {
            let record = reader.0;
            let version = reader.u16().ok_or_else(malformed)?;
            let body = reader.u16_prefixed().ok_or_else(malformed)?;
            if version == ECH_EXTENSION_CODEPOINT {
                let raw = &record[..4 + body.len()];
                configs.push(Self::parse_body(body, version, raw).ok_or_else(malformed)?);
            }
        }
        Ok(configs)
    }

    fn parse_body(body: &[u8], version: u16, raw: &[u8]) -> Option<Self> {
        let mut reader = Reader(body);
        let config_id = reader.u8()?;
        let kem_id = reader.u16()?;
        let public_key = reader.u16_prefixed()?;

        let mut suite_reader = Reader(reader.u16_prefixed()?);
        let mut cipher_suites = Vec::new();
        while !suite_reader.is_empty() {
            cipher_suites.push(EchCipherSuite {
                kdf_id: suite_reader.u16()?,
                aead_id: suite_reader.u16()?,
            });
        }

        let max_name_length = reader.u8()?;
        let public_name = reader.u8_prefixed()?;

        let mut extension_reader = Reader(reader.u16_prefixed()?);
        let mut extensions = Vec::new();
        while !extension_reader.is_empty() {
            extensions.push(EchConfigExtension {
                kind: extension_reader.u16()?,
                data: extension_reader.u16_prefixed()?.to_vec(),
            });
        }

        if !reader.is_empty() {
            return None;
        }
        Some(Self {
            raw: raw.to_vec(),
            version,
            config_id,
            kem_id,
            public_key: public_key.to_vec(),
            cipher_suites,
            max_name_length,
            public_name: String::from_utf8_lossy(public_name).into_owned(),
            extensions,
        })
    }

    pub fn pick(list: &[Self]) -> Option<&Self> {
        list.iter().find(|config| {
            HpkeKem::from_id(config.kem_id).is_some()
                && config.pick_cipher_suite().is_some()
                && Self::is_valid_dns_name(&config.public_name)
                && config
                    .extensions
                    .iter()
                    .all(|extension| extension.kind & MANDATORY_EXTENSION_BIT == 0)
        })
    }

    pub fn pick_cipher_suite(&self) -> Option<EchCipherSuite> {
        self.cipher_suites
            .iter()
            .copied()
            .find(|suite| suite.is_supported())
    }

    pub fn is_valid_dns_name(name: &str) -> bool {
        if name.len() > MAX_DNS_NAME_LEN {
            return false;
        }
        let labels: Vec<&[u8]> = name.split('.').map(str::as_bytes).collect();
        labels.len() >= 2
            && labels.iter().all(|label| {
                !label.is_empty()
                    && label.len() <= MAX_DNS_LABEL_LEN
                    && label.first() != Some(&b'-')
                    && label.last() != Some(&b'-')
                    && label
                        .iter()
                        .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            })
    }
}
