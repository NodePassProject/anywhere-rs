use std::fmt;

use super::super::key_derivation::{Tls13CipherSuite, ech_accept_confirmation};
use super::config::{ECH_EXTENSION_CODEPOINT, EchCipherSuite, EchConfig, ech_error};
use crate::crypto::digest::constant_time_eq;
use crate::crypto::hpke::{self, HpkeAead, HpkeKdf, HpkeKem, HpkeSender};
use crate::{EchError, Error, Result};

pub const AEAD_TAG_LEN: usize = hpke::TAG_LEN;

const INFO_LABEL: &[u8] = b"tls ech\0";
const RANDOM_LEN: usize = 32;
const CONFIRMATION_LEN: usize = 8;
const SERVER_HELLO_RANDOM_END: usize = 4 + 2 + RANDOM_LEN;
const SERVER_HELLO_CONFIRMATION_START: usize = SERVER_HELLO_RANDOM_END - CONFIRMATION_LEN;
const OUTER_CLIENT_HELLO: u8 = 0x00;
const PADDING_BLOCK: usize = 32;
const ABSENT_NAME_PADDING: usize = 9;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EchOutcome {
    Undetermined,
    Accepted,
    Rejected { retry_config_list: Option<Vec<u8>> },
}

pub struct EchClientContext {
    config: EchConfig,
    cipher_suite: EchCipherSuite,
    sender: Option<HpkeSender>,
    encapsulated_key: [u8; hpke::ENCAPSULATED_KEY_LEN],
    inner_transcript_message: Vec<u8>,
    inner_random: [u8; RANDOM_LEN],
    outcome: EchOutcome,
}

impl fmt::Debug for EchClientContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EchClientContext")
            .field("config_id", &self.config.config_id)
            .field("public_name", &self.config.public_name)
            .field("cipher_suite", &self.cipher_suite)
            .field("outcome", &self.outcome)
            .finish_non_exhaustive()
    }
}

impl EchClientContext {
    pub fn new(config: &EchConfig, cipher_suite: EchCipherSuite) -> Result<Self> {
        let kem =
            HpkeKem::from_id(config.kem_id).ok_or_else(|| ech_error(EchError::UnsupportedKem))?;
        let kdf = HpkeKdf::from_id(cipher_suite.kdf_id)
            .ok_or_else(|| ech_error(EchError::UnsupportedKdf))?;
        let aead = HpkeAead::from_id(cipher_suite.aead_id)
            .ok_or_else(|| ech_error(EchError::UnsupportedAead))?;
        let public_key = config
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| ech_error(EchError::InvalidPublicKey))?;

        let info = [INFO_LABEL, &config.raw].concat();
        let sender = HpkeSender::setup_base(kem, kdf, aead, public_key, &info)
            .map_err(|_| ech_error(EchError::HpkeSetupFailed))?;

        Ok(Self {
            config: config.clone(),
            cipher_suite,
            encapsulated_key: *sender.encapsulated_key(),
            sender: Some(sender),
            inner_transcript_message: Vec::new(),
            inner_random: [0u8; RANDOM_LEN],
            outcome: EchOutcome::Undetermined,
        })
    }

    pub fn config(&self) -> &EchConfig {
        &self.config
    }

    pub fn cipher_suite(&self) -> EchCipherSuite {
        self.cipher_suite
    }

    pub fn encapsulated_key(&self) -> &[u8; hpke::ENCAPSULATED_KEY_LEN] {
        &self.encapsulated_key
    }

    pub fn public_name(&self) -> &str {
        &self.config.public_name
    }

    pub fn inner_transcript_message(&self) -> &[u8] {
        &self.inner_transcript_message
    }

    pub fn inner_random(&self) -> &[u8; RANDOM_LEN] {
        &self.inner_random
    }

    pub fn outcome(&self) -> &EchOutcome {
        &self.outcome
    }

    pub fn is_rejected(&self) -> bool {
        matches!(self.outcome, EchOutcome::Rejected { .. })
    }

    pub fn seal(&mut self, plaintext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>> {
        let mut sender = self
            .sender
            .take()
            .ok_or_else(|| ech_error(EchError::SealFailed))?;
        sender
            .seal(associated_data, plaintext)
            .map_err(|_| ech_error(EchError::SealFailed))
    }

    pub(in super::super) fn set_inner_hello(
        &mut self,
        transcript_message: Vec<u8>,
        random: [u8; RANDOM_LEN],
    ) {
        self.inner_transcript_message = transcript_message;
        self.inner_random = random;
    }

    pub(in super::super) fn confirm_acceptance(
        &mut self,
        suite: Tls13CipherSuite,
        server_hello: &[u8],
    ) -> Option<Vec<u8>> {
        if self.is_accepted_by(suite, server_hello) {
            self.outcome = EchOutcome::Accepted;
            Some(self.inner_transcript_message.clone())
        } else {
            self.outcome = EchOutcome::Rejected {
                retry_config_list: None,
            };
            None
        }
    }

    fn is_accepted_by(&self, suite: Tls13CipherSuite, server_hello: &[u8]) -> bool {
        if server_hello.len() < SERVER_HELLO_RANDOM_END {
            return false;
        }
        let confirmation_input = [
            &self.inner_transcript_message,
            &server_hello[..SERVER_HELLO_CONFIRMATION_START],
            &[0u8; CONFIRMATION_LEN],
            &server_hello[SERVER_HELLO_RANDOM_END..],
        ]
        .concat();
        let expected = ech_accept_confirmation(
            suite,
            &self.inner_random,
            &suite.transcript_hash(&confirmation_input),
        );
        constant_time_eq(
            &expected,
            &server_hello[SERVER_HELLO_CONFIRMATION_START..SERVER_HELLO_RANDOM_END],
        )
    }

    pub(in super::super) fn read_encrypted_extensions(&mut self, body: &[u8]) {
        if self.is_rejected() {
            self.outcome = EchOutcome::Rejected {
                retry_config_list: parse_retry_config_list(body),
            };
        }
    }

    pub(in super::super) fn rejection(&self) -> Option<Error> {
        match &self.outcome {
            EchOutcome::Rejected { retry_config_list } => Some(ech_error(EchError::Rejected {
                retry_config_list: retry_config_list.clone(),
            })),
            EchOutcome::Undetermined | EchOutcome::Accepted => None,
        }
    }
}

pub fn parse_retry_config_list(encrypted_extensions_body: &[u8]) -> Option<Vec<u8>> {
    let (total, rest) = encrypted_extensions_body.split_first_chunk::<2>()?;
    let total = usize::from(u16::from_be_bytes(*total));
    let mut extensions = &rest[..total.min(rest.len())];
    while let Some((header, rest)) = extensions.split_first_chunk::<4>() {
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        let (data, rest) = rest.split_at_checked(length)?;
        if kind == ECH_EXTENSION_CODEPOINT {
            return Some(data.to_vec());
        }
        extensions = rest;
    }
    None
}

pub fn encode_inner_client_hello(
    inner_message: &[u8],
    server_name: &str,
    max_name_length: u8,
) -> Result<Vec<u8>> {
    let body = inner_message
        .get(4..)
        .ok_or_else(|| ech_error(EchError::MalformedInnerHello))?;

    let max_name_length = usize::from(max_name_length);
    let mut padding_length = if server_name.is_empty() {
        max_name_length + ABSENT_NAME_PADDING
    } else {
        max_name_length.saturating_sub(server_name.len())
    };
    padding_length +=
        PADDING_BLOCK - 1 - (body.len() + padding_length + PADDING_BLOCK - 1) % PADDING_BLOCK;

    let mut encoded = Vec::with_capacity(body.len() + padding_length);
    encoded.extend_from_slice(body);
    encoded.resize(body.len() + padding_length, 0);
    Ok(encoded)
}

pub fn outer_extension_data(
    config_id: u8,
    kdf_id: u16,
    aead_id: u16,
    encapsulated_key: &[u8],
    payload: &[u8],
) -> Vec<u8> {
    let mut data = Vec::with_capacity(10 + encapsulated_key.len() + payload.len());
    data.push(OUTER_CLIENT_HELLO);
    data.extend_from_slice(&kdf_id.to_be_bytes());
    data.extend_from_slice(&aead_id.to_be_bytes());
    data.push(config_id);
    data.extend_from_slice(&(encapsulated_key.len() as u16).to_be_bytes());
    data.extend_from_slice(encapsulated_key);
    data.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    data.extend_from_slice(payload);
    data
}
