use super::aead::{open_datagram, seal_datagram};
use super::cipher::ShadowsocksCipher;
use super::configuration::ShadowsocksConfiguration;
use super::key_derivation::{blake3_hash16, decode_psk_list, derive_key, derive_session_key};
use super::protocol::{UdpPacket, build_address_header, decode_udp_packet};
use super::shadowsocks2022::{HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_PADDING_LEN, is_fresh};
use super::{cipher_error, invalid_address};
use crate::crypto::aead::{Aead, AeadAlgorithm, TAG_LEN};
use crate::crypto::{aes, random};
use crate::utilities::unix_time;
use crate::{CipherError, Result};

const SESSION_HEADER_LEN: usize = 16;
const XCHACHA_NONCE_LEN: usize = 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShadowsocksUdpMode {
    Legacy {
        cipher: ShadowsocksCipher,
        master_key: Vec<u8>,
    },
    Aes2022 {
        cipher: ShadowsocksCipher,
        psk_list: Vec<Vec<u8>>,
    },
    ChaCha2022 {
        psk: Vec<u8>,
    },
}

impl ShadowsocksUdpMode {
    pub fn for_configuration(configuration: &ShadowsocksConfiguration) -> Option<Self> {
        let cipher = configuration.cipher()?;
        if !cipher.is_ss2022() {
            return Some(Self::Legacy {
                cipher,
                master_key: derive_key(&configuration.password, cipher.key_len()),
            });
        }
        let mut psk_list = decode_psk_list(&configuration.password, cipher.key_len())?;
        if cipher.is_chacha() {
            Some(Self::ChaCha2022 {
                psk: psk_list.pop()?,
            })
        } else {
            Some(Self::Aes2022 { cipher, psk_list })
        }
    }
}

#[derive(Debug)]
pub struct ShadowsocksUdpCodec {
    mode: ShadowsocksUdpMode,
    session_id: u64,
    packet_id: u64,
    outbound_key: Vec<u8>,
    remote_session: Option<(u64, Vec<u8>)>,
    psk_hashes: Vec<[u8; 16]>,
}

impl ShadowsocksUdpCodec {
    pub fn new(mode: ShadowsocksUdpMode) -> Self {
        let session_id = random::next_u64();
        let (outbound_key, psk_hashes) = match &mode {
            ShadowsocksUdpMode::Aes2022 { cipher, psk_list } => (
                derive_session_key(
                    psk_list.last().map_or(&[], Vec::as_slice),
                    &session_id.to_be_bytes(),
                    cipher.key_len(),
                ),
                psk_list
                    .iter()
                    .skip(1)
                    .map(|psk| blake3_hash16(psk))
                    .collect(),
            ),
            ShadowsocksUdpMode::Legacy { .. } | ShadowsocksUdpMode::ChaCha2022 { .. } => {
                (Vec::new(), Vec::new())
            }
        };
        Self {
            mode,
            session_id,
            packet_id: 0,
            outbound_key,
            remote_session: None,
            psk_hashes,
        }
    }

    pub fn encrypt(&mut self, payload: &[u8], host: &str, port: u16) -> Result<Vec<u8>> {
        let address_header = build_address_header(host, port)?;
        if let ShadowsocksUdpMode::Legacy { cipher, master_key } = &self.mode {
            return seal_datagram(*cipher, master_key, &[&address_header, payload]);
        }

        self.packet_id += 1;
        let mut session_header = [0u8; SESSION_HEADER_LEN];
        session_header[..8].copy_from_slice(&self.session_id.to_be_bytes());
        session_header[8..].copy_from_slice(&self.packet_id.to_be_bytes());

        let padding_len = if port == 53 && payload.len() < MAX_PADDING_LEN {
            random::below((MAX_PADDING_LEN - payload.len()) as u32) as usize + 1
        } else {
            0
        };
        let body_len = 1 + 8 + 2 + padding_len + address_header.len() + payload.len();
        let write_body = |output: &mut Vec<u8>| {
            output.push(HEADER_TYPE_CLIENT);
            output.extend_from_slice(&unix_time().to_be_bytes());
            output.extend_from_slice(&(padding_len as u16).to_be_bytes());
            output.resize(output.len() + padding_len, 0);
            output.extend_from_slice(&address_header);
            output.extend_from_slice(payload);
        };
        let encryption_failed = |_| cipher_error(CipherError::EncryptionFailed);

        match &self.mode {
            ShadowsocksUdpMode::Legacy { .. } => unreachable!("handled above"),
            ShadowsocksUdpMode::Aes2022 { cipher, psk_list } => {
                let algorithm = cipher
                    .aead_algorithm()
                    .ok_or_else(|| cipher_error(CipherError::InvalidKey))?;
                let first_psk = psk_list
                    .first()
                    .ok_or_else(|| cipher_error(CipherError::InvalidKey))?;
                let mut output = Vec::with_capacity(
                    SESSION_HEADER_LEN
                        + self.psk_hashes.len() * aes::BLOCK_LEN
                        + body_len
                        + TAG_LEN,
                );
                output.extend_from_slice(
                    &aes::encrypt_block(first_psk, &session_header).map_err(encryption_failed)?,
                );
                for (index, psk_hash) in self.psk_hashes.iter().enumerate() {
                    let mut identity = *psk_hash;
                    for (byte, mask) in identity.iter_mut().zip(session_header) {
                        *byte ^= mask;
                    }
                    output.extend_from_slice(
                        &aes::encrypt_block(&psk_list[index], &identity)
                            .map_err(encryption_failed)?,
                    );
                }
                let start = output.len();
                write_body(&mut output);
                let mut tag = [0u8; TAG_LEN];
                Aead::new(algorithm, &self.outbound_key)
                    .and_then(|mut aead| {
                        aead.seal_in_place(
                            &session_header[4..],
                            &[],
                            &mut output[start..],
                            &mut tag,
                        )
                    })
                    .map_err(encryption_failed)?;
                output.extend_from_slice(&tag);
                Ok(output)
            }
            ShadowsocksUdpMode::ChaCha2022 { psk } => {
                let nonce: [u8; XCHACHA_NONCE_LEN] = random::array();
                let mut output =
                    Vec::with_capacity(nonce.len() + SESSION_HEADER_LEN + body_len + TAG_LEN);
                output.extend_from_slice(&nonce);
                let start = output.len();
                output.extend_from_slice(&session_header);
                write_body(&mut output);
                let mut tag = [0u8; TAG_LEN];
                Aead::new(AeadAlgorithm::XChaCha20Poly1305, psk)
                    .and_then(|mut aead| {
                        aead.seal_in_place(&nonce, &[], &mut output[start..], &mut tag)
                    })
                    .map_err(encryption_failed)?;
                output.extend_from_slice(&tag);
                Ok(output)
            }
        }
    }

    pub fn decrypt<'a>(&mut self, data: &[u8], buffer: &'a mut Vec<u8>) -> Result<UdpPacket<'a>> {
        buffer.clear();
        let decryption_failed = || cipher_error(CipherError::DecryptionFailed);
        let body_start = match &self.mode {
            ShadowsocksUdpMode::Legacy { cipher, master_key } => {
                *buffer = open_datagram(*cipher, master_key, data)?;
                return decode_udp_packet(buffer).ok_or_else(invalid_address);
            }
            ShadowsocksUdpMode::Aes2022 { cipher, psk_list } => {
                let (encrypted_header, sealed) = data
                    .split_first_chunk::<SESSION_HEADER_LEN>()
                    .filter(|(_, sealed)| sealed.len() >= TAG_LEN)
                    .ok_or_else(decryption_failed)?;
                let psk = psk_list.last().ok_or_else(decryption_failed)?;
                let session_header =
                    aes::decrypt_block(psk, encrypted_header).map_err(|_| decryption_failed())?;
                let server_session =
                    u64::from_be_bytes(session_header[..8].try_into().unwrap_or_default());
                let key = match &self.remote_session {
                    Some((session, key)) if *session == server_session => key,
                    _ => {
                        let key = derive_session_key(psk, &session_header[..8], cipher.key_len());
                        &self.remote_session.insert((server_session, key)).1
                    }
                };
                let algorithm = cipher.aead_algorithm().ok_or_else(decryption_failed)?;
                Aead::new(algorithm, key)
                    .and_then(|mut aead| {
                        aead.open_append(&session_header[4..], &[], sealed, buffer)
                    })
                    .map_err(|_| decryption_failed())?;
                0
            }
            ShadowsocksUdpMode::ChaCha2022 { psk } => {
                let (nonce, sealed) = data
                    .split_first_chunk::<XCHACHA_NONCE_LEN>()
                    .filter(|(_, sealed)| sealed.len() >= TAG_LEN)
                    .ok_or_else(decryption_failed)?;
                Aead::new(AeadAlgorithm::XChaCha20Poly1305, psk)
                    .and_then(|mut aead| aead.open_append(nonce, &[], sealed, buffer))
                    .map_err(|_| decryption_failed())?;
                if buffer.len() < SESSION_HEADER_LEN {
                    return Err(decryption_failed());
                }
                SESSION_HEADER_LEN
            }
        };
        self.parse_server_body(&buffer[body_start..])
    }

    fn parse_server_body<'a>(&self, body: &'a [u8]) -> Result<UdpPacket<'a>> {
        let decryption_failed = || cipher_error(CipherError::DecryptionFailed);
        let (&header_type, rest) = body.split_first().ok_or_else(decryption_failed)?;
        let (epoch, rest) = rest
            .split_first_chunk::<8>()
            .ok_or_else(decryption_failed)?;
        let (client_session, rest) = rest
            .split_first_chunk::<8>()
            .ok_or_else(decryption_failed)?;
        let (padding_len, rest) = rest
            .split_first_chunk::<2>()
            .ok_or_else(decryption_failed)?;
        if header_type != HEADER_TYPE_SERVER {
            return Err(cipher_error(CipherError::MalformedHeader));
        }
        if !is_fresh(u64::from_be_bytes(*epoch)) {
            return Err(cipher_error(CipherError::StaleTimestamp));
        }
        if u64::from_be_bytes(*client_session) != self.session_id {
            return Err(decryption_failed());
        }
        let packet = rest
            .get(usize::from(u16::from_be_bytes(*padding_len))..)
            .ok_or_else(decryption_failed)?;
        decode_udp_packet(packet).ok_or_else(invalid_address)
    }
}
