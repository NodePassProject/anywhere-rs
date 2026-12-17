use std::net::{Ipv4Addr, Ipv6Addr};
use std::ops::Range;

use crate::crypto::digest::{HashAlgorithm, digest};
use crate::{AnywhereError, ProxyError, Result, Wire};

pub const COMMAND_TCP: u8 = 0x01;
pub const COMMAND_UDP: u8 = 0x03;
pub const MAX_UDP_PAYLOAD_LEN: usize = 8192;
pub const PASSWORD_KEY_LEN: usize = 56;

const ATYP_IPV4: u8 = 0x01;
const ATYP_DOMAIN: u8 = 0x03;
const ATYP_IPV6: u8 = 0x04;
const CRLF: [u8; 2] = [0x0D, 0x0A];
const HEX: &[u8; 16] = b"0123456789abcdef";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedPacket {
    pub payload: Range<usize>,
    pub consumed: usize,
}

fn violation(detail: String) -> crate::Error {
    AnywhereError::Proxy(Wire::Trojan, ProxyError::ProtocolViolation { detail }).into()
}

pub fn password_key(password: &str) -> [u8; PASSWORD_KEY_LEN] {
    let hash = digest(HashAlgorithm::Sha224, &[password.as_bytes()]);
    let mut key = [0u8; PASSWORD_KEY_LEN];
    for (pair, byte) in key.as_chunks_mut::<2>().0.iter_mut().zip(hash) {
        *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 0x0F)]];
    }
    key
}

pub fn encode_address_port(host: &str, port: u16, output: &mut Vec<u8>) {
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        output.push(ATYP_IPV4);
        output.extend_from_slice(&address.octets());
    } else if let Some(address) = parse_ipv6(host) {
        output.push(ATYP_IPV6);
        output.extend_from_slice(&address.octets());
    } else {
        let domain = &host.as_bytes()[..host.len().min(255)];
        output.push(ATYP_DOMAIN);
        output.push(domain.len() as u8);
        output.extend_from_slice(domain);
    }
    output.extend_from_slice(&port.to_be_bytes());
}

pub fn build_request_header(
    password_key: &[u8; PASSWORD_KEY_LEN],
    command: u8,
    host: &str,
    port: u16,
) -> Vec<u8> {
    let mut header = Vec::with_capacity(PASSWORD_KEY_LEN + 2 + 1 + 1 + 1 + host.len() + 2 + 2);
    header.extend_from_slice(password_key);
    header.extend_from_slice(&CRLF);
    header.push(command);
    encode_address_port(host, port, &mut header);
    header.extend_from_slice(&CRLF);
    header
}

pub fn encode_udp_packet(
    host: &str,
    port: u16,
    payload: &[u8],
    output: &mut Vec<u8>,
) -> Result<()> {
    if payload.len() > MAX_UDP_PAYLOAD_LEN {
        return Err(AnywhereError::Proxy(Wire::Trojan, ProxyError::PacketTooLarge).into());
    }
    encode_address_port(host, port, output);
    output.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    output.extend_from_slice(&CRLF);
    output.extend_from_slice(payload);
    Ok(())
}

pub fn try_decode_udp_packet(buffer: &[u8]) -> Result<Option<DecodedPacket>> {
    let Some(&address_type) = buffer.first() else {
        return Ok(None);
    };
    let mut offset = 1;
    let address_len = match address_type {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => {
            let Some(&length) = buffer.get(offset) else {
                return Ok(None);
            };
            offset += 1;
            usize::from(length)
        }
        other => return Err(violation(format!("unknown address type {other}"))),
    };
    offset += address_len + 2;
    let Some(length) = buffer.get(offset..offset + 2) else {
        return Ok(None);
    };
    let length = usize::from(u16::from_be_bytes([length[0], length[1]]));
    if length > MAX_UDP_PAYLOAD_LEN {
        return Err(violation(format!("oversize UDP payload ({length} bytes)")));
    }
    offset += 2 + CRLF.len();
    if buffer.len() < offset + length {
        return Ok(None);
    }
    Ok(Some(DecodedPacket {
        payload: offset..offset + length,
        consumed: offset + length,
    }))
}

fn parse_ipv6(host: &str) -> Option<Ipv6Addr> {
    let bare = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    if !bare.contains(':') {
        return None;
    }
    bare.parse().ok()
}
