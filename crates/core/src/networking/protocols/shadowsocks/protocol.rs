use std::net::Ipv4Addr;

use super::invalid_address;
use crate::Result;

use crate::networking::protocols::core::socks_address::{self, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UdpPacket<'a> {
    pub host: String,
    pub port: u16,
    pub payload: &'a [u8],
}

pub fn build_address_header(host: &str, port: u16) -> Result<Vec<u8>> {
    socks_address::encode(host, port).ok_or_else(invalid_address)
}

pub fn decode_udp_packet(data: &[u8]) -> Option<UdpPacket<'_>> {
    let (&address_type, rest) = data.split_first()?;
    let (host, rest) = match address_type {
        ATYP_IPV4 => {
            let (octets, rest) = rest.split_first_chunk::<4>()?;
            (Ipv4Addr::from(*octets).to_string(), rest)
        }
        ATYP_DOMAIN => {
            let (&length, rest) = rest.split_first()?;
            let (domain, rest) = rest.split_at_checked(usize::from(length))?;
            (String::from_utf8_lossy(domain).into_owned(), rest)
        }
        ATYP_IPV6 => {
            let (octets, rest) = rest.split_first_chunk::<16>()?;
            let words: Vec<String> = octets
                .as_chunks::<2>()
                .0
                .iter()
                .map(|word| format!("{:x}", u16::from_be_bytes(*word)))
                .collect();
            (words.join(":"), rest)
        }
        _ => return None,
    };
    let (port, payload) = rest.split_first_chunk::<2>()?;
    Some(UdpPacket {
        host,
        port: u16::from_be_bytes(*port),
        payload,
    })
}
