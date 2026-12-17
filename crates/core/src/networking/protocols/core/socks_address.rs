use std::net::{Ipv4Addr, Ipv6Addr};

pub const ATYP_IPV4: u8 = 1;
pub const ATYP_DOMAIN: u8 = 3;
pub const ATYP_IPV6: u8 = 4;

pub fn encode(host: &str, port: u16) -> Option<Vec<u8>> {
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    let mut header = Vec::with_capacity(4 + host.len());
    if let Ok(address) = host.parse::<Ipv4Addr>() {
        header.push(ATYP_IPV4);
        header.extend_from_slice(&address.octets());
    } else if let Ok(address) = bare.parse::<Ipv6Addr>() {
        header.push(ATYP_IPV6);
        header.extend_from_slice(&address.octets());
    } else {
        header.extend_from_slice(&[ATYP_DOMAIN, u8::try_from(host.len()).ok()?]);
        header.extend_from_slice(host.as_bytes());
    }
    header.extend_from_slice(&port.to_be_bytes());
    Some(header)
}
