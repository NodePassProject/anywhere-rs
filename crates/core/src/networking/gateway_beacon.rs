use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bytes::Bytes;
use tokio::time::{Instant, sleep_until};

use crate::crypto::random;
use crate::networking::dns::build_query;
use crate::networking::transport::{DatagramTransport, DialResolution, Dialer, UdpTransport};

pub const GATEWAY_BEACON_DOMAIN: &str = "gateway.anywhere.invalid";
pub const GATEWAY_DNS: Ipv4Addr = Ipv4Addr::new(198, 19, 0, 1);
const RECORD_TYPE: u16 = 16;
const CLASS_IN: u16 = 1;
const TOKEN: &[u8] = b"anywhere-gateway";
const TIMEOUT: Duration = Duration::from_secs(1);
const RETRY_DELAY: Duration = Duration::from_millis(300);

pub async fn probe_gateway(dialer: &Dialer) -> bool {
    probe_gateway_at(dialer, IpAddr::V4(GATEWAY_DNS), 53).await
}

pub async fn probe_gateway_at(dialer: &Dialer, address: IpAddr, port: u16) -> bool {
    let id = random::below(0x1_0000) as u16;
    let Ok(query) = build_query(GATEWAY_BEACON_DOMAIN, RECORD_TYPE, id) else {
        return false;
    };
    let query = Bytes::from(query);
    let Ok(socket) =
        UdpTransport::connect(dialer, &address.to_string(), port, DialResolution::System).await
    else {
        return false;
    };
    if socket.send(query.clone()).await.is_err() {
        return false;
    }
    let start = Instant::now();
    let deadline = start + TIMEOUT;
    let mut retry_at = Some(start + RETRY_DELAY);
    loop {
        tokio::select! {
            () = sleep_until(retry_at.unwrap_or(deadline)) => {
                if retry_at.take().is_none() {
                    return false;
                }
                if socket.send(query.clone()).await.is_err() {
                    return false;
                }
            }
            response = socket.receive() => {
                let Ok(response) = response else { return false };
                if let Some(confirmed) = confirms(&response, id) {
                    return confirmed;
                }
            }
        }
    }
}

fn confirms(response: &[u8], id: u16) -> Option<bool> {
    let u16_at = |offset: usize| {
        response
            .get(offset..offset + 2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    };
    if response.len() < 12 {
        return Some(false);
    }
    if u16_at(0) != Some(id) {
        return None;
    }
    if response[2] & 0x80 == 0 || response[3] & 0x0F != 0 {
        return Some(false);
    }
    let questions = u16_at(4)?;
    let answers = u16_at(6)?;
    let mut offset = 12;
    for _ in 0..questions {
        let Some(name_end) = skip_name(response, offset) else {
            return Some(false);
        };
        offset = name_end + 4;
        if offset > response.len() {
            return Some(false);
        }
    }
    let mut confirmed = false;
    for _ in 0..answers {
        let Some(name_end) = skip_name(response, offset) else {
            return Some(false);
        };
        offset = name_end;
        let (Some(kind), Some(class), Some(length)) =
            (u16_at(offset), u16_at(offset + 2), u16_at(offset + 8))
        else {
            return Some(false);
        };
        offset += 10;
        let Some(data) = response.get(offset..offset + usize::from(length)) else {
            return Some(false);
        };
        if kind == RECORD_TYPE
            && class == CLASS_IN
            && data.first() == Some(&(TOKEN.len() as u8))
            && &data[1..] == TOKEN
        {
            confirmed = true;
        }
        offset += usize::from(length);
    }
    Some(confirmed)
}

fn skip_name(data: &[u8], start: usize) -> Option<usize> {
    let mut cursor = start;
    while let Some(&length) = data.get(cursor) {
        match length {
            0 => return Some(cursor + 1),
            pointer if pointer & 0xC0 == 0xC0 => {
                return (cursor + 2 <= data.len()).then_some(cursor + 2);
            }
            label if label & 0xC0 != 0 => return None,
            label => cursor += 1 + usize::from(label),
        }
    }
    None
}
