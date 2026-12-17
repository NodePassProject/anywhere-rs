use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::{AnyTlsConfiguration, error};
use crate::networking::protocols::core::{ProxyRequest, socks_address};
use crate::{ProxyError, Result};

pub(super) const WASTE: u8 = 0;
pub(super) const SYN: u8 = 1;
pub(super) const PSH: u8 = 2;
pub(super) const FIN: u8 = 3;
pub(super) const SETTINGS: u8 = 4;
pub(super) const ALERT: u8 = 5;
pub(super) const UPDATE_PADDING: u8 = 6;
pub(super) const SYN_ACK: u8 = 7;
pub(super) const HEART_REQUEST: u8 = 8;
pub(super) const HEART_RESPONSE: u8 = 9;
pub(super) const SERVER_SETTINGS: u8 = 10;
pub(super) const HEADER: usize = 7;
pub(super) const MAX_PAYLOAD: usize = u16::MAX as usize;

pub(in crate::networking::protocols) struct Request<'a> {
    pub settings: &'a AnyTlsConfiguration,
    pub bootstrap: Bytes,
    pub initial: Option<Bytes>,
    pub udp: bool,
}

impl<'a> Request<'a> {
    pub fn new(settings: &'a AnyTlsConfiguration, request: ProxyRequest<'_>) -> Result<Self> {
        if settings.password.is_empty() || settings.tls_configuration().is_none() {
            return Err(error(ProxyError::InvalidConfiguration {
                detail: "password and TLS settings are required".into(),
            }));
        }
        let (host, port) = request.destination();
        let address = socks_address::encode(host, port).ok_or_else(|| {
            error(ProxyError::InvalidConfiguration {
                detail: "invalid destination".into(),
            })
        })?;
        let (bootstrap, initial, udp) = match request {
            ProxyRequest::Tcp { initial_data, .. } => (address, initial_data, false),
            ProxyRequest::Udp { .. } => {
                let mut data =
                    socks_address::encode("sp.v2.udp-over-tcp.arpa", 0).expect("UoT address");
                data.push(1);
                data.extend_from_slice(&address);
                (data, None, true)
            }
        };
        Ok(Self {
            settings,
            bootstrap: bootstrap.into(),
            initial,
            udp,
        })
    }
}

pub(super) fn append(buffer: &mut BytesMut, command: u8, id: u32, payload: &[u8]) {
    buffer.put_u8(command);
    buffer.put_u32(id);
    buffer.put_u16(u16::try_from(payload.len()).expect("frame payload length"));
    buffer.extend_from_slice(payload);
}

pub(super) fn frame(command: u8, id: u32, payload: &[u8]) -> BytesMut {
    let mut bytes = BytesMut::with_capacity(HEADER + payload.len());
    append(&mut bytes, command, id, payload);
    bytes
}

pub(super) fn next_frame(buffer: &mut BytesMut) -> Option<(u8, u32, Bytes)> {
    let mut head = buffer.get(..HEADER)?;
    let command = head.get_u8();
    let id = head.get_u32();
    let len = usize::from(head.get_u16());
    if buffer.len() < HEADER + len {
        return None;
    }
    buffer.advance(HEADER);
    Some((command, id, buffer.split_to(len).freeze()))
}
