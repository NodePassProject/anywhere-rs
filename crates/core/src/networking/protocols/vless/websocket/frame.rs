use bytes::{Buf, BufMut, Bytes, BytesMut};

use super::error;
use crate::crypto::random;
use crate::{Error, ProxyError, Result};

pub(super) const BINARY: u8 = 2;
pub(super) const CLOSE: u8 = 8;
pub(super) const PING: u8 = 9;
pub(super) const PONG: u8 = 10;
const MAX_PAYLOAD: usize = 1024 * 1024;
const MAX_COALESCED: usize = 256 * 1024;

fn mask(data: &mut [u8], key: [u8; 4]) {
    for (i, byte) in data.iter_mut().enumerate() {
        *byte ^= key[i % 4];
    }
}

pub(super) fn encode(opcode: u8, payload: &[u8]) -> Bytes {
    let mut frame = BytesMut::with_capacity(14 + payload.len());
    frame.put_u8(0x80 | opcode);
    match payload.len() {
        n @ 0..=125 => frame.put_u8(0x80 | n as u8),
        n @ 126..=65535 => {
            frame.put_u8(0x80 | 126);
            frame.put_u16(n as u16);
        }
        n => {
            frame.put_u8(0x80 | 127);
            frame.put_u64(n as u64);
        }
    }
    let key = random::array();
    frame.extend_from_slice(&key);
    let start = frame.len();
    frame.extend_from_slice(payload);
    mask(&mut frame[start..], key);
    frame.freeze()
}

pub(super) fn violation(detail: &str) -> Error {
    error(ProxyError::ProtocolViolation {
        detail: detail.into(),
    })
}

pub(super) fn close_status(payload: &[u8]) -> Result<Option<Error>> {
    if payload.is_empty() {
        return Ok(None);
    }
    let Some(bytes) = payload.first_chunk() else {
        return Err(violation("truncated WebSocket close code"));
    };
    let code = u16::from_be_bytes(*bytes);
    if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(violation("invalid WebSocket close code"));
    }
    let reason = std::str::from_utf8(&payload[2..])
        .map_err(|_| violation("invalid WebSocket close reason"))?;
    Ok((code != 1000).then(|| {
        error(ProxyError::WebSocketClosed {
            code,
            reason: reason.into(),
        })
    }))
}

struct Header {
    opcode: u8,
    fin: bool,
    key: Option<[u8; 4]>,
    size: usize,
    length: usize,
}

impl Header {
    fn complete(buffer: &[u8], fragmented: bool) -> Result<Option<Self>> {
        let Some(&[flags, size]) = buffer.first_chunk() else {
            return Ok(None);
        };
        let fin = flags & 0x80 != 0;
        let opcode = flags & 0x0f;
        let masked = size & 0x80 != 0;
        let size = size & 0x7f;
        if flags & 0x70 != 0 {
            return Err(violation("unexpected WebSocket reserved bits"));
        }
        match opcode {
            0 if fragmented => (),
            1 | BINARY if !fragmented => (),
            CLOSE | PING | PONG if fin && size <= 125 => (),
            _ => return Err(violation("invalid WebSocket opcode or fragmentation")),
        }
        let mut header = &buffer[2..];
        let length = match size {
            126 => {
                if header.len() < 2 {
                    return Ok(None);
                }
                let value = header.get_u16();
                if value < 126 {
                    return Err(violation("non-minimal WebSocket length"));
                }
                usize::from(value)
            }
            127 => {
                if header.len() < 8 {
                    return Ok(None);
                }
                let value = header.get_u64();
                if value < 65536 {
                    return Err(violation("non-minimal WebSocket length"));
                }
                if value > MAX_PAYLOAD as u64 {
                    return Err(error(ProxyError::WebSocketClosed {
                        code: 1009,
                        reason: "frame too large".into(),
                    }));
                }
                value as usize
            }
            n => usize::from(n),
        };
        let key = if masked {
            if header.len() < 4 {
                return Ok(None);
            }
            Some(header.get_u32().to_be_bytes())
        } else {
            None
        };
        Ok((header.len() >= length).then_some(Self {
            opcode,
            fin,
            key,
            size: buffer.len() - header.len(),
            length,
        }))
    }
}

#[derive(Default)]
pub(super) struct Reader {
    buffer: BytesMut,
    fragmented: bool,
}

impl Reader {
    pub fn push(&mut self, chunk: Bytes) {
        if self.buffer.is_empty() {
            self.buffer = chunk.into();
        } else {
            self.buffer.extend_from_slice(&chunk);
        }
    }

    pub fn extract(&mut self) -> Result<Option<(u8, Bytes)>> {
        let Some(first) = Header::complete(&self.buffer, self.fragmented)? else {
            return Ok(None);
        };
        self.buffer.advance(first.size);
        if first.opcode < CLOSE {
            self.fragmented = !first.fin;
        }
        if let Some(key) = first.key {
            let mut payload = self.buffer.split_to(first.length);
            mask(&mut payload, key);
            return Ok(Some((first.opcode, payload.freeze())));
        }
        let mut length = first.length;
        let mut consumed = first.length;
        if first.opcode < CLOSE && length > 0 {
            while let Ok(Some(next)) = Header::complete(&self.buffer[consumed..], self.fragmented) {
                if next.opcode >= CLOSE
                    || next.key.is_some()
                    || next.length == 0
                    || length + next.length > MAX_COALESCED
                {
                    break;
                }
                let start = consumed + next.size;
                consumed = start + next.length;
                self.buffer.copy_within(start..consumed, length);
                length += next.length;
                self.fragmented = !next.fin;
            }
        }
        let payload = self.buffer.split_to(length).freeze();
        self.buffer.advance(consumed - length);
        Ok(Some((first.opcode, payload)))
    }

    pub fn incomplete(&self) -> bool {
        self.fragmented || !self.buffer.is_empty()
    }
}
