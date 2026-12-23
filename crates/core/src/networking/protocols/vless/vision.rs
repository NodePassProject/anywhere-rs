use std::sync::{Mutex, PoisonError};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use tokio::sync::Mutex as AsyncMutex;

use super::error;
use crate::crypto::random;
use crate::networking::protocols::core::{AnyProxyConnection, ProxyConnection};
use crate::utilities::uuid::Uuid;
use crate::{ProxyError, Result};

const MAX_CONTENT: usize = 8192 - 21;
const CONTINUE: u8 = 0;
const END: u8 = 1;
const DIRECT: u8 = 2;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Padded,
    Wrapped,
    Direct,
}

#[derive(Default)]
struct Traffic {
    seen: u8,
    tls: bool,
    server_hello: BytesMut,
    negotiated: Option<bool>,
}

impl Traffic {
    fn observe(&mut self, data: &[u8], incoming: bool) {
        if data.is_empty() || self.negotiated.is_some() || self.seen >= 8 {
            return;
        }
        self.seen += 1;
        if !incoming {
            self.tls |= data.starts_with(&[22, 3]) && data.get(5) == Some(&1);
            return;
        }
        if self.server_hello.is_empty() && data[0] != 22 {
            return;
        }
        let take = data.len().min(16389 - self.server_hello.len());
        self.server_hello.extend_from_slice(&data[..take]);
        let hello = &self.server_hello;
        if hello.len() < 6 {
            return;
        }
        let size = 5 + usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        if !hello.starts_with(&[22, 3, 3]) || hello[5] != 2 || !(47..=16389).contains(&size) {
            self.server_hello.clear();
            return;
        }
        self.tls = true;
        if hello.len() < size {
            return;
        }
        self.negotiated = Some(is_tls13(&hello[..size]));
        self.server_hello = BytesMut::new();
    }

    fn command(&self, data: &[u8]) -> u8 {
        if self.tls && complete_application_records(data) {
            if self.negotiated == Some(true) {
                DIRECT
            } else {
                END
            }
        } else if self.negotiated.is_none() && self.seen >= 7 {
            END
        } else {
            CONTINUE
        }
    }
}

fn is_tls13(hello: &[u8]) -> bool {
    let offset = 44 + usize::from(hello[43]);
    let Some(mut fields) = hello.get(offset..) else {
        return false;
    };
    if fields.len() < 5 || !matches!(fields.get_u16(), 0x1301..=0x1304) || fields.get_u8() != 0 {
        return false;
    }
    let len = usize::from(fields.get_u16());
    let Some(mut extensions) = fields.get(..len) else {
        return false;
    };
    while extensions.len() >= 4 {
        let typ = extensions.get_u16();
        let len = usize::from(extensions.get_u16());
        let Some((value, rest)) = extensions.split_at_checked(len) else {
            return false;
        };
        if typ == 43 {
            return value == [3, 4];
        }
        extensions = rest;
    }
    false
}

fn complete_application_records(mut data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    while !data.is_empty() {
        let Some(([23, 3, 3, high, low], body)) = data.split_first_chunk::<5>() else {
            return false;
        };
        let length = usize::from(u16::from_be_bytes([*high, *low]));
        if !(1..=16640).contains(&length) || body.len() < length {
            return false;
        }
        data = &body[length..];
    }
    true
}

struct Writer {
    id: Option<Uuid>,
    phase: Phase,
}

impl Writer {
    fn encode(&mut self, data: Bytes, traffic: &mut Traffic) -> Bytes {
        if self.phase != Phase::Padded {
            return data;
        }
        traffic.observe(&data, false);
        let command = traffic.command(&data);
        let mut result = BytesMut::with_capacity(data.len() + 256);
        if let Some(id) = self.id.take() {
            result.extend_from_slice(id.as_bytes());
        }
        let mut remaining = &data[..];
        loop {
            let (content, tail) = remaining.split_at(remaining.len().min(MAX_CONTENT));
            let cmd = if tail.is_empty() { command } else { CONTINUE };
            let long = data.is_empty() || (traffic.tls && cmd == CONTINUE);
            let padding = if long && content.len() < 900 {
                900 - content.len() + random::below(500) as usize
            } else {
                (random::below(256) as usize).min(MAX_CONTENT - content.len())
            };
            result.put_u8(cmd);
            result.put_u16(content.len() as u16);
            result.put_u16(padding as u16);
            result.extend_from_slice(content);
            let start = result.len();
            result.resize(start + padding, 0);
            random::fill(&mut result[start..]);
            if tail.is_empty() {
                break;
            }
            remaining = tail;
        }
        self.phase = match command {
            DIRECT => Phase::Direct,
            END => Phase::Wrapped,
            _ => Phase::Padded,
        };
        result.freeze()
    }
}

struct Reader {
    id: Option<Uuid>,
    phase: Phase,
    buffer: BytesMut,
}

impl Reader {
    fn decode(&mut self, chunk: Bytes) -> Result<Bytes> {
        if self.phase != Phase::Padded {
            return Ok(chunk);
        }
        self.buffer.extend_from_slice(&chunk);
        if let Some(id) = self.id {
            let common = self.buffer.len().min(16);
            if self.buffer[..common] != id.as_bytes()[..common] {
                self.phase = Phase::Wrapped;
                return Ok(self.buffer.split().freeze());
            }
            if self.buffer.len() < 16 {
                return Ok(Bytes::new());
            }
            self.id = None;
            self.buffer.advance(16);
        }
        let mut output = BytesMut::new();
        while let Some(&[command, hi, lo, ph, pl]) = self.buffer.first_chunk::<5>() {
            let len = usize::from(u16::from_be_bytes([hi, lo]));
            let padding = usize::from(u16::from_be_bytes([ph, pl]));
            // sing-box pads blocks beyond 8192 bytes.
            if command > DIRECT {
                return Err(error(ProxyError::ProtocolViolation {
                    detail: "invalid Vision padding command".into(),
                }));
            }
            if self.buffer.len() < 5 + len + padding {
                break;
            }
            output.extend_from_slice(&self.buffer[5..5 + len]);
            self.buffer.advance(5 + len + padding);
            if command != CONTINUE {
                self.phase = if command == DIRECT {
                    Phase::Direct
                } else {
                    Phase::Wrapped
                };
                output.extend_from_slice(&self.buffer.split());
                break;
            }
        }
        Ok(output.freeze())
    }
}

pub(super) struct Vision {
    inner: AnyProxyConnection,
    traffic: Mutex<Traffic>,
    reader: AsyncMutex<Reader>,
    writer: AsyncMutex<Writer>,
}

impl Vision {
    pub async fn open(
        inner: AnyProxyConnection,
        id: Uuid,
        initial: Bytes,
    ) -> Result<AnyProxyConnection> {
        let stream = Self {
            inner,
            traffic: Mutex::default(),
            reader: AsyncMutex::new(Reader {
                id: Some(id),
                phase: Phase::Padded,
                buffer: BytesMut::new(),
            }),
            writer: AsyncMutex::new(Writer {
                id: Some(id),
                phase: Phase::Padded,
            }),
        };
        let len = initial.len();
        stream
            .send_raw(initial)
            .await
            .inspect_err(|_| stream.cancel())?;
        Ok(AnyProxyConnection::with_bytes_sent(stream, len))
    }
}

impl ProxyConnection for Vision {
    fn is_connected(&self) -> bool {
        self.inner.is_connected()
    }

    async fn send_raw(&self, data: Bytes) -> Result<()> {
        let mut writer = self.writer.lock().await;
        if writer.phase == Phase::Direct {
            return self.inner.send_direct_raw(data).await;
        }
        let packet = writer.encode(
            data,
            &mut self.traffic.lock().unwrap_or_else(PoisonError::into_inner),
        );
        self.inner
            .send_raw(packet)
            .await
            .inspect_err(|_| self.inner.cancel())
    }

    async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let mut reader = self.reader.lock().await;
        loop {
            if reader.phase == Phase::Direct {
                return self.inner.receive_direct_raw().await;
            }
            let Some(chunk) = self.inner.receive_raw().await? else {
                if !reader.buffer.is_empty() {
                    return Err(error(ProxyError::ProtocolViolation {
                        detail: "truncated Vision block".into(),
                    }));
                }
                return Ok(None);
            };
            let data = reader.decode(chunk).inspect_err(|_| self.inner.cancel())?;
            if !data.is_empty() {
                self.traffic
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .observe(&data, true);
                return Ok(Some(data));
            }
        }
    }

    fn cancel(&self) {
        self.inner.cancel();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_may_extend_a_block_beyond_8192_bytes() {
        let mut block = vec![CONTINUE];
        block.extend(8170_u16.to_be_bytes());
        block.extend(255_u16.to_be_bytes());
        block.resize(5 + 8170 + 255, 7);
        let mut reader = Reader {
            id: None,
            phase: Phase::Padded,
            buffer: BytesMut::new(),
        };
        let output = reader.decode(block.into()).unwrap();
        assert_eq!(output, vec![7; 8170]);
    }
}
