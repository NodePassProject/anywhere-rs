use bytes::Bytes;

use super::{RfcConfiguration, error};
use crate::networking::protocols::core::{AnyProxyConnection, Handshake};
use crate::{Error, ProxyError, Result};

const MAX_HEADER_LEN: usize = 16 * 1024;

fn failed(detail: &str) -> Error {
    error(ProxyError::HandshakeFailed {
        detail: detail.into(),
    })
}

pub(super) fn request(settings: &RfcConfiguration, authority: &str) -> Bytes {
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(credentials) = settings.basic_credentials() {
        request.push_str("Proxy-Authorization: ");
        request.push_str(&credentials);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    Bytes::from(request)
}

pub(super) async fn establish(mut stream: Handshake, request: Bytes) -> Result<AnyProxyConnection> {
    stream.send(request).await?;
    let mut remaining = MAX_HEADER_LEN;
    let mut scan = 0;
    loop {
        let buffer = stream.buffered();
        let end = buffer.len().min(remaining);
        if let Some(position) = buffer[scan..end].windows(4).position(|w| w == b"\r\n\r\n") {
            let size = scan + position + 4;
            let head = stream.read_exact(size).await?;
            let (status, reason) = parse_status(&head)?;
            match status {
                100..=199 if status != 101 => {
                    remaining -= size;
                    scan = 0;
                    continue;
                }
                200..=299 => return Ok(stream.finish()),
                407 => {
                    return Err(error(ProxyError::AuthenticationRejected {
                        status: Some(407),
                        detail: reason,
                    }));
                }
                _ => {
                    return Err(error(ProxyError::TunnelRejected {
                        detail: format!(
                            "HTTP/1.1 CONNECT rejected: {status} {}",
                            reason.unwrap_or_default()
                        )
                        .trim_end()
                        .into(),
                    }));
                }
            }
        }
        if buffer.len() >= remaining {
            return Err(failed("CONNECT response headers exceed 16 KiB"));
        }
        scan = buffer.len().saturating_sub(3);
        stream.read_more().await?;
    }
}

fn parse_status(head: &[u8]) -> Result<(u16, Option<String>)> {
    let malformed = || failed("malformed CONNECT status line");
    let end = head
        .windows(2)
        .position(|w| w == b"\r\n")
        .ok_or_else(malformed)?;
    let line = &head[..end];
    let status = line
        .strip_prefix(b"HTTP/1.1 ")
        .or_else(|| line.strip_prefix(b"HTTP/1.0 "))
        .ok_or_else(malformed)?;
    let [a @ b'1'..=b'5', b @ b'0'..=b'9', c @ b'0'..=b'9', rest @ ..] = status else {
        return Err(malformed());
    };
    let reason = match rest {
        [] | [b' '] => None,
        [b' ', reason @ ..] if !reason.iter().any(u8::is_ascii_control) => {
            Some(String::from_utf8_lossy(reason).into_owned())
        }
        _ => return Err(malformed()),
    };
    Ok((
        u16::from(a - b'0') * 100 + u16::from(b - b'0') * 10 + u16::from(c - b'0'),
        reason,
    ))
}
