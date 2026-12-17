use std::future::Future;
use std::time::Duration;

use anywhere_core::models::TlsConfiguration;
use anywhere_core::networking::dns::DnsResolver;
use anywhere_core::networking::protocols::{http2, tls::TlsClient};
use anywhere_core::networking::transport::{
    AnyByteTransport, ByteTransport, DialResolution, Dialer, TcpTransport,
};
use anywhere_core::settings::SettingsSnapshot;
use bytes::{Buf, BytesMut};
use http::{HeaderMap, Request, Response, Uri, header};
use httparse::Status;

use crate::UpdateError;

pub const MAX_BODY_BYTES: usize = 32 * 1024 * 1024;
const MAX_HEAD: usize = 64 * 1024;

pub trait FetchClient: Send + Sync {
    fn get(
        &self,
        request: Request<()>,
        settings: &SettingsSnapshot,
    ) -> impl Future<Output = Result<Response<Vec<u8>>, UpdateError>> + Send;
}

#[derive(Clone, Debug)]
pub struct HttpClient {
    dialer: Dialer,
}

impl HttpClient {
    pub fn new(dialer: Dialer) -> Self {
        Self { dialer }
    }
}

impl FetchClient for HttpClient {
    async fn get(
        &self,
        request: Request<()>,
        settings: &SettingsSnapshot,
    ) -> Result<Response<Vec<u8>>, UpdateError> {
        let resolver = DnsResolver::new(self.dialer.clone(), settings.subscription_dns_upstream())
            .with_hosts(settings.tunnel.dns_hosts());
        let dialer = Dialer::new(resolver).with_connect_timeout(self.dialer.connect_timeout());
        settings
            .tunnel
            .apply_certificate_policy(dialer.certificate_policy());
        let uri = request.uri();
        let host = uri.host().ok_or(UpdateError::InvalidUrl)?;
        let host = host
            .strip_prefix('[')
            .and_then(|h| h.strip_suffix(']'))
            .unwrap_or(host);
        let tls = uri.scheme_str() == Some("https");
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let tcp = TcpTransport::connect(&dialer, host, port, DialResolution::LocalRequests).await?;
        if tls {
            let mut config = TlsConfiguration::new(host);
            config.alpn = Some(vec!["h2".into(), "http/1.1".into()]);
            let tls = TlsClient::new(config, dialer).handshake(tcp).await?;
            match tls.negotiated_alpn() {
                Some("h2") => http2_get(AnyByteTransport::new(tls), request).await,
                None | Some("http/1.1") => http1_get(&tls, request).await,
                _ => Err(UpdateError::InvalidResponse),
            }
        } else {
            http1_get(&tcp, request).await
        }
    }
}

pub(crate) fn parse_url(url: &str) -> Result<Uri, UpdateError> {
    let uri: Uri = url.trim().parse().map_err(|_| UpdateError::InvalidUrl)?;
    let authority = uri.authority().ok_or(UpdateError::InvalidUrl)?;
    if !matches!(uri.scheme_str(), Some("http" | "https"))
        || authority.as_str().contains('@')
        || authority.host().is_empty()
        || authority.port_u16() == Some(0)
    {
        return Err(UpdateError::InvalidUrl);
    }
    Ok(uri)
}

pub(crate) async fn download(
    client: &impl FetchClient,
    mut request: Request<()>,
    settings: &SettingsSnapshot,
) -> Result<Response<Vec<u8>>, UpdateError> {
    let fetch = async {
        for _ in 0..=5 {
            let response = client.get(request.clone(), settings).await?;
            if response.status().is_success() {
                if response.body().len() > MAX_BODY_BYTES {
                    return Err(UpdateError::ResponseTooLarge);
                }
                return Ok(response);
            }
            let code = response.status().as_u16();
            if !matches!(code, 301 | 302 | 303 | 307 | 308) {
                return Err(UpdateError::HttpStatus(code));
            }
            let location = response
                .headers()
                .get(header::LOCATION)
                .and_then(|h| h.to_str().ok())
                .ok_or(UpdateError::InvalidResponse)?;
            let uri = request.uri();
            let next = if location.starts_with('/') && !location.starts_with("//") {
                let mut parts = uri.clone().into_parts();
                parts.path_and_query = Some(location.parse().map_err(|_| UpdateError::InvalidUrl)?);
                Uri::from_parts(parts).map_err(|_| UpdateError::InvalidUrl)?
            } else {
                parse_url(location)?
            };
            if uri.scheme_str() == Some("https") && next.scheme_str() != Some("https") {
                return Err(UpdateError::InvalidUrl);
            }
            if next.authority() != uri.authority() {
                request.headers_mut().remove("x-hwid");
            }
            *request.uri_mut() = next;
        }
        Err(UpdateError::InvalidResponse)
    };
    tokio::time::timeout(Duration::from_secs(30), fetch)
        .await
        .map_err(|_| UpdateError::TimedOut)?
}

fn content_length(headers: &HeaderMap) -> Result<Option<usize>, UpdateError> {
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(raw) = lengths.next() else {
        return Ok(None);
    };
    if lengths.next().is_some() || headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(UpdateError::InvalidResponse);
    }
    let length = raw
        .to_str()
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(UpdateError::InvalidResponse)?;
    if length > MAX_BODY_BYTES {
        return Err(UpdateError::ResponseTooLarge);
    }
    Ok(Some(length))
}

async fn http2_get(
    transport: AnyByteTransport,
    request: Request<()>,
) -> Result<Response<Vec<u8>>, UpdateError> {
    let client = http2::Client::connect(transport).await?;
    let stream = client.request(request, true).await?;
    let response = stream.response().await?;
    if !response.status().is_success() {
        return Ok(response.map(|_| Vec::new()));
    }
    let length = content_length(response.headers())?;
    let mut body = Vec::new();
    while let Some(bytes) = stream.receive().await? {
        if body.len() + bytes.len() > MAX_BODY_BYTES {
            return Err(UpdateError::ResponseTooLarge);
        }
        body.extend_from_slice(&bytes);
    }
    if length.is_some_and(|n| n != body.len()) {
        return Err(UpdateError::InvalidResponse);
    }
    Ok(response.map(|_| body))
}

async fn http1_get(
    stream: &impl ByteTransport,
    request: Request<()>,
) -> Result<Response<Vec<u8>>, UpdateError> {
    let path = request.uri().path_and_query().map_or("/", |p| p.as_str());
    let authority = request.uri().authority().ok_or(UpdateError::InvalidUrl)?;
    let mut raw = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    for (name, value) in request.headers() {
        raw.push_str(name.as_str());
        raw.push_str(": ");
        raw.push_str(value.to_str().map_err(|_| UpdateError::InvalidResponse)?);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");
    stream.send(raw.into()).await?;
    let mut buffer = BytesMut::new();
    let response = loop {
        let mut headers = [httparse::EMPTY_HEADER; 128];
        let mut parsed = httparse::Response::new(&mut headers);
        match parsed
            .parse(&buffer)
            .map_err(|_| UpdateError::InvalidResponse)?
        {
            Status::Complete(n) if n <= MAX_HEAD => {
                let mut builder =
                    Response::builder().status(parsed.code.ok_or(UpdateError::InvalidResponse)?);
                for h in parsed.headers.iter() {
                    builder = builder.header(h.name, h.value);
                }
                let response = builder.body(()).map_err(|_| UpdateError::InvalidResponse)?;
                buffer.advance(n);
                if !response.status().is_informational() {
                    break response;
                }
            }
            Status::Partial if buffer.len() < MAX_HEAD => read_more(stream, &mut buffer).await?,
            _ => return Err(UpdateError::InvalidResponse),
        }
    };
    if !response.status().is_success() {
        return Ok(response.map(|_| Vec::new()));
    }
    let length = content_length(response.headers())?;
    let body = if let Some(encoding) = response.headers().get(header::TRANSFER_ENCODING) {
        if !encoding.as_bytes().eq_ignore_ascii_case(b"chunked") {
            return Err(UpdateError::InvalidResponse);
        }
        read_chunked(stream, buffer).await?
    } else if let Some(length) = length {
        while buffer.len() < length {
            read_more(stream, &mut buffer).await?;
        }
        buffer[..length].to_vec()
    } else {
        while let Some(bytes) = stream.receive().await? {
            if buffer.len() + bytes.len() > MAX_BODY_BYTES {
                return Err(UpdateError::ResponseTooLarge);
            }
            buffer.extend_from_slice(&bytes);
        }
        buffer.to_vec()
    };
    Ok(response.map(|_| body))
}

async fn read_more(stream: &impl ByteTransport, buffer: &mut BytesMut) -> Result<(), UpdateError> {
    let bytes = stream
        .receive()
        .await?
        .filter(|b| !b.is_empty())
        .ok_or(UpdateError::InvalidResponse)?;
    buffer.extend_from_slice(&bytes);
    Ok(())
}

async fn read_chunked(
    stream: &impl ByteTransport,
    mut buffer: BytesMut,
) -> Result<Vec<u8>, UpdateError> {
    let mut body = Vec::new();
    loop {
        let (header_len, length) = loop {
            match httparse::parse_chunk_size(&buffer).map_err(|_| UpdateError::InvalidResponse)? {
                Status::Complete(chunk) => break chunk,
                Status::Partial if buffer.len() < MAX_HEAD => {
                    read_more(stream, &mut buffer).await?
                }
                _ => return Err(UpdateError::InvalidResponse),
            }
        };
        if length > (MAX_BODY_BYTES - body.len()) as u64 {
            return Err(UpdateError::ResponseTooLarge);
        }
        buffer.advance(header_len);
        let n = length as usize;
        if n == 0 {
            loop {
                let mut trailers = [httparse::EMPTY_HEADER; 128];
                match httparse::parse_headers(&buffer, &mut trailers)
                    .map_err(|_| UpdateError::InvalidResponse)?
                {
                    Status::Complete(_) => return Ok(body),
                    Status::Partial if buffer.len() < MAX_HEAD => {
                        read_more(stream, &mut buffer).await?
                    }
                    _ => return Err(UpdateError::InvalidResponse),
                }
            }
        }
        while buffer.len() < n + 2 {
            read_more(stream, &mut buffer).await?;
        }
        if &buffer[n..n + 2] != b"\r\n" {
            return Err(UpdateError::InvalidResponse);
        }
        body.extend_from_slice(&buffer[..n]);
        buffer.advance(n + 2);
    }
}
