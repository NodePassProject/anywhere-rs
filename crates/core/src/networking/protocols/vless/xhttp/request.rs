use std::net::Ipv6Addr;

use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, COOKIE, HeaderName, HeaderValue, USER_AGENT};
use http::{HeaderMap, Method, Request, Uri};

use super::invalid;
use crate::Result;
use crate::crypto::random;
use crate::models::{XHttpConfiguration, XHttpPaddingMethod, XHttpPlacement as Placement};
use crate::networking::protocols::core::chrome_user_agent;
use crate::utilities::{base64, uuid::Uuid};

const BASE62: &str = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

pub(super) fn session_id(config: &XHttpConfiguration) -> Result<String> {
    let alphabet = match config.session_id_table.as_str() {
        "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        "Alphabet" => &BASE62[10..],
        "BASE36" => &BASE62[..36],
        "Base62" => BASE62,
        "HEX" => "0123456789ABCDEF",
        "alphabet" => "abcdefghijklmnopqrstuvwxyz",
        "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
        "hex" => "0123456789abcdef",
        "number" => "0123456789",
        other => other,
    };
    let from = config.session_id_length_from.max(0);
    let to = config.session_id_length_to.max(from);
    let length = if to == from {
        from
    } else {
        from + random::below((to - from) as u32) as i32
    };
    if alphabet.is_empty() || length == 0 {
        return Ok(Uuid::random().lowercase_string());
    }
    if length > 4096
        || !alphabet
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
    {
        return Err(invalid("invalid XHTTP session ID alphabet or length"));
    }
    Ok((0..length)
        .map(|_| char::from(alphabet.as_bytes()[random::below(alphabet.len() as u32) as usize]))
        .collect())
}

fn padding(config: &XHttpConfiguration) -> Result<String> {
    let min = config.x_padding_bytes_from.max(0) as usize;
    let max = min.max(config.x_padding_bytes_to.max(0) as usize);
    if max > 64 * 1024 {
        return Err(invalid("XHTTP padding exceeds 64 KiB"));
    }
    let length = min + random::below((max - min + 1) as u32) as usize;
    if config.x_padding_method == XHttpPaddingMethod::RepeatX {
        return Ok("X".repeat(length));
    }
    let mut token = String::with_capacity(length * 8 / 5 + 1);
    let mut bits = length * 8;
    for byte in random::bytes(token.capacity()) {
        if bits < 8 {
            break;
        }
        let c = BASE62.as_bytes()[usize::from(byte) % BASE62.len()];
        token.push(char::from(c));
        bits -= match c {
            b'0'..=b'2' | b'a' | b'c' | b'e' | b'i' | b'o' | b's' | b't' => 5,
            b'3'..=b'9' | b'A' | b'b' | b'd' | b'f'..=b'h' | b'l'..=b'n' | b'p' | b'r' | b'u' => 6,
            b'X' | b'Z' => 8,
            _ => 7,
        };
    }
    Ok(token)
}

pub(super) enum Kind {
    Download,
    Stream,
    Packet(u64, Bytes),
}

pub(super) struct Template {
    pub config: XHttpConfiguration,
    pub host: String,
    pub secure: bool,
    pub session: String,
}

struct Fields {
    path: String,
    query: String,
    headers: HeaderMap,
    cookies: Vec<String>,
}

impl Fields {
    fn header(&mut self, name: &str, value: &str) -> Result<()> {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| invalid("invalid XHTTP header name"))?;
        let value =
            HeaderValue::from_str(value).map_err(|_| invalid("invalid XHTTP header value"))?;
        match name.as_str() {
            "host" | "connection" | "transfer-encoding" | "content-length" | "upgrade"
            | "keep-alive" | "proxy-connection" => return Err(invalid("reserved XHTTP header")),
            "cookie" => self.cookies.push(
                value
                    .to_str()
                    .map_err(|_| invalid("invalid XHTTP cookie"))?
                    .into(),
            ),
            _ => {
                self.headers.insert(name, value);
            }
        }
        Ok(())
    }

    fn place(&mut self, placement: Placement, key: &str, value: &str) -> Result<()> {
        match placement {
            Placement::Path => {
                if !self.path.ends_with('/') {
                    self.path.push('/');
                }
                self.path.push_str(value);
            }
            Placement::Header => self.header(key, value)?,
            Placement::Cookie => self.cookies.push(format!("{key}={value}")),
            Placement::Query => {
                if !self.query.is_empty() {
                    self.query.push('&');
                }
                self.query.push_str(key);
                self.query.push('=');
                self.query.push_str(value);
            }
            _ => return Err(invalid("invalid XHTTP metadata placement")),
        }
        Ok(())
    }

    fn packet(&mut self, config: &XHttpConfiguration, data: Bytes) -> Result<Bytes> {
        let (default, size, separator) = match config.uplink_data_placement {
            Placement::Body => return Ok(data),
            Placement::Header => ("X-Data", 4096, '-'),
            Placement::Cookie => ("x_data", 3072, '_'),
            _ => return Err(invalid("invalid XHTTP upload placement")),
        };
        let key = if config.uplink_data_key.is_empty() {
            default
        } else {
            &config.uplink_data_key
        };
        let size = if config.uplink_chunk_size > 0 {
            config.uplink_chunk_size as usize
        } else {
            size
        };
        let encoded = base64::encode_url(&data);
        if encoded.len().div_ceil(size) > 1024 {
            return Err(invalid("too many XHTTP upload fields"));
        }
        for (index, chunk) in encoded.as_bytes().chunks(size).enumerate() {
            self.place(
                config.uplink_data_placement,
                &format!("{key}{separator}{index}"),
                std::str::from_utf8(chunk).unwrap(),
            )?;
        }
        Ok(Bytes::new())
    }
}

impl Template {
    pub fn request(&self, kind: Kind) -> Result<Request<Bytes>> {
        let c = &self.config;
        if c.headers.len() > 1024 || self.host.contains('@') {
            return Err(invalid("invalid XHTTP headers or host"));
        }
        let mut fields = Fields {
            path: c.normalized_path(),
            query: c.normalized_query().into(),
            headers: HeaderMap::new(),
            cookies: Vec::new(),
        };
        fields
            .headers
            .insert(USER_AGENT, HeaderValue::from_static(chrome_user_agent()));
        for (key, value) in c.headers.iter() {
            if !key.eq_ignore_ascii_case("host") {
                fields.header(key, value)?;
            }
        }
        if !self.session.is_empty() {
            fields.place(
                c.session_placement,
                c.normalized_session_key(),
                &self.session,
            )?;
        }
        let method = if matches!(kind, Kind::Download) {
            Method::GET
        } else {
            Method::from_bytes(c.uplink_http_method.as_bytes())
                .map_err(|_| invalid("invalid XHTTP method"))?
        };
        let body = match kind {
            Kind::Packet(seq, data) => {
                fields.place(c.seq_placement, c.normalized_seq_key(), &seq.to_string())?;
                let data = fields.packet(c, data)?;
                fields
                    .headers
                    .insert(CONTENT_LENGTH, HeaderValue::from(data.len()));
                data
            }
            Kind::Stream if !c.no_grpc_header => {
                fields
                    .headers
                    .entry(CONTENT_TYPE)
                    .or_insert(HeaderValue::from_static("application/grpc"));
                Bytes::new()
            }
            _ => Bytes::new(),
        };
        let authority = if self.host.parse::<Ipv6Addr>().is_ok() {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let padding = padding(c)?;
        if !c.x_padding_obfs_mode || c.x_padding_placement == Placement::QueryInHeader {
            let name = if c.x_padding_obfs_mode {
                &c.x_padding_header
            } else {
                "Referer"
            };
            fields.header(
                name,
                &format!(
                    "https://{authority}{}?{}={padding}",
                    fields.path, c.x_padding_key
                ),
            )?;
        } else if c.x_padding_placement == Placement::Header {
            fields.header(&c.x_padding_header, &padding)?;
        } else if matches!(c.x_padding_placement, Placement::Cookie | Placement::Query) {
            fields.place(c.x_padding_placement, &c.x_padding_key, &padding)?;
        } else {
            return Err(invalid("invalid XHTTP padding placement"));
        }
        if !fields.cookies.is_empty() {
            fields.headers.insert(
                COOKIE,
                HeaderValue::from_str(&fields.cookies.join("; "))
                    .map_err(|_| invalid("invalid XHTTP cookie"))?,
            );
        }
        if !fields.query.is_empty() {
            fields.path.push('?');
            fields.path.push_str(&fields.query);
        }
        let uri = Uri::builder()
            .scheme(if self.secure { "https" } else { "http" })
            .authority(authority)
            .path_and_query(fields.path)
            .build()
            .map_err(|_| invalid("invalid XHTTP host or path"))?;
        let mut request = Request::new(body);
        *request.method_mut() = method;
        *request.uri_mut() = uri;
        *request.headers_mut() = fields.headers;
        Ok(request)
    }
}
