use crate::client::Cursor;
use crate::key_derivation::Tls13CipherSuite;
use crate::key_share::KeyShare;

const HANDSHAKE_CLIENT_HELLO: u8 = 0x01;
const HANDSHAKE_MESSAGE_HASH: u8 = 0xFE;
const EXTENSION_SUPPORTED_GROUPS: u16 = 0x000A;
const EXTENSION_COOKIE: u16 = 0x002C;
const EXTENSION_KEY_SHARE: u16 = 0x0033;

pub struct RetryAnswer {
    pub client_hello: Vec<u8>,
    pub transcript: Vec<u8>,
    pub suite: Tls13CipherSuite,
    pub group: Option<u16>,
    pub key_share: Option<KeyShare>,
}

impl std::fmt::Debug for RetryAnswer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RetryAnswer")
            .field("suite", &self.suite)
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

impl RetryAnswer {
    pub fn new(
        client_hello: &[u8],
        request: &[u8],
        cipher_suite: u16,
        group: Option<u16>,
        cookie: Option<&[u8]>,
    ) -> Result<Self, String> {
        let offer =
            ClientHelloRetry::parse(client_hello).ok_or("ClientHello cannot be read back")?;
        let suite = Tls13CipherSuite::from_code(cipher_suite)
            .filter(|_| offer.cipher_suites.contains(&cipher_suite))
            .ok_or_else(|| {
                format!(
                    "HelloRetryRequest selects cipher suite 0x{cipher_suite:04x}, which was not offered"
                )
            })?;
        if group.is_none() && cookie.is_none() {
            return Err("HelloRetryRequest changes nothing in the ClientHello".into());
        }
        let key_share = group
            .map(|group| {
                if !offer.supported_groups.contains(&group) {
                    return Err(format!(
                        "HelloRetryRequest selects group 0x{group:04x}, which was not offered"
                    ));
                }
                if offer.key_share_groups.contains(&group) {
                    return Err(format!(
                        "HelloRetryRequest selects group 0x{group:04x}, which already had a key share"
                    ));
                }
                KeyShare::generate(group)
                    .map_err(|_| String::from("key generation failed"))?
                    .ok_or_else(|| {
                        format!("HelloRetryRequest selects unsupported group 0x{group:04x}")
                    })
            })
            .transpose()?;
        let share = key_share
            .as_ref()
            .map(|share| (share.group(), share.key_exchange()));
        let second = offer
            .rewrite(share, cookie)
            .ok_or("second ClientHello cannot be built")?;

        let digest = suite.transcript_hash(client_hello);
        let mut transcript = vec![HANDSHAKE_MESSAGE_HASH, 0, 0, digest.len() as u8];
        transcript.extend_from_slice(&digest);
        transcript.extend_from_slice(request);
        transcript.extend_from_slice(&second);
        Ok(Self {
            client_hello: second,
            transcript,
            suite,
            group,
            key_share,
        })
    }

    pub fn confirm(&self, cipher_suite: u16, group: u16) -> Result<(), String> {
        if cipher_suite != self.suite.code() {
            return Err(format!(
                "ServerHello cipher suite 0x{cipher_suite:04x} differs from the HelloRetryRequest"
            ));
        }
        match self.group {
            Some(expected) if group != expected => Err(format!(
                "ServerHello key-share group 0x{group:04x} differs from the HelloRetryRequest"
            )),
            _ => Ok(()),
        }
    }
}

struct ClientHelloRetry<'a> {
    prefix: &'a [u8],
    extensions: Vec<(u16, Vec<u8>)>,
    cipher_suites: Vec<u16>,
    supported_groups: Vec<u16>,
    key_share_groups: Vec<u16>,
}

impl<'a> ClientHelloRetry<'a> {
    fn parse(client_hello: &'a [u8]) -> Option<Self> {
        let mut cursor = Cursor(client_hello);
        if cursor.u8()? != usize::from(HANDSHAKE_CLIENT_HELLO) {
            return None;
        }
        cursor.u24()?;
        cursor.take(2 + 32)?;
        let session_id_len = cursor.u8()?;
        cursor.take(session_id_len)?;
        let cipher_suites_len = usize::from(cursor.u16()?);
        let cipher_suites = groups(cursor.take(cipher_suites_len)?)?;
        let compression_len = cursor.u8()?;
        cursor.take(compression_len)?;
        let prefix = &client_hello[4..client_hello.len() - cursor.0.len()];
        let extensions_len = usize::from(cursor.u16()?);
        let mut encoded = Cursor(cursor.take(extensions_len)?);
        if !cursor.is_empty() {
            return None;
        }

        let mut extensions = Vec::new();
        let mut supported_groups = Vec::new();
        let mut key_share_groups = Vec::new();
        while !encoded.is_empty() {
            let kind = encoded.u16()?;
            let length = usize::from(encoded.u16()?);
            let data = encoded.take(length)?;
            let mut content = Cursor(data);
            match kind {
                EXTENSION_SUPPORTED_GROUPS => {
                    let length = usize::from(content.u16()?);
                    supported_groups = groups(content.take(length)?)?;
                    if !content.is_empty() {
                        return None;
                    }
                }
                EXTENSION_KEY_SHARE => {
                    let length = usize::from(content.u16()?);
                    let mut shares = Cursor(content.take(length)?);
                    if !content.is_empty() {
                        return None;
                    }
                    while !shares.is_empty() {
                        key_share_groups.push(shares.u16()?);
                        let length = usize::from(shares.u16()?);
                        shares.take(length)?;
                    }
                }
                _ => {}
            }
            extensions.push((kind, data.to_vec()));
        }

        Some(Self {
            prefix,
            extensions,
            cipher_suites,
            supported_groups,
            key_share_groups,
        })
    }

    fn rewrite(
        mut self,
        key_share: Option<(u16, &[u8])>,
        cookie: Option<&[u8]>,
    ) -> Option<Vec<u8>> {
        let position = self
            .extensions
            .iter()
            .position(|(kind, _)| *kind == EXTENSION_KEY_SHARE)?;
        if let Some((group, key_exchange)) = key_share {
            let mut share = Vec::with_capacity(4 + key_exchange.len());
            share.extend_from_slice(&group.to_be_bytes());
            share.extend_from_slice(&length(key_exchange)?);
            share.extend_from_slice(key_exchange);
            let mut data = length(&share)?.to_vec();
            data.extend_from_slice(&share);
            self.extensions[position].1 = data;
        }
        if let Some(cookie) = cookie {
            let mut data = length(cookie)?.to_vec();
            data.extend_from_slice(cookie);
            self.extensions
                .retain(|(kind, _)| *kind != EXTENSION_COOKIE);
            let position = self
                .extensions
                .iter()
                .position(|(kind, _)| *kind == EXTENSION_KEY_SHARE)?;
            self.extensions
                .insert(position + 1, (EXTENSION_COOKIE, data));
        }

        let mut extensions = Vec::new();
        for (kind, data) in &self.extensions {
            extensions.extend_from_slice(&kind.to_be_bytes());
            extensions.extend_from_slice(&length(data)?);
            extensions.extend_from_slice(data);
        }
        let mut body = self.prefix.to_vec();
        body.extend_from_slice(&length(&extensions)?);
        body.extend_from_slice(&extensions);

        let body_len = u32::try_from(body.len())
            .ok()
            .filter(|len| *len < 1 << 24)?;
        let mut message = Vec::with_capacity(4 + body.len());
        message.push(HANDSHAKE_CLIENT_HELLO);
        message.extend_from_slice(&body_len.to_be_bytes()[1..]);
        message.extend_from_slice(&body);
        Some(message)
    }
}

fn groups(encoded: &[u8]) -> Option<Vec<u16>> {
    let (pairs, rest) = encoded.as_chunks::<2>();
    rest.is_empty()
        .then(|| pairs.iter().map(|pair| u16::from_be_bytes(*pair)).collect())
}

fn length(data: &[u8]) -> Option<[u8; 2]> {
    u16::try_from(data.len()).ok().map(u16::to_be_bytes)
}
