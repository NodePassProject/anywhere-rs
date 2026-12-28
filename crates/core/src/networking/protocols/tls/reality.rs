use boring::pkey::Id;
use boring::x509::X509;

use std::time::Duration;

use anywhere_runtime::timing::{TimerPrecision, timeout};
use anywhere_tls::{TlsAuthentication, TlsCustomization};

use super::TlsRecordConnection;
use crate::crypto::aead::{Aead, AeadAlgorithm, TAG_LEN};
use crate::crypto::digest::{HashAlgorithm, constant_time_eq, hkdf_expand, hkdf_extract, hmac};
use crate::crypto::x25519;
use crate::models::{RealityConfiguration, TlsConfiguration, TlsVersion};
use crate::networking::transport::{ByteTransport, DialResolution, Dialer, TcpTransport};
use crate::utilities::unix_time;
use crate::{
    AnywhereError, Error, LogScope, ProxyError, RealityError, Result, TlsError, Traced, Wire,
};

const VERSION: [u8; 3] = [26, 9, 9];
const MAX_HANDSHAKE_DURATION: Duration = Duration::from_secs(30);
const SESSION_ID_OFFSET: usize = 4 + 2 + 32 + 1;

#[derive(Clone, Debug)]
pub struct RealityClient {
    tls: TlsConfiguration,
    public_key: [u8; 32],
    short_id: [u8; 8],
}

fn reality_failure(failure: RealityError) -> Error {
    AnywhereError::Tls(TlsError::Reality(failure)).into()
}

fn invalid(detail: &str) -> Error {
    AnywhereError::Proxy(
        Wire::Vless,
        ProxyError::InvalidConfiguration {
            detail: detail.into(),
        },
    )
    .into()
}

impl RealityClient {
    pub fn new(configuration: &RealityConfiguration) -> Result<Self> {
        let name = &configuration.server_name;
        if name.is_empty()
            || name.len() > 253
            || name
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        {
            return Err(invalid("invalid Reality server name"));
        }
        if !configuration.fingerprint.is_offered() {
            return Err(invalid("Reality requires a TLS 1.3 fingerprint"));
        }
        let public_key: [u8; 32] = configuration
            .public_key
            .as_slice()
            .try_into()
            .map_err(|_| reality_failure(RealityError::InvalidPublicKey))?;
        if public_key == [0; 32] {
            return Err(reality_failure(RealityError::InvalidPublicKey));
        }
        let mut short_id = [0; 8];
        short_id
            .get_mut(..configuration.short_id.len())
            .ok_or_else(|| invalid("Reality short ID exceeds 8 bytes"))?
            .copy_from_slice(&configuration.short_id);
        let mut tls = TlsConfiguration::new(name);
        tls.fingerprint = configuration.fingerprint;
        tls.min_version = Some(TlsVersion::Tls13);
        Ok(Self {
            tls,
            public_key,
            short_id,
        })
    }

    pub(in crate::networking::protocols) fn with_alpn(mut self, protocol: Option<&str>) -> Self {
        self.tls.alpn = protocol.map(|value| vec![value.to_owned()]);
        self
    }

    pub async fn connect(
        &self,
        dialer: &Dialer,
        host: &str,
        port: u16,
        resolution: DialResolution,
    ) -> Result<TlsRecordConnection<TcpTransport>> {
        let endpoint = Some(format!("{host}:{port}"));
        let transport = TcpTransport::connect(dialer, host, port, resolution)
            .await
            .traced(LogScope::REALITY, "handshake", endpoint.clone())?;
        self.handshake(dialer, transport, endpoint).await
    }

    pub async fn handshake<T: ByteTransport<Error = crate::Error>>(
        &self,
        dialer: &Dialer,
        transport: T,
        endpoint: Option<String>,
    ) -> Result<TlsRecordConnection<T>> {
        let deadline = dialer.connect_timeout().min(MAX_HANDSHAKE_DURATION);
        let client = anywhere_tls::TlsClient::new(self.tls.clone(), dialer.clone());
        let handshake = Handshake { client: self };
        timeout(
            deadline,
            TimerPrecision::Relaxed,
            client.handshake_with(transport, &handshake),
        )
        .await
        .unwrap_or_else(|_| Err(handshake_failed("handshake timed out").into()))
        .traced(LogScope::REALITY, "handshake", endpoint)
    }
}

struct Handshake<'a> {
    client: &'a RealityClient,
}

impl TlsCustomization for Handshake<'_> {
    fn authenticate(
        &self,
        hello: &mut [u8],
        random: &[u8; 32],
        key: &x25519::KeyPair,
    ) -> anywhere_tls::Result<Box<dyn TlsAuthentication>> {
        let secret = x25519::key_agreement(&key.private_key, &self.client.public_key)
            .map_err(|_| handshake_failed("invalid Reality peer key"))?;
        let prk = hkdf_extract(HashAlgorithm::Sha256, &random[..20], &secret);
        let mut auth_key = [0; 32];
        hkdf_expand(HashAlgorithm::Sha256, &prk, b"REALITY", &mut auth_key);
        let mut payload = [0; 16];
        payload[..3].copy_from_slice(&VERSION);
        payload[4..8].copy_from_slice(&(unix_time() as u32).to_be_bytes());
        payload[8..].copy_from_slice(&self.client.short_id);
        let mut tag = [0; TAG_LEN];
        Aead::new(AeadAlgorithm::Aes256Gcm, &auth_key)
            .and_then(|mut cipher| {
                cipher.seal_in_place(&random[20..], hello, &mut payload, &mut tag)
            })
            .map_err(|_| handshake_failed("failed to authenticate Reality ClientHello"))?;
        let mut session_id = [0; 32];
        session_id[..16].copy_from_slice(&payload);
        session_id[16..].copy_from_slice(&tag);
        hello[SESSION_ID_OFFSET..SESSION_ID_OFFSET + session_id.len()].copy_from_slice(&session_id);
        Ok(Box::new(Authentication {
            auth_key,
            session_id,
        }))
    }
}

fn handshake_failed(detail: &str) -> TlsError {
    TlsError::HandshakeFailed {
        detail: detail.into(),
    }
}

struct Authentication {
    auth_key: [u8; 32],
    session_id: [u8; 32],
}

impl TlsAuthentication for Authentication {
    fn session_id(&self) -> &[u8] {
        &self.session_id
    }

    fn verify(&self, der: &[u8]) -> bool {
        let Ok(certificate) = X509::from_der(der) else {
            return false;
        };
        let Ok(key) = certificate.public_key() else {
            return false;
        };
        if key.id() != Id::ED25519 {
            return false;
        }
        let mut raw = [0; 32];
        let Ok(public) = key.raw_public_key(&mut raw) else {
            return false;
        };
        let expected = hmac(HashAlgorithm::Sha512, &self.auth_key, &[public]);
        constant_time_eq(certificate.signature().as_slice(), &expected)
    }
}
