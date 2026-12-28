use std::io::Read;

use anywhere_crypto::digest::constant_time_eq;
use anywhere_crypto::signature::{ED25519, TLS13_HANDSHAKE_SCHEMES, verify_with_certificate};
use anywhere_crypto::{random, x25519};
use boring::mlkem::{Algorithm, MlKemPrivateKey};
use bytes::{Bytes, BytesMut};

use crate::client_hello_builder::{
    build_raw_client_hello, clamp_supported_versions_to_tls12, resolve_fingerprint,
    wrap_in_tls_record,
};
use crate::client_hello_retry::RetryAnswer;
use crate::ech;
use crate::key_derivation::{
    HELLO_RETRY_REQUEST_RANDOM, Tls13CipherSuite, derive_application_secrets,
    derive_handshake_secrets, finished_verify_data,
};
use crate::key_share::{GROUP_X25519, GROUP_X25519_MLKEM768, KeyShare};
use crate::record_connection::{
    CONTENT_ALERT, CONTENT_APPLICATION_DATA, CONTENT_CHANGE_CIPHER_SPEC, CONTENT_HANDSHAKE,
    Direction, RECORD_HEADER_LEN, TlsRecordConnection,
};
use crate::tls12_handshake::{self, Tls12Established};
use crate::{
    EchError, RealityError, Result, TlsConfiguration, TlsCustomization, TlsEnvironment, TlsError,
    TlsVersion, Transport,
};

const HANDSHAKE_SERVER_HELLO: u8 = 0x02;
const HANDSHAKE_ENCRYPTED_EXTENSIONS: u8 = 0x08;
const HANDSHAKE_CERTIFICATE: u8 = 0x0B;
const HANDSHAKE_CERTIFICATE_VERIFY: u8 = 0x0F;
const HANDSHAKE_FINISHED: u8 = 0x14;
const HANDSHAKE_COMPRESSED_CERTIFICATE: u8 = 0x19;
pub(crate) const EXTENSION_ALPN: u16 = 0x0010;
const EXTENSION_SUPPORTED_VERSIONS: u16 = 0x002B;
const EXTENSION_COOKIE: u16 = 0x002C;
const EXTENSION_KEY_SHARE: u16 = 0x0033;
const VERSION_TLS13: u16 = 0x0304;
const MAX_HANDSHAKE_RECORD: usize = 16384 + 256;
const MAX_SERVER_HELLO_FLIGHT: usize = 128 * 1024;
const MAX_CERTIFICATE_LEN: usize = 1 << 24;
const MAX_REALITY_HANDSHAKE: usize = 256 * 1024;
const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

pub(crate) fn handshake_failed(detail: impl Into<String>) -> TlsError {
    TlsError::HandshakeFailed {
        detail: detail.into(),
    }
}

fn missing_certificate(customized: bool) -> TlsError {
    if customized {
        TlsError::Reality(RealityError::AuthenticationFailed)
    } else {
        certificate_failed("no server certificates received")
    }
}

pub(crate) fn certificate_failed(detail: impl Into<String>) -> TlsError {
    TlsError::CertificateValidationFailed {
        detail: detail.into(),
    }
}

pub(crate) fn alert(body: &[u8]) -> TlsError {
    match *body {
        [level, code] => TlsError::Alert { level, code },
        _ => TlsError::UnexpectedAlert,
    }
}

#[derive(Clone, Debug)]
pub struct TlsClient<E> {
    configuration: TlsConfiguration,
    environment: E,
}

impl<E: TlsEnvironment> TlsClient<E> {
    pub fn new(configuration: TlsConfiguration, environment: E) -> Self {
        Self {
            configuration,
            environment,
        }
    }

    pub async fn handshake<T: Transport>(
        &self,
        transport: T,
    ) -> Result<TlsRecordConnection<T>, T::Error> {
        self.establish(transport, None).await
    }

    pub async fn handshake_with<T: Transport>(
        &self,
        transport: T,
        customization: &dyn TlsCustomization,
    ) -> Result<TlsRecordConnection<T>, T::Error> {
        self.establish(transport, Some(customization)).await
    }

    async fn establish<T: Transport>(
        &self,
        transport: T,
        customization: Option<&dyn TlsCustomization>,
    ) -> Result<TlsRecordConnection<T>, T::Error> {
        let guard = CancelGuard::new(&transport);
        let handshake = self.perform(&transport, customization).await?;
        guard.disarm();
        let connection = match handshake {
            Handshake::Tls13(established) => TlsRecordConnection::new(
                transport,
                established.suite,
                established.egress,
                established.ingress,
                established.exporter_master_secret,
                established.negotiated_alpn,
                &established.received,
            ),
            Handshake::Tls12(established) => TlsRecordConnection::new_tls12(
                transport,
                established.suite,
                established.egress,
                established.ingress,
                established.negotiated_alpn,
                &established.received,
            ),
        };
        Ok(match customization {
            Some(_) => connection.into_reality(),
            None => connection,
        })
    }

    fn skips_verification(&self) -> bool {
        self.configuration.allow_insecure || self.environment.allows_insecure()
    }

    fn verification(&self) -> Option<(&E, &str)> {
        (!self.skips_verification()).then_some((&self.environment, &self.configuration.server_name))
    }

    fn enforce_version_constraints(&self, negotiated: TlsVersion) -> Result<()> {
        if let Some(minimum) = self.configuration.min_version
            && negotiated < minimum
        {
            return Err(handshake_failed(format!(
                "server selected {}, below the configured minimum",
                negotiated.display_name()
            )));
        }
        if let Some(maximum) = self.configuration.max_version
            && negotiated > maximum
        {
            return Err(handshake_failed(format!(
                "server selected {}, above the configured maximum",
                negotiated.display_name()
            )));
        }
        Ok(())
    }

    async fn perform<T: Transport>(
        &self,
        transport: &T,
        customization: Option<&dyn TlsCustomization>,
    ) -> Result<Handshake, T::Error> {
        let ech_config_list = if customization.is_none() {
            ech::config_list(&self.configuration, &self.environment).await?
        } else {
            None
        };
        let key_pair = x25519::generate_key_pair();
        let client_random: [u8; 32] = random::array();
        let fingerprint = resolve_fingerprint(
            self.configuration.fingerprint,
            &client_random,
            customization.is_some(),
        );
        let hybrid = if ech_config_list.is_none() && fingerprint.offers_post_quantum_key_share() {
            Some(
                MlKemPrivateKey::generate(Algorithm::MlKem768)
                    .map_err(|_| handshake_failed("ML-KEM-768 key generation failed"))?,
            )
        } else {
            None
        };
        let session_id: [u8; 32] = if customization.is_some() {
            [0; 32]
        } else {
            random::array()
        };
        let alpn = self
            .configuration
            .alpn
            .clone()
            .unwrap_or_else(|| DEFAULT_ALPN.map(String::from).to_vec());
        let mut ech = None;
        let mut client_hello = match ech_config_list {
            Some(config_list) => {
                let hello = ech::client_hello(
                    &config_list,
                    &client_random,
                    &session_id,
                    &self.configuration.server_name,
                    &key_pair.public_key,
                    Some(&alpn),
                )?;
                ech = Some(hello.context);
                hello.outer_message
            }
            None => {
                let hello = build_raw_client_hello(
                    fingerprint,
                    &client_random,
                    &session_id,
                    &self.configuration.server_name,
                    &key_pair.public_key,
                    Some(&alpn),
                    hybrid.is_none(),
                    hybrid.as_ref().map(|(public, _)| public.as_bytes()),
                );
                if customization.is_none()
                    && self
                        .configuration
                        .max_version
                        .is_some_and(|maximum| maximum <= TlsVersion::Tls12)
                {
                    clamp_supported_versions_to_tls12(&hello)
                } else {
                    hello
                }
            }
        };
        let authentication = customization
            .map(|client| client.authenticate(&mut client_hello, &client_random, &key_pair))
            .transpose()?;
        transport
            .send(Bytes::from(wrap_in_tls_record(&client_hello)))
            .await?;
        let mut transcript = client_hello;
        let mut reader = RecordReader {
            transport,
            buffer: BytesMut::new(),
            received: 0,
            closed: "connection closed before ServerHello",
        };

        let mut plaintext = Vec::new();
        let mut server_hello = reader.server_hello(&mut plaintext).await?;
        let mut retry = None;
        if ServerHello::parse(&server_hello)?.retry {
            if customization.is_some() || ech.is_some() {
                return Err(TlsError::HelloRetryRequest.into());
            }
            self.enforce_version_constraints(TlsVersion::Tls13)?;
            if !plaintext.is_empty() {
                return Err(
                    handshake_failed("handshake data follows the HelloRetryRequest").into(),
                );
            }
            let request = ServerHello::parse(&server_hello)?;
            if request.selected_version != Some(VERSION_TLS13) {
                return Err(handshake_failed("HelloRetryRequest does not select TLS 1.3").into());
            }
            let mut answer = RetryAnswer::new(
                &transcript,
                &server_hello,
                request.cipher_suite,
                request.retry_group,
                request.cookie,
            )
            .map_err(handshake_failed)?;
            transport
                .send(Bytes::from(wrap_in_tls_record(&answer.client_hello)))
                .await?;
            transcript = std::mem::take(&mut answer.transcript);
            server_hello = reader.server_hello(&mut plaintext).await?;
            retry = Some(answer);
        }
        let hello = ServerHello::parse(&server_hello)?;
        if let Some(retry) = &retry {
            if hello.retry {
                return Err(handshake_failed("second HelloRetryRequest").into());
            }
            let Some((group, _)) = hello
                .key_share
                .filter(|_| hello.selected_version == Some(VERSION_TLS13))
            else {
                return Err(handshake_failed(
                    "ServerHello after a HelloRetryRequest does not select TLS 1.3",
                )
                .into());
            };
            retry
                .confirm(hello.cipher_suite, group)
                .map_err(handshake_failed)?;
        }
        if let Some(auth) = &authentication {
            if hello.selected_version != Some(VERSION_TLS13) || !plaintext.is_empty() {
                return Err(handshake_failed("failed to parse ServerHello").into());
            }
            if !constant_time_eq(hello.session_id, auth.session_id()) {
                return Err(handshake_failed("failed to parse ServerHello").into());
            }
        }
        if hello.selected_version != Some(VERSION_TLS13) {
            self.enforce_version_constraints(TlsVersion::Tls12)?;
            let verification = match &ech {
                Some(ech) => self
                    .verification()
                    .map(|(dialer, _)| (dialer, ech.public_name())),
                None => self.verification(),
            };
            let established = tls12_handshake::perform(
                reader,
                transcript,
                &server_hello,
                plaintext,
                &key_pair,
                verification,
            )
            .await?;
            if ech.is_some() {
                return Err(TlsError::Ech(EchError::Tls12Negotiated).into());
            }
            return Ok(Handshake::Tls12(established));
        }
        self.enforce_version_constraints(TlsVersion::Tls13)?;
        let suite = Tls13CipherSuite::from_code(hello.cipher_suite)
            .ok_or_else(|| handshake_failed("failed to parse ServerHello"))?;
        let shared_secret = match retry.and_then(|retry| retry.key_share) {
            Some(key_share) => hello.retried_secret(&key_share)?,
            None => {
                hello.shared_secret(&key_pair.private_key, hybrid.map(|(_, private)| private))?
            }
        };

        if let Some(inner_hello) = ech
            .as_mut()
            .and_then(|ech| ech.confirm_acceptance(suite, &server_hello))
        {
            transcript = inner_hello;
        }
        transcript.extend_from_slice(&server_hello);
        let secrets =
            derive_handshake_secrets(suite, &shared_secret, &suite.transcript_hash(&transcript));
        let mut server = Direction::new(suite, secrets.server_traffic_secret.clone())?;

        reader.closed = if customization.is_some() {
            "connection closed before server Finished"
        } else {
            "connection closed before the TLS 1.3 handshake completed"
        };
        let mut messages = plaintext;
        let mut certificates: Vec<Vec<u8>> = Vec::new();
        let mut negotiated_alpn = None;
        let mut certificate_verify: Option<CertificateVerify> = None;
        'flight: loop {
            while let Some(message) = take_message(&mut messages) {
                let body = &message[4..];
                match message[0] {
                    HANDSHAKE_ENCRYPTED_EXTENSIONS => {
                        negotiated_alpn = parse_encrypted_extensions(body);
                        if let Some(ech) = ech.as_mut() {
                            ech.read_encrypted_extensions(body);
                        }
                    }
                    HANDSHAKE_CERTIFICATE | HANDSHAKE_COMPRESSED_CERTIFICATE => {
                        if !certificates.is_empty() || certificate_verify.is_some() {
                            return Err(handshake_failed("unexpected duplicate Certificate").into());
                        }
                        let decompressed;
                        let certificate_body = if message[0] == HANDSHAKE_COMPRESSED_CERTIFICATE {
                            decompressed = if customization.is_some() {
                                decompress_certificate(body, MAX_REALITY_HANDSHAKE)
                                    .map_err(|_| missing_certificate(true))?
                            } else {
                                decompress_certificate(body, MAX_CERTIFICATE_LEN)
                                    .map_err(certificate_failed)?
                            };
                            &decompressed[..]
                        } else {
                            body
                        };
                        certificates = parse_certificate_message(certificate_body)
                            .ok_or_else(|| missing_certificate(customization.is_some()))?;
                    }
                    HANDSHAKE_CERTIFICATE_VERIFY => {
                        if certificates.is_empty() || certificate_verify.is_some() {
                            return Err(handshake_failed("unexpected CertificateVerify").into());
                        }
                        certificate_verify = Some(
                            CertificateVerify::parse(body, suite.transcript_hash(&transcript))
                                .ok_or_else(|| {
                                    certificate_failed(
                                        "CertificateVerify missing from a full handshake",
                                    )
                                })?,
                        );
                    }
                    HANDSHAKE_FINISHED => {
                        let expected = finished_verify_data(
                            suite,
                            &secrets.server_traffic_secret,
                            &suite.transcript_hash(&transcript),
                        );
                        if !constant_time_eq(body, &expected) {
                            return Err(
                                handshake_failed("server Finished verification failed").into()
                            );
                        }
                        transcript.extend_from_slice(&message);
                        break 'flight;
                    }
                    _ => {}
                }
                transcript.extend_from_slice(&message);
            }

            let record = reader.next().await?;
            let (header, body) = record.split_at(RECORD_HEADER_LEN);
            match header[0] {
                CONTENT_CHANGE_CIPHER_SPEC => {}
                CONTENT_ALERT => return Err(alert(body).into()),
                CONTENT_APPLICATION_DATA => {
                    let mut opened = Vec::with_capacity(body.len());
                    let inner = server
                        .open(header, body, &mut opened)
                        .map_err(|_| handshake_failed("record decryption failed"))?;
                    match inner {
                        CONTENT_HANDSHAKE => {
                            if customization.is_some()
                                && transcript.len() + messages.len() + opened.len()
                                    > MAX_REALITY_HANDSHAKE
                            {
                                return Err(handshake_failed(format!(
                                    "handshake flight exceeds {MAX_REALITY_HANDSHAKE} bytes"
                                ))
                                .into());
                            }
                            messages.extend_from_slice(&opened);
                        }
                        CONTENT_ALERT => return Err(alert(&opened).into()),
                        other => {
                            return Err(handshake_failed(format!(
                                "unexpected inner content type {other}"
                            ))
                            .into());
                        }
                    }
                }
                other => {
                    return Err(handshake_failed(format!("unexpected content type {other}")).into());
                }
            }
        }

        let ech_rejection = ech.as_ref().filter(|ech| ech.is_rejected());
        let authenticated_name = ech_rejection.map_or(
            self.configuration.server_name.as_str(),
            ech::EchClientContext::public_name,
        );
        if authentication.is_some() || !self.skips_verification() {
            let leaf = certificates
                .first()
                .ok_or_else(|| missing_certificate(authentication.is_some()))?;
            let schemes: &[u16] = if let Some(auth) = authentication {
                if !auth.verify(leaf) {
                    return Err(TlsError::Reality(RealityError::AuthenticationFailed).into());
                }
                &[ED25519]
            } else {
                self.environment
                    .verify_certificate_chain(&certificates, authenticated_name)
                    .map_err(certificate_failed)?;
                &TLS13_HANDSHAKE_SCHEMES
            };
            let proof = certificate_verify.ok_or_else(|| {
                certificate_failed("CertificateVerify missing from a full handshake")
            })?;
            proof.verify(leaf, schemes)?;
        }
        if let Some(rejection) = ech_rejection.and_then(ech::EchClientContext::rejection) {
            return Err(rejection.into());
        }

        let transcript_hash = suite.transcript_hash(&transcript);
        let application =
            derive_application_secrets(suite, &secrets.handshake_secret, &transcript_hash);
        let verify_data =
            finished_verify_data(suite, &secrets.client_traffic_secret, &transcript_hash);
        let mut client = Direction::new(suite, secrets.client_traffic_secret)?;
        let mut flight = vec![CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
        let mut finished = vec![HANDSHAKE_FINISHED, 0, 0, verify_data.len() as u8];
        finished.extend_from_slice(&verify_data);
        client.seal(&finished, CONTENT_HANDSHAKE, &mut flight)?;
        transport.send(Bytes::from(flight)).await?;

        Ok(Handshake::Tls13(Established {
            suite,
            egress: Direction::new(suite, application.client_traffic_secret)?,
            ingress: Direction::new(suite, application.server_traffic_secret)?,
            exporter_master_secret: application.exporter_master_secret,
            negotiated_alpn,
            received: reader.buffer,
        }))
    }
}

struct Established {
    suite: Tls13CipherSuite,
    egress: Direction,
    ingress: Direction,
    exporter_master_secret: Vec<u8>,
    negotiated_alpn: Option<String>,
    received: BytesMut,
}

enum Handshake {
    Tls13(Established),
    Tls12(Tls12Established),
}

struct CancelGuard<'a, T: Transport> {
    transport: &'a T,
    armed: bool,
}

impl<'a, T: Transport> CancelGuard<'a, T> {
    fn new(transport: &'a T) -> Self {
        Self {
            transport,
            armed: true,
        }
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl<T: Transport> Drop for CancelGuard<'_, T> {
    fn drop(&mut self) {
        if self.armed {
            self.transport.cancel();
        }
    }
}

pub(crate) struct RecordReader<'a, T> {
    pub(crate) transport: &'a T,
    pub(crate) buffer: BytesMut,
    pub(crate) received: usize,
    pub(crate) closed: &'static str,
}

impl<T: Transport> RecordReader<'_, T> {
    async fn server_hello(&mut self, plaintext: &mut Vec<u8>) -> Result<Vec<u8>, T::Error> {
        loop {
            let record = self.next().await?;
            let body = &record[RECORD_HEADER_LEN..];
            match record[0] {
                CONTENT_HANDSHAKE => {
                    if plaintext.len() + body.len() > MAX_SERVER_HELLO_FLIGHT {
                        return Err(handshake_failed(format!(
                            "handshake flight exceeds {MAX_SERVER_HELLO_FLIGHT} bytes"
                        ))
                        .into());
                    }
                    plaintext.extend_from_slice(body);
                }
                CONTENT_ALERT => return Err(alert(body).into()),
                CONTENT_CHANGE_CIPHER_SPEC => continue,
                other => {
                    return Err(handshake_failed(format!("unexpected content type {other}")).into());
                }
            }
            if let Some(message) = take_message(plaintext) {
                return Ok(message);
            }
        }
    }

    pub(crate) async fn next(&mut self) -> Result<BytesMut, T::Error> {
        loop {
            if let Some(header) = self.buffer.get(..RECORD_HEADER_LEN) {
                let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
                if length > MAX_HANDSHAKE_RECORD {
                    return Err(
                        handshake_failed(format!("record overflow ({length} bytes)")).into(),
                    );
                }
                if self.buffer.len() >= RECORD_HEADER_LEN + length {
                    return Ok(self.buffer.split_to(RECORD_HEADER_LEN + length));
                }
            }
            match self.transport.receive().await? {
                Some(data) => {
                    self.received += data.len();
                    self.buffer.extend_from_slice(&data);
                }
                None => {
                    return Err(handshake_failed(if self.received < RECORD_HEADER_LEN {
                        "no response from server"
                    } else {
                        self.closed
                    })
                    .into());
                }
            }
        }
    }
}

pub(crate) fn take_message(buffer: &mut Vec<u8>) -> Option<Vec<u8>> {
    let header = buffer.get(..4)?;
    let length =
        usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
    if buffer.len() < 4 + length {
        return None;
    }
    let rest = buffer.split_off(4 + length);
    Some(std::mem::replace(buffer, rest))
}

pub(crate) struct Cursor<'a>(pub(crate) &'a [u8]);

impl<'a> Cursor<'a> {
    pub(crate) fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(taken)
    }

    pub(crate) fn u8(&mut self) -> Option<usize> {
        self.take(1).map(|bytes| usize::from(bytes[0]))
    }

    pub(crate) fn u16(&mut self) -> Option<u16> {
        self.take(2)
            .map(|bytes| u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn u24(&mut self) -> Option<usize> {
        self.take(3).map(|bytes| {
            usize::from(bytes[0]) << 16 | usize::from(bytes[1]) << 8 | usize::from(bytes[2])
        })
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

struct ServerHello<'a> {
    session_id: &'a [u8],
    cipher_suite: u16,
    selected_version: Option<u16>,
    key_share: Option<(u16, &'a [u8])>,
    retry: bool,
    retry_group: Option<u16>,
    cookie: Option<&'a [u8]>,
}

impl<'a> ServerHello<'a> {
    fn retried_secret(&self, key_share: &KeyShare) -> Result<Vec<u8>> {
        let (_, key) = self
            .key_share
            .ok_or_else(|| handshake_failed("failed to parse ServerHello"))?;
        key_share
            .agree(key)
            .map_err(|_| handshake_failed("key derivation failed"))
    }

    fn shared_secret(
        &self,
        private_key: &[u8; 32],
        hybrid: Option<MlKemPrivateKey>,
    ) -> Result<Vec<u8>> {
        let (group, key) = self
            .key_share
            .ok_or_else(|| handshake_failed("failed to parse ServerHello"))?;
        let mut secret = Vec::with_capacity(64);
        let x25519_key = match group {
            GROUP_X25519 => key,
            GROUP_X25519_MLKEM768 => {
                let private =
                    hybrid.ok_or_else(|| handshake_failed("failed to parse ServerHello"))?;
                let (ciphertext, public) = key
                    .split_at_checked(Algorithm::MlKem768.ciphertext_bytes())
                    .ok_or_else(|| handshake_failed("failed to parse ServerHello"))?;
                let shared = private
                    .decapsulate(ciphertext)
                    .map_err(|_| handshake_failed("key derivation failed"))?;
                secret.extend_from_slice(&shared);
                public
            }
            _ => return Err(handshake_failed("failed to parse ServerHello")),
        };
        let public = x25519_key
            .try_into()
            .map_err(|_| handshake_failed("failed to parse ServerHello"))?;
        let shared = x25519::key_agreement(private_key, public)
            .map_err(|_| handshake_failed("key derivation failed"))?;
        secret.extend_from_slice(&shared);
        Ok(secret)
    }

    fn parse(message: &'a [u8]) -> Result<Self> {
        if message.first() != Some(&HANDSHAKE_SERVER_HELLO) {
            return Err(handshake_failed("server did not answer with a ServerHello"));
        }
        Self::read(&message[4..]).ok_or_else(|| handshake_failed("failed to parse ServerHello"))
    }

    fn read(body: &'a [u8]) -> Option<Self> {
        let mut cursor = Cursor(body);
        cursor.take(2)?;
        let retry = cursor.take(32)? == HELLO_RETRY_REQUEST_RANDOM;
        let session_id_len = cursor.u8()?;
        if session_id_len > 32 {
            return None;
        }
        let session_id = cursor.take(session_id_len)?;
        let cipher_suite = cursor.u16()?;
        cursor.take(1)?;
        let mut hello = Self {
            session_id,
            cipher_suite,
            selected_version: None,
            key_share: None,
            retry,
            retry_group: None,
            cookie: None,
        };
        if cursor.is_empty() {
            return Some(hello);
        }
        let extensions_len = usize::from(cursor.u16()?);
        let mut extensions = Cursor(cursor.take(extensions_len)?);
        if !cursor.is_empty() {
            return None;
        }
        while !extensions.is_empty() {
            let kind = extensions.u16()?;
            let length = usize::from(extensions.u16()?);
            let mut data = Cursor(extensions.take(length)?);
            match kind {
                EXTENSION_SUPPORTED_VERSIONS => {
                    if length != 2 || hello.selected_version.is_some() {
                        return None;
                    }
                    hello.selected_version = Some(data.u16()?);
                }
                EXTENSION_KEY_SHARE => {
                    if hello.key_share.is_some() || hello.retry_group.is_some() {
                        return None;
                    }
                    let group = data.u16()?;
                    if retry {
                        hello.retry_group = Some(group);
                    } else {
                        let key_len = usize::from(data.u16()?);
                        hello.key_share = Some((group, data.take(key_len)?));
                    }
                    if !data.is_empty() {
                        return None;
                    }
                }
                EXTENSION_COOKIE if retry => {
                    let cookie_len = usize::from(data.u16()?);
                    let cookie = data.take(cookie_len)?;
                    if hello.cookie.is_some() || cookie.is_empty() || !data.is_empty() {
                        return None;
                    }
                    hello.cookie = Some(cookie);
                }
                _ => {}
            }
        }
        Some(hello)
    }
}

fn parse_encrypted_extensions(body: &[u8]) -> Option<String> {
    let mut cursor = Cursor(body);
    let extensions_len = usize::from(cursor.u16()?);
    let mut extensions = Cursor(cursor.take(extensions_len.min(cursor.0.len()))?);
    while !extensions.is_empty() {
        let kind = extensions.u16()?;
        let length = usize::from(extensions.u16()?);
        let data = extensions.take(length)?;
        if kind == EXTENSION_ALPN
            && let Some(name) = selected_alpn(data)
        {
            return Some(name);
        }
    }
    None
}

pub(crate) fn selected_alpn(extension: &[u8]) -> Option<String> {
    let mut data = Cursor(extension);
    let list_len = usize::from(data.u16()?);
    let mut list = Cursor(data.take(list_len)?);
    let name_len = list.u8()?;
    let name = list.take(name_len)?;
    (!name.is_empty()).then(|| String::from_utf8_lossy(name).into_owned())
}

fn parse_certificate_message(body: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut cursor = Cursor(body);
    if cursor.u8()? != 0 {
        return None;
    }
    let list_len = cursor.u24()?;
    let mut list = Cursor(cursor.take(list_len)?);
    if !cursor.is_empty() || list.is_empty() {
        return None;
    }
    let mut certificates = Vec::new();
    while !list.is_empty() {
        let certificate_len = list.u24()?;
        let certificate = list.take(certificate_len)?;
        boring::x509::X509::from_der(certificate).ok()?;
        certificates.push(certificate.to_vec());
        let extensions_len = usize::from(list.u16()?);
        list.take(extensions_len)?;
    }
    Some(certificates)
}

fn decompress_certificate(body: &[u8], limit: usize) -> std::result::Result<Vec<u8>, String> {
    let mut cursor = Cursor(body);
    let header = (|| {
        let algorithm = cursor.u16()?;
        let uncompressed_len = cursor.u24()?;
        let compressed_len = cursor.u24()?;
        let compressed = cursor.take(compressed_len)?;
        (cursor.is_empty() && uncompressed_len > 0 && uncompressed_len <= limit).then_some((
            algorithm,
            uncompressed_len,
            compressed,
        ))
    })();
    let Some((algorithm, uncompressed_len, compressed)) = header else {
        return Err("compressed certificate cannot be read".into());
    };
    let output = match algorithm {
        0x0001 => {
            miniz_oxide::inflate::decompress_to_vec_zlib_with_limit(compressed, uncompressed_len)
                .ok()
        }
        0x0002 => {
            let mut output = Vec::with_capacity(uncompressed_len);
            brotli_decompressor::Decompressor::new(compressed, 4096)
                .take(uncompressed_len as u64 + 1)
                .read_to_end(&mut output)
                .ok()
                .map(|_| output)
        }
        _ => {
            return Err(format!(
                "unsupported certificate compression 0x{algorithm:04x}"
            ));
        }
    };
    output
        .filter(|output| output.len() == uncompressed_len)
        .ok_or_else(|| format!("certificate decompression failed for 0x{algorithm:04x}"))
}

struct CertificateVerify {
    transcript_hash: Vec<u8>,
    algorithm: u16,
    signature: Vec<u8>,
}

impl CertificateVerify {
    fn parse(body: &[u8], transcript_hash: Vec<u8>) -> Option<Self> {
        let mut cursor = Cursor(body);
        let algorithm = cursor.u16()?;
        let signature_len = usize::from(cursor.u16()?);
        let signature = cursor.take(signature_len)?.to_vec();
        cursor.is_empty().then_some(Self {
            transcript_hash,
            algorithm,
            signature,
        })
    }

    fn verify(&self, certificate: &[u8], schemes: &[u16]) -> Result<()> {
        if !schemes.contains(&self.algorithm) {
            return Err(certificate_failed(
                "CertificateVerify algorithm not permitted",
            ));
        }
        let mut content = vec![0x20u8; 64];
        content.extend_from_slice(b"TLS 1.3, server CertificateVerify");
        content.push(0);
        content.extend_from_slice(&self.transcript_hash);
        if !verify_with_certificate(certificate, self.algorithm, &content, &self.signature) {
            return Err(certificate_failed(
                "CertificateVerify failed (Signature verification failed)",
            ));
        }
        Ok(())
    }
}
