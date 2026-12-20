use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};

use bytes::{Bytes, BytesMut};

use super::key_derivation::{
    IV_LEN, Tls13CipherSuite, export_keying_material, next_traffic_secret, record_nonce,
    traffic_keys,
};
use super::tls12_key_derivation::Tls12CipherSuite;
use super::tls12_record::Tls12Direction;
use crate::crypto::aead::{Aead, TAG_LEN};
use crate::models::TlsVersion;
use crate::networking::transport::ByteTransport;
use crate::{AnywhereError, Error, RealityError, Result, TlsError, TlsRecordError};

pub(super) const CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub(super) const CONTENT_ALERT: u8 = 0x15;
pub(super) const CONTENT_HANDSHAKE: u8 = 0x16;
pub(super) const CONTENT_APPLICATION_DATA: u8 = 0x17;
pub(super) const RECORD_HEADER_LEN: usize = 5;
pub(super) const MAX_RECORD_PLAINTEXT: usize = 16384;
const MAX_RECORD_CIPHERTEXT: usize = MAX_RECORD_PLAINTEXT + 256;
const HANDSHAKE_KEY_UPDATE: u8 = 0x18;
const ALERT_CLOSE_NOTIFY: u8 = 0;

pub(super) fn record_error(failure: TlsRecordError) -> Error {
    AnywhereError::Tls(TlsError::Record(failure)).into()
}

pub(super) struct Direction {
    suite: Tls13CipherSuite,
    aead: Aead,
    iv: [u8; IV_LEN],
    secret: Vec<u8>,
    sequence: u64,
}

impl Direction {
    pub(super) fn new(suite: Tls13CipherSuite, traffic_secret: Vec<u8>) -> Result<Self> {
        let keys = traffic_keys(suite, &traffic_secret);
        let aead = Aead::new(suite.aead(), &keys.key)
            .map_err(|_| record_error(TlsRecordError::EncryptionFailed))?;
        Ok(Self {
            suite,
            aead,
            iv: keys.iv,
            secret: traffic_secret,
            sequence: 0,
        })
    }

    fn rekey(&mut self) -> Result<()> {
        *self = Self::new(self.suite, next_traffic_secret(self.suite, &self.secret))?;
        Ok(())
    }

    pub(super) fn seal(
        &mut self,
        content: &[u8],
        content_type: u8,
        output: &mut Vec<u8>,
    ) -> Result<()> {
        let sealed_len = content.len() + 1 + TAG_LEN;
        let header = [
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (sealed_len >> 8) as u8,
            sealed_len as u8,
        ];
        output.extend_from_slice(&header);
        let start = output.len();
        output.extend_from_slice(content);
        output.push(content_type);
        let mut tag = [0u8; TAG_LEN];
        self.aead
            .seal_in_place(
                &record_nonce(&self.iv, self.sequence),
                &header,
                &mut output[start..],
                &mut tag,
            )
            .map_err(|_| record_error(TlsRecordError::EncryptionFailed))?;
        output.extend_from_slice(&tag);
        self.sequence += 1;
        Ok(())
    }

    pub(super) fn open(
        &mut self,
        header: &[u8],
        sealed: &[u8],
        output: &mut Vec<u8>,
    ) -> Result<u8> {
        if sealed.len() < TAG_LEN + 1 {
            return Err(record_error(TlsRecordError::CiphertextTooShort));
        }
        let start = output.len();
        self.aead
            .open_append(
                &record_nonce(&self.iv, self.sequence),
                header,
                sealed,
                output,
            )
            .map_err(|_| record_error(TlsRecordError::AuthenticationFailed))?;
        self.sequence += 1;
        while output.len() > start {
            match output.pop() {
                Some(0) => {}
                Some(content_type) => return Ok(content_type),
                None => break,
            }
        }
        Err(record_error(TlsRecordError::MissingContentType))
    }
}

enum Protection {
    Tls13(Direction),
    Tls12(Tls12Direction),
}

impl Protection {
    fn seal(&mut self, content: &[u8], content_type: u8, output: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::Tls13(direction) => direction.seal(content, content_type, output),
            Self::Tls12(direction) => direction.seal(content, content_type, output),
        }
    }

    fn overhead(&self) -> usize {
        match self {
            Self::Tls13(_) => RECORD_HEADER_LEN + 1 + TAG_LEN,
            Self::Tls12(direction) => direction.overhead(),
        }
    }

    fn open(&mut self, header: &[u8], body: &[u8], output: &mut Vec<u8>) -> Result<Option<u8>> {
        let content_type = header[0];
        match (self, content_type) {
            (Self::Tls13(_), CONTENT_CHANGE_CIPHER_SPEC) => Ok(None),
            (Self::Tls13(direction), CONTENT_APPLICATION_DATA) => {
                direction.open(header, body, output).map(Some)
            }
            (Self::Tls13(_), CONTENT_ALERT) => {
                output.extend_from_slice(body);
                Ok(Some(CONTENT_ALERT))
            }
            (
                Self::Tls12(direction),
                CONTENT_APPLICATION_DATA | CONTENT_ALERT | CONTENT_HANDSHAKE,
            ) => {
                direction.open(header, body, output)?;
                Ok(Some(content_type))
            }
            (_, other) => Err(record_error(TlsRecordError::Malformed {
                detail: format!("unexpected content type {other}"),
            })),
        }
    }
}

#[derive(Clone, Copy)]
enum Suite {
    Tls13(Tls13CipherSuite),
    Tls12(Tls12CipherSuite),
}

struct Ingress {
    protection: Protection,
    single_record: bool,
    buffer: BytesMut,
    post_handshake: Vec<u8>,
    closed: bool,
    failure: Option<Error>,
}

enum Progress {
    Data(Bytes),
    NeedMore,
    Closed,
}

impl Ingress {
    fn process(&mut self, key_update_requested: &AtomicBool) -> Result<Progress> {
        if let Some(failure) = &self.failure {
            return Err(failure.clone());
        }
        let progress = self.advance(key_update_requested);
        if let Err(failure) = &progress {
            self.failure = Some(failure.clone());
        }
        progress
    }

    fn advance(&mut self, key_update_requested: &AtomicBool) -> Result<Progress> {
        if self.closed {
            return Ok(Progress::Closed);
        }
        let mut output = Vec::new();
        while !self.closed {
            let Some(header) = self.buffer.get(..RECORD_HEADER_LEN) else {
                break;
            };
            let length = usize::from(u16::from_be_bytes([header[3], header[4]]));
            if length > MAX_RECORD_CIPHERTEXT {
                return Err(record_error(TlsRecordError::Malformed {
                    detail: format!("record overflow ({length} bytes)"),
                }));
            }
            if self.buffer.len() < RECORD_HEADER_LEN + length {
                break;
            }
            let record = self.buffer.split_to(RECORD_HEADER_LEN + length);
            let (header, body) = record.split_at(RECORD_HEADER_LEN);
            if output.capacity() == 0 {
                output.reserve_exact(if self.single_record {
                    length
                } else {
                    length + self.buffer.len()
                });
            }
            let start = output.len();
            match self.protection.open(header, body, &mut output)? {
                None | Some(CONTENT_APPLICATION_DATA) => {}
                Some(CONTENT_HANDSHAKE) => {
                    self.post_handshake.extend_from_slice(&output[start..]);
                    output.truncate(start);
                    self.handle_post_handshake(key_update_requested)?;
                }
                Some(CONTENT_ALERT) => {
                    let alert = output.split_off(start);
                    self.handle_alert(&alert)?;
                }
                Some(other) => {
                    return Err(record_error(TlsRecordError::Malformed {
                        detail: format!("unexpected inner content type {other}"),
                    }));
                }
            }
            if self.single_record && !output.is_empty() {
                break;
            }
        }
        if !output.is_empty() {
            return Ok(Progress::Data(Bytes::from(output)));
        }
        Ok(if self.closed {
            Progress::Closed
        } else {
            Progress::NeedMore
        })
    }

    fn handle_alert(&mut self, alert: &[u8]) -> Result<()> {
        let &[level, code] = alert else {
            return Err(AnywhereError::Tls(TlsError::UnexpectedAlert).into());
        };
        if code == ALERT_CLOSE_NOTIFY {
            self.closed = true;
            return Ok(());
        }
        Err(AnywhereError::Tls(TlsError::Alert { level, code }).into())
    }

    fn handle_post_handshake(&mut self, key_update_requested: &AtomicBool) -> Result<()> {
        let Protection::Tls13(direction) = &mut self.protection else {
            self.post_handshake.clear();
            return Ok(());
        };
        let mut offset = 0;
        while let Some(header) = self.post_handshake.get(offset..offset + 4) {
            let length =
                usize::from(header[1]) << 16 | usize::from(header[2]) << 8 | usize::from(header[3]);
            let Some(body) = self.post_handshake.get(offset + 4..offset + 4 + length) else {
                break;
            };
            if header[0] == HANDSHAKE_KEY_UPDATE {
                let requested = body.first() == Some(&1);
                direction.rekey()?;
                if requested {
                    key_update_requested.store(true, Ordering::SeqCst);
                }
            }
            offset += 4 + length;
        }
        self.post_handshake.drain(..offset);
        Ok(())
    }
}

pub struct TlsRecordConnection<T> {
    transport: T,
    suite: Suite,
    negotiated_alpn: Option<String>,
    exporter_master_secret: Vec<u8>,
    send_turn: tokio::sync::Mutex<()>,
    egress: Mutex<Protection>,
    ingress: Mutex<Ingress>,
    key_update_requested: AtomicBool,
    reality: bool,
}

impl<T> std::fmt::Debug for TlsRecordConnection<T> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = formatter.debug_struct("TlsRecordConnection");
        match &self.suite {
            Suite::Tls13(suite) => debug.field("suite", suite),
            Suite::Tls12(suite) => debug.field("suite", suite),
        };
        debug
            .field("negotiated_alpn", &self.negotiated_alpn)
            .finish_non_exhaustive()
    }
}

impl<T: ByteTransport> TlsRecordConnection<T> {
    pub(super) fn new(
        transport: T,
        suite: Tls13CipherSuite,
        egress: Direction,
        ingress: Direction,
        exporter_master_secret: Vec<u8>,
        negotiated_alpn: Option<String>,
        received: &[u8],
    ) -> Self {
        Self::assemble(
            transport,
            Suite::Tls13(suite),
            Protection::Tls13(egress),
            Protection::Tls13(ingress),
            exporter_master_secret,
            negotiated_alpn,
            received,
        )
    }

    pub(super) fn new_tls12(
        transport: T,
        suite: Tls12CipherSuite,
        egress: Tls12Direction,
        ingress: Tls12Direction,
        received: &[u8],
    ) -> Self {
        Self::assemble(
            transport,
            Suite::Tls12(suite),
            Protection::Tls12(egress),
            Protection::Tls12(ingress),
            Vec::new(),
            None,
            received,
        )
    }

    fn assemble(
        transport: T,
        suite: Suite,
        egress: Protection,
        ingress: Protection,
        exporter_master_secret: Vec<u8>,
        negotiated_alpn: Option<String>,
        received: &[u8],
    ) -> Self {
        Self {
            transport,
            suite,
            negotiated_alpn,
            exporter_master_secret,
            send_turn: tokio::sync::Mutex::new(()),
            egress: Mutex::new(egress),
            ingress: Mutex::new(Ingress {
                protection: ingress,
                single_record: false,
                buffer: BytesMut::from(received),
                post_handshake: Vec::new(),
                closed: false,
                failure: None,
            }),
            key_update_requested: AtomicBool::new(false),
            reality: false,
        }
    }

    pub(super) fn into_reality(mut self) -> Self {
        self.reality = true;
        self
    }

    fn decryption_error(&self, error: Error) -> Error {
        if self.reality
            && matches!(
                error.root(),
                AnywhereError::Tls(TlsError::Record(TlsRecordError::AuthenticationFailed))
            )
        {
            return AnywhereError::Tls(TlsError::Reality(RealityError::DecryptionFailed)).into();
        }
        error
    }

    pub(in crate::networking::protocols) fn with_single_record_reads(mut self) -> Self {
        self.ingress
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .single_record = true;
        self
    }

    pub fn version(&self) -> TlsVersion {
        match self.suite {
            Suite::Tls13(_) => TlsVersion::Tls13,
            Suite::Tls12(_) => TlsVersion::Tls12,
        }
    }

    pub fn is_tls13(&self) -> bool {
        matches!(self.suite, Suite::Tls13(_))
    }

    pub fn negotiated_alpn(&self) -> Option<&str> {
        self.negotiated_alpn.as_deref()
    }

    pub fn export_keying_material(&self, label: &str, context: &[u8], length: usize) -> Vec<u8> {
        let Suite::Tls13(suite) = self.suite else {
            return Vec::new();
        };
        let mut output = vec![0u8; length];
        export_keying_material(
            suite,
            &self.exporter_master_secret,
            label,
            context,
            &mut output,
        );
        output
    }

    pub async fn send_raw(&self, data: Bytes) -> Result<()> {
        self.transport.send(data).await
    }

    pub async fn receive_raw(&self) -> Result<Option<Bytes>> {
        let buffered = {
            let mut ingress = self.ingress.lock().unwrap_or_else(PoisonError::into_inner);
            (!ingress.buffer.is_empty()).then(|| ingress.buffer.split().freeze())
        };
        match buffered {
            Some(data) => Ok(Some(data)),
            None => self.transport.receive().await,
        }
    }

    fn seal_records(&self, data: &[u8]) -> Result<Bytes> {
        let records = data.len().div_ceil(MAX_RECORD_PLAINTEXT);
        let mut egress = self.egress.lock().unwrap_or_else(PoisonError::into_inner);
        let mut output = Vec::with_capacity(data.len() + records * egress.overhead());
        for chunk in data.chunks(MAX_RECORD_PLAINTEXT) {
            egress.seal(chunk, CONTENT_APPLICATION_DATA, &mut output)?;
        }
        Ok(Bytes::from(output))
    }

    pub async fn update_keys(&self, request_peer_update: bool) -> Result<()> {
        let _turn = self.send_turn.lock().await;
        let record = {
            let mut egress = self.egress.lock().unwrap_or_else(PoisonError::into_inner);
            let Protection::Tls13(egress) = &mut *egress else {
                return Err(AnywhereError::Tls(TlsError::UnsupportedVersion).into());
            };
            let mut record = Vec::with_capacity(RECORD_HEADER_LEN + 6 + TAG_LEN);
            egress.seal(
                &[HANDSHAKE_KEY_UPDATE, 0, 0, 1, u8::from(request_peer_update)],
                CONTENT_HANDSHAKE,
                &mut record,
            )?;
            egress.rekey()?;
            record
        };
        self.transport.send(Bytes::from(record)).await
    }

    fn close_notify(&self) -> Option<Vec<u8>> {
        let mut egress = self.egress.lock().unwrap_or_else(PoisonError::into_inner);
        let mut record = Vec::with_capacity(2 + egress.overhead());
        egress
            .seal(&[1, ALERT_CLOSE_NOTIFY], CONTENT_ALERT, &mut record)
            .ok()
            .map(|()| record)
    }
}

impl<T: ByteTransport> ByteTransport for TlsRecordConnection<T> {
    async fn send_direct(&self, data: Bytes) -> Result<()> {
        self.send_raw(data).await
    }

    async fn receive_direct(&self) -> Result<Option<Bytes>> {
        self.receive_raw().await
    }

    fn is_ready(&self) -> bool {
        self.transport.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let _turn = self.send_turn.lock().await;
        let records = self.seal_records(&data)?;
        self.transport.send(records).await
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        loop {
            let progress = self
                .ingress
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .process(&self.key_update_requested)
                .map_err(|error| self.decryption_error(error))?;
            if self.key_update_requested.swap(false, Ordering::SeqCst) {
                self.update_keys(false).await?;
            }
            match progress {
                Progress::Data(data) => return Ok(Some(data)),
                Progress::Closed => return Ok(None),
                Progress::NeedMore => {}
            }
            let Some(data) = self.transport.receive().await? else {
                return Ok(None);
            };
            self.ingress
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .buffer
                .extend_from_slice(&data);
        }
    }

    fn cancel(&self) {
        if let Some(record) = self.close_notify() {
            self.transport.send_now(&record);
        }
        self.ingress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .buffer
            .clear();
        self.transport.cancel();
    }
}
