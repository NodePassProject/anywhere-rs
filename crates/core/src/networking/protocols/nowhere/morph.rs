use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use boring::symm::{Cipher, Crypter, Mode};
use bytes::{Bytes, BytesMut};
use chacha20::ChaCha20;
use chacha20::cipher::{KeyIvInit, StreamCipher, StreamCipherSeek};
use tokio::sync::Mutex;

use super::{
    NowhereConfiguration, NowhereMorphCipher, NowhereMorphGrade, NowhereMorphPrelude, violation,
};
use crate::Result;
use crate::crypto::digest::{HashAlgorithm::Sha256, hkdf_expand, hkdf_extract, hmac};
use crate::crypto::random;
use crate::networking::protocols::quic::PacketCodec;
use crate::networking::transport::{AnyByteTransport, ByteTransport};

fn key(secret: &str, label: &[u8]) -> [u8; 32] {
    let root = hkdf_extract(Sha256, b"nowhere/nw3/morph", secret.as_bytes());
    let mut output = [0; 32];
    hkdf_expand(Sha256, &root, label, &mut output);
    output
}

pub(super) fn prelude<const N: usize>(policy: NowhereMorphPrelude) -> [u8; N] {
    let mut value = random::array();
    match policy {
        NowhereMorphPrelude::Full8 => {}
        NowhereMorphPrelude::Low7 => value.iter_mut().for_each(|b| *b &= 0x7f),
        NowhereMorphPrelude::Fade => {
            let (a, b) = if N == 64 {
                (
                    8 + random::below(5) as usize,
                    16 + random::below(17) as usize,
                )
            } else {
                (2, 10)
            };
            for byte in &mut value[..a] {
                *byte = 0x20 + random::below(95) as u8;
            }
            for byte in &mut value[a..b] {
                *byte &= 0x7f;
            }
        }
    }
    value
}

fn authenticate(prelude: &mut [u8; 64], nonce: &[u8; 12], secret: &str) -> Result<()> {
    static ID: OnceLock<[u8; 8]> = OnceLock::new();
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    if counter >= 1 << 48 {
        return Err(violation("Morph prelude counter exhausted"));
    }
    let mut input = [0u8; 62];
    input[..12].copy_from_slice(nonce);
    input[12..44].copy_from_slice(&prelude[..32]);
    for (i, &byte) in prelude[32..].iter().enumerate() {
        input[44 + i / 8] |= (byte & 0x80) >> (i % 8);
    }
    input[48..56].copy_from_slice(ID.get_or_init(random::array));
    input[56..].copy_from_slice(&counter.to_be_bytes()[2..]);
    let tag = hmac(Sha256, &key(secret, b"tcp prelude auth"), &[&input]);
    let mask = hmac(Sha256, &key(secret, b"tcp prelude mask"), &[&input[..48]]);
    let mut accumulator = 0u16;
    let mut bits = 0;
    let mut cursor = 32;
    for (&byte, m) in input[48..].iter().chain(&tag[..14]).zip(mask) {
        accumulator = (accumulator << 8) | u16::from(byte ^ m);
        bits += 8;
        while bits >= 7 {
            bits -= 7;
            prelude[cursor] = (prelude[cursor] & 0x80) | ((accumulator >> bits) as u8 & 0x7f);
            cursor += 1;
        }
    }
    Ok(())
}

#[derive(Clone)]
enum Mask {
    Aes([u8; 16], [u8; 12]),
    Chacha([u8; 32], [u8; 12]),
}

impl Mask {
    fn new(cipher: NowhereMorphCipher, key: [u8; 32], nonce: [u8; 12], tcp: bool) -> Self {
        match cipher {
            NowhereMorphCipher::Chacha => Self::Chacha(key, nonce),
            NowhereMorphCipher::Aes if tcp => {
                let derived = hmac(Sha256, &key, &[&nonce]);
                Self::Aes(derived[..16].try_into().unwrap(), [0; 12])
            }
            NowhereMorphCipher::Aes => Self::Aes(key[..16].try_into().unwrap(), nonce),
        }
    }

    fn limit(&self) -> u64 {
        match self {
            Self::Aes(..) => 1 << 48,
            Self::Chacha(..) => (1 << 38) - 64,
        }
    }

    fn apply(&self, data: &mut [u8], offset: u64) -> Result<()> {
        let failure = || violation("Morph transform failed");
        match self {
            Self::Chacha(key, nonce) => {
                let mut cipher = ChaCha20::new(key.into(), nonce.into());
                cipher.try_seek(offset).map_err(|_| failure())?;
                cipher.try_apply_keystream(data).map_err(|_| failure())?;
            }
            Self::Aes(key, nonce) => {
                let mut counter = [0; 16];
                counter[..12].copy_from_slice(nonce);
                let iv = (u128::from_be_bytes(counter) + u128::from(offset / 16)).to_be_bytes();
                let mut cipher = Crypter::new(Cipher::aes_128_ctr(), Mode::Encrypt, key, Some(&iv))
                    .map_err(|_| failure())?;
                let skip = offset as usize % 16;
                if skip != 0 {
                    cipher
                        .update(&[0; 16][..skip], &mut [0; 32])
                        .map_err(|_| failure())?;
                }
                let mut out = vec![0; data.len() + 16];
                let count = cipher.update(data, &mut out).map_err(|_| failure())?;
                if count != data.len() {
                    return Err(failure());
                }
                data.copy_from_slice(&out[..count]);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default)]
struct Record {
    header: [u8; 5],
    filled: usize,
    remaining: usize,
    skip: bool,
}

#[derive(Clone)]
struct Direction {
    mask: Mask,
    offset: u64,
    record: Option<Record>,
}

impl Direction {
    fn new(config: &NowhereConfiguration, nonce: [u8; 12], label: &[u8]) -> Self {
        Self {
            mask: Mask::new(config.cipher, key(&config.key, label), nonce, true),
            offset: 0,
            record: (config.grade == NowhereMorphGrade::Core).then(Record::default),
        }
    }

    fn transform(&mut self, bytes: Bytes, opening: bool) -> Result<Bytes> {
        if bytes.len() as u64 > self.mask.limit() - self.offset {
            return Err(violation("Morph stream limit exceeded"));
        }
        let mut output = BytesMut::from(bytes);
        let Some(record) = &mut self.record else {
            self.mask.apply(&mut output, self.offset)?;
            self.offset += output.len() as u64;
            return Ok(output.freeze());
        };
        let mut data = &mut output[..];
        while !data.is_empty() {
            let header = record.remaining == 0;
            let count = data.len().min(if header {
                5 - record.filled
            } else {
                record.remaining
            });
            let (part, rest) = data.split_at_mut(count);
            if header {
                let dest = &mut record.header[record.filled..record.filled + count];
                if !opening {
                    dest.copy_from_slice(part);
                }
                self.mask.apply(part, self.offset)?;
                if opening {
                    dest.copy_from_slice(part);
                }
                record.filled += count;
                if record.filled == 5 {
                    record.remaining =
                        u16::from_be_bytes([record.header[3], record.header[4]]) as usize;
                    record.skip = record.header[..3] == [0x17, 3, 3] && record.remaining <= 18432;
                    record.filled = 0;
                }
            } else {
                if !record.skip {
                    self.mask.apply(part, self.offset)?;
                }
                record.remaining -= count;
            }
            self.offset += count as u64;
            data = rest;
        }
        Ok(output.freeze())
    }
}

pub(super) struct MorphStream {
    inner: AnyByteTransport,
    writer: Mutex<Direction>,
    reader: Mutex<Direction>,
}

impl MorphStream {
    pub async fn bootstrap(inner: AnyByteTransport, config: &NowhereConfiguration) -> Result<Self> {
        let nonce = random::array();
        let mut start = prelude(config.morph_prelude);
        authenticate(&mut start, &nonce, &config.key)?;
        inner.send(Bytes::copy_from_slice(&start)).await?;
        inner.send(Bytes::copy_from_slice(&nonce)).await?;
        Ok(Self {
            inner,
            writer: Mutex::new(Direction::new(config, nonce, b"tcp c2s")),
            reader: Mutex::new(Direction::new(config, nonce, b"tcp s2c")),
        })
    }
}

impl ByteTransport for MorphStream {
    type Error = crate::Error;

    fn is_ready(&self) -> bool {
        self.inner.is_ready()
    }

    async fn send(&self, data: Bytes) -> Result<()> {
        let mut writer = self.writer.lock().await;
        let wire = writer.transform(data, false)?;
        self.inner.send(wire).await
    }

    fn send_now(&self, data: &[u8]) -> bool {
        let Ok(mut writer) = self.writer.try_lock() else {
            return false;
        };
        let mut next = writer.clone();
        let Ok(wire) = next.transform(Bytes::copy_from_slice(data), false) else {
            return false;
        };
        if !self.inner.send_now(&wire) {
            return false;
        }
        *writer = next;
        true
    }

    async fn receive(&self) -> Result<Option<Bytes>> {
        let mut reader = self.reader.lock().await;
        self.inner
            .receive()
            .await?
            .map(|data| reader.transform(data, true))
            .transpose()
    }

    fn cancel(&self) {
        self.inner.cancel();
    }
}

pub(super) struct MorphCodec {
    packet: MorphPacket,
    prelude: NowhereMorphPrelude,
}

impl MorphCodec {
    pub fn new(config: &NowhereConfiguration) -> Self {
        Self {
            packet: MorphPacket::new(config),
            prelude: config.morph_prelude,
        }
    }
}

impl PacketCodec for MorphCodec {
    fn prelude(&self) -> Option<Bytes> {
        Some(Bytes::copy_from_slice(&prelude::<12>(self.prelude)))
    }

    fn seal(&self, packet: Bytes, sealed: &mut Vec<Bytes>) -> Result<()> {
        sealed.push(self.packet.seal(packet)?);
        Ok(())
    }

    fn open(&self, packet: Bytes) -> Result<Option<Bytes>> {
        self.packet.open(packet)
    }
}

pub(super) struct MorphPacket {
    send: [u8; 32],
    receive: [u8; 32],
    cipher: NowhereMorphCipher,
    grade: NowhereMorphGrade,
}

impl MorphPacket {
    pub fn new(config: &NowhereConfiguration) -> Self {
        Self {
            send: key(&config.key, b"udp c2s"),
            receive: key(&config.key, b"udp s2c"),
            cipher: config.cipher,
            grade: config.grade,
        }
    }

    fn apply(&self, data: &mut [u8], nonce: [u8; 12], opening: bool) -> Result<()> {
        let mask = Mask::new(
            self.cipher,
            if opening { self.receive } else { self.send },
            nonce,
            false,
        );
        if self.grade == NowhereMorphGrade::Full
            || data.len() <= 41
            || (!opening && data[0] & 0x80 != 0)
        {
            return mask.apply(data, 0);
        }
        mask.apply(&mut data[..25], 0)?;
        let tail = if opening && data[0] & 0x80 != 0 {
            25
        } else {
            data.len() - 16
        };
        mask.apply(&mut data[tail..], tail as u64)
    }

    pub fn seal(&self, data: Bytes) -> Result<Bytes> {
        let nonce = random::array();
        let mut buffer = BytesMut::with_capacity(data.len() + 12);
        buffer.extend_from_slice(&nonce);
        buffer.extend_from_slice(&data);
        self.apply(&mut buffer[12..], nonce, false)?;
        Ok(buffer.freeze())
    }

    pub fn open(&self, mut data: Bytes) -> Result<Option<Bytes>> {
        if data.len() <= 12 {
            return Ok(None);
        }
        let nonce = data.split_to(12).as_ref().try_into().unwrap();
        let mut buffer = BytesMut::from(data);
        self.apply(&mut buffer, nonce, true)?;
        Ok(Some(buffer.freeze()))
    }
}
