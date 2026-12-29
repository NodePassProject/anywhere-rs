#![allow(dead_code)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anywhere_base::{ByteTransport, hex};
use anywhere_crypto::digest::{HashAlgorithm, digest};
use anywhere_test_support::testbed::{
    Command, Identity, Info, Service, Testbed, Tls, TlsCommand, TlsInfo, TlsListener,
};
use anywhere_tls::{
    TlsClient, TlsConfiguration, TlsEnvironment, TlsError, TlsFingerprint, TlsRecordConnection,
    Transport,
};
use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::{Mutex, Notify};

const LIMIT: Duration = Duration::from_secs(30);
const CHUNK_LEN: usize = 16 * 1024;

pub const SEED: u64 = 0x414E_5957_4845_5245;
pub const REJECTION: &str = "rejected by the test";

pub type Connection = TlsRecordConnection<Loopback>;

pub async fn within<T>(work: impl Future<Output = T>) -> T {
    tokio::time::timeout(LIMIT, work)
        .await
        .expect("the testbed answers in time")
}

pub fn sink_report(payload: &[u8]) -> String {
    let digest = digest(HashAlgorithm::Sha256, &[payload]);
    format!("{} {}\n", payload.len(), hex::encode(&digest))
}

pub fn testbed() -> Option<&'static Service<Tls>> {
    Testbed::shared().map(|testbed| &testbed.tls)
}

#[derive(Debug)]
pub enum Failure {
    Tls(TlsError),
    Transport(std::io::Error),
}

impl From<TlsError> for Failure {
    fn from(failure: TlsError) -> Self {
        Self::Tls(failure)
    }
}

impl From<std::io::Error> for Failure {
    fn from(failure: std::io::Error) -> Self {
        Self::Transport(failure)
    }
}

#[derive(Debug)]
pub struct Loopback {
    reader: Mutex<OwnedReadHalf>,
    writer: Mutex<OwnedWriteHalf>,
    cancelled: Notify,
}

impl ByteTransport for Loopback {
    type Error = Failure;

    async fn send(&self, data: Bytes) -> Result<(), Failure> {
        Ok(self.writer.lock().await.write_all(&data).await?)
    }

    async fn receive(&self) -> Result<Option<Bytes>, Failure> {
        let mut reader = self.reader.lock().await;
        let mut buffer = vec![0; CHUNK_LEN];
        let length = tokio::select! {
            () = self.cancelled.notified() => 0,
            length = reader.read(&mut buffer) => length?,
        };
        buffer.truncate(length);
        Ok((length > 0).then(|| Bytes::from(buffer)))
    }

    fn cancel(&self) {
        self.cancelled.notify_waiters();
    }
}

#[derive(Clone, Debug)]
pub enum Trust {
    Certificate(Vec<u8>),
    Nothing,
}

impl TlsEnvironment for Trust {
    fn allows_insecure(&self) -> bool {
        false
    }

    fn verify_certificate_chain(&self, chain: &[Vec<u8>], _: &str) -> Result<(), String> {
        match self {
            Self::Certificate(trusted) if chain.first() == Some(trusted) => Ok(()),
            _ => Err(REJECTION.into()),
        }
    }

    async fn ech_config_list(&self, _: &str) -> Option<Vec<u8>> {
        None
    }
}

pub fn trusting(testbed: &Service<Tls>, identity: Identity) -> Trust {
    Trust::Certificate(testbed.certificate(identity).der.clone())
}

pub fn configuration(testbed: &Service<Tls>, identity: Identity) -> TlsConfiguration {
    TlsConfiguration {
        alpn: Some(vec![testbed.protocol.clone()]),
        ..TlsConfiguration::new(
            &testbed.certificate(identity).server_name,
            TlsFingerprint::DEFAULT,
        )
    }
}

pub async fn dial(testbed: &Service<Tls>, listener: TlsListener) -> Loopback {
    let stream = within(TcpStream::connect(testbed.endpoint(listener)))
        .await
        .expect("the listener accepts the connection");
    stream.set_nodelay(true).expect("a TCP socket");
    let (reader, writer) = stream.into_split();
    Loopback {
        reader: Mutex::new(reader),
        writer: Mutex::new(writer),
        cancelled: Notify::new(),
    }
}

pub async fn handshake<T: Transport>(
    transport: T,
    configuration: TlsConfiguration,
    trust: Trust,
) -> Result<TlsRecordConnection<T>, T::Error> {
    within(TlsClient::new(configuration, trust).handshake(transport)).await
}

pub async fn connect(
    testbed: &Service<Tls>,
    listener: TlsListener,
    configuration: TlsConfiguration,
) -> Result<Connection, Failure> {
    let transport = dial(testbed, listener).await;
    handshake(transport, configuration, trusting(testbed, Identity::P256)).await
}

pub async fn receive<T: Transport>(
    connection: &TlsRecordConnection<T>,
    count: usize,
) -> Result<Vec<u8>, T::Error> {
    let mut received = Vec::new();
    while received.len() < count {
        match within(connection.receive()).await? {
            Some(data) => received.extend_from_slice(&data),
            None => break,
        }
    }
    Ok(received)
}

pub async fn request<T: Transport>(
    connection: &TlsRecordConnection<T>,
    command: TlsCommand,
    body: &[u8],
) -> Result<Vec<u8>, T::Error> {
    let message = [&command.line()[..], body].concat();
    within(connection.send(Bytes::from(message))).await?;
    let reply = receive(connection, usize::MAX).await;
    connection.cancel();
    reply
}

pub async fn info<T: Transport<Error: std::fmt::Debug>>(
    connection: &TlsRecordConnection<T>,
) -> TlsInfo {
    let reply = request(connection, TlsCommand::Info, &[]).await;
    TlsInfo::parse(&reply.expect("the server answers info"))
}

#[derive(Debug)]
pub struct Corrupting<T> {
    transport: T,
    armed: Arc<AtomicBool>,
}

impl<T> Corrupting<T> {
    pub fn new(transport: T) -> (Self, Arc<AtomicBool>) {
        let armed = Arc::new(AtomicBool::new(false));
        let corrupting = Self {
            transport,
            armed: armed.clone(),
        };
        (corrupting, armed)
    }
}

impl<T: ByteTransport> ByteTransport for Corrupting<T> {
    type Error = T::Error;

    async fn send(&self, data: Bytes) -> Result<(), T::Error> {
        self.transport.send(data).await
    }

    async fn receive(&self) -> Result<Option<Bytes>, T::Error> {
        let Some(data) = self.transport.receive().await? else {
            return Ok(None);
        };
        if data.is_empty() || !self.armed.swap(false, Ordering::SeqCst) {
            return Ok(Some(data));
        }
        let mut corrupted = data.to_vec();
        *corrupted.last_mut().expect("a byte to corrupt") ^= 0x01;
        Ok(Some(Bytes::from(corrupted)))
    }

    fn cancel(&self) {
        self.transport.cancel();
    }
}
