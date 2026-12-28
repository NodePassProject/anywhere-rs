use anywhere_core::Result;
use anywhere_core::networking::protocols::quic::{
    QuicConfig, QuicConnection, QuicStream, QuicTuning,
};
use anywhere_core::networking::transport::{DialResolution, Dialer};
use anywhere_test_support::testbed::{
    Command, Identity, Info, Quic, QuicCommand, QuicInfo, QuicListener, Service, Testbed,
};
use bytes::Bytes;

use super::{trusting, within};

const KIB: u64 = 1 << 10;

pub fn testbed() -> Option<&'static Service<Quic>> {
    Testbed::shared().map(|testbed| &testbed.quic)
}

pub fn config(testbed: &Service<Quic>, identity: Identity) -> QuicConfig {
    let mut tuning = QuicTuning::http3();
    tuning.parameters.initial_max_data = 128 * KIB;
    tuning.parameters.initial_max_stream_data_bidi_local = 64 * KIB;
    tuning.parameters.initial_max_stream_data_bidi_remote = 64 * KIB;
    tuning.parameters.initial_max_stream_data_uni = 64 * KIB;
    tuning.settings.max_connection_window = 512 * KIB;
    tuning.settings.max_stream_window = 256 * KIB;
    QuicConfig {
        tuning,
        ..QuicConfig::new(
            &testbed.certificate(identity).server_name,
            vec![testbed.protocol.clone()],
        )
    }
}

pub async fn connect_with(
    testbed: &Service<Quic>,
    listener: QuicListener,
    config: QuicConfig,
    dialer: &Dialer,
) -> Result<QuicConnection> {
    let host = testbed.address.to_string();
    let port = testbed.port(listener);
    within(QuicConnection::connect(
        dialer,
        &host,
        port,
        DialResolution::System,
        config,
    ))
    .await
}

pub async fn connect(testbed: &Service<Quic>, listener: QuicListener) -> QuicConnection {
    let dialer = trusting(testbed, Identity::P256);
    connect_with(testbed, listener, config(testbed, Identity::P256), &dialer)
        .await
        .expect("the testbed accepts the connection")
}

pub async fn read_to_end(stream: &QuicStream) -> Result<Vec<u8>> {
    let mut received = Vec::new();
    while let Some(data) = within(stream.receive()).await? {
        received.extend_from_slice(&data);
    }
    Ok(received)
}

pub async fn send(stream: &QuicStream, command: QuicCommand, body: &[u8], fin: bool) -> Result<()> {
    let message = [&command.line()[..], body].concat();
    within(stream.write(Bytes::from(message), fin)).await
}

pub async fn exchange(stream: &QuicStream, command: QuicCommand, body: &[u8]) -> Result<Vec<u8>> {
    send(stream, command, body, true).await?;
    read_to_end(stream).await
}

pub async fn request(
    connection: &QuicConnection,
    command: QuicCommand,
    body: &[u8],
) -> Result<Vec<u8>> {
    let stream = within(connection.open_bi()).await?;
    exchange(&stream, command, body).await
}

pub async fn info(connection: &QuicConnection) -> QuicInfo {
    let reply = request(connection, QuicCommand::Info, &[]).await;
    QuicInfo::parse(&reply.expect("the server answers info"))
}
