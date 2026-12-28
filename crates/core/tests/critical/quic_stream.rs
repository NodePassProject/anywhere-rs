use anywhere_test_support::testbed::{QuicCommand, QuicListener, Testbed};
use tokio::task::JoinSet;

use crate::support::quic::{self, connect, exchange, request};
use crate::support::{SEED, sink_report, within};

const BULK_LEN: usize = 1 << 20;

#[tokio::test]
async fn download_arrives_intact() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    for listener in [QuicListener::Plain, QuicListener::Lossy] {
        let connection = connect(testbed, listener).await;
        let command = QuicCommand::Source {
            length: BULK_LEN,
            seed: SEED,
        };
        let received = request(&connection, command, &[]).await.unwrap();

        assert!(
            received == Testbed::pattern(BULK_LEN, SEED),
            "{listener:?}: {} bytes arrived",
            received.len()
        );
        connection.close();
    }
}

#[tokio::test]
async fn upload_arrives_intact() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let payload = Testbed::pattern(BULK_LEN, SEED);
    for listener in [
        QuicListener::Plain,
        QuicListener::Lossy,
        QuicListener::Narrow,
    ] {
        let connection = connect(testbed, listener).await;
        let report = request(&connection, QuicCommand::Sink, &payload)
            .await
            .unwrap();

        assert_eq!(
            String::from_utf8_lossy(&report),
            sink_report(&payload),
            "{listener:?}"
        );
        connection.close();
    }
}

#[tokio::test]
async fn concurrent_streams_keep_their_data_apart() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let length = 1 << 17;
    let connection = connect(testbed, QuicListener::Plain).await;

    let mut streams = JoinSet::new();
    for seed in 1..=8 {
        let connection = connection.clone();
        streams.spawn(async move {
            let command = QuicCommand::Source { length, seed };
            (seed, request(&connection, command, &[]).await)
        });
    }
    while let Some(stream) = streams.join_next().await {
        let (seed, received) = stream.unwrap();
        assert!(
            received.unwrap() == Testbed::pattern(length, seed),
            "stream of seed {seed}"
        );
    }
    connection.close();
}

#[tokio::test]
async fn stream_beyond_the_limit_of_the_server_opens_once_another_closes() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let payload = Testbed::pattern(1 << 10, SEED);
    let connection = connect(testbed, QuicListener::Narrow).await;

    let first = within(connection.open_bi()).await.unwrap();
    let _second = within(connection.open_bi()).await.unwrap();
    assert_eq!(connection.available_bidi_streams(), 0);
    let third = tokio::spawn({
        let connection = connection.clone();
        async move { connection.open_bi().await }
    });

    assert!(exchange(&first, QuicCommand::Echo, &payload).await.unwrap() == payload);

    let third = within(third).await.unwrap().unwrap();
    assert!(exchange(&third, QuicCommand::Echo, &payload).await.unwrap() == payload);
    connection.close();
}
