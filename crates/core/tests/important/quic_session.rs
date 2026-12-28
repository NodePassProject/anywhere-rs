use std::collections::HashSet;
use std::time::Duration;

use anywhere_core::{AnywhereError, QuicError};
use anywhere_test_support::testbed::{Identity, QuicCommand, QuicListener, Testbed};
use bytes::Bytes;

use crate::support::quic::{self, config, connect, connect_with, info, read_to_end, request, send};
use crate::support::{SEED, sink_report, trusting, within};

#[tokio::test]
async fn second_connection_resumes_the_session() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let dialer = trusting(testbed, Identity::P256);
    let config = config(testbed, Identity::P256);

    let first = connect_with(testbed, QuicListener::Plain, config.clone(), &dialer)
        .await
        .unwrap();
    assert!(!first.is_resumed());
    within(async {
        while first.session_tickets_received() == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    first.close();

    let second = connect_with(testbed, QuicListener::Plain, config, &dialer)
        .await
        .unwrap();
    assert!(second.is_resumed());
    assert_eq!(
        info(&second).await.server_name,
        testbed.certificate(Identity::P256).server_name
    );
    second.close();
}

#[tokio::test]
async fn key_update_keeps_both_directions_working() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let length = 1 << 16;
    let payload = Testbed::pattern(length, SEED);
    let connection = connect(testbed, QuicListener::Plain).await;

    assert!(
        request(&connection, QuicCommand::Rekey, &[])
            .await
            .unwrap()
            .is_empty()
    );

    let command = QuicCommand::Source { length, seed: SEED };
    assert!(request(&connection, command, &[]).await.unwrap() == payload);
    let report = request(&connection, QuicCommand::Sink, &payload)
        .await
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&report), sink_report(&payload));
    connection.close();
}

#[tokio::test]
async fn unidirectional_streams_carry_data_in_both_directions() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let payload = Testbed::pattern(1 << 16, SEED);
    let connection = connect(testbed, QuicListener::Plain).await;

    let outgoing = within(connection.open_uni()).await.unwrap();
    send(&outgoing, QuicCommand::Echo, &payload, true)
        .await
        .unwrap();
    let incoming = within(connection.accept_uni()).await.unwrap();

    assert!(read_to_end(&incoming).await.unwrap() == payload);
    connection.close();
}

#[tokio::test]
async fn datagrams_come_back_unchanged() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let sent: HashSet<Vec<u8>> = [1, 512, 1024]
        .map(|length| Testbed::pattern(length, SEED))
        .into();
    let mut config = config(testbed, Identity::P256);
    config.datagrams = true;
    let dialer = trusting(testbed, Identity::P256);
    let connection = connect_with(testbed, QuicListener::Plain, config, &dialer)
        .await
        .unwrap();

    let datagrams = sent.iter().cloned().map(Bytes::from).collect();
    within(connection.send_datagrams(datagrams)).await.unwrap();
    let mut received = HashSet::new();
    while received.len() < sent.len() {
        let datagram = within(connection.receive_datagram()).await.unwrap();
        received.insert(datagram.to_vec());
    }

    assert!(received == sent);
    connection.close();
}

#[tokio::test]
async fn reset_by_the_server_is_reported_with_its_code() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let code = 0x51;
    let connection = connect(testbed, QuicListener::Plain).await;
    let stream = within(connection.open_bi()).await.unwrap();
    send(&stream, QuicCommand::Reset { code }, &[], true)
        .await
        .unwrap();

    let error = read_to_end(&stream)
        .await
        .expect_err("the server resets the stream");

    assert_eq!(
        error.root(),
        &AnywhereError::Quic(QuicError::StreamReset {
            application_code: code
        })
    );
    connection.close();
}

#[tokio::test]
async fn stop_sending_fails_the_writer_with_the_code_of_the_server() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let code = 0x52;
    let connection = connect(testbed, QuicListener::Plain).await;
    let stream = within(connection.open_bi()).await.unwrap();
    send(&stream, QuicCommand::Stop { code }, &[], false)
        .await
        .unwrap();
    assert!(read_to_end(&stream).await.unwrap().is_empty());

    let error = within(stream.send(Bytes::from_static(b"late")))
        .await
        .expect_err("the server stopped the stream");

    assert_eq!(
        error.root(),
        &AnywhereError::Quic(QuicError::StreamClosedWithError {
            application_code: code
        })
    );
    connection.close();
}

#[tokio::test]
async fn close_by_the_server_is_reported() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    for (code, graceful) in [(0, true), (0x53, false)] {
        let connection = connect(testbed, QuicListener::Plain).await;
        let stream = within(connection.open_bi()).await.unwrap();
        let command = QuicCommand::Close {
            code,
            reason: "bye",
        };
        send(&stream, command, &[], false).await.unwrap();

        let error = within(connection.closed()).await;

        assert_eq!(
            error.root(),
            &AnywhereError::Quic(QuicError::Closed { graceful }),
            "code {code}"
        );
    }
}
