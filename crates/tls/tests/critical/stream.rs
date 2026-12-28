use std::sync::atomic::Ordering;

use anywhere_base::ByteTransport;
use anywhere_test_support::testbed::{Command, Identity, Testbed, TlsCommand, TlsListener};
use anywhere_tls::{TlsError, TlsRecordError, TlsVersion};
use bytes::Bytes;

use crate::support::{
    self, Corrupting, Failure, SEED, configuration, connect, dial, handshake, receive, request,
    sink_report, trusting, within,
};

const BULK_LEN: usize = 1 << 20;
const VERSIONS: [TlsListener; 2] = [TlsListener::Tls13, TlsListener::Tls12];

#[tokio::test]
async fn download_arrives_intact() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    for listener in VERSIONS {
        let connection = connect(testbed, listener, configuration(testbed, Identity::P256))
            .await
            .unwrap();
        let command = TlsCommand::Source {
            length: BULK_LEN,
            seed: SEED,
        };
        let received = request(&connection, command, &[]).await.unwrap();

        assert!(
            received == Testbed::pattern(BULK_LEN, SEED),
            "{listener:?}: {} bytes arrived",
            received.len()
        );
    }
}

#[tokio::test]
async fn upload_arrives_intact() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    let payload = Testbed::pattern(BULK_LEN, SEED);
    for listener in VERSIONS {
        let connection = connect(testbed, listener, configuration(testbed, Identity::P256))
            .await
            .unwrap();
        let command = TlsCommand::Sink {
            length: payload.len(),
        };
        let report = request(&connection, command, &payload).await.unwrap();

        assert_eq!(
            String::from_utf8_lossy(&report),
            sink_report(&payload),
            "{listener:?}"
        );
    }
}

#[tokio::test]
async fn split_records_and_segments_are_reassembled() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    let length = 1 << 16;
    for listener in [TlsListener::Fragmented, TlsListener::Choppy] {
        for version in [TlsVersion::Tls13, TlsVersion::Tls12] {
            let case = format!("{listener:?} on {version:?}");
            let mut configuration = configuration(testbed, Identity::P256);
            configuration.max_version = Some(version);
            let connection = connect(testbed, listener, configuration)
                .await
                .unwrap_or_else(|error| panic!("{case}: {error:?}"));
            assert_eq!(connection.version(), version, "{case}");
            let command = TlsCommand::Source { length, seed: SEED };
            let received = request(&connection, command, &[]).await.unwrap();

            assert!(
                received == Testbed::pattern(length, SEED),
                "{case}: {} bytes arrived",
                received.len()
            );
        }
    }
}

#[tokio::test]
async fn corrupted_record_is_rejected() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    let payload = Testbed::pattern(1 << 10, SEED);
    for listener in VERSIONS {
        let (transport, corrupt_next) = Corrupting::new(dial(testbed, listener).await);
        let connection = handshake(
            transport,
            configuration(testbed, Identity::P256),
            trusting(testbed, Identity::P256),
        )
        .await
        .unwrap();

        corrupt_next.store(true, Ordering::SeqCst);
        let message = [&TlsCommand::Echo.line()[..], &payload].concat();
        within(connection.send(Bytes::from(message))).await.unwrap();
        let error = receive(&connection, payload.len())
            .await
            .expect_err("a corrupted record is not delivered");
        connection.cancel();

        assert!(
            matches!(
                error,
                Failure::Tls(TlsError::Record(TlsRecordError::AuthenticationFailed))
            ),
            "{listener:?}: {error:?}"
        );
    }
}
