use anywhere_base::ByteTransport;
use anywhere_test_support::testbed::{Command, Identity, Testbed, TlsCommand, TlsListener};
use anywhere_tls::{TlsError, TlsVersion};
use bytes::Bytes;

use crate::support::{self, Failure, configuration, connect, receive, within};

const ALERT_LEVEL_FATAL: u8 = 2;
const ALERT_NO_APPLICATION_PROTOCOL: u8 = 120;

#[tokio::test]
async fn server_below_the_minimum_version_is_refused() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    let mut configuration = configuration(testbed, Identity::P256);
    configuration.min_version = Some(TlsVersion::Tls13);

    let error = connect(testbed, TlsListener::Tls12, configuration)
        .await
        .expect_err("TLS 1.2 is below the minimum");

    assert!(
        matches!(error, Failure::Tls(TlsError::HandshakeFailed { .. })),
        "{error:?}"
    );
}

#[tokio::test]
async fn refusal_is_reported_with_the_alert_of_the_server() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    let mut configuration = configuration(testbed, Identity::P256);
    configuration.alpn = Some(vec!["h2".to_owned()]);

    let error = connect(testbed, TlsListener::Plain, configuration)
        .await
        .expect_err("the testbed speaks only its own protocol");

    assert!(
        matches!(
            error,
            Failure::Tls(TlsError::Alert {
                level: ALERT_LEVEL_FATAL,
                code: ALERT_NO_APPLICATION_PROTOCOL,
            })
        ),
        "{error:?}"
    );
}

#[tokio::test]
async fn key_update_keeps_both_directions_working() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    let first = Testbed::pattern(1 << 10, 1);
    let second = Testbed::pattern(1 << 10, 2);
    let connection = connect(
        testbed,
        TlsListener::Tls13,
        configuration(testbed, Identity::P256),
    )
    .await
    .unwrap();

    let message = [&TlsCommand::Rekey.line()[..], &first].concat();
    within(connection.send(Bytes::from(message))).await.unwrap();
    assert!(receive(&connection, first.len()).await.unwrap() == first);

    within(connection.send(Bytes::from(second.clone())))
        .await
        .unwrap();
    assert!(receive(&connection, second.len()).await.unwrap() == second);
    connection.cancel();
}
