use anywhere_core::{AnywhereError, TlsError};
use anywhere_test_support::testbed::{Identity, QuicListener};

use crate::support::quic::{self, config, connect, connect_with, info};
use crate::support::trusting;

#[tokio::test]
async fn server_sees_the_session_the_client_asked_for() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    for listener in [QuicListener::Plain, QuicListener::Retry] {
        let connection = connect(testbed, listener).await;
        let info = info(&connection).await;

        assert_eq!(
            info.server_name,
            testbed.certificate(Identity::P256).server_name,
            "{listener:?}"
        );
        assert_eq!(info.protocol.as_deref(), Some(testbed.protocol.as_str()));
        assert_eq!(
            connection.negotiated_alpn(),
            Some(testbed.protocol.as_str())
        );
        assert_eq!(info.validated, listener == QuicListener::Retry);
        connection.close();
    }
}

#[tokio::test]
async fn untrusted_certificate_fails_the_handshake() {
    let Some(testbed) = quic::testbed() else {
        return;
    };
    let dialer = trusting(testbed, Identity::P256);

    let error = connect_with(
        testbed,
        QuicListener::Plain,
        config(testbed, Identity::Rsa),
        &dialer,
    )
    .await
    .expect_err("the RSA certificate of the testbed is not trusted");

    assert!(
        matches!(
            error.root(),
            AnywhereError::Tls(TlsError::CertificateValidationFailed { .. })
        ),
        "{error}"
    );
}
