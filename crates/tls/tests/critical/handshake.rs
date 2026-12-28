use anywhere_test_support::testbed::{Identity, TlsHandshake, TlsListener};
use anywhere_tls::{TlsError, TlsFingerprint, TlsVersion};

use crate::support::{
    self, Failure, REJECTION, Trust, configuration, connect, dial, handshake, info, trusting,
};

const GROUP_SECP384R1: u16 = 0x0018;
const GROUP_X25519: u16 = 0x001D;
const GROUP_X25519_MLKEM768: u16 = 0x11EC;
const TLS_AES_256_GCM_SHA384: u16 = 0x1302;
const TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384: u16 = 0xC02C;

const VERSIONS: [(TlsListener, TlsVersion); 2] = [
    (TlsListener::Tls13, TlsVersion::Tls13),
    (TlsListener::Tls12, TlsVersion::Tls12),
];

fn name(version: TlsVersion) -> &'static str {
    match version {
        TlsVersion::Tls13 => "1.3",
        TlsVersion::Tls12 => "1.2",
    }
}

fn served(fingerprint: TlsFingerprint, version: TlsVersion) -> bool {
    match fingerprint {
        TlsFingerprint::Random | TlsFingerprint::Browser360 => false,
        TlsFingerprint::Android11 => version == TlsVersion::Tls12,
        _ => true,
    }
}

fn group(fingerprint: TlsFingerprint, version: TlsVersion) -> u16 {
    let hybrid = matches!(
        fingerprint,
        TlsFingerprint::Chrome155
            | TlsFingerprint::Chrome133
            | TlsFingerprint::Firefox148
            | TlsFingerprint::Safari26
    );
    if hybrid && version == TlsVersion::Tls13 {
        GROUP_X25519_MLKEM768
    } else {
        GROUP_X25519
    }
}

#[tokio::test]
async fn every_fingerprint_completes_the_handshake() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    for fingerprint in TlsFingerprint::ALL {
        for (listener, version) in VERSIONS {
            if !served(fingerprint, version) {
                continue;
            }
            let case = format!("{} on TLS {}", fingerprint.raw(), name(version));
            let mut configuration = configuration(testbed, Identity::P256);
            configuration.fingerprint = fingerprint;
            let connection = connect(testbed, listener, configuration)
                .await
                .unwrap_or_else(|error| panic!("{case}: {error:?}"));
            let negotiated = connection.negotiated_alpn().map(str::to_owned);
            assert_eq!(connection.version(), version, "{case}");

            let info = info(&connection).await;
            assert_eq!(info.version, name(version), "{case}");
            assert_eq!(info.group, group(fingerprint, version), "{case}");
            assert_eq!(info.handshake, TlsHandshake::Full, "{case}");
            assert_eq!(info.protocol, negotiated, "{case}");
            assert_eq!(
                info.server_name,
                testbed.certificate(Identity::P256).server_name,
                "{case}"
            );
        }
    }
}

#[tokio::test]
async fn hello_retry_request_is_answered() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    for fingerprint in TlsFingerprint::ALL {
        if !served(fingerprint, TlsVersion::Tls13) {
            continue;
        }
        let case = fingerprint.raw();
        let mut configuration = configuration(testbed, Identity::P256);
        configuration.fingerprint = fingerprint;
        let connection = connect(testbed, TlsListener::Retry, configuration)
            .await
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        let negotiated = connection.negotiated_alpn().map(str::to_owned);

        let info = info(&connection).await;
        assert_eq!(info.handshake, TlsHandshake::Retried, "{case}");
        assert_eq!(info.group, GROUP_SECP384R1, "{case}");
        assert_eq!(info.protocol, negotiated, "{case}");
    }
}

#[tokio::test]
async fn server_without_hybrid_key_exchange_and_with_its_own_cipher_suite_order_is_supported() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    for (version, cipher_suite) in [
        (TlsVersion::Tls13, TLS_AES_256_GCM_SHA384),
        (TlsVersion::Tls12, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384),
    ] {
        let case = name(version);
        let mut configuration = configuration(testbed, Identity::P256);
        configuration.max_version = Some(version);
        let connection = connect(testbed, TlsListener::Classic, configuration)
            .await
            .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        assert_eq!(connection.version(), version, "{case}");

        let info = info(&connection).await;
        assert_eq!(info.version, case);
        assert_eq!(info.group, GROUP_X25519, "{case}");
        assert_eq!(info.cipher_suite, cipher_suite, "{case}");
        assert_eq!(info.handshake, TlsHandshake::Full, "{case}");
    }
}

#[tokio::test]
async fn rsa_certificate_is_accepted() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    for (listener, version) in VERSIONS {
        let case = name(version);
        let transport = dial(testbed, listener).await;
        let connection = handshake(
            transport,
            configuration(testbed, Identity::Rsa),
            trusting(testbed, Identity::Rsa),
        )
        .await
        .unwrap_or_else(|error| panic!("{case}: {error:?}"));

        let info = info(&connection).await;
        assert_eq!(
            info.server_name,
            testbed.certificate(Identity::Rsa).server_name,
            "{case}"
        );
    }
}

#[tokio::test]
async fn rejected_certificate_fails_the_handshake() {
    let Some(testbed) = support::testbed() else {
        return;
    };
    for (listener, version) in VERSIONS {
        let transport = dial(testbed, listener).await;
        let error = handshake(
            transport,
            configuration(testbed, Identity::P256),
            Trust::Nothing,
        )
        .await
        .expect_err("the test rejects the certificate");

        assert!(
            matches!(
                &error,
                Failure::Tls(TlsError::CertificateValidationFailed { detail }) if detail == REJECTION
            ),
            "TLS {}: {error:?}",
            name(version)
        );
    }
}
