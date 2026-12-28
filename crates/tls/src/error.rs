use std::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsError {
    HandshakeFailed { detail: String },
    CertificateValidationFailed { detail: String },
    UnsupportedVersion,
    Alert { level: u8, code: u8 },
    UnexpectedAlert,
    HelloRetryRequest,
    Record(TlsRecordError),
    Ech(EchError),
    Reality(RealityError),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RealityError {
    InvalidPublicKey,
    AuthenticationFailed,
    DecryptionFailed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EchError {
    MalformedConfigList,
    MalformedConfig,
    MalformedInnerHello,
    NoCompatibleConfig,
    NoCompatibleCipherSuite,
    UnsupportedKem,
    UnsupportedKdf,
    UnsupportedAead,
    InvalidPublicKey,
    HpkeSetupFailed,
    SealFailed,
    Rejected { retry_config_list: Option<Vec<u8>> },
    Tls12Negotiated,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsRecordError {
    CiphertextTooShort,
    EmptyPlaintext,
    MissingContentType,
    InvalidPadding,
    EncryptionFailed,
    IvGenerationFailed,
    AuthenticationFailed,
    MacVerificationFailed,
    Malformed { detail: String },
    ConnectionUnavailable,
}

impl TlsError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::HandshakeFailed { detail } | Self::CertificateValidationFailed { detail } => {
                detail.clone()
            }
            Self::UnsupportedVersion => "unsupported protocol version".into(),
            Self::Alert { level, code } => format!(
                "peer sent {} {} ({code})",
                if *level == 2 { "fatal alert" } else { "alert" },
                Self::alert_name(*code)
            ),
            Self::UnexpectedAlert => "peer sent an alert that could not be read".into(),
            Self::HelloRetryRequest => "server requested hello retry".into(),
            Self::Record(failure) => failure.failure_description(),
            Self::Ech(failure) => failure.failure_description(),
            Self::Reality(failure) => failure.failure_description(),
        }
    }

    pub fn alert_name(code: u8) -> String {
        let name = match code {
            0 => "close_notify",
            10 => "unexpected_message",
            20 => "bad_record_mac",
            22 => "record_overflow",
            40 => "handshake_failure",
            42 => "bad_certificate",
            43 => "unsupported_certificate",
            44 => "certificate_revoked",
            45 => "certificate_expired",
            46 => "certificate_unknown",
            47 => "illegal_parameter",
            48 => "unknown_ca",
            49 => "access_denied",
            50 => "decode_error",
            51 => "decrypt_error",
            70 => "protocol_version",
            71 => "insufficient_security",
            80 => "internal_error",
            86 => "inappropriate_fallback",
            90 => "user_canceled",
            109 => "missing_extension",
            110 => "unsupported_extension",
            112 => "unrecognized_name",
            113 => "bad_certificate_status_response",
            115 => "unknown_psk_identity",
            116 => "certificate_required",
            120 => "no_application_protocol",
            other => return format!("alert_{other}"),
        };
        name.into()
    }
}

impl RealityError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::InvalidPublicKey => "invalid REALITY public key",
            Self::AuthenticationFailed => "REALITY authentication failed",
            Self::DecryptionFailed => "REALITY decryption failed",
        }
        .into()
    }
}

impl EchError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::MalformedConfigList => "ECH config list malformed".into(),
            Self::MalformedConfig => "ECH config malformed".into(),
            Self::MalformedInnerHello => "ECH inner hello malformed".into(),
            Self::NoCompatibleConfig => "no compatible ECH config".into(),
            Self::NoCompatibleCipherSuite => "no compatible ECH cipher suite".into(),
            Self::UnsupportedKem => "unsupported HPKE KEM".into(),
            Self::UnsupportedKdf => "unsupported HPKE KDF".into(),
            Self::UnsupportedAead => "unsupported HPKE AEAD".into(),
            Self::InvalidPublicKey => "invalid ECH public key".into(),
            Self::HpkeSetupFailed => "HPKE sender setup failed".into(),
            Self::SealFailed => "HPKE seal failed".into(),
            Self::Rejected { retry_config_list } => format!(
                "ECH rejected by server{}",
                if retry_config_list.is_some() {
                    " (retry configs provided)"
                } else {
                    ""
                }
            ),
            Self::Tls12Negotiated => "server negotiated TLS 1.2, so ECH did not apply".into(),
        }
    }
}

impl TlsRecordError {
    pub fn failure_description(&self) -> String {
        match self {
            Self::CiphertextTooShort => "record ciphertext too short".into(),
            Self::EmptyPlaintext => "decrypted record is empty".into(),
            Self::MissingContentType => "no content type in record".into(),
            Self::InvalidPadding => "invalid record padding".into(),
            Self::EncryptionFailed => "record encryption failed".into(),
            Self::IvGenerationFailed => "IV generation failed".into(),
            Self::AuthenticationFailed => "record authentication failed".into(),
            Self::MacVerificationFailed => "record MAC verification failed".into(),
            Self::Malformed { detail } => detail.clone(),
            Self::ConnectionUnavailable => "underlying connection is no longer available".into(),
        }
    }
}

impl fmt::Display for TlsError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.failure_description())
    }
}

impl std::error::Error for TlsError {}
