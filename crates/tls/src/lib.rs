mod client;
pub mod client_hello_builder;
pub mod client_hello_retry;
mod configuration;
mod customization;
pub mod ech;
mod environment;
mod error;
pub mod key_derivation;
pub mod key_share;
mod record_connection;
mod tls12_handshake;
mod tls12_key_derivation;
mod tls12_record;

pub use client::TlsClient;
pub use configuration::{TlsConfiguration, TlsFingerprint, TlsVersion};
pub use customization::{TlsAuthentication, TlsCustomization};
pub use environment::TlsEnvironment;
pub use error::{EchError, RealityError, TlsError, TlsRecordError};
pub use key_derivation::Tls13CipherSuite;
pub use record_connection::TlsRecordConnection;

pub type Result<T, E = TlsError> = std::result::Result<T, E>;

pub trait Transport: anywhere_base::ByteTransport<Error: From<TlsError>> {}

impl<T: anywhere_base::ByteTransport<Error: From<TlsError>>> Transport for T {}
