use std::future::Future;

use anywhere_tls::{TlsConfiguration, TlsEnvironment};

use super::TlsRecordConnection;
use crate::networking::transport::{ByteTransport, DialResolution, Dialer, TcpTransport};
use crate::{Error, LogScope, Result, Traced};

impl TlsEnvironment for Dialer {
    fn allows_insecure(&self) -> bool {
        self.certificate_policy().allow_insecure()
    }

    fn verify_certificate_chain(
        &self,
        chain: &[Vec<u8>],
        server_name: &str,
    ) -> std::result::Result<(), String> {
        Dialer::verify_certificate_chain(self, chain, server_name)
    }

    fn ech_config_list(&self, server_name: &str) -> impl Future<Output = Option<Vec<u8>>> + Send {
        Dialer::ech_config_list(self, server_name)
    }
}

#[derive(Clone, Debug)]
pub struct TlsClient {
    client: anywhere_tls::TlsClient<Dialer>,
    server_name: String,
    dialer: Dialer,
}

impl TlsClient {
    pub fn new(configuration: TlsConfiguration, dialer: Dialer) -> Self {
        Self {
            server_name: configuration.server_name.clone(),
            client: anywhere_tls::TlsClient::new(configuration, dialer.clone()),
            dialer,
        }
    }

    pub async fn connect(
        &self,
        host: &str,
        port: u16,
        resolution: DialResolution,
    ) -> Result<TlsRecordConnection<TcpTransport>> {
        let endpoint = Some(format!("{host}:{port}"));
        let transport = TcpTransport::connect(&self.dialer, host, port, resolution)
            .await
            .traced(LogScope::TLS, "handshake", endpoint.clone())?;
        self.handshake_to(transport, endpoint).await
    }

    pub async fn handshake<T: ByteTransport<Error = Error>>(
        &self,
        transport: T,
    ) -> Result<TlsRecordConnection<T>> {
        self.handshake_to(transport, Some(self.server_name.clone()))
            .await
    }

    pub(in crate::networking::protocols) async fn handshake_to<T: ByteTransport<Error = Error>>(
        &self,
        transport: T,
        endpoint: Option<String>,
    ) -> Result<TlsRecordConnection<T>> {
        self.client
            .handshake(transport)
            .await
            .traced(LogScope::TLS, "handshake", endpoint)
    }
}
