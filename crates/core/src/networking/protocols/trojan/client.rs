use std::borrow::Borrow;
use std::time::Duration;

use bytes::Bytes;

use super::configuration::TrojanConfiguration;
use super::connection::TrojanConnection;
use super::udp_connection::TrojanUdpConnection;
use crate::models::{ProxyConfiguration, TlsConfiguration};
use crate::networking::protocols::core::{
    AnyProxyConnection, TunneledTransport, retry_with_fast_stop,
};
use crate::networking::protocols::tls::TlsClient;
use crate::networking::transport::{AnyByteTransport, Dialer};
use crate::{AnywhereError, ProxyError, Result, Traced, Wire};

const MAX_RETRY_ATTEMPTS: u32 = 5;
const RETRY_BASE_DELAY: Duration = Duration::from_millis(200);

fn invalid_configuration(detail: &str) -> crate::Error {
    AnywhereError::Proxy(
        Wire::Trojan,
        ProxyError::InvalidConfiguration {
            detail: detail.into(),
        },
    )
    .into()
}

impl TrojanConfiguration {
    pub(in crate::networking::protocols) fn client_settings(
        &self,
    ) -> Result<(&str, &TlsConfiguration)> {
        if self.password.is_empty() {
            return Err(invalid_configuration("password not set"));
        }
        let tls = self
            .tls_configuration()
            .ok_or_else(|| invalid_configuration("TLS configuration missing"))?;
        Ok((&self.password, tls))
    }
}

#[derive(Clone, Debug)]
pub struct TrojanClient<C = ProxyConfiguration> {
    dialer: Dialer,
    configuration: C,
    tunnel: Option<AnyProxyConnection>,
}

impl<C: Borrow<ProxyConfiguration>> TrojanClient<C> {
    pub fn new(dialer: Dialer, configuration: C, tunnel: Option<AnyProxyConnection>) -> Self {
        Self {
            dialer,
            configuration,
            tunnel,
        }
    }

    pub async fn connect(
        &self,
        destination_host: &str,
        destination_port: u16,
        initial_data: Option<Bytes>,
    ) -> Result<AnyProxyConnection> {
        let (password, tls) = self.settings()?;
        let transport = self.connect_tls(tls).await?;
        let connection = AnyProxyConnection::new(TrojanConnection::new(
            transport,
            password,
            destination_host,
            destination_port,
        ));
        connection
            .with_opening_write(initial_data)
            .await
            .traced(Wire::Trojan, "request", None)
    }

    pub async fn connect_udp(
        &self,
        destination_host: &str,
        destination_port: u16,
    ) -> Result<AnyProxyConnection> {
        let (password, tls) = self.settings()?;
        let transport = self.connect_tls(tls).await?;
        Ok(AnyProxyConnection::new(TrojanUdpConnection::new(
            transport,
            password,
            destination_host,
            destination_port,
        )))
    }

    fn settings(&self) -> Result<(&str, &TlsConfiguration)> {
        self.configuration
            .borrow()
            .trojan()
            .ok_or_else(|| invalid_configuration("Trojan outbound expected"))?
            .client_settings()
    }

    async fn connect_tls(&self, tls: &TlsConfiguration) -> Result<AnyByteTransport> {
        let client = TlsClient::new(tls.clone(), self.dialer.clone());
        if let Some(tunnel) = &self.tunnel {
            let connection = client
                .handshake_to(TunneledTransport::new(tunnel.clone()), None)
                .await?;
            return Ok(AnyByteTransport::new(connection));
        }
        let configuration = self.configuration.borrow();
        let connection = retry_with_fast_stop(MAX_RETRY_ATTEMPTS, RETRY_BASE_DELAY, |_| {
            client.connect(
                configuration.connect_address(),
                configuration.server_port,
                configuration.dial_resolution(),
            )
        })
        .await?;
        Ok(AnyByteTransport::new(connection))
    }
}
