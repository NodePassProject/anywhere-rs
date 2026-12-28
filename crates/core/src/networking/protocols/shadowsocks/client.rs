use std::time::Duration;

use bytes::Bytes;

use super::configuration::ShadowsocksConfiguration;
use super::connection::open;
use crate::networking::protocols::core::{
    AnyProxyConnection, TunneledTransport, retry_with_fast_stop,
};
use crate::networking::transport::{ByteTransport, DialResolution, Dialer, TcpTransport};
use crate::{Result, Traced, Wire};

const MAX_RETRY_ATTEMPTS: u32 = 5;
const RETRY_BASE_DELAY: Duration = Duration::from_millis(200);

#[derive(Clone, Debug)]
pub struct ShadowsocksClient {
    dialer: Dialer,
    server_address: String,
    server_port: u16,
    resolution: DialResolution,
    configuration: ShadowsocksConfiguration,
    tunnel: Option<AnyProxyConnection>,
}

impl ShadowsocksClient {
    pub fn new(
        dialer: Dialer,
        server_address: impl Into<String>,
        server_port: u16,
        resolution: DialResolution,
        configuration: ShadowsocksConfiguration,
        tunnel: Option<AnyProxyConnection>,
    ) -> Self {
        Self {
            dialer,
            server_address: server_address.into(),
            server_port,
            resolution,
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
        if let Some(tunnel) = &self.tunnel {
            let transport = TunneledTransport::new(tunnel.clone());
            return self
                .open_over(transport, destination_host, destination_port, initial_data)
                .await;
        }

        self.configuration.validate()?;
        let transport = retry_with_fast_stop(MAX_RETRY_ATTEMPTS, RETRY_BASE_DELAY, |_| {
            TcpTransport::connect(
                &self.dialer,
                &self.server_address,
                self.server_port,
                self.resolution,
            )
        })
        .await?;
        self.open_over(transport, destination_host, destination_port, initial_data)
            .await
    }

    async fn open_over<T: ByteTransport<Error = crate::Error>>(
        &self,
        transport: T,
        destination_host: &str,
        destination_port: u16,
        initial_data: Option<Bytes>,
    ) -> Result<AnyProxyConnection> {
        let connection = open(
            transport,
            &self.configuration,
            destination_host,
            destination_port,
        )?;
        connection.with_opening_write(initial_data).await.traced(
            Wire::Shadowsocks,
            "request",
            Some(format!("{}:{}", self.server_address, self.server_port)),
        )
    }
}
