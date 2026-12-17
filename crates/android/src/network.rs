use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, BorrowedFd};
use std::sync::Arc;

use anywhere_core::networking::dns::{query_server, query_server_ech};
use anywhere_core::networking::transport::{BoxFuture, DialResolution, Dialer, Platform};
use anywhere_core::{AnywhereError, DnsError};
use tokio::runtime::{Handle, RuntimeFlavor};
use tokio::sync::Semaphore;
use tokio::task::block_in_place;

use crate::AndroidError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum Resolution {
    System,
    Proxies,
    LocalRequests,
}

impl From<DialResolution> for Resolution {
    fn from(value: DialResolution) -> Self {
        match value {
            DialResolution::System => Self::System,
            DialResolution::Proxies => Self::Proxies,
            DialResolution::LocalRequests => Self::LocalRequests,
        }
    }
}

#[uniffi::export(foreign)]
pub trait AndroidNetwork: Send + Sync {
    fn protect_socket(&self, socket_fd: i32) -> Result<bool, AndroidError>;
    fn resolve(&self, host: String, purpose: Resolution) -> Result<Vec<String>, AndroidError>;
    fn trust_chain(
        &self,
        server_name: String,
        chain_der: Vec<Vec<u8>>,
    ) -> Result<bool, AndroidError>;
    fn ech_config_list(&self, server_name: String) -> Result<Option<Vec<u8>>, AndroidError>;
    fn dns_servers(&self) -> Result<Vec<String>, AndroidError>;
}

#[derive(Clone)]
pub(crate) struct AndroidPlatform {
    network: Arc<dyn AndroidNetwork>,
    slots: Arc<Semaphore>,
}

impl AndroidPlatform {
    pub(crate) fn new(network: Arc<dyn AndroidNetwork>) -> Self {
        Self {
            network,
            slots: Arc::new(Semaphore::new(16)),
        }
    }

    async fn lookup<T: Send + 'static>(
        &self,
        callback: impl FnOnce(&dyn AndroidNetwork) -> Result<T, AndroidError> + Send + 'static,
    ) -> Result<T, AndroidError> {
        let permit =
            self.slots
                .clone()
                .acquire_owned()
                .await
                .map_err(|_| AndroidError::Callback {
                    reason: "resolver closed".into(),
                })?;
        let network = self.network.clone();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            callback(network.as_ref())
        })
        .await
        .map_err(|_| AndroidError::Callback {
            reason: "resolver unavailable".into(),
        })?
    }
}

impl AndroidPlatform {
    async fn dns_servers(&self) -> Vec<SocketAddr> {
        let servers = self
            .lookup(|network| network.dns_servers())
            .await
            .unwrap_or_default();
        servers
            .iter()
            .filter_map(|server| {
                server
                    .parse::<SocketAddr>()
                    .or_else(|_| server.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53)))
                    .ok()
            })
            .collect()
    }

    async fn resolve_with(
        &self,
        host: &str,
        servers: &[SocketAddr],
    ) -> anywhere_core::Result<Vec<IpAddr>> {
        let dialer = Dialer::new(self.clone());
        let mut last = None;
        for &server in servers {
            match query_server(&dialer, host, server).await {
                Ok(addresses) if !addresses.is_empty() => return Ok(addresses),
                Ok(_) => {}
                Err(error) => last = Some(error),
            }
        }
        Err(last.unwrap_or_else(|| {
            AnywhereError::Dns(DnsError::NoAddresses { host: host.into() }).into()
        }))
    }
}

fn off_worker<T>(callback: impl FnOnce() -> T) -> T {
    match Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == RuntimeFlavor::MultiThread => {
            block_in_place(callback)
        }
        _ => callback(),
    }
}

impl Platform for AndroidPlatform {
    fn protect(&self, socket: BorrowedFd<'_>) -> io::Result<()> {
        let socket_fd = socket.as_raw_fd();
        if matches!(
            off_worker(|| self.network.protect_socket(socket_fd)),
            Ok(true)
        ) {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "VpnService.protect failed",
            ))
        }
    }

    fn resolve<'a>(
        &'a self,
        host: &'a str,
        resolution: DialResolution,
    ) -> BoxFuture<'a, anywhere_core::Result<Vec<IpAddr>>> {
        Box::pin(async move {
            let servers = self.dns_servers().await;
            if !servers.is_empty() {
                return self.resolve_with(host, &servers).await;
            }
            let name = host.to_owned();
            let addresses = self
                .lookup(move |network| network.resolve(name, resolution.into()))
                .await
                .map_err(|error| {
                    AnywhereError::Dns(DnsError::ResolutionFailed {
                        host: Some(host.to_owned()),
                        detail: Some(error.to_string()),
                    })
                })?;
            if addresses.is_empty() {
                return Err(AnywhereError::Dns(DnsError::NoAddresses { host: host.into() }).into());
            }
            addresses
                .into_iter()
                .map(|address| {
                    address
                        .parse::<IpAddr>()
                        .map_err(|_| AnywhereError::Dns(DnsError::MalformedResponse).into())
                })
                .collect()
        })
    }

    fn verify_certificate_chain(&self, chain: &[Vec<u8>], server_name: &str) -> Result<(), String> {
        if chain.is_empty() {
            return Err("missing server certificate".into());
        }
        match off_worker(|| self.network.trust_chain(server_name.into(), chain.to_vec())) {
            Ok(true) => Ok(()),
            Ok(false) => Err("Android trust manager rejected the certificate chain".into()),
            Err(error) => Err(error.to_string()),
        }
    }

    fn ech_config_list<'a>(&'a self, server_name: &'a str) -> BoxFuture<'a, Option<Vec<u8>>> {
        Box::pin(async move {
            let servers = self.dns_servers().await;
            if !servers.is_empty() {
                let dialer = Dialer::new(self.clone());
                for server in servers {
                    if let Some(list) = query_server_ech(&dialer, server_name, server).await {
                        return Some(list).filter(|bytes| !bytes.is_empty());
                    }
                }
                return None;
            }
            let name = server_name.to_owned();
            self.lookup(move |network| network.ech_config_list(name))
                .await
                .ok()
                .flatten()
                .filter(|bytes| !bytes.is_empty())
        })
    }
}
