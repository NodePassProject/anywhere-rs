use bytes::Bytes;

use crate::models::ProxyEndpointCommand;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ProxyRequest<'a> {
    Tcp {
        host: &'a str,
        port: u16,
        initial_data: Option<Bytes>,
    },
    Udp {
        host: &'a str,
        port: u16,
    },
}

impl<'a> ProxyRequest<'a> {
    pub fn tcp(host: &'a str, port: u16, initial_data: Option<Bytes>) -> Self {
        Self::Tcp {
            host,
            port,
            initial_data,
        }
    }

    pub const fn udp(host: &'a str, port: u16) -> Self {
        Self::Udp { host, port }
    }

    pub const fn command(&self) -> ProxyEndpointCommand {
        match self {
            Self::Tcp { .. } => ProxyEndpointCommand::Tcp,
            Self::Udp { .. } => ProxyEndpointCommand::Udp,
        }
    }

    pub const fn destination(&self) -> (&'a str, u16) {
        match *self {
            Self::Tcp { host, port, .. } | Self::Udp { host, port } => (host, port),
        }
    }
}
