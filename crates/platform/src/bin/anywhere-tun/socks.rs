use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::Duration;

use anywhere_core::networking::protocols::core::socks_address::{
    self, ATYP_DOMAIN, ATYP_IPV4, ATYP_IPV6,
};
use anywhere_platform::TunDevice;
use rustix::net::sockopt::set_socket_keepalive;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use super::datagrams::Datagrams;
use super::unix::accept;

const VERSION: u8 = 5;
const NO_AUTHENTICATION: u8 = 0;
const NO_ACCEPTABLE_METHOD: u8 = 0xFF;
const CONNECT: u8 = 1;
const UDP_ASSOCIATE: u8 = 3;
const SUCCEEDED: u8 = 0;
const GENERAL_FAILURE: u8 = 1;
const HOST_UNREACHABLE: u8 = 4;
const COMMAND_NOT_SUPPORTED: u8 = 7;
const ADDRESS_NOT_SUPPORTED: u8 = 8;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) async fn serve(listener: TcpListener, device: TunDevice, datagrams: Arc<Datagrams>) {
    loop {
        let (stream, _) = accept(&listener).await;
        tokio::spawn(handle(stream, device.clone(), datagrams.clone()));
    }
}

async fn handle(
    mut stream: TcpStream,
    device: TunDevice,
    datagrams: Arc<Datagrams>,
) -> io::Result<()> {
    let Some((command, host, port)) = timeout(HANDSHAKE_TIMEOUT, handshake(&mut stream)).await??
    else {
        return Ok(());
    };
    match command {
        CONNECT => {
            let Some(ip) = host.resolve(&device) else {
                return reply(&mut stream, HOST_UNREACHABLE, None).await;
            };
            reply(&mut stream, SUCCEEDED, None).await?;
            device.accept(stream, SocketAddr::new(ip, port)).await
        }
        UDP_ASSOCIATE => associate(stream, &device, &datagrams).await,
        _ => reply(&mut stream, COMMAND_NOT_SUPPORTED, None).await,
    }
}

enum Host {
    Address(IpAddr),
    Domain(String),
}

impl Host {
    fn parse(kind: u8, bytes: &[u8]) -> Option<Self> {
        Some(Self::Address(match kind {
            ATYP_IPV4 => <[u8; 4]>::try_from(bytes).ok()?.into(),
            ATYP_IPV6 => IpAddr::from(<[u8; 16]>::try_from(bytes).ok()?).to_canonical(),
            _ => {
                let domain = std::str::from_utf8(bytes).ok()?;
                match domain.parse() {
                    Ok(address) => address,
                    Err(_) => return Some(Self::Domain(domain.to_owned())),
                }
            }
        }))
    }

    fn resolve(&self, device: &TunDevice) -> Option<IpAddr> {
        match self {
            Self::Address(address) => Some(*address),
            Self::Domain(domain) => device.synthetic_pool()?.allocate(domain).map(IpAddr::from),
        }
    }
}

async fn handshake(stream: &mut TcpStream) -> io::Result<Option<(u8, Host, u16)>> {
    let mut buffer = [0; 255];
    if stream.read_u8().await? != VERSION {
        return Ok(None);
    }
    let methods = usize::from(stream.read_u8().await?);
    stream.read_exact(&mut buffer[..methods]).await?;
    if !buffer[..methods].contains(&NO_AUTHENTICATION) {
        stream.write_all(&[VERSION, NO_ACCEPTABLE_METHOD]).await?;
        return Ok(None);
    }
    stream.write_all(&[VERSION, NO_AUTHENTICATION]).await?;
    let mut request = [0; 4];
    stream.read_exact(&mut request).await?;
    let [VERSION, command, _, kind] = request else {
        return Ok(None);
    };
    let len = match kind {
        ATYP_IPV4 => 4,
        ATYP_IPV6 => 16,
        ATYP_DOMAIN => usize::from(stream.read_u8().await?),
        _ => {
            reply(stream, ADDRESS_NOT_SUPPORTED, None).await?;
            return Ok(None);
        }
    };
    stream.read_exact(&mut buffer[..len]).await?;
    let port = stream.read_u16().await?;
    let Some(host) = Host::parse(kind, &buffer[..len]) else {
        reply(stream, ADDRESS_NOT_SUPPORTED, None).await?;
        return Ok(None);
    };
    Ok(Some((command, host, port)))
}

async fn reply(stream: &mut TcpStream, code: u8, bound: Option<SocketAddr>) -> io::Result<()> {
    let bound = bound.unwrap_or_else(|| SocketAddr::from(([0; 4], 0)));
    let mut message = vec![VERSION, code, 0];
    message
        .extend(socks_address::encode(&bound.ip().to_string(), bound.port()).unwrap_or_default());
    stream.write_all(&message).await
}

pub(super) struct Association {
    socket: UdpSocket,
    client: OnceLock<SocketAddr>,
    domains: Mutex<HashMap<IpAddr, String>>,
}

impl Association {
    pub fn send(&self, payload: &[u8], source: SocketAddr) -> io::Result<()> {
        let Some(client) = self.client.get() else {
            return Ok(());
        };
        let domain = self
            .domains
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&source.ip())
            .cloned();
        let host = domain.unwrap_or_else(|| source.ip().to_string());
        let mut message = vec![0; 3];
        message.extend(socks_address::encode(&host, source.port()).unwrap_or_default());
        message.extend_from_slice(payload);
        self.socket.try_send_to(&message, *client).map(|_| ())
    }

    async fn forward(
        &self,
        peer: IpAddr,
        id: u32,
        device: &TunDevice,
        datagrams: &Datagrams,
    ) -> io::Result<()> {
        let mut buffer = vec![0; usize::from(u16::MAX)];
        loop {
            let (len, source) = self.socket.recv_from(&mut buffer).await?;
            if source.ip() != peer {
                continue;
            }
            let Some((host, destination_port, payload)) = parse(&buffer[..len]) else {
                continue;
            };
            let Some(address) = host.resolve(device) else {
                continue;
            };
            if *self.client.get_or_init(|| source) != source {
                continue;
            }
            if let Host::Domain(domain) = host {
                self.domains
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .insert(address, domain);
            }
            datagrams.push_associated(payload, id, SocketAddr::new(address, destination_port));
        }
    }
}

fn parse(message: &[u8]) -> Option<(Host, u16, &[u8])> {
    let [_, _, 0, kind, rest @ ..] = message else {
        return None;
    };
    let (len, rest) = match *kind {
        ATYP_IPV4 => (4, rest),
        ATYP_IPV6 => (16, rest),
        ATYP_DOMAIN => {
            let (len, rest) = rest.split_first()?;
            (usize::from(*len), rest)
        }
        _ => return None,
    };
    let (host, rest) = rest.split_at_checked(len)?;
    let (port, payload) = rest.split_first_chunk()?;
    Some((
        Host::parse(*kind, host)?,
        u16::from_be_bytes(*port),
        payload,
    ))
}

async fn associate(
    mut stream: TcpStream,
    device: &TunDevice,
    datagrams: &Datagrams,
) -> io::Result<()> {
    let peer = stream.peer_addr()?.ip();
    let Ok(socket) = UdpSocket::bind((stream.local_addr()?.ip(), 0)).await else {
        return reply(&mut stream, GENERAL_FAILURE, None).await;
    };
    set_socket_keepalive(&stream, true)?;
    let mut bound = socket.local_addr()?;
    bound.set_ip(bound.ip().to_canonical());
    reply(&mut stream, SUCCEEDED, Some(bound)).await?;
    let association = Arc::new(Association {
        socket,
        client: OnceLock::new(),
        domains: Mutex::default(),
    });
    let id = datagrams.open(association.clone());
    let result = tokio::select! {
        result = association.forward(peer, id, device, datagrams) => result,
        result = stream.read_u8() => result.map(|_| ()),
    };
    datagrams.close_association(id);
    result
}
