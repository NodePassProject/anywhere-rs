use std::collections::HashMap;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, PoisonError};

use anywhere_platform::TunDevice;
use nix::ifaddrs::getifaddrs;
use nix::libc;
use nix::sys::socket::{
    ControlMessageOwned, MsgFlags, SockaddrStorage, recvmsg, setsockopt, sockopt,
};
use socket2::{Domain, Socket, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, UdpSocket};

use super::datagrams::Datagrams;
use super::unix::accept;

const BACKLOG: i32 = 1024;
const REPLY_SOCKETS: usize = 256;

fn transparent(address: SocketAddr, kind: Type) -> io::Result<Socket> {
    let socket = Socket::new(Domain::for_address(address), kind, None)?;
    socket.set_nonblocking(true)?;
    socket.set_reuse_address(true)?;
    if address.is_ipv6() {
        socket.set_only_v6(!address.ip().is_unspecified())?;
        socket.set_ip_transparent_v6(true)?;
    } else {
        socket.set_ip_transparent_v4(true)?;
    }
    socket.bind(&address.into())?;
    Ok(socket)
}

#[derive(Default)]
pub(super) struct Replies(Mutex<HashMap<SocketAddr, Socket>>);

impl Replies {
    pub fn send(&self, payload: &[u8], source: SocketAddr, client: SocketAddr) -> io::Result<()> {
        let mut sockets = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        if !sockets.contains_key(&source) {
            if sockets.len() == REPLY_SOCKETS {
                sockets.clear();
            }
            sockets.insert(source, transparent(source, Type::DGRAM)?);
        }
        sockets[&source].send_to(payload, &client.into())?;
        Ok(())
    }
}

pub(super) fn listen(
    address: SocketAddr,
    device: TunDevice,
    datagrams: Arc<Datagrams>,
) -> io::Result<()> {
    let tcp = transparent(address, Type::STREAM)?;
    tcp.listen(BACKLOG)?;
    let tcp = TcpListener::from_std(tcp.into())?;
    let address = tcp.local_addr()?;
    let udp = transparent(address, Type::DGRAM)?;
    if address.is_ipv4() || address.ip().is_unspecified() {
        setsockopt(&udp, sockopt::Ipv4OrigDstAddr, &true)?;
    }
    if address.is_ipv6() {
        setsockopt(&udp, sockopt::Ipv6OrigDstAddr, &true)?;
    }
    let udp = UdpSocket::from_std(udp.into())?;
    tokio::spawn(accept_streams(tcp, address.port(), device));
    tokio::spawn(receive_datagrams(udp, address.port(), datagrams));
    Ok(())
}

async fn accept_streams(listener: TcpListener, port: u16, device: TunDevice) {
    loop {
        let (stream, _) = accept(&listener).await;
        if let Ok(destination) = stream.local_addr().map(canonical)
            && !reaches_listener(destination, port)
        {
            let _ = device.accept(stream, destination).await;
        }
    }
}

async fn receive_datagrams(socket: UdpSocket, port: u16, datagrams: Arc<Datagrams>) {
    let mut buffer = vec![0; usize::from(u16::MAX)];
    let mut control = nix::cmsg_space!(libc::sockaddr_in, libc::sockaddr_in6);
    loop {
        let received = socket
            .async_io(Interest::READABLE, || {
                receive(&socket, &mut buffer, &mut control)
            })
            .await;
        if let Ok(Some((len, source, destination))) = received
            && !reaches_listener(destination, port)
        {
            datagrams.push(&buffer[..len], source, destination);
        }
    }
}

fn receive(
    socket: &UdpSocket,
    buffer: &mut [u8],
    control: &mut [u8],
) -> io::Result<Option<(usize, SocketAddr, SocketAddr)>> {
    let mut slices = [IoSliceMut::new(buffer)];
    let message = recvmsg::<SockaddrStorage>(
        socket.as_raw_fd(),
        &mut slices,
        Some(control),
        MsgFlags::empty(),
    )?;
    let source = message.address.and_then(|address| {
        let v4 = address.as_sockaddr_in().copied().map(SocketAddr::from);
        v4.or_else(|| address.as_sockaddr_in6().copied().map(SocketAddr::from))
    });
    let destination = message.cmsgs()?.find_map(|message| match message {
        ControlMessageOwned::Ipv4OrigDstAddr(address) => Some(SocketAddr::from((
            Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes()),
            u16::from_be(address.sin_port),
        ))),
        ControlMessageOwned::Ipv6OrigDstAddr(address) => Some(SocketAddr::from((
            Ipv6Addr::from(address.sin6_addr.s6_addr),
            u16::from_be(address.sin6_port),
        ))),
        _ => None,
    });
    Ok(source
        .zip(destination)
        .map(|(source, destination)| (message.bytes, canonical(source), canonical(destination))))
}

fn canonical(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    address
}

fn reaches_listener(destination: SocketAddr, port: u16) -> bool {
    destination.port() == port
        && (destination.ip().is_loopback()
            || getifaddrs().is_ok_and(|mut interfaces| {
                interfaces.any(|interface| {
                    interface.address.is_some_and(|address| {
                        let v4 = address.as_sockaddr_in().copied().map(SocketAddr::from);
                        v4.or_else(|| address.as_sockaddr_in6().copied().map(SocketAddr::from))
                            .is_some_and(|address| address.ip() == destination.ip())
                    })
                })
            }))
}
