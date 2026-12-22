use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use anywhere_engine::OutboundPacket;
use anywhere_platform::PacketPort;
use tokio::sync::mpsc;

use super::socks::Association;
#[cfg(target_os = "linux")]
use super::tproxy::Replies;

const ASSOCIATED_V4: u32 = 0xF000_0000;
const ASSOCIATED_V6: u128 = 0x2001_0DB8 << 96;
const ASSOCIATED_PORT: u16 = 1;
const MAX_ASSOCIATION: u32 = 0x0FFF_FFFE;
const QUEUED_PACKETS: usize = 1024;
const UDP: u8 = 17;
const UDP_HEADER_LEN: usize = 8;

type Associations = HashMap<u32, Arc<Association>>;

pub(super) struct Datagrams {
    sender: mpsc::Sender<Option<OutboundPacket>>,
    receiver: Mutex<mpsc::Receiver<Option<OutboundPacket>>>,
    associations: Mutex<Associations>,
    next_association: AtomicU32,
    #[cfg(target_os = "linux")]
    replies: Replies,
}

impl Datagrams {
    pub fn new() -> Self {
        let (sender, receiver) = mpsc::channel(QUEUED_PACKETS);
        Self {
            sender,
            receiver: Mutex::new(receiver),
            associations: Mutex::default(),
            next_association: AtomicU32::default(),
            #[cfg(target_os = "linux")]
            replies: Replies::default(),
        }
    }

    fn associations(&self) -> MutexGuard<'_, Associations> {
        self.associations
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub fn open(&self, association: Arc<Association>) -> u32 {
        let id = self.next_association.fetch_add(1, Relaxed) % MAX_ASSOCIATION;
        self.associations().insert(id, association);
        id
    }

    pub fn close_association(&self, id: u32) {
        self.associations().remove(&id);
    }

    pub fn push(&self, payload: &[u8], source: SocketAddr, destination: SocketAddr) {
        if let Some(packet) = OutboundPacket::datagram(payload, source, destination) {
            let _ = self.sender.try_send(Some(packet));
        }
    }

    pub fn push_associated(&self, payload: &[u8], id: u32, destination: SocketAddr) {
        let source: IpAddr = match destination {
            SocketAddr::V4(_) => Ipv4Addr::from(ASSOCIATED_V4 | id).into(),
            SocketAddr::V6(_) => Ipv6Addr::from(ASSOCIATED_V6 | u128::from(id)).into(),
        };
        self.push(
            payload,
            SocketAddr::new(source, ASSOCIATED_PORT),
            destination,
        );
    }

    fn deliver(
        &self,
        payload: &[u8],
        source: SocketAddr,
        destination: SocketAddr,
    ) -> io::Result<()> {
        let id = match destination.ip() {
            IpAddr::V4(ip) => u32::from(ip).checked_sub(ASSOCIATED_V4),
            IpAddr::V6(ip) => (u128::from(ip) ^ ASSOCIATED_V6).try_into().ok(),
        };
        if let Some(id) = id {
            let association = self.associations().get(&id).cloned();
            return association.map_or(Ok(()), |association| association.send(payload, source));
        }
        #[cfg(target_os = "linux")]
        self.replies.send(payload, source, destination)?;
        Ok(())
    }
}

impl PacketPort for Datagrams {
    fn receive(&self, limit: usize, packet: &mut dyn FnMut(&[u8])) -> io::Result<usize> {
        let mut receiver = self.receiver.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = receiver.blocking_recv();
        let mut count = 0;
        while let Some(Some(bytes)) = next {
            packet(&bytes);
            count += 1;
            if count == limit {
                break;
            }
            next = receiver.try_recv().ok();
        }
        Ok(count)
    }

    fn try_send(&self, packet: &[u8]) -> io::Result<()> {
        let Some((payload, source, destination)) = parse(packet) else {
            return Ok(());
        };
        match self.deliver(payload, source, destination) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            _ => Ok(()),
        }
    }

    fn close(&self) {
        let _ = self.sender.try_send(None);
    }
}

fn parse(packet: &[u8]) -> Option<(&[u8], SocketAddr, SocketAddr)> {
    let (source, destination, datagram): (IpAddr, IpAddr, _) = match packet.first()? >> 4 {
        4 if packet.get(9) == Some(&UDP) => (
            packet.get(12..)?.first_chunk::<4>().copied()?.into(),
            packet.get(16..)?.first_chunk::<4>().copied()?.into(),
            packet.get(20..)?,
        ),
        6 if packet.get(6) == Some(&UDP) => (
            packet.get(8..)?.first_chunk::<16>().copied()?.into(),
            packet.get(24..)?.first_chunk::<16>().copied()?.into(),
            packet.get(40..)?,
        ),
        _ => return None,
    };
    let (header, payload) = datagram.split_at_checked(UDP_HEADER_LEN)?;
    Some((
        payload,
        SocketAddr::new(source, u16::from_be_bytes([header[0], header[1]])),
        SocketAddr::new(destination, u16::from_be_bytes([header[2], header[3]])),
    ))
}
