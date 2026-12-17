use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;

use anywhere_core::networking::transport::note_backlog;
use anywhere_engine::{OutboundPacket, Tunnel};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{read, write};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

pub(super) const BATCH: usize = 32;
const MAX_PACKET: usize = u16::MAX as usize + 40;
const BUFFER_SIZE: usize = MAX_PACKET + (BATCH - 1) * 2048;

#[allow(
    deprecated,
    reason = "The driver owns a single stable OwnedFd for the entire registration"
)]
pub(super) fn register(fd: OwnedFd) -> io::Result<AsyncFd<OwnedFd>> {
    let flags = fcntl_getfl(&fd)?;
    if !flags.contains(OFlags::RDWR) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "TUN descriptor must be read/write",
        ));
    }
    if !flags.contains(OFlags::NONBLOCK) {
        fcntl_setfl(&fd, flags | OFlags::NONBLOCK)?;
    }
    AsyncFd::new(fd)
}

pub(super) struct Ingress {
    buffer: Box<[u8]>,
}

impl Ingress {
    pub(super) fn new() -> Self {
        Self {
            buffer: vec![0; BUFFER_SIZE].into_boxed_slice(),
        }
    }

    pub(super) fn read_batch(
        &mut self,
        mut guard: AsyncFdReadyGuard<'_, OwnedFd>,
        tunnel: &Tunnel,
    ) -> io::Result<()> {
        let mut ends = [0; BATCH + 1];
        let mut count = 0;
        while count < BATCH && ends[count] + MAX_PACKET <= self.buffer.len() {
            let offset = ends[count];
            let result = guard.try_io(|fd| {
                read(fd.get_ref(), &mut self.buffer[offset..offset + MAX_PACKET])
                    .map_err(Into::into)
            });
            match result {
                Err(_) => break,
                Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Ok(Err(e)) => return Err(e),
                Ok(Ok(0)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "TUN descriptor closed",
                    ));
                }
                Ok(Ok(len)) => {
                    count += 1;
                    ends[count] = offset + len;
                }
            }
        }
        if count == BATCH {
            note_backlog();
        }
        if count != 0 {
            tunnel.input_batch(
                ends[..=count]
                    .windows(2)
                    .map(|pair| &self.buffer[pair[0]..pair[1]]),
            );
        }
        Ok(())
    }
}

pub(super) fn write_batch(
    mut guard: AsyncFdReadyGuard<'_, OwnedFd>,
    pending: &mut VecDeque<OutboundPacket>,
) -> io::Result<()> {
    while let Some(packet) = pending.front() {
        match guard.try_io(|fd| write(fd.get_ref(), packet.as_bytes()).map_err(Into::into)) {
            Err(_) => break,
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(e),
            Ok(Ok(len)) if len != packet.len() => {
                return Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "partial TUN packet write",
                ));
            }
            Ok(Ok(_)) => {
                pending.pop_front();
            }
        }
    }
    Ok(())
}
