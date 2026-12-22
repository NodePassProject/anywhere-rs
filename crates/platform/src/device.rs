use std::collections::VecDeque;
use std::io;
use std::os::fd::OwnedFd;

use anywhere_core::networking::transport::note_backlog;
use anywhere_core::utilities::log_buffer::{LogEntry, LogLevel};
use anywhere_core::utilities::log_scope::LogScope;
use anywhere_engine::{OutboundPacket, Tunnel};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::{read, write};
use tokio::io::unix::{AsyncFd, AsyncFdReadyGuard};

use super::{BATCH, Format};

const MAX_PACKET: usize = u16::MAX as usize + 40;
const BACKLOG_BYTES: usize = 64 * 1024;

impl Format {
    fn prefix(self) -> usize {
        match self {
            Self::Raw => 0,
            #[cfg(target_os = "linux")]
            Self::Virtio => super::virtio::HEADER_LEN,
        }
    }

    fn accepts(self, frame: &[u8]) -> bool {
        match self {
            Self::Raw => !frame.is_empty(),
            #[cfg(target_os = "linux")]
            Self::Virtio => super::virtio::is_supported(frame),
        }
    }
}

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
    pub(super) format: Format,
}

impl Ingress {
    pub(super) fn new(format: Format) -> Self {
        let size = match format {
            Format::Raw => MAX_PACKET + (BATCH - 1) * 2048,
            #[cfg(target_os = "linux")]
            Format::Virtio => 2 * (MAX_PACKET + format.prefix()),
        };
        Self {
            format,
            buffer: vec![0; size].into_boxed_slice(),
        }
    }

    pub(super) fn read_batch(
        &mut self,
        mut guard: AsyncFdReadyGuard<'_, OwnedFd>,
        tunnel: &Tunnel,
    ) -> io::Result<()> {
        let prefix = self.format.prefix();
        let max_read = MAX_PACKET + prefix;
        let mut ends = [0; BATCH + 1];
        let mut count = 0;
        let mut rejected = false;
        for _ in 0..BATCH {
            let offset = ends[count];
            if offset + max_read > self.buffer.len() {
                break;
            }
            let result = guard.try_io(|fd| {
                read(fd.get_ref(), &mut self.buffer[offset..offset + max_read]).map_err(Into::into)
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
                    if !self.format.accepts(&self.buffer[offset..offset + len]) {
                        rejected = true;
                        continue;
                    }
                    count += 1;
                    ends[count] = offset + len;
                }
            }
        }
        if rejected {
            tunnel.logs().append(LogEntry::new(
                LogLevel::Warning,
                LogScope::TUN,
                "Unsupported virtio frame",
            ));
        }
        if count == BATCH || ends[count] >= BACKLOG_BYTES {
            note_backlog();
        }
        if count != 0 {
            tunnel.input_batch(
                ends[..=count]
                    .windows(2)
                    .map(|pair| &self.buffer[pair[0] + prefix..pair[1]]),
            );
        }
        Ok(())
    }
}

pub(super) fn write_batch(
    mut guard: AsyncFdReadyGuard<'_, OwnedFd>,
    pending: &mut VecDeque<OutboundPacket>,
    format: Format,
) -> io::Result<()> {
    match format {
        Format::Raw => {}
        #[cfg(target_os = "linux")]
        Format::Virtio => return write_virtio(guard, pending),
    }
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

#[cfg(target_os = "linux")]
fn write_virtio(
    mut guard: AsyncFdReadyGuard<'_, OwnedFd>,
    pending: &mut VecDeque<OutboundPacket>,
) -> io::Result<()> {
    while !pending.is_empty() {
        match guard.try_io(|fd| super::virtio::write(fd.get_ref(), pending)) {
            Err(_) => break,
            Ok(Err(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
            Ok(Err(e)) => return Err(e),
            Ok(Ok(1)) => {
                pending.pop_front();
            }
            Ok(Ok(count)) => {
                pending.drain(..count);
            }
        }
    }
    Ok(())
}
