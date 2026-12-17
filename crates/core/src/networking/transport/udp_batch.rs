use std::cell::RefCell;
use std::io;

use bytes::Bytes;
use tokio::net::UdpSocket;

use super::udp_transport::UdpDiagnostics;

pub(super) const LIMIT: usize = 32;
const DATAGRAM: usize = 65535;

thread_local! {
    static SCRATCH: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

pub(super) fn receive(
    socket: &UdpSocket,
    limit: usize,
    output: &mut Vec<Bytes>,
    diagnostics: &mut UdpDiagnostics,
) -> io::Result<()> {
    let limit = limit.clamp(1, LIMIT);
    let before = output.len();
    let result = SCRATCH.with_borrow_mut(|scratch| {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        if limit > 1 && diagnostics.receive_batch_error.is_none() {
            let length = limit * DATAGRAM;
            if scratch.len() < length {
                scratch.resize(length, 0);
            }
            match native::receive(socket, &mut scratch[..length], output) {
                Ok(()) => {
                    diagnostics.recvmmsg_calls += 1;
                    return Ok(());
                }
                Err(error) if native::unsupported(&error) => {
                    diagnostics.receive_batch_error = error.raw_os_error();
                }
                Err(error) => return Err(error),
            }
        }
        if scratch.len() < DATAGRAM {
            scratch.resize(DATAGRAM, 0);
        }
        for index in 0..limit {
            match socket.try_recv(&mut scratch[..DATAGRAM]) {
                Ok(n) => output.push(Bytes::copy_from_slice(&scratch[..n])),
                Err(err) if index > 0 && err.kind() == io::ErrorKind::WouldBlock => break,
                Err(err) => return Err(err),
            }
        }
        Ok(())
    });
    diagnostics.received_datagrams += (output.len() - before) as u64;
    if limit > 1 && output.len() - before >= limit {
        super::note_backlog();
    }
    result
}

pub(super) fn send(
    socket: &UdpSocket,
    datagrams: &[Bytes],
    diagnostics: &mut UdpDiagnostics,
) -> io::Result<usize> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if datagrams.len() > 1 && diagnostics.send_batch_error.is_none() {
        match native::send(socket, &datagrams[..datagrams.len().min(LIMIT)]) {
            Ok(n) => {
                diagnostics.sendmmsg_calls += 1;
                diagnostics.sent_datagrams += n as u64;
                return Ok(n);
            }
            Err(error) if native::unsupported(&error) => {
                diagnostics.send_batch_error = error.raw_os_error();
            }
            Err(error) => return Err(error),
        }
    }
    socket.try_send(&datagrams[0])?;
    diagnostics.sent_datagrams += 1;
    Ok(1)
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod native {
    use std::io::{IoSlice, IoSliceMut};
    use std::os::fd::AsRawFd;

    use nix::errno::Errno;
    use nix::sys::socket::{MsgFlags, MultiHeaders, recvmmsg, sendmmsg};
    use tokio::io::Interest;

    use super::*;

    thread_local! {
        static SEND: RefCell<MultiHeaders<()>> = RefCell::new(MultiHeaders::preallocate(LIMIT, None));
        static RECV: RefCell<MultiHeaders<()>> = RefCell::new(MultiHeaders::preallocate(LIMIT, None));
    }

    pub fn unsupported(error: &io::Error) -> bool {
        error.raw_os_error().is_some_and(|code| {
            matches!(
                Errno::from_raw(code),
                Errno::ENOSYS | Errno::EOPNOTSUPP | Errno::EPERM | Errno::EACCES | Errno::EINVAL
            )
        })
    }

    pub fn send(socket: &UdpSocket, datagrams: &[Bytes]) -> io::Result<usize> {
        socket.try_io(Interest::WRITABLE, || {
            SEND.with_borrow_mut(|headers| {
                let mut iov = [[IoSlice::new(&[])]; LIMIT];
                for (slot, packet) in iov.iter_mut().zip(datagrams) {
                    slot[0] = IoSlice::new(packet);
                }
                let sent = sendmmsg(
                    socket.as_raw_fd(),
                    headers,
                    &iov[..datagrams.len()],
                    [None; LIMIT],
                    [],
                    MsgFlags::MSG_DONTWAIT,
                )?;
                match sent.count() {
                    0 => Err(io::ErrorKind::WouldBlock.into()),
                    count => Ok(count),
                }
            })
        })
    }

    pub fn receive(
        socket: &UdpSocket,
        scratch: &mut [u8],
        output: &mut Vec<Bytes>,
    ) -> io::Result<()> {
        socket.try_io(Interest::READABLE, || {
            RECV.with_borrow_mut(|headers| {
                let slots = scratch.as_chunks_mut::<DATAGRAM>().0;
                let count = slots.len();
                let mut iov = std::array::from_fn::<_, LIMIT, _>(|_| [IoSliceMut::new(&mut [])]);
                for (entry, slot) in iov.iter_mut().zip(slots) {
                    entry[0] = IoSliceMut::new(slot);
                }
                let received = recvmmsg(
                    socket.as_raw_fd(),
                    headers,
                    &mut iov[..count],
                    MsgFlags::MSG_DONTWAIT,
                    None,
                )?;
                let before = output.len();
                for message in received {
                    if message.flags.contains(MsgFlags::MSG_TRUNC) {
                        return Err(io::ErrorKind::InvalidData.into());
                    }
                    output.push(Bytes::copy_from_slice(
                        message.iovs().next().unwrap_or_default(),
                    ));
                }
                if output.len() == before {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Ok(())
            })
        })
    }
}
