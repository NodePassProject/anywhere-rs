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
    if datagrams.len() > 1 && diagnostics.gso_error.is_none() && native::gso_available() {
        let group = gso_group(&datagrams[..datagrams.len().min(LIMIT)]);
        if group > 1 {
            match native::send_gso(socket, &datagrams[..group]) {
                Ok(n) => {
                    diagnostics.gso_calls += 1;
                    diagnostics.sent_datagrams += n as u64;
                    return Ok(n);
                }
                Err(error) if native::gso_unsupported(&error) => {
                    diagnostics.gso_error = error.raw_os_error();
                }
                Err(error) if exceeds_mtu(&error) => return Ok(group),
                Err(error) => return Err(error),
            }
        }
    }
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
            Err(error) if exceeds_mtu(&error) => return Ok(1),
            Err(error) => return Err(error),
        }
    }
    match socket.try_send(&datagrams[0]) {
        Ok(_) => diagnostics.sent_datagrams += 1,
        Err(error) if exceeds_mtu(&error) => {}
        Err(error) => return Err(error),
    }
    Ok(1)
}

fn exceeds_mtu(error: &io::Error) -> bool {
    rustix::io::Errno::from_io_error(error) == Some(rustix::io::Errno::MSGSIZE)
}

/// How many leading datagrams the kernel can send as one segmentation offload (GSO) buffer:
/// equal sizes, with at most one shorter datagram at the end, within the 64 KiB UDP limit.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn gso_group(datagrams: &[Bytes]) -> usize {
    const GSO_BYTES: usize = 65000;
    const GSO_SEGMENTS: usize = 64;
    let Some(size) = datagrams.first().map(Bytes::len).filter(|size| *size > 0) else {
        return 0;
    };
    let mut total = 0;
    let mut count = 0;
    for datagram in datagrams.iter().take(GSO_SEGMENTS) {
        let len = datagram.len();
        if len > size || len == 0 || total + len > GSO_BYTES {
            break;
        }
        total += len;
        count += 1;
        if len < size {
            break;
        }
    }
    count
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod native {
    use std::io::{IoSlice, IoSliceMut};
    use std::net::{Ipv4Addr, UdpSocket as StdUdpSocket};
    use std::os::fd::AsRawFd;
    use std::sync::LazyLock;

    use nix::errno::Errno;
    use nix::sys::socket::{
        ControlMessage, MsgFlags, MultiHeaders, recvmmsg, sendmmsg, sendmsg, setsockopt, sockopt,
    };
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

    /// Whether the kernel takes UDP_SEGMENT (Linux 4.18 and later). An older kernel ignores the
    /// control message and would send the whole buffer as one datagram, so ask once on a
    /// throwaway socket.
    pub fn gso_available() -> bool {
        static AVAILABLE: LazyLock<bool> = LazyLock::new(|| {
            StdUdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .is_ok_and(|socket| setsockopt(&socket, sockopt::UdpGsoSegment, &1200).is_ok())
        });
        *AVAILABLE
    }

    pub fn gso_unsupported(error: &io::Error) -> bool {
        error.raw_os_error().is_some_and(|code| {
            matches!(
                Errno::from_raw(code),
                Errno::EIO
                    | Errno::EINVAL
                    | Errno::ENOPROTOOPT
                    | Errno::EOPNOTSUPP
                    | Errno::ENOSYS
                    | Errno::EPERM
                    | Errno::EACCES
            )
        })
    }

    pub fn send_gso(socket: &UdpSocket, datagrams: &[Bytes]) -> io::Result<usize> {
        let size = u16::try_from(datagrams[0].len()).map_err(|_| io::Error::from(Errno::EINVAL))?;
        socket.try_io(Interest::WRITABLE, || {
            let mut iov = [IoSlice::new(&[]); LIMIT];
            for (slot, packet) in iov.iter_mut().zip(datagrams) {
                *slot = IoSlice::new(packet);
            }
            let control = [ControlMessage::UdpGsoSegments(&size)];
            sendmsg::<()>(
                socket.as_raw_fd(),
                &iov[..datagrams.len()],
                &control,
                MsgFlags::MSG_DONTWAIT,
                None,
            )?;
            Ok(datagrams.len())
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
