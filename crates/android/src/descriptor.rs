use std::io::{self, IoSliceMut};
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::net::{UnixListener, UnixStream};

use anywhere_core::utilities::uuid::Uuid;
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};

use crate::AndroidError;

#[uniffi::export(foreign)]
pub trait TunProvider: Send + Sync {
    fn transfer_tun(&self, socket_name: String) -> Result<(), AndroidError>;
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn listen(name: &str) -> io::Result<UnixListener> {
    use rustix::net::{
        AddressFamily, SocketAddrUnix, SocketFlags, SocketType, bind, listen, socket_with,
    };
    let fd = socket_with(
        AddressFamily::UNIX,
        SocketType::STREAM,
        SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
        None,
    )?;
    bind(&fd, &SocketAddrUnix::new_abstract_name(name.as_bytes())?)?;
    listen(&fd, 1)?;
    Ok(UnixListener::from(fd))
}

#[cfg(not(any(target_os = "android", target_os = "linux")))]
fn listen(path: &str) -> io::Result<UnixListener> {
    let listener = UnixListener::bind(path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

pub(crate) fn receive(provider: &dyn TunProvider) -> Result<OwnedFd, AndroidError> {
    let name = format!("aw-{}", Uuid::random().lowercase_string());
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let name = std::env::temp_dir()
        .join(&name[..20])
        .to_string_lossy()
        .into_owned();
    let listener = listen(&name)?;
    let result = provider.transfer_tun(name.clone());
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    let _ = std::fs::remove_file(&name);
    result?;
    let (stream, _) = listener.accept()?;
    Ok(receive_fd(&stream)?)
}

fn receive_fd(stream: &UnixStream) -> io::Result<OwnedFd> {
    let flags = RecvFlags::DONTWAIT;
    #[cfg(any(target_os = "android", target_os = "linux"))]
    let flags = {
        let peer = rustix::net::sockopt::socket_peercred(stream)?;
        if peer.pid.as_raw_pid() as u32 != std::process::id() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "unexpected descriptor sender",
            ));
        }
        flags | RecvFlags::CMSG_CLOEXEC
    };
    let mut data = [0u8];
    let mut storage = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(2))];
    let mut ancillary = RecvAncillaryBuffer::new(&mut storage);
    let msg = recvmsg(
        stream,
        &mut [IoSliceMut::new(&mut data)],
        &mut ancillary,
        flags,
    )?;
    let invalid = || io::Error::new(io::ErrorKind::InvalidData, "expected one TUN descriptor");
    if msg.bytes != 1 || msg.flags.contains(ReturnFlags::CTRUNC) {
        return Err(invalid());
    }
    let mut descriptor = None;
    for message in ancillary.drain() {
        if let RecvAncillaryMessage::ScmRights(rights) = message {
            for fd in rights {
                if descriptor.replace(fd).is_some() {
                    return Err(invalid());
                }
            }
        }
    }
    let fd = descriptor.ok_or_else(invalid)?;
    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
    Ok(fd)
}
