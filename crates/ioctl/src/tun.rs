use std::ffi::{c_int, c_uint};
use std::fs::OpenOptions;
use std::io;
use std::os::fd::OwnedFd;

use rustix::ioctl::{IntegerSetter, Opcode, Setter, Updater, ioctl, opcode};

const IFNAMSIZ: usize = 16;
const IFF_TUN: i16 = 0x0001;
const IFF_NO_PI: i16 = 0x1000;
const IFF_VNET_HDR: i16 = 0x4000;
const TUN_F_CSUM: usize = 0x01;
const TUN_F_TSO4: usize = 0x02;
const TUN_F_TSO6: usize = 0x04;
const VIRTIO_HEADER_LEN: c_int = 10;
const TUNSETIFF: Opcode = opcode::write::<c_int>(b'T', 202);
const TUNSETOFFLOAD: Opcode = opcode::write::<c_uint>(b'T', 208);
const TUNSETVNETHDRSZ: Opcode = opcode::write::<c_int>(b'T', 216);

#[repr(C)]
struct InterfaceRequest {
    name: [u8; IFNAMSIZ],
    flags: i16,
    padding: [u8; 22],
}

pub fn open(name: &str, virtio_header: bool) -> io::Result<OwnedFd> {
    if name.is_empty() || name.len() >= IFNAMSIZ || name.contains(['/', '\0']) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN interface name",
        ));
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")?;
    let (header, offload) = if virtio_header {
        (IFF_VNET_HDR, TUN_F_CSUM | TUN_F_TSO4 | TUN_F_TSO6)
    } else {
        (0, 0)
    };
    let mut request = InterfaceRequest {
        name: [0; IFNAMSIZ],
        flags: IFF_TUN | IFF_NO_PI | header,
        padding: [0; 22],
    };
    request.name[..name.len()].copy_from_slice(name.as_bytes());
    unsafe {
        ioctl(&file, Updater::<TUNSETIFF, _>::new(&mut request))?;
        if virtio_header {
            ioctl(
                &file,
                Setter::<TUNSETVNETHDRSZ, c_int>::new(VIRTIO_HEADER_LEN),
            )?;
        }
        ioctl(&file, IntegerSetter::<TUNSETOFFLOAD>::new_usize(offload))?;
    }
    Ok(file.into())
}
