use super::{read_u16, write_u16};

pub(crate) const HEADER_LEN: usize = 8;

#[derive(Clone, Copy, Debug)]
pub(crate) struct UdpHeader {
    pub(crate) source_port: u16,
    pub(crate) destination_port: u16,
    pub(crate) total_len: usize,
}

impl UdpHeader {
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < HEADER_LEN {
            return None;
        }
        let total_len = usize::from(read_u16(bytes, 4));
        if total_len < HEADER_LEN || total_len > bytes.len() {
            return None;
        }
        Some(Self {
            source_port: read_u16(bytes, 0),
            destination_port: read_u16(bytes, 2),
            total_len,
        })
    }

    pub(crate) fn write(&self, bytes: &mut [u8]) {
        write_u16(bytes, 0, self.source_port);
        write_u16(bytes, 2, self.destination_port);
        write_u16(bytes, 4, self.total_len as u16);
        bytes[6..8].fill(0);
    }
}
