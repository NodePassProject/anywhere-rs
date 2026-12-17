use std::{fmt, ops::Deref, sync::Arc};

#[derive(Clone)]
pub struct OutboundPacket {
    buffer: Arc<[u8]>,
    offset: usize,
    len: usize,
}

impl OutboundPacket {
    pub fn as_bytes(&self) -> &[u8] {
        &self.buffer[self.offset..self.offset + self.len]
    }

    pub fn is_ipv6(&self) -> bool {
        self.as_bytes().first().is_some_and(|byte| byte >> 4 == 6)
    }

    pub(crate) fn build(len: usize, fill: impl FnOnce(&mut [u8])) -> Self {
        let mut buffer = allocate(len);
        if let Some(bytes) = Arc::get_mut(&mut buffer) {
            fill(bytes);
        }
        Self::from_buffer(buffer, 0, len)
    }

    pub(crate) fn from_buffer(buffer: Arc<[u8]>, offset: usize, len: usize) -> Self {
        Self {
            buffer,
            offset,
            len,
        }
    }
}

impl Deref for OutboundPacket {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl AsRef<[u8]> for OutboundPacket {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl fmt::Debug for OutboundPacket {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("OutboundPacket")
            .field("len", &self.len)
            .field("is_ipv6", &self.is_ipv6())
            .finish()
    }
}

pub(crate) fn allocate(len: usize) -> Arc<[u8]> {
    std::iter::repeat_n(0u8, len).collect()
}
