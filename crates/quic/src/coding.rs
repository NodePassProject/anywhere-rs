use crate::varint;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DecodeError;

#[derive(Clone, Debug)]
pub(crate) struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.position
    }

    pub(crate) fn set_position(&mut self, position: usize) {
        debug_assert!(position <= self.bytes.len());
        self.position = position;
    }

    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.remaining() == 0
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        &self.bytes[self.position..]
    }

    pub(crate) fn read_bytes(&mut self, length: usize) -> Result<&'a [u8], DecodeError> {
        let bytes = self.rest().get(..length).ok_or(DecodeError)?;
        self.position += length;
        Ok(bytes)
    }

    pub(crate) fn read_array<const N: usize>(&mut self) -> Result<[u8; N], DecodeError> {
        let bytes = self.read_bytes(N)?;
        Ok(bytes.try_into().expect("length checked"))
    }

    pub(crate) fn read_u8(&mut self) -> Result<u8, DecodeError> {
        Ok(self.read_array::<1>()?[0])
    }

    pub(crate) fn read_u16(&mut self) -> Result<u16, DecodeError> {
        self.read_array().map(u16::from_be_bytes)
    }

    pub(crate) fn read_u32(&mut self) -> Result<u32, DecodeError> {
        self.read_array().map(u32::from_be_bytes)
    }

    pub(crate) fn read_u64(&mut self) -> Result<u64, DecodeError> {
        self.read_array().map(u64::from_be_bytes)
    }

    pub(crate) fn read_varint(&mut self) -> Result<u64, DecodeError> {
        let (value, length) = varint::read(self.rest()).ok_or(DecodeError)?;
        self.position += length;
        Ok(value)
    }
}

#[derive(Debug)]
pub(crate) struct Writer<'a> {
    buffer: &'a mut [u8],
    len: usize,
    limit: usize,
}

impl<'a> Writer<'a> {
    pub(crate) fn with_reserved_tail(buffer: &'a mut [u8], reserved: usize) -> Self {
        let limit = buffer.len().saturating_sub(reserved);
        Self {
            buffer,
            len: 0,
            limit,
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn remaining(&self) -> usize {
        self.limit - self.len
    }

    pub(crate) fn buffer_mut(&mut self) -> &mut [u8] {
        self.buffer
    }

    pub(crate) fn atomically(&mut self, body: impl FnOnce(&mut Self) -> Option<()>) -> bool {
        let start = self.len;
        if body(self).is_some() {
            return true;
        }
        self.len = start;
        false
    }

    fn claim(&mut self, length: usize) -> Option<&mut [u8]> {
        if self.remaining() < length {
            return None;
        }
        let start = self.len;
        self.len += length;
        Some(&mut self.buffer[start..start + length])
    }

    pub(crate) fn put_bytes(&mut self, bytes: &[u8]) -> Option<()> {
        self.claim(bytes.len())?.copy_from_slice(bytes);
        Some(())
    }

    pub(crate) fn put_repeated(&mut self, byte: u8, count: usize) -> Option<()> {
        self.claim(count)?.fill(byte);
        Some(())
    }

    pub(crate) fn put_u8(&mut self, value: u8) -> Option<()> {
        self.put_bytes(&[value])
    }

    pub(crate) fn put_u32(&mut self, value: u32) -> Option<()> {
        self.put_bytes(&value.to_be_bytes())
    }

    pub(crate) fn put_u64(&mut self, value: u64) -> Option<()> {
        self.put_bytes(&value.to_be_bytes())
    }

    pub(crate) fn put_varint(&mut self, value: u64) -> Option<()> {
        self.put_varint_sized(value, varint::encoded_len(value))
    }

    pub(crate) fn put_varint_sized(&mut self, value: u64, length: usize) -> Option<()> {
        varint::write(value, self.claim(length)?);
        Some(())
    }
}
