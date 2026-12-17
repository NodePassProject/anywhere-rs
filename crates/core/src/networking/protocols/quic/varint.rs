use bytes::BufMut;

pub(crate) const fn encoded_len(value: u64) -> usize {
    match value {
        0..=63 => 1,
        64..=16383 => 2,
        16384..=1073741823 => 4,
        _ => 8,
    }
}

pub(crate) fn encode(out: &mut impl BufMut, value: u64) {
    assert!(value <= super::MAX_VARINT);
    match encoded_len(value) {
        1 => out.put_u8(value as u8),
        2 => out.put_u16(value as u16 | 0x4000),
        4 => out.put_u32(value as u32 | 0x8000_0000),
        _ => out.put_u64(value | 0xc000_0000_0000_0000),
    }
}

pub(crate) fn decode(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1 << (first >> 6);
    let value = data
        .get(1..len)?
        .iter()
        .fold(u64::from(first & 0x3f), |value, &byte| {
            (value << 8) | u64::from(byte)
        });
    Some((value, len))
}
