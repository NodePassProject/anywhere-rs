pub(crate) const MAX: u64 = (1 << 62) - 1;

pub(crate) const fn encoded_len(value: u64) -> usize {
    if value < 1 << 6 {
        1
    } else if value < 1 << 14 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

pub(crate) fn write(value: u64, out: &mut [u8]) {
    debug_assert!(value <= MAX);
    match out.len() {
        1 => {
            debug_assert!(value < 1 << 6);
            out[0] = value as u8;
        }
        2 => {
            debug_assert!(value < 1 << 14);
            out.copy_from_slice(&(value as u16 | 0x4000).to_be_bytes());
        }
        4 => {
            debug_assert!(value < 1 << 30);
            out.copy_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
        }
        8 => out.copy_from_slice(&(value | 0xC000_0000_0000_0000).to_be_bytes()),
        length => unreachable!("invalid variable-length integer size {length}"),
    }
}

pub(crate) fn append(value: u64, out: &mut Vec<u8>) {
    let start = out.len();
    out.resize(start + encoded_len(value), 0);
    write(value, &mut out[start..]);
}

pub(crate) fn read(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let length = 1usize << (first >> 6);
    let encoded = bytes.get(..length)?;
    let value = encoded[1..]
        .iter()
        .fold(u64::from(first & 0x3F), |value, byte| {
            value << 8 | u64::from(*byte)
        });
    Some((value, length))
}
