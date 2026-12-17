pub(crate) fn sum(bytes: &[u8]) -> u16 {
    let (words, rest) = bytes.as_chunks::<4>();
    let mut accumulator: u64 = words
        .iter()
        .map(|word| u64::from(u32::from_ne_bytes(*word)))
        .sum();
    let (pairs, last) = rest.as_chunks::<2>();
    for pair in pairs {
        accumulator += u64::from(u16::from_ne_bytes(*pair));
    }
    if let [last] = last {
        accumulator += u64::from(u16::from_ne_bytes([*last, 0]));
    }
    fold(accumulator)
}

pub(crate) fn fold(value: u64) -> u16 {
    let mut folded = (value & 0xFFFF_FFFF) + (value >> 32);
    while folded > 0xFFFF {
        folded = (folded & 0xFFFF) + (folded >> 16);
    }
    folded as u16
}

pub(crate) fn word(value: u16) -> u64 {
    u64::from(u16::from_ne_bytes(value.to_be_bytes()))
}

pub(crate) fn finish(sum: u64) -> [u8; 2] {
    (!fold(sum)).to_ne_bytes()
}

pub(crate) fn pseudo_header(source: &[u8], destination: &[u8], protocol: u8, length: u16) -> u64 {
    u64::from(sum(source)) + u64::from(sum(destination)) + word(u16::from(protocol)) + word(length)
}
