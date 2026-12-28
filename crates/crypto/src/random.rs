#![forbid(unsafe_code)]

pub fn fill(output: &mut [u8]) {
    if output.is_empty() {
        return;
    }
    boring::rand::rand_bytes(output).expect("system random source");
}

pub fn bytes(count: usize) -> Vec<u8> {
    let mut output = vec![0u8; count];
    fill(&mut output);
    output
}

pub fn array<const N: usize>() -> [u8; N] {
    let mut output = [0u8; N];
    fill(&mut output);
    output
}

pub fn next_u64() -> u64 {
    u64::from_be_bytes(array())
}

pub fn next_u32() -> u32 {
    u32::from_be_bytes(array())
}

pub fn below(bound: u32) -> u32 {
    assert!(bound > 0, "bound must be positive");
    if bound.is_power_of_two() {
        return next_u32() & (bound - 1);
    }
    let limit = u32::MAX - (u32::MAX % bound) - 1;
    loop {
        let value = next_u32();
        if value <= limit {
            return value % bound;
        }
    }
}
