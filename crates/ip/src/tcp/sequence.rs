pub(crate) fn before(a: u32, b: u32) -> bool {
    a.wrapping_sub(b) & 0x8000_0000 != 0
}

pub(crate) fn at_or_before(a: u32, b: u32) -> bool {
    !before(b, a)
}

pub(crate) fn between(value: u32, low: u32, high: u32) -> bool {
    at_or_before(low, value) && at_or_before(value, high)
}

pub(crate) fn earliest(current: Option<u32>, candidate: u32) -> Option<u32> {
    match current {
        Some(current) if !before(candidate, current) => Some(current),
        _ => Some(candidate),
    }
}
