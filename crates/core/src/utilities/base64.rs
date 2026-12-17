const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

fn value(character: u8, url_safe: bool) -> Option<u32> {
    match character {
        b'A'..=b'Z' => Some(u32::from(character - b'A')),
        b'a'..=b'z' => Some(u32::from(character - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(character - b'0') + 52),
        b'+' if !url_safe => Some(62),
        b'/' if !url_safe => Some(63),
        b'-' if url_safe => Some(62),
        b'_' if url_safe => Some(63),
        _ => None,
    }
}

fn decode_with(text: &str, url_safe: bool) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(text.len() / 4 * 3 + 2);
    let mut accumulator = 0u32;
    let mut pending = 0u32;
    let mut padding = 0u32;
    for character in text.bytes() {
        if !url_safe && character.is_ascii_whitespace() {
            continue;
        }
        if character == b'=' {
            padding += 1;
            continue;
        }
        if padding > 0 {
            return None;
        }
        accumulator = (accumulator << 6) | value(character, url_safe)?;
        pending += 1;
        if pending == 4 {
            output.extend_from_slice(&accumulator.to_be_bytes()[1..]);
            accumulator = 0;
            pending = 0;
        }
    }
    match (pending, padding) {
        (0, 0) => {}
        (2, 0 | 2) => output.push((accumulator >> 4) as u8),
        (3, 0 | 1) => {
            output.extend_from_slice(&[(accumulator >> 10) as u8, (accumulator >> 2) as u8]);
        }
        _ => return None,
    }
    Some(output)
}

fn encode_with(bytes: &[u8], alphabet: &[u8; 64], padded: bool) -> String {
    let mut output = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let mut group = [0u8; 3];
        group[..chunk.len()].copy_from_slice(chunk);
        let bits = u32::from_be_bytes([0, group[0], group[1], group[2]]);
        for index in 0..4 {
            if index <= chunk.len() {
                output.push(char::from(
                    alphabet[((bits >> (18 - 6 * index)) & 63) as usize],
                ));
            } else if padded {
                output.push('=');
            }
        }
    }
    output
}

pub fn decode(text: &str) -> Option<Vec<u8>> {
    decode_with(text, false)
}

pub fn encode(bytes: &[u8]) -> String {
    encode_with(bytes, STANDARD, true)
}

pub fn decode_url(text: &str) -> Option<Vec<u8>> {
    decode_with(text.trim_end_matches('='), true)
}

pub fn encode_url(bytes: &[u8]) -> String {
    encode_with(bytes, URL_SAFE, false)
}
