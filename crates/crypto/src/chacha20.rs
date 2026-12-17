pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const BLOCK_LEN: usize = 64;

pub fn xor(key: &[u8; KEY_LEN], nonce: &[u8; NONCE_LEN], counter: u32, data: &mut [u8]) {
    if data.is_empty() {
        return;
    }
    let bytes = data.as_mut_ptr();
    unsafe {
        boring_sys::CRYPTO_chacha_20(
            bytes,
            bytes.cast_const(),
            data.len(),
            key.as_ptr(),
            nonce.as_ptr(),
            counter,
        );
    }
}
