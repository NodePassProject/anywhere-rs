use anywhere_crypto::chacha20::{self, BLOCK_LEN, KEY_LEN, NONCE_LEN};

const KEY: [u8; KEY_LEN] = [
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];

const NONCE: [u8; NONCE_LEN] = [0, 0, 0, 0, 0, 0, 0, 0x4A, 0, 0, 0, 0];

const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only \
one tip for the future, sunscreen would be it.";

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|digit| (digit as char).to_digit(16).unwrap() as u8)
        .collect();
    digits
        .chunks(2)
        .map(|pair| pair[0] << 4 | pair[1])
        .collect()
}

fn ciphertext() -> Vec<u8> {
    hex(
        "6e2e359a2568f98041ba0728dd0d6981 e97e7aec1d4360c20a27afccfd9fae0b
         f91b65c5524733ab8f593dabcd62b357 1639d624e65152ab8f530c359f0861d8
         07ca0dbf500d6a6156a38e088a22b65e 52bc514d16ccf806818ce91ab7793736
         5af90bbf74a35be6b40b8eedf2785e42 874d",
    )
}

#[test]
fn encrypts_the_rfc8439_message() {
    let mut data = PLAINTEXT.to_vec();
    chacha20::xor(&KEY, &NONCE, 1, &mut data);
    assert_eq!(data, ciphertext());
    chacha20::xor(&KEY, &NONCE, 1, &mut data);
    assert_eq!(data, PLAINTEXT);
}

#[test]
fn produces_the_rfc8439_keystream_block() {
    let nonce = [0, 0, 0, 0x09, 0, 0, 0, 0x4A, 0, 0, 0, 0];
    let mut block = [0u8; BLOCK_LEN];
    chacha20::xor(&KEY, &nonce, 1, &mut block);
    assert_eq!(
        block.to_vec(),
        hex(
            "10f1e7e4d13b5915500fdd1fa32071c4 c7d1f4c733c068030422aa9ac3d46c4e
             d2826446079faa0914c2d705d98b02a2 b5129cd1de164eb9cbd083e8a2503c4e"
        )
    );
}

#[test]
fn starts_at_the_given_block() {
    let mut whole = PLAINTEXT.to_vec();
    chacha20::xor(&KEY, &NONCE, 1, &mut whole);
    let mut tail = PLAINTEXT[BLOCK_LEN..].to_vec();
    chacha20::xor(&KEY, &NONCE, 2, &mut tail);
    assert_eq!(tail, whole[BLOCK_LEN..]);
}

#[test]
fn leaves_empty_input_alone() {
    chacha20::xor(&KEY, &NONCE, 1, &mut []);
}
