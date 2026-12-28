# anywhere-crypto

The cryptographic primitives of the Rust crates of Anywhere, all of them on BoringSSL. No cryptography
is implemented here.

| Module | Holds |
| --- | --- |
| `aead`, `aes`, `cbc` | AES-GCM, ChaCha20-Poly1305 and XChaCha20-Poly1305, the AES block cipher and CBC |
| `digest` | Hashes, HMAC, HKDF and constant-time comparison |
| `ec`, `ecdh`, `x25519` | Key agreement on P-256, P-384, P-521 and X25519 |
| `signature`, `rsa` | Signature verification against a certificate, and RSA encryption |
| `hpke` | HPKE senders |
| `random` | Random bytes |
| `chacha20` | The bare ChaCha20 keystream, which [`boring`](https://crates.io/crates/boring) does not expose through its safe interface |

`chacha20` is the only module that contains `unsafe` code; every other module forbids it. This crate
and `anywhere-ioctl` are the only ones of the family that contain any, so that the others can forbid it.

## ChaCha20

`chacha20::xor(key, nonce, counter, data)` XORs `data` in place with the ChaCha20 keystream of RFC 8439,
starting at block `counter`. Encryption and decryption are the same call, and XORing zeros yields the
keystream itself, which is how QUIC header protection takes its mask.

```rust
use anywhere_crypto::chacha20;

let mut mask = [0u8; 5];
chacha20::xor(&key, &nonce, counter, &mut mask);
```

The key is 32 bytes (`chacha20::KEY_LEN`) and the nonce 12 (`chacha20::NONCE_LEN`). The block counter
is 32 bits and wraps on overflow. Nothing is authenticated: use the ChaCha20-Poly1305 AEAD of `boring`
for anything that is not a keystream by specification.

## Requirements

Rust 1.88 or later. `boring-sys` builds BoringSSL from source, which needs CMake, a C and C++ compiler
and libclang. For Android, set `ANDROID_NDK_HOME` to the NDK and leave `CC_aarch64_linux_android` unset.
A crate that also depends on `boring` shares the same BoringSSL build.
