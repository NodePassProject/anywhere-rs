# anywhere-rs

The Rust libraries of Anywhere for multi-platform.

| Crate | Entry point |
| --- | --- |
| `anywhere-core` | [Models, settings, protocols, DNS and routing](crates/core/src/lib.rs) |
| `anywhere-data` | [Catalog, subscriptions and updates](crates/data/src/lib.rs) |
| `anywhere-engine` | [Packet tunnel and forwarding](crates/engine/src/lib.rs) |
| `anywhere-platform` | [TUN descriptor and configuration](crates/platform/src/lib.rs) |
| `anywhere-android` | [UniFFI exports](crates/android/src/lib.rs) and [Android integration](crates/android/README.md) |
| `anywhere-bindgen` | [Kotlin binding generator](crates/bindgen/src/main.rs) |
| `anywhere-ip` | [User-space TCP/IP stack for TUN devices](crates/ip/README.md) |
| `anywhere-quic` | [Client-side QUIC stack](crates/quic/README.md) |
| `anywhere-crypto` | [BoringSSL primitives that `boring` does not expose](crates/crypto/README.md) |

All crates share the workspace version. `anywhere-crypto` is the only crate that contains `unsafe` code; every other crate forbids it.

## Build

Use Rust 1.88 or newer, CMake, a C/C++ compiler and libclang.

```sh
cargo build --locked --release -p anywhere-platform --bin anywhere-tun
cargo run --locked -p anywhere-platform --bin anywhere-tun -- --help
```

On Linux, pass an already configured, bidirectional TUN descriptor as standard input. The interface must deliver raw IP packets without PI or virtio headers. The host owns the interface and routes; exclude the process's outbound sockets from the tunnel. See the [command entry point](crates/platform/src/bin/anywhere-tun.rs) for configuration and signal handling.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## License

GPL-3.0-only. See [LICENSE](LICENSE).
