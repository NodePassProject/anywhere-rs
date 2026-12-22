# anywhere-rs

The Rust libraries of Anywhere for multi-platform.

| Crate | Entry point |
| --- | --- |
| `anywhere-core` | [Models, settings, protocols, DNS and routing](crates/core/src/lib.rs) |
| `anywhere-data` | [Catalog, subscriptions and updates](crates/data/src/lib.rs) |
| `anywhere-engine` | [Packet tunnel and forwarding](crates/engine/src/lib.rs) |
| `anywhere-platform` | [TUN descriptor, packet port and configuration](crates/platform/src/lib.rs) |
| `anywhere-android` | [UniFFI exports](crates/android/src/lib.rs) and [Android integration](crates/android/README.md) |
| `anywhere-bindgen` | [Kotlin binding generator](crates/bindgen/src/main.rs) |
| `anywhere-ip` | [User-space TCP/IP stack for TUN devices](crates/ip/README.md) |
| `anywhere-quic` | [Client-side QUIC stack](crates/quic/README.md) |
| `anywhere-crypto` | [BoringSSL primitives that `boring` does not expose](crates/crypto/README.md) |
| `anywhere-ioctl` | [Linux ioctls that `rustix` does not wrap](crates/ioctl/src/lib.rs) |

All crates share the workspace version. `anywhere-crypto` and `anywhere-ioctl` are the only crates that contain `unsafe` code; every other crate forbids it.

## Build

Use Rust 1.89 or newer, CMake, a C/C++ compiler and libclang.

```sh
cargo build --locked --release -p anywhere-platform --bin anywhere-tun
cargo run --locked -p anywhere-platform --bin anywhere-tun -- --help
```

On Linux, pass an already configured, bidirectional TUN descriptor as standard input, or let the command open a configured interface with `--tun-name NAME`. The interface must deliver raw IP packets without PI. `--vnet-hdr` puts a 10-byte virtio header before each packet for TCP segmentation offload; a descriptor on standard input must then already have `IFF_VNET_HDR`, a header size of 10 and no UDP segmentation or ECN offload. The host owns the interface and routes; exclude the process's outbound sockets from the tunnel. A persistent interface that belongs to the command's user (`ip tuntap add dev NAME mode tun user UID`) opens without `CAP_NET_ADMIN`. See the [command entry point](crates/platform/src/bin/anywhere-tun/unix.rs) for configuration and signal handling.

`--tproxy ADDRESS:PORT` (Linux) and `--socks ADDRESS:PORT` accept transparent and SOCKS5 connections instead of reading a TUN, and can be used together. TCP stays on kernel sockets. The host owns the TPROXY rules and must also send the synthetic range `198.18.0.0/15` to the listener, because DNS is answered as on a TUN. `--tproxy` needs `CAP_NET_ADMIN`, and `CAP_NET_BIND_SERVICE` to send UDP replies from ports below 1024. SOCKS5 has no authentication, so bind it to a trusted address.

The Linux CLI limits each TUN TCP send buffer to 4 MiB and shares a 32 MiB growth budget above the baseline windows. Library defaults are unchanged.
SIGUSR1 reports `tcpBufferedBytes` (unsent and unacknowledged payload plus pending fills), `outputBacklog` (packets), `outputStalls` and `droppedOutput`. The byte count excludes spare allocations and kernel buffers. The send limit caps one download at about 4 MiB per round trip to the client.

On Windows there is no TUN descriptor. The host app implements [`PacketPort`](crates/platform/src/port.rs) for a Wintun session and starts the tunnel with `TunDevice::start_port`. The device calls `receive` on its own thread: it blocks until packets arrive and returns how many it delivered, or `Ok(0)` once the port is closed. `close` must wake a blocked `receive`. `try_send` never blocks and returns `WouldBlock` while the send ring is full. The device closes the port when it stops or adopts another one, and `wait` returns only after the device has released the port.

The platform's `protect` hook receives a borrowed socket, through `rustix::fd`, to pin outbound sockets to the physical interface; sockets to loopback addresses are never protected. New files inherit the ACL of their directory, so keep the data directory private to the user. UDP flows do not share a source port across peers, because Winsock has no `SO_REUSEPORT`. Build the library crates on Windows with `-p`, because `anywhere-android` and the `anywhere-tun` command are Unix-only.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## License

GPL-3.0-only. See [LICENSE](LICENSE).
