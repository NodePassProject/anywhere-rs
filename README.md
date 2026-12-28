# anywhere-rs

The Rust libraries of Anywhere for multi-platform.

| Crate | Entry point |
| --- | --- |
| `anywhere-core` | [Models, settings, protocols, DNS and routing](crates/core/src/lib.rs) |
| `anywhere-data` | [Rules for subscriptions, rule sets, modules and routing](crates/data/src/lib.rs) |
| `anywhere-engine` | [Packet tunnel and forwarding](crates/engine/src/lib.rs) |
| `anywhere-platform` | [TUN descriptor, packet port and configuration](crates/platform/src/lib.rs) |
| `anywhere-android` | [UniFFI exports](crates/android/src/lib.rs) and [Android integration](crates/android/README.md) |
| `anywhere-bindgen` | [Kotlin binding generator](crates/bindgen/src/main.rs) |
| `anywhere-ip` | [User-space TCP/IP stack for TUN devices](crates/ip/README.md) |
| `anywhere-quic` | [Client-side QUIC stack](crates/quic/README.md) |
| `anywhere-tls` | [TLS 1.3 and 1.2 clients](crates/tls/src/lib.rs) |
| `anywhere-base` | [Transport interface and encodings the crates share](crates/base/src/lib.rs) |
| `anywhere-runtime` | [Monotonic clock and deadline timers the crates share](crates/runtime/src/lib.rs) |
| `anywhere-crypto` | [Cryptographic primitives on BoringSSL](crates/crypto/README.md) |
| `anywhere-ioctl` | [Linux ioctls that `rustix` does not wrap](crates/ioctl/src/lib.rs) |
| `anywhere-test-support` | [Packet codecs and scripted peers for the tests](crates/test-support/src/lib.rs) |

All crates share the workspace version. `anywhere-crypto` and `anywhere-ioctl` are the only crates that contain `unsafe` code, the former in its `chacha20` module alone; every other crate forbids it.

`anywhere-tls` depends on `anywhere-base` and `anywhere-crypto` only. It owns the TLS configuration, fingerprints and errors, takes its transport as an `anywhere_base::ByteTransport` whose error type can hold a `TlsError`, and asks a `TlsEnvironment` whether a certificate chain is trusted and where to find an ECH configuration. `anywhere-core` implements that environment for its `Dialer`, keeps the certificate policy, and plugs REALITY into the handshake as a `TlsCustomization`.

## Build

Use Rust 1.89 or newer, CMake, a C/C++ compiler and libclang.

```sh
cargo build --locked --release -p anywhere-platform --bin anywhere-tun
cargo run --locked -p anywhere-platform --bin anywhere-tun -- --help
```

On Linux, pass an already configured, bidirectional TUN descriptor as standard input, or let the command open a configured interface with `--tun-name NAME`. The interface must deliver raw IP packets without PI. `--vnet-hdr` puts a 10-byte virtio header before each packet for TCP segmentation offload; a descriptor on standard input must then already have `IFF_VNET_HDR`, a header size of 10 and no UDP segmentation or ECN offload. The host owns the interface and routes; exclude the process's outbound sockets from the tunnel. A persistent interface that belongs to the command's user (`ip tuntap add dev NAME mode tun user UID`) opens without `CAP_NET_ADMIN`. See the [command entry point](crates/platform/src/bin/anywhere-tun/unix.rs) for configuration and signal handling.

The Linux CLI limits each TUN TCP send buffer to 4 MiB and shares a 32 MiB growth budget above the baseline windows. Library defaults are unchanged.
SIGUSR1 reports `tcpBufferedBytes` (unsent and unacknowledged payload plus pending fills), `outputBacklog` (packets), `outputStalls` and `droppedOutput`. The byte count excludes spare allocations and kernel buffers. The send limit caps one download at about 4 MiB per round trip to the client.

On Windows there is no TUN descriptor. The host app implements [`PacketPort`](crates/platform/src/port.rs) for a Wintun session and starts the tunnel with `TunDevice::start_port`. The device calls `receive` on its own thread: it blocks until packets arrive and returns how many it delivered, or `Ok(0)` once the port is closed. `close` must wake a blocked `receive`. `try_send` never blocks and returns `WouldBlock` while the send ring is full. The device closes the port when it stops or adopts another one, and `wait` returns only after the device has released the port.

The platform's `protect` hook receives a borrowed socket, through `rustix::fd`, to pin outbound sockets to the physical interface; sockets to loopback addresses are never protected. New files inherit the ACL of their directory, so keep the data directory private to the user. UDP flows do not share a source port across peers, because Winsock has no `SO_REUSEPORT`. Build the library crates on Windows with `-p`, because `anywhere-android` and the `anywhere-tun` command are Unix-only.

`anywhere-data` holds the rules for user data and does no I/O. The host app stores the data and downloads with its own HTTP client: it sends a [`DownloadRequest`](crates/data/src/request.rs) without following redirects, passes the status and `Location` header to `next`, and stops when that returns no request.

## Checks

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace
```

## Tests

The tests need no TUN device and no network beyond loopback. Those of TLS and QUIC connect to [anywhere-testbed](https://github.com/NodePassProject/anywhere-testbed) and are skipped when its executable is not found. Each crate keeps its tests in one target per level of importance, named after what a failure means:

| Target | A failure means | Covers |
| --- | --- | --- |
| `critical` | Traffic stops or takes the wrong route | `anywhere-ip`: TCP conversations and packet intake. `anywhere-tls`: handshakes and bulk data against the testbed. `anywhere-core`: route matching, the routing payload, DNS messages, interception and resolution, and the QUIC handshake and bulk data against the testbed |
| `important` | User data is lost or misread, or a feature fails as a whole | `anywhere-tls`: what a session does after the handshake. `anywhere-core`: settings, and what a QUIC session does after the handshake. `anywhere-data`: rule sets and modules |
| `supporting` | The tests and the testbed no longer agree on what the testbed offers | `anywhere-tls` and `anywhere-core`: the testbed contract of their service |

```sh
cargo test --locked --workspace --test critical
```

Every assertion compares against something that shares no code with what it tests: a [scripted TCP peer](crates/test-support/src/tcp_peer.rs) with its own packet codec and checksums, a linear scan over the routing rules, a hand-assembled routing payload, a separate DNS codec, and the rustls and quinn servers of anywhere-testbed. `anywhere-ip` runs on a clock that the tests advance, so its timers fire without waiting.

### Testbed

`anywhere-test-support` looks for the testbed at the path in `ANYWHERE_TESTBED`, then at `../anywhere-testbed/target/release/anywhere-testbed`; build it with `cargo build --release` in that checkout. Each test target starts it once and it exits with the target. Without it, the tests that need it print the reason once and return, which Cargo reports as passed.

The module mirrors each service in a `Dialect`: its listeners, its commands with their arguments and the fields of its `info` reply, so that tests name a command by its variant and not by a string. The testbed lists the same things in its manifest, and the two contract tests fail when the lists differ, naming every listener, certificate, command, argument and field that one side has and the other lacks. When the testbed gains something, it is either put to use or added to the dialect's `UNUSED`, which holds what the tests leave alone on purpose:

| Unused | Because |
| --- | --- |
| The `ed25519` certificate | No ClientHello under test lists Ed25519, so the testbed cannot serve it |
| `close` and `abort` of the TLS service | `TlsRecordConnection` ends its stream the same way with and without `close_notify`, so there is nothing to tell apart |
| `remote` of `info` | Nothing the client does depends on the address the server saw |

### TLS

The tests of `anywhere-tls` drive its `TlsClient` and `TlsRecordConnection` against the TLS service over a loopback TCP transport of their own, with a `TlsEnvironment` that trusts a chain whose leaf is the testbed's certificate. They do not depend on `anywhere-core`.

| Tests | Check |
| --- | --- |
| `handshake` | Every fingerprint on TLS 1.3 and 1.2, HelloRetryRequest, a server without hybrid key exchange that prefers AES-256-GCM-SHA384, an RSA certificate, and that a rejected certificate fails the handshake; the client and the server must report the same session |
| `stream` | A megabyte in each direction against the testbed's pattern and digest, records and segments split at arbitrary points, and that a corrupted record is an error |
| `session` | A server below the minimum version, the server's alert on a refusal, and a key update |

`360_7` offers only cipher suites the testbed does not have, `android_11` offers no TLS 1.3, and `random` picks among the others, so these are left out where they cannot be served.

### QUIC

The tests of `anywhere-core` drive its `QuicConnection` against the QUIC service, and with it everything a QUIC proxy protocol stands on: `anywhere-quic`, the handshake of `QuicTls`, the certificate policy, the UDP path and the timers. The connection grants 64 KiB per stream and 128 KiB in all, so that no megabyte arrives without the windows moving.

| Tests | Check |
| --- | --- |
| `quic_handshake` | The server sees the server name and protocol the client asked for, with and without a Retry, and an untrusted certificate fails the handshake |
| `quic_stream` | A megabyte in each direction against the testbed's pattern and digest, also over a link that drops, duplicates and delays packets and into the 8 KiB windows of a narrow server; eight streams at once; and a stream beyond the server's limit, which opens once another has closed |
| `quic_session` | A second connection that resumes the session of the first, a key update, unidirectional streams, datagrams, and how a reset, a `STOP_SENDING` and a close by the server are reported |

### Not covered

The proxy protocols and what they add to a connection under `networking/protocols`, share links and subscription formats, the catalog, subscriptions, routing sources and download requests of `anywhere-data`, the tunnel of `anywhere-engine` and its configuration, the packet port of `anywhere-platform`, the encodings, identifiers and timestamps of `anywhere-core`, the ChaCha20 keystream of `anywhere-crypto`, the UniFFI exports, and the Linux-only TUN and virtio paths. In TLS: REALITY, Encrypted Client Hello, the environment that `anywhere-core` supplies to `anywhere-tls`, how closely a fingerprint matches its browser, and a connection closed without `close_notify`. In QUIC: connection migration, the idle, keep-alive and handshake timeouts, the keying material exporter, a pinned server key, packet codecs, a connection carried by another proxy, the congestion controllers other than CUBIC, and a HelloRetryRequest, which no server sends for a ClientHello whose groups all carry a key share.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
