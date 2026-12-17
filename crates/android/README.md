# Android VPN bindings

`anywhere-android` builds a native library for `VpnService`. UniFFI generates the Kotlin package `com.argsment.anywhere.kit` from the exported Rust API. The Android app owns permission requests, the VPN interface configuration and the selected underlying `Network`.

## Build

From the workspace root, build the generator on the host, then generate Kotlin from the exact library being packaged. The example assumes `ANDROID_NDK_HOME` is set and an NDK linker is configured for `aarch64-linux-android`, for example through `CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER`. Do not set `CC_aarch64_linux_android` or `CXX_aarch64_linux_android`: BoringSSL is built with the NDK CMake toolchain, and an explicit compiler makes its second CMake configuration drop that toolchain and target the host.

```sh
cargo build -p anywhere-android --release --lib --target aarch64-linux-android
cargo run -p anywhere-bindgen -- generate \
  target/aarch64-linux-android/release/libanywhere_android.so \
  --language kotlin --out-dir target/anywhere-android-kotlin --metadata-no-deps --no-format
```

The workspace release profile enables LTO, and `.cargo/config.toml` links Android 64-bit libraries with 16 KB page alignment. Use NDK r27 or newer so the packaged `libc++_shared.so` is 16 KB aligned as well. Include the generated directory in the Kotlin source set. Package `libanywhere_android.so` and the matching NDK `libc++_shared.so` in `jniLibs/arm64-v8a/`. Repeat for each supported ABI, keeping exactly one compatible copy of the C++ runtime per ABI. Use Android compile SDK 34 or newer, AndroidX annotations, Kotlin coroutines and the Android AAR of JNA (`net.java.dev.jna:jna:5.17.0@aar`). Keep JNA classes and `com.argsment.anywhere.kit.**` names when shrinking. Do not ship the host generator or check generated Kotlin into source control.

## Network callbacks

Implement `AndroidNetwork` with thread-safe methods. Starting the native worker pool with the first tunnel, probe or fetch raises the soft open-file limit of the process to its hard limit. Tunnels and probes run on a native pool of four `anywhere-worker` threads, and callbacks arrive on those threads or on native blocking threads. `protectSocket` and `trustChain` are invoked so that a slow callback does not stall other connections, but they still delay the connection that triggered them. Keep the callbacks available until the last tunnel and probe have stopped. Use an IO dispatcher for blocking work and for starting probes.

- `protectSocket(socketFd)` calls `VpnService.protect(socketFd)` synchronously. The descriptor is borrowed for this call only. Do not close, retain or adopt it. If the app binds this socket to the underlying network too, return success only if both operations succeeded. A false result or exception prevents the connection.
- `resolve(host, purpose)` uses the underlying non-VPN `Network.getAllByName(host)` and returns numeric IP strings. Never fall back to the process resolver when the network is unavailable.
- `trustChain(serverName, chainDer)` receives leaf-first DER certificates. Validate them with the Android system trust manager for `serverName`; return false for an untrusted chain. The Rust core also checks names, dates and configured pins.
- `echConfigList(serverName)` returns the binary ECHConfigList from an HTTPS DNS record queried on the underlying network, or null if absent. Do not return a full DNS packet or Base64 text.
- `dnsServers()` returns the DNS servers of the underlying network as numeric addresses, optionally with a port. While it returns any, address and ECH lookups for the system resolver query them directly over protected UDP sockets instead of calling `resolve` and `echConfigList`. A `VpnService` needs this: Android may answer the VPN owner's lookups on an explicit network from the VPN itself, which returns the tunnel's synthetic addresses. Return an empty list when no VPN is active.

## Tunnel lifecycle

`importShareLink(link)` produces configuration JSON. `importProfiles(bytes)` accepts subscription documents and returns configuration JSON strings with file-stable IDs plus the skipped count. `exportShareLink(configuration)` takes one such JSON string. The suspending `testLatency(network, configuration, settings)` also takes tunnel settings JSON, whose DNS servers, host mappings and certificate policy apply to the probe. The suspending `fetchSubscription(network, url, settings)` downloads and parses a subscription with the subscription DNS servers, Remnawave HWID and certificate policy of the settings JSON, which uses the tunnel settings keys plus `subscriptionDNSMode`, `subscriptionDNSUDPServer`, `subscriptionDNSDoHURL`, `remnawaveHWIDEnabled` and `remnawaveHWID`. It returns configuration JSON, `stableKeys` from configuration ID to the key that derives a stable ID per subscription, the profile metadata and the decoded icons. Invalid URLs and undecodable documents throw `InvalidInput`; transport failures throw `Network`. These strings may contain credentials.

Create `TunnelProfile(configuration, settings, networkContext, routingPayload)`. The last three fields are tunnel settings JSON, network context JSON and ARB1/ARB2 routing bytes. Empty strings and an empty byte array select defaults. An explicit direct configuration can be obtained from `importShareLink("direct://")`.

1. Establish a `ParcelFileDescriptor` with `VpnService.Builder.establish()` and keep it open through the descriptor transfer. The app is responsible for routes, DNS servers, addresses and MTU.
2. Call `startTunnel(network, provider, profile)`. The same-process `TunProvider.transferTun(socketName)` callback must connect a **stream** `android.net.LocalSocket` to `LocalSocketAddress(socketName, LocalSocketAddress.Namespace.ABSTRACT)`, call `setFileDescriptorsForSend(arrayOf(pfd.fileDescriptor))`, write one byte to the output stream, then close the socket before returning. Do not prepend a NUL to the name. Do not send an integer descriptor number.
3. The kernel transfers a duplicate using `SCM_RIGHTS`. Rust accepts exactly one descriptor from this process and enables nonblocking mode. Close the app's original `ParcelFileDescriptor` after transfer; do not read from or write to that descriptor concurrently. On startup failure, the app still closes its original descriptor.
4. Keep the returned `AndroidTunnel`. Use `stats()`, `trimMemory(critical)`, `pause()` and `wake(false)` as needed. `switchProfile(profile)` reuses the TUN descriptor. When the proxy configuration, the effective proxy mode and the DNS servers and host mappings are unchanged, it applies settings, routing and certificate trust to new connections and keeps open ones. Otherwise it restarts the tunnel with a new dialer and DNS caches, closing open connections. On network change, update the underlying network in the callbacks and use `wake(true)` to refresh the path and DNS caches, or `switchProfile` if the network context or policy changed. Fake IP addresses handed out by the tunnel DNS stay valid across switches and network changes until the tunnel stops. When Android interface settings such as addresses, routes, DNS servers or MTU change, establish a new interface and call `adoptTun(provider)` with the same transfer contract as `startTunnel`. The tunnel replaces its descriptor in place, closes the previous one and keeps connections, counters, logs and fake IP addresses. If the transfer fails, the tunnel keeps the previous descriptor.
5. `cancel()` signals immediate cancellation. `stop()` cancels and waits for cleanup. `waitForStop()` also reports unexpected termination. Call `close()` on the Kotlin object after cleanup to release the UniFFI handle.

The `powerMode` tunnel setting controls core boosting. With `blaze`, the default, the native worker threads are restricted to the cores above the lowest capacity class while a socket or the TUN interface delivers data faster than the tunnel forwards it, and are released 250 ms after the last such signal. With `breeze` the scheduler places them freely. Devices with uniform cores or unreadable capacities are never restricted.

## Gateway detection and throughput test

The suspending `probeGateway(network)` sends a protected DNS query for `gateway.anywhere.invalid` to the Anywhere gateway resolver at 198.19.0.1 and returns whether a gateway answered within one second. Probe only when gateway detection is enabled and the underlying network is not cellular, and pass the result as `isBehindGateway` in the network context JSON.

`throughputTestAddress()` returns 198.19.16.1. While `beginThroughputTest(durationSeconds)` is armed, at most 120 seconds, TCP and UDP traffic to that address bypasses routing and blocking policies and is relayed directly to the same port on 127.0.0.1, where the app runs its test server. Outside that window, connections to the address are refused. `endThroughputTest()` disarms it early.

## Connection and traffic snapshots

`stats()` returns cumulative counters since the tunnel started. `resetStats()` zeroes those counters and the traffic ledger and returns the fresh snapshot; open connection and flow counts are unaffected.

`connectionMetrics()` returns `dialMs`, `handshakeMs`, `avgDialMs` and `avgHandshakeMs` for the default proxy. Each nullable `UInt` measures milliseconds from the start of the attempt to the server response or first payload. Null means no sample, not a zero-millisecond measurement. Changing the default proxy clears these samples. `resetConnectionMetrics()` clears them explicitly.

`trafficLedger()` returns `totalBytesIn` (download), `totalBytesOut` (upload) and `routes: Map<String, TrafficCounts>`. Each route has `bytesIn` and `bytesOut`, all `ULong` byte counts. Keys use the routing storage format, including `direct` and `proxy:<UUID>`. The ledger spans profile switches until `resetTrafficLedger()` or a new tunnel. Both snapshot methods are synchronous and remain usable after `stop()` until the handle is closed.

## Request and runtime logs

The suspending `activeFlows()` and `recentFlows()` return `FlowRecord` values for open connections and for the 200 most recently closed ones. Each record carries the protocol, source and destination, sniffed or fake-IP domain, route key, state, timings in milliseconds and byte counts. `startedAtMs` is on the boot-time clock of `SystemClock.elapsedRealtime()`. `logs()` returns up to 50 `LogRecord` entries from the last five minutes, newest last, such as failed dials with their cause and the `requestId` of the matching flow; `report` is a printable multi-line form. Repeated identical entries keep only the newest copy. `clearLogs()` empties the log. Both log methods are synchronous and remain usable after `stop()`.
