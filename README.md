<div align="center">

<a id="top"></a>

# 🚚 Transport Lattice

### Borrowed transport codecs and native socket providers

[![CI](https://github.com/F000NKKK/transport-lattice/actions/workflows/ci.yml/badge.svg)](https://github.com/F000NKKK/transport-lattice/actions/workflows/ci.yml)
[![License: MPL 2.0](https://img.shields.io/badge/license-MPL--2.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024-orange.svg)](Cargo.toml)

🇺🇸 **English** | 🇷🇺 [Русский](README.ru.md)

[Architecture](ARCHITECTURE.md) • [Source](crates/) • [Development](#-development)

</div>

---

## 📖 Overview

Typed transport protocols and runtime-independent socket contracts. The workspace
contains TCP/UDP structural packet views, validated port ranges, and concrete-future
provider traits. Native providers use OS TCP/UDP sockets and report UDP truncation;
shared checksum helpers use IP Lattice 0.3.0, including segmented input without flattening.
Userspace transport state machines are not implemented.
`tcp::TcpSegment<B>` and `udp::UdpDatagram<B>` retain the caller's byte owner,
borrow the existing structural views, and return the original owner on error.
They require no specific allocator or runtime.

## Quick Start

```rust
use transport_lattice::model::PortRange;

let ports = PortRange::new(1024, 65535).unwrap();
assert!(ports.contains(8080));
```

## Native platform backends

The `linux`, `windows` and `macos` features select native socket providers.
They share TCP/UDP operation contracts and use the matching Async Lattice
reactor. No Tokio or async-io runtime is required. Transport uses the published Async
Lattice 0.5.0 release from crates.io, pinned to a single runtime type identity. Native socket support
must pass the real loopback tests on each OS before release.

For a multithreaded application, obtain a worker through Async Lattice's
ThreadPoolHandle and construct a NativeProvider with that worker's reactor.
Spawn related socket futures through the same worker's RuntimeHandle.

Native TCP writers accept ordered borrowed slices through the shared Async
Lattice vectored-write contract. The OS may write only a prefix; the shared
helper advances the descriptors and retries without flattening the data.

Native TCP reads append into the full available spare capacity of caller-owned
buffers, without imposing an internal 8 KiB chunk limit or allocating storage.
Short reads and EOF retain their usual stream semantics.
A concrete native TCP connection implements AsyncRead and AsyncWrite directly
for sequential I/O; split only when both halves need independent owners.

## 🛠️ Development

```sh
cargo check --workspace
cargo test --workspace
```

See the architecture and repository CI for the supported feature matrix.
