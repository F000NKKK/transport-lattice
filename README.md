# Transport Lattice

Typed transport protocols and runtime-independent socket contracts. The initial workspace contains TCP/UDP structural packet views, validated port ranges, and concrete-future provider traits using Async Lattice. The optional Linux backend uses native TCP/UDP sockets with Async Lattice epoll readiness and reports UDP truncation. Windows/Darwin backends, checksums and userspace transport state machines are not implemented yet. Enable the facade's `native` feature on Linux and supply an explicitly driven Async Lattice reactor.

[Architecture](ARCHITECTURE.md) · [Русский](README.ru.md)

## Native platform backends

The `linux`, `windows` and `macos` features select native socket providers.
They share TCP/UDP operation contracts and use the matching Async Lattice
reactor. No Tokio or async-io runtime is required. Native socket support
must pass the real loopback tests on each OS before release.
