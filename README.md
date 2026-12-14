# Transport Lattice

Typed transport protocols and runtime-independent socket contracts. The workspace
contains TCP/UDP structural packet views, validated port ranges, and concrete-future
provider traits. Native providers use OS TCP/UDP sockets and report UDP truncation;
packet checksum helpers and userspace transport state machines are not implemented.

[Architecture](ARCHITECTURE.md) · [Русский](README.ru.md)

## Native platform backends

The `linux`, `windows` and `macos` features select native socket providers.
They share TCP/UDP operation contracts and use the matching Async Lattice
reactor. No Tokio or async-io runtime is required. Native socket support
must pass the real loopback tests on each OS before release.

For a multithreaded application, obtain a worker through Async Lattice's
ThreadPoolHandle and construct a NativeProvider with that worker's reactor.
Spawn related socket futures through the same worker's RuntimeHandle.

Native TCP writers accept ordered borrowed slices through the shared Async
Lattice vectored-write contract. The OS may write only a prefix; the shared
helper advances the descriptors and retries without flattening the data.
