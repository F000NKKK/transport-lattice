//! macOS socket provider driven by Async Lattice kqueue readiness.
#![cfg(target_os = "macos")]
#![warn(missing_docs)]

pub use transport_lattice_backend_native::{
    ConnectedUdpSocket as DarwinConnectedUdpSocket, NativeProvider as DarwinProvider, Reactor,
    TcpConnection as DarwinTcpConnection, TcpListener as DarwinTcpListener, TcpReadHalf,
    TcpWriteHalf, UdpSocket as DarwinUdpSocket,
};
