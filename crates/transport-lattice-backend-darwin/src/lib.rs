//! macOS socket provider driven by Async Lattice kqueue readiness.
#![cfg(target_os = "macos")]
#![warn(missing_docs)]

#[cfg(test)]
mod acceleration;

pub use transport_lattice_backend_native::{
    ConnectedUdpSocket as DarwinConnectedUdpSocket, Reactor, TcpConnection as DarwinTcpConnection,
    TcpListener as DarwinTcpListener, TcpReadHalf, TcpWriteHalf, UdpSocket as DarwinUdpSocket,
};

/// Native provider for this platform.
pub type DarwinProvider = transport_lattice_backend_native::NativeProvider<
    transport_lattice_backend_native::acceleration::NoUdpAcceleration,
>;
