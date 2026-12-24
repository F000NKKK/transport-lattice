//! macOS socket provider driven by Async Lattice kqueue readiness.
#![cfg(target_os = "macos")]
#![warn(missing_docs)]

mod acceleration;
pub use acceleration::DarwinUdpAcceleration;

pub use transport_lattice_backend_native::{
    Reactor, TcpConnection as DarwinTcpConnection, TcpListener as DarwinTcpListener, TcpReadHalf,
    TcpWriteHalf, UdpSocket as DarwinUdpSocket,
};

/// Native provider for this platform.
pub type DarwinProvider = transport_lattice_backend_native::NativeProvider<DarwinUdpAcceleration>;

/// Connected UDP socket with Darwin native acceleration.
pub type DarwinConnectedUdpSocket =
    transport_lattice_backend_native::ConnectedUdpSocket<DarwinUdpAcceleration>;
