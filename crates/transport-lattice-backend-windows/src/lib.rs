//! Windows socket provider driven by Async Lattice Winsock readiness.
#![cfg(target_os = "windows")]
#![warn(missing_docs)]

pub use transport_lattice_backend_native::{
    ConnectedUdpSocket as WindowsConnectedUdpSocket, Reactor,
    TcpConnection as WindowsTcpConnection, TcpListener as WindowsTcpListener, TcpReadHalf,
    TcpWriteHalf, UdpSocket as WindowsUdpSocket,
};

/// Native provider for this platform.
pub type WindowsProvider = transport_lattice_backend_native::NativeProvider<
    transport_lattice_backend_native::acceleration::NoUdpAcceleration,
>;
