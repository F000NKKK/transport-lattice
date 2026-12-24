//! Windows socket provider driven by Async Lattice Winsock readiness.
#![cfg(target_os = "windows")]
#![warn(missing_docs)]

pub use transport_lattice_backend_native::{
    Reactor,
    TcpConnection as WindowsTcpConnection, TcpListener as WindowsTcpListener, TcpReadHalf,
    TcpWriteHalf, UdpSocket as WindowsUdpSocket,
};

mod acceleration;

pub use acceleration::WindowsUdpAcceleration;

/// Connected UDP socket using the Windows acceleration driver.
pub type WindowsConnectedUdpSocket =
    transport_lattice_backend_native::ConnectedUdpSocket<WindowsUdpAcceleration>;

/// Native provider for this platform.
pub type WindowsProvider = transport_lattice_backend_native::NativeProvider<WindowsUdpAcceleration>;
