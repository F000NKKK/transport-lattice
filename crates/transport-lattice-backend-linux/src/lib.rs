//! Linux native socket provider using the shared Unix socket implementation.
#![cfg(target_os = "linux")]
#![warn(missing_docs)]

pub use transport_lattice_backend_native::{
    Reactor,
    TcpConnection as LinuxTcpConnection, TcpListener as LinuxTcpListener, TcpReadHalf,
    TcpWriteHalf, UdpSocket as LinuxUdpSocket,
};

mod acceleration;
pub use acceleration::LinuxUdpAcceleration;

/// Linux native provider with UDP acceleration.
pub type LinuxProvider = transport_lattice_backend_native::NativeProvider<LinuxUdpAcceleration>;
/// Connected Linux UDP socket.
pub type LinuxConnectedUdpSocket = transport_lattice_backend_native::ConnectedUdpSocket<LinuxUdpAcceleration>;

#[cfg(test)]
mod tests;
