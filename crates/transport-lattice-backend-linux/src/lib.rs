//! Linux native socket provider using the shared Unix socket implementation.
#![cfg(target_os = "linux")]
#![warn(missing_docs)]

pub use transport_lattice_backend_unix::{
    ConnectedUdpSocket as LinuxConnectedUdpSocket, Reactor, TcpConnection as LinuxTcpConnection,
    TcpListener as LinuxTcpListener, TcpReadHalf, TcpWriteHalf, UdpSocket as LinuxUdpSocket,
    UnixProvider as LinuxProvider,
};
