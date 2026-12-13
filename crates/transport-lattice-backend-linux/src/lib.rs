//! Linux native sockets with executor-independent readiness.
//!
//! The Async Lattice reactor is an explicit backend dependency, not a requirement of the
//! protocol crates or provider contracts.
#![cfg(target_os = "linux")]
#![warn(missing_docs)]

mod connect;
mod tcp;
mod udp;

pub use async_lattice::native::Reactor;
pub use tcp::{LinuxTcpConnection, LinuxTcpListener, TcpReadHalf, TcpWriteHalf};
pub use udp::{LinuxConnectedUdpSocket, LinuxUdpSocket};

/// Native Linux provider for TCP connections, listeners and UDP sockets.
#[derive(Clone)]
pub struct LinuxProvider {
    reactor: Reactor,
}

impl LinuxProvider {
    /// Uses an application-owned Async Lattice reactor.
    pub fn new(reactor: Reactor) -> Self {
        Self { reactor }
    }
}

#[cfg(test)]
mod tests;
