//! Unix native sockets with executor-independent readiness.
//!
//! The Async Lattice reactor is an explicit backend dependency, not a requirement of the
//! protocol crates or provider contracts.
#![cfg(any(target_os = "linux", target_os = "macos"))]
#![warn(missing_docs)]

mod connect;
mod tcp;
mod udp;

pub use async_lattice::native::Reactor;
pub use tcp::{TcpConnection, TcpListener, TcpReadHalf, TcpWriteHalf};
pub use udp::{ConnectedUdpSocket, UdpSocket};

/// Native Unix provider for TCP connections, listeners and UDP sockets.
#[derive(Clone)]
pub struct UnixProvider {
    reactor: Reactor,
}

impl UnixProvider {
    /// Uses an application-owned Async Lattice reactor.
    pub fn new(reactor: Reactor) -> Self {
        Self { reactor }
    }
}

#[cfg(test)]
mod tests;
