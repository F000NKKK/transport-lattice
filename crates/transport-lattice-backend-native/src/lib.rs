//! Native sockets with executor-independent readiness.
//!
//! The Async Lattice reactor is an explicit backend dependency, not a requirement of the
//! protocol crates or provider contracts.
#![cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#![warn(missing_docs)]

/// Internal extension boundary for OS backend implementations.
#[doc(hidden)]
pub mod acceleration;

mod sys;
mod tcp;
mod udp;

pub use async_lattice::native::Reactor;
pub use tcp::{TcpConnection, TcpListener, TcpReadHalf, TcpWriteHalf};
pub use udp::{CoalescedUdpSocket, ConnectedUdpSocket, UdpSocket};

/// Native provider for TCP connections, listeners and UDP sockets.
#[derive(Clone)]
pub struct NativeProvider {
    reactor: Reactor,
}

impl NativeProvider {
    /// Uses an application-owned Async Lattice reactor.
    pub fn new(reactor: Reactor) -> Self {
        Self { reactor }
    }
}

#[cfg(test)]
mod tests;
