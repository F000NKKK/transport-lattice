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
pub struct NativeProvider<D = acceleration::NoUdpAcceleration> {
    reactor: Reactor,
    driver: std::marker::PhantomData<D>,
}

impl<D: acceleration::UdpAcceleration> NativeProvider<D> {
    /// Uses an application-owned Async Lattice reactor.
    pub fn new(reactor: Reactor) -> Self {
        Self {
            reactor,
            driver: std::marker::PhantomData,
        }
    }
}

impl<D: acceleration::UdpAcceleration> Clone for NativeProvider<D> {
    fn clone(&self) -> Self {
        Self::new(self.reactor.clone())
    }
}

#[cfg(test)]
mod tests;
