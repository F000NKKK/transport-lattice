//! Linux native sockets with executor-independent readiness.
//!
//! The reactor is an explicit backend dependency, not a requirement of the
//! protocol crates or provider contracts.
#![cfg(target_os = "linux")]
#![warn(missing_docs)]

mod tcp;
mod udp;

pub use tcp::{LinuxTcpConnection, LinuxTcpListener, TcpReadHalf, TcpWriteHalf};
pub use udp::LinuxUdpSocket;

/// Native Linux provider for TCP connections, listeners and UDP sockets.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxProvider;

#[cfg(test)]
mod tests;
