//! Socket provider contracts, independent of native backends.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{future::Future, io, net::SocketAddr};

use async_lattice::io::{AsyncRead, AsyncWrite};

/// An established byte stream with independently usable halves.
///
/// Splitting transfers ownership without requiring a second native socket.
/// Implementations must support simultaneous reads and writes.
pub trait TcpConnection: Send {
    /// Concrete asynchronous reader.
    type Reader: AsyncRead + 'static;
    /// Concrete asynchronous writer.
    type Writer: AsyncWrite + 'static;

    /// Local endpoint.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Remote endpoint.
    fn peer_addr(&self) -> io::Result<SocketAddr>;

    /// Transfers the two halves to their owners.
    fn split(self) -> (Self::Reader, Self::Writer);
}

/// Connects TCP streams through a replaceable provider.
///
/// No hidden executor or blocking I/O. Dropping the connect future must
/// abandon its attempt and release any socket it has not returned.
/// Callers apply absolute deadlines using Async Lattice clocks.
pub trait TcpConnector: Send + Sync {
    /// Concrete established connection.
    type Connection: TcpConnection;

    /// Establishes a connection to a resolved endpoint.
    fn connect(
        &self,
        remote: SocketAddr,
    ) -> impl Future<Output = io::Result<Self::Connection>> + Send + '_;
}

/// Bound TCP listener, permitting an independent accept loop.
pub trait TcpListener: Send + Sync {
    /// Concrete accepted connection.
    type Connection: TcpConnection;

    /// Local endpoint, including the actual bound port.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Accepts one connection. Cancellation must not leak a connection.
    fn accept(&self) -> impl Future<Output = io::Result<Self::Connection>> + Send + '_;
}

/// Creates a native or userspace listener.
pub trait TcpBind: Send + Sync {
    /// Concrete listener.
    type Listener: TcpListener;

    /// Binds and starts listening on a local endpoint.
    fn bind(
        &self,
        local: SocketAddr,
    ) -> impl Future<Output = io::Result<Self::Listener>> + Send + '_;
}

/// Received datagram metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReceivedDatagram {
    /// Sender endpoint.
    pub peer: SocketAddr,
    /// Number of initialized bytes written into the destination.
    pub len: usize,
    /// True if the datagram did not fit in the destination.
    pub truncated: bool,
}

/// Bound UDP socket with one independently usable receive operation.
///
/// Datagrams are atomic: a send succeeds for the whole datagram or returns
/// an error. Receive distinguishes truncation from an exact fit. Empty
/// datagrams are valid, not EOF. Dropping a future must not expose invalid
/// bytes or mix a datagram with the next receive operation.
pub trait UdpSocket: Send + Sync {
    /// Bound local endpoint.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Sends one complete borrowed datagram.
    fn send_to<'a>(
        &'a self,
        data: &'a [u8],
        peer: SocketAddr,
    ) -> impl Future<Output = io::Result<()>> + Send + 'a;

    /// Receives one datagram into caller-owned storage.
    /// The caller provides one receive buffer per concurrent operation.
    fn recv_from<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<ReceivedDatagram>> + Send + 'a;
}

/// Opens a UDP socket using the selected provider.
pub trait UdpBind: Send + Sync {
    /// Concrete bound socket.
    type Socket: UdpSocket;

    /// Binds a datagram socket.
    fn bind(&self, local: SocketAddr)
    -> impl Future<Output = io::Result<Self::Socket>> + Send + '_;
}

/// A connected UDP socket. The backend must enforce the selected peer
/// on receive; truncated datagrams are still reported explicitly.
pub trait ConnectedUdpSocket: Send + Sync {
    /// Actual bound local endpoint.
    fn local_addr(&self) -> io::Result<SocketAddr>;

    /// Connected remote endpoint.
    fn peer_addr(&self) -> io::Result<SocketAddr>;

    /// Sends one complete datagram to the connected peer.
    fn send<'a>(&'a self, data: &'a [u8]) -> impl Future<Output = io::Result<()>> + Send + 'a;

    /// Receives one datagram from the connected peer.
    fn recv<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<ReceivedDatagram>> + Send + 'a;
}

/// Creates a connected UDP socket without blocking an executor.
/// Cancellation must release an unreturned socket.
pub trait UdpConnect: Send + Sync {
    /// Concrete connected socket.
    type Socket: ConnectedUdpSocket;

    /// Binds locally and associates the remote peer.
    fn connect(
        &self,
        local: SocketAddr,
        remote: SocketAddr,
    ) -> impl Future<Output = io::Result<Self::Socket>> + Send + '_;
}
