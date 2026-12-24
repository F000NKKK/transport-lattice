//! Socket provider contracts, independent of native backends.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use std::{future::Future, io, net::SocketAddr};

use async_lattice::io::{AsyncRead, AsyncWrite, Buffer};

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

/// Original receive allocation narrowed to its payload, with datagram metadata.
pub type OwnedDatagram<B> = (Buffer<B>, ReceivedDatagram);

fn finish_owned_receive<B: AsRef<[u8]>>(
    owner: B,
    datagram: ReceivedDatagram,
) -> io::Result<OwnedDatagram<B>> {
    let mut buffer = Buffer::new(owner);
    buffer
        .retain(0..datagram.len)
        .map_err(|_| io::ErrorKind::InvalidData)?;
    Ok((buffer, datagram))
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

    /// Receives into a nonempty initialized owner, returning its received prefix.
    ///
    /// The mutable and immutable views must address the same bytes. The buffer
    /// is moved, not copied; errors and cancellation drop it. Inspect the
    /// returned metadata for truncation even when the prefix fills the buffer.
    fn recv_from_owned<'a, B>(
        &'a self,
        mut owner: B,
    ) -> impl Future<Output = io::Result<OwnedDatagram<B>>> + Send + 'a
    where
        B: AsRef<[u8]> + AsMut<[u8]> + Send + 'a,
    {
        async move {
            let buffer = owner.as_mut();
            if buffer.is_empty() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let datagram = self.recv_from(buffer).await?;
            finish_owned_receive(owner, datagram)
        }
    }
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

    /// Receives from the connected peer into an initialized nonempty owner.
    ///
    /// The mutable and immutable views must address the same bytes. The buffer
    /// is moved, not copied; errors and cancellation drop it. Inspect the
    /// returned metadata for truncation even when the prefix fills the buffer.
    fn recv_owned<'a, B>(
        &'a self,
        mut owner: B,
    ) -> impl Future<Output = io::Result<OwnedDatagram<B>>> + Send + 'a
    where
        B: AsRef<[u8]> + AsMut<[u8]> + Send + 'a,
    {
        async move {
            let buffer = owner.as_mut();
            if buffer.is_empty() {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let datagram = self.recv(buffer).await?;
            finish_owned_receive(owner, datagram)
        }
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Waker},
    };

    struct MockUdp {
        len: usize,
        peer: SocketAddr,
        reads: AtomicUsize,
    }

    impl UdpSocket for MockUdp {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.peer)
        }

        async fn send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<()> {
            Ok(())
        }

        async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
            self.reads.fetch_add(1, Ordering::Relaxed);
            buffer[0] = 42;
            Ok(ReceivedDatagram {
                peer: self.peer,
                len: self.len,
                truncated: false,
            })
        }
    }

    impl ConnectedUdpSocket for MockUdp {
        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.peer)
        }

        fn peer_addr(&self) -> io::Result<SocketAddr> {
            Ok(self.peer)
        }

        async fn send(&self, _: &[u8]) -> io::Result<()> {
            Ok(())
        }

        async fn recv(&self, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
            self.recv_from(buffer).await
        }
    }

    #[test]
    fn connected_owned_receive_preserves_owner_and_checks_length() {
        let peer = "127.0.0.1:42".parse().unwrap();
        let mut socket = MockUdp {
            len: 1,
            peer,
            reads: AtomicUsize::new(0),
        };
        let owner = vec![0; 8].into_boxed_slice();
        let pointer = owner.as_ptr();
        let (buffer, info) = ready(socket.recv_owned(owner)).unwrap();
        assert_eq!(buffer.as_ref(), &[42]);
        assert_eq!(buffer.as_ref().as_ptr(), pointer);
        assert_eq!(info.peer, peer);
        assert_eq!(
            ready(socket.recv_owned(Vec::new())).unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(socket.reads.load(Ordering::Relaxed), 1);
        socket.len = 9;
        assert_eq!(
            ready(socket.recv_owned([0; 8])).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(socket.reads.load(Ordering::Relaxed), 2);
    }

    fn ready<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("mock unexpectedly suspended"),
        }
    }

    #[test]
    fn cancelled_owned_receive_drops_owner_once() {
        struct Owner<'a> {
            bytes: [u8; 8],
            drops: &'a AtomicUsize,
        }

        impl AsRef<[u8]> for Owner<'_> {
            fn as_ref(&self) -> &[u8] {
                &self.bytes
            }
        }

        impl AsMut<[u8]> for Owner<'_> {
            fn as_mut(&mut self) -> &mut [u8] {
                &mut self.bytes
            }
        }

        impl Drop for Owner<'_> {
            fn drop(&mut self) {
                self.drops.fetch_add(1, Ordering::Relaxed);
            }
        }

        struct PendingUdp;

        impl UdpSocket for PendingUdp {
            fn local_addr(&self) -> io::Result<SocketAddr> {
                Ok("127.0.0.1:42".parse().unwrap())
            }

            async fn send_to(&self, _: &[u8], _: SocketAddr) -> io::Result<()> {
                Ok(())
            }

            async fn recv_from(&self, _: &mut [u8]) -> io::Result<ReceivedDatagram> {
                std::future::pending().await
            }
        }

        let drops = AtomicUsize::new(0);
        let socket = PendingUdp;
        {
            let owner = Owner {
                bytes: [0; 8],
                drops: &drops,
            };
            let mut future = std::pin::pin!(socket.recv_from_owned(owner));
            assert!(
                future
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            assert_eq!(drops.load(Ordering::Relaxed), 0);
        }
        assert_eq!(drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn owned_receive_preserves_empty_and_truncated_datagram_metadata() {
        let peer = "127.0.0.1:42".parse().unwrap();
        for (len, truncated) in [(0, false), (3, false), (3, true)] {
            let owner = vec![42; 3].into_boxed_slice();
            let pointer = owner.as_ptr();
            let info = ReceivedDatagram {
                peer,
                len,
                truncated,
            };
            let (buffer, returned) = finish_owned_receive(owner, info).unwrap();
            assert_eq!(returned, info);
            assert_eq!(buffer.as_ref(), &[42; 3][..len]);
            assert_eq!(buffer.as_ref().as_ptr(), pointer);
        }
    }

    #[test]
    fn default_owned_udp_checks_metadata_and_rejects_empty_storage_before_reading() {
        let peer = "127.0.0.1:42".parse().unwrap();
        let mut socket = MockUdp {
            len: 1,
            peer,
            reads: AtomicUsize::new(0),
        };
        let owner = vec![0; 3].into_boxed_slice();
        let pointer = owner.as_ptr();
        let (bytes, info) = ready(socket.recv_from_owned(owner)).unwrap();
        assert_eq!(bytes.as_ref(), &[42]);
        assert_eq!(bytes.as_ref().as_ptr(), pointer);
        assert_eq!(info.peer, peer);
        assert_eq!(
            ready(socket.recv_from_owned(Vec::new()))
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(socket.reads.load(Ordering::Relaxed), 1);

        socket.len = 4;
        assert_eq!(
            ready(socket.recv_from_owned([0; 3])).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(socket.reads.load(Ordering::Relaxed), 2);
    }
}

/// Portable optional UDP acceleration contracts.
pub mod acceleration;
