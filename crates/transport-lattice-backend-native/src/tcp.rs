use std::{
    io::{self, IoSlice, Write},
    net::{SocketAddr, TcpListener as StdTcpListener, TcpStream},
    sync::Arc,
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use async_lattice::native::Registered;
use transport_lattice_platform::{TcpBind, TcpConnection as ConnectionContract, TcpConnector};

use crate::NativeProvider;

/// Connected native TCP socket.
///
/// Use the Async Lattice read and write traits directly for sequential I/O
/// without allocating the shared owner used by `split`. Split only when
/// independently owned reader and writer tasks are required.
pub struct TcpConnection(Registered<TcpStream>);

/// Native TCP listener.
pub struct TcpListener(Registered<StdTcpListener>);

/// Read half of a reactor-registered TCP socket.
/// Reads append into caller-provided spare capacity without an internal chunk limit.
pub struct TcpReadHalf(Arc<Registered<TcpStream>>);

/// Write half of the same socket, independently usable.
pub struct TcpWriteHalf(Arc<Registered<TcpStream>>);

impl ConnectionContract for TcpConnection {
    type Reader = TcpReadHalf;
    type Writer = TcpWriteHalf;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().peer_addr()
    }

    fn split(self) -> (Self::Reader, Self::Writer) {
        let socket = Arc::new(self.0);
        (TcpReadHalf(Arc::clone(&socket)), TcpWriteHalf(socket))
    }
}

async fn read_append(socket: &Registered<TcpStream>, buffer: &mut Vec<u8>) -> io::Result<usize> {
    let start = buffer.len();
    if start == buffer.capacity() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    socket
        .read_with(|socket| {
            let count = crate::sys::recv_stream(socket, buffer.spare_capacity_mut())?;
            // SAFETY: recv_stream initializes exactly the returned prefix.
            unsafe { buffer.set_len(start + count) };
            Ok(count)
        })
        .await
}

async fn write_stream(socket: &Registered<TcpStream>, buffer: &[u8]) -> io::Result<usize> {
    socket.write_with(|mut socket| socket.write(buffer)).await
}

async fn write_vectored(
    socket: &Registered<TcpStream>,
    buffers: &[IoSlice<'_>],
) -> io::Result<usize> {
    // Leading empty descriptors must not consume the OS iovec budget.
    let Some(first) = buffers.iter().position(|buffer| !buffer.is_empty()) else {
        return Ok(0);
    };
    socket
        .write_with(|mut socket| socket.write_vectored(&buffers[first..]))
        .await
}

impl AsyncRead for TcpConnection {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        read_append(&self.0, buffer).await
    }
}

impl AsyncWrite for TcpConnection {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        write_stream(&self.0, buffer).await
    }

    async fn write_vectored<'a>(&'a mut self, buffers: &'a [IoSlice<'a>]) -> io::Result<usize> {
        write_vectored(&self.0, buffers).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl AsyncRead for TcpReadHalf {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        read_append(&self.0, buffer).await
    }
}

impl AsyncWrite for TcpWriteHalf {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        write_stream(&self.0, buffer).await
    }

    async fn write_vectored<'a>(&'a mut self, buffers: &'a [IoSlice<'a>]) -> io::Result<usize> {
        write_vectored(&self.0, buffers).await
    }

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<D: crate::acceleration::UdpAcceleration> TcpConnector for NativeProvider<D> {
    type Connection = TcpConnection;

    async fn connect(&self, remote: SocketAddr) -> io::Result<Self::Connection> {
        let socket = crate::sys::connect(&self.reactor, remote).await?;
        socket.get_ref().set_nodelay(true)?;
        Ok(TcpConnection(socket))
    }
}

impl<D: crate::acceleration::UdpAcceleration> TcpBind for NativeProvider<D> {
    type Listener = TcpListener;

    async fn bind(&self, local: SocketAddr) -> io::Result<Self::Listener> {
        let listener = StdTcpListener::bind(local)?;
        listener.set_nonblocking(true)?;
        let listener = self.reactor.register(listener)?;
        Ok(TcpListener(listener))
    }
}

impl transport_lattice_platform::TcpListener for TcpListener {
    type Connection = TcpConnection;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    async fn accept(&self) -> io::Result<Self::Connection> {
        let (socket, _) = self.0.read_with(StdTcpListener::accept).await?;
        socket.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        crate::sys::configure_darwin(&socket)?;
        socket.set_nodelay(true)?;
        Ok(TcpConnection(self.0.reactor().register(socket)?))
    }
}
