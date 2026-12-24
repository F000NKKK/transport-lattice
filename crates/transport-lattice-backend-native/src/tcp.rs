use std::{
    io::{self, IoSlice, Read, Write},
    net::{SocketAddr, TcpListener as StdTcpListener, TcpStream},
    sync::Arc,
};

use async_lattice::io::{AsyncRead, AsyncWrite};
use async_lattice::native::Registered;
use transport_lattice_platform::{TcpBind, TcpConnection as ConnectionContract, TcpConnector};

use crate::NativeProvider;

/// Connected native TCP socket.
pub struct TcpConnection(Registered<TcpStream>);

/// Native TCP listener.
pub struct TcpListener(Registered<StdTcpListener>);

/// Read half of a reactor-registered TCP socket.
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

impl AsyncRead for TcpReadHalf {
    async fn read_append(&mut self, buffer: &mut Vec<u8>) -> io::Result<usize> {
        let start = buffer.len();
        let spare = (buffer.capacity() - start).min(8192);
        if spare == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        // Restore the original length on WouldBlock before suspension.
        self.0
            .read_with(|mut socket| {
                buffer.resize(start + spare, 0);
                let result = socket.read(&mut buffer[start..]);
                buffer.truncate(start + result.as_ref().copied().unwrap_or(0));
                result
            })
            .await
    }
}

impl AsyncWrite for TcpWriteHalf {
    async fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.0.write_with(|mut socket| socket.write(buffer)).await
    }

    async fn write_vectored<'a>(&'a mut self, buffers: &'a [IoSlice<'a>]) -> io::Result<usize> {
        // Leading empty descriptors must not consume the OS iovec budget.
        let Some(first) = buffers.iter().position(|buffer| !buffer.is_empty()) else {
            return Ok(0);
        };
        self.0
            .write_with(|mut socket| socket.write_vectored(&buffers[first..]))
            .await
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
