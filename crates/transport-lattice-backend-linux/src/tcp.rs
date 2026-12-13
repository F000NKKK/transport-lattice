use std::{
    io::{self, Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    sync::Arc,
};

use async_lattice_backend_linux::Registered;
use async_lattice::io::{AsyncRead, AsyncWrite};
use transport_lattice_platform::{TcpBind, TcpConnection, TcpConnector};

use crate::LinuxProvider;

/// Connected native TCP socket.
pub struct LinuxTcpConnection(Registered<TcpStream>);

/// Native TCP listener.
pub struct LinuxTcpListener(Registered<TcpListener>);

/// Read half of a reactor-registered TCP socket.
pub struct TcpReadHalf(Arc<Registered<TcpStream>>);

/// Write half of the same socket, independently usable.
pub struct TcpWriteHalf(Arc<Registered<TcpStream>>);

impl TcpConnection for LinuxTcpConnection {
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

    async fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl TcpConnector for LinuxProvider {
    type Connection = LinuxTcpConnection;

    async fn connect(&self, remote: SocketAddr) -> io::Result<Self::Connection> {
        let socket = crate::connect::connect(&self.reactor, remote).await?;
        socket.get_ref().set_nodelay(true)?;
        Ok(LinuxTcpConnection(socket))
    }
}

impl TcpBind for LinuxProvider {
    type Listener = LinuxTcpListener;

    async fn bind(&self, local: SocketAddr) -> io::Result<Self::Listener> {
        let listener = TcpListener::bind(local)?;
        listener.set_nonblocking(true)?;
        let listener = self.reactor.register(listener)?;
        Ok(LinuxTcpListener(listener))
    }
}

impl transport_lattice_platform::TcpListener for LinuxTcpListener {
    type Connection = LinuxTcpConnection;

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    async fn accept(&self) -> io::Result<Self::Connection> {
        let (socket, _) = self.0.read_with(TcpListener::accept).await?;
        socket.set_nonblocking(true)?;
        socket.set_nodelay(true)?;
        Ok(LinuxTcpConnection(self.0.reactor().register(socket)?))
    }
}
