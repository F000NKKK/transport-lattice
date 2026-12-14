use std::{
    io,
    net::{SocketAddr, UdpSocket as StdUdpSocket},
};

use async_lattice::native::Registered;
use transport_lattice_platform::{
    ConnectedUdpSocket as ConnectedContract, ReceivedDatagram, UdpBind, UdpConnect,
};

use crate::{NativeProvider, sys::recv_datagram};

/// Native UDP socket. The native receive path distinguishes truncated packets
/// from exact-fit packets without a temporary payload allocation.
pub struct UdpSocket(Registered<StdUdpSocket>);

impl UdpBind for NativeProvider {
    type Socket = UdpSocket;

    async fn bind(&self, local: SocketAddr) -> io::Result<Self::Socket> {
        let socket = StdUdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        Ok(UdpSocket(self.reactor.register(socket)?))
    }
}

impl transport_lattice_platform::UdpSocket for UdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    async fn send_to(&self, data: &[u8], peer: SocketAddr) -> io::Result<()> {
        let written = self
            .0
            .write_with(|socket| socket.send_to(data, peer))
            .await?;
        if written != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    async fn recv_from(&self, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
        self.0
            .read_with(|socket| recv_datagram(socket, buffer))
            .await
    }
}

/// Connected native UDP socket. The kernel filters incoming peers.
pub struct ConnectedUdpSocket(Registered<StdUdpSocket>);

impl UdpConnect for NativeProvider {
    type Socket = ConnectedUdpSocket;

    async fn connect(&self, local: SocketAddr, remote: SocketAddr) -> io::Result<Self::Socket> {
        let socket = StdUdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        socket.connect(remote)?;
        Ok(ConnectedUdpSocket(self.reactor.register(socket)?))
    }
}

impl ConnectedContract for ConnectedUdpSocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().local_addr()
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.0.get_ref().peer_addr()
    }

    async fn send(&self, data: &[u8]) -> io::Result<()> {
        let written = self.0.write_with(|socket| socket.send(data)).await?;
        if written != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }

    async fn recv(&self, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
        self.0
            .read_with(|socket| recv_datagram(socket, buffer))
            .await
    }
}
