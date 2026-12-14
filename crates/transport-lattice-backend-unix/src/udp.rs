use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket as StdUdpSocket},
    os::fd::AsRawFd,
};

use async_lattice::native::Registered;
use transport_lattice_platform::{
    ConnectedUdpSocket as ConnectedContract, ReceivedDatagram, UdpBind, UdpConnect,
};

use crate::UnixProvider;

/// Native UDP socket. The native receive path distinguishes truncated packets
/// from exact-fit packets without a temporary payload allocation.
pub struct UdpSocket(Registered<StdUdpSocket>);

impl UdpBind for UnixProvider {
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

fn recv_datagram(socket: &StdUdpSocket, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
    // SAFETY: sockaddr_storage is a C integer/byte storage type; zero is a
    // valid initial representation. The initialized buffer and address
    // storage remain valid and exclusively borrowed throughout recvfrom.
    let mut address: libc::sockaddr_storage = unsafe { zeroed() };
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: all fields are initialized before recvmsg reads them.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_name = (&raw mut address).cast();
    message.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    let len = loop {
        // SAFETY: the live socket and exclusive output buffers remain valid.
        let result = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
        if result >= 0 {
            break result as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        message.msg_namelen = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        message.msg_flags = 0;
    };
    let peer = decode_address(&address, message.msg_namelen)?;
    Ok(ReceivedDatagram {
        peer,
        len: len.min(buffer.len()),
        truncated: message.msg_flags & libc::MSG_TRUNC != 0 || len > buffer.len(),
    })
}

fn decode_address(
    storage: &libc::sockaddr_storage,
    len: libc::socklen_t,
) -> io::Result<SocketAddr> {
    if (len as usize) > size_of::<libc::sockaddr_storage>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    match i32::from(storage.ss_family) {
        libc::AF_INET if len as usize >= size_of::<libc::sockaddr_in>() => {
            // SAFETY: sockaddr_storage has sufficient alignment and size,
            // the family and returned length identify an IPv4 sockaddr, and
            // the storage was initialized before the system call.
            let addr = unsafe { &*(&raw const *storage).cast::<libc::sockaddr_in>() };
            Ok(SocketAddrV4::new(
                Ipv4Addr::from(addr.sin_addr.s_addr.to_ne_bytes()),
                u16::from_be(addr.sin_port),
            )
            .into())
        }
        libc::AF_INET6 if len as usize >= size_of::<libc::sockaddr_in6>() => {
            // SAFETY: same guarantees as the IPv4 branch, for sockaddr_in6.
            let addr = unsafe { &*(&raw const *storage).cast::<libc::sockaddr_in6>() };
            Ok(SocketAddrV6::new(
                Ipv6Addr::from(addr.sin6_addr.s6_addr),
                u16::from_be(addr.sin6_port),
                u32::from_be(addr.sin6_flowinfo),
                addr.sin6_scope_id,
            )
            .into())
        }
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

/// Connected native UDP socket. The kernel filters incoming peers.
pub struct ConnectedUdpSocket(Registered<StdUdpSocket>);

impl UdpConnect for UnixProvider {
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
