use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, UdpSocket},
    os::fd::AsRawFd,
};

use async_lattice::native::Registered;
use transport_lattice_platform::{ConnectedUdpSocket, ReceivedDatagram, UdpBind, UdpConnect};

use crate::LinuxProvider;

/// Native UDP socket. The Linux receive path distinguishes truncated packets
/// from exact-fit packets without a temporary payload allocation.
pub struct LinuxUdpSocket(Registered<UdpSocket>);

impl UdpBind for LinuxProvider {
    type Socket = LinuxUdpSocket;

    async fn bind(&self, local: SocketAddr) -> io::Result<Self::Socket> {
        let socket = UdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        Ok(LinuxUdpSocket(self.reactor.register(socket)?))
    }
}

impl transport_lattice_platform::UdpSocket for LinuxUdpSocket {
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

fn recv_datagram(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
    // SAFETY: sockaddr_storage is a C integer/byte storage type; zero is a
    // valid initial representation. The initialized buffer and address
    // storage remain valid and exclusively borrowed throughout recvfrom.
    let mut address: libc::sockaddr_storage = unsafe { zeroed() };
    let mut address_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    let full_len = loop {
        // SAFETY: fd belongs to the borrowed live socket; both output
        // pointers are valid for their supplied lengths. MSG_TRUNC returns
        // the complete datagram length without writing beyond buffer.len().
        let result = unsafe {
            libc::recvfrom(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                (&raw mut address).cast(),
                &raw mut address_len,
            )
        };
        if result >= 0 {
            break result as usize;
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        address_len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
    };

    let peer = decode_address(&address, address_len)?;
    Ok(ReceivedDatagram {
        peer,
        len: full_len.min(buffer.len()),
        truncated: full_len > buffer.len(),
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


/// Connected Linux UDP socket. The kernel filters incoming peers.
pub struct LinuxConnectedUdpSocket(Registered<UdpSocket>);

impl UdpConnect for LinuxProvider {
    type Socket = LinuxConnectedUdpSocket;

    async fn connect(&self, local: SocketAddr, remote: SocketAddr) -> io::Result<Self::Socket> {
        let socket = UdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        socket.connect(remote)?;
        Ok(LinuxConnectedUdpSocket(self.reactor.register(socket)?))
    }
}

impl ConnectedUdpSocket for LinuxConnectedUdpSocket {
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
