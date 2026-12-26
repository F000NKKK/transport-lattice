use std::{
    io,
    mem::{size_of, zeroed},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use async_lattice::native::{Reactor, Registered};
use async_lattice::readiness::{Interest, ReadySource};
use transport_lattice_platform::ReceivedDatagram;

pub(crate) async fn connect(
    reactor: &Reactor,
    remote: SocketAddr,
) -> io::Result<Registered<TcpStream>> {
    let domain = match remote {
        SocketAddr::V4(_) => libc::AF_INET,
        SocketAddr::V6(_) => libc::AF_INET6,
    };
    #[cfg(target_os = "linux")]
    let kind = libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC;
    #[cfg(target_os = "macos")]
    let kind = libc::SOCK_STREAM;
    // SAFETY: socket returns a new descriptor on success.
    let fd = unsafe { libc::socket(domain, kind, libc::IPPROTO_TCP) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: ownership of the new descriptor transfers to OwnedFd.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let socket = TcpStream::from(fd);
    socket.set_nonblocking(true)?;
    #[cfg(target_os = "macos")]
    configure_darwin(&socket)?;
    let result = match remote {
        SocketAddr::V4(addr) => {
            let raw = libc::sockaddr_in {
                #[cfg(target_os = "macos")]
                sin_len: size_of::<libc::sockaddr_in>() as u8,
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: addr.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(addr.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: raw is a valid initialized IPv4 address and the fd
            // remains owned throughout this nonblocking call.
            unsafe {
                libc::connect(
                    socket.as_raw_fd(),
                    (&raw const raw).cast(),
                    size_of::<libc::sockaddr_in>() as libc::socklen_t,
                )
            }
        }
        SocketAddr::V6(addr) => {
            let raw = libc::sockaddr_in6 {
                #[cfg(target_os = "macos")]
                sin6_len: size_of::<libc::sockaddr_in6>() as u8,
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: addr.port().to_be(),
                sin6_flowinfo: addr.flowinfo().to_be(),
                sin6_addr: libc::in6_addr {
                    s6_addr: addr.ip().octets(),
                },
                sin6_scope_id: addr.scope_id(),
            };
            // SAFETY: same ownership and initialization as IPv4.
            unsafe {
                libc::connect(
                    socket.as_raw_fd(),
                    (&raw const raw).cast(),
                    size_of::<libc::sockaddr_in6>() as libc::socklen_t,
                )
            }
        }
    };
    let pending = if result == 0 {
        false
    } else {
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(libc::EINPROGRESS | libc::EALREADY | libc::EINTR) => true,
            _ => return Err(error),
        }
    };
    let socket = reactor.register(socket)?;
    if pending {
        loop {
            socket.ready(Interest::Write).await?;
            if let Some(error) = socket.get_ref().take_error()? {
                return Err(error);
            }
            match socket.get_ref().peer_addr() {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::NotConnected => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(socket)
}

#[cfg(target_os = "macos")]
pub(crate) fn configure_darwin(socket: &TcpStream) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    let enabled: libc::c_int = 1;
    // SAFETY: the live socket and initialized option value remain valid.
    if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == -1
        || unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const enabled).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        } == -1
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Receives one connected Linux UDP datagram without decoding a peer address.
/// Returns the initialized prefix length and whether the datagram was truncated.
#[cfg(target_os = "linux")]
#[inline]
pub fn recv_connected_payload_linux(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<(usize, bool)> {
    loop {
        // SAFETY: recv writes at most buffer.len() bytes to the live buffer.
        // Linux MSG_TRUNC reports the full datagram length without writing
        // past the supplied capacity, including for zero-length buffers.
        let result = unsafe {
            libc::recv(
                socket.as_raw_fd(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                libc::MSG_DONTWAIT | libc::MSG_TRUNC,
            )
        };
        if result >= 0 {
            let len = result as usize;
            return Ok((len.min(buffer.len()), len > buffer.len()));
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

pub(crate) fn recv_datagram(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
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
    // SAFETY: all message pointers reference live exclusive output storage.
    let len = unsafe { recv_message(socket, &mut message) }?;
    let peer = decode_address(&address, message.msg_namelen)?;
    Ok(ReceivedDatagram {
        peer,
        len: len.min(buffer.len()),
        truncated: message.msg_flags & libc::MSG_TRUNC != 0 || len > buffer.len(),
    })
}

// SAFETY: message must point to live writable buffers of the declared lengths.
unsafe fn recv_message(socket: &UdpSocket, message: &mut libc::msghdr) -> io::Result<usize> {
    let name_capacity = message.msg_namelen;
    loop {
        // SAFETY: the caller guarantees valid message storage.
        let result = unsafe { libc::recvmsg(socket.as_raw_fd(), message, 0) };
        if result >= 0 {
            return Ok(result as usize);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
        message.msg_namelen = name_capacity;
        message.msg_flags = 0;
    }
}

#[cfg(target_os = "macos")]
pub(crate) fn recv_connected_payload(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<(usize, bool)> {
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: zero is a valid initial C msghdr representation, and all
    // pointers passed to recvmsg remain live. No peer address is requested.
    let mut message: libc::msghdr = unsafe { zeroed() };
    message.msg_iov = &raw mut iov;
    message.msg_iovlen = 1;
    // Darwin reports truncation in the output flags, not by using Linux's
    // input MSG_TRUNC convention.
    // SAFETY: the message references the exclusive caller buffer.
    let len = unsafe { recv_message(socket, &mut message) }?;
    Ok((
        len.min(buffer.len()),
        message.msg_flags & libc::MSG_TRUNC != 0 || len > buffer.len(),
    ))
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

pub(crate) fn recv_stream(
    socket: &TcpStream,
    buffer: &mut [std::mem::MaybeUninit<u8>],
) -> io::Result<usize> {
    let capacity = buffer.len().min(i32::MAX as usize);
    loop {
        // SAFETY: the live nonblocking socket writes at most capacity bytes
        // into exclusive storage; no initialized Rust slice is constructed.
        let result =
            unsafe { libc::recv(socket.as_raw_fd(), buffer.as_mut_ptr().cast(), capacity, 0) };
        if result >= 0 {
            let count = result as usize;
            if count > capacity {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(count);
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
