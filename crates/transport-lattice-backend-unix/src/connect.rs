use std::{
    io,
    mem::size_of,
    net::{SocketAddr, TcpStream},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
};

use async_lattice::native::{Reactor, Registered};
use async_lattice::readiness::{Interest, ReadySource};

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
