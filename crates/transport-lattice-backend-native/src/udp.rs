use std::{
    io,
    net::{SocketAddr, UdpSocket as StdUdpSocket},
};

use async_lattice::native::Registered;
use transport_lattice_platform::{
    ConnectedUdpSocket as ConnectedContract, OwnedDatagram, ReceivedDatagram, UdpBind, UdpConnect,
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
    async fn recv_from_owned<'a, B>(&'a self, owner: B) -> io::Result<OwnedDatagram<B>>
    where
        B: AsRef<[u8]> + AsMut<[u8]> + Send + 'a,
    {
        recv_owned_registered(&self.0, owner).await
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
    async fn recv_owned<'a, B>(&'a self, owner: B) -> io::Result<OwnedDatagram<B>>
    where
        B: AsRef<[u8]> + AsMut<[u8]> + Send + 'a,
    {
        recv_owned_registered(&self.0, owner).await
    }
}

async fn recv_owned_registered<B>(
    source: &Registered<StdUdpSocket>,
    owner: B,
) -> io::Result<OwnedDatagram<B>>
where
    B: AsRef<[u8]> + AsMut<[u8]> + Send,
{
    source
        .read_owned(owner, |socket, buffer| {
            let datagram = recv_datagram(socket, buffer)?;
            Ok((datagram.len, datagram))
        })
        .await
}

#[cfg(target_os = "linux")]
impl ConnectedUdpSocket {
    /// Sends a UDP segmentation offload request to the Linux kernel.
    ///
    /// Each resulting datagram contains at most `segment_size` payload bytes.
    /// The kernel may segment in software or delegate to the network device.
    /// Unsupported requests return the native error without a silent fallback.
    /// This operation does not guarantee hardware execution.
    pub async fn send_segmented(&self, data: &[u8], segment_size: u16) -> io::Result<()> {
        if segment_size == 0 || data.is_empty() || data.len() > usize::from(u16::MAX) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let written = self
            .0
            .write_with(|socket| send_segmented_linux(socket, data, segment_size))
            .await?;
        if written != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn send_segmented_linux(
    socket: &StdUdpSocket,
    data: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd, ptr};

    // cmsghdr alignment is required by CMSG_FIRSTHDR and CMSG_DATA.
    let mut control = [0usize; 8];
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: msghdr is a C structure whose zero representation initializes
    // unused pointers and lengths. All referenced buffers live through sendmsg.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(mem::size_of::<u16>() as u32) as _;
        let header = libc::CMSG_FIRSTHDR(&msg);
        if header.is_null() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = 103; // Linux UAPI UDP_SEGMENT.
        (*header).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
        ptr::write_unaligned(libc::CMSG_DATA(header).cast::<u16>(), segment_size);
        let result = libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT);
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    }
}
