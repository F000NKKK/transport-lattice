use std::{
    io,
    net::{SocketAddr, UdpSocket as StdUdpSocket},
};

use async_lattice::native::Registered;
use transport_lattice_platform::{
    ConnectedUdpSocket as ConnectedContract, OwnedDatagram, ReceivedDatagram, UdpBind, UdpConnect,
};

use crate::{NativeProvider, sys::recv_datagram};

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::send_segmented_linux;
#[cfg(target_os = "linux")]
use linux::{recv_gro_linux, send_batch_linux, udp_option_supported};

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
    async fn send_segmented_native(&self, data: &[u8], segment_size: u16) -> io::Result<()> {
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

/// Dedicated connected UDP receiver with native coalescing enabled.
/// Ordinary receive methods are deliberately not exposed.
pub struct CoalescedUdpSocket(ConnectedUdpSocket);

#[cfg(target_os = "linux")]
impl ConnectedUdpSocket {
    /// Consumes the ordinary socket and enables Linux UDP GRO.
    fn into_gro(self) -> io::Result<CoalescedUdpSocket> {
        use std::{mem, os::fd::AsRawFd};
        let enabled: libc::c_int = 1;
        // SAFETY: the option points to an initialized integer of the given size.
        let result = unsafe {
            libc::setsockopt(
                self.0.get_ref().as_raw_fd(),
                libc::IPPROTO_UDP,
                104, // Linux UAPI UDP_GRO.
                (&enabled as *const libc::c_int).cast(),
                mem::size_of_val(&enabled) as libc::socklen_t,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(CoalescedUdpSocket(self))
    }
}

impl CoalescedUdpSocket {
    /// Receives a coalesced payload without allocating or copying in userspace.
    /// Truncated payload or ancillary metadata is rejected.
    #[cfg(target_os = "linux")]
    async fn receive_native(&self, buffer: &mut [u8]) -> io::Result<CoalescedDatagrams> {
        if buffer.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.0
            .0
            .read_with(|socket| recv_gro_linux(socket, buffer))
            .await
    }

    /// Sends one ordinary datagram to the connected peer.
    pub async fn send(&self, data: &[u8]) -> io::Result<()> {
        self.0.send(data).await
    }

    /// Returns the local endpoint.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.0.local_addr()
    }
}

impl NativeProvider {
    /// Registers an application-owned connected UDP socket with this reactor.
    /// Ownership transfers to the provider and nonblocking mode is enabled.
    pub fn adopt_connected_udp(&self, socket: StdUdpSocket) -> io::Result<ConnectedUdpSocket> {
        socket.peer_addr()?;
        socket.set_nonblocking(true)?;
        Ok(ConnectedUdpSocket(self.reactor.register(socket)?))
    }
}

#[cfg(target_os = "linux")]
impl ConnectedUdpSocket {
    /// Sends a prefix of independent datagrams in one Linux sendmmsg call.
    ///
    /// Returns the number accepted by the kernel; callers must retry only
    /// the remaining suffix. Empty datagrams are supported. At most 64
    /// datagrams are submitted per call, without heap allocation.
    async fn send_batch_native(&self, packets: &[&[u8]]) -> io::Result<usize> {
        if packets.is_empty() {
            return Ok(0);
        }
        self.0
            .write_with(|socket| send_batch_linux(socket, packets))
            .await
    }
}

use transport_lattice_platform::acceleration::{
    AcceleratedUdpSend, CapabilityProvider, CapabilitySet, CoalescedDatagrams,
    CoalescedUdpReceive, EnableCoalescedReceive, UdpCapabilities,
};

impl CapabilityProvider for ConnectedUdpSocket {
    type Set = UdpCapabilities;

    fn capabilities(&self) -> Self::Set {
        #[cfg(target_os = "linux")]
        {
            let mut capabilities = UdpCapabilities::BATCH_SEND;
            if udp_option_supported(self.0.get_ref(), 103) {
                capabilities = capabilities | UdpCapabilities::SEGMENTED_SEND;
            }
            if udp_option_supported(self.0.get_ref(), 104) {
                capabilities = capabilities | UdpCapabilities::COALESCED_RECEIVE;
            }
            capabilities
        }
        #[cfg(not(target_os = "linux"))]
        {
            UdpCapabilities::empty()
        }
    }
}

impl AcceleratedUdpSend for ConnectedUdpSocket {
    #[cfg(target_os = "linux")]
    async fn send_segmented(&self, payload: &[u8], segment_size: u16) -> io::Result<()> {
        ConnectedUdpSocket::send_segmented_native(self, payload, segment_size).await
    }

    #[cfg(target_os = "linux")]
    async fn send_batch(&self, packets: &[&[u8]]) -> io::Result<usize> {
        ConnectedUdpSocket::send_batch_native(self, packets).await
    }
}

impl EnableCoalescedReceive for ConnectedUdpSocket {
    type Receiver = CoalescedUdpSocket;

    fn into_coalesced(self) -> io::Result<Self::Receiver> {
        #[cfg(target_os = "linux")]
        {
            self.into_gro()
        }
        #[cfg(not(target_os = "linux"))]
        {
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}

impl CoalescedUdpReceive for CoalescedUdpSocket {
    async fn recv_coalesced(&self, buffer: &mut [u8]) -> io::Result<CoalescedDatagrams> {
        #[cfg(target_os = "linux")]
        {
            self.receive_native(buffer).await
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = buffer;
            Err(io::ErrorKind::Unsupported.into())
        }
    }
}
