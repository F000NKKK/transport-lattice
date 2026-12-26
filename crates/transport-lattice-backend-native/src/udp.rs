use std::{
    io,
    net::{SocketAddr, UdpSocket as StdUdpSocket},
};

use async_lattice::native::Registered;
use transport_lattice_platform::{
    ConnectedUdpSocket as ConnectedContract, OwnedDatagram, ReceivedDatagram, UdpBind, UdpConnect,
};

use crate::{
    NativeProvider,
    sys::{recv_connected_datagram, recv_datagram},
};

use crate::acceleration::{NoUdpAcceleration, UdpAcceleration};
use std::marker::PhantomData;

/// Native UDP socket. The native receive path distinguishes truncated packets
/// from exact-fit packets without a temporary payload allocation.
pub struct UdpSocket(Registered<StdUdpSocket>);

impl<D: UdpAcceleration> UdpBind for NativeProvider<D> {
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
        recv_owned_registered(&self.0, owner, None).await
    }
}

/// Connected native UDP socket. The kernel filters incoming peers.
pub struct ConnectedUdpSocket<D = NoUdpAcceleration>(
    Registered<StdUdpSocket>,
    PhantomData<D>,
    UdpCapabilities,
    Option<SocketAddr>,
);

impl<D: UdpAcceleration> UdpConnect for NativeProvider<D> {
    type Socket = ConnectedUdpSocket<D>;

    async fn connect(&self, local: SocketAddr, remote: SocketAddr) -> io::Result<Self::Socket> {
        let socket = StdUdpSocket::bind(local)?;
        socket.set_nonblocking(true)?;
        socket.connect(remote)?;
        D::prepare_socket(&socket)?;
        let capabilities = D::capabilities(&socket);
        let peer = if cfg!(target_os = "linux") && D::STABLE_CONNECTED_PEER {
            Some(socket.peer_addr()?)
        } else {
            None
        };
        Ok(ConnectedUdpSocket(
            self.reactor.register(socket)?,
            PhantomData,
            capabilities,
            peer,
        ))
    }
}

impl<D: UdpAcceleration> ConnectedContract for ConnectedUdpSocket<D> {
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
            .read_with(|socket| recv_connected_datagram(socket, buffer, self.3))
            .await
    }
    async fn recv_owned<'a, B>(&'a self, owner: B) -> io::Result<OwnedDatagram<B>>
    where
        B: AsRef<[u8]> + AsMut<[u8]> + Send + 'a,
    {
        recv_owned_registered(&self.0, owner, self.3).await
    }
}

async fn recv_owned_registered<B>(
    source: &Registered<StdUdpSocket>,
    owner: B,
    peer: Option<SocketAddr>,
) -> io::Result<OwnedDatagram<B>>
where
    B: AsRef<[u8]> + AsMut<[u8]> + Send,
{
    source
        .read_owned(owner, |socket, buffer| {
            let datagram = recv_connected_datagram(socket, buffer, peer)?;
            Ok((datagram.len, datagram))
        })
        .await
}

impl<D: UdpAcceleration> ConnectedUdpSocket<D> {
    /// Sends a native UDP segmentation request.
    ///
    /// Each resulting datagram contains at most `segment_size` payload bytes.
    /// The kernel may segment in software or delegate to the network device.
    /// Unsupported requests return the native error without a silent fallback.
    /// This operation does not guarantee hardware execution.
    async fn send_segmented_native(&self, data: &[u8], segment_size: u16) -> io::Result<()> {
        if !self.supports(UdpCapabilities::SEGMENTED_SEND) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if segment_size == 0 || data.is_empty() || data.len() > usize::from(u16::MAX) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let written = self
            .0
            .write_with(|socket| D::send_segmented(socket, data, segment_size))
            .await?;
        if written != data.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
}

/// Dedicated connected UDP receiver with native coalescing enabled.
/// Ordinary receive methods are deliberately not exposed.
pub struct CoalescedUdpSocket<D: UdpAcceleration = NoUdpAcceleration>(
    ConnectedUdpSocket<D>,
    D::CoalescedState,
);

impl<D: UdpAcceleration> ConnectedUdpSocket<D> {
    /// Consumes the ordinary socket and enables native coalescing.
    fn enable_coalesced_native(self) -> io::Result<CoalescedUdpSocket<D>> {
        if !self.supports(UdpCapabilities::COALESCED_RECEIVE) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        let state = D::enable_coalescing(self.0.get_ref())?;
        Ok(CoalescedUdpSocket(self, state))
    }
}

impl<D: UdpAcceleration> CoalescedUdpSocket<D> {
    /// Receives a coalesced payload without allocating or copying in userspace.
    /// Truncated payload or ancillary metadata is rejected.
    async fn receive_native(&self, buffer: &mut [u8]) -> io::Result<CoalescedDatagrams> {
        if buffer.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.0
            .0
            .read_with(|socket| D::recv_coalesced(socket, &self.1, buffer))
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

impl<D: UdpAcceleration> NativeProvider<D> {
    /// Registers an application-owned connected UDP socket with this reactor.
    /// Ownership transfers to the provider and nonblocking mode is enabled.
    pub fn adopt_connected_udp(&self, socket: StdUdpSocket) -> io::Result<ConnectedUdpSocket<D>> {
        socket.peer_addr()?;
        socket.set_nonblocking(true)?;
        D::prepare_socket(&socket)?;
        let capabilities = D::capabilities(&socket);
        Ok(ConnectedUdpSocket(
            self.reactor.register(socket)?,
            PhantomData,
            capabilities,
            None,
        ))
    }
}

impl<D: UdpAcceleration> ConnectedUdpSocket<D> {
    /// Sends a prefix of independent datagrams through the backend.
    ///
    /// Returns the number accepted by the kernel; callers must retry only
    /// the remaining suffix. Empty datagrams are supported. The backend
    /// determines the maximum number submitted per call.
    async fn send_batch_native(&self, packets: &[&[u8]]) -> io::Result<usize> {
        if !self.supports(UdpCapabilities::BATCH_SEND) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if packets.is_empty() {
            return Ok(0);
        }
        self.0
            .write_with(|socket| D::send_batch(socket, packets))
            .await
    }
}

use transport_lattice_platform::acceleration::{
    AcceleratedUdpSend, CapabilityProvider, CoalescedDatagrams, CoalescedUdpReceive,
    EnableCoalescedReceive, UdpCapabilities,
};

impl<D: UdpAcceleration> CapabilityProvider for ConnectedUdpSocket<D> {
    type Set = UdpCapabilities;

    fn capabilities(&self) -> Self::Set {
        self.2
    }
}

impl<D: UdpAcceleration> AcceleratedUdpSend for ConnectedUdpSocket<D> {
    async fn send_segmented(&self, payload: &[u8], segment_size: u16) -> io::Result<()> {
        self.send_segmented_native(payload, segment_size).await
    }

    async fn send_batch(&self, packets: &[&[u8]]) -> io::Result<usize> {
        self.send_batch_native(packets).await
    }
}

impl<D: UdpAcceleration> EnableCoalescedReceive for ConnectedUdpSocket<D> {
    type Receiver = CoalescedUdpSocket<D>;

    fn into_coalesced(self) -> io::Result<Self::Receiver> {
        self.enable_coalesced_native()
    }
}

impl<D: UdpAcceleration> CoalescedUdpReceive for CoalescedUdpSocket<D> {
    async fn recv_coalesced(&self, buffer: &mut [u8]) -> io::Result<CoalescedDatagrams> {
        self.receive_native(buffer).await
    }
}

impl<D: UdpAcceleration> transport_lattice_platform::acceleration::AcceleratedUdpReceive
    for ConnectedUdpSocket<D>
{
    fn allocate_receive_slot(
        &self,
        capacity: usize,
    ) -> io::Result<transport_lattice_platform::acceleration::OwnedReceiveSlot> {
        if !self.supports(UdpCapabilities::BATCH_RECEIVE) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        transport_lattice_platform::acceleration::OwnedReceiveSlot::from_storage(
            D::allocate_batch_receive_buffer(capacity)?,
            capacity,
        )
    }

    async fn recv_owned_batch<'a>(
        &'a self,
        slots: &'a mut [transport_lattice_platform::acceleration::OwnedReceiveSlot],
    ) -> io::Result<usize> {
        if !self.supports(UdpCapabilities::BATCH_RECEIVE) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if slots.is_empty() {
            return Ok(0);
        }
        self.0
            .read_with(|socket| D::recv_owned_batch(socket, slots))
            .await
    }

    async fn recv_batch<'a>(
        &'a self,
        slots: &'a mut [transport_lattice_platform::acceleration::ReceiveSlot<'_>],
    ) -> io::Result<usize> {
        if !self.supports(UdpCapabilities::BATCH_RECEIVE) {
            return Err(io::ErrorKind::Unsupported.into());
        }
        if slots.is_empty() {
            return Ok(0);
        }
        self.0
            .read_with(|socket| D::recv_batch(socket, slots))
            .await
    }
}
