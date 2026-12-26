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
        let peer = if D::STABLE_CONNECTED_PEER {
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

#[test]
fn connected_udp_cached_and_decoded_paths_agree() -> io::Result<()> {
    use std::time::{Duration, Instant};

    let reactor = crate::Reactor::new()?;
    reactor.block_on_until(Instant::now() + Duration::from_secs(5), async {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = StdUdpSocket::bind(address)?;
            let sender = StdUdpSocket::bind(address)?;
            let peer = sender.local_addr()?;
            receiver.connect(peer)?;
            receiver.set_nonblocking(true)?;
            sender.connect(receiver.local_addr()?)?;
            let receiver = reactor.register(receiver)?;

            for packet in [&b"abc"[..], &b"abcde"[..], &b""[..]] {
                let capacity = 3;
                for cached in [None, Some(peer)] {
                    let mut storage = [0xa5; 8];
                    assert_eq!(sender.send(packet)?, packet.len());
                    // Loopback delivery is not necessarily complete when send
                    // returns. Exercise the same readiness path as the provider.
                    let received = receiver
                        .read_with(|socket| {
                            recv_connected_datagram(socket, &mut storage[..capacity], cached)
                        })
                        .await?;
                    assert_eq!(received.peer, peer);
                    assert_eq!(received.len, packet.len().min(capacity));
                    assert_eq!(received.truncated, packet.len() > capacity);
                    assert_eq!(&storage[..received.len], &packet[..received.len]);
                    assert_eq!(&storage[capacity..], &[0xa5; 5]);
                    // No second datagram was sent: both native paths must
                    // immediately report WouldBlock after consuming the packet.
                    let buffer = &mut storage[..capacity];
                    let result = recv_connected_datagram(receiver.get_ref(), buffer, cached);
                    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::WouldBlock);
                }
            }
        }
        Ok(())
    })?
}

#[test]
#[ignore = "connected UDP receive benchmark"]
fn connected_udp_receive_benchmark() {
    use std::time::{Duration, Instant};

    const MODES: [&str; 4] = [
        "borrowed_decoded",
        "borrowed_cached",
        "owned_decoded",
        "owned_cached",
    ];
    const ITERATIONS: usize = 1000;
    let reactor = crate::Reactor::new().unwrap();
    let provider = NativeProvider::<NoUdpAcceleration>::new(reactor.clone());
    println!("connected_udp,family,payload_bytes,mode,median_ns,min_ns,max_ns");

    reactor
        .block_on_until(Instant::now() + Duration::from_secs(60), async {
            for address in ["127.0.0.1:0", "[::1]:0"] {
                let local = address.parse().unwrap();
                let sender = StdUdpSocket::bind(local).unwrap();
                let peer = sender.local_addr().unwrap();
                let mut receiver = UdpConnect::connect(&provider, local, peer).await.unwrap();
                assert_eq!(receiver.3, Some(peer));
                sender.connect(receiver.local_addr().unwrap()).unwrap();

                for size in [64, 512, 1200] {
                    let packet = vec![0x5a; size];
                    let mut borrowed = vec![0; size];
                    let mut samples = [[0.0; 4]; 8];
                    for (round, sample) in samples.iter_mut().enumerate() {
                        for index in 0..MODES.len() {
                            let mode = (round + index) % MODES.len();
                            // Change only the receive path, not the socket,
                            // reactor, provider or address being measured.
                            receiver.3 = (mode % 2 == 1).then_some(peer);
                            let mut elapsed = Duration::ZERO;
                            for _ in 0..ITERATIONS {
                                assert_eq!(sender.send(&packet).unwrap(), size);
                                let received = if mode < 2 {
                                    let start = Instant::now();
                                    let received = receiver.recv(&mut borrowed).await.unwrap();
                                    elapsed += start.elapsed();
                                    assert_eq!(borrowed, packet);
                                    received
                                } else {
                                    let owner = vec![0; size].into_boxed_slice();
                                    let pointer = owner.as_ptr();
                                    let start = Instant::now();
                                    let (bytes, received) =
                                        receiver.recv_owned(owner).await.unwrap();
                                    elapsed += start.elapsed();
                                    assert_eq!(bytes.as_ref().as_ptr(), pointer);
                                    assert_eq!(bytes.as_ref(), packet.as_slice());
                                    received
                                };
                                assert_eq!(received.peer, peer);
                                assert_eq!(received.len, size);
                                assert!(!received.truncated);
                            }
                            sample[mode] = elapsed.as_secs_f64() * 1e9 / ITERATIONS as f64;
                        }
                    }

                    for (mode, name) in MODES.iter().enumerate() {
                        let mut values = samples.map(|sample| sample[mode]);
                        values.sort_by(f64::total_cmp);
                        println!(
                            "connected_udp,{address},{size},{name},{:.3},{:.3},{:.3}",
                            (values[3] + values[4]) / 2.0,
                            values[0],
                            values[7]
                        );
                    }
                }
            }
        })
        .unwrap();
}
