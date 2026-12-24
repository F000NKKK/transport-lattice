//! macOS socket provider driven by Async Lattice kqueue readiness.
#![cfg(target_os = "macos")]
#![warn(missing_docs)]

mod acceleration;
pub use acceleration::DarwinUdpAcceleration;

pub use transport_lattice_backend_native::{
    Reactor, TcpConnection as DarwinTcpConnection, TcpListener as DarwinTcpListener, TcpReadHalf,
    TcpWriteHalf, UdpSocket as DarwinUdpSocket,
};

/// Native provider for this platform.
pub type DarwinProvider = transport_lattice_backend_native::NativeProvider<DarwinUdpAcceleration>;

/// Connected UDP socket with Darwin native acceleration.
pub type DarwinConnectedUdpSocket =
    transport_lattice_backend_native::ConnectedUdpSocket<DarwinUdpAcceleration>;

#[test]
fn owned_udp_batch_receive_reuses_storage_and_preserves_boundaries() {
    use std::time::{Duration, Instant};
    use transport_lattice_platform::acceleration::{
        AcceleratedUdpReceive, CapabilityProvider, UdpCapabilities,
    };
    use transport_lattice_platform::{ConnectedUdpSocket, UdpConnect};

    let reactor = Reactor::new().unwrap();
    let provider = DarwinProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let local = local.parse().unwrap();
                let raw = std::net::UdpSocket::bind(local).unwrap();
                let receiver = UdpConnect::connect(&provider, local, raw.local_addr().unwrap())
                    .await
                    .unwrap();
                raw.connect(receiver.local_addr().unwrap()).unwrap();
                let sender = provider.adopt_connected_udp(raw).unwrap();
                if !receiver.supports(UdpCapabilities::BATCH_RECEIVE) {
                    continue;
                }
                assert_eq!(receiver.recv_owned_batch(&mut []).await.unwrap(), 0);
                let mut slots = [0, 4, 4, 4, 0]
                    .map(|capacity| receiver.allocate_receive_slot(capacity).unwrap());
                for slot in &mut slots {
                    let capacity = slot.capacity();
                    assert_eq!(slot.storage_mut().len(), capacity + 1);
                }
                let pointers = slots
                    .each_mut()
                    .map(|slot| slot.storage_mut().as_ptr() as usize);
                let packets: [&[u8]; 5] = [b"", b"abc", b"oversized", b"tail", b"x"];
                for _ in 0..2 {
                    for slot in &mut slots {
                        slot.len = usize::MAX;
                        slot.truncated = false;
                    }
                    for packet in packets {
                        sender.send(packet).await.unwrap();
                    }
                    let mut received = 0;
                    while received < slots.len() {
                        let count = receiver
                            .recv_owned_batch(&mut slots[received..])
                            .await
                            .unwrap();
                        assert!(count > 0);
                        received += count;
                        for slot in &slots[received..] {
                            assert_eq!(slot.len, usize::MAX);
                        }
                    }
                    for (slot, expected) in slots.iter().zip(packets) {
                        let copied = expected.len().min(slot.capacity());
                        assert_eq!(slot.len, copied);
                        assert_eq!(slot.truncated, expected.len() > copied);
                        assert_eq!(slot.payload(), &expected[..copied]);
                    }
                    assert_eq!(
                        slots
                            .each_mut()
                            .map(|slot| slot.storage_mut().as_ptr() as usize),
                        pointers
                    );
                }
            }
        })
        .unwrap();
}
