use crate::{LinuxProvider, Reactor};
use std::time::{Duration, Instant};
use transport_lattice_platform::{ConnectedUdpSocket, UdpBind, UdpConnect, UdpSocket};
#[cfg(target_os = "linux")]
#[test]
fn udp_segmentation_preserves_datagrams_and_short_tail() {
    let reactor = Reactor::new().unwrap();
    let provider = LinuxProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let local = local.parse().unwrap();
                let receiver = UdpBind::bind(&provider, local).await.unwrap();
                let sender = UdpConnect::connect(&provider, local, receiver.local_addr().unwrap())
                    .await
                    .unwrap();
                let payload: Vec<u8> = (0..3073).map(|i| (i % 251) as u8).collect();
                for (data, size) in [(&payload[..], 0), (&[][..], 1024)] {
                    assert_eq!(
                        sender.send_segmented(data, size).await.unwrap_err().kind(),
                        std::io::ErrorKind::InvalidInput
                    );
                }
                sender.send_segmented(&payload, 1024).await.unwrap();
                let mut buffer = [0u8; 1024];
                for expected in payload.chunks(1024) {
                    let received = receiver.recv_from(&mut buffer).await.unwrap();
                    assert_eq!(received.peer, sender.local_addr().unwrap());
                    assert!(!received.truncated);
                    assert_eq!(received.len, expected.len());
                    assert_eq!(&buffer[..received.len], expected);
                }
                sender.send(b"ordinary").await.unwrap();
                let received = receiver.recv_from(&mut buffer).await.unwrap();
                assert_eq!(&buffer[..received.len], b"ordinary");
            }
        })
        .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn udp_gro_preserves_gso_payload_and_ordinary_datagrams() {
    let reactor = Reactor::new().unwrap();
    let provider = LinuxProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let local = local.parse().unwrap();
                let sender = UdpBind::bind(&provider, local).await.unwrap();
                let receiver = UdpConnect::connect(&provider, local, sender.local_addr().unwrap())
                    .await
                    .unwrap()
                    .into_coalesced()
                    .unwrap();
                sender
                    .send_to(b"ordinary", receiver.local_addr().unwrap())
                    .await
                    .unwrap();
                let mut buffer = [0u8; 8192];
                let received = receiver.recv_coalesced(&mut buffer).await.unwrap();
                assert_eq!(received.segment_size, None);
                assert_eq!(&buffer[..received.len], b"ordinary");
                // Use a connected pair with fixed source and destination ports.
                let first = std::net::UdpSocket::bind(local).unwrap();
                let receiver = UdpConnect::connect(&provider, local, first.local_addr().unwrap())
                    .await
                    .unwrap()
                    .into_coalesced()
                    .unwrap();
                first.connect(receiver.local_addr().unwrap()).unwrap();
                let payload: Vec<u8> = (0..3073).map(|i| (i % 251) as u8).collect();
                crate::acceleration::send_segmented_linux(&first, &payload, 1024).unwrap();
                let mut position = 0;
                let mut datagrams = 0;
                while position < payload.len() {
                    let received = receiver.recv_coalesced(&mut buffer).await.unwrap();
                    assert!(received.len > 0);
                    let size = received.segment_size.unwrap_or(received.len);
                    for packet in buffer[..received.len].chunks(size) {
                        let end = position + packet.len();
                        assert_eq!(packet, &payload[position..end]);
                        assert_eq!(packet.len(), (payload.len() - position).min(1024));
                        position = end;
                        datagrams += 1;
                    }
                }
                assert_eq!(datagrams, 4);
                first.send(b"oversized").unwrap();
                assert_eq!(
                    receiver
                        .recv_coalesced(&mut buffer[..2])
                        .await
                        .unwrap_err()
                        .kind(),
                    std::io::ErrorKind::InvalidData
                );
            }
        })
        .unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn udp_batch_preserves_variable_lengths_and_empty_datagrams() {
    let reactor = Reactor::new().unwrap();
    let provider = LinuxProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let local = local.parse().unwrap();
                let receiver = UdpBind::bind(&provider, local).await.unwrap();
                let sender = UdpConnect::connect(&provider, local, receiver.local_addr().unwrap())
                    .await
                    .unwrap();
                assert_eq!(sender.send_batch(&[]).await.unwrap(), 0);
                let packets: [&[u8]; 4] = [b"a", b"", b"longer", b"tail"];
                let mut sent = 0;
                while sent < packets.len() {
                    let count = sender.send_batch(&packets[sent..]).await.unwrap();
                    assert!(count > 0);
                    sent += count;
                }
                let mut buffer = [0; 16];
                for packet in packets {
                    let received = receiver.recv_from(&mut buffer).await.unwrap();
                    assert!(!received.truncated);
                    assert_eq!(&buffer[..received.len], packet);
                }
            }
        })
        .unwrap();
}

#[cfg(target_os = "linux")]
use transport_lattice_platform::acceleration::{
    AcceleratedUdpSend, CoalescedUdpReceive, EnableCoalescedReceive,
};

#[test]
fn udp_batch_receive_preserves_boundaries_and_truncation() {
    use transport_lattice_platform::acceleration::{
        AcceleratedUdpReceive, CapabilityProvider, ReceiveSlot, UdpCapabilities,
    };

    let reactor = Reactor::new().unwrap();
    let provider = LinuxProvider::new(reactor.clone());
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
                assert!(receiver.supports(UdpCapabilities::BATCH_RECEIVE));
                assert_eq!(receiver.recv_batch(&mut []).await.unwrap(), 0);
                let packets: [&[u8]; 4] = [b"", b"abc", b"oversized", b"tail"];
                let mut sent = 0;
                while sent < packets.len() {
                    let count = sender.send_batch(&packets[sent..]).await.unwrap();
                    assert!(count > 0);
                    sent += count;
                }
                let mut storage = [[0u8; 4]; 4];
                let mut slots = storage.each_mut().map(|buffer| ReceiveSlot {
                    buffer,
                    len: usize::MAX,
                    truncated: false,
                });
                let mut received = 0;
                while received < packets.len() {
                    let count = receiver.recv_batch(&mut slots[received..]).await.unwrap();
                    assert!(count > 0);
                    received += count;
                    for slot in &slots[received..] {
                        assert_eq!(slot.len, usize::MAX);
                    }
                }
                for (slot, expected) in slots.iter().zip(packets) {
                    let copied = expected.len().min(slot.buffer.len());
                    assert_eq!(slot.len, copied);
                    assert_eq!(slot.truncated, expected.len() > copied);
                    assert_eq!(&slot.buffer[..copied], &expected[..copied]);
                }
                sender.send(b"next").await.unwrap();
                let mut buffer = [0; 4];
                let result = receiver.recv(&mut buffer).await.unwrap();
                assert_eq!(result.len, 4);
                assert!(!result.truncated);
                assert_eq!(&buffer, b"next");
            }
        })
        .unwrap();
}

#[test]
fn adopted_udp_socket_restores_ordinary_datagram_semantics() {
    use std::{mem, os::fd::AsRawFd};

    let reactor = Reactor::new().unwrap();
    let provider = LinuxProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let local = local.parse().unwrap();
                let raw = std::net::UdpSocket::bind(local).unwrap();
                let receiver = UdpBind::bind(&provider, local).await.unwrap();
                raw.connect(receiver.local_addr().unwrap()).unwrap();
                let segment_size: libc::c_int = 64;
                // SAFETY: the option points to a live initialized integer.
                let result = unsafe {
                    libc::setsockopt(
                        raw.as_raw_fd(),
                        libc::IPPROTO_UDP,
                        103,
                        (&segment_size as *const libc::c_int).cast(),
                        mem::size_of_val(&segment_size) as libc::socklen_t,
                    )
                };
                assert_eq!(result, 0, "{}", std::io::Error::last_os_error());
                let sender = provider.adopt_connected_udp(raw).unwrap();
                let payload = [42u8; 128];
                sender.send(&payload).await.unwrap();
                let mut buffer = [0; 128];
                let received = receiver.recv_from(&mut buffer).await.unwrap();
                assert_eq!(received.len, payload.len());
                assert!(!received.truncated);
                assert_eq!(buffer, payload);
            }
        })
        .unwrap();
}

#[test]
fn owned_udp_batch_receive_reuses_storage_and_preserves_boundaries() {
    use transport_lattice_platform::acceleration::{
        AcceleratedUdpReceive, CapabilityProvider, UdpCapabilities,
    };

    let reactor = Reactor::new().unwrap();
    let provider = LinuxProvider::new(reactor.clone());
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
                assert!(receiver.supports(UdpCapabilities::BATCH_RECEIVE));
                assert_eq!(receiver.recv_owned_batch(&mut []).await.unwrap(), 0);
                let mut slots = [0, 4, 4, 4, 0]
                    .map(|capacity| receiver.allocate_receive_slot(capacity).unwrap());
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

#[test]
fn udp_singleton_batch_preserves_metadata_on_would_block() -> std::io::Result<()> {
    use crate::LinuxUdpAcceleration;
    use std::{io::ErrorKind, net::UdpSocket, slice};
    use transport_lattice_backend_native::acceleration::UdpAcceleration;
    use transport_lattice_platform::acceleration::{OwnedReceiveSlot, ReceiveSlot};

    for address in ["127.0.0.1:0", "[::1]:0"] {
        let sender = UdpSocket::bind(address)?;
        let receiver = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.connect(sender.local_addr()?)?;
        assert_eq!(LinuxUdpAcceleration::send_batch(&sender, &[])?, 0);
        let cases: [(&[u8], usize); 5] = [
            (b"", 0),
            (b"x", 0),
            (b"abc", 4),
            (b"abcd", 4),
            (b"oversized", 4),
        ];
        for (packet, capacity) in cases {
            let copied = packet.len().min(capacity);
            let truncated = packet.len() > capacity;

            let mut buffer = vec![0xa5; capacity];
            let mut borrowed = ReceiveSlot {
                buffer: &mut buffer,
                len: usize::MAX,
                truncated: !truncated,
            };
            assert_eq!(LinuxUdpAcceleration::send_batch(&sender, &[packet])?, 1);
            assert_eq!(LinuxUdpAcceleration::recv_batch(&receiver, &mut [])?, 0);
            assert_eq!(
                LinuxUdpAcceleration::recv_batch(&receiver, slice::from_mut(&mut borrowed))?,
                1
            );
            assert_eq!(borrowed.len, copied);
            assert_eq!(borrowed.truncated, truncated);
            assert_eq!(&borrowed.buffer[..copied], &packet[..copied]);
            borrowed.len = usize::MAX;
            borrowed.truncated = !truncated;
            assert_eq!(
                LinuxUdpAcceleration::recv_batch(&receiver, slice::from_mut(&mut borrowed))
                    .unwrap_err()
                    .kind(),
                ErrorKind::WouldBlock
            );
            assert_eq!(borrowed.len, usize::MAX);
            assert_eq!(borrowed.truncated, !truncated);
            assert_eq!(&borrowed.buffer[..copied], &packet[..copied]);

            let mut owned = OwnedReceiveSlot::from_storage(vec![0xa5; capacity + 4], capacity)?;
            let pointer = owned.storage_mut().as_ptr();
            assert_eq!(LinuxUdpAcceleration::send_batch(&sender, &[packet])?, 1);
            assert_eq!(
                LinuxUdpAcceleration::recv_owned_batch(&receiver, &mut [])?,
                0
            );
            assert_eq!(
                LinuxUdpAcceleration::recv_owned_batch(&receiver, slice::from_mut(&mut owned))?,
                1
            );
            assert_eq!(owned.len, copied);
            assert_eq!(owned.truncated, truncated);
            assert_eq!(owned.payload(), &packet[..copied]);
            assert_eq!(&owned.storage_mut()[capacity..], &[0xa5; 4]);
            owned.len = usize::MAX;
            owned.truncated = !truncated;
            assert_eq!(
                LinuxUdpAcceleration::recv_owned_batch(&receiver, slice::from_mut(&mut owned))
                    .unwrap_err()
                    .kind(),
                ErrorKind::WouldBlock
            );
            assert_eq!(owned.len, usize::MAX);
            assert_eq!(owned.truncated, !truncated);
            assert_eq!(&owned.storage_mut()[..copied], &packet[..copied]);
            assert_eq!(&owned.storage_mut()[capacity..], &[0xa5; 4]);
            assert_eq!(owned.storage_mut().as_ptr(), pointer);
        }
    }
    Ok(())
}

#[test]
fn udp_batch_partial_receive_preserves_unused_slots() -> std::io::Result<()> {
    use crate::LinuxUdpAcceleration;
    use std::{io::ErrorKind, net::UdpSocket};
    use transport_lattice_backend_native::acceleration::UdpAcceleration;
    use transport_lattice_platform::acceleration::{OwnedReceiveSlot, ReceiveSlot};

    for address in ["127.0.0.1:0", "[::1]:0"] {
        let sender = UdpSocket::bind(address)?;
        let receiver = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.connect(sender.local_addr()?)?;
        for capacity in [2, 3, 4, 5, 8, 9, 16, 17, 32, 33, 64] {
            let packets: [&[u8]; 2] = [b"", b"oversized"];
            let mut storage = vec![[0xa5; 4]; capacity];
            let mut borrowed: Vec<_> = storage
                .iter_mut()
                .map(|buffer| ReceiveSlot {
                    buffer,
                    len: usize::MAX,
                    truncated: false,
                })
                .collect();
            let mut owned: Vec<_> = (0..capacity)
                .map(|_| OwnedReceiveSlot::from_storage(vec![0xa5; 8], 4))
                .collect::<std::io::Result<_>>()?;

            assert_eq!(LinuxUdpAcceleration::send_batch(&sender, &packets)?, 2);
            assert_eq!(
                LinuxUdpAcceleration::recv_batch(&receiver, &mut borrowed)?,
                2
            );
            assert_eq!(borrowed[0].len, 0);
            assert!(!borrowed[0].truncated);
            assert_eq!(borrowed[1].len, 4);
            assert!(borrowed[1].truncated);
            assert_eq!(&borrowed[1].buffer[..], b"over");
            assert_eq!(
                LinuxUdpAcceleration::recv_batch(&receiver, &mut borrowed[2..])
                    .unwrap_or_else(|error| {
                        assert_eq!(error.kind(), ErrorKind::WouldBlock);
                        0
                    }),
                0
            );
            for slot in &borrowed[2..] {
                assert_eq!(slot.len, usize::MAX);
                assert!(!slot.truncated);
                assert_eq!(&slot.buffer[..], &[0xa5; 4]);
            }

            assert_eq!(LinuxUdpAcceleration::send_batch(&sender, &packets)?, 2);
            assert_eq!(
                LinuxUdpAcceleration::recv_owned_batch(&receiver, &mut owned)?,
                2
            );
            assert_eq!(owned[0].len, 0);
            assert!(!owned[0].truncated);
            assert_eq!(owned[1].payload(), b"over");
            assert!(owned[1].truncated);
            for slot in &mut owned[2..] {
                assert_eq!(slot.len, usize::MAX);
                assert!(!slot.truncated);
                assert_eq!(slot.storage_mut(), &[0xa5; 8]);
            }
        }
    }
    Ok(())
}

#[test]
fn udp_batch_caps_single_syscall_at_sixty_four() -> std::io::Result<()> {
    use crate::LinuxUdpAcceleration;
    use std::net::UdpSocket;
    use transport_lattice_backend_native::acceleration::UdpAcceleration;
    use transport_lattice_platform::acceleration::ReceiveSlot;

    for address in ["127.0.0.1:0", "[::1]:0"] {
        let sender = UdpSocket::bind(address)?;
        let receiver = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.connect(sender.local_addr()?)?;
        let packets = [[42u8; 1]; 65];
        let slices = packets.each_ref().map(|packet| &packet[..]);
        assert_eq!(LinuxUdpAcceleration::send_batch(&sender, &slices)?, 64);
        assert_eq!(
            LinuxUdpAcceleration::send_batch(&sender, &slices[64..])?,
            1
        );

        let mut storage = [[0u8; 1]; 65];
        let mut slots = storage.each_mut().map(|buffer| ReceiveSlot {
            buffer,
            len: usize::MAX,
            truncated: false,
        });
        let mut received = LinuxUdpAcceleration::recv_batch(&receiver, &mut slots)?;
        assert!((1..=64).contains(&received));
        while received < 64 {
            let count = LinuxUdpAcceleration::recv_batch(&receiver, &mut slots[received..64])?;
            assert!(count > 0);
            received += count;
        }
        assert_eq!(slots[64].len, usize::MAX);
        assert_eq!(
            LinuxUdpAcceleration::recv_batch(&receiver, &mut slots[64..])?,
            1
        );
        for slot in &slots {
            assert_eq!(slot.len, 1);
            assert!(!slot.truncated);
            assert_eq!(&slot.buffer[..], &[42]);
        }
    }
    Ok(())
}
