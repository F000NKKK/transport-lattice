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
