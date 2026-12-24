use std::{
    net::SocketAddr,
    time::{Duration, Instant},
};

use async_lattice::io::{AsyncRead, write_all};
use transport_lattice_platform::{
    ConnectedUdpSocket, TcpBind, TcpConnection, TcpConnector, TcpListener, UdpBind, UdpConnect,
    UdpSocket,
};

use super::{NativeProvider, Reactor};

#[test]
fn tcp_loopback_splits_without_copying_payload() {
    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let server = listener.local_addr().unwrap();
            let client = TcpConnector::connect(&provider, server).await.unwrap();
            let accepted = listener.accept().await.unwrap();
            assert_eq!(accepted.peer_addr().unwrap(), client.local_addr().unwrap());
            let (mut reader, _) = accepted.split();
            let (_, mut writer) = client.split();
            write_all(&mut writer, b"abc").await.unwrap();
            let mut bytes = Vec::with_capacity(16);
            bytes.push(42);
            let ptr = bytes.as_ptr();
            while bytes.len() < 4 {
                assert_ne!(reader.read_append(&mut bytes).await.unwrap(), 0);
            }
            assert_eq!(bytes, [42, b'a', b'b', b'c']);
            assert_eq!(bytes.as_ptr(), ptr);
        })
        .unwrap();
}

#[test]
fn tcp_vectored_write_crosses_slice_boundaries_and_accepts_empty_input() {
    use async_lattice::io::{AsyncWrite, write_all_vectored};
    use std::io::IoSlice;

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let client = TcpConnector::connect(&provider, listener.local_addr().unwrap())
                .await
                .unwrap();
            let (_, mut writer) = client.split();
            let (mut reader, _) = listener.accept().await.unwrap().split();
            assert_eq!(writer.write_vectored(&[]).await.unwrap(), 0);
            assert_eq!(
                writer.write_vectored(&[IoSlice::new(b"")]).await.unwrap(),
                0
            );
            let ranges = &mut [
                IoSlice::new(b""),
                IoSlice::new(b"head"),
                IoSlice::new(b""),
                IoSlice::new(b"body"),
            ][..];
            let mut remaining = ranges;
            let written = writer.write_vectored(remaining).await.unwrap();
            assert!(
                (5..=8).contains(&written),
                "native write must pass beyond the first slice: {written}"
            );
            IoSlice::advance_slices(&mut remaining, written);
            write_all_vectored(&mut writer, remaining).await.unwrap();
            let mut received = Vec::with_capacity(8);
            while received.len() < 8 {
                assert_ne!(reader.read_append(&mut received).await.unwrap(), 0);
            }
            assert_eq!(received, b"headbody");
        })
        .unwrap();
}

async fn udp_exchange(provider: NativeProvider, local: SocketAddr) {
    let receiver = UdpBind::bind(&provider, local).await.unwrap();
    let sender = UdpBind::bind(&provider, local).await.unwrap();
    let address = receiver.local_addr().unwrap();
    let mut buffer = [0; 3];
    for (payload, expected_len, truncated) in [
        (&b"abc"[..], 3, false),
        (&b"abcd"[..], 3, true),
        (&b""[..], 0, false),
    ] {
        sender.send_to(payload, address).await.unwrap();
        let received = receiver.recv_from(&mut buffer).await.unwrap();
        assert_eq!(received.peer, sender.local_addr().unwrap());
        assert_eq!(received.len, expected_len);
        assert_eq!(received.truncated, truncated);
        assert_eq!(&buffer[..received.len], &payload[..received.len]);
    }
}

async fn owned_udp_exchange(provider: NativeProvider, local: SocketAddr) {
    let receiver = UdpBind::bind(&provider, local).await.unwrap();
    let sender = UdpBind::bind(&provider, local).await.unwrap();
    let address = receiver.local_addr().unwrap();
    let peer = sender.local_addr().unwrap();
    for (payload, expected_len, truncated) in [
        (&b"abc"[..], 3, false),
        (&b"abcd"[..], 3, true),
        (&b""[..], 0, false),
    ] {
        sender.send_to(payload, address).await.unwrap();
        let storage = vec![0xAA; 3].into_boxed_slice();
        let pointer = storage.as_ptr();
        let (bytes, received) = receiver.recv_from_owned(storage).await.unwrap();
        assert_eq!(received.peer, peer);
        assert_eq!(received.len, expected_len);
        assert_eq!(received.truncated, truncated);
        assert_eq!(bytes.as_ref(), &payload[..expected_len]);
        assert_eq!(bytes.as_ref().as_ptr(), pointer);
    }

    let connected = UdpConnect::connect(&provider, local, peer).await.unwrap();
    sender
        .send_to(b"abcd", connected.local_addr().unwrap())
        .await
        .unwrap();
    let storage = vec![0xAA; 3].into_boxed_slice();
    let pointer = storage.as_ptr();
    let (bytes, received) = connected.recv_owned(storage).await.unwrap();
    assert_eq!(received.peer, peer);
    assert_eq!(received.len, 3);
    assert!(received.truncated);
    assert_eq!(bytes.as_ref(), b"abc");
    assert_eq!(bytes.as_ref().as_ptr(), pointer);
}

#[test]
fn owned_udp_preserves_the_allocation_and_datagram_metadata() {
    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            owned_udp_exchange(provider.clone(), "127.0.0.1:0".parse().unwrap()).await;
            owned_udp_exchange(provider, "[::1]:0".parse().unwrap()).await;
        })
        .unwrap();
}

#[test]
fn udp_ipv4_exact_fit_truncation_and_empty_datagrams() {
    let reactor = Reactor::new().unwrap();
    reactor
        .block_on_until(
            Instant::now() + Duration::from_secs(5),
            udp_exchange(
                NativeProvider::new(reactor.clone()),
                "127.0.0.1:0".parse().unwrap(),
            ),
        )
        .unwrap();
}

#[test]
fn udp_ipv6_exact_fit_truncation_and_empty_datagrams() {
    let reactor = Reactor::new().unwrap();
    reactor
        .block_on_until(
            Instant::now() + Duration::from_secs(5),
            udp_exchange(
                NativeProvider::new(reactor.clone()),
                "[::1]:0".parse().unwrap(),
            ),
        )
        .unwrap();
}

#[test]
fn connected_udp_filters_unrelated_peers_and_reports_truncation() {
    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let peer = UdpBind::bind(&provider, local).await.unwrap();
            let outsider = UdpBind::bind(&provider, local).await.unwrap();
            let client = UdpConnect::connect(&provider, local, peer.local_addr().unwrap())
                .await
                .unwrap();
            client.send(b"query").await.unwrap();
            let mut buffer = [0; 8];
            let request = peer.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..request.len], b"query");
            outsider.send_to(b"wrong", request.peer).await.unwrap();
            peer.send_to(b"answer", request.peer).await.unwrap();
            let answer = client.recv(&mut buffer[..3]).await.unwrap();
            assert_eq!(answer.peer, peer.local_addr().unwrap());
            assert!(answer.truncated);
            assert_eq!(&buffer[..answer.len], b"ans");
            peer.send_to(b"", request.peer).await.unwrap();
            let empty = client.recv(&mut buffer).await.unwrap();
            assert_eq!(empty.len, 0);
            assert!(!empty.truncated);
        })
        .unwrap();
}

#[test]
fn tcp_round_trip_between_two_native_workers() {
    use std::{num::NonZeroUsize, sync::mpsc, thread};

    use async_lattice::{executor::TaskSpawner, native::ThreadPool, runtime::oneshot};

    let owner = ThreadPool::new(NonZeroUsize::new(2).unwrap()).unwrap();
    let pool = owner.handle();
    let server = pool.next_worker().unwrap();
    let client = pool.next_worker().unwrap();
    let (listen, address) = oneshot::channel();
    let (done, completed) = mpsc::channel();
    let server_done = done.clone();

    let provider = NativeProvider::new(server.reactor().clone());
    server.spawn_task(async move {
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        listen.send(listener.local_addr().unwrap()).unwrap();
        let connection = listener.accept().await.unwrap();
        let (mut reader, mut writer) = connection.split();
        let mut bytes = Vec::with_capacity(3);
        while bytes.len() < 3 {
            assert_ne!(reader.read_append(&mut bytes).await.unwrap(), 0);
        }
        assert_eq!(&bytes, b"ask");
        write_all(&mut writer, b"ack").await.unwrap();
        server_done.send(thread::current().id()).unwrap();
    });

    let provider = NativeProvider::new(client.reactor().clone());
    client.spawn_task(async move {
        let connection = TcpConnector::connect(&provider, address.await.unwrap())
            .await
            .unwrap();
        let (mut reader, mut writer) = connection.split();
        write_all(&mut writer, b"ask").await.unwrap();
        let mut bytes = Vec::with_capacity(3);
        while bytes.len() < 3 {
            assert_ne!(reader.read_append(&mut bytes).await.unwrap(), 0);
        }
        assert_eq!(&bytes, b"ack");
        done.send(thread::current().id()).unwrap();
    });

    let limit = Duration::from_secs(5);
    let server_or_client = completed.recv_timeout(limit).unwrap();
    let other = completed.recv_timeout(limit).unwrap();
    assert_ne!(server_or_client, other);
    owner.shutdown().unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn udp_segmentation_preserves_datagrams_and_short_tail() {
    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::new(reactor.clone());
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
    let provider = NativeProvider::new(reactor.clone());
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
                sender.send_to(b"ordinary", receiver.local_addr().unwrap()).await.unwrap();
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
                super::udp::send_segmented_linux(&first, &payload, 1024).unwrap();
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
                    receiver.recv_coalesced(&mut buffer[..2]).await.unwrap_err().kind(),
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
    let provider = NativeProvider::new(reactor.clone());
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
use transport_lattice_platform::acceleration::{AcceleratedUdpSend, CoalescedUdpReceive, EnableCoalescedReceive};
