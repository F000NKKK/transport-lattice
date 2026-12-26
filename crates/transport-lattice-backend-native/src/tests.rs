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
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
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
fn tcp_unsplit_read_write_cancel_and_eof() {
    use async_lattice::io::{AsyncWrite, write_all_vectored};
    use std::{
        future::Future,
        io::IoSlice,
        task::{Context, Poll, Waker},
    };

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let listener = TcpBind::bind(&provider, local.parse().unwrap())
                    .await
                    .unwrap();
                let mut client = TcpConnector::connect(&provider, listener.local_addr().unwrap())
                    .await
                    .unwrap();
                let mut server = listener.accept().await.unwrap();
                assert_eq!(server.peer_addr().unwrap(), client.local_addr().unwrap());
                let mut bytes = Vec::with_capacity(16);
                bytes.extend_from_slice(b"old");
                let pointer = bytes.as_ptr();
                {
                    let mut pending = std::pin::pin!(server.read_append(&mut bytes));
                    let mut context = Context::from_waker(Waker::noop());
                    assert!(matches!(pending.as_mut().poll(&mut context), Poll::Pending));
                }
                assert_eq!(&bytes, b"old");
                assert_eq!(client.write_vectored(&[]).await.unwrap(), 0);
                assert_eq!(
                    client.write_vectored(&[IoSlice::new(b"")]).await.unwrap(),
                    0
                );
                let mut slices = [IoSlice::new(b"ab"), IoSlice::new(b"cd")];
                write_all_vectored(&mut client, &mut slices).await.unwrap();
                client.flush().await.unwrap();
                while bytes.len() < 7 {
                    assert_ne!(server.read_append(&mut bytes).await.unwrap(), 0);
                }
                assert_eq!(&bytes, b"oldabcd");
                assert_eq!(bytes.as_ptr(), pointer);
                write_all(&mut server, b"ack").await.unwrap();
                let mut reply = Vec::with_capacity(16);
                while reply.len() < 3 {
                    assert_ne!(client.read_append(&mut reply).await.unwrap(), 0);
                }
                assert_eq!(&reply, b"ack");
                // No split owner keeps the socket open after dropping it.
                drop(client);
                assert_eq!(server.read_append(&mut bytes).await.unwrap(), 0);
                assert_eq!(&bytes, b"oldabcd");
                assert_eq!(bytes.as_ptr(), pointer);
            }
        })
        .unwrap();
}

#[test]
fn tcp_large_append_preserves_prefix_owner_and_eof() {
    use std::{io::Write, net::TcpStream, thread};

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(10), async {
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let address = listener.local_addr().unwrap();
            let sender = thread::spawn(move || {
                let mut stream = TcpStream::connect(address).unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                stream.write_all(&[0x5a; 32 * 1024]).unwrap();
            });
            let (mut reader, _) = listener.accept().await.unwrap().split();
            let mut empty = Vec::new();
            assert_eq!(
                reader.read_append(&mut empty).await.unwrap_err().kind(),
                std::io::ErrorKind::InvalidInput
            );
            let mut bytes = Vec::with_capacity(64 * 1024);
            bytes.extend_from_slice(b"prefix");
            let pointer = bytes.as_ptr();
            loop {
                let before = bytes.len();
                let count = reader.read_append(&mut bytes).await.unwrap();
                assert_eq!(bytes.len(), before + count);
                assert_eq!(bytes.as_ptr(), pointer);
                assert_eq!(&bytes[..6], b"prefix");
                if count == 0 {
                    break;
                }
            }
            sender.join().unwrap();
            assert_eq!(bytes.len(), 6 + 32 * 1024);
            assert!(bytes[6..].iter().all(|&byte| byte == 0x5a));
        })
        .unwrap();
}

#[test]
fn tcp_vectored_write_crosses_slice_boundaries_and_accepts_empty_input() {
    use async_lattice::io::{AsyncWrite, write_all_vectored};
    use std::io::IoSlice;

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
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
    for (payload, expected_len, truncated) in [
        (&b"abc"[..], 3, false),
        (&b"abcd"[..], 3, true),
        (&b""[..], 0, false),
    ] {
        let local = connected.local_addr().unwrap();
        sender.send_to(payload, local).await.unwrap();
        let mut borrowed = [0; 3];
        let received = connected.recv(&mut borrowed).await.unwrap();
        assert_eq!(received.peer, peer);
        assert_eq!(received.len, expected_len);
        assert_eq!(received.truncated, truncated);
        assert_eq!(&borrowed[..expected_len], &payload[..expected_len]);

        sender.send_to(payload, local).await.unwrap();
        let storage = vec![0xAA; 3].into_boxed_slice();
        let pointer = storage.as_ptr();
        let (bytes, received) = connected.recv_owned(storage).await.unwrap();
        assert_eq!(received.peer, peer);
        assert_eq!(received.len, expected_len);
        assert_eq!(received.truncated, truncated);
        assert_eq!(bytes.as_ref(), &payload[..expected_len]);
        assert_eq!(bytes.as_ref().as_ptr(), pointer);
    }

    #[cfg(target_os = "linux")]
    for payload in [&b""[..], &b"x"[..]] {
        sender
            .send_to(payload, connected.local_addr().unwrap())
            .await
            .unwrap();
        let received = connected.recv(&mut []).await.unwrap();
        assert_eq!(received.peer, peer);
        assert_eq!(received.len, 0);
        assert_eq!(received.truncated, !payload.is_empty());
    }
}

#[test]
fn owned_udp_preserves_the_allocation_and_datagram_metadata() {
    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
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
                NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone()),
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
                NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone()),
                "[::1]:0".parse().unwrap(),
            ),
        )
        .unwrap();
}

#[test]
fn connected_udp_filters_unrelated_peers_and_reports_truncation() {
    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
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

#[cfg(target_os = "linux")]
#[test]
fn adopted_udp_observes_peer_changes_instead_of_caching_address() {
    use std::net::UdpSocket;

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            for address in ["127.0.0.1:0", "[::1]:0"] {
                let first = UdpSocket::bind(address).unwrap();
                let second = UdpSocket::bind(address).unwrap();
                let socket = UdpSocket::bind(address).unwrap();
                socket.connect(first.local_addr().unwrap()).unwrap();
                let alias = socket.try_clone().unwrap();
                let connected = provider.adopt_connected_udp(socket).unwrap();

                alias.connect(second.local_addr().unwrap()).unwrap();
                let peer = second.local_addr().unwrap();
                assert_eq!(connected.peer_addr().unwrap(), peer);
                second
                    .send_to(b"abc", connected.local_addr().unwrap())
                    .unwrap();
                let (bytes, received) = connected.recv_owned([0; 2]).await.unwrap();
                assert_eq!(bytes.as_ref(), b"ab");
                assert_eq!(received.peer, peer);
                assert_eq!(received.len, 2);
                assert!(received.truncated);
            }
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

    let provider =
        NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(server.reactor().clone());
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

    let provider =
        NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(client.reactor().clone());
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

#[test]
fn unsupported_acceleration_never_reports_success() {
    use transport_lattice_platform::acceleration::{
        AcceleratedUdpSend, CapabilityProvider, EnableCoalescedReceive, UdpCapabilities,
    };

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let local = "127.0.0.1:0".parse().unwrap();
            let receiver = UdpBind::bind(&provider, local).await.unwrap();
            let sender = UdpConnect::connect(&provider, local, receiver.local_addr().unwrap())
                .await
                .unwrap();
            assert_eq!(sender.capabilities(), UdpCapabilities::empty());
            assert_eq!(
                sender.send_batch(&[]).await.unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            assert_eq!(
                sender.send_segmented(b"", 0).await.unwrap_err().kind(),
                std::io::ErrorKind::Unsupported
            );
            sender.send(b"ordinary").await.unwrap();
            let mut buffer = [0; 8];
            let received = receiver.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..received.len], b"ordinary");
            assert!(
                matches!(sender.into_coalesced(), Err(error) if error.kind() == std::io::ErrorKind::Unsupported)
            );
        })
        .unwrap();
}

#[test]
fn tcp_read_append_preserves_buffer_on_cancellation_and_eof() {
    use std::{
        future::Future,
        io,
        task::{Context, Poll, Waker},
    };

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(5), async {
            let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                .await
                .unwrap();
            let client = TcpConnector::connect(&provider, listener.local_addr().unwrap())
                .await
                .unwrap();
            let (mut reader, _) = listener.accept().await.unwrap().split();
            let (_, mut writer) = client.split();
            let mut bytes = Vec::with_capacity(16);
            bytes.push(42);
            let pointer = bytes.as_ptr();
            {
                let mut pending = std::pin::pin!(reader.read_append(&mut bytes));
                let mut context = Context::from_waker(Waker::noop());
                assert!(matches!(pending.as_mut().poll(&mut context), Poll::Pending));
            }
            assert_eq!(bytes, [42]);
            write_all(&mut writer, b"abc").await.unwrap();
            while bytes.len() < 4 {
                assert_ne!(reader.read_append(&mut bytes).await.unwrap(), 0);
            }
            drop(writer);
            assert_eq!(reader.read_append(&mut bytes).await.unwrap(), 0);
            assert_eq!(bytes, [42, b'a', b'b', b'c']);
            assert_eq!(bytes.as_ptr(), pointer);
            let mut full = Vec::new();
            assert_eq!(
                reader.read_append(&mut full).await.unwrap_err().kind(),
                io::ErrorKind::InvalidInput
            );
        })
        .unwrap();
}

#[test]
#[ignore = "performance measurement"]
fn tcp_append_benchmark() {
    use std::{io::Write, net::TcpStream, thread};

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::<crate::acceleration::NoUdpAcceleration>::new(reactor.clone());
    println!("payload_bytes,mode,ns_per_byte");
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(60), async {
            for size in [64, 512, 8192, 65536] {
                let mut samples = [[0.0; 2]; 5];
                for (round, pair) in samples.iter_mut().enumerate() {
                    for index in [round % 2, 1 - round % 2] {
                        let mode = ["native", "zeroed"][index];
                        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
                            .await
                            .unwrap();
                        let address = listener.local_addr().unwrap();
                        let sender = thread::spawn(move || {
                            let mut socket = TcpStream::connect(address).unwrap();
                            socket.set_nodelay(true).unwrap();
                            let payload = vec![42; size];
                            for _ in 0..1000 {
                                socket.write_all(&payload).unwrap();
                            }
                        });
                        let (mut reader, _) = listener.accept().await.unwrap().split();
                        let mut buffer = Vec::with_capacity(8192);
                        let mut total = 0;
                        let start = Instant::now();
                        loop {
                            if mode == "zeroed" {
                                std::hint::black_box(buffer.spare_capacity_mut())
                                    .fill(std::mem::MaybeUninit::new(0));
                            }
                            let count = reader.read_append(&mut buffer).await.unwrap();
                            if count == 0 {
                                break;
                            }
                            assert!(buffer.iter().all(|&byte| byte == 42));
                            total += count;
                            buffer.clear();
                        }
                        pair[index] = start.elapsed().as_secs_f64() * 1e9 / total as f64;
                        sender.join().unwrap();
                        assert_eq!(total, size * 1000);
                    }
                }
                for (index, mode) in ["native", "zeroed"].into_iter().enumerate() {
                    let mut sample = samples.map(|pair| pair[index]);
                    sample.sort_by(f64::total_cmp);
                    println!("{size},{mode},{:.6}", sample[2]);
                }
            }
        })
        .unwrap();
}

#[test]
#[ignore = "performance measurement"]
fn tcp_std_receive_benchmark() {
    use std::{
        io::{Read, Write},
        net::{TcpListener, TcpStream},
        thread,
    };

    println!("payload_bytes,mode,ns_per_byte");
    for size in [64, 512, 8192, 65536] {
        let mut samples = [0.0; 5];
        for sample in &mut samples {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let sender = thread::spawn(move || {
                let mut socket = TcpStream::connect(address).unwrap();
                socket.set_nodelay(true).unwrap();
                let payload = vec![42; size];
                for _ in 0..1000 {
                    socket.write_all(&payload).unwrap();
                }
            });
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_nodelay(true).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut buffer = [0; 8192];
            let mut total = 0;
            let start = Instant::now();
            loop {
                let count = socket.read(&mut buffer).unwrap();
                if count == 0 {
                    break;
                }
                assert!(buffer[..count].iter().all(|&byte| byte == 42));
                total += count;
            }
            *sample = start.elapsed().as_secs_f64() * 1e9 / total as f64;
            sender.join().unwrap();
            assert_eq!(total, size * 1000);
        }
        samples.sort_by(f64::total_cmp);
        println!("{size},std,{:.6}", samples[2]);
    }
}
