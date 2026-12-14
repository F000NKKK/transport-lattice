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
