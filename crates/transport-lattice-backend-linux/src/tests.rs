use std::{future::Future, net::SocketAddr, time::Duration};

use async_lattice::{
    io::{AsyncRead, write_all},
    runtime::timer::{Clock, TimeoutResult, timeout_at},
};
use transport_lattice_platform::{
    TcpBind, TcpConnection, TcpConnector, TcpListener, UdpBind, UdpSocket,
};

use super::*;

struct TestClock;

impl Clock for TestClock {
    fn now(&self) -> std::time::Instant {
        std::time::Instant::now()
    }

    async fn sleep_until(&self, deadline: std::time::Instant) {
        async_io::Timer::at(deadline).await;
    }
}

fn run<T>(future: impl Future<Output = T>) -> T {
    let clock = TestClock;
    match async_io::block_on(timeout_at(
        &clock,
        clock.now() + Duration::from_secs(5),
        future,
    )) {
        TimeoutResult::Value(value) => value,
        TimeoutResult::Elapsed => panic!("loopback test timed out"),
    }
}

#[test]
fn tcp_loopback_splits_without_copying_payload() {
    run(async {
        let provider = LinuxProvider;
        let listener = TcpBind::bind(&provider, "127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let server = listener.local_addr().unwrap();
        let client = provider.connect(server).await.unwrap();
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
    });
}

async fn udp_exchange(local: SocketAddr) {
    let provider = LinuxProvider;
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
    run(udp_exchange("127.0.0.1:0".parse().unwrap()));
}

#[test]
fn udp_ipv6_exact_fit_truncation_and_empty_datagrams() {
    run(udp_exchange("[::1]:0".parse().unwrap()));
}
