//! Borrowed UDP receive after a single loopback send, with no batching.
use std::{
    net::{SocketAddr, UdpSocket as StdUdpSocket},
    time::{Duration, Instant},
};

use transport_lattice_backend_native::{
    ConnectedUdpSocket as NativeConnected, NativeProvider, Reactor, UdpSocket as NativeSocket,
};
use transport_lattice_platform::{ConnectedUdpSocket, UdpBind, UdpConnect, UdpSocket};

const WARMUP: usize = 100;
const OPERATIONS: usize = 1000;
const ROUNDS: usize = 8;
const DEADLINE: Duration = Duration::from_secs(10);

enum NativeReceiver {
    Connected(NativeConnected),
    Unconnected(NativeSocket),
}

fn sender(local: SocketAddr) -> StdUdpSocket {
    let socket = StdUdpSocket::bind(local).unwrap();
    socket.set_write_timeout(Some(DEADLINE)).unwrap();
    socket
}

fn native_sample(local: SocketAddr, size: usize, connected: bool) -> f64 {
    let reactor = Reactor::new().unwrap();
    let provider: NativeProvider = NativeProvider::new(reactor.clone());
    let sender = sender(local);
    let peer = sender.local_addr().unwrap();
    reactor
        .block_on_until(Instant::now() + DEADLINE, async {
            let receiver = if connected {
                let socket = UdpConnect::connect(&provider, local, peer).await.unwrap();
                NativeReceiver::Connected(socket)
            } else {
                NativeReceiver::Unconnected(UdpBind::bind(&provider, local).await.unwrap())
            };
            let address = match &receiver {
                NativeReceiver::Connected(socket) => socket.local_addr().unwrap(),
                NativeReceiver::Unconnected(socket) => socket.local_addr().unwrap(),
            };
            let mut payload = vec![42; size];
            let mut buffer = [0; 2048];
            let mut elapsed = Duration::ZERO;
            for index in 0..WARMUP + OPERATIONS {
                payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
                assert_eq!(sender.send_to(&payload, address).unwrap(), size);
                let start = Instant::now();
                let received = match &receiver {
                    NativeReceiver::Connected(socket) => socket.recv(&mut buffer).await.unwrap(),
                    NativeReceiver::Unconnected(socket) => {
                        socket.recv_from(&mut buffer).await.unwrap()
                    }
                };
                let duration = start.elapsed();
                assert_eq!(received.len, size);
                assert_eq!(received.peer, peer);
                assert!(!received.truncated);
                assert_eq!(&buffer[..size], payload.as_slice());
                if index >= WARMUP {
                    elapsed += duration;
                }
            }
            elapsed.as_secs_f64() * 1e9 / OPERATIONS as f64
        })
        .unwrap()
}

fn tokio_sample(local: SocketAddr, size: usize, connected: bool) -> f64 {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let sender = sender(local);
    let peer = sender.local_addr().unwrap();
    runtime.block_on(async {
        tokio::time::timeout(DEADLINE, async {
            let receiver = tokio::net::UdpSocket::bind(local).await.unwrap();
            if connected {
                receiver.connect(peer).await.unwrap();
                assert_eq!(receiver.peer_addr().unwrap(), peer);
            }
            let address = receiver.local_addr().unwrap();
            let mut payload = vec![42; size];
            let mut buffer = [0; 2048];
            let mut elapsed = Duration::ZERO;
            for index in 0..WARMUP + OPERATIONS {
                payload[..8].copy_from_slice(&(index as u64).to_le_bytes());
                assert_eq!(sender.send_to(&payload, address).unwrap(), size);
                let start = Instant::now();
                let (len, received_peer) = if connected {
                    (receiver.recv(&mut buffer).await.unwrap(), peer)
                } else {
                    receiver.recv_from(&mut buffer).await.unwrap()
                };
                let duration = start.elapsed();
                assert_eq!(len, size);
                assert_eq!(received_peer, peer);
                assert_eq!(&buffer[..size], payload.as_slice());
                if index >= WARMUP {
                    elapsed += duration;
                }
            }
            elapsed.as_secs_f64() * 1e9 / OPERATIONS as f64
        })
        .await
        .unwrap()
    })
}

fn main() {
    println!("family,payload_bytes,socket,round,implementation,mean_ns");
    for (family, address) in [("ipv4", "127.0.0.1:0"), ("ipv6", "[::1]:0")] {
        let local: SocketAddr = address.parse().unwrap();
        for size in [64, 512, 1200] {
            for (mode, connected) in [("unconnected", false), ("connected", true)] {
                for round in 0..ROUNDS {
                    // Reverse the order every round to balance runner drift.
                    for index in [round % 2, 1 - round % 2] {
                        let (implementation, mean) = if index == 0 {
                            ("lattice", native_sample(local, size, connected))
                        } else {
                            ("tokio", tokio_sample(local, size, connected))
                        };
                        println!("{family},{size},{mode},{round},{implementation},{mean:.3}");
                    }
                }
            }
        }
    }
}
