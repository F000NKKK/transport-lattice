#[cfg(target_os = "linux")]
fn main() {
    use std::time::{Duration, Instant};
    use transport_lattice_backend_linux::{LinuxProvider, Reactor};
    use transport_lattice_platform::acceleration::{
        AcceleratedUdpReceive, AcceleratedUdpSend, ReceiveSlot,
    };
    use transport_lattice_platform::{ConnectedUdpSocket, UdpConnect};

    let reactor = Reactor::new().unwrap();
    let provider = LinuxProvider::new(reactor.clone());
    println!("family,payload_bytes,batch,mode,ns_per_datagram,datagrams_per_second,payload_gbps");
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(120), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let address = local.parse().unwrap();
                let raw = std::net::UdpSocket::bind(address).unwrap();
                let receiver = UdpConnect::connect(&provider, address, raw.local_addr().unwrap())
                    .await
                    .unwrap();
                raw.connect(receiver.local_addr().unwrap()).unwrap();
                let sender = provider.adopt_connected_udp(raw).unwrap();
                for size in [64usize, 512, 1200] {
                    for count in [8usize, 32, 64] {
                        let payload: Vec<Vec<u8>> =
                            (0..count).map(|index| vec![index as u8; size]).collect();
                        let packets: Vec<&[u8]> = payload.iter().map(Vec::as_slice).collect();
                        let mut storage = vec![vec![0; size]; count];
                        let mut slots: Vec<_> = storage
                            .iter_mut()
                            .map(|buffer| ReceiveSlot {
                                buffer,
                                len: 0,
                                truncated: false,
                            })
                            .collect();
                        for (batch_send, batch_recv, mode) in [
                            (false, false, "ordinary"),
                            (true, false, "batch-send"),
                            (false, true, "batch-recv"),
                            (true, true, "batch-both"),
                        ] {
                            let mut samples = [0.0; 5];
                            for sample in &mut samples {
                                let start = Instant::now();
                                for _ in 0..500 {
                                    if batch_send {
                                        let mut sent = 0;
                                        while sent < count {
                                            let n =
                                                sender.send_batch(&packets[sent..]).await.unwrap();
                                            assert!(n > 0);
                                            sent += n;
                                        }
                                    } else {
                                        for packet in &packets {
                                            sender.send(packet).await.unwrap();
                                        }
                                    }
                                    if batch_recv {
                                        let mut received = 0;
                                        while received < count {
                                            let n = receiver
                                                .recv_batch(&mut slots[received..])
                                                .await
                                                .unwrap();
                                            assert!(n > 0);
                                            received += n;
                                        }
                                    } else {
                                        for slot in &mut slots {
                                            let result = receiver.recv(slot.buffer).await.unwrap();
                                            slot.len = result.len;
                                            slot.truncated = result.truncated;
                                        }
                                    }
                                    for (slot, expected) in slots.iter().zip(&packets) {
                                        assert_eq!(slot.len, size);
                                        assert!(!slot.truncated);
                                        assert_eq!(&slot.buffer[..], *expected);
                                    }
                                }
                                *sample =
                                    start.elapsed().as_secs_f64() * 1e9 / (500 * count) as f64;
                            }
                            samples.sort_by(f64::total_cmp);
                            let ns = samples[2];
                            println!(
                                "{local},{size},{count},{mode},{ns:.3},{:.0},{:.3}",
                                1e9 / ns,
                                size as f64 * 8.0 / ns
                            );
                        }
                    }
                }
            }
        })
        .unwrap();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("This native batch benchmark requires Linux.");
}
