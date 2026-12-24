#[cfg(target_os = "linux")]
fn main() {
    use std::time::{Duration, Instant};
    use transport_lattice_backend_linux::{LinuxProvider as NativeProvider, Reactor};
    use transport_lattice_platform::acceleration::{
        AcceleratedUdpSend, CoalescedUdpReceive, EnableCoalescedReceive,
    };
    use transport_lattice_platform::{ConnectedUdpSocket, UdpBind, UdpConnect, UdpSocket};

    let reactor = Reactor::new().unwrap();
    let provider = NativeProvider::new(reactor.clone());
    println!("family,payload_bytes,batch,mode,ns_per_datagram,datagrams_per_second,payload_gbps");
    reactor
        .block_on_until(Instant::now() + Duration::from_secs(120), async {
            for local in ["127.0.0.1:0", "[::1]:0"] {
                let address = local.parse().unwrap();
                let receiver = UdpBind::bind(&provider, address).await.unwrap();
                let sender =
                    UdpConnect::connect(&provider, address, receiver.local_addr().unwrap())
                        .await
                        .unwrap();
                for size in [64usize, 512, 1200] {
                    for count in [8usize, 32] {
                        let payload = vec![0x5a; size * count];
                        let mut buffer = vec![0; size];
                        for segmented in [false, true] {
                            let mut samples = [0.0; 5];
                            for sample in &mut samples {
                                let start = Instant::now();
                                for _ in 0..500 {
                                    if segmented {
                                        sender.send_segmented(&payload, size as u16).await.unwrap();
                                    } else {
                                        for packet in payload.chunks(size) {
                                            sender.send(packet).await.unwrap();
                                        }
                                    }
                                    for _ in 0..count {
                                        let received =
                                            receiver.recv_from(&mut buffer).await.unwrap();
                                        assert_eq!(received.len, size);
                                        assert!(!received.truncated);
                                        assert_eq!(buffer, payload[..size]);
                                    }
                                }
                                *sample =
                                    start.elapsed().as_secs_f64() * 1e9 / (500 * count) as f64;
                            }
                            samples.sort_by(f64::total_cmp);
                            let ns = samples[2];
                            let mode = if segmented { "gso" } else { "ordinary" };
                            println!(
                                "{local},{size},{count},{mode},{ns:.3},{:.0},{:.3}",
                                1e9 / ns,
                                size as f64 * 8.0 / ns
                            );
                        }
                        // Establish a second pair with a known sender endpoint.
                        // The sender is connected to the GRO receiver after binding.
                        let raw = std::net::UdpSocket::bind(address).unwrap();
                        let gro =
                            UdpConnect::connect(&provider, address, raw.local_addr().unwrap())
                                .await
                                .unwrap()
                                .into_coalesced()
                                .unwrap();
                        raw.connect(gro.local_addr().unwrap()).unwrap();
                        let raw = provider.adopt_connected_udp(raw).unwrap();
                        let mut aggregate = vec![0; payload.len()];
                        let mut samples = [0.0; 5];
                        for sample in &mut samples {
                            let start = Instant::now();
                            for _ in 0..500 {
                                raw.send_segmented(&payload, size as u16).await.unwrap();
                                let mut remaining = count;
                                while remaining > 0 {
                                    let received =
                                        gro.recv_coalesced(&mut aggregate).await.unwrap();
                                    assert!(received.len > 0);
                                    assert_eq!(received.segment_size.unwrap_or(received.len), size);
                                    assert_eq!(received.len % size, 0);
                                    assert_eq!(
                                        &aggregate[..received.len],
                                        &payload[..received.len]
                                    );
                                    remaining = remaining.checked_sub(received.len / size).unwrap();
                                }
                            }
                            *sample = start.elapsed().as_secs_f64() * 1e9 / (500 * count) as f64;
                        }
                        samples.sort_by(f64::total_cmp);
                        let ns = samples[2];
                        println!(
                            "{local},{size},{count},gso-gro,{ns:.3},{:.0},{:.3}",
                            1e9 / ns,
                            size as f64 * 8.0 / ns
                        );
                    }
                }
            }
        })
        .unwrap();
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("UDP GSO benchmark requires Linux");
}
