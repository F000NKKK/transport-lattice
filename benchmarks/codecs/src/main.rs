use ip_lattice_model::{Ipv4Address, checksum::{checksum, checksum_scalar}};
use smoltcp::wire::{IpAddress, TcpPacket, UdpPacket};
use std::{hint::black_box, time::Instant};
use transport_lattice_tcp::{TcpSegmentRef, update_checksum_ipv4 as tcp_update};
use transport_lattice_udp::{UdpDatagramRef, update_checksum_ipv4 as udp_update};

fn measure(mut operation: impl FnMut() -> bool) -> f64 {
    for _ in 0..10_000 {
        assert!(black_box(operation()));
    }
    let iterations = 200_000;
    let mut samples = [0.0; 5];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(operation());
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / f64::from(iterations);
    }
    samples.sort_by(f64::total_cmp);
    samples[2]
}

fn main() {
    let src = Ipv4Address::new(192, 0, 2, 1);
    let dst = Ipv4Address::new(198, 51, 100, 2);
    let sm_src = IpAddress::v4(192, 0, 2, 1);
    let sm_dst = IpAddress::v4(198, 51, 100, 2);
    println!("protocol,wire_bytes,offset,implementation,ns_per_packet");
    for size in [64usize, 65, 128, 256, 512, 1500, 1501, 9000, 65515] {
        for offset in [0usize, 1] {
            let mut storage = vec![0x5a; size + offset];
            let bytes = &mut storage[offset..];
            bytes[..20].fill(0);
            bytes[0..2].copy_from_slice(&1234u16.to_be_bytes());
            bytes[2..4].copy_from_slice(&443u16.to_be_bytes());
            bytes[4..6].copy_from_slice(&(size as u16).to_be_bytes());
            assert!(udp_update(bytes, src, dst));
            let bytes: &[u8] = bytes;
            let lattice = || UdpDatagramRef::parse(black_box(bytes)).unwrap().verify_ipv4(src, dst);
            let smol = || UdpPacket::new_checked(black_box(bytes)).unwrap().verify_checksum(&sm_src, &sm_dst);
            assert!(lattice() && smol());
            let seed = pseudo_seed(17, size);
            compare_kernels("udp", size, offset, bytes, seed);
            println!("udp,{size},{offset},lattice,{:.3}", measure(lattice));
            println!("udp,{size},{offset},smoltcp,{:.3}", measure(smol));

            let bytes = &mut storage[offset..];
            bytes[..20].fill(0);
            bytes[0..2].copy_from_slice(&1234u16.to_be_bytes());
            bytes[2..4].copy_from_slice(&443u16.to_be_bytes());
            bytes[12] = 0x50;
            assert!(tcp_update(bytes, src, dst));
            let bytes: &[u8] = bytes;
            let lattice = || TcpSegmentRef::parse(black_box(bytes)).unwrap().verify_ipv4(src, dst);
            let smol = || TcpPacket::new_checked(black_box(bytes)).unwrap().verify_checksum(&sm_src, &sm_dst);
            assert!(lattice() && smol());
            let seed = pseudo_seed(6, size);
            compare_kernels("tcp", size, offset, bytes, seed);
            println!("tcp,{size},{offset},lattice,{:.3}", measure(lattice));
            println!("tcp,{size},{offset},smoltcp,{:.3}", measure(smol));
            compare_ipv6(size, offset, &mut storage[offset..]);
            compare_scatter(size, offset, &mut storage[offset..]);
        }
    }
    compare_batches();
}

fn pseudo_seed(protocol: u8, size: usize) -> u64 {
    0xc000 + 0x0201 + 0xc633 + 0x6402 + u64::from(protocol) + size as u64
}

fn compare_kernels(protocol: &str, size: usize, offset: usize, bytes: &[u8], seed: u64) {
    assert_eq!(checksum_scalar(bytes, seed), 0);
    assert_eq!(checksum(bytes, seed), 0);
    println!("{protocol}-checksum,{size},{offset},scalar,{:.3}",
        measure(|| checksum_scalar(black_box(bytes), black_box(seed)) == 0));
    println!("{protocol}-checksum,{size},{offset},dispatch,{:.3}",
        measure(|| checksum(black_box(bytes), black_box(seed)) == 0));
}

fn compare_ipv6(size: usize, offset: usize, bytes: &mut [u8]) {
    use ip_lattice_model::Ipv6Address;
    use transport_lattice_tcp::update_checksum_ipv6 as tcp_update6;
    use transport_lattice_udp::update_checksum_ipv6 as udp_update6;

    let src = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]);
    let dst = Ipv6Address::new([0x2001, 0xdb8, 0, 0, 0, 0, 0, 2]);
    let sm_src = IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
    let sm_dst = IpAddress::v6(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
    assert!(tcp_update6(bytes, src, dst));
    {
        let bytes: &[u8] = bytes;
        let lattice = || TcpSegmentRef::parse(black_box(bytes)).unwrap().verify_ipv6(src, dst);
        let smol = || TcpPacket::new_checked(black_box(bytes)).unwrap().verify_checksum(&sm_src, &sm_dst);
        assert!(lattice() && smol());
        println!("tcp6,{size},{offset},lattice,{:.3}", measure(lattice));
        println!("tcp6,{size},{offset},smoltcp,{:.3}", measure(smol));
    }
    bytes[4..6].copy_from_slice(&(size as u16).to_be_bytes());
    assert!(udp_update6(bytes, src, dst));
    let bytes: &[u8] = bytes;
    let lattice = || UdpDatagramRef::parse(black_box(bytes)).unwrap().verify_ipv6(src, dst);
    let smol = || UdpPacket::new_checked(black_box(bytes)).unwrap().verify_checksum(&sm_src, &sm_dst);
    assert!(lattice() && smol());
    println!("udp6,{size},{offset},lattice,{:.3}", measure(lattice));
    println!("udp6,{size},{offset},smoltcp,{:.3}", measure(smol));
}

fn compare_scatter(size: usize, offset: usize, bytes: &mut [u8]) {
    let src = Ipv4Address::new(192, 0, 2, 1);
    let dst = Ipv4Address::new(198, 51, 100, 2);
    for protocol in ["udp", "tcp"] {
        let (header, field) = if protocol == "udp" {
            bytes[4..6].copy_from_slice(&(size as u16).to_be_bytes());
            (8, 6)
        } else {
            bytes[12] = 0x50;
            (20, 16)
        };
        bytes[field..field + 2].fill(0);
        let seed = pseudo_seed(if protocol == "udp" { 17 } else { 6 }, size);
        let expected = checksum(bytes, seed);
        let expected = if protocol == "udp" && expected == 0 { u16::MAX } else { expected };
        for split in [header, header + 1, size] {
            let bytes: &[u8] = bytes;
            let operation = || {
                let bytes = black_box(bytes);
                let segments = [&bytes[..split], &bytes[split..]];
                let result = if protocol == "udp" {
                    transport_lattice_udp::checksum_ipv4_segments(src, dst, size, segments)
                } else {
                    transport_lattice_tcp::checksum_ipv4_segments(src, dst, size, segments)
                };
                result == Some(expected)
            };
            assert!(operation());
            println!("{protocol}-scatter-{split},{size},{offset},lattice,{:.3}", measure(operation));
        }
    }
}

fn compare_batches() {
    let src = Ipv4Address::new(192, 0, 2, 1);
    let dst = Ipv4Address::new(198, 51, 100, 2);
    let sm_src = IpAddress::v4(192, 0, 2, 1);
    let sm_dst = IpAddress::v4(198, 51, 100, 2);
    for size in [64usize, 128, 512, 1500, 9000] {
        for count in [8usize, 32, 128] {
            for protocol in ["udp", "tcp"] {
                let mut packets = Vec::with_capacity(count);
                for index in 0..count {
                    let mut packet = vec![index as u8; size];
                    packet[..20].fill(0);
                    packet[..2].copy_from_slice(&(1234 + index as u16).to_be_bytes());
                    packet[2..4].copy_from_slice(&443u16.to_be_bytes());
                    if protocol == "udp" {
                        packet[4..6].copy_from_slice(&(size as u16).to_be_bytes());
                        assert!(udp_update(&mut packet, src, dst));
                    } else {
                        packet[12] = 0x50;
                        assert!(tcp_update(&mut packet, src, dst));
                    }
                    packets.push(packet);
                }
                let lattice = || {
                    let mut valid = 0usize;
                    for packet in black_box(&packets) {
                        valid += usize::from(if protocol == "udp" {
                            UdpDatagramRef::parse(packet).unwrap().verify_ipv4(src, dst)
                        } else {
                            TcpSegmentRef::parse(packet).unwrap().verify_ipv4(src, dst)
                        });
                    }
                    valid == count
                };
                let smol = || {
                    let mut valid = 0usize;
                    for packet in black_box(&packets) {
                        valid += usize::from(if protocol == "udp" {
                            UdpPacket::new_checked(packet.as_slice()).unwrap().verify_checksum(&sm_src, &sm_dst)
                        } else {
                            TcpPacket::new_checked(packet.as_slice()).unwrap().verify_checksum(&sm_src, &sm_dst)
                        });
                    }
                    valid == count
                };
                let seed = pseudo_seed(if protocol == "udp" { 17 } else { 6 }, size);
                let kernel = || {
                    let mut valid = 0usize;
                    for packet in black_box(&packets) {
                        valid += usize::from(checksum(packet, seed) == 0);
                    }
                    valid == count
                };
                assert!(lattice() && smol() && kernel());
                println!("{protocol}-batch-{count},{size},0,checksum-only,{:.3}", measure_batch(kernel, count));
                println!("{protocol}-batch-{count},{size},0,lattice,{:.3}", measure_batch(lattice, count));
                println!("{protocol}-batch-{count},{size},0,smoltcp,{:.3}", measure_batch(smol, count));
            }
        }
    }
}

fn measure_batch(mut operation: impl FnMut() -> bool, count: usize) -> f64 {
    for _ in 0..100 {
        assert!(black_box(operation()));
    }
    let iterations = 200_000 / count;
    let mut samples = [0.0; 5];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(operation());
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / (iterations * count) as f64;
    }
    samples.sort_by(f64::total_cmp);
    samples[2]
}
