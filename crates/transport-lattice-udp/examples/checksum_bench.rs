//! Run with cargo run --release -p transport-lattice-udp --example checksum_bench.
use ip_lattice_model::{Ipv4Address, Ipv6Address};
use std::{hint::black_box, time::Instant};
use transport_lattice_udp::{
    HEADER_LEN, checksum_ipv4_segments, checksum_ipv6_segments, encode_header,
};

fn measure(length: usize, mut checksum: impl FnMut() -> u16) -> f64 {
    let iterations = (16_000_000 / length).max(1000);
    let mut samples = [0.0; 7];
    for sample in &mut samples {
        let start = Instant::now();
        for _ in 0..iterations {
            black_box(checksum());
        }
        *sample = start.elapsed().as_secs_f64() * 1e9 / iterations as f64;
    }
    samples.sort_by(f64::total_cmp);
    samples[3]
}

fn main() {
    let source = Ipv4Address::new(192, 0, 2, 1);
    let destination = Ipv4Address::new(198, 51, 100, 2);
    let source6 = Ipv6Address::new([1; 8]);
    let destination6 = Ipv6Address::new([2; 8]);
    for size in [0, 64, 512, 1472, 8192, 65_527] {
        let mut wire = vec![0x5a; HEADER_LEN + size];
        let mut header = [0; HEADER_LEN];
        assert!(encode_header(&mut header, 1234, 53, size));
        wire[..HEADER_LEN].copy_from_slice(&header);
        let length = wire.len();
        let expected4 = checksum_ipv4_segments(source, destination, length, [&wire[..]]);
        let expected6 = checksum_ipv6_segments(source6, destination6, length, [&wire[..]]);
        for split in [1, HEADER_LEN, (length / 2) | 1, length] {
            let parts = [&wire[..split], &wire[split..]];
            assert_eq!(
                checksum_ipv4_segments(source, destination, length, parts),
                expected4
            );
            assert_eq!(
                checksum_ipv6_segments(source6, destination6, length, parts),
                expected6
            );
            let ns4 = measure(length, || {
                checksum_ipv4_segments(source, destination, length, black_box(parts)).unwrap()
            });
            let ns6 = measure(length, || {
                checksum_ipv6_segments(source6, destination6, length, black_box(parts)).unwrap()
            });
            println!(
                "payload={size} split={split} ipv4={ns4:.2} ns ipv6={ns6:.2} ns ipv4={:.3} Gbit/s ipv6={:.3} Gbit/s",
                length as f64 * 8.0 / ns4,
                length as f64 * 8.0 / ns6
            );
        }
    }
}
