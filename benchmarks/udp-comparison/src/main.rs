use std::{hint::black_box, time::Instant};

use etherparse::UdpHeaderSlice;
use ip_lattice_model::Ipv4Address;
use smoltcp::wire::{IpAddress, Ipv4Address as SmolIpv4, UdpPacket};
use transport_lattice_udp::{UdpDatagramRef, encode_header, update_checksum_ipv4};

const SRC: [u8; 4] = [192, 0, 2, 1];
const DST: [u8; 4] = [198, 51, 100, 2];

fn lattice(wire: &[u8]) -> bool {
    UdpDatagramRef::parse(wire).is_ok_and(|packet| {
        packet.verify_ipv4(
            Ipv4Address::new(SRC[0], SRC[1], SRC[2], SRC[3]),
            Ipv4Address::new(DST[0], DST[1], DST[2], DST[3]),
        )
    })
}

fn smoltcp(wire: &[u8]) -> bool {
    UdpPacket::new_checked(wire).is_ok_and(|packet| {
        packet.verify_checksum(
            &IpAddress::Ipv4(SmolIpv4::new(SRC[0], SRC[1], SRC[2], SRC[3])),
            &IpAddress::Ipv4(SmolIpv4::new(DST[0], DST[1], DST[2], DST[3])),
        )
    })
}

fn etherparse(wire: &[u8]) -> bool {
    let Ok(header) = UdpHeaderSlice::from_slice(wire) else {
        return false;
    };
    let length = usize::from(header.length());
    if length < 8 || length > wire.len() {
        return false;
    }
    header.checksum() == 0
        || header.to_header().calc_checksum_ipv4_raw(SRC, DST, &wire[8..length])
            == Ok(header.checksum())
}

type Verify = fn(&[u8]) -> bool;

fn main() {
    let algorithms: [(&str, Verify); 3] = [
        ("lattice", lattice),
        ("smoltcp", smoltcp),
        ("etherparse", etherparse),
    ];
    for size in [0, 64, 512, 1472, 8192, 65_527] {
        let mut wire = vec![0x5a; size + 8];
        let mut header = [0; 8];
        assert!(encode_header(&mut header, 1234, 53, size));
        wire[..8].copy_from_slice(&header);
        assert!(update_checksum_ipv4(
            &mut wire,
            Ipv4Address::new(192, 0, 2, 1),
            Ipv4Address::new(198, 51, 100, 2),
        ));
        let mut invalid = wire.clone();
        invalid[0] ^= 1;
        for (_, verify) in algorithms {
            assert!(verify(&wire));
            assert!(!verify(&invalid));
        }
        let iterations = (16_000_000 / wire.len()).max(1000);
        let mut samples = [[0.0; 6]; 3];
        for round in 0..6 {
            for offset in 0..3 {
                let index = (round + offset) % 3;
                let verify = algorithms[index].1;
                let start = Instant::now();
                for _ in 0..iterations {
                    black_box(verify(black_box(&wire)));
                }
                samples[index][round] =
                    start.elapsed().as_secs_f64() * 1e9 / iterations as f64;
            }
        }
        for (index, (name, _)) in algorithms.iter().enumerate() {
            samples[index].sort_by(f64::total_cmp);
            let ns = (samples[index][2] + samples[index][3]) / 2.0;
            println!(
                "payload={size} implementation={name} ns/datagram={ns:.2} Gbit/s={:.3}",
                wire.len() as f64 * 8.0 / ns
            );
        }
    }
}
