//! TCP and UDP pseudo-header checksum seeds using canonical IP primitives.

use ip_lattice_model::{Ipv4Address, Ipv6Address, checksum::sum_words};

/// IPv4 pseudo-header sum for a transport payload of at most 65535 bytes.
pub fn ipv4_seed(
    source: Ipv4Address,
    destination: Ipv4Address,
    protocol: u8,
    length: u16,
) -> u64 {
    let sum = sum_words(&source.octets(), 0);
    sum_words(&destination.octets(), sum) + u64::from(protocol) + u64::from(length)
}

/// IPv6 pseudo-header sum using the effective upper-layer addresses.
pub fn ipv6_seed(
    source: Ipv6Address,
    destination: Ipv6Address,
    protocol: u8,
    length: u32,
) -> u64 {
    source
        .segments()
        .into_iter()
        .chain(destination.segments())
        .map(u64::from)
        .sum::<u64>()
        + u64::from(protocol)
        + u64::from(length >> 16)
        + u64::from(length & 0xffff)
}

pub use ip_lattice_model::checksum::{Checksum, checksum};

#[cfg(test)]
mod tests {
    use super::*;
    use ip_lattice_model::checksum::fold;

    #[test]
    fn ipv4_seed_matches_wire_header() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let wire = [192, 0, 2, 1, 198, 51, 100, 2, 0, 17, 0, 9];
        assert_eq!(
            fold(ipv4_seed(source, destination, 17, 9)),
            fold(sum_words(&wire, 0))
        );
    }

    #[test]
    fn ipv6_seed_matches_wire_header() {
        let source = Ipv6Address::new([0xffff; 8]);
        let destination = Ipv6Address::new([0; 8]);
        let mut wire = [0; 40];
        wire[..16].fill(0xff);
        wire[32..36].copy_from_slice(&65537u32.to_be_bytes());
        wire[39] = 6;
        assert_eq!(
            fold(ipv6_seed(source, destination, 6, 65537)),
            fold(sum_words(&wire, 0))
        );
    }
}
