//! TCP and UDP pseudo-header checksum seeds using canonical IP primitives.

use ip_lattice_model::{Ipv4Address, Ipv6Address};

/// IPv4 pseudo-header sum for a transport payload of at most 65535 bytes.
#[inline]
pub fn ipv4_seed(source: Ipv4Address, destination: Ipv4Address, protocol: u8, length: u16) -> u64 {
    let [a, b, c, d] = source.octets();
    let [e, f, g, h] = destination.octets();
    u64::from(u16::from_be_bytes([a, b]))
        + u64::from(u16::from_be_bytes([c, d]))
        + u64::from(u16::from_be_bytes([e, f]))
        + u64::from(u16::from_be_bytes([g, h]))
        + u64::from(protocol)
        + u64::from(length)
}

/// IPv6 pseudo-header sum using the effective upper-layer addresses.
#[inline]
pub fn ipv6_seed(source: Ipv6Address, destination: Ipv6Address, protocol: u8, length: u32) -> u64 {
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

/// Computes a checksum over disjoint transport segments with an exact expected
/// wire length. Returns None if the supplied segments do not match that length.
/// The caller supplies the pseudo-header seed for the same length.
pub fn checksum_segments<'a>(
    seed: u64,
    length: usize,
    segments: impl IntoIterator<Item = &'a [u8]>,
) -> Option<u16> {
    let mut remaining = length;
    let mut state = Checksum::new(seed);
    for segment in segments {
        remaining = remaining.checked_sub(segment.len())?;
        state.update(segment);
    }
    (remaining == 0).then(|| state.finish())
}

/// Computes a segmented checksum while treating a two-byte wire field as zero.
/// The field may straddle segment boundaries. No input bytes are modified.
/// Returns None for an invalid field offset or mismatched total wire length.
pub fn checksum_segments_with_zeroed_field<'a>(
    seed: u64,
    length: usize,
    offset: usize,
    segments: impl IntoIterator<Item = &'a [u8]>,
) -> Option<u16> {
    let end = offset.checked_add(2)?;
    if end > length {
        return None;
    }
    let mut position = 0usize;
    let mut state = Checksum::new(seed);
    for segment in segments {
        let next = position.checked_add(segment.len())?;
        if next > length {
            return None;
        }
        if position < end && next > offset {
            let start = offset.saturating_sub(position);
            let stop = (end - position).min(segment.len());
            // The common transmit path already contains a zero checksum field.
            // Keep the entire segment intact so the canonical SIMD kernel can
            // process it without extra accumulator calls or shortened spans.
            if segment[start..stop].iter().all(|&byte| byte == 0) {
                state.update(segment);
            } else {
                state.update(&segment[..start]);
                state.update(&[0; 2][..stop - start]);
                state.update(&segment[stop..]);
            }
        } else {
            state.update(segment);
        }
        position = next;
    }
    (position == length).then(|| state.finish())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zeroed_field_fast_path_matches_large_odd_and_even_segments() {
        for length in [64usize, 65, 256, 257, 1500, 1501, 9000] {
            for offset in [6usize, 16, 17] {
                let mut bytes = vec![0x5a; length];
                bytes[offset..offset + 2].fill(0);
                let expected = checksum(&bytes, 12345);
                for split in [0, offset, offset + 1, offset + 2, length / 2, length] {
                    assert_eq!(
                        checksum_segments_with_zeroed_field(
                            12345,
                            length,
                            offset,
                            [&bytes[..split], &[], &bytes[split..]],
                        ),
                        Some(expected)
                    );
                }
            }
        }
    }

    #[test]
    fn zeroed_field_matches_contiguous_at_every_boundary() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        for offset in 0..bytes.len() - 1 {
            let mut expected = bytes;
            expected[offset..offset + 2].fill(0);
            for split in 0..=bytes.len() {
                let segments = [&bytes[..split], &[], &bytes[split..]];
                assert_eq!(
                    checksum_segments_with_zeroed_field(17, bytes.len(), offset, segments),
                    Some(checksum(&expected, 17))
                );
            }
        }
        assert_eq!(
            checksum_segments_with_zeroed_field(0, bytes.len(), usize::MAX, [&bytes[..]]),
            None
        );
        assert_eq!(
            checksum_segments_with_zeroed_field(0, bytes.len() + 1, 0, [&bytes[..]]),
            None
        );
        assert_eq!(
            checksum_segments_with_zeroed_field(0, bytes.len() - 1, 0, [&bytes[..]]),
            None
        );
    }

    #[test]
    fn segmented_checksum_matches_contiguous_at_every_boundary() {
        let bytes = [1, 2, 3, 4, 5, 6, 7, 8, 9];
        let seed = ipv4_seed(
            Ipv4Address::new(192, 0, 2, 1),
            Ipv4Address::new(198, 51, 100, 2),
            17,
            9,
        );
        for first in 0..=bytes.len() {
            for second in first..=bytes.len() {
                let segments = [
                    &bytes[..first],
                    &[],
                    &bytes[first..second],
                    &bytes[second..],
                ];
                assert_eq!(
                    checksum_segments(seed, bytes.len(), segments),
                    Some(checksum(&bytes, seed))
                );
                assert_eq!(checksum_segments(seed, bytes.len() - 1, segments), None);
                assert_eq!(checksum_segments(seed, bytes.len() + 1, segments), None);
            }
        }
    }
    use ip_lattice_model::checksum::{fold, sum_words};

    #[test]
    fn ipv4_seed_matches_reference_across_address_and_length_boundaries() {
        let addresses = [[0; 4], [255; 4], [1, 2, 3, 4], [128, 0, 255, 1]];
        for source in addresses {
            for destination in addresses {
                for protocol in [0, 6, 17, 255] {
                    for length in [0u16, 1, 128, 1500, u16::MAX] {
                        let mut wire = [0; 12];
                        wire[..4].copy_from_slice(&source);
                        wire[4..8].copy_from_slice(&destination);
                        wire[9] = protocol;
                        wire[10..].copy_from_slice(&length.to_be_bytes());
                        assert_eq!(
                            fold(ipv4_seed(
                                Ipv4Address::new(source[0], source[1], source[2], source[3]),
                                Ipv4Address::new(
                                    destination[0],
                                    destination[1],
                                    destination[2],
                                    destination[3],
                                ),
                                protocol,
                                length,
                            )),
                            fold(sum_words(&wire, 0))
                        );
                    }
                }
            }
        }
    }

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
