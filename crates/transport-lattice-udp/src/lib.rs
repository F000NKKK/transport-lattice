//! Borrowed UDP datagram parsing without socket or runtime dependencies.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ip_lattice_model::{Ipv4Address, Ipv6Address};
use transport_lattice_model::checksum::{
    checksum, checksum_segments_with_zeroed_field, ipv4_seed, ipv6_seed,
};

/// Fixed UDP header length.
pub const HEADER_LEN: usize = 8;

/// Structural validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramError {
    /// Buffer is shorter than the declared datagram.
    Truncated,
    /// Length is below the fixed header size.
    Length,
    /// Zero length requires IPv6 jumbogram processing.
    UnsupportedJumbo,
}

impl core::fmt::Display for DatagramError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated UDP datagram",
            Self::Length => "invalid UDP length",
            Self::UnsupportedJumbo => "UDP jumbograms are not supported",
        })
    }
}

impl std::error::Error for DatagramError {}

/// Structurally validated UDP datagram. The checksum is not verified.
#[derive(Debug)]
pub struct UdpDatagramRef<'a> {
    bytes: &'a [u8],
}

impl<'a> UdpDatagramRef<'a> {
    /// Checks the header and declared length, excluding trailing bytes.
    #[inline]
    pub fn parse(bytes: &'a [u8]) -> Result<Self, DatagramError> {
        if bytes.len() < HEADER_LEN {
            return Err(DatagramError::Truncated);
        }
        let length = usize::from(u16::from_be_bytes([bytes[4], bytes[5]]));
        if length == 0 {
            return Err(DatagramError::UnsupportedJumbo);
        }
        if length < HEADER_LEN {
            return Err(DatagramError::Length);
        }
        let bytes = bytes.get(..length).ok_or(DatagramError::Truncated)?;
        Ok(Self { bytes })
    }

    /// Verifies the checksum using the IPv4 pseudo-header. A zero wire checksum is permitted.
    #[inline]
    pub fn verify_ipv4(&self, source: Ipv4Address, destination: Ipv4Address) -> bool {
        let Ok(length) = u16::try_from(self.bytes.len()) else {
            return false;
        };
        self.checksum() == 0
            || checksum(self.bytes, ipv4_seed(source, destination, 17, length)) == 0
    }

    /// Verifies the checksum using effective IPv6 upper-layer addresses.
    #[inline]
    pub fn verify_ipv6(&self, source: Ipv6Address, destination: Ipv6Address) -> bool {
        let Ok(length) = u32::try_from(self.bytes.len()) else {
            return false;
        };
        self.checksum() != 0
            && checksum(self.bytes, ipv6_seed(source, destination, 17, length)) == 0
    }

    /// Source port.
    pub fn source_port(&self) -> u16 {
        u16::from_be_bytes([self.bytes[0], self.bytes[1]])
    }

    /// Destination port.
    pub fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.bytes[2], self.bytes[3]])
    }

    /// Wire checksum (not verified by parsing).
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.bytes[6], self.bytes[7]])
    }

    /// Exact datagram, including its header.
    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Borrowed application data.
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[HEADER_LEN..]
    }
}

/// Computes the IPv4 checksum over an already structurally validated datagram.
/// The slices must cover exactly the wire length, including the header.
/// Returns None for an invalid length; does not modify or copy the slices.
pub fn checksum_ipv4_segments<'a>(
    source: Ipv4Address,
    destination: Ipv4Address,
    length: usize,
    segments: impl IntoIterator<Item = &'a [u8]>,
) -> Option<u16> {
    if length < HEADER_LEN {
        return None;
    }
    let wire_length = u16::try_from(length).ok()?;
    let seed = ipv4_seed(source, destination, 17, wire_length);
    let value = checksum_segments_with_zeroed_field(seed, length, 6, segments)?;
    Some(if value == 0 { u16::MAX } else { value })
}

/// Computes the IPv6 checksum over an already structurally validated datagram.
/// The slices must cover exactly the wire length, including the header.
/// Returns None for an invalid length; does not modify or copy the slices.
pub fn checksum_ipv6_segments<'a>(
    source: Ipv6Address,
    destination: Ipv6Address,
    length: usize,
    segments: impl IntoIterator<Item = &'a [u8]>,
) -> Option<u16> {
    if length < HEADER_LEN || length > usize::from(u16::MAX) {
        return None;
    }
    let wire_length = u32::try_from(length).ok()?;
    let seed = ipv6_seed(source, destination, 17, wire_length);
    let value = checksum_segments_with_zeroed_field(seed, length, 6, segments)?;
    Some(if value == 0 { u16::MAX } else { value })
}

/// Recomputes the IPv4 checksum in place. Returns false on invalid structure or length.
pub fn update_checksum_ipv4(
    bytes: &mut [u8],
    source: Ipv4Address,
    destination: Ipv4Address,
) -> bool {
    let Ok(view) = UdpDatagramRef::parse(bytes) else {
        return false;
    };
    let Ok(length) = u16::try_from(view.bytes.len()) else {
        return false;
    };
    let bytes = &mut bytes[..usize::from(length)];
    bytes[6..8].fill(0);
    let value = checksum(bytes, ipv4_seed(source, destination, 17, length));
    let value = if value == 0 { u16::MAX } else { value };
    bytes[6..8].copy_from_slice(&value.to_be_bytes());
    true
}

/// Recomputes the IPv6 checksum in place using effective upper-layer addresses.
/// Returns false on invalid structure or length.
pub fn update_checksum_ipv6(
    bytes: &mut [u8],
    source: Ipv6Address,
    destination: Ipv6Address,
) -> bool {
    let Ok(view) = UdpDatagramRef::parse(bytes) else {
        return false;
    };
    let size = view.bytes.len();
    let Ok(length) = u32::try_from(size) else {
        return false;
    };
    let bytes = &mut bytes[..size];
    bytes[6..8].fill(0);
    let value = checksum(bytes, ipv6_seed(source, destination, 17, length));
    let value = if value == 0 { u16::MAX } else { value };
    bytes[6..8].copy_from_slice(&value.to_be_bytes());
    true
}

/// Encodes a UDP header for a caller-owned payload without copying that payload.
/// Returns false without modifying the header if the payload requires a jumbogram.
/// The checksum is initially zero; compute it before sending over IPv6.
pub fn encode_header(
    header: &mut [u8; HEADER_LEN],
    source_port: u16,
    destination_port: u16,
    payload_len: usize,
) -> bool {
    let Some(length) = payload_len.checked_add(HEADER_LEN) else {
        return false;
    };
    let Ok(length) = u16::try_from(length) else {
        return false;
    };
    header[..2].copy_from_slice(&source_port.to_be_bytes());
    header[2..4].copy_from_slice(&destination_port.to_be_bytes());
    header[4..6].copy_from_slice(&length.to_be_bytes());
    header[6..8].fill(0);
    true
}

/// Mutable view of the declared UDP wire range, excluding trailing storage.
pub struct UdpDatagramMut<'a> {
    bytes: &'a mut [u8],
}

impl<'a> UdpDatagramMut<'a> {
    /// Validates the datagram before borrowing its exact wire range.
    pub fn parse(bytes: &'a mut [u8]) -> Result<Self, DatagramError> {
        let length = UdpDatagramRef::parse(bytes)?.bytes().len();
        Ok(Self {
            bytes: &mut bytes[..length],
        })
    }

    /// Borrows the current datagram without revalidating its unchanged length.
    pub fn view(&self) -> UdpDatagramRef<'_> {
        UdpDatagramRef { bytes: self.bytes }
    }

    /// Sets the source port and invalidates the previous checksum.
    pub fn set_source_port(&mut self, port: u16) {
        self.bytes[..2].copy_from_slice(&port.to_be_bytes());
        self.bytes[6..8].fill(0);
    }

    /// Sets the destination port and invalidates the previous checksum.
    pub fn set_destination_port(&mut self, port: u16) {
        self.bytes[2..4].copy_from_slice(&port.to_be_bytes());
        self.bytes[6..8].fill(0);
    }

    /// Borrows payload storage and invalidates the previous checksum.
    pub fn payload_mut(&mut self) -> &mut [u8] {
        self.bytes[6..8].fill(0);
        &mut self.bytes[HEADER_LEN..]
    }

    /// Recomputes the IPv4 checksum after mutation.
    pub fn update_ipv4(&mut self, source: Ipv4Address, destination: Ipv4Address) {
        let length = self.bytes.len() as u16;
        self.bytes[6..8].fill(0);
        let value = checksum(self.bytes, ipv4_seed(source, destination, 17, length));
        let value = if value == 0 { u16::MAX } else { value };
        self.bytes[6..8].copy_from_slice(&value.to_be_bytes());
    }

    /// Recomputes the mandatory IPv6 checksum after mutation.
    pub fn update_ipv6(&mut self, source: Ipv6Address, destination: Ipv6Address) {
        let length = self.bytes.len() as u32;
        self.bytes[6..8].fill(0);
        let value = checksum(self.bytes, ipv6_seed(source, destination, 17, length));
        let value = if value == 0 { u16::MAX } else { value };
        self.bytes[6..8].copy_from_slice(&value.to_be_bytes());
    }
}

/// A UDP datagram retaining its original storage owner.
/// Structural validation never copies or flattens the payload.
pub struct UdpDatagram<B>(B);

impl<B: AsRef<[u8]>> UdpDatagram<B> {
    /// Validates and moves the original owner, returning it on failure.
    pub fn from_owner(owner: B) -> Result<Self, (DatagramError, B)> {
        match UdpDatagramRef::parse(owner.as_ref()) {
            Ok(_) => Ok(Self(owner)),
            Err(error) => Err((error, owner)),
        }
    }

    /// Borrows the current valid wire range.
    pub fn view(&self) -> Result<UdpDatagramRef<'_>, DatagramError> {
        UdpDatagramRef::parse(self.0.as_ref())
    }

    /// Returns the original storage owner without copying it.
    pub fn into_owner(self) -> B {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scatter_checksum_rejects_incomplete_and_excess_wire_data() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut header = [0; HEADER_LEN];
        assert!(encode_header(&mut header, 1234, 53, 3));
        let payload = [1, 2, 3];
        let length = HEADER_LEN + payload.len();
        for data in [&payload[..2], &payload[..0]] {
            let segments = [&header[..], data];
            assert_eq!(
                checksum_ipv4_segments(source, destination, length, segments),
                None
            );
            assert_eq!(
                checksum_ipv6_segments(source6, destination6, length, segments),
                None
            );
        }
        let segments = [&header[..], &payload[..], &[4][..]];
        assert_eq!(
            checksum_ipv4_segments(source, destination, length, segments),
            None
        );
        assert_eq!(
            checksum_ipv6_segments(source6, destination6, length, segments),
            None
        );
    }

    #[test]
    fn mutable_view_preserves_storage_and_updates_checksum() {
        let mut bytes = [0xa5; 16];
        bytes[4..6].copy_from_slice(&11u16.to_be_bytes());
        let address = bytes.as_ptr();
        let source = Ipv6Address::new([1; 8]);
        let destination = Ipv6Address::new([2; 8]);
        let mut view = UdpDatagramMut::parse(&mut bytes).unwrap();
        view.set_source_port(1234);
        view.set_destination_port(53);
        view.payload_mut().copy_from_slice(&[1, 2, 3]);
        assert_eq!(view.view().checksum(), 0);
        assert_eq!(view.view().bytes().as_ptr(), address);
        view.update_ipv6(source, destination);
        assert!(view.view().verify_ipv6(source, destination));
        assert_eq!(view.view().source_port(), 1234);
        assert_eq!(view.view().destination_port(), 53);
        assert_eq!(&bytes[11..], &[0xa5; 5]);
    }

    #[test]
    fn header_encoding_checks_length_before_writing() {
        let mut header = [42; HEADER_LEN];
        assert!(!encode_header(&mut header, 1, 2, usize::MAX));
        assert!(!encode_header(&mut header, 1, 2, 65_528));
        assert_eq!(header, [42; HEADER_LEN]);
        assert!(encode_header(&mut header, 1, 53, 65_527));
        assert_eq!(header, [0, 1, 0, 53, 255, 255, 0, 0]);
        assert!(encode_header(&mut header, 1, 53, 0));
        assert_eq!(header, [0, 1, 0, 53, 0, 8, 0, 0]);
    }

    #[test]
    fn scatter_checksum_matches_in_place_update() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut bytes = [42; 11];
        bytes[4..6].copy_from_slice(&11u16.to_be_bytes());
        let mut expected = bytes;
        assert!(update_checksum_ipv4(&mut expected, source, destination));
        let expected4 = u16::from_be_bytes([expected[6], expected[7]]);
        assert!(update_checksum_ipv6(&mut expected, source6, destination6));
        let expected6 = u16::from_be_bytes([expected[6], expected[7]]);
        for split in 0..=bytes.len() {
            let segments = [&bytes[..split], &[], &bytes[split..]];
            assert_eq!(
                checksum_ipv4_segments(source, destination, bytes.len(), segments),
                Some(expected4)
            );
            assert_eq!(
                checksum_ipv6_segments(source6, destination6, bytes.len(), segments),
                Some(expected6)
            );
        }
    }

    #[test]
    fn checksum_updates_preserve_payload_and_reject_invalid_buffers() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut bytes = [0; 12];
        bytes[5] = 9;
        bytes[8..].fill(42);
        let original = bytes;
        assert!(update_checksum_ipv4(&mut bytes, source, destination));
        assert!(
            UdpDatagramRef::parse(&bytes)
                .unwrap()
                .verify_ipv4(source, destination)
        );
        assert!(update_checksum_ipv6(&mut bytes, source6, destination6));
        assert!(
            UdpDatagramRef::parse(&bytes)
                .unwrap()
                .verify_ipv6(source6, destination6)
        );
        assert_eq!(&bytes[..6], &original[..6]);
        assert_eq!(&bytes[8..], &original[8..]);
        let mut invalid = [42; 3];
        assert!(!update_checksum_ipv4(&mut invalid, source, destination));
        assert!(!update_checksum_ipv6(&mut invalid, source6, destination6));
        assert_eq!(invalid, [42; 3]);
    }

    #[test]
    fn verifies_ip_checksums_and_rejects_corruption() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut bytes = [0; 9];
        bytes[5] = 9;
        bytes[8] = 42;
        assert!(
            UdpDatagramRef::parse(&bytes)
                .unwrap()
                .verify_ipv4(source, destination)
        );
        assert!(
            !UdpDatagramRef::parse(&bytes)
                .unwrap()
                .verify_ipv6(source6, destination6)
        );
        let value = checksum(&bytes, ipv4_seed(source, destination, 17, 9));
        bytes[6..8].copy_from_slice(&value.to_be_bytes());
        let view = UdpDatagramRef::parse(&bytes).unwrap();
        assert!(view.verify_ipv4(source, destination));
        assert!(!view.verify_ipv4(source, source));
        bytes[8] ^= 1;
        assert!(
            !UdpDatagramRef::parse(&bytes)
                .unwrap()
                .verify_ipv4(source, destination)
        );
        bytes[8] ^= 1;
        bytes[6..8].fill(0);
        let value = checksum(&bytes, ipv6_seed(source6, destination6, 17, 9));
        bytes[6..8].copy_from_slice(&value.to_be_bytes());
        let view = UdpDatagramRef::parse(&bytes).unwrap();
        assert!(view.verify_ipv6(source6, destination6));
        assert!(!view.verify_ipv6(source6, source6));
        bytes[8] ^= 1;
        assert!(
            !UdpDatagramRef::parse(&bytes)
                .unwrap()
                .verify_ipv6(source6, destination6)
        );
    }

    #[test]
    fn owner_retains_original_range_including_trailing_bytes() {
        let mut bytes = vec![0; 12].into_boxed_slice();
        bytes[5] = 10;
        let address = bytes.as_ptr();
        let datagram = UdpDatagram::from_owner(bytes).unwrap();
        let view = datagram.view().unwrap();
        assert_eq!(view.payload().as_ptr(), address.wrapping_add(8));
        assert_eq!(view.bytes().len(), 10);
        let owner = datagram.into_owner();
        assert_eq!(owner.as_ptr(), address);
        assert_eq!(owner.len(), 12);

        let invalid = vec![0; 7].into_boxed_slice();
        let address = invalid.as_ptr();
        let Err((DatagramError::Truncated, returned)) = UdpDatagram::from_owner(invalid) else {
            panic!("validation must return the original owner");
        };
        assert_eq!(returned.as_ptr(), address);
    }

    #[test]
    fn validates_length_and_borrows_payload() {
        let mut bytes = [0; 13];
        assert!(matches!(
            UdpDatagramRef::parse(&bytes),
            Err(DatagramError::UnsupportedJumbo)
        ));
        bytes[5] = 7;
        assert!(matches!(
            UdpDatagramRef::parse(&bytes),
            Err(DatagramError::Length)
        ));
        bytes[5] = 14;
        assert!(matches!(
            UdpDatagramRef::parse(&bytes),
            Err(DatagramError::Truncated)
        ));
        bytes[5] = 10;
        bytes[3] = 53;
        let datagram = UdpDatagramRef::parse(&bytes).unwrap();
        assert_eq!(datagram.destination_port(), 53);
        assert_eq!(datagram.bytes().len(), 10);
        assert_eq!(datagram.payload().as_ptr(), bytes[8..].as_ptr());
    }
}
