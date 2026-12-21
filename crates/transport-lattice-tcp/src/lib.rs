//! Borrowed TCP segment parsing without socket or runtime dependencies.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

use ip_lattice_model::{Ipv4Address, Ipv6Address};
use transport_lattice_model::checksum::{checksum, ipv4_seed, ipv6_seed};

/// Fixed TCP header length.
pub const MIN_HEADER_LEN: usize = 20;

/// Structural validation error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentError {
    /// Segment is shorter than its header.
    Truncated,
    /// Data offset is below the minimum header size.
    HeaderLength,
}

impl core::fmt::Display for SegmentError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Truncated => "truncated TCP segment",
            Self::HeaderLength => "invalid TCP data offset",
        })
    }
}

impl std::error::Error for SegmentError {}

/// Structurally validated segment. Caller supplies a complete IP payload;
/// checksum verification and TCP state processing are separate operations.
#[derive(Debug)]
pub struct TcpSegmentRef<'a> {
    bytes: &'a [u8],
    header_len: usize,
}

impl<'a> TcpSegmentRef<'a> {
    /// Validates the fixed header and data offset.
    pub fn parse(bytes: &'a [u8]) -> Result<Self, SegmentError> {
        if bytes.len() < MIN_HEADER_LEN {
            return Err(SegmentError::Truncated);
        }
        let header_len = usize::from(bytes[12] >> 4) * 4;
        if header_len < MIN_HEADER_LEN {
            return Err(SegmentError::HeaderLength);
        }
        if bytes.len() < header_len {
            return Err(SegmentError::Truncated);
        }
        Ok(Self { bytes, header_len })
    }

    /// Verifies the checksum using the IPv4 pseudo-header.
    pub fn verify_ipv4(&self, source: Ipv4Address, destination: Ipv4Address) -> bool {
        let Ok(length) = u16::try_from(self.bytes.len()) else {
            return false;
        };
        checksum(self.bytes, ipv4_seed(source, destination, 6, length)) == 0
    }

    /// Verifies the checksum using effective IPv6 upper-layer addresses.
    pub fn verify_ipv6(&self, source: Ipv6Address, destination: Ipv6Address) -> bool {
        let Ok(length) = u32::try_from(self.bytes.len()) else {
            return false;
        };
        checksum(self.bytes, ipv6_seed(source, destination, 6, length)) == 0
    }

    /// Source port.
    pub fn source_port(&self) -> u16 {
        u16::from_be_bytes([self.bytes[0], self.bytes[1]])
    }

    /// Destination port.
    pub fn destination_port(&self) -> u16 {
        u16::from_be_bytes([self.bytes[2], self.bytes[3]])
    }

    /// Sequence number.
    pub fn sequence(&self) -> u32 {
        u32::from_be_bytes(self.bytes[4..8].try_into().expect("validated header"))
    }

    /// Acknowledgment number.
    pub fn acknowledgment(&self) -> u32 {
        u32::from_be_bytes(self.bytes[8..12].try_into().expect("validated header"))
    }

    /// Eight traditional TCP control flags, in wire order.
    pub fn flags(&self) -> u8 {
        self.bytes[13]
    }

    /// Advertised receive window.
    pub fn window(&self) -> u16 {
        u16::from_be_bytes([self.bytes[14], self.bytes[15]])
    }

    /// Wire checksum (not verified by parsing).
    pub fn checksum(&self) -> u16 {
        u16::from_be_bytes([self.bytes[16], self.bytes[17]])
    }

    /// Borrowed TCP options, not decoded.
    pub fn options(&self) -> &'a [u8] {
        &self.bytes[MIN_HEADER_LEN..self.header_len]
    }

    /// Borrowed application data.
    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[self.header_len..]
    }
}

/// A TCP segment retaining its original storage owner.
/// Structural validation never copies or flattens the payload.
pub struct TcpSegment<B>(B);

impl<B: AsRef<[u8]>> TcpSegment<B> {
    /// Validates and moves the original owner, returning it on failure.
    pub fn from_owner(owner: B) -> Result<Self, (SegmentError, B)> {
        match TcpSegmentRef::parse(owner.as_ref()) {
            Ok(_) => Ok(Self(owner)),
            Err(error) => Err((error, owner)),
        }
    }

    /// Borrows the current valid wire range.
    pub fn view(&self) -> Result<TcpSegmentRef<'_>, SegmentError> {
        TcpSegmentRef::parse(self.0.as_ref())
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
    fn verifies_ip_checksums_and_rejects_corruption() {
        let source = Ipv4Address::new(192, 0, 2, 1);
        let destination = Ipv4Address::new(198, 51, 100, 2);
        let source6 = Ipv6Address::new([1; 8]);
        let destination6 = Ipv6Address::new([2; 8]);
        let mut bytes = [0; 21];
        bytes[12] = 0x50;
        bytes[20] = 42;
        let value = checksum(&bytes, ipv4_seed(source, destination, 6, 21));
        bytes[16..18].copy_from_slice(&value.to_be_bytes());
        let view = TcpSegmentRef::parse(&bytes).unwrap();
        assert!(view.verify_ipv4(source, destination));
        assert!(!view.verify_ipv4(source, source));
        bytes[20] ^= 1;
        assert!(
            !TcpSegmentRef::parse(&bytes)
                .unwrap()
                .verify_ipv4(source, destination)
        );
        bytes[20] ^= 1;
        bytes[16..18].fill(0);
        let value = checksum(&bytes, ipv6_seed(source6, destination6, 6, 21));
        bytes[16..18].copy_from_slice(&value.to_be_bytes());
        let view = TcpSegmentRef::parse(&bytes).unwrap();
        assert!(view.verify_ipv6(source6, destination6));
        assert!(!view.verify_ipv6(source6, source6));
        bytes[20] ^= 1;
        assert!(
            !TcpSegmentRef::parse(&bytes)
                .unwrap()
                .verify_ipv6(source6, destination6)
        );
    }

    #[test]
    fn original_owner_is_returned_on_success_and_failure() {
        let mut bytes = vec![0; 24].into_boxed_slice();
        bytes[12] = 0x50;
        let address = bytes.as_ptr();
        let segment = TcpSegment::from_owner(bytes).unwrap();
        assert_eq!(
            segment.view().unwrap().payload().as_ptr(),
            address.wrapping_add(20)
        );
        let owner = segment.into_owner();
        assert_eq!(owner.as_ptr(), address);

        let invalid = vec![0; 19].into_boxed_slice();
        let address = invalid.as_ptr();
        let Err((SegmentError::Truncated, owner)) = TcpSegment::from_owner(invalid) else {
            panic!("validation must return the original owner");
        };
        assert_eq!(owner.as_ptr(), address);
    }

    #[test]
    fn checks_offset_before_accessing_payload() {
        let mut bytes = [0; 27];
        assert!(matches!(
            TcpSegmentRef::parse(&bytes),
            Err(SegmentError::HeaderLength)
        ));
        bytes[12] = 0x80;
        assert!(matches!(
            TcpSegmentRef::parse(&bytes),
            Err(SegmentError::Truncated)
        ));
        bytes[12] = 0x60;
        bytes[2..4].copy_from_slice(&443u16.to_be_bytes());
        bytes[13] = 0x12;
        let segment = TcpSegmentRef::parse(&bytes).unwrap();
        assert_eq!(segment.destination_port(), 443);
        assert_eq!(segment.flags(), 0x12);
        assert_eq!(segment.options().len(), 4);
        assert_eq!(segment.payload().len(), 3);
        assert_eq!(segment.payload().as_ptr(), bytes[24..].as_ptr());
    }
}
