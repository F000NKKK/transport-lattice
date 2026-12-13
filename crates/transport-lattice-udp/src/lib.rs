//! Borrowed UDP datagram parsing without socket or runtime dependencies.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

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

#[cfg(test)]
mod tests {
    use super::*;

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
