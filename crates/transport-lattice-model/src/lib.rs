//! Shared transport value types, independent of OS and runtime.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod checksum;

pub use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};

/// Validated inclusive port range. Empty/reversed ranges are unrepresentable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    /// Constructs an inclusive range, rejecting reversed bounds.
    pub const fn new(start: u16, end: u16) -> Option<Self> {
        if start <= end {
            Some(Self { start, end })
        } else {
            None
        }
    }

    /// Constructs a range containing exactly one port.
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    /// First included port.
    pub const fn start(self) -> u16 {
        self.start
    }

    /// Last included port.
    pub const fn end(self) -> u16 {
        self.end
    }

    /// Tests membership.
    pub const fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_ranges_and_inclusive_bounds() {
        assert!(PortRange::new(53, 52).is_none());
        let range = PortRange::new(53, 54).unwrap();
        assert_eq!((range.start(), range.end()), (53, 54));
        assert!(range.contains(53));
        assert!(range.contains(54));
        assert!(!range.contains(55));
        assert!(PortRange::single(0).contains(0));
        assert!(PortRange::single(u16::MAX).contains(u16::MAX));
    }
}
