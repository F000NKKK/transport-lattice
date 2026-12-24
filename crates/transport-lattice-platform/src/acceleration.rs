//! Optional transport acceleration, independent of OS implementation details.

use std::{future::Future, io};

pub use cap_potentia_core::{CapabilityProvider, CapabilitySet, Unsupported};

cap_potentia_core::capabilities! {
    /// Native UDP operations supported by a provider or socket.
    pub UdpCapabilities: u8 {
        /// Native segmentation of a UDP payload.
        SEGMENTED_SEND = 1 << 0,
        /// Native coalescing of received UDP datagrams.
        COALESCED_RECEIVE = 1 << 1,
        /// Native submission of independent datagrams in a batch.
        BATCH_SEND = 1 << 2,
        /// Native reception of independent datagrams in a batch.
        BATCH_RECEIVE = 1 << 3
    }
}

/// Optional send operations. Unsupported implementations return an explicit error.
/// Native support does not imply physical NIC execution.
pub trait AcceleratedUdpSend: CapabilityProvider<Set = UdpCapabilities> + Send + Sync {
    /// Sends a payload as datagrams of at most the specified segment size.
    fn send_segmented<'a>(
        &'a self,
        _payload: &'a [u8],
        _segment_size: u16,
    ) -> impl Future<Output = io::Result<()>> + Send + 'a {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }

    /// Sends a prefix of independent datagrams, returning the accepted count.
    fn send_batch<'a>(
        &'a self,
        _packets: &'a [&'a [u8]],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }
}

/// Metadata for a receive containing one or more original datagrams.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CoalescedDatagrams {
    /// Initialized payload length.
    pub len: usize,
    /// Original segment size, or None for a single ordinary datagram.
    pub segment_size: Option<usize>,
}

/// Dedicated receive mode; must not expose aggregates as ordinary datagrams.
pub trait CoalescedUdpReceive: Send + Sync {
    /// Receives into caller-owned storage; rejects truncated aggregates.
    fn recv_coalesced<'a>(
        &'a self,
        buffer: &'a mut [u8],
    ) -> impl Future<Output = io::Result<CoalescedDatagrams>> + Send + 'a;
}

/// Consumes a connected socket to activate a dedicated coalesced receive mode.
/// Activation can fail even when the capability is advertised.
pub trait EnableCoalescedReceive: CapabilityProvider<Set = UdpCapabilities> + Sized {
    /// Socket in the dedicated receive mode.
    type Receiver: CoalescedUdpReceive;

    /// Enables native coalescing without a software fallback.
    fn into_coalesced(self) -> io::Result<Self::Receiver>;
}

/// Caller-owned storage and result metadata for one batch receive slot.
pub struct ReceiveSlot<'a> {
    /// Writable payload storage.
    pub buffer: &'a mut [u8],
    /// Number of bytes copied into the buffer.
    pub len: usize,
    /// Whether the original datagram exceeded the buffer capacity.
    pub truncated: bool,
}

/// Owned receive storage with a logical capacity independent of physical padding.
pub struct OwnedReceiveSlot {
    storage: Vec<u8>,
    capacity: usize,
    /// Number of payload bytes received.
    pub len: usize,
    /// Whether the original datagram exceeded logical capacity.
    pub truncated: bool,
}

impl OwnedReceiveSlot {
    /// Wraps initialized storage, retaining any extra bytes as backend padding.
    pub fn from_storage(storage: Vec<u8>, capacity: usize) -> io::Result<Self> {
        if storage.len() < capacity {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            storage,
            capacity,
            len: 0,
            truncated: false,
        })
    }

    /// Logical payload capacity.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Received payload, excluding backend padding.
    pub fn payload(&self) -> &[u8] {
        &self.storage[..self.len.min(self.capacity)]
    }

    /// Physical writable storage for backend implementations.
    #[doc(hidden)]
    pub fn storage_mut(&mut self) -> &mut [u8] {
        &mut self.storage
    }
}

/// Native batch reception on a connected UDP socket.
pub trait AcceleratedUdpReceive: CapabilityProvider<Set = UdpCapabilities> + Send + Sync {
    /// Allocates reusable receive storage with provider-specific padding.
    fn allocate_receive_slot(&self, _capacity: usize) -> io::Result<OwnedReceiveSlot> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Receives into reusable owned slots without exposing backend padding.
    fn recv_owned_batch<'a>(
        &'a self,
        _slots: &'a mut [OwnedReceiveSlot],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }

    /// Receives a prefix of slots, preserving individual datagram boundaries.
    /// Only the returned prefix contains new result metadata.
    fn recv_batch<'a>(
        &'a self,
        _slots: &'a mut [ReceiveSlot<'_>],
    ) -> impl Future<Output = io::Result<usize>> + Send + 'a {
        async { Err(io::ErrorKind::Unsupported.into()) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Context, Poll, Waker};

    struct UnsupportedSocket;

    impl CapabilityProvider for UnsupportedSocket {
        type Set = UdpCapabilities;

        fn capabilities(&self) -> Self::Set {
            UdpCapabilities::empty()
        }
    }

    impl AcceleratedUdpSend for UnsupportedSocket {}

    fn ready<T>(future: impl Future<Output = T>) -> T {
        let mut future = std::pin::pin!(future);
        match future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        {
            Poll::Ready(value) => value,
            Poll::Pending => panic!("unsupported operation suspended"),
        }
    }

    #[test]
    fn unsupported_operations_do_not_emulate_sends() {
        let socket = UnsupportedSocket;
        assert!(!socket.supports(UdpCapabilities::SEGMENTED_SEND));
        assert!(!socket.supports(UdpCapabilities::BATCH_SEND));
        assert_eq!(
            ready(socket.send_segmented(b"payload", 4))
                .unwrap_err()
                .kind(),
            io::ErrorKind::Unsupported
        );
        assert_eq!(
            ready(socket.send_batch(&[b"payload"])).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }
}
