//! Backend injection boundary for native UDP acceleration.

use std::{io, net::UdpSocket};
use transport_lattice_platform::acceleration::{CoalescedDatagrams, UdpCapabilities};

/// Nonblocking native operations supplied by an OS backend.
///
/// Implementations must preserve datagram boundaries and return WouldBlock
/// when readiness must be awaited. No operation may silently emulate support.
pub trait UdpAcceleration: Send + Sync + 'static {
    /// Backend-owned state retained for the lifetime of a coalesced receiver.
    type CoalescedState: Send + Sync + 'static;

    /// Whether a provider-created socket retains its connected peer.
    ///
    /// Opt in only if backend operations never reconnect the socket or expose
    /// a clone that can change its peer. Adopted sockets are never cached.
    const STABLE_CONNECTED_PEER: bool = false;

    /// Observes native support on the supplied socket.
    fn capabilities(_socket: &UdpSocket) -> UdpCapabilities {
        UdpCapabilities::empty()
    }

    /// Extra writable bytes required after the logical capacity of an owned
    /// batch receive buffer. Borrowed slices retain their original contract.
    const BATCH_RECEIVE_PADDING: usize = 0;

    /// Allocates initialized storage for an owned receive slot, including
    /// backend-required padding. The caller retains the logical capacity.
    fn allocate_batch_receive_buffer(capacity: usize) -> io::Result<Vec<u8>> {
        let physical = capacity
            .checked_add(Self::BATCH_RECEIVE_PADDING)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let mut buffer = Vec::new();
        buffer
            .try_reserve_exact(physical)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        buffer.resize(physical, 0);
        Ok(buffer)
    }

    /// Prepares an adopted socket for ordinary datagram semantics.
    ///
    /// Backends must reject or disable incompatible socket-wide offload
    /// settings before the socket is registered.
    fn prepare_socket(_socket: &UdpSocket) -> io::Result<()> {
        Ok(())
    }

    /// Sends a segmented payload and returns the accepted byte count.
    fn send_segmented(
        _socket: &UdpSocket,
        _payload: &[u8],
        _segment_size: u16,
    ) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Sends a prefix of independent datagrams.
    fn send_batch(_socket: &UdpSocket, _packets: &[&[u8]]) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Receives a prefix of independent datagrams.
    fn recv_batch(
        _socket: &UdpSocket,
        _slots: &mut [transport_lattice_platform::acceleration::ReceiveSlot<'_>],
    ) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Receives into reusable owned slots.
    fn recv_owned_batch(
        _socket: &UdpSocket,
        _slots: &mut [transport_lattice_platform::acceleration::OwnedReceiveSlot],
    ) -> io::Result<usize> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Enables coalesced receive before the socket is exposed in coalesced receive mode.
    fn enable_coalescing(_socket: &UdpSocket) -> io::Result<Self::CoalescedState> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Receives a coalesced payload into caller-owned storage.
    fn recv_coalesced(
        _socket: &UdpSocket,
        _state: &Self::CoalescedState,
        _buffer: &mut [u8],
    ) -> io::Result<CoalescedDatagrams> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

/// Native sockets without an accelerated UDP implementation.
pub struct NoUdpAcceleration;

impl UdpAcceleration for NoUdpAcceleration {
    type CoalescedState = ();
    const STABLE_CONNECTED_PEER: bool = true;
}

#[cfg(target_os = "linux")]
pub use crate::sys::recv_connected_payload_linux;
