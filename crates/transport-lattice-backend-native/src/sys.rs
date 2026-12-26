#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub(crate) use unix::configure_darwin;
#[cfg(target_os = "macos")]
use unix::recv_connected_payload;
#[cfg(target_os = "linux")]
pub use unix::recv_connected_payload_linux;
#[cfg(target_os = "linux")]
use unix::recv_connected_payload_linux as recv_connected_payload;
#[cfg(unix)]
pub(crate) use unix::{connect, recv_datagram, recv_stream};
#[cfg(windows)]
use windows::recv_connected_payload;
#[cfg(windows)]
pub(crate) use windows::{connect, recv_datagram, recv_stream};

pub(crate) fn recv_connected_datagram(
    socket: &std::net::UdpSocket,
    buffer: &mut [u8],
    peer: Option<std::net::SocketAddr>,
) -> std::io::Result<transport_lattice_platform::ReceivedDatagram> {
    if let Some(peer) = peer {
        // Preserve the established Winsock path for an empty destination.
        #[cfg(windows)]
        if buffer.is_empty() {
            return recv_datagram(socket, buffer);
        }
        let (len, truncated) = recv_connected_payload(socket, buffer)?;
        return Ok(transport_lattice_platform::ReceivedDatagram {
            peer,
            len,
            truncated,
        });
    }
    recv_datagram(socket, buffer)
}
