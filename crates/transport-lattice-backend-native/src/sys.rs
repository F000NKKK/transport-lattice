#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub(crate) use unix::configure_darwin;
#[cfg(target_os = "linux")]
pub use unix::recv_connected_payload_linux;
#[cfg(unix)]
pub(crate) use unix::{connect, recv_datagram, recv_stream};
#[cfg(windows)]
pub(crate) use windows::{connect, recv_datagram, recv_stream};

pub(crate) fn recv_connected_datagram(
    socket: &std::net::UdpSocket,
    buffer: &mut [u8],
    peer: Option<std::net::SocketAddr>,
) -> std::io::Result<transport_lattice_platform::ReceivedDatagram> {
    #[cfg(target_os = "linux")]
    if let Some(peer) = peer {
        let (len, truncated) = recv_connected_payload_linux(socket, buffer)?;
        return Ok(transport_lattice_platform::ReceivedDatagram {
            peer,
            len,
            truncated,
        });
    }
    #[cfg(not(target_os = "linux"))]
    let _ = peer;
    recv_datagram(socket, buffer)
}
