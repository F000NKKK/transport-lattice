//! Windows-specific acceleration boundary.
use std::{io, net::UdpSocket, os::windows::io::AsRawSocket};

const IPPROTO_UDP: i32 = 17;
const UDP_SEND_MSG_SIZE: i32 = 2;
const UDP_RECV_MAX_COALESCED_SIZE: i32 = 3;

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn getsockopt(socket: usize, level: i32, name: i32, value: *mut u32, len: *mut i32) -> i32;
    fn setsockopt(socket: usize, level: i32, name: i32, value: *const u32, len: i32) -> i32;
    fn WSAGetLastError() -> i32;
}

fn socket_error() -> io::Error {
    // SAFETY: retrieves the thread-local Winsock error.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn reset_option(socket: &UdpSocket, option: i32) -> io::Result<()> {
    let mut value = 0u32;
    let mut len = 4;
    // SAFETY: the live socket and writable integer storage are valid.
    let result = unsafe {
        getsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_UDP,
            option,
            &raw mut value,
            &raw mut len,
        )
    };
    if result != 0 {
        let error = socket_error();
        // Older Winsock providers may not implement these UDP options.
        return match error.raw_os_error() {
            Some(10042 | 10045) => Ok(()),
            _ => Err(error),
        };
    }
    if len != 4 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if value == 0 {
        return Ok(());
    }
    // SAFETY: the option points to an initialized DWORD.
    let result = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_UDP,
            option,
            &0u32,
            4,
        )
    };
    if result != 0 {
        return Err(socket_error());
    }
    Ok(())
}

/// Winsock UDP acceleration driver.
pub struct WindowsUdpAcceleration;

impl transport_lattice_backend_native::acceleration::UdpAcceleration for WindowsUdpAcceleration {
    fn prepare_socket(socket: &UdpSocket) -> io::Result<()> {
        reset_option(socket, UDP_SEND_MSG_SIZE)?;
        reset_option(socket, UDP_RECV_MAX_COALESCED_SIZE)
    }
}
