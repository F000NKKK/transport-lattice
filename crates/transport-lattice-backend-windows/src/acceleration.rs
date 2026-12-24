//! Windows-specific acceleration boundary.
use std::{io, net::UdpSocket, os::windows::io::AsRawSocket};

const IPPROTO_UDP: i32 = 17;
const UDP_SEND_MSG_SIZE: i32 = 2;
const UDP_RECV_MAX_COALESCED_SIZE: i32 = 3;
#[cfg(test)]
const UDP_COALESCED_INFO: i32 = 3;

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

#[repr(C)]
struct WsaBuf {
    len: u32,
    buf: *mut u8,
}

#[repr(C)]
struct WsaMsg {
    name: *mut u8,
    namelen: i32,
    buffers: *mut WsaBuf,
    buffer_count: u32,
    control: WsaBuf,
    flags: u32,
}

#[repr(C)]
struct ControlHeader {
    len: usize,
    level: i32,
    kind: i32,
}

#[repr(C)]
struct SegmentControl {
    header: ControlHeader,
    size: u32,
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSASendMsg(
        socket: usize,
        message: *mut WsaMsg,
        flags: u32,
        sent: *mut u32,
        overlapped: *mut core::ffi::c_void,
        completion: *mut core::ffi::c_void,
    ) -> i32;
}

// Winsock ancillary data uses pointer-sized alignment.
#[cfg(test)]
fn coalesced_segment_size(control: &[u8], payload_len: usize) -> io::Result<Option<usize>> {
    let header_len = size_of::<ControlHeader>();
    let alignment = size_of::<usize>();
    let mut offset = 0;
    let mut segment = None;
    while control.len() - offset >= header_len {
        let header = &control[offset..];
        let len = usize::from_ne_bytes(header[..alignment].try_into().unwrap());
        if len < header_len || len > header.len() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let level = i32::from_ne_bytes(header[alignment..alignment + 4].try_into().unwrap());
        let kind = i32::from_ne_bytes(header[alignment + 4..alignment + 8].try_into().unwrap());
        if level == IPPROTO_UDP && kind == UDP_COALESCED_INFO {
            if len != header_len + 4 || segment.is_some() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let size = u32::from_ne_bytes(header[header_len..len].try_into().unwrap()) as usize;
            if size == 0 || size > payload_len {
                return Err(io::ErrorKind::InvalidData.into());
            }
            segment = Some(size);
        }
        let stride = len.div_ceil(alignment) * alignment;
        if stride > header.len() {
            break;
        }
        offset += stride;
    }
    Ok(segment)
}

/// Winsock UDP acceleration driver.
pub struct WindowsUdpAcceleration;

impl transport_lattice_backend_native::acceleration::UdpAcceleration for WindowsUdpAcceleration {
    fn send_segmented(socket: &UdpSocket, payload: &[u8], segment_size: u16) -> io::Result<usize> {
        let mut buffer = WsaBuf {
            len: u32::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
            buf: payload.as_ptr().cast_mut(),
        };
        let mut control = SegmentControl {
            header: ControlHeader {
                len: size_of::<ControlHeader>() + size_of::<u32>(),
                level: IPPROTO_UDP,
                kind: UDP_SEND_MSG_SIZE,
            },
            size: u32::from(segment_size),
        };
        let mut message = WsaMsg {
            name: std::ptr::null_mut(),
            namelen: 0,
            buffers: &raw mut buffer,
            buffer_count: 1,
            control: WsaBuf {
                len: size_of::<SegmentControl>() as u32,
                buf: (&raw mut control).cast(),
            },
            flags: 0,
        };
        let mut sent = 0;
        // SAFETY: all message buffers remain live for this synchronous call.
        // No overlapped operation is requested.
        let result = unsafe {
            WSASendMsg(
                socket.as_raw_socket() as usize,
                &raw mut message,
                0,
                &raw mut sent,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if result != 0 {
            return Err(socket_error());
        }
        Ok(sent as usize)
    }

    fn prepare_socket(socket: &UdpSocket) -> io::Result<()> {
        reset_option(socket, UDP_SEND_MSG_SIZE)?;
        reset_option(socket, UDP_RECV_MAX_COALESCED_SIZE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use transport_lattice_backend_native::acceleration::UdpAcceleration;

    #[test]
    fn coalesced_metadata_validation() {
        let mut control = Vec::new();
        control.extend_from_slice(&(size_of::<ControlHeader>() + 4).to_ne_bytes());
        control.extend_from_slice(&IPPROTO_UDP.to_ne_bytes());
        control.extend_from_slice(&UDP_COALESCED_INFO.to_ne_bytes());
        control.extend_from_slice(&128u32.to_ne_bytes());
        assert_eq!(coalesced_segment_size(&control, 257).unwrap(), Some(128));
        assert!(coalesced_segment_size(&control, 127).is_err());
        assert!(coalesced_segment_size(&control[..control.len() - 1], 257).is_err());
        assert_eq!(coalesced_segment_size(&[], 257).unwrap(), None);
    }

    #[test]
    fn segmented_send_preserves_datagram_boundaries() -> io::Result<()> {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = UdpSocket::bind(address)?;
            receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
            let sender = UdpSocket::bind(address)?;
            sender.connect(receiver.local_addr()?)?;
            let payload: Vec<u8> = (0..257).map(|i| (i % 251) as u8).collect();
            match WindowsUdpAcceleration::send_segmented(&sender, &payload, 128) {
                Ok(sent) => assert_eq!(sent, payload.len()),
                Err(error) if matches!(error.raw_os_error(), Some(10042 | 10045)) => {
                    eprintln!("UDP segmentation unsupported on {address}: {error}");
                    continue;
                }
                Err(error) => return Err(error),
            }
            let mut buffer = [0u8; 512];
            let mut offset = 0;
            for expected in [128, 128, 1] {
                let received = receiver.recv(&mut buffer)?;
                assert_eq!(received, expected);
                assert_eq!(&buffer[..received], &payload[offset..offset + expected]);
                offset += expected;
            }
            sender.send(&payload)?;
            assert_eq!(receiver.recv(&mut buffer)?, payload.len());
            assert_eq!(&buffer[..payload.len()], &payload[..]);
        }
        Ok(())
    }
}
