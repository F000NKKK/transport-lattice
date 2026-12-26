//! Windows-specific acceleration boundary.
use std::{io, net::UdpSocket, os::windows::io::AsRawSocket};

use transport_lattice_platform::acceleration::{CoalescedDatagrams, UdpCapabilities};

const IPPROTO_UDP: i32 = 17;
const UDP_SEND_MSG_SIZE: i32 = 2;
const UDP_RECV_MAX_COALESCED_SIZE: i32 = 3;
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

fn udp_option_supported(socket: &UdpSocket, option: i32) -> bool {
    let mut value = 0u32;
    let mut len = 4;
    // SAFETY: the live socket and writable DWORD storage are valid.
    let result = unsafe {
        getsockopt(
            socket.as_raw_socket() as usize,
            IPPROTO_UDP,
            option,
            &raw mut value,
            &raw mut len,
        )
    };
    result == 0 && len == 4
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

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

type RecvMsg = unsafe extern "system" fn(
    usize,
    *mut WsaMsg,
    *mut u32,
    *mut core::ffi::c_void,
    *mut core::ffi::c_void,
) -> i32;

#[link(name = "ws2_32")]
unsafe extern "system" {
    fn WSAIoctl(
        socket: usize,
        code: u32,
        input: *const Guid,
        input_len: u32,
        output: *mut Option<RecvMsg>,
        output_len: u32,
        returned: *mut u32,
        overlapped: *mut core::ffi::c_void,
        completion: *mut core::ffi::c_void,
    ) -> i32;
}

fn recv_msg_function(socket: &UdpSocket) -> io::Result<RecvMsg> {
    let guid = Guid {
        data1: 0xf689d7c8,
        data2: 0x6f1f,
        data3: 0x436b,
        data4: [0x8a, 0x53, 0xe5, 0x4f, 0xe3, 0x51, 0xc3, 0x22],
    };
    let mut function = None;
    let mut returned = 0;
    // SAFETY: the GUID and function pointer output have the Winsock ABI.
    let result = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            0xc8000006,
            &guid,
            size_of::<Guid>() as u32,
            &raw mut function,
            size_of::<Option<RecvMsg>>() as u32,
            &raw mut returned,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if result != 0 {
        return Err(socket_error());
    }
    if returned as usize != size_of::<Option<RecvMsg>>() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    function.ok_or_else(|| io::ErrorKind::Unsupported.into())
}

#[cfg(test)]
struct CoalescedReceiver<'a> {
    socket: &'a UdpSocket,
    receive: RecvMsg,
}

#[cfg(test)]
impl<'a> CoalescedReceiver<'a> {
    fn new(socket: &'a UdpSocket) -> io::Result<Self> {
        Ok(Self {
            socket,
            receive: recv_msg_function(socket)?,
        })
    }

    fn recv(&self, payload: &mut [u8]) -> io::Result<(usize, Option<usize>)> {
        receive_coalesced(self.socket, self.receive, payload)
    }
}

fn receive_coalesced(
    socket: &UdpSocket,
    receive: RecvMsg,
    payload: &mut [u8],
) -> io::Result<(usize, Option<usize>)> {
    let mut control = [0usize; 16];
    let mut buffer = WsaBuf {
        len: u32::try_from(payload.len()).map_err(|_| io::ErrorKind::InvalidInput)?,
        buf: payload.as_mut_ptr(),
    };
    let mut message = WsaMsg {
        name: std::ptr::null_mut(),
        namelen: 0,
        buffers: &raw mut buffer,
        buffer_count: 1,
        control: WsaBuf {
            len: size_of_val(&control) as u32,
            buf: control.as_mut_ptr().cast(),
        },
        flags: 0,
    };
    let mut received = 0;
    // SAFETY: all writable buffers remain valid during the synchronous call.
    let result = unsafe {
        receive(
            socket.as_raw_socket() as usize,
            &raw mut message,
            &raw mut received,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if result != 0 {
        let error = socket_error();
        return if error.raw_os_error() == Some(10040) {
            Err(io::ErrorKind::InvalidData.into())
        } else {
            Err(error)
        };
    }
    let len = received as usize;
    let control_len = message.control.len as usize;
    if message.flags & 0x0300 != 0 || len > payload.len() || control_len > size_of_val(&control) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    // SAFETY: initialized aligned storage, bounded by the original capacity.
    let metadata = unsafe { std::slice::from_raw_parts(control.as_ptr().cast(), control_len) };
    Ok((len, coalesced_segment_size(metadata, len)?))
}

/// Socket-provider-specific receive extension retained by the native receiver.
pub struct WindowsCoalescedState(RecvMsg);

/// Winsock UDP acceleration driver.
pub struct WindowsUdpAcceleration;

impl transport_lattice_backend_native::acceleration::UdpAcceleration for WindowsUdpAcceleration {
    type CoalescedState = WindowsCoalescedState;
    const STABLE_CONNECTED_PEER: bool = true;

    fn capabilities(socket: &UdpSocket) -> UdpCapabilities {
        let mut capabilities = UdpCapabilities::empty();
        if udp_option_supported(socket, UDP_SEND_MSG_SIZE) {
            capabilities |= UdpCapabilities::SEGMENTED_SEND;
        }
        if udp_option_supported(socket, UDP_RECV_MAX_COALESCED_SIZE)
            && recv_msg_function(socket).is_ok()
        {
            capabilities |= UdpCapabilities::COALESCED_RECEIVE;
        }
        capabilities
    }

    fn enable_coalescing(socket: &UdpSocket) -> io::Result<Self::CoalescedState> {
        let receive = recv_msg_function(socket)?;
        // SAFETY: the live socket and initialized DWORD are valid.
        let result = unsafe {
            setsockopt(
                socket.as_raw_socket() as usize,
                IPPROTO_UDP,
                UDP_RECV_MAX_COALESCED_SIZE,
                &65535u32,
                4,
            )
        };
        if result != 0 {
            return Err(socket_error());
        }
        Ok(WindowsCoalescedState(receive))
    }

    fn recv_coalesced(
        socket: &UdpSocket,
        state: &Self::CoalescedState,
        buffer: &mut [u8],
    ) -> io::Result<CoalescedDatagrams> {
        let (len, segment_size) = receive_coalesced(socket, state.0, buffer)?;
        Ok(CoalescedDatagrams { len, segment_size })
    }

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
    fn recvmsg_preserves_ordinary_datagram() -> io::Result<()> {
        let receiver = UdpSocket::bind("127.0.0.1:0")?;
        let sender = UdpSocket::bind("127.0.0.1:0")?;
        receiver.connect(sender.local_addr()?)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        let receiver = CoalescedReceiver::new(&receiver)?;
        let mut buffer = [0u8; 128];
        for payload in [b"ordinary".as_slice(), b"second", b""] {
            sender.send(payload)?;
            let (len, segment) = receiver.recv(&mut buffer)?;
            assert_eq!(&buffer[..len], payload);
            assert_eq!(segment, None);
        }
        Ok(())
    }

    #[test]
    fn native_coalesced_receive_preserves_payload() -> io::Result<()> {
        for address in ["127.0.0.1:0", "[::1]:0"] {
            let receiver = UdpSocket::bind(address)?;
            let sender = UdpSocket::bind(address)?;
            receiver.connect(sender.local_addr()?)?;
            sender.connect(receiver.local_addr()?)?;
            receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
            if !WindowsUdpAcceleration::capabilities(&receiver)
                .contains(UdpCapabilities::COALESCED_RECEIVE)
            {
                eprintln!("URO unavailable on {address}");
                continue;
            }
            let state = WindowsUdpAcceleration::enable_coalescing(&receiver)?;
            let payload: Vec<u8> = (0..3073).map(|i| (i % 251) as u8).collect();
            match WindowsUdpAcceleration::send_segmented(&sender, &payload, 1024) {
                Ok(sent) => assert_eq!(sent, payload.len()),
                Err(error) if matches!(error.raw_os_error(), Some(10042 | 10045)) => {
                    // Explicit test-only ordinary send path.
                    for chunk in payload.chunks(1024) {
                        assert_eq!(sender.send(chunk)?, chunk.len());
                    }
                }
                Err(error) => return Err(error),
            }
            let mut buffer = [0u8; 4096];
            let mut offset = 0;
            let mut count = 0;
            while offset < payload.len() {
                let received =
                    WindowsUdpAcceleration::recv_coalesced(&receiver, &state, &mut buffer)?;
                assert!(received.len > 0);
                assert!(received.len <= payload.len() - offset);
                assert_eq!(
                    &buffer[..received.len],
                    &payload[offset..offset + received.len]
                );
                let size = received.segment_size.unwrap_or(received.len);
                for chunk in buffer[..received.len].chunks(size) {
                    assert_eq!(chunk.len(), 1024.min(payload.len() - offset));
                    offset += chunk.len();
                    count += 1;
                }
            }
            assert_eq!(count, 4);
        }
        Ok(())
    }

    #[test]
    #[ignore = "release-mode loopback performance measurement"]
    fn udp_offload_benchmark() -> io::Result<()> {
        use std::{hint::black_box, time::Instant};
        println!("family,payload_bytes,batch,mode,ns_per_datagram,receive_calls");
        for address in ["127.0.0.1:0", "[::1]:0"] {
            for size in [64usize, 512, 1200] {
                for batch in [8usize, 32] {
                    for mode in ["ordinary", "uso", "uso-uro"] {
                        let receiver = UdpSocket::bind(address)?;
                        let sender = UdpSocket::bind(address)?;
                        receiver.connect(sender.local_addr()?)?;
                        sender.connect(receiver.local_addr()?)?;
                        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
                        let state = if mode == "uso-uro" {
                            if !WindowsUdpAcceleration::capabilities(&receiver)
                                .contains(UdpCapabilities::COALESCED_RECEIVE)
                            {
                                continue;
                            }
                            Some(WindowsUdpAcceleration::enable_coalescing(&receiver)?)
                        } else {
                            None
                        };
                        let payload = vec![42u8; size * batch];
                        let mut buffer = vec![0u8; payload.len()];
                        let mut samples = [0f64; 5];
                        let mut calls = 0usize;
                        for sample in &mut samples {
                            let start = Instant::now();
                            for _ in 0..500 {
                                if mode == "ordinary" {
                                    for chunk in payload.chunks(size) {
                                        assert_eq!(sender.send(chunk)?, size);
                                    }
                                } else {
                                    assert_eq!(
                                        WindowsUdpAcceleration::send_segmented(
                                            &sender,
                                            &payload,
                                            size as u16,
                                        )?,
                                        payload.len()
                                    );
                                }
                                let mut offset = 0;
                                while offset < payload.len() {
                                    let len = if let Some(state) = &state {
                                        let result = WindowsUdpAcceleration::recv_coalesced(
                                            &receiver,
                                            state,
                                            &mut buffer,
                                        )?;
                                        assert_eq!(result.segment_size.unwrap_or(result.len), size);
                                        result.len
                                    } else {
                                        let len = receiver.recv(&mut buffer)?;
                                        assert_eq!(len, size);
                                        len
                                    };
                                    assert!(len > 0 && len % size == 0);
                                    assert_eq!(&buffer[..len], &payload[offset..offset + len]);
                                    black_box(&buffer[..len]);
                                    offset += len;
                                    calls += 1;
                                }
                            }
                            *sample = start.elapsed().as_secs_f64() * 1e9 / (500 * batch) as f64;
                        }
                        samples.sort_by(f64::total_cmp);
                        println!("{address},{size},{batch},{mode},{:.3},{calls}", samples[2]);
                    }
                }
            }
        }
        Ok(())
    }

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
