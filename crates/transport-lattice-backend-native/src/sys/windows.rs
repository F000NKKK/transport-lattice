//! Nonblocking Winsock socket creation and datagram receive.
use std::{
    ffi::c_void,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream, UdpSocket},
    os::windows::io::{AsRawSocket, FromRawSocket},
    ptr,
};

use async_lattice::native::{Reactor, Registered};
use async_lattice::readiness::{Interest, ReadySource};
use transport_lattice_platform::ReceivedDatagram;

const AF_INET: u16 = 2;
const AF_INET6: u16 = 23;
const WSAEMSGSIZE: i32 = 10040;
const WSA_FLAG_OVERLAPPED: u32 = 0x01;
const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;

#[repr(C, align(8))]
struct Address {
    bytes: [u8; 128],
}

impl Address {
    fn new() -> Self {
        Self { bytes: [0; 128] }
    }

    fn encode(addr: SocketAddr) -> (Self, i32, i32) {
        let mut raw = Self::new();
        raw.bytes[2..4].copy_from_slice(&addr.port().to_be_bytes());
        let (family, len) = match addr {
            SocketAddr::V4(addr) => {
                raw.bytes[4..8].copy_from_slice(&addr.ip().octets());
                (AF_INET, 16)
            }
            SocketAddr::V6(addr) => {
                raw.bytes[4..8].copy_from_slice(&addr.flowinfo().to_be_bytes());
                raw.bytes[8..24].copy_from_slice(&addr.ip().octets());
                raw.bytes[24..28].copy_from_slice(&addr.scope_id().to_ne_bytes());
                (AF_INET6, 28)
            }
        };
        raw.bytes[..2].copy_from_slice(&family.to_ne_bytes());
        (raw, i32::from(family), len)
    }

    fn decode(&self, len: i32) -> io::Result<SocketAddr> {
        if !(2..=128).contains(&len) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let family = u16::from_ne_bytes(self.bytes[..2].try_into().unwrap());
        let port = u16::from_be_bytes(self.bytes[2..4].try_into().unwrap());
        match family {
            AF_INET if len >= 16 => Ok(SocketAddrV4::new(
                Ipv4Addr::from(<[u8; 4]>::try_from(&self.bytes[4..8]).unwrap()),
                port,
            )
            .into()),
            AF_INET6 if len >= 28 => Ok(SocketAddrV6::new(
                Ipv6Addr::from(<[u8; 16]>::try_from(&self.bytes[8..24]).unwrap()),
                port,
                u32::from_be_bytes(self.bytes[4..8].try_into().unwrap()),
                u32::from_ne_bytes(self.bytes[24..28].try_into().unwrap()),
            )
            .into()),
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }
}

#[link(name = "ws2_32")]
unsafe extern "system" {
    #[link_name = "WSASocketW"]
    fn socket(
        family: i32,
        kind: i32,
        protocol: i32,
        info: *mut c_void,
        group: u32,
        flags: u32,
    ) -> usize;
    #[link_name = "connect"]
    fn native_connect(socket: usize, address: *const c_void, len: i32) -> i32;
    #[link_name = "recv"]
    fn native_recv(socket: usize, buffer: *mut u8, len: i32, flags: i32) -> i32;
    #[link_name = "recvfrom"]
    fn native_recvfrom(
        socket: usize,
        buffer: *mut u8,
        len: i32,
        flags: i32,
        address: *mut c_void,
        address_len: *mut i32,
    ) -> i32;
    #[link_name = "WSAGetLastError"]
    fn last_error() -> i32;
}

fn socket_error() -> io::Error {
    // SAFETY: retrieves the thread-local error after a failed Winsock call.
    io::Error::from_raw_os_error(unsafe { last_error() })
}

pub(crate) async fn connect(
    reactor: &Reactor,
    remote: SocketAddr,
) -> io::Result<Registered<TcpStream>> {
    let (address, family, len) = Address::encode(remote);
    // Reactor construction initializes Winsock using std's private wake
    // sockets. SAFETY: WSASocketW returns a new owned socket on success.
    let raw = unsafe {
        socket(
            family,
            1, // SOCK_STREAM
            6, // IPPROTO_TCP
            ptr::null_mut(),
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        )
    };
    if raw == usize::MAX {
        return Err(socket_error());
    }
    // SAFETY: transfer ownership of the newly created socket to std.
    let stream = unsafe { TcpStream::from_raw_socket(raw as _) };
    stream.set_nonblocking(true)?;
    // SAFETY: the live nonblocking socket and initialized sockaddr are valid.
    let result = unsafe { native_connect(raw, address.bytes.as_ptr().cast(), len) };
    let pending = if result == 0 {
        false
    } else {
        let error = socket_error();
        match error.raw_os_error() {
            Some(10035 | 10036 | 10037 | 10004) => true,
            _ => return Err(error),
        }
    };
    let stream = reactor.register(stream)?;
    if pending {
        loop {
            stream.ready(Interest::Write).await?;
            if let Some(error) = stream.get_ref().take_error()? {
                return Err(error);
            }
            match stream.get_ref().peer_addr() {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::NotConnected => {}
                Err(error) => return Err(error),
            }
        }
    }
    Ok(stream)
}

pub(crate) fn recv_datagram(socket: &UdpSocket, buffer: &mut [u8]) -> io::Result<ReceivedDatagram> {
    let mut address = Address::new();
    let mut address_len = 128;
    let capacity = buffer.len().min(i32::MAX as usize);
    // SAFETY: the live socket and exclusively borrowed initialized output
    // buffers are valid for the provided lengths. The socket is nonblocking.
    let result = unsafe {
        native_recvfrom(
            socket.as_raw_socket() as usize,
            buffer.as_mut_ptr(),
            capacity as i32,
            0,
            address.bytes.as_mut_ptr().cast(),
            &raw mut address_len,
        )
    };
    let (len, truncated) = udp_receive_result(result, capacity)?;
    let peer = address
        .decode(address_len)
        .or_else(|_| socket.peer_addr())?;
    Ok(ReceivedDatagram {
        peer,
        len,
        truncated,
    })
}

fn udp_receive_result(result: i32, capacity: usize) -> io::Result<(usize, bool)> {
    if result >= 0 {
        let len = result as usize;
        if len > capacity {
            return Err(io::ErrorKind::InvalidData.into());
        }
        return Ok((len, false));
    }
    let error = socket_error();
    if error.raw_os_error() == Some(WSAEMSGSIZE) {
        // Winsock has copied the prefix and discarded the excess UDP bytes.
        Ok((capacity, true))
    } else {
        Err(error)
    }
}

pub(crate) fn recv_connected_payload(
    socket: &UdpSocket,
    buffer: &mut [u8],
) -> io::Result<(usize, bool)> {
    let capacity = buffer.len().min(i32::MAX as usize);
    // SAFETY: the connected nonblocking socket and initialized output
    // buffer remain valid throughout recv. No source address is requested.
    let result = unsafe {
        native_recv(
            socket.as_raw_socket() as usize,
            buffer.as_mut_ptr(),
            capacity as i32,
            0,
        )
    };
    udp_receive_result(result, capacity)
}

pub(crate) fn recv_stream(
    socket: &TcpStream,
    buffer: &mut [std::mem::MaybeUninit<u8>],
) -> io::Result<usize> {
    let capacity = buffer.len().min(i32::MAX as usize);
    loop {
        // SAFETY: the live nonblocking socket writes at most capacity bytes
        // into exclusive storage; no initialized Rust slice is constructed.
        let result = unsafe {
            native_recv(
                socket.as_raw_socket() as usize,
                buffer.as_mut_ptr().cast(),
                capacity as i32,
                0,
            )
        };
        if result >= 0 {
            let count = result as usize;
            if count > capacity {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(count);
        }
        let error = socket_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}
