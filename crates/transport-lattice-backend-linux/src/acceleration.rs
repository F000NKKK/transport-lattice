//! Linux UDP syscall implementation; no reactor or socket ownership.
use std::{io, net::UdpSocket as StdUdpSocket};
use transport_lattice_platform::acceleration::CoalescedDatagrams;

pub(crate) fn send_segmented_linux(
    socket: &StdUdpSocket,
    data: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd, ptr};

    // cmsghdr alignment is required by CMSG_FIRSTHDR and CMSG_DATA.
    let mut control = [0usize; 8];
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: msghdr is a C structure whose zero representation initializes
    // unused pointers and lengths. All referenced buffers live through sendmsg.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(mem::size_of::<u16>() as u32) as _;
        let header = libc::CMSG_FIRSTHDR(&msg);
        if header.is_null() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = 103; // Linux UAPI UDP_SEGMENT.
        (*header).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
        ptr::write_unaligned(libc::CMSG_DATA(header).cast::<u16>(), segment_size);
        let result = libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT);
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    }
}

pub(super) fn recv_gro_linux(
    socket: &StdUdpSocket,
    buffer: &mut [u8],
) -> io::Result<CoalescedDatagrams> {
    use std::{mem, os::fd::AsRawFd, ptr};
    let mut control = [0usize; 16];
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: all message pointers reference live writable storage; ancillary
    // headers are traversed with libc helpers and their payload length checked.
    unsafe {
        let mut msg: libc::msghdr = mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen = mem::size_of_val(&control) as _;
        let result = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = result as usize;
        let mut segment_size = None;
        let mut header = libc::CMSG_FIRSTHDR(&msg);
        while !header.is_null() {
            if (*header).cmsg_level == libc::IPPROTO_UDP && (*header).cmsg_type == 104 {
                if (*header).cmsg_len < libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) as _ {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let size = ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::c_int>());
                if size <= 0 || size as usize > len {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                segment_size = Some(size as usize);
            }
            header = libc::CMSG_NXTHDR(&msg, header);
        }
        Ok(CoalescedDatagrams { len, segment_size })
    }
}

pub(super) fn send_batch_linux(socket: &StdUdpSocket, packets: &[&[u8]]) -> io::Result<usize> {
    match packets.len() {
        0 => Ok(0),
        1..=8 => send_batch_sized::<8>(socket, packets),
        9..=32 => send_batch_sized::<32>(socket, packets),
        _ => send_batch_sized::<64>(socket, packets),
    }
}

fn send_batch_sized<const LIMIT: usize>(
    socket: &StdUdpSocket,
    packets: &[&[u8]],
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd};
    let count = packets.len().min(LIMIT);
    // SAFETY: zero initializes unused C message fields. Each iovec points
    // into an immutable caller buffer, and sendmmsg reads only these bytes.
    // The kernel writes message lengths into the local message array.
    unsafe {
        let mut vectors: [libc::iovec; LIMIT] = mem::zeroed();
        let mut messages: [libc::mmsghdr; LIMIT] = mem::zeroed();
        for index in 0..count {
            vectors[index].iov_base = packets[index].as_ptr().cast_mut().cast();
            vectors[index].iov_len = packets[index].len();
            messages[index].msg_hdr.msg_iov = &mut vectors[index];
            messages[index].msg_hdr.msg_iovlen = 1;
        }
        let result = libc::sendmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT,
        );
        if result < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(result as usize)
        }
    }
}

pub(super) fn udp_option_supported(socket: &StdUdpSocket, option: libc::c_int) -> bool {
    use std::{mem, os::fd::AsRawFd};
    let mut value: libc::c_int = 0;
    let mut len = mem::size_of_val(&value) as libc::socklen_t;
    // SAFETY: getsockopt receives writable storage and its exact capacity.
    unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_UDP,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut len,
        ) == 0
    }
}

pub(super) fn enable_coalescing(socket: &StdUdpSocket) -> io::Result<()> {
    use std::{mem, os::fd::AsRawFd};
    let enabled: libc::c_int = 1;
    // SAFETY: the option points to an initialized integer of the given size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_UDP,
            104, // Linux UAPI UDP_GRO.
            (&enabled as *const libc::c_int).cast(),
            mem::size_of_val(&enabled) as libc::socklen_t,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Linux implementation of the shared nonblocking acceleration boundary.
pub struct LinuxUdpAcceleration;

impl transport_lattice_backend_native::acceleration::UdpAcceleration for LinuxUdpAcceleration {
    type CoalescedState = ();

    fn prepare_socket(socket: &StdUdpSocket) -> io::Result<()> {
        use std::{mem, os::fd::AsRawFd};
        for option in [103, 104] {
            if !udp_option_supported(socket, option) {
                continue;
            }
            let disabled: libc::c_int = 0;
            // SAFETY: the live socket and initialized integer are valid.
            let result = unsafe {
                libc::setsockopt(
                    socket.as_raw_fd(),
                    libc::IPPROTO_UDP,
                    option,
                    (&disabled as *const libc::c_int).cast(),
                    mem::size_of_val(&disabled) as libc::socklen_t,
                )
            };
            if result != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn capabilities(
        socket: &StdUdpSocket,
    ) -> transport_lattice_platform::acceleration::UdpCapabilities {
        use transport_lattice_platform::acceleration::UdpCapabilities;
        let mut capabilities = UdpCapabilities::BATCH_SEND | UdpCapabilities::BATCH_RECEIVE;
        if udp_option_supported(socket, 103) {
            capabilities |= UdpCapabilities::SEGMENTED_SEND;
        }
        if udp_option_supported(socket, 104) {
            capabilities |= UdpCapabilities::COALESCED_RECEIVE;
        }
        capabilities
    }

    fn send_segmented(
        socket: &StdUdpSocket,
        payload: &[u8],
        segment_size: u16,
    ) -> io::Result<usize> {
        send_segmented_linux(socket, payload, segment_size)
    }

    fn send_batch(socket: &StdUdpSocket, packets: &[&[u8]]) -> io::Result<usize> {
        send_batch_linux(socket, packets)
    }

    fn recv_batch(
        socket: &StdUdpSocket,
        slots: &mut [transport_lattice_platform::acceleration::ReceiveSlot<'_>],
    ) -> io::Result<usize> {
        match slots.len() {
            0 => Ok(0),
            1..=8 => recv_batch_sized::<8>(socket, slots),
            9..=32 => recv_batch_sized::<32>(socket, slots),
            _ => recv_batch_sized::<64>(socket, slots),
        }
    }

    fn recv_owned_batch(
        socket: &StdUdpSocket,
        slots: &mut [transport_lattice_platform::acceleration::OwnedReceiveSlot],
    ) -> io::Result<usize> {
        match slots.len() {
            0 => Ok(0),
            1..=8 => recv_owned_batch_sized::<8>(socket, slots),
            9..=32 => recv_owned_batch_sized::<32>(socket, slots),
            _ => recv_owned_batch_sized::<64>(socket, slots),
        }
    }

    fn enable_coalescing(socket: &StdUdpSocket) -> io::Result<()> {
        enable_coalescing(socket)
    }

    fn recv_coalesced(
        socket: &StdUdpSocket,
        _state: &Self::CoalescedState,
        buffer: &mut [u8],
    ) -> io::Result<CoalescedDatagrams> {
        recv_gro_linux(socket, buffer)
    }
}

fn recv_batch_sized<const LIMIT: usize>(
    socket: &StdUdpSocket,
    slots: &mut [transport_lattice_platform::acceleration::ReceiveSlot<'_>],
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd};
    let count = slots.len().min(LIMIT);
    if count == 0 {
        return Ok(0);
    }
    // SAFETY: zero initializes unused C message fields. Each iovec
    // borrows a distinct caller-owned buffer for the syscall duration.
    unsafe {
        let mut vectors: [libc::iovec; LIMIT] = mem::zeroed();
        let mut messages: [libc::mmsghdr; LIMIT] = mem::zeroed();
        for (index, slot) in slots[..count].iter_mut().enumerate() {
            vectors[index].iov_base = slot.buffer.as_mut_ptr().cast();
            vectors[index].iov_len = slot.buffer.len();
            messages[index].msg_hdr.msg_iov = &mut vectors[index];
            messages[index].msg_hdr.msg_iovlen = 1;
        }
        let received = libc::recvmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
        );
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        for (slot, message) in slots.iter_mut().zip(&messages).take(received as usize) {
            slot.len = (message.msg_len as usize).min(slot.buffer.len());
            slot.truncated = message.msg_hdr.msg_flags & libc::MSG_TRUNC != 0;
        }
        Ok(received as usize)
    }
}

fn recv_owned_batch_sized<const LIMIT: usize>(
    socket: &StdUdpSocket,
    slots: &mut [transport_lattice_platform::acceleration::OwnedReceiveSlot],
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd};
    let count = slots.len().min(LIMIT);
    if count == 0 {
        return Ok(0);
    }
    // SAFETY: zero initializes unused C message fields. Each iovec
    // borrows a distinct caller-owned buffer for the syscall duration.
    unsafe {
        let mut vectors: [libc::iovec; LIMIT] = mem::zeroed();
        let mut messages: [libc::mmsghdr; LIMIT] = mem::zeroed();
        for (index, slot) in slots[..count].iter_mut().enumerate() {
            let capacity = slot.capacity();
            vectors[index].iov_base = slot.storage_mut().as_mut_ptr().cast();
            vectors[index].iov_len = capacity;
            messages[index].msg_hdr.msg_iov = &mut vectors[index];
            messages[index].msg_hdr.msg_iovlen = 1;
        }
        let received = libc::recvmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
        );
        if received < 0 {
            return Err(io::Error::last_os_error());
        }
        if received as usize > count {
            return Err(io::ErrorKind::InvalidData.into());
        }
        for (slot, message) in slots.iter_mut().zip(&messages).take(received as usize) {
            slot.len = (message.msg_len as usize).min(slot.capacity());
            slot.truncated = message.msg_hdr.msg_flags & libc::MSG_TRUNC != 0;
        }
        Ok(received as usize)
    }
}
