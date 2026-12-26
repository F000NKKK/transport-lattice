//! Linux UDP syscall implementation; no reactor or socket ownership.
use std::{io, net::UdpSocket as StdUdpSocket};
use transport_lattice_platform::acceleration::CoalescedDatagrams;

// Linux UAPI UDP socket options, shared by capability probing and syscalls.
const UDP_SEGMENT: libc::c_int = 103;
const UDP_GRO: libc::c_int = 104;

// Linux CMSG_ALIGN rounds the header and payload separately to sizeof(size_t).
const fn ancillary_words(payload_bytes: usize) -> usize {
    let alignment = std::mem::size_of::<usize>();
    std::mem::size_of::<libc::cmsghdr>().div_ceil(alignment) + payload_bytes.div_ceil(alignment)
}

pub(crate) fn send_segmented_linux(
    socket: &StdUdpSocket,
    data: &[u8],
    segment_size: u16,
) -> io::Result<usize> {
    use std::{mem, os::fd::AsRawFd, ptr};

    // cmsghdr alignment is required by CMSG_FIRSTHDR and CMSG_DATA.
    // CMSG_SPACE includes alignment padding for the UDP_SEGMENT u16.
    const CONTROL_WORDS: usize = ancillary_words(std::mem::size_of::<u16>());
    const CONTROL_BYTES: usize = CONTROL_WORDS * std::mem::size_of::<usize>();
    let mut control = [0usize; CONTROL_WORDS];
    debug_assert_eq!(CONTROL_BYTES, unsafe {
        libc::CMSG_SPACE(mem::size_of::<u16>() as u32) as usize
    });
    let mut iov = libc::iovec {
        iov_base: data.as_ptr().cast_mut().cast(),
        iov_len: data.len(),
    };
    // SAFETY: all message fields are initialized and referenced buffers
    // remain live through sendmsg.
    unsafe {
        let msg = libc::msghdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: control.as_mut_ptr().cast(),
            msg_controllen: CONTROL_BYTES as _,
            msg_flags: 0,
        };
        let header = libc::CMSG_FIRSTHDR(&msg);
        if header.is_null() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = UDP_SEGMENT;
        (*header).cmsg_len = libc::CMSG_LEN(mem::size_of::<u16>() as u32) as _;
        ptr::write_unaligned(libc::CMSG_DATA(header).cast::<u16>(), segment_size);
        let result = libc::sendmsg(socket.as_raw_fd(), &msg, libc::MSG_DONTWAIT);
        if result < 0 {
            Err(io::Error::last_os_error())
        } else if result as usize != data.len() {
            // UDP sends are atomic, including segmented datagrams.
            Err(io::ErrorKind::InvalidData.into())
        } else {
            Ok(result as usize)
        }
    }
}

#[test]
fn udp_segment_control_alignment_matches_libc() {
    use std::mem::size_of;
    let alignment = size_of::<usize>();
    for payload in [0, 1, size_of::<u16>(), size_of::<libc::c_int>(), 8, 16, 32] {
        assert_eq!(ancillary_words(payload) * alignment, unsafe {
            libc::CMSG_SPACE(payload as u32) as usize
        });
    }
}

pub(super) fn recv_gro_linux(
    socket: &StdUdpSocket,
    buffer: &mut [u8],
) -> io::Result<CoalescedDatagrams> {
    use std::{mem, os::fd::AsRawFd, ptr};
    // Reserve room for GRO metadata and other enabled ancillary options.
    // Keep the existing capacity: callers may configure the socket externally.
    const CONTROL_WORDS: usize = 16;
    let mut control = [0usize; CONTROL_WORDS];
    let mut iov = libc::iovec {
        iov_base: buffer.as_mut_ptr().cast(),
        iov_len: buffer.len(),
    };
    // SAFETY: all message pointers reference live writable storage; ancillary
    // headers are traversed with libc helpers and their payload length checked.
    unsafe {
        let mut msg = libc::msghdr {
            msg_name: ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: control.as_mut_ptr().cast(),
            msg_controllen: mem::size_of_val(&control) as _,
            msg_flags: 0,
        };
        let result = libc::recvmsg(socket.as_raw_fd(), &mut msg, libc::MSG_DONTWAIT);
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        if msg.msg_flags & (libc::MSG_TRUNC | libc::MSG_CTRUNC) != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let len = result as usize;
        if len > buffer.len() || msg.msg_controllen > mem::size_of_val(&control) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let segment_size = gro_segment_size(&msg, len)?;
        Ok(CoalescedDatagrams { len, segment_size })
    }
}

// SAFETY: msg must reference aligned, initialized ancillary storage of
// at least msg_controllen bytes for the duration of this call.
#[inline]
unsafe fn gro_segment_size(msg: &libc::msghdr, len: usize) -> io::Result<Option<usize>> {
    use std::{mem, ptr};
    // SAFETY: the caller supplies the control storage; each header and payload
    // is checked against its remaining length before access.
    unsafe {
        let mut segment_size = None;
        let mut header = libc::CMSG_FIRSTHDR(msg);
        while !header.is_null() {
            let offset = (header as usize).wrapping_sub(msg.msg_control as usize);
            let remaining = msg.msg_controllen.saturating_sub(offset);
            if remaining < mem::size_of::<libc::cmsghdr>() {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let header_len = (*header).cmsg_len as usize;
            if header_len < mem::size_of::<libc::cmsghdr>() || header_len > remaining {
                return Err(io::ErrorKind::InvalidData.into());
            }
            if (*header).cmsg_level == libc::IPPROTO_UDP && (*header).cmsg_type == UDP_GRO {
                if (*header).cmsg_len < libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) as _ {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                let size = ptr::read_unaligned(libc::CMSG_DATA(header).cast::<libc::c_int>());
                if size <= 0 || size as usize > len {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if segment_size.replace(size as usize).is_some() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
            header = libc::CMSG_NXTHDR(msg, header);
        }
        Ok(segment_size)
    }
}

#[test]
fn gro_parser_validates_segment_metadata() {
    use std::{mem, ptr};

    const WORDS: usize = ancillary_words(mem::size_of::<libc::c_int>());
    let mut control = [0usize; WORDS * 2];
    let mut msg = libc::msghdr {
        msg_name: ptr::null_mut(),
        msg_namelen: 0,
        msg_iov: ptr::null_mut(),
        msg_iovlen: 0,
        msg_control: control.as_mut_ptr().cast(),
        msg_controllen: 0,
        msg_flags: 0,
    };
    // SAFETY: both headers and their payloads fit in aligned control storage.
    unsafe {
        assert_eq!(gro_segment_size(&msg, 100).unwrap(), None);
        msg.msg_controllen = (WORDS * mem::size_of::<usize>()) as _;
        let header = libc::CMSG_FIRSTHDR(&msg);
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = UDP_GRO;
        (*header).cmsg_len = libc::CMSG_LEN(mem::size_of::<libc::c_int>() as u32) as _;
        let payload = libc::CMSG_DATA(header).cast::<libc::c_int>();
        for size in [1, 50, 100] {
            ptr::write_unaligned(payload, size);
            assert_eq!(gro_segment_size(&msg, 100).unwrap(), Some(size as usize));
        }
        for size in [-1, 0, 101] {
            ptr::write_unaligned(payload, size);
            assert_eq!(
                gro_segment_size(&msg, 100).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        ptr::write_unaligned(payload, 50);
        let valid_len = (*header).cmsg_len;
        for invalid_len in [0, valid_len - 1, (mem::size_of_val(&control) + 1) as _] {
            (*header).cmsg_len = invalid_len;
            assert_eq!(
                gro_segment_size(&msg, 100).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        (*header).cmsg_len = valid_len;
        (*header).cmsg_type = UDP_SEGMENT;
        assert_eq!(gro_segment_size(&msg, 100).unwrap(), None);
        (*header).cmsg_type = UDP_GRO;
        msg.msg_controllen = mem::size_of_val(&control) as _;
        let second = libc::CMSG_NXTHDR(&msg, header);
        assert!(!second.is_null());
        (*second).cmsg_level = libc::IPPROTO_UDP;
        (*second).cmsg_type = UDP_GRO;
        (*second).cmsg_len = valid_len;
        ptr::write_unaligned(libc::CMSG_DATA(second).cast::<libc::c_int>(), 50);
        (*header).cmsg_type = UDP_SEGMENT;
        assert_eq!(gro_segment_size(&msg, 100).unwrap(), Some(50));
        (*header).cmsg_type = UDP_GRO;
        (*second).cmsg_type = UDP_SEGMENT;
        assert_eq!(gro_segment_size(&msg, 100).unwrap(), Some(50));
        (*second).cmsg_type = UDP_GRO;
        assert_eq!(
            gro_segment_size(&msg, 100).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}

#[inline]
fn batch_message(vector: *mut libc::iovec) -> libc::mmsghdr {
    libc::mmsghdr {
        msg_hdr: libc::msghdr {
            msg_name: std::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: vector,
            msg_iovlen: 1,
            msg_control: std::ptr::null_mut(),
            msg_controllen: 0,
            msg_flags: 0,
        },
        msg_len: 0,
    }
}

// The array length guarantees one distinct iovec for each message.
#[inline]
fn batch_messages<const LIMIT: usize>(
    vectors: &mut [libc::iovec; LIMIT],
) -> [libc::mmsghdr; LIMIT] {
    let base = vectors.as_mut_ptr();
    std::array::from_fn(|index| batch_message(base.wrapping_add(index)))
}

#[test]
fn batch_message_headers_reference_distinct_vectors() {
    fn check<const N: usize>() {
        let mut vectors = [libc::iovec {
            iov_base: std::ptr::null_mut(),
            iov_len: 0,
        }; N];
        let base = vectors.as_mut_ptr();
        let messages = batch_messages(&mut vectors);
        for (index, message) in messages.iter().enumerate() {
            assert_eq!(message.msg_hdr.msg_iov, base.wrapping_add(index));
            assert_eq!(message.msg_hdr.msg_iovlen, 1);
            assert!(message.msg_hdr.msg_name.is_null());
            assert!(message.msg_hdr.msg_control.is_null());
            assert_eq!(message.msg_hdr.msg_namelen, 0);
            assert_eq!(message.msg_hdr.msg_controllen, 0);
            assert_eq!(message.msg_hdr.msg_flags, 0);
            assert_eq!(message.msg_len, 0);
        }
    }

    check::<1>();
    check::<2>();
    check::<4>();
    check::<8>();
    check::<16>();
    check::<32>();
    check::<64>();
}

pub(super) fn send_batch_linux(socket: &StdUdpSocket, packets: &[&[u8]]) -> io::Result<usize> {
    match packets.len() {
        0 => Ok(0),
        1 => send_one_linux(socket, packets[0]),
        2 => send_batch_sized::<2>(socket, packets),
        3..=4 => send_batch_sized::<4>(socket, packets),
        5..=8 => send_batch_sized::<8>(socket, packets),
        9..=16 => send_batch_sized::<16>(socket, packets),
        17..=32 => send_batch_sized::<32>(socket, packets),
        _ => send_batch_sized::<64>(socket, packets),
    }
}

// A singleton batch needs no message or iovec array.
fn send_one_linux(socket: &StdUdpSocket, packet: &[u8]) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    // SAFETY: the live socket and immutable packet remain valid for send.
    let result = unsafe {
        libc::send(
            socket.as_raw_fd(),
            packet.as_ptr().cast(),
            packet.len(),
            libc::MSG_DONTWAIT,
        )
    };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else if result as usize != packet.len() {
        Err(io::ErrorKind::InvalidData.into())
    } else {
        Ok(1)
    }
}

// Keep descriptor storage in the selected specialization, not the dispatcher.
#[inline(never)]
fn send_batch_sized<const LIMIT: usize>(
    socket: &StdUdpSocket,
    packets: &[&[u8]],
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let count = packets.len().min(LIMIT);
    if count == 0 {
        return Ok(0);
    }
    // SAFETY: zero initializes unused C message fields. Each iovec points
    // into an immutable caller buffer, and sendmmsg reads only these bytes.
    // The kernel writes message lengths into the local message array.
    unsafe {
        let mut packet_iter = packets[..count].iter();
        let mut vectors: [libc::iovec; LIMIT] = std::array::from_fn(|_| {
            if let Some(packet) = packet_iter.next() {
                libc::iovec {
                    iov_base: packet.as_ptr().cast_mut().cast(),
                    iov_len: packet.len(),
                }
            } else {
                libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                }
            }
        });
        let mut messages = batch_messages(&mut vectors);
        let result = libc::sendmmsg(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as libc::c_uint,
            libc::MSG_DONTWAIT,
        );
        if result < 0 {
            Err(io::Error::last_os_error())
        } else if result as usize > count {
            Err(io::ErrorKind::InvalidData.into())
        } else {
            let sent = result as usize;
            // Linux UDP sends are atomic. Keep the per-message invariant check
            // in debug builds without adding a second pass to the release path.
            debug_assert!(
                messages[..sent]
                    .iter()
                    .zip(&packets[..sent])
                    .all(|(message, packet)| message.msg_len as usize == packet.len())
            );
            Ok(sent)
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
            && len as usize == mem::size_of::<libc::c_int>()
    }
}

#[test]
fn udp_capability_probe_rejects_unknown_option() -> io::Result<()> {
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let socket = StdUdpSocket::bind(address)?;
        assert!(!udp_option_supported(&socket, libc::c_int::MAX));
    }
    Ok(())
}

pub(super) fn enable_coalescing(socket: &StdUdpSocket) -> io::Result<()> {
    use std::{mem, os::fd::AsRawFd};
    let enabled: libc::c_int = 1;
    // SAFETY: the option points to an initialized integer of the given size.
    let result = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_UDP,
            UDP_GRO,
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
        for option in [UDP_SEGMENT, UDP_GRO] {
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
        if udp_option_supported(socket, UDP_SEGMENT) {
            capabilities |= UdpCapabilities::SEGMENTED_SEND;
        }
        if udp_option_supported(socket, UDP_GRO) {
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
            1 => recv_one_linux(socket, &mut slots[0]),
            2 => recv_batch_sized::<2, _>(socket, slots),
            3..=4 => recv_batch_sized::<4, _>(socket, slots),
            5..=8 => recv_batch_sized::<8, _>(socket, slots),
            9..=16 => recv_batch_sized::<16, _>(socket, slots),
            17..=32 => recv_batch_sized::<32, _>(socket, slots),
            _ => recv_batch_sized::<64, _>(socket, slots),
        }
    }

    fn recv_owned_batch(
        socket: &StdUdpSocket,
        slots: &mut [transport_lattice_platform::acceleration::OwnedReceiveSlot],
    ) -> io::Result<usize> {
        match slots.len() {
            0 => Ok(0),
            1 => recv_one_linux(socket, &mut slots[0]),
            2 => recv_batch_sized::<2, _>(socket, slots),
            3..=4 => recv_batch_sized::<4, _>(socket, slots),
            5..=8 => recv_batch_sized::<8, _>(socket, slots),
            9..=16 => recv_batch_sized::<16, _>(socket, slots),
            17..=32 => recv_batch_sized::<32, _>(socket, slots),
            _ => recv_batch_sized::<64, _>(socket, slots),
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

trait BatchSlot {
    fn writable(&mut self) -> &mut [u8];
    fn complete(&mut self, len: usize, truncated: bool);
}

impl BatchSlot for transport_lattice_platform::acceleration::ReceiveSlot<'_> {
    fn writable(&mut self) -> &mut [u8] {
        self.buffer
    }

    fn complete(&mut self, len: usize, truncated: bool) {
        self.len = len.min(self.buffer.len());
        self.truncated = truncated;
    }
}

impl BatchSlot for transport_lattice_platform::acceleration::OwnedReceiveSlot {
    fn writable(&mut self) -> &mut [u8] {
        let capacity = self.capacity();
        &mut self.storage_mut()[..capacity]
    }

    fn complete(&mut self, len: usize, truncated: bool) {
        self.len = len.min(self.capacity());
        self.truncated = truncated;
    }
}

// Linux MSG_TRUNC returns the original datagram length even when the
// destination is shorter. This preserves truncation without a message array.
fn recv_one_linux<S: BatchSlot>(socket: &StdUdpSocket, slot: &mut S) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let buffer = slot.writable();
    let capacity = buffer.len();
    // SAFETY: recv writes at most capacity bytes to the caller's live buffer.
    // MSG_TRUNC may report a larger length, but does not write beyond capacity.
    let result = unsafe {
        libc::recv(
            socket.as_raw_fd(),
            buffer.as_mut_ptr().cast(),
            capacity,
            libc::MSG_DONTWAIT | libc::MSG_TRUNC,
        )
    };
    if result < 0 {
        return Err(io::Error::last_os_error());
    }
    let len = result as usize;
    slot.complete(len.min(capacity), len > capacity);
    Ok(1)
}

#[test]
fn singleton_batch_preserves_datagram_boundaries_and_metadata() -> io::Result<()> {
    use transport_lattice_backend_native::acceleration::UdpAcceleration;
    use transport_lattice_platform::acceleration::{OwnedReceiveSlot, ReceiveSlot};

    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = StdUdpSocket::bind(address)?;
        let sender = StdUdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.connect(sender.local_addr()?)?;

        for (packet, capacity) in [
            (&b""[..], 0),
            (&b"x"[..], 0),
            (&b"abc"[..], 3),
            (&b"abcde"[..], 3),
            (&b""[..], 3),
        ] {
            let expected = &packet[..packet.len().min(capacity)];
            let truncated = packet.len() > capacity;

            let mut storage = [0; 3];
            let mut borrowed = [ReceiveSlot {
                buffer: &mut storage[..capacity],
                len: 0,
                truncated: false,
            }];
            assert_eq!(send_batch_linux(&sender, &[packet])?, 1);
            assert_eq!(
                LinuxUdpAcceleration::recv_batch(&receiver, &mut borrowed)?,
                1
            );
            assert_eq!(&borrowed[0].buffer[..borrowed[0].len], expected);
            assert_eq!(borrowed[0].truncated, truncated);
            assert_eq!(
                LinuxUdpAcceleration::recv_batch(&receiver, &mut borrowed)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(borrowed[0].len, expected.len());
            assert_eq!(borrowed[0].truncated, truncated);

            let mut owned = [OwnedReceiveSlot::from_storage(vec![0xa5; 8], capacity)?];
            assert_eq!(send_batch_linux(&sender, &[packet])?, 1);
            assert_eq!(
                LinuxUdpAcceleration::recv_owned_batch(&receiver, &mut owned)?,
                1
            );
            assert_eq!(owned[0].payload(), expected);
            assert_eq!(owned[0].truncated, truncated);
            assert!(
                owned[0].storage_mut()[capacity..]
                    .iter()
                    .all(|&b| b == 0xa5)
            );
            assert_eq!(
                LinuxUdpAcceleration::recv_owned_batch(&receiver, &mut owned)
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::WouldBlock
            );
            assert_eq!(owned[0].payload(), expected);
            assert_eq!(owned[0].truncated, truncated);
        }
    }
    Ok(())
}

// Keep descriptor storage in the selected specialization, not the dispatcher.
#[inline(never)]
fn recv_batch_sized<const LIMIT: usize, S: BatchSlot>(
    socket: &StdUdpSocket,
    slots: &mut [S],
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    let count = slots.len().min(LIMIT);
    if count == 0 {
        return Ok(0);
    }
    // SAFETY: zero initializes unused C message fields. Each iovec
    // borrows a distinct caller-owned buffer for the syscall duration.
    unsafe {
        let mut slot_iter = slots[..count].iter_mut();
        let mut vectors: [libc::iovec; LIMIT] = std::array::from_fn(|_| {
            if let Some(slot) = slot_iter.next() {
                let buffer = slot.writable();
                libc::iovec {
                    iov_base: buffer.as_mut_ptr().cast(),
                    iov_len: buffer.len(),
                }
            } else {
                libc::iovec {
                    iov_base: std::ptr::null_mut(),
                    iov_len: 0,
                }
            }
        });
        let mut messages = batch_messages(&mut vectors);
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
        for (slot, message) in slots[..received as usize]
            .iter_mut()
            .zip(&messages[..received as usize])
        {
            slot.complete(
                message.msg_len as usize,
                message.msg_hdr.msg_flags & libc::MSG_TRUNC != 0,
            );
        }
        Ok(received as usize)
    }
}

#[test]
#[ignore = "loopback receive benchmark"]
fn udp_batch_receive_benchmark() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };
    use transport_lattice_backend_native::acceleration::UdpAcceleration;
    use transport_lattice_platform::acceleration::{OwnedReceiveSlot, ReceiveSlot};

    println!("family,payload_bytes,batch,mode,receive_ns_per_datagram");
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        receiver.set_nonblocking(true)?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        for size in [64, 512, 1200] {
            for batch in [1, 2, 3, 4, 5, 8, 9, 16, 17, 32, 33, 64] {
                let packets: Vec<Vec<u8>> =
                    (0..batch).map(|index| vec![index as u8; size]).collect();
                let mut buffers = vec![vec![0; size]; batch];
                let mut borrowed: Vec<_> = buffers
                    .iter_mut()
                    .map(|buffer| ReceiveSlot {
                        buffer,
                        len: 0,
                        truncated: false,
                    })
                    .collect();
                let mut owned: Vec<_> = (0..batch)
                    .map(|_| OwnedReceiveSlot::from_storage(vec![0; size], size))
                    .collect::<io::Result<_>>()?;
                let mut samples = [[0.0; 3]; 5];
                for (round, sample) in samples.iter_mut().enumerate() {
                    for index in 0..3 {
                        let mode = (round + index) % 3;
                        let mut elapsed = Duration::ZERO;
                        for _ in 0..500 {
                            for packet in &packets {
                                assert_eq!(sender.send(packet)?, size);
                            }
                            let start = Instant::now();
                            let mut offset = 0;
                            while offset < batch {
                                let count = match mode {
                                    0 => {
                                        let slot = &mut borrowed[offset];
                                        slot.len = receiver.recv(slot.buffer)?;
                                        slot.truncated = false;
                                        1
                                    }
                                    1 => LinuxUdpAcceleration::recv_batch(
                                        &receiver,
                                        &mut borrowed[offset..],
                                    )?,
                                    _ => LinuxUdpAcceleration::recv_owned_batch(
                                        &receiver,
                                        &mut owned[offset..],
                                    )?,
                                };
                                if count == 0 || count > batch - offset {
                                    return Err(io::ErrorKind::InvalidData.into());
                                }
                                offset += count;
                            }
                            elapsed += start.elapsed();
                            for (index, packet) in packets.iter().enumerate() {
                                if mode == 2 {
                                    assert_eq!(owned[index].payload(), packet);
                                    assert!(!owned[index].truncated);
                                } else {
                                    let slot = &borrowed[index];
                                    assert_eq!(&slot.buffer[..slot.len], packet);
                                    assert!(!slot.truncated);
                                }
                            }
                        }
                        sample[mode] = elapsed.as_secs_f64() * 1e9 / (500 * batch) as f64;
                    }
                }
                for (mode, name) in ["ordinary", "borrowed", "owned"].iter().enumerate() {
                    let mut values = samples.map(|sample| sample[mode]);
                    values.sort_by(f64::total_cmp);
                    println!("{address},{size},{batch},{name},{:.3}", values[2]);
                }
            }
        }
    }
    Ok(())
}

// Keep the legacy singleton syscall path benchmark-only. Compare it with
// the direct path on the same socket, runner and payload, with identical
// truncation and ownership semantics for each receive pair.
#[cfg(test)]
fn benchmark_singleton_syscalls() -> io::Result<()> {
    use std::time::{Duration, Instant};
    use transport_lattice_platform::acceleration::{OwnedReceiveSlot, ReceiveSlot};

    const MODES: [&str; 6] = [
        "send_direct",
        "send_mmsg",
        "borrowed_direct",
        "borrowed_mmsg",
        "owned_direct",
        "owned_mmsg",
    ];
    const ITERATIONS: usize = 1000;

    // Separate prefix keeps the existing batch CSV schema and row counts.
    // The full log (including these rows) is retained by Performance CI.
    println!("singleton,family,payload_bytes,mode,median_ns,min_ns,max_ns");
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = StdUdpSocket::bind(address)?;
        let sender = StdUdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.connect(sender.local_addr()?)?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        for size in [64, 512, 1200] {
            let packet = vec![0x5a; size];
            let packets = [packet.as_slice()];
            let mut storage = vec![0; size];
            let mut borrowed = [ReceiveSlot {
                buffer: &mut storage,
                len: 0,
                truncated: false,
            }];
            let mut owned = [OwnedReceiveSlot::from_storage(vec![0; size], size)?];
            let mut scratch = vec![0; size];
            let mut samples = [[0.0; 6]; 6];

            for (round, sample) in samples.iter_mut().enumerate() {
                for index in 0..MODES.len() {
                    let mode = (round + index) % MODES.len();
                    let mut elapsed = Duration::ZERO;
                    for _ in 0..ITERATIONS {
                        if mode >= 2 {
                            assert_eq!(sender.send(&packet)?, size);
                        }

                        let start = Instant::now();
                        let count = match mode {
                            0 => send_one_linux(&sender, &packet)?,
                            1 => send_batch_sized::<1>(&sender, &packets)?,
                            2 => recv_one_linux(&receiver, &mut borrowed[0])?,
                            3 => recv_batch_sized::<1, _>(&receiver, &mut borrowed)?,
                            4 => recv_one_linux(&receiver, &mut owned[0])?,
                            _ => recv_batch_sized::<1, _>(&receiver, &mut owned)?,
                        };
                        elapsed += start.elapsed();

                        assert_eq!(count, 1);
                        match mode {
                            0 | 1 => {
                                assert_eq!(receiver.recv(&mut scratch)?, size);
                                assert_eq!(scratch, packet);
                            }
                            2 | 3 => {
                                assert_eq!(
                                    &borrowed[0].buffer[..borrowed[0].len],
                                    packet.as_slice()
                                );
                                assert!(!borrowed[0].truncated);
                            }
                            _ => {
                                assert_eq!(owned[0].payload(), packet.as_slice());
                                assert!(!owned[0].truncated);
                            }
                        }
                    }
                    sample[mode] = elapsed.as_secs_f64() * 1e9 / ITERATIONS as f64;
                }
            }

            for (mode, name) in MODES.iter().enumerate() {
                let mut values = samples.map(|sample| sample[mode]);
                values.sort_by(f64::total_cmp);
                println!(
                    "singleton,{address},{size},{name},{:.3},{:.3},{:.3}",
                    (values[2] + values[3]) / 2.0,
                    values[0],
                    values[5]
                );
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "loopback send benchmark"]
fn udp_batch_send_benchmark() -> io::Result<()> {
    use std::time::{Duration, Instant};

    println!("family,payload_bytes,batch,mode,send_ns_per_datagram");
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = StdUdpSocket::bind(address)?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        let sender = StdUdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        sender.set_nonblocking(true)?;
        for size in [64, 512, 1200] {
            for batch in [1, 2, 3, 4, 5, 8, 9, 16, 17, 32, 33, 64] {
                let packets: Vec<Vec<u8>> =
                    (0..batch).map(|index| vec![index as u8; size]).collect();
                let slices: Vec<_> = packets.iter().map(Vec::as_slice).collect();
                let mut buffer = vec![0; size];
                let mut samples = [[0.0; 2]; 8];
                for (round, sample) in samples.iter_mut().enumerate() {
                    for index in 0..2 {
                        let mode = (round + index) % 2;
                        let mut elapsed = Duration::ZERO;
                        for _ in 0..500 {
                            let start = Instant::now();
                            let mut offset = 0;
                            while offset < batch {
                                let count = if mode == 0 {
                                    let packet = slices[offset];
                                    if sender.send(packet)? != packet.len() {
                                        return Err(io::ErrorKind::InvalidData.into());
                                    }
                                    1
                                } else {
                                    send_batch_linux(&sender, &slices[offset..])?
                                };
                                if count == 0 || count > batch - offset {
                                    return Err(io::ErrorKind::InvalidData.into());
                                }
                                offset += count;
                            }
                            elapsed += start.elapsed();
                            for packet in &packets {
                                let len = receiver.recv(&mut buffer)?;
                                assert_eq!(&buffer[..len], packet);
                            }
                        }
                        sample[mode] = elapsed.as_secs_f64() * 1e9 / (500 * batch) as f64;
                    }
                }
                for (mode, name) in ["ordinary", "batch"].iter().enumerate() {
                    let mut values = samples.map(|sample| sample[mode]);
                    values.sort_by(f64::total_cmp);
                    println!(
                        "{address},{size},{batch},{name},{:.3}",
                        (values[3] + values[4]) / 2.0
                    );
                }
            }
        }
    }
    benchmark_singleton_syscalls()
}
