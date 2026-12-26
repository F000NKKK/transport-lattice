//! Optional Darwin extended datagram ABI discovery.

use std::sync::OnceLock;

#[repr(C)]
struct Message {
    name: *mut core::ffi::c_void,
    name_len: u32,
    iov: *mut core::ffi::c_void,
    iov_len: i32,
    control: *mut core::ffi::c_void,
    control_len: u32,
    flags: i32,
    data_len: usize,
}

type BatchFn = unsafe extern "C" fn(i32, *mut Message, u32, i32) -> isize;

unsafe extern "C" {
    fn dlsym(
        handle: *mut core::ffi::c_void,
        symbol: *const core::ffi::c_char,
    ) -> *mut core::ffi::c_void;
}

fn resolve(symbol: &core::ffi::CStr) -> Option<BatchFn> {
    // SAFETY: Darwin RTLD_DEFAULT searches loaded images. The two callers
    // supply only the known extended datagram ABI symbol names.
    let address = unsafe { dlsym((-2isize) as *mut core::ffi::c_void, symbol.as_ptr()) };
    if address.is_null() {
        None
    } else {
        // SAFETY: the resolved symbol has the XNU extended datagram signature.
        Some(unsafe { std::mem::transmute::<*mut core::ffi::c_void, BatchFn>(address) })
    }
}

fn batch_symbols() -> &'static (Option<BatchFn>, Option<BatchFn>) {
    static SYMBOLS: OnceLock<(Option<BatchFn>, Option<BatchFn>)> = OnceLock::new();
    SYMBOLS.get_or_init(|| (resolve(c"sendmsg_x"), resolve(c"recvmsg_x")))
}

#[test]
fn extended_datagram_abi_discovery() {
    let (send, receive) = batch_symbols();
    eprintln!(
        "Darwin extended datagram symbols: send={}, receive={}",
        send.is_some(),
        receive.is_some()
    );
    assert_eq!(size_of::<Message>(), 56);
    assert_eq!(align_of::<Message>(), 8);
    assert_eq!(std::mem::offset_of!(Message, name), 0);
    assert_eq!(std::mem::offset_of!(Message, name_len), 8);
    assert_eq!(std::mem::offset_of!(Message, iov), 16);
    assert_eq!(std::mem::offset_of!(Message, iov_len), 24);
    assert_eq!(std::mem::offset_of!(Message, control), 32);
    assert_eq!(std::mem::offset_of!(Message, control_len), 40);
    assert_eq!(std::mem::offset_of!(Message, flags), 44);
    assert_eq!(std::mem::offset_of!(Message, data_len), 48);
    assert_eq!(size_of::<IoVec>(), 16);
    assert_eq!(align_of::<IoVec>(), 8);
}

#[repr(C)]
struct IoVec {
    base: *mut core::ffi::c_void,
    len: usize,
}

fn send_batch(socket: &std::net::UdpSocket, packets: &[&[u8]]) -> std::io::Result<usize> {
    use std::{io, os::fd::AsRawFd};
    let count = packets.len().min(32);
    if count == 0 {
        return Ok(0);
    }
    let send = batch_symbols().0.ok_or(io::ErrorKind::Unsupported)?;
    // SAFETY: zero is valid for all fields of these C descriptor structures.
    let mut vectors: [IoVec; 32] = unsafe { std::mem::zeroed() };
    // SAFETY: zero initializes optional pointers and lengths.
    let mut messages: [Message; 32] = unsafe { std::mem::zeroed() };
    for (index, packet) in packets[..count].iter().enumerate() {
        vectors[index].base = packet.as_ptr().cast_mut().cast();
        vectors[index].len = packet.len();
        messages[index].iov = (&raw mut vectors[index]).cast();
        messages[index].iov_len = 1;
    }
    // SAFETY: descriptors and borrowed payloads remain live for the call.
    let sent = unsafe { send(socket.as_raw_fd(), messages.as_mut_ptr(), count as u32, 0) };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    if sent as usize > count {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(sent as usize)
}

#[test]
fn extended_send_preserves_datagrams() -> std::io::Result<()> {
    use std::{io, net::UdpSocket, time::Duration};
    if batch_symbols().0.is_none() {
        eprintln!("sendmsg_x unavailable");
        return Ok(());
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        sender.set_nonblocking(true)?;
        let packets: [&[u8]; 3] = [b"abc", b"longer payload", b"tail"];
        let mut offset = 0;
        while offset < packets.len() {
            let sent = send_batch(&sender, &packets[offset..])?;
            if sent == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            offset += sent;
        }
        let mut buffer = [0u8; 64];
        for packet in packets {
            let len = receiver.recv(&mut buffer)?;
            assert_eq!(&buffer[..len], packet);
        }
        assert_eq!(send_batch(&sender, &[])?, 0);
    }
    Ok(())
}

use transport_lattice_platform::acceleration::{OwnedReceiveSlot, ReceiveSlot, UdpCapabilities};

fn recv_batch(
    socket: &std::net::UdpSocket,
    slots: &mut [ReceiveSlot<'_>],
) -> std::io::Result<usize> {
    use std::{io, os::fd::AsRawFd};
    let count = slots.len().min(32);
    if count == 0 {
        return Ok(0);
    }
    let receive = batch_symbols().1.ok_or(io::ErrorKind::Unsupported)?;
    // One extra writable byte distinguishes exact fits from silent truncation.
    let mut overflow = [std::mem::MaybeUninit::<u8>::uninit(); 32];
    // SAFETY: all descriptor fields admit zero.
    let mut vectors: [[IoVec; 2]; 32] = unsafe { std::mem::zeroed() };
    let mut messages: [Message; 32] = unsafe { std::mem::zeroed() };
    for (index, slot) in slots[..count].iter_mut().enumerate() {
        let direct = slot.buffer.len().min(65536);
        let excess = usize::from(direct < 65536);
        vectors[index][0].base = slot.buffer.as_mut_ptr().cast();
        vectors[index][0].len = direct;
        vectors[index][1].base = overflow[index].as_mut_ptr().cast();
        vectors[index][1].len = excess;
        messages[index].iov = if direct == 0 {
            (&raw mut vectors[index][1]).cast()
        } else {
            (&raw mut vectors[index][0]).cast()
        };
        messages[index].iov_len = if direct == 0 || excess == 0 { 1 } else { 2 };
    }
    // SAFETY: descriptors refer to distinct writable buffers for the call.
    // Darwin MSG_DONTWAIT is 0x80.
    let received = unsafe {
        receive(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as u32,
            0x80,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received as usize > count {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let completed = &messages[..received as usize];
    if completed.iter().zip(slots.iter()).any(|(message, slot)| {
        let direct = slot.buffer.len().min(65536);
        message.data_len > direct + usize::from(direct < 65536)
    }) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for (slot, message) in slots.iter_mut().zip(completed) {
        #[cfg(test)]
        eprintln!(
            "recvmsg_x: capacity={}, data_len={}, flags={:#x}",
            slot.buffer.len(),
            message.data_len,
            message.flags
        );
        slot.len = message.data_len.min(slot.buffer.len());
        slot.truncated = message.data_len > slot.buffer.len() || message.flags & 0x10 != 0;
    }
    Ok(received as usize)
}

#[test]
#[ignore = "extended receive truncation semantics under investigation"]
fn extended_receive_preserves_boundaries() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };
    if batch_symbols().1.is_none() {
        eprintln!("recvmsg_x unavailable");
        return Ok(());
    }
    let mut valid = true;
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.set_nonblocking(true)?;
        let large = vec![0x5a; 8192];
        for packet in [
            b"abc".as_slice(),
            b"oversized",
            b"tail",
            b"",
            b"x",
            &large,
            b"next",
            b"",
        ] {
            sender.send(packet)?;
        }
        let mut buffers = [[0u8; 4]; 8];
        let mut slots = buffers.each_mut().map(|buffer| ReceiveSlot {
            buffer,
            len: usize::MAX,
            truncated: false,
        });
        slots[4].buffer = &mut [];
        slots[7].buffer = &mut [];
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut offset = 0;

        while offset < slots.len() {
            match recv_batch(&receiver, &mut slots[offset..]) {
                Ok(count) => offset += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline && offset < slots.len() {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        for (slot, (expected, truncated)) in slots.iter().zip([
            (b"abc".as_slice(), false),
            (b"over".as_slice(), true),
            (b"tail".as_slice(), false),
            (b"".as_slice(), false),
            (b"".as_slice(), true),
            (b"ZZZZ".as_slice(), true),
            (b"next".as_slice(), false),
            (b"".as_slice(), false),
        ]) {
            let payload_ok = &slot.buffer[..slot.len] == expected;
            eprintln!(
                "Rust family={address} len={} trunc={} expected_trunc={truncated} payload_ok={payload_ok}",
                slot.len, slot.truncated
            );
            valid &= payload_ok && slot.truncated == truncated;
        }
    }
    if valid {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

fn recv_padded_batch(
    socket: &std::net::UdpSocket,
    slots: &mut [OwnedReceiveSlot],
) -> std::io::Result<usize> {
    use std::{io, os::fd::AsRawFd};
    let count = slots.len().min(32);
    if count == 0 {
        return Ok(0);
    }
    let receive = batch_symbols().1.ok_or(io::ErrorKind::Unsupported)?;
    // SAFETY: zero is valid for these C descriptors.
    let mut vectors: [IoVec; 32] = unsafe { std::mem::zeroed() };
    let mut messages: [Message; 32] = unsafe { std::mem::zeroed() };
    for (index, slot) in slots[..count].iter_mut().enumerate() {
        let physical = slot
            .capacity()
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let storage = slot.storage_mut();
        if storage.len() < physical {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        vectors[index].base = storage.as_mut_ptr().cast();
        vectors[index].len = physical;
        messages[index].iov = (&raw mut vectors[index]).cast();
        messages[index].iov_len = 1;
    }
    // SAFETY: descriptors refer to distinct writable buffers for the call.
    // Darwin MSG_DONTWAIT is 0x80.
    let received = unsafe {
        receive(
            socket.as_raw_fd(),
            messages.as_mut_ptr(),
            count as u32,
            0x80,
        )
    };
    if received < 0 {
        return Err(io::Error::last_os_error());
    }
    if received as usize > count {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let completed = &messages[..received as usize];
    if completed
        .iter()
        .zip(slots.iter())
        .any(|(message, slot)| message.data_len > slot.capacity() + 1)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    for (slot, message) in slots.iter_mut().zip(completed) {
        #[cfg(test)]
        eprintln!(
            "recvmsg_x: capacity={}, data_len={}, flags={:#x}",
            slot.capacity(),
            message.data_len,
            message.flags
        );
        let capacity = slot.capacity();
        slot.len = message.data_len.min(capacity);
        slot.truncated = message.data_len > capacity || message.flags & 0x10 != 0;
    }
    Ok(received as usize)
}

#[test]
#[ignore = "extended receive truncation semantics under investigation"]
fn extended_receive_padded_preserves_boundaries() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };
    if batch_symbols().1.is_none() {
        eprintln!("recvmsg_x unavailable");
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut valid = true;
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.set_nonblocking(true)?;
        let large = vec![0x5a; 8192];
        for packet in [
            b"abc".as_slice(),
            b"oversized",
            b"tail",
            b"",
            b"x",
            &large,
            b"next",
            b"",
        ] {
            sender.send(packet)?;
        }
        let mut slots = Vec::new();
        for capacity in [4, 4, 4, 4, 0, 4, 4, 0] {
            slots.push(OwnedReceiveSlot::from_storage(
                vec![0; capacity + 1],
                capacity,
            )?);
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut offset = 0;

        while offset < slots.len() {
            match recv_padded_batch(&receiver, &mut slots[offset..]) {
                Ok(count) => offset += count,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline && offset < slots.len() {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        for (slot, (expected, truncated)) in slots.iter().zip([
            (b"abc".as_slice(), false),
            (b"over".as_slice(), true),
            (b"tail".as_slice(), false),
            (b"".as_slice(), false),
            (b"".as_slice(), true),
            (b"ZZZZ".as_slice(), true),
            (b"next".as_slice(), false),
            (b"".as_slice(), false),
        ]) {
            let payload_ok = slot.payload() == expected;
            eprintln!(
                "Rust family={address} len={} trunc={} expected_trunc={truncated} payload_ok={payload_ok}",
                slot.len, slot.truncated
            );
            valid &= payload_ok && slot.truncated == truncated;
        }
    }
    if valid {
        Ok(())
    } else {
        Err(io::ErrorKind::InvalidData.into())
    }
}

#[test]
#[ignore = "extended receive semantics under investigation"]
fn extended_receive_preserves_unfilled_slots() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };

    if batch_symbols().1.is_none() {
        eprintln!("recvmsg_x unavailable");
        return Ok(());
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.set_nonblocking(true)?;
        let mut buffers = [[42u8; 8]; 3];
        let mut slots = buffers.each_mut().map(|buffer| ReceiveSlot {
            buffer,
            len: usize::MAX,
            truncated: true,
        });

        assert_eq!(recv_batch(&receiver, &mut [])?, 0);
        sender.send(b"abc")?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match recv_batch(&receiver, &mut slots) {
                Ok(1) => break,
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                Err(error) => return Err(error),
            }
            if Instant::now() >= deadline {
                return Err(io::ErrorKind::TimedOut.into());
            }
        }
        assert_eq!(slots[0].len, 3);
        assert!(!slots[0].truncated);
        assert_eq!(slots[0].buffer, b"abc*****");
        for slot in &slots[1..] {
            assert_eq!(slot.len, usize::MAX);
            assert!(slot.truncated);
            assert_eq!(slot.buffer, &[42; 8]);
        }
    }
    Ok(())
}

#[test]
#[ignore = "extended receive semantics under investigation"]
fn extended_receive_empty_datagram_followed_by_would_block() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };
    if batch_symbols().1.is_none() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        for offered in [1, 2] {
            let receiver = UdpSocket::bind(address)?;
            let sender = UdpSocket::bind(address)?;
            sender.connect(receiver.local_addr()?)?;
            receiver.set_nonblocking(true)?;
            sender.send(b"")?;
            let mut buffers = [[42u8; 8]; 2];
            let mut slots = buffers.each_mut().map(|buffer| ReceiveSlot {
                buffer,
                len: usize::MAX,
                truncated: true,
            });

            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                match recv_batch(&receiver, &mut slots[..offered]) {
                    Ok(1) => {
                        assert_eq!(slots[0].len, 0);
                        assert!(!slots[0].truncated);
                        break;
                    }
                    Ok(0) => {}
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                    Err(error) => return Err(error),
                }
                if Instant::now() >= deadline {
                    eprintln!("empty datagram lost or unreported: {address}, offered={offered}");
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
        }
    }
    Ok(())
}

/// Darwin-specific native UDP acceleration driver.
pub struct DarwinUdpAcceleration;

impl transport_lattice_backend_native::acceleration::UdpAcceleration for DarwinUdpAcceleration {
    type CoalescedState = ();
    const STABLE_CONNECTED_PEER: bool = true;

    const BATCH_RECEIVE_PADDING: usize = 1;

    fn capabilities(_socket: &std::net::UdpSocket) -> UdpCapabilities {
        let mut capabilities = UdpCapabilities::empty();
        if batch_symbols().0.is_some() {
            capabilities |= UdpCapabilities::BATCH_SEND;
        }
        if batch_symbols().1.is_some() {
            capabilities |= UdpCapabilities::BATCH_RECEIVE;
        }
        capabilities
    }

    fn recv_batch(
        socket: &std::net::UdpSocket,
        slots: &mut [ReceiveSlot<'_>],
    ) -> std::io::Result<usize> {
        recv_batch(socket, slots)
    }

    fn recv_owned_batch(
        socket: &std::net::UdpSocket,
        slots: &mut [OwnedReceiveSlot],
    ) -> std::io::Result<usize> {
        recv_padded_batch(socket, slots)
    }

    fn send_batch(socket: &std::net::UdpSocket, packets: &[&[u8]]) -> std::io::Result<usize> {
        send_batch(socket, packets)
    }
}

#[test]
fn darwin_driver_advertises_resolved_operations() {
    use transport_lattice_backend_native::acceleration::UdpAcceleration;
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let capabilities = DarwinUdpAcceleration::capabilities(&socket);
    assert_eq!(
        capabilities.contains(UdpCapabilities::BATCH_SEND),
        batch_symbols().0.is_some()
    );
    assert_eq!(
        capabilities.contains(UdpCapabilities::BATCH_RECEIVE),
        batch_symbols().1.is_some()
    );
}

#[test]
#[ignore = "performance measurement"]
fn udp_batch_benchmark() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };

    if batch_symbols().0.is_none() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    println!("family,payload_bytes,batch,mode,ns_per_datagram");
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        for size in [64, 512, 1200] {
            for batch in [8, 32] {
                let payloads: Vec<Vec<u8>> =
                    (0..batch).map(|index| vec![index as u8; size]).collect();
                let packets: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
                let mut buffer = vec![0; size + 1];
                for mode in ["ordinary", "batch"] {
                    let mut samples = [0.0; 5];
                    for sample in &mut samples {
                        let start = Instant::now();
                        for _ in 0..500 {
                            if mode == "batch" {
                                let mut offset = 0;
                                while offset < batch {
                                    let sent = send_batch(&sender, &packets[offset..])?;
                                    if sent == 0 {
                                        return Err(io::ErrorKind::WriteZero.into());
                                    }
                                    offset += sent;
                                }
                            } else {
                                for packet in &packets {
                                    assert_eq!(sender.send(packet)?, size);
                                }
                            }
                            for packet in &packets {
                                let len = receiver.recv(&mut buffer)?;
                                assert_eq!(&buffer[..len], *packet);
                            }
                        }
                        *sample = start.elapsed().as_secs_f64() * 1e9 / (500 * batch) as f64;
                    }
                    samples.sort_by(f64::total_cmp);
                    println!("{address},{size},{batch},{mode},{:.3}", samples[2]);
                }
            }
        }
    }
    Ok(())
}

#[test]
fn owned_receive_rejects_missing_padding_before_syscall() -> std::io::Result<()> {
    use std::{io, net::UdpSocket};
    if batch_symbols().1.is_none() {
        return Ok(());
    }
    let receiver = UdpSocket::bind("127.0.0.1:0")?;
    receiver.set_nonblocking(true)?;
    let mut slots = [OwnedReceiveSlot::from_storage(vec![0; 4], 4)?];
    let error = recv_padded_batch(&receiver, &mut slots).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
    assert_eq!(slots[0].len, 0);
    assert!(!slots[0].truncated);
    Ok(())
}

#[test]
fn owned_receive_preserves_unfilled_slots() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };
    if batch_symbols().1.is_none() {
        return Ok(());
    }
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        receiver.set_nonblocking(true)?;
        let mut slots = [
            OwnedReceiveSlot::from_storage(vec![42; 5], 4)?,
            OwnedReceiveSlot::from_storage(vec![42; 5], 4)?,
        ];
        slots[1].len = 4;
        slots[1].truncated = true;
        sender.send(b"abc")?;
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match recv_padded_batch(&receiver, &mut slots) {
                Ok(1) => break,
                Ok(_) => return Err(io::ErrorKind::InvalidData.into()),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(io::ErrorKind::TimedOut.into());
                    }
                    std::thread::yield_now();
                }
                Err(error) => return Err(error),
            }
        }
        assert_eq!(slots[0].payload(), b"abc");
        assert!(!slots[0].truncated);
        assert_eq!(slots[1].payload(), &[42; 4]);
        assert!(slots[1].truncated);
        assert_eq!(slots[1].storage_mut(), &[42; 5]);
    }
    Ok(())
}

#[test]
#[ignore = "loopback receive benchmark"]
fn udp_batch_receive_benchmark() -> std::io::Result<()> {
    use std::{
        io,
        net::UdpSocket,
        time::{Duration, Instant},
    };

    if batch_symbols().1.is_none() {
        return Err(io::ErrorKind::Unsupported.into());
    }
    println!("family,payload_bytes,batch,mode,receive_ns_per_datagram");
    for address in ["127.0.0.1:0", "[::1]:0"] {
        let receiver = UdpSocket::bind(address)?;
        receiver.set_read_timeout(Some(Duration::from_secs(2)))?;
        let sender = UdpSocket::bind(address)?;
        sender.connect(receiver.local_addr()?)?;
        for size in [64, 512, 1200] {
            for batch in [8, 32] {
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
                    .map(|_| OwnedReceiveSlot::from_storage(vec![0; size + 1], size))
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
                                let result = match mode {
                                    0 => {
                                        let slot = &mut borrowed[offset];
                                        receiver.recv(slot.buffer).map(|len| {
                                            slot.len = len;
                                            slot.truncated = false;
                                            1
                                        })
                                    }
                                    1 => recv_batch(&receiver, &mut borrowed[offset..]),
                                    _ => recv_padded_batch(&receiver, &mut owned[offset..]),
                                };
                                let count = match result {
                                    Ok(count) => count,
                                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                        if start.elapsed() >= Duration::from_secs(2) {
                                            return Err(io::ErrorKind::TimedOut.into());
                                        }
                                        std::thread::yield_now();
                                        continue;
                                    }
                                    Err(error) => return Err(error),
                                };
                                if count == 0 {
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
