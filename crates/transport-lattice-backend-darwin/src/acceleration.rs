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
    fn dlsym(handle: *mut core::ffi::c_void, symbol: *const core::ffi::c_char)
    -> *mut core::ffi::c_void;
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
    assert_eq!(std::mem::offset_of!(Message, data_len), 48);
}
