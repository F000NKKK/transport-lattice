#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(target_os = "macos")]
pub(crate) use unix::configure_darwin;
#[cfg(unix)]
pub(crate) use unix::{connect, recv_datagram, recv_stream};
#[cfg(windows)]
pub(crate) use windows::{connect, recv_datagram, recv_stream};
