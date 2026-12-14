//! Transport facade: independent wire codecs and replaceable providers.
#![forbid(unsafe_code)]

pub use transport_lattice_model as model;
pub use transport_lattice_platform as platform;
pub use transport_lattice_tcp as tcp;
pub use transport_lattice_udp as udp;

/// Default native provider for Linux, enabled by `linux` or `native`.
#[cfg(all(feature = "linux", target_os = "linux"))]
pub use transport_lattice_backend_linux::{LinuxProvider as NativeProvider, Reactor};

/// Native macOS provider, enabled by `macos` or `native`.
#[cfg(all(feature = "macos", target_os = "macos"))]
pub use transport_lattice_backend_darwin::{DarwinProvider as NativeProvider, Reactor};

/// Native Windows provider, enabled by `windows` or `native`.
#[cfg(all(feature = "windows", target_os = "windows"))]
pub use transport_lattice_backend_windows::{Reactor, WindowsProvider as NativeProvider};
