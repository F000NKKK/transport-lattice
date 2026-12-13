//! Transport facade: independent wire codecs and replaceable providers.
#![forbid(unsafe_code)]

pub use transport_lattice_model as model;
pub use transport_lattice_platform as platform;
pub use transport_lattice_tcp as tcp;
pub use transport_lattice_udp as udp;

/// Default native provider for Linux, enabled by the `native` feature.
#[cfg(all(feature = "native", target_os = "linux"))]
pub use transport_lattice_backend_linux::{LinuxProvider as NativeProvider, Reactor};
