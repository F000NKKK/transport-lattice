//! Windows-specific acceleration boundary.

/// Winsock UDP acceleration driver.
///
/// Operations remain unsupported until their native implementation can
/// preserve the shared socket contract under concurrent use.
pub struct WindowsUdpAcceleration;

impl transport_lattice_backend_native::acceleration::UdpAcceleration for WindowsUdpAcceleration {}
