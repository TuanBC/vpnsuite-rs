//! WireGuard sessions.
//!
//! WireGuard has no connection: a wrong key or a blocked port simply stays
//! silent. A session counts as connected after the first handshake, and as lost
//! when data that was sent stays unanswered.

pub mod conf;
#[cfg_attr(unix, path = "linux.rs")]
#[cfg_attr(windows, path = "windows.rs")]
mod device;
#[cfg(any(windows, test))]
mod nt_config;
mod session;

pub use conf::Config;
#[cfg(unix)]
pub use device::Driver;
pub use device::Options;
pub use session::WireGuard;

/// Counters over all peers, since they were created.
struct Reading {
    rx_bytes: u64,
    tx_bytes: u64,
    /// Seconds since the last handshake.
    handshake_age: Option<u64>,
}
