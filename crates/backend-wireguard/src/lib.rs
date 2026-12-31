//! WireGuard sessions.
//!
//! WireGuard has no connection: a wrong key or a blocked port simply stays
//! silent. A session counts as connected after the first handshake, and as lost
//! when data that was sent stays unanswered.

pub mod conf;
mod session;

pub use conf::Config;
pub use session::{Driver, Options, WireGuard};
