//! OpenVPN sessions, through one of two programs that speak the protocol:
//!
//! * [`engine`]: `ovpn3-engine`, built around OpenVPN 3 Core. The default on Linux.
//! * [`management`]: OpenVPN 2.6 or newer, controlled through its management
//!   interface. The only one on Windows, selectable on Linux.

mod channel;
#[cfg(unix)]
pub mod engine;
pub mod management;
mod push;

/// Domain names come from the server and end up in `resolv.conf` and on command
/// lines, so accept nothing but host name characters.
fn valid_domain(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('-')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
}

const REJECTED: &str = "The server rejected the username or password";
const PASSWORD_FORGOTTEN: &str =
    "The connection was lost, and this VPN does not allow keeping the password. Sign in again.";
const ONE_TIME_CODE: &str = "This server asks for a one-time code, which is not supported yet";
const BROWSER: &str = "This server requires signing in with a browser, which is not supported yet";
