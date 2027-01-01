//! The contract between the daemon and a tunnel protocol.
//!
//! A backend speaks its protocol and reports what happens. It never changes
//! routes, DNS or addresses: it asks the daemon, which journals every change.
//! Pausing is therefore the same for every protocol. The daemon takes the routes
//! away and the session does not notice.

// A panic here takes down what protects the traffic: errors are returned instead.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::panic, clippy::todo, clippy::dbg_macro))]
#![forbid(unsafe_code)]

use std::net::IpAddr;
use vpnsuite_core_net::{ProcessRef, TunnelConfig};
pub use vpnsuite_protocol::Severity;
use vpnsuite_protocol::{Challenge, Secret};

/// Reported by a running session, in order.
#[derive(Debug)]
pub enum BackendEvent {
    /// A line whose severity nobody states, as from OpenVPN.
    Log(String),
    /// A line of the backend's own.
    Note(Severity, String),
    Progress(Progress),
    /// The session ends by itself soon, for this reason.
    Fatal(Failure),
    /// The server wants an answer from the user. Without a `cookie` it goes to
    /// [`TunnelSession::respond`]. With one, this session is over and the next
    /// one needs the answer and the cookie.
    Challenge {
        question: Challenge,
        cookie: Option<Secret>,
    },
    /// The server wants the user to sign in on this web page. Its own words:
    /// not yet checked.
    OpenUrl {
        url: Secret,
    },
    /// The server holds the sign-in until something happens elsewhere.
    AuthPending {
        timeout_secs: Option<u64>,
    },
    /// About to contact this server. Waits for [`TunnelSession::ack`].
    Protect {
        id: u64,
        ip: IpAddr,
    },
    /// Needs a kernel WireGuard interface. Waits for [`TunnelSession::ack`].
    CreateInterface {
        id: u64,
    },
    /// The backend's own interface exists and must be up, without any routes, to
    /// reach the server. Waits for [`TunnelSession::ack`].
    BringUp {
        id: u64,
        config: Box<TunnelConfig>,
    },
    /// A helper process was started; it must not outlive the session.
    Process(ProcessRef),
    /// Look up a server's name. Waits for [`TunnelSession::resolved`].
    Resolve {
        id: u64,
        host: String,
    },
    /// The tunnel is negotiated. Waits for [`TunnelSession::ack`].
    Tunnel {
        id: u64,
        config: Box<TunnelConfig>,
    },
    Connected {
        /// The server as `address:port`, or `name:port` through a proxy.
        endpoint: String,
        transport: String,
        /// Every server in use. Others lose their exception from the tunnel.
        servers: Vec<IpAddr>,
    },
    Cipher {
        data: Option<String>,
        /// What authenticates the data, where the data cipher does not itself.
        digest: Option<String>,
        control: Option<String>,
    },
    Stats(Stats),
    /// The last event. `Some` if the session ended by itself with an error.
    Exit(Option<String>),
}

/// Totals since the session began.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Stats {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    /// Only for protocols with periodic handshakes.
    pub last_handshake_secs: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    Resolving,
    Contacting,
    Securing,
    Authenticating,
    SettingUp,
    /// The connection was lost and is being established again.
    Retrying,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Failure {
    pub message: String,
    /// Asking the user to sign in again can fix it.
    pub credentials: bool,
}

/// The account that helper processes switch to before they read any input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Account {
    pub uid: u32,
    pub gid: u32,
}

/// Handle to a running session. Methods only send a request and return at once.
/// After the session has ended they do nothing.
pub trait TunnelSession: Send {
    /// Answer an event that waits.
    fn ack(&mut self, id: u64, ok: bool);
    /// Answer [`BackendEvent::Resolve`]. `None`: the system can look the name
    /// up itself. Otherwise what was found past the tunnel. If that is nothing,
    /// the system may still know the name, as one only multicast answers.
    fn resolved(&mut self, _id: u64, _addresses: Option<Vec<IpAddr>>) {}
    /// The network changed: contact the server again.
    fn reconnect(&mut self);
    /// End the session; [`BackendEvent::Exit`] follows.
    fn stop(&mut self);
    /// End it by force, after `stop` had no effect.
    fn kill(&mut self);
    /// The user's answer to a [`BackendEvent::Challenge`] without a cookie.
    fn respond(&mut self, _answer: &Secret) {}
    /// Whether [`Self::set_dormant`] works.
    fn supports_dormant(&self) -> bool {
        false
    }
    /// While dormant, send nothing at all, not even keepalives.
    fn set_dormant(&mut self, _dormant: bool) {}
}

/// Receives the events of one session.
pub type EventSink = std::sync::Arc<dyn Fn(BackendEvent) + Send + Sync>;
