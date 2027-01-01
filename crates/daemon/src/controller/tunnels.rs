//! What starts the sessions.

use crate::store::Profile;
use anyhow::Result;
use vpnsuite_backend::{EventSink, TunnelSession};
use vpnsuite_backend_openvpn::{OpenVpn, Options as OpenVpnOptions};
use vpnsuite_backend_wireguard::{Options as WireGuardOptions, WireGuard};
use vpnsuite_core_net::Helper;
use vpnsuite_protocol::Credentials;

/// Helpers the backends start.
pub struct Programs {
    pub openvpn: OpenVpnOptions,
    pub wireguard: WireGuardOptions,
}

/// Starts sessions. Tests replace it.
pub trait Tunnels: Send {
    fn start(&self, profile: Profile, credentials: &Credentials, events: EventSink) -> Result<Box<dyn TunnelSession>>;
    /// What tells the programs that speak to the servers apart from others.
    fn helper(&self, profile: &Profile) -> Helper;
}

impl Tunnels for Programs {
    #[cfg(unix)]
    fn helper(&self, profile: &Profile) -> Helper {
        let uid = match profile {
            Profile::OpenVpn(_) => self.openvpn.uid,
            Profile::WireGuard(_) => self.wireguard.account.uid,
        };
        Helper { uid: Some(uid), program: None }
    }

    #[cfg(windows)]
    fn helper(&self, profile: &Profile) -> Helper {
        // WireGuard's packets are sent by its driver, not by a program.
        let program = matches!(profile, Profile::OpenVpn(_)).then(|| self.openvpn.program.clone());
        Helper { uid: None, program }
    }

    fn start(&self, profile: Profile, credentials: &Credentials, events: EventSink) -> Result<Box<dyn TunnelSession>> {
        Ok(match profile {
            Profile::OpenVpn(profile) => Box::new(OpenVpn::start(&self.openvpn, &profile, credentials, events)?),
            Profile::WireGuard(config) => Box::new(WireGuard::start(config, self.wireguard.clone(), events)?),
        })
    }
}
