//! User-space WireGuard for systems without the kernel module.
//!
//! Started by vpn-daemon, which configures it through WireGuard's usual control
//! socket. It starts as root only to open the tun device, that socket and a
//! listen port below 1024 if there is one, and gives up all privileges before it
//! has a key or a peer.

// A panic here takes down what protects the traffic: errors are returned instead.
#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::panic, clippy::todo, clippy::dbg_macro))]
#![forbid(unsafe_code)]

#[cfg(unix)]
use {
    boringtun::device::{DeviceConfig, DeviceHandle},
    nix::unistd::{Gid, Uid, setgroups, setresgid, setresuid},
    rustix::process::{Signal, set_parent_process_death_signal},
    rustix::thread::set_no_new_privs,
    std::io::{BufRead, BufReader, Write},
    std::os::unix::net::UnixStream,
    vpnsuite_core_net::FWMARK,
};

/// Only root may open ports below 1024, so this one is opened now. The socket
/// is root's then, and the mark tells the daemon's firewall that it is the VPN's.
#[cfg(unix)]
fn open_port(name: &str, port: u16) -> Result<(), Box<dyn std::error::Error>> {
    let mut socket = UnixStream::connect(format!("/var/run/wireguard/{name}.sock"))?;
    write!(socket, "set=1\nlisten_port={port}\nfwmark={FWMARK}\n\n")?;
    let mut answer = String::new();
    BufReader::new(socket).read_line(&mut answer)?;
    if answer.trim() != "errno=0" {
        return Err(format!("cannot listen on port {port}").into());
    }
    Ok(())
}

#[cfg(windows)]
fn main() {
    eprintln!("not used on Windows, which has WireGuardNT");
    std::process::exit(1);
}

#[cfg(unix)]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Written by the daemon; nobody gains anything by running this by hand.
    // nosemgrep: rust.lang.security.args.args
    let args: Vec<String> = std::env::args().collect();
    let [_, name, uid, gid, port @ ..] = args.as_slice() else {
        return Err("usage: wg-userspace INTERFACE UID GID [PORT]".into());
    };
    let (uid, gid) = (uid.parse::<u32>()?, gid.parse::<u32>()?);
    let port = port.first().map(|p| p.parse::<u16>()).transpose()?;

    set_no_new_privs(true)?; // first, because it only covers threads started later
    let config = DeviceConfig {
        // An unconnected socket keeps working when the computer changes networks.
        use_connected_socket: false,
        // More queues would have to be opened as root.
        use_multi_queue: false,
        ..DeviceConfig::default()
    };
    let mut device = DeviceHandle::new(name, config).map_err(|e| format!("cannot create {name}: {e:?}"))?;

    if let Some(port) = port {
        open_port(name, port)?;
    }

    if uid != 0 {
        // The C library applies these to every thread, unlike the system calls.
        let (uid, gid) = (Uid::from_raw(uid), Gid::from_raw(gid));
        setgroups(&[])?;
        setresgid(gid, gid, gid)?;
        setresuid(uid, uid, uid)?;
    }
    // After the change of user, which resets it.
    set_parent_process_death_signal(Some(Signal::KILL))?;
    device.wait();
    Ok(())
}
