//! Hear from the system that the network changed, instead of only finding out at
//! the next look. What changed does not matter: the caller looks for itself, so
//! a change too many costs little and one that is missed waits for the next
//! regular look.

/// Call `notify` from another thread whenever links, addresses, routes or, on
/// Linux, `/etc/resolv.conf` change, for as long as the process runs. It must
/// not block.
pub fn watch_network(notify: impl Fn() + Send + Sync + 'static) -> anyhow::Result<()> {
    #[cfg(unix)]
    return linux::watch(std::path::Path::new("/etc/resolv.conf"), notify);
    #[cfg(windows)]
    return windows::watch(Box::new(notify));
}

#[cfg(unix)]
mod linux {
    use anyhow::{Context, Result};
    use std::collections::HashSet;
    use std::ffi::{CString, OsString};
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::{OsStrExt, OsStringExt};
    use std::path::Path;
    use std::time::Duration;

    /// Changes come in bursts; one call per burst is enough.
    const PAUSE: Duration = Duration::from_millis(100);

    fn owned(fd: libc::c_int) -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: a new descriptor that nothing else owns.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// A socket on which the kernel announces links, addresses and routes.
    fn routing_socket() -> io::Result<OwnedFd> {
        let groups = libc::RTMGRP_LINK
            | libc::RTMGRP_IPV4_IFADDR
            | libc::RTMGRP_IPV4_ROUTE
            | libc::RTMGRP_IPV6_IFADDR
            | libc::RTMGRP_IPV6_ROUTE;
        let kind = libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK;
        // SAFETY: plain calls; the address is valid and of the stated size.
        unsafe {
            let socket = owned(libc::socket(libc::AF_NETLINK, kind, libc::NETLINK_ROUTE))?;
            let mut address: libc::sockaddr_nl = std::mem::zeroed();
            address.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            address.nl_groups = groups as u32;
            let size = size_of_val(&address) as libc::socklen_t;
            if libc::bind(socket.as_raw_fd(), (&raw const address).cast(), size) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(socket)
        }
    }

    /// Watch the directories of `file` and of what it links to, because such a
    /// file is usually replaced and not rewritten. Returns the names to look for.
    fn file_watch(file: &Path) -> io::Result<(OwnedFd, HashSet<OsString>)> {
        // SAFETY: a plain call.
        let inotify = owned(unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) })?;
        let mut names = HashSet::new();
        add_file(&inotify, &mut names, file)?;
        Ok((inotify, names))
    }

    fn add_file(inotify: &OwnedFd, names: &mut HashSet<OsString>, file: &Path) -> io::Result<()> {
        let mask = libc::IN_CLOSE_WRITE | libc::IN_MOVED_TO | libc::IN_CREATE | libc::IN_DELETE;
        for path in [Some(file.to_owned()), std::fs::canonicalize(file).ok()].into_iter().flatten() {
            let (Some(dir), Some(name)) = (path.parent(), path.file_name()) else { continue };
            let dir = CString::new(dir.as_os_str().as_bytes())?;
            // SAFETY: the path ends in zero and outlives the call.
            if unsafe { libc::inotify_add_watch(inotify.as_raw_fd(), dir.as_ptr(), mask) } < 0 {
                return Err(io::Error::last_os_error());
            }
            names.insert(name.to_owned());
        }
        Ok(())
    }

    /// Read everything that waits; whether any of it names one of `names`.
    fn drain_files(inotify: &OwnedFd, names: &HashSet<OsString>) -> bool {
        const HEADER: usize = size_of::<libc::inotify_event>();
        let mut buffer = [0u8; 4096];
        let mut found = false;
        loop {
            // SAFETY: the buffer is as large as stated.
            let read = unsafe { libc::read(inotify.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len()) };
            let Ok(read @ 1..) = usize::try_from(read) else { return found };
            let mut at = 0;
            // Each event is a header, whose last field is the length of the name
            // that follows, padded with zeros.
            while at + HEADER <= read {
                let mut length = [0; 4];
                length.copy_from_slice(&buffer[at + HEADER - 4..at + HEADER]);
                let end = (at + HEADER + u32::from_ne_bytes(length) as usize).min(read);
                let name = buffer[at + HEADER..end].split(|&b| b == 0).next().unwrap_or_default();
                found |= names.contains(&OsString::from_vec(name.to_vec()));
                at = end;
            }
        }
    }

    pub fn watch(resolv_conf: &Path, notify: impl Fn() + Send + 'static) -> Result<()> {
        let routes = routing_socket().context("cannot listen for route changes")?;
        // Without it, changes of the file are found at the next regular look.
        let mut files = file_watch(resolv_conf).ok();
        // Where systemd-resolved is used, resolv.conf does not change when its
        // settings do, but the list of the servers it knows does.
        if let Some((inotify, names)) = &mut files {
            // Not there without systemd-resolved.
            let _ = add_file(inotify, names, Path::new(crate::linux::RESOLVED_UPSTREAMS));
        }
        let body = move || {
            let entry = |fd: i32| libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
            let mut waiting = [entry(routes.as_raw_fd()), entry(files.as_ref().map_or(-1, |(fd, _)| fd.as_raw_fd()))];
            loop {
                // SAFETY: the array is valid and of the stated length.
                if unsafe { libc::poll(waiting.as_mut_ptr(), waiting.len() as libc::nfds_t, -1) } < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return;
                }
                let mut changed = false;
                if waiting[0].revents != 0 {
                    let mut buffer = [0u8; 4096];
                    // SAFETY: the buffer is as large as stated. What does not fit
                    // is discarded, which is fine: only that it came matters.
                    while unsafe { libc::recv(routes.as_raw_fd(), buffer.as_mut_ptr().cast(), buffer.len(), 0) } > 0 {}
                    // Also an overflow (ENOBUFS) means that something happened.
                    changed = true;
                }
                if waiting[1].revents != 0
                    && let Some((inotify, names)) = &files
                {
                    changed |= drain_files(inotify, names);
                }
                if changed {
                    notify();
                    std::thread::sleep(PAUSE);
                }
            }
        };
        std::thread::Builder::new().name("network-watch".into()).spawn(body)?;
        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::mpsc;

        const SOON: Duration = Duration::from_secs(5);

        #[test]
        fn a_replaced_resolv_conf_is_noticed() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("resolv.conf");
            std::fs::write(&path, "nameserver 10.0.0.1\n").unwrap();
            let (inotify, names) = file_watch(&path).unwrap();
            std::fs::write(dir.path().join("other"), "x").unwrap();
            assert!(!drain_files(&inotify, &names));
            std::fs::write(dir.path().join("new"), "nameserver 10.0.0.2\n").unwrap();
            std::fs::rename(dir.path().join("new"), &path).unwrap();
            assert!(drain_files(&inotify, &names));
            std::fs::write(&path, "rewritten in place\n").unwrap();
            assert!(drain_files(&inotify, &names));
        }

        /// Listening needs no privilege, and neither does replacing the file.
        #[test]
        fn a_watcher_calls_back_when_resolv_conf_is_replaced() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("resolv.conf");
            std::fs::write(&path, "nameserver 10.0.0.1\n").unwrap();
            let (tx, rx) = mpsc::channel();
            watch(&path, move || {
                let _ = tx.send(());
            })
            .unwrap();
            // The system may announce changes of its own, before and after.
            while rx.try_recv().is_ok() {}
            std::fs::write(dir.path().join("new"), "nameserver 10.0.0.2\n").unwrap();
            std::fs::rename(dir.path().join("new"), &path).unwrap();
            rx.recv_timeout(SOON).expect("the replaced file was not noticed");
        }

        #[test]
        fn a_missing_directory_leaves_only_the_routes_watched() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("gone").join("resolv.conf");
            assert!(file_watch(&path).is_err());
            watch(&path, || {}).unwrap();
        }

        /// Changes addresses, so only in a network namespace of its own:
        /// `unshare -n cargo test -p vpnsuite-core-net -- --ignored`
        #[test]
        #[ignore = "needs root and a network namespace of its own"]
        fn an_address_change_is_noticed() {
            let ip = |args: &str| {
                // A test, in a network namespace of its own.
                // nosemgrep: semgrep.programs-start-only-where-reviewed
                let ok = std::process::Command::new("ip").args(args.split(' ')).status().unwrap().success();
                assert!(ok, "ip {args}");
            };
            let links = std::fs::read_to_string("/proc/net/dev").unwrap();
            assert_eq!(links.lines().filter(|l| l.contains(':') && !l.contains("lo:")).count(), 0, "not a namespace");
            let dir = tempfile::tempdir().unwrap();
            let (tx, rx) = mpsc::channel();
            watch(&dir.path().join("resolv.conf"), move || {
                let _ = tx.send(());
            })
            .unwrap();
            assert!(rx.recv_timeout(Duration::from_millis(200)).is_err(), "nothing happened yet");
            for change in ["link set lo up", "addr add 192.0.2.1/32 dev lo", "route add 198.51.100.0/24 dev lo"] {
                ip(change);
                rx.recv_timeout(SOON).unwrap_or_else(|_| panic!("{change} was not noticed"));
                while rx.recv_timeout(Duration::from_millis(300)).is_ok() {}
            }
            std::fs::write(dir.path().join("resolv.conf"), "x").unwrap();
            rx.recv_timeout(SOON).expect("resolv.conf was not noticed");
        }
    }
}

#[cfg(windows)]
mod windows {
    use anyhow::{Result, bail};
    use std::ffi::c_void;
    use std::ptr::null_mut;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE, MIB_UNICASTIPADDRESS_ROW,
        NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange,
    };
    use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

    type Notify = Box<dyn Fn() + Send + Sync>;

    /// # Safety
    /// `context` is the pointer that [`watch`] registered.
    unsafe fn call(context: *const c_void) {
        // SAFETY: it points to a `Notify` that is never freed.
        unsafe { (*context.cast::<Notify>())() }
    }

    unsafe extern "system" fn interface(c: *const c_void, _: *const MIB_IPINTERFACE_ROW, _: MIB_NOTIFICATION_TYPE) {
        // SAFETY: registered with the context that `call` expects.
        unsafe { call(c) }
    }

    unsafe extern "system" fn route(c: *const c_void, _: *const MIB_IPFORWARD_ROW2, _: MIB_NOTIFICATION_TYPE) {
        // SAFETY: as above.
        unsafe { call(c) }
    }

    unsafe extern "system" fn address(c: *const c_void, _: *const MIB_UNICASTIPADDRESS_ROW, _: MIB_NOTIFICATION_TYPE) {
        // SAFETY: as above.
        unsafe { call(c) }
    }

    pub fn watch(notify: Notify) -> Result<()> {
        // For the life of the process, so neither it nor the registrations are
        // ever given back.
        let context: *const c_void = Box::into_raw(Box::new(notify)).cast_const().cast();
        // One handle each, which the calls write and nothing reads.
        let mut handles = [null_mut(); 3];
        // SAFETY: the callbacks match their types, and the context stays valid.
        let codes = unsafe {
            [
                NotifyIpInterfaceChange(AF_UNSPEC, Some(interface), context, false, &mut handles[0]),
                NotifyRouteChange2(AF_UNSPEC, Some(route), context, false, &mut handles[1]),
                NotifyUnicastIpAddressChange(AF_UNSPEC, Some(address), context, false, &mut handles[2]),
            ]
        };
        if let Some(code) = codes.into_iter().find(|&c| c != 0) {
            bail!("cannot listen for network changes: error {code}");
        }
        Ok(())
    }
}
