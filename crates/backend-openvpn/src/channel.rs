//! The connection between the daemon and OpenVPN's management interface.
//!
//! Credentials cross it, and whoever holds it controls the session, so both
//! ends must know who they talk to. The daemon listens and OpenVPN connects.
//!
//! **Linux:** a Unix socket in a directory that only root and the helper account
//! can enter. The kernel names the process at the other end, which must be the
//! one we started.
//!
//! **Windows:** OpenVPN supports only TCP there. The daemon listens on a port of
//! `127.0.0.1` that the system picks and that nobody else can share.
//!
//! * *Is this OpenVPN?* Windows tells which process owns the other end of the
//!   connection, and it must be the one we started. Others are turned away.
//! * *Is this the daemon?* OpenVPN takes commands only after a random password
//!   that it read from a file in the service's own directory. The file is
//!   deleted once OpenVPN has connected.
//!
//! What remains: other local users can see that the connection exists and can
//! delay it for a moment by connecting first. Administrators can read the
//! traffic, but they can read the service's memory just as well.

use crate::management::Options;
use anyhow::{Context, Result};
use tokio::io::{AsyncRead, AsyncWrite};

pub type Reader = Box<dyn AsyncRead + Send + Unpin>;

pub struct Channel {
    pub reader: Reader,
    pub writer: Box<dyn AsyncWrite + Send + Unpin>,
}

#[cfg(windows)]
pub use tcp::Listener;
#[cfg(unix)]
pub use unix::Listener;

#[cfg(unix)]
mod unix {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, chown};
    use std::path::PathBuf;
    use tokio::net::UnixListener;

    pub struct Listener {
        socket: UnixListener,
        path: PathBuf,
        uid: u32,
    }

    impl Listener {
        pub fn bind(options: &Options) -> Result<Self> {
            let dir = &options.runtime_dir;
            let context = || format!("cannot prepare {}", dir.display());
            if let Err(e) = std::fs::DirBuilder::new().recursive(true).mode(0o755).create(dir) {
                return Err(e).with_context(context);
            }
            // The group may enter, but not write: only root creates files here.
            let mode = |path: &std::path::Path, mode| {
                chown(path, Some(0), Some(options.account.gid))?;
                std::fs::set_permissions(path, PermissionsExt::from_mode(mode))
            };
            mode(dir, 0o710).with_context(context)?;
            let path = dir.join("openvpn.sock");
            match std::fs::remove_file(&path) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(e).with_context(context),
                _ => {}
            }
            let socket = UnixListener::bind(&path).with_context(context)?;
            mode(&path, 0o660).with_context(context)?;
            Ok(Self { socket, path, uid: options.account.uid })
        }

        pub fn arguments(&self) -> Vec<std::ffi::OsString> {
            vec!["--management".into(), self.path.clone().into(), "unix".into()]
        }

        /// Wait for the process `pid`.
        pub async fn accept(&mut self, pid: u32) -> Result<Channel> {
            loop {
                let (stream, _) = self.socket.accept().await?;
                let peer = stream.peer_cred()?;
                if peer.uid() == self.uid && peer.pid().is_some_and(|p| p.cast_unsigned() == pid) {
                    let (reader, writer) = stream.into_split();
                    return Ok(Channel { reader: Box::new(reader), writer: Box::new(writer) });
                }
            }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

/// Also built for tests on Linux, where a real OpenVPN is at hand.
#[cfg(any(windows, test))]
mod tcp {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::path::{Path, PathBuf};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use zeroize::Zeroizing;

    const ANSWER: &str = "SUCCESS: password is correct";

    pub struct Listener {
        socket: TcpListener,
        port: u16,
        password: Zeroizing<String>,
        file: PathBuf,
    }

    impl Listener {
        #[cfg(windows)]
        pub fn bind(options: &Options) -> Result<Self> {
            Self::with_dir(&options.runtime_dir)
        }

        /// `dir` must be closed to ordinary users.
        pub fn with_dir(dir: &Path) -> Result<Self> {
            let socket = exclusive_listener().context("cannot open a local port")?;
            let mut random = Zeroizing::new([0u8; 32]);
            getrandom::fill(&mut *random).map_err(|e| anyhow::anyhow!("no random numbers: {e}"))?;
            let mut password = Zeroizing::new(String::with_capacity(64));
            for byte in *random {
                for digit in [byte >> 4, byte & 15] {
                    password.push(char::from_digit(digit.into(), 16).unwrap_or_default());
                }
            }
            std::fs::create_dir_all(dir)?;
            let file = dir.join("openvpn.key");
            std::fs::write(&file, password.as_bytes()).with_context(|| format!("cannot write {}", file.display()))?;
            Ok(Self { port: socket.local_addr()?.port(), socket, password, file })
        }

        pub fn arguments(&self) -> Vec<std::ffi::OsString> {
            vec!["--management".into(), "127.0.0.1".into(), self.port.to_string().into(), self.file.clone().into()]
        }

        /// Wait for the process `pid`.
        pub async fn accept(&mut self, pid: u32) -> Result<Channel> {
            loop {
                let (stream, peer) = self.socket.accept().await?;
                if !belongs_to(peer, self.port, pid) {
                    continue;
                }
                // It has read the file, or it would not have got this far.
                std::fs::remove_file(&self.file).context("cannot delete the password file")?;
                return sign_in(stream, &self.password).await;
            }
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.file);
        }
    }

    async fn sign_in(mut stream: TcpStream, password: &str) -> Result<Channel> {
        stream.set_nodelay(true)?;
        let line = Zeroizing::new(format!("{password}\n"));
        stream.write_all(line.as_bytes()).await?;
        // "ENTER PASSWORD:SUCCESS: password is correct", without a line break
        // after the question. Nothing else follows before the first command.
        let answer = async {
            let mut answer = Vec::new();
            while !answer.ends_with(b"\n") && answer.len() < 200 {
                answer.push(stream.read_u8().await?);
            }
            std::io::Result::Ok(answer)
        };
        let answer = tokio::time::timeout(Duration::from_secs(5), answer).await.context("no answer")??;
        anyhow::ensure!(String::from_utf8_lossy(&answer).contains(ANSWER), "the management password was refused");
        let (reader, writer) = stream.into_split();
        Ok(Channel { reader: Box::new(reader), writer: Box::new(writer) })
    }

    /// Windows lets another program take over a listening port unless told not to.
    fn exclusive_listener() -> std::io::Result<TcpListener> {
        let socket = tokio::net::TcpSocket::new_v4()?;
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            use windows_sys::Win32::Networking::WinSock::{SO_EXCLUSIVEADDRUSE, SOL_SOCKET, setsockopt};
            let on = 1i32.to_ne_bytes();
            let handle = usize::try_from(socket.as_raw_socket()).map_err(std::io::Error::other)?;
            // SAFETY: the socket is open, and the option is a 4 byte integer.
            if unsafe { setsockopt(handle, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, on.as_ptr(), 4) } != 0 {
                return Err(std::io::Error::last_os_error());
            }
        }
        socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        socket.listen(8)
    }

    /// Whether the connection from `peer` to our `port` was opened by `pid`.
    #[cfg(windows)]
    fn belongs_to(peer: SocketAddr, port: u16, pid: u32) -> bool {
        use windows_sys::Win32::NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
        };
        use windows_sys::Win32::Networking::WinSock::AF_INET;
        // u32 for the alignment of the table.
        let mut table = vec![0u32; 4096];
        for _ in 0..5 {
            let mut size = u32::try_from(table.len() * 4).unwrap_or(u32::MAX);
            let kind = TCP_TABLE_OWNER_PID_CONNECTIONS;
            // SAFETY: the buffer is writable and `size` is its length in bytes.
            let result =
                unsafe { GetExtendedTcpTable(table.as_mut_ptr().cast(), &mut size, 0, u32::from(AF_INET), kind, 0) };
            if result == 0 {
                break;
            }
            table = vec![0u32; size as usize / 4 + 1024]; // it can grow between two calls
        }
        // The number of rows, then the rows, which consist of six u32 each.
        const { assert!(size_of::<MIB_TCPROW_OWNER_PID>() == 6 * 4) };
        let (rows, _) = table[1..].as_chunks::<6>();
        // Ports are stored in network byte order in the low half.
        let port_of = |v: u32| u16::from_be((v & 0xffff) as u16);
        rows.iter().take(table[0] as usize).any(|[_, _, local_port, _, remote_port, owner]| {
            port_of(*local_port) == peer.port() && port_of(*remote_port) == port && *owner == pid
        })
    }

    #[cfg(not(windows))]
    fn belongs_to(peer: SocketAddr, _: u16, _: u32) -> bool {
        peer.ip().is_loopback()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// The handshake with a real OpenVPN, if there is one.
        #[tokio::test]
        async fn openvpn_accepts_only_the_right_password() {
            for right in [true, false] {
                let dir = tempfile::tempdir().unwrap();
                // Read only after the hold, which this never leaves.
                let ca = dir.path().join("ca");
                std::fs::write(&ca, "").unwrap();
                let mut listener = Listener::with_dir(dir.path()).unwrap();
                let mut command = tokio::process::Command::new("openvpn");
                command.args("--dev null --ifconfig-noexec --management-client --management-hold".split(' '));
                command.args("--client --remote 127.0.0.1 --auth-user-pass --ca".split(' ')).arg(&ca);
                command.args("--management-query-passwords".split(' ')).args(listener.arguments());
                command.kill_on_drop(true).stdout(std::process::Stdio::null());
                let Ok(child) = command.spawn() else {
                    eprintln!("skipped: no openvpn");
                    return;
                };
                if !right {
                    listener.password = Zeroizing::new("wrong".into());
                }
                let result = tokio::time::timeout(Duration::from_secs(10), listener.accept(child.id().unwrap())).await;
                assert_eq!(result.unwrap().is_ok(), right);
                assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
            }
        }
    }
}
