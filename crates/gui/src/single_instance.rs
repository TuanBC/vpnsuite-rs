//! One window per user: a second start hands its files to the first and ends.

use std::path::PathBuf;

/// More than any sensible number of files.
const MAX_HANDOVER: u64 = 64 * 1024;

/// One absolute path per line.
fn encode(files: &[PathBuf]) -> Vec<u8> {
    let mut out = Vec::new();
    for file in files {
        let file = std::path::absolute(file).unwrap_or_else(|_| file.clone());
        if let Some(text) = file.to_str().filter(|t| !t.contains('\n')) {
            out.extend_from_slice(text.as_bytes());
            out.push(b'\n');
        }
    }
    out
}

fn decode(bytes: &[u8]) -> Vec<PathBuf> {
    String::from_utf8_lossy(bytes).lines().map(PathBuf::from).filter(|p| p.is_absolute()).collect()
}

/// Returns false if another copy is running; it has then been asked to appear
/// and given `files`. Otherwise `deliver` is called whenever another copy does so.
#[cfg(unix)]
pub fn acquire(files: &[PathBuf], deliver: impl Fn(Vec<PathBuf>) + Send + 'static) -> bool {
    let var = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    let path = var("XDG_RUNTIME_DIR").map(|d| d.join("vpnsuite-gui.sock")).or_else(|| {
        // Without one, a directory in the home that only this user can enter.
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let dir = var("HOME")?.join(".cache/vpnsuite");
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&dir).ok()?;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok()?;
        Some(dir.join("gui.sock"))
    });
    path.is_none_or(|path| acquire_at(&path, files, deliver))
}

#[cfg(unix)]
fn acquire_at(path: &std::path::Path, files: &[PathBuf], deliver: impl Fn(Vec<PathBuf>) + Send + 'static) -> bool {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};
    if let Ok(mut running) = UnixStream::connect(path) {
        let _ = running.write_all(&encode(files));
        return false;
    }
    let _ = std::fs::remove_file(path); // left by a crash
    if let Ok(listener) = UnixListener::bind(path) {
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut bytes = Vec::new();
                let _ = stream.take(MAX_HANDOVER).read_to_end(&mut bytes);
                deliver(decode(&bytes));
            }
        });
    }
    true
}

#[cfg(windows)]
pub fn acquire(files: &[PathBuf], deliver: impl Fn(Vec<PathBuf>) + Send + 'static) -> bool {
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    const ERROR_PIPE_BUSY: i32 = 231;
    let name = format!(r"\\.\pipe\vpnsuite-gui-{}", std::env::var("USERNAME").unwrap_or_default());
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
    let handed_over = runtime.block_on(async {
        for _ in 0..40 {
            match ClientOptions::new().open(&name) {
                Ok(mut running) => {
                    let _ = running.write_all(&encode(files)).await;
                    let _ = running.flush().await;
                    return true;
                }
                Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(_) => return false,
            }
        }
        true
    });
    if handed_over {
        return false;
    }
    std::thread::spawn(move || {
        runtime.block_on(async {
            let Ok(mut server) = ServerOptions::new().first_pipe_instance(true).create(&name) else { return };
            loop {
                let connected = server.connect().await.is_ok();
                // The next instance first, so that there is always one.
                let Ok(next) = ServerOptions::new().create(&name) else { return };
                let pipe = std::mem::replace(&mut server, next);
                if connected {
                    let mut bytes = Vec::new();
                    let mut limited = pipe.take(MAX_HANDOVER);
                    let read = limited.read_to_end(&mut bytes);
                    let _ = tokio::time::timeout(Duration::from_secs(2), read).await;
                    deliver(decode(&bytes));
                }
            }
        });
    });
    true
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    #[test]
    fn a_second_start_hands_over_its_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let (tx, rx) = channel();
        assert!(acquire_at(&path, &[], move |files| tx.send(files).unwrap()));
        assert!(!acquire_at(&path, &["/tmp/a b.ovpn".into(), "relative.conf".into()], |_| {}));
        let files = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(files[0], PathBuf::from("/tmp/a b.ovpn"));
        assert_eq!(files[1], std::env::current_dir().unwrap().join("relative.conf"));
        assert!(!acquire_at(&path, &[], |_| {}));
        assert!(rx.recv_timeout(Duration::from_secs(5)).unwrap().is_empty());
    }

    #[test]
    fn a_socket_left_behind_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(acquire_at(&path, &[], |_| {}));
    }

    #[test]
    fn only_absolute_paths_are_taken() {
        assert_eq!(decode(b"x\n/a\n\n../b\n"), [PathBuf::from("/a")]);
    }
}
