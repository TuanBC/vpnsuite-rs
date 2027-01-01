//! One window per user: a second start hands its files to the first and ends.
//! Another user may have taken the socket or pipe name first, so the files are
//! only sent to, and taken from, this user.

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
    use vpnsuite_protocol::same_user;
    let hand_over = || {
        let Ok(mut running) = UnixStream::connect(path) else { return false };
        if !same_user::peer_is_me(&running) {
            return false; // somebody else listens there
        }
        let _ = running.write_all(&encode(files));
        true
    };
    if hand_over() {
        return false;
    }
    // Several started at once, as for several files opened together: only the
    // holder of the lock may replace the socket.
    let lock = std::fs::File::options().create(true).truncate(false).write(true).open(path.with_extension("lock"));
    let lock = match lock.map(|file| (file.try_lock(), file)) {
        Ok((Ok(()), file)) => Some(file),
        Ok((Err(std::fs::TryLockError::WouldBlock), _)) => {
            // The holder may not be listening yet.
            for _ in 0..40 {
                if hand_over() {
                    return false;
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            return true; // it does not answer: better a second window than none
        }
        _ => None, // no locks here
    };
    let _ = std::fs::remove_file(path); // left by a crash
    if let Ok(listener) = UnixListener::bind(path) {
        std::thread::spawn(move || {
            let _held = lock; // for as long as the program runs
            for stream in listener.incoming().flatten().filter(same_user::peer_is_me) {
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
    match vpnsuite_protocol::same_user::own_pipe_name("vpnsuite-gui") {
        Ok(name) => acquire_at(&name, files, deliver),
        Err(_) => true,
    }
}

#[cfg(windows)]
fn acquire_at(name: &str, files: &[PathBuf], deliver: impl Fn(Vec<PathBuf>) + Send + 'static) -> bool {
    use std::io::{ErrorKind, Write};
    use std::time::Duration;
    use tokio::io::AsyncReadExt;
    use vpnsuite_protocol::same_user::{create_own_pipe, open_own_pipe};
    const ERROR_NO_DATA: i32 = 232;
    let name = name.to_owned();
    let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().expect("tokio runtime");
    // `Err` says whether to run; `Ok` is the pipe of the first copy.
    let first = runtime.block_on(async {
        for _ in 0..40 {
            match open_own_pipe(&name) {
                Ok(mut running) => {
                    let _ = running.write_all(&encode(files));
                    return Err(false);
                }
                // Somebody else's: no handing over, but this user still gets a window.
                Err(e) if e.kind() == ErrorKind::PermissionDenied => return Err(true),
                Err(_) => {}
            }
            // Made here, not in the thread, so that of several started at once
            // only one succeeds and the others find it.
            if let Ok(server) = create_own_pipe(&name, true) {
                return Ok(server);
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        Err(true) // it does not answer: better a second window than none
    });
    let mut server = match first {
        Ok(server) => server,
        Err(run) => return run,
    };
    std::thread::spawn(move || {
        runtime.block_on(async {
            loop {
                // A client that has written and left again still left its files.
                let connected = match server.connect().await {
                    Ok(()) => true,
                    Err(e) => e.raw_os_error() == Some(ERROR_NO_DATA),
                };
                // The next instance first, so that there is always one.
                let Ok(next) = create_own_pipe(&name, false) else { return };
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    #[cfg(windows)]
    #[test]
    fn a_second_start_hands_over_its_files_through_the_pipe() {
        let program = format!("vpnsuite-gui-test-{}", std::process::id());
        let name = vpnsuite_protocol::same_user::own_pipe_name(&program).unwrap();
        let (tx, rx) = channel();
        assert!(acquire_at(&name, &[], move |files| tx.send(files).unwrap()));
        assert!(!acquire_at(&name, &[r"C:\a b.ovpn".into()], |_| {}));
        assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), [PathBuf::from(r"C:\a b.ovpn")]);
    }

    #[cfg(unix)]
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

    #[cfg(unix)]
    #[test]
    fn of_several_started_at_once_one_stays() {
        for round in 0..20 {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("s");
            drop(std::os::unix::net::UnixListener::bind(&path).unwrap()); // left by a crash
            let (tx, rx) = channel();
            let together = std::sync::Barrier::new(8);
            let stayed = std::thread::scope(|scope| {
                let starts: Vec<_> = (0..8)
                    .map(|i| {
                        let (tx, path, together) = (tx.clone(), &path, &together);
                        scope.spawn(move || {
                            together.wait();
                            let file = PathBuf::from(format!("/{i}"));
                            let sent = tx.clone();
                            let first = acquire_at(path, std::slice::from_ref(&file), move |files| {
                                drop(sent.send(files));
                            });
                            if first {
                                tx.send(vec![file]).unwrap();
                            }
                            usize::from(first)
                        })
                    })
                    .collect();
                starts.into_iter().map(|s| s.join().unwrap()).sum::<usize>()
            });
            assert_eq!(stayed, 1, "round {round}");
            let mut files: Vec<_> = (0..8).flat_map(|_| rx.recv_timeout(Duration::from_secs(5)).unwrap()).collect();
            files.sort();
            assert_eq!(files.len(), 8);
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_left_behind_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        drop(std::os::unix::net::UnixListener::bind(&path).unwrap());
        assert!(acquire_at(&path, &[], |_| {}));
    }

    #[cfg(unix)]
    #[test]
    fn only_absolute_paths_are_taken() {
        assert_eq!(decode(b"x\n/a\n\n../b\n"), [PathBuf::from("/a")]);
    }
}
