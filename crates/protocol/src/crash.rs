//! A local record of a panic, so that a crash leaves something to look at.
//! Nothing is sent anywhere.

use crate::VERSION;
use std::io::Write;
use std::panic::PanicHookInfo;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Longest message and backtrace kept.
const MAX_RECORD: usize = 16 * 1024;

/// Where the latest crash of `program` is recorded.
pub fn record(dir: &Path, program: &str) -> PathBuf {
    dir.join(format!("{program}-crash.txt"))
}

/// Where it moves once the user has been told.
pub fn seen(dir: &Path, program: &str) -> PathBuf {
    dir.join(format!("{program}-crash-seen.txt"))
}

/// The directory for the records of the programs a user runs, if the system
/// says where their files go. The daemon keeps its own in its state directory.
pub fn user_dir() -> Option<PathBuf> {
    let var = |name| std::env::var_os(name).map(PathBuf::from).filter(|p| p.is_absolute());
    if cfg!(windows) {
        Some(var("LOCALAPPDATA")?.join("VPN Suite"))
    } else {
        let state = var("XDG_STATE_HOME").or_else(|| Some(var("HOME")?.join(".local/state")));
        Some(state?.join("vpnsuite"))
    }
}

/// From now on, record every panic in `dir`, besides what happens to it anyway.
pub fn install(program: &'static str, dir: PathBuf) {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        // Nothing here may panic.
        let _ = write(&dir, program, info);
        previous(info);
    }));
}

fn write(dir: &Path, program: &str, info: &PanicHookInfo<'_>) -> std::io::Result<()> {
    let time = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let place = info.location().map_or_else(|| "unknown".into(), ToString::to_string);
    let message = info.payload_as_str().unwrap_or("no message");
    // `println!` to a pipe that was closed, as in `vpnctl logs | head`: no crash.
    if message.starts_with("failed printing to ") {
        return Ok(());
    }
    let thread = std::thread::current();
    let mut text = format!(
        "{program} {VERSION} ({} {}) crashed at {place}\ntime: {time} (Unix)\nthread: {}\nmessage: {message}\n\n{}",
        std::env::consts::OS,
        std::env::consts::ARCH,
        thread.name().unwrap_or("unnamed"),
        std::backtrace::Backtrace::force_capture(),
    );
    if text.len() > MAX_RECORD {
        let end = (0..=MAX_RECORD).rev().find(|&i| text.is_char_boundary(i)).unwrap_or(0);
        text.truncate(end);
    }
    std::fs::create_dir_all(dir)?;
    // Always a new file: `sudo vpnctl` writes in the user's own directory, where a
    // link could stand in the record's place and point anywhere.
    let path = record(dir, program);
    let _ = std::fs::remove_file(&path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(text.as_bytes())
}

/// If `program` crashed since this was last asked: the line that says where,
/// and the file with the rest.
pub fn take_new(dir: &Path, program: &str) -> Option<(String, PathBuf)> {
    let new = record(dir, program);
    let text = std::fs::read_to_string(&new).ok()?;
    let kept = seen(dir, program);
    let file = if std::fs::rename(&new, &kept).is_ok() { kept } else { new };
    Some((crate::printable(text.lines().next().unwrap_or_default()), file))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_panic_leaves_a_record_that_is_reported_once() {
        let dir = std::env::temp_dir().join(format!("vpnsuite-crash-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(take_new(&dir, "test"), None);
        install("test", dir.clone());
        let _ = std::thread::spawn(|| panic!("forced for the test")).join();
        drop(std::panic::take_hook()); // the other tests run without it
        let text = std::fs::read_to_string(record(&dir, "test")).unwrap();
        assert!(text.contains("forced for the test") && text.contains("crash.rs:"), "{text}");
        let (line, file) = take_new(&dir, "test").unwrap();
        assert!(line.starts_with("test ") && line.contains("crashed at"), "{line}");
        assert!(std::fs::read_to_string(file).unwrap().contains("forced for the test"));
        assert_eq!(take_new(&dir, "test"), None);
        // A link in the record's place is replaced, not written through.
        #[cfg(unix)]
        {
            let other = dir.join("other");
            std::fs::write(&other, "untouched").unwrap();
            std::os::unix::fs::symlink(&other, record(&dir, "test")).unwrap();
            install("test", dir.clone());
            let _ = std::thread::spawn(|| panic!("again")).join();
            drop(std::panic::take_hook());
            assert_eq!(std::fs::read_to_string(other).unwrap(), "untouched");
            assert!(std::fs::read_to_string(record(&dir, "test")).unwrap().contains("again"));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
