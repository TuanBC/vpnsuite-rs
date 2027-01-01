//! Bounded log buffer, streamed to clients in batches, and on request a copy of
//! it in files of bounded size.

use std::collections::VecDeque;
use std::io::Write;
use std::path::{Path, PathBuf};
use vpnsuite_protocol::{LogLine, Severity, printable};

const CAPACITY: usize = 5000;
const MAX_LINE: usize = 2000;
/// Limits for the whole buffer and for one message to a client, in bytes of
/// text. A message must stay well below `MAX_MESSAGE_BYTES`, also when escaped.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const PAGE_BYTES: usize = 128 * 1024;
/// A log file that reaches this is set aside, and this many old ones are kept.
const FILE_BYTES: u64 = 1024 * 1024;
const OLD_FILES: usize = 2;
/// Before every line for the journal. Much of it is a server's words, and
/// systemd takes `<0>` and the like at the start of a line as its priority.
const PREFIX: &str = "| ";

fn journal_line(message: &str) -> String {
    format!("{PREFIX}{message}")
}

#[derive(Default)]
pub struct Logs {
    lines: VecDeque<LogLine>,
    bytes: usize,
    next_seq: u64,
    sent: u64,
    file: Option<LogFile>,
}

/// `name` and, once that is full, `name.1` (newer) and `name.2`.
struct LogFile {
    path: PathBuf,
    file: std::fs::File,
    size: u64,
}

impl LogFile {
    fn open(path: &Path) -> std::io::Result<Self> {
        let file = std::fs::File::options().append(true).create(true).open(path)?;
        let size = file.metadata()?.len();
        Ok(Self { path: path.to_owned(), file, size })
    }

    fn old(&self, n: usize) -> PathBuf {
        let mut path = self.path.clone().into_os_string();
        path.push(format!(".{n}"));
        path.into()
    }

    fn write(mut self, line: &str) -> std::io::Result<Self> {
        if self.size + line.len() as u64 > FILE_BYTES {
            for n in (1..OLD_FILES).rev() {
                let _ = std::fs::rename(self.old(n), self.old(n + 1));
            }
            let (path, old) = (self.path.clone(), self.old(1));
            drop(self);
            // Another program may hold a file open so that it cannot be renamed.
            // Then the file starts anew: losing old lines beats losing all later
            // ones, and it must not grow.
            if std::fs::rename(&path, old).is_err() {
                std::fs::File::create(&path)?;
            }
            self = Self::open(&path)?;
        }
        self.file.write_all(line.as_bytes())?;
        self.size += line.len() as u64;
        Ok(self)
    }
}

/// `2026-01-31 23:59:59Z`
fn utc(unix_ms: u64) -> String {
    let secs = unix_ms / 1000;
    // Howard Hinnant's "civil_from_days", for dates after 1970.
    let days = secs / 86_400 + 719_468;
    let (era, doe) = (days / 146_097, days % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let time = secs % 86_400;
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02}:{:02}Z", time / 3600, time / 60 % 60, time % 60)
}

impl Logs {
    /// Also write every line to `path`, which only the daemon's own account and
    /// administrators may read: whoever chooses it sees to that.
    pub fn persist_to(&mut self, path: &Path) -> std::io::Result<()> {
        self.file = Some(LogFile::open(path)?);
        Ok(())
    }

    pub fn push(&mut self, unix_ms: u64, severity: Severity, text: &str) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let message: String = printable(line.trim_end()).chars().take(MAX_LINE).collect();
            self.next_seq += 1;
            eprintln!("{}", journal_line(&message)); // the system journal
            if let Some(file) = self.file.take() {
                match file.write(&format!("{} {severity:?}: {message}\n", utc(unix_ms))) {
                    Ok(file) => self.file = Some(file),
                    Err(e) => eprintln!("cannot write the log file, giving it up: {e}"),
                }
            }
            self.bytes += message.len();
            self.lines.push_back(LogLine { seq: self.next_seq, unix_ms, severity, message });
            while self.lines.len() > CAPACITY || self.bytes > MAX_BYTES {
                let Some(old) = self.lines.pop_front() else { break };
                self.bytes -= old.message.len();
            }
        }
    }

    /// The next lines after `seq`, as many as fit into one message.
    pub fn after(&self, seq: u64) -> Vec<LogLine> {
        let mut room = PAGE_BYTES;
        let fits = |l: &&LogLine| {
            let size = l.message.len() + 100; // the other fields
            let fits = size <= room;
            room = room.saturating_sub(size);
            fits
        };
        self.lines.iter().skip_while(|l| l.seq <= seq).take_while(fits).cloned().collect()
    }

    pub fn has_unsent(&self) -> bool {
        self.sent < self.next_seq
    }

    /// Lines added since the previous call. Call until [`Self::has_unsent`] is
    /// false.
    pub fn take_unsent(&mut self) -> Vec<LogLine> {
        let batch = self.after(self.sent);
        self.sent = batch.last().map_or(self.next_seq, |l| l.seq);
        batch
    }
}

/// OpenVPN 3 does not label its log lines, so judge by wording.
pub fn classify(text: &str) -> Severity {
    let lower = text.to_ascii_lowercase();
    let any = |words: &[&str]| words.iter().any(|w| lower.contains(w));
    if any(&["error", "failed", "fatal", "cannot", "exception"]) {
        Severity::Error
    } else if any(&["warn", "deprecated", "ignored", "unsupported", "timeout"]) {
        Severity::Warning
    } else {
        Severity::Info
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_is_rotated_and_bounded() {
        assert_eq!(utc(0), "1970-01-01 00:00:00Z");
        assert_eq!(utc(951_827_696_000), "2000-02-29 12:34:56Z");
        assert_eq!(utc(1_798_761_599_000), "2026-12-31 23:59:59Z");

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.log");
        let mut logs = Logs::default();
        logs.persist_to(&path).unwrap();
        logs.push(0, Severity::Warning, "first");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1970-01-01 00:00:00Z Warning: first\n");
        // Restarted: it goes on where it was.
        let mut logs = Logs::default();
        logs.persist_to(&path).unwrap();
        (0..4000).for_each(|i| logs.push(0, Severity::Info, &format!("{i} {}", "x".repeat(1000))));
        let mut names: Vec<_> = std::fs::read_dir(dir.path()).unwrap().map(|e| e.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, ["daemon.log", "daemon.log.1", "daemon.log.2"]);
        for name in names {
            assert!(std::fs::metadata(dir.path().join(name)).unwrap().len() <= FILE_BYTES);
        }
        assert!(std::fs::read_to_string(&path).unwrap().lines().last().unwrap().contains(" 3999 x"));
    }

    #[test]
    fn a_file_that_cannot_be_set_aside_starts_anew() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("daemon.log");
        std::fs::create_dir_all(dir.path().join("daemon.log.1/in-the-way")).unwrap();
        let mut logs = Logs::default();
        logs.persist_to(&path).unwrap();
        (0..2500).for_each(|i| logs.push(0, Severity::Info, &format!("{i} {}", "x".repeat(1000))));
        assert!(std::fs::metadata(&path).unwrap().len() <= FILE_BYTES);
        assert!(std::fs::read_to_string(&path).unwrap().lines().last().unwrap().contains(" 2499 x"));
    }

    #[test]
    fn no_line_can_set_its_own_priority() {
        let mut logs = Logs::default();
        logs.push(1, Severity::Info, "server said:\n<0>panic\r\n<2>more");
        let lines: Vec<String> = logs.after(0).iter().map(|l| journal_line(&l.message)).collect();
        assert_eq!(lines, ["| server said:", "| <0>panic", "| <2>more"]);
        // The unit tells systemd not to look for a priority at all.
        let unit = include_str!("../../../packaging/linux/vpnsuite.service");
        assert!(unit.lines().any(|l| l == "SyslogLevelPrefix=no"));
    }

    #[test]
    fn batches_and_bounds() {
        let mut logs = Logs::default();
        logs.push(1, Severity::Info, "a\n\nb\x1b[31m\n");
        assert_eq!(logs.take_unsent().iter().map(|l| l.message.as_str()).collect::<Vec<_>>(), ["a", "b[31m"]);
        assert!(!logs.has_unsent());
        (0..CAPACITY).for_each(|i| logs.push(1, Severity::Info, &i.to_string()));
        let (mut seq, mut count) = (0, 0);
        loop {
            let page = logs.after(seq);
            let Some(last) = page.last() else { break };
            assert!(serde_json::to_vec(&page).unwrap().len() < vpnsuite_protocol::MAX_MESSAGE_BYTES / 2);
            (seq, count) = (last.seq, count + page.len());
        }
        assert_eq!(count, CAPACITY);
        assert_eq!(logs.after(logs.next_seq - 3).len(), 3);
        // The worst text: every byte needs escaping, and lines are full.
        (0..CAPACITY).for_each(|_| logs.push(1, Severity::Info, &"\"".repeat(MAX_LINE)));
        assert!(logs.bytes <= MAX_BYTES);
        let page = serde_json::to_vec(&logs.after(0)).unwrap();
        assert!(page.len() < vpnsuite_protocol::MAX_MESSAGE_BYTES / 2, "{}", page.len());
        while logs.has_unsent() {
            assert!(!logs.take_unsent().is_empty());
        }
    }
}
