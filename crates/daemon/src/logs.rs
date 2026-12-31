//! Bounded log buffer, streamed to clients in batches.

use std::collections::VecDeque;
use vpnsuite_protocol::{LogLine, Severity, printable};

const CAPACITY: usize = 5000;
const MAX_LINE: usize = 2000;
/// Limits for the whole buffer and for one message to a client, in bytes of
/// text. A message must stay well below `MAX_MESSAGE_BYTES`, also when escaped.
const MAX_BYTES: usize = 4 * 1024 * 1024;
const PAGE_BYTES: usize = 128 * 1024;

#[derive(Default)]
pub struct Logs {
    lines: VecDeque<LogLine>,
    bytes: usize,
    next_seq: u64,
    sent: u64,
}

impl Logs {
    pub fn push(&mut self, unix_ms: u64, severity: Severity, text: &str) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let message: String = printable(line.trim_end()).chars().take(MAX_LINE).collect();
            self.next_seq += 1;
            eprintln!("{message}"); // the system journal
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
