//! Bounded log buffer, streamed to clients in batches.

use std::collections::VecDeque;
use vpnsuite_protocol::{LogLine, Severity};

const CAPACITY: usize = 5000;
const MAX_LINE: usize = 2000;

#[derive(Default)]
pub struct Logs {
    lines: VecDeque<LogLine>,
    next_seq: u64,
    sent: u64,
}

impl Logs {
    pub fn push(&mut self, unix_ms: u64, severity: Severity, text: &str) {
        for line in text.lines().filter(|l| !l.trim().is_empty()) {
            let message: String = line.trim_end().chars().filter(|c| !c.is_control()).take(MAX_LINE).collect();
            self.next_seq += 1;
            eprintln!("{message}"); // the system journal
            self.lines.push_back(LogLine { seq: self.next_seq, unix_ms, severity, message });
            if self.lines.len() > CAPACITY {
                self.lines.pop_front();
            }
        }
    }

    pub fn after(&self, seq: u64) -> Vec<LogLine> {
        self.lines.iter().skip_while(|l| l.seq <= seq).cloned().collect()
    }

    pub fn has_unsent(&self) -> bool {
        self.sent < self.next_seq
    }

    /// Lines added since the previous call.
    pub fn take_unsent(&mut self) -> Vec<LogLine> {
        let batch = self.after(self.sent);
        self.sent = self.next_seq;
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
        assert_eq!(logs.after(0).len(), CAPACITY);
        assert_eq!(logs.after(logs.next_seq - 3).len(), 3);
    }
}
