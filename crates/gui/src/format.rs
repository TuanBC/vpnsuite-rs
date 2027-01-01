//! Numbers and times as people read them.

/// Minutes, or hours and minutes, as typed for a pause: `45`, `90m`, `2h`,
/// `1h 30m`. In seconds, from one minute to a day.
pub fn pause_length(text: &str) -> Option<u64> {
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect::<String>().to_lowercase();
    let (hours, minutes) = match text.split_once('h') {
        Some((h, rest)) => (h.parse::<u64>().ok()?, rest),
        None => (0, text.as_str()),
    };
    let minutes = minutes.strip_suffix("min").or_else(|| minutes.strip_suffix('m')).unwrap_or(minutes);
    let minutes = match minutes {
        "" if text.contains('h') => 0,
        m if m.bytes().all(|b| b.is_ascii_digit()) => m.parse().ok()?,
        _ => return None,
    };
    let secs = hours.checked_mul(60)?.checked_add(minutes)?.checked_mul(60)?;
    (60..=vpnsuite_protocol::MAX_PAUSE_SECS).contains(&secs).then_some(secs)
}

use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn bytes(value: f64) -> String {
    let mut value = value.max(0.0);
    for unit in ["B", "KB", "MB", "GB"] {
        // Compare rounded values, so 999.96 KB does not print as "1000.0 KB".
        if (value * 10.0).round() / 10.0 < 1000.0 {
            return if unit == "B" || value >= 99.95 {
                format!("{value:.0} {unit}")
            } else {
                format!("{value:.1} {unit}")
            };
        }
        value /= 1000.0;
    }
    format!("{value:.1} TB")
}

pub fn rate(bytes_per_sec: f64) -> String {
    bytes(bytes_per_sec) + "/s"
}

/// `4:59` or `1:04:59`.
pub fn clock(secs: u64) -> String {
    let (h, m, s) = (secs / 3600, secs / 60 % 60, secs % 60);
    if h > 0 { format!("{h}:{m:02}:{s:02}") } else { format!("{m}:{s:02}") }
}

pub fn unix_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or(Duration::ZERO).as_millis() as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn readable_numbers() {
        for (value, want) in [
            (0.0, "0 B"),
            (999.0, "999 B"),
            (1500.0, "1.5 KB"),
            (99_940.0, "99.9 KB"),
            (150_000.0, "150 KB"),
            (999_960.0, "1.0 MB"),
            (5.2e9, "5.2 GB"),
            (3e12, "3.0 TB"),
        ] {
            assert_eq!(bytes(value), want);
        }
        assert_eq!(clock(299), "4:59");
        assert_eq!(clock(3899), "1:04:59");
    }

    #[test]
    fn typed_pause_lengths() {
        for (text, want) in
            [("45", 2700), (" 90 m ", 5400), ("2h", 7200), ("1h30", 5400), ("1H 30min", 5400), ("24h", 86_400)]
        {
            assert_eq!(pause_length(text), Some(want), "{text}");
        }
        for bad in ["", "0", "0h", "25h", "-5", "1.5h", "h", "10s", "99999999999999999999"] {
            assert_eq!(pause_length(bad), None, "{bad}");
        }
    }
}
