//! Numbers and times as people read them.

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

/// Time of day in the local time zone.
pub fn time_of_day(unix_ms: u64) -> String {
    let (h, m, s) = local_time(unix_ms / 1000);
    format!("{h:02}:{m:02}:{s:02}")
}

#[cfg(unix)]
fn local_time(secs: u64) -> (i32, i32, i32) {
    let time = secs as libc::time_t;
    // SAFETY: both pointers are valid; localtime_r is the thread-safe variant.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&time, &mut tm);
        tm
    };
    (tm.tm_hour, tm.tm_min, tm.tm_sec)
}

#[cfg(windows)]
fn local_time(secs: u64) -> (i32, i32, i32) {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let ticks = (secs + 11_644_473_600) * 10_000_000; // 100 ns since 1601
    let file = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    // SAFETY: all pointers are valid; a null time zone means the current one.
    let local = unsafe {
        let (mut utc, mut local): (SYSTEMTIME, SYSTEMTIME) = std::mem::zeroed();
        FileTimeToSystemTime(&file, &mut utc);
        SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local);
        local
    };
    (local.wHour.into(), local.wMinute.into(), local.wSecond.into())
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
}
