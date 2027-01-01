//! Times and lengths of time as people read them.

/// A moment in the local time zone.
struct Local {
    year: i32,
    month: i32,
    day: i32,
    hour: i32,
    minute: i32,
    second: i32,
    /// Minutes ahead of UTC.
    offset: i32,
}

/// Days since 1970-01-01 of a date of the Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let of_era = year.rem_euclid(400);
    let of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + of_era * 365 + of_era / 4 - of_era / 100 + of_year - 719_468
}

fn with_offset(secs: u64, f: [i32; 6]) -> Local {
    let [year, month, day, hour, minute, second] = f;
    let shown = days_from_civil(year.into(), month.into(), day.into()) * 86_400
        + i64::from(hour) * 3600
        + i64::from(minute) * 60
        + i64::from(second);
    let offset = ((shown - secs as i64) / 60) as i32;
    Local { year, month, day, hour, minute, second, offset }
}

#[cfg(unix)]
fn local(secs: u64) -> Local {
    let time = secs as libc::time_t;
    // SAFETY: both pointers are valid; localtime_r is the thread-safe variant.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&time, &mut tm);
        tm
    };
    with_offset(secs, [tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec])
}

#[cfg(windows)]
fn local(secs: u64) -> Local {
    use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
    use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
    let ticks = (secs + 11_644_473_600) * 10_000_000; // 100 ns since 1601
    let file = FILETIME { dwLowDateTime: ticks as u32, dwHighDateTime: (ticks >> 32) as u32 };
    // SAFETY: all pointers are valid; a null time zone means the current one.
    let t = unsafe {
        let (mut utc, mut local): (SYSTEMTIME, SYSTEMTIME) = std::mem::zeroed();
        FileTimeToSystemTime(&file, &mut utc);
        SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local);
        local
    };
    let f = [t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond];
    with_offset(secs, f.map(i32::from))
}

fn format_iso(t: &Local) -> String {
    let sign = if t.offset < 0 { '-' } else { '+' };
    let off = t.offset.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{sign}{:02}:{:02}",
        t.year,
        t.month,
        t.day,
        t.hour,
        t.minute,
        t.second,
        off / 60,
        off % 60
    )
}

/// ISO 8601 in the local time zone, with its offset: `2026-03-01T14:05:09+01:00`.
pub fn iso8601(unix_ms: u64) -> String {
    format_iso(&local(unix_ms / 1000))
}

/// The local time of day: `14:05:09`.
pub fn time_of_day(unix_ms: u64) -> String {
    let t = local(unix_ms / 1000);
    format!("{:02}:{:02}:{:02}", t.hour, t.minute, t.second)
}

/// A length of time in words: `45 s`, `5 min`, `2 h 5 min`, `3 days 4 h`.
/// Only the two largest units are given.
pub fn human_duration(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86_400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    let days = if d == 1 { "day" } else { "days" };
    let pair = |big: String, small: u64, unit: &str| {
        if small == 0 { big } else { format!("{big} {small} {unit}") }
    };
    match (d, h, m) {
        (0, 0, 0) => format!("{s} s"),
        (0, 0, _) => pair(format!("{m} min"), s, "s"),
        (0, _, _) => pair(format!("{h} h"), m, "min"),
        _ => pair(format!("{d} {days}"), h, "h"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_offsets() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        // 2026-03-01 13:05:09 UTC, seen one hour ahead and half past three behind.
        let utc = 1_772_370_309;
        assert_eq!(format_iso(&with_offset(utc, [2026, 3, 1, 14, 5, 9])), "2026-03-01T14:05:09+01:00");
        assert_eq!(format_iso(&with_offset(utc, [2026, 3, 1, 9, 35, 9])), "2026-03-01T09:35:09-03:30");
        let now = iso8601(utc * 1000);
        assert_eq!(now.len(), 25, "{now}");
        assert_eq!(&now[11..19], time_of_day(utc * 1000));
    }

    #[test]
    fn readable_lengths() {
        for (secs, want) in [
            (0, "0 s"),
            (59, "59 s"),
            (60, "1 min"),
            (299, "4 min 59 s"),
            (3600, "1 h"),
            (7509, "2 h 5 min"),
            (86_400, "1 day"),
            (273_600, "3 days 4 h"),
        ] {
            assert_eq!(human_duration(secs), want);
        }
    }
}
