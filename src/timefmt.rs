//! Timestamp helpers.
//!
//! We store *two* representations for every event:
//!   * `unix_ns`      – nanoseconds since the Unix epoch (monotonic wall clock, UTC),
//!                      which is trivially sortable and loss-less.
//!   * `iso8601_utc`  – `YYYY-MM-DDTHH:MM:SS.mmmZ`, human readable.
//!
//! We avoid pulling in a full `chrono`/`time` dependency and implement the
//! (well known) days-from-civil / civil-from-days conversions ourselves so the
//! formatting is deterministic and dependency-free. Everything is UTC here;
//! local-time strings are captured separately by the shell hook (`date`).

/// Current wall-clock time in nanoseconds since the Unix epoch.
pub fn unix_ns_now() -> i64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(d) => d.as_nanos() as i64,
        Err(e) => -(e.duration().as_nanos() as i64),
    }
}

/// Days-from-civil -> (year, month, day). Inverse of `days_from_civil`.
/// `z` is number of days since 1970-01-01. Howard Hinnant's algorithm.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; // [0, 399]
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32; // [1, 12]
    (if m <= 2 { y + 1 } else { y }, m, d)
}

/// (year, month, day) -> days since 1970-01-01. Inverse of `civil_from_days`.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64; // [0, 399]
    let mp = if m > 2 { m - 3 } else { m + 9 } as u64; // [0,11]
    let doy = (153 * mp + 2) / 5 + (d as u64) - 1; // [0, 365]
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy; // [0, 146096]
    era * 146097 + doe as i64 - 719468
}

/// Format `unix_ns` as ISO-8601 UTC with millisecond precision, e.g.
/// `2024-05-01T12:34:56.789Z`.
pub fn iso8601_utc(unix_ns: i64) -> String {
    let secs = unix_ns.div_euclid(1_000_000_000);
    let nanos = unix_ns.rem_euclid(1_000_000_000);
    let millis = nanos / 1_000_000;

    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        y, m, d, hh, mm, ss, millis
    )
}

/// Parse a subset of ISO-8601 / common date-times into unix nanoseconds (UTC).
/// Accepts `YYYY-MM-DD`, `YYYY-MM-DDTHH:MM:SS`, optional `Z` or `±HH:MM`
/// offset, and space instead of `T`. Returns `None` if it can't parse.
pub fn parse_iso8601_to_unix_ns(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }

    // Split date and time.
    let (date_part, rest) = match s.find(|c| c == 'T' || c == ' ') {
        Some(i) => (&s[..i], &s[i + 1..]),
        None => (s, ""),
    };

    let dparts: Vec<&str> = date_part.split('-').collect();
    if dparts.len() != 3 {
        return None;
    }
    let year: i64 = dparts[0].parse().ok()?;
    let month: u32 = dparts[1].parse().ok()?;
    let day: u32 = dparts[2].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let days = days_from_civil(year, month, day);

    // Time + timezone.
    let mut secs_of_day: i64 = 0;
    let mut nanos: i64 = 0;
    let mut offset_secs: i64 = 0;

    if !rest.is_empty() {
        // Detect trailing timezone.
        let time_str;
        if let Some(stripped) = rest.strip_suffix('Z') {
            time_str = stripped;
        } else if let Some(idx) = rest.rfind(['+', '-']) {
            // Only treat as tz if it appears after time digits.
            let (t, off) = rest.split_at(idx);
            time_str = t;
            let sign = if off.starts_with('-') { -1 } else { 1 };
            let off = &off[1..];
            let off = off.trim_end_matches('Z');
            let oh: i64 = off.split(':').next().unwrap_or("0").parse().ok()?;
            let om: i64 = off.split(':').nth(1).unwrap_or("0").parse().unwrap_or(0);
            offset_secs = sign * (oh * 3600 + om * 60);
        } else {
            time_str = rest;
        }

        let tparts: Vec<&str> = time_str.split(':').collect();
        let hh: i64 = tparts.first().copied().unwrap_or("0").parse().ok()?;
        let mm: i64 = tparts.get(1).copied().unwrap_or("0").parse().ok()?;
        let ss_str = tparts.get(2).copied().unwrap_or("0");
        let (ss_whole, frac_nanos) = match ss_str.split_once('.') {
            Some((w, f)) => {
                let w: i64 = w.parse().ok()?;
                let mut frac = f.to_string();
                frac.truncate(9);
                while frac.len() < 9 {
                    frac.push('0');
                }
                let frac_ns: i64 = frac.parse().ok()?;
                (w, frac_ns)
            }
            None => (ss_str.parse().ok()?, 0),
        };
        if hh > 24 || mm > 59 || ss_whole > 60 {
            return None;
        }
        secs_of_day = hh * 3600 + mm * 60 + ss_whole;
        nanos = frac_nanos;
    }

    let total_secs = days * 86_400 + secs_of_day - offset_secs;
    Some(total_secs * 1_000_000_000 + nanos)
}

/// Convenience: `unix_ns` -> ISO-8601 UTC.
pub fn fmt(unix_ns: i64) -> String {
    iso8601_utc(unix_ns)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epoch_is_zero() {
        assert_eq!(iso8601_utc(0), "1970-01-01T00:00:00.000Z");
    }

    #[test]
    fn known_date() {
        // 2024-05-01T12:34:56.789Z == 1714566896789000000 ns
        let ns = 1_714_566_896_789_000_000i64;
        assert_eq!(iso8601_utc(ns), "2024-05-01T12:34:56.789Z");
    }

    #[test]
    fn roundtrip_civil() {
        for &(y, m, d) in &[
            (1970, 1, 1),
            (2000, 2, 29),
            (2024, 12, 31),
            (1900, 1, 1),
            (1, 1, 1),
        ] {
            let days = days_from_civil(y, m, d);
            assert_eq!(civil_from_days(days), (y, m, d), "roundtrip {y}-{m}-{d}");
        }
    }

    #[test]
    fn parse_iso() {
        assert_eq!(parse_iso8601_to_unix_ns("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_iso8601_to_unix_ns("2024-05-01T12:34:56.789Z"),
            Some(1_714_566_896_789_000_000)
        );
        assert_eq!(
            parse_iso8601_to_unix_ns("2024-05-01"),
            Some(1_714_521_600_000_000_000)
        );
        // +02:00 offset shifts back two hours.
        assert_eq!(
            parse_iso8601_to_unix_ns("2024-05-01T12:34:56+02:00"),
            Some(1_714_559_696_000_000_000)
        );
        assert!(parse_iso8601_to_unix_ns("not a date").is_none());
    }
}
