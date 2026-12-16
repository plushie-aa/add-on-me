//! UTC timestamp parsing, formatting, and wall-clock helpers.

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SS[.frac]Z`) into Unix seconds.
pub fn parse_utc_timestamp_secs(raw: &str) -> Option<i64> {
    let s = raw.trim();
    let without_z = s.strip_suffix('Z').or_else(|| s.strip_suffix('z'))?;
    let (date, time_full) = without_z.split_once('T').or_else(|| without_z.split_once('t'))?;
    let time = match time_full.split_once('.') {
        Some((hms, frac)) => {
            if frac.is_empty() || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            hms
        }
        None => time_full,
    };
    let mut d = date.split('-');
    let year: i64 = d
        .next()
        .filter(|p| p.len() == 4 && p.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()?;
    let month: u32 = d
        .next()
        .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()?;
    let day: u32 = d
        .next()
        .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return None;
    }

    let mut t = time.split(':');
    let hour: u32 = t
        .next()
        .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()?;
    let min: u32 = t
        .next()
        .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()?;
    let sec: u32 = t
        .next()
        .filter(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_digit()))?
        .parse()
        .ok()?;
    if t.next().is_some() || hour >= 24 || min >= 60 || sec >= 60 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add((hour as i64) * 3600 + (min as i64) * 60 + (sec as i64))
}

pub fn format_utc_timestamp_secs(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs = unix_secs.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = secs / 3600;
    let min = (secs % 3600) / 60;
    let sec = secs % 60;
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Current UTC Unix timestamp in seconds.
pub fn now_unix_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month as i64;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + (day as i64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Howard Hinnant's days-to-civil algorithm.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32, d as u32)
}
