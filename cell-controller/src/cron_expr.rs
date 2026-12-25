//! Cron expression matching for the supported Cloudflare 5-field grammar.
//!
//! Split from `cron.rs` to keep that module within the shrink-only file-size
//! budget. `cron.rs` re-exports [`cron_matches`].

use chrono::{DateTime, Datelike, NaiveDate, Timelike, Utc, Weekday};

/// Does a supported Cloudflare 5-field expression fire at minute `dt`?
/// Day-of-month and day-of-week retain the cron dom-or-dow rule.
pub fn cron_matches(expression: &str, dt: DateTime<Utc>) -> bool {
    let fields: Vec<&str> = expression.split_ascii_whitespace().collect();
    if fields.len() != 5 {
        return false;
    }
    let minute = field_matches(fields[0], dt.minute(), 0, 59, &[]);
    let hour = field_matches(fields[1], dt.hour(), 0, 23, &[]);
    // RV-R56: Vixie rule — a field STARTING with `*` (including `*/N`) is
    // "unrestricted" for the dom/dow OR rule; only both-non-star fields OR.
    let dom_restricted = !fields[2].starts_with('*');
    let dow_restricted = !fields[4].starts_with('*');
    let dom = day_of_month_matches(fields[2], dt);
    let month = field_matches(
        fields[3],
        dt.month(),
        1,
        12,
        &[
            "JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC",
        ],
    );
    // Cloudflare numeric dow is 1=Sunday .. 7=Saturday. The matcher uses
    // chrono's Sunday=0 .. Saturday=6 internally, as do the name literals.
    let dow = day_of_week_matches(fields[4], dt);
    if !(minute && hour && month) {
        return false;
    }
    match (dom_restricted, dow_restricted) {
        (true, true) => dom || dow,
        _ => dom && dow,
    }
}

fn day_of_month_matches(field: &str, dt: DateTime<Utc>) -> bool {
    let day = dt.day();
    let last = days_in_month(dt.year(), dt.month());
    field.split(',').any(|part| {
        if part.eq_ignore_ascii_case("L") {
            return day == last;
        }
        if part.eq_ignore_ascii_case("LW") {
            return day == last_weekday_of_month(dt.year(), dt.month(), last);
        }
        if let Some(requested) = strip_ascii_modifier(part, 'W') {
            return cron_uint(requested)
                .and_then(|requested| nearest_weekday(dt.year(), dt.month(), requested, last))
                == Some(day);
        }
        field_matches(part, day, 1, 31, &[])
    })
}

fn day_of_week_matches(field: &str, dt: DateTime<Utc>) -> bool {
    let raw_sunday0 = dt.weekday().num_days_from_sunday();
    let last = days_in_month(dt.year(), dt.month());
    field.split(',').any(|part| {
        if let Some(day) = strip_ascii_modifier(part, 'L') {
            return is_single_dow_atom(day)
                && field_matches_dow(day, raw_sunday0)
                && dt.day() + 7 > last;
        }
        if let Some((day, occurrence)) = part.split_once('#') {
            let Some(occurrence) = cron_uint(occurrence).filter(|n| (1..=5).contains(n)) else {
                return false;
            };
            return is_single_dow_atom(day)
                && field_matches_dow(day, raw_sunday0)
                && (dt.day() - 1) / 7 + 1 == occurrence;
        }
        field_matches_dow(part, raw_sunday0)
    })
}

fn is_single_dow_atom(value: &str) -> bool {
    !value.is_empty()
        && value != "*"
        && !value
            .bytes()
            .any(|byte| matches!(byte, b'/' | b'-' | b',' | b'#'))
}

fn strip_ascii_modifier(value: &str, modifier: char) -> Option<&str> {
    value
        .strip_suffix(modifier)
        .or_else(|| value.strip_suffix(modifier.to_ascii_lowercase()))
}

fn cron_uint(value: &str) -> Option<u32> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    value.parse().ok()
}

fn days_in_month(year: i32, month: u32) -> u32 {
    match month {
        2 if year % 4 == 0 && (year % 100 != 0 || year % 400 == 0) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

fn nearest_weekday(year: i32, month: u32, requested: u32, last: u32) -> Option<u32> {
    if !(1..=last).contains(&requested) {
        return None;
    }
    let weekday = NaiveDate::from_ymd_opt(year, month, requested)?.weekday();
    let nearest = match (requested, weekday) {
        (1, Weekday::Sat) => 3,
        (1, Weekday::Sun) => 2,
        (day, Weekday::Sat) if day == last => day - 1,
        (day, Weekday::Sun) if day == last => day - 2,
        (day, Weekday::Sat) => day - 1,
        (day, Weekday::Sun) => day + 1,
        (day, _) => day,
    };
    (1..=last).contains(&nearest).then_some(nearest)
}

fn last_weekday_of_month(year: i32, month: u32, last: u32) -> u32 {
    match NaiveDate::from_ymd_opt(year, month, last)
        .expect("valid month end")
        .weekday()
    {
        Weekday::Sat => last - 1,
        Weekday::Sun => last - 2,
        _ => last,
    }
}

fn field_matches(field: &str, value: u32, min: u32, max: u32, names: &[&str]) -> bool {
    field
        .split(',')
        .any(|part| part_matches(part, value, min, max, names))
}

fn part_matches(part: &str, value: u32, min: u32, max: u32, names: &[&str]) -> bool {
    let (base, step) = match part.split_once('/') {
        Some((base, step)) => match step.parse::<u32>() {
            Ok(s) if s >= 1 => (base, s),
            _ => return false,
        },
        None => (part, 1),
    };
    let in_step = |v: u32, lo: u32| (v - lo) % step == 0;
    match base.split_once('-') {
        Some((lo, hi)) => {
            let (lo, hi) = match (atom(lo, min, max, names), atom(hi, min, max, names)) {
                (Some(l), Some(h)) => (l, h),
                _ => return false,
            };
            value >= lo && value <= hi && in_step(value, lo)
        }
        None => {
            if base == "*" {
                in_step(value, min)
            } else {
                atom(base, min, max, names).is_some_and(|v| value == v && in_step(value, v))
            }
        }
    }
}

fn atom(value: &str, min: u32, max: u32, names: &[&str]) -> Option<u32> {
    if let Ok(n) = value.parse::<u32>() {
        return (min..=max).contains(&n).then_some(n);
    }
    names
        .iter()
        .position(|n| value.eq_ignore_ascii_case(n))
        .map(|i| i as u32 + min)
}

/// Day-of-week matcher. Cloudflare numbers are 1=Sunday..7=Saturday;
/// names and the runtime value use 0=Sun..6=Sat internally.
///
/// Ranges are expanded on the 0..=7 internal axis and folded with `% 7`.
/// A named `SUN` upper bound after a non-Sunday start covers Sunday at
/// the end of the week. Numeric values are translated from Cloudflare's
/// 1..=7 axis before matching: `5-7` is Thu-Sat and `1-7/2` is Sun/Tue/
/// Thu/Sat. `*/2` likewise fires Sun/Tue/Thu/Sat.
fn field_matches_dow(field: &str, raw_sunday0: u32) -> bool {
    const NAMES: [&str; 7] = ["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"];
    field.split(',').any(|part| {
        let (base, step) = match part.split_once('/') {
            Some((b, s)) => (b, s.parse::<u32>().unwrap_or(0)),
            None => (part, 1),
        };
        if step == 0 {
            return false;
        }
        // (value on the 0..=7 axis, was a name)
        let resolve = |a: &str| -> Option<(u32, bool)> {
            match a.parse::<u32>() {
                Ok(n) if (1..=7).contains(&n) => Some((n - 1, false)),
                Ok(_) => None,
                Err(_) => NAMES
                    .iter()
                    .position(|n| a.eq_ignore_ascii_case(n))
                    .map(|i| (i as u32, true)),
            }
        };
        match base.split_once('-') {
            Some((lo, hi)) => match (resolve(lo), resolve(hi)) {
                (Some((l, _)), Some((mut h, hi_is_name))) => {
                    if hi_is_name && h == 0 && l > 0 {
                        h = 7; // `FRI-SUN`
                    }
                    if l > h {
                        return false;
                    }
                    (l..=h)
                        .filter(|v| (v - l) % step == 0)
                        .any(|v| v % 7 == raw_sunday0)
                }
                _ => false,
            },
            None => {
                if base == "*" {
                    (raw_sunday0 % step) == 0
                } else {
                    resolve(base).is_some_and(|(v, _)| v % 7 == raw_sunday0)
                }
            }
        }
    })
}
