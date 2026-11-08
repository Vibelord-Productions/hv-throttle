//! Formatting helpers for the monitor UI.
//!
//! Pure string builders — no I/O, no locks — so every function here is safe
//! to call from the per-frame render path. Cost formatting is deliberately
//! shared with the rest of the crate via the re-exported
//! [`crate::pricing::fmt_cost`].

// Re-exports so ui/* and model.rs pull all formatting through one module.
pub use crate::pricing::fmt_cost;
pub use crate::state::now_ms_pub;

/// Levels for [`sparkline`], lowest → highest.
const SPARK_CHARS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

/// Format an absolute token count compactly: `987`, `41.2k`, `2.14M`, `1.30B`.
pub fn fmt_tokens(n: u64) -> String {
    let v = n as f64;
    if v >= 1e9 {
        format!("{:.2}B", v / 1e9)
    } else if v >= 1e6 {
        format!("{:.2}M", v / 1e6)
    } else if v >= 1_000.0 {
        format!("{:.1}k", v / 1_000.0)
    } else {
        format!("{n}")
    }
}

/// Format a rate (e.g. tokens/min) compactly: `0.4`, `62`, `41.2k`, `2.14M`.
/// The unit suffix ("/min", "tok/m", …) is the caller's business.
pub fn fmt_rate(per_min: f64) -> String {
    if !per_min.is_finite() || per_min <= 0.0 {
        return "0".to_owned();
    }
    if per_min >= 1e9 {
        format!("{:.2}B", per_min / 1e9)
    } else if per_min >= 1e6 {
        format!("{:.2}M", per_min / 1e6)
    } else if per_min >= 1_000.0 {
        format!("{:.1}k", per_min / 1_000.0)
    } else if per_min >= 10.0 {
        format!("{:.0}", per_min)
    } else {
        format!("{:.1}", per_min)
    }
}

/// Short human duration: `3s`, `44m`, `2h14m`, `3d2h`.
pub fn fmt_dur_short(ms: u64) -> String {
    let secs = ms / 1000;
    if secs < 60 {
        return format!("{secs}s");
    }
    let mins = secs / 60;
    if mins < 60 {
        return format!("{mins}m");
    }
    let hours = mins / 60;
    if hours < 24 {
        let rem_m = mins % 60;
        if rem_m == 0 {
            return format!("{hours}h");
        }
        return format!("{hours}h{rem_m}m");
    }
    let days = hours / 24;
    let rem_h = hours % 24;
    if rem_h == 0 {
        format!("{days}d")
    } else {
        format!("{days}d{rem_h}h")
    }
}

/// Wall clock `HH:MM:SS` for an epoch-ms timestamp, in the local timezone
/// (falls back to UTC on non-unix targets or libc failure).
pub fn fmt_clock(epoch_ms: u64) -> String {
    let secs = (epoch_ms / 1000) as i64;
    let (h, m, s) = local_hms(secs);
    format!("{h:02}:{m:02}:{s:02}")
}

/// UTC calendar date and minute for an epoch-second reset timestamp.
///
/// Quota resets can be days away, so a clock-only label is ambiguous. UTC is
/// explicit and stable across the daemon, monitor, CI, and remote terminals.
pub fn fmt_utc_date_minute(epoch_secs: u64) -> String {
    let days = (epoch_secs / 86_400) as i64;
    let day_secs = epoch_secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let (year, month, day) = civil_from_unix_days(days);
    format!("{year:04}-{month:02}-{day:02} {hour:02}:{minute:02}Z")
}

/// Gregorian civil date for days since 1970-01-01. This is Howard Hinnant's
/// integer civil-from-days transform, kept local to avoid a date dependency for
/// one display-only field.
fn civil_from_unix_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    year += i64::from(month <= 2);
    (year, month as u32, day as u32)
}

#[cfg(unix)]
fn local_hms(epoch_secs: i64) -> (u32, u32, u32) {
    let t: libc::time_t = epoch_secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&t, &mut tm).is_null() };
    if ok {
        (tm.tm_hour as u32, tm.tm_min as u32, tm.tm_sec as u32)
    } else {
        utc_hms(epoch_secs)
    }
}

#[cfg(not(unix))]
fn local_hms(epoch_secs: i64) -> (u32, u32, u32) {
    utc_hms(epoch_secs)
}

fn utc_hms(epoch_secs: i64) -> (u32, u32, u32) {
    let day = epoch_secs.rem_euclid(86_400) as u64;
    (
        (day / 3600) as u32,
        ((day % 3600) / 60) as u32,
        (day % 60) as u32,
    )
}

/// Build a sparkline string from raw values using `▁▂▃▄▅▆▇█`.
///
/// Values are scaled against the max of the slice (baseline 0), so the
/// tallest sample always renders as `█`. Non-finite/negative values clamp to
/// the baseline; an empty slice yields an empty string; an all-zero slice
/// renders as a flat `▁` line.
pub fn sparkline(vals: &[f64]) -> String {
    if vals.is_empty() {
        return String::new();
    }
    let max = vals
        .iter()
        .copied()
        .filter(|v| v.is_finite())
        .fold(0.0_f64, f64::max);
    vals.iter()
        .map(|&v| {
            if max <= 0.0 || !v.is_finite() || v <= 0.0 {
                SPARK_CHARS[0]
            } else {
                let idx = ((v / max) * (SPARK_CHARS.len() - 1) as f64).round() as usize;
                SPARK_CHARS[idx.min(SPARK_CHARS.len() - 1)]
            }
        })
        .collect()
}

/// Horizontal bar of `width` cells: filled `█` for `frac` (0..1), `░` for the
/// remainder. `frac` outside 0..1 is clamped.
pub fn bar(frac: f64, width: usize) -> String {
    let frac = clamp01(frac);
    let filled = (frac * width as f64).round() as usize;
    let filled = filled.min(width);
    let mut s = String::with_capacity(width * 3);
    for _ in 0..filled {
        s.push('█');
    }
    for _ in filled..width {
        s.push('░');
    }
    s
}

/// Clamp to the unit interval; NaN clamps to 0.
pub fn clamp01(v: f64) -> f64 {
    if v.is_nan() {
        0.0
    } else {
        v.clamp(0.0, 1.0)
    }
}

/// Clamp `v` into `[lo, hi]`; NaN clamps to `lo`.
pub fn clamp_f(v: f64, lo: f64, hi: f64) -> f64 {
    if v.is_nan() {
        lo
    } else {
        v.clamp(lo, hi)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_formatting() {
        assert_eq!(fmt_tokens(0), "0");
        assert_eq!(fmt_tokens(987), "987");
        assert_eq!(fmt_tokens(41_200), "41.2k");
        assert_eq!(fmt_tokens(999_949), "999.9k");
        assert_eq!(fmt_tokens(2_140_000), "2.14M");
        assert_eq!(fmt_tokens(1_300_000_000), "1.30B");
    }

    #[test]
    fn rate_formatting() {
        assert_eq!(fmt_rate(0.0), "0");
        assert_eq!(fmt_rate(-3.0), "0");
        assert_eq!(fmt_rate(f64::NAN), "0");
        assert_eq!(fmt_rate(0.42), "0.4");
        assert_eq!(fmt_rate(62.0), "62");
        assert_eq!(fmt_rate(41_200.0), "41.2k");
        assert_eq!(fmt_rate(2_140_000.0), "2.14M");
    }

    #[test]
    fn duration_formatting() {
        assert_eq!(fmt_dur_short(0), "0s");
        assert_eq!(fmt_dur_short(3_000), "3s");
        assert_eq!(fmt_dur_short(44 * 60_000), "44m");
        assert_eq!(fmt_dur_short((2 * 60 + 14) * 60_000), "2h14m");
        assert_eq!(fmt_dur_short(3 * 3_600_000), "3h");
        assert_eq!(fmt_dur_short((3 * 24 + 2) * 3_600_000), "3d2h");
        assert_eq!(fmt_dur_short(2 * 24 * 3_600_000), "2d");
    }

    #[test]
    fn clock_utc_math() {
        // 00:00:00, 01:02:03 via the UTC fallback path.
        assert_eq!(utc_hms(0), (0, 0, 0));
        assert_eq!(utc_hms(3_723), (1, 2, 3));
        // fmt_clock never panics and is always HH:MM:SS shaped.
        let s = fmt_clock(1_784_011_000_000);
        assert_eq!(s.len(), 8);
        assert_eq!(s.as_bytes()[2], b':');
        assert_eq!(s.as_bytes()[5], b':');
    }

    #[test]
    fn utc_reset_date_formatting() {
        assert_eq!(fmt_utc_date_minute(0), "1970-01-01 00:00Z");
        assert_eq!(fmt_utc_date_minute(86_400), "1970-01-02 00:00Z");
        // Gregorian leap day: 2000 is divisible by 400.
        assert_eq!(fmt_utc_date_minute(951_782_400), "2000-02-29 00:00Z");
    }

    #[test]
    fn sparkline_scaling() {
        assert_eq!(sparkline(&[]), "");
        assert_eq!(sparkline(&[0.0, 0.0]), "▁▁");
        let s = sparkline(&[0.0, 0.5, 1.0]);
        assert_eq!(s.chars().count(), 3);
        assert_eq!(s.chars().next_back(), Some('█'));
        assert_eq!(s.chars().next(), Some('▁'));
        // NaN / negative clamp to the floor, max still normalizes.
        let s = sparkline(&[f64::NAN, -2.0, 4.0]);
        assert_eq!(s, "▁▁█");
    }

    #[test]
    fn bar_fill() {
        assert_eq!(bar(0.0, 4), "░░░░");
        assert_eq!(bar(1.0, 4), "████");
        assert_eq!(bar(0.5, 4), "██░░");
        assert_eq!(bar(2.0, 3), "███");
        assert_eq!(bar(-1.0, 3), "░░░");
        assert_eq!(bar(f64::NAN, 2), "░░");
    }

    #[test]
    fn clamps() {
        assert_eq!(clamp01(0.5), 0.5);
        assert_eq!(clamp01(-1.0), 0.0);
        assert_eq!(clamp01(2.0), 1.0);
        assert_eq!(clamp01(f64::NAN), 0.0);
        assert_eq!(clamp_f(5.0, 0.0, 3.0), 3.0);
        assert_eq!(clamp_f(f64::NAN, 1.0, 3.0), 1.0);
    }
}
