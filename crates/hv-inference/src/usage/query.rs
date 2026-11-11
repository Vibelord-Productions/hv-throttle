//! The route's query: `team`, `from`, `to` and the optional `commission`
//! filter, with the window bound.
//!
//! `from` and `to` are RFC 3339 timestamps with a `Z` or numeric offset and
//! at most microsecond precision; the window is `[from, to)` and must be
//! non-empty. A window wider than the registered bound
//! (`inference.usage.team_window_max`) is refused `400
//! usage_window_too_wide` with the bound in the body; the route clamps
//! nothing. `group` (the wave 2 `?group=lane`) and every other parameter are
//! refused as an invalid request: `by_lane` is not served by this route.

use hv_contracts::ident::Id;

/// The microseconds in a second.
pub const MICROS_PER_SECOND: i64 = 1_000_000;

/// `inference.usage.team_window_max`'s default: 31 days, in seconds.
pub const WINDOW_MAX_DEFAULT_SECS: u64 = 2_678_400;

/// `inference.usage.team_window_max`'s range, in seconds: one hour to 366
/// days.
pub const WINDOW_MAX_RANGE_SECS: (u64, u64) = (3_600, 31_622_400);

/// The longest query string the route reads.
pub const QUERY_MAX_BYTES: usize = 1024;

/// A parsed query.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UsageQuery {
    /// The organization asked for, as the client spelled it.
    pub team: Id,
    /// `[from_us, to_us)`, microseconds since the epoch.
    pub from_us: i64,
    /// The exclusive end.
    pub to_us: i64,
    /// Only operations whose commission is this one.
    pub commission: Option<String>,
}

impl UsageQuery {
    /// The window's width in whole seconds, rounded up.
    pub fn window_seconds(&self) -> u64 {
        let width = self.to_us.saturating_sub(self.from_us).max(0) as u64;
        width.div_ceil(MICROS_PER_SECOND as u64)
    }

    /// `from`, normalized to RFC 3339 UTC.
    pub fn from_text(&self) -> String {
        format_rfc3339(self.from_us)
    }

    /// `to`, normalized to RFC 3339 UTC.
    pub fn to_text(&self) -> String {
        format_rfc3339(self.to_us)
    }
}

/// Why a query was refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QueryError {
    /// Malformed: a missing, repeated, unknown or unparsable parameter, or an
    /// empty window. `400 native_request_invalid`.
    Invalid(String),
    /// Wider than the bound: `400 usage_window_too_wide`.
    TooWide {
        /// The bound, in seconds.
        max_window_seconds: u64,
        /// The window asked for, in seconds.
        window_seconds: u64,
    },
}

/// Parse `query` (the raw query string, without `?`) under the window bound
/// `max_window_seconds`.
pub fn parse_query(query: Option<&str>, max_window_seconds: u64) -> Result<UsageQuery, QueryError> {
    let raw = query.unwrap_or("");
    if raw.len() > QUERY_MAX_BYTES {
        return Err(QueryError::Invalid(format!(
            "the query is longer than {QUERY_MAX_BYTES} bytes"
        )));
    }
    let mut team = None;
    let mut from = None;
    let mut to = None;
    let mut commission = None;
    for pair in raw.split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = percent_decode(name).map_err(QueryError::Invalid)?;
        let value = percent_decode(value).map_err(QueryError::Invalid)?;
        let slot = match name.as_str() {
            "team" => &mut team,
            "from" => &mut from,
            "to" => &mut to,
            "commission" => &mut commission,
            "group" => {
                return Err(QueryError::Invalid(
                    "group is not served by this route; by_lane is a later wave".to_owned(),
                ))
            }
            other => {
                return Err(QueryError::Invalid(format!(
                    "unknown parameter {other:?}; the route reads team, from, to and commission"
                )))
            }
        };
        if slot.replace(value).is_some() {
            return Err(QueryError::Invalid(format!("{name} is given twice")));
        }
    }
    let team = team.ok_or_else(|| QueryError::Invalid("team is required".to_owned()))?;
    let team = Id::new(&team)
        .map_err(|error| QueryError::Invalid(format!("team is not an id: {error}")))?;
    let from = from.ok_or_else(|| QueryError::Invalid("from is required".to_owned()))?;
    let to = to.ok_or_else(|| QueryError::Invalid("to is required".to_owned()))?;
    let from_us =
        parse_rfc3339(&from).map_err(|error| QueryError::Invalid(format!("from: {error}")))?;
    let to_us = parse_rfc3339(&to).map_err(|error| QueryError::Invalid(format!("to: {error}")))?;
    if to_us <= from_us {
        return Err(QueryError::Invalid(
            "the window is empty: to must be after from".to_owned(),
        ));
    }
    if let Some(value) = &commission {
        if value.is_empty() || value.len() > hv_contracts::ident::ID_MAX_BYTES {
            return Err(QueryError::Invalid(format!(
                "commission must be 1 to {} bytes",
                hv_contracts::ident::ID_MAX_BYTES
            )));
        }
    }
    let parsed = UsageQuery {
        team,
        from_us,
        to_us,
        commission,
    };
    let window_seconds = parsed.window_seconds();
    if window_seconds > max_window_seconds {
        return Err(QueryError::TooWide {
            max_window_seconds,
            window_seconds,
        });
    }
    Ok(parsed)
}

fn percent_decode(text: &str) -> Result<String, String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                let hex = bytes
                    .get(index + 1..index + 3)
                    .and_then(|pair| std::str::from_utf8(pair).ok())
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                    .ok_or_else(|| format!("{text:?} has a bad percent escape"))?;
                out.push(hex);
                index += 3;
            }
            b'+' => {
                out.push(b' ');
                index += 1;
            }
            byte => {
                out.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| format!("{text:?} is not UTF-8"))
}

/// Days from 1970-01-01 to `year-month-day` in the proleptic Gregorian
/// calendar (Howard Hinnant's `days_from_civil`).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = (if year >= 0 { year } else { year - 399 }) / 400;
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let shifted = if month > 2 { month - 3 } else { month + 9 };
    let day_of_year = (153 * shifted + 2) / 5 + i64::from(day) - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

/// The civil date of `days` since 1970-01-01.
pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = (if z >= 0 { z } else { z - 146_096 }) / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    (year, month, day)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 => 29,
        _ => 28,
    }
}

fn digits(text: &str, range: std::ops::Range<usize>) -> Option<u32> {
    let part = text.get(range)?;
    if part.bytes().all(|byte| byte.is_ascii_digit()) {
        part.parse().ok()
    } else {
        None
    }
}

/// Parse an RFC 3339 timestamp into microseconds since the epoch, UTC. A
/// fraction finer than a microsecond is refused, so nothing is rounded.
pub fn parse_rfc3339(text: &str) -> Result<i64, String> {
    let bad = || format!("{text:?} is not an RFC 3339 timestamp");
    let bytes = text.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(bad());
    }
    let year = i64::from(digits(text, 0..4).ok_or_else(bad)?);
    let month = digits(text, 5..7).ok_or_else(bad)?;
    let day = digits(text, 8..10).ok_or_else(bad)?;
    let hour = digits(text, 11..13).ok_or_else(bad)?;
    let minute = digits(text, 14..16).ok_or_else(bad)?;
    let second = digits(text, 17..19).ok_or_else(bad)?;
    if !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(bad());
    }
    let mut rest = &text[19..];
    let mut micros = 0_i64;
    if let Some(fraction) = rest.strip_prefix('.') {
        let length = fraction.bytes().take_while(u8::is_ascii_digit).count();
        if length == 0 || length > 6 {
            return Err(format!(
                "{text:?}: the fraction must have 1 to 6 digits (microseconds)"
            ));
        }
        let padded = format!("{:0<6}", &fraction[..length]);
        micros = padded.parse().map_err(|_| bad())?;
        rest = &fraction[length..];
    }
    let offset_minutes = match rest {
        "Z" | "z" => 0_i64,
        _ if rest.len() == 6 && rest.as_bytes()[3] == b':' => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return Err(bad()),
            };
            let hours = i64::from(digits(rest, 1..3).ok_or_else(bad)?);
            let minutes = i64::from(digits(rest, 4..6).ok_or_else(bad)?);
            if hours > 23 || minutes > 59 {
                return Err(bad());
            }
            sign * (hours * 60 + minutes)
        }
        _ => return Err(bad()),
    };
    let days = days_from_civil(year, month, day);
    let seconds =
        days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second)
            - offset_minutes * 60;
    Ok(seconds * MICROS_PER_SECOND + micros)
}

/// Format microseconds since the epoch as RFC 3339 UTC: whole seconds when
/// the fraction is zero, else six fraction digits.
pub fn format_rfc3339(micros: i64) -> String {
    let seconds = micros.div_euclid(MICROS_PER_SECOND);
    let fraction = micros.rem_euclid(MICROS_PER_SECOND);
    let days = seconds.div_euclid(86_400);
    let of_day = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let base = format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}",
        of_day / 3_600,
        (of_day % 3_600) / 60,
        of_day % 60
    );
    if fraction == 0 {
        format!("{base}Z")
    } else {
        format!("{base}.{fraction:06}Z")
    }
}

/// The UTC day of `micros`, `YYYY-MM-DD`.
pub fn utc_day(micros: i64) -> String {
    let (year, month, day) = civil_from_days(micros.div_euclid(MICROS_PER_SECOND * 86_400));
    format!("{year:04}-{month:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: &str = "00000000-0000-4000-8000-0000000000a1";

    fn query(text: &str) -> Result<UsageQuery, QueryError> {
        parse_query(Some(text), WINDOW_MAX_DEFAULT_SECS)
    }

    #[test]
    fn rfc3339_round_trips_and_honours_offsets() {
        let at = parse_rfc3339("2026-12-04T10:30:00Z").unwrap();
        assert_eq!(format_rfc3339(at), "2026-12-04T10:30:00Z");
        assert_eq!(parse_rfc3339("2026-12-04T11:30:00+01:00").unwrap(), at);
        assert_eq!(
            parse_rfc3339("2026-12-04T10:30:00.5Z").unwrap(),
            at + 500_000
        );
        assert_eq!(format_rfc3339(at + 500_000), "2026-12-04T10:30:00.500000Z");
        assert_eq!(parse_rfc3339("1970-01-01T00:00:00Z").unwrap(), 0);
        assert_eq!(utc_day(at), "2026-12-04");
        for bad in [
            "2026-12-04",
            "2026-13-01T00:00:00Z",
            "2026-02-29T00:00:00Z",
            "2026-12-04T10:30:00",
            "2026-12-04T10:30:00.1234567Z",
            "2026-12-04T24:00:00Z",
        ] {
            assert!(parse_rfc3339(bad).is_err(), "{bad}");
        }
        assert!(parse_rfc3339("2028-02-29T00:00:00Z").is_ok());
    }

    #[test]
    fn the_query_reads_team_window_and_commission_and_nothing_else() {
        let parsed = query(&format!(
            "team={ORG}&from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00%2B00:00&commission=c-1"
        ))
        .unwrap();
        assert_eq!(parsed.team.as_str(), ORG);
        assert_eq!(parsed.window_seconds(), 86_400);
        assert_eq!(parsed.commission.as_deref(), Some("c-1"));
        assert_eq!(parsed.from_text(), "2026-12-01T00:00:00Z");
        for bad in [
            "from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z".to_owned(),
            format!("team={ORG}&from=2026-12-02T00:00:00Z&to=2026-12-01T00:00:00Z"),
            format!("team={ORG}&team={ORG}&from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z"),
            format!("team={ORG}&from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z&group=lane"),
            format!("team={ORG}&from=2026-12-01T00:00:00Z&to=2026-12-02T00:00:00Z&x=1"),
        ] {
            assert!(matches!(query(&bad), Err(QueryError::Invalid(_))), "{bad}");
        }
    }

    #[test]
    fn a_window_wider_than_the_bound_is_refused_with_the_bound_and_never_clamped() {
        let refused = query(&format!(
            "team={ORG}&from=2026-11-01T00:00:00Z&to=2026-12-02T00:00:01Z"
        ));
        assert_eq!(
            refused,
            Err(QueryError::TooWide {
                max_window_seconds: WINDOW_MAX_DEFAULT_SECS,
                window_seconds: WINDOW_MAX_DEFAULT_SECS + 1,
            })
        );
        // Exactly the bound is served.
        assert!(query(&format!(
            "team={ORG}&from=2026-11-01T00:00:00Z&to=2026-12-02T00:00:00Z"
        ))
        .is_ok());
    }
}
