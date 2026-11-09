//! The request-class rollup's read side and the UTC day both adapters fold.
//!
//! The fold itself is store-side SQL in each adapter
//! (`REFRESH_REQUEST_CLASS_DAILY`, composed from the shared fragments in the
//! store module so the two cannot drift). The read is bounded: it binds the
//! organization, reads the organization grain (`grain_mask = 3`) over an
//! inclusive day range, orders every key explicitly (NULLs last, byte order)
//! and asks for at most [`ROW_PIN`] + 1 rows, so a read that hit the pin
//! says so ([`RequestClassRead::row_cut`]) instead of passing a floor off as
//! a total.

use super::StoreError;

/// The most rows one read returns (the donor economics read's pin).
pub const ROW_PIN: usize = 2_000;

/// One organization-grain row of `hv_inference.request_class_daily`, as the
/// bounded read selects it. `last_fact_watermark` is per-dialect and not
/// selected.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestClassDailyRow {
    /// YYYY-MM-DD, UTC.
    pub bucket_date: String,
    pub deployment_id: String,
    pub attribution_grain: Option<String>,
    pub provider: Option<String>,
    pub model: Option<String>,
    pub capacity_class: Option<String>,
    pub request_class: Option<String>,
    pub service_tier: Option<String>,
    pub request_count: i64,
    pub refusal_count: i64,
    pub input_tokens_sum: Option<i64>,
    pub input_tokens_measured: i64,
    pub cache_write_tokens_sum: Option<i64>,
    pub cache_write_tokens_measured: i64,
    pub cache_read_tokens_sum: Option<i64>,
    pub cache_read_tokens_measured: i64,
    pub output_tokens_sum: Option<i64>,
    pub output_tokens_measured: i64,
    pub delivered_output_tokens_sum: Option<i64>,
    pub delivered_output_tokens_measured: i64,
    pub cache_write_5m_tokens_sum: Option<i64>,
    pub cache_write_5m_tokens_measured: i64,
    pub cache_write_1h_tokens_sum: Option<i64>,
    pub cache_write_1h_tokens_measured: i64,
    pub settled_cost_micros_sum: Option<i64>,
    pub settled_cost_micros_measured: i64,
    pub list_cost_micros_sum: Option<i64>,
    pub list_cost_micros_measured: i64,
}

/// A bounded read's answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RequestClassRead {
    /// At most the pin, in the read's order.
    pub rows: Vec<RequestClassDailyRow>,
    /// More rows matched than the pin: `rows` is a floor, not the whole.
    pub row_cut: bool,
}

impl RequestClassRead {
    /// Cut a read that asked for `pin + 1` rows down to the pin.
    pub fn from_rows(mut rows: Vec<RequestClassDailyRow>, pin: usize) -> Self {
        let row_cut = rows.len() > pin;
        rows.truncate(pin);
        RequestClassRead { rows, row_cut }
    }
}

/// How many fold rows one organization-day holds at each grain.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GrainCounts {
    /// `grain_mask = 3`.
    pub organization: i64,
    /// `grain_mask = 1`.
    pub team: i64,
    /// `grain_mask = 0`.
    pub user: i64,
}

/// The pin as the LIMIT both adapters bind: `pin + 1`, so a cut is visible.
pub fn limit_for(pin: usize) -> Result<i64, StoreError> {
    i64::try_from(pin)
        .ok()
        .and_then(|pin| pin.checked_add(1))
        .ok_or_else(|| StoreError::InvalidInput(format!("pin {pin} is out of range")))
}

/// The UTC day `date` (YYYY-MM-DD) as `[start, end)` in microseconds since
/// the Unix epoch. Both adapters bind these integers, so neither dialect's
/// session time zone or date arithmetic decides which facts a day holds.
pub fn day_bounds_us(date: &str) -> Result<(i64, i64), StoreError> {
    let invalid = || StoreError::InvalidInput(format!("{date:?} is not a YYYY-MM-DD day"));
    let bytes = date.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
    {
        return Err(invalid());
    }
    let year: i64 = date[0..4].parse().map_err(|_| invalid())?;
    let month: i64 = date[5..7].parse().map_err(|_| invalid())?;
    let day: i64 = date[8..10].parse().map_err(|_| invalid())?;
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
    let month_days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return Err(invalid()),
    };
    if !(1..=month_days).contains(&day) || year < 1970 {
        return Err(invalid());
    }
    // Days from 1970-01-01 (H. Hinnant's days_from_civil).
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let start = days * 86_400_000_000;
    Ok((start, start + 86_400_000_000))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn days_are_utc_microsecond_bounds() {
        assert_eq!(day_bounds_us("1970-01-01"), Ok((0, 86_400_000_000)));
        // 2026-11-08T00:00:00Z = 1_794_096_000 s.
        assert_eq!(
            day_bounds_us("2026-11-08").map(|b| b.0),
            Ok(1_794_096_000_000_000)
        );
        assert_eq!(
            day_bounds_us("2024-02-29").map(|b| b.1 - b.0),
            Ok(86_400_000_000)
        );
        assert_eq!(
            day_bounds_us("2000-03-01").map(|b| b.0),
            Ok(951_868_800_000_000)
        );
        for bad in [
            "2025-02-29",
            "2026-13-01",
            "2026-11-31",
            "2026-1-08",
            "26-11-08",
            "2026/11/08",
            "",
        ] {
            assert!(day_bounds_us(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn a_read_at_the_pin_says_it_was_cut() {
        let row = RequestClassDailyRow::default();
        let whole = RequestClassRead::from_rows(vec![row.clone(); 2], 2);
        assert!(!whole.row_cut && whole.rows.len() == 2);
        let cut = RequestClassRead::from_rows(vec![row; 3], 2);
        assert!(cut.row_cut && cut.rows.len() == 2);
        assert_eq!(limit_for(ROW_PIN), Ok(2_001));
    }
}
