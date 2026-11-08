//! Kimi quota ingestion — the fourth shape (plan §3, phase 3).
//!
//! # Why a poller instead of a header parser
//!
//! [`crate::provider::ratelimit`]'s module doc enumerates three ingestion
//! shapes and **all three read response headers**. Kimi has none. Measured on
//! 2026-07-29, a `200` from `POST /coding/v1/messages` carries exactly:
//! `date`, `content-type`, `server: cloudflare`, `set-cookie`, `vary`,
//! `x-trace-id`, `strict-transport-security`, `cf-cache-status`, `cf-ray`.
//! No `anthropic-ratelimit-*`, no `x-ratelimit-*`, nothing.
//!
//! So quota comes from `GET {base}/usages` — the endpoint the vendor's own CLI
//! uses for `/usage` (`managedUsageUrl(baseUrl) = `${baseUrl}/usages``).
//!
//! # What makes this BETTER than what throttle infers elsewhere
//!
//! Anthropic reports utilization *fractions* and throttle has to *calibrate*
//! absolute caps from them ([`crate::state::CapEstimate`]); Codex's numbers are
//! scraped out of an SSE stream. Kimi hands over `used`, `limit`, `remaining`
//! and `resetTime` per window outright — no estimate, no calibration, no
//! inference — **and** declares its own concurrency ceiling in
//! `parallel.limit`, which the AIMD controller otherwise has to rediscover by
//! taking 429s. Per the prepaid-capacity doctrine that is money: on v0.6.8,
//! daily cooling rate and paid-overflow share correlated at r = 0.988.
//!
//! # Shape traps, all three confirmed against the live payload
//!
//! 1. **Numeric fields are JSON STRINGS** — `"limit":"100"`, not `100`. Typing
//!    them as `u64` makes serde reject the whole body, which would look exactly
//!    like an auth failure.
//! 2. **`resetTime` is RFC 3339**, and every `reset_*` throttle emits must be
//!    absolute epoch **SECONDS** — `ratelimit.rs` is explicit that milliseconds
//!    here yield hour-long or negative cooldowns.
//! 3. **The window discriminator is structural**, not positional: the 5-hour
//!    window is the `limits[]` entry with `window.duration == 300` and
//!    `timeUnit == "TIME_UNIT_MINUTE"`. Indexing `limits[0]` would silently
//!    mis-assign if the vendor ever returns them in another order or adds one.
//!
//! # Multi-subscription
//!
//! Per plan §7 there is no singleton anything here: [`stagger_offset_ms`] keys
//! off the account name so N accounts spread their polls across the interval
//! instead of stampeding `/usages` on one tick, mirroring the jitter
//! [`crate::state::StateStore::set_cooldown_staggered`] already uses for
//! cooldowns.

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::account_identity::{self, IdentityEvidence, KimiFetchOutcome};
use crate::config::Config;
use crate::credential::Credential;
use crate::provider::Provider;
use crate::proxy::{LiveCredentials, Runtime};
use crate::quota_observation::{
    KimiRawDetail, KimiRawLimit, ObservationUnit, PhysicalAccountRef, RawMeterSamples,
};
use crate::state::{RateLimitInfo, StateStore};

/// Base poll interval per account.
pub const POLL_INTERVAL: Duration = Duration::from_secs(60);
const ACTIVE_ACCOUNT_WINDOW: Duration = Duration::from_secs(5 * 60);
const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Bounded so a wedged endpoint cannot stall the loop for a whole interval.
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
/// `/usages` is a small control document. Bound both declared and streamed
/// bodies so one poller per account cannot become unbounded process memory.
const USAGE_RESPONSE_MAX_BYTES: usize = 1024 * 1024;

/// The 5-hour window's `window.duration`, in `TIME_UNIT_MINUTE` units.
const FIVE_HOUR_MINUTES: u64 = 300;

// ---------------------------------------------------------------------------
// Wire types — mirror the MEASURED payload, not an idealised one
// ---------------------------------------------------------------------------

/// `GET /coding/v1/usages`.
///
/// Every field is optional and `#[serde(default)]`: this is a vendor endpoint
/// outside our control, and a body missing one key must degrade that one window
/// to `Unknown` rather than fail the whole parse and look like an outage.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiUsage {
    pub user: KimiUser,
    /// The WEEKLY allowance. Confirmed by its reset horizon (~37 h out on a
    /// mid-period account) and by the vendor's docs, which describe a quota that
    /// "refreshes automatically every 7 days" from the subscription date.
    pub usage: Option<KimiDetail>,
    /// Windowed limits. The 5-hour rolling window lives here — matched
    /// structurally, see [`KimiUsage::five_hour`].
    pub limits: Vec<KimiLimit>,
    /// Provider-DECLARED concurrency ceiling and the live in-flight session ids.
    pub parallel: Option<KimiParallel>,
    /// Current prepaid Booster wallet. This is the vendor's present wire shape;
    /// absent means "not configured", never a synthetic zero balance.
    pub booster_wallet: Option<KimiBoosterWallet>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiUser {
    pub user_id: String,
    pub region: String,
    pub membership: KimiMembership,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct KimiMembership {
    /// e.g. `"LEVEL_STANDARD"`. Surfaced as the account's plan type.
    pub level: String,
}

/// One window's position. `limit`/`used`/`remaining` arrive as STRINGS (trap 1).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiDetail {
    pub limit: Option<String>,
    pub used: Option<String>,
    pub remaining: Option<String>,
    /// RFC 3339, UTC (trap 2).
    pub reset_time: Option<String>,
}

impl KimiDetail {
    /// `used / limit`, or `None` when either is missing, unparseable, or the
    /// limit is zero.
    ///
    /// A zero or unparseable limit yields `None` rather than `0.0` or `NaN`: an
    /// unknown window must read as Unknown, and `0.0` would render as a
    /// perfectly healthy plan with full headroom.
    pub fn utilization(&self) -> Option<f64> {
        let limit = self.limit.as_deref()?.trim().parse::<u64>().ok()?;
        let used = self.used.as_deref()?.trim().parse::<u64>().ok()?;
        if limit == 0 {
            return None;
        }
        // Clamped: the vendor could report used > limit during an overage, and a
        // utilization above 1.0 would break downstream `status_for`.
        Some((used as f64 / limit as f64).min(1.0))
    }

    /// `resetTime` as absolute epoch seconds (trap 2).
    pub fn reset_secs(&self) -> Option<u64> {
        parse_rfc3339_utc(self.reset_time.as_deref()?)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiLimit {
    pub window: KimiWindow,
    pub detail: KimiDetail,
}

/// `{"duration": 300, "timeUnit": "TIME_UNIT_MINUTE"}` — note `duration` is a
/// real JSON number here even though the quota counts beside it are strings.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiWindow {
    pub duration: u64,
    pub time_unit: String,
}

impl KimiWindow {
    /// True for the 5-hour rolling window.
    fn is_five_hour(&self) -> bool {
        self.time_unit == "TIME_UNIT_MINUTE" && self.duration == FIVE_HOUR_MINUTES
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiParallel {
    /// STRING, like the quota counts.
    pub limit: Option<String>,
    /// Live in-flight session ids — an observed-concurrency reading for free.
    pub details: Vec<String>,
}

impl KimiParallel {
    /// The declared ceiling, when parseable. Zero is retained as a real hard
    /// stop; treating it as missing would let stale/configured capacity admit
    /// requests after the provider explicitly closed the lane.
    pub fn ceiling(&self) -> Option<u32> {
        self.limit.as_deref()?.trim().parse::<u32>().ok()
    }
}

/// Normalized Booster wallet exposed to Throttle status/alerts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KimiExtraUsage {
    pub balance_cents: Option<i64>,
    pub total_cents: Option<i64>,
    pub monthly_used_cents: Option<i64>,
    pub monthly_charge_limit_cents: Option<i64>,
    pub monthly_charge_limit_enabled: Option<bool>,
    pub currency: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiBoosterWallet {
    pub balance: Option<KimiBoosterBalance>,
    pub monthly_charge_limit_enabled: bool,
    pub monthly_charge_limit: Option<KimiMoney>,
    pub monthly_used: Option<KimiMoney>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiBoosterBalance {
    #[serde(rename = "type")]
    pub balance_type: String,
    pub amount: Option<String>,
    pub amount_left: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct KimiMoney {
    pub price_in_cents: Option<String>,
    pub currency: Option<String>,
}

fn parse_nonnegative_i64(value: Option<&str>) -> Option<i64> {
    value?
        .trim()
        .parse::<i64>()
        .ok()
        .filter(|value| *value >= 0)
}

/// Kimi wallet balances are fixed-point values where 1_000_000 units equal one
/// cent. Positive sub-cent balances round up to one cent; all other positive
/// values round to the nearest cent, matching the vendor client.
fn fixed_point_to_cents(value: Option<&str>) -> Option<i64> {
    const UNITS_PER_CENT: i128 = 1_000_000;
    let raw = value?.trim().parse::<i128>().ok()?;
    if raw < 0 {
        return None;
    }
    let cents = if raw > 0 && raw < UNITS_PER_CENT {
        1
    } else {
        raw.saturating_add(UNITS_PER_CENT / 2) / UNITS_PER_CENT
    };
    i64::try_from(cents).ok()
}

impl KimiBoosterWallet {
    pub fn normalized(&self) -> Option<KimiExtraUsage> {
        let balance = self.balance.as_ref()?;
        if balance.balance_type != "BOOSTER" {
            return None;
        }
        let total_cents = fixed_point_to_cents(balance.amount.as_deref())?;
        if total_cents <= 0 {
            return None;
        }
        let balance_cents = fixed_point_to_cents(balance.amount_left.as_deref()).unwrap_or(0);
        let monthly_limit = self
            .monthly_charge_limit
            .as_ref()
            .and_then(|money| parse_nonnegative_i64(money.price_in_cents.as_deref()));
        let monthly_used = self
            .monthly_used
            .as_ref()
            .and_then(|money| parse_nonnegative_i64(money.price_in_cents.as_deref()));
        let currency = self
            .monthly_charge_limit
            .as_ref()
            .and_then(|money| money.currency.as_deref())
            .filter(|value| !value.is_empty())
            .or_else(|| {
                self.monthly_used
                    .as_ref()
                    .and_then(|money| money.currency.as_deref())
                    .filter(|value| !value.is_empty())
            })
            .unwrap_or("USD")
            .to_owned();
        Some(KimiExtraUsage {
            balance_cents: Some(balance_cents),
            total_cents: Some(total_cents),
            monthly_used_cents: Some(monthly_used.unwrap_or(0)),
            monthly_charge_limit_cents: Some(monthly_limit.unwrap_or(0)),
            monthly_charge_limit_enabled: Some(self.monthly_charge_limit_enabled),
            currency: Some(currency),
        })
    }
}

impl KimiUsage {
    /// The 5-hour window, matched STRUCTURALLY rather than by position.
    pub fn five_hour(&self) -> Option<&KimiDetail> {
        self.limits
            .iter()
            .find(|l| l.window.is_five_hour())
            .map(|l| &l.detail)
    }

    /// The weekly window.
    pub fn weekly(&self) -> Option<&KimiDetail> {
        self.usage.as_ref()
    }

    pub fn booster(&self) -> Option<KimiExtraUsage> {
        self.booster_wallet
            .as_ref()
            .and_then(KimiBoosterWallet::normalized)
    }
}

// ---------------------------------------------------------------------------
// Mapping into throttle's existing quota model
// ---------------------------------------------------------------------------

/// Coarse status from a utilization fraction, matching
/// `ratelimit.rs::status_for` so Kimi and Anthropic windows are read the same
/// way downstream.
fn status_for(util: f64) -> String {
    if util >= 1.0 {
        "exhausted".to_owned()
    } else {
        "allowed".to_owned()
    }
}

/// The SEC-01 raw Kimi sample (D1, DEF-1611): every count exactly as the
/// provider's string, the membership level, the weekly position and EVERY
/// `limits[]` entry — not only the 300-minute one the record keeps — plus the
/// `parallel.limit` text. Nothing here is parsed into a number, so an
/// over-limit `used` or a window that is neither 5h nor weekly survives
/// capture untouched. Parallel evidence is read from here, never from the
/// poller's carried-forward `parallel_limit`.
fn kimi_raw(payload: &KimiUsage) -> RawMeterSamples {
    let detail = |detail: &KimiDetail| KimiRawDetail {
        limit: detail.limit.clone(),
        used: detail.used.clone(),
        remaining: detail.remaining.clone(),
        reset_time: detail.reset_time.clone(),
    };
    RawMeterSamples::Kimi {
        level: Some(payload.user.membership.level.clone()).filter(|level| !level.is_empty()),
        weekly: payload.usage.as_ref().map(detail),
        limits: payload
            .limits
            .iter()
            .map(|limit| KimiRawLimit {
                duration: limit.window.duration,
                time_unit: limit.window.time_unit.clone(),
                detail: detail(&limit.detail),
            })
            .collect(),
        parallel_limit_text: payload
            .parallel
            .as_ref()
            .and_then(|parallel| parallel.limit.clone()),
    }
}

/// An omitted `parallel` object is no new concurrency authority: keep the
/// last provider declaration so the running limiter and restart state agree;
/// a parseable zero or positive value replaces it immediately. The raw sample
/// on `info` is untouched — it still says the provider omitted `parallel`.
fn carry_forward_parallel_limit(info: &mut RateLimitInfo, previous: Option<&RateLimitInfo>) {
    if info.parallel_limit.is_none() {
        info.parallel_limit = previous.and_then(|previous| previous.parallel_limit);
    }
}

/// Map a polled payload onto the SAME [`RateLimitInfo`] the header path writes.
///
/// Deliberately the same struct rather than a Kimi-specific one: routing,
/// `is_exhausted`, the monitor snapshot and `plan_health::derive` all read
/// `RateLimitInfo`, so reusing it means Kimi needs no changes in any of them.
///
/// `representative_claim` names whichever window is closer to spent, mirroring
/// the header path's meaning of the field.
pub fn to_rate_limit_info(payload: &KimiUsage, now_ms: u64) -> RateLimitInfo {
    let five = payload.five_hour();
    let week = payload.weekly();

    let utilization_5h = five.and_then(KimiDetail::utilization);
    let utilization_7d = week.and_then(KimiDetail::utilization);
    let booster = payload.booster();

    let representative_claim = match (utilization_5h, utilization_7d) {
        (Some(a), Some(b)) => Some(if b >= a { "seven_day" } else { "five_hour" }.to_owned()),
        (Some(_), None) => Some("five_hour".to_owned()),
        (None, Some(_)) => Some("seven_day".to_owned()),
        (None, None) => None,
    };

    RateLimitInfo {
        utilization_5h,
        reset_5h: five.and_then(KimiDetail::reset_secs),
        status_5h: utilization_5h.map(status_for),
        utilization_7d,
        reset_7d: week.and_then(KimiDetail::reset_secs),
        status_7d: utilization_7d.map(status_for),
        // Kimi's Extra Usage is a prepaid balance, NOT the allowed/rejected
        // overage flag Anthropic reports. Leaving these `None` is deliberate:
        // `overage_exhausted_reset` in proxy.rs only acts when the provider
        // explicitly says overage is disabled, and inventing a value here would
        // make it bench Kimi accounts on evidence Kimi never sent.
        overage_status: None,
        overage_disabled_reason: None,
        reset_7d_oi: None,
        utilization_7d_oi: None,
        status_7d_oi: None,
        representative_claim,
        parallel_limit: payload.parallel.as_ref().and_then(KimiParallel::ceiling),
        parallel_in_flight: payload
            .parallel
            .as_ref()
            .and_then(|parallel| u32::try_from(parallel.details.len()).ok()),
        booster_balance_cents: booster.as_ref().and_then(|wallet| wallet.balance_cents),
        booster_total_cents: booster.as_ref().and_then(|wallet| wallet.total_cents),
        booster_monthly_used_cents: booster
            .as_ref()
            .and_then(|wallet| wallet.monthly_used_cents),
        booster_monthly_limit_cents: booster
            .as_ref()
            .and_then(|wallet| wallet.monthly_charge_limit_cents),
        booster_monthly_limit_enabled: booster
            .as_ref()
            .and_then(|wallet| wallet.monthly_charge_limit_enabled),
        booster_currency: booster.and_then(|wallet| wallet.currency),
        codex_limit_signal: None,
        // Stamped by the store on ingest (update_rate_limits_at_inner owns the
        // per-window freshness stamps; producers never pre-stamp).
        window_5h_updated_ms: None,
        window_7d_updated_ms: None,
        // Only Codex records a declared window duration and label.
        window_secs_5h: None,
        window_label_5h: None,
        window_secs_7d: None,
        window_label_7d: None,
        updated_ms: now_ms,
        // SEC-01: the provider's own strings and every window, consumed only
        // at the store's capture point.
        raw: Some(kimi_raw(payload)),
        // SEC-01 (review fixes, round 5): a slot whose `used` count the
        // provider SENT but that yields no fraction (an unparseable count, or
        // a missing, zero or unparseable limit) is a reading with no number,
        // never an omission; its strings ride `raw`. Only the capture reads
        // the mark: the record above holds no utilization (or derived status)
        // for that slot, exactly as before.
        unreadable_utilization: crate::quota_observation::UnreadableUtilization {
            five_hour: five.is_some_and(|detail| detail.used.is_some() && utilization_5h.is_none()),
            seven_day: week.is_some_and(|detail| detail.used.is_some() && utilization_7d.is_none()),
        },
    }
}

// ---------------------------------------------------------------------------
// RFC 3339 → epoch seconds
// ---------------------------------------------------------------------------

/// Parse the fixed `YYYY-MM-DDTHH:MM:SSZ` form Kimi emits into epoch seconds.
///
/// Hand-rolled rather than pulling a date crate: the workspace has no `chrono`
/// or `time` dependency, and `state.rs` already does civil-date maths with
/// Hinnant's algorithms — this is the inverse of its `epoch_to_ymd`, in the same
/// style.
///
/// Accepts a fractional-seconds part and either `Z` or a `±HH:MM` offset, since
/// the vendor is free to start emitting either. Returns `None` on anything it
/// cannot read, which degrades one window to Unknown instead of guessing.
pub fn parse_rfc3339_utc(s: &str) -> Option<u64> {
    let s = s.trim();
    let bytes = s.as_bytes();
    if bytes.len() < 20
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    for range in [0..4, 5..7, 8..10, 11..13, 14..16, 17..19] {
        if !bytes.get(range)?.iter().all(u8::is_ascii_digit) {
            return None;
        }
    }
    let year: i64 = s[0..4].parse().ok()?;
    let month: i64 = s[5..7].parse().ok()?;
    let day: i64 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let minute: i64 = s[14..16].parse().ok()?;
    let second: i64 = s[17..19].parse().ok()?;
    if !(1..=12).contains(&month) {
        return None;
    }
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap_year => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if !(1..=days_in_month).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    // A zone is mandatory in RFC 3339. Permit a non-empty decimal fraction
    // before it, but reject every other suffix instead of silently truncating.
    let mut zone_at = 19;
    if bytes[zone_at] == b'.' {
        zone_at += 1;
        let fraction_start = zone_at;
        while bytes.get(zone_at).is_some_and(u8::is_ascii_digit) {
            zone_at += 1;
        }
        if zone_at == fraction_start {
            return None;
        }
    }
    let zone = s.get(zone_at..)?;
    let offset_secs: i64 = match zone.as_bytes() {
        [b'Z'] | [b'z'] => 0,
        [sign @ (b'+' | b'-'), oh1, oh2, b':', om1, om2]
            if oh1.is_ascii_digit()
                && oh2.is_ascii_digit()
                && om1.is_ascii_digit()
                && om2.is_ascii_digit() =>
        {
            let oh: i64 = zone[1..3].parse().ok()?;
            let om: i64 = zone[4..6].parse().ok()?;
            if oh > 23 || om > 59 {
                return None;
            }
            let magnitude = oh * 3_600 + om * 60;
            if *sign == b'+' {
                -magnitude
            } else {
                magnitude
            }
        }
        _ => return None,
    };

    let days = days_from_civil(year, month, day);
    let secs = days * 86_400 + hour * 3_600 + minute * 60 + second + offset_secs;
    u64::try_from(secs).ok()
}

/// Hinnant's `days_from_civil` — the inverse of `state::epoch_to_ymd`'s
/// `civil_from_days`. Days since 1970-01-01.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

// ---------------------------------------------------------------------------
// Fetch + poll loop
// ---------------------------------------------------------------------------

/// The usage URL for a provider upstream. Mirrors the vendor's
/// `managedUsageUrl`: `{base}/usages`.
///
/// The matrix stores Kimi's upstream WITHOUT `/v1` (the Anthropic passthrough
/// bridge appends the client's own `/v1/messages`), so the version segment is
/// added back here.
pub fn usage_url(upstream: &str) -> String {
    format!("{}/v1/usages", upstream.trim_end_matches('/'))
}

/// Deterministic per-account offset within the poll interval, so N accounts do
/// not stampede `/usages` on the same tick.
///
/// Deterministic rather than random so an account keeps its slot across
/// restarts instead of re-rolling into a collision.
pub fn stagger_offset_ms(account: &str, interval: Duration) -> u64 {
    // FNV-1a: stable across processes and architectures, unlike DefaultHasher,
    // whose output is explicitly not guaranteed between Rust versions.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in account.as_bytes() {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let span = interval.as_millis().max(1) as u64;
    hash % span
}

/// Fetch one account's raw `/usages` bytes, constructing the typed
/// [`KimiFetchOutcome`] failure at each real failure site (DEF-588): non-2xx,
/// declared/streamed oversize, and transport failure each classify as
/// themselves instead of collapsing into one untyped `None`. A successful
/// 200 returns the raw bytes unparsed, because identity classification
/// inspects the body itself — with `#[serde(default)]` on [`KimiUsage`], an
/// error envelope and a healthy body both "parse successfully".
async fn fetch_usage(
    client: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<Vec<u8>, KimiFetchOutcome<'static>> {
    let mut response = match client
        .get(url)
        .bearer_auth(token)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            warn!(error = %error, %url, "kimi: /usages transport failure");
            return Err(KimiFetchOutcome::Transport);
        }
    };
    if !response.status().is_success() {
        warn!(status = response.status().as_u16(), %url, "kimi: /usages rejected");
        return Err(KimiFetchOutcome::HttpError {
            status: response.status().as_u16(),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > USAGE_RESPONSE_MAX_BYTES as u64)
    {
        warn!(%url, "kimi: /usages response exceeded the declared body limit");
        return Err(KimiFetchOutcome::Oversize);
    }
    let mut body = Vec::with_capacity(
        response
            .content_length()
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(0)
            .min(USAGE_RESPONSE_MAX_BYTES),
    );
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let Some(next_len) = body.len().checked_add(chunk.len()) else {
                    return Err(KimiFetchOutcome::Oversize);
                };
                if next_len > USAGE_RESPONSE_MAX_BYTES {
                    warn!(%url, "kimi: /usages response exceeded the streamed body limit");
                    return Err(KimiFetchOutcome::Oversize);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) => {
                warn!(error = %error, %url, "kimi: /usages body read failed");
                return Err(KimiFetchOutcome::Transport);
            }
        }
    }
    Ok(body)
}

/// DEF-588/DEF-589 freshness horizon for the provider-asserted Kimi
/// identity: twice the idle poll cadence, so an account polled at
/// [`IDLE_POLL_INTERVAL`] stays `observed` while a poller that misses two
/// idle ticks honestly renders `stale`.
pub(crate) const IDENTITY_FRESHNESS_HORIZON_MS: u64 = 2 * IDLE_POLL_INTERVAL.as_millis() as u64;

/// DEF-588 publication seam, called by the poll loop at the fetch site: the
/// typed fetch outcome classifies through the landed
/// [`account_identity::kimi_identity_evidence`] contract (an all-default 200
/// is `semantic_failure`, never fresh evidence; a typed fetch failure is
/// `access_failed` and retains the last-known key), and the typed evidence
/// is stored for `/status` rendering (DEF-589). Returns the evidence so the
/// caller can gate meter publication.
pub(crate) fn record_identity_evidence(
    state: &StateStore,
    account: &str,
    outcome: KimiFetchOutcome<'_>,
    now_ms: u64,
) -> IdentityEvidence {
    let last_known = state
        .kimi_identity_evidence(account)
        .and_then(|evidence| evidence.joinable_key().cloned());
    let evidence = account_identity::kimi_identity_evidence(
        outcome,
        now_ms,
        now_ms,
        IDENTITY_FRESHNESS_HORIZON_MS,
        last_known,
    );
    state.set_kimi_identity_evidence(account, evidence.clone());
    evidence
}

/// Publish one fresh `/usages` reading for `account` (request-denominated,
/// never fed to the token-cap calibrator), carrying the poll's identity as
/// the SEC-01 physical-account reference (PRD §6) where it has one.
///
/// Only a FRESH provider assertion is a reference: `IdentityEvidence::Observed`
/// (the `user.userId` of this very body, authority rank) rides on the capture
/// through `StateStore::update_physical_rate_limits`. Every other state —
/// `meter_only` (no id), `provider_omitted`, or a retained last-known key —
/// publishes UNRESOLVED through `update_request_rate_limits`: an aged or
/// absent identity is never re-asserted as this reading's physical account.
/// Both paths store the same record through the same
/// `update_rate_limits_at_inner` request-unit path.
pub(crate) fn publish_request_meters(
    state: &StateStore,
    account: &str,
    info: RateLimitInfo,
    evidence: &IdentityEvidence,
) {
    match evidence {
        IdentityEvidence::Observed { key, .. } => state.update_physical_rate_limits(
            PhysicalAccountRef::single(key.clone(), account),
            info,
            ObservationUnit::Requests,
        ),
        _ => state.update_request_rate_limits(account, info),
    }
}

/// DEF-588 meter gate: only a 200 body whose identity classification is NOT
/// a semantic failure may publish fresh usage meters. `meter_only` and
/// `provider_omitted` bodies still carry real meters and keep publishing; an
/// error envelope — which `#[serde(default)]` would happily parse to an
/// all-default payload — never publishes as fresh evidence.
pub(crate) fn fresh_usage_payload(
    fetched: &Result<Vec<u8>, KimiFetchOutcome<'static>>,
    evidence: &IdentityEvidence,
) -> Option<KimiUsage> {
    match fetched {
        Ok(body) if !matches!(evidence, IdentityEvidence::SemanticFailure) => {
            serde_json::from_slice(body).ok()
        }
        _ => None,
    }
}

/// The managed `/usages` bearer is OAuth-only.
///
/// Kimi Code's first-party usage path obtains this token from its OAuth
/// refresh authority. Static keys are supported for managed model requests,
/// but neither that path nor the Open Platform key contract establishes them
/// as `/usages` authority. Absence therefore stays Unknown instead of probing
/// an endpoint with an unsupported credential shape.
fn oauth_usage_bearer(credential: &Credential) -> Option<&str> {
    credential
        .as_oauth()
        .map(|oauth| oauth.access_token.as_str())
}

/// Publication guard for an in-flight managed-usage request. Credential
/// rotation or operator replacement can finish while `/usages` is in flight;
/// only the same OAuth credential kind and bearer generation that authorized
/// the request may publish its result. In particular, an OAuth-to-static
/// replacement retaining the same bearer string must still retire OAuth-only
/// window/concurrency authority.
fn is_current_oauth_usage_generation(credential: &Credential, observed_bearer: &str) -> bool {
    matches!(
        credential,
        Credential::Oauth(oauth) if oauth.access_token == observed_bearer
    )
}

fn account_recently_active(state: &StateStore, account: &str, now_ms: u64) -> bool {
    let active_after =
        now_ms.saturating_sub(u64::try_from(ACTIVE_ACCOUNT_WINDOW.as_millis()).unwrap_or(u64::MAX));
    state
        .recent_requests_snapshot()
        .iter()
        .any(|request| request.account == account && request.ts_ms >= active_after)
}

fn wallet_alert(previous: Option<&RateLimitInfo>, current: &RateLimitInfo) -> Option<&'static str> {
    let empty = current.booster_total_cents.is_some_and(|total| total > 0)
        && current.booster_balance_cents == Some(0);
    let was_empty = previous.is_some_and(|prior| {
        prior.booster_total_cents.is_some_and(|total| total > 0)
            && prior.booster_balance_cents == Some(0)
    });
    if empty && !was_empty {
        return Some("booster_empty");
    }

    let capped = current.booster_monthly_limit_enabled == Some(true)
        && current
            .booster_monthly_limit_cents
            .is_some_and(|limit| limit > 0)
        && current
            .booster_monthly_used_cents
            .zip(current.booster_monthly_limit_cents)
            .is_some_and(|(used, limit)| used >= limit);
    let was_capped = previous.is_some_and(|prior| {
        prior.booster_monthly_limit_enabled == Some(true)
            && prior
                .booster_monthly_used_cents
                .zip(prior.booster_monthly_limit_cents)
                .is_some_and(|(used, limit)| limit > 0 && used >= limit)
    });
    (capped && !was_capped).then_some("monthly_limit_reached")
}

/// Per-account `/usages` poller for every configured Kimi account.
///
/// Never on the request path: one extra round-trip per forward is not
/// acceptable, and it is not needed — the windows move slowly relative to
/// [`POLL_INTERVAL`].
pub async fn kimi_usage_poller(
    config: Arc<Config>,
    state: StateStore,
    live_creds: LiveCredentials,
    runtime: Arc<Runtime>,
    shutdown: CancellationToken,
) {
    if shutdown.is_cancelled() {
        return;
    }
    let accounts: Vec<String> = config
        .accounts
        .iter()
        .filter(|a| a.provider == Provider::Kimi)
        .map(|a| a.name.clone())
        .collect();
    if accounts.is_empty() {
        return;
    }
    debug!(
        count = accounts.len(),
        "kimi: starting per-account /usages pollers"
    );

    let client = match reqwest::Client::builder().timeout(HTTP_TIMEOUT).build() {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "kimi: cannot build usage client — quota will stay Unknown");
            return;
        }
    };
    let pool_resources = runtime.pool(&config, "kimi");

    let pollers = accounts.into_iter().map(|name| {
        let (client, state, config, live_creds, pool_resources) = (
            client.clone(),
            state.clone(),
            config.clone(),
            live_creds.clone(),
            pool_resources.clone(),
        );
        let shutdown = shutdown.clone();
        async move {
            let wake = pool_resources.usage_wake(&name);
            // Spread the first poll; every subsequent tick inherits the offset.
            // A definitive 429 may interrupt this bootstrap wait so stale or
            // missing provider authority is corrected immediately.
            let initial_delay = Duration::from_millis(stagger_offset_ms(&name, POLL_INTERVAL));
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                _ = wake.notified() => {},
                _ = tokio::time::sleep(initial_delay) => {},
            }
            let mut ticker = tokio::time::interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut last_polled = None::<tokio::time::Instant>;
            loop {
                let forced = tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    _ = wake.notified() => true,
                    _ = ticker.tick() => false,
                };
                if !forced
                    && last_polled.is_some_and(|last| last.elapsed() < IDLE_POLL_INTERVAL)
                    && !account_recently_active(&state, &name, crate::state::now_ms_pub())
                {
                    continue;
                }
                let Some(account) = config.accounts.iter().find(|a| a.name == name) else {
                    return;
                };
                // One read of the live credential yields the OAuth bearer.
                // Static keys deliberately skip the managed usage endpoint:
                // their provider-window/concurrency evidence stays Unknown
                // until an independently supported authority exists.
                let cred = {
                    let map = live_creds.read().await;
                    map.get(&name).cloned()
                };
                let Some(cred) = cred else {
                    if state.clear_rate_limits(&name) {
                        crate::proxy::observe_plan_health_transition(&state, &name);
                    }
                    pool_resources.clear_account_concurrency_ceiling(&name);
                    continue;
                };
                let Some(token) = oauth_usage_bearer(&cred).map(str::to_owned) else {
                    if state.clear_rate_limits(&name) {
                        crate::proxy::observe_plan_health_transition(&state, &name);
                    }
                    pool_resources.clear_account_concurrency_ceiling(&name);
                    continue;
                };
                let upstream = account
                    .upstream_url
                    .clone()
                    .unwrap_or_else(|| account.provider.default_upstream_url().to_owned());
                // Idle cadence is based on attempts, not only successes. A
                // failed or oversized response must not collapse an otherwise
                // idle account back to one upstream request per minute.
                last_polled = Some(tokio::time::Instant::now());
                let fetched = fetch_usage(&client, &usage_url(&upstream), &token).await;
                // A reload cancellation or credential replacement may win
                // while the provider response is in flight. The retired
                // actor/generation must not republish stale OAuth-only
                // evidence after the successor cleared it.
                if shutdown.is_cancelled() {
                    return;
                }
                let current = {
                    let map = live_creds.read().await;
                    map.get(&name).cloned()
                };
                if !current
                    .as_ref()
                    .is_some_and(|credential| is_current_oauth_usage_generation(credential, &token))
                {
                    if current
                        .as_ref()
                        .is_none_or(|credential| credential.as_oauth().is_none())
                    {
                        if state.clear_rate_limits(&name) {
                            crate::proxy::observe_plan_health_transition(&state, &name);
                        }
                        pool_resources.clear_account_concurrency_ceiling(&name);
                    }
                    continue;
                }
                // DEF-588: construct the typed fetch outcome AT the fetch
                // site and classify it through the landed identity contract;
                // a semantic-200 or typed fetch failure classifies as its
                // typed state — never as fresh evidence — and the typed
                // evidence is stored for `/status` (DEF-589).
                let outcome = match &fetched {
                    Ok(body) => KimiFetchOutcome::Http200 {
                        body: body.as_slice(),
                    },
                    Err(failure) => *failure,
                };
                let evidence =
                    record_identity_evidence(&state, &name, outcome, crate::state::now_ms_pub());
                let Some(payload) = fresh_usage_payload(&fetched, &evidence) else {
                    if matches!(evidence, IdentityEvidence::SemanticFailure) {
                        warn!(
                            account = %name,
                            "kimi: /usages HTTP 200 carried an error-envelope shape — typed semantic_failure, never fresh evidence"
                        );
                    }
                    continue;
                };
                {
                    let mut info = to_rate_limit_info(&payload, crate::state::now_ms_pub());
                    let prior = state.rate_limit_snapshot();
                    carry_forward_parallel_limit(&mut info, prior.get(&name));
                    if let Some(limit) = info.parallel_limit {
                        pool_resources.set_account_concurrency_ceiling(&name, limit);
                    }
                    debug!(
                        account = %name,
                        util_5h = ?info.utilization_5h,
                        util_7d = ?info.utilization_7d,
                        parallel = ?payload.parallel.as_ref().and_then(KimiParallel::ceiling),
                        "kimi: polled /usages"
                    );
                    if !state.get_alerts_muted() {
                        match wallet_alert(prior.get(&name), &info) {
                            Some("booster_empty") => crate::notify::notify(
                                "throttle: Kimi Booster Empty",
                                &format!("Account '{name}' has no prepaid Booster balance remaining."),
                                "Ping",
                            ),
                            Some("monthly_limit_reached") => crate::notify::notify(
                                "throttle: Kimi Monthly Limit Reached",
                                &format!("Account '{name}' reached its configured Kimi Booster monthly limit."),
                                "Ping",
                            ),
                            _ => {}
                        }
                    }
                    // Kimi's window denominator is REQUESTS. Persist the exact
                    // provider figures without feeding them into the
                    // token-denominated cap calibrator; a fresh provider
                    // identity rides on the SEC-01 capture.
                    publish_request_meters(&state, &name, info, &evidence);
                    crate::proxy::observe_plan_health_transition(&state, &name);
                }
            }
        }
    });
    futures_util::future::join_all(pollers).await;
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// SEC-01 (PRD §6): the poll's FRESH provider identity rides on the
    /// capture as an authority-rank physical reference; a body with no
    /// identity (`meter_only`) or a retained last-known key publishes
    /// unresolved — and every path stores the same request-denominated
    /// record.
    ///
    /// SABOTAGE ARM: publish every state through `update_request_rate_limits`
    /// (drop the `Observed` arm) and the fresh-identity leg reds (`None`);
    /// pass `joinable_key()` instead and the retained-key leg reds.
    #[test]
    fn a_fresh_kimi_identity_is_the_observation_physical_reference() {
        use crate::account_identity::{KeyRank, PhysicalAccountKey};
        let store = StateStore::new_empty();
        let sink = Arc::new(crate::quota_observation::RecordingSink::default());
        assert!(store.attach_quota_observation_sink(sink.clone()));
        let key = PhysicalAccountKey::kimi_user_id("kimi-user-1").expect("an id");
        // Every record `to_rate_limit_info` returns carries its raw sample.
        let reading = || RateLimitInfo {
            utilization_5h: Some(0.25),
            raw: Some(RawMeterSamples::Kimi {
                level: None,
                weekly: None,
                limits: Vec::new(),
                parallel_limit_text: None,
            }),
            ..Default::default()
        };
        publish_request_meters(
            &store,
            "kimi/main",
            reading(),
            &IdentityEvidence::Observed {
                key: key.clone(),
                observed_at_ms: 1_785_300_000_000,
            },
        );
        publish_request_meters(&store, "kimi/main", reading(), &IdentityEvidence::MeterOnly);
        publish_request_meters(
            &store,
            "kimi/main",
            reading(),
            &IdentityEvidence::AccessFailed {
                last_known: Some(key.clone()),
            },
        );

        let observations = sink.observations();
        assert_eq!(observations.len(), 3, "one observation per poll");
        let fresh = observations[0]
            .physical_account
            .as_ref()
            .expect("a fresh provider identity is the reading's reference");
        assert_eq!(fresh.key, key);
        assert_eq!(fresh.aliases, ["kimi/main"]);
        assert_eq!(fresh.confidence(), KeyRank::Authority);
        assert_eq!(
            observations[1].physical_account, None,
            "a body without an identity is unresolved"
        );
        assert_eq!(
            observations[2].physical_account, None,
            "a retained last-known key is never re-asserted as this reading's"
        );
        for observation in &observations {
            assert_eq!(
                observation.unit,
                crate::quota_observation::ObservationUnit::Requests
            );
            assert_eq!(
                observation.provider,
                crate::quota_observation::ObservationProvider::Kimi
            );
            assert_eq!(observation.account, "kimi/main");
        }
        assert_eq!(
            store.rate_limit_snapshot()["kimi/main"].utilization_5h,
            Some(0.25)
        );
    }
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // ------------------------------------------- SEC-01 raw evidence ----

    const OVERFULL_NONSTANDARD_PAYLOAD: &str = include_str!(
        "../../tests/fixtures/provider/kimi/reconstructed-overfull-nonstandard-limit.body.json"
    );

    /// `(limits, parallel_limit_text)` of a Kimi raw sample.
    fn kimi_raw_windows(raw: &RawMeterSamples) -> (Vec<KimiRawLimit>, Option<String>) {
        match raw {
            RawMeterSamples::Kimi {
                limits,
                parallel_limit_text,
                ..
            } => (limits.clone(), parallel_limit_text.clone()),
            other => panic!("expected a Kimi raw sample, got {other:?}"),
        }
    }

    /// Q01 (Kimi): every string count, the level and EVERY `limits[]` entry
    /// survive capture — an over-limit `used` and a non-300-minute window
    /// included — while the record clamps and matches structurally as before.
    /// Parallel evidence is read from raw: when the provider omits `parallel`
    /// the stored `parallel_limit` is the poller's carried-forward value, and
    /// the observation still says the provider sent none.
    #[test]
    fn q01_kimi_raw_keeps_strings_level_and_every_limit_window() {
        let payload: KimiUsage =
            serde_json::from_str(OVERFULL_NONSTANDARD_PAYLOAD).expect("fixture parses");
        let info = to_rate_limit_info(&payload, 1_785_300_000_000);
        // Normalization unchanged: used > limit clamps, the 300-minute window
        // is matched structurally past the 1-minute entry.
        assert_eq!(info.utilization_7d, Some(1.0));
        assert_eq!(info.status_7d.as_deref(), Some("exhausted"));
        assert_eq!(info.utilization_5h, Some(0.01));

        let Some(RawMeterSamples::Kimi {
            level,
            weekly,
            limits,
            parallel_limit_text: parallel,
        }) = info.raw.clone()
        else {
            panic!("expected a Kimi raw sample, got {:?}", info.raw);
        };
        assert_eq!(level.as_deref(), Some("LEVEL_STANDARD"));
        assert_eq!(
            weekly,
            Some(KimiRawDetail {
                limit: Some("100".to_owned()),
                used: Some("150".to_owned()),
                remaining: Some("0".to_owned()),
                reset_time: Some("2026-07-30T19:39:04Z".to_owned()),
            }),
            "the over-limit weekly counts survive as the provider's strings"
        );
        assert_eq!(
            limits.len(),
            2,
            "every limits[] entry, not only 300 minutes"
        );
        assert_eq!(limits[0].duration, 1);
        assert_eq!(limits[0].time_unit, "TIME_UNIT_MINUTE");
        assert_eq!(limits[0].detail.limit.as_deref(), Some("10"));
        assert_eq!(limits[0].detail.used.as_deref(), Some("12"));
        assert_eq!(limits[1].duration, 300);
        assert_eq!(limits[1].detail.used.as_deref(), Some("1"));
        assert_eq!(parallel.as_deref(), Some("30"));

        // Through the store: the observation carries the raw sample and the
        // stored record never does.
        let store = crate::state::StateStore::new_empty();
        let sink = std::sync::Arc::new(crate::quota_observation::RecordingSink::default());
        assert!(store.attach_quota_observation_sink(sink.clone()));
        store.update_request_rate_limits("kimi/main", info);

        // A later poll that omits `parallel`: the poller's carry-forward keeps
        // the stored limit; the raw sample still says nothing was sent.
        let omitted: KimiUsage =
            serde_json::from_str(r#"{ "usage": { "limit": "100", "used": "40" } }"#)
                .expect("parse");
        let mut next = to_rate_limit_info(&omitted, 1_785_300_060_000);
        assert_eq!(next.parallel_limit, None);
        let prior = store.rate_limit_snapshot();
        carry_forward_parallel_limit(&mut next, prior.get("kimi/main"));
        assert_eq!(
            next.parallel_limit,
            Some(30),
            "carried forward for the limiter"
        );
        store.update_request_rate_limits("kimi/main", next);

        let stored = store.rate_limit_snapshot()["kimi/main"].clone();
        assert_eq!(stored.parallel_limit, Some(30));
        assert!(stored.raw.is_none());
        let observations = sink.observations();
        assert_eq!(observations.len(), 2);
        assert_eq!(
            observations[0].unit,
            crate::quota_observation::ObservationUnit::Requests
        );
        let (first_limits, first_parallel) = kimi_raw_windows(&observations[0].raw);
        assert_eq!(first_limits.len(), 2);
        assert_eq!(first_parallel.as_deref(), Some("30"));
        let (later_limits, later_parallel) = kimi_raw_windows(&observations[1].raw);
        assert_eq!(
            later_parallel, None,
            "parallel evidence comes from raw, never the carried-forward limit"
        );
        assert!(later_limits.is_empty());
    }

    /// Review fixes, round 5 (Kimi): a `used` count the provider SENT that
    /// yields no fraction is captured as a reading with no number — never as
    /// an omission beside the raw sample that carries its strings — and the
    /// slot's status is the provider's word: Kimi sends none, so the derived
    /// `allowed` the store keeps for enforcement never rides the capture.
    ///
    /// SABOTAGE ARM: drop the mark (`five_hour: false`) in
    /// `to_rate_limit_info` and the 5h leg reds (`left: Omitted`).
    #[test]
    fn an_unreadable_kimi_count_is_a_reading_and_its_status_is_never_derived() {
        use crate::quota_observation::{SlotEvidence, UnreadableUtilization};
        let payload: KimiUsage = serde_json::from_str(
            r#"{
                "usage": { "limit": "100", "used": "40" },
                "limits": [
                    {
                        "window": { "duration": 300, "timeUnit": "TIME_UNIT_MINUTE" },
                        "detail": { "limit": "10", "used": "n/a" }
                    }
                ]
            }"#,
        )
        .expect("parse");
        let info = to_rate_limit_info(&payload, 1_785_300_000_000);
        assert_eq!(info.utilization_5h, None, "no fraction for enforcement");
        assert_eq!(info.status_5h, None);
        assert_eq!(info.utilization_7d, Some(0.4));
        assert_eq!(info.status_7d.as_deref(), Some("allowed"));
        assert_eq!(
            info.unreadable_utilization,
            UnreadableUtilization {
                five_hour: true,
                seven_day: false,
            }
        );

        let store = crate::state::StateStore::new_empty();
        let sink = std::sync::Arc::new(crate::quota_observation::RecordingSink::default());
        assert!(store.attach_quota_observation_sink(sink.clone()));
        store.update_request_rate_limits("kimi/main", info);
        let observations = sink.observations();
        assert_eq!(observations.len(), 1);
        assert_eq!(
            observations[0].five_hour,
            SlotEvidence::Reported {
                utilization: None,
                normalized_reset: None,
                provider_status: None,
            },
            "a sent count with no fraction is a reading, never an omission"
        );
        assert_eq!(
            observations[0].seven_day,
            SlotEvidence::Reported {
                utilization: Some(0.4),
                normalized_reset: None,
                provider_status: None,
            },
            "Kimi sends no status: the derived word is enforcement's alone"
        );
        let (limits, _) = kimi_raw_windows(&observations[0].raw);
        assert_eq!(limits[0].detail.used.as_deref(), Some("n/a"));
        let stored = store.rate_limit_snapshot()["kimi/main"].clone();
        assert_eq!(stored.utilization_5h, None);
        assert_eq!(stored.status_7d.as_deref(), Some("allowed"));

        // A slot the provider sent no count for is no reading at all.
        let silent: KimiUsage =
            serde_json::from_str(r#"{ "usage": { "limit": "100", "used": "40" } }"#)
                .expect("parse");
        assert_eq!(
            to_rate_limit_info(&silent, 1).unreadable_utilization,
            UnreadableUtilization::default()
        );
    }

    /// The EXACT body returned by `GET https://api.kimi.com/coding/v1/usages`
    /// for the operator's account on 2026-07-29, captured verbatim — now
    /// living in the provenance-carrying provider corpus
    /// (`tests/fixtures/provider/kimi/usages-2026-07-29.json` envelope; the
    /// sidecar below is the byte-identical body).
    ///
    /// Verbatim on purpose: an idealised fixture with number-typed quota fields
    /// would pass while the real parser rejected every live response — this
    /// repo's top defect class ("fixtures more capable than reality"), and an
    /// external-vendor integration is where it bites hardest.
    const LIVE_PAYLOAD: &str =
        include_str!("../../tests/fixtures/provider/kimi/usages-2026-07-29.body.json");

    fn live() -> KimiUsage {
        serde_json::from_str(LIVE_PAYLOAD).expect("the real payload must parse")
    }

    #[test]
    fn the_real_payload_parses_with_string_typed_quota_fields() {
        let u = live();
        assert_eq!(u.user.membership.level, "LEVEL_STANDARD");
        assert_eq!(u.user.region, "REGION_OVERSEA");
        assert_eq!(u.limits.len(), 1);
        assert_eq!(
            u.parallel.as_ref().and_then(KimiParallel::ceiling),
            Some(30)
        );
        assert_eq!(u.parallel.as_ref().map(|p| p.details.len()), Some(2));
        assert!(
            u.booster().is_none(),
            "absent boosterWallet must be None, never a zero balance"
        );
    }

    /// 0.3.2-A sabotage arm (in-memory): retyping a string-typed quota field
    /// to a number must make the REAL serde types reject the payload — the
    /// exact "fixture more capable than reality" direction.
    #[test]
    fn sabotage_number_typed_quota_field_is_rejected_by_the_real_parser() {
        let sabotaged = LIVE_PAYLOAD.replacen("\"limit\": \"100\"", "\"limit\": 100", 1);
        assert_ne!(sabotaged, LIVE_PAYLOAD, "sabotage premise missing");
        assert!(
            serde_json::from_str::<KimiUsage>(&sabotaged).is_err(),
            "a number-typed quota field must be rejected, never silently idealised"
        );
    }

    /// Kimi's `/usages` contract is OAuth-only: after a static-key transition
    /// the transition owner calls `clear_rate_limits`, and no OAuth-era window
    /// or `parallel.limit` may survive as static-key authority.
    #[test]
    fn oauth_usage_authority_never_survives_a_static_key_transition() {
        let store = crate::state::StateStore::new_empty();
        let info = to_rate_limit_info(&live(), 1_753_800_000_000);
        assert_eq!(
            info.parallel_limit,
            Some(30),
            "premise: real payload evidence"
        );
        store.update_request_rate_limits("kimi/main", info);
        let snapshot = store.rate_limit_snapshot();
        assert_eq!(snapshot["kimi/main"].parallel_limit, Some(30));
        assert!(snapshot["kimi/main"].utilization_5h.is_some());
        assert!(
            store.clear_rate_limits("kimi/main"),
            "the transition owner clears the OAuth-era authority"
        );
        assert!(
            !store.rate_limit_snapshot().contains_key("kimi/main"),
            "no OAuth window or parallel.limit survives as static-key authority"
        );
    }

    #[test]
    fn current_booster_wallet_shape_maps_fixed_point_balances_and_monthly_money() {
        let payload: KimiUsage = serde_json::from_str(
            r#"{
              "boosterWallet": {
                "balance": { "type": "BOOSTER", "amount": "250000000", "amountLeft": "500000" },
                "monthlyChargeLimitEnabled": true,
                "monthlyChargeLimit": { "priceInCents": "5000", "currency": "USD" },
                "monthlyUsed": { "priceInCents": "1234", "currency": "USD" }
              }
            }"#,
        )
        .unwrap();
        let wallet = payload.booster().expect("current Booster shape");
        assert_eq!(wallet.total_cents, Some(250));
        assert_eq!(wallet.balance_cents, Some(1), "positive sub-cent rounds up");
        assert_eq!(wallet.monthly_charge_limit_cents, Some(5_000));
        assert_eq!(wallet.monthly_used_cents, Some(1_234));
        assert_eq!(wallet.monthly_charge_limit_enabled, Some(true));
        assert_eq!(wallet.currency.as_deref(), Some("USD"));

        let info = to_rate_limit_info(&payload, 7);
        assert_eq!(info.booster_balance_cents, Some(1));
        assert_eq!(info.booster_total_cents, Some(250));
        assert_eq!(info.booster_monthly_limit_cents, Some(5_000));
    }

    #[test]
    fn non_booster_or_zero_total_wallet_is_absent_not_zero_credit() {
        for balance in [
            r#"{"type":"OTHER","amount":"1000000","amountLeft":"0"}"#,
            r#"{"type":"BOOSTER","amount":"0","amountLeft":"0"}"#,
        ] {
            let payload: KimiUsage =
                serde_json::from_str(&format!(r#"{{"boosterWallet":{{"balance":{balance}}}}}"#))
                    .unwrap();
            assert!(payload.booster().is_none());
        }
    }

    #[test]
    fn windows_are_matched_structurally_not_positionally() {
        let u = live();
        // 1/100 in the 300-minute window, 2/100 weekly.
        assert_eq!(u.five_hour().and_then(KimiDetail::utilization), Some(0.01));
        assert_eq!(u.weekly().and_then(KimiDetail::utilization), Some(0.02));
    }

    /// A vendor that reorders `limits[]` or adds a window must not shift the
    /// 5-hour reading onto the wrong entry.
    #[test]
    fn an_extra_or_reordered_window_does_not_misassign() {
        let json = r#"{
          "limits": [
            { "window": { "duration": 1, "timeUnit": "TIME_UNIT_MINUTE" },
              "detail": { "limit": "10", "used": "9" } },
            { "window": { "duration": 300, "timeUnit": "TIME_UNIT_MINUTE" },
              "detail": { "limit": "100", "used": "50" } }
          ]
        }"#;
        let u: KimiUsage = serde_json::from_str(json).expect("parse");
        assert_eq!(
            u.five_hour().and_then(KimiDetail::utilization),
            Some(0.5),
            "must pick the 300-minute entry, not limits[0]"
        );
    }

    // ------------------------------------------------------ trap 2 ----

    /// **THE EPOCH-SECONDS DETECTOR.** `ratelimit.rs` states that emitting
    /// milliseconds here produces hour-long or negative cooldowns, because
    /// downstream cooldown maths multiplies `reset_*` by 1000. Pin the unit.
    #[test]
    fn reset_time_maps_to_epoch_seconds_not_milliseconds() {
        let u = live();
        let reset_7d = u.weekly().and_then(KimiDetail::reset_secs).expect("weekly");

        // 2026-07-30T19:39:04Z, computed independently of the parser.
        assert_eq!(reset_7d, 1_785_440_344);

        // The failure mode, made explicit: a milliseconds value would be ~1000x
        // larger and land ~54,000 years out.
        let as_millis = reset_7d * 1_000;
        assert!(
            as_millis > reset_7d * 900,
            "sanity: the ms form really is ~1000x"
        );
        assert!(
            reset_7d < 4_000_000_000,
            "a seconds-domain epoch must be < ~2096; got {reset_7d}, which is the \
             milliseconds bug ratelimit.rs warns about"
        );
    }

    #[test]
    fn rfc3339_parses_z_offsets_and_fractions_and_rejects_junk() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc("2026-07-29T07:39:04Z"),
            Some(1_785_310_744)
        );
        // Fractional seconds are ignored, not fatal.
        assert_eq!(
            parse_rfc3339_utc("2026-07-29T07:39:04.512Z"),
            Some(1_785_310_744)
        );
        // A +01:00 offset is one hour EARLIER in UTC.
        assert_eq!(
            parse_rfc3339_utc("2026-07-29T08:39:04+01:00"),
            Some(1_785_310_744)
        );
        // Leap-year boundary.
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T00:00:00Z"),
            Some(1_709_164_800)
        );
        for junk in [
            "",
            "nonsense",
            "2026-07-29",
            "2026-07-29T07:39:04",
            "2026-07-29 07:39:04Z",
            "2026-07-29T0739:04Z",
            "2026-07-29T07:3904Z",
            "2026-07-29T07:39:04.Z",
            "2026-07-29T07:39:04Zjunk",
            "2026-07-29T07:39:04+0100",
            "2026-07-29T07:39:04+24:00",
            "2026-07-29T07:39:04+01:60",
            "2026-02-29T00:00:00Z",
            "2024-02-30T00:00:00Z",
            "2026-04-31T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-07-29T25:00:00Z",
        ] {
            assert_eq!(parse_rfc3339_utc(junk), None, "{junk} must not parse");
        }
    }

    // ------------------------------------------------- mapping ----

    #[test]
    fn maps_onto_the_same_rate_limit_info_the_header_path_writes() {
        let info = to_rate_limit_info(&live(), 12_345);
        assert_eq!(info.utilization_5h, Some(0.01));
        assert_eq!(info.utilization_7d, Some(0.02));
        assert_eq!(info.reset_5h, Some(1_785_310_744));
        assert_eq!(info.reset_7d, Some(1_785_440_344));
        assert_eq!(info.status_5h.as_deref(), Some("allowed"));
        assert_eq!(info.status_7d.as_deref(), Some("allowed"));
        assert_eq!(info.representative_claim.as_deref(), Some("seven_day"));
        assert_eq!(info.parallel_limit, Some(30));
        assert_eq!(info.parallel_in_flight, Some(2));
        assert_eq!(info.updated_ms, 12_345);
        assert_eq!(
            info.overage_status, None,
            "Kimi never sends an overage flag; inventing one would bench accounts \
             on evidence the provider did not send"
        );
    }

    #[test]
    fn parallel_zero_is_a_hard_stop_while_omission_is_not_a_declaration() {
        let zero: KimiUsage =
            serde_json::from_str(r#"{ "parallel": { "limit": "0", "details": [] } }"#)
                .expect("parse provider zero");
        assert_eq!(to_rate_limit_info(&zero, 1).parallel_limit, Some(0));

        let absent: KimiUsage = serde_json::from_str("{}").expect("parse omission");
        assert_eq!(to_rate_limit_info(&absent, 2).parallel_limit, None);
    }

    #[test]
    fn a_spent_window_reports_exhausted() {
        let json = r#"{
          "usage": { "limit": "100", "used": "100" },
          "limits": [ { "window": { "duration": 300, "timeUnit": "TIME_UNIT_MINUTE" },
                        "detail": { "limit": "100", "used": "100" } } ]
        }"#;
        let u: KimiUsage = serde_json::from_str(json).expect("parse");
        let info = to_rate_limit_info(&u, 0);
        assert_eq!(info.status_5h.as_deref(), Some("exhausted"));
        assert_eq!(info.status_7d.as_deref(), Some("exhausted"));
    }

    #[test]
    fn a_zero_or_unparseable_limit_is_unknown_not_healthy() {
        for detail in [
            r#"{ "limit": "0", "used": "0" }"#,
            r#"{ "limit": "", "used": "1" }"#,
            r#"{ "limit": "abc", "used": "1" }"#,
            r#"{ "used": "1" }"#,
        ] {
            let d: KimiDetail = serde_json::from_str(detail).expect("parse");
            assert_eq!(
                d.utilization(),
                None,
                "{detail} must be Unknown, not 0.0 — 0.0 renders as full headroom"
            );
        }
    }

    #[test]
    fn used_above_limit_clamps_rather_than_exceeding_one() {
        let d: KimiDetail = serde_json::from_str(r#"{"limit":"100","used":"150"}"#).expect("parse");
        assert_eq!(d.utilization(), Some(1.0));
    }

    #[test]
    fn a_missing_five_hour_window_leaves_the_weekly_intact() {
        let json = r#"{ "usage": { "limit": "100", "used": "40" }, "limits": [] }"#;
        let u: KimiUsage = serde_json::from_str(json).expect("parse");
        let info = to_rate_limit_info(&u, 0);
        assert_eq!(info.utilization_5h, None, "unknown, not zero");
        assert_eq!(info.utilization_7d, Some(0.4));
        assert_eq!(info.representative_claim.as_deref(), Some("seven_day"));
    }

    #[test]
    fn an_empty_body_yields_all_unknown_rather_than_failing() {
        let u: KimiUsage = serde_json::from_str("{}").expect("an empty object must parse");
        let info = to_rate_limit_info(&u, 0);
        assert_eq!(info.utilization_5h, None);
        assert_eq!(info.utilization_7d, None);
        assert_eq!(info.representative_claim, None);
    }

    // ------------------------------------------- multi-account ----

    /// Plan §7: N accounts must not stampede `/usages` on one tick.
    #[test]
    fn stagger_spreads_accounts_and_is_stable_per_account() {
        let names = [
            "kimi/main",
            "kimi/second",
            "kimi/third",
            "kimi/fourth",
            "kimi/fifth",
        ];
        let offsets: Vec<u64> = names
            .iter()
            .map(|n| stagger_offset_ms(n, POLL_INTERVAL))
            .collect();
        for o in &offsets {
            assert!(
                *o < POLL_INTERVAL.as_millis() as u64,
                "offset within window"
            );
        }
        let mut unique = offsets.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            offsets.len(),
            "N accounts get N distinct slots"
        );
        assert_eq!(
            stagger_offset_ms("kimi/main", POLL_INTERVAL),
            offsets[0],
            "stable across calls, so an account keeps its slot across restarts"
        );
    }

    #[test]
    fn usage_url_appends_the_version_segment_the_matrix_omits() {
        assert_eq!(
            usage_url("https://api.kimi.com/coding"),
            "https://api.kimi.com/coding/v1/usages"
        );
        assert_eq!(
            usage_url("https://api.kimi.com/coding/"),
            "https://api.kimi.com/coding/v1/usages",
            "a trailing slash must not double"
        );
    }

    #[test]
    fn managed_usage_authority_skips_static_kimi_api_keys() {
        let static_key = Credential::KimiApiKey {
            key: "static-key".to_owned(),
            device_id: "stable-device".to_owned(),
        };
        assert!(
            oauth_usage_bearer(&static_key).is_none(),
            "a device-bearing static key is still not managed /usages authority"
        );

        let oauth = Credential::Oauth(crate::oauth::OAuthCredential {
            access_token: "oauth-usage-token".to_owned(),
            refresh_token: "refresh".to_owned(),
            expires_at: u64::MAX,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: Some("stable-device".to_owned()),
        });
        assert_eq!(oauth_usage_bearer(&oauth), Some("oauth-usage-token"));
        assert!(is_current_oauth_usage_generation(
            &oauth,
            "oauth-usage-token"
        ));

        let static_same_bearer = Credential::KimiApiKey {
            key: "oauth-usage-token".to_owned(),
            device_id: "replacement-device".to_owned(),
        };
        assert!(
            !is_current_oauth_usage_generation(&static_same_bearer, "oauth-usage-token"),
            "a same-bearer static replacement must retire OAuth-only usage authority"
        );

        let mut rotated = oauth.as_oauth().unwrap().clone();
        rotated.access_token = "successor-token".to_owned();
        let rotated_oauth = Credential::Oauth(rotated);
        assert!(
            !is_current_oauth_usage_generation(&rotated_oauth, "oauth-usage-token"),
            "a stale response from the predecessor OAuth generation must not publish"
        );

        let source = include_str!("kimi_usage.rs");
        let actor = source
            .split_once("pub async fn kimi_usage_poller(")
            .and_then(|(_, tail)| tail.split_once("#[cfg(test)]\nmod tests"))
            .map(|(actor, _)| actor)
            .expect("the production usage actor remains isolatable");
        assert!(
            !actor.contains("account.credential"),
            "a retired live Kimi credential must not fall back to the immutable startup snapshot"
        );
    }

    async fn serve_usage_capture() -> (String, tokio::sync::oneshot::Receiver<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind usage capture listener");
        let address = listener.local_addr().expect("usage capture address");
        let (request_tx, request_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept usage request");
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.expect("read usage request");
                assert!(read > 0, "usage request closed before its headers");
                request.extend_from_slice(&buf[..read]);
                assert!(
                    request.len() <= 16 * 1024,
                    "usage request headers are bounded"
                );
            }
            request_tx
                .send(String::from_utf8(request).expect("usage request headers are utf-8"))
                .expect("usage request receiver remains installed");
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                LIVE_PAYLOAD.len(),
                LIVE_PAYLOAD
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write usage payload");
            stream.shutdown().await.expect("close usage response");
        });
        (format!("http://{address}/usages"), request_rx)
    }

    #[tokio::test]
    async fn managed_usage_request_sends_bearer_and_accept_without_device_headers() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("usage test client");
        let (url, request_rx) = serve_usage_capture().await;
        let body = fetch_usage(&client, &url, "oauth-usage-token")
            .await
            .expect("captured managed usage response fetches");
        let payload: KimiUsage =
            serde_json::from_slice(&body).expect("captured managed usage response parses");
        assert_eq!(payload.user.membership.level, "LEVEL_STANDARD");

        let request = request_rx.await.expect("captured usage request");
        let lower = request.to_ascii_lowercase();
        assert!(
            lower.contains("authorization: bearer oauth-usage-token\r\n"),
            "OAuth bearer is the managed usage authority: {request}"
        );
        assert!(
            lower.contains("accept: application/json\r\n"),
            "managed usage explicitly accepts JSON: {request}"
        );
        assert!(
            !lower.contains("x-msh-"),
            "the first-party /usages shape carries no device block: {request}"
        );
    }

    async fn serve_usage_response(response: Vec<u8>) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind test listener");
        let address = listener.local_addr().expect("test listener address");
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept usage request");
            // Drain the request headers before responding: closing a socket
            // with unread received bytes sends an RST that can truncate the
            // response mid-stream, turning a deterministic body-bound check
            // into a transport race.
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.expect("read usage request");
                assert!(read > 0, "usage request closed before its headers");
                request.extend_from_slice(&buf[..read]);
                assert!(
                    request.len() <= 16 * 1024,
                    "usage request headers are bounded"
                );
            }
            stream
                .write_all(&response)
                .await
                .expect("write usage response");
            stream.shutdown().await.expect("close usage response");
        });
        format!("http://{address}/usages")
    }

    /// Proves both body-size detectors against an actual HTTP response. A
    /// declared oversize must be rejected from the headers, while a
    /// close-delimited response must be rejected as soon as the streamed byte
    /// count crosses the same bound.
    #[tokio::test]
    async fn usage_fetch_rejects_declared_and_streamed_oversize_bodies() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("test client");
        let declared = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            USAGE_RESPONSE_MAX_BYTES + 1
        )
        .into_bytes();
        let declared_url = serve_usage_response(declared).await;
        assert!(
            matches!(
                fetch_usage(&client, &declared_url, "token").await,
                Err(KimiFetchOutcome::Oversize)
            ),
            "declared oversize must be rejected before the body is read, as its typed outcome"
        );

        let mut streamed = b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        streamed.resize(streamed.len() + USAGE_RESPONSE_MAX_BYTES + 1, b' ');
        let streamed_url = serve_usage_response(streamed).await;
        let streamed_outcome = fetch_usage(&client, &streamed_url, "token").await;
        let shape = match &streamed_outcome {
            Ok(body) => format!("Ok({} bytes)", body.len()),
            Err(failure) => format!("{failure:?}"),
        };
        assert!(
            matches!(streamed_outcome, Err(KimiFetchOutcome::Oversize)),
            "streamed oversize must be rejected when the byte bound is crossed, as its typed outcome — got {shape}"
        );
    }

    /// DEF-588 detector: the REAL captured Kimi error-envelope shape served
    /// as an HTTP-200 `/usages` body must classify as its typed
    /// semantic-failure state and never become a fresh usage payload —
    /// `#[serde(default)]` parses it to an all-default `KimiUsage` that is
    /// indistinguishable from a healthy body. Observed red at base 18e5dd9a
    /// (the envelope parsed and returned as a publishable payload); the
    /// composition below is exactly the poll loop's, and
    /// `the_poller_wires_the_identity_publication_seam` pins that wiring.
    #[tokio::test]
    async fn an_error_envelope_200_is_never_a_fresh_usage_payload() {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("test client");
        let envelope = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/identity/kimi-200-error-envelope.body.json"
        ))
        .expect("identity fixture readable");
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            envelope.len()
        )
        .into_bytes();
        response.extend_from_slice(&envelope);
        let url = serve_usage_response(response).await;
        let fetched = fetch_usage(&client, &url, "token").await;
        let body = fetched
            .as_ref()
            .expect("an HTTP 200 carries its raw bytes to the classifier");
        assert_eq!(
            body.as_slice(),
            envelope.as_slice(),
            "bytes arrive verbatim"
        );

        let store = crate::state::StateStore::new_empty();
        let now = crate::state::now_ms_pub();
        let evidence = record_identity_evidence(
            &store,
            "kimi/main",
            KimiFetchOutcome::Http200 {
                body: body.as_slice(),
            },
            now,
        );
        assert_eq!(
            evidence.state_label(),
            "semantic_failure",
            "a 200 error envelope must classify as its typed semantic-failure state (DEF-588)"
        );
        assert!(
            fresh_usage_payload(&fetched, &evidence).is_none(),
            "an all-default 200 must never publish as a fresh usage payload (DEF-588)"
        );
        // The typed state is stored for /status (DEF-589) with no fabricated
        // key or timestamp.
        let stored = store
            .kimi_identity_evidence("kimi/main")
            .expect("the poll classification is stored as typed evidence");
        assert_eq!(stored.state_label(), "semantic_failure");
        assert_eq!(stored.observed_at_ms(), None, "never a fabricated zero");
        assert!(stored.joinable_key().is_none());
    }

    /// DEF-588: typed fetch failures classify as `access_failed` and RETAIN
    /// the last-known provider-asserted identity — a failure never resets
    /// identity to a "new" account, and never renders healthy or publishes
    /// meters.
    #[tokio::test]
    async fn fetch_failure_classifies_access_failed_and_retains_last_known() {
        let store = crate::state::StateStore::new_empty();
        let now = crate::state::now_ms_pub();
        // Seed provider-asserted identity from the corpus real capture.
        let seeded = record_identity_evidence(
            &store,
            "kimi/main",
            KimiFetchOutcome::Http200 {
                body: LIVE_PAYLOAD.as_bytes(),
            },
            now,
        );
        assert_eq!(seeded.state_label(), "observed");
        assert!(seeded.joinable_key().is_some());

        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("test client");
        let response =
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                .to_vec();
        let url = serve_usage_response(response).await;
        let fetched = fetch_usage(&client, &url, "token").await;
        let failure = *fetched
            .as_ref()
            .expect_err("a non-2xx is a typed failure, not an untyped None");
        assert!(
            matches!(failure, KimiFetchOutcome::HttpError { status: 500 }),
            "the real status code rides the typed outcome"
        );
        let evidence = record_identity_evidence(&store, "kimi/main", failure, now);
        assert_eq!(evidence.state_label(), "access_failed");
        assert_eq!(
            evidence.joinable_key(),
            seeded.joinable_key(),
            "an access failure retains last-known membership"
        );
        assert_eq!(evidence.observed_at_ms(), None, "never a fabricated zero");
        assert!(fresh_usage_payload(&fetched, &evidence).is_none());
        let stored = store
            .kimi_identity_evidence("kimi/main")
            .expect("typed evidence stored");
        assert_eq!(stored.state_label(), "access_failed");
    }

    /// DEF-588 positive control: the corpus real-bytes capture stores the
    /// provider-asserted identity AND still publishes its meters — the
    /// healthy path is unchanged — while a meter-bearing body without
    /// identity keeps publishing meters under its own typed state
    /// (`provider_omitted` is an identity fact, not a meter gate).
    #[test]
    fn real_capture_stores_observed_identity_and_publishes_fresh_meters() {
        let store = crate::state::StateStore::new_empty();
        let now = crate::state::now_ms_pub();
        let fetched: Result<Vec<u8>, KimiFetchOutcome<'static>> =
            Ok(LIVE_PAYLOAD.as_bytes().to_vec());
        let evidence = record_identity_evidence(
            &store,
            "kimi/main",
            KimiFetchOutcome::Http200 {
                body: LIVE_PAYLOAD.as_bytes(),
            },
            now,
        );
        assert_eq!(evidence.state_label(), "observed");
        assert_eq!(
            evidence.joinable_key().map(|key| key.as_str()),
            Some("d9cj462e0m7fofju0p1g"),
            "the provider-asserted user id is the stored authority key"
        );
        assert_eq!(evidence.observed_at_ms(), Some(now));
        let payload = fresh_usage_payload(&fetched, &evidence)
            .expect("the real capture publishes fresh meters");
        assert_eq!(payload.user.membership.level, "LEVEL_STANDARD");

        // Identity-less meter body (derived fixture): typed provider_omitted,
        // meters still publish.
        let omitted = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/identity/kimi-usages-user-omitted.body.json"
        ))
        .expect("identity fixture readable");
        let evidence = record_identity_evidence(
            &store,
            "kimi/aux",
            KimiFetchOutcome::Http200 {
                body: omitted.as_slice(),
            },
            now,
        );
        assert_eq!(evidence.state_label(), "provider_omitted");
        assert!(
            fresh_usage_payload(&Ok(omitted), &evidence).is_some(),
            "meter-bearing bodies keep publishing meters"
        );
    }

    /// The production poller actually wires the DEF-588 seam: the actor body
    /// constructs the typed outcome at the fetch site, classifies through
    /// `record_identity_evidence`, and gates meter publication through
    /// `fresh_usage_payload` — isolated exactly like the oauth-generation
    /// test above so a test-only composition can never fake this wiring.
    #[test]
    fn the_poller_wires_the_identity_publication_seam() {
        let source = include_str!("kimi_usage.rs");
        let actor = source
            .split_once("pub async fn kimi_usage_poller(")
            .and_then(|(_, tail)| tail.split_once("#[cfg(test)]\nmod tests"))
            .map(|(actor, _)| actor)
            .expect("the production usage actor remains isolatable");
        assert!(
            actor.contains("record_identity_evidence("),
            "the poll loop must classify and store typed identity evidence at the fetch site (DEF-588)"
        );
        assert!(
            actor.contains("fresh_usage_payload("),
            "the poll loop must gate meter publication on the typed classification (DEF-588)"
        );
    }
}
