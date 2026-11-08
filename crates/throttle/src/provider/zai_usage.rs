//! Z.ai GLM Coding Plan quota ingestion (plan D12; amendments I5, N5).
//!
//! # Why a poller
//!
//! Z.ai's Anthropic-wire responses carry no rate-limit headers
//! (`Provider::Zai.parse_rate_limits_at` is `None`), so the five-hour and
//! weekly windows come from the endpoint Z.ai's own desktop client reads:
//! `GET {origin}/api/monitor/usage/quota/limit`
//! (zai-org/ZCode `bigmodelUsageQuotaProvider.ts`, `BIGMODEL_QUOTA_PATH`).
//!
//! # Shape traps
//!
//! 1. **The header is the RAW key** — `authorization: <key>`, no `Bearer`
//!    prefix (ZCode `createBigModelUsageHeaders`: "monitor 接口要求
//!    authorization 直接传完整凭据"). It is marked sensitive.
//! 2. **Errors are HTTP 200.** A failure is `{code: 1001, msg, success:
//!    false}` with no `data`; only a successful envelope may publish
//!    ([`fresh_quota_data`]).
//! 3. **`nextResetTime` is epoch MILLISECONDS.** Every `reset_*` Throttle
//!    stores is epoch SECONDS; a millisecond value would read as a reset
//!    ~54,000 years out and bench the account for the 8-day cooldown cap.
//! 4. **Windows are structural, not positional.** `(TOKENS_LIMIT |
//!    CREDIT_LIMIT, unit 3, number 5)` is the five-hour window and
//!    `(TOKENS_LIMIT | CREDIT_LIMIT, unit 6)` the weekly one (ZCode
//!    `codingPlanQuotaPresentation.ts`; team plans report `CREDIT_LIMIT`).
//!    `TIME_LIMIT` is the monthly MCP-tool allowance and is ignored. When
//!    both types match one window, the higher utilization wins (N5).
//!
//! # Request-denominated seam, no token calibration
//!
//! The reading is published through
//! [`StateStore::update_request_rate_limits`], never the token-cap
//! calibrating [`StateStore::update_rate_limits`]: Z.ai does not say how it
//! weights tokens (or credits) into its percentage, so dividing completed
//! token volume by a utilization delta would manufacture a token cap with
//! unknown units (I5). The record carries no raw sample (`raw: None`), so no
//! SEC-01 quota observation is captured for Z.ai — a stated loss in
//! `quota_observation.rs` "Known limits in E1".
//!
//! # Scheduling
//!
//! Mirrors the Kimi `/usages` actor: one actor per account, a deterministic
//! FNV-1a stagger inside the 60 s interval, a 15-minute interval while the
//! account is idle, and an immediate refresh when the serve path wakes the
//! actor on a Z.ai 429 (`PoolResources::wake_usage`).

use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use tracing::{debug, warn};

use crate::config::Config;
use crate::credential::Credential;
use crate::provider::kimi_usage::stagger_offset_ms;
use crate::provider::Provider;
use crate::proxy::{LiveCredentials, Runtime};
use crate::state::{RateLimitInfo, StateStore};

/// Base poll interval per account.
pub const POLL_INTERVAL: Duration = Duration::from_secs(60);
const ACTIVE_ACCOUNT_WINDOW: Duration = Duration::from_secs(5 * 60);
const IDLE_POLL_INTERVAL: Duration = Duration::from_secs(15 * 60);

/// Bounded so a wedged endpoint cannot stall the loop for a whole interval.
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
/// The quota document is a few hundred bytes. Bound declared and streamed
/// bodies so one actor per account cannot become unbounded process memory.
const QUOTA_RESPONSE_MAX_BYTES: usize = 1024 * 1024;

/// The monitor path, appended to the ORIGIN of the account's upstream.
pub const QUOTA_LIMIT_PATH: &str = "/api/monitor/usage/quota/limit";

/// `limits[].unit` for an hour-denominated window (`number` hours).
const UNIT_HOURS: u64 = 3;
/// `limits[].unit` for the weekly window.
const UNIT_WEEK: u64 = 6;
/// `limits[].number` of the five-hour window.
const FIVE_HOURS: u64 = 5;

// ---------------------------------------------------------------------------
// Wire types — lenient: one odd field degrades one window, never the parse
// ---------------------------------------------------------------------------

/// `{code, msg, success, data}`. `code`/`success` stay raw JSON so an
/// unexpected type fails the semantic gate instead of the whole parse.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ZaiQuotaEnvelope {
    pub code: Option<serde_json::Value>,
    pub success: Option<serde_json::Value>,
    pub data: Option<ZaiQuotaData>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct ZaiQuotaData {
    /// e.g. `"pro"`. Informational only.
    pub level: Option<serde_json::Value>,
    pub limits: Vec<ZaiQuotaLimit>,
}

/// One `limits[]` entry. Numbers stay raw JSON; accessors read them.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ZaiQuotaLimit {
    #[serde(rename = "type")]
    pub limit_type: Option<serde_json::Value>,
    pub unit: Option<serde_json::Value>,
    pub number: Option<serde_json::Value>,
    /// Total allowance (denominator of the fallback ratio).
    pub usage: Option<serde_json::Value>,
    /// Amount used (numerator of the fallback ratio).
    pub current_value: Option<serde_json::Value>,
    /// Used share, 0..=100 (may exceed 100 during overage).
    pub percentage: Option<serde_json::Value>,
    /// Epoch MILLISECONDS (trap 3).
    pub next_reset_time: Option<serde_json::Value>,
}

/// Which Throttle window a `limits[]` entry feeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ZaiWindow {
    FiveHour,
    Weekly,
}

fn finite(value: Option<&serde_json::Value>) -> Option<f64> {
    value
        .and_then(serde_json::Value::as_f64)
        .filter(|value| value.is_finite())
}

impl ZaiQuotaLimit {
    /// The structural window match (trap 4). `None` for `TIME_LIMIT`, any
    /// other type, and any token/credit window that is neither 5h nor weekly.
    pub fn window(&self) -> Option<ZaiWindow> {
        let kind = self.limit_type.as_ref()?.as_str()?;
        if !matches!(kind, "TOKENS_LIMIT" | "CREDIT_LIMIT") {
            return None;
        }
        let unit = self.unit.as_ref()?.as_u64()?;
        let number = self.number.as_ref().and_then(serde_json::Value::as_u64);
        match (unit, number) {
            (UNIT_HOURS, Some(FIVE_HOURS)) => Some(ZaiWindow::FiveHour),
            (UNIT_WEEK, _) => Some(ZaiWindow::Weekly),
            _ => None,
        }
    }

    /// Used fraction in `0.0..=1.0`: `percentage / 100` when present, else
    /// `currentValue / usage`. `None` (Unknown, never a healthy `0.0`) when
    /// neither is readable or the allowance is zero.
    pub fn utilization(&self) -> Option<f64> {
        if let Some(percentage) = finite(self.percentage.as_ref()) {
            return Some((percentage / 100.0).clamp(0.0, 1.0));
        }
        let used = finite(self.current_value.as_ref())?;
        let total = finite(self.usage.as_ref()).filter(|total| *total > 0.0)?;
        Some((used / total).clamp(0.0, 1.0))
    }

    /// `nextResetTime` as absolute epoch SECONDS (trap 3).
    pub fn reset_secs(&self) -> Option<u64> {
        let millis = finite(self.next_reset_time.as_ref()).filter(|millis| *millis > 0.0)?;
        Some((millis / 1_000.0) as u64)
    }
}

impl ZaiQuotaData {
    /// The entry feeding `window`; when several match (a `TOKENS_LIMIT` and a
    /// `CREDIT_LIMIT` five-hour entry), the higher utilization wins — an
    /// entry with a readable utilization outranks one without (N5).
    pub fn window_entry(&self, window: ZaiWindow) -> Option<&ZaiQuotaLimit> {
        self.limits
            .iter()
            .filter(|limit| limit.window() == Some(window))
            .fold(None, |best: Option<&ZaiQuotaLimit>, candidate| match best {
                Some(best)
                    if candidate.utilization().unwrap_or(f64::NEG_INFINITY)
                        <= best.utilization().unwrap_or(f64::NEG_INFINITY) =>
                {
                    Some(best)
                }
                _ => Some(candidate),
            })
    }
}

/// Coarse status from a utilization fraction, matching `ratelimit.rs`.
fn status_for(util: f64) -> String {
    if util >= 1.0 {
        "exhausted".to_owned()
    } else {
        "allowed".to_owned()
    }
}

/// Map a successful quota document onto the SAME [`RateLimitInfo`] every
/// other producer writes, so routing, exhaustion, the monitor and plan
/// health need no Z.ai-specific code. `raw` stays `None` (module docs).
pub fn to_rate_limit_info(data: &ZaiQuotaData, now_ms: u64) -> RateLimitInfo {
    let five = data.window_entry(ZaiWindow::FiveHour);
    let week = data.window_entry(ZaiWindow::Weekly);
    let utilization_5h = five.and_then(ZaiQuotaLimit::utilization);
    let utilization_7d = week.and_then(ZaiQuotaLimit::utilization);
    let representative_claim = match (utilization_5h, utilization_7d) {
        (Some(a), Some(b)) => Some(if b >= a { "seven_day" } else { "five_hour" }.to_owned()),
        (Some(_), None) => Some("five_hour".to_owned()),
        (None, Some(_)) => Some("seven_day".to_owned()),
        (None, None) => None,
    };
    RateLimitInfo {
        utilization_5h,
        reset_5h: five.and_then(ZaiQuotaLimit::reset_secs),
        status_5h: utilization_5h.map(status_for),
        utilization_7d,
        reset_7d: week.and_then(ZaiQuotaLimit::reset_secs),
        status_7d: utilization_7d.map(status_for),
        representative_claim,
        updated_ms: now_ms,
        // No SEC-01 raw sample: Z.ai has no platform meter identity yet, and
        // the capture point drops a record without one (quota_observation.rs
        // "Known limits in E1").
        raw: None,
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// Semantic gate
// ---------------------------------------------------------------------------

/// The success predicate of Z.ai's own client (ZCode
/// `isSuccessfulBigModelEnvelope`): `success` is not `false` and `code` is
/// absent, `0` or `200` — plus a `data` object. The HTTP-200 error envelope
/// (`{code: 1001, success: false}`) and an empty `{}` never pass.
pub fn fresh_quota_data(body: &[u8]) -> Option<ZaiQuotaData> {
    let envelope: ZaiQuotaEnvelope = serde_json::from_slice(body).ok()?;
    if matches!(envelope.success, Some(serde_json::Value::Bool(false))) {
        return None;
    }
    if let Some(success) = &envelope.success {
        if !success.is_boolean() {
            return None;
        }
    }
    match &envelope.code {
        None => {}
        Some(code) if matches!(code.as_u64(), Some(0 | 200)) => {}
        Some(_) => return None,
    }
    envelope.data
}

/// Gate, map and publish one fetched body. Returns whether a reading was
/// stored. A successful document that matches neither window publishes
/// nothing: an all-Unknown record would only restamp `updated_ms`.
pub(crate) fn publish_quota_reading(
    state: &StateStore,
    account: &str,
    body: &[u8],
    now_ms: u64,
) -> bool {
    let Some(data) = fresh_quota_data(body) else {
        return false;
    };
    let info = to_rate_limit_info(&data, now_ms);
    if info.utilization_5h.is_none()
        && info.utilization_7d.is_none()
        && info.reset_5h.is_none()
        && info.reset_7d.is_none()
    {
        return false;
    }
    debug!(
        account = %account,
        util_5h = ?info.utilization_5h,
        util_7d = ?info.utilization_7d,
        "zai: polled quota limit"
    );
    // Request-denominated seam: no token-cap calibration (module docs, I5).
    state.update_request_rate_limits(account, info);
    true
}

// ---------------------------------------------------------------------------
// Fetch
// ---------------------------------------------------------------------------

/// `scheme://host[:port]` of the account's resolved upstream plus
/// [`QUOTA_LIMIT_PATH`]: `https://api.z.ai/api/anthropic` →
/// `https://api.z.ai/api/monitor/usage/quota/limit`, and the same rule for
/// `open.bigmodel.cn` and a loopback test upstream. `None` for anything that
/// is not an http(s) URL with a host.
pub fn quota_url(upstream: &str) -> Option<String> {
    let url = reqwest::Url::parse(upstream.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return None;
    }
    Some(format!(
        "{}{QUOTA_LIMIT_PATH}",
        url.origin().ascii_serialization()
    ))
}

/// The raw-key `authorization` value (trap 1), marked sensitive so no
/// debug rendering or HTTP/2 index ever exposes it.
fn quota_authorization(key: &str) -> Option<reqwest::header::HeaderValue> {
    let mut value = reqwest::header::HeaderValue::from_str(key.trim()).ok()?;
    value.set_sensitive(true);
    Some(value)
}

/// Why one fetch produced no body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ZaiFetchFailure {
    /// The key cannot be carried in a header.
    InvalidKey,
    Transport,
    HttpError {
        status: u16,
    },
    Oversize,
}

async fn fetch_quota(
    client: &reqwest::Client,
    url: &str,
    key: &str,
) -> Result<Vec<u8>, ZaiFetchFailure> {
    let Some(authorization) = quota_authorization(key) else {
        return Err(ZaiFetchFailure::InvalidKey);
    };
    let mut response = match client
        .get(url)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            warn!(error = %error.without_url(), "zai: quota-limit transport failure");
            return Err(ZaiFetchFailure::Transport);
        }
    };
    if !response.status().is_success() {
        warn!(
            status = response.status().as_u16(),
            "zai: quota-limit rejected"
        );
        return Err(ZaiFetchFailure::HttpError {
            status: response.status().as_u16(),
        });
    }
    if response
        .content_length()
        .is_some_and(|length| length > QUOTA_RESPONSE_MAX_BYTES as u64)
    {
        warn!("zai: quota-limit response exceeded the declared body limit");
        return Err(ZaiFetchFailure::Oversize);
    }
    let mut body = Vec::with_capacity(
        response
            .content_length()
            .and_then(|length| usize::try_from(length).ok())
            .unwrap_or(0)
            .min(QUOTA_RESPONSE_MAX_BYTES),
    );
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let Some(next_len) = body.len().checked_add(chunk.len()) else {
                    return Err(ZaiFetchFailure::Oversize);
                };
                if next_len > QUOTA_RESPONSE_MAX_BYTES {
                    warn!("zai: quota-limit response exceeded the streamed body limit");
                    return Err(ZaiFetchFailure::Oversize);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(error) => {
                warn!(error = %error.without_url(), "zai: quota-limit body read failed");
                return Err(ZaiFetchFailure::Transport);
            }
        }
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// Credential authority
// ---------------------------------------------------------------------------

/// Only a plain API key is quota-limit authority for a Z.ai account.
fn api_key(credential: &Credential) -> Option<&str> {
    match credential {
        Credential::Apikey { key } => Some(key.as_str()),
        _ => None,
    }
}

/// Publication guard for an in-flight fetch: only the same API key that
/// authorized the request may publish its result. A rotated or replaced key
/// must not inherit its predecessor's windows.
fn is_current_key_generation(credential: &Credential, observed_key: &str) -> bool {
    api_key(credential).is_some_and(|key| key == observed_key)
}

fn retire_quota_authority(state: &StateStore, account: &str) {
    if state.clear_rate_limits(account) {
        crate::proxy::observe_plan_health_transition(state, account);
    }
}

fn account_recently_active(state: &StateStore, account: &str, now_ms: u64) -> bool {
    let active_after =
        now_ms.saturating_sub(u64::try_from(ACTIVE_ACCOUNT_WINDOW.as_millis()).unwrap_or(u64::MAX));
    state
        .recent_requests_snapshot()
        .iter()
        .any(|request| request.account == account && request.ts_ms >= active_after)
}

// ---------------------------------------------------------------------------
// Poll loop
// ---------------------------------------------------------------------------

/// Per-account quota-limit poller for every configured Z.ai account. Never on
/// the request path; the serve path only wakes it on a Z.ai 429.
pub async fn zai_usage_poller(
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
        .filter(|a| a.provider == Provider::Zai)
        .map(|a| a.name.clone())
        .collect();
    if accounts.is_empty() {
        return;
    }
    debug!(
        count = accounts.len(),
        "zai: starting per-account quota-limit pollers"
    );

    let client = match reqwest::Client::builder().timeout(HTTP_TIMEOUT).build() {
        Ok(c) => c,
        Err(e) => {
            warn!(error = %e, "zai: cannot build quota client — quota will stay Unknown");
            return;
        }
    };
    let pool_resources = runtime.pool(&config, "zai");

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
            // Spread the first poll; a 429 wake may interrupt the wait.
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
                // The live map is the only credential authority: a removed
                // or replaced key retires the windows it published.
                let cred = {
                    let map = live_creds.read().await;
                    map.get(&name).cloned()
                };
                let Some(key) = cred
                    .as_ref()
                    .and_then(|credential| api_key(credential))
                    .map(str::to_owned)
                else {
                    retire_quota_authority(&state, &name);
                    continue;
                };
                let upstream = account
                    .upstream_url
                    .clone()
                    .unwrap_or_else(|| account.provider.default_upstream_url().to_owned());
                let Some(url) = quota_url(&upstream) else {
                    warn!(account = %name, "zai: upstream has no http(s) origin for quota-limit");
                    continue;
                };
                // The idle interval counts attempts, not only successes.
                last_polled = Some(tokio::time::Instant::now());
                let fetched = fetch_quota(&client, &url, &key).await;
                if shutdown.is_cancelled() {
                    return;
                }
                // Key-generation guard: a rotation or removal that won while
                // the request was in flight must not be overwritten by the
                // predecessor key's reading.
                let current = {
                    let map = live_creds.read().await;
                    map.get(&name).cloned()
                };
                if !current
                    .as_ref()
                    .is_some_and(|credential| is_current_key_generation(credential, &key))
                {
                    if current
                        .as_ref()
                        .is_none_or(|credential| api_key(credential).is_none())
                    {
                        retire_quota_authority(&state, &name);
                    }
                    continue;
                }
                let Ok(body) = fetched else {
                    continue;
                };
                if publish_quota_reading(&state, &name, &body, crate::state::now_ms_pub()) {
                    crate::proxy::observe_plan_health_transition(&state, &name);
                } else {
                    warn!(
                        account = %name,
                        "zai: quota-limit 200 was not a successful quota document — nothing published"
                    );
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
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    const SUCCESS: &str =
        include_str!("../../tests/fixtures/provider/zai/quota-limit-success.body.json");
    const ERROR_ENVELOPE: &str =
        include_str!("../../tests/fixtures/provider/zai/quota-limit-200-error-envelope.body.json");
    const REORDERED_OVERFULL: &str = include_str!(
        "../../tests/fixtures/provider/zai/reconstructed-quota-limit-reordered-overfull.body.json"
    );

    fn data(body: &str) -> ZaiQuotaData {
        fresh_quota_data(body.as_bytes()).expect("a successful quota document")
    }

    // ------------------------------------------------- mapping ----

    #[test]
    fn success_payload_maps_both_windows_and_ignores_time_limit() {
        let info = to_rate_limit_info(&data(SUCCESS), 12_345);
        assert_eq!(info.utilization_5h, Some(0.42));
        assert_eq!(info.utilization_7d, Some(0.17));
        assert_eq!(info.status_5h.as_deref(), Some("allowed"));
        assert_eq!(info.status_7d.as_deref(), Some("allowed"));
        assert_eq!(info.representative_claim.as_deref(), Some("five_hour"));
        assert_eq!(info.updated_ms, 12_345);
        assert!(info.raw.is_none(), "no SEC-01 raw sample for Z.ai");
        assert_eq!(info.parallel_limit, None);
        // The TIME_LIMIT reset (2026-11-01) must never become a window reset.
        assert_ne!(info.reset_5h, Some(1_793_491_200));
        assert_ne!(info.reset_7d, Some(1_793_491_200));
    }

    /// **THE EPOCH-SECONDS DETECTOR.** `nextResetTime` is milliseconds;
    /// every stored reset is seconds.
    #[test]
    fn next_reset_time_maps_milliseconds_to_epoch_seconds() {
        let info = to_rate_limit_info(&data(SUCCESS), 0);
        // 2026-10-16T21:41:12Z and 2026-10-20T00:00:00Z, computed
        // independently of the parser.
        assert_eq!(info.reset_5h, Some(1_792_186_872));
        assert_eq!(info.reset_7d, Some(1_792_454_400));
        for reset in [info.reset_5h, info.reset_7d].into_iter().flatten() {
            assert!(
                reset < 4_000_000_000,
                "a seconds-domain epoch must be < ~2096; got {reset} (the milliseconds bug)"
            );
        }
    }

    #[test]
    fn over_100_percent_clamps_to_exhausted_and_higher_utilization_wins() {
        let payload = data(REORDERED_OVERFULL);
        let info = to_rate_limit_info(&payload, 0);
        // CREDIT_LIMIT 130% beats TOKENS_LIMIT 60% for the 5h window (N5),
        // and clamps to 1.0.
        assert_eq!(info.utilization_5h, Some(1.0));
        assert_eq!(info.status_5h.as_deref(), Some("exhausted"));
        assert_eq!(
            info.reset_5h,
            Some(1_792_186_872),
            "the reset rides the chosen (higher-utilization) entry"
        );
        // Weekly has no percentage: currentValue / usage = 600 / 2000.
        assert_eq!(info.utilization_7d, Some(0.3));
        assert_eq!(info.reset_7d, Some(1_792_454_400));
        assert_eq!(info.representative_claim.as_deref(), Some("five_hour"));
        // A spent window is what routing benches on.
        assert!(info.is_exhausted_at(1_792_180_000));
    }

    /// Structural, not positional: the reordered fixture puts TIME_LIMIT
    /// first, weekly before 5h, and a (unit 3, number 1) window that is
    /// neither — none of them may be mistaken for a Throttle window.
    #[test]
    fn windows_are_matched_structurally_not_positionally() {
        let payload = data(REORDERED_OVERFULL);
        let windows: Vec<Option<ZaiWindow>> =
            payload.limits.iter().map(ZaiQuotaLimit::window).collect();
        assert_eq!(
            windows,
            [
                None,
                Some(ZaiWindow::Weekly),
                None,
                Some(ZaiWindow::FiveHour),
                Some(ZaiWindow::FiveHour),
            ]
        );
        let five = payload
            .window_entry(ZaiWindow::FiveHour)
            .expect("five-hour entry");
        assert_eq!(
            five.limit_type.as_ref().and_then(|v| v.as_str()),
            Some("CREDIT_LIMIT")
        );
        // Order-independence: the tie-break favors the higher utilization
        // regardless of which entry comes first.
        let mut reversed = payload.clone();
        reversed.limits.reverse();
        assert_eq!(
            to_rate_limit_info(&reversed, 0).utilization_5h,
            to_rate_limit_info(&payload, 0).utilization_5h
        );
    }

    #[test]
    fn unreadable_or_zero_allowance_is_unknown_never_healthy() {
        for limit in [
            r#"{"type":"TOKENS_LIMIT","unit":3,"number":5}"#,
            r#"{"type":"TOKENS_LIMIT","unit":3,"number":5,"usage":0,"currentValue":0}"#,
            r#"{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":"42"}"#,
        ] {
            let parsed: ZaiQuotaLimit = serde_json::from_str(limit).expect("parse");
            assert_eq!(parsed.utilization(), None, "{limit}");
        }
        let negative: ZaiQuotaLimit =
            serde_json::from_str(r#"{"type":"TOKENS_LIMIT","unit":3,"number":5,"percentage":-5}"#)
                .expect("parse");
        assert_eq!(negative.utilization(), Some(0.0));
    }

    // -------------------------------------------- semantic gate ----

    #[test]
    fn semantic_gate_rejects_error_envelopes_and_accepts_zcode_success_shapes() {
        assert!(fresh_quota_data(ERROR_ENVELOPE.as_bytes()).is_none());
        for rejected in [
            "{}",
            r#"{"code":200,"success":true}"#,
            r#"{"code":500,"success":true,"data":{"limits":[]}}"#,
            r#"{"code":200,"success":false,"data":{"limits":[]}}"#,
            r#"{"code":"200","success":true,"data":{"limits":[]}}"#,
            r#"{"code":200,"success":"true","data":{"limits":[]}}"#,
            "not json",
        ] {
            assert!(
                fresh_quota_data(rejected.as_bytes()).is_none(),
                "{rejected}"
            );
        }
        // ZCode `isSuccessfulBigModelEnvelope`: absent/0/200 code with
        // success not false.
        for accepted in [
            r#"{"code":200,"success":true,"data":{"limits":[]}}"#,
            r#"{"code":0,"data":{"limits":[]}}"#,
            r#"{"data":{"limits":[]}}"#,
        ] {
            assert!(
                fresh_quota_data(accepted.as_bytes()).is_some(),
                "{accepted}"
            );
        }
    }

    #[test]
    fn a_200_error_envelope_publishes_nothing() {
        let store = StateStore::new_empty();
        assert!(!publish_quota_reading(
            &store,
            "zai/main",
            ERROR_ENVELOPE.as_bytes(),
            1
        ));
        assert!(!store.rate_limit_snapshot().contains_key("zai/main"));

        assert!(publish_quota_reading(
            &store,
            "zai/main",
            SUCCESS.as_bytes(),
            2
        ));
        let stored = store.rate_limit_snapshot()["zai/main"].clone();
        assert_eq!(stored.utilization_5h, Some(0.42));
        // A later error envelope never overwrites the last real reading.
        assert!(!publish_quota_reading(
            &store,
            "zai/main",
            ERROR_ENVELOPE.as_bytes(),
            3
        ));
        assert_eq!(
            store.rate_limit_snapshot()["zai/main"].utilization_5h,
            Some(0.42)
        );
        // A success with no recognizable window publishes nothing either.
        let empty = StateStore::new_empty();
        assert!(!publish_quota_reading(
            &empty,
            "zai/main",
            br#"{"code":200,"success":true,"data":{"limits":[{"type":"TIME_LIMIT","unit":5,"number":1,"percentage":10}]}}"#,
            4
        ));
        assert!(!empty.rate_limit_snapshot().contains_key("zai/main"));
    }

    /// I5: the Z.ai reading goes through the request-denominated seam (no
    /// token-cap calibration) and, with no raw sample, emits no SEC-01
    /// observation.
    #[test]
    fn publication_captures_no_observation_and_skips_token_calibration() {
        let store = StateStore::new_empty();
        let sink = Arc::new(crate::quota_observation::RecordingSink::default());
        assert!(store.attach_quota_observation_sink(sink.clone()));
        assert!(publish_quota_reading(
            &store,
            "zai/main",
            SUCCESS.as_bytes(),
            5
        ));
        assert!(
            sink.observations().is_empty(),
            "raw: None is the stated loss"
        );
        let source = include_str!("zai_usage.rs");
        let production = source
            .split_once("#[cfg(test)]\nmod tests {")
            .map(|(production, _)| production)
            .expect("test boundary");
        assert!(production.contains("state.update_request_rate_limits(account, info)"));
        assert!(!production.contains(".update_rate_limits("));
    }

    // ------------------------------------------------- url + auth ----

    #[test]
    fn quota_url_uses_the_upstream_origin() {
        assert_eq!(
            quota_url("https://api.z.ai/api/anthropic").as_deref(),
            Some("https://api.z.ai/api/monitor/usage/quota/limit")
        );
        assert_eq!(
            quota_url("https://open.bigmodel.cn/api/anthropic/").as_deref(),
            Some("https://open.bigmodel.cn/api/monitor/usage/quota/limit")
        );
        assert_eq!(
            quota_url("http://127.0.0.1:18098").as_deref(),
            Some("http://127.0.0.1:18098/api/monitor/usage/quota/limit")
        );
        assert_eq!(
            quota_url(Provider::Zai.default_upstream_url()).as_deref(),
            Some("https://api.z.ai/api/monitor/usage/quota/limit")
        );
        for junk in ["", "api.z.ai", "file:///etc/passwd", "unix:/tmp/sock"] {
            assert_eq!(quota_url(junk), None, "{junk}");
        }
    }

    #[test]
    fn authorization_value_is_sensitive_and_key_generation_is_guarded() {
        let value = quota_authorization("zai-key.secret").expect("header value");
        assert!(value.is_sensitive());
        assert_eq!(value.to_str().unwrap(), "zai-key.secret");
        assert!(quota_authorization("bad\nkey").is_none());

        let key = Credential::Apikey {
            key: "zai-key".to_owned(),
        };
        assert_eq!(api_key(&key), Some("zai-key"));
        assert!(is_current_key_generation(&key, "zai-key"));
        let rotated = Credential::Apikey {
            key: "zai-key-2".to_owned(),
        };
        assert!(!is_current_key_generation(&rotated, "zai-key"));
        let not_a_key = Credential::KimiApiKey {
            key: "zai-key".to_owned(),
            device_id: "device".to_owned(),
        };
        assert!(api_key(&not_a_key).is_none());
        assert!(!is_current_key_generation(&not_a_key, "zai-key"));
    }

    async fn read_request_head(stream: &mut tokio::net::TcpStream) -> String {
        let mut request = Vec::new();
        let mut buf = [0u8; 1024];
        while !request.windows(4).any(|window| window == b"\r\n\r\n") {
            let read = stream.read(&mut buf).await.expect("read quota request");
            assert!(read > 0, "quota request closed before its headers");
            request.extend_from_slice(&buf[..read]);
            assert!(request.len() <= 16 * 1024, "request headers are bounded");
        }
        String::from_utf8(request).expect("request headers are utf-8")
    }

    /// Serves `responses` in order, one per connection, and reports each
    /// request head.
    async fn serve_quota(
        responses: Vec<Vec<u8>>,
    ) -> (
        std::net::SocketAddr,
        tokio::sync::mpsc::UnboundedReceiver<String>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind quota stub");
        let address = listener.local_addr().expect("quota stub address");
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
        tokio::spawn(async move {
            for response in responses {
                let (mut stream, _) = listener.accept().await.expect("accept quota request");
                let head = read_request_head(&mut stream).await;
                let _ = tx.send(head);
                stream
                    .write_all(&response)
                    .await
                    .expect("write quota response");
                stream.shutdown().await.expect("close quota response");
            }
        });
        (address, rx)
    }

    fn json_response(body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        )
        .into_bytes()
    }

    fn test_client() -> reqwest::Client {
        reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .expect("test client")
    }

    #[tokio::test]
    async fn quota_request_sends_the_raw_key_not_a_bearer_on_the_origin_path() {
        let (address, mut heads) = serve_quota(vec![json_response(SUCCESS)]).await;
        let url = quota_url(&format!("http://{address}/api/anthropic")).expect("url");
        let body = fetch_quota(&test_client(), &url, "zai-raw-key.secret")
            .await
            .expect("fetch");
        assert_eq!(body, SUCCESS.as_bytes());
        let head = heads.recv().await.expect("captured request");
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.starts_with("get /api/monitor/usage/quota/limit http/1.1\r\n"),
            "{head}"
        );
        assert!(
            lower.contains("\r\nauthorization: zai-raw-key.secret\r\n"),
            "the monitor endpoint takes the raw key: {head}"
        );
        assert!(!lower.contains("bearer"), "no Bearer prefix: {head}");
        assert!(lower.contains("\r\naccept: application/json\r\n"), "{head}");
    }

    #[tokio::test]
    async fn quota_fetch_rejects_declared_and_streamed_oversize_bodies() {
        let declared = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            QUOTA_RESPONSE_MAX_BYTES + 1
        )
        .into_bytes();
        let mut streamed = b"HTTP/1.0 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        streamed.resize(streamed.len() + QUOTA_RESPONSE_MAX_BYTES + 1, b' ');
        let rejected =
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec();
        let (address, _heads) = serve_quota(vec![declared, streamed, rejected]).await;
        let url = format!("http://{address}{QUOTA_LIMIT_PATH}");
        let client = test_client();
        assert_eq!(
            fetch_quota(&client, &url, "k").await,
            Err(ZaiFetchFailure::Oversize),
            "declared oversize is refused from the headers"
        );
        assert_eq!(
            fetch_quota(&client, &url, "k").await,
            Err(ZaiFetchFailure::Oversize),
            "streamed oversize is refused when the byte bound is crossed"
        );
        assert_eq!(
            fetch_quota(&client, &url, "k").await,
            Err(ZaiFetchFailure::HttpError { status: 401 })
        );
    }

    // ------------------------------------------------- live actor ----

    fn zai_config(upstream: String) -> Config {
        let account = crate::config::AccountConfig {
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            name: "zai/main".to_owned(),
            plan_type: "subscription".to_owned(),
            provider: Provider::Zai,
            credential: None,
            broker_lease: None,
            upstream_url: Some(upstream),
            model: None,
            team_id: None,
        };
        Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: Default::default(),
            accounts: vec![account],
            config_file: "/dev/null".into(),
            model_mapping: Default::default(),
            api_overflow: Default::default(),
            pools: Default::default(),
            secrets: Default::default(),
            classifier: Default::default(),
            bridge: Default::default(),
            capacity: Default::default(),
            budgets: Default::default(),
            context: Default::default(),
            tier_targets: Default::default(),
        }
    }

    async fn wait_for(mut predicate: impl FnMut() -> bool) -> bool {
        for _ in 0..200 {
            if predicate() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        predicate()
    }

    /// The production actor end to end: a 429 wake (the serve path's
    /// `wake_usage`) interrupts the stagger, the actor reads the LIVE key,
    /// fetches the stub, and publishes; an error envelope then publishes
    /// nothing; removing the key retires the windows.
    #[tokio::test]
    async fn the_poller_publishes_on_wake_and_retires_on_credential_removal() {
        let (address, mut heads) =
            serve_quota(vec![json_response(SUCCESS), json_response(ERROR_ENVELOPE)]).await;
        let config = Arc::new(zai_config(format!("http://{address}/api/anthropic")));
        let state = StateStore::new_empty();
        let live: LiveCredentials =
            Arc::new(tokio::sync::RwLock::new(std::collections::HashMap::from([
                (
                    "zai/main".to_owned(),
                    crate::proxy::LiveCredential::from(Credential::Apikey {
                        key: "live-key".to_owned(),
                    }),
                ),
            ])));
        let runtime = Arc::new(Runtime::new());
        let shutdown = CancellationToken::new();
        let actor = tokio::spawn(zai_usage_poller(
            config.clone(),
            state.clone(),
            live.clone(),
            runtime.clone(),
            shutdown.clone(),
        ));

        runtime.pool(&config, "zai").wake_usage("zai/main");
        assert!(
            wait_for(|| state.rate_limit_snapshot().contains_key("zai/main")).await,
            "a wake must publish the polled windows"
        );
        let head = heads.recv().await.expect("first request");
        assert!(head
            .to_ascii_lowercase()
            .contains("\r\nauthorization: live-key\r\n"));
        assert_eq!(
            state.rate_limit_snapshot()["zai/main"].utilization_5h,
            Some(0.42)
        );

        runtime.pool(&config, "zai").wake_usage("zai/main");
        heads.recv().await.expect("second request");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            state.rate_limit_snapshot()["zai/main"].utilization_5h,
            Some(0.42),
            "a 200 error envelope never replaces the last reading"
        );

        live.write().await.remove("zai/main");
        runtime.pool(&config, "zai").wake_usage("zai/main");
        assert!(
            wait_for(|| !state.rate_limit_snapshot().contains_key("zai/main")).await,
            "a removed credential retires its quota windows"
        );

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(5), actor)
            .await
            .expect("actor stops on shutdown")
            .expect("actor task");
    }

    #[test]
    fn the_actor_never_reads_the_startup_credential_snapshot() {
        let source = include_str!("zai_usage.rs");
        let actor = source
            .split_once("pub async fn zai_usage_poller(")
            .and_then(|(_, tail)| tail.split_once("#[cfg(test)]\nmod tests"))
            .map(|(actor, _)| actor)
            .expect("the production quota actor remains isolatable");
        assert!(
            !actor.contains("account.credential"),
            "a retired live key must not fall back to the immutable startup snapshot"
        );
        assert!(actor.contains("is_current_key_generation("));
        assert!(actor.contains("publish_quota_reading("));
        assert!(actor.contains("retire_quota_authority("));
    }
}
