//! Anthropic subscription usage polling: the Fable weekly limit (DEF-2123)
//! and, since BEY-7182, the serving account's five-hour, seven-day and
//! extra-usage (overage) truth plus the bootstrap plan tier.
//!
//! # Why a poller
//!
//! Anthropic reports the Fable limit (the `7d_oi` window, which Claude Code
//! labels "Fable limit") in only some inference responses, so a view built
//! from the latest response goes blank between them. Claude Code's own
//! `/usage` reads `GET {origin}/api/oauth/usage` with the subscription OAuth
//! bearer. Its `limits[]` entry with `kind: "weekly_scoped"` and
//! `scope.model.display_name: "Fable"` carries the used percent and reset.
//! The same body's `five_hour`, `seven_day` (`utilization` percent and
//! `resets_at`) and `extra_usage` objects are the account's ordinary-window
//! and overage truth, which response headers supply only for accounts that
//! are serving traffic. An idle account therefore had no 5h/7d truth at all.
//! Corpus: `tests/fixtures/provider/anthropic/oauth-usage-200.json`.
//!
//! # Freshness
//!
//! Every reading keeps its `observed_ms` and `source`. An endpoint reading is
//! stamped with the request's send time, so it can never claim to be newer
//! than a response-header reading that arrived while it was in flight. Within
//! the durable record an older reading never replaces a newer one, and a
//! failed or unreadable poll changes only the recorded poll outcome: the last
//! reading keeps its age (and is marked `stale` once older than
//! [`USAGE_STALE_AFTER_MS`]), and a window that was never read stays unknown.
//! `/status` presents, per window, the fresher of the endpoint reading and the
//! header record, so headers win only when they are newer.
//!
//! # Authority
//!
//! The reading is display evidence only. It never changes routing,
//! admission, cooldowns or money, and it describes the serving account
//! (`scope: "serving_account"`), never a caller's allowance. The poller never
//! refreshes a token: an expiring or rejected bearer skips the poll until the
//! proactive refresh actor ([`super::anthropic_refresh`]) or the serve path
//! rotates it, and the last reading keeps its observation time. Responses
//! that carry the `7d_oi` headers update the Fable reading through
//! [`FableLimit::from_response`].
//!
//! # Bootstrap plan tier
//!
//! Every [`BOOTSTRAP_INTERVAL`] per account (first on the first tick) the
//! poller also reads `GET {origin}/api/claude_cli/bootstrap`, the endpoint
//! Claude Code calls at session start, and records its
//! `oauth_account.organization_type` / `organization_rate_limit_tier` as
//! `plan_observed` evidence under the distinct `bootstrap` source. The
//! response shape is SOURCE-OBSERVED from the client's own schema, not a
//! captured reply.

use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use tracing::debug;

use crate::config::Config;
use crate::credential::Credential;
use crate::provider::kimi_usage::{parse_rfc3339_utc, stagger_offset_ms};
use crate::provider::Provider;
use crate::proxy::LiveCredentials;
use crate::state::{RateLimitInfo, StateStore};

pub const USAGE_PATH: &str = "/api/oauth/usage";
pub const BOOTSTRAP_PATH: &str = "/api/claude_cli/bootstrap";
pub const POLL_INTERVAL: Duration = Duration::from_secs(5 * 60);
/// Interval of the per-account bootstrap plan read (BEY-7182).
pub const BOOTSTRAP_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
/// A presented usage reading older than three poll intervals is `stale`.
pub const USAGE_STALE_AFTER_MS: u64 = 3 * 5 * 60 * 1_000;
const HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const USAGE_RESPONSE_MAX_BYTES: usize = 256 * 1024;
const OAUTH_BETA: &str = "oauth-2025-04-20";
/// A bearer this close to expiry is left to the serve path's refresh.
const EXPIRY_MARGIN_MS: u64 = 60_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FableLimitSource {
    UsageEndpoint,
    ResponseHeaders,
    /// A source written by a newer daemon; older readers keep the reading.
    #[serde(other)]
    Unknown,
}

/// The provider's Fable weekly limit for one account, as last observed.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FableLimit {
    /// Percent of the Fable weekly allowance used, 0 to 100.
    pub used_percent: f64,
    /// Epoch seconds when the window resets, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_secs: Option<u64>,
    pub observed_ms: u64,
    pub source: FableLimitSource,
}

impl FableLimit {
    /// The same limit as reported by `7d_oi` response headers, if present.
    pub fn from_response(info: &RateLimitInfo) -> Option<Self> {
        let utilization = info
            .utilization_7d_oi
            .filter(|utilization| utilization.is_finite() && *utilization >= 0.0)?;
        Some(Self {
            used_percent: (utilization * 100.0).min(100.0),
            reset_secs: info.reset_7d_oi,
            observed_ms: info.updated_ms,
            source: FableLimitSource::ResponseHeaders,
        })
    }
}

/// Where a usage reading came from. The Fable and ordinary-window readings
/// share one source vocabulary.
pub type UsageSource = FableLimitSource;

/// One ordinary subscription window (five-hour or seven-day) of the serving
/// account, as last observed (BEY-7182).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct UsageWindow {
    /// Percent of the window used, 0 to 100.
    pub used_percent: f64,
    /// Epoch seconds when the window resets, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_secs: Option<u64>,
    /// Epoch milliseconds the reading describes: the request send time of an
    /// endpoint read, or the header record's window stamp.
    pub observed_ms: u64,
    pub source: UsageSource,
}

/// The serving account's extra-usage (overage) state from `/api/oauth/usage`
/// `extra_usage`. State only: credit amounts are not retained, and this is
/// never a caller allowance or money authority.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExtraUsage {
    #[serde(default)]
    pub is_enabled: Option<bool>,
    /// Percent of the monthly extra-usage limit used, 0 to 100, when reported.
    #[serde(default)]
    pub utilization_percent: Option<f64>,
    #[serde(default)]
    pub spend_limit_reached: Option<bool>,
    #[serde(default)]
    pub user_disabled: Option<bool>,
    /// Provider reason token, bounded like a plan token; malformed is unknown.
    #[serde(default)]
    pub disabled_reason: Option<String>,
    pub observed_ms: u64,
}

/// What one usage poll attempt produced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UsagePollResult {
    Recorded,
    /// The endpoint answered non-2xx (`http_status` carries the code).
    Rejected,
    Transport,
    Oversize,
    /// A 2xx body that is not a usage document.
    Unreadable,
    /// The bearer rotated while the request was in flight; the reading was
    /// discarded.
    Rotated,
    /// The bearer was within a minute of expiry; no request was sent.
    BearerExpiring,
    /// A result written by a newer daemon.
    #[serde(other)]
    Unknown,
}

/// The newest usage poll attempt for one account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsagePoll {
    pub attempted_ms: u64,
    pub result: UsagePollResult,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http_status: Option<u16>,
}

/// The durable per-account usage record (`AccountState.account_usage`,
/// DM-STATE v4 additive, BEY-7182). Holds endpoint readings only; response
/// headers stay in the rate-limit record and are compared at presentation.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct AccountUsage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub five_hour: Option<UsageWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seven_day: Option<UsageWindow>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extra_usage: Option<ExtraUsage>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll: Option<UsagePoll>,
}

/// One parsed `/api/oauth/usage` body.
#[derive(Debug, Clone, PartialEq)]
pub struct UsageSample {
    pub five_hour: Option<UsageWindow>,
    pub seven_day: Option<UsageWindow>,
    pub extra_usage: Option<ExtraUsage>,
}

fn keep_newer_window(slot: &mut Option<UsageWindow>, incoming: Option<UsageWindow>) -> bool {
    let Some(incoming) = incoming else {
        return false;
    };
    if incoming.observed_ms == u64::MAX
        || slot
            .as_ref()
            .is_some_and(|current| current.observed_ms > incoming.observed_ms)
    {
        return false;
    }
    *slot = Some(incoming);
    true
}

fn keep_newer_extra(slot: &mut Option<ExtraUsage>, incoming: Option<ExtraUsage>) -> bool {
    let Some(incoming) = incoming else {
        return false;
    };
    if incoming.observed_ms == u64::MAX
        || slot
            .as_ref()
            .is_some_and(|current| current.observed_ms > incoming.observed_ms)
    {
        return false;
    }
    *slot = Some(incoming);
    true
}

impl AccountUsage {
    /// Fold one endpoint sample. Each slot keeps whichever reading is newer,
    /// so a sample that arrives late can never overwrite a newer one; a slot
    /// the sample does not carry keeps its reading and its age. Returns
    /// whether any reading changed.
    pub fn fold_sample(&mut self, sample: UsageSample) -> bool {
        let five = keep_newer_window(&mut self.five_hour, sample.five_hour);
        let seven = keep_newer_window(&mut self.seven_day, sample.seven_day);
        let extra = keep_newer_extra(&mut self.extra_usage, sample.extra_usage);
        five || seven || extra
    }

    /// Record one poll attempt; an older attempt never replaces a newer one.
    pub fn note_poll(&mut self, poll: UsagePoll) -> bool {
        if poll.attempted_ms == u64::MAX
            || self
                .poll
                .as_ref()
                .is_some_and(|current| current.attempted_ms > poll.attempted_ms)
        {
            return false;
        }
        self.poll = Some(poll);
        true
    }
}

fn endpoint_percent(value: Option<&serde_json::Value>) -> Option<f64> {
    value
        .and_then(serde_json::Value::as_f64)
        .filter(|percent| percent.is_finite() && *percent >= 0.0)
        .map(|percent| percent.min(100.0))
}

fn endpoint_window(value: &serde_json::Value, observed_ms: u64) -> Option<UsageWindow> {
    Some(UsageWindow {
        used_percent: endpoint_percent(value.get("utilization"))?,
        reset_secs: value
            .get("resets_at")
            .and_then(serde_json::Value::as_str)
            .and_then(parse_rfc3339_utc),
        observed_ms,
        source: UsageSource::UsageEndpoint,
    })
}

fn endpoint_extra_usage(value: &serde_json::Value, observed_ms: u64) -> Option<ExtraUsage> {
    let object = value.as_object()?;
    let flag = |key: &str| object.get(key).and_then(serde_json::Value::as_bool);
    let extra = ExtraUsage {
        is_enabled: flag("is_enabled"),
        utilization_percent: endpoint_percent(object.get("utilization")),
        spend_limit_reached: flag("spend_limit_reached"),
        user_disabled: flag("user_disabled"),
        disabled_reason: object
            .get("disabled_reason")
            .and_then(serde_json::Value::as_str)
            .and_then(crate::provider::claude_plan::bounded_plan_token),
        observed_ms,
    };
    (extra.is_enabled.is_some()
        || extra.utilization_percent.is_some()
        || extra.spend_limit_reached.is_some()
        || extra.user_disabled.is_some()
        || extra.disabled_reason.is_some())
    .then_some(extra)
}

/// Parse the five-hour, seven-day and extra-usage readings out of a
/// `/api/oauth/usage` 200 body, stamped `observed_ms`. `None` when the body
/// is not a JSON object or carries none of them; a `null` window is unknown,
/// never zero.
pub fn usage_sample_from_body(body: &[u8], observed_ms: u64) -> Option<UsageSample> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    if !value.is_object() {
        return None;
    }
    let sample = UsageSample {
        five_hour: endpoint_window(&value["five_hour"], observed_ms),
        seven_day: endpoint_window(&value["seven_day"], observed_ms),
        extra_usage: endpoint_extra_usage(&value["extra_usage"], observed_ms),
    };
    (sample.five_hour.is_some() || sample.seven_day.is_some() || sample.extra_usage.is_some())
        .then_some(sample)
}

/// An ordinary window, for the header-versus-endpoint comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrdinaryWindow {
    FiveHour,
    SevenDay,
}

/// The response-header reading of one ordinary window, stamped with the
/// slot's own freshness stamp (pre-stamp rows fall back to the record's
/// `updated_ms`). `None` when the record holds no readable utilization.
pub fn header_window(info: &RateLimitInfo, window: OrdinaryWindow) -> Option<UsageWindow> {
    let (utilization, reset_secs, stamp) = match window {
        OrdinaryWindow::FiveHour => (
            info.utilization_5h,
            info.reset_5h,
            info.window_5h_updated_ms,
        ),
        OrdinaryWindow::SevenDay => (
            info.utilization_7d,
            info.reset_7d,
            info.window_7d_updated_ms,
        ),
    };
    let utilization = utilization.filter(|value| value.is_finite() && *value >= 0.0)?;
    Some(UsageWindow {
        used_percent: (utilization * 100.0).min(100.0),
        reset_secs,
        observed_ms: stamp.unwrap_or(info.updated_ms),
        source: UsageSource::ResponseHeaders,
    })
}

/// The fresher of the endpoint and header readings of one window. Headers are
/// preferred only when strictly newer; with one source, that source.
pub fn fresher_window(
    endpoint: Option<&UsageWindow>,
    header: Option<UsageWindow>,
) -> Option<UsageWindow> {
    match (endpoint, header) {
        (Some(endpoint), Some(header)) if header.observed_ms > endpoint.observed_ms => Some(header),
        (Some(endpoint), _) => Some(endpoint.clone()),
        (None, header) => header,
    }
}

fn is_stale(observed_ms: u64, now_ms: u64) -> bool {
    now_ms.saturating_sub(observed_ms) > USAGE_STALE_AFTER_MS
}

/// The `account_usage` object `/status` (and so the authenticated Fleet
/// snapshot) renders for one Claude account: the serving account's
/// five-hour/seven-day truth, each window the fresher of endpoint and header
/// readings with its `observed_ms`, `source` and `stale` flag, the endpoint's
/// extra-usage state, and the newest poll outcome. `scope` is the constant
/// `serving_account`: this is never the caller's allowance. Unknown stays
/// `null`, never zero.
pub fn account_usage_status(
    usage: Option<&AccountUsage>,
    headers: Option<&RateLimitInfo>,
    now_ms: u64,
) -> serde_json::Value {
    let window = |endpoint: Option<&UsageWindow>, slot: OrdinaryWindow| {
        fresher_window(endpoint, headers.and_then(|info| header_window(info, slot))).map(
            |reading| {
                let stale = is_stale(reading.observed_ms, now_ms);
                let mut value = serde_json::json!(reading);
                value["stale"] = serde_json::Value::Bool(stale);
                value
            },
        )
    };
    let extra_usage = usage
        .and_then(|usage| usage.extra_usage.as_ref())
        .map(|extra| {
            let mut value = serde_json::json!(extra);
            value["stale"] = serde_json::Value::Bool(is_stale(extra.observed_ms, now_ms));
            value
        });
    serde_json::json!({
        "scope": "serving_account",
        "five_hour": window(usage.and_then(|usage| usage.five_hour.as_ref()), OrdinaryWindow::FiveHour),
        "seven_day": window(usage.and_then(|usage| usage.seven_day.as_ref()), OrdinaryWindow::SevenDay),
        "extra_usage": extra_usage,
        "poll": usage.and_then(|usage| usage.poll.as_ref()),
    })
}

/// The plan fields of one `/api/claude_cli/bootstrap` body's `oauth_account`
/// (BEY-7182). Account identifiers, email and organization name in the same
/// object are never read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapPlan {
    pub organization_type: Option<String>,
    pub organization_rate_limit_tier: Option<String>,
}

/// Parse a bootstrap body. `None` when it carries no `oauth_account` plan
/// field; token bounding happens in `ClaudePlanObservation::from_bootstrap`.
pub fn bootstrap_plan_from_body(body: &[u8]) -> Option<BootstrapPlan> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let account = value.get("oauth_account")?.as_object()?;
    let field = |key: &str| {
        account
            .get(key)
            .and_then(serde_json::Value::as_str)
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };
    let plan = BootstrapPlan {
        organization_type: field("organization_type"),
        organization_rate_limit_tier: field("organization_rate_limit_tier"),
    };
    (plan.organization_type.is_some() || plan.organization_rate_limit_tier.is_some())
        .then_some(plan)
}

/// Parse the Fable weekly limit out of a `/api/oauth/usage` 200 body.
pub fn fable_limit_from_usage(body: &[u8], now_ms: u64) -> Option<FableLimit> {
    let value: serde_json::Value = serde_json::from_slice(body).ok()?;
    let entry = value["limits"].as_array()?.iter().find(|limit| {
        limit["kind"].as_str() == Some("weekly_scoped")
            && limit["scope"]["model"]["display_name"]
                .as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case("fable"))
    })?;
    let used_percent = entry["percent"]
        .as_f64()
        .filter(|percent| percent.is_finite() && *percent >= 0.0)?
        .min(100.0);
    Some(FableLimit {
        used_percent,
        reset_secs: entry["resets_at"].as_str().and_then(parse_rfc3339_utc),
        observed_ms: now_ms,
        source: FableLimitSource::UsageEndpoint,
    })
}

/// The Anthropic base the serve path uses for this account: the account's
/// upstream, else the server upstream. The OAuth profile and usage calls
/// share it, so the bearer never leaves the configured egress.
pub(crate) fn anthropic_upstream_base<'a>(
    config: &'a Config,
    account: &'a crate::config::AccountConfig,
) -> &'a str {
    account
        .upstream_url
        .as_deref()
        .unwrap_or(&config.server.upstream_url)
        .trim_end_matches('/')
}

pub fn usage_url(base: &str) -> String {
    format!("{}{USAGE_PATH}", base.trim_end_matches('/'))
}

pub fn bootstrap_url(base: &str) -> String {
    format!("{}{BOOTSTRAP_PATH}", base.trim_end_matches('/'))
}

/// The subscription OAuth bearer, unless it is close to expiry.
fn oauth_bearer(credential: &Credential, now_ms: u64) -> Option<&str> {
    match credential {
        Credential::Oauth(oauth) if oauth.expires_at > now_ms.saturating_add(EXPIRY_MARGIN_MS) => {
            Some(oauth.access_token.as_str())
        }
        _ => None,
    }
}

/// Why one bounded provider GET produced no body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FetchFailure {
    Transport,
    Status(u16),
    Oversize,
}

impl FetchFailure {
    fn poll(self, attempted_ms: u64) -> UsagePoll {
        let (result, http_status) = match self {
            Self::Transport => (UsagePollResult::Transport, None),
            Self::Status(status) => (UsagePollResult::Rejected, Some(status)),
            Self::Oversize => (UsagePollResult::Oversize, None),
        };
        UsagePoll {
            attempted_ms,
            result,
            http_status,
        }
    }
}

/// One bounded GET with the subscription bearer and the OAuth beta: a 20 s
/// client timeout and a 256 KiB body bound (declared and streamed). Shared by
/// the usage and bootstrap reads.
async fn fetch_json(
    client: &reqwest::Client,
    url: &str,
    bearer: &str,
) -> Result<Vec<u8>, FetchFailure> {
    let mut authorization = reqwest::header::HeaderValue::from_str(&format!("Bearer {bearer}"))
        .map_err(|_| FetchFailure::Transport)?;
    authorization.set_sensitive(true);
    let mut response = match client
        .get(url)
        .header(reqwest::header::AUTHORIZATION, authorization)
        .header("anthropic-beta", OAUTH_BETA)
        .header(reqwest::header::ACCEPT, "application/json")
        .send()
        .await
    {
        Ok(response) => response,
        Err(error) => {
            debug!(error = %error.without_url(), "anthropic: usage transport failure");
            return Err(FetchFailure::Transport);
        }
    };
    if !response.status().is_success() {
        debug!(
            status = response.status().as_u16(),
            "anthropic: usage rejected"
        );
        return Err(FetchFailure::Status(response.status().as_u16()));
    }
    if response
        .content_length()
        .is_some_and(|length| length > USAGE_RESPONSE_MAX_BYTES as u64)
    {
        return Err(FetchFailure::Oversize);
    }
    let mut body = Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                if body.len().saturating_add(chunk.len()) > USAGE_RESPONSE_MAX_BYTES {
                    return Err(FetchFailure::Oversize);
                }
                body.extend_from_slice(&chunk);
            }
            Ok(None) => return Ok(body),
            Err(error) => {
                debug!(error = %error.without_url(), "anthropic: usage body read failed");
                return Err(FetchFailure::Transport);
            }
        }
    }
}

/// What one poll tick did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PollOutcome {
    Recorded,
    /// The lane has no subscription bearer; its stored readings were dropped.
    Cleared,
    /// The bearer is close to expiry; the refresh actor or serve path owns
    /// its rotation.
    BearerExpiring,
    /// The bearer rotated while the request was in flight.
    Rotated,
    /// The request failed (transport, non-2xx or oversize); readings keep
    /// their age.
    Failed,
    NoReading,
    InvalidClock,
    Shutdown,
}

/// The live subscription bearer for `name`: `None` when the lane holds no
/// OAuth credential, `Some(None)` when it is within a minute of expiry.
async fn live_bearer(
    live_creds: &LiveCredentials,
    name: &str,
    now_ms: u64,
) -> Option<Option<String>> {
    let map = live_creds.read().await;
    match map.get(name).map(|credential| &**credential) {
        Some(credential @ Credential::Oauth(_)) => {
            Some(oauth_bearer(credential, now_ms).map(str::to_owned))
        }
        _ => None,
    }
}

async fn bearer_is_current(live_creds: &LiveCredentials, name: &str, bearer: &str) -> bool {
    let map = live_creds.read().await;
    map.get(name).is_some_and(|credential| {
        matches!(&**credential, Credential::Oauth(oauth) if oauth.access_token == bearer)
    })
}

/// One poll tick for one account: read the live bearer, fetch through the
/// serve path's upstream, and publish only under the same bearer. `now_ms`
/// is sampled before the request and stamps the ordinary-window readings.
async fn poll_account(
    client: &reqwest::Client,
    config: &Config,
    account: &crate::config::AccountConfig,
    live_creds: &LiveCredentials,
    state: &StateStore,
    now_ms: u64,
    shutdown: &CancellationToken,
) -> PollOutcome {
    if now_ms == u64::MAX {
        return PollOutcome::InvalidClock;
    }
    let name = account.name.as_str();
    let Some(bearer) = live_bearer(live_creds, name, now_ms).await else {
        state.clear_fable_limit(name);
        state.clear_account_usage(name);
        return PollOutcome::Cleared;
    };
    let Some(bearer) = bearer else {
        state.note_usage_poll(
            name,
            UsagePoll {
                attempted_ms: now_ms,
                result: UsagePollResult::BearerExpiring,
                http_status: None,
            },
        );
        return PollOutcome::BearerExpiring;
    };
    let url = usage_url(anthropic_upstream_base(config, account));
    let fetched = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return PollOutcome::Shutdown,
        fetched = fetch_json(client, &url, &bearer) => fetched,
    };
    if !bearer_is_current(live_creds, name, &bearer).await {
        state.note_usage_poll(
            name,
            UsagePoll {
                attempted_ms: now_ms,
                result: UsagePollResult::Rotated,
                http_status: None,
            },
        );
        return PollOutcome::Rotated;
    }
    let observed_ms = crate::state::now_ms_pub();
    if observed_ms == u64::MAX {
        return PollOutcome::InvalidClock;
    }
    let body = match fetched {
        Ok(body) => body,
        Err(failure) => {
            state.note_usage_poll(name, failure.poll(now_ms));
            return PollOutcome::Failed;
        }
    };
    let recorded_usage = match usage_sample_from_body(&body, now_ms) {
        Some(sample) => {
            state.record_account_usage(
                name,
                sample,
                UsagePoll {
                    attempted_ms: now_ms,
                    result: UsagePollResult::Recorded,
                    http_status: None,
                },
            );
            true
        }
        None => {
            state.note_usage_poll(
                name,
                UsagePoll {
                    attempted_ms: now_ms,
                    result: UsagePollResult::Unreadable,
                    http_status: None,
                },
            );
            false
        }
    };
    let recorded_fable = match fable_limit_from_usage(&body, observed_ms) {
        Some(limit) => {
            state.record_fable_limit(name, limit);
            true
        }
        None => {
            debug!(account = %name, "anthropic: usage response had no Fable limit");
            false
        }
    };
    if recorded_usage || recorded_fable {
        PollOutcome::Recorded
    } else {
        PollOutcome::NoReading
    }
}

/// What one bootstrap read did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BootstrapOutcome {
    Recorded,
    /// A request was sent but nothing new was recorded.
    Unchanged,
    /// No request was sent (no bearer, expiring bearer or invalid clock).
    Skipped,
    Shutdown,
}

/// One bootstrap read for one account: fetch through the serve path's
/// upstream with the live bearer and record its plan fields as distinct
/// `bootstrap` evidence only under that same bearer.
async fn poll_bootstrap(
    client: &reqwest::Client,
    config: &Config,
    account: &crate::config::AccountConfig,
    live_creds: &LiveCredentials,
    state: &StateStore,
    now_ms: u64,
    shutdown: &CancellationToken,
) -> BootstrapOutcome {
    if now_ms == u64::MAX {
        return BootstrapOutcome::Skipped;
    }
    let name = account.name.as_str();
    let Some(Some(bearer)) = live_bearer(live_creds, name, now_ms).await else {
        return BootstrapOutcome::Skipped;
    };
    let url = bootstrap_url(anthropic_upstream_base(config, account));
    let fetched = tokio::select! {
        biased;
        _ = shutdown.cancelled() => return BootstrapOutcome::Shutdown,
        fetched = fetch_json(client, &url, &bearer) => fetched,
    };
    if !bearer_is_current(live_creds, name, &bearer).await {
        return BootstrapOutcome::Unchanged;
    }
    let Some(plan) = fetched
        .ok()
        .and_then(|body| bootstrap_plan_from_body(&body))
    else {
        debug!(account = %name, "anthropic: bootstrap read carried no plan");
        return BootstrapOutcome::Unchanged;
    };
    let observed_ms = crate::state::now_ms_pub();
    let stored = state.record_claude_bootstrap_plan_at(
        name,
        plan.organization_type.as_deref(),
        plan.organization_rate_limit_tier.as_deref(),
        (observed_ms != u64::MAX).then_some(observed_ms),
    );
    if stored {
        BootstrapOutcome::Recorded
    } else {
        BootstrapOutcome::Unchanged
    }
}

pub async fn anthropic_usage_poller(
    config: Arc<Config>,
    state: StateStore,
    live_creds: LiveCredentials,
    shutdown: CancellationToken,
) {
    if shutdown.is_cancelled() {
        return;
    }
    let accounts: Vec<String> = config
        .accounts
        .iter()
        .filter(|account| account.provider == Provider::Anthropic)
        .map(|account| account.name.clone())
        .collect();
    if accounts.is_empty() {
        return;
    }
    let client = match reqwest::Client::builder().timeout(HTTP_TIMEOUT).build() {
        Ok(client) => client,
        Err(error) => {
            debug!(error = %error, "anthropic: cannot build usage client");
            return;
        }
    };
    let pollers = accounts.into_iter().map(|name| {
        let (client, state, config, live_creds, shutdown) = (
            client.clone(),
            state.clone(),
            config.clone(),
            live_creds.clone(),
            shutdown.clone(),
        );
        async move {
            let initial_delay = Duration::from_millis(stagger_offset_ms(&name, POLL_INTERVAL));
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(initial_delay) => {},
            }
            let mut ticker = tokio::time::interval(POLL_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let bootstrap_interval_ms = BOOTSTRAP_INTERVAL.as_millis() as u64;
            let mut last_bootstrap_ms: Option<u64> = None;
            loop {
                tokio::select! {
                    biased;
                    _ = shutdown.cancelled() => return,
                    _ = ticker.tick() => {},
                }
                let Some(account) = config.accounts.iter().find(|a| a.name == name) else {
                    return;
                };
                let now_ms = crate::state::now_ms_pub();
                let outcome = poll_account(
                    &client,
                    &config,
                    account,
                    &live_creds,
                    &state,
                    now_ms,
                    &shutdown,
                )
                .await;
                if outcome == PollOutcome::Shutdown {
                    return;
                }
                let bootstrap_due = last_bootstrap_ms
                    .is_none_or(|last| now_ms >= last.saturating_add(bootstrap_interval_ms));
                if bootstrap_due {
                    match poll_bootstrap(
                        &client,
                        &config,
                        account,
                        &live_creds,
                        &state,
                        now_ms,
                        &shutdown,
                    )
                    .await
                    {
                        BootstrapOutcome::Shutdown => return,
                        BootstrapOutcome::Skipped => {}
                        BootstrapOutcome::Recorded | BootstrapOutcome::Unchanged => {
                            last_bootstrap_ms = Some(now_ms);
                        }
                    }
                }
            }
        }
    });
    futures_util::future::join_all(pollers).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn captured_body() -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/provider/anthropic/oauth-usage-200.body.json"),
        )
        .expect("captured usage body")
    }

    #[test]
    fn fable_limit_comes_from_the_weekly_scoped_fable_entry_of_the_captured_body() {
        let limit = fable_limit_from_usage(&captured_body(), 7).expect("Fable limit");
        assert_eq!(limit.used_percent, 31.0);
        assert_eq!(
            limit.reset_secs,
            parse_rfc3339_utc("2026-10-27T09:00:00.113016+00:00")
        );
        assert_eq!(limit.observed_ms, 7);
        assert_eq!(limit.source, FableLimitSource::UsageEndpoint);
    }

    #[test]
    fn usage_bodies_without_a_readable_fable_entry_publish_nothing() {
        let body: serde_json::Value = serde_json::from_slice(&captured_body()).unwrap();
        let fable_index = body["limits"]
            .as_array()
            .unwrap()
            .iter()
            .position(|limit| limit["kind"] == "weekly_scoped")
            .unwrap();
        let with = |pointer: &str, value: serde_json::Value| {
            let mut mutated = body.clone();
            *mutated.pointer_mut(pointer).unwrap() = value;
            serde_json::to_vec(&mutated).unwrap()
        };
        let entry = format!("/limits/{fable_index}");
        assert!(fable_limit_from_usage(
            &with(&format!("{entry}/scope/model/display_name"), "Opus".into()),
            0
        )
        .is_none());
        assert!(
            fable_limit_from_usage(&with(&format!("{entry}/kind"), "weekly_all".into()), 0)
                .is_none()
        );
        assert!(
            fable_limit_from_usage(&with(&format!("{entry}/percent"), (-1).into()), 0).is_none()
        );
        assert!(
            fable_limit_from_usage(&with(&format!("{entry}/percent"), "31".into()), 0).is_none()
        );
        assert!(fable_limit_from_usage(&with("/limits", serde_json::Value::Null), 0).is_none());
        assert!(fable_limit_from_usage(b"not json", 0).is_none());
        let over =
            fable_limit_from_usage(&with(&format!("{entry}/percent"), 140.into()), 0).unwrap();
        assert_eq!(over.used_percent, 100.0);
    }

    #[test]
    fn response_headers_map_the_included_overage_fraction_to_the_same_percent() {
        let info = RateLimitInfo {
            utilization_7d_oi: Some(0.66),
            reset_7d_oi: Some(1_793_142_000),
            updated_ms: 9,
            ..Default::default()
        };
        let limit = FableLimit::from_response(&info).unwrap();
        assert!((limit.used_percent - 66.0).abs() < 1e-9);
        assert_eq!(limit.reset_secs, Some(1_793_142_000));
        assert_eq!(limit.source, FableLimitSource::ResponseHeaders);
        assert!(FableLimit::from_response(&RateLimitInfo::default()).is_none());
    }

    #[test]
    fn only_an_unexpired_subscription_bearer_is_used() {
        let oauth = |expires_at| {
            Credential::Oauth(crate::oauth::OAuthCredential {
                access_token: "access".into(),
                refresh_token: "refresh".into(),
                expires_at,
                email: None,
                id_token: None,
                chatgpt_account_id: None,
                chatgpt_account_is_fedramp: false,
                kimi_device_id: None,
            })
        };
        assert_eq!(oauth_bearer(&oauth(200_000), 100_000), Some("access"));
        assert_eq!(oauth_bearer(&oauth(150_000), 100_000), None);
        assert_eq!(
            oauth_bearer(&Credential::Apikey { key: "k".into() }, 0),
            None
        );
    }

    #[test]
    fn usage_url_appends_to_the_serve_path_base() {
        assert_eq!(
            usage_url("https://api.anthropic.com/"),
            "https://api.anthropic.com/api/oauth/usage"
        );
        assert_eq!(
            usage_url("https://gateway.example/anthropic"),
            "https://gateway.example/anthropic/api/oauth/usage"
        );
    }

    async fn serve_once(response: Vec<u8>) -> (String, tokio::sync::oneshot::Receiver<String>) {
        serve_with(response, || async {}).await
    }

    /// Accept one request, run `before_reply` once its headers arrive, then
    /// write `response`. An empty `response` never replies.
    async fn serve_with<F, Fut>(
        response: Vec<u8>,
        before_reply: F,
    ) -> (String, tokio::sync::oneshot::Receiver<String>)
    where
        F: FnOnce() -> Fut + Send + 'static,
        Fut: std::future::Future<Output = ()> + Send,
    {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (request_tx, request_rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = stream.read(&mut buf).await.unwrap();
                assert!(read > 0, "usage request closed before its headers");
                request.extend_from_slice(&buf[..read]);
                assert!(request.len() <= 16 * 1024);
            }
            let _ = request_tx.send(String::from_utf8_lossy(&request).into_owned());
            before_reply().await;
            if response.is_empty() {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return;
            }
            stream.write_all(&response).await.unwrap();
            stream.shutdown().await.unwrap();
        });
        (format!("http://{address}"), request_rx)
    }

    fn client() -> reqwest::Client {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }

    #[tokio::test]
    async fn usage_request_sends_the_bearer_oauth_beta_and_accept_headers() {
        let body = captured_body();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let (base, request_rx) = serve_once(response).await;
        let fetched = fetch_json(&client(), &usage_url(&base), "usage-token")
            .await
            .expect("usage body");
        assert_eq!(
            fable_limit_from_usage(&fetched, 1).unwrap().used_percent,
            31.0
        );
        let request = request_rx.await.unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("get /api/oauth/usage http/1.1\r\n"),
            "{request}"
        );
        assert!(
            request.contains("authorization: bearer usage-token\r\n"),
            "{request}"
        );
        assert!(
            request.contains("anthropic-beta: oauth-2025-04-20\r\n"),
            "{request}"
        );
        assert!(
            request.contains("accept: application/json\r\n"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn usage_fetch_rejects_errors_and_declared_or_streamed_oversize_bodies() {
        let rejected =
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                .to_vec();
        let (base, _) = serve_once(rejected).await;
        assert_eq!(
            fetch_json(&client(), &usage_url(&base), "t").await,
            Err(FetchFailure::Status(401))
        );

        let declared = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            USAGE_RESPONSE_MAX_BYTES + 1
        )
        .into_bytes();
        let (base, _) = serve_once(declared).await;
        assert_eq!(
            fetch_json(&client(), &usage_url(&base), "t").await,
            Err(FetchFailure::Oversize)
        );

        let mut streamed = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n".to_vec();
        streamed.extend(std::iter::repeat_n(b'x', USAGE_RESPONSE_MAX_BYTES + 1));
        let (base, _) = serve_once(streamed).await;
        assert_eq!(
            fetch_json(&client(), &usage_url(&base), "t").await,
            Err(FetchFailure::Oversize)
        );
    }

    fn anthropic_config(upstream: String) -> Config {
        let account = crate::config::AccountConfig {
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            name: "claude/a".to_owned(),
            plan_type: "subscription".to_owned(),
            provider: Provider::Anthropic,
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

    fn oauth(access_token: &str, expires_at: u64) -> Credential {
        Credential::Oauth(crate::oauth::OAuthCredential {
            access_token: access_token.into(),
            refresh_token: "refresh".into(),
            expires_at,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })
    }

    fn live(credential: Option<Credential>) -> LiveCredentials {
        Arc::new(tokio::sync::RwLock::new(
            credential
                .into_iter()
                .map(|credential| {
                    (
                        "claude/a".to_owned(),
                        crate::proxy::LiveCredential::from(credential),
                    )
                })
                .collect(),
        ))
    }

    fn ok_usage() -> Vec<u8> {
        let body = captured_body();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        response
    }

    fn stored(state: &StateStore) -> FableLimit {
        let limit = FableLimit {
            used_percent: 50.0,
            reset_secs: None,
            observed_ms: 1,
            source: FableLimitSource::ResponseHeaders,
        };
        state.record_fable_limit("claude/a", limit.clone());
        limit
    }

    #[tokio::test]
    async fn a_tick_records_the_limit_through_the_configured_upstream() {
        let (base, request_rx) = serve_once(ok_usage()).await;
        let config = anthropic_config(format!("{base}/gateway"));
        let state = StateStore::new_empty();
        let outcome = poll_account(
            &client(),
            &config,
            &config.accounts[0],
            &live(Some(oauth("live-token", u64::MAX))),
            &state,
            1_000,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(outcome, PollOutcome::Recorded);
        assert_eq!(state.fable_limit("claude/a").unwrap().used_percent, 31.0);
        let request = request_rx.await.unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("get /gateway/api/oauth/usage "),
            "{request}"
        );
        assert!(
            request.contains("authorization: bearer live-token\r\n"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn a_tick_skips_an_expiring_bearer_and_clears_a_lane_without_oauth() {
        let config = anthropic_config("http://127.0.0.1:9".to_owned());
        let account = &config.accounts[0];
        let state = StateStore::new_empty();
        let held = stored(&state);
        let shutdown = CancellationToken::new();
        let expiring = live(Some(oauth("t", 1_000 + EXPIRY_MARGIN_MS)));
        assert_eq!(
            poll_account(
                &client(),
                &config,
                account,
                &expiring,
                &state,
                1_000,
                &shutdown
            )
            .await,
            PollOutcome::BearerExpiring
        );
        assert_eq!(
            state.fable_limit("claude/a"),
            Some(held),
            "the reading keeps its age"
        );
        assert_eq!(
            state
                .account_usage("claude/a")
                .unwrap()
                .poll
                .unwrap()
                .result,
            UsagePollResult::BearerExpiring,
            "an expiring bearer is a recorded unknown, not a reading"
        );
        let api_key = live(Some(Credential::Apikey { key: "k".into() }));
        assert_eq!(
            poll_account(
                &client(),
                &config,
                account,
                &api_key,
                &state,
                1_000,
                &shutdown
            )
            .await,
            PollOutcome::Cleared
        );
        assert_eq!(state.fable_limit("claude/a"), None);
        assert_eq!(state.account_usage("claude/a"), None);
        stored(&state);
        assert_eq!(
            poll_account(
                &client(),
                &config,
                account,
                &live(None),
                &state,
                1_000,
                &shutdown
            )
            .await,
            PollOutcome::Cleared
        );
        assert_eq!(state.fable_limit("claude/a"), None);
        assert_eq!(
            poll_account(
                &client(),
                &config,
                account,
                &live(None),
                &state,
                u64::MAX,
                &shutdown
            )
            .await,
            PollOutcome::InvalidClock
        );
    }

    #[tokio::test]
    async fn a_reading_fetched_under_a_rotated_bearer_is_discarded() {
        let credentials = live(Some(oauth("old-token", u64::MAX)));
        let rotate = credentials.clone();
        let (base, _) = serve_with(ok_usage(), move || async move {
            rotate.write().await.insert(
                "claude/a".to_owned(),
                crate::proxy::LiveCredential::from(oauth("new-token", u64::MAX)),
            );
        })
        .await;
        let config = anthropic_config(base);
        let state = StateStore::new_empty();
        let outcome = poll_account(
            &client(),
            &config,
            &config.accounts[0],
            &credentials,
            &state,
            1_000,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(outcome, PollOutcome::Rotated);
        assert_eq!(state.fable_limit("claude/a"), None);
        let usage = state.account_usage("claude/a").unwrap();
        assert_eq!(
            usage.five_hour, None,
            "a rotated-bearer reading is discarded"
        );
        assert_eq!(usage.poll.unwrap().result, UsagePollResult::Rotated);
    }

    #[tokio::test]
    async fn shutdown_interrupts_a_wedged_usage_fetch() {
        let (base, _) = serve_with(Vec::new(), || async {}).await;
        let config = anthropic_config(base);
        let shutdown = CancellationToken::new();
        let cancel = shutdown.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            cancel.cancel();
        });
        let started = std::time::Instant::now();
        let outcome = poll_account(
            &client(),
            &config,
            &config.accounts[0],
            &live(Some(oauth("t", u64::MAX))),
            &StateStore::new_empty(),
            1_000,
            &shutdown,
        )
        .await;
        assert_eq!(outcome, PollOutcome::Shutdown);
        assert!(started.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn an_unknown_source_from_a_newer_daemon_still_decodes() {
        let limit: FableLimit = serde_json::from_value(serde_json::json!({
            "used_percent": 5.0,
            "observed_ms": 1,
            "source": "something_new"
        }))
        .unwrap();
        assert_eq!(limit.source, FableLimitSource::Unknown);
    }

    fn usage_body() -> serde_json::Value {
        serde_json::from_slice(&captured_body()).unwrap()
    }

    /// BEY-7182: the captured real-values body yields the five-hour and
    /// seven-day windows (percent and reset) and the extra-usage state, all
    /// stamped with the given observation time and the endpoint source.
    #[test]
    fn usage_sample_reads_the_captured_five_hour_seven_day_and_extra_usage() {
        let sample = usage_sample_from_body(&captured_body(), 42).expect("usage sample");
        let five = sample.five_hour.expect("five_hour");
        assert_eq!(five.used_percent, 26.0);
        assert_eq!(
            five.reset_secs,
            parse_rfc3339_utc("2026-10-22T17:00:00.112799+00:00")
        );
        assert_eq!(five.observed_ms, 42);
        assert_eq!(five.source, UsageSource::UsageEndpoint);
        let seven = sample.seven_day.expect("seven_day");
        assert_eq!(seven.used_percent, 37.0);
        assert_eq!(
            seven.reset_secs,
            parse_rfc3339_utc("2026-10-27T09:00:00.112823+00:00")
        );
        let extra = sample.extra_usage.expect("extra_usage");
        assert_eq!(extra.is_enabled, Some(false));
        assert_eq!(extra.utilization_percent, None, "null stays unknown");
        assert_eq!(extra.spend_limit_reached, Some(false));
        assert_eq!(extra.user_disabled, Some(false));
        assert_eq!(extra.disabled_reason, None);
        assert_eq!(extra.observed_ms, 42);
    }

    /// BEY-7182: a null or malformed window is unknown, never zero; values
    /// above 100 clamp; a body without any reading publishes nothing.
    #[test]
    fn usage_sample_keeps_null_and_malformed_windows_unknown() {
        let with = |pointer: &str, value: serde_json::Value| {
            let mut body = usage_body();
            *body.pointer_mut(pointer).unwrap() = value;
            serde_json::to_vec(&body).unwrap()
        };
        let sample =
            usage_sample_from_body(&with("/five_hour", serde_json::Value::Null), 1).unwrap();
        assert!(sample.five_hour.is_none());
        assert!(sample.seven_day.is_some());
        for bad in [serde_json::json!("26"), serde_json::json!(-1.0)] {
            let sample = usage_sample_from_body(&with("/five_hour/utilization", bad), 1).unwrap();
            assert!(sample.five_hour.is_none());
        }
        let over = usage_sample_from_body(&with("/seven_day/utilization", 140.into()), 1).unwrap();
        assert_eq!(over.seven_day.unwrap().used_percent, 100.0);
        let reason = usage_sample_from_body(
            &with("/extra_usage/disabled_reason", "org\u{1b}[2J".into()),
            1,
        )
        .unwrap();
        assert_eq!(reason.extra_usage.unwrap().disabled_reason, None);
        let reason = usage_sample_from_body(
            &with("/extra_usage/disabled_reason", "out_of_credits".into()),
            1,
        )
        .unwrap();
        assert_eq!(
            reason.extra_usage.unwrap().disabled_reason.as_deref(),
            Some("out_of_credits")
        );
        let empty = serde_json::json!({"five_hour": null, "seven_day": null, "extra_usage": null});
        assert!(usage_sample_from_body(&serde_json::to_vec(&empty).unwrap(), 1).is_none());
        assert!(usage_sample_from_body(b"[]", 1).is_none());
        assert!(usage_sample_from_body(b"not json", 1).is_none());
    }

    fn window(used_percent: f64, observed_ms: u64, source: UsageSource) -> UsageWindow {
        UsageWindow {
            used_percent,
            reset_secs: Some(9),
            observed_ms,
            source,
        }
    }

    /// BEY-7182 acceptance: stale usage cannot overwrite a newer sample. Each
    /// slot keeps the newer reading, a slot the sample omits keeps its age,
    /// and an older poll attempt never replaces the newer outcome.
    #[test]
    fn stale_usage_cannot_overwrite_a_newer_sample() {
        let mut usage = AccountUsage::default();
        assert!(usage.fold_sample(UsageSample {
            five_hour: Some(window(40.0, 2_000, UsageSource::UsageEndpoint)),
            seven_day: Some(window(70.0, 2_000, UsageSource::UsageEndpoint)),
            extra_usage: None,
        }));
        assert!(!usage.fold_sample(UsageSample {
            five_hour: Some(window(10.0, 1_000, UsageSource::UsageEndpoint)),
            seven_day: Some(window(11.0, 1_999, UsageSource::UsageEndpoint)),
            extra_usage: None,
        }));
        assert_eq!(usage.five_hour.as_ref().unwrap().used_percent, 40.0);
        assert_eq!(usage.seven_day.as_ref().unwrap().used_percent, 70.0);
        assert!(usage.fold_sample(UsageSample {
            five_hour: Some(window(45.0, 3_000, UsageSource::UsageEndpoint)),
            seven_day: None,
            extra_usage: None,
        }));
        assert_eq!(usage.five_hour.as_ref().unwrap().observed_ms, 3_000);
        assert_eq!(usage.seven_day.as_ref().unwrap().observed_ms, 2_000);
        assert!(!usage.fold_sample(UsageSample {
            five_hour: Some(window(1.0, u64::MAX, UsageSource::UsageEndpoint)),
            seven_day: None,
            extra_usage: None,
        }));
        let poll = |attempted_ms, result| UsagePoll {
            attempted_ms,
            result,
            http_status: None,
        };
        assert!(usage.note_poll(poll(5_000, UsagePollResult::Transport)));
        assert!(!usage.note_poll(poll(4_000, UsagePollResult::Recorded)));
        assert_eq!(
            usage.poll.as_ref().unwrap().result,
            UsagePollResult::Transport
        );
    }

    /// BEY-7182: headers are preferred only when strictly fresher than the
    /// endpoint reading, per window, with the header slot's own stamp.
    #[test]
    fn headers_are_preferred_only_when_fresher() {
        let info = RateLimitInfo {
            utilization_5h: Some(0.5),
            reset_5h: Some(77),
            window_5h_updated_ms: Some(2_500),
            utilization_7d: Some(0.25),
            updated_ms: 1_500,
            ..Default::default()
        };
        let header_5h = header_window(&info, OrdinaryWindow::FiveHour).unwrap();
        assert_eq!(header_5h.used_percent, 50.0);
        assert_eq!(header_5h.observed_ms, 2_500);
        assert_eq!(header_5h.source, UsageSource::ResponseHeaders);
        let header_7d = header_window(&info, OrdinaryWindow::SevenDay).unwrap();
        assert_eq!(
            header_7d.observed_ms, 1_500,
            "stamp-less slots use updated_ms"
        );

        let endpoint = window(30.0, 2_000, UsageSource::UsageEndpoint);
        assert_eq!(
            fresher_window(Some(&endpoint), Some(header_5h.clone())),
            Some(header_5h.clone()),
            "fresher headers win"
        );
        assert_eq!(
            fresher_window(Some(&endpoint), Some(header_7d.clone())),
            Some(endpoint.clone()),
            "older headers never displace the endpoint reading"
        );
        let tie = window(31.0, 2_000, UsageSource::ResponseHeaders);
        assert_eq!(
            fresher_window(Some(&endpoint), Some(tie)),
            Some(endpoint.clone())
        );
        assert_eq!(
            fresher_window(None, Some(header_7d.clone())),
            Some(header_7d)
        );
        assert_eq!(fresher_window(Some(&endpoint), None), Some(endpoint));
        assert_eq!(fresher_window(None, None), None);
        assert!(header_window(&RateLimitInfo::default(), OrdinaryWindow::FiveHour).is_none());
    }

    /// BEY-7182: the status object is scoped to the serving account, marks
    /// stale readings, keeps unknown windows null and never emits zero for
    /// them.
    #[test]
    fn account_usage_status_is_serving_account_scoped_and_marks_staleness() {
        let usage = AccountUsage {
            five_hour: Some(window(26.0, 1_000, UsageSource::UsageEndpoint)),
            seven_day: None,
            extra_usage: Some(ExtraUsage {
                is_enabled: Some(true),
                utilization_percent: Some(5.0),
                spend_limit_reached: Some(false),
                user_disabled: None,
                disabled_reason: None,
                observed_ms: 1_000,
            }),
            poll: Some(UsagePoll {
                attempted_ms: 2_000,
                result: UsagePollResult::Rejected,
                http_status: Some(503),
            }),
        };
        let fresh = account_usage_status(Some(&usage), None, 1_000 + USAGE_STALE_AFTER_MS);
        assert_eq!(fresh["scope"], "serving_account");
        assert_eq!(fresh["five_hour"]["used_percent"], 26.0);
        assert_eq!(fresh["five_hour"]["source"], "usage_endpoint");
        assert_eq!(fresh["five_hour"]["stale"], false);
        assert!(fresh["seven_day"].is_null(), "an unread window stays null");
        assert_eq!(fresh["extra_usage"]["is_enabled"], true);
        assert_eq!(fresh["poll"]["result"], "rejected");
        assert_eq!(fresh["poll"]["http_status"], 503);
        let stale = account_usage_status(Some(&usage), None, 1_001 + USAGE_STALE_AFTER_MS);
        assert_eq!(stale["five_hour"]["stale"], true);
        assert_eq!(stale["extra_usage"]["stale"], true);
        let none = account_usage_status(None, None, 5);
        assert_eq!(none["scope"], "serving_account");
        assert!(
            none["five_hour"].is_null() && none["extra_usage"].is_null() && none["poll"].is_null()
        );
    }

    /// BEY-7182: one tick records the ordinary windows and extra-usage state
    /// stamped with the request's send time (never after a concurrent header
    /// reading), and a failed tick keeps the readings while recording the
    /// failure.
    #[tokio::test]
    async fn a_tick_records_usage_truth_and_a_failed_tick_keeps_it_stale() {
        let (base, _) = serve_once(ok_usage()).await;
        let config = anthropic_config(base);
        let state = StateStore::new_empty();
        let outcome = poll_account(
            &client(),
            &config,
            &config.accounts[0],
            &live(Some(oauth("live-token", u64::MAX))),
            &state,
            1_000,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(outcome, PollOutcome::Recorded);
        let usage = state.account_usage("claude/a").unwrap();
        let five = usage.five_hour.clone().unwrap();
        assert_eq!(five.used_percent, 26.0);
        assert_eq!(five.observed_ms, 1_000, "stamped at the send time");
        assert_eq!(usage.seven_day.as_ref().unwrap().used_percent, 37.0);
        assert_eq!(usage.extra_usage.as_ref().unwrap().is_enabled, Some(false));
        assert_eq!(
            usage.poll.as_ref().unwrap().result,
            UsagePollResult::Recorded
        );

        let unavailable =
            b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                .to_vec();
        let (base, _) = serve_once(unavailable).await;
        let config = anthropic_config(base);
        let outcome = poll_account(
            &client(),
            &config,
            &config.accounts[0],
            &live(Some(oauth("live-token", u64::MAX))),
            &state,
            2_000,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(outcome, PollOutcome::Failed);
        let after = state.account_usage("claude/a").unwrap();
        assert_eq!(
            after.five_hour,
            Some(five),
            "a failed poll never replaces a reading"
        );
        assert_eq!(
            after.poll.as_ref().unwrap().result,
            UsagePollResult::Rejected
        );
        assert_eq!(after.poll.as_ref().unwrap().http_status, Some(503));
        assert_eq!(after.poll.as_ref().unwrap().attempted_ms, 2_000);
    }

    /// BEY-7182: the bootstrap read sends the bearer and OAuth beta to the
    /// serve path's upstream and records only the plan fields as distinct
    /// `bootstrap` evidence; identifiers in the same object are ignored.
    #[tokio::test]
    async fn bootstrap_plan_is_recorded_as_distinct_bootstrap_evidence() {
        let body = serde_json::to_vec(&serde_json::json!({
            "oauth_account": {
                "account_uuid": "00000000-0000-4000-8000-000000000000",
                "account_email": "someone@example.com",
                "organization_name": "Example",
                "organization_type": "claude_max",
                "organization_rate_limit_tier": "default_claude_max_20x",
                "user_rate_limit_tier": null
            },
            "additional_model_options": []
        }))
        .unwrap();
        let mut response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        response.extend_from_slice(&body);
        let (base, request_rx) = serve_once(response).await;
        let config = anthropic_config(format!("{base}/gateway"));
        let state = StateStore::new_empty();
        let outcome = poll_bootstrap(
            &client(),
            &config,
            &config.accounts[0],
            &live(Some(oauth("live-token", u64::MAX))),
            &state,
            1_000,
            &CancellationToken::new(),
        )
        .await;
        assert_eq!(outcome, BootstrapOutcome::Recorded);
        let observed = state.plan_observed("claude/a").unwrap();
        assert_eq!(
            observed.source,
            crate::provider::claude_plan::PlanObservationSource::Bootstrap
        );
        assert_eq!(observed.subscription_type.as_deref(), Some("max"));
        assert_eq!(
            observed.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );
        let request = request_rx.await.unwrap().to_ascii_lowercase();
        assert!(
            request.starts_with("get /gateway/api/claude_cli/bootstrap "),
            "{request}"
        );
        assert!(
            request.contains("authorization: bearer live-token\r\n"),
            "{request}"
        );
        assert!(
            request.contains("anthropic-beta: oauth-2025-04-20\r\n"),
            "{request}"
        );

        assert_eq!(
            poll_bootstrap(
                &client(),
                &config,
                &config.accounts[0],
                &live(Some(oauth("t", 1_000 + EXPIRY_MARGIN_MS))),
                &state,
                1_000,
                &CancellationToken::new(),
            )
            .await,
            BootstrapOutcome::Skipped,
            "an expiring bearer sends nothing"
        );
        assert!(bootstrap_plan_from_body(br#"{"oauth_account":null}"#).is_none());
        assert!(
            bootstrap_plan_from_body(br#"{"oauth_account":{"organization_type":" "}}"#).is_none()
        );
        assert!(bootstrap_plan_from_body(br#"{}"#).is_none());
        assert_eq!(
            bootstrap_plan_from_body(
                br#"{"oauth_account":{"organization_rate_limit_tier":"default_claude_max_5x"}}"#
            ),
            Some(BootstrapPlan {
                organization_type: None,
                organization_rate_limit_tier: Some("default_claude_max_5x".to_owned()),
            })
        );
    }
}
