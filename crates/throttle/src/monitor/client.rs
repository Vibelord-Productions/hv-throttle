//! Typed control-API client + background poller for the monitor.
//!
//! The wire structs here mirror the proxy's Fleet and local-v1 reserved
//! snapshots plus retained legacy response shapes (field name == wire name,
//! additive fields default so compatible older servers remain readable).
//!
//! One authenticated `reqwest::Client` is built by [`spawn_poller`] and shared
//! by independent Fleet and reserved-capacity loops; fetch results — including
//! failures — flow to the UI thread as [`Fetched`] messages over an unbounded
//! mpsc channel. The poller never panics.

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

use crate::state::now_ms_pub;

// ---------------------------------------------------------------------------
// /status wire structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct StatusResponse {
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub started_ms: u64,
    #[serde(default)]
    pub accounts: Vec<AccountStatus>,
    #[serde(default)]
    pub pinned_account: Option<String>,
    /// Retired per-flow class residue retained for rolling-upgrade wire
    /// compatibility. Current serving and monitor controls ignore it.
    #[serde(default)]
    pub flow_priority_overrides: std::collections::HashMap<String, String>,
    // The retired `priority_accounts` key is no longer read. Current servers
    // do not emit it; an older server's document that still carries it
    // decodes because unknown keys are ignored.
    /// Active operator overrides from the generic override store (key ->
    /// value: model/effort/thinking/speed/…). Only set keys appear; absent on
    /// older servers.
    #[serde(default)]
    pub overrides: std::collections::HashMap<String, String>,
    #[serde(default)]
    pub last_used_account: Option<String>,
    /// Newest first (200-entry ring on the server).
    #[serde(default)]
    pub recent_requests: Vec<ReqLog>,
    #[serde(default)]
    pub savings: Savings,
    #[serde(default)]
    pub classifier: Classifier,
    #[serde(default)]
    pub classifier_account: Option<String>,
    #[serde(default)]
    pub apparent_free: usize,
    #[serde(default)]
    pub effective_free: usize,
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub pressure: Pressure,
    /// Error-budget targets from server config (older servers omit → defaults).
    #[serde(default)]
    pub budgets: Budgets,
    /// Paid overflow lane summary; absent on older servers.
    #[serde(default)]
    pub overflow: Option<Overflow>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AccountStatus {
    /// Exact served-model observations; empty on older servers.
    #[serde(default)]
    pub model_usage: Vec<crate::model_usage::ModelUsage>,
    /// Last provider-reported Fable weekly limit; absent on older servers.
    #[serde(default)]
    pub fable_limit: Option<crate::provider::anthropic_usage::FableLimit>,
    /// BEY-7182: the serving Claude account's five-hour/seven-day usage truth
    /// (each window the fresher of the usage endpoint and response headers),
    /// extra-usage state and newest poll outcome. Serving-account evidence,
    /// never a caller allowance; null for other providers and absent on older
    /// servers.
    #[serde(default)]
    pub account_usage: Option<AccountUsageStatus>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub plan_type: Option<String>,
    /// DEF-625: `declared` or `default`; absent on older servers.
    #[serde(default)]
    pub plan_type_source: Option<String>,
    #[serde(default)]
    pub provider: String,
    /// "reauth_required"|"disabled"|"billing_past_due"|"billing_inactive"|
    /// "organization_blocked"|"unhealthy"|"exhausted"|"available"|"cooling"
    #[serde(default)]
    pub status: String,
    #[serde(default)]
    pub available: bool,
    #[serde(default)]
    pub disabled: bool,
    #[serde(default)]
    pub auth_failed: bool,
    #[serde(default)]
    pub billing_status: String,
    #[serde(default)]
    pub inference_access: String,
    #[serde(default)]
    pub access_blocked: bool,
    #[serde(default)]
    pub provider_error_code: Option<String>,
    #[serde(default)]
    pub access_checked_at_ms: u64,
    #[serde(default)]
    pub access_recheck_at_ms: u64,
    #[serde(default)]
    pub health_check_failed: bool,
    /// Canonical per-account plan verdict. `None` only when talking to an older
    /// daemon that predates the additive field.
    #[serde(default)]
    pub plan_health: Option<crate::plan_health::PlanHealth>,
    /// Durable definitive 401/403 run backing `plan_health`.
    #[serde(default)]
    pub failure_evidence: Option<crate::plan_health::AccountFailureTrack>,
    /// Canonical ordinary provider-window exhaustion. Additive; false on older
    /// servers that do not report the production Anthropic rejection shape.
    #[serde(default)]
    pub quota_exhausted: bool,
    /// Epoch seconds of the later currently exhausted ordinary window.
    #[serde(default)]
    pub exhaustion_reset: Option<u64>,
    #[serde(default)]
    pub cooldown_until_ms: u64,
    /// Per-model-family cooldown buckets currently cooling (family -> epoch-ms).
    /// A model-scoped 429 (e.g. Fable's ~50% weekly cap) lands here rather than
    /// on the account-wide `cooldown_until_ms`; drives the Fable pool bar.
    #[serde(default)]
    pub model_cooldowns: std::collections::HashMap<String, u64>,
    /// invalid_grant quarantine deadline from the token-refresh loop
    /// (0 = not quarantined / older server).
    #[serde(default)]
    pub quarantine_until_ms: u64,
    #[serde(default)]
    pub utilization_5h: f64,
    #[serde(default)]
    pub reset_5h: Option<u64>,
    #[serde(default)]
    pub status_5h: Option<String>,
    #[serde(default)]
    pub utilization_7d: f64,
    #[serde(default)]
    pub reset_7d: Option<u64>,
    #[serde(default)]
    pub status_7d: Option<String>,
    #[serde(default)]
    pub window_expires_ms: Option<u64>,
    #[serde(default)]
    pub tokens_used: Option<TokensUsed>,
    #[serde(default)]
    pub rate_limit: Option<RateLimit>,
    #[serde(default)]
    pub admission: Option<Admission>,
    /// Calibrated window caps; absent on older servers.
    #[serde(default)]
    pub capacity: Option<Capacity>,
    /// Provider-owned paid/reset resources for native Codex attachments.
    /// Absent on non-Codex accounts and older servers.
    #[serde(default)]
    pub codex_resources: Option<CodexResourceStatus>,
    /// Team attachment hint; null/absent on non-team accounts and older
    /// servers (schema-v4 additive, strategy doc §3.5 stage 1).
    #[serde(default)]
    pub team_id: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CodexResourceStatus {
    #[serde(default)]
    pub physical_credential_key: String,
    #[serde(default)]
    pub lifecycle: String,
    #[serde(default)]
    pub freshness: String,
    #[serde(default)]
    pub auth_freshness: String,
    #[serde(default)]
    pub observed_at_ms: Option<u64>,
    #[serde(default)]
    pub paid_credits: Option<CodexPaidCreditStatus>,
    #[serde(default)]
    pub earned_reset_credits_available: Option<u64>,
    #[serde(default)]
    pub nearest_reset_credit_expiry: Option<String>,
    #[serde(default)]
    pub resets_consumed_total: u64,
    #[serde(default)]
    pub latest_redemption_outcome: Option<String>,
    #[serde(default)]
    pub latest_redemption_at_ms: Option<u64>,
    #[serde(default)]
    pub last_error_code: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct CodexPaidCreditStatus {
    #[serde(default)]
    pub has_credits: bool,
    #[serde(default)]
    pub unlimited: bool,
    #[serde(default)]
    pub balance: Option<String>,
    #[serde(default)]
    pub unit: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct TokensUsed {
    #[serde(default)]
    pub input: u64,
    #[serde(default)]
    pub output: u64,
    #[serde(default)]
    pub total: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RateLimit {
    #[serde(default)]
    pub utilization_7d_oi: Option<f64>,
    #[serde(default)]
    pub status_7d_oi: Option<String>,
    #[serde(default)]
    pub reset_7d_oi: Option<u64>,
    #[serde(default)]
    pub utilization_5h: Option<f64>,
    #[serde(default)]
    pub reset_5h: Option<u64>,
    #[serde(default)]
    pub status_5h: Option<String>,
    #[serde(default)]
    pub utilization_7d: Option<f64>,
    #[serde(default)]
    pub reset_7d: Option<u64>,
    #[serde(default)]
    pub status_7d: Option<String>,
    #[serde(default)]
    pub representative_claim: Option<String>,
    /// BEY-7182: the serving account's provider overage status (`allowed` |
    /// `rejected`) and disabled reason from response headers, aged by
    /// `updated_ms`. Absent on older servers; never a caller allowance.
    #[serde(default)]
    pub overage_status: Option<String>,
    #[serde(default)]
    pub overage_disabled_reason: Option<String>,
    /// Provider-declared Kimi parallel-session entitlement.
    #[serde(default)]
    pub parallel_limit: Option<u32>,
    /// Provider-observed Kimi sessions, distinct from local admission in-flight.
    #[serde(default)]
    pub parallel_in_flight: Option<u32>,
    /// Provider-owned prepaid wallet facts; absent means no configured wallet.
    #[serde(default)]
    pub booster_wallet: Option<BoosterWalletStatus>,
    /// Declared duration in SECONDS of the provider window in the 5h slot
    /// (Codex `window_minutes` / `limit_window_seconds`). `None` when the
    /// source declared none and on older servers: never a constant.
    #[serde(default)]
    pub window_secs_5h: Option<u64>,
    /// The backend's own label for the window in the 5h slot (Codex
    /// `primary` / `secondary`); `None` when the source sent none.
    #[serde(default)]
    pub window_label_5h: Option<String>,
    /// See [`Self::window_secs_5h`], for the 7d slot.
    #[serde(default)]
    pub window_secs_7d: Option<u64>,
    /// See [`Self::window_label_5h`], for the 7d slot.
    #[serde(default)]
    pub window_label_7d: Option<String>,
    #[serde(default)]
    pub updated_ms: u64,
}

/// BEY-7182: `/status` `account_usage` for one Claude account.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AccountUsageStatus {
    /// Always `serving_account` on current servers.
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub five_hour: Option<UsageWindowStatus>,
    #[serde(default)]
    pub seven_day: Option<UsageWindowStatus>,
    #[serde(default)]
    pub extra_usage: Option<ExtraUsageStatus>,
    #[serde(default)]
    pub poll: Option<crate::provider::anthropic_usage::UsagePoll>,
}

/// One presented ordinary window with its source age.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct UsageWindowStatus {
    #[serde(default)]
    pub used_percent: f64,
    #[serde(default)]
    pub reset_secs: Option<u64>,
    #[serde(default)]
    pub observed_ms: u64,
    /// `usage_endpoint` | `response_headers`.
    #[serde(default)]
    pub source: String,
    /// The source's own staleness declaration (R2): `Some(true)` stale and
    /// `Some(false)` fresh at any age; `None` when the document carries no
    /// `stale` key, so the monitor's age fold decides.
    #[serde(default)]
    pub stale: Option<bool>,
}

/// The presented extra-usage (overage) state with its source age.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ExtraUsageStatus {
    #[serde(default)]
    pub is_enabled: Option<bool>,
    #[serde(default)]
    pub utilization_percent: Option<f64>,
    #[serde(default)]
    pub spend_limit_reached: Option<bool>,
    #[serde(default)]
    pub user_disabled: Option<bool>,
    #[serde(default)]
    pub disabled_reason: Option<String>,
    #[serde(default)]
    pub observed_ms: u64,
    #[serde(default)]
    pub stale: bool,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BoosterWalletStatus {
    #[serde(default)]
    pub balance_cents: Option<i64>,
    #[serde(default)]
    pub total_cents: i64,
    #[serde(default)]
    pub monthly_used_cents: Option<i64>,
    #[serde(default)]
    pub monthly_limit_cents: Option<i64>,
    #[serde(default)]
    pub monthly_limit_enabled: Option<bool>,
    #[serde(default)]
    pub currency: Option<String>,
}

/// AIMD admission state per account.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Admission {
    #[serde(default)]
    pub in_flight: u32,
    #[serde(default)]
    pub limit: f64,
    #[serde(default)]
    pub recent_429: f64,
    #[serde(default)]
    pub rpm: f64,
}

/// Calibrated per-account window-cap estimate (tokens per window).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Capacity {
    #[serde(default)]
    pub est_cap_5h: Option<f64>,
    #[serde(default)]
    pub est_cap_7d: Option<f64>,
    #[serde(default)]
    pub calibrated_5h: bool,
    #[serde(default)]
    pub calibrated_7d: bool,
    #[serde(default)]
    pub window_secs_5h: u64,
    #[serde(default)]
    pub window_secs_7d: u64,
}

/// Mirror of `PressureSnapshot` (phase as owned String on this side).
#[derive(Debug, Clone, Default, Deserialize)]
pub struct Pressure {
    #[serde(default)]
    pub phase: String,
    #[serde(default)]
    pub pressure: f64,
    #[serde(default)]
    pub spill_fraction: f64,
    #[serde(default)]
    pub queue_depth: usize,
    #[serde(default)]
    pub queue_capacity: usize,
    #[serde(default)]
    pub in_flight: usize,
    #[serde(default)]
    pub max_in_flight: usize,
    #[serde(default)]
    pub max_in_flight_per_trace: usize,
    #[serde(default)]
    pub overflow_in_flight: usize,
    #[serde(default)]
    pub overflow_max_in_flight: usize,
    #[serde(default)]
    pub overflow_queue_depth: usize,
    #[serde(default)]
    pub overflow_queue_timeout_total: u64,
    #[serde(default)]
    pub overflow_waits_total: u64,
    #[serde(default)]
    pub overflow_wait_ms_total: u64,
    #[serde(default)]
    pub overflow_wait_ms_max: u64,
    #[serde(default)]
    pub queue_rejected_total: u64,
    #[serde(default)]
    pub queue_timeout_total: u64,
    #[serde(default)]
    pub upstream_attempts_total: u64,
    #[serde(default)]
    pub upstream_429_total: u64,
    #[serde(default)]
    pub circuit_open_total: u64,
    #[serde(default)]
    pub open_remaining_ms: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Classifier {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub configured: bool,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub timeout_ms: u64,
    #[serde(default)]
    pub daily_budget_usd: f64,
    #[serde(default)]
    pub spend_today_usd: f64,
    #[serde(default)]
    pub reserved_today_usd: f64,
    #[serde(default)]
    pub max_concurrency: u64,
    #[serde(default)]
    pub available_concurrency: u64,
    #[serde(default)]
    pub max_rpm: u64,
    #[serde(default)]
    pub cache_entries: u64,
    #[serde(default)]
    pub circuit_open_until_ms: u64,
    /// Outcome-label → monotonic count (all 8 labels, 0 default server-side).
    #[serde(default)]
    pub outcomes: HashMap<String, u64>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Overflow {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub account: Option<String>,
    #[serde(default)]
    pub daily_budget_usd: f64,
    #[serde(default)]
    pub spend_today_usd: f64,
    #[serde(default)]
    pub reserved_today_usd: f64,
    /// Settled spend as a fraction of the daily budget (0.0 when unbudgeted).
    #[serde(default)]
    pub spent_fraction: f64,
    /// Highest 50/80/100% budget threshold already alerted today (0 = none).
    #[serde(default)]
    pub budget_alert_level_pct: u8,
    /// The daily cap the lane actually enforces today:
    /// `min(daily_budget_usd, emergency_ceiling_usd)` (DEF-136). Additive —
    /// `None` on older servers, never fabricated as `0`.
    #[serde(default)]
    pub effective_daily_budget_usd: Option<f64>,
    /// Operator emergency clamp on the paid lane; can only LOWER the budget,
    /// and `Some(0.0)` disables paid dispatch. `None` when unset or on older
    /// servers.
    #[serde(default)]
    pub emergency_ceiling_usd: Option<f64>,
    /// Advisory soft spend target — it alerts, it never refuses. `None` on
    /// older servers.
    #[serde(default)]
    pub soft_target_usd: Option<f64>,
    /// The physical account's real daily exposure: overflow spend plus the
    /// classifier's when both share one account (CAP-007). `None` on older
    /// servers.
    #[serde(default)]
    pub account_exposure_today_usd: Option<f64>,
}

/// Error-budget targets. Defaults mirror the server-side config defaults so
/// budgets still render against pre-v2 servers.
#[derive(Debug, Clone, Deserialize)]
pub struct Budgets {
    #[serde(default = "default_client_errors_per_hour")]
    pub client_errors_per_hour: f64,
    #[serde(default = "default_upstream_429_rate")]
    pub upstream_429_rate: f64,
    #[serde(default = "default_queue_timeouts_per_hour")]
    pub queue_timeouts_per_hour: f64,
}

fn default_client_errors_per_hour() -> f64 {
    0.0
}
fn default_upstream_429_rate() -> f64 {
    0.05
}
fn default_queue_timeouts_per_hour() -> f64 {
    10.0
}

impl Default for Budgets {
    fn default() -> Self {
        Self {
            client_errors_per_hour: default_client_errors_per_hour(),
            upstream_429_rate: default_upstream_429_rate(),
            queue_timeouts_per_hour: default_queue_timeouts_per_hour(),
        }
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct Savings {
    #[serde(default)]
    pub today_input: u64,
    #[serde(default)]
    pub today_output: u64,
    #[serde(default)]
    pub today_cost_usd: f64,
    #[serde(default)]
    pub week_input: u64,
    #[serde(default)]
    pub week_output: u64,
    #[serde(default)]
    pub week_cost_usd: f64,
    #[serde(default)]
    pub all_time_input: u64,
    #[serde(default)]
    pub all_time_output: u64,
    #[serde(default)]
    pub all_time_cost_usd: f64,
    /// Savings honesty (additive): settled paid API spend + the net figures.
    #[serde(default)]
    pub today_paid_usd: f64,
    #[serde(default)]
    pub week_paid_usd: f64,
    #[serde(default)]
    pub all_time_paid_usd: f64,
    #[serde(default)]
    pub today_net_usd: f64,
    #[serde(default)]
    pub week_net_usd: f64,
    #[serde(default)]
    pub all_time_net_usd: f64,
}

/// One entry of `recent_requests` — all `RequestLog` fields incl. the v2 ones.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReqLog {
    #[serde(default)]
    pub ts_ms: u64,
    #[serde(default)]
    pub account: String,
    /// Served model.
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub status: u16,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    /// Output established at the downstream body-consumer boundary. `None`
    /// is unknown (including predecessor rows); `Some(0)` is observed zero.
    #[serde(default)]
    pub delivered_output_tokens: Option<u64>,
    /// Cache-READ prompt tokens (DEF-135); absent on pre-fix daemons.
    #[serde(default)]
    pub cache_read_tokens: u64,
    /// Cache-WRITE prompt tokens (DEF-135); absent on pre-fix daemons.
    #[serde(default)]
    pub cache_creation_tokens: u64,
    #[serde(default)]
    pub duration_ms: u64,
    #[serde(default)]
    pub classifier: bool,
    #[serde(default)]
    pub trace: String,
    /// Client-requested model before overrides/fallbacks ("" = unknown).
    #[serde(default)]
    pub requested_model: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub parent_agent_id: String,
    /// Served on the API overflow (paid) lane.
    #[serde(default)]
    pub paid: bool,
    /// Dispatched at `speed:"fast"` (fast mode — priced at the fast rate).
    #[serde(default)]
    pub fast: bool,
    /// Time to first upstream body byte (0 = unknown).
    #[serde(default)]
    pub ttfb_ms: u64,
    /// Additive request lineage (BEY-7192): request id, attempt, scoped turn
    /// key, request class, cache TTL class, route reason and settlement
    /// status. Absent from older daemons.
    #[serde(default)]
    pub lineage: Option<crate::inference_outcome::RequestLineage>,
}

impl ReqLog {
    /// The four billable token classes this row carries, ready for pricing.
    pub fn token_spend(&self) -> crate::pricing::TokenSpend {
        crate::pricing::TokenSpend {
            input: self.input_tokens,
            cache_read: self.cache_read_tokens,
            cache_creation: self.cache_creation_tokens,
            cache_creation_1h: 0,
            output: self.output_tokens,
        }
    }
}

// ---------------------------------------------------------------------------
// /throughput wire structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ThroughputResponse {
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub bucket_secs: u64,
    #[serde(default)]
    pub window_secs: u64,
    /// Server wall clock at response time (0 on older servers). Buckets are
    /// stamped with the SERVER's clock — anchor bucket-minute math to this.
    #[serde(default)]
    pub now_ms: u64,
    /// Oldest → newest; all-zero buckets may be omitted (do not assume density).
    #[serde(default)]
    pub buckets: Vec<WireBucket>,
    #[serde(default)]
    pub totals: WireBucket,
}

impl WireBucket {
    /// Prompt tokens across both lanes, cached and uncached.
    pub fn total_in(&self) -> u64 {
        self.sub_in
            .saturating_add(self.sub_cache_in)
            .saturating_add(self.paid_in)
            .saturating_add(self.paid_cache_in)
    }

    /// Completion tokens across both lanes.
    pub fn total_out(&self) -> u64 {
        self.sub_out.saturating_add(self.paid_out)
    }

    /// Every token processed in this bucket.
    pub fn total_tokens(&self) -> u64 {
        self.total_in().saturating_add(self.total_out())
    }

    /// Subscription-lane tokens, all classes.
    pub fn sub_tokens(&self) -> u64 {
        self.sub_in
            .saturating_add(self.sub_cache_in)
            .saturating_add(self.sub_out)
    }

    /// Paid-lane tokens, all classes.
    pub fn paid_tokens(&self) -> u64 {
        self.paid_in
            .saturating_add(self.paid_cache_in)
            .saturating_add(self.paid_out)
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WireBucket {
    /// Bucket start, epoch secs, minute aligned (0 in `totals`).
    #[serde(default)]
    pub ts: u64,
    #[serde(default)]
    pub sub_in: u64,
    /// Cache-read + cache-write prompt tokens, subscription lane. Absent on
    /// pre-0.6.23 daemons, where it reads 0 and the pool simply looks as
    /// understated as it did before (DEF-137).
    #[serde(default)]
    pub sub_cache_in: u64,
    #[serde(default)]
    pub sub_out: u64,
    #[serde(default)]
    pub paid_in: u64,
    /// Cache-read + cache-write prompt tokens, paid lane. See `sub_cache_in`.
    #[serde(default)]
    pub paid_cache_in: u64,
    #[serde(default)]
    pub paid_out: u64,
    #[serde(default)]
    pub reqs: u64,
    #[serde(default)]
    pub paid_reqs: u64,
    #[serde(default)]
    pub warm_paid_reqs: u64,
    #[serde(default)]
    pub attempts: u64,
    #[serde(default)]
    pub n429: u64,
    #[serde(default)]
    pub n5xx: u64,
    #[serde(default)]
    pub client_errors: u64,
    #[serde(default)]
    pub paid_usd: f64,
    #[serde(default)]
    pub ttfb_p50_ms: u64,
    #[serde(default)]
    pub ttfb_p95_ms: u64,
}

// ---------------------------------------------------------------------------
// /sessions wire structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct SessionsResponse {
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default)]
    pub sessions: Vec<WireSession>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct WireSession {
    #[serde(default)]
    pub key: String,
    #[serde(default)]
    pub trace: String,
    #[serde(default)]
    pub session_id: String,
    #[serde(default)]
    pub agent_id: String,
    #[serde(default)]
    pub parent_agent_id: String,
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub model: String,
    #[serde(default)]
    pub requested_model: String,
    #[serde(default)]
    pub req_count: u64,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
    #[serde(default)]
    pub tok_per_min: f64,
    #[serde(default)]
    pub usd_per_hour: f64,
    #[serde(default)]
    pub paid_count: u64,
    #[serde(default)]
    pub classifier_count: u64,
    #[serde(default)]
    pub downgraded_5m: u64,
    #[serde(default)]
    pub first_ts_ms: u64,
    #[serde(default)]
    pub last_ts_ms: u64,
}

// ---------------------------------------------------------------------------
// /ready (aggregate) wire structs
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ReadyResponse {
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub pools: HashMap<String, PoolReady>,
    #[serde(default)]
    pub version: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct PoolReady {
    #[serde(default)]
    pub ready: bool,
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub configured_subscriptions: usize,
    #[serde(default)]
    pub usable_subscriptions: usize,
    #[serde(default)]
    pub exhausted_subscriptions: usize,
    #[serde(default)]
    pub auth_failed_subscriptions: usize,
    #[serde(default)]
    pub disabled_subscriptions: usize,
    #[serde(default)]
    pub billing_blocked_subscriptions: usize,
    #[serde(default)]
    pub organization_blocked_subscriptions: usize,
    #[serde(default)]
    pub unhealthy_subscriptions: usize,
    #[serde(default)]
    pub overflow_ready: bool,
    #[serde(default)]
    pub pressure: Pressure,
    #[serde(default)]
    pub version: String,
}

// ---------------------------------------------------------------------------
// /v1/fleet/snapshot — authoritative reconciler-free Fleet wire model
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FleetMonitorSnapshot {
    #[serde(default)]
    pub schema: String,
    #[serde(default)]
    pub version: u32,
    #[serde(default)]
    pub snapshot_id: String,
    #[serde(default)]
    pub generated_ms: u64,
    #[serde(default)]
    pub history_window: String,
    #[serde(default)]
    pub event_cursor: String,
    #[serde(default)]
    pub events: Vec<FleetEventSnapshot>,
    #[serde(default)]
    pub pools: BTreeMap<String, FleetPoolSnapshot>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FleetEventSnapshot {
    #[serde(default)]
    pub cursor: u64,
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub lane: String,
    #[serde(default)]
    pub level: String,
    #[serde(default)]
    pub kind: String,
    #[serde(default)]
    pub message: String,
    #[serde(default)]
    pub at_ms: u64,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FleetPoolSnapshot {
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub status: StatusResponse,
    #[serde(default)]
    pub sessions: FleetSessionsResponse,
    #[serde(default)]
    pub throughput_1h: ThroughputResponse,
    #[serde(default)]
    pub throughput: Option<ThroughputResponse>,
    #[serde(default)]
    pub capacity_evidence: FleetCapacityEvidence,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FleetCapacityEvidence {
    #[serde(default)]
    pub admission: Option<AdmissionTargetEvidence>,
    #[serde(default)]
    pub quota_sustainability: Vec<QuotaSustainabilityEvidence>,
    #[serde(default)]
    pub demonstrated_peak: RateEvidence,
    #[serde(default)]
    pub burst_range: BurstRangeEvidence,
    #[serde(default)]
    pub delivered_goodput: OptionalRateEvidence,
    #[serde(default)]
    pub confidence: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct AdmissionTargetEvidence {
    #[serde(default)]
    pub account_concurrency: u32,
    #[serde(default)]
    pub starts_per_min_per_account: u32,
    #[serde(default)]
    pub knowledge: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct QuotaSustainabilityEvidence {
    #[serde(default)]
    pub account: String,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub utilization_5h: Option<f64>,
    #[serde(default)]
    pub reset_5h: Option<u64>,
    #[serde(default)]
    pub utilization_7d: Option<f64>,
    #[serde(default)]
    pub reset_7d: Option<u64>,
    #[serde(default)]
    pub sustainable_tok_per_min: Option<f64>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct RateEvidence {
    #[serde(default)]
    pub tok_per_min: f64,
    #[serde(default)]
    pub history_window_secs: u64,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct OptionalRateEvidence {
    /// `None` is an explicit unknown, not zero: one or more in-window
    /// generation terminals lacked downstream delivery evidence.
    #[serde(default)]
    pub tok_per_min: Option<f64>,
    #[serde(default)]
    pub history_window_secs: u64,
    #[serde(default)]
    pub source: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct BurstRangeEvidence {
    #[serde(default)]
    pub lower_tok_per_min: f64,
    #[serde(default)]
    pub upper_tok_per_min: Option<f64>,
    #[serde(default)]
    pub state: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct FleetSessionsResponse {
    #[serde(default)]
    pub pool: String,
    #[serde(default)]
    pub now_ms: u64,
    #[serde(default)]
    pub sessions: Vec<WireSession>,
    /// Deprecated descriptive labels retained for older monitor clients. They
    /// have no live or shadow scheduling authority and are emitted empty by
    /// current servers.
    #[serde(default)]
    pub tiers: BTreeMap<String, String>,
    /// Deprecated flow-priority tags retained for compatibility. Whole-pool
    /// serving does not consult them.
    #[serde(default)]
    pub slot_overrides: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ServiceTierSnapshot {
    /// Deprecated descriptive session-label summary. Current servers emit no
    /// rows and the UI renders one provider-pool queue.
    #[serde(default)]
    pub tier: String,
    #[serde(default)]
    pub rank: u32,
    #[serde(default)]
    pub policy: String,
    #[serde(default)]
    pub active_sessions: usize,
    #[serde(default)]
    pub delivered_tok_per_min: f64,
}

// ---------------------------------------------------------------------------
// /v1/reserved-capacity/snapshot — independent reserved-capacity wire model
// ---------------------------------------------------------------------------

/// Read-only local-v1 reserved-capacity projection. These client-side types
/// intentionally mirror `reserved_capacity::wire` instead of importing it:
/// the monitor feature remains an observer, and can keep rendering the last
/// understood projection if a future daemon adds fields.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ReservedCapacitySnapshot {
    pub schema: String,
    pub projection_version: u32,
    pub generation: u64,
    pub generated_at: String,
    pub source_updated_at: String,
    pub stale_ms: u64,
    pub event_cursor: u64,
    pub events_truncated: bool,
    #[serde(default)]
    pub burn_bucket_secs: u64,
    pub pools: Vec<ReservedPoolSnapshot>,
    pub bookings: Vec<ReservedBookingSnapshot>,
    pub burn: Vec<ReservedBurnBucket>,
    pub events: Vec<ReservedCapacityEvent>,
    pub alerts: Vec<ReservedCapacityAlert>,
}

const RESERVED_CAPACITY_SCHEMA_V1: &str = "throttle.reserved-capacity.v1";
const RESERVED_CAPACITY_PROJECTION_VERSION_V1: u32 = 1;

/// Return the compatibility failure that makes a reserved projection unsafe
/// for this monitor to interpret. Additive fields remain forward-compatible,
/// but a projection-version change can redefine an existing field and must
/// fail closed at both the HTTP and model ingestion boundaries.
pub(crate) fn reserved_snapshot_incompatibility(
    snapshot: &ReservedCapacitySnapshot,
) -> Option<String> {
    if snapshot.schema != RESERVED_CAPACITY_SCHEMA_V1 {
        return Some(format!(
            "daemon snapshot schema is not {RESERVED_CAPACITY_SCHEMA_V1}"
        ));
    }
    if snapshot.projection_version != RESERVED_CAPACITY_PROJECTION_VERSION_V1 {
        return Some(format!(
            "daemon reserved-capacity projection version {} is incompatible; expected {}",
            snapshot.projection_version, RESERVED_CAPACITY_PROJECTION_VERSION_V1
        ));
    }
    None
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ReservedPoolSnapshot {
    pub pool_id: String,
    pub provider: String,
    pub status: String,
    pub generation: u64,
    pub allowed_models: Vec<String>,
    pub day_key: String,
    pub epoch_start: String,
    pub authorized_micros: u64,
    pub unbooked_available_micros: u64,
    pub booking_remaining_micros: u64,
    pub active_holds_micros: u64,
    pub committed_final_micros: u64,
    pub provisional_micros: u64,
    pub released_history_micros: u64,
    pub concurrency_ceiling: u64,
    pub booked_slots: u64,
    pub starts_ceiling: u64,
    pub booked_starts: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ReservedBookingSnapshot {
    pub schema: String,
    pub version: u32,
    pub server_utc: String,
    pub request_id: String,
    pub commitment_kind: String,
    pub booking_id: String,
    pub authority_id: String,
    pub pool_id: String,
    pub pool_generation: u64,
    pub provider: String,
    pub model: String,
    pub day_key: String,
    pub epoch_start: String,
    pub end_at: String,
    pub original_hold_micros: u64,
    pub remaining_micros: u64,
    pub active_dispatch_holds_micros: u64,
    pub committed_final_micros: u64,
    pub provisional_consumed_micros: u64,
    pub released_micros: u64,
    pub concurrency_slots: u64,
    pub starts_reserved: u64,
    pub starts_held: u64,
    pub starts_consumed: u64,
    pub active_dispatches: u64,
    pub state: String,
    pub resource_version: u64,
    pub epoch_closed: bool,
    pub conditions: Vec<String>,
    pub created_at: String,
    pub updated_at: String,
    pub terminal_at: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ReservedBurnBucket {
    pub pool_id: String,
    pub day_key: String,
    pub bucket_start: String,
    #[serde(default)]
    pub bucket_start_ms: u64,
    pub unbooked_available_micros: u64,
    pub booking_remaining_micros: u64,
    pub active_holds_micros: u64,
    pub committed_final_micros: u64,
    pub provisional_micros: u64,
    pub released_history_micros: u64,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ReservedCapacityEvent {
    pub seq: u64,
    pub booking_id: Option<String>,
    pub pool_id: Option<String>,
    pub kind: String,
    pub resource_version: Option<u64>,
    pub payload: serde_json::Value,
    pub created_at: String,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct ReservedCapacityAlert {
    pub code: String,
    pub pool_id: Option<String>,
    pub booking_id: Option<String>,
    pub message: String,
}

// ---------------------------------------------------------------------------
// Poller
// ---------------------------------------------------------------------------

/// Which control endpoint a [`Fetched::Error`] refers to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    FleetSnapshot,
    ReservedSnapshot,
    Status,
    Sessions,
    Throughput,
    Ready,
}

/// A completed poll: either a parsed payload or a typed failure. Failures
/// with `connect: true` mean the server is unreachable (connect/timeout);
/// `connect: false` means it answered but the request failed (e.g. 404 on an
/// older server that lacks the endpoint).
pub enum Fetched {
    FleetSnapshot(Box<FleetMonitorSnapshot>),
    ReservedSnapshot(Box<ReservedCapacitySnapshot>),
    ReservedIncompatible {
        status: Option<u16>,
        message: String,
    },
    IncompatibleDaemon {
        status: Option<u16>,
        message: String,
    },
    Status(Box<StatusResponse>),
    Sessions(SessionsResponse),
    Throughput(ThroughputResponse),
    Ready(ReadyResponse),
    Error {
        endpoint: Endpoint,
        connect: bool,
    },
}

/// UI-mutable poller knobs. The poller re-reads this every 250ms tick.
#[derive(Debug, Clone)]
pub struct PollerConfig {
    /// "claude" | "codex" | "kimi" | "deepseek" | "muse-code" | "zai".
    pub pool: String,
    /// Traffic-tab window label ("15m"|"1h"|"6h"|"24h"|"3d"|"7d").
    pub window: &'static str,
    /// Set by the UI on 'r'; the poller clears it and refetches everything.
    pub force_refresh: bool,
}

impl Default for PollerConfig {
    fn default() -> Self {
        Self {
            pool: "claude".to_owned(),
            window: "1h",
            force_refresh: false,
        }
    }
}

pub struct PollerHandle {
    pub config: Arc<Mutex<PollerConfig>>,
    handles: Vec<tokio::task::JoinHandle<()>>,
}

impl PollerHandle {
    /// Stop the background poll tasks (they also stop on their own when the
    /// receiving end of the channel is dropped).
    pub fn abort(&self) {
        for handle in &self.handles {
            handle.abort();
        }
    }
}

#[derive(Default)]
struct Due {
    snapshot: u64,
}

pub(crate) const SNAPSHOT_EVERY_MS: u64 = 1_000;
const RESERVED_SNAPSHOT_EVERY_MS: u64 = 1_000;

/// Advance the snapshot schedule only when the wall-clock reading and its next
/// deadline are representable. Invalid readings leave `due` unchanged so a
/// later valid clock can recover instead of hot-polling the HTTP endpoint.
fn poll_due(due: &mut u64, now: u64, interval_ms: u64) -> bool {
    if now == u64::MAX || now < *due {
        return false;
    }
    let Some(next_snapshot) = now.checked_add(interval_ms) else {
        return false;
    };
    *due = next_snapshot;
    true
}

fn snapshot_poll_due(due: &mut Due, now: u64) -> bool {
    poll_due(&mut due.snapshot, now, SNAPSHOT_EVERY_MS)
}

fn reserved_snapshot_poll_due(due: &mut u64, now: u64) -> bool {
    poll_due(due, now, RESERVED_SNAPSHOT_EVERY_MS)
}

/// Spawn two independent snapshot loops sharing one authenticated HTTP client.
/// Fleet truth comes from `/v1/fleet/snapshot`; local-v1 reserved-capacity truth
/// comes from its own bounded projection and keeps polling if Fleet is missing
/// or slow.
pub fn spawn_poller(
    base: String,
    token: Option<String>,
    tx: tokio::sync::mpsc::UnboundedSender<Fetched>,
) -> PollerHandle {
    let config = Arc::new(Mutex::new(PollerConfig::default()));
    let base = base.trim_end_matches('/').to_owned();
    // N1: authenticate every monitor request.
    let mut default_headers = reqwest::header::HeaderMap::new();
    if let Some(token) = token.as_deref() {
        if let Ok(value) = reqwest::header::HeaderValue::from_str(token) {
            default_headers.insert("x-api-key", value);
        }
    }
    let client = match reqwest::Client::builder()
        // 15s, not 3s: the FIRST Fleet snapshot build after a daemon
        // (re)start can still take multiple seconds. Reserved requests apply
        // their own shorter per-request timeout on the independent loop.
        .timeout(Duration::from_secs(15))
        .default_headers(default_headers)
        .build()
    {
        Ok(client) => client,
        Err(err) => {
            tracing::error!(error = %err, "monitor poller: failed to build http client");
            for endpoint in [Endpoint::FleetSnapshot, Endpoint::ReservedSnapshot] {
                let _ = tx.send(Fetched::Error {
                    endpoint,
                    connect: true,
                });
            }
            return PollerHandle {
                config,
                handles: Vec::new(),
            };
        }
    };

    // Whichever loop observes the UI's one-shot flag fans it out to both
    // endpoint loops. This preserves `r` as "refresh everything" without
    // making one slow endpoint the coordinator for the other.
    let fleet_force = Arc::new(AtomicBool::new(false));
    let reserved_force = Arc::new(AtomicBool::new(false));

    let fleet_cfg = config.clone();
    let fleet_force_for_task = fleet_force.clone();
    let reserved_force_for_fleet = reserved_force.clone();
    let fleet_client = client.clone();
    let fleet_base = base.clone();
    let fleet_tx = tx.clone();
    let fleet_handle = tokio::spawn(async move {
        let mut due = Due::default();
        let mut event_cursor = String::new();
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if fleet_tx.is_closed() {
                break;
            }
            let window = {
                let mut c = fleet_cfg.lock();
                if c.force_refresh {
                    c.force_refresh = false;
                    fleet_force_for_task.store(true, Ordering::Release);
                    reserved_force_for_fleet.store(true, Ordering::Release);
                }
                c.window
            };
            if fleet_force_for_task.swap(false, Ordering::AcqRel) {
                due = Due::default();
            }
            let now = now_ms_pub();
            if snapshot_poll_due(&mut due, now) {
                let url = format!(
                    "{fleet_base}/v1/fleet/snapshot?history_window={window}&events_after={event_cursor}"
                );
                match fetch_fleet_snapshot(&fleet_client, &url).await {
                    Ok(snapshot) => {
                        event_cursor = snapshot.event_cursor.clone();
                        let _ = fleet_tx.send(Fetched::FleetSnapshot(Box::new(snapshot)));
                    }
                    Err(SnapshotFetchError::Connection) => {
                        let _ = fleet_tx.send(Fetched::Error {
                            endpoint: Endpoint::FleetSnapshot,
                            connect: true,
                        });
                    }
                    Err(SnapshotFetchError::Incompatible { status, message }) => {
                        let _ = fleet_tx.send(Fetched::IncompatibleDaemon { status, message });
                    }
                    Err(SnapshotFetchError::Http) => {
                        let _ = fleet_tx.send(Fetched::Error {
                            endpoint: Endpoint::FleetSnapshot,
                            connect: false,
                        });
                    }
                }
            }
        }
    });

    let reserved_cfg = config.clone();
    let reserved_force_for_task = reserved_force;
    let fleet_force_for_reserved = fleet_force;
    let reserved_handle = tokio::spawn(async move {
        let mut due = 0u64;
        let mut event_cursor = 0u64;
        let mut interval = tokio::time::interval(Duration::from_millis(250));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if tx.is_closed() {
                break;
            }
            {
                let mut c = reserved_cfg.lock();
                if c.force_refresh {
                    c.force_refresh = false;
                    fleet_force_for_reserved.store(true, Ordering::Release);
                    reserved_force_for_task.store(true, Ordering::Release);
                }
            }
            if reserved_force_for_task.swap(false, Ordering::AcqRel) {
                due = 0;
            }
            let now = now_ms_pub();
            if !reserved_snapshot_poll_due(&mut due, now) {
                continue;
            }
            let url = format!("{base}/v1/reserved-capacity/snapshot?events_after={event_cursor}");
            match fetch_reserved_snapshot(&client, &url).await {
                Ok(snapshot) => {
                    event_cursor = snapshot.event_cursor;
                    let _ = tx.send(Fetched::ReservedSnapshot(Box::new(snapshot)));
                }
                Err(error) => {
                    let _ = tx.send(reserved_failure_event(error));
                }
            }
        }
    });

    PollerHandle {
        config,
        handles: vec![fleet_handle, reserved_handle],
    }
}

enum SnapshotFetchError {
    Connection,
    Http,
    Incompatible {
        status: Option<u16>,
        message: String,
    },
}

async fn fetch_fleet_snapshot(
    client: &reqwest::Client,
    url: &str,
) -> Result<FleetMonitorSnapshot, SnapshotFetchError> {
    let response = client.get(url).send().await.map_err(|error| {
        if error.is_connect() || error.is_timeout() {
            SnapshotFetchError::Connection
        } else {
            SnapshotFetchError::Http
        }
    })?;
    let status = response.status();
    if !status.is_success() {
        let body = response.json::<serde_json::Value>().await.ok();
        let code = body
            .as_ref()
            .and_then(|v| v.pointer("/error/code"))
            .and_then(serde_json::Value::as_str);
        let message = body
            .as_ref()
            .and_then(|v| v.pointer("/error/message"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or("daemon does not provide the authoritative Fleet v1 snapshot")
            .to_string();
        if status == reqwest::StatusCode::NOT_FOUND
            || status == reqwest::StatusCode::UPGRADE_REQUIRED
            || matches!(code, Some("fleet_snapshot_unavailable"))
        {
            return Err(SnapshotFetchError::Incompatible {
                status: Some(status.as_u16()),
                message,
            });
        }
        return Err(SnapshotFetchError::Http);
    }
    let snapshot = response
        .json::<FleetMonitorSnapshot>()
        .await
        .map_err(|error| SnapshotFetchError::Incompatible {
            status: Some(status.as_u16()),
            message: format!("invalid Fleet monitor snapshot: {error}"),
        })?;
    if snapshot.schema != "throttle.fleet.v1" || snapshot.version != 1 {
        return Err(SnapshotFetchError::Incompatible {
            status: Some(status.as_u16()),
            message: "daemon snapshot schema is not throttle.fleet.v1 version 1".to_string(),
        });
    }
    Ok(snapshot)
}

#[derive(Debug, PartialEq, Eq)]
enum ReservedFetchError {
    Connection,
    Http,
    Incompatible {
        status: Option<u16>,
        message: String,
    },
}

fn reserved_failure_event(error: ReservedFetchError) -> Fetched {
    match error {
        ReservedFetchError::Connection => Fetched::Error {
            endpoint: Endpoint::ReservedSnapshot,
            connect: true,
        },
        ReservedFetchError::Http => Fetched::Error {
            endpoint: Endpoint::ReservedSnapshot,
            connect: false,
        },
        ReservedFetchError::Incompatible { status, message } => {
            Fetched::ReservedIncompatible { status, message }
        }
    }
}

async fn fetch_reserved_snapshot(
    client: &reqwest::Client,
    url: &str,
) -> Result<ReservedCapacitySnapshot, ReservedFetchError> {
    let response = client
        .get(url)
        .timeout(Duration::from_secs(3))
        .send()
        .await
        .map_err(|error| {
            if error.is_connect() || error.is_timeout() {
                ReservedFetchError::Connection
            } else {
                ReservedFetchError::Http
            }
        })?;
    let status = response.status();
    if !status.is_success() {
        return Err(ReservedFetchError::Http);
    }
    let snapshot = response
        .json::<ReservedCapacitySnapshot>()
        .await
        .map_err(|error| ReservedFetchError::Incompatible {
            status: Some(status.as_u16()),
            message: format!("invalid reserved-capacity snapshot: {error}"),
        })?;
    if let Some(message) = reserved_snapshot_incompatibility(&snapshot) {
        return Err(ReservedFetchError::Incompatible {
            status: Some(status.as_u16()),
            message,
        });
    }
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snapshot_poll_schedule_refuses_invalid_wall_time_without_hot_polling() {
        let mut due = Due::default();
        let mut reserved_due = 0;
        let near_overflow = u64::MAX - SNAPSHOT_EVERY_MS + 1;
        let mut fleet_dispatches = 0;
        let mut reserved_dispatches = 0;

        for now in [u64::MAX, near_overflow, u64::MAX, near_overflow] {
            if snapshot_poll_due(&mut due, now) {
                fleet_dispatches += 1;
            }
            if reserved_snapshot_poll_due(&mut reserved_due, now) {
                reserved_dispatches += 1;
            }
        }
        assert_eq!(
            fleet_dispatches, 0,
            "invalid clocks must not dispatch Fleet HTTP"
        );
        assert_eq!(
            reserved_dispatches, 0,
            "invalid clocks must not dispatch reserved HTTP"
        );
        assert_eq!(due.snapshot, 0, "invalid clocks must not poison recovery");
        assert_eq!(
            reserved_due, 0,
            "invalid clocks must not poison reserved recovery"
        );

        for now in [4_000, 4_000] {
            if snapshot_poll_due(&mut due, now) {
                fleet_dispatches += 1;
            }
            if reserved_snapshot_poll_due(&mut reserved_due, now) {
                reserved_dispatches += 1;
            }
        }
        assert_eq!(
            fleet_dispatches, 1,
            "a valid clock schedules exactly one Fleet poll"
        );
        assert_eq!(
            reserved_dispatches, 1,
            "a valid clock schedules exactly one reserved poll"
        );
        assert_eq!(due.snapshot, 4_000 + SNAPSHOT_EVERY_MS);
        assert_eq!(reserved_due, 4_000 + RESERVED_SNAPSHOT_EVERY_MS);
    }

    #[test]
    fn snapshot_poll_schedule_source_binding_rejects_unchecked_sabotage() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("if snapshot_poll_due(&mut due, now)")
                && production.contains("if !reserved_snapshot_poll_due(&mut due, now)")
                && production.contains("if now == u64::MAX || now < *due")
                && production.contains("now.checked_add(interval_ms)")
                && production.contains("poll_due(&mut due.snapshot, now, SNAPSHOT_EVERY_MS)")
                && production.contains("poll_due(due, now, RESERVED_SNAPSHOT_EVERY_MS)")
                && !production.contains("due.snapshot = now + SNAPSHOT_EVERY_MS")
                && !production.contains("due = now + RESERVED_SNAPSHOT_EVERY_MS")
        }

        let source = include_str!("client.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            (
                "if snapshot_poll_due(&mut due, now)",
                "if now >= due.snapshot",
            ),
            (
                "if !reserved_snapshot_poll_due(&mut due, now)",
                "if now < due",
            ),
            (
                "now.checked_add(interval_ms)",
                "Some(now.wrapping_add(interval_ms))",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(sabotaged, source, "sabotage premise missing: {needle}");
            assert!(
                !contract(&sabotaged),
                "unchecked scheduling sabotage must turn the detector red: {needle}"
            );
        }
    }

    #[test]
    fn status_deserializes_with_missing_optional_fields() {
        // An older /status payload: no budgets/overflow/capacity, no new
        // RequestLog fields — everything must default cleanly.
        let raw = serde_json::json!({
            "version": "0.3.4",
            "started_ms": 123u64,
            "accounts": [{
                "name": "claude/main",
                "provider": "anthropic",
                "status": "available",
                "available": true,
                "utilization_5h": 0.42,
                "admission": {"in_flight": 1, "limit": 8.3, "recent_429": 0.1, "rpm": 17.0},
            }],
            "recent_requests": [{
                "ts_ms": 1u64, "account": "claude/main", "model": "claude-fable-5",
                "status": 200, "input_tokens": 10u64, "output_tokens": 20u64,
                "duration_ms": 900u64
            }],
            "pool": "claude",
            "pressure": {"phase": "closed", "pressure": 0.1, "spill_fraction": 0.0,
                "queue_depth": 0, "queue_capacity": 64, "in_flight": 2,
                "max_in_flight": 64, "max_in_flight_per_trace": 16,
                "overflow_in_flight": 0, "overflow_max_in_flight": 16,
                "queue_rejected_total": 0, "queue_timeout_total": 0,
                "upstream_attempts_total": 5, "upstream_429_total": 1,
                "circuit_open_total": 0, "open_remaining_ms": 0},
        });
        let st: StatusResponse = serde_json::from_value(raw).unwrap();
        assert_eq!(st.pool, "claude");
        assert_eq!(st.accounts.len(), 1);
        assert!(st.accounts[0].capacity.is_none());
        assert!(st.overflow.is_none());
        // Budgets default to the config defaults, not zeros.
        assert!((st.budgets.upstream_429_rate - 0.05).abs() < 1e-9);
        assert!((st.budgets.queue_timeouts_per_hour - 10.0).abs() < 1e-9);
        let r = &st.recent_requests[0];
        assert_eq!(r.requested_model, "");
        assert!(!r.paid);
        assert_eq!(r.ttfb_ms, 0);
        assert_eq!(r.delivered_output_tokens, None);
        assert_eq!(st.pressure.upstream_attempts_total, 5);
    }

    #[test]
    fn fleet_goodput_decoding_keeps_unknown_zero_and_numeric_distinct() {
        let unknown: FleetCapacityEvidence = serde_json::from_value(serde_json::json!({
            "delivered_goodput": {
                "tok_per_min": null,
                "history_window_secs": 300,
                "source": "recent-request-ring"
            },
            "confidence": {"goodput": "unknown"}
        }))
        .unwrap();
        assert_eq!(unknown.delivered_goodput.tok_per_min, None);
        assert_eq!(unknown.confidence["goodput"], "unknown");

        let observed_zero: FleetCapacityEvidence = serde_json::from_value(serde_json::json!({
            "delivered_goodput": {
                "tok_per_min": 0.0,
                "history_window_secs": 300,
                "source": "recent-request-ring"
            },
            "confidence": {"goodput": "observed"}
        }))
        .unwrap();
        assert_eq!(observed_zero.delivered_goodput.tok_per_min, Some(0.0));
        assert_eq!(observed_zero.confidence["goodput"], "observed");

        let observed: FleetCapacityEvidence = serde_json::from_value(serde_json::json!({
            "delivered_goodput": {
                "tok_per_min": 1234.5,
                "history_window_secs": 300,
                "source": "recent-request-ring"
            }
        }))
        .unwrap();
        assert_eq!(observed.delivered_goodput.tok_per_min, Some(1234.5));
    }

    #[test]
    fn throughput_and_sessions_deserialize() {
        let raw = serde_json::json!({
            "pool": "claude", "bucket_secs": 60u64, "window_secs": 3600u64,
            "buckets": [{"ts": 1_784_011_000u64, "sub_in": 100u64, "sub_out": 50u64,
                "paid_in": 0u64, "paid_out": 0u64, "reqs": 3u64, "paid_reqs": 0u64,
                "warm_paid_reqs": 0u64, "attempts": 3u64, "n429": 0u64, "n5xx": 0u64,
                "client_errors": 0u64, "paid_usd": 0.0, "ttfb_p50_ms": 700u64,
                "ttfb_p95_ms": 2500u64}],
            "totals": {"ts": 0u64, "sub_in": 100u64, "sub_out": 50u64, "paid_in": 0u64,
                "paid_out": 0u64, "reqs": 3u64, "paid_reqs": 0u64, "warm_paid_reqs": 0u64,
                "attempts": 3u64, "n429": 0u64, "n5xx": 0u64, "client_errors": 0u64,
                "paid_usd": 0.0, "ttfb_p50_ms": 700u64, "ttfb_p95_ms": 2500u64}
        });
        let t: ThroughputResponse = serde_json::from_value(raw).unwrap();
        assert_eq!(t.buckets.len(), 1);
        assert_eq!(t.totals.sub_in, 100);

        let raw = serde_json::json!({
            "pool": "claude", "now_ms": 5u64,
            "sessions": [{"key": "k", "trace": "host/wt/sess/agent", "session_id": "",
                "agent_id": "", "parent_agent_id": "", "account": "claude/main",
                "model": "claude-fable-5", "requested_model": "claude-fable-5",
                "req_count": 14u64, "input_tokens": 1u64, "output_tokens": 2u64,
                "tok_per_min": 6100.0, "usd_per_hour": 0.0, "paid_count": 0u64,
                "classifier_count": 0u64, "downgraded_5m": 0u64,
                "first_ts_ms": 1u64, "last_ts_ms": 2u64}]
        });
        let s: SessionsResponse = serde_json::from_value(raw).unwrap();
        assert_eq!(s.sessions[0].req_count, 14);
    }

    #[test]
    fn fleet_v1_keeps_pools_and_live_evidence_distinct() {
        let raw = serde_json::json!({
            "schema": "throttle.fleet.v1",
            "version": 1,
            "snapshot_id": "state-9-events-42",
            "generated_ms": 1000,
            "history_window": "1h",
            "event_cursor": "42",
            "events": [],
            "pools": {
                "claude": {
                    "pool":"claude",
                    "status":{"pool":"claude","accounts":[]},
                    "sessions":{"pool":"claude","sessions":[],"tiers":{},"slot_overrides":{}},
                    "throughput_1h":{"pool":"claude"},
                    "capacity_evidence":{
                        "delivered_goodput":{"tok_per_min":null,"source":"recent-request-ring"},
                        "confidence":{"goodput":"unknown"}
                    }
                },
                "codex": {
                    "pool":"codex",
                    "status":{"pool":"codex","accounts":[{"name":"codex/a","provider":"openai"}]},
                    "sessions":{"pool":"codex","sessions":[],"tiers":{},"slot_overrides":{}},
                    "throughput_1h":{"pool":"codex"},
                    "capacity_evidence":{
                        "delivered_goodput":{"tok_per_min":0.0,"source":"recent-request-ring"},
                        "confidence":{"goodput":"observed"}
                    }
                }
            }
        });
        let snapshot: FleetMonitorSnapshot = serde_json::from_value(raw).unwrap();
        assert_eq!(snapshot.schema, "throttle.fleet.v1");
        assert_eq!(snapshot.snapshot_id, "state-9-events-42");
        assert_eq!(snapshot.event_cursor, "42");
        assert_eq!(snapshot.pools.len(), 2);
        assert_eq!(
            snapshot.pools["claude"]
                .capacity_evidence
                .delivered_goodput
                .tok_per_min,
            None
        );
        assert_eq!(
            snapshot.pools["codex"]
                .capacity_evidence
                .delivered_goodput
                .tok_per_min,
            Some(0.0)
        );
    }

    #[test]
    fn reserved_snapshot_wire_keeps_final_provisional_and_bounds_distinct() {
        // Keep each wire object in its own macro expansion. One monolithic
        // `json!` fixture exceeded rustc's default recursion limit, which made
        // the detector impossible to compile rather than more comprehensive.
        let pool = serde_json::json!({
            "pool_id": "reserved-anthropic-api",
            "provider": "anthropic",
            "status": "ready",
            "generation": 4,
            "allowed_models": ["claude-sonnet-4-5"],
            "day_key": "2026-08-10",
            "epoch_start": "2026-08-10T12:00:00.000Z",
            "authorized_micros": 100000000,
            "unbooked_available_micros": 40000000,
            "booking_remaining_micros": 30000000,
            "active_holds_micros": 5000000,
            "committed_final_micros": 20000000,
            "provisional_micros": 5000000,
            "released_history_micros": 0,
            "concurrency_ceiling": 8,
            "booked_slots": 3,
            "starts_ceiling": 100,
            "booked_starts": 20
        });
        let booking = serde_json::json!({
            "schema": "throttle.capacity-booking.v1",
            "version": 1,
            "server_utc": "2026-08-10T12:00:01.000Z",
            "request_id": "req-1",
            "commitment_kind": "api_budget_slot_v1",
            "booking_id": "booking-1",
            "authority_id": "local",
            "pool_id": "reserved-anthropic-api",
            "pool_generation": 4,
            "provider": "anthropic",
            "model": "claude-sonnet-4-5",
            "day_key": "2026-08-10",
            "epoch_start": "2026-08-10T12:00:00.000Z",
            "end_at": "2026-08-10T12:05:00.000Z",
            "original_hold_micros": 40000000,
            "remaining_micros": 30000000,
            "active_dispatch_holds_micros": 5000000,
            "committed_final_micros": 4000000,
            "provisional_consumed_micros": 1000000,
            "released_micros": 0,
            "concurrency_slots": 2,
            "starts_reserved": 10,
            "starts_held": 1,
            "starts_consumed": 3,
            "active_dispatches": 1,
            "state": "ACTIVE",
            "resource_version": 7,
            "epoch_closed": false,
            "conditions": ["ACCOUNTING_PROVISIONAL"],
            "created_at": "2026-08-10T11:59:00.000Z",
            "updated_at": "2026-08-10T12:00:00.900Z"
        });
        let burn = serde_json::json!({
            "pool_id": "reserved-anthropic-api",
            "day_key": "2026-08-10",
            "bucket_start": "2026-08-10T12:00:00.000Z",
            "bucket_start_ms": 1786363200000_u64,
            "unbooked_available_micros": 40000000,
            "booking_remaining_micros": 30000000,
            "active_holds_micros": 5000000,
            "committed_final_micros": 20000000,
            "provisional_micros": 5000000,
            "released_history_micros": 0
        });
        let event = serde_json::json!({
            "seq": 44,
            "booking_id": "booking-1",
            "pool_id": "reserved-anthropic-api",
            "kind": "dispatch_provisional",
            "resource_version": 7,
            "payload": {"reason": "disconnect"},
            "created_at": "2026-08-10T12:00:00.900Z"
        });
        let alert = serde_json::json!({
            "code": "accounting_provisional",
            "pool_id": "reserved-anthropic-api",
            "booking_id": "booking-1",
            "message": "usage is provisional"
        });
        let raw = serde_json::json!({
            "schema": "throttle.reserved-capacity.v1",
            "projection_version": 1,
            "generation": 12,
            "generated_at": "2026-08-10T12:00:01.000Z",
            "source_updated_at": "2026-08-10T12:00:00.900Z",
            "stale_ms": 100,
            "event_cursor": 44,
            "events_truncated": true,
            "burn_bucket_secs": 300,
            "pools": [pool],
            "bookings": [booking],
            "burn": [burn],
            "events": [event],
            "alerts": [alert]
        });
        let snapshot: ReservedCapacitySnapshot = serde_json::from_value(raw).unwrap();
        assert_eq!(snapshot.schema, "throttle.reserved-capacity.v1");
        assert_eq!(snapshot.pools[0].committed_final_micros, 20_000_000);
        assert_eq!(snapshot.pools[0].provisional_micros, 5_000_000);
        assert_eq!(snapshot.bookings[0].committed_final_micros, 4_000_000);
        assert_eq!(snapshot.bookings[0].provisional_consumed_micros, 1_000_000);
        assert_eq!(snapshot.burn_bucket_secs, 300);
        assert_eq!(snapshot.burn.len(), 1);
        assert_eq!(snapshot.burn[0].bucket_start_ms, 1_786_363_200_000);
        assert_eq!(snapshot.alerts.len(), 1);
        assert!(snapshot.events_truncated);
    }

    #[test]
    fn reserved_snapshot_rejects_missing_required_values_instead_of_zero_filling() {
        let incomplete = serde_json::json!({
            "schema": "throttle.reserved-capacity.v1",
            "projection_version": 1,
            "generation": 1
        });
        assert!(serde_json::from_value::<ReservedCapacitySnapshot>(incomplete).is_err());
    }

    async fn fetch_incompatible_reserved_fixture(body: serde_json::Value) -> Fetched {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind one-shot reserved snapshot fixture");
        let address = listener.local_addr().expect("fixture address");
        let body = body.to_string();
        let fixture = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept fixture request");
            let mut request = [0_u8; 2_048];
            let _ = stream
                .read(&mut request)
                .await
                .expect("read fixture request");
            let response = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write fixture response");
        });

        let client = reqwest::Client::new();
        let error = fetch_reserved_snapshot(
            &client,
            &format!("http://{address}/v1/reserved-capacity/snapshot"),
        )
        .await
        .expect_err("incompatible reserved projection must not become a usable snapshot");
        fixture.await.expect("fixture task");
        reserved_failure_event(error)
    }

    fn reserved_snapshot_fixture(schema: &str, projection_version: u32) -> serde_json::Value {
        serde_json::json!({
            "schema": schema,
            "projection_version": projection_version,
            "generation": 1,
            "generated_at": "2026-08-10T12:00:01.000Z",
            "source_updated_at": "2026-08-10T12:00:00.900Z",
            "stale_ms": 100,
            "event_cursor": 0,
            "events_truncated": false,
            "pools": [],
            "bookings": [],
            "burn": [],
            "events": [],
            "alerts": []
        })
    }

    #[tokio::test]
    async fn reserved_fetch_emits_typed_incompatibility_for_unknown_schema() {
        let event = fetch_incompatible_reserved_fixture(reserved_snapshot_fixture(
            "throttle.reserved-capacity.v999",
            1,
        ))
        .await;

        match event {
            Fetched::ReservedIncompatible { status, message } => {
                assert_eq!(status, Some(200));
                assert!(message.contains("not throttle.reserved-capacity.v1"));
            }
            _ => panic!("schema failure did not become a typed Reserved incompatibility"),
        }
    }

    #[tokio::test]
    async fn reserved_fetch_rejects_projection_v2_before_snapshot_emission() {
        let event = fetch_incompatible_reserved_fixture(reserved_snapshot_fixture(
            "throttle.reserved-capacity.v1",
            2,
        ))
        .await;

        match event {
            Fetched::ReservedIncompatible { status, message } => {
                assert_eq!(status, Some(200));
                assert!(message.contains("projection version 2"));
                assert!(message.contains("expected 1"));
            }
            _ => panic!("projection v2 did not become a typed Reserved incompatibility"),
        }
    }

    #[test]
    fn ready_deserializes() {
        let raw = serde_json::json!({
            "ready": true,
            "pools": {"claude": {"ready": true, "pool": "claude",
                "configured_subscriptions": 3, "usable_subscriptions": 2,
                "exhausted_subscriptions": 1, "auth_failed_subscriptions": 0,
                "disabled_subscriptions": 0, "unhealthy_subscriptions": 0,
                "overflow_ready": false, "pressure": {"phase": "closed"},
                "version": "0.3.4"}},
            "version": "0.3.4"
        });
        let r: ReadyResponse = serde_json::from_value(raw).unwrap();
        assert!(r.ready);
        assert_eq!(r.pools["claude"].usable_subscriptions, 2);
        assert_eq!(r.pools["claude"].exhausted_subscriptions, 1);
    }

    #[test]
    fn account_status_team_id_is_additive_and_optional() {
        // New daemon: team accounts carry the canonical broker UUID.
        let raw = serde_json::json!({
            "name": "claude/main", "provider": "anthropic",
            "team_id": "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f"
        });
        let a: AccountStatus = serde_json::from_value(raw).unwrap();
        assert_eq!(
            a.team_id.as_deref(),
            Some("4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f")
        );
        // Older daemons (and non-team accounts) omit/null the key — the
        // monitor must keep working against them.
        let raw = serde_json::json!({"name": "claude/main", "provider": "anthropic"});
        let a: AccountStatus = serde_json::from_value(raw).unwrap();
        assert_eq!(a.team_id, None);
        let raw = serde_json::json!({
            "name": "claude/main", "provider": "anthropic", "team_id": null
        });
        let a: AccountStatus = serde_json::from_value(raw).unwrap();
        assert_eq!(a.team_id, None);
    }

    /// BEY-7182: the serving-account usage truth and overage state decode as
    /// additive fields, and an older daemon without them still decodes.
    #[test]
    fn account_usage_and_overage_state_are_additive() {
        let raw = serde_json::json!({
            "name": "claude/main", "provider": "anthropic",
            "rate_limit": {
                "utilization_5h": 0.2, "overage_status": "rejected",
                "overage_disabled_reason": "out_of_credits", "updated_ms": 7
            },
            "account_usage": {
                "scope": "serving_account",
                "five_hour": {"used_percent": 26.0, "reset_secs": 1_793_142_000_u64,
                    "observed_ms": 5, "source": "usage_endpoint", "stale": false},
                "seven_day": null,
                "extra_usage": {"is_enabled": false, "utilization_percent": null,
                    "spend_limit_reached": false, "user_disabled": false,
                    "disabled_reason": null, "observed_ms": 5, "stale": true},
                "poll": {"attempted_ms": 9, "result": "rejected", "http_status": 503}
            }
        });
        let a: AccountStatus = serde_json::from_value(raw).unwrap();
        let rate_limit = a.rate_limit.as_ref().unwrap();
        assert_eq!(rate_limit.overage_status.as_deref(), Some("rejected"));
        assert_eq!(
            rate_limit.overage_disabled_reason.as_deref(),
            Some("out_of_credits")
        );
        let usage = a.account_usage.as_ref().unwrap();
        assert_eq!(usage.scope, "serving_account");
        let five = usage.five_hour.as_ref().unwrap();
        assert_eq!(five.used_percent, 26.0);
        assert_eq!(five.source, "usage_endpoint");
        assert_eq!(five.stale, Some(false), "a declared fresh window");
        assert!(usage.seven_day.is_none(), "an unread window stays unknown");
        let extra = usage.extra_usage.as_ref().unwrap();
        assert_eq!(extra.is_enabled, Some(false));
        assert!(extra.stale);
        let poll = usage.poll.as_ref().unwrap();
        assert_eq!(
            poll.result,
            crate::provider::anthropic_usage::UsagePollResult::Rejected
        );
        assert_eq!(poll.http_status, Some(503));

        let older = serde_json::json!({
            "name": "claude/main", "provider": "anthropic",
            "rate_limit": {"utilization_5h": 0.2, "updated_ms": 7}
        });
        let a: AccountStatus = serde_json::from_value(older).unwrap();
        assert!(a.account_usage.is_none());
        assert_eq!(a.rate_limit.unwrap().overage_status, None);
    }

    /// R2 (@hypervibe.coordinator, 8 November): a window's `stale` reads as
    /// the source declared it, and a document without the key reads `None`,
    /// never a declared fresh window.
    #[test]
    fn usage_window_stale_keeps_declared_fresh_apart_from_silent() {
        let window = |raw: serde_json::Value| -> UsageWindowStatus {
            serde_json::from_value(raw).expect("a usage window decodes")
        };
        assert_eq!(
            window(serde_json::json!({"used_percent": 10.0, "stale": true})).stale,
            Some(true)
        );
        assert_eq!(
            window(serde_json::json!({"used_percent": 10.0, "stale": false})).stale,
            Some(false),
            "declared fresh"
        );
        assert_eq!(
            window(serde_json::json!({"used_percent": 10.0})).stale,
            None,
            "silent: the monitor's age fold decides"
        );
    }

    /// Codex window durations and backend labels are additive on
    /// `rate_limit`: present when the source declared them, `None` from an
    /// older server, never a constant.
    #[test]
    fn rate_limit_window_durations_and_labels_are_additive() {
        let rate: RateLimit = serde_json::from_value(serde_json::json!({
            "utilization_5h": 0.2, "window_secs_5h": 86_400, "window_label_5h": "primary",
            "utilization_7d": 0.6, "window_secs_7d": 604_800, "window_label_7d": "secondary",
            "updated_ms": 7
        }))
        .unwrap();
        assert_eq!(rate.window_secs_5h, Some(86_400));
        assert_eq!(rate.window_label_5h.as_deref(), Some("primary"));
        assert_eq!(rate.window_secs_7d, Some(604_800));
        assert_eq!(rate.window_label_7d.as_deref(), Some("secondary"));

        let older: RateLimit =
            serde_json::from_value(serde_json::json!({"utilization_5h": 0.2, "updated_ms": 7}))
                .unwrap();
        assert_eq!(older.window_secs_5h, None);
        assert_eq!(older.window_label_5h, None);
        assert_eq!(older.window_secs_7d, None);
        assert_eq!(older.window_label_7d, None);
    }

    /// The retired `priority_accounts` key is gone from the reader, and a
    /// recorded status document from an older server that still carries it
    /// decodes with every other field intact.
    #[test]
    fn older_status_document_with_retired_priority_accounts_still_decodes() {
        let older: StatusResponse = serde_json::from_value(serde_json::json!({
            "version": "0.6.40", "pool": "claude",
            "priority_accounts": ["claude/reserve"],
            "accounts": [{"name": "claude/reserve", "provider": "anthropic", "available": true}],
            "effective_free": 1
        }))
        .expect("an unknown retired key never fails the decode");
        assert_eq!(older.pool, "claude");
        assert_eq!(older.effective_free, 1);
        assert_eq!(older.accounts.len(), 1);
        assert_eq!(older.accounts[0].name, "claude/reserve");
        assert!(older.accounts[0].available);
    }
}
