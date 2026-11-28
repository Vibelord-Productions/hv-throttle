/// Runtime state: per-account cooldowns/disabling + conversation stickiness.
///
/// Thread-safe via Arc<Mutex<>>. Cooldowns and disables are persisted to disk;
/// stickiness is ephemeral (lost on restart is acceptable).
use crate::config::RoutingStrategy;
use crate::plan_health::{AccountFacts, AccountFailureTrack, PlanHealth, WindowFacts};
use anyhow::Result;
#[cfg(feature = "sqlite")]
use hv_sys::crypto_init::ensure;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tracing::warn;

fn wall_millis_at(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .and_then(epoch_millis_u64)
        .filter(|&millis| millis != u64::MAX)
}

/// Convert wall-clock elapsed time without truncating `Duration`'s `u128`
/// millisecond domain into a plausible recent timestamp. Authority-bearing
/// state paths retain `None`; only [`now_ms_pub`] maps that absence to the
/// compatibility sentinel `u64::MAX` for callers whose public shape predates a
/// fallible clock.
fn epoch_millis_u64(elapsed: Duration) -> Option<u64> {
    u64::try_from(elapsed.as_millis()).ok()
}

/// Build an authority-bearing wall deadline without manufacturing the public
/// `u64::MAX` compatibility sentinel. Callers compute the complete deadline
/// before taking any mutating branch, so overflow preserves prior authority.
fn checked_wall_deadline(sampled_now_ms: Option<u64>, duration_ms: u64) -> Option<u64> {
    sampled_now_ms
        .filter(|&now_ms| now_ms != u64::MAX)?
        .checked_add(duration_ms)
        .filter(|&deadline| deadline != u64::MAX)
}

fn checked_deadline_extension(deadline_ms: u64, extension_ms: u64) -> Option<u64> {
    deadline_ms
        .checked_add(extension_ms)
        .filter(|&deadline| deadline != u64::MAX)
}

fn epoch_secs_at(now: SystemTime) -> Option<u64> {
    now.duration_since(UNIX_EPOCH)
        .ok()
        .map(|elapsed| elapsed.as_secs())
}

fn retention_cutoff_day(now: SystemTime, days: u64) -> Option<String> {
    retention_cutoff_day_at(wall_millis_at(now), days)
}

fn retention_cutoff_day_at(sampled_now_ms: Option<u64>, days: u64) -> Option<String> {
    sampled_now_ms
        .filter(|&millis| millis != u64::MAX)
        .map(|millis| epoch_to_ymd((millis / 1_000).saturating_sub(days.saturating_mul(86_400))))
}

fn reset_is_active(reset: u64, now_secs: Option<u64>) -> bool {
    now_secs.is_none_or(|now| reset > now)
}

#[cfg(test)]
fn window_has_rolled(reset: Option<u64>, now_secs: Option<u64>) -> bool {
    matches!((reset, now_secs), (Some(reset), Some(now)) if reset <= now)
}

fn window_is_exhausted(status: Option<&str>, reset: Option<u64>, now_secs: Option<u64>) -> bool {
    status == Some("exhausted")
        && match now_secs {
            Some(now) => reset.is_some_and(|reset| reset > now),
            None => true,
        }
}

/// SQLite persists timestamps as signed INTEGERs. Refuse values outside that
/// exact domain before any insert, update, or retention delete can begin.
#[cfg(feature = "sqlite")]
fn durable_timestamp_i64(value: u64) -> Result<i64> {
    i64::try_from(value).map_err(|_| anyhow::anyhow!("timestamp exceeds SQLite signed domain"))
}

/// A durable predecessor may have been written by an older or corrupted
/// database. Elapsed-time comparison must stay total over SQLite's complete
/// signed INTEGER domain; a raw subtraction can panic in debug builds and wrap
/// in release builds at opposite extremes.
#[cfg(feature = "sqlite")]
fn capacity_sample_is_due(now_ms: i64, predecessor_ms: i64) -> bool {
    now_ms.saturating_sub(predecessor_ms) >= 60_000
}

/// Compatibility wall stamp for display/non-authority callers whose public
/// shape predates a fallible clock. Authority-bearing state paths use
/// [`wall_millis_at`] and retain `None`; they never consume this sentinel.
pub fn now_ms_pub() -> u64 {
    wall_millis_at(SystemTime::now()).unwrap_or(u64::MAX)
}

/// A structured/columnar learned-capacity row: `(account, family, limit, rpm)`
/// where `family == None` is an account-wide (legacy/imported) value. The
/// admission-key grammar that maps these to/from the limiter's opaque string
/// keys lives in `proxy.rs`; the durable tier only ever sees the decomposed
/// columns, which is what makes a future key-format change a no-op.
pub type CapacityRow = (String, Option<String>, f64, f64);

// ---------------------------------------------------------------------------
// Routing snapshot (single-lock data for pick_account)
// ---------------------------------------------------------------------------

/// Pre-computed per-account data for the router, taken from a single mutex lock.
#[derive(Debug, Clone)]
pub struct AccountRoutingData {
    pub available: bool,
    pub health_check_failed: bool,
    pub exhausted: bool,
    pub cooldown_until_ms: u64,
    pub util_5h: f64,
    pub util_7d: f64,
    pub reset_5h_secs: Option<u64>,
    pub reset_7d_secs: Option<u64>,
    /// Calibrated 5h window cap estimate in tokens; 0 = uncalibrated.
    /// `optimal` uses this only as a relative capacity weight within the pool.
    pub est_cap_5h: f64,
    /// Calibrated weekly (7d) window cap estimate in tokens; 0 = uncalibrated.
    /// Gates the binding-window governor in `maximus` — the weekly window is the
    /// binding constraint under sustained load, so its remaining sustainable rate
    /// is only trusted to reshape routing once it has been calibrated.
    pub est_cap_7d: f64,
    pub burst_request_count: usize,
    /// Decaying 0..1 AIMD burst-429 signal for this account. Populated by the
    /// proxy from the admission limiter after the snapshot is taken (the state
    /// store itself doesn't own the limiter). 0.0 = calm / unknown.
    pub recent_429: f64,
    /// Whole admission-concurrency slots still open on this account's lane
    /// (limit − in_flight, floored at 0), supplied by the caller's limiter at
    /// snapshot build. DEF-566: selection was concurrency-blind without it.
    pub admission_headroom: f64,
    /// Current RPM pacing tokens on the lane; < 1.0 means the next admission
    /// would be paced even with concurrency headroom open.
    pub rpm_tokens: f64,
}

impl AccountRoutingData {
    /// True when this account could admit a request right now: at least one
    /// whole concurrency slot open and an RPM token available. The headroom
    /// partition in `router::pick_account` ranks ready candidates strictly
    /// ahead of saturated ones (DEF-566).
    pub fn has_admission_headroom(&self) -> bool {
        self.admission_headroom >= 1.0 && self.rpm_tokens >= 1.0
    }
}

/// Per-account admission view threaded into `routing_snapshot_with` by the
/// caller that owns the limiter (the router boundary in `proxy.rs`). The
/// store never owns the limiter, so these arrive through the closure seam.
#[derive(Debug, Clone, Copy)]
pub struct AdmissionView {
    pub recent_429: f64,
    pub admission_headroom: f64,
    pub rpm_tokens: f64,
}

impl AdmissionView {
    /// The no-limiter-data view: calm, admittable. Used by the plain
    /// `routing_snapshot()` wrapper (tests and limiter-less callers) so an
    /// unknown lane never lands in the saturated partition.
    pub const UNKNOWN: Self = Self {
        recent_429: 0.0,
        admission_headroom: 1.0,
        rpm_tokens: 1.0,
    };
}

/// Snapshot of all routing-relevant state, taken with a single lock.
#[derive(Debug, Clone)]
pub struct RoutingSnapshot {
    pub accounts: HashMap<String, AccountRoutingData>,
    pub now_secs: u64,
}

// ---------------------------------------------------------------------------
// 0.3.4-B2e (SM1e): engine attach/reconciliation support
// ---------------------------------------------------------------------------

/// What attach-time reconciliation did (logged at the composition root).
#[cfg(feature = "sqlite")]
#[derive(Clone, Copy, Debug, Default)]
pub struct EngineAttachReport {
    /// Accounts with at least one legacy-fresher slot imported into the engine.
    pub imported_accounts: usize,
    /// Window slots imported.
    pub imported_slots: usize,
    /// Accounts whose legacy twin was repaired from fresher engine slots
    /// (kill9 restart recovery).
    pub twin_repaired_accounts: usize,
    /// Engine keys masked because the legacy fold no longer has the account.
    pub masked_accounts: usize,
    /// Accounts in the decision-read projection after reconciliation.
    pub projected_accounts: usize,
    /// Standing removal tombstones the tombstone phase replayed as durable
    /// removals before Phase A (BEY-7031, design §4.3): each one is a clear
    /// whose durable removal never committed in the process that made it.
    pub tombstones_replayed: usize,
}

/// Stops and joins the engine maintenance thread on drop (serve teardown).
#[cfg(feature = "sqlite")]
pub struct EngineMaintenanceGuard {
    stop: Arc<AtomicBool>,
    join: Option<std::thread::JoinHandle<()>>,
}

#[cfg(feature = "sqlite")]
impl Drop for EngineMaintenanceGuard {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(feature = "sqlite")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum WindowSlotId {
    FiveHour,
    SevenDay,
}

/// One window slot's comparable view: exact-bit utilization, reset, the
/// NORMALIZED status (the engine substrate stores canonical spellings; the
/// production predicate is case-insensitive over exactly this vocabulary, so
/// spelling is not a fact), and the freshness stamp.
#[cfg(feature = "sqlite")]
#[derive(Clone, Copy, PartialEq)]
struct WindowSlotView {
    reported: bool,
    utilization_bits: Option<u64>,
    reset_secs: Option<u64>,
    status: crate::state_engine::events::WindowStatus,
    stamp_ms: u64,
}

#[cfg(feature = "sqlite")]
fn legacy_slot_view(record: &RateLimitInfo, slot: WindowSlotId) -> WindowSlotView {
    let (util, reset, status) = match slot {
        WindowSlotId::FiveHour => (
            record.utilization_5h,
            record.reset_5h,
            record.status_5h.as_deref(),
        ),
        WindowSlotId::SevenDay => (
            record.utilization_7d,
            record.reset_7d,
            record.status_7d.as_deref(),
        ),
    };
    WindowSlotView {
        reported: util.is_some() || reset.is_some() || status.is_some(),
        utilization_bits: util.map(f64::to_bits),
        reset_secs: reset,
        status: crate::state_engine::reducers::normalize_window_status(status),
        stamp_ms: slot_stamp_ms(record, slot),
    }
}

/// The slot's freshness stamp: its per-window stamp when present, else the
/// record-level stamp (the pre-0.3.2-A fallback consumers already use).
#[cfg(feature = "sqlite")]
fn slot_stamp_ms(record: &RateLimitInfo, slot: WindowSlotId) -> u64 {
    let per_window = match slot {
        WindowSlotId::FiveHour => record.window_5h_updated_ms,
        WindowSlotId::SevenDay => record.window_7d_updated_ms,
    };
    per_window
        .filter(|&stamp| stamp != 0)
        .unwrap_or(record.updated_ms)
}

/// Reconciliation slot rule: the legacy slot wins (must be imported) when it
/// is reported and the engine either lacks the slot or holds a DIFFERENT
/// fact with an older-or-equal-is-not-enough stamp — strictly newer legacy
/// stamps win; ties and newer engine stamps keep the engine (the durable,
/// kill9-surviving substrate).
#[cfg(feature = "sqlite")]
fn legacy_slot_wins(legacy: WindowSlotView, engine: Option<WindowSlotView>) -> bool {
    if !legacy.reported {
        return false;
    }
    let Some(engine) = engine.filter(|slot| slot.reported) else {
        return true;
    };
    let facts_equal = legacy.utilization_bits == engine.utilization_bits
        && legacy.reset_secs == engine.reset_secs
        && legacy.status == engine.status;
    !facts_equal && legacy.stamp_ms > engine.stamp_ms
}

/// Whether a legacy record and the engine's committed facts agree on both
/// window slots (facts only — stamps compare by presence semantics inside
/// the views' `reported` flags, not by value: the two substrates stamp from
/// different clock reads).
#[cfg(feature = "sqlite")]
fn window_facts_equal(record: &RateLimitInfo, engine_facts: &RateLimitInfo) -> bool {
    for slot in [WindowSlotId::FiveHour, WindowSlotId::SevenDay] {
        let legacy = legacy_slot_view(record, slot);
        let engine = legacy_slot_view(engine_facts, slot);
        if legacy.reported != engine.reported
            || legacy.utilization_bits != engine.utilization_bits
            || legacy.reset_secs != engine.reset_secs
            || legacy.status != engine.status
        {
            return false;
        }
    }
    true
}

/// A record carrying ONLY the window fields (the projection entry shape for
/// accounts the engine cannot back).
#[cfg(feature = "sqlite")]
fn window_facts_only(record: &RateLimitInfo) -> RateLimitInfo {
    RateLimitInfo {
        utilization_5h: record.utilization_5h,
        reset_5h: record.reset_5h,
        status_5h: record.status_5h.clone(),
        utilization_7d: record.utilization_7d,
        reset_7d: record.reset_7d,
        status_7d: record.status_7d.clone(),
        window_5h_updated_ms: record.window_5h_updated_ms,
        window_7d_updated_ms: record.window_7d_updated_ms,
        updated_ms: record.updated_ms,
        ..RateLimitInfo::default()
    }
}

/// Twin repair: copy the engine's committed window slots into the legacy
/// record (only reported slots replace; every non-window field is retained).
#[cfg(feature = "sqlite")]
fn merge_engine_window_facts(record: &mut RateLimitInfo, engine_facts: &RateLimitInfo) {
    if legacy_slot_view(engine_facts, WindowSlotId::FiveHour).reported {
        record.utilization_5h = engine_facts.utilization_5h;
        record.reset_5h = engine_facts.reset_5h;
        record.status_5h = engine_facts.status_5h.clone();
        record.window_5h_updated_ms = engine_facts.window_5h_updated_ms;
    }
    if legacy_slot_view(engine_facts, WindowSlotId::SevenDay).reported {
        record.utilization_7d = engine_facts.utilization_7d;
        record.reset_7d = engine_facts.reset_7d;
        record.status_7d = engine_facts.status_7d.clone();
        record.window_7d_updated_ms = engine_facts.window_7d_updated_ms;
    }
    record.updated_ms = record
        .updated_ms
        .max(engine_facts.window_5h_updated_ms.unwrap_or(0))
        .max(engine_facts.window_7d_updated_ms.unwrap_or(0));
}

// ---------------------------------------------------------------------------
// On-disk data
// ---------------------------------------------------------------------------

/// Provider-reported subscription billing state. This is independent of
/// authentication and quota: a valid OAuth token can belong to a past-due
/// organization, and an active subscription can still be denied by policy.
#[derive(Debug, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BillingStatus {
    #[default]
    Unknown,
    Active,
    PastDue,
    Inactive,
}

impl BillingStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Active => "active",
            Self::PastDue => "past_due",
            Self::Inactive => "inactive",
        }
    }

    pub fn blocks_routing(self) -> bool {
        matches!(self, Self::PastDue | Self::Inactive)
    }
}

/// Provider inference authorization, separate from OAuth validity and billing.
#[derive(Debug, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InferenceAccess {
    #[default]
    Unknown,
    Allowed,
    OrganizationBlocked,
}

impl InferenceAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Allowed => "allowed",
            Self::OrganizationBlocked => "organization_blocked",
        }
    }
}

pub const ACCESS_RECHECK_BASE_MS: u64 = 5 * 60_000;
pub const ACCESS_RECHECK_MAX_MS: u64 = 6 * 60 * 60_000;

/// Hard cap on entitlement-witness entries per account, per direction.
///
/// The model string comes from the client, so this map is a caller-driven
/// growth path in durable state. Eight is generously above the number of Codex
/// models any account actually uses and keeps the record trivially small.
pub(crate) const CODEX_WITNESS_CAP: usize = 8;

/// How long an entitlement-witness observation stays evidence.
///
/// A success from a month ago says nothing about entitlement today; a refusal
/// from a month ago must not still be half of a `MultiModel` witness. Seven
/// days spans the longest provider reset window the pool observes.
pub(crate) const CODEX_WITNESS_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// How often a KNOWN `(account, model)` witness entry is re-stamped.
///
/// The witness only answers "did this account serve this model in-window", so a
/// per-request timestamp refresh buys nothing and costs a write on the serve
/// path. One hour keeps the 7-day window accurate to far within its own
/// resolution while making the steady-state hot path read-only.
pub(crate) const CODEX_WITNESS_REFRESH_MS: u64 = 60 * 60 * 1_000;
/// A resource poll is current enough to distinguish a paid-plan rollout from
/// a subscription lapse for entitlement refusals. Older evidence remains
/// useful for diagnostics but cannot override a new account-scoped witness.
pub(crate) const CODEX_PLAN_EVIDENCE_FRESH_MS: u64 = 15 * 60 * 1_000;

/// Drop out-of-window entries, then evict oldest-first down to the cap.
///
/// Bounded and total: returns with `witness.len() <= CODEX_WITNESS_CAP` for any
/// input, so no sequence of refusals can grow durable state without limit.
pub(crate) fn prune_codex_witness(witness: &mut HashMap<String, u64>, now_ms: u64) {
    let floor = now_ms.saturating_sub(CODEX_WITNESS_WINDOW_MS);
    witness.retain(|_, observed_at| *observed_at >= floor);
    while witness.len() > CODEX_WITNESS_CAP {
        let Some(oldest) = witness
            .iter()
            .min_by_key(|(model, observed_at)| (**observed_at, (*model).clone()))
            .map(|(model, _)| model.clone())
        else {
            break;
        };
        witness.remove(&oldest);
    }
}

#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct AccountState {
    /// Epoch-ms timestamp after which this account is usable again (0 = not cooling).
    /// Account-WIDE cooldown: set only by account-scoped events (401 refresh
    /// failure, 403 subscription block, 529 overload). A per-model 429 does NOT
    /// land here — see `model_cooldown_until_ms`.
    #[serde(default)]
    pub cooldown_until_ms: u64,
    /// Per-model-family cooldown (family -> epoch-ms usable-again). On Max plans
    /// Opus/Sonnet draw from separate quota buckets and Fable is capped at ~50%
    /// of the weekly limit, so a 429 is a MODEL bucket signal, not account-wide.
    /// Cooling `(account, family)` here lets the account keep serving its other
    /// families at full capacity — which stops one model's cap (e.g. Fable) from
    /// throttling the whole account and manufacturing overflow spill.
    #[serde(default)]
    pub model_cooldown_until_ms: HashMap<String, u64>,
    /// Last provider-reported Fable weekly limit, from `/api/oauth/usage` or
    /// `7d_oi` response headers (DEF-2123). Display evidence only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fable_limit: Option<crate::provider::anthropic_usage::FableLimit>,
    /// BEY-6913: the newest observed Claude subscription plan, from Claude
    /// Code's credential file at setup import or from the Anthropic OAuth
    /// profile the lifecycle fetches. One bounded record per account. Display
    /// evidence only: never routing, admission, cooldowns or money, and it
    /// never rewrites the config `plan_type`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plan_observed: Option<crate::provider::claude_plan::ClaudePlanObservation>,
    /// BEY-7182: the serving account's `/api/oauth/usage` truth — five-hour
    /// and seven-day readings, extra-usage (overage) state, and the newest
    /// poll outcome — each reading with its `observed_ms` and source. An
    /// older reading never replaces a newer one, and a failed poll leaves the
    /// readings with their age. Display evidence only: never routing,
    /// admission, cooldowns or money, and never a caller allowance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub account_usage: Option<crate::provider::anthropic_usage::AccountUsage>,
    /// Permanently disabled (auth failure).
    #[serde(default)]
    pub disabled: bool,
    /// OAuth credentials are expired and need re-authorization via `throttle add-account`.
    #[serde(default)]
    pub auth_failed: bool,
    /// Subscription billing state from Anthropic's OAuth profile endpoint.
    #[serde(default)]
    pub billing_status: BillingStatus,
    /// Whether the provider currently permits inference for this OAuth org.
    #[serde(default)]
    pub inference_access: InferenceAccess,
    /// Redacted provider-owned machine code for the current access state.
    #[serde(default)]
    pub provider_error_code: Option<String>,
    /// Epoch-ms of the last profile or inference-access check.
    #[serde(default)]
    pub access_checked_at_ms: u64,
    /// Epoch-ms when the lifecycle loop may next recheck a blocked account.
    #[serde(default)]
    pub access_recheck_at_ms: u64,
    /// Consecutive unsuccessful access recovery checks. Durable so a restart
    /// does not reset a past-due organization into a tight probe loop.
    #[serde(default)]
    pub access_recheck_failures: u32,
    /// Epoch-ms until which the token-refresh recovery loop has quarantined
    /// this account's revoked (invalid_grant) refresh token; 0 = not
    /// quarantined. Exposed in /status so the monitor can show the real
    /// re-check backoff instead of an unrelated 429 cooldown.
    #[serde(default)]
    pub quarantine_until_ms: u64,
    /// Account failed health-check probes — skip in routing until it recovers.
    #[serde(default)]
    pub health_check_failed: bool,
    /// Consecutive health-check failure count (for exponential backoff). Ephemeral.
    #[serde(skip)]
    pub health_check_failures: u32,
    /// Epoch-ms of the last health-check probe attempt. Ephemeral.
    #[serde(skip)]
    pub last_health_check_ms: u64,
    /// Successful native inference, ephemeral and never quota/auth authority.
    #[serde(skip)]
    pub last_inference_success_ms: u64,
    /// Codex models this account has served successfully: model -> epoch-ms of
    /// the most recent success. Feeds the entitlement witness
    /// ([`crate::codex_entitlement`]): refusing a model the account demonstrably
    /// served is the strongest available evidence of a lapsed subscription.
    ///
    /// BOUNDED, deliberately: at most [`CODEX_WITNESS_CAP`] entries, oldest
    /// evicted, and entries older than [`CODEX_WITNESS_WINDOW_MS`] are dropped
    /// on write. A client picks the model string, so an unbounded map here
    /// would be a caller-driven growth path in durable state.
    #[serde(default)]
    pub codex_served_models: HashMap<String, u64>,
    /// Codex models refused for entitlement: model -> epoch-ms of the most
    /// recent refusal. Same bound and the same reason as
    /// `codex_served_models`.
    #[serde(default)]
    pub codex_denied_models: HashMap<String, u64>,
}

impl AccountState {
    /// Hard provider access filter. Quota exhaustion and timed cooldowns remain
    /// separate temporary capacity state.
    pub fn access_blocked(&self) -> bool {
        self.billing_status.blocks_routing()
            || self.inference_access == InferenceAccess::OrganizationBlocked
    }

    pub fn hard_blocked(&self) -> bool {
        self.disabled || self.auth_failed || self.access_blocked()
    }
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct StickyEntry {
    account_name: String,
    expires_at_ms: u64,
}

/// The bound account of a sticky entry that has not expired at
/// `sampled_now_ms` (an unknown wall clock keeps the entry live).
fn live_sticky_account(
    data: &StateData,
    fingerprint: &str,
    sampled_now_ms: Option<u64>,
) -> Option<String> {
    let entry = data.sticky.get(fingerprint)?;
    let sampled_now_ms = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
    sampled_now_ms
        .is_none_or(|now_ms| now_ms < entry.expires_at_ms)
        .then(|| entry.account_name.clone())
}

/// Rolling 5-hour quota window per account.
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct QuotaWindow {
    /// Epoch-ms when this window started (0 = never used).
    #[serde(default)]
    pub window_start_ms: u64,
    #[serde(default)]
    pub input_tokens: u64,
    #[serde(default)]
    pub output_tokens: u64,
}

impl QuotaWindow {
    pub fn total_tokens(&self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }
    pub fn window_expires_ms(&self) -> Option<u64> {
        if self.window_start_ms == 0 {
            None
        } else {
            checked_deadline_extension(self.window_start_ms, WINDOW_MS)
        }
    }
}

pub const WINDOW_MS: u64 = 5 * 60 * 60 * 1000; // 5 hours

// ---------------------------------------------------------------------------
// Request log
// ---------------------------------------------------------------------------

/// A single proxied request recorded for the live monitor.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RequestLog {
    /// Monotonic cursor assigned by [`StateStore::record_request`]. Older
    /// persisted rows decode as zero and remain valid bounded history.
    #[serde(default)]
    pub fleet_event_cursor: u64,
    pub ts_ms: u64,
    pub account: String,
    /// SERVED model: the response-reported model when available, otherwise
    /// the request-side model after overrides/fallbacks.
    pub model: String,
    pub status: u16,
    /// Semantic/delivery facts independent of the HTTP header status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outcome: Option<crate::inference_outcome::AttemptOutcome>,
    pub input_tokens: u64,
    /// Provider-generated output. This is billing/work evidence and must not
    /// be relabelled as bytes the downstream response consumer accepted.
    pub output_tokens: u64,
    /// Output established at the downstream body-consumer boundary. `None`
    /// means unknown (including predecessor rows and a body dropped before the
    /// usage-bearing chunk was acknowledged); `Some(0)` is an observed zero.
    #[serde(default)]
    pub delivered_output_tokens: Option<u64>,
    /// Cache-READ prompt tokens (DEF-135). Additive: rows written before the
    /// cache split are `0`, and any cost recomputed from them is therefore an
    /// under-estimate rather than a silent zero for the whole prompt.
    #[serde(default)]
    pub cache_read_tokens: u64,
    /// Cache-WRITE prompt tokens (DEF-135). Additive, see `cache_read_tokens`.
    #[serde(default)]
    pub cache_creation_tokens: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timings: Option<crate::request_timing::RequestTimings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parser_kind: Option<crate::request_timing::ParserKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancellation_origin: Option<crate::request_timing::CancellationOrigin>,
    pub duration_ms: u64,
    /// True when this was an auto-mode safety-classifier side-call.
    #[serde(default)]
    pub classifier: bool,
    /// x-throttle-trace correlation key (<host>/<worktree>/<session>[/<agent>]),
    /// empty when the caller didn't set it. Joins throttle requests to Claude sessions.
    #[serde(default)]
    pub trace: String,
    /// Client-requested model before any override/fallback ("" = unknown).
    #[serde(default)]
    pub requested_model: String,
    /// x-claude-code-session-id header, or codex session-id/conversation_id.
    #[serde(default)]
    pub session_id: String,
    /// x-claude-code-agent-id header.
    #[serde(default)]
    pub agent_id: String,
    /// x-claude-code-parent-agent-id header.
    #[serde(default)]
    pub parent_agent_id: String,
    /// Request served on the API overflow (paid) lane.
    #[serde(default)]
    pub paid: bool,
    /// Request was dispatched at `speed:"fast"` (fast mode — Opus 5 bills at
    /// the doubled fast rate, so cost recomputation must price on it), or, on
    /// the Codex paid lane, at `service_tier: "priority"` (BEY-7223), which
    /// OpenAI bills at 2x every class.
    #[serde(default)]
    pub fast: bool,
    /// Time to first upstream body byte (0 = unknown).
    #[serde(default)]
    pub ttfb_ms: u64,
    /// T1/F3: the serving account's lease-anchored team id (absent for
    /// non-team accounts). Additive; stamped on completion records only.
    #[serde(default)]
    pub team_id: Option<String>,
    /// Broker-admitted actor kind for a team lease (`human` / `machine`).
    #[serde(default)]
    pub actor_kind: Option<String>,
    /// Website3 SSO id admitted by a human team lease.
    #[serde(default)]
    pub website_user_id: Option<String>,
    /// Independently revocable machine id admitted by a machine team lease.
    #[serde(default)]
    pub machine_id: Option<String>,
    /// WP-6/WP-8 step 0 metadata-only lineage (BEY-7192, BEY-7213): proxy
    /// request id, upstream attempt, credential-scoped turn key, bounded
    /// request class/origin/cache-TTL/route labels and settlement status.
    /// Additive; predecessor rows decode as `None`. Attribution only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<crate::inference_outcome::RequestLineage>,
}

impl RequestLog {
    /// The four billable token classes this row recorded, ready for pricing.
    /// Use this rather than `(input_tokens, output_tokens)`: pricing only the
    /// uncached pair is DEF-135 and understated real spend roughly twelvefold
    /// on cache-heavy traffic.
    ///
    /// The row keeps only the provider's aggregate cache-write count, so a
    /// display price from it treats every write at the five-minute rate. Paid
    /// money never reads this: budget settlement prices the provider's TTL
    /// split directly (BEY-7208).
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

/// True when a request was downgraded by the auto-mode safety classifier:
/// the client asked for a fable/sonnet-family model but the served model is
/// an opus-family model (the `opus-4-8` signature, or any other opus serve
/// that differs from the request). Empty `requested` means unknown → never
/// a downgrade.
pub fn is_downgrade(requested: &str, served: &str) -> bool {
    if requested.is_empty() {
        return false;
    }
    let req = requested.to_ascii_lowercase();
    let srv = served.to_ascii_lowercase();
    if !(req.contains("fable") || req.contains("sonnet")) {
        return false;
    }
    if srv.contains("opus-4-8") {
        return true;
    }
    srv.contains("opus") && srv != req
}

/// Recent-request ring capacity (shared across pools). Public so wire
/// consumers (e.g. /sessions coverage math) can detect ring truncation.
pub const MAX_RECENT: usize = 200;

/// Provider authority carried by one Codex rate-limit observation.
///
/// Codex exposes the same window meters through heterogeneous transports, but
/// only some of them can say whether the provider is actually enforcing a
/// limit. Keeping that distinction prevents a meter-only SSE event from being
/// interpreted as an authoritative "not limited" verdict.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(tag = "state", content = "kind", rename_all = "snake_case")]
pub enum CodexLimitSignal {
    /// This transport cannot carry the provider's enforcement signal, or it
    /// carried an unrecognized spelling.
    Unknown,
    /// A signal-capable source explicitly reported that no limit is reached.
    ExplicitNotLimited,
    /// A signal-capable source reported a recognized reached-type.
    Limited(CodexLimitKind),
}

/// Recognized Codex limit kinds. The first five names preserve the exact
/// `x-codex-rate-limit-reached-type` authority; `ProviderReported` is the
/// boolean-only `/wham/usage` resource-poll equivalent.
#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CodexLimitKind {
    RateLimitReached,
    WorkspaceOwnerCreditsDepleted,
    WorkspaceMemberCreditsDepleted,
    WorkspaceOwnerUsageLimitReached,
    WorkspaceMemberUsageLimitReached,
    ProviderReported,
}
/// Setter-level cooldown provenance (DEF-586): a codexlots1 account took two
/// ~30 s cooldowns on 2026-08-16 ~05:55 with NO cause line anywhere in the
/// log — the set moment was invisible because only callers logged, and one
/// caller did not. Meaningful cooldowns (>= 15 s) announce themselves at the
/// setter so no caller can ever bench an account silently again; sub-15 s
/// pacing coolings stay at debug to avoid warn-spam from routine bursts.
fn log_cooldown_set(name: &str, duration_ms: u64, kind: &'static str) {
    if duration_ms >= 15_000 {
        tracing::info!(account = %name, duration_ms, kind, "cooldown set");
    } else {
        tracing::debug!(account = %name, duration_ms, kind, "cooldown set");
    }
}

/// One edge of a per-window provider-exhaustion transition (DEF-572 step 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExhaustionEdge {
    Benched {
        window: &'static str,
        reset_secs: u64,
    },
    Unbenched {
        window: &'static str,
    },
}

/// Pure edge detector for provider-window exhaustion transitions between two
/// rate-limit records. Edge-triggered exactly like the 90% utilization warns:
/// a poll that re-reports an already-exhausted window yields nothing, so the
/// 270 s resource poll cannot spam. `now_secs: None` (invalid clock) yields
/// no edges — an unevaluable clock must not manufacture bench churn.
///
/// `prev` is evaluated at ITS OWN report time (`updated_ms`), not the new
/// clock: a reset that lapsed between polls must read as "was benched, now
/// unbenched", not have the lapse erase the was-benched fact first.
pub fn exhaustion_transitions(
    prev: Option<&RateLimitInfo>,
    next: &RateLimitInfo,
    now_secs: Option<u64>,
) -> Vec<ExhaustionEdge> {
    let Some(now_secs) = now_secs else {
        return Vec::new();
    };
    let prev_eval_secs = prev
        .map(|p| {
            if p.updated_ms > 0 {
                p.updated_ms / 1_000
            } else {
                now_secs
            }
        })
        .unwrap_or(now_secs);
    let mut edges = Vec::new();
    let five = |rl: &RateLimitInfo, now: u64| {
        RateLimitInfo::window_is_exhausted(
            rl.status_5h.as_deref(),
            rl.utilization_5h,
            rl.reset_5h,
            now,
        )
    };
    let seven = |rl: &RateLimitInfo, now: u64| {
        RateLimitInfo::window_is_exhausted(
            rl.status_7d.as_deref(),
            rl.utilization_7d,
            rl.reset_7d,
            now,
        )
    };
    let mut push_edge =
        |window: &'static str, was: bool, is: bool, reset: Option<u64>| match (was, is) {
            (false, true) => edges.push(ExhaustionEdge::Benched {
                window,
                reset_secs: reset.unwrap_or(0),
            }),
            (true, false) => edges.push(ExhaustionEdge::Unbenched { window }),
            _ => {}
        };
    push_edge(
        "5h",
        prev.is_some_and(|p| five(p, prev_eval_secs)),
        five(next, now_secs),
        next.reset_5h,
    );
    push_edge(
        "7d",
        prev.is_some_and(|p| seven(p, prev_eval_secs)),
        seven(next, now_secs),
        next.reset_7d,
    );
    edges
}

/// Rate-limit info extracted from provider headers or equivalent provider
/// resource/stream observations.
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct RateLimitInfo {
    /// 5-hour window utilization 0.0–1.0
    pub utilization_5h: Option<f64>,
    /// Unix epoch seconds when 5h window resets
    pub reset_5h: Option<u64>,
    /// Provider status, surfaced verbatim. Anthropic currently uses values such
    /// as `allowed` and `rejected`; derived providers may use `exhausted`.
    pub status_5h: Option<String>,
    /// 7-day window utilization 0.0–1.0
    pub utilization_7d: Option<f64>,
    /// Unix epoch seconds when 7d window resets
    pub reset_7d: Option<u64>,
    pub status_7d: Option<String>,
    /// Extra usage (overage) status: "allowed" | "rejected"
    pub overage_status: Option<String>,
    pub overage_disabled_reason: Option<String>,
    /// Dedicated included-overage window reset (Anthropic `7d_oi`). This is
    /// separate from the ordinary 5h/7d windows and only becomes routing
    /// cooldown authority when the provider explicitly rejects overage and
    /// either the `7d_oi` window itself or no ordinary window is exhausted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reset_7d_oi: Option<u64>,
    /// Provider-reported included-overage (Fable) meter. Display evidence,
    /// and with `status_7d_oi` the exhaustion predicate that lets
    /// `reset_7d_oi` govern the overage-rejection bench (DEF-2122). It is
    /// not an exact-model token budget.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub utilization_7d_oi: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_7d_oi: Option<String>,
    /// Which claim is currently representative ("five_hour" | "seven_day")
    pub representative_claim: Option<String>,
    /// Provider-declared hard parallel-session entitlement (Kimi `/usages`).
    pub parallel_limit: Option<u32>,
    /// Provider-observed live parallel sessions from Kimi's `parallel.details`.
    /// This is provider evidence, not Throttle's local admission counter.
    pub parallel_in_flight: Option<u32>,
    /// Prepaid provider wallet facts, in whole cents. These remain `None` when
    /// the provider has no wallet rather than manufacturing a zero balance.
    pub booster_balance_cents: Option<i64>,
    pub booster_total_cents: Option<i64>,
    pub booster_monthly_used_cents: Option<i64>,
    pub booster_monthly_limit_cents: Option<i64>,
    pub booster_monthly_limit_enabled: Option<bool>,
    pub booster_currency: Option<String>,
    /// Codex-only enforcement provenance. `None` means this is not a Codex
    /// record (or it predates this field); `Some(Unknown)` is materially
    /// different from an explicit provider "not limited" result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codex_limit_signal: Option<CodexLimitSignal>,
    /// Per-window freshness stamps (0.3.2-A D4). Stamped when a transport
    /// REPORTS the window; carried forward with the retained fields when a
    /// later transport structurally omits the slot. `None` on records persisted
    /// before the field existed — freshness consumers then fall back to the
    /// record-level [`Self::updated_ms`], preserving legacy behavior exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_5h_updated_ms: Option<u64>,
    /// See [`Self::window_5h_updated_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_7d_updated_ms: Option<u64>,
    /// The declared duration, in seconds, of the provider window held in the
    /// 5h slot (Codex `window_minutes` / `limit_window_seconds`), set by
    /// `provider::ratelimit::codex_rate_limit_info` beside the slot it chose.
    /// `None` when the source declared none: display evidence for the
    /// monitor, never a routing input, never a constant. Carried forward with
    /// its slot like [`Self::window_5h_updated_ms`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs_5h: Option<u64>,
    /// The backend's own label for the window in the 5h slot (Codex
    /// `primary` / `secondary`); `None` when the source sent none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_label_5h: Option<String>,
    /// See [`Self::window_secs_5h`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_secs_7d: Option<u64>,
    /// See [`Self::window_label_5h`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub window_label_7d: Option<String>,
    pub updated_ms: u64,
    /// SEC-01 raw provider-meter evidence (D1, DEF-1611): what the parser saw
    /// BEFORE it normalized — exact header text, unclamped percentages, every
    /// declared duration, the Kimi string counts. Filled by the parsers
    /// (`provider::ratelimit::{parse_anthropic, parse_codex}`,
    /// `proxy::codex_stream_rate_limit_info`, `codex_resources::rate_limit_info`,
    /// `provider::kimi_usage::to_rate_limit_info`; `ratelimit::parse_openai`
    /// attaches none, so its reading is stored but never captured) and
    /// consumed ONLY at the capture point: [`StateStore`]'s
    /// `update_rate_limits_at_inner` moves it out as its first statement, so
    /// the stored record, its clones, the legacy twin and the state-engine
    /// payload never carry it. `#[serde(skip)]`: never persisted, never on
    /// `state.json`, never on the fleet buckets.
    #[serde(skip)]
    pub raw: Option<crate::quota_observation::RawMeterSamples>,
    /// SEC-01 (D1, review fixes round 5): the slots whose utilization the
    /// transport SENT as text the parser could not read as a number (`12%`),
    /// so the record holds no value there and the text rides only `raw`.
    /// Set by `provider::ratelimit::{parse_anthropic, parse_codex}` and
    /// `provider::kimi_usage::to_rate_limit_info`; consumed
    /// ONLY at the capture point, which takes it out beside `raw`, so the
    /// stored record and every enforcement read see the default (no mark) and
    /// treat the slot exactly as before. `#[serde(skip)]`, like `raw`.
    #[serde(skip)]
    pub unreadable_utilization: crate::quota_observation::UnreadableUtilization,
}

/// What the SEC-01 capture point does for one store update (D1).
#[derive(Debug)]
enum ObservationCapture {
    /// Emit this update's one observation, with the physical-account
    /// reference the producer holds (`None` = unresolved).
    Emit(Option<crate::quota_observation::PhysicalAccountRef>),
    /// The update re-stores, for a sibling alias, a reading already captured
    /// once under its physical account
    /// ([`StateStore::update_physical_rate_limits`]): no second observation.
    AlreadyCaptured,
}

/// Each slot's utilization exactly as the transport SENT it, read before the
/// DEF-604 non-finite scrub (SEC-01, D1): `Parsed(nan)` and `Unreadable`
/// (`12%`) are readings the provider sent; the scrubbed record says `None`
/// for both and the store carries the slot forward.
#[derive(Debug, Clone, Copy)]
struct SentSlots {
    five_hour: crate::quota_observation::SentUtilization,
    seven_day: crate::quota_observation::SentUtilization,
}

impl RateLimitInfo {
    /// Merge a meter-only Codex update without letting it clear a still-binding
    /// provider limit. Meter/utilization fields remain those of `self`; only
    /// the binding status and its original horizon are retained. An explicit
    /// later source never comes through this branch and therefore replaces the
    /// prior authority normally.
    fn preserve_codex_authority_from(
        &mut self,
        previous: Option<&Self>,
        sampled_now_ms: Option<u64>,
    ) {
        if self.codex_limit_signal != Some(CodexLimitSignal::Unknown) {
            return;
        }
        let Some(previous) = previous else {
            return;
        };
        let Some(previous_signal) = previous.codex_limit_signal.as_ref() else {
            return;
        };

        if !matches!(previous_signal, CodexLimitSignal::Limited(_)) {
            return;
        }

        let now_secs = sampled_now_ms.map(|millis| millis / 1_000);
        let still_binding = |status: Option<&str>, reset: Option<u64>| match now_secs {
            Some(now_secs) => Self::window_is_exhausted(status, Some(1.0), reset, now_secs),
            // With no trustworthy clock, an exhausted status plus a horizon is
            // potentially live authority. Preserve it rather than silently
            // clearing it on evidence that cannot make that determination.
            None => {
                status.is_some_and(|status| status.eq_ignore_ascii_case("exhausted"))
                    && reset.is_some()
            }
        };
        let binding_5h = still_binding(previous.status_5h.as_deref(), previous.reset_5h);
        let binding_7d = still_binding(previous.status_7d.as_deref(), previous.reset_7d);
        if !binding_5h && !binding_7d {
            return;
        }

        self.codex_limit_signal = Some(previous_signal.clone());
        if binding_5h {
            self.status_5h.clone_from(&previous.status_5h);
            self.reset_5h = previous.reset_5h;
        }
        if binding_7d {
            self.status_7d.clone_from(&previous.status_7d);
            self.reset_7d = previous.reset_7d;
        }
    }

    /// Whether one provider window is binding at `now_secs`.
    ///
    /// Anthropic's production exhaustion envelope is `status=rejected` with a
    /// finite utilization at or above 1.0 and a future reset. Other adapters
    /// derive the older `status=exhausted` spelling. A generic rejection below
    /// full utilization is deliberately not enough: it remains a burst or a
    /// provider-specific rejection rather than idling the account for hours.
    pub(crate) fn window_is_exhausted(
        status: Option<&str>,
        utilization: Option<f64>,
        reset: Option<u64>,
        now_secs: u64,
    ) -> bool {
        if !reset.is_some_and(|reset| reset > now_secs) {
            return false;
        }
        match status {
            Some(status) if status.eq_ignore_ascii_case("exhausted") => true,
            Some(status) if status.eq_ignore_ascii_case("rejected") => {
                utilization.is_some_and(|utilization| utilization.is_finite() && utilization >= 1.0)
            }
            _ => false,
        }
    }

    /// The later reset of every currently exhausted ordinary provider window.
    /// This is the authoritative wake horizon shared by routing and cooldowns.
    pub fn exhaustion_reset_at(&self, now_secs: u64) -> Option<u64> {
        let reset_5h = Self::window_is_exhausted(
            self.status_5h.as_deref(),
            self.utilization_5h,
            self.reset_5h,
            now_secs,
        )
        .then_some(self.reset_5h)
        .flatten();
        let reset_7d = Self::window_is_exhausted(
            self.status_7d.as_deref(),
            self.utilization_7d,
            self.reset_7d,
            now_secs,
        )
        .then_some(self.reset_7d)
        .flatten();
        match (reset_5h, reset_7d) {
            (Some(a), Some(b)) => Some(a.max(b)),
            (a, b) => a.or(b),
        }
    }

    /// Whether any ordinary provider window is exhausted at `now_secs`.
    pub fn is_exhausted_at(&self, now_secs: u64) -> bool {
        self.exhaustion_reset_at(now_secs).is_some()
    }
}

// ---------------------------------------------------------------------------
// Codex provider-resource inventory and reset-redemption journal
// ---------------------------------------------------------------------------

/// Authentication freshness for one redacted physical Codex credential.
#[derive(Debug, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CodexAuthFreshness {
    Valid,
    ReauthRequired,
    #[default]
    Unknown,
}

impl CodexAuthFreshness {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Valid => "valid",
            Self::ReauthRequired => "reauth_required",
            Self::Unknown => "unknown",
        }
    }
}

/// One provider-owned Codex subscription window. Percentages stay in the
/// integer 0..=100 display unit: fractional provider values round down, and
/// values above 100 clamp to 100. Rounding cannot make a sub-100 window
/// authorize reset redemption. No binary float is persisted here.
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
pub struct CodexResourceWindow {
    pub used_percent: u16,
    pub reset_at: Option<u64>,
    pub window_seconds: Option<u64>,
}

/// Exact paid usage-credit state. `balance` is the provider decimal string,
/// deliberately not an `f64`; `unit` names the provider-owned non-fungible
/// credit unit rather than pretending it is USD or a local overflow budget.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CodexPaidCredits {
    pub has_credits: bool,
    pub unlimited: bool,
    pub balance: Option<String>,
    pub unit: String,
}

/// Bounded provider detail for one earned reset credit. The opaque id is
/// durable because selecting/retrying that credit is part of exactly-once
/// authority; titles, descriptions, emails, tokens, and raw bodies are not.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CodexResetCredit {
    pub id: String,
    pub reset_type: String,
    pub status: String,
    pub granted_at: String,
    pub expires_at: Option<String>,
}

/// Latest bounded provider snapshot for one physical Codex credential.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CodexResourceSnapshot {
    pub plan_type: Option<String>,
    pub primary: Option<CodexResourceWindow>,
    pub secondary: Option<CodexResourceWindow>,
    pub paid_credits: Option<CodexPaidCredits>,
    /// Authoritative count from the usage response. Detail rows can be capped
    /// or temporarily unavailable, so this count is never derived from them.
    pub reset_credits_available: Option<u64>,
    #[serde(default)]
    pub reset_credits: Vec<CodexResetCredit>,
    pub provider_limit_reached: bool,
    pub observed_at_ms: u64,
    pub auth_freshness: CodexAuthFreshness,
    pub last_error_code: Option<String>,
}

impl CodexResourceSnapshot {
    /// A weekly window is identified by provider duration, never array position.
    pub fn weekly_window(&self) -> Option<&CodexResourceWindow> {
        self.primary
            .iter()
            .chain(self.secondary.iter())
            .filter(|window| window.window_seconds == Some(604_800))
            .max_by_key(|window| window.used_percent)
    }

    /// Provider inventory is usable for entitlement only while its clock and
    /// authentication are valid. Future/absent observations confer no authority.
    pub fn plan_evidence_fresh(&self, now_ms: u64) -> bool {
        self.auth_freshness == CodexAuthFreshness::Valid
            && self.observed_at_ms > 0
            && now_ms
                .checked_sub(self.observed_at_ms)
                .is_some_and(|age| age <= CODEX_PLAN_EVIDENCE_FRESH_MS)
    }

    /// Only recognized paid plan names are positive evidence. Unknown future
    /// names remain diagnostic data until their meaning is established.
    pub fn fresh_paid_plan(&self, now_ms: u64) -> bool {
        self.plan_witness(now_ms) == crate::codex_entitlement::PlanWitness::FreshEntitled
    }

    /// The entitlement plan witness of this snapshot: fresh authenticated
    /// inventory naming a plan the pinned Codex client recognizes
    /// ([`crate::codex_entitlement::plan_entitlement`]); otherwise unmeasured.
    pub fn plan_witness(&self, now_ms: u64) -> crate::codex_entitlement::PlanWitness {
        use crate::codex_entitlement::{plan_entitlement, PlanWitness};
        if !self.plan_evidence_fresh(now_ms) {
            return PlanWitness::Unmeasured;
        }
        match self.plan_type.as_deref().and_then(plan_entitlement) {
            Some(true) => PlanWitness::FreshEntitled,
            Some(false) => PlanWitness::FreshUnentitled,
            None => PlanWitness::Unmeasured,
        }
    }

    pub fn authoritatively_exhausted(&self) -> bool {
        self.provider_limit_reached
            && self
                .primary
                .as_ref()
                .into_iter()
                .chain(self.secondary.as_ref())
                .any(|window| window.used_percent >= 100)
    }
}

/// Durable status of the latest logical reset-redemption attempt.
#[derive(Debug, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum CodexRedemptionOutcome {
    #[default]
    Pending,
    Reset,
    AlreadyRedeemed,
    NothingToReset,
    NoCredit,
}

impl CodexRedemptionOutcome {
    pub fn is_success(self) -> bool {
        matches!(self, Self::Reset | Self::AlreadyRedeemed)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Reset => "reset",
            Self::AlreadyRedeemed => "already_redeemed",
            Self::NothingToReset => "nothing_to_reset",
            Self::NoCredit => "no_credit",
        }
    }
}

/// The latest durable intent/receipt for one physical credential. A pending
/// row is retried with exactly this `idempotency_key` after restart.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CodexRedemptionReceipt {
    pub idempotency_key: String,
    pub credit_id: Option<String>,
    pub triggering_snapshot_ms: u64,
    pub outcome: CodexRedemptionOutcome,
    pub started_at_ms: u64,
    pub completed_at_ms: Option<u64>,
    pub reconciled_at_ms: Option<u64>,
    pub last_error_code: Option<String>,
}

/// Current bounded resource state plus the exactly-once journal head.
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq, Eq)]
pub struct CodexResourceState {
    pub snapshot: Option<CodexResourceSnapshot>,
    pub redemption: Option<CodexRedemptionReceipt>,
    /// Resets whose completion Throttle has observed under one of its own
    /// idempotency keys since this model was installed.
    pub resets_consumed_total: u64,
}

/// Calibrated per-account window-cap estimate. Anthropic's headers expose
/// utilization *fractions*, not absolute caps; combining them with throttle's
/// own token counts yields `cap ≈ tokens_used / utilization`, smoothed with
/// an EWMA across samples. Persisted so it survives restarts.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CapEstimate {
    /// EWMA of tokens_used/utilization for the 5h window; 0 = uncalibrated.
    #[serde(default)]
    pub cap_5h: f64,
    /// EWMA of tokens_used/utilization for the 7d window; 0 = uncalibrated.
    #[serde(default)]
    pub cap_7d: f64,
    /// Throttle-local token count within the current 5h window.
    #[serde(default)]
    pub tokens_5h: u64,
    /// Throttle-local request count within the current 5h window (anchored
    /// with `tokens_5h`). Feeds the sustainable-rate governor sizing.
    #[serde(default)]
    pub requests_5h: u64,
    /// EWMA of requests / utilization-gained-since-anchor for the 5h window —
    /// the estimated number of requests one full window can carry; 0 =
    /// uncalibrated.
    #[serde(default)]
    pub req_cap_5h: f64,
    /// Upstream 5h utilization observed when the counters were (re)anchored.
    /// The 5h token- and request-cap samples divide by the utilization gained
    /// since then, so a mid-window (re)start never skews the estimates low.
    #[serde(default)]
    pub util_5h_at_anchor: f64,
    /// Epoch secs of the 5h reset the counter is anchored to.
    #[serde(default)]
    pub anchor_reset_5h: u64,
    /// Throttle-local token count within the current 7d window.
    #[serde(default)]
    pub tokens_7d: u64,
    /// Upstream 7d utilization observed when the 7d counter was (re)anchored.
    /// The 7d token-cap sample divides by the utilization gained since then,
    /// so a mid-window (re)start never skews the estimate low for up to 7d.
    #[serde(default)]
    pub util_7d_at_anchor: f64,
    /// Epoch secs of the 7d reset the counter is anchored to.
    #[serde(default)]
    pub anchor_reset_7d: u64,
    /// Epoch-ms of the last accepted EWMA sample (throttles calibration:
    /// headers arrive per response and ~10 samples converge the EWMA fully).
    #[serde(default)]
    pub last_sample_ms: u64,
    #[serde(default)]
    pub updated_ms: u64,
}

/// Per-day token and API-cost accumulator (all accounts combined).
///
/// The two cache columns are additive (`serde(default)`) and were introduced with
/// DEF-135: `api_cost_usd` previously priced only `input_tokens` + `output_tokens`,
/// which on cache-heavy Claude Code traffic is a small fraction of the real bill.
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct DailyBucket {
    pub input_tokens: u64,
    pub output_tokens: u64,
    /// Cache-READ prompt tokens billed at 10% of the input rate.
    #[serde(default)]
    pub cache_read_tokens: u64,
    /// Cache-WRITE prompt tokens of both TTL classes: five-minute writes
    /// billed at 125% and one-hour writes at 200% of the input rate. The
    /// column keeps the provider aggregate; `api_cost_usd` carries each class
    /// at its own rate (BEY-7208).
    #[serde(default)]
    pub cache_creation_tokens: u64,
    /// What those tokens would have cost on the public API (USD).
    pub api_cost_usd: f64,
    /// CP16: settled strict liability, including unknown charges at their full hold.
    /// Absent in predecessor buckets; admission seeds it from their actual spend.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceiling_committed_micros: Option<u64>,
    /// Settled daily-budget charges in integer micros, including realistic held charges.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_committed_micros: Option<u64>,
}

impl DailyBucket {
    /// Fold one attempt's five token classes and its priced cost into the day.
    fn absorb(&mut self, spend: crate::pricing::TokenSpend, cost: f64) {
        let charge = crate::paid_ceiling::usd_charge_to_micros(cost)
            .map_or(u64::MAX, |amount| amount.micros);
        self.absorb_micros(spend, cost, charge);
    }

    fn absorb_micros(&mut self, spend: crate::pricing::TokenSpend, cost: f64, charge: u64) {
        let previous = self.budget_committed_micros.unwrap_or_else(|| {
            crate::paid_ceiling::usd_charge_to_micros(self.api_cost_usd)
                .map_or(u64::MAX, |amount| amount.micros)
        });
        self.budget_committed_micros = Some(previous.saturating_add(charge));
        self.input_tokens = self.input_tokens.saturating_add(spend.input);
        self.output_tokens = self.output_tokens.saturating_add(spend.output);
        self.cache_read_tokens = self.cache_read_tokens.saturating_add(spend.cache_read);
        self.cache_creation_tokens = self
            .cache_creation_tokens
            .saturating_add(spend.cache_creation_total());
        if let Some(committed) = &mut self.ceiling_committed_micros {
            *committed = committed.saturating_add(charge);
        }
        self.api_cost_usd += cost;
    }
}

/// A durable holding key for a completed account cost whose authorization day
/// cannot be read. It sorts after every canonical `YYYY-MM-DD` key so a later
/// retention pass cannot erase the liability. The next valid account-cost or
/// budget-reservation mutation conservatively assigns it to that current day.
const CLOCKLESS_BUDGET_DAY: &str = "~clock-unavailable";

fn merge_daily_bucket(target: &mut DailyBucket, source: DailyBucket) {
    target.input_tokens = target.input_tokens.saturating_add(source.input_tokens);
    target.output_tokens = target.output_tokens.saturating_add(source.output_tokens);
    target.cache_read_tokens = target
        .cache_read_tokens
        .saturating_add(source.cache_read_tokens);
    target.cache_creation_tokens = target
        .cache_creation_tokens
        .saturating_add(source.cache_creation_tokens);
    if target.ceiling_committed_micros.is_some() || source.ceiling_committed_micros.is_some() {
        let committed = |bucket: &DailyBucket| {
            bucket.ceiling_committed_micros.unwrap_or_else(|| {
                crate::paid_ceiling::usd_charge_to_micros(bucket.api_cost_usd)
                    .map_or(u64::MAX, |amount| amount.micros)
            })
        };
        target.ceiling_committed_micros =
            Some(committed(target).saturating_add(committed(&source)));
    }
    let budget_committed = |bucket: &DailyBucket| {
        bucket.budget_committed_micros.unwrap_or_else(|| {
            crate::paid_ceiling::usd_charge_to_micros(bucket.api_cost_usd)
                .map_or(u64::MAX, |amount| amount.micros)
        })
    };
    target.budget_committed_micros =
        Some(budget_committed(target).saturating_add(budget_committed(&source)));
    target.api_cost_usd += source.api_cost_usd;
}

fn resolve_clockless_daily_bucket(
    daily: &mut HashMap<String, DailyBucket>,
    budget_day: &str,
) -> bool {
    let Some(clockless) = daily.remove(CLOCKLESS_BUDGET_DAY) else {
        return false;
    };
    merge_daily_bucket(daily.entry(budget_day.to_owned()).or_default(), clockless);
    true
}

fn account_cost_for_day(per: &HashMap<String, DailyBucket>, budget_day: &str) -> f64 {
    per.get(budget_day)
        .map_or(0.0, |bucket| bucket.api_cost_usd)
        + per
            .get(CLOCKLESS_BUDGET_DAY)
            .map_or(0.0, |bucket| bucket.api_cost_usd)
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct BudgetReservation {
    account: String,
    day: String,
    usd: f64,
    created_ms: u64,
    /// BEY-7179 (WP-1 step 5): the dispatched attempt this hold covers,
    /// persisted with the hold before dispatch, so a restart that books the
    /// orphaned hold can still name the attempt it belonged to. Absent for
    /// holds reserved without one (classifier side-calls, the Codex lane) and
    /// in predecessor state files, which therefore load unchanged.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    attempt: Option<ReservationAttempt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    strict: Option<StrictBudgetHold>,
    /// Optional local hold against an operator-declared provider credit grant.
    /// The grant remains separate from the daily API budget and is settled
    /// with the same durable reservation identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    credit: Option<CreditReservation>,
}

/// Both holds share the reservation's durable identity and settlement.
#[derive(Debug, Serialize, Deserialize, Clone)]
struct StrictBudgetHold {
    micros: u64,
    daily_budget_usd: f64,
    project: Option<crate::paid_ceiling::ProjectRef>,
}

/// Limits applied to one overflow attempt before its provider handoff.
pub(crate) struct OverflowBudgetLimits<'a> {
    pub emergency_ceiling_usd: Option<f64>,
    pub project: Option<&'a crate::paid_ceiling::ProjectRef>,
    pub attempt: Option<ReservationAttempt>,
}

#[derive(Debug, Serialize, Deserialize, Clone)]
struct CreditReservation {
    grant_id: String,
    /// New state files store integer microdollars. The alias and compatibility
    /// decoder retain reservations written by the first credit-envelope
    /// release, which stored the same hold as USD.
    #[serde(alias = "usd", deserialize_with = "deserialize_persisted_micros")]
    micros: u64,
}

/// The first accepted amount and expiry for an operator-declared grant. The
/// grant id is the durable identity, so a config reload cannot refill a grant
/// by changing its amount or expiry while keeping the same id.
#[derive(Debug, Serialize, Deserialize, Clone, Copy)]
struct CreditGrantMetadata {
    /// New state files store integer microdollars. Older files used the
    /// `grant_usd` spelling and are converted at load before any admission.
    #[serde(alias = "grant_usd", deserialize_with = "deserialize_persisted_micros")]
    grant_micros: u64,
    expires_at_epoch_secs: u64,
}

/// Decode a durable amount from the current integer representation or the
/// predecessor USD representation. The conversion is used only while reading
/// predecessor state, so all subsequent writes contain integer microdollars.
fn deserialize_persisted_micros<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = serde_json::Value::deserialize(deserializer)?;
    persisted_micros_from_value(&value).map_err(serde::de::Error::custom)
}

fn persisted_micros_from_value(value: &serde_json::Value) -> Result<u64, String> {
    let number = value
        .as_u64()
        .map(Ok)
        .or_else(|| {
            value.as_f64().map(|usd| {
                crate::pricing::usd_to_micros(usd)
                    .map(|amount| amount.0)
                    .map_err(|error| format!("invalid persisted USD amount: {error:?}"))
            })
        })
        .ok_or_else(|| "persisted credit amount must be a non-negative number".to_owned())?;
    let micros = number?;
    if micros > i64::MAX as u64 {
        return Err("persisted credit amount exceeds the signed ledger range".to_owned());
    }
    Ok(micros)
}

/// StateData's whole-file JSON loader uses this decoder for the old spend map.
/// The keyed redb/SQLite backends call the same helper through
/// [`decode_credit_grant_spend`].
fn deserialize_credit_grant_spend<'de, D>(deserializer: D) -> Result<HashMap<String, u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let values = HashMap::<String, serde_json::Value>::deserialize(deserializer)?;
    values
        .iter()
        .map(|(grant_id, value)| {
            persisted_micros_from_value(value)
                .map(|micros| (grant_id.clone(), micros))
                .map_err(serde::de::Error::custom)
        })
        .collect()
}

#[cfg(any(feature = "redb", feature = "sqlite"))]
fn decode_credit_grant_spend(bytes: &[u8]) -> Option<HashMap<String, u64>> {
    let values = serde_json::from_slice::<HashMap<String, serde_json::Value>>(bytes).ok()?;
    values
        .iter()
        .map(|(grant_id, value)| {
            persisted_micros_from_value(value).map(|micros| (grant_id.clone(), micros))
        })
        .collect::<std::result::Result<HashMap<_, _>, _>>()
        .ok()
}

/// Provider-credit facts needed to admit one paid request. The provider grant
/// is operator-declared; this type carries no credential or provider I/O.
#[derive(Debug, Clone, Copy)]
pub struct CreditGrantSpec<'a> {
    pub grant_id: &'a str,
    pub grant_micros: u64,
    pub expires_at_epoch_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CreditEnvelopeSnapshot {
    pub granted_micros: u64,
    pub settled_micros: u64,
    pub held_micros: u64,
    pub remaining_micros: u64,
    pub expired: bool,
    pub unreadable: bool,
}

/// The settlement identity of one dispatched paid attempt: the serve loop's
/// request id and zero-based upstream attempt ordinal, the same pair that keys
/// its settlement evidence (`usage_fact::SettlementKey`). Each attempt
/// reserves its own hold under its own identity; a replay is a new attempt.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
pub(crate) struct ReservationAttempt {
    pub(crate) request_id: String,
    pub(crate) attempt: u32,
}

impl ReservationAttempt {
    pub(crate) fn new(request_id: &str, attempt: usize) -> Self {
        Self {
            request_id: request_id.to_owned(),
            attempt: u32::try_from(attempt).unwrap_or(u32::MAX),
        }
    }

    fn label(&self) -> String {
        format!("{}#{}", self.request_id, self.attempt)
    }
}

/// The attempt identities of the reservations `should_settle` selects, for
/// the conservative-booking log line (bounded: a log line is not a ledger).
fn reservation_attempt_labels(
    data: &StateData,
    should_settle: impl Fn(&BudgetReservation) -> bool,
) -> Vec<String> {
    data.budget_reservations
        .values()
        .filter(|reservation| should_settle(reservation))
        .filter_map(|reservation| reservation.attempt.as_ref().map(ReservationAttempt::label))
        .take(16)
        .collect()
}

/// Provider usage that is complete enough to replace a conservative paid-budget
/// reservation. The type carries every priced token class so cache-heavy turns
/// cannot silently reconcile against only their tiny uncached prompt count.
/// Callers may construct it only after the provider schema accounts for every
/// billable class. Native OpenAI owns schema-zero cache creation, but cache
/// read is exact only when valid cached-token detail splits the whole prompt;
/// missing or invalid detail is conservatively priced as the whole prompt.
/// Anthropic cache-field omission remains incomplete and must retain the
/// original reservation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PricingDecision {
    /// Every billable class and the selected price-table entry are exact.
    Exact,
    /// A safe booked amount is known, but the provider omitted/invalidated a
    /// class split or the selected model could not be priced exactly.
    ConservativeWholePrompt,
    /// Required provider usage is unavailable. This can never release the
    /// original reservation or become an exact lifecycle actual.
    Incomplete,
}

impl PricingDecision {
    pub fn is_exact(self) -> bool {
        self == Self::Exact
    }
}

#[derive(Debug, Clone, Copy)]
pub struct BudgetActualUsage<'a> {
    pub model: &'a str,
    pub fast: bool,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    /// Default/five-minute cache-write tokens. Disjoint from
    /// `cache_creation_1h_tokens`; together they are the provider aggregate.
    pub cache_creation_tokens: u64,
    /// One-hour cache-write tokens, priced at the row's one-hour column
    /// (BEY-7208). Split from the aggregate by
    /// [`crate::pricing::cache_write_classes`], so a missing or inconsistent
    /// provider split on a `ttl: "1h"` request lands here, never in the
    /// cheaper five-minute class.
    pub cache_creation_1h_tokens: u64,
    pub output_tokens: u64,
    /// One typed authority shared by budget settlement, observations,
    /// lifecycle actuals, and provenance.
    pub pricing: PricingDecision,
    /// Whether the provider REPORTED each class, in
    /// `[input, cache_read, cache_creation, output]` order (`cache_creation`
    /// covering both TTL classes) — a measured value,
    /// zero included. `false` for a class it did not report (an unreported
    /// or invalid cache detail, or a class its schema does not have): the
    /// count beside it is a placeholder `0`, never a measurement. Read by the
    /// settlement evidence alone (SEC-06, E4 review), so an unknown class is
    /// never posted as a measured zero; pricing and money are unchanged.
    pub observed: [bool; 4],
}

/// The one successful result of consuming a budget reservation.  Duplicate
/// callbacks receive `None`, which keeps downstream paid-spend/alert/throughput
/// bookkeeping idempotent as well as the persisted account charge itself.
#[derive(Debug, Clone)]
pub struct BudgetSettlement {
    pub account: String,
    pub day: String,
    pub cost_usd: f64,
    /// Settled spend for this reservation's own budget day after applying the
    /// charge.  Alerting must use this value rather than re-reading "today": a
    /// request may reserve immediately before a budget-day rollover and settle
    /// immediately after it.
    pub account_day_spend_usd: f64,
    /// Increment of booked charge above the soft daily budget's remaining allowance.
    /// Sum amounts, not events. Held charges remain marked held and conservative.
    /// Absent for non-overflow settlements and charges within the budget.
    pub soft_budget_overshoot_micros: Option<u64>,
    pub input_tokens: u64,
    pub cache_read_tokens: u64,
    /// Cache-write tokens of both TTL classes (the provider aggregate). The
    /// settled `cost_usd` prices each class at its own rate (BEY-7208).
    pub cache_creation_tokens: u64,
    pub output_tokens: u64,
    /// True for ANY settlement that is not an exact, provider-complete
    /// actual: the booked hold, and a conservatively priced actual alike.
    pub conservative: bool,
    /// True ONLY when no admissible actual existed and the reservation's exact
    /// hold was booked (SEC-06, subscription-economics wave E4, decision D6).
    /// `conservative` is true for a hold too, so it cannot tell a hold from a
    /// conservatively priced settlement; this flag can. Read by the
    /// settlement-evidence emission alone (`usage_fact::SettlementBasis::of`);
    /// no other consumer changes behaviour. The emission it feeds is INERT
    /// until the RC override of `UsageFactSink::deliver_settlement` (wave E6's
    /// rc lane) drives it.
    pub held: bool,
    /// Which of the four token counts above the provider REPORTED, in
    /// `[input, cache_read, cache_creation, output]` order, copied from the
    /// actual ([`BudgetActualUsage::observed`]); all `false` for a hold. A
    /// `false` class's count is a placeholder `0`. Read by the settlement
    /// evidence alone (SEC-06, E4 review): an unreported or not-applicable
    /// class leaves its wire slot absent, never a measured zero.
    pub observed: [bool; 4],
}

/// Lanes 2.0 INT-06 (plan lane D5): an overflow budget reservation that also
/// holds a draw on a project's overflow envelope in the aggregate paid
/// ceiling (`crate::paid_ceiling`).
#[derive(Debug, Clone)]
pub struct CeilingBudgetReservation {
    pub budget_reservation_id: String,
    pub project: crate::paid_ceiling::ProjectRef,
    /// The ceiling's receipt, carrying the rounded authorized micros.
    pub hold: crate::paid_ceiling::HoldReceipt,
}

/// Why [`StateStore::reserve_budget_within_ceiling`] admitted nothing.
#[derive(Clone, PartialEq, Eq)]
pub enum CeilingBudgetRefusal {
    /// The attempt has no strict hold (an unpriced model, or a zero hold):
    /// it must never draw, and neither the owner nor the ceiling was touched.
    NoStrictHold,
    /// No wall-clock sample: nothing was admitted.
    ClockUnavailable,
    /// The overflow owner refused its own daily budget; the ceiling was not
    /// touched.
    OverBudget,
    /// The strict sum, a predecessor hold, or checked arithmetic refuses the cap.
    HardCap,
    /// The admission or its recovery could not be made durable.
    StoreUnavailable,
    /// The legacy floating-point estimate cannot become integer micros.
    Amount(crate::paid_ceiling::MicrosConversionError),
    /// The project ceiling refused; the owner's reservation was removed
    /// before any dispatch, so nothing was charged.
    Ceiling(crate::paid_ceiling::CeilingError),
}

// StrictAdmissionRefused includes this Debug text in client responses. Keep
// diagnostic payloads in the typed error, but never expose their arbitrary text.
impl std::fmt::Debug for CeilingBudgetRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use crate::paid_ceiling::CeilingError;
        match self {
            Self::NoStrictHold => formatter.write_str("NoStrictHold"),
            Self::ClockUnavailable => formatter.write_str("ClockUnavailable"),
            Self::OverBudget => formatter.write_str("OverBudget"),
            Self::HardCap => formatter.write_str("HardCap"),
            Self::StoreUnavailable => formatter.write_str("StoreUnavailable"),
            Self::Amount(error) => formatter.debug_tuple("Amount").field(error).finish(),
            Self::Ceiling(error) => formatter.write_str(match error {
                CeilingError::FailedClosed(_) => "Ceiling(FailedClosed)",
                CeilingError::Store(_) => "Ceiling(Store)",
                CeilingError::NoPolicy => "Ceiling(NoPolicy)",
                CeilingError::Invalid(_) => "Ceiling(Invalid)",
                CeilingError::Conflict(_) => "Ceiling(Conflict)",
                CeilingError::Exclusive(_) => "Ceiling(Exclusive)",
                CeilingError::Capacity(_) => "Ceiling(Capacity)",
                CeilingError::EnvelopeExhausted { .. } => "Ceiling(EnvelopeExhausted)",
                CeilingError::CeilingExhausted { .. } => "Ceiling(CeilingExhausted)",
            }),
        }
    }
}

/// The owner settlement and the ceiling receipt of one
/// [`StateStore::complete_budget_reservation_within_ceiling`].
#[derive(Debug, Clone)]
pub struct CeilingBudgetSettlement {
    /// The overflow owner's own settlement (`None`: already completed).
    pub owner: Option<BudgetSettlement>,
    /// The ceiling's receipt (`Ok(None)`: the hold was already closed). A
    /// failure leaves the hold open, so it keeps counting in full.
    pub ceiling:
        Result<Option<crate::paid_ceiling::SettleReceipt>, crate::paid_ceiling::CeilingError>,
}

/// Upper bound on how long a budget reservation may hold funds. Generously
/// longer than any real request (upstream forward timeout is 600s), so an
/// expired reservation is always a leaked one, never an in-flight request.
/// The aggregate paid ceiling consumes an overflow hold older than this at its
/// full amount (`paid_ceiling`), the same transition `reserve_budget_at` makes.
pub(crate) const RESERVATION_TTL_MS: u64 = 15 * 60_000;

/// Consume one reservation while `StateData` is exclusively locked.  Unknown
/// or partial usage passes `None` and therefore books the exact hold.  A fully
/// observed all-zero five-class vector is the only zero-cost terminal: no model
/// price is needed to prove that zero tokens cost zero dollars.
fn apply_budget_settlement(
    data: &mut StateData,
    reservation: BudgetReservation,
    actual: Option<BudgetActualUsage<'_>>,
    retention_cutoff: Option<&str>,
) -> BudgetSettlement {
    let priced_actual = actual.and_then(|usage| {
        if usage.pricing == PricingDecision::Incomplete {
            return None;
        }
        let spend = crate::pricing::TokenSpend {
            input: usage.input_tokens,
            cache_read: usage.cache_read_tokens,
            cache_creation: usage.cache_creation_tokens,
            cache_creation_1h: usage.cache_creation_1h_tokens,
            output: usage.output_tokens,
        };
        if spend == crate::pricing::TokenSpend::default() {
            Some((spend, 0.0, !usage.pricing.is_exact(), usage.observed))
        } else {
            crate::pricing::strict_api_cost_usd_at(usage.model, usage.fast, spend)
                .map(|cost| (spend, cost, !usage.pricing.is_exact(), usage.observed))
        }
    });
    // `held` is true only in the hold arm: a priced actual, exact or
    // conservative, is never a hold (SEC-06, D6).
    let (cost_usd, spend, conservative, held, observed) =
        if let Some((spend, cost, conservative, observed)) = priced_actual {
            (cost, spend, conservative, false, observed)
        } else {
            // The reservation was durably established before dispatch.  Once a
            // billable socket was attempted, absence of complete pricing facts
            // can never be interpreted as evidence that the provider charged 0.
            (
                reservation.usd,
                crate::pricing::TokenSpend::default(),
                true,
                true,
                [false; 4],
            )
        };

    // Price once in integer micros. Held daily charges keep the realistic amount;
    // the hard-cap ledger consumes the strict amount instead.
    let charge_micros = (!held)
        .then(|| strict_actual_micros(actual))
        .flatten()
        .unwrap_or_else(|| {
            crate::paid_ceiling::usd_charge_to_micros(cost_usd)
                .map_or(u64::MAX, |amount| amount.micros)
        });
    // Each fact records the increment above the budget, not a crossing count.
    // Sum these amounts; a held increment remains explicitly conservative.
    let soft_budget_overshoot_micros = reservation.strict.as_ref().and_then(|limits| {
        crate::paid_ceiling::usd_charge_to_micros(cost_usd).ok()?;
        let budget = crate::paid_ceiling::usd_cap_to_micros(limits.daily_budget_usd)
            .ok()?
            .micros;
        let spent = data
            .per_account_daily
            .get(&reservation.account)
            .map_or(0, |days| {
                [reservation.day.as_str(), CLOCKLESS_BUDGET_DAY]
                    .into_iter()
                    .fold(0_u64, |sum, day| {
                        let amount = days.get(day).map_or(0, |bucket| {
                            bucket.budget_committed_micros.unwrap_or_else(|| {
                                crate::paid_ceiling::usd_charge_to_micros(bucket.api_cost_usd)
                                    .map_or(u64::MAX, |amount| amount.micros)
                            })
                        });
                        sum.saturating_add(amount)
                    })
            });
        charge_micros
            .checked_sub(budget.saturating_sub(spent))
            .filter(|over| *over > 0)
    });
    if let Some(credit) = reservation.credit.as_ref() {
        // A complete measured result refunds any unused hold. Unknown or
        // crashed requests consume the original hold conservatively.
        let charge_micros = if held {
            credit.micros
        } else {
            crate::pricing::usd_to_micros(cost_usd)
                .map(|amount| amount.0)
                .unwrap_or(credit.micros)
        };
        if charge_micros > 0 {
            let settled = data
                .credit_grant_spend
                .entry(credit.grant_id.clone())
                .or_default();
            *settled = settled.saturating_add(charge_micros);
        }
    }

    if spend != crate::pricing::TokenSpend::default() || cost_usd > 0.0 {
        let per = data
            .per_account_daily
            .entry(reservation.account.clone())
            .or_default();
        let bucket = per.entry(reservation.day.clone()).or_default();
        let strict_committed = if reservation.strict.is_some() {
            let previous = bucket.ceiling_committed_micros.unwrap_or_else(|| {
                crate::paid_ceiling::usd_charge_to_micros(bucket.api_cost_usd)
                    .map_or(u64::MAX, |amount| amount.micros)
            });
            let consumed = if held {
                reservation
                    .strict
                    .as_ref()
                    .map_or(charge_micros, |hold| hold.micros)
            } else {
                charge_micros
            };
            Some(previous.saturating_add(consumed))
        } else {
            None
        };
        bucket.absorb_micros(spend, cost_usd, charge_micros);
        if strict_committed.is_some() {
            bucket.ceiling_committed_micros = strict_committed;
        }
        if per.len() > 100 {
            if let Some(cutoff) = retention_cutoff {
                per.retain(|key, _| key.as_str() >= cutoff);
            }
        }
    }
    if cost_usd.is_finite() && cost_usd > 0.0 {
        *data
            .paid_spend_daily
            .entry(reservation.day.clone())
            .or_default() += cost_usd;
        data.all_time_paid_usd += cost_usd;
        if data.paid_spend_daily.len() > 100 {
            if let Some(cutoff) = retention_cutoff {
                data.paid_spend_daily
                    .retain(|key, _| key.as_str() >= cutoff);
            }
        }
    }

    let account_day_spend_usd = data
        .per_account_daily
        .get(&reservation.account)
        .map_or(0.0, |days| account_cost_for_day(days, &reservation.day));

    BudgetSettlement {
        account: reservation.account,
        day: reservation.day,
        cost_usd,
        account_day_spend_usd,
        soft_budget_overshoot_micros,
        input_tokens: spend.input,
        cache_read_tokens: spend.cache_read,
        cache_creation_tokens: spend.cache_creation_total(),
        output_tokens: spend.output,
        conservative,
        held,
        observed,
    }
}

fn strict_actual_micros(actual: Option<BudgetActualUsage<'_>>) -> Option<u64> {
    let usage = actual.filter(|usage| usage.pricing != PricingDecision::Incomplete)?;
    let spend = crate::pricing::TokenSpend {
        input: usage.input_tokens,
        cache_read: usage.cache_read_tokens,
        cache_creation: usage.cache_creation_tokens,
        cache_creation_1h: usage.cache_creation_1h_tokens,
        output: usage.output_tokens,
    };
    if spend == crate::pricing::TokenSpend::default() {
        return Some(0);
    }
    crate::pricing::strict_api_cost_micros_at(usage.model, usage.fast, spend)
        .ok()
        .flatten()
        .map(|amount| amount.0)
}

fn overflow_charge(
    settlement: &BudgetSettlement,
    actual: Option<BudgetActualUsage<'_>>,
) -> crate::paid_ceiling::OverflowCharge {
    use crate::paid_ceiling::OverflowCharge;
    if !settlement.held {
        if let Some(micros) = strict_actual_micros(actual) {
            return OverflowCharge::Priced {
                amount: crate::paid_ceiling::ConvertedMicros::exact(micros),
                legacy_cost_usd: settlement.cost_usd.to_string(),
            };
        }
    }
    OverflowCharge::Unknown
}

/// Settle every reservation matching `should_settle` conservatively.  This is
/// shared by startup recovery and the live TTL sweep so neither path can drift
/// back to deleting an unknown post-dispatch charge.
///
/// Outside the settlement-evidence contract by design (SEC-06, D6 amendment):
/// neither path knows which request or attempt a recovered reservation
/// belonged to, so the settlements it returns carry no attempt identity and
/// no `SettlementEvidence` is emitted for them — the callers only log. No
/// driver exists or is planned; the E4 receipt and CAP-121 state it.
fn complete_matching_budget_reservations(
    data: &mut StateData,
    should_settle: impl Fn(&BudgetReservation) -> bool,
    retention_cutoff: Option<&str>,
) -> Vec<BudgetSettlement> {
    let ids = data
        .budget_reservations
        .iter()
        .filter(|(_, reservation)| {
            should_settle(reservation)
                && (reservation.credit.is_none() || data.unreadable_credit_rows.is_empty())
        })
        .map(|(id, _)| id.clone())
        .collect::<Vec<_>>();
    let mut settlements = Vec::with_capacity(ids.len());
    for id in ids {
        if let Some(reservation) = data.budget_reservations.remove(&id) {
            settlements.push(apply_budget_settlement(
                data,
                reservation,
                None,
                retention_cutoff,
            ));
        }
    }
    settlements
}

/// Snapshot returned by `savings_snapshot()` for the status endpoint + CLI.
///
/// Savings honesty: the `*_cost_usd` fields are the GROSS list-price value of
/// all served traffic; the `*_paid_usd` fields are the SETTLED paid API spend
/// (overflow lane + per-token-billed classifier); the `*_net_usd` fields are
/// gross minus paid — the figure the savings display headlines. All additive
/// (serde defaults), so older readers keep working.
#[derive(Debug, Serialize, Deserialize, Default, Clone)]
pub struct SavingsSnapshot {
    pub today_input: u64,
    pub today_output: u64,
    pub today_cost_usd: f64,
    pub week_input: u64,
    pub week_output: u64,
    pub week_cost_usd: f64,
    pub all_time_input: u64,
    pub all_time_output: u64,
    pub all_time_cost_usd: f64,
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

/// A standing removal tombstone (BEY-7031, design
/// `docs/design/state-engine-ingest-boundary.md` §4.3): `clear_rate_limits`
/// retired the account's window authority in the observed layer, but the
/// durable state engine has not committed the matching removal. It lives in
/// `StateData.rate_limit_tombstones`, persisted on every tier (the
/// `rate_limit_tombstones` durable key), and the next engine attach replays it
/// as a durable removal before Phase A, so a pre-clear engine slot can never
/// come back into routing across a fault latch, a crash or a restart.
///
/// `enqueue_no` comes from the process-wide `next_enqueue_no` counter and
/// orders the tombstone against other commands IN THE SAME PROCESS only (the
/// compare-and-clear of [`StateStore::tombstone_clear_if`]). It is persisted
/// with the tombstone but never compared across restarts: the attach
/// tombstone phase consumes every loaded tombstone by exact value before any
/// in-process removal can be compared with it.
#[derive(Debug, Serialize, Deserialize, Default, Clone, Copy, PartialEq, Eq)]
pub struct RateLimitTombstone {
    /// Wall-clock ms of the observed-layer removal; the replayed durable
    /// removal carries it as its ingest stamp (A11: clocks are inputs).
    pub cleared_ms: u64,
    /// Per-process enqueue identity (see the type docs).
    pub enqueue_no: u64,
}

/// Process-wide enqueue counter (design §4.2): one number shared by every
/// removal tombstone and, once the ingest mailbox lands, by observations and
/// `Flush` barriers, so a single comparison orders them. Starts at 1 in every
/// process; values are meaningless across restarts.
static NEXT_ENQUEUE_NO: AtomicU64 = AtomicU64::new(1);

/// Take the next process-wide enqueue number (strictly increasing within one
/// process; see [`NEXT_ENQUEUE_NO`]). Its callers are `sqlite`-gated.
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub(crate) fn next_enqueue_no() -> u64 {
    NEXT_ENQUEUE_NO.fetch_add(1, Ordering::Relaxed)
}

#[derive(Serialize, Deserialize, Default, Clone)]
struct StateData {
    #[serde(default)]
    accounts: HashMap<String, AccountState>,
    #[serde(default)]
    sticky: HashMap<String, StickyEntry>,
    #[serde(default)]
    quota: HashMap<String, QuotaWindow>,
    #[serde(default)]
    rate_limits: HashMap<String, RateLimitInfo>,
    /// BEY-7031: removal tombstones keyed by account (see
    /// [`RateLimitTombstone`]). Written under `inner` in the same critical
    /// section as the observed-layer removal whenever the durable removal did
    /// not commit synchronously; consumed by the attach tombstone phase.
    /// Carried by the `rate_limit_tombstones` durable key: a `serde(default)`
    /// field alone would reach `state.json` on write-through and be dropped
    /// on every SQLite/redb load.
    #[serde(default)]
    rate_limit_tombstones: HashMap<String, RateLimitTombstone>,
    /// 0.3.4-B2e (SM1e): the decision-read projection of the durable state
    /// engine — the COMMITTED window facts per account, maintained by the
    /// engine host under the engine-store lock so it can never interleave out
    /// of order with `rate_limits` (the retained legacy twin). Deliberately
    /// ephemeral (`serde(skip)`): the durable truth is `state-engine.sqlite`;
    /// attach-time reconciliation rebuilds this map. Only window fields are
    /// populated — `routing_snapshot_with` reads nothing else from it.
    #[cfg(feature = "sqlite")]
    #[serde(skip)]
    engine_rate_limits: HashMap<String, RateLimitInfo>,
    /// Durable definitive 401/403 evidence. Unlike ephemeral health-check
    /// backoff, this survives restart so a persistently rejected subscription
    /// cannot reappear as healthy after every daemon bounce.
    #[serde(default)]
    account_failures: HashMap<String, AccountFailureTrack>,
    /// Physical-credential-keyed Codex provider resources. Keys are redacted
    /// SHA-256 fingerprints produced by `codex_resources`; no provider account
    /// id, email, token, or raw response is stored here.
    #[serde(default)]
    codex_resources: HashMap<String, CodexResourceState>,
    /// DEF-588: typed Kimi identity evidence per config account name — the
    /// `/usages` poller's classification through the landed
    /// `account_identity` contract, rendered by `/status` (DEF-589).
    /// Ephemeral on purpose: the poller re-establishes it within one poll
    /// interval, and an unrestored store honestly renders `unproven` instead
    /// of resurrecting a stale identity claim as fresh.
    #[serde(skip)]
    kimi_identity: HashMap<String, crate::account_identity::IdentityEvidence>,
    /// Calibrated per-account window-cap estimates (see `CapEstimate`).
    #[serde(default)]
    cap_estimates: HashMap<String, CapEstimate>,
    /// If set, all requests are forced to this account (overrides routing).
    #[serde(default)]
    pinned_account: Option<String>,
    #[serde(default)]
    pinned_by_pool: HashMap<String, Option<String>>,
    /// The most recent account that successfully handled a proxied request.
    #[serde(default)]
    last_used_account: Option<String>,
    #[serde(default)]
    last_used_by_pool: HashMap<String, String>,
    /// Recent request log — capped at MAX_RECENT entries, persisted to survive restarts.
    #[serde(default)]
    recent_requests: VecDeque<RequestLog>,
    /// Bounded exact-model observations, independent of the short request ring.
    /// Missing on older stores means no recorded model history.
    #[serde(default)]
    model_usage: crate::model_usage::ModelUsageHistory,
    #[serde(skip)]
    outcome_counters: [crate::inference_outcome::OutcomeCounters; 6],
    /// Generic keyed operator-override table (Phase 6 Task 18 — the 8→1
    /// collapse). ONE store replaces the 8 typed override field pairs
    /// (`model`/`governor`/`strategy`/`burst_limit`/`fallback`/`effort`/
    /// `thinking`/`alerts`). Key = `(pool namespace or None for the
    /// claude/global slot, override key)`; values are validated per key by
    /// [`StateStore::set_override`] before they land here, so the legacy
    /// actuator getters can never observe an out-of-domain value. Ephemeral
    /// like the typed fields it replaces (`alerts` is always global — the
    /// `AtomicBool` it replaces had no pool dimension).
    #[serde(skip)]
    overrides: HashMap<(Option<String>, String), String>,
    /// Retired per-flow priority residue (ephemeral): flow key (real trace or
    /// synthesized `cc-session/…`) -> historical class string. Retained only so
    /// old controls can clear it; serving never reads it to rank dispatch.
    #[serde(skip)]
    flow_priority_override: HashMap<String, String>,
    /// Per-account burst window: timestamps of recent requests (ephemeral).
    #[serde(skip)]
    burst_windows: HashMap<String, VecDeque<u64>>,
    /// Daily token + cost buckets keyed by "YYYY-MM-DD" (all accounts combined).
    #[serde(default)]
    global_daily: HashMap<String, DailyBucket>,
    /// Per-account daily cost buckets: account -> "YYYY-MM-DD" -> bucket. Used to
    /// enforce the API overflow lane's daily USD budget.
    #[serde(default)]
    per_account_daily: HashMap<String, HashMap<String, DailyBucket>>,
    /// In-flight overflow reservations. They are persisted and count for their
    /// entire UTC day if a process dies before usage can be reconciled.
    #[serde(default)]
    budget_reservations: HashMap<String, BudgetReservation>,
    /// Settled spend per operator-declared provider credit grant.
    #[serde(default, deserialize_with = "deserialize_credit_grant_spend")]
    credit_grant_spend: HashMap<String, u64>,
    /// Original amount and expiry accepted for each provider credit grant.
    /// This prevents a config reload from changing a grant's authority under
    /// an existing durable id.
    #[serde(default)]
    credit_grant_metadata: HashMap<String, CreditGrantMetadata>,
    /// Preserve unknown grant rows through a keyed import and the JSON mirror.
    /// The keyed store retains the original bytes through its held-key list.
    #[serde(skip)]
    unreadable_credit_rows: HashMap<&'static str, serde_json::Value>,
    /// All-time totals.
    #[serde(default)]
    all_time_input: u64,
    #[serde(default)]
    all_time_output: u64,
    #[serde(default)]
    all_time_cost_usd: f64,
    /// Settled PAID API spend per "YYYY-MM-DD" day: the overflow lane plus the
    /// classifier when its provider bills per token. Savings honesty: this is
    /// what the savings display SUBTRACTS from the gross list-price value to
    /// report a NET figure (money actually spent is not money saved).
    #[serde(default)]
    paid_spend_daily: HashMap<String, f64>,
    /// All-time settled paid API spend (same sources).
    #[serde(default)]
    all_time_paid_usd: f64,
    /// Learned per-account admission capacity, keyed by pool namespace:
    /// pool -> account -> (concurrency limit, rpm). Only CAPACITY is stored —
    /// never failure signals (recent_429, cooldown residue) — so a restart
    /// warm-starts the limiter without resurrecting failure state.
    #[serde(default)]
    learned_admission: HashMap<String, HashMap<String, (f64, f64)>>,
    /// Structured, format-INDEPENDENT learned capacity, keyed by pool namespace:
    /// `pool -> [(account, family, limit, rpm)]`. Written ALONGSIDE the composite
    /// `learned_admission` map on every persist, with the CURRENT admission-key
    /// grammar already decoded into `(account, family)` COLUMNS by the proxy
    /// (`learned_to_rows`). A future key-format change re-mints the composite key
    /// from these columns (`rows_to_warm_start`) instead of orphaning the stored
    /// string, so per-family capacity carries over across a rekey in the DEFAULT
    /// JSON build — the same property the sqlite columnar table gives, with no
    /// feature. The whole grammar lives proxy-side; `state.rs` only shuttles the
    /// already-split columns, so no tier ever re-parses a composite key.
    #[serde(default)]
    learned_capacity_rows: HashMap<String, Vec<CapacityRow>>,
    /// Wall-clock ms of the last daemon write (set by the writer/flush paths).
    /// Lets a structured backend (sqlite) detect that a JSON-only binary wrote a
    /// FRESHER `state.json` since the backend last committed, and re-import it on
    /// open instead of silently loading its own stale snapshot. `0` on legacy
    /// files and on stores that never wrote.
    #[serde(default)]
    persisted_at_ms: u64,
    /// On-disk schema version. Legacy (pre-versioning) files deserialize to `0`
    /// via `#[serde(default)]`; `migrate_state_data` bumps the in-memory copy to
    /// `STATE_SCHEMA_VERSION` at load so future format changes have a versioned
    /// baseline and can run stepwise store-owned migrations without silently
    /// discarding data.
    #[serde(default)]
    schema_version: u32,
}

/// Current on-disk state schema version. Bump when a store-owned migration is
/// added to `migrate_state_data`.
pub const STATE_SCHEMA_VERSION: u32 = 5;

/// Bring a just-loaded `StateData` up to `STATE_SCHEMA_VERSION` in memory,
/// running stepwise store-owned migrations. Mutates only the in-memory copy —
/// the file is rewritten lazily on the next persist — so read-only CLI loads
/// migrate their view harmlessly. v0 -> v1 has no destructive store-owned step:
/// the learned-admission key reconciliation is idempotent and applied proxy-side
/// at warm-start; v1 simply marks the state as versioned.
fn migrate_state_data(data: &mut StateData) {
    if data.schema_version >= STATE_SCHEMA_VERSION {
        return;
    }
    let from = data.schema_version;
    data.schema_version = STATE_SCHEMA_VERSION;
    tracing::info!(from, to = STATE_SCHEMA_VERSION, "migrated state schema");
}

// ---------------------------------------------------------------------------
// Generic keyed override surface (Phase 6 Task 18 — the 8→1 collapse)
// ---------------------------------------------------------------------------

/// The known-keys allowlist for the generic override surface — the 8 controls
/// the collapsed `cmd_*`/handler families actuated, plus `speed` (the July
/// 2026 fast-mode toggle, added through the same generic surface). An unknown
/// key is rejected by [`StateStore::set_override`] (fail closed) so an
/// arbitrary `:key` can never mint a new control.
pub const OVERRIDE_KEYS: &[&str] = &[
    "model",
    "governor",
    "strategy",
    "burst_limit",
    "overflow_streams",
    "fallback",
    "effort",
    "thinking",
    "speed",
    "alerts",
];

/// True when `key` is one of the collapsed override keys.
pub fn is_override_key(key: &str) -> bool {
    OVERRIDE_KEYS.contains(&key)
}

/// Rejection from the validated generic override store (finding-12): an
/// UNKNOWN key or an OUT-OF-DOMAIN value never reaches the legacy actuator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OverrideError {
    /// The key is not one of [`OVERRIDE_KEYS`].
    UnknownKey(String),
    /// The value is outside the key's validated domain.
    InvalidValue { key: String, reason: String },
}

impl std::fmt::Display for OverrideError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OverrideError::UnknownKey(key) => {
                write!(
                    f,
                    "unknown override key '{key}' (valid: {})",
                    OVERRIDE_KEYS.join(", ")
                )
            }
            OverrideError::InvalidValue { key, reason } => {
                write!(f, "invalid value for override '{key}': {reason}")
            }
        }
    }
}

impl std::error::Error for OverrideError {}

/// Per-key value validation — the SAME domains the typed `cmd_*`/handlers
/// enforced before the collapse (finding-12: the generic surface must not
/// lose them). Returns the reason string on rejection.
fn validate_override_value(key: &str, val: &str) -> Result<(), OverrideError> {
    let reason = match key {
        // The old `/model` handler accepted any string; require non-empty and
        // bounded so a degenerate value cannot reach the routing actuator.
        "model" => {
            if !val.is_empty() && val.len() <= 200 {
                return Ok(());
            }
            "expected a non-empty model name (at most 200 chars)"
        }
        "governor" => {
            if matches!(val, "on" | "off") {
                return Ok(());
            }
            "expected 'on' or 'off'"
        }
        "strategy" => {
            if RoutingStrategy::from_str(val).is_some() {
                return Ok(());
            }
            "expected one of: optimal, maximus, reaper, carousel, cushion, stagger"
        }
        "burst_limit" => {
            if val.parse::<u32>().is_ok() {
                return Ok(());
            }
            "expected a non-negative integer (requests/min; 0 disables pacing)"
        }
        "overflow_streams" => {
            if val
                .parse::<usize>()
                .is_ok_and(|n| (1..=crate::pressure::MAX_OVERFLOW_STREAMS).contains(&n))
            {
                return Ok(());
            }
            "expected the live paid-lane stream count, an integer from 1 to 64"
        }
        // "off" is the explicit-disable sentinel (the old tri-state
        // `Some(None)`); anything else is an explicit fallback model.
        "fallback" => {
            if !val.is_empty() && val.len() <= 200 {
                return Ok(());
            }
            "expected a non-empty model name or 'off' (at most 200 chars)"
        }
        "effort" => {
            if matches!(val, "low" | "medium" | "high" | "xhigh" | "max") {
                return Ok(());
            }
            "expected one of: low, medium, high, xhigh, max"
        }
        "thinking" => {
            if matches!(val, "adaptive" | "disabled") {
                return Ok(());
            }
            "expected 'adaptive' or 'disabled'"
        }
        // Fast mode (July 2026): "fast" injects `speed:"fast"` + the fast-mode
        // beta on fast-capable models; "default" is an explicit no-op spelling
        // (equivalent to clearing the override).
        "speed" => {
            if matches!(val, "fast" | "default") {
                return Ok(());
            }
            "expected 'fast' or 'default'"
        }
        "alerts" => {
            if matches!(val, "muted" | "unmuted") {
                return Ok(());
            }
            "expected 'muted' or 'unmuted'"
        }
        _ => return Err(OverrideError::UnknownKey(key.to_owned())),
    };
    Err(OverrideError::InvalidValue {
        key: key.to_owned(),
        reason: reason.to_owned(),
    })
}

// ---------------------------------------------------------------------------
// Store
// ---------------------------------------------------------------------------

/// The `StateData` mutex plus a monotonic MUTATION STAMP (DEF-609).
///
/// The stamp advances when a lock guard that was dereferenced mutably
/// is released, so it is complete BY CONSTRUCTION over every present and
/// future `StateData` mutation — no per-mutator bookkeeping to forget. Guarded
/// status readers (`proxy.rs` `StatusBodyCache`) compare stamps to decide
/// whether a cached composition is still current; a read-only lock (`Deref`
/// only, e.g. the background writer's persistence snapshot) never advances it.
/// A `&mut` guard that happens not to write over-advances at worst — the safe
/// direction (a spurious rebuild, never a stale serve).
struct StampedStateData {
    data: Mutex<StateData>,
    /// Monotonic count of released mutable-access guards and local refusals.
    /// `Release` on increment,
    /// `Acquire` on read: a reader that observes stamp N also observes every
    /// mutation the N-th guard published.
    stamp: AtomicU64,
}

impl StampedStateData {
    fn new(data: StateData) -> Self {
        Self {
            data: Mutex::new(data),
            stamp: AtomicU64::new(0),
        }
    }

    /// Lock the state data. The returned guard bumps the mutation stamp on
    /// drop iff it was dereferenced mutably.
    fn lock(&self) -> StateDataGuard<'_> {
        StateDataGuard {
            guard: self.data.lock(),
            stamp: &self.stamp,
            touched: false,
        }
    }

    fn stamp(&self) -> u64 {
        self.stamp.load(Ordering::Acquire)
    }
}

/// See [`StampedStateData::lock`].
struct StateDataGuard<'a> {
    guard: parking_lot::MutexGuard<'a, StateData>,
    stamp: &'a AtomicU64,
    touched: bool,
}

impl std::ops::Deref for StateDataGuard<'_> {
    type Target = StateData;
    fn deref(&self) -> &StateData {
        &self.guard
    }
}

impl std::ops::DerefMut for StateDataGuard<'_> {
    fn deref_mut(&mut self) -> &mut StateData {
        self.touched = true;
        &mut self.guard
    }
}

impl Drop for StateDataGuard<'_> {
    fn drop(&mut self) {
        if self.touched {
            self.stamp.fetch_add(1, Ordering::Release);
        }
    }
}

#[derive(Clone)]
pub struct StateStore {
    /// Durable-tier backend (JSON whole-file by default, redb per-key behind
    /// the `redb` feature). The ephemeral and time-series tiers never touch it.
    durable: Arc<Durable>,
    inner: Arc<StampedStateData>,
    /// Serializes snapshots with durable writes so an older background
    /// snapshot cannot overwrite a just-admitted budget reservation.
    disk_lock: Arc<Mutex<()>>,
    /// Set to true when a write is needed; the background writer thread clears it.
    pending: Arc<AtomicBool>,
    /// Monotonically-increasing counter for round-robin account selection.
    round_robin: Arc<AtomicUsize>,
    /// Ephemeral rolling throughput aggregate (never persisted). Shared across
    /// all scoped() clones so every pool records into the same store.
    throughput: Arc<Mutex<crate::throughput::ThroughputStore>>,
    /// Ephemeral per-account Codex capacity-refusal rings (never persisted).
    /// Shared across all `scoped()` clones like `throughput`.
    account_refusals: Arc<Mutex<crate::account_refusals::AccountRefusalStore>>,
    /// Runtime namespace for pool-specific pins and overrides. Legacy aliases
    /// intentionally use `claude`.
    namespace: String,
    /// N9/A2: signed seconds offset shifting the daily budget-window boundary off
    /// raw UTC to the operator's authorization day. Default 0 = UTC. Shared across
    /// `scoped()` clones (operator-wide). Applied uniformly by `today_key`.
    budget_day_offset_secs: Arc<AtomicI64>,
    /// Ephemeral per-pool overflow budget-alert high-water marks:
    /// `pool -> (budget day, highest threshold pct alerted)`. Never persisted —
    /// a restart may re-announce at most one threshold per pool per day.
    /// Highest threshold emitted per `(pool, budget_day)`. A late settlement
    /// for yesterday must not overwrite today's high-water mark or be tested
    /// against today's spend.
    overflow_alerts: Arc<Mutex<HashMap<(String, String), u8>>>,
    /// Last rendered/alerted PlanHealth discriminant per account. Ephemeral by
    /// design, but shared by every scoped clone so request terminals and the
    /// Kimi usage poller cannot independently announce the same transition.
    plan_health_transitions: Arc<Mutex<HashMap<String, String>>>,
    /// Joins the background writer on last-clone drop so the durable backend
    /// (and, for redb, its exclusive file lock) is released promptly. `None`
    /// for the in-memory null store.
    writer: Option<Arc<WriterHandle>>,
    /// 0.3.4-B2e (SM1e): the durable state-engine host. Attached exactly once
    /// at the serve composition root BEFORE any `scoped()` clone, so every
    /// pool shares one engine. `None` (CLI processes, tests, open failure)
    /// keeps every read on the legacy fold — the compile-time default is ON
    /// for the serve daemon, and there is deliberately no config surface to
    /// turn it off.
    #[cfg(feature = "sqlite")]
    engine: Option<Arc<crate::state_engine::host::EngineHost>>,
    /// SEC-01 (D1): the raw quota-observation sink, set at most once and
    /// shared by every `scoped()` clone. Deliberately NOT cfg-gated.
    ///
    /// INERT in E1: empty in every production composition (the classic
    /// daemon, and both RC compositions — install-login and `[execution]`);
    /// the raw sample is dropped at the capture point when nothing is
    /// attached. Driver: wave E2's `apps/throttle-rc/src/agent.rs::compose_boot`
    /// calls [`StateStore::attach_quota_observation_sink`] after
    /// `StateStore::load`, and the RC producer delivers to
    /// `POST /api/v1/usage/observations`.
    quota_observations:
        Arc<std::sync::OnceLock<crate::quota_observation::SharedQuotaObservationSink>>,
    /// SEC-10 (D9): the advisory-estimate handoff the `optimal` router reads,
    /// set at most once and shared by every `scoped()` clone. Deliberately
    /// NOT cfg-gated (the `quota_observations` precedent above).
    ///
    /// INERT in E8: empty in every production composition — nothing in
    /// `src/edge_runtime.rs` or `apps/throttle-rc` attaches a source, and
    /// `[router].advisory_estimates` defaults to `false` — so every pick is
    /// the pre-E8 policy. Driver: a `throttle-rc` composition that reads
    /// `GET /api/v1/economics/fleet?section=calibrations` (E7; the `fleet`
    /// scope serves the masked `subject.account_ref` the per-account join
    /// needs, the `org` scope a cohort), converts each account's rows with
    /// `router::advisory_estimate_from_coefficients`, and calls
    /// [`StateStore::attach_advisory_estimates`] with
    /// `config.router().advisory_estimates`, after operator gate G3
    /// (BEY-5840) and only consumed after the operator's G5 flip.
    advisory_estimates: Arc<std::sync::OnceLock<AdvisoryHandoff>>,
    /// Lanes 2.0 INT-06 (plan lane D5): the aggregate project paid-ceiling
    /// authority, set at most once and shared by every `scoped()` clone.
    /// Deliberately NOT cfg-gated (the `quota_observations` precedent).
    ///
    /// INERT: empty in every production composition. The prologue hook
    /// (`proxy::lanes_aggregate_ceiling_admission`) reads it for every
    /// admitted Lanes binding; with nothing attached a paid binding that
    /// names a spend authority is refused as hard-cap UNAVAILABLE. Driver:
    /// the run-policy feed (plan lane E3) that applies `CeilingPolicy`
    /// revisions, composed with the per-attempt strict draw at gate I4.
    paid_ceiling: Arc<std::sync::OnceLock<Arc<crate::paid_ceiling::PaidCeilingAuthority>>>,
}

/// The attached advisory source and its `[router].advisory_estimates` switch
/// (SEC-10, D9). The switch is atomic so the operator's rollback (flag off)
/// restores the pre-E8 policy on the live store without detaching the source.
struct AdvisoryHandoff {
    enabled: AtomicBool,
    source: crate::router::SharedAdvisoryEstimates,
}

/// Owns the background writer thread; its `Drop` signals the thread to stop and
/// joins it, ensuring the durable backend is dropped (redb file lock released)
/// before a subsequent `StateStore::load` of the same path.
struct WriterHandle {
    stop: Arc<AtomicBool>,
    join: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl Drop for WriterHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.join.lock().take() {
            let _ = handle.join();
        }
    }
}

fn retain_unexpired_sticky(sticky: &mut HashMap<String, StickyEntry>, sampled_now_ms: Option<u64>) {
    if let Some(now_ms) = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX) {
        sticky.retain(|_, entry| entry.expires_at_ms > now_ms);
    }
}

/// Upper bound on live sticky bindings (Claude conversation fingerprints and
/// model-scoped Codex soft keys share the one durable map).
const MAX_STICKY_ENTRIES: usize = 10_000;
/// Live bindings that survive a full-map eviction pass: the soonest-expiring
/// eighth is dropped at once, so the O(n) selection runs at most once per
/// `MAX_STICKY_ENTRIES - STICKY_EVICT_TO` new bindings instead of per insert.
const STICKY_EVICT_TO: usize = MAX_STICKY_ENTRIES - MAX_STICKY_ENTRIES / 8;

/// BEY-7211 (WP-8 step 2): bounded eviction for a map still full of LIVE
/// bindings after the expired prune. Bindings slide on every dispatched
/// success, so the soonest deadline is the least recently served
/// conversation; only those are dropped, down to `keep` entries. The prior
/// fallback cleared the whole map, which moved every active conversation to a
/// fresh strategy pick at once (INFERRED: one cold prefix per conversation).
fn evict_soonest_sticky(sticky: &mut HashMap<String, StickyEntry>, keep: usize) {
    if sticky.len() <= keep {
        return;
    }
    let evict = sticky.len() - keep;
    let mut by_deadline: Vec<(u64, String)> = sticky
        .iter()
        .map(|(key, entry)| (entry.expires_at_ms, key.clone()))
        .collect();
    // After the partial sort the first `evict` slots hold the soonest
    // deadlines (ties broken arbitrarily), so exactly `keep` bindings remain.
    by_deadline.select_nth_unstable_by_key(evict - 1, |(deadline, _)| *deadline);
    for (_, key) in &by_deadline[..evict] {
        sticky.remove(key);
    }
}

fn refusal_rate(refusals: u64, reqs: u64) -> f64 {
    if reqs > 0 {
        refusals as f64 / reqs as f64
    } else {
        0.0
    }
}

/// `refusal` = `(acct_reqs, acct_refusals, fleet_reqs, fleet_refusals)` over the
/// flag window; `None` when the caller has no refusal ring (e.g. individual
/// `Unknown` derivations).
fn derive_plan_health_from_data(
    data: &StateData,
    name: &str,
    refusal: Option<(u64, u64, u64, u64)>,
    now_ms: u64,
) -> PlanHealth {
    let account = data.accounts.get(name).map(|state| AccountFacts {
        cooldown_until_ms: state.cooldown_until_ms,
        quarantine_until_ms: state.quarantine_until_ms,
        auth_failed: state.auth_failed,
        disabled: state.disabled,
    });
    let windows = data.rate_limits.get(name).map(|rate| WindowFacts {
        utilization_5h: rate.utilization_5h,
        reset_5h_secs: rate.reset_5h,
        status_5h: rate.status_5h.as_deref(),
        utilization_7d: rate.utilization_7d,
        reset_7d_secs: rate.reset_7d,
        status_7d: rate.status_7d.as_deref(),
    });
    let cap = refusal.map(|(acct_reqs, acct_refusals, fleet_reqs, fleet_refusals)| {
        crate::plan_health::CapacityFacts {
            refusal_rate: refusal_rate(acct_refusals, acct_reqs),
            fleet_refusal_rate: refusal_rate(fleet_refusals, fleet_reqs),
            samples: acct_reqs.min(u32::MAX as u64) as u32,
            util_7d: data.rate_limits.get(name).and_then(|r| r.utilization_7d),
        }
    });
    crate::plan_health::derive(
        account.as_ref(),
        windows.as_ref(),
        data.account_failures.get(name),
        cap.as_ref(),
        now_ms,
    )
}

/// BEY-6913: replace `account`'s observed plan unless it already holds a newer
/// one; an observation without a valid wall-clock stamp is never stored.
fn keep_newer_plan_observation(
    account: &mut AccountState,
    observation: crate::provider::claude_plan::ClaudePlanObservation,
) -> bool {
    if observation.observed_at_ms == 0 || observation.observed_at_ms == u64::MAX {
        return false;
    }
    if account
        .plan_observed
        .as_ref()
        .is_some_and(|current| current.observed_at_ms > observation.observed_at_ms)
    {
        return false;
    }
    account.plan_observed = Some(observation);
    true
}

impl StateStore {
    /// Create a fresh in-memory store with no backing file (useful for tests).
    pub fn new_empty() -> Self {
        // No background writer thread for the null store — writes are no-ops.
        Self {
            durable: Arc::new(Durable::Null),
            inner: Arc::new(StampedStateData::new(StateData::default())),
            disk_lock: Arc::new(Mutex::new(())),
            pending: Arc::new(AtomicBool::new(false)),
            round_robin: Arc::new(AtomicUsize::new(0)),
            throughput: Arc::new(Mutex::new(crate::throughput::ThroughputStore::new())),
            account_refusals: Arc::new(Mutex::new(
                crate::account_refusals::AccountRefusalStore::new(),
            )),
            namespace: "claude".into(),
            budget_day_offset_secs: Arc::new(AtomicI64::new(0)),
            overflow_alerts: Arc::new(Mutex::new(HashMap::new())),
            plan_health_transitions: Arc::new(Mutex::new(HashMap::new())),
            writer: None,
            #[cfg(feature = "sqlite")]
            engine: None,
            quota_observations: Arc::new(std::sync::OnceLock::new()),
            advisory_estimates: Arc::new(std::sync::OnceLock::new()),
            paid_ceiling: Arc::new(std::sync::OnceLock::new()),
        }
    }

    pub fn load(path: &Path) -> Self {
        let durable = Durable::open(path);
        let mut data: StateData = durable.load();
        // Bring the schema up to date before the writer thread starts.
        migrate_state_data(&mut data);
        let sampled_now_ms = wall_millis_at(SystemTime::now());
        // Prune expired sticky entries so the file doesn't grow unbounded.
        retain_unexpired_sticky(&mut data.sticky, sampled_now_ms);
        // No request survives a process restart, but a durable pre-dispatch
        // reservation proves that a billable attempt may have happened.  Book
        // every orphan at its exact hold instead of converting unknown usage
        // into a free request.
        let retention_cutoff = retention_cutoff_day_at(sampled_now_ms, 90);
        let orphaned_attempts = reservation_attempt_labels(&data, |_| true);
        let recovered =
            complete_matching_budget_reservations(&mut data, |_| true, retention_cutoff.as_deref());
        if !recovered.is_empty() {
            warn!(
                count = recovered.len(),
                cost_usd = recovered.iter().map(|item| item.cost_usd).sum::<f64>(),
                attempts = ?orphaned_attempts,
                "conservatively settling budget reservations orphaned by restart"
            );
        }
        // Trim request log to cap in case the file was written with a higher limit.
        while data.recent_requests.len() > MAX_RECENT {
            data.recent_requests.pop_front();
        }

        let mut store = Self {
            durable: Arc::new(durable),
            inner: Arc::new(StampedStateData::new(data)),
            disk_lock: Arc::new(Mutex::new(())),
            pending: Arc::new(AtomicBool::new(false)),
            round_robin: Arc::new(AtomicUsize::new(0)),
            throughput: Arc::new(Mutex::new(crate::throughput::ThroughputStore::new())),
            account_refusals: Arc::new(Mutex::new(
                crate::account_refusals::AccountRefusalStore::new(),
            )),
            namespace: "claude".into(),
            budget_day_offset_secs: Arc::new(AtomicI64::new(0)),
            overflow_alerts: Arc::new(Mutex::new(HashMap::new())),
            plan_health_transitions: Arc::new(Mutex::new(HashMap::new())),
            writer: None,
            #[cfg(feature = "sqlite")]
            engine: None,
            quota_observations: Arc::new(std::sync::OnceLock::new()),
            advisory_estimates: Arc::new(std::sync::OnceLock::new()),
            paid_ceiling: Arc::new(std::sync::OnceLock::new()),
        };
        // Recovery must be durable before the daemon can admit another paid
        // dispatch.  Otherwise a second crash could repeatedly forget the same
        // orphan settlement and reopen budget.
        if !recovered.is_empty() {
            store.flush_sync();
        }
        store.writer = Some(store.start_writer_thread());
        store
    }

    pub fn scoped(&self, namespace: &str) -> Self {
        let mut scoped = self.clone();
        scoped.namespace = namespace.to_owned();
        scoped.round_robin = Arc::new(AtomicUsize::new(0));
        scoped
    }

    /// Spawn a single background thread that flushes state to disk at most every 100 ms.
    /// This prevents unbounded thread spawning when many requests fire in rapid succession.
    /// The returned handle stops and joins the thread when the last store clone drops.
    ///
    /// The same thread is the durable tier's SLOW maintenance path (v0.6.12):
    /// every ~60 s it attempts a best-effort WAL truncation, and every ~5 min it
    /// runs the batched `capacity_samples` retention sweep. Both are no-ops on
    /// non-sqlite tiers; neither runs on a request path.
    fn start_writer_thread(&self) -> Arc<WriterHandle> {
        /// ~60 s of 100 ms ticks between `wal_checkpoint(TRUNCATE)` attempts.
        const WAL_TRUNCATE_EVERY_TICKS: u64 = 600;
        /// ~5 min of 100 ms ticks between `capacity_samples` retention sweeps —
        /// minutes on purpose: the sweep is O(aged rows) and there is no reason
        /// to pay it per tick.
        const CAPACITY_PRUNE_EVERY_TICKS: u64 = 3000;
        let pending = Arc::clone(&self.pending);
        let inner = Arc::clone(&self.inner);
        let disk_lock = Arc::clone(&self.disk_lock);
        let durable = Arc::clone(&self.durable);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let flush = {
            let disk_lock = Arc::clone(&disk_lock);
            let durable = Arc::clone(&durable);
            move || {
                let _disk = disk_lock.lock();
                let mut data = inner.lock().clone();
                // Stamp the persisted copy so a structured backend can tell, on a
                // later open, whether a JSON-only binary wrote a fresher state.json
                // than its own last commit (see `SqliteBackend::open`).
                if let Some(now_ms) = wall_millis_at(SystemTime::now()) {
                    data.persisted_at_ms = now_ms;
                } else {
                    warn!("invalid wall clock: preserving the prior persisted-at authority");
                }
                if let Err(e) = durable.persist(&data) {
                    warn!("Failed to persist state: {e}");
                }
            }
        };
        let join = std::thread::spawn(move || {
            let mut ticks: u64 = 0;
            loop {
                std::thread::sleep(std::time::Duration::from_millis(100));
                let stopping = stop_thread.load(Ordering::Acquire);
                ticks += 1;
                if pending
                    .compare_exchange(true, false, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    flush();
                }
                if ticks.is_multiple_of(WAL_TRUNCATE_EVERY_TICKS) {
                    durable.checkpoint_truncate_wal();
                }
                if ticks.is_multiple_of(CAPACITY_PRUNE_EVERY_TICKS) {
                    if let Some(now_ms) = wall_millis_at(SystemTime::now()) {
                        match durable.prune_capacity_samples(now_ms) {
                            Ok(0) => {}
                            Ok(pruned) => tracing::debug!(
                                pruned,
                                "capacity_samples retention sweep reclaimed aged timeseries rows"
                            ),
                            Err(e) => warn!("capacity_samples retention sweep failed: {e}"),
                        }
                    } else {
                        warn!("invalid wall clock: preserving capacity sample history");
                    }
                }
                // The pending check above runs on the shutdown tick too, so any
                // last write is flushed before we exit and drop the durable backend.
                if stopping {
                    break;
                }
            }
        });
        Arc::new(WriterHandle {
            stop,
            join: Mutex::new(Some(join)),
        })
    }

    /// Force a synchronous write to disk. Called at graceful shutdown to ensure
    /// the final state (including the last few requests and token counts) is
    /// persisted before the process exits.
    fn flush_sync_checked(&self) -> Result<()> {
        let _disk = self.disk_lock.lock();
        let mut data = self.inner.lock().clone();
        if let Some(now_ms) = wall_millis_at(SystemTime::now()) {
            data.persisted_at_ms = now_ms;
        } else {
            warn!("invalid wall clock: preserving the prior persisted-at authority");
        }
        self.durable.persist(&data)
    }

    pub fn flush_sync(&self) {
        if let Err(e) = self.flush_sync_checked() {
            warn!("Final state flush failed: {e}");
        }
    }

    /// N9/A2: shift the daily budget-window boundary off raw UTC to the operator's
    /// authorization day. A fixed offset in seconds (default 0 = UTC). Applied
    /// uniformly to every budget accessor via `today_key`, closing the UTC-roll
    /// double-spend. Shared across `scoped()` clones (operator-wide).
    pub fn set_budget_day_offset_secs(&self, secs: i64) {
        self.budget_day_offset_secs.store(secs, Ordering::Relaxed);
    }

    /// "YYYY-MM-DD" key for the current budget/authorization day. Raw UTC when the
    /// offset is 0; otherwise shifted to the operator's authorization day so every
    /// budget accessor (spend/reserve/reserved/settle) shares one boundary.
    fn budget_day_key_at(&self, now: SystemTime) -> Option<String> {
        self.budget_day_key_from_millis(wall_millis_at(now))
    }

    fn budget_day_key_from_millis(&self, sampled_now_ms: Option<u64>) -> Option<String> {
        sampled_now_ms
            .filter(|&millis| millis != u64::MAX)
            .map(|millis| {
                budget_day_key_for(
                    millis / 1_000,
                    self.budget_day_offset_secs.load(Ordering::Relaxed),
                )
            })
    }

    fn today_key(&self) -> Option<String> {
        self.budget_day_key_at(SystemTime::now())
    }

    // -----------------------------------------------------------------------
    // Availability
    // -----------------------------------------------------------------------

    pub fn is_available(&self, name: &str) -> bool {
        self.is_available_at(name, wall_millis_at(SystemTime::now()))
    }

    fn is_available_at(&self, name: &str, sampled_now_ms: Option<u64>) -> bool {
        let now = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
        let data = self.inner.lock();
        let Some(now_ms) = now else {
            return false;
        };
        let state_available = data.accounts.get(name).is_none_or(|s| {
            !s.hard_blocked() && !s.health_check_failed && now_ms >= s.cooldown_until_ms
        });
        state_available
            && !data
                .rate_limits
                .get(name)
                .is_some_and(|rl| rl.is_exhausted_at(now_ms / 1_000))
    }

    /// Returns true if the account's provider quota is currently exhausted in any
    /// active window (5h or 7d) — i.e. sending another request will get a 429.
    pub fn is_exhausted(&self, name: &str) -> bool {
        let now_secs = epoch_secs_at(SystemTime::now());
        let data = self.inner.lock();
        let Some(rl) = data.rate_limits.get(name) else {
            return false;
        };
        match now_secs {
            Some(now_secs) => rl.is_exhausted_at(now_secs),
            None => {
                window_is_exhausted(rl.status_5h.as_deref(), rl.reset_5h, None)
                    || window_is_exhausted(rl.status_7d.as_deref(), rl.reset_7d, None)
            }
        }
    }

    /// Fetch-and-increment monotonic counter for round-robin account cycling.
    pub fn next_rr_index(&self) -> usize {
        self.round_robin.fetch_add(1, Ordering::Relaxed)
    }

    /// Monotonic `StateData` mutation stamp (DEF-609): advances after every
    /// released mutable lock on the shared state, and is shared across every
    /// `scoped()` clone. Guarded status caching compares stamps so N pollers
    /// against an unchanged store cost O(1) compositions, while any state
    /// mutation invalidates the cached body immediately. Local refusal counters
    /// also advance it through `record_local_429_reason`. Other ephemeral inputs
    /// that live OUTSIDE `StateData` (admission/pressure/tap atomics) are
    /// deliberately not stamped; their staleness is bounded by the cache TTL.
    pub fn mutation_stamp(&self) -> u64 {
        self.inner.stamp()
    }

    /// Record a local refusal and invalidate the shared status body cache.
    /// These counters live outside `StateData`, so no mutable guard advances
    /// the stamp. Publish the counter before advancing it, including for
    /// refusals that return before account selection or any state mutation.
    pub(crate) fn record_local_429_reason(
        &self,
        pool: &str,
        reason: crate::refusal_taxonomy::Local429Reason,
    ) {
        crate::refusal_taxonomy::record_local_429_reason(pool, reason);
        self.inner.stamp.fetch_add(1, Ordering::Release);
    }

    /// Returns a snapshot of all account states for the status endpoint.
    pub fn account_states(&self) -> HashMap<String, AccountState> {
        self.inner.lock().accounts.clone()
    }

    pub fn is_access_blocked(&self, name: &str) -> bool {
        self.inner
            .lock()
            .accounts
            .get(name)
            .is_some_and(AccountState::access_blocked)
    }

    /// Single-lock snapshot of everything the router needs for account selection.
    /// Avoids per-account mutex acquisitions (O(N) → O(1) locks per pick_account call).
    ///
    /// Backward-compatible wrapper: sources every `recent_429` as the neutral `0.0`.
    /// The `StateStore` does not own the admission limiter, so callers that need the
    /// live AIMD burst-429 signal folded in call [`routing_snapshot_with`] instead.
    pub fn routing_snapshot(&self) -> RoutingSnapshot {
        self.routing_snapshot_with(|_, _| AdmissionView::UNKNOWN)
    }

    /// Whether decision reads are served from the state engine's committed
    /// projection (0.3.4-B2e / SM1e). True exactly when an engine host is
    /// attached and has not latched a fault. Compile-time default-on for the
    /// serve daemon: the composition root attaches unconditionally on sqlite
    /// builds and no config can disable it; non-sqlite builds have no engine
    /// and keep the legacy fold.
    pub fn engine_reads_active(&self) -> bool {
        #[cfg(feature = "sqlite")]
        {
            self.engine.as_ref().is_some_and(|engine| !engine.faulted())
        }
        #[cfg(not(feature = "sqlite"))]
        {
            false
        }
    }

    /// The window-fact source map for routing decisions: the engine
    /// projection when engine reads are active, the retained legacy fold
    /// otherwise. `engine_reads` is resolved once per snapshot (outside the
    /// data lock) so one snapshot can never mix substrates.
    #[allow(unused_variables)]
    fn decision_rate_limits(
        data: &StateData,
        engine_reads: bool,
    ) -> &HashMap<String, RateLimitInfo> {
        #[cfg(feature = "sqlite")]
        if engine_reads {
            return &data.engine_rate_limits;
        }
        &data.rate_limits
    }

    #[cfg(feature = "sqlite")]
    fn engine_if_active(&self) -> Option<&Arc<crate::state_engine::host::EngineHost>> {
        self.engine.as_ref().filter(|engine| !engine.faulted())
    }

    /// Cumulative decision snapshots served from the engine read projection
    /// since attach (0 when no engine is attached). The positive marker the
    /// differential seam gate binds (DEF-607): a run whose reads silently
    /// fell back to the legacy fold cannot masquerade as engine-serving.
    #[cfg(feature = "sqlite")]
    pub fn engine_projection_reads(&self) -> u64 {
        self.engine
            .as_ref()
            .map_or(0, |engine| engine.projection_reads())
    }

    /// Fold the engine host's committed facts into the read projection while
    /// the engine-store lock is held (the host's `finish` seam). `None` facts
    /// mean the key is masked (explicitly removed), so the entry drops.
    #[cfg(feature = "sqlite")]
    fn apply_refreshed_facts(
        data: &mut StateData,
        refreshed: &[crate::state_engine::host::RefreshedFact],
    ) {
        for fact in refreshed {
            match &fact.facts {
                Some(facts) => {
                    data.engine_rate_limits
                        .insert(fact.account.clone(), facts.clone());
                }
                None => {
                    data.engine_rate_limits.remove(&fact.account);
                }
            }
        }
    }

    /// Write one observation through the engine (0.3.4-B2e). Returns true
    /// when both maps were updated under the engine lock; false (engine
    /// absent or just faulted) means the caller must perform the legacy
    /// insert itself.
    #[cfg(feature = "sqlite")]
    #[allow(clippy::too_many_arguments)]
    fn engine_ingest_observation(
        &self,
        name: &str,
        info: &RateLimitInfo,
        reported_5h: bool,
        reported_7d: bool,
        edges: &[ExhaustionEdge],
        sampled_now_ms: Option<u64>,
    ) -> bool {
        let Some(engine) = self.engine_if_active() else {
            return false;
        };
        let label = engine.label_for(name, &self.namespace);
        let mut stored = false;
        let outcome = engine.ingest_observation(
            crate::state_engine::host::ObservationIngest {
                provider_label: &label,
                account: name,
                record: info,
                reported_5h,
                reported_7d,
                edges,
                ingest_wall_ms: sampled_now_ms.unwrap_or(0),
            },
            |refreshed| {
                let mut data = self.inner.lock();
                data.rate_limits.insert(name.to_owned(), info.clone());
                Self::apply_refreshed_facts(&mut data, refreshed);
                // DEF-606: an observation the engine has no events for (both
                // window slots structurally absent — e.g. a Codex
                // limit-signal-only record — on a first sighting) still
                // entered the twin above, so it must enter the read
                // projection too or the substrates' account key sets diverge
                // permanently and the twin-convergence oracle warn-spams
                // every cycle. Same fallback shape the attach reconciliation
                // Phase B uses for records the engine cannot back:
                // window-facts-only, keeping the snapshot key sets identical
                // by construction.
                if !data.engine_rate_limits.contains_key(name) {
                    data.engine_rate_limits
                        .insert(name.to_owned(), window_facts_only(info));
                }
                stored = true;
            },
        );
        if let Err(error) = outcome {
            engine.latch_fault("provider observation ingest", &error);
        }
        stored
    }

    /// Attach the durable state engine at the serve composition root
    /// (0.3.4-B2e / SM1e). Must run BEFORE any `scoped()` clone so every pool
    /// shares the one host. Opens the store, reconciles the durable engine
    /// state against the loaded legacy fold (both directions — see
    /// `reconcile_engine`), and switches decision reads to the engine's
    /// committed projection. Errors leave the store unattached: the daemon
    /// serves from the proven legacy fold and says so loudly.
    #[cfg(feature = "sqlite")]
    pub fn attach_state_engine(
        &mut self,
        state_dir: &Path,
        account_labels: HashMap<String, String>,
        incarnation: String,
        binary_version: String,
        now_wall_ms: u64,
        now_mono_ms: u64,
    ) -> Result<EngineAttachReport, crate::state_engine::host::HostError> {
        let host = crate::state_engine::host::EngineHost::open(
            state_dir,
            account_labels,
            incarnation,
            binary_version,
            now_wall_ms,
            now_mono_ms,
        )?;
        let report = self.reconcile_engine(&host, now_wall_ms)?;
        // The attached host's store-lock wait/hold metrics become the ones the
        // control listener's `/metrics` renders (Lanes 2.0 D6, TI INT-11);
        // only this composition root publishes.
        crate::state_engine::host::publish_store_lock_metrics(&host);
        self.engine = Some(Arc::new(host));
        Ok(report)
    }

    /// The attached state-engine host, once
    /// [`Self::attach_state_engine`] has succeeded.
    ///
    /// `None` before the attach and in every composition that has none (CLI
    /// processes, tests, an open failure). The field itself stays private:
    /// this hands out a clone of the shared `Arc` so a composition-root
    /// consumer — the RC agent's fleet exporter, through
    /// `edge_runtime::EdgeBoot::on_engine_attached` — can read the accepted
    /// event prefix without any other caller reaching the store.
    ///
    /// Inert in the shipped `throttle` daemon: nothing in this crate calls
    /// it, and the production boot installs no hook.
    #[cfg(feature = "sqlite")]
    pub fn engine_host(&self) -> Option<Arc<crate::state_engine::host::EngineHost>> {
        self.engine.clone()
    }

    /// Attach-time reconciliation: converge the durable engine state and the
    /// loaded legacy fold onto ONE set of window facts, then project it.
    ///
    /// Per account, per window slot, the NEWER observation stamp wins:
    /// - a slot only the legacy fold has (or has fresher — e.g. a CLI-process
    ///   write while the daemon was down) is imported into the engine as an
    ///   observation event carrying the record's own stamps (clocks are
    ///   inputs, A11);
    /// - a slot the engine holds fresher (state.json's 100 ms debounce lost
    ///   the tail of a kill9) is written back into the legacy twin — restart
    ///   recovery, the reason the engine store exists;
    /// - an engine key whose account the legacy fold no longer has (an
    ///   explicit clear while the daemon was down) is masked with a durable
    ///   removal event, preserving the pre-B2e restart contract.
    ///
    /// Before any of that, the TOMBSTONE PHASE (BEY-7031, design §4.3) replays
    /// every standing removal tombstone as a durable removal stamped with its
    /// `cleared_ms` (the DEF-605 masked path), so Phase A imports only the
    /// legacy record's post-clear slots and `legacy_slot_wins` never meets a
    /// pre-clear engine slot. The consumed tombstones clear when the attach
    /// commits (this function returning `Ok`); an attach failure keeps them
    /// standing for the next attach, where the replay is idempotent.
    ///
    /// After reconciliation the projection, the twin, and the durable engine
    /// agree, which is what the twin-convergence check re-verifies every
    /// maintenance cycle.
    #[cfg(feature = "sqlite")]
    fn reconcile_engine(
        &self,
        host: &crate::state_engine::host::EngineHost,
        now_wall_ms: u64,
    ) -> Result<EngineAttachReport, crate::state_engine::host::HostError> {
        use crate::state_engine::host::{ObservationIngest, WarmEntry};

        let mut report = EngineAttachReport::default();

        // Tombstone phase — runs in every mode, before the warm snapshot the
        // phases below reconcile against. Each tombstone masks the account's
        // current-label key and every other key holding live facts for the
        // account (a label drift or a scoped clear under another namespace),
        // so no pre-clear slot survives under any label. Sorted so the
        // replay order (and the event log) is deterministic.
        let standing: std::collections::BTreeMap<String, RateLimitTombstone> = self
            .inner
            .lock()
            .rate_limit_tombstones
            .iter()
            .map(|(account, tombstone)| (account.clone(), *tombstone))
            .collect();
        if !standing.is_empty() {
            let live = host.warm_snapshot()?;
            for (account, tombstone) in &standing {
                let mut labels = vec![host.label_for(account, &self.namespace)];
                for entry in &live {
                    if entry.account == *account
                        && entry.facts.is_some()
                        && !labels.contains(&entry.label)
                    {
                        labels.push(entry.label.clone());
                    }
                }
                for label in &labels {
                    host.ingest_removal(label, account, tombstone.cleared_ms, |_| {})?;
                }
                report.tombstones_replayed += 1;
            }
        }

        // Dedupe duplicate engine keys per account (a label drift across
        // versions): the freshest key survives, the rest are masked.
        let warm = host.warm_snapshot()?;
        let mut by_account: HashMap<String, WarmEntry> = HashMap::new();
        let mut duplicates: Vec<WarmEntry> = Vec::new();
        for entry in warm {
            match by_account.get(&entry.account) {
                Some(kept) if kept.newest_slot_stamp_ms >= entry.newest_slot_stamp_ms => {
                    duplicates.push(entry);
                }
                _ => {
                    if let Some(previous) = by_account.insert(entry.account.clone(), entry) {
                        duplicates.push(previous);
                    }
                }
            }
        }
        for stale in duplicates {
            if stale.facts.is_some() {
                host.ingest_removal(&stale.label, &stale.account, now_wall_ms, |_| {})?;
            }
        }

        let legacy: HashMap<String, RateLimitInfo> = self.inner.lock().rate_limits.clone();

        // Phase A — durable convergence.
        for (account, record) in &legacy {
            let engine_facts = by_account
                .get(account)
                .and_then(|entry| entry.facts.as_ref());
            let import_5h = legacy_slot_wins(
                legacy_slot_view(record, WindowSlotId::FiveHour),
                engine_facts.map(|facts| legacy_slot_view(facts, WindowSlotId::FiveHour)),
            );
            let import_7d = legacy_slot_wins(
                legacy_slot_view(record, WindowSlotId::SevenDay),
                engine_facts.map(|facts| legacy_slot_view(facts, WindowSlotId::SevenDay)),
            );
            if !import_5h && !import_7d {
                continue;
            }
            let label = by_account
                .get(account)
                .map(|entry| entry.label.clone())
                .unwrap_or_else(|| host.label_for(account, &self.namespace));
            let mut import = record.clone();
            let stamp_5h = slot_stamp_ms(record, WindowSlotId::FiveHour);
            let stamp_7d = slot_stamp_ms(record, WindowSlotId::SevenDay);
            if import_5h {
                import.window_5h_updated_ms = Some(stamp_5h.max(1));
            } else {
                import.utilization_5h = None;
                import.reset_5h = None;
                import.status_5h = None;
                import.window_5h_updated_ms = None;
            }
            if import_7d {
                import.window_7d_updated_ms = Some(stamp_7d.max(1));
            } else {
                import.utilization_7d = None;
                import.reset_7d = None;
                import.status_7d = None;
                import.window_7d_updated_ms = None;
            }
            host.ingest_observation(
                ObservationIngest {
                    provider_label: &label,
                    account,
                    record: &import,
                    reported_5h: import_5h,
                    reported_7d: import_7d,
                    edges: &[],
                    ingest_wall_ms: stamp_5h.max(stamp_7d).max(1),
                },
                |_| {},
            )?;
            report.imported_accounts += 1;
            report.imported_slots += usize::from(import_5h) + usize::from(import_7d);
        }
        for entry in by_account.values() {
            if entry.facts.is_some() && !legacy.contains_key(&entry.account) {
                host.ingest_removal(&entry.label, &entry.account, now_wall_ms, |_| {})?;
                report.masked_accounts += 1;
            }
        }

        // Phase B — visible convergence: projection from the COMMITTED engine
        // facts, twin repair for slots the engine held fresher.
        let mut projection: HashMap<String, RateLimitInfo> = HashMap::new();
        let mut twin_updates: Vec<(String, RateLimitInfo)> = Vec::new();
        for entry in host.warm_snapshot()? {
            let Some(facts) = entry.facts else { continue };
            if let Some(record) = legacy.get(&entry.account) {
                if !window_facts_equal(record, &facts) {
                    twin_updates.push((entry.account.clone(), facts.clone()));
                }
                projection.insert(entry.account, facts);
            }
            // An engine key without a legacy record was just masked above;
            // it must not enter the projection.
        }
        for (account, record) in &legacy {
            // Records the engine cannot back (no reported window slots at
            // all) still appear in the projection so the snapshot's account
            // key set stays identical to the legacy fold's.
            projection
                .entry(account.clone())
                .or_insert_with(|| window_facts_only(record));
        }
        report.projected_accounts = projection.len();
        report.twin_repaired_accounts = twin_updates.len();
        let mut tombstones_cleared = false;
        {
            let mut data = self.inner.lock();
            for (account, facts) in &twin_updates {
                let entry = data.rate_limits.entry(account.clone()).or_default();
                merge_engine_window_facts(entry, facts);
            }
            data.engine_rate_limits = projection;
            // Every fallible step is behind us, so the attach commits: clear
            // the tombstones the phase replayed. Exact-value compare: a
            // tombstone rewritten since the phase read it (a concurrent clear
            // through another store handle) is a later removal and stands.
            for (account, tombstone) in &standing {
                if data.rate_limit_tombstones.get(account) == Some(tombstone) {
                    data.rate_limit_tombstones.remove(account);
                    tombstones_cleared = true;
                }
            }
        }
        if !twin_updates.is_empty() || tombstones_cleared {
            self.persist();
        }
        Ok(report)
    }

    /// Spawn the engine maintenance thread: timer fires, bucket-bounded dirty
    /// drains, bounded retention, and the twin-convergence comparability check
    /// on the production 300 s cycle.
    /// A dedicated OS thread on purpose — invariant I4 forbids putting this
    /// deferrable bulk work on the tokio blocking pool that DNS shares.
    /// Returns `None` when no engine is attached.
    #[cfg(feature = "sqlite")]
    pub fn spawn_engine_maintenance(&self) -> Option<EngineMaintenanceGuard> {
        use crate::state_engine::host::{
            ENGINE_MAINTENANCE_CYCLE_TICKS, ENGINE_MAINTENANCE_TICK_MS,
        };
        let engine = self.engine.as_ref()?.clone();
        let store = self.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = stop.clone();
        let join = std::thread::Builder::new()
            .name("engine-host".into())
            .spawn(move || {
                let mono_origin = std::time::Instant::now();
                let mut tick: u64 = 0;
                'ticks: loop {
                    let mut slept = 0u64;
                    while slept < ENGINE_MAINTENANCE_TICK_MS {
                        if stop_thread.load(Ordering::Acquire) {
                            break 'ticks;
                        }
                        std::thread::sleep(Duration::from_millis(100));
                        slept += 100;
                    }
                    let Some(now_wall_ms) = wall_millis_at(SystemTime::now()) else {
                        // An unevaluable clock must not fire timers.
                        continue;
                    };
                    if !engine.faulted() {
                        tick += 1;
                        let now_mono_ms =
                            u64::try_from(mono_origin.elapsed().as_millis()).unwrap_or(u64::MAX);
                        let retention_due = tick.is_multiple_of(ENGINE_MAINTENANCE_CYCLE_TICKS);
                        let outcome = engine.maintenance(
                            now_wall_ms,
                            now_mono_ms,
                            retention_due,
                            |refreshed| {
                                if refreshed.is_empty() {
                                    return;
                                }
                                let mut data = store.inner.lock();
                                Self::apply_refreshed_facts(&mut data, refreshed);
                            },
                        );
                        match outcome {
                            Err(error) => engine.latch_fault("engine maintenance", &error),
                            Ok(_) if retention_due => {
                                let _ = store.verify_engine_twin_convergence();
                            }
                            Ok(_) => {}
                        }
                    }
                    // Lane bus (W15): bounded, never latching, and run on
                    // every tick EVEN while the engine's own fault latch is
                    // set — a latched engine must not silently stop the
                    // lane-bus write-behind or let message text outlive its
                    // TTL (BEY-6866). Each step is its own transaction under
                    // `EngineHost::with_store_unlatched`: one registry
                    // write-behind page (errors counted in
                    // `lanes_registry_flush_errors`), then the inbox's own
                    // step — one TTL expiry page plus the ONE lane-message
                    // metadata prune page (state-guarded: acked/expired rows
                    // only; errors counted in `lanes_messages_store_errors`).
                    // No lane-bus table is pruned inside the engine's
                    // latching `run_retention` transaction.
                    let _ = crate::lane_bus::registry::LaneRegistry::global()
                        .flush_dirty(&engine, now_wall_ms);
                    if let Some(inbox) = crate::lane_bus::inbox_store() {
                        let _ = inbox.expire(now_wall_ms);
                    }
                }
            })
            .map_err(|error| {
                warn!(%error, "engine maintenance thread failed to spawn");
                error
            })
            .ok()?;
        Some(EngineMaintenanceGuard {
            stop,
            join: Some(join),
        })
    }

    /// The retained legacy fold is the differential twin (SM1e: "preserved
    /// and comparable"): every maintenance cycle, compare its window facts
    /// against the engine projection and warn on any divergence. Comparison
    /// only — decisions never change here; a real divergence is a defect to
    /// investigate, and the counter surfaces it. Public so the differential
    /// seam gate can run the SAME oracle the maintenance cycle runs and hold
    /// it to zero on a healthy corpus (DEF-606's noise tell). Returns the
    /// engine host's CUMULATIVE divergence count, `None` when no engine is
    /// attached.
    #[cfg(feature = "sqlite")]
    pub fn verify_engine_twin_convergence(&self) -> Option<u64> {
        let engine = self.engine.as_ref()?;
        let mut divergent: Vec<String> = Vec::new();
        {
            let data = self.inner.lock();
            for (account, engine_facts) in &data.engine_rate_limits {
                match data.rate_limits.get(account) {
                    Some(record) if window_facts_equal(record, engine_facts) => {}
                    _ => divergent.push(account.clone()),
                }
            }
            for account in data.rate_limits.keys() {
                if !data.engine_rate_limits.contains_key(account) {
                    divergent.push(account.clone());
                }
            }
        }
        if !divergent.is_empty() {
            engine.note_twin_divergences(divergent.len() as u64);
            warn!(
                accounts = ?divergent,
                total_divergences = engine.twin_divergences(),
                "engine/legacy twin window facts diverged — decisions unaffected \
                 (one substrate serves), but this is a defect to investigate"
            );
        }
        Some(engine.twin_divergences())
    }

    /// Like [`routing_snapshot`], but sources each account's live admission
    /// view (`recent_429`, concurrency headroom, RPM tokens) from the
    /// `admission(account, family)` seam at snapshot construction instead of
    /// the neutral [`AdmissionView::UNKNOWN`]. The store never owns the
    /// limiter, so the caller (the router boundary in `proxy.rs`) threads the
    /// per-account AIMD signals in through this closure at the source rather
    /// than hand-patching them after the snapshot at the strategy call site.
    /// Lock order: the closure runs while `StateStore::inner` is held and may
    /// take the limiter's own mutex — `state.inner → admission.inner` is the
    /// established direction; never call back into the store from the closure.
    pub fn routing_snapshot_with(
        &self,
        admission: impl Fn(&str, &str) -> AdmissionView,
    ) -> RoutingSnapshot {
        let sampled_now_ms = wall_millis_at(SystemTime::now());
        let now_secs = sampled_now_ms.map(|now| now / 1_000);
        // 0.3.4-B2e (SM1e) — the decision-substrate seam. With a healthy
        // engine attached, window facts come from the engine's committed
        // read projection; otherwise (no engine: CLI/tests/non-sqlite builds;
        // or a latched engine fault) they come from the retained legacy fold.
        // The fold math below is IDENTICAL either way — only the source map
        // changes — which is exactly what the differential replay gate
        // (`tests/state_engine_differential.rs`) holds as a red gate.
        let engine_reads = self.engine_reads_active();
        #[cfg(feature = "sqlite")]
        if engine_reads {
            if let Some(engine) = self.engine.as_ref() {
                // Positive marker bound by the differential seam gate
                // (DEF-607): this snapshot's window facts are sourced from
                // the engine projection, and the gate can prove it.
                engine.note_projection_read();
            }
        }
        let mut data = self.inner.lock();

        // Collect all account names from both accounts and the window-fact
        // source map.
        let all_names: Vec<String> = {
            let mut names: HashSet<&String> = data.accounts.keys().collect();
            names.extend(Self::decision_rate_limits(&data, engine_reads).keys());
            names.into_iter().cloned().collect()
        };

        // Pre-compute burst counts (needs mutable access for pruning).
        let burst_counts: HashMap<String, usize> = all_names
            .iter()
            .map(|name| {
                let count = data
                    .burst_windows
                    .get_mut(name)
                    .map(|deque| Self::burst_count_inner_at(deque, 60_000, sampled_now_ms))
                    .unwrap_or(0);
                (name.clone(), count)
            })
            .collect();

        let accounts: HashMap<String, AccountRoutingData> = all_names
            .iter()
            .map(|name| {
                let acc = data.accounts.get(name);
                let available = sampled_now_ms.is_some_and(|now_ms| {
                    acc.map(|a| !a.hard_blocked() && now_ms >= a.cooldown_until_ms)
                        .unwrap_or(true)
                });
                let health_check_failed = acc.map(|a| a.health_check_failed).unwrap_or(false);
                let cooldown_until_ms = acc.map(|a| a.cooldown_until_ms).unwrap_or(0);

                let (util_5h, reset_5h, util_7d, reset_7d, exhausted) = if let Some(rl) =
                    Self::decision_rate_limits(&data, engine_reads).get(name)
                {
                    let r5 = rl
                        .reset_5h
                        .filter(|&reset| reset_is_active(reset, now_secs));
                    let r7 = rl
                        .reset_7d
                        .filter(|&reset| reset_is_active(reset, now_secs));
                    let u5 = if r5.is_some() {
                        rl.utilization_5h.unwrap_or(0.0)
                    } else {
                        0.0
                    };
                    let u7 = if r7.is_some() {
                        rl.utilization_7d.unwrap_or(0.0)
                    } else {
                        0.0
                    };
                    let ex = match now_secs {
                        Some(now_secs) => rl.is_exhausted_at(now_secs),
                        None => {
                            window_is_exhausted(rl.status_5h.as_deref(), rl.reset_5h, None)
                                || window_is_exhausted(rl.status_7d.as_deref(), rl.reset_7d, None)
                        }
                    };
                    (u5, r5, u7, r7, ex)
                } else {
                    (0.0, None, 0.0, None, false)
                };

                let burst_request_count = burst_counts.get(name).copied().unwrap_or(0);
                let (est_cap_5h, est_cap_7d) = data
                    .cap_estimates
                    .get(name)
                    .map(|e| (e.cap_5h, e.cap_7d))
                    .unwrap_or((0.0, 0.0));
                let admission_view = admission(name, "");

                (
                    name.clone(),
                    AccountRoutingData {
                        available,
                        health_check_failed,
                        exhausted,
                        cooldown_until_ms,
                        util_5h,
                        util_7d,
                        reset_5h_secs: reset_5h,
                        reset_7d_secs: reset_7d,
                        est_cap_5h,
                        est_cap_7d,
                        burst_request_count,
                        // The store does not own the limiter; the caller supplies the
                        // live per-account admission view through the seam. The
                        // family slot is empty here — the store has no request family;
                        // the router boundary captures the request family in its closure.
                        recent_429: admission_view.recent_429,
                        admission_headroom: admission_view.admission_headroom,
                        rpm_tokens: admission_view.rpm_tokens,
                    },
                )
            })
            .collect();

        RoutingSnapshot {
            accounts,
            now_secs: now_secs.unwrap_or(u64::MAX),
        }
    }

    // -----------------------------------------------------------------------
    // Burst window tracking
    // -----------------------------------------------------------------------

    /// Record a request timestamp for burst-rate tracking.
    pub fn record_request_burst(&self, name: &str) {
        self.record_request_burst_at(name, wall_millis_at(SystemTime::now()));
    }

    fn record_request_burst_at(&self, name: &str, sampled_now_ms: Option<u64>) {
        let Some(now_ms) = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX) else {
            warn!(
                account = name,
                "invalid wall clock: preserving burst history without an invented timestamp"
            );
            return;
        };
        let mut data = self.inner.lock();
        data.burst_windows
            .entry(name.to_owned())
            .or_default()
            .push_back(now_ms);
    }

    /// How long until `name` has made fewer than `limit` requests in the
    /// rolling minute, in milliseconds: the time until enough of its oldest
    /// requests leave the window. `None` when it is under the limit now, when
    /// `limit` is zero (the rule is off), or when the wall clock cannot be
    /// read. Writes nothing (VIBE-3285: the wait a refused caller is told).
    pub fn burst_room_in_ms(&self, name: &str, limit: u32) -> Option<u64> {
        Self::burst_room_in_ms_at(
            self.inner.lock().burst_windows.get(name)?,
            limit,
            wall_millis_at(SystemTime::now()),
        )
    }

    fn burst_room_in_ms_at(
        deque: &VecDeque<u64>,
        limit: u32,
        sampled_now_ms: Option<u64>,
    ) -> Option<u64> {
        const WINDOW_MS: u64 = 60_000;
        let now_ms = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX)?;
        let limit = usize::try_from(limit).ok().filter(|&limit| limit > 0)?;
        let cutoff = now_ms.saturating_sub(WINDOW_MS);
        let live: Vec<u64> = deque.iter().copied().filter(|&at| at >= cutoff).collect();
        if live.len() < limit {
            return None;
        }
        // There is room once the count is `limit - 1`: when the request
        // `limit` places from the newest has left the window.
        let leaving = live[live.len() - limit];
        Some(
            leaving
                .saturating_add(WINDOW_MS)
                .saturating_sub(now_ms)
                .max(1),
        )
    }

    /// Count requests in the last `window_ms` for an account.
    fn burst_count_inner_at(
        deque: &mut VecDeque<u64>,
        window_ms: u64,
        sampled_now_ms: Option<u64>,
    ) -> usize {
        let Some(now_ms) = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX) else {
            // Without a trustworthy cutoff, retaining and counting the complete
            // bounded history is the conservative routing input.
            return deque.len();
        };
        let cutoff = now_ms.saturating_sub(window_ms);
        // Prune old entries from front
        while deque.front().map(|&t| t < cutoff).unwrap_or(false) {
            deque.pop_front();
        }
        deque.len()
    }

    // -----------------------------------------------------------------------
    // Learned admission capacity (per pool namespace)
    // -----------------------------------------------------------------------

    /// Learned per-account (concurrency limit, rpm) for this store's pool
    /// namespace, used to warm-start the admission limiter after a restart.
    pub fn learned_admission(&self) -> HashMap<String, (f64, f64)> {
        let data = self.inner.lock();
        data.learned_admission
            .get(&self.namespace)
            .cloned()
            .unwrap_or_default()
    }

    /// Persist the limiter's learned capacity for this pool. No-ops when the
    /// values are unchanged so steady state does not rewrite the state file.
    pub fn set_learned_admission(&self, learned: &HashMap<String, (f64, f64)>) {
        {
            let mut data = self.inner.lock();
            if data.learned_admission.get(&self.namespace) == Some(learned) {
                return;
            }
            data.learned_admission
                .insert(self.namespace.clone(), learned.clone());
        }
        self.persist();
    }

    /// Structured (columnar, format-independent) learned capacity for this
    /// pool's namespace, as `(account, family, limit, rpm)` rows. Lives in
    /// `StateData` so EVERY durable tier carries it (JSON whole-file, and the
    /// redb/sqlite kv mirror), which is what lets the DEFAULT build re-mint the
    /// composite admission key across a key-format change instead of collapsing
    /// per-family capacity to the account max. Empty until the persister has
    /// written a set; `proxy::warm_start_capacity` then falls back to the legacy
    /// composite `learned_admission()` map reconciled for key drift.
    pub fn structured_capacity(&self) -> Vec<CapacityRow> {
        let data = self.inner.lock();
        data.learned_capacity_rows
            .get(&self.namespace)
            .cloned()
            .unwrap_or_default()
    }

    /// Persist structured learned-capacity rows for this pool's namespace. Stores
    /// the current value in `StateData` (the format-independent carry-over used
    /// by warm-start, persisted by every tier) and, when a structured backend
    /// (sqlite) is active, appends a delta-compressed timeseries sample. Rows are
    /// canonicalized (sorted by `(account, family)`) so an unordered `learned()`
    /// map does not churn the state file every 30s. No-op when unchanged and the
    /// row set is empty. Runs on the 30s persister, never on the request hot
    /// path; the timeseries append is serialized with the disk writer via
    /// `disk_lock`.
    pub fn set_structured_capacity(&self, rows: &[CapacityRow]) {
        let mut sorted = rows.to_vec();
        sorted.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
        let mut changed = false;
        {
            let mut data = self.inner.lock();
            match data.learned_capacity_rows.get(&self.namespace) {
                Some(cur) if *cur == sorted => {}
                _ if sorted.is_empty()
                    && !data.learned_capacity_rows.contains_key(&self.namespace) => {}
                _ => {
                    data.learned_capacity_rows
                        .insert(self.namespace.clone(), sorted.clone());
                    changed = true;
                }
            }
        }
        if changed {
            self.persist();
        }
        // Timeseries append (sqlite only; delta-compressed). No-op for the null
        // store and for tiers without a structured table.
        if !self.durable.is_null() && !sorted.is_empty() {
            let _disk = self.disk_lock.lock();
            if let Err(e) = self
                .durable
                .set_structured_capacity(&self.namespace, &sorted)
            {
                warn!("failed to persist structured capacity: {e}");
            }
        }
    }

    // -----------------------------------------------------------------------
    // Cooldown / disable
    // -----------------------------------------------------------------------

    pub fn set_cooldown(&self, name: &str, duration_ms: u64) {
        log_cooldown_set(name, duration_ms, "exact");
        if self.set_cooldown_at(name, duration_ms, wall_millis_at(SystemTime::now())) {
            self.persist();
        }
    }

    /// Provider backoff can extend an account bench but must not shorten a
    /// longer bench established by another in-flight response.
    pub fn extend_cooldown(&self, name: &str, duration_ms: u64) {
        if self.extend_cooldown_at(name, duration_ms, wall_millis_at(SystemTime::now())) {
            log_cooldown_set(name, duration_ms, "extend");
            self.persist();
        }
    }

    fn extend_cooldown_at(&self, name: &str, duration_ms: u64, now: Option<u64>) -> bool {
        let Some(deadline) = checked_wall_deadline(now, duration_ms) else {
            return false;
        };
        let mut data = self.inner.lock();
        let account = data.accounts.entry(name.to_owned()).or_default();
        if deadline <= account.cooldown_until_ms {
            return false;
        }
        account.cooldown_until_ms = deadline;
        true
    }

    fn set_cooldown_at(&self, name: &str, duration_ms: u64, sampled_now_ms: Option<u64>) -> bool {
        let Some(deadline_ms) = checked_wall_deadline(sampled_now_ms, duration_ms) else {
            warn!(
                account = name,
                "invalid wall clock: preserving account cooldown authority"
            );
            return false;
        };
        let mut data = self.inner.lock();
        let acc = data.accounts.entry(name.to_owned()).or_default();
        acc.cooldown_until_ms = deadline_ms;
        true
    }

    /// Like `set_cooldown`, but staggers the deadline so it doesn't collide with
    /// other accounts already cooling. Prevents the cascade where both accounts
    /// expire simultaneously, both get 429'd again, and loop forever.
    /// Adds 5s offset per account already cooling within ±5s of our target deadline.
    pub fn set_cooldown_staggered(&self, name: &str, duration_ms: u64) {
        log_cooldown_set(name, duration_ms, "staggered");
        if self.set_cooldown_staggered_at(name, duration_ms, wall_millis_at(SystemTime::now())) {
            self.persist();
        }
    }

    fn set_cooldown_staggered_at(
        &self,
        name: &str,
        duration_ms: u64,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        const STAGGER_MS: u64 = 5_000;
        let Some(now_ms) = sampled_now_ms else {
            warn!(
                account = name,
                "invalid wall clock: preserving staggered cooldown authority"
            );
            return false;
        };
        let Some(target) = checked_wall_deadline(Some(now_ms), duration_ms) else {
            warn!(
                account = name,
                "overflowing wall deadline: preserving staggered cooldown authority"
            );
            return false;
        };
        let mut data = self.inner.lock();

        // Count other accounts with cooldowns expiring within STAGGER_MS of our target
        let Ok(nearby_count) = u64::try_from(
            data.accounts
                .iter()
                .filter(|(n, a)| {
                    *n != name
                        && a.cooldown_until_ms > now_ms
                        && a.cooldown_until_ms.abs_diff(target) < STAGGER_MS
                })
                .count(),
        ) else {
            warn!(account = name, "cooldown cohort exceeds timestamp domain");
            return false;
        };
        let Some(offset) = nearby_count.checked_mul(STAGGER_MS) else {
            warn!(account = name, "cooldown stagger exceeds timestamp domain");
            return false;
        };
        let Some(deadline_ms) = checked_deadline_extension(target, offset) else {
            warn!(
                account = name,
                "overflowing staggered deadline: preserving cooldown authority"
            );
            return false;
        };
        let acc = data.accounts.entry(name.to_owned()).or_default();
        acc.cooldown_until_ms = deadline_ms;
        true
    }

    /// Model-scoped cooldown: bench only `(account, family)` after a 429, so the
    /// account keeps serving its other model families at full capacity. Staggered
    /// against other accounts already cooling the SAME family (same anti-cascade
    /// rationale as `set_cooldown_staggered`, scoped per family).
    /// Grant a blocked Codex account exactly one entitlement probe.
    ///
    /// The Anthropic recovery arm (DEF-142) requires an active *profile* plus a
    /// successful *inference* before it clears a billing block. OpenAI exposes
    /// no `/api/oauth/profile` equivalent, so the profile half cannot be
    /// mirrored — the probe IS the only available evidence. This therefore does
    /// the honest thing rather than the symmetric thing: it returns the account
    /// to `Unknown` ("no current evidence"), which does not block routing, so
    /// one real request can decide.
    ///
    /// Deliberately bypasses the "only `Active` clears a block" guard in
    /// [`Self::set_billing_status_at`]. That guard exists so a missing Anthropic
    /// profile value cannot silently un-block a past-due account; here the
    /// transition is a *scheduled, backed-off* grant of one attempt, not an
    /// absence of evidence.
    ///
    /// The entitlement witness is deliberately NOT cleared. If the subscription
    /// is still lapsed, the probe's refusal re-matches
    /// [`crate::codex_entitlement::AccountRefusalWitness::PreviouslyServed`] and
    /// re-benches immediately — so a still-lapsed account costs exactly one
    /// request per backoff window and can never settle into a retry loop.
    pub fn permit_codex_entitlement_probe(&self, name: &str) -> bool {
        let changed = {
            let mut data = self.inner.lock();
            let Some(acc) = data.accounts.get_mut(name) else {
                return false;
            };
            if !acc.billing_status.blocks_routing() {
                return false;
            }
            acc.billing_status = BillingStatus::Unknown;
            true
        };
        if changed {
            self.persist();
        }
        changed
    }

    /// Serve-path leaf for a successful Codex terminal: mark the account
    /// last-used AND record the entitlement witness for `(account, model)` in
    /// ONE critical section.
    ///
    /// `StateData` sits behind a single process-wide `Mutex`, so every extra
    /// acquisition on the 2xx path is queueing latency for every other account
    /// in the pool. This deliberately subsumes `set_last_used` for Codex rather
    /// than sitting beside it: the two facts are produced by the same event, and
    /// taking the global lock twice to record them was measurable.
    ///
    /// The witness half is allocation-free once `(account, model)` is known —
    /// the steady state is one hash lookup and one integer compare — because an
    /// entry is re-stamped at most once per [`CODEX_WITNESS_REFRESH_MS`] rather
    /// than once per request.
    pub fn record_codex_serve(&self, name: &str, model: &str) {
        if self.record_codex_serve_at(name, model, wall_millis_at(SystemTime::now())) {
            self.persist();
        }
    }

    fn record_codex_serve_at(&self, name: &str, model: &str, sampled_now_ms: Option<u64>) -> bool {
        let mut data = self.inner.lock();
        self.mark_last_used_locked(&mut data, name);

        let Some(now_ms) = sampled_now_ms else {
            // Last-used carries no deadline so it still holds, but the witness
            // must never be stamped with a time we cannot trust.
            warn!(
                account = name,
                model, "invalid wall clock: preserving codex entitlement witness"
            );
            return true;
        };

        // Hot path first: a known, recently-stamped pair does no allocation, no
        // insert and no prune — one lookup and one compare.
        if let Some(acc) = data.accounts.get_mut(name) {
            match acc.codex_served_models.get_mut(model) {
                Some(seen) if *seen >= now_ms.saturating_sub(CODEX_WITNESS_REFRESH_MS) => {}
                Some(seen) => *seen = now_ms,
                None => {
                    acc.codex_served_models.insert(model.to_owned(), now_ms);
                    prune_codex_witness(&mut acc.codex_served_models, now_ms);
                }
            }
            return true;
        }

        let acc = data.accounts.entry(name.to_owned()).or_default();
        acc.codex_served_models.insert(model.to_owned(), now_ms);
        true
    }

    /// One definition of the last-used rule, called under an already-held guard
    /// by both `set_last_used` and the Codex serve-path leaf so the two cannot
    /// drift apart.
    fn mark_last_used_locked(&self, data: &mut StateData, name: &str) {
        if self.namespace == "claude" {
            if data.last_used_account.as_deref() != Some(name) {
                data.last_used_account = Some(name.to_owned());
            }
        } else if data
            .last_used_by_pool
            .get(&self.namespace)
            .map(String::as_str)
            != Some(name)
        {
            data.last_used_by_pool
                .insert(self.namespace.clone(), name.to_owned());
        }
    }

    /// Record a Codex entitlement refusal for `(account, model)` and classify
    /// what it proves about the ACCOUNT.
    ///
    /// Recording and classification are one locked step so two concurrent
    /// refusals cannot each read a pre-write witness set and both conclude
    /// "only one model refused".
    pub fn record_codex_entitlement_denial(
        &self,
        name: &str,
        model: &str,
        physical_key: Option<&str>,
    ) -> crate::codex_entitlement::CodexEntitlementSignal {
        let (signal, changed) = self.record_codex_entitlement_denial_at(
            name,
            model,
            physical_key,
            wall_millis_at(SystemTime::now()),
        );
        if changed {
            self.persist();
        }
        signal
    }

    fn record_codex_entitlement_denial_at(
        &self,
        name: &str,
        model: &str,
        physical_key: Option<&str>,
        sampled_now_ms: Option<u64>,
    ) -> (crate::codex_entitlement::CodexEntitlementSignal, bool) {
        use crate::codex_entitlement::{
            classify, CodexEntitlementSignal, EntitlementEvidence, PlanWitness,
        };

        let Some(now_ms) = sampled_now_ms else {
            // No wall authority: record nothing and claim nothing. An invalid
            // clock must never manufacture a bench.
            warn!(
                account = name,
                model, "invalid wall clock: codex entitlement refusal unclassified"
            );
            return (CodexEntitlementSignal::Unobserved, false);
        };

        let mut data = self.inner.lock();
        // Resolve evidence against the credential that made this attempt, not
        // its configurable alias or a login-time id_token. A replacement
        // credential cannot inherit the predecessor's paid-plan witness.
        let plan = physical_key
            .and_then(|key| data.codex_resources.get(key))
            .and_then(|resource| resource.snapshot.as_ref())
            .map_or(PlanWitness::Unmeasured, |snapshot| {
                snapshot.plan_witness(now_ms)
            });
        // BEY-7007 novelty guard: which models has ANY account served inside
        // the witness window. Bounded: at most `CODEX_WITNESS_CAP` entries per
        // account, read on the refusal path only.
        let witness_floor = now_ms.saturating_sub(CODEX_WITNESS_WINDOW_MS);
        let pool_served: std::collections::BTreeSet<String> = data
            .accounts
            .values()
            .flat_map(|account| account.codex_served_models.iter())
            .filter(|(_, observed_at)| **observed_at >= witness_floor)
            .map(|(served_model, _)| served_model.clone())
            .collect();
        let acc = data.accounts.entry(name.to_owned()).or_default();
        acc.codex_denied_models.insert(model.to_owned(), now_ms);
        prune_codex_witness(&mut acc.codex_denied_models, now_ms);
        prune_codex_witness(&mut acc.codex_served_models, now_ms);

        let served: std::collections::BTreeSet<String> =
            acc.codex_served_models.keys().cloned().collect();
        let denied: std::collections::BTreeSet<String> =
            acc.codex_denied_models.keys().cloned().collect();

        let signal = classify(EntitlementEvidence {
            denied_model: model,
            served_models: &served,
            denied_models: &denied,
            pool_served_models: &pool_served,
            plan,
        });
        tracing::info!(
            account = name,
            model,
            plan = plan.as_str(),
            pool_novel = !pool_served.contains(model),
            signal = signal.as_str(),
            "Codex entitlement evidence classified"
        );
        (signal, true)
    }

    /// Bench `(name, family)` for at least `duration_ms` from now without ever
    /// shortening a longer model bench already in place (BEY-7179): a short
    /// upstream-fault bench must not cut an exhausted quota window's cooldown.
    /// Returns whether the deadline moved.
    pub fn extend_model_cooldown(&self, name: &str, family: &str, duration_ms: u64) -> bool {
        let moved = self.extend_model_cooldown_at(
            name,
            family,
            duration_ms,
            wall_millis_at(SystemTime::now()),
        );
        if moved {
            log_cooldown_set(name, duration_ms, "model-extend");
            self.persist();
        }
        moved
    }

    fn extend_model_cooldown_at(
        &self,
        name: &str,
        family: &str,
        duration_ms: u64,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        let Some(deadline_ms) = checked_wall_deadline(sampled_now_ms, duration_ms) else {
            warn!(
                account = name,
                family, "invalid wall clock: preserving model cooldown authority"
            );
            return false;
        };
        let mut data = self.inner.lock();
        let account = data.accounts.entry(name.to_owned()).or_default();
        if account
            .model_cooldown_until_ms
            .get(family)
            .is_some_and(|&until| until >= deadline_ms)
        {
            return false;
        }
        account
            .model_cooldown_until_ms
            .insert(family.to_owned(), deadline_ms);
        true
    }

    pub fn set_model_cooldown_staggered(&self, name: &str, family: &str, duration_ms: u64) {
        if self.set_model_cooldown_staggered_at(
            name,
            family,
            duration_ms,
            wall_millis_at(SystemTime::now()),
        ) {
            self.persist();
        }
    }

    fn set_model_cooldown_staggered_at(
        &self,
        name: &str,
        family: &str,
        duration_ms: u64,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        const STAGGER_MS: u64 = 5_000;
        let Some(now_ms) = sampled_now_ms else {
            warn!(
                account = name,
                family, "invalid wall clock: preserving model cooldown authority"
            );
            return false;
        };
        let Some(target) = checked_wall_deadline(Some(now_ms), duration_ms) else {
            warn!(
                account = name,
                family, "overflowing wall deadline: preserving model cooldown authority"
            );
            return false;
        };
        let mut data = self.inner.lock();
        let Ok(nearby_count) = u64::try_from(
            data.accounts
                .iter()
                .filter(|(n, a)| {
                    *n != name
                        && a.model_cooldown_until_ms.get(family).is_some_and(|&until| {
                            until > now_ms && until.abs_diff(target) < STAGGER_MS
                        })
                })
                .count(),
        ) else {
            warn!(
                account = name,
                family, "model-cooldown cohort exceeds timestamp domain"
            );
            return false;
        };
        let Some(offset) = nearby_count.checked_mul(STAGGER_MS) else {
            warn!(
                account = name,
                family, "model-cooldown stagger exceeds timestamp domain"
            );
            return false;
        };
        let Some(deadline_ms) = checked_deadline_extension(target, offset) else {
            warn!(
                account = name,
                family, "overflowing staggered deadline: preserving model cooldown authority"
            );
            return false;
        };
        let acc = data.accounts.entry(name.to_owned()).or_default();
        acc.model_cooldown_until_ms
            .insert(family.to_owned(), deadline_ms);
        true
    }

    /// True if `name` is usable for `family`: account-wide available AND the
    /// account's `(name, family)` model bucket is not cooling.
    pub fn is_available_for_model(&self, name: &str, family: &str) -> bool {
        self.is_available_for_model_at(name, family, wall_millis_at(SystemTime::now()))
    }

    fn is_available_for_model_at(
        &self,
        name: &str,
        family: &str,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        let now = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
        let data = self.inner.lock();
        let Some(now_ms) = now else {
            return false;
        };
        let state_available = data.accounts.get(name).is_none_or(|s| {
            !s.hard_blocked()
                && !s.health_check_failed
                && now_ms >= s.cooldown_until_ms
                && s.model_cooldown_until_ms
                    .get(family)
                    .is_none_or(|&until| now_ms >= until)
        });
        state_available
            && !data
                .rate_limits
                .get(name)
                .is_some_and(|rl| rl.is_exhausted_at(now_ms / 1_000))
    }

    /// Soonest epoch-ms at which `name` becomes usable for `family` if it is
    /// currently benched by an account-wide or model-family cooldown; `None` if
    /// it is available now. Test-only read twin: production reads the same
    /// buckets through `is_available_for_model` / `wait_or_soonest`'s snapshot
    /// math, never through this accessor (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn model_cooldown_until(&self, name: &str, family: &str) -> Option<u64> {
        let data = self.inner.lock();
        let s = data.accounts.get(name)?;
        if s.hard_blocked() {
            return None;
        }
        let Some(now) = wall_millis_at(SystemTime::now()) else {
            return Some(u64::MAX);
        };
        let acct = s.cooldown_until_ms;
        let model = s.model_cooldown_until_ms.get(family).copied().unwrap_or(0);
        let soonest = acct.max(model);
        (soonest > now).then_some(soonest)
    }

    /// Operator/test disable seam (kept `pub` for integration tests, e.g.
    /// `tests/state_durability_characterization.rs`). Production disabling is
    /// `set_auth_failed` plus the codex reauth loop, which also re-enables on
    /// later valid inventory (eligibility-liveness gate classification).
    pub fn disable_account(&self, name: &str) {
        {
            let mut data = self.inner.lock();
            data.accounts.entry(name.to_owned()).or_default().disabled = true;
        }
        self.persist();
    }

    pub fn set_auth_failed(&self, name: &str) {
        {
            let mut data = self.inner.lock();
            let acc = data.accounts.entry(name.to_owned()).or_default();
            acc.auth_failed = true;
            acc.disabled = true; // also disable so it's skipped in routing
        }
        self.persist();
    }

    /// Record the invalid_grant quarantine deadline (next refresh re-check)
    /// so /status can surface the actual backoff remaining.
    pub fn set_quarantine_until(&self, name: &str, until_ms: u64) {
        if self.set_quarantine_until_checked(name, until_ms) {
            self.persist();
        }
    }

    fn set_quarantine_until_checked(&self, name: &str, until_ms: u64) -> bool {
        if until_ms == u64::MAX {
            warn!(account = name, "sentinel quarantine deadline refused");
            return false;
        }
        let mut data = self.inner.lock();
        let acc = data.accounts.entry(name.to_owned()).or_default();
        acc.quarantine_until_ms = until_ms;
        true
    }

    /// Clear auth_failed + disabled for an account after a successful token refresh.
    pub fn clear_auth_failed(&self, name: &str) {
        {
            let mut data = self.inner.lock();
            if let Some(acc) = data.accounts.get_mut(name) {
                acc.auth_failed = false;
                acc.disabled = false;
                acc.quarantine_until_ms = 0;
            }
        }
        self.persist();
    }

    /// Returns names of accounts (from the given list) that have auth_failed set.
    pub fn auth_failed_accounts<'a>(&self, names: &[&'a str]) -> Vec<&'a str> {
        let data = self.inner.lock();
        names
            .iter()
            .filter(|&&n| data.accounts.get(n).map(|s| s.auth_failed).unwrap_or(false))
            .copied()
            .collect()
    }

    // -----------------------------------------------------------------------
    // Billing / inference access
    // -----------------------------------------------------------------------

    fn access_backoff_ms(failures: u32) -> u64 {
        let exponent = failures.saturating_sub(1).min(6);
        ACCESS_RECHECK_BASE_MS
            .saturating_mul(1u64 << exponent)
            .min(ACCESS_RECHECK_MAX_MS)
    }

    /// Resolve one sampled wall clock and its access-recheck deadline as one
    /// authority unit. If either value is unrepresentable, callers preserve all
    /// prior timing fields while still recording provider-owned block evidence.
    fn checked_access_recheck(sampled_now_ms: Option<u64>, failures: u32) -> Option<(u64, u64)> {
        let checked_at_ms = checked_wall_deadline(sampled_now_ms, 0)?;
        let recheck_at_ms =
            checked_wall_deadline(Some(checked_at_ms), Self::access_backoff_ms(failures))?;
        Some((checked_at_ms, recheck_at_ms))
    }

    /// Apply an authoritative profile result. Moving from a blocking billing
    /// state to `Active` retains an inference block until a real minimal probe
    /// succeeds; a profile or OAuth refresh alone never re-enables routing.
    ///
    /// Wall-clock convenience twin kept `pub` for integration tests
    /// (`tests/serve_loop_characterization.rs`); the production prefetch loop
    /// calls `set_billing_status_at` with its own sampled timestamp
    /// (eligibility-liveness gate classification).
    pub fn set_billing_status(&self, name: &str, status: BillingStatus) -> bool {
        self.set_billing_status_at(name, status, wall_millis_at(SystemTime::now()))
    }

    pub(crate) fn set_billing_status_at(
        &self,
        name: &str,
        status: BillingStatus,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        let newly_blocked;
        {
            let mut data = self.inner.lock();
            let acc = data.accounts.entry(name.to_owned()).or_default();
            let was_blocked = acc.access_blocked();
            let prior_billing = acc.billing_status;
            let recovering_from_billing_block =
                prior_billing.blocks_routing() && status == BillingStatus::Active;
            // An unrecognized/missing profile value is not evidence that a
            // known billing block recovered. Preserve the last authoritative
            // blocking value until Anthropic reports Active.
            if status != BillingStatus::Unknown || !prior_billing.blocks_routing() {
                acc.billing_status = status;
            }
            if recovering_from_billing_block
                && acc.inference_access != InferenceAccess::OrganizationBlocked
            {
                acc.inference_access = InferenceAccess::OrganizationBlocked;
            }
            if acc.billing_status.blocks_routing() {
                let failures = acc.access_recheck_failures.max(1);
                if let Some((checked_at_ms, recheck_at_ms)) =
                    Self::checked_access_recheck(sampled_now_ms, failures)
                {
                    acc.access_checked_at_ms = checked_at_ms;
                    acc.access_recheck_failures = failures;
                    acc.access_recheck_at_ms = recheck_at_ms;
                } else {
                    warn!(
                        account = name,
                        "invalid access wall deadline: preserving prior billing retry timing"
                    );
                }
            } else if let Some(checked_at_ms) = checked_wall_deadline(sampled_now_ms, 0) {
                acc.access_checked_at_ms = checked_at_ms;
            }
            newly_blocked = !was_blocked && acc.access_blocked();
        }
        self.persist();
        newly_blocked
    }

    /// Record the exact Anthropic organization-policy denial. Returns true only
    /// for the first transition into a blocked state, which deduplicates
    /// notifications when concurrent requests receive the same 403.
    pub fn set_organization_blocked(&self, name: &str, provider_error_code: &str) -> bool {
        self.set_organization_blocked_at(
            name,
            provider_error_code,
            wall_millis_at(SystemTime::now()),
        )
    }

    pub(crate) fn set_organization_blocked_at(
        &self,
        name: &str,
        provider_error_code: &str,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        let newly_blocked;
        {
            let mut data = self.inner.lock();
            let acc = data.accounts.entry(name.to_owned()).or_default();
            let was_blocked = acc.access_blocked();
            acc.inference_access = InferenceAccess::OrganizationBlocked;
            acc.provider_error_code = Some(provider_error_code.to_owned());
            let failures = acc.access_recheck_failures.max(1);
            if let Some((checked_at_ms, recheck_at_ms)) =
                Self::checked_access_recheck(sampled_now_ms, failures)
            {
                acc.access_checked_at_ms = checked_at_ms;
                acc.access_recheck_failures = failures;
                acc.access_recheck_at_ms = recheck_at_ms;
            } else {
                warn!(
                    account = name,
                    "invalid access wall deadline: preserving prior organization-block retry timing"
                );
            }
            newly_blocked = !was_blocked;
        }
        self.persist();
        newly_blocked
    }

    /// Keep a blocked account out of the request path and advance its bounded
    /// lifecycle retry horizon after a failed profile or inference probe.
    /// Test-only wall-clock twin: the production recovery watcher calls
    /// `defer_access_recheck_at` with its own sampled timestamp
    /// (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn defer_access_recheck(&self, name: &str) {
        self.defer_access_recheck_at(name, wall_millis_at(SystemTime::now()));
    }

    pub(crate) fn defer_access_recheck_at(&self, name: &str, sampled_now_ms: Option<u64>) {
        {
            let mut data = self.inner.lock();
            let acc = data.accounts.entry(name.to_owned()).or_default();
            if !acc.access_blocked() {
                return;
            }
            let failures = acc.access_recheck_failures.saturating_add(1).max(1);
            let Some((checked_at_ms, recheck_at_ms)) =
                Self::checked_access_recheck(sampled_now_ms, failures)
            else {
                warn!(
                    account = name,
                    "invalid access wall deadline: preserving prior deferred retry timing"
                );
                return;
            };
            acc.access_checked_at_ms = checked_at_ms;
            acc.access_recheck_failures = failures;
            acc.access_recheck_at_ms = recheck_at_ms;
        }
        self.persist();
    }

    /// A real inference success is the only recovery signal that clears an
    /// access block. Authentication recovery intentionally cannot call this.
    pub fn set_inference_allowed(&self, name: &str) {
        self.set_inference_allowed_at(name, wall_millis_at(SystemTime::now()));
    }

    pub(crate) fn set_inference_allowed_at(&self, name: &str, sampled_now_ms: Option<u64>) {
        {
            let mut data = self.inner.lock();
            let acc = data.accounts.entry(name.to_owned()).or_default();
            if acc.billing_status.blocks_routing() {
                return;
            }
            acc.inference_access = InferenceAccess::Allowed;
            acc.provider_error_code = None;
            if let Some(checked_at_ms) = checked_wall_deadline(sampled_now_ms, 0) {
                acc.access_checked_at_ms = checked_at_ms;
            }
            acc.access_recheck_at_ms = 0;
            acc.access_recheck_failures = 0;
            // A successful inference probe supersedes an older forbidden
            // cooldown. Model-family quota cooldowns stay independent.
            acc.cooldown_until_ms = 0;
        }
        self.persist();
    }

    pub(crate) fn access_blocked_accounts_due_at<'a>(
        &self,
        names: &[&'a str],
        sampled_now_ms: Option<u64>,
    ) -> Vec<&'a str> {
        let Some(now_ms) = checked_wall_deadline(sampled_now_ms, 0) else {
            return Vec::new();
        };
        let data = self.inner.lock();
        names
            .iter()
            .filter(|&&name| {
                data.accounts.get(name).is_some_and(|account| {
                    account.access_blocked()
                        && (account.access_recheck_at_ms == 0
                            || account.access_recheck_at_ms <= now_ms)
                })
            })
            .copied()
            .collect()
    }

    // -----------------------------------------------------------------------
    // Health check state
    // -----------------------------------------------------------------------

    pub fn is_health_check_failed(&self, name: &str) -> bool {
        let data = self.inner.lock();
        data.accounts
            .get(name)
            .map(|s| s.health_check_failed)
            .unwrap_or(false)
    }

    /// Test-only direct setter: the production health-check loop only marks
    /// failure through `record_health_check_failure` once its threshold is
    /// crossed, and clears through `clear_health_check_failed`
    /// (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn set_health_check_failed(&self, name: &str) {
        {
            let mut data = self.inner.lock();
            let acc = data.accounts.entry(name.to_owned()).or_default();
            acc.health_check_failed = true;
        }
        self.persist();
    }

    pub fn clear_health_check_failed(&self, name: &str) {
        {
            let mut data = self.inner.lock();
            if let Some(acc) = data.accounts.get_mut(name) {
                acc.health_check_failed = false;
                acc.health_check_failures = 0;
            }
        }
        self.persist();
    }

    /// Increment consecutive failure count and return the new value.
    /// Sets `health_check_failed = true` once failures >= `threshold`.
    pub fn record_health_check_failure(&self, name: &str, threshold: u32) -> u32 {
        let count;
        {
            let mut data = self.inner.lock();
            let acc = data.accounts.entry(name.to_owned()).or_default();
            acc.health_check_failures = acc.health_check_failures.saturating_add(1);
            count = acc.health_check_failures;
            if count >= threshold {
                acc.health_check_failed = true;
            }
        }
        if count >= threshold {
            self.persist();
        }
        count
    }

    /// Capacity rejection breaks the failure sequence, but cannot clear a prior verdict.
    pub fn note_health_capacity(&self, name: &str) {
        self.inner
            .lock()
            .accounts
            .entry(name.to_owned())
            .or_default()
            .health_check_failures = 0;
    }

    /// Update last_health_check_ms to now. Returns the previous value.
    pub fn update_last_health_check(&self, name: &str) -> u64 {
        self.update_last_health_check_at(name, wall_millis_at(SystemTime::now()))
    }

    fn update_last_health_check_at(&self, name: &str, sampled_now_ms: Option<u64>) -> u64 {
        let mut data = self.inner.lock();
        let acc = data.accounts.entry(name.to_owned()).or_default();
        let prev = acc.last_health_check_ms;
        if let Some(now_ms) = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX) {
            acc.last_health_check_ms = now_ms;
        } else {
            warn!(
                account = name,
                "invalid wall clock: preserving health-check timestamp"
            );
        }
        prev
    }

    /// Get the last health check timestamp and consecutive failure count.
    pub fn health_check_info(&self, name: &str) -> (u64, u32) {
        let data = self.inner.lock();
        match data.accounts.get(name) {
            Some(acc) => (acc.last_health_check_ms, acc.health_check_failures),
            None => (0, 0),
        }
    }

    // -----------------------------------------------------------------------
    // Stickiness (DURABLE — persisted via DURABLE_KEYS; survives restarts)
    // -----------------------------------------------------------------------

    pub fn get_sticky(&self, fingerprint: &str) -> Option<String> {
        self.get_sticky_at(fingerprint, wall_millis_at(SystemTime::now()))
    }

    fn get_sticky_at(&self, fingerprint: &str, sampled_now_ms: Option<u64>) -> Option<String> {
        let data = self.inner.lock();
        live_sticky_account(&data, fingerprint, sampled_now_ms)
    }

    /// The live sticky binding for `fingerprint` (when given) and this
    /// namespace's operator pin, read under ONE state lock. Request-log route
    /// attribution (BEY-7213) reads both once per request; routing decisions
    /// never call this.
    pub fn sticky_and_pinned(&self, fingerprint: Option<&str>) -> (Option<String>, Option<String>) {
        let sampled_now_ms = wall_millis_at(SystemTime::now());
        let data = self.inner.lock();
        let sticky = fingerprint.and_then(|fp| live_sticky_account(&data, fp, sampled_now_ms));
        (sticky, self.pinned_in(&data))
    }

    pub fn set_sticky(&self, fingerprint: &str, account_name: &str, ttl_ms: u64) {
        if self.set_sticky_at(
            fingerprint,
            account_name,
            ttl_ms,
            wall_millis_at(SystemTime::now()),
        ) {
            self.persist();
        }
    }

    fn set_sticky_at(
        &self,
        fingerprint: &str,
        account_name: &str,
        ttl_ms: u64,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        let Some(now_ms) = sampled_now_ms else {
            warn!(
                fingerprint,
                "invalid wall clock: preserving sticky authority"
            );
            return false;
        };
        let Some(expires_at_ms) = checked_wall_deadline(Some(now_ms), ttl_ms) else {
            warn!(
                fingerprint,
                "overflowing sticky deadline: preserving sticky authority"
            );
            return false;
        };
        let mut data = self.inner.lock();
        // A refresh of an existing binding never grows the map. A new binding
        // at the cap first prunes expired entries, then evicts only the
        // soonest-expiring live ones (bounded; never the whole map).
        if data.sticky.len() >= MAX_STICKY_ENTRIES && !data.sticky.contains_key(fingerprint) {
            retain_unexpired_sticky(&mut data.sticky, Some(now_ms));
            if data.sticky.len() >= MAX_STICKY_ENTRIES {
                evict_soonest_sticky(&mut data.sticky, STICKY_EVICT_TO);
            }
        }
        data.sticky.insert(
            fingerprint.to_owned(),
            StickyEntry {
                account_name: account_name.to_owned(),
                expires_at_ms,
            },
        );
        true
    }

    // -----------------------------------------------------------------------
    // Quota tracking
    // -----------------------------------------------------------------------

    /// Record token usage from a completed request.
    /// Lazily resets the window if the 5-hour period has elapsed. Also feeds
    /// the 5h/7d token counters used by cap calibration (`calibrate_caps_at`).
    pub fn record_usage(&self, name: &str, input_tokens: u64, output_tokens: u64) {
        self.record_usage_at(
            name,
            input_tokens,
            output_tokens,
            wall_millis_at(SystemTime::now()),
        );
    }

    fn record_usage_at(
        &self,
        name: &str,
        input_tokens: u64,
        output_tokens: u64,
        sampled_now_ms: Option<u64>,
    ) {
        if input_tokens == 0 && output_tokens == 0 {
            return;
        }
        let sampled_now_ms = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
        {
            let mut data = self.inner.lock();
            let quota = data.quota.entry(name.to_owned()).or_default();
            if let Some(now_ms) = sampled_now_ms {
                if quota.window_start_ms == 0 {
                    // Clockless completions may already be present under the
                    // unanchored zero marker. Anchor them conservatively rather
                    // than erasing completed usage when wall authority returns.
                    quota.window_start_ms = now_ms;
                } else if checked_deadline_extension(quota.window_start_ms, WINDOW_MS)
                    .is_some_and(|expires_ms| now_ms >= expires_ms)
                {
                    quota.window_start_ms = now_ms;
                    quota.input_tokens = 0;
                    quota.output_tokens = 0;
                }
            }
            quota.input_tokens = quota.input_tokens.saturating_add(input_tokens);
            quota.output_tokens = quota.output_tokens.saturating_add(output_tokens);
            let est = data.cap_estimates.entry(name.to_owned()).or_default();
            let total = input_tokens.saturating_add(output_tokens);
            est.tokens_5h = est.tokens_5h.saturating_add(total);
            est.tokens_7d = est.tokens_7d.saturating_add(total);
            est.requests_5h = est.requests_5h.saturating_add(1);
        }
        self.persist();
    }

    /// Snapshot of all quota windows for the status endpoint.
    pub fn quota_snapshot(&self) -> HashMap<String, QuotaWindow> {
        self.inner.lock().quota.clone()
    }

    // -----------------------------------------------------------------------
    // Rate limit header tracking
    // -----------------------------------------------------------------------

    pub fn update_rate_limits(&self, name: &str, info: RateLimitInfo) {
        self.update_rate_limits_at(name, info, wall_millis_at(SystemTime::now()));
    }

    /// Attach the SEC-01 raw quota-observation sink (D1). The slot is shared
    /// by every `scoped()` clone and set at most once: returns `false` (and
    /// keeps the first sink) when one is already attached.
    ///
    /// INERT in E1 — no production caller. Driver: wave E2's
    /// `apps/throttle-rc/src/agent.rs::compose_boot`, after `StateStore::load`.
    pub fn attach_quota_observation_sink(
        &self,
        sink: crate::quota_observation::SharedQuotaObservationSink,
    ) -> bool {
        self.quota_observations.set(sink).is_ok()
    }

    /// Attach the SEC-10 advisory-estimate source the `optimal` router reads
    /// (D9), with the resolved `[router].advisory_estimates` switch. The slot
    /// is shared by every `scoped()` clone and set at most once: returns
    /// `false` (keeping the first source and its switch) when one is already
    /// attached. With `enabled == false` nothing is ever consumed.
    ///
    /// INERT in E8 — no production caller. Driver: a `throttle-rc`
    /// composition fed by `GET /api/v1/economics/fleet?section=calibrations`
    /// (E7; joined on the `fleet` scope's masked `account_ref`, which the
    /// `org` scope does not serve), passing
    /// `config.router().advisory_estimates`, after operator
    /// gate G3 (BEY-5840); the operator's G5 flip turns consumption on.
    pub fn attach_advisory_estimates(
        &self,
        enabled: bool,
        source: crate::router::SharedAdvisoryEstimates,
    ) -> bool {
        self.advisory_estimates
            .set(AdvisoryHandoff {
                enabled: AtomicBool::new(enabled),
                source,
            })
            .is_ok()
    }

    /// Attach the aggregate project paid-ceiling authority (Lanes 2.0
    /// INT-06, plan lane D5). Set at most once and shared by every `scoped()`
    /// clone: returns `false` (keeping the first) when one is attached.
    ///
    /// INERT — no production caller. Driver: the run-policy feed (plan lane
    /// E3) composed at gate I4 with the per-attempt strict draw
    /// ([`Self::reserve_budget_within_ceiling`]).
    pub fn attach_paid_ceiling(
        &self,
        authority: Arc<crate::paid_ceiling::PaidCeilingAuthority>,
    ) -> bool {
        self.paid_ceiling.set(authority).is_ok()
    }

    /// The attached aggregate paid-ceiling authority, if any. Takes no store
    /// lock.
    pub fn paid_ceiling(&self) -> Option<&Arc<crate::paid_ceiling::PaidCeilingAuthority>> {
        self.paid_ceiling.get()
    }

    /// Set the attached handoff's `[router].advisory_estimates` switch — the
    /// rollback lever: `false` restores the pre-E8 `optimal` policy on the
    /// live store at the next pick (PRD §13, "disables advisory policy
    /// consumption"). Returns `false` when no source is attached.
    ///
    /// INERT in E8 — no production caller; driven by the same composition as
    /// [`Self::attach_advisory_estimates`] when its configuration changes.
    pub fn set_advisory_estimates_enabled(&self, enabled: bool) -> bool {
        match self.advisory_estimates.get() {
            Some(handoff) => {
                handoff.enabled.store(enabled, Ordering::Release);
                true
            }
            None => false,
        }
    }

    /// The advisory caps the `optimal` router may consume for `account` at
    /// `now_secs` (D9): `None` whenever the switch is off or nothing is
    /// attached, otherwise [`crate::router::resolve_advisory_caps`] over every
    /// estimate the source holds for the account. Takes no store lock.
    pub(crate) fn advisory_caps(
        &self,
        account: &str,
        now_secs: u64,
    ) -> Option<crate::router::AdvisoryCaps> {
        let handoff = self.advisory_estimates.get()?;
        if !handoff.enabled.load(Ordering::Acquire) {
            return None;
        }
        crate::router::resolve_advisory_caps(&handoff.source.estimates(account, now_secs), now_secs)
    }

    /// Deliver exactly one [`crate::quota_observation::QuotaObservation`] for
    /// one provider reading (SEC-01, D1). Called from
    /// `update_rate_limits_at_inner` BEFORE the omitted-slot carry-forward,
    /// with no store lock held, so an omitted slot reads `Omitted` and never
    /// the retained control value. Without an attached sink nothing is built
    /// and `raw` is dropped here; [`ObservationCapture::AlreadyCaptured`] (a
    /// sibling alias re-storing a reading captured once under its physical
    /// account) builds nothing either; and a reading with NO raw sample builds
    /// nothing — its only production producer is `ratelimit::parse_openai`,
    /// the OpenAI-compatible per-minute token bucket enforcement stores in
    /// the `5h` slot, which is no subscription quota meter and has no
    /// provider-native identity or platform label (a stated E1 loss,
    /// `quota_observation` module docs, "Known limits in E1").
    ///
    /// `sent_utilization` is each slot's utilization as the TRANSPORT sent
    /// it, read before the DEF-604 non-finite scrub: a slot whose only sent
    /// field is a `nan`/`inf` utilization, or a utilization text the parser
    /// could not read at all (`12%`), is a malformed reading
    /// (`SlotEvidence::Reported { utilization: None, .. }`, its text in
    /// `raw`), never an omission — while the store, which cannot hold the
    /// value, still treats it as absent and carries the slot forward.
    ///
    /// Each slot's `provider_status` is read from `raw`
    /// (`RawMeterSamples::provider_status_5h` / `_7d`: the Anthropic status
    /// headers), never from the record's `status_5h` / `status_7d`, which for
    /// every Codex and Kimi transport is enforcement's derived
    /// `allowed` / `exhausted` word, not anything the provider sent. The
    /// reset is the record's normalized one, labelled so
    /// (`SlotEvidence::Reported::normalized_reset`).
    #[allow(clippy::too_many_arguments)]
    fn emit_quota_observation(
        &self,
        name: &str,
        capture: ObservationCapture,
        raw: Option<crate::quota_observation::RawMeterSamples>,
        incoming: &RateLimitInfo,
        sent_utilization: SentSlots,
        sampled_now_ms: Option<u64>,
        request_denominated: bool,
        incoming_5h_absent: bool,
        incoming_7d_absent: bool,
    ) {
        use crate::quota_observation::{
            ObservationUnit, QuotaObservation, SentUtilization, SlotEvidence,
        };
        let ObservationCapture::Emit(physical_account) = capture else {
            return;
        };
        let Some(sink) = self.quota_observations.get() else {
            return;
        };
        // No raw sample, no provider-native meter identity: never captured,
        // so a per-minute API token ratio can never be posted as a five-hour
        // quota reading. Enforcement still stores the record below.
        let Some(raw) = raw else {
            return;
        };
        let five_hour = SlotEvidence::from_window(
            sent_utilization.five_hour,
            incoming.reset_5h,
            raw.provider_status_5h(),
        );
        let seven_day = SlotEvidence::from_window(
            sent_utilization.seven_day,
            incoming.reset_7d,
            raw.provider_status_7d(),
        );
        // The slot shape is read from the INCOMING record (with the sent
        // utilization), so it must agree with the store's own omission flags
        // except where the store scrubbed a sent non-finite utilization or
        // never held an unreadable one; any other disagreement means the
        // capture moved past the carry-forward. (A derived Codex/Kimi status
        // exists only beside a utilization, so reading the provider's status
        // instead moves no slot.)
        debug_assert_eq!(
            five_hour.is_omitted(),
            incoming_5h_absent && matches!(sent_utilization.five_hour, SentUtilization::Absent)
        );
        debug_assert_eq!(
            seven_day.is_omitted(),
            incoming_7d_absent && matches!(sent_utilization.seven_day, SentUtilization::Absent)
        );
        sink.deliver(QuotaObservation::capture(
            name,
            physical_account,
            &self.namespace,
            // The store's one wall sample: `None` stays `None`, never `0` and
            // never the previous record's stamp.
            sampled_now_ms,
            if request_denominated {
                ObservationUnit::Requests
            } else {
                ObservationUnit::Percent
            },
            five_hour,
            seven_day,
            raw,
        ));
    }

    /// Store provider windows that must NOT feed the token-cap calibrator.
    ///
    /// Two producers use this seam:
    ///
    /// - Kimi's `/usages` poller (`provider::kimi_usage`) reports
    ///   `used / limit` in request counts. Feeding that fraction into
    ///   `calibrate_caps_at` would divide completed token volume by a
    ///   request-count delta and manufacture a token capacity with
    ///   incompatible units.
    /// - The Z.ai quota-limit poller (`provider::zai_usage`) reports a
    ///   percentage whose token (or team-plan credit) weighting Z.ai does
    ///   not document, so token-cap calibration from it is unsafe for the
    ///   same reason: the denominator's unit is unknown.
    ///
    /// The ordinary header path continues through [`Self::update_rate_limits`];
    /// only a producer whose windows are not token-denominated may use this
    /// seam.
    pub fn update_request_rate_limits(&self, name: &str, info: RateLimitInfo) {
        self.update_rate_limits_at_inner(
            name,
            info,
            wall_millis_at(SystemTime::now()),
            false,
            ObservationCapture::Emit(None),
        );
    }

    /// Store ONE provider reading for every alias of one physical account
    /// and capture it ONCE (SEC-01, PRD §6 physical-account reference).
    ///
    /// Each alias's record goes through the SAME `update_rate_limits_at_inner`
    /// path [`Self::update_rate_limits`] (`unit = Percent`) or
    /// [`Self::update_request_rate_limits`] (`unit = Requests`) takes, under
    /// one wall sample, in `physical.aliases` order. The first alias's update
    /// emits the observation carrying `physical`; every later alias stores
    /// the same reading WITHOUT a second capture (and without the raw
    /// sample), so one reading of a credential shared by N aliases is one
    /// observation naming all N — never N unlinked copies of one sample.
    ///
    /// Callers: `codex_resources::apply_snapshot` (the `/wham/usage` poll of
    /// one credential group) and `provider::kimi_usage::publish_request_meters`
    /// (a fresh provider-asserted Kimi identity).
    pub fn update_physical_rate_limits(
        &self,
        physical: crate::quota_observation::PhysicalAccountRef,
        info: RateLimitInfo,
        unit: crate::quota_observation::ObservationUnit,
    ) {
        let sampled_now_ms = wall_millis_at(SystemTime::now());
        let calibrate_token_caps = unit == crate::quota_observation::ObservationUnit::Percent;
        let aliases = physical.aliases.clone();
        let mut capture = Some(ObservationCapture::Emit(Some(physical)));
        for alias in &aliases {
            let mut record = info.clone();
            let this = capture
                .take()
                .unwrap_or(ObservationCapture::AlreadyCaptured);
            if matches!(this, ObservationCapture::AlreadyCaptured) {
                record.raw = None;
            }
            self.update_rate_limits_at_inner(
                alias,
                record,
                sampled_now_ms,
                calibrate_token_caps,
                this,
            );
        }
    }

    fn update_rate_limits_at(&self, name: &str, info: RateLimitInfo, sampled_now_ms: Option<u64>) {
        self.update_rate_limits_at_inner(
            name,
            info,
            sampled_now_ms,
            true,
            ObservationCapture::Emit(None),
        );
    }

    fn update_rate_limits_at_inner(
        &self,
        name: &str,
        mut info: RateLimitInfo,
        sampled_now_ms: Option<u64>,
        calibrate_token_caps: bool,
        capture: ObservationCapture,
    ) {
        let sampled_now_ms = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
        // SEC-01 (D1): move the parser's raw sample out FIRST, so the stored,
        // cloned, twinned and engine-ingested record never carries it; it is
        // consumed only by the capture below.
        let raw = info.raw.take();
        // SEC-01 (review fixes, round 5): the parser's unreadable-utilization
        // marks leave with `raw`, so no stored record carries them.
        let unreadable = std::mem::take(&mut info.unreadable_utilization);
        // SEC-01 (D1): each slot's utilization as the transport SENT it, read
        // BEFORE the DEF-604 scrub below, so the capture calls a sent
        // `nan`/`inf` — or a sent text the parser could not read — a
        // malformed reading instead of an omission (its text rides `raw`).
        // Only the capture reads it; the store's own absence flags and
        // carry-forward below stay post-scrub.
        let sent_utilization = SentSlots {
            five_hour: crate::quota_observation::SentUtilization::of(
                info.utilization_5h,
                unreadable.five_hour,
            ),
            seven_day: crate::quota_observation::SentUtilization::of(
                info.utilization_7d,
                unreadable.seven_day,
            ),
        };
        // DEF-604: a non-finite utilization ('nan'/'inf' parse clean through
        // `header_parse::<f64>`) cannot round-trip either substrate —
        // state.json persists it as `null` (so a restart would read it back
        // as absent anyway) and the engine event checksum refuses it. Scrub
        // it to structural absence HERE, the one point upstream of BOTH the
        // legacy twin and the engine write, so the two substrates store
        // identical facts by construction and the in-memory record equals its
        // own durable round-trip. Finite out-of-range values (the production
        // exhaustion envelope is `rejected` with utilization >= 1.0) pass
        // through verbatim, exactly like the parser that surfaced them.
        if info.utilization_5h.is_some_and(|value| !value.is_finite()) {
            info.utilization_5h = None;
        }
        if info.utilization_7d.is_some_and(|value| !value.is_finite()) {
            info.utilization_7d = None;
        }
        let prev = self.inner.lock().rate_limits.get(name).cloned();
        info.updated_ms = sampled_now_ms
            .or_else(|| prev.as_ref().map(|previous| previous.updated_ms))
            .unwrap_or(0);

        // 0.3.2-A D4 — §3.1.13 applied to rate-limit records: a window slot the
        // incoming transport structurally OMITS (no utilization, no reset, no
        // status) is provider omission, not observed-zero. Whole-record insert
        // used to erase the other window's stored meter whenever a
        // single-window transport reported (ChatGPT Pro's weekly-primary /
        // `secondary: null` stream shape). Retain the previous record's fields
        // for the omitted slot with their ORIGINAL freshness stamp; a REPORTED
        // window — even util 0.0 — still replaces. Booster/parallel/overage
        // fields are single-producer transports and keep whole-record
        // semantics; `clear_rate_limits` remains the only eraser.
        let slot_absent = |util: &Option<f64>, reset: &Option<u64>, status: &Option<String>| {
            util.is_none() && reset.is_none() && status.is_none()
        };
        let incoming_5h_absent = slot_absent(&info.utilization_5h, &info.reset_5h, &info.status_5h);
        let incoming_7d_absent = slot_absent(&info.utilization_7d, &info.reset_7d, &info.status_7d);
        // SEC-01 (D1): the ONE capture point, exactly once per provider
        // reading, BEFORE the carry-forward below rewrites an omitted slot
        // with the previous record's values (Q02). `update_request_rate_limits`
        // and `update_physical_rate_limits` reach here too, so they need no
        // second call; a sibling alias of a reading already captured under its
        // physical account arrives `AlreadyCaptured` and builds nothing.
        self.emit_quota_observation(
            name,
            capture,
            raw,
            &info,
            sent_utilization,
            sampled_now_ms,
            !calibrate_token_caps,
            incoming_5h_absent,
            incoming_7d_absent,
        );
        if !incoming_5h_absent {
            info.window_5h_updated_ms = Some(info.updated_ms);
        }
        if !incoming_7d_absent {
            info.window_7d_updated_ms = Some(info.updated_ms);
        }
        if let Some(previous) = prev.as_ref() {
            if incoming_5h_absent
                && !slot_absent(
                    &previous.utilization_5h,
                    &previous.reset_5h,
                    &previous.status_5h,
                )
            {
                info.utilization_5h = previous.utilization_5h;
                info.reset_5h = previous.reset_5h;
                info.status_5h.clone_from(&previous.status_5h);
                info.window_5h_updated_ms =
                    previous.window_5h_updated_ms.or(Some(previous.updated_ms));
                info.window_secs_5h = previous.window_secs_5h;
                info.window_label_5h.clone_from(&previous.window_label_5h);
            }
            if incoming_7d_absent
                && !slot_absent(
                    &previous.utilization_7d,
                    &previous.reset_7d,
                    &previous.status_7d,
                )
            {
                info.utilization_7d = previous.utilization_7d;
                info.reset_7d = previous.reset_7d;
                info.status_7d.clone_from(&previous.status_7d);
                info.window_7d_updated_ms =
                    previous.window_7d_updated_ms.or(Some(previous.updated_ms));
                info.window_secs_7d = previous.window_secs_7d;
                info.window_label_7d.clone_from(&previous.window_label_7d);
            }
        }

        info.preserve_codex_authority_from(prev.as_ref(), sampled_now_ms);

        // Warn the first time utilization crosses 90% for each window.
        let prev_5h = prev.as_ref().and_then(|p| p.utilization_5h).unwrap_or(0.0);
        let prev_7d = prev.as_ref().and_then(|p| p.utilization_7d).unwrap_or(0.0);
        if let Some(u) = info.utilization_5h {
            if u >= 0.9 && prev_5h < 0.9 {
                warn!(account = %name, utilization = %format!("{:.0}%", u * 100.0),
                    "5h rate limit above 90% — approaching quota");
            }
        }
        if let Some(u) = info.utilization_7d {
            if u >= 0.9 && prev_7d < 0.9 {
                warn!(account = %name, utilization = %format!("{:.0}%", u * 100.0),
                    "7d rate limit above 90% — approaching quota");
            }
        }
        // DEF-572 step 1: edge-triggered bench/unbench announcements per
        // window, mirroring the 90% warns above. Without these, a provider-
        // exhausted account logs only auth freshness and looks healthy-but-
        // starved — the observability gap that manufactured the false
        // "10 healthy idle accounts" diagnosis on 2026-08-15.
        let edges =
            exhaustion_transitions(prev.as_ref(), &info, sampled_now_ms.map(|ms| ms / 1_000));
        for edge in &edges {
            match edge {
                ExhaustionEdge::Benched { window, reset_secs } => warn!(
                    account = %name,
                    window,
                    reset_epoch_secs = reset_secs,
                    "account benched: provider window exhausted until reset"
                ),
                ExhaustionEdge::Unbenched { window } => tracing::info!(
                    account = %name,
                    window,
                    "account unbenched: provider window reset"
                ),
            }
        }

        // 0.3.4-B2e (SM1e): with an engine attached, the observation is
        // written through the engine synchronously — event apply + fold +
        // committed readback — and BOTH maps (the legacy twin and the engine
        // read projection) update under the engine-store lock, so the two
        // substrates always apply updates in the same order. On any engine
        // failure the host latches faulted, reads fall back to the legacy
        // fold, and the legacy insert below still happens.
        #[cfg(feature = "sqlite")]
        let stored_via_engine = self.engine_ingest_observation(
            name,
            &info,
            !incoming_5h_absent,
            !incoming_7d_absent,
            &edges,
            sampled_now_ms,
        );
        #[cfg(not(feature = "sqlite"))]
        let stored_via_engine = false;
        if let Some(limit) = crate::provider::anthropic_usage::FableLimit::from_response(&info) {
            self.keep_newer_fable_limit(name, limit);
        }
        if !stored_via_engine {
            let mut data = self.inner.lock();
            data.rate_limits.insert(name.to_owned(), info);
        }
        // Fresh utilization HEADERS are the calibration signal for the
        // per-account TOKEN-window cap estimate. Exact request-count provider
        // windows deliberately bypass this unit-sensitive step.
        if calibrate_token_caps {
            self.calibrate_caps_at(name, sampled_now_ms);
        }
        self.persist();
    }

    /// Store a Fable limit reading unless a newer one is already held.
    pub fn record_fable_limit(
        &self,
        name: &str,
        limit: crate::provider::anthropic_usage::FableLimit,
    ) {
        if self.keep_newer_fable_limit(name, limit) {
            self.persist();
        }
    }

    /// Drop the stored Fable limit when the lane has no subscription bearer.
    pub fn clear_fable_limit(&self, name: &str) {
        let cleared = self
            .inner
            .lock()
            .accounts
            .get_mut(name)
            .is_some_and(|account| account.fable_limit.take().is_some());
        if cleared {
            self.persist();
        }
    }

    fn keep_newer_fable_limit(
        &self,
        name: &str,
        limit: crate::provider::anthropic_usage::FableLimit,
    ) -> bool {
        if limit.observed_ms == u64::MAX {
            return false;
        }
        let mut data = self.inner.lock();
        let account = data.accounts.entry(name.to_owned()).or_default();
        if account
            .fable_limit
            .as_ref()
            .is_some_and(|current| current.observed_ms > limit.observed_ms)
        {
            return false;
        }
        account.fable_limit = Some(limit);
        true
    }

    /// BEY-7182: fold one `/api/oauth/usage` sample and its poll outcome
    /// into the account's usage record. Each reading keeps whichever of the
    /// held and incoming readings is newer, so a late sample never overwrites
    /// a newer one.
    pub fn record_account_usage(
        &self,
        name: &str,
        sample: crate::provider::anthropic_usage::UsageSample,
        poll: crate::provider::anthropic_usage::UsagePoll,
    ) {
        {
            let mut data = self.inner.lock();
            let usage = data
                .accounts
                .entry(name.to_owned())
                .or_default()
                .account_usage
                .get_or_insert_with(Default::default);
            usage.fold_sample(sample);
            usage.note_poll(poll);
        }
        self.persist();
    }

    /// BEY-7182: record a usage poll that produced no reading (failure,
    /// rotation, expiring bearer or unreadable body). The readings are left
    /// untouched, so they age into `stale` rather than being replaced.
    pub fn note_usage_poll(&self, name: &str, poll: crate::provider::anthropic_usage::UsagePoll) {
        let changed = {
            let mut data = self.inner.lock();
            data.accounts
                .entry(name.to_owned())
                .or_default()
                .account_usage
                .get_or_insert_with(Default::default)
                .note_poll(poll)
        };
        if changed {
            self.persist();
        }
    }

    /// Drop the usage record when the lane has no subscription bearer.
    pub fn clear_account_usage(&self, name: &str) {
        let cleared = self
            .inner
            .lock()
            .accounts
            .get_mut(name)
            .is_some_and(|account| account.account_usage.take().is_some());
        if cleared {
            self.persist();
        }
    }

    /// Test-only read twin: production reads `account_usage` from the
    /// `account_states()` snapshot in `status_body`.
    #[cfg(test)]
    pub fn account_usage(
        &self,
        name: &str,
    ) -> Option<crate::provider::anthropic_usage::AccountUsage> {
        self.inner
            .lock()
            .accounts
            .get(name)
            .and_then(|account| account.account_usage.clone())
    }

    /// Test-only read twin: production reads `fable_limit` from the
    /// `account_states()` snapshot in `status_body`.
    #[cfg(test)]
    pub fn fable_limit(&self, name: &str) -> Option<crate::provider::anthropic_usage::FableLimit> {
        self.inner
            .lock()
            .accounts
            .get(name)
            .and_then(|account| account.fable_limit.clone())
    }

    /// BEY-6913: store observed Claude plan evidence unless a newer
    /// observation is already held. Returns whether the evidence was stored.
    pub fn record_claude_plan_observed(
        &self,
        name: &str,
        observation: crate::provider::claude_plan::ClaudePlanObservation,
    ) -> bool {
        let stored = {
            let mut data = self.inner.lock();
            let account = data.accounts.entry(name.to_owned()).or_default();
            keep_newer_plan_observation(account, observation)
        };
        if stored {
            self.persist();
        }
        stored
    }

    /// BEY-6913: fold one Anthropic OAuth profile read (plan and
    /// `rate_limit_tier`) into the account's observed evidence under one lock,
    /// so the prior record and the newer-observation check are read together.
    /// The profile's tier replaces a stored one; a profile that omits the tier
    /// for the same subscription leaves a tiered prior record untouched rather
    /// than restamping it (see `ClaudePlanObservation::from_oauth_profile`). A
    /// profile without a plan, an invalid clock, or a malformed plan token also
    /// leaves the evidence untouched. Returns whether the evidence was stored.
    pub(crate) fn record_claude_profile_plan_at(
        &self,
        name: &str,
        plan: Option<&str>,
        rate_limit_tier: Option<&str>,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        self.record_claude_provider_plan_at(
            name,
            crate::provider::claude_plan::PlanObservationSource::OauthProfile,
            plan,
            rate_limit_tier,
            sampled_now_ms,
        )
    }

    /// BEY-7182: fold one `/api/claude_cli/bootstrap` read
    /// (`oauth_account.organization_type` and `organization_rate_limit_tier`)
    /// into the account's observed evidence under the distinct `bootstrap`
    /// source, with the profile fold's carry, clock and malformed rules.
    pub(crate) fn record_claude_bootstrap_plan_at(
        &self,
        name: &str,
        organization_type: Option<&str>,
        organization_rate_limit_tier: Option<&str>,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        self.record_claude_provider_plan_at(
            name,
            crate::provider::claude_plan::PlanObservationSource::Bootstrap,
            organization_type,
            organization_rate_limit_tier,
            sampled_now_ms,
        )
    }

    fn record_claude_provider_plan_at(
        &self,
        name: &str,
        source: crate::provider::claude_plan::PlanObservationSource,
        plan: Option<&str>,
        rate_limit_tier: Option<&str>,
        sampled_now_ms: Option<u64>,
    ) -> bool {
        use crate::provider::claude_plan::{ClaudePlanObservation, PlanObservationSource};

        let (Some(plan), Some(observed_at_ms)) = (plan, sampled_now_ms) else {
            return false;
        };
        let stored = {
            let mut data = self.inner.lock();
            let prior = data
                .accounts
                .get(name)
                .and_then(|account| account.plan_observed.as_ref());
            let observation = match source {
                PlanObservationSource::Bootstrap => ClaudePlanObservation::from_bootstrap(
                    plan,
                    rate_limit_tier,
                    prior,
                    observed_at_ms,
                ),
                _ => ClaudePlanObservation::from_oauth_profile(
                    plan,
                    rate_limit_tier,
                    prior,
                    observed_at_ms,
                ),
            };
            match observation {
                Some(observation) => keep_newer_plan_observation(
                    data.accounts.entry(name.to_owned()).or_default(),
                    observation,
                ),
                None => false,
            }
        };
        if stored {
            self.persist();
        }
        stored
    }

    /// Test-only read twin: production reads `plan_observed` from the
    /// `account_states()` snapshot in `status_body`.
    #[cfg(test)]
    pub fn plan_observed(
        &self,
        name: &str,
    ) -> Option<crate::provider::claude_plan::ClaudePlanObservation> {
        self.inner
            .lock()
            .accounts
            .get(name)
            .and_then(|account| account.plan_observed.clone())
    }

    pub fn rate_limit_snapshot(&self) -> HashMap<String, RateLimitInfo> {
        self.inner.lock().rate_limits.clone()
    }

    /// Judge ONE account's resident rate-limit record under the store lock
    /// without cloning the table (O(1), no I/O). Lanes 2.0 INT-05 uses it
    /// per attempt to decide whether a subscription attempt could bill money.
    pub fn with_rate_limit_info<T>(
        &self,
        name: &str,
        judge: impl FnOnce(Option<&RateLimitInfo>) -> T,
    ) -> T {
        let data = self.inner.lock();
        judge(data.rate_limits.get(name))
    }

    /// Remove provider-window authority that no longer applies to an account.
    ///
    /// Kimi's managed `/usages` contract is OAuth-only. If an operator replaces
    /// an OAuth attachment with a static key, retaining the old request windows
    /// or `parallel.limit` would turn historical OAuth evidence into current
    /// static-key authority. The transition owner calls this before the account
    /// can be served with the new credential shape.
    pub fn clear_rate_limits(&self, name: &str) -> bool {
        // 0.3.4-B2e: with an engine attached, the clear is a durable
        // account-removal event, so the masked key survives restarts (the
        // warm-load reconciliation would otherwise resurrect the cleared
        // windows from the engine store).
        #[cfg(feature = "sqlite")]
        if let Some(engine) = self.engine_if_active() {
            let label = engine.label_for(name, &self.namespace);
            // BEY-7031 (design §4.3, §12 R1): this removal's own enqueue
            // number, taken BEFORE the ingest. A clear of the same key that
            // writes its tombstone while this one is in flight (it found the
            // engine latched) takes a higher number, so the compare-and-clear
            // in `finish` leaves that later tombstone standing.
            let enqueue_no = next_enqueue_no();
            let mut removed = false;
            let mut retired_tombstone = false;
            let outcome = engine.ingest_removal(
                &label,
                name,
                wall_millis_at(SystemTime::now()).unwrap_or(0),
                |refreshed| {
                    let mut data = self.inner.lock();
                    removed = data.rate_limits.remove(name).is_some();
                    // BEY-7031: the removal is committed, so it retires a
                    // tombstone it covers (numbered at or before its own) by
                    // compare-and-clear; a later clear's tombstone stands.
                    retired_tombstone =
                        Self::clear_tombstone_if_locked(&mut data, name, enqueue_no);
                    Self::apply_refreshed_facts(&mut data, refreshed);
                },
            );
            match outcome {
                Ok(()) => {
                    if removed || retired_tombstone {
                        self.persist();
                    }
                    return removed;
                }
                // `finish` runs only after every engine step succeeded, so on
                // `Err` the observed layer is untouched and the branch below
                // performs the removal (and tombstones it).
                Err(error) => engine.latch_fault("rate-limit clear ingest", &error),
            }
        }
        // The durable removal did not commit synchronously: no engine is
        // attached, the engine is fault-latched, or the ingest just failed.
        // BEY-7031 (design §4.3, §11 "2 partial"): the observed-layer removal
        // and its persisted tombstone happen in ONE `inner` critical section,
        // so no restart can see the removal without the tombstone; the next
        // attach replays it as a durable removal before Phase A.
        let (removed, tombstoned) = {
            let mut data = self.inner.lock();
            let removed = data.rate_limits.remove(name).is_some();
            #[cfg(feature = "sqlite")]
            let tombstoned = {
                let cleared_ms = wall_millis_at(SystemTime::now()).unwrap_or(0);
                Self::write_tombstone_locked(&mut data, name, cleared_ms);
                true
            };
            // Without the `sqlite` feature there is no durable layer to owe.
            #[cfg(not(feature = "sqlite"))]
            let tombstoned = false;
            (removed, tombstoned)
        };
        if removed || tombstoned {
            self.persist();
        }
        removed
    }

    /// Write (or overwrite) the removal tombstone for `name` inside an
    /// `inner` critical section the caller already holds, returning its
    /// process-wide `enqueue_no`. The building block for callers that must
    /// make the tombstone atomic with the observed-layer removal (and, in
    /// mailbox mode, with the enqueue of the removal command). Its only
    /// production caller is the `sqlite`-gated half of `clear_rate_limits`.
    #[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
    fn write_tombstone_locked(data: &mut StateData, name: &str, cleared_ms: u64) -> u64 {
        let enqueue_no = next_enqueue_no();
        data.rate_limit_tombstones.insert(
            name.to_owned(),
            RateLimitTombstone {
                cleared_ms,
                enqueue_no,
            },
        );
        enqueue_no
    }

    /// Compare-and-clear (design §12 R1) inside a held `inner` section: drop
    /// the tombstone for `name` only when its `enqueue_no` is at most
    /// `enqueue_no_le`, the committed removal's own number. A later clear's
    /// tombstone (higher `enqueue_no`) keeps standing. Called by the inline
    /// commit in `clear_rate_limits`.
    fn clear_tombstone_if_locked(data: &mut StateData, name: &str, enqueue_no_le: u64) -> bool {
        let covered = data
            .rate_limit_tombstones
            .get(name)
            .is_some_and(|tombstone| tombstone.enqueue_no <= enqueue_no_le);
        if covered {
            data.rate_limit_tombstones.remove(name);
        }
        covered
    }

    /// Clear the tombstone for `name` once a durable removal numbered
    /// `enqueue_no_le` has committed: compare-and-clear on `enqueue_no`, so a
    /// tombstone written by a LATER clear of the same key keeps standing
    /// (design §12 R1). Returns whether a tombstone was cleared. Both numbers
    /// must come from this process.
    pub fn tombstone_clear_if(&self, name: &str, enqueue_no_le: u64) -> bool {
        let cleared = {
            let mut data = self.inner.lock();
            Self::clear_tombstone_if_locked(&mut data, name, enqueue_no_le)
        };
        if cleared {
            self.persist();
        }
        cleared
    }

    /// The standing removal tombstones, keyed by account (a copy).
    pub fn rate_limit_tombstones(&self) -> HashMap<String, RateLimitTombstone> {
        self.inner.lock().rate_limit_tombstones.clone()
    }

    // -----------------------------------------------------------------------
    // Durable definitive-failure evidence + canonical PlanHealth
    // -----------------------------------------------------------------------

    /// Record one definitive terminal failure using a store-owned wall sample.
    /// Invalid wall authority leaves prior evidence untouched rather than
    /// minting the compatibility `u64::MAX` sentinel as a durable timestamp.
    pub fn record_account_failure(&self, name: &str, class: &str) -> Option<AccountFailureTrack> {
        wall_millis_at(SystemTime::now())
            .and_then(|now_ms| self.record_account_failure_at(name, class, now_ms))
    }

    /// Deterministic form of [`Self::record_account_failure`] for terminal
    /// producers that already own an authoritative timestamp and for tests.
    pub fn record_account_failure_at(
        &self,
        name: &str,
        class: &str,
        now_ms: u64,
    ) -> Option<AccountFailureTrack> {
        if now_ms == u64::MAX {
            return None;
        }
        let track = {
            let mut data = self.inner.lock();
            let track = data.account_failures.entry(name.to_owned()).or_default();
            track.record(class, now_ms);
            track.clone()
        };
        self.persist();
        Some(track)
    }

    /// Clear a hard-failure run only after a real successful response reaches
    /// clean EOF. Returns whether durable evidence actually changed.
    pub fn reset_account_failure(&self, name: &str) -> bool {
        let changed = {
            let mut data = self.inner.lock();
            data.accounts
                .entry(name.to_owned())
                .or_default()
                .last_inference_success_ms = now_ms_pub();
            let account = data.accounts.entry(name.to_owned()).or_default();
            let health_changed = account.health_check_failed;
            account.health_check_failed = false;
            account.health_check_failures = 0;
            data.account_failures.remove(name).is_some() || health_changed
        };
        if changed {
            self.persist();
        }
        changed
    }

    pub fn account_failure_snapshot(&self) -> HashMap<String, AccountFailureTrack> {
        self.inner.lock().account_failures.clone()
    }

    /// Derive the single canonical verdict for one account from one consistent
    /// state snapshot.
    pub fn plan_health_at(&self, name: &str, now_ms: u64) -> PlanHealth {
        let now_secs = now_ms / 1000;
        let refusal = {
            let store = self.account_refusals.lock();
            let (ar, af) = store.window_at(name, crate::plan_health::FLAG_WINDOW_SECS, now_secs);
            let (fr, ff) = store.fleet_window_at(crate::plan_health::FLAG_WINDOW_SECS, now_secs);
            Some((ar, af, fr, ff))
        };
        let data = self.inner.lock();
        derive_plan_health_from_data(&data, name, refusal, now_ms)
    }

    pub fn plan_health(&self, name: &str) -> PlanHealth {
        self.plan_health_at(name, now_ms_pub())
    }

    /// Derive every account for status/monitor consumers under one lock. The
    /// union includes accounts known only through window or failure evidence;
    /// configured accounts with no state are derived individually by their
    /// caller and correctly become `Unknown`.
    pub fn plan_health_snapshot_at(&self, now_ms: u64) -> HashMap<String, PlanHealth> {
        let now_secs = now_ms / 1000;
        let store = self.account_refusals.lock();
        let (fleet_reqs, fleet_refusals) =
            store.fleet_window_at(crate::plan_health::FLAG_WINDOW_SECS, now_secs);
        let data = self.inner.lock();
        let names: HashSet<&str> = data
            .accounts
            .keys()
            .chain(data.rate_limits.keys())
            .chain(data.account_failures.keys())
            .map(String::as_str)
            .collect();
        names
            .into_iter()
            .map(|name| {
                let (ar, af) =
                    store.window_at(name, crate::plan_health::FLAG_WINDOW_SECS, now_secs);
                (
                    name.to_owned(),
                    derive_plan_health_from_data(
                        &data,
                        name,
                        Some((ar, af, fleet_reqs, fleet_refusals)),
                        now_ms,
                    ),
                )
            })
            .collect()
    }

    /// Atomically remember a PlanHealth discriminant and report whether it
    /// changed. Payload countdowns do not retrigger: `wire_state()` deliberately
    /// excludes them. All scoped stores share this map.
    pub fn note_plan_health_transition(&self, name: &str, verdict: &PlanHealth) -> bool {
        let next = verdict.wire_state();
        let mut transitions = self.plan_health_transitions.lock();
        match transitions.get(name) {
            Some(previous) if previous == next => false,
            _ => {
                transitions.insert(name.to_owned(), next.to_owned());
                true
            }
        }
    }

    /// Replace the bounded current provider snapshot without disturbing the
    /// durable redemption receipt or the observed-consumption counter.
    pub fn update_codex_resource_snapshot(
        &self,
        physical_key: &str,
        snapshot: CodexResourceSnapshot,
    ) {
        {
            let mut data = self.inner.lock();
            data.codex_resources
                .entry(physical_key.to_owned())
                .or_default()
                .snapshot = Some(snapshot);
        }
        self.persist();
    }

    pub fn codex_resource_snapshot(&self) -> HashMap<String, CodexResourceState> {
        self.inner.lock().codex_resources.clone()
    }

    /// DEF-588: store the typed Kimi identity evidence the `/usages` poll
    /// loop classified for `account` through the landed `account_identity`
    /// contract. Additive and ephemeral — never persisted, never read to
    /// route; `/status` renders it (DEF-589).
    pub fn set_kimi_identity_evidence(
        &self,
        account: &str,
        evidence: crate::account_identity::IdentityEvidence,
    ) {
        self.inner
            .lock()
            .kimi_identity
            .insert(account.to_owned(), evidence);
    }

    /// The stored typed Kimi identity evidence, if the poller has classified
    /// one this process. `None` means unproven — callers must render the
    /// typed unknown state, never a healthy or zero default.
    pub fn kimi_identity_evidence(
        &self,
        account: &str,
    ) -> Option<crate::account_identity::IdentityEvidence> {
        self.inner.lock().kimi_identity.get(account).cloned()
    }

    /// Persist a new reset intent before returning it to the provider worker,
    /// or resume the existing pending intent with its original key. A terminal
    /// receipt for the same provider observation suppresses duplicate attempts.
    pub fn begin_or_resume_codex_redemption(
        &self,
        physical_key: &str,
        triggering_snapshot_ms: u64,
        credit_id: Option<String>,
    ) -> Result<Option<CodexRedemptionReceipt>> {
        let started_at_ms = wall_millis_at(SystemTime::now())
            .ok_or_else(|| anyhow::anyhow!("invalid wall clock for Codex redemption intent"))?;
        let (receipt, previous) = {
            let mut data = self.inner.lock();
            let state = data
                .codex_resources
                .entry(physical_key.to_owned())
                .or_default();
            if let Some(existing) = state.redemption.as_ref() {
                if existing.outcome == CodexRedemptionOutcome::Pending {
                    return Ok(Some(existing.clone()));
                }
                if existing.triggering_snapshot_ms == triggering_snapshot_ms {
                    return Ok(None);
                }
            }
            let previous = state.redemption.clone();
            let receipt = CodexRedemptionReceipt {
                idempotency_key: uuid::Uuid::new_v4().to_string(),
                credit_id,
                triggering_snapshot_ms,
                outcome: CodexRedemptionOutcome::Pending,
                started_at_ms,
                completed_at_ms: None,
                reconciled_at_ms: None,
                last_error_code: None,
            };
            state.redemption = Some(receipt.clone());
            (receipt, previous)
        };

        // This synchronous durability boundary is load-bearing: no POST may
        // escape before the UUID and optional provider credit id survive a
        // process crash.
        if let Err(error) = self.flush_sync_checked() {
            let mut data = self.inner.lock();
            if data
                .codex_resources
                .get(physical_key)
                .and_then(|state| state.redemption.as_ref())
                .is_some_and(|current| current.idempotency_key == receipt.idempotency_key)
            {
                data.codex_resources
                    .entry(physical_key.to_owned())
                    .or_default()
                    .redemption = previous;
            }
            return Err(error);
        }
        Ok(Some(receipt))
    }

    /// Record a provider terminal. Unknown/transport outcomes deliberately do
    /// not call this, leaving the intent pending for same-key restart retry.
    pub fn complete_codex_redemption(&self, physical_key: &str, outcome: CodexRedemptionOutcome) {
        let completed_at_ms = wall_millis_at(SystemTime::now());
        {
            let mut data = self.inner.lock();
            let Some(state) = data.codex_resources.get_mut(physical_key) else {
                return;
            };
            let Some(receipt) = state.redemption.as_mut() else {
                return;
            };
            if receipt.outcome != CodexRedemptionOutcome::Pending {
                return;
            }
            receipt.outcome = outcome;
            receipt.completed_at_ms = completed_at_ms;
            receipt.last_error_code = None;
            if outcome.is_success() {
                state.resets_consumed_total = state.resets_consumed_total.saturating_add(1);
            }
        }
        self.persist();
    }

    pub fn note_codex_redemption_error(&self, physical_key: &str, code: &str) {
        {
            let mut data = self.inner.lock();
            if let Some(receipt) = data
                .codex_resources
                .get_mut(physical_key)
                .and_then(|state| state.redemption.as_mut())
            {
                receipt.last_error_code = Some(code.to_owned());
            }
        }
        self.persist();
    }

    /// Mark an invalid provider token and hard-block every attachment alias of
    /// the same physical credential. Last-known balances are replaced with
    /// explicit unknowns so stale credit inventory is never counted as zero.
    pub fn mark_codex_reauth_required(
        &self,
        physical_key: &str,
        aliases: &[String],
        provider_error_code: &str,
    ) {
        let Some(observed_at_ms) = wall_millis_at(SystemTime::now()) else {
            warn!("invalid wall clock: refusing to manufacture Codex reauth evidence");
            return;
        };
        {
            let mut data = self.inner.lock();
            let resource = data
                .codex_resources
                .entry(physical_key.to_owned())
                .or_default();
            resource.snapshot = Some(CodexResourceSnapshot {
                plan_type: None,
                primary: None,
                secondary: None,
                paid_credits: None,
                reset_credits_available: None,
                reset_credits: Vec::new(),
                provider_limit_reached: false,
                observed_at_ms,
                auth_freshness: CodexAuthFreshness::ReauthRequired,
                last_error_code: Some(provider_error_code.to_owned()),
            });
            for alias in aliases {
                let account = data.accounts.entry(alias.clone()).or_default();
                // Preserve a pre-existing operator or unrelated provider block.
                // Only a previously routable alias is owned by this lifecycle
                // and may therefore be re-enabled by a later valid inventory.
                if !account.disabled && !account.auth_failed {
                    account.auth_failed = true;
                    account.disabled = true;
                    account.provider_error_code = Some(provider_error_code.to_owned());
                }
            }
        }
        self.persist();
    }

    /// Clear only the auth block this lifecycle created. A generic successful
    /// inventory must never re-enable an operator-disabled account or erase an
    /// unrelated provider denial.
    pub fn clear_codex_reauth_required(&self, alias: &str) {
        let mut changed = false;
        {
            let mut data = self.inner.lock();
            if let Some(account) = data.accounts.get_mut(alias) {
                if account.provider_error_code.as_deref() == Some("token_invalidated") {
                    if account.auth_failed {
                        account.auth_failed = false;
                        account.disabled = false;
                        account.quarantine_until_ms = 0;
                    }
                    account.provider_error_code = None;
                    changed = true;
                }
            }
        }
        if changed {
            self.persist();
        }
    }

    /// Complete the local half of a successful reset only after the fresh
    /// provider snapshot says the window is no longer exhausted. This removes
    /// the stale account-wide 429 cooldown that otherwise keeps a reset account
    /// benched until restart, while leaving model-family cooldowns independent.
    pub fn mark_codex_redemption_reconciled(&self, physical_key: &str, aliases: &[String]) -> bool {
        let Some(reconciled_at_ms) = wall_millis_at(SystemTime::now()) else {
            warn!("invalid wall clock: refusing to manufacture Codex reconciliation evidence");
            return false;
        };
        {
            let mut data = self.inner.lock();
            let should_reconcile = data
                .codex_resources
                .get(physical_key)
                .and_then(|state| state.redemption.as_ref())
                .is_some_and(|receipt| {
                    receipt.outcome.is_success() && receipt.reconciled_at_ms.is_none()
                });
            if !should_reconcile {
                return false;
            }
            for alias in aliases {
                let account = data.accounts.entry(alias.clone()).or_default();
                account.cooldown_until_ms = 0;
            }
            if let Some(receipt) = data
                .codex_resources
                .get_mut(physical_key)
                .and_then(|state| state.redemption.as_mut())
            {
                receipt.reconciled_at_ms = Some(reconciled_at_ms);
            }
        }
        self.persist();
        true
    }

    // -----------------------------------------------------------------------
    // Window-cap calibration
    // -----------------------------------------------------------------------

    /// Sample bounds for a cap estimate: anything outside is header noise or
    /// a division artifact from a near-zero utilization.
    const CAP_SAMPLE_MIN: f64 = 10_000.0;
    const CAP_SAMPLE_MAX: f64 = 1e10;
    /// Request-cap sample bounds: a 5h window carrying fewer than 10 or more
    /// than a million requests is a mis-aligned reading, not a signal.
    const REQ_CAP_SAMPLE_MIN: f64 = 10.0;
    const REQ_CAP_SAMPLE_MAX: f64 = 1e6;
    /// EWMA smoothing: new = 0.7 * old + 0.3 * sample.
    const CAP_EWMA_KEEP: f64 = 0.7;
    /// Minimum interval between accepted EWMA samples per account. Headers
    /// arrive on every response and ~10 samples converge the EWMA fully, so
    /// without a floor a short burst would snap the estimate to a single
    /// instantaneous (possibly biased) reading.
    const CAP_SAMPLE_INTERVAL_MS: u64 = 60_000;

    /// Recalibrate the per-account window-cap estimate from the freshest
    /// rate-limit headers plus throttle's own token counters:
    ///
    /// ```text
    /// effective_window_cap ≈ tokens_since_anchor / utilization_gained_since_anchor   (Δutil >= 5%)
    /// ```
    ///
    /// Both windows use local token counters (`CapEstimate.tokens_5h` /
    /// `tokens_7d`) that are re-anchored (zeroed, recording the utilization at
    /// the anchor) whenever the upstream `reset_5h` / `reset_7d` changes, so
    /// the numerator covers the same span as the utilization delta it is
    /// divided by — a mid-window daemon start never skews the estimate low.
    /// Samples require the reset
    /// header (no anchoring ⇒ no way to align the windows), are throttled to
    /// one per minute per account, and out-of-range samples are rejected
    /// outright rather than clamped into the EWMA.
    /// Test-only wall-clock twin: production calibration runs inside
    /// `record_usage_at` via `calibrate_caps_at` with the caller's sampled
    /// timestamp (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn calibrate_caps(&self, account: &str) {
        self.calibrate_caps_at(account, wall_millis_at(SystemTime::now()));
    }

    fn calibrate_caps_at(&self, account: &str, sampled_now_ms: Option<u64>) {
        let sampled_now_ms = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
        let mut changed = false;
        {
            let mut data = self.inner.lock();
            let Some(rl) = data.rate_limits.get(account).cloned() else {
                return;
            };
            let est = data.cap_estimates.entry(account.to_owned()).or_default();

            // Roll the local token counters whenever the upstream window
            // resets. This must run before sampling: right after a roll the
            // counter is zeroed, so a stale local count is never divided by
            // fresh upstream utilization (e.g. first request after an
            // overnight idle).
            if let Some(reset_5h) = rl.reset_5h {
                if reset_5h != est.anchor_reset_5h {
                    est.anchor_reset_5h = reset_5h;
                    est.tokens_5h = 0;
                    est.requests_5h = 0;
                    est.util_5h_at_anchor = rl.utilization_5h.unwrap_or(0.0);
                    changed = true;
                }
            }
            if let Some(reset_7d) = rl.reset_7d {
                if reset_7d != est.anchor_reset_7d {
                    est.anchor_reset_7d = reset_7d;
                    est.tokens_7d = 0;
                    est.util_7d_at_anchor = rl.utilization_7d.unwrap_or(0.0);
                    changed = true;
                }
            }

            if let Some(now_ms) = sampled_now_ms.filter(|now_ms| {
                *now_ms
                    >= est
                        .last_sample_ms
                        .saturating_add(Self::CAP_SAMPLE_INTERVAL_MS)
            }) {
                let mut sampled = false;

                // 5h: only when anchored to the upstream reset. Both samples
                // divide by the utilization GAINED since the anchor (the
                // counters' own span), so a mid-window start never skews low.
                if let (Some(util_5h), Some(_)) = (rl.utilization_5h, rl.reset_5h) {
                    let util_gained = util_5h - est.util_5h_at_anchor;
                    if util_gained >= 0.05 && est.tokens_5h > 0 {
                        let sample = est.tokens_5h as f64 / util_gained;
                        if (Self::CAP_SAMPLE_MIN..=Self::CAP_SAMPLE_MAX).contains(&sample) {
                            est.cap_5h = if est.cap_5h == 0.0 {
                                sample
                            } else {
                                Self::CAP_EWMA_KEEP * est.cap_5h
                                    + (1.0 - Self::CAP_EWMA_KEEP) * sample
                            };
                            sampled = true;
                        }
                    }
                    // Request-count cap for the same window: the estimated
                    // requests one full 5h window can carry. Feeds the
                    // sustainable-rate governor sizing.
                    if util_gained >= 0.05 && est.requests_5h > 0 {
                        let sample = est.requests_5h as f64 / util_gained;
                        if (Self::REQ_CAP_SAMPLE_MIN..=Self::REQ_CAP_SAMPLE_MAX).contains(&sample) {
                            est.req_cap_5h = if est.req_cap_5h == 0.0 {
                                sample
                            } else {
                                Self::CAP_EWMA_KEEP * est.req_cap_5h
                                    + (1.0 - Self::CAP_EWMA_KEEP) * sample
                            };
                            sampled = true;
                        }
                    }
                }

                // 7d: only when anchored to the upstream reset; same
                // gained-since-anchor denominator as the 5h samples.
                if let (Some(util_7d), Some(_)) = (rl.utilization_7d, rl.reset_7d) {
                    let util_gained = util_7d - est.util_7d_at_anchor;
                    if util_gained >= 0.05 && est.tokens_7d > 0 {
                        let sample = est.tokens_7d as f64 / util_gained;
                        if (Self::CAP_SAMPLE_MIN..=Self::CAP_SAMPLE_MAX).contains(&sample) {
                            est.cap_7d = if est.cap_7d == 0.0 {
                                sample
                            } else {
                                Self::CAP_EWMA_KEEP * est.cap_7d
                                    + (1.0 - Self::CAP_EWMA_KEEP) * sample
                            };
                            sampled = true;
                        }
                    }
                }

                if sampled {
                    est.last_sample_ms = now_ms;
                    est.updated_ms = now_ms;
                    changed = true;
                }
            }
        }
        if changed {
            self.persist();
        }
    }

    /// Test hook: clear the per-account sample throttle so back-to-back
    /// `update_rate_limits` calls in tests each produce a sample.
    #[cfg(test)]
    pub(crate) fn reset_cap_sample_throttle(&self, account: &str) {
        if let Some(est) = self.inner.lock().cap_estimates.get_mut(account) {
            est.last_sample_ms = 0;
        }
    }

    /// Test hook: force a calibrated window-cap estimate without driving the
    /// full header + token-counter calibration flow.
    #[cfg(test)]
    pub(crate) fn set_cap_estimate_for_test(&self, account: &str, cap_5h: f64, cap_7d: f64) {
        let mut data = self.inner.lock();
        let est = data.cap_estimates.entry(account.to_owned()).or_default();
        est.cap_5h = cap_5h;
        est.cap_7d = cap_7d;
    }

    /// Snapshot of all cap estimates for the status endpoint.
    pub fn cap_estimates_snapshot(&self) -> HashMap<String, CapEstimate> {
        self.inner.lock().cap_estimates.clone()
    }

    /// Pool-sustainable request rate for the 5h windows, in requests/minute:
    /// the calibrated mean per-account request cap — same-plan accounts, so
    /// the mean fills in uncalibrated ones — scaled to the full account list
    /// and spread over the 300-minute window. `None` until at least one of
    /// the named accounts has a calibrated request cap.
    pub fn sustainable_5h_rpm(&self, accounts: &[String]) -> Option<f64> {
        const WINDOW_5H_MINS: f64 = 300.0;
        let data = self.inner.lock();
        let caps: Vec<f64> = accounts
            .iter()
            .filter_map(|name| data.cap_estimates.get(name).map(|e| e.req_cap_5h))
            .filter(|cap| *cap > 0.0)
            .collect();
        if caps.is_empty() {
            return None;
        }
        let mean = caps.iter().sum::<f64>() / caps.len() as f64;
        Some(mean * accounts.len() as f64 / WINDOW_5H_MINS)
    }

    // -----------------------------------------------------------------------
    // Account pinning
    // -----------------------------------------------------------------------

    pub fn get_pinned(&self) -> Option<String> {
        let data = self.inner.lock();
        self.pinned_in(&data)
    }

    fn pinned_in(&self, data: &StateData) -> Option<String> {
        if self.namespace == "claude" {
            data.pinned_account.clone()
        } else {
            data.pinned_by_pool.get(&self.namespace).cloned().flatten()
        }
    }

    pub fn set_pinned(&self, name: Option<String>) {
        {
            let mut data = self.inner.lock();
            if self.namespace == "claude" {
                data.pinned_account = name;
            } else {
                data.pinned_by_pool.insert(self.namespace.clone(), name);
            }
        }
        self.persist();
    }

    // -----------------------------------------------------------------------
    // Last-used tracking
    // -----------------------------------------------------------------------

    pub fn get_last_used(&self) -> Option<String> {
        let data = self.inner.lock();
        if self.namespace == "claude" {
            data.last_used_account.clone()
        } else {
            data.last_used_by_pool.get(&self.namespace).cloned()
        }
    }

    pub fn set_last_used(&self, name: &str) {
        {
            let mut data = self.inner.lock();
            self.mark_last_used_locked(&mut data, name);
        }
        self.persist();
    }

    // -----------------------------------------------------------------------
    // Generic keyed override surface (Phase 6 Task 18 — the 8→1 collapse)
    // -----------------------------------------------------------------------

    /// Resolve the store slot for `(pool, key)`. `pool = None` follows this
    /// store's own namespace (the legacy typed-getter behavior); the `claude`
    /// namespace is the global slot (legacy aliasing, as before). `alerts` is
    /// ALWAYS global — the `AtomicBool` it replaces had no pool dimension, and
    /// the notify loops read it from every pool's scoped store.
    fn override_slot(&self, pool: Option<&str>, key: &str) -> (Option<String>, String) {
        let ns = if key == "alerts" {
            None
        } else {
            let ns = pool.unwrap_or(&self.namespace);
            if ns == "claude" {
                None
            } else {
                Some(ns.to_owned())
            }
        };
        (ns, key.to_owned())
    }

    /// Validated write: rejects an UNKNOWN key AND an out-of-domain VALUE
    /// (retaining the per-command validation the typed `cmd_*` enforced,
    /// finding-12) so a malformed value can never reach the legacy actuator
    /// (`get_model_override()` et al.).
    pub fn set_override(
        &self,
        pool: Option<&str>,
        key: &str,
        val: &str,
    ) -> Result<(), OverrideError> {
        validate_override_value(key, val)?;
        let slot = self.override_slot(pool, key);
        self.inner.lock().overrides.insert(slot, val.to_owned());
        Ok(())
    }

    /// Current raw override value for `key`, if set.
    pub fn get_override(&self, pool: Option<&str>, key: &str) -> Option<String> {
        let slot = self.override_slot(pool, key);
        self.inner.lock().overrides.get(&slot).cloned()
    }

    /// Drop the override for `key` (a no-op when unset or unknown — the HTTP
    /// surface rejects unknown keys before calling in).
    pub fn clear_override(&self, pool: Option<&str>, key: &str) {
        let slot = self.override_slot(pool, key);
        self.inner.lock().overrides.remove(&slot);
    }

    // Legacy actuator getters — thin wrappers over the generic store under the
    // 8 well-known keys, so the serve loops' actuation is byte-identical to
    // the pre-collapse typed fields.

    pub fn get_model_override(&self) -> Option<String> {
        self.get_override(None, "model")
    }

    /// Runtime governor arm/disarm override. `None` = defer to config.
    pub fn get_governor_override(&self) -> Option<bool> {
        self.get_override(None, "governor").map(|v| v == "on")
    }

    pub fn get_routing_strategy(&self) -> Option<RoutingStrategy> {
        self.get_override(None, "strategy")
            .and_then(|v| RoutingStrategy::from_str(&v))
    }

    pub fn get_burst_rpm_limit_override(&self) -> Option<u32> {
        self.get_override(None, "burst_limit")
            .and_then(|v| v.parse().ok())
    }

    /// Returns `Some(Some("model"))` for explicit override, `Some(None)` for
    /// explicitly disabled (the stored `"off"` sentinel), `None` for "use
    /// config/auto".
    pub fn get_fallback_model_override(&self) -> Option<Option<String>> {
        self.get_override(None, "fallback")
            .map(|v| if v == "off" { None } else { Some(v) })
    }

    pub fn get_effort_override(&self) -> Option<String> {
        self.get_override(None, "effort")
    }

    pub fn get_thinking_override(&self) -> Option<String> {
        self.get_override(None, "thinking")
    }

    /// True when the fast-mode toggle is on (`speed` override set to `fast`).
    /// The stored `"default"` spelling and an unset key both mean pass-through.
    pub fn get_speed_fast_override(&self) -> bool {
        self.get_override(None, "speed").as_deref() == Some("fast")
    }

    /// When true, all daemon alert notifications are suppressed (global —
    /// never pool-scoped).
    pub fn get_alerts_muted(&self) -> bool {
        self.get_override(None, "alerts").as_deref() == Some("muted")
    }

    // -----------------------------------------------------------------------
    // Per-flow priority override (ephemeral; monitor up/down control)
    // -----------------------------------------------------------------------

    /// Current priority-class string override for `flow`, if any.
    pub fn get_flow_priority(&self, flow: &str) -> Option<String> {
        self.inner.lock().flow_priority_override.get(flow).cloned()
    }

    /// Set (or with `None`, clear) a flow's priority-class override. Bounds the
    /// map size so a churn of short-lived flows can't grow it unbounded.
    pub fn set_flow_priority(&self, flow: &str, class: Option<&str>) {
        let mut data = self.inner.lock();
        match class {
            Some(c) => {
                if data.flow_priority_override.len() > 4096 {
                    // Shed the churn-prone tags first: "interactive" overrides
                    // are protective operator/self tags and must survive an
                    // overflow of short-lived background flows.
                    let before = data.flow_priority_override.len();
                    data.flow_priority_override
                        .retain(|_, v| v == "interactive");
                    warn!(
                        dropped = before - data.flow_priority_override.len(),
                        kept = data.flow_priority_override.len(),
                        "flow-priority override map overflow: dropped non-interactive tags"
                    );
                    if data.flow_priority_override.len() > 4096 {
                        data.flow_priority_override.clear();
                        warn!(
                            "flow-priority override map still over cap after retaining \
                             interactive tags: cleared ALL overrides"
                        );
                    }
                }
                data.flow_priority_override
                    .insert(flow.to_owned(), c.to_owned());
            }
            None => {
                data.flow_priority_override.remove(flow);
            }
        }
    }

    /// Snapshot of all active per-flow priority overrides (for the monitor).
    pub fn flow_priority_overrides(&self) -> HashMap<String, String> {
        self.inner.lock().flow_priority_override.clone()
    }

    // -----------------------------------------------------------------------
    // Request log
    // -----------------------------------------------------------------------

    /// The request ids of `commission_id`'s served calls whose outcome is
    /// not recorded, in counting `scope` (VIBE-3660a): this home's claim
    /// rows, read under the disk lock as every committed-row read is.
    pub fn unsettled_served(&self, scope: &str, commission_id: &str) -> Result<Vec<String>> {
        #[cfg(feature = "sqlite")]
        {
            let _disk = self.disk_lock.lock();
            let organization = (scope != "local").then_some(scope);
            Ok(self
                .native_records()?
                .unsettled_served_request_ids(organization, commission_id)?)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (scope, commission_id);
            anyhow::bail!("native request records require SQLite")
        }
    }

    /// The served calls with no recorded outcome whose commission begins
    /// with `commission_prefix`, in counting `scope`: each call's commission
    /// and request id, at most `limit` (VIBE-3831): this home's claim rows,
    /// read under the disk lock as every committed-row read is.
    pub fn unsettled_served_under(
        &self,
        scope: &str,
        commission_prefix: &str,
        limit: u32,
    ) -> Result<Vec<(String, String)>> {
        #[cfg(feature = "sqlite")]
        {
            let _disk = self.disk_lock.lock();
            let organization = (scope != "local").then_some(scope);
            Ok(self.native_records()?.unsettled_served_under_prefix(
                organization,
                commission_prefix,
                limit,
            )?)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (scope, commission_prefix, limit);
            anyhow::bail!("native request records require SQLite")
        }
    }

    /// Open the native request authority in the durable SQLite file.
    /// A null or non-SQLite store cannot acknowledge native custody.
    #[cfg(feature = "sqlite")]
    fn native_records(&self) -> Result<hv_inference::store::sqlite::SqliteStore> {
        let Durable::Sqlite(backend) = self.durable.as_ref() else {
            anyhow::bail!("native request records require a durable SQLite store");
        };
        let mut records = hv_inference::store::sqlite::SqliteStore::open(
            &SqliteBackend::sqlite_path(&backend.json_path),
        )?;
        records.migrate()?;
        Ok(records)
    }

    /// Read custody from committed request rows, never the display ring.
    pub fn native_record(
        &self,
        organization: Option<&str>,
        operation: &str,
    ) -> Result<Option<hv_inference::store::request::RequestRow>> {
        #[cfg(feature = "sqlite")]
        {
            let _disk = self.disk_lock.lock();
            Ok(self
                .native_records()?
                .native_claim(organization, operation)?)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (organization, operation);
            anyhow::bail!("native request records require SQLite")
        }
    }

    /// Persist a confirmed terminal outcome before releasing native custody.
    pub fn finish_native_record(&self, request_id: &str) -> Result<()> {
        #[cfg(feature = "sqlite")]
        {
            let _disk = self.disk_lock.lock();
            Ok(self.native_records()?.finish_native_claim(request_id)?)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = request_id;
            anyhow::bail!("native request records require SQLite")
        }
    }

    /// Update an existing native request's refusal projection, preserving its identity.
    pub fn update_native_request_projection(
        &self,
        organization: Option<&str>,
        request_id: &str,
    ) -> Result<()> {
        #[cfg(feature = "sqlite")]
        {
            let _disk = self.disk_lock.lock();
            let mut records = self.native_records()?;
            let mut row = records.request(organization, request_id)?.ok_or(
                hv_inference::store::StoreError::Refused(hv_inference::store::Refusal::NotFound),
            )?;
            row.route = "refused".to_owned();
            row.refusal = Some("capacity".to_owned());
            row.capacity_cause = Some("pool".to_owned());
            row.capacity_scope = Some("person".to_owned());
            Ok(records.update_request_projection(&row)?)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (organization, request_id);
            anyhow::bail!("native request records require SQLite")
        }
    }

    /// Commit custody, then acknowledge its display projection. Write errors
    /// propagate to admission; a failed acknowledgement never dispatches.
    pub fn commit_native_record(
        &self,
        request: &hv_inference::store::request::RequestRow,
        display: RequestLog,
    ) -> Result<()> {
        #[cfg(feature = "sqlite")]
        {
            {
                let _disk = self.disk_lock.lock();
                let mut records = self.native_records()?;
                let prior =
                    records.request(request.organization_id.as_deref(), &request.request_id)?;
                if prior.is_some_and(|row| row.outcome.as_deref() == Some("admitted")) {
                    records.claim_admitted_request(request)?;
                } else {
                    records.insert_request(request, None, None)?;
                }
            }
            self.record_request(display);
            self.flush_sync_checked()
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (request, display);
            anyhow::bail!("native request records require SQLite")
        }
    }

    pub fn record_request(&self, mut log: RequestLog) {
        let mut data = self.inner.lock();
        data.model_usage.record(&log);
        let index = match self.namespace.as_str() {
            "codex" => 1,
            "kimi" => 2,
            "deepseek" => 3,
            "muse-code" => 4,
            "zai" => 5,
            _ => 0,
        };
        if let Some(outcome) = &log.outcome {
            data.outcome_counters[index].record(outcome, log.cancellation_origin);
        }
        log.fleet_event_cursor = data
            .recent_requests
            .back()
            .map_or(1, |previous| previous.fleet_event_cursor.saturating_add(1));
        if data.recent_requests.len() >= MAX_RECENT {
            data.recent_requests.pop_front();
        }
        data.recent_requests.push_back(log);
    }

    pub fn request_outcome_counters(&self) -> crate::inference_outcome::OutcomeCounters {
        let index = match self.namespace.as_str() {
            "codex" => 1,
            "kimi" => 2,
            "deepseek" => 3,
            "muse-code" => 4,
            "zai" => 5,
            _ => 0,
        };
        self.inner.lock().outcome_counters[index].clone()
    }

    /// The newest request-log row `pick` maps to `Some`, read in place under
    /// the log's lock (no copy of the log): the native route's operation
    /// display cache uses it. Custody reads `native_record` instead.
    pub fn latest_request_where<T>(&self, pick: impl FnMut(&RequestLog) -> Option<T>) -> Option<T> {
        let data = self.inner.lock();
        data.recent_requests.iter().rev().find_map(pick)
    }

    /// Most-recent first snapshot for the monitor / status endpoint.
    pub fn recent_requests_snapshot(&self) -> Vec<RequestLog> {
        let data = self.inner.lock();
        data.recent_requests.iter().rev().cloned().collect()
    }

    pub fn model_usage_snapshot(&self) -> HashMap<String, Vec<crate::model_usage::ModelUsage>> {
        self.inner.lock().model_usage.snapshot()
    }

    /// Observed non-fable-family request rate (requests/min) over the trailing
    /// `window_ms` of the recent-request log. The governor paces only the
    /// fable family while the sustainable 5h rate covers all families, so this
    /// draw must be subtracted from the pacing budget. `subscription_accounts`
    /// is an INCLUDE-list: only rows on these accounts are counted, which is
    /// how lanes that draw no 5h window (the metered overflow / classifier
    /// accounts) stay out — pass the subscription set, never the metered one.
    pub fn observed_non_fable_rpm(&self, window_ms: u64, subscription_accounts: &[String]) -> f64 {
        self.observed_non_fable_rpm_at(
            window_ms,
            subscription_accounts,
            wall_millis_at(SystemTime::now()),
        )
    }

    fn observed_non_fable_rpm_at(
        &self,
        window_ms: u64,
        subscription_accounts: &[String],
        sampled_now_ms: Option<u64>,
    ) -> f64 {
        let Some(now_ms) = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX) else {
            // This value is subtracted from sustainable capacity and then
            // floored by the governor. MAX therefore selects the conservative
            // minimum instead of manufacturing capacity from a cleared ring.
            return f64::MAX;
        };
        let cutoff = now_ms.saturating_sub(window_ms);
        let data = self.inner.lock();
        // The ring is shared process-wide (both pools + classifier fast-allow
        // rows), so count ONLY this pool's subscription accounts, and skip
        // classifier rows — fast-allows are answered wire-natively and draw
        // no upstream window.
        let count = data
            .recent_requests
            .iter()
            .filter(|r| {
                r.ts_ms >= cutoff
                    && !r.classifier
                    // Rejection diagnostics now share the bounded ring. They
                    // must not become served-window demand for the governor.
                    && r.outcome.as_ref().is_none_or(|outcome| !matches!(outcome.semantic_terminal, crate::quota::SseSemanticTerminal::Failed(_)))
                    && !r.model.to_ascii_lowercase().contains("fable")
                    && subscription_accounts.iter().any(|a| a == &r.account)
            })
            .count();
        // When the ring is at capacity AND its oldest survivor is newer than
        // the window start, history was truncated: divide by the span the ring
        // actually covers — a busy fleet would otherwise read several times
        // low exactly when the budget matters. A non-full ring genuinely had
        // no earlier traffic, so the nominal window stands.
        let truncated = data.recent_requests.len() >= MAX_RECENT;
        let span_ms = data
            .recent_requests
            .front()
            .map_or(window_ms, |oldest| {
                if truncated && oldest.ts_ms > cutoff {
                    now_ms.saturating_sub(oldest.ts_ms)
                } else {
                    window_ms
                }
            })
            .clamp(60_000, window_ms.max(60_000));
        count as f64 / (span_ms as f64 / 60_000.0)
    }

    // -----------------------------------------------------------------------
    // Rolling throughput aggregate (ephemeral)
    // -----------------------------------------------------------------------

    /// The shared per-process throughput store (same instance across all
    /// `scoped()` clones). Test-only raw-handle accessor: production writes
    /// through the `record_throughput_*` methods and reads through
    /// `throughput_window` (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn throughput(&self) -> &Arc<Mutex<crate::throughput::ThroughputStore>> {
        &self.throughput
    }

    pub fn record_throughput_tokens(
        &self,
        pool: &str,
        paid: bool,
        warm: bool,
        spend: crate::pricing::TokenSpend,
        paid_usd: f64,
    ) {
        self.throughput
            .lock()
            .record_tokens(pool, paid, warm, spend, paid_usd);
    }

    /// Record only the paid-spend component for an attempt lacking a normal
    /// completion (transport failure, non-success response, dropped guard).
    pub fn record_throughput_paid_spend(&self, pool: &str, paid_usd: f64) {
        self.throughput.lock().record_paid_spend(pool, paid_usd);
    }

    pub fn record_throughput_attempt(&self, pool: &str) {
        self.throughput.lock().record_attempt(pool);
    }

    pub fn record_throughput_429(&self, pool: &str) {
        self.throughput.lock().record_429(pool);
    }

    pub fn record_throughput_5xx(&self, pool: &str) {
        self.throughput.lock().record_5xx(pool);
    }

    /// One Codex attempt that was not a capacity refusal (rate denominator).
    pub fn record_codex_request(&self, account: &str) {
        self.account_refusals.lock().record_request(account);
    }

    /// Build this account's capacity-refusal facts for the serve-path flag
    /// check. Reads the refusal ring and the account's 7-day utilization.
    pub fn codex_capacity_facts(
        &self,
        account: &str,
        now_ms: u64,
    ) -> crate::plan_health::CapacityFacts {
        let now_secs = now_ms / 1000;
        let (ar, af, fr, ff) = {
            let store = self.account_refusals.lock();
            let (ar, af) = store.window_at(account, crate::plan_health::FLAG_WINDOW_SECS, now_secs);
            let (fr, ff) = store.fleet_window_at(crate::plan_health::FLAG_WINDOW_SECS, now_secs);
            (ar, af, fr, ff)
        };
        let util_7d = self
            .inner
            .lock()
            .rate_limits
            .get(account)
            .and_then(|r| r.utilization_7d);
        crate::plan_health::CapacityFacts {
            refusal_rate: refusal_rate(af, ar),
            fleet_refusal_rate: refusal_rate(ff, fr),
            samples: ar.min(u32::MAX as u64) as u32,
            util_7d,
        }
    }

    /// This account's 7-day utilization as a percent (0..=100), if the provider
    /// reported it. `None` when unknown (e.g. an API-overflow account).
    pub fn util_7d_pct(&self, account: &str) -> Option<f64> {
        self.inner
            .lock()
            .rate_limits
            .get(account)
            .and_then(|r| r.utilization_7d)
            .map(|u| u * 100.0)
    }

    /// Record a Codex capacity refusal for `account` and, if it now looks
    /// account-specifically flagged (refuses far more than the fleet while it
    /// still has weekly headroom), bench it so the router stops selecting it.
    /// The single flag predicate `plan_health::capacity_flagged` decides, so the
    /// serve-path action and the display verdict can never disagree. Returns
    /// true when it benched.
    pub fn note_codex_refusal(&self, account: &str, now_ms: u64) -> bool {
        self.account_refusals.lock().record_refusal(account);
        if crate::plan_health::capacity_flagged(&self.codex_capacity_facts(account, now_ms)) {
            self.extend_cooldown(account, crate::plan_health::FLAG_QUARANTINE_MS);
            true
        } else {
            false
        }
    }

    pub fn record_throughput_client_error(&self, pool: &str) {
        self.throughput.lock().record_client_error(pool);
    }

    pub fn record_ttfb(&self, pool: &str, ms: u64) {
        self.throughput.lock().record_ttfb(pool, ms);
    }

    /// Non-empty minute buckets inside the window, oldest → newest.
    pub fn throughput_window(
        &self,
        pool: &str,
        window_secs: u64,
    ) -> Vec<crate::throughput::Bucket> {
        self.throughput.lock().window(pool, window_secs)
    }

    // -----------------------------------------------------------------------
    // Global savings tracking
    // -----------------------------------------------------------------------

    /// Record tokens + API cost globally (across all accounts) for the savings display.
    /// `fast` prices fast-mode (Opus 5) traffic at the doubled fast rate.
    pub fn record_global(&self, model: &str, fast: bool, spend: crate::pricing::TokenSpend) {
        self.record_global_at(model, fast, spend, wall_millis_at(SystemTime::now()));
    }

    fn record_global_at(
        &self,
        model: &str,
        fast: bool,
        spend: crate::pricing::TokenSpend,
        sampled_now_ms: Option<u64>,
    ) {
        if spend == crate::pricing::TokenSpend::default() {
            return;
        }
        let cost = crate::pricing::api_cost_usd_at(model, fast, spend);
        let sampled_now_ms = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
        let current_day = self.budget_day_key_from_millis(sampled_now_ms);
        let retention_cutoff = retention_cutoff_day_at(sampled_now_ms, 90);
        let key = current_day
            .as_deref()
            .unwrap_or(CLOCKLESS_BUDGET_DAY)
            .to_owned();
        {
            let mut data = self.inner.lock();
            if let Some(current_day) = current_day.as_deref() {
                resolve_clockless_daily_bucket(&mut data.global_daily, current_day);
            }
            let bucket = data.global_daily.entry(key).or_default();
            bucket.absorb(spend, cost);
            data.all_time_input = data.all_time_input.saturating_add(spend.total_input());
            data.all_time_output = data.all_time_output.saturating_add(spend.output);
            data.all_time_cost_usd += cost;

            // Prune buckets older than 90 days to prevent unbounded growth.
            if data.global_daily.len() > 100 {
                if let Some(cutoff) = retention_cutoff.as_deref() {
                    data.global_daily.retain(|k, _| k.as_str() >= cutoff);
                }
            }
        }
        self.persist();
    }

    /// Record real API spend for one account (used to enforce the API overflow
    /// lane's daily USD budget). Cost is the *actual* pay-per-token API cost,
    /// priced on `(model, speed)` — fast Opus 5 bills double.
    pub fn record_account_cost(
        &self,
        account: &str,
        model: &str,
        fast: bool,
        spend: crate::pricing::TokenSpend,
    ) {
        self.record_account_cost_at(
            account,
            model,
            fast,
            spend,
            wall_millis_at(SystemTime::now()),
        );
    }

    fn record_account_cost_at(
        &self,
        account: &str,
        model: &str,
        fast: bool,
        spend: crate::pricing::TokenSpend,
        sampled_now_ms: Option<u64>,
    ) {
        let cost = crate::pricing::api_cost_usd_at(model, fast, spend);
        if cost <= 0.0 {
            return;
        }
        let sampled_now_ms = sampled_now_ms.filter(|&now_ms| now_ms != u64::MAX);
        let current_day = self.budget_day_key_from_millis(sampled_now_ms);
        let retention_cutoff = retention_cutoff_day_at(sampled_now_ms, 90);
        let key = current_day
            .as_deref()
            .unwrap_or(CLOCKLESS_BUDGET_DAY)
            .to_owned();
        {
            let mut data = self.inner.lock();
            let per = data
                .per_account_daily
                .entry(account.to_owned())
                .or_default();
            if let Some(current_day) = current_day.as_deref() {
                resolve_clockless_daily_bucket(per, current_day);
            } else {
                warn!(
                    account,
                    cost,
                    "invalid wall clock: retaining paid spend as an unassigned budget liability"
                );
            }
            let bucket = per.entry(key).or_default();
            bucket.absorb(spend, cost);
            if per.len() > 100 {
                if let Some(cutoff) = retention_cutoff.as_deref() {
                    per.retain(|k, _| k.as_str() >= cutoff);
                }
            }
        }
        self.persist();
    }

    /// Budget-fraction alert check (50/80/100% of the overflow daily budget):
    /// returns `Some(threshold_pct)` exactly ONCE per pool, per budget day,
    /// per threshold — the first time today's settled spend crosses it —
    /// else `None`. Pure bookkeeping; the CALLER emits the tracing WARN and
    /// the desktop notification (through the existing alerts machinery, so
    /// `override set alerts muted` is honored at the notify site).
    /// Test-only edge-trigger twin: production alerting reads
    /// `overflow_budget_alert_level` at the status boundary
    /// (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn overflow_budget_threshold_crossed(
        &self,
        pool: &str,
        spent_today_usd: f64,
        daily_budget_usd: f64,
    ) -> Option<u8> {
        let today = self.today_key()?;
        self.overflow_budget_threshold_crossed_for_day(
            pool,
            &today,
            spent_today_usd,
            daily_budget_usd,
        )
    }

    /// Day-explicit variant used by settlement. Reservations retain the day
    /// under which they were admitted, so a completion across midnight must
    /// test and de-duplicate alerts against that same day.
    pub(crate) fn overflow_budget_threshold_crossed_for_day(
        &self,
        pool: &str,
        budget_day: &str,
        spent_day_usd: f64,
        daily_budget_usd: f64,
    ) -> Option<u8> {
        if daily_budget_usd <= 0.0 || !daily_budget_usd.is_finite() || !spent_day_usd.is_finite() {
            return None;
        }
        let level: u8 = match spent_day_usd / daily_budget_usd {
            f if f >= 1.0 => 100,
            f if f >= 0.8 => 80,
            f if f >= 0.5 => 50,
            _ => 0,
        };
        if level == 0 {
            return None;
        }
        let mut alerts = self.overflow_alerts.lock();
        if alerts.len() > 100 {
            // The map is process-local notification state, not accounting
            // truth. Keep a bounded recent window while still permitting a
            // request that straddles midnight to settle against yesterday.
            if let Some(cutoff) = retention_cutoff_day(SystemTime::now(), 90) {
                alerts.retain(|(_, day), _| day.as_str() >= cutoff.as_str());
            }
        }
        let entry = alerts
            .entry((pool.to_owned(), budget_day.to_owned()))
            .or_default();
        (level > *entry).then(|| {
            *entry = level;
            level
        })
    }

    /// The highest overflow-budget threshold (0/50/80/100 pct) already alerted
    /// for `pool` on the CURRENT budget day — the status/monitor field.
    pub fn overflow_budget_alert_level(&self, pool: &str) -> u8 {
        let Some(today) = self.today_key() else {
            return 0;
        };
        self.overflow_alerts
            .lock()
            .get(&(pool.to_owned(), today))
            .copied()
            .unwrap_or(0)
    }

    /// Today's actual API spend (USD) for one account. Used for budget gating.
    pub fn account_spend_today_usd(&self, account: &str) -> f64 {
        let Some(today) = self.today_key() else {
            return f64::MAX;
        };
        self.inner
            .lock()
            .per_account_daily
            .get(account)
            .map(|per| account_cost_for_day(per, &today))
            .unwrap_or(0.0)
    }

    /// Atomically reserve worst-case API spend before an overflow request is
    /// dispatched. Returns a reservation id, or None if it would cross budget.
    pub fn reserve_budget(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
    ) -> Option<String> {
        self.reserve_budget_at(
            account,
            estimated_usd,
            daily_budget_usd,
            wall_millis_at(SystemTime::now()),
        )
    }

    /// BEY-7179 (WP-1 step 5): [`Self::reserve_budget`] for one dispatched
    /// paid attempt, persisting its settlement identity with the hold. The
    /// admission, durability and conservative-settlement contract is
    /// identical; a replay of the same request is a new attempt and needs
    /// its own hold from what is left of the budget.
    #[cfg(all(test, not(feature = "redb")))]
    pub(crate) fn reserve_budget_for_attempt(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        attempt: ReservationAttempt,
    ) -> Option<String> {
        self.reserve_attempt_budget_at(
            account,
            estimated_usd,
            daily_budget_usd,
            wall_millis_at(SystemTime::now()),
            Some(attempt),
        )
    }

    /// Reserve a paid attempt against both the local daily budget and an
    /// operator-declared provider credit grant. The two holds share one
    /// durable reservation, so a crash cannot admit one authority without the
    /// other.
    #[cfg(test)]
    pub(crate) fn reserve_budget_for_attempt_with_credit(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        attempt: ReservationAttempt,
        credit: CreditGrantSpec<'_>,
    ) -> Option<String> {
        self.reserve_attempt_budget_with_credit_at(
            account,
            estimated_usd,
            daily_budget_usd,
            wall_millis_at(SystemTime::now()),
            Some(attempt),
            None,
            None,
            Some(credit),
        )
        .ok()
    }

    #[cfg(test)]
    pub(crate) fn reserve_budget_with_credit(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        credit: CreditGrantSpec<'_>,
    ) -> Option<String> {
        self.reserve_attempt_budget_with_credit_at(
            account,
            estimated_usd,
            daily_budget_usd,
            wall_millis_at(SystemTime::now()),
            None,
            None,
            None,
            Some(credit),
        )
        .ok()
    }

    fn reserve_budget_at(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        sampled_now_ms: Option<u64>,
    ) -> Option<String> {
        self.reserve_attempt_budget_at(
            account,
            estimated_usd,
            daily_budget_usd,
            sampled_now_ms,
            None,
        )
    }

    fn reserve_attempt_budget_at(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        sampled_now_ms: Option<u64>,
        attempt: Option<ReservationAttempt>,
    ) -> Option<String> {
        self.reserve_attempt_budget_with_limits_at(
            account,
            estimated_usd,
            daily_budget_usd,
            sampled_now_ms,
            attempt,
            None,
            None,
        )
        .ok()
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_attempt_budget_with_limits_at(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        sampled_now_ms: Option<u64>,
        attempt: Option<ReservationAttempt>,
        strict: Option<StrictBudgetHold>,
        ceiling_micros: Option<u64>,
    ) -> Result<String, CeilingBudgetRefusal> {
        self.reserve_attempt_budget_with_credit_at(
            account,
            estimated_usd,
            daily_budget_usd,
            sampled_now_ms,
            attempt,
            strict,
            ceiling_micros,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_attempt_budget_with_credit_at(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        sampled_now_ms: Option<u64>,
        attempt: Option<ReservationAttempt>,
        strict: Option<StrictBudgetHold>,
        ceiling_micros: Option<u64>,
        credit: Option<CreditGrantSpec<'_>>,
    ) -> Result<String, CeilingBudgetRefusal> {
        if !estimated_usd.is_finite()
            || estimated_usd <= 0.0
            || !daily_budget_usd.is_finite()
            || daily_budget_usd <= 0.0
        {
            return Err(CeilingBudgetRefusal::OverBudget);
        }
        let now_ms = sampled_now_ms
            .filter(|&now_ms| now_ms != u64::MAX)
            .ok_or(CeilingBudgetRefusal::ClockUnavailable)?;
        let today = self
            .budget_day_key_from_millis(Some(now_ms))
            .ok_or(CeilingBudgetRefusal::ClockUnavailable)?;
        let now_secs = now_ms / 1_000;
        let credit_hold_micros = credit
            .map(|_| {
                crate::pricing::usd_to_micros(estimated_usd)
                    .map(|amount| {
                        strict
                            .as_ref()
                            .map_or(amount.0, |hold| hold.micros.max(amount.0))
                    })
                    .map_err(|_| {
                        CeilingBudgetRefusal::Amount(
                            crate::paid_ceiling::MicrosConversionError::OutOfRange,
                        )
                    })
            })
            .transpose()?;
        if let Some(grant) = credit {
            if grant.grant_id.trim().is_empty() || now_secs >= grant.expires_at_epoch_secs {
                return Err(CeilingBudgetRefusal::OverBudget);
            }
        }
        let retention_cutoff = retention_cutoff_day_at(Some(now_ms), 90);
        let id = uuid::Uuid::new_v4().to_string();
        let _disk = (!self.durable.is_null()).then(|| self.disk_lock.lock());
        {
            let mut data = self.inner.lock();
            if credit.is_some() && !data.unreadable_credit_rows.is_empty() {
                return Err(CeilingBudgetRefusal::OverBudget);
            }
            let resolved_clockless = data
                .per_account_daily
                .get_mut(account)
                .is_some_and(|per| resolve_clockless_daily_bucket(per, &today));
            // A reservation whose request cannot still be in flight becomes a
            // conservative settled charge.  It is never simply dropped: the
            // missing callback is absence of evidence, not evidence of $0.
            let ttl_cutoff = now_ms.saturating_sub(RESERVATION_TTL_MS);
            let expired_attempts = reservation_attempt_labels(&data, |reservation| {
                reservation.created_ms < ttl_cutoff
            });
            let expired = complete_matching_budget_reservations(
                &mut data,
                |reservation| reservation.created_ms < ttl_cutoff,
                retention_cutoff.as_deref(),
            );
            let recovered_expired = !expired.is_empty();
            if !expired.is_empty() {
                warn!(
                    count = expired.len(),
                    cost_usd = expired.iter().map(|item| item.cost_usd).sum::<f64>(),
                    attempts = ?expired_attempts,
                    "conservatively settling expired budget reservations"
                );
            }
            let spent = data
                .per_account_daily
                .get(account)
                .map(|per| account_cost_for_day(per, &today))
                .unwrap_or(0.0);
            let reserved: f64 = data
                .budget_reservations
                .values()
                .filter(|r| r.account == account && r.day == today)
                .map(|r| r.usd)
                .sum();
            // Recovery is durable even when a later daily or hard-cap check refuses.
            if (recovered_expired || resolved_clockless) && !self.durable.is_null() {
                if let Err(error) = self.durable.persist(&data) {
                    warn!("Failed to persist budget-accounting recovery: {error}");
                    self.pending.store(true, Ordering::Release);
                    return Err(CeilingBudgetRefusal::StoreUnavailable);
                }
            }
            if spent + reserved + estimated_usd > daily_budget_usd + f64::EPSILON {
                return Err(CeilingBudgetRefusal::OverBudget);
            }
            if let Some(cap) = ceiling_micros {
                let committed = data.per_account_daily.get(account).map_or(0, |days| {
                    [today.as_str(), CLOCKLESS_BUDGET_DAY]
                        .into_iter()
                        .fold(0_u64, |sum, day| {
                            let amount = days.get(day).map_or(0, |bucket| {
                                bucket.ceiling_committed_micros.unwrap_or_else(|| {
                                    crate::paid_ceiling::usd_charge_to_micros(bucket.api_cost_usd)
                                        .map_or(u64::MAX, |amount| amount.micros)
                                })
                            });
                            sum.saturating_add(amount)
                        })
                });
                let pending = data
                    .budget_reservations
                    .values()
                    .filter(|hold| hold.account == account && hold.day == today)
                    .try_fold(0_u64, |sum, hold| {
                        // A predecessor in-flight estimate has no proven worst case.
                        sum.checked_add(hold.strict.as_ref()?.micros)
                    })
                    .ok_or(CeilingBudgetRefusal::HardCap)?;
                if committed
                    .checked_add(pending)
                    .and_then(|sum| sum.checked_add(strict.as_ref()?.micros))
                    .is_none_or(|sum| sum > cap)
                {
                    return Err(CeilingBudgetRefusal::HardCap);
                }
            }
            let new_credit_metadata = if let Some(grant) = credit {
                match data.credit_grant_metadata.get(grant.grant_id) {
                    Some(metadata)
                        if metadata.grant_micros == grant.grant_micros
                            && metadata.expires_at_epoch_secs == grant.expires_at_epoch_secs =>
                    {
                        false
                    }
                    Some(_) => {
                        warn!(
                            grant_id = grant.grant_id,
                            "provider credit grant identity changed; refusing admission"
                        );
                        return Err(CeilingBudgetRefusal::OverBudget);
                    }
                    None => true,
                }
            } else {
                false
            };
            if let Some(grant) = credit {
                let settled = data
                    .credit_grant_spend
                    .get(grant.grant_id)
                    .copied()
                    .unwrap_or_default();
                let held: u64 = data
                    .budget_reservations
                    .values()
                    .filter_map(|reservation| {
                        reservation.credit.as_ref().and_then(|held| {
                            (held.grant_id == grant.grant_id).then_some(held.micros)
                        })
                    })
                    .fold(0u64, u64::saturating_add);
                let committed = settled
                    .checked_add(held)
                    .and_then(|amount| amount.checked_add(credit_hold_micros.unwrap_or_default()));
                if committed.is_none_or(|amount| amount > grant.grant_micros) {
                    if (recovered_expired || resolved_clockless) && !self.durable.is_null() {
                        if let Err(error) = self.durable.persist(&data) {
                            warn!("Failed to persist provider-credit recovery: {error}");
                            self.pending.store(true, Ordering::Release);
                        }
                    }
                    return Err(CeilingBudgetRefusal::OverBudget);
                }
            }
            data.budget_reservations.insert(
                id.clone(),
                BudgetReservation {
                    account: account.to_owned(),
                    day: today,
                    usd: estimated_usd,
                    created_ms: now_ms,
                    attempt,
                    strict,
                    credit: credit.map(|grant| CreditReservation {
                        grant_id: grant.grant_id.to_owned(),
                        micros: credit_hold_micros.unwrap_or_default(),
                    }),
                },
            );
            if new_credit_metadata {
                if let Some(grant) = credit {
                    data.credit_grant_metadata.insert(
                        grant.grant_id.to_owned(),
                        CreditGrantMetadata {
                            grant_micros: grant.grant_micros,
                            expires_at_epoch_secs: grant.expires_at_epoch_secs,
                        },
                    );
                }
            }
            // Budget admission is the one state transition that must be durable
            // before its downstream side effect (billable API dispatch).
            if !self.durable.is_null() {
                if let Err(error) = self.durable.persist(&data) {
                    data.budget_reservations.remove(&id);
                    if new_credit_metadata {
                        if let Some(grant) = credit {
                            data.credit_grant_metadata.remove(grant.grant_id);
                        }
                    }
                    warn!("Failed to persist API budget reservation: {error}");
                    if recovered_expired || resolved_clockless {
                        self.pending.store(true, Ordering::Release);
                    }
                    return Err(CeilingBudgetRefusal::StoreUnavailable);
                }
            }
        }
        Ok(id)
    }

    /// Test-only seam: reserve as if the wall clock had read `sampled_now_ms`,
    /// so a sibling module's test can plant a reservation old enough for the
    /// TTL sweep to settle. Never compiled outside `cfg(test)`; gated like its
    /// one caller (the JSON-tier proxy test), so no build leaves it unused.
    #[cfg(all(test, not(feature = "redb")))]
    pub(crate) fn reserve_budget_sampled_for_tests(
        &self,
        account: &str,
        estimated_usd: f64,
        daily_budget_usd: f64,
        sampled_now_ms: u64,
    ) -> Option<String> {
        self.reserve_budget_at(
            account,
            estimated_usd,
            daily_budget_usd,
            Some(sampled_now_ms),
        )
    }

    /// Atomically consume a paid-budget reservation. Only a typed, provider-
    /// complete pricing vector may reconcile to measured spend; `None` books
    /// the exact conservative hold. An unknown/duplicate id returns `None`,
    /// making every caller-side metric derived from the returned settlement
    /// idempotent too.
    pub fn complete_budget_reservation(
        &self,
        reservation_id: &str,
        actual: Option<BudgetActualUsage<'_>>,
    ) -> Option<BudgetSettlement> {
        let sampled_now_ms = wall_millis_at(SystemTime::now());
        let retention_cutoff = retention_cutoff_day_at(sampled_now_ms, 90);
        let _disk = (!self.durable.is_null()).then(|| self.disk_lock.lock());
        let settlement = {
            let mut data = self.inner.lock();
            if !data.unreadable_credit_rows.is_empty()
                && data
                    .budget_reservations
                    .get(reservation_id)?
                    .credit
                    .is_some()
            {
                return None;
            }
            let reservation = data.budget_reservations.remove(reservation_id)?;
            let project = reservation
                .strict
                .as_ref()
                .and_then(|hold| hold.project.clone());
            let settlement = apply_budget_settlement(
                &mut data,
                reservation,
                actual,
                retention_cutoff.as_deref(),
            );
            // Account spend and global paid-spend/savings are one durable
            // snapshot. A crash must not persist one projection without the
            // other or resurrect a reconciled hold as an unknown orphan.
            if !self.durable.is_null() {
                if let Err(error) = self.durable.persist(&data) {
                    warn!("Failed to persist paid budget settlement: {error}");
                    self.pending.store(true, Ordering::Release);
                }
            }
            if let (Some(project), Some(ceiling)) = (project, self.paid_ceiling()) {
                let charge = overflow_charge(&settlement, actual);
                if let Err(error) = ceiling.settle_overflow(&project, reservation_id, charge) {
                    warn!(%error, "strict project hold remains counted after settlement failure");
                }
            }
            settlement
        };
        if self.durable.is_null() {
            self.persist();
        }
        Some(settlement)
    }

    /// Return resident provider-credit accounting without performing provider
    /// I/O. The grant amount and expiry come from the current operator config;
    /// settled spend and in-flight holds come from the durable state authority.
    pub fn credit_envelope_snapshot(
        &self,
        grant_id: &str,
        grant_micros: u64,
        expires_at_epoch_secs: u64,
    ) -> CreditEnvelopeSnapshot {
        let data = self.inner.lock();
        let settled_micros = data
            .credit_grant_spend
            .get(grant_id)
            .copied()
            .unwrap_or_default();
        let held_micros = data
            .budget_reservations
            .values()
            .filter_map(|reservation| {
                reservation
                    .credit
                    .as_ref()
                    .and_then(|credit| (credit.grant_id == grant_id).then_some(credit.micros))
            })
            .fold(0u64, u64::saturating_add);
        let unreadable = !data.unreadable_credit_rows.is_empty();
        let remaining_micros = if unreadable {
            0
        } else {
            grant_micros.saturating_sub(settled_micros.saturating_add(held_micros))
        };
        let now_secs = epoch_secs_at(SystemTime::now()).unwrap_or(u64::MAX);
        CreditEnvelopeSnapshot {
            granted_micros: grant_micros,
            settled_micros,
            held_micros,
            remaining_micros,
            expired: now_secs >= expires_at_epoch_secs,
            unreadable,
        }
    }

    pub fn reserved_today_usd(&self, account: &str) -> f64 {
        let Some(today) = self.today_key() else {
            return f64::MAX;
        };
        self.inner
            .lock()
            .budget_reservations
            .values()
            .filter(|r| r.account == account && r.day == today)
            .map(|r| r.usd)
            .sum()
    }

    /// CP16: reserve realistic daily liability and strict ceiling liability together.
    /// Both serve loops call this before dispatch. Unknown settlement keeps both.
    pub(crate) fn reserve_budget_within_ceiling(
        &self,
        account: &str,
        estimated_usd: f64,
        strict: crate::paid_ceiling::StrictHoldInputs<'_>,
        daily_budget_usd: f64,
        limits: OverflowBudgetLimits<'_>,
    ) -> Result<String, CeilingBudgetRefusal> {
        self.reserve_budget_within_ceiling_at(
            account,
            estimated_usd,
            strict,
            daily_budget_usd,
            limits,
            wall_millis_at(SystemTime::now()),
        )
    }

    /// Reserve the strict overflow liabilities and an optional provider credit
    /// grant under the same durable reservation identity.
    pub(crate) fn reserve_budget_within_ceiling_with_credit(
        &self,
        account: &str,
        estimated_usd: f64,
        strict: crate::paid_ceiling::StrictHoldInputs<'_>,
        daily_budget_usd: f64,
        limits: OverflowBudgetLimits<'_>,
        credit: CreditGrantSpec<'_>,
    ) -> Result<String, CeilingBudgetRefusal> {
        self.reserve_budget_within_ceiling_with_credit_at(
            account,
            estimated_usd,
            strict,
            daily_budget_usd,
            limits,
            Some(credit),
            wall_millis_at(SystemTime::now()),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_budget_within_ceiling_at(
        &self,
        account: &str,
        estimated_usd: f64,
        strict: crate::paid_ceiling::StrictHoldInputs<'_>,
        daily_budget_usd: f64,
        limits: OverflowBudgetLimits<'_>,
        sampled_now_ms: Option<u64>,
    ) -> Result<String, CeilingBudgetRefusal> {
        self.reserve_budget_within_ceiling_with_credit_at(
            account,
            estimated_usd,
            strict,
            daily_budget_usd,
            limits,
            None,
            sampled_now_ms,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn reserve_budget_within_ceiling_with_credit_at(
        &self,
        account: &str,
        estimated_usd: f64,
        strict: crate::paid_ceiling::StrictHoldInputs<'_>,
        daily_budget_usd: f64,
        limits: OverflowBudgetLimits<'_>,
        credit: Option<CreditGrantSpec<'_>>,
        sampled_now_ms: Option<u64>,
    ) -> Result<String, CeilingBudgetRefusal> {
        use crate::paid_ceiling::{AmountSource, ConvertedMicros};
        let micros = strict
            .strict_hold_micros()
            .ok_or(CeilingBudgetRefusal::NoStrictHold)?;
        let estimate = crate::paid_ceiling::usd_charge_to_micros(estimated_usd)
            .map_err(CeilingBudgetRefusal::Amount)?;
        let micros = micros.max(estimate.micros);
        let cap = limits
            .emergency_ceiling_usd
            .map(crate::paid_ceiling::usd_cap_to_micros)
            .transpose()
            .map_err(CeilingBudgetRefusal::Amount)?;
        let project = match (limits.project, self.paid_ceiling()) {
            (Some(project), Some(ceiling)) => ceiling
                .policy_for(project)
                .map_err(CeilingBudgetRefusal::Ceiling)?
                .map(|_| project.clone()),
            _ => None,
        };
        let now = sampled_now_ms.ok_or(CeilingBudgetRefusal::ClockUnavailable)?;
        let id = self.reserve_attempt_budget_with_credit_at(
            account,
            estimated_usd,
            daily_budget_usd,
            Some(now),
            limits.attempt,
            Some(StrictBudgetHold {
                micros,
                daily_budget_usd,
                project: project.clone(),
            }),
            cap.map(|amount| amount.micros),
            credit,
        )?;
        if let (Some(project), Some(ceiling)) = (project, self.paid_ceiling()) {
            let source = AmountSource::OverflowStrictHold {
                strict_micros: micros,
                legacy_estimate_usd: estimated_usd.to_string(),
                legacy_estimate_micros: estimate.micros,
            };
            if let Err(error) =
                ceiling.reserve_overflow(&project, &id, ConvertedMicros::exact(micros), source, now)
            {
                self.release_undispatched_budget_reservation(&id);
                return Err(CeilingBudgetRefusal::Ceiling(error));
            }
        }
        Ok(id)
    }

    /// Lanes 2.0 INT-06 (plan lane D5): the legacy overflow owner's draw on a
    /// project's overflow envelope. The strict integer hold is computed here
    /// from the attempt's inputs (`paid_ceiling::StrictHoldInputs`); an
    /// attempt without one (an unpriced model, a zero hold) is refused before
    /// the owner admits anything. The owner then admits against its own daily
    /// budget exactly as [`Self::reserve_budget`] does, and the admitted
    /// reservation draws the strict hold on the project envelope, never less
    /// than the owner's floating-point estimate converted upward. The receipt
    /// records the rounded authorized amount and both inputs. A ceiling
    /// refusal removes the owner's reservation before anything can be
    /// dispatched, so it charges nothing; an owner refusal never touches the
    /// ceiling. One wall-clock sample serves both owners.
    ///
    /// Project-only compatibility entry point. Serve loops also enforce the
    /// emergency ceiling through `reserve_budget_within_ceiling`.
    pub fn reserve_project_budget_within_ceiling(
        &self,
        ceiling: &crate::paid_ceiling::PaidCeilingAuthority,
        project: &crate::paid_ceiling::ProjectRef,
        account: &str,
        estimated_usd: f64,
        strict: crate::paid_ceiling::StrictHoldInputs<'_>,
        daily_budget_usd: f64,
    ) -> Result<CeilingBudgetReservation, CeilingBudgetRefusal> {
        use crate::paid_ceiling::{AmountSource, ConvertedMicros};
        let strict_hold_micros = strict
            .strict_hold_micros()
            .ok_or(CeilingBudgetRefusal::NoStrictHold)?;
        let estimate = crate::paid_ceiling::usd_charge_to_micros(estimated_usd)
            .map_err(CeilingBudgetRefusal::Amount)?;
        let amount = if strict_hold_micros >= estimate.micros {
            ConvertedMicros::exact(strict_hold_micros)
        } else {
            estimate
        };
        let source = AmountSource::OverflowStrictHold {
            strict_micros: strict_hold_micros,
            legacy_estimate_usd: estimated_usd.to_string(),
            legacy_estimate_micros: estimate.micros,
        };
        let now_ms =
            wall_millis_at(SystemTime::now()).ok_or(CeilingBudgetRefusal::ClockUnavailable)?;
        let Some(budget_reservation_id) =
            self.reserve_budget_at(account, estimated_usd, daily_budget_usd, Some(now_ms))
        else {
            return Err(CeilingBudgetRefusal::OverBudget);
        };
        match ceiling.reserve_overflow(project, &budget_reservation_id, amount, source, now_ms) {
            Ok(hold) => Ok(CeilingBudgetReservation {
                budget_reservation_id,
                project: project.clone(),
                hold,
            }),
            Err(error) => {
                self.release_undispatched_budget_reservation(&budget_reservation_id);
                Err(CeilingBudgetRefusal::Ceiling(error))
            }
        }
    }

    /// Settle a [`Self::reserve_budget_within_ceiling`] reservation. The owner
    /// settles first, exactly as [`Self::complete_budget_reservation`] does;
    /// the ceiling then consumes the owner's priced charge converted upward
    /// (the receipt records the rounding and the float as settled), or the
    /// FULL strict hold when the owner booked only its hold (no admissible
    /// actual), the charge cannot be converted, or the owner had already
    /// completed the reservation elsewhere. Missing evidence is never a
    /// release.
    pub fn complete_budget_reservation_within_ceiling(
        &self,
        ceiling: &crate::paid_ceiling::PaidCeilingAuthority,
        reservation: &CeilingBudgetReservation,
        actual: Option<BudgetActualUsage<'_>>,
    ) -> CeilingBudgetSettlement {
        use crate::paid_ceiling::OverflowCharge;
        let owner = self.complete_budget_reservation(&reservation.budget_reservation_id, actual);
        let charge = owner
            .as_ref()
            .filter(|settlement| !settlement.held)
            .and_then(|settlement| {
                crate::paid_ceiling::usd_charge_to_micros(settlement.cost_usd)
                    .ok()
                    .map(|amount| OverflowCharge::Priced {
                        amount,
                        legacy_cost_usd: settlement.cost_usd.to_string(),
                    })
            })
            .unwrap_or(OverflowCharge::Unknown);
        let ceiling = ceiling.settle_overflow(
            &reservation.project,
            &reservation.budget_reservation_id,
            charge,
        );
        CeilingBudgetSettlement { owner, ceiling }
    }

    /// Remove an overflow reservation that was never handed to a forwarder.
    /// Private on purpose: its one caller is
    /// [`Self::reserve_budget_within_ceiling`], between the owner's admission
    /// and its return, so no dispatch can have happened and nothing is owed —
    /// the owner's own positive release. Every other path completes a
    /// reservation through [`Self::complete_budget_reservation`].
    fn release_undispatched_budget_reservation(&self, reservation_id: &str) -> bool {
        let _disk = (!self.durable.is_null()).then(|| self.disk_lock.lock());
        let removed = {
            let mut data = self.inner.lock();
            let removed = data.budget_reservations.remove(reservation_id).is_some();
            if removed && !self.durable.is_null() {
                if let Err(error) = self.durable.persist(&data) {
                    // The durable copy still holds the reservation, which a
                    // restart books at its hold: conservative, never free.
                    warn!("Failed to persist an undispatched budget release: {error}");
                    self.pending.store(true, Ordering::Release);
                }
            }
            removed
        };
        if removed && self.durable.is_null() {
            self.persist();
        }
        removed
    }

    /// Snapshot of daily and all-time savings for the status endpoint and CLI.
    pub fn savings_snapshot(&self) -> SavingsSnapshot {
        let now_secs = epoch_secs_at(SystemTime::now());
        let today = now_secs.map(|now| {
            budget_day_key_for(now, self.budget_day_offset_secs.load(Ordering::Relaxed))
        });
        let week_ago = now_secs.map(|now| epoch_to_ymd(now.saturating_sub(7 * 86_400)));

        let data = self.inner.lock();

        let today_bucket = today
            .as_ref()
            .and_then(|today| data.global_daily.get(today))
            .cloned()
            .unwrap_or_default();

        let (week_input, week_output, week_cost) = week_ago
            .as_ref()
            .map(|week_ago| {
                data.global_daily
                    .iter()
                    .filter(|(k, _)| k.as_str() >= week_ago.as_str())
                    .fold((0u64, 0u64, 0f64), |(i, o, c), (_, b)| {
                        (i + b.input_tokens, o + b.output_tokens, c + b.api_cost_usd)
                    })
            })
            .unwrap_or_default();

        // Savings honesty: subtract SETTLED paid spend so the headline figure
        // is net of money actually spent on the overflow lane / classifier.
        let today_paid = today
            .as_ref()
            .and_then(|today| data.paid_spend_daily.get(today))
            .copied()
            .unwrap_or(0.0);
        let week_paid: f64 = week_ago
            .as_ref()
            .map(|week_ago| {
                data.paid_spend_daily
                    .iter()
                    .filter(|(k, _)| k.as_str() >= week_ago.as_str())
                    .map(|(_, value)| value)
                    .sum()
            })
            .unwrap_or(0.0);

        SavingsSnapshot {
            today_input: today_bucket.input_tokens,
            today_output: today_bucket.output_tokens,
            today_cost_usd: today_bucket.api_cost_usd,
            week_input,
            week_output,
            week_cost_usd: week_cost,
            all_time_input: data.all_time_input,
            all_time_output: data.all_time_output,
            all_time_cost_usd: data.all_time_cost_usd,
            today_paid_usd: today_paid,
            week_paid_usd: week_paid,
            all_time_paid_usd: data.all_time_paid_usd,
            today_net_usd: today_bucket.api_cost_usd - today_paid,
            week_net_usd: week_cost - week_paid,
            all_time_net_usd: data.all_time_cost_usd - data.all_time_paid_usd,
        }
    }

    // -----------------------------------------------------------------------
    // Persistence
    // -----------------------------------------------------------------------

    fn persist(&self) {
        // Signal the background writer thread; it will flush within ~100 ms.
        self.pending.store(true, Ordering::Release);
    }
}

/// N9/A2: the budget-window day key ("YYYY-MM-DD") for an epoch under a fixed
/// authorization-day offset (seconds). Offset 0 is raw UTC. The offset shifts the
/// day boundary so the paid-lane gate rolls on the operator's authorization day
/// rather than at UTC midnight (closing the A2 double-spend across the roll).
pub fn budget_day_key_for(epoch_secs: u64, offset_secs: i64) -> String {
    let shifted = i128::from(epoch_secs)
        .saturating_add(i128::from(offset_secs))
        .clamp(0, i128::from(u64::MAX));
    let shifted = u64::try_from(shifted).expect("shifted epoch was clamped into the u64 domain");
    epoch_to_ymd(shifted)
}

/// Convert Unix epoch seconds to "YYYY-MM-DD" (UTC) using Hinnant's civil_from_days.
fn epoch_to_ymd(secs: u64) -> String {
    let days =
        i64::try_from(secs / 86_400).expect("u64 epoch seconds divided into days always fits i64");
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}

fn write_to_disk(data: &StateData, path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
    let json = if data.unreadable_credit_rows.is_empty() {
        serde_json::to_vec_pretty(data)?
    } else {
        let mut value = serde_json::to_value(data)?;
        for (&key, row) in &data.unreadable_credit_rows {
            value[key] = row.clone();
        }
        serde_json::to_vec_pretty(&value)?
    };
    std::fs::write(&tmp, json)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Read + parse the JSON durable file, tolerating a missing/unreadable file by
/// starting fresh (preserves the pre-redb `load` semantics exactly).
fn load_json(path: &Path) -> StateData {
    if !path.exists() {
        return StateData::default();
    }
    match std::fs::read_to_string(path) {
        Ok(text) => decode_json_state(&text).unwrap_or_else(|e| {
            warn!("State file unreadable ({e}), starting fresh");
            StateData::default()
        }),
        Err(e) => {
            warn!("Cannot read state file ({e}), starting fresh");
            StateData::default()
        }
    }
}

fn decode_json_state(text: &str) -> serde_json::Result<StateData> {
    let original_error = match serde_json::from_str(text) {
        Ok(data) => return Ok(data),
        Err(error) => error,
    };
    let mut value: serde_json::Value = serde_json::from_str(text)?;
    let mut unreadable = HashMap::new();
    for key in ["credit_grant_spend", "credit_grant_metadata"] {
        let Some(row) = value.get_mut(key) else {
            continue;
        };
        let readable = match key {
            "credit_grant_spend" => deserialize_credit_grant_spend(&*row).is_ok(),
            _ => {
                serde_json::from_value::<HashMap<String, CreditGrantMetadata>>(row.clone()).is_ok()
            }
        };
        if !readable {
            unreadable.insert(key, std::mem::replace(row, serde_json::json!({})));
        }
    }
    if unreadable.is_empty() {
        return Err(original_error);
    }
    let mut data: StateData = serde_json::from_value(value)?;
    data.unreadable_credit_rows = unreadable;
    Ok(data)
}

// ---------------------------------------------------------------------------
// Durable-tier backend
// ---------------------------------------------------------------------------
//
// The durable tier persists only the long-lived state that must survive a
// restart (cooldowns, quota, cap estimates, savings, budget reservations,
// learned admission capacity). The ephemeral tier (in-flight burst windows,
// recent_429, runtime overrides — all `#[serde(skip)]` on `StateData`) is never
// written by either backend, so no failure signal is ever resurrected.
//
// JSON is the default backend: a whole-file atomic rewrite, unchanged from the
// original implementation. redb (behind the `redb` feature) replaces that with
// per-key writes into an embedded KV, so a single cooldown update commits only
// the `accounts` key instead of re-serializing the entire blob.

/// Logical durable keys under the per-key `kv` table (redb / sqlite). Kept in one
/// place so the encoder, decoder, and incremental cache agree on the field set.
///
/// The SQLite and redb tiers rebuild `StateData` from these keys ALONE on load
/// (`state.json` is re-imported only when a JSON-only binary left it
/// fresher), so a persisted `StateData` field that no key carries resets on
/// every restart. The guard test
/// `every_persisted_state_field_is_carried_by_a_durable_key` binds every
/// non-`serde(skip)` field to a key; composite keys (`all_time`,
/// `paid_spend`) are declared there by name. New keys are additive: an older
/// binary ignores an unknown kv row and never deletes it.
#[cfg(any(feature = "redb", feature = "sqlite"))]
const DURABLE_KEYS: [&str; 25] = [
    "accounts",
    "sticky",
    "quota",
    "rate_limits",
    "rate_limit_tombstones",
    "account_failures",
    "codex_resources",
    "cap_estimates",
    "pinned_account",
    "pinned_by_pool",
    "last_used_account",
    "last_used_by_pool",
    "recent_requests",
    "model_usage",
    "global_daily",
    "per_account_daily",
    "budget_reservations",
    "credit_grant_spend",
    "credit_grant_metadata",
    "all_time",
    "paid_spend",
    "learned_admission",
    "learned_capacity_rows",
    "persisted_at_ms",
    "schema_version",
];

/// Shape version of the `paid_spend` durable key (BEY-7283): the value is the
/// JSON tuple `[PAID_SPEND_SHAPE, paid_spend_daily, all_time_paid_usd]`. A row
/// in any other shape (an unknown version, or bytes that do not decode) is
/// never misread and never overwritten: it is HELD (see [`DurableHold`]). A
/// later shape bumps the version rather than reusing it.
#[cfg(any(feature = "redb", feature = "sqlite"))]
const PAID_SPEND_SHAPE: u32 = 1;

/// Why a stored durable key is held: this binary neither decodes nor rewrites
/// it (BEY-7283). Only the versioned `paid_spend` key can be held. Its fields
/// load at their defaults for this process, `persist` skips the key so the
/// stored bytes stay exactly as found (a rollback across a later shape bump
/// keeps the newer binary's figures instead of overwriting them with this
/// process's zero-based ones), and the load logs one warning naming the key
/// and this reason.
#[cfg(any(feature = "redb", feature = "sqlite"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DurableHold {
    /// A shape version this binary does not know (written by a later binary).
    UnknownShape { version: u64 },
    /// Bytes that decode as no shape this binary knows.
    Undecodable,
}

enum Durable {
    /// In-memory only (tests). Writes are no-ops.
    Null,
    /// Whole-file atomic JSON rewrite (default backend).
    Json { path: PathBuf },
    #[cfg(feature = "redb")]
    Redb(RedbBackend),
    #[cfg(feature = "sqlite")]
    Sqlite(Box<SqliteBackend>),
}

impl Durable {
    /// Open the durable tier for `path` (the JSON state file; the redb sibling
    /// lives beside it as `state.redb`).
    ///
    /// KNOWN LIMITATION — blocks promoting redb to the default backend, and the
    /// reason JSON stays default: redb takes a *cross-process exclusive* file
    /// lock, so only one process can own `state.redb` at a time. When a
    /// secondary process (e.g. `throttle status` / `doctor`, which call
    /// `StateStore::load` directly) opens it while the daemon holds the lock,
    /// `RedbBackend::open` fails with `DatabaseAlreadyOpen` and we fall back to
    /// reading `state.json`. But the daemon imports `state.json` only once (first
    /// run) and thereafter writes solely to `state.redb`, so that fallback read
    /// is STALE — it reports frozen account/quota/cooldown/savings state. A
    /// read-only / shared secondary open path must exist before redb can back
    /// multi-process reads. The stale case is therefore logged loudly (not
    /// silently downgraded as a benign "backend unavailable").
    fn open(path: &Path) -> Self {
        // SQLite (WAL) is preferred when compiled: unlike redb it supports one
        // writer + N reader processes with no cross-process exclusive lock, and
        // its columnar capacity tables make a key-format change a no-op.
        #[cfg(feature = "sqlite")]
        {
            match SqliteBackend::open(path) {
                Ok(backend) => return Durable::Sqlite(Box::new(backend)),
                Err(e) => warn!("sqlite durable backend unavailable ({e}); trying next tier"),
            }
        }
        #[cfg(feature = "redb")]
        {
            match RedbBackend::open(path) {
                Ok(backend) => return Durable::Redb(backend),
                Err(e) => {
                    if e.downcast_ref::<redb::DatabaseError>()
                        .is_some_and(|de| matches!(de, redb::DatabaseError::DatabaseAlreadyOpen))
                    {
                        warn!(
                            "state.redb is locked by another process (the daemon owns the \
                             durable tier); this process is reading possibly-stale state.json — \
                             account/quota/cooldown/savings figures may be out of date"
                        );
                    } else {
                        warn!("redb durable backend unavailable ({e}); using JSON");
                    }
                }
            }
        }
        Durable::Json {
            path: path.to_owned(),
        }
    }

    fn is_null(&self) -> bool {
        matches!(self, Durable::Null)
    }

    /// The keys this tier holds unread and unwritten (BEY-7283), sorted.
    #[cfg(all(test, any(feature = "redb", feature = "sqlite")))]
    fn held_keys(&self) -> Vec<(&'static str, DurableHold)> {
        let mut held: Vec<(&'static str, DurableHold)> = match self {
            #[cfg(feature = "redb")]
            Durable::Redb(backend) => backend.held.lock().iter().map(|(k, h)| (*k, *h)).collect(),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(backend) => backend.held.lock().iter().map(|(k, h)| (*k, *h)).collect(),
            _ => Vec::new(),
        };
        held.sort_by_key(|(key, _)| *key);
        held
    }

    fn load(&self) -> StateData {
        match self {
            Durable::Null => StateData::default(),
            Durable::Json { path } => load_json(path),
            #[cfg(feature = "redb")]
            Durable::Redb(backend) => backend.load(),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(backend) => backend.load(),
        }
    }

    fn persist(&self, data: &StateData) -> Result<()> {
        match self {
            Durable::Null => Ok(()),
            Durable::Json { path } => write_to_disk(data, path),
            #[cfg(feature = "redb")]
            Durable::Redb(backend) => backend.persist(data),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(backend) => backend.persist(data),
        }
    }

    /// Persist structured capacity rows for `pool` (upsert current value +
    /// delta-compressed timeseries append). No-op for every tier except sqlite.
    /// The current-value carry-over lives in `StateData.learned_capacity_rows`
    /// (read directly by `StateStore::structured_capacity`); this call exists so
    /// the sqlite tier can also record the `capacity_samples` TIMESERIES.
    fn set_structured_capacity(&self, pool: &str, rows: &[CapacityRow]) -> Result<()> {
        match self {
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(backend) => backend.set_structured_capacity(pool, rows),
            _ => {
                let _ = (pool, rows);
                Ok(())
            }
        }
    }

    /// Slow-cadence durable-tier maintenance (v0.6.12), run from the writer
    /// thread — NEVER from a request path. Sqlite tier only; every other tier is
    /// a no-op:
    ///
    /// * `prune_capacity_samples` — the batched age sweep over the
    ///   `capacity_samples` timeseries (see [`CAPACITY_SAMPLES_RETENTION_MS`]
    ///   for the reader inventory the window outlives). Returns rows pruned.
    fn prune_capacity_samples(&self, now_ms: u64) -> Result<u64> {
        match self {
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(backend) => backend.prune_capacity_samples(now_ms),
            _ => {
                let _ = now_ms;
                Ok(0)
            }
        }
    }

    /// Best-effort WAL truncation for the sqlite tier (no-op elsewhere): the
    /// automatic commit-time checkpoints are PASSIVE and never shrink
    /// `state.sqlite-wal`, so without this a long-lived daemon's WAL grows
    /// without bound.
    fn checkpoint_truncate_wal(&self) {
        match self {
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(backend) => backend.checkpoint_truncate_wal(),
            _ => {}
        }
    }
}

#[cfg(feature = "redb")]
use redb::{Database, ReadableTable, ReadableTableMetadata, TableDefinition};

#[cfg(feature = "redb")]
const STATE_TABLE: TableDefinition<&str, &[u8]> = TableDefinition::new("state");

/// Serialize each persisted `StateData` field to its own key's bytes. Uses the
/// existing serde impls, so `#[serde(skip)]` ephemeral fields are omitted
/// automatically (never persisted).
#[cfg(any(feature = "redb", feature = "sqlite"))]
fn encode_durable(data: &StateData) -> Result<Vec<(&'static str, Vec<u8>)>> {
    Ok(vec![
        ("accounts", serde_json::to_vec(&data.accounts)?),
        ("sticky", serde_json::to_vec(&data.sticky)?),
        ("quota", serde_json::to_vec(&data.quota)?),
        ("rate_limits", serde_json::to_vec(&data.rate_limits)?),
        (
            "rate_limit_tombstones",
            serde_json::to_vec(&data.rate_limit_tombstones)?,
        ),
        (
            "account_failures",
            serde_json::to_vec(&data.account_failures)?,
        ),
        (
            "codex_resources",
            serde_json::to_vec(&data.codex_resources)?,
        ),
        ("cap_estimates", serde_json::to_vec(&data.cap_estimates)?),
        ("pinned_account", serde_json::to_vec(&data.pinned_account)?),
        ("pinned_by_pool", serde_json::to_vec(&data.pinned_by_pool)?),
        (
            "last_used_account",
            serde_json::to_vec(&data.last_used_account)?,
        ),
        (
            "last_used_by_pool",
            serde_json::to_vec(&data.last_used_by_pool)?,
        ),
        (
            "recent_requests",
            serde_json::to_vec(&data.recent_requests)?,
        ),
        ("model_usage", serde_json::to_vec(&data.model_usage)?),
        ("global_daily", serde_json::to_vec(&data.global_daily)?),
        (
            "per_account_daily",
            serde_json::to_vec(&data.per_account_daily)?,
        ),
        (
            "budget_reservations",
            serde_json::to_vec(&data.budget_reservations)?,
        ),
        (
            "credit_grant_spend",
            encode_credit_row(data, "credit_grant_spend", &data.credit_grant_spend)?,
        ),
        (
            "credit_grant_metadata",
            encode_credit_row(data, "credit_grant_metadata", &data.credit_grant_metadata)?,
        ),
        (
            "all_time",
            serde_json::to_vec(&(
                data.all_time_input,
                data.all_time_output,
                data.all_time_cost_usd,
            ))?,
        ),
        ("paid_spend", encode_paid_spend(data)?),
        (
            "learned_admission",
            serde_json::to_vec(&data.learned_admission)?,
        ),
        (
            "learned_capacity_rows",
            serde_json::to_vec(&data.learned_capacity_rows)?,
        ),
        (
            "persisted_at_ms",
            serde_json::to_vec(&data.persisted_at_ms)?,
        ),
        ("schema_version", serde_json::to_vec(&data.schema_version)?),
    ])
}

/// The `paid_spend` row (BEY-7283): `[PAID_SPEND_SHAPE, paid_spend_daily,
/// all_time_paid_usd]`.
#[cfg(any(feature = "redb", feature = "sqlite"))]
fn encode_paid_spend(data: &StateData) -> Result<Vec<u8>> {
    Ok(serde_json::to_vec(&(
        PAID_SPEND_SHAPE,
        &data.paid_spend_daily,
        data.all_time_paid_usd,
    ))?)
}

#[cfg(any(feature = "redb", feature = "sqlite"))]
fn encode_credit_row<T: Serialize>(
    data: &StateData,
    key: &str,
    decoded: &T,
) -> serde_json::Result<Vec<u8>> {
    match data.unreadable_credit_rows.get(key) {
        Some(row) => serde_json::to_vec(row),
        None => serde_json::to_vec(decoded),
    }
}

/// Decode the `paid_spend` row. Only the shape this binary knows is applied;
/// anything else is held (fail closed, see [`DurableHold`]).
#[cfg(any(feature = "redb", feature = "sqlite"))]
fn decode_paid_spend(data: &mut StateData, bytes: &[u8]) -> Option<DurableHold> {
    if let Ok((PAID_SPEND_SHAPE, daily, all_time_paid)) =
        serde_json::from_slice::<(u32, HashMap<String, f64>, f64)>(bytes)
    {
        data.paid_spend_daily = daily;
        data.all_time_paid_usd = all_time_paid;
        return None;
    }
    let version = serde_json::from_slice::<serde_json::Value>(bytes)
        .ok()
        .and_then(|row| row.get(0).and_then(serde_json::Value::as_u64));
    Some(match version {
        Some(version) if version != u64::from(PAID_SPEND_SHAPE) => {
            DurableHold::UnknownShape { version }
        }
        _ => DurableHold::Undecodable,
    })
}

/// Inverse of `encode_durable` for a single key. A corrupt or unknown
/// unversioned key leaves that field at its default rather than failing the
/// whole load (and the next persist rewrites it). A versioned key in a shape
/// this binary does not know returns the reason it is held instead: the
/// caller must then never rewrite that key.
#[cfg(any(feature = "redb", feature = "sqlite"))]
fn apply_durable(data: &mut StateData, key: &str, bytes: &[u8]) -> Option<DurableHold> {
    macro_rules! set {
        ($field:ident) => {
            if let Ok(v) = serde_json::from_slice(bytes) {
                data.$field = v;
            }
        };
    }
    match key {
        "accounts" => set!(accounts),
        "sticky" => set!(sticky),
        "quota" => set!(quota),
        "rate_limits" => set!(rate_limits),
        "rate_limit_tombstones" => set!(rate_limit_tombstones),
        "account_failures" => set!(account_failures),
        "codex_resources" => set!(codex_resources),
        "cap_estimates" => set!(cap_estimates),
        "pinned_account" => set!(pinned_account),
        "pinned_by_pool" => set!(pinned_by_pool),
        "last_used_account" => set!(last_used_account),
        "last_used_by_pool" => set!(last_used_by_pool),
        "recent_requests" => set!(recent_requests),
        "model_usage" => set!(model_usage),
        "global_daily" => set!(global_daily),
        "per_account_daily" => set!(per_account_daily),
        "budget_reservations" => set!(budget_reservations),
        "credit_grant_spend" => {
            let Some(spend) = decode_credit_grant_spend(bytes) else {
                return Some(DurableHold::Undecodable);
            };
            data.credit_grant_spend = spend;
        }
        "credit_grant_metadata" => {
            let Ok(metadata) = serde_json::from_slice(bytes) else {
                return Some(DurableHold::Undecodable);
            };
            data.credit_grant_metadata = metadata;
        }
        "all_time" => {
            if let Ok((i, o, c)) = serde_json::from_slice::<(u64, u64, f64)>(bytes) {
                data.all_time_input = i;
                data.all_time_output = o;
                data.all_time_cost_usd = c;
            }
        }
        "paid_spend" => return decode_paid_spend(data, bytes),
        "learned_admission" => set!(learned_admission),
        "learned_capacity_rows" => set!(learned_capacity_rows),
        "persisted_at_ms" => set!(persisted_at_ms),
        "schema_version" => set!(schema_version),
        _ => {}
    }
    None
}

/// Apply one stored key during a backend load, recording (and logging once)
/// a held key so the backend's `persist` never rewrites it.
#[cfg(any(feature = "redb", feature = "sqlite"))]
fn apply_loaded_key(
    data: &mut StateData,
    held: &mut HashMap<&'static str, DurableHold>,
    key: &'static str,
    bytes: &[u8],
) {
    if let Some(hold) = apply_durable(data, key, bytes) {
        if matches!(key, "credit_grant_spend" | "credit_grant_metadata") {
            // Non-JSON bytes remain intact in the database. Null gives the
            // JSON-only reader an unreadable row on a subsequent downgrade.
            data.unreadable_credit_rows.insert(
                key,
                serde_json::from_slice(bytes).unwrap_or(serde_json::Value::Null),
            );
        }
        warn!(
            key,
            ?hold,
            "durable key held: stored in a shape this binary does not read; its figures \
             start from the default in this process and the stored row is never rewritten \
             (BEY-7283)"
        );
        held.insert(key, hold);
    }
}

/// The encoded keys `persist` must write: changed since the last commit and
/// not held.
#[cfg(any(feature = "redb", feature = "sqlite"))]
fn changed_unheld_keys(
    encoded: Vec<(&'static str, Vec<u8>)>,
    cache: &HashMap<&'static str, Vec<u8>>,
    held: &HashMap<&'static str, DurableHold>,
) -> Vec<(&'static str, Vec<u8>)> {
    encoded
        .into_iter()
        .filter(|(k, _)| !held.contains_key(k))
        .filter(|(k, v)| cache.get(*k).map(|c| c != v).unwrap_or(true))
        .collect()
}

/// Map a borrowed key read back from the durable tier to its `'static` canonical
/// spelling, so it can key the incremental write cache.
#[cfg(any(feature = "redb", feature = "sqlite"))]
fn static_key(key: &str) -> Option<&'static str> {
    DURABLE_KEYS.iter().copied().find(|&k| k == key)
}

/// Embedded per-key durable backend (redb). Reads reconstruct `StateData` from
/// the `state` table; writes commit only the keys whose serialized bytes
/// changed since the last persist.
#[cfg(feature = "redb")]
struct RedbBackend {
    db: Database,
    /// Last-committed bytes per logical key. Only fields whose bytes differ are
    /// re-written, so steady-state churn touches one key, not the whole blob.
    cache: Mutex<HashMap<&'static str, Vec<u8>>>,
    /// Keys found at load in a shape this binary does not read; never
    /// rewritten (BEY-7283, see [`DurableHold`]). Locked after `cache`.
    held: Mutex<HashMap<&'static str, DurableHold>>,
}

#[cfg(feature = "redb")]
impl RedbBackend {
    /// The redb database lives beside the JSON state file (e.g. `state.redb`),
    /// so the `load(state.json)` call site is unchanged.
    fn redb_path(json_path: &Path) -> PathBuf {
        json_path.with_extension("redb")
    }

    fn open(json_path: &Path) -> Result<Self> {
        let path = Self::redb_path(json_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let db = Database::create(&path)?;
        let backend = Self {
            db,
            cache: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
        };
        // First-run import: seed the durable tier from an existing legacy JSON
        // state file exactly once (the JSON file is left in place, not deleted).
        if backend.is_empty()? && json_path.exists() {
            backend.persist(&load_json(json_path))?;
        }
        Ok(backend)
    }

    fn is_empty(&self) -> Result<bool> {
        let txn = self.db.begin_read()?;
        match txn.open_table(STATE_TABLE) {
            Ok(table) => Ok(table.len()? == 0),
            // Table not created yet ⇒ nothing persisted.
            Err(_) => Ok(true),
        }
    }

    fn load(&self) -> StateData {
        let mut data = StateData::default();
        let mut cache = self.cache.lock();
        let mut held = self.held.lock();
        let Ok(txn) = self.db.begin_read() else {
            return data;
        };
        let Ok(table) = txn.open_table(STATE_TABLE) else {
            return data;
        };
        let Ok(iter) = table.iter() else {
            return data;
        };
        for (k, v) in iter.flatten() {
            if let Some(key) = static_key(k.value()) {
                let bytes = v.value().to_vec();
                apply_loaded_key(&mut data, &mut held, key, &bytes);
                // Seed the cache so an unchanged field is not rewritten on the
                // first persist after load.
                cache.insert(key, bytes);
            }
        }
        data
    }

    fn persist(&self, data: &StateData) -> Result<()> {
        let encoded = encode_durable(data)?;
        let mut cache = self.cache.lock();
        let changed = changed_unheld_keys(encoded, &cache, &self.held.lock());
        if changed.is_empty() {
            return Ok(());
        }
        let txn = self.db.begin_write()?;
        {
            let mut table = txn.open_table(STATE_TABLE)?;
            for (k, v) in &changed {
                table.insert(*k, v.as_slice())?;
            }
        }
        txn.commit()?;
        for (k, v) in changed {
            cache.insert(k, v);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// SQLite durable backend (feature `sqlite`)
// ---------------------------------------------------------------------------

#[cfg(feature = "sqlite")]
use rusqlite::{Connection, OptionalExtension};

/// Age-based retention for the `capacity_samples` timeseries (sqlite tier).
///
/// EVERY reader of `capacity_samples`, enumerated so this constant provably
/// outlives all of them:
///
///  1. `SqliteBackend::set_structured_capacity` — the delta-compression lookup
///     (`ORDER BY ts_ms DESC LIMIT 1` per `(pool, account, family)`), which
///     needs only the NEWEST row per key. The prune keeps that row
///     unconditionally (the `EXISTS newer` arm), so this reader is safe at ANY
///     retention age.
///  2. The `delta_compression_collapses_identical_samples` test's `COUNT(*)`
///     (test-only).
///
/// No production read path consumes the history (warm-start reads
/// `learned_admission` / the kv `learned_capacity_rows`, not this table) — the
/// history exists for operator diagnostics. The longest operator-facing window
/// in the system is the provider 7-day quota window, so retention is pinned at
/// 2x that: 14 days. Live evidence motivating the sweep: 937k rows accumulated
/// in 3 days (~47 MB/day) with NO delete path anywhere.
#[cfg(feature = "sqlite")]
const CAPACITY_SAMPLES_RETENTION_MS: i64 = 14 * 24 * 60 * 60 * 1000;

/// Rows deleted per DELETE statement by `prune_capacity_samples` — a few
/// thousand per batch, looping, so a large backlog (the live 937k-row table)
/// is reclaimed without one unbounded statement holding the write connection.
#[cfg(feature = "sqlite")]
const CAPACITY_SAMPLES_PRUNE_BATCH: usize = 2000;

/// Structured, format-independent durable tier backed by SQLite in WAL mode.
///
/// Two roles:
/// - A per-key `kv` mirror of `StateData` (same design as the redb backend), so
///   ALL state persists and a JSON install imports cleanly on first run.
/// - Structured capacity tables — `learned_admission` (current value) and
///   `capacity_samples` (a delta-compressed timeseries) — that store capacity as
///   `(pool, account, family)` COLUMNS. The opaque `account|family` composite is
///   re-minted from these columns at warm-start with the CURRENT admission key,
///   so a future key-format change can never orphan learned capacity. This is
///   the property JSON/redb (which round-trip the composite string verbatim)
///   cannot provide.
///
/// WAL gives one writer + N reader PROCESSES with no cross-process exclusive
/// lock, so `open_read_only` lets the CLI/monitor read committed state without
/// the stale-fallback problem that keeps redb from being the default backend.
#[cfg(feature = "sqlite")]
struct SqliteBackend {
    /// Single writer connection (the daemon). Guarded so the 100ms writer thread
    /// and the 30s structured-capacity persister serialize their transactions.
    write: Mutex<Connection>,
    /// Last-committed bytes per logical kv key — only changed fields are
    /// rewritten, mirroring the redb incremental-write cache.
    cache: Mutex<HashMap<&'static str, Vec<u8>>>,
    /// Keys found at load in a shape this binary does not read; never
    /// rewritten (BEY-7283, see [`DurableHold`]). Locked after `cache`.
    held: Mutex<HashMap<&'static str, DurableHold>>,
    /// The JSON state file this backend mirrors. Every persist WRITES THROUGH to
    /// it so a downgrade to a JSON-only binary reads current (not frozen) state,
    /// and `open` re-imports it when a JSON-only binary left it fresher than the
    /// sqlite db — the two guards that stop a backend switch from silently
    /// discarding whatever was learned under the other tier.
    json_path: PathBuf,
}

#[cfg(feature = "sqlite")]
impl SqliteBackend {
    /// The SQLite database lives beside the JSON state file (e.g. `state.sqlite`),
    /// so the `load(state.json)` call site is unchanged.
    fn sqlite_path(json_path: &Path) -> PathBuf {
        json_path.with_extension("sqlite")
    }

    /// Read-write open (the daemon). Configures WAL, runs migrations, and imports
    /// an existing `state.json` on first run OR whenever a JSON-only binary wrote
    /// a fresher `state.json` since this backend last committed (detected via
    /// `persisted_at_ms`), so switching binaries never discards learned state.
    fn open(json_path: &Path) -> Result<Self> {
        let path = Self::sqlite_path(json_path);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        ensure().map_err(|error| anyhow::anyhow!("crypto_init: {error}"))?;
        let conn = Connection::open(&path)?;
        Self::configure(&conn)?;
        Self::migrate(&conn)?;
        let backend = Self {
            write: Mutex::new(conn),
            cache: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
            json_path: json_path.to_owned(),
        };
        // Import from state.json when (a) first run (kv empty) or (b) a JSON-only
        // binary ran since and left state.json fresher than our last commit. The
        // JSON file is left in place, never deleted. Both the kv mirror and the
        // structured capacity table are seeded so nothing is lost, and the import
        // consumes ALREADY-SPLIT columns (`learned_capacity_rows`) — never a
        // composite key — so `state.rs` holds no admission-key grammar.
        if json_path.exists() {
            let empty = backend.kv_is_empty()?;
            let mut json = load_json(json_path);
            let kv_persisted_at_ms = if empty { 0 } else { backend.persisted_at_ms()? };
            let stale = !empty && json.persisted_at_ms > kv_persisted_at_ms;
            if empty || stale {
                if stale {
                    let previous = backend.load();
                    json.unreadable_credit_rows
                        .extend(previous.unreadable_credit_rows);
                }
                backend.persist(&json)?;
                backend.import_structured(&json)?;
            } else if kv_persisted_at_ms != 0
                && json.persisted_at_ms == kv_persisted_at_ms
                && backend.seed_paid_spend_if_absent(&json)?
            {
                tracing::info!(
                    all_time_paid_usd = json.all_time_paid_usd,
                    days = json.paid_spend_daily.len(),
                    "seeded the paid_spend key from the write-through state.json (BEY-7283 upgrade)"
                );
            }
        }
        Ok(backend)
    }

    /// BEY-7283 upgrade seed, seed-if-absent. A kv mirror written before the
    /// `paid_spend` key existed has no row, while the write-through
    /// `state.json` carries the last process's in-memory paid figures. The
    /// caller seeds only when both `persisted_at_ms` stamps agree (one persist
    /// wrote both, so `state.json` IS the last committed state) and nonzero.
    /// An existing row of any shape is never replaced, and there is no kv
    /// value to add to, so nothing is counted twice. Returns whether a row was
    /// inserted.
    fn seed_paid_spend_if_absent(&self, json: &StateData) -> Result<bool> {
        let value = encode_paid_spend(json)?;
        let conn = self.write.lock();
        let inserted = conn.execute(
            "INSERT INTO kv(key, value) VALUES('paid_spend', ?1)
             ON CONFLICT(key) DO NOTHING",
            rusqlite::params![value],
        )?;
        Ok(inserted == 1)
    }

    /// The `persisted_at_ms` last committed to the kv mirror (`0` if unset).
    fn persisted_at_ms(&self) -> Result<u64> {
        let conn = self.write.lock();
        let bytes: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM kv WHERE key='persisted_at_ms'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(bytes
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or(0))
    }

    /// Read-only open (CLI / monitor). Never migrates, imports, or writes — it
    /// just reads committed state through the WAL, so it never contends with the
    /// daemon's writer and never reads stale data.
    #[cfg(test)]
    fn open_read_only(json_path: &Path) -> Result<Self> {
        use rusqlite::OpenFlags;
        let path = Self::sqlite_path(json_path);
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(std::time::Duration::from_millis(5000))?;
        Ok(Self {
            write: Mutex::new(conn),
            cache: Mutex::new(HashMap::new()),
            held: Mutex::new(HashMap::new()),
            json_path: json_path.to_owned(),
        })
    }

    fn configure(conn: &Connection) -> Result<()> {
        // execute_batch ignores result rows (PRAGMA journal_mode returns one).
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA busy_timeout=5000;",
        )?;
        Ok(())
    }

    fn migrate(conn: &Connection) -> Result<()> {
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS kv(key TEXT PRIMARY KEY, value BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS learned_admission(
                 pool TEXT NOT NULL, account TEXT NOT NULL, family TEXT NOT NULL,
                 limit_c REAL NOT NULL, rpm REAL NOT NULL, updated_ms INTEGER NOT NULL,
                 PRIMARY KEY(pool, account, family));
             CREATE TABLE IF NOT EXISTS capacity_samples(
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 ts_ms INTEGER NOT NULL, pool TEXT NOT NULL, account TEXT NOT NULL,
                 family TEXT NOT NULL, limit_c REAL NOT NULL, rpm REAL NOT NULL);
             CREATE INDEX IF NOT EXISTS ix_cap
                 ON capacity_samples(pool, account, family, ts_ms DESC);",
        )?;
        Ok(())
    }

    fn kv_is_empty(&self) -> Result<bool> {
        let conn = self.write.lock();
        let n: i64 = conn.query_row("SELECT COUNT(*) FROM kv", [], |r| r.get(0))?;
        Ok(n == 0)
    }

    fn load(&self) -> StateData {
        let mut data = StateData::default();
        // Lock order (cache, held, then write) matches `persist` to avoid
        // deadlock.
        let mut cache = self.cache.lock();
        let mut held = self.held.lock();
        let conn = self.write.lock();
        let Ok(mut stmt) = conn.prepare("SELECT key, value FROM kv") else {
            return data;
        };
        let Ok(rows) = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        }) else {
            return data;
        };
        for row in rows.flatten() {
            let (k, v) = row;
            if let Some(key) = static_key(&k) {
                apply_loaded_key(&mut data, &mut held, key, &v);
                cache.insert(key, v);
            }
        }
        data
    }

    fn persist(&self, data: &StateData) -> Result<()> {
        let encoded = encode_durable(data)?;
        let mut cache = self.cache.lock();
        let changed = changed_unheld_keys(encoded, &cache, &self.held.lock());
        if changed.is_empty() {
            return Ok(());
        }
        let mut conn = self.write.lock();
        let txn = conn.transaction()?;
        for (k, v) in &changed {
            txn.execute(
                "INSERT INTO kv(key, value) VALUES(?1, ?2)
                 ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                rusqlite::params![k, v],
            )?;
        }
        txn.commit()?;
        for (k, v) in changed {
            cache.insert(k, v);
        }
        drop(conn);
        drop(cache);
        // Write through to state.json so a later downgrade to a JSON-only binary
        // reads current state instead of the frozen first-import snapshot. Same
        // whole-file cost as the default JSON tier; only runs when a field
        // actually changed. A failure here must not fail the sqlite commit (the
        // authoritative store already succeeded), so it is logged, not returned.
        if let Err(e) = write_to_disk(data, &self.json_path) {
            warn!("sqlite write-through to {:?} failed: {e}", self.json_path);
        }
        Ok(())
    }

    /// Read the structured capacity rows for `pool`. `family == ""` in the table
    /// (account-wide / imported) surfaces as `None`.
    #[cfg(test)]
    fn structured_capacity(&self, pool: &str) -> Vec<CapacityRow> {
        let conn = self.write.lock();
        let mut out = Vec::new();
        let Ok(mut stmt) = conn
            .prepare("SELECT account, family, limit_c, rpm FROM learned_admission WHERE pool=?1")
        else {
            return out;
        };
        let Ok(rows) = stmt.query_map([pool], |r| {
            let account: String = r.get(0)?;
            let family: String = r.get(1)?;
            Ok((
                account,
                if family.is_empty() {
                    None
                } else {
                    Some(family)
                },
                r.get::<_, f64>(2)?,
                r.get::<_, f64>(3)?,
            ))
        }) else {
            return out;
        };
        out.extend(rows.flatten());
        out
    }

    /// Upsert each row's current value and append a delta-compressed timeseries
    /// sample (only when the value moved beyond an epsilon, or >= 60s elapsed
    /// since the last sample for that key — bounding write volume).
    fn set_structured_capacity(&self, pool: &str, rows: &[CapacityRow]) -> Result<()> {
        let sampled_now_ms = wall_millis_at(SystemTime::now())
            .ok_or_else(|| anyhow::anyhow!("invalid wall clock for capacity sample"))?;
        self.set_structured_capacity_at(pool, rows, sampled_now_ms)
    }

    fn set_structured_capacity_at(
        &self,
        pool: &str,
        rows: &[CapacityRow],
        sampled_now_ms: u64,
    ) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let now = durable_timestamp_i64(sampled_now_ms)?;
        let mut conn = self.write.lock();
        let txn = conn.transaction()?;
        for (account, family, limit, rpm) in rows {
            let fam = family.as_deref().unwrap_or("");
            txn.execute(
                "INSERT INTO learned_admission(pool, account, family, limit_c, rpm, updated_ms)
                 VALUES(?1,?2,?3,?4,?5,?6)
                 ON CONFLICT(pool,account,family)
                 DO UPDATE SET limit_c=excluded.limit_c, rpm=excluded.rpm, updated_ms=excluded.updated_ms",
                rusqlite::params![pool, account, fam, limit, rpm, now],
            )?;
            let last: Option<(f64, f64, i64)> = txn
                .query_row(
                    "SELECT limit_c, rpm, ts_ms FROM capacity_samples
                     WHERE pool=?1 AND account=?2 AND family=?3 ORDER BY ts_ms DESC LIMIT 1",
                    rusqlite::params![pool, account, fam],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?;
            let append = match last {
                None => true,
                Some((l, r, ts)) => {
                    (l - limit).abs() > 1e-6
                        || (r - rpm).abs() > 1e-6
                        || capacity_sample_is_due(now, ts)
                }
            };
            if append {
                txn.execute(
                    "INSERT INTO capacity_samples(ts_ms, pool, account, family, limit_c, rpm)
                     VALUES(?1,?2,?3,?4,?5,?6)",
                    rusqlite::params![now, pool, account, fam, limit, rpm],
                )?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Seed the structured tables from `data.learned_capacity_rows` — the
    /// ALREADY-SPLIT `(account, family)` columns the proxy writes. `state.rs`
    /// deliberately performs NO composite-key parsing: the admission-key grammar
    /// lives only proxy-side (`split_admission_key`), so this tier can never
    /// disagree with the warm-start path about what a `|`-suffix means. A legacy
    /// file that predates `learned_capacity_rows` (composite `learned_admission`
    /// only) imports nothing here; its composite map is preserved verbatim in the
    /// kv mirror and reconciled proxy-side at warm-start, then the 30s persister
    /// writes the columns for every subsequent run.
    fn import_structured(&self, data: &StateData) -> Result<()> {
        let sampled_now_ms = wall_millis_at(SystemTime::now())
            .ok_or_else(|| anyhow::anyhow!("invalid wall clock for capacity import"))?;
        self.import_structured_at(data, sampled_now_ms)
    }

    fn import_structured_at(&self, data: &StateData, sampled_now_ms: u64) -> Result<()> {
        let now = durable_timestamp_i64(sampled_now_ms)?;
        let mut conn = self.write.lock();
        let txn = conn.transaction()?;
        for (pool, rows) in &data.learned_capacity_rows {
            for (account, family, limit, rpm) in rows {
                let fam = family.as_deref().unwrap_or("");
                txn.execute(
                    "INSERT INTO learned_admission(pool, account, family, limit_c, rpm, updated_ms)
                     VALUES(?1,?2,?3,?4,?5,?6)
                     ON CONFLICT(pool,account,family)
                     DO UPDATE SET limit_c=excluded.limit_c, rpm=excluded.rpm, updated_ms=excluded.updated_ms",
                    rusqlite::params![pool, account, fam, limit, rpm, now],
                )?;
                txn.execute(
                    "INSERT INTO capacity_samples(ts_ms, pool, account, family, limit_c, rpm)
                     VALUES(?1,?2,?3,?4,?5,?6)",
                    rusqlite::params![now, pool, account, fam, limit, rpm],
                )?;
            }
        }
        txn.commit()?;
        Ok(())
    }

    /// Batched age-based retention for the `capacity_samples` timeseries.
    ///
    /// Deletes rows older than [`CAPACITY_SAMPLES_RETENTION_MS`] EXCEPT the
    /// newest row per `(pool, account, family)` key — the delta-compression
    /// lookup in `set_structured_capacity` compares against that row, and
    /// keeping it preserves compression for a key whose value has been stable
    /// longer than the retention window (deleting it would only cost one
    /// re-appended row, but there is no reason to churn). At most
    /// [`CAPACITY_SAMPLES_PRUNE_BATCH`] rows go per DELETE statement; the loop
    /// exits as soon as a batch comes back short, so it terminates even while
    /// concurrent appends land between batches (appends are NEWER than the
    /// cutoff by construction). `now_ms` is an input so tests inject the clock.
    ///
    /// Runs on the state writer thread's slow maintenance cadence (minutes) —
    /// never on the request path.
    fn prune_capacity_samples(&self, now_ms: u64) -> Result<u64> {
        let now_ms = durable_timestamp_i64(now_ms)?;
        let cutoff = now_ms.saturating_sub(CAPACITY_SAMPLES_RETENTION_MS);
        let mut total = 0u64;
        loop {
            // Lock per batch (not across the loop) so the 100ms kv flusher and
            // the 30s capacity persister interleave with a long backlog drain.
            let n = {
                let conn = self.write.lock();
                conn.execute(
                    "DELETE FROM capacity_samples WHERE id IN (
                         SELECT s.id FROM capacity_samples s
                         WHERE s.ts_ms < ?1
                           AND EXISTS (
                               SELECT 1 FROM capacity_samples n
                               WHERE n.pool = s.pool AND n.account = s.account
                                 AND n.family = s.family AND n.ts_ms > s.ts_ms)
                         LIMIT ?2)",
                    rusqlite::params![
                        cutoff,
                        i64::try_from(CAPACITY_SAMPLES_PRUNE_BATCH)
                            .expect("capacity prune batch fits SQLite signed LIMIT")
                    ],
                )?
            };
            total = total.saturating_add(
                u64::try_from(n).expect("SQLite affected-row count fits the public u64 report"),
            );
            if n < CAPACITY_SAMPLES_PRUNE_BATCH {
                break;
            }
        }
        Ok(total)
    }

    /// Best-effort `wal_checkpoint(TRUNCATE)` under a SHORT busy timeout.
    ///
    /// SQLite's automatic commit-time checkpoints are PASSIVE: they copy frames
    /// into the main db but never shrink `state.sqlite-wal`, so a long-lived
    /// daemon's WAL only ever grows (the ledger tier demonstrated the same
    /// failure at 513 MB). TRUNCATE must wait for concurrent readers (CLI /
    /// monitor read-only opens) to clear; the 100 ms budget means a pinned
    /// snapshot makes this attempt a no-op rather than a stall — the write
    /// connection's mutex is held here, so a slow checkpoint would queue every
    /// real writer behind it. The configured 5000 ms timeout (`configure`) is
    /// restored before the lock drops.
    fn checkpoint_truncate_wal(&self) {
        let conn = self.write.lock();
        let _ = conn.busy_timeout(std::time::Duration::from_millis(100));
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
        let _ = conn.busy_timeout(std::time::Duration::from_millis(5000));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn assert_status_body_cache_counter_fresh(sabotage_unstamped_wait: bool) {
        use crate::refusal_taxonomy::{local_429_reason_snapshot, Local429Reason};
        use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};

        // Keep the two twins from sharing their process-global counter changes.
        static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        let _serial = SERIAL.lock().await;
        let directory = tempfile::tempdir().unwrap();
        let paths = RuntimePaths::from_roots(
            &PRODUCTION_IDENTITY,
            directory.path().join("config"),
            directory.path().join("data"),
        );
        let tokens =
            throttle_base::ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths)
                .unwrap();
        let config = crate::config::Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: crate::config::ServerConfig {
                remote_key: Some("status-cache-test".into()),
                ..Default::default()
            },
            accounts: Vec::new(),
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
        };
        let state = StateStore::new_empty();
        let runtime = Arc::new(crate::proxy::Runtime::new());
        let app =
            crate::proxy::create_control_app_with_tokens(config, state.clone(), &runtime, &tokens)
                .unwrap();
        // Serve the real control app on a loopback listener, the same shape
        // the crate's other in-process route tests use; the crate carries no
        // tower test utilities.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        let client = reqwest::Client::new();
        let poll = |path: &'static str| {
            let client = client.clone();
            let base = base.clone();
            async move {
                let response = client
                    .get(format!("{base}{path}"))
                    .header("authorization", "Bearer status-cache-test")
                    .send()
                    .await
                    .unwrap();
                assert_eq!(response.status(), reqwest::StatusCode::OK);
                response.json::<serde_json::Value>().await.unwrap()
            }
        };
        let counter = |body: &serde_json::Value| {
            body["local_429_reasons"]["lanes_binding_wait"]
                .as_u64()
                .unwrap()
        };
        // Exercise both cache keys through the real authenticated handlers.
        // A cached body must change on the next poll, without waiting for TTL.
        for path in ["/status", "/pools/claude/status"] {
            let start = std::time::Instant::now();
            let before = poll(path).await;
            let stamp = state.mutation_stamp();
            let raw_before =
                local_429_reason_snapshot("claude")[Local429Reason::LanesBindingWait.index()];
            if sabotage_unstamped_wait {
                // The pre-repair call: publishes the real counter but leaves
                // the cache stamp unchanged. No production sabotage switch.
                crate::refusal_taxonomy::record_local_429_reason(
                    "claude",
                    Local429Reason::LanesBindingWait,
                );
            } else {
                state
                    .scoped("claude")
                    .record_local_429_reason("claude", Local429Reason::LanesBindingWait);
            }
            let raw_after =
                local_429_reason_snapshot("claude")[Local429Reason::LanesBindingWait.index()];
            assert!(raw_after > raw_before, "the wait was recorded");
            let after = poll(path).await;
            // Refuse an expired-cache run rather than letting TTL hide the
            // sabotage. This is a deadline check, never a sleep or retry.
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "cache TTL expired during the detector"
            );
            assert!(
                counter(&after) > counter(&before) && counter(&after) >= raw_after,
                "status body cache served a counter older than the last wait"
            );
            assert!(
                state.mutation_stamp() > stamp,
                "the wait advances the stamp"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn the_status_body_cache_never_serves_a_counter_older_than_the_last_wait() {
        assert_status_body_cache_counter_fresh(false).await;
    }

    #[tokio::test]
    #[should_panic(expected = "status body cache served a counter older than the last wait")]
    async fn sabotage_an_unstamped_wait_makes_the_status_body_cache_detector_red() {
        assert_status_body_cache_counter_fresh(true).await;
    }

    #[test]
    fn model_usage_survives_request_ring_eviction_and_durable_reload() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        {
            let store = StateStore::load(&path);
            for ts in 0..=MAX_RECENT {
                store.record_request(RequestLog {
                    ts_ms: ts as u64 + 1,
                    account: "claude/a".into(),
                    model: "claude-fable-5-1".into(),
                    input_tokens: 2,
                    ..Default::default()
                });
            }
            assert_eq!(store.recent_requests_snapshot().len(), MAX_RECENT);
            store.flush_sync();
        }
        let restored = StateStore::load(&path);
        let rows = restored.model_usage_snapshot();
        assert_eq!(rows["claude/a"][0].requests, MAX_RECENT as u64 + 1);
        assert_eq!(
            rows["claude/a"][0].input_tokens,
            2 * (MAX_RECENT as u64 + 1)
        );
        assert_eq!(rows["claude/a"][0].first_observed_ms, 1);
        let legacy: StateData = serde_json::from_str("{}").unwrap();
        assert!(legacy.model_usage.snapshot().is_empty());
    }

    #[test]
    fn fable_limit_keeps_the_newest_reading_across_rate_limit_updates_and_reload() {
        use crate::provider::anthropic_usage::{FableLimit, FableLimitSource};
        let polled = |used_percent, observed_ms| FableLimit {
            used_percent,
            reset_secs: Some(9_000),
            observed_ms,
            source: FableLimitSource::UsageEndpoint,
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        {
            let store = StateStore::load(&path);
            store.record_fable_limit("claude/a", polled(31.0, 2_000));
            store.record_fable_limit("claude/a", polled(10.0, 1_000));
            assert_eq!(
                store.fable_limit("claude/a").unwrap().used_percent,
                31.0,
                "an older reading never replaces a newer one"
            );
            store.update_rate_limits_at(
                "claude/a",
                RateLimitInfo {
                    utilization_5h: Some(0.2),
                    ..Default::default()
                },
                Some(3_000),
            );
            assert_eq!(
                store.fable_limit("claude/a").unwrap().observed_ms,
                2_000,
                "a response without 7d_oi headers keeps the reading"
            );
            store.update_rate_limits_at(
                "claude/a",
                RateLimitInfo {
                    utilization_5h: Some(0.2),
                    utilization_7d_oi: Some(0.4),
                    reset_7d_oi: Some(9_000),
                    ..Default::default()
                },
                Some(4_000),
            );
            let from_headers = store.fable_limit("claude/a").unwrap();
            assert!((from_headers.used_percent - 40.0).abs() < 1e-9);
            assert_eq!(from_headers.observed_ms, 4_000);
            assert_eq!(from_headers.source, FableLimitSource::ResponseHeaders);
            store.flush_sync();
        }
        let restored_store = StateStore::load(&path);
        assert_eq!(
            restored_store.fable_limit("claude/a").unwrap().observed_ms,
            4_000
        );
        restored_store.record_fable_limit("claude/a", polled(1.0, u64::MAX));
        assert_eq!(
            restored_store.fable_limit("claude/a").unwrap().observed_ms,
            4_000,
            "an invalid-clock reading is refused"
        );
        restored_store.clear_fable_limit("claude/a");
        assert!(restored_store.fable_limit("claude/a").is_none());
        let legacy: AccountState = serde_json::from_str("{}").unwrap();
        assert!(legacy.fable_limit.is_none());
    }

    /// BEY-7182: a late (older) `/api/oauth/usage` sample never overwrites a
    /// newer one, a failed poll records only its outcome and leaves the
    /// readings with their age, and the record survives a durable reload. The
    /// pre-BEY-7182 store had no ordinary-window usage record at all.
    #[test]
    fn account_usage_keeps_the_newest_sample_across_failed_polls_and_reload() {
        use crate::provider::anthropic_usage::{
            ExtraUsage, UsagePoll, UsagePollResult, UsageSample, UsageSource, UsageWindow,
        };
        let window = |used_percent, observed_ms| UsageWindow {
            used_percent,
            reset_secs: Some(9_000),
            observed_ms,
            source: UsageSource::UsageEndpoint,
        };
        let poll = |attempted_ms, result| UsagePoll {
            attempted_ms,
            result,
            http_status: None,
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        {
            let store = StateStore::load(&path);
            store.record_account_usage(
                "claude/a",
                UsageSample {
                    five_hour: Some(window(40.0, 2_000)),
                    seven_day: Some(window(70.0, 2_000)),
                    extra_usage: Some(ExtraUsage {
                        is_enabled: Some(true),
                        utilization_percent: Some(12.0),
                        spend_limit_reached: Some(false),
                        user_disabled: Some(false),
                        disabled_reason: None,
                        observed_ms: 2_000,
                    }),
                },
                poll(2_000, UsagePollResult::Recorded),
            );
            store.record_account_usage(
                "claude/a",
                UsageSample {
                    five_hour: Some(window(10.0, 1_000)),
                    seven_day: Some(window(11.0, 1_000)),
                    extra_usage: None,
                },
                poll(1_000, UsagePollResult::Recorded),
            );
            let held = store.account_usage("claude/a").unwrap();
            assert_eq!(
                held.five_hour.as_ref().unwrap().used_percent,
                40.0,
                "stale usage cannot overwrite a newer sample"
            );
            assert_eq!(held.seven_day.as_ref().unwrap().observed_ms, 2_000);
            assert_eq!(held.poll.as_ref().unwrap().attempted_ms, 2_000);

            store.note_usage_poll(
                "claude/a",
                UsagePoll {
                    attempted_ms: 3_000,
                    result: UsagePollResult::Rejected,
                    http_status: Some(503),
                },
            );
            let after_failure = store.account_usage("claude/a").unwrap();
            assert_eq!(
                after_failure.five_hour, held.five_hour,
                "a failed poll keeps the reading and its age"
            );
            assert_eq!(after_failure.extra_usage, held.extra_usage);
            assert_eq!(
                after_failure.poll.as_ref().unwrap().result,
                UsagePollResult::Rejected
            );
            assert_eq!(after_failure.poll.as_ref().unwrap().http_status, Some(503));

            store.record_account_usage(
                "claude/a",
                UsageSample {
                    five_hour: Some(window(45.0, 4_000)),
                    seven_day: None,
                    extra_usage: None,
                },
                poll(4_000, UsagePollResult::Recorded),
            );
            let partial = store.account_usage("claude/a").unwrap();
            assert_eq!(partial.five_hour.as_ref().unwrap().observed_ms, 4_000);
            assert_eq!(
                partial.seven_day.as_ref().unwrap().observed_ms,
                2_000,
                "a slot the sample does not carry keeps its reading and age"
            );
            store.record_account_usage(
                "claude/a",
                UsageSample {
                    five_hour: Some(window(99.0, u64::MAX)),
                    seven_day: None,
                    extra_usage: None,
                },
                poll(u64::MAX, UsagePollResult::Recorded),
            );
            assert_eq!(
                store
                    .account_usage("claude/a")
                    .unwrap()
                    .five_hour
                    .unwrap()
                    .observed_ms,
                4_000,
                "an invalid-clock reading is refused"
            );
            store.flush_sync();
        }
        let restored = StateStore::load(&path);
        let reloaded = restored.account_usage("claude/a").unwrap();
        assert_eq!(reloaded.five_hour.as_ref().unwrap().used_percent, 45.0);
        assert_eq!(
            reloaded.extra_usage.as_ref().unwrap().is_enabled,
            Some(true)
        );
        restored.clear_account_usage("claude/a");
        assert!(restored.account_usage("claude/a").is_none());
        let legacy: AccountState = serde_json::from_str("{}").unwrap();
        assert!(legacy.account_usage.is_none());
        let untouched = serde_json::to_value(AccountState::default()).unwrap();
        assert!(
            untouched.get("account_usage").is_none(),
            "accounts without a usage record keep their bytes"
        );
    }

    /// BEY-7182: a bootstrap read lands in the same bounded `plan_observed`
    /// record under its own `bootstrap` source, obeys the newer-observation
    /// rule, and never restamps a profile tier when it omits its own.
    #[test]
    fn plan_observed_bootstrap_reads_are_distinct_evidence() {
        use crate::provider::claude_plan::PlanObservationSource;
        let store = StateStore::new_empty();
        assert!(store.record_claude_profile_plan_at(
            "claude/main",
            Some("claude_max"),
            Some("default_claude_max_5x"),
            Some(10),
        ));
        assert!(!store.record_claude_bootstrap_plan_at(
            "claude/main",
            Some("claude_max"),
            None,
            Some(20),
        ));
        assert_eq!(
            store.plan_observed("claude/main").unwrap().source,
            PlanObservationSource::OauthProfile
        );
        assert!(store.record_claude_bootstrap_plan_at(
            "claude/main",
            Some("claude_max"),
            Some("default_claude_max_20x"),
            Some(30),
        ));
        let observed = store.plan_observed("claude/main").unwrap();
        assert_eq!(observed.source, PlanObservationSource::Bootstrap);
        assert_eq!(
            observed.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );
        assert!(!store.record_claude_bootstrap_plan_at(
            "claude/main",
            Some("claude_pro"),
            None,
            Some(25),
        ));
        assert!(!store.record_claude_bootstrap_plan_at(
            "claude/main",
            Some("claude_pro"),
            None,
            None,
        ));
        assert_eq!(
            store.plan_observed("claude/main").unwrap().observed_at_ms,
            30
        );
    }

    /// BEY-6913: the import-time credential-file evidence and the runtime
    /// OAuth-profile read share one bounded per-account record that survives a
    /// durable reload. Production profile shape (MEASURED in the Claude Code
    /// 2.1.311 bundle): `organization_type` plus `organization.rate_limit_tier`.
    /// A profile that omits the tier never restamps the imported one; the
    /// profile's own tier replaces it; an older or clockless observation never
    /// replaces a newer one.
    #[test]
    fn plan_observed_import_and_profile_share_one_durable_record() {
        use crate::provider::claude_plan::{ClaudePlanObservation, PlanObservationSource};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("state.json");
        {
            let store = StateStore::load(&path);
            let imported = ClaudePlanObservation::from_credential_file(
                Some("max"),
                Some("default_claude_max_20x"),
                1_000,
            )
            .unwrap();
            assert!(store.record_claude_plan_observed("claude/main", imported.clone()));

            assert!(
                !store.record_claude_profile_plan_at("claude/main", None, None, Some(2_000)),
                "a profile that reports no plan is not evidence"
            );
            assert!(!store.record_claude_profile_plan_at(
                "claude/main",
                Some("claude_max"),
                Some("default_claude_max_20x"),
                None,
            ));
            assert!(
                !store.record_claude_profile_plan_at(
                    "claude/main",
                    Some("claude_max"),
                    None,
                    Some(2_500),
                ),
                "a tierless profile for the same subscription changes nothing"
            );
            assert_eq!(
                store.plan_observed("claude/main").unwrap(),
                imported,
                "the imported tier keeps its own source and observation time"
            );

            assert!(store.record_claude_profile_plan_at(
                "claude/main",
                Some("claude_max"),
                Some("default_claude_max_20x"),
                Some(3_000),
            ));
            let observed = store.plan_observed("claude/main").unwrap();
            assert_eq!(observed.subscription_type.as_deref(), Some("max"));
            assert_eq!(
                observed.rate_limit_tier.as_deref(),
                Some("default_claude_max_20x")
            );
            assert_eq!(observed.observed_at_ms, 3_000);
            assert_eq!(observed.source, PlanObservationSource::OauthProfile);

            let stale =
                ClaudePlanObservation::from_credential_file(Some("pro"), None, 2_500).unwrap();
            assert!(
                !store.record_claude_plan_observed("claude/main", stale),
                "an older observation never replaces a newer one"
            );
            let clockless =
                ClaudePlanObservation::from_credential_file(Some("pro"), None, u64::MAX).unwrap();
            assert!(!store.record_claude_plan_observed("claude/main", clockless));
            assert_eq!(
                store.plan_observed("claude/main").unwrap().observed_at_ms,
                3_000
            );
            store.flush_sync();
        }
        let restored = StateStore::load(&path);
        let reloaded = restored.plan_observed("claude/main").unwrap();
        assert_eq!(reloaded.observed_at_ms, 3_000);
        assert_eq!(
            reloaded.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );

        assert!(restored.record_claude_profile_plan_at(
            "claude/main",
            Some("claude_pro"),
            None,
            Some(4_000),
        ));
        let downgraded = restored.plan_observed("claude/main").unwrap();
        assert_eq!(downgraded.subscription_type.as_deref(), Some("pro"));
        assert_eq!(downgraded.rate_limit_tier, None);

        assert!(restored.plan_observed("claude/never-observed").is_none());
        let legacy: AccountState = serde_json::from_str("{}").unwrap();
        assert!(legacy.plan_observed.is_none());
        assert!(
            serde_json::to_value(AccountState::default())
                .unwrap()
                .get("plan_observed")
                .is_none(),
            "an unobserved account keeps its persisted bytes unchanged"
        );
    }

    /// BEY-6913: a Max tier change reaches status at the next profile read in
    /// both directions. Setup imported Max 5x and the user upgraded to 20x;
    /// later the account went back to 5x. Neither the imported tier nor the
    /// earlier profile tier survives the change.
    #[test]
    fn plan_observed_profile_tier_follows_an_upgrade_and_a_downgrade() {
        use crate::provider::claude_plan::{ClaudePlanObservation, PlanObservationSource};
        let store = StateStore::new_empty();
        let imported_5x = ClaudePlanObservation::from_credential_file(
            Some("max"),
            Some("default_claude_max_5x"),
            1_000,
        )
        .unwrap();
        assert!(store.record_claude_plan_observed("claude/main", imported_5x));

        assert!(store.record_claude_profile_plan_at(
            "claude/main",
            Some("claude_max"),
            Some("default_claude_max_20x"),
            Some(2_000),
        ));
        let upgraded = store.plan_observed("claude/main").unwrap();
        assert_eq!(
            upgraded.rate_limit_tier.as_deref(),
            Some("default_claude_max_20x")
        );
        assert_eq!(upgraded.observed_at_ms, 2_000);
        assert_eq!(upgraded.source, PlanObservationSource::OauthProfile);

        assert!(store.record_claude_profile_plan_at(
            "claude/main",
            Some("claude_max"),
            Some("default_claude_max_5x"),
            Some(3_000),
        ));
        let downgraded = store.plan_observed("claude/main").unwrap();
        assert_eq!(
            downgraded.rate_limit_tier.as_deref(),
            Some("default_claude_max_5x")
        );
        assert_eq!(downgraded.observed_at_ms, 3_000);
    }

    // ---- SEC-01 (E1): the raw quota-observation capture point ------------

    fn attach_quota_recorder(store: &StateStore) -> Arc<crate::quota_observation::RecordingSink> {
        let sink = Arc::new(crate::quota_observation::RecordingSink::default());
        assert!(
            store.attach_quota_observation_sink(sink.clone()),
            "a fresh store accepts its first observation sink"
        );
        sink
    }

    /// A raw Anthropic sample: the shape `ratelimit::parse_anthropic` attaches
    /// to every record it returns (its allowlisted unified headers).
    fn raw_anthropic_sample(utilization_5h: &str) -> crate::quota_observation::RawMeterSamples {
        crate::quota_observation::RawMeterSamples::Anthropic {
            headers: vec![(
                "anthropic-ratelimit-unified-5h-utilization".to_owned(),
                utilization_5h.to_owned(),
            )],
        }
    }

    /// A raw Kimi sample: the shape `kimi_usage::to_rate_limit_info` attaches
    /// to every record it returns.
    fn raw_kimi_sample() -> crate::quota_observation::RawMeterSamples {
        crate::quota_observation::RawMeterSamples::Kimi {
            level: Some("LEVEL_STANDARD".to_owned()),
            weekly: None,
            limits: Vec::new(),
            parallel_limit_text: None,
        }
    }

    /// The OpenAI-compatible token bucket (`ratelimit::parse_openai`) is a
    /// per-minute API rate limit that enforcement stores in the `5h` slot.
    /// It is no subscription quota meter, its parser attaches no raw sample,
    /// and the platform has no label for it — so the capture point builds NO
    /// observation for it, for every provider that reaches that parser (the
    /// eight paid API providers, and Codex when a response carries no
    /// `x-codex-*` header). Enforcement still stores every reading, and a
    /// subscription meter on the same store is still captured, with the
    /// dialect its raw sample names.
    ///
    /// SABOTAGE ARM: build the observation from a fabricated raw sample when
    /// the record carries none (`raw.unwrap_or(..)` in
    /// `emit_quota_observation`) and the no-capture leg reds.
    #[test]
    fn q01_an_api_token_bucket_is_stored_but_never_captured_as_a_quota_slot() {
        use crate::provider::Provider;
        use crate::quota_observation::{ObservationProvider, ObservationSource};
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        let mut headers = axum::http::HeaderMap::new();
        for (name, value) in [
            ("x-ratelimit-limit-tokens", "1000"),
            ("x-ratelimit-remaining-tokens", "250"),
            ("x-ratelimit-reset-tokens", "45s"),
        ] {
            headers.insert(name, value.parse().expect("header value"));
        }
        let now_ms = 1_755_000_000_000;
        let providers = [
            Provider::OpenAI,
            Provider::OpenAIApi,
            Provider::OllamaCloud,
            Provider::Groq,
            Provider::Mistral,
            Provider::Together,
            Provider::OpenRouter,
            Provider::DeepSeek,
            Provider::Fireworks,
        ];
        for (index, provider) in providers.iter().enumerate() {
            let info = provider
                .parse_rate_limits_at(&headers, now_ms)
                .unwrap_or_else(|| panic!("{provider:?}: the token bucket parses"));
            assert!(
                info.raw.is_none(),
                "{provider:?}: parse_openai attaches no raw"
            );
            assert_eq!(info.utilization_5h, Some(0.75), "{provider:?}");
            store.update_rate_limits(&format!("api/{index}"), info);
        }
        assert!(
            sink.observations().is_empty(),
            "a per-minute API token bucket must never become a five-hour quota observation"
        );
        let stored = store.rate_limit_snapshot();
        for index in 0..providers.len() {
            assert_eq!(
                stored[&format!("api/{index}")].utilization_5h,
                Some(0.75),
                "enforcement still stores the reading"
            );
        }

        // Not a blanket drop: a subscription meter is captured, its dialect
        // read from its raw sample.
        let mut unified = axum::http::HeaderMap::new();
        unified.insert(
            "anthropic-ratelimit-unified-5h-utilization",
            "0.0107".parse().expect("header value"),
        );
        let info = Provider::Anthropic
            .parse_rate_limits_at(&unified, now_ms)
            .expect("the unified headers parse");
        store.update_rate_limits("claude/main", info);
        let observations = sink.observations();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].provider, ObservationProvider::Anthropic);
        assert_eq!(observations[0].source, ObservationSource::Header);
        assert_eq!(observations[0].raw, raw_anthropic_sample("0.0107"));
    }

    /// PRD §6 physical-account reference: ONE reading of a physical account
    /// shared by several aliases is stored for every alias through the same
    /// update path, but captured ONCE — under the first alias, naming every
    /// alias and the key's rank — so a fold keyed by the physical account
    /// cannot count one meter sample N times.
    ///
    /// SABOTAGE ARM: capture every alias again (`Emit` for each, as the
    /// pre-fix `/wham` fan-out did) and the count leg reds (`left: 2`).
    #[test]
    fn a_shared_physical_reading_is_captured_once_and_stored_for_every_alias() {
        use crate::account_identity::{KeyRank, PhysicalAccountKey};
        use crate::quota_observation::{
            ObservationProvider, ObservationSource, ObservationUnit, PhysicalAccountRef,
            RawMeterSamples,
        };
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        let key = PhysicalAccountKey::CodexCredential("codex-00112233445566778899aabb".into());
        let physical =
            PhysicalAccountRef::shared(key.clone(), ["codex/b".to_owned(), "codex/a".to_owned()])
                .expect("two aliases");
        let raw = RawMeterSamples::Wham {
            plan_type: Some("pro".to_owned()),
            primary: None,
            secondary: None,
            limit_reached: Some(false),
        };
        store.update_physical_rate_limits(
            physical,
            RateLimitInfo {
                utilization_5h: Some(0.425),
                reset_5h: Some(1_755_016_000),
                raw: Some(raw.clone()),
                ..Default::default()
            },
            ObservationUnit::Percent,
        );

        let observations = sink.observations();
        assert_eq!(
            observations.len(),
            1,
            "one physical reading is ONE observation, whatever its alias count"
        );
        let observation = &observations[0];
        assert_eq!(observation.account, "codex/a", "the first alias, sorted");
        let reference = observation
            .physical_account
            .as_ref()
            .expect("the producer held the physical key");
        assert_eq!(reference.key, key);
        assert_eq!(reference.aliases, ["codex/a", "codex/b"]);
        assert_eq!(reference.confidence(), KeyRank::Authority);
        assert_eq!(observation.unit, ObservationUnit::Percent);
        assert_eq!(observation.provider, ObservationProvider::Codex);
        assert_eq!(observation.source, ObservationSource::ResourcePoll);
        assert_eq!(observation.raw, raw);

        // Enforcement still sees the reading on EVERY alias, and no stored
        // record carries the raw sample.
        let stored = store.rate_limit_snapshot();
        for alias in ["codex/a", "codex/b"] {
            let record = stored.get(alias).expect("every alias stores the reading");
            assert_eq!(record.utilization_5h, Some(0.425), "{alias}");
            assert!(record.raw.is_none(), "{alias} must never carry raw");
        }

        // The request-denominated unit rides the same seam (the Kimi poll).
        let kimi = PhysicalAccountRef::single(
            PhysicalAccountKey::kimi_user_id("kimi-user-1").expect("an id"),
            "kimi/main",
        );
        store.update_physical_rate_limits(
            kimi.clone(),
            RateLimitInfo {
                utilization_5h: Some(0.5),
                raw: Some(raw_kimi_sample()),
                ..Default::default()
            },
            ObservationUnit::Requests,
        );
        let observations = sink.observations();
        assert_eq!(observations.len(), 2);
        assert_eq!(observations[1].unit, ObservationUnit::Requests);
        assert_eq!(observations[1].provider, ObservationProvider::Kimi);
        assert_eq!(observations[1].source, ObservationSource::KimiUsages);
        assert_eq!(observations[1].physical_account.as_ref(), Some(&kimi));
    }

    /// Q02: an omitted slot is evidence of omission, not a fresh reading. The
    /// store keeps carrying the retained value forward for enforcement (D4),
    /// but the observation is captured BEFORE that carry-forward.
    #[test]
    fn q02_capture_distinguishes_an_omitted_slot_from_a_retained_one() {
        use crate::quota_observation::{
            CodexRawWindow, CodexTransport, DecimalTextKind, ObservationProvider,
            ObservationSource, ObservationUnit, RawMeterSamples, SlotEvidence,
        };
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        let seeded_ms = 1_755_000_000_000;
        let window = |text: &str, minutes: u64, reset_at: u64| CodexRawWindow {
            used_percent_text: text.to_owned(),
            text_kind: DecimalTextKind::ExactText,
            window_minutes: Some(minutes),
            window_secs: None,
            reset_at: Some(reset_at),
            reset_after_secs: None,
        };
        store.update_rate_limits_at(
            "codex/main",
            RateLimitInfo {
                utilization_5h: Some(0.4),
                reset_5h: Some(1_755_016_000),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(0.8),
                reset_7d: Some(1_755_300_000),
                status_7d: Some("allowed".to_owned()),
                raw: Some(RawMeterSamples::Codex {
                    source: CodexTransport::Header,
                    primary: Some(window("40", 300, 1_755_016_000)),
                    secondary: Some(window("80", 10_080, 1_755_300_000)),
                    reached_type: None,
                }),
                ..Default::default()
            },
            Some(seeded_ms),
        );
        let weekly_ms = seeded_ms + 60_000;
        // ChatGPT Pro's weekly-primary / `secondary: null` stream shape.
        let weekly_raw = RawMeterSamples::Codex {
            source: CodexTransport::Sse,
            primary: Some(CodexRawWindow {
                used_percent_text: "90".to_owned(),
                text_kind: DecimalTextKind::F64RoundTrip,
                window_minutes: None,
                window_secs: Some(604_800),
                reset_at: Some(1_755_300_000),
                reset_after_secs: None,
            }),
            secondary: None,
            reached_type: None,
        };
        store.update_rate_limits_at(
            "codex/main",
            RateLimitInfo {
                utilization_7d: Some(0.9),
                reset_7d: Some(1_755_300_000),
                status_7d: Some("allowed".to_owned()),
                raw: Some(weekly_raw.clone()),
                ..Default::default()
            },
            Some(weekly_ms),
        );

        let observations = sink.observations();
        assert_eq!(observations.len(), 2, "exactly one observation per update");
        let seeded = &observations[0];
        // The Codex record's `allowed` is enforcement's derived word, so the
        // slot carries no provider status (review fixes, round 5).
        assert_eq!(
            seeded.five_hour,
            SlotEvidence::Reported {
                utilization: Some(0.4),
                normalized_reset: Some(1_755_016_000),
                provider_status: None,
            }
        );
        let weekly = &observations[1];
        assert_eq!(
            weekly.five_hour,
            SlotEvidence::Omitted,
            "the weekly-only transport did not report the 5h slot; the retained \
             control value must never read as a new observation"
        );
        assert_eq!(
            weekly.seven_day,
            SlotEvidence::Reported {
                utilization: Some(0.9),
                normalized_reset: Some(1_755_300_000),
                provider_status: None,
            }
        );
        assert_eq!(weekly.observed_ms, Some(weekly_ms));
        assert_eq!(weekly.account, "codex/main");
        assert_eq!(weekly.pool, "claude", "the unscoped store's namespace");
        assert_eq!(weekly.unit, ObservationUnit::Percent);
        assert_eq!(seeded.source, ObservationSource::Header);
        assert_eq!(weekly.source, ObservationSource::Sse);
        assert_eq!(
            weekly.provider,
            ObservationProvider::Codex,
            "the dialect is the raw sample's, never the `claude` pool label"
        );
        assert_eq!(weekly.raw, weekly_raw);

        // Enforcement is unchanged: the store still carries the 5h slot with
        // its ORIGINAL freshness stamp.
        let stored = store.rate_limit_snapshot()["codex/main"].clone();
        assert_eq!(stored.utilization_5h, Some(0.4));
        assert_eq!(stored.reset_5h, Some(1_755_016_000));
        assert_eq!(stored.status_5h.as_deref(), Some("allowed"));
        assert_eq!(stored.window_5h_updated_ms, Some(seeded_ms));
        assert_eq!(stored.utilization_7d, Some(0.9));
        assert_eq!(stored.status_7d.as_deref(), Some("allowed"));
        assert_eq!(stored.window_7d_updated_ms, Some(weekly_ms));
    }

    /// Q02 (review fixes, round 4): a utilization the transport SENT that is
    /// not a finite number is a malformed READING, never an omission. The
    /// DEF-604 scrub still keeps `nan`/`inf` out of the store (which then
    /// carries the slot forward exactly as before), but the capture reads
    /// the slot as sent: `Reported { utilization: None, .. }` with the
    /// header text in `raw`. An `Omitted` slot beside a raw sample carrying
    /// that slot's header would contradict itself and have no admissible
    /// wire row (`quota_observations_omitted_is_null` refuses an omitted
    /// row's `raw_value`).
    ///
    /// SABOTAGE ARM: read the sent utilization AFTER the scrub
    /// (`info.utilization_5h.filter(|value| value.is_finite())` for the 5h
    /// slot) and the `nan` leg reds (`left: Omitted`).
    #[test]
    fn q02_a_sent_non_finite_utilization_is_a_malformed_reading_never_an_omission() {
        use crate::provider::Provider;
        use crate::quota_observation::{ObservationProvider, RawMeterSamples, SlotEvidence};
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        let parse = |pairs: &[(&'static str, &str)], now_ms: u64| {
            let mut headers = axum::http::HeaderMap::new();
            for (name, value) in pairs {
                headers.insert(*name, value.parse().expect("header value"));
            }
            Provider::Anthropic
                .parse_rate_limits_at(&headers, now_ms)
                .expect("the unified headers parse")
        };
        let seeded_ms = 1_755_000_000_000;
        store.update_rate_limits_at(
            "claude/main",
            parse(
                &[
                    ("anthropic-ratelimit-unified-5h-utilization", "0.4"),
                    ("anthropic-ratelimit-unified-5h-reset", "1755016000"),
                ],
                seeded_ms,
            ),
            Some(seeded_ms),
        );

        // The 5h utilization arrives as `nan` with no 5h reset or status.
        let nan_ms = seeded_ms + 60_000;
        let nan = parse(
            &[
                ("anthropic-ratelimit-unified-5h-utilization", "nan"),
                ("anthropic-ratelimit-unified-7d-utilization", "0.25"),
            ],
            nan_ms,
        );
        assert!(
            nan.utilization_5h.is_some_and(f64::is_nan),
            "the parser stores the sent value verbatim; the scrub is the store's"
        );
        store.update_rate_limits_at("claude/main", nan, Some(nan_ms));

        // The 7d utilization arrives as `inf`, the 5h slot truly omitted.
        let inf_ms = nan_ms + 60_000;
        store.update_rate_limits_at(
            "claude/main",
            parse(
                &[("anthropic-ratelimit-unified-7d-utilization", "inf")],
                inf_ms,
            ),
            Some(inf_ms),
        );

        let observations = sink.observations();
        assert_eq!(observations.len(), 3, "exactly one observation per update");
        let malformed = SlotEvidence::Reported {
            utilization: None,
            normalized_reset: None,
            provider_status: None,
        };
        let nan_reading = &observations[1];
        assert_eq!(
            nan_reading.five_hour, malformed,
            "a sent `nan` is a malformed reading the provider reported, never an omission"
        );
        assert_eq!(
            nan_reading.seven_day,
            SlotEvidence::Reported {
                utilization: Some(0.25),
                normalized_reset: None,
                provider_status: None,
            }
        );
        assert_eq!(nan_reading.provider, ObservationProvider::Anthropic);
        assert_eq!(
            nan_reading.raw,
            RawMeterSamples::Anthropic {
                headers: vec![
                    (
                        "anthropic-ratelimit-unified-5h-utilization".to_owned(),
                        "nan".to_owned(),
                    ),
                    (
                        "anthropic-ratelimit-unified-7d-utilization".to_owned(),
                        "0.25".to_owned(),
                    ),
                ],
            },
            "the malformed reading's text rides the raw sample, byte for byte"
        );
        let inf_reading = &observations[2];
        assert_eq!(
            inf_reading.five_hour,
            SlotEvidence::Omitted,
            "a slot the response did not mention is still an omission"
        );
        assert_eq!(inf_reading.seven_day, malformed, "a sent `inf` likewise");

        // Enforcement is unchanged (DEF-604): no non-finite value is stored,
        // the scrubbed 5h slot keeps the seeded reading and its ORIGINAL
        // freshness stamp, and the scrubbed 7d slot keeps the finite 0.25.
        let stored = store.rate_limit_snapshot()["claude/main"].clone();
        assert_eq!(stored.utilization_5h, Some(0.4));
        assert_eq!(stored.reset_5h, Some(1_755_016_000));
        assert_eq!(stored.window_5h_updated_ms, Some(seeded_ms));
        assert_eq!(stored.utilization_7d, Some(0.25));
        assert_eq!(stored.window_7d_updated_ms, Some(nan_ms));
        assert!(stored.raw.is_none(), "the stored record never carries raw");
    }

    fn header_pairs(pairs: &[(&'static str, &str)]) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, value.parse().expect("header value"));
        }
        headers
    }

    /// Q02 (review fixes, round 5): "sent" means sent. A utilization the
    /// transport SENT as text the parser cannot read (`12%`, `n/a`) is a
    /// reading with no number — `Reported { utilization: None, .. }` beside
    /// the raw sample that carries the text — never an omission, on both
    /// header dialects, driven through the real parsers. The store holds no
    /// value for it and carries the slot forward exactly as before. (A
    /// response whose ONLY utilization is unreadable keeps the parsers'
    /// `None` contract — no record, no capture — a stated E1 limit pinned by
    /// the `provider::ratelimit` tests.)
    ///
    /// SABOTAGE ARM: drop the mark at the capture point
    /// (`SentUtilization::of(info.utilization_5h, false)` for the 5h slot)
    /// and the Anthropic leg reds (`left: Omitted`).
    #[test]
    fn q02_a_sent_unreadable_utilization_is_a_reading_never_an_omission() {
        use crate::provider::Provider;
        use crate::quota_observation::{RawMeterSamples, SlotEvidence};
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        let seeded_ms = 1_755_000_000_000;
        store.update_rate_limits_at(
            "claude/main",
            Provider::Anthropic
                .parse_rate_limits_at(
                    &header_pairs(&[
                        ("anthropic-ratelimit-unified-5h-utilization", "0.4"),
                        ("anthropic-ratelimit-unified-5h-reset", "1755016000"),
                    ]),
                    seeded_ms,
                )
                .expect("the unified headers parse"),
            Some(seeded_ms),
        );
        // The 5h utilization arrives as unreadable text, no 5h reset/status.
        let unreadable_ms = seeded_ms + 60_000;
        store.update_rate_limits_at(
            "claude/main",
            Provider::Anthropic
                .parse_rate_limits_at(
                    &header_pairs(&[
                        ("anthropic-ratelimit-unified-5h-utilization", "12%"),
                        ("anthropic-ratelimit-unified-7d-utilization", "0.25"),
                    ]),
                    unreadable_ms,
                )
                .expect("the 7d window parses"),
            Some(unreadable_ms),
        );
        // Codex headers: the weekly window's percent is unreadable.
        let codex_ms = unreadable_ms + 60_000;
        store.update_rate_limits_at(
            "codex/main",
            Provider::OpenAI
                .parse_rate_limits_at(
                    &header_pairs(&[
                        ("x-codex-primary-used-percent", "40"),
                        ("x-codex-primary-window-minutes", "300"),
                        ("x-codex-secondary-used-percent", "n/a"),
                        ("x-codex-secondary-window-minutes", "10080"),
                    ]),
                    codex_ms,
                )
                .expect("the primary window parses"),
            Some(codex_ms),
        );

        let observations = sink.observations();
        assert_eq!(observations.len(), 3, "exactly one observation per update");
        let malformed = SlotEvidence::Reported {
            utilization: None,
            normalized_reset: None,
            provider_status: None,
        };
        let anthropic = &observations[1];
        assert_eq!(
            anthropic.five_hour, malformed,
            "a sent but unreadable utilization is a reading, never an omission"
        );
        assert_eq!(
            anthropic.seven_day,
            SlotEvidence::Reported {
                utilization: Some(0.25),
                normalized_reset: None,
                provider_status: None,
            }
        );
        assert_eq!(
            anthropic.raw,
            RawMeterSamples::Anthropic {
                headers: vec![
                    (
                        "anthropic-ratelimit-unified-5h-utilization".to_owned(),
                        "12%".to_owned(),
                    ),
                    (
                        "anthropic-ratelimit-unified-7d-utilization".to_owned(),
                        "0.25".to_owned(),
                    ),
                ],
            },
            "the unreadable text rides the raw sample, byte for byte"
        );
        let codex = &observations[2];
        assert_eq!(
            codex.seven_day, malformed,
            "the Codex weekly window likewise"
        );
        assert_eq!(
            codex.five_hour,
            SlotEvidence::Reported {
                utilization: Some(0.4),
                normalized_reset: None,
                provider_status: None,
            }
        );
        match &codex.raw {
            RawMeterSamples::Codex {
                secondary: Some(window),
                ..
            } => assert_eq!(window.used_percent_text, "n/a"),
            other => panic!("expected the Codex secondary window in raw, got {other:?}"),
        }

        // Enforcement is unchanged: no value is stored for an unreadable
        // utilization, the 5h slot keeps the seeded reading and its ORIGINAL
        // freshness stamp, and no stored record carries the mark.
        let stored = store.rate_limit_snapshot()["claude/main"].clone();
        assert_eq!(stored.utilization_5h, Some(0.4));
        assert_eq!(stored.reset_5h, Some(1_755_016_000));
        assert_eq!(stored.window_5h_updated_ms, Some(seeded_ms));
        assert_eq!(stored.utilization_7d, Some(0.25));
        assert_eq!(
            stored.unreadable_utilization,
            crate::quota_observation::UnreadableUtilization::default()
        );
        let stored = store.rate_limit_snapshot()["codex/main"].clone();
        assert_eq!(stored.utilization_5h, Some(0.4));
        assert_eq!(
            (stored.utilization_7d, stored.reset_7d, stored.status_7d),
            (None, None, None),
            "the unreadable weekly window places nothing in the store"
        );
        assert_eq!(
            stored.unreadable_utilization,
            crate::quota_observation::UnreadableUtilization::default()
        );
    }

    /// SEC-01 (review fixes, round 5): a slot's `provider_status` is what
    /// the PROVIDER sent (the Anthropic status headers) and its reset is the
    /// edge's NORMALIZED horizon, labelled so. A Codex record's
    /// `allowed` / `exhausted` is enforcement's derivation from the meter and
    /// the reached-type signal, and an exhausted window with no usable reset
    /// gets a synthesized `now + window` horizon: the store keeps both for
    /// enforcement, the capture never presents the word as the provider's,
    /// and the provider's own reset and signal ride `raw` (where the wire's
    /// `provider_status`, `reset_at` and `reset_after_secs` come from).
    ///
    /// SABOTAGE ARM: read the record's status (`incoming.status_5h.as_deref()`)
    /// instead of `raw.provider_status_5h()` at the capture point and the
    /// Codex leg reds (`left: … Some("exhausted")`).
    #[test]
    fn q02_a_slot_status_is_the_providers_word_never_enforcements_derivation() {
        use crate::provider::Provider;
        use crate::quota_observation::{RawMeterSamples, SlotEvidence};
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        let now_ms = 1_755_000_000_000;
        store.update_rate_limits_at(
            "claude/main",
            Provider::Anthropic
                .parse_rate_limits_at(
                    &header_pairs(&[
                        ("anthropic-ratelimit-unified-5h-utilization", "0.97"),
                        ("anthropic-ratelimit-unified-5h-status", "allowed_warning"),
                        ("anthropic-ratelimit-unified-5h-reset", "1755016000"),
                        ("anthropic-ratelimit-unified-7d-utilization", "0.5"),
                        ("anthropic-ratelimit-unified-7d-status", "allowed"),
                    ]),
                    now_ms,
                )
                .expect("the unified headers parse"),
            Some(now_ms),
        );
        // A Codex 429: the reached-type signal, a saturated 5h window with
        // no `reset-at`, and an unsaturated weekly window.
        store.update_rate_limits_at(
            "codex/main",
            Provider::OpenAI
                .parse_rate_limits_at(
                    &header_pairs(&[
                        ("x-codex-primary-used-percent", "100"),
                        ("x-codex-primary-window-minutes", "300"),
                        ("x-codex-secondary-used-percent", "20"),
                        ("x-codex-secondary-window-minutes", "10080"),
                        ("x-codex-rate-limit-reached-type", "rate_limit_reached"),
                    ]),
                    now_ms,
                )
                .expect("the Codex headers parse"),
            Some(now_ms),
        );

        let observations = sink.observations();
        assert_eq!(observations.len(), 2);
        assert_eq!(
            observations[0].five_hour,
            SlotEvidence::Reported {
                utilization: Some(0.97),
                normalized_reset: Some(1_755_016_000),
                provider_status: Some("allowed_warning".to_owned()),
            },
            "the provider's own word, verbatim"
        );
        assert_eq!(
            observations[0].seven_day,
            SlotEvidence::Reported {
                utilization: Some(0.5),
                normalized_reset: None,
                provider_status: Some("allowed".to_owned()),
            }
        );
        let horizon = now_ms / 1_000 + 300 * 60;
        assert_eq!(
            observations[1].five_hour,
            SlotEvidence::Reported {
                utilization: Some(1.0),
                normalized_reset: Some(horizon),
                provider_status: None,
            },
            "the derived `exhausted` is enforcement's, never the provider's status"
        );
        assert_eq!(
            observations[1].seven_day,
            SlotEvidence::Reported {
                utilization: Some(0.2),
                normalized_reset: None,
                provider_status: None,
            }
        );
        match &observations[1].raw {
            RawMeterSamples::Codex {
                primary: Some(primary),
                reached_type,
                ..
            } => {
                assert_eq!(
                    primary.reset_at, None,
                    "the provider sent no reset: the horizon above is the edge's"
                );
                assert_eq!(reached_type.as_deref(), Some("rate_limit_reached"));
            }
            other => panic!("expected a Codex header sample, got {other:?}"),
        }

        // Enforcement keeps its derivation and its synthesized horizon.
        let stored = store.rate_limit_snapshot()["codex/main"].clone();
        assert_eq!(stored.status_5h.as_deref(), Some("exhausted"));
        assert_eq!(stored.reset_5h, Some(horizon));
        assert_eq!(stored.status_7d.as_deref(), Some("allowed"));
        let stored = store.rate_limit_snapshot()["claude/main"].clone();
        assert_eq!(stored.status_5h.as_deref(), Some("allowed_warning"));
    }

    /// Q02: the request-denominated seam delegates to the one capture point —
    /// exactly one observation per update, in requests.
    #[test]
    fn q02_request_denominated_update_emits_exactly_once_with_request_unit() {
        use crate::quota_observation::{ObservationProvider, ObservationSource, ObservationUnit};
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        store.update_request_rate_limits(
            "kimi/main",
            RateLimitInfo {
                utilization_5h: Some(0.01),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(0.02),
                status_7d: Some("allowed".to_owned()),
                raw: Some(raw_kimi_sample()),
                ..Default::default()
            },
        );
        let observations = sink.observations();
        assert_eq!(
            observations.len(),
            1,
            "update_request_rate_limits must reach the capture point exactly once"
        );
        assert_eq!(observations[0].unit, ObservationUnit::Requests);
        assert_eq!(observations[0].provider, ObservationProvider::Kimi);
        assert_eq!(observations[0].source, ObservationSource::KimiUsages);
        assert_eq!(observations[0].account, "kimi/main");

        store.update_rate_limits(
            "claude/main",
            RateLimitInfo {
                utilization_5h: Some(0.5),
                raw: Some(raw_anthropic_sample("0.5")),
                ..Default::default()
            },
        );
        let observations = sink.observations();
        assert_eq!(observations.len(), 2);
        assert_eq!(
            observations[1].unit,
            ObservationUnit::Percent,
            "the token-denominated seam is a percentage meter"
        );
        assert_eq!(observations[1].provider, ObservationProvider::Anthropic);
    }

    /// The sink slot is set once and shared by every scoped clone, so a pool
    /// clone made before or after the attach reaches the same sink.
    #[test]
    fn q02_the_observation_sink_is_attached_once_and_shared_by_scoped_clones() {
        let store = StateStore::new_empty();
        let early = store.scoped("codex");
        let sink = attach_quota_recorder(&store);
        assert!(
            !early.attach_quota_observation_sink(Arc::new(
                crate::quota_observation::RecordingSink::default()
            )),
            "a second attach is refused and the first sink is kept"
        );
        early.update_rate_limits(
            "codex/a",
            RateLimitInfo {
                utilization_5h: Some(0.1),
                raw: Some(raw_codex_sample()),
                ..Default::default()
            },
        );
        let observations = sink.observations();
        assert_eq!(observations.len(), 1);
        assert_eq!(observations[0].pool, "codex");

        // Unattached: the update stores normally and builds nothing.
        let bare = StateStore::new_empty();
        bare.update_rate_limits(
            "codex/a",
            RateLimitInfo {
                utilization_5h: Some(0.1),
                raw: Some(crate::quota_observation::RawMeterSamples::Anthropic {
                    headers: Vec::new(),
                }),
                ..Default::default()
            },
        );
        assert!(bare.rate_limit_snapshot()["codex/a"].raw.is_none());
    }

    /// Q02: the observation's time is the store's one wall sample. Without a
    /// usable sample it is `None` — not the previous record's stamp (which the
    /// STORED record keeps for its own freshness rule) and not `0`.
    #[test]
    fn q02_observed_time_is_the_sampled_clock_never_the_previous_stamp() {
        let store = StateStore::new_empty();
        let sink = attach_quota_recorder(&store);
        store.update_rate_limits_at(
            "api",
            RateLimitInfo {
                utilization_5h: Some(0.25),
                updated_ms: 9_999,
                raw: Some(raw_anthropic_sample("0.25")),
                ..Default::default()
            },
            Some(123),
        );
        store.update_rate_limits_at(
            "api",
            RateLimitInfo {
                utilization_5h: Some(0.5),
                updated_ms: 77,
                raw: Some(raw_anthropic_sample("0.5")),
                ..Default::default()
            },
            None,
        );
        store.update_rate_limits_at(
            "api",
            RateLimitInfo {
                utilization_5h: Some(0.6),
                updated_ms: 88,
                raw: Some(raw_anthropic_sample("0.6")),
                ..Default::default()
            },
            Some(u64::MAX),
        );
        let observations = sink.observations();
        assert_eq!(observations.len(), 3);
        assert_eq!(observations[0].observed_ms, Some(123));
        assert_eq!(
            observations[1].observed_ms, None,
            "no clock: never the previous stamp (123), never the parser's (77), never 0"
        );
        assert_eq!(
            observations[2].observed_ms, None,
            "the compatibility sentinel is not a wall sample"
        );
        // The stored record keeps its legacy freshness fallback unchanged.
        assert_eq!(store.rate_limit_snapshot()["api"].updated_ms, 123);
    }

    fn raw_codex_sample() -> crate::quota_observation::RawMeterSamples {
        use crate::quota_observation::{
            CodexRawWindow, CodexTransport, DecimalTextKind, RawMeterSamples,
        };
        RawMeterSamples::Codex {
            source: CodexTransport::Header,
            primary: Some(CodexRawWindow {
                used_percent_text: "123.4".to_owned(),
                text_kind: DecimalTextKind::ExactText,
                window_minutes: Some(1_440),
                window_secs: None,
                reset_at: Some(1_755_086_400),
                reset_after_secs: None,
            }),
            secondary: None,
            reached_type: Some("rate_limit_reached".to_owned()),
        }
    }

    /// The enforcement-relevant sequence the raw-extras proof replays: a
    /// fresh window, a saturated bench, a single-window omission, a reset.
    fn raw_extras_sequence(now_secs: u64) -> Vec<RateLimitInfo> {
        vec![
            RateLimitInfo {
                utilization_5h: Some(0.4),
                reset_5h: Some(now_secs + 3_600),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(0.7),
                reset_7d: Some(now_secs + 86_400),
                status_7d: Some("allowed".to_owned()),
                codex_limit_signal: Some(CodexLimitSignal::ExplicitNotLimited),
                ..Default::default()
            },
            RateLimitInfo {
                utilization_5h: Some(1.0),
                reset_5h: Some(now_secs + 3_600),
                status_5h: Some("exhausted".to_owned()),
                codex_limit_signal: Some(CodexLimitSignal::Limited(
                    CodexLimitKind::RateLimitReached,
                )),
                ..Default::default()
            },
            RateLimitInfo {
                utilization_7d: Some(0.75),
                reset_7d: Some(now_secs + 86_400),
                status_7d: Some("allowed".to_owned()),
                codex_limit_signal: Some(CodexLimitSignal::Unknown),
                ..Default::default()
            },
            RateLimitInfo {
                utilization_5h: Some(0.0),
                reset_5h: Some(now_secs + 7_200),
                status_5h: Some("allowed".to_owned()),
                codex_limit_signal: Some(CodexLimitSignal::ExplicitNotLimited),
                ..Default::default()
            },
        ]
    }

    /// Q01: raw extras are evidence only. With raw present or stripped, every
    /// enforcement input is identical — the exhaustion edges, the bench
    /// horizon, the stored record — and the stored record never carries raw.
    #[test]
    fn q01_raw_extras_change_no_enforcement_decision() {
        let now_secs = 1_755_000_000;
        let with_raw = StateStore::new_empty();
        let stripped = StateStore::new_empty();
        let sink = attach_quota_recorder(&with_raw);
        let mut previous_with: Option<RateLimitInfo> = None;
        let mut previous_stripped: Option<RateLimitInfo> = None;
        for (step, record) in raw_extras_sequence(now_secs).into_iter().enumerate() {
            let at_ms = now_secs * 1_000 + (step as u64) * 1_000;
            let mut carrying = record.clone();
            carrying.raw = Some(raw_codex_sample());
            let mut plain = record;
            plain.raw = None;
            assert_eq!(
                exhaustion_transitions(previous_with.as_ref(), &carrying, Some(now_secs)),
                exhaustion_transitions(previous_stripped.as_ref(), &plain, Some(now_secs)),
                "step {step}: raw extras changed an exhaustion edge"
            );
            with_raw.update_rate_limits_at("codex/main", carrying, Some(at_ms));
            stripped.update_rate_limits_at("codex/main", plain, Some(at_ms));

            let stored_with = with_raw.rate_limit_snapshot()["codex/main"].clone();
            let stored_plain = stripped.rate_limit_snapshot()["codex/main"].clone();
            assert!(
                stored_with.raw.is_none(),
                "step {step}: the stored record must never carry raw"
            );
            assert_eq!(
                format!("{stored_with:?}"),
                format!("{stored_plain:?}"),
                "step {step}: the stored record differs with raw present"
            );
            assert_eq!(
                serde_json::to_value(&stored_with).expect("record serializes"),
                serde_json::to_value(&stored_plain).expect("record serializes"),
            );
            for probe in [now_secs, now_secs + 3_601, now_secs + 86_401] {
                assert_eq!(
                    stored_with.exhaustion_reset_at(probe),
                    stored_plain.exhaustion_reset_at(probe),
                    "step {step}: raw extras changed the bench horizon"
                );
            }
            assert_eq!(
                with_raw.is_exhausted("codex/main"),
                stripped.is_exhausted("codex/main")
            );
            previous_with = Some(stored_with);
            previous_stripped = Some(stored_plain);
        }
        // The raw sample reached the observation, and only the observation.
        let observations = sink.observations();
        assert_eq!(observations.len(), 4);
        assert!(observations
            .iter()
            .all(|observation| observation.raw == raw_codex_sample()));
    }

    /// Q01 (engine arm): the durable state engine receives identical events
    /// with raw present or stripped — `raw` never reaches the
    /// `ProviderObservationPayload`, its checksum or the export page.
    #[cfg(feature = "sqlite")]
    #[test]
    fn q01_raw_extras_never_reach_the_state_engine_events() {
        use crate::state_engine::store::{FLEET_EXPORT_CONSUMER, FLEET_EXPORT_PAGE_MAX};
        let now_secs = 1_755_000_000;
        let attach = |dir: &Path| {
            let mut store = StateStore::new_empty();
            store
                .attach_state_engine(
                    dir,
                    HashMap::new(),
                    "q01-raw-extras-incarnation".to_owned(),
                    "q01".to_owned(),
                    now_secs * 1_000,
                    0,
                )
                .expect("engine attaches");
            assert!(store.engine_reads_active());
            store
        };
        let with_dir = tempfile::tempdir().expect("tempdir");
        let plain_dir = tempfile::tempdir().expect("tempdir");
        let with_raw = attach(with_dir.path());
        let stripped = attach(plain_dir.path());
        for (step, record) in raw_extras_sequence(now_secs).into_iter().enumerate() {
            let at_ms = now_secs * 1_000 + (step as u64) * 1_000;
            let mut carrying = record.clone();
            carrying.raw = Some(raw_codex_sample());
            with_raw.update_rate_limits_at("codex/main", carrying, Some(at_ms));
            stripped.update_rate_limits_at("codex/main", record, Some(at_ms));
        }
        let events = |store: &StateStore| {
            store
                .engine_host()
                .expect("engine attached")
                .export_page(FLEET_EXPORT_CONSUMER, FLEET_EXPORT_PAGE_MAX)
                .expect("export page reads")
                .events
        };
        let with_events = events(&with_raw);
        assert!(
            !with_events.is_empty(),
            "the engine accepted observation events"
        );
        assert_eq!(
            with_events,
            events(&stripped),
            "raw extras changed an engine event"
        );
        assert!(with_raw.rate_limit_snapshot()["codex/main"].raw.is_none());
    }

    // ---- DEF-623: Codex entitlement authority -------------------------------

    #[test]
    fn a_bare_codex_refusal_never_writes_billing_state() {
        // The tier-mismatch case. Benching here idles prepaid capacity, which
        // `docs/v1/architecture/routing-capacity.md` calls the cardinal sin.
        let store = StateStore::new_empty();
        let signal = store.record_codex_entitlement_denial("codex/a", "gpt-5.6-sol", None);
        assert!(!signal.benches_account(), "one refusal is not evidence");
        assert_eq!(
            store.account_states()["codex/a"].billing_status,
            BillingStatus::Unknown,
            "a model-scoped refusal must not write billing authority"
        );
        assert!(store.is_available("codex/a"));
    }

    #[test]
    fn refusing_a_model_the_account_served_takes_account_authority() {
        // The DEF-134 production shape: the entitlement existed and stopped.
        let store = StateStore::new_empty();
        store.record_codex_serve("codex/a", "gpt-5.6-sol");
        let signal = store.record_codex_entitlement_denial("codex/a", "gpt-5.6-sol", None);
        assert!(signal.benches_account());
        assert_eq!(
            signal.witness().map(|w| w.as_str()),
            Some("previously_served")
        );
    }

    #[test]
    fn provider_backoff_extends_without_shortening_concurrent_cooldown() {
        let store = StateStore::new_empty();
        assert!(store.set_cooldown_at("codex/a", 60_000, Some(1_000)));
        assert!(!store.extend_cooldown_at("codex/a", 1_000, Some(2_000)));
        assert_eq!(store.account_states()["codex/a"].cooldown_until_ms, 61_000);
        assert!(store.extend_cooldown_at("codex/a", 120_000, Some(2_000)));
        assert!(!store.extend_cooldown_at("codex/a", 1_000, None));
        assert!(!store.extend_cooldown_at("codex/a", 1_000, Some(u64::MAX)));
        assert_eq!(store.account_states()["codex/a"].cooldown_until_ms, 122_000);
    }

    fn codex_plan_snapshot(plan: &str, observed_at_ms: u64) -> CodexResourceSnapshot {
        CodexResourceSnapshot {
            plan_type: Some(plan.to_owned()),
            primary: None,
            secondary: None,
            paid_credits: None,
            reset_credits_available: None,
            reset_credits: Vec::new(),
            provider_limit_reached: false,
            observed_at_ms,
            auth_freshness: CodexAuthFreshness::Valid,
            last_error_code: None,
        }
    }

    /// `MultiModel` takes account authority only with both BEY-7007
    /// witnesses: a fresh poll measured `free`, and a refused model is one the
    /// pool serves.
    #[test]
    fn two_distinct_refusals_with_both_witnesses_take_account_authority() {
        let store = StateStore::new_empty();
        store.record_codex_serve("codex/b", "gpt-5.6-codex");
        let now = wall_millis_at(SystemTime::now()).unwrap();
        store.update_codex_resource_snapshot("key-a", codex_plan_snapshot("free", now));
        assert!(!store
            .record_codex_entitlement_denial("codex/a", "gpt-5.6-sol", Some("key-a"))
            .benches_account());
        let second =
            store.record_codex_entitlement_denial("codex/a", "gpt-5.6-codex", Some("key-a"));
        assert!(second.benches_account());
        assert_eq!(second.witness().map(|w| w.as_str()), Some("multi_model"));
    }

    /// BEY-7007 regression (the 2026-10-29 pool-wide 403): two refusals for
    /// two never-served models on a fresh paid plan — including the Codex
    /// 0.166.0 `promax` name the predecessor plan list did not recognize —
    /// keep the account routable and write no billing authority. Without any
    /// plan poll the same breadth is still only rollout evidence.
    #[test]
    fn two_never_served_refusals_on_a_fresh_paid_plan_keep_the_account_routable() {
        for plan in [Some("promax"), Some("pro"), None] {
            let store = StateStore::new_empty();
            let now = wall_millis_at(SystemTime::now()).unwrap();
            if let Some(plan) = plan {
                store.update_codex_resource_snapshot("key-a", codex_plan_snapshot(plan, now));
            }
            for model in ["gpt-6.1-terra", "gpt-6-sol"] {
                let signal = store.record_codex_entitlement_denial("codex/a", model, Some("key-a"));
                assert!(!signal.benches_account(), "{plan:?} {model}");
                assert_eq!(signal.as_str(), "model_refused");
            }
            let states = store.account_states();
            assert_eq!(
                states["codex/a"].billing_status,
                BillingStatus::Unknown,
                "{plan:?}"
            );
            assert_eq!(states["codex/a"].codex_denied_models.len(), 2);
            assert!(store.is_available("codex/a"), "{plan:?}");
        }
        // A stale poll is not fresh evidence in either direction.
        let store = StateStore::new_empty();
        let stale = wall_millis_at(SystemTime::now())
            .unwrap()
            .saturating_sub(CODEX_PLAN_EVIDENCE_FRESH_MS + 60_000);
        let snapshot = codex_plan_snapshot("free", stale);
        assert_eq!(
            snapshot.plan_witness(stale + CODEX_PLAN_EVIDENCE_FRESH_MS + 60_000),
            crate::codex_entitlement::PlanWitness::Unmeasured
        );
        assert!(codex_plan_snapshot("promax", stale).fresh_paid_plan(stale));
        assert!(!codex_plan_snapshot("go", stale).fresh_paid_plan(stale));
        store.update_codex_resource_snapshot("key-a", snapshot);
        store.record_codex_serve("codex/b", "gpt-6.1-terra");
        for model in ["gpt-6.1-terra", "gpt-6-sol"] {
            assert!(!store
                .record_codex_entitlement_denial("codex/a", model, Some("key-a"))
                .benches_account());
        }
    }

    #[test]
    fn the_codex_probe_permit_is_not_a_one_way_door_and_keeps_its_witness() {
        // Without a recovery arm a benched Codex account is enqueued for
        // recheck and never dequeued. Prove the block lifts AND that a still
        // lapsed account is re-benched by its retained witness on the very next
        // refusal — so recovery costs exactly one request per backoff window.
        let store = StateStore::new_empty();
        store.record_codex_serve("codex/a", "gpt-5.6-sol");
        assert!(store
            .record_codex_entitlement_denial("codex/a", "gpt-5.6-sol", None)
            .benches_account());
        store.set_billing_status("codex/a", BillingStatus::Inactive);
        assert!(store.account_states()["codex/a"]
            .billing_status
            .blocks_routing());

        assert!(
            store.permit_codex_entitlement_probe("codex/a"),
            "probe granted"
        );
        assert!(
            !store.account_states()["codex/a"]
                .billing_status
                .blocks_routing(),
            "the probe permit must actually unblock routing"
        );

        let again = store.record_codex_entitlement_denial("codex/a", "gpt-5.6-sol", None);
        assert!(
            again.benches_account(),
            "the witness must survive the probe so a still-lapsed account re-benches at once"
        );
    }

    #[test]
    fn a_known_codex_pair_is_a_read_only_hot_path() {
        // The serve path must not write on every 2xx. Once (account, model) is
        // known, repeated successes inside the refresh interval must leave the
        // stored stamp untouched — that is the observable proxy for "no insert,
        // no prune, no allocation" on the hottest path in the pool.
        let store = StateStore::new_empty();
        store.record_codex_serve("codex/a", "gpt-5.6-sol");
        let first = store.account_states()["codex/a"].codex_served_models["gpt-5.6-sol"];
        for _ in 0..500 {
            store.record_codex_serve("codex/a", "gpt-5.6-sol");
        }
        let after = store.account_states()["codex/a"].codex_served_models["gpt-5.6-sol"];
        assert_eq!(
            first, after,
            "a known pair must not be re-stamped on every serve"
        );
        assert_eq!(
            store.account_states()["codex/a"].codex_served_models.len(),
            1,
            "repeated serves must not grow the witness"
        );
    }

    #[test]
    fn the_codex_serve_leaf_still_marks_last_used() {
        // It subsumes set_last_used; prove the subsumed behavior did not vanish.
        let store = StateStore::new_empty();
        store.record_codex_serve("codex/a", "gpt-5.6-sol");
        assert_eq!(store.get_last_used().as_deref(), Some("codex/a"));
    }

    #[test]
    fn the_entitlement_witness_is_bounded() {
        // The model string is client-chosen, so an unbounded map here would be
        // a caller-driven growth path in durable state.
        let store = StateStore::new_empty();
        for i in 0..200 {
            store.record_codex_entitlement_denial("codex/a", &format!("model-{i}"), None);
        }
        let states = store.account_states();
        assert!(
            states["codex/a"].codex_denied_models.len() <= CODEX_WITNESS_CAP,
            "witness grew to {} entries",
            states["codex/a"].codex_denied_models.len()
        );
    }

    #[test]
    fn probe_permit_is_inert_on_an_unblocked_account() {
        let store = StateStore::new_empty();
        store.set_billing_status("codex/a", BillingStatus::Active);
        assert!(
            !store.permit_codex_entitlement_probe("codex/a"),
            "nothing to un-block"
        );
        assert_eq!(
            store.account_states()["codex/a"].billing_status,
            BillingStatus::Active,
            "an active account must not be downgraded to Unknown"
        );
    }

    #[test]
    fn wall_milliseconds_and_deadlines_never_wrap_the_public_u64_domain() {
        let exact = Duration::from_millis(u64::MAX);
        assert_eq!(epoch_millis_u64(exact), Some(u64::MAX));
        let oversized = Duration::new(u64::MAX, 999_000_000);
        assert!(oversized.as_millis() > u128::from(u64::MAX));
        assert_eq!(epoch_millis_u64(oversized), None);
        if let Some(exact_wall) = UNIX_EPOCH.checked_add(exact) {
            assert_eq!(
                wall_millis_at(exact_wall),
                None,
                "the compatibility sentinel is not an authority timestamp"
            );
        }
        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_millis(1)).unwrap();
        assert_eq!(wall_millis_at(before_epoch), None);
        assert_eq!(checked_wall_deadline(Some(100), 50), Some(150));
        assert_eq!(checked_wall_deadline(None, 50), None);
        assert_eq!(checked_wall_deadline(Some(u64::MAX), 0), None);
        assert_eq!(checked_wall_deadline(Some(u64::MAX - 1), 1), None);
        assert_eq!(checked_wall_deadline(Some(u64::MAX - 1), 2), None);
        let quota = QuotaWindow {
            window_start_ms: u64::MAX - 1,
            input_tokens: u64::MAX,
            output_tokens: 1,
        };
        assert_eq!(quota.window_expires_ms(), None);
        assert_eq!(quota.total_tokens(), u64::MAX);

        let store = StateStore::new_empty();
        {
            let mut data = store.inner.lock();
            data.accounts.insert(
                "max-cooldown".to_owned(),
                AccountState {
                    cooldown_until_ms: 11,
                    quarantine_until_ms: 12,
                    ..Default::default()
                },
            );
            data.accounts.insert(
                "max-staggered".to_owned(),
                AccountState {
                    cooldown_until_ms: 21,
                    ..Default::default()
                },
            );
            data.accounts.insert(
                "max-model".to_owned(),
                AccountState {
                    model_cooldown_until_ms: HashMap::from([("opus".to_owned(), 31)]),
                    ..Default::default()
                },
            );
            data.sticky.insert(
                "max-sticky".to_owned(),
                StickyEntry {
                    account_name: "prior".to_owned(),
                    expires_at_ms: 41,
                },
            );
        }
        assert!(!store.set_cooldown_at("max-cooldown", 2, Some(u64::MAX - 1)));
        assert!(!store.set_cooldown_staggered_at("max-staggered", 2, Some(u64::MAX - 1)));
        assert!(!store.set_model_cooldown_staggered_at("max-model", "opus", 2, Some(u64::MAX - 1)));
        assert!(!store.set_sticky_at("max-sticky", "replacement", 2, Some(u64::MAX - 1)));
        assert!(!store.set_quarantine_until_checked("max-cooldown", u64::MAX));
        let data = store.inner.lock();
        assert_eq!(data.accounts["max-cooldown"].cooldown_until_ms, 11);
        assert_eq!(data.accounts["max-cooldown"].quarantine_until_ms, 12);
        assert_eq!(data.accounts["max-staggered"].cooldown_until_ms, 21);
        assert_eq!(
            data.accounts["max-model"].model_cooldown_until_ms["opus"],
            31
        );
        assert_eq!(data.sticky["max-sticky"].account_name, "prior");
        assert_eq!(data.sticky["max-sticky"].expires_at_ms, 41);
    }

    #[test]
    fn signed_wall_clock_loss_preserves_quota_and_refuses_money_day_authority() {
        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_nanos(1)).unwrap();
        assert_eq!(epoch_secs_at(before_epoch), None);
        assert_eq!(retention_cutoff_day(before_epoch, 90), None);
        assert_eq!(retention_cutoff_day_at(Some(u64::MAX), 90), None);

        let store = StateStore::new_empty();
        assert_eq!(store.budget_day_key_at(before_epoch), None);
        assert_eq!(store.budget_day_key_from_millis(Some(u64::MAX)), None);

        assert!(reset_is_active(500, None));
        assert!(!window_has_rolled(Some(500), None));
        assert!(window_is_exhausted(Some("exhausted"), Some(500), None));
        assert!(window_is_exhausted(Some("exhausted"), None, None));
        assert!(!window_is_exhausted(Some("exhausted"), None, Some(100)));
        assert!(!window_is_exhausted(Some("allowed"), Some(500), None));

        let mut sticky = HashMap::from([(
            "expired".to_owned(),
            StickyEntry {
                account_name: "api".to_owned(),
                expires_at_ms: 1,
            },
        )]);
        retain_unexpired_sticky(&mut sticky, None);
        assert!(sticky.contains_key("expired"));
        retain_unexpired_sticky(&mut sticky, Some(2));
        assert!(sticky.is_empty());
    }

    #[test]
    fn invalid_wall_sample_refuses_availability_and_budget_mutation() {
        let store = StateStore::new_empty();
        assert!(!store.is_available_at("fresh", None));
        assert!(!store.is_available_at("fresh", Some(u64::MAX)));
        assert!(store.is_available_at("fresh", Some(100)));
        assert!(!store.is_available_for_model_at("fresh", "opus", None));

        let day = budget_day_key_for(1, 0);
        {
            let mut data = store.inner.lock();
            data.budget_reservations.insert(
                "existing".to_owned(),
                BudgetReservation {
                    strict: None,
                    account: "api".to_owned(),
                    day,
                    usd: 4.0,
                    created_ms: 1,
                    attempt: None,
                    credit: None,
                },
            );
            data.per_account_daily
                .entry("api".to_owned())
                .or_default()
                .insert(
                    CLOCKLESS_BUDGET_DAY.to_owned(),
                    DailyBucket {
                        api_cost_usd: 1.0,
                        ..Default::default()
                    },
                );
        }

        assert!(store.reserve_budget_at("api", 1.0, 10.0, None).is_none());
        assert!(store
            .reserve_budget_at("api", 1.0, 10.0, Some(u64::MAX))
            .is_none());
        let data = store.inner.lock();
        assert_eq!(data.budget_reservations.len(), 1);
        assert!(data.budget_reservations.contains_key("existing"));
        assert_eq!(
            data.per_account_daily["api"][CLOCKLESS_BUDGET_DAY].api_cost_usd,
            1.0
        );
        assert!(data.paid_spend_daily.is_empty());
    }

    #[test]
    fn completed_accounting_survives_clock_loss_and_resolves_conservatively() {
        let store = StateStore::new_empty();
        let model = "gpt-5.4";
        let spend = crate::pricing::TokenSpend {
            input: 200_000,
            cache_read: 300_000,
            cache_creation: 20_000,
            cache_creation_1h: 0,
            output: 10_000,
        };
        let cost = crate::pricing::api_cost_usd_at(model, false, spend);

        store.record_usage_at("api", 7, 11, None);
        store.record_account_cost_at("api", model, false, spend, None);
        store.record_global_at(model, false, spend, None);
        {
            let data = store.inner.lock();
            let quota = &data.quota["api"];
            assert_eq!(quota.window_start_ms, 0);
            assert_eq!((quota.input_tokens, quota.output_tokens), (7, 11));
            let account = &data.per_account_daily["api"][CLOCKLESS_BUDGET_DAY];
            assert_eq!(
                (
                    account.input_tokens,
                    account.cache_read_tokens,
                    account.cache_creation_tokens,
                    account.output_tokens,
                ),
                (
                    spend.input,
                    spend.cache_read,
                    spend.cache_creation,
                    spend.output,
                )
            );
            assert!((account.api_cost_usd - cost).abs() < 1e-12);
            let global = &data.global_daily[CLOCKLESS_BUDGET_DAY];
            assert_eq!(
                (
                    global.input_tokens,
                    global.cache_read_tokens,
                    global.cache_creation_tokens,
                    global.output_tokens,
                ),
                (
                    spend.input,
                    spend.cache_read,
                    spend.cache_creation,
                    spend.output,
                )
            );
            assert!((global.api_cost_usd - cost).abs() < 1e-12);
            assert_eq!(
                (data.all_time_input, data.all_time_output),
                (spend.total_input(), spend.output)
            );
            assert!((data.all_time_cost_usd - cost).abs() < 1e-12);
        }

        let sampled_now_ms = 2 * 86_400_000 + 123;
        let current_day = budget_day_key_for(sampled_now_ms / 1_000, 0);
        store.record_usage_at("api", 13, 17, Some(sampled_now_ms));
        store.record_account_cost_at("api", model, false, spend, Some(sampled_now_ms));
        store.record_global_at(model, false, spend, Some(sampled_now_ms));
        let data = store.inner.lock();
        let quota = &data.quota["api"];
        assert_eq!(quota.window_start_ms, sampled_now_ms);
        assert_eq!((quota.input_tokens, quota.output_tokens), (20, 28));
        let per = &data.per_account_daily["api"];
        assert!(!per.contains_key(CLOCKLESS_BUDGET_DAY));
        let account = &per[&current_day];
        assert_eq!(
            (
                account.input_tokens,
                account.cache_read_tokens,
                account.cache_creation_tokens,
                account.output_tokens,
            ),
            (
                spend.input * 2,
                spend.cache_read * 2,
                spend.cache_creation * 2,
                spend.output * 2,
            )
        );
        assert!((account.api_cost_usd - cost * 2.0).abs() < 1e-12);
        assert!(!data.global_daily.contains_key(CLOCKLESS_BUDGET_DAY));
        let global = &data.global_daily[&current_day];
        assert_eq!(
            (
                global.input_tokens,
                global.cache_read_tokens,
                global.cache_creation_tokens,
                global.output_tokens,
            ),
            (
                spend.input * 2,
                spend.cache_read * 2,
                spend.cache_creation * 2,
                spend.output * 2,
            )
        );
        assert!((global.api_cost_usd - cost * 2.0).abs() < 1e-12);
        assert_eq!(
            (data.all_time_input, data.all_time_output),
            (spend.total_input() * 2, spend.output * 2)
        );
        assert!((data.all_time_cost_usd - cost * 2.0).abs() < 1e-12);
    }

    #[test]
    fn budget_reservation_uses_one_sample_for_day_ttl_and_created_time() {
        let store = StateStore::new_empty();
        let sampled_now_ms = 3 * 86_400_000 + 456;
        let expected_day = budget_day_key_for(sampled_now_ms / 1_000, 0);
        let id = store
            .reserve_budget_at("api", 1.0, 10.0, Some(sampled_now_ms))
            .expect("valid sampled wall time admits");
        {
            let mut data = store.inner.lock();
            let reservation = data.budget_reservations.get_mut(&id).unwrap();
            assert_eq!(reservation.day, expected_day);
            assert_eq!(reservation.created_ms, sampled_now_ms);
            reservation.created_ms = sampled_now_ms - RESERVATION_TTL_MS - 1;
        }

        assert!(store.reserve_budget_at("api", 1.0, 10.0, None).is_none());
        assert!(store.inner.lock().budget_reservations.contains_key(&id));
        let next_id = store
            .reserve_budget_at("api", 1.0, 10.0, Some(sampled_now_ms))
            .expect("same valid sample settles the stale hold and admits");
        let data = store.inner.lock();
        assert!(!data.budget_reservations.contains_key(&id));
        assert_eq!(
            data.budget_reservations[&next_id].created_ms,
            sampled_now_ms
        );
        assert!(
            (account_cost_for_day(&data.per_account_daily["api"], &expected_day) - 1.0).abs()
                < 1e-12
        );
    }

    #[test]
    fn clockless_paid_liability_blocks_the_next_valid_admission() {
        let store = StateStore::new_empty();
        let model = "gpt-5.4";
        let spend = crate::pricing::TokenSpend {
            input: 200_000,
            cache_read: 300_000,
            cache_creation: 20_000,
            cache_creation_1h: 0,
            output: 10_000,
        };
        let cost = crate::pricing::api_cost_usd_at(model, false, spend);
        store.record_account_cost_at("api", model, false, spend, None);

        {
            let data = store.inner.lock();
            let clockless = &data.per_account_daily["api"][CLOCKLESS_BUDGET_DAY];
            assert_eq!(
                (
                    clockless.input_tokens,
                    clockless.cache_read_tokens,
                    clockless.cache_creation_tokens,
                    clockless.output_tokens,
                ),
                (
                    spend.input,
                    spend.cache_read,
                    spend.cache_creation,
                    spend.output,
                ),
                "every priced class remains a liability while the day is unknown"
            );
        }

        let sampled_now_ms = 4 * 86_400_000;
        assert!(store
            .reserve_budget_at("api", 1.0, cost + 0.5, Some(sampled_now_ms))
            .is_none());
        let day = budget_day_key_for(sampled_now_ms / 1_000, 0);
        let data = store.inner.lock();
        let per = &data.per_account_daily["api"];
        assert!(!per.contains_key(CLOCKLESS_BUDGET_DAY));
        assert!((account_cost_for_day(per, &day) - cost).abs() < 1e-12);
        assert!(data.budget_reservations.is_empty());
    }

    #[test]
    fn invalid_rate_limit_clock_preserves_timestamp_without_dropping_headers() {
        let store = StateStore::new_empty();
        store.update_rate_limits_at(
            "api",
            RateLimitInfo {
                utilization_5h: Some(0.25),
                updated_ms: 9_999,
                ..Default::default()
            },
            Some(123),
        );
        store.update_rate_limits_at(
            "api",
            RateLimitInfo {
                utilization_5h: Some(0.5),
                updated_ms: u64::MAX,
                ..Default::default()
            },
            None,
        );
        let snapshot = store.rate_limit_snapshot();
        assert_eq!(snapshot["api"].updated_ms, 123);
        assert_eq!(snapshot["api"].utilization_5h, Some(0.5));

        store.update_rate_limits_at(
            "fresh",
            RateLimitInfo {
                utilization_7d: Some(0.75),
                updated_ms: u64::MAX,
                ..Default::default()
            },
            Some(u64::MAX),
        );
        let snapshot = store.rate_limit_snapshot();
        assert_eq!(snapshot["fresh"].updated_ms, 0);
        assert_eq!(snapshot["fresh"].utilization_7d, Some(0.75));
    }

    #[test]
    fn single_window_transport_update_preserves_the_other_windows_meter() {
        // 0.3.2-A D4 — §3.1.13 applied to rate-limit records. Seed BOTH windows
        // through the REAL header parser from the corpus fixture
        // codex/headers-both-windows.json; then ingest the ChatGPT Pro
        // single-window stream shape (codex/sse-rate-limits-primary-only.json:
        // primary only, `secondary: null`) through the ONE shared Codex
        // builder. The omitted window's stored meter must be RETAINED with its
        // ORIGINAL freshness stamp — structural omission is not observed-zero.
        let store = StateStore::new_empty();
        let now_ms = 1_755_000_000_000_u64;
        let envelope: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/provider/codex/headers-both-windows.json"
        ))
        .expect("both-windows fixture parses");
        let mut headers = axum::http::HeaderMap::new();
        for entry in envelope["headers"].as_array().expect("headers array") {
            headers.insert(
                axum::http::HeaderName::from_bytes(
                    entry["name"].as_str().expect("header name").as_bytes(),
                )
                .expect("fixture header name"),
                entry["value"]
                    .as_str()
                    .expect("header value")
                    .parse()
                    .expect("fixture header value"),
            );
        }
        let seeded = crate::provider::Provider::OpenAI
            .parse_rate_limits_at(&headers, now_ms)
            .expect("both windows parse");
        assert_eq!(seeded.utilization_5h, Some(0.4), "seed premise");
        assert_eq!(seeded.utilization_7d, Some(0.8), "seed premise");
        let seeded_reset_7d = seeded.reset_7d.expect("seeded 7d reset");
        store.update_rate_limits_at("codex/main", seeded, Some(now_ms));

        // The primary-only stream record (the exact fields
        // sse-rate-limits-primary-only.sse carries), through the same shared
        // builder the proxy's stream mapper wraps; the stream cannot carry the
        // enforcement signal (Unknown).
        let later_ms = now_ms + 60_000;
        let update = crate::provider::codex_rate_limit_info(
            Some(later_ms),
            later_ms,
            Some(crate::provider::CodexWindow {
                util: 0.45,
                window_secs: Some(240 * 60),
                reset_at: Some(1_755_010_000),
            }),
            None,
            CodexLimitSignal::Unknown,
        );
        store.update_rate_limits_at("codex/main", update, Some(later_ms));
        let retained = &store.rate_limit_snapshot()["codex/main"];
        assert_eq!(
            retained.utilization_5h,
            Some(0.45),
            "the REPORTED window replaces"
        );
        assert_eq!(
            retained.utilization_7d,
            Some(0.8),
            "the omitted window's stored meter must be retained, not erased"
        );
        assert_eq!(retained.reset_7d, Some(seeded_reset_7d));
        assert_eq!(
            retained.window_7d_updated_ms,
            Some(now_ms),
            "the retained slot keeps its ORIGINAL freshness stamp"
        );
        assert_eq!(retained.window_5h_updated_ms, Some(later_ms));

        // Negative control: a window REPORTED at util 0.0 DOES replace —
        // omitted is not the same as reported-low.
        let third_ms = now_ms + 120_000;
        let reported_zero = crate::provider::codex_rate_limit_info(
            Some(third_ms),
            third_ms,
            None,
            Some(crate::provider::CodexWindow {
                util: 0.0,
                window_secs: Some(7 * 24 * 60 * 60),
                reset_at: Some(1_755_604_800),
            }),
            CodexLimitSignal::Unknown,
        );
        store.update_rate_limits_at("codex/main", reported_zero, Some(third_ms));
        let replaced = &store.rate_limit_snapshot()["codex/main"];
        assert_eq!(
            replaced.utilization_7d,
            Some(0.0),
            "an explicitly reported zero-adjacent window replaces"
        );
        assert_eq!(replaced.window_7d_updated_ms, Some(third_ms));
        assert_eq!(
            replaced.utilization_5h,
            Some(0.45),
            "and the now-omitted 5h slot is retained in turn"
        );
        assert_eq!(replaced.window_5h_updated_ms, Some(later_ms));
    }

    /// HVT-EDGE-07 (b): a slot's declared duration and backend label travel
    /// with the slot. A later record that omits the slot carries them forward
    /// beside its meter; a record that reports the slot replaces them,
    /// including with `None` when it declares no duration.
    #[test]
    fn codex_window_duration_and_label_carry_forward_with_their_slot() {
        let store = StateStore::new_empty();
        let now_ms = 1_700_000_000_000_u64;
        let seeded = crate::provider::codex_rate_limit_info(
            Some(now_ms),
            now_ms,
            Some(crate::provider::CodexWindow {
                util: 0.4,
                window_secs: Some(300 * 60),
                reset_at: None,
            }),
            Some(crate::provider::CodexWindow {
                util: 0.8,
                window_secs: Some(10_080 * 60),
                reset_at: None,
            }),
            CodexLimitSignal::Unknown,
        );
        store.update_rate_limits_at("codex/main", seeded, Some(now_ms));

        let later_ms = now_ms + 60_000;
        let primary_only = crate::provider::codex_rate_limit_info(
            Some(later_ms),
            later_ms,
            Some(crate::provider::CodexWindow {
                util: 0.45,
                window_secs: Some(300 * 60),
                reset_at: None,
            }),
            None,
            CodexLimitSignal::Unknown,
        );
        store.update_rate_limits_at("codex/main", primary_only, Some(later_ms));
        let retained = &store.rate_limit_snapshot()["codex/main"];
        assert_eq!(retained.utilization_5h, Some(0.45));
        assert_eq!(retained.window_secs_5h, Some(18_000));
        assert_eq!(retained.window_label_5h.as_deref(), Some("primary"));
        assert_eq!(retained.utilization_7d, Some(0.8), "premise: carried");
        assert_eq!(
            retained.window_secs_7d,
            Some(604_800),
            "the omitted slot keeps its declared duration"
        );
        assert_eq!(retained.window_label_7d.as_deref(), Some("secondary"));

        // Negative control: a REPORTED 7d slot with no declared duration
        // replaces the duration with None rather than keeping the old one.
        let third_ms = now_ms + 120_000;
        let undeclared = crate::provider::codex_rate_limit_info(
            Some(third_ms),
            third_ms,
            None,
            Some(crate::provider::CodexWindow {
                util: 0.1,
                window_secs: None,
                reset_at: None,
            }),
            CodexLimitSignal::Unknown,
        );
        store.update_rate_limits_at("codex/main", undeclared, Some(third_ms));
        let replaced = &store.rate_limit_snapshot()["codex/main"];
        assert_eq!(replaced.utilization_7d, Some(0.1));
        assert_eq!(replaced.window_secs_7d, None);
        assert_eq!(replaced.window_label_7d.as_deref(), Some("secondary"));
        assert_eq!(
            replaced.window_secs_5h,
            Some(18_000),
            "and the now-omitted 5h slot keeps its own"
        );
    }

    #[test]
    fn a_stampless_legacy_record_still_routes_on_record_level_freshness() {
        // The §3.1.12 adoption-trap answer: a persisted record from BEFORE the
        // per-window stamps deserializes with stamps None and every freshness
        // consumer falls back to the record-level updated_ms.
        let legacy_json = r#"{
            "utilization_5h": 0.2, "reset_5h": 1755010000, "status_5h": "allowed",
            "utilization_7d": null, "reset_7d": null, "status_7d": null,
            "overage_status": null, "overage_disabled_reason": null,
            "representative_claim": null, "parallel_limit": null,
            "parallel_in_flight": null, "booster_balance_cents": null,
            "booster_total_cents": null, "booster_monthly_used_cents": null,
            "booster_monthly_limit_cents": null,
            "booster_monthly_limit_enabled": null, "booster_currency": null,
            "updated_ms": 1755000000000
        }"#;
        let legacy: RateLimitInfo =
            serde_json::from_str(legacy_json).expect("a pre-stamp persisted record deserializes");
        assert_eq!(legacy.window_5h_updated_ms, None);
        assert_eq!(legacy.window_7d_updated_ms, None);
        assert_eq!(legacy.updated_ms, 1_755_000_000_000);
    }

    #[test]
    fn codex_unknown_meter_preserves_binding_signal_until_explicit_clear() {
        let store = StateStore::new_empty();
        let now_ms = 1_700_000_000_000_u64;
        let future_reset = now_ms / 1_000 + 3_600;

        // Names from the corpus fixture codex/headers-signal-saturation.json;
        // the declared window and reset are re-anchored to this test's clock.
        let envelope: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/provider/codex/headers-signal-saturation.json"
        ))
        .expect("signal-saturation fixture parses");
        let mut headers = axum::http::HeaderMap::new();
        for entry in envelope["headers"].as_array().expect("headers array") {
            let name = entry["name"].as_str().expect("header name");
            let value = match name {
                "x-codex-primary-window-minutes" => "300".to_owned(),
                "x-codex-primary-reset-at" => future_reset.to_string(),
                _ => entry["value"].as_str().expect("header value").to_owned(),
            };
            headers.insert(
                axum::http::HeaderName::from_bytes(name.as_bytes()).expect("fixture header name"),
                value.parse().expect("fixture header value"),
            );
        }
        let limited = crate::provider::Provider::OpenAI
            .parse_rate_limits_at(&headers, now_ms)
            .expect("the production header parser recognizes Codex windows");
        store.update_rate_limits_at("codex/main", limited, Some(now_ms));

        // Exact streamed-event shape: a newer meter and no signal authority.
        // A whole-record replacement that treated this as explicit false would
        // turn the account routable and make the detector below red.
        let unknown = RateLimitInfo {
            utilization_5h: Some(0.75),
            reset_5h: Some(future_reset + 30),
            status_5h: Some("allowed".to_owned()),
            codex_limit_signal: Some(CodexLimitSignal::Unknown),
            ..Default::default()
        };
        store.update_rate_limits_at("codex/main", unknown, Some(now_ms + 1));
        let retained = &store.rate_limit_snapshot()["codex/main"];
        assert_eq!(retained.utilization_5h, Some(0.75));
        assert_eq!(retained.status_5h.as_deref(), Some("exhausted"));
        assert_eq!(retained.reset_5h, Some(future_reset));
        assert_eq!(
            retained.codex_limit_signal,
            Some(CodexLimitSignal::Limited(
                CodexLimitKind::WorkspaceOwnerUsageLimitReached
            ))
        );
        assert!(retained.is_exhausted_at(now_ms / 1_000));

        // A signal-capable source may explicitly clear the prior authority.
        let clear = RateLimitInfo {
            utilization_5h: Some(0.75),
            reset_5h: Some(future_reset + 60),
            status_5h: Some("allowed".to_owned()),
            codex_limit_signal: Some(CodexLimitSignal::ExplicitNotLimited),
            ..Default::default()
        };
        store.update_rate_limits_at("codex/main", clear, Some(now_ms + 2));
        let cleared = &store.rate_limit_snapshot()["codex/main"];
        assert_eq!(cleared.status_5h.as_deref(), Some("allowed"));
        assert_eq!(
            cleared.codex_limit_signal,
            Some(CodexLimitSignal::ExplicitNotLimited)
        );
        assert!(!cleared.is_exhausted_at(now_ms / 1_000));
    }

    #[test]
    fn codex_unknown_meter_does_not_resurrect_an_elapsed_signal() {
        let store = StateStore::new_empty();
        let now_ms = 1_700_000_000_000_u64;
        store.update_rate_limits_at(
            "codex/main",
            RateLimitInfo {
                utilization_5h: Some(1.0),
                reset_5h: Some(now_ms / 1_000 - 1),
                status_5h: Some("exhausted".to_owned()),
                codex_limit_signal: Some(CodexLimitSignal::Limited(
                    CodexLimitKind::RateLimitReached,
                )),
                ..Default::default()
            },
            Some(now_ms - 10),
        );
        store.update_rate_limits_at(
            "codex/main",
            RateLimitInfo {
                utilization_5h: Some(0.8),
                reset_5h: Some(now_ms / 1_000 + 3_600),
                status_5h: Some("allowed".to_owned()),
                codex_limit_signal: Some(CodexLimitSignal::Unknown),
                ..Default::default()
            },
            Some(now_ms),
        );
        let current = &store.rate_limit_snapshot()["codex/main"];
        assert_eq!(current.status_5h.as_deref(), Some("allowed"));
        assert_eq!(current.codex_limit_signal, Some(CodexLimitSignal::Unknown));
        assert!(!current.is_exhausted_at(now_ms / 1_000));
    }

    #[test]
    fn codex_signal_provenance_round_trips_through_the_durable_store() {
        let path = std::env::temp_dir().join(format!(
            "throttle_codex_signal_{}.json",
            uuid::Uuid::new_v4()
        ));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
                for ext in ["sqlite", "sqlite-wal", "sqlite-shm"] {
                    let _ = std::fs::remove_file(self.0.with_extension(ext));
                }
            }
        }
        let _cleanup = Cleanup(path.clone());
        {
            let store = StateStore::load(&path);
            store.update_rate_limits(
                "codex/main",
                RateLimitInfo {
                    utilization_7d: Some(1.0),
                    reset_7d: Some(
                        wall_millis_at(SystemTime::now()).unwrap_or_default() / 1_000 + 60,
                    ),
                    status_7d: Some("exhausted".to_owned()),
                    codex_limit_signal: Some(CodexLimitSignal::Limited(
                        CodexLimitKind::WorkspaceMemberCreditsDepleted,
                    )),
                    ..Default::default()
                },
            );
            store.flush_sync();
        }
        let reloaded = StateStore::load(&path);
        assert_eq!(
            reloaded.rate_limit_snapshot()["codex/main"].codex_limit_signal,
            Some(CodexLimitSignal::Limited(
                CodexLimitKind::WorkspaceMemberCreditsDepleted
            ))
        );
    }

    #[test]
    fn production_state_clock_authority_rejects_epoch_defaulting_sabotage() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            let Some(access_section) = production
                .split_once("// Billing / inference access")
                .and_then(|(_, tail)| tail.split_once("// Health check state"))
                .map(|(section, _)| section)
            else {
                return false;
            };
            !production.contains("fn now_ms()")
                && !production.contains("now_ms()")
                && production
                    .matches(".filter(|&millis| millis != u64::MAX)")
                    .count()
                    == 3
                && production.contains("fn checked_wall_deadline(")
                && production.contains(".checked_add(duration_ms)")
                && production.contains(".filter(|&deadline| deadline != u64::MAX)")
                && production.contains("fn today_key(&self) -> Option<String>")
                && production.matches("return f64::MAX;").count() == 3
                && production.contains("sampled_now_ms.is_some_and(|now_ms|")
                && production.matches("None => true,").count() == 3
                && production.contains("fn reserve_budget_at(")
                && production.contains(
                    "let now_ms = sampled_now_ms\n            .filter(|&now_ms| now_ms != u64::MAX)\n            .ok_or(CeilingBudgetRefusal::ClockUnavailable)?;",
                )
                && production
                    .contains("let ttl_cutoff = now_ms.saturating_sub(RESERVATION_TTL_MS);")
                && production.contains("created_ms: now_ms,")
                && production.contains("const CLOCKLESS_BUDGET_DAY: &str = \"~clock-unavailable\";")
                && production.contains("resolve_clockless_daily_bucket(per, &today)")
                && production.contains("account_cost_for_day(per, &today)")
                && production.contains("invalid wall clock for capacity sample")
                && production.contains("invalid wall clock for capacity import")
                && production.contains("epoch_secs_at(SystemTime::now())")
                && access_section.contains("fn checked_access_recheck(")
                && access_section.contains("sampled_now_ms: Option<u64>")
                && access_section
                    .matches("wall_millis_at(SystemTime::now())")
                    .count()
                    == 4
                && access_section
                    .matches("Self::checked_access_recheck(sampled_now_ms, failures)")
                    .count()
                    == 3
                && access_section.contains(
                    "pub(crate) fn access_blocked_accounts_due_at<'a>(\n        &self,\n        names: &[&'a str],\n        sampled_now_ms: Option<u64>,",
                )
                && !access_section.contains("checked_at_ms.saturating_add")
                && !production
                    .contains("duration_since(UNIX_EPOCH)\n            .unwrap_or_default()")
                && !production.contains(
                    "duration_since(UNIX_EPOCH)\n                    .unwrap_or_default()",
                )
        }

        let source = include_str!("state.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            (".filter(|&millis| millis != u64::MAX)", ".filter(|_| true)"),
            (".checked_add(duration_ms)", ".saturating_add(duration_ms)"),
            ("fn reserve_budget_at(", "fn reserve_budget_unchecked_at("),
            (
                "let now_ms = sampled_now_ms\n            .filter(|&now_ms| now_ms != u64::MAX)\n            .ok_or(CeilingBudgetRefusal::ClockUnavailable)?;",
                "let now_ms = now_ms_pub();",
            ),
            ("created_ms: now_ms,", "created_ms: now_ms_pub(),"),
            (
                "const CLOCKLESS_BUDGET_DAY: &str = \"~clock-unavailable\";",
                "const CLOCKLESS_BUDGET_DAY_REMOVED: &str = \"~clock-unavailable\";",
            ),
            ("resolve_clockless_daily_bucket(per, &today)", "false"),
            ("return f64::MAX;", "return 0.0;"),
            (
                "sampled_now_ms.is_some_and(|now_ms|",
                "Some(u64::MAX).is_some_and(|now_ms|",
            ),
            ("None => true,", "None => false,"),
            (
                "invalid wall clock for capacity sample",
                "capacity sample uses compatibility sentinel",
            ),
            (
                "fn checked_access_recheck(",
                "fn unchecked_access_recheck(",
            ),
            (
                "self.set_billing_status_at(name, status, wall_millis_at(SystemTime::now()))",
                "self.set_billing_status_at(name, status, None)",
            ),
            (
                "self.set_billing_status_at(name, status, wall_millis_at(SystemTime::now()))",
                "self.set_billing_status_at(name, status, Some(u64::MAX))",
            ),
            (
                "Self::checked_access_recheck(sampled_now_ms, failures)",
                "Some((sampled_now_ms?, u64::MAX))",
            ),
            (
                "pub(crate) fn access_blocked_accounts_due_at<'a>(\n        &self,\n        names: &[&'a str],\n        sampled_now_ms: Option<u64>,",
                "pub(crate) fn access_blocked_accounts_due_at<'a>(\n        &self,\n        names: &[&'a str],\n        sampled_now_ms: u64,",
            ),
            (
                "acc.access_recheck_at_ms = recheck_at_ms;",
                "acc.access_recheck_at_ms = checked_at_ms.saturating_add(Self::access_backoff_ms(failures));",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(sabotaged, source, "sabotage premise missing: {needle}");
            assert!(
                !contract(&sabotaged),
                "authority sabotage must turn the detector red: {needle}"
            );
        }
    }

    #[test]
    fn budget_day_key_retains_unsigned_epoch_and_offset_boundaries() {
        let signed_max = i64::MAX as u64;
        assert_eq!(
            budget_day_key_for(signed_max + 1, -1),
            budget_day_key_for(signed_max, 0),
            "crossing i64::MAX must retain the unsigned epoch instead of wrapping to 1970"
        );
        assert_ne!(
            budget_day_key_for(signed_max + 1, 0),
            budget_day_key_for(0, 0),
            "a high unsigned money day must never collapse into the epoch day"
        );
        assert_eq!(
            budget_day_key_for(u64::MAX, i64::MAX),
            budget_day_key_for(u64::MAX, 0),
            "positive offset overflow saturates at the public epoch boundary"
        );
        assert_eq!(
            budget_day_key_for(0, i64::MIN),
            budget_day_key_for(0, 0),
            "a negative pre-epoch offset floors at the epoch day"
        );

        let high_day = budget_day_key_for(signed_max + 1, 0);
        let next_day = budget_day_key_for(signed_max + 86_401, 0);
        assert_ne!(
            high_day, next_day,
            "distinct high money days remain distinct"
        );
        let store = StateStore::new_empty();
        assert_eq!(
            store.overflow_budget_threshold_crossed_for_day("claude", &high_day, 50.0, 100.0),
            Some(50)
        );
        assert_eq!(
            store.overflow_budget_threshold_crossed_for_day("claude", &next_day, 50.0, 100.0),
            Some(50),
            "money-day deduplication must not merge distinct unsigned high days"
        );
    }

    #[test]
    fn test_sticky_ttl_expiry() {
        let store = StateStore::new_empty();
        let fp = "conv-fp-ttl";
        store.set_sticky(fp, "account1", 500); // 500 ms TTL
        assert_eq!(
            store.get_sticky(fp).as_deref(),
            Some("account1"),
            "sticky should be available immediately"
        );
        std::thread::sleep(std::time::Duration::from_millis(600));
        assert!(
            store.get_sticky(fp).is_none(),
            "sticky must expire after TTL elapses"
        );
    }

    /// BEY-7211: each dispatched success re-arms the binding from its own
    /// clock, so a conversation that keeps returning inside the TTL keeps its
    /// account; the first pick's deadline no longer bounds it.
    #[test]
    fn sticky_refresh_slides_the_deadline_from_each_success() {
        let store = StateStore::new_empty();
        assert!(store.set_sticky_at("conv", "home", 600_000, Some(1_000)));
        assert!(store.set_sticky_at("conv", "home", 600_000, Some(500_000)));
        assert_eq!(
            store.get_sticky_at("conv", Some(900_000)).as_deref(),
            Some("home"),
            "the first pick's 601_000 deadline must not bound a refreshed binding"
        );
        assert_eq!(store.get_sticky_at("conv", Some(1_100_000)), None);
    }

    fn fill_sticky_to_cap(store: &StateStore) {
        let mut data = store.inner.lock();
        for i in 0..MAX_STICKY_ENTRIES as u64 {
            data.sticky.insert(
                format!("fp-{i}"),
                StickyEntry {
                    account_name: "old".to_owned(),
                    expires_at_ms: 10_000 + i,
                },
            );
        }
    }

    /// BEY-7211 detector: a new binding into a map full of LIVE entries
    /// evicts only the soonest-expiring ones. The prior fallback cleared the
    /// whole map, re-placing every active conversation at once.
    #[test]
    fn sticky_cap_evicts_soonest_deadlines_never_the_whole_map() {
        let store = StateStore::new_empty();
        fill_sticky_to_cap(&store);
        assert!(store.set_sticky_at("fresh", "new", 600_000, Some(5_000)));
        let data = store.inner.lock();
        assert_eq!(data.sticky.len(), STICKY_EVICT_TO + 1);
        assert_eq!(data.sticky["fresh"].account_name, "new");
        let evicted = MAX_STICKY_ENTRIES - STICKY_EVICT_TO;
        assert!(!data.sticky.contains_key("fp-0"));
        assert!(!data.sticky.contains_key(&format!("fp-{}", evicted - 1)));
        assert!(data.sticky.contains_key(&format!("fp-{evicted}")));
        assert!(data
            .sticky
            .contains_key(&format!("fp-{}", MAX_STICKY_ENTRIES - 1)));
    }

    /// Expired entries are pruned before any live binding is evicted, and a
    /// refresh of an existing binding at the cap evicts nothing.
    #[test]
    fn sticky_cap_prunes_expired_first_and_refresh_never_evicts() {
        let store = StateStore::new_empty();
        fill_sticky_to_cap(&store);
        assert!(store.set_sticky_at("fp-0", "refreshed", 600_000, Some(5_000)));
        {
            let data = store.inner.lock();
            assert_eq!(data.sticky.len(), MAX_STICKY_ENTRIES);
            assert_eq!(data.sticky["fp-0"].account_name, "refreshed");
            assert_eq!(data.sticky["fp-0"].expires_at_ms, 605_000);
        }
        // At t=10_100 the hundred soonest entries (fp-1..=fp-100) are
        // expired; pruning them makes room without evicting a live binding.
        assert!(store.set_sticky_at("fresh", "new", 600_000, Some(10_100)));
        let data = store.inner.lock();
        assert_eq!(data.sticky.len(), MAX_STICKY_ENTRIES - 100 + 1);
        assert!(!data.sticky.contains_key("fp-100"));
        assert!(data.sticky.contains_key("fp-101"));
        assert!(data.sticky.contains_key("fp-0"));
    }

    #[test]
    fn test_cooldown_blocks_availability() {
        let store = StateStore::new_empty();
        store.set_cooldown("acc", 5_000); // 5s cooldown
        assert!(
            !store.is_available("acc"),
            "account should be unavailable during cooldown"
        );
    }

    #[test]
    fn test_disable_blocks_availability() {
        let store = StateStore::new_empty();
        store.disable_account("acc");
        assert!(
            !store.is_available("acc"),
            "disabled account must be unavailable"
        );
    }

    #[test]
    fn billing_and_inference_blocks_are_independent_from_auth_and_quota() {
        let store = StateStore::new_empty();
        assert!(store.is_available("acc"));
        store.set_model_cooldown_staggered("acc", "opus", 60_000);
        assert!(store.model_cooldown_until("acc", "opus").is_some());

        assert!(store.set_billing_status("acc", BillingStatus::PastDue));
        let past_due = &store.account_states()["acc"];
        assert!(past_due.access_blocked());
        assert!(!past_due.auth_failed);
        assert!(!past_due.disabled);
        assert!(!store.is_exhausted("acc"));
        assert!(!store.is_available("acc"));
        assert!(!store.is_available_for_model("acc", "opus"));
        assert!(!store.routing_snapshot().accounts["acc"].available);
        assert_eq!(
            store.model_cooldown_until("acc", "opus"),
            None,
            "a hard billing block has no timed cooldown wake authority"
        );

        store.set_billing_status("acc", BillingStatus::Unknown);
        assert_eq!(
            store.account_states()["acc"].billing_status,
            BillingStatus::PastDue,
            "an unrecognized profile value must not erase known billing evidence"
        );

        // An active profile is necessary but insufficient: routing stays
        // blocked until a real inference success proves access.
        store.set_billing_status("acc", BillingStatus::Active);
        assert!(!store.is_available("acc"));
        store.set_inference_allowed("acc");
        assert!(store.is_available("acc"));
        assert_eq!(
            store.account_states()["acc"].inference_access,
            InferenceAccess::Allowed
        );
    }

    #[test]
    fn organization_block_transition_deduplicates_and_auth_refresh_cannot_clear_it() {
        let store = StateStore::new_empty();
        store.set_model_cooldown_staggered("acc", "opus", 60_000);
        assert!(store.model_cooldown_until("acc", "opus").is_some());
        assert!(store.set_organization_blocked("acc", "oauth_not_allowed_for_organization"));
        assert!(
            !store.set_organization_blocked("acc", "oauth_not_allowed_for_organization"),
            "a concurrent duplicate 403 must not trigger a second notification"
        );
        store.set_auth_failed("acc");
        store.clear_auth_failed("acc");
        assert!(
            store.is_access_blocked("acc"),
            "OAuth refresh must not erase billing/policy authority"
        );
        assert!(!store.account_states()["acc"].auth_failed);
        assert!(!store.is_available_for_model("acc", "opus"));
        assert!(!store.routing_snapshot().accounts["acc"].available);
        assert_eq!(
            store.model_cooldown_until("acc", "opus"),
            None,
            "an organization hard block has no timed cooldown wake authority"
        );
    }

    #[test]
    fn invalid_or_overflowing_access_clock_preserves_backoff_authority() {
        fn timing(account: &AccountState) -> (u64, u64, u32) {
            (
                account.access_checked_at_ms,
                account.access_recheck_at_ms,
                account.access_recheck_failures,
            )
        }

        let store = StateStore::new_empty();
        assert!(store.set_organization_blocked_at(
            "billing",
            "seeded_organization_block",
            Some(10_000),
        ));
        let billing_timing = timing(&store.account_states()["billing"]);
        store.set_billing_status_at("billing", BillingStatus::PastDue, None);
        store.defer_access_recheck_at("billing", None);
        let billing = &store.account_states()["billing"];
        assert_eq!(billing.billing_status, BillingStatus::PastDue);
        assert_eq!(timing(billing), billing_timing);

        assert!(store.set_billing_status_at("organization", BillingStatus::PastDue, Some(20_000)));
        let organization_timing = timing(&store.account_states()["organization"]);
        store.set_organization_blocked_at(
            "organization",
            "overflowing_organization_block",
            Some(u64::MAX - 1),
        );
        let organization = &store.account_states()["organization"];
        assert_eq!(
            organization.inference_access,
            InferenceAccess::OrganizationBlocked
        );
        assert_eq!(
            organization.provider_error_code.as_deref(),
            Some("overflowing_organization_block")
        );
        assert_eq!(timing(organization), organization_timing);

        let names = ["billing", "organization"];
        assert!(store
            .access_blocked_accounts_due_at(&names, None)
            .is_empty());
        assert!(store
            .access_blocked_accounts_due_at(&names, Some(u64::MAX))
            .is_empty());
        assert_eq!(
            store.access_blocked_accounts_due_at(&names, Some(billing_timing.1)),
            vec!["billing"],
            "the invalid-clock assertions must cover an account that is due under valid authority"
        );

        assert!(store.set_billing_status_at("valid", BillingStatus::PastDue, Some(42_000)));
        let valid = &store.account_states()["valid"];
        assert_eq!(valid.access_checked_at_ms, 42_000);
        assert_eq!(valid.access_recheck_failures, 1);
        assert_eq!(valid.access_recheck_at_ms, 42_000 + ACCESS_RECHECK_BASE_MS);

        assert!(store.set_organization_blocked_at(
            "recovered_without_clock",
            "recoverable_organization_block",
            Some(75_000),
        ));
        let prior_checked_at =
            store.account_states()["recovered_without_clock"].access_checked_at_ms;
        store.set_inference_allowed_at("recovered_without_clock", None);
        let recovered = &store.account_states()["recovered_without_clock"];
        assert_eq!(recovered.inference_access, InferenceAccess::Allowed);
        assert_eq!(recovered.provider_error_code, None);
        assert_eq!(recovered.access_checked_at_ms, prior_checked_at);
        assert_eq!(recovered.access_recheck_at_ms, 0);
        assert_eq!(recovered.access_recheck_failures, 0);
    }

    #[test]
    fn billing_access_state_and_backoff_survive_restart() {
        let path = std::env::temp_dir().join(format!(
            "throttle_access_state_{}.json",
            uuid::Uuid::new_v4()
        ));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
                for ext in ["sqlite", "sqlite-wal", "sqlite-shm"] {
                    let _ = std::fs::remove_file(self.0.with_extension(ext));
                }
            }
        }
        let _cleanup = Cleanup(path.clone());
        let recheck_at;
        {
            let store = StateStore::load(&path);
            store.set_billing_status("acc", BillingStatus::PastDue);
            store.defer_access_recheck("acc");
            recheck_at = store.account_states()["acc"].access_recheck_at_ms;
            store.flush_sync();
        }
        let reloaded = StateStore::load(&path);
        let account = &reloaded.account_states()["acc"];
        assert_eq!(account.billing_status, BillingStatus::PastDue);
        assert_eq!(account.access_recheck_at_ms, recheck_at);
        assert!(account.access_recheck_failures >= 2);
        assert!(!reloaded.is_available("acc"));
    }

    #[test]
    fn v1_account_json_defaults_to_unknown_and_unblocked() {
        let account: AccountState =
            serde_json::from_str(r#"{"cooldown_until_ms":0,"disabled":false,"auth_failed":false}"#)
                .unwrap();
        assert_eq!(account.billing_status, BillingStatus::Unknown);
        assert_eq!(account.inference_access, InferenceAccess::Unknown);
        assert!(!account.access_blocked());
    }

    #[test]
    fn production_rejected_window_is_exhausted_only_at_full_utilization() {
        let now = 1_000_000;
        let production = RateLimitInfo {
            utilization_7d: Some(1.0),
            reset_7d: Some(now + 35 * 60 * 60),
            status_7d: Some("rejected".to_owned()),
            ..Default::default()
        };
        assert!(production.is_exhausted_at(now));
        assert_eq!(production.exhaustion_reset_at(now), production.reset_7d);

        let below_full = RateLimitInfo {
            utilization_7d: Some(0.999),
            ..production.clone()
        };
        assert!(
            !below_full.is_exhausted_at(now),
            "removing the full-utilization condition must flip the detector red"
        );
        let missing_reset = RateLimitInfo {
            reset_7d: None,
            ..production.clone()
        };
        assert!(!missing_reset.is_exhausted_at(now));
        assert!(!production.is_exhausted_at(production.reset_7d.unwrap()));
    }

    #[test]
    fn rejected_full_window_blocks_all_account_availability_surfaces() {
        let store = StateStore::new_empty();
        let now = wall_millis_at(SystemTime::now())
            .expect("test host supplies a valid wall-clock sample")
            / 1_000;
        store.update_rate_limits(
            "acc",
            RateLimitInfo {
                utilization_5h: Some(1.01),
                reset_5h: Some(now + 60 * 60),
                status_5h: Some("rejected".to_owned()),
                ..Default::default()
            },
        );
        assert!(!store.is_available("acc"));
        assert!(!store.is_available_for_model("acc", "opus"));
        assert!(store.is_exhausted("acc"));
        assert!(store.routing_snapshot().accounts["acc"].exhausted);
    }

    /// DEF-604: 'nan'/'inf' parse clean through `header_parse::<f64>`, but a
    /// non-finite utilization cannot round-trip state.json (serde_json
    /// persists it as `null`) or the engine event checksum. The write path
    /// scrubs it to structural absence at the one shared upstream point, so
    /// both substrates store identical facts and the record equals its own
    /// durable round-trip. The slot's OTHER fields are real evidence and
    /// must survive the scrub.
    #[test]
    fn non_finite_utilization_scrubs_to_structural_absence() {
        let store = StateStore::new_empty();
        let now = wall_millis_at(SystemTime::now())
            .expect("test host supplies a valid wall-clock sample")
            / 1_000;
        store.update_rate_limits(
            "acc",
            RateLimitInfo {
                utilization_5h: Some(f64::NAN),
                reset_5h: Some(now + 3_600),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(f64::INFINITY),
                ..Default::default()
            },
        );
        let stored = store.rate_limit_snapshot().remove("acc").unwrap();
        assert_eq!(stored.utilization_5h, None, "NaN scrubs to absence");
        assert_eq!(stored.reset_5h, Some(now + 3_600), "reset evidence stays");
        assert_eq!(stored.status_5h.as_deref(), Some("allowed"));
        assert_eq!(stored.utilization_7d, None, "inf scrubs to absence");
        // A slot whose ONLY field was the non-finite utilization is
        // structurally absent — no freshness stamp is minted for it.
        assert_eq!(stored.window_7d_updated_ms, None);
        assert!(stored.window_5h_updated_ms.is_some());
    }

    #[test]
    fn model_cooldown_is_scoped_to_the_family() {
        let store = StateStore::new_empty();
        // A Fable 429 benches only the (acc, fable) bucket.
        store.set_model_cooldown_staggered("acc", "fable", 30_000);
        assert!(
            !store.is_available_for_model("acc", "fable"),
            "fable bucket must be cooling"
        );
        assert!(
            store.is_available_for_model("acc", "opus"),
            "opus bucket on the SAME account must stay available"
        );
        assert!(
            store.is_available_for_model("acc", "sonnet"),
            "sonnet bucket on the SAME account must stay available"
        );
        // Account-wide availability is untouched — only the model bucket cooled.
        assert!(
            store.is_available("acc"),
            "account-wide availability must not be affected by a model bucket cooldown"
        );
        assert!(store.model_cooldown_until("acc", "fable").is_some());
        assert!(store.model_cooldown_until("acc", "opus").is_none());
    }

    /// BEY-7179: the short upstream-fault bench lengthens a family bucket but
    /// never shortens a longer one (an exhausted window's cooldown survives a
    /// later transport fault), and it never touches the account-wide bench.
    /// Sabotage: an unconditional insert (the staggered setter's overwrite)
    /// cuts the 600 s bench to 5 s and turns the second leg red.
    #[test]
    fn extend_model_cooldown_never_shortens_a_longer_bench() {
        let store = StateStore::new_empty();
        assert!(store.extend_model_cooldown_at("acc", "opus", 5_000, Some(1_000)));
        assert_eq!(
            store.inner.lock().accounts["acc"].model_cooldown_until_ms["opus"],
            6_000
        );
        store
            .inner
            .lock()
            .accounts
            .get_mut("acc")
            .unwrap()
            .model_cooldown_until_ms
            .insert("fable".to_owned(), 601_000);
        assert!(
            !store.extend_model_cooldown_at("acc", "fable", 5_000, Some(1_000)),
            "a longer quota bench must survive a short fault bench"
        );
        assert_eq!(
            store.inner.lock().accounts["acc"].model_cooldown_until_ms["fable"],
            601_000
        );
        assert!(store.extend_model_cooldown_at("acc", "opus", 9_000, Some(1_000)));
        assert_eq!(
            store.inner.lock().accounts["acc"].model_cooldown_until_ms["opus"],
            10_000
        );
        assert_eq!(store.inner.lock().accounts["acc"].cooldown_until_ms, 0);
        assert!(!store.extend_model_cooldown_at("acc", "opus", 5_000, None));
        assert!(store.extend_model_cooldown("live", "haiku", 5_000));
        assert!(!store.is_available_for_model("live", "haiku"));
        assert!(store.is_available_for_model("live", "opus"));
        assert!(store.is_available("live"));
    }

    #[test]
    fn account_wide_cooldown_still_blocks_every_model() {
        let store = StateStore::new_empty();
        // A 401/403/529 cools the whole account: every family is unavailable.
        store.set_cooldown("acc", 30_000);
        assert!(!store.is_available_for_model("acc", "fable"));
        assert!(!store.is_available_for_model("acc", "opus"));
        assert!(store.model_cooldown_until("acc", "opus").is_some());
    }

    #[test]
    fn test_quota_accumulates() {
        let store = StateStore::new_empty();
        store.record_usage("acc", 100, 50);
        store.record_usage("acc", 200, 75);
        let snap = store.quota_snapshot();
        let q = &snap["acc"];
        assert_eq!(q.input_tokens, 300);
        assert_eq!(q.output_tokens, 125);
        assert_eq!(q.total_tokens(), 425);
    }

    #[test]
    fn test_pinned_account_round_trip() {
        let store = StateStore::new_empty();
        assert!(store.get_pinned().is_none());
        store.set_pinned(Some("myaccount".into()));
        assert_eq!(store.get_pinned().as_deref(), Some("myaccount"));
        store.set_pinned(None);
        assert!(store.get_pinned().is_none());
    }

    #[test]
    fn test_last_used_round_trip() {
        let store = StateStore::new_empty();
        assert!(store.get_last_used().is_none());
        store.set_last_used("acc1");
        assert_eq!(store.get_last_used().as_deref(), Some("acc1"));
    }

    #[test]
    fn test_recent_requests_ring_buffer() {
        let store = StateStore::new_empty();
        // Fill past MAX_RECENT
        for i in 0..=(MAX_RECENT + 5) {
            store.record_request(RequestLog {
                ts_ms: i as u64,
                account: "acc".into(),
                model: "m".into(),
                status: 200,
                input_tokens: 1,
                output_tokens: 1,
                duration_ms: 1,
                ..Default::default()
            });
        }
        let snap = store.recent_requests_snapshot();
        assert_eq!(
            snap.len(),
            MAX_RECENT,
            "buffer must not grow beyond MAX_RECENT"
        );
        // Most recent first
        assert!(
            snap[0].ts_ms > snap[snap.len() - 1].ts_ms,
            "snapshot must be newest-first"
        );
    }

    #[test]
    fn request_log_delivery_serde_preserves_unknown_zero_and_partial_delivery() {
        let mut predecessor = serde_json::to_value(RequestLog::default()).unwrap();
        predecessor
            .as_object_mut()
            .unwrap()
            .remove("delivered_output_tokens");
        let predecessor: RequestLog = serde_json::from_value(predecessor).unwrap();
        assert_eq!(predecessor.delivered_output_tokens, None);

        let mut observed_zero = serde_json::to_value(RequestLog::default()).unwrap();
        observed_zero["delivered_output_tokens"] = serde_json::json!(0);
        let observed_zero: RequestLog = serde_json::from_value(observed_zero).unwrap();
        assert_eq!(observed_zero.delivered_output_tokens, Some(0));

        let partial = RequestLog {
            output_tokens: 969,
            delivered_output_tokens: Some(700),
            ..Default::default()
        };
        let partial: RequestLog =
            serde_json::from_value(serde_json::to_value(partial).unwrap()).unwrap();
        assert_eq!(partial.output_tokens, 969);
        assert_eq!(partial.delivered_output_tokens, Some(700));
        assert!(partial.delivered_output_tokens.unwrap() < partial.output_tokens);
    }

    fn req_log(ts_ms: u64, model: &str, account: &str) -> RequestLog {
        RequestLog {
            ts_ms,
            account: account.to_owned(),
            model: model.to_owned(),
            status: 200,
            ..Default::default()
        }
    }

    fn subs(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    #[test]
    fn observed_non_fable_rpm_counts_non_fable_requests_in_window() {
        let store = StateStore::new_empty();
        let now = now_ms_pub();
        store.record_request(req_log(now - 1_000, "claude-fable-5-20260115", "a"));
        store.record_request(req_log(now - 2_000, "claude-opus-4-8-20260501", "a"));
        store.record_request(req_log(now - 3_000, "claude-sonnet-4-5-20250929", "b"));
        // 2 non-fable requests in a 60s window → 2 rpm.
        let rpm = store.observed_non_fable_rpm(60_000, &subs(&["a", "b"]));
        assert!((rpm - 2.0).abs() < 1e-9, "got {rpm}");
    }

    #[test]
    fn observed_non_fable_rpm_respects_the_window_cutoff() {
        let store = StateStore::new_empty();
        let now = now_ms_pub();
        store.record_request(req_log(now - 90_000, "claude-opus-4-8", "a"));
        store.record_request(req_log(now - 1_000, "claude-opus-4-8", "a"));
        // Only the in-window entry counts: 1 request / 1 min = 1 rpm.
        let rpm = store.observed_non_fable_rpm(60_000, &subs(&["a"]));
        assert!((rpm - 1.0).abs() < 1e-9, "got {rpm}");
        // Widening the window picks the old entry back up: 2 / 2 min = 1 rpm.
        let rpm = store.observed_non_fable_rpm(120_000, &subs(&["a"]));
        assert!((rpm - 1.0).abs() < 1e-9, "got {rpm}");
    }

    #[test]
    fn observed_non_fable_rpm_counts_only_this_pools_subscriptions() {
        // The request ring is shared process-wide: classifier fast-allows and
        // the other pool's forwards land in it too. Only requests on THIS
        // pool's subscription accounts draw its 5h windows.
        let store = StateStore::new_empty();
        let now = now_ms_pub();
        store.record_request(req_log(now - 1_000, "claude-opus-4-8", "claude/sub"));
        store.record_request(req_log(
            now - 2_000,
            "claude-opus-4-8",
            "claude/api-overflow",
        ));
        store.record_request(req_log(now - 3_000, "gpt-5-codex", "codex/main"));
        let rpm = store.observed_non_fable_rpm(60_000, &subs(&["claude/sub"]));
        assert!(
            (rpm - 1.0).abs() < 1e-9,
            "only the subscription account counts, got {rpm}"
        );
    }

    #[test]
    fn observed_non_fable_rpm_skips_classifier_rows() {
        // Classifier fast-allows are answered wire-natively (zero upstream
        // window draw) but still logged; they must not shrink the budget.
        let store = StateStore::new_empty();
        let now = now_ms_pub();
        let mut clf = req_log(now - 1_000, "claude-sonnet-5", "claude/sub");
        clf.classifier = true;
        store.record_request(clf);
        store.record_request(req_log(now - 2_000, "claude-opus-4-8", "claude/sub"));
        let rpm = store.observed_non_fable_rpm(60_000, &subs(&["claude/sub"]));
        assert!((rpm - 1.0).abs() < 1e-9, "classifier row counted: {rpm}");
    }

    #[test]
    fn observed_non_fable_rpm_divides_by_the_covered_span() {
        // When the capped ring no longer reaches back to the window start,
        // divide by the span it actually covers — otherwise a busy fleet's
        // draw reads several times low exactly when the budget matters.
        let store = StateStore::new_empty();
        let now = now_ms_pub();
        // Fill the ring to its cap with entries spanning only ~2 minutes.
        for i in 0..MAX_RECENT {
            store.record_request(req_log(
                now - 120_000 + (i as u64 * 120_000 / MAX_RECENT as u64),
                "claude-opus-4-8",
                "claude/sub",
            ));
        }
        // 200 entries over ~2 min ≈ 100 rpm; a 15-min divisor would report ~13.
        let rpm = store.observed_non_fable_rpm(15 * 60_000, &subs(&["claude/sub"]));
        assert!(
            rpm > 80.0,
            "must divide by the covered span, not the nominal window: got {rpm}"
        );
    }

    #[test]
    fn retired_flow_priority_residue_remains_bounded() {
        let store = StateStore::new_empty();
        for i in 0..4095 {
            store.set_flow_priority(&format!("bg-{i}"), Some("background"));
        }
        store.set_flow_priority("keep-1", Some("interactive"));
        store.set_flow_priority("keep-2", Some("interactive"));
        // 4097 entries: the next insert overflows the compatibility map's cap
        // and sheds background residue before interactive residue.
        store.set_flow_priority("bg-last", Some("background"));
        let snap = store.flow_priority_overrides();
        assert_eq!(snap.get("keep-1").map(String::as_str), Some("interactive"));
        assert_eq!(snap.get("keep-2").map(String::as_str), Some("interactive"));
        assert_eq!(snap.get("bg-last").map(String::as_str), Some("background"));
        assert!(!snap.contains_key("bg-0"), "background tags must be shed");
        assert_eq!(snap.len(), 3);
    }

    #[test]
    fn retired_flow_priority_residue_clears_at_the_hard_cap() {
        let store = StateStore::new_empty();
        for i in 0..4097 {
            store.set_flow_priority(&format!("int-{i}"), Some("interactive"));
        }
        // Retaining interactive residue still leaves the map over the cap, so
        // the last-resort full clear must kick in. No serving behavior changes.
        store.set_flow_priority("fresh", Some("background"));
        let snap = store.flow_priority_overrides();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap.get("fresh").map(String::as_str), Some("background"));
    }

    mod cp16_overflow_budget {
        use super::*;

        fn reserve(store: &StateStore, daily: f64, cap: f64) -> Option<String> {
            store
                .reserve_budget_within_ceiling(
                    "cp16-api",
                    0.125,
                    crate::paid_ceiling::StrictHoldInputs {
                        model: "claude-haiku-4-5",
                        fast: false,
                        body_bytes: 0,
                        max_output_tokens: 100_000,
                    },
                    daily,
                    OverflowBudgetLimits {
                        emergency_ceiling_usd: Some(cap),
                        project: None,
                        attempt: None,
                    },
                )
                .ok()
        }

        fn actual(output_tokens: u64) -> BudgetActualUsage<'static> {
            BudgetActualUsage {
                model: "claude-haiku-4-5",
                fast: false,
                input_tokens: 0,
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
                cache_creation_1h_tokens: 0,
                output_tokens,
                pricing: PricingDecision::Exact,
                observed: [true; 4],
            }
        }

        fn committed(store: &StateStore) -> u64 {
            let day = store.today_key().unwrap();
            store.inner.lock().per_account_daily["cp16-api"][&day]
                .ceiling_committed_micros
                .unwrap()
        }

        #[test]
        fn a_burst_whose_worst_case_sum_crosses_the_ceiling_is_refused_while_its_realistic_sum_would_pass(
        ) {
            let store = StateStore::new_empty();
            let barrier = std::sync::Barrier::new(8);
            let admitted = std::thread::scope(|scope| {
                let joins = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            reserve(&store, 10.0, 1.0)
                        })
                    })
                    .collect::<Vec<_>>();
                joins
                    .into_iter()
                    .filter_map(|join| join.join().unwrap())
                    .count()
            });
            assert_eq!(admitted, 2, "only two half-dollar strict holds fit");
            assert_eq!(store.reserved_today_usd("cp16-api"), 0.25);
            assert_eq!(8.0 * 0.125, 1.0, "all realistic holds would fit");
        }

        #[test]
        fn a_settled_attempt_releases_the_strict_hold_exactly_to_actual() {
            let store = StateStore::new_empty();
            let id = reserve(&store, 10.0, 0.5).unwrap();
            assert!(reserve(&store, 10.0, 0.5).is_none());
            let result = store
                .complete_budget_reservation(&id, Some(actual(25_000)))
                .unwrap();
            assert_eq!(result.cost_usd, 0.125);
            assert!(!result.held);
            assert_eq!(committed(&store), 125_000);
            assert_eq!(store.reserved_today_usd("cp16-api"), 0.0);
            assert!(reserve(&store, 10.0, 0.625).is_some());
            assert!(store.complete_budget_reservation(&id, None).is_none());
        }

        #[test]
        fn an_unknown_charge_keeps_both_holds() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state.json");
            {
                let store = StateStore::load(&path);
                let id = reserve(&store, 10.0, 0.5).unwrap();
                let result = store.complete_budget_reservation(&id, None).unwrap();
                assert!(result.held);
                assert_eq!(result.cost_usd, 0.125);
                assert_eq!(committed(&store), 500_000);
                assert!(reserve(&store, 10.0, 0.5).is_none());
            }
            let store = StateStore::load(&path);
            assert_eq!(committed(&store), 500_000);
            assert_eq!(store.account_spend_today_usd("cp16-api"), 0.125);
            assert!(reserve(&store, 10.0, 0.5).is_none());
        }

        #[test]
        fn overflow_daily_budget_stays_soft_with_exact_settlement() {
            let store = StateStore::new_empty();
            let id = reserve(&store, 0.125, 0.5).unwrap();
            let result = store
                .complete_budget_reservation(&id, Some(actual(100_000)))
                .unwrap();
            assert_eq!(result.cost_usd, 0.5);
            assert_eq!(result.account_day_spend_usd, 0.5);
            assert_eq!(committed(&store), 500_000);
            assert!(!result.held);
            assert!(reserve(&store, 0.125, 1.0).is_none());
        }

        fn evidence(
            id: &str,
            settlement: &BudgetSettlement,
        ) -> crate::usage_fact::SettlementEvidence {
            crate::usage_fact::SettlementEvidence::from_settlement(
                id,
                crate::usage_fact::SettlementKey::refusal("cp16-request", 1),
                settlement,
                crate::usage_fact::SettlementSite::GuardSettle,
                1_793_000_000_000,
            )
        }

        #[test]
        fn the_daily_budget_stays_soft_and_an_overshoot_is_recorded() {
            let store = StateStore::new_empty();
            let first = reserve(&store, 0.375, 1.0).expect("first realistic hold fits");
            let second = reserve(&store, 0.375, 1.0).expect("burst realistic hold fits");
            assert_eq!(store.reserved_today_usd("cp16-api"), 0.25);
            assert_eq!(3.0 * 0.125, 0.375, "a third realistic hold would fit");
            assert!(
                reserve(&store, 0.375, 1.0).is_none(),
                "the strict sum binds"
            );

            for (id, overshoot, total) in
                [(&first, 125_000, 500_000), (&second, 500_000, 1_000_000)]
            {
                let settled = store
                    .complete_budget_reservation(id, Some(actual(100_000)))
                    .unwrap();
                assert_eq!(settled.cost_usd, 0.5);
                assert!(!settled.held);
                assert_eq!(settled.soft_budget_overshoot_micros, Some(overshoot));
                let fact = evidence(id, &settled);
                assert_eq!(fact.reservation_id, *id);
                assert_eq!(fact.fact_event_id, "cp16-request/a1");
                assert_eq!(fact.amount_micros, Some(500_000));
                assert_eq!(fact.soft_budget_overshoot_micros, Some(overshoot));
                let wire = serde_json::to_value(fact).unwrap();
                assert_eq!(wire["soft_budget_overshoot_micros"], overshoot);
                assert_eq!(committed(&store), total);
                assert!(committed(&store) <= 1_000_000);
                assert!(store
                    .complete_budget_reservation(id, Some(actual(100_000)))
                    .is_none());
            }
            assert_eq!(store.account_spend_today_usd("cp16-api"), 1.0);
            assert_eq!(store.reserved_today_usd("cp16-api"), 0.0);
        }

        #[test]
        fn no_overshoot_member_when_settlement_stays_within_the_budget() {
            for output in [0, 25_000, 50_000] {
                let store = StateStore::new_empty();
                let id = reserve(&store, 0.25, 0.5).unwrap();
                let settled = store
                    .complete_budget_reservation(&id, Some(actual(output)))
                    .unwrap();
                assert_eq!(settled.soft_budget_overshoot_micros, None);
                let wire = serde_json::to_value(evidence(&id, &settled)).unwrap();
                assert!(wire.get("soft_budget_overshoot_micros").is_none());
                assert_eq!(wire["amount_micros"], output * 5);
            }
        }

        #[test]
        fn an_unpriceable_charge_omits_soft_budget_overshoot_while_a_priceable_charge_reports_it() {
            for (output, overshoot, amount, committed_micros) in [
                (u64::MAX, None, None, u64::MAX),
                (100_000, Some(375_000), Some(500_000), 500_000),
            ] {
                let store = StateStore::new_empty();
                let id = reserve(&store, 0.125, 0.5).unwrap();
                let settled = store
                    .complete_budget_reservation(&id, Some(actual(output)))
                    .unwrap();
                assert!(!settled.held);
                assert!(!settled.conservative);
                assert_eq!(settled.soft_budget_overshoot_micros, overshoot);
                assert_eq!(committed(&store), committed_micros);
                let fact = evidence(&id, &settled);
                assert_eq!(fact.amount_micros, amount);
                assert_eq!(fact.soft_budget_overshoot_micros, overshoot);
                let wire = serde_json::to_value(fact).unwrap();
                assert_eq!(wire["basis"], "observed");
                let mut keys = wire
                    .as_object()
                    .unwrap()
                    .keys()
                    .map(String::as_str)
                    .collect::<Vec<_>>();
                keys.sort_unstable();
                let mut expected = vec![
                    "account",
                    "attempt",
                    "basis",
                    "budget_day",
                    "currency",
                    "edge_version",
                    "fact_event_id",
                    "pricing_version",
                    "request_id",
                    "reservation_id",
                    "settled_ms",
                    "site",
                    "token_vector",
                ];
                if let Some(overshoot) = overshoot {
                    assert_eq!(wire["soft_budget_overshoot_micros"], overshoot);
                    expected.extend(["amount_micros", "soft_budget_overshoot_micros"]);
                    expected.sort_unstable();
                } else {
                    assert!(wire.get("soft_budget_overshoot_micros").is_none());
                    assert!(wire.get("amount_micros").is_none());
                }
                assert_eq!(keys, expected);
            }
        }

        #[test]
        fn an_unknown_charge_reports_its_booked_soft_budget_overshoot_as_held() {
            let store = StateStore::new_empty();
            let first = reserve(&store, 0.25, 1.0).unwrap();
            let second = reserve(&store, 0.25, 1.0).unwrap();
            store
                .complete_budget_reservation(&first, Some(actual(100_000)))
                .unwrap();
            let settled = store.complete_budget_reservation(&second, None).unwrap();
            assert!(settled.held);
            assert_eq!(settled.soft_budget_overshoot_micros, Some(125_000));
            let wire = serde_json::to_value(evidence(&second, &settled)).unwrap();
            assert_eq!(wire["soft_budget_overshoot_micros"], 125_000);
            assert_eq!(committed(&store), 1_000_000);
        }

        #[test]
        fn sabotage_admitting_on_the_realistic_hold_against_the_ceiling_turns_the_test_red() {
            let store = StateStore::new_empty();
            let mut admitted = 0;
            for _ in 0..8 {
                // Plant loss of the ceiling at the real strict entry point.
                // The soft budget still permits eight realistic holds.
                admitted += usize::from(reserve_at(&store, 1.0, None, CP16_NOW, None).is_ok());
            }
            let detector = std::panic::catch_unwind(|| {
                assert_eq!(admitted, 2, "CP16 strict-sum detector");
            });
            assert!(
                detector.is_err(),
                "the planted realistic-only admission must turn the detector red"
            );
        }

        const CP16_NOW: u64 = 1_793_000_000_000;

        fn inputs() -> crate::paid_ceiling::StrictHoldInputs<'static> {
            crate::paid_ceiling::StrictHoldInputs {
                model: "claude-haiku-4-5",
                fast: false,
                body_bytes: 0,
                max_output_tokens: 100_000,
            }
        }

        fn reserve_at(
            store: &StateStore,
            daily: f64,
            cap: Option<f64>,
            now: u64,
            project: Option<&crate::paid_ceiling::ProjectRef>,
        ) -> Result<String, CeilingBudgetRefusal> {
            store.reserve_budget_within_ceiling_at(
                "cp16-api",
                0.125,
                inputs(),
                daily,
                OverflowBudgetLimits {
                    emergency_ceiling_usd: cap,
                    project,
                    attempt: None,
                },
                Some(now),
            )
        }

        #[test]
        fn overflow_budget_rollover_keeps_the_in_flight_hold_in_its_own_day() {
            let store = StateStore::new_empty();
            store.set_budget_day_offset_secs(4 * 3_600);
            // The production day key adds the configured offset.
            let boundary = (CP16_NOW / 86_400_000) * 86_400_000 - 4 * 3_600_000;
            let before = boundary - 1;
            let after = boundary + 1;
            let old_day = store.budget_day_key_from_millis(Some(before)).unwrap();
            let new_day = store.budget_day_key_from_millis(Some(after)).unwrap();
            assert_ne!(old_day, new_day);
            let old = reserve_at(&store, 1.0, Some(0.5), before, None).unwrap();
            let new = reserve_at(&store, 1.0, Some(0.5), after, None).unwrap();
            assert!(matches!(
                reserve_at(&store, 1.0, Some(0.5), after, None),
                Err(CeilingBudgetRefusal::HardCap)
            ));
            assert_eq!(store.inner.lock().budget_reservations.len(), 2);
            let settled = store
                .complete_budget_reservation(&old, Some(actual(25_000)))
                .unwrap();
            assert_eq!(settled.day, old_day);
            let data = store.inner.lock();
            assert_eq!(
                data.per_account_daily["cp16-api"][&old_day].ceiling_committed_micros,
                Some(125_000)
            );
            assert!(!data.per_account_daily["cp16-api"].contains_key(&new_day));
            assert_eq!(data.budget_reservations[&new].day, new_day);
        }

        #[test]
        fn overflow_legacy_in_flight_hold_refuses_strict_admission() {
            let store = StateStore::new_empty();
            let old = store
                .reserve_budget_at("cp16-api", 0.125, 10.0, Some(CP16_NOW))
                .unwrap();
            assert!(matches!(
                reserve_at(&store, 10.0, Some(1.0), CP16_NOW, None),
                Err(CeilingBudgetRefusal::HardCap)
            ));
            assert_eq!(store.inner.lock().budget_reservations.len(), 1);
            store
                .complete_budget_reservation(&old, Some(actual(0)))
                .unwrap();
            assert!(reserve_at(&store, 10.0, Some(1.0), CP16_NOW, None).is_ok());
        }

        #[test]
        fn overflow_huge_strict_inputs_refuse_without_a_reservation() {
            for (body_bytes, max_output_tokens) in [(u64::MAX, 1), (1, u64::MAX)] {
                let store = StateStore::new_empty();
                let result = store.reserve_budget_within_ceiling_at(
                    "cp16-api",
                    0.125,
                    crate::paid_ceiling::StrictHoldInputs {
                        body_bytes,
                        max_output_tokens,
                        ..inputs()
                    },
                    10.0,
                    OverflowBudgetLimits {
                        emergency_ceiling_usd: Some(1.0),
                        project: None,
                        attempt: None,
                    },
                    Some(CP16_NOW),
                );
                assert!(matches!(result, Err(CeilingBudgetRefusal::NoStrictHold)));
                assert!(store.inner.lock().budget_reservations.is_empty());
                assert!(store.inner.lock().per_account_daily.is_empty());
            }
        }

        #[test]
        fn overflow_pending_checked_add_overflow_refuses_without_mutation() {
            let store = StateStore::new_empty();
            for _ in 0..3 {
                reserve_at(&store, 10.0, None, CP16_NOW, None).unwrap();
            }
            // Plant individually representable predecessor amounts whose SUM overflows u64.
            for hold in store.inner.lock().budget_reservations.values_mut() {
                hold.strict.as_mut().unwrap().micros = i64::MAX as u64;
            }
            assert!(matches!(
                reserve_at(&store, 10.0, Some(9e12), CP16_NOW, None),
                Err(CeilingBudgetRefusal::HardCap)
            ));
            assert_eq!(store.inner.lock().budget_reservations.len(), 3);
        }

        #[test]
        fn overflow_committed_saturation_never_refills_the_cap() {
            let store = StateStore::new_empty();
            let id = reserve_at(&store, 10.0, Some(1.0), CP16_NOW, None).unwrap();
            let day = store.budget_day_key_from_millis(Some(CP16_NOW)).unwrap();
            store
                .inner
                .lock()
                .per_account_daily
                .entry("cp16-api".to_owned())
                .or_default()
                .entry(day.clone())
                .or_default()
                .ceiling_committed_micros = Some(u64::MAX - 1);
            store
                .complete_budget_reservation(&id, Some(actual(25_000)))
                .unwrap();
            assert_eq!(
                store.inner.lock().per_account_daily["cp16-api"][&day].ceiling_committed_micros,
                Some(u64::MAX)
            );
            assert!(matches!(
                reserve_at(&store, 10.0, Some(9e12), CP16_NOW, None),
                Err(CeilingBudgetRefusal::HardCap)
            ));
            assert!(store.inner.lock().budget_reservations.is_empty());
        }

        #[test]
        fn overflow_ttl_sweep_persists_strict_liability_even_when_the_cap_refuses() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state.json");
            let store = StateStore::load(&path);
            let id = reserve_at(&store, 10.0, Some(0.5), CP16_NOW, None).unwrap();
            // Exactly 15 minutes is still held; one millisecond later it is swept.
            assert!(
                reserve_at(&store, 10.0, Some(0.5), CP16_NOW + RESERVATION_TTL_MS, None).is_err()
            );
            assert!(store.inner.lock().budget_reservations.contains_key(&id));
            assert!(matches!(
                reserve_at(
                    &store,
                    10.0,
                    Some(0.5),
                    CP16_NOW + RESERVATION_TTL_MS + 1,
                    None
                ),
                Err(CeilingBudgetRefusal::HardCap)
            ));
            assert!(store.inner.lock().budget_reservations.is_empty());
            let day = store.budget_day_key_from_millis(Some(CP16_NOW)).unwrap();
            let persisted = store.durable.load();
            assert!(
                persisted.budget_reservations.is_empty(),
                "a rejected draw must persist the sweep"
            );
            assert_eq!(
                persisted.per_account_daily["cp16-api"][&day].ceiling_committed_micros,
                Some(500_000)
            );
            assert_eq!(
                persisted.per_account_daily["cp16-api"][&day].api_cost_usd,
                0.125
            );
            assert!(store
                .complete_budget_reservation(&id, Some(actual(0)))
                .is_none());
        }

        #[test]
        fn overflow_overshoot_uses_integer_prices_for_fractional_micros() {
            let store = StateStore::new_empty();
            let id = reserve(&store, 0.125, 0.5).unwrap();
            let usage = BudgetActualUsage {
                cache_creation_tokens: 100_001,
                ..actual(0)
            };
            // Haiku five-minute cache creation costs 1.25 micros per token.
            let settled = store.complete_budget_reservation(&id, Some(usage)).unwrap();
            assert_eq!(committed(&store), 125_002);
            assert_eq!(settled.soft_budget_overshoot_micros, Some(2));
            let day = store.today_key().unwrap();
            assert_eq!(
                store.inner.lock().per_account_daily["cp16-api"][&day].budget_committed_micros,
                Some(125_002)
            );
        }

        #[test]
        fn overflow_actual_above_strict_hold_records_the_full_charge() {
            let store = StateStore::new_empty();
            let id = reserve(&store, 10.0, 0.5).unwrap();
            let settled = store
                .complete_budget_reservation(&id, Some(actual(150_000)))
                .unwrap();
            assert_eq!(settled.cost_usd, 0.75);
            assert_eq!(committed(&store), 750_000);
            assert!(reserve(&store, 10.0, 1.0).is_none());
            assert!(store
                .complete_budget_reservation(&id, Some(actual(0)))
                .is_none());
        }

        #[test]
        fn overflow_held_crossing_and_next_actual_record_each_increment_once() {
            let store = StateStore::new_empty();
            let first = reserve(&store, 0.375, 2.0).unwrap();
            let held = reserve(&store, 0.375, 2.0).unwrap();
            let next = reserve(&store, 0.375, 2.0).unwrap();
            // Existing spend leaves only 0.0625 of the budget for the held charge.
            let first = store
                .complete_budget_reservation(&first, Some(actual(62_500)))
                .unwrap();
            assert_eq!(first.soft_budget_overshoot_micros, None);
            let held_settlement = store.complete_budget_reservation(&held, None).unwrap();
            assert!(held_settlement.held && held_settlement.conservative);
            assert_eq!(held_settlement.cost_usd, 0.125);
            assert_eq!(held_settlement.soft_budget_overshoot_micros, Some(62_500));
            assert_eq!(
                evidence(&held, &held_settlement).soft_budget_overshoot_micros,
                Some(62_500)
            );
            let next_settlement = store
                .complete_budget_reservation(&next, Some(actual(25_000)))
                .unwrap();
            assert_eq!(next_settlement.soft_budget_overshoot_micros, Some(125_000));
            assert_eq!(
                held_settlement.soft_budget_overshoot_micros.unwrap()
                    + next_settlement.soft_budget_overshoot_micros.unwrap(),
                187_500
            );
            assert_eq!(store.account_spend_today_usd("cp16-api"), 0.5625);
            assert_eq!(committed(&store), 937_500);
        }

        #[test]
        fn overflow_zero_cap_refuses_and_absent_cap_keeps_soft_admission() {
            let store = StateStore::new_empty();
            assert!(matches!(
                reserve_at(&store, 1.0, Some(0.0), CP16_NOW, None),
                Err(CeilingBudgetRefusal::HardCap)
            ));
            assert!(store.inner.lock().budget_reservations.is_empty());
            for _ in 0..8 {
                reserve_at(&store, 1.0, None, CP16_NOW, None).unwrap();
            }
            assert_eq!(store.inner.lock().budget_reservations.len(), 8);
            assert!(matches!(
                reserve_at(&store, 1.0, None, CP16_NOW, None),
                Err(CeilingBudgetRefusal::OverBudget)
            ));
        }

        #[test]
        fn overflow_project_hold_survives_ttl_and_startup_recovery() {
            use crate::paid_ceiling::{CeilingPolicy, Currency, PaidCeilingAuthority, ProjectRef};
            for restart in [false, true] {
                let dir = tempfile::tempdir().unwrap();
                let state_path = dir.path().join("state.json");
                let book_path = dir.path().join("book.json");
                let project = ProjectRef::new("cp16-ws", "cp16-project");
                let ceiling = Arc::new(PaidCeilingAuthority::open(&book_path).unwrap());
                ceiling
                    .apply_policy(CeilingPolicy {
                        authority_ref: "cp16-authority".to_owned(),
                        project: project.clone(),
                        revision: 1,
                        currency: Currency::Usd,
                        ceiling_micros: 1_000_000,
                        overflow_envelope_micros: 1_000_000,
                        reserved_envelope_micros: 0,
                    })
                    .unwrap();
                let store = StateStore::load(&state_path);
                assert!(store.attach_paid_ceiling(ceiling.clone()));
                let id = reserve_at(&store, 10.0, None, CP16_NOW, Some(&project)).unwrap();
                assert_eq!(
                    ceiling
                        .snapshot(&project)
                        .unwrap()
                        .unwrap()
                        .overflow
                        .outstanding_micros,
                    500_000
                );
                let (store, ceiling) = if restart {
                    drop(store);
                    drop(ceiling);
                    let store = StateStore::load(&state_path);
                    let ceiling = Arc::new(PaidCeilingAuthority::open(&book_path).unwrap());
                    assert!(store.attach_paid_ceiling(ceiling.clone()));
                    (store, ceiling)
                } else {
                    let second = reserve_at(
                        &store,
                        10.0,
                        None,
                        CP16_NOW + RESERVATION_TTL_MS + 1,
                        Some(&project),
                    )
                    .unwrap();
                    store
                        .complete_budget_reservation(&second, Some(actual(0)))
                        .unwrap();
                    (store, ceiling)
                };
                let snapshot = ceiling.snapshot(&project).unwrap().unwrap();
                assert_eq!(snapshot.overflow.outstanding_micros, 0);
                assert_eq!(snapshot.overflow.consumed_micros, 500_000);
                let day = store.budget_day_key_from_millis(Some(CP16_NOW)).unwrap();
                assert_eq!(
                    store.inner.lock().per_account_daily["cp16-api"][&day].ceiling_committed_micros,
                    Some(500_000)
                );
                assert!(store
                    .complete_budget_reservation(&id, Some(actual(0)))
                    .is_none());
                assert_eq!(
                    ceiling
                        .snapshot(&project)
                        .unwrap()
                        .unwrap()
                        .committed_micros,
                    500_000
                );
            }
        }

        #[test]
        fn overflow_restart_consumes_both_unsettled_holds() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("state.json");
            {
                let store = StateStore::load(&path);
                reserve(&store, 10.0, 0.5).unwrap();
            }
            let store = StateStore::load(&path);
            assert_eq!(committed(&store), 500_000);
            assert_eq!(store.account_spend_today_usd("cp16-api"), 0.125);
            assert!(reserve(&store, 10.0, 0.5).is_none());
        }
    }

    #[test]
    fn budget_reservations_are_atomic_and_unknown_terminals_charge_the_hold() {
        let store = StateStore::new_empty();
        let first = store
            .reserve_budget("api", 4.0, 5.0)
            .expect("first reservation");
        assert!((store.reserved_today_usd("api") - 4.0).abs() < f64::EPSILON);
        assert!(store.reserve_budget("api", 2.0, 5.0).is_none());
        let settled = store
            .complete_budget_reservation(&first, None)
            .expect("unknown terminal consumes reservation");
        assert!(settled.conservative);
        assert!((settled.cost_usd - 4.0).abs() < f64::EPSILON);
        assert_eq!(store.reserved_today_usd("api"), 0.0);
        assert!((store.account_spend_today_usd("api") - 4.0).abs() < f64::EPSILON);
        assert!(
            store.reserve_budget("api", 2.0, 5.0).is_none(),
            "unknown post-dispatch usage must not reopen the spent budget"
        );
        assert!(
            store.complete_budget_reservation(&first, None).is_none(),
            "duplicate terminal callbacks are idempotent"
        );
    }

    #[test]
    fn provider_credit_reserves_the_strict_hold_on_a_served_request() {
        let store = StateStore::new_empty();
        let request = crate::paid_ceiling::StrictHoldInputs {
            model: "claude-haiku-4-5",
            fast: false,
            body_bytes: 0,
            max_output_tokens: 100_000,
        };
        let maximum = request.strict_hold_micros().unwrap();
        let grant = CreditGrantSpec {
            grant_id: "strict",
            grant_micros: maximum,
            expires_at_epoch_secs: 4_102_444_800,
        };
        let reserve = |grant| {
            store.reserve_budget_within_ceiling_with_credit(
                "claude/api",
                0.001,
                request,
                10.0,
                OverflowBudgetLimits {
                    emergency_ceiling_usd: None,
                    project: None,
                    attempt: None,
                },
                grant,
            )
        };
        assert!(maximum > 1_000);
        assert!(matches!(
            reserve(CreditGrantSpec {
                grant_micros: maximum - 1,
                ..grant
            }),
            Err(CeilingBudgetRefusal::OverBudget)
        ));
        let id = reserve(grant).unwrap();
        let snapshot =
            || store.credit_envelope_snapshot(grant.grant_id, maximum, grant.expires_at_epoch_secs);
        assert_eq!(snapshot().held_micros, maximum);
        store.complete_budget_reservation(&id, None).unwrap();
        assert_eq!(snapshot().settled_micros, maximum);
    }

    #[test]
    fn provider_credit_reservation_is_atomic_and_settles_measured_usage() {
        let store = StateStore::new_empty();
        let expiry = epoch_secs_at(SystemTime::now()).unwrap() + 3_600;
        let grant = CreditGrantSpec {
            grant_id: "anthropic-grant",
            grant_micros: 2_000_000,
            expires_at_epoch_secs: expiry,
        };
        let first = store
            .reserve_budget_for_attempt_with_credit(
                "claude/api-overflow",
                1.5,
                10.0,
                ReservationAttempt::new("req-1", 0),
                grant,
            )
            .expect("the first request fits both authorities");
        assert!(store
            .reserve_budget_for_attempt_with_credit(
                "claude/api-overflow",
                0.6,
                10.0,
                ReservationAttempt::new("req-2", 0),
                grant,
            )
            .is_none());
        let snapshot = store.credit_envelope_snapshot("anthropic-grant", 2_000_000, expiry);
        assert_eq!(snapshot.held_micros, 1_500_000);
        assert_eq!(snapshot.remaining_micros, 500_000);

        let settled = store
            .complete_budget_reservation(
                &first,
                Some(BudgetActualUsage {
                    model: "gpt-5.4",
                    fast: false,
                    input_tokens: 200_000,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cache_creation_1h_tokens: 0,
                    output_tokens: 0,
                    pricing: PricingDecision::Exact,
                    observed: [true; 4],
                }),
            )
            .unwrap();
        assert_eq!(settled.cost_usd, 1.0);
        let snapshot = store.credit_envelope_snapshot("anthropic-grant", 2_000_000, expiry);
        assert_eq!(snapshot.settled_micros, 1_000_000);
        assert_eq!(snapshot.held_micros, 0);
        assert_eq!(snapshot.remaining_micros, 1_000_000);
    }

    #[test]
    fn provider_credit_zero_cost_refunds_the_hold_and_grant_identity_is_stable() {
        let store = StateStore::new_empty();
        let expiry = epoch_secs_at(SystemTime::now()).unwrap() + 3_600;
        let grant = CreditGrantSpec {
            grant_id: "anthropic-zero-grant",
            grant_micros: 2_000_000,
            expires_at_epoch_secs: expiry,
        };
        let reservation = store
            .reserve_budget_with_credit("claude/api-overflow", 1.5, 10.0, grant)
            .expect("the zero-cost request still needs an atomic hold");
        let settled = store
            .complete_budget_reservation(
                &reservation,
                Some(BudgetActualUsage {
                    model: "gpt-5.4",
                    fast: false,
                    input_tokens: 0,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cache_creation_1h_tokens: 0,
                    output_tokens: 0,
                    pricing: PricingDecision::Exact,
                    observed: [true; 4],
                }),
            )
            .expect("zero-cost terminal settles");
        assert_eq!(settled.cost_usd, 0.0);
        let snapshot = store.credit_envelope_snapshot("anthropic-zero-grant", 2_000_000, expiry);
        assert_eq!(snapshot.settled_micros, 0);
        assert_eq!(snapshot.held_micros, 0);
        assert_eq!(snapshot.remaining_micros, 2_000_000);

        assert!(
            store
                .reserve_budget_with_credit(
                    "claude/api-overflow",
                    0.5,
                    10.0,
                    CreditGrantSpec {
                        grant_id: "anthropic-zero-grant",
                        grant_micros: 3_000_000,
                        expires_at_epoch_secs: expiry,
                    },
                )
                .is_none(),
            "a changed amount cannot refill an existing grant id"
        );
        assert!(
            store
                .reserve_budget_with_credit(
                    "claude/api-overflow",
                    0.5,
                    10.0,
                    CreditGrantSpec {
                        grant_id: "anthropic-zero-grant",
                        grant_micros: 2_000_000,
                        expires_at_epoch_secs: expiry + 1,
                    },
                )
                .is_none(),
            "a changed expiry cannot replace an existing grant id"
        );
    }

    #[test]
    fn provider_credit_legacy_usd_state_loads_as_integer_micros() {
        let state: StateData = serde_json::from_value(serde_json::json!({
            "budget_reservations": {
                "reservation": {
                    "account": "claude/api-overflow",
                    "day": "2026-11-18",
                    "usd": 1.5,
                    "created_ms": 1,
                    "credit": {
                        "grant_id": "anthropic-grant",
                        "usd": 1.25
                    }
                }
            },
            "credit_grant_spend": {
                "anthropic-grant": 0.75
            },
            "credit_grant_metadata": {
                "anthropic-grant": {
                    "grant_usd": 2.0,
                    "expires_at_epoch_secs": 1_800_000_000
                }
            }
        }))
        .expect("the predecessor credit state remains readable");

        assert_eq!(
            state.budget_reservations["reservation"]
                .credit
                .as_ref()
                .expect("credit hold")
                .micros,
            1_250_000
        );
        assert_eq!(state.credit_grant_spend["anthropic-grant"], 750_000);
        assert_eq!(
            state.credit_grant_metadata["anthropic-grant"].grant_micros,
            2_000_000
        );
    }

    #[test]
    fn budget_reconciliation_atomically_replaces_the_reservation() {
        let store = StateStore::new_empty();
        let reservation = store.reserve_budget("api", 4.0, 5.0).unwrap();
        let settled = store
            .complete_budget_reservation(
                &reservation,
                Some(BudgetActualUsage {
                    model: "gpt-5.4",
                    fast: false,
                    input_tokens: 200_000,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cache_creation_1h_tokens: 0,
                    output_tokens: 0,
                    pricing: PricingDecision::Exact,
                    observed: [true; 4],
                }),
            )
            .unwrap();
        assert!(!settled.conservative);
        assert!((settled.cost_usd - 1.0).abs() < 1e-9);
        assert_eq!(store.reserved_today_usd("api"), 0.0);
        assert!((store.account_spend_today_usd("api") - 1.0).abs() < 1e-9);
        assert!((store.savings_snapshot().today_paid_usd - 1.0).abs() < 1e-9);
        assert!(store.reserve_budget("api", 4.0, 5.0).is_some());
    }

    #[test]
    fn conservative_actual_prices_the_whole_prompt_without_claiming_exactness() {
        let store = StateStore::new_empty();
        let reservation = store.reserve_budget("api", 4.0, 5.0).unwrap();
        let settled = store
            .complete_budget_reservation(
                &reservation,
                Some(BudgetActualUsage {
                    model: "gpt-5.4",
                    fast: false,
                    input_tokens: 200_000,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cache_creation_1h_tokens: 0,
                    output_tokens: 0,
                    pricing: PricingDecision::ConservativeWholePrompt,
                    observed: [true, false, false, true],
                }),
            )
            .unwrap();
        assert!(settled.conservative);
        assert!((settled.cost_usd - 1.0).abs() < 1e-9);
        assert_eq!(settled.input_tokens, 200_000);
        assert_eq!(settled.cache_read_tokens, 0);
        // SEC-06 (E4 review): the placeholder zero of an unreported class
        // stays marked unobserved, so the evidence never posts it as 0.
        assert_eq!(settled.observed, [true, false, false, true]);
    }

    /// SEC-06 (D6): `held` marks the hold arm of `apply_budget_settlement` and
    /// nothing else. `conservative` is true for a hold AND for a conservatively
    /// priced actual, so it cannot tell them apart; `held` can, and the
    /// settlement evidence's basis is derived from the pair.
    #[test]
    fn a_hold_is_held_and_a_conservative_price_is_not() {
        use crate::usage_fact::SettlementBasis;
        let reservation = || BudgetReservation {
            strict: None,
            account: "api".into(),
            day: "2026-10-08".into(),
            usd: 4.0,
            created_ms: 1,
            attempt: None,
            credit: None,
        };
        let actual =
            |model: &'static str, tokens: u64, pricing: PricingDecision| BudgetActualUsage {
                model,
                fast: false,
                input_tokens: tokens,
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
                cache_creation_1h_tokens: 0,
                output_tokens: 0,
                pricing,
                observed: [true; 4],
            };
        let mut data = StateData::default();
        let mut settle = |actual: Option<BudgetActualUsage<'static>>| {
            apply_budget_settlement(&mut data, reservation(), actual, None)
        };

        // No admissible actual books the hold: held AND conservative.
        let unpriced = "claude-rc-unpriced-test-model";
        for (label, hold) in [
            ("no actual", settle(None)),
            (
                "incomplete actual",
                settle(Some(actual(
                    "gpt-5.4",
                    200_000,
                    PricingDecision::Incomplete,
                ))),
            ),
            (
                "unpriceable model",
                settle(Some(actual(unpriced, 200_000, PricingDecision::Exact))),
            ),
        ] {
            assert!(hold.held, "{label}: the hold arm is held");
            assert!(hold.conservative, "{label}: a hold is conservative too");
            assert_eq!(
                hold.observed, [false; 4],
                "{label}: a hold observed no class"
            );
            assert!(
                (hold.cost_usd - 4.0).abs() < 1e-12,
                "{label}: the exact hold"
            );
            assert_eq!(
                SettlementBasis::of(hold.held, hold.conservative),
                SettlementBasis::Held
            );
        }

        // An inexact priced actual is conservative but NOT a hold.
        let conservative = settle(Some(actual(
            "gpt-5.4",
            200_000,
            PricingDecision::ConservativeWholePrompt,
        )));
        assert!(!conservative.held, "a conservative price is not a hold");
        assert!(conservative.conservative);
        assert!((conservative.cost_usd - 1.0).abs() < 1e-9);
        assert_eq!(
            SettlementBasis::of(conservative.held, conservative.conservative),
            SettlementBasis::Conservative
        );
        let conservative_zero = settle(Some(actual(
            "gpt-5.4",
            0,
            PricingDecision::ConservativeWholePrompt,
        )));
        assert!(!conservative_zero.held && conservative_zero.conservative);

        // An exact actual is neither.
        for (label, exact) in [
            (
                "exact",
                settle(Some(actual("gpt-5.4", 200_000, PricingDecision::Exact))),
            ),
            (
                "observed zero",
                settle(Some(actual("gpt-5.4", 0, PricingDecision::Exact))),
            ),
        ] {
            assert!(!exact.held, "{label}");
            assert!(!exact.conservative, "{label}");
            assert_eq!(
                SettlementBasis::of(exact.held, exact.conservative),
                SettlementBasis::Observed
            );
        }
    }

    /// SEC-06 (D6 amendment): startup recovery and the TTL sweep settle
    /// through `complete_matching_budget_reservations`, which knows no request
    /// or attempt. Both book the exact hold (`held`), the settlements go back
    /// to their caller only, and the state module never builds or delivers
    /// settlement evidence — the stated boundary of the evidence contract.
    /// The composed-sink leg (a recording sink attached to a live
    /// `AppState`) is `proxy::tests::startup_recovery_and_the_ttl_sweep_settle_without_attempt_identity_and_emit_no_evidence`.
    #[test]
    #[cfg(not(feature = "redb"))]
    fn budget_startup_recovery_and_the_ttl_sweep_book_holds_without_attempt_identity() {
        // The shared helper books every matching reservation as a hold.
        let mut data = StateData::default();
        for (id, usd) in [("r1", 1.5), ("r2", 0.5)] {
            data.budget_reservations.insert(
                id.into(),
                BudgetReservation {
                    strict: None,
                    account: "api".into(),
                    day: "2026-10-08".into(),
                    usd,
                    created_ms: 1,
                    attempt: None,
                    credit: None,
                },
            );
        }
        let settled = complete_matching_budget_reservations(&mut data, |_| true, None);
        assert_eq!(settled.len(), 2);
        for settlement in &settled {
            assert!(settlement.held && settlement.conservative);
        }
        assert!(data.budget_reservations.is_empty());
        assert!((data.all_time_paid_usd - 2.0).abs() < 1e-12);

        // Startup recovery through the real loader: an orphaned durable
        // reservation is booked at its hold when the state file is reopened.
        let path = std::env::temp_dir().join(format!(
            "throttle-settlement-recovery-{}.json",
            uuid::Uuid::new_v4(),
        ));
        let orphan = {
            let store = StateStore::load(&path);
            store.reserve_budget("api", 1.5, 5.0).unwrap()
        };
        let recovered = StateStore::load(&path);
        assert!(
            recovered
                .complete_budget_reservation(&orphan, None)
                .is_none(),
            "startup recovery already consumed the orphan"
        );
        assert!((recovered.savings_snapshot().all_time_paid_usd - 1.5).abs() < 1e-9);
        let _ = std::fs::remove_file(&path);

        // The TTL sweep through the real admission path.
        let store = StateStore::new_empty();
        let sampled_now_ms = 3 * 86_400_000 + 456;
        let day = budget_day_key_for(sampled_now_ms / 1_000, 0);
        let aged = store
            .reserve_budget_at("api", 1.0, 10.0, Some(sampled_now_ms))
            .unwrap();
        store
            .inner
            .lock()
            .budget_reservations
            .get_mut(&aged)
            .unwrap()
            .created_ms = sampled_now_ms - RESERVATION_TTL_MS - 1;
        store
            .reserve_budget_at("api", 1.0, 10.0, Some(sampled_now_ms))
            .expect("the sweep settles the aged hold and admits");
        assert!(store.complete_budget_reservation(&aged, None).is_none());
        let data = store.inner.lock();
        assert!(
            (account_cost_for_day(&data.per_account_daily["api"], &day) - 1.0).abs() < 1e-12,
            "the swept reservation was booked at its hold"
        );
        drop(data);

        // The boundary is structural: no production line of this module builds
        // or delivers settlement evidence.
        let source = include_str!("state.rs");
        let production = source
            .split_once("#[cfg(test)]\nmod tests {")
            .map_or(source, |(production, _)| production);
        for call in [
            ".deliver_settlement(",
            "SettlementEvidence::from_settlement(",
            "emit_settlement(",
        ] {
            assert!(
                !production.contains(call),
                "state.rs must not emit settlement evidence ({call})"
            );
        }
    }

    #[test]
    fn burst_of_small_reservations_reconciles_to_bounded_real_spend() {
        // A realistic per-request hold (0.20) lets 40 small-output overflow
        // requests through an $8 budget where a worst-case hold (2.0) would
        // reject after four. Each reconciles to a tiny real charge, so daily
        // spend stays far under budget and the lane never self-blocks.
        let store = StateStore::new_empty();
        let budget = 8.0;
        let mut admitted = 0;
        for _ in 0..40 {
            let Some(id) = store.reserve_budget("api", 0.20, budget) else {
                break;
            };
            admitted += 1;
            // Real output is small: opus-4-8 at 2k in / 300 out ≈ $0.0175.
            store.complete_budget_reservation(
                &id,
                Some(BudgetActualUsage {
                    model: "claude-opus-4-8",
                    fast: false,
                    input_tokens: 2_000,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cache_creation_1h_tokens: 0,
                    output_tokens: 300,
                    pricing: PricingDecision::Exact,
                    observed: [true; 4],
                }),
            );
        }
        assert_eq!(admitted, 40, "every small request must be admitted");
        assert_eq!(store.reserved_today_usd("api"), 0.0);
        assert!(
            store.account_spend_today_usd("api") < 1.0,
            "real spend must stay bounded: {}",
            store.account_spend_today_usd("api")
        );
    }

    #[test]
    #[cfg(not(feature = "redb"))]
    fn budget_reservation_is_durable_before_admission_returns() {
        let path = std::env::temp_dir().join(format!(
            "throttle-budget-state-{}.json",
            uuid::Uuid::new_v4(),
        ));
        let store = StateStore::load(&path);
        let id = store.reserve_budget("api", 1.0, 5.0).unwrap();
        let persisted: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            persisted["budget_reservations"][id.as_str()]["account"],
            "api"
        );
        let _ = std::fs::remove_file(path);
    }

    /// BEY-7179 (WP-1 step 5), at the money seam: the provider accepted a
    /// paid attempt, its socket reset, and the process restarted before
    /// anything settled the hold. The hold was durable with its attempt
    /// identity before dispatch; the restart books it in full; with budget
    /// for ONE attempt a second dispatch is refused; and a late settlement of
    /// the first attempt, however authoritative its usage, cannot refund it
    /// (nor can a second restart). Sabotage legs: dropping orphans at load,
    /// pricing them at the late actual, or re-admitting the settled id each
    /// turn one assertion red.
    #[test]
    #[cfg(not(feature = "redb"))]
    fn a_restart_keeps_a_dispatched_attempts_hold_and_cannot_refund_it_twice() {
        let path = std::env::temp_dir().join(format!(
            "throttle-attempt-hold-{}.json",
            uuid::Uuid::new_v4(),
        ));
        let id = {
            let store = StateStore::load(&path);
            let id = store
                .reserve_budget_for_attempt(
                    "api",
                    4.0,
                    6.0,
                    ReservationAttempt::new("req-restart", 0),
                )
                .expect("one attempt fits the budget");
            let persisted: serde_json::Value =
                serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
            let reservation = &persisted["budget_reservations"][id.as_str()];
            assert_eq!(reservation["attempt"]["request_id"], "req-restart");
            assert_eq!(reservation["attempt"]["attempt"], 0);
            // The process dies here: no guard, terminal or callback settles it.
            id
        };
        let restarted = StateStore::load(&path);
        assert_eq!(restarted.reserved_today_usd("api"), 0.0);
        assert!(
            (restarted.account_spend_today_usd("api") - 4.0).abs() < 1e-9,
            "the first liability survives the restart at its full hold"
        );
        assert!(
            restarted
                .reserve_budget_for_attempt(
                    "api",
                    4.0,
                    6.0,
                    ReservationAttempt::new("req-restart", 1)
                )
                .is_none(),
            "budget for one attempt: the second dispatch is refused"
        );
        let late_actual = BudgetActualUsage {
            model: "claude-sonnet-4-6",
            fast: false,
            input_tokens: 3,
            cache_read_tokens: 0,
            cache_creation_tokens: 0,
            cache_creation_1h_tokens: 0,
            output_tokens: 1,
            pricing: PricingDecision::Exact,
            observed: [true; 4],
        };
        assert!(
            restarted
                .complete_budget_reservation(&id, Some(late_actual))
                .is_none(),
            "a duplicate settlement of the booked hold is refused"
        );
        assert!(restarted.complete_budget_reservation(&id, None).is_none());
        assert!((restarted.account_spend_today_usd("api") - 4.0).abs() < 1e-9);
        drop(restarted);
        let again = StateStore::load(&path);
        assert!(
            (again.account_spend_today_usd("api") - 4.0).abs() < 1e-9,
            "a second restart neither refunds nor double-books"
        );
        assert!(
            again.reserve_budget("api", 1.0, 6.0).is_some(),
            "what is left of the budget still admits a hold"
        );
        drop(again);
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("sqlite"));
    }

    #[test]
    fn savings_snapshot_reports_net_of_settled_paid_spend() {
        // Savings honesty: gross list value stays reported, but the headline
        // net figures subtract settled paid API spend.
        let store = StateStore::new_empty();
        // List-price value of the served traffic (gross).
        store.record_global(
            "claude-opus-4-8",
            false,
            crate::pricing::TokenSpend::uncached(200_000, 10_000),
        );
        let gross = store.savings_snapshot().today_cost_usd;
        assert!(gross > 0.0);
        // Settled paid spend (overflow lane / per-token classifier) enters the
        // savings fold through the same atomic reservation settlement as the
        // per-account budget, never a second independent write.
        let first = store.reserve_budget("api", 1.25, 10.0).unwrap();
        let second = store.reserve_budget("@classifier/api", 0.75, 10.0).unwrap();
        store.complete_budget_reservation(&first, None);
        store.complete_budget_reservation(&second, None);
        let s = store.savings_snapshot();
        assert!((s.today_paid_usd - 2.0).abs() < 1e-9);
        assert!((s.week_paid_usd - 2.0).abs() < 1e-9);
        assert!((s.all_time_paid_usd - 2.0).abs() < 1e-9);
        assert!((s.today_net_usd - (gross - 2.0)).abs() < 1e-9);
        assert!((s.week_net_usd - (s.week_cost_usd - 2.0)).abs() < 1e-9);
        assert!((s.all_time_net_usd - (s.all_time_cost_usd - 2.0)).abs() < 1e-9);
        // The gross fields are unchanged (recognizable output contract).
        assert!((s.today_cost_usd - gross).abs() < 1e-9);
        // A duplicate settlement never double-counts global paid spend.
        assert!(store.complete_budget_reservation(&first, None).is_none());
        assert!((store.savings_snapshot().all_time_paid_usd - 2.0).abs() < 1e-9);
    }

    #[test]
    fn overflow_budget_thresholds_fire_once_per_pool_per_day() {
        let store = StateStore::new_empty();
        let budget = 100.0;
        // Below 50%: nothing.
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 49.0, budget),
            None
        );
        assert_eq!(store.overflow_budget_alert_level("claude"), 0);
        // Crossing 50% fires exactly once.
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 51.0, budget),
            Some(50)
        );
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 62.0, budget),
            None,
            "the same threshold never re-fires within the day"
        );
        // 80%, then 100% — each once; the level is the status/monitor field.
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 80.0, budget),
            Some(80)
        );
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 130.0, budget),
            Some(100)
        );
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 400.0, budget),
            None
        );
        assert_eq!(store.overflow_budget_alert_level("claude"), 100);
        // Pools are independent; a jump straight past 100% announces the
        // HIGHEST crossed threshold (one alert, not three).
        assert_eq!(
            store.overflow_budget_threshold_crossed("codex", 95.0, budget),
            Some(80)
        );
        assert_eq!(store.overflow_budget_alert_level("codex"), 80);
        // A zero/unset budget never alerts (no divide-by-zero, no spam).
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 10.0, 0.0),
            None
        );
        // A NEW budget day resets the high-water mark with the budget: shift
        // the operator day boundary (the same mechanism config uses) so
        // `today_key` rolls, and the 50% crossing announces again.
        store.set_budget_day_offset_secs(-86_400);
        assert_eq!(
            store.overflow_budget_threshold_crossed("claude", 51.0, budget),
            Some(50),
            "a new budget day re-arms the thresholds"
        );
    }

    #[test]
    fn fully_observed_zero_usage_is_the_only_zero_cost_settlement() {
        let store = StateStore::new_empty();
        let reservation = store.reserve_budget("api", 4.0, 5.0).unwrap();
        let settlement = store
            .complete_budget_reservation(
                &reservation,
                Some(BudgetActualUsage {
                    model: "gpt-5.4",
                    fast: false,
                    input_tokens: 0,
                    cache_read_tokens: 0,
                    cache_creation_tokens: 0,
                    cache_creation_1h_tokens: 0,
                    output_tokens: 0,
                    pricing: PricingDecision::Exact,
                    observed: [true; 4],
                }),
            )
            .unwrap();
        assert!(!settlement.conservative);
        assert_eq!(settlement.cost_usd, 0.0);
        assert_eq!(store.reserved_today_usd("api"), 0.0);
        assert_eq!(store.account_spend_today_usd("api"), 0.0);
        assert_eq!(store.savings_snapshot().today_paid_usd, 0.0);
        assert!(store.reserve_budget("api", 4.0, 5.0).is_some());
    }

    #[test]
    fn stale_budget_reservations_expire_into_conservative_spend() {
        let store = StateStore::new_empty();
        let id = store.reserve_budget("api", 4.0, 5.0).unwrap();
        // Backdate the reservation well past any plausible request duration.
        store
            .inner
            .lock()
            .budget_reservations
            .get_mut(&id)
            .unwrap()
            .created_ms = now_ms_pub() - 16 * 60_000;
        assert_eq!(
            store.reserved_today_usd("api"),
            4.0,
            "a stale hold must remain visible until the atomic TTL settlement"
        );
        let replacement = store
            .reserve_budget("api", 1.0, 5.0)
            .expect("the exact remaining dollar may still be reserved");
        assert!((store.account_spend_today_usd("api") - 4.0).abs() < 1e-9);
        assert!((store.savings_snapshot().today_paid_usd - 4.0).abs() < 1e-9);
        assert_eq!(store.reserved_today_usd("api"), 1.0);
        assert!(store.reserve_budget("api", 0.01, 5.0).is_none());
        store.complete_budget_reservation(
            &replacement,
            Some(BudgetActualUsage {
                model: "gpt-5.4",
                fast: false,
                input_tokens: 0,
                cache_read_tokens: 0,
                cache_creation_tokens: 0,
                cache_creation_1h_tokens: 0,
                output_tokens: 0,
                pricing: PricingDecision::Exact,
                observed: [true; 4],
            }),
        );
    }

    #[test]
    fn startup_load_conservatively_charges_dead_budget_reservations() {
        let path = std::env::temp_dir().join(format!(
            "throttle-sweep-state-{}.json",
            uuid::Uuid::new_v4()
        ));
        {
            let store = StateStore::load(&path);
            store.reserve_budget("api", 4.0, 5.0).unwrap();
        }
        // No request survives a restart, but the durable pre-dispatch record is
        // evidence of possible provider spend, not permission to erase it.
        let reloaded = StateStore::load(&path);
        assert_eq!(reloaded.reserved_today_usd("api"), 0.0);
        assert!((reloaded.account_spend_today_usd("api") - 4.0).abs() < 1e-9);
        assert!((reloaded.savings_snapshot().today_paid_usd - 4.0).abs() < 1e-9);
        assert!(reloaded.reserve_budget("api", 2.0, 5.0).is_none());
        assert!(reloaded.reserve_budget("api", 1.0, 5.0).is_some());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn pool_scopes_keep_runtime_overrides_independent() {
        let claude = StateStore::new_empty().scoped("claude");
        let codex = claude.scoped("codex");
        claude.set_pinned(Some("claude/main".into()));
        codex.set_pinned(Some("codex/main".into()));
        claude.set_override(None, "model", "claude-sonnet").unwrap();
        codex.set_override(None, "model", "gpt-5.4").unwrap();
        assert_eq!(claude.get_pinned().as_deref(), Some("claude/main"));
        assert_eq!(codex.get_pinned().as_deref(), Some("codex/main"));
        assert_eq!(
            claude.get_model_override().as_deref(),
            Some("claude-sonnet")
        );
        assert_eq!(codex.get_model_override().as_deref(), Some("gpt-5.4"));
    }

    #[test]
    fn optimal_strategy_override_reaches_the_typed_actuator_getter() {
        let store = StateStore::new_empty().scoped("claude");
        store
            .set_override(None, "strategy", "optimal")
            .expect("optimal is a valid strategy value");
        assert_eq!(
            store.get_routing_strategy(),
            Some(RoutingStrategy::Optimal),
            "the accepted runtime value must resolve to the production strategy enum"
        );
    }

    #[test]
    fn test_health_check_failed_round_trip() {
        let store = StateStore::new_empty();
        assert!(
            !store.is_health_check_failed("acc"),
            "fresh account should not be health-check-failed"
        );

        store.set_health_check_failed("acc");
        assert!(
            store.is_health_check_failed("acc"),
            "should be marked unhealthy after set"
        );

        store.clear_health_check_failed("acc");
        assert!(
            !store.is_health_check_failed("acc"),
            "should be cleared after clear"
        );
    }

    #[test]
    fn test_health_check_failure_threshold() {
        let store = StateStore::new_empty();

        // First failure: count=1, threshold=2 → not yet marked
        let count = store.record_health_check_failure("acc", 2);
        assert_eq!(count, 1);
        assert!(
            !store.is_health_check_failed("acc"),
            "should not be marked after 1 failure (threshold=2)"
        );

        // Second failure: count=2, threshold=2 → now marked
        let count = store.record_health_check_failure("acc", 2);
        assert_eq!(count, 2);
        assert!(
            store.is_health_check_failed("acc"),
            "should be marked after 2 failures (threshold=2)"
        );
    }

    #[test]
    fn test_clear_health_check_resets_failure_count() {
        let store = StateStore::new_empty();
        store.record_health_check_failure("acc", 2);
        store.record_health_check_failure("acc", 2);
        assert!(store.is_health_check_failed("acc"));

        store.clear_health_check_failed("acc");
        assert!(!store.is_health_check_failed("acc"));

        let (_, failures) = store.health_check_info("acc");
        assert_eq!(failures, 0, "failure count must reset to 0 after clear");
    }

    #[test]
    fn test_health_check_info_and_last_check() {
        let store = StateStore::new_empty();
        let (last, failures) = store.health_check_info("acc");
        assert_eq!(last, 0, "fresh account last_health_check_ms should be 0");
        assert_eq!(failures, 0);

        let prev = store.update_last_health_check("acc");
        assert_eq!(prev, 0, "first update should return previous value 0");

        let (last2, _) = store.health_check_info("acc");
        assert!(last2 > 0, "last_health_check_ms should be updated to now");
    }

    #[test]
    fn test_health_check_failed_persists() {
        let path = std::env::temp_dir().join(format!(
            "throttle_test_hc_{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        {
            let store = StateStore::load(&path);
            store.set_health_check_failed("acc");
            std::thread::sleep(std::time::Duration::from_millis(300));
        }

        let store2 = StateStore::load(&path);
        assert!(
            store2.is_health_check_failed("acc"),
            "health_check_failed must survive restart"
        );

        // Ephemeral fields should NOT persist
        let (last, failures) = store2.health_check_info("acc");
        assert_eq!(
            last, 0,
            "last_health_check_ms is ephemeral, should be 0 after reload"
        );
        assert_eq!(
            failures, 0,
            "health_check_failures is ephemeral, should be 0 after reload"
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_state_persistence_roundtrip() {
        // Use a unique temp path so parallel tests don't collide
        let path = std::env::temp_dir().join(format!(
            "throttle_test_state_{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));

        {
            let store = StateStore::load(&path);
            store.set_cooldown("acc", 999_999_000); // far-future cooldown
            store.record_usage("acc", 111, 222);
            store.set_last_used("acc");
            // Wait for the background writer (polls every 100 ms) to flush
            std::thread::sleep(std::time::Duration::from_millis(300));
        }

        // Load a fresh store from the persisted file
        let store2 = StateStore::load(&path);
        assert!(!store2.is_available("acc"), "cooldown must survive restart");
        let snap = store2.quota_snapshot();
        assert_eq!(snap["acc"].input_tokens, 111, "quota must survive restart");
        assert_eq!(snap["acc"].output_tokens, 222);
        assert_eq!(
            store2.get_last_used().as_deref(),
            Some("acc"),
            "last_used_account must survive restart"
        );

        let _ = std::fs::remove_file(&path);
    }

    /// VIBE-3285: the wait told to a caller refused on the rolling window is
    /// the time until the window has room, from the stored timestamps.
    #[test]
    fn burst_room_is_the_time_until_the_window_has_room() {
        let now = 1_800_000_100_000_u64;
        let at = |seconds_ago: u64| now - seconds_ago * 1_000;
        // Ten requests in the last 50 s: at a limit of 10 the oldest must
        // leave, 10 s from now.
        let ten: VecDeque<u64> = (0..10).map(|i| at(50 - i * 5)).collect();
        assert_eq!(
            StateStore::burst_room_in_ms_at(&ten, 10, Some(now)),
            Some(10_000)
        );
        // Under the limit: nothing to wait for.
        assert_eq!(StateStore::burst_room_in_ms_at(&ten, 11, Some(now)), None);
        // Twelve live requests at a limit of 10: the third oldest must leave.
        let twelve: VecDeque<u64> = (0..12).map(|i| at(55 - i * 4)).collect();
        assert_eq!(
            StateStore::burst_room_in_ms_at(&twelve, 10, Some(now)),
            Some(60_000 - 47_000)
        );
        // Entries older than the window do not count.
        let stale: VecDeque<u64> = (0..10).map(|i| at(120 + i)).collect();
        assert_eq!(StateStore::burst_room_in_ms_at(&stale, 10, Some(now)), None);
        // The rule off, or no trustworthy clock: no wait is named.
        assert_eq!(StateStore::burst_room_in_ms_at(&ten, 0, Some(now)), None);
        assert_eq!(StateStore::burst_room_in_ms_at(&ten, 10, None), None);
        assert_eq!(
            StateStore::burst_room_in_ms_at(&ten, 10, Some(u64::MAX)),
            None
        );
    }

    #[test]
    fn test_burst_window_tracking() {
        let store = StateStore::new_empty();
        // Record 5 requests
        for _ in 0..5 {
            store.record_request_burst("acc");
        }
        // Snapshot should show 5 in burst_request_count
        let snap = store.routing_snapshot();
        let data = snap.accounts.get("acc");
        assert!(
            data.is_none() || data.unwrap().burst_request_count == 0,
            "no account state yet, burst tracked separately"
        );
        // Now create account state so it appears in snapshot
        store.set_cooldown("acc", 0); // creates the AccountState entry
        for _ in 0..3 {
            store.record_request_burst("acc");
        }
        let snap = store.routing_snapshot();
        let data = snap
            .accounts
            .get("acc")
            .expect("acc should exist in snapshot");
        // Should have all 8 requests (5 + 3) since they're within the 60s window
        assert_eq!(
            data.burst_request_count, 8,
            "should count all recent requests"
        );
    }

    #[test]
    fn exhaustion_transitions_are_edge_triggered_per_window() {
        let now = 1_000_000u64;
        let fresh = RateLimitInfo::default();
        let exhausted = RateLimitInfo {
            utilization_7d: Some(1.0),
            status_7d: Some("rejected".to_owned()),
            reset_7d: Some(now + 3_600),
            updated_ms: now * 1_000,
            ..Default::default()
        };
        // fresh -> exhausted: exactly one bench edge for the flipped window.
        assert_eq!(
            exhaustion_transitions(Some(&fresh), &exhausted, Some(now)),
            vec![ExhaustionEdge::Benched {
                window: "7d",
                reset_secs: now + 3_600
            }]
        );
        // No prior record at all still benches (first evidence is an edge).
        assert_eq!(exhaustion_transitions(None, &exhausted, Some(now)).len(), 1);
        // exhausted -> exhausted (the 270s poll re-reporting): NOTHING — a
        // level-triggered variant (emit whenever next is exhausted) fails
        // exactly here, proving edge semantics are load-bearing.
        assert!(exhaustion_transitions(Some(&exhausted), &exhausted, Some(now)).is_empty());
        // exhausted -> past reset: exactly one unbench edge.
        assert_eq!(
            exhaustion_transitions(Some(&exhausted), &exhausted, Some(now + 3_601)),
            vec![ExhaustionEdge::Unbenched { window: "7d" }]
        );
        // Invalid clock manufactures no churn.
        assert!(exhaustion_transitions(Some(&fresh), &exhausted, None).is_empty());
    }

    #[test]
    fn routing_snapshot_with_sources_recent_429_from_the_seam() {
        let store = StateStore::new_empty();
        // Create the AccountState entry so the account appears in the snapshot
        // (mirrors the `set_cooldown` account-materialization used above).
        store.set_cooldown("acct", 0);

        // The seam provides a live 429 signal for "acct".
        let snap = store.routing_snapshot_with(|name, _family| AdmissionView {
            recent_429: if name == "acct" { 0.9 } else { 0.0 },
            ..AdmissionView::UNKNOWN
        });
        let data = snap.accounts.get("acct").expect("account present");
        assert_eq!(
            data.recent_429, 0.9,
            "recent_429 is sourced from the limiter seam at construction"
        );

        // The legacy no-seam snapshot stays 0.0 (backward-compatible; the store never
        // owns the limiter, so a caller that does not pass the seam gets the neutral value).
        let plain = store.routing_snapshot();
        assert_eq!(plain.accounts.get("acct").unwrap().recent_429, 0.0);
    }

    // -----------------------------------------------------------------------
    // is_downgrade
    // -----------------------------------------------------------------------

    #[test]
    fn downgrade_empty_requested_is_never_a_downgrade() {
        assert!(!is_downgrade("", "claude-opus-4-8"));
        assert!(!is_downgrade("", ""));
    }

    #[test]
    fn downgrade_fable_to_opus_4_8_is_detected() {
        assert!(is_downgrade("claude-fable-5", "claude-opus-4-8"));
        assert!(is_downgrade(
            "claude-fable-5[1m]",
            "claude-opus-4-8-20250915"
        ));
        // Case-insensitive.
        assert!(is_downgrade("Claude-Fable-5", "Claude-OPUS-4-8"));
    }

    #[test]
    fn downgrade_sonnet_to_any_opus_family_is_detected() {
        assert!(is_downgrade("claude-sonnet-4-5", "claude-opus-4-8"));
        assert!(is_downgrade("claude-sonnet-4-5", "claude-opus-4-1"));
        assert!(is_downgrade("claude-fable-5", "claude-opus-4-5"));
    }

    #[test]
    fn downgrade_same_or_non_opus_serve_is_not_a_downgrade() {
        assert!(!is_downgrade("claude-fable-5", "claude-fable-5"));
        assert!(!is_downgrade("claude-sonnet-4-5", "claude-sonnet-4-5"));
        assert!(!is_downgrade("claude-fable-5", "claude-haiku-4-5"));
        assert!(!is_downgrade("claude-fable-5", ""));
    }

    #[test]
    fn downgrade_non_fable_sonnet_request_is_not_a_downgrade() {
        assert!(!is_downgrade("claude-haiku-4-5", "claude-opus-4-8"));
        assert!(!is_downgrade("claude-opus-4-8", "claude-opus-4-8"));
        assert!(!is_downgrade("gpt-5-codex", "claude-opus-4-8"));
    }

    #[test]
    fn request_log_deserializes_legacy_entries_without_new_fields() {
        let legacy = r#"{"ts_ms":1,"account":"a","model":"m","status":200,
            "input_tokens":1,"output_tokens":2,"duration_ms":3}"#;
        let log: RequestLog = serde_json::from_str(legacy).unwrap();
        assert_eq!(log.requested_model, "");
        assert_eq!(log.session_id, "");
        assert_eq!(log.agent_id, "");
        assert_eq!(log.parent_agent_id, "");
        assert!(!log.paid);
        assert_eq!(log.ttfb_ms, 0);
        assert!(log.timings.is_none());
        assert!(log.parser_kind.is_none());
        assert!(log.cancellation_origin.is_none());
    }

    #[test]
    fn request_outcome_counters_retain_completion_with_cancelled_delivery() {
        use crate::quota::{SseSemanticTerminal, StreamUsage, UsageCompleteness};
        let state = StateStore::new_empty();
        let usage = StreamUsage {
            consumer_cancelled: Some(true),
            ..Default::default()
        };
        let outcome = crate::inference_outcome::AttemptOutcome::body(
            true,
            SseSemanticTerminal::Completed,
            UsageCompleteness::Definitive,
            &usage,
        );
        state.record_request(RequestLog {
            outcome: Some(outcome),
            cancellation_origin: Some(crate::request_timing::CancellationOrigin::Shutdown),
            ..Default::default()
        });
        let counters = state.request_outcome_counters();
        assert_eq!(counters.semantic_completed, 1);
        assert_eq!(counters.usage_definitive, 1);
        assert_eq!(counters.delivery_cancelled, 1);
        assert_eq!(counters.shutdown_cancelled, 1);
        assert_eq!(counters.usage_malformed, 0);
        assert_eq!(counters.delivery_clean_eof, 0);
        // Counters survive ring retention, but restart starts a new process receipt.
        for _ in 0..MAX_RECENT + 1 {
            state.record_request(RequestLog::default());
        }
        assert_eq!(state.request_outcome_counters().semantic_completed, 1);
        assert!(state
            .recent_requests_snapshot()
            .iter()
            .all(|log| log.outcome.is_none()));
    }

    // -----------------------------------------------------------------------
    // Throughput wrappers
    // -----------------------------------------------------------------------

    #[test]
    fn throughput_wrappers_round_trip_and_are_shared_across_scopes() {
        let store = StateStore::new_empty();
        let codex_scope = store.scoped("codex");
        store.record_throughput_tokens(
            "claude",
            false,
            false,
            crate::pricing::TokenSpend {
                input: 100,
                cache_read: 400,
                cache_creation: 50,
                cache_creation_1h: 0,
                output: 50,
            },
            0.0,
        );
        codex_scope.record_throughput_tokens(
            "claude",
            true,
            true,
            crate::pricing::TokenSpend {
                input: 10,
                cache_read: 70,
                cache_creation: 20,
                cache_creation_1h: 0,
                output: 20,
            },
            0.75,
        );
        store.record_throughput_attempt("claude");
        store.record_throughput_429("claude");
        store.record_throughput_5xx("claude");
        store.record_throughput_client_error("claude");
        store.record_ttfb("claude", 500);

        // Both scopes see the same aggregate (shared Arc).
        for s in [&store, &codex_scope] {
            let buckets = s.throughput_window("claude", 3600);
            let totals = crate::throughput::ThroughputStore::totals(&buckets);
            assert_eq!(totals.reqs, 2);
            assert_eq!(totals.sub_in, 100);
            assert_eq!(totals.sub_cache_in, 450);
            assert_eq!(totals.sub_out, 50);
            assert_eq!(totals.paid_in, 10);
            assert_eq!(totals.paid_cache_in, 90);
            assert_eq!(totals.paid_out, 20);
            assert_eq!(totals.total_tokens(), 720);
            assert_eq!(totals.paid_reqs, 1);
            assert_eq!(totals.warm_paid_reqs, 1);
            assert_eq!(totals.attempts, 1);
            assert_eq!(totals.n429, 1);
            assert_eq!(totals.n5xx, 1);
            assert_eq!(totals.client_errors, 1);
            assert!((totals.paid_usd - 0.75).abs() < 1e-9);
        }
    }

    // -----------------------------------------------------------------------
    // Capacity calibration
    // -----------------------------------------------------------------------

    #[test]
    fn record_usage_feeds_the_window_token_counters() {
        let store = StateStore::new_empty();
        store.record_usage("acc", 100, 50);
        store.record_usage("acc", 200, 25);
        let snap = store.cap_estimates_snapshot();
        assert_eq!(snap["acc"].tokens_5h, 375);
        assert_eq!(snap["acc"].tokens_7d, 375);
    }

    fn rl_5h(util: f64, reset: u64) -> RateLimitInfo {
        RateLimitInfo {
            utilization_5h: Some(util),
            reset_5h: Some(reset),
            ..Default::default()
        }
    }

    #[test]
    fn calibrate_5h_from_anchored_tokens_and_utilization() {
        let store = StateStore::new_empty();
        // First headers anchor (and zero) the 5h counter — no sample yet.
        store.update_rate_limits("acc", rl_5h(0.0, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert_eq!(est.anchor_reset_5h, 1_000_000);
        assert_eq!(est.cap_5h, 0.0, "no sample until tokens accrue post-anchor");

        store.record_usage("acc", 600_000, 400_000); // tokens_5h = 1,000,000
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert!(
            (est.cap_5h - 2_000_000.0).abs() < 1e-6,
            "cap_5h = tokens/Δutil = 2M, got {}",
            est.cap_5h
        );
        assert!(est.updated_ms > 0);
    }

    #[test]
    fn calibrate_5h_token_cap_from_utilization_gained_since_anchor() {
        let store = StateStore::new_empty();
        // Daemon starts MID-WINDOW at util 0.4: the token counter starts at
        // zero here, so the sample must divide by the utilization gained
        // since the anchor — dividing by the full-window 0.9 would skew
        // cap_5h low for up to 5h after a restart.
        store.update_rate_limits("acc", rl_5h(0.4, 1_000_000));
        store.record_usage("acc", 500_000, 500_000); // tokens_5h = 1,000,000
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.9, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert!(
            (est.cap_5h - 2_000_000.0).abs() < 1e-6,
            "cap_5h = tokens/Δutil = 1M/0.5 = 2M, got {}",
            est.cap_5h
        );
    }

    #[test]
    fn calibrate_5h_token_cap_rejects_a_stale_utilization_delta() {
        let store = StateStore::new_empty();
        // Anchored at util 0.5 and still at util 0.5: no utilization gained,
        // so the accrued tokens must NOT produce a sample.
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        store.record_usage("acc", 1_000_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        assert_eq!(
            store.cap_estimates_snapshot()["acc"].cap_5h,
            0.0,
            "no utilization delta → no token-cap sample"
        );
    }

    #[test]
    fn record_usage_counts_requests_in_the_5h_window() {
        let store = StateStore::new_empty();
        store.record_usage("acc", 100, 50);
        store.record_usage("acc", 200, 25);
        assert_eq!(store.cap_estimates_snapshot()["acc"].requests_5h, 2);
        // A new upstream 5h reset re-anchors (zeroes) the request counter
        // exactly like the token counter.
        store.update_rate_limits("acc", rl_5h(0.1, 2_000_000));
        assert_eq!(store.cap_estimates_snapshot()["acc"].requests_5h, 0);
    }

    #[test]
    fn calibrate_5h_request_cap_from_utilization_gained_since_anchor() {
        let store = StateStore::new_empty();
        // Anchor MID-WINDOW at util 0.2: the request counter starts at zero
        // here, so the denominator must be the utilization gained since the
        // anchor, not the whole window's — otherwise a mid-window (re)start
        // wildly underestimates the cap and over-paces the governor.
        store.update_rate_limits("acc", rl_5h(0.2, 1_000_000));
        for _ in 0..300 {
            store.record_usage("acc", 1_000, 1_000);
        }
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.7, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert!(
            (est.req_cap_5h - 600.0).abs() < 1e-6,
            "req_cap_5h = requests/Δutil = 300/0.5 = 600, got {}",
            est.req_cap_5h
        );
    }

    #[test]
    fn calibrate_5h_request_cap_rejects_a_stale_utilization_delta() {
        let store = StateStore::new_empty();
        // Anchored at util 0.5 and still at util 0.5: no utilization gained,
        // so the accrued requests must NOT produce a (division-by-~zero or
        // skewed) sample.
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        for _ in 0..300 {
            store.record_usage("acc", 1_000, 1_000);
        }
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        assert_eq!(
            store.cap_estimates_snapshot()["acc"].req_cap_5h,
            0.0,
            "no utilization delta → no request-cap sample"
        );
    }

    #[test]
    fn sustainable_5h_rpm_scales_the_calibrated_mean_to_the_pool() {
        let store = StateStore::new_empty();
        assert_eq!(
            store.sustainable_5h_rpm(&["a".to_owned(), "b".to_owned()]),
            None,
            "unknown until at least one account calibrates"
        );

        // Calibrate a: 300 requests over a 0→0.5 utilization delta → req_cap 600.
        store.update_rate_limits("a", rl_5h(0.0, 1_000_000));
        for _ in 0..300 {
            store.record_usage("a", 1_000, 1_000);
        }
        store.reset_cap_sample_throttle("a");
        store.update_rate_limits("a", rl_5h(0.5, 1_000_000));

        // b uncalibrated: filled with the calibrated mean (same-plan pool), so
        // sustainable = (600 × 2 accounts) / 300 min = 4 rpm.
        let rpm = store
            .sustainable_5h_rpm(&["a".to_owned(), "b".to_owned()])
            .unwrap();
        assert!((rpm - 4.0).abs() < 1e-9, "got {rpm}");

        // Calibrate b lower: 150 requests over a 0→0.5 delta → req_cap 300.
        store.update_rate_limits("b", rl_5h(0.0, 1_000_000));
        for _ in 0..150 {
            store.record_usage("b", 1_000, 1_000);
        }
        store.reset_cap_sample_throttle("b");
        store.update_rate_limits("b", rl_5h(0.5, 1_000_000));
        let rpm = store
            .sustainable_5h_rpm(&["a".to_owned(), "b".to_owned()])
            .unwrap();
        assert!((rpm - 3.0).abs() < 1e-9, "(600+300)/300 = 3 rpm, got {rpm}");
    }

    #[test]
    fn calibrate_5h_requires_the_reset_anchor() {
        let store = StateStore::new_empty();
        store.record_usage("acc", 1_000_000, 0);
        // Utilization without a reset header: windows can't be aligned, so
        // the sample must be rejected rather than guessed.
        store.update_rate_limits(
            "acc",
            RateLimitInfo {
                utilization_5h: Some(0.5),
                ..Default::default()
            },
        );
        assert_eq!(store.cap_estimates_snapshot()["acc"].cap_5h, 0.0);
    }

    #[test]
    fn calibrate_5h_ewma_carries_the_previous_estimate() {
        let store = StateStore::new_empty();
        store.update_rate_limits("acc", rl_5h(0.0, 1_000_000));
        store.record_usage("acc", 1_000_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        assert!((store.cap_estimates_snapshot()["acc"].cap_5h - 2_000_000.0).abs() < 1e-6);
        // Second sample: same tokens, Δutil 0.25 → sample 4M.
        // EWMA: 0.7 * 2M + 0.3 * 4M = 2.6M.
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.25, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert!(
            (est.cap_5h - 2_600_000.0).abs() < 1e-6,
            "EWMA carryover expected 2.6M, got {}",
            est.cap_5h
        );
    }

    #[test]
    fn calibrate_throttles_back_to_back_samples() {
        let store = StateStore::new_empty();
        store.update_rate_limits("acc", rl_5h(0.0, 1_000_000));
        store.record_usage("acc", 1_000_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        assert!((store.cap_estimates_snapshot()["acc"].cap_5h - 2_000_000.0).abs() < 1e-6);
        // Immediate second header burst must NOT move the estimate: the EWMA
        // converges in ~10 samples, so per-response sampling would snap to an
        // instantaneous reading within seconds under agent load.
        store.update_rate_limits("acc", rl_5h(0.1, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert!(
            (est.cap_5h - 2_000_000.0).abs() < 1e-6,
            "throttled sample must be ignored, got {}",
            est.cap_5h
        );
    }

    #[test]
    fn calibrate_5h_window_roll_discards_stale_tokens() {
        let store = StateStore::new_empty();
        store.update_rate_limits("acc", rl_5h(0.0, 1_000_000));
        store.record_usage("acc", 2_000_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        assert!((store.cap_estimates_snapshot()["acc"].cap_5h - 4_000_000.0).abs() < 1e-6);
        // Overnight idle: the upstream window rolled (new reset) and its
        // fresh utilization is tiny. The stale 2M local tokens must NOT be
        // divided by the fresh utilization (that would yield a 40M sample).
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.05, 2_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert_eq!(est.anchor_reset_5h, 2_000_000);
        assert_eq!(est.tokens_5h, 0, "anchor roll must zero the 5h counter");
        assert!(
            (est.cap_5h - 4_000_000.0).abs() < 1e-6,
            "learned cap must survive the roll unchanged, got {}",
            est.cap_5h
        );
    }

    #[test]
    fn calibrate_7d_rolls_the_anchor_on_reset_change() {
        let store = StateStore::new_empty();
        store.record_usage("acc", 50_000, 0);
        // First headers: anchor 0 → t1 zeroes tokens_7d, so no 7d sample yet.
        store.update_rate_limits(
            "acc",
            RateLimitInfo {
                utilization_7d: Some(0.0),
                reset_7d: Some(1_000_000),
                ..Default::default()
            },
        );
        let est = &store.cap_estimates_snapshot()["acc"];
        assert_eq!(est.anchor_reset_7d, 1_000_000);
        assert_eq!(est.tokens_7d, 0, "anchor roll must zero the 7d counter");
        assert_eq!(est.cap_7d, 0.0, "no sample when tokens_7d is 0");

        // Accumulate within the anchored window, then calibrate.
        store.record_usage("acc", 100_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits(
            "acc",
            RateLimitInfo {
                utilization_7d: Some(0.5),
                reset_7d: Some(1_000_000),
                ..Default::default()
            },
        );
        let est = &store.cap_estimates_snapshot()["acc"];
        assert!(
            (est.cap_7d - 200_000.0).abs() < 1e-6,
            "cap_7d = tokens_7d/Δutil = 200k, got {}",
            est.cap_7d
        );

        // Upstream window rolls: counter resets, learned cap is retained.
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits(
            "acc",
            RateLimitInfo {
                utilization_7d: Some(0.5),
                reset_7d: Some(2_000_000),
                ..Default::default()
            },
        );
        let est = &store.cap_estimates_snapshot()["acc"];
        assert_eq!(est.anchor_reset_7d, 2_000_000);
        assert_eq!(est.tokens_7d, 0);
        assert!(
            (est.cap_7d - 200_000.0).abs() < 1e-6,
            "learned cap must survive the window roll"
        );
    }

    #[test]
    fn calibrate_7d_token_cap_from_utilization_gained_since_anchor() {
        let store = StateStore::new_empty();
        let rl_7d = |util: f64, reset: u64| RateLimitInfo {
            utilization_7d: Some(util),
            reset_7d: Some(reset),
            ..Default::default()
        };
        // Daemon starts MID-WINDOW at util 0.3: dividing by the full-window
        // 0.8 would skew cap_7d low for up to 7 DAYS, so the sample must
        // divide by the utilization gained since the anchor.
        store.update_rate_limits("acc", rl_7d(0.3, 1_000_000));
        store.record_usage("acc", 100_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_7d(0.8, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert!(
            (est.cap_7d - 200_000.0).abs() < 1e-6,
            "cap_7d = tokens/Δutil = 100k/0.5 = 200k, got {}",
            est.cap_7d
        );
    }

    #[test]
    fn calibrate_7d_token_cap_rejects_a_stale_utilization_delta() {
        let store = StateStore::new_empty();
        let rl_7d = |util: f64, reset: u64| RateLimitInfo {
            utilization_7d: Some(util),
            reset_7d: Some(reset),
            ..Default::default()
        };
        store.update_rate_limits("acc", rl_7d(0.5, 1_000_000));
        store.record_usage("acc", 100_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_7d(0.5, 1_000_000));
        assert_eq!(
            store.cap_estimates_snapshot()["acc"].cap_7d,
            0.0,
            "no utilization delta → no 7d token-cap sample"
        );
    }

    #[test]
    fn calibrate_skips_cold_accounts() {
        let store = StateStore::new_empty();
        // Below the 5% utilization-delta floor: too noisy to divide by.
        store.update_rate_limits("acc", rl_5h(0.0, 1_000_000));
        store.record_usage("acc", 1_000_000, 0);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.02, 1_000_000));
        let est = &store.cap_estimates_snapshot()["acc"];
        assert_eq!(est.cap_5h, 0.0);
        assert_eq!(est.cap_7d, 0.0);

        // Utilization fine but no local tokens recorded for this account.
        store.update_rate_limits("fresh", rl_5h(0.5, 1_000_000));
        let snap = store.cap_estimates_snapshot();
        assert_eq!(snap.get("fresh").map(|e| e.cap_5h).unwrap_or(0.0), 0.0);
    }

    #[test]
    fn calibrate_rejects_out_of_range_samples() {
        let store = StateStore::new_empty();
        // Tiny sample: 100 tokens / 0.5 = 200 → below CAP_SAMPLE_MIN. The
        // sample must be dropped, not clamped up into the EWMA.
        store.update_rate_limits("acc", rl_5h(0.0, 1_000_000));
        store.record_usage("acc", 50, 50);
        store.reset_cap_sample_throttle("acc");
        store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
        assert_eq!(store.cap_estimates_snapshot()["acc"].cap_5h, 0.0);
    }

    #[test]
    fn calibrate_without_rate_limits_is_a_noop() {
        let store = StateStore::new_empty();
        store.record_usage("acc", 1_000, 0);
        store.calibrate_caps("acc");
        let snap = store.cap_estimates_snapshot();
        assert_eq!(snap["acc"].cap_5h, 0.0);
        assert_eq!(snap["acc"].updated_ms, 0);
    }

    #[test]
    fn cap_estimates_persist_across_restart() {
        let path = std::env::temp_dir().join(format!(
            "throttle_test_caps_{}.json",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        {
            let store = StateStore::load(&path);
            store.update_rate_limits("acc", rl_5h(0.0, 1_000_000));
            store.record_usage("acc", 500_000, 500_000);
            store.reset_cap_sample_throttle("acc");
            store.update_rate_limits("acc", rl_5h(0.5, 1_000_000));
            std::thread::sleep(std::time::Duration::from_millis(300));
        }
        let store2 = StateStore::load(&path);
        let est = &store2.cap_estimates_snapshot()["acc"];
        assert!(
            (est.cap_5h - 2_000_000.0).abs() < 1e-6,
            "calibrated cap must survive restart"
        );
        assert_eq!(est.tokens_5h, 1_000_000);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn request_denominated_windows_never_calibrate_token_caps() {
        let store = StateStore::new_empty();
        store.update_request_rate_limits("kimi/main", rl_5h(0.0, 1_000_000));
        store.record_usage("kimi/main", 500_000, 500_000);
        store.update_request_rate_limits("kimi/main", rl_5h(0.5, 1_000_000));

        let estimate = &store.cap_estimates_snapshot()["kimi/main"];
        assert_eq!(estimate.cap_5h, 0.0);
        assert_eq!(estimate.cap_7d, 0.0);
        assert_eq!(
            estimate.tokens_5h, 1_000_000,
            "completed token accounting remains intact"
        );
        assert_eq!(
            store.rate_limit_snapshot()["kimi/main"].utilization_5h,
            Some(0.5),
            "the exact request window still reaches routing and status"
        );
    }

    #[test]
    fn definitive_failure_evidence_drives_one_plan_health_verdict_and_resets_only_explicitly() {
        let state = StateStore::new_empty();
        let now_ms = 1_753_401_600_000;
        state.update_rate_limits_at(
            "kimi/main",
            RateLimitInfo {
                utilization_5h: Some(0.25),
                reset_5h: Some(now_ms / 1_000 + 3_600),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(0.5),
                reset_7d: Some(now_ms / 1_000 + 86_400),
                status_7d: Some("allowed".to_owned()),
                ..Default::default()
            },
            Some(now_ms),
        );

        for offset in [1, 2, 3] {
            state
                .record_account_failure_at("kimi/main", "billing_suspended", now_ms + offset)
                .unwrap();
        }
        assert_eq!(
            state.plan_health_at("kimi/main", now_ms + 3),
            PlanHealth::BillingSuspended {
                since_ms: now_ms + 1,
                hits: 3,
            }
        );
        assert!(state.reset_account_failure("kimi/main"));
        assert_eq!(
            state.plan_health_at("kimi/main", now_ms + 4),
            PlanHealth::Live
        );
        assert!(!state.reset_account_failure("kimi/main"));
    }

    #[test]
    fn plan_health_transition_dedup_is_shared_across_scoped_stores() {
        let state = StateStore::new_empty();
        let scoped = state.scoped("kimi");
        let first = PlanHealth::WeeklyExhausted { reset_secs: 100 };
        let moved_countdown = PlanHealth::WeeklyExhausted { reset_secs: 99 };
        assert!(state.note_plan_health_transition("kimi/main", &first));
        assert!(!scoped.note_plan_health_transition("kimi/main", &moved_countdown));
        assert!(scoped.note_plan_health_transition("kimi/main", &PlanHealth::Live));
        assert!(!state.note_plan_health_transition("kimi/main", &PlanHealth::Live));
    }

    #[test]
    fn account_failure_track_round_trips_through_json_state() {
        let path = std::env::temp_dir().join(format!(
            "throttle_failure_json_{}.json",
            uuid::Uuid::new_v4()
        ));
        let mut data = StateData::default();
        let mut track = AccountFailureTrack::default();
        track.record("edge_blocked", 123_000);
        data.account_failures
            .insert("kimi/main".to_owned(), track.clone());
        write_to_disk(&data, &path).unwrap();
        let loaded = load_json(&path);
        assert_eq!(loaded.account_failures["kimi/main"], track);
        let _ = std::fs::remove_file(path);
    }

    // -----------------------------------------------------------------------
    // redb durable backend (feature-gated)
    // -----------------------------------------------------------------------

    #[cfg(feature = "redb")]
    mod redb_backend {
        use super::*;

        fn temp_json_path(tag: &str) -> PathBuf {
            std::env::temp_dir().join(format!("throttle_redb_{tag}_{}.json", uuid::Uuid::new_v4()))
        }

        /// Removes both the JSON sidecar and the redb database on drop.
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
                let _ = std::fs::remove_file(self.0.with_extension("redb"));
            }
        }

        #[test]
        fn round_trips_durable_fields_across_reopen() {
            let path = temp_json_path("rt");
            let _c = Cleanup(path.clone());
            {
                let backend = RedbBackend::open(&path).unwrap();
                let mut data = StateData::default();
                data.accounts.insert(
                    "acc".into(),
                    AccountState {
                        cooldown_until_ms: 999_999_000_000,
                        disabled: true,
                        ..Default::default()
                    },
                );
                data.quota.insert(
                    "acc".into(),
                    QuotaWindow {
                        window_start_ms: 123,
                        input_tokens: 111,
                        output_tokens: 222,
                    },
                );
                data.account_failures.insert(
                    "acc".into(),
                    AccountFailureTrack {
                        class: "billing_suspended".into(),
                        first_seen_ms: 100,
                        last_seen_ms: 200,
                        consecutive: 3,
                    },
                );
                data.all_time_input = 5;
                backend.persist(&data).unwrap();
            }
            // Previous handle dropped ⇒ file lock released; reopen fresh.
            let backend = RedbBackend::open(&path).unwrap();
            let data = backend.load();
            assert_eq!(data.accounts["acc"].cooldown_until_ms, 999_999_000_000);
            assert!(data.accounts["acc"].disabled);
            assert_eq!(data.quota["acc"].input_tokens, 111);
            assert_eq!(data.quota["acc"].output_tokens, 222);
            assert_eq!(data.account_failures["acc"].consecutive, 3);
            assert_eq!(data.account_failures["acc"].class, "billing_suspended");
            assert_eq!(data.all_time_input, 5);
        }

        #[test]
        fn never_resurrects_ephemeral_account_fields() {
            let path = temp_json_path("eph");
            let _c = Cleanup(path.clone());
            {
                let backend = RedbBackend::open(&path).unwrap();
                let mut data = StateData::default();
                data.accounts.insert(
                    "acc".into(),
                    AccountState {
                        health_check_failed: true,    // durable verdict
                        health_check_failures: 7,     // ephemeral (serde skip)
                        last_health_check_ms: 12_345, // ephemeral (serde skip)
                        ..Default::default()
                    },
                );
                backend.persist(&data).unwrap();
            }
            let backend = RedbBackend::open(&path).unwrap();
            let acc = &backend.load().accounts["acc"];
            assert!(acc.health_check_failed, "durable verdict must survive");
            assert_eq!(
                acc.health_check_failures, 0,
                "ephemeral failure count must NOT be resurrected"
            );
            assert_eq!(
                acc.last_health_check_ms, 0,
                "ephemeral probe timestamp must NOT be resurrected"
            );
        }

        #[test]
        fn imports_existing_json_on_first_run() {
            let path = temp_json_path("import");
            let _c = Cleanup(path.clone());
            let mut data = StateData::default();
            data.accounts.insert(
                "acc".into(),
                AccountState {
                    cooldown_until_ms: 42,
                    ..Default::default()
                },
            );
            write_to_disk(&data, &path).unwrap();

            let backend = RedbBackend::open(&path).unwrap();
            assert_eq!(
                backend.load().accounts["acc"].cooldown_until_ms,
                42,
                "an existing JSON state file must import into redb on first run"
            );
        }

        #[test]
        fn incremental_writes_preserve_untouched_keys() {
            let path = temp_json_path("incr");
            let _c = Cleanup(path.clone());
            let backend = RedbBackend::open(&path).unwrap();
            let mut data = StateData {
                all_time_input: 100,
                ..Default::default()
            };
            backend.persist(&data).unwrap();
            // A second persist that only changes `quota` must leave `all_time`
            // (an untouched key) intact.
            data.quota.insert(
                "acc".into(),
                QuotaWindow {
                    window_start_ms: 1,
                    input_tokens: 5,
                    output_tokens: 0,
                },
            );
            backend.persist(&data).unwrap();
            let loaded = backend.load();
            assert_eq!(loaded.all_time_input, 100);
            assert_eq!(loaded.quota["acc"].input_tokens, 5);
        }

        #[test]
        fn statestore_restart_survives_cooldown() {
            let path = temp_json_path("restart");
            let _c = Cleanup(path.clone());
            let deadline;
            {
                let store = StateStore::load(&path);
                store.set_cooldown("acc", 600_000);
                deadline = store.account_states()["acc"].cooldown_until_ms;
                store.flush_sync();
            } // store drops ⇒ writer thread joined ⇒ redb lock released
            let reloaded = StateStore::load(&path);
            assert_eq!(
                reloaded.account_states()["acc"].cooldown_until_ms,
                deadline,
                "cooldown must survive a restart under the redb backend"
            );
            assert!(!reloaded.is_available("acc"));
        }
    }

    // -----------------------------------------------------------------------
    // Schema version + migration (Phase 2)
    // -----------------------------------------------------------------------

    #[test]
    fn migrate_state_data_bumps_legacy_to_current() {
        // A legacy file deserializes schema_version to 0 (serde default).
        let mut data = StateData::default();
        assert_eq!(data.schema_version, 0, "legacy files default to 0");
        migrate_state_data(&mut data);
        assert_eq!(data.schema_version, STATE_SCHEMA_VERSION);
        // Idempotent: a second pass is a no-op.
        migrate_state_data(&mut data);
        assert_eq!(data.schema_version, STATE_SCHEMA_VERSION);
    }

    #[test]
    fn json_load_migrates_schema_version_in_memory() {
        let path =
            std::env::temp_dir().join(format!("throttle_schema_{}.json", uuid::Uuid::new_v4()));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let _c = Cleanup(path.clone());
        // A legacy JSON file with no schema_version field.
        std::fs::write(&path, r#"{"accounts":{}}"#).unwrap();
        let store = StateStore::load(&path);
        assert_eq!(
            store.inner.lock().schema_version,
            STATE_SCHEMA_VERSION,
            "load must migrate a legacy file's schema version in memory"
        );
    }

    /// The no-grant way-back fixture carries ordinary rows through both
    /// durable representations. The two grant rows are intentionally written
    /// as empty values, which an older binary ignores without changing the
    /// rows it knows.
    fn no_grant_way_back_state_data() -> StateData {
        // WAY_BACK_NO_GRANT_FIXTURE_ANCHOR
        let mut data = StateData {
            persisted_at_ms: 1,
            schema_version: STATE_SCHEMA_VERSION,
            ..StateData::default()
        };
        data.accounts.insert(
            "legacy-account".to_owned(),
            AccountState {
                cooldown_until_ms: 123_456,
                ..AccountState::default()
            },
        );
        data.quota.insert(
            "legacy-account".to_owned(),
            QuotaWindow {
                window_start_ms: 1_700_000_000_000,
                input_tokens: 17,
                output_tokens: 23,
            },
        );
        data.last_used_account = Some("legacy-account".to_owned());
        data.last_used_by_pool
            .insert("claude".to_owned(), "legacy-account".to_owned());
        data.recent_requests.push_back(RequestLog {
            ts_ms: 1_700_000_000_100,
            account: "legacy-account".to_owned(),
            model: "gpt-5.4".to_owned(),
            status: 200,
            input_tokens: 17,
            output_tokens: 23,
            duration_ms: 42,
            ..RequestLog::default()
        });
        data.learned_admission.insert(
            "claude".to_owned(),
            HashMap::from([("legacy-account".to_owned(), (3.0, 12.0))]),
        );
        data
    }

    fn assert_empty_credit_rows(value: &serde_json::Value, label: &str) {
        for key in ["credit_grant_spend", "credit_grant_metadata"] {
            assert_eq!(
                value[key],
                serde_json::json!({}),
                "OBSERVED {label} row {key} is {}; EXPECTED an empty row when no grant is declared",
                value[key]
            );
        }
        assert_eq!(
            value["schema_version"],
            serde_json::json!(STATE_SCHEMA_VERSION),
            "OBSERVED {label} schema_version; EXPECTED the member's current state schema"
        );
    }

    #[test]
    fn state_without_declared_grant_writes_empty_credit_rows_and_current_schema() {
        let data = no_grant_way_back_state_data();
        let value = serde_json::to_value(&data).expect("state serializes");
        assert_empty_credit_rows(&value, "JSON");

        #[cfg(any(feature = "redb", feature = "sqlite"))]
        {
            let encoded = encode_durable(&data).expect("durable rows encode");
            for key in ["credit_grant_spend", "credit_grant_metadata"] {
                let bytes = encoded
                    .iter()
                    .find_map(|(candidate, bytes)| (*candidate == key).then_some(bytes))
                    .expect("the grant row is part of the durable key set");
                let row: serde_json::Value =
                    serde_json::from_slice(bytes).expect("the grant row is JSON");
                assert_eq!(
                    row,
                    serde_json::json!({}),
                    "OBSERVED keyed row {key} is {row}; EXPECTED an empty row when no grant is declared"
                );
            }
            let schema = encoded
                .iter()
                .find_map(|(candidate, bytes)| {
                    (*candidate == "schema_version")
                        .then(|| serde_json::from_slice::<serde_json::Value>(bytes).unwrap())
                })
                .expect("the schema row is part of the durable key set");
            assert_eq!(
                schema,
                serde_json::json!(STATE_SCHEMA_VERSION),
                "OBSERVED keyed schema_version; EXPECTED the member's current state schema"
            );
        }

        if let Some(root) = std::env::var_os("THROTTLE_WAY_BACK_ARTIFACT_DIR") {
            let root = PathBuf::from(root);
            std::fs::create_dir_all(&root).expect("way-back artifact directory creates");
            let json_path = root.join("json-state.json");
            write_to_disk(&data, &json_path).expect("JSON way-back fixture writes");
            assert_empty_credit_rows(
                &serde_json::from_slice(
                    &std::fs::read(&json_path).expect("JSON way-back fixture reads"),
                )
                .expect("JSON way-back fixture decodes"),
                "written JSON",
            );

            #[cfg(feature = "sqlite")]
            {
                let keyed_path = root.join("keyed-state.json");
                let backend = SqliteBackend::open(&keyed_path).expect("keyed backend opens");
                backend
                    .persist(&data)
                    .expect("keyed way-back fixture writes");
                drop(backend);
                assert!(
                    keyed_path.with_extension("sqlite").is_file(),
                    "keyed way-back fixture writes its SQLite store"
                );
            }
        }
    }

    // -----------------------------------------------------------------------
    // SQLite structured/durable capacity tier (Phase 3/4, feature `sqlite`)
    // -----------------------------------------------------------------------

    #[cfg(feature = "sqlite")]
    mod sqlite_backend {
        use super::*;

        fn temp_json_path(tag: &str) -> PathBuf {
            std::env::temp_dir().join(format!(
                "throttle_sqlite_{tag}_{}.json",
                uuid::Uuid::new_v4()
            ))
        }

        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
                for ext in ["sqlite", "sqlite-wal", "sqlite-shm"] {
                    let _ = std::fs::remove_file(self.0.with_extension(ext));
                }
            }
        }

        #[test]
        fn durable_kv_round_trips_across_reopen() {
            let path = temp_json_path("kv");
            let _c = Cleanup(path.clone());
            {
                let backend = SqliteBackend::open(&path).unwrap();
                let mut data = StateData::default();
                data.accounts.insert(
                    "acc".into(),
                    AccountState {
                        cooldown_until_ms: 999_999_000_000,
                        disabled: true,
                        ..Default::default()
                    },
                );
                data.schema_version = STATE_SCHEMA_VERSION;
                data.account_failures.insert(
                    "acc".into(),
                    AccountFailureTrack {
                        class: "edge_blocked".into(),
                        first_seen_ms: 123,
                        last_seen_ms: 456,
                        consecutive: 2,
                    },
                );
                backend.persist(&data).unwrap();
            }
            let backend = SqliteBackend::open(&path).unwrap();
            let loaded = backend.load();
            assert!(loaded.accounts["acc"].disabled);
            assert_eq!(loaded.accounts["acc"].cooldown_until_ms, 999_999_000_000);
            assert_eq!(loaded.account_failures["acc"].class, "edge_blocked");
            assert_eq!(loaded.account_failures["acc"].consecutive, 2);
            assert_eq!(
                loaded.schema_version, STATE_SCHEMA_VERSION,
                "schema_version round-trips through the kv mirror"
            );
        }

        #[test]
        fn sqlite_timestamps_accept_signed_max_and_refuse_plus_one_without_a_prefix() {
            let path = temp_json_path("signed-time");
            let _c = Cleanup(path.clone());
            let backend = SqliteBackend::open(&path).unwrap();
            let exact = i64::MAX as u64;
            let overflow = exact + 1;

            let rows = vec![(
                "claude/signed-boundary".to_string(),
                Some("opus".to_string()),
                8.0,
                40.0,
            )];
            backend
                .set_structured_capacity_at("claude", &rows, exact)
                .expect("the exact signed timestamp boundary must commit");
            let before_set: (f64, i64, i64) = backend
                .write
                .lock()
                .query_row(
                    "SELECT limit_c, updated_ms, \
                            (SELECT COUNT(*) FROM capacity_samples) \
                     FROM learned_admission \
                     WHERE pool='claude' AND account='claude/signed-boundary' AND family='opus'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(before_set, (8.0, i64::MAX, 1));
            let changed = vec![(
                "claude/signed-boundary".to_string(),
                Some("opus".to_string()),
                99.0,
                99.0,
            )];
            assert!(backend
                .set_structured_capacity_at("claude", &changed, overflow)
                .is_err());
            let after_set: (f64, i64, i64) = backend
                .write
                .lock()
                .query_row(
                    "SELECT limit_c, updated_ms, \
                            (SELECT COUNT(*) FROM capacity_samples) \
                     FROM learned_admission \
                     WHERE pool='claude' AND account='claude/signed-boundary' AND family='opus'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .unwrap();
            assert_eq!(
                after_set, before_set,
                "overflow wrote an upsert/sample prefix"
            );

            let mut exact_import = StateData::default();
            exact_import.learned_capacity_rows.insert(
                "codex".to_string(),
                vec![("codex/exact".to_string(), None, 4.0, 20.0)],
            );
            backend
                .import_structured_at(&exact_import, exact)
                .expect("the exact signed import timestamp must commit");
            let before_import: i64 = backend
                .write
                .lock()
                .query_row("SELECT COUNT(*) FROM learned_admission", [], |row| {
                    row.get(0)
                })
                .unwrap();
            let mut overflow_import = StateData::default();
            overflow_import.learned_capacity_rows.insert(
                "codex".to_string(),
                vec![("codex/overflow".to_string(), None, 5.0, 21.0)],
            );
            assert!(backend
                .import_structured_at(&overflow_import, overflow)
                .is_err());
            let after_import: i64 = backend
                .write
                .lock()
                .query_row("SELECT COUNT(*) FROM learned_admission", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(
                after_import, before_import,
                "overflow wrote an import prefix"
            );

            {
                let conn = backend.write.lock();
                conn.execute(
                    "INSERT INTO capacity_samples(ts_ms, pool, account, family, limit_c, rpm) \
                     VALUES (0, 'prune', 'prune/signed', 'opus', 1, 1)",
                    [],
                )
                .unwrap();
                conn.execute(
                    "INSERT INTO capacity_samples(ts_ms, pool, account, family, limit_c, rpm) \
                     VALUES (1, 'prune', 'prune/signed', 'opus', 2, 2)",
                    [],
                )
                .unwrap();
            }
            let before_prune: i64 = backend
                .write
                .lock()
                .query_row(
                    "SELECT COUNT(*) FROM capacity_samples WHERE pool='prune'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(before_prune, 2);
            assert!(backend.prune_capacity_samples(overflow).is_err());
            let after_refusal: i64 = backend
                .write
                .lock()
                .query_row(
                    "SELECT COUNT(*) FROM capacity_samples WHERE pool='prune'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(
                after_refusal, before_prune,
                "overflow deleted a retention prefix"
            );
            assert_eq!(
                backend.prune_capacity_samples(exact).unwrap(),
                1,
                "the exact signed boundary must prune only the superseded row"
            );
        }

        #[test]
        fn capacity_heartbeat_handles_the_complete_durable_timestamp_domain() {
            let path = temp_json_path("capacity-predecessor-time");
            let _c = Cleanup(path.clone());
            let backend = SqliteBackend::open(&path).unwrap();
            {
                let conn = backend.write.lock();
                conn.execute(
                    "INSERT INTO capacity_samples(\
                         ts_ms, pool, account, family, limit_c, rpm\
                     ) VALUES (?1, 'claude', 'claude/extreme', 'opus', 8, 40)",
                    rusqlite::params![i64::MIN],
                )
                .unwrap();
            }

            let rows = vec![(
                "claude/extreme".to_string(),
                Some("opus".to_string()),
                8.0,
                40.0,
            )];
            backend
                .set_structured_capacity_at("claude", &rows, i64::MAX as u64)
                .expect("opposite durable timestamp extremes must not panic or wrap");
            let stamps = {
                let conn = backend.write.lock();
                let mut statement = conn
                    .prepare(
                        "SELECT ts_ms FROM capacity_samples \
                         WHERE pool='claude' AND account='claude/extreme' AND family='opus' \
                         ORDER BY ts_ms",
                    )
                    .unwrap();
                statement
                    .query_map([], |row| row.get::<_, i64>(0))
                    .unwrap()
                    .collect::<rusqlite::Result<Vec<_>>>()
                    .unwrap()
            };
            assert_eq!(stamps, vec![i64::MIN, i64::MAX]);

            fn contract(source: &str) -> bool {
                let production = source
                    .split_once("#[cfg(test)]\nmod tests {")
                    .map_or(source, |(production, _)| production);
                production.contains("now_ms.saturating_sub(predecessor_ms) >= 60_000")
                    && production.contains("capacity_sample_is_due(now, ts)")
                    && !production.contains("now - ts >= 60_000")
            }

            let source = include_str!("state.rs");
            assert!(contract(source));
            let sabotaged =
                source.replacen("capacity_sample_is_due(now, ts)", "now - ts >= 60_000", 1);
            assert_ne!(sabotaged, source, "predecessor subtraction sabotage exists");
            assert!(
                !contract(&sabotaged),
                "restoring raw durable timestamp subtraction must turn the detector red"
            );
        }

        #[test]
        fn structured_capacity_round_trips_as_timeseries() {
            let path = temp_json_path("cap");
            let _c = Cleanup(path.clone());
            {
                let backend = SqliteBackend::open(&path).unwrap();
                let rows = vec![
                    (
                        "claude/main".to_string(),
                        Some("opus".to_string()),
                        8.0,
                        40.0,
                    ),
                    (
                        "claude/main".to_string(),
                        Some("sonnet".to_string()),
                        6.0,
                        25.0,
                    ),
                ];
                backend.set_structured_capacity("claude", &rows).unwrap();
            }
            // Reopen (durability across "restart") and read back.
            let backend = SqliteBackend::open(&path).unwrap();
            let mut got = backend.structured_capacity("claude");
            got.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
            assert_eq!(
                got,
                vec![
                    (
                        "claude/main".to_string(),
                        Some("opus".to_string()),
                        8.0,
                        40.0
                    ),
                    (
                        "claude/main".to_string(),
                        Some("sonnet".to_string()),
                        6.0,
                        25.0
                    ),
                ]
            );
        }

        #[test]
        fn delta_compression_collapses_identical_samples() {
            let path = temp_json_path("delta");
            let _c = Cleanup(path.clone());
            let backend = SqliteBackend::open(&path).unwrap();
            let rows = vec![(
                "claude/main".to_string(),
                Some("opus".to_string()),
                8.0,
                40.0,
            )];
            // Persist the SAME value many times within the 60s window.
            for _ in 0..5 {
                backend.set_structured_capacity("claude", &rows).unwrap();
            }
            let conn = backend.write.lock();
            let n: i64 = conn
                .query_row("SELECT COUNT(*) FROM capacity_samples", [], |r| r.get(0))
                .unwrap();
            assert_eq!(
                n, 1,
                "identical samples inside the window collapse to one row"
            );
        }

        #[test]
        fn first_run_imports_columnar_capacity_into_structured_tables() {
            let path = temp_json_path("import");
            let _c = Cleanup(path.clone());
            // A JSON file carrying the format-independent columnar rows the proxy
            // writes. Import consumes the ALREADY-SPLIT columns verbatim — no
            // composite-key parsing lives in state.rs — so per-family granularity
            // is preserved exactly.
            let mut data = StateData::default();
            data.learned_capacity_rows.insert(
                "claude".to_string(),
                vec![
                    (
                        "claude/main".to_string(),
                        Some("opus".to_string()),
                        16.0,
                        60.0,
                    ),
                    (
                        "claude/main".to_string(),
                        Some("haiku".to_string()),
                        3.0,
                        12.0,
                    ),
                    // An account-wide row (family None) survives as family=''.
                    ("claude/other".to_string(), None, 12.0, 40.0),
                ],
            );
            std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();

            let backend = SqliteBackend::open(&path).unwrap();
            let mut got = backend.structured_capacity("claude");
            got.sort_by(|a, b| (&a.0, &a.1).cmp(&(&b.0, &b.1)));
            assert_eq!(
                got,
                vec![
                    (
                        "claude/main".to_string(),
                        Some("haiku".to_string()),
                        3.0,
                        12.0
                    ),
                    (
                        "claude/main".to_string(),
                        Some("opus".to_string()),
                        16.0,
                        60.0
                    ),
                    ("claude/other".to_string(), None, 12.0, 40.0),
                ],
                "columnar rows import verbatim, per-family granularity intact"
            );
        }

        #[test]
        fn legacy_composite_only_json_imports_nothing_but_preserves_kv() {
            // A truly-legacy file (composite `learned_admission`, no columnar
            // rows). state.rs must NOT parse the composite key — the structured
            // table stays empty, while the composite map survives in the kv
            // mirror for the proxy to reconcile at warm-start.
            let path = temp_json_path("legacy");
            let _c = Cleanup(path.clone());
            let mut data = StateData::default();
            let mut per_pool = HashMap::new();
            per_pool.insert("claude/main|opus".to_string(), (16.0, 60.0));
            per_pool.insert("claude/main|haiku".to_string(), (3.0, 12.0));
            data.learned_admission
                .insert("claude".to_string(), per_pool);
            std::fs::write(&path, serde_json::to_vec(&data).unwrap()).unwrap();

            let backend = SqliteBackend::open(&path).unwrap();
            assert!(
                backend.structured_capacity("claude").is_empty(),
                "state.rs must not split composite keys into structured rows"
            );
            let reloaded = backend.load();
            assert_eq!(
                reloaded.learned_admission.get("claude").unwrap().len(),
                2,
                "composite learned_admission survives in the kv mirror"
            );
        }

        #[test]
        #[allow(clippy::field_reassign_with_default)]
        fn write_through_keeps_state_json_current_for_downgrade() {
            // Issue 3: a downgrade to a JSON-only binary must not read a frozen
            // snapshot. Every sqlite persist writes through to state.json.
            let path = temp_json_path("wt");
            let _c = Cleanup(path.clone());
            {
                let backend = SqliteBackend::open(&path).unwrap();
                let mut data = StateData::default();
                data.persisted_at_ms = 111;
                data.learned_capacity_rows.insert(
                    "claude".to_string(),
                    vec![(
                        "claude/main".to_string(),
                        Some("opus".to_string()),
                        7.0,
                        33.0,
                    )],
                );
                backend.persist(&data).unwrap();
            }
            // Read state.json exactly as a JSON-only (no-feature) binary would.
            let from_json = load_json(&path);
            assert_eq!(
                from_json.learned_capacity_rows.get("claude").unwrap()[0],
                (
                    "claude/main".to_string(),
                    Some("opus".to_string()),
                    7.0,
                    33.0
                ),
                "state.json must reflect the sqlite-period write, not a stale snapshot"
            );
        }

        #[test]
        fn reimports_when_json_is_fresher_than_sqlite() {
            // Issue 3, reverse direction: after a JSON-only binary wrote a fresher
            // state.json, reopening the sqlite backend must re-import it instead
            // of loading its own stale snapshot.
            let path = temp_json_path("reimport");
            let _c = Cleanup(path.clone());
            // Run 1: sqlite learns opus=(5,20) at t=100.
            {
                let backend = SqliteBackend::open(&path).unwrap();
                let mut data = StateData {
                    persisted_at_ms: 100,
                    ..Default::default()
                };
                data.learned_capacity_rows.insert(
                    "claude".to_string(),
                    vec![(
                        "claude/main".to_string(),
                        Some("opus".to_string()),
                        5.0,
                        20.0,
                    )],
                );
                backend.persist(&data).unwrap();
            }
            // A JSON-only binary then overwrites state.json with a FRESHER stamp.
            let mut newer = StateData {
                persisted_at_ms: 200,
                ..Default::default()
            };
            newer.learned_capacity_rows.insert(
                "claude".to_string(),
                vec![(
                    "claude/main".to_string(),
                    Some("opus".to_string()),
                    9.0,
                    45.0,
                )],
            );
            write_to_disk(&newer, &path).unwrap();

            // Reopen sqlite: it must adopt the fresher state.json.
            let backend = SqliteBackend::open(&path).unwrap();
            assert_eq!(
                backend.load().learned_capacity_rows.get("claude").unwrap()[0].2,
                9.0,
                "sqlite must re-import the fresher JSON, not keep its stale row"
            );
        }

        #[test]
        fn multi_process_read_only_sees_committed_writes_without_lock_error() {
            let path = temp_json_path("mp");
            let _c = Cleanup(path.clone());
            // Writer (daemon) holds an RW connection for the whole test.
            let writer = SqliteBackend::open(&path).unwrap();
            let rows = vec![(
                "claude/main".to_string(),
                Some("opus".to_string()),
                5.0,
                20.0,
            )];
            writer.set_structured_capacity("claude", &rows).unwrap();

            // A SECOND process opens read-only WHILE the writer is live — this is
            // the exact case redb cannot serve (DatabaseAlreadyOpen). WAL allows
            // it, and the reader sees the committed write, not stale/empty data.
            let reader = SqliteBackend::open_read_only(&path)
                .expect("read-only open must succeed while the writer holds the db");
            assert_eq!(
                reader.structured_capacity("claude"),
                vec![(
                    "claude/main".to_string(),
                    Some("opus".to_string()),
                    5.0,
                    20.0
                )],
                "read-only process must observe the writer's committed rows"
            );

            // A subsequent committed write is visible to a fresh RO read.
            let rows2 = vec![(
                "claude/main".to_string(),
                Some("opus".to_string()),
                9.0,
                45.0,
            )];
            writer.set_structured_capacity("claude", &rows2).unwrap();
            let reader2 = SqliteBackend::open_read_only(&path).unwrap();
            assert_eq!(reader2.structured_capacity("claude")[0].2, 9.0);
        }

        // -- v0.6.12 capacity_samples retention ------------------------------

        /// Back-date every `capacity_samples` row by `shift_ms`. Retention
        /// bookkeeping only (mirrors the ledger's `debug_backdate_*` seams):
        /// rows are written through the REAL `set_structured_capacity` seam
        /// first, then aged, so the fixture is never more capable than the
        /// production writer.
        fn backdate_all_samples(backend: &SqliteBackend, shift_ms: i64) -> usize {
            let conn = backend.write.lock();
            conn.execute(
                "UPDATE capacity_samples SET ts_ms = ts_ms - ?1",
                rusqlite::params![shift_ms],
            )
            .unwrap()
        }

        /// Surviving `(account, ts_ms)` pairs, ordered, for exact-set assertions.
        fn surviving_samples(backend: &SqliteBackend) -> Vec<(String, i64)> {
            let conn = backend.write.lock();
            let mut stmt = conn
                .prepare("SELECT account, ts_ms FROM capacity_samples ORDER BY account, ts_ms")
                .unwrap();
            stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
                .map(|r| r.unwrap())
                .collect()
        }

        /// Old + new rows through the real writer: the sweep deletes exactly the
        /// aged history, keeps everything younger than the window, and ALWAYS
        /// keeps the newest row per key — the delta-compression reader's anchor —
        /// no matter how old it is.
        #[test]
        fn capacity_samples_sweep_prunes_aged_history_but_keeps_the_newest_per_key() {
            let path = temp_json_path("retention");
            let _c = Cleanup(path.clone());
            let backend = SqliteBackend::open(&path).unwrap();

            // Key A: three samples (values move, so each call appends), then aged
            // past the window. Its NEWEST row must survive as the delta anchor.
            for rpm in [10.0, 11.0, 12.0] {
                backend
                    .set_structured_capacity(
                        "claude",
                        &[(
                            "claude/aged".to_string(),
                            Some("opus".to_string()),
                            8.0,
                            rpm,
                        )],
                    )
                    .unwrap();
                // ts_ms has millisecond resolution; distinct stamps make "the
                // newest row per key" unambiguous for the exact-set assertions.
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            backdate_all_samples(&backend, CAPACITY_SAMPLES_RETENTION_MS + 60_000);
            let aged_anchor_ts = surviving_samples(&backend)
                .iter()
                .map(|(_, ts)| *ts)
                .max()
                .unwrap();

            // Key B: one FRESH sample, inside the window.
            backend
                .set_structured_capacity(
                    "claude",
                    &[(
                        "claude/fresh".to_string(),
                        Some("opus".to_string()),
                        4.0,
                        20.0,
                    )],
                )
                .unwrap();
            assert_eq!(surviving_samples(&backend).len(), 4);

            let pruned = backend.prune_capacity_samples(now_ms_pub()).unwrap();
            assert_eq!(
                pruned, 2,
                "exactly the aged key's two SUPERSEDED samples are reclaimed"
            );
            let survivors = surviving_samples(&backend);
            assert_eq!(
                survivors
                    .iter()
                    .map(|(a, _)| a.as_str())
                    .collect::<Vec<_>>(),
                vec!["claude/aged", "claude/fresh"],
                "one newest-anchor row per aged key + every fresh row"
            );
            assert_eq!(
                survivors[0].1, aged_anchor_ts,
                "the surviving aged row is the NEWEST one — the delta-compression \
                 lookup's anchor"
            );

            // Idempotent: a second sweep finds nothing.
            assert_eq!(backend.prune_capacity_samples(now_ms_pub()).unwrap(), 0);

            // The delta-compression reader still works against the kept anchor.
            // An anchor older than the 60s heartbeat window makes the next
            // persist append ONE heartbeat row (production behaviour, unchanged
            // by the sweep) ...
            backend
                .set_structured_capacity(
                    "claude",
                    &[(
                        "claude/aged".to_string(),
                        Some("opus".to_string()),
                        8.0,
                        12.0,
                    )],
                )
                .unwrap();
            assert_eq!(
                surviving_samples(&backend).len(),
                3,
                "a >60s-old anchor triggers exactly one heartbeat append"
            );
            // ... and once the anchor is FRESH, an unchanged value collapses onto
            // it — the reader's compression is intact after a sweep.
            backend
                .set_structured_capacity(
                    "claude",
                    &[(
                        "claude/aged".to_string(),
                        Some("opus".to_string()),
                        8.0,
                        12.0,
                    )],
                )
                .unwrap();
            assert_eq!(
                surviving_samples(&backend).len(),
                3,
                "an unchanged value inside the 60s window collapses onto the fresh anchor"
            );
        }

        /// Batched deletion terminates: a backlog larger than one
        /// [`CAPACITY_SAMPLES_PRUNE_BATCH`] drains fully in ONE sweep call (the
        /// loop runs multiple batches) and the sweep then reports zero.
        #[test]
        fn capacity_samples_sweep_drains_a_backlog_larger_than_one_batch() {
            let path = temp_json_path("batch");
            let _c = Cleanup(path.clone());
            let backend = SqliteBackend::open(&path).unwrap();

            // > one batch of aged rows, written through the real seam: 300
            // accounts x 8 persists with moving values = 2400 rows, all aged, plus
            // each key's newest row which must survive (300 anchors).
            let accounts: Vec<String> = (0..300).map(|i| format!("claude/a{i}")).collect();
            for step in 0..8 {
                let rows: Vec<CapacityRow> = accounts
                    .iter()
                    .map(|a| (a.clone(), Some("opus".to_string()), 8.0, step as f64))
                    .collect();
                backend.set_structured_capacity("claude", &rows).unwrap();
                // Distinct per-step stamps so each key has ONE unambiguous newest row.
                std::thread::sleep(std::time::Duration::from_millis(3));
            }
            assert_eq!(surviving_samples(&backend).len(), 2400);
            backdate_all_samples(&backend, CAPACITY_SAMPLES_RETENTION_MS + 60_000);

            let pruned = backend.prune_capacity_samples(now_ms_pub()).unwrap();
            assert_eq!(
                pruned, 2100,
                "the full aged backlog (2400 - 300 newest-per-key anchors) drains in \
                 one sweep across multiple {CAPACITY_SAMPLES_PRUNE_BATCH}-row batches"
            );
            assert_eq!(
                surviving_samples(&backend).len(),
                300,
                "exactly one anchor row per key survives"
            );
            assert_eq!(backend.prune_capacity_samples(now_ms_pub()).unwrap(), 0);
        }

        /// The state tier's TRUNCATE checkpoint gives WAL bytes back — the
        /// automatic PASSIVE commit-time checkpoints never do.
        #[test]
        fn checkpoint_truncate_shrinks_the_state_wal() {
            let path = temp_json_path("wal");
            let _c = Cleanup(path.clone());
            let backend = SqliteBackend::open(&path).unwrap();
            for step in 0..50 {
                backend
                    .set_structured_capacity(
                        "claude",
                        &[(
                            "claude/main".to_string(),
                            Some("opus".to_string()),
                            8.0,
                            step as f64,
                        )],
                    )
                    .unwrap();
            }
            let wal = SqliteBackend::sqlite_path(&path).with_extension("sqlite-wal");
            assert!(
                std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(0) > 0,
                "fixture precondition: the writes must have grown the WAL"
            );
            backend.checkpoint_truncate_wal();
            assert_eq!(
                std::fs::metadata(&wal).map(|m| m.len()).unwrap_or(u64::MAX),
                0,
                "TRUNCATE must leave a zero-length WAL when no reader pins a snapshot"
            );
        }
    }

    // -----------------------------------------------------------------------
    // BEY-7031 removal tombstones and BEY-7283 durable paid spend: the
    // durable-key guard, the compare-and-clear identity, and restarts through
    // the SQLite tier (design §4.3, §5 detector 7, §12 R1/R4)
    // -----------------------------------------------------------------------

    /// A `StateData` whose every persisted field differs from its default, so
    /// a per-key round trip that drops any field shows up. A new `StateData`
    /// field left at its default here reds the guard below by name.
    #[cfg(any(feature = "redb", feature = "sqlite"))]
    fn every_field_populated_state_data() -> StateData {
        let day = "2026-11-05".to_owned();
        let mut data = StateData {
            pinned_account: Some("a".into()),
            last_used_account: Some("a".into()),
            model_usage: serde_json::from_value(serde_json::json!([
                crate::model_usage::ModelUsage::default()
            ]))
            .expect("a one-row model usage history decodes"),
            all_time_input: 1,
            all_time_output: 2,
            all_time_cost_usd: 3.5,
            all_time_paid_usd: 4.25,
            persisted_at_ms: 5,
            schema_version: 6,
            ..StateData::default()
        };
        data.accounts.insert("a".into(), AccountState::default());
        data.sticky.insert("s".into(), StickyEntry::default());
        data.quota.insert("a".into(), QuotaWindow::default());
        data.rate_limits
            .insert("a".into(), RateLimitInfo::default());
        data.rate_limit_tombstones.insert(
            "a".into(),
            RateLimitTombstone {
                cleared_ms: 7,
                enqueue_no: 8,
            },
        );
        data.account_failures
            .insert("a".into(), AccountFailureTrack::default());
        data.codex_resources
            .insert("k".into(), CodexResourceState::default());
        data.cap_estimates
            .insert("a".into(), CapEstimate::default());
        data.pinned_by_pool.insert("kimi".into(), Some("a".into()));
        data.last_used_by_pool.insert("kimi".into(), "a".into());
        data.recent_requests.push_back(RequestLog::default());
        data.global_daily
            .insert(day.clone(), DailyBucket::default());
        data.per_account_daily.insert(
            "a".into(),
            HashMap::from([(day.clone(), DailyBucket::default())]),
        );
        data.budget_reservations.insert(
            "r".into(),
            BudgetReservation {
                strict: None,
                account: "a".into(),
                day: day.clone(),
                usd: 1.5,
                created_ms: 9,
                attempt: None,
                credit: None,
            },
        );
        data.credit_grant_spend
            .insert("anthropic-grant".into(), 1_000_000);
        data.credit_grant_metadata.insert(
            "anthropic-grant".into(),
            CreditGrantMetadata {
                grant_micros: 2_000_000,
                expires_at_epoch_secs: 1_800_000_000,
            },
        );
        data.paid_spend_daily.insert(day, 4.25);
        data.learned_admission.insert(
            "claude".into(),
            HashMap::from([("a".to_owned(), (2.0, 30.0))]),
        );
        data.learned_capacity_rows.insert(
            "claude".into(),
            vec![("a".to_owned(), Some("opus".to_owned()), 2.0, 30.0)],
        );
        data
    }

    /// Composite durable keys and the `StateData` fields each carries.
    #[cfg(any(feature = "redb", feature = "sqlite"))]
    const DURABLE_COMPOSITE_KEYS: [(&str, &[&str]); 2] = [
        (
            "all_time",
            &["all_time_input", "all_time_output", "all_time_cost_usd"],
        ),
        ("paid_spend", &["paid_spend_daily", "all_time_paid_usd"]),
    ];

    /// The field names a type's derived `Deserialize` accepts, captured from
    /// the `fields` slice serde passes to `deserialize_struct`. Taken from the
    /// struct definition through the derive, it lists every field without
    /// `serde(skip)` / `skip_deserializing` WHATEVER its serialize attributes
    /// say, unlike the keys of `serde_json::to_value(T::default())`, which
    /// omit a field under `skip_serializing_if` (an empty map, say). `None`
    /// when the type does not deserialize as a plain struct: a
    /// `serde(flatten)` field switches the derive to `deserialize_map`, and
    /// the guard reports that instead of passing.
    #[cfg(any(feature = "redb", feature = "sqlite"))]
    fn deserialized_struct_fields<T: serde::de::DeserializeOwned>(
    ) -> Option<&'static [&'static str]> {
        struct Capture<'a>(&'a mut Option<&'static [&'static str]>);
        impl<'de> serde::Deserializer<'de> for Capture<'_> {
            type Error = serde::de::value::Error;
            fn deserialize_any<V: serde::de::Visitor<'de>>(
                self,
                _visitor: V,
            ) -> std::result::Result<V::Value, Self::Error> {
                Err(serde::de::Error::custom("not a plain struct"))
            }
            fn deserialize_struct<V: serde::de::Visitor<'de>>(
                self,
                _name: &'static str,
                fields: &'static [&'static str],
                _visitor: V,
            ) -> std::result::Result<V::Value, Self::Error> {
                *self.0 = Some(fields);
                Err(serde::de::Error::custom("fields captured"))
            }
            serde::forward_to_deserialize_any! {
                bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
                bytes byte_buf option unit unit_struct newtype_struct seq tuple
                tuple_struct map enum identifier ignored_any
            }
        }
        let mut fields = None;
        let _ = T::deserialize(Capture(&mut fields));
        fields
    }

    /// The guard's binding rule: a composite key carries its declared members,
    /// any other key the field of its own name. Returns the fields no key
    /// carries and the carried names that are not fields (both sorted).
    #[cfg(any(feature = "redb", feature = "sqlite"))]
    fn durable_key_coverage(fields: &[&str], keys: &[&str]) -> (Vec<String>, Vec<String>) {
        let mut carried = std::collections::BTreeSet::new();
        for key in keys {
            match DURABLE_COMPOSITE_KEYS
                .iter()
                .find(|(composite, _)| composite == key)
            {
                Some((_, members)) => carried.extend(members.iter().copied()),
                None => {
                    carried.insert(*key);
                }
            }
        }
        let fields: std::collections::BTreeSet<&str> = fields.iter().copied().collect();
        let uncarried = fields
            .difference(&carried)
            .map(|field| (*field).to_owned())
            .collect();
        let phantom = carried
            .difference(&fields)
            .map(|field| (*field).to_owned())
            .collect();
        (uncarried, phantom)
    }

    /// BEY-7031 §4.3 (N2) and BEY-7283 (§12 R4): the SQLite and redb tiers
    /// rebuild `StateData` from `DURABLE_KEYS` alone, so every field the
    /// derived `Deserialize` accepts (every field without `serde(skip)`) must
    /// be carried by a durable key, composite keys declared by name, and the
    /// per-key codec must round-trip it. The field list comes from the
    /// struct definition via [`deserialized_struct_fields`], not from the
    /// serialized default, so a `skip_serializing_if` field cannot hide from
    /// it and a `flatten` field reds it (sabotage legs in
    /// `the_durable_key_guard_sees_fields_serialization_hides`). Red while
    /// `paid_spend_daily` and `all_time_paid_usd` had no key.
    #[cfg(any(feature = "redb", feature = "sqlite"))]
    #[test]
    fn every_persisted_state_field_is_carried_by_a_durable_key() {
        let fields = deserialized_struct_fields::<StateData>().expect(
            "StateData must deserialize as a plain struct: a `serde(flatten)` field would hide \
             its members from this guard",
        );
        let persisted: std::collections::BTreeSet<String> =
            fields.iter().map(|field| (*field).to_owned()).collect();
        assert!(
            persisted.len() >= DURABLE_KEYS.len(),
            "the field capture is implausibly small: {persisted:?}"
        );
        for (composite, _) in DURABLE_COMPOSITE_KEYS {
            assert!(
                DURABLE_KEYS.contains(&composite),
                "composite key `{composite}` is declared but missing from DURABLE_KEYS"
            );
        }
        let (uncarried, phantom) = durable_key_coverage(fields, &DURABLE_KEYS);
        assert!(
            uncarried.is_empty(),
            "StateData fields serde persists but no DURABLE_KEYS entry carries \
             (reset on every SQLite/redb restart): {uncarried:?}"
        );
        assert!(
            phantom.is_empty(),
            "DURABLE_KEYS names fields StateData does not persist: {phantom:?}"
        );
        let defaults = serde_json::to_value(StateData::default()).expect("state serializes");

        // The codec, not just the list: every key is emitted, and decoding the
        // emitted keys restores every persisted field of a fully populated
        // state (non-vacuous: each field differs from its default).
        let populated = every_field_populated_state_data();
        let populated_json = serde_json::to_value(&populated).expect("state serializes");
        for field in &persisted {
            assert_ne!(
                populated_json[field.as_str()],
                defaults[field.as_str()],
                "the guard fixture leaves `{field}` at its default; populate it"
            );
        }
        let encoded = encode_durable(&populated).expect("durable keys encode");
        let emitted: std::collections::BTreeSet<&str> =
            encoded.iter().map(|(key, _)| *key).collect();
        assert_eq!(
            emitted,
            DURABLE_KEYS
                .into_iter()
                .collect::<std::collections::BTreeSet<&str>>(),
            "encode_durable must emit exactly DURABLE_KEYS"
        );
        let mut restored = StateData::default();
        for (key, bytes) in &encoded {
            assert_eq!(
                apply_durable(&mut restored, key, bytes),
                None,
                "this binary's own `{key}` row must decode, never be held"
            );
        }
        let restored_json = serde_json::to_value(&restored).expect("state serializes");
        for field in &persisted {
            assert_eq!(
                restored_json[field.as_str()],
                populated_json[field.as_str()],
                "the durable key codec dropped `{field}`"
            );
        }
    }

    /// Sabotage legs for the guard above, measured on every run (review m5 and
    /// m6 of PR #839).
    ///
    /// 1. A field under `skip_serializing_if` is absent from the serialized
    ///    default, so the former enumeration (`to_value(StateData::default())`
    ///    keys) could not see it, while the deserialize capture lists it.
    ///    Sabotage reasoning: add `#[serde(default, skip_serializing_if =
    ///    "HashMap::is_empty")] foo: HashMap<..>` to `StateData` with no
    ///    durable key; the capture lists `foo`, `durable_key_coverage` reports
    ///    it uncarried, and the guard reds by name, where the old guard passed.
    /// 2. A `serde(flatten)` struct yields no capture, which the guard turns
    ///    into a named failure rather than an empty (vacuous) field set.
    /// 3. The uncarried assertion itself: `DURABLE_KEYS` without
    ///    `rate_limit_tombstones` leaves exactly that field uncarried.
    #[cfg(any(feature = "redb", feature = "sqlite"))]
    #[test]
    fn the_durable_key_guard_sees_fields_serialization_hides() {
        #[allow(dead_code)]
        #[derive(Default, Serialize, Deserialize)]
        struct HiddenWhenEmpty {
            #[serde(default)]
            shown: u8,
            #[serde(default, skip_serializing_if = "Vec::is_empty")]
            hidden: Vec<u8>,
            #[serde(skip)]
            ephemeral: u8,
        }
        let serialized =
            serde_json::to_value(HiddenWhenEmpty::default()).expect("fixture serializes");
        assert!(
            serialized.get("hidden").is_none(),
            "precondition: serialization hides the empty field from a to_value enumeration"
        );
        assert_eq!(
            deserialized_struct_fields::<HiddenWhenEmpty>(),
            Some(&["shown", "hidden"][..]),
            "the capture lists the hidden field and omits only the serde(skip) one"
        );

        #[allow(dead_code)]
        #[derive(Deserialize)]
        struct Flattened {
            #[serde(flatten)]
            rest: HashMap<String, u8>,
        }
        assert_eq!(
            deserialized_struct_fields::<Flattened>(),
            None,
            "a flatten struct yields no capture, so the guard's expect reds"
        );

        let fields =
            deserialized_struct_fields::<StateData>().expect("StateData is a plain struct");
        let sabotaged: Vec<&str> = DURABLE_KEYS
            .into_iter()
            .filter(|key| *key != "rate_limit_tombstones")
            .collect();
        assert_eq!(
            durable_key_coverage(fields, &sabotaged),
            (vec!["rate_limit_tombstones".to_owned()], Vec::new()),
            "dropping a key from DURABLE_KEYS leaves exactly its field uncarried"
        );
        assert_eq!(
            durable_key_coverage(fields, &DURABLE_KEYS),
            (Vec::new(), Vec::new()),
            "the unsabotaged key list carries every field"
        );
    }

    /// API unit test of the compare-and-clear identity (design §12 R1) on
    /// `tombstone_clear_if`, a seam with no production caller yet (an
    /// `E-handoff` row in `scripts/eligibility-liveness-gate.sh`). It is NOT
    /// the R1 detector: that is the mailbox lane's
    /// `a_second_clear_refused_by_a_full_queue_keeps_its_tombstone`. The
    /// production inline commit is covered by
    /// `removal_tombstones::an_inline_removal_that_commits_keeps_a_later_tombstone_standing`.
    #[test]
    fn tombstone_clear_if_keeps_a_later_tombstone_standing() {
        let store = StateStore::new_empty();
        let first = StateStore::write_tombstone_locked(&mut store.inner.lock(), "kimi/main", 1_000);
        let second =
            StateStore::write_tombstone_locked(&mut store.inner.lock(), "kimi/main", 2_000);
        assert!(
            second > first,
            "enqueue numbers increase within one process"
        );
        assert!(
            !store.tombstone_clear_if("kimi/main", first),
            "removal #1 committing must not clear tombstone #2"
        );
        assert_eq!(
            store.rate_limit_tombstones().get("kimi/main"),
            Some(&RateLimitTombstone {
                cleared_ms: 2_000,
                enqueue_no: second,
            }),
            "tombstone #2 still stands"
        );
        assert!(store.tombstone_clear_if("kimi/main", second));
        assert!(store.rate_limit_tombstones().is_empty());
        assert!(
            !store.tombstone_clear_if("kimi/main", u64::MAX),
            "nothing is left to clear"
        );
    }

    #[cfg(feature = "sqlite")]
    mod removal_tombstones {
        use super::*;
        use crate::state_engine::host::HostError;

        const ACCOUNT: &str = "tombstone-acct-k";

        fn wall_now_ms() -> u64 {
            wall_millis_at(SystemTime::now()).expect("valid wall clock")
        }

        fn attach(store: &mut StateStore, dir: &Path, incarnation: &str) -> EngineAttachReport {
            store
                .attach_state_engine(
                    dir,
                    HashMap::new(),
                    incarnation.to_owned(),
                    "tombstone-proof".to_owned(),
                    wall_now_ms(),
                    0,
                )
                .expect("engine attaches")
        }

        fn both_windows(now_secs: u64) -> RateLimitInfo {
            RateLimitInfo {
                utilization_5h: Some(0.25),
                reset_5h: Some(now_secs + 3_600),
                status_5h: Some("allowed".into()),
                utilization_7d: Some(0.60),
                reset_7d: Some(now_secs + 86_400),
                status_7d: Some("allowed".into()),
                ..RateLimitInfo::default()
            }
        }

        fn five_hour_only(now_secs: u64) -> RateLimitInfo {
            RateLimitInfo {
                utilization_5h: Some(0.40),
                reset_5h: Some(now_secs + 3_600),
                status_5h: Some("allowed".into()),
                ..RateLimitInfo::default()
            }
        }

        fn reports_seven_day(record: &RateLimitInfo) -> bool {
            record.utilization_7d.is_some()
                || record.reset_7d.is_some()
                || record.status_7d.is_some()
        }

        /// Restart through `StateStore::load` on the SQLite tier with the
        /// write-through `state.json` removed first, so only the kv mirror can
        /// supply the reload: a field no durable key carries cannot come back
        /// from JSON.
        fn reload_from_the_sqlite_kv(path: &Path) -> StateStore {
            std::fs::remove_file(path).expect("the sqlite tier wrote state.json through");
            let store = StateStore::load(path);
            assert!(
                matches!(*store.durable, Durable::Sqlite(_)),
                "the restart must run on the SQLite tier"
            );
            store
        }

        #[test]
        fn a_sqlite_restart_keeps_tombstones_and_settled_paid_spend() {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("state.json");
            let (enqueue_no, before) = {
                let store = StateStore::load(&path);
                assert!(matches!(*store.durable, Durable::Sqlite(_)));
                let enqueue_no = StateStore::write_tombstone_locked(
                    &mut store.inner.lock(),
                    "kimi/main",
                    1_762_300_000_123,
                );
                let hold = store
                    .reserve_budget("api", 1.25, 10.0)
                    .expect("the hold fits the budget");
                store
                    .complete_budget_reservation(&hold, None)
                    .expect("the hold settles");
                let before = store.savings_snapshot();
                assert!((before.all_time_paid_usd - 1.25).abs() < 1e-9);
                assert!((before.today_paid_usd - 1.25).abs() < 1e-9);
                store.flush_sync();
                (enqueue_no, before)
            };
            let restarted = reload_from_the_sqlite_kv(&path);
            assert_eq!(
                restarted.rate_limit_tombstones().get("kimi/main"),
                Some(&RateLimitTombstone {
                    cleared_ms: 1_762_300_000_123,
                    enqueue_no,
                }),
                "the tombstone survived the SQLite-tier restart"
            );
            let after = restarted.savings_snapshot();
            for (figure, was, is) in [
                (
                    "all_time_paid_usd",
                    before.all_time_paid_usd,
                    after.all_time_paid_usd,
                ),
                (
                    "today_paid_usd",
                    before.today_paid_usd,
                    after.today_paid_usd,
                ),
                ("week_paid_usd", before.week_paid_usd, after.week_paid_usd),
                (
                    "all_time_net_usd",
                    before.all_time_net_usd,
                    after.all_time_net_usd,
                ),
            ] {
                assert!(
                    (was - is).abs() < 1e-9,
                    "BEY-7283: {figure} changed across the SQLite-tier restart: {was} -> {is}"
                );
            }
        }

        #[derive(Clone, Copy, Debug)]
        enum DurableRemovalFailure {
            /// Detector 7(c): the engine is fault-latched BEFORE the clear, so
            /// `clear_rate_limits` sees `engine_if_active() == None`.
            LatchedBeforeTheClear,
            /// Inline-mode detector 7(b): the clear's own `ingest_removal`
            /// fails (the engine connection is made read-only), latching the
            /// fault with the removal never committed.
            RemovalIngestFails,
        }

        /// Clear K with the durable removal not committed, re-observe K with
        /// the 5h slot only, restart through `StateStore::load` on the SQLite
        /// tier, and attach: the pre-clear 7d slot must not come back into the
        /// twin or the projection (design §5 detector 7).
        fn assert_a_cleared_slot_never_returns(failure: DurableRemovalFailure) {
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("state.json");
            let now_secs = wall_now_ms() / 1_000;
            {
                let mut store = StateStore::load(&path);
                attach(&mut store, dir.path(), "tombstone-inc-1");
                store.update_rate_limits(ACCOUNT, both_windows(now_secs));
                assert!(
                    reports_seven_day(&store.inner.lock().engine_rate_limits[ACCOUNT]),
                    "fixture precondition: the engine committed the pre-clear 7d slot"
                );
                let engine = store.engine_host().expect("engine attached");
                match failure {
                    DurableRemovalFailure::LatchedBeforeTheClear => engine.latch_fault(
                        "tombstone proof",
                        &HostError::Corrupt("detector 7(c): latched before the clear"),
                    ),
                    DurableRemovalFailure::RemovalIngestFails => engine
                        .with_store_unlatched(|engine_store| {
                            engine_store
                                .connection()
                                .execute_batch("PRAGMA query_only = ON")
                        })
                        .expect("the engine connection turns read-only"),
                }
                assert!(
                    store.clear_rate_limits(ACCOUNT),
                    "the observed record existed"
                );
                assert!(
                    engine.faulted(),
                    "{failure:?}: the durable removal did not commit"
                );
                assert!(
                    store.rate_limit_tombstones().contains_key(ACCOUNT),
                    "{failure:?}: a removal that did not commit durably must leave a tombstone"
                );
                store.update_rate_limits(ACCOUNT, five_hour_only(now_secs));
                assert!(!reports_seven_day(&store.rate_limit_snapshot()[ACCOUNT]));
                store.flush_sync();
            }

            let mut restarted = reload_from_the_sqlite_kv(&path);
            assert!(
                restarted.rate_limit_tombstones().contains_key(ACCOUNT),
                "{failure:?}: the tombstone survived the SQLite-tier restart"
            );
            let report = attach(&mut restarted, dir.path(), "tombstone-inc-2");
            assert_eq!(report.tombstones_replayed, 1, "{failure:?}: {report:?}");
            let twin = restarted.rate_limit_snapshot()[ACCOUNT].clone();
            assert!(
                !reports_seven_day(&twin),
                "{failure:?}: the pre-clear 7d slot came back into the twin: {twin:?}"
            );
            assert_eq!(
                twin.utilization_5h,
                Some(0.40),
                "the post-clear 5h fact stays"
            );
            let projection = restarted
                .inner
                .lock()
                .engine_rate_limits
                .get(ACCOUNT)
                .cloned()
                .expect("the account is projected");
            assert!(
                !reports_seven_day(&projection),
                "{failure:?}: the pre-clear 7d slot came back into the projection: {projection:?}"
            );
            assert!(
                restarted.rate_limit_tombstones().is_empty(),
                "{failure:?}: the committed attach consumed the tombstone"
            );
            restarted.flush_sync();
            drop(restarted);

            // The replayed removal is durable: with no tombstone left, a
            // further restart still finds no 7d slot.
            let mut again = StateStore::load(&path);
            let report = attach(&mut again, dir.path(), "tombstone-inc-3");
            assert_eq!(report.tombstones_replayed, 0, "{failure:?}: {report:?}");
            assert!(
                !reports_seven_day(&again.rate_limit_snapshot()[ACCOUNT]),
                "{failure:?}: the 7d slot came back after the tombstone cleared"
            );
        }

        #[test]
        fn a_clear_on_the_fault_latched_path_survives_a_sqlite_restart() {
            assert_a_cleared_slot_never_returns(DurableRemovalFailure::LatchedBeforeTheClear);
        }

        #[test]
        fn a_removal_whose_ingest_failed_survives_a_sqlite_restart() {
            assert_a_cleared_slot_never_returns(DurableRemovalFailure::RemovalIngestFails);
        }

        #[test]
        fn an_inline_removal_that_commits_leaves_no_tombstone_standing() {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut store = StateStore::new_empty();
            attach(&mut store, dir.path(), "tombstone-inc-ok");
            store.update_rate_limits(ACCOUNT, both_windows(wall_now_ms() / 1_000));
            // A tombstone standing from an earlier unconfirmed clear of K.
            StateStore::write_tombstone_locked(&mut store.inner.lock(), ACCOUNT, 1);
            assert!(store.clear_rate_limits(ACCOUNT));
            assert!(
                !store.engine_host().expect("engine attached").faulted(),
                "the removal committed inline"
            );
            assert!(
                store.rate_limit_tombstones().is_empty(),
                "a committed durable removal leaves no tombstone standing"
            );
            assert!(
                !store.inner.lock().engine_rate_limits.contains_key(ACCOUNT),
                "the key is masked in the projection"
            );
        }

        /// Design §4.3 / §12 R1 on the production inline path: the committed
        /// removal retires a tombstone by compare-and-clear against the
        /// enqueue number it took BEFORE its ingest, never unconditionally.
        /// The race this stands for: clear A takes the engine and its number,
        /// the engine latches, clear B of the same key takes the fault path
        /// and writes tombstone #n (n > A's number), then A commits. Here #n
        /// is seeded as `u64::MAX`, a number no in-process removal can reach,
        /// so A's commit must leave it standing. Red under the former
        /// `rate_limit_tombstones.remove(name)` in `finish`.
        #[test]
        fn an_inline_removal_that_commits_keeps_a_later_tombstone_standing() {
            let dir = tempfile::tempdir().expect("tempdir");
            let mut store = StateStore::new_empty();
            attach(&mut store, dir.path(), "tombstone-inc-race");
            store.update_rate_limits(ACCOUNT, both_windows(wall_now_ms() / 1_000));
            let later = RateLimitTombstone {
                cleared_ms: wall_now_ms(),
                enqueue_no: u64::MAX,
            };
            store
                .inner
                .lock()
                .rate_limit_tombstones
                .insert(ACCOUNT.to_owned(), later);
            assert!(store.clear_rate_limits(ACCOUNT));
            assert!(
                !store.engine_host().expect("engine attached").faulted(),
                "the removal committed inline"
            );
            assert_eq!(
                store.rate_limit_tombstones().get(ACCOUNT),
                Some(&later),
                "a tombstone numbered after the committed removal keeps standing"
            );
        }
    }

    /// BEY-7283 on the SQLite tier: a `paid_spend` row this binary cannot read
    /// is held, never overwritten (review m3), and the upgrade start seeds
    /// the missing row from the write-through `state.json` only when it is
    /// provably the last committed state (review m4).
    #[cfg(feature = "sqlite")]
    mod durable_paid_spend {
        use super::*;

        fn kv_row(path: &Path, key: &str) -> Option<Vec<u8>> {
            let conn = Connection::open(SqliteBackend::sqlite_path(path)).expect("kv opens");
            conn.query_row("SELECT value FROM kv WHERE key=?1", [key], |row| row.get(0))
                .optional()
                .expect("kv reads")
        }

        fn set_kv_row(path: &Path, key: &str, value: Option<&[u8]>) {
            let conn = Connection::open(SqliteBackend::sqlite_path(path)).expect("kv opens");
            match value {
                Some(value) => conn.execute(
                    "INSERT INTO kv(key, value) VALUES(?1, ?2)
                     ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    rusqlite::params![key, value],
                ),
                None => conn.execute("DELETE FROM kv WHERE key=?1", [key]),
            }
            .expect("kv writes");
        }

        fn kv_persisted_at_ms(path: &Path) -> u64 {
            serde_json::from_slice(&kv_row(path, "persisted_at_ms").expect("stamp row"))
                .expect("stamp decodes")
        }

        fn json_state(path: &Path) -> serde_json::Value {
            serde_json::from_slice(&std::fs::read(path).expect("state.json reads"))
                .expect("state.json decodes")
        }

        /// Settle `usd` of paid overflow spend: reserve, then settle the hold
        /// in full (no usage evidence books the exact hold).
        fn settle_paid(store: &StateStore, usd: f64) {
            let hold = store
                .reserve_budget("api", usd, 100.0)
                .expect("the hold fits the budget");
            store
                .complete_budget_reservation(&hold, None)
                .expect("the hold settles");
        }

        fn paid_figures(store: &StateStore) -> (HashMap<String, f64>, f64) {
            let data = store.inner.lock();
            (data.paid_spend_daily.clone(), data.all_time_paid_usd)
        }

        fn load_sqlite(path: &Path) -> StateStore {
            let store = StateStore::load(path);
            assert!(
                matches!(*store.durable, Durable::Sqlite(_)),
                "the fixture must run on the SQLite tier"
            );
            store
        }

        #[test]
        fn credit_rows_survive_restart_and_preserve_an_unreadable_grant() {
            let grant = CreditGrantSpec {
                grant_id: "monthly",
                grant_micros: 2_000_000,
                expires_at_epoch_secs: 4_102_444_800,
            };
            for key in ["credit_grant_spend", "credit_grant_metadata"] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("state.json");
                let store = load_sqlite(&path);
                let hold = store
                    .reserve_budget_with_credit("claude/api", 0.5, 10.0, grant)
                    .unwrap();
                store.complete_budget_reservation(&hold, None).unwrap();
                store.flush_sync_checked().unwrap();
                drop(store);

                let store = load_sqlite(&path);
                let status = store.credit_envelope_snapshot(
                    grant.grant_id,
                    grant.grant_micros,
                    grant.expires_at_epoch_secs,
                );
                assert_eq!(
                    (status.settled_micros, status.remaining_micros),
                    (500_000, 1_500_000)
                );
                drop(store);
                let unknown_row = br#"["future-format"]"#;
                set_kv_row(&path, key, Some(unknown_row));
                let store = load_sqlite(&path);
                assert_eq!(
                    store.durable.held_keys(),
                    vec![(key, DurableHold::Undecodable)]
                );
                assert!(store
                    .reserve_budget_with_credit("claude/api", 0.5, 10.0, grant)
                    .is_none());
                store.set_last_used("unrelated");
                store.flush_sync_checked().unwrap();
                assert_eq!(kv_row(&path, key).as_deref(), Some(unknown_row.as_slice()));
                assert_eq!(json_state(&path)[key], serde_json::json!(["future-format"]));
            }
        }

        #[test]
        fn credit_rows_remain_unreadable_when_imported_from_json() {
            for key in ["credit_grant_spend", "credit_grant_metadata"] {
                let dir = tempfile::tempdir().unwrap();
                let path = dir.path().join("state.json");
                let mut original = serde_json::json!({"last_used_account": "previous"});
                original[key] = serde_json::json!(["future-format"]);
                std::fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
                let store = load_sqlite(&path);
                assert_eq!(
                    store.durable.held_keys(),
                    vec![(key, DurableHold::Undecodable)]
                );
                assert_eq!(
                    store.inner.lock().last_used_account.as_deref(),
                    Some("previous")
                );
                store.set_last_used("subsequent");
                store.flush_sync_checked().unwrap();
                drop(store);
                let persisted = json_state(&path);
                assert_eq!(persisted["last_used_account"], "subsequent");
                assert_eq!(persisted[key], original[key]);
                let mut newer = persisted;
                newer["persisted_at_ms"] = serde_json::json!(kv_persisted_at_ms(&path) + 1);
                newer[key] = serde_json::json!({});
                std::fs::write(&path, serde_json::to_vec(&newer).unwrap()).unwrap();
                assert_eq!(
                    load_sqlite(&path).durable.held_keys(),
                    vec![(key, DurableHold::Undecodable)]
                );
                assert_eq!(json_state(&path)[key], original[key]);
            }
        }

        /// A kv mirror holding paid spend settled through this binary, plus
        /// its write-through `state.json`; returns the settled figures.
        fn settled_fixture(path: &Path, usd: f64) -> (HashMap<String, f64>, f64) {
            let store = load_sqlite(path);
            settle_paid(&store, usd);
            store.flush_sync();
            let figures = paid_figures(&store);
            assert!((figures.1 - usd).abs() < 1e-9, "fixture settled {usd}");
            figures
        }

        #[test]
        fn a_paid_spend_row_this_binary_cannot_read_is_held_and_never_rewritten() {
            let later_shape = serde_json::to_vec(&serde_json::json!([
                2,
                {"2026-11-05": 9.5},
                9.5,
                {"refunds": 1}
            ]))
            .expect("row encodes");
            let garbage = b"not a paid_spend row".to_vec();
            for (case, foreign, hold) in [
                (
                    "a later shape version",
                    later_shape,
                    DurableHold::UnknownShape { version: 2 },
                ),
                ("undecodable bytes", garbage, DurableHold::Undecodable),
            ] {
                let dir = tempfile::tempdir().expect("tempdir");
                let path = dir.path().join("state.json");
                settled_fixture(&path, 1.25);
                set_kv_row(&path, "paid_spend", Some(foreign.as_slice()));

                let store = load_sqlite(&path);
                assert_eq!(
                    store.durable.held_keys(),
                    vec![("paid_spend", hold)],
                    "{case}: the load holds the row with a typed reason"
                );
                assert_eq!(
                    paid_figures(&store),
                    (HashMap::new(), 0.0),
                    "{case}: the row is not misread; the fields start from the default"
                );
                settle_paid(&store, 0.5);
                store.inner.lock().pinned_account = Some("held-probe".into());
                store.flush_sync();
                assert_eq!(
                    kv_row(&path, "pinned_account"),
                    Some(serde_json::to_vec(&Some("held-probe")).expect("encodes")),
                    "{case}: the flush committed the other changed keys (non-vacuous)"
                );
                assert_eq!(
                    kv_row(&path, "paid_spend"),
                    Some(foreign.clone()),
                    "{case}: the held row is byte-for-byte untouched by the persist"
                );
                drop(store);

                let again = load_sqlite(&path);
                assert_eq!(
                    again.durable.held_keys(),
                    vec![("paid_spend", hold)],
                    "{case}: still held after another restart"
                );
            }
        }

        #[test]
        fn the_upgrade_start_seeds_paid_spend_from_the_write_through_state_json() {
            // The pre-BEY-7283 layout: a kv mirror with no `paid_spend` row
            // and a write-through state.json carrying the last process's paid
            // figures under the same `persisted_at_ms` stamp.
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("state.json");
            let settled = settled_fixture(&path, 1.25);
            set_kv_row(&path, "paid_spend", None);
            assert_eq!(kv_row(&path, "paid_spend"), None);
            assert_eq!(
                json_state(&path)["persisted_at_ms"].as_u64(),
                Some(kv_persisted_at_ms(&path)),
                "precondition: one persist stamped the kv mirror and state.json alike"
            );
            let json_paid = json_state(&path)["all_time_paid_usd"]
                .as_f64()
                .expect("state.json carries the paid figure");
            assert!(
                (json_paid - 1.25).abs() < 1e-9,
                "state.json paid: {json_paid}"
            );

            let store = load_sqlite(&path);
            assert_eq!(
                paid_figures(&store),
                settled,
                "the upgrade start recovers the paid figures instead of zeroing them"
            );
            assert!(store.durable.held_keys().is_empty());
            drop(store);
            assert!(
                kv_row(&path, "paid_spend").is_some(),
                "the seed wrote the kv row"
            );
            std::fs::remove_file(&path).expect("state.json removed");
            let from_kv_alone = load_sqlite(&path);
            assert_eq!(
                paid_figures(&from_kv_alone),
                settled,
                "the seeded row alone restores the figures"
            );
        }

        #[test]
        fn the_upgrade_seed_needs_equal_stamps_and_an_absent_row() {
            // state.json older than the kv mirror: it may not be the last
            // committed state, so nothing is seeded.
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("state.json");
            settled_fixture(&path, 1.25);
            set_kv_row(&path, "paid_spend", None);
            let mut json = json_state(&path);
            json["persisted_at_ms"] = serde_json::json!(kv_persisted_at_ms(&path) - 1);
            std::fs::write(&path, serde_json::to_vec(&json).expect("encodes")).expect("writes");
            let store = load_sqlite(&path);
            assert_eq!(
                paid_figures(&store),
                (HashMap::new(), 0.0),
                "an older state.json seeds nothing"
            );
            drop(store);
            assert_eq!(kv_row(&path, "paid_spend"), None, "and writes no row");

            // An existing row is never replaced (seed-if-absent), whatever
            // state.json says under an equal stamp.
            let dir = tempfile::tempdir().expect("tempdir");
            let path = dir.path().join("state.json");
            settled_fixture(&path, 1.25);
            let kept = (HashMap::from([("2026-11-04".to_owned(), 7.0)]), 7.0);
            let row = serde_json::to_vec(&(PAID_SPEND_SHAPE, &kept.0, kept.1)).expect("encodes");
            set_kv_row(&path, "paid_spend", Some(row.as_slice()));
            let store = load_sqlite(&path);
            assert_eq!(
                paid_figures(&store),
                kept,
                "the kv row wins over state.json"
            );
            drop(store);
            assert_eq!(kv_row(&path, "paid_spend"), Some(row));
        }
    }
}

/// This home's claim rows as the run budget gate reads them (VIBE-3660a).
#[derive(Clone)]
pub struct StateClaimRows(pub StateStore);

impl std::fmt::Debug for StateClaimRows {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("StateClaimRows")
    }
}

impl crate::native_inference::run_budget::ClaimRows for StateClaimRows {
    fn unsettled_served(
        &self,
        scope: &str,
        commission_id: &str,
    ) -> std::result::Result<Vec<String>, String> {
        self.0
            .unsettled_served(scope, commission_id)
            .map_err(|error| error.to_string())
    }

    fn unsettled_served_under(
        &self,
        scope: &str,
        commission_prefix: &str,
        limit: u32,
    ) -> std::result::Result<Vec<(String, String)>, String> {
        self.0
            .unsettled_served_under(scope, commission_prefix, limit)
            .map_err(|error| error.to_string())
    }
}
