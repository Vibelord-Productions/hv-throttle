//! Typed local-refusal vocabulary and its bounded per-pool counters
//! (0.3.1-B).
//!
//! One defining module for the reasons Throttle refuses a client locally: the
//! DEF-565 `Local429Reason` vocabulary and its process-global counters moved
//! here verbatim from `proxy.rs` so the vocabulary, the counters, and the
//! refusal-site registration gate share a single home that future emitters
//! (for example the operator-gated team gateway) can import without reaching
//! into `proxy.rs`. The blessed constructors (`honest_429`,
//! `honest_access_blocked`, `exhaustion_retry_after`) stay in `proxy.rs` —
//! they touch `AppState` and pressure; only the vocabulary and counters live
//! here. Wire bytes (`/status`, `/metrics`, 429 bodies, `Retry-After`) are
//! unchanged by construction: every call site imports the same names.
//!
//! The registration gate in this module's test block is the 0.3.1-B
//! detector: every client-facing refusal construction site in `src/` and
//! `crates/*/src/` must be registered here, so a new anonymous refusal arm
//! goes red in the PR unit tier. The audit that seeded the registry is
//! `docs/v1/assessments/refusal-taxonomy-audit-8aeee76b.md`.

use parking_lot::Mutex as ParkingMutex;
use std::collections::HashMap;
use std::sync::OnceLock;

/// Why Throttle minted a local 429 (DEF-565 H3 — typed refusal provenance).
/// The wire body stays byte-identical; the reason feeds the warn line, the
/// bounded per-pool counters on `/status` and `/metrics`, and the honesty
/// tripwire. `AdmissionSaturatedSweepEmpty` is the one H1 permits only after
/// the last-resort sweep proved no eligible account held headroom.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Local429Reason {
    ProviderExhausted,
    AllCooling,
    AdmissionSaturatedSweepEmpty,
    AttemptBudget,
    QueueOverload,
    OverflowBusy,
    StrictBindingBusy,
    ModelEntitlement,
    StrictBindingBenched,
    OverflowUnpriced,
    OverflowOverBudget,
    /// Classifier fast-fail (DEF-584 conversion): the deliberate
    /// no-Retry-After refusal minted when no account can serve a safety
    /// classifier call right now — the client's own retry budget governs.
    ClassifierFastFail,
    /// Per-IP token-bucket limiter (DEF-585 conversion): client-policy rate
    /// limiting (`rate_limit_rpm`), not provider evidence.
    ClientRateLimit,
    /// Lanes 2.0 INT-05 (plan lane D4): a Lanes binding's own wait — an
    /// included-only run with no permitted included route left, or a paused
    /// run or project — rendered as the binding authority's `capacity_wait`
    /// §8 document; and (INT-06, plan lane D5) a run held by its project's
    /// committed paid ceiling, rendered as `budget_exhausted`. Run policy, not
    /// provider evidence.
    LanesBindingWait,
    /// VIBE-3285: the native route answers at once when an account's own
    /// pacing has no room for the call (its admission slot or rate token, or
    /// its rolling request window), instead of holding the request in
    /// silence. A local wait with the time to send the call again: not
    /// provider evidence, and not pool exhaustion.
    NativePacing,
}

impl Local429Reason {
    pub(crate) const ALL: [Local429Reason; 15] = [
        Local429Reason::ProviderExhausted,
        Local429Reason::AllCooling,
        Local429Reason::AdmissionSaturatedSweepEmpty,
        Local429Reason::AttemptBudget,
        Local429Reason::QueueOverload,
        Local429Reason::OverflowBusy,
        Local429Reason::StrictBindingBusy,
        Local429Reason::ModelEntitlement,
        Local429Reason::StrictBindingBenched,
        Local429Reason::OverflowUnpriced,
        Local429Reason::OverflowOverBudget,
        Local429Reason::ClassifierFastFail,
        Local429Reason::ClientRateLimit,
        Local429Reason::LanesBindingWait,
        Local429Reason::NativePacing,
    ];

    /// Width of every per-pool counter array. Growing the vocabulary grows
    /// each surface by exactly one array slot; the doctor-parity gate below
    /// forces `pool_honesty_findings` to move in the same commit.
    pub(crate) const COUNT: usize = Self::ALL.len();

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Local429Reason::ProviderExhausted => "provider_exhausted",
            Local429Reason::AllCooling => "all_cooling",
            Local429Reason::AdmissionSaturatedSweepEmpty => "admission_saturated_sweep_empty",
            Local429Reason::AttemptBudget => "attempt_budget",
            Local429Reason::QueueOverload => "queue_overload",
            Local429Reason::OverflowBusy => "overflow_busy",
            Local429Reason::StrictBindingBusy => "strict_binding_busy",
            Local429Reason::ModelEntitlement => "model_entitlement",
            Local429Reason::StrictBindingBenched => "strict_binding_benched",
            Local429Reason::OverflowUnpriced => "overflow_unpriced",
            Local429Reason::OverflowOverBudget => "overflow_over_budget",
            Local429Reason::ClassifierFastFail => "classifier_fast_fail",
            Local429Reason::ClientRateLimit => "client_rate_limit",
            Local429Reason::LanesBindingWait => "lanes_binding_wait",
            Local429Reason::NativePacing => "native_pacing",
        }
    }

    pub(crate) fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|r| *r == self)
            .unwrap_or_default()
    }
}

/// What a Codex-route local refusal tells the client (BEY-7181, WP-3 step 3).
///
/// The pinned Codex 0.166.0 client maps an HTTP 429 by `error.type`:
/// `usage_limit_reached` is terminal (with `resets_at`); every other 429 is
/// retried only while `Retry-After` is present, and `x-should-retry` is
/// ignored. The kind therefore lives in the body type/code and in whether a
/// `Retry-After` is sent. The typed [`Local429Reason`] provenance is unchanged.
/// [`CodexRefusalKind::ModelNotFound`] is the one kind that is not a 429: a
/// model outcome is kept apart from capacity (WP-3 step 1, DEF-627).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodexRefusalKind {
    /// Fresh evidence that every eligible subscription is window-exhausted.
    UsageLimitReached,
    /// A bounded wait: a known recovery horizon (sent uncapped), or a local
    /// saturation covered by the flat local backoff.
    CapacityWait,
    /// The proxy's own attempt/wait budget for this request is spent and no
    /// recovery horizon is known: terminal, no `Retry-After`.
    LocalDeadline,
    /// Nothing can serve and no recovery horizon is known.
    CapacityUnknown,
    /// The paid overflow lane refused by its own price or budget policy.
    PaidLanePolicy,
    /// Every in-scope Codex account refused the requested model upstream and
    /// its lane for that model is benched: HTTP 404 `model_not_found`, which
    /// the pinned client maps to its terminal `ModelNotFound` (it accepts
    /// 400/403/404), with no `Retry-After`. A model-lane-dry pool is not a
    /// capacity-dry pool, so it never invites an identical retry.
    ModelNotFound,
}

impl CodexRefusalKind {
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::UsageLimitReached => "usage_limit_reached",
            Self::CapacityWait => "capacity_wait",
            Self::LocalDeadline => "local_deadline_exceeded",
            Self::CapacityUnknown => "capacity_unknown",
            Self::PaidLanePolicy => "paid_lane_policy",
            Self::ModelNotFound => "model_not_found",
        }
    }

    fn message(self) -> &'static str {
        match self {
            Self::UsageLimitReached => {
                "every eligible Codex subscription is window-exhausted on fresh provider evidence; capacity returns at resets_at"
            }
            Self::CapacityWait => {
                "no eligible Codex account can serve this request now; retry after the Retry-After delay"
            }
            Self::LocalDeadline => {
                "the proxy's attempt and wait budget for this request is spent and no recovery time is known"
            }
            Self::CapacityUnknown => {
                "no Codex account can serve this request now and no recovery time is known"
            }
            Self::PaidLanePolicy => {
                "the paid Codex overflow lane refused this request by its price or budget policy"
            }
            Self::ModelNotFound => {
                "every Codex account that can serve this request refused the requested model upstream; its model lane is benched, so an identical request cannot succeed now"
            }
        }
    }
}

/// How recent window-exhaustion evidence must be before a local refusal may
/// claim `usage_limit_reached` for the whole pool.
pub(crate) const CODEX_WINDOW_EVIDENCE_FRESH_MS: u64 = 15 * 60 * 1_000;
/// Sanity bound on a sent recovery horizon: one weekly window plus a day.
pub(crate) const CODEX_RETRY_AFTER_MAX_SECS: u64 = 8 * 24 * 60 * 60;

/// One Codex-route local refusal as the client will see it: a 429 for every
/// kind except the terminal 404 [`CodexRefusalKind::ModelNotFound`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct CodexLocalRefusal {
    pub(crate) kind: CodexRefusalKind,
    /// Typed provenance; `None` for a shared queue-admission mint rendered at
    /// the Codex route boundary.
    pub(crate) reason: Option<Local429Reason>,
    /// `Retry-After` in whole seconds; `None` sends no header.
    pub(crate) retry_after_secs: Option<u64>,
    /// Unix seconds of the earliest provider reset (usage limit only).
    pub(crate) resets_at_secs: Option<u64>,
}

/// Whole seconds until `deadline_ms`, rounded up, within
/// `[1, CODEX_RETRY_AFTER_MAX_SECS]`.
fn seconds_until(deadline_ms: u64, now_ms: u64) -> u64 {
    deadline_ms
        .saturating_sub(now_ms)
        .div_ceil(1_000)
        .clamp(1, CODEX_RETRY_AFTER_MAX_SECS)
}

/// Earliest provider reset (Unix seconds) when EVERY eligible account carries
/// fresh window-exhaustion evidence; `None` when any account lacks it, its
/// evidence is stale or future-dated, or the pool is empty.
pub(crate) fn codex_pool_usage_limit_reset<'a, I>(eligible: I, now_ms: u64) -> Option<u64>
where
    I: IntoIterator<Item = Option<&'a crate::state::RateLimitInfo>>,
{
    let now_secs = now_ms / 1_000;
    let mut earliest: Option<u64> = None;
    for info in eligible {
        let info = info?;
        let fresh = now_ms
            .checked_sub(info.updated_ms)
            .is_some_and(|age| age <= CODEX_WINDOW_EVIDENCE_FRESH_MS);
        if !fresh {
            return None;
        }
        let reset = info.exhaustion_reset_at(now_secs)?;
        earliest = Some(earliest.map_or(reset, |current| current.min(reset)));
    }
    earliest
}

/// One in-scope Codex account at a local mint, as wall-clock deadlines in
/// milliseconds (`0` = none): the requested model's lane bench, and the
/// account's capacity recovery (the later of its account-wide cooldown and
/// its provider-window reset).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct CodexMintAccount {
    pub(crate) model_bench_until_ms: u64,
    pub(crate) capacity_until_ms: u64,
}

/// What blocks a Codex local mint (BEY-7181 review fix; DEF-627).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CodexMintBlockers {
    /// Every in-scope account is benched for the requested model. This is a
    /// model outcome whatever the accounts' capacity state: capacity recovery
    /// alone cannot serve the model on a benched lane.
    ModelOnly,
    /// Some in-scope account is not benched for the model. Carries the
    /// soonest capacity recovery among those accounts only; a model bench
    /// never contributes to the horizon.
    Capacity { horizon_ms: Option<u64> },
}

/// Split a Codex mint's blockers into the requested model's lane bench and
/// real capacity recovery. An empty scope is [`CodexMintBlockers::Capacity`]
/// with no horizon, never a model outcome.
pub(crate) fn codex_mint_blockers<I>(accounts: I, now_ms: u64) -> CodexMintBlockers
where
    I: IntoIterator<Item = CodexMintAccount>,
{
    let mut any_account = false;
    let mut model_only = true;
    let mut horizon: Option<u64> = None;
    for account in accounts {
        any_account = true;
        if account.model_bench_until_ms > now_ms {
            continue;
        }
        model_only = false;
        if account.capacity_until_ms > now_ms {
            let until = account.capacity_until_ms;
            horizon = Some(horizon.map_or(until, |current| current.min(until)));
        }
    }
    if any_account && model_only {
        CodexMintBlockers::ModelOnly
    } else {
        CodexMintBlockers::Capacity {
            horizon_ms: horizon,
        }
    }
}

impl CodexLocalRefusal {
    /// Classify one Codex-route mint. `horizon_ms` is the soonest known
    /// capacity recovery deadline (uncapped, never a model bench);
    /// `flat_retry_after_secs` is the local backoff used only without a
    /// horizon; `pool_reset_secs` is [`codex_pool_usage_limit_reset`].
    /// `ModelEntitlement` is minted only for a model-lane-dry pool, so it is
    /// the terminal model outcome whatever horizon is passed.
    pub(crate) fn classify(
        reason: Local429Reason,
        now_ms: u64,
        horizon_ms: Option<u64>,
        flat_retry_after_secs: u64,
        pool_reset_secs: Option<u64>,
    ) -> Self {
        if reason == Local429Reason::ModelEntitlement {
            return Self::model_not_found(reason);
        }
        let flat = Some(flat_retry_after_secs.max(1));
        if matches!(
            reason,
            Local429Reason::OverflowUnpriced | Local429Reason::OverflowOverBudget
        ) {
            return Self {
                kind: CodexRefusalKind::PaidLanePolicy,
                reason: Some(reason),
                retry_after_secs: flat,
                resets_at_secs: None,
            };
        }
        let pooled_exhaustion = matches!(
            reason,
            Local429Reason::ProviderExhausted
                | Local429Reason::AllCooling
                | Local429Reason::StrictBindingBenched
                | Local429Reason::AttemptBudget
        );
        if let Some(reset) = pool_reset_secs.filter(|_| pooled_exhaustion) {
            return Self {
                kind: CodexRefusalKind::UsageLimitReached,
                reason: Some(reason),
                retry_after_secs: Some(seconds_until(reset.saturating_mul(1_000), now_ms)),
                resets_at_secs: Some(reset),
            };
        }
        if reason == Local429Reason::AttemptBudget {
            return Self {
                kind: CodexRefusalKind::LocalDeadline,
                reason: Some(reason),
                retry_after_secs: None,
                resets_at_secs: None,
            };
        }
        if let Some(horizon) = horizon_ms.filter(|horizon| *horizon > now_ms) {
            return Self {
                kind: CodexRefusalKind::CapacityWait,
                reason: Some(reason),
                retry_after_secs: Some(seconds_until(horizon, now_ms)),
                resets_at_secs: None,
            };
        }
        let kind = if reason == Local429Reason::ProviderExhausted {
            CodexRefusalKind::CapacityUnknown
        } else {
            CodexRefusalKind::CapacityWait
        };
        Self {
            kind,
            reason: Some(reason),
            retry_after_secs: flat,
            resets_at_secs: None,
        }
    }

    /// The terminal model outcome: every in-scope account is benched for the
    /// requested model (`ModelEntitlement` for the pool, `StrictBindingBenched`
    /// for a strict turn's bound account). No `Retry-After`, no reset.
    pub(crate) fn model_not_found(reason: Local429Reason) -> Self {
        Self {
            kind: CodexRefusalKind::ModelNotFound,
            reason: Some(reason),
            retry_after_secs: None,
            resets_at_secs: None,
        }
    }

    /// A shared queue-admission mint rendered at the Codex route boundary:
    /// a bounded local wait with its existing local backoff.
    pub(crate) fn local_wait(retry_after_secs: u64) -> Self {
        Self {
            kind: CodexRefusalKind::CapacityWait,
            reason: None,
            retry_after_secs: Some(retry_after_secs.max(1)),
            resets_at_secs: None,
        }
    }

    /// Whether a client honouring `x-should-retry` should retry.
    pub(crate) fn should_retry(&self) -> bool {
        matches!(
            self.kind,
            CodexRefusalKind::CapacityWait
                | CodexRefusalKind::CapacityUnknown
                | CodexRefusalKind::PaidLanePolicy
        )
    }

    /// The HTTP status: 404 for the terminal model outcome (the pinned
    /// client's `ModelNotFound` status set is 400/403/404, and 404 is the
    /// provider's own `model_not_found` status), 429 for every other kind.
    pub(crate) fn status(&self) -> axum::http::StatusCode {
        match self.kind {
            CodexRefusalKind::ModelNotFound => axum::http::StatusCode::NOT_FOUND,
            _ => axum::http::StatusCode::TOO_MANY_REQUESTS,
        }
    }

    /// The OpenAI-style error envelope. `error.type` is `usage_limit_reached`
    /// only for the usage-limit kind, `invalid_request_error` (with
    /// `param: "model"`) for the model outcome and `rate_limit_error`
    /// otherwise, so predecessor parsers keyed on `rate_limit_error` keep
    /// working.
    pub(crate) fn body(&self) -> serde_json::Value {
        let (error_type, param) = match self.kind {
            CodexRefusalKind::UsageLimitReached => ("usage_limit_reached", None),
            CodexRefusalKind::ModelNotFound => ("invalid_request_error", Some("model")),
            _ => ("rate_limit_error", None),
        };
        let mut error = serde_json::json!({
            "type": error_type,
            "code": self.kind.code(),
            "message": self.kind.message(),
        });
        if let Some(param) = param {
            error["param"] = serde_json::Value::from(param);
        }
        if let Some(reason) = self.reason {
            error["reason"] = serde_json::Value::from(reason.as_str());
        }
        if let Some(seconds) = self.retry_after_secs {
            error["retry_after_seconds"] = serde_json::Value::from(seconds);
        }
        if let Some(reset) = self.resets_at_secs {
            error["resets_at"] = serde_json::Value::from(reset);
        }
        serde_json::json!({"type": "error", "error": error})
    }
}

/// Bounded per-pool local-429 reason counters (fixed array per pool — I3-safe;
/// same process-global shape as `ContainmentCounters`).
static LOCAL_429_REASONS: OnceLock<ParkingMutex<HashMap<String, [u64; Local429Reason::COUNT]>>> =
    OnceLock::new();

fn local_429_reason_map() -> &'static ParkingMutex<HashMap<String, [u64; Local429Reason::COUNT]>> {
    LOCAL_429_REASONS.get_or_init(|| ParkingMutex::new(HashMap::new()))
}

pub(crate) fn record_local_429_reason(pool: &str, reason: Local429Reason) {
    let mut map = local_429_reason_map().lock();
    let counts = map.entry(pool.to_owned()).or_default();
    counts[reason.index()] = counts[reason.index()].saturating_add(1);
}

pub(crate) fn local_429_reason_snapshot(pool: &str) -> [u64; Local429Reason::COUNT] {
    local_429_reason_map()
        .lock()
        .get(pool)
        .copied()
        .unwrap_or_default()
}

/// Distinct client-supplied model labels one pool keeps for
/// [`record_overflow_unpriced_refusal`]. The model id is client-supplied, so
/// the per-model map is bounded: once a pool holds this many labels, an unseen
/// id folds into [`OVERFLOW_UNPRICED_OTHER_MODEL`]. The one exception is a
/// bundled unpriced paid-overflow id
/// (`model_catalog::is_bundled_unpriced_paid_overflow_id`), which always keeps
/// its own label so early junk ids cannot hide a real catalog id; that set is
/// fixed at compile time (the reviewed BEY-6298 allowlist, 20 distinct ids
/// since BEY-7223 priced gpt-6-sol and gpt-6-luna). A pool's map therefore
/// never exceeds this cap plus that set plus the fold bucket.
pub(crate) const OVERFLOW_UNPRICED_MODEL_CAP: usize = 16;
/// Fold label for an id past the cap or one that is not label-safe.
pub(crate) const OVERFLOW_UNPRICED_OTHER_MODEL: &str = "(other)";
const OVERFLOW_UNPRICED_MODEL_MAX_BYTES: usize = 128;

/// One pool's per-model counts, ordered by label for stable rendering.
pub(crate) type UnpricedModelCounts = std::collections::BTreeMap<String, u64>;

/// Per-pool, per-model count of paid-overflow attempts refused because the
/// exact model has no strict API price row (BEY-6298, the unpriced-model-id
/// runtime signal). This counts the paid lane's own refusal: the Claude lane then
/// rotates and records no local 429 here, while the Codex lane also mints the
/// typed `OverflowUnpriced` local 429. Process-global and resident, like the
/// counters above; readers clone at most the bounded label set described at
/// [`OVERFLOW_UNPRICED_MODEL_CAP`] per poll.
static OVERFLOW_UNPRICED_REFUSALS: OnceLock<ParkingMutex<HashMap<String, UnpricedModelCounts>>> =
    OnceLock::new();

fn overflow_unpriced_refusal_map() -> &'static ParkingMutex<HashMap<String, UnpricedModelCounts>> {
    OVERFLOW_UNPRICED_REFUSALS.get_or_init(|| ParkingMutex::new(HashMap::new()))
}

/// Bytes neither a JSON object key nor a Prometheus label value must escape.
fn is_model_label_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(byte, b'-' | b'.' | b'_' | b':' | b'/' | b'@' | b'[' | b']')
}

/// A model id is used verbatim as a JSON key and a Prometheus label value only
/// when it is short and label-safe; anything else folds into the other bucket.
fn overflow_unpriced_label(model: &str) -> &str {
    let safe = !model.is_empty()
        && model.len() <= OVERFLOW_UNPRICED_MODEL_MAX_BYTES
        && model.bytes().all(is_model_label_byte);
    if safe {
        model
    } else {
        OVERFLOW_UNPRICED_OTHER_MODEL
    }
}

pub(crate) fn record_overflow_unpriced_refusal(pool: &str, model: &str) {
    let label = overflow_unpriced_label(model);
    // Resolved before the lock: a bounded lookup in the compiled bundle.
    let bundled = label != OVERFLOW_UNPRICED_OTHER_MODEL
        && crate::model_catalog::is_bundled_unpriced_paid_overflow_id(label);
    let mut map = overflow_unpriced_refusal_map().lock();
    let models = map.entry(pool.to_owned()).or_default();
    let key = if bundled || models.contains_key(label) || models.len() < OVERFLOW_UNPRICED_MODEL_CAP
    {
        label
    } else {
        OVERFLOW_UNPRICED_OTHER_MODEL
    };
    let count = models.entry(key.to_owned()).or_default();
    *count = count.saturating_add(1);
}

/// Separator of a Codex paid-lane tier refusal label (BEY-7223):
/// `<model>@service_tier:<tier>`.
pub(crate) const OVERFLOW_UNPRICED_TIER_LABEL: &str = "@service_tier:";

/// Count a Codex paid-lane refusal of a `service_tier` with no priced row on
/// a priced model (BEY-7223) in the same per-pool, per-model counter as
/// [`record_overflow_unpriced_refusal`], under the label
/// `<model>@service_tier:<tier>`, so `/status` and `/metrics` tell a tier
/// refusal from a model refusal. `tier` is one of the paid lane's fixed
/// classes (`priority` on a row with no priority price, `flex`, `scale`,
/// `ultrafast`, `unknown`); the label obeys the same label-safety rule and
/// per-pool cap as a model label, so the map stays bounded.
pub(crate) fn record_overflow_unpriced_tier_refusal(pool: &str, model: &str, tier: &'static str) {
    record_overflow_unpriced_refusal(
        pool,
        &format!("{model}{OVERFLOW_UNPRICED_TIER_LABEL}{tier}"),
    );
}

pub(crate) fn overflow_unpriced_refusal_snapshot(pool: &str) -> UnpricedModelCounts {
    overflow_unpriced_refusal_map()
        .lock()
        .get(pool)
        .cloned()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    // ------------------------------------------------------------------
    // 0.3.1-B refusal-site registration gate.
    //
    // A lexical source scan over `src/` and `crates/*/src/` (never test
    // sources, never `.github/workflows/*`) collects every line matching the
    // construction-vocabulary needles below and compares the resulting
    // (file, trimmed line) multiset — with counts — against the registry.
    // A new refusal arm that is not registered goes red naming the exact
    // line; a registered site that moves or disappears goes red naming the
    // stale entry, so registration travels with the site. Entries are pinned
    // by trimmed line content, not line number, so ordinary drift does not
    // flake. Scanner semantics: whole-line `//` comments are skipped and
    // structurally complete `#[cfg(test)] mod` ranges are excluded (the
    // DEF-567 scoping lesson); a needle inside a trailing or block comment
    // still flags — rephrase or register it, red-on-review is deliberate.
    // ------------------------------------------------------------------

    /// Construction vocabulary. The final three are future-proof tripwires
    /// with zero registered sites: any hit is an unregistered refusal path.
    /// `CodexRefusalKind::ModelNotFound` binds the one typed non-429 Codex
    /// local refusal (BEY-7181), as `ProxyError::PoolAccessBlocked` binds the
    /// typed 403.
    const NEEDLES: [&str; 11] = [
        "TOO_MANY_REQUESTS",
        "ProxyError::AllAccountsUnavailable(Some(",
        "ProxyError::AllAccountsUnavailable(None)",
        "Err(ProxyError::RateLimited)",
        "ProxyError::PoolAccessBlocked",
        "CodexRefusalKind::ModelNotFound",
        "=> 429",
        "ErrorCode::ProviderRateLimited",
        ".status(429",
        "from_u16(429",
        "429u16",
    ];

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum SiteStatus {
        /// Records or renders a typed reason, or is a typed non-429 refusal /
        /// upstream-evidence comparison enumerated in the 0.3.1-B audit.
        Typed,
        /// Registered conversion debt: emits a client refusal without
        /// recording a typed `Local429Reason`. Each names its defect row;
        /// converting the site moves it to `Typed`. The list has been EMPTY
        /// since the DEF-584/DEF-585 conversions landed — any new entry
        /// needs its own open defect row (the D5 gate below pins this).
        KnownUntypedDebt(&'static str),
    }

    struct RegisteredSite {
        file: &'static str,
        line: &'static str,
        count: usize,
        status: SiteStatus,
    }

    /// Every production refusal-vocabulary line at the audited base, seeded
    /// from `docs/v1/assessments/refusal-taxonomy-audit-8aeee76b.md`.
    const REGISTERED_REFUSAL_SITES: &[RegisteredSite] = &[
        // Reserved handoff: the only provider-attributed 429, minted solely
        // from a real upstream 429 with the provider Retry-After preserved.
        RegisteredSite {
            file: "src/proxy.rs",
            line: "let (code, message) = if status == StatusCode::TOO_MANY_REQUESTS {",
            count: 1,
            status: SiteStatus::Typed,
        },
        // One upstream-evidence comparison with this text: the Reserved
        // handoff's. The native route's moved with its rule (the next row).
        RegisteredSite {
            file: "src/proxy.rs",
            line: "if status == StatusCode::TOO_MANY_REQUESTS {",
            count: 1,
            status: SiteStatus::Typed,
        },
        // The native route's upstream-evidence comparison (BEY-7522 wave 1
        // PR 3), in `unserved_answer` since VIBE-3834: it carries the serve
        // loop's own typed refusal (or the provider's 429) to the native
        // client as the port's `Capacity` start error, or as a failed call
        // after a metered attempt that was sent and never answered. It mints
        // no 429: every other status is the failed call it already was.
        RegisteredSite {
            file: "src/native_inference.rs",
            line: "if status != StatusCode::TOO_MANY_REQUESTS {",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/proxy.rs",
            line: "crate::reserved_capacity::ErrorCode::ProviderRateLimited,",
            count: 1,
            status: SiteStatus::Typed,
        },
        // The single local-429 render point: `ProxyError::RateLimited` and
        // `ProxyError::AllAccountsUnavailable` IntoResponse arms.
        RegisteredSite {
            file: "src/proxy.rs",
            line: "StatusCode::TOO_MANY_REQUESTS,",
            count: 2,
            status: SiteStatus::Typed,
        },
        // Queue-pressure mint in `acquire_pool_permit` (typed QueueOverload
        // recorded on the preceding line).
        RegisteredSite {
            file: "src/proxy.rs",
            line: "ProxyError::AllAccountsUnavailable(Some(3))",
            count: 1,
            status: SiteStatus::Typed,
        },
        // The blessed constructor body (`honest_429`).
        RegisteredSite {
            file: "src/proxy.rs",
            line: "ProxyError::AllAccountsUnavailable(Some(retry_after))",
            count: 1,
            status: SiteStatus::Typed,
        },
        // BEY-7181 Codex-route local refusal: the single Codex status
        // mapping (`CodexLocalRefusal::status`, rendered by
        // `codex_unavailable_response` for a typed refusal built by
        // `codex_honest_429` or `codex_model_refused`, both of which record
        // the `Local429Reason`), the terminal model outcome's constructor and
        // body type (a 404 `model_not_found`, never a capacity wait), and the
        // route-boundary rendering of the shared queue-admission mint whose
        // typed QueueOverload reason was already recorded.
        RegisteredSite {
            file: "src/refusal_taxonomy.rs",
            line: "_ => axum::http::StatusCode::TOO_MANY_REQUESTS,",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/refusal_taxonomy.rs",
            line: "CodexRefusalKind::ModelNotFound => axum::http::StatusCode::NOT_FOUND,",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/refusal_taxonomy.rs",
            line: "kind: CodexRefusalKind::ModelNotFound,",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/refusal_taxonomy.rs",
            line: "CodexRefusalKind::ModelNotFound => (\"invalid_request_error\", Some(\"model\")),",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/proxy.rs",
            line: "ProxyError::AllAccountsUnavailable(Some(retry_after)) => ProxyError::CodexUnavailable(",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Classifier fast-fail (DEF-584, converted): the blessed
        // `honest_429_fast_fail` constructor body — records the typed
        // `ClassifierFastFail` reason, never raises pressure, and omits
        // Retry-After so the client's own retry budget governs.
        RegisteredSite {
            file: "src/proxy.rs",
            line: "ProxyError::AllAccountsUnavailable(None)",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Per-IP token-bucket limiter (DEF-585, converted): typed
        // `ClientRateLimit` recorded on the preceding line; wire unchanged
        // (429 + fixed `Retry-After: 60` — client policy, not provider
        // evidence).
        RegisteredSite {
            file: "src/proxy.rs",
            line: "return Err(ProxyError::RateLimited);",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Typed 403 access refusal (distinct from capacity by design):
        // constructor body plus the render arm and the unreachable arm.
        RegisteredSite {
            file: "src/proxy.rs",
            line: "ProxyError::PoolAccessBlocked",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/proxy.rs",
            line: "ProxyError::PoolAccessBlocked => (",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/proxy.rs",
            line: "| ProxyError::PoolAccessBlocked => {",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Reserved wire schema: the one 429 status mapping (read-only,
        // frozen BOOKING_SCHEMA_V1 — DEF-504 lane owns the file).
        RegisteredSite {
            file: "src/reserved_capacity/wire.rs",
            line: "Self::ProviderRateLimited => 429,",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Anthropic OAuth token-endpoint classification, shared by the refresh
        // ladder (BEY-7182: a 429 earns no scopeless retry) and the account
        // connect exchange (BEY-7848: a 4xx other than 429 is
        // `code_not_accepted`); `judged_by_the_endpoint` consumes an upstream
        // status and emits nothing to clients.
        RegisteredSite {
            file: "crates/throttle-providers/src/oauth/anthropic.rs",
            line: "status.is_client_error() && status != reqwest::StatusCode::TOO_MANY_REQUESTS",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Kimi OAuth upstream-evidence comparison (consumes a provider 429;
        // emits nothing to clients).
        RegisteredSite {
            file: "crates/throttle-providers/src/oauth/kimi.rs",
            line: "status == reqwest::StatusCode::TOO_MANY_REQUESTS || status.is_server_error();",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Subscription health probes consume provider 429s as capacity
        // evidence through `record_health_capacity_response`; they update
        // account/family cooldown state and mint no client/local 429. The
        // unauthenticated GET arm has its own source shape; authenticated GET
        // and POST arms share the `else if` shape twice.
        RegisteredSite {
            file: "src/proxy.rs",
            line: "Ok(r) if r.status() == reqwest::StatusCode::TOO_MANY_REQUESTS => {",
            count: 1,
            status: SiteStatus::Typed,
        },
        RegisteredSite {
            file: "src/proxy.rs",
            line: "} else if status == reqwest::StatusCode::TOO_MANY_REQUESTS {",
            count: 2,
            status: SiteStatus::Typed,
        },
        // Per-user integrations W3: a Google Drive 429 is upstream EVIDENCE,
        // classified as the typed `IntegrationRefusal::UpstreamRateLimited`
        // with the provider's Retry-After preserved. It mints no local 429 and
        // reaches no client as a rate limit — the integration surface never
        // emits one (plan §"Closed error-code set"). Fixture-driven until a
        // real Google 429 is observed at O-G5 / W8.
        RegisteredSite {
            file: "src/tool_gateway/google/http.rs",
            line: "if status == reqwest::StatusCode::TOO_MANY_REQUESTS {",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Throttle 1.0 platform contract: the `/api/v1/` error-code to HTTP
        // status lookup (api-and-tools.md §2.3). Same shape as the
        // `reserved_capacity/wire.rs` row above — a total function from a
        // typed enum to a number, not an emission site. It refuses nothing,
        // reaches no client, and belongs to a crate the serve path does not
        // link. Registered rather than reworded: the honest response to a
        // syntactic needle catching a legitimate typed site is a classified
        // registration, and this table is pinned in BOTH directions, so the
        // row cannot outlive the line it names.
        RegisteredSite {
            file: "crates/throttle-platform/src/identity_api.rs",
            line: "Self::RateLimited | Self::CapacityRefused => 429,",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Refinery execution seam (card P2.5): `RefusalCode::http_status`, the
        // contracts §8 code → HTTP status lookup of the attempt executor
        // (moved from `throttle-worker` into hv-node-runtime, then into the
        // shared `hv_contracts::refusal`, which hv-node-runtime re-exports).
        // The same shape as the two rows above — a total function from the
        // typed `RefusalCode` enum to a number — and again not an emission
        // site: the worker relay renders `capacity_wait`/`budget_exhausted`
        // only as the §8 refusal DOCUMENT of an attempt-scoped decision, never
        // a provider-attributed 429 to a supply client. This crate links
        // hv-contracts, but the serve path never calls the lookup: the edge
        // renders its own `DispatchRefusal` (the row below). Registered, not
        // reworded (same reasoning as the platform row); the table pins the
        // line in both directions.
        RegisteredSite {
            file: "crates/hv-contracts/src/refusal.rs",
            line: "Self::CapacityWait | Self::BudgetExhausted => 429,",
            count: 1,
            status: SiteStatus::Typed,
        },
        // The device road's contract (DS-1, hypervibe.service-device's):
        // `DeviceSocketRefusal::http_status`, a total function from the
        // closed, typed `DeviceSocketRefusal` enum ("a new word is a revision
        // of this contract") to an HTTP status, the same shape as the
        // refusal.rs row above. Its 429 answers a relay client's own pairing
        // and DPoP rate; it is never a provider-attributed 429 and never
        // reaches a supply client.
        RegisteredSite {
            file: "crates/hv-contracts/src/device_socket.rs",
            line: "Self::RateLimited => 429,",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Refinery execution seam (card P2.0): `DispatchRefusal::status_code`,
        // the same contracts §8 code → status lookup in the root crate. A
        // total function from the closed, typed `DispatchRefusal` enum (ten
        // codes, `ALL` pinned) to a status. The edge renders it
        // (`proxy::render_dispatch_refusal`, card P2.3) only for a request
        // that presented an attempt carrier, as the §8 refusal DOCUMENT of a
        // controller-scoped admission decision (`capacity_wait`,
        // `budget_exhausted` are Worlds' wait codes), before any account is
        // selected — never as a provider-attributed 429 to a supply client.
        // Lanes 2.0 (plan lane D4) renders the same §8 `capacity_wait` for a
        // request carrying a Lanes binding: in the prologue (a paused run or
        // project) and inside both serve loops after account selection
        // (`proxy::lanes_attempt_gate` for a paused binding, and
        // `proxy::lanes_included_only_exhausted` once no permitted included
        // account remains for an included-only binding). Lanes 2.0 plan lane
        // D5 renders `budget_exhausted` for a Lanes binding held by its
        // project's committed paid ceiling (the `D5 HOOK`,
        // `proxy::lanes_aggregate_ceiling_admission_under`; reachable only
        // once `paid_ceiling::hard_cap_enforcement` is exact — until then the
        // hook answers 503 `authority_unavailable`). Every such render
        // records the typed `Local429Reason::LanesBindingWait`, so the doctor's
        // per-pool local-429 counters see it; it is run policy, never a
        // provider attribution. Registered as typed; the table pins the line
        // in both directions.
        RegisteredSite {
            file: "src/execution_grant.rs",
            line: "Self::CapacityWait | Self::BudgetExhausted => http::StatusCode::TOO_MANY_REQUESTS,",
            count: 1,
            status: SiteStatus::Typed,
        },
        // Refinery execution seam (card P2.2): `ExecutionRefusalCode::
        // http_status`, the platform's §8 lookup behind `ExecutionRefusalDoc`
        // on `/api/v1/execution/*`. Same shape as the `identity_api.rs` row —
        // a total function from a typed enum to a number in a crate the serve
        // path does not link; it refuses nothing by itself. Registered, not
        // reworded.
        RegisteredSite {
            file: "crates/throttle-platform/src/api.rs",
            line: "Self::CapacityWait | Self::BudgetExhausted => 429,",
            count: 1,
            status: SiteStatus::Typed,
        },
    ];

    /// Occurrences of any needle in production lines of one source file:
    /// whole-line comments skipped, `#[cfg(test)] mod` ranges excluded.
    /// A line matching several needles counts once.
    fn scan_occurrences(relative_path: &str, source: &str) -> Vec<(String, String)> {
        let excluded = cfg_test_module_ranges(source);
        let mut out = Vec::new();
        let mut offset = 0usize;
        for line in source.split_inclusive('\n') {
            let trimmed = line.trim();
            if !trimmed.starts_with("//") {
                let matched = NEEDLES.iter().any(|needle| {
                    line.find(needle).is_some_and(|column| {
                        !excluded
                            .iter()
                            .any(|range| range.contains(&(offset + column)))
                    })
                });
                if matched {
                    out.push((relative_path.to_owned(), trimmed.to_owned()));
                }
            }
            offset += line.len();
        }
        out
    }

    /// The product workspace root. This crate lives at
    /// `<workspace>/crates/throttle`, so sibling crates and workspace-level
    /// files resolve two levels above the manifest directory.
    fn workspace_root() -> std::path::PathBuf {
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
    }

    /// The directories the production scanners walk, each with the base its
    /// keys are relative to: this crate's `src/` keyed from the crate root
    /// (`src/...`, the registries' spelling for the root crate) and every
    /// sibling crate's `src/` keyed from the workspace root
    /// (`crates/<name>/src/...`). This crate's own directory under
    /// `crates/` is skipped so it is not scanned twice.
    fn scan_roots() -> Vec<(std::path::PathBuf, std::path::PathBuf)> {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let workspace = workspace_root();
        let own = root.canonicalize().unwrap();
        let mut roots = vec![(root.join("src"), root.to_path_buf())];
        for entry in std::fs::read_dir(workspace.join("crates")).unwrap() {
            let dir = entry.unwrap().path();
            if dir.canonicalize().ok().as_deref() == Some(own.as_path()) {
                continue;
            }
            let src = dir.join("src");
            if src.is_dir() {
                roots.push((src, workspace.clone()));
            }
        }
        roots
    }

    /// The real production multiset: every `*.rs` under this crate's `src/`
    /// and every sibling `crates/*/src/`, keyed by (repo-relative path,
    /// trimmed line).
    fn observed_sites() -> BTreeMap<(String, String), usize> {
        let mut observed = BTreeMap::new();
        for (dir, base) in scan_roots() {
            for file in rust_files(&dir) {
                let source = std::fs::read_to_string(&file).unwrap();
                let relative = file
                    .strip_prefix(&base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                for occurrence in scan_occurrences(&relative, &source) {
                    *observed.entry(occurrence).or_insert(0usize) += 1;
                }
            }
        }
        observed
    }

    /// Both-direction multiset comparison with repair instructions.
    fn registry_diff(observed: &BTreeMap<(String, String), usize>) -> Vec<String> {
        let mut registered: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        for site in REGISTERED_REFUSAL_SITES {
            *registered.entry((site.file, site.line)).or_insert(0) += site.count;
        }
        let mut findings = Vec::new();
        for ((file, line), seen) in observed {
            let expected = registered
                .get(&(file.as_str(), line.as_str()))
                .copied()
                .unwrap_or(0);
            if *seen > expected {
                findings.push(format!(
                    "unregistered refusal site {file}: `{line}` (observed {seen}, registered \
                     {expected}) — record a typed `Local429Reason` (or route through a blessed \
                     constructor such as `honest_429`) and register the site in \
                     REGISTERED_REFUSAL_SITES in src/refusal_taxonomy.rs"
                ));
            }
        }
        for ((file, line), expected) in &registered {
            let seen = observed
                .get(&((*file).to_owned(), (*line).to_owned()))
                .copied()
                .unwrap_or(0);
            if seen < *expected {
                findings.push(format!(
                    "stale registry entry {file}: `{line}` (registered {expected}, observed \
                     {seen}) — registration moves with the site; update \
                     REGISTERED_REFUSAL_SITES in the same commit"
                ));
            }
        }
        findings
    }

    /// D1 — the registration gate itself: the production tree matches the
    /// registry exactly, in both directions, with counts.
    #[test]
    fn refusal_site_registration_gate_every_emission_is_typed_or_registered() {
        let findings = registry_diff(&observed_sites());
        assert!(
            findings.is_empty(),
            "refusal-site registration gate:\n{}",
            findings.join("\n")
        );
    }

    /// D2 — permanent sabotage self-test (§5.4): a synthetic anonymous
    /// refusal arm is reported, and a duplicated registered site (count
    /// drift) is reported.
    #[test]
    fn refusal_scanner_flags_synthetic_anonymous_arm() {
        let mut observed = observed_sites();
        let synthetic = "fn refuse() -> Result<(), ProxyError> {\n    return \
                         Err(ProxyError::AllAccountsUnavailable(Some(7)));\n}\n";
        for occurrence in scan_occurrences("src/synthetic_lane.rs", synthetic) {
            *observed.entry(occurrence).or_insert(0) += 1;
        }
        let findings = registry_diff(&observed);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("unregistered refusal site src/synthetic_lane.rs")),
            "the scanner missed a planted anonymous refusal arm: {findings:?}"
        );

        let mut duplicated = observed_sites();
        *duplicated
            .entry((
                "src/proxy.rs".to_owned(),
                "ProxyError::AllAccountsUnavailable(Some(3))".to_owned(),
            ))
            .or_insert(0) += 1;
        let findings = registry_diff(&duplicated);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("observed 2, registered 1")),
            "the gate missed a duplicated registered site (count drift): {findings:?}"
        );
    }

    /// D3 — the DEF-567 scoping lesson as a permanent control: needles
    /// inside a structurally complete `#[cfg(test)] mod` and whole-line
    /// comments are not production sites.
    #[test]
    fn refusal_scanner_ignores_cfg_test_modules() {
        let synthetic = "fn production() {}\n\n#[cfg(test)]\nmod tests {\n    fn t() {\n        \
                         let _ = \"TOO_MANY_REQUESTS\";\n        return \
                         Err(ProxyError::AllAccountsUnavailable(Some(7)));\n    }\n}\n";
        assert!(
            scan_occurrences("src/synthetic_lane.rs", synthetic).is_empty(),
            "a cfg(test)-scoped needle was misreported as a production site"
        );
        let commented =
            "/// status == TOO_MANY_REQUESTS means upstream evidence, not a mint.\nfn f() {}\n";
        assert!(
            scan_occurrences("src/synthetic_lane.rs", commented).is_empty(),
            "a whole-line comment was misreported as a production site"
        );
    }

    /// D4 — a registered site that disappears from the tree goes red, so the
    /// registry cannot silently decay.
    #[test]
    fn refusal_registry_red_when_a_registered_site_disappears() {
        let mut observed = observed_sites();
        let key = (
            "src/reserved_capacity/wire.rs".to_owned(),
            "Self::ProviderRateLimited => 429,".to_owned(),
        );
        assert!(
            observed.remove(&key).is_some(),
            "the reserved 429 status mapping moved — update the registry and this control"
        );
        let findings = registry_diff(&observed);
        assert!(
            findings
                .iter()
                .any(|f| f.contains("stale registry entry src/reserved_capacity/wire.rs")),
            "the gate missed a vanished registered site: {findings:?}"
        );
    }

    /// D5 — the wire strings are frozen, distinct snake_case; `ALL`, `COUNT`,
    /// and `index` stay coherent; the registry itself stays well-formed
    /// (unique rows, every debt naming its defect row).
    #[test]
    fn taxonomy_wire_strings_are_frozen_distinct_snake_case() {
        let expected = [
            "provider_exhausted",
            "all_cooling",
            "admission_saturated_sweep_empty",
            "attempt_budget",
            "queue_overload",
            "overflow_busy",
            "strict_binding_busy",
            "model_entitlement",
            "strict_binding_benched",
            "overflow_unpriced",
            "overflow_over_budget",
            "classifier_fast_fail",
            "client_rate_limit",
            "lanes_binding_wait",
            "native_pacing",
        ];
        assert_eq!(Local429Reason::ALL.len(), Local429Reason::COUNT);
        assert_eq!(Local429Reason::COUNT, expected.len());
        for (position, reason) in Local429Reason::ALL.iter().enumerate() {
            assert_eq!(
                reason.as_str(),
                expected[position],
                "wire string drifted at position {position}"
            );
            assert_eq!(reason.index(), position, "index() is not ALL-positional");
            assert!(
                reason
                    .as_str()
                    .chars()
                    .all(|c| c.is_ascii_lowercase() || c == '_'),
                "wire string {} is not snake_case",
                reason.as_str()
            );
        }
        let distinct: std::collections::BTreeSet<&str> =
            Local429Reason::ALL.iter().map(|r| r.as_str()).collect();
        assert_eq!(distinct.len(), Local429Reason::COUNT);

        let mut rows: Vec<(&str, &str)> = REGISTERED_REFUSAL_SITES
            .iter()
            .map(|s| (s.file, s.line))
            .collect();
        rows.sort_unstable();
        let before = rows.len();
        rows.dedup();
        assert_eq!(rows.len(), before, "duplicate registry rows — merge counts");
        let debts: Vec<&str> = REGISTERED_REFUSAL_SITES
            .iter()
            .filter_map(|s| match s.status {
                SiteStatus::KnownUntypedDebt(def) => Some(def),
                SiteStatus::Typed => None,
            })
            .collect();
        assert_eq!(
            debts,
            [] as [&str; 0],
            "the untyped-debt list must stay EMPTY since the DEF-584/DEF-585 conversions — a new \
             debt entry needs its own open defect row and a conversion plan"
        );
        // Control: the debt machinery itself stays live so a future debt
        // entry is listed (and bound by the gate) exactly as DEF-584/585 were.
        let synthetic = RegisteredSite {
            file: "src/synthetic_lane.rs",
            line: "return Err(ProxyError::AllAccountsUnavailable(None));",
            count: 1,
            status: SiteStatus::KnownUntypedDebt("DEF-000"),
        };
        let listed: Vec<&str> = std::iter::once(&synthetic)
            .filter_map(|s| match s.status {
                SiteStatus::KnownUntypedDebt(def) => Some(def),
                SiteStatus::Typed => None,
            })
            .collect();
        assert_eq!(
            listed,
            ["DEF-000"],
            "a KnownUntypedDebt entry no longer surfaces in the debt list"
        );
    }

    /// D6 — doctor-surface parity: a zero-count surface built from `ALL`
    /// satisfies the `pool-honesty` doctor evaluator, so growing the
    /// vocabulary without moving `pool_honesty_findings` goes red here.
    #[test]
    fn doctor_reason_surface_parity_binds_taxonomy_growth() {
        let mut reasons = serde_json::Map::new();
        for reason in Local429Reason::ALL {
            reasons.insert(reason.as_str().to_owned(), serde_json::json!(0));
        }
        let status = serde_json::json!({ "local_429_reasons": reasons });
        let findings = crate::cli::pool_honesty_findings(&status);
        assert!(
            findings.is_empty(),
            "doctor pool-honesty no longer certifies the taxonomy: {findings:?} — a vocabulary \
             change must move `pool_honesty_findings` (and its fixtures) in the same commit"
        );
    }

    /// BEY-7223: a Codex paid-lane tier refusal counts under its own
    /// `<model>@service_tier:<tier>` label, never under the bare model, so a
    /// tier refusal is distinguishable from a model refusal; an unsafe model
    /// still folds into the other bucket.
    #[test]
    fn overflow_unpriced_tier_refusals_keep_a_per_model_tier_label() {
        let pool = "bey7223-tier-label-pool";
        record_overflow_unpriced_tier_refusal(pool, "gpt-5.4", "flex");
        record_overflow_unpriced_tier_refusal(pool, "gpt-5.4", "flex");
        record_overflow_unpriced_tier_refusal(pool, "gpt-6-sol", "unknown");
        record_overflow_unpriced_tier_refusal(pool, "", "priority");
        record_overflow_unpriced_tier_refusal(pool, "bad model\n", "flex");
        let counts = overflow_unpriced_refusal_snapshot(pool);
        assert_eq!(counts.get("gpt-5.4@service_tier:flex"), Some(&2));
        assert_eq!(counts.get("gpt-6-sol@service_tier:unknown"), Some(&1));
        assert_eq!(counts.get("@service_tier:priority"), Some(&1));
        assert_eq!(counts.get(OVERFLOW_UNPRICED_OTHER_MODEL), Some(&1));
        assert!(!counts.contains_key("gpt-5.4"), "not a model refusal");
        assert_eq!(counts.len(), 4);
    }

    /// BEY-6298: the per-model unpriced-overflow counter is per pool, keeps a
    /// label-safe model id verbatim, folds an unsafe or post-cap id into the
    /// one fold bucket, and never grows past `OVERFLOW_UNPRICED_MODEL_CAP + 1`
    /// entries however many distinct unknown client ids arrive. A bundled
    /// unpriced paid-overflow id keeps its own label even past the cap.
    #[test]
    fn overflow_unpriced_refusals_are_per_pool_per_model_and_bounded() {
        let pool = "refusal-taxonomy-unpriced-unit-pool";
        let other_pool = "refusal-taxonomy-unpriced-other-pool";
        assert!(overflow_unpriced_refusal_snapshot(pool).is_empty());
        record_overflow_unpriced_refusal(pool, "claude-sonnet-9-9");
        record_overflow_unpriced_refusal(pool, "claude-sonnet-9-9");
        record_overflow_unpriced_refusal(pool, "gpt-9.9-sol");
        record_overflow_unpriced_refusal(pool, "claude-opus-9-9[1m]");
        let counts = overflow_unpriced_refusal_snapshot(pool);
        assert_eq!(counts.get("claude-sonnet-9-9"), Some(&2));
        assert_eq!(counts.get("gpt-9.9-sol"), Some(&1));
        assert_eq!(counts.get("claude-opus-9-9[1m]"), Some(&1));
        assert!(
            overflow_unpriced_refusal_snapshot(other_pool).is_empty(),
            "a pool's refusals never appear under another pool"
        );

        // Ids a JSON key or a Prometheus label would have to escape, and
        // oversized ids, never become labels.
        let oversized = "m".repeat(OVERFLOW_UNPRICED_MODEL_MAX_BYTES + 1);
        for unsafe_id in [
            "",
            "quote\"model",
            "back\\slash",
            "new\nline",
            "spaced model",
            oversized.as_str(),
        ] {
            record_overflow_unpriced_refusal(pool, unsafe_id);
            assert!(
                !overflow_unpriced_refusal_snapshot(pool).contains_key(unsafe_id),
                "{unsafe_id:?} became a label"
            );
        }
        assert_eq!(
            overflow_unpriced_refusal_snapshot(pool).get(OVERFLOW_UNPRICED_OTHER_MODEL),
            Some(&6)
        );

        // Fill the pool well past the cap with distinct client ids.
        for index in 0..(OVERFLOW_UNPRICED_MODEL_CAP * 4) {
            record_overflow_unpriced_refusal(pool, &format!("claude-flood-{index}"));
        }
        let counts = overflow_unpriced_refusal_snapshot(pool);
        assert!(
            counts.len() <= OVERFLOW_UNPRICED_MODEL_CAP + 1,
            "{} labels exceed the bound",
            counts.len()
        );
        assert_eq!(
            counts.values().sum::<u64>(),
            4 + 6 + (OVERFLOW_UNPRICED_MODEL_CAP as u64 * 4),
            "folding conserves every refusal"
        );
        // A label admitted before the cap keeps counting after it.
        record_overflow_unpriced_refusal(pool, "claude-sonnet-9-9");
        assert_eq!(
            overflow_unpriced_refusal_snapshot(pool).get("claude-sonnet-9-9"),
            Some(&3)
        );

        // Past the cap, a bundled unpriced paid-overflow id still gets its own
        // label (early junk cannot hide it), while a new client id still folds.
        use crate::model_catalog::is_bundled_unpriced_paid_overflow_id as bundled_id;
        // gpt-6-sol was this fixture until BEY-7223 priced it.
        let bundled = "gpt-6.1-sol";
        let unbundled = "gpt-9.9-unbundled-bey6298-fixture";
        assert!(bundled_id(bundled));
        assert!(!bundled_id(unbundled));
        let before = overflow_unpriced_refusal_snapshot(pool);
        assert!(
            before.len() >= OVERFLOW_UNPRICED_MODEL_CAP,
            "the pool is at its label cap"
        );
        assert!(!before.contains_key(bundled));
        record_overflow_unpriced_refusal(pool, bundled);
        record_overflow_unpriced_refusal(pool, unbundled);
        let after = overflow_unpriced_refusal_snapshot(pool);
        assert_eq!(after.get(bundled), Some(&1));
        assert!(!after.contains_key(unbundled), "post-cap ids fold");
        assert_eq!(
            after[OVERFLOW_UNPRICED_OTHER_MODEL],
            before[OVERFLOW_UNPRICED_OTHER_MODEL] + 1
        );
    }

    /// The moved counters keep their per-pool record/snapshot behavior.
    #[test]
    fn counters_record_and_snapshot_per_pool() {
        let pool = "refusal-taxonomy-unit-pool";
        let before = local_429_reason_snapshot(pool);
        record_local_429_reason(pool, Local429Reason::AttemptBudget);
        record_local_429_reason(pool, Local429Reason::AttemptBudget);
        record_local_429_reason(pool, Local429Reason::OverflowBusy);
        let after = local_429_reason_snapshot(pool);
        let attempt = Local429Reason::AttemptBudget.index();
        let overflow = Local429Reason::OverflowBusy.index();
        assert_eq!(after[attempt], before[attempt] + 2);
        assert_eq!(after[overflow], before[overflow] + 1);
        assert_eq!(
            local_429_reason_snapshot("refusal-taxonomy-absent-pool"),
            [0u64; Local429Reason::COUNT]
        );
    }

    // ------------------------------------------------------------------
    // Lane-bus refusals (Lanes W15, plan condition 2: "every new 4xx is
    // registered in the root refusal registry"). The lane bus emits only
    // typed `RefusalSite` constants through `lane_bus::refuse`, which the
    // needles above cannot see; the lane-local `lane_bus::refusals` gate
    // proves every emission INSIDE src/lane_bus is in the module tables,
    // `lane_bus_refuse_call_sites_outside_the_module_name_a_registered_table_constant`
    // proves every emission anywhere else in src/ and crates/*/src names one
    // of those table constants, and THIS root registry pins the tables. A new
    // or changed lane-bus refusal turns these tests red until it is
    // registered here; a 429 never registers.
    // ------------------------------------------------------------------

    /// Every lane-bus refusal `(status, code, file)`, exactly once.
    const REGISTERED_LANE_BUS_REFUSALS: &[(u16, &str, &str)] = &[
        (401, "lane_auth_required", "src/lane_bus/http.rs"),
        (404, "lane_bus_control_only", "src/lane_bus/http.rs"),
        (400, "lane_query_invalid", "src/lane_bus/registry.rs"),
        (403, "lane_use_coordinator", "src/lane_bus/registry.rs"),
        (400, "lane_message_invalid", "src/lane_bus/inbox.rs"),
        (403, "lane_sender_not_served", "src/lane_bus/inbox.rs"),
        (403, "lane_not_recipient", "src/lane_bus/inbox.rs"),
        (404, "lane_recipient_unknown", "src/lane_bus/inbox.rs"),
        (404, "lane_message_unknown", "src/lane_bus/inbox.rs"),
        (409, "lane_inbox_full", "src/lane_bus/inbox.rs"),
        (410, "lane_message_expired", "src/lane_bus/inbox.rs"),
        (413, "lane_message_too_large", "src/lane_bus/inbox.rs"),
        (503, "lane_bus_unavailable", "src/lane_bus/inbox.rs"),
        // Lanes 2.0 D1 runtime identity (INT-01, BEY-6988).
        (
            400,
            "lane_runtime_binding_invalid",
            "src/lane_bus/identity.rs",
        ),
        (
            409,
            "lane_runtime_product_mismatch",
            "src/lane_bus/identity.rs",
        ),
        (
            409,
            "lane_runtime_install_mismatch",
            "src/lane_bus/identity.rs",
        ),
        (
            409,
            "lane_runtime_schema_mismatch",
            "src/lane_bus/identity.rs",
        ),
        (
            409,
            "lane_runtime_boot_mismatch",
            "src/lane_bus/identity.rs",
        ),
        (503, "lane_runtime_unbound", "src/lane_bus/identity.rs"),
        // lanes2 D2 (INT-07): idempotent create custody and outcome lookup.
        (400, "lane_operation_invalid", "src/lane_bus/lookup.rs"),
        (404, "lane_operation_unknown", "src/lane_bus/lookup.rs"),
        (409, "lane_operation_conflict", "src/lane_bus/lookup.rs"),
        (410, "lane_operation_expired", "src/lane_bus/lookup.rs"),
        (
            503,
            "lane_operation_owner_unavailable",
            "src/lane_bus/lookup.rs",
        ),
        // lanes2 D3 (INT-03): the revisioned role projection.
        (400, "lane_roles_invalid", "src/lane_bus/roles.rs"),
        (403, "lane_roles_unverified", "src/lane_bus/roles.rs"),
        (409, "lane_roles_stale", "src/lane_bus/roles.rs"),
        (503, "lane_roles_unavailable", "src/lane_bus/roles.rs"),
    ];

    fn lane_bus_registry_diff(
        emitted: &[crate::lane_bus::RefusalSite],
        registered: &[(u16, &str, &str)],
    ) -> Vec<String> {
        use std::collections::BTreeSet;
        let mut problems = Vec::new();
        let mut seen = BTreeSet::new();
        for site in emitted {
            if site.status == 429 {
                problems.push(format!(
                    "lane-bus refusal {} is a 429; the lane bus mints no capacity refusal",
                    site.code
                ));
            }
            if !seen.insert((site.status, site.code, site.file)) {
                problems.push(format!("lane-bus refusal {} listed twice", site.code));
            }
            if !registered.contains(&(site.status, site.code, site.file)) {
                problems.push(format!(
                    "lane-bus refusal ({}, {}, {}) is not registered in \
                     REGISTERED_LANE_BUS_REFUSALS (src/refusal_taxonomy.rs)",
                    site.status, site.code, site.file
                ));
            }
        }
        for row in registered {
            if !seen.contains(row) {
                problems.push(format!(
                    "registered lane-bus refusal {row:?} no longer exists in \
                     lane_bus::{{http,registry,inbox,identity,lookup,roles}}::REFUSALS — \
                     remove its row"
                ));
            }
        }
        problems
    }

    fn lane_bus_refusal_union() -> Vec<crate::lane_bus::RefusalSite> {
        crate::lane_bus::http::REFUSALS
            .iter()
            .chain(crate::lane_bus::registry::REFUSALS)
            .chain(crate::lane_bus::inbox::REFUSALS)
            .chain(crate::lane_bus::identity::REFUSALS)
            .chain(crate::lane_bus::lookup::REFUSALS)
            .chain(crate::lane_bus::roles::REFUSALS)
            .copied()
            .collect()
    }

    // ------------------------------------------------------------------
    // Native-route refusals (`hv.inference/1`, BEY-7522 wave 1 PR 3): the
    // six `InferenceRefusal` rows of the port and the socket's transport
    // rows, each `(status, code, file)`, one status per code. Every native
    // emission takes its status from `native_inference::REFUSALS` (the
    // `NativeRefusal::site` lookup), so this root registry pins the table. A
    // pool with no capacity is never a row: Capacity is 503 on the native
    // route, never 429; the classic edge keeps its 429.
    // ------------------------------------------------------------------

    /// Every native-route refusal `(status, code, file)`, exactly once.
    const REGISTERED_NATIVE_INFERENCE_REFUSALS: &[(u16, &str, &str)] = &[
        (409, "custody_not_attached", "src/native_inference.rs"),
        (503, "provider_unreachable", "src/native_inference.rs"),
        (403, "confirmation_required", "src/native_inference.rs"),
        (403, "confirmation_expired", "src/native_inference.rs"),
        (409, "no_account_connected", "src/native_inference.rs"),
        (400, "code_not_accepted", "src/native_inference.rs"),
        (400, "no_code", "src/native_inference.rs"),
        (
            403,
            "oauth_not_allowed_for_organization",
            "src/native_inference.rs",
        ),
        (422, "recording_invalid", "src/native_inference.rs"),
        (
            422,
            "reasoning_route_unavailable",
            "src/native_inference.rs",
        ),
        (
            422,
            "reasoning_block_unavailable",
            "src/native_inference.rs",
        ),
        (
            422,
            "control_unsupported_by_model",
            "src/native_inference.rs",
        ),
        (
            422,
            "control_unsupported_by_route",
            "src/native_inference.rs",
        ),
        (422, "family_options_invalid", "src/native_inference.rs"),
        (404, "native_route_socket_only", "src/native_inference.rs"),
        (404, "native_route_unknown_path", "src/native_inference.rs"),
        (403, "native_peer_not_admitted", "src/native_inference.rs"),
        (
            400,
            "local_socket_credential_presented",
            "src/native_inference.rs",
        ),
        (415, "native_media_type_required", "src/native_inference.rs"),
        (400, "native_request_invalid", "src/native_inference.rs"),
        (400, "request_invalid", "src/native_inference.rs"),
        (413, "native_request_too_large", "src/native_inference.rs"),
        (503, "native_route_disabled", "src/native_inference.rs"),
        (503, "native_catalog_unavailable", "src/native_inference.rs"),
        (503, "native_record_unavailable", "src/native_inference.rs"),
        // L24 A02: one dispatch per operation; the dedupe word of the #320
        // ruling (item 5) and the in-custody refusal of a repeat.
        (409, "operation_conflict", "src/native_inference.rs"),
        (409, "operation_in_custody", "src/native_inference.rs"),
        (400, "usage_operations_too_many", "src/native_inference.rs"),
        (400, "usage_facts_too_many", "src/native_inference.rs"),
        (422, "stream_retention_exceeded", "src/native_inference.rs"),
    ];

    fn native_retryability_diff(
        emitted: &[crate::native_inference::NativeRefusalRow],
    ) -> Vec<String> {
        use crate::native_inference::NativeRetryability::{EngineOnceInOpenTurn, Final};
        let mut problems = Vec::new();
        for site in emitted {
            let expected = if site.code == "reasoning_block_unavailable" {
                EngineOnceInOpenTurn
            } else {
                Final
            };
            if site.retryability != expected {
                problems.push(format!(
                    "native refusal {} has retryability {:?}; expected {expected:?}",
                    site.code, site.retryability
                ));
            }
        }
        problems
    }

    fn native_registry_diff(
        emitted: &[crate::native_inference::NativeRefusalRow],
        registered: &[(u16, &str, &str)],
    ) -> Vec<String> {
        use std::collections::BTreeSet;
        let mut problems = native_retryability_diff(emitted);
        let mut codes = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for site in emitted {
            if site.status == 429 {
                problems.push(format!(
                    "native refusal {} is a 429; capacity rides InferenceError::Capacity",
                    site.code
                ));
            }
            if !codes.insert(site.code) {
                problems.push(format!("native refusal {} listed twice", site.code));
            }
            seen.insert((site.status, site.code, site.file));
            if !registered.contains(&(site.status, site.code, site.file)) {
                problems.push(format!(
                    "native refusal ({}, {}, {}) is not registered in \
                     REGISTERED_NATIVE_INFERENCE_REFUSALS (src/refusal_taxonomy.rs)",
                    site.status, site.code, site.file
                ));
            }
        }
        for row in registered {
            if !seen.contains(row) {
                problems.push(format!(
                    "registered native refusal {row:?} no longer exists in \
                     native_inference::REFUSALS — remove its row"
                ));
            }
        }
        problems
    }

    #[test]
    fn paid_ceiling_overflow_refusals_are_registered_and_final() {
        let registered = [
            (400, "hard_cap_unsupported_input", "src/paid_ceiling.rs"),
            (403, "hard_cap_admission_refused", "src/paid_ceiling.rs"),
        ];
        let problems = native_registry_diff(crate::paid_ceiling::OVERFLOW_REFUSALS, &registered);
        assert!(problems.is_empty(), "{problems:#?}");
    }

    #[test]
    fn native_inference_refusals_are_registered_in_the_root_registry_and_never_429() {
        let problems = native_registry_diff(
            crate::native_inference::REFUSALS,
            REGISTERED_NATIVE_INFERENCE_REFUSALS,
        );
        assert!(problems.is_empty(), "{problems:#?}");
        // The five port rows are all present.
        for refusal in [
            "reasoning_route_unavailable",
            "reasoning_block_unavailable",
            "control_unsupported_by_model",
            "control_unsupported_by_route",
            "family_options_invalid",
        ] {
            assert!(
                REGISTERED_NATIVE_INFERENCE_REFUSALS
                    .iter()
                    .any(|(_, code, _)| *code == refusal),
                "{refusal}"
            );
        }
    }

    // ------------------------------------------------------------------
    // hv-inferenced's `remote-client` composition (team wave PR 7,
    // BEY-7685; decision A48): the signer socket's `session`, `sign` and
    // `store-session` and the frames it forwards to the team server. The
    // emitting sites live in the composition root, which links this crate
    // and so cannot be linked from it: the root's own test
    // (`the_refusals_are_registered_in_the_root_registry_one_status_per_code_never_429`,
    // `apps/hv-inferenced/src/remote_client/tests.rs`) reads this table's
    // text and holds it to `remote_client::REFUSALS` in both directions.
    // `binary_not_admitted` (a wrong binary) and `purpose_mismatch` (a wrong
    // route) are A48's two words; the transport rows reuse the native
    // route's codes at this site; capacity is never a row.
    // ------------------------------------------------------------------

    /// Every refusal of the `remote-client` socket `(status, code, file)`.
    const REGISTERED_REMOTE_CLIENT_REFUSALS: &[(u16, &str, &str)] = &[
        (
            401,
            "binary_not_admitted",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            401,
            "purpose_mismatch",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (401, "not_live", "apps/hv-inferenced/src/remote_client.rs"),
        (
            401,
            "unauthenticated",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            403,
            "native_peer_not_admitted",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            400,
            "local_socket_credential_presented",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            400,
            "native_request_invalid",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            413,
            "native_request_too_large",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            415,
            "native_media_type_required",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            404,
            "native_route_unknown_path",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            503,
            "authority_unavailable",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
        (
            503,
            "unreachable",
            "apps/hv-inferenced/src/remote_client.rs",
        ),
    ];

    #[test]
    fn remote_client_refusals_are_one_status_per_code_never_429_and_name_a_wrong_binary_apart_from_a_wrong_route(
    ) {
        use std::collections::BTreeSet;
        let codes: BTreeSet<&str> = REGISTERED_REMOTE_CLIENT_REFUSALS
            .iter()
            .map(|(_, code, _)| *code)
            .collect();
        assert_eq!(
            codes.len(),
            REGISTERED_REMOTE_CLIENT_REFUSALS.len(),
            "a code is registered twice"
        );
        for (status, code, file) in REGISTERED_REMOTE_CLIENT_REFUSALS {
            assert_ne!(*status, 429, "{code}: capacity is never a local 429");
            assert_eq!(*file, "apps/hv-inferenced/src/remote_client.rs");
        }
        assert!(codes.contains("binary_not_admitted") && codes.contains("purpose_mismatch"));
        // The transport rows keep the native route's status for its code.
        for (status, code, _) in REGISTERED_REMOTE_CLIENT_REFUSALS {
            if let Some((native, _, _)) = REGISTERED_NATIVE_INFERENCE_REFUSALS
                .iter()
                .find(|(_, native_code, _)| native_code == code)
            {
                assert_eq!(status, native, "{code}");
            }
        }
    }

    // The native route's remote listener (team wave PR 5): the remote
    // admission's refusals, each `(status, code, file)`, one status per
    // code. A `401` is `InferenceError::NotAdmitted` (not retried), a `503`
    // is `Unreachable` or `Capacity`; never a `429`, and an authentication
    // fault is never `Capacity`. The listener's transport refusals (unknown
    // path, media type, too large, forwarder not admitted) are the native
    // route's own rows above.
    // ------------------------------------------------------------------

    /// Every remote-admission refusal `(status, code, file)`, exactly once.
    const REGISTERED_NATIVE_INFERENCE_REMOTE_REFUSALS: &[(u16, &str, &str)] = &[
        (
            401,
            "malformed_credential",
            "src/native_inference/remote.rs",
        ),
        (401, "proof_stale", "src/native_inference/remote.rs"),
        (401, "proof_invalid", "src/native_inference/remote.rs"),
        (401, "not_live", "src/native_inference/remote.rs"),
        (401, "scoped_session", "src/native_inference/remote.rs"),
        (401, "authority_forbidden", "src/native_inference/remote.rs"),
        (503, "unreachable", "src/native_inference/remote.rs"),
        (503, "concurrency", "src/native_inference/remote.rs"),
        (
            503,
            "settings_revision_missing",
            "src/native_inference/remote.rs",
        ),
    ];

    #[test]
    fn native_inference_remote_refusals_are_registered_in_the_root_registry_and_never_429() {
        let problems = native_registry_diff(
            crate::native_inference::remote::REMOTE_REFUSALS,
            REGISTERED_NATIVE_INFERENCE_REMOTE_REFUSALS,
        );
        assert!(problems.is_empty(), "{problems:#?}");
        // Sabotage: an unregistered remote row goes red.
        let mut planted = crate::native_inference::remote::REMOTE_REFUSALS.to_vec();
        planted.push(crate::native_inference::NativeRefusalRow {
            status: 403,
            code: "remote_planted",
            file: "src/native_inference/remote.rs",
            retryability: crate::native_inference::NativeRetryability::Final,
        });
        let findings = native_registry_diff(&planted, REGISTERED_NATIVE_INFERENCE_REMOTE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("remote_planted")),
            "{findings:?}"
        );
    }

    fn assert_native_retryability(emitted: &[crate::native_inference::NativeRefusalRow]) {
        let problems = native_retryability_diff(emitted);
        assert!(problems.is_empty(), "{problems:#?}");
    }

    #[test]
    fn only_reasoning_block_unavailable_is_retryable_once() {
        assert_native_retryability(crate::native_inference::REFUSALS);
    }

    #[test]
    fn only_reasoning_block_unavailable_is_retryable_once_sabotage_goes_red() {
        use crate::native_inference::NativeRetryability::EngineOnceInOpenTurn;
        let mut planted = crate::native_inference::REFUSALS.to_vec();
        let other = planted
            .iter_mut()
            .find(|site| site.code == "control_unsupported_by_route")
            .expect("the final control refusal is registered");
        other.retryability = EngineOnceInOpenTurn;
        let problems = native_registry_diff(&planted, REGISTERED_NATIVE_INFERENCE_REFUSALS);
        assert_eq!(problems.len(), 1, "{problems:#?}");
        assert!(problems[0].contains("control_unsupported_by_route"));
        assert!(std::panic::catch_unwind(|| assert_native_retryability(&planted)).is_err());
    }

    /// Prove the detector: an unregistered row, a 429, a changed status, a
    /// repeated code and a stale row each go red.
    #[test]
    fn native_inference_root_registration_sabotage_arms_go_red() {
        use crate::native_inference::NativeRefusalRow;
        let union: Vec<NativeRefusalRow> = crate::native_inference::REFUSALS.to_vec();
        let mut planted = union.clone();
        planted.push(NativeRefusalRow {
            status: 409,
            code: "native_planted",
            file: "src/native_inference.rs",
            retryability: crate::native_inference::NativeRetryability::Final,
        });
        let findings = native_registry_diff(&planted, REGISTERED_NATIVE_INFERENCE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("native_planted")),
            "{findings:?}"
        );
        let mut capacity = union.clone();
        capacity.push(NativeRefusalRow {
            status: 429,
            code: "native_capacity",
            file: "src/native_inference.rs",
            retryability: crate::native_inference::NativeRetryability::Final,
        });
        let findings = native_registry_diff(&capacity, REGISTERED_NATIVE_INFERENCE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("is a 429")),
            "{findings:?}"
        );
        let mut changed = union.clone();
        let site = changed
            .iter_mut()
            .find(|site| site.code == "control_unsupported_by_route")
            .expect("the control refusal is registered");
        assert_ne!(site.status, 409, "the sabotage must change the status");
        site.status = 409;
        let findings = native_registry_diff(&changed, REGISTERED_NATIVE_INFERENCE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("not registered")),
            "{findings:?}"
        );
        assert!(
            findings.iter().any(|f| f.contains("no longer exists")),
            "{findings:?}"
        );
        let mut repeated = union.clone();
        repeated.push(union[1]);
        let findings = native_registry_diff(&repeated, REGISTERED_NATIVE_INFERENCE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("listed twice")),
            "{findings:?}"
        );
        let stale = &union[1..];
        let findings = native_registry_diff(stale, REGISTERED_NATIVE_INFERENCE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("no longer exists")),
            "{findings:?}"
        );
    }

    #[test]
    fn lane_bus_refusals_are_registered_in_the_root_registry_and_never_429() {
        let problems =
            lane_bus_registry_diff(&lane_bus_refusal_union(), REGISTERED_LANE_BUS_REFUSALS);
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// Prove the detector: an unregistered site, a 429, a changed status and
    /// a stale row each go red.
    #[test]
    fn lane_bus_root_registration_sabotage_arms_go_red() {
        let union = lane_bus_refusal_union();
        let mut planted = union.clone();
        planted.push(crate::lane_bus::RefusalSite {
            status: 409,
            code: "lane_planted",
            file: "src/lane_bus/registry.rs",
        });
        assert!(
            lane_bus_registry_diff(&planted, REGISTERED_LANE_BUS_REFUSALS)
                .iter()
                .any(|problem| problem.contains("lane_planted")
                    && problem.contains("not registered"))
        );

        let mut throttled = union.clone();
        throttled[0].status = 429;
        let problems = lane_bus_registry_diff(&throttled, REGISTERED_LANE_BUS_REFUSALS);
        assert!(problems.iter().any(|problem| problem.contains("is a 429")));
        assert!(problems
            .iter()
            .any(|problem| problem.contains("no longer exists")));

        let extra: &[(u16, &str, &str)] = &[(410, "lane_gone", "src/lane_bus/http.rs")];
        let stale = [REGISTERED_LANE_BUS_REFUSALS, extra].concat();
        assert!(lane_bus_registry_diff(&union, &stale)
            .iter()
            .any(|problem| problem.contains("lane_gone")));
    }

    // ------------------------------------------------------------------
    // Lanes 2.0 INT-09 ingress refusals (plan lane D4). The ingress manifest
    // renders only the typed `ingress_manifest::IngressRefusal` set through
    // `IngressRefusal::render` (and, for a socket refused at a provider
    // listener's accepted-connection bound before any HTTP parser owns it,
    // the byte-identical `IngressRefusal::raw_http1` in
    // `request_lifecycle::serve`), whose `(status, code)` table is
    // `ingress_manifest::REFUSALS` (pinned to the enum by that module's own
    // test). This root registry pins the table: a new, changed or vanished
    // ingress refusal turns it red until registered here, and a 429 never
    // registers (ingress pressure is not a provider/pool capacity claim).
    // Lanes binding refusals reuse the already-registered `DispatchRefusal`
    // §8 codes (`src/execution_grant.rs` row above) and add no status line;
    // their `capacity_wait` renders record `Local429Reason::LanesBindingWait`.
    // ------------------------------------------------------------------

    const REGISTERED_INGRESS_REFUSALS: &[(u16, &str)] = &[
        (503, "ingress_streams_saturated"),
        (503, "ingress_principal_share"),
        (503, "ingress_bodies_saturated"),
        (503, "ingress_bytes_saturated"),
        (413, "ingress_body_too_large"),
        (408, "ingress_body_timeout"),
        (503, "ingress_parse_saturated"),
        (503, "ingress_parse_timeout"),
        (413, "ingress_parse_too_large"),
        (503, "ingress_connections_saturated"),
    ];

    fn ingress_registry_diff(emitted: &[(u16, &str)], registered: &[(u16, &str)]) -> Vec<String> {
        use std::collections::BTreeSet;
        let mut problems = Vec::new();
        let mut seen = BTreeSet::new();
        for row in emitted {
            if row.0 == 429 {
                problems.push(format!(
                    "ingress refusal {} is a 429; ingress mints no capacity refusal",
                    row.1
                ));
            }
            if !seen.insert(*row) {
                problems.push(format!("ingress refusal {} listed twice", row.1));
            }
            if !registered.contains(row) {
                problems.push(format!(
                    "ingress refusal {row:?} is not registered in REGISTERED_INGRESS_REFUSALS \
                     (src/refusal_taxonomy.rs)"
                ));
            }
        }
        for row in registered {
            if !seen.contains(row) {
                problems.push(format!(
                    "registered ingress refusal {row:?} no longer exists in \
                     ingress_manifest::REFUSALS — remove its row"
                ));
            }
        }
        problems
    }

    #[test]
    fn ingress_refusals_are_registered_in_the_root_registry_and_never_429() {
        let problems = ingress_registry_diff(
            &crate::ingress_manifest::REFUSALS,
            REGISTERED_INGRESS_REFUSALS,
        );
        assert!(problems.is_empty(), "{problems:#?}");
    }

    /// Prove the detector: an unregistered code, a 429 and a stale row each
    /// go red.
    #[test]
    fn ingress_root_registration_sabotage_arms_go_red() {
        let table = crate::ingress_manifest::REFUSALS.to_vec();
        let mut planted = table.clone();
        planted.push((503, "ingress_planted"));
        assert!(ingress_registry_diff(&planted, REGISTERED_INGRESS_REFUSALS)
            .iter()
            .any(
                |problem| problem.contains("ingress_planted") && problem.contains("not registered")
            ));
        let mut throttled = table.clone();
        throttled[0].0 = 429;
        let problems = ingress_registry_diff(&throttled, REGISTERED_INGRESS_REFUSALS);
        assert!(problems.iter().any(|problem| problem.contains("is a 429")));
        assert!(problems
            .iter()
            .any(|problem| problem.contains("no longer exists")));
        let extra: &[(u16, &str)] = &[(410, "ingress_gone")];
        let stale = [REGISTERED_INGRESS_REFUSALS, extra].concat();
        assert!(ingress_registry_diff(&table, &stale)
            .iter()
            .any(|problem| problem.contains("ingress_gone")));
    }

    /// `(module, CONST)` → `(status, code)` for every `RefusalSite` constant
    /// defined in the production text of the three table-owning lane-bus
    /// modules, kept only when that `(status, code)` is in the module's own
    /// `REFUSALS` table.
    fn lane_bus_table_constants() -> BTreeMap<(String, String), (u16, String)> {
        let definition = regex::Regex::new(
            r#"const\s+([A-Z][A-Z0-9_]*)\s*:\s*RefusalSite\s*=\s*RefusalSite\s*\{\s*status:\s*(\d+)\s*,\s*code:\s*"([a-z_]+)""#,
        )
        .unwrap();
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let tables: [(&str, &[crate::lane_bus::RefusalSite]); 6] = [
            ("http", crate::lane_bus::http::REFUSALS),
            ("registry", crate::lane_bus::registry::REFUSALS),
            ("inbox", crate::lane_bus::inbox::REFUSALS),
            ("identity", crate::lane_bus::identity::REFUSALS),
            ("lookup", crate::lane_bus::lookup::REFUSALS),
            ("roles", crate::lane_bus::roles::REFUSALS),
        ];
        let mut constants = BTreeMap::new();
        for (module, table) in tables {
            let source =
                std::fs::read_to_string(root.join(format!("src/lane_bus/{module}.rs"))).unwrap();
            let excluded = cfg_test_module_ranges(&source);
            for captures in definition.captures_iter(&source) {
                let start = captures.get(0).unwrap().start();
                if excluded.iter().any(|range| range.contains(&start))
                    || !is_rust_code_offset(&source, start)
                {
                    continue;
                }
                let status: u16 = captures[2].parse().unwrap();
                let code = captures[3].to_owned();
                if table
                    .iter()
                    .any(|site| site.status == status && site.code == code)
                {
                    constants.insert((module.to_owned(), captures[1].to_owned()), (status, code));
                }
            }
        }
        constants
    }

    /// Every production use of the lane-bus refusal machinery in one file
    /// OUTSIDE src/lane_bus (that module is policed by the lane-local
    /// `lane_bus::refusals` gate): each `lane_bus::refuse(` call must name a
    /// path `[crate::]lane_bus::{http,registry,inbox,identity,lookup,roles}::CONST`
    /// whose constant is in that module's `REFUSALS` table; an inline `RefusalSite {`
    /// literal, a bare `refuse` import or any other first argument is a
    /// finding.
    /// Returns the registered production calls seen and the findings.
    fn lane_bus_refuse_findings(
        relative: &str,
        source: &str,
        constants: &BTreeMap<(String, String), (u16, String)>,
    ) -> (usize, Vec<String>) {
        let call = regex::Regex::new(r"lane_bus\s*::\s*refuse\b").unwrap();
        let argument = regex::Regex::new(
            r"^\s*\(\s*(?:crate\s*::\s*)?lane_bus\s*::\s*(http|registry|inbox|identity|lookup|roles)\s*::\s*([A-Z][A-Z0-9_]*)\s*,",
        )
        .unwrap();
        let literal = regex::Regex::new(r"RefusalSite\s*\{").unwrap();
        let grouped_import = regex::Regex::new(r"lane_bus\s*::\s*\{[^}]*\brefuse\b").unwrap();
        let excluded = cfg_test_module_ranges(source);
        let production = |offset: usize| {
            !excluded.iter().any(|range| range.contains(&offset))
                && is_rust_code_offset(source, offset)
        };
        let mut findings = Vec::new();
        let mut registered = 0;
        for found in call.find_iter(source) {
            if !production(found.start()) {
                continue;
            }
            let rest = &source[found.end()..];
            match argument.captures(rest) {
                Some(captures)
                    if constants
                        .contains_key(&(captures[1].to_owned(), captures[2].to_owned())) =>
                {
                    registered += 1;
                }
                Some(captures) => findings.push(format!(
                    "{relative}: lane_bus::refuse(lane_bus::{}::{}, ..) names no RefusalSite \
                     constant in lane_bus::{}::REFUSALS",
                    &captures[1], &captures[2], &captures[1]
                )),
                None => findings.push(format!(
                    "{relative}: a lane_bus::refuse use whose first argument is not a \
                     lane_bus::{{http,registry,inbox,identity,lookup,roles}}::<CONST> path (an \
                     inline site, a local constant or an imported `refuse`) — register the \
                     site in a lane-bus REFUSALS table and pass that constant"
                )),
            }
        }
        for found in grouped_import.find_iter(source) {
            if production(found.start()) {
                findings.push(format!(
                    "{relative}: a grouped import of lane_bus::refuse — call it by path with a \
                     lane_bus::{{http,registry,inbox,identity,lookup,roles}}::<CONST> first \
                     argument"
                ));
            }
        }
        for found in literal.find_iter(source) {
            if production(found.start()) {
                findings.push(format!(
                    "{relative}: an inline `RefusalSite {{ .. }}` outside src/lane_bus — every \
                     lane-bus refusal is a constant in a lane-bus REFUSALS table"
                ));
            }
        }
        (registered, findings)
    }

    fn lane_bus_refuse_call_sites() -> (usize, Vec<String>) {
        let constants = lane_bus_table_constants();
        let mut calls = 0;
        let mut findings = Vec::new();
        for (dir, base) in scan_roots() {
            for file in rust_files(&dir) {
                let relative = file
                    .strip_prefix(&base)
                    .unwrap()
                    .to_string_lossy()
                    .replace('\\', "/");
                if relative.starts_with("src/lane_bus/") {
                    continue;
                }
                let source = std::fs::read_to_string(&file).unwrap();
                let (registered, found) = lane_bus_refuse_findings(&relative, &source, &constants);
                calls += registered;
                findings.extend(found);
            }
        }
        (calls, findings)
    }

    #[test]
    fn lane_bus_refuse_call_sites_outside_the_module_name_a_registered_table_constant() {
        let (calls, findings) = lane_bus_refuse_call_sites();
        assert!(findings.is_empty(), "{findings:#?}");
        // Non-vacuity: the provider-fallback guard in src/proxy.rs is a real
        // outside-module production emission this scan must have accepted.
        assert!(
            calls >= 1,
            "the scan accepted no production lane_bus::refuse call outside src/lane_bus"
        );
        assert!(lane_bus_table_constants()
            .contains_key(&("http".to_owned(), "CONTROL_ONLY".to_owned())));
    }

    /// Prove the detector on planted non-lane-bus files: an inline site, a
    /// local constant, an unregistered module constant and an imported
    /// `refuse` each go red; a registered constant and test-only or comment
    /// text stay green.
    #[test]
    fn lane_bus_refuse_call_site_scan_sabotage_arms_go_red() {
        let constants = lane_bus_table_constants();
        let scan = |source: &str| lane_bus_refuse_findings("src/planted.rs", source, &constants).1;
        let (accepted, clean) = lane_bus_refuse_findings(
            "src/planted.rs",
            "fn ok() { let _ = crate::lane_bus::refuse(crate::lane_bus::http::CONTROL_ONLY, \"x\"); }\n",
            &constants,
        );
        assert!(clean.is_empty(), "{clean:?}");
        assert_eq!(accepted, 1);
        let inline = scan(
            "fn bad() { let _ = crate::lane_bus::refuse(crate::lane_bus::RefusalSite { status: 429, \
             code: \"lane_x\", file: \"src/proxy.rs\" }, \"x\"); }\n",
        );
        assert!(
            inline
                .iter()
                .any(|finding| finding.contains("first argument")),
            "{inline:?}"
        );
        assert!(
            inline.iter().any(|finding| finding.contains("inline")),
            "{inline:?}"
        );
        let local = scan(
            "const MINE: crate::lane_bus::RefusalSite = crate::lane_bus::http::CONTROL_ONLY;\n\
             fn bad() { let _ = crate::lane_bus::refuse(MINE, \"x\"); }\n",
        );
        assert!(
            local
                .iter()
                .any(|finding| finding.contains("first argument")),
            "{local:?}"
        );
        let unregistered = scan(
            "fn bad() { let _ = crate::lane_bus::refuse(crate::lane_bus::http::NOT_A_SITE, \"x\"); }\n",
        );
        assert!(
            unregistered
                .iter()
                .any(|finding| finding.contains("NOT_A_SITE")),
            "{unregistered:?}"
        );
        let imported = scan("use crate::lane_bus::refuse;\nfn bad() {}\n");
        assert!(!imported.is_empty(), "an imported refuse escaped the scan");
        let grouped = scan("use crate::lane_bus::{refuse, LaneTrace};\nfn bad() {}\n");
        assert!(
            grouped
                .iter()
                .any(|finding| finding.contains("grouped import")),
            "{grouped:?}"
        );
        assert!(scan(
            "// crate::lane_bus::refuse(RefusalSite { status: 409 })\n#[cfg(test)]\nmod tests {\n    \
             fn t() { let _ = crate::lane_bus::refuse(crate::lane_bus::RefusalSite { status: 409, \
             code: \"x\", file: \"y\" }, \"x\"); }\n}\n"
        )
        .is_empty());
    }

    // ------------------------------------------------------------------
    // Source-scan helpers, adapted from the proven structural scanner in
    // `tests/v2_p8_surge_consult_tripwire.rs` (the DEF-567 lesson baked in).
    // ------------------------------------------------------------------

    /// Recursive `*.rs` listing under `dir` (no external walker dependency).
    fn rust_files(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    out.push(path);
                }
            }
        }
        out
    }

    /// Byte ranges of directly `#[cfg(test)]`-gated modules. Markers must
    /// begin a source line (apart from whitespace), and every range ends at
    /// that module's matching brace; later source is never discarded.
    fn cfg_test_module_ranges(source: &str) -> Vec<std::ops::Range<usize>> {
        const ATTRIBUTE: &str = "#[cfg(test)]";
        let mut ranges = Vec::new();
        for (attribute_start, _) in source.match_indices(ATTRIBUTE) {
            let line_start = source[..attribute_start]
                .rfind('\n')
                .map_or(0, |newline| newline + 1);
            if !source[line_start..attribute_start].trim().is_empty()
                || !is_rust_code_offset(source, attribute_start)
            {
                continue;
            }

            let mut cursor = attribute_start + ATTRIBUTE.len();
            cursor = skip_ascii_whitespace(source, cursor);
            if !source[cursor..].starts_with("mod") {
                continue;
            }
            cursor += "mod".len();
            if !source
                .as_bytes()
                .get(cursor)
                .is_some_and(u8::is_ascii_whitespace)
            {
                continue;
            }
            cursor = skip_ascii_whitespace(source, cursor);
            let name_start = cursor;
            while source
                .as_bytes()
                .get(cursor)
                .is_some_and(|byte| byte.is_ascii_alphanumeric() || *byte == b'_')
            {
                cursor += 1;
            }
            if cursor == name_start {
                continue;
            }
            cursor = skip_ascii_whitespace(source, cursor);
            if source.as_bytes().get(cursor) != Some(&b'{') {
                continue;
            }
            let close = matching_rust_brace(source, cursor).unwrap_or_else(|| {
                panic!("unterminated cfg(test) module at byte {attribute_start}")
            });
            ranges.push(attribute_start..close + 1);
        }
        ranges
    }

    /// Whether `target` is ordinary Rust source rather than bytes inside a
    /// comment or literal.
    fn is_rust_code_offset(source: &str, target: usize) -> bool {
        let bytes = source.as_bytes();
        let mut cursor = 0usize;
        while cursor < target {
            let next = match bytes[cursor] {
                b'/' if bytes.get(cursor + 1) == Some(&b'/') => {
                    let mut end = cursor + 2;
                    while end < bytes.len() && bytes[end] != b'\n' {
                        end += 1;
                    }
                    end
                }
                b'/' if bytes.get(cursor + 1) == Some(&b'*') => {
                    skip_nested_block_comment(bytes, cursor + 2).unwrap_or(bytes.len())
                }
                b'r' => raw_string_end(bytes, cursor).unwrap_or(cursor + 1),
                b'"' => quoted_string_end(bytes, cursor).unwrap_or(bytes.len()),
                b'\'' => char_literal_end(source, cursor).unwrap_or(cursor + 1),
                _ => cursor + 1,
            };
            if next > target {
                return false;
            }
            cursor = next;
        }
        cursor == target
    }

    fn skip_ascii_whitespace(source: &str, mut cursor: usize) -> usize {
        while source
            .as_bytes()
            .get(cursor)
            .is_some_and(u8::is_ascii_whitespace)
        {
            cursor += 1;
        }
        cursor
    }

    /// Match a Rust block while ignoring braces in comments and literals.
    fn matching_rust_brace(source: &str, open: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        let mut cursor = open;
        let mut depth = 0usize;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'/' if bytes.get(cursor + 1) == Some(&b'/') => {
                    cursor += 2;
                    while cursor < bytes.len() && bytes[cursor] != b'\n' {
                        cursor += 1;
                    }
                }
                b'/' if bytes.get(cursor + 1) == Some(&b'*') => {
                    cursor = skip_nested_block_comment(bytes, cursor + 2)?;
                }
                b'r' => {
                    if let Some(end) = raw_string_end(bytes, cursor) {
                        cursor = end;
                    } else {
                        cursor += 1;
                    }
                }
                b'"' => cursor = quoted_string_end(bytes, cursor)?,
                b'\'' => {
                    if let Some(end) = char_literal_end(source, cursor) {
                        cursor = end;
                    } else {
                        // A lifetime (`'a`, `'static`) is not a quoted literal.
                        cursor += 1;
                    }
                }
                b'{' => {
                    depth += 1;
                    cursor += 1;
                }
                b'}' => {
                    depth = depth.checked_sub(1)?;
                    if depth == 0 {
                        return Some(cursor);
                    }
                    cursor += 1;
                }
                _ => cursor += 1,
            }
        }
        None
    }

    fn skip_nested_block_comment(bytes: &[u8], mut cursor: usize) -> Option<usize> {
        let mut depth = 1usize;
        while cursor < bytes.len() {
            if bytes.get(cursor..cursor + 2) == Some(b"/*") {
                depth += 1;
                cursor += 2;
            } else if bytes.get(cursor..cursor + 2) == Some(b"*/") {
                depth -= 1;
                cursor += 2;
                if depth == 0 {
                    return Some(cursor);
                }
            } else {
                cursor += 1;
            }
        }
        None
    }

    fn quoted_string_end(bytes: &[u8], mut cursor: usize) -> Option<usize> {
        cursor += 1;
        while cursor < bytes.len() {
            match bytes[cursor] {
                b'\\' => cursor = cursor.checked_add(2)?,
                b'"' => return Some(cursor + 1),
                _ => cursor += 1,
            }
        }
        None
    }

    /// Return the byte after a raw string delimiter, starting at its `r`.
    fn raw_string_end(bytes: &[u8], start: usize) -> Option<usize> {
        let mut delimiter = start + 1;
        let mut hashes = 0usize;
        while bytes.get(delimiter) == Some(&b'#') {
            hashes += 1;
            delimiter += 1;
        }
        if bytes.get(delimiter) != Some(&b'"') {
            return None;
        }
        let mut cursor = delimiter + 1;
        while cursor < bytes.len() {
            if bytes[cursor] == b'"'
                && bytes.get(cursor + 1..cursor + 1 + hashes) == Some(&bytes[start + 1..delimiter])
            {
                return Some(cursor + 1 + hashes);
            }
            cursor += 1;
        }
        None
    }

    /// Recognize only real character literals, not lifetimes.
    fn char_literal_end(source: &str, start: usize) -> Option<usize> {
        let bytes = source.as_bytes();
        let first = *bytes.get(start + 1)?;
        let close = if first == b'\\' {
            match *bytes.get(start + 2)? {
                b'u' if bytes.get(start + 3) == Some(&b'{') => {
                    let relative = source[start + 4..].find('}')?;
                    start + 4 + relative + 1
                }
                b'x' => start + 5,
                _ => start + 3,
            }
        } else {
            let scalar = source[start + 1..].chars().next()?;
            start + 1 + scalar.len_utf8()
        };
        (bytes.get(close) == Some(&b'\'')).then_some(close + 1)
    }

    // ------------------------------------------------------------------
    // Platform lane-message refusals (Lanes 2.0 Round 1 E1, TI §6 INT-07):
    // "every new 4xx is registered in the root refusal registry". The
    // platform crate is not a dependency of this one (the RC dependency
    // direction), so the table is read from the route module's SOURCE: every
    // `const NAME: RefusalSite = (status, "reason");` in its production half
    // must be listed in its `REFUSALS` table and registered here, every row
    // here must still be defined there, no row is a 429, and no handler
    // renders an inline `(status, "reason")` tuple past the table.
    // ------------------------------------------------------------------

    const PLATFORM_LANE_MESSAGES_FILE: &str = "crates/throttle-platform/src/http/lane_messages.rs";

    /// Every platform lane-message refusal `(status, reason)`, exactly once.
    const REGISTERED_PLATFORM_LANE_MESSAGE_REFUSALS: &[(u16, &str)] = &[
        (401, "lane_auth_required"),
        (400, "lane_message_invalid"),
        (400, "lane_operation_invalid"),
        (403, "lane_not_recipient"),
        (404, "lane_message_unknown"),
        (404, "lane_operation_unknown"),
        (409, "lane_inbox_full"),
        (409, "lane_operation_conflict"),
        (410, "lane_message_expired"),
        (410, "lane_operation_expired"),
        (413, "lane_message_too_large"),
        (503, "lane_messages_not_composed"),
        (503, "lane_messages_unavailable"),
    ];

    /// The `(status, reason)` sites the route module defines, each checked
    /// to be listed in its `REFUSALS` table; a problem string per violation.
    fn platform_lane_message_sites(source: &str) -> (Vec<(u16, String)>, Vec<String>) {
        let production = source.split("#[cfg(test)]").next().unwrap_or_default();
        let mut problems = Vec::new();
        let table = production
            .find("pub const REFUSALS: &[RefusalSite] = &[")
            .map(|start| &production[start..])
            .and_then(|rest| rest.find("];").map(|end| &rest[..end]))
            .unwrap_or_default();
        if table.is_empty() {
            problems.push("the route module has no `REFUSALS` table".to_owned());
        }
        if production.contains("refuse((") {
            problems.push("a handler renders an inline refusal tuple past the table".to_owned());
        }
        let definition =
            regex::Regex::new(r#"const ([A-Z_]+): RefusalSite = \((\d{3}), "([a-z_]+)"\);"#)
                .expect("the definition pattern compiles");
        let mut sites = Vec::new();
        for capture in definition.captures_iter(production) {
            let name = &capture[1];
            if !table.contains(&format!("    {name},")) {
                problems.push(format!("refusal {name} is defined but not in REFUSALS"));
            }
            let status: u16 = capture[2].parse().expect("three digits");
            sites.push((status, capture[3].to_owned()));
        }
        (sites, problems)
    }

    fn platform_lane_message_diff(
        emitted: &[(u16, String)],
        registered: &[(u16, &str)],
    ) -> Vec<String> {
        let mut problems = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for (status, reason) in emitted {
            if *status == 429 {
                problems.push(format!("platform lane-message refusal {reason} is a 429"));
            }
            if !seen.insert((*status, reason.as_str())) {
                problems.push(format!(
                    "platform lane-message refusal {reason} listed twice"
                ));
            }
            if !registered.contains(&(*status, reason.as_str())) {
                problems.push(format!(
                    "platform lane-message refusal ({status}, {reason}) is not registered in \
                     REGISTERED_PLATFORM_LANE_MESSAGE_REFUSALS (src/refusal_taxonomy.rs)"
                ));
            }
        }
        for row in registered {
            if !seen.contains(row) {
                problems.push(format!(
                    "registered platform lane-message refusal {row:?} no longer exists in \
                     {PLATFORM_LANE_MESSAGES_FILE} — remove its row"
                ));
            }
        }
        problems
    }

    fn platform_lane_messages_source() -> String {
        std::fs::read_to_string(workspace_root().join(PLATFORM_LANE_MESSAGES_FILE))
            .expect("the platform lane-message route module exists")
    }

    #[test]
    fn platform_lane_message_refusals_are_registered_in_the_root_registry_and_never_429() {
        let (sites, mut problems) = platform_lane_message_sites(&platform_lane_messages_source());
        problems.extend(platform_lane_message_diff(
            &sites,
            REGISTERED_PLATFORM_LANE_MESSAGE_REFUSALS,
        ));
        assert!(problems.is_empty(), "{problems:#?}");
        assert_eq!(sites.len(), REGISTERED_PLATFORM_LANE_MESSAGE_REFUSALS.len());
    }

    /// Prove the detector: a defined-but-unlisted site, an unregistered
    /// site, a 429, an inline tuple and a stale row each go red.
    #[test]
    fn platform_lane_message_root_registration_sabotage_arms_go_red() {
        let source = platform_lane_messages_source();
        let unlisted = source.replacen(
            "const UNAVAILABLE: RefusalSite",
            "const PLANTED: RefusalSite = (409, \"lane_planted\");\nconst UNAVAILABLE: RefusalSite",
            1,
        );
        let (sites, problems) = platform_lane_message_sites(&unlisted);
        assert!(problems
            .iter()
            .any(|problem| problem.contains("PLANTED is defined but not in REFUSALS")));
        assert!(
            platform_lane_message_diff(&sites, REGISTERED_PLATFORM_LANE_MESSAGE_REFUSALS)
                .iter()
                .any(|problem| problem.contains("lane_planted")
                    && problem.contains("not registered"))
        );

        let throttled = source.replacen(
            "(409, \"lane_inbox_full\")",
            "(429, \"lane_inbox_full\")",
            1,
        );
        let (sites, _) = platform_lane_message_sites(&throttled);
        let problems =
            platform_lane_message_diff(&sites, REGISTERED_PLATFORM_LANE_MESSAGE_REFUSALS);
        assert!(problems.iter().any(|problem| problem.contains("is a 429")));
        assert!(problems
            .iter()
            .any(|problem| problem.contains("no longer exists")));

        let inline = source.replacen(
            "refuse(MESSAGE_INVALID,",
            "refuse((400, \"lane_inline\"),",
            1,
        );
        let (_, problems) = platform_lane_message_sites(&inline);
        assert!(problems
            .iter()
            .any(|problem| problem.contains("inline refusal tuple")));

        let (sites, _) = platform_lane_message_sites(&source);
        let extra: &[(u16, &str)] = &[(410, "lane_gone")];
        let stale = [REGISTERED_PLATFORM_LANE_MESSAGE_REFUSALS, extra].concat();
        assert!(platform_lane_message_diff(&sites, &stale)
            .iter()
            .any(|problem| problem.contains("lane_gone")));
    }

    // ------------------------------------------------------------------
    // BEY-7181: Codex-route local 429 kinds.
    // ------------------------------------------------------------------

    fn window_exhausted(reset_secs: u64, updated_ms: u64) -> crate::state::RateLimitInfo {
        crate::state::RateLimitInfo {
            utilization_5h: Some(1.0),
            status_5h: Some("rejected".to_owned()),
            reset_5h: Some(reset_secs),
            updated_ms,
            ..Default::default()
        }
    }

    #[test]
    fn codex_usage_limit_needs_fresh_exhaustion_on_every_eligible_account() {
        let now = 1_800_000_000_000u64;
        let one = window_exhausted(1_800_003_600, now);
        let two = window_exhausted(1_800_007_200, now - 60_000);
        assert_eq!(
            codex_pool_usage_limit_reset([Some(&one), Some(&two)], now),
            Some(1_800_003_600),
            "the earliest reset of a wholly exhausted pool"
        );
        let stale = window_exhausted(1_800_007_200, now - CODEX_WINDOW_EVIDENCE_FRESH_MS - 1);
        let future = window_exhausted(1_800_007_200, now + 1);
        let healthy = crate::state::RateLimitInfo {
            updated_ms: now,
            ..Default::default()
        };
        for other in [None, Some(&stale), Some(&future), Some(&healthy)] {
            assert_eq!(codex_pool_usage_limit_reset([Some(&one), other], now), None);
        }
        let empty: [Option<&crate::state::RateLimitInfo>; 0] = [];
        assert_eq!(codex_pool_usage_limit_reset(empty, now), None);
    }

    #[test]
    fn codex_local_429_kinds_state_observed_truth() {
        let now = 1_800_000_000_000u64;
        let horizon = Some(now + 120_000);
        // Usage limit only with whole-pool evidence and a pooled-exhaustion reason.
        let usage = CodexLocalRefusal::classify(
            Local429Reason::AllCooling,
            now,
            horizon,
            5,
            Some(1_800_003_600),
        );
        assert_eq!(usage.kind, CodexRefusalKind::UsageLimitReached);
        assert_eq!(usage.retry_after_secs, Some(3_600));
        assert_eq!(usage.resets_at_secs, Some(1_800_003_600));
        assert!(!usage.should_retry());
        let body = usage.body();
        assert_eq!(body["error"]["type"], "usage_limit_reached");
        assert_eq!(body["error"]["code"], "usage_limit_reached");
        assert_eq!(body["error"]["resets_at"], 1_800_003_600u64);
        assert_eq!(body["error"]["reason"], "all_cooling");
        assert_eq!(body["type"], "error");
        // A provider prohibition is sent uncapped, never the 30 s clamp.
        for reason in [
            Local429Reason::AllCooling,
            Local429Reason::StrictBindingBenched,
        ] {
            let wait = CodexLocalRefusal::classify(reason, now, horizon, 30, None);
            assert_eq!(wait.kind, CodexRefusalKind::CapacityWait);
            assert_eq!(wait.retry_after_secs, Some(120));
            assert!(wait.should_retry());
            assert_eq!(wait.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(wait.body()["error"]["type"], "rate_limit_error");
            assert_eq!(wait.body()["error"]["code"], "capacity_wait");
            assert_eq!(wait.body()["error"]["retry_after_seconds"], 120u64);
        }
        // A model-lane-dry pool is a model outcome, never capacity (DEF-627,
        // BEY-7181 review): terminal 404 `model_not_found`, no Retry-After and
        // no reset, even when a horizon or a whole-pool reset is passed.
        let model = CodexLocalRefusal::classify(
            Local429Reason::ModelEntitlement,
            now,
            horizon,
            30,
            Some(1_800_003_600),
        );
        assert_eq!(
            model,
            CodexLocalRefusal::model_not_found(Local429Reason::ModelEntitlement)
        );
        for (refusal, reason) in [
            (model, "model_entitlement"),
            (
                CodexLocalRefusal::model_not_found(Local429Reason::StrictBindingBenched),
                "strict_binding_benched",
            ),
        ] {
            assert_eq!(refusal.kind, CodexRefusalKind::ModelNotFound);
            assert_eq!(refusal.retry_after_secs, None);
            assert_eq!(refusal.resets_at_secs, None);
            assert!(!refusal.should_retry());
            assert_eq!(refusal.status(), axum::http::StatusCode::NOT_FOUND);
            let body = refusal.body();
            assert_eq!(body["type"], "error");
            assert_eq!(body["error"]["type"], "invalid_request_error");
            assert_eq!(body["error"]["code"], "model_not_found");
            assert_eq!(body["error"]["param"], "model");
            assert_eq!(body["error"]["reason"], reason);
            assert!(body["error"].get("retry_after_seconds").is_none());
            assert!(body["error"].get("resets_at").is_none());
        }
        // Rounded up, at least one second, and bounded by the sanity ceiling.
        let soon = CodexLocalRefusal::classify(
            Local429Reason::AllCooling,
            now,
            Some(now + 1_001),
            5,
            None,
        );
        assert_eq!(soon.retry_after_secs, Some(2));
        let far =
            CodexLocalRefusal::classify(Local429Reason::AllCooling, now, Some(u64::MAX), 5, None);
        assert_eq!(far.retry_after_secs, Some(CODEX_RETRY_AFTER_MAX_SECS));
        // A spent local budget is terminal: no Retry-After, no retry hint.
        let deadline =
            CodexLocalRefusal::classify(Local429Reason::AttemptBudget, now, horizon, 5, None);
        assert_eq!(deadline.kind, CodexRefusalKind::LocalDeadline);
        assert_eq!(deadline.retry_after_secs, None);
        assert!(!deadline.should_retry());
        assert!(deadline.body()["error"]
            .get("retry_after_seconds")
            .is_none());
        assert_eq!(deadline.body()["error"]["code"], "local_deadline_exceeded");
        // Unknown provider state keeps the local backoff and says so.
        let unknown =
            CodexLocalRefusal::classify(Local429Reason::ProviderExhausted, now, None, 5, None);
        assert_eq!(unknown.kind, CodexRefusalKind::CapacityUnknown);
        assert_eq!(unknown.retry_after_secs, Some(5));
        // Local saturation is a bounded wait on the local backoff; a past
        // horizon is not a horizon.
        for reason in [
            Local429Reason::AdmissionSaturatedSweepEmpty,
            Local429Reason::StrictBindingBusy,
            Local429Reason::QueueOverload,
            Local429Reason::OverflowBusy,
        ] {
            let local = CodexLocalRefusal::classify(reason, now, Some(now), 3, None);
            assert_eq!(local.kind, CodexRefusalKind::CapacityWait, "{reason:?}");
            assert_eq!(local.retry_after_secs, Some(3));
        }
        // Paid-lane policy keeps its 60 s and is never a usage limit.
        for reason in [
            Local429Reason::OverflowUnpriced,
            Local429Reason::OverflowOverBudget,
        ] {
            let paid = CodexLocalRefusal::classify(reason, now, horizon, 60, Some(1_800_003_600));
            assert_eq!(paid.kind, CodexRefusalKind::PaidLanePolicy);
            assert_eq!(paid.retry_after_secs, Some(60));
            assert_eq!(paid.body()["error"]["code"], "paid_lane_policy");
        }
        // Admission saturation never claims a usage limit, even on a dry pool.
        let saturated = CodexLocalRefusal::classify(
            Local429Reason::AdmissionSaturatedSweepEmpty,
            now,
            None,
            5,
            Some(1_800_003_600),
        );
        assert_eq!(saturated.kind, CodexRefusalKind::CapacityWait);
        // The shared queue mint rendered at the route boundary.
        let queue = CodexLocalRefusal::local_wait(3);
        assert_eq!(queue.kind, CodexRefusalKind::CapacityWait);
        assert_eq!(queue.reason, None);
        assert!(queue.body()["error"].get("reason").is_none());
        assert_eq!(queue.retry_after_secs, Some(3));
        // Only the model outcome leaves the 429 status or carries `param`.
        for refusal in [usage, deadline, unknown, saturated, queue] {
            assert_eq!(refusal.status(), axum::http::StatusCode::TOO_MANY_REQUESTS);
            assert!(refusal.body()["error"].get("param").is_none());
        }
    }

    #[test]
    fn codex_mint_blockers_keep_model_benches_out_of_the_capacity_horizon() {
        let now = 1_800_000_000_000u64;
        let bench = now + 30 * 60_000;
        let benched = CodexMintAccount {
            model_bench_until_ms: bench,
            capacity_until_ms: 0,
        };
        // Every account benched for the model: a model outcome, also when a
        // benched account is cooling too (capacity cannot serve the model).
        assert_eq!(
            codex_mint_blockers([benched, benched], now),
            CodexMintBlockers::ModelOnly
        );
        let benched_and_cooling = CodexMintAccount {
            model_bench_until_ms: bench,
            capacity_until_ms: now + 7_200_000,
        };
        assert_eq!(
            codex_mint_blockers([benched, benched_and_cooling], now),
            CodexMintBlockers::ModelOnly
        );
        // A mixed pool keeps the capacity horizon of the unbenched account
        // only, never the model bench.
        let cooling = CodexMintAccount {
            model_bench_until_ms: 0,
            capacity_until_ms: now + 120_000,
        };
        assert_eq!(
            codex_mint_blockers([benched, cooling], now),
            CodexMintBlockers::Capacity {
                horizon_ms: Some(now + 120_000)
            }
        );
        let later = CodexMintAccount {
            model_bench_until_ms: 0,
            capacity_until_ms: now + 600_000,
        };
        assert_eq!(
            codex_mint_blockers([later, benched_and_cooling, cooling], now),
            CodexMintBlockers::Capacity {
                horizon_ms: Some(now + 120_000)
            },
            "the soonest unbenched capacity recovery; a benched account's cooldown is not one"
        );
        // An unbenched account with no horizon (tried, saturated) leaves a
        // capacity outcome with no horizon; an expired bench is no bench.
        let idle = CodexMintAccount::default();
        assert_eq!(
            codex_mint_blockers([benched, idle], now),
            CodexMintBlockers::Capacity { horizon_ms: None }
        );
        let expired = CodexMintAccount {
            model_bench_until_ms: now,
            capacity_until_ms: now,
        };
        assert_eq!(
            codex_mint_blockers([expired], now),
            CodexMintBlockers::Capacity { horizon_ms: None }
        );
        // An empty scope is never a model outcome.
        let empty: [CodexMintAccount; 0] = [];
        assert_eq!(
            codex_mint_blockers(empty, now),
            CodexMintBlockers::Capacity { horizon_ms: None }
        );
    }

    // ------------------------------------------------------------------
    // Team usage route refusals (`GET /hv.inference/1/usage/team`, team
    // wave PR 8, BEY-7686): `(status, code, file)`, one status per code,
    // pinned here as the native route's are. `usage_window_too_wide` is the
    // one new word, minted in Throttle's taxonomy (Integration's ruling: the
    // shared constant belongs in `hv_contracts::refusal`, which does not carry
    // it yet); the others are existing words. Never a 429.
    // ------------------------------------------------------------------

    /// Every team usage refusal `(status, code, file)`, exactly once.
    const REGISTERED_TEAM_USAGE_REFUSALS: &[(u16, &str, &str)] = &[
        (
            400,
            "usage_window_too_wide",
            "src/native_inference/usage.rs",
        ),
        (
            400,
            "native_request_invalid",
            "src/native_inference/usage.rs",
        ),
        (404, "not_found", "src/native_inference/usage.rs"),
        (
            415,
            "native_media_type_required",
            "src/native_inference/usage.rs",
        ),
        (503, "unreachable", "src/native_inference/usage.rs"),
    ];

    #[test]
    fn team_usage_refusals_are_registered_in_the_root_registry_and_never_429() {
        let problems = native_registry_diff(
            crate::native_inference::usage::USAGE_REFUSALS,
            REGISTERED_TEAM_USAGE_REFUSALS,
        );
        assert!(problems.is_empty(), "{problems:#?}");
    }

    #[test]
    fn team_usage_registration_sabotage_arms_go_red() {
        use crate::native_inference::NativeRefusalRow;
        let union: Vec<NativeRefusalRow> = crate::native_inference::usage::USAGE_REFUSALS.to_vec();
        let mut planted = union.clone();
        planted.push(NativeRefusalRow {
            status: 400,
            code: "usage_planted",
            file: "src/native_inference/usage.rs",
            retryability: crate::native_inference::NativeRetryability::Final,
        });
        let findings = native_registry_diff(&planted, REGISTERED_TEAM_USAGE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("usage_planted")),
            "{findings:?}"
        );
        let mut capacity = union.clone();
        capacity[0].status = 429;
        let findings = native_registry_diff(&capacity, REGISTERED_TEAM_USAGE_REFUSALS);
        assert!(
            findings.iter().any(|f| f.contains("is a 429")),
            "{findings:?}"
        );
    }
}
