//! `PlanHealth` — the single per-account health verdict.
//!
//! One enum, one derivation, one owner. The monitor TUI, the CLI, the control
//! snapshot and the alert emitter all read this; there is deliberately no second
//! opinion anywhere.
//!
//! **This is a PURE LEAF module.** It performs no I/O, reads no clock, and
//! depends on nothing in `state.rs`, `proxy.rs`, or the v2 control plane. Its
//! inputs are the plain-data [`AccountFacts`] / [`WindowFacts`] structs defined
//! below, which callers (today `state.rs` and the `/status` body builder)
//! construct from their own types. Keeping the dependency arrow pointing *into*
//! this module is what makes the whole verdict table-testable with no daemon,
//! and it keeps serving authority explicit: nothing here
//! names a `control::` path, so a serve file may call it freely.
//!
//! # The defects this module exists to close
//!
//! **D4 — `available` is a routing predicate, not plan health.** The legacy
//! `StateStore::is_exhausted` requires `status == "exhausted"` *and* a future
//! reset. Seven live Claude plans sit at `7d 0% left` while the provider header
//! still says `allowed`, so they print `✓ available` and route traffic that
//! cannot succeed. [`derive`] fixes this by treating a window as exhausted when
//! **either** `utilization >= 0.995` **or** `status == "exhausted"` holds, in
//! both cases with a future reset. See
//! [`weekly_exhausted_when_utilization_is_full_but_status_says_allowed_d4`].
//!
//! **D1 — a dead subscription renders as the healthiest account.** Nothing in
//! the legacy state model records a persistent hard failure, so an account that
//! has returned `403 subscription may have lapsed` continuously for four days
//! shows the highest apparent headroom in the fleet. [`AccountFailureTrack`]
//! records the failure, and [`derive`] refuses to return [`PlanHealth::Live`]
//! for any account carrying a live hard-403 track.
//!
//! **D3 — 403 loses its cause.** [`classify_reason`] splits the single
//! `"unauthorized"` bucket that `state.rs::normalize_reason_class` returns today
//! into the five outcomes the design names, so a billing lapse, an org block and
//! a Cloudflare edge block stop being indistinguishable downstream.
//!
//! # Two deliberate design decisions, recorded here because they are not obvious
//!
//! 1. **Host beats body for a 403.** A non-Anthropic 403 classifies as
//!    `edge_blocked` *before* any keyword match on the body. A Cloudflare block
//!    page routinely contains the phrase "you do not have permission to access",
//!    which would otherwise promote an infrastructure block to `org_blocked`;
//!    and an arbitrary third-party edge body must never be able to promote
//!    itself to `billing_suspended`, which is the only class that emails the
//!    operator.
//!
//! 2. **[`PlanHealth::EdgeBlocked`] carries every *hard* non-billing 403, not
//!    just the Cloudflare one.** The design's enum has one "blocked" variant. If
//!    `org_blocked` and `forbidden_other` fell through to
//!    [`PlanHealth::Live`] once their cooldown lapsed, D1 would be reintroduced
//!    for two of the four 403 classes — a persistently-403ing account would once
//!    again render as healthy. The variant therefore means "blocked by a hard
//!    403 that is not an operator-actionable renewal"; the accompanying evidence
//!    string (built by the renderer from [`AccountFailureTrack::class`]) says
//!    *which* block it is. Only `billing_suspended` reaches
//!    [`PlanHealth::BillingSuspended`], so only a renewal the operator can
//!    actually perform can trigger an email.

use serde::{Deserialize, Serialize};

/// A hard 403 seen within this window is treated as still blocking even when no
/// account-wide cooldown is pending. Chosen to cover the longest 403 cooldown
/// the serve path sets today (the Anthropic 30-minute block); the Cloudflare
/// edge path sets 5 minutes, so it is comfortably covered too.
pub const HARD_403_FRESH_MS: u64 = 30 * 60 * 1000;

/// Consecutive `billing_suspended` 403s required before the verdict escalates
/// from "blocked" to "the subscription has lapsed". Three, so that a single
/// transient provider blip can never generate a renewal email.
pub const BILLING_SUSPENDED_MIN_CONSECUTIVE: u32 = 3;

/// Consecutive `unauthorized` (401) failures required before the verdict
/// escalates to [`PlanHealth::ReauthRequired`] on the strength of the failure
/// track alone. The `auth_failed` flag short-circuits this.
pub const REAUTH_MIN_CONSECUTIVE: u32 = 3;

/// Window utilization at or above which a window counts as exhausted regardless
/// of what the provider's `status` field claims. **This is the D4 fix**: the
/// provider reports `allowed` at `utilization = 1.0`, and the legacy predicate
/// believed it.
pub const EXHAUSTED_UTILIZATION: f64 = 0.995;

// --- Capacity-flag detection (shadow-limit: "at capacity" despite headroom) ---

/// Minimum Codex attempts an account needs in the flag window before its
/// refusal rate is trusted. Below this the sample is too small to flag.
pub const FLAG_MIN_SAMPLES: u32 = 8;

/// Absolute refusal-rate floor for a flag (0.0..=1.0).
pub const FLAG_ABS_RATE: f64 = 0.40;

/// The account's refusal rate must exceed the fleet's by at least this factor.
/// This relative arm is the interlock against a fleet-wide provider incident:
/// when the whole fleet is failing the fleet rate is high, so `2x fleet` is a
/// high bar and no account is flagged unless it is markedly worse than an
/// already-bad fleet.
pub const FLAG_FLEET_MULTIPLE: f64 = 2.0;

/// Only an account with 7-day utilization below this can be flagged. A
/// genuinely exhausted account (near its weekly cap) is `WeeklyExhausted`, not
/// flagged — the flag is specifically "refused WHILE it still has headroom".
pub const FLAG_MAX_UTIL_7D: f64 = 0.85;

/// Trailing window (seconds) over which the refusal rate is measured.
pub const FLAG_WINDOW_SECS: u64 = 3600;

/// How long the serve path benches a freshly-flagged account so the router
/// stops selecting it. `extend_cooldown` only lengthens, so repeated flags keep
/// it out; it recovers automatically once the flag clears and the cool expires.
pub const FLAG_QUARANTINE_MS: u64 = 5 * 60 * 1000;

/// How severe a verdict is, for renderers and for the alert payload's
/// `"severity"` field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// The plan cannot serve and needs an operator action.
    Critical,
    /// The plan cannot serve right now, but recovers on its own.
    Warning,
    /// Healthy, or no evidence either way.
    Info,
}

impl Severity {
    /// Wire/render form: `"critical"` | `"warning"` | `"info"`.
    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::Warning => "warning",
            Severity::Info => "info",
        }
    }
}

/// The single per-account health verdict.
///
/// **Variant order is the severity order and is load-bearing.** `derive(Ord)`
/// makes an ascending sort a worst-first sort, so renderers never need an ad-hoc
/// comparator. [`PlanHealth::Unknown`] is deliberately **last**: absent evidence
/// is not good news, but it must never outrank a verdict backed by a real
/// observed fault.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum PlanHealth {
    /// A persistent `billing_suspended` 403 — the subscription has lapsed and
    /// only the operator can fix it. The single email-triggering verdict.
    BillingSuspended {
        /// Epoch-ms of the first failure in the current run.
        since_ms: u64,
        /// Consecutive failures in the current run.
        hits: u32,
    },
    /// Credentials are dead: re-authorization is required.
    ReauthRequired,
    /// Blocked by a hard 403 that is not an operator-actionable renewal — a
    /// Cloudflare edge block, an org/permission block, or an unrecognised
    /// persistent 403. Infrastructure or access, not plan economics. See the
    /// module docs, decision 2, for why all three share one variant.
    EdgeBlocked {
        /// Epoch-ms the account is cooling until; `0` when no cooldown is set
        /// and the verdict rests on failure freshness alone.
        until_ms: u64,
    },
    /// Account-specific capacity flag: the account refuses at a rate far above
    /// the fleet while it still has weekly headroom — the "at capacity despite
    /// available allowance" shadow-limit. Transient; clears when the provider
    /// stops flagging. Benched by the serve path so the router stops feeding it,
    /// which distinguishes it from `WeeklyExhausted` (out of quota) and from
    /// `EdgeBlocked` (a hard 403/auth block).
    CapacityFlagged {
        /// Epoch-ms the account is benched until; `0` when the verdict rests on
        /// the refusal rate alone.
        until_ms: u64,
    },
    /// The 7-day (weekly) window is spent. Outranks a spent 5-hour window
    /// because it is the one that takes days rather than hours to return.
    WeeklyExhausted {
        /// Seconds until the weekly window resets.
        reset_secs: u64,
    },
    /// The 5-hour window is spent.
    FiveHourExhausted {
        /// Seconds until the 5-hour window resets.
        reset_secs: u64,
    },
    /// Transient cooldown — backoff, quarantine, or a soft failure. Recovers
    /// without operator action.
    Warming {
        /// Epoch-ms the account is cooling until.
        until_ms: u64,
    },
    /// Serving, with provider evidence to back the claim.
    Live,
    /// No provider evidence at all. A real state, not a default: an
    /// API-overflow account reports no provider windows and must say so rather
    /// than claim health.
    Unknown,
}

impl PlanHealth {
    /// Short uppercase label for a fixed-width table cell.
    pub fn label(&self) -> &'static str {
        match self {
            PlanHealth::BillingSuspended { .. } => "BILLING SUSPENDED",
            PlanHealth::ReauthRequired => "REAUTH REQUIRED",
            PlanHealth::EdgeBlocked { .. } => "EDGE BLOCKED",
            PlanHealth::CapacityFlagged { .. } => "CAPACITY FLAGGED",
            PlanHealth::WeeklyExhausted { .. } => "WEEKLY EXHAUSTED",
            PlanHealth::FiveHourExhausted { .. } => "5H EXHAUSTED",
            PlanHealth::Warming { .. } => "WARMING",
            PlanHealth::Live => "LIVE",
            PlanHealth::Unknown => "UNKNOWN",
        }
    }

    /// Severity band for renderers and the alert payload.
    pub fn severity(&self) -> Severity {
        match self {
            PlanHealth::BillingSuspended { .. }
            | PlanHealth::ReauthRequired
            | PlanHealth::EdgeBlocked { .. } => Severity::Critical,
            PlanHealth::CapacityFlagged { .. }
            | PlanHealth::WeeklyExhausted { .. }
            | PlanHealth::FiveHourExhausted { .. }
            | PlanHealth::Warming { .. } => Severity::Warning,
            PlanHealth::Live | PlanHealth::Unknown => Severity::Info,
        }
    }

    /// Stable snake_case discriminant for the wire (`"state"` in the alert
    /// payload) and for edge-trigger keying. Payload-independent, so a
    /// re-derived verdict with a moved countdown is the *same* alert state.
    pub fn wire_state(&self) -> &'static str {
        match self {
            PlanHealth::BillingSuspended { .. } => "billing_suspended",
            PlanHealth::ReauthRequired => "reauth_required",
            PlanHealth::EdgeBlocked { .. } => "edge_blocked",
            PlanHealth::CapacityFlagged { .. } => "capacity_flagged",
            PlanHealth::WeeklyExhausted { .. } => "weekly_exhausted",
            PlanHealth::FiveHourExhausted { .. } => "five_hour_exhausted",
            PlanHealth::Warming { .. } => "warming",
            PlanHealth::Live => "live",
            PlanHealth::Unknown => "unknown",
        }
    }

    /// True when the plan cannot serve right now. Test-only convenience twin:
    /// production renderers derive per-state counts from `severity` /
    /// `wire_state` directly and no header-count consumer exists yet
    /// (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn is_degraded(&self) -> bool {
        !matches!(self, PlanHealth::Live | PlanHealth::Unknown)
    }
}

/// Durable per-account hard-failure record.
///
/// Persisted beside `rate_limits` in `StateData`, because a four-day-old
/// billing suspension must not reset to zero on every daemon bounce.
///
/// **Not to be confused with `AccountState::health_check_failures`**, which is
/// `#[serde(skip)]` and deliberately ephemeral: that counter drives health-check
/// backoff and is pinned by
/// `tests/state_durability_characterization.rs::no_accumulated_failure_state_resurrected_on_restart`
/// to *not* survive a restart. This record is the opposite by design — it is
/// upstream *evidence* about the plan, not accumulated local probe state. Do not
/// wire this field into the health-check path, and do not add it to the
/// post-load clear list in `StateStore::load`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountFailureTrack {
    /// The [`classify_reason`] output for the current run. Empty when clear.
    #[serde(default)]
    pub class: String,
    /// Epoch-ms of the first failure in the current run.
    #[serde(default)]
    pub first_seen_ms: u64,
    /// Epoch-ms of the most recent failure in the current run.
    #[serde(default)]
    pub last_seen_ms: u64,
    /// Consecutive failures of `class`. Reset to `0` only after a 2xx response
    /// reaches clean EOF on this account; restarted at `1` when the class
    /// changes.
    #[serde(default)]
    pub consecutive: u32,
}

impl AccountFailureTrack {
    /// Record one failure of `class` at `now_ms`.
    ///
    /// A failure of a **different** class than the one currently tracked
    /// restarts the run at `1` with a fresh `first_seen_ms` — the age of a
    /// billing suspension must not be inherited by an unrelated edge block.
    pub fn record(&mut self, class: &str, now_ms: u64) {
        if self.consecutive == 0 || self.class != class {
            self.class.clear();
            self.class.push_str(class);
            self.first_seen_ms = now_ms;
            self.consecutive = 1;
        } else {
            self.consecutive = self.consecutive.saturating_add(1);
        }
        self.last_seen_ms = now_ms;
    }

    /// Clear the run. Test-only twin: production clears a run by REMOVING the
    /// account's entry via `StateStore::reset_account_failure` when a 2xx
    /// response reaches clean EOF, never by resetting in place
    /// (eligibility-liveness gate, 0.3.1-C).
    #[cfg(test)]
    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// True when no failure run is in progress.
    pub fn is_clear(&self) -> bool {
        self.consecutive == 0
    }
}

/// The account-level facts [`derive`] needs, as plain data.
///
/// Constructed by `state.rs` from `AccountState`. Defined here so this module
/// imports nothing from `state.rs`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AccountFacts {
    /// Epoch-ms after which the account is usable again; `0` = not cooling.
    pub cooldown_until_ms: u64,
    /// Epoch-ms until which a revoked refresh token is quarantined; `0` = none.
    pub quarantine_until_ms: u64,
    /// OAuth credentials are expired and need re-authorization.
    pub auth_failed: bool,
    /// Operator- or auth-disabled.
    pub disabled: bool,
}

/// The provider window facts [`derive`] needs, as plain data.
///
/// Constructed by `state.rs` from `RateLimitInfo`; borrowed rather than owned so
/// building one per account per poll allocates nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct WindowFacts<'a> {
    /// 5-hour window utilization, `0.0`–`1.0`.
    pub utilization_5h: Option<f64>,
    /// Unix epoch **seconds** when the 5-hour window resets.
    pub reset_5h_secs: Option<u64>,
    /// Provider's own 5-hour verdict: `"allowed"` | `"exhausted"`.
    pub status_5h: Option<&'a str>,
    /// 7-day window utilization, `0.0`–`1.0`.
    pub utilization_7d: Option<f64>,
    /// Unix epoch **seconds** when the 7-day window resets.
    pub reset_7d_secs: Option<u64>,
    /// Provider's own 7-day verdict.
    pub status_7d: Option<&'a str>,
}

impl WindowFacts<'_> {
    /// True when the provider told us nothing at all about either window.
    fn is_empty(&self) -> bool {
        self.utilization_5h.is_none()
            && self.status_5h.is_none()
            && self.utilization_7d.is_none()
            && self.status_7d.is_none()
    }
}

/// One window's exhaustion verdict, plus the seconds remaining on its reset.
///
/// **The D4 fix lives here.** A window is exhausted when its reset is still in
/// the future **and** either
///
/// * `utilization >= `[`EXHAUSTED_UTILIZATION`], **or**
/// * `status == "exhausted"`.
///
/// The legacy predicate had only the second disjunct, which is why seven plans
/// at `7d 0% left` report `✓ available`: the provider header still says
/// `allowed` at `utilization = 1.0`.
///
/// A window with no reset is never exhausted — without a reset we cannot tell a
/// spent window from one that has already rolled over, and claiming exhaustion
/// on no evidence is the mirror-image mistake.
fn window_exhausted(
    utilization: Option<f64>,
    reset_secs: Option<u64>,
    status: Option<&str>,
    now_secs: u64,
) -> Option<u64> {
    let reset = reset_secs?;
    if reset <= now_secs {
        return None;
    }
    let by_utilization = utilization.is_some_and(|u| u >= EXHAUSTED_UTILIZATION);
    let by_status = status == Some("exhausted");
    if by_utilization || by_status {
        Some(reset - now_secs)
    } else {
        None
    }
}

/// True for the 403 classes that mean "this account is blocked right now".
fn is_hard_403(class: &str) -> bool {
    matches!(
        class,
        "billing_suspended" | "org_blocked" | "edge_blocked" | "forbidden_other"
    )
}

/// Derive the single health verdict for one account.
///
/// Pure: every input is a value, including `now_ms`. Precedence is exactly the
/// variant order of [`PlanHealth`] — worst evidence wins — so a plan that is
/// both weekly-exhausted and cooling reports the exhaustion, which is the fact
/// that answers "when does this come back".
///
/// `None` for every input means no evidence, which is [`PlanHealth::Unknown`],
/// never [`PlanHealth::Live`].
/// Per-account capacity-refusal signal for [`capacity_flagged`], as plain data.
/// Built by `state.rs` from the [`crate::account_refusals`] ring plus the 7-day
/// window utilization.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CapacityFacts {
    /// This account's refusal rate over the flag window (0.0..=1.0).
    pub refusal_rate: f64,
    /// The fleet's refusal rate over the same window (0.0..=1.0).
    pub fleet_refusal_rate: f64,
    /// This account's attempt count in the window (the sample size).
    pub samples: u32,
    /// This account's 7-day utilization (0.0..=1.0), if the provider reported it.
    pub util_7d: Option<f64>,
}

/// True when an account looks account-specifically capacity-flagged (shadow-
/// limited) rather than merely exhausted or caught in a fleet-wide incident.
///
/// This is the SINGLE owner of the flag rule: both the display verdict
/// ([`derive`]) and the serve-path quarantine call it, so the two can never
/// diverge (one behaviour, one implementation).
pub fn capacity_flagged(f: &CapacityFacts) -> bool {
    f.samples >= FLAG_MIN_SAMPLES
        && f.refusal_rate >= FLAG_ABS_RATE
        && f.refusal_rate >= FLAG_FLEET_MULTIPLE * f.fleet_refusal_rate
        && f.util_7d.is_some_and(|u| u < FLAG_MAX_UTIL_7D)
}

pub fn derive(
    account: Option<&AccountFacts>,
    rl: Option<&WindowFacts<'_>>,
    failures: Option<&AccountFailureTrack>,
    cap: Option<&CapacityFacts>,
    now_ms: u64,
) -> PlanHealth {
    let now_secs = now_ms / 1000;
    let acct = account.copied().unwrap_or_default();
    let track = failures.filter(|t| !t.is_clear());

    // 1. Billing suspension — the only operator-actionable, email-worthy fault.
    if let Some(t) = track {
        if t.class == "billing_suspended" && t.consecutive >= BILLING_SUSPENDED_MIN_CONSECUTIVE {
            return PlanHealth::BillingSuspended {
                since_ms: t.first_seen_ms,
                hits: t.consecutive,
            };
        }
    }

    // 2. Re-auth. Note the failure-track disjunct is not redundant: the
    //    Anthropic serve ladder never calls `set_auth_failed` — it only sets a
    //    5-minute cooldown — so an account 401ing forever would otherwise never
    //    reach this verdict from the serve path.
    if acct.auth_failed
        || acct.disabled
        || track
            .is_some_and(|t| t.class == "unauthorized" && t.consecutive >= REAUTH_MIN_CONSECUTIVE)
    {
        return PlanHealth::ReauthRequired;
    }

    // 3. Hard 403 that is not a renewal action. Believed while it is still
    //    cooling, while the observation is fresh, or once it has repeated —
    //    `consecutive` only resets on a 2xx, so a run that never got one is
    //    still unrefuted no matter how old it is. Without this arm a
    //    persistently-403ing account falls through to Live, which is D1.
    if let Some(t) = track {
        if is_hard_403(&t.class) {
            let cooling = acct.cooldown_until_ms > now_ms;
            let fresh = now_ms.saturating_sub(t.last_seen_ms) < HARD_403_FRESH_MS;
            let repeated = t.consecutive >= BILLING_SUSPENDED_MIN_CONSECUTIVE;
            if cooling || fresh || repeated {
                return PlanHealth::EdgeBlocked {
                    until_ms: acct.cooldown_until_ms,
                };
            }
        }
    }

    // 3.5 Account-specific capacity flag: refused far more than the fleet while
    //      it still has weekly headroom. Ranks below hard blocks (auth/operator
    //      faults) but above window exhaustion, because a flagged account is NOT
    //      out of quota. The serve path benches it and the bench shows here.
    if let Some(c) = cap {
        if capacity_flagged(c) {
            return PlanHealth::CapacityFlagged {
                until_ms: acct.cooldown_until_ms,
            };
        }
    }

    // 4/5. Window exhaustion. Weekly outranks 5-hour.
    if let Some(w) = rl {
        if let Some(reset_secs) =
            window_exhausted(w.utilization_7d, w.reset_7d_secs, w.status_7d, now_secs)
        {
            return PlanHealth::WeeklyExhausted { reset_secs };
        }
        if let Some(reset_secs) =
            window_exhausted(w.utilization_5h, w.reset_5h_secs, w.status_5h, now_secs)
        {
            return PlanHealth::FiveHourExhausted { reset_secs };
        }
    }

    // 6. Transient cooldown or refresh-token quarantine.
    let until_ms = acct.cooldown_until_ms.max(acct.quarantine_until_ms);
    if until_ms > now_ms {
        return PlanHealth::Warming { until_ms };
    }

    // 7/8. Live requires positive provider evidence; absent it, say Unknown.
    match rl {
        Some(w) if !w.is_empty() => PlanHealth::Live,
        _ => PlanHealth::Unknown,
    }
}

/// Normalized rejection class, widened from `state.rs::normalize_reason_class`.
///
/// Every class string that function returns today is preserved verbatim
/// (`quota_exhausted`, `overloaded`, `rate_limit_exceeded`, `rate_limited`,
/// `unauthorized`, `server_error`, `other`) so nothing downstream that groups on
/// the class breaks. The **only** behavioural change is that `403` no longer
/// shares the `unauthorized` bucket with `401`: it splits into five outcomes.
///
/// Because 403 is partitioned exhaustively, it is decided **before** the keyword
/// ladder. That is deliberate and it is a real behaviour change: a 403 whose
/// body happens to contain "quota" used to classify as `quota_exhausted` and now
/// classifies as `forbidden_other`. Genuine quota exhaustion arrives as 429, and
/// letting a 403 escape into a non-403 class is what made D3's causes
/// indistinguishable in the first place.
///
/// `host_is_anthropic` is the account's wire protocol, not the pool's — it
/// corresponds to the existing `acct_is_anthropic` branch in the serve ladder.
/// It is checked before any body keyword because a Cloudflare block page
/// routinely says "you do not have permission to access", and no third-party
/// edge body may be allowed to promote itself into a billing verdict.
///
/// `forbidden_other` is the explicit fall-through: an unrecognised 403 is
/// **never** silently promoted to `billing_suspended`.
pub fn classify_reason(status: u16, reason: Option<&str>, host_is_anthropic: bool) -> &'static str {
    let r = reason.unwrap_or("").to_ascii_lowercase();

    if status == 403 {
        // Host first — see the module docs, decision 1.
        if !host_is_anthropic {
            return "edge_blocked";
        }
        if r.contains("subscription")
            || r.contains("billing")
            || r.contains("payment")
            || r.contains("suspend")
            || r.contains("lapsed")
            || r.contains("inactive")
        {
            return "billing_suspended";
        }
        if r.contains("organization") || r.contains("permission") || r.contains("not allowed") {
            return "org_blocked";
        }
        return "forbidden_other";
    }

    // Pre-existing ladder, unchanged, minus the 403 that now never reaches it.
    if r.contains("quota") || r.contains("exhaust") {
        "quota_exhausted"
    } else if r.contains("overload") {
        "overloaded"
    } else if r.contains("rate") && r.contains("limit") {
        "rate_limit_exceeded"
    } else if status == 429 {
        "rate_limited"
    } else if status == 401 {
        "unauthorized"
    } else if (500..600).contains(&status) {
        "server_error"
    } else {
        "other"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW_MS: u64 = 1_753_401_600_000; // 2025-07-25T00:00:00Z, epoch-ms
    const NOW_SECS: u64 = NOW_MS / 1000;
    const HOUR_SECS: u64 = 3600;

    fn cap(refusal_rate: f64, fleet: f64, samples: u32, util_7d: f64) -> CapacityFacts {
        CapacityFacts {
            refusal_rate,
            fleet_refusal_rate: fleet,
            samples,
            util_7d: Some(util_7d),
        }
    }

    #[test]
    fn capacity_flag_fires_when_account_specific_with_headroom() {
        // 60% refusals, fleet at 10%, 20 samples, 30% weekly used → flagged.
        assert!(capacity_flagged(&cap(0.60, 0.10, 20, 0.30)));
    }

    #[test]
    fn capacity_flag_holds_off_during_a_fleet_wide_incident() {
        // The account is bad (60%), but the fleet is nearly as bad (40%): not
        // account-specific, so NOT flagged (relative arm).
        assert!(!capacity_flagged(&cap(0.60, 0.40, 20, 0.30)));
    }

    #[test]
    fn capacity_flag_holds_off_for_an_exhausted_account() {
        // High refusals, low fleet, but the account is near its weekly cap
        // (95% used): that is exhaustion, not a flag.
        assert!(!capacity_flagged(&cap(0.60, 0.05, 20, 0.95)));
    }

    #[test]
    fn capacity_flag_needs_enough_samples_and_an_absolute_floor() {
        // Too few samples.
        assert!(!capacity_flagged(&cap(0.90, 0.05, 3, 0.30)));
        // Below the absolute floor even though it is 3x the fleet.
        assert!(!capacity_flagged(&cap(0.30, 0.10, 40, 0.30)));
    }

    #[test]
    fn capacity_flag_verdict_fires_with_headroom() {
        // Healthy windows, but the refusal signal flags: verdict is
        // CapacityFlagged, ranked below hard blocks and above exhaustion.
        let windows = healthy_windows();
        let cf = cap(0.60, 0.10, 20, 0.30);
        assert_eq!(
            derive(None, Some(&windows), None, Some(&cf), NOW_MS),
            PlanHealth::CapacityFlagged { until_ms: 0 }
        );
    }

    #[test]
    fn a_hard_403_outranks_a_capacity_flag() {
        // Even with a flagging refusal signal, an operator/auth block wins.
        let windows = healthy_windows();
        let cf = cap(0.90, 0.05, 40, 0.20);
        let acct = AccountFacts {
            cooldown_until_ms: NOW_MS + 5 * 60_000,
            ..Default::default()
        };
        let stale = track("edge_blocked", 1, NOW_MS - 1_000);
        assert_eq!(
            derive(Some(&acct), Some(&windows), Some(&stale), Some(&cf), NOW_MS),
            PlanHealth::EdgeBlocked {
                until_ms: acct.cooldown_until_ms
            }
        );
    }

    fn track(class: &str, consecutive: u32, last_seen_ms: u64) -> AccountFailureTrack {
        AccountFailureTrack {
            class: class.to_string(),
            first_seen_ms: last_seen_ms.saturating_sub(60_000),
            last_seen_ms,
            consecutive,
        }
    }

    /// Windows that are healthy on both axes: half used, resets in the future.
    fn healthy_windows() -> WindowFacts<'static> {
        WindowFacts {
            utilization_5h: Some(0.5),
            reset_5h_secs: Some(NOW_SECS + HOUR_SECS),
            status_5h: Some("allowed"),
            utilization_7d: Some(0.5),
            reset_7d_secs: Some(NOW_SECS + 6 * 24 * HOUR_SECS),
            status_7d: Some("allowed"),
        }
    }

    // ---------------------------------------------------------------- D4 ----

    /// **THE D4 REGRESSION TEST.** This is the whole point of the module.
    ///
    /// `claude/cb972730` and six sibling plans sit at `7d 0% left` — i.e.
    /// `utilization_7d = 1.0` — while the provider's unified header still
    /// reports `status_7d = "allowed"`. The reset is days away.
    ///
    /// The pre-change predicate (`StateStore::is_exhausted`, src/state.rs:836)
    /// is
    ///
    /// ```text
    /// status_7d == Some("exhausted") && reset_7d > now
    /// ```
    ///
    /// which returns **false** for this exact input, because the status says
    /// `allowed`. That is why those seven plans print `✓ available` today. The
    /// fix is the added `utilization >= 0.995` disjunct in [`window_exhausted`];
    /// delete it and this test goes red.
    #[test]
    fn weekly_exhausted_when_utilization_is_full_but_status_says_allowed_d4() {
        let reset_7d = NOW_SECS + 2 * 24 * HOUR_SECS + 12 * HOUR_SECS;
        let windows = WindowFacts {
            utilization_5h: Some(0.0),
            reset_5h_secs: Some(NOW_SECS + 29),
            status_5h: Some("allowed"),
            utilization_7d: Some(1.0),
            reset_7d_secs: Some(reset_7d),
            status_7d: Some("allowed"),
        };

        // The pre-change logic, spelled out, to pin what this test is about.
        let legacy_is_exhausted = windows.status_7d == Some("exhausted")
            && windows.reset_7d_secs.is_some_and(|t| t > NOW_SECS);
        assert!(
            !legacy_is_exhausted,
            "pre-change is_exhausted must return false here — that IS defect D4"
        );

        assert_eq!(
            derive(None, Some(&windows), None, None, NOW_MS),
            PlanHealth::WeeklyExhausted {
                reset_secs: reset_7d - NOW_SECS
            }
        );
    }

    #[test]
    fn five_hour_exhausted_by_utilization_alone() {
        let windows = WindowFacts {
            utilization_5h: Some(0.997),
            reset_5h_secs: Some(NOW_SECS + 900),
            status_5h: Some("allowed"),
            ..healthy_windows()
        };
        assert_eq!(
            derive(None, Some(&windows), None, None, NOW_MS),
            PlanHealth::FiveHourExhausted { reset_secs: 900 }
        );
    }

    #[test]
    fn weekly_outranks_five_hour_when_both_are_spent() {
        let windows = WindowFacts {
            utilization_5h: Some(1.0),
            reset_5h_secs: Some(NOW_SECS + 900),
            status_5h: Some("exhausted"),
            utilization_7d: Some(1.0),
            reset_7d_secs: Some(NOW_SECS + 86_400),
            status_7d: Some("exhausted"),
        };
        assert_eq!(
            derive(None, Some(&windows), None, None, NOW_MS),
            PlanHealth::WeeklyExhausted { reset_secs: 86_400 }
        );
    }

    #[test]
    fn exhaustion_needs_a_future_reset_so_a_rolled_over_window_is_live() {
        let windows = WindowFacts {
            utilization_7d: Some(1.0),
            reset_7d_secs: Some(NOW_SECS - 1),
            status_7d: Some("exhausted"),
            ..healthy_windows()
        };
        assert_eq!(
            derive(None, Some(&windows), None, None, NOW_MS),
            PlanHealth::Live
        );
    }

    #[test]
    fn full_utilization_with_no_reset_is_not_exhausted() {
        // No reset means we cannot distinguish "spent" from "already rolled
        // over"; claiming exhaustion on no evidence is the mirror mistake.
        let windows = WindowFacts {
            utilization_7d: Some(1.0),
            reset_7d_secs: None,
            status_7d: Some("allowed"),
            ..healthy_windows()
        };
        assert_eq!(
            derive(None, Some(&windows), None, None, NOW_MS),
            PlanHealth::Live
        );
    }

    // ------------------------------------------------- derive truth table ----

    #[test]
    fn derive_truth_table_covers_every_variant() {
        let windows = healthy_windows();

        // BillingSuspended: class + threshold met.
        let billing = track("billing_suspended", 170, NOW_MS - 5_000);
        assert_eq!(
            derive(None, Some(&windows), Some(&billing), None, NOW_MS),
            PlanHealth::BillingSuspended {
                since_ms: billing.first_seen_ms,
                hits: 170
            }
        );

        // ReauthRequired via the account flag.
        let flagged = AccountFacts {
            auth_failed: true,
            ..Default::default()
        };
        assert_eq!(
            derive(Some(&flagged), Some(&windows), None, None, NOW_MS),
            PlanHealth::ReauthRequired
        );

        // ReauthRequired via repeated 401s (the Anthropic ladder never sets
        // auth_failed, so this disjunct is the only one that fires there).
        assert_eq!(
            derive(
                None,
                Some(&windows),
                Some(&track("unauthorized", 3, NOW_MS - 1_000)),
                None,
                NOW_MS
            ),
            PlanHealth::ReauthRequired
        );

        // EdgeBlocked: one fresh Cloudflare 403 with a 5-minute cooldown (D5).
        let cooling = AccountFacts {
            cooldown_until_ms: NOW_MS + 5 * 60_000,
            ..Default::default()
        };
        assert_eq!(
            derive(
                Some(&cooling),
                Some(&windows),
                Some(&track("edge_blocked", 1, NOW_MS - 1_000)),
                None,
                NOW_MS
            ),
            PlanHealth::EdgeBlocked {
                until_ms: cooling.cooldown_until_ms
            }
        );

        // WeeklyExhausted / FiveHourExhausted are pinned above.

        // Warming: cooling, but no hard failure and no exhaustion.
        assert_eq!(
            derive(Some(&cooling), Some(&windows), None, None, NOW_MS),
            PlanHealth::Warming {
                until_ms: cooling.cooldown_until_ms
            }
        );

        // Warming via refresh-token quarantine.
        let quarantined = AccountFacts {
            quarantine_until_ms: NOW_MS + 60_000,
            ..Default::default()
        };
        assert_eq!(
            derive(Some(&quarantined), Some(&windows), None, None, NOW_MS),
            PlanHealth::Warming {
                until_ms: quarantined.quarantine_until_ms
            }
        );

        // Live: evidence present, nothing wrong.
        assert_eq!(
            derive(
                Some(&AccountFacts::default()),
                Some(&windows),
                None,
                None,
                NOW_MS
            ),
            PlanHealth::Live
        );

        // Unknown: no evidence at all (claude/api-overflow).
        assert_eq!(derive(None, None, None, None, NOW_MS), PlanHealth::Unknown);
        assert_eq!(
            derive(
                Some(&AccountFacts::default()),
                Some(&WindowFacts::default()),
                None,
                None,
                NOW_MS
            ),
            PlanHealth::Unknown,
            "an all-None window set is no evidence, so it must not read as Live"
        );
    }

    #[test]
    fn billing_suspended_needs_three_consecutive_hits() {
        let windows = healthy_windows();
        // Two hits: blocked (not Live — that would be D1), but not yet a
        // renewal verdict, so no email can fire.
        let verdict = derive(
            None,
            Some(&windows),
            Some(&track("billing_suspended", 2, NOW_MS - 1_000)),
            None,
            NOW_MS,
        );
        assert_eq!(verdict, PlanHealth::EdgeBlocked { until_ms: 0 });
        assert_ne!(verdict.wire_state(), "billing_suspended");
    }

    /// D1: `claude/main` has 403'd continuously since 2026-07-25 while showing
    /// `89% 5h left / 98% 7d left`. Full headroom must not produce `Live`.
    #[test]
    fn persistent_hard_403_never_reads_as_live_d1() {
        let windows = healthy_windows();
        for class in [
            "billing_suspended",
            "org_blocked",
            "edge_blocked",
            "forbidden_other",
        ] {
            // Stale (four days old) and not cooling — only `consecutive`
            // refutes it, and `consecutive` only clears on a 2xx.
            let stale = track(class, 170, NOW_MS - 4 * 24 * 3_600_000);
            let verdict = derive(None, Some(&windows), Some(&stale), None, NOW_MS);
            assert_ne!(verdict, PlanHealth::Live, "{class} must not report Live");
            assert!(verdict.is_degraded(), "{class} must render as degraded");
        }
    }

    #[test]
    fn a_cleared_failure_track_is_ignored() {
        let windows = healthy_windows();
        let mut t = track("billing_suspended", 170, NOW_MS - 1_000);
        t.reset();
        assert!(t.is_clear());
        assert_eq!(
            derive(None, Some(&windows), Some(&t), None, NOW_MS),
            PlanHealth::Live
        );
    }

    #[test]
    fn a_stale_single_hard_403_with_no_cooldown_falls_through() {
        // One old edge block, never repeated, cooldown long expired: we have no
        // standing evidence of a block, so the windows decide.
        let windows = healthy_windows();
        let stale = track("edge_blocked", 1, NOW_MS - (HARD_403_FRESH_MS + 1));
        assert_eq!(
            derive(None, Some(&windows), Some(&stale), None, NOW_MS),
            PlanHealth::Live
        );
    }

    #[test]
    fn a_soft_failure_class_does_not_block() {
        let windows = healthy_windows();
        assert_eq!(
            derive(
                None,
                Some(&windows),
                Some(&track("server_error", 9, NOW_MS - 1_000)),
                None,
                NOW_MS
            ),
            PlanHealth::Live
        );
    }

    #[test]
    fn exhaustion_outranks_a_plain_cooldown() {
        let cooling = AccountFacts {
            cooldown_until_ms: NOW_MS + 60_000,
            ..Default::default()
        };
        let windows = WindowFacts {
            utilization_7d: Some(1.0),
            reset_7d_secs: Some(NOW_SECS + 86_400),
            status_7d: Some("allowed"),
            ..healthy_windows()
        };
        assert_eq!(
            derive(Some(&cooling), Some(&windows), None, None, NOW_MS),
            PlanHealth::WeeklyExhausted { reset_secs: 86_400 }
        );
    }

    // ------------------------------------------------------- ordering ----

    #[test]
    fn ordering_sorts_worst_first_with_unknown_last() {
        let mut v = [
            PlanHealth::Unknown,
            PlanHealth::Live,
            PlanHealth::Warming { until_ms: 1 },
            PlanHealth::FiveHourExhausted { reset_secs: 1 },
            PlanHealth::WeeklyExhausted { reset_secs: 1 },
            PlanHealth::EdgeBlocked { until_ms: 1 },
            PlanHealth::ReauthRequired,
            PlanHealth::BillingSuspended {
                since_ms: 1,
                hits: 1,
            },
        ];
        v.sort();
        let order: Vec<&str> = v.iter().map(|h| h.wire_state()).collect();
        assert_eq!(
            order,
            vec![
                "billing_suspended",
                "reauth_required",
                "edge_blocked",
                "weekly_exhausted",
                "five_hour_exhausted",
                "warming",
                "live",
                "unknown",
            ]
        );
        assert_eq!(v.first().unwrap().wire_state(), "billing_suspended");
        assert_eq!(v.last().unwrap().wire_state(), "unknown");
        // Unknown must not outrank a real fault.
        assert!(
            PlanHealth::BillingSuspended {
                since_ms: 0,
                hits: 3
            } < PlanHealth::Unknown
        );
        assert!(PlanHealth::EdgeBlocked { until_ms: 0 } < PlanHealth::Unknown);
        // ...but it is still worse than nothing being wrong, in the sense that
        // it sorts after Live and therefore never displaces a healthy plan.
        assert!(PlanHealth::Live < PlanHealth::Unknown);
    }

    #[test]
    fn severity_and_labels_are_stable() {
        assert_eq!(
            PlanHealth::BillingSuspended {
                since_ms: 0,
                hits: 3
            }
            .severity(),
            Severity::Critical
        );
        assert_eq!(PlanHealth::ReauthRequired.severity(), Severity::Critical);
        assert_eq!(
            PlanHealth::EdgeBlocked { until_ms: 0 }.severity(),
            Severity::Critical
        );
        assert_eq!(
            PlanHealth::WeeklyExhausted { reset_secs: 0 }.severity(),
            Severity::Warning
        );
        assert_eq!(
            PlanHealth::Warming { until_ms: 0 }.severity(),
            Severity::Warning
        );
        assert_eq!(PlanHealth::Live.severity(), Severity::Info);
        assert_eq!(PlanHealth::Unknown.severity(), Severity::Info);
        assert_eq!(Severity::Critical.as_str(), "critical");
        assert_eq!(
            PlanHealth::BillingSuspended {
                since_ms: 0,
                hits: 3
            }
            .label(),
            "BILLING SUSPENDED"
        );
        assert_eq!(PlanHealth::Unknown.label(), "UNKNOWN");
        assert!(!PlanHealth::Live.is_degraded());
        assert!(!PlanHealth::Unknown.is_degraded());
        assert!(PlanHealth::Warming { until_ms: 0 }.is_degraded());
    }

    // ------------------------------------------------ failure tracking ----

    #[test]
    fn recording_the_same_class_increments_and_keeps_first_seen() {
        let mut t = AccountFailureTrack::default();
        t.record("billing_suspended", 1_000);
        assert_eq!(t.consecutive, 1);
        assert_eq!(t.first_seen_ms, 1_000);
        t.record("billing_suspended", 2_000);
        t.record("billing_suspended", 3_000);
        assert_eq!(t.consecutive, 3);
        assert_eq!(
            t.first_seen_ms, 1_000,
            "run age must not be reset by a repeat"
        );
        assert_eq!(t.last_seen_ms, 3_000);
        assert_eq!(t.class, "billing_suspended");
    }

    #[test]
    fn recording_a_different_class_restarts_the_run_at_one() {
        let mut t = AccountFailureTrack::default();
        t.record("billing_suspended", 1_000);
        t.record("billing_suspended", 2_000);
        t.record("edge_blocked", 9_000);
        assert_eq!(t.class, "edge_blocked");
        assert_eq!(t.consecutive, 1);
        assert_eq!(
            t.first_seen_ms, 9_000,
            "an edge block must not inherit the age of a billing suspension"
        );
        assert_eq!(t.last_seen_ms, 9_000);
    }

    #[test]
    fn reset_clears_the_run_and_a_later_failure_starts_fresh() {
        let mut t = AccountFailureTrack::default();
        t.record("billing_suspended", 1_000);
        t.record("billing_suspended", 2_000);
        t.reset();
        assert!(t.is_clear());
        assert_eq!(t, AccountFailureTrack::default());
        t.record("billing_suspended", 5_000);
        assert_eq!(t.consecutive, 1);
        assert_eq!(t.first_seen_ms, 5_000);
    }

    #[test]
    fn failure_track_round_trips_through_json() {
        let mut t = AccountFailureTrack::default();
        t.record("billing_suspended", 1_000);
        let encoded = serde_json::to_string(&t).unwrap();
        assert_eq!(
            serde_json::from_str::<AccountFailureTrack>(&encoded).unwrap(),
            t
        );
        // A pre-field state file deserializes to a clear track, not a fault.
        let empty: AccountFailureTrack = serde_json::from_str("{}").unwrap();
        assert!(empty.is_clear());
    }

    // ------------------------------------------------- classify_reason ----

    #[test]
    fn classify_reason_table() {
        // (status, reason, host_is_anthropic, expected)
        let cases: &[(u16, Option<&str>, bool, &str)] = &[
            // --- the five 403 outcomes ---
            (
                403,
                Some("Your subscription may have lapsed. Please renew to continue."),
                true,
                "billing_suspended",
            ),
            (
                403,
                Some("This organization has been suspended for non-payment of an outstanding invoice."),
                true,
                "billing_suspended",
            ),
            (
                403,
                Some("Your account is inactive."),
                true,
                "billing_suspended",
            ),
            (
                403,
                Some("Your billing details could not be verified."),
                true,
                "billing_suspended",
            ),
            (
                403,
                Some("Request not allowed: your organization does not have access to this model."),
                true,
                "org_blocked",
            ),
            (
                403,
                Some("You do not have permission to use this endpoint."),
                true,
                "org_blocked",
            ),
            // Cloudflare, on a non-Anthropic host. Host beats body: this exact
            // page says "permission", which would otherwise read as org_blocked.
            (
                403,
                Some("<html><title>Attention Required! | Cloudflare</title><body>You do not have permission to access this resource.</body></html>"),
                false,
                "edge_blocked",
            ),
            // A non-Anthropic host must never promote itself to a billing
            // verdict, no matter what its body claims — only billing_suspended
            // emails the operator.
            (
                403,
                Some("subscription payment suspended lapsed inactive billing"),
                false,
                "edge_blocked",
            ),
            (403, None, false, "edge_blocked"),
            // Unmatched 403 on an Anthropic host: the explicit fall-through.
            (403, Some("Forbidden"), true, "forbidden_other"),
            (403, None, true, "forbidden_other"),
            (
                403,
                Some("request blocked by upstream policy"),
                true,
                "forbidden_other",
            ),
            // A 403 body containing "quota" must NOT escape into
            // quota_exhausted, and must NOT be promoted to billing_suspended.
            (
                403,
                Some("quota unavailable for this endpoint"),
                true,
                "forbidden_other",
            ),
            // --- 401 stays exactly as it is today ---
            (401, Some("invalid bearer token"), true, "unauthorized"),
            (401, None, true, "unauthorized"),
            (401, Some("OAuth token has expired"), false, "unauthorized"),
            // --- every pre-existing non-403 class, preserved verbatim ---
            (429, Some("quota exceeded"), true, "quota_exhausted"),
            (400, Some("weekly limit exhausted"), true, "quota_exhausted"),
            (529, Some("Overloaded"), true, "overloaded"),
            (429, Some("rate limit exceeded"), true, "rate_limit_exceeded"),
            (429, Some("slow down"), true, "rate_limited"),
            (429, None, true, "rate_limited"),
            (500, Some("internal error"), true, "server_error"),
            (503, None, false, "server_error"),
            (404, Some("no such model"), true, "other"),
            (200, None, true, "other"),
        ];

        for (status, reason, anthropic, expected) in cases {
            assert_eq!(
                classify_reason(*status, *reason, *anthropic),
                *expected,
                "status={status} anthropic={anthropic} reason={reason:?}"
            );
        }
    }

    #[test]
    fn unauthorized_is_401_only() {
        // The split is the point of D3: 403 must never land in the 401 bucket.
        for anthropic in [true, false] {
            for reason in [None, Some("forbidden"), Some("subscription lapsed")] {
                assert_ne!(
                    classify_reason(403, reason, anthropic),
                    "unauthorized",
                    "403 must not classify as unauthorized (anthropic={anthropic})"
                );
            }
        }
    }

    #[test]
    fn every_403_class_is_a_hard_403_and_no_soft_class_is() {
        for class in [
            "billing_suspended",
            "org_blocked",
            "edge_blocked",
            "forbidden_other",
        ] {
            assert!(is_hard_403(class), "{class} must block");
        }
        for class in [
            "unauthorized",
            "quota_exhausted",
            "overloaded",
            "rate_limit_exceeded",
            "rate_limited",
            "server_error",
            "other",
            "",
        ] {
            assert!(!is_hard_403(class), "{class} must not block");
        }
    }
}
