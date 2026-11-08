/// Account selection: stickiness + configurable routing strategy + failover.
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::HashSet;
use std::sync::Arc;

use crate::config::{AccountConfig, RoutingStrategy};
use crate::state::{AccountRoutingData, RoutingSnapshot, StateStore};

const WINDOW_5H_SECS: f64 = 5.0 * 3600.0;
const WINDOW_7D_SECS: f64 = 7.0 * 24.0 * 3600.0;
const BURST_DECAY_MS: f64 = 5.0 * 60.0 * 1_000.0;

// ---------------------------------------------------------------------------
// Fingerprinting
// ---------------------------------------------------------------------------

/// Compute a stable conversation fingerprint from the raw request body.
///
/// Fingerprint = SHA-256( system_text \0 first_user_text \0 tools_json )
///
/// Returns None if the body is not JSON or carries no identifying content.
pub fn fingerprint(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;

    let system = extract_text(&v["system"]);
    let first_user = v["messages"]
        .as_array()?
        .iter()
        .find(|m| m["role"].as_str() == Some("user"))
        .map(|m| extract_text(&m["content"]))
        .unwrap_or_default();

    if system.is_empty() && first_user.is_empty() {
        return None;
    }

    // Canonical tool list: sorted by name so insertion order doesn't matter.
    let tools_json = canonical_tools(&v["tools"]);

    let combined = format!("{system}\x00{first_user}\x00{tools_json}");
    Some(hex::encode(Sha256::digest(combined.as_bytes())))
}

fn extract_text(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(arr) => arr
            .iter()
            .filter(|&b| b["type"].as_str() == Some("text"))
            .map(|b| b["text"].as_str().unwrap_or("").to_owned())
            .collect::<Vec<_>>()
            .join(""),
        _ => String::new(),
    }
}

fn canonical_tools(v: &serde_json::Value) -> String {
    match v.as_array() {
        None => "null".into(),
        Some(arr) => {
            let mut names: Vec<_> = arr.iter().filter_map(|t| t["name"].as_str()).collect();
            names.sort_unstable();
            names.join(",")
        }
    }
}

// ---------------------------------------------------------------------------
// Account selection helpers
// ---------------------------------------------------------------------------

/// Return (effective_utilization, binding_reset) for an account's rate-limit windows.
///
/// `effective_utilization` = max(util_5h, util_7d) — the binding constraint is whichever
/// window is more exhausted.
fn most_urgent_window(d: &AccountRoutingData) -> (f64, Option<u64>) {
    let effective = d.util_5h.max(d.util_7d);
    let binding_reset = if d.util_5h >= d.util_7d {
        d.reset_5h_secs
    } else {
        d.reset_7d_secs
    };
    (effective, binding_reset)
}

/// Compute the Maximus composite score for an account.
///
/// For each window:
///   time_fraction = secs_to_reset / window_duration  (0.0 = resetting now, 1.0 = just started)
///   health        = 1.0 - time_fraction × utilization
///
/// score = health_5h × health_7d × weekly_governor × burst_penalty
///
/// `weekly_governor` models the WEEKLY (7d) window as the binding constraint
/// under sustained load. Post-2026-05 the 5h caps doubled but weekly caps did
/// not, so a sustained swarm is governed by the 7d window — yet the symmetric
/// health_5h × health_7d product lets a fresh 5h window wash out a nearly-
/// exhausted weekly one mid-week. When the weekly cap is calibrated
/// (`est_cap_7d > 0`), the governor folds in the weekly window's *remaining
/// sustainable rate*: remaining-budget-fraction ÷ remaining-time-fraction.
/// ≥ 1 means the account can sustain its draw to reset (no penalty, capped at
/// 1.0 so it never boosts); < 1 means it will burn the weekly cap early, so it
/// is deprioritized toward accounts that can actually carry the load.
///
/// burst_penalty decays linearly from 0 → 1 over 5 minutes after the last
/// cooldown expires. This prevents maximus from immediately re-selecting an
/// account that just recovered from a burst 429 — giving other accounts time
/// in the window before it re-enters full competition.
///
/// Fresh accounts with no rate-limit data and no cooldown history score 1.0.
fn maximus_score(d: &AccountRoutingData, now_secs: u64, burst_rpm_limit: u32) -> f64 {
    let time_frac_5h = d
        .reset_5h_secs
        .map(|r| (r.saturating_sub(now_secs) as f64 / WINDOW_5H_SECS).min(1.0))
        .unwrap_or(0.0);

    let time_frac_7d = d
        .reset_7d_secs
        .map(|r| (r.saturating_sub(now_secs) as f64 / WINDOW_7D_SECS).min(1.0))
        .unwrap_or(0.0);

    let health_5h = 1.0 - time_frac_5h * d.util_5h;
    let health_7d = 1.0 - time_frac_7d * d.util_7d;

    // Binding-window governor: once the weekly cap is calibrated, ensure the
    // weekly window's remaining sustainable rate genuinely governs routing
    // instead of being washed out by a transiently-healthy 5h window. Neutral
    // (1.0) when uncalibrated or when the weekly window is resetting now, so
    // fresh accounts still score 1.0. Never exceeds 1.0 → only ever steers load
    // away from accounts about to hit the weekly wall, never adds throttling.
    let weekly_governor = if d.est_cap_7d > 0.0 && time_frac_7d > 0.0 {
        let remaining_frac = (1.0 - d.util_7d).max(0.0);
        (remaining_frac / time_frac_7d).clamp(0.0, 1.0)
    } else {
        1.0
    };

    health_5h * health_7d * weekly_governor * routing_pressure_penalty(d, now_secs, burst_rpm_limit)
}

/// Shared reliability/short-horizon pressure term for quota-aware strategies.
/// It can only demote an account; it never creates capacity.
fn routing_pressure_penalty(d: &AccountRoutingData, now_secs: u64, burst_rpm_limit: u32) -> f64 {
    // Penalty for recently-cooled accounts: 0.0 right after cooldown, 1.0 after 5 min.
    let burst_penalty = if d.cooldown_until_ms > 0 {
        let now_ms = now_secs * 1_000;
        let age_ms = now_ms.saturating_sub(d.cooldown_until_ms) as f64;
        (age_ms / BURST_DECAY_MS).min(1.0)
    } else {
        1.0
    };

    // Pacing penalty: penalize accounts approaching the burst RPM limit.
    // Kicks in at 70% of limit, linearly reducing score to 0 at limit.
    let pacing_penalty = if burst_rpm_limit > 0 {
        let threshold = (burst_rpm_limit as f64 * 0.7).floor() as usize;
        if d.burst_request_count >= burst_rpm_limit as usize {
            0.0
        } else if d.burst_request_count >= threshold {
            let remaining = burst_rpm_limit as usize - d.burst_request_count;
            let range = burst_rpm_limit as usize - threshold;
            remaining as f64 / range as f64
        } else {
            1.0
        }
    } else {
        1.0
    };

    // AIMD burst signal: an account that has been 429ing recently is close to
    // its burst ceiling even if its quota windows look healthy and it isn't
    // currently cooling. Fold it in so routing prefers genuinely calm lanes,
    // not just "not cooling" ones (the effective-vs-apparent free-capacity gap).
    let burst_429_penalty = (1.0 - d.recent_429).clamp(0.0, 1.0);

    burst_penalty * pacing_penalty * burst_429_penalty
}

/// Mean positive calibrated cap for one pool/window, over each candidate's
/// EFFECTIVE cap (its consumed advisory cap, else its EWMA cap: see
/// [`optimal_scores`]). Calibration is evidence, never availability
/// authority; missing accounts receive neutral weight 1.
fn mean_calibrated_cap(caps: impl Iterator<Item = f64>) -> Option<f64> {
    let (sum, count) = caps
        .filter(|value| value.is_finite() && *value > 0.0)
        .fold((0.0, 0_u64), |(sum, count), value| (sum + value, count + 1));
    (count > 0).then_some(sum / count as f64)
}

/// Remaining sustainable capacity relative to a full-window average,
/// capped at neutral `1.0`.
///
/// `1.0` means on (or better than) a linear consumption pace and `<1.0` means
/// the window is being consumed too quickly. The cap mirrors the
/// weekly_governor's "never boosts" rationale: an under-pace SERVED account
/// must tie fresh accounts at exactly 1.0, never permanently outrank them —
/// an uncapped index let one served account score >1.0 and absorb every new
/// session until its window burned (the measured ~3-accounts/day serial
/// weekly burn, DEF-572). A calibrated cap still scales the pre-cap index
/// relative to the pool mean so heterogeneous plan sizes do not all
/// masquerade as equal.
fn window_sustainable_index(
    utilization: f64,
    reset_secs: Option<u64>,
    now_secs: u64,
    window_secs: f64,
    calibrated_cap: f64,
    pool_mean_cap: Option<f64>,
) -> Option<f64> {
    let remaining_secs = reset_secs?.saturating_sub(now_secs);
    if remaining_secs == 0 || !utilization.is_finite() {
        return None;
    }

    let time_fraction = (remaining_secs as f64 / window_secs).clamp(1.0 / window_secs, 1.0);
    let remaining_fraction = 1.0 - utilization.clamp(0.0, 1.0);
    let capacity_weight = pool_mean_cap
        .filter(|mean| mean.is_finite() && *mean > 0.0)
        .filter(|_| calibrated_cap.is_finite() && calibrated_cap > 0.0)
        .map(|mean| calibrated_cap / mean)
        .unwrap_or(1.0);

    Some(((remaining_fraction / time_fraction) * capacity_weight).min(1.0))
}

// ---------------------------------------------------------------------------
// Advisory estimates (SEC-10, subscription-economics wave E8, decision D9)
// ---------------------------------------------------------------------------
//
// The only path from a calibrated economics estimate to production routing.
// `optimal_score` may read a per-account advisory window cap in place of the
// account's own EWMA `CapEstimate`. The pool mean that cap is weighed against
// is taken over the same EFFECTIVE caps (`optimal_scores`: the advisory cap
// where one is consumed, the EWMA cap otherwise), so one cap figure scores the
// same whichever path delivered it, and a pool advised throughout keeps its
// pace ordering instead of saturating every index at the neutral 1.0 (E8
// review). The pressure penalty, the maximus tiebreak and the DEF-572 tie
// rotation are untouched, and the index stays capped at the neutral 1.0, so
// an advisory cap can reorder accounts within the pool but never lift one past
// a fresh account. Every state that is not a fresh, never-superseded
// `calibrated` or `bounded` estimate falls back to the existing policy; with
// no estimate consumed the effective caps ARE the EWMA caps, so the scores
// are the pre-E8 scores bit for bit.
//
// D9's SHAPE, A RECORDED DEVIATION (program §3.8, Deviations 6): D9 names "an
// optional calibrated per-class coefficient source"; the router consumes one
// per-account cap per window, in tokens per full window, because that is the
// unit of the `CapEstimate` it stands in for. The platform serves per-class
// coefficient BOUNDS in meter units per million tokens
// (`EconomicsCalibrationResultDoc`, one row per window slot and token class).
// [`advisory_estimate_from_coefficients`] is the one conversion between the
// two, pinned here so the driver chooses no bound and no unit: per window,
// `cap = full_scale / (Σ_k (mix_k · upper_k) + requests_per_mtok ·
// overhead_upper) × 1 000 000`, with the UPPER coefficient and overhead
// bounds (PRD §8's whole model, `alpha + Σ X·beta + requests·overhead`, less
// the per-segment `alpha`; the smallest cap the served bounds admit), a token
// mix and a request rate the driver supplies, `valid_until` = the oldest
// row's OWN `computed_at` + horizon (never `provenance.fold.applied_at`, the
// organization's newest apply, one value on every row), the regime word from
// `regime_id`, and a refusal for a row of another window or account, an
// undated row, a superseded row, a quarantined class (keyed on the row's
// regime), an unknown coefficient or overhead bound (never folded as zero),
// mixed regimes or any class that is not `calibrated` or `bounded`. What the
// served document does not carry (the meter's full scale, the token mix, the
// request rate) is the driver's contract, stated on that function. A regime
// is a SERIES' (account, meter, window slot: `calibrate::prior_regime`), so
// [`resolve_advisory_caps`] keys its regime conflict and its staleness per
// window (E8 review round 4).
//
// INERT in E8: no production `AdvisoryEstimates` implementation exists and no
// composition attaches one (`src/edge_runtime.rs` and `apps/throttle-rc` are
// untouched), and `[router].advisory_estimates` defaults to `false`, so every
// pick is the pre-E8 policy. Driver in the real daemon: a `throttle-rc`
// composition that reads `GET /api/v1/economics/fleet?section=calibrations`
// (E7; the `fleet` scope, whose masked `subject.account_ref` the `org` scope
// does not serve), joins each account's rows on that reference, converts them
// with [`advisory_estimate_from_coefficients`] into [`AdvisoryEstimate`]s and
// calls
// `StateStore::attach_advisory_estimates(config.router().advisory_estimates,
// source)` — buildable only after operator gate G3 (BEY-5840) has produced
// calibrations, and consumed only after the operator's G5 flip.

/// The edge's closed mirror of the platform estimator's seven publication
/// words (`crates/throttle-platform/src/economics/estimator.rs::Publication`,
/// PRD §8). The root crate never depends on the platform
/// (`scripts/rc-dependency-direction.sh`), so the twin is pinned by STRING on
/// both sides, never by import.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AdvisoryPublication {
    /// Finite useful bounds, qualified alignment, a passing holdout.
    Calibrated,
    /// Informative bounds; the requested precision was not reached.
    Bounded,
    /// No positive lower bound — never read as free capacity.
    BelowResolution,
    /// Token mix or overhead confounding leaves the coefficient unresolved.
    Unidentifiable,
    /// Unrelated activity prevents an estimate.
    Contaminated,
    /// A regime change or fit failure invalidates a constant rate.
    Unstable,
    /// Required source semantics, window model or alignment unavailable.
    Unsupported,
}

impl AdvisoryPublication {
    /// Every state, in the estimator's (PRD §8) order.
    pub const ALL: [Self; 7] = [
        Self::Calibrated,
        Self::Bounded,
        Self::BelowResolution,
        Self::Unidentifiable,
        Self::Contaminated,
        Self::Unstable,
        Self::Unsupported,
    ];

    /// The stored word, spelled exactly as the estimator stores it.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Calibrated => "calibrated",
            Self::Bounded => "bounded",
            Self::BelowResolution => "below_resolution",
            Self::Unidentifiable => "unidentifiable",
            Self::Contaminated => "contaminated",
            Self::Unstable => "unstable",
            Self::Unsupported => "unsupported",
        }
    }

    /// Whether the router may consume a cap published in this state (D9):
    /// `calibrated` and `bounded` only. `below_resolution` has no positive
    /// lower bound, so consuming it could read as free capacity.
    pub const fn is_consumable(self) -> bool {
        matches!(self, Self::Calibrated | Self::Bounded)
    }
}

/// One advisory window-cap estimate for one account, in the edge's shape.
/// Caps are tokens per full provider window — the unit of the EWMA
/// `CapEstimate` they stand in for. `None` is an unpublished window, never a
/// zero. A served calibration becomes one through
/// [`advisory_estimate_from_coefficients`] (the D9 shape deviation, section
/// comment above).
#[derive(Debug, Clone, PartialEq)]
pub struct AdvisoryEstimate {
    /// Tokens one full 5h window carries.
    pub cap_5h_tokens: Option<f64>,
    /// Tokens one full 7d window carries.
    pub cap_7d_tokens: Option<f64>,
    /// The estimator's publication state for this estimate.
    pub publication: AdvisoryPublication,
    /// The regime the estimate was fitted under. A platform regime is a
    /// SERIES' (account, meter, window slot), so two estimates for one
    /// account that publish the SAME window and name different regimes are
    /// a conflict; a 5h and a 7d estimate under different regimes are not
    /// ([`resolve_advisory_caps`]).
    pub regime: String,
    /// The estimator version that produced it (carried for the receipt).
    pub estimator_version: String,
    /// When the estimate was observed, epoch seconds.
    pub observed_at_secs: u64,
    /// The first epoch second at which it is stale.
    pub valid_until_secs: u64,
    /// The served result's `superseded_by`: a result a later one replaced.
    /// An estimate that names one is NEVER consumed, whatever its
    /// publication and validity say.
    pub superseded_by: Option<String>,
}

/// The advisory source the router reads at its boundary (D9; the
/// `quota_observation::QuotaObservationSink` pattern). Called on the serve
/// path, once per `optimal` candidate per pick, with no store lock held, so an
/// implementation MUST answer from memory: a source fed by the platform
/// refreshes its snapshot off the request path and never performs I/O here.
///
/// INERT in E8: no production implementor, nothing attaches one (see the
/// section comment above for the real-daemon driver).
pub trait AdvisoryEstimates: Send + Sync {
    /// The estimate for `account` at `now_secs`, if the source holds one.
    fn estimate(&self, account: &str, now_secs: u64) -> Option<AdvisoryEstimate>;

    /// Every estimate the source holds for `account` — a source keyed by
    /// window, segment or token class may hold more than one. The router
    /// reads this, so that two estimates of one window naming different
    /// regimes fall back as a conflict instead of one of them being taken.
    /// Defaults to [`Self::estimate`].
    fn estimates(&self, account: &str, now_secs: u64) -> Vec<AdvisoryEstimate> {
        self.estimate(account, now_secs).into_iter().collect()
    }
}

/// The shareable source the store carries.
pub type SharedAdvisoryEstimates = Arc<dyn AdvisoryEstimates>;

/// The window caps `optimal_score` consumes in place of the account's EWMA
/// `CapEstimate`. A `None` window keeps the EWMA cap.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct AdvisoryCaps {
    /// The advisory 5h cap, tokens.
    pub cap_5h: Option<f64>,
    /// The advisory 7d cap, tokens.
    pub cap_7d: Option<f64>,
}

/// D9's resolution rule for one estimate: consumable ONLY when its
/// publication is `calibrated` or `bounded`, it names no `superseded_by`,
/// `observed_at_secs <= now_secs < valid_until_secs`, and the window's cap is
/// finite and positive. A zero, negative or non-finite cap is never consumed
/// (never "free", never zero); `None` when no window is consumable. The
/// `[router].advisory_estimates` flag is checked by the store before this is
/// reached (`StateStore::advisory_caps`).
pub fn advisory_caps(est: &AdvisoryEstimate, now_secs: u64) -> Option<AdvisoryCaps> {
    if !est.publication.is_consumable() || est.superseded_by.is_some() {
        return None;
    }
    if now_secs >= est.valid_until_secs || est.observed_at_secs > now_secs {
        return None;
    }
    let usable = |cap: Option<f64>| cap.filter(|value| value.is_finite() && *value > 0.0);
    let caps = AdvisoryCaps {
        cap_5h: usable(est.cap_5h_tokens),
        cap_7d: usable(est.cap_7d_tokens),
    };
    (caps.cap_5h.is_some() || caps.cap_7d.is_some()).then_some(caps)
}

/// Resolve every estimate a source holds for one account, ONE WINDOW AT A
/// TIME. A platform regime belongs to a series (account, meter, window slot:
/// `calibrate::prior_regime` reads the prior regime per slot), so an
/// account whose 5h series drifted carries a candidate regime on its 5h
/// estimate while its 7d estimate stays `base`; and a 7d segment closes
/// weekly, so its estimate goes stale on its own clock. Per window, the
/// estimates that publish it (`Some` cap, usable or not) must all name one
/// regime, or that window is a conflict and falls back; an estimate of that
/// window that does not resolve on its own (stale, superseded, not
/// consumable, or an unusable cap for it) falls that window back, because
/// one stale or unsupported coefficient means the window is not calibrated;
/// agreeing estimates yield the smallest (most conservative) cap. A window
/// that falls back keeps its EWMA cap while the other window is consumed
/// (E8 review round 4: an account-level rule refused every account that had
/// ever drifted in one window, on both windows, forever). `None` when
/// neither window resolves.
pub fn resolve_advisory_caps(
    estimates: &[AdvisoryEstimate],
    now_secs: u64,
) -> Option<AdvisoryCaps> {
    let caps = AdvisoryCaps {
        cap_5h: resolve_window(
            estimates,
            now_secs,
            |estimate| estimate.cap_5h_tokens,
            |caps| caps.cap_5h,
        ),
        cap_7d: resolve_window(
            estimates,
            now_secs,
            |estimate| estimate.cap_7d_tokens,
            |caps| caps.cap_7d,
        ),
    };
    (caps.cap_5h.is_some() || caps.cap_7d.is_some()).then_some(caps)
}

/// One window of [`resolve_advisory_caps`]: the estimates that publish the
/// window (`published` is `Some`) name one regime and each resolve to a
/// usable cap for it (`consumed`), or the window is `None`; the smallest cap
/// otherwise. No allocation: it runs on the serve path.
fn resolve_window(
    estimates: &[AdvisoryEstimate],
    now_secs: u64,
    published: impl Fn(&AdvisoryEstimate) -> Option<f64>,
    consumed: impl Fn(&AdvisoryCaps) -> Option<f64>,
) -> Option<f64> {
    let mut window = estimates
        .iter()
        .filter(|estimate| published(estimate).is_some());
    let first = window.next()?;
    let mut cap = advisory_caps(first, now_secs).and_then(|caps| consumed(&caps))?;
    for estimate in window {
        if estimate.regime != first.regime {
            return None;
        }
        cap = cap.min(advisory_caps(estimate, now_secs).and_then(|caps| consumed(&caps))?);
    }
    Some(cap)
}

/// The provider window an [`AdvisoryEstimate`] cap covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryWindow {
    /// The 5-hour window (stands in for `est_cap_5h`).
    FiveHour,
    /// The 7-day window (stands in for `est_cap_7d`).
    SevenDay,
}

impl AdvisoryWindow {
    /// The platform's window slot word for this window (0058's
    /// `window_slot` CHECK words, served as a result's `window` and a drift
    /// notice's `window_kind_native`), copied by STRING.
    pub const fn slot(self) -> &'static str {
        match self {
            Self::FiveHour => "five_hour",
            Self::SevenDay => "seven_day",
        }
    }
}

/// The four disjoint token classes in the platform estimator's column order
/// (`economics::estimator::TokenClass::ALL`), copied by STRING because the
/// root crate never imports the platform; the platform's twin test pins the
/// same literal. The token mix and every served row are keyed by these words.
pub const ADVISORY_TOKEN_CLASSES: [&str; 4] = ["input", "cache_read", "cache_write", "output"];

/// The unit every served coefficient carries
/// (`economics::calibrate::RESULT_UNIT`): meter units per million tokens of
/// the class.
pub const ADVISORY_COEFFICIENT_UNIT: &str = "meter_units_per_mtok";

/// Tokens per coefficient unit (`economics::estimator::TOKENS_PER_UNIT`).
pub const ADVISORY_TOKENS_PER_UNIT: f64 = 1_000_000.0;

/// The unit every served per-request overhead bound carries
/// (`economics::estimator::OVERHEAD_UNIT`): meter units per upstream request.
pub const ADVISORY_OVERHEAD_UNIT: &str = "meter_units_per_request";

/// One served calibration result, in the fields of the platform's
/// `EconomicsCalibrationResultDoc` the conversion reads, copied by string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedCoefficient {
    /// `subject.account_ref`: the masked account the row calibrates, served
    /// on the `fleet` scope only; `None` on a cohort (`org`, `teams/:id`,
    /// `me`) row, which the conversion refuses.
    pub account_ref: Option<String>,
    /// `provider`.
    pub provider: String,
    /// `model`, when the row's segment names one.
    pub model: Option<String>,
    /// `window`: the provider-native window slot ([`AdvisoryWindow::slot`]).
    pub window: String,
    /// `class`: one of [`ADVISORY_TOKEN_CLASSES`].
    pub class: String,
    /// `unit`: must be [`ADVISORY_COEFFICIENT_UNIT`].
    pub unit: String,
    /// `publication_state`: one of the seven [`AdvisoryPublication`] words.
    pub publication_state: String,
    /// `bounds.lower.value`, decimal text, copied verbatim; never read by the
    /// conversion (it would overstate capacity).
    pub lower: Option<String>,
    /// `estimate.value`, decimal text, copied verbatim; never read by the
    /// conversion (it would overstate capacity).
    pub estimate: Option<String>,
    /// `bounds.upper.value`, decimal text; `None` when the served bound is
    /// `unknown` (no value), never a zero. The ONLY coefficient bound the
    /// conversion reads.
    pub upper: Option<String>,
    /// `overhead.upper.value`: the row's segment's per-request overhead
    /// upper bound (PRD §8's `requests · overhead` term), decimal text in
    /// `overhead_unit`. `None` when the served bound is `unknown` or the
    /// document serves no `overhead` (one written before the E8 review's
    /// round 4), never a zero: the conversion refuses such a row
    /// ([`AdvisoryRefusal::UnresolvedOverhead`]).
    pub overhead_upper: Option<String>,
    /// `overhead.upper.unit`: must be [`ADVISORY_OVERHEAD_UNIT`]; `None` when
    /// no `overhead` is served.
    pub overhead_unit: Option<String>,
    /// `regime_id`; `None` is the base regime, a value is the candidate
    /// regime a drift quarantine opened (and every later consistent segment
    /// of that series carries forward).
    pub regime_id: Option<String>,
    /// `superseded_by`. Reserved: no platform statement writes it today
    /// (0058 grants no UPDATE and `calibrate::RESULT_INSERT` omits it), so
    /// the drift notice is the only platform-side quarantine signal; refused
    /// when present, for the writer that may come.
    pub superseded_by: Option<String>,
    /// `estimator_version`.
    pub estimator_version: String,
    /// The row's OWN `computed_at` (served per result since the E8 review,
    /// round 2), epoch seconds with the microsecond fraction dropped. NEVER
    /// `provenance.fold.applied_at`: that is the organization's newest
    /// `Calibrate` write, one value on every row, so a row dated by it reads
    /// as fresh as the newest calibration anywhere in the organization and
    /// escapes a drift notice detected after its own computation. `None`
    /// when the served row carries no `computed_at` (a document written
    /// before it was served): the conversion refuses an undated row.
    pub computed_at_secs: Option<u64>,
}

/// One served `drift[]` notice (`EconomicsDriftDoc`), copied by string. The
/// platform serves one per candidate regime, window slot and token class
/// (`economics::read_model::DRIFT_PAGE`, since the E8 review's round 3): the
/// regime's OPENING, its earliest row in the period, stamped with that row's
/// computation to the second and naming the regime. A later consistent
/// segment that carries the regime forward adds no notice. A notice names NO
/// account: it is the organization's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServedDriftNotice {
    /// `window_kind_native`: the window slot word.
    pub window: String,
    /// `class`: the token class word.
    pub class: String,
    /// `detected_at`, epoch seconds.
    pub detected_at_secs: u64,
    /// `regime_id`: the candidate regime the notice opens. `None` on a
    /// document written before the platform served it; such a notice cannot
    /// be told apart from a carried-forward row, so it stands alone under
    /// the timestamp rule ([`advisory_estimate_from_coefficients`]).
    pub regime_id: Option<String>,
}

/// Everything one window's conversion reads.
#[derive(Debug, Clone, PartialEq)]
pub struct CoefficientConversion<'a> {
    /// The window being converted; every row must name its slot.
    pub window: AdvisoryWindow,
    /// The masked `account_ref` the driver joined to the edge account the
    /// estimate is for; every row must name it.
    pub account_ref: &'a str,
    /// The meter's full window in its own unit (100 for a `percent` series).
    pub full_scale_meter_units: f64,
    /// The share of each class in [`ADVISORY_TOKEN_CLASSES`] order: finite,
    /// non-negative, summing to one.
    pub token_mix: [f64; 4],
    /// Upstream requests per million tokens of the mix (the same workload
    /// profile's attempts ÷ tokens × 1 000 000): the per-request overhead is
    /// charged at this rate. Finite and positive — every request carries
    /// tokens, so a zero would fold the overhead away.
    pub requests_per_mtok: f64,
    /// How long after its oldest coefficient the estimate stays valid.
    pub horizon_secs: u64,
    /// The account's current rows for this window (the newest row per
    /// class: `superseded_by` is unwritten on the platform).
    pub coefficients: &'a [ServedCoefficient],
    /// The served `drift[]` notices, every window; the conversion reads the
    /// ones for its own window.
    pub drift_notices: &'a [ServedDriftNotice],
    /// The body's `drift_saturated`: the platform cut the drift list at its
    /// page cap (`api::DISTRIBUTION_MAX`), so a notice that would
    /// quarantine a row may be missing. The driver passes `true` when the
    /// body serves `true` OR omits the word — an unread list is never a
    /// complete one. A saturated body converts nothing
    /// ([`AdvisoryRefusal::DriftSaturated`]).
    pub drift_saturated: bool,
}

/// Why a served calibration did not become an [`AdvisoryEstimate`]. Every
/// refusal leaves the account on the existing `CapEstimate` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisoryRefusal {
    /// The token mix is not finite non-negative shares summing to one.
    TokenMix,
    /// The meter's full scale is not finite and positive.
    FullScale,
    /// The validity horizon is zero.
    Horizon,
    /// The request rate is not finite and positive.
    RequestRate,
    /// The served drift list was cut at the platform's page cap
    /// (`drift_saturated`), or its word was not served: a notice that would
    /// quarantine a row may be missing, so no row of the body converts.
    /// Never read as "no drift".
    DriftSaturated,
    /// A row names a class outside [`ADVISORY_TOKEN_CLASSES`].
    UnknownClass(String),
    /// A row names another window slot than the conversion's.
    Window {
        /// The class.
        class: String,
        /// The served `window` word.
        window: String,
    },
    /// A row names no `account_ref` (a cohort row) or another account than
    /// the one the driver joined.
    Subject(String),
    /// The rows name more than one provider or model.
    SubjectConflict,
    /// A row carries no `computed_at`, so nothing can date it.
    Undated(String),
    /// A class the mix carries has no served row, or more than one.
    Coverage(String),
    /// A row names `superseded_by`.
    Superseded(String),
    /// A regime opening for the row's window and class that the row's
    /// regime does not explain: another regime opened at or after the row's
    /// computation (a base row, or a candidate row beside ANOTHER regime's
    /// notice), or, on a notice that names no regime, one strictly after a
    /// candidate row's. The result is quarantined, even though its own row
    /// is untouched.
    Quarantined(String),
    /// A row's unit is not [`ADVISORY_COEFFICIENT_UNIT`], or its overhead's
    /// is not [`ADVISORY_OVERHEAD_UNIT`].
    Unit(String),
    /// A row's publication is not `calibrated` or `bounded`.
    NotConsumable {
        /// The class.
        class: String,
        /// The served publication word.
        publication: String,
    },
    /// A row's upper bound is unknown, or not a finite non-negative number.
    UnresolvedUpper(String),
    /// A row read serves no known per-request overhead upper bound: the
    /// bound is `unknown`, the document serves no `overhead`, or the text is
    /// not a finite non-negative number. The term is unknown, never zero.
    UnresolvedOverhead(String),
    /// The rows name more than one regime.
    RegimeConflict,
    /// The rows name more than one estimator version.
    EstimatorConflict,
    /// `Σ mix · upper + requests_per_mtok · overhead_upper` is not finite
    /// and positive: no cap, never free capacity.
    NoRate,
}

/// A served coefficient's decimal text as a finite non-negative number;
/// `None` for an absent, unparsable, non-finite or negative value (never a
/// zero).
fn coefficient(text: Option<&str>) -> Option<f64> {
    text.and_then(|text| text.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite() && *value >= 0.0)
}

/// D9's conversion, the one way a served calibration reaches the router: the
/// account's per-class coefficient rows for ONE window become one
/// [`AdvisoryEstimate`] carrying that window's cap and no other.
///
/// * **The cap.** `cap = full_scale / (Σ_k (mix_k · upper_k) +
///   requests_per_mtok · overhead_upper) × ADVISORY_TOKENS_PER_UNIT` tokens
///   per full window: PRD §9's capacity expression `remaining / (dot(beta,
///   t) + r · overhead)` over a full window, for a million tokens of the mix
///   carried by `r = requests_per_mtok` upstream attempts. It is PRD §8's
///   fitted model (`alpha + Σ X·beta + requests · overhead`) less the
///   segment's `alpha`, a per-segment intercept, not a rate; PRD §9 sets the
///   overhead to zero "only when the qualified model establishes that
///   choice; unknown overhead remains uncertainty". Only the UPPER bounds are
///   read, of every class coefficient and of the per-request overhead: the
///   most meter a million tokens of the mix, with the requests that carry
///   them, can move, so the smallest cap the served bounds admit. The lower
///   bounds and the central estimate each give a larger cap and overstate
///   capacity. The overhead is a nonnegative term of the model, so a row
///   whose overhead is unknown is refused, never charged as zero (E8 review
///   round 4: the conversion left the term out, and the cap overstated
///   capacity by its share).
/// * **The rows handed over.** Every row names the conversion's window slot
///   ([`AdvisoryWindow::slot`]) and the masked `account_ref` the driver
///   joined (a cohort row, with none, is refused), and all name one provider
///   and one model.
/// * **The rows read.** Only classes with a positive share; each must have
///   exactly one row, dated by its OWN `computed_at`, in
///   [`ADVISORY_COEFFICIENT_UNIT`], published `calibrated` or `bounded`,
///   with a known finite non-negative upper bound and a known finite
///   non-negative overhead upper bound in [`ADVISORY_OVERHEAD_UNIT`], no
///   `superseded_by`, and not quarantined. The overhead charged is the
///   largest of the rows read (each row serves its own segment's pair).
///   Every row names one regime (`regime_id`, the word `base` when absent)
///   and one estimator version. The regime is the window's series' own: a
///   5h and a 7d estimate of one account may name different regimes
///   ([`resolve_advisory_caps`] keys its conflict per window).
/// * **A cut drift list converts nothing.** The platform serves at most
///   `api::DISTRIBUTION_MAX` notices and says `drift_saturated` when it cut
///   the list; the notices it cut are unknown, so a saturated body (or one
///   that does not serve the word) refuses every conversion
///   ([`AdvisoryRefusal::DriftSaturated`]), never a cap from a row whose
///   quarantining notice was cut.
/// * **Quarantine, keyed on the regime's opening.** A drift quarantine
///   leaves the stale rows untouched and gives the new results a candidate
///   `regime_id`, which the series' later consistent segments carry
///   forward. The platform serves one `drift[]` notice per regime OPENING,
///   window slot and token class, naming the regime; the conversion also
///   keeps only the earliest notice of each regime, slot and class, so a
///   carried-forward row a document still lists never re-opens anything. A
///   notice of the row's OWN regime never quarantines it. Any other regime
///   opened at or after the row's computation does, for a base row and a
///   candidate row alike (a later drift, or a candidate regime opened after
///   a base row). A notice that names no regime (a document written before
///   it was served) stands alone under the timestamp rule: at or after a
///   base row's computation, strictly after a candidate row's. Notices name
///   no account, so another account's drift refuses this one's rows too — an
///   over-refusal that falls back to the existing policy, never a wrong
///   cap, and it ends with this account's next row computed after the
///   opening. Stale and candidate rows handed over together are a regime
///   conflict. `superseded_by` is refused when present, but no platform
///   statement writes it today, so the drift notice is the only
///   platform-side quarantine signal.
/// * **The estimate.** `bounded` when any row read is `bounded`, else
///   `calibrated`; `observed_at` is the newest row's `computed_at` and
///   `valid_until` is the OLDEST row's `computed_at` plus `horizon_secs` —
///   never `provenance.fold.applied_at`, which is one org-wide value on every
///   row.
///
/// What the served document does not carry is the driver's contract, stated
/// here because the conversion cannot check it:
/// * **The meter's full scale.** Coefficients are published in the generic
///   [`ADVISORY_COEFFICIENT_UNIT`]; the series' own unit is not served. The
///   driver passes 100 for a `percent` series and converts no `requests`
///   series, because a request meter gives no token cap.
/// * **The token mix.** The driver's input, from the account's recent
///   disjoint class shares (the workload profile's token vector). The cap is
///   only as good as the mix.
/// * **The request rate.** [`CoefficientConversion::requests_per_mtok`],
///   from the same workload profile: upstream attempts (retries included,
///   since the overhead is charged per upstream attempt, PRD §9) per million
///   tokens of the mix. Finite and positive, or the conversion refuses
///   ([`AdvisoryRefusal::RequestRate`]).
/// * **The account join.** The `org` scope serves a cohort
///   (`provider/plan`), not an account: `subject.account_ref` is absent
///   there, and the conversion refuses such a row. A per-account estimate
///   reads the `fleet` scope (`GET /api/v1/economics/fleet?section=
///   calibrations`), whose masked `account_ref` the driver joins against the
///   masked alias ids of the edge's own accounts (E3 `entitlement_aliases`)
///   and passes as [`CoefficientConversion::account_ref`]. A row the driver
///   cannot join is not converted.
/// * **The period.** Rows and notices are both selected over the request
///   period; it must end today, or a drift after it is not served. A regime
///   opened before the period is served at its first row inside it, a later
///   instant than its opening, so it can only over-refuse a row of the
///   period.
/// * **The drift list's completeness.** `drift_saturated` is the body's
///   word, `true` when the body omits it.
///
/// INERT in E8: no production caller. Driver: the `throttle-rc` composition
/// named in the section comment above, after G3; its use is the operator's G5
/// flip.
pub fn advisory_estimate_from_coefficients(
    input: &CoefficientConversion<'_>,
) -> Result<AdvisoryEstimate, AdvisoryRefusal> {
    let mix = input.token_mix;
    let total: f64 = mix.iter().sum();
    if mix.iter().any(|share| !share.is_finite() || *share < 0.0) || (total - 1.0).abs() > 1e-9 {
        return Err(AdvisoryRefusal::TokenMix);
    }
    if !(input.full_scale_meter_units.is_finite() && input.full_scale_meter_units > 0.0) {
        return Err(AdvisoryRefusal::FullScale);
    }
    if input.horizon_secs == 0 {
        return Err(AdvisoryRefusal::Horizon);
    }
    if !(input.requests_per_mtok.is_finite() && input.requests_per_mtok > 0.0) {
        return Err(AdvisoryRefusal::RequestRate);
    }
    // A cut list may have dropped the very notice that quarantines a row:
    // nothing converts over it.
    if input.drift_saturated {
        return Err(AdvisoryRefusal::DriftSaturated);
    }
    if let Some(row) = input
        .coefficients
        .iter()
        .find(|row| !ADVISORY_TOKEN_CLASSES.contains(&row.class.as_str()))
    {
        return Err(AdvisoryRefusal::UnknownClass(row.class.clone()));
    }
    let slot = input.window.slot();
    for row in input.coefficients {
        if row.window != slot {
            return Err(AdvisoryRefusal::Window {
                class: row.class.clone(),
                window: row.window.clone(),
            });
        }
        if row.account_ref.as_deref() != Some(input.account_ref) {
            return Err(AdvisoryRefusal::Subject(row.class.clone()));
        }
    }
    if let Some(first) = input.coefficients.first() {
        if input
            .coefficients
            .iter()
            .any(|row| row.provider != first.provider || row.model != first.model)
        {
            return Err(AdvisoryRefusal::SubjectConflict);
        }
    }
    let carried = |row: &&ServedCoefficient| {
        ADVISORY_TOKEN_CLASSES
            .iter()
            .position(|class| *class == row.class)
            .is_some_and(|index| mix[index] > 0.0)
    };
    let rows: Vec<&ServedCoefficient> = input.coefficients.iter().filter(carried).collect();
    // The regime openings for this window: the earliest notice of each
    // regime, slot and class. A notice that names no regime cannot be told
    // apart from a carried-forward row, so it stands alone.
    let openings: Vec<&ServedDriftNotice> = input
        .drift_notices
        .iter()
        .filter(|notice| notice.window == slot)
        .filter(|notice| match notice.regime_id.as_deref() {
            None => true,
            Some(regime) => !input.drift_notices.iter().any(|earlier| {
                earlier.regime_id.as_deref() == Some(regime)
                    && earlier.window == notice.window
                    && earlier.class == notice.class
                    && earlier.detected_at_secs < notice.detected_at_secs
            }),
        })
        .collect();
    let mut publication = AdvisoryPublication::Calibrated;
    let mut uppers = [None::<f64>; 4];
    let mut overhead_upper = 0.0_f64;
    let mut computed = Vec::with_capacity(rows.len());
    for row in &rows {
        if row.superseded_by.is_some() {
            return Err(AdvisoryRefusal::Superseded(row.class.clone()));
        }
        let computed_at = row
            .computed_at_secs
            .ok_or_else(|| AdvisoryRefusal::Undated(row.class.clone()))?;
        computed.push(computed_at);
        // Keyed on the regime's opening: the row's own regime never
        // quarantines it; any other regime opened at or after its
        // computation does. A notice naming no regime keeps the timestamp
        // rule (a candidate row's own notice carries its own computation).
        let explained = |notice: &ServedDriftNotice| {
            let detected = notice.detected_at_secs;
            match (row.regime_id.as_deref(), notice.regime_id.as_deref()) {
                (Some(own), Some(opened)) if own == opened => true,
                (Some(_), None) => detected <= computed_at,
                _ => detected < computed_at,
            }
        };
        if openings
            .iter()
            .any(|notice| notice.class == row.class && !explained(notice))
        {
            return Err(AdvisoryRefusal::Quarantined(row.class.clone()));
        }
        if row.unit != ADVISORY_COEFFICIENT_UNIT {
            return Err(AdvisoryRefusal::Unit(row.unit.clone()));
        }
        let served = AdvisoryPublication::ALL
            .into_iter()
            .find(|word| word.as_str() == row.publication_state)
            .filter(|word| word.is_consumable());
        let Some(served) = served else {
            return Err(AdvisoryRefusal::NotConsumable {
                class: row.class.clone(),
                publication: row.publication_state.clone(),
            });
        };
        if served == AdvisoryPublication::Bounded {
            publication = AdvisoryPublication::Bounded;
        }
        // D9: the upper coefficient bound, the smallest cap; never the lower
        // bound or the central estimate.
        let upper = coefficient(row.upper.as_deref())
            .ok_or_else(|| AdvisoryRefusal::UnresolvedUpper(row.class.clone()))?;
        // PRD §8's `requests · overhead` term: the upper bound, charged per
        // upstream request; unknown is refused, never folded as zero.
        let overhead = coefficient(row.overhead_upper.as_deref())
            .ok_or_else(|| AdvisoryRefusal::UnresolvedOverhead(row.class.clone()))?;
        if row.overhead_unit.as_deref() != Some(ADVISORY_OVERHEAD_UNIT) {
            return Err(AdvisoryRefusal::Unit(
                row.overhead_unit.clone().unwrap_or_default(),
            ));
        }
        overhead_upper = overhead_upper.max(overhead);
        let index = ADVISORY_TOKEN_CLASSES
            .iter()
            .position(|class| *class == row.class)
            .unwrap_or_default();
        if uppers[index].replace(upper).is_some() {
            return Err(AdvisoryRefusal::Coverage(row.class.clone()));
        }
    }
    let regime = |row: &&ServedCoefficient| row.regime_id.as_deref().unwrap_or("base").to_owned();
    let first = rows.first();
    if rows
        .iter()
        .any(|row| Some(regime(row)) != first.map(regime))
    {
        return Err(AdvisoryRefusal::RegimeConflict);
    }
    if rows
        .iter()
        .any(|row| Some(&row.estimator_version) != first.map(|first| &first.estimator_version))
    {
        return Err(AdvisoryRefusal::EstimatorConflict);
    }
    let mut rate = 0.0;
    for (index, share) in mix.iter().enumerate() {
        if *share > 0.0 {
            let upper = uppers[index].ok_or_else(|| {
                AdvisoryRefusal::Coverage(ADVISORY_TOKEN_CLASSES[index].to_owned())
            })?;
            rate += share * upper;
        }
    }
    rate += input.requests_per_mtok * overhead_upper;
    if !(rate.is_finite() && rate > 0.0) {
        return Err(AdvisoryRefusal::NoRate);
    }
    let cap = input.full_scale_meter_units / rate * ADVISORY_TOKENS_PER_UNIT;
    if !(cap.is_finite() && cap > 0.0) {
        return Err(AdvisoryRefusal::NoRate);
    }
    let Some(first) = first else {
        return Err(AdvisoryRefusal::NoRate);
    };
    // Every row read is dated (`Undated` above); `computed` is non-empty
    // because `first` is.
    let oldest = computed.iter().copied().min().unwrap_or_default();
    let newest = computed.iter().copied().max().unwrap_or_default();
    let (cap_5h_tokens, cap_7d_tokens) = match input.window {
        AdvisoryWindow::FiveHour => (Some(cap), None),
        AdvisoryWindow::SevenDay => (None, Some(cap)),
    };
    Ok(AdvisoryEstimate {
        cap_5h_tokens,
        cap_7d_tokens,
        publication,
        regime: regime(first),
        estimator_version: first.estimator_version.clone(),
        observed_at_secs: newest,
        valid_until_secs: oldest.saturating_add(input.horizon_secs),
        superseded_by: None,
    })
}

/// Online economic score used by the `optimal` plan.
///
/// A request consumes both provider windows, so the smaller sustainable index
/// is the binding opportunity cost. Missing reset evidence is omitted instead
/// of invented; a completely unknown account receives neutral score 1. The
/// shared pressure term prevents an attractive quota clock from overriding a
/// live burst signal.
fn optimal_score(
    d: &AccountRoutingData,
    now_secs: u64,
    burst_rpm_limit: u32,
    mean_cap_5h: Option<f64>,
    mean_cap_7d: Option<f64>,
    advisory: Option<AdvisoryCaps>,
) -> f64 {
    // D9: a consumable advisory cap stands in for the account's own EWMA cap
    // in its capacity weight; the means it is weighed against are over the
    // same effective caps (`optimal_scores`). `None` (the flag off, no source
    // attached, or any non-consumable estimate) is the pre-E8 computation
    // exactly.
    let (advisory_5h, advisory_7d) =
        advisory.map_or((None, None), |caps| (caps.cap_5h, caps.cap_7d));
    let five_hour = window_sustainable_index(
        d.util_5h,
        d.reset_5h_secs,
        now_secs,
        WINDOW_5H_SECS,
        advisory_5h.unwrap_or(d.est_cap_5h),
        mean_cap_5h,
    );
    let seven_day = window_sustainable_index(
        d.util_7d,
        d.reset_7d_secs,
        now_secs,
        WINDOW_7D_SECS,
        advisory_7d.unwrap_or(d.est_cap_7d),
        mean_cap_7d,
    );
    let sustainable = match (five_hour, seven_day) {
        (Some(five), Some(seven)) => five.min(seven),
        (Some(known), None) | (None, Some(known)) => known,
        (None, None) => 1.0,
    };

    sustainable * routing_pressure_penalty(d, now_secs, burst_rpm_limit)
}

/// Score every `optimal` candidate, in order: `(account, optimal score,
/// maximus tiebreak)`. This is what the `optimal` arm of [`pick_account`]
/// ranks — it calls this — so a caller holding the same candidate set and
/// snapshot sees exactly the scores the pick was made on. The advisory source
/// is read once per candidate through the store (`StateStore::advisory_caps`),
/// which answers `None` unless `[router].advisory_estimates` is on and a
/// source is attached, BEFORE the pool means are taken: each mean is over the
/// candidates' EFFECTIVE caps (the consumed advisory cap, else the EWMA cap),
/// so an account's cap is weighed against a mean of the same caps the pool
/// scores on. With nothing consumed the effective caps are the EWMA caps, so
/// the means and the scores are the pre-E8 ones bit for bit. Read-only: it
/// records no stickiness and advances no rotation, so it also serves the
/// same-workload advisory comparison PRD §13 step 6 requires before any G5
/// flip (the advisory and pre-E8 score vectors on one snapshot).
pub fn optimal_scores<'a>(
    candidates: &[&'a AccountConfig],
    state: &StateStore,
    snap: &RoutingSnapshot,
    burst_rpm_limit: u32,
) -> Vec<(&'a AccountConfig, f64, f64)> {
    let resolved: Vec<(&'a AccountConfig, AccountRoutingData, Option<AdvisoryCaps>)> = candidates
        .iter()
        .copied()
        .map(|account| {
            let d = get_data(&account.name, snap);
            let advisory = state.advisory_caps(&account.name, snap.now_secs);
            (account, d, advisory)
        })
        .collect();
    let mean_cap_5h = mean_calibrated_cap(resolved.iter().map(|(_, d, advisory)| {
        advisory
            .and_then(|caps| caps.cap_5h)
            .unwrap_or(d.est_cap_5h)
    }));
    let mean_cap_7d = mean_calibrated_cap(resolved.iter().map(|(_, d, advisory)| {
        advisory
            .and_then(|caps| caps.cap_7d)
            .unwrap_or(d.est_cap_7d)
    }));
    resolved
        .into_iter()
        .map(|(account, d, advisory)| {
            (
                account,
                optimal_score(
                    &d,
                    snap.now_secs,
                    burst_rpm_limit,
                    mean_cap_5h,
                    mean_cap_7d,
                    advisory,
                ),
                maximus_score(&d, snap.now_secs, burst_rpm_limit),
            )
        })
        .collect()
}

/// Stagger ordering key (ascending = preferred): calm lanes before bouncing
/// ones (recent-429 signal), then lanes clear of their burst ceiling (>= 70%
/// of the burst RPM limit is demoted before it is tried, mirroring the
/// maximus pacing threshold — avoids the costly re-pick loop at the ceiling),
/// then the most-drained 5h window, then the weekly-freshest of the tie.
fn stagger_key(d: &AccountRoutingData, burst_rpm_limit: u32) -> (bool, bool, f64, f64) {
    let near_burst = burst_rpm_limit > 0
        && d.burst_request_count >= (burst_rpm_limit as f64 * 0.7).floor() as usize;
    (d.recent_429 > 0.5, near_burst, -d.util_5h, d.util_7d)
}

/// Helper: check if an account is a viable candidate from the snapshot.
fn is_candidate(
    name: &str,
    snap: &RoutingSnapshot,
    tried: &HashSet<String>,
    burst_rpm_limit: u32,
) -> bool {
    if tried.contains(name) {
        return false;
    }
    match snap.accounts.get(name) {
        Some(d) => {
            d.available
                && !d.exhausted
                && !d.health_check_failed
                && (burst_rpm_limit == 0 || d.burst_request_count < burst_rpm_limit as usize)
        }
        None => true, // no state data = fresh account, available
    }
}

/// Get routing data for an account, falling back to defaults.
fn get_data(name: &str, snap: &RoutingSnapshot) -> AccountRoutingData {
    snap.accounts
        .get(name)
        .cloned()
        .unwrap_or(AccountRoutingData {
            available: true,
            health_check_failed: false,
            exhausted: false,
            cooldown_until_ms: 0,
            util_5h: 0.0,
            util_7d: 0.0,
            reset_5h_secs: None,
            reset_7d_secs: None,
            est_cap_5h: 0.0,
            est_cap_7d: 0.0,
            burst_request_count: 0,
            recent_429: 0.0,
            // Fresh account = admittable, mirroring is_candidate's
            // "no state data = available" (DEF-566).
            admission_headroom: 1.0,
            rpm_tokens: 1.0,
        })
}

// ---------------------------------------------------------------------------
// Account selection
// ---------------------------------------------------------------------------

/// Which arm of [`select_account`] produced the pick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PickArm {
    /// The operator pin.
    Pinned,
    /// A live sticky binding for the request's fingerprint.
    Sticky,
    /// The configured strategy over the remaining candidates.
    Strategy,
}

/// Pick the best account for this request and record a strategy pick as the
/// fingerprint's sticky binding at selection time.
///
/// 1. If a pinned account is set and available, use it.
/// 2. If the conversation fingerprint maps to a sticky account that is still
///    available and not exhausted (and not in `tried`), use it.
/// 3. Otherwise apply `strategy` to pick from all available, non-exhausted candidates
///    not already in `tried`, and record the result as sticky.
///
/// The Codex serve loop uses this form with a model-scoped soft key
/// (BEY-7212). The Claude loop uses [`select_account`] and records the
/// binding only for the account that actually served (BEY-7211), because a
/// warm-start or spill pick of the paid lane leaves this pick unused.
///
/// Returns `None` when every account is on cooldown, disabled, exhausted, or in `tried`.
///
/// Takes a `RoutingSnapshot` (single mutex lock) instead of calling back into the
/// StateStore for each account — reduces lock contention on the hot path.
#[allow(clippy::too_many_arguments)]
pub fn pick_account<'a>(
    accounts: &'a [AccountConfig],
    state: &StateStore,
    snap: &RoutingSnapshot,
    fp: Option<&str>,
    tried: &HashSet<String>,
    sticky_ttl_ms: u64,
    expiry_soon_secs: u64,
    strategy: RoutingStrategy,
    burst_rpm_limit: u32,
    reserved: Option<&str>,
) -> Option<&'a AccountConfig> {
    let (chosen, arm) = select_account(
        accounts,
        state,
        snap,
        fp,
        tried,
        expiry_soon_secs,
        strategy,
        burst_rpm_limit,
        reserved,
    )?;
    // Record stickiness for future requests in this conversation
    if arm == PickArm::Strategy {
        if let Some(fp) = fp {
            state.set_sticky(fp, &chosen.name, sticky_ttl_ms);
        }
    }
    Some(chosen)
}

/// The selection half of [`pick_account`]: identical ordering, and it never
/// writes the sticky map. The caller records (or refreshes) the binding once
/// it knows which account served the request.
#[allow(clippy::too_many_arguments)]
pub fn select_account<'a>(
    accounts: &'a [AccountConfig],
    state: &StateStore,
    snap: &RoutingSnapshot,
    fp: Option<&str>,
    tried: &HashSet<String>,
    expiry_soon_secs: u64,
    strategy: RoutingStrategy,
    burst_rpm_limit: u32,
    reserved: Option<&str>,
) -> Option<(&'a AccountConfig, PickArm)> {
    // Reserved account (e.g. the safety-classifier lane) is never selected for
    // normal traffic, even when pinned or sticky.
    let is_reserved = |name: &str| reserved == Some(name);

    // A pin overrides ordering, never hard safety/availability filters.
    if let Some(pinned) = state.get_pinned() {
        if !tried.contains(&pinned) && !is_reserved(&pinned) {
            if let Some(acc) = accounts.iter().find(|a| a.name == pinned) {
                let d = get_data(&acc.name, snap);
                if d.available && !d.exhausted && !d.health_check_failed {
                    return Some((acc, PickArm::Pinned));
                }
            }
        }
    }

    // Try sticky account first
    if let Some(fp) = fp {
        if let Some(sticky_name) = state.get_sticky(fp) {
            if !is_reserved(&sticky_name) {
                if let Some(acc) = accounts.iter().find(|a| a.name == sticky_name) {
                    if is_candidate(&acc.name, snap, tried, burst_rpm_limit) {
                        return Some((acc, PickArm::Sticky));
                    }
                }
            }
        }
    }

    // Gather candidates: available, not exhausted, not health-check-failed, not tried.
    let candidates: Vec<&AccountConfig> = accounts
        .iter()
        .filter(|a| !is_reserved(&a.name) && is_candidate(&a.name, snap, tried, burst_rpm_limit))
        .collect();

    if candidates.is_empty() {
        return None;
    }

    // DEF-566 headroom partition: candidates that can admit right now rank
    // strictly ahead of admission-saturated ones. The configured strategy's
    // quota-economics ordering applies unchanged WITHIN the chosen partition,
    // so stagger/maximus semantics are preserved while the concentration
    // target migrates under load instead of queueing behind a busy account.
    // Saturated candidates are deliberately not excluded: when every account
    // is saturated the ordering still names the least-bad target and the
    // park stays meaningful.
    let ready: Vec<&AccountConfig> = candidates
        .iter()
        .copied()
        .filter(|a| get_data(&a.name, snap).has_admission_headroom())
        .collect();
    let candidates = if ready.is_empty() { candidates } else { ready };

    let chosen = match strategy {
        // ── Carousel: rotate through accounts in index order ────────────────
        RoutingStrategy::Carousel => {
            let idx = state.next_rr_index() % candidates.len();
            candidates[idx]
        }

        // ── Cushion: most remaining quota (binding window primary, secondary tiebreak) ──
        RoutingStrategy::Cushion => candidates.iter().copied().min_by(|a, b| {
            let da = get_data(&a.name, snap);
            let db = get_data(&b.name, snap);

            let a_binding = da.util_5h.max(da.util_7d);
            let b_binding = db.util_5h.max(db.util_7d);
            let a_secondary = da.util_5h.min(da.util_7d);
            let b_secondary = db.util_5h.min(db.util_7d);

            a_binding
                .partial_cmp(&b_binding)
                .unwrap_or(Ordering::Equal)
                .then_with(|| {
                    a_secondary
                        .partial_cmp(&b_secondary)
                        .unwrap_or(Ordering::Equal)
                })
        })?,

        // ── Optimal: binding sustainable-capacity / shadow-price index ──────
        RoutingStrategy::Optimal => {
            let scored = optimal_scores(&candidates, state, snap, burst_rpm_limit);
            let best = scored
                .iter()
                .max_by(|(_, oa, ma), (_, ob, mb)| {
                    oa.partial_cmp(ob)
                        .unwrap_or(Ordering::Equal)
                        .then_with(|| ma.partial_cmp(mb).unwrap_or(Ordering::Equal))
                })
                .copied()?;
            // DEF-572: `max_by` keeps the LAST of exactly-tied candidates and
            // the pick is immediately frozen by sticky + affinity, so a cold
            // or freshly-reset pool stacks every new session on one
            // config-order account until its windows burn. Rotate among EXACT
            // double-ties (both scores within epsilon) — but only for
            // fingerprinted picks: a keyless request records no sticky and
            // re-enters this argmax every time, so unconditional rotation
            // would churn keyless traffic across accounts per-request and
            // destroy per-account prompt caches. With the gate, rotation
            // fires only on picks that are pinned immediately afterward, so
            // cycling is session-granular by construction. Rotation shares
            // Carousel's counter; modulo rotation tolerates perturbation.
            const OPTIMAL_TIE_EPSILON: f64 = 1e-9;
            let (_, best_optimal, best_maximus) = best;
            let tied: Vec<&AccountConfig> = scored
                .iter()
                .filter(|(_, o, m)| {
                    (best_optimal - o).abs() <= OPTIMAL_TIE_EPSILON
                        && (best_maximus - m).abs() <= OPTIMAL_TIE_EPSILON
                })
                .map(|(a, _, _)| *a)
                .collect();
            if fp.is_some() && tied.len() > 1 {
                tied[state.next_rr_index() % tied.len()]
            } else {
                best.0
            }
        }

        // ── Maximus: time-weighted dual-window scorer ────────────────────────
        RoutingStrategy::Maximus => candidates.iter().copied().max_by(|a, b| {
            let da = get_data(&a.name, snap);
            let db = get_data(&b.name, snap);
            let sa = maximus_score(&da, snap.now_secs, burst_rpm_limit);
            let sb = maximus_score(&db, snap.now_secs, burst_rpm_limit);
            sa.partial_cmp(&sb).unwrap_or(Ordering::Equal)
        })?,

        // ── Stagger: waterfall — drain the hottest viable 5h window first ───
        // Concentrates load so accounts exhaust/reset sequentially (windows
        // offset instead of synchronizing); freshly-reset accounts (util 0)
        // fall to the back and rest. `min_by` keeps the FIRST of equal keys,
        // so a cold pool concentrates on a stable config-order target.
        RoutingStrategy::Stagger => candidates.iter().copied().min_by(|a, b| {
            let ka = stagger_key(&get_data(&a.name, snap), burst_rpm_limit);
            let kb = stagger_key(&get_data(&b.name, snap), burst_rpm_limit);
            ka.partial_cmp(&kb).unwrap_or(Ordering::Equal)
        })?,

        // ── Reaper: use-it-or-lose-it; drain expiring windows first ─────────
        RoutingStrategy::Reaper => candidates.iter().copied().min_by(|a, b| {
            let da = get_data(&a.name, snap);
            let db = get_data(&b.name, snap);
            let (ua, ra) = most_urgent_window(&da);
            let (ub, rb) = most_urgent_window(&db);

            let a_expiring = ra
                .map(|r| r.saturating_sub(snap.now_secs) <= expiry_soon_secs)
                .unwrap_or(false);
            let b_expiring = rb
                .map(|r| r.saturating_sub(snap.now_secs) <= expiry_soon_secs)
                .unwrap_or(false);

            match (a_expiring, b_expiring) {
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                (true, true) => ra.cmp(&rb),
                (false, false) => match (ra, rb) {
                    (None, None) => Ordering::Equal,
                    (Some(_), None) => Ordering::Less,
                    (None, Some(_)) => Ordering::Greater,
                    (Some(ra_t), Some(rb_t)) => ra_t
                        .cmp(&rb_t)
                        .then_with(|| ua.partial_cmp(&ub).unwrap_or(Ordering::Equal)),
                },
            }
        })?,
    };

    tracing::debug!(account = %chosen.name, strategy = ?strategy, "routing request to account");

    Some((chosen, PickArm::Strategy))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::{RateLimitInfo, StateStore};

    #[test]
    fn fingerprint_none_for_empty_body() {
        assert!(fingerprint(b"{}").is_none());
        assert!(fingerprint(b"not json").is_none());
    }

    #[test]
    fn fingerprint_stable_for_same_content() {
        let body =
            br#"{"system":"You are helpful","messages":[{"role":"user","content":"hello"}]}"#;
        let fp1 = fingerprint(body).unwrap();
        let fp2 = fingerprint(body).unwrap();
        assert_eq!(fp1, fp2);
    }

    #[test]
    fn fingerprint_different_for_different_content() {
        let body1 = br#"{"system":"a","messages":[{"role":"user","content":"x"}]}"#;
        let body2 = br#"{"system":"b","messages":[{"role":"user","content":"x"}]}"#;
        assert_ne!(fingerprint(body1), fingerprint(body2));
    }

    /// BEY-7211 (INFERRED placement contract): a cache-safe fork resends its
    /// parent's system, first user turn and tools with a longer tail, so it
    /// shares the parent's fingerprint and therefore its sticky placement. A
    /// subagent (`cc_is_subagent=true` in its billing block) carries its own
    /// system prompt and first prompt, so it is placed independently.
    #[test]
    fn fingerprint_shared_by_fork_and_distinct_for_subagent() {
        let parent = br#"{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.310.abc; cc_entrypoint=cli;"},{"type":"text","text":"main system"}],"tools":[{"name":"Read"},{"name":"Bash"}],"messages":[{"role":"user","content":"build it"}]}"#;
        let fork = br#"{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.310.abc; cc_entrypoint=cli;"},{"type":"text","text":"main system"}],"tools":[{"name":"Bash"},{"name":"Read"}],"messages":[{"role":"user","content":"build it"},{"role":"assistant","content":"done"},{"role":"user","content":"summarize"}]}"#;
        let subagent = br#"{"system":[{"type":"text","text":"x-anthropic-billing-header: cc_version=2.1.310.def; cc_entrypoint=cli; cc_is_subagent=true;"},{"type":"text","text":"agent system"}],"tools":[{"name":"Read"}],"messages":[{"role":"user","content":"search the repo"}]}"#;
        assert_eq!(fingerprint(parent), fingerprint(fork));
        assert_ne!(fingerprint(parent), fingerprint(subagent));
    }

    fn make_account(name: &str) -> AccountConfig {
        AccountConfig {
            name: name.to_owned(),
            plan_type: "pro".to_owned(),
            provider: crate::provider::Provider::Anthropic,
            credential: None,
            broker_lease: None,
            upstream_url: None,
            model: None,
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
        }
    }

    fn set_rate_limits(state: &StateStore, name: &str, util_5h: f64, reset_5h_offset_secs: u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        state.update_rate_limits(
            name,
            RateLimitInfo {
                utilization_5h: Some(util_5h),
                reset_5h: Some(now + reset_5h_offset_secs),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: None,
                reset_7d: None,
                status_7d: None,
                overage_status: None,
                overage_disabled_reason: None,
                representative_claim: None,
                updated_ms: now * 1000,
                ..Default::default()
            },
        );
    }

    fn set_both_windows(
        state: &StateStore,
        name: &str,
        util_5h: f64,
        reset_5h_offset: u64,
        util_7d: f64,
        reset_7d_offset: u64,
    ) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        state.update_rate_limits(
            name,
            RateLimitInfo {
                utilization_5h: Some(util_5h),
                reset_5h: Some(now + reset_5h_offset),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(util_7d),
                reset_7d: Some(now + reset_7d_offset),
                status_7d: Some("allowed".to_owned()),
                overage_status: None,
                overage_disabled_reason: None,
                representative_claim: None,
                updated_ms: now * 1000,
                ..Default::default()
            },
        );
    }

    fn pick(
        accounts: &[AccountConfig],
        state: &StateStore,
        strategy: RoutingStrategy,
    ) -> Option<String> {
        let snap = state.routing_snapshot();
        pick_account(
            accounts,
            state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            strategy,
            0,
            None,
        )
        .map(|a| a.name.clone())
    }

    // ── DEF-572: sustainable-index cap + fingerprint-gated tie rotation ──────

    fn pick_fp(accounts: &[AccountConfig], state: &StateStore, fp: Option<&str>) -> Option<String> {
        let snap = state.routing_snapshot();
        pick_account(
            accounts,
            state,
            &snap,
            fp,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Optimal,
            0,
            None,
        )
        .map(|a| a.name.clone())
    }

    #[test]
    fn optimal_under_pace_account_never_outranks_fresh() {
        // A served account consuming SLOWER than linear pace used to score
        // >1.0 and permanently absorb every new session while fresh accounts
        // sat pinned at neutral 1.0 — the serial weekly-burn mechanism. With
        // the cap they tie at 1.0 and the maximus tiebreak prefers fresh.
        let accounts = vec![make_account("served"), make_account("fresh")];
        let state = StateStore::new_empty();
        // util 5% with half the window remaining: raw index ≈ 1.9.
        set_both_windows(&state, "served", 0.05, 9_000, 0.05, 302_400);
        assert_eq!(
            pick_fp(&accounts, &state, None).as_deref(),
            Some("fresh"),
            "under-pace served account must not outrank a record-less one"
        );
    }

    #[test]
    fn optimal_cap_does_not_bind_below_neutral() {
        // Control: where the index is already below 1.0 the cap changes
        // nothing — an over-pace account still loses to fresh.
        let accounts = vec![make_account("hot"), make_account("fresh")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "hot", 0.9, 9_000, 0.9, 302_400);
        assert_eq!(pick_fp(&accounts, &state, None).as_deref(), Some("fresh"));
    }

    #[test]
    fn optimal_fresh_pool_rotates_placements_across_sessions() {
        // Three record-less accounts are an exact double-tie; three DISTINCT
        // fingerprints must land on three distinct accounts. On the old code
        // every pick returned the last config-order account.
        let accounts = vec![make_account("a"), make_account("b"), make_account("c")];
        let state = StateStore::new_empty();
        let mut picked: Vec<String> = ["fpA", "fpB", "fpC"]
            .iter()
            .map(|fp| pick_fp(&accounts, &state, Some(fp)).expect("tie rotation picks"))
            .collect();
        picked.sort();
        picked.dedup();
        assert_eq!(
            picked.len(),
            3,
            "three sessions on a fresh pool must spread across all three accounts"
        );
    }

    #[test]
    fn optimal_keyless_picks_stay_deterministic() {
        // A keyless request records no sticky and re-enters the argmax every
        // time — rotation there would churn prompt caches per-request. The
        // fingerprint gate keeps keyless picks byte-stable.
        let accounts = vec![make_account("a"), make_account("b"), make_account("c")];
        let state = StateStore::new_empty();
        let first = pick_fp(&accounts, &state, None);
        assert_eq!(pick_fp(&accounts, &state, None), first);
        assert_eq!(pick_fp(&accounts, &state, None), first);
    }

    #[test]
    fn optimal_rotation_confined_to_exact_ties() {
        // One strictly-better account: ten fresh fingerprints all take it —
        // rotation can never override economics.
        let accounts = vec![make_account("worse"), make_account("best")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "worse", 0.6, 9_000, 0.6, 302_400);
        for i in 0..10 {
            let fp = format!("fp{i}");
            assert_eq!(
                pick_fp(&accounts, &state, Some(&fp)).as_deref(),
                Some("best"),
                "economics beat rotation"
            );
        }
    }

    #[test]
    fn optimal_rotation_is_session_sticky() {
        // After rotation places a fingerprint, the SAME fingerprint returns
        // the same account via the sticky arm — no churn within a session.
        let accounts = vec![make_account("a"), make_account("b"), make_account("c")];
        let state = StateStore::new_empty();
        let first = pick_fp(&accounts, &state, Some("fpA")).expect("placement");
        for _ in 0..3 {
            assert_eq!(
                pick_fp(&accounts, &state, Some("fpA")).as_deref(),
                Some(first.as_str()),
                "a placed session never rotates"
            );
        }
    }

    // ── DEF-566 headroom partition ───────────────────────────────────────────

    /// Saturated-view snapshot builder: every account admittable except `hot`.
    fn snapshot_with_saturated(state: &StateStore, hot: &str) -> RoutingSnapshot {
        state.routing_snapshot_with(|name, _| {
            if name == hot {
                crate::state::AdmissionView {
                    recent_429: 0.0,
                    admission_headroom: 0.0,
                    rpm_tokens: 0.0,
                }
            } else {
                crate::state::AdmissionView::UNKNOWN
            }
        })
    }

    #[test]
    fn headroom_partition_never_stacks_on_a_saturated_account() {
        // Near-equal quota state is exactly where the stable maximizers stack
        // every new session on one deterministic pick (DEF-566). With the
        // saturated account's admission view showing zero headroom, every
        // strategy must place the request on an account that can admit.
        for strategy in [
            RoutingStrategy::Carousel,
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
            RoutingStrategy::Reaper,
        ] {
            let accounts = vec![make_account("a"), make_account("b"), make_account("hot")];
            let state = StateStore::new_empty();
            for name in ["a", "b", "hot"] {
                set_both_windows(&state, name, 0.20, 2 * 3600, 0.20, 3 * 24 * 3600);
            }
            let snap = snapshot_with_saturated(&state, "hot");
            let chosen = pick_account(
                &accounts,
                &state,
                &snap,
                None,
                &HashSet::new(),
                600_000,
                1800,
                strategy,
                0,
                None,
            )
            .map(|a| a.name.clone());
            let chosen = chosen.unwrap_or_else(|| panic!("{strategy:?} must pick"));
            assert_ne!(
                chosen, "hot",
                "{strategy:?} queued behind a saturated account while siblings held headroom"
            );
        }
    }

    #[test]
    fn headroom_partition_all_saturated_still_picks_least_bad_target() {
        // When every candidate is saturated the partition must not empty the
        // pool: the strategy ordering still names a target so the caller's
        // park remains meaningful instead of a spurious None.
        let accounts = vec![make_account("a"), make_account("b")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "a", 0.20, 2 * 3600, 0.20, 3 * 24 * 3600);
        set_both_windows(&state, "b", 0.60, 2 * 3600, 0.60, 3 * 24 * 3600);
        let snap = state.routing_snapshot_with(|_, _| crate::state::AdmissionView {
            recent_429: 0.0,
            admission_headroom: 0.0,
            rpm_tokens: 0.0,
        });
        let chosen = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Cushion,
            0,
            None,
        )
        .expect("uniform saturation must not empty the candidate pool");
        assert_eq!(
            chosen.name, "a",
            "strategy order governs the fallback partition"
        );
    }

    #[test]
    fn headroom_partition_uniform_state_preserves_strategy_semantics() {
        // Control: strategy ordering is byte-identical whether every account
        // has headroom or every account is saturated — the partition may only
        // reorder MIXED pools, never the ordering within a uniform partition.
        for strategy in [
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
            RoutingStrategy::Reaper,
        ] {
            let build = |saturated: bool| -> Option<String> {
                let accounts = vec![make_account("a"), make_account("b"), make_account("c")];
                let state = StateStore::new_empty();
                set_both_windows(&state, "a", 0.15, 2 * 3600, 0.40, 3 * 24 * 3600);
                set_both_windows(&state, "b", 0.55, 3 * 3600, 0.10, 4 * 24 * 3600);
                set_both_windows(&state, "c", 0.35, 3600, 0.25, 2 * 24 * 3600);
                let view = if saturated {
                    crate::state::AdmissionView {
                        recent_429: 0.0,
                        admission_headroom: 0.0,
                        rpm_tokens: 0.0,
                    }
                } else {
                    crate::state::AdmissionView::UNKNOWN
                };
                let snap = state.routing_snapshot_with(|_, _| view);
                pick_account(
                    &accounts,
                    &state,
                    &snap,
                    None,
                    &HashSet::new(),
                    600_000,
                    1800,
                    strategy,
                    0,
                    None,
                )
                .map(|a| a.name.clone())
            };
            assert_eq!(
                build(false),
                build(true),
                "{strategy:?} ordering must not depend on uniform partition state"
            );
        }
    }

    // ── Reaper tests ─────────────────────────────────────────────────────────

    #[test]
    fn reaper_prefers_expiring_soon() {
        let accounts = vec![make_account("fresh"), make_account("expiring")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "fresh", 0.05, 4 * 3600);
        set_rate_limits(&state, "expiring", 0.3, 15 * 60);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Reaper).as_deref(),
            Some("expiring"),
            "reaper: should prefer the account expiring soon"
        );
    }

    #[test]
    fn reaper_prefers_earlier_reset_on_equal_util() {
        let accounts = vec![make_account("later"), make_account("sooner")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "later", 0.5, 5 * 3600);
        set_rate_limits(&state, "sooner", 0.5, 2 * 3600);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Reaper).as_deref(),
            Some("sooner"),
            "reaper: equal util → prefer sooner reset"
        );
    }

    #[test]
    fn reaper_prefers_more_remaining_on_equal_reset() {
        let accounts = vec![make_account("high"), make_account("low")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "high", 0.8, 3 * 3600);
        set_rate_limits(&state, "low", 0.2, 3 * 3600);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Reaper).as_deref(),
            Some("low"),
            "reaper: same reset → prefer lowest utilization (most remaining)"
        );
    }

    // ── Shared availability tests ─────────────────────────────────────────────

    #[test]
    fn all_strategies_skip_exhausted() {
        for strategy in [
            RoutingStrategy::Reaper,
            RoutingStrategy::Carousel,
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
        ] {
            let accounts = vec![make_account("exhausted"), make_account("fresh")];
            let state = StateStore::new_empty();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            state.update_rate_limits(
                "exhausted",
                RateLimitInfo {
                    utilization_5h: Some(1.0),
                    reset_5h: Some(now + 3600),
                    status_5h: Some("exhausted".to_owned()),
                    utilization_7d: None,
                    reset_7d: None,
                    status_7d: None,
                    overage_status: None,
                    overage_disabled_reason: None,
                    representative_claim: None,
                    updated_ms: now * 1000,
                    ..Default::default()
                },
            );
            assert_eq!(
                pick(&accounts, &state, strategy).as_deref(),
                Some("fresh"),
                "{strategy:?}: should skip exhausted account"
            );
        }
    }

    #[test]
    fn all_strategies_and_pins_skip_production_rejected_window() {
        for strategy in [
            RoutingStrategy::Reaper,
            RoutingStrategy::Carousel,
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
        ] {
            let accounts = vec![make_account("rejected"), make_account("fresh")];
            let state = StateStore::new_empty();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            state.update_rate_limits(
                "rejected",
                RateLimitInfo {
                    utilization_7d: Some(1.0),
                    reset_7d: Some(now + 24 * 3600),
                    status_7d: Some("rejected".to_owned()),
                    updated_ms: now * 1_000,
                    ..Default::default()
                },
            );
            state.set_pinned(Some("rejected".to_owned()));
            assert_eq!(
                pick(&accounts, &state, strategy).as_deref(),
                Some("fresh"),
                "{strategy:?}: production-shaped rejection must survive a stale pin"
            );
        }
    }

    #[test]
    fn all_strategies_skip_cooldown() {
        for strategy in [
            RoutingStrategy::Reaper,
            RoutingStrategy::Carousel,
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
        ] {
            let accounts = vec![make_account("cooling"), make_account("ready")];
            let state = StateStore::new_empty();
            state.set_cooldown("cooling", 60_000);
            assert_eq!(
                pick(&accounts, &state, strategy).as_deref(),
                Some("ready"),
                "{strategy:?}: should skip accounts on cooldown"
            );
        }
    }

    #[test]
    fn pinned_account_beats_all_strategies() {
        for strategy in [
            RoutingStrategy::Reaper,
            RoutingStrategy::Carousel,
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
        ] {
            let accounts = vec![make_account("a"), make_account("b")];
            let state = StateStore::new_empty();
            set_rate_limits(&state, "a", 0.9, 3600);
            set_rate_limits(&state, "b", 0.1, 3600);
            state.set_pinned(Some("b".to_owned()));
            assert_eq!(
                pick(&accounts, &state, strategy).as_deref(),
                Some("b"),
                "{strategy:?}: pinned account should always win"
            );
            state.set_pinned(None);
        }
    }

    // ── Carousel tests ────────────────────────────────────────────────────────

    #[test]
    fn carousel_cycles_in_order() {
        let accounts = vec![make_account("a"), make_account("b"), make_account("c")];
        let state = StateStore::new_empty();
        let picks: Vec<_> = (0..6)
            .map(|_| pick(&accounts, &state, RoutingStrategy::Carousel))
            .collect();
        assert_eq!(picks[0].as_deref(), Some("a"));
        assert_eq!(picks[1].as_deref(), Some("b"));
        assert_eq!(picks[2].as_deref(), Some("c"));
        assert_eq!(picks[3].as_deref(), Some("a"));
    }

    // ── Cushion tests ─────────────────────────────────────────────────────────

    #[test]
    fn cushion_picks_lowest_binding() {
        let accounts = vec![make_account("heavy"), make_account("light")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "heavy", 0.8, 3600);
        set_rate_limits(&state, "light", 0.1, 3600);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Cushion).as_deref(),
            Some("light"),
            "cushion: should pick the lowest binding-window utilization"
        );
    }

    #[test]
    fn cushion_tiebreaks_on_secondary_window() {
        let accounts = vec![make_account("worse"), make_account("better")];
        let state = StateStore::new_empty();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        state.update_rate_limits(
            "worse",
            RateLimitInfo {
                utilization_5h: Some(0.5),
                reset_5h: Some(now + 3600),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(0.6),
                reset_7d: Some(now + 86400),
                status_7d: Some("allowed".to_owned()),
                overage_status: None,
                overage_disabled_reason: None,
                representative_claim: None,
                updated_ms: now * 1000,
                ..Default::default()
            },
        );
        state.update_rate_limits(
            "better",
            RateLimitInfo {
                utilization_5h: Some(0.5),
                reset_5h: Some(now + 3600),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(0.2),
                reset_7d: Some(now + 86400),
                status_7d: Some("allowed".to_owned()),
                overage_status: None,
                overage_disabled_reason: None,
                representative_claim: None,
                updated_ms: now * 1000,
                ..Default::default()
            },
        );
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Cushion).as_deref(),
            Some("better"),
            "cushion: tied binding → prefer lower secondary window"
        );
    }

    // ── Optimal tests ────────────────────────────────────────────────────────

    #[test]
    fn optimal_spends_quota_with_the_highest_binding_sustainable_rate() {
        let accounts = vec![make_account("expiring_surplus"), make_account("over_pace")];
        let state = StateStore::new_empty();
        // expiring_surplus is under linear pace (raw index > 1, capped to the
        // neutral 1.0 under DEF-572). over_pace burned half its windows with
        // most of the time remaining (raw index ~0.55), so the SUSTAINABLE
        // INDEX — not the maximus tiebreak — decides this pick.
        set_both_windows(&state, "expiring_surplus", 0.25, 3600, 0.25, 2 * 24 * 3600);
        set_both_windows(&state, "over_pace", 0.50, 9 * 1800, 0.50, 13 * 43_200);

        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Optimal).as_deref(),
            Some("expiring_surplus"),
            "optimal must spend the quota with the greatest binding sustainable rate"
        );
    }

    #[test]
    fn optimal_preserves_an_account_whose_weekly_window_is_binding() {
        let accounts = vec![make_account("weekly_scarce"), make_account("sustainable")];
        let state = StateStore::new_empty();
        // The first account has abundant 5h quota but almost no weekly quota.
        // Because each request consumes both, the weekly rate must bind.
        set_both_windows(&state, "weekly_scarce", 0.10, 3600, 0.95, 3 * 24 * 3600);
        set_both_windows(&state, "sustainable", 0.50, 150 * 60, 0.50, 84 * 3600);

        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Optimal).as_deref(),
            Some("sustainable"),
            "a fresh 5h window must not wash out a scarce weekly window"
        );
    }

    #[test]
    fn optimal_weights_equal_utilization_by_calibrated_capacity() {
        let accounts = vec![make_account("small"), make_account("large")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "small", 0.50, 150 * 60, 0.50, 84 * 3600);
        set_both_windows(&state, "large", 0.50, 150 * 60, 0.50, 84 * 3600);
        state.set_cap_estimate_for_test("small", 100.0, 1_000.0);
        state.set_cap_estimate_for_test("large", 500.0, 5_000.0);

        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Optimal).as_deref(),
            Some("large"),
            "equal percentages are not equal capacity when calibrated plan sizes differ"
        );
    }

    #[test]
    fn optimal_treats_missing_reset_evidence_as_neutral_not_fresh() {
        let accounts = vec![make_account("known_scarce"), make_account("unknown")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "known_scarce", 0.90, 4 * 3600, 0.90, 5 * 24 * 3600);

        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Optimal).as_deref(),
            Some("unknown"),
            "absence of a provider clock is neutral exploration evidence, not a fabricated fresh window"
        );
    }

    #[test]
    fn optimal_demotes_recent_429_pressure_before_dispatch() {
        let accounts = vec![make_account("bouncing"), make_account("calm")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "bouncing", 0.20, 2 * 3600, 0.20, 3 * 24 * 3600);
        set_both_windows(&state, "calm", 0.20, 2 * 3600, 0.20, 3 * 24 * 3600);
        let snap = state.routing_snapshot_with(|name, _| crate::state::AdmissionView {
            recent_429: if name == "bouncing" { 0.90 } else { 0.0 },
            ..crate::state::AdmissionView::UNKNOWN
        });
        let chosen = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Optimal,
            0,
            None,
        );

        assert_eq!(
            chosen.map(|account| account.name.as_str()),
            Some("calm"),
            "an attractive quota clock must not override live 429 pressure"
        );
    }

    // ── Maximus tests ─────────────────────────────────────────────────────────

    #[test]
    fn maximus_prefers_imminent_reset_over_raw_utilization() {
        let accounts = vec![make_account("draining"), make_account("almost_reset")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "draining", 0.6, 3 * 3600, 0.3, 4 * 24 * 3600);
        set_both_windows(&state, "almost_reset", 0.9, 10 * 60, 0.2, 3 * 24 * 3600);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Maximus).as_deref(),
            Some("almost_reset"),
            "maximus: nearly-reset window should outscore higher raw remaining"
        );
    }

    #[test]
    fn maximus_picks_fresh_over_depleted() {
        let accounts = vec![make_account("depleted"), make_account("fresh")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "depleted", 0.8, 3 * 3600, 0.7, 5 * 24 * 3600);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Maximus).as_deref(),
            Some("fresh"),
            "maximus: fresh account should beat heavily utilised one"
        );
    }

    // ── Maximus weekly-cap (binding-window) tests ────────────────────────────

    /// Mid-week resets: 5h window 4h out (time_frac 0.8), weekly window 3.5d out
    /// (time_frac 0.5) — the regime where a fresh 5h window can wash out a
    /// nearly-exhausted weekly one.
    const MIDWEEK_5H: u64 = 4 * 3600;
    const MIDWEEK_7D: u64 = 84 * 3600; // 3.5 days

    #[test]
    fn maximus_weekly_near_cap_scores_below_healthy_both() {
        let accounts = vec![make_account("weekly_heavy"), make_account("healthy_both")];
        let state = StateStore::new_empty();
        // Near the weekly wall but fresh on the 5h window.
        set_both_windows(&state, "weekly_heavy", 0.0, MIDWEEK_5H, 0.9, MIDWEEK_7D);
        set_both_windows(&state, "healthy_both", 0.1, MIDWEEK_5H, 0.1, MIDWEEK_7D);
        // Both calibrated so the binding-window governor is trusted.
        state.set_cap_estimate_for_test("weekly_heavy", 1_000_000.0, 1_000_000.0);
        state.set_cap_estimate_for_test("healthy_both", 1_000_000.0, 1_000_000.0);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Maximus).as_deref(),
            Some("healthy_both"),
            "maximus: account near the weekly cap must score below one healthy on both windows"
        );
    }

    #[test]
    fn maximus_binding_weekly_window_not_washed_out_by_fresh_5h() {
        // "weekly_binding" is at 90% of the weekly cap but only 10% on the 5h
        // window; "sustainable" is a balanced 50%/50%. Under sustained load the
        // weekly window is the binding constraint, so "sustainable" is the right
        // pick — but the raw health_5h × health_7d product picks "weekly_binding"
        // (its fresh 5h window inflates the score). The calibrated governor flips
        // the decision to the account that can actually carry the load.
        let accounts = vec![make_account("weekly_binding"), make_account("sustainable")];
        let state = StateStore::new_empty();
        set_both_windows(&state, "weekly_binding", 0.1, MIDWEEK_5H, 0.9, MIDWEEK_7D);
        set_both_windows(&state, "sustainable", 0.5, MIDWEEK_5H, 0.5, MIDWEEK_7D);

        // Uncalibrated: the pre-governor washout — the weekly-binding account wins.
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Maximus).as_deref(),
            Some("weekly_binding"),
            "without calibration the 5h window washes out the binding weekly window"
        );

        // Calibrated: the binding weekly window governs and steers load away.
        state.set_cap_estimate_for_test("weekly_binding", 1_000_000.0, 1_000_000.0);
        state.set_cap_estimate_for_test("sustainable", 1_000_000.0, 1_000_000.0);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Maximus).as_deref(),
            Some("sustainable"),
            "calibrated: binding weekly window must govern routing under sustained load"
        );
    }

    #[test]
    fn maximus_fresh_account_scores_one() {
        let state = StateStore::new_empty();
        let snap = state.routing_snapshot();
        let fresh = get_data("nobody", &snap);
        assert_eq!(
            maximus_score(&fresh, snap.now_secs, 0),
            1.0,
            "fresh account with no rate-limit data must score exactly 1.0"
        );

        // A calibrated but zero-utilisation weekly window must not be penalised:
        // the governor only ever deprioritises over-consumption, never idle room.
        let state2 = StateStore::new_empty();
        set_both_windows(&state2, "idle", 0.0, MIDWEEK_5H, 0.0, MIDWEEK_7D);
        state2.set_cap_estimate_for_test("idle", 1_000_000.0, 1_000_000.0);
        let snap2 = state2.routing_snapshot();
        let idle = get_data("idle", &snap2);
        assert_eq!(
            maximus_score(&idle, snap2.now_secs, 0),
            1.0,
            "calibrated account with zero utilisation must still score 1.0"
        );
    }

    // ── Health-check-failed tests ───────────────────────────────────────────

    #[test]
    fn all_strategies_skip_health_check_failed() {
        for strategy in [
            RoutingStrategy::Reaper,
            RoutingStrategy::Carousel,
            RoutingStrategy::Cushion,
            RoutingStrategy::Optimal,
            RoutingStrategy::Maximus,
            RoutingStrategy::Stagger,
        ] {
            let accounts = vec![make_account("unhealthy"), make_account("healthy")];
            let state = StateStore::new_empty();
            state.set_health_check_failed("unhealthy");
            assert_eq!(
                pick(&accounts, &state, strategy).as_deref(),
                Some("healthy"),
                "{strategy:?}: should skip health-check-failed account"
            );
        }
    }

    #[test]
    fn health_check_failed_cleared_allows_routing() {
        let accounts = vec![make_account("acc")];
        let state = StateStore::new_empty();
        state.set_health_check_failed("acc");
        assert!(
            pick(&accounts, &state, RoutingStrategy::Maximus).is_none(),
            "should not route to unhealthy account"
        );
        state.clear_health_check_failed("acc");
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Maximus).as_deref(),
            Some("acc"),
            "should route after health check clears"
        );
    }

    /// BEY-7211: the selection half never writes the sticky map, whichever
    /// arm picks, so a caller that does not dispatch the pick (Claude
    /// warm-start or spill to the paid lane) leaves no binding behind.
    #[test]
    fn select_account_never_writes_the_sticky_map() {
        let accounts = vec![make_account("a"), make_account("b")];
        let state = StateStore::new_empty();
        let snap = state.routing_snapshot();
        let (picked, arm) = select_account(
            &accounts,
            &state,
            &snap,
            Some("fp-select"),
            &HashSet::new(),
            1800,
            RoutingStrategy::Carousel,
            0,
            None,
        )
        .expect("a fresh pool has candidates");
        assert_eq!(arm, PickArm::Strategy);
        assert!(accounts.iter().any(|a| a.name == picked.name));
        assert_eq!(state.get_sticky("fp-select"), None);
    }

    /// `pick_account` keeps its contract for the Codex loop: a strategy pick
    /// records the binding, a sticky hit returns it unchanged.
    #[test]
    fn pick_account_records_strategy_picks_and_reports_sticky_hits() {
        let accounts = vec![make_account("a"), make_account("b")];
        let state = StateStore::new_empty();
        let snap = state.routing_snapshot();
        let first = pick_account(
            &accounts,
            &state,
            &snap,
            Some("fp-pick"),
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Carousel,
            0,
            None,
        )
        .expect("a fresh pool has candidates");
        assert_eq!(
            state.get_sticky("fp-pick").as_deref(),
            Some(first.name.as_str())
        );
        let (again, arm) = select_account(
            &accounts,
            &state,
            &snap,
            Some("fp-pick"),
            &HashSet::new(),
            1800,
            RoutingStrategy::Carousel,
            0,
            None,
        )
        .expect("the bound account is still a candidate");
        assert_eq!(arm, PickArm::Sticky);
        assert_eq!(again.name, first.name);
    }

    #[test]
    fn sticky_skips_health_check_failed() {
        let accounts = vec![make_account("sticky_acc"), make_account("fallback")];
        let state = StateStore::new_empty();
        state.set_sticky("fp1", "sticky_acc", 600_000);
        state.set_health_check_failed("sticky_acc");
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            Some("fp1"),
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Maximus,
            0,
            None,
        );
        assert_eq!(
            result.map(|a| a.name.as_str()),
            Some("fallback"),
            "sticky account should be skipped when health-check-failed, fallback used instead"
        );
    }

    #[test]
    fn all_unhealthy_returns_none() {
        let accounts = vec![make_account("a"), make_account("b")];
        let state = StateStore::new_empty();
        state.set_health_check_failed("a");
        state.set_health_check_failed("b");
        assert!(
            pick(&accounts, &state, RoutingStrategy::Maximus).is_none(),
            "should return None when all accounts are health-check-failed"
        );
    }

    #[test]
    fn pacing_deprioritizes_busy_account() {
        let accounts = vec![make_account("busy"), make_account("idle")];
        let state = StateStore::new_empty();
        // Simulate 10 recent requests on "busy"
        for _ in 0..10 {
            state.record_request_burst("busy");
        }
        // With burst_rpm_limit=10, "busy" should be excluded (at limit)
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Maximus,
            10,
            None,
        );
        assert_eq!(
            result.map(|a| a.name.as_str()),
            Some("idle"),
            "busy account at burst limit should be skipped, idle account chosen"
        );
    }

    #[test]
    fn reserved_account_excluded_from_normal_rotation() {
        // Only two accounts; one is the reserved classifier lane. Normal routing
        // must never pick the reserved one, even though it is a valid candidate.
        let accounts = vec![make_account("pool"), make_account("classifier")];
        let state = StateStore::new_empty();
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Maximus,
            0,
            Some("classifier"),
        );
        assert_eq!(
            result.map(|a| a.name.as_str()),
            Some("pool"),
            "reserved classifier account must be excluded from normal rotation"
        );
    }

    #[test]
    fn reserved_account_not_picked_even_when_only_option() {
        let accounts = vec![make_account("classifier")];
        let state = StateStore::new_empty();
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Maximus,
            0,
            Some("classifier"),
        );
        assert!(
            result.is_none(),
            "reserved account must not be selected for normal traffic even as the only candidate"
        );
    }

    #[test]
    fn reserved_account_not_used_when_pinned() {
        let accounts = vec![make_account("pool"), make_account("classifier")];
        let state = StateStore::new_empty();
        state.set_pinned(Some("classifier".to_owned()));
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Maximus,
            0,
            Some("classifier"),
        );
        assert_eq!(
            result.map(|a| a.name.as_str()),
            Some("pool"),
            "reserved account must not win even when pinned"
        );
        state.set_pinned(None);
    }

    // ── Stagger tests ────────────────────────────────────────────────────────

    #[test]
    fn stagger_concentrates_on_most_5h_utilized() {
        // Waterfall: drain the hottest viable account so windows exhaust
        // sequentially, not in lockstep.
        let accounts = vec![
            make_account("fresh"),
            make_account("hot"),
            make_account("warm"),
        ];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "fresh", 0.05, 4 * 3600);
        set_rate_limits(&state, "hot", 0.85, 3 * 3600);
        set_rate_limits(&state, "warm", 0.40, 3 * 3600);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Stagger).as_deref(),
            Some("hot")
        );
    }

    #[test]
    fn stagger_rests_freshly_reset_accounts() {
        // An account whose window just reset (util 0) drops to the back of the
        // preference order — it rests while drained accounts still have room.
        let accounts = vec![make_account("just-reset"), make_account("half-drained")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "just-reset", 0.0, 5 * 3600);
        set_rate_limits(&state, "half-drained", 0.5, 2 * 3600);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Stagger).as_deref(),
            Some("half-drained")
        );
    }

    #[test]
    fn stagger_avoids_429_hot_lanes() {
        // A lane that is bouncing (recent 429 signal) loses to a calm one even
        // when it is more drained — the waterfall never hammers a bouncing lane.
        let accounts = vec![make_account("bouncing"), make_account("calm")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "bouncing", 0.9, 3 * 3600);
        set_rate_limits(&state, "calm", 0.6, 3 * 3600);
        let mut snap = state.routing_snapshot();
        snap.accounts.get_mut("bouncing").unwrap().recent_429 = 0.8;
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Stagger,
            0,
            None,
        );
        assert_eq!(result.map(|a| a.name.as_str()), Some("calm"));
    }

    #[test]
    fn stagger_5h_tie_prefers_weekly_freshest() {
        // Equally-5h-drained accounts: drain the weekly-freshest, protecting
        // weekly-stressed ones.
        let accounts = vec![
            make_account("weekly-stressed"),
            make_account("weekly-fresh"),
        ];
        let state = StateStore::new_empty();
        set_both_windows(&state, "weekly-stressed", 0.5, 3 * 3600, 0.8, 5 * 86_400);
        set_both_windows(&state, "weekly-fresh", 0.5, 3 * 3600, 0.2, 5 * 86_400);
        assert_eq!(
            pick(&accounts, &state, RoutingStrategy::Stagger).as_deref(),
            Some("weekly-fresh")
        );
    }

    #[test]
    fn stagger_cold_pool_concentrates_on_first_account() {
        // With no telemetry at all, the waterfall targets a stable first
        // account (config order) instead of spreading.
        let accounts = vec![make_account("a"), make_account("b"), make_account("c")];
        let state = StateStore::new_empty();
        for _ in 0..3 {
            assert_eq!(
                pick(&accounts, &state, RoutingStrategy::Stagger).as_deref(),
                Some("a")
            );
        }
    }

    #[test]
    fn stagger_demotes_near_burst_hot_account() {
        // An account at >= 70% of the burst RPM limit is demoted before it is
        // tried, so the waterfall shifts to the next-most-utilized calm lane
        // instead of hammering the hottest account into its ceiling.
        let accounts = vec![make_account("hot"), make_account("warm")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "hot", 0.85, 3 * 3600);
        set_rate_limits(&state, "warm", 0.40, 3 * 3600);
        for _ in 0..7 {
            state.record_request_burst("hot");
        }
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Stagger,
            10,
            None,
        );
        assert_eq!(result.map(|a| a.name.as_str()), Some("warm"));
    }

    #[test]
    fn stagger_below_burst_threshold_keeps_waterfall() {
        // Under 70% of the limit the hottest 5h window still wins.
        let accounts = vec![make_account("hot"), make_account("warm")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "hot", 0.85, 3 * 3600);
        set_rate_limits(&state, "warm", 0.40, 3 * 3600);
        for _ in 0..6 {
            state.record_request_burst("hot");
        }
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Stagger,
            10,
            None,
        );
        assert_eq!(result.map(|a| a.name.as_str()), Some("hot"));
    }

    #[test]
    fn stagger_near_burst_demotion_disabled_when_limit_zero() {
        // burst_rpm_limit == 0 disables pacing entirely; the demotion never
        // applies no matter how bursty the account looks.
        let accounts = vec![make_account("hot"), make_account("warm")];
        let state = StateStore::new_empty();
        set_rate_limits(&state, "hot", 0.85, 3 * 3600);
        set_rate_limits(&state, "warm", 0.40, 3 * 3600);
        for _ in 0..20 {
            state.record_request_burst("hot");
        }
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Stagger,
            0,
            None,
        );
        assert_eq!(result.map(|a| a.name.as_str()), Some("hot"));
    }

    #[test]
    fn pacing_disabled_when_limit_zero() {
        let accounts = vec![make_account("busy")];
        let state = StateStore::new_empty();
        for _ in 0..20 {
            state.record_request_burst("busy");
        }
        // With burst_rpm_limit=0 (disabled), "busy" should still be chosen
        let snap = state.routing_snapshot();
        let result = pick_account(
            &accounts,
            &state,
            &snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Maximus,
            0,
            None,
        );
        assert_eq!(
            result.map(|a| a.name.as_str()),
            Some("busy"),
            "burst pacing should not filter when limit is 0"
        );
    }

    // ── SEC-10 (D9): advisory estimates at the optimal boundary ──────────────

    /// A test source: every estimate it holds, per account.
    struct TableEstimates(std::collections::HashMap<String, Vec<AdvisoryEstimate>>);

    impl AdvisoryEstimates for TableEstimates {
        fn estimate(&self, account: &str, _now_secs: u64) -> Option<AdvisoryEstimate> {
            self.0.get(account).and_then(|held| held.first().cloned())
        }

        fn estimates(&self, account: &str, _now_secs: u64) -> Vec<AdvisoryEstimate> {
            self.0.get(account).cloned().unwrap_or_default()
        }
    }

    fn advisory(
        publication: AdvisoryPublication,
        cap_5h: Option<f64>,
        cap_7d: Option<f64>,
        now: u64,
        valid_for_secs: i64,
    ) -> AdvisoryEstimate {
        AdvisoryEstimate {
            cap_5h_tokens: cap_5h,
            cap_7d_tokens: cap_7d,
            publication,
            regime: "regime-a".to_owned(),
            estimator_version: "fixture".to_owned(),
            observed_at_secs: now - 600,
            valid_until_secs: now.saturating_add_signed(valid_for_secs),
            superseded_by: None,
        }
    }

    /// Store both windows with absolute resets measured from one fixed `now`,
    /// so the snapshot scored at that `now` is deterministic.
    fn set_windows_at(
        state: &StateStore,
        name: &str,
        now: u64,
        util_5h: f64,
        reset_5h_offset: u64,
        util_7d: f64,
        reset_7d_offset: u64,
    ) {
        state.update_rate_limits(
            name,
            RateLimitInfo {
                utilization_5h: Some(util_5h),
                reset_5h: Some(now + reset_5h_offset),
                status_5h: Some("allowed".to_owned()),
                utilization_7d: Some(util_7d),
                reset_7d: Some(now + reset_7d_offset),
                status_7d: Some("allowed".to_owned()),
                updated_ms: now * 1000,
                ..Default::default()
            },
        );
    }

    /// D9's resolution rule, one boundary per arm: only a fresh `calibrated`
    /// or `bounded` estimate with a finite positive cap resolves; `now ==
    /// valid_until` is already stale; an estimate observed after `now` is
    /// refused; a superseded estimate is refused whatever else it says; a
    /// window with an unusable cap keeps the EWMA cap while the other window
    /// is consumed; two estimates naming different regimes are a conflict;
    /// agreeing estimates take the smaller cap per window.
    #[test]
    fn advisory_resolution_consumes_only_fresh_calibrated_or_bounded_positive_caps() {
        let now = 1_800_000_000;
        let fresh = advisory(
            AdvisoryPublication::Calibrated,
            Some(2.0e6),
            Some(9.0e6),
            now,
            3600,
        );
        assert_eq!(
            advisory_caps(&fresh, now),
            Some(AdvisoryCaps {
                cap_5h: Some(2.0e6),
                cap_7d: Some(9.0e6)
            })
        );
        let bounded = AdvisoryEstimate {
            publication: AdvisoryPublication::Bounded,
            ..fresh.clone()
        };
        assert!(advisory_caps(&bounded, now).is_some());
        for publication in AdvisoryPublication::ALL {
            let estimate = AdvisoryEstimate {
                publication,
                ..fresh.clone()
            };
            assert_eq!(
                advisory_caps(&estimate, now).is_some(),
                publication.is_consumable(),
                "{}",
                publication.as_str()
            );
        }
        let expiring = AdvisoryEstimate {
            valid_until_secs: now,
            ..fresh.clone()
        };
        assert_eq!(
            advisory_caps(&expiring, now),
            None,
            "valid_until is exclusive"
        );
        assert!(advisory_caps(&expiring, now - 1).is_some());
        let future = AdvisoryEstimate {
            observed_at_secs: now + 1,
            ..fresh.clone()
        };
        assert_eq!(advisory_caps(&future, now), None, "observed after now");
        let superseded = AdvisoryEstimate {
            superseded_by: Some("result-2".to_owned()),
            ..fresh.clone()
        };
        assert_eq!(
            advisory_caps(&superseded, now),
            None,
            "a superseded result is never consumed"
        );
        assert_eq!(
            resolve_advisory_caps(&[fresh.clone(), superseded], now),
            None,
            "one superseded sibling falls the account back"
        );
        for unusable in [0.0, -1.0, f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            let half = AdvisoryEstimate {
                cap_5h_tokens: Some(unusable),
                ..fresh.clone()
            };
            assert_eq!(
                advisory_caps(&half, now),
                Some(AdvisoryCaps {
                    cap_5h: None,
                    cap_7d: Some(9.0e6)
                }),
                "a {unusable} 5h cap is never consumed"
            );
            let none = AdvisoryEstimate {
                cap_5h_tokens: Some(unusable),
                cap_7d_tokens: None,
                ..fresh.clone()
            };
            assert_eq!(advisory_caps(&none, now), None, "{unusable}");
        }

        assert_eq!(resolve_advisory_caps(&[], now), None);
        let other_regime = AdvisoryEstimate {
            regime: "regime-b".to_owned(),
            ..fresh.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[fresh.clone(), other_regime], now),
            None,
            "conflicting regimes fall back"
        );
        let smaller = AdvisoryEstimate {
            cap_5h_tokens: Some(1.5e6),
            cap_7d_tokens: None,
            ..fresh.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[fresh.clone(), smaller], now),
            Some(AdvisoryCaps {
                cap_5h: Some(1.5e6),
                cap_7d: Some(9.0e6)
            }),
            "agreeing estimates take the conservative cap per window"
        );
        let stale_sibling = AdvisoryEstimate {
            valid_until_secs: now - 1,
            ..fresh.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[fresh, stale_sibling], now),
            None,
            "one stale coefficient falls the account back"
        );
    }

    /// E8 review round 4: a platform regime belongs to a SERIES (account,
    /// meter, window slot; `calibrate::prior_regime` reads the prior regime
    /// per slot) and a 7d segment closes weekly, so the conflict and the
    /// staleness are keyed per window. An account whose 5h series drifted
    /// (a candidate regime) beside its `base` 7d series is consumed on BOTH
    /// windows; a stale 7d estimate leaves the 7d window on its EWMA cap and
    /// never sinks a fresh 5h one; two 5h estimates naming different regimes
    /// still fall the 5h window back, and only it.
    ///
    /// SABOTAGE ARM: compare every estimate's regime with the first's
    /// across windows (the pre-round-4 account-level rule) — the drifted
    /// account resolves to `None` and this reds.
    #[test]
    fn advisory_resolution_keys_the_regime_conflict_and_the_staleness_per_window() {
        let now = 1_800_000_000;
        let five = AdvisoryEstimate {
            regime: "00000000-0000-4000-8000-0000000000b1".to_owned(),
            ..advisory(AdvisoryPublication::Bounded, Some(4.0e8), None, now, 3600)
        };
        let seven = AdvisoryEstimate {
            regime: "base".to_owned(),
            ..advisory(
                AdvisoryPublication::Calibrated,
                None,
                Some(3.0e9),
                now,
                3600,
            )
        };
        let both = Some(AdvisoryCaps {
            cap_5h: Some(4.0e8),
            cap_7d: Some(3.0e9),
        });
        assert_eq!(
            resolve_advisory_caps(&[five.clone(), seven.clone()], now),
            both,
            "a drifted 5h series beside a base 7d series: both windows consumed"
        );
        assert_eq!(
            resolve_advisory_caps(&[seven.clone(), five.clone()], now),
            both,
            "in either order"
        );

        let stale_seven = AdvisoryEstimate {
            valid_until_secs: now - 1,
            ..seven.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[five.clone(), stale_seven.clone()], now),
            Some(AdvisoryCaps {
                cap_5h: Some(4.0e8),
                cap_7d: None,
            }),
            "a stale 7d estimate never sinks a fresh 5h one"
        );
        let superseded_seven = AdvisoryEstimate {
            superseded_by: Some("result-2".to_owned()),
            ..seven.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[superseded_seven, five.clone()], now),
            Some(AdvisoryCaps {
                cap_5h: Some(4.0e8),
                cap_7d: None,
            })
        );
        assert_eq!(resolve_advisory_caps(&[stale_seven], now), None);

        // Within one window the conflict and the staleness still bind.
        let other_five = AdvisoryEstimate {
            regime: "base".to_owned(),
            cap_5h_tokens: Some(5.0e8),
            ..five.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[five.clone(), other_five, seven.clone()], now),
            Some(AdvisoryCaps {
                cap_5h: None,
                cap_7d: Some(3.0e9),
            }),
            "two 5h regimes fall the 5h window back, and only it"
        );
        let stale_five = AdvisoryEstimate {
            valid_until_secs: now - 1,
            cap_5h_tokens: Some(9.0e8),
            ..five.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[five.clone(), stale_five, seven.clone()], now),
            Some(AdvisoryCaps {
                cap_5h: None,
                cap_7d: Some(3.0e9),
            }),
            "one stale 5h estimate falls the 5h window back"
        );
        for unusable in [0.0, f64::NAN] {
            let unusable_five = AdvisoryEstimate {
                cap_5h_tokens: Some(unusable),
                ..five.clone()
            };
            assert_eq!(
                resolve_advisory_caps(&[five.clone(), unusable_five, seven.clone()], now),
                Some(AdvisoryCaps {
                    cap_5h: None,
                    cap_7d: Some(3.0e9),
                }),
                "an unusable {unusable} 5h cap falls the 5h window back"
            );
        }
        let smaller_five = AdvisoryEstimate {
            cap_5h_tokens: Some(3.5e8),
            ..five.clone()
        };
        assert_eq!(
            resolve_advisory_caps(&[five, smaller_five, seven], now),
            Some(AdvisoryCaps {
                cap_5h: Some(3.5e8),
                cap_7d: Some(3.0e9),
            }),
            "agreeing 5h estimates take the smaller cap"
        );
    }

    /// The four comparison accounts on one deterministic snapshot: 5h with
    /// four hours of five remaining (tau 0.8), 7d with 3.5 of 7 days
    /// remaining (tau 0.5) at 20% used, so the 7d index (1.6 at weight 1,
    /// capped at 1.0) never binds without an advisory 7d cap; every EWMA cap
    /// is 1 000 000 (5h) and 10 000 000 (7d).
    fn comparison_pool(now: u64) -> (Vec<AccountConfig>, StateStore, RoutingSnapshot) {
        let accounts = vec![
            make_account("fresh"),
            make_account("stale"),
            make_account("bounded"),
            make_account("unsupported"),
        ];
        let state = StateStore::new_empty();
        for (name, util_5h) in [
            ("fresh", 0.60),
            ("stale", 0.50),
            ("bounded", 0.55),
            ("unsupported", 0.40),
        ] {
            set_windows_at(&state, name, now, util_5h, 4 * 3600, 0.20, 84 * 3600);
            state.set_cap_estimate_for_test(name, 1.0e6, 1.0e7);
        }
        let mut snap = state.routing_snapshot();
        snap.now_secs = now;
        (accounts, state, snap)
    }

    /// The `optimal` score vector `pick_account` ranks, by name.
    fn comparison_scores(
        accounts: &[AccountConfig],
        state: &StateStore,
        snap: &RoutingSnapshot,
    ) -> Vec<(String, f64)> {
        let candidates: Vec<&AccountConfig> = accounts.iter().collect();
        optimal_scores(&candidates, state, snap, 0)
            .into_iter()
            .map(|(account, score, _)| (account.name.clone(), score))
            .collect()
    }

    fn comparison_pick(
        accounts: &[AccountConfig],
        state: &StateStore,
        snap: &RoutingSnapshot,
    ) -> Option<String> {
        pick_account(
            accounts,
            state,
            snap,
            None,
            &HashSet::new(),
            600_000,
            1800,
            RoutingStrategy::Optimal,
            0,
            None,
        )
        .map(|account| account.name.clone())
    }

    fn assert_scores(actual: &[(String, f64)], expected: &[(&str, f64)], what: &str) {
        assert_eq!(actual.len(), expected.len(), "{what}");
        for ((name, score), (expected_name, value)) in actual.iter().zip(expected) {
            assert_eq!(name, expected_name, "{what}");
            assert!(
                (score - value).abs() < 1e-12,
                "{what}: {name} scored {score}, expected {value}"
            );
        }
    }

    /// SEC-10's same-workload comparison fixture (PRD §13 step 6, synthetic
    /// form; the E8 row's "same-workload advisory vs `optimal_score`
    /// comparison fixture"). Four accounts with `set_cap_estimate_for_test`
    /// EWMA caps on one snapshot, scored by `optimal_scores` before any
    /// source is attached (pre-E8), with the advisory consumed, and with the
    /// flag off again. Only the two consumable estimates (fresh `calibrated`,
    /// fresh `bounded`) change a CAP; the pool mean is taken over the
    /// effective caps, so every score moves with that mean, and each is
    /// pinned by hand: the stale and `unsupported` accounts keep their own
    /// EWMA caps (a consumed stale or `unsupported` cap would move the mean
    /// and every pinned value). The pick moves to a consumable account, and
    /// the flag-off vector is bit-identical to the pre-E8 vector, whose
    /// values are pinned by hand from the formula.
    ///
    /// ALL-ADVISED ARMS (E8 review): with every account advised above its
    /// EWMA cap, a mean left over the EWMA caps put every weight above 1 and
    /// saturated every index at the neutral 1.0, losing the pace signal (the
    /// DEF-572 rationale on `window_sustainable_index`). Over the effective
    /// caps, a uniform 2x advisory scores bit-identically to pre-E8 (the
    /// weight is relative), and an uneven one keeps the pace order among the
    /// accounts advised alike while visibly consuming every cap.
    #[test]
    fn same_workload_advisory_vs_optimal_score_comparison_fixture() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let (accounts, state, snap) = comparison_pool(now);
        let pre_e8 = comparison_scores(&accounts, &state, &snap);
        let pre_e8_pick = comparison_pick(&accounts, &state, &snap);

        // Pre-E8, pinned by hand: index = (1 - util) / 0.8 at weight 1.
        assert_scores(
            &pre_e8,
            &[
                ("fresh", 0.40 / 0.8),
                ("stale", 0.50 / 0.8),
                ("bounded", 0.45 / 0.8),
                ("unsupported", 0.60 / 0.8),
            ],
            "pre-E8",
        );
        assert_eq!(pre_e8_pick.as_deref(), Some("unsupported"));

        let table = TableEstimates(
            [
                (
                    "fresh",
                    advisory(
                        AdvisoryPublication::Calibrated,
                        Some(2.0e6),
                        None,
                        now,
                        3600,
                    ),
                ),
                (
                    "stale",
                    advisory(AdvisoryPublication::Calibrated, Some(4.0e6), None, now, -1),
                ),
                (
                    "bounded",
                    advisory(
                        AdvisoryPublication::Bounded,
                        Some(1.5e6),
                        Some(5.0e6),
                        now,
                        3600,
                    ),
                ),
                (
                    "unsupported",
                    advisory(
                        AdvisoryPublication::Unsupported,
                        Some(1.0e5),
                        None,
                        now,
                        3600,
                    ),
                ),
            ]
            .into_iter()
            .map(|(name, estimate)| (name.to_owned(), vec![estimate]))
            .collect(),
        );
        assert!(state.attach_advisory_estimates(true, Arc::new(table)));
        let advised = comparison_scores(&accounts, &state, &snap);
        let advised_pick = comparison_pick(&accounts, &state, &snap);

        // Effective 5h caps 2e6, 1e6, 1.5e6, 1e6: mean 1.375e6. Effective 7d
        // caps 1e7, 1e7, 5e6, 1e7: mean 8.75e6, so the 7d index binds nowhere
        // (bounded: 1.6 x 5/8.75 = 0.914 > its 5h index).
        // fresh 0.5 x 2/1.375 = 8/11; stale 0.625 x 1/1.375 = 5/11;
        // bounded 0.5625 x 1.5/1.375 = 27/44; unsupported 0.75 x 1/1.375 = 6/11.
        assert_scores(
            &advised,
            &[
                ("fresh", 8.0 / 11.0),
                ("stale", 5.0 / 11.0),
                ("bounded", 27.0 / 44.0),
                ("unsupported", 6.0 / 11.0),
            ],
            "advised",
        );
        assert!(
            advised[0].1 < 1.0,
            "an over-pace account is never lifted to the neutral 1.0 by its advisory cap"
        );
        assert_eq!(
            advised_pick.as_deref(),
            Some("fresh"),
            "the advisory pick moves to a consumable account"
        );
        assert_ne!(advised_pick, pre_e8_pick);

        assert!(state.set_advisory_estimates_enabled(false));
        let rolled_back = comparison_scores(&accounts, &state, &snap);
        for ((name, before), (_, after)) in pre_e8.iter().zip(&rolled_back) {
            assert_eq!(
                before.to_bits(),
                after.to_bits(),
                "{name}: flag off is bit-identical to pre-E8"
            );
        }
        assert_eq!(comparison_pick(&accounts, &state, &snap), pre_e8_pick);

        // All advised, uniformly at twice the EWMA cap: the weights stay 1, so
        // the scores and the pick are pre-E8's bit for bit.
        let all_at = |caps: [f64; 4]| {
            TableEstimates(
                ["fresh", "stale", "bounded", "unsupported"]
                    .into_iter()
                    .zip(caps)
                    .map(|(name, cap)| {
                        (
                            name.to_owned(),
                            vec![advisory(
                                AdvisoryPublication::Calibrated,
                                Some(cap),
                                None,
                                now,
                                3600,
                            )],
                        )
                    })
                    .collect(),
            )
        };
        let (accounts, uniform, snap) = comparison_pool(now);
        assert!(uniform.attach_advisory_estimates(true, Arc::new(all_at([2.0e6; 4]))));
        let all_advised = comparison_scores(&accounts, &uniform, &snap);
        for ((name, before), (_, after)) in pre_e8.iter().zip(&all_advised) {
            assert_eq!(
                before.to_bits(),
                after.to_bits(),
                "{name}: a uniformly advised pool keeps the pre-E8 pace scores"
            );
        }
        assert_eq!(comparison_pick(&accounts, &uniform, &snap), pre_e8_pick);

        // All advised, unevenly (2e6, 2e6, 2e6, 4e6; mean 2.5e6): every cap is
        // consumed (each score moves off pre-E8), the three accounts advised
        // alike keep their pace order fresh < bounded < stale, and none of
        // them saturates.
        let (accounts, uneven, snap) = comparison_pool(now);
        assert!(
            uneven.attach_advisory_estimates(true, Arc::new(all_at([2.0e6, 2.0e6, 2.0e6, 4.0e6])))
        );
        let uneven_advised = comparison_scores(&accounts, &uneven, &snap);
        assert_scores(
            &uneven_advised,
            &[
                ("fresh", 0.5 * 0.8),
                ("stale", 0.625 * 0.8),
                ("bounded", 0.5625 * 0.8),
                ("unsupported", 1.0),
            ],
            "uneven all-advised",
        );
        for ((name, before), (_, after)) in pre_e8.iter().zip(&uneven_advised) {
            assert_ne!(before.to_bits(), after.to_bits(), "{name} consumed");
        }
        assert!(uneven_advised[0].1 < uneven_advised[2].1);
        assert!(uneven_advised[2].1 < uneven_advised[1].1);
    }
}
