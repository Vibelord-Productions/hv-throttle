//! Subscription-economics calibration runner — E5 (SEC-04 / BEY-5884,
//! program decision D7, PRD §7 "Experiment execution").
//!
//! Platform-free and clockless: every function takes `now` (epoch
//! milliseconds) from its caller, performs no I/O, spawns nothing, and holds
//! no money authority — `reserve_budget` / `complete_budget_reservation` are
//! never called from here; settlement of a dispatched attempt stays the
//! proxy's.
//!
//! The pieces:
//!
//! * [`plan`] — the pinned [`plan::ExperimentPlan`], its digest, and the
//!   refusals `validate()` makes (paid overflow, fallback model, account
//!   rotation, an unsupported hard total-token bound, an unverifiable
//!   served-model requirement, a past expiry, an unbounded output, a hard
//!   total-token bound below one attempt's reserved exposure);
//! * [`lifecycle`] — PRD §7's state machine, idempotent and audited;
//! * [`admission`] — the [`admission::ExperimentAdmission`] boundary, its
//!   in-memory fixture and the real daemon's typed refusal;
//! * [`budget`] — hard request controls versus measured thresholds, the
//!   per-attempt reservation, overshoot and residual exposure;
//! * [`probes`] — probe profiles and the [`probes::ProbeDispatcher`] seam;
//! * [`runner`] — the single-flight runner composing the above with the
//!   stop rules.
//!
//! # Seams that ship INERT (and who drives them)
//!
//! 1. **The whole module** is behind cargo feature `calibration` — default
//!    off, outside `full`, absent from the headless `gateway` build. The
//!    production `throttle` daemon never constructs a [`runner::Runner`]; no
//!    `edge_runtime` / `compose_boot` seam is touched. Real-daemon driver:
//!    `throttle-rc calibration run` (the rc lane), which composes
//!    [`admission::DaemonAdmission`] and is refused
//!    `Unsupported(live_admission_pending_thr05)` until THR-05 (BEY-5728)
//!    builds the physical-account writer generation and replaces
//!    `DaemonAdmission::admit`.
//! 2. **[`probes::ProbeDispatcher`]** has only [`probes::FixtureDispatcher`].
//!    Real-daemon driver: THR-05's fenced writer dispatching through the
//!    proxy's normal admission (`src/proxy.rs`) with `experiment_id` /
//!    `segment_id` stamped on the emitted `UsageFact`. No live probe exists
//!    in E5, and no fixture dispatch is evidence that a live one works.
//! 3. **[`admission::FixtureAdmission`]'s writer generation** is a fixture
//!    value; the real generation, lease loss and fencing are THR-05's. Q15's
//!    generation-loss arm proves the runner's reaction to the signal, not the
//!    signal's production.
//! 4. **[`EvidenceVerdict`]** and the qualified quota movement the runner
//!    holds a plan's quota threshold against are fed by a fixture feed
//!    ([`runner::EvidenceFeed`]). Real-daemon driver: E4's maintenance unit
//!    `Calibrate` on an activated deployment (G3 / BEY-5840) reading
//!    lake-folded `analytics.quota_segments_daily` — today every real segment
//!    is `unsupported` with `unknown_lag`, so a real runner would stop
//!    `missing_evidence` on its first evidence.
//!
//! Nothing here is a live economics figure before the operator's analytics
//! activation gate (BEY-5840).

pub mod admission;
pub mod budget;
pub mod lifecycle;
pub mod plan;
pub mod probes;
pub mod runner;

use std::fmt;

/// The real daemon's admission refusal word until THR-05 (BEY-5728) builds
/// the physical-account writer generation calibration must extend.
pub const LIVE_ADMISSION_PENDING_THR05: &str = "live_admission_pending_thr05";

/// A typed calibration refusal. Never an HTTP status: the runner mints no
/// local rate-limit response and registers no refusal-taxonomy row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalibrationError {
    /// The composition cannot do this yet; `reason` is a closed word
    /// (today only [`LIVE_ADMISSION_PENDING_THR05`]).
    Unsupported {
        /// The closed reason word.
        reason: &'static str,
    },
    /// `ExperimentPlan::validate` refused the plan.
    PlanRefused(plan::PlanRefusal),
    /// The admission boundary refused a fresh attempt.
    AdmissionRefused(admission::AdmissionRefusal),
    /// A lifecycle event does not apply to the current state, or an attempt
    /// id was reused.
    TransitionRefused(lifecycle::TransitionRefused),
}

impl CalibrationError {
    /// The closed word for logs and receipts.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Unsupported { reason } => reason,
            Self::PlanRefused(refusal) => refusal.as_str(),
            Self::AdmissionRefused(refusal) => refusal.as_str(),
            Self::TransitionRefused(_) => "transition_refused",
        }
    }
}

impl fmt::Display for CalibrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unsupported { reason } => write!(f, "calibration unsupported: {reason}"),
            Self::PlanRefused(refusal) => write!(f, "plan refused: {}", refusal.as_str()),
            Self::AdmissionRefused(refusal) => {
                write!(f, "admission refused: {}", refusal.as_str())
            }
            Self::TransitionRefused(lifecycle::TransitionRefused::Experiment { from, event }) => {
                write!(
                    f,
                    "transition refused: {} on {}",
                    event.as_str(),
                    from.as_str()
                )
            }
            Self::TransitionRefused(lifecycle::TransitionRefused::AttemptReused { attempt }) => {
                write!(f, "attempt {} is single-use", attempt.0)
            }
        }
    }
}

impl std::error::Error for CalibrationError {}

/// Why an experiment stopped dispatching (PRD §7 "Stop on …").
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StopReason {
    /// The plan's precision / absolute-bound target is reached.
    PrecisionReached,
    /// The request budget is spent.
    RequestBudget,
    /// The elapsed-time budget or the plan deadline is spent.
    TimeBudget,
    /// The observed-token budget is spent (a MEASURED threshold).
    TokenBudget,
    /// The output budget is spent.
    OutputBudget,
    /// The plan's quota-movement threshold was crossed (a MEASURED
    /// threshold, evaluated after evidence against the movement the
    /// evidence feed qualified; it may have overshot by the one attempt in
    /// flight and never bounds hidden provider charge).
    QuotaThreshold,
    /// Production headroom fell to the protected floor.
    ProtectedHeadroom,
    /// The operator cancelled.
    OperatorCancel,
    /// The physical-account writer generation moved (lease loss / fence).
    WriterGenerationLost,
    /// A reset, plan, model or source change split the segment.
    RegimeChange,
    /// The meter moved with no attributable request (contamination).
    UnexplainedMovement,
    /// The provider refused on authentication or rate.
    AuthOrRateRefusal,
    /// Required evidence (lag contract, native usage, meter reading) is
    /// missing.
    MissingEvidence,
    /// A paid overflow, fallback model or account rotation was offered.
    SubstitutionRefused,
}

impl StopReason {
    /// Every reason, in PRD §7 order.
    pub const ALL: [Self; 14] = [
        Self::PrecisionReached,
        Self::RequestBudget,
        Self::TimeBudget,
        Self::TokenBudget,
        Self::OutputBudget,
        Self::QuotaThreshold,
        Self::ProtectedHeadroom,
        Self::OperatorCancel,
        Self::WriterGenerationLost,
        Self::RegimeChange,
        Self::UnexplainedMovement,
        Self::AuthOrRateRefusal,
        Self::MissingEvidence,
        Self::SubstitutionRefused,
    ];

    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrecisionReached => "precision_reached",
            Self::RequestBudget => "request_budget",
            Self::TimeBudget => "time_budget",
            Self::TokenBudget => "token_budget",
            Self::OutputBudget => "output_budget",
            Self::QuotaThreshold => "quota_threshold",
            Self::ProtectedHeadroom => "protected_headroom",
            Self::OperatorCancel => "operator_cancel",
            Self::WriterGenerationLost => "writer_generation_lost",
            Self::RegimeChange => "regime_change",
            Self::UnexplainedMovement => "unexplained_movement",
            Self::AuthOrRateRefusal => "auth_or_rate_refusal",
            Self::MissingEvidence => "missing_evidence",
            Self::SubstitutionRefused => "substitution_refused",
        }
    }
}

/// A contamination finding — the platform-free mirror of E4's
/// `economics::segments::Finding` words.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ContaminationFinding {
    /// A step had facts with an `unknown` token class.
    UnknownTokenClass,
    /// Producer coverage was not complete, or not reported (a missing
    /// request).
    IncompleteCoverage,
    /// The meter moved in a settled step with no fact: unbounded external
    /// usage.
    UnexplainedMovement,
}

impl ContaminationFinding {
    /// The stored word (E4's vocabulary).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownTokenClass => "unknown_token_class",
            Self::IncompleteCoverage => "incomplete_coverage",
            Self::UnexplainedMovement => "unexplained_movement",
        }
    }
}

/// Why a regime ended — the platform-free mirror of E4's
/// `economics::segments::CloseReason` words (its `row_cap` is an estimator
/// cap, not a regime change, and has no mirror here).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RegimeCause {
    /// A reset (or a moved reset epoch).
    Reset,
    /// A plan change.
    PlanChange,
    /// A source, unit, provider or quantizer change.
    SourceChange,
    /// A negative delta.
    NegativeDelta,
    /// A model change.
    ModelChange,
    /// A step whose exposure is unknown.
    Gap,
}

impl RegimeCause {
    /// The stored word (E4's vocabulary).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reset => "reset",
            Self::PlanChange => "plan_change",
            Self::SourceChange => "source_change",
            Self::NegativeDelta => "negative_delta",
            Self::ModelChange => "model_change",
            Self::Gap => "gap",
        }
    }
}

/// What the evidence after an attempt says about the segment — the
/// platform-free mirror of E4's qualification words. INERT: fed only by a
/// fixture feed in E5 (seam 4 in the module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EvidenceVerdict {
    /// Qualified: the readings align and nothing contaminates the segment.
    Ok,
    /// No source contract or qualified lag aligns readings with requests;
    /// repeated unchanged readings never prove settlement (Q12).
    UnknownLag,
    /// The segment is contaminated (Q13).
    Contaminated(ContaminationFinding),
    /// The regime changed; the segment is split (Q14). E4 publishes such a
    /// series `unstable` when it straddles regimes — never averaged.
    RegimeChange(RegimeCause),
}

impl EvidenceVerdict {
    /// The verdict word: `ok`, `unknown_lag`, `contaminated`,
    /// `regime_change`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::UnknownLag => "unknown_lag",
            Self::Contaminated(_) => "contaminated",
            Self::RegimeChange(_) => "regime_change",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The module is compiled only under `calibration`: `src/lib.rs` carries
    /// `#[cfg(feature = "calibration")]` on the line immediately before
    /// `pub mod calibration;`.
    ///
    /// SABOTAGE ARM: drop the cfg line in `src/lib.rs` — this reds (and the
    /// headless `gateway` build compiles a module it must exclude).
    #[test]
    fn the_module_is_feature_gated_in_lib_rs() {
        let lib = include_str!("../lib.rs");
        let lines: Vec<&str> = lib.lines().map(str::trim).collect();
        let declarations: Vec<usize> = lines
            .iter()
            .enumerate()
            .filter(|(_, line)| **line == "pub mod calibration;")
            .map(|(index, _)| index)
            .collect();
        assert_eq!(declarations.len(), 1, "exactly one declaration");
        let at = declarations[0];
        assert!(at > 0);
        assert_eq!(
            lines[at - 1],
            "#[cfg(feature = \"calibration\")]",
            "the cfg immediately precedes the declaration"
        );
        let manifest = include_str!("../../Cargo.toml");
        assert!(manifest.contains("\ncalibration = []\n"));
        for line in manifest.lines() {
            let line = line.trim();
            if line.starts_with("default =")
                || line.starts_with("full =")
                || line.starts_with("gateway =")
            {
                assert!(
                    !line.contains("calibration"),
                    "calibration stays out of `{line}`"
                );
            }
        }
    }

    #[test]
    fn the_words_are_closed_and_distinct() {
        let words: Vec<&str> = StopReason::ALL.iter().map(|r| r.as_str()).collect();
        let mut sorted = words.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), StopReason::ALL.len());
        assert_eq!(LIVE_ADMISSION_PENDING_THR05, "live_admission_pending_thr05");
        let unsupported = CalibrationError::Unsupported {
            reason: LIVE_ADMISSION_PENDING_THR05,
        };
        assert_eq!(unsupported.as_str(), "live_admission_pending_thr05");
        assert_eq!(EvidenceVerdict::UnknownLag.as_str(), "unknown_lag");
        assert_eq!(
            EvidenceVerdict::Contaminated(ContaminationFinding::UnexplainedMovement).as_str(),
            "contaminated"
        );
        assert_eq!(
            EvidenceVerdict::RegimeChange(RegimeCause::ModelChange).as_str(),
            "regime_change"
        );
    }
}
