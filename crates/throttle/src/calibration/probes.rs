//! Probe profiles and the dispatch seam (PRD §7 "Fresh-input/cache-write
//! probes use controlled unique prefixes and minimal output …").
//!
//! [`ProbeDispatcher`] has exactly one implementation, [`FixtureDispatcher`].
//! No implementation touches `proxy.rs`, `forwarder.rs` or any provider
//! client: there is NO live probe in E5. Real-daemon driver: THR-05's fenced
//! writer dispatching through the proxy's normal admission with
//! `experiment_id` / `segment_id` stamped on the emitted `UsageFact`; no
//! fixture dispatch is evidence that a live one works.
//!
//! Harness retries are structurally impossible: an [`AdmittedAttempt`] is
//! not `Clone` and is consumed by one dispatch, and the fixture refuses a
//! second dispatch of an id it has already seen
//! ([`TransitionRefused::AttemptReused`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::admission::{AdmittedAttempt, AttemptId, WriterGeneration};
use super::budget::ObservedUsage;
use super::lifecycle::{SegmentId, TransitionRefused};

/// What a probe measures.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProbeProfile {
    /// Uncached input under a unique prefix, minimal output.
    FreshInput,
    /// A cache write under a unique prefix, minimal output.
    CacheWrite,
    /// A cache read of the segment's shared prefix; `warmup` attempts write
    /// the cache first and are counted in every budget, excluded from the
    /// fitted read-only phase only by explicit segment membership.
    CacheRead {
        /// Whether this attempt is the warmup.
        warmup: bool,
    },
    /// Varied output with every input/cache nuisance class measured.
    Output,
}

impl ProbeProfile {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::FreshInput => "fresh_input",
            Self::CacheWrite => "cache_write",
            Self::CacheRead { warmup: true } => "cache_read_warmup",
            Self::CacheRead { warmup: false } => "cache_read",
            Self::Output => "output",
        }
    }

    /// Whether the attempt is a cache warmup.
    pub fn is_warmup(self) -> bool {
        matches!(self, Self::CacheRead { warmup: true })
    }
}

/// Synthetic, public-domain probe text (a pangram); no customer content.
pub const SYNTHETIC_BODY: &str = "The quick brown fox jumps over the lazy dog.";

/// The controlled prompt prefix for an attempt. Fresh-input, cache-write
/// and output probes get a prefix unique to the attempt (no accidental
/// cache hit); cache reads share the segment's prefix so the warmup and the
/// read hit the same cache entry.
pub fn probe_prefix(
    experiment_id: &str,
    segment: SegmentId,
    attempt: AttemptId,
    profile: ProbeProfile,
) -> String {
    match profile {
        ProbeProfile::CacheRead { .. } => {
            format!("calibration:{experiment_id}:segment-{}:cache", segment.0)
        }
        _ => format!(
            "calibration:{experiment_id}:segment-{}:attempt-{}:{}",
            segment.0,
            attempt.0,
            profile.as_str()
        ),
    }
}

/// A substitution the dispatch path offered. The runner refuses every one:
/// calibration never spills to paid capacity, never falls back to another
/// model and never rotates accounts (Q16).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Offered {
    /// Paid overflow capacity.
    PaidOverflow,
    /// A fallback model.
    FallbackModel {
        /// The offered model.
        model: String,
    },
    /// Another account.
    AccountRotation {
        /// The offered account.
        account: String,
    },
}

impl Offered {
    /// The stored word.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PaidOverflow => "paid_overflow",
            Self::FallbackModel { .. } => "fallback_model",
            Self::AccountRotation { .. } => "account_rotation",
        }
    }
}

/// One raw meter reading observed since the previous attempt, verbatim.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MeterReading {
    /// When observed (epoch milliseconds).
    pub observed_at_ms: i64,
    /// The raw value, verbatim decimal text; `None` when omitted.
    pub raw_value: Option<String>,
    /// The provider's reset epoch (seconds).
    pub reset_at: Option<i64>,
    /// The provider's plan label.
    pub plan_label: Option<String>,
    /// The transport (`header`, `sse`, `resource`).
    pub source_kind: String,
    /// Request facts in the step that ended at this reading.
    pub facts_in_step: u32,
    /// Producer coverage for the step; `None` when not reported.
    pub coverage_complete: Option<bool>,
    /// The source's clip flag.
    pub clipped: bool,
}

/// A provider refusal of the attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ProviderRefusal {
    /// Authentication refused.
    Authentication,
    /// Rate refused.
    Rate,
}

/// Where the attempt is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DispatchTerminal {
    /// The provider finished the attempt.
    Completed,
    /// Still in flight; poll again.
    Pending,
    /// The provider refused.
    ProviderRefused(ProviderRefusal),
    /// The dispatch never happened (a reused attempt id).
    NotDispatched(TransitionRefused),
}

/// What one dispatch produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchOutcome {
    /// The attempt.
    pub attempt: AttemptId,
    /// `experiment_id` membership stamped on the request.
    pub experiment_id: String,
    /// `segment_id` membership stamped on the request.
    pub segment: SegmentId,
    /// The model the experiment requested.
    pub requested_model: String,
    /// The model sent upstream.
    pub sent_model: String,
    /// The provider-reported served model; `None` when not reported (the
    /// sent model is NOT that proof).
    pub served_model: Option<String>,
    /// The account the request went out on.
    pub account: String,
    /// Native usage; `None` when the provider reported none.
    pub native_usage: Option<ObservedUsage>,
    /// Meter readings observed since the previous attempt.
    pub meter: Vec<MeterReading>,
    /// A substitution the dispatch path offered.
    pub offered: Option<Offered>,
    /// Where the attempt is.
    pub terminal: DispatchTerminal,
}

/// Whether a native cancellation was requested. Never a claim that the
/// provider stopped: the deadline does not assert instantaneous provider
/// termination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NativeCancel {
    /// Requested through the provider's native cancellation.
    Requested,
    /// The attempt is not in flight here.
    NotInFlight,
}

/// The dispatch seam. Only [`FixtureDispatcher`] implements it in E5.
pub trait ProbeDispatcher {
    /// Dispatch exactly this attempt, once.
    fn dispatch(&mut self, attempt: AdmittedAttempt) -> DispatchOutcome;

    /// Poll an in-flight attempt; `None` while it is still running.
    fn poll(&mut self, attempt: AttemptId, now_ms: i64) -> Option<DispatchOutcome>;

    /// Request native cancellation of an in-flight attempt.
    fn request_native_cancel(&mut self, attempt: AttemptId) -> NativeCancel;
}

/// One scripted fixture response.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureResponse {
    /// Native usage reported.
    pub usage: Option<ObservedUsage>,
    /// Meter readings delivered with the outcome.
    pub meter: Vec<MeterReading>,
    /// A substitution offer.
    pub offered: Option<Offered>,
    /// The served model reported; `None` = not reported.
    pub served_model: Option<String>,
    /// Overrides the sent model (a hidden substitution); `None` = pinned.
    pub sent_model: Option<String>,
    /// Overrides the account (a hidden rotation); `None` = pinned.
    pub account: Option<String>,
    /// `None` completes at dispatch; `Some(t)` stays pending until `t`.
    pub completes_at_ms: Option<i64>,
    /// A provider refusal instead of completion.
    pub refused: Option<ProviderRefusal>,
}

impl FixtureResponse {
    /// A clean completion: known usage, the pinned model reported served.
    pub fn clean(model: &str) -> Self {
        Self {
            usage: Some(ObservedUsage {
                fresh_input: Some(1_000),
                cache_write: Some(0),
                cache_read: Some(0),
                output: Some(16),
            }),
            meter: Vec::new(),
            offered: None,
            served_model: Some(model.to_string()),
            sent_model: None,
            account: None,
            completes_at_ms: None,
            refused: None,
        }
    }
}

/// What the fixture saw for each dispatch: the exact membership and
/// identity the request carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DispatchedRecord {
    /// The attempt.
    pub attempt: AttemptId,
    /// `experiment_id` membership.
    pub experiment_id: String,
    /// `segment_id` membership.
    pub segment: SegmentId,
    /// The plan digest.
    pub plan_digest: String,
    /// The account.
    pub account: String,
    /// The provider.
    pub provider: String,
    /// The model.
    pub model: String,
    /// The writer generation.
    pub generation: WriterGeneration,
    /// The probe profile.
    pub profile: ProbeProfile,
    /// The controlled prefix.
    pub prefix: String,
}

/// The in-memory dispatcher — the only [`ProbeDispatcher`] in E5. It
/// contacts nothing.
#[derive(Debug, Default)]
pub struct FixtureDispatcher {
    script: VecDeque<FixtureResponse>,
    default_model: String,
    seen: BTreeSet<AttemptId>,
    dispatched: Vec<DispatchedRecord>,
    pending: BTreeMap<AttemptId, (DispatchOutcome, i64)>,
    cancel_requests: Vec<AttemptId>,
}

impl FixtureDispatcher {
    /// A dispatcher that answers `script` in order, then clean completions
    /// for `model`.
    pub fn new(model: &str, script: Vec<FixtureResponse>) -> Self {
        Self {
            script: script.into(),
            default_model: model.to_string(),
            ..Self::default()
        }
    }

    /// Every dispatch, in order.
    pub fn dispatched(&self) -> &[DispatchedRecord] {
        &self.dispatched
    }

    /// Every native cancellation requested.
    pub fn cancel_requests(&self) -> &[AttemptId] {
        &self.cancel_requests
    }
}

impl ProbeDispatcher for FixtureDispatcher {
    fn dispatch(&mut self, attempt: AdmittedAttempt) -> DispatchOutcome {
        let id = attempt.attempt();
        let mut outcome = DispatchOutcome {
            attempt: id,
            experiment_id: attempt.experiment_id().to_string(),
            segment: attempt.segment(),
            requested_model: attempt.model().to_string(),
            sent_model: attempt.model().to_string(),
            served_model: None,
            account: attempt.account().to_string(),
            native_usage: None,
            meter: Vec::new(),
            offered: None,
            terminal: DispatchTerminal::NotDispatched(TransitionRefused::AttemptReused {
                attempt: id,
            }),
        };
        if !self.seen.insert(id) {
            return outcome;
        }
        self.dispatched.push(DispatchedRecord {
            attempt: id,
            experiment_id: attempt.experiment_id().to_string(),
            segment: attempt.segment(),
            plan_digest: attempt.plan_digest().to_string(),
            account: attempt.account().to_string(),
            provider: attempt.provider().to_string(),
            model: attempt.model().to_string(),
            generation: attempt.generation(),
            profile: attempt.profile(),
            prefix: probe_prefix(
                attempt.experiment_id(),
                attempt.segment(),
                id,
                attempt.profile(),
            ),
        });
        let response = self
            .script
            .pop_front()
            .unwrap_or_else(|| FixtureResponse::clean(&self.default_model));
        if let Some(sent) = response.sent_model {
            outcome.sent_model = sent;
        }
        if let Some(account) = response.account {
            outcome.account = account;
        }
        outcome.served_model = response.served_model;
        outcome.native_usage = response.usage;
        outcome.meter = response.meter;
        outcome.offered = response.offered;
        outcome.terminal = match response.refused {
            Some(refusal) => DispatchTerminal::ProviderRefused(refusal),
            None => DispatchTerminal::Completed,
        };
        if let Some(at) = response.completes_at_ms {
            let pending = DispatchOutcome {
                terminal: DispatchTerminal::Pending,
                native_usage: None,
                meter: Vec::new(),
                ..outcome.clone()
            };
            self.pending.insert(id, (outcome, at));
            return pending;
        }
        outcome
    }

    fn poll(&mut self, attempt: AttemptId, now_ms: i64) -> Option<DispatchOutcome> {
        let ready = self
            .pending
            .get(&attempt)
            .is_some_and(|(_, at)| now_ms >= *at);
        if ready {
            self.pending.remove(&attempt).map(|(outcome, _)| outcome)
        } else {
            None
        }
    }

    fn request_native_cancel(&mut self, attempt: AttemptId) -> NativeCancel {
        if self.pending.contains_key(&attempt) {
            self.cancel_requests.push(attempt);
            NativeCancel::Requested
        } else {
            NativeCancel::NotInFlight
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calibration::admission::{
        ExperimentAdmission, FixtureAdmission, PreDispatch, WriterGeneration,
    };
    use crate::calibration::plan::fixture_plan;

    #[test]
    fn a_second_dispatch_of_the_same_attempt_id_is_refused_and_prefixes_are_controlled() {
        let now = 1_000_000;
        let plan = fixture_plan(now);
        let admission = FixtureAdmission::new(WriterGeneration(1), 1_000);
        let ticket = admission
            .admit(&plan, SegmentId(1), WriterGeneration(1), now)
            .expect("admitted");
        let PreDispatch::Admit(attempt) =
            admission.check_before_dispatch(&ticket, ProbeProfile::FreshInput, now)
        else {
            panic!("admitted");
        };
        let retry = attempt.duplicate_for_test();
        let id = attempt.attempt();
        let mut dispatcher = FixtureDispatcher::new(&plan.model, Vec::new());
        let first = dispatcher.dispatch(*attempt);
        assert_eq!(first.terminal, DispatchTerminal::Completed);
        let second = dispatcher.dispatch(retry);
        assert_eq!(
            second.terminal,
            DispatchTerminal::NotDispatched(TransitionRefused::AttemptReused { attempt: id })
        );
        assert_eq!(dispatcher.dispatched().len(), 1, "the retry never went out");
        let record = &dispatcher.dispatched()[0];
        assert_eq!(record.experiment_id, plan.experiment_id);
        assert_eq!(record.account, plan.alias_account_id);
        assert_eq!(
            record.prefix,
            format!(
                "calibration:{}:segment-1:attempt-{}:fresh_input",
                plan.experiment_id, id.0
            )
        );
        assert_eq!(
            probe_prefix(
                "e",
                SegmentId(2),
                AttemptId(5),
                ProbeProfile::CacheRead { warmup: true }
            ),
            probe_prefix(
                "e",
                SegmentId(2),
                AttemptId(6),
                ProbeProfile::CacheRead { warmup: false }
            ),
            "warmup and read share the segment's cache prefix"
        );
        assert!(ProbeProfile::CacheRead { warmup: true }.is_warmup());
        assert!(!ProbeProfile::Output.is_warmup());
        assert!(SYNTHETIC_BODY.is_ascii());
    }
}
