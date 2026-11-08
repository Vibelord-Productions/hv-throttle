//! The single-flight calibration runner (PRD §7; Q12–Q16, Q27, Q28).
//!
//! [`Runner::step`] performs at most one dispatch per call. Before every
//! dispatch it calls [`ExperimentAdmission::check_before_dispatch`] — the
//! one atomic boundary — and holds at most ONE attempt in flight per
//! physical entitlement (an earlier attempt that is in flight or unresolved
//! refuses the next). After evidence it evaluates the [`EvidenceVerdict`]
//! (unknown lag → stop `missing_evidence`, inconclusive; contamination →
//! abort; a regime change → abort with a new segment required), then the
//! precision target, then the measured thresholds — the plan's quota
//! threshold against the feed's qualified movement (`quota_threshold`, or
//! `missing_evidence` when the feed qualified none), then the observed
//! token and output thresholds — and only then decides whether another
//! request improves precision. Any `Offered::*`
//! substitution stops `substitution_refused` with zero further attempts. A
//! deadline during dispatch stops new dispatch, requests native
//! cancellation through the dispatcher and keeps the attempt `unresolved`
//! with its residual exposure. [`Runner::cancel`] commits at the admission
//! boundary and keeps in-flight evidence.
//!
//! An attempt whose evidence lands without EVERY native usage class is
//! accounting-unresolved: it keeps its reservation, its residual exposure
//! and the single flight, the entitlement is not released, and the report
//! lists it under `unknown_usage` — an unknown is never counted as zero. A
//! dispatch the dispatcher never sent (`DispatchTerminal::NotDispatched`)
//! is recorded `not_dispatched`, releases its reservation with no usage,
//! and FAILS the run (`failed`, [`RunFailure`]) — never a settled
//! zero-usage attempt and never `missing_evidence`. A provider refusal
//! (authentication or rate) that reported no usage at all served nothing:
//! it is reconciled [`AttemptTerminal::ProviderRefused`], which releases its
//! reservation with no usage counted while its request stays spent, and the
//! run stops `auth_or_rate_refusal` and ends `aborted` with the entitlement
//! released — never held unresolved with no path to reconcile it. A bound
//! is publishable only when every attempt of the segment carries the
//! served-model evidence the plan requires. A boundary refusal that can
//! never clear for the ticket (anything but `prior_attempt_unresolved`,
//! e.g. `unbounded_output` or `total_token_bound`) FAILS the run
//! ([`RunFailure::AdmissionRefused`]) and releases the entitlement — never
//! a `running` experiment answering `Refused` forever (E5 review round 3).
//!
//! No `tokio`, no I/O, no clock reads, no money authority: settlement of a
//! dispatched attempt stays the proxy's. INERT in the real daemon (module
//! docs, seams 1–4): the production `throttle` daemon never constructs a
//! `Runner`, and `throttle-rc calibration run` composes `DaemonAdmission`,
//! which refuses `Unsupported(live_admission_pending_thr05)`.

use std::collections::VecDeque;

use super::admission::{
    AdmissionRefusal, AdmissionTicket, AttemptId, AttemptTerminal, CancelCommit,
    ExperimentAdmission, PreDispatch, WriterGeneration,
};
use super::budget::{ExposureSum, MeasuredCrossing, ObservedUsage, Overshoot};
use super::lifecycle::{Event, Experiment, SegmentId, State, TransitionRefused};
use super::plan::{ExperimentPlan, ObservedIdentity};
use super::probes::{
    DispatchOutcome, DispatchTerminal, MeterReading, NativeCancel, Offered, ProbeDispatcher,
    ProbeProfile,
};
use super::{CalibrationError, ContaminationFinding, EvidenceVerdict, StopReason};

/// What the evidence feed concluded after one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceReport {
    /// The qualification verdict.
    pub verdict: EvidenceVerdict,
    /// The current relative interval width, parts per million; `None`
    /// while no bound is identified.
    pub interval_width_ppm: Option<u32>,
    /// The pinned window's movement since the experiment's baseline
    /// reading, per mille of the window, as the feed qualified it from the
    /// meter readings (the feed owns the unit and quantizer semantics, E4's
    /// rules); `None` when it qualified none — never zero. A plan's quota
    /// threshold is held against it after evidence (a MEASURED threshold).
    pub quota_movement_permille: Option<u32>,
}

impl EvidenceReport {
    /// Qualified, no bound yet, and the window has not moved since the
    /// baseline — a fixture convenience: a scripted feed's default answer.
    pub const OK_UNBOUNDED: Self = Self {
        verdict: EvidenceVerdict::Ok,
        interval_width_ppm: None,
        quota_movement_permille: Some(0),
    };
}

/// The evidence seam. INERT: E5 feeds it from fixtures only. Real-daemon
/// driver: E4's `Calibrate` unit on an activated deployment (G3 /
/// BEY-5840), where every real segment is `unsupported` / `unknown_lag`
/// today.
pub trait EvidenceFeed {
    /// Evaluate the evidence an attempt produced.
    fn evaluate(&mut self, outcome: &DispatchOutcome) -> EvidenceReport;
}

/// A fixture feed answering scripted reports in order, then
/// [`EvidenceReport::OK_UNBOUNDED`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptedEvidence {
    reports: VecDeque<EvidenceReport>,
}

impl ScriptedEvidence {
    /// A feed with these reports.
    pub fn new(reports: Vec<EvidenceReport>) -> Self {
        Self {
            reports: reports.into(),
        }
    }
}

impl EvidenceFeed for ScriptedEvidence {
    fn evaluate(&mut self, _outcome: &DispatchOutcome) -> EvidenceReport {
        self.reports
            .pop_front()
            .unwrap_or(EvidenceReport::OK_UNBOUNDED)
    }
}

/// How an attempt ended, as the runner recorded it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptResolution {
    /// Evidence reporting every native usage class arrived and was
    /// reconciled.
    Settled,
    /// The provider refused it (authentication or rate). With NO usage
    /// reported it served nothing: its reservation is released with no
    /// usage counted and its request stays spent
    /// ([`AttemptTerminal::ProviderRefused`]). With every usage class
    /// reported, that usage settles. A refusal reporting only some classes
    /// is [`Self::UsageUnknown`] instead: its accounting is unresolved.
    ProviderRefused,
    /// Native cancellation requested at the deadline; terminal state and
    /// accounting unresolved, exposure kept.
    Unresolved,
    /// Evidence arrived without every native usage class: accounting
    /// unresolved, the reserved exposure kept and the entitlement held —
    /// never counted as zero.
    UsageUnknown,
    /// The dispatcher refused before sending: nothing went upstream. The
    /// reservation is released with no usage; the request stays spent.
    NotDispatched,
}

/// Why a run FAILED rather than stopped: an internal failure, which is not
/// one of PRD §7's stop conditions ([`StopReason`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunFailure {
    /// The dispatcher refused to send an admitted attempt.
    NotDispatched(TransitionRefused),
    /// The admission boundary refused the next attempt with a refusal that
    /// can never clear for this ticket ([`AdmissionRefusal::is_transient`]
    /// false): the plan as admitted cannot run. Its word is the refusal's.
    AdmissionRefused(AdmissionRefusal),
}

impl RunFailure {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::NotDispatched(_) => "not_dispatched",
            Self::AdmissionRefused(refusal) => refusal.as_str(),
        }
    }
}

/// One attempt's retained evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptRecord {
    /// The attempt.
    pub attempt: AttemptId,
    /// `experiment_id` membership.
    pub experiment_id: String,
    /// `segment_id` membership.
    pub segment: SegmentId,
    /// The probe profile.
    pub profile: ProbeProfile,
    /// Requested model.
    pub requested_model: String,
    /// Sent model.
    pub sent_model: String,
    /// Provider-reported served model.
    pub served_model: Option<String>,
    /// The account.
    pub account: String,
    /// Native usage (`None` = unknown, never zero).
    pub native_usage: Option<ObservedUsage>,
    /// Meter readings.
    pub meter: Vec<MeterReading>,
    /// The evidence verdict, when the attempt produced evaluable evidence.
    pub verdict: Option<EvidenceVerdict>,
    /// How it ended.
    pub resolution: AttemptResolution,
}

/// What one `step` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StepOutcome {
    /// `start` has not admitted the experiment.
    NotStarted,
    /// An attempt was dispatched (and may have settled).
    Dispatched(AttemptId),
    /// The in-flight attempt is still running.
    Waiting(AttemptId),
    /// The boundary refused without a stop.
    Refused(AdmissionRefusal),
    /// The experiment stopped dispatching.
    Stopped(StopReason),
    /// The run failed (nothing was sent for the admitted attempt).
    Failed(RunFailure),
    /// The experiment is terminal.
    Finished(State),
}

/// The run's report. No figure here is live before the operator's
/// analytics activation gate (BEY-5840).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunReport {
    /// Lifecycle state.
    pub state: State,
    /// The first stop reason.
    pub stop: Option<StopReason>,
    /// Why the run failed, when it did (`state` is then `failed`).
    pub failure: Option<RunFailure>,
    /// The segment the run ended on.
    pub segment: SegmentId,
    /// Whether the next run must open a new segment (a regime change).
    pub new_segment_required: bool,
    /// Attempts dispatched.
    pub dispatched: u32,
    /// Unresolved attempts (kept until reconciled).
    pub unresolved: Vec<AttemptId>,
    /// Attempts whose evidence landed without every native usage class:
    /// kept unresolved with their reserved exposure, never counted as zero.
    pub unknown_usage: Vec<AttemptId>,
    /// Exposure kept until reconciliation.
    pub residual_exposure: ExposureSum,
    /// The overshoot a measured stop may still incur.
    pub overshoot: Option<Overshoot>,
    /// Whether a bound may be published: only `complete` on the precision
    /// target, with the served-model evidence the plan requires on EVERY
    /// attempt of the segment.
    pub publishable: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ending {
    Complete,
    Inconclusive,
    Aborted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InFlight {
    attempt: AttemptId,
    profile: ProbeProfile,
}

/// The runner for one experiment on one physical entitlement.
pub struct Runner<A: ExperimentAdmission, D: ProbeDispatcher, E: EvidenceFeed = ScriptedEvidence> {
    plan: ExperimentPlan,
    admission: A,
    dispatcher: D,
    evidence: E,
    experiment: Experiment,
    schedule: Vec<ProbeProfile>,
    next_profile: usize,
    ticket: Option<AdmissionTicket>,
    in_flight: Option<InFlight>,
    unresolved: Vec<(AttemptId, ProbeProfile)>,
    records: Vec<AttemptRecord>,
    stop: Option<(StopReason, Ending)>,
    failure: Option<RunFailure>,
    new_segment_required: bool,
    dispatched: u32,
    last_width_ppm: Option<u32>,
}

impl<A: ExperimentAdmission, D: ProbeDispatcher, E: EvidenceFeed> Runner<A, D, E> {
    /// A runner in `draft`. `schedule` is cycled; an empty schedule means
    /// fresh-input probes only.
    pub fn new(
        plan: ExperimentPlan,
        admission: A,
        dispatcher: D,
        evidence: E,
        schedule: Vec<ProbeProfile>,
    ) -> Self {
        let experiment = Experiment::new(plan.plan_digest());
        let schedule = if schedule.is_empty() {
            vec![ProbeProfile::FreshInput]
        } else {
            schedule
        };
        Self {
            plan,
            admission,
            dispatcher,
            evidence,
            experiment,
            schedule,
            next_profile: 0,
            ticket: None,
            in_flight: None,
            unresolved: Vec::new(),
            records: Vec::new(),
            stop: None,
            failure: None,
            new_segment_required: false,
            dispatched: 0,
            last_width_ppm: None,
        }
    }

    /// Validate, admit and drain: `draft → validated → scheduled →
    /// draining → running`. A refused plan stays in `draft`; a refused
    /// admission (the real daemon's `Unsupported`) stays `validated`.
    /// Draining existing controlled requests and recording the baseline are
    /// the real admission's job (THR-05); the fixture has nothing to drain.
    pub fn start(
        &mut self,
        generation: WriterGeneration,
        now_ms: i64,
    ) -> Result<(), CalibrationError> {
        self.plan
            .validate(now_ms)
            .map_err(CalibrationError::PlanRefused)?;
        self.apply(Event::Validate, now_ms)?;
        let ticket =
            self.admission
                .admit(&self.plan, self.experiment.segment(), generation, now_ms)?;
        self.ticket = Some(ticket);
        for event in [Event::Schedule, Event::BeginDrain, Event::Drained] {
            self.apply(event, now_ms)?;
        }
        Ok(())
    }

    fn apply(&mut self, event: Event, now_ms: i64) -> Result<State, CalibrationError> {
        self.experiment
            .apply(event, now_ms)
            .map_err(CalibrationError::TransitionRefused)
    }

    /// One step: poll the in-flight attempt, enforce the deadline during
    /// dispatch, finish a stopped experiment, or pass the boundary and
    /// dispatch exactly one attempt.
    pub fn step(&mut self, now_ms: i64) -> StepOutcome {
        let Some(ticket) = self.ticket.clone() else {
            return StepOutcome::NotStarted;
        };
        if self.experiment.state().is_terminal() {
            return StepOutcome::Finished(self.experiment.state());
        }
        if let Some(in_flight) = self.in_flight {
            match self.dispatcher.poll(in_flight.attempt, now_ms) {
                Some(outcome) => {
                    self.in_flight = None;
                    self.absorb(&ticket, in_flight.profile, outcome, now_ms);
                }
                None if now_ms >= ticket.deadline_ms() => {
                    // Deadline during dispatch: stop new dispatch, request
                    // native cancellation, keep the attempt unresolved with
                    // its residual exposure. No claim that the provider
                    // stopped.
                    let _requested: NativeCancel =
                        self.dispatcher.request_native_cancel(in_flight.attempt);
                    self.in_flight = None;
                    let _ = self.admission.reconcile(
                        &ticket,
                        in_flight.attempt,
                        AttemptTerminal::Unresolved,
                    );
                    self.unresolved.push((in_flight.attempt, in_flight.profile));
                    self.halt(StopReason::TimeBudget, Ending::Inconclusive, now_ms);
                }
                None => return StepOutcome::Waiting(in_flight.attempt),
            }
        }
        if let Some(failure) = self.failure {
            self.finish(&ticket, now_ms);
            return StepOutcome::Failed(failure);
        }
        if let Some((reason, _)) = self.stop {
            self.finish(&ticket, now_ms);
            return StepOutcome::Stopped(reason);
        }
        if self.in_flight.is_some() || !self.unresolved.is_empty() {
            return StepOutcome::Refused(AdmissionRefusal::PriorAttemptUnresolved);
        }
        let profile = self.schedule[self.next_profile % self.schedule.len()];
        match self
            .admission
            .check_before_dispatch(&ticket, profile, now_ms)
        {
            PreDispatch::Admit(attempt) => {
                self.next_profile = self.next_profile.wrapping_add(1);
                let id = attempt.attempt();
                let outcome = self.dispatcher.dispatch(*attempt);
                match outcome.terminal {
                    // Nothing went upstream: never counted as dispatched,
                    // never reported as `Dispatched`.
                    DispatchTerminal::NotDispatched(refused) => {
                        self.absorb(&ticket, profile, outcome, now_ms);
                        self.finish(&ticket, now_ms);
                        return StepOutcome::Failed(RunFailure::NotDispatched(refused));
                    }
                    DispatchTerminal::Pending => {
                        self.dispatched = self.dispatched.saturating_add(1);
                        self.in_flight = Some(InFlight {
                            attempt: id,
                            profile,
                        });
                    }
                    DispatchTerminal::Completed | DispatchTerminal::ProviderRefused(_) => {
                        self.dispatched = self.dispatched.saturating_add(1);
                        self.absorb(&ticket, profile, outcome, now_ms);
                    }
                }
                if self.stop.is_some() || self.failure.is_some() {
                    self.finish(&ticket, now_ms);
                }
                StepOutcome::Dispatched(id)
            }
            PreDispatch::Stop(reason) => {
                let ending = match reason {
                    StopReason::RequestBudget
                    | StopReason::TimeBudget
                    | StopReason::TokenBudget
                    | StopReason::OutputBudget
                    | StopReason::QuotaThreshold => Ending::Inconclusive,
                    _ => Ending::Aborted,
                };
                self.halt(reason, ending, now_ms);
                self.finish(&ticket, now_ms);
                StepOutcome::Stopped(reason)
            }
            PreDispatch::Refused(refusal) if refusal.is_transient() => {
                StepOutcome::Refused(refusal)
            }
            // A refusal that can never clear for this ticket (an unbounded
            // output, an exposure past the hard total-token bound): asking
            // again would answer the same forever, so the run FAILS and the
            // entitlement is released (nothing is in flight or unresolved
            // here).
            PreDispatch::Refused(refusal) => {
                let failure = RunFailure::AdmissionRefused(refusal);
                self.fail(failure, now_ms);
                self.finish(&ticket, now_ms);
                StepOutcome::Failed(failure)
            }
        }
    }

    /// Operator cancellation: commits at the admission boundary (no later
    /// attempt is admitted) and stops new dispatch. The in-flight attempt
    /// stays in flight; its evidence is recorded when it lands.
    pub fn cancel(&mut self, now_ms: i64) -> CancelCommit {
        let Some(ticket) = self.ticket.clone() else {
            return CancelCommit::default();
        };
        let commit = self.admission.commit_cancel(&ticket, now_ms);
        self.halt(StopReason::OperatorCancel, Ending::Aborted, now_ms);
        if self.in_flight.is_none() {
            self.finish(&ticket, now_ms);
        }
        commit
    }

    fn halt(&mut self, reason: StopReason, ending: Ending, now_ms: i64) {
        if self.stop.is_none() {
            self.stop = Some((reason, ending));
        }
        if self.experiment.state() == State::Running {
            let _ = self.apply(Event::BeginSettle, now_ms);
        }
    }

    /// Stop new dispatch on an internal failure; [`Self::finish`] then moves
    /// the experiment to `failed`.
    fn fail(&mut self, failure: RunFailure, now_ms: i64) {
        if self.failure.is_none() {
            self.failure = Some(failure);
        }
        if self.experiment.state() == State::Running {
            let _ = self.apply(Event::BeginSettle, now_ms);
        }
    }

    /// Move a stopped (or failed) experiment to its terminal state once
    /// nothing is in flight; release the entitlement when nothing is
    /// unresolved.
    fn finish(&mut self, ticket: &AdmissionTicket, now_ms: i64) {
        let event = if self.failure.is_some() {
            Event::Fail
        } else {
            match self.stop {
                Some((_, Ending::Complete)) => Event::Conclude,
                Some((_, Ending::Inconclusive)) => Event::Inconclude,
                Some((_, Ending::Aborted)) => Event::Abort,
                None => return,
            }
        };
        if self.in_flight.is_some() || self.experiment.state().is_terminal() {
            return;
        }
        if self.experiment.state() == State::Running && !matches!(event, Event::Abort | Event::Fail)
        {
            let _ = self.apply(Event::BeginSettle, now_ms);
        }
        let _ = self.apply(event, now_ms);
        if self.unresolved.is_empty() {
            let _ = self.admission.release(ticket);
        }
    }

    /// Record an outcome, reconcile it, and apply the stop rules in order:
    /// a dispatch that never went out (fail), substitution, identity,
    /// provider refusal, missing usage, evidence verdict, precision,
    /// measured thresholds.
    fn absorb(
        &mut self,
        ticket: &AdmissionTicket,
        profile: ProbeProfile,
        outcome: DispatchOutcome,
        now_ms: i64,
    ) {
        if let DispatchTerminal::NotDispatched(refused) = outcome.terminal {
            // Nothing went upstream: release the reservation with no usage
            // (the request stays spent), keep the record, and FAIL — never a
            // settled zero-usage attempt, never `missing_evidence`.
            let _ =
                self.admission
                    .reconcile(ticket, outcome.attempt, AttemptTerminal::NotDispatched);
            self.records.push(record_of(
                profile,
                outcome,
                AttemptResolution::NotDispatched,
            ));
            self.fail(RunFailure::NotDispatched(refused), now_ms);
            return;
        }
        let (resolution, still_unresolved) = self.reconcile_evidence(ticket, &outcome);
        if still_unresolved {
            // Unknown usage: the reservation, its exposure and the single
            // flight are kept until real evidence reports every class (the
            // ledger keeps it unresolved and lists it as unknown usage).
            self.unresolved.push((outcome.attempt, profile));
        }
        let decision = self.decide(&outcome);
        let mut record = record_of(profile, outcome, resolution);
        if let Decision::Evaluated(report) = decision {
            record.verdict = Some(report.verdict);
        }
        self.records.push(record);
        match decision {
            Decision::Halt(reason, ending) => self.halt(reason, ending, now_ms),
            Decision::RegimeChange => {
                self.new_segment_required = true;
                self.halt(StopReason::RegimeChange, Ending::Aborted, now_ms);
            }
            Decision::Evaluated(report) => self.apply_verdict(ticket, report, now_ms),
        }
    }

    fn decide(&mut self, outcome: &DispatchOutcome) -> Decision {
        // Q16: any offered substitution is refused; nothing further is
        // dispatched.
        if let Some(offered) = &outcome.offered {
            return match offered {
                Offered::PaidOverflow
                | Offered::FallbackModel { .. }
                | Offered::AccountRotation { .. } => {
                    Decision::Halt(StopReason::SubstitutionRefused, Ending::Aborted)
                }
            };
        }
        // A hidden substitution: the request did not go out as pinned.
        if outcome.account != self.plan.alias_account_id || outcome.sent_model != self.plan.model {
            return Decision::Halt(StopReason::SubstitutionRefused, Ending::Aborted);
        }
        // A changed served model invalidates the segment (PRD §7).
        if self.plan.invalidates_segment(&ObservedIdentity {
            account: &outcome.account,
            sent_model: &outcome.sent_model,
            served_model: outcome.served_model.as_deref(),
        }) {
            return Decision::RegimeChange;
        }
        if let DispatchTerminal::ProviderRefused(_) = outcome.terminal {
            return Decision::Halt(StopReason::AuthOrRateRefusal, Ending::Aborted);
        }
        if outcome
            .native_usage
            .and_then(|usage| usage.known())
            .is_none()
        {
            return Decision::Halt(StopReason::MissingEvidence, Ending::Inconclusive);
        }
        Decision::Evaluated(self.evidence.evaluate(outcome))
    }

    fn apply_verdict(&mut self, ticket: &AdmissionTicket, report: EvidenceReport, now_ms: i64) {
        match report.verdict {
            // Q12: repeated unchanged readings never prove settlement.
            EvidenceVerdict::UnknownLag => {
                self.halt(StopReason::MissingEvidence, Ending::Inconclusive, now_ms);
                return;
            }
            // Q13: contamination excludes publication; abort.
            EvidenceVerdict::Contaminated(ContaminationFinding::UnexplainedMovement) => {
                self.halt(StopReason::UnexplainedMovement, Ending::Aborted, now_ms);
                return;
            }
            EvidenceVerdict::Contaminated(_) => {
                self.halt(StopReason::MissingEvidence, Ending::Aborted, now_ms);
                return;
            }
            // Q14: never averaged across regimes; a new segment is needed.
            EvidenceVerdict::RegimeChange(_) => {
                self.new_segment_required = true;
                self.halt(StopReason::RegimeChange, Ending::Aborted, now_ms);
                return;
            }
            EvidenceVerdict::Ok => {}
        }
        if let Some(width) = report.interval_width_ppm {
            self.last_width_ppm = Some(width);
            if width <= self.plan.precision_target_ppm {
                self.halt(StopReason::PrecisionReached, Ending::Complete, now_ms);
                return;
            }
        }
        // The plan's quota threshold (a MEASURED threshold, PRD §7):
        // evaluated after evidence against the movement the feed qualified;
        // it may have overshot by the one attempt that was in flight and
        // bounds no hidden provider charge. A plan that pins one needs the
        // movement: an unqualified movement is missing evidence, never a
        // zero. As with the token thresholds, a zero movement crosses
        // nothing.
        if let Some(threshold) = self.plan.quota_threshold_permille {
            match report.quota_movement_permille {
                None => {
                    self.halt(StopReason::MissingEvidence, Ending::Inconclusive, now_ms);
                    return;
                }
                Some(moved) if moved > 0 && moved >= threshold => {
                    self.halt(StopReason::QuotaThreshold, Ending::Inconclusive, now_ms);
                    return;
                }
                Some(_) => {}
            }
        }
        // Measured token and output thresholds: evaluated after evidence;
        // may have overshot by the one attempt that was in flight.
        let crossing = self
            .admission
            .ledger(ticket)
            .and_then(|ledger| ledger.measured_stop());
        match crossing {
            Some(MeasuredCrossing::Tokens(_)) => {
                self.halt(StopReason::TokenBudget, Ending::Inconclusive, now_ms)
            }
            Some(MeasuredCrossing::Output) => {
                self.halt(StopReason::OutputBudget, Ending::Inconclusive, now_ms)
            }
            // Another request may still narrow the interval; the
            // boundary's budgets decide whether one is admitted.
            None => {}
        }
    }

    /// Reconcile an unresolved attempt whose evidence arrived after the
    /// run stopped. The experiment stays terminal; the exposure is released
    /// only by real evidence reporting every native usage class, or by a
    /// provider refusal that reported no usage at all (nothing served).
    pub fn poll_unresolved(&mut self, now_ms: i64) -> Vec<AttemptId> {
        let Some(ticket) = self.ticket.clone() else {
            return Vec::new();
        };
        let mut settled = Vec::new();
        let pending = std::mem::take(&mut self.unresolved);
        for (attempt, profile) in pending {
            match self.dispatcher.poll(attempt, now_ms) {
                Some(outcome) => {
                    let (resolution, still_unresolved) = self.reconcile_evidence(&ticket, &outcome);
                    self.records.push(record_of(profile, outcome, resolution));
                    if still_unresolved {
                        // Late evidence without every usage class releases
                        // nothing.
                        self.unresolved.push((attempt, profile));
                    } else {
                        settled.push(attempt);
                    }
                }
                None => self.unresolved.push((attempt, profile)),
            }
        }
        if self.unresolved.is_empty() && self.experiment.state().is_terminal() {
            let _ = self.admission.release(&ticket);
        }
        settled
    }

    /// Reconcile one outcome's evidence at the admission and answer the
    /// record's resolution and whether its accounting stays unresolved. A
    /// provider refusal that reported no usage at all served nothing and is
    /// released ([`AttemptTerminal::ProviderRefused`]); any other evidence
    /// is handed over as reported ([`AttemptTerminal::Settled`]), which
    /// settles only usage reporting every class and otherwise keeps the
    /// reservation.
    fn reconcile_evidence(
        &self,
        ticket: &AdmissionTicket,
        outcome: &DispatchOutcome,
    ) -> (AttemptResolution, bool) {
        if let DispatchTerminal::ProviderRefused(refusal) = outcome.terminal {
            if reports_no_usage(outcome.native_usage) {
                let _ = self.admission.reconcile(
                    ticket,
                    outcome.attempt,
                    AttemptTerminal::ProviderRefused(refusal),
                );
                return (AttemptResolution::ProviderRefused, false);
            }
        }
        let usage = evidence_usage(outcome.native_usage);
        let usage_known = usage.known().is_some();
        let _ = self
            .admission
            .reconcile(ticket, outcome.attempt, AttemptTerminal::Settled(usage));
        (resolution_of(outcome.terminal, usage_known), !usage_known)
    }

    /// The retained evidence, in dispatch-resolution order. An unresolved
    /// attempt appears here once its evidence lands.
    pub fn records(&self) -> &[AttemptRecord] {
        &self.records
    }

    /// The lifecycle (state, segment, audit).
    pub fn experiment(&self) -> &Experiment {
        &self.experiment
    }

    /// The admission (for fixture introspection).
    pub fn admission(&self) -> &A {
        &self.admission
    }

    /// The dispatcher (for fixture introspection).
    pub fn dispatcher(&self) -> &D {
        &self.dispatcher
    }

    /// The ticket, once admitted.
    pub fn ticket(&self) -> Option<&AdmissionTicket> {
        self.ticket.as_ref()
    }

    /// The run's report.
    pub fn report(&self) -> RunReport {
        let ledger = self
            .ticket
            .as_ref()
            .and_then(|ticket| self.admission.ledger(ticket));
        let state = self.experiment.state();
        let stop = self.stop.map(|(reason, _)| reason);
        // EVERY attempt of the segment must carry the served-model evidence
        // the plan requires — a reported last attempt never vouches for an
        // unreported earlier one (PRD §7).
        let segment = self.experiment.segment();
        let mut fitted = self
            .records
            .iter()
            .filter(|record| record.segment == segment)
            .peekable();
        let served_evidence = fitted.peek().is_some()
            && fitted.all(|record| {
                self.plan
                    .publication_allowed(record.served_model.as_deref())
                    .is_ok()
            });
        RunReport {
            state,
            stop,
            failure: self.failure,
            segment,
            new_segment_required: self.new_segment_required,
            dispatched: self.dispatched,
            unresolved: self
                .unresolved
                .iter()
                .map(|(attempt, _)| *attempt)
                .collect(),
            unknown_usage: ledger
                .as_ref()
                .map(|ledger| ledger.unknown_usage())
                .unwrap_or_default(),
            residual_exposure: ledger
                .as_ref()
                .map(|ledger| ledger.residual_exposure())
                .unwrap_or_default(),
            overshoot: ledger.as_ref().map(|ledger| ledger.overshoot()),
            publishable: state == State::Complete
                && stop == Some(StopReason::PrecisionReached)
                && self.failure.is_none()
                && served_evidence,
        }
    }
}

/// What the evidence said an attempt consumed: the provider's native usage,
/// or — when it reported none — every class UNKNOWN
/// ([`ObservedUsage::UNREPORTED`]), never zero. The admission's ledger
/// settles only usage reporting every class and keeps anything else
/// unresolved with its reservation.
fn evidence_usage(usage: Option<ObservedUsage>) -> ObservedUsage {
    usage.unwrap_or(ObservedUsage::UNREPORTED)
}

/// Whether the evidence reported no usage class at all (absent, or every
/// class unknown).
fn reports_no_usage(usage: Option<ObservedUsage>) -> bool {
    matches!(usage, None | Some(ObservedUsage::UNREPORTED))
}

/// The resolution of evidence handed over as reported: whether every usage
/// class was reported decides between settled (`provider_refused` for a
/// refusal that reported its usage) and `usage_unknown`. A refusal with no
/// usage at all never reaches here ([`Runner::reconcile_evidence`]).
fn resolution_of(terminal: DispatchTerminal, usage_known: bool) -> AttemptResolution {
    match (terminal, usage_known) {
        (DispatchTerminal::ProviderRefused(_), true) => AttemptResolution::ProviderRefused,
        (_, true) => AttemptResolution::Settled,
        (_, false) => AttemptResolution::UsageUnknown,
    }
}

/// One outcome's retained evidence, before any verdict.
fn record_of(
    profile: ProbeProfile,
    outcome: DispatchOutcome,
    resolution: AttemptResolution,
) -> AttemptRecord {
    AttemptRecord {
        attempt: outcome.attempt,
        experiment_id: outcome.experiment_id,
        segment: outcome.segment,
        profile,
        requested_model: outcome.requested_model,
        sent_model: outcome.sent_model,
        served_model: outcome.served_model,
        account: outcome.account,
        native_usage: outcome.native_usage,
        meter: outcome.meter,
        verdict: None,
        resolution,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Halt(StopReason, Ending),
    RegimeChange,
    Evaluated(EvidenceReport),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calibration::admission::{DaemonAdmission, FixtureAdmission};
    use crate::calibration::plan::fixture_plan;
    use crate::calibration::probes::FixtureDispatcher;
    use crate::calibration::LIVE_ADMISSION_PENDING_THR05;

    #[test]
    fn the_real_daemon_composition_never_dispatches() {
        let now = 1_000_000;
        let plan = fixture_plan(now);
        let model = plan.model.clone();
        let mut runner = Runner::new(
            plan,
            DaemonAdmission,
            FixtureDispatcher::new(&model, Vec::new()),
            ScriptedEvidence::default(),
            Vec::new(),
        );
        assert_eq!(
            runner.start(WriterGeneration(0), now),
            Err(CalibrationError::Unsupported {
                reason: LIVE_ADMISSION_PENDING_THR05
            })
        );
        assert_eq!(runner.step(now), StepOutcome::NotStarted);
        assert_eq!(runner.experiment().state(), State::Validated);
        assert!(runner.dispatcher().dispatched().is_empty());
    }

    #[test]
    fn precision_reached_completes_and_only_then_is_publishable() {
        let now = 1_000_000;
        let plan = fixture_plan(now);
        let model = plan.model.clone();
        let mut runner = Runner::new(
            plan,
            FixtureAdmission::new(WriterGeneration(1), 1_000),
            FixtureDispatcher::new(&model, Vec::new()),
            ScriptedEvidence::new(vec![
                EvidenceReport {
                    interval_width_ppm: Some(400_000),
                    ..EvidenceReport::OK_UNBOUNDED
                },
                EvidenceReport {
                    interval_width_ppm: Some(40_000),
                    ..EvidenceReport::OK_UNBOUNDED
                },
            ]),
            vec![
                ProbeProfile::CacheRead { warmup: true },
                ProbeProfile::CacheRead { warmup: false },
            ],
        );
        runner.start(WriterGeneration(1), now).expect("started");
        assert!(matches!(runner.step(now + 1), StepOutcome::Dispatched(_)));
        assert!(!runner.report().publishable);
        assert!(matches!(runner.step(now + 2), StepOutcome::Dispatched(_)));
        let report = runner.report();
        assert_eq!(report.state, State::Complete);
        assert_eq!(report.stop, Some(StopReason::PrecisionReached));
        assert!(report.publishable);
        assert_eq!(report.dispatched, 2);
        assert_eq!(runner.step(now + 3), StepOutcome::Finished(State::Complete));
        let ledger = runner
            .admission()
            .ledger(runner.ticket().expect("ticket"))
            .expect("ledger");
        assert_eq!(ledger.warmup_requests(), 1, "warmup counts");
        assert_eq!(ledger.requests_spent(), 2);
    }
}
