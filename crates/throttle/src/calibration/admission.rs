//! The experiment admission boundary (PRD §7 "Admission first verifies
//! identity/generation …"; Q15/Q27).
//!
//! [`ExperimentAdmission::check_before_dispatch`] is ONE atomic boundary:
//! cancellation, writer generation, deadline, protected headroom,
//! single-flight and the budget reservation are decided under one lock, and
//! the attempt id is minted only there. Once a cancel or a fence commits at
//! that boundary, no later attempt is admitted; an attempt admitted before
//! it stays in flight and must be reconciled.
//!
//! Two implementations:
//!
//! * [`FixtureAdmission`] — in memory, with scripted generation loss,
//!   cancel races and headroom loss. It is the ONLY admission that ever
//!   admits in E5, and its writer generation is a fixture value (the real
//!   generation, lease loss and fencing are THR-05's).
//! * [`DaemonAdmission`] — what the real daemon composes. Every `admit` is
//!   `Unsupported(live_admission_pending_thr05)`.

use std::collections::{BTreeMap, BTreeSet};

use parking_lot::Mutex;

use super::budget::{BudgetLedger, BudgetRefusal, ExposureSum, ObservedUsage, Reservation};
use super::lifecycle::SegmentId;
use super::plan::ExperimentPlan;
use super::probes::{ProbeProfile, ProviderRefusal};
use super::{CalibrationError, StopReason, LIVE_ADMISSION_PENDING_THR05};

/// A single-use upstream attempt id. Minted only by an admission boundary.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AttemptId(pub u64);

/// The physical-account writer generation calibration must extend (never
/// race with a second lock). In E5 only a fixture value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct WriterGeneration(pub u64);

/// An admitted experiment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdmissionTicket {
    experiment_id: String,
    entitlement_id: String,
    plan_digest: String,
    segment: SegmentId,
    generation: WriterGeneration,
    admitted_at_ms: i64,
    deadline_ms: i64,
}

impl AdmissionTicket {
    fn for_plan(
        plan: &ExperimentPlan,
        segment: SegmentId,
        generation: WriterGeneration,
        now_ms: i64,
    ) -> Self {
        let elapsed = i64::try_from(plan.budgets.elapsed_ms).unwrap_or(i64::MAX);
        Self {
            experiment_id: plan.experiment_id.clone(),
            entitlement_id: plan.physical_entitlement_id.clone(),
            plan_digest: plan.plan_digest(),
            segment,
            generation,
            admitted_at_ms: now_ms,
            deadline_ms: plan.expires_at_ms.min(now_ms.saturating_add(elapsed)),
        }
    }

    /// The experiment.
    pub fn experiment_id(&self) -> &str {
        &self.experiment_id
    }

    /// The physical entitlement.
    pub fn entitlement_id(&self) -> &str {
        &self.entitlement_id
    }

    /// The plan digest admitted.
    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    /// The segment admitted.
    pub fn segment(&self) -> SegmentId {
        self.segment
    }

    /// The writer generation admitted under.
    pub fn generation(&self) -> WriterGeneration {
        self.generation
    }

    /// When admitted (epoch milliseconds).
    pub fn admitted_at_ms(&self) -> i64 {
        self.admitted_at_ms
    }

    /// No dispatch at or after this instant: `min(expiry, admitted +
    /// elapsed budget)`.
    pub fn deadline_ms(&self) -> i64 {
        self.deadline_ms
    }
}

/// One admitted upstream attempt: exact experiment membership, the
/// original identity, and its reservation. Not `Clone`: it is consumed by
/// one dispatch, so a harness retry cannot reuse it.
#[derive(Debug, PartialEq, Eq)]
pub struct AdmittedAttempt {
    attempt: AttemptId,
    experiment_id: String,
    segment: SegmentId,
    plan_digest: String,
    entitlement_id: String,
    account: String,
    provider: String,
    model: String,
    serving_mode: String,
    generation: WriterGeneration,
    profile: ProbeProfile,
    reservation: Reservation,
    admitted_at_ms: i64,
}

impl AdmittedAttempt {
    /// The single-use id.
    pub fn attempt(&self) -> AttemptId {
        self.attempt
    }

    /// `experiment_id` membership.
    pub fn experiment_id(&self) -> &str {
        &self.experiment_id
    }

    /// `segment_id` membership.
    pub fn segment(&self) -> SegmentId {
        self.segment
    }

    /// The plan digest.
    pub fn plan_digest(&self) -> &str {
        &self.plan_digest
    }

    /// The physical entitlement.
    pub fn entitlement_id(&self) -> &str {
        &self.entitlement_id
    }

    /// The pinned alias account.
    pub fn account(&self) -> &str {
        &self.account
    }

    /// The pinned provider.
    pub fn provider(&self) -> &str {
        &self.provider
    }

    /// The pinned (requested) model.
    pub fn model(&self) -> &str {
        &self.model
    }

    /// The pinned serving mode.
    pub fn serving_mode(&self) -> &str {
        &self.serving_mode
    }

    /// The writer generation admitted under.
    pub fn generation(&self) -> WriterGeneration {
        self.generation
    }

    /// The probe profile.
    pub fn profile(&self) -> ProbeProfile {
        self.profile
    }

    /// The reservation (one request + conservative observable exposure).
    pub fn reservation(&self) -> Reservation {
        self.reservation
    }

    /// When admitted.
    pub fn admitted_at_ms(&self) -> i64 {
        self.admitted_at_ms
    }

    /// A byte-identical second value of the same attempt — the shape a
    /// harness retry would need. Test-only: no production path can build
    /// one, and [`super::probes::FixtureDispatcher`] refuses it anyway.
    #[cfg(test)]
    pub(crate) fn duplicate_for_test(&self) -> Self {
        Self {
            experiment_id: self.experiment_id.clone(),
            plan_digest: self.plan_digest.clone(),
            entitlement_id: self.entitlement_id.clone(),
            account: self.account.clone(),
            provider: self.provider.clone(),
            model: self.model.clone(),
            serving_mode: self.serving_mode.clone(),
            ..*self
        }
    }
}

/// Why the boundary refused without stopping the experiment.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum AdmissionRefusal {
    /// The ticket is not one this admission issued (or it was released).
    UnknownTicket,
    /// `admit` was called under a writer generation that is not current.
    GenerationStale,
    /// Another experiment holds the physical entitlement.
    EntitlementBusy,
    /// An earlier attempt is in flight or unresolved (single-flight).
    PriorAttemptUnresolved,
    /// The adapter supports no output-limit parameter: nothing bounds the
    /// next attempt's observable exposure.
    UnboundedOutput,
    /// The next attempt's observable exposure would pass the plan's hard
    /// total-token bound.
    TotalTokenBound,
    /// The real daemon: live admission waits for THR-05.
    LiveAdmissionPendingThr05,
}

impl AdmissionRefusal {
    /// The stored word.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::UnknownTicket => "unknown_ticket",
            Self::GenerationStale => "generation_stale",
            Self::EntitlementBusy => "entitlement_busy",
            Self::PriorAttemptUnresolved => "prior_attempt_unresolved",
            Self::UnboundedOutput => "unbounded_output",
            Self::TotalTokenBound => "total_token_bound",
            Self::LiveAdmissionPendingThr05 => LIVE_ADMISSION_PENDING_THR05,
        }
    }

    /// Whether the refusal can clear by itself for the same ticket. Only
    /// `prior_attempt_unresolved` does — the earlier attempt's
    /// reconciliation frees the single flight. Every other refusal answers
    /// the same for every later check (the plan's exposure, the ticket and
    /// the composition do not change), so the runner FAILS the run on it
    /// and releases the entitlement rather than asking again forever (E5
    /// review round 3).
    pub fn is_transient(self) -> bool {
        matches!(self, Self::PriorAttemptUnresolved)
    }
}

/// The boundary's decision for the next attempt.
#[derive(Debug, PartialEq, Eq)]
pub enum PreDispatch {
    /// Admitted: dispatch exactly this attempt, once.
    Admit(Box<AdmittedAttempt>),
    /// The experiment must stop dispatching.
    Stop(StopReason),
    /// Refused without a stop (single-flight, an unbounded output, an
    /// exposure past the hard total-token bound, the real daemon). Only a
    /// transient refusal ([`AdmissionRefusal::is_transient`]) is asked again;
    /// the runner fails the run on any other.
    Refused(AdmissionRefusal),
}

/// The result of committing a cancel at the boundary.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CancelCommit {
    /// Whether a cancel had already committed (idempotent).
    pub already_committed: bool,
    /// The attempt admitted before the commit: still in flight, and it must
    /// be reconciled.
    pub in_flight: Option<AttemptId>,
    /// Unresolved earlier attempts, kept with their exposure.
    pub unresolved: Vec<AttemptId>,
}

/// An attempt's terminal accounting, as the runner saw it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptTerminal {
    /// Evidence arrived. Only usage reporting EVERY class settles the
    /// attempt; with any class unreported its accounting stays unresolved
    /// and its exposure is kept (an unknown is never folded as zero).
    Settled(ObservedUsage),
    /// Terminal state unresolved, no evidence (e.g. native cancellation
    /// requested at the deadline): exposure is kept.
    Unresolved,
    /// The dispatcher refused before sending: nothing went upstream. The
    /// reservation is released with no usage counted, and the request
    /// stays spent.
    NotDispatched,
    /// The provider refused the attempt (authentication or rate) and
    /// reported NO usage at all: nothing was served. The reservation is
    /// released with no usage counted (listed under
    /// `BudgetLedger::provider_refused`, never as an observed zero), and the
    /// request stays spent. A refusal reporting usage is `Settled` with that
    /// usage instead. In a live dispatch the refusal's immutable evidence is
    /// the header-stage refusal fact keyed
    /// `UsageFact::refusal_event_id(request_id, attempt)` (program D6);
    /// carrying that key is THR-05's dispatcher's (the fixture has no
    /// request id).
    ProviderRefused(ProviderRefusal),
}

/// The result of reconciling one attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reconciled {
    /// The attempt's evidence is counted; it no longer holds single-flight.
    Settled,
    /// Kept unresolved with its residual exposure; single-flight holds.
    StillUnresolved(ExposureSum),
    /// Released unsent: no usage counted, the request stays spent.
    NotDispatched,
    /// Released after a provider refusal that reported no usage: nothing
    /// served, no usage counted, the request stays spent.
    ProviderRefused,
    /// Not an attempt this admission holds.
    UnknownAttempt,
}

/// The admission boundary an experiment runs under.
pub trait ExperimentAdmission {
    /// Admit an experiment for `plan` on `segment` under `generation`.
    fn admit(
        &self,
        plan: &ExperimentPlan,
        segment: SegmentId,
        generation: WriterGeneration,
        now_ms: i64,
    ) -> Result<AdmissionTicket, CalibrationError>;

    /// The ONE atomic boundary before every dispatch: cancellation,
    /// generation, deadline, headroom, single-flight and the reservation.
    fn check_before_dispatch(
        &self,
        ticket: &AdmissionTicket,
        profile: ProbeProfile,
        now_ms: i64,
    ) -> PreDispatch;

    /// Commit a cancel at the boundary; no later attempt is admitted.
    fn commit_cancel(&self, ticket: &AdmissionTicket, now_ms: i64) -> CancelCommit;

    /// Reconcile one attempt's terminal accounting.
    fn reconcile(
        &self,
        ticket: &AdmissionTicket,
        attempt: AttemptId,
        terminal: AttemptTerminal,
    ) -> Reconciled;

    /// The experiment's budget ledger, when this admission keeps one.
    fn ledger(&self, ticket: &AdmissionTicket) -> Option<BudgetLedger>;

    /// Release the entitlement at a terminal state; refused while an
    /// attempt is in flight or unresolved.
    fn release(&self, ticket: &AdmissionTicket) -> Result<(), AdmissionRefusal>;
}

/// The real daemon's admission. INERT: every `admit` is refused
/// `Unsupported(live_admission_pending_thr05)`.
///
/// Replacement: THR-05 (BEY-5728) builds the physical-account writer
/// generation and its fencing; its fenced writer replaces `admit` and
/// `check_before_dispatch` with the existing owner's atomic boundary.
/// Driver: `throttle-rc calibration run` composes this type.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DaemonAdmission;

impl ExperimentAdmission for DaemonAdmission {
    fn admit(
        &self,
        _plan: &ExperimentPlan,
        _segment: SegmentId,
        _generation: WriterGeneration,
        _now_ms: i64,
    ) -> Result<AdmissionTicket, CalibrationError> {
        Err(CalibrationError::Unsupported {
            reason: LIVE_ADMISSION_PENDING_THR05,
        })
    }

    fn check_before_dispatch(
        &self,
        _ticket: &AdmissionTicket,
        _profile: ProbeProfile,
        _now_ms: i64,
    ) -> PreDispatch {
        PreDispatch::Refused(AdmissionRefusal::LiveAdmissionPendingThr05)
    }

    fn commit_cancel(&self, _ticket: &AdmissionTicket, _now_ms: i64) -> CancelCommit {
        CancelCommit::default()
    }

    fn reconcile(
        &self,
        _ticket: &AdmissionTicket,
        _attempt: AttemptId,
        _terminal: AttemptTerminal,
    ) -> Reconciled {
        Reconciled::UnknownAttempt
    }

    fn ledger(&self, _ticket: &AdmissionTicket) -> Option<BudgetLedger> {
        None
    }

    fn release(&self, _ticket: &AdmissionTicket) -> Result<(), AdmissionRefusal> {
        Err(AdmissionRefusal::LiveAdmissionPendingThr05)
    }
}

#[derive(Debug)]
struct FixtureExperiment {
    plan: ExperimentPlan,
    ticket: AdmissionTicket,
    ledger: BudgetLedger,
    cancelled_at_ms: Option<i64>,
    released: bool,
}

#[derive(Debug, Default)]
struct FixtureState {
    next_attempt: u64,
    generation: WriterGeneration,
    headroom_permille: u32,
    experiments: BTreeMap<String, FixtureExperiment>,
    holders: BTreeMap<String, String>,
    admitted: Vec<AttemptId>,
    cancel_after_next_admit: bool,
}

/// The in-memory fixture admission — the only admission that admits in
/// E5. Its writer generation and headroom are scripted fixture values.
#[derive(Debug)]
pub struct FixtureAdmission {
    state: Mutex<FixtureState>,
}

impl FixtureAdmission {
    /// A fixture at `generation` with `headroom_permille` of production
    /// headroom.
    pub fn new(generation: WriterGeneration, headroom_permille: u32) -> Self {
        Self {
            state: Mutex::new(FixtureState {
                next_attempt: 1,
                generation,
                headroom_permille,
                ..FixtureState::default()
            }),
        }
    }

    /// Script a writer-lease loss: the generation moves on.
    pub fn lose_generation(&self) {
        let mut state = self.state.lock();
        state.generation = WriterGeneration(state.generation.0.saturating_add(1));
    }

    /// The current generation.
    pub fn generation(&self) -> WriterGeneration {
        self.state.lock().generation
    }

    /// Script production headroom.
    pub fn set_headroom_permille(&self, permille: u32) {
        self.state.lock().headroom_permille = permille;
    }

    /// Script a cancel that commits at the boundary immediately AFTER the
    /// next admitted attempt — the race where the cancel lands between the
    /// pre-dispatch check and the dispatch.
    pub fn cancel_after_next_admit(&self) {
        self.state.lock().cancel_after_next_admit = true;
    }

    /// Every attempt this boundary ever admitted, in order.
    pub fn admitted(&self) -> Vec<AttemptId> {
        self.state.lock().admitted.clone()
    }

    /// Whether a cancel committed for the experiment.
    pub fn cancel_committed(&self, experiment_id: &str) -> bool {
        self.state
            .lock()
            .experiments
            .get(experiment_id)
            .is_some_and(|experiment| experiment.cancelled_at_ms.is_some())
    }
}

impl ExperimentAdmission for FixtureAdmission {
    fn admit(
        &self,
        plan: &ExperimentPlan,
        segment: SegmentId,
        generation: WriterGeneration,
        now_ms: i64,
    ) -> Result<AdmissionTicket, CalibrationError> {
        plan.validate(now_ms)
            .map_err(CalibrationError::PlanRefused)?;
        let mut state = self.state.lock();
        if generation != state.generation {
            return Err(CalibrationError::AdmissionRefused(
                AdmissionRefusal::GenerationStale,
            ));
        }
        if let Some(holder) = state.holders.get(&plan.physical_entitlement_id) {
            let busy = state
                .experiments
                .get(holder)
                .is_some_and(|experiment| !experiment.released);
            if busy {
                return Err(CalibrationError::AdmissionRefused(
                    AdmissionRefusal::EntitlementBusy,
                ));
            }
        }
        let ticket = AdmissionTicket::for_plan(plan, segment, generation, now_ms);
        let mut budgets = plan.budgets;
        budgets.requests = budgets.requests.min(plan.initial_allowance_requests);
        state.holders.insert(
            plan.physical_entitlement_id.clone(),
            plan.experiment_id.clone(),
        );
        state.experiments.insert(
            plan.experiment_id.clone(),
            FixtureExperiment {
                plan: plan.clone(),
                ticket: ticket.clone(),
                ledger: BudgetLedger::new(budgets)
                    .with_total_token_bound(plan.hard_total_token_bound),
                cancelled_at_ms: None,
                released: false,
            },
        );
        Ok(ticket)
    }

    fn check_before_dispatch(
        &self,
        ticket: &AdmissionTicket,
        profile: ProbeProfile,
        now_ms: i64,
    ) -> PreDispatch {
        let mut guard = self.state.lock();
        let state = &mut *guard;
        let Some(experiment) = state
            .experiments
            .get_mut(&ticket.experiment_id)
            .filter(|experiment| experiment.ticket == *ticket && !experiment.released)
        else {
            return PreDispatch::Refused(AdmissionRefusal::UnknownTicket);
        };
        // One boundary, in order: cancel, fence, deadline, headroom,
        // single-flight + budgets.
        if experiment.cancelled_at_ms.is_some() {
            return PreDispatch::Stop(StopReason::OperatorCancel);
        }
        if ticket.generation != state.generation {
            return PreDispatch::Stop(StopReason::WriterGenerationLost);
        }
        if now_ms >= ticket.deadline_ms {
            return PreDispatch::Stop(StopReason::TimeBudget);
        }
        if state.headroom_permille < experiment.plan.protected_headroom_permille {
            return PreDispatch::Stop(StopReason::ProtectedHeadroom);
        }
        let attempt = AttemptId(state.next_attempt);
        let reservation = match experiment.ledger.reserve(
            attempt,
            experiment.plan.attempt_exposure(),
            profile.is_warmup(),
        ) {
            Ok(reservation) => reservation,
            Err(BudgetRefusal::PriorAttemptUnresolved) => {
                return PreDispatch::Refused(AdmissionRefusal::PriorAttemptUnresolved)
            }
            Err(BudgetRefusal::UnboundedOutput) => {
                return PreDispatch::Refused(AdmissionRefusal::UnboundedOutput)
            }
            Err(BudgetRefusal::TotalTokenBound) => {
                return PreDispatch::Refused(AdmissionRefusal::TotalTokenBound)
            }
            Err(BudgetRefusal::RequestBudget) => {
                return PreDispatch::Stop(StopReason::RequestBudget)
            }
            Err(BudgetRefusal::TokenBudget) => return PreDispatch::Stop(StopReason::TokenBudget),
            Err(BudgetRefusal::OutputBudget) => return PreDispatch::Stop(StopReason::OutputBudget),
        };
        state.next_attempt = state.next_attempt.saturating_add(1);
        state.admitted.push(attempt);
        if state.cancel_after_next_admit {
            // The scripted race: the cancel commits right after this
            // attempt was admitted, before it is dispatched.
            state.cancel_after_next_admit = false;
            experiment.cancelled_at_ms = Some(now_ms);
        }
        let plan = &experiment.plan;
        PreDispatch::Admit(Box::new(AdmittedAttempt {
            attempt,
            experiment_id: plan.experiment_id.clone(),
            segment: ticket.segment,
            plan_digest: ticket.plan_digest.clone(),
            entitlement_id: plan.physical_entitlement_id.clone(),
            account: plan.alias_account_id.clone(),
            provider: plan.provider.clone(),
            model: plan.model.clone(),
            serving_mode: plan.serving_mode.clone(),
            generation: ticket.generation,
            profile,
            reservation,
            admitted_at_ms: now_ms,
        }))
    }

    fn commit_cancel(&self, ticket: &AdmissionTicket, now_ms: i64) -> CancelCommit {
        let mut state = self.state.lock();
        let Some(experiment) = state.experiments.get_mut(&ticket.experiment_id) else {
            return CancelCommit::default();
        };
        let already_committed = experiment.cancelled_at_ms.is_some();
        if !already_committed {
            experiment.cancelled_at_ms = Some(now_ms);
        }
        CancelCommit {
            already_committed,
            in_flight: experiment
                .ledger
                .in_flight()
                .map(|reservation| reservation.attempt),
            unresolved: experiment.ledger.unresolved(),
        }
    }

    fn reconcile(
        &self,
        ticket: &AdmissionTicket,
        attempt: AttemptId,
        terminal: AttemptTerminal,
    ) -> Reconciled {
        let mut state = self.state.lock();
        let Some(experiment) = state.experiments.get_mut(&ticket.experiment_id) else {
            return Reconciled::UnknownAttempt;
        };
        match terminal {
            AttemptTerminal::Settled(usage) => {
                if !experiment.ledger.reconcile(attempt, &usage) {
                    Reconciled::UnknownAttempt
                } else if usage.known().is_some() {
                    Reconciled::Settled
                } else {
                    // An unreported class: the ledger kept the reservation.
                    Reconciled::StillUnresolved(experiment.ledger.residual_exposure())
                }
            }
            AttemptTerminal::Unresolved => {
                let held = experiment.ledger.mark_unresolved(attempt)
                    || experiment.ledger.unresolved().contains(&attempt);
                if held {
                    Reconciled::StillUnresolved(experiment.ledger.residual_exposure())
                } else {
                    Reconciled::UnknownAttempt
                }
            }
            AttemptTerminal::NotDispatched => {
                if experiment.ledger.release_unsent(attempt) {
                    Reconciled::NotDispatched
                } else {
                    Reconciled::UnknownAttempt
                }
            }
            AttemptTerminal::ProviderRefused(_) => {
                if experiment.ledger.release_refused(attempt) {
                    Reconciled::ProviderRefused
                } else {
                    Reconciled::UnknownAttempt
                }
            }
        }
    }

    fn ledger(&self, ticket: &AdmissionTicket) -> Option<BudgetLedger> {
        self.state
            .lock()
            .experiments
            .get(&ticket.experiment_id)
            .map(|experiment| experiment.ledger.clone())
    }

    fn release(&self, ticket: &AdmissionTicket) -> Result<(), AdmissionRefusal> {
        let mut state = self.state.lock();
        let Some(experiment) = state.experiments.get_mut(&ticket.experiment_id) else {
            return Err(AdmissionRefusal::UnknownTicket);
        };
        if experiment.ledger.in_flight().is_some() || !experiment.ledger.unresolved().is_empty() {
            return Err(AdmissionRefusal::PriorAttemptUnresolved);
        }
        experiment.released = true;
        Ok(())
    }
}

/// Distinct experiments currently holding an entitlement (test helper
/// shape: the set of unreleased holders).
pub fn unreleased_holders(admission: &FixtureAdmission) -> BTreeSet<String> {
    let state = admission.state.lock();
    state
        .experiments
        .values()
        .filter(|experiment| !experiment.released)
        .map(|experiment| experiment.ticket.entitlement_id.clone())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::calibration::plan::{fixture_plan, OutputLimitSemantics};

    /// Usage reporting every class.
    fn known() -> ObservedUsage {
        ObservedUsage {
            fresh_input: Some(10),
            cache_write: Some(0),
            cache_read: Some(0),
            output: Some(1),
        }
    }

    /// The real daemon refuses every plan — valid, invalid, any generation —
    /// with the typed THR-05 refusal, and nothing in the calibration tree
    /// implements the admission trait except these two types.
    ///
    /// SABOTAGE ARM: make `DaemonAdmission::admit` return
    /// `Ok(AdmissionTicket::for_plan(..))` — the first assertion reds.
    #[test]
    fn daemon_admission_refuses_every_plan_with_unsupported_live_admission_pending_thr05_and_the_fixture_is_the_only_admitter(
    ) {
        let now = 1_000_000;
        let mut plans = vec![fixture_plan(now)];
        let mut expired = fixture_plan(now);
        expired.expires_at_ms = now - 1;
        plans.push(expired);
        let mut hard = fixture_plan(now);
        hard.hard_total_token_bound = Some(10_000);
        hard.adapter.output_limit = OutputLimitSemantics::ExcludesHiddenAccounting;
        plans.push(hard);
        let mut paid = fixture_plan(now);
        paid.allow_paid_overflow = true;
        plans.push(paid);
        let daemon = DaemonAdmission;
        for plan in &plans {
            for generation in [WriterGeneration(0), WriterGeneration(7)] {
                assert_eq!(
                    daemon.admit(plan, SegmentId(1), generation, now),
                    Err(CalibrationError::Unsupported {
                        reason: LIVE_ADMISSION_PENDING_THR05
                    })
                );
            }
        }
        let ticket = AdmissionTicket::for_plan(&plans[0], SegmentId(1), WriterGeneration(0), now);
        assert_eq!(
            daemon.check_before_dispatch(&ticket, ProbeProfile::FreshInput, now),
            PreDispatch::Refused(AdmissionRefusal::LiveAdmissionPendingThr05)
        );
        assert_eq!(daemon.ledger(&ticket), None);
        assert_eq!(
            daemon.release(&ticket),
            Err(AdmissionRefusal::LiveAdmissionPendingThr05)
        );
        assert_eq!(
            AdmissionRefusal::LiveAdmissionPendingThr05.as_str(),
            "live_admission_pending_thr05"
        );

        // The fixture admits the valid plan and refuses the invalid ones.
        let fixture = FixtureAdmission::new(WriterGeneration(0), 1_000);
        let admitted = fixture
            .admit(&plans[0], SegmentId(1), WriterGeneration(0), now)
            .expect("the fixture admits");
        assert_eq!(admitted.plan_digest(), plans[0].plan_digest());
        for plan in &plans[1..] {
            let mut other = plan.clone();
            other.physical_entitlement_id = "ent-fixture-other".to_string();
            assert!(matches!(
                fixture.admit(&other, SegmentId(1), WriterGeneration(0), now),
                Err(CalibrationError::PlanRefused(_))
            ));
        }

        // Exactly two implementations exist in the calibration tree.
        let sources = [
            include_str!("mod.rs"),
            include_str!("plan.rs"),
            include_str!("lifecycle.rs"),
            include_str!("admission.rs"),
            include_str!("budget.rs"),
            include_str!("probes.rs"),
            include_str!("runner.rs"),
        ];
        let needle = ["impl ExperimentAdmission", " for "].concat();
        let implementations: usize = sources
            .iter()
            .map(|source| {
                source
                    .lines()
                    .filter(|line| line.trim_start().starts_with(&needle))
                    .count()
            })
            .sum();
        assert_eq!(
            implementations, 2,
            "DaemonAdmission and FixtureAdmission only"
        );
    }

    #[test]
    fn the_boundary_mints_single_use_ids_and_holds_single_flight_per_entitlement() {
        let now = 1_000_000;
        let plan = fixture_plan(now);
        let fixture = FixtureAdmission::new(WriterGeneration(3), 1_000);
        assert_eq!(
            fixture.admit(&plan, SegmentId(1), WriterGeneration(2), now),
            Err(CalibrationError::AdmissionRefused(
                AdmissionRefusal::GenerationStale
            ))
        );
        let ticket = fixture
            .admit(&plan, SegmentId(1), WriterGeneration(3), now)
            .expect("admitted");
        // A second experiment on the same physical entitlement is refused.
        let mut second = fixture_plan(now);
        second.experiment_id = "exp-fixture-2".to_string();
        assert_eq!(
            fixture.admit(&second, SegmentId(1), WriterGeneration(3), now),
            Err(CalibrationError::AdmissionRefused(
                AdmissionRefusal::EntitlementBusy
            ))
        );
        let PreDispatch::Admit(first) =
            fixture.check_before_dispatch(&ticket, ProbeProfile::FreshInput, now)
        else {
            panic!("admitted");
        };
        assert_eq!(
            fixture.check_before_dispatch(&ticket, ProbeProfile::FreshInput, now),
            PreDispatch::Refused(AdmissionRefusal::PriorAttemptUnresolved)
        );
        assert_eq!(
            fixture.release(&ticket),
            Err(AdmissionRefusal::PriorAttemptUnresolved)
        );
        // Evidence without native usage settles nothing: the attempt stays
        // unresolved with its exposure, and the entitlement stays held.
        assert!(matches!(
            fixture.reconcile(
                &ticket,
                first.attempt(),
                AttemptTerminal::Settled(ObservedUsage::default())
            ),
            Reconciled::StillUnresolved(exposure) if exposure.attempts == 1
        ));
        assert_eq!(
            fixture.release(&ticket),
            Err(AdmissionRefusal::PriorAttemptUnresolved)
        );
        assert_eq!(
            fixture.check_before_dispatch(&ticket, ProbeProfile::FreshInput, now),
            PreDispatch::Refused(AdmissionRefusal::PriorAttemptUnresolved)
        );
        assert_eq!(
            fixture.reconcile(&ticket, first.attempt(), AttemptTerminal::Settled(known())),
            Reconciled::Settled
        );
        assert_eq!(
            fixture.reconcile(&ticket, first.attempt(), AttemptTerminal::Settled(known())),
            Reconciled::UnknownAttempt,
            "an attempt reconciles once"
        );
        let PreDispatch::Admit(next) =
            fixture.check_before_dispatch(&ticket, ProbeProfile::Output, now)
        else {
            panic!("admitted");
        };
        assert_ne!(next.attempt(), first.attempt(), "ids are single-use");
        assert_eq!(fixture.admitted(), vec![first.attempt(), next.attempt()]);
        let _ = fixture.reconcile(&ticket, next.attempt(), AttemptTerminal::Settled(known()));
        assert_eq!(fixture.release(&ticket), Ok(()));
        assert!(unreleased_holders(&fixture).is_empty());
        assert!(fixture
            .admit(&second, SegmentId(1), WriterGeneration(3), now)
            .is_ok());
    }

    /// An attempt the dispatcher never sent releases its reservation with no
    /// usage counted; its request stays spent, and the entitlement frees.
    #[test]
    fn a_not_dispatched_attempt_is_released_unsent_and_its_request_stays_spent() {
        let now = 1_000_000;
        let plan = fixture_plan(now);
        let fixture = FixtureAdmission::new(WriterGeneration(1), 1_000);
        let ticket = fixture
            .admit(&plan, SegmentId(1), WriterGeneration(1), now)
            .expect("admitted");
        let PreDispatch::Admit(attempt) =
            fixture.check_before_dispatch(&ticket, ProbeProfile::FreshInput, now)
        else {
            panic!("admitted");
        };
        assert_eq!(
            fixture.reconcile(&ticket, attempt.attempt(), AttemptTerminal::NotDispatched),
            Reconciled::NotDispatched
        );
        let ledger = fixture.ledger(&ticket).expect("ledger");
        assert_eq!(ledger.requests_spent(), 1);
        assert!(ledger.in_flight().is_none());
        assert!(ledger.unresolved().is_empty());
        assert_eq!(ledger.observed().total(), 0);
        assert_eq!(
            fixture.reconcile(&ticket, attempt.attempt(), AttemptTerminal::NotDispatched),
            Reconciled::UnknownAttempt,
            "released once"
        );
        assert_eq!(fixture.release(&ticket), Ok(()));
    }
}
