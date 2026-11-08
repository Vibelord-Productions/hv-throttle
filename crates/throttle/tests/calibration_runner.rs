//! E5 calibration runner (SEC-04 / BEY-5884): the fixture admission, the
//! fixture dispatcher and the runner composed for Q15, Q16, Q27, Q28 (the
//! hard total-token bound and the measured quota threshold enforced, review
//! round 3) and E4's Q12–Q14 replay.
//!
//! Everything here is a FIXTURE: no live probe exists, the writer
//! generation is a fixture value, and the evidence verdicts come from a
//! test-local replay feed. These tests prove the runner's reactions to
//! those signals — never that a live seam produces them (the real daemon
//! composes `DaemonAdmission`, refused `live_admission_pending_thr05`).

use throttle::calibration::admission::{
    unreleased_holders, AdmissionRefusal, AdmissionTicket, AdmittedAttempt, AttemptId,
    AttemptTerminal, CancelCommit, ExperimentAdmission, FixtureAdmission, PreDispatch, Reconciled,
    WriterGeneration,
};
use throttle::calibration::budget::{
    BoundLabel, BudgetLedger, BudgetRefusal, ClassTokens, ExposureSum, HiddenCharge, ObservedUsage,
};
use throttle::calibration::lifecycle::{SegmentId, State, TransitionRefused};
use throttle::calibration::plan::{
    fixture_plan, ExperimentPlan, HardControl, MeasuredThreshold, OutputLimitSemantics, PlanRefusal,
};
use throttle::calibration::probes::{
    DispatchOutcome, DispatchTerminal, FixtureDispatcher, FixtureResponse, MeterReading,
    NativeCancel, Offered, ProbeDispatcher, ProbeProfile, ProviderRefusal,
};
use throttle::calibration::runner::{
    AttemptResolution, EvidenceFeed, EvidenceReport, RunFailure, Runner, ScriptedEvidence,
    StepOutcome,
};
use throttle::calibration::{
    CalibrationError, ContaminationFinding, EvidenceVerdict, RegimeCause, StopReason,
};

const NOW: i64 = 1_000_000_000;
const GENERATION: WriterGeneration = WriterGeneration(1);

type FixtureRunner<E = ScriptedEvidence> = Runner<FixtureAdmission, FixtureDispatcher, E>;

fn runner_with<E: EvidenceFeed>(
    plan: ExperimentPlan,
    script: Vec<FixtureResponse>,
    evidence: E,
) -> FixtureRunner<E> {
    let model = plan.model.clone();
    let mut runner = Runner::new(
        plan,
        FixtureAdmission::new(GENERATION, 1_000),
        FixtureDispatcher::new(&model, script),
        evidence,
        Vec::new(),
    );
    runner.start(GENERATION, NOW).expect("the fixture admits");
    runner
}

fn pending_until(model: &str, at: i64, usage: ObservedUsage) -> FixtureResponse {
    FixtureResponse {
        usage: Some(usage),
        completes_at_ms: Some(at),
        ..FixtureResponse::clean(model)
    }
}

fn usage(fresh_input: u64, output: u64) -> ObservedUsage {
    ObservedUsage {
        fresh_input: Some(fresh_input),
        cache_write: Some(0),
        cache_read: Some(0),
        output: Some(output),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signal {
    OperatorCancel,
    RequestBudget,
    TimeBudget,
    TokenBudget,
    Deadline,
    ProtectedHeadroom,
    GenerationLoss,
}

/// Q15: each signal lands while attempt A is in flight. A's evidence is
/// kept when it lands; the NEXT dispatch is refused at the pre-dispatch
/// boundary; no second attempt is ever admitted.
///
/// SABOTAGE ARMS: (1) skip the headroom check in
/// `FixtureAdmission::check_before_dispatch` — the headroom arm dispatches
/// a second attempt and reds; (2) drop the in-flight attempt in
/// `Runner::cancel` — the cancel arm loses A's evidence and reds.
#[test]
fn q15_cancel_budget_deadline_headroom_or_generation_loss_stops_dispatch_and_keeps_in_flight_evidence(
) {
    for signal in [
        Signal::OperatorCancel,
        Signal::RequestBudget,
        Signal::TimeBudget,
        Signal::TokenBudget,
        Signal::Deadline,
        Signal::ProtectedHeadroom,
        Signal::GenerationLoss,
    ] {
        let mut plan = fixture_plan(NOW);
        let mut a_usage = usage(1_000, 16);
        match signal {
            Signal::RequestBudget => {
                plan.budgets.requests = 1;
                plan.initial_allowance_requests = 1;
            }
            Signal::TimeBudget => plan.budgets.elapsed_ms = 50,
            Signal::Deadline => plan.expires_at_ms = NOW + 50,
            // A's observed input (each class under its own measured
            // threshold) leaves no room for the next attempt's 4 000-token
            // input ceiling: the RESERVATION refuses at the boundary.
            Signal::TokenBudget => {
                a_usage = ObservedUsage {
                    fresh_input: Some(39_000),
                    cache_write: Some(39_000),
                    cache_read: Some(39_000),
                    output: Some(16),
                }
            }
            _ => {}
        }
        let model = plan.model.clone();
        let mut runner = runner_with(
            plan,
            vec![pending_until(&model, NOW + 100, a_usage)],
            ScriptedEvidence::default(),
        );
        let StepOutcome::Dispatched(a) = runner.step(NOW) else {
            panic!("{signal:?}: A dispatched");
        };
        assert_eq!(runner.step(NOW + 10), StepOutcome::Waiting(a));
        // While A is in flight: its exposure is kept, and an unknown
        // coefficient reports a one-in-flight overshoot — measured, never a
        // hard hidden-charge bound.
        let report = runner.report();
        assert_eq!(report.residual_exposure.attempts, 1, "{signal:?}");
        let overshoot = report.overshoot.expect("ledger");
        assert_eq!(overshoot.in_flight_attempts, 1);
        assert_eq!(overshoot.label, BoundLabel::Measured);
        assert_eq!(overshoot.hidden_charge, HiddenCharge::UnknownCoefficient);

        let expected = match signal {
            Signal::OperatorCancel => {
                let commit = runner.cancel(NOW + 20);
                assert_eq!(commit.in_flight, Some(a), "A stays in flight");
                assert!(!commit.already_committed);
                StopReason::OperatorCancel
            }
            Signal::RequestBudget => StopReason::RequestBudget,
            Signal::TimeBudget | Signal::Deadline => StopReason::TimeBudget,
            Signal::TokenBudget => StopReason::TokenBudget,
            Signal::ProtectedHeadroom => {
                runner.admission().set_headroom_permille(100);
                StopReason::ProtectedHeadroom
            }
            Signal::GenerationLoss => {
                runner.admission().lose_generation();
                StopReason::WriterGenerationLost
            }
        };
        assert_eq!(
            runner.step(NOW + 100),
            StepOutcome::Stopped(expected),
            "{signal:?}: the next dispatch is refused at the boundary"
        );
        // A's evidence landed and is kept.
        let records = runner.records();
        assert_eq!(records.len(), 1, "{signal:?}: in-flight evidence kept");
        assert_eq!(records[0].attempt, a);
        assert_eq!(records[0].native_usage, Some(a_usage));
        assert_eq!(records[0].resolution, AttemptResolution::Settled);
        // Nothing after A was admitted or dispatched.
        assert_eq!(runner.admission().admitted(), vec![a], "{signal:?}");
        assert_eq!(runner.dispatcher().dispatched().len(), 1, "{signal:?}");
        let report = runner.report();
        assert_eq!(report.stop, Some(expected));
        let terminal = match signal {
            Signal::OperatorCancel | Signal::ProtectedHeadroom | Signal::GenerationLoss => {
                State::Aborted
            }
            _ => State::Inconclusive,
        };
        assert_eq!(report.state, terminal, "{signal:?}");
        assert!(!report.publishable);
        assert_eq!(report.residual_exposure.attempts, 0, "A reconciled");
        assert_eq!(runner.step(NOW + 200), StepOutcome::Finished(terminal));
        assert_eq!(runner.dispatcher().dispatched().len(), 1);
    }

    // A measured token threshold: hidden accounting overshot the output
    // limit by the one attempt that was in flight; the stop is measured.
    let plan = fixture_plan(NOW);
    let model = plan.model.clone();
    let mut runner = runner_with(
        plan,
        vec![FixtureResponse {
            usage: Some(usage(1_000, 5_000)),
            ..FixtureResponse::clean(&model)
        }],
        ScriptedEvidence::default(),
    );
    assert!(matches!(runner.step(NOW), StepOutcome::Dispatched(_)));
    let report = runner.report();
    assert_eq!(report.stop, Some(StopReason::TokenBudget));
    assert_eq!(report.state, State::Inconclusive);
    assert_eq!(runner.dispatcher().dispatched().len(), 1);
}

/// Q16: a paid overflow, fallback model or account rotation offered by
/// the dispatch path is refused: the runner stops `substitution_refused`
/// and dispatches nothing further. Every dispatched request carried the
/// exact experiment membership and the original identity.
///
/// SABOTAGE ARM: continue on `Offered::FallbackModel` in
/// `Runner::decide` — a third attempt is dispatched and this reds.
#[test]
fn q16_paid_fallback_model_change_or_account_rotation_is_refused_and_never_dispatched() {
    let offers = [
        Offered::PaidOverflow,
        Offered::FallbackModel {
            model: "fixture-model-0".to_string(),
        },
        Offered::AccountRotation {
            account: "acct-fixture-b".to_string(),
        },
    ];
    for offer in offers {
        let plan = fixture_plan(NOW);
        let model = plan.model.clone();
        let digest = plan.plan_digest();
        let mut runner = runner_with(
            plan.clone(),
            vec![
                FixtureResponse::clean(&model),
                FixtureResponse {
                    offered: Some(offer.clone()),
                    ..FixtureResponse::clean(&model)
                },
            ],
            ScriptedEvidence::default(),
        );
        assert!(matches!(runner.step(NOW), StepOutcome::Dispatched(_)));
        assert!(matches!(runner.step(NOW + 1), StepOutcome::Dispatched(_)));
        for later in 2..6 {
            assert_eq!(
                runner.step(NOW + later),
                StepOutcome::Finished(State::Aborted),
                "{}: zero further attempts",
                offer.as_str()
            );
        }
        let report = runner.report();
        assert_eq!(report.stop, Some(StopReason::SubstitutionRefused));
        assert_eq!(report.dispatched, 2, "{}", offer.as_str());
        assert!(!report.publishable);
        let dispatched = runner.dispatcher().dispatched();
        assert_eq!(dispatched.len(), 2, "{}", offer.as_str());
        for record in dispatched {
            assert_eq!(record.experiment_id, plan.experiment_id);
            assert_eq!(record.segment, SegmentId(1));
            assert_eq!(record.plan_digest, digest);
            assert_eq!(record.account, plan.alias_account_id);
            assert_eq!(record.provider, plan.provider);
            assert_eq!(record.model, plan.model);
            assert_eq!(record.generation, GENERATION);
        }
    }

    // A hidden rotation (the request went out on another account) is
    // refused the same way; a changed served model invalidates the segment.
    let plan = fixture_plan(NOW);
    let model = plan.model.clone();
    let mut rotated = runner_with(
        plan.clone(),
        vec![FixtureResponse {
            account: Some("acct-fixture-b".to_string()),
            ..FixtureResponse::clean(&model)
        }],
        ScriptedEvidence::default(),
    );
    assert!(matches!(rotated.step(NOW), StepOutcome::Dispatched(_)));
    assert_eq!(rotated.report().stop, Some(StopReason::SubstitutionRefused));
    assert_eq!(rotated.step(NOW + 1), StepOutcome::Finished(State::Aborted));
    assert_eq!(rotated.dispatcher().dispatched().len(), 1);

    // A plan that asks for any substitution never validates.
    refused_before_dispatch(|p| p.allow_paid_overflow = true, PlanRefusal::PaidOverflow);
    refused_before_dispatch(
        |p| p.fallback_model = Some("fixture-model-0".to_string()),
        PlanRefusal::FallbackModel,
    );
    refused_before_dispatch(
        |p| p.allow_account_rotation = true,
        PlanRefusal::AccountRotation,
    );
}

fn refused_before_dispatch(mutate: fn(&mut ExperimentPlan), refusal: PlanRefusal) {
    let mut plan = fixture_plan(NOW);
    mutate(&mut plan);
    let model = plan.model.clone();
    let mut runner = Runner::new(
        plan,
        FixtureAdmission::new(GENERATION, 1_000),
        FixtureDispatcher::new(&model, Vec::new()),
        ScriptedEvidence::default(),
        Vec::new(),
    );
    assert_eq!(
        runner.start(GENERATION, NOW),
        Err(CalibrationError::PlanRefused(refusal))
    );
    assert_eq!(runner.step(NOW), StepOutcome::NotStarted);
    assert!(runner.dispatcher().dispatched().is_empty());
}

/// Q27: a cancel that commits between the pre-dispatch check and the
/// dispatch leaves the attempt admitted before it in flight (it is
/// dispatched once and reconciled) and admits nothing after; a harness
/// retry is impossible; each fresh explicit admission spends one request;
/// a second admission while the prior attempt is unresolved is refused.
///
/// SABOTAGE ARM: allow a retry after the cancel commit (drop the cancel
/// arm of `FixtureAdmission::check_before_dispatch`) — a second attempt is
/// admitted and dispatched, and this reds.
#[test]
fn q27_no_admission_after_a_committed_cancel_or_fence_one_in_flight_and_every_attempt_budgeted() {
    // Through the runner: the race.
    let plan = fixture_plan(NOW);
    let mut runner = runner_with(plan.clone(), Vec::new(), ScriptedEvidence::default());
    runner.admission().cancel_after_next_admit();
    let StepOutcome::Dispatched(a) = runner.step(NOW) else {
        panic!("A was admitted before the cancel committed");
    };
    assert!(runner.admission().cancel_committed(&plan.experiment_id));
    assert_eq!(
        runner.step(NOW + 1),
        StepOutcome::Stopped(StopReason::OperatorCancel)
    );
    assert_eq!(runner.step(NOW + 2), StepOutcome::Finished(State::Aborted));
    assert_eq!(runner.admission().admitted(), vec![a]);
    assert_eq!(runner.dispatcher().dispatched().len(), 1);
    assert_eq!(runner.records().len(), 1, "A was reconciled and kept");
    assert_eq!(runner.records()[0].attempt, a);

    // At the boundary directly.
    let admission = FixtureAdmission::new(GENERATION, 1_000);
    let ticket = admission
        .admit(&plan, SegmentId(1), GENERATION, NOW)
        .expect("admitted");
    let PreDispatch::Admit(first) =
        admission.check_before_dispatch(&ticket, ProbeProfile::FreshInput, NOW)
    else {
        panic!("admitted");
    };
    let first_id = first.attempt();
    let ledger = admission.ledger(&ticket).expect("ledger");
    assert_eq!(
        (ledger.requests_spent(), ledger.requests_remaining()),
        (1, 7)
    );
    let commit = admission.commit_cancel(&ticket, NOW + 1);
    assert_eq!(commit.in_flight, Some(first_id));
    let mut dispatcher = FixtureDispatcher::new(&plan.model, Vec::new());
    let outcome: DispatchOutcome = dispatcher.dispatch(*first);
    assert_eq!(
        admission.reconcile(
            &ticket,
            first_id,
            AttemptTerminal::Settled(outcome.native_usage.expect("usage"))
        ),
        Reconciled::Settled
    );
    for later in 2..5 {
        assert_eq!(
            admission.check_before_dispatch(&ticket, ProbeProfile::FreshInput, NOW + later),
            PreDispatch::Stop(StopReason::OperatorCancel)
        );
    }
    assert!(admission.commit_cancel(&ticket, NOW + 6).already_committed);
    assert_eq!(
        admission.admitted(),
        vec![first_id],
        "nothing after the commit"
    );

    // Fresh explicit admissions are each budgeted (warmup included); an
    // unresolved prior attempt holds single-flight.
    let admission = FixtureAdmission::new(GENERATION, 1_000);
    let ticket = admission
        .admit(&plan, SegmentId(1), GENERATION, NOW)
        .expect("admitted");
    let mut ids = Vec::new();
    for (step, profile) in [
        ProbeProfile::CacheRead { warmup: true },
        ProbeProfile::CacheRead { warmup: false },
    ]
    .into_iter()
    .enumerate()
    {
        let PreDispatch::Admit(attempt) =
            admission.check_before_dispatch(&ticket, profile, NOW + step as i64)
        else {
            panic!("admitted");
        };
        ids.push(attempt.attempt());
        let ledger = admission.ledger(&ticket).expect("ledger");
        assert_eq!(ledger.requests_remaining(), 7 - step as u32);
        if step == 0 {
            assert_eq!(
                admission.reconcile(
                    &ticket,
                    attempt.attempt(),
                    AttemptTerminal::Settled(usage(10, 1))
                ),
                Reconciled::Settled
            );
        }
    }
    assert_eq!(
        admission.ledger(&ticket).expect("ledger").warmup_requests(),
        1
    );
    let second = ids[1];
    assert!(matches!(
        admission.reconcile(&ticket, second, AttemptTerminal::Unresolved),
        Reconciled::StillUnresolved(_)
    ));
    assert_eq!(
        admission.check_before_dispatch(&ticket, ProbeProfile::FreshInput, NOW + 5),
        PreDispatch::Refused(AdmissionRefusal::PriorAttemptUnresolved)
    );
    let mut other = fixture_plan(NOW);
    other.experiment_id = "exp-fixture-2".to_string();
    assert_eq!(
        admission.admit(&other, SegmentId(1), GENERATION, NOW + 5),
        Err(CalibrationError::AdmissionRefused(
            AdmissionRefusal::EntitlementBusy
        ))
    );
    assert_eq!(
        admission.release(&ticket),
        Err(AdmissionRefusal::PriorAttemptUnresolved)
    );
    assert_eq!(
        admission.reconcile(&ticket, second, AttemptTerminal::Settled(usage(10, 1))),
        Reconciled::Settled
    );
    assert!(matches!(
        admission.check_before_dispatch(&ticket, ProbeProfile::FreshInput, NOW + 6),
        PreDispatch::Admit(_)
    ));
    assert_eq!(
        admission.ledger(&ticket).expect("ledger").requests_spent(),
        3
    );
}

/// Q28: hard controls and measured thresholds are different types; a hard
/// total-token promise on an adapter whose output limit excludes hidden
/// accounting (or is unknown) is refused `unsupported_hard_bound`; a
/// deadline during dispatch requests native cancellation, stops new
/// dispatch and keeps the attempt `unresolved` with its residual exposure —
/// without asserting the provider stopped.
///
/// SABOTAGE ARM: accept the hard bound on the `excludes_hidden_accounting`
/// adapter in `ExperimentPlan::validate` — this reds.
#[test]
fn q28_hard_controls_are_distinguished_from_measured_thresholds_and_an_unsupported_hard_bound_is_refused(
) {
    for (semantics, expected) in [
        (
            OutputLimitSemantics::ExcludesHiddenAccounting,
            Err(PlanRefusal::UnsupportedHardBound),
        ),
        (
            OutputLimitSemantics::Unknown,
            Err(PlanRefusal::UnsupportedHardBound),
        ),
        (
            OutputLimitSemantics::NotSupported,
            Err(PlanRefusal::UnsupportedHardBound),
        ),
        (OutputLimitSemantics::IncludesHiddenAccounting, Ok(())),
    ] {
        let mut plan = fixture_plan(NOW);
        plan.adapter.output_limit = semantics;
        plan.hard_total_token_bound = Some(10_000);
        assert_eq!(plan.validate(NOW), expected, "{}", semantics.as_str());
    }
    let mut refused = fixture_plan(NOW);
    refused.adapter.output_limit = OutputLimitSemantics::ExcludesHiddenAccounting;
    refused.hard_total_token_bound = Some(10_000);
    let model = refused.model.clone();
    let mut runner = Runner::new(
        refused,
        FixtureAdmission::new(GENERATION, 1_000),
        FixtureDispatcher::new(&model, Vec::new()),
        ScriptedEvidence::default(),
        Vec::new(),
    );
    assert_eq!(
        runner.start(GENERATION, NOW),
        Err(CalibrationError::PlanRefused(
            PlanRefusal::UnsupportedHardBound
        ))
    );
    assert_eq!(runner.experiment().state(), State::Draft);
    assert!(runner.dispatcher().dispatched().is_empty());

    // Without the hard promise the same adapter runs: its output limit is a
    // hard control on the PARAMETER, and token/quota stops are measured.
    let mut plan = fixture_plan(NOW);
    plan.adapter.output_limit = OutputLimitSemantics::ExcludesHiddenAccounting;
    plan.budgets.elapsed_ms = 50;
    assert_eq!(plan.validate(NOW), Ok(()));
    assert_eq!(
        plan.hard_controls(),
        vec![
            HardControl::RequestCount(8),
            HardControl::InputCeiling(4_000),
            HardControl::OutputLimit(64),
        ]
    );
    let measured = plan.measured_thresholds();
    assert!(measured.contains(&MeasuredThreshold::ObservedOutput(4_000)));
    assert!(measured.contains(&MeasuredThreshold::QuotaMovement(50)));

    // Deadline during dispatch.
    let model = plan.model.clone();
    let mut runner = runner_with(
        plan,
        vec![pending_until(&model, NOW + 1_000, usage(1_000, 300))],
        ScriptedEvidence::default(),
    );
    let StepOutcome::Dispatched(a) = runner.step(NOW) else {
        panic!("A dispatched");
    };
    assert_eq!(runner.step(NOW + 10), StepOutcome::Waiting(a));
    assert_eq!(
        runner.step(NOW + 60),
        StepOutcome::Stopped(StopReason::TimeBudget)
    );
    assert_eq!(
        runner.dispatcher().cancel_requests(),
        &[a],
        "native cancellation requested"
    );
    let report = runner.report();
    assert_eq!(report.state, State::Inconclusive);
    assert_eq!(report.unresolved, vec![a], "kept unresolved");
    assert_eq!(report.residual_exposure.attempts, 1);
    assert_eq!(report.residual_exposure.input_tokens, 4_000);
    assert_eq!(report.residual_exposure.output_tokens, 64);
    assert!(runner.records().is_empty(), "no terminal claimed for A");
    assert_eq!(
        runner.step(NOW + 70),
        StepOutcome::Finished(State::Inconclusive)
    );
    assert_eq!(runner.dispatcher().dispatched().len(), 1, "no new dispatch");
    assert_eq!(
        runner
            .admission()
            .ledger(runner.ticket().expect("ticket"))
            .expect("ledger")
            .unresolved(),
        vec![a]
    );
    // Evidence landing later reconciles A; the experiment stays terminal.
    assert!(runner.poll_unresolved(NOW + 500).is_empty());
    assert_eq!(runner.poll_unresolved(NOW + 1_000), vec![a]);
    let report = runner.report();
    assert!(report.unresolved.is_empty());
    assert_eq!(report.residual_exposure.attempts, 0);
    assert_eq!(report.state, State::Inconclusive);
    assert_eq!(runner.records()[0].native_usage, Some(usage(1_000, 300)));
}

/// The previous reading the replay compares against.
struct Last {
    previous: i64,
    reset_at: Option<i64>,
    plan_label: Option<String>,
    source: String,
}

/// A test-local mirror of E4's qualification rules over raw readings —
/// a FIXTURE evidence feed, not the real `Calibrate` unit.
struct Replay {
    lag_declared: bool,
    last: Option<Last>,
}

impl Replay {
    fn new(lag_declared: bool) -> Self {
        Self {
            lag_declared,
            last: None,
        }
    }
}

impl EvidenceFeed for Replay {
    fn evaluate(&mut self, outcome: &DispatchOutcome) -> EvidenceReport {
        // The replay mirrors E4's qualification VERDICTS only: it qualifies
        // no quota movement (unknown, never zero), so `run_replay`'s plan
        // pins no quota threshold — the threshold has its own detector,
        // `q28_a_quota_movement_past_the_threshold_stops_measured_after_evidence`.
        let verdict = |verdict| EvidenceReport {
            verdict,
            interval_width_ppm: None,
            quota_movement_permille: None,
        };
        for reading in &outcome.meter {
            if reading.coverage_complete != Some(true) {
                return verdict(EvidenceVerdict::Contaminated(
                    ContaminationFinding::IncompleteCoverage,
                ));
            }
            let Some(raw) = reading.raw_value.as_deref() else {
                continue;
            };
            let value: i64 = raw.parse().expect("integer fixture readings");
            if let Some(Last {
                previous,
                reset_at,
                plan_label,
                source,
            }) = &self.last
            {
                let cause = if reading.reset_at != *reset_at {
                    Some(RegimeCause::Reset)
                } else if reading.plan_label != *plan_label {
                    Some(RegimeCause::PlanChange)
                } else if reading.source_kind != *source {
                    Some(RegimeCause::SourceChange)
                } else if value < *previous {
                    Some(RegimeCause::NegativeDelta)
                } else {
                    None
                };
                if let Some(cause) = cause {
                    return verdict(EvidenceVerdict::RegimeChange(cause));
                }
                if value > *previous && reading.facts_in_step == 0 {
                    return verdict(EvidenceVerdict::Contaminated(
                        ContaminationFinding::UnexplainedMovement,
                    ));
                }
            }
            self.last = Some(Last {
                previous: value,
                reset_at: reading.reset_at,
                plan_label: reading.plan_label.clone(),
                source: reading.source_kind.clone(),
            });
        }
        if self.lag_declared {
            verdict(EvidenceVerdict::Ok)
        } else {
            verdict(EvidenceVerdict::UnknownLag)
        }
    }
}

/// E4's `reading(at, raw, step)` shape: codex header percent, plan `pro`,
/// reset epoch 1 000 000.
fn reading(at: i64, raw: &str, facts: u32) -> MeterReading {
    MeterReading {
        observed_at_ms: at * 1_000,
        raw_value: Some(raw.to_string()),
        reset_at: Some(1_000_000),
        plan_label: Some("pro".to_string()),
        source_kind: "header".to_string(),
        facts_in_step: facts,
        coverage_complete: Some(true),
        clipped: false,
    }
}

fn moved(mut reading: MeterReading) -> MeterReading {
    reading.reset_at = Some(2_000_000);
    reading
}

fn max(mut reading: MeterReading) -> MeterReading {
    reading.plan_label = Some("max".to_string());
    reading
}

fn sse(mut reading: MeterReading) -> MeterReading {
    reading.source_kind = "sse".to_string();
    reading
}

fn with_meter(model: &str, meter: Vec<MeterReading>) -> FixtureResponse {
    FixtureResponse {
        meter,
        ..FixtureResponse::clean(model)
    }
}

/// E4's `settling_series`: a quiet baseline, five busy steps, then five
/// REPEATED UNCHANGED readings with no facts.
fn settling_series() -> Vec<MeterReading> {
    let mut rows = vec![reading(0, "10", 0)];
    for i in 1..=5_i64 {
        rows.push(reading(i * 600, &(10 + i).to_string(), 2));
    }
    for i in 6..=10_i64 {
        rows.push(reading(i * 600, "15", 0));
    }
    rows
}

/// One Q14 leg: the cause, the per-attempt readings, the served model
/// per attempt, and the attempts dispatched before the stop.
type Leg = (
    RegimeCause,
    Vec<Vec<MeterReading>>,
    Vec<Option<&'static str>>,
    u32,
);

fn run_replay(
    lag_declared: bool,
    script: Vec<Vec<MeterReading>>,
    served: Vec<Option<&str>>,
) -> FixtureRunner<Replay> {
    // The replay qualifies verdicts, not quota movement (see `Replay`), so
    // its plan pins no quota threshold for the runner to hold against one.
    let mut plan = fixture_plan(NOW);
    plan.quota_threshold_permille = None;
    let model = plan.model.clone();
    let responses = script
        .into_iter()
        .enumerate()
        .map(|(index, meter)| {
            let mut response = with_meter(&model, meter);
            if let Some(Some(other)) = served.get(index) {
                response.served_model = Some((*other).to_string());
            }
            response
        })
        .collect();
    let mut runner = runner_with(plan, responses, Replay::new(lag_declared));
    for at in 0..12 {
        if let StepOutcome::Finished(_) = runner.step(NOW + at) {
            break;
        }
    }
    runner
}

/// Q12–Q14 replayed through the runner with E4's raw reading values: an
/// unknown lag stops `missing_evidence` (inconclusive) however long the
/// meter sits unchanged; contamination aborts; a reset, plan, source or
/// model change or a negative delta aborts with a new segment required.
/// Nothing is ever publishable.
///
/// SABOTAGE ARM: continue dispatching on `contaminated` (fall through the
/// `UnexplainedMovement` arm of `Runner::apply_verdict`) — the Q13 leg
/// dispatches past the movement and reds.
#[test]
fn q12_q13_q14_replayed_through_the_runner_stop_on_unknown_lag_contamination_and_regime_change() {
    // Q12: the whole settling series, lag unknown.
    let runner = run_replay(false, vec![settling_series()], Vec::new());
    let report = runner.report();
    assert_eq!(report.stop, Some(StopReason::MissingEvidence));
    assert_eq!(report.state, State::Inconclusive);
    assert_eq!(report.dispatched, 1);
    assert!(!report.publishable);
    assert_eq!(
        runner.records()[0].verdict,
        Some(EvidenceVerdict::UnknownLag)
    );
    // The same series under a declared contract qualifies, and the runner
    // keeps measuring (no bound yet, so another request may narrow it).
    let runner = run_replay(true, vec![settling_series()], Vec::new());
    assert!(runner.report().dispatched > 1);
    assert_eq!(runner.records()[0].verdict, Some(EvidenceVerdict::Ok));

    // Q13: the meter moves 15 → 17 in steps with no fact at all.
    let mut script: Vec<Vec<MeterReading>> = vec![vec![reading(0, "10", 0), reading(600, "11", 2)]];
    for i in 2..=5_i64 {
        script.push(vec![reading(i * 600, &(10 + i).to_string(), 2)]);
    }
    script.push(vec![
        reading(6 * 600, "15", 0),
        reading(7 * 600, "15", 0),
        reading(8 * 600, "17", 0),
        reading(9 * 600, "17", 0),
        reading(10 * 600, "17", 0),
    ]);
    let runner = run_replay(true, script, Vec::new());
    let report = runner.report();
    assert_eq!(report.stop, Some(StopReason::UnexplainedMovement));
    assert_eq!(report.state, State::Aborted);
    assert_eq!(report.dispatched, 6, "nothing after the contaminated step");
    assert_eq!(runner.dispatcher().dispatched().len(), 6);
    assert!(!report.publishable);
    // A missing request (coverage not reported) contaminates too.
    let mut uncovered = reading(600, "11", 2);
    uncovered.coverage_complete = None;
    let runner = run_replay(true, vec![vec![reading(0, "10", 0), uncovered]], Vec::new());
    assert_eq!(runner.report().state, State::Aborted);
    assert_eq!(runner.report().dispatched, 1);

    // Q14: each regime change aborts with a new segment required.
    let legs: Vec<Leg> = vec![
        (
            RegimeCause::Reset,
            vec![
                vec![reading(0, "10", 0), reading(600, "12", 1)],
                vec![{
                    let mut clipped = reading(1_200, "13", 1);
                    clipped.clipped = true;
                    clipped
                }],
                vec![reading(1_800, "14", 1)],
                vec![moved(reading(2_400, "2", 1))],
            ],
            Vec::new(),
            4,
        ),
        (
            RegimeCause::PlanChange,
            vec![
                vec![moved(reading(3_000, "3", 0))],
                vec![moved(max(reading(3_600, "4", 1)))],
            ],
            Vec::new(),
            2,
        ),
        (
            RegimeCause::NegativeDelta,
            vec![
                vec![moved(max(reading(4_800, "6", 0)))],
                vec![moved(max(reading(5_400, "7", 1)))],
                vec![moved(max(reading(6_000, "6", 1)))],
            ],
            Vec::new(),
            3,
        ),
        (
            RegimeCause::SourceChange,
            vec![
                vec![moved(max(reading(6_000, "6", 0)))],
                vec![moved(sse(max(reading(6_600, "8", 1))))],
            ],
            Vec::new(),
            2,
        ),
        (
            RegimeCause::ModelChange,
            vec![
                vec![moved(max(reading(4_200, "5", 0)))],
                vec![moved(max(reading(4_800, "6", 1)))],
            ],
            vec![None, Some("fixture-model-2")],
            2,
        ),
    ];
    for (cause, script, served, dispatched) in legs {
        let runner = run_replay(true, script, served);
        let report = runner.report();
        assert_eq!(
            report.stop,
            Some(StopReason::RegimeChange),
            "{}",
            cause.as_str()
        );
        assert_eq!(report.state, State::Aborted, "{}", cause.as_str());
        assert!(report.new_segment_required, "{}", cause.as_str());
        assert_eq!(report.dispatched, dispatched, "{}", cause.as_str());
        assert!(!report.publishable);
        if cause != RegimeCause::ModelChange {
            assert_eq!(
                runner.records().last().and_then(|record| record.verdict),
                Some(EvidenceVerdict::RegimeChange(cause))
            );
        }
        // The aborted segment never resumes: a restart of a terminal
        // experiment is refused, so the next run needs a new segment.
        let mut experiment = runner.experiment().clone();
        assert!(experiment.resume_after_restart(NOW + 99).is_err());
    }
}

/// The kept exposure of one fixture-plan attempt: the 4 000-token input
/// ceiling plus the 64-token output limit.
const ONE_ATTEMPT: ExposureSum = ExposureSum {
    attempts: 1,
    input_tokens: 4_000,
    output_tokens: 64,
};

/// An attempt whose evidence lands WITHOUT every native usage class — no
/// usage at all, or one unreported class — is accounting-unresolved: it
/// keeps its reservation and residual exposure, the entitlement is NOT
/// released, the report lists it under `unknown_usage`, and nothing is
/// counted as an observed zero. The run stops `missing_evidence`.
///
/// SABOTAGE ARM: restore `Settled(outcome.native_usage.unwrap_or_default())`
/// in `Runner::absorb` (without the unresolved bookkeeping) — the attempt
/// leaves `unresolved`, and this reds.
#[test]
fn an_attempt_whose_native_usage_is_unknown_stays_unresolved_with_its_exposure_and_is_never_counted_as_zero(
) {
    let partial = ObservedUsage {
        fresh_input: Some(1_000),
        cache_write: None,
        cache_read: Some(0),
        output: Some(16),
    };
    for reported in [None, Some(partial)] {
        let plan = fixture_plan(NOW);
        let model = plan.model.clone();
        let entitlement = plan.physical_entitlement_id.clone();
        let mut runner = runner_with(
            plan,
            vec![FixtureResponse {
                usage: reported,
                ..FixtureResponse::clean(&model)
            }],
            ScriptedEvidence::default(),
        );
        let StepOutcome::Dispatched(a) = runner.step(NOW) else {
            panic!("{reported:?}: A dispatched");
        };
        let report = runner.report();
        assert_eq!(
            report.stop,
            Some(StopReason::MissingEvidence),
            "{reported:?}"
        );
        assert_eq!(report.state, State::Inconclusive, "{reported:?}");
        assert_eq!(report.unresolved, vec![a], "{reported:?}: kept unresolved");
        assert_eq!(
            report.unknown_usage,
            vec![a],
            "{reported:?}: the unknown shows"
        );
        assert_eq!(
            report.residual_exposure, ONE_ATTEMPT,
            "{reported:?}: the reserved exposure is kept"
        );
        assert!(!report.publishable);
        let records = runner.records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].resolution, AttemptResolution::UsageUnknown);
        assert_eq!(records[0].native_usage, reported, "never rewritten as zero");
        let ticket = runner.ticket().expect("ticket").clone();
        let ledger = runner.admission().ledger(&ticket).expect("ledger");
        assert_eq!(
            *ledger.observed(),
            ClassTokens::default(),
            "{reported:?}: nothing folded as an observed zero"
        );
        assert_eq!(ledger.unresolved(), vec![a]);
        assert_eq!(ledger.unknown_usage_attempts(), 1);
        // The entitlement stays held: no release, no second experiment.
        assert_eq!(
            runner.admission().release(&ticket),
            Err(AdmissionRefusal::PriorAttemptUnresolved)
        );
        assert!(unreleased_holders(runner.admission()).contains(&entitlement));
        let mut other = fixture_plan(NOW);
        other.experiment_id = "exp-fixture-2".to_string();
        assert_eq!(
            runner
                .admission()
                .admit(&other, SegmentId(1), GENERATION, NOW + 1),
            Err(CalibrationError::AdmissionRefused(
                AdmissionRefusal::EntitlementBusy
            ))
        );
        assert_eq!(
            runner.step(NOW + 1),
            StepOutcome::Finished(State::Inconclusive)
        );
        assert_eq!(runner.dispatcher().dispatched().len(), 1, "no new dispatch");
        // No later evidence: nothing is released.
        assert!(runner.poll_unresolved(NOW + 10_000).is_empty());
        assert_eq!(runner.report().unresolved, vec![a]);
        assert_eq!(runner.report().residual_exposure, ONE_ATTEMPT);
    }
}

/// A test-local dispatcher that sends NOTHING — the shape `throttle-rc`'s
/// `NoLiveDispatch` answers: every dispatch is `NotDispatched`.
#[derive(Default)]
struct NeverSends {
    asked: u32,
}

impl ProbeDispatcher for NeverSends {
    fn dispatch(&mut self, attempt: AdmittedAttempt) -> DispatchOutcome {
        self.asked += 1;
        DispatchOutcome {
            attempt: attempt.attempt(),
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
                attempt: attempt.attempt(),
            }),
        }
    }

    fn poll(&mut self, _attempt: AttemptId, _now_ms: i64) -> Option<DispatchOutcome> {
        None
    }

    fn request_native_cancel(&mut self, _attempt: AttemptId) -> NativeCancel {
        NativeCancel::NotInFlight
    }
}

/// A dispatch that never went out FAILS the run: the record says
/// `not_dispatched` (never `settled`), nothing is counted as dispatched or
/// observed, the reservation is released while the admitted request stays
/// spent, and the experiment ends `failed` — not `inconclusive` on
/// `missing_evidence`.
///
/// SABOTAGE ARM: drop the `NotDispatched` arm of `Runner::absorb` — the
/// attempt settles as a zero-usage attempt, the run ends `inconclusive`,
/// and this reds.
#[test]
fn a_dispatch_that_never_went_out_fails_the_run_and_is_never_a_settled_zero_usage_attempt() {
    let plan = fixture_plan(NOW);
    let entitlement = plan.physical_entitlement_id.clone();
    let mut runner = Runner::new(
        plan,
        FixtureAdmission::new(GENERATION, 1_000),
        NeverSends::default(),
        ScriptedEvidence::default(),
        Vec::new(),
    );
    runner.start(GENERATION, NOW).expect("the fixture admits");
    let StepOutcome::Failed(failure) = runner.step(NOW) else {
        panic!("a dispatch that never went out fails the run");
    };
    assert!(matches!(
        failure,
        RunFailure::NotDispatched(TransitionRefused::AttemptReused { .. })
    ));
    assert_eq!(failure.as_str(), "not_dispatched");
    let report = runner.report();
    assert_eq!(report.state, State::Failed);
    assert_eq!(report.failure, Some(failure));
    assert_eq!(
        report.stop, None,
        "a failure is not a PRD §7 stop condition"
    );
    assert_eq!(report.dispatched, 0, "nothing went upstream");
    assert!(report.unresolved.is_empty());
    assert!(report.unknown_usage.is_empty());
    assert_eq!(report.residual_exposure, ExposureSum::default());
    assert!(!report.publishable);
    let records = runner.records();
    assert_eq!(records.len(), 1, "the refused attempt is kept");
    assert_eq!(records[0].resolution, AttemptResolution::NotDispatched);
    assert!(records
        .iter()
        .all(|record| record.resolution != AttemptResolution::Settled));
    assert_eq!(records[0].native_usage, None);
    assert_eq!(records[0].verdict, None);
    let ticket = runner.ticket().expect("ticket").clone();
    let ledger = runner.admission().ledger(&ticket).expect("ledger");
    assert_eq!(
        ledger.requests_spent(),
        1,
        "the admitted request stays spent"
    );
    assert!(ledger.in_flight().is_none());
    assert_eq!(
        *ledger.observed(),
        ClassTokens::default(),
        "no usage counted"
    );
    assert!(
        unreleased_holders(runner.admission()).is_empty(),
        "nothing in flight: the entitlement is released"
    );
    assert_eq!(runner.step(NOW + 1), StepOutcome::Finished(State::Failed));
    assert_eq!(runner.admission().admitted().len(), 1, "never retried");
    assert_eq!(runner.dispatcher().asked, 1);
    assert!(!unreleased_holders(runner.admission()).contains(&entitlement));
}

/// A plan requiring verified served-model identity is publishable only when
/// EVERY attempt of the segment carried the provider's served-model report:
/// an unreported earlier attempt is never vouched for by a reported last
/// one (PRD §7).
///
/// SABOTAGE ARM: evaluate `publication_allowed` on the LAST record only in
/// `Runner::report` — the unreported-then-reported leg reads publishable,
/// and this reds.
#[test]
fn a_verified_served_model_plan_is_publishable_only_when_every_attempt_of_the_segment_reported_it()
{
    let mut plan = fixture_plan(NOW);
    plan.require_verified_served_model = true;
    let model = plan.model.clone();
    let narrowing = || {
        ScriptedEvidence::new(vec![
            EvidenceReport {
                interval_width_ppm: Some(400_000),
                ..EvidenceReport::OK_UNBOUNDED
            },
            EvidenceReport {
                interval_width_ppm: Some(40_000),
                ..EvidenceReport::OK_UNBOUNDED
            },
        ])
    };
    for (first_served, publishable) in [(None, false), (Some(model.clone()), true)] {
        let mut runner = runner_with(
            plan.clone(),
            vec![
                FixtureResponse {
                    served_model: first_served.clone(),
                    ..FixtureResponse::clean(&model)
                },
                FixtureResponse::clean(&model),
            ],
            narrowing(),
        );
        assert!(matches!(runner.step(NOW), StepOutcome::Dispatched(_)));
        assert!(matches!(runner.step(NOW + 1), StepOutcome::Dispatched(_)));
        let report = runner.report();
        assert_eq!(report.state, State::Complete, "{first_served:?}");
        assert_eq!(report.stop, Some(StopReason::PrecisionReached));
        let records = runner.records();
        assert_eq!(records.len(), 2);
        assert_eq!(records[0].served_model, first_served);
        assert_eq!(records[1].served_model.as_deref(), Some(model.as_str()));
        assert_eq!(report.publishable, publishable, "{first_served:?}");
    }
}

/// A provider refusal (PRD §7's `auth_or_rate_refusal` stop) that reported
/// NO usage served nothing: the run stops `auth_or_rate_refusal` and ends
/// `aborted`, nothing further is dispatched, the record says
/// `provider_refused`, the reservation is released with no usage counted
/// (listed as refused, never as an observed zero) while the request stays
/// spent, and the entitlement is released — whether the refusal answers at
/// dispatch or lands on a later poll. A refusal that reported only SOME
/// usage classes keeps its accounting unresolved and the entitlement held,
/// like any other unknown usage.
///
/// SABOTAGE ARM: drop the no-usage refusal branch of
/// `Runner::reconcile_evidence` (the refusal is then handed over as
/// `Settled(UNREPORTED)`) — the attempt is held unresolved with no path to
/// reconcile it, the entitlement stays busy, and this reds.
#[test]
fn a_provider_refusal_with_no_usage_stops_auth_or_rate_refusal_and_releases_the_entitlement() {
    for refusal in [ProviderRefusal::Authentication, ProviderRefusal::Rate] {
        for completes_at in [None, Some(NOW + 5)] {
            let leg = format!("{refusal:?} completes_at {completes_at:?}");
            let plan = fixture_plan(NOW);
            let model = plan.model.clone();
            let entitlement = plan.physical_entitlement_id.clone();
            let mut runner = runner_with(
                plan,
                vec![FixtureResponse {
                    usage: None,
                    served_model: None,
                    completes_at_ms: completes_at,
                    refused: Some(refusal),
                    ..FixtureResponse::clean(&model)
                }],
                ScriptedEvidence::default(),
            );
            let StepOutcome::Dispatched(a) = runner.step(NOW) else {
                panic!("{leg}: A dispatched");
            };
            if completes_at.is_some() {
                assert_eq!(runner.step(NOW + 1), StepOutcome::Waiting(a), "{leg}");
                assert_eq!(
                    runner.step(NOW + 5),
                    StepOutcome::Stopped(StopReason::AuthOrRateRefusal),
                    "{leg}"
                );
            }
            let report = runner.report();
            assert_eq!(report.stop, Some(StopReason::AuthOrRateRefusal), "{leg}");
            assert_eq!(report.state, State::Aborted, "{leg}");
            assert_eq!(report.failure, None, "{leg}: a stop, not a failure");
            assert_eq!(report.dispatched, 1, "{leg}");
            assert!(report.unresolved.is_empty(), "{leg}: nothing held");
            assert!(report.unknown_usage.is_empty(), "{leg}: not an unknown");
            assert_eq!(
                report.residual_exposure,
                ExposureSum::default(),
                "{leg}: the reservation is released"
            );
            assert!(!report.publishable, "{leg}");
            let records = runner.records();
            assert_eq!(records.len(), 1, "{leg}");
            assert_eq!(
                records[0].resolution,
                AttemptResolution::ProviderRefused,
                "{leg}"
            );
            assert_eq!(records[0].native_usage, None, "{leg}: never zero");
            let ticket = runner.ticket().expect("ticket").clone();
            let ledger = runner.admission().ledger(&ticket).expect("ledger");
            assert_eq!(
                *ledger.observed(),
                ClassTokens::default(),
                "{leg}: nothing counted"
            );
            assert_eq!(ledger.provider_refused(), vec![a], "{leg}: listed refused");
            assert!(ledger.unresolved().is_empty(), "{leg}");
            assert_eq!(ledger.requests_spent(), 1, "{leg}: the request is spent");
            // No further dispatch, and the entitlement is free for the next
            // experiment.
            assert_eq!(
                runner.step(NOW + 10),
                StepOutcome::Finished(State::Aborted),
                "{leg}"
            );
            assert_eq!(runner.dispatcher().dispatched().len(), 1, "{leg}");
            assert!(
                !unreleased_holders(runner.admission()).contains(&entitlement),
                "{leg}: the entitlement is released"
            );
            let mut other = fixture_plan(NOW);
            other.experiment_id = "exp-fixture-2".to_string();
            assert!(
                runner
                    .admission()
                    .admit(&other, SegmentId(1), GENERATION, NOW + 11)
                    .is_ok(),
                "{leg}: the next experiment on the entitlement is admitted"
            );
        }
    }

    // A refusal reporting only some classes: accounting unresolved.
    let plan = fixture_plan(NOW);
    let model = plan.model.clone();
    let entitlement = plan.physical_entitlement_id.clone();
    let mut runner = runner_with(
        plan,
        vec![FixtureResponse {
            usage: Some(ObservedUsage {
                fresh_input: Some(1_000),
                cache_write: None,
                cache_read: Some(0),
                output: Some(0),
            }),
            served_model: None,
            refused: Some(ProviderRefusal::Rate),
            ..FixtureResponse::clean(&model)
        }],
        ScriptedEvidence::default(),
    );
    let StepOutcome::Dispatched(a) = runner.step(NOW) else {
        panic!("A dispatched");
    };
    let report = runner.report();
    assert_eq!(report.stop, Some(StopReason::AuthOrRateRefusal));
    assert_eq!(report.state, State::Aborted);
    assert_eq!(report.unresolved, vec![a]);
    assert_eq!(report.unknown_usage, vec![a]);
    assert_eq!(report.residual_exposure, ONE_ATTEMPT);
    assert_eq!(
        runner.records()[0].resolution,
        AttemptResolution::UsageUnknown
    );
    let ticket = runner.ticket().expect("ticket").clone();
    assert!(runner
        .admission()
        .ledger(&ticket)
        .expect("ledger")
        .provider_refused()
        .is_empty());
    assert_eq!(
        runner.admission().release(&ticket),
        Err(AdmissionRefusal::PriorAttemptUnresolved)
    );
    assert!(unreleased_holders(runner.admission()).contains(&entitlement));
}

/// Q28, the hard total-token bound ENFORCED (E5 review round 3): a bound
/// below one attempt's reserved exposure (the fixture plan's 4 000-token
/// input ceiling plus its 64-token output limit) is refused
/// `hard_bound_below_exposure` before anything is admitted or dispatched. A
/// bound that covers the exposure validates and is listed among the hard
/// controls, the admission's ledger holds every reservation to it, and that
/// ledger refuses an exposure past it `total_token_bound` before dispatch.
///
/// SABOTAGE ARMS: drop the `hard_bound_below_exposure` check in
/// `ExperimentPlan::validate` — the 100-token plan starts and this reds;
/// drop `.with_total_token_bound(..)` in `FixtureAdmission::admit` — the
/// admission's ledger holds no bound and this reds.
#[test]
fn q28_a_hard_total_token_bound_below_one_attempts_exposure_never_dispatches_and_the_reservation_keeps_it(
) {
    for bound in [100, 4_063] {
        let mut plan = fixture_plan(NOW);
        plan.adapter.output_limit = OutputLimitSemantics::IncludesHiddenAccounting;
        plan.hard_total_token_bound = Some(bound);
        assert_eq!(
            plan.validate(NOW),
            Err(PlanRefusal::HardBoundBelowExposure),
            "{bound}"
        );
        let model = plan.model.clone();
        let mut runner = Runner::new(
            plan,
            FixtureAdmission::new(GENERATION, 1_000),
            FixtureDispatcher::new(&model, Vec::new()),
            ScriptedEvidence::default(),
            Vec::new(),
        );
        assert_eq!(
            runner.start(GENERATION, NOW),
            Err(CalibrationError::PlanRefused(
                PlanRefusal::HardBoundBelowExposure
            )),
            "{bound}"
        );
        assert_eq!(runner.experiment().state(), State::Draft, "{bound}");
        assert_eq!(runner.step(NOW), StepOutcome::NotStarted, "{bound}");
        assert!(runner.admission().admitted().is_empty(), "{bound}");
        assert!(
            runner.dispatcher().dispatched().is_empty(),
            "{bound}: nothing dispatched"
        );
        assert!(unreleased_holders(runner.admission()).is_empty(), "{bound}");
    }
    assert_eq!(
        PlanRefusal::HardBoundBelowExposure.as_str(),
        "hard_bound_below_exposure"
    );

    // A bound that covers one attempt's exposure is a kept HARD control.
    let mut plan = fixture_plan(NOW);
    plan.hard_total_token_bound = Some(4_064);
    assert_eq!(plan.validate(NOW), Ok(()));
    assert!(plan
        .hard_controls()
        .contains(&HardControl::TotalTokenBound(4_064)));
    let exposure = plan.attempt_exposure();
    let budgets = plan.budgets;
    let mut runner = runner_with(plan, Vec::new(), ScriptedEvidence::default());
    for at in 0..3 {
        assert!(matches!(runner.step(NOW + at), StepOutcome::Dispatched(_)));
    }
    let ticket = runner.ticket().expect("ticket").clone();
    let ledger = runner.admission().ledger(&ticket).expect("ledger");
    assert_eq!(
        ledger.total_token_bound(),
        Some(4_064),
        "the admission holds every reservation to the plan's bound"
    );
    assert_eq!(ledger.requests_spent(), 3);
    // The reservation the boundary makes refuses an exposure past the bound
    // before dispatch, and spends nothing.
    let mut tight = BudgetLedger::new(budgets).with_total_token_bound(Some(4_063));
    assert_eq!(
        tight.reserve(AttemptId(1), exposure, false),
        Err(BudgetRefusal::TotalTokenBound)
    );
    assert_eq!(tight.requests_spent(), 0);
}

/// Q28's measured quota threshold ENFORCED (E5 review round 3): after
/// evidence the runner holds the plan's quota threshold (the fixture plan's
/// 50 ‰) against the movement the evidence feed qualified. A movement under
/// it keeps measuring; one at or past it stops `quota_threshold` and ends
/// `inconclusive` — labelled `measured` (the one attempt that was in flight
/// is its possible overshoot, and no hard bound on hidden charge is
/// claimed) — and nothing further is dispatched. A plan that pins a
/// threshold stops `missing_evidence` when the feed qualified no movement:
/// an unknown is never read as zero. A plan with no threshold keeps
/// measuring on the same evidence.
///
/// SABOTAGE ARM: drop the quota-threshold arm of `Runner::apply_verdict` —
/// the 60 ‰ movement is ignored, a third attempt is dispatched, and this
/// reds.
#[test]
fn q28_a_quota_movement_past_the_threshold_stops_measured_after_evidence() {
    let moved = |permille: Option<u32>| EvidenceReport {
        quota_movement_permille: permille,
        ..EvidenceReport::OK_UNBOUNDED
    };
    let plan = fixture_plan(NOW);
    assert_eq!(plan.quota_threshold_permille, Some(50));
    assert!(plan
        .measured_thresholds()
        .contains(&MeasuredThreshold::QuotaMovement(50)));
    let mut runner = runner_with(
        plan.clone(),
        Vec::new(),
        ScriptedEvidence::new(vec![moved(Some(20)), moved(Some(60))]),
    );
    assert!(matches!(runner.step(NOW), StepOutcome::Dispatched(_)));
    assert_eq!(
        runner.report().stop,
        None,
        "20 permille is under the threshold: measuring continues"
    );
    assert!(matches!(runner.step(NOW + 1), StepOutcome::Dispatched(_)));
    let report = runner.report();
    assert_eq!(report.stop, Some(StopReason::QuotaThreshold));
    assert_eq!(report.state, State::Inconclusive);
    assert_eq!(report.failure, None, "a measured stop, not a failure");
    assert_eq!(report.dispatched, 2);
    assert!(!report.publishable);
    let overshoot = report.overshoot.expect("ledger");
    assert_eq!(overshoot.label, BoundLabel::Measured);
    assert_eq!(overshoot.hidden_charge, HiddenCharge::UnknownCoefficient);
    assert_eq!(StopReason::QuotaThreshold.as_str(), "quota_threshold");
    assert_eq!(
        runner.step(NOW + 2),
        StepOutcome::Finished(State::Inconclusive)
    );
    assert_eq!(
        runner.dispatcher().dispatched().len(),
        2,
        "nothing after the crossing"
    );

    // A pinned threshold with no qualified movement: missing evidence.
    let mut unknown = runner_with(plan, Vec::new(), ScriptedEvidence::new(vec![moved(None)]));
    assert!(matches!(unknown.step(NOW), StepOutcome::Dispatched(_)));
    let report = unknown.report();
    assert_eq!(report.stop, Some(StopReason::MissingEvidence));
    assert_eq!(report.state, State::Inconclusive);
    assert_eq!(
        unknown.step(NOW + 1),
        StepOutcome::Finished(State::Inconclusive)
    );
    assert_eq!(unknown.dispatcher().dispatched().len(), 1);

    // No threshold pinned: the same evidence never stops the run.
    let mut free = fixture_plan(NOW);
    free.quota_threshold_permille = None;
    assert!(!free
        .measured_thresholds()
        .iter()
        .any(|threshold| matches!(threshold, MeasuredThreshold::QuotaMovement(_))));
    let mut runner = runner_with(
        free,
        Vec::new(),
        ScriptedEvidence::new(vec![moved(None), moved(Some(900))]),
    );
    for at in 0..3 {
        assert!(matches!(runner.step(NOW + at), StepOutcome::Dispatched(_)));
    }
    assert_eq!(runner.report().stop, None);
}

/// A test-local boundary that admits a plan through the fixture but answers
/// every pre-dispatch check with one fixed refusal — the shape of a live
/// boundary whose own view of the plan (its adapter's output limit, its
/// hard bound) refuses the next attempt after admission.
struct RefusingBoundary {
    fixture: FixtureAdmission,
    refusal: AdmissionRefusal,
}

impl ExperimentAdmission for RefusingBoundary {
    fn admit(
        &self,
        plan: &ExperimentPlan,
        segment: SegmentId,
        generation: WriterGeneration,
        now_ms: i64,
    ) -> Result<AdmissionTicket, CalibrationError> {
        self.fixture.admit(plan, segment, generation, now_ms)
    }

    fn check_before_dispatch(
        &self,
        _ticket: &AdmissionTicket,
        _profile: ProbeProfile,
        _now_ms: i64,
    ) -> PreDispatch {
        PreDispatch::Refused(self.refusal)
    }

    fn commit_cancel(&self, ticket: &AdmissionTicket, now_ms: i64) -> CancelCommit {
        self.fixture.commit_cancel(ticket, now_ms)
    }

    fn reconcile(
        &self,
        ticket: &AdmissionTicket,
        attempt: AttemptId,
        terminal: AttemptTerminal,
    ) -> Reconciled {
        self.fixture.reconcile(ticket, attempt, terminal)
    }

    fn ledger(&self, ticket: &AdmissionTicket) -> Option<BudgetLedger> {
        self.fixture.ledger(ticket)
    }

    fn release(&self, ticket: &AdmissionTicket) -> Result<(), AdmissionRefusal> {
        self.fixture.release(ticket)
    }
}

/// A plan whose output nothing bounds — an adapter that sends no
/// output-limit parameter, or no limit pinned — is refused
/// `unbounded_output` BEFORE admission (E5 review round 3): by `validate`,
/// by the fixture admission and by `Runner::start`, so it never takes the
/// entitlement and never sits `running` answering `Refused`. Should a
/// boundary still refuse an admitted attempt with a refusal that can never
/// clear (`unbounded_output`, `total_token_bound`), the run FAILS
/// (`failed`, `RunFailure::AdmissionRefused`, no stop word) and releases
/// the entitlement; only `prior_attempt_unresolved` is a wait.
///
/// SABOTAGE ARMS: drop the `unbounded_output` check in
/// `ExperimentPlan::validate` — the plans are admitted and this reds;
/// answer every `PreDispatch::Refused` with `StepOutcome::Refused` in
/// `Runner::step` — the admitted run stays `running` holding the
/// entitlement, and this reds.
#[test]
fn an_unbounded_output_plan_is_refused_before_admission_and_a_permanent_boundary_refusal_fails_and_releases(
) {
    let mut not_supported = fixture_plan(NOW);
    not_supported.adapter.output_limit = OutputLimitSemantics::NotSupported;
    let mut no_limit = fixture_plan(NOW);
    no_limit.output_limit_tokens = None;
    for plan in [not_supported, no_limit] {
        let leg = format!(
            "{} / {:?}",
            plan.adapter.output_limit.as_str(),
            plan.output_limit_tokens
        );
        assert_eq!(
            plan.validate(NOW),
            Err(PlanRefusal::UnboundedOutput),
            "{leg}"
        );
        let fixture = FixtureAdmission::new(GENERATION, 1_000);
        assert_eq!(
            fixture.admit(&plan, SegmentId(1), GENERATION, NOW),
            Err(CalibrationError::PlanRefused(PlanRefusal::UnboundedOutput)),
            "{leg}"
        );
        assert!(
            unreleased_holders(&fixture).is_empty(),
            "{leg}: the entitlement is never taken"
        );
        let model = plan.model.clone();
        let mut runner = Runner::new(
            plan,
            FixtureAdmission::new(GENERATION, 1_000),
            FixtureDispatcher::new(&model, Vec::new()),
            ScriptedEvidence::default(),
            Vec::new(),
        );
        assert_eq!(
            runner.start(GENERATION, NOW),
            Err(CalibrationError::PlanRefused(PlanRefusal::UnboundedOutput)),
            "{leg}"
        );
        assert_eq!(runner.experiment().state(), State::Draft, "{leg}");
        assert_eq!(runner.step(NOW), StepOutcome::NotStarted, "{leg}");
        assert!(runner.dispatcher().dispatched().is_empty(), "{leg}");
        assert!(unreleased_holders(runner.admission()).is_empty(), "{leg}");
    }
    assert_eq!(PlanRefusal::UnboundedOutput.as_str(), "unbounded_output");

    // The boundary's defence: a refusal that can never clear fails the run
    // and frees the entitlement; nothing is dispatched.
    assert!(AdmissionRefusal::PriorAttemptUnresolved.is_transient());
    for refusal in [
        AdmissionRefusal::UnboundedOutput,
        AdmissionRefusal::TotalTokenBound,
    ] {
        assert!(!refusal.is_transient(), "{}", refusal.as_str());
        let plan = fixture_plan(NOW);
        let entitlement = plan.physical_entitlement_id.clone();
        let model = plan.model.clone();
        let mut runner = Runner::new(
            plan,
            RefusingBoundary {
                fixture: FixtureAdmission::new(GENERATION, 1_000),
                refusal,
            },
            FixtureDispatcher::new(&model, Vec::new()),
            ScriptedEvidence::default(),
            Vec::new(),
        );
        runner
            .start(GENERATION, NOW)
            .expect("the fixture admits the bounded plan");
        assert!(unreleased_holders(&runner.admission().fixture).contains(&entitlement));
        let failure = RunFailure::AdmissionRefused(refusal);
        assert_eq!(runner.step(NOW), StepOutcome::Failed(failure));
        assert_eq!(failure.as_str(), refusal.as_str());
        let report = runner.report();
        assert_eq!(report.state, State::Failed, "{}", refusal.as_str());
        assert_eq!(report.failure, Some(failure));
        assert_eq!(report.stop, None, "a failure is not a PRD §7 stop");
        assert_eq!(report.dispatched, 0);
        assert!(!report.publishable);
        assert!(runner.dispatcher().dispatched().is_empty());
        assert!(
            unreleased_holders(&runner.admission().fixture).is_empty(),
            "{}: the entitlement is released",
            refusal.as_str()
        );
        assert_eq!(runner.step(NOW + 1), StepOutcome::Finished(State::Failed));
    }
}
