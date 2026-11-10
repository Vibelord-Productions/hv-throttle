//! QI-04 — the aggregate project paid ceiling (Lanes 2.0 TI §5 INT-06, §11;
//! plan lane D5, BEY-6988).
//!
//! A project paid ceiling is ONE authority (`throttle::paid_ceiling`): the
//! overflow and Reserved owners draw non-overlapping envelopes of it through
//! their real owner paths (`StateStore::reserve_budget_within_ceiling`,
//! `PaidCeilingAuthority::book_reserved_within_ceiling` over the real
//! `ReservedCapacityService`), every child of a project draws the same
//! envelope, open and unknown attempts count in full, and neither a restart
//! nor a policy change refills it. The prologue hook shows hard-cap execution
//! as UNAVAILABLE (no exact per-attempt enforcement in this build) and never
//! lets such a request reach a paid upstream. Every refusal is paired with a
//! control on the same fixture that does admit or pay.
//!
//! Sabotage legs (run in the managed job, each must turn this file red):
//! * grant the ceiling to each child independently (`ProjectRef::of_binding`
//!   keyed by the grant instead of the project);
//! * refill on restart (`PaidCeilingAuthority::open` drops the overflow holds
//!   a dead process left open instead of consuming them);
//! * a second owner of the book (no owner lock);
//! * leaked overflow holds never expire (no TTL sweep);
//! * a replay of a terminal booking draws it again;
//! * a committed envelope reported as an enforced cap while enforcement is
//!   unavailable (the exhaustion check before the enforcement check).

mod lanes2_d4_support;

use std::path::Path;
use std::sync::{Arc, Barrier};

use lanes2_d4_support::*;
use serde_json::json;
use throttle::execution_grant::{
    lanes_credential_ref, DispatchRefusal, ExecutionAuthority, LanesBindingAuthority,
    LanesBindingRequest, LanesDispatchBinding, LanesGrantClaims, LanesSpendPosture,
    LANES_BINDING_HEADER,
};
use throttle::paid_ceiling::strict_overflow_hold_micros;
use throttle::paid_ceiling::{
    admit_lanes_binding, usd_cap_to_micros, usd_charge_to_micros, AmountSource, CeilingError,
    CeilingPolicy, ConsumedSource, ConvertedMicros, Currency, HardCapEnforcement,
    PaidCeilingAuthority, PolicyOutcome, ProjectRef, Rounding, SpendOwner, StrictHoldInputs,
    HARD_CAP_UNAVAILABLE, MAX_CEILING_IDENTIFIER_LEN, MAX_OPEN_HOLDS_PER_PROJECT,
    OVERFLOW_HOLD_TTL_MS,
};
use throttle::state::{
    BudgetActualUsage, CeilingBudgetRefusal, CeilingBudgetReservation, PricingDecision, StateStore,
};

const AUTHORITY_REF: &str = "ceiling-d5-project";
const OVERFLOW_ACCOUNT: &str = "api-overflow";
const ESTIMATE_USD: f64 = 0.01;
const DAILY_BUDGET_USD: f64 = 1_000.0;
const UNAVAILABLE: Option<&str> = Some("authority_unavailable");
/// A strict-hold fixture model: $5/MTok output, so `max_output_tokens = n`
/// with an empty body is a strict hold of exactly `5 n` micros.
const STRICT_MODEL: &str = "claude-haiku-4-5";
const STRICT_MICROS_PER_TOKEN: u64 = 5;

fn project() -> ProjectRef {
    ProjectRef::new(WORKSPACE, PROJECT)
}

fn ceiling_policy(revision: u64, ceiling: u64, overflow: u64, reserved: u64) -> CeilingPolicy {
    CeilingPolicy {
        authority_ref: AUTHORITY_REF.to_owned(),
        project: project(),
        revision,
        currency: Currency::Usd,
        ceiling_micros: ceiling,
        overflow_envelope_micros: overflow,
        reserved_envelope_micros: reserved,
    }
}

fn open_ceiling(dir: &Path) -> PaidCeilingAuthority {
    PaidCeilingAuthority::open(&dir.join("paid-ceiling.json")).expect("open the paid-ceiling book")
}

/// The strict-hold inputs whose hold is exactly `micros` (pinned against the
/// real price table, so a price change cannot silently move the fixture).
fn strict(micros: u64) -> StrictHoldInputs<'static> {
    assert_eq!(micros % STRICT_MICROS_PER_TOKEN, 0, "fixture granularity");
    let inputs = StrictHoldInputs {
        model: STRICT_MODEL,
        fast: false,
        body_bytes: 0,
        max_output_tokens: micros / STRICT_MICROS_PER_TOKEN,
    };
    assert_eq!(inputs.strict_hold_micros(), Some(micros), "strict fixture");
    inputs
}

fn draw(
    state: &StateStore,
    ceiling: &PaidCeilingAuthority,
    project: &ProjectRef,
    strict_hold: u64,
) -> Result<CeilingBudgetReservation, CeilingBudgetRefusal> {
    state.reserve_project_budget_within_ceiling(
        ceiling,
        project,
        OVERFLOW_ACCOUNT,
        ESTIMATE_USD,
        strict(strict_hold),
        DAILY_BUDGET_USD,
    )
}

fn wall_ms() -> u64 {
    u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_millis(),
    )
    .expect("millis")
}

/// A provider-complete four-class actual: 100 input and 10 output tokens of
/// `claude-sonnet-5` ($3 / $15 per MTok) cost exactly 450 USD micros.
fn exact_actual() -> BudgetActualUsage<'static> {
    BudgetActualUsage {
        model: "claude-sonnet-5",
        fast: false,
        input_tokens: 100,
        cache_read_tokens: 0,
        cache_creation_tokens: 0,
        cache_creation_1h_tokens: 0,
        output_tokens: 10,
        pricing: PricingDecision::Exact,
        observed: [true; 4],
    }
}

fn committed(ceiling: &PaidCeilingAuthority) -> u64 {
    ceiling
        .snapshot(&project())
        .expect("snapshot")
        .expect("the project is registered")
        .committed_micros
}

/// A binding admitted through the real LanesGrant/1 admission path.
fn admit(authority: &LanesBindingAuthority, claims: &LanesGrantClaims) -> LanesDispatchBinding {
    let carrier = sign(claims);
    let credential = lanes_credential_ref(CLIENT_TOKEN.as_bytes());
    authority
        .authorize_lanes_binding(&LanesBindingRequest {
            carrier: &carrier,
            credential_ref: Some(&credential),
            route: CODEX_PATH,
            model: PAID_MODEL,
        })
        .expect("the Lanes binding is admitted")
}

fn paid_root(spend_authority_ref: Option<&str>) -> LanesGrantClaims {
    let mut claims = root_claims(LanesSpendPosture::PaidPermitted, &[PAID_MODEL]);
    claims.spend_authority_ref = spend_authority_ref.map(str::to_owned);
    claims
}

fn child_of(parent: &LanesGrantClaims, grant_id: &str) -> LanesGrantClaims {
    child_claims(parent, &sign(parent), grant_id)
}

fn refusal_code(
    verdict: &Result<(), throttle::execution_grant::DispatchRefusalDoc>,
) -> Option<&'static str> {
    verdict.as_ref().err().map(|refusal| refusal.code.code())
}

// ---------------------------------------------------------------------------
// QI-04: concurrent owners, unknown attempts, restarts
// ---------------------------------------------------------------------------

#[test]
fn concurrent_overflow_attempts_and_unknown_outcomes_never_exceed_the_envelope() {
    const HOLD: u64 = 70_000;
    const CONTENDERS: usize = 24;
    let dir = tempfile::tempdir().expect("tempdir");
    let ceiling = Arc::new(open_ceiling(dir.path()));
    ceiling
        .apply_policy(ceiling_policy(1, 1_000_000, 600_000, 300_000))
        .expect("register the project ceiling");
    let state = StateStore::load(&dir.path().join("state.json"));

    let barrier = Arc::new(Barrier::new(CONTENDERS));
    let handles = (0..CONTENDERS)
        .map(|_| {
            let (state, ceiling, barrier) = (state.clone(), ceiling.clone(), barrier.clone());
            std::thread::spawn(move || {
                barrier.wait();
                draw(&state, &ceiling, &project(), HOLD)
            })
        })
        .collect::<Vec<_>>();
    let outcomes = handles
        .into_iter()
        .map(|handle| handle.join().expect("contender"))
        .collect::<Vec<_>>();
    let winners = outcomes
        .iter()
        .filter_map(|outcome| outcome.as_ref().ok().cloned())
        .collect::<Vec<_>>();
    assert_eq!(winners.len(), 8, "600,000 / 70,000 admits exactly eight");
    for outcome in &outcomes {
        if let Err(refusal) = outcome {
            assert!(
                matches!(
                    refusal,
                    CeilingBudgetRefusal::Ceiling(CeilingError::EnvelopeExhausted {
                        owner: SpendOwner::Overflow,
                        envelope_micros: 600_000,
                        ..
                    })
                ),
                "{refusal:?}"
            );
        }
    }
    // A refused draw left no owner reservation behind: the owner holds the
    // winners' estimates and nothing else.
    let held_usd = state.reserved_today_usd(OVERFLOW_ACCOUNT);
    assert!(
        (held_usd - 8.0 * ESTIMATE_USD).abs() < 1e-9,
        "owner holds {held_usd}"
    );
    let snapshot = ceiling
        .snapshot(&project())
        .expect("snapshot")
        .expect("registered");
    assert_eq!(snapshot.overflow.outstanding_micros, 8 * HOLD);
    assert_eq!(snapshot.committed_micros, 8 * HOLD);
    assert!(snapshot.committed_micros <= snapshot.policy.ceiling_micros);
    assert_eq!(snapshot.hard_cap, "exact");

    // Unknown outcomes (no admissible usage) consume the FULL strict hold;
    // provider-complete actuals consume only the actual, the rest being
    // positively released by the owner's definitive settlement.
    let mut expected = 0_u64;
    for (index, reservation) in winners.iter().enumerate() {
        let actual = (index % 2 == 1).then(exact_actual);
        let settled =
            state.complete_budget_reservation_within_ceiling(&ceiling, reservation, actual);
        let owner = settled.owner.expect("the owner settles its reservation");
        let receipt = settled
            .ceiling
            .expect("the ceiling records the settlement")
            .expect("the hold was open");
        assert_eq!(receipt.held_micros, HOLD);
        if actual.is_some() {
            assert!(!owner.held);
            let charge = usd_charge_to_micros(owner.cost_usd).expect("charge converts");
            assert!(charge.micros >= 450, "never below the exact 450 micros");
            assert_eq!(receipt.consumed_micros, charge.micros);
            assert_eq!(receipt.released_micros, HOLD - charge.micros);
            assert!(!receipt.consumed_full_hold);
            // The settlement boundary records its rounding and the float.
            assert_eq!(receipt.consumed_rounding, charge.rounding);
            assert_eq!(
                receipt.consumed_source,
                ConsumedSource::OverflowSettlement {
                    legacy_cost_usd: owner.cost_usd.to_string()
                }
            );
            expected += charge.micros;
        } else {
            assert!(owner.held, "no usage: the owner booked its hold");
            assert_eq!(
                receipt.consumed_micros, HOLD,
                "unknown attempt counts in full"
            );
            assert!(receipt.consumed_full_hold);
            assert_eq!(receipt.consumed_source, ConsumedSource::FullHold);
            expected += HOLD;
        }
    }
    assert_eq!(committed(&ceiling), expected);

    // A duplicate settlement credits nothing and charges nothing twice.
    let duplicate = state.complete_budget_reservation_within_ceiling(&ceiling, &winners[0], None);
    assert!(duplicate.owner.is_none());
    assert_eq!(duplicate.ceiling, Ok(None));
    assert_eq!(committed(&ceiling), expected);

    // The remaining headroom admits exactly what fits, then refuses.
    let headroom = 600_000 - expected;
    let fitting = headroom - headroom % STRICT_MICROS_PER_TOKEN;
    let fits = draw(&state, &ceiling, &project(), fitting).expect("the headroom fits");
    assert!(matches!(
        draw(&state, &ceiling, &project(), STRICT_MICROS_PER_TOKEN),
        Err(CeilingBudgetRefusal::Ceiling(
            CeilingError::EnvelopeExhausted { .. }
        ))
    ));
    assert_eq!(
        committed(&ceiling),
        600_000 - headroom % STRICT_MICROS_PER_TOKEN
    );
    let _ = state.complete_budget_reservation_within_ceiling(&ceiling, &fits, None);
}

#[test]
fn an_owner_refusal_never_touches_the_ceiling_and_a_ceiling_refusal_charges_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ceiling = open_ceiling(dir.path());
    ceiling
        .apply_policy(ceiling_policy(1, 100_000, 100_000, 0))
        .expect("register");
    let state = StateStore::load(&dir.path().join("state.json"));
    // The owner's own daily budget refuses first: the ceiling is untouched.
    assert_eq!(
        state
            .reserve_project_budget_within_ceiling(
                &ceiling,
                &project(),
                OVERFLOW_ACCOUNT,
                2.0,
                strict(1_000),
                1.0
            )
            .map(|reservation| reservation.hold.hold_id),
        Err(CeilingBudgetRefusal::OverBudget)
    );
    assert_eq!(committed(&ceiling), 0);
    // An attempt with no strict hold (an unpriced model, or a zero hold)
    // never draws a bare estimate: it is refused before the owner admits.
    for inputs in [
        StrictHoldInputs {
            model: "model-without-a-price",
            fast: false,
            body_bytes: 1_000,
            max_output_tokens: 64,
        },
        StrictHoldInputs {
            model: STRICT_MODEL,
            fast: false,
            body_bytes: 0,
            max_output_tokens: 0,
        },
    ] {
        assert_eq!(
            state
                .reserve_project_budget_within_ceiling(
                    &ceiling,
                    &project(),
                    OVERFLOW_ACCOUNT,
                    ESTIMATE_USD,
                    inputs,
                    DAILY_BUDGET_USD
                )
                .map(|reservation| reservation.hold.hold_id),
            Err(CeilingBudgetRefusal::NoStrictHold),
            "{inputs:?}"
        );
    }
    assert_eq!(state.reserved_today_usd(OVERFLOW_ACCOUNT), 0.0);
    assert_eq!(committed(&ceiling), 0);
    // An unregistered project: the owner's reservation is removed undispatched.
    let other = ProjectRef::new(WORKSPACE, "project-without-ceiling");
    assert!(matches!(
        draw(&state, &ceiling, &other, 1_000),
        Err(CeilingBudgetRefusal::Ceiling(CeilingError::NoPolicy))
    ));
    assert_eq!(state.reserved_today_usd(OVERFLOW_ACCOUNT), 0.0);
    assert_eq!(state.account_spend_today_usd(OVERFLOW_ACCOUNT), 0.0);
    // The strict hold dominates a smaller legacy estimate; a larger estimate
    // dominates the strict hold, converted upward. The receipt records the
    // rounded authorized amount and both inputs.
    let strict_draw = draw(&state, &ceiling, &project(), 20_000).expect("strict hold");
    assert_eq!(strict_draw.hold.authorized_micros, 20_000);
    assert_eq!(strict_draw.hold.rounding, Rounding::Exact);
    assert_eq!(strict_draw.hold.currency, Currency::Usd);
    assert_eq!(
        strict_draw.hold.source,
        AmountSource::OverflowStrictHold {
            strict_micros: 20_000,
            legacy_estimate_usd: "0.01".to_owned(),
            legacy_estimate_micros: 10_001,
        },
        "0.01 USD is 0.01000000000000000020816681711721685 exactly: upward is 10,001"
    );
    let estimate = state
        .reserve_project_budget_within_ceiling(
            &ceiling,
            &project(),
            OVERFLOW_ACCOUNT,
            0.03,
            strict(10),
            100.0,
        )
        .expect("estimate dominates");
    assert_eq!(
        estimate.hold.authorized_micros, 30_000,
        "0.03 USD is 0.02999999999999999888977697537484 exactly: upward is 30,000"
    );
    assert_eq!(estimate.hold.rounding, Rounding::Up);
    // The strict hold an exact enforcement would draw is never below the
    // legacy estimate for the same body, and an unpriced model has none.
    for body_bytes in [1_u64, 1_000, 400_000] {
        let strict_micros =
            strict_overflow_hold_micros("claude-sonnet-5", false, body_bytes, 32_768)
                .expect("priced");
        let legacy = throttle::pricing::overflow_reservation_usd_at(
            "claude-sonnet-5",
            false,
            throttle::pricing::reservation_prompt_tokens(body_bytes),
            4_096,
            32_768,
        )
        .expect("priced");
        let legacy = usd_charge_to_micros(legacy).expect("converts").micros;
        assert!(
            strict_micros >= legacy,
            "{body_bytes}: strict {strict_micros} < legacy {legacy}"
        );
    }
    assert_eq!(
        strict_overflow_hold_micros("model-without-a-price", false, 1_000, 64),
        None
    );
}

#[test]
fn restart_and_policy_change_cannot_refill_the_ceiling() {
    let dir = tempfile::tempdir().expect("tempdir");
    let state_path = dir.path().join("state.json");
    let before = {
        let ceiling = open_ceiling(dir.path());
        ceiling
            .apply_policy(ceiling_policy(1, 500_000, 400_000, 100_000))
            .expect("register");
        let state = StateStore::load(&state_path);
        let settled = draw(&state, &ceiling, &project(), 150_000).expect("first draw");
        let _in_flight = draw(&state, &ceiling, &project(), 150_000).expect("second draw");
        let receipt = state
            .complete_budget_reservation_within_ceiling(&ceiling, &settled, Some(exact_actual()))
            .ceiling
            .expect("settled")
            .expect("open");
        let snapshot = ceiling
            .snapshot(&project())
            .expect("snapshot")
            .expect("registered");
        assert_eq!(
            snapshot.open_holds, 1,
            "the second attempt is still in flight"
        );
        assert_eq!(snapshot.committed_micros, receipt.consumed_micros + 150_000);
        snapshot.committed_micros
        // Both stores drop here with the second attempt unresolved: a crash.
    };

    let ceiling = open_ceiling(dir.path());
    let snapshot = ceiling
        .snapshot(&project())
        .expect("snapshot")
        .expect("registered");
    assert_eq!(snapshot.committed_micros, before, "restart refills nothing");
    assert_eq!(snapshot.open_holds, 0);
    assert_eq!(
        snapshot.overflow.consumed_micros, before,
        "the orphaned attempt is consumed at its full hold"
    );
    // The overflow owner booked its own orphan the same way.
    let state = StateStore::load(&state_path);
    assert_eq!(state.reserved_today_usd(OVERFLOW_ACCOUNT), 0.0);
    assert!(state.account_spend_today_usd(OVERFLOW_ACCOUNT) >= ESTIMATE_USD);
    let headroom = 400_000 - before;
    assert!(matches!(
        draw(&state, &ceiling, &project(), headroom + 1),
        Err(CeilingBudgetRefusal::Ceiling(
            CeilingError::EnvelopeExhausted { .. }
        ))
    ));

    // A reconnect re-applying the same policy, or a newer revision with the
    // same numbers, changes nothing that was committed.
    assert_eq!(
        ceiling.apply_policy(ceiling_policy(1, 500_000, 400_000, 100_000)),
        Ok(PolicyOutcome::Unchanged)
    );
    assert_eq!(
        ceiling.apply_policy(ceiling_policy(2, 500_000, 400_000, 100_000)),
        Ok(PolicyOutcome::Revised {
            previous_revision: 1
        })
    );
    assert_eq!(committed(&ceiling), before);
    // A stale revision, a replacement authority (a second ceiling for the
    // same project) and the same authority on another project are refused.
    assert!(matches!(
        ceiling.apply_policy(ceiling_policy(1, 900_000, 800_000, 100_000)),
        Err(CeilingError::Conflict(_))
    ));
    let mut replacement = ceiling_policy(3, 500_000, 400_000, 100_000);
    replacement.authority_ref = "ceiling-d5-fresh".to_owned();
    assert!(matches!(
        ceiling.apply_policy(replacement),
        Err(CeilingError::Conflict(_))
    ));
    let mut elsewhere = ceiling_policy(1, 500_000, 400_000, 100_000);
    elsewhere.project = ProjectRef::new(WORKSPACE, "project-elsewhere");
    assert!(matches!(
        ceiling.apply_policy(elsewhere),
        Err(CeilingError::Exclusive(_))
    ));
    // Lowering the envelope below what is committed refuses every draw (and
    // the prologue holds the run); raising it opens exactly the difference.
    ceiling
        .apply_policy(ceiling_policy(3, 500_000, before - 1, 100_000))
        .expect("lowered");
    assert!(draw(&state, &ceiling, &project(), STRICT_MICROS_PER_TOKEN).is_err());
    let lanes = authority();
    let binding = admit(&lanes, &paid_root(Some(AUTHORITY_REF)));
    let held = admit_lanes_binding(&binding, Some(&ceiling), HardCapEnforcement::Exact);
    assert_eq!(refusal_code(&held), Some("budget_exhausted"));
    ceiling
        .apply_policy(ceiling_policy(4, 500_000, before + 20_000, 100_000))
        .expect("raised");
    // (A raise above the 10,001-micro legacy estimate, so the strict hold is
    // what draws.)
    assert!(draw(&state, &ceiling, &project(), 20_005).is_err());
    draw(&state, &ceiling, &project(), 20_000).expect("exactly the raise fits");
    assert_eq!(committed(&ceiling), before + 20_000);

    // The raise survives a further restart without refilling.
    drop(ceiling);
    assert_eq!(committed(&open_ceiling(dir.path())), before + 20_000);
}

#[test]
fn a_damaged_or_foreign_book_fails_closed_and_never_refills() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("paid-ceiling.json");
    let lanes = authority();
    let paid = admit(&lanes, &paid_root(None));
    let included = admit(
        &lanes,
        &root_claims(LanesSpendPosture::IncludedOnly, &[PAID_MODEL]),
    );
    {
        let ceiling = PaidCeilingAuthority::open(&path).expect("absent book is empty");
        ceiling
            .apply_policy(ceiling_policy(1, 100_000, 100_000, 0))
            .expect("register");
        ceiling
            .reserve_overflow(
                &project(),
                "overflow-reservation-1",
                ConvertedMicros::exact(40_000),
                AmountSource::IntegerMicros,
                wall_ms(),
            )
            .expect("draw");
    }
    let valid = std::fs::read_to_string(&path).expect("book");
    let damaged = [
        "{not json".to_owned(),
        valid.replace("\"USD\"", "\"EUR\""),
        valid.replace("\"version\":1", "\"version\":2"),
        valid.replace(
            "\"consumed_overflow_micros\":0",
            "\"consumed_overflow_micros\":-1",
        ),
        valid.replace("\"consumed_overflow_micros\"", "\"consumed_overflow\""),
        valid.replace(
            "\"overflow_envelope_micros\":100000",
            "\"overflow_envelope_micros\":100001",
        ),
        // An overflow hold flagged forced (only an existing booking can be).
        valid.replace("\"forced\":false", "\"forced\":true"),
        // A Reserved hold without its phase.
        valid.replace("\"owner\":\"overflow\"", "\"owner\":\"reserved\""),
    ];
    for (index, bytes) in damaged.iter().enumerate() {
        assert_ne!(bytes, &valid, "arm {index} changes the book");
        std::fs::write(&path, bytes).expect("plant");
        assert!(
            matches!(
                PaidCeilingAuthority::open(&path),
                Err(CeilingError::Store(_))
            ),
            "arm {index} must refuse to open"
        );
        let failed = PaidCeilingAuthority::open_or_fail_closed(&path);
        assert!(failed.failed_closed().is_some(), "arm {index}");
        assert!(matches!(
            failed.policy_for(&project()),
            Err(CeilingError::FailedClosed(_))
        ));
        assert!(matches!(
            failed.reserve_overflow(
                &project(),
                "overflow-reservation-2",
                ConvertedMicros::exact(1),
                AmountSource::IntegerMicros,
                wall_ms(),
            ),
            Err(CeilingError::FailedClosed(_))
        ));
        // Paid execution refuses even for a binding that names no authority;
        // included-only work is unaffected.
        let verdict = admit_lanes_binding(&paid, Some(&failed), HardCapEnforcement::Exact);
        assert_eq!(refusal_code(&verdict), UNAVAILABLE, "arm {index}");
        assert!(admit_lanes_binding(&included, Some(&failed), HardCapEnforcement::Exact).is_ok());
    }
    // The intact book reopens with the orphaned draw consumed, not dropped.
    std::fs::write(&path, valid.as_bytes()).expect("restore");
    assert_eq!(
        committed(&PaidCeilingAuthority::open(&path).expect("reopen")),
        40_000
    );
}

// ---------------------------------------------------------------------------
// One project, one envelope: children never get their own ceiling
// ---------------------------------------------------------------------------

#[test]
fn every_child_of_a_project_draws_the_same_envelope() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ceiling = open_ceiling(dir.path());
    ceiling
        .apply_policy(ceiling_policy(1, 200_000, 100_000, 100_000))
        .expect("register");
    let state = StateStore::load(&dir.path().join("state.json"));
    let lanes = authority();
    let parent_claims = paid_root(Some(AUTHORITY_REF));
    let parent = admit(&lanes, &parent_claims);
    let child = admit(&lanes, &child_of(&parent_claims, CHILD_GRANT));
    let sibling_claims = child_of(&parent_claims, OTHER_GRANT);
    // A child cannot shed its parent's authority to escape the shared ceiling.
    // Retain that rejected shape as a control, then exercise the admitted
    // sibling with the exact inherited authority required by INT-04/INT-06.
    let mut detached_claims = sibling_claims.clone();
    detached_claims.spend_authority_ref = None;
    let detached_carrier = sign(&detached_claims);
    let credential = lanes_credential_ref(CLIENT_TOKEN.as_bytes());
    let detached = lanes
        .authorize_lanes_binding(&LanesBindingRequest {
            carrier: &detached_carrier,
            credential_ref: Some(&credential),
            route: CODEX_PATH,
            model: PAID_MODEL,
        })
        .expect_err("a child must not shed its parent's spend authority");
    assert_eq!(detached.code, DispatchRefusal::AuthorityForbidden);
    let sibling = admit(&lanes, &sibling_claims);
    for binding in [&child, &sibling] {
        assert_eq!(
            ProjectRef::of_binding(binding),
            ProjectRef::of_binding(&parent),
            "a child resolves to its parent's project ceiling"
        );
    }
    draw(&state, &ceiling, &ProjectRef::of_binding(&parent), 100_000)
        .expect("the parent fills the overflow envelope");
    for (label, binding) in [("child", &child), ("sibling", &sibling)] {
        assert!(
            matches!(
                draw(
                    &state,
                    &ceiling,
                    &ProjectRef::of_binding(binding),
                    STRICT_MICROS_PER_TOKEN
                ),
                Err(CeilingBudgetRefusal::Ceiling(
                    CeilingError::EnvelopeExhausted {
                        owner: SpendOwner::Overflow,
                        committed_micros: 100_000,
                        ..
                    }
                ))
            ),
            "{label} must not draw a fresh ceiling"
        );
        let verdict = admit_lanes_binding(binding, Some(&ceiling), HardCapEnforcement::Exact);
        assert_eq!(refusal_code(&verdict), Some("budget_exhausted"), "{label}");
    }
    assert_eq!(committed(&ceiling), 100_000);
    // Control: a different project has its own ceiling.
    let mut other = ceiling_policy(1, 50_000, 50_000, 0);
    other.authority_ref = "ceiling-d5-other".to_owned();
    other.project = ProjectRef::new(WORKSPACE, "project-other");
    ceiling.apply_policy(other.clone()).expect("second project");
    draw(&state, &ceiling, &other.project, 50_000).expect("another project's envelope");
}

// ---------------------------------------------------------------------------
// The prologue judgement: hard cap UNAVAILABLE without exact enforcement
// ---------------------------------------------------------------------------

#[test]
fn the_prologue_judgement_refuses_hard_caps_it_cannot_enforce_exactly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lanes = authority();
    let unavailable = HardCapEnforcement::Unavailable(HARD_CAP_UNAVAILABLE);
    let included = admit(
        &lanes,
        &root_claims(LanesSpendPosture::IncludedOnly, &[PAID_MODEL]),
    );
    let uncapped = admit(&lanes, &paid_root(None));
    let named = admit(&lanes, &paid_root(Some(AUTHORITY_REF)));
    let parent_claims = paid_root(None);
    let paid_child = admit(&lanes, &child_of(&parent_claims, CHILD_GRANT));

    // Nothing composed.
    assert!(admit_lanes_binding(&included, None, unavailable).is_ok());
    assert!(admit_lanes_binding(&uncapped, None, unavailable).is_ok());
    let verdict = admit_lanes_binding(&named, None, unavailable);
    assert_eq!(refusal_code(&verdict), UNAVAILABLE);
    assert!(verdict
        .unwrap_err()
        .detail
        .contains("hard-cap execution is unavailable"));
    assert_eq!(
        refusal_code(&admit_lanes_binding(
            &paid_child,
            None,
            HardCapEnforcement::Exact
        )),
        UNAVAILABLE,
        "lineage cannot drop a hard cap"
    );

    // Composed, but no ceiling for this project yet.
    let ceiling = open_ceiling(dir.path());
    assert!(admit_lanes_binding(&uncapped, Some(&ceiling), HardCapEnforcement::Exact).is_ok());
    assert_eq!(
        refusal_code(&admit_lanes_binding(
            &named,
            Some(&ceiling),
            HardCapEnforcement::Exact
        )),
        UNAVAILABLE
    );

    // A registered ceiling binds every paid binding of the project, whatever
    // it claims; this build's enforcement is unavailable, so all refuse 503.
    ceiling
        .apply_policy(ceiling_policy(1, 100_000, 60_000, 40_000))
        .expect("register");
    for (label, binding) in [
        ("uncapped claim", &uncapped),
        ("named", &named),
        ("child", &paid_child),
    ] {
        let verdict = admit_lanes_binding(binding, Some(&ceiling), unavailable);
        assert_eq!(refusal_code(&verdict), UNAVAILABLE, "{label}");
        assert!(
            verdict
                .unwrap_err()
                .detail
                .starts_with(HARD_CAP_UNAVAILABLE),
            "{label}"
        );
        // Only under exact enforcement would the same binding be admitted.
        assert!(
            admit_lanes_binding(
                binding,
                Some(&ceiling),
                throttle::paid_ceiling::hard_cap_enforcement()
            )
            .is_ok(),
            "{label}"
        );
    }
    assert!(admit_lanes_binding(&included, Some(&ceiling), unavailable).is_ok());

    // A reference that is not the project's own authority is forbidden.
    let foreign = admit(&lanes, &paid_root(Some("ceiling-d5-someone-else")));
    assert_eq!(
        refusal_code(&admit_lanes_binding(
            &foreign,
            Some(&ceiling),
            HardCapEnforcement::Exact
        )),
        Some("authority_forbidden")
    );
    let mut elsewhere_claims = paid_root(Some(AUTHORITY_REF));
    elsewhere_claims.project_id = "project-elsewhere".to_owned();
    let elsewhere = admit(&lanes, &elsewhere_claims);
    assert_eq!(
        refusal_code(&admit_lanes_binding(
            &elsewhere,
            Some(&ceiling),
            HardCapEnforcement::Exact
        )),
        Some("authority_forbidden"),
        "an authority governing another project"
    );
    assert_eq!(
        DispatchRefusal::BudgetExhausted.code(),
        "budget_exhausted",
        "the held refusal is the registered §8 code"
    );

    // A fully committed envelope while enforcement is UNAVAILABLE is not
    // presented as an enforced cap: 503 with the committed figures, never
    // 429 budget_exhausted (no policy change could admit it on this edge).
    // Only exact enforcement holds the run.
    ceiling
        .reserve_overflow(
            &project(),
            "overflow-fills-the-envelope",
            ConvertedMicros::exact(60_000),
            AmountSource::IntegerMicros,
            wall_ms(),
        )
        .expect("fill the overflow envelope");
    let verdict = admit_lanes_binding(&named, Some(&ceiling), unavailable);
    assert_eq!(refusal_code(&verdict), UNAVAILABLE);
    let detail = verdict.unwrap_err().detail;
    assert!(detail.starts_with(HARD_CAP_UNAVAILABLE), "{detail}");
    assert!(detail.contains("60000 of 100000"), "{detail}");
    assert_eq!(
        refusal_code(&admit_lanes_binding(
            &named,
            Some(&ceiling),
            HardCapEnforcement::Exact
        )),
        Some("budget_exhausted")
    );
}

#[test]
fn every_project_a_binding_can_name_can_be_capped() {
    // The ceiling's identifier bound is the binding grammar's: a 200-byte
    // project the verifier admits can be registered, and its paid root is
    // then capped (refused UNAVAILABLE), never admitted as uncapped.
    assert_eq!(MAX_CEILING_IDENTIFIER_LEN, 200);
    let dir = tempfile::tempdir().expect("tempdir");
    let ceiling = open_ceiling(dir.path());
    let lanes = authority();
    let long_project = "p".repeat(MAX_CEILING_IDENTIFIER_LEN);
    let mut claims = paid_root(None);
    claims.project_id = long_project.clone();
    let long = admit(&lanes, &claims);
    assert!(admit_lanes_binding(&long, Some(&ceiling), HardCapEnforcement::Exact).is_ok());
    let mut policy = ceiling_policy(1, 100_000, 50_000, 50_000);
    policy.authority_ref = "ceiling-d5-long".to_owned();
    policy.project = ProjectRef::new(WORKSPACE, long_project);
    assert_eq!(
        ceiling.apply_policy(policy.clone()),
        Ok(PolicyOutcome::Registered)
    );
    assert_eq!(
        refusal_code(&admit_lanes_binding(
            &long,
            Some(&ceiling),
            HardCapEnforcement::Unavailable(HARD_CAP_UNAVAILABLE)
        )),
        UNAVAILABLE
    );
    // One byte more is refused by both grammars alike.
    let mut too_long = policy;
    too_long.project.project_id = "p".repeat(MAX_CEILING_IDENTIFIER_LEN + 1);
    assert!(matches!(too_long.validate(), Err(CeilingError::Invalid(_))));
    let mut claims = paid_root(None);
    claims.project_id = "p".repeat(MAX_CEILING_IDENTIFIER_LEN + 1);
    assert!(
        signer().sign(&claims).is_err(),
        "the grant grammar refuses the same length"
    );
}

#[test]
fn a_second_owner_of_the_book_fails_closed_and_the_first_keeps_its_draws() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("paid-ceiling.json");
    let first = PaidCeilingAuthority::open(&path).expect("the first owner");
    first
        .apply_policy(ceiling_policy(1, 100_000, 100_000, 0))
        .expect("register");
    first
        .reserve_overflow(
            &project(),
            "overflow-first-1",
            ConvertedMicros::exact(40_000),
            AmountSource::IntegerMicros,
            wall_ms(),
        )
        .expect("draw");
    // A second opener of the same live book (an overlapping restart, a second
    // composition) is refused before it reads, so it can neither erase the
    // first owner's draws nor consume its in-flight holds as orphans.
    assert!(matches!(
        PaidCeilingAuthority::open(&path),
        Err(CeilingError::FailedClosed(_))
    ));
    let second = PaidCeilingAuthority::open_or_fail_closed(&path);
    assert!(second.failed_closed().is_some());
    assert!(matches!(
        second.reserve_overflow(
            &project(),
            "overflow-second-1",
            ConvertedMicros::exact(1_000),
            AmountSource::IntegerMicros,
            wall_ms(),
        ),
        Err(CeilingError::FailedClosed(_))
    ));
    let lanes = authority();
    let paid = admit(&lanes, &paid_root(None));
    assert_eq!(
        refusal_code(&admit_lanes_binding(
            &paid,
            Some(&second),
            HardCapEnforcement::Exact
        )),
        UNAVAILABLE
    );
    // The first owner keeps writing, and every draw it made is durable.
    first
        .reserve_overflow(
            &project(),
            "overflow-first-2",
            ConvertedMicros::exact(10_000),
            AmountSource::IntegerMicros,
            wall_ms(),
        )
        .expect("the first owner still draws");
    assert_eq!(committed(&first), 50_000);
    let snapshot = first
        .snapshot(&project())
        .expect("snapshot")
        .expect("registered");
    assert_eq!(snapshot.open_holds, 2);
    drop(second);
    drop(first);
    let reopened = PaidCeilingAuthority::open(&path).expect("the lock is released on drop");
    assert_eq!(committed(&reopened), 50_000);
    // Every write replaced the book atomically; no temporary file is left.
    let mut names = std::fs::read_dir(dir.path())
        .expect("list")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .into_string()
                .expect("utf-8")
        })
        .collect::<Vec<_>>();
    names.sort();
    assert_eq!(names, ["paid-ceiling.json", "paid-ceiling.json.lock"]);
}

#[test]
fn leaked_overflow_holds_expire_at_their_full_amount_instead_of_wedging_the_project() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ceiling = open_ceiling(dir.path());
    ceiling
        .apply_policy(ceiling_policy(1, 10_000_000, 5_000_000, 0))
        .expect("register");
    let start = 1_754_827_500_000_u64;
    for index in 0..MAX_OPEN_HOLDS_PER_PROJECT {
        ceiling
            .reserve_overflow(
                &project(),
                &format!("overflow-leak-{index:03}"),
                ConvertedMicros::exact(1_000),
                AmountSource::IntegerMicros,
                start,
            )
            .expect("draw");
    }
    let leaked = u64::try_from(MAX_OPEN_HOLDS_PER_PROJECT).expect("bound") * 1_000;
    // Still within the owner's reservation TTL: the table is full.
    assert!(matches!(
        ceiling.reserve_overflow(
            &project(),
            "overflow-after-the-leak",
            ConvertedMicros::exact(1_000),
            AmountSource::IntegerMicros,
            start + OVERFLOW_HOLD_TTL_MS,
        ),
        Err(CeilingError::Capacity(_))
    ));
    assert_eq!(committed(&ceiling), leaked);
    // Past it, the leaked holds are consumed in full (never released) and
    // the next draw is admitted.
    ceiling
        .reserve_overflow(
            &project(),
            "overflow-after-the-leak",
            ConvertedMicros::exact(1_000),
            AmountSource::IntegerMicros,
            start + OVERFLOW_HOLD_TTL_MS + 1,
        )
        .expect("the expired holds no longer wedge the project");
    let snapshot = ceiling
        .snapshot(&project())
        .expect("snapshot")
        .expect("registered");
    assert_eq!(snapshot.open_holds, 1);
    assert_eq!(snapshot.overflow.consumed_micros, leaked);
    assert_eq!(snapshot.committed_micros, leaked + 1_000);
}

#[test]
fn micros_rounding_never_rounds_a_cap_upward_or_a_charge_downward() {
    for usd in [
        0.1,
        0.3,
        0.7,
        1.1,
        2.675,
        1e-7,
        4.9e-324,
        123.456_789_123,
        9.0e12,
    ] {
        let cap = usd_cap_to_micros(usd).expect("cap");
        let charge = usd_charge_to_micros(usd).expect("charge");
        assert!(cap.micros <= charge.micros, "{usd:e}");
        assert!(charge.micros - cap.micros <= 1, "{usd:e}");
        assert_ne!(cap.rounding, Rounding::Up, "{usd:e}");
        assert_ne!(charge.rounding, Rounding::Down, "{usd:e}");
        // The exact decimal expansion of the binary value is the oracle.
        let exact = format!("{usd:.1100}");
        let (whole, fraction) = exact.split_once('.').expect("point");
        let floor: u128 = format!("{whole}{}", &fraction[..6])
            .parse()
            .expect("digits");
        assert_eq!(u128::from(cap.micros), floor, "{usd:e}");
    }
    assert_eq!(
        usd_cap_to_micros(0.3).map(|amount| amount.micros),
        Ok(299_999)
    );
    assert_eq!(
        usd_charge_to_micros(0.3).map(|amount| amount.micros),
        Ok(300_000)
    );
    assert!(usd_charge_to_micros(f64::NAN).is_err());
    assert!(usd_charge_to_micros(-1.0).is_err());
    assert!(usd_cap_to_micros(1.0e13).is_err());
}

// ---------------------------------------------------------------------------
// The live prologue: no paid upstream, exclusivity kept
// ---------------------------------------------------------------------------

/// The app's typed local-429 counter for Lanes binding waits (`/status`
/// `local_429_reasons.lanes_binding_wait`).
async fn lanes_binding_waits(app: &App) -> u64 {
    let status: serde_json::Value = reqwest::Client::new()
        .get(format!("{}/status", app.url))
        .header("x-api-key", CLIENT_TOKEN)
        .send()
        .await
        .expect("status answers")
        .json()
        .await
        .expect("status JSON");
    status["local_429_reasons"]["lanes_binding_wait"]
        .as_u64()
        .unwrap_or_else(|| panic!("no lanes_binding_wait counter: {status}"))
}

/// A Codex pool whose only route is the paid overflow lane.
async fn paid_only_app(recorder: &Recorder, authority: &Arc<LanesBindingAuthority>) -> App {
    let config = codex_config(vec![paid("codex/api", &recorder.url())], Some("codex/api"));
    App::serve(config, shared(authority)).await
}

#[tokio::test]
async fn hard_cap_execution_is_refused_before_any_paid_upstream_without_a_sufficient_strict_draw() {
    let recorder = Recorder::bind(always_ok()).await;
    let lanes = authority();
    let app = paid_only_app(&recorder, &lanes).await;

    // Control: a paid_permitted root of an uncapped project naming no
    // authority pays through the existing owner.
    let response = app
        .codex(
            PAID_MODEL,
            Some(CLIENT_TOKEN),
            Some(&sign(&paid_root(None))),
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 1, "{:?}", recorder.seen());

    // Naming a spend authority with no ceiling composed: hard cap UNAVAILABLE.
    let named = sign(&paid_root(Some(AUTHORITY_REF)));
    let (status, code, doc) = refusal(
        app.codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&named))
            .await,
    )
    .await;
    assert_eq!((status, code.as_deref()), (503, UNAVAILABLE), "{doc}");
    assert!(
        doc["detail"]
            .as_str()
            .unwrap_or("")
            .contains("hard-cap execution is unavailable"),
        "{doc}"
    );
    // A paid child naming no authority cannot drop its parent's cap.
    let parent = paid_root(None);
    let child = sign(&child_of(&parent, CHILD_GRANT));
    let (status, code, doc) = refusal(
        app.codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&child))
            .await,
    )
    .await;
    assert_eq!((status, code.as_deref()), (503, UNAVAILABLE), "{doc}");
    assert_eq!(recorder.paid_hits(), 1, "{:?}", recorder.seen());

    // Compose the ceiling and register this project: even the root that
    // claims nothing is now capped, and the cap cannot be enforced exactly.
    let dir = tempfile::tempdir().expect("tempdir");
    let ceiling = Arc::new(open_ceiling(dir.path()));
    ceiling
        .apply_policy(ceiling_policy(1, 100_000, 50_000, 50_000))
        .expect("register");
    assert!(app.state.attach_paid_ceiling(ceiling.clone()));
    for token in [sign(&paid_root(None)), named.clone()] {
        let (status, code, doc) = refusal(
            app.codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&token))
                .await,
        )
        .await;
        assert_eq!(status, 429, "{code:?}: {doc}");
    }
    assert_eq!(recorder.paid_hits(), 1, "{:?}", recorder.seen());

    // An included-only binding of the capped project passes the hook and is
    // stopped by the attempt gate's own included-only refusal — a local 429
    // the per-pool counter attributes exactly once (the counter's control).
    let included = sign(&root_claims(LanesSpendPosture::IncludedOnly, &[PAID_MODEL]));
    let waits_before = lanes_binding_waits(&app).await;
    let (status, code, doc) = refusal(
        app.codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&included))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (429, Some("capacity_wait")),
        "{doc}"
    );
    assert_eq!(lanes_binding_waits(&app).await, waits_before + 1);

    // A fully committed envelope is still UNAVAILABLE on this edge (503 with
    // the committed figures), never presented as an enforced 429 cap; the D5
    // refusals mint no local 429, so no per-pool counter moves for them.
    draw(&app.state, &ceiling, &project(), 50_000).expect("fill the overflow envelope");
    let waits_before = lanes_binding_waits(&app).await;
    let (status, code, doc) = refusal(
        app.codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&named))
            .await,
    )
    .await;
    assert_eq!(
        (status, code.as_deref()),
        (429, Some("budget_exhausted")),
        "{doc}"
    );
    let detail = doc["detail"].as_str().unwrap_or("");
    assert!(detail.starts_with("held:"), "{doc}");
    assert!(detail.contains("50000 of 100000"), "{doc}");
    assert_eq!(lanes_binding_waits(&app).await, waits_before + 1);
    assert_eq!(recorder.paid_hits(), 1, "{:?}", recorder.seen());

    // Control: an uncapped project still pays on the same app.
    let mut other = paid_root(None);
    other.project_id = "project-uncapped".to_owned();
    let response = app
        .codex(PAID_MODEL, Some(CLIENT_TOKEN), Some(&sign(&other)))
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 2, "{:?}", recorder.seen());
}

#[tokio::test]
async fn a_lanes_binding_cannot_ride_a_reserved_booking() {
    let recorder = Recorder::bind(always_ok()).await;
    let lanes = authority();
    let app = paid_only_app(&recorder, &lanes).await;
    let dir = tempfile::tempdir().expect("tempdir");
    let ceiling = Arc::new(open_ceiling(dir.path()));
    ceiling
        .apply_policy(ceiling_policy(1, 100_000, 50_000, 50_000))
        .expect("register");
    assert!(app.state.attach_paid_ceiling(ceiling.clone()));

    // A booking-bound request must present the pool's managed data-plane
    // token, so the strongest attempt presents exactly that credential: it
    // passes the Reserved branch's own authentication and is still refused
    // for carrying a second execution authority.
    let managed = tokens().for_pool("codex").expect("the codex managed token");
    let token = sign(&paid_root(Some(AUTHORITY_REF)));
    let response = reqwest::Client::new()
        .post(format!("{}{CODEX_PATH}", app.url))
        .header("authorization", format!("Bearer {managed}"))
        .header(LANES_BINDING_HEADER, &token)
        .header("x-throttle-capacity-booking", "booking-d5-fixture")
        .json(&json!({"model": PAID_MODEL, "stream": true, "input": "hi"}))
        .send()
        .await
        .expect("app answers");
    let (status, code, doc) = refusal(response).await;
    assert_eq!(
        (status, code.as_deref()),
        (403, Some("authority_forbidden")),
        "{doc}"
    );
    // Refused for the second authority (D4's exclusivity precheck), not for a
    // credential mismatch further on.
    assert!(
        doc["detail"]
            .as_str()
            .unwrap_or("")
            .contains("one execution authority"),
        "{doc}"
    );
    assert_eq!(recorder.hits(), 0, "{:?}", recorder.seen());
    let snapshot = ceiling
        .snapshot(&project())
        .expect("snapshot")
        .expect("registered");
    assert_eq!((snapshot.committed_micros, snapshot.open_holds), (0, 0));
}

// ---------------------------------------------------------------------------
// The Reserved owner (real SQLite service)
// ---------------------------------------------------------------------------

#[cfg(feature = "sqlite")]
mod reserved_owner {
    use super::*;
    use std::collections::BTreeSet;
    use std::ffi::OsString;
    use throttle::paid_ceiling::ReservedCeilingRefusal;
    use throttle::reserved_capacity::{
        BookingState, CreateBooking, CreateBookingRequest, ProjectionLimits, ReleaseBooking,
        RequestDigest, ReservedCapacityPolicy, ReservedCapacityService, ReservedCredentials,
        ReservedPoolPolicy, ReservedProvider, BOOKING_SCHEMA_V1,
    };

    const NOW_MS: u64 = 1_754_827_500_000; // 2025-08-10T12:05:00Z
    const EPOCH_START: &str = "2025-08-10T12:00:00.000Z";
    const RESERVED_AUTHORITY: &str = "local-install:paid-ceiling-fixture";

    fn pool(provider: ReservedProvider) -> ReservedPoolPolicy {
        ReservedPoolPolicy {
            provider,
            enabled: true,
            generation: 7,
            daily_authorized_micros: 10_000_000,
            concurrency_slots: 64,
            starts_per_epoch: 64,
            max_output_tokens: 64,
            allowed_models: BTreeSet::from([match provider {
                ReservedProvider::Anthropic => "claude-sonnet-5".to_owned(),
                ReservedProvider::OpenAi => "gpt-5.4".to_owned(),
            }]),
        }
    }

    fn service(dir: &Path) -> ReservedCapacityService {
        service_for(dir, RESERVED_AUTHORITY)
    }

    /// A real Reserved service of `authority` (its store under `dir`).
    fn service_for(dir: &Path, authority: &str) -> ReservedCapacityService {
        std::fs::create_dir_all(dir).expect("reserved dir");
        let policy = ReservedCapacityPolicy {
            enabled: true,
            booking_epoch_secs: 3_600,
            max_future_epochs: 24,
            projection: ProjectionLimits {
                booking_table_limit: 2,
                event_limit: 4,
                burn_bucket_secs: 300,
                burn_bucket_limit: 2,
            },
            anthropic: pool(ReservedProvider::Anthropic),
            openai: pool(ReservedProvider::OpenAi),
        };
        let credentials =
            ReservedCredentials::from_lookup(b"paid-ceiling-fingerprint-key", |name| match name {
                "ANTHROPIC_API_KEY2" => Some(OsString::from("anthropic-ceiling-fixture-value")),
                "OPENAI_API_KEY" => Some(OsString::from("openai-ceiling-fixture-value")),
                _ => None,
            })
            .expect("fixture credentials");
        ReservedCapacityService::open_with_credentials(
            dir,
            policy,
            credentials,
            authority.to_owned(),
            NOW_MS,
        )
        .expect("open the Reserved service")
    }

    fn booking(idempotency_key: &str, hold_micros: u64) -> CreateBooking {
        let request = CreateBookingRequest {
            schema: BOOKING_SCHEMA_V1.to_owned(),
            provider: ReservedProvider::Anthropic,
            model: "claude-sonnet-5".to_owned(),
            epoch_start: EPOCH_START.to_owned(),
            hold_micros,
            concurrency_slots: 1,
            starts: 1,
        };
        let body = serde_json::to_vec(&request).expect("serialize booking");
        let digest = RequestDigest::from_exact_body(&body).canonical_header();
        CreateBooking::from_exact_body(idempotency_key, &digest, &body).expect("booking command")
    }

    fn release(booking_id: &str, idempotency_key: &str) -> ReleaseBooking {
        let body = b"{}";
        let digest = RequestDigest::from_exact_body(body).canonical_header();
        ReleaseBooking::verify(booking_id, idempotency_key, &digest, body).expect("release command")
    }

    fn booked_for(reserved: &ReservedCapacityService, command: &CreateBooking) -> Option<String> {
        reserved
            .committed_booking_for(command.idempotency_key(), command.digest())
            .expect("lookup")
            .map(|booking| booking.booking_id)
    }

    #[test]
    fn concurrent_overflow_and_reserved_owners_share_one_ceiling() {
        const OVERFLOW_HOLD: u64 = 70_000;
        const BOOKING_HOLD: u64 = 40_000;
        const PER_OWNER: usize = 16;
        let dir = tempfile::tempdir().expect("tempdir");
        let reserved_dir = dir.path().join("reserved");
        std::fs::create_dir_all(&reserved_dir).expect("reserved dir");
        let ceiling = Arc::new(open_ceiling(dir.path()));
        ceiling
            .apply_policy(ceiling_policy(1, 1_000_000, 600_000, 300_000))
            .expect("register");
        let state = StateStore::load(&dir.path().join("state.json"));
        let reserved = service(&reserved_dir);

        let barrier = Arc::new(Barrier::new(2 * PER_OWNER));
        let mut overflow = Vec::new();
        let mut bookings = Vec::new();
        for index in 0..PER_OWNER {
            let (s, c, b) = (state.clone(), ceiling.clone(), barrier.clone());
            overflow.push(std::thread::spawn(move || {
                b.wait();
                draw(&s, &c, &project(), OVERFLOW_HOLD)
            }));
            let (r, c, b) = (reserved.clone(), ceiling.clone(), barrier.clone());
            bookings.push(std::thread::spawn(move || {
                let command = booking(&format!("paid-ceiling-booking-{index:04}"), BOOKING_HOLD);
                b.wait();
                (
                    command.clone(),
                    c.book_reserved_within_ceiling(&project(), &r, command, NOW_MS),
                )
            }));
        }
        let overflow = overflow
            .into_iter()
            .map(|handle| handle.join().expect("overflow contender"))
            .collect::<Vec<_>>();
        let bookings = bookings
            .into_iter()
            .map(|handle| handle.join().expect("booking contender"))
            .collect::<Vec<_>>();
        assert_eq!(overflow.iter().filter(|outcome| outcome.is_ok()).count(), 8);
        let winners = bookings
            .iter()
            .filter_map(|(_, outcome)| outcome.as_ref().ok())
            .collect::<Vec<_>>();
        assert_eq!(winners.len(), 7, "300,000 / 40,000 admits exactly seven");
        for (command, outcome) in &bookings {
            match outcome {
                Ok((booking, receipt)) => {
                    assert_eq!(receipt.owner_ref, booking.booking_id);
                    assert_eq!(receipt.authorized_micros, BOOKING_HOLD);
                    assert!(!receipt.forced);
                }
                // Drawn first: a refusal never reached Reserved, so nothing
                // was booked and nothing needed unwinding.
                Err(ReservedCeilingRefusal::Ceiling { error, booking_id }) => {
                    assert!(
                        matches!(
                            error,
                            CeilingError::EnvelopeExhausted {
                                owner: SpendOwner::Reserved,
                                ..
                            }
                        ),
                        "{error:?}"
                    );
                    assert_eq!(booking_id, &None);
                    assert_eq!(booked_for(&reserved, command), None, "never booked");
                }
                Err(other) => panic!("the Reserved owner refused: {other:?}"),
            }
        }
        let snapshot = ceiling
            .snapshot(&project())
            .expect("snapshot")
            .expect("registered");
        assert_eq!(snapshot.overflow.committed_micros, 8 * OVERFLOW_HOLD);
        assert_eq!(snapshot.reserved.committed_micros, 7 * BOOKING_HOLD);
        assert_eq!(
            snapshot.committed_micros,
            8 * OVERFLOW_HOLD + 7 * BOOKING_HOLD
        );
        assert!(snapshot.committed_micros <= snapshot.policy.ceiling_micros);

        // Reclaim only what Reserved positively released, read from
        // Reserved's own store. An active booking has released nothing; its
        // own release returns its remaining money and only then does the
        // ceiling reclaim it.
        let (active, _) = winners[0];
        let receipt = ceiling
            .reconcile_reserved_booking(&project(), &reserved, &active.booking_id, NOW_MS)
            .expect("reconcile")
            .expect("the booking holds a draw");
        assert_eq!((receipt.released_micros, receipt.closed), (0, false));
        assert_eq!(receipt.authority_id, RESERVED_AUTHORITY);
        let released = reserved
            .release_booking(
                release(&active.booking_id, "paid-ceiling-release-0001"),
                NOW_MS + 1,
            )
            .expect("Reserved releases the booking");
        assert_eq!(released.released_micros, BOOKING_HOLD);
        let receipt = ceiling
            .reconcile_reserved_booking(&project(), &reserved, &active.booking_id, NOW_MS + 1)
            .expect("reconcile")
            .expect("open");
        assert_eq!(receipt.released_micros, BOOKING_HOLD);
        assert!(receipt.closed);
        assert_eq!(receipt.booking_state, BookingState::Released);
        // A second reconciliation of the closed booking credits nothing.
        assert!(matches!(
            ceiling.reconcile_reserved_booking(
                &project(),
                &reserved,
                &active.booking_id,
                NOW_MS + 1
            ),
            Ok(None)
        ));
        // No caller-supplied evidence can release a live booking: the
        // overflow settlement path never closes a Reserved hold (even "at
        // zero"), and a Reserved store of another authority does not know the
        // booking.
        let (other, _) = winners[1];
        assert_eq!(
            ceiling.settle_overflow(
                &project(),
                &other.booking_id,
                throttle::paid_ceiling::OverflowCharge::Priced {
                    amount: ConvertedMicros::exact(0),
                    legacy_cost_usd: "0".to_owned(),
                }
            ),
            Ok(None)
        );
        let foreign_dir = dir.path().join("reserved-foreign");
        std::fs::create_dir_all(&foreign_dir).expect("foreign dir");
        let foreign = service_for(&foreign_dir, "local-install:paid-ceiling-foreign");
        assert!(matches!(
            ceiling.reconcile_reserved_booking(&project(), &foreign, &other.booking_id, NOW_MS),
            Err(ReservedCeilingRefusal::Owner { .. })
        ));
        assert_eq!(
            committed(&ceiling),
            8 * OVERFLOW_HOLD + 6 * BOOKING_HOLD,
            "exactly the released booking was reclaimed"
        );
        // Reserved holds survive a restart (their bookings do) and still
        // reconcile; nothing is refilled.
        drop(ceiling);
        let reopened = open_ceiling(dir.path());
        assert_eq!(committed(&reopened), 8 * OVERFLOW_HOLD + 6 * BOOKING_HOLD);
        let snapshot = reopened
            .snapshot(&project())
            .expect("snapshot")
            .expect("registered");
        assert_eq!(snapshot.reserved.outstanding_micros, 6 * BOOKING_HOLD);
        assert_eq!(snapshot.overflow.outstanding_micros, 0);
        let receipt = reopened
            .reconcile_reserved_booking(&project(), &reserved, &other.booking_id, NOW_MS)
            .expect("reconcile after the restart")
            .expect("the hold survived");
        assert_eq!((receipt.released_micros, receipt.closed), (0, false));
    }

    #[test]
    fn a_replayed_booking_command_never_releases_redraws_or_double_counts() {
        const BOOKING_HOLD: u64 = 40_000;
        let dir = tempfile::tempdir().expect("tempdir");
        let reserved = service(&dir.path().join("reserved"));
        let ceiling = open_ceiling(dir.path());
        ceiling
            .apply_policy(ceiling_policy(1, 200_000, 100_000, 100_000))
            .expect("register");
        let mut elsewhere = ceiling_policy(1, 200_000, 100_000, 100_000);
        elsewhere.authority_ref = "ceiling-d5-elsewhere".to_owned();
        elsewhere.project = ProjectRef::new(WORKSPACE, "project-elsewhere");
        ceiling
            .apply_policy(elsewhere.clone())
            .expect("second project");
        let command = booking("paid-ceiling-replay-0001", BOOKING_HOLD);
        let (first, receipt) = ceiling
            .book_reserved_within_ceiling(&project(), &reserved, command.clone(), NOW_MS)
            .expect("booked");
        assert_eq!(receipt.project_committed_micros, BOOKING_HOLD);

        // The identical command again (a client retry): the same booking and
        // the same hold, drawn once.
        let (again, receipt_again) = ceiling
            .book_reserved_within_ceiling(&project(), &reserved, command.clone(), NOW_MS)
            .expect("replay");
        assert_eq!(again.booking_id, first.booking_id);
        assert_eq!(receipt_again.hold_id, receipt.hold_id);
        assert_eq!(committed(&ceiling), BOOKING_HOLD);

        // The same command under another project is refused, and the booking
        // is neither released nor drawn there.
        match ceiling.book_reserved_within_ceiling(
            &elsewhere.project,
            &reserved,
            command.clone(),
            NOW_MS,
        ) {
            Err(ReservedCeilingRefusal::Ceiling {
                error: CeilingError::Exclusive(_),
                booking_id,
            }) => assert_eq!(booking_id.as_deref(), Some(first.booking_id.as_str())),
            other => panic!("unexpected {other:?}"),
        }
        let live = reserved
            .get_booking(&first.booking_id, NOW_MS)
            .expect("booking");
        // Exactly as booked (a fresh booking is RESERVED until its first
        // dispatch): never released, never terminal.
        assert_eq!(live.state, first.state, "never released");
        assert!(!live.state.is_terminal());
        assert_eq!(live.released_micros, 0);
        assert_eq!(live.original_hold_micros, BOOKING_HOLD);
        assert_eq!(committed(&ceiling), BOOKING_HOLD);
        let elsewhere_snapshot = ceiling
            .snapshot(&elsewhere.project)
            .expect("snapshot")
            .expect("registered");
        assert_eq!(elsewhere_snapshot.committed_micros, 0);

        // Released by Reserved and reconciled: the hold closes at zero.
        reserved
            .release_booking(
                release(&first.booking_id, "paid-ceiling-release-0002"),
                NOW_MS + 1,
            )
            .expect("released");
        let closed = ceiling
            .reconcile_reserved_booking(&project(), &reserved, &first.booking_id, NOW_MS + 1)
            .expect("reconcile")
            .expect("open");
        assert!(closed.closed);
        assert_eq!(committed(&ceiling), 0);

        // A replay after the terminal reconciliation draws nothing (the
        // booking already ended; its liability was settled on close).
        match ceiling.book_reserved_within_ceiling(&project(), &reserved, command, NOW_MS + 2) {
            Err(ReservedCeilingRefusal::Ceiling {
                error: CeilingError::Conflict(_),
                ..
            }) => {}
            other => panic!("unexpected {other:?}"),
        }
        let snapshot = ceiling
            .snapshot(&project())
            .expect("snapshot")
            .expect("registered");
        assert_eq!((snapshot.committed_micros, snapshot.open_holds), (0, 0));
    }
}

/// I4 pairing: each real serve loop draws before contacting its paid upstream.
async fn i4_serve_loop_draws_strict_liability(claude: bool) {
    let recorder = Recorder::bind(always_ok()).await;
    let lanes = authority();
    let model = if claude {
        "claude-sonnet-5"
    } else {
        PAID_MODEL
    };
    let account = if claude { "claude/api" } else { "codex/api" };
    let mut config = if claude {
        claude_config(
            &recorder.url(),
            vec![claude_paid(account, &recorder.url())],
            Some(account),
        )
    } else {
        codex_config(vec![paid(account, &recorder.url())], Some(account))
    };
    config.api_overflow.emergency_ceiling_usd = Some(0.01);
    if claude {
        config.pools.claude.overflow = config.api_overflow.clone();
    } else {
        config.pools.codex.overflow = config.api_overflow.clone();
    }
    let app = App::serve(config, shared(&lanes)).await;
    let dir = tempfile::tempdir().unwrap();
    let ceiling = Arc::new(open_ceiling(dir.path()));
    ceiling
        .apply_policy(ceiling_policy(1, 10_000_000, 10_000_000, 0))
        .unwrap();
    assert!(app.state.attach_paid_ceiling(ceiling.clone()));
    let mut claims = paid_root(Some(AUTHORITY_REF));
    claims.allowed_models = std::collections::BTreeSet::from([model.to_owned()]);
    let grant = sign(&claims);
    let path = if claude { MESSAGES_PATH } else { CODEX_PATH };
    let body = |text: String| {
        if claude {
            json!({"model": model, "max_tokens": 8, "messages": [{"role": "user", "content": text}]})
        } else {
            json!({"model": model, "max_output_tokens": 8, "stream": true, "input": text})
        }
    };
    let large = body("x".repeat(5_000));
    let strict = strict_overflow_hold_micros(
        model,
        false,
        serde_json::to_vec(&large).unwrap().len() as u64,
        8,
    )
    .unwrap();
    assert!(
        strict > 10_000,
        "the strict hold must exceed the emergency cap"
    );
    let realistic = throttle::pricing::overflow_reservation_usd(model, 1_300, 32, 64).unwrap();
    assert!(realistic < 0.01, "the realistic hold would fit");
    let response = app
        .post(path, large, Some(CLIENT_TOKEN), Some(&grant))
        .await;
    assert_eq!(response.status().as_u16(), 403);
    let refusal: serde_json::Value = response.json().await.unwrap();
    assert_eq!(refusal["error"]["code"], "hard_cap_admission_refused");
    assert_eq!(refusal["retryability"], "final");
    assert_eq!(
        recorder.paid_hits(),
        0,
        "no refused attempt reaches upstream"
    );
    assert_eq!(app.state.reserved_today_usd(account), 0.0);
    assert_eq!(
        committed(&ceiling),
        0,
        "no project liability on emergency refusal"
    );
    let response = app
        .post(
            path,
            body("hi".to_owned()),
            Some(CLIENT_TOKEN),
            Some(&grant),
        )
        .await;
    assert_eq!(response.status().as_u16(), 200);
    let _ = response.bytes().await;
    assert_eq!(recorder.paid_hits(), 1);
    assert_eq!(app.state.reserved_today_usd(account), 0.0);
    let snapshot = ceiling.snapshot(&project()).unwrap().unwrap();
    assert_eq!(snapshot.overflow.outstanding_micros, 0);
    assert!(snapshot.overflow.consumed_micros > 0);
    assert!(snapshot.overflow.consumed_micros < 10_000);
}

#[tokio::test]
async fn i4_codex_overflow_draws_and_settles_the_strict_hold() {
    i4_serve_loop_draws_strict_liability(false).await;
}

#[tokio::test]
async fn i4_anthropic_overflow_draws_and_settles_the_strict_hold() {
    i4_serve_loop_draws_strict_liability(true).await;
}

fn cp16_config(claude: bool, upstream: &str, cap: Option<f64>) -> throttle::config::Config {
    let account = if claude { "claude/api" } else { "codex/api" };
    let mut config = if claude {
        claude_config(
            upstream,
            vec![claude_paid(account, upstream)],
            Some(account),
        )
    } else {
        codex_config(vec![paid(account, upstream)], Some(account))
    };
    config.api_overflow.emergency_ceiling_usd = cap;
    if claude {
        config.pools.claude.overflow = config.api_overflow.clone();
    } else {
        config.pools.codex.overflow = config.api_overflow.clone();
    }
    config
}

fn cp16_inline_body(claude: bool) -> serde_json::Value {
    if claude {
        json!({"model": "claude-sonnet-5", "max_tokens": 8,
            "messages": [{"role": "user", "content": "hi"}]})
    } else {
        json!({"model": PAID_MODEL, "max_output_tokens": 8, "stream": true, "input": "hi"})
    }
}

async fn cp16_unbounded_inputs(claude: bool) {
    let shapes = if claude {
        vec![
            json!({"mcp_servers": [{"type": "url", "url": "https://example.invalid/mcp"}]}),
            json!({"container": "container_fixture"}),
            json!({"messages": [{"role": "user", "content": [{"type": "document", "source": {"type": "file", "file_id": "file_fixture"}}]}]}),
            json!({"messages": [{"role": "user", "content": [{"type": "image", "source": {"type": "url", "url": "https://example.invalid/image"}}]}]}),
            json!({"tools": [{"type": "web_search_20250305", "name": "web_search"}]}),
            json!({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}),
            json!({"tools": [{"type": "code_execution_20250825", "name": "code_execution"}]}),
        ]
    } else {
        vec![
            json!({"previous_response_id": "resp_fixture"}),
            json!({"conversation": "conv_fixture"}),
            json!({"prompt": {"id": "pmpt_fixture"}}),
            json!({"input": [{"role": "user", "content": [{"type": "input_file", "file_id": "file_fixture"}]}]}),
            json!({"input": [{"role": "user", "content": [{"type": "input_image", "image_url": "https://example.invalid/image"}]}]}),
            json!({"tools": [{"type": "web_search"}]}),
        ]
    };
    for mode in ["emergency", "project", "uncapped"] {
        let recorder = Recorder::bind(always_ok()).await;
        let lanes = authority();
        let cap = (mode == "emergency").then_some(100.0);
        let app = App::serve(cp16_config(claude, &recorder.url(), cap), shared(&lanes)).await;
        let dir = tempfile::tempdir().unwrap();
        let ceiling = Arc::new(open_ceiling(dir.path()));
        let grant = if mode == "project" {
            ceiling
                .apply_policy(ceiling_policy(1, 100_000_000, 100_000_000, 0))
                .unwrap();
            assert!(app.state.attach_paid_ceiling(ceiling));
            let mut claims = paid_root(Some(AUTHORITY_REF));
            if claude {
                claims.allowed_models =
                    std::collections::BTreeSet::from(["claude-sonnet-5".to_owned()]);
            }
            Some(sign(&claims))
        } else {
            None
        };
        let path = if claude { MESSAGES_PATH } else { CODEX_PATH };
        for shape in &shapes {
            let mut body = cp16_inline_body(claude);
            body.as_object_mut()
                .unwrap()
                .extend(shape.as_object().unwrap().clone());
            let response = app
                .post(path, body, Some(CLIENT_TOKEN), grant.as_deref())
                .await;
            if mode == "uncapped" {
                assert_eq!(response.status().as_u16(), 200, "{mode}: {shape}");
                response.bytes().await.unwrap();
            } else {
                assert_eq!(response.status().as_u16(), 400, "{mode}: {shape}");
                assert!(response.headers().get("retry-after").is_none());
                let refusal: serde_json::Value = response.json().await.unwrap();
                assert_eq!(refusal["error"]["code"], "hard_cap_unsupported_input");
                assert_eq!(refusal["retryability"], "final");
                assert_eq!(recorder.paid_hits(), 0, "refusal precedes upstream");
            }
        }
        assert_eq!(
            recorder.paid_hits(),
            if mode == "uncapped" { shapes.len() } else { 0 }
        );
        // A supported inline request proves the capped fixture has a live route.
        let response = app
            .post(
                path,
                cp16_inline_body(claude),
                Some(CLIENT_TOKEN),
                grant.as_deref(),
            )
            .await;
        assert_eq!(response.status().as_u16(), 200);
        response.bytes().await.unwrap();
    }
}

#[tokio::test]
async fn cp16_openai_provider_state_files_and_hosted_tools_refuse_only_under_a_cap() {
    cp16_unbounded_inputs(false).await;
}

#[tokio::test]
async fn cp16_anthropic_provider_state_files_and_server_tools_refuse_only_under_a_cap() {
    cp16_unbounded_inputs(true).await;
}

#[tokio::test]
async fn cp16_unpriced_beta_refuses_before_upstream_only_under_a_cap() {
    for claude in [false, true] {
        for capped in [false, true] {
            let recorder = Recorder::bind(always_ok()).await;
            let app = App::serve(
                cp16_config(claude, &recorder.url(), capped.then_some(100.0)),
                None,
            )
            .await;
            let path = if claude { MESSAGES_PATH } else { CODEX_PATH };
            let authorization = format!("Bearer {CLIENT_TOKEN}");
            let headers = if claude {
                vec![
                    ("x-api-key", CLIENT_TOKEN),
                    ("anthropic-beta", "unpriced-fixture-beta"),
                ]
            } else {
                vec![
                    ("authorization", authorization.as_str()),
                    ("openai-beta", "unpriced-fixture-beta"),
                ]
            };
            let response = app
                .post_headers(path, cp16_inline_body(claude), &headers)
                .await;
            assert_eq!(response.status().as_u16(), if capped { 400 } else { 200 });
            response.bytes().await.unwrap();
            assert_eq!(recorder.paid_hits(), usize::from(!capped));
        }
    }
}

#[tokio::test]
async fn cp16_auto_to_priority_is_pinned_to_default_before_the_strict_hold() {
    for mode in ["emergency", "project", "uncapped"] {
        // This provider project defaults to priority. Only an explicit default
        // request selects Standard, so an unpinned auto request fails the witness.
        let recorder = Recorder::bind(Arc::new(|seen| {
            let body: serde_json::Value = serde_json::from_slice(&seen.body).unwrap();
            let served = match body.get("service_tier").and_then(|tier| tier.as_str()) {
                Some("default") => "default",
                _ => "priority",
            };
            let model = seen.model.as_deref().unwrap();
            let sse = codex_sse(model).replace(
                "\"object\":\"response\"",
                &format!("\"object\":\"response\",\"service_tier\":\"{served}\""),
            );
            axum::response::Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(axum::body::Body::from(sse))
                .unwrap()
        }))
        .await;
        let lanes = authority();
        let app = App::serve(
            cp16_config(
                false,
                &recorder.url(),
                (mode == "emergency").then_some(100.0),
            ),
            shared(&lanes),
        )
        .await;
        let dir = tempfile::tempdir().unwrap();
        let ceiling = Arc::new(open_ceiling(dir.path()));
        let grant = if mode == "project" {
            ceiling
                .apply_policy(ceiling_policy(1, 100_000_000, 100_000_000, 0))
                .unwrap();
            assert!(app.state.attach_paid_ceiling(ceiling.clone()));
            Some(sign(&paid_root(Some(AUTHORITY_REF))))
        } else {
            None
        };
        for tier in [
            None,
            Some(json!(null)),
            Some(json!("auto")),
            Some(json!("priority")),
        ] {
            let mut body = cp16_inline_body(false);
            if let Some(tier) = &tier {
                body["service_tier"] = tier.clone();
            }
            let response = app
                .post(CODEX_PATH, body, Some(CLIENT_TOKEN), grant.as_deref())
                .await;
            assert_eq!(response.status().as_u16(), 200);
            let response = response.text().await.unwrap();
            let seen = recorder.seen();
            let forwarded: serde_json::Value =
                serde_json::from_slice(&seen.last().unwrap().body).unwrap();
            if mode == "uncapped" || tier == Some(json!("priority")) {
                assert_eq!(forwarded.get("service_tier"), tier.as_ref());
                assert!(response.contains("\"service_tier\":\"priority\""));
            } else {
                assert_eq!(
                    forwarded["service_tier"], "default",
                    "CP16 auto-tier detector"
                );
                assert!(response.contains("\"service_tier\":\"default\""));
            }
        }
        assert_eq!(recorder.paid_hits(), 4);
        if mode == "project" {
            let snapshot = ceiling.snapshot(&project()).unwrap().unwrap();
            assert_eq!(snapshot.overflow.outstanding_micros, 0);
            assert!(snapshot.overflow.consumed_micros > 0);
            assert!(snapshot.overflow.consumed_micros < 100_000_000);
        }
    }
}
