//! The team daily budget through both adapters (team wave PR 6, BEY-7684).
//!
//! Each half migrates a fresh store and records a [`LedgerBehaviour`]: the
//! verdict on every CHECK fixture row of 0006, then every step of
//! one ledger scenario (a missing revision refused fail-closed; a revision
//! proposed and applied; admissions held and refused at the cap before any
//! debit; settlements that write the usage fact and move burn in one
//! transaction, an unknown price at the reserved micros; another team's
//! domain untouched; a same-day revision that never rewrites the day; the
//! next day seeded from it; a removed budget expiring to zero at the next
//! boundary; a stopped process's holds booked conservatively), and the rows,
//! facts and applied revision it leaves. The SQLite half runs in every test
//! build and is held to the expectations written here; the PostgreSQL half
//! (feature `pg-tests`) is held to the same and then compared with the SQLite
//! half directly, on the same server the store parity test uses.
//!
//! Sabotage observed (recorded in the PR): admit before checking the row
//! (hold `reserve` then compare) and the third admission of day 0 is held,
//! so `burn + held` passes the budget and
//! `parity_sqlite_team_budget_refuses_at_the_cap_before_any_debit` fails;
//! settle an unknown price at zero and day 0's burn is 300, not 700, so the
//! same test fails.

use serde_json::{json, Map};

use super::{check, unique, uuid, Verdict, DEPLOYMENT, ORG, OTHER_ORG};
use crate::store::fact::FactRow;
use crate::store::sqlite::SqliteStore;
use crate::store::StoreError;
use crate::team_budget::{
    cost_of, utc_day, Admission, BudgetRefusalKind, BudgetRow, Cost, Coverage, FactKeys, Hold,
    ObservedAttempt, PolicyApplication, TeamSettingsDocument, CAP_SOURCE_DEFAULT, DAILY_BUDGET_KEY,
    MS_PER_DAY,
};

/// The organization the CHECK fixtures write, apart from the scenario's.
const FIXTURE_ORG: &str = "66666666-6666-4666-8666-666666666666";

/// The scenario's first day: day 20,000 after the epoch, in milliseconds.
const DAY0_MS: u64 = 20_000 * MS_PER_DAY;

/// `day` days after day 0, plus `ms` milliseconds.
fn at(day: u64, ms: u64) -> u64 {
    DAY0_MS + day * MS_PER_DAY + ms
}

fn us(ms: u64) -> i64 {
    i64::try_from(ms).expect("small") * 1_000
}

/// The proposal a revision of `organization_id` makes, with or without a
/// daily budget, observed at `observed_ms`.
fn proposal(
    organization_id: &str,
    revision: i64,
    budget: Option<u64>,
    observed_ms: u64,
) -> PolicyApplication {
    let mut values = Map::new();
    if let Some(amount) = budget {
        values.insert(
            DAILY_BUDGET_KEY.to_owned(),
            json!({"pool": "overflow", "kind": "daily", "amount_micros": amount}),
        );
    }
    PolicyApplication::observe(
        &TeamSettingsDocument {
            organization_id: organization_id.to_owned(),
            revision,
            values,
        },
        us(observed_ms),
        &|_| true,
    )
    .expect("a valid revision")
}

/// The policy application CHECK fixture of 0006: each refused row breaks
/// exactly one constraint.
fn policy_cases() -> Vec<(String, PolicyApplication, Verdict)> {
    let base = proposal(FIXTURE_ORG, 10, Some(1_000), at(0, 0));
    let with = |revision: i64, edit: &dyn Fn(&mut PolicyApplication)| -> PolicyApplication {
        let mut row = base.clone();
        row.settings_revision = revision;
        edit(&mut row);
        row
    };
    vec![
        ("a proposal".into(), base.clone(), Verdict::Accepted),
        (
            "the same revision again".into(),
            base.clone(),
            unique(&["organization_id", "settings_revision"]),
        ),
        (
            "a subscription budget pool: the subscription has no micro cap".into(),
            with(11, &|r: &mut PolicyApplication| {
                r.daily_budget_pool = Some("subscription".to_owned())
            }),
            check("policy_applications_daily_budget_pool_check"),
        ),
        (
            "a weekly budget kind".into(),
            with(12, &|r: &mut PolicyApplication| {
                r.daily_budget_kind = Some("weekly".to_owned())
            }),
            check("policy_applications_daily_budget_kind_check"),
        ),
        (
            "a negative budget".into(),
            with(13, &|r: &mut PolicyApplication| {
                r.daily_budget_micros = Some(-1)
            }),
            check("policy_applications_daily_budget_micros_check"),
        ),
        (
            "a budget pool without an amount".into(),
            with(14, &|r: &mut PolicyApplication| {
                r.daily_budget_micros = None
            }),
            check("policy_applications_daily_budget_check"),
        ),
        (
            "a per-person cap of 17".into(),
            with(15, &|r: &mut PolicyApplication| {
                r.per_person_concurrency = Some(17);
                r.cap_source = "team:15".to_owned();
            }),
            check("policy_applications_per_person_concurrency_check"),
        ),
        (
            "a team cap source with no cap".into(),
            with(16, &|r: &mut PolicyApplication| {
                r.cap_source = "team:16".to_owned()
            }),
            check("policy_applications_cap_source_check"),
        ),
        (
            "a cap source naming another revision".into(),
            with(17, &|r: &mut PolicyApplication| {
                r.per_person_concurrency = Some(2);
                r.cap_source = "team:3".to_owned();
            }),
            check("policy_applications_cap_source_check"),
        ),
        (
            "applied before it was observed".into(),
            with(18, &|r: &mut PolicyApplication| {
                r.applied_at_us = Some(r.observed_at_us - 1)
            }),
            check("policy_applications_applied_check"),
        ),
        (
            "a source other than the service's settings".into(),
            with(19, &|r: &mut PolicyApplication| {
                r.source = "environment".to_owned()
            }),
            check("policy_applications_source_check"),
        ),
        (
            "an empty default model".into(),
            with(20, &|r: &mut PolicyApplication| {
                r.default_model = Some(String::new())
            }),
            check("policy_applications_default_model_check"),
        ),
        (
            "a negative revision".into(),
            with(-1, &|r: &mut PolicyApplication| {
                r.cap_source = CAP_SOURCE_DEFAULT.to_owned()
            }),
            check("policy_applications_settings_revision_check"),
        ),
        (
            "a refusal word outside the closed set".into(),
            with(22, &|r: &mut PolicyApplication| {
                r.default_model = Some("claude-nonesuch-9".to_owned());
                r.default_model_refusal = Some("unknown_model".to_owned());
            }),
            check("policy_applications_default_model_refusal_check"),
        ),
        (
            "a refusal with no model to refuse".into(),
            with(23, &|r: &mut PolicyApplication| {
                r.default_model_refusal = Some("model_not_in_catalog".to_owned());
            }),
            check("policy_applications_refused_model_check"),
        ),
        (
            "an unlisted default model, recorded with its refusal".into(),
            with(24, &|r: &mut PolicyApplication| {
                r.default_model = Some("claude-nonesuch-9".to_owned());
                r.default_model_refusal = Some("model_not_in_catalog".to_owned());
            }),
            Verdict::Accepted,
        ),
        (
            "a budget valued at another basis".into(),
            with(25, &|r: &mut PolicyApplication| {
                r.budget_valuation_basis = Some("subscription".to_owned());
            }),
            check("policy_applications_budget_valuation_basis_check"),
        ),
        (
            "a budget that states no valuation basis".into(),
            with(26, &|r: &mut PolicyApplication| {
                r.budget_valuation_basis = None
            }),
            check("policy_applications_budget_valuation_check"),
        ),
        (
            "a revision with a team cap".into(),
            with(21, &|r: &mut PolicyApplication| {
                r.per_person_concurrency = Some(4);
                r.cap_source = "team:21".to_owned();
            }),
            Verdict::Accepted,
        ),
    ]
}

/// The burn row CHECK fixture of 0006: each refused row breaks exactly one
/// constraint. The domain key refuses a second row for one domain, and the
/// pool CHECK a subscription cap row: the store's half of the
/// no-second-authority rule.
fn burn_cases() -> Vec<(String, BudgetRow, Verdict)> {
    let day = utc_day(at(0, 0));
    let base = BudgetRow {
        organization_id: FIXTURE_ORG.to_owned(),
        pool: "overflow".to_owned(),
        kind: "daily".to_owned(),
        utc_day: day,
        amount_micros: 1_000,
        burn_micros: 0,
        held_micros: 0,
        settings_revision: 10,
        updated_at_us: us(at(0, 0)),
        valuation_basis: "overflow_list_price".to_owned(),
        ..BudgetRow::default()
    };
    let with = |edit: &dyn Fn(&mut BudgetRow)| -> BudgetRow {
        let mut row = base.clone();
        edit(&mut row);
        row
    };
    vec![
        ("a seeded day".into(), base.clone(), Verdict::Accepted),
        (
            "a second cap row for the same domain".into(),
            with(&|r: &mut BudgetRow| r.amount_micros = 5_000),
            unique(&["organization_id", "pool", "kind", "utc_day"]),
        ),
        (
            "a subscription cap row".into(),
            with(&|r: &mut BudgetRow| r.pool = "subscription".to_owned()),
            check("team_budget_burn_pool_check"),
        ),
        (
            "a weekly kind".into(),
            with(&|r: &mut BudgetRow| r.kind = "weekly".to_owned()),
            check("team_budget_burn_kind_check"),
        ),
        (
            "a negative amount".into(),
            with(&|r: &mut BudgetRow| {
                r.utc_day = utc_day(at(1, 0));
                r.amount_micros = -1;
            }),
            check("team_budget_burn_amount_micros_check"),
        ),
        (
            "a burn not conserved across its parts".into(),
            with(&|r: &mut BudgetRow| {
                r.utc_day = utc_day(at(1, 0));
                r.burn_micros = 5;
            }),
            check("team_budget_burn_conservation_check"),
        ),
        (
            "a negative part that still sums".into(),
            with(&|r: &mut BudgetRow| {
                r.utc_day = utc_day(at(1, 0));
                r.burn_known_micros = -1;
                r.burn_unknown_micros = 1;
            }),
            check("team_budget_burn_parts_check"),
        ),
        (
            "a negative pending count".into(),
            with(&|r: &mut BudgetRow| {
                r.utc_day = utc_day(at(1, 0));
                r.pending_calls = -1;
            }),
            check("team_budget_burn_calls_check"),
        ),
        (
            "a burn valued at the subscription".into(),
            with(&|r: &mut BudgetRow| {
                r.utc_day = utc_day(at(1, 0));
                r.valuation_basis = "subscription".to_owned();
            }),
            check("team_budget_burn_valuation_basis_check"),
        ),
        (
            "a negative hold".into(),
            with(&|r: &mut BudgetRow| {
                r.utc_day = utc_day(at(1, 0));
                r.held_micros = -1;
            }),
            check("team_budget_burn_held_micros_check"),
        ),
        (
            "a negative revision".into(),
            with(&|r: &mut BudgetRow| {
                r.utc_day = utc_day(at(1, 0));
                r.settings_revision = -1;
            }),
            check("team_budget_burn_settings_revision_check"),
        ),
        (
            "the next day's row".into(),
            with(&|r: &mut BudgetRow| r.utc_day = utc_day(at(1, 0))),
            Verdict::Accepted,
        ),
    ]
}

/// The usage fact a settlement writes: Throttle's request id and the
/// engine's operation id, the basis and the cost the settlement knows, the
/// turn key for display; no commission (the port carries none yet).
fn settled_fact(n: u32, now_ms: u64, cost: &Cost) -> FactRow {
    let mut fact = FactRow::new(
        &uuid(5_000 + n),
        us(now_ms),
        DEPLOYMENT,
        ORG,
        "request",
        "hv-inferenced",
        &format!("budget-{n}"),
    );
    fact.catalog_revision = Some("0123456789abc".to_owned());
    fact.provider = Some("anthropic".to_owned());
    fact.basis = cost.basis().map(|basis| basis.wire().to_owned());
    fact.settled_cost_micros = cost.fact_cost_micros();
    fact.turn_key = Some(format!("turn-{n}"));
    fact.request_id = Some(uuid(6_000 + n));
    fact.operation_id = Some(uuid(7_000 + n));
    fact.settlement_coverage = Some(cost.coverage().wire().to_owned());
    fact
}

const PRICED: ObservedAttempt = ObservedAttempt {
    paid: true,
    served: true,
    settled_micros: Some(300),
};
const UNPRICED: ObservedAttempt = ObservedAttempt {
    paid: true,
    served: true,
    settled_micros: None,
};
const SUBSCRIPTION: ObservedAttempt = ObservedAttempt {
    paid: false,
    served: true,
    settled_micros: None,
};

/// What one adapter did with the fixtures and the scenario.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LedgerBehaviour {
    policy_verdicts: Vec<(String, Verdict)>,
    burn_verdicts: Vec<(String, Verdict)>,
    /// Each scenario step and what it answered, as `Debug` text.
    steps: Vec<(String, String)>,
    /// `ORG`'s rows, newest day first.
    rows: Vec<BudgetRow>,
    other_rows: Vec<BudgetRow>,
    facts: Vec<FactKeys>,
    applied_revision: Option<i64>,
    proposed_but_unapplied: Option<Option<i64>>,
}

fn outcome<T: std::fmt::Debug>(result: &Result<T, StoreError>) -> String {
    match result {
        Ok(value) => format!("{value:?}"),
        Err(error) => format!("error: {error}"),
    }
}

fn hold_of(admission: &Result<Admission, StoreError>) -> Hold {
    match admission {
        Ok(Admission::Admitted(hold)) => hold.clone(),
        other => panic!("expected an admission: {other:?}"),
    }
}

fn observe_sqlite() -> Result<LedgerBehaviour, StoreError> {
    let mut store = SqliteStore::open_in_memory()?;
    store.migrate()?;
    let mut policy_verdicts = Vec::new();
    for (label, row, _) in policy_cases() {
        policy_verdicts.push((label, Verdict::from(store.record_policy_proposal(&row))));
    }
    let mut burn_verdicts = Vec::new();
    for (label, row, _) in burn_cases() {
        burn_verdicts.push((label, Verdict::from(store.plant_team_budget_row(&row))));
    }

    let mut steps = Vec::new();
    let mut step = |label: &str, text: String| steps.push((label.to_owned(), text));
    let t = at(0, 1_000);
    step(
        "no applied revision refuses fail-closed",
        outcome(&store.admit_team_budget(ORG, 100, t)),
    );
    store.record_policy_proposal(&proposal(ORG, 1, Some(1_000), t))?;
    step(
        "a proposal is not applied",
        outcome(&store.admit_team_budget(ORG, 100, t)),
    );
    step(
        "revision 1 applies and seeds the day",
        outcome(&store.apply_policy(ORG, 1, t + 1)),
    );
    let first = store.admit_team_budget(ORG, 400, t + 2);
    step("400 is held", outcome(&first));
    let second = store.admit_team_budget(ORG, 400, t + 3);
    step("400 more is held", outcome(&second));
    step(
        "a third 400 passes the cap and is refused before any debit",
        outcome(&store.admit_team_budget(ORG, 400, t + 4)),
    );
    let (h1, h2) = (hold_of(&first), hold_of(&second));
    let priced = cost_of(&[PRICED], true);
    step(
        "a priced settlement books its cost with its fact",
        outcome(&store.settle_team_budget(
            &h1,
            priced.burn_micros(&h1),
            priced.coverage(),
            &[settled_fact(1, t + 5, &priced)],
            t + 5,
        )),
    );
    let unknown = cost_of(&[UNPRICED], true);
    step(
        "an unknown price books the reserved micros",
        outcome(&store.settle_team_budget(
            &h2,
            unknown.burn_micros(&h2),
            unknown.coverage(),
            &[settled_fact(2, t + 6, &unknown)],
            t + 6,
        )),
    );
    let third = store.admit_team_budget(ORG, 300, t + 7);
    step("300 fits exactly", outcome(&third));
    step(
        "nothing is left at the cap",
        outcome(&store.admit_team_budget(ORG, 0, t + 8)),
    );
    let h3 = hold_of(&third);
    let subscription = cost_of(&[SUBSCRIPTION], true);
    step(
        "a subscription settlement books nothing and keeps its fact",
        outcome(&store.settle_team_budget(
            &h3,
            subscription.burn_micros(&h3),
            subscription.coverage(),
            &[settled_fact(3, t + 9, &subscription)],
            t + 9,
        )),
    );
    step(
        "a hold settles once",
        outcome(&store.settle_team_budget(&h3, 0, Coverage::Known, &[], t + 9)),
    );
    store.record_policy_proposal(&proposal(OTHER_ORG, 1, Some(50), t))?;
    step(
        "another team's revision applies to its own domain",
        outcome(&store.apply_policy(OTHER_ORG, 1, t + 10)),
    );
    step(
        "another team's admission",
        outcome(&store.admit_team_budget(OTHER_ORG, 10, t + 11)),
    );
    store.record_policy_proposal(&proposal(ORG, 2, Some(5_000), t + 12))?;
    step(
        "a same-day revision never rewrites the day",
        outcome(&store.apply_policy(ORG, 2, t + 13)),
    );
    let day1 = at(1, 5);
    let fourth = store.admit_team_budget(ORG, 2_000, day1);
    step("the next day is seeded from revision 2", outcome(&fourth));
    store.record_policy_proposal(&proposal(ORG, 3, None, day1 + 1))?;
    step(
        "a revision removing the budget keeps today's",
        outcome(&store.apply_policy(ORG, 3, day1 + 2)),
    );
    let fifth = store.admit_team_budget(ORG, 1, day1 + 3);
    step("today still admits", outcome(&fifth));
    step(
        "a stopped process's holds are booked as burn",
        outcome(&store.recover_team_budget_holds(ORG, day1 + 4)),
    );
    let h4 = hold_of(&fourth);
    step(
        "a recovered hold cannot settle again",
        outcome(&store.settle_team_budget(&h4, 10, Coverage::Known, &[], day1 + 5)),
    );
    step(
        "a removed budget is zero after the boundary",
        outcome(&store.admit_team_budget(ORG, 1, at(2, 5))),
    );
    step(
        "a revision applies once and in order",
        outcome(&store.apply_policy(ORG, 2, at(2, 6))),
    );

    Ok(LedgerBehaviour {
        policy_verdicts,
        burn_verdicts,
        steps,
        rows: store.team_budget_rows(ORG, 10)?,
        other_rows: store.team_budget_rows(OTHER_ORG, 10)?,
        facts: store.fact_keys(ORG)?,
        applied_revision: store
            .latest_applied_policy(ORG)?
            .map(|policy| policy.settings_revision),
        proposed_but_unapplied: store
            .policy_application(FIXTURE_ORG, 10)?
            .map(|policy| policy.applied_at_us),
    })
}

#[cfg(feature = "pg-tests")]
async fn observe_postgres(
    mut store: crate::store::postgres::PgStore,
) -> Result<LedgerBehaviour, StoreError> {
    super::team_usage::ledger_fixture(&store).await?;
    store.migrate().await?;
    let mut policy_verdicts = Vec::new();
    for (label, row, _) in policy_cases() {
        policy_verdicts.push((
            label,
            Verdict::from(store.record_policy_proposal(&row).await),
        ));
    }
    let mut burn_verdicts = Vec::new();
    for (label, row, _) in burn_cases() {
        burn_verdicts.push((
            label,
            Verdict::from(store.plant_team_budget_row(&row).await),
        ));
    }

    let mut steps: Vec<(String, String)> = Vec::new();
    let t = at(0, 1_000);
    let r = store.admit_team_budget(ORG, 100, t).await;
    steps.push((
        "no applied revision refuses fail-closed".into(),
        outcome(&r),
    ));
    store
        .record_policy_proposal(&proposal(ORG, 1, Some(1_000), t))
        .await?;
    let r = store.admit_team_budget(ORG, 100, t).await;
    steps.push(("a proposal is not applied".into(), outcome(&r)));
    let r = store.apply_policy(ORG, 1, t + 1).await;
    steps.push(("revision 1 applies and seeds the day".into(), outcome(&r)));
    let first = store.admit_team_budget(ORG, 400, t + 2).await;
    steps.push(("400 is held".into(), outcome(&first)));
    let second = store.admit_team_budget(ORG, 400, t + 3).await;
    steps.push(("400 more is held".into(), outcome(&second)));
    let r = store.admit_team_budget(ORG, 400, t + 4).await;
    steps.push((
        "a third 400 passes the cap and is refused before any debit".into(),
        outcome(&r),
    ));
    let (h1, h2) = (hold_of(&first), hold_of(&second));
    let priced = cost_of(&[PRICED], true);
    let r = store
        .settle_team_budget(
            &h1,
            priced.burn_micros(&h1),
            priced.coverage(),
            &[settled_fact(1, t + 5, &priced)],
            t + 5,
        )
        .await;
    steps.push((
        "a priced settlement books its cost with its fact".into(),
        outcome(&r),
    ));
    let unknown = cost_of(&[UNPRICED], true);
    let r = store
        .settle_team_budget(
            &h2,
            unknown.burn_micros(&h2),
            unknown.coverage(),
            &[settled_fact(2, t + 6, &unknown)],
            t + 6,
        )
        .await;
    steps.push((
        "an unknown price books the reserved micros".into(),
        outcome(&r),
    ));
    let third = store.admit_team_budget(ORG, 300, t + 7).await;
    steps.push(("300 fits exactly".into(), outcome(&third)));
    let r = store.admit_team_budget(ORG, 0, t + 8).await;
    steps.push(("nothing is left at the cap".into(), outcome(&r)));
    let h3 = hold_of(&third);
    let subscription = cost_of(&[SUBSCRIPTION], true);
    let r = store
        .settle_team_budget(
            &h3,
            subscription.burn_micros(&h3),
            subscription.coverage(),
            &[settled_fact(3, t + 9, &subscription)],
            t + 9,
        )
        .await;
    steps.push((
        "a subscription settlement books nothing and keeps its fact".into(),
        outcome(&r),
    ));
    let r = store
        .settle_team_budget(&h3, 0, Coverage::Known, &[], t + 9)
        .await;
    steps.push(("a hold settles once".into(), outcome(&r)));
    store
        .record_policy_proposal(&proposal(OTHER_ORG, 1, Some(50), t))
        .await?;
    let r = store.apply_policy(OTHER_ORG, 1, t + 10).await;
    steps.push((
        "another team's revision applies to its own domain".into(),
        outcome(&r),
    ));
    let r = store.admit_team_budget(OTHER_ORG, 10, t + 11).await;
    steps.push(("another team's admission".into(), outcome(&r)));
    store
        .record_policy_proposal(&proposal(ORG, 2, Some(5_000), t + 12))
        .await?;
    let r = store.apply_policy(ORG, 2, t + 13).await;
    steps.push((
        "a same-day revision never rewrites the day".into(),
        outcome(&r),
    ));
    let day1 = at(1, 5);
    let fourth = store.admit_team_budget(ORG, 2_000, day1).await;
    steps.push((
        "the next day is seeded from revision 2".into(),
        outcome(&fourth),
    ));
    store
        .record_policy_proposal(&proposal(ORG, 3, None, day1 + 1))
        .await?;
    let r = store.apply_policy(ORG, 3, day1 + 2).await;
    steps.push((
        "a revision removing the budget keeps today's".into(),
        outcome(&r),
    ));
    let fifth = store.admit_team_budget(ORG, 1, day1 + 3).await;
    steps.push(("today still admits".into(), outcome(&fifth)));
    let r = store.recover_team_budget_holds(ORG, day1 + 4).await;
    steps.push((
        "a stopped process's holds are booked as burn".into(),
        outcome(&r),
    ));
    let h4 = hold_of(&fourth);
    let r = store
        .settle_team_budget(&h4, 10, Coverage::Known, &[], day1 + 5)
        .await;
    steps.push(("a recovered hold cannot settle again".into(), outcome(&r)));
    let r = store.admit_team_budget(ORG, 1, at(2, 5)).await;
    steps.push((
        "a removed budget is zero after the boundary".into(),
        outcome(&r),
    ));
    let r = store.apply_policy(ORG, 2, at(2, 6)).await;
    steps.push(("a revision applies once and in order".into(), outcome(&r)));

    Ok(LedgerBehaviour {
        policy_verdicts,
        burn_verdicts,
        steps,
        rows: store.team_budget_rows(ORG, 10).await?,
        other_rows: store.team_budget_rows(OTHER_ORG, 10).await?,
        facts: store.fact_keys(ORG).await?,
        applied_revision: store
            .latest_applied_policy(ORG)
            .await?
            .map(|policy| policy.settings_revision),
        proposed_but_unapplied: store
            .policy_application(FIXTURE_ORG, 10)
            .await?
            .map(|policy| policy.applied_at_us),
    })
}

/// A row of `ORG` with its money, its revision, its last write and its
/// coverage: `(burn_known, burn_unknown, settled_calls, unknown_calls,
/// pending_calls)`.
fn budget_row(
    day: u64,
    amount: i64,
    burn: i64,
    held: i64,
    revision: i64,
    updated_ms: u64,
    coverage: (i64, i64, i64, i64, i64),
) -> BudgetRow {
    BudgetRow {
        organization_id: ORG.to_owned(),
        pool: "overflow".to_owned(),
        kind: "daily".to_owned(),
        utc_day: utc_day(at(day, 0)),
        amount_micros: amount,
        burn_micros: burn,
        held_micros: held,
        settings_revision: revision,
        updated_at_us: us(updated_ms),
        valuation_basis: "overflow_list_price".to_owned(),
        burn_known_micros: coverage.0,
        burn_unknown_micros: coverage.1,
        settled_calls: coverage.2,
        unknown_calls: coverage.3,
        pending_calls: coverage.4,
    }
}

fn assert_fixtures(behaviour: &LedgerBehaviour, dialect: &str) {
    let policies = policy_cases();
    assert_eq!(behaviour.policy_verdicts.len(), policies.len());
    for ((label, verdict), (_, _, want)) in behaviour.policy_verdicts.iter().zip(&policies) {
        assert_eq!(verdict, want, "{dialect}: {label}");
    }
    let burns = burn_cases();
    assert_eq!(behaviour.burn_verdicts.len(), burns.len());
    for ((label, verdict), (_, _, want)) in behaviour.burn_verdicts.iter().zip(&burns) {
        assert_eq!(verdict, want, "{dialect}: {label}");
    }
    assert_eq!(
        behaviour.proposed_but_unapplied,
        Some(None),
        "{dialect}: a proposal stays unapplied until its application"
    );
}

/// The money assertions: refusal before any debit, conservation, unknown
/// never zero, non-fungibility, seed-if-absent and the boundary.
fn step_text<'a>(behaviour: &'a LedgerBehaviour, label: &str, dialect: &str) -> &'a str {
    behaviour
        .steps
        .iter()
        .find(|(name, _)| name == label)
        .map(|(_, text)| text.as_str())
        .unwrap_or_else(|| panic!("{dialect}: no step {label:?}"))
}

fn assert_ledger(behaviour: &LedgerBehaviour, dialect: &str) {
    let step = |label: &str| step_text(behaviour, label, dialect);
    let missing = step("no applied revision refuses fail-closed");
    assert!(
        missing.contains("SettingsRevisionMissing") && missing.contains("retry_after_ms: None"),
        "{dialect}: {missing}"
    );
    assert!(
        step("a proposal is not applied").contains("SettingsRevisionMissing"),
        "{dialect}: nothing applies without an application"
    );
    let refused = step("a third 400 passes the cap and is refused before any debit");
    assert!(
        refused.contains(&format!("{:?}", BudgetRefusalKind::Spent)),
        "{dialect}: {refused}"
    );
    assert!(
        refused.contains(&format!("retry_after_ms: Some({})", MS_PER_DAY - 1_000 - 4)),
        "{dialect}: the boundary resets a positive budget: {refused}"
    );
    assert!(
        step("nothing is left at the cap").contains("Spent"),
        "{dialect}"
    );
    for label in [
        "a priced settlement books its cost with its fact",
        "an unknown price books the reserved micros",
        "a subscription settlement books nothing and keeps its fact",
    ] {
        assert_eq!(step(label), "()", "{dialect}: {label}");
    }
    assert!(
        step("a hold settles once").starts_with("error: invalid input: no open hold"),
        "{dialect}"
    );
    assert!(
        step("a recovered hold cannot settle again").starts_with("error: invalid input"),
        "{dialect}"
    );
    assert_eq!(
        step("a stopped process's holds are booked as burn"),
        "2001",
        "{dialect}: the two open holds of day 1"
    );
    let zero = step("a removed budget is zero after the boundary");
    assert!(
        zero.contains("Spent") && zero.contains("retry_after_ms: None"),
        "{dialect}: a removed budget expires to zero and no boundary resets it: {zero}"
    );
    assert!(
        step("a revision applies once and in order").starts_with("error: invalid input"),
        "{dialect}"
    );
    // The rows: day 0 burned 300 (priced) + 400 (unknown, at its hold) +
    // 0 (subscription) of 1,000, and was never rewritten by revision 2; day 1
    // was seeded from revision 2 and its holds were booked; day 2 was seeded
    // from revision 3, which carries no budget.
    let day2 = budget_row(2, 0, 0, 0, 3, at(2, 5), (0, 0, 0, 0, 0));
    let day1 = budget_row(1, 5_000, 2_001, 0, 2, at(1, 9), (0, 2_001, 0, 2, 0));
    let day0 = budget_row(0, 1_000, 700, 0, 1, at(0, 1_009), (300, 400, 2, 1, 0));
    assert_eq!(behaviour.rows, vec![day2, day1, day0], "{dialect}");
    for row in &behaviour.rows {
        assert!(
            row.burn_micros + row.held_micros <= row.amount_micros || row.amount_micros == 0,
            "{dialect}: conservation: {row:?}"
        );
        assert_eq!(
            row.burn_micros,
            row.burn_known_micros + row.burn_unknown_micros,
            "{dialect}: the burn is conserved across its parts (L24 A09/A10)"
        );
    }
    // Non-fungible: another team's admission held on its own domain only.
    let other = &behaviour.other_rows;
    assert_eq!(other.len(), 1, "{dialect}");
    assert_eq!(
        (
            other[0].amount_micros,
            other[0].held_micros,
            other[0].burn_micros,
            other[0].pending_calls
        ),
        (50, 10, 0, 1),
        "{dialect}"
    );
    // The three settled facts carry both join keys; the basis and cost are
    // the settlement's, unknown left NULL, never zero.
    let fact = |n: u32, basis: Option<&str>, cost: Option<i64>, coverage: &str| FactKeys {
        request_id: Some(uuid(6_000 + n)),
        operation_id: Some(uuid(7_000 + n)),
        basis: basis.map(str::to_owned),
        settled_cost_micros: cost,
        turn_key: Some(format!("turn-{n}")),
        commission: None,
        settlement_coverage: Some(coverage.to_owned()),
    };
    assert_eq!(
        behaviour.facts,
        vec![
            fact(1, Some("overflow_list_price"), Some(300), "known"),
            fact(2, None, None, "unknown"),
            fact(3, Some("subscription"), None, "known"),
        ],
        "{dialect}"
    );
    assert_eq!(behaviour.applied_revision, Some(3), "{dialect}");
}

#[test]
fn parity_sqlite_team_budget_fixtures_match_the_verdicts() {
    let behaviour = observe_sqlite().expect("the SQLite half runs");
    assert_fixtures(&behaviour, "sqlite");
}

#[test]
fn parity_sqlite_team_budget_refuses_at_the_cap_before_any_debit() {
    let behaviour = observe_sqlite().expect("the SQLite half runs");
    assert_ledger(&behaviour, "sqlite");
}

/// The sabotage twin of the cap check: a ledger that holds before it
/// checks admits the third 400 of day 0, and the conservation assert turns
/// red. Run on the real SQLite store by planting the would-be hold.
#[test]
fn sabotage_debiting_before_the_check_turns_the_conservation_assert_red() {
    let mut store = SqliteStore::open_in_memory().expect("open");
    store.migrate().expect("migrate");
    let t = at(0, 1_000);
    store
        .record_policy_proposal(&proposal(ORG, 1, Some(1_000), t))
        .expect("propose");
    store.apply_policy(ORG, 1, t + 1).expect("apply");
    for offset in 2..4 {
        hold_of(&store.admit_team_budget(ORG, 400, t + offset));
    }
    // The sabotaged order: debit the hold, then look at the row.
    let mut row = store
        .team_budget_row(ORG, &utc_day(t))
        .expect("read")
        .expect("seeded");
    row.held_micros += 400;
    let conserved = row.burn_micros + row.held_micros <= row.amount_micros;
    assert!(
        !conserved,
        "a debit before the check passes the cap; the conservation assert must see it"
    );
    // The real ledger refused the same call before any debit.
    assert!(matches!(
        store.admit_team_budget(ORG, 400, t + 4),
        Ok(Admission::Refused(_))
    ));
    let after = store
        .team_budget_row(ORG, &utc_day(t))
        .expect("read")
        .expect("seeded");
    assert_eq!(after.held_micros, 800, "nothing was debited by the refusal");
}

#[cfg(feature = "pg-tests")]
#[test]
fn parity_postgres_team_budget_half_matches_the_sqlite_half() {
    use super::{pg_url, report};
    let Some(url) = pg_url() else {
        assert!(
            std::env::var_os("HV_INFERENCE_REQUIRE_PG").is_none(),
            "HV_INFERENCE_REQUIRE_PG is set, but neither HV_INFERENCE_TEST_PG nor \
             THROTTLE_RC_TEST_PG names a PostgreSQL server"
        );
        report(
            "parity: SKIPPED the team budget's PostgreSQL half: no HV_INFERENCE_TEST_PG \
             or THROTTLE_RC_TEST_PG names a server, so the PostgreSQL team budget is \
             unproven by this run",
        );
        return;
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a runtime");
    let observed = runtime.block_on(async move {
        use tokio_postgres::NoTls;
        let admin_config: tokio_postgres::Config = url.parse().expect("a PostgreSQL URL");
        let (admin, connection) = admin_config.connect(NoTls).await.expect("connect");
        tokio::spawn(connection);
        let database = format!(
            "hv_inference_parity_budget_{}_{}",
            std::process::id(),
            crate::store::now_ms()
        );
        admin
            .batch_execute(&format!("CREATE DATABASE {database}"))
            .await
            .expect("create a throwaway database");
        let mut config = admin_config.clone();
        config.dbname(&database);
        let (client, connection) = config.connect(NoTls).await.expect("connect to it");
        let handle = tokio::spawn(connection);
        let observed = observe_postgres(crate::store::postgres::PgStore::new(client)).await;
        let _ = handle.await;
        admin
            .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
            .await
            .expect("drop the throwaway database");
        observed
    });
    let postgres = observed.expect("the PostgreSQL half runs");
    let sqlite = observe_sqlite().expect("the SQLite half runs");
    assert_fixtures(&postgres, "postgres");
    assert_ledger(&postgres, "postgres");
    assert_eq!(
        postgres, sqlite,
        "the two adapters did different things with the team budget"
    );
    report("parity: the team budget's PostgreSQL half MATCHED the SQLite half");
}
