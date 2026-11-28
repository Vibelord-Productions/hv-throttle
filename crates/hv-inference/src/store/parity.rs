//! The parity test: one fixture set through both adapters.
//!
//! Each half migrates a fresh store and records an [`Observation`]: the
//! journal, the introspected column catalogue, the verdict on every CHECK
//! fixture row (accepted, or refused by which named constraint), the
//! tokenomics columns read back, and the request-class rollup's bounded read
//! after store-side folds. The SQLite half runs in every test build and is
//! held to the expectations written here. The PostgreSQL half (feature
//! `pg-tests`) runs where `HV_INFERENCE_TEST_PG` (or the control slice's
//! `THROTTLE_RC_TEST_PG`) names a server: it is held to the same
//! expectations, and then compared with the SQLite half directly, the
//! catalogue through the fixed type table. Without a server it writes a
//! `SKIPPED` line straight to stderr, which libtest does not capture, so the
//! skip is visible beside its `... ok`; `HV_INFERENCE_REQUIRE_PG=1` turns it
//! into a failure. `crates/hv-inference/scripts/pg-parity.sh` runs the half
//! on an in-job PostgreSQL 16 (scripts/verify-pg.sh's server).
//!
//! Sabotage observed (recorded in the PR): drop
//! `facts_cache_write_split_sum_check` from sqlite/0002 and a row whose 5m and
//! 1h shares do not sum to its total is accepted, so
//! `parity_sqlite_check_behaviour_matches_the_fixture_verdicts` fails; remap
//! `guardian` to `main`, or `overflow` to `subscription`, in the SQLite
//! adapter's fold and
//! `parity_sqlite_rollup_read_keeps_each_class_as_the_fact_stored_it` fails;
//! stop the SQLite adapter advancing the `fact_seq` cursor (as two writers
//! that skipped the cursor lock would both read one value) and the second fact
//! of an organization is refused by `facts_organization_fact_seq_key`, so
//! `parity_sqlite_fact_seq_is_strictly_monotonic_per_organization` fails.

use super::catalogue::{expected, Catalogue};
use super::fact::{FactDimensions, FactRow};
use super::migrations::{Dialect, JournalRow, MIGRATIONS, WRITER_SCHEMA};
use super::request::{AdmissionRow, IntrospectionVerdictRow, RequestRow};
use super::rollup::{day_bounds_us, GrainCounts, RequestClassDailyRow, RequestClassRead};
use super::sqlite::SqliteStore;
use super::{Refusal, StoreError};

// The team daily budget through both adapters (team wave PR 6): a child
// module, so it shares this harness's fixtures and its PostgreSQL server.
mod commission_ledger;
mod cursor_scope;
mod session_ledger;
mod spent_jti;
mod team_budget;
mod team_usage;

const DEPLOYMENT: &str = "11111111-1111-4111-8111-111111111111";
const ORG: &str = "22222222-2222-4222-8222-222222222222";
const OTHER_ORG: &str = "33333333-3333-4333-8333-333333333333";
const TEAM_A: &str = "44444444-4444-4444-8444-44444444444a";
const TEAM_B: &str = "44444444-4444-4444-8444-44444444444b";
const USER_1: &str = "55555555-5555-4555-8555-555555555551";
const USER_2: &str = "55555555-5555-4555-8555-555555555552";
const DAY: &str = "2026-11-08";
const PREVIOUS_DAY: &str = "2026-11-07";
const MODEL: &str = "claude-opus-5-5";

fn uuid(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012x}")
}

fn day_start() -> i64 {
    day_bounds_us(DAY).expect("a day").0
}

/// `DAY` at hh:mm UTC, in microseconds.
fn at(hour: i64, minute: i64) -> i64 {
    day_start() + (hour * 3_600 + minute * 60) * 1_000_000
}

fn some(text: &str) -> Option<String> {
    Some(text.to_owned())
}

/// A request fact of `ORG` with a provider, model and lane.
fn fact(n: u32, occurred_at_us: i64) -> FactRow {
    let mut fact = FactRow::new(
        &uuid(n),
        occurred_at_us,
        DEPLOYMENT,
        ORG,
        "request",
        "edge",
        &format!("evt-{n}"),
    );
    fact.catalog_revision = some("0123456789abc");
    fact.provider = some("anthropic");
    fact.model = some(MODEL);
    fact.lane = some("subscription");
    fact
}

fn with(n: u32, edit: impl FnOnce(&mut FactRow)) -> FactRow {
    let mut row = fact(n, at(9, 0) + i64::from(n));
    edit(&mut row);
    row
}

/// What a store did with one fixture row.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Refused(Refusal),
    Failed(String),
}

impl From<Result<(), StoreError>> for Verdict {
    fn from(result: Result<(), StoreError>) -> Self {
        match result {
            Ok(()) => Verdict::Accepted,
            Err(StoreError::Refused(refusal)) => Verdict::Refused(refusal),
            Err(other) => Verdict::Failed(other.to_string()),
        }
    }
}

fn check(name: &str) -> Verdict {
    Verdict::Refused(Refusal::Check(name.to_owned()))
}

fn unique(columns: &[&str]) -> Verdict {
    Verdict::Refused(Refusal::Unique(
        columns.iter().map(|c| (*c).to_owned()).collect(),
    ))
}

/// The CHECK fixture: every row with the verdict both stores must reach.
/// Each refused row breaks exactly one constraint. Rows are applied in order
/// (the two key rows repeat the first row's keys).
fn check_cases() -> Vec<(String, FactRow, Verdict)> {
    let baseline = fact(1, at(9, 0));
    let mut cases: Vec<(String, FactRow, Verdict)> = vec![
        (
            "baseline, the six dimensions absent".into(),
            baseline.clone(),
            Verdict::Accepted,
        ),
        (
            "the six dimensions present and consistent".into(),
            full_dimensions_fact(),
            Verdict::Accepted,
        ),
        (
            "a split without a native total is not judged".into(),
            with(3, |f| {
                f.native_cache_write_5m_tokens = Some(1);
                f.native_cache_write_1h_tokens = Some(2);
            }),
            Verdict::Accepted,
        ),
        (
            "5m + 1h does not sum to the native total".into(),
            with(4, |f| {
                f.native_cache_write_tokens = Some(100);
                f.native_cache_write_5m_tokens = Some(40);
                f.native_cache_write_1h_tokens = Some(50);
            }),
            check("facts_cache_write_split_sum_check"),
        ),
        (
            "a negative 5m share that still sums".into(),
            with(5, |f| {
                f.native_cache_write_tokens = Some(100);
                f.native_cache_write_5m_tokens = Some(-5);
                f.native_cache_write_1h_tokens = Some(105);
            }),
            check("facts_cache_write_split_nonnegative_check"),
        ),
        (
            "a request class outside the fourteen".into(),
            with(6, |f| f.request_class = some("classifier")),
            check("facts_request_class_check"),
        ),
        (
            "a request class in the wrong case".into(),
            with(7, |f| f.request_class = some("Main")),
            check("facts_request_class_check"),
        ),
        (
            "capacity class paid (the lane's word)".into(),
            with(8, |f| f.capacity_class = some("paid")),
            check("facts_capacity_class_check"),
        ),
        (
            "service tier fast (the tariff's word)".into(),
            with(9, |f| f.service_tier = some("fast")),
            check("facts_service_tier_check"),
        ),
        (
            "a client class with a space".into(),
            with(10, |f| f.client_class = some("Claude Code")),
            check("facts_client_class_check"),
        ),
        (
            "a client class of 65 characters".into(),
            with(11, |f| f.client_class = Some("x".repeat(65))),
            check("facts_client_class_check"),
        ),
        (
            "an empty client class".into(),
            with(12, |f| f.client_class = some("")),
            check("facts_client_class_check"),
        ),
        (
            "a client class starting with a digit".into(),
            with(13, |f| f.client_class = some("1password")),
            check("facts_client_class_check"),
        ),
        (
            "a client class of 64 characters".into(),
            with(14, |f| f.client_class = Some("x".repeat(64))),
            Verdict::Accepted,
        ),
        (
            "a lane outside the donor's three".into(),
            with(15, |f| f.lane = some("overflow")),
            check("facts_lane_check"),
        ),
        (
            "a provider outside the old ten labels".into(),
            with(16, |f| f.provider = some("bedrock")),
            Verdict::Accepted,
        ),
        (
            "a kind outside the four".into(),
            with(17, |f| f.kind = "usage".to_owned()),
            check("facts_kind_check"),
        ),
        (
            "a lease-team fact naming a user".into(),
            with(18, |f| {
                f.attribution_grain = some("lease-team");
                f.user_id = some(USER_1);
            }),
            check("facts_grain_user_check"),
        ),
        (
            "a grainless fact naming a user".into(),
            with(19, |f| f.user_id = some(USER_1)),
            check("facts_grain_user_check"),
        ),
        (
            "an unknown attribution grain".into(),
            with(20, |f| f.attribution_grain = some("guessed")),
            check("facts_attribution_grain_check"),
        ),
        (
            "observed_positive input with zero tokens".into(),
            with(21, |f| {
                f.input_state = some("observed_positive");
                f.input_tokens = Some(0);
            }),
            check("facts_input_state_count_check"),
        ),
        (
            "a served model under sent_fallback".into(),
            with(22, |f| {
                f.served_model = some(MODEL);
                f.model_provenance = some("sent_fallback");
            }),
            check("facts_served_model_provenance_check"),
        ),
        (
            "an unknown model provenance".into(),
            with(23, |f| f.model_provenance = some("guessed")),
            check("facts_model_provenance_check"),
        ),
        (
            "an unknown token vector".into(),
            with(24, |f| f.token_vector = some("mixed")),
            check("facts_token_vector_check"),
        ),
        (
            "an unknown cache-write state".into(),
            with(25, |f| f.cache_write_state = some("maybe")),
            check("facts_cache_write_state_check"),
        ),
        (
            "a settled fact's basis, turn key, commission and join keys (0006)".into(),
            with(26, |f| {
                f.basis = some("overflow_list_price");
                f.turn_key = some("turn-26");
                f.commission = some("commission-26");
                f.request_id = Some(uuid(2_026));
                f.operation_id = Some(uuid(3_026));
            }),
            Verdict::Accepted,
        ),
        (
            "a basis outside the two".into(),
            with(27, |f| f.basis = some("list_price")),
            check("facts_basis_check"),
        ),
        (
            "an empty commission".into(),
            with(28, |f| f.commission = some("")),
            check("facts_commission_check"),
        ),
        (
            "the baseline's source identity again".into(),
            {
                let mut dup = baseline.clone();
                dup.id = uuid(900);
                dup
            },
            unique(&["deployment_id", "source", "source_event_id", "occurred_at"]),
        ),
        (
            "the baseline's primary key again".into(),
            {
                let mut dup = baseline;
                dup.source_event_id = "evt-primary-key-again".to_owned();
                dup
            },
            unique(&["id", "occurred_at"]),
        ),
    ];
    for (index, revision) in [
        "0000000000000",
        "fffffffffffff",
        "pre-catalog",
        "0123456789ABC",
        "0123456789ab",
        "0123456789abcd",
        "",
        "pre-catalog ",
        " pre-catalog",
        "pre-catalog\n",
        "0123456789abc\n",
        "0123456789abg",
        "0123456789abé",
    ]
    .into_iter()
    .enumerate()
    {
        let verdict = if index < 3 {
            Verdict::Accepted
        } else {
            check("facts_catalog_revision_check")
        };
        cases.push((
            format!("catalogue revision {revision:?}"),
            with(300 + index as u32, |f| f.catalog_revision = some(revision)),
            verdict,
        ));
    }
    cases.push((
        "an absent catalogue revision".into(),
        with(350, |f| f.catalog_revision = None),
        Verdict::Refused(Refusal::NotNull("catalog_revision".into())),
    ));
    let mut n = 100;
    let mut accepted = |label: String, edit: &dyn Fn(&mut FactRow)| {
        n += 1;
        let row = with(n, edit);
        cases.push((label, row, Verdict::Accepted));
    };
    for class in super::vocab::RequestClass::LABELS {
        accepted(format!("request class {class}"), &|f: &mut FactRow| {
            f.request_class = some(class)
        });
    }
    for class in super::vocab::CapacityClass::LABELS {
        accepted(format!("capacity class {class}"), &|f: &mut FactRow| {
            f.capacity_class = some(class)
        });
    }
    for tier in super::vocab::ServiceTier::LABELS {
        accepted(format!("service tier {tier}"), &|f: &mut FactRow| {
            f.service_tier = some(tier)
        });
    }
    cases
}

/// Case 2: all six tokenomics columns, consistent with each other.
fn full_dimensions_fact() -> FactRow {
    with(2, |f| {
        f.cache_write_tokens = Some(100);
        f.cache_write_state = some("observed_positive");
        f.native_cache_write_tokens = Some(100);
        f.native_cache_write_5m_tokens = Some(40);
        f.native_cache_write_1h_tokens = Some(60);
        f.request_class = some("guardian");
        f.capacity_class = some("overflow");
        f.client_class = some("claude-code");
        f.service_tier = some("priority");
    })
}

fn full_dimensions() -> FactDimensions {
    FactDimensions {
        native_cache_write_5m_tokens: Some(40),
        native_cache_write_1h_tokens: Some(60),
        request_class: some("guardian"),
        capacity_class: some("overflow"),
        client_class: some("claude-code"),
        service_tier: some("priority"),
    }
}

/// An install-login fact of `ORG` with its three class labels.
fn classed(
    n: u32,
    occurred_at_us: i64,
    team_user: Option<(&str, &str)>,
    classes: Option<(&str, &str, &str)>,
) -> FactRow {
    let mut f = fact(n, occurred_at_us);
    if let Some((team, user)) = team_user {
        f.team_id = some(team);
        f.user_id = some(user);
        f.attribution_grain = some("install-login");
    }
    if let Some((request, capacity, tier)) = classes {
        f.request_class = some(request);
        f.capacity_class = some(capacity);
        f.service_tier = some(tier);
    }
    f
}

const MAIN_SUBSCRIPTION: (&str, &str, &str) = ("main", "subscription", "standard");

/// The rollup fixture. On `DAY`, `ORG` holds two main/subscription facts of
/// two teams, one guardian fact, an overflow request and its refusal, and a
/// fact from before 0002 with no labels. Outside the fold: a tool call, the
/// last microsecond of the previous day, the first of the next, and a fact of
/// another organization.
fn rollup_facts() -> Vec<FactRow> {
    let a1 = Some((TEAM_A, USER_1));
    let mut f1 = classed(101, at(9, 0), a1, Some(MAIN_SUBSCRIPTION));
    f1.input_tokens = Some(100);
    f1.cache_write_tokens = Some(40);
    f1.cache_write_state = some("observed_positive");
    f1.native_cache_write_tokens = Some(40);
    f1.native_cache_write_5m_tokens = Some(10);
    f1.native_cache_write_1h_tokens = Some(30);
    f1.cache_read_tokens = Some(500);
    f1.output_tokens = Some(20);
    f1.delivered_output_tokens = Some(20);
    f1.settled_cost_micros = Some(1_000);
    f1.list_cost_micros = Some(1_500);

    let mut f2 = classed(
        102,
        at(10, 0),
        Some((TEAM_B, USER_2)),
        Some(MAIN_SUBSCRIPTION),
    );
    f2.input_tokens = Some(200);
    f2.output_tokens = Some(30);
    f2.list_cost_micros = Some(2_500);

    let mut f3 = classed(
        103,
        at(11, 0),
        a1,
        Some(("guardian", "subscription", "standard")),
    );
    f3.input_tokens = Some(7);
    f3.output_tokens = Some(3);
    f3.list_cost_micros = Some(10);

    let overflow = Some(("main", "overflow", "priority"));
    let mut f4 = classed(104, at(12, 0), a1, overflow);
    f4.input_tokens = Some(50);
    f4.cache_write_tokens = Some(60);
    f4.native_cache_write_tokens = Some(60);
    f4.native_cache_write_5m_tokens = Some(0);
    f4.native_cache_write_1h_tokens = Some(60);
    f4.output_tokens = Some(5);
    f4.settled_cost_micros = Some(900);
    f4.list_cost_micros = Some(900);

    let mut f5 = classed(105, at(12, 1), a1, overflow);
    f5.kind = "refusal".to_owned();
    f5.refusal_reason = some("pool_exhausted");

    let mut f6 = classed(106, at(13, 0), None, None);
    f6.input_tokens = Some(1);
    f6.output_tokens = Some(1);

    let mut f7 = classed(107, at(14, 0), a1, Some(MAIN_SUBSCRIPTION));
    f7.kind = "tool_call".to_owned();
    f7.input_tokens = Some(999);

    let mut f8 = classed(108, day_start() - 1, a1, Some(MAIN_SUBSCRIPTION));
    f8.input_tokens = Some(5);

    let mut f9 = classed(109, at(9, 30), None, Some(MAIN_SUBSCRIPTION));
    f9.organization_id = Some(OTHER_ORG.to_owned());
    f9.attribution_grain = some("caller");
    f9.input_tokens = Some(11);

    let mut f10 = classed(
        110,
        day_start() + 86_400_000_000,
        a1,
        Some(MAIN_SUBSCRIPTION),
    );
    f10.input_tokens = Some(13);

    vec![f1, f2, f3, f4, f5, f6, f7, f8, f9, f10]
}

/// An organization-grain row with its keys set and every figure empty.
fn row(
    bucket_date: &str,
    grain: Option<&str>,
    classes: Option<(&str, &str, &str)>,
) -> RequestClassDailyRow {
    RequestClassDailyRow {
        bucket_date: bucket_date.to_owned(),
        deployment_id: DEPLOYMENT.to_owned(),
        attribution_grain: grain.map(str::to_owned),
        provider: some("anthropic"),
        model: some(MODEL),
        request_class: classes.map(|c| c.0.to_owned()),
        capacity_class: classes.map(|c| c.1.to_owned()),
        service_tier: classes.map(|c| c.2.to_owned()),
        ..RequestClassDailyRow::default()
    }
}

/// `ORG`'s organization grain on `DAY`, in the read's order: guardian, then
/// main by capacity class (overflow before subscription), then the unlabelled
/// fact's NULL keys last. The guardian row is never folded into main and the
/// overflow row never into subscription.
fn expected_day_rows() -> Vec<RequestClassDailyRow> {
    let il = Some("install-login");
    let guardian = RequestClassDailyRow {
        request_count: 1,
        input_tokens_sum: Some(7),
        input_tokens_measured: 1,
        output_tokens_sum: Some(3),
        output_tokens_measured: 1,
        list_cost_micros_sum: Some(10),
        list_cost_micros_measured: 1,
        ..row(DAY, il, Some(("guardian", "subscription", "standard")))
    };
    let overflow = RequestClassDailyRow {
        request_count: 1,
        refusal_count: 1,
        input_tokens_sum: Some(50),
        input_tokens_measured: 1,
        cache_write_tokens_sum: Some(60),
        cache_write_tokens_measured: 1,
        output_tokens_sum: Some(5),
        output_tokens_measured: 1,
        cache_write_5m_tokens_sum: Some(0),
        cache_write_5m_tokens_measured: 1,
        cache_write_1h_tokens_sum: Some(60),
        cache_write_1h_tokens_measured: 1,
        settled_cost_micros_sum: Some(900),
        settled_cost_micros_measured: 1,
        list_cost_micros_sum: Some(900),
        list_cost_micros_measured: 1,
        ..row(DAY, il, Some(("main", "overflow", "priority")))
    };
    let main = RequestClassDailyRow {
        request_count: 2,
        input_tokens_sum: Some(300),
        input_tokens_measured: 2,
        cache_write_tokens_sum: Some(40),
        cache_write_tokens_measured: 1,
        cache_read_tokens_sum: Some(500),
        cache_read_tokens_measured: 1,
        output_tokens_sum: Some(50),
        output_tokens_measured: 2,
        delivered_output_tokens_sum: Some(20),
        delivered_output_tokens_measured: 1,
        cache_write_5m_tokens_sum: Some(10),
        cache_write_5m_tokens_measured: 1,
        cache_write_1h_tokens_sum: Some(30),
        cache_write_1h_tokens_measured: 1,
        settled_cost_micros_sum: Some(1_000),
        settled_cost_micros_measured: 1,
        list_cost_micros_sum: Some(4_000),
        list_cost_micros_measured: 2,
        ..row(DAY, il, Some(MAIN_SUBSCRIPTION))
    };
    let unlabelled = RequestClassDailyRow {
        request_count: 1,
        input_tokens_sum: Some(1),
        input_tokens_measured: 1,
        output_tokens_sum: Some(1),
        output_tokens_measured: 1,
        ..row(DAY, None, None)
    };
    vec![guardian, overflow, main, unlabelled]
}

fn expected_previous_day_row() -> RequestClassDailyRow {
    RequestClassDailyRow {
        request_count: 1,
        input_tokens_sum: Some(5),
        input_tokens_measured: 1,
        ..row(PREVIOUS_DAY, Some("install-login"), Some(MAIN_SUBSCRIPTION))
    }
}

fn expected_other_org_row() -> RequestClassDailyRow {
    RequestClassDailyRow {
        request_count: 1,
        input_tokens_sum: Some(11),
        input_tokens_measured: 1,
        ..row(DAY, Some("caller"), Some(MAIN_SUBSCRIPTION))
    }
}

/// `ORG`'s facts among [`rollup_facts`] (all but the other organization's).
const ROLLUP_ORG_FACTS: i64 = 9;

/// Single-fact inserts alternating `ORG` and `OTHER_ORG`, a week before
/// `DAY` (outside every folded day).
fn interleaved_facts() -> Vec<FactRow> {
    (201..=206)
        .map(|n| {
            let mut f = fact(n, day_start() - 7 * 86_400_000_000 + i64::from(n));
            if n % 2 == 0 {
                f.organization_id = Some(OTHER_ORG.to_owned());
            }
            f
        })
        .collect()
}

/// Two more `ORG` facts in one transaction.
fn interleaved_batch() -> Vec<FactRow> {
    (207..=208)
        .map(|n| fact(n, day_start() - 7 * 86_400_000_000 + i64::from(n)))
        .collect()
}

/// `(id, fact_seq)` for `ids` numbered from 1, in insertion order.
fn numbered(ids: &[u32]) -> Vec<(String, i64)> {
    (1_i64..).zip(ids).map(|(seq, n)| (uuid(*n), seq)).collect()
}

// ---------------------------------------------------------------------------
// 0005: the remote path's request record and introspection verdict
// ---------------------------------------------------------------------------

/// The engine's operation id the retried request carries (a UUIDv7).
const OPERATION: &str = "01890a5d-ac96-774b-bcce-b302099a8057";
const OTHER_OPERATION: &str = "01890a5d-ac96-774b-bcce-b302099a8058";
/// A person's principal id, as the introspection answer names it.
const PERSON: &str = "oidc-6b1e0c5a";
/// RFC 7638's example thumbprint: 43 base64url characters.
const THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
/// A benchmark campaign's reserved machine principal (VIBE-3730), as the
/// introspection answer of a campaign trial session names it.
const CAMPAIGN: &str = "campaign-7c1d2e9f";

/// A served remote request of `ORG`, stamped from a live answer.
fn served_request(n: u32) -> RequestRow {
    RequestRow {
        outcome: some("admitted"),
        dispatch_billing: None,
        payload_digest: Some(format!("sha256:{n:064x}")),
        request_class: Some("interactive".to_owned()),
        catalog_revision: Some("17".to_owned()),
        request_id: uuid(n),
        operation_id: some(OPERATION),
        received_at_us: at(10, 0) + i64::from(n),
        ingress: "remote".to_owned(),
        route: "served".to_owned(),
        refusal: None,
        principal_kind: some("person"),
        principal_id: some(PERSON),
        organization_id: some(ORG),
        machine_id: some("machine-a"),
        session_method: some("browser_pkce"),
        key_thumbprint: some(THUMBPRINT),
        actor_kind: some("person"),
        actor_id: some(PERSON),
        role: some("member"),
        lane: None,
        attribution: some(r#"{"session":null,"agent":null}"#),
        settings_revision: Some(7),
        capacity_cause: None,
        capacity_scope: None,
    }
}

/// A served remote request of `ORG` under a campaign trial session (0017,
/// VIBE-3730): the session method is `campaign_trial`, and its principal and
/// its actor are the campaign's machine, never a person. Its operation is
/// its own, so the retried operation's count stands.
fn trial_request(n: u32) -> RequestRow {
    let mut row = served_request(n);
    row.operation_id = Some(uuid(0x1700 + n));
    row.principal_kind = some("machine");
    row.principal_id = some(CAMPAIGN);
    row.session_method = some("campaign_trial");
    row.actor_kind = some("machine");
    row.actor_id = some(CAMPAIGN);
    row
}

/// A served remote request of `ORG` with the billing its call was admitted
/// under (0018), on an operation of its own.
fn billed_request(n: u32, billing: &str) -> RequestRow {
    let mut request = served_request(n);
    request.operation_id = Some(uuid(n + 0x1000));
    request.dispatch_billing = some(billing);
    request
}

/// Claims exercise both the team key and the NULL organization key.
fn native_claim_rows(organization: Option<&str>) -> (RequestRow, RequestRow, RequestRow) {
    let mut original = served_request(if organization.is_some() {
        0x1701
    } else {
        0x1711
    });
    original.organization_id = organization.map(str::to_owned);
    original.ingress = "uds".to_owned();
    original.operation_id = Some(uuid(0x1700));
    original.outcome = None;
    let mut retry = original.clone();
    retry.request_id = uuid(if organization.is_some() {
        0x1702
    } else {
        0x1712
    });
    let mut conflict = retry.clone();
    conflict.request_id = uuid(if organization.is_some() {
        0x1703
    } else {
        0x1713
    });
    conflict.payload_digest = Some("sha256:another".to_owned());
    (original, retry, conflict)
}

/// A remote request refused before any identity was known.
fn refused_request(n: u32, refusal: &str) -> RequestRow {
    RequestRow {
        request_id: uuid(n),
        received_at_us: at(10, 30) + i64::from(n),
        ingress: "remote".to_owned(),
        route: "refused".to_owned(),
        refusal: some(refusal),
        ..RequestRow::default()
    }
}

fn verdict(n: u32, organization_id: Option<&str>, verdict: &str) -> IntrospectionVerdictRow {
    IntrospectionVerdictRow {
        request_id: uuid(n),
        organization_id: organization_id.map(str::to_owned),
        verdict: verdict.to_owned(),
        answered_ms: 3,
    }
}

/// The per-person cap's refusal row for request `n` of `ORG`.
fn cap_refusal(n: u32) -> AdmissionRow {
    AdmissionRow {
        request_id: uuid(n),
        organization_id: ORG.to_owned(),
        principal_id: PERSON.to_owned(),
        in_flight_before: Some(2),
        cap: Some(2),
        cap_source: some("team:7"),
        verdict: "refused_cap".to_owned(),
        cause: some("concurrency"),
        scope: some("person"),
        detail: None,
        retry_after_ms: None,
        ..Default::default()
    }
}

/// The missing-revision refusal row for request `n` of `ORG`.
fn revision_refusal(n: u32) -> AdmissionRow {
    AdmissionRow {
        request_id: uuid(n),
        organization_id: ORG.to_owned(),
        principal_id: PERSON.to_owned(),
        in_flight_before: None,
        cap: None,
        cap_source: None,
        verdict: "refused_unknown_revision".to_owned(),
        cause: some("pool"),
        scope: some("team"),
        detail: some("settings_revision_missing"),
        retry_after_ms: None,
        ..Default::default()
    }
}

/// A request of `ORG`'s person refused by the cap or the settings read.
fn admission_refused_request(n: u32, refusal: &str, cause: &str, scope: &str) -> RequestRow {
    let mut row = served_request(n);
    row.operation_id = some(OTHER_OPERATION);
    row.route = "refused".to_owned();
    row.refusal = some(refusal);
    row.capacity_cause = some(cause);
    row.capacity_scope = some(scope);
    row
}

type RequestCase = (
    String,
    RequestRow,
    Option<IntrospectionVerdictRow>,
    Option<AdmissionRow>,
    Verdict,
);

/// The 0005 fixture: every row with the verdict both stores must reach.
/// Each refused row breaks exactly one constraint; rows apply in order (the
/// last repeats the first row's key).
fn request_cases() -> Vec<RequestCase> {
    let case = |label: &str,
                row: RequestRow,
                answer: Option<IntrospectionVerdictRow>,
                want: Verdict| (label.to_owned(), row, answer, None, want);
    let admitted = |label: &str, row: RequestRow, admission: AdmissionRow, want: Verdict| {
        let answer = IntrospectionVerdictRow {
            request_id: row.request_id.clone(),
            organization_id: some(ORG),
            verdict: "live".to_owned(),
            answered_ms: 3,
        };
        (label.to_owned(), row, Some(answer), Some(admission), want)
    };
    let mut capacity = served_request(0x505);
    capacity.operation_id = some(OTHER_OPERATION);
    capacity.route = "refused".to_owned();
    capacity.refusal = some("concurrency");
    capacity.capacity_cause = some("concurrency");
    capacity.capacity_scope = some("person");
    let mut not_live = refused_request(0x504, "not_live");
    not_live.key_thumbprint = some(THUMBPRINT);
    let mut bad_ingress = refused_request(0x506, "proof_invalid");
    bad_ingress.ingress = "tcp".to_owned();
    let mut bad_route = refused_request(0x507, "proof_invalid");
    bad_route.route = "dropped".to_owned();
    let mut served_with_refusal = served_request(0x508);
    served_with_refusal.refusal = some("not_live");
    let mut unstamped = served_request(0x509);
    unstamped.principal_id = None;
    unstamped.actor_kind = None;
    unstamped.actor_id = None;
    let mut machine = served_request(0x50a);
    machine.session_method = some("machine_standing");
    // 0017's one row CHECK ties a campaign trial to its machine: each wrong
    // pair is its own row, and each breaks that CHECK alone.
    let mut person_as_machine_actor = served_request(0x521);
    person_as_machine_actor.actor_kind = some("machine");
    let mut trial_as_person_actor = trial_request(0x522);
    trial_as_person_actor.actor_kind = some("person");
    let mut trial_of_a_person = trial_request(0x523);
    trial_of_a_person.principal_kind = some("person");
    let mut person_of_a_machine = served_request(0x524);
    person_of_a_machine.principal_kind = some("machine");
    let mut trial_without_its_actor = refused_request(0x525, "not_live");
    trial_without_its_actor.session_method = some("campaign_trial");
    let mut half_capacity = refused_request(0x50b, "concurrency");
    half_capacity.capacity_cause = some("concurrency");
    let mut half_actor = refused_request(0x50c, "not_live");
    half_actor.actor_kind = some("person");
    let mut short_thumbprint = refused_request(0x50d, "not_live");
    short_thumbprint.key_thumbprint = some("abc");
    vec![
        case(
            "a served remote request with its live verdict",
            served_request(0x501),
            Some(verdict(0x501, Some(ORG), "live")),
            Verdict::Accepted,
        ),
        case(
            "a retry of the same operation: its own request id",
            served_request(0x502),
            Some(verdict(0x502, Some(ORG), "live")),
            Verdict::Accepted,
        ),
        case(
            "refused before any identity: no organization, no verdict",
            refused_request(0x503, "malformed_credential"),
            None,
            Verdict::Accepted,
        ),
        case(
            "refused not_live with its verdict",
            not_live,
            Some(verdict(0x504, None, "not_live")),
            Verdict::Accepted,
        ),
        admitted(
            "a capacity refusal carries its cause, scope and admission row",
            capacity,
            cap_refusal(0x505),
            Verdict::Accepted,
        ),
        admitted(
            "a missing settings revision carries its admission row",
            admission_refused_request(0x50f, "settings_revision_missing", "pool", "team"),
            revision_refusal(0x50f),
            Verdict::Accepted,
        ),
        admitted(
            "an admission verdict outside the set refuses its request too",
            admission_refused_request(0x510, "concurrency", "concurrency", "person"),
            AdmissionRow {
                verdict: "maybe".to_owned(),
                ..cap_refusal(0x510)
            },
            check("admissions_verdict_check"),
        ),
        admitted(
            "a refused admission without its cause",
            admission_refused_request(0x511, "concurrency", "concurrency", "person"),
            AdmissionRow {
                cause: None,
                scope: None,
                ..cap_refusal(0x511)
            },
            check("admissions_refusal_check"),
        ),
        admitted(
            "an unknown revision without its closed detail",
            admission_refused_request(0x512, "settings_revision_missing", "pool", "team"),
            AdmissionRow {
                detail: None,
                ..revision_refusal(0x512)
            },
            check("admissions_detail_pair_check"),
        ),
        admitted(
            "a budget decision with invalid budget_domain",
            admission_refused_request(0x513, "concurrency", "concurrency", "person"),
            AdmissionRow {
                budget_domain: some(""),
                ..cap_refusal(0x513)
            },
            check("admissions_budget_domain_check"),
        ),
        admitted(
            "a budget decision with invalid reserved_micros",
            admission_refused_request(0x514, "concurrency", "concurrency", "person"),
            AdmissionRow {
                reserved_micros: Some(-1),
                ..cap_refusal(0x514)
            },
            check("admissions_reserved_micros_check"),
        ),
        admitted(
            "a budget decision with invalid burn_before_micros",
            admission_refused_request(0x515, "concurrency", "concurrency", "person"),
            AdmissionRow {
                burn_before_micros: Some(-1),
                ..cap_refusal(0x515)
            },
            check("admissions_burn_before_micros_check"),
        ),
        case(
            "an ingress outside the set",
            bad_ingress,
            None,
            check("requests_ingress_check"),
        ),
        case(
            "a route outside the set",
            bad_route,
            None,
            check("requests_route_check"),
        ),
        case(
            "a served request with a refusal",
            served_with_refusal,
            None,
            check("requests_refusal_check"),
        ),
        case(
            "a served remote request without its stamp",
            unstamped,
            None,
            check("requests_remote_stamp_check"),
        ),
        case(
            "a machine actor's session method",
            machine,
            None,
            check("requests_session_methods_check"),
        ),
        case(
            "a campaign trial's request, stamped with its machine",
            trial_request(0x520),
            Some(verdict(0x520, Some(ORG), "live")),
            Verdict::Accepted,
        ),
        case(
            "a person's session with a machine actor",
            person_as_machine_actor,
            None,
            check("requests_trial_machine_check"),
        ),
        case(
            "a campaign trial with a person actor",
            trial_as_person_actor,
            None,
            check("requests_trial_machine_check"),
        ),
        case(
            "a campaign trial of a person principal",
            trial_of_a_person,
            None,
            check("requests_trial_machine_check"),
        ),
        case(
            "a person's session of a machine principal",
            person_of_a_machine,
            None,
            check("requests_trial_machine_check"),
        ),
        case(
            "a campaign trial with no actor and no principal",
            trial_without_its_actor,
            None,
            check("requests_trial_machine_check"),
        ),
        case(
            "a cause without its scope",
            half_capacity,
            None,
            check("requests_capacity_pair_check"),
        ),
        case(
            "an actor kind without its id",
            half_actor,
            None,
            check("requests_actor_check"),
        ),
        case(
            "a thumbprint that is not 43 characters",
            short_thumbprint,
            None,
            check("requests_key_thumbprint_check"),
        ),
        case(
            "a verdict outside the set refuses its request too",
            refused_request(0x50e, "unreachable"),
            Some(verdict(0x50e, None, "maybe")),
            check("introspection_verdicts_verdict_check"),
        ),
        case(
            "a request id recorded twice",
            refused_request(0x501, "proof_invalid"),
            None,
            unique(&["request_id"]),
        ),
        // 0018: the billing a claimed call was admitted under. Each of the
        // three words is taken, a word outside the set is refused by name,
        // and a row with none (every row above) stands.
        case(
            "a request admitted on a subscription-only pool",
            billed_request(0x530, "subscription_only"),
            None,
            Verdict::Accepted,
        ),
        case(
            "a request admitted where an API key can serve",
            billed_request(0x531, "api_key_can_serve"),
            None,
            Verdict::Accepted,
        ),
        case(
            "a request the team budget settles",
            billed_request(0x532, "team_settled"),
            None,
            Verdict::Accepted,
        ),
        case(
            "a request with a billing word outside the set",
            billed_request(0x533, "free"),
            None,
            check("requests_dispatch_billing_check"),
        ),
    ]
}

/// What a store did with the 0005 fixture, comparable across dialects.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RequestBehaviour {
    verdicts: Vec<(String, Verdict)>,
    /// The request ids `OPERATION` was recorded under, oldest first.
    retried_operation: Vec<String>,
    /// The first served request, read back.
    stored_request: Option<RequestRow>,
    /// The not_live verdict, read back with no organization.
    stored_verdict: Option<IntrospectionVerdictRow>,
    /// The identity-less refusal, read as `ORG`: never visible.
    unscoped_as_org: Option<RequestRow>,
    /// The served request, read without an organization: never visible.
    scoped_as_unscoped: Option<RequestRow>,
    /// The served request, read as another organization: never visible.
    scoped_as_other_org: Option<RequestRow>,
    /// The identity-less refusal, read with no organization.
    unscoped: Option<RequestRow>,
    /// The request whose verdict was refused: rolled back with it.
    rolled_back: Option<RequestRow>,
    /// The cap's refusal row, read back.
    stored_admission: Option<AdmissionRow>,
    /// The request whose admission row was refused: rolled back with it.
    admission_rolled_back: Option<RequestRow>,
}

/// What a store did with the fixture set, comparable across dialects.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Behaviour {
    verdicts: Vec<(String, Verdict)>,
    stored: i64,
    full_dimensions: Option<FactDimensions>,
    absent_dimensions: Option<FactDimensions>,
    written: u64,
    rollup: RequestClassRead,
    refolded: RequestClassRead,
    cut: RequestClassRead,
    uncut: RequestClassRead,
    two_days: RequestClassRead,
    other_org: RequestClassRead,
    grains: GrainCounts,
    /// `ORG`'s `fact_seq`s in the CHECK store, and its cursor after them.
    check_fact_seqs: Vec<i64>,
    check_cursor: Option<i64>,
    /// `(id, fact_seq)` per organization after the interleaved inserts.
    org_seqs: Vec<(String, i64)>,
    other_org_seqs: Vec<(String, i64)>,
    /// `ORG`'s facts after the watermark of its rollup facts.
    org_seqs_after_watermark: Vec<(String, i64)>,
    /// The 0005 request records.
    requests: RequestBehaviour,
}

/// The schema immediately before 0008, from the registered chain. Other
/// lanes may add 0005..0007; the fixture always exercises every predecessor.
fn before_catalog_validation() -> u64 {
    MIGRATIONS
        .iter()
        .filter(|m| m.version < 8)
        .map(|m| m.version)
        .max()
        .expect("a predecessor")
}

/// Old facts with measured fields and store-assigned metadata. The rebuild
/// must preserve these verbatim while adding the sentinel to both rows.
fn seed_pre_catalog_sql(dialect: Dialect) -> String {
    let instant = match dialect {
        Dialect::Sqlite => at(9, 0).to_string(),
        Dialect::Postgres => "'2026-11-08T09:00:00Z'".to_owned(),
    };
    format!(
        "INSERT INTO {} (id, occurred_at, deployment_id, organization_id,
        kind, source, source_watermark, source_event_id, ingested_at, ingest_xid8,
        fact_seq, provider, model, request_class, input_tokens)
        VALUES ('{}', {instant}, '{DEPLOYMENT}', '{ORG}', 'request', 'old', 7,
        'old-981', {instant}, '1', 40, 'anthropic', '{MODEL}', 'guardian', 17),
        ('{}', {instant}, '{DEPLOYMENT}', '{ORG}', 'refusal', 'old', 8,
        'old-982', {instant}, '1', 41, NULL, NULL, NULL, NULL)",
        dialect.table("usage_facts"),
        uuid(981),
        uuid(982)
    )
}

fn pre_catalog_read_sql(dialect: Dialect) -> String {
    let id = match dialect {
        Dialect::Sqlite => "id",
        Dialect::Postgres => "id::text",
    };
    format!(
        "SELECT {id}, provider, model, request_class, input_tokens, fact_seq,
        source_watermark, catalog_revision FROM {} ORDER BY fact_seq",
        dialect.table("usage_facts")
    )
}

type UpgradedFact = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    i64,
    i64,
    String,
);

fn assert_catalog_upgrade(rows: &[UpgradedFact]) {
    use super::catalog_revision::{parse_catalog_revision, CatalogRevisionRef};
    assert_eq!(
        rows,
        &[
            (
                uuid(981),
                some("anthropic"),
                some(MODEL),
                some("guardian"),
                Some(17),
                40,
                7,
                "pre-catalog".into()
            ),
            (
                uuid(982),
                None,
                None,
                None,
                None,
                41,
                8,
                "pre-catalog".into()
            ),
        ],
        "existing values survive and every pre-0008 fact gets the literal sentinel"
    );
    for row in rows {
        assert_eq!(
            parse_catalog_revision(&row.7),
            Ok(CatalogRevisionRef::PreCatalog)
        );
    }
}

/// One half's record.
#[derive(Clone, Debug)]
struct Observation {
    applied: Vec<u64>,
    reapplied: Vec<u64>,
    journal: Vec<JournalRow>,
    catalogue: Catalogue,
    behaviour: Behaviour,
    upgraded_facts: Vec<UpgradedFact>,
}

fn observe_sqlite() -> Result<Observation, StoreError> {
    let mut store = SqliteStore::open_in_memory()?;
    let mut applied = store.migrate_to(before_catalog_validation())?;
    store
        .test_connection()
        .execute_batch(&seed_pre_catalog_sql(Dialect::Sqlite))
        .expect("seed old facts");
    applied.extend(store.migrate()?);
    spent_jti::sqlite(&mut store)?;
    let upgraded_facts = store
        .test_connection()
        .prepare(&pre_catalog_read_sql(Dialect::Sqlite))
        .expect("prepare")
        .query_map([], |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
            ))
        })
        .expect("read upgraded rows")
        .collect::<Result<Vec<_>, _>>()
        .expect("upgraded rows");
    assert_catalog_upgrade(&upgraded_facts);
    store
        .test_connection()
        .execute("DELETE FROM hv_inference_usage_facts", [])
        .expect("clear old fixture");
    let omitted = store
        .test_connection()
        .execute_batch(&seed_pre_catalog_sql(Dialect::Sqlite))
        .expect_err("0008 leaves no default for new rows");
    assert!(
        omitted
            .to_string()
            .contains("NOT NULL constraint failed: hv_inference_usage_facts.catalog_revision"),
        "{omitted}"
    );
    assert_eq!(store.count_facts(ORG)?, 0);
    let reapplied = store.migrate()?;
    let journal = store.journal()?;
    let catalogue = store.catalogue()?;
    let mut verdicts = Vec::new();
    for (label, row, _) in check_cases() {
        verdicts.push((label, Verdict::from(store.insert_fact(&row))));
    }
    let stored = store.count_facts(ORG)?;
    let full_dimensions = store.fact_dimensions(ORG, &uuid(2))?;
    let absent_dimensions = store.fact_dimensions(ORG, &uuid(1))?;
    let check_fact_seqs = store
        .fact_seqs_after(ORG, 0, 1_000)?
        .into_iter()
        .map(|(_, seq)| seq)
        .collect();
    let check_cursor = store.fact_seq_cursor(ORG)?;
    let mut request_verdicts = Vec::new();
    for (label, row, answer, admission, _) in request_cases() {
        let result = store.insert_request(&row, answer.as_ref(), admission.as_ref());
        request_verdicts.push((label, Verdict::from(result)));
    }
    let requests = RequestBehaviour {
        verdicts: request_verdicts,
        retried_operation: store.request_ids_for_operation(Some(ORG), OPERATION)?,
        stored_request: store.request(Some(ORG), &uuid(0x501))?,
        stored_verdict: store.introspection_verdict(None, &uuid(0x504))?,
        unscoped_as_org: store.request(Some(ORG), &uuid(0x503))?,
        scoped_as_unscoped: store.request(None, &uuid(0x501))?,
        scoped_as_other_org: store.request(Some(OTHER_ORG), &uuid(0x501))?,
        unscoped: store.request(None, &uuid(0x503))?,
        rolled_back: store.request(None, &uuid(0x50e))?,
        stored_admission: store.admission(ORG, &uuid(0x505))?,
        admission_rolled_back: store.request(Some(ORG), &uuid(0x510))?,
    };

    // Projection updates are explicit and preserve all admission evidence.
    let mut projection = served_request(0x501);
    projection.route = "refused".to_owned();
    projection.refusal = some("capacity");
    projection.capacity_cause = some("pool");
    projection.capacity_scope = some("person");
    let original_verdict = store.introspection_verdict(Some(ORG), &projection.request_id)?;
    store.update_request_projection(&projection)?;
    assert_eq!(
        store.request(Some(ORG), &projection.request_id)?,
        Some(projection.clone())
    );
    assert_eq!(
        store.introspection_verdict(Some(ORG), &projection.request_id)?,
        original_verdict
    );
    let mut invalid = projection.clone();
    invalid.capacity_scope = None;
    assert_eq!(
        store.update_request_projection(&invalid),
        Err(StoreError::Refused(Refusal::Check(
            "requests_capacity_pair_check".to_owned()
        )))
    );
    assert_eq!(
        store.request(Some(ORG), &projection.request_id)?,
        Some(projection.clone())
    );
    projection.organization_id = some(OTHER_ORG);
    assert_eq!(
        store.update_request_projection(&projection),
        Err(StoreError::Refused(Refusal::NotFound))
    );
    projection.organization_id = some(ORG);
    projection.request_id = uuid(0x5ff);
    assert_eq!(
        store.update_request_projection(&projection),
        Err(StoreError::Refused(Refusal::NotFound))
    );
    assert_eq!(store.request(Some(ORG), &projection.request_id)?, None);

    for organization in [Some(ORG), None] {
        let (mut claim, _, _) = native_claim_rows(organization);
        claim.request_id = uuid(if organization.is_some() { 0x6f0 } else { 0x6f1 });
        claim.operation_id = Some(uuid(0x6f2));
        let mut admitted = claim.clone();
        admitted.outcome = some("admitted");
        // 0018: the billing is written with the admission. The claim that
        // follows names none, and the stored word is kept as it was.
        admitted.dispatch_billing = some(if organization.is_some() {
            "team_settled"
        } else {
            "subscription_only"
        });
        assert_eq!(
            store.claim_admitted_request(&claim),
            Err(StoreError::Refused(Refusal::NotFound))
        );
        store.insert_request(&admitted, None, None)?;
        store.claim_admitted_request(&claim)?;
        claim.dispatch_billing = admitted.dispatch_billing.clone();
        assert_eq!(
            store.request(organization, &claim.request_id)?,
            Some(claim.clone())
        );
        assert_eq!(
            store.claim_admitted_request(&claim),
            Err(StoreError::Refused(Refusal::NotFound))
        );
        let mut contender = admitted.clone();
        contender.request_id = uuid(if organization.is_some() { 0x6f3 } else { 0x6f4 });
        store.insert_request(&contender, None, None)?;
        contender.outcome = None;
        assert_eq!(
            store.claim_admitted_request(&contender),
            Err(StoreError::Refused(Refusal::OperationInCustody))
        );
        store.finish_native_claim(&claim.request_id)?;
        contender.payload_digest = some("sha256:other");
        assert_eq!(
            store.claim_admitted_request(&contender),
            Err(StoreError::Refused(Refusal::NotFound))
        );
        assert_eq!(
            store.request(organization, &contender.request_id)?,
            Some(RequestRow {
                request_id: contender.request_id,
                ..admitted
            })
        );
        let mut changed = claim.clone();
        changed.request_id = uuid(if organization.is_some() { 0x6f5 } else { 0x6f6 });
        changed.payload_digest = some("sha256:changed");
        changed.outcome = some("admitted");
        store.insert_request(&changed, None, None)?;
        let admission_before = changed.clone();
        changed.outcome = None;
        assert_eq!(
            store.claim_admitted_request(&changed),
            Err(StoreError::Refused(Refusal::OperationConflict))
        );
        assert_eq!(
            store.request(organization, &changed.request_id)?,
            Some(admission_before)
        );
    }

    for organization in [Some(ORG), None] {
        let (original, retry, conflict) = native_claim_rows(organization);
        store.insert_request(&original, None, None)?;
        for contender in [&retry, &conflict] {
            assert_eq!(
                store.insert_request(contender, None, None),
                Err(StoreError::Refused(Refusal::OperationInCustody))
            );
        }
        store.finish_native_claim(&original.request_id)?;
        store.insert_request(&retry, None, None)?;
        store.finish_native_claim(&retry.request_id)?;
        assert_eq!(
            store.insert_request(&conflict, None, None),
            Err(StoreError::Refused(Refusal::OperationConflict))
        );
        assert_eq!(
            store.request(organization, &conflict.request_id)?,
            None,
            "the terminal conflict leaves no custody row"
        );
    }

    let mut store = SqliteStore::open_in_memory()?;
    store.migrate()?;
    for row in rollup_facts() {
        store.insert_fact(&row)?;
    }
    let written = store.refresh_request_class_daily(ORG, DAY)? as u64;
    let rollup = store.read_request_class_daily(ORG, DAY, DAY)?;
    let grains = store.rollup_grain_counts(ORG, DAY)?;
    store.refresh_request_class_daily(ORG, DAY)?;
    let refolded = store.read_request_class_daily(ORG, DAY, DAY)?;
    let cut = store.read_request_class_daily_pinned(ORG, DAY, DAY, 2)?;
    let uncut = store.read_request_class_daily_pinned(ORG, DAY, DAY, 4)?;
    store.refresh_request_class_daily(ORG, PREVIOUS_DAY)?;
    let two_days = store.read_request_class_daily(ORG, PREVIOUS_DAY, DAY)?;
    store.refresh_request_class_daily(OTHER_ORG, DAY)?;
    let other_org = store.read_request_class_daily(OTHER_ORG, DAY, DAY)?;
    for row in interleaved_facts() {
        store.insert_fact(&row)?;
    }
    store.insert_facts(&interleaved_batch())?;
    let org_seqs = store.fact_seqs_after(ORG, 0, 100)?;
    let other_org_seqs = store.fact_seqs_after(OTHER_ORG, 0, 100)?;
    let org_seqs_after_watermark = store.fact_seqs_after(ORG, ROLLUP_ORG_FACTS, 100)?;
    Ok(Observation {
        upgraded_facts,
        applied,
        reapplied,
        journal,
        catalogue,
        behaviour: Behaviour {
            verdicts,
            stored,
            full_dimensions,
            absent_dimensions,
            written,
            rollup,
            refolded,
            cut,
            uncut,
            two_days,
            other_org,
            grains,
            check_fact_seqs,
            check_cursor,
            org_seqs,
            other_org_seqs,
            org_seqs_after_watermark,
            requests,
        },
    })
}

#[cfg(feature = "pg-tests")]
async fn observe_postgres(
    mut checks: super::postgres::PgStore,
    mut store: super::postgres::PgStore,
) -> Result<Observation, StoreError> {
    team_usage::ledger_fixture(&checks).await?;
    team_usage::ledger_fixture(&store).await?;
    let mut applied = checks.migrate_to(before_catalog_validation()).await?;
    checks
        .test_client()
        .batch_execute(&seed_pre_catalog_sql(Dialect::Postgres))
        .await
        .expect("seed old facts");
    applied.extend(checks.migrate().await?);
    spent_jti::postgres(&mut checks).await?;
    let upgraded_facts = checks
        .test_client()
        .query(&pre_catalog_read_sql(Dialect::Postgres), &[])
        .await
        .expect("read upgraded rows")
        .into_iter()
        .map(|row| {
            (
                row.get(0),
                row.get(1),
                row.get(2),
                row.get(3),
                row.get(4),
                row.get(5),
                row.get(6),
                row.get(7),
            )
        })
        .collect::<Vec<_>>();
    assert_catalog_upgrade(&upgraded_facts);
    checks
        .test_client()
        .execute("DELETE FROM hv_inference.usage_facts", &[])
        .await
        .expect("clear old fixture");
    let omitted = checks
        .test_client()
        .batch_execute(&seed_pre_catalog_sql(Dialect::Postgres))
        .await
        .expect_err("0008 leaves no default for new rows");
    let refusal = omitted.as_db_error().expect("a database refusal");
    assert_eq!(
        refusal.code(),
        &tokio_postgres::error::SqlState::NOT_NULL_VIOLATION
    );
    assert_eq!(refusal.column(), Some("catalog_revision"));
    assert_eq!(checks.count_facts(ORG).await?, 0);
    let reapplied = checks.migrate().await?;
    let journal = checks.journal().await?;
    let catalogue = checks.catalogue().await?;
    let mut verdicts = Vec::new();
    for (label, row, _) in check_cases() {
        verdicts.push((label, Verdict::from(checks.insert_fact(&row).await)));
    }
    let stored = checks.count_facts(ORG).await?;
    let full_dimensions = checks.fact_dimensions(ORG, &uuid(2)).await?;
    let absent_dimensions = checks.fact_dimensions(ORG, &uuid(1)).await?;
    let check_fact_seqs = checks
        .fact_seqs_after(ORG, 0, 1_000)
        .await?
        .into_iter()
        .map(|(_, seq)| seq)
        .collect();
    let check_cursor = checks.fact_seq_cursor(ORG).await?;
    let mut request_verdicts = Vec::new();
    for (label, row, answer, admission, _) in request_cases() {
        let result = checks
            .insert_request(&row, answer.as_ref(), admission.as_ref())
            .await;
        request_verdicts.push((label, Verdict::from(result)));
    }
    let requests = RequestBehaviour {
        verdicts: request_verdicts,
        retried_operation: checks
            .request_ids_for_operation(Some(ORG), OPERATION)
            .await?,
        stored_request: checks.request(Some(ORG), &uuid(0x501)).await?,
        stored_verdict: checks.introspection_verdict(None, &uuid(0x504)).await?,
        unscoped_as_org: checks.request(Some(ORG), &uuid(0x503)).await?,
        scoped_as_unscoped: checks.request(None, &uuid(0x501)).await?,
        scoped_as_other_org: checks.request(Some(OTHER_ORG), &uuid(0x501)).await?,
        unscoped: checks.request(None, &uuid(0x503)).await?,
        rolled_back: checks.request(None, &uuid(0x50e)).await?,
        stored_admission: checks.admission(ORG, &uuid(0x505)).await?,
        admission_rolled_back: checks.request(Some(ORG), &uuid(0x510)).await?,
    };

    // Projection updates are explicit and preserve all admission evidence.
    let mut projection = served_request(0x501);
    projection.route = "refused".to_owned();
    projection.refusal = some("capacity");
    projection.capacity_cause = some("pool");
    projection.capacity_scope = some("person");
    let original_verdict = checks
        .introspection_verdict(Some(ORG), &projection.request_id)
        .await?;
    checks.update_request_projection(&projection).await?;
    assert_eq!(
        checks.request(Some(ORG), &projection.request_id).await?,
        Some(projection.clone())
    );
    assert_eq!(
        checks
            .introspection_verdict(Some(ORG), &projection.request_id)
            .await?,
        original_verdict
    );
    let mut invalid = projection.clone();
    invalid.capacity_scope = None;
    assert_eq!(
        checks.update_request_projection(&invalid).await,
        Err(StoreError::Refused(Refusal::Check(
            "requests_capacity_pair_check".to_owned()
        )))
    );
    assert_eq!(
        checks.request(Some(ORG), &projection.request_id).await?,
        Some(projection.clone())
    );
    projection.organization_id = some(OTHER_ORG);
    assert_eq!(
        checks.update_request_projection(&projection).await,
        Err(StoreError::Refused(Refusal::NotFound))
    );
    projection.organization_id = some(ORG);
    projection.request_id = uuid(0x5ff);
    assert_eq!(
        checks.update_request_projection(&projection).await,
        Err(StoreError::Refused(Refusal::NotFound))
    );
    assert_eq!(
        checks.request(Some(ORG), &projection.request_id).await?,
        None
    );

    for organization in [Some(ORG), None] {
        let (mut claim, _, _) = native_claim_rows(organization);
        claim.request_id = uuid(if organization.is_some() { 0x6f0 } else { 0x6f1 });
        claim.operation_id = Some(uuid(0x6f2));
        let mut admitted = claim.clone();
        admitted.outcome = some("admitted");
        // 0018, as in the SQLite half: the admission's billing is kept by
        // the claim that follows.
        admitted.dispatch_billing = some(if organization.is_some() {
            "team_settled"
        } else {
            "subscription_only"
        });
        assert_eq!(
            checks.claim_admitted_request(&claim).await,
            Err(StoreError::Refused(Refusal::NotFound))
        );
        checks.insert_request(&admitted, None, None).await?;
        checks.claim_admitted_request(&claim).await?;
        claim.dispatch_billing = admitted.dispatch_billing.clone();
        assert_eq!(
            checks.request(organization, &claim.request_id).await?,
            Some(claim.clone())
        );
        assert_eq!(
            checks.claim_admitted_request(&claim).await,
            Err(StoreError::Refused(Refusal::NotFound))
        );
        let mut contender = admitted.clone();
        contender.request_id = uuid(if organization.is_some() { 0x6f3 } else { 0x6f4 });
        checks.insert_request(&contender, None, None).await?;
        contender.outcome = None;
        assert_eq!(
            checks.claim_admitted_request(&contender).await,
            Err(StoreError::Refused(Refusal::OperationInCustody))
        );
        checks
            .finish_native_claim(organization, &claim.request_id)
            .await?;
        contender.payload_digest = some("sha256:other");
        assert_eq!(
            checks.claim_admitted_request(&contender).await,
            Err(StoreError::Refused(Refusal::NotFound))
        );
        assert_eq!(
            checks.request(organization, &contender.request_id).await?,
            Some(RequestRow {
                request_id: contender.request_id,
                ..admitted
            })
        );
        let mut changed = claim.clone();
        changed.request_id = uuid(if organization.is_some() { 0x6f5 } else { 0x6f6 });
        changed.payload_digest = some("sha256:changed");
        changed.outcome = some("admitted");
        checks.insert_request(&changed, None, None).await?;
        let admission_before = changed.clone();
        changed.outcome = None;
        assert_eq!(
            checks.claim_admitted_request(&changed).await,
            Err(StoreError::Refused(Refusal::OperationConflict))
        );
        assert_eq!(
            checks.request(organization, &changed.request_id).await?,
            Some(admission_before)
        );
    }

    for organization in [Some(ORG), None] {
        let (original, retry, conflict) = native_claim_rows(organization);
        checks.insert_request(&original, None, None).await?;
        for contender in [&retry, &conflict] {
            assert_eq!(
                checks.insert_request(contender, None, None).await,
                Err(StoreError::Refused(Refusal::OperationInCustody))
            );
        }
        checks
            .finish_native_claim(organization, &original.request_id)
            .await?;
        checks.insert_request(&retry, None, None).await?;
        checks
            .finish_native_claim(organization, &retry.request_id)
            .await?;
        assert_eq!(
            checks.insert_request(&conflict, None, None).await,
            Err(StoreError::Refused(Refusal::OperationConflict))
        );
        assert_eq!(
            checks.request(organization, &conflict.request_id).await?,
            None,
            "the terminal conflict leaves no custody row"
        );
    }

    store.migrate().await?;
    for row in rollup_facts() {
        store.insert_fact(&row).await?;
    }
    let written = store.refresh_request_class_daily(ORG, DAY).await?;
    let rollup = store.read_request_class_daily(ORG, DAY, DAY).await?;
    let grains = store.rollup_grain_counts(ORG, DAY).await?;
    store.refresh_request_class_daily(ORG, DAY).await?;
    let refolded = store.read_request_class_daily(ORG, DAY, DAY).await?;
    let cut = store
        .read_request_class_daily_pinned(ORG, DAY, DAY, 2)
        .await?;
    let uncut = store
        .read_request_class_daily_pinned(ORG, DAY, DAY, 4)
        .await?;
    store.refresh_request_class_daily(ORG, PREVIOUS_DAY).await?;
    let two_days = store
        .read_request_class_daily(ORG, PREVIOUS_DAY, DAY)
        .await?;
    store.refresh_request_class_daily(OTHER_ORG, DAY).await?;
    let other_org = store.read_request_class_daily(OTHER_ORG, DAY, DAY).await?;
    for row in interleaved_facts() {
        store.insert_fact(&row).await?;
    }
    store.insert_facts(&interleaved_batch()).await?;
    let org_seqs = store.fact_seqs_after(ORG, 0, 100).await?;
    let other_org_seqs = store.fact_seqs_after(OTHER_ORG, 0, 100).await?;
    let org_seqs_after_watermark = store.fact_seqs_after(ORG, ROLLUP_ORG_FACTS, 100).await?;
    Ok(Observation {
        upgraded_facts,
        applied,
        reapplied,
        journal,
        catalogue,
        behaviour: Behaviour {
            verdicts,
            stored,
            full_dimensions,
            absent_dimensions,
            written,
            rollup,
            refolded,
            cut,
            uncut,
            two_days,
            other_org,
            grains,
            check_fact_seqs,
            check_cursor,
            org_seqs,
            other_org_seqs,
            org_seqs_after_watermark,
            requests,
        },
    })
}

fn assert_journal(observation: &Observation, dialect: Dialect) {
    assert_eq!(
        observation.applied,
        MIGRATIONS.iter().map(|m| m.version).collect::<Vec<_>>(),
        "{dialect:?}: an absent store applies every pair"
    );
    assert!(
        observation.reapplied.is_empty(),
        "{dialect:?}: a second run applies nothing"
    );
    let digests: Vec<(u64, String)> = observation
        .journal
        .iter()
        .map(|row| (row.version, row.sha256.clone()))
        .collect();
    let embedded: Vec<(u64, String)> = MIGRATIONS
        .iter()
        .map(|m| (m.version, m.sha256(dialect)))
        .collect();
    assert_eq!(
        digests, embedded,
        "{dialect:?}: the journal names each file it ran"
    );
}

fn assert_catalogue(observation: &Observation, dialect: Dialect) {
    assert_eq!(
        observation.catalogue,
        expected(dialect, WRITER_SCHEMA),
        "{dialect:?}: the introspected catalogue is not the pinned one"
    );
}

fn assert_checks(behaviour: &Behaviour, dialect: Dialect) {
    let cases = check_cases();
    assert_eq!(behaviour.verdicts.len(), cases.len());
    for ((label, verdict), (_, _, want)) in behaviour.verdicts.iter().zip(&cases) {
        assert_eq!(verdict, want, "{dialect:?}: {label}");
    }
    let accepted = cases
        .iter()
        .filter(|case| case.2 == Verdict::Accepted)
        .count();
    assert_eq!(
        behaviour.stored,
        i64::try_from(accepted).expect("a count"),
        "{dialect:?}: exactly the accepted rows are stored"
    );
    assert_eq!(
        behaviour.full_dimensions,
        Some(full_dimensions()),
        "{dialect:?}"
    );
    assert_eq!(
        behaviour.absent_dimensions,
        Some(FactDimensions::default()),
        "{dialect:?}: an absent dimension reads NULL, never a default"
    );
}

fn assert_rollup(behaviour: &Behaviour, dialect: Dialect) {
    let day = expected_day_rows();
    assert_eq!(
        behaviour.rollup,
        RequestClassRead {
            rows: day.clone(),
            row_cut: false
        },
        "{dialect:?}: the organization grain of the day"
    );
    assert_eq!(
        behaviour.grains,
        GrainCounts {
            organization: 4,
            team: 5,
            user: 5
        },
        "{dialect:?}: the three grains"
    );
    assert_eq!(
        behaviour.written, 14,
        "{dialect:?}: rows written by one fold"
    );
    assert_eq!(
        behaviour.refolded, behaviour.rollup,
        "{dialect:?}: a refold replaces, never adds"
    );
    assert_eq!(
        behaviour.cut,
        RequestClassRead {
            rows: day[..2].to_vec(),
            row_cut: true
        },
        "{dialect:?}: a read at its pin says it was cut"
    );
    assert_eq!(
        behaviour.uncut,
        RequestClassRead {
            rows: day.clone(),
            row_cut: false
        },
        "{dialect:?}"
    );
    let mut two_days = day;
    two_days.push(expected_previous_day_row());
    assert_eq!(
        behaviour.two_days,
        RequestClassRead {
            rows: two_days,
            row_cut: false
        },
        "{dialect:?}: newest day first"
    );
    assert_eq!(
        behaviour.other_org,
        RequestClassRead {
            rows: vec![expected_other_org_row()],
            row_cut: false
        },
        "{dialect:?}: an organization reads only its own rows"
    );
}

/// The per-organization watermark (0004): refused rows burn no number, and
/// two organizations' interleaved inserts, single and batched, each count
/// 1, 2, 3, ... in insertion order, never sharing or skipping a value.
fn assert_fact_seq(behaviour: &Behaviour, dialect: Dialect) {
    let accepted = check_cases()
        .iter()
        .filter(|case| case.2 == Verdict::Accepted)
        .count();
    let accepted = i64::try_from(accepted).expect("a count");
    assert_eq!(
        behaviour.check_fact_seqs,
        (1..=accepted).collect::<Vec<_>>(),
        "{dialect:?}: a refused row burns no fact_seq"
    );
    assert_eq!(behaviour.check_cursor, Some(accepted + 1), "{dialect:?}");
    let org: [u32; 14] = [
        101, 102, 103, 104, 105, 106, 107, 108, 110, 201, 203, 205, 207, 208,
    ];
    assert_eq!(
        behaviour.org_seqs,
        numbered(&org),
        "{dialect:?}: ORG's facts count 1, 2, 3, ... in insertion order"
    );
    assert_eq!(
        behaviour.other_org_seqs,
        numbered(&[109, 202, 204, 206]),
        "{dialect:?}: the other organization counts on its own cursor"
    );
    assert_eq!(
        behaviour.org_seqs_after_watermark,
        numbered(&org)[usize::try_from(ROLLUP_ORG_FACTS).expect("small")..].to_vec(),
        "{dialect:?}: a read after a watermark returns only later facts"
    );
}

/// The request record (0005): every fixture row reaches its verdict; a
/// retried operation keeps one `operation_id` under two request ids; the
/// stamp reads back as written; a record with no organization is never an
/// organization's to read; a refused verdict rolls back its request.
fn assert_requests(behaviour: &Behaviour, dialect: Dialect) {
    let requests = &behaviour.requests;
    let cases = request_cases();
    assert_eq!(requests.verdicts.len(), cases.len());
    for ((label, verdict), (_, _, _, _, want)) in requests.verdicts.iter().zip(&cases) {
        assert_eq!(verdict, want, "{dialect:?}: {label}");
    }
    assert_eq!(
        requests.retried_operation,
        vec![uuid(0x501), uuid(0x502)],
        "{dialect:?}: one operation id, a request id per attempt"
    );
    assert_eq!(
        requests.stored_request,
        Some(served_request(0x501)),
        "{dialect:?}: the stamp reads back as written"
    );
    assert_eq!(
        requests.stored_verdict,
        Some(verdict(0x504, None, "not_live")),
        "{dialect:?}"
    );
    assert_eq!(
        requests.unscoped_as_org, None,
        "{dialect:?}: an organization never reads a record with no organization"
    );
    assert_eq!(
        requests.scoped_as_unscoped, None,
        "{dialect:?}: an unscoped read never reads an organization's record"
    );
    assert_eq!(
        requests.scoped_as_other_org, None,
        "{dialect:?}: an organization never reads another organization's record"
    );
    assert_eq!(
        requests.unscoped,
        Some(refused_request(0x503, "malformed_credential")),
        "{dialect:?}"
    );
    assert_eq!(
        requests.rolled_back, None,
        "{dialect:?}: a refused verdict rolls its request back"
    );
    assert_eq!(
        requests.stored_admission,
        Some(cap_refusal(0x505)),
        "{dialect:?}: the cap's refusal row reads back as written"
    );
    assert_eq!(
        requests.admission_rolled_back, None,
        "{dialect:?}: a refused admission row rolls its request back"
    );
}

#[test]
fn parity_sqlite_request_records_keep_the_stamp_and_refuse_by_name() {
    let observation = observe_sqlite().expect("the SQLite half runs");
    assert_requests(&observation.behaviour, Dialect::Sqlite);
}

// PostgreSQL text rejects NUL before a CHECK; SQLite text permits it and
// its length/GLOB functions stop there. Its CHECK must still reject it.
#[test]
fn parity_sqlite_catalog_revision_check_refuses_embedded_nul() {
    let mut store = SqliteStore::open_in_memory().expect("open");
    store.migrate().expect("migrate the registered chain");
    for revision in ["0123456789abc\0", "0123456789ab\0c", "pre-catalog\0"] {
        let row = with(400, |f| f.catalog_revision = some(revision));
        assert_eq!(
            Verdict::from(store.insert_fact(&row)),
            check("facts_catalog_revision_check"),
            "{revision:?}"
        );
    }
}

#[test]
fn parity_sqlite_catalog_revision_upgrade_preserves_existing_rows() {
    let observation = observe_sqlite().expect("the SQLite half runs");
    assert_catalog_upgrade(&observation.upgraded_facts);
}

#[test]
fn parity_sqlite_fact_seq_is_strictly_monotonic_per_organization() {
    let observation = observe_sqlite().expect("the SQLite half runs");
    assert_fact_seq(&observation.behaviour, Dialect::Sqlite);
}

#[test]
fn parity_sqlite_migrations_journal_each_file_and_rerun_as_a_no_op() {
    let observation = observe_sqlite().expect("the SQLite half runs");
    assert_journal(&observation, Dialect::Sqlite);
}

#[test]
fn parity_sqlite_catalogue_is_the_pinned_catalogue() {
    let observation = observe_sqlite().expect("the SQLite half runs");
    assert_catalogue(&observation, Dialect::Sqlite);
}

#[test]
fn parity_sqlite_check_behaviour_matches_the_fixture_verdicts() {
    let observation = observe_sqlite().expect("the SQLite half runs");
    assert_checks(&observation.behaviour, Dialect::Sqlite);
}

#[test]
fn parity_sqlite_rollup_read_keeps_each_class_as_the_fact_stored_it() {
    let observation = observe_sqlite().expect("the SQLite half runs");
    assert_rollup(&observation.behaviour, Dialect::Sqlite);
}

/// Write `line` to the process's stderr directly. libtest captures only the
/// `print!` family, so this reaches the job log even without `--nocapture`:
/// a skipped half is visible beside its `... ok`, never silent.
#[cfg(feature = "pg-tests")]
fn report(line: &str) {
    use std::io::Write as _;
    let mut stderr = std::io::stderr().lock();
    let _ = writeln!(stderr, "{line}");
}

/// The server the PostgreSQL half uses: `HV_INFERENCE_TEST_PG`, else the
/// control slice's `THROTTLE_RC_TEST_PG` (the per-job server of
/// hypervibe #148's harness). It must allow CREATE DATABASE: the half runs in
/// a throwaway database it creates and drops.
#[cfg(feature = "pg-tests")]
fn pg_url() -> Option<String> {
    ["HV_INFERENCE_TEST_PG", "THROTTLE_RC_TEST_PG"]
        .iter()
        .find_map(|key| {
            std::env::var(key)
                .ok()
                .filter(|value| !value.trim().is_empty())
        })
}

#[cfg(feature = "pg-tests")]
#[test]
fn parity_postgres_half_matches_the_sqlite_half() {
    let Some(url) = pg_url() else {
        assert!(
            std::env::var_os("HV_INFERENCE_REQUIRE_PG").is_none(),
            "HV_INFERENCE_REQUIRE_PG is set, but neither HV_INFERENCE_TEST_PG nor \
             THROTTLE_RC_TEST_PG names a PostgreSQL server"
        );
        report(
            "parity: SKIPPED the PostgreSQL half: no HV_INFERENCE_TEST_PG or \
             THROTTLE_RC_TEST_PG names a server, so the PostgreSQL adapter is \
             unproven by this run (HV_INFERENCE_REQUIRE_PG=1 fails instead; \
             crates/hv-inference/scripts/pg-parity.sh runs it on an in-job server)",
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
        let version: String = admin
            .query_one("SELECT version()", &[])
            .await
            .expect("the server's version")
            .get(0);
        report(&format!(
            "parity: RUNNING the PostgreSQL half against {version}"
        ));
        let stamp = format!("{}_{}", std::process::id(), super::now_ms());
        let databases = [
            format!("hv_inference_parity_checks_{stamp}"),
            format!("hv_inference_parity_rollup_{stamp}"),
        ];
        let mut stores = Vec::new();
        let mut handles = Vec::new();
        for database in &databases {
            admin
                .batch_execute(&format!("CREATE DATABASE {database}"))
                .await
                .expect("create a throwaway database");
            // Keep the admin client: request isolation must also hold when RLS
            // is bypassed. hv-inferenced currently composes SQLite records;
            // BEY-7531 has not supplied a production PostgreSQL connection role.
            let mut config = admin_config.clone();
            config.dbname(database);
            let (client, connection) = config.connect(NoTls).await.expect("connect to it");
            handles.push(tokio::spawn(connection));
            stores.push(super::postgres::PgStore::new(client));
        }
        let rollup = stores.pop().expect("two stores");
        let checks = stores.pop().expect("two stores");
        let observed = observe_postgres(checks, rollup).await;
        for handle in handles {
            let _ = handle.await;
        }
        for database in &databases {
            admin
                .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
                .await
                .expect("drop the throwaway database");
        }
        observed
    });
    let postgres = observed.expect("the PostgreSQL half runs");
    let sqlite = observe_sqlite().expect("the SQLite half runs");
    assert_journal(&postgres, Dialect::Postgres);
    assert_catalogue(&postgres, Dialect::Postgres);
    assert_checks(&postgres.behaviour, Dialect::Postgres);
    assert_rollup(&postgres.behaviour, Dialect::Postgres);
    assert_fact_seq(&postgres.behaviour, Dialect::Postgres);
    assert_requests(&postgres.behaviour, Dialect::Postgres);
    assert_eq!(
        postgres
            .catalogue
            .postgres_as_sqlite()
            .expect("every PostgreSQL type is in the fixed table"),
        sqlite.catalogue,
        "the two catalogues differ through the fixed type table"
    );
    assert_eq!(postgres.upgraded_facts, sqlite.upgraded_facts);
    assert_eq!(
        postgres.behaviour, sqlite.behaviour,
        "the two adapters did different things with the same fixture set"
    );
    report(&format!(
        "parity: the PostgreSQL half MATCHED the SQLite half: catalogue, {} CHECK \
         verdicts, the rollup reads, the fact_seq cursor and the 0008 sentinel backfill",
        postgres.behaviour.verdicts.len()
    ));
}

#[test]
fn sabotage_blanket_request_upsert_fails_the_duplicate_request_detector() {
    let mut store = SqliteStore::open_in_memory().unwrap();
    store.migrate().unwrap();
    store
        .insert_request(&served_request(0x501), None, None)
        .unwrap();
    let (label, duplicate, _, _, expected) = request_cases()
        .into_iter()
        .find(|(label, ..)| label == "a request id recorded twice")
        .unwrap();
    let observed = Verdict::from(store.test_blanket_request_upsert(&duplicate));
    assert_eq!(
        observed,
        Verdict::Accepted,
        "the sabotage must execute its upsert"
    );
    let detected = std::panic::catch_unwind(|| assert_eq!(observed, expected, "{label}"));
    assert!(
        detected.is_err(),
        "the unchanged duplicate-request case must reject blanket upserts"
    );
}
