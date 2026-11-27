//! The usage document over a fixed snapshot: who reads what, unknown never
//! zero, the two bases apart, the operation grouping, `pending_fact` and the
//! watermark rule (team wave spec section 4, "Tests and sabotage twins").

use hv_contracts::ident::{Generation, Id, OperationId, Revision};
use hv_contracts::identity::introspection::{LiveSession, SessionMethod};
use hv_contracts::identity::{GrantSubject, MembershipRole, PrincipalKind, PrincipalRef};
use hv_contracts::model::RequestClass;
use hv_contracts::ports::inference::Usage;
use hv_contracts::ports::work::RunAttemptId;
use hv_contracts::run_receipt::{
    assemble as assemble_receipt, AttemptRecord, AttemptState, CostLine, JournalRecord, LineCost,
    ReceiptError, RunRecord, SentOutcome, UnknownReason,
};

use super::allocation::{ClassTokens, FeePeriod, MeterReading, SubscriptionUse};
use super::document::{FactBasis, RequestRoute, TeamUsageDocument};
use super::query::parse_rfc3339;
use super::*;

const ORG: &str = "00000000-0000-4000-8000-0000000000a1";
const OTHER_ORG: &str = "00000000-0000-4000-8000-0000000000b2";
const O1: &str = "01890000-0000-7000-8000-000000000001";
const O2: &str = "01890000-0000-7000-8000-000000000002";
const O3: &str = "01890000-0000-7000-8000-000000000003";
const HOUR: i64 = 3_600_000_000;
const GOLDEN: &str = include_str!("../../fixtures/usage/team_usage.owner.json");

fn request_id(n: u32) -> String {
    format!("00000000-0000-4000-8000-{n:012}")
}

fn w0() -> i64 {
    parse_rfc3339("2026-12-04T00:00:00Z").unwrap()
}

fn person(id: &str) -> PrincipalRef {
    PrincipalRef {
        kind: PrincipalKind::Person,
        id: Id::new(id).unwrap(),
        org: Id::new(ORG).unwrap(),
    }
}

fn session(org: &str, id: &str, role: MembershipRole) -> LiveSession {
    let principal = PrincipalRef {
        kind: PrincipalKind::Person,
        id: Id::new(id).unwrap(),
        org: Id::new(org).unwrap(),
    };
    let machine = PrincipalRef {
        kind: PrincipalKind::Machine,
        id: Id::new("machine-1").unwrap(),
        org: Id::new(org).unwrap(),
    };
    LiveSession::new(
        principal,
        machine,
        Vec::<GrantSubject>::new(),
        "2030-01-01T00:00:00Z",
        role,
        SessionMethod::BrowserPkce,
    )
    .unwrap()
}

fn request(
    n: u32,
    operation: Option<&str>,
    who: &str,
    route: RequestRoute,
    commission: Option<&str>,
    turn: Option<&str>,
) -> RequestRecord {
    RequestRecord {
        request_id: request_id(n),
        operation_id: operation.map(str::to_owned),
        received_at_us: w0() + i64::from(n) * 60_000_000,
        route,
        principal: Some(person(who)),
        commission: commission.map(str::to_owned),
        turn_key: turn.map(str::to_owned),
    }
}

fn usage(input: u64, output: u64) -> Usage {
    Usage {
        input_tokens: Some(input),
        output_tokens: Some(output),
        cache_read_tokens: Some(0),
        cache_write_tokens: Some(0),
        reasoning_tokens: None,
    }
}

fn fact(
    seq: u64,
    n: u32,
    at_hours: i64,
    basis: FactBasis,
    tokens: Usage,
    list: Option<i64>,
    turn: &str,
) -> FactRecord {
    FactRecord {
        fact_seq: seq,
        operation_id: None,
        settlement: None,
        request_id: Some(request_id(n)),
        commission: None,
        occurred_at_us: w0() + at_hours * HOUR,
        basis: Some(basis),
        capacity_basis: Some(match basis {
            FactBasis::Subscription => hv_contracts::ports::inference::CapacityClass::Subscription,
            FactBasis::OverflowListPrice => hv_contracts::ports::inference::CapacityClass::Overflow,
        }),
        holder: Some(Id::new(ORG).unwrap()),
        pool: Some("claude".to_owned()),
        turn_key: Some(turn.to_owned()),
        request_class: Some(RequestClass::Main),
        model: Some("claude-sonnet-4-5".to_owned()),
        tokens,
        list_micros: list,
        settled_micros: None,
    }
}

fn query(commission: Option<&str>) -> UsageQuery {
    UsageQuery {
        team: Id::new(ORG).unwrap(),
        from_us: w0(),
        to_us: w0() + 24 * HOUR,
        commission: commission.map(str::to_owned),
    }
}

/// Ana (owner): two requests of one operation, a subscription fact and an
/// overflow fact of known price. Ben (member): an overflow fact of unknown
/// price, a served request with no fact yet, a refused request, and a
/// subscription fact. The meter moved 300,000 ppm under Ana and 100,000
/// under Ben in the fee period.
fn snapshot() -> UsageSnapshot {
    let served = RequestRoute::Served;
    UsageSnapshot {
        facts_through: 4,
        last_served: Some(3),
        settings_revision: Some(17),
        requests: vec![
            request(
                1,
                Some(O1),
                "oidc-ana",
                served,
                Some("run-1"),
                Some("turn-1"),
            ),
            request(
                2,
                Some(O1),
                "oidc-ana",
                served,
                Some("run-1"),
                Some("turn-2"),
            ),
            request(
                3,
                Some(O2),
                "oidc-ben",
                served,
                Some("run-2"),
                Some("turn-3"),
            ),
            request(
                4,
                Some(O2),
                "oidc-ben",
                served,
                Some("run-2"),
                Some("turn-4"),
            ),
            request(5, None, "oidc-ben", RequestRoute::Refused, None, None),
            request(
                6,
                Some(O3),
                "oidc-ben",
                served,
                Some("run-2"),
                Some("turn-6"),
            ),
        ],
        facts: vec![
            fact(
                1,
                1,
                2,
                FactBasis::Subscription,
                usage(1_000, 200),
                Some(5_000),
                "turn-1",
            ),
            fact(
                2,
                2,
                2,
                FactBasis::OverflowListPrice,
                usage(2_000, 300),
                Some(234_567),
                "turn-2",
            ),
            fact(
                3,
                3,
                3,
                FactBasis::OverflowListPrice,
                usage(100, 10),
                None,
                "turn-3",
            ),
            fact(
                4,
                6,
                4,
                FactBasis::Subscription,
                usage(500, 50),
                None,
                "turn-6",
            ),
        ],
        quota: vec![
            QuotaEnds {
                pool: "claude".to_owned(),
                kind: "seven_day".to_owned(),
                at_from_ppm: None,
                at_to_ppm: Some(500_000),
            },
            QuotaEnds {
                pool: "claude".to_owned(),
                kind: "five_hour".to_owned(),
                at_from_ppm: Some(100_000),
                at_to_ppm: Some(300_000),
            },
        ],
        budget: Some(BudgetRecord {
            pool: "claude".to_owned(),
            kind: "daily".to_owned(),
            utc_day: "2026-12-04".to_owned(),
            amount_micros: 50_000_000,
            burn_micros: 1_234_567,
            settled_micros: 234_567,
            held_micros: 400_000,
        }),
        meter_readings: vec![
            MeterReading {
                observed_at_us: w0() + HOUR,
                utilisation_ppm: Some(100_000),
            },
            MeterReading {
                observed_at_us: w0() + 3 * HOUR,
                utilisation_ppm: Some(400_000),
            },
            MeterReading {
                observed_at_us: w0() + 5 * HOUR,
                utilisation_ppm: Some(500_000),
            },
        ],
        period_uses: vec![
            SubscriptionUse {
                principal: person("oidc-ana"),
                occurred_at_us: w0() + 2 * HOUR,
                tokens: ClassTokens {
                    input: Some(1_000),
                    cache_read: Some(0),
                    cache_write: Some(0),
                    output: Some(200),
                },
            },
            SubscriptionUse {
                principal: person("oidc-ben"),
                occurred_at_us: w0() + 4 * HOUR,
                tokens: ClassTokens {
                    input: Some(500),
                    cache_read: Some(0),
                    cache_write: Some(0),
                    output: Some(50),
                },
            },
        ],
        requests_over_pin: false,
        allocation_incomplete: false,
    }
}

fn economics() -> EconomicsRead {
    EconomicsRead {
        period: Some(FeePeriod {
            from_us: parse_rfc3339("2026-12-01T00:00:00Z").unwrap(),
            to_us: parse_rfc3339("2027-01-01T00:00:00Z").unwrap(),
            fee_micros: Some(200_000_000),
        }),
        segments: Vec::new(),
    }
}

fn read(
    scope: &ReaderScope,
    snapshot: &UsageSnapshot,
    commission: Option<&str>,
) -> TeamUsageDocument {
    answer(
        &query(commission),
        scope,
        snapshot,
        &economics(),
        &UsageLimits::default(),
    )
    .unwrap()
}

fn member<'a>(document: &'a TeamUsageDocument, who: &str) -> &'a document::MemberUsage {
    document
        .members
        .iter()
        .find(|row| row.principal.id.as_str() == who)
        .unwrap_or_else(|| panic!("{who} has no row"))
}

#[test]
fn an_owner_reads_every_member_and_the_document_matches_its_golden() {
    let owner = session(ORG, "oidc-ana", MembershipRole::Owner);
    let (query, scope) = admit(
        Some(&format!(
            "team={ORG}&from=2026-12-04T00:00:00Z&to=2026-12-05T00:00:00Z"
        )),
        &owner,
        &UsageLimits::default(),
    )
    .unwrap();
    assert_eq!(scope, ReaderScope::AllMembers);
    let document = answer(
        &query,
        &scope,
        &snapshot(),
        &economics(),
        &UsageLimits::default(),
    )
    .unwrap();
    let golden: serde_json::Value = serde_json::from_str(GOLDEN).unwrap();
    assert_eq!(serde_json::to_value(&document).unwrap(), golden);
    // The golden decodes as the document, unknown members refused.
    let decoded: TeamUsageDocument = serde_json::from_str(GOLDEN).unwrap();
    assert_eq!(decoded, document);
}

/// A campaign's machine principal of the team.
fn machine(id: &str) -> PrincipalRef {
    PrincipalRef {
        kind: PrincipalKind::Machine,
        id: Id::new(id).unwrap(),
        org: Id::new(ORG).unwrap(),
    }
}

/// VIBE-3730: a machine principal's member session (a benchmark campaign's
/// trial) reads its own row alone: its totals are its own sums, and it
/// reads neither the team's quota movement nor the team's budget. A second
/// principal's spend moves nothing it reads.
#[test]
fn a_machine_members_session_reads_its_own_row_alone_and_no_figure_of_the_team() {
    let campaign = machine("campaign-atlas");
    // The snapshot's calls of Ben are the campaign's here; Ana's stay hers.
    let mut stamped = snapshot();
    for request in &mut stamped.requests {
        if request.principal.as_ref() == Some(&person("oidc-ben")) {
            request.principal = Some(campaign.clone());
        }
    }
    let scope = scope_for(&campaign, MembershipRole::Member, ORG).unwrap();
    assert_eq!(
        scope,
        ReaderScope::Alone(campaign.clone()),
        "a machine member reads alone"
    );
    let owner_view = read(&ReaderScope::AllMembers, &stamped, None);
    let own_view = read(&scope, &stamped, None);
    assert_eq!(own_view.members.len(), 1);
    let row = &own_view.members[0];
    assert_eq!(row, member(&owner_view, "campaign-atlas"));
    assert!(
        row.requests.served > 0,
        "the campaign has calls in the window"
    );
    assert_eq!(
        (
            &own_view.totals.requests,
            &own_view.totals.usage,
            &own_view.totals.cost
        ),
        (&row.requests, &row.usage, &row.cost),
        "OBSERVED the totals a machine member reads; EXPECTED its own row's sums"
    );
    assert_ne!(
        own_view.totals, owner_view.totals,
        "the team's totals hold Ana's spend too"
    );
    assert!(owner_view.budget.is_some() && !owner_view.quota_movement.is_empty());
    assert!(
        own_view.budget.is_none() && own_view.quota_movement.is_empty(),
        "OBSERVED budget {:?} and quota movement {:?}; EXPECTED neither for a machine member",
        own_view.budget,
        own_view.quota_movement
    );
    // A person's member session reads the team's figures as before.
    let ben = session(ORG, "oidc-ben", MembershipRole::Member);
    assert_eq!(
        reader_scope(&ben, ORG).unwrap(),
        ReaderScope::Own(person("oidc-ben"))
    );
}

#[test]
fn a_member_reads_own_rows_and_team_totals_only() {
    let ben = session(ORG, "oidc-ben", MembershipRole::Member);
    let scope = reader_scope(&ben, ORG).unwrap();
    let owner_view = read(&ReaderScope::AllMembers, &snapshot(), None);
    let member_view = read(&scope, &snapshot(), None);
    assert_eq!(member_view.members.len(), 1);
    assert_eq!(member_view.members[0].principal, person("oidc-ben"));
    assert_eq!(&member_view.members[0], member(&owner_view, "oidc-ben"));
    // The totals, quota movement and budget are the team's.
    assert_eq!(member_view.totals, owner_view.totals);
    assert_eq!(member_view.quota_movement, owner_view.quota_movement);
    assert_eq!(member_view.budget, owner_view.budget);
    // A member with no request in the window still reads their own row,
    // with measured zeros.
    let carla = session(ORG, "oidc-carla", MembershipRole::Member);
    let carla_view = read(&reader_scope(&carla, ORG).unwrap(), &snapshot(), None);
    assert_eq!(carla_view.members.len(), 1);
    assert_eq!(carla_view.members[0].usage.input, Some(0));
    assert_eq!(carla_view.members[0].requests.served, 0);
}

#[test]
fn a_foreign_org_member_gets_the_same_refusal_as_an_unknown_team() {
    let gamma = session(OTHER_ORG, "oidc-gamma", MembershipRole::Owner);
    let ana = session(ORG, "oidc-ana", MembershipRole::Owner);
    let limits = UsageLimits::default();
    let window = "&from=2026-12-04T00:00:00Z&to=2026-12-05T00:00:00Z";
    let foreign = admit(Some(&format!("team={ORG}{window}")), &gamma, &limits).unwrap_err();
    let unknown = admit(
        Some(&format!(
            "team=00000000-0000-4000-8000-00000000dead{window}"
        )),
        &ana,
        &limits,
    )
    .unwrap_err();
    assert_eq!(foreign, UsageRefusal::NotAMember);
    assert_eq!(foreign.status(), 404);
    assert_eq!(foreign.body(), unknown.body());
    assert_eq!(foreign.status(), unknown.status());
    assert_eq!(
        foreign.body(),
        br#"{"error":"not_found","message":"Not found"}"#
    );
}

#[test]
fn a_window_wider_than_the_bound_is_400_usage_window_too_wide() {
    let ana = session(ORG, "oidc-ana", MembershipRole::Owner);
    let limits = UsageLimits {
        window_max_seconds: 3_600,
        ..UsageLimits::default()
    };
    let refused = admit(
        Some(&format!(
            "team={ORG}&from=2026-12-04T00:00:00Z&to=2026-12-04T01:00:01Z"
        )),
        &ana,
        &limits,
    )
    .unwrap_err();
    assert_eq!(refused.status(), 400);
    assert_eq!(refused.code(), "usage_window_too_wide");
    let body: WindowTooWide = serde_json::from_slice(&refused.body()).unwrap();
    assert_eq!(body.max_window_seconds, 3_600);
    assert_eq!(body.window_seconds, 3_601);
    assert_eq!(body.refusal, USAGE_WINDOW_TOO_WIDE);
    // The window is checked before the session: even a foreign session
    // learns only the bound, which is a registered setting.
    let gamma = session(OTHER_ORG, "oidc-gamma", MembershipRole::Owner);
    assert_eq!(
        admit(
            Some(&format!(
                "team={ORG}&from=2026-12-04T00:00:00Z&to=2026-12-04T01:00:01Z"
            )),
            &gamma,
            &limits
        )
        .unwrap_err()
        .status(),
        400
    );
}

/// The check: Ben's overflow fact of unknown price is counted in
/// `unknown_requests`, and `known_micros` sums only known prices.
fn check_unknown_overflow(snapshot: &UsageSnapshot) -> Result<(), String> {
    let document = read(&ReaderScope::AllMembers, snapshot, None);
    let ben = &member(&document, "oidc-ben").cost.basis.overflow_list_price;
    if ben.unknown_requests != 1 || ben.known_micros != 0 {
        return Err(format!("ben: {ben:?}"));
    }
    let totals = &document.totals.cost.basis.overflow_list_price;
    if totals.unknown_requests != 1 || totals.known_micros != 234_567 {
        return Err(format!("totals: {totals:?}"));
    }
    Ok(())
}

#[test]
fn unknown_cost_is_reported_as_unknown_requests_never_as_zero_micros() {
    check_unknown_overflow(&snapshot()).unwrap();
}

/// The sabotage twin: a reader that coerces a NULL price to zero before
/// summing loses the unknown request, and the check goes red.
#[test]
fn sabotage_summing_null_cost_as_zero_turns_the_totals_test_red() {
    let mut coerced = snapshot();
    for fact in &mut coerced.facts {
        fact.list_micros = Some(fact.list_micros.unwrap_or(0));
    }
    assert!(check_unknown_overflow(&coerced).is_err());
}

#[test]
fn the_two_bases_are_reported_separately_and_never_added_into_one_figure() {
    let document = read(&ReaderScope::AllMembers, &snapshot(), None);
    let ana = member(&document, "oidc-ana");
    let fee = &ana.cost.basis.subscription_allocated_fee;
    let overflow = &ana.cost.basis.overflow_list_price;
    assert_eq!(fee.micros, Some(150_000_000));
    assert_eq!(overflow.known_micros, 234_567);
    // No member of the cost object carries their sum, or any single figure.
    let cost = serde_json::to_value(&ana.cost).unwrap();
    assert_eq!(
        cost.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["basis"]
    );
    let text = cost.to_string();
    assert!(
        !text.contains(&(150_000_000_i64 + 234_567).to_string()),
        "{text}"
    );
    // A subscription fact carries no per-request cost even when the store
    // holds a list price for it.
    let line = &ana.operations[0].requests[0];
    assert_eq!(line.facts[0].basis, Some(FactBasis::Subscription));
    assert_eq!(line.facts[0].list_micros, None);
}

#[test]
fn quota_movement_with_no_observation_is_unknown_not_zero() {
    let mut unobserved = snapshot();
    unobserved.quota.clear();
    let document = read(&ReaderScope::AllMembers, &unobserved, None);
    // The subscription pool's allocation meter is still listed, as unknown.
    assert_eq!(document.quota_movement.len(), 1);
    let line = &document.quota_movement[0];
    assert_eq!(
        (line.pool.as_str(), line.kind.as_str()),
        ("claude", "seven_day")
    );
    assert!(line.unknown);
    assert_eq!((line.observed_from, line.observed_to), (None, None));
    assert_eq!(
        serde_json::to_value(line).unwrap(),
        serde_json::json!({"pool": "claude", "kind": "seven_day", "unknown": true})
    );
}

#[test]
fn grouping_is_keyed_by_operation_refined_by_request_and_commission_only_filters() {
    let document = read(&ReaderScope::AllMembers, &snapshot(), None);
    let ben = member(&document, "oidc-ben");
    let keys: Vec<Option<&str>> = ben
        .operations
        .iter()
        .map(|group| group.operation_id.as_ref().map(OperationId::as_str))
        .collect();
    assert_eq!(keys, [None, Some(O2), Some(O3)]);
    // O2 and O3 share a commission and stay two groups: the commission is
    // never part of the key.
    assert_eq!(ben.operations[1].commission.as_deref(), Some("run-2"));
    assert_eq!(ben.operations[2].commission.as_deref(), Some("run-2"));
    // The commission filter scopes the read to that commission's operations.
    let run_1 = read(&ReaderScope::AllMembers, &snapshot(), Some("run-1"));
    assert_eq!(run_1.members.len(), 1);
    assert_eq!(run_1.totals.requests.served, 2);
    assert_eq!(run_1.members[0].operations.len(), 1);
}

#[test]
fn the_r5_join_marks_a_sent_request_without_a_visible_fact_as_unknown_with_reason_pending_fact() {
    let document = read(&ReaderScope::AllMembers, &snapshot(), Some("run-2"));
    let ben = member(&document, "oidc-ben");
    let pending = &ben.operations[0].requests[1];
    assert_eq!(pending.request_id.as_str(), request_id(4));
    assert!(pending.facts.is_empty());
    assert_eq!(
        pending.unknown.map(|line| line.reason),
        Some(UnknownReason::PendingFact)
    );
    // Its member's allocated fee cannot be complete, and nothing reads zero.
    assert!(ben.cost.basis.subscription_allocated_fee.unknown);
    assert_eq!(ben.usage.unmeasured_requests, 1);
    // The receipt assembled from the read shows the same line as pending.
    let receipt = receipt_for(&document);
    assert_eq!(
        line_cost(&receipt, 4),
        LineCost::Unknown {
            reason: UnknownReason::PendingFact
        }
    );
}

fn run_record() -> RunRecord {
    RunRecord {
        task: Id::new("task-1").unwrap(),
        run: Id::new("run-2").unwrap(),
        operation_id: OperationId::new("01890000-0000-7000-8000-0000000000ff").unwrap(),
        base_revision: None,
        candidate_revision: None,
        verdict: None,
        disposition: None,
        work_cut: hv_contracts::run_receipt::WorkCut {
            generation: Generation(1),
            commit: Revision(1),
        },
        attempts: vec![AttemptRecord {
            attempt: RunAttemptId::new(
                Id::new("run-2").unwrap(),
                std::num::NonZeroU32::new(1).unwrap(),
            )
            .unwrap(),
            operation_id: OperationId::new("01890000-0000-7000-8000-0000000000fe").unwrap(),
            state: AttemptState::Completed,
            operations: vec![OperationId::new(O2).unwrap(), OperationId::new(O3).unwrap()],
            jobs: Vec::new(),
        }],
    }
}

fn receipt_for(document: &TeamUsageDocument) -> hv_contracts::run_receipt::RunReceipt {
    let ben = member(document, "oidc-ben");
    let journal = [3, 4, 6]
        .into_iter()
        .map(|n| JournalRecord {
            operation_id: OperationId::new(if n == 6 { O3 } else { O2 }).unwrap(),
            request_id: Some(Id::new(&request_id(n)).unwrap()),
            outcome: SentOutcome::Completed,
            started_at_us: i64::from(n),
        })
        .collect();
    assemble_receipt(run_record(), usage_read(document, ben), journal, Vec::new()).unwrap()
}

fn line_cost(receipt: &hv_contracts::run_receipt::RunReceipt, n: u32) -> LineCost {
    let wanted = request_id(n);
    receipt
        .lines()
        .find_map(|line| match line {
            CostLine::Inference {
                request_id: Some(id),
                cost,
                ..
            } if id.as_str() == wanted => Some(*cost),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no line for request {n}"))
}

fn later_snapshot() -> UsageSnapshot {
    let mut later = snapshot();
    later.last_served = Some(4);
    later.facts_through = 5;
    later.facts.push(fact(
        5,
        4,
        5,
        FactBasis::OverflowListPrice,
        usage(40, 4),
        Some(1_000),
        "turn-4",
    ));
    later
}

#[test]
fn a_later_read_with_a_higher_watermark_completes_it() {
    let later = read(&ReaderScope::AllMembers, &later_snapshot(), Some("run-2"));
    let line = &member(&later, "oidc-ben").operations[0].requests[1];
    assert_eq!(line.unknown, None);
    assert_eq!(line.facts.len(), 1);
    assert_eq!(later.facts_through, 5);
    let receipt = receipt_for(&later);
    assert!(!line_cost(&receipt, 4).is_unknown());
}

#[test]
fn a_lower_watermark_receipt_is_superseded_never_edited() {
    let earlier = receipt_for(&read(&ReaderScope::AllMembers, &snapshot(), Some("run-2")));
    let later = receipt_for(&read(
        &ReaderScope::AllMembers,
        &later_snapshot(),
        Some("run-2"),
    ));
    assert_eq!(later.supersedes(&earlier), Ok(true));
    // The earlier receipt is unchanged: still pending at its watermark.
    assert_eq!(earlier.facts_through.seq, 4);
    assert!(line_cost(&earlier, 4).is_unknown());
}

#[test]
fn a_watermark_that_moves_backwards_is_refused() {
    // The route: a store whose watermark is below one it already served
    // refuses to answer, 503, never averaging the two.
    let mut behind = snapshot();
    behind.last_served = Some(9);
    let refused = answer(
        &query(None),
        &ReaderScope::AllMembers,
        &behind,
        &economics(),
        &UsageLimits::default(),
    )
    .unwrap_err();
    assert_eq!(
        refused,
        UsageRefusal::WatermarkBackwards(WatermarkBackwards {
            previous: 9,
            next: 4
        })
    );
    assert_eq!(refused.status(), 503);
    assert_eq!(advance_watermark(Some(4), 4), Ok(false));
    assert_eq!(advance_watermark(Some(4), 5), Ok(true));
    // The reader of receipts: a receipt at a lower watermark is refused.
    let earlier = receipt_for(&read(&ReaderScope::AllMembers, &snapshot(), Some("run-2")));
    let later = receipt_for(&read(
        &ReaderScope::AllMembers,
        &later_snapshot(),
        Some("run-2"),
    ));
    assert!(matches!(
        earlier.supersedes(&later),
        Err(ReceiptError::WatermarkBehind { .. })
    ));
}

#[test]
fn turn_key_is_echoed_on_every_fact_and_never_keys_a_group() {
    let document = read(&ReaderScope::AllMembers, &snapshot(), None);
    for row in &document.members {
        for group in &row.operations {
            for line in &group.requests {
                for fact in &line.facts {
                    assert!(fact.turn_key.is_some(), "{line:?}");
                }
            }
        }
    }
}

/// L24 A10 (BEY-7611): each operation group states which requests are
/// settled, pending or unknown, and the basis each attempt's cost uses, so a
/// receipt never shows a pending or unknown cost as zero.
#[test]
fn each_operation_group_states_its_settlement_coverage_and_valuation_bases() {
    use super::document::{Settlement, Valuation};
    let document = read(&ReaderScope::AllMembers, &snapshot(), None);
    let ben = member(&document, "oidc-ben");
    let o2 = &ben.operations[1];
    assert_eq!(o2.operation_id.as_ref().map(OperationId::as_str), Some(O2));
    assert_eq!(
        (
            o2.coverage.settlement.settled,
            o2.coverage.settlement.pending,
            o2.coverage.settlement.unknown
        ),
        (0, 1, 1)
    );
    assert_eq!(o2.coverage.valuation.unknown, 1);
    assert_eq!(o2.requests[0].settlement, Some(Settlement::Unknown));
    assert_eq!(o2.requests[0].facts[0].valuation, Valuation::Unknown);
    assert_eq!(o2.requests[1].settlement, Some(Settlement::Pending));
    // A refused request reached no provider and states no settlement.
    assert_eq!(ben.operations[0].requests[0].settlement, None);
    let ana = member(&document, "oidc-ana");
    let o1 = &ana.operations[0];
    assert_eq!(o1.coverage.settlement.settled, 2);
    assert_eq!(
        (
            o1.coverage.valuation.list_price,
            o1.coverage.valuation.allocated_fee
        ),
        (1, 1)
    );
    // Nothing pending or unknown carries an amount.
    for group in ben.operations.iter().chain(&ana.operations) {
        for line in &group.requests {
            for fact in &line.facts {
                if fact.valuation != Valuation::ListPrice {
                    assert_eq!(fact.list_micros, None, "{line:?}");
                }
            }
        }
    }
}

#[test]
fn a_failed_attempt_and_pending_settlement_remain_visible_at_a_known_list_price() {
    use super::document::Settlement;
    let mut snap = snapshot();
    // PR 6's failed provider attempt is an additional fact of the same request.
    let mut failed = snap.facts[1].clone();
    failed.fact_seq = 5;
    failed.basis = None;
    failed.list_micros = None;
    failed.settlement = Some(Settlement::Unknown);
    snap.facts.push(failed);
    snap.facts_through = 5;
    snap.facts[0].settlement = Some(Settlement::Pending);
    let doc = read(&ReaderScope::AllMembers, &snap, None);
    let operation = &member(&doc, "oidc-ana").operations[0];
    assert_eq!(operation.coverage.settlement.pending, 1);
    assert_eq!(operation.coverage.settlement.unknown, 1);
    assert_eq!(operation.coverage.valuation.unknown, 1);
    assert_eq!(operation.requests[1].facts.len(), 2);
}

#[test]
fn a_fact_with_a_different_operation_id_never_refines_a_requests_join() {
    let mut snap = snapshot();
    snap.facts[0].operation_id = Some(O3.to_owned());
    let doc = read(&ReaderScope::AllMembers, &snap, None);
    let operation = &member(&doc, "oidc-ana").operations[0];
    assert!(operation.requests[0].facts.is_empty());
    assert_eq!(
        operation.requests[0].unknown.as_ref().unwrap().reason,
        UnknownReason::PendingFact
    );
}

#[test]
fn incomplete_capacity_provenance_is_unavailable_never_invented() {
    for missing_basis in [true, false] {
        let mut snap = snapshot();
        if missing_basis {
            snap.facts[0].capacity_basis = None;
        } else {
            snap.facts[0].holder = None;
        }
        let refusal = answer(
            &query(None),
            &ReaderScope::AllMembers,
            &snap,
            &economics(),
            &UsageLimits::default(),
        )
        .unwrap_err();
        assert!(matches!(refusal, UsageRefusal::Unavailable(_)));
        assert_eq!(refusal.status(), 503);
    }
}

/// The fact a settlement writes for a call whose cost it could not know and
/// whose capacity nothing recorded (VIBE-3752): no basis, no pool, no
/// capacity, its settlement recorded as unknown.
fn nothing_known(mut fact: FactRecord) -> FactRecord {
    fact.basis = None;
    fact.capacity_basis = None;
    fact.pool = None;
    fact.list_micros = None;
    fact.settled_micros = None;
    fact.settlement = Some(super::document::Settlement::Unknown);
    fact
}

/// The snapshot with one more served request of Ben's, whose one fact
/// states nothing of its cost or capacity.
fn snapshot_with_an_unknown_call() -> UsageSnapshot {
    let mut snap = snapshot();
    snap.requests.push(request(
        9,
        Some(O3),
        "oidc-ben",
        RequestRoute::Served,
        None,
        Some("turn-9"),
    ));
    let mut unknown = nothing_known(fact(
        5,
        9,
        4,
        FactBasis::OverflowListPrice,
        usage(10, 1),
        None,
        "turn-9",
    ));
    unknown.operation_id = Some(O3.to_owned());
    snap.facts.push(unknown);
    snap.facts_through = 5;
    snap
}

/// VIBE-3752: a usage read does not go dark because one call's cost is
/// unknown. It answers; that call is an unknown line (no capacity, no basis,
/// no valuation invented), and the sums say "at least": the complete figure
/// is absent, the known subtotal stays, and the call is counted among the
/// unknown ones. Never a zero in place of the unknown.
#[test]
fn a_call_whose_cost_and_capacity_are_unknown_is_an_unknown_line_and_the_sums_are_a_lower_bound() {
    use super::document::Valuation;
    let before = read(&ReaderScope::AllMembers, &snapshot(), None);
    let answered = answer(
        &query(None),
        &ReaderScope::AllMembers,
        &snapshot_with_an_unknown_call(),
        &economics(),
        &UsageLimits::default(),
    );
    let document = match answered {
        Ok(document) => document,
        Err(refusal) => panic!(
            "OBSERVED the refusal {refusal:?} of a read over a window that holds one call with \
             no cost and no capacity stated; EXPECTED the document, with that call unknown"
        ),
    };
    let line = member(&document, "oidc-ben")
        .operations
        .iter()
        .flat_map(|operation| &operation.requests)
        .find(|line| line.request_id.as_str() == request_id(9))
        .expect("the call's line");
    assert_eq!(
        (
            line.facts.len(),
            line.facts[0].capacity_basis,
            line.facts[0].basis,
            line.facts[0].valuation
        ),
        (1, None, None, Valuation::Unknown),
        "OBSERVED (facts, capacity, basis, valuation) of the call's line; EXPECTED one fact, \
         all unknown, none invented"
    );
    let was = &before.totals.cost.basis.overflow_list_price;
    let now = &document.totals.cost.basis.overflow_list_price;
    assert_eq!(
        (now.micros, now.known_micros, now.unknown_requests),
        (None, was.known_micros, was.unknown_requests + 1),
        "OBSERVED (complete micros, known micros, unknown requests) of the totals; EXPECTED no \
         complete figure, the known subtotal as before and one more unknown request"
    );
    assert_eq!(
        document.totals.requests.served,
        before.totals.requests.served + 1,
        "the call is counted as served"
    );
}

/// The other side of the same rule: a fact that states any part of its cost
/// or where it was served, or whose settlement is not recorded as unknown,
/// still needs its capacity, each alone.
#[test]
fn a_fact_that_states_an_amount_a_basis_a_pool_or_a_settlement_still_needs_its_capacity() {
    use super::document::Settlement;
    type Case = (&'static str, fn(&mut FactRecord));
    let cases: [Case; 7] = [
        ("a list amount", |fact| fact.list_micros = Some(5)),
        ("a settled amount", |fact| fact.settled_micros = Some(5)),
        ("a basis", |fact| {
            fact.basis = Some(FactBasis::OverflowListPrice);
        }),
        ("a pool", |fact| fact.pool = Some("claude".to_owned())),
        ("a settled settlement", |fact| {
            fact.settlement = Some(Settlement::Settled);
        }),
        ("a pending settlement", |fact| {
            fact.settlement = Some(Settlement::Pending);
        }),
        ("no recorded settlement", |fact| fact.settlement = None),
    ];
    for (what, state) in cases {
        let mut snap = snapshot_with_an_unknown_call();
        state(snap.facts.last_mut().expect("the unknown call's fact"));
        let answered = answer(
            &query(None),
            &ReaderScope::AllMembers,
            &snap,
            &economics(),
            &UsageLimits::default(),
        );
        assert!(
            matches!(answered, Err(UsageRefusal::Unavailable(_))),
            "OBSERVED {:?} for a fact with {what} and no capacity; EXPECTED the read unavailable",
            answered.map(|_| "a document")
        );
    }
}
