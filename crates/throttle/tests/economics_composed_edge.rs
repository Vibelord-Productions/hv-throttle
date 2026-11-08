//! SEC-11 composition split, EDGE half (subscription-economics wave E8):
//! one deterministic synthetic day of the edge's paid-spend truth, serialized
//! as the edge's committed output. No process runs both halves, and the
//! composed CHAIN does not run on this day: the platform half
//! (`crates/throttle-platform/tests/pg_economics_composed.rs`, `edge_day`)
//! drives its own embedded synthetic day through ingest, inside the
//! PostgreSQL admission window, which refuses this day's 2026-10-01. The
//! DEF-1609 sum rule is ONE rule in both halves, against `today_paid_usd`,
//! which books every finite positive settlement, holds included: each
//! settlement counts once, as its fact's copied cost or, for a fact that
//! carries none, as its evidence. The platform half applies its own
//! `platform_side`/`reconcile_total` to THIS file
//! (`detector_the_platform_rule_closes_the_edge_halfs_committed_day`), so the
//! two rules are joined byte for byte on this day, and its embedded day carries
//! the same three shapes (an exact actual, a paid header refusal's hold on a
//! cost-less fact, a dropped body's copied hold). The composition split is
//! recorded in
//! `docs/evidence/2026-10-28-subscription-economics-composed-qualification.md`.
//!
//! The day, in the E4 Q18 shapes, through a `StateStore` and a recording
//! `UsageFactSink`:
//!
//! 1. a PAID TERMINAL served on attempt 1 after a subscription refusal on
//!    attempt 0, priced exactly (`observed`);
//! 2. a PAID HEADER REFUSAL on attempt 1 after a subscription refusal on
//!    attempt 0: its fact (`UsageFact::refusal_event_id`) carries
//!    `settled_cost_micros: None` and its booked hold is evidenced only by the
//!    linked `SettlementEvidence` (`held`) — DEF-1609's shape;
//! 3. a DROPPED BODY on the paid lane: the hold is booked (`held`) and the
//!    degraded terminal fact copies it;
//! 4. a CLASSIFIER side-call keyed by its pre-minted fact id (`observed`).
//!
//! Every reservation and settlement goes through the public money engine
//! (`reserve_budget` → `complete_budget_reservation`), every evidence record
//! through `SettlementEvidence::from_settlement`, and the paid spend is the
//! engine's own `savings_snapshot().today_paid_usd`. The facts are built here
//! in the shapes the serve loop emits (the serve-loop emission itself is
//! proven by `src/proxy.rs`'s Q18 tests, not here). SYNTHETIC: no live fact,
//! settlement or spend figure is claimed; the real reconciliation needs an
//! activated deployment (G3) with durable delivery (G4) and the E6 settlement
//! wire, over the analytics activation window.
//!
//! Normalized for byte-stability: the budget day (the wall-clock day the
//! engine stamped, checked to be one day) becomes [`FIXTURE_DAY`], the random
//! reservation uuids become ordinal uuids, and `edge_version` (the crate
//! version, which moves every release) becomes [`FIXTURE_EDGE_VERSION`].
//! Everything else is the engine's output byte for byte. Regenerating is a
//! deliberate, reviewed diff: set `THROTTLE_COMPOSED_DAY_OUT=<path>` and the
//! test writes the bytes there and FAILS, so it can never pass while
//! regenerating.

use std::sync::{Arc, Mutex};

use serde_json::{json, Value};
use throttle::inference_outcome::{FailureKind, FailureStage};
use throttle::pricing::{strict_api_cost_micros_at, usd_to_micros, TokenSpend};
use throttle::quota::{CacheReadEvidence, UsageCompleteness};
use throttle::state::{BudgetActualUsage, BudgetSettlement, PricingDecision, StateStore};
use throttle::usage_fact::{
    failure_kind_label, failure_stage_label, tariff_version_for, ModelProvenance,
    SettlementEvidence, SettlementKey, SettlementSite, SharedUsageFactSink, TokenEvidence,
    TokenSchema, UsageActor, UsageFact, UsageFactSink, UsageKind, UsageLane, EDGE_VERSION,
};

const FIXTURE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/economics-composed/day.json"
);
/// The normalized budget day the fixture names.
const FIXTURE_DAY: &str = "2026-10-01";
/// 2026-10-01T00:00:00Z, epoch milliseconds.
const FIXTURE_DAY_START_MS: u64 = 1_790_812_800_000;
/// The normalized `edge_version` (the real one is the crate version).
const FIXTURE_EDGE_VERSION: &str = "composed-fixture";

const OVERFLOW: &str = "claude/api-overflow";
const SUBSCRIPTION: &str = "claude/sub";
const CLASSIFIER: &str = "claude/classifier";
const PAID_MODEL: &str = "claude-opus-4-8";
const CLASSIFIER_MODEL: &str = "claude-haiku-4-5";
/// The classifier side-call's pre-minted fact id (a uuid in production).
const CLASSIFIER_FACT_ID: &str = "6f1c2d3e-0000-4000-8000-00000000c1a5";

/// Records both facts and settlement evidence, in arrival order.
#[derive(Default)]
struct Recorder {
    facts: Mutex<Vec<UsageFact>>,
    settlements: Mutex<Vec<SettlementEvidence>>,
}

impl UsageFactSink for Recorder {
    fn deliver(&self, fact: UsageFact) {
        self.facts.lock().expect("facts lock").push(fact);
    }

    fn deliver_settlement(&self, evidence: SettlementEvidence) {
        self.settlements
            .lock()
            .expect("settlements lock")
            .push(evidence);
    }
}

fn at(hour: u64, minute: u64) -> u64 {
    FIXTURE_DAY_START_MS + (hour * 60 + minute) * 60_000
}

/// The four priced classes `[input, cache_read, cache_creation, output]`.
type Tokens = [Option<u64>; 4];

/// One fact in the serve loop's shape. Token evidence is derived from the
/// Anthropic Messages schema exactly as the edge derives it.
#[allow(clippy::too_many_arguments)]
fn fact(
    event_id: &str,
    kind: UsageKind,
    lane: UsageLane,
    account: &str,
    model: &str,
    attempt: u32,
    http_status: Option<u16>,
    tokens: Tokens,
    failure: Option<(FailureKind, FailureStage)>,
    settled_cost_micros: Option<u64>,
    occurred_ms: u64,
) -> UsageFact {
    let [input, cache_read, cache_creation, output] = tokens;
    let evidence = TokenEvidence::derive(
        TokenSchema::AnthropicMessages,
        input,
        cache_read,
        if cache_read.is_some() {
            CacheReadEvidence::Observed
        } else {
            CacheReadEvidence::Unreported
        },
        cache_creation,
        output,
    );
    let observed = tokens.iter().any(Option::is_some);
    let list_cost_micros = observed
        .then(|| {
            strict_api_cost_micros_at(
                model,
                false,
                TokenSpend {
                    input: input.unwrap_or(0),
                    cache_read: cache_read.unwrap_or(0),
                    cache_creation: cache_creation.unwrap_or(0),
                    cache_creation_1h: 0,
                    output: output.unwrap_or(0),
                },
            )
            .expect("the list price fits")
        })
        .flatten()
        .map(|micros| micros.0);
    let (served_model, model_provenance) = if observed {
        ModelProvenance::from_reported(Some(model))
    } else {
        ModelProvenance::from_reported(None)
    };
    UsageFact {
        event_id: event_id.to_owned(),
        kind,
        lane,
        actor: UsageActor {
            account: account.to_owned(),
            provider: "anthropic".to_owned(),
            team: None,
            actor: None,
            session: None,
        },
        model: Some(model.to_owned()),
        requested_model: Some(model.to_owned()),
        pool: "claude".to_owned(),
        http_status,
        fast: false,
        attempt,
        input,
        cache_read,
        cache_creation,
        output,
        delivered_output_tokens: None,
        latency_ms: 1_000,
        ttfb_ms: None,
        failure,
        settled_cost_micros,
        list_cost_micros,
        actor_kind: None,
        machine: None,
        agent_id: None,
        parent_agent_id: None,
        dispatch: None,
        completeness: match (observed, failure) {
            (true, None) => UsageCompleteness::Definitive,
            (true, Some(_)) => UsageCompleteness::Partial,
            (false, _) => UsageCompleteness::Absent,
        },
        edge_version: EDGE_VERSION,
        occurred_ms,
        experiment_id: None,
        segment_id: None,
        tariff_version: tariff_version_for(list_cost_micros),
        served_model,
        model_provenance,
        token_states: evidence.states,
        token_vector: evidence.vector,
        native_input_tokens: evidence.native_input_tokens,
        native_cache_read_tokens: evidence.native_cache_read_tokens,
        native_cache_write_tokens: evidence.native_cache_write_tokens,
        native_output_tokens: evidence.native_output_tokens,
        native_reasoning_tokens: evidence.native_reasoning_tokens,
        input_includes_cache: evidence.input_includes_cache,
        output_includes_reasoning: evidence.output_includes_reasoning,
    }
}

/// The settled amount a fact copies, exactly as the serve path copies it.
fn copied_micros(settlement: &BudgetSettlement) -> Option<u64> {
    usd_to_micros(settlement.cost_usd)
        .ok()
        .map(|micros| micros.0)
}

fn exact(model: &str, tokens: [u64; 4]) -> BudgetActualUsage<'_> {
    BudgetActualUsage {
        model,
        fast: false,
        input_tokens: tokens[0],
        cache_read_tokens: tokens[1],
        cache_creation_tokens: tokens[2],
        cache_creation_1h_tokens: 0,
        output_tokens: tokens[3],
        pricing: PricingDecision::Exact,
        observed: [true; 4],
    }
}

/// Reserve on the public engine, settle, emit the evidence, return the
/// settlement.
#[allow(clippy::too_many_arguments)]
fn settle(
    state: &StateStore,
    sink: &SharedUsageFactSink,
    budget_key: &str,
    hold_usd: f64,
    daily_budget_usd: f64,
    actual: Option<BudgetActualUsage<'_>>,
    key: SettlementKey,
    site: SettlementSite,
    settled_ms: u64,
) -> BudgetSettlement {
    let reservation = state
        .reserve_budget(budget_key, hold_usd, daily_budget_usd)
        .expect("the reservation fits the budget");
    let settlement = state
        .complete_budget_reservation(&reservation, actual)
        .expect("the reservation settles exactly once");
    sink.deliver_settlement(SettlementEvidence::from_settlement(
        &reservation,
        key,
        &settlement,
        site,
        settled_ms,
    ));
    settlement
}

/// Drive the day; return the recorder and the engine's paid spend today.
fn compose_day() -> (Arc<Recorder>, f64) {
    let state = StateStore::new_empty();
    let recorder = Arc::new(Recorder::default());
    let sink: SharedUsageFactSink = recorder.clone();
    let quota_refusal = Some((FailureKind::Quota, FailureStage::UpstreamHeaders));
    let none: Tokens = [None; 4];

    // 1. Paid terminal, served on attempt 1 after a subscription refusal.
    let request = "req-composed-terminal";
    sink.deliver(fact(
        &UsageFact::refusal_event_id(request, 0),
        UsageKind::Refusal,
        UsageLane::Subscription,
        SUBSCRIPTION,
        PAID_MODEL,
        0,
        Some(429),
        none,
        quota_refusal,
        None,
        at(9, 0),
    ));
    let tokens = [1_200, 3_000, 400, 800];
    let terminal = settle(
        &state,
        &sink,
        OVERFLOW,
        2.5,
        100.0,
        Some(exact(PAID_MODEL, tokens)),
        SettlementKey::terminal(request, 1),
        SettlementSite::TapBuffered,
        at(9, 1),
    );
    sink.deliver(fact(
        request,
        UsageKind::Request,
        UsageLane::Paid,
        OVERFLOW,
        PAID_MODEL,
        1,
        Some(200),
        tokens.map(Some),
        None,
        copied_micros(&terminal),
        at(9, 1),
    ));

    // 2. Paid header refusal on attempt 1: the fact carries no settlement
    //    (emitted before the guard settles, DEF-1609); the dropped guard
    //    books the hold and the evidence links the refusal fact.
    let request = "req-composed-refusal";
    sink.deliver(fact(
        &UsageFact::refusal_event_id(request, 0),
        UsageKind::Refusal,
        UsageLane::Subscription,
        SUBSCRIPTION,
        PAID_MODEL,
        0,
        Some(429),
        none,
        quota_refusal,
        None,
        at(11, 0),
    ));
    sink.deliver(fact(
        &UsageFact::refusal_event_id(request, 1),
        UsageKind::Refusal,
        UsageLane::Paid,
        OVERFLOW,
        PAID_MODEL,
        1,
        Some(429),
        none,
        quota_refusal,
        None,
        at(11, 0),
    ));
    settle(
        &state,
        &sink,
        OVERFLOW,
        1.25,
        100.0,
        None,
        SettlementKey::refusal(request, 1),
        SettlementSite::GuardDrop,
        at(11, 0),
    );

    // 3. Dropped body on the paid lane: the hold is booked, the degraded
    //    terminal fact copies it.
    let request = "req-composed-dropped";
    let dropped = settle(
        &state,
        &sink,
        OVERFLOW,
        0.75,
        100.0,
        None,
        SettlementKey::terminal(request, 0),
        SettlementSite::TapBodyError,
        at(14, 30),
    );
    sink.deliver(fact(
        request,
        UsageKind::Request,
        UsageLane::Paid,
        OVERFLOW,
        PAID_MODEL,
        0,
        Some(200),
        none,
        Some((FailureKind::Transport, FailureStage::UpstreamBody)),
        copied_micros(&dropped),
        at(14, 30),
    ));

    // 4. Classifier side-call on its own paid account, keyed by the fact id
    //    minted before its reservation settles.
    let tokens = [300, 100, 0, 20];
    let classifier = settle(
        &state,
        &sink,
        &format!("@classifier/{CLASSIFIER}"),
        0.05,
        5.0,
        Some(exact(CLASSIFIER_MODEL, tokens)),
        SettlementKey::classifier(CLASSIFIER_FACT_ID.to_owned()),
        SettlementSite::GuardSettle,
        at(16, 45),
    );
    sink.deliver(fact(
        CLASSIFIER_FACT_ID,
        UsageKind::Request,
        UsageLane::Classifier,
        CLASSIFIER,
        CLASSIFIER_MODEL,
        0,
        Some(200),
        tokens.map(Some),
        None,
        copied_micros(&classifier),
        at(16, 45),
    ));

    let today_paid_usd = state.savings_snapshot().today_paid_usd;
    (recorder, today_paid_usd)
}

/// The fact projection the fixture carries, in the edge's own vocabulary.
fn fact_json(fact: &UsageFact) -> Value {
    json!({
        "event_id": fact.event_id,
        "kind": fact.kind.as_str(),
        "lane": fact.lane.as_str(),
        "account": fact.actor.account,
        "provider": fact.actor.provider,
        "pool": fact.pool,
        "model": fact.model,
        "attempt": fact.attempt,
        "http_status": fact.http_status,
        "input": fact.input,
        "cache_read": fact.cache_read,
        "cache_creation": fact.cache_creation,
        "output": fact.output,
        "settled_cost_micros": fact.settled_cost_micros,
        "list_cost_micros": fact.list_cost_micros,
        "tariff_version": fact.tariff_version,
        "failure_kind": fact.failure.map(|(kind, _)| failure_kind_label(kind)),
        "failure_stage": fact.failure.map(|(_, stage)| failure_stage_label(stage)),
        "occurred_ms": fact.occurred_ms,
    })
}

/// Serialize the day, normalized (see the module docs).
fn day_document(recorder: &Recorder, today_paid_usd: f64) -> String {
    let facts = recorder.facts.lock().expect("facts lock").clone();
    let settlements = recorder
        .settlements
        .lock()
        .expect("settlements lock")
        .clone();
    let days: std::collections::BTreeSet<&str> = settlements
        .iter()
        .map(|evidence| evidence.budget_day.as_str())
        .collect();
    assert_eq!(days.len(), 1, "the day settled on one budget day: {days:?}");
    let settlements: Vec<Value> = settlements
        .iter()
        .enumerate()
        .map(|(ordinal, evidence)| {
            let mut wire = serde_json::to_value(evidence).expect("evidence serializes");
            wire["reservation_id"] = json!(format!("00000000-0000-4000-8000-{:012}", ordinal + 1));
            wire["budget_day"] = json!(FIXTURE_DAY);
            assert_eq!(wire["edge_version"], json!(EDGE_VERSION));
            wire["edge_version"] = json!(FIXTURE_EDGE_VERSION);
            wire
        })
        .collect();
    let document = json!({
        "facts": facts.iter().map(fact_json).collect::<Vec<_>>(),
        "settlements": settlements,
        "edge": {
            "day": FIXTURE_DAY,
            "today_paid_usd": today_paid_usd,
        },
    });
    let mut text = serde_json::to_string_pretty(&document).expect("the day serializes");
    text.push('\n');
    text
}

/// A fact the money engine's settlement was not copied onto (the paid header
/// refusal, DEF-1609: emitted before its guard settles).
fn fact_carries_no_settlement(fact: &Value) -> bool {
    fact["settled_cost_micros"].is_null()
}

/// A settlement that booked the reservation's hold.
fn is_held(evidence: &Value) -> bool {
    evidence["basis"] == "held"
}

/// The paid spend the facts and the settlement evidence account for
/// together (DEF-1609's reconciliation rule): every fact's copied settlement,
/// plus the evidence of each settlement whose fact carries none (the paid
/// header refusal). A settlement whose fact already copies it — a held
/// dropped body included — is counted once, never again as evidence.
fn reconciled_micros(facts: &[Value], settlements: &[Value]) -> u64 {
    let fact_side: u64 = facts
        .iter()
        .filter_map(|fact| fact["settled_cost_micros"].as_u64())
        .sum();
    let evidence_only: u64 = settlements
        .iter()
        .filter(|evidence| {
            let linked = facts
                .iter()
                .filter(|fact| fact["event_id"] == evidence["fact_event_id"])
                .collect::<Vec<_>>();
            assert_eq!(linked.len(), 1, "one fact per settlement: {evidence}");
            fact_carries_no_settlement(linked[0])
        })
        .map(|evidence| evidence["amount_micros"].as_u64().expect("an amount"))
        .sum();
    fact_side + evidence_only
}

#[test]
fn the_composed_day_fixture_is_the_edge_truth_for_facts_settlements_and_paid_spend() {
    let (recorder, today_paid_usd) = compose_day();
    let text = day_document(&recorder, today_paid_usd);

    if let Some(out) = std::env::var_os("THROTTLE_COMPOSED_DAY_OUT") {
        std::fs::write(&out, &text).expect("write the regenerated day");
        panic!(
            "regenerated the composed day into {}; review the diff, commit it as {FIXTURE}, and re-run without THROTTLE_COMPOSED_DAY_OUT",
            std::path::Path::new(&out).display()
        );
    }

    let committed = std::fs::read_to_string(FIXTURE)
        .unwrap_or_else(|error| panic!("the committed fixture {FIXTURE} is readable: {error}"));
    assert_eq!(
        text, committed,
        "the edge's composed day drifted from the committed fixture (regenerate deliberately with THROTTLE_COMPOSED_DAY_OUT)"
    );

    let document: Value = serde_json::from_str(&committed).expect("the fixture is JSON");
    let facts = document["facts"].as_array().expect("facts");
    let settlements = document["settlements"].as_array().expect("settlements");
    assert_eq!(facts.len(), 6);
    assert_eq!(settlements.len(), 4);

    // The engine's paid spend today, in the one canonical conversion, is the
    // reconciled fact-side plus settlement-evidence spend — and the sum of
    // every settlement, held ones included (the edge books a hold as spend).
    let today_paid_micros = usd_to_micros(today_paid_usd).expect("finite").0;
    let committed_paid = document["edge"]["today_paid_usd"]
        .as_f64()
        .expect("the edge paid spend");
    assert_eq!(
        usd_to_micros(committed_paid).expect("finite").0,
        today_paid_micros
    );
    assert_eq!(reconciled_micros(facts, settlements), today_paid_micros);
    let every_settlement: u64 = settlements
        .iter()
        .map(|evidence| evidence["amount_micros"].as_u64().expect("an amount"))
        .sum();
    assert_eq!(every_settlement, today_paid_micros);

    // The shapes the reconciliation depends on.
    let basis: Vec<&str> = settlements
        .iter()
        .map(|evidence| evidence["basis"].as_str().expect("a basis"))
        .collect();
    assert_eq!(basis, ["observed", "held", "held", "observed"]);
    for evidence in settlements.iter().filter(|evidence| is_held(evidence)) {
        assert_eq!(evidence["token_vector"], json!([null, null, null, null]));
    }
    let refusal = facts
        .iter()
        .find(|fact| fact["event_id"] == "req-composed-refusal/a1")
        .expect("the paid refusal fact");
    assert!(
        fact_carries_no_settlement(refusal),
        "the paid refusal fact stays unsettled (immutable, D6)"
    );
    assert_eq!(settlements[1]["fact_event_id"], "req-composed-refusal/a1");
    assert_eq!(settlements[1]["amount_micros"], 1_250_000);
    for subscription in facts.iter().filter(|fact| fact["lane"] == "subscription") {
        assert!(subscription["settled_cost_micros"].is_null());
        assert!(
            settlements
                .iter()
                .all(|evidence| evidence["fact_event_id"] != subscription["event_id"]),
            "an unreserved subscription attempt is linked by nothing"
        );
    }
    assert_eq!(settlements[3]["fact_event_id"], CLASSIFIER_FACT_ID);
    assert!(settlements[3].get("request_id").is_none());
    assert_eq!(settlements[3]["account"], "@classifier/claude/classifier");
}
