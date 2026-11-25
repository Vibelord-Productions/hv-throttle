//! Spec B section 3.6: Rocket!'s side of the Throttle-facing contract. Old
//! messages still decode, the cache intent and receipt field names are the
//! contract values (PRD RKT-CE-4, RKT-CF-4), attempt owners and capacity
//! classes are closed, and no request carries a cache realization or
//! credential field.

mod contract_values;

use contract_values::{forbidden_keys, keys_of, list, set, variant_name};
use hv_contracts::ident::{Content, Id, Name, OperationId};
use hv_contracts::model::{ModelRef, RequestClass, WireEnum};
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::{
    AttemptFact, AttemptOwner, Attribution, CacheDecisionReceipt, CacheIntent, CacheIntentError,
    CacheScope, CacheWriteBucket, CapacityCause, CapacityClass, CapacityScope, CatalogRevision,
    ControlsReceipt, InferenceError, InferenceEvent, InferenceOutcome, InferenceRequest,
    NativeCounters, PromptMessage, PromptRole, Provenance, RequestControls, RetentionCeiling,
    ReuseHorizon, RunBudget, RunBudgetState, RunUnpriced, ServedRoute, Settlement,
    SettlementStatus, StabilityClass, Substitution, ToolInputSchema, ToolSpec, Usage,
};
use hv_contracts::ports::inference::{
    COMMISSION_BUDGET_REFUSED_DETAIL, COMMISSION_BUDGET_REFUSED_SENTENCE,
    COMMISSION_BUDGET_UNPRICED_DETAIL, COMMISSION_BUDGET_UNREAD_DETAIL,
    COMMISSION_CALL_NO_AMOUNT_DETAIL, COMMISSION_CALL_UNSETTLED_DETAIL,
    COMMISSION_CHECK_GENERAL_LINE, COST_NOT_READ_SENTENCE, COST_NOT_READ_WAY_OUT,
    COST_UNKNOWN_NO_AMOUNT_ROAD, COST_UNKNOWN_SENTENCE, COST_UNKNOWN_UNSETTLED_ROAD,
    COST_UNKNOWN_WAY_OUT, CommissionRefusal, CostUnknownRoad, MODEL_NOT_PRICED_UNNAMED,
    MODEL_NOT_PRICED_WAY_OUT, commission_refusal, commission_refusal_message,
    model_not_priced_sentence,
};
use hv_contracts::ports::work::CommissionId;
use serde_json::{Value, json};

/// Keys that would realize a cache or name a credential (PRD RKT-TH-0,
/// RKT-CE-4). Throttle owns all of them.
const REALIZATION_KEYS: &[&str] = &[
    "ttl",
    "ttl_s",
    "cache_key",
    "breakpoint",
    "beta",
    "account",
    "api_key",
    "url",
];

fn model() -> ModelRef {
    ModelRef {
        pool: Name::new("claude").unwrap(),
        model: Name::new("fable").unwrap(),
        effort: Some(Name::new("high").unwrap()),
    }
}

fn operation() -> OperationId {
    OperationId::new("018f6b1e-7c3a-7d4e-9f00-000000000001").unwrap()
}

/// The three-segment intent the engine sends in this cut.
fn three_segments() -> CacheIntent {
    CacheIntent {
        segment_ids: vec![
            "tools@sha256:00".to_owned(),
            "history@t-1".to_owned(),
            "turn@turn-1".to_owned(),
        ],
        segment_revisions: vec![1, 0, 1],
        block_boundaries: vec![0, 1],
        stability_class: vec![
            StabilityClass::Frozen,
            StabilityClass::Session,
            StabilityClass::Turn,
        ],
        reuse_horizon: ReuseHorizon::Session,
        remaining_reuse: None,
        scope: CacheScope::Session,
        retention_ceiling: RetentionCeiling::InheritStrictest,
        deadline: None,
        permitted_profile: None,
    }
}

fn counters() -> NativeCounters {
    NativeCounters {
        input: Some(1_200),
        cache_read: Some(9_000),
        cache_write: vec![CacheWriteBucket {
            lifetime_s: Some(300),
            tokens: 400,
        }],
        output: Some(310),
        reasoning: None,
        reported_total_input: None,
    }
}

fn receipt() -> CacheDecisionReceipt {
    CacheDecisionReceipt {
        applied_profile: Some("anthropic-default".to_owned()),
        reason: "prefix_reused".to_owned(),
        adapter_transformation_version: Some("3".to_owned()),
        eligible_tokens: None,
        native_counters: counters(),
        completeness_flags: vec!["output".to_owned()],
        unknowns: vec!["eligible_tokens".to_owned()],
        applied_cache_betas: vec!["extended-cache".to_owned()],
        stripped_betas: Vec::new(),
    }
}

fn full_request() -> InferenceRequest {
    InferenceRequest {
        operation_id: operation(),
        request_class: RequestClass::Main,
        model: model(),
        messages: vec![PromptMessage::from_text(
            PromptRole::User,
            Content::new("Run the tests").unwrap(),
            Provenance::LaneMessage,
        )]
        .try_into()
        .unwrap(),
        tools: vec![ToolSpec {
            name: Name::new("shell").unwrap(),
            description: Content::new("Run a shell command.").unwrap(),
            input_schema: Some(
                ToolInputSchema::new(r#"{"type":"object","properties":{}}"#).unwrap(),
            ),
        }]
        .try_into()
        .unwrap(),
        attribution: Attribution {
            session: Some("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA".to_owned()),
            agent: Some("native".to_owned()),
            parent_agent: Some("parent".to_owned()),
            workflow_run: Some("run-1".to_owned()),
            step: Some("step-1".to_owned()),
            turn_key: Some("turn-1".to_owned()),
            commission: Some(CommissionId::new("c-1").unwrap()),
        },
        cache_intent: Some(CacheIntent {
            permitted_profile: Some("anthropic-default".to_owned()),
            remaining_reuse: Some(3),
            deadline: Some(1_762_610_470_000),
            ..three_segments()
        }),
        substitution: Substitution::Permitted,
        reasoning_scope: Some("rs-1".to_owned()),
        deadline_unix_ms: Some(1_762_610_470_000),
        controls: RequestControls::default(),
        catalog_revision: CatalogRevision::default(),
        session: None,
        run_budget: None,
    }
}

#[test]
fn run_budget_round_trips_and_defaults_unpriced_to_allow() {
    let mut request = full_request();
    assert_eq!(request.run_budget, None);
    request.run_budget = Some(RunBudget {
        ceiling_micro_usd: MicroDollars(2_000_000),
        unpriced: RunUnpriced::default(),
    });
    let encoded = serde_json::to_value(&request).expect("encode");
    assert_eq!(encoded["run_budget"]["ceiling_micro_usd"], json!(2_000_000));
    assert_eq!(encoded["run_budget"]["unpriced"], json!("allow"));
    let decoded: InferenceRequest = serde_json::from_value(encoded).expect("decode");
    assert_eq!(decoded, request);

    let absent: InferenceRequest =
        serde_json::from_value(serde_json::to_value(full_request()).expect("encode"))
            .expect("decode old request");
    assert_eq!(absent.run_budget, None);

    let mut unknown = serde_json::to_value(&request).expect("encode");
    unknown["run_budget"]["unexpected"] = json!(true);
    assert!(serde_json::from_value::<InferenceRequest>(unknown).is_err());
    assert_eq!(RunUnpriced::default(), RunUnpriced::Allow);
}

#[test]
fn commission_budget_capacity_words_and_state_round_trip() {
    assert_eq!(
        CapacityCause::CommissionBudget.to_string(),
        "commission_budget"
    );
    let error = InferenceError::Capacity {
        cause: CapacityCause::CommissionBudget,
        scope: CapacityScope::Person,
        retry_after_ms: None,
        detail: hv_contracts::ident::ShortText::new("commission_budget_refused").unwrap(),
        run_budget: Some(RunBudgetState {
            ceiling_micro_usd: MicroDollars(100),
            settled_micro_usd: MicroDollars(40),
            estimated_micro_usd: MicroDollars(3),
            reserved_micro_usd: MicroDollars(60),
            unpriced_calls: 2,
            priced_calls: 4,
            unpriced_unheld_calls: 1,
        }),
    };
    let json = serde_json::to_string(&error).expect("encode");
    assert!(json.contains("commission_budget_refused"));
    assert!(json.contains("commission_budget"));
    let decoded: InferenceError = serde_json::from_str(&json).expect("decode");
    assert_eq!(decoded, error);
}

/// VIBE-3167: the budget state keeps what was settled, what is estimated and
/// what has no price apart, and says how many calls its sums count and how
/// many unpriced API-key calls have no reservation held now. Every member is
/// required: an absent money figure would read as zero to one reader and as
/// unknown to another. The type has shipped in no generation, so the earlier
/// four-member form is refused, not read with defaults.
#[test]
fn run_budget_state_carries_seven_required_members() {
    let full = json!({
        "ceiling_micro_usd": 100,
        "settled_micro_usd": 40,
        "estimated_micro_usd": 3,
        "reserved_micro_usd": 50,
        "unpriced_calls": 2,
        "priced_calls": 4,
        "unpriced_unheld_calls": 1,
    });
    let decoded = serde_json::from_value::<RunBudgetState>(full.clone());
    assert!(
        decoded.is_ok(),
        "OBSERVED {:?} for the seven-member state; EXPECTED it decoded",
        decoded.as_ref().err()
    );
    assert_eq!(
        serde_json::to_value(decoded.unwrap()).expect("encode"),
        full,
        "OBSERVED another encoding of the seven-member state; EXPECTED the same members back"
    );

    let earlier = json!({
        "ceiling_micro_usd": 100,
        "settled_micro_usd": 40,
        "reserved_micro_usd": 60,
        "unpriced_calls": 2,
    });
    assert!(
        serde_json::from_value::<RunBudgetState>(earlier).is_err(),
        "OBSERVED the earlier four-member state decoded; EXPECTED it refused: the estimate \
         and the two counts are required"
    );
    for member in [
        "estimated_micro_usd",
        "priced_calls",
        "unpriced_unheld_calls",
    ] {
        let mut missing = full.clone();
        missing.as_object_mut().expect("an object").remove(member);
        assert!(
            serde_json::from_value::<RunBudgetState>(missing).is_err(),
            "OBSERVED a state without `{member}` decoded; EXPECTED it refused"
        );
    }
    // The unheld calls are a part of the unpriced calls, never more.
    let mut more_unheld = full.clone();
    more_unheld["unpriced_unheld_calls"] = json!(3);
    assert!(
        serde_json::from_value::<RunBudgetState>(more_unheld).is_err(),
        "OBSERVED a state with 3 unheld calls among 2 unpriced calls decoded; EXPECTED it \
         refused: the unheld calls are a part of the unpriced calls"
    );
    let mut all_unheld = full.clone();
    all_unheld["unpriced_unheld_calls"] = json!(2);
    assert!(
        serde_json::from_value::<RunBudgetState>(all_unheld).is_ok(),
        "OBSERVED a state whose unpriced calls are all unheld refused; EXPECTED it decoded"
    );
    let mut unknown = full;
    unknown["unexpected"] = json!(true);
    assert!(
        serde_json::from_value::<RunBudgetState>(unknown).is_err(),
        "OBSERVED a state with an unknown member decoded; EXPECTED it refused"
    );
}

/// The closed detail word of a team pool with no applicable settings revision
/// is one constant of the contract. Its text is the word the wire carries, it
/// is a short text, and a capacity refusal that carries it round-trips with
/// the word unchanged, the cause `pool`, the scope `team` and no retry time.
#[test]
fn the_settings_revision_missing_detail_is_one_constant_of_the_contract() {
    use hv_contracts::ports::inference::SETTINGS_REVISION_MISSING;
    assert_eq!(SETTINGS_REVISION_MISSING, "settings_revision_missing");
    let detail = hv_contracts::ident::ShortText::new(SETTINGS_REVISION_MISSING)
        .expect("the word is a short text");
    let refusal = InferenceError::Capacity {
        cause: CapacityCause::Pool,
        scope: CapacityScope::Team,
        retry_after_ms: None,
        detail,
        run_budget: None,
    };
    let json = serde_json::to_string(&refusal).expect("encode");
    assert!(
        json.contains(r#""detail":"settings_revision_missing""#),
        "{json}"
    );
    assert!(json.contains(r#""cause":"pool""#), "{json}");
    assert!(json.contains(r#""scope":"team""#), "{json}");
    assert!(json.contains(r#""retry_after_ms":null"#), "{json}");
    let decoded: InferenceError = serde_json::from_str(&json).expect("decode");
    assert_eq!(decoded, refusal);
}

#[test]
fn old_messages_still_decode() {
    let request = json!({
        "operation_id": operation(),
        "request_class": "main",
        "model": model(),
        "messages": [{ "role": "user", "text": "hello" }],
        "tools": [{ "name": "shell", "description": "Run a shell command." }],
    });
    let request: InferenceRequest = serde_json::from_value(request).unwrap();
    assert_eq!(request.tools[0].input_schema, None);
    assert_eq!(request.attribution, Attribution::default());
    assert_eq!(request.cache_intent, None);
    assert_eq!(request.substitution, Substitution::None);
    assert_eq!(request.reasoning_scope, None);
    assert_eq!(request.deadline_unix_ms, None);
    assert_eq!(request.messages[0].provenance, Provenance::Human);

    let outcome = json!({
        "served_model": model(),
        "usage": Usage::default(),
        "request_id": "req_throttle_1",
    });
    let outcome: InferenceOutcome = serde_json::from_value(outcome).unwrap();
    assert!(outcome.attempts.is_empty());
    assert_eq!(outcome.route, None);
    assert_eq!(outcome.cache, None);
    assert_eq!(outcome.settlement, None);
    assert_eq!(outcome.turn_key, None);
}

#[test]
fn provenance_words_name_who_wrote_the_text() {
    let words = [
        (Provenance::Human, "human"),
        (Provenance::Script, "script"),
        (Provenance::Tool, "tool"),
        (Provenance::Webhook, "webhook"),
        (Provenance::LaneMessage, "lane_message"),
        (Provenance::ChildReport, "child_report"),
        (Provenance::Model, "model"),
    ];
    for (provenance, word) in words {
        assert_eq!(serde_json::to_value(provenance).unwrap(), json!(word));
        let read: Provenance = serde_json::from_value(json!(word)).unwrap();
        assert_eq!(read, provenance);
    }
    // A message without the field is a person's; the model's own words
    // are not (PRD RKT-SF-4).
    assert_eq!(Provenance::default(), Provenance::Human);
    assert_ne!(Provenance::Model, Provenance::Human);
}

#[test]
fn cache_intent_field_names_match_the_contract_value() {
    assert_eq!(
        keys_of(&three_segments()),
        set(&list("cache_intent_fields", "values"))
    );
}

#[test]
fn receipt_field_names_match_the_contract_value() {
    assert_eq!(
        keys_of(&receipt()),
        set(&list("cache_decision_receipt_fields", "values"))
    );
}

#[test]
fn request_classes_are_the_contract_value() {
    let names: Vec<String> = RequestClass::ALL
        .iter()
        .map(|class| class.wire().to_owned())
        .collect();
    assert_eq!(names, list("request_class", "values"));
}

#[test]
fn attempt_owner_missing_reads_unattributed() {
    let fact: AttemptFact = serde_json::from_str(r#"{"attempt":1,"counters":{}}"#).unwrap();
    assert_eq!(fact.owner, AttemptOwner::Unattributed);
    assert_eq!(fact.counters, NativeCounters::default());
    assert_eq!(fact.served_model, None);

    let owners = [
        AttemptOwner::Throttle,
        AttemptOwner::CompatClient,
        AttemptOwner::RocketEngine,
    ];
    let names: Vec<String> = owners.iter().map(variant_name).collect();
    assert_eq!(names, list("attempt.owner", "values"));
    let missing = contract_values::values()["attempt.owner"]["missing"].clone();
    assert_eq!(
        Value::from(variant_name(&AttemptOwner::Unattributed)),
        missing
    );
    for owner in owners.into_iter().chain([AttemptOwner::Unattributed]) {
        let json = serde_json::to_string(&owner).unwrap();
        assert_eq!(serde_json::from_str::<AttemptOwner>(&json).unwrap(), owner);
    }
}

#[test]
fn capacity_class_is_exactly_four() {
    let all = [
        CapacityClass::Subscription,
        CapacityClass::ApiKey,
        CapacityClass::Overflow,
        CapacityClass::Reserved,
    ];
    let names: Vec<String> = all.iter().map(variant_name).collect();
    assert_eq!(names, ["subscription", "api_key", "overflow", "reserved"]);
    for class in all {
        let json = serde_json::to_string(&class).unwrap();
        assert_eq!(serde_json::from_str::<CapacityClass>(&json).unwrap(), class);
    }
    assert!(serde_json::from_str::<CapacityClass>("\"fleet\"").is_err());
}

#[test]
fn cache_intent_check() {
    assert_eq!(three_segments().check(), Ok(()));

    let mismatched = CacheIntent {
        segment_revisions: vec![1, 0],
        ..three_segments()
    };
    assert_eq!(mismatched.check(), Err(CacheIntentError::LengthMismatch));

    let descending = CacheIntent {
        block_boundaries: vec![1, 0],
        ..three_segments()
    };
    assert_eq!(descending.check(), Err(CacheIntentError::BoundaryOrder));

    let out_of_range = CacheIntent {
        block_boundaries: vec![0, 3],
        ..three_segments()
    };
    assert_eq!(
        out_of_range.check(),
        Err(CacheIntentError::BoundaryOutOfRange(3))
    );

    let volatile_first = CacheIntent {
        stability_class: vec![
            StabilityClass::Volatile,
            StabilityClass::Frozen,
            StabilityClass::Turn,
        ],
        ..three_segments()
    };
    assert_eq!(
        volatile_first.check(),
        Err(CacheIntentError::VolatileBeforeStable(0))
    );

    let volatile_last = CacheIntent {
        stability_class: vec![
            StabilityClass::Frozen,
            StabilityClass::Session,
            StabilityClass::Volatile,
        ],
        ..three_segments()
    };
    assert_eq!(volatile_last.check(), Ok(()));
}

#[test]
fn no_realization_field_in_the_request() {
    let request = serde_json::to_value(full_request()).unwrap();
    assert_eq!(
        forbidden_keys(&request, REALIZATION_KEYS),
        Vec::<String>::new()
    );

    let outcome = InferenceOutcome {
        served_model: model(),
        usage: Usage::default(),
        request_id: Some(Id::new("req_throttle_1").unwrap()),
        route: Some(ServedRoute {
            pool: "claude".to_owned(),
            lane: Some("overflow-1".to_owned()),
            capacity_class: Some(CapacityClass::Overflow),
            attempts: 2,
            stripped_betas: vec!["context-1m".to_owned()],
            reasoning_scope: Some("rs-1".to_owned()),
            capability_epoch: Some(7),
        }),
        cache: Some(receipt()),
        attempts: vec![AttemptFact {
            attempt: 1,
            owner: AttemptOwner::Throttle,
            served_model: Some(model()),
            capacity_class: Some(CapacityClass::Subscription),
            terminal_reason: Some("retry_after".to_owned()),
            started_unix_ms: Some(1),
            duration_ms: Some(2),
            counters: counters(),
            settled_micros: Some(120),
            cost_basis: None,
        }],
        settlement: Some(Settlement {
            micros: Some(120),
            status: SettlementStatus::Pending,
            as_of_unix_ms: None,
        }),
        turn_key: Some("turn-1".to_owned()),
        controls: ControlsReceipt::default(),
        replay: Vec::new(),
        stop: None,
        refusal: None,
    };
    let outcome = serde_json::to_value(&outcome).unwrap();
    assert_eq!(
        forbidden_keys(&outcome, REALIZATION_KEYS),
        Vec::<String>::new()
    );
    let event = serde_json::to_value(InferenceEvent::Completed(
        serde_json::from_value(outcome).unwrap(),
    ))
    .unwrap();
    assert_eq!(
        forbidden_keys(&event, REALIZATION_KEYS),
        Vec::<String>::new()
    );
}

#[test]
fn the_realization_detector_catches_a_planted_key() {
    let mut request = serde_json::to_value(full_request()).unwrap();
    request["cache_intent"]["ttl_s"] = Value::from(3600);
    request["attribution"]["account"] = Value::from("acct-1");
    assert_eq!(
        forbidden_keys(&request, REALIZATION_KEYS),
        ["account", "ttl_s"]
    );
}

#[test]
fn the_full_request_round_trips() {
    let request = full_request();
    let json = serde_json::to_string(&request).unwrap();
    assert_eq!(
        serde_json::from_str::<InferenceRequest>(&json).unwrap(),
        request
    );
}

#[test]
fn the_commission_attribution_is_additive() {
    // BEY-7611: `Attribution.commission` is the one new request member. It
    // is written as the commission id's text when the call runs under a
    // commission, and not written at all outside one, so every request
    // encoded before it keeps its bytes.
    let under = serde_json::to_value(full_request()).unwrap();
    assert_eq!(under["attribution"]["commission"], json!("c-1"));

    let mut outside = full_request();
    outside.attribution.commission = None;
    let encoded = serde_json::to_value(&outside).unwrap();
    let mut members: Vec<&str> = encoded["attribution"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    members.sort_unstable();
    assert_eq!(
        members,
        [
            "agent",
            "parent_agent",
            "session",
            "step",
            "turn_key",
            "workflow_run"
        ]
    );
    // An attribution without the member decodes as no commission.
    let decoded: Attribution = serde_json::from_value(encoded["attribution"].clone()).unwrap();
    assert_eq!(decoded.commission, None);
    assert_eq!(decoded, outside.attribution);

    // The member is the commission's bounded token: an id that is not one
    // is refused, as `CommissionId` refuses it.
    let mut misspelled = under.clone();
    misspelled["attribution"]["commission"] = json!("not a token");
    assert!(serde_json::from_value::<InferenceRequest>(misspelled).is_err());
    // It is a commission id, never an attempt id: no attempt member exists.
    let mut attempt = under;
    attempt["attribution"]["attempt"] = json!("a-1");
    assert!(serde_json::from_value::<InferenceRequest>(attempt).is_err());
}

#[test]
fn new_inference_errors_have_their_item_code_spellings() {
    assert_eq!(
        variant_name(&InferenceError::ModelNotInCatalog),
        "model_not_in_catalog"
    );
    assert_eq!(
        variant_name(&InferenceError::ReasoningScopeChanged {
            reasoning_scope: None
        }),
        "reasoning_scope_changed"
    );
    assert_eq!(
        variant_name(&InferenceError::SubstitutionRefused { requested: model() }),
        "substitution_refused"
    );
    let refusals = list("composition_refusal", "values");
    assert!(refusals.contains(&"model_not_in_catalog".to_owned()));
    assert!(refusals.contains(&"effort_unreachable".to_owned()));
    assert!(refusals.contains(&"client_not_admitted".to_owned()));
}

// VIBE-3629: a line of exactly one LF on the hv.inference/1 event stream is
// liveness framing, one definition for the reader and the writer; nothing
// else is (rocket-review's L1).
#[test]
fn a_liveness_line_is_exactly_one_lf() {
    use hv_contracts::ports::inference::{INFERENCE_LIVENESS_LINE, is_liveness_line};
    assert_eq!(INFERENCE_LIVENESS_LINE, b"\n");
    assert!(is_liveness_line(INFERENCE_LIVENESS_LINE));
}

#[test]
fn nothing_else_is_a_liveness_line() {
    use hv_contracts::ports::inference::is_liveness_line;
    for line in [&b"\r\n"[..], b" \n", b"", b"\n\n", b"\t\n", b"{}\n", b"\n "] {
        assert!(!is_liveness_line(line), "{line:?} is not a liveness line");
    }
}

// VIBE-3629 (the coordinator's decision): the reader's mark is a parameter on
// the accept media type, which the earlier build's accepts check ignores (it
// compares only the text before ';') and the member's relay forwards
// unchanged; never a member of the request.
#[test]
fn the_liveness_mark_is_one_accept_parameter() {
    use hv_contracts::ports::inference::{
        INFERENCE_ACCEPT_WITH_LIVENESS, INFERENCE_LIVENESS_PARAMETER, INFERENCE_MEDIA_TYPE,
        accept_takes_liveness,
    };
    assert_eq!(
        INFERENCE_MEDIA_TYPE,
        "application/vnd.hypervibe.inference.v1+json"
    );
    assert_eq!(INFERENCE_LIVENESS_PARAMETER, "liveness=lf");
    assert_eq!(
        INFERENCE_ACCEPT_WITH_LIVENESS,
        "application/vnd.hypervibe.inference.v1+json; liveness=lf"
    );
    assert!(accept_takes_liveness(INFERENCE_ACCEPT_WITH_LIVENESS));
    assert!(accept_takes_liveness(
        "application/json, application/vnd.hypervibe.inference.v1+json;liveness=lf"
    ));
    // The earlier build's accepts check: the text before ';' still selects v1.
    let media = INFERENCE_ACCEPT_WITH_LIVENESS
        .split(';')
        .next()
        .expect("media");
    assert!(media.trim().eq_ignore_ascii_case(INFERENCE_MEDIA_TYPE));
}

#[test]
fn no_other_accept_value_asks_for_liveness() {
    use hv_contracts::ports::inference::accept_takes_liveness;
    for accept in [
        "application/vnd.hypervibe.inference.v1+json",
        "application/vnd.hypervibe.inference.v1+json; liveness=LF",
        "application/vnd.hypervibe.inference.v1+json; liveness=",
        "application/vnd.hypervibe.inference.v1+json; liveness=lf2",
        "application/json; liveness=lf",
        "*/*; liveness=lf",
        "",
    ] {
        assert!(
            !accept_takes_liveness(accept),
            "{accept:?} does not ask for liveness"
        );
    }
}

// The mark is not a request member: an InferenceRequest carrying one is
// refused, as the earlier build's decoder refuses it.
#[test]
fn the_request_carries_no_liveness_member() {
    let mut value = serde_json::to_value(full_request()).expect("encode");
    value
        .as_object_mut()
        .expect("object")
        .insert("liveness".to_owned(), serde_json::json!(true));
    assert!(serde_json::from_value::<InferenceRequest>(value).is_err());
}

// VIBE-3629: a cut by one of the transport's time limits names its cause off
// the wire, in two closed words; any other cut answers none and keeps
// today's words (Rocket!'s E3).
#[test]
fn a_cut_cause_is_one_of_two_closed_words() {
    use hv_contracts::ports::inference::StreamCutCause;
    assert_eq!(
        StreamCutCause::FirstContentTimeLimit.word(),
        "first_content_time_limit"
    );
    assert_eq!(StreamCutCause::CallTimeLimit.word(), "call_time_limit");
    assert_eq!(
        StreamCutCause::FirstContentTimeLimit.setting(),
        "throttle.client.first_content_timeout_ms"
    );
    assert_eq!(
        StreamCutCause::CallTimeLimit.setting(),
        "throttle.client.call_timeout_ms"
    );
}

#[test]
fn a_stream_without_a_time_limit_answers_no_cut_cause() {
    use hv_contracts::ports::inference::{InferenceStream, StreamStep};
    struct Plain;
    impl InferenceStream for Plain {
        fn next_event(&mut self) -> StreamStep {
            StreamStep::Ended
        }
        fn cancel(&mut self) {}
    }
    assert_eq!(Plain.cut_cause(), None);
}

/// CAD-3612 (the refusal family, final 25 Nov 2026): each detail of the
/// cause `commission_budget` has its own lines, the sentence first, and a
/// detail the engine does not know has the general line alone. The two
/// unknown-cost roads share one sentence and differ by their road line.
/// Mutations that make it red: a road line swapped, a way out dropped, the
/// raw detail word printed for an unknown detail.
#[test]
fn each_commission_refusal_detail_has_its_own_message_lines() {
    let model = Some("claude/fable");
    let cases = [
        (
            COMMISSION_CALL_UNSETTLED_DETAIL,
            format!(
                "{COST_UNKNOWN_SENTENCE}\n{COST_UNKNOWN_UNSETTLED_ROAD}\n{COST_UNKNOWN_WAY_OUT}"
            ),
        ),
        (
            COMMISSION_CALL_NO_AMOUNT_DETAIL,
            format!(
                "{COST_UNKNOWN_SENTENCE}\n{COST_UNKNOWN_NO_AMOUNT_ROAD}\n{COST_UNKNOWN_WAY_OUT}"
            ),
        ),
        (
            COMMISSION_BUDGET_UNREAD_DETAIL,
            format!("{COST_NOT_READ_SENTENCE}\n{COST_NOT_READ_WAY_OUT}"),
        ),
        (
            COMMISSION_BUDGET_UNPRICED_DETAIL,
            format!(
                "{}\n{MODEL_NOT_PRICED_WAY_OUT}",
                model_not_priced_sentence(model)
            ),
        ),
        (
            COMMISSION_BUDGET_REFUSED_DETAIL,
            COMMISSION_BUDGET_REFUSED_SENTENCE.to_owned(),
        ),
        (
            "commission_budget_word_from_a_later_service",
            COMMISSION_CHECK_GENERAL_LINE.to_owned(),
        ),
    ];
    for (detail, expected) in cases {
        let message = commission_refusal_message(detail, model);
        assert_eq!(
            message, expected,
            "OBSERVED the message for detail {detail} (left); EXPECTED its own lines (right)"
        );
        assert!(
            !message.contains("commission_budget_word_from_a_later_service"),
            "OBSERVED the raw detail word in a person's message: {message}"
        );
    }
    assert_eq!(
        model_not_priced_sentence(Some("claude/fable")),
        "claude/fable is not priced, so this run's budget cannot count the call · the call was not sent"
    );
    assert_eq!(model_not_priced_sentence(None), MODEL_NOT_PRICED_UNNAMED);
}

/// The view tells the family apart only through [`commission_refusal`],
/// never by the bytes of a message: each message the engine writes reads
/// back as its own case, the road included; a daily budget, the
/// over-budget sentence, another code, and a first line that only
/// resembles the general line read as none. Mutations that make it red:
/// the general line matched by prefix; the code not checked; the road
/// line not read.
#[test]
fn the_commission_refusal_reads_back_each_message_and_nothing_looser() {
    let model = Some("claude/fable");
    let read = |detail: &str| {
        commission_refusal("budget_refused", &commission_refusal_message(detail, model))
    };
    assert_eq!(
        read(COMMISSION_CALL_UNSETTLED_DETAIL),
        Some(CommissionRefusal::CostUnknown {
            road: CostUnknownRoad::ModelServiceStopped
        })
    );
    assert_eq!(
        read(COMMISSION_CALL_NO_AMOUNT_DETAIL),
        Some(CommissionRefusal::CostUnknown {
            road: CostUnknownRoad::NoRecordedAmount
        })
    );
    assert_eq!(
        read(COMMISSION_BUDGET_UNREAD_DETAIL),
        Some(CommissionRefusal::CostNotRead)
    );
    assert_eq!(
        read(COMMISSION_BUDGET_UNPRICED_DETAIL),
        Some(CommissionRefusal::ModelNotPriced)
    );
    assert_eq!(
        commission_refusal(
            "budget_refused",
            &commission_refusal_message(COMMISSION_BUDGET_UNPRICED_DETAIL, None)
        ),
        Some(CommissionRefusal::ModelNotPriced)
    );
    assert_eq!(
        read("commission_budget_word_from_a_later_service"),
        Some(CommissionRefusal::General)
    );
    assert_eq!(read(COMMISSION_BUDGET_REFUSED_DETAIL), None);
    assert_eq!(
        commission_refusal(
            "budget_refused",
            "Your daily budget is used · the call was not sent · resets 00:00 UTC"
        ),
        None
    );
    assert_eq!(
        commission_refusal("pool_refused", COMMISSION_CHECK_GENERAL_LINE),
        None,
        "OBSERVED a case for another code; EXPECTED the family only under budget_refused"
    );
    assert_eq!(
        commission_refusal(
            "budget_refused",
            &format!("{COMMISSION_CHECK_GENERAL_LINE} later")
        ),
        None,
        "OBSERVED General for a first line that only begins like the general line"
    );
    assert_eq!(
        commission_refusal("budget_refused", COST_UNKNOWN_SENTENCE),
        None,
        "OBSERVED a cost-unknown case with no road line; EXPECTED none"
    );
}
