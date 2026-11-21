//! The derived-read envelope and the v1 products (`hv-contracts::graph::read`
//! and `products`, L23, HV-47; plugins' consumer review B1, S1 to S7, N1 to
//! N5): the bounds are registered settings with defaults and structural
//! ceilings; a tool call carries only parameters and a continuation, and the
//! host fills the rest; each product has one spelling; every non-serving
//! status has a typed reason; a refused result discloses no source; a page,
//! envelope included, fits its byte bound; a continuation is one sealed
//! opaque token; warnings are a set; and ExplainCost keeps cash, allocation,
//! pending liability and every amount basis apart, never reading an unknown
//! cost as zero.

mod graph_fixtures;

use graph_fixtures::*;
use hv_contracts::eval::Outcome;
use hv_contracts::graph::fact::{FactSource, Sequence, Subject};
use hv_contracts::graph::products::*;
use hv_contracts::graph::read::*;
use hv_contracts::graph::vocab::{Authority, FactKind, RecordFamily};
use hv_contracts::ident::{BoundError, BoundedVec, Generation, Id, OperationId, Revision};
use hv_contracts::model::WireEnum;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::inference::ReplayDispositionWord;
use hv_contracts::ports::store::{OwnerEpoch, StoreId, StoreIdentity};
use hv_contracts::ports::work::RunAttemptId;
use hv_contracts::run_receipt::{
    AttemptState, CostTotals, EstimateBasis, LineCost, ReceiptError, UnknownReason,
};
use hv_contracts::settings::Registry;
use hv_contracts::tools::result::{ArtifactRef, ArtifactState};
use serde_json::{Value, json};

fn explain_work() -> ExplainWorkParams {
    ExplainWorkParams {
        commission: id("cm-0001"),
        revision: None,
    }
}

fn basis() -> ReadBasis {
    ReadBasis {
        deployment: deployment(),
        read_token: read_token(),
        purge_generation: Generation(0),
        authorization_revision: Revision(5),
        projection_seal_ref: seal().digest,
        sealed_at_unix_ms: None,
    }
}

fn covered(authority: Authority) -> SourceCoverage {
    SourceCoverage {
        authority,
        store: Some(store()),
        store_id: None,
        through: Some(cursor("000042")),
        state: CoverageState::Covered,
        gap: None,
    }
}

fn not_covered(authority: Authority, gap: CoverageGap) -> SourceCoverage {
    SourceCoverage {
        authority,
        store: None,
        store_id: None,
        through: None,
        state: CoverageState::NotCovered,
        gap: Some(gap),
    }
}

fn pointer(kind: FactKind) -> EvidencePointer {
    let fact = fact(kind);
    EvidencePointer {
        subject: fact.subject,
        sequence: fact.sequence,
        fact_id: fact.fact_id,
    }
}

fn work_rows() -> Vec<ExplainWorkRow> {
    vec![
        ExplainWorkRow::Commission {
            pointer: pointer(FactKind::WorkCommissionAdmitted),
            revises: None,
        },
        ExplainWorkRow::Verdict {
            pointer: pointer(FactKind::WorkVerdictRecorded),
            outcome: Outcome::Pass,
            candidate: git('d'),
        },
    ]
}

fn complete_result() -> ExplainWorkResult {
    let rows = work_rows();
    DerivedReadResult {
        request_id: id("req-1"),
        product_revision: PRODUCT_REVISION,
        status: ReadStatus::Complete,
        reason: None,
        read_basis: Some(basis()),
        source_coverage: BoundedVec::new(vec![
            covered(Authority::Service),
            covered(Authority::Reactor),
        ])
        .unwrap(),
        missing_obligations: BoundedVec::empty(),
        redaction_summary: RedactionSummary::None,
        row_count: 2,
        result_digest: Some(result_digest(&rows)),
        rows_or_artifact: RowsOrArtifact::Inline {
            rows: BoundedVec::new(rows).unwrap(),
        },
        terminal_verification: TerminalVerification::Verified,
        continuation: None,
        warnings: BoundedVec::empty(),
    }
}

fn empty_result(status: ReadStatus, reason: ReadStatusReason) -> ExplainWorkResult {
    let coverage = if status == ReadStatus::Refused {
        Vec::new()
    } else {
        vec![not_covered(
            Authority::Service,
            CoverageGap::SourceUnavailable,
        )]
    };
    DerivedReadResult {
        request_id: id("req-2"),
        product_revision: PRODUCT_REVISION,
        status,
        reason: Some(reason),
        read_basis: None,
        source_coverage: BoundedVec::new(coverage).unwrap(),
        missing_obligations: BoundedVec::empty(),
        redaction_summary: RedactionSummary::None,
        rows_or_artifact: RowsOrArtifact::Inline {
            rows: BoundedVec::empty(),
        },
        row_count: 0,
        result_digest: None,
        terminal_verification: TerminalVerification::Failed,
        continuation: None,
        warnings: BoundedVec::empty(),
    }
}

fn artifact(media_type: &str, bytes: u64) -> ArtifactRef {
    ArtifactRef {
        id: "art-1".to_owned(),
        bytes,
        digest: digest('a').into_string(),
        state: ArtifactState::Committed,
        media_type: media_type.to_owned(),
    }
}

// ------------------------------------------------------------ bounds and settings

// A default page always has room for rows beside the worst envelope.
const _: () = assert!(READ_ENVELOPE_WORST_CASE_BYTES < READ_PAGE_MAX_BYTES_DEFAULT);

/// The graphlake settings registry, as committed.
const GRAPHLAKE_SETTINGS: &str =
    include_str!("../../../docs/contracts/graphlake/settings-registry.json");

/// Sets one bound to zero, or to one past its ceiling.
type SetBound = fn(&mut ReadBounds, bool);

#[test]
fn the_default_bounds_are_the_registered_defaults() {
    let bounds = ReadBounds::default();
    assert_eq!(bounds, ReadBounds::DEFAULT);
    assert_eq!(bounds.deadline_ms, READ_DEADLINE_MS_DEFAULT);
    assert_eq!(bounds.rows, READ_ROWS_DEFAULT);
    assert_eq!(bounds.bytes, READ_PAGE_MAX_BYTES_DEFAULT);
    assert_eq!(bounds.traversed_edges, READ_TRAVERSED_EDGES_DEFAULT);
    assert_eq!(bounds.memory_class, MemoryClass::Small);
    assert_eq!(bounds.check(), Ok(()));
    assert_eq!(
        (
            READ_DEADLINE_MS_DEFAULT,
            READ_ROWS_DEFAULT,
            READ_PAGE_MAX_BYTES_DEFAULT,
            READ_TRAVERSED_EDGES_DEFAULT
        ),
        (5_000, 1_000, 1_048_576, 10_000)
    );
    assert_eq!(READ_DEADLINE_MS_CEILING, 5_000);
    assert_eq!(READ_ROWS_CEILING, 1_000);
    assert_eq!(READ_PAGE_MAX_BYTES_CEILING, 1_048_576);
    assert_eq!(READ_TRAVERSED_EDGES_CEILING, 10_000);
}

#[test]
fn the_settings_registry_registers_every_bound() {
    let text = GRAPHLAKE_SETTINGS;
    let registry = Registry::from_json(text).expect("the registry loads");
    for (key, default, ceiling, unit) in [
        (
            READ_DEADLINE_MS_KEY,
            u64::from(READ_DEADLINE_MS_DEFAULT),
            u64::from(READ_DEADLINE_MS_CEILING),
            "milliseconds",
        ),
        (
            READ_ROWS_KEY,
            u64::from(READ_ROWS_DEFAULT),
            READ_ROWS_CEILING as u64,
            "items",
        ),
        (
            READ_PAGE_MAX_BYTES_KEY,
            READ_PAGE_MAX_BYTES_DEFAULT,
            READ_PAGE_MAX_BYTES_CEILING,
            "bytes",
        ),
        (
            READ_TRAVERSED_EDGES_KEY,
            u64::from(READ_TRAVERSED_EDGES_DEFAULT),
            u64::from(READ_TRAVERSED_EDGES_CEILING),
            "items",
        ),
    ] {
        let descriptor = registry
            .get(key)
            .unwrap_or_else(|| panic!("{key} is registered"));
        assert_eq!(descriptor.owner, READ_SETTINGS_OWNER, "{key}");
        assert_eq!(descriptor.default, json!(default), "{key}");
        let value = serde_json::to_value(descriptor).expect("a descriptor serializes");
        assert_eq!(value["type"]["max"], json!(ceiling), "{key}");
        assert_eq!(value["type"]["min"], json!(1), "{key}");
        assert_eq!(value["unit"], json!(unit), "{key}");
    }
    let raw: Value = serde_json::from_str(text).unwrap();
    assert_eq!(raw["settings"].as_array().unwrap().len(), 4);
}

#[test]
fn every_bound_refuses_zero_and_overflow() {
    let cases: [(&str, SetBound); 4] = [
        ("bounds.deadline_ms", |b, over| {
            b.deadline_ms = if over {
                READ_DEADLINE_MS_CEILING + 1
            } else {
                0
            }
        }),
        ("bounds.rows", |b, over| {
            b.rows = if over { 1_001 } else { 0 }
        }),
        ("bounds.bytes", |b, over| {
            b.bytes = if over {
                READ_PAGE_MAX_BYTES_CEILING + 1
            } else {
                0
            }
        }),
        ("bounds.traversed_edges", |b, over| {
            b.traversed_edges = if over {
                READ_TRAVERSED_EDGES_CEILING + 1
            } else {
                0
            }
        }),
    ];
    for (field, set) in cases {
        for over in [false, true] {
            let mut bounds = ReadBounds::DEFAULT;
            set(&mut bounds, over);
            match bounds.check() {
                Err(ReadError::Bound {
                    field: refused,
                    error: BoundError::OutOfRange { min: 1, .. },
                }) => assert_eq!(refused, field),
                other => panic!("{field} over={over}: {other:?}"),
            }
        }
    }
}

#[test]
fn the_host_takes_the_narrower_bounds() {
    let request = ReadBounds {
        deadline_ms: 4_000,
        rows: 200,
        bytes: READ_PAGE_MAX_BYTES_CEILING,
        traversed_edges: 50,
        memory_class: MemoryClass::Standard,
    };
    let policy = ReadBounds {
        deadline_ms: 5_000,
        rows: 100,
        bytes: 65_536,
        traversed_edges: 500,
        memory_class: MemoryClass::Small,
    };
    assert_eq!(
        request.narrowest(policy),
        ReadBounds {
            deadline_ms: 4_000,
            rows: 100,
            bytes: 65_536,
            traversed_edges: 50,
            memory_class: MemoryClass::Small,
        }
    );
}

// ------------------------------------------------------------ calls and requests

#[test]
fn a_tool_call_carries_parameters_and_a_continuation_only() {
    let policy = ReadBounds {
        rows: 100,
        ..ReadBounds::DEFAULT
    };
    let call = ProductCall {
        parameters: explain_work(),
        continuation: Some(Continuation::new("sealed.page-2").unwrap()),
    };
    let request = DerivedReadRequest::from_call(ProductId::ExplainWork, call, policy).unwrap();
    assert_eq!(request.product(), ProductId::ExplainWork);
    assert_eq!(request.product_revision, PRODUCT_REVISION);
    assert_eq!(request.freshness_policy, FreshnessPolicy::LatestSeal);
    assert_eq!(request.required_source_cut, None);
    assert_eq!(request.bounds, policy, "the policy's bounds");
    assert_eq!(
        request.continuation.as_ref().unwrap().as_str(),
        "sealed.page-2"
    );
    assert_eq!(request.check(), Ok(()));

    // Parameters of another product, and refused policy bounds.
    let call = ProductCall {
        parameters: explain_work(),
        continuation: None,
    };
    assert_eq!(
        DerivedReadRequest::from_call(ProductId::ExplainCost, call.clone(), policy),
        Err(ReadError::ProductMismatch)
    );
    let zero = ReadBounds {
        rows: 0,
        ..ReadBounds::DEFAULT
    };
    assert!(matches!(
        DerivedReadRequest::from_call(ProductId::ExplainWork, call, zero),
        Err(ReadError::Bound { .. })
    ));

    // The call's wire form has no bounds and no source cut.
    let value = serde_json::to_value(ProductCall {
        parameters: explain_work(),
        continuation: None,
    })
    .unwrap();
    assert_eq!(
        value,
        json!({"parameters": {"commission": "cm-0001", "revision": null}, "continuation": null})
    );
    for field in ["bounds", "required_source_cut", "freshness_policy"] {
        let mut extra = value.clone();
        extra[field] = json!(null);
        assert!(
            serde_json::from_value::<ProductCall<ExplainWorkParams>>(extra).is_err(),
            "{field}"
        );
    }
}

#[test]
fn a_request_agrees_with_itself_or_is_refused() {
    let request = DerivedReadRequest::from_call(
        ProductId::ExplainWork,
        ProductCall {
            parameters: explain_work(),
            continuation: None,
        },
        ReadBounds::DEFAULT,
    )
    .unwrap();
    let mut wrong = request.clone();
    wrong.product_revision = 2;
    assert_eq!(wrong.check(), Err(ReadError::ProductRevision { found: 2 }));

    let mut wrong = request.clone();
    wrong.freshness_policy = FreshnessPolicy::RequireCut;
    assert_eq!(wrong.check(), Err(ReadError::Freshness));
    wrong.required_source_cut = Some(BoundedVec::empty());
    assert_eq!(wrong.check(), Err(ReadError::Freshness), "an empty cut");
    wrong.required_source_cut = Some(
        BoundedVec::new(vec![FactSource {
            store: store(),
            cursor: cursor("000042"),
        }])
        .unwrap(),
    );
    assert_eq!(wrong.check(), Ok(()));
    wrong.freshness_policy = FreshnessPolicy::LatestSeal;
    assert_eq!(wrong.check(), Err(ReadError::Freshness), "a cut it ignores");

    let mut wrong = request;
    wrong.bounds.rows = 0;
    assert!(matches!(wrong.check(), Err(ReadError::Bound { .. })));
}

/// The registry's ActionId grammar, as `build/check-docs.mjs` spells it:
/// `/^(action|command|workflow)(\.[a-z0-9]+(-[a-z0-9]+)*)+$/`.
/// This checks the same grammar by hand, so the crate needs no regex.
fn is_registry_action_id(id: &str) -> bool {
    let Some((head, rest)) = id.split_once('.') else {
        return false;
    };
    matches!(head, "action" | "command" | "workflow") && rest.split('.').all(is_segment)
}

/// One `[a-z0-9]+(-[a-z0-9]+)*` segment of an ActionId.
fn is_segment(segment: &str) -> bool {
    segment.split('-').all(is_word)
}

/// One `[a-z0-9]+` word of a segment.
fn is_word(word: &str) -> bool {
    let lower_or_digit = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    !word.is_empty() && word.bytes().all(lower_or_digit)
}

#[test]
fn each_product_action_id_is_its_product_id_after_command() {
    // The grammar check refuses what check-docs.mjs refuses.
    for good in ["action.setup", "command.agent-team.show", "workflow.code"] {
        assert!(is_registry_action_id(good), "{good}");
    }
    for bad in [
        "command.bad_id",
        "command..exec",
        "command.Exec",
        "command.-exec",
        "command.exec-",
        "command",
        "pane.help",
    ] {
        assert!(!is_registry_action_id(bad), "{bad}");
    }
    assert_eq!(ACTION_ID_PREFIX, "command.");
    assert_eq!(
        ProductId::ALL
            .iter()
            .map(|product| product.action_id())
            .collect::<Vec<_>>(),
        [
            "command.graph.work.explain",
            "command.graph.cost.explain",
            "command.graph.context.discover"
        ]
    );
    for product in ProductId::ALL {
        let action_id = product.action_id();
        assert_eq!(
            action_id.strip_prefix(ACTION_ID_PREFIX),
            Some(product.wire()),
            "{action_id}"
        );
        assert!(is_registry_action_id(action_id), "{action_id}");
    }
}

#[test]
fn each_product_has_one_spelling() {
    assert_eq!(
        ProductId::ALL
            .iter()
            .map(|product| product.wire())
            .collect::<Vec<_>>(),
        [
            "graph.work.explain",
            "graph.cost.explain",
            "graph.context.discover"
        ]
    );
    let run_attempt = RunAttemptId::parse("run-1#2").unwrap();
    let request = DerivedReadRequest::from_call(
        ProductId::ExplainCost,
        ProductCall {
            parameters: ExplainCostParams {
                scope: CostScope::RunAttempt {
                    run_attempt: run_attempt.clone(),
                },
            },
            continuation: None,
        },
        ReadBounds::DEFAULT,
    )
    .unwrap();
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(
        value,
        json!({
            "parameters": {
                "product": "graph.cost.explain",
                "scope": {"by": "run_attempt", "run_attempt": "run-1#2"}
            },
            "product_revision": 1,
            "required_source_cut": null,
            "freshness_policy": "latest_seal",
            "bounds": {
                "deadline_ms": 5000,
                "rows": 1000,
                "bytes": 1048576,
                "traversed_edges": 10000,
                "memory_class": "small"
            },
            "continuation": null
        })
    );
    assert!(value.get("product").is_none(), "no second spelling");
    assert_eq!(
        serde_json::from_value::<DerivedReadRequest>(value.clone()).unwrap(),
        request
    );
    // An unknown product, the short spelling, the spelling before registry
    // 0.16, an untyped blob and a plain run id are refused.
    for parameters in [
        json!({"product": "graph.query"}),
        json!({"product": "explain_cost", "scope": {"by": "operation", "operation_id": OPERATION}}),
        json!({"product": "graph.explain_cost", "scope": {"by": "operation", "operation_id": OPERATION}}),
        json!({"sql": "select 1"}),
        json!({"product": "graph.cost.explain", "scope": {"by": "run_attempt", "run_attempt": "run-1"}}),
    ] {
        let mut wrong = value.clone();
        wrong["parameters"] = parameters.clone();
        assert!(
            serde_json::from_value::<DerivedReadRequest>(wrong).is_err(),
            "{parameters}"
        );
    }
    let mut extra = value;
    extra["principal"] = json!("u-1");
    assert!(serde_json::from_value::<DerivedReadRequest>(extra).is_err());
    let operation = ProductParameters::from(ExplainCostParams {
        scope: CostScope::Operation {
            operation_id: OperationId::new(OPERATION).unwrap(),
        },
    });
    assert_eq!(operation.product(), ProductId::ExplainCost);
}

#[test]
fn a_context_anchor_is_a_tagged_enum() {
    let session = NativeSessionId::parse(SESSION).unwrap();
    let cases = [
        (
            ContextAnchor::Commission {
                commission: id("cm-0001"),
            },
            json!({"by": "commission", "commission": "cm-0001"}),
        ),
        (
            ContextAnchor::Session {
                session: session.clone(),
            },
            json!({"by": "session", "session": SESSION}),
        ),
        (
            ContextAnchor::CommissionAndSession {
                commission: id("cm-0001"),
                session: session.clone(),
            },
            json!({"by": "commission_and_session", "commission": "cm-0001", "session": SESSION}),
        ),
        (
            ContextAnchor::SessionAndTurn {
                session,
                turn: id("turn-3"),
            },
            json!({"by": "session_and_turn", "session": SESSION, "turn": "turn-3"}),
        ),
    ];
    for (anchor, wire) in cases {
        let parameters = ProductParameters::from(ContextRefsParams {
            anchor: anchor.clone(),
        });
        let value = serde_json::to_value(&parameters).unwrap();
        assert_eq!(
            value,
            json!({"product": "graph.context.discover", "anchor": wire})
        );
        assert_eq!(
            serde_json::from_value::<ProductParameters>(value).unwrap(),
            parameters
        );
    }
    // A turn never travels without its session, and there is no empty
    // anchor.
    for anchor in [
        json!({"by": "session_and_turn", "turn": "turn-3"}),
        json!({"by": "turn", "turn": "turn-3"}),
        json!({}),
        json!({"by": "commission", "commission": "cm-0001", "session": SESSION}),
        json!({"by": "commission_and_session", "commission": "cm-0001"}),
        json!({"by": "commission_and_session", "session": SESSION}),
    ] {
        let value = json!({"product": "graph.context.discover", "anchor": anchor});
        assert!(
            serde_json::from_value::<ProductParameters>(value).is_err(),
            "{anchor}"
        );
    }
}

// ------------------------------------------------------------ results

#[test]
fn a_complete_result_is_complete() {
    let result = complete_result();
    assert_eq!(result.check(), Ok(()));
    let json = serde_json::to_string(&result).unwrap();
    assert_eq!(
        serde_json::from_str::<ExplainWorkResult>(&json).unwrap(),
        result
    );

    // Not covered is a typed entry, and it makes the result partial.
    let mut result = complete_result();
    result.source_coverage = BoundedVec::new(vec![
        covered(Authority::Service),
        not_covered(Authority::Reactor, CoverageGap::NotProjected),
    ])
    .unwrap();
    assert!(
        result.check().is_err(),
        "complete with a source not covered"
    );
    result.status = ReadStatus::Partial;
    assert_eq!(result.check(), Ok(()));

    let mut result = complete_result();
    result.missing_obligations = BoundedVec::new(vec![MissingObligation {
        family: RecordFamily::WorkDisposition,
        subject: None,
        reason: ObligationReason::NotYetProduced,
    }])
    .unwrap();
    assert!(
        result.check().is_err(),
        "complete with a missing obligation"
    );

    let mut result = complete_result();
    result.terminal_verification = TerminalVerification::Provisional;
    assert!(result.check().is_err(), "complete and provisional");

    let mut result = complete_result();
    result.read_basis = None;
    assert!(result.check().is_err(), "complete without a basis");
}

#[test]
fn every_non_serving_status_has_a_typed_reason() {
    let refusals = [
        (ReadStatusReason::Unauthorized, "graph_read_not_granted"),
        (ReadStatusReason::Malformed, "graph_request_malformed"),
        (ReadStatusReason::StaleContinuation, "stale_continuation"),
        (ReadStatusReason::ProductRevision, "product_revision"),
        (ReadStatusReason::Bounds, "bounds"),
    ];
    let unavailable = [
        (ReadStatusReason::NoQualifyingSeal, "no_qualifying_seal"),
        (ReadStatusReason::EngineUnavailable, "engine_unavailable"),
        (
            ReadStatusReason::GrantUnavailable,
            "graph_grant_unavailable",
        ),
        (ReadStatusReason::EngineRefused, "engine_refused"),
        (ReadStatusReason::DeadlineReached, "deadline_reached"),
        (ReadStatusReason::BytesReached, "bytes_reached"),
    ];
    assert_eq!(
        ReadStatusReason::ALL.len(),
        refusals.len() + unavailable.len()
    );
    for (reason, wire) in refusals {
        assert_eq!(reason.wire(), wire);
        assert_eq!(reason.status(), ReadStatus::Refused);
        assert_eq!(empty_result(ReadStatus::Refused, reason).check(), Ok(()));
        assert!(
            empty_result(ReadStatus::Unavailable, reason)
                .check()
                .is_err(),
            "{wire} does not label an unavailable result"
        );
    }
    for (reason, wire) in unavailable {
        assert_eq!(reason.wire(), wire);
        assert_eq!(reason.status(), ReadStatus::Unavailable);
        assert_eq!(
            empty_result(ReadStatus::Unavailable, reason).check(),
            Ok(())
        );
        assert!(empty_result(ReadStatus::Refused, reason).check().is_err());
    }
    // A reason is serializable and null exactly when rows are served.
    let refused = empty_result(ReadStatus::Refused, ReadStatusReason::StaleContinuation);
    let value = serde_json::to_value(&refused).unwrap();
    assert_eq!(value["reason"], "stale_continuation");
    assert_eq!(
        serde_json::from_value::<ExplainWorkResult>(value).unwrap(),
        refused
    );
    let mut complete = complete_result();
    complete.reason = Some(ReadStatusReason::Bounds);
    assert!(complete.check().is_err(), "a complete result with a reason");
    let mut unexplained = empty_result(ReadStatus::Unavailable, ReadStatusReason::BytesReached);
    unexplained.reason = None;
    assert!(
        unexplained.check().is_err(),
        "an unavailable result without a reason"
    );
}

#[test]
fn a_refused_result_discloses_no_source() {
    let refused = empty_result(ReadStatus::Refused, ReadStatusReason::Unauthorized);
    assert!(refused.source_coverage.is_empty());
    assert_eq!(refused.check(), Ok(()));
    let mut disclosing = refused;
    disclosing.source_coverage = BoundedVec::new(vec![not_covered(
        Authority::Service,
        CoverageGap::NotProjected,
    )])
    .unwrap();
    assert!(
        disclosing.check().is_err(),
        "a refused result lists a source"
    );

    // Every other status states its coverage, as a typed entry.
    let mut unavailable = empty_result(ReadStatus::Unavailable, ReadStatusReason::NoQualifyingSeal);
    assert_eq!(unavailable.check(), Ok(()));
    assert_eq!(
        serde_json::to_value(&unavailable).unwrap()["source_coverage"],
        json!([{
            "authority": "service",
            "store": null,
            "store_id": null,
            "through": null,
            "state": "not_covered",
            "gap": "source_unavailable"
        }])
    );
    unavailable.source_coverage = BoundedVec::empty();
    assert_eq!(unavailable.check(), Err(ReadError::NoCoverage));
    let mut complete = complete_result();
    complete.source_coverage = BoundedVec::empty();
    assert_eq!(complete.check(), Err(ReadError::NoCoverage));

    // A coverage entry that contradicts its state is refused.
    let mut wrong = empty_result(ReadStatus::Unavailable, ReadStatusReason::EngineUnavailable);
    let mut entry = not_covered(Authority::Service, CoverageGap::NotProjected);
    entry.gap = None;
    wrong.source_coverage = BoundedVec::new(vec![entry]).unwrap();
    assert!(wrong.check().is_err(), "not covered without a gap");
    let mut entry = covered(Authority::Service);
    entry.gap = Some(CoverageGap::Quarantined);
    wrong.source_coverage = BoundedVec::new(vec![entry]).unwrap();
    assert!(wrong.check().is_err(), "covered with a gap");

    // Unavailable and refused carry nothing.
    let mut wrong = empty_result(ReadStatus::Unavailable, ReadStatusReason::EngineUnavailable);
    wrong.result_digest = Some(result_digest::<ExplainWorkRow>(&[]));
    assert!(wrong.check().is_err());
    let mut wrong = empty_result(ReadStatus::Refused, ReadStatusReason::Malformed);
    wrong.rows_or_artifact = RowsOrArtifact::Artifact {
        artifact: artifact(RESULT_MEDIA_TYPE_JSON, 10),
    };
    assert!(wrong.check().is_err());
}

#[test]
fn a_result_artifact_is_the_tools_artifact_ref_in_json_or_jsonl() {
    for media_type in [RESULT_MEDIA_TYPE_JSON, RESULT_MEDIA_TYPE_JSONL] {
        let mut result = complete_result();
        result.rows_or_artifact = RowsOrArtifact::Artifact {
            artifact: artifact(media_type, 4_096),
        };
        assert_eq!(result.check(), Ok(()), "{media_type}");
        let value = serde_json::to_value(&result).unwrap();
        assert_eq!(value["rows_or_artifact"]["form"], "artifact");
        assert_eq!(
            value["rows_or_artifact"]["artifact"]["media_type"],
            media_type
        );
    }
    assert_eq!(RESULT_MEDIA_TYPE_JSON, "application/json");
    assert_eq!(RESULT_MEDIA_TYPE_JSONL, "application/jsonl");
    for (artifact, why) in [
        (artifact("text/plain", 10), "another media type"),
        (
            artifact(RESULT_MEDIA_TYPE_JSON, READ_PAGE_MAX_BYTES_CEILING + 1),
            "over a page",
        ),
        (
            ArtifactRef {
                digest: "md5:abc".to_owned(),
                ..artifact(RESULT_MEDIA_TYPE_JSON, 10)
            },
            "a digest that is not a payload digest",
        ),
        (
            ArtifactRef {
                id: "an id".to_owned(),
                ..artifact(RESULT_MEDIA_TYPE_JSON, 10)
            },
            "an unbounded id",
        ),
    ] {
        let mut result = complete_result();
        result.rows_or_artifact = RowsOrArtifact::Artifact { artifact };
        assert!(result.check().is_err(), "{why}");
    }
}

#[test]
fn rows_count_and_digest_are_checked() {
    let mut result = complete_result();
    result.row_count = 3;
    assert!(result.check().is_err());

    let mut result = complete_result();
    result.result_digest = Some(digest('0'));
    assert!(result.check().is_err());

    // Rows stop at their bound on decode.
    let mut value = serde_json::to_value(complete_result()).unwrap();
    let row = value["rows_or_artifact"]["rows"][0].clone();
    value["rows_or_artifact"]["rows"] = Value::Array(vec![row; READ_ROWS_CEILING + 1]);
    assert!(serde_json::from_value::<ExplainWorkResult>(value).is_err());
}

#[test]
fn warnings_are_a_set() {
    let mut result = complete_result();
    result.warnings =
        BoundedVec::new(vec![ReadWarning::BoundsNarrowed, ReadWarning::TopKBounded]).unwrap();
    assert_eq!(result.check(), Ok(()));
    result.warnings = BoundedVec::new(vec![
        ReadWarning::BoundsNarrowed,
        ReadWarning::BoundsNarrowed,
    ])
    .unwrap();
    assert!(result.check().is_err(), "a warning listed twice");
}

#[test]
fn a_continuation_is_one_sealed_token_bound_by_the_host() {
    let params = ProductParameters::from(explain_work());
    let binding = continuation_binding(&read_token(), PRODUCT_REVISION, &params, Revision(5));
    assert_eq!(
        binding,
        continuation_binding(&read_token(), PRODUCT_REVISION, &params, Revision(5))
    );
    let other_params = ProductParameters::from(ExplainWorkParams {
        commission: id("cm-0002"),
        revision: None,
    });
    for changed in [
        continuation_binding(
            &hv_contracts::graph::seal::ReadToken::new("glt1.other").unwrap(),
            PRODUCT_REVISION,
            &params,
            Revision(5),
        ),
        continuation_binding(&read_token(), PRODUCT_REVISION + 1, &params, Revision(5)),
        continuation_binding(&read_token(), PRODUCT_REVISION, &other_params, Revision(5)),
        continuation_binding(&read_token(), PRODUCT_REVISION, &params, Revision(6)),
    ] {
        assert_ne!(changed, binding);
    }

    // On the wire the continuation is one opaque string: no key, no
    // binding.
    let mut result = complete_result();
    result.continuation = Some(Continuation::new("sealed.v1.abc").unwrap());
    assert!(result.check().is_err(), "a continuation without more_pages");
    result.warnings = BoundedVec::new(vec![ReadWarning::MorePages]).unwrap();
    assert_eq!(result.check(), Ok(()));
    let value = serde_json::to_value(&result).unwrap();
    assert_eq!(value["continuation"], "sealed.v1.abc");
    let mut structured = value;
    structured["continuation"] = json!({"key": "k", "binding": binding.as_str()});
    assert!(serde_json::from_value::<ExplainWorkResult>(structured).is_err());
    assert!(Continuation::new(&"k".repeat(513)).is_err(), "bounded");
    assert!(Continuation::new("a b").is_err(), "opaque token alphabet");
}

#[test]
fn the_byte_bound_covers_the_whole_result() {
    // The whole serialized result, envelope included, is bounded.
    let result = complete_result();
    let len = result.check_encoded(&ReadBounds::DEFAULT).unwrap();
    assert_eq!(len, serde_json::to_vec(&result).unwrap().len() as u64);
    let tight = ReadBounds {
        bytes: len - 1,
        ..ReadBounds::DEFAULT
    };
    assert!(matches!(
        result.check_encoded(&tight),
        Err(ReadError::Bound {
            field: "bounds.bytes",
            ..
        })
    ));

    // The worst-case envelope: every list at its bound, every string at its
    // byte bound, every number at its widest, and no row.
    let widest_store = StoreIdentity {
        creation: hv_contracts::ports::store::StoreCreation::new(
            "0123456789abcdef0123456789abcdef",
        )
        .unwrap(),
        store_id: StoreId::new(&"s".repeat(128)).unwrap(),
        incarnation: hv_contracts::ports::store::Generation(u64::MAX),
        owner_epoch: OwnerEpoch(u64::MAX),
    };
    let coverage = SourceCoverage {
        authority: Authority::Throttle,
        store: Some(widest_store),
        store_id: None,
        through: Some(cursor(&"c".repeat(1024))),
        state: CoverageState::NotCovered,
        gap: Some(CoverageGap::BelowRequiredCut),
    };
    let obligation = MissingObligation {
        family: RecordFamily::RocketContextInjection,
        subject: Some(Subject {
            authority: Authority::Throttle,
            family: RecordFamily::RocketContextInjection,
            id: Id::new(&"i".repeat(128)).unwrap(),
        }),
        reason: ObligationReason::UnresolvedTarget,
    };
    let rows: Vec<ExplainWorkRow> = Vec::new();
    let worst: ExplainWorkResult = DerivedReadResult {
        request_id: Id::new(&"r".repeat(128)).unwrap(),
        product_revision: u32::MAX,
        status: ReadStatus::Partial,
        reason: None,
        read_basis: Some(ReadBasis {
            deployment: hv_contracts::graph::seal::EngineDeployment {
                service_id: Id::new(&"v".repeat(128)).unwrap(),
                engine_digest: digest('0'),
            },
            read_token: hv_contracts::graph::seal::ReadToken::new(&"t".repeat(1024)).unwrap(),
            purge_generation: Generation(u64::MAX),
            authorization_revision: Revision(u64::MAX),
            projection_seal_ref: digest('0'),
            sealed_at_unix_ms: None,
        }),
        source_coverage: BoundedVec::new(vec![coverage; READ_COVERAGE_MAX]).unwrap(),
        missing_obligations: BoundedVec::new(vec![obligation; READ_OBLIGATIONS_MAX]).unwrap(),
        redaction_summary: RedactionSummary::Applied,
        result_digest: Some(result_digest(&rows)),
        rows_or_artifact: RowsOrArtifact::Inline {
            rows: BoundedVec::new(rows).unwrap(),
        },
        row_count: 0,
        terminal_verification: TerminalVerification::Provisional,
        continuation: Some(Continuation::new(&"k".repeat(512)).unwrap()),
        warnings: BoundedVec::new(ReadWarning::ALL.to_vec()).unwrap(),
    };
    let envelope = worst.check_encoded(&ReadBounds::DEFAULT).unwrap();
    assert!(
        envelope <= READ_ENVELOPE_WORST_CASE_BYTES,
        "the worst envelope is {envelope} bytes"
    );
    assert_eq!(READ_COVERAGE_MAX, 256);
}

// ------------------------------------------------------------ ExplainCost

#[test]
fn explain_cost_uses_the_run_receipt_money_types() {
    let settled = |micros: u64| LineCost::Settled {
        micros: MicroDollars(micros),
    };
    let estimated = |micros: u64, basis: EstimateBasis| LineCost::Estimated {
        micros: MicroDollars(micros),
        basis,
    };
    let pending = LineCost::Unknown {
        reason: UnknownReason::PendingSettlement,
    };
    let unknown = LineCost::Unknown {
        reason: UnknownReason::NotPriced,
    };
    // The money sums of bare costs, lines that carry no token counts.
    let money = |costs: &[LineCost]| CostTotals::of_costs(costs.iter().map(|cost| (cost, None)));
    // No line known: every sum is null, not zero, and the total is
    // incomplete.
    let total = money(&[unknown, pending]).unwrap();
    assert_eq!(total.settled_micros, None);
    assert_eq!(total.estimated_micros, None);
    assert_eq!(total.unknown_lines, 2);
    assert!(!total.complete);

    // Conservative and held amounts are estimates: never added to the
    // settled sum.
    let mixed = money(&[
        settled(100),
        estimated(40, EstimateBasis::Conservative),
        estimated(5_000, EstimateBasis::Held),
        settled(1),
    ])
    .unwrap();
    assert_eq!(mixed.settled_micros, Some(MicroDollars(101)));
    assert_eq!(mixed.settled_lines, 2);
    assert_eq!(mixed.estimated_micros, Some(MicroDollars(5_040)));
    assert_eq!(mixed.estimated_lines, 2);
    assert!(mixed.complete);

    // A measured zero is a known zero; an overflow is refused.
    let zero = money(&[settled(0)]).unwrap();
    assert_eq!(zero.settled_micros, Some(MicroDollars(0)));
    assert!(matches!(
        money(&[settled(u64::MAX), settled(1)]),
        Err(ReceiptError::Overflow)
    ));

    let run_attempt = RunAttemptId::parse("run-1#1").unwrap();
    let line = |cash, allocation, pending_liability| CostLineRow {
        pointer: pointer(FactKind::InferenceUsageRecorded),
        operation_id: Some(OperationId::new(OPERATION).unwrap()),
        request: Some(id("req-9")),
        run_attempt: Some(run_attempt.clone()),
        cash,
        allocation,
        pending_liability,
    };
    let lines = [
        line(settled(1_200), unknown, estimated(0, EstimateBasis::Held)),
        line(
            pending,
            estimated(300, EstimateBasis::Conservative),
            estimated(5_000, EstimateBasis::Held),
        ),
    ];
    let totals =
        ExplainCostTotals::of(&lines, CostSources::Covered, ReceiverCoverage::Covered, &[])
            .unwrap();
    assert_eq!(totals.cash.settled_micros, Some(MicroDollars(1_200)));
    assert_eq!(totals.cash.unknown_lines, 1);
    assert_eq!(totals.allocation.estimated_micros, Some(MicroDollars(300)));
    assert_eq!(totals.allocation.unknown_lines, 1);
    assert_eq!(
        totals.pending_liability.estimated_micros,
        Some(MicroDollars(5_000))
    );
    assert_eq!(totals.pending_liability.settled_micros, None);
    // ExplainCost's lines carry no token counts: the token total is
    // unknown, never zero.
    assert_eq!(totals.cash.tokens, None);
    assert_eq!(totals.pending_liability.tokens, None);

    let rows = vec![
        ExplainCostRow::Line(lines[0].clone()),
        ExplainCostRow::Totals(totals),
    ];
    let value = serde_json::to_value(&rows).unwrap();
    assert_eq!(value[0]["row"], "line");
    assert_eq!(value[0]["run_attempt"], "run-1#1");
    assert_eq!(
        value[0]["cash"],
        json!({"state": "settled", "micros": 1200})
    );
    assert_eq!(
        value[0]["allocation"],
        json!({"state": "unknown", "reason": "not_priced"})
    );
    assert_eq!(value[1]["row"], "totals");
    assert_eq!(value[1]["cash"]["settled_micros"], 1200);
    assert_eq!(value[1]["cash"]["complete"], false);
    assert_eq!(value[1]["acceptance"]["population"], 0);
    assert_eq!(value[1]["acceptance"]["accepted"], 0);
    assert_eq!(
        serde_json::from_value::<Vec<ExplainCostRow>>(value.clone()).unwrap(),
        rows
    );
    let mut plain_id = value;
    plain_id[0]["run_attempt"] = json!("ra-0001");
    assert!(serde_json::from_value::<Vec<ExplainCostRow>>(plain_id).is_err());
}

/// A totals column is complete only when its source is covered at the
/// read's seal. The same lines under a source that is not covered give the
/// same sums, counts and cohort, and no column says complete; and zero
/// lines under such a source read "not looked", never "no model call".
#[test]
fn cost_totals_under_a_source_that_is_not_covered_are_never_complete() {
    let settled = |micros: u64| LineCost::Settled {
        micros: MicroDollars(micros),
    };
    let run_attempt = RunAttemptId::parse("run-1#1").unwrap();
    let line = |micros: u64| CostLineRow {
        pointer: pointer(FactKind::InferenceUsageRecorded),
        operation_id: Some(OperationId::new(OPERATION).unwrap()),
        request: Some(id("req-9")),
        run_attempt: Some(run_attempt.clone()),
        cash: settled(micros),
        allocation: settled(micros),
        pending_liability: settled(0),
    };
    let lines = [line(1_200), line(300)];
    let covered =
        ExplainCostTotals::of(&lines, CostSources::Covered, ReceiverCoverage::Covered, &[])
            .unwrap();
    let not_covered = ExplainCostTotals::of(
        &lines,
        CostSources::NotCovered,
        ReceiverCoverage::Covered,
        &[],
    )
    .unwrap();
    for (name, with, without) in [
        ("cash", &covered.cash, &not_covered.cash),
        ("allocation", &covered.allocation, &not_covered.allocation),
        (
            "pending liability",
            &covered.pending_liability,
            &not_covered.pending_liability,
        ),
    ] {
        assert!(
            with.complete,
            "{name}: every line is known and the source is covered"
        );
        assert!(
            !without.complete,
            "{name} says complete while its source is not covered"
        );
        assert_eq!(
            CostTotals {
                complete: true,
                ..*without
            },
            *with,
            "{name}: only the word complete differs"
        );
    }
    assert_eq!(
        covered.acceptance, not_covered.acceptance,
        "the cohort does not move"
    );

    let empty = ExplainCostTotals::of(&[], CostSources::NotCovered, ReceiverCoverage::Covered, &[])
        .unwrap();
    for column in [&empty.cash, &empty.allocation, &empty.pending_liability] {
        assert!(
            !column.complete,
            "zero lines under a source that is not covered are not looked, not none: {column:?}"
        );
        assert_eq!(column.unknown_lines, 0, "no line was invented");
    }
}

#[test]
fn every_status_reason_maps_to_its_section_8_refusal_class() {
    let expected = [
        ("graph_read_not_granted", "refused", "authority_forbidden"),
        ("graph_request_malformed", "refused", "profile_unqualified"),
        ("stale_continuation", "refused", "revision_conflict"),
        ("product_revision", "refused", "profile_unqualified"),
        ("bounds", "refused", "profile_unqualified"),
        ("no_qualifying_seal", "unavailable", "authority_unavailable"),
        ("engine_unavailable", "unavailable", "authority_unavailable"),
        (
            "graph_grant_unavailable",
            "unavailable",
            "authority_unavailable",
        ),
        ("engine_refused", "unavailable", "profile_unqualified"),
        ("deadline_reached", "unavailable", "capacity_wait"),
        ("bytes_reached", "unavailable", "profile_unqualified"),
    ];
    let actual: Vec<(&str, &str, &str)> = ReadStatusReason::ALL
        .iter()
        .map(|reason| {
            (
                reason.wire(),
                reason.status().wire(),
                reason.class().as_str(),
            )
        })
        .collect();
    assert_eq!(actual, expected);
    // Only an unavailable result is retryable without new authority.
    for reason in ReadStatusReason::ALL {
        assert_eq!(
            reason.class().retryable(),
            reason.status() == ReadStatus::Unavailable
                && !matches!(
                    reason,
                    ReadStatusReason::BytesReached | ReadStatusReason::EngineRefused
                ),
            "{reason}"
        );
    }
}

#[test]
fn product_rows_carry_pointers_not_content() {
    let row = ContextRefRow {
        pointer: pointer(FactKind::CtxSnapshotSealed),
        kind: ContextRefKind::Snapshot,
        rank: 1,
        reason: ContextReason::SameSession,
        manifest: Some(digest('e')),
        tokens: Some(900),
        disposition: None,
    };
    let value = serde_json::to_value(&row).unwrap();
    assert_eq!(
        value["pointer"]["subject"],
        json!({"authority": "service", "family": "ctx.snapshot", "id": "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"})
    );
    assert_eq!(value["pointer"]["sequence"], json!({"revision": 3}));
    let mut with_content = value.clone();
    with_content["text"] = json!("the snapshot's text");
    assert!(serde_json::from_value::<ContextRefRow>(with_content).is_err());
    assert_eq!(serde_json::from_value::<ContextRefRow>(value).unwrap(), row);
    assert_eq!(ContextRefKind::Artifact.wire(), "artifact");

    // A reasoning reference carries its replay disposition as a word; the
    // member is present, `null` for every other kind.
    let reasoning = ContextRefRow {
        pointer: pointer(FactKind::RocketReasoningReferenced),
        kind: ContextRefKind::Reasoning,
        rank: 2,
        reason: ContextReason::SameTurn,
        manifest: None,
        tokens: None,
        disposition: Some(ReplayDispositionWord::DroppedPrefixChanged),
    };
    let value = serde_json::to_value(&reasoning).unwrap();
    let mut absent = value.clone();
    absent.as_object_mut().unwrap().remove("disposition");
    assert!(serde_json::from_value::<ContextRefRow>(absent).is_err());
    // Disposition exactly on a reasoning row, both directions refused on
    // decode and by the check.
    let mut bare = value.clone();
    bare["disposition"] = Value::Null;
    assert!(serde_json::from_value::<ContextRefRow>(bare).is_err());
    let missing = ContextRefRow {
        disposition: None,
        ..reasoning.clone()
    };
    assert_eq!(missing.check(), Err(ContextRefError::MissingDisposition));
    let mut stray = serde_json::to_value(&row).unwrap();
    stray["disposition"] = json!(ReplayDispositionWord::Sent.wire());
    assert!(serde_json::from_value::<ContextRefRow>(stray).is_err());
    let snapshot_with_word = ContextRefRow {
        disposition: Some(ReplayDispositionWord::Sent),
        ..row.clone()
    };
    assert_eq!(
        snapshot_with_word.check(),
        Err(ContextRefError::UnexpectedDisposition(
            ContextRefKind::Snapshot
        ))
    );
    assert_eq!(row.check(), Ok(()));
    assert_eq!(reasoning.check(), Ok(()));

    // Every word the contract defines, spelled by the contract: a new
    // disposition is covered here without editing a list.
    let mut carried: Vec<String> = Vec::new();
    for word in ReplayDispositionWord::ALL {
        let row = ContextRefRow {
            disposition: Some(*word),
            ..reasoning.clone()
        };
        let value = serde_json::to_value(&row).unwrap();
        assert_eq!(value["disposition"], json!(word.wire()));
        assert_eq!(
            serde_json::from_value::<ContextRefRow>(value.clone()).unwrap(),
            row
        );
        carried.push(value["disposition"].as_str().unwrap().to_owned());
    }
    carried.sort();
    let mut defined: Vec<String> = ReplayDispositionWord::ALL
        .iter()
        .map(|word| word.wire().to_owned())
        .collect();
    defined.sort();
    assert_eq!(carried, defined);

    let work = ExplainWorkRow::Commission {
        pointer: pointer(FactKind::WorkCommissionRevised),
        revises: Some(Subject::new(RecordFamily::WorkCommission, "cm-0000").unwrap()),
    };
    let value = serde_json::to_value(&work).unwrap();
    assert_eq!(value["row"], "commission");
    assert_eq!(value["pointer"]["sequence"], json!({"revision": 3}));
    assert_eq!(
        serde_json::from_value::<ExplainWorkRow>(value).unwrap(),
        work
    );
    assert_eq!(
        pointer(FactKind::WorkCommissionRevised).sequence,
        Sequence::Revision(Revision(3))
    );

    // A tool attempt's row is tagged `tool_attempt`.
    let tool = ExplainWorkRow::ToolAttempt {
        pointer: pointer(FactKind::WorkAttemptSettled),
        operation_id: OperationId::new(OPERATION).unwrap(),
        state: AttemptState::Completed,
    };
    let value = serde_json::to_value(&tool).unwrap();
    assert_eq!(value["row"], "tool_attempt");
    assert_eq!(
        serde_json::from_value::<ExplainWorkRow>(value.clone()).unwrap(),
        tool
    );
    let mut old = value;
    old["row"] = json!("attempt");
    assert!(serde_json::from_value::<ExplainWorkRow>(old).is_err());
}

#[test]
fn the_acceptance_cohort_keeps_its_population_and_never_guesses_the_accepted_count() {
    let run_attempt = |number: u32| RunAttemptId::parse(&format!("run-1#{number}")).unwrap();
    let member = |number: u32, outcome| CohortMemberRow {
        pointer: pointer(FactKind::WorkRunAttemptEnded),
        run_attempt: run_attempt(number),
        candidate: None,
        disposition: None,
        outcome,
    };
    let decided = [
        member(1, CohortOutcome::Reworked),
        member(2, CohortOutcome::Accepted),
        member(3, CohortOutcome::NoCandidate),
        member(4, CohortOutcome::Pending),
    ];
    let cohort = AcceptanceCohort::of(ReceiverCoverage::Covered, &decided).unwrap();
    // Every member stays in the population: rework, failure and pending
    // maturity never shrink the denominator.
    assert_eq!(cohort.population, 4);
    assert_eq!(cohort.accepted, Some(1));
    assert_eq!(cohort.reworked, 1);
    assert_eq!(cohort.no_candidate, 1);
    assert_eq!(cohort.pending, 1);
    assert_eq!(cohort.unknown, 0);
    assert!(!cohort.complete, "a pending member is not matured");

    // An unknown member withholds the accepted count: never a floor.
    let unknown = [
        member(1, CohortOutcome::Accepted),
        member(2, CohortOutcome::Unknown),
    ];
    let cohort = AcceptanceCohort::of(ReceiverCoverage::NotCovered, &unknown).unwrap();
    assert_eq!(cohort.population, 2);
    assert_eq!(cohort.accepted, None);
    assert_eq!(cohort.unknown, 1);
    assert!(!cohort.complete);

    // The missing receiver bridge: every outcome unknown, no count.
    let bridge = [member(1, CohortOutcome::Unknown)];
    let cohort = AcceptanceCohort::of(ReceiverCoverage::Unavailable, &bridge).unwrap();
    let value = serde_json::to_value(cohort).unwrap();
    assert_eq!(value["receiver"], "unavailable");
    assert_eq!(value["accepted"], Value::Null);
    assert_eq!(value["population"], 1);

    // Complete only when every outcome has arrived.
    let done = [
        member(1, CohortOutcome::Rejected),
        member(2, CohortOutcome::Accepted),
    ];
    let cohort = AcceptanceCohort::of(ReceiverCoverage::Covered, &done).unwrap();
    assert!(cohort.complete);
    assert_eq!(cohort.accepted, Some(1));

    // The outcome row's wire form, and a round trip of the row list.
    let rows = vec![
        ExplainCostRow::Outcome(CohortMemberRow {
            candidate: Some(
                hv_contracts::ports::checkout::GitObjectId::parse(&"a".repeat(40)).unwrap(),
            ),
            ..member(2, CohortOutcome::Accepted)
        }),
        ExplainCostRow::Totals(
            ExplainCostTotals::of(&[], CostSources::Covered, ReceiverCoverage::Covered, &done)
                .unwrap(),
        ),
    ];
    let value = serde_json::to_value(&rows).unwrap();
    assert_eq!(value[0]["row"], "outcome");
    assert_eq!(value[0]["outcome"], "accepted");
    assert_eq!(value[0]["run_attempt"], "run-1#2");
    assert_eq!(value[1]["acceptance"]["receiver"], "covered");
    assert_eq!(
        serde_json::from_value::<Vec<ExplainCostRow>>(value).unwrap(),
        rows
    );
    assert!(serde_json::from_value::<CohortOutcome>(json!("success")).is_err());
}

/// A store the read needs by name and no source of the install carries is
/// named by its id alone, so the entry is told from an uncovered store of
/// the same authority. Such an entry is never covered and never beside an
/// instance, and a document that leaves the member out is refused: every
/// member of an entry is present.
#[test]
fn a_coverage_entry_names_an_absent_store_by_its_id() {
    let context_store = || StoreId::new(CONTEXT_STORE_ID).expect("a store id");
    let mut absent = not_covered(Authority::Service, CoverageGap::NotProjected);
    absent.store_id = Some(context_store());
    let wire = serde_json::to_value(&absent).unwrap();
    assert_eq!(wire["store_id"], json!("ctx"));
    assert_eq!(wire["store"], json!(null));
    let back: SourceCoverage = serde_json::from_value(wire.clone()).unwrap();
    assert_eq!(back, absent);

    // An older document, without the member, is refused: nothing is assumed.
    let mut older = wire;
    older.as_object_mut().expect("an object").remove("store_id");
    assert!(serde_json::from_value::<SourceCoverage>(older).is_err());

    // Named by its id beside an instance, or named and covered: refused.
    let mut result = empty_result(ReadStatus::Unavailable, ReadStatusReason::NoQualifyingSeal);
    let mut both = covered(Authority::Service);
    both.store_id = Some(context_store());
    result.source_coverage = BoundedVec::new(vec![both]).unwrap();
    assert!(
        result.check().is_err(),
        "a store named by its id beside its instance"
    );
    result.source_coverage = BoundedVec::new(vec![absent]).unwrap();
    assert_eq!(result.check(), Ok(()));
}

/// The read basis names its seal's time when the seal has one, and has no
/// member at all when it has none: never `null` and never 0.
#[test]
fn a_read_basis_carries_its_seals_time_or_no_member() {
    let without = basis();
    let json = serde_json::to_string(&without).unwrap();
    assert!(
        !json.contains("sealed_at_unix_ms"),
        "OBSERVED {json}; EXPECTED no member for a seal with no time"
    );
    let with = ReadBasis {
        sealed_at_unix_ms: Some(1_800_000_000_000),
        ..basis()
    };
    let json = serde_json::to_string(&with).unwrap();
    assert!(
        json.ends_with(r#","sealed_at_unix_ms":1800000000000}"#),
        "OBSERVED {json}; EXPECTED the time last"
    );
    assert_eq!(serde_json::from_str::<ReadBasis>(&json).unwrap(), with);
    let open = serde_json::to_string(&without).unwrap();
    let open = open.strip_suffix('}').unwrap();
    for word in ["null", "0"] {
        let text = format!(r#"{open},"sealed_at_unix_ms":{word}}}"#);
        assert!(
            serde_json::from_str::<ReadBasis>(&text).is_err(),
            "OBSERVED a time of {word} read; EXPECTED refused: absent, never null or 0"
        );
    }
}
