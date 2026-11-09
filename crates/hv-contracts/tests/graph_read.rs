//! The derived-read envelope and the v1 products (`hv-contracts::graph::read`
//! and `products`, L23, HV-47): the default bounds are 5 s, 1,000 rows and
//! 1 MiB per page and every bound refuses zero and anything above its
//! maximum; a request's freshness policy and cut agree; "not covered" is a
//! typed coverage entry and coverage is never empty; a complete result is
//! complete; a continuation is bound to its token, revision, parameters and
//! authorization revision; ExplainCost keeps cash, allocation and pending
//! liability apart and never reads an unknown cost as zero.

mod graph_fixtures;

use graph_fixtures::*;
use hv_contracts::eval::Outcome;
use hv_contracts::graph::fact::{CostBasis, Sequence, Subject};
use hv_contracts::graph::products::*;
use hv_contracts::graph::read::*;
use hv_contracts::graph::vocab::{Authority, FactKind, RecordFamily};
use hv_contracts::ident::{BoundError, BoundedVec, Generation, Opaque, OperationId, Revision};
use hv_contracts::model::WireEnum;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::identity::NativeSessionId;
use serde_json::json;

fn explain_work() -> ProductParameters {
    ProductParameters::ExplainWork(ExplainWorkParams {
        commission: id("cm-0001"),
        revision: None,
    })
}

fn basis() -> ReadBasis {
    ReadBasis {
        deployment: deployment(),
        read_token: read_token(),
        purge_generation: Generation(0),
        authorization_revision: Revision(5),
        projection_seal_ref: seal().digest,
    }
}

fn covered(authority: Authority) -> SourceCoverage {
    SourceCoverage {
        authority,
        store: Some(store()),
        through: Some(cursor("000042")),
        state: CoverageState::Covered,
        gap: None,
    }
}

fn not_covered(authority: Authority, gap: CoverageGap) -> SourceCoverage {
    SourceCoverage {
        authority,
        store: None,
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

// ------------------------------------------------------------ bounds

/// Sets one bound to zero, or to one past its maximum.
type SetBound = fn(&mut ReadBounds, bool);

#[test]
fn the_default_bounds_are_five_seconds_a_thousand_rows_and_one_mebibyte() {
    let bounds = ReadBounds::default();
    assert_eq!(bounds, ReadBounds::DEFAULT);
    assert_eq!(bounds.deadline_ms, 5_000);
    assert_eq!(bounds.rows, 1_000);
    assert_eq!(bounds.bytes, 1_048_576);
    assert_eq!(bounds.traversed_edges, READ_EDGES_MAX);
    assert_eq!(bounds.memory_class, MemoryClass::Small);
    assert_eq!(bounds.check(), Ok(()));
    assert_eq!(READ_ROWS_MAX, 1_000);
    assert_eq!(READ_BYTES_MAX, 1_048_576);
    assert_eq!(READ_DEADLINE_MS_MAX, 5_000);
}

#[test]
fn every_bound_refuses_zero_and_overflow() {
    let cases: [(&str, SetBound); 4] = [
        ("bounds.deadline_ms", |b, over| {
            b.deadline_ms = if over { READ_DEADLINE_MS_MAX + 1 } else { 0 }
        }),
        ("bounds.rows", |b, over| {
            b.rows = if over { 1_001 } else { 0 }
        }),
        ("bounds.bytes", |b, over| {
            b.bytes = if over { READ_BYTES_MAX + 1 } else { 0 }
        }),
        ("bounds.traversed_edges", |b, over| {
            b.traversed_edges = if over { READ_EDGES_MAX + 1 } else { 0 }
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
        bytes: READ_BYTES_MAX,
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

// ------------------------------------------------------------ requests

#[test]
fn a_request_agrees_with_itself_or_is_refused() {
    let request = DerivedReadRequest::new(explain_work());
    assert_eq!(request.product, ProductId::ExplainWork);
    assert_eq!(request.check(), Ok(()));

    let mut wrong = request.clone();
    wrong.product = ProductId::ExplainCost;
    assert_eq!(wrong.check(), Err(ReadError::ProductMismatch));

    let mut wrong = request.clone();
    wrong.product_revision = 2;
    assert_eq!(wrong.check(), Err(ReadError::ProductRevision { found: 2 }));

    let mut wrong = request.clone();
    wrong.freshness_policy = FreshnessPolicy::RequireCut;
    assert_eq!(wrong.check(), Err(ReadError::Freshness));
    wrong.required_source_cut = Some(BoundedVec::empty());
    assert_eq!(wrong.check(), Err(ReadError::Freshness), "an empty cut");
    wrong.required_source_cut = Some(
        BoundedVec::new(vec![SourceCut {
            store: store(),
            cursor: cursor("000042"),
        }])
        .unwrap(),
    );
    assert_eq!(wrong.check(), Ok(()));
    wrong.freshness_policy = FreshnessPolicy::LatestSeal;
    assert_eq!(wrong.check(), Err(ReadError::Freshness), "a cut it ignores");

    let mut wrong = request.clone();
    wrong.bounds.rows = 0;
    assert!(matches!(wrong.check(), Err(ReadError::Bound { .. })));

    let no_anchor = DerivedReadRequest::new(ProductParameters::ContextRefs(ContextRefsParams {
        commission: None,
        session: None,
        turn: None,
    }));
    assert!(matches!(
        no_anchor.check(),
        Err(ReadError::Parameters { .. })
    ));
    let turn_alone = DerivedReadRequest::new(ProductParameters::ContextRefs(ContextRefsParams {
        commission: Some(id("cm-0001")),
        session: None,
        turn: Some(id("turn-3")),
    }));
    assert!(matches!(
        turn_alone.check(),
        Err(ReadError::Parameters { .. })
    ));
    let session = DerivedReadRequest::new(ProductParameters::ContextRefs(ContextRefsParams {
        commission: None,
        session: Some(NativeSessionId::parse(SESSION).unwrap()),
        turn: Some(id("turn-3")),
    }));
    assert_eq!(session.check(), Ok(()));
}

#[test]
fn the_request_wire_form_is_typed() {
    let request = DerivedReadRequest::new(ProductParameters::ExplainCost(ExplainCostParams {
        scope: CostScope::Operation {
            operation_id: OperationId::new(OPERATION).unwrap(),
        },
    }));
    let value = serde_json::to_value(&request).unwrap();
    assert_eq!(
        value,
        json!({
            "product": "graph.explain_cost",
            "product_revision": 1,
            "parameters": {"explain_cost": {"scope": {"by": "operation", "operation_id": OPERATION}}},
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
    let decoded: DerivedReadRequest = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(decoded, request);
    // Unknown members, an unknown product and an untyped parameter blob are
    // refused.
    let mut extra = value.clone();
    extra["principal"] = json!("u-1");
    assert!(serde_json::from_value::<DerivedReadRequest>(extra).is_err());
    let mut unknown = value.clone();
    unknown["product"] = json!("graph.query");
    assert!(serde_json::from_value::<DerivedReadRequest>(unknown).is_err());
    let mut blob = value;
    blob["parameters"] = json!({"sql": "select 1"});
    assert!(serde_json::from_value::<DerivedReadRequest>(blob).is_err());
    assert_eq!(
        ProductId::ALL
            .iter()
            .map(|product| product.wire())
            .collect::<Vec<_>>(),
        [
            "graph.explain_work",
            "graph.explain_cost",
            "graph.context_refs"
        ]
    );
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
fn coverage_is_never_an_empty_list() {
    let mut result = complete_result();
    result.source_coverage = BoundedVec::empty();
    assert_eq!(result.check(), Err(ReadError::NoCoverage));

    // An unavailable result still says which source is not covered.
    let unavailable: ExplainWorkResult = DerivedReadResult {
        request_id: id("req-2"),
        product_revision: PRODUCT_REVISION,
        status: ReadStatus::Unavailable,
        read_basis: None,
        source_coverage: BoundedVec::new(vec![not_covered(
            Authority::Service,
            CoverageGap::SourceUnavailable,
        )])
        .unwrap(),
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
    };
    assert_eq!(unavailable.check(), Ok(()));
    let value = serde_json::to_value(&unavailable).unwrap();
    assert_eq!(
        value["source_coverage"],
        json!([{
            "authority": "service",
            "store": null,
            "through": null,
            "state": "not_covered",
            "gap": "source_unavailable"
        }])
    );

    // A coverage entry that contradicts its state is refused.
    let mut wrong = unavailable.clone();
    let mut entry = not_covered(Authority::Service, CoverageGap::NotProjected);
    entry.gap = None;
    wrong.source_coverage = BoundedVec::new(vec![entry]).unwrap();
    assert!(wrong.check().is_err(), "not covered without a gap");
    let mut entry = covered(Authority::Service);
    entry.gap = Some(CoverageGap::Quarantined);
    wrong.source_coverage = BoundedVec::new(vec![entry]).unwrap();
    assert!(wrong.check().is_err(), "covered with a gap");

    // Unavailable and refused carry nothing.
    let mut wrong = unavailable.clone();
    wrong.result_digest = Some(result_digest::<ExplainWorkRow>(&[]));
    assert!(wrong.check().is_err());
    let mut wrong = unavailable;
    wrong.status = ReadStatus::Refused;
    wrong.rows_or_artifact = RowsOrArtifact::Artifact {
        artifact: ArtifactRef {
            digest: digest('a'),
            bytes: 10,
        },
    };
    assert!(wrong.check().is_err());
}

#[test]
fn rows_count_and_digest_are_checked() {
    let mut result = complete_result();
    result.row_count = 3;
    assert!(result.check().is_err());

    let mut result = complete_result();
    result.result_digest = Some(digest('0'));
    assert!(result.check().is_err());

    let mut result = complete_result();
    result.rows_or_artifact = RowsOrArtifact::Artifact {
        artifact: ArtifactRef {
            digest: digest('a'),
            bytes: READ_BYTES_MAX + 1,
        },
    };
    assert!(result.check().is_err(), "an artifact larger than a page");

    // Rows stop at their bound on decode.
    let mut value = serde_json::to_value(complete_result()).unwrap();
    let row = value["rows_or_artifact"]["rows"][0].clone();
    value["rows_or_artifact"]["rows"] = serde_json::Value::Array(vec![row; READ_ROWS_MAX + 1]);
    assert!(serde_json::from_value::<ExplainWorkResult>(value).is_err());
}

#[test]
fn a_continuation_is_bound_and_announced() {
    let params = explain_work();
    let binding = continuation_binding(&read_token(), PRODUCT_REVISION, &params, Revision(5));
    assert_eq!(
        binding,
        continuation_binding(&read_token(), PRODUCT_REVISION, &params, Revision(5))
    );
    let other_params = ProductParameters::ExplainWork(ExplainWorkParams {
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

    let mut result = complete_result();
    result.continuation = Some(Continuation {
        key: Opaque::new("k:2").unwrap(),
        binding,
    });
    assert!(result.check().is_err(), "a continuation without more_pages");
    result.warnings = BoundedVec::new(vec![ReadWarning::MorePages]).unwrap();
    assert_eq!(result.check(), Ok(()));
}

// ------------------------------------------------------------ ExplainCost

#[test]
fn cost_totals_keep_the_bases_apart_and_never_read_unknown_as_zero() {
    // No line known: the sum is null, not zero.
    let total = CostTotal::of(&[CostBasis::Unknown, CostBasis::Pending]).unwrap();
    assert_eq!(total.known, None);
    assert_eq!(total.pending_lines, 1);
    assert_eq!(total.unknown_lines, 1);
    assert!(!total.is_complete());
    assert!(total.is_consistent());
    assert_eq!(
        serde_json::to_value(total).unwrap(),
        json!({"known": null, "known_lines": 0, "pending_lines": 1, "unknown_lines": 1})
    );

    // A measured zero is a known zero.
    let zero = CostTotal::of(&[CostBasis::Known {
        amount: MicroDollars(0),
    }])
    .unwrap();
    assert_eq!(zero.known, Some(MicroDollars(0)));
    assert!(zero.is_complete());

    // Overflow is refused, never wrapped.
    let huge = CostBasis::Known {
        amount: MicroDollars(u64::MAX),
    };
    assert_eq!(CostTotal::of(&[huge, huge]), None);

    let line = |cash, allocation, pending_liability| CostLineRow {
        pointer: pointer(FactKind::InferenceUsageRecorded),
        operation_id: Some(OperationId::new(OPERATION).unwrap()),
        request: Some(id("req-9")),
        run_attempt: Some(id("ra-0001")),
        cash,
        allocation,
        pending_liability,
    };
    let lines = [
        line(
            CostBasis::Known {
                amount: MicroDollars(1_200),
            },
            CostBasis::Unknown,
            CostBasis::Known {
                amount: MicroDollars(0),
            },
        ),
        line(
            CostBasis::Pending,
            CostBasis::Known {
                amount: MicroDollars(300),
            },
            CostBasis::Known {
                amount: MicroDollars(5_000),
            },
        ),
    ];
    let totals = CostTotals::of(&lines).unwrap();
    assert_eq!(totals.cash.known, Some(MicroDollars(1_200)));
    assert_eq!(totals.cash.pending_lines, 1);
    assert_eq!(totals.allocation.known, Some(MicroDollars(300)));
    assert_eq!(totals.allocation.unknown_lines, 1);
    assert_eq!(totals.pending_liability.known, Some(MicroDollars(5_000)));
    assert!(totals.pending_liability.is_complete());

    let rows = vec![
        ExplainCostRow::Line(lines[0].clone()),
        ExplainCostRow::Totals(totals),
    ];
    let value = serde_json::to_value(&rows).unwrap();
    assert_eq!(value[0]["row"], "line");
    assert_eq!(value[0]["cash"], json!({"basis": "known", "amount": 1200}));
    assert_eq!(value[0]["allocation"], json!({"basis": "unknown"}));
    assert_eq!(value[1]["row"], "totals");
    assert_eq!(value[1]["cash"]["known"], 1200);
    assert_eq!(
        serde_json::from_value::<Vec<ExplainCostRow>>(value).unwrap(),
        rows
    );
    // A float amount is refused.
    assert!(serde_json::from_value::<CostBasis>(json!({"basis": "known", "amount": 0.5})).is_err());
}

#[test]
fn product_rows_carry_pointers_not_content() {
    let row = ContextRefRow {
        pointer: pointer(FactKind::RocketContextSnapshotSealed),
        kind: ContextRefKind::Snapshot,
        rank: 1,
        reason: ContextReason::SameSession,
        manifest: Some(digest('e')),
        tokens: Some(900),
    };
    let value = serde_json::to_value(&row).unwrap();
    assert_eq!(
        value["pointer"]["subject"],
        json!({"authority": "rocket", "family": "rocket.context_snapshot", "id": "subj-0001"})
    );
    assert_eq!(value["pointer"]["sequence"], json!({"occurrence": 7}));
    let mut with_content = value.clone();
    with_content["text"] = json!("the snapshot's text");
    assert!(serde_json::from_value::<ContextRefRow>(with_content).is_err());
    assert_eq!(serde_json::from_value::<ContextRefRow>(value).unwrap(), row);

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
}
