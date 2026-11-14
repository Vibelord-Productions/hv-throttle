//! The `GraphFact` envelope (`hv-contracts::graph::fact`, L23, HV-47):
//! `fact_id` is a deterministic digest of the canonical identity with fixed
//! test vectors, the wire form is pinned, every kind's fact round-trips and
//! validates, a fact missing any required identity is quarantined with that
//! identity named, contradictions are quarantined, and malformed or
//! out-of-bound facts are refused. Each typed identity has one pinned
//! canonical spelling, and a subject or ref target not spelled so is
//! quarantined, family by family (C4).

mod graph_fixtures;

use graph_fixtures::*;
use hv_contracts::eval::{Disposition, DispositionWord, RejectCategory, RejectReason};
use std::collections::BTreeSet;
use std::num::NonZeroU32;

use hv_contracts::graph::fact::*;
use hv_contracts::graph::spelling::*;
use hv_contracts::graph::vocab::*;
use hv_contracts::ident::{BoundError, BoundedVec, Id, Opaque, OperationId, Revision, ShortText};
use hv_contracts::identity::{MembershipRole, PrincipalKind, PrincipalRef};
use hv_contracts::model::WireEnum;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::{ReplayDisposition, ReplayDispositionWord};
use hv_contracts::ports::store::{OUTBOX_CURSOR_MAX_BYTES, OutboxCursor};
use hv_contracts::ports::work::{AttemptId, RunAttemptId};
use hv_contracts::run_receipt::{EstimateBasis, LineCost, UnknownReason};
use serde_json::{Value, json};

/// The canonical identity and `fact_id` of the first test vector.
const VECTOR_1_IDENTITY: &str = "hv.graph.fact-id/1\nkind=work.commission.admitted\nauthority=service\nfamily=work.commission\nid=cm-0001\nrevision=1\n";
const VECTOR_1_ID: &str = "sha256:dcfb8555305a28ae0cb685e38b0a1253fd5b0e8e10bf6cc63bbc772b0c552b4c";
/// The canonical identity and `fact_id` of the second test vector.
const VECTOR_2_IDENTITY: &str = "hv.graph.fact-id/1\nkind=inference.usage.recorded\nauthority=throttle\nfamily=inference.usage\nid=fact-42\noccurrence=42\n";
const VECTOR_2_ID: &str = "sha256:0cbcda22473e4c0841d9da69ca539cdf80451d5c45afb0d21fbc372055f16415";

fn vector_1() -> (FactKind, Subject, Sequence) {
    (
        FactKind::WorkCommissionAdmitted,
        Subject::new(RecordFamily::WorkCommission, "cm-0001").unwrap(),
        Sequence::Revision(Revision(1)),
    )
}

fn to_value(fact: &GraphFact) -> Value {
    serde_json::to_value(fact).expect("serialize")
}

fn from_value(value: Value) -> Result<GraphFact, FactError> {
    decode(&serde_json::to_vec(&value).expect("encode"))
}

fn quarantined(missing: Vec<RequiredId>, reason: QuarantineReason) -> Validation {
    Validation::Quarantine { missing, reason }
}

// ------------------------------------------------------------ identity

#[test]
fn fact_id_matches_the_test_vectors() {
    let (kind, subject, sequence) = vector_1();
    assert_eq!(
        canonical_identity(kind, &subject, sequence),
        VECTOR_1_IDENTITY
    );
    assert_eq!(fact_id(kind, &subject, sequence).as_str(), VECTOR_1_ID);

    let subject = Subject::new(RecordFamily::InferenceUsage, "fact-42").unwrap();
    let sequence = Sequence::Occurrence(42);
    let kind = FactKind::InferenceUsageRecorded;
    assert_eq!(
        canonical_identity(kind, &subject, sequence),
        VECTOR_2_IDENTITY
    );
    assert_eq!(fact_id(kind, &subject, sequence).as_str(), VECTOR_2_ID);
}

#[test]
fn fact_id_is_deterministic_and_covers_every_identity_member() {
    let (kind, subject, sequence) = vector_1();
    let id = fact_id(kind, &subject, sequence);
    assert_eq!(fact_id(kind, &subject.clone(), sequence), id);

    let mut variants = vec![
        fact_id(FactKind::WorkCommissionRevised, &subject, sequence),
        fact_id(
            kind,
            &Subject::new(RecordFamily::WorkCommission, "cm-0002").unwrap(),
            sequence,
        ),
        fact_id(kind, &subject, Sequence::Revision(Revision(2))),
        fact_id(kind, &subject, Sequence::Occurrence(1)),
        fact_id(
            kind,
            &Subject {
                authority: Authority::Reactor,
                ..subject.clone()
            },
            sequence,
        ),
        fact_id(
            kind,
            &Subject {
                family: RecordFamily::WorkCandidate,
                ..subject.clone()
            },
            sequence,
        ),
    ];
    variants.push(id);
    let unique: std::collections::BTreeSet<_> = variants.iter().collect();
    assert_eq!(unique.len(), variants.len(), "every member changes the id");

    // The ids and payload are not identity, and the outbox position is not
    // in the body at all: a redelivered fact, or the same revision read from
    // a snapshot, is one fact.
    let mut fact = fact(FactKind::WorkCommissionAdmitted);
    let before = fact.expected_fact_id();
    fact.source_at_unix_ms += 1_000;
    fact.payload = payload(PayloadShape::Commission);
    fact.ids = without(fact.ids, RequiredId::Session);
    assert_eq!(fact.expected_fact_id(), before);
}

#[test]
fn the_canonical_wire_form_is_pinned() {
    let (kind, subject, sequence) = vector_1();
    let fact = GraphFact {
        vocab: GRAPH_VOCAB_REVISION,
        kind,
        fact_id: fact_id(kind, &subject, sequence),
        subject,
        sequence,
        refs: BoundedVec::empty(),
        ids: FactIds {
            operation_id: Some(OperationId::new(OPERATION).unwrap()),
            principal: Some(principal()),
            ..FactIds::default()
        },
        source_at_unix_ms: T0,
        domain: AccessDomain {
            scope: DomainScope::Personal,
            id: id("install-1"),
        },
        payload: FactPayload::Commission(CommissionPayload {
            task: None,
            spec_digest: None,
            base: None,
        }),
    };
    let expected = concat!(
        r#"{"vocab":1,"kind":"work.commission.admitted","#,
        r#""fact_id":"sha256:dcfb8555305a28ae0cb685e38b0a1253fd5b0e8e10bf6cc63bbc772b0c552b4c","#,
        r#""subject":{"authority":"service","family":"work.commission","id":"cm-0001"},"#,
        r#""sequence":{"revision":1},"refs":[],"#,
        r#""ids":{"operation_id":"01890a5d-ac96-774b-bcce-b302099a8057","run_attempt":null,"#,
        r#""attempt":null,"principal":{"kind":"person","id":"u-1","org":"org-1"},"#,
        r#""session":null,"turn":null,"catalog_revision":null,"job":null,"pending":[]},"#,
        r#""source_at_unix_ms":1762610460000,"#,
        r#""domain":{"scope":"personal","id":"install-1"},"#,
        r#""payload":{"shape":"commission","task":null,"spec_digest":null,"base":null}}"#,
    );
    let bytes = encode(&fact).expect("encode");
    assert_eq!(String::from_utf8(bytes.clone()).unwrap(), expected);
    assert_eq!(decode(&bytes).expect("decode"), fact);
    assert_eq!(fact.validate(), Validation::Valid);
}

// ------------------------------------------------------------ every kind

#[test]
fn every_kind_round_trips_and_validates() {
    for kind in FactKind::ALL.iter().copied() {
        let fact = fact(kind);
        assert_eq!(fact.check(), Ok(()), "{kind}");
        assert_eq!(fact.validate(), Validation::Valid, "{kind}");
        let bytes = encode(&fact).expect("encode");
        assert_eq!(decode(&bytes).expect("decode"), fact, "{kind}");
        let pretty = serde_json::to_vec_pretty(&fact).expect("pretty");
        assert_eq!(decode(&pretty).expect("decode pretty"), fact, "{kind}");
    }
}

#[test]
fn a_fact_missing_any_required_identity_is_quarantined() {
    let mut cases = 0;
    for row in FACT_KINDS {
        for missing in row.required.iter().copied() {
            let mut fact = fact(row.kind);
            fact.ids = without(fact.ids, missing);
            assert_eq!(fact.check(), Ok(()), "{} without {missing}", row.kind);
            assert_eq!(
                fact.validate(),
                quarantined(vec![missing], QuarantineReason::MissingRequiredId),
                "{} without {missing}",
                row.kind
            );
            cases += 1;
        }
        // All of them missing: every one is named, in the row's order.
        let mut fact = fact(row.kind);
        fact.ids = FactIds::default();
        let expected = if row.required.is_empty() {
            Validation::Valid
        } else {
            quarantined(row.required.to_vec(), QuarantineReason::MissingRequiredId)
        };
        assert_eq!(fact.validate(), expected, "{} with no ids", row.kind);
    }
    assert!(cases >= 60, "{cases} single-identity cases");
    // Every identity that some kind requires has been dropped at least once.
    // The catalogue revision and the tool attempt are carried for joins and
    // required by no kind (a tool attempt is its own facts' subject).
    for id in RequiredId::ALL {
        let required = FACT_KINDS.iter().any(|row| row.required.contains(id));
        let join_only = matches!(id, RequiredId::CatalogRevision | RequiredId::Attempt);
        assert_eq!(required, !join_only, "{id}");
    }
}

#[test]
fn a_missing_optional_identity_is_not_guessed_or_quarantined() {
    let mut fact = fact(FactKind::WorkAttemptSubmitted);
    fact.ids = without(fact.ids, RequiredId::RunAttempt);
    assert_eq!(fact.validate(), Validation::Valid);
    let mut fact = graph_fixtures::fact(FactKind::InferenceCallRecorded);
    fact.ids = without(
        without(fact.ids, RequiredId::Principal),
        RequiredId::Commission,
    );
    assert_eq!(fact.validate(), Validation::Valid);
}

#[test]
fn inference_operation_id_is_optional_but_request_is_required() {
    for kind in [
        FactKind::InferenceCallRecorded,
        FactKind::InferenceAttemptRecorded,
        FactKind::InferenceUsageRecorded,
    ] {
        for with_operation in [true, false] {
            let mut fact = fact(kind);
            if !with_operation {
                fact.ids.operation_id = None;
            }
            let valid = fact.check().is_ok() && fact.validate().is_valid();
            let case = if with_operation { "with" } else { "without" };
            println!("OPID case={}/{case} valid={valid}", kind.wire());
            assert!(valid, "{kind} with_operation={with_operation}");
        }

        let mut missing_request = fact(kind);
        missing_request.ids = without(missing_request.ids, RequiredId::Request);
        assert_eq!(
            missing_request.validate(),
            quarantined(
                vec![RequiredId::Request],
                QuarantineReason::MissingRequiredId
            ),
            "{kind} without request"
        );
    }
}

#[test]
fn optional_operation_id_still_refuses_malformed_or_noncanonical_facts() {
    let good = to_value(&fact(FactKind::InferenceUsageRecorded));
    let mut malformed = good;
    malformed["ids"]["operation_id"] = json!("not-an-operation-id");
    assert!(from_value(malformed).is_err(), "malformed operation id");

    let mut noncanonical = fact(FactKind::WorkRunAttemptStarted);
    noncanonical.subject.id = id("RA-0001#01");
    noncanonical.fact_id = noncanonical.expected_fact_id();
    assert_eq!(
        noncanonical.validate(),
        quarantined(vec![], QuarantineReason::NotCanonicalId),
        "a non-canonical subject is refused"
    );
}

#[test]
fn contradictions_with_the_row_are_quarantined() {
    // The subject's family is not the kind's.
    let mut fact = fact(FactKind::WorkCommissionAdmitted);
    fact.subject = Subject::new(RecordFamily::WorkCandidate, "cm-0001").unwrap();
    let fact = rekeyed(fact);
    assert_eq!(fact.check(), Ok(()));
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::SubjectMismatch)
    );

    // The authority is not the family's.
    let mut fact = graph_fixtures::fact(FactKind::WorkCommissionAdmitted);
    fact.subject.authority = Authority::Lanes;
    let fact = rekeyed(fact);
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::SubjectMismatch)
    );

    // An occurrence where the kind takes a revision.
    let mut fact = graph_fixtures::fact(FactKind::WorkCommissionAdmitted);
    fact.sequence = Sequence::Occurrence(3);
    let fact = rekeyed(fact);
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::SequenceMismatch)
    );

    // Another payload shape.
    let mut fact = graph_fixtures::fact(FactKind::WorkCommissionAdmitted);
    fact.payload = FactPayload::None {};
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::PayloadMismatch)
    );

    // A ref edge the kind does not take from a ref.
    let mut fact = graph_fixtures::fact(FactKind::WorkCommissionAdmitted);
    fact.refs = BoundedVec::new(vec![FactRef {
        edge: EdgeKind::Revises,
        target: Subject::new(RecordFamily::WorkCommission, "cm-0000").unwrap(),
    }])
    .unwrap();
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::EdgeNotAllowed)
    );

    // A ref whose target is not a node of the edge's target kind.
    let mut fact = graph_fixtures::fact(FactKind::WorkVerdictRecorded);
    fact.refs = BoundedVec::new(vec![FactRef {
        edge: EdgeKind::Verifies,
        target: Subject::new(RecordFamily::Principal, "u-1").unwrap(),
    }])
    .unwrap();
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::EdgeEndpointMismatch)
    );

    // A required ref edge with no ref.
    let mut fact = graph_fixtures::fact(FactKind::WorkVerdictRecorded);
    fact.refs = BoundedVec::empty();
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::MissingRequiredRef)
    );
    // An optional ref edge may be absent.
    let mut fact = graph_fixtures::fact(FactKind::GrantIssued);
    fact.refs = BoundedVec::empty();
    assert_eq!(fact.validate(), Validation::Valid);
}

// ------------------------------------------------------------ refusals

#[test]
fn malformed_facts_are_refused() {
    let base = fact(FactKind::WorkAttemptTaken);

    let mut fact = base.clone();
    fact.vocab = 2;
    assert_eq!(fact.check(), Err(FactError::Vocab { found: 2 }));

    let mut fact = base.clone();
    fact.fact_id = digest('0');
    assert_eq!(
        fact.check(),
        Err(FactError::FactId {
            expected: base.expected_fact_id()
        })
    );

    let mut fact = base.clone();
    fact.ids.attempt = Some(AttemptId("r".repeat(129)));
    assert_eq!(
        fact.check(),
        Err(FactError::Bound {
            field: "ids.attempt",
            error: BoundError::TooLong { max: 128, len: 129 },
        })
    );
    let mut fact = base.clone();
    fact.ids.attempt = Some(AttemptId("tool attempt".to_owned()));
    assert!(matches!(
        fact.check(),
        Err(FactError::Bound {
            field: "ids.attempt",
            ..
        })
    ));

    let mut fact = base.clone();
    let mut pending = fact.ids.pending.clone().into_inner();
    pending.push(PendingId {
        home: RequiredId::OperationId,
        id: id("op"),
    });
    fact.ids.pending = BoundedVec::new(pending).unwrap();
    assert_eq!(
        fact.check(),
        Err(FactError::TypedHome(RequiredId::OperationId))
    );

    let mut fact = base.clone();
    fact.ids.pending = BoundedVec::new(vec![
        PendingId {
            home: RequiredId::Executor,
            id: id("ex-1"),
        },
        PendingId {
            home: RequiredId::Executor,
            id: id("ex-2"),
        },
    ])
    .unwrap();
    assert_eq!(
        fact.check(),
        Err(FactError::DuplicatePending(RequiredId::Executor))
    );

    let mut fact = graph_fixtures::fact(FactKind::EvalVerdictRecorded);
    let mut refs = fact.refs.clone().into_inner();
    refs.push(refs[0].clone());
    fact.refs = BoundedVec::new(refs).unwrap();
    assert_eq!(fact.check(), Err(FactError::DuplicateRef));
}

#[test]
fn decoding_refuses_out_of_bound_and_unknown_values() {
    let good = to_value(&fact(FactKind::InferenceUsageRecorded));
    assert!(from_value(good.clone()).is_ok());

    // An unknown kind, an unknown member, a missing nullable member.
    let mut value = good.clone();
    value["kind"] = json!("inference.usage.pending");
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["content"] = json!("the prompt");
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["payload"]["prompt"] = json!("the prompt");
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["ids"].as_object_mut().unwrap().remove("session");
    assert!(from_value(value).is_err());
    // A run attempt is `<run>#<number>`, numbered from 1.
    for bad in ["ra-0001", "ra-0001#0", "ra-0001#01"] {
        let mut value = good.clone();
        value["ids"]["run_attempt"] = json!(bad);
        assert!(from_value(value).is_err(), "{bad}");
    }
    let mut value = good.clone();
    value["payload"]["shape"] = json!("blob");
    assert!(from_value(value).is_err());

    // Money is an exact integer, never a float, and an unknown cost (a
    // pending one included) has no amount: the run receipt's `LineCost`.
    for (cost, ok) in [
        (json!({"state": "settled", "micros": 1.5}), false),
        (
            json!({"state": "unknown", "reason": "not_priced", "micros": 0}),
            false,
        ),
        (
            json!({"state": "unknown", "reason": "pending_settlement", "micros": null}),
            false,
        ),
        (json!({"state": "estimated", "micros": 5}), false),
        (
            json!({"state": "settled", "micros": 0, "currency": "usd"}),
            false,
        ),
        (json!({"state": "pending"}), false),
        (
            json!({"state": "unknown", "reason": "pending_settlement"}),
            true,
        ),
        (
            json!({"state": "estimated", "micros": 5, "basis": "conservative"}),
            true,
        ),
        (json!({"state": "settled", "micros": 0}), true),
    ] {
        let mut value = good.clone();
        value["payload"]["cost"] = cost.clone();
        assert_eq!(from_value(value).is_ok(), ok, "{cost}");
    }

    // Lists stop at their bound.
    let mut value = to_value(&fact(FactKind::EvalVerdictRecorded));
    let one = value["refs"][0].clone();
    value["refs"] = Value::Array(vec![one; FACT_REFS_MAX + 1]);
    assert!(from_value(value).is_err());

    // The whole fact stops at its byte bound before parsing.
    let big = vec![b' '; GRAPH_FACT_MAX_BYTES + 1];
    assert_eq!(
        decode(&big),
        Err(FactError::TooLarge {
            len: GRAPH_FACT_MAX_BYTES + 1
        })
    );
}

#[test]
fn a_quarantine_is_typed_and_never_guesses() {
    let mut fact = fact(FactKind::RocketContextInjected);
    fact.ids = without(
        without(fact.ids, RequiredId::Turn),
        RequiredId::ContextSnapshot,
    );
    let validation = fact.validate();
    assert!(!validation.is_valid());
    assert_eq!(
        validation,
        quarantined(
            vec![RequiredId::Turn, RequiredId::ContextSnapshot],
            QuarantineReason::MissingRequiredId
        )
    );
    // The quarantine reasons are a closed set.
    assert_eq!(
        QuarantineReason::ALL
            .iter()
            .map(|reason| reason.wire())
            .collect::<Vec<_>>(),
        [
            "missing_required_id",
            "subject_mismatch",
            "sequence_mismatch",
            "payload_mismatch",
            "edge_not_allowed",
            "edge_endpoint_mismatch",
            "missing_required_ref",
            "not_canonical_id",
        ]
    );
}

// ------------------------------------------------------------ the outbox body

#[test]
fn an_outbox_fact_is_read_as_its_canonical_body() {
    let fact = fact(FactKind::InferenceUsageRecorded);
    let outbox = outbox(&fact, "fact_seq:42");
    let observed = ObservedFact::from_outbox(&outbox, &store(), T0 + 5).expect("observed");
    assert_eq!(observed.fact, fact);
    assert_eq!(observed.source.store, store());
    assert_eq!(observed.source.cursor, cursor("fact_seq:42"));
    assert_eq!(observed.observed_at_unix_ms, T0 + 5);
    let json = serde_json::to_string(&observed).unwrap();
    assert_eq!(
        serde_json::from_str::<ObservedFact>(&json).unwrap(),
        observed
    );

    // The body is the canonical encoding: the same fact always has the same
    // bytes, and a pretty or reordered body is refused.
    assert_eq!(outbox.body, encode(&fact).unwrap());
    assert_eq!(decode_canonical(&outbox.body), Ok(fact.clone()));
    let mut pretty = outbox.clone();
    pretty.body = serde_json::to_vec_pretty(&fact).unwrap();
    assert_eq!(decode(&pretty.body), Ok(fact.clone()), "a well-formed fact");
    assert_eq!(
        ObservedFact::from_outbox(&pretty, &store(), T0),
        Err(FactError::NotCanonical)
    );
    let mut reordered = outbox.clone();
    let canonical = String::from_utf8(outbox.body.clone()).unwrap();
    let swapped = canonical.replacen(
        r#"{"vocab":1,"kind":"inference.usage.recorded","#,
        r#"{"kind":"inference.usage.recorded","vocab":1,"#,
        1,
    );
    assert_ne!(swapped, canonical);
    reordered.body = swapped.into_bytes();
    assert_eq!(
        ObservedFact::from_outbox(&reordered, &store(), T0),
        Err(FactError::NotCanonical)
    );

    // The body's fact_id is the outbox fact's.
    let mut other = outbox.clone();
    other.fact_id = digest('0');
    assert_eq!(
        ObservedFact::from_outbox(&other, &store(), T0),
        Err(FactError::OutboxFactId {
            outbox: digest('0'),
            body: fact.fact_id.clone(),
        })
    );

    // A body that is not a fact is refused.
    let mut garbage = outbox;
    garbage.body = b"not a fact".to_vec();
    assert!(matches!(
        ObservedFact::from_outbox(&garbage, &store(), T0),
        Err(FactError::Decode { .. })
    ));
}

#[test]
fn an_observed_fact_bounds_its_cursor() {
    let fact = fact(FactKind::PrincipalCreated);
    let at_bound = "c".repeat(OUTBOX_CURSOR_MAX_BYTES);
    assert!(OutboxCursor::new(&at_bound).is_ok());
    assert_eq!(
        OutboxCursor::new(&"c".repeat(OUTBOX_CURSOR_MAX_BYTES + 1)),
        Err(BoundError::TooLong {
            max: 1024,
            len: 1025
        })
    );
    let observed = ObservedFact::from_outbox(&outbox(&fact, &at_bound), &store(), T0).unwrap();
    let good = serde_json::to_value(&observed).unwrap();
    assert!(serde_json::from_value::<ObservedFact>(good.clone()).is_ok());
    for bad in [
        json!("c".repeat(OUTBOX_CURSOR_MAX_BYTES + 1)),
        json!(""),
        json!("a b"),
        json!("a\u{0}b"),
    ] {
        let mut value = good.clone();
        value["source"]["cursor"] = bad.clone();
        assert!(
            serde_json::from_value::<ObservedFact>(value).is_err(),
            "{bad}"
        );
    }
    let mut value = good;
    value["source"]["store"]["owner_epoch"] = json!("one");
    assert!(serde_json::from_value::<ObservedFact>(value).is_err());
}

// ------------------------------------------------------------ inference and money

fn with_payload(kind: FactKind, payload: FactPayload) -> GraphFact {
    let mut fact = fact(kind);
    fact.payload = payload;
    fact
}

fn hold(fact: &GraphFact) -> MoneyHoldPayload {
    match &fact.payload {
        FactPayload::MoneyHold(hold) => hold.clone(),
        other => panic!("not a hold: {other:?}"),
    }
}

#[test]
fn line_costs_have_one_home_in_the_run_receipt() {
    // Throttle's words map onto `LineCost` and its additive words.
    let cases = [
        (
            LineCost::Settled {
                micros: MicroDollars(7),
            },
            json!({"state": "settled", "micros": 7}),
        ),
        (
            LineCost::Estimated {
                micros: MicroDollars(7),
                basis: EstimateBasis::Conservative,
            },
            json!({"state": "estimated", "micros": 7, "basis": "conservative"}),
        ),
        (
            LineCost::Estimated {
                micros: MicroDollars(7),
                basis: EstimateBasis::Held,
            },
            json!({"state": "estimated", "micros": 7, "basis": "held"}),
        ),
        (
            LineCost::Unknown {
                reason: UnknownReason::PendingSettlement,
            },
            json!({"state": "unknown", "reason": "pending_settlement"}),
        ),
    ];
    for (cost, wire) in cases {
        assert_eq!(serde_json::to_value(cost).unwrap(), wire);
        assert_eq!(serde_json::from_value::<LineCost>(wire).unwrap(), cost);
        assert_eq!(cost.amount().is_some(), !cost.is_unknown());
    }
    assert_eq!(
        EstimateBasis::ALL
            .iter()
            .map(|basis| basis.wire())
            .collect::<Vec<_>>(),
        ["list_price", "resource_rate", "conservative", "held"]
    );
    assert_eq!(
        UnknownReason::PendingSettlement.wire(),
        "pending_settlement"
    );
    // The attempt carries the inference port's capacity basis beside it.
    let attempt = to_value(&fact(FactKind::InferenceAttemptRecorded));
    assert_eq!(
        attempt["payload"]["cost"],
        json!({"state": "unknown", "reason": "pending_settlement"})
    );
    assert_eq!(
        attempt["payload"]["capacity"],
        json!({"basis": "paid", "allocated_fee": null, "quota_movement": []})
    );
}

#[test]
fn a_hold_is_store_prefixed_and_follows_its_lifecycle() {
    for kind in [
        FactKind::MoneyHoldPlaced,
        FactKind::MoneyHoldSettled,
        FactKind::MoneyHoldReleased,
    ] {
        assert_eq!(fact(kind).validate(), Validation::Valid, "{kind}");
        // Only the hold itself is required: the legacy sweep has no request,
        // attempt or operation.
        let mut swept = fact(kind);
        swept.ids = FactIds::default();
        swept.refs = BoundedVec::empty();
        assert_eq!(swept.validate(), Validation::Valid, "{kind} with no ids");
        for bad in ["subj-0001", "reservation:", "ledger:42"] {
            let mut wrong = fact(kind);
            wrong.subject = Subject::new(RecordFamily::MoneyHold, bad).unwrap();
            let wrong = rekeyed(wrong);
            assert_eq!(
                wrong.validate(),
                quarantined(vec![], QuarantineReason::SubjectMismatch),
                "{kind} {bad}"
            );
        }
        let mut dispatch = fact(kind);
        dispatch.subject = Subject::new(RecordFamily::MoneyHold, "dispatch:d-9").unwrap();
        assert_eq!(rekeyed(dispatch).validate(), Validation::Valid, "{kind}");
    }
    // A placed hold carries no settlement and no release; a settled one its
    // settlement; a released one its reason.
    let settled = hold(&fact(FactKind::MoneyHoldSettled));
    let released = hold(&fact(FactKind::MoneyHoldReleased));
    for (kind, payload) in [
        (FactKind::MoneyHoldPlaced, settled.clone()),
        (FactKind::MoneyHoldPlaced, released.clone()),
        (
            FactKind::MoneyHoldSettled,
            hold(&fact(FactKind::MoneyHoldPlaced)),
        ),
        (
            FactKind::MoneyHoldReleased,
            hold(&fact(FactKind::MoneyHoldPlaced)),
        ),
    ] {
        let wrong = with_payload(kind, FactPayload::MoneyHold(payload));
        assert_eq!(
            wrong.validate(),
            quarantined(vec![], QuarantineReason::PayloadMismatch),
            "{kind}"
        );
    }
    // A correction is a new revision of the settled fact for the same hold.
    let first = fact(FactKind::MoneyHoldSettled);
    let mut correction = first.clone();
    correction.sequence = Sequence::Revision(Revision(4));
    let mut corrected = hold(&first);
    let settlement = corrected.settlement.as_mut().unwrap();
    settlement.settled = LineCost::Estimated {
        micros: MicroDollars(4_150),
        basis: EstimateBasis::Conservative,
    };
    settlement.finality = Finality::Final;
    correction.payload = FactPayload::MoneyHold(corrected);
    let correction = rekeyed(correction);
    assert_eq!(correction.validate(), Validation::Valid);
    assert_eq!(correction.subject, first.subject);
    assert_ne!(correction.fact_id, first.fact_id);
    // The words are closed.
    assert_eq!(
        Finality::ALL.iter().map(|w| w.wire()).collect::<Vec<_>>(),
        ["provisional", "final"]
    );
    assert_eq!(
        ReleaseReason::ALL
            .iter()
            .map(|w| w.wire())
            .collect::<Vec<_>>(),
        ["released", "expired", "swept"]
    );
    let value = serde_json::to_value(&settled).unwrap();
    assert_eq!(value["settlement"]["finality"], "provisional");
    assert_eq!(value["settlement"]["tariff_revision"], "tariff-2026-11");
    assert_eq!(
        value["settlement"]["settled"],
        json!({"state": "settled", "micros": 4200})
    );
    assert!(value.get("basis").is_none());
    // A settlement is never a held amount.
    let mut held = fact(FactKind::MoneyHoldSettled);
    let mut payload = hold(&held);
    payload.settlement.as_mut().unwrap().settled = LineCost::Estimated {
        micros: MicroDollars(5_000),
        basis: EstimateBasis::Held,
    };
    held.payload = FactPayload::MoneyHold(payload);
    assert!(matches!(held.check(), Err(FactError::Payload(_))));
    assert_eq!(serde_json::to_value(&released).unwrap()["release"], "swept");
}

#[test]
fn an_attempt_is_its_request_and_ordinal() {
    let good = fact(FactKind::InferenceAttemptRecorded);
    assert_eq!(good.subject.id.as_str(), "request-1/a7");
    assert_eq!(good.sequence, Sequence::Occurrence(7));
    assert_eq!(good.validate(), Validation::Valid);
    for (id, ordinal) in [
        ("request-1/a8", 7),
        ("request-2/a7", 7),
        ("request-1/7", 7),
        ("request-1/a0", 0),
    ] {
        let mut wrong = good.clone();
        wrong.subject = Subject::new(RecordFamily::InferenceAttempt, id).unwrap();
        wrong.sequence = Sequence::Occurrence(ordinal);
        let wrong = rekeyed(wrong);
        assert_eq!(
            wrong.validate(),
            quarantined(vec![], QuarantineReason::SubjectMismatch),
            "{id}"
        );
    }
    assert_eq!(inference_attempt_id("req-9", 2), "req-9/a2");
}

#[test]
fn usage_and_cache_facts_carry_no_fact_seq_and_typed_buckets() {
    let usage = to_value(&fact(FactKind::InferenceUsageRecorded));
    assert!(usage["payload"].get("fact_seq").is_none());
    assert_eq!(usage["payload"]["tariff_revision"], "tariff-2026-11");
    let mut with_seq = usage.clone();
    with_seq["payload"]["fact_seq"] = json!(42);
    assert!(from_value(with_seq).is_err(), "fact_seq is refused");

    let cache = to_value(&fact(FactKind::InferenceCacheRecorded));
    assert_eq!(cache["payload"]["read_tokens"], 8);
    assert_eq!(
        cache["payload"]["write"],
        json!([{"lifetime_s": 300, "tokens": 12}, {"lifetime_s": 3600, "tokens": 4}])
    );
    assert!(cache["payload"].get("cached_tokens").is_none());
    // Unknown is null or empty.
    let mut unknown = cache.clone();
    unknown["payload"]["read_tokens"] = json!(null);
    unknown["payload"]["write"] = json!([]);
    assert!(from_value(unknown).is_ok());
    let mut collapsed = cache.clone();
    collapsed["payload"]["cached_tokens"] = json!(8);
    assert!(from_value(collapsed).is_err());
    let mut too_many = cache;
    too_many["payload"]["write"] = Value::Array(vec![
        json!({"lifetime_s": 300, "tokens": 1});
        CACHE_WRITES_MAX + 1
    ]);
    assert!(from_value(too_many).is_err());
}

#[test]
fn a_refused_request_needs_its_request_not_its_operation() {
    let refused = fact(FactKind::InferenceRequestRefused);
    assert_eq!(refused.validate(), Validation::Valid);
    let mut no_operation = refused.clone();
    no_operation.ids = without(no_operation.ids, RequiredId::OperationId);
    assert_eq!(no_operation.validate(), Validation::Valid);
    let mut no_request = refused.clone();
    no_request.ids = without(no_request.ids, RequiredId::Request);
    assert_eq!(
        no_request.validate(),
        quarantined(
            vec![RequiredId::Request],
            QuarantineReason::MissingRequiredId
        )
    );
    let value = to_value(&refused);
    assert_eq!(
        value["payload"],
        json!({"shape": "request_refused", "stage": "admission", "reason": "pool_refused"})
    );
    // A call keeps its request required while its operation is optional.
    let mut call = fact(FactKind::InferenceCallRecorded);
    call.ids = without(call.ids, RequiredId::Request);
    assert_eq!(
        call.validate(),
        quarantined(
            vec![RequiredId::Request],
            QuarantineReason::MissingRequiredId
        )
    );
}

#[test]
fn a_reasoning_fact_carries_the_replay_word_and_no_custody_handle() {
    let artefact = hv_contracts::ident::Opaque::new("art_02").unwrap();
    let words: Vec<(ReplayDisposition, &str)> = vec![
        (
            ReplayDisposition::Sent {
                artefact: artefact.clone(),
            },
            "sent",
        ),
        (
            ReplayDisposition::DroppedUnreadable {
                artefact: artefact.clone(),
            },
            "dropped_unreadable",
        ),
        (
            ReplayDisposition::DroppedPrefixChanged {
                artefact: artefact.clone(),
            },
            "dropped_prefix_changed",
        ),
        (
            ReplayDisposition::DroppedAccountBound {
                artefact: artefact.clone(),
            },
            "dropped_account_bound",
        ),
        (
            ReplayDisposition::DroppedScopeChanged {
                artefact: artefact.clone(),
                artefact_scope: Some("scope-old".to_owned()),
            },
            "dropped_scope_changed",
        ),
        (
            ReplayDisposition::RefusedOpenTurn {
                artefact: artefact.clone(),
            },
            "refused_open_turn",
        ),
    ];
    for (disposition, wire) in &words {
        assert_eq!(ReplayDispositionWord::from(disposition).wire(), *wire);
    }
    assert_eq!(
        ReplayDispositionWord::ALL
            .iter()
            .map(|word| word.wire())
            .collect::<Vec<_>>(),
        [
            "sent",
            "dropped_unreadable",
            "dropped_prefix_changed",
            "dropped_account_bound",
            "dropped_scope_changed",
            "substituted",
            "refused_open_turn",
        ]
    );
    let value = to_value(&fact(FactKind::RocketReasoningReferenced));
    assert_eq!(
        value["payload"],
        json!({"shape": "reasoning", "disposition": "sent", "served_model": "fable"})
    );
    let mut handle = value.clone();
    handle["payload"]["block_ref"] = json!("blk-1");
    assert!(from_value(handle).is_err(), "no custody handle");
    let mut free_word = value;
    free_word["payload"]["disposition"] = json!("carried");
    assert!(from_value(free_word).is_err(), "a closed word");
}

#[test]
fn a_refusal_stage_is_one_of_the_four_route_stages() {
    assert_eq!(
        RequestRefusalStage::ALL
            .iter()
            .map(|stage| stage.wire())
            .collect::<Vec<_>>(),
        ["socket", "admission", "body", "dispatch"]
    );
    let good = to_value(&fact(FactKind::InferenceRequestRefused));
    for stage in ["socket", "admission", "body", "dispatch"] {
        let mut value = good.clone();
        value["payload"]["stage"] = json!(stage);
        let decoded = from_value(value).unwrap();
        assert_eq!(decoded.validate(), Validation::Valid, "{stage}");
    }
    for stage in ["handshake", "Admission", "", "dispatched"] {
        let mut value = good.clone();
        value["payload"]["stage"] = json!(stage);
        assert!(from_value(value).is_err(), "{stage:?}");
    }
    // The reason stays a bounded word.
    let mut value = good;
    value["payload"]["reason"] = json!("any_route_word");
    assert!(from_value(value).is_ok());
}

#[test]
fn the_turn_is_the_engines_id_beside_the_registry_session() {
    let fact = fact(FactKind::RocketContextInjected);
    let ids = serde_json::to_value(&fact.ids).unwrap();
    assert_eq!(ids["turn"], "turn-1");
    assert_eq!(ids["session"], SESSION);
    assert!(
        fact.ids
            .pending
            .iter()
            .all(|pending| pending.home != RequiredId::Turn)
    );
    // A turn under a pending home is refused: it has a typed field.
    let mut pending_turn = fact.clone();
    let mut pending = pending_turn.ids.pending.clone().into_inner();
    pending.push(PendingId {
        home: RequiredId::Turn,
        id: id("turn-1"),
    });
    pending_turn.ids.pending = BoundedVec::new(pending).unwrap();
    assert_eq!(
        pending_turn.check(),
        Err(FactError::TypedHome(RequiredId::Turn))
    );
    // Missing, it is quarantined like any required identity.
    let mut no_turn = fact.clone();
    no_turn.ids.turn = None;
    assert_eq!(
        no_turn.validate(),
        quarantined(vec![RequiredId::Turn], QuarantineReason::MissingRequiredId)
    );
    // The session keeps the registry grammar; the turn is a bounded id.
    let mut value = to_value(&fact);
    value["ids"]["session"] = json!("turn-1");
    assert!(
        from_value(value).is_err(),
        "a session is an rk_ registry id"
    );
    let mut value = to_value(&fact);
    value["ids"]["turn"] = json!("t".repeat(129));
    assert!(from_value(value).is_err(), "a turn is a bounded id");
}

#[test]
fn a_disposition_word_derives_from_the_one_disposition() {
    let accepted = Disposition::Accepted {
        receiver: principal(),
        candidate: git('d'),
        answered_via: None,
    };
    let rejected = Disposition::Rejected {
        receiver: principal(),
        candidate: git('d'),
        reason: RejectReason {
            category: RejectCategory::Incorrect,
            text: None,
        },
        answered_via: None,
    };
    assert_eq!(DispositionWord::from(&accepted), DispositionWord::Accepted);
    assert_eq!(DispositionWord::from(&rejected), DispositionWord::Rejected);
    assert_eq!(
        DispositionWord::ALL
            .iter()
            .map(|word| word.wire())
            .collect::<Vec<_>>(),
        ["accepted", "rejected"]
    );
    // The word is the disposition's own `kind` tag.
    for disposition in [&accepted, &rejected] {
        let kind = serde_json::to_value(disposition).unwrap()["kind"].clone();
        assert_eq!(kind, json!(DispositionWord::from(disposition).wire()));
    }

    // The category is null exactly when accepted.
    let good = fact(FactKind::WorkDispositionRecorded);
    assert_eq!(good.check(), Ok(()));
    for (decision, category, ok) in [
        (DispositionWord::Accepted, None, true),
        (
            DispositionWord::Accepted,
            Some(RejectCategory::Other),
            false,
        ),
        (DispositionWord::Rejected, None, false),
        (
            DispositionWord::Rejected,
            Some(RejectCategory::NeedsRevision),
            true,
        ),
    ] {
        let mut fact = good.clone();
        fact.payload = FactPayload::Disposition(DispositionPayload {
            decision,
            candidate: git('d'),
            category,
        });
        assert_eq!(fact.check().is_ok(), ok, "{decision} {category:?}");
        let bytes = serde_json::to_vec(&fact).unwrap();
        assert_eq!(decode(&bytes).is_ok(), ok, "decode {decision} {category:?}");
    }
}

#[test]
fn a_none_payload_and_a_membership_refuse_extra_or_free_words() {
    let principal_fact = to_value(&fact(FactKind::PrincipalCreated));
    assert_eq!(principal_fact["payload"], json!({"shape": "none"}));
    let mut extra = principal_fact;
    extra["payload"]["note"] = json!("smuggled");
    assert!(from_value(extra).is_err(), "none takes no members");

    let membership = to_value(&fact(FactKind::MembershipAdded));
    assert_eq!(membership["payload"]["role"], "member");
    for role in ["admin", "owner"] {
        let mut value = membership.clone();
        value["payload"]["role"] = json!(role);
        assert!(from_value(value).is_ok(), "{role}");
    }
    let mut value = membership;
    value["payload"]["role"] = json!("superuser");
    assert!(from_value(value).is_err(), "a closed role");
    assert_eq!(MembershipRole::Owner.wire(), "owner");
}

#[test]
fn fact_id_does_not_include_the_store() {
    let fact = fact(FactKind::WorkCommissionAdmitted);
    let identity = canonical_identity(fact.kind, &fact.subject, fact.sequence);
    assert!(!identity.contains("hv-control-1"));
    // The same body read from a restored store, a new incarnation or
    // another cursor is the same fact.
    let first = ObservedFact::from_outbox(&outbox(&fact, "000041"), &store(), T0).unwrap();
    let mut restored_store = store();
    restored_store.incarnation = hv_contracts::ports::store::Generation(2);
    let replayed =
        ObservedFact::from_outbox(&outbox(&fact, "000001"), &restored_store, T0 + 9).unwrap();
    assert_eq!(first.fact.fact_id, replayed.fact.fact_id);
    let docs = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/graph/mod.rs"),
    )
    .unwrap();
    let docs = docs
        .lines()
        .filter_map(|line| line.strip_prefix("//!"))
        .collect::<Vec<_>>()
        .join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    assert!(docs.contains(
        "a restore or a new incarnation of the store must keep the same fact identity so that a replayed fact deduplicates"
    ));
}

// ------------------------------------------------ canonical spellings (C4)

#[test]
fn each_identity_has_one_pinned_spelling() {
    let ids = all_ids();
    let spelled = |key: RequiredId| {
        ids.canonical_subject(key)
            .map(|spelling| spelling.expect("fits").as_str().to_owned())
    };
    assert_eq!(spelled(RequiredId::OperationId).as_deref(), Some(OPERATION));
    assert_eq!(
        spelled(RequiredId::RunAttempt).as_deref(),
        Some("ra-0001#1")
    );
    assert_eq!(spelled(RequiredId::Attempt).as_deref(), Some("at-0001"));
    assert_eq!(
        spelled(RequiredId::Principal).as_deref(),
        Some("person:u-1@org-1")
    );
    assert_eq!(spelled(RequiredId::Session).as_deref(), Some(SESSION));
    assert_eq!(spelled(RequiredId::Turn).as_deref(), Some("turn-1"));
    assert_eq!(spelled(RequiredId::Job).as_deref(), Some("job-0001"));
    assert_eq!(spelled(RequiredId::CatalogRevision), None, "keys no record");
    for home in RequiredId::ALL.iter().copied() {
        if home.is_pending_home() {
            let expected = match home {
                RequiredId::ContextSnapshot => {
                    "sha256:eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"
                        .to_owned()
                }
                RequiredId::ContextItemRevision => "ctxi:item-1@3".to_owned(),
                RequiredId::ContextSpan => "ctxs:item-1@3#byte:0-4".to_owned(),
                RequiredId::ContextView => "ctxv:view-1".to_owned(),
                RequiredId::RecallReceipt => "ctxr:receipt-1".to_owned(),
                RequiredId::AccessScope => "ctxa:scope-class-1".to_owned(),
                _ => format!("{home}-1"),
            };
            assert_eq!(spelled(home), Some(expected), "{home} as is");
        }
        // Every spelling the fixture carries is canonical for its identity.
        if let Some(text) = spelled(home) {
            assert!(is_canonical_spelling(home, &text), "{home}: {text}");
        }
    }
    // An absent identity has no spelling.
    assert_eq!(
        FactIds::default().canonical_subject(RequiredId::Principal),
        None
    );
    // The typed values spell the same through the trait.
    assert_eq!(
        principal().canonical_subject().unwrap().as_str(),
        "person:u-1@org-1"
    );
    assert_eq!(
        principal().canonical_subject().unwrap().as_str(),
        principal().to_string(),
        "the display text when org holds neither % nor @"
    );
}

#[test]
fn a_principal_spelling_carries_kind_id_and_org_unambiguously() {
    let spell =
        |kind, id: &str, org: &str| principal_spelling(&PrincipalRef::new(kind, id, org).unwrap());
    // The kind and the organization both change the spelling.
    let person = spell(PrincipalKind::Person, "u-1", "org-1");
    assert_ne!(person, spell(PrincipalKind::Device, "u-1", "org-1"));
    assert_ne!(person, spell(PrincipalKind::Person, "u-1", "org-2"));
    // `@` and `:` in the id stay; `%` and `@` in the org are escaped, so a
    // split of the same characters between id and org spells differently.
    let lane = PrincipalRef::new(PrincipalKind::LaneAgent, "@hv.graph:lake", "o@x%y").unwrap();
    let text = principal_spelling(&lane);
    assert_eq!(text, "lane_agent:@hv.graph:lake@o%40x%25y");
    assert_eq!(parse_principal_spelling(&text), Some(lane));
    let left = spell(PrincipalKind::Person, "a@b", "c");
    let right = spell(PrincipalKind::Person, "a", "b@c");
    assert_eq!(left, "person:a@b@c");
    assert_eq!(right, "person:a@b%40c");
    assert_ne!(left, right);
    for text in [&left, &right, &person] {
        let back = parse_principal_spelling(text).unwrap();
        assert_eq!(&principal_spelling(&back), text);
        assert!(is_canonical_spelling(RequiredId::Principal, text));
    }
    for bad in [
        "u-1",
        "person:u-1",
        "robot:u-1@org-1",
        "person:@org-1",
        "person:u-1@",
        "person:u-1@org%41",
        "person:u-1@org%4",
        "Person:u-1@org-1",
    ] {
        assert_eq!(parse_principal_spelling(bad), None, "{bad}");
        assert!(!is_canonical_spelling(RequiredId::Principal, bad), "{bad}");
    }
}

#[test]
fn a_spelling_longer_than_an_id_is_refused_never_shortened() {
    let run = Id::new(&"r".repeat(127)).unwrap();
    let attempt = RunAttemptId::new(run, NonZeroU32::new(12).unwrap()).unwrap();
    assert_eq!(
        attempt.canonical_subject(),
        Err(BoundError::TooLong { max: 128, len: 130 })
    );
    let long =
        PrincipalRef::new(PrincipalKind::Person, &"u".repeat(100), &"o".repeat(100)).unwrap();
    assert!(matches!(
        long.canonical_subject(),
        Err(BoundError::TooLong { .. })
    ));
    // A fact keyed by such an identity is quarantined.
    let mut fact = fact(FactKind::WorkRunAttemptStarted);
    fact.ids.run_attempt = Some(attempt);
    assert_eq!(
        fact.validate(),
        quarantined(vec![], QuarantineReason::NotCanonicalId)
    );
}

#[test]
fn typed_spellings_refuse_other_forms() {
    for (key, good, bad) in [
        (
            RequiredId::OperationId,
            OPERATION,
            "01890A5D-AC96-774B-BCCE-B302099A8057",
        ),
        (RequiredId::RunAttempt, "ra-0001#1", "ra-0001#01"),
        (RequiredId::RunAttempt, "ra-0001#1", "ra-0001"),
        (
            RequiredId::Session,
            SESSION,
            "rk_01jc3x9v8q7m5n4p2r1t0w6yza",
        ),
        (RequiredId::Job, "job-0001", "-job"),
        (RequiredId::Principal, "person:u-1@org-1", "u-1"),
    ] {
        assert!(is_canonical_spelling(key, good), "{key}: {good}");
        assert!(!is_canonical_spelling(key, bad), "{key}: {bad}");
    }
    // An identity spelled as is admits any id; the catalogue revision none.
    for key in [
        RequiredId::Attempt,
        RequiredId::Turn,
        RequiredId::Commission,
    ] {
        assert!(is_canonical_spelling(key, "anything-1"), "{key}");
    }
    assert!(!is_canonical_spelling(RequiredId::CatalogRevision, "7"));
}

#[test]
fn ctx_spellings_round_trip_and_refuse_noncanonical_forms() {
    let cases = [
        (
            RequiredId::ContextItemRevision,
            "ctxi:item-1@3",
            "ctxi:item-1@03",
        ),
        (
            RequiredId::ContextSpan,
            "ctxs:item-1@3#byte:0-4",
            "ctxs:item-1@03#byte:0-4",
        ),
        (RequiredId::ContextView, "ctxv:view-1", "ctxv:view 1"),
        (
            RequiredId::RecallReceipt,
            "ctxr:receipt-1",
            "ctxr:receipt 1",
        ),
        (RequiredId::AccessScope, "ctxa:scope-class-1", "ctxa:"),
    ];
    let mut observed = 0;
    for (id, canonical, noncanonical) in cases {
        assert!(is_canonical_spelling(id, canonical), "{id}: {canonical}");
        assert!(
            !is_canonical_spelling(id, noncanonical),
            "{id}: {noncanonical}"
        );
        observed += 1;
    }
    println!("ctx spelling cases observed={observed}");
    assert_eq!(observed, 5);
}

#[test]
fn ctx_payload_unknown_content_field_is_refused() {
    let mut value = to_value(&fact(FactKind::CtxItemRetained));
    value["payload"]["query"] = json!("must not enter GraphLake");
    let refused = from_value(value).is_err();
    println!("ctx payload sabotage refused={refused}");
    assert!(refused, "ctx payload accepted an unknown free-text field");
}

#[test]
fn rocket_injection_accepts_optional_view_provenance() {
    let mut fact = fact(FactKind::RocketContextInjected);
    fact.refs = BoundedVec::new(vec![FactRef {
        edge: EdgeKind::InjectedFrom,
        target: Subject::new(RecordFamily::CtxView, "ctxv:view-1").unwrap(),
    }])
    .unwrap();
    let valid = fact.validate().is_valid();
    println!("injected_from validation valid={valid}");
    assert!(valid);
}

#[test]
fn a_subject_not_spelled_as_its_key_is_quarantined_in_every_keyed_family() {
    let mut families = BTreeSet::new();
    for row in FACT_KINDS {
        let Some(key) = row.subject_key() else {
            continue;
        };
        families.insert(row.family.wire());
        let good = fact(row.kind);
        assert_eq!(good.validate(), Validation::Valid, "{}", row.kind);
        assert_eq!(good.subject.id.as_str(), spelled(key), "{}", row.kind);

        // The fact carries its key, and the subject is spelled otherwise.
        let mut wrong = good.clone();
        wrong.subject.id = Id::new("other-0001").unwrap();
        let wrong = rekeyed(wrong);
        assert_eq!(wrong.check(), Ok(()), "{}", row.kind);
        assert_eq!(
            wrong.validate(),
            quarantined(vec![], QuarantineReason::NotCanonicalId),
            "{}",
            row.kind
        );

        // The fact does not carry its key: an as-is key admits any id, a
        // typed one only its own form.
        if !row.required.contains(&key) {
            let mut bare = wrong.clone();
            bare.ids = without(bare.ids, key);
            let expected = if is_canonical_spelling(key, "other-0001") {
                Validation::Valid
            } else {
                quarantined(vec![], QuarantineReason::NotCanonicalId)
            };
            assert_eq!(bare.validate(), expected, "{} without {key}", row.kind);
            let mut spelled_bare = good.clone();
            spelled_bare.ids = without(spelled_bare.ids, key);
            assert_eq!(
                spelled_bare.validate(),
                Validation::Valid,
                "{} without {key}",
                row.kind
            );
        }
    }
    // Every keyed family that is some kind's subject was exercised.
    let expected: BTreeSet<&str> = RecordFamily::ALL
        .iter()
        .copied()
        .filter(|family| {
            family.keyed_by().is_some() && FACT_KINDS.iter().any(|row| row.family == *family)
        })
        .map(|family| family.wire())
        .collect();
    assert_eq!(families, expected);
    assert_eq!(
        families,
        BTreeSet::from([
            "build.job",
            "ctx.item_revision",
            "ctx.recall",
            "ctx.snapshot",
            "ctx.span",
            "ctx.view",
            "inference.call",
            "lanes.lane",
            "lanes.workspace",
            "principal",
            "rocket.turn",
            "work.attempt",
            "work.commission",
            "work.run_attempt",
        ])
    );
}

#[test]
fn a_ref_target_in_a_keyed_family_is_canonical() {
    let good = fact(FactKind::GrantIssued);
    assert_eq!(good.validate(), Validation::Valid);
    let granted_to = good
        .refs
        .iter()
        .find(|reference| reference.edge == EdgeKind::GrantedTo)
        .expect("the fixture grants to a principal");
    assert_eq!(granted_to.target.id.as_str(), "person:u-1@org-1");
    let mut wrong = good.clone();
    wrong.refs = BoundedVec::new(vec![FactRef {
        edge: EdgeKind::GrantedTo,
        target: Subject::new(RecordFamily::Principal, "u-1").unwrap(),
    }])
    .unwrap();
    assert_eq!(
        wrong.validate(),
        quarantined(vec![], QuarantineReason::NotCanonicalId)
    );
    // A target in a family spelled as is takes any id.
    let mut revised = fact(FactKind::WorkCommissionRevised);
    revised.refs = BoundedVec::new(vec![FactRef {
        edge: EdgeKind::Revises,
        target: Subject::new(RecordFamily::WorkCommission, "cm-0000").unwrap(),
    }])
    .unwrap();
    assert_eq!(revised.validate(), Validation::Valid);
}

// ------------------------------------------------------------ feed gaps (C5)

/// The subject id of [`feed_gap`]: see the test vector below.
const FEED_GAP_VECTOR_ID: &str =
    "sha256:9e34bed4ecbfd999d93ad59667f4cb429cedff3db17159c0ec80bf941b8379f5";

#[test]
fn a_feed_gap_subject_id_is_derived_from_its_source_and_range() {
    let gap = feed_gap();
    // The pinned vector: the SHA-256 of `hv.graph.feed-gap-id/1`, a line
    // break and
    // `{"source":"build_receipts","from":"receipt:100","to":"receipt:180"}`.
    let id = feed_gap_id(&gap.source, gap.from.as_ref(), gap.to.as_ref());
    assert_eq!(id.as_str(), FEED_GAP_VECTOR_ID);
    assert_eq!(FEED_GAP_ID_ENCODING, "hv.graph.feed-gap-id/1");

    // A re-export of the same gap reproduces the subject and the fact_id.
    let first = fact(FactKind::FeedGapRecorded);
    let again = fact(FactKind::FeedGapRecorded);
    assert_eq!(first.subject, gap.subject(GAP_AUTHORITY));
    assert_eq!(first.subject.id, id);
    assert_eq!(first.fact_id, again.fact_id);
    assert_eq!(first.sequence, Sequence::Occurrence(1));

    // Every member of the range moves the id, an absent end included.
    let mut ids = BTreeSet::from([id.clone()]);
    let other = ShortText::new("activation_journal").unwrap();
    let at = |text: &str| Opaque::new(text).unwrap();
    for (source, from, to) in [
        (&other, gap.from.clone(), gap.to.clone()),
        (&gap.source, None, gap.to.clone()),
        (&gap.source, gap.from.clone(), None),
        (&gap.source, None, None),
        (&gap.source, Some(at("receipt:101")), gap.to.clone()),
        // The ends are not interchangeable.
        (&gap.source, gap.to.clone(), gap.from.clone()),
    ] {
        assert!(ids.insert(feed_gap_id(source, from.as_ref(), to.as_ref())));
    }
    // The emitting store's authority scopes the subject, so two owners'
    // equal ranges are two facts.
    let mut service = gap.clone();
    service.families = BoundedVec::new(vec![RecordFamily::WorkJob]).unwrap();
    let service_subject = service.subject(Authority::Service);
    assert_eq!(service_subject.id, id);
    assert_ne!(
        fact_id(
            FactKind::FeedGapRecorded,
            &service_subject,
            Sequence::Occurrence(1)
        ),
        first.fact_id
    );

    // `Subject::new` refuses a family with no authority of its own.
    assert_eq!(
        Subject::new(RecordFamily::FeedGap, id.as_str()),
        Err(FactError::NoFamilyAuthority(RecordFamily::FeedGap))
    );
}

#[test]
fn a_feed_gap_round_trips_with_its_wire_shape() {
    let fact = fact(FactKind::FeedGapRecorded);
    let value = to_value(&fact);
    assert_eq!(value["kind"], json!("feed.gap.recorded"));
    assert_eq!(
        value["subject"],
        json!({
            "authority": "reactor",
            "family": "feed.gap",
            "id": fact.subject.id.as_str(),
        })
    );
    assert_eq!(value["sequence"], json!({"occurrence": 1}));
    assert_eq!(
        value["payload"],
        json!({
            "shape": "feed_gap",
            "source": "build_receipts",
            "from": "receipt:100",
            "to": "receipt:180",
            "reason": "source_pruned",
            "families": ["build.job", "build.artifact"],
        })
    );
    assert_eq!(from_value(value.clone()), Ok(fact.clone()));
    // An absent end is null on the wire, and present.
    let mut open = value.clone();
    open["payload"]["from"] = Value::Null;
    open["subject"]["id"] = json!(
        feed_gap_id(
            &ShortText::new("build_receipts").unwrap(),
            None,
            Some(&Opaque::new("receipt:180").unwrap())
        )
        .as_str()
    );
    let mut open = from_value_unchecked(open);
    open = rekeyed(open);
    assert_eq!(open.check(), Ok(()));
    assert_eq!(open.validate(), Validation::Valid);
    let mut absent = value;
    absent["payload"].as_object_mut().unwrap().remove("from");
    assert!(from_value(absent).is_err());
    assert_eq!(
        FeedGapReason::ALL
            .iter()
            .map(|reason| reason.wire())
            .collect::<Vec<_>>(),
        ["source_pruned", "source_reset", "source_unavailable"]
    );
}

/// `value` decoded without [`GraphFact::check`], so a test can rekey it.
fn from_value_unchecked(value: Value) -> GraphFact {
    serde_json::from_value(value).expect("a graph fact's shape")
}

#[test]
fn a_feed_gap_payload_is_refused_on_decode_unless_it_names_its_own_families() {
    let good = to_value(&fact(FactKind::FeedGapRecorded));
    assert!(from_value(good.clone()).is_ok());

    // No family.
    let mut value = good.clone();
    value["payload"]["families"] = json!([]);
    assert_eq!(
        from_value(value),
        Err(FactError::Payload("a feed gap names at least one family"))
    );
    // A family twice.
    let mut value = good.clone();
    value["payload"]["families"] = json!(["build.job", "build.job"]);
    assert_eq!(
        from_value(value),
        Err(FactError::Payload("a feed gap names a family twice"))
    );
    // A family of another authority than the emitting store's: Reactor
    // reporting the service's commissions, or naming the gap family itself.
    for foreign in ["work.commission", "feed.gap"] {
        let mut value = good.clone();
        value["payload"]["families"] = json!(["build.job", foreign]);
        assert_eq!(
            from_value(value),
            Err(FactError::Payload(
                "a feed gap names a family of another authority than the emitting store's"
            )),
            "{foreign}"
        );
    }
    // An unknown reason, an unknown family, an unknown member.
    for (member, bad) in [
        ("reason", json!("source_deleted")),
        ("reason", json!("unknown")),
        ("families", json!(["build.jobs"])),
        ("source", json!("")),
        ("from", json!("receipt 100")),
    ] {
        let mut value = good.clone();
        value["payload"][member] = bad.clone();
        assert!(from_value(value).is_err(), "{member}: {bad}");
    }
    let mut value = good.clone();
    value["payload"]["records"] = json!(80);
    assert!(from_value(value).is_err());
    // The family list stops at its bound.
    let mut value = good;
    value["payload"]["families"] =
        Value::Array(vec![json!("build.job"); FEED_GAP_FAMILIES_MAX + 1]);
    assert!(from_value(value).is_err());
}

#[test]
fn a_feed_gap_that_contradicts_its_kind_is_quarantined() {
    let good = fact(FactKind::FeedGapRecorded);
    assert_eq!(good.validate(), Validation::Valid);

    // A subject id that is not the gap's derived id.
    let mut wrong = good.clone();
    wrong.subject.id = Id::new("gap-1").unwrap();
    let wrong = rekeyed(wrong);
    assert_eq!(wrong.check(), Ok(()));
    assert_eq!(
        wrong.validate(),
        quarantined(vec![], QuarantineReason::SubjectMismatch)
    );
    // A second occurrence: a re-export is the same fact, never a new one.
    let mut again = good.clone();
    again.sequence = Sequence::Occurrence(2);
    let again = rekeyed(again);
    assert_eq!(
        again.validate(),
        quarantined(vec![], QuarantineReason::SubjectMismatch)
    );
    // A revision where the kind takes an occurrence.
    let mut revised = good.clone();
    revised.sequence = Sequence::Revision(Revision(1));
    let revised = rekeyed(revised);
    assert_eq!(
        revised.validate(),
        quarantined(vec![], QuarantineReason::SequenceMismatch)
    );
    // The projector's journal emits no feed gap (A11): a `graph` subject is
    // refused even when its families are the journal's.
    let mut journal = good.clone();
    let FactPayload::FeedGap(gap) = &mut journal.payload else {
        unreachable!("the fixture is a feed gap")
    };
    gap.families = BoundedVec::new(vec![RecordFamily::GraphSeal]).unwrap();
    journal.subject.authority = Authority::Graph;
    let journal = rekeyed(journal);
    assert_eq!(journal.check(), Ok(()));
    assert_eq!(
        journal.validate(),
        quarantined(vec![], QuarantineReason::SubjectMismatch)
    );
    // Another kind's payload on the gap kind, and the gap payload on another
    // kind.
    let mut other = good.clone();
    other.payload = FactPayload::None {};
    assert_eq!(
        other.validate(),
        quarantined(vec![], QuarantineReason::PayloadMismatch)
    );
    let mut misplaced = fact(FactKind::BuildJobEnded);
    misplaced.payload = FactPayload::FeedGap(feed_gap());
    assert_eq!(misplaced.check(), Ok(()));
    assert_eq!(
        misplaced.validate(),
        quarantined(vec![], QuarantineReason::PayloadMismatch)
    );
    // A gap with no identities at all is valid: it requires none.
    let mut bare = good;
    bare.ids = FactIds::default();
    assert_eq!(bare.validate(), Validation::Valid);
}
