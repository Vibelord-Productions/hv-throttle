//! The `GraphFact` envelope (`hv-contracts::graph::fact`, L23, HV-47):
//! `fact_id` is a deterministic digest of the canonical identity with fixed
//! test vectors, the wire form is pinned, every kind's fact round-trips and
//! validates, a fact missing any required identity is quarantined with that
//! identity named, contradictions are quarantined, and malformed or
//! out-of-bound facts are refused.

mod graph_fixtures;

use graph_fixtures::*;
use hv_contracts::graph::fact::*;
use hv_contracts::graph::vocab::*;
use hv_contracts::ident::{BoundError, BoundedVec, OperationId, Revision};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::store::{OUTBOX_CURSOR_MAX_BYTES, OutboxCursor};
use hv_contracts::ports::work::AttemptId;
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
        r#""session":null,"catalog_revision":null,"job":null,"pending":[]},"#,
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
    fact.payload = FactPayload::None;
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

    // Money is an exact integer, never a float, and an unknown cost has no
    // amount.
    let mut value = good.clone();
    value["payload"]["cost"] = json!({"basis": "known", "amount": 1.5});
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["payload"]["cost"] = json!({"basis": "unknown", "amount": 0});
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["payload"]["cost"] = json!({"basis": "pending", "amount": 5});
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["payload"]["cost"] = json!({"basis": "known"});
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["payload"]["cost"] = json!({"basis": "known", "amount": 0, "currency": "usd"});
    assert!(from_value(value).is_err());
    let mut value = good.clone();
    value["payload"]["cost"] = json!({"basis": "pending"});
    assert!(from_value(value).is_ok());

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
    fact.ids = without(without(fact.ids, RequiredId::Turn), RequiredId::Manifest);
    let validation = fact.validate();
    assert!(!validation.is_valid());
    assert_eq!(
        validation,
        quarantined(
            vec![RequiredId::Turn, RequiredId::Manifest],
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
