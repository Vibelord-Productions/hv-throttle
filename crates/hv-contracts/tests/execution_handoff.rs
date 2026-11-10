//! Execution handoff fixtures and pure sequence rules. No runtime or transport.

use hv_contracts::ident::{
    BoundedVec, Generation, Limit, NAME_MAX_BYTES, OPAQUE_MAX_BYTES, Opaque,
};
use hv_contracts::ports::execution::ExecutorId;
use hv_contracts::ports::execution::handoff::{
    CLAIM_ITEMS_MAX, ClaimItem, ClaimRefusal, ClaimRefusalCode, ClaimRequest, ClaimResponse,
    ClaimWait, ControlResult, ExecutionFence, LIST_MAX, PAYLOAD_MAX_BYTES, Report, ReportAck,
    ReportClass, ReportObservation, ReportRefusal, STRING_MAX_BYTES, WAIT_MAX_MS, classify,
};
use hv_contracts::ports::store::OwnerEpoch;
use hv_contracts::ports::work::{AttemptId, AttemptSpec, AttemptStatus};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

const REQUESTS: &str = include_str!("fixtures/execution_handoff/requests.json");
const RESPONSES: &str = include_str!("fixtures/execution_handoff/responses.json");
const REPORTS: &str = include_str!("fixtures/execution_handoff/reports.json");
const ACKS: &str = include_str!("fixtures/execution_handoff/acks.json");
const SPEC: &str = include_str!("fixtures/execution_handoff/spec.json");
const REFUSALS: &str = include_str!("fixtures/execution_handoff/refusals.json");
const CLAIM_REFUSALS: &str = include_str!("fixtures/execution_handoff/claim_refusals.json");
const CLAIM_REFUSAL_REFUSALS: &str =
    include_str!("fixtures/execution_handoff/claim_refusal_refusals.json");

fn round_trip<T: DeserializeOwned + Serialize>(fixture: &str) {
    let value: T = serde_json::from_str(fixture).expect("positive fixture decodes");
    assert_eq!(serde_json::to_string(&value).unwrap(), fixture);
}

#[test]
fn every_message_fixture_round_trips_byte_for_byte() {
    round_trip::<Vec<ClaimRequest>>(REQUESTS);
    round_trip::<Vec<ClaimResponse>>(RESPONSES);
    round_trip::<Vec<Report>>(REPORTS);
    round_trip::<Vec<ReportAck>>(ACKS);
    round_trip::<AttemptSpec>(SPEC);
    round_trip::<Vec<ClaimRefusal>>(CLAIM_REFUSALS);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClaimRefusalFixture {
    name: String,
    document: Value,
}

#[test]
fn claim_refusal_fixtures_reject_invalid_code_epoch_pairs() {
    let fixtures: Vec<ClaimRefusalFixture> = serde_json::from_str(CLAIM_REFUSAL_REFUSALS).unwrap();
    assert_eq!(fixtures.len(), 5);
    for fixture in fixtures {
        serde_json::from_value::<ClaimRefusal>(fixture.document).expect_err(&fixture.name);
    }
}

#[test]
fn claim_refusal_codes_have_their_closed_wire_words() {
    for (code, word) in [
        (ClaimRefusalCode::StaleFence, "stale_fence"),
        (ClaimRefusalCode::ForeignExecutor, "foreign_executor"),
    ] {
        assert_eq!(serde_json::to_value(code).unwrap(), word);
        assert_eq!(
            serde_json::from_value::<ClaimRefusalCode>(json!(word)).unwrap(),
            code
        );
    }
    assert!(serde_json::from_str::<ClaimRefusalCode>("\"future\"").is_err());
    assert!(ClaimRefusal::new(ClaimRefusalCode::StaleFence, None).is_err());
    assert!(ClaimRefusal::new(ClaimRefusalCode::ForeignExecutor, Some(OwnerEpoch(8))).is_err());
}

#[test]
fn complete_attempt_spec_survives_claim_round_trip() {
    let expected: AttemptSpec = serde_json::from_str(SPEC).unwrap();
    let responses: Vec<ClaimResponse> = serde_json::from_str(RESPONSES).unwrap();
    let ClaimItem::Dispatch {
        attempt_id,
        fence,
        spec,
    } = &responses[1].items[0]
    else {
        panic!("fixture includes a dispatch");
    };
    assert_eq!(spec, &expected);
    assert_eq!(spec.verified_payload(), expected.verified_payload());
    assert!(spec.verified_payload().is_ok());
    assert_eq!(attempt_id.0, "attempt-1");
    assert_eq!(fence.owner_epoch, OwnerEpoch(7));
    assert_eq!(fence.dispatch_generation, Generation(3));
    assert_eq!(fence.executor_id.as_str(), "ledger-1");
    assert!(spec.payload.is_some() && spec.footprint.is_some() && spec.context.is_some());
    assert!(spec.descriptor.is_some() && spec.approval.is_some());
    assert!(!spec.env_refs.is_empty());
    let encoded = serde_json::to_string(&responses[1]).unwrap();
    let decoded: ClaimResponse = serde_json::from_str(&encoded).unwrap();
    assert_eq!(decoded, responses[1]);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalFixtures {
    bases: Vec<Value>,
    cases: Vec<RefusalCase>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RefusalCase {
    name: String,
    message: String,
    base: usize,
    path: Vec<Value>,
    op: String,
    value: Option<Value>,
    count: Option<usize>,
}

fn at<'a>(mut value: &'a mut Value, path: &[Value]) -> &'a mut Value {
    for step in path {
        value = match step {
            Value::String(name) => &mut value[name],
            Value::Number(index) => &mut value[usize::try_from(index.as_u64().unwrap()).unwrap()],
            _ => panic!("fixture path contains only member names and indices"),
        };
    }
    value
}

// Fill two existing text members to an exact aggregate compact JSON byte size.
// Two members make the aggregate cap independent of the per-string cap.
fn fill_aggregate(value: &mut Value, paths: &Value, bytes: usize) {
    let paths = paths.as_array().unwrap();
    let first = paths[0].as_array().unwrap();
    let second = paths[1].as_array().unwrap();
    *at(value, first) = Value::String("x".repeat(STRING_MAX_BYTES));
    *at(value, second) = Value::String(String::new());
    let remaining = bytes
        .checked_sub(serde_json::to_vec(value).unwrap().len())
        .unwrap();
    assert!(remaining <= STRING_MAX_BYTES);
    *at(value, second) = Value::String("y".repeat(remaining));
    assert_eq!(serde_json::to_vec(value).unwrap().len(), bytes);
}

fn materialize(case: &RefusalCase, bases: &[Value]) -> Value {
    let mut value = bases[case.base].clone();
    if case.op == "remove" {
        let (last, parent) = case.path.split_last().unwrap();
        at(&mut value, parent)
            .as_object_mut()
            .unwrap()
            .remove(last.as_str().unwrap());
        return value;
    }
    let target = at(&mut value, &case.path);
    match case.op.as_str() {
        "set" => *target = case.value.clone().unwrap(),
        "null" => *target = Value::Null,
        "insert" => target
            .as_object_mut()
            .unwrap()
            .extend(case.value.as_ref().unwrap().as_object().unwrap().clone()),
        "string" => {
            *target = Value::String(
                case.value
                    .as_ref()
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .repeat(case.count.unwrap()),
            )
        }
        "repeat" => *target = Value::Array(vec![case.value.clone().unwrap(); case.count.unwrap()]),
        "nest" => {
            *target = case.value.clone().unwrap();
            for _ in 0..case.count.unwrap() {
                *target = json!([target.take()]);
            }
        }
        "object" => {
            *target = Value::Object(
                (0..case.count.unwrap())
                    .map(|i| (format!("field_{i}"), Value::Null))
                    .collect(),
            )
        }
        "aggregate" => fill_aggregate(target, case.value.as_ref().unwrap(), case.count.unwrap()),
        _ => panic!("unknown fixture operation"),
    }
    value
}

fn decode(message: &str, value: &Value) -> Result<(), serde_json::Error> {
    // Use the byte decoder, not only Value's deserializer, for each refusal.
    let bytes = serde_json::to_vec(value).unwrap();
    match message {
        "request" => serde_json::from_slice::<ClaimRequest>(&bytes).map(|_| ()),
        "response" => serde_json::from_slice::<ClaimResponse>(&bytes).map(|_| ()),
        "report" => serde_json::from_slice::<Report>(&bytes).map(|_| ()),
        "ack" => serde_json::from_slice::<ReportAck>(&bytes).map(|_| ()),
        _ => panic!("unknown fixture message"),
    }
}

#[test]
fn refusal_fixtures_reject_unknown_missing_and_over_bound_values() {
    let fixtures: RefusalFixtures = serde_json::from_str(REFUSALS).unwrap();
    assert_eq!(fixtures.cases.len(), 140);
    for case in fixtures.cases {
        decode(&case.message, &fixtures.bases[case.base])
            .unwrap_or_else(|e| panic!("{} base: {e}", case.name));
        let document = materialize(&case, &fixtures.bases);
        let error = decode(&case.message, &document)
            .expect_err(&case.name)
            .to_string();
        let expected = match case.op.as_str() {
            "aggregate" => Some("payload exceeds byte bound"),
            "nest" => Some("payload exceeds depth bound"),
            "object" => Some("object exceeds field bound"),
            _ => None,
        };
        if let Some(expected) = expected {
            assert!(error.contains(expected), "{}: {error}", case.name);
        }
    }
}

#[test]
fn exact_bound_values_are_accepted_and_encoding_enforces_them_too() {
    let request = ClaimRequest {
        executor_id: ExecutorId::new(&"e".repeat(NAME_MAX_BYTES)).unwrap(),
        owner_epoch: OwnerEpoch(u64::MAX),
        cursor: Some(Opaque::new(&"c".repeat(OPAQUE_MAX_BYTES)).unwrap()),
        max_attempts: Limit::new(u32::try_from(CLAIM_ITEMS_MAX).unwrap()).unwrap(),
        wait_ms: ClaimWait::new(WAIT_MAX_MS).unwrap(),
    };
    let bytes = serde_json::to_vec(&request).unwrap();
    assert_eq!(
        serde_json::from_slice::<ClaimRequest>(&bytes).unwrap(),
        request
    );
    assert_eq!(request.wait_ms.get(), WAIT_MAX_MS);
    assert!(ClaimWait::new(WAIT_MAX_MS + 1).is_err());
    assert!(Limit::<CLAIM_ITEMS_MAX>::new(0).is_err());

    let mut responses: Vec<ClaimResponse> = serde_json::from_str(RESPONSES).unwrap();
    let reconcile = responses[1].items[4].clone();
    responses[0].items = BoundedVec::new(vec![reconcile; CLAIM_ITEMS_MAX]).unwrap();
    round_trip::<ClaimResponse>(&serde_json::to_string(&responses[0]).unwrap());

    let fixtures: RefusalFixtures = serde_json::from_str(REFUSALS).unwrap();
    for mut case in fixtures
        .cases
        .into_iter()
        .filter(|case| case.op == "aggregate")
    {
        case.count = Some(PAYLOAD_MAX_BYTES);
        let document = materialize(&case, &fixtures.bases);
        decode(&case.message, &document).expect("exact aggregate bound");
        if case.message == "response" {
            let mut response: ClaimResponse = serde_json::from_value(document).unwrap();
            serde_json::to_vec(&response).expect("exact aggregate encodes");
            let mut items = response.items.into_inner();
            let ClaimItem::Dispatch { spec, .. } = &mut items[0] else {
                panic!("dispatch");
            };
            spec.call_id.push('x');
            let over = ClaimResponse {
                items: BoundedVec::new(items.clone()).unwrap(),
                next_cursor: response.next_cursor.clone(),
            };
            assert!(
                serde_json::to_vec(&over).is_err(),
                "aggregate encoding bound"
            );
            let ClaimItem::Dispatch { spec, .. } = &mut items[0] else {
                panic!("dispatch");
            };
            spec.call_id.pop();
            spec.payload = None;
            spec.command = "x".repeat(STRING_MAX_BYTES + 1);
            response.items = BoundedVec::new(items).unwrap();
            assert!(serde_json::to_vec(&response).is_err());
        } else {
            let mut report: Report = serde_json::from_value(document).unwrap();
            serde_json::to_vec(&report).expect("exact aggregate encodes");
            let ReportObservation::Status {
                status: AttemptStatus::Completed { duration_ms, .. },
            } = &mut report.observation
            else {
                panic!("completed report");
            };
            *duration_ms = 42_000;
            assert!(
                serde_json::to_vec(&report).is_err(),
                "aggregate encoding bound"
            );
        }
    }

    let mut reports: Vec<Report> = serde_json::from_str(REPORTS).unwrap();
    reports[0].attempt_id = AttemptId("a".repeat(128));
    round_trip::<Report>(&serde_json::to_string(&reports[0]).unwrap());
    reports[0].attempt_id.0.push('a');
    assert!(serde_json::to_vec(&reports[0]).is_err());

    let mut response = responses.pop().unwrap();
    let mut items = response.items.into_inner();
    let ClaimItem::Dispatch { spec, .. } = &mut items[0] else {
        panic!("dispatch");
    };
    spec.footprint.as_mut().unwrap().reads = vec!["path".into(); LIST_MAX];
    response.items = BoundedVec::new(items).unwrap();
    let bytes = serde_json::to_vec(&response).unwrap();
    assert_eq!(
        serde_json::from_slice::<ClaimResponse>(&bytes).unwrap(),
        response
    );
}

#[test]
fn duplicate_stale_and_conflicting_reports_never_advance() {
    let reports: Vec<Report> = serde_json::from_str(REPORTS).unwrap();
    let mut last = reports[0].clone();
    last.seq = 7;
    assert_eq!(classify(None, &last), ReportClass::Advance);
    assert_eq!(classify(Some(&last), &last), ReportClass::Duplicate);
    let mut incoming = last.clone();
    incoming.seq = 8;
    assert_eq!(classify(Some(&last), &incoming), ReportClass::Advance);
    incoming.seq = 6;
    assert_eq!(classify(Some(&last), &incoming), ReportClass::Stale);
    incoming.observation = ReportObservation::Status {
        status: AttemptStatus::Unknown,
    };
    assert_eq!(classify(Some(&last), &incoming), ReportClass::Stale);
    incoming.seq = 7;
    assert_eq!(
        classify(Some(&last), &incoming),
        ReportClass::Refused(ReportRefusal::SequenceConflict)
    );
    incoming = last.clone();
    incoming.attempt_id = AttemptId("another-attempt".into());
    assert_eq!(
        classify(Some(&last), &incoming),
        ReportClass::Refused(ReportRefusal::UnknownAttempt)
    );
    for fence in [
        ExecutionFence {
            owner_epoch: OwnerEpoch(8),
            ..last.fence.clone()
        },
        ExecutionFence {
            executor_id: ExecutorId::new("another-ledger").unwrap(),
            ..last.fence.clone()
        },
        ExecutionFence {
            dispatch_generation: Generation(4),
            ..last.fence.clone()
        },
    ] {
        incoming = last.clone();
        incoming.fence = fence;
        for seq in [6, 7, 8] {
            incoming.seq = seq;
            assert_eq!(
                classify(Some(&last), &incoming),
                ReportClass::Refused(ReportRefusal::StaleFence)
            );
        }
    }
    last.seq = u64::MAX;
    assert_eq!(classify(Some(&last), &last), ReportClass::Duplicate);
    incoming = last.clone();
    incoming.seq = 0;
    assert_eq!(classify(Some(&last), &incoming), ReportClass::Stale);
}

fn check_names(value: &Value) {
    match value {
        Value::Object(fields) => {
            for (name, value) in fields {
                let lower = name.to_ascii_lowercase();
                if ["token", "secret", "bearer", "password", "key"]
                    .iter()
                    .any(|word| lower.contains(word))
                {
                    // Existing ElicitationField metadata. It cannot contain a value.
                    assert_eq!(name, "secret", "credential-shaped field: {name}");
                    assert!(value.is_boolean(), "secret is classification metadata only");
                    assert!(
                        fields.contains_key("name")
                            && fields.contains_key("label")
                            && fields.contains_key("required")
                    );
                }
                check_names(value);
            }
        }
        Value::Array(items) => {
            for item in items {
                check_names(item);
            }
        }
        _ => {}
    }
}

#[test]
fn every_serialized_fixture_contains_only_credential_references() {
    for fixture in [
        REQUESTS,
        RESPONSES,
        REPORTS,
        ACKS,
        SPEC,
        REFUSALS,
        CLAIM_REFUSALS,
        CLAIM_REFUSAL_REFUSALS,
    ] {
        let value: Value = serde_json::from_str(fixture).unwrap();
        let serialized = serde_json::to_string(&value).unwrap();
        check_names(&serde_json::from_str(&serialized).unwrap());
    }
    // Also inspect typed serialization; derived fields cannot bypass the check.
    check_names(
        &serde_json::to_value(serde_json::from_str::<Vec<ClaimResponse>>(RESPONSES).unwrap())
            .unwrap(),
    );
    check_names(
        &serde_json::to_value(serde_json::from_str::<Vec<Report>>(REPORTS).unwrap()).unwrap(),
    );
    let fixtures: RefusalFixtures = serde_json::from_str(REFUSALS).unwrap();
    for case in fixtures.cases {
        check_names(&materialize(&case, &fixtures.bases));
    }
}

#[test]
fn closed_words_and_optional_members_have_one_spelling() {
    for (refusal, word) in [
        (ReportRefusal::StaleFence, "stale_fence"),
        (ReportRefusal::UnknownAttempt, "unknown_attempt"),
        (ReportRefusal::SequenceConflict, "sequence_conflict"),
    ] {
        assert_eq!(serde_json::to_value(refusal).unwrap(), word);
        assert_eq!(
            serde_json::from_value::<ReportRefusal>(json!(word)).unwrap(),
            refusal
        );
    }
    assert!(serde_json::from_str::<ReportRefusal>("\"future\"").is_err());
    assert!(serde_json::from_str::<ControlResult>("\"future\"").is_err());
    let requests: Vec<ClaimRequest> = serde_json::from_str(REQUESTS).unwrap();
    assert!(requests[0].cursor.is_none());
    assert!(
        !serde_json::to_value(&requests[0])
            .unwrap()
            .as_object()
            .unwrap()
            .contains_key("cursor")
    );
    let acks: Vec<ReportAck> = serde_json::from_str(ACKS).unwrap();
    assert_eq!(acks[0].highest_seq, Some(0));
    assert!(acks[2].highest_seq.is_none());
}

#[test]
fn repeated_fields_are_refused_in_envelopes_and_nested_payloads() {
    let duplicate = r#"{"executor_id":"ledger-1","executor_id":"ledger-1","owner_epoch":7,"max_attempts":1,"wait_ms":0}"#;
    assert!(serde_json::from_str::<ClaimRequest>(duplicate).is_err());
    let responses: Vec<ClaimResponse> = serde_json::from_str(RESPONSES).unwrap();
    let encoded = serde_json::to_string(&responses[1]).unwrap();
    let duplicate = encoded.replacen("\"call_id\":", "\"call_id\":\"duplicate\",\"call_id\":", 1);
    assert!(serde_json::from_str::<ClaimResponse>(&duplicate).is_err());
}
