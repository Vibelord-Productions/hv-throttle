//! The two execution hand-over frames of the Work socket (VIBE-3192):
//! `work/execution_claim` and `work/execution_report`, written by the
//! protocol's writer and read by its strict reader with every form of the
//! hop documents they carry. The documents themselves are pinned in
//! `execution_handoff.rs`; this file pins the envelope around them: the
//! request frames, the answer that is "claimed" or "refused", the
//! acknowledgement, and the envelope's `unavailable`.
//!
//! The protocol's strict reader does not reach inside an object that carries
//! its tag as one of its own members (the claim answer, a claim item, a
//! report's observation). The last tests here are the fence for that: every
//! document the hop's own fixtures refuse is refused inside the frame that
//! carries it, after its base document read in the same frame.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{self as app, Message, Request, Response};
use hv_contracts::ident::{BoundedVec, Generation, Limit, Opaque};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::execution::ExecutorId;
use hv_contracts::ports::execution::handoff::{
    CLAIM_ITEMS_MAX, ClaimItem, ClaimRefusal, ClaimRefusalCode, ClaimRequest, ClaimResponse,
    ClaimWait, ControlResult, ExecutionFence, Report, ReportAck, ReportObservation, ReportRefusal,
    STRING_MAX_BYTES,
};
use hv_contracts::ports::store::OwnerEpoch;
use hv_contracts::ports::work::wire::{
    ClaimAnswer, WorkExecutionClaimRequest, WorkExecutionReportRequest, WorkReply,
};
use hv_contracts::ports::work::{AttemptControl, AttemptId, AttemptSpec, AttemptStatus, WorkError};
use hv_contracts::tools::effect::IsolationMechanism;
use hv_contracts::tools::result::{ElicitationAnswer, ElicitationValue};
use serde_json::Value;

/// The hop's refusal fixtures, the ones `execution_handoff.rs` reads.
const REFUSALS: &str = include_str!("fixtures/execution_handoff/refusals.json");
const CLAIM_REFUSAL_REFUSALS: &str =
    include_str!("fixtures/execution_handoff/claim_refusal_refusals.json");

/// The whole frame's bound in these tests: above the hop's payload bound.
const BOUND: usize = 512 * 1024;

fn fence() -> ExecutionFence {
    ExecutionFence {
        owner_epoch: OwnerEpoch::FIRST,
        executor_id: ExecutorId::new("session-ledger-1").expect("an executor id"),
        dispatch_generation: Generation(1),
    }
}

fn attempt() -> AttemptId {
    AttemptId("attempt-1".to_owned())
}

fn spec() -> AttemptSpec {
    serde_json::from_str(include_str!("fixtures/execution_handoff/spec.json"))
        .expect("the execution spec fixture decodes")
}

fn claim_request(cursor: Option<&str>) -> ClaimRequest {
    ClaimRequest {
        executor_id: ExecutorId::new("session-ledger-1").expect("an executor id"),
        owner_epoch: OwnerEpoch::FIRST,
        cursor: cursor.map(|cursor| Opaque::new(cursor).expect("a cursor")),
        max_attempts: Limit::new(8).expect("the claim limit"),
        wait_ms: ClaimWait::new(0).expect("the wait"),
    }
}

fn claim(cursor: Option<&str>) -> Message {
    let request = claim_request(cursor);
    let params = app::Params::WorkExecutionClaim(WorkExecutionClaimRequest { request });
    Message::Request(Request::new(7, params))
}

fn the_report(seq: u64, observation: ReportObservation) -> Report {
    Report {
        attempt_id: attempt(),
        fence: fence(),
        seq,
        observation,
    }
}

fn report(seq: u64, observation: ReportObservation) -> Message {
    let report = the_report(seq, observation);
    let body = Box::new(WorkExecutionReportRequest { report });
    Message::Request(Request::new(8, app::Params::WorkExecutionReport(body)))
}

fn claim_answer(reply: WorkReply<ClaimAnswer>) -> Message {
    Message::Response(Response::new(7, app::ResultBody::WorkExecutionClaim(reply)))
}

fn report_answer(reply: WorkReply<ReportAck>) -> Message {
    Message::Response(Response::new(
        8,
        app::ResultBody::WorkExecutionReport(reply),
    ))
}

fn written(message: &Message) -> String {
    let bytes = app::codec::encode(message, BOUND).expect("the frame encodes");
    String::from_utf8(bytes).expect("json")
}

fn reads_as_written(message: &Message) {
    let text = written(message);
    let read = app::codec::decode(text.as_bytes(), BOUND);
    assert_eq!(
        read.as_ref().ok(),
        Some(message),
        "OBSERVED {read:?} for {text}; EXPECTED the frame read as written"
    );
}

fn completed() -> AttemptStatus {
    AttemptStatus::Completed {
        exit_code: 0,
        output: "after\n".to_owned(),
        truncated: false,
        duration_ms: 12,
        structured: None,
        artifact: None,
        preimage: None,
        postimage: None,
    }
}

fn failed() -> AttemptStatus {
    AttemptStatus::Failed {
        reason: "sandbox_unavailable".to_owned(),
        code: None,
    }
}

#[test]
fn a_claim_request_frame_reads_with_and_without_a_cursor() {
    reads_as_written(&claim(None));
    reads_as_written(&claim(Some("reconcile:attempt-1")));
    let text = written(&claim(None));
    let frame: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(frame["method"], "work/execution_claim", "{text}");
    assert_eq!(
        frame["params"]["body"]["request"]["executor_id"], "session-ledger-1",
        "OBSERVED {text}; EXPECTED the hop's claim request as the one member of the body"
    );
}

#[test]
fn a_report_request_frame_reads_every_observation() {
    let observations = [
        ReportObservation::Taken {
            isolation: IsolationMechanism::None,
        },
        ReportObservation::Status {
            status: AttemptStatus::Running,
        },
        ReportObservation::Status {
            status: completed(),
        },
        ReportObservation::Status { status: failed() },
        ReportObservation::Status {
            status: AttemptStatus::Unknown,
        },
        ReportObservation::NotHeld {},
        ReportObservation::ControlResult {
            result: ControlResult::Accepted,
        },
        ReportObservation::ControlResult {
            result: ControlResult::Refused,
        },
        ReportObservation::ControlResult {
            result: ControlResult::Unavailable,
        },
    ];
    for (seq, observation) in (1u64..).zip(observations) {
        reads_as_written(&report(seq, observation));
    }
}

#[test]
fn a_claimed_answer_frame_reads_a_dispatch_two_controls_and_a_reconcile() {
    let answer = ElicitationAnswer::Accept {
        values: vec![ElicitationValue {
            name: "project".to_owned(),
            value: "rocket".to_owned(),
        }],
    };
    let response = ClaimResponse {
        items: BoundedVec::new(vec![
            ClaimItem::Reconcile {
                attempt_id: attempt(),
                fence: fence(),
            },
            ClaimItem::Control {
                attempt_id: attempt(),
                fence: fence(),
                control: AttemptControl::Cancel,
            },
            ClaimItem::Control {
                attempt_id: attempt(),
                fence: fence(),
                control: AttemptControl::Answer(answer),
            },
            ClaimItem::Dispatch {
                attempt_id: attempt(),
                fence: fence(),
                spec: spec(),
            },
        ])
        .expect("the claim items fit"),
        next_cursor: Opaque::new("reconcile:done").expect("a cursor"),
    };
    let message = claim_answer(WorkReply::Ok {
        value: ClaimAnswer::Claimed { response },
    });
    reads_as_written(&message);
    let text = written(&message);
    let frame: serde_json::Value = serde_json::from_str(&text).expect("json");
    assert_eq!(
        frame["result"]["body"]["body"]["value"]["kind"], "claimed",
        "OBSERVED {text}; EXPECTED the answer tagged by a string kind"
    );
}

#[test]
fn a_refused_answer_frame_reads_both_refusal_codes() {
    let stale = ClaimRefusal::new(ClaimRefusalCode::StaleFence, Some(OwnerEpoch::FIRST));
    let foreign = ClaimRefusal::new(ClaimRefusalCode::ForeignExecutor, None);
    for refusal in [stale, foreign] {
        let refusal = refusal.expect("a well-formed refusal");
        let message = claim_answer(WorkReply::Ok {
            value: ClaimAnswer::Refused { refusal },
        });
        reads_as_written(&message);
        let text = written(&message);
        let frame: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(
            frame["result"]["body"]["body"]["value"]["kind"], "refused",
            "OBSERVED {text}; EXPECTED the answer tagged by a string kind"
        );
    }
}

#[test]
fn a_report_acknowledgement_frame_reads_a_sequence_and_each_refusal() {
    let accepted = ReportAck {
        attempt_id: attempt(),
        fence: fence(),
        highest_seq: Some(4),
        refusal: None,
    };
    reads_as_written(&report_answer(WorkReply::Ok {
        value: accepted.clone(),
    }));
    for refusal in [
        ReportRefusal::StaleFence,
        ReportRefusal::UnknownAttempt,
        ReportRefusal::SequenceConflict,
    ] {
        let refused = ReportAck {
            highest_seq: None,
            refusal: Some(refusal),
            ..accepted.clone()
        };
        reads_as_written(&report_answer(WorkReply::Ok { value: refused }));
    }
}

/// A holder whose store cannot answer now sends no hop document: both
/// replies are the envelope's error.
#[test]
fn a_store_that_cannot_answer_is_the_envelopes_unavailable() {
    let claim = claim_answer(WorkReply::Error {
        error: WorkError::Unavailable,
    });
    let report = report_answer(WorkReply::Error {
        error: WorkError::Unavailable,
    });
    for message in [claim, report] {
        reads_as_written(&message);
        let text = written(&message);
        let frame: serde_json::Value = serde_json::from_str(&text).expect("json");
        assert_eq!(frame["result"]["body"]["kind"], "error", "{text}");
    }
}

/// The answer's kind is one of two words; another is refused by the reader.
#[test]
fn an_answer_of_another_kind_is_refused() {
    let refusal = ClaimRefusal::new(ClaimRefusalCode::ForeignExecutor, None).expect("a refusal");
    let text = written(&claim_answer(WorkReply::Ok {
        value: ClaimAnswer::Refused { refusal },
    }));
    let from = r#""kind":"refused""#;
    assert_eq!(text.matches(from).count(), 1, "{from} in {text}");
    let edited = text.replacen(from, r#""kind":"granted""#, 1);
    let read = app::codec::decode(edited.as_bytes(), BOUND);
    assert!(
        read.is_err(),
        "OBSERVED {read:?} for {edited}; EXPECTED an answer of an unknown kind refused"
    );
}

/// The two methods are Work port methods with a capability word of their
/// own, which `work/*` does not grant.
#[test]
fn the_two_methods_have_their_own_capability_word() {
    for method in [
        app::MethodName::WorkExecutionClaim,
        app::MethodName::WorkExecutionReport,
    ] {
        assert!(method.is_work_port_method(), "{method}");
        assert_eq!(method.capability(), Some("work/execution"), "{method}");
        assert_ne!(method.capability(), Some(app::CAPABILITY_WORK), "{method}");
    }
    assert_eq!(
        app::MethodName::WorkExecutionClaim.wire(),
        "work/execution_claim"
    );
    assert_eq!(
        app::MethodName::WorkExecutionReport.wire(),
        "work/execution_report"
    );
}

/// The frame that carries the hop document `message` names, with `document`
/// written in that document's place. The frame is written with a typed
/// document first; that document's own bytes, found exactly once in the
/// frame, are then replaced, so every other byte of the frame is the
/// protocol writer's.
fn framed(message: &str, document: &Value) -> Vec<u8> {
    let (frame, original) = match message {
        "request" => {
            let request = claim_request(None);
            (claim(None), serde_json::to_string(&request))
        }
        "report" => {
            let document = the_report(1, ReportObservation::NotHeld {});
            let original = serde_json::to_string(&document);
            (report(1, ReportObservation::NotHeld {}), original)
        }
        "response" => {
            let response = ClaimResponse {
                items: BoundedVec::new(Vec::new()).expect("an empty list fits"),
                next_cursor: Opaque::new("reconcile:done").expect("a cursor"),
            };
            let original = serde_json::to_string(&response);
            let value = ClaimAnswer::Claimed { response };
            (claim_answer(WorkReply::Ok { value }), original)
        }
        "refusal" => {
            let refusal = ClaimRefusal::new(ClaimRefusalCode::ForeignExecutor, None);
            let refusal = refusal.expect("a well-formed refusal");
            let original = serde_json::to_string(&refusal);
            let value = ClaimAnswer::Refused { refusal };
            (claim_answer(WorkReply::Ok { value }), original)
        }
        "ack" => {
            let value = ReportAck {
                attempt_id: attempt(),
                fence: fence(),
                highest_seq: Some(4),
                refusal: None,
            };
            let original = serde_json::to_string(&value);
            (report_answer(WorkReply::Ok { value }), original)
        }
        other => panic!("unknown fixture message {other}"),
    };
    let original = original.expect("the typed document's bytes");
    let text = written(&frame);
    assert_eq!(
        text.matches(&original).count(),
        1,
        "OBSERVED {original} in {text}; EXPECTED the {message} document once in its frame"
    );
    let replacement = serde_json::to_string(document).expect("the document's bytes");
    text.replacen(&original, &replacement, 1).into_bytes()
}

/// Whether the frame carrying `document` as the hop document `message` names
/// is read.
fn read_in_its_frame(message: &str, document: &Value) -> bool {
    app::codec::decode(&framed(message, document), BOUND).is_ok()
}

/// A count or an index a fixture holds.
fn number(value: &Value) -> usize {
    let number = value.as_u64().expect("a number");
    usize::try_from(number).expect("a number that fits")
}

/// The member of `value` at `path` (member names and list indices), as the
/// hop's fixtures name it.
fn at<'a>(mut value: &'a mut Value, path: &[Value]) -> &'a mut Value {
    for step in path {
        value = match step {
            Value::String(name) => &mut value[name],
            Value::Number(_) => &mut value[number(step)],
            _ => panic!("a fixture path holds only member names and indices"),
        };
    }
    value
}

/// One refusal case of the hop's fixtures applied to its base document: the
/// operations of `execution_handoff.rs`, which owns the fixture file.
fn materialize(case: &Value, base: &Value) -> Value {
    let mut value = base.clone();
    let path = case["path"].as_array().expect("a path");
    let op = case["op"].as_str().expect("an operation");
    if op == "remove" {
        let (last, parent) = path.split_last().expect("a member to remove");
        let parent = at(&mut value, parent).as_object_mut().expect("an object");
        parent.remove(last.as_str().expect("a member name"));
        return value;
    }
    let target = at(&mut value, path);
    match op {
        "set" => *target = case["value"].clone(),
        "null" => *target = Value::Null,
        "insert" => {
            let members = case["value"].as_object().expect("members").clone();
            target.as_object_mut().expect("an object").extend(members);
        }
        "string" => {
            let unit = case["value"].as_str().expect("a string");
            *target = Value::String(unit.repeat(number(&case["count"])));
        }
        "repeat" => {
            let unit = case["value"].clone();
            *target = Value::Array(vec![unit; number(&case["count"])]);
        }
        "nest" => {
            *target = case["value"].clone();
            for _ in 0..number(&case["count"]) {
                *target = Value::Array(vec![target.take()]);
            }
        }
        "object" => {
            let names = (0..number(&case["count"])).map(|i| format!("field_{i}"));
            *target = Value::Object(names.map(|name| (name, Value::Null)).collect());
        }
        "aggregate" => {
            // Two text members filled to an exact compact size, as the hop's
            // test fills them: the aggregate bound, not the per-string bound.
            let paths = case["value"].as_array().expect("two paths");
            let first = paths[0].as_array().expect("a path");
            let second = paths[1].as_array().expect("a path");
            *at(target, first) = Value::String("x".repeat(STRING_MAX_BYTES));
            *at(target, second) = Value::String(String::new());
            let written = serde_json::to_vec(target).expect("json").len();
            let size = number(&case["count"]);
            let remaining = size.checked_sub(written).expect("room to fill");
            assert!(remaining <= STRING_MAX_BYTES, "the second member fits");
            *at(target, second) = Value::String("y".repeat(remaining));
        }
        other => panic!("unknown fixture operation {other}"),
    }
    value
}

/// Every refusal case of the hop's fixtures, in the frame that carries its
/// document: unknown and missing members, a present `null` on an optional
/// member, unknown words, and strings, lists, objects, depth and payloads
/// over their bounds. The base of each case reads in the same frame first, so
/// the refusal is the case's and not the frame's.
#[test]
fn every_document_the_hop_refuses_is_refused_inside_its_frame() {
    let fixtures: Value = serde_json::from_str(REFUSALS).expect("the refusal fixtures");
    let bases = fixtures["bases"].as_array().expect("the bases");
    let cases = fixtures["cases"].as_array().expect("the cases");
    let mut counts = std::collections::BTreeMap::new();
    for case in cases {
        let name = case["name"].as_str().expect("a case name");
        let message = case["message"].as_str().expect("a message");
        let base = &bases[number(&case["base"])];
        assert!(
            read_in_its_frame(message, base),
            "OBSERVED the base of {name:?} refused in its {message} frame; EXPECTED it read"
        );
        assert!(
            !read_in_its_frame(message, &materialize(case, base)),
            "OBSERVED {name:?} read in its {message} frame; EXPECTED it refused, as the hop refuses it"
        );
        *counts.entry(message).or_insert(0_usize) += 1;
    }
    let counts: Vec<(&str, usize)> = counts.into_iter().collect();
    assert_eq!(
        counts,
        [
            ("ack", 15),
            ("report", 59),
            ("request", 13),
            ("response", 53)
        ],
        "OBSERVED {counts:?}; EXPECTED the hop's 140 cases, each in the frame of its message"
    );
}

/// The three limits the types keep inside an object the strict reader does
/// not reach, each inside a claimed answer or a report, by name: a present
/// `null` on an optional member, an unknown member, and a list over its
/// bound.
#[test]
fn inside_a_claimed_answer_and_a_report_null_unknown_members_and_long_lists_are_refused() {
    let fixtures: Value = serde_json::from_str(REFUSALS).expect("the refusal fixtures");
    let response = &fixtures["bases"][1];
    let report = &fixtures["bases"][2];
    assert_eq!(response["items"][0]["kind"], "dispatch", "the base");
    assert!(report["observation"].is_object(), "the report base");
    assert!(read_in_its_frame("response", response), "the base");
    assert!(read_in_its_frame("report", report), "the base");

    // A present null on an optional member: the dispatched spec's context.
    let mut null = response.clone();
    null["items"][0]["spec"]["context"] = Value::Null;
    assert!(
        !read_in_its_frame("response", &null),
        "OBSERVED a null context read inside a claimed answer; EXPECTED it refused"
    );

    // An unknown member, in a claim item and in a report's observation.
    let mut item = response.clone();
    item["items"][0]["unexpected"] = Value::Bool(true);
    assert!(
        !read_in_its_frame("response", &item),
        "OBSERVED an unknown member read inside a claim item; EXPECTED it refused"
    );
    let mut observation = report.clone();
    observation["observation"]["unexpected"] = Value::Bool(true);
    assert!(
        !read_in_its_frame("report", &observation),
        "OBSERVED an unknown member read inside a report's observation; EXPECTED it refused"
    );

    // A list over its bound: one claim item more than a claim may carry,
    // with the full list read first.
    let reconcile = response["items"][4].clone();
    assert_eq!(reconcile["kind"], "reconcile", "the last item");
    let mut full = response.clone();
    full["items"] = Value::Array(vec![reconcile.clone(); CLAIM_ITEMS_MAX]);
    assert!(
        read_in_its_frame("response", &full),
        "OBSERVED {CLAIM_ITEMS_MAX} claim items refused; EXPECTED the full list read"
    );
    let mut over = response.clone();
    over["items"] = Value::Array(vec![reconcile; CLAIM_ITEMS_MAX + 1]);
    assert!(
        !read_in_its_frame("response", &over),
        "OBSERVED one claim item over the bound read; EXPECTED it refused"
    );
}

/// A claim refusal the hop refuses (a code with the wrong epoch member) is
/// refused inside a refused answer too.
#[test]
fn every_claim_refusal_the_hop_refuses_is_refused_inside_a_refused_answer() {
    let cases: Value = serde_json::from_str(CLAIM_REFUSAL_REFUSALS).expect("the cases");
    let cases = cases.as_array().expect("the cases");
    assert!(!cases.is_empty(), "the hop's claim refusal cases");
    let well_formed = serde_json::json!({ "code": "foreign_executor" });
    assert!(
        read_in_its_frame("refusal", &well_formed),
        "OBSERVED a well-formed refusal refused in its frame; EXPECTED it read"
    );
    for case in cases {
        let name = case["name"].as_str().expect("a case name");
        assert!(
            !read_in_its_frame("refusal", &case["document"]),
            "OBSERVED {name:?} read inside a refused answer; EXPECTED it refused"
        );
    }
}
