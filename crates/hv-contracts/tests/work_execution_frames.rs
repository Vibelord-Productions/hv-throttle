//! The two execution hand-over frames of the Work socket (VIBE-3192):
//! `work/execution_claim` and `work/execution_report`, written by the
//! protocol's writer and read by its strict reader with every form of the
//! hop documents they carry. The documents themselves are pinned in
//! `execution_handoff.rs`; this file pins the envelope around them: the
//! request frames, the answer that is "claimed" or "refused", the
//! acknowledgement, and the envelope's `unavailable`.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{self as app, Message, Request, Response};
use hv_contracts::ident::{BoundedVec, Generation, Limit, Opaque};
use hv_contracts::ports::execution::ExecutorId;
use hv_contracts::ports::execution::handoff::{
    ClaimItem, ClaimRefusal, ClaimRefusalCode, ClaimRequest, ClaimResponse, ClaimWait,
    ControlResult, ExecutionFence, Report, ReportAck, ReportObservation, ReportRefusal,
};
use hv_contracts::ports::store::OwnerEpoch;
use hv_contracts::ports::work::wire::{
    ClaimAnswer, WorkExecutionClaimRequest, WorkExecutionReportRequest, WorkReply,
};
use hv_contracts::ports::work::{AttemptControl, AttemptId, AttemptSpec, AttemptStatus, WorkError};
use hv_contracts::tools::effect::IsolationMechanism;
use hv_contracts::tools::result::{ElicitationAnswer, ElicitationValue};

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

fn claim(cursor: Option<&str>) -> Message {
    let request = ClaimRequest {
        executor_id: ExecutorId::new("session-ledger-1").expect("an executor id"),
        owner_epoch: OwnerEpoch::FIRST,
        cursor: cursor.map(|cursor| Opaque::new(cursor).expect("a cursor")),
        max_attempts: Limit::new(8).expect("the claim limit"),
        wait_ms: ClaimWait::new(0).expect("the wait"),
    };
    let params = app::Params::WorkExecutionClaim(WorkExecutionClaimRequest { request });
    Message::Request(Request::new(7, params))
}

fn report(seq: u64, observation: ReportObservation) -> Message {
    let report = Report {
        attempt_id: attempt(),
        fence: fence(),
        seq,
        observation,
    };
    let body = Box::new(WorkExecutionReportRequest { report });
    Message::Request(Request::new(8, app::Params::WorkExecutionReport(body)))
}

fn claim_answer(reply: WorkReply<ClaimAnswer>) -> Message {
    Message::Response(Response::new(7, app::ResultBody::WorkExecutionClaim(reply)))
}

fn report_answer(reply: WorkReply<ReportAck>) -> Message {
    Message::Response(Response::new(8, app::ResultBody::WorkExecutionReport(reply)))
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
