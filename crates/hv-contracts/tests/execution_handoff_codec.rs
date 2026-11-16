#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::codec::{decode_document, encode_document};
use hv_contracts::ident::{BoundedVec, Generation, Limit, Opaque};
use hv_contracts::ports::execution::ExecutorId;
use hv_contracts::ports::execution::handoff::{
    ClaimItem, ClaimRefusal, ClaimRefusalCode, ClaimRequest, ClaimResponse, ClaimWait,
    ControlResult, ExecutionFence, Report, ReportAck, ReportObservation, ReportRefusal,
};
use hv_contracts::ports::store::OwnerEpoch;
use hv_contracts::ports::work::{AttemptControl, AttemptId, AttemptSpec, AttemptStatus};
use hv_contracts::ports::work::ATTEMPT_CONFLICT;
use hv_contracts::tools::effect::IsolationMechanism;
use hv_contracts::tools::result::ElicitationAnswer;
use serde::Serialize;
use serde::de::DeserializeOwned;

const BODY_MAX: usize = 256 * 1024;

fn round_trip<T>(written: &T)
where
    T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug,
{
    let encoded = encode_document(written, BODY_MAX).expect("the document encodes");
    let decoded: T = decode_document(&encoded, BODY_MAX).expect("the document decodes");
    assert_eq!(
        decoded, *written,
        "OBSERVED decoded document; EXPECTED the written document",
    );
}

fn fence() -> ExecutionFence {
    ExecutionFence {
        owner_epoch: OwnerEpoch::FIRST,
        executor_id: ExecutorId::new("codec-ledger").expect("the executor id is valid"),
        dispatch_generation: Generation(1),
    }
}

fn attempt() -> AttemptId {
    AttemptId("codec-attempt".to_owned())
}

fn spec() -> AttemptSpec {
    serde_json::from_str(include_str!("fixtures/execution_handoff/spec.json"))
        .expect("the execution spec fixture decodes")
}

fn report(seq: u64, observation: ReportObservation) -> Report {
    Report {
        attempt_id: attempt(),
        fence: fence(),
        seq,
        observation,
    }
}

#[test]
fn report_documents_round_trip_for_each_observation() {
    let observations = [
        ReportObservation::Taken {
            isolation: IsolationMechanism::None,
        },
        ReportObservation::Status {
            status: AttemptStatus::Running,
        },
        ReportObservation::Status {
            status: AttemptStatus::Completed {
                exit_code: 0,
                output: "done".to_owned(),
                truncated: false,
                duration_ms: 12,
                structured: None,
                artifact: None,
                preimage: None,
                postimage: None,
            },
        },
        ReportObservation::Status {
            status: AttemptStatus::Failed {
                reason: "sandbox_unavailable".to_owned(),
                code: None,
            },
        },
        ReportObservation::Status {
            status: AttemptStatus::Failed {
                reason: "the attempt id belongs to another spec".to_owned(),
                code: Some(ATTEMPT_CONFLICT.to_owned()),
            },
        },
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
    for (seq, observation) in observations.into_iter().enumerate() {
        round_trip(&report(
            u64::try_from(seq).expect("the sequence fits"),
            observation,
        ));
    }
}

#[test]
fn claim_request_documents_round_trip_with_and_without_a_cursor() {
    let without_cursor = ClaimRequest {
        executor_id: ExecutorId::new("codec-ledger").expect("the executor id is valid"),
        owner_epoch: OwnerEpoch::FIRST,
        cursor: None,
        max_attempts: Limit::new(2).expect("the claim limit is valid"),
        wait_ms: ClaimWait::new(0).expect("the wait is valid"),
    };
    let encoded = encode_document(&without_cursor, BODY_MAX).expect("the request encodes");
    assert_eq!(
        encoded, br#"{"executor_id":"codec-ledger","owner_epoch":1,"max_attempts":2,"wait_ms":0}"#,
        "OBSERVED encoded claim request; EXPECTED the exact compact bytes",
    );
    round_trip(&without_cursor);
    let with_cursor = ClaimRequest {
        cursor: Some(Opaque::new("reconcile:codec-attempt").expect("the cursor is valid")),
        ..without_cursor
    };
    round_trip(&with_cursor);
}

#[test]
fn claim_response_documents_round_trip_for_dispatch_controls_and_reconcile() {
    let response = ClaimResponse {
        items: BoundedVec::new(vec![
            ClaimItem::Dispatch {
                attempt_id: attempt(),
                fence: fence(),
                spec: spec(),
            },
            ClaimItem::Control {
                attempt_id: attempt(),
                fence: fence(),
                control: AttemptControl::Cancel,
            },
            ClaimItem::Control {
                attempt_id: attempt(),
                fence: fence(),
                control: AttemptControl::Answer(ElicitationAnswer::Accept { values: Vec::new() }),
            },
            ClaimItem::Reconcile {
                attempt_id: attempt(),
                fence: fence(),
            },
        ])
        .expect("the claim items fit"),
        next_cursor: Opaque::new("reconcile:done").expect("the cursor is valid"),
    };
    round_trip(&response);
}

#[test]
fn claim_refusal_documents_round_trip_for_each_code() {
    round_trip(&ClaimRefusal {
        code: ClaimRefusalCode::StaleFence,
        current_owner_epoch: Some(OwnerEpoch::FIRST),
    });
    round_trip(&ClaimRefusal {
        code: ClaimRefusalCode::ForeignExecutor,
        current_owner_epoch: None,
    });
}

#[test]
fn report_ack_documents_round_trip_with_a_sequence_and_a_refusal() {
    let accepted = ReportAck {
        attempt_id: AttemptId("codec-ack".to_owned()),
        fence: fence(),
        highest_seq: Some(4),
        refusal: None,
    };
    round_trip(&accepted);
    let refused = ReportAck {
        highest_seq: None,
        refusal: Some(ReportRefusal::UnknownAttempt),
        ..accepted
    };
    round_trip(&refused);
}
