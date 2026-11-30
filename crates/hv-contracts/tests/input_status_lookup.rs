//! RPC conformance: `input/status`, the lookup a client makes after a
//! reconnect in place of sending again (PRD RKT-RT-2: query, never resend).
//! Three cases, each a request and its answer: an input that became a turn
//! reads `delivered`; an operation another scope holds reads as not found,
//! in an answer that names no operation and no scope; and an id no input
//! has reads the same bytes as another scope's (VIBE-3943; HYP-FR-07: "An
//! unknown operation and another scope's operation answer
//! byte-identically"), so a caller learns nothing of whether an id exists.
//! Bless only in a managed job, with HV_CONFORMANCE_BLESS and HV_CONFORMANCE_OUT.
#![cfg(feature = "conv-rocket-app")]

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{BODY_MAX, T0, name, short};
use hv_contracts::conversation::rocket_app::{codec, *};

/// The operation both cases ask about: the client minted it before it sent
/// its `turn/start`, and asks by it after the reconnect.
const OPERATION: &str = "018f6b1e-7c3a-7d4e-9f00-0000000000a1";

fn kit_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/rocket.app-rpc")
}

fn ask(id: u64) -> Message {
    Message::Request(Request::new(
        id,
        Params::InputStatus(InputStatusParams {
            operation_id: OperationId::new(OPERATION).unwrap(),
        }),
    ))
}

/// Each case: its folder, then its request and its answer.
fn cases() -> [(&'static str, [(&'static str, Message); 2]); 3] {
    [
        (
            "input_status_delivered",
            [
                ("request.json", ask(11)),
                (
                    "response.json",
                    Message::Response(Response::new(
                        11,
                        ResultBody::InputStatus(InputDispositionView {
                            operation_id: OperationId::new(OPERATION).unwrap(),
                            method: MethodName::TurnStart,
                            disposition: InboxDisposition::Delivered,
                            cancel_reason: None,
                            item: None,
                            committed_at_unix_ms: Some(T0),
                        }),
                    )),
                ),
            ],
        ),
        (
            "input_status_another_scope",
            [
                ("request.json", ask(12)),
                (
                    "response.json",
                    Message::Error(ErrorResponse::new(
                        Some(12),
                        RpcError {
                            code: ROCKET_ERROR,
                            message: short("no such operation"),
                            data: Some(ErrorData {
                                reason: name("operation_not_found"),
                                generation: None,
                                revision: None,
                                operation_id: None,
                            }),
                        },
                    )),
                ),
            ],
        ),
        (
            "input_status_unknown",
            [
                ("request.json", ask(13)),
                (
                    "response.json",
                    Message::Error(ErrorResponse::new(
                        Some(13),
                        RpcError {
                            code: ROCKET_ERROR,
                            message: short("no such operation"),
                            data: Some(ErrorData {
                                reason: name("operation_not_found"),
                                generation: None,
                                revision: None,
                                operation_id: None,
                            }),
                        },
                    )),
                ),
            ],
        ),
    ]
}

#[test]
fn an_unknown_operation_reads_byte_identically_to_another_scopes() {
    // HYP-FR-07's acceptance on the wire: past the request id, the unknown
    // case's answer is the another-scope case's, byte for byte.
    let all = cases();
    let error = |files: &[(&str, Message); 2]| match &files[1].1 {
        Message::Error(refused) => codec::encode(
            &Message::Error(ErrorResponse::new(None, refused.error.clone())),
            BODY_MAX,
        )
        .expect("encode the refusal"),
        _ => panic!("the case answers an error"),
    };
    assert_eq!(error(&all[2].1), error(&all[1].1));
}

#[test]
fn input_status_conformance_matches_the_builder() {
    for (case, files) in cases() {
        let dir = kit_dir().join(case);
        for (file, message) in files {
            let mut bytes = codec::encode(&message, BODY_MAX).expect("encode the RPC case");
            bytes.push(b'\n');
            if std::env::var_os("HV_CONFORMANCE_BLESS").is_some() {
                fs::create_dir_all(&dir).unwrap();
                fs::write(dir.join(file), &bytes).unwrap();
            }
            if let Some(out) = std::env::var_os("HV_CONFORMANCE_OUT") {
                let out = Path::new(&out).join("rocket.app-rpc").join(case);
                fs::create_dir_all(&out).unwrap();
                fs::write(out.join(file), &bytes).unwrap();
            }
            assert_eq!(
                fs::read(dir.join(file)).expect("the RPC fixture exists; bless in a managed job"),
                bytes,
                "{case}/{file}: RPC conformance drift"
            );
            assert_eq!(codec::decode(&bytes, BODY_MAX).unwrap(), message);
        }
    }
}

#[test]
fn the_refusal_names_no_operation_and_no_scope() {
    // What a caller of another scope reads must not say that the operation
    // exists somewhere: no operation id, no generation, no revision, and the
    // one registered reason word.
    let all = cases();
    let (_, files) = &all[1];
    let Message::Error(refused) = &files[1].1 else {
        panic!("the case answers an error");
    };
    let data = refused.error.data.as_ref().expect("the typed reason");
    assert_eq!(data.reason.as_str(), "operation_not_found");
    assert!(ERROR_REASONS.contains(&data.reason.as_str()));
    assert!(
        data.operation_id.is_none(),
        "the refusal names an operation"
    );
    assert!(data.generation.is_none(), "the refusal names a generation");
    assert!(data.revision.is_none(), "the refusal names a revision");
    let bytes = codec::encode(&files[1].1, BODY_MAX).expect("encode the refusal");
    assert!(
        !String::from_utf8_lossy(&bytes).contains(OPERATION),
        "the refusal echoes the operation id"
    );
}
