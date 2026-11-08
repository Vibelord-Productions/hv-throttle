//! Spec 1.14 (a): every fixture message encodes and decodes back to itself
//! under the body bound, and the frame and tag spellings are the wire's.
#![cfg(feature = "conv-rocket-app")]

mod common;

use std::collections::BTreeSet;

use common::{BODY_MAX, fixtures};
use hv_contracts::conversation::rocket_app::codec::{
    DecodeError, decode, decode_notification, decode_request, decode_response, encode,
};
use hv_contracts::conversation::rocket_app::*;

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack
        .windows(needle.len())
        .any(|window| window == needle)
}

#[test]
fn every_fixture_round_trips_under_the_body_bound() {
    let all = fixtures();
    assert!(all.len() >= 40, "only {} fixtures", all.len());
    for (name, message) in all {
        let bytes = encode(&message, BODY_MAX).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert!(
            contains(&bytes, br#""jsonrpc":"2.0""#),
            "{name}: no jsonrpc member"
        );
        let back = decode(&bytes, BODY_MAX).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(back, message, "{name}");
        assert_eq!(
            encode(&back, BODY_MAX).expect("re-encode"),
            bytes,
            "{name}: encoding is not stable"
        );
    }
}

/// A client may write members in any order. With sorted keys, every
/// adjacently tagged body comes before its tag, and the fixture still decodes
/// to itself.
#[test]
fn every_fixture_decodes_with_sorted_members() {
    for (name, message) in fixtures() {
        let sorted = serde_json::to_value(&message).expect("value");
        let bytes = serde_json::to_vec(&sorted).expect("bytes");
        let back = decode(&bytes, BODY_MAX).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(back, message, "{name}");
    }
}

#[test]
fn fixtures_cover_every_method_result_and_event() {
    let mut request_methods = BTreeSet::new();
    let mut result_methods = BTreeSet::new();
    let mut event_kinds = BTreeSet::new();
    let mut item_kinds = BTreeSet::new();
    for (_, message) in fixtures() {
        match message {
            Message::Request(request) => {
                request_methods.insert(request.method);
            }
            Message::Response(response) => {
                if let ResultBody::ThreadRead(page) = &response.result {
                    item_kinds.extend(page.items.iter().map(|item| item.body.kind()));
                }
                result_methods.insert(response.result.method());
            }
            Message::Notification(notification) => {
                let value = serde_json::to_value(notification.params.payload).expect("payload");
                event_kinds.insert(value["kind"].as_str().expect("kind").to_owned());
            }
            Message::Error(_) => {}
        }
    }
    let methods: BTreeSet<MethodName> = MethodName::ALL
        .iter()
        .copied()
        .filter(|method| *method != MethodName::Event)
        .collect();
    assert_eq!(request_methods, methods);
    assert_eq!(result_methods, methods);
    assert_eq!(
        item_kinds,
        ItemKind::ALL.iter().copied().collect::<BTreeSet<_>>()
    );
    assert_eq!(event_kinds.len(), 10, "{event_kinds:?}");
}

#[test]
fn adjacent_tags_spell_the_wire_names() {
    for (name, message) in fixtures() {
        let value = serde_json::to_value(&message).expect("value");
        match &message {
            Message::Request(request) => {
                assert_eq!(value["method"], request.method.wire(), "{name}");
                assert_eq!(
                    value["params"]["method"],
                    request.params.method().wire(),
                    "{name}"
                );
                if let Some(server_request) = request.params.server_request() {
                    assert_eq!(
                        value["params"]["body"]["payload"]["kind"],
                        server_request.payload.kind(),
                        "{name}"
                    );
                    assert_eq!(
                        server_request.payload.kind(),
                        request.method.wire(),
                        "{name}"
                    );
                }
            }
            Message::Response(response) => {
                assert_eq!(
                    value["result"]["method"],
                    response.result.method().wire(),
                    "{name}"
                );
                if let ResultBody::ThreadRead(page) = &response.result {
                    for (index, item) in page.items.iter().enumerate() {
                        assert_eq!(
                            value["result"]["body"]["items"][index]["body"]["kind"],
                            item.body.kind().wire(),
                            "{name} item {index}"
                        );
                    }
                }
            }
            Message::Notification(_) => assert_eq!(value["method"], "event", "{name}"),
            Message::Error(_) => {}
        }
    }
}

#[test]
fn kind_wrappers_refuse_other_kinds() {
    for (name, message) in fixtures() {
        let bytes = encode(&message, BODY_MAX).expect("encode");
        let request = decode_request(&bytes, BODY_MAX);
        let response = decode_response(&bytes, BODY_MAX);
        let notification = decode_notification(&bytes, BODY_MAX);
        match &message {
            Message::Request(expected) => {
                assert_eq!(request.as_ref(), Ok(expected), "{name}");
                assert_eq!(
                    response,
                    Err(DecodeError::WrongKind {
                        expected: "response",
                        found: "request"
                    }),
                    "{name}"
                );
            }
            Message::Response(expected) => {
                assert_eq!(response.as_ref(), Ok(expected), "{name}");
                assert_eq!(
                    notification,
                    Err(DecodeError::WrongKind {
                        expected: "notification",
                        found: "response"
                    }),
                    "{name}"
                );
            }
            Message::Notification(expected) => {
                assert_eq!(notification.as_ref(), Ok(expected), "{name}");
                assert_eq!(
                    request,
                    Err(DecodeError::WrongKind {
                        expected: "request",
                        found: "notification"
                    }),
                    "{name}"
                );
            }
            Message::Error(_) => {
                assert_eq!(
                    request,
                    Err(DecodeError::WrongKind {
                        expected: "request",
                        found: "error"
                    }),
                    "{name}"
                );
            }
        }
    }
}

#[test]
fn whitespace_and_member_order_do_not_matter() {
    let bytes = br#" {
        "params": {"body": {"thread": "t-1", "after": null}, "method": "events/subscribe"},
        "method": "events/subscribe",
        "id": 9,
        "jsonrpc": "2.0"
    } "#;
    let request = decode_request(bytes, BODY_MAX).expect("decode");
    assert_eq!(request.id, 9);
    assert_eq!(
        request.params,
        Params::EventsSubscribe(SubscribeParams {
            thread: common::thread_id(),
            after: None,
        })
    );
}

#[test]
fn outcome_success_needs_every_axis_clean() {
    let clean = common::success();
    assert!(clean.is_success());
    assert!(
        TurnOutcome {
            validation: Validation::Passed,
            ..clean.clone()
        }
        .is_success()
    );
    let dirty = [
        TurnOutcome {
            execution: Execution::Interrupted,
            ..clean.clone()
        },
        TurnOutcome {
            validation: Validation::Blocked,
            ..clean.clone()
        },
        TurnOutcome {
            durability: Durability::Degraded,
            ..clean.clone()
        },
        TurnOutcome {
            delivery: Delivery::Partial,
            ..clean.clone()
        },
        TurnOutcome {
            effects: Effects::Unresolved,
            ..clean.clone()
        },
    ];
    for outcome in dirty {
        assert!(!outcome.is_success(), "{outcome:?}");
    }
}

#[test]
fn registration_row_names_the_export_and_its_digest() {
    let row = registration::registration(BODY_MAX as u64);
    assert_eq!(row.id.as_str(), PROTOCOL_ID);
    assert_eq!((row.min, row.max), (PROTOCOL_VERSION, PROTOCOL_VERSION));
    assert_eq!(row.owner.as_str(), "rocket");
    assert_eq!(row.schema_digest, registration::schema_digest());
    assert_eq!(row.max_message_bytes, BODY_MAX as u64);
    assert!(row.pages);
    let json = serde_json::to_string(&row).expect("row");
    let back: registration::Registration = serde_json::from_str(&json).expect("row back");
    assert_eq!(back, row);
}
