//! Spec 1.14 (a): every fixture message encodes and decodes back to itself
//! under the body bound, and the frame and tag spellings are the wire's.
#![cfg(feature = "conv-rocket-app")]

mod common;
mod contract_values;

use std::collections::BTreeSet;

use common::{BODY_MAX, fixtures};
use hv_contracts::conversation::rocket_app::codec::{
    DecodeError, decode, decode_notification, decode_request, decode_response, encode,
};
use hv_contracts::conversation::rocket_app::registration;
use hv_contracts::conversation::rocket_app::schema::WireSchema;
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
fn initialize_schema_is_optional_and_carries_the_accepted_digest_set() {
    let mut result = InitializeResult {
        protocol: common::name(PROTOCOL_ID),
        version: PROTOCOL_VERSION,
        engine_generation: Generation(1),
        capabilities: common::names(&[]),
        max_body_bytes: BODY_MAX as u64,
        pages: true,
        schema: None,
    };
    let without_schema = serde_json::to_value(&result).expect("initialize result encodes");
    assert!(
        without_schema
            .as_object()
            .expect("initialize result is an object")
            .get("schema")
            .is_none()
    );

    let current = registration::schema_digest();
    result.schema = Some(SchemaDigests {
        current: current.clone(),
        accepted: BoundedVec::new(vec![current]).expect("one accepted digest fits"),
    });
    let with_schema = serde_json::to_value(result).expect("initialize result encodes");
    assert_eq!(
        with_schema["schema"]["accepted"][0],
        with_schema["schema"]["current"]
    );
}

/// `ThreadReadResult.turns` (rocket.app/1, the read-turn row's m1, TURN-END-READ-TURN): the `Turn` records of the
/// turns whose items the page holds, present only (omitted when absent, a present `null` refused); the engine sends it
/// only on a connection whose `initialize` answer granted the capability word `thread/read_turns`, so an older
/// `deny_unknown_fields` reader never meets it. Built as JSON so the test reads the same before the member exists.
#[test]
fn a_thread_read_result_carries_the_turns_of_its_page_when_present() {
    let mut value = serde_json::json!({
        "thread": serde_json::to_value(common::thread()).expect("thread encodes"),
        "items": [],
        "next": null,
    });
    let without: ThreadReadResult =
        serde_json::from_value(value.clone()).expect("a result without turns decodes");
    let written = serde_json::to_value(&without).expect("re-encodes");
    assert!(
        written.get("turns").is_none(),
        "a result without turns writes no member: {written}"
    );
    let turns = serde_json::to_value(vec![common::turn_running(), common::turn_completed()])
        .expect("turns encode");
    value["turns"] = turns.clone();
    let with: ThreadReadResult =
        serde_json::from_value(value.clone()).expect("a result with turns decodes");
    assert_eq!(
        serde_json::to_value(&with).expect("re-encodes")["turns"],
        turns,
        "the turns round-trip"
    );
    value["turns"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<ThreadReadResult>(value).is_err(),
        "a present null turns is refused"
    );
}

/// The word the host grants before it fills `turns`: slash-formed like its neighbours (`turn/waiting`,
/// `schema/digests`), the area and then what is added (integration's form with Rocket!, 28 Nov 2026).
#[test]
fn the_read_turns_capability_word_is_spelled_as_admitted() {
    assert_eq!(CAPABILITY_THREAD_READ_TURNS, "thread/read_turns");
}

/// The schema states `turns` as an optional member of at most `PAGE_MAX_ITEMS` turns.
#[test]
fn the_thread_read_result_schema_states_turns_as_an_optional_bounded_member() {
    let schema = ThreadReadResult::schema();
    let properties = schema["properties"].as_object().expect("an object schema");
    let turns = properties.get("turns").expect("the schema states turns");
    assert_eq!(
        turns["maxItems"],
        serde_json::json!(hv_contracts::ident::PAGE_MAX_ITEMS),
        "turns is bounded at PAGE_MAX_ITEMS: {turns}"
    );
    let required: Vec<&str> = schema["required"]
        .as_array()
        .expect("required")
        .iter()
        .filter_map(|value| value.as_str())
        .collect();
    assert!(
        !required.contains(&"turns"),
        "turns is optional, not required: {required:?}"
    );
}

fn initialize_schema_response() -> Response {
    let current = registration::schema_digest();
    Response::new(
        1,
        ResultBody::Initialize(InitializeResult {
            protocol: common::name(PROTOCOL_ID),
            version: PROTOCOL_VERSION,
            engine_generation: Generation(1),
            capabilities: common::names(&[
                "threads",
                "turns",
                "requests",
                "events",
                "pages",
                CAPABILITY_SCHEMA_DIGESTS,
            ]),
            max_body_bytes: BODY_MAX as u64,
            pages: true,
            schema: Some(SchemaDigests {
                current: current.clone(),
                accepted: BoundedVec::new(vec![current]).expect("one accepted digest fits"),
            }),
        }),
    )
}

#[test]
fn initialize_schema_wire_fixture_round_trips() {
    let response = initialize_schema_response();
    let bytes = encode(&Message::Response(response.clone()), BODY_MAX).expect("response encodes");
    assert!(contains(&bytes, br#""schema""#));
    assert_eq!(
        decode_response(&bytes, BODY_MAX).expect("response decodes"),
        response
    );
}

#[test]
fn initialize_schema_rejects_unknown_members() {
    let fixture = serde_json::to_string(&initialize_schema_response()).expect("fixture JSON");
    let mut value: serde_json::Value = serde_json::from_str(&fixture).expect("fixture JSON");
    value["result"]["body"]["schema"]["extra"] = serde_json::json!(true);
    let bytes = serde_json::to_vec(&value).expect("mutated fixture JSON");
    assert!(matches!(
        decode_response(&bytes, BODY_MAX),
        Err(DecodeError::UnknownField { field, .. }) if field == "extra"
    ));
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
    // The Work port methods are bound on the socket but exported with the
    // hv-node contract, not here: their fixtures live with that contract
    // (coordinator's P3 ruling, 14 November 2026).
    let methods: BTreeSet<MethodName> = MethodName::ALL
        .iter()
        .copied()
        .filter(|method| *method != MethodName::Event && !method.is_work_port_method())
        .collect();
    assert_eq!(ItemKind::ALL.len(), 20, "twenty item kinds");
    assert_eq!(event_kinds.len(), 17, "{event_kinds:?}");
    assert_eq!(
        MethodName::ALL.len(),
        60,
        "37 client methods, 7 server requests, 1 notification, 15 Work port methods"
    );
    assert_eq!(
        MethodName::ALL
            .iter()
            .filter(|method| !method.is_work_port_method())
            .count(),
        45,
        "the rocket.app/1 export: 37 client methods, 7 server requests, 1 notification"
    );
    assert_eq!(request_methods, methods);
    assert_eq!(result_methods, methods);
    assert_eq!(
        item_kinds,
        ItemKind::ALL.iter().copied().collect::<BTreeSet<_>>()
    );
    let event_kinds_from_schema: BTreeSet<String> = EventPayload::schema()["oneOf"]
        .as_array()
        .expect("event variants")
        .iter()
        .map(|variant| {
            variant["properties"]["kind"]["const"]
                .as_str()
                .expect("event kind")
                .to_owned()
        })
        .collect();
    assert_eq!(event_kinds, event_kinds_from_schema, "{event_kinds:?}");
}

/// P3's Work port methods (`work/*` and `workspace/enroll`) are bound on
/// the session socket but are not `rocket.app/1` documents: their request
/// and reply documents are the hv-node Work contract in `ports::work::wire`
/// and export with it, so the `rocket.app/1` request and response schemas
/// carry no alternative for them, and they are not input-bearing (peer-
/// authenticated port calls; the read-only grant keys on
/// `Params::is_work_method`, apps/hv-agent bridge.rs). `work/result`, the
/// server request whose answer the client renders, stays in both
/// (coordinator's P3 ruling, 14 November 2026).
#[test]
fn the_work_port_methods_are_bound_but_not_exported() {
    let exported = |schema: serde_json::Value| -> BTreeSet<String> {
        schema["oneOf"]
            .as_array()
            .expect("method alternatives")
            .iter()
            .map(|variant| {
                variant["properties"]["method"]["const"]
                    .as_str()
                    .expect("method const")
                    .to_owned()
            })
            .collect()
    };
    let params = exported(Params::schema());
    let results = exported(ResultBody::schema());
    let port: Vec<MethodName> = MethodName::ALL
        .iter()
        .copied()
        .filter(|method| method.is_work_port_method())
        .collect();
    assert_eq!(
        port.len(),
        15,
        "OBSERVED {port:?}; EXPECTED the fifteen Work port methods"
    );
    for method in port {
        assert!(
            !method.is_input_bearing(),
            "OBSERVED {method} input-bearing; EXPECTED a Work port method is a port call, not input"
        );
        assert!(
            method.capability().is_some(),
            "OBSERVED {method} without a capability word; EXPECTED work/* or its own word"
        );
        assert!(
            !params.contains(method.wire()),
            "OBSERVED {} in the rocket.app/1 request schema; EXPECTED it exported with the hv-node contract",
            method.wire()
        );
        assert!(
            !results.contains(method.wire()),
            "OBSERVED {} in the rocket.app/1 response schema; EXPECTED it exported with the hv-node contract",
            method.wire()
        );
    }
    let result = MethodName::WorkResult;
    assert!(!result.is_work_port_method() && result.is_server_request());
    assert!(
        params.contains(result.wire()) && results.contains(result.wire()),
        "OBSERVED work/result missing from the rocket.app/1 schemas; EXPECTED the Result card's request to stay a rocket.app/1 document"
    );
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
                assert_eq!(notification.as_ref(), Ok(&**expected), "{name}");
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

/// A notification frame whose method is not `event` is refused as a method mismatch on both roads, with
/// the same error: the notification-only road keeps the full decode's method check.
#[test]
fn a_notification_whose_method_is_not_event_is_refused_alike_on_both_roads() {
    let mut checked = 0;
    for (name, message) in fixtures() {
        if !matches!(message, Message::Notification(_)) {
            continue;
        }
        let mut value = serde_json::to_value(&message).expect("value");
        value["method"] = serde_json::json!("thread/start");
        let bytes = serde_json::to_vec(&value).expect("bytes");
        let full = decode(&bytes, BODY_MAX).map(|_| ());
        let only = decode_notification(&bytes, BODY_MAX).map(|_| ());
        assert!(
            matches!(full, Err(DecodeError::MethodMismatch { .. })),
            "{name}: the full decode gives {full:?}"
        );
        assert_eq!(only, full, "{name}: the notification-only road");
        checked += 1;
    }
    assert!(checked > 0, "the fixtures hold notifications");
}

/// The notification-only road (the browser's conversation module decodes events only, so it links no
/// request, response or error decoder; the coordinator's decision of 20 Nov, hyper's job b6dafb450299):
/// a frame of another kind is refused BY ITS KIND from its shape alone, before its body is read, so even a
/// request, response or error whose body is malformed is refused as that kind, never decoded.
#[test]
fn decode_notification_refuses_another_kind_from_its_shape_before_its_body() {
    for (name, message) in fixtures() {
        let (member, found) = match &message {
            Message::Request(_) => ("params", "request"),
            Message::Response(_) => ("result", "response"),
            Message::Error(_) => ("error", "error"),
            Message::Notification(_) => continue,
        };
        let mut value = serde_json::to_value(&message).expect("value");
        value[member] = serde_json::json!({"not_a_member_of_any_body": true});
        let bytes = serde_json::to_vec(&value).expect("bytes");
        assert!(
            !matches!(
                decode(&bytes, BODY_MAX),
                Ok(_) | Err(DecodeError::WrongKind { .. })
            ),
            "{name}: the planted {member} is malformed for the full decode"
        );
        assert_eq!(
            decode_notification(&bytes, BODY_MAX),
            Err(DecodeError::WrongKind {
                expected: "notification",
                found
            }),
            "{name}: a {found} with a malformed {member} on the notification-only road"
        );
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

/// The word of a turn that ended because its engine could no longer run
/// commands (`execution_holder_gone`) is one constant of the conversation
/// contract. A failed item carries it as its error code, and a turn's end
/// carries it as its reason. Both members are open names, so the word adds
/// no member. This pins its text and that both carry it through a round trip.
#[test]
fn the_holder_gone_word_is_one_constant_that_an_error_item_and_a_turn_end_carry() {
    assert_eq!(EXECUTION_HOLDER_GONE, "execution_holder_gone");
    let error = ErrorBody {
        unresolved: None,
        inference_refusal: None,
        effect_change: None,
        declined: None,
        code: common::name(EXECUTION_HOLDER_GONE),
        message: common::short("this session can no longer run commands"),
        detail: None,
    };
    let json = serde_json::to_string(&error).expect("encode the error");
    assert!(json.contains(r#""code":"execution_holder_gone""#), "{json}");
    let back: ErrorBody = serde_json::from_str(&json).expect("decode the error");
    assert_eq!(back, error);
    for (execution, effects) in [
        (Execution::Failed, Effects::Settled),
        (Execution::Interrupted, Effects::Unresolved),
    ] {
        let outcome = TurnOutcome {
            execution,
            effects,
            reason: Some(common::name(EXECUTION_HOLDER_GONE)),
            ..common::success()
        };
        assert!(!outcome.is_success(), "{outcome:?}");
        let json = serde_json::to_string(&outcome).expect("encode the outcome");
        assert!(
            json.contains(r#""reason":"execution_holder_gone""#),
            "{json}"
        );
        let back: TurnOutcome = serde_json::from_str(&json).expect("decode the outcome");
        assert_eq!(back, outcome);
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

/// The pointer and message of the refusal of `bytes`, which must be a
/// `DecodeError::Invalid`.
fn invalid_at(bytes: &[u8]) -> (String, String) {
    match decode(bytes, BODY_MAX) {
        Err(DecodeError::Invalid { pointer, message }) => (pointer, message),
        other => panic!("expected an invalid value, got {other:?}"),
    }
}

#[test]
fn an_approval_item_shows_the_decision_identity_of_its_request() {
    let requests = common::server_requests();
    let mut checked = 0;
    for item in common::items_every_kind() {
        let ItemBody::Approval(body) = &item.body else {
            continue;
        };
        let request = requests
            .iter()
            .find(|request| request.request == body.request)
            .expect("the request that opened the approval");
        let identity = DecisionIdentity::of_request(request);
        assert_eq!(
            DecisionIdentity::of_item(&item, body),
            identity,
            "{}",
            item.id
        );
        checked += 1;
    }
    assert_eq!(checked, 2);
}

#[test]
fn an_answer_matches_only_its_exact_decision() {
    let request = common::server_requests().remove(0);
    let identity = DecisionIdentity::of_request(&request);
    let answer = common::answer(1, AnswerBody::Approval(ApprovalDecision::AllowOnce));
    assert!(identity.matches(&answer));
    assert_eq!(
        identity.commit_key(),
        (&request.operation_id, request.revision)
    );
    let bumped_revision = Answer {
        revision: Revision(2),
        ..answer.clone()
    };
    let bumped_generation = Answer {
        expected_generation: Generation(2),
        ..answer.clone()
    };
    let other_request = Answer {
        request: common::request_id(2),
        ..answer.clone()
    };
    for stale in [bumped_revision, bumped_generation, other_request] {
        assert!(!identity.matches(&stale), "{stale:?}");
    }
}

#[test]
fn a_withdrawal_carries_the_decision_identity_and_names_its_replacement() {
    let request = common::server_requests().remove(0);
    let identity = DecisionIdentity::of_request(&request);
    for reason in [
        WithdrawalReason::Answered,
        WithdrawalReason::Cancelled,
        WithdrawalReason::GenerationEnded,
    ] {
        let withdrawal = Withdrawal::new(&identity, reason).expect("withdrawal");
        assert_eq!(DecisionIdentity::of_withdrawal(&withdrawal), identity);
        assert_eq!(withdrawal.superseded_by, None);
    }
    assert_eq!(
        Withdrawal::new(&identity, WithdrawalReason::Superseded),
        Err(DecisionError::SupersededBy)
    );
    assert_eq!(
        Withdrawal::superseded(&identity, request.operation_id.clone()),
        Err(DecisionError::SupersededBy)
    );
    let superseded = Withdrawal::superseded(&identity, common::op(0x40)).expect("superseded");
    assert_eq!(superseded.reason, WithdrawalReason::Superseded);
    assert_eq!(DecisionIdentity::of_withdrawal(&superseded), identity);

    // Decoding refuses a replacement on a withdrawal that was not superseded.
    let closed = common::fixture_json("notification request_closed #7");
    let (pointer, message) = invalid_at(&common::mutate(
        &closed,
        r#""superseded_by":null"#,
        r#""superseded_by":"018f6b1e-7c3a-7d4e-9f00-000000000040""#,
    ));
    assert_eq!(pointer, "/params/payload/body/withdrawal");
    assert!(
        message.starts_with("a withdrawal names a replacing operation"),
        "{message}"
    );
}

#[test]
fn decision_options_carry_their_roles_and_kinds() {
    let requests = common::server_requests();
    let approval = &requests[0];
    let options: Vec<(String, Option<OptionRole>)> = approval
        .options()
        .into_iter()
        .map(|option| (option.id.as_str().to_owned(), option.role))
        .collect();
    assert_eq!(
        options,
        [
            ("allow_once".to_owned(), Some(OptionRole::Approve)),
            ("allow_always".to_owned(), Some(OptionRole::Approve)),
            ("deny".to_owned(), Some(OptionRole::Reject)),
            ("edit".to_owned(), Some(OptionRole::Custom)),
        ]
    );
    let question = &requests[3];
    let ids: Vec<String> = question
        .options()
        .into_iter()
        .map(|option| {
            assert_eq!(option.role, None);
            option.id.as_str().to_owned()
        })
        .collect();
    assert_eq!(ids, ["0", "1"]);
    assert!(requests[4].options().is_empty());

    let kinds: Vec<DecisionKind> = requests
        .iter()
        .map(|request| request.payload.decision_kind())
        .collect();
    assert_eq!(
        kinds,
        [
            DecisionKind::Permission,
            DecisionKind::Permission,
            DecisionKind::Permission,
            DecisionKind::Question,
            DecisionKind::Input,
            DecisionKind::Result,
            DecisionKind::Commission,
        ]
    );
    let item_kinds = [
        ApprovalKind::Command,
        ApprovalKind::FileChange,
        ApprovalKind::Permissions,
        ApprovalKind::Input,
        ApprovalKind::Elicitation,
    ];
    for (kind, expected) in item_kinds.iter().zip(&kinds) {
        assert_eq!(kind.decision_kind(), *expected, "{kind}");
    }
    assert_eq!(ApprovalKind::ALL.to_vec(), item_kinds.to_vec());
    // Cancel is a local dismiss, never an option.
    assert!(ApprovalDecision::from_wire("cancel").is_none());
}

#[test]
fn decision_fields_are_checked_against_the_options_on_decode() {
    let command = common::fixture_json("request approval/command");
    let cases = [
        // A fallback that approves: waiting never authorizes an effect.
        (
            r#""fallback":"deny""#,
            r#""fallback":"allow_once""#,
            "the fallback `allow_once` approves",
        ),
        // A fallback without an expiry.
        (
            r#""expires_at_unix_ms":1762611060000"#,
            r#""expires_at_unix_ms":null"#,
            "a decision has an expiry exactly when it has a fallback",
        ),
        // A recommended option the request does not offer.
        (
            r#""recommended":"allow_once""#,
            r#""recommended":"cancel""#,
            "decision member `recommended` names no option `cancel`",
        ),
    ];
    for (from, to, starts) in cases {
        let (pointer, message) = invalid_at(&common::mutate(&command, from, to));
        assert_eq!(pointer, "/params/body", "{to}");
        assert!(message.starts_with(starts), "{to}: {message}");
    }
    // The same request built directly fails the same check.
    let mut request = common::server_requests().remove(0);
    request.decision.fallback = Some(common::name("allow_always"));
    assert_eq!(
        request.check(),
        Err(DecisionError::FallbackApproves("allow_always".to_owned()))
    );
}

/// The exact bytes of the `turn_waiting` fixture's notification: the frame,
/// a null cursor, and the body's five members in their order.
const TURN_WAITING_LINE: &str = r#"{"jsonrpc":"2.0","method":"event","params":{"cursor":null,"generation":1,"thread":"t-1","payload":{"kind":"turn_waiting","body":{"turn":"turn-1","cause":"concurrency","scope":"team","retry_in_ms":4000,"gives_up_in_ms":280000}}}}"#;

/// The body of the `turn_waiting` notification `bytes` decode to.
fn turn_waiting_of(bytes: &[u8]) -> Result<TurnWaiting, DecodeError> {
    let notification = decode_notification(bytes, BODY_MAX)?;
    assert_eq!(notification.params.cursor, None, "a live-only event");
    match notification.params.payload {
        EventPayload::TurnWaiting(body) => Ok(body),
        other => panic!("not a turn_waiting event: {other:?}"),
    }
}

#[test]
fn turn_waiting_round_trips_with_exactly_its_members_in_order() {
    let event = Event {
        cursor: None,
        generation: Generation(1),
        thread: common::thread_id(),
        payload: EventPayload::TurnWaiting(common::turn_waiting()),
    };
    let message = Message::notification(Notification::new(event.clone()));
    let bytes = encode(&message, BODY_MAX).expect("encode");
    assert_eq!(
        String::from_utf8(bytes.clone()).expect("UTF-8"),
        TURN_WAITING_LINE
    );
    assert_eq!(
        common::fixture_json("notification turn_waiting #16"),
        TURN_WAITING_LINE,
        "the fixture list ends with this event"
    );
    let back = decode_notification(&bytes, BODY_MAX).expect("decode");
    assert_eq!(back.params, event);
    assert_eq!(
        turn_waiting_of(TURN_WAITING_LINE.as_bytes()).expect("decode"),
        common::turn_waiting()
    );
    // The largest duration is on the wire as it is.
    let largest = common::mutate(
        TURN_WAITING_LINE,
        r#""retry_in_ms":4000,"gives_up_in_ms":280000"#,
        r#""retry_in_ms":4294967295,"gives_up_in_ms":4294967295"#,
    );
    let body = turn_waiting_of(&largest).expect("the maximum decodes");
    assert_eq!(
        (body.retry_in_ms, body.gives_up_in_ms),
        (u32::MAX, u32::MAX)
    );
    let zero = common::mutate(
        TURN_WAITING_LINE,
        r#""retry_in_ms":4000,"gives_up_in_ms":280000"#,
        r#""retry_in_ms":0,"gives_up_in_ms":0"#,
    );
    let body = turn_waiting_of(&zero).expect("zero decodes");
    assert_eq!((body.retry_in_ms, body.gives_up_in_ms), (0, 0));
}

#[test]
fn turn_waiting_refuses_a_missing_null_extra_oversized_or_malformed_member() {
    const MEMBERS: [(&str, &str); 5] = [
        ("turn", r#""turn":"turn-1","#),
        ("cause", r#""cause":"concurrency","#),
        ("scope", r#""scope":"team","#),
        ("retry_in_ms", r#""retry_in_ms":4000,"#),
        ("gives_up_in_ms", r#","gives_up_in_ms":280000"#),
    ];
    // A member missing.
    for (member, text) in MEMBERS {
        let bytes = common::mutate(TURN_WAITING_LINE, text, "");
        match turn_waiting_of(&bytes) {
            Err(DecodeError::MissingField { field, .. }) => assert_eq!(field, member),
            other => panic!("{member} missing: {other:?}"),
        }
    }
    // A member null: every member is on the wire with a value.
    for (member, from) in [
        ("turn", r#""turn":"turn-1""#),
        ("cause", r#""cause":"concurrency""#),
        ("scope", r#""scope":"team""#),
        ("retry_in_ms", r#""retry_in_ms":4000"#),
        ("gives_up_in_ms", r#""gives_up_in_ms":280000"#),
    ] {
        let bytes = common::mutate(TURN_WAITING_LINE, from, &format!(r#""{member}":null"#));
        assert!(turn_waiting_of(&bytes).is_err(), "{member}: null decoded");
    }
    // A member the body does not have: no count of tries, no clock time.
    for extra in ["tries", "attempt", "retry_at_unix_ms", "deadline_unix_ms"] {
        let bytes = common::mutate(
            TURN_WAITING_LINE,
            r#""gives_up_in_ms":280000"#,
            &format!(r#""gives_up_in_ms":280000,"{extra}":3"#),
        );
        match turn_waiting_of(&bytes) {
            Err(DecodeError::UnknownField { field, .. }) => assert_eq!(field, extra),
            other => panic!("{extra}: {other:?}"),
        }
    }
    // A duration outside 0 to 4,294,967,295, or not an integer.
    for (member, from) in [
        ("retry_in_ms", r#""retry_in_ms":4000"#),
        ("gives_up_in_ms", r#""gives_up_in_ms":280000"#),
    ] {
        for refused in ["4294967296", "-1", "4000.5", r#""4000""#] {
            let bytes =
                common::mutate(TURN_WAITING_LINE, from, &format!(r#""{member}":{refused}"#));
            assert!(
                turn_waiting_of(&bytes).is_err(),
                "{member}: {refused} decoded"
            );
        }
    }
    // A cause or scope outside the registered-word pattern or its length.
    let long = "a".repeat(65);
    for (member, from) in [
        ("cause", r#""cause":"concurrency""#),
        ("scope", r#""scope":"team""#),
    ] {
        for word in [
            "Pool",
            "0pool",
            "_pool",
            "pool-wide",
            "pool.wide",
            "",
            long.as_str(),
        ] {
            let bytes = common::mutate(TURN_WAITING_LINE, from, &format!(r#""{member}":"{word}""#));
            match turn_waiting_of(&bytes) {
                Err(DecodeError::Bound { .. }) => {}
                other => panic!("{member} {word:?}: {other:?}"),
            }
        }
    }
}

/// The reader is open: a well-formed word no list registers decodes, and is
/// written back as it came.
#[test]
fn turn_waiting_accepts_an_unregistered_well_formed_cause_and_scope() {
    let widest = "w".repeat(64);
    for (cause, scope) in [
        ("provider_window", "workspace"),
        ("a", "a0__"),
        (widest.as_str(), widest.as_str()),
    ] {
        assert!(
            !TURN_WAITING_CAUSES.contains(&cause),
            "{cause} is registered"
        );
        let line = String::from_utf8(common::mutate(
            TURN_WAITING_LINE,
            r#""cause":"concurrency","scope":"team""#,
            &format!(r#""cause":"{cause}","scope":"{scope}""#),
        ))
        .expect("UTF-8");
        let body = turn_waiting_of(line.as_bytes())
            .unwrap_or_else(|error| panic!("{cause} {scope}: {error}"));
        assert_eq!(body.cause.as_str(), cause);
        assert_eq!(body.scope.as_str(), scope);
        let event = Event {
            cursor: None,
            generation: Generation(1),
            thread: common::thread_id(),
            payload: EventPayload::TurnWaiting(body),
        };
        let written =
            encode(&Message::notification(Notification::new(event)), BODY_MAX).expect("encode");
        assert_eq!(String::from_utf8(written).expect("UTF-8"), line);
    }
}

/// M16 part 6 (the contract custodian's ruling of 17 November 2026): the
/// capability rule of `rocket.app/1` is extended to an event kind. The list
/// of kinds is closed, so a reader built before `turn_waiting` refuses its
/// frame; the host therefore sends the kind only on a connection whose
/// `initialize` answer granted the word `turn/waiting`, and
/// [`EventPayload::capability`] names that word. Every other kind has none
/// and is sent on every connection. The kinds are read from the schema's
/// closed list, not from a list in this file, and the fixtures hold one
/// event of each.
///
/// Mutations that make it red: no word for `turn_waiting`; a word for any
/// other kind; another spelling of the word; the word granting a method.
#[test]
fn turn_waiting_is_the_one_event_kind_with_a_capability_word_and_the_word_is_turn_waiting() {
    let schema = EventPayload::schema();
    let kinds: BTreeSet<String> = schema["oneOf"]
        .as_array()
        .expect("the payload schema is a oneOf")
        .iter()
        .map(|option| {
            option["properties"]["kind"]["const"]
                .as_str()
                .expect("a kind word")
                .to_owned()
        })
        .collect();
    assert!(
        kinds.contains("turn_waiting") && kinds.len() > 1,
        "OBSERVED the kinds of the schema's closed list: {kinds:?}; EXPECTED turn_waiting and the others"
    );

    let mut asked: BTreeSet<String> = BTreeSet::new();
    for event in common::events() {
        let kind = serde_json::to_value(&event.payload).expect("payload")["kind"]
            .as_str()
            .expect("kind")
            .to_owned();
        let expected = if kind == "turn_waiting" {
            Some("turn/waiting")
        } else {
            None
        };
        assert_eq!(
            event.payload.capability(),
            expected,
            "OBSERVED the capability word of the event kind {kind} (left); EXPECTED {expected:?}: turn_waiting alone has a word, and every other kind is sent on every connection"
        );
        asked.insert(kind);
    }
    assert_eq!(
        asked, kinds,
        "OBSERVED the kinds whose word was asked, one fixture event each (left); EXPECTED every kind of the schema's closed list"
    );

    // The word as the contract spells it for a hello, and what it is not.
    assert_eq!(
        CAPABILITY_TURN_WAITING, "turn/waiting",
        "OBSERVED the contract's constant (left); EXPECTED the word on the wire"
    );
    assert!(
        Name::new(CAPABILITY_TURN_WAITING).is_ok(),
        "OBSERVED a word that is no Name; EXPECTED one a hello's capability list can carry"
    );
    for method in MethodName::ALL {
        assert_ne!(
            method.capability(),
            Some(CAPABILITY_TURN_WAITING),
            "OBSERVED the method {method} granted by the event kind's word (left); EXPECTED the word to grant no method"
        );
    }
}

/// A turn/start refused at once because the model service cannot be reached
/// (the catalogue read answers Unreachable) has a refusal word of its own
/// (row A-FIRST-TURN-WHOSE-MODEL-SERVICE-IS-AWAY-IS-TOLD-SO). It is not the
/// exec ending `throttle_unreachable`, whose one meaning is a wait that
/// reached its bound (VIBE-3832).
#[test]
fn a_turn_refused_while_the_model_service_is_away_has_its_own_reason() {
    assert!(
        ERROR_REASONS.contains(&"model_service_unreachable"),
        "model_service_unreachable is not a registered refusal reason"
    );
    assert_eq!(MODEL_SERVICE_UNREACHABLE, "model_service_unreachable");
    assert!(
        !ERROR_REASONS.contains(&"throttle_unreachable"),
        "throttle_unreachable keeps its one meaning, the exec ending"
    );
}

/// Lowercase ASCII words of letters and digits, joined by single
/// underscores, starting with a letter.
fn is_snake_case(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_lowercase())
        && text.split('_').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        })
}

/// Process rule 13: no count. Other PRs add reasons, so each reason is
/// checked on its own and the list against itself.
#[test]
fn error_reasons_are_sorted_unique_names() {
    let words = contract_values::list("rocket.app.error_reasons", "values");
    assert_eq!(ERROR_REASONS, words);
    assert_eq!(
        <ErrorData as schema::WireSchema>::schema()["properties"]["reason"]["type"],
        "string"
    );
    let reason_schema = &<ErrorData as schema::WireSchema>::schema()["properties"]["reason"];
    assert_eq!(reason_schema["pattern"], "^[a-z][a-z0-9_]*$");
    assert_eq!(
        serde_json::to_vec(&reason_schema["x-hv-registered"]).unwrap(),
        serde_json::to_vec(&ERROR_REASONS).unwrap()
    );
    assert!(reason_schema.get("enum").is_none());
    for reason in ERROR_REASONS {
        assert!(Name::new(reason).is_ok(), "{reason}");
    }
    assert!(!ERROR_REASONS.is_empty(), "ERROR_REASONS is empty");
    assert!(
        ERROR_REASONS.windows(2).all(|pair| pair[0] < pair[1]),
        "ERROR_REASONS is not sorted and unique"
    );
    for reason in ERROR_REASONS {
        assert!(is_snake_case(reason), "{reason} is not snake_case");
        let name = Name::new(reason).unwrap_or_else(|error| panic!("{reason}: {error}"));
        // The reason survives the wire: an error response carrying it
        // encodes and decodes back to itself.
        let message = Message::Error(ErrorResponse::new(
            Some(1),
            RpcError {
                code: ROCKET_ERROR,
                message: common::short("refused"),
                data: Some(ErrorData {
                    reason: name,
                    generation: None,
                    revision: None,
                    operation_id: None,
                }),
            },
        ));
        let bytes = encode(&message, BODY_MAX).unwrap_or_else(|error| panic!("{reason}: {error}"));
        let back = decode(&bytes, BODY_MAX).unwrap_or_else(|error| panic!("{reason}: {error}"));
        assert_eq!(back, message, "{reason}");
    }
}

#[test]
fn every_added_method_is_a_named_capability() {
    let first_cut = [
        MethodName::Initialize,
        MethodName::ThreadStart,
        MethodName::ThreadResume,
        MethodName::ThreadRead,
        MethodName::ItemPage,
        MethodName::TurnStart,
        MethodName::TurnSteer,
        MethodName::TurnInterrupt,
        MethodName::RequestAnswer,
        MethodName::EventsSubscribe,
    ];
    let families = [
        (CAPABILITY_AGENTS, "agent/"),
        (CAPABILITY_WORKFLOWS, "workflow/"),
        (CAPABILITY_MODELS, "model/"),
        // The two execution hand-over methods have a word of their own;
        // the longer prefix is matched first.
        (CAPABILITY_WORK_EXECUTION, "work/execution_"),
        (CAPABILITY_WORK, "work/"),
    ];
    let extensions = [
        MethodName::SkillsList,
        MethodName::McpStatus,
        MethodName::HooksList,
    ];
    let mut added = 0;
    for method in MethodName::ALL {
        if first_cut.contains(method) || !method.is_client_method() {
            assert_eq!(method.capability(), None, "{method}");
            continue;
        }
        let word = method.capability().expect("a capability word");
        assert!(Name::new(word).is_ok(), "{word}");
        added += 1;
        let family = families
            .iter()
            .find(|(_, prefix)| method.wire().starts_with(prefix));
        if let Some((family_word, _)) = family {
            assert_eq!(word, *family_word, "{method}");
        } else if extensions.contains(method) {
            assert_eq!(word, CAPABILITY_EXTENSIONS, "{method}");
        } else {
            assert_eq!(word, method.wire(), "a method's word is its name: {method}");
        }
    }
    // Twenty-six before the Work socket family; fifteen more with `work/*`
    // (twelve, the offer of a verification among them since VIBE-3404),
    // `work/execution` (two) and `workspace/enroll` (its own word); then
    // `workspace/files` (its own word, VIBE-3720 v2).
    assert_eq!(added, 42);
    assert_eq!(MethodName::ThreadFork.capability(), Some("thread/fork"));
    assert_eq!(MethodName::AgentSend.capability(), Some("agent/*"));
    assert_eq!(
        MethodName::ALL
            .iter()
            .filter(|method| method.is_server_request())
            .count(),
        7
    );
    for method in [
        MethodName::TurnQueue,
        MethodName::ThreadFork,
        MethodName::ReviewStart,
        MethodName::AgentSend,
        MethodName::WorkflowCancel,
    ] {
        assert!(method.is_input_bearing(), "{method}");
    }
    for method in [
        MethodName::ThreadList,
        MethodName::InputStatus,
        MethodName::AgentWait,
        MethodName::WorkflowStatus,
        MethodName::WorkflowList,
        MethodName::UsageRead,
        MethodName::WorkspaceFiles,
    ] {
        assert!(!method.is_input_bearing(), "{method}");
    }
    // Every input-bearing call carries an operation id: its parameters'
    // fixture names one.
    for (name, request) in common::requests() {
        let value = serde_json::to_value(&request).expect("value");
        let has_operation = value["params"]["body"]["operation_id"].is_string();
        if request.method.is_input_bearing() {
            assert!(has_operation, "{name} carries no operation id");
        }
    }
}

#[test]
fn content_refs_hold_only_pageable_kinds() {
    for kind in BodyKind::ALL {
        let built = ContentRef::new(*kind, PagePart::Content, 10, None, None);
        if kind.is_by_reference() {
            let content = built.expect("a by-reference kind");
            assert!(content.truncated);
        } else {
            assert_eq!(built, Err(BodyError::NotByReference(*kind)));
        }
    }
    assert_eq!(
        BodyKind::ALL
            .iter()
            .filter(|kind| kind.is_by_reference())
            .count(),
        4
    );
    let whole = ContentRef::new(
        BodyKind::Markdown,
        PagePart::Summary,
        5,
        None,
        Some(common::content("hello")),
    )
    .expect("whole content");
    assert!(!whole.truncated);
    assert_eq!(
        ContentRef::new(
            BodyKind::Markdown,
            PagePart::Summary,
            4,
            None,
            Some(common::content("hello"))
        ),
        Err(BodyError::InlineLonger {
            inline: 5,
            bytes: 4
        })
    );
}

/// A `workspace/files` row is a path relative to the workspace root, checked
/// at decode (integration's admission, 23 November 2026): an absolute path,
/// a part that climbs (`..`), an empty or `.` part and a control character
/// are refused, so a client is never handed a path outside the root.
#[test]
fn a_workspace_path_refuses_an_absolute_climbing_or_control_path_at_decode() {
    for good in [
        "note.txt",
        "docs/notes/old-note.txt",
        "a b/..c",
        ".hidden/x",
    ] {
        let path: WorkspacePath = serde_json::from_value(serde_json::json!(good))
            .unwrap_or_else(|error| panic!("OBSERVED {good:?} refused ({error}); EXPECTED kept"));
        assert_eq!(path.as_str(), good);
    }
    for bad in [
        "/etc/passwd",
        "../outside.txt",
        "docs/../../outside.txt",
        "docs//note.txt",
        "./note.txt",
        "docs/",
        "note\u{7}.txt",
        "",
    ] {
        assert!(
            serde_json::from_value::<WorkspacePath>(serde_json::json!(bad)).is_err(),
            "OBSERVED {bad:?} decoded as a workspace path; EXPECTED it refused"
        );
    }
    let long = "a".repeat(WORKSPACE_PATH_MAX_BYTES + 1);
    assert!(WorkspacePath::new(&long).is_err());
}

/// Each method no record holds is a read with its own capability word, and
/// never input-bearing, so no input disposition or exec line can name it
/// (integration's ruling of 23 November 2026, record-format's condition).
#[test]
fn an_unrecorded_method_is_a_read_with_its_own_word_and_bears_no_input() {
    assert_eq!(UNRECORDED_METHODS, &[MethodName::WorkspaceFiles]);
    for method in UNRECORDED_METHODS {
        assert!(!method.is_input_bearing(), "{method}");
        assert!(method.is_client_method(), "{method}");
        assert!(!method.is_work_port_method(), "{method}");
        assert_eq!(method.capability(), Some(method.wire()), "{method}");
    }
}
