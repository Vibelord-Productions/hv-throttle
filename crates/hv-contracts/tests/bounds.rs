//! Spec 1.14 (b), (c) and (d): the exact byte bound and one byte over, string
//! and list bounds and alphabets, unknown and missing members, frame shapes,
//! nesting, and the strictness of every member of every fixture.
#![cfg(feature = "conv-rocket-app")]

mod common;

use common::{BODY_MAX, SMALL_MAX, content, fixture_json, fixtures, item_id, mutate, thread_id};
use hv_contracts::conversation::rocket_app::codec::{DecodeError, EncodeError, decode, encode};
use hv_contracts::conversation::rocket_app::*;
use serde_json::Value;

fn delta(text: &str) -> Message {
    Message::Notification(Notification::new(Event {
        cursor: None,
        generation: Generation(1),
        thread: thread_id(),
        payload: EventPayload::ItemDelta {
            item: item_id(11),
            seq: 0,
            text: content(text),
        },
    }))
}

/// A delta whose encoding is exactly `len` bytes.
fn delta_of_len(len: usize) -> (Message, Vec<u8>) {
    let base = encode(&delta("a"), BODY_MAX).expect("encode").len();
    let message = delta(&"a".repeat(len - base + 1));
    let bytes = encode(&message, BODY_MAX).expect("encode");
    assert_eq!(bytes.len(), len);
    (message, bytes)
}

#[test]
fn the_exact_byte_bound_passes_and_one_byte_over_is_refused() {
    let (message, bytes) = delta_of_len(SMALL_MAX);
    assert_eq!(decode(&bytes, SMALL_MAX), Ok(message.clone()));
    let mut over = bytes.clone();
    over.push(b' ');
    assert_eq!(decode(&over, BODY_MAX), Ok(message.clone()));
    assert_eq!(
        decode(&over, SMALL_MAX),
        Err(DecodeError::BodyTooLarge {
            len: SMALL_MAX + 1,
            max: SMALL_MAX
        })
    );
    assert_eq!(encode(&message, SMALL_MAX), Ok(bytes));
    let (larger, _) = delta_of_len(SMALL_MAX + 1);
    assert_eq!(
        encode(&larger, SMALL_MAX),
        Err(EncodeError::BodyTooLarge {
            len: SMALL_MAX + 1,
            max: SMALL_MAX
        })
    );
}

#[test]
fn a_full_body_at_the_conversation_bound_passes_and_one_byte_over_is_refused() {
    let message = delta(&"a".repeat(CONTENT_MAX_BYTES));
    let mut bytes = encode(&message, BODY_MAX).expect("encode");
    assert!(bytes.len() < BODY_MAX);
    bytes.resize(BODY_MAX, b' ');
    assert_eq!(decode(&bytes, BODY_MAX), Ok(message));
    bytes.push(b' ');
    assert_eq!(
        decode(&bytes, BODY_MAX),
        Err(DecodeError::BodyTooLarge {
            len: BODY_MAX + 1,
            max: BODY_MAX
        })
    );
}

#[test]
fn content_over_one_chunk_is_refused_at_its_pointer() {
    let json = String::from_utf8(encode(&delta("a"), BODY_MAX).expect("encode")).expect("utf8");
    let over = mutate(
        &json,
        r#""text":"a""#,
        &format!(r#""text":"{}""#, "a".repeat(CONTENT_MAX_BYTES + 1)),
    );
    assert_eq!(
        decode(&over, BODY_MAX),
        Err(DecodeError::Bound {
            pointer: "/params/payload/body/text".to_owned(),
            error: BoundError::TooLong {
                max: CONTENT_MAX_BYTES,
                len: CONTENT_MAX_BYTES + 1
            }
        })
    );
}

#[test]
fn string_bounds_and_alphabets_are_refused_at_their_pointers() {
    let initialize = fixture_json("request initialize");
    let long_name = "c".repeat(NAME_MAX_BYTES + 1);
    assert_eq!(
        decode(
            &mutate(
                &initialize,
                r#""client":"lanes-terminal""#,
                &format!(r#""client":"{long_name}""#)
            ),
            BODY_MAX
        ),
        Err(DecodeError::Bound {
            pointer: "/params/body/client".to_owned(),
            error: BoundError::TooLong { max: 64, len: 65 }
        })
    );
    // The exact name bound passes.
    let exact = "c".repeat(NAME_MAX_BYTES);
    assert!(
        decode(
            &mutate(
                &initialize,
                r#""client":"lanes-terminal""#,
                &format!(r#""client":"{exact}""#)
            ),
            BODY_MAX
        )
        .is_ok()
    );

    let start = fixture_json("request thread/start");
    assert_eq!(
        decode(
            &mutate(
                &start,
                r#""title":"Rocket start""#,
                r#""title":"bad\u0007bell""#
            ),
            BODY_MAX
        ),
        Err(DecodeError::Bound {
            pointer: "/params/body/title".to_owned(),
            error: BoundError::Alphabet {
                alphabet: ALPHABET_TEXT,
                byte_or_char: "U+0007".to_owned()
            }
        })
    );
    assert_eq!(
        decode(
            &mutate(&start, r#""effort":"high"}}}"#, r#""effort":"hi gh"}}}"#),
            BODY_MAX
        ),
        Err(DecodeError::Bound {
            pointer: "/params/body/effort".to_owned(),
            error: BoundError::Alphabet {
                alphabet: ALPHABET_TOKEN,
                byte_or_char: "U+0020".to_owned()
            }
        })
    );
    assert_eq!(
        decode(
            &mutate(
                &start,
                r#""operation_id":"018f6b1e-7c3a-7d4e-9f00-000000000001""#,
                &format!(r#""operation_id":"{}""#, "a".repeat(36))
            ),
            BODY_MAX
        ),
        Err(DecodeError::Bound {
            pointer: "/params/body/operation_id".to_owned(),
            error: BoundError::NotAnOperationId
        })
    );
    assert_eq!(
        decode(
            &mutate(&start, r#""title":"Rocket start""#, r#""title":"""#),
            BODY_MAX
        ),
        Err(DecodeError::Bound {
            pointer: "/params/body/title".to_owned(),
            error: BoundError::Empty
        })
    );
}

#[test]
fn list_and_limit_bounds_are_refused_at_their_pointers() {
    let command = fixture_json("request approval/command");
    let flags = [r#""network""#; LIST_MAX + 1].join(",");
    assert_eq!(
        decode(
            &mutate(
                &command,
                r#""risk_flags":["network"]"#,
                &format!(r#""risk_flags":[{flags}]"#)
            ),
            BODY_MAX
        ),
        Err(DecodeError::Bound {
            pointer: "/params/body/payload/body/risk_flags".to_owned(),
            error: BoundError::TooMany { max: 64, len: 65 }
        })
    );
    let exact = [r#""network""#; LIST_MAX].join(",");
    assert!(
        decode(
            &mutate(
                &command,
                r#""risk_flags":["network"]"#,
                &format!(r#""risk_flags":[{exact}]"#)
            ),
            BODY_MAX
        )
        .is_ok()
    );

    let read = fixture_json("request thread/read");
    for (limit, accepted) in [(0, false), (1, true), (500, true), (501, false)] {
        let result = decode(
            &mutate(&read, r#""limit":100"#, &format!(r#""limit":{limit}"#)),
            BODY_MAX,
        );
        if accepted {
            assert!(result.is_ok(), "limit {limit}: {result:?}");
        } else {
            assert_eq!(
                result,
                Err(DecodeError::Bound {
                    pointer: "/params/body/limit".to_owned(),
                    error: BoundError::OutOfRange {
                        min: 1,
                        max: 500,
                        value: limit
                    }
                }),
                "limit {limit}"
            );
        }
    }
}

#[test]
fn digests_and_operation_ids_check_their_form() {
    let hex = "0123456789abcdef".repeat(4);
    assert!(Digest::new(&format!("sha256:{hex}")).is_ok());
    assert_eq!(
        Digest::new(&format!("sha256:{}", hex.to_uppercase())),
        Err(BoundError::Alphabet {
            alphabet: ALPHABET_PAYLOAD_DIGEST,
            byte_or_char: "U+0041".to_owned()
        })
    );
    assert_eq!(
        Digest::new("sha256:abc"),
        Err(BoundError::Alphabet {
            alphabet: ALPHABET_PAYLOAD_DIGEST,
            byte_or_char: "a short value".to_owned()
        })
    );
    let upper = format!(r#""sha256:{}""#, hex.to_uppercase());
    let error = serde_json::from_str::<Digest>(&upper).expect_err("uppercase digest");
    assert!(
        error
            .to_string()
            .starts_with("bound: payload-digest alphabet refuses U+0041")
    );

    assert!(OperationId::new("018f6b1e-7c3a-7d4e-9f00-0123456789ab").is_ok());
    for bad in [
        "a".repeat(36),
        "018f6b1e-7c3a-4d4e-9f00-0123456789ab".to_owned(), // version 4
        "018f6b1e-7c3a-7d4e-7f00-0123456789ab".to_owned(), // variant 0
        "018F6B1E-7C3A-7D4E-9F00-0123456789AB".to_owned(), // uppercase
        "018f6b1e7c3a-7d4e-9f00-0123456789ab0".to_owned(), // hyphen moved
    ] {
        assert_eq!(
            OperationId::new(&bad),
            Err(BoundError::NotAnOperationId),
            "{bad}"
        );
    }
}

#[test]
fn bound_errors_read_back_from_their_text() {
    let errors = [
        BoundError::Empty,
        BoundError::TooLong { max: 64, len: 65 },
        BoundError::Alphabet {
            alphabet: ALPHABET_TEXT,
            byte_or_char: "U+0007".to_owned(),
        },
        BoundError::Alphabet {
            alphabet: ALPHABET_PAYLOAD_DIGEST,
            byte_or_char: "a short value".to_owned(),
        },
        BoundError::TooMany { max: 64, len: 65 },
        BoundError::NotAnOperationId,
        BoundError::OutOfRange {
            min: 1,
            max: 500,
            value: 501,
        },
    ];
    for error in errors {
        assert_eq!(
            BoundError::from_message(&error.to_string()),
            Some(error.clone())
        );
    }
    assert_eq!(BoundError::from_message("unknown field `x`"), None);
}

#[test]
fn unknown_members_are_refused_at_every_level() {
    let initialize = fixture_json("request initialize");
    let cases = [
        (r#"{"jsonrpc""#, r#"{"extra":1,"jsonrpc""#, ""),
        (r#""params":{"#, r#""params":{"extra":1,"#, "/params"),
        (r#""body":{"#, r#""body":{"extra":1,"#, "/params/body"),
    ];
    for (from, to, pointer) in cases {
        assert_eq!(
            decode(&mutate(&initialize, from, to), BODY_MAX),
            Err(DecodeError::UnknownField {
                pointer: pointer.to_owned(),
                field: "extra".to_owned()
            }),
            "{to}"
        );
    }
    let started = fixture_json("notification item_started #2");
    assert_eq!(
        decode(
            &mutate(&started, r#""item":{"id""#, r#""item":{"extra":1,"id""#),
            BODY_MAX
        ),
        Err(DecodeError::UnknownField {
            pointer: "/params/payload/body/item".to_owned(),
            field: "extra".to_owned()
        })
    );
    // A member after the last one, inside a nested item body.
    assert_eq!(
        decode(
            &mutate(
                &started,
                r#""truncated":false}"#,
                r#""truncated":false,"extra":1}"#
            ),
            BODY_MAX
        ),
        Err(DecodeError::UnknownField {
            pointer: "/params/payload/body/item/body/body".to_owned(),
            field: "extra".to_owned()
        })
    );
}

#[test]
fn missing_members_are_refused_even_when_nullable() {
    let start = fixture_json("request thread/start");
    assert_eq!(
        decode(&mutate(&start, r#","effort":"high"}}}"#, "}}}"), BODY_MAX),
        Err(DecodeError::MissingField {
            pointer: "/params/body".to_owned(),
            field: "effort".to_owned()
        })
    );
    assert_eq!(
        decode(&mutate(&start, r#"{"jsonrpc":"2.0","#, "{"), BODY_MAX),
        Err(DecodeError::MissingField {
            pointer: String::new(),
            field: "jsonrpc".to_owned()
        })
    );
}

#[test]
fn frames_are_detected_by_their_members() {
    let response = fixture_json("response initialize #0");
    let mixed = mutate(
        &response,
        r#""result":"#,
        r#""error":{"code":-32000,"message":"x","data":null},"result":"#,
    );
    assert_eq!(decode(&mixed, BODY_MAX), Err(DecodeError::MixedFrame));
    let request = fixture_json("request initialize");
    assert_eq!(
        decode(
            &mutate(&request, r#""params":"#, r#""result":1,"params":"#),
            BODY_MAX
        ),
        Err(DecodeError::MixedFrame)
    );
    assert_eq!(decode(b"{}", BODY_MAX), Err(DecodeError::UnknownFrame));
    assert_eq!(decode(b"[]", BODY_MAX), Err(DecodeError::UnknownFrame));
    assert_eq!(decode(b"\"x\"", BODY_MAX), Err(DecodeError::UnknownFrame));
    assert_eq!(decode(b"", BODY_MAX), Err(DecodeError::Empty));
    assert_eq!(
        decode(b"{\"a\":\"\xff\"}", BODY_MAX),
        Err(DecodeError::NotUtf8 { valid_up_to: 6 })
    );
    assert!(matches!(
        decode(b"{\"jsonrpc\":", BODY_MAX),
        Err(DecodeError::Json { line: 1, .. })
    ));
    assert!(matches!(
        decode(&mutate(&request, "}}}", "}}} x"), BODY_MAX),
        Err(DecodeError::Json { .. })
    ));
}

#[test]
fn the_jsonrpc_constant_is_enforced() {
    let request = fixture_json("request initialize");
    assert_eq!(
        decode(
            &mutate(&request, r#""jsonrpc":"2.0""#, r#""jsonrpc":"1.0""#),
            BODY_MAX
        ),
        Err(DecodeError::Enum {
            pointer: "/jsonrpc".to_owned(),
            value: "1.0".to_owned()
        })
    );
}

#[test]
fn unknown_enum_spellings_are_refused_at_their_pointers() {
    let started = fixture_json("notification item_started #2");
    assert_eq!(
        decode(
            &mutate(&started, r#""status":"running""#, r#""status":"walking""#),
            BODY_MAX
        ),
        Err(DecodeError::Enum {
            pointer: "/params/payload/body/item/status".to_owned(),
            value: "walking".to_owned()
        })
    );
    assert_eq!(
        decode(
            &mutate(
                &started,
                r#""kind":"item_started""#,
                r#""kind":"item_walked""#
            ),
            BODY_MAX
        ),
        Err(DecodeError::Enum {
            pointer: "/params/payload/kind".to_owned(),
            value: "item_walked".to_owned()
        })
    );
}

#[test]
fn nesting_is_bounded_before_parsing() {
    let deep = format!(
        "{}{}",
        "[".repeat(NESTING_DEPTH + 1),
        "]".repeat(NESTING_DEPTH + 1)
    );
    assert_eq!(
        decode(deep.as_bytes(), BODY_MAX),
        Err(DecodeError::NestingTooDeep { max: 32 })
    );
    let at_bound = format!("{}{}", "[".repeat(NESTING_DEPTH), "]".repeat(NESTING_DEPTH));
    assert_eq!(
        decode(at_bound.as_bytes(), BODY_MAX),
        Err(DecodeError::UnknownFrame)
    );
    // Brackets inside strings do not count.
    let quoted = format!(
        r#"{{"jsonrpc":"2.0","method":"event","params":"{}"}}"#,
        "[".repeat(40)
    );
    assert!(!matches!(
        decode(quoted.as_bytes(), BODY_MAX),
        Err(DecodeError::NestingTooDeep { .. })
    ));
}

const NESTING_DEPTH: usize = codec::NESTING_MAX;

#[test]
fn method_and_parameters_must_agree() {
    let request = fixture_json("request initialize");
    assert_eq!(
        decode(
            &mutate(
                &request,
                r#""method":"initialize","params""#,
                r#""method":"thread/start","params""#
            ),
            BODY_MAX
        ),
        Err(DecodeError::MethodMismatch {
            method: "thread/start".to_owned(),
            params: "initialize".to_owned()
        })
    );
    let command = fixture_json("request approval/command");
    assert_eq!(
        decode(
            &mutate(
                &command,
                r#""params":{"method":"approval/command""#,
                r#""params":{"method":"input/request""#
            ),
            BODY_MAX
        ),
        Err(DecodeError::MethodMismatch {
            method: "approval/command".to_owned(),
            params: "input/request".to_owned()
        })
    );
    // Both method names agree, but the payload is of another kind.
    let both = String::from_utf8(mutate(
        &command,
        r#""method":"approval/command","params":{"method":"approval/command""#,
        r#""method":"input/request","params":{"method":"input/request""#,
    ))
    .expect("utf8");
    assert_eq!(
        decode(both.as_bytes(), BODY_MAX),
        Err(DecodeError::MethodMismatch {
            method: "input/request".to_owned(),
            params: "approval/command".to_owned()
        })
    );
    let notification = fixture_json("notification resync #9");
    assert_eq!(
        decode(
            &mutate(
                &notification,
                r#""method":"event""#,
                r#""method":"initialize""#
            ),
            BODY_MAX
        ),
        Err(DecodeError::MethodMismatch {
            method: "initialize".to_owned(),
            params: "event".to_owned()
        })
    );
}

#[test]
fn alternative_shapes_serde_would_accept_are_refused() {
    let initialize = fixture_json("request initialize");
    // A struct written as an array.
    let as_array = mutate(
        &initialize,
        r#""body":{"protocol":"rocket.app","version":1,"client":"lanes-terminal","capabilities":["pages"]}"#,
        r#""body":["rocket.app",1,"lanes-terminal",["pages"]]"#,
    );
    assert!(matches!(
        decode(&as_array, BODY_MAX),
        Err(DecodeError::Invalid { ref pointer, ref message })
            if pointer == "/params/body" && message.starts_with("invalid type: sequence")
    ));
    // An adjacent tag written as an object.
    let tag_object = mutate(
        &initialize,
        r#""params":{"method":"initialize""#,
        r#""params":{"method":{"initialize":null}"#,
    );
    assert!(matches!(
        decode(&tag_object, BODY_MAX),
        Err(DecodeError::Invalid { ref pointer, .. }) if pointer == "/params/method"
    ));
    // A unit enum written as an object.
    let started = fixture_json("notification item_started #2");
    let enum_object = mutate(
        &started,
        r#""status":"running""#,
        r#""status":{"running":null}"#,
    );
    assert!(matches!(
        decode(&enum_object, BODY_MAX),
        Err(DecodeError::Invalid { ref pointer, .. })
            if pointer == "/params/payload/body/item/status"
    ));
}

/// Every member of every object in `value`, as paths of keys and indices.
fn member_paths(value: &Value, path: &mut Vec<String>, out: &mut Vec<Vec<String>>) {
    match value {
        Value::Object(map) => {
            for (key, member) in map {
                path.push(key.clone());
                out.push(path.clone());
                member_paths(member, path, out);
                path.pop();
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                path.push(index.to_string());
                member_paths(item, path, out);
                path.pop();
            }
        }
        _ => {}
    }
}

fn at_mut<'v>(value: &'v mut Value, path: &[String]) -> &'v mut Value {
    path.iter().fold(value, |here, segment| match here {
        Value::Object(map) => map.get_mut(segment).expect("member"),
        Value::Array(items) => &mut items[segment.parse::<usize>().expect("index")],
        _ => panic!("no container at {segment}"),
    })
}

fn pointer_of(path: &[String]) -> String {
    path.iter().map(|segment| format!("/{segment}")).collect()
}

/// Every member is required: removing any one member of any object of any
/// fixture is refused (an `Option` member included), and adding an unknown
/// member to any object is refused. This is what makes the decoder agree with
/// the schemas, where every member is required and every object is strict.
#[test]
fn every_member_of_every_fixture_is_required_and_every_object_is_strict() {
    let mut checked = 0usize;
    for (name, message) in fixtures() {
        let value = serde_json::to_value(message).expect("value");
        let mut paths = Vec::new();
        member_paths(&value, &mut Vec::new(), &mut paths);
        for path in &paths {
            let (last, parent) = path.split_last().expect("path");
            let mut without = value.clone();
            if let Value::Object(map) = at_mut(&mut without, parent) {
                map.remove(last);
            }
            let bytes = serde_json::to_vec(&without).expect("bytes");
            let result = decode(&bytes, BODY_MAX);
            assert!(
                result.is_err(),
                "{name}: removing {} was accepted",
                pointer_of(path)
            );
            checked += 1;
        }
        let mut objects = vec![Vec::new()];
        objects.extend(
            paths
                .iter()
                .filter(|path| {
                    let mut probe = value.clone();
                    at_mut(&mut probe, path).is_object()
                })
                .cloned(),
        );
        for path in objects {
            let mut with = value.clone();
            if let Value::Object(map) = at_mut(&mut with, &path) {
                map.insert("zz_unknown".to_owned(), Value::from(1));
            }
            let bytes = serde_json::to_vec(&with).expect("bytes");
            let result = decode(&bytes, BODY_MAX);
            assert!(
                matches!(result, Err(DecodeError::UnknownField { ref field, .. }) if field == "zz_unknown")
                    || matches!(result, Err(DecodeError::MixedFrame)),
                "{name}: an unknown member at {} gave {result:?}",
                pointer_of(&path)
            );
            checked += 1;
        }
    }
    assert!(checked > 1000, "only {checked} mutations");
}

/// A tool item whose structured table is `table`, as an `item_started`
/// notification.
fn table_notification(table: TableBody) -> Message {
    let mut tool = common::tool();
    if let ItemBody::Tool(body) = &mut tool {
        body.structured = Some(table);
    }
    let item = common::item(5, ItemStatus::Completed, tool);
    Message::Notification(Notification::new(Event {
        cursor: Some(common::cursor(1)),
        generation: Generation(1),
        thread: thread_id(),
        payload: EventPayload::ItemStarted { item },
    }))
}

/// The worst inline table (spec A-D5): every column and cell a label of
/// `LABEL_MAX_BYTES` that JSON must escape, so each encodes to twice its
/// bytes. It still encodes, with room to spare, under the conversation body
/// fixture.
#[test]
fn the_worst_inline_table_fits_the_body_fixture() {
    let cell = "\"".repeat(LABEL_MAX_BYTES);
    let row = || {
        BoundedVec::new(vec![common::label(&cell); TABLE_COLUMNS_MAX]).expect("a full row")
    };
    let table = TableBody::new(
        row(),
        BoundedVec::new((0..LIST_MAX).map(|_| row()).collect()).expect("full rows"),
        None,
    )
    .expect("the worst table");
    let message = table_notification(table);
    // CONVERSATION_BODY_MAX_BYTES fixture, HC-3 item 4
    let bytes = encode(&message, BODY_MAX).expect("the worst table encodes");
    let cells = (LIST_MAX + 1) * TABLE_COLUMNS_MAX;
    assert!(bytes.len() > cells * 2 * LABEL_MAX_BYTES, "{}", bytes.len());
    assert!(bytes.len() < BODY_MAX / 2 + 64 * 1024, "{}", bytes.len());
    assert_eq!(decode(&bytes, BODY_MAX), Ok(message));
}

#[test]
fn a_table_refuses_a_ragged_row_and_too_many_columns() {
    let page = fixture_json("response thread/read #3");
    let ragged = mutate(
        &page,
        r#"["select","14","0"]"#,
        r#"["select","14"]"#,
    );
    match decode(&ragged, BODY_MAX) {
        Err(DecodeError::Invalid { pointer, message }) => {
            assert_eq!(pointer, "/result/body/items/4/body/body/structured");
            assert!(
                message.starts_with("table row 0 has 2 cells, the table has 3 columns"),
                "{message}"
            );
        }
        other => panic!("a ragged row decoded: {other:?}"),
    }
    let columns = [r#""c""#; TABLE_COLUMNS_MAX + 1].join(",");
    assert_eq!(
        decode(
            &mutate(
                &page,
                r#""columns":["suite","passed","failed"]"#,
                &format!(r#""columns":[{columns}]"#)
            ),
            BODY_MAX
        ),
        Err(DecodeError::Bound {
            pointer: "/result/body/items/4/body/body/structured/columns".to_owned(),
            error: BoundError::TooMany {
                max: TABLE_COLUMNS_MAX,
                len: TABLE_COLUMNS_MAX + 1
            }
        })
    );
}

/// A by-reference chunk may be exactly one content chunk; one byte more is
/// refused at its pointer.
#[test]
fn a_content_ref_inline_chunk_is_bounded_at_one_chunk() {
    let full = "a".repeat(CONTENT_MAX_BYTES);
    let rest = ContentRef::new(
        BodyKind::Table,
        PagePart::Structured,
        CONTENT_MAX_BYTES as u64 + 1,
        None,
        Some(content(&full)),
    )
    .expect("an exact chunk");
    assert!(rest.truncated);
    let mut table = common::test_table();
    table.rest = Some(rest);
    let message = table_notification(table);
    let bytes = encode(&message, BODY_MAX).expect("encode");
    assert_eq!(decode(&bytes, BODY_MAX), Ok(message));
    let json = String::from_utf8(bytes).expect("utf8");
    let over = mutate(
        &json,
        &format!(r#""inline":"{full}""#),
        &format!(r#""inline":"{full}a""#),
    );
    assert_eq!(
        decode(&over, BODY_MAX),
        Err(DecodeError::Bound {
            pointer: "/params/payload/body/item/body/body/structured/rest/inline".to_owned(),
            error: BoundError::TooLong {
                max: CONTENT_MAX_BYTES,
                len: CONTENT_MAX_BYTES + 1
            }
        })
    );
    // A chunk longer than the content it starts is refused.
    let short = mutate(
        &json,
        &format!(r#""bytes":{}"#, CONTENT_MAX_BYTES + 1),
        r#""bytes":3"#,
    );
    assert!(matches!(
        decode(&short, BODY_MAX),
        Err(DecodeError::Invalid { ref pointer, .. })
            if pointer == "/params/payload/body/item/body/body/structured/rest"
    ));
}

/// A terminal block's first ANSI chunk may be exactly one content chunk,
/// and the block encodes and decodes under the body fixture; one byte more
/// is refused at its pointer (PRD section 5B.22 rule 4: the block's bytes
/// are read in pages, never inline past the first chunk).
#[test]
fn a_pty_block_inline_chunk_is_bounded_at_one_chunk() {
    let full = "a".repeat(CONTENT_MAX_BYTES);
    let mut block = common::pty_block();
    if let ItemBody::PtyBlock(body) = &mut block {
        body.ansi = Some(
            ContentRef::new(
                BodyKind::AnsiRef,
                PagePart::Ansi,
                CONTENT_MAX_BYTES as u64 * 3,
                None,
                Some(content(&full)),
            )
            .expect("an exact chunk"),
        );
    }
    let item = common::item(13, ItemStatus::Completed, block);
    let message = Message::Notification(Notification::new(Event {
        cursor: Some(common::cursor(1)),
        generation: Generation(1),
        thread: thread_id(),
        payload: EventPayload::ItemCompleted { item },
    }));
    // CONVERSATION_BODY_MAX_BYTES fixture, HC-3 item 4
    let bytes = encode(&message, BODY_MAX).expect("encode");
    assert_eq!(decode(&bytes, BODY_MAX), Ok(message));
    let json = String::from_utf8(bytes).expect("utf8");
    let over = mutate(
        &json,
        &format!(r#""inline":"{full}""#),
        &format!(r#""inline":"{full}a""#),
    );
    assert_eq!(
        decode(&over, BODY_MAX),
        Err(DecodeError::Bound {
            pointer: "/params/payload/body/item/body/body/ansi/inline".to_owned(),
            error: BoundError::TooLong {
                max: CONTENT_MAX_BYTES,
                len: CONTENT_MAX_BYTES + 1
            }
        })
    );
}
