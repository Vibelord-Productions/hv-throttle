//! SPEC-TOOLS section 10.2, `tools_native.rs`: the native argument types and
//! their decoder (PRD RKT-TL-1; decision D-T1).
//!
//! Each argument struct round-trips through its canonical form; an unknown
//! member is refused with its pointer by both the schema check and the
//! struct; the members that must not be empty are refused empty; every
//! bound is refused one byte over and accepted at the bound; `null`
//! optionals decode as absent; the digest ignores member order and spacing.

mod native_fixture;

use hv_contracts::model::WireEnum;
use hv_contracts::tools::native::{
    ArgumentError, DefaultAsking, NativeTool, ReadArgs, TodoState, ToolArguments, WriteArgs,
    text_digest,
};
use hv_contracts::tools::schema::native_schema;
use native_fixture::{bounds, example, examples, filler, string_bounds};
use serde_json::Value;
use std::collections::BTreeSet;

fn decode(tool: NativeTool, text: &str) -> Result<ToolArguments, ArgumentError> {
    ToolArguments::decode(tool, text, &bounds())
}

fn with_member(tool: NativeTool, pointer: &str, value: Value) -> String {
    let mut json: Value = serde_json::from_str(example(tool)).unwrap();
    *json
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("{tool}: no member {pointer}")) = value;
    serde_json::to_string(&json).unwrap()
}

#[test]
fn the_native_tools_are_the_proposed_list_in_pack_order() {
    let words: Vec<&str> = NativeTool::ALL.iter().map(|tool| tool.wire()).collect();
    assert_eq!(
        words,
        [
            "read",
            "ls",
            "glob",
            "grep",
            "edit",
            "write",
            "apply_patch",
            "shell",
            "shell_poll",
            "shell_input",
            "shell_stop",
            "web_fetch",
            "ask_user",
            "todo",
            "context_edit",
            "memory_write",
            "spawn_agent",
            "send_message",
            "wait_agent",
            "interrupt_agent",
            "list_agents",
        ]
    );
    let internal: Vec<&str> = NativeTool::ALL
        .iter()
        .filter(|tool| tool.is_engine_internal())
        .map(|tool| tool.wire())
        .collect();
    assert_eq!(
        internal,
        [
            "ask_user",
            "todo",
            "context_edit",
            "memory_write",
            "spawn_agent",
            "send_message",
            "wait_agent",
            "interrupt_agent",
            "list_agents",
        ]
    );
}

#[test]
fn every_example_decodes_and_round_trips_through_its_canonical_form() {
    let examples = examples();
    assert_eq!(
        examples.len(),
        NativeTool::ALL.len(),
        "one example per tool"
    );
    for (tool, text) in examples {
        let decoded = decode(tool, text).unwrap_or_else(|error| panic!("{tool}: {error}"));
        assert_eq!(decoded.tool(), tool);
        let canonical = decoded.canonical_json();
        assert_eq!(
            decode(tool, &canonical).unwrap(),
            decoded,
            "{tool}: the canonical form decodes to the same value"
        );
        assert!(
            canonical.starts_with('{') && !canonical.contains('\n'),
            "{tool}: the canonical form is compact"
        );
    }
}

#[test]
fn an_unknown_member_is_refused_with_its_pointer_by_both_layers() {
    for (tool, text) in examples() {
        let planted = format!(r#"{{"api_key":"planted",{}"#, &text[1..]);
        assert_eq!(
            decode(tool, &planted),
            Err(ArgumentError::UnknownField {
                field: "/api_key".to_owned()
            }),
            "{tool}"
        );
        // Sabotage legs: either layer alone refuses the extra member, so a
        // decoder that drops one of them is still caught by the other.
        assert!(
            native_schema(tool, &bounds()).check(&planted).is_err(),
            "{tool}: the schema check"
        );
    }
    let planted = r#"{"path":"a","offset":null,"limit":null,"api_key":"x"}"#;
    assert!(serde_json::from_str::<ReadArgs>(planted).is_err());
    let planted = r#"{"path":"a","content":"b","mode":"0777"}"#;
    assert!(serde_json::from_str::<WriteArgs>(planted).is_err());
    assert_eq!(
        ArgumentError::UnknownField {
            field: "/api_key".to_owned()
        }
        .to_string(),
        "unknown field /api_key"
    );
}

#[test]
fn members_that_name_a_target_are_refused_empty() {
    for (tool, pointer) in [
        (NativeTool::Read, "/path"),
        (NativeTool::Ls, "/path"),
        (NativeTool::Glob, "/pattern"),
        (NativeTool::Grep, "/pattern"),
        (NativeTool::Edit, "/path"),
        (NativeTool::Edit, "/old"),
        (NativeTool::Write, "/path"),
        (NativeTool::Shell, "/command"),
        (NativeTool::WebFetch, "/url"),
        (NativeTool::ShellPoll, "/session"),
        (NativeTool::SpawnAgent, "/task"),
        (NativeTool::MemoryWrite, "/content"),
    ] {
        let text = with_member(tool, pointer, Value::from(""));
        assert_eq!(
            decode(tool, &text),
            Err(ArgumentError::Empty {
                field: pointer.to_owned()
            }),
            "{tool}{pointer}"
        );
    }
    // An edit's replacement and a written file may be empty.
    assert!(
        decode(
            NativeTool::Edit,
            &with_member(NativeTool::Edit, "/new", Value::from(""))
        )
        .is_ok()
    );
    assert!(
        decode(
            NativeTool::Write,
            &with_member(NativeTool::Write, "/content", Value::from(""))
        )
        .is_ok()
    );
}

#[test]
fn every_string_bound_is_refused_one_byte_over_and_accepted_at_the_bound() {
    let bounds = bounds();
    for (tool, pointer, bound) in string_bounds() {
        let max = bound.of(&bounds);
        let len = usize::try_from(max).unwrap();
        let at = with_member(tool, pointer, Value::from(filler(pointer, len)));
        assert!(decode(tool, &at).is_ok(), "{tool}{pointer} at {max}");
        let over = with_member(tool, pointer, Value::from(filler(pointer, len + 1)));
        assert_eq!(
            decode(tool, &over),
            Err(ArgumentError::TooLong {
                field: pointer.to_owned(),
                max_bytes: max
            }),
            "{tool}{pointer} at {max} + 1"
        );
    }
}

#[test]
fn the_whole_text_is_bounded_and_lengths_count_bytes() {
    let max = usize::try_from(bounds().max_argument_bytes).unwrap();
    let base = r#"{"path":"a","content":"b"}"#;
    let at = format!("{base}{}", " ".repeat(max - base.len()));
    assert_eq!(at.len(), max);
    assert!(decode(NativeTool::Write, &at).is_ok());
    let over = format!("{at} ");
    assert_eq!(
        decode(NativeTool::Write, &over),
        Err(ArgumentError::TooLong {
            field: String::new(),
            max_bytes: bounds().max_argument_bytes
        })
    );
    assert_eq!(
        decode(NativeTool::Write, &over).unwrap_err().to_string(),
        format!("the argument text is longer than {max} bytes")
    );
    // A two-byte character counts twice: 32 of them fill a 64-byte path.
    let path = "\u{e9}".repeat(32);
    let text = with_member(NativeTool::Read, "/path", Value::from(path.clone()));
    assert!(decode(NativeTool::Read, &text).is_ok());
    let text = with_member(NativeTool::Read, "/path", Value::from(format!("{path}a")));
    assert!(matches!(
        decode(NativeTool::Read, &text),
        Err(ArgumentError::TooLong { .. })
    ));
}

#[test]
fn lists_are_bounded() {
    let bounds = bounds();
    let cases = [
        (NativeTool::AskUser, "/options", bounds.max_options),
        (NativeTool::Todo, "/items", bounds.max_todo_items),
        (NativeTool::MemoryWrite, "/evidence", bounds.max_list_items),
    ];
    for (tool, pointer, max) in cases {
        let json: Value = serde_json::from_str(example(tool)).unwrap();
        let item = json.pointer(&format!("{pointer}/0")).unwrap().clone();
        let count = usize::try_from(max).unwrap();
        let at = with_member(tool, pointer, Value::from(vec![item.clone(); count]));
        assert!(decode(tool, &at).is_ok(), "{tool}{pointer} at {max}");
        let over = with_member(tool, pointer, Value::from(vec![item; count + 1]));
        assert_eq!(
            decode(tool, &over),
            Err(ArgumentError::OutOfRange {
                field: pointer.to_owned(),
                max: u64::from(max)
            }),
            "{tool}{pointer}"
        );
    }
}

#[test]
fn integers_are_unsigned_and_within_their_type() {
    let u32_max = u64::from(u32::MAX);
    let text = with_member(NativeTool::Ls, "/depth", Value::from(u32_max));
    assert!(decode(NativeTool::Ls, &text).is_ok());
    let text = with_member(NativeTool::Ls, "/depth", Value::from(u32_max + 1));
    assert_eq!(
        decode(NativeTool::Ls, &text),
        Err(ArgumentError::OutOfRange {
            field: "/depth".to_owned(),
            max: u32_max
        })
    );
    let text = r#"{"path":"a","offset":18446744073709551615}"#;
    assert!(decode(NativeTool::Read, text).is_ok());
    let text = r#"{"path":"a","offset":18446744073709551616}"#;
    assert_eq!(
        decode(NativeTool::Read, text),
        Err(ArgumentError::OutOfRange {
            field: "/offset".to_owned(),
            max: u64::MAX
        })
    );
    for wrong in ["-1", "1.5", "1e3", "\"3\""] {
        let text = format!(r#"{{"path":"a","offset":{wrong}}}"#);
        assert_eq!(
            decode(NativeTool::Read, &text),
            Err(ArgumentError::WrongType {
                field: "/offset".to_owned()
            }),
            "{wrong}"
        );
    }
}

#[test]
fn null_optionals_decode_as_absent_and_a_null_required_member_is_refused() {
    let text = r#"{"path":"src/lib.rs","offset":null,"limit":null}"#;
    assert_eq!(
        decode(NativeTool::Read, text),
        Ok(ToolArguments::Read(ReadArgs {
            path: "src/lib.rs".to_owned(),
            offset: None,
            limit: None,
        }))
    );
    assert_eq!(
        decode(NativeTool::Read, r#"{"path":"src/lib.rs"}"#),
        decode(NativeTool::Read, text)
    );
    assert_eq!(
        decode(NativeTool::Read, r#"{"path":null}"#),
        Err(ArgumentError::WrongType {
            field: "/path".to_owned()
        })
    );
}

#[test]
fn shape_faults_name_their_member() {
    assert_eq!(
        decode(NativeTool::Read, r#"{"offset":3}"#),
        Err(ArgumentError::Missing {
            field: "/path".to_owned()
        })
    );
    assert_eq!(
        decode(NativeTool::Read, r#"{"path":5}"#),
        Err(ArgumentError::WrongType {
            field: "/path".to_owned()
        })
    );
    assert_eq!(
        decode(NativeTool::Read, r#"{"path":"a","path":"b"}"#),
        Err(ArgumentError::Duplicate {
            field: "/path".to_owned()
        })
    );
    let state = with_member(NativeTool::Todo, "/items/1/state", Value::from("later"));
    assert_eq!(
        decode(NativeTool::Todo, &state),
        Err(ArgumentError::NotOneOf {
            field: "/items/1/state".to_owned()
        })
    );
    let words: Vec<&str> = TodoState::ALL.iter().map(|state| state.wire()).collect();
    assert_eq!(words, ["pending", "in_progress", "done"]);
    let escaped = r#"{"path":"a","a/b~c":1}"#;
    assert_eq!(
        decode(NativeTool::Read, escaped),
        Err(ArgumentError::UnknownField {
            field: "/a~1b~0c".to_owned()
        })
    );
    for broken in [
        r#"{"path":"a""#,
        r#"{"path":"a"} x"#,
        "",
        r#"{"path":"a",}"#,
    ] {
        assert_eq!(
            decode(NativeTool::Read, broken),
            Err(ArgumentError::NotJson),
            "{broken}"
        );
    }
    assert_eq!(
        decode(NativeTool::Read, r#"["src/main.rs"]"#),
        Err(ArgumentError::WrongType {
            field: String::new()
        })
    );
}

#[test]
fn a_patch_without_a_file_header_is_refused() {
    let text = r#"{"patch":"@@ -1 +1 @@\n-a\n+b\n"}"#;
    assert_eq!(
        decode(NativeTool::ApplyPatch, text),
        Err(ArgumentError::Malformed {
            field: "/patch".to_owned()
        })
    );
}

#[test]
fn the_digest_ignores_member_order_and_spacing_and_covers_every_value() {
    let one = decode(
        NativeTool::Shell,
        r#"{"command":"cargo test","cwd":"crates/hv-engine"}"#,
    )
    .unwrap();
    let two = decode(
        NativeTool::Shell,
        "{ \"cwd\" : \"crates/hv-engine\",\n  \"command\": \"cargo test\" }",
    )
    .unwrap();
    assert_eq!(one.digest(), two.digest());
    assert_eq!(one.digest(), text_digest(&one.canonical_json()));
    assert!(one.digest().starts_with("sha256:"));
    assert_eq!(one.digest().len(), "sha256:".len() + 64);
    let other = decode(
        NativeTool::Shell,
        r#"{"command":"cargo test --release","cwd":"crates/hv-engine"}"#,
    )
    .unwrap();
    assert_ne!(one.digest(), other.digest());
    assert_eq!(
        one.canonical_json(),
        r#"{"command":"cargo test","cwd":"crates/hv-engine","timeout_ms":null,"background":null,"description":null}"#
    );
}

/// The native tools in one of the no-asking default's three places, by name.
fn placed(place: DefaultAsking) -> BTreeSet<&'static str> {
    NativeTool::ALL
        .iter()
        .filter(|tool| tool.default_asking() == place)
        .map(|tool| tool.wire())
        .collect()
}

/// The no-asking default's list (rocket-review's class C, record c7, and
/// its pre-read of 26 November 2026): every native tool has exactly one
/// place, and each of the three places holds the tools written here by
/// name and no other. A tool added to the native list has no place until
/// `NativeTool::default_asking` gives it one, and is then held against
/// this table.
#[test]
fn every_native_tool_has_its_written_place_under_the_no_asking_default() {
    let unasked = BTreeSet::from([
        "read",
        "ls",
        "glob",
        "grep",
        "edit",
        "write",
        "apply_patch",
        "list_agents",
    ]);
    let asked = BTreeSet::from([
        "shell",
        "shell_input",
        "shell_poll",
        "shell_stop",
        "web_fetch",
        "spawn_agent",
        "send_message",
        "wait_agent",
        "interrupt_agent",
    ]);
    let engine_served = BTreeSet::from(["ask_user", "todo", "context_edit", "memory_write"]);
    let observed = placed(DefaultAsking::Unasked);
    assert_eq!(
        observed, unasked,
        "OBSERVED the tools the no-asking default leaves unasked (left); EXPECTED the written list (right)"
    );
    let observed = placed(DefaultAsking::Asked);
    assert_eq!(
        observed, asked,
        "OBSERVED the tools that stay asked (left); EXPECTED the written list (right)"
    );
    let observed = placed(DefaultAsking::EngineServed);
    assert_eq!(
        observed, engine_served,
        "OBSERVED the engine-served tools never put to a question (left); EXPECTED the written list (right)"
    );
    let written = unasked.len() + asked.len() + engine_served.len();
    assert_eq!(
        NativeTool::ALL.len(),
        written,
        "OBSERVED {} native tools; EXPECTED the {written} the three places name",
        NativeTool::ALL.len()
    );
}
