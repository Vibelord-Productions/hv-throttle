//! Row 4, the task-wide show (work-ctx; design
//! `work-ctx-state/row4-task-show-design-20261122.md`, integration's contract
//! review afc41dacac764c75 and its bounds of 29 Nov 2026): the contract
//! member. `command.work.show` answers one task's whole record from one
//! served read, a `TaskView`, asked by exactly one of a task or a
//! commission.
//!
//! These tests hold the contract at the wire, through its published schema
//! exports (blessed from the types in a managed job, never by hand), so an
//! exporter, a host and a client read the same document:
//! - `schema/work-task-view/task_view.schema.json`: the view, its bounded
//!   lists, its `complete` flags and its `unknown` list, never cut;
//! - `schema/work-task-view/show_request.schema.json`: exactly one of
//!   `{"task": …}` or `{"commission": …}`;
//! - the task list's export carries the two planned stage keys, `cancelled`
//!   and `duplicate`, reader side only (MA-0016 §3.3).

use std::path::Path;

use serde_json::Value;

/// The export at `relative` under the crate's `schema/` folder, or the
/// reason it is not there.
fn read_export(relative: &str) -> Result<Value, String> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join(relative);
    let text = std::fs::read_to_string(&path).map_err(|error| error.to_string())?;
    serde_json::from_str(&text).map_err(|error| error.to_string())
}

/// `node`, or the node its `$ref` points at under `root`.
fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
    match node.get("$ref").and_then(Value::as_str) {
        Some(pointer) => root
            .pointer(pointer.trim_start_matches('#'))
            .unwrap_or_else(|| panic!("OBSERVED an unresolved $ref {pointer}")),
        None => node,
    }
}

/// The property `name` of the object schema `node`, resolved.
fn property<'a>(root: &'a Value, node: &'a Value, name: &str) -> &'a Value {
    let node = resolve(root, node);
    let member = node["properties"]
        .get(name)
        .unwrap_or_else(|| panic!("OBSERVED no member {name:?} in {node}"));
    resolve(root, member)
}

/// The `required` list of the object schema `node`, resolved.
fn required(root: &Value, node: &Value) -> Vec<String> {
    resolve(root, node)["required"]
        .as_array()
        .map(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[test]
fn the_task_view_schema_is_exported_with_its_bounded_parts_and_a_counted_unknown_list() {
    const EXPORT: &str = "work-task-view/task_view.schema.json";
    let view = read_export(EXPORT);
    assert!(
        view.is_ok(),
        "OBSERVED {view:?}; EXPECTED the task view's schema export at schema/{EXPORT}, \
         blessed from the types"
    );
    let view = view.expect("the export");
    let top = required(&view, &view);
    for member in ["task", "commissions", "complete", "unknown", "unknown_more"] {
        assert!(
            top.iter().any(|name| name == member),
            "OBSERVED required {top:?}; EXPECTED {member:?} always present"
        );
    }
    let commissions = property(&view, &view, "commissions");
    assert_eq!(
        commissions["maxItems"],
        Value::from(8),
        "COMMISSIONS_SHOWN_MAX"
    );
    let unknown = property(&view, &view, "unknown");
    assert_eq!(unknown["maxItems"], Value::from(64), "UNKNOWN_MAX");
    let commission = resolve(&view, &commissions["items"]);
    for member in ["commission", "state", "candidates", "runs_complete"] {
        assert!(
            required(&view, commission)
                .iter()
                .any(|name| name == member),
            "OBSERVED a commission without {member:?}; EXPECTED it always present"
        );
    }
    let candidates = property(&view, commission, "candidates");
    assert_eq!(
        candidates["maxItems"],
        Value::from(8),
        "CANDIDATES_SHOWN_MAX"
    );
}

#[test]
fn the_show_request_names_exactly_one_of_a_task_or_a_commission() {
    const EXPORT: &str = "work-task-view/show_request.schema.json";
    let request = read_export(EXPORT);
    assert!(
        request.is_ok(),
        "OBSERVED {request:?}; EXPECTED the show request's schema export at schema/{EXPORT}, \
         blessed from the types"
    );
    let request = request.expect("the export");
    let alternatives = request["oneOf"]
        .as_array()
        .unwrap_or_else(|| panic!("OBSERVED no oneOf in {request}"));
    let mut asked: Vec<Vec<String>> = alternatives
        .iter()
        .map(|alternative| {
            let alternative = resolve(&request, alternative);
            assert_eq!(
                alternative["additionalProperties"],
                Value::Bool(false),
                "each form refuses another member: {alternative}"
            );
            required(&request, alternative)
        })
        .collect();
    asked.sort();
    assert_eq!(
        asked,
        vec![vec!["commission".to_owned()], vec!["task".to_owned()]]
    );
}

#[test]
fn the_task_list_stage_set_carries_the_two_planned_keys() {
    const EXPORT: &str = "work-tasks/tasks_page.schema.json";
    let page = read_export(EXPORT).expect("the task list's export");
    let tasks = property(&page, &page, "tasks");
    let summary = resolve(&page, &tasks["items"]);
    let stage = property(&page, summary, "stage");
    let words: Vec<String> = stage["enum"]
        .as_array()
        .or_else(|| {
            stage["anyOf"]
                .as_array()
                .and_then(|alternatives| alternatives.iter().find_map(|a| a["enum"].as_array()))
        })
        .map(|words| {
            words
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    for key in ["cancelled", "duplicate"] {
        assert!(
            words.iter().any(|word| word == key),
            "OBSERVED stage set {words:?} in schema/{EXPORT}; EXPECTED the planned key {key:?} \
             (reader side only; Work writes neither yet)"
        );
    }
}

/// The checked-in export is exactly what the types render: a missing, a
/// differing or a stale extra file fails. `HV_SCHEMA_BLESS=1` rewrites the
/// folder; `HV_SCHEMA_OUT=<dir>` also writes a copy under
/// `<dir>/work-task-view/` (a managed job's artifact).
#[test]
fn checked_in_export_matches_the_generated_documents() {
    use hv_contracts::ports::work::task_view_schema;
    use hv_contracts::schema::render;
    use std::collections::BTreeMap;
    use std::fs;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join(task_view_schema::EXPORT_DIR);
    let files: BTreeMap<String, String> = task_view_schema::documents()
        .into_iter()
        .map(|(name, document)| (name, render(&document)))
        .collect();
    assert_eq!(files.len(), 2, "the view and the request");
    let write_all = |into: &Path| {
        fs::create_dir_all(into).expect("create the export directory");
        for (name, text) in &files {
            fs::write(into.join(name), text).expect("write a schema file");
        }
    };
    if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        write_all(&dir);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write_all(&Path::new(&out).join(task_view_schema::EXPORT_DIR));
    }
    let mut problems = Vec::new();
    for (name, text) in &files {
        match fs::read_to_string(dir.join(name)) {
            Ok(found) if found == *text => {}
            Ok(_) => problems.push(format!("{name}: differs from the generated document")),
            Err(_) => problems.push(format!("{name}: missing")),
        }
    }
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries {
            let name = entry.expect("entry").file_name();
            let name = name.to_string_lossy().into_owned();
            if !files.contains_key(&name) {
                problems.push(format!("{name}: a stale extra file"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "OBSERVED {problems:?}; EXPECTED the export to equal the generated documents \
         (bless in a managed job with HV_SCHEMA_BLESS=1 HV_SCHEMA_OUT=<dir>)"
    );
}

mod contract {
    use hv_contracts::ident::{EncodedText, json_encoded_len};
    use hv_contracts::ports::work::wire::{WorkReply, WorkShowReply};
    use hv_contracts::ports::work::{AttemptStatus, TaskView, ToolAttemptState, WorkShowRequest};
    use hv_contracts::wire::FRAME_MAX_BYTES;
    use serde_json::{Value, json};

    /// What a frame carries beside the document (the transport's head and
    /// framing), kept free under the frame bound.
    const ENVELOPE_ALLOWANCE: usize = 16 * 1024;

    /// A text of `encoded` bytes once written in JSON, of the worst
    /// escaping character the text alphabet admits (`"`, two bytes each).
    fn worst(encoded: usize) -> String {
        "\"".repeat(encoded / 2)
    }

    fn id(c: char) -> String {
        c.to_string().repeat(128)
    }

    fn principal() -> Value {
        json!({ "kind": "lane_agent", "id": id('p'), "org": id('o') })
    }

    const OPERATION: &str = "0190b6e2-0000-7000-8000-000000000001";
    const GIT: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST: &str = "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    fn candidate() -> Value {
        json!({
            "attempt": id('a'),
            "digest": GIT,
            "proposed_by": principal(),
            "proposed_at_unix_ms": u64::MAX,
            "verdict": {
                "case": id('c'),
                "outcome": "inconclusive",
                "base": GIT,
                "verifier": principal(),
            },
            "verification": "verification_verdict_refused",
            "disposition": {
                "kind": "rejected",
                "receiver": principal(),
                "reason": {
                    "category": "insufficient_evidence",
                    "text": worst(512),
                    "text_complete": false,
                },
            },
        })
    }

    fn run() -> Value {
        json!({
            "number": u32::MAX,
            "state": "cancelled",
            "session": "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA",
            "started_by": OPERATION,
            "started_by_principal": principal(),
            "started_at_unix_ms": u64::MAX,
            "ended_unix_ms": u64::MAX,
            "ending": "timed_out",
        })
    }

    fn tool_attempt() -> Value {
        let file = json!({ "path": worst(256), "before": DIGEST, "after": DIGEST });
        json!({
            "attempt": id('t'),
            "operation": OPERATION,
            "run": u32::MAX,
            "tool": worst(128),
            "command": worst(1024),
            "command_complete": false,
            "cwd": worst(1024),
            "thread": id('h'),
            "turn": id('u'),
            "call_id": worst(256),
            "state": "awaiting_input",
            "exit_code": i64::MIN,
            "failure_code": id('f'),
            "changed_files": [file.clone(), file.clone(), file.clone(), file],
            "changed_total": u32::MAX,
            "submitted_at_unix_ms": u64::MAX,
            "taken_at_unix_ms": u64::MAX,
            "settled_at_unix_ms": u64::MAX,
            "caller": principal(),
            "cancel_requested": true,
        })
    }

    fn commission(newest: bool) -> Value {
        let runs: Vec<Value> = if newest { vec![run(); 16] } else { Vec::new() };
        let tools: Vec<Value> = if newest {
            vec![tool_attempt(); 96]
        } else {
            Vec::new()
        };
        json!({
            "commission": id('m'),
            "state": "blocked",
            "revision_of": id('r'),
            "spec_revision": u64::MAX,
            "opened_by": principal(),
            "outcome": worst(4096),
            "repository": id('y'),
            "admitted_at_unix_ms": u64::MAX,
            "blocked": { "by": principal(), "reason": worst(1024) },
            "candidates": vec![candidate(); 8],
            "candidates_complete": false,
            "runs": runs,
            "runs_total": u32::MAX,
            "runs_complete": false,
            "tool_attempts": tools,
            "tool_attempts_complete": false,
        })
    }

    /// The largest legal view: every list at its bound and every text at
    /// its encoded bound in the worst-escaping character.
    fn maximal() -> Value {
        let mut commissions = vec![commission(true)];
        commissions.extend(std::iter::repeat_n(commission(false), 7));
        let unknown = json!({
            "kind": "tool_attempt",
            "commission": id('m'),
            "attempt": id('t'),
            "operation": OPERATION,
        });
        json!({
            "task": {
                "task": id('k'),
                "scope": id('s'),
                "revision": u64::MAX,
                "stage": "in_progress",
                "outcome": worst(4096),
                "criteria": vec![Value::from(worst(4096)); 64],
                "receiver": principal(),
                "verifier": principal(),
                "created_by": principal(),
                "budget": { "inference_micro_usd": 9_007_199_254_740_991_u64 },
                "deadline": { "minutes": u32::MAX },
            },
            "commissions": commissions,
            "complete": false,
            "unknown": vec![unknown; 64],
            "unknown_more": u32::MAX,
        })
    }

    #[test]
    fn the_maximal_view_in_a_work_reply_fits_the_frame_beside_its_envelope() {
        // Mutation that must make this red: any one list bound or encoded
        // text bound raised (integration's whole-document guard).
        let view: TaskView = serde_json::from_value(maximal()).expect("the maximal view decodes");
        let reply: WorkShowReply = WorkReply::from_result(Ok(view));
        let bytes = serde_json::to_vec(&reply).expect("encode").len();
        assert!(
            bytes <= FRAME_MAX_BYTES - ENVELOPE_ALLOWANCE,
            "OBSERVED {bytes} bytes; EXPECTED at most {} (the frame bound less the envelope)",
            FRAME_MAX_BYTES - ENVELOPE_ALLOWANCE
        );
    }

    #[test]
    fn a_list_one_over_its_bound_and_an_earlier_commission_with_runs_are_refused() {
        let mut over = maximal();
        over["commissions"]
            .as_array_mut()
            .expect("commissions")
            .push(commission(false));
        assert!(
            serde_json::from_value::<TaskView>(over).is_err(),
            "9 commissions"
        );
        let mut over = maximal();
        over["unknown"]
            .as_array_mut()
            .expect("unknown")
            .push(json!({
                "kind": "run_attempt",
                "commission": id('m'),
                "attempt": "run-1#1",
                "operation": OPERATION,
            }));
        assert!(
            serde_json::from_value::<TaskView>(over).is_err(),
            "65 unknown"
        );
        let mut earlier = maximal();
        earlier["commissions"][1] = commission(true);
        let refused = serde_json::from_value::<TaskView>(earlier).expect_err("newest only");
        assert!(
            refused.to_string().contains("only the newest"),
            "OBSERVED {refused}"
        );
    }

    #[test]
    fn a_count_of_more_unknown_effects_beside_a_list_with_room_is_refused_by_name() {
        // Mutation that must make this red (integration's FIX at
        // ce15b2781acc): the reader admits "3 shown, 5 more" when the writer
        // could have shown all 8, a cut the contract would allow silently.
        let mut short = maximal();
        let unknown = short["unknown"].as_array_mut().expect("unknown");
        unknown.truncate(3);
        short["unknown_more"] = Value::from(5);
        let refused = serde_json::from_value::<TaskView>(short).expect_err("a count beside room");
        assert!(
            refused
                .to_string()
                .contains("only beside a full unknown list"),
            "OBSERVED {refused}; EXPECTED the refusal by name"
        );
        let mut full = maximal();
        full["unknown_more"] = Value::from(5);
        assert!(
            serde_json::from_value::<TaskView>(full).is_ok(),
            "a count beside a full list decodes"
        );
        let mut whole = maximal();
        whole["unknown"]
            .as_array_mut()
            .expect("unknown")
            .truncate(3);
        whole["unknown_more"] = Value::from(0);
        assert!(
            serde_json::from_value::<TaskView>(whole).is_ok(),
            "a short list with no count decodes"
        );
    }

    #[test]
    fn an_absent_member_is_left_out_and_an_explicit_null_is_refused() {
        let view: TaskView = serde_json::from_value(maximal()).expect("decodes");
        let mut plain = serde_json::to_value(&view).expect("encode");
        plain["task"]
            .as_object_mut()
            .expect("task")
            .remove("budget");
        let decoded: TaskView = serde_json::from_value(plain.clone()).expect("absent budget");
        let encoded = serde_json::to_value(&decoded).expect("encode");
        assert!(
            encoded["task"].get("budget").is_none(),
            "absent, never null"
        );
        let mut null = plain;
        null["task"]["budget"] = Value::Null;
        assert!(
            serde_json::from_value::<TaskView>(null).is_err(),
            "null refused"
        );
    }

    #[test]
    fn the_show_request_reads_a_task_or_a_commission_and_nothing_else() {
        let task: WorkShowRequest =
            serde_json::from_value(json!({ "task": "task-1" })).expect("task");
        assert!(matches!(task, WorkShowRequest::Task(_)));
        let commission: WorkShowRequest =
            serde_json::from_value(json!({ "commission": "commission-1" })).expect("commission");
        assert!(matches!(commission, WorkShowRequest::Commission(_)));
        assert_eq!(
            serde_json::to_value(&task).expect("encode"),
            json!({ "task": "task-1" })
        );
        for refused in [
            json!({ "task": "task-1", "commission": "commission-1" }),
            json!({}),
            json!({ "project": "task-1" }),
            json!({ "task": null }),
        ] {
            assert!(
                serde_json::from_value::<WorkShowRequest>(refused.clone()).is_err(),
                "OBSERVED {refused} decoded; EXPECTED a refusal"
            );
        }
    }

    #[test]
    fn every_attempt_status_has_its_view_word() {
        // The match in ToolAttemptState::of has no wildcard arm, so a new
        // AttemptStatus does not compile until it has a word (integration's
        // condition 1); this test holds each word.
        let cases = [
            (AttemptStatus::Queued, ToolAttemptState::Queued),
            (AttemptStatus::Running, ToolAttemptState::Running),
            (
                AttemptStatus::Completed {
                    exit_code: 0,
                    output: "x".repeat(1 << 20),
                    truncated: false,
                    duration_ms: 1,
                    structured: None,
                    artifact: None,
                    preimage: None,
                    postimage: None,
                },
                ToolAttemptState::Completed,
            ),
            (
                AttemptStatus::Failed {
                    reason: "a reason".to_owned(),
                    code: None,
                },
                ToolAttemptState::Failed,
            ),
            (AttemptStatus::Cancelled, ToolAttemptState::Cancelled),
            (AttemptStatus::Unknown, ToolAttemptState::Unknown),
        ];
        for (status, word) in cases {
            assert_eq!(ToolAttemptState::of(&status), word, "{word:?}");
        }
    }

    #[test]
    fn the_command_cut_keeps_whole_characters_and_whole_escapes_and_says_so() {
        // Within the bound: whole, and the flag says so.
        let (whole, complete) = EncodedText::<8>::cut("git log").expect("a text");
        assert_eq!((whole.as_str(), complete), ("git log", true));
        // Over the bound in ASCII: cut, declared.
        let (cut, complete) = EncodedText::<8>::cut("cargo test --all").expect("a text");
        assert_eq!((cut.as_str(), complete), ("cargo te", false));
        // Two-byte escapes with an odd bound: never half an escape.
        let (quotes, complete) = EncodedText::<7>::cut("\"\"\"\"\"").expect("a text");
        assert_eq!((quotes.as_str(), complete), ("\"\"\"", false));
        assert_eq!(quotes.encoded_len(), 6);
        // Multi-byte characters: never inside one.
        let (accents, complete) = EncodedText::<5>::cut("ééé").expect("a text");
        assert_eq!((accents.as_str(), complete), ("éé", false));
        // A character outside the text alphabet is replaced, and declared.
        let (replaced, complete) = EncodedText::<64>::cut("echo \u{1b}[31m").expect("a text");
        assert_eq!(replaced.as_str(), "echo \u{fffd}[31m");
        assert!(!complete);
        // Nothing to show: none.
        assert!(EncodedText::<8>::cut("").is_none());
    }

    #[test]
    fn a_text_is_bounded_by_its_encoded_length_at_decode_and_at_build() {
        // Five quotes are five bytes and ten encoded bytes.
        let five = "\"\"\"\"\"";
        assert_eq!(json_encoded_len(five), 10);
        assert!(EncodedText::<9>::new(five).is_err(), "build");
        assert!(EncodedText::<10>::new(five).is_ok(), "at the bound");
        let wire = serde_json::to_string(five).expect("encode");
        assert!(
            serde_json::from_str::<EncodedText<9>>(&wire).is_err(),
            "decode"
        );
        assert_eq!(json_encoded_len("a\u{1}b"), 8, "a six-byte escape");
        assert_eq!(json_encoded_len("é\n\t\\"), 8);
    }
}
