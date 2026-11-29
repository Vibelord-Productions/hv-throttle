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
fn the_task_view_schema_is_exported_with_its_bounded_parts_and_an_uncut_unknown_list() {
    const EXPORT: &str = "work-task-view/task_view.schema.json";
    let view = read_export(EXPORT);
    assert!(
        view.is_ok(),
        "OBSERVED {view:?}; EXPECTED the task view's schema export at schema/{EXPORT}, \
         blessed from the types"
    );
    let view = view.expect("the export");
    let top = required(&view, &view);
    for member in ["task", "commissions", "complete", "unknown"] {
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
