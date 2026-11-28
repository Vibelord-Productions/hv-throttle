//! VIBE-3861 section 6 (work-ctx, 28 Nov 2026): Work's task list has one
//! published schema, so an exporter, a loader and a client check the same
//! closed stage set before a page reaches a frontend.
//!
//! A synthetic corpus export once wrote two Task stages (`blocked`) outside
//! Work's one stage table, and every corpus test still passed: no shared
//! schema stated the set. The decoder already refuses such a stage
//! (`ports/work/wire.rs`); this test holds the export beside it:
//! `schema/work-tasks/tasks_page.schema.json` exists, its `stage` is exactly
//! [`TaskStageKey::ALL`] in order, and a stage the corpus used (`blocked`,
//! `todo`) is refused by both the decoder and the schema's closed set.

use std::path::Path;

use hv_contracts::model::WireEnum;
use hv_contracts::ports::work::{TaskStageKey, TaskSummary, TasksPage};
use serde_json::{Value, json};

const EXPORT: &str = "schema/work-tasks/tasks_page.schema.json";

fn export() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(EXPORT);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "OBSERVED no {EXPORT} ({error}); EXPECTED the task list's schema export, \
             blessed from the types"
        )
    });
    serde_json::from_str(&text).expect("the export is JSON")
}

/// Every `enum` stated for a member named `stage`, wherever the schema
/// states it (inline or under `$defs`, through `$ref`).
fn stage_sets(schema: &Value) -> Vec<Vec<String>> {
    fn resolve<'a>(root: &'a Value, node: &'a Value) -> &'a Value {
        match node.get("$ref").and_then(Value::as_str) {
            Some(pointer) => root
                .pointer(pointer.trim_start_matches('#'))
                .unwrap_or_else(|| panic!("OBSERVED an unresolved $ref {pointer}")),
            None => node,
        }
    }
    fn enums(root: &Value, node: &Value) -> Vec<String> {
        let node = resolve(root, node);
        if let Some(words) = node.get("enum").and_then(Value::as_array) {
            return words
                .iter()
                .map(|w| w.as_str().expect("a stage word").to_owned())
                .collect();
        }
        for key in ["anyOf", "oneOf"] {
            if let Some(alternatives) = node.get(key).and_then(Value::as_array) {
                let words: Vec<String> = alternatives
                    .iter()
                    .flat_map(|alternative| enums(root, alternative))
                    .collect();
                if !words.is_empty() {
                    return words;
                }
            }
        }
        Vec::new()
    }
    fn walk(root: &Value, node: &Value, found: &mut Vec<Vec<String>>) {
        match node {
            Value::Object(members) => {
                if let Some(stage) = members.get("properties").and_then(|p| p.get("stage")) {
                    found.push(enums(root, stage));
                }
                for member in members.values() {
                    walk(root, member, found);
                }
            }
            Value::Array(items) => items.iter().for_each(|item| walk(root, item, found)),
            _ => {}
        }
    }
    let mut found = Vec::new();
    walk(schema, schema, &mut found);
    found
}

fn summary(stage: &str) -> Value {
    json!({
        "task": "task-1",
        "scope": "org-1",
        "revision": 1,
        "stage": stage,
        "outcome": "an outcome",
    })
}

#[test]
fn the_task_list_schema_states_exactly_works_four_stages() {
    let keys: Vec<String> = TaskStageKey::ALL
        .iter()
        .map(|key| key.wire().to_owned())
        .collect();
    let sets = stage_sets(&export());
    assert!(
        !sets.is_empty(),
        "OBSERVED no `stage` member in {EXPORT}; EXPECTED the task summary's stage"
    );
    for set in sets {
        assert_eq!(
            set, keys,
            "OBSERVED stage set {set:?} in {EXPORT}; EXPECTED Work's stage table {keys:?}"
        );
    }
}

#[test]
fn a_stage_outside_the_table_is_refused_by_the_decoder_and_absent_from_the_schema() {
    let sets = stage_sets(&export());
    for word in ["blocked", "todo"] {
        assert!(
            serde_json::from_value::<TaskSummary>(summary(word)).is_err(),
            "OBSERVED stage {word:?} decoded; EXPECTED a refusal"
        );
        let page = json!({ "tasks": [summary(word)], "complete": true });
        assert!(
            serde_json::from_value::<TasksPage>(page).is_err(),
            "OBSERVED a page with stage {word:?} decoded; EXPECTED a refusal"
        );
        for set in &sets {
            assert!(
                !set.iter().any(|w| w == word),
                "OBSERVED {word:?} in the schema's stage set {set:?}; EXPECTED it absent"
            );
        }
    }
    for key in TaskStageKey::ALL {
        let decoded: TaskSummary =
            serde_json::from_value(summary(key.wire())).expect("each table stage decodes");
        assert_eq!(decoded.stage, Some(*key));
    }
}

/// The checked-in export is exactly what the types render: a missing, a
/// differing or a stale extra file fails. `HV_SCHEMA_BLESS=1` rewrites the
/// folder; `HV_SCHEMA_OUT=<dir>` also writes a copy under
/// `<dir>/work-tasks/` (a managed job's artifact).
#[test]
fn checked_in_export_matches_the_generated_documents() {
    use hv_contracts::ports::work::tasks_schema;
    use hv_contracts::schema::render;
    use std::collections::BTreeMap;
    use std::fs;

    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join(tasks_schema::EXPORT_DIR);
    let files: BTreeMap<String, String> = tasks_schema::documents()
        .into_iter()
        .map(|(name, document)| (name, render(&document)))
        .collect();
    assert_eq!(files.len(), 1, "the page");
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
        write_all(&Path::new(&out).join(tasks_schema::EXPORT_DIR));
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
