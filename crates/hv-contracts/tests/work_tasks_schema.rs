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
fn the_task_list_schema_states_exactly_works_stage_table() {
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

/// The names of `node`'s `properties`, and its `required` list.
fn members(node: &Value) -> (Vec<String>, Vec<String>) {
    let mut properties: Vec<String> = node["properties"]
        .as_object()
        .expect("an object schema states its properties")
        .keys()
        .cloned()
        .collect();
    let mut required: Vec<String> = node["required"]
        .as_array()
        .expect("an object schema states what it requires")
        .iter()
        .map(|name| name.as_str().expect("a member name").to_owned())
        .collect();
    properties.sort();
    required.sort();
    (properties, required)
}

/// The member names `value` encodes, sorted.
fn keys(value: &Value) -> Vec<String> {
    let mut names: Vec<String> = value
        .as_object()
        .expect("an encoded object")
        .keys()
        .cloned()
        .collect();
    names.sort();
    names
}

/// integration's condition (28 Nov, crate-owner read): the schema's members
/// are the encoder's. A page whose one summary sets every optional member
/// encodes exactly the schema's `properties` names, page and summary; a page
/// that sets none encodes exactly the `required` lists. A member added to
/// [`TaskSummary`] or [`TasksPage`] without its schema line fails here.
#[test]
fn the_schema_members_are_the_encoders_members() {
    use hv_contracts::ident::OperationId;
    use hv_contracts::ports::work::ProjectId;

    let schema = export();
    let (page_properties, page_required) = members(&schema);
    let (summary_properties, summary_required) = members(&schema["properties"]["tasks"]["items"]);

    let project = ProjectId::of_operation(&OperationId::from_fields(1_762_610_460_000, 7, 1));
    let full: TasksPage = serde_json::from_value(json!({
        "tasks": [{
            "task": "task-1",
            "scope": "org-1",
            "revision": 3,
            "stage": "in_review",
            "outcome": "an outcome",
            "open_commission": "commission-1",
            "project": project.as_str(),
            "last_run": "cancelled",
        }],
        "next": "task-1",
        "complete": false,
        "read_at_unix_ms": 1_762_610_460_000_u64,
    }))
    .expect("a page with every member decodes");
    let full = serde_json::to_value(&full).expect("the page encodes");
    assert_eq!(
        keys(&full),
        page_properties,
        "OBSERVED the page encoding {:?}; EXPECTED the schema's properties {page_properties:?}",
        keys(&full)
    );
    assert_eq!(
        keys(&full["tasks"][0]),
        summary_properties,
        "OBSERVED the summary encoding {:?}; EXPECTED the schema's properties {summary_properties:?}",
        keys(&full["tasks"][0])
    );

    let bare: TasksPage = serde_json::from_value(json!({
        "tasks": [{
            "task": "task-1",
            "scope": "org-1",
            "revision": 3,
            "outcome": "an outcome",
        }],
        "complete": true,
    }))
    .expect("a page with only its required members decodes");
    let bare = serde_json::to_value(&bare).expect("the page encodes");
    assert_eq!(
        keys(&bare),
        page_required,
        "OBSERVED the bare page encoding {:?}; EXPECTED the schema's required {page_required:?}",
        keys(&bare)
    );
    assert_eq!(
        keys(&bare["tasks"][0]),
        summary_required,
        "OBSERVED the bare summary encoding {:?}; EXPECTED the schema's required {summary_required:?}",
        keys(&bare["tasks"][0])
    );
}

/// Whether `text` matches `pattern`, for the anchored subset the export
/// writes: literals, `[...]` classes with ranges, and `{n}` counts. Written
/// apart from the decoder, so the schema is checked on its own text.
fn matches_anchored(pattern: &str, text: &str) -> bool {
    let body = pattern
        .strip_prefix('^')
        .and_then(|rest| rest.strip_suffix('$'))
        .expect("an anchored pattern");
    let mut units: Vec<(Vec<(char, char)>, usize)> = Vec::new();
    let mut chars = body.chars().peekable();
    while let Some(c) = chars.next() {
        let class = if c == '[' {
            let mut ranges = Vec::new();
            loop {
                let low = chars.next().expect("a class member");
                if low == ']' {
                    break;
                }
                if chars.peek() == Some(&'-') {
                    chars.next();
                    let high = chars.next().expect("a range end");
                    ranges.push((low, high));
                } else {
                    ranges.push((low, low));
                }
            }
            ranges
        } else {
            vec![(c, c)]
        };
        let mut count = 1;
        if chars.peek() == Some(&'{') {
            chars.next();
            let digits: String = chars.by_ref().take_while(|d| *d != '}').collect();
            count = digits.parse().expect("a count");
        }
        units.push((class, count));
    }
    let mut text = text.chars();
    for (class, count) in units {
        for _ in 0..count {
            match text.next() {
                Some(c) if class.iter().any(|(low, high)| (*low..=*high).contains(&c)) => {}
                _ => return false,
            }
        }
    }
    text.next().is_none()
}

/// rocket-review's F1 (28 Nov): the schema's Project id is the decoder's,
/// a canonical UUIDv7. A v7 id passes both; a version-4 id and a v7-shaped id
/// with a variant outside 8 to b fail both.
#[test]
fn a_project_id_that_is_not_a_uuidv7_fails_the_schema_and_the_decoder() {
    use hv_contracts::ident::OperationId;
    use hv_contracts::ports::work::ProjectId;

    let schema = export();
    let pattern = schema["properties"]["tasks"]["items"]["properties"]["project"]["pattern"]
        .as_str()
        .expect("the project member states its pattern")
        .to_owned();
    let good = ProjectId::of_operation(&OperationId::from_fields(1_762_610_460_000, 7, 1));
    assert!(
        matches_anchored(&pattern, good.as_str()),
        "OBSERVED the schema refuses {}; EXPECTED a v7 Project id to pass",
        good.as_str()
    );
    for bad in [
        "project-01936b2a-1c2d-4e3f-8a4b-5c6d7e8f9a0b",
        "project-01936b2a-1c2d-7e3f-ca4b-5c6d7e8f9a0b",
        "project-01936B2A-1c2d-7e3f-8a4b-5c6d7e8f9a0b",
    ] {
        assert!(
            ProjectId::new(bad).is_err(),
            "OBSERVED the decoder takes {bad}; EXPECTED a refusal"
        );
        assert!(
            !matches_anchored(&pattern, bad),
            "OBSERVED the schema pattern {pattern} takes {bad}; EXPECTED a refusal"
        );
    }
}
