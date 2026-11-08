//! SPEC-TOOLS section 10.2, `tools_schema.rs`: the hand-written schemas
//! (decision D-T1; PRD RKT-TL-1).
//!
//! Each tool's schema accepts its example and refuses the example with an
//! extra member; every object refuses additional properties; every string
//! bound the schema states equals the bound the fixture table names for
//! that member, which is also the decoder's; member order is the struct's;
//! descriptions are supplied text. The top-level key reader lists keys
//! without building a JSON tree.

mod native_fixture;

use hv_contracts::model::WireEnum;
use hv_contracts::tools::native::{ArgumentError, NativeBounds, NativeTool, TodoState};
use hv_contracts::tools::schema::{NotAnObject, Schema, native_schema, top_level_keys};
use native_fixture::{Bound, bounds, examples, string_bounds};
use serde_json::Value;

/// Every string member a schema bounds, as (pointer, maxLength), with array
/// items as their first element.
fn stated_bounds(schema: &Value, at: &str, out: &mut Vec<(String, u64)>) {
    match schema["type"].as_str() {
        Some("object") => {
            for (name, member) in schema["properties"].as_object().unwrap() {
                stated_bounds(member, &format!("{at}/{name}"), out);
            }
        }
        Some("array") => stated_bounds(&schema["items"], &format!("{at}/0"), out),
        Some("string") => {
            if let Some(max) = schema["maxLength"].as_u64() {
                out.push((at.to_owned(), max));
            }
        }
        _ => {}
    }
}

/// The members whose stated bound differs from the table's, or that the
/// table does not list: the drift detector.
fn bound_faults(tool: NativeTool, schema: &Value, bounds: &NativeBounds) -> Vec<String> {
    let mut stated = Vec::new();
    stated_bounds(schema, "", &mut stated);
    let table: Vec<(&str, Bound)> = string_bounds()
        .into_iter()
        .filter(|(candidate, _, _)| *candidate == tool)
        .map(|(_, pointer, bound)| (pointer, bound))
        .collect();
    let mut faults = Vec::new();
    for (pointer, max) in &stated {
        match table.iter().find(|(listed, _)| listed == pointer) {
            Some((_, bound)) if bound.of(bounds) == *max => {}
            Some((_, bound)) => faults.push(format!(
                "{tool}{pointer}: states {max}, the table says {}",
                bound.of(bounds)
            )),
            None => faults.push(format!("{tool}{pointer}: not in the table")),
        }
    }
    for (pointer, _) in &table {
        if !stated.iter().any(|(listed, _)| listed == pointer) {
            faults.push(format!("{tool}{pointer}: states no bound"));
        }
    }
    faults
}

fn every_object_closed(schema: &Value) -> bool {
    match schema["type"].as_str() {
        Some("object") => {
            schema["additionalProperties"] == Value::Bool(false)
                && schema["properties"]
                    .as_object()
                    .unwrap()
                    .values()
                    .all(every_object_closed)
        }
        Some("array") => every_object_closed(&schema["items"]),
        _ => true,
    }
}

fn json(schema: &Schema) -> Value {
    serde_json::from_str(&schema.to_json_string()).unwrap()
}

#[test]
fn each_schema_accepts_its_example_and_refuses_an_extra_member() {
    for (tool, text) in examples() {
        let schema = native_schema(tool, &bounds());
        assert_eq!(schema.check(text), Ok(()), "{tool}");
        let planted = format!(r#"{{{},"x":1}}"#, &text[1..text.len() - 1]);
        assert_eq!(
            schema.check(&planted),
            Err(ArgumentError::UnknownField {
                field: "/x".to_owned()
            }),
            "{tool}"
        );
    }
}

#[test]
fn every_object_refuses_additional_properties() {
    for tool in NativeTool::ALL {
        let schema = json(&native_schema(*tool, &bounds()));
        assert_eq!(schema["type"], "object", "{tool}");
        assert!(every_object_closed(&schema), "{tool}");
    }
    // The detector sees a nested object left open.
    let open = serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {"items": {"type": "array", "items": {
            "type": "object", "additionalProperties": true, "properties": {}
        }}}
    });
    assert!(!every_object_closed(&open));
}

#[test]
fn every_stated_string_bound_is_the_tables_bound() {
    let bounds = bounds();
    for tool in NativeTool::ALL {
        let schema = json(&native_schema(*tool, &bounds));
        let faults = bound_faults(*tool, &schema, &bounds);
        assert!(faults.is_empty(), "{faults:?}");
    }
}

#[test]
fn a_bound_changed_in_the_schema_alone_is_caught() {
    // Sabotage leg: plant a schema whose `path` bound is the pattern bound,
    // as a builder that read the wrong `NativeBounds` member would.
    let bounds = bounds();
    let mut schema = native_schema(NativeTool::Read, &bounds);
    let Schema::Object(object) = &mut schema else {
        panic!("an object schema");
    };
    let path = object
        .properties
        .iter_mut()
        .find(|property| property.name == "path")
        .unwrap();
    let Schema::String(string) = &mut path.schema else {
        panic!("a string schema");
    };
    string.max_length = Some(bounds.max_pattern_bytes);
    let faults = bound_faults(NativeTool::Read, &json(&schema), &bounds);
    assert_eq!(
        faults,
        ["read/path: states 48, the table says 64".to_owned()]
    );
    // The planted schema also checks differently from the decoder: a path at
    // the real bound passes the decoder and fails the planted schema.
    let text = format!(r#"{{"path":"{}"}}"#, "a".repeat(64));
    assert!(
        native_schema(NativeTool::Read, &bounds)
            .check(&text)
            .is_ok()
    );
    assert!(schema.check(&text).is_err());
}

#[test]
fn the_schema_text_keeps_the_declared_member_order_and_the_required_list() {
    let text = native_schema(NativeTool::Read, &bounds()).to_json_string();
    let path = text.find("\"path\"").unwrap();
    let offset = text.find("\"offset\"").unwrap();
    let limit = text.find("\"limit\"").unwrap();
    assert!(path < offset && offset < limit, "{text}");
    let schema: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(schema["required"], serde_json::json!(["path"]));
    assert_eq!(schema["properties"]["path"]["minLength"], 1);
    assert_eq!(schema["properties"]["offset"]["minimum"], 0);
    assert!(schema["properties"]["offset"].get("maximum").is_none());
    let ls = json(&native_schema(NativeTool::Ls, &bounds()));
    assert_eq!(ls["properties"]["depth"]["maximum"], u32::MAX);
    // A tool with no required member states no `required` list.
    let list = json(&native_schema(NativeTool::ListAgents, &bounds()));
    assert!(list.get("required").is_none());
    assert_eq!(list["properties"]["include_finished"]["type"], "boolean");
}

#[test]
fn word_lists_are_the_wire_words() {
    let todo = json(&native_schema(NativeTool::Todo, &bounds()));
    let state = &todo["properties"]["items"]["items"]["properties"]["state"];
    let words: Vec<&str> = TodoState::ALL.iter().map(|state| state.wire()).collect();
    assert_eq!(state["enum"], serde_json::json!(words));
    assert_eq!(
        todo["properties"]["items"]["maxItems"],
        bounds().max_todo_items
    );
}

#[test]
fn a_description_is_supplied_text_on_a_member_the_schema_has() {
    let mut schema = native_schema(NativeTool::Read, &bounds());
    assert!(schema.property("path").unwrap().description.is_none());
    assert!(schema.describe("path", "The file to read, relative to the workspace."));
    assert!(!schema.describe("api_key", "planted"));
    let text = json(&schema);
    assert_eq!(
        text["properties"]["path"]["description"],
        "The file to read, relative to the workspace."
    );
    assert!(text["properties"]["offset"].get("description").is_none());
}

#[test]
fn top_level_keys_are_read_without_a_tree() {
    assert_eq!(
        top_level_keys(r#"{"b":1,"a":{"x":[1,{"y":"}"}]},"c":"]"}"#),
        Ok(vec!["b".to_owned(), "a".to_owned(), "c".to_owned()])
    );
    assert_eq!(top_level_keys(" { } "), Ok(Vec::new()));
    for wrong in ["[1]", r#"{"a":1} x"#, r#"{"a":"#, "\"text\"", ""] {
        assert_eq!(top_level_keys(wrong), Err(NotAnObject), "{wrong}");
    }
    let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(50_000), "]".repeat(50_000));
    assert_eq!(top_level_keys(&deep), Ok(vec!["a".to_owned()]));
}
