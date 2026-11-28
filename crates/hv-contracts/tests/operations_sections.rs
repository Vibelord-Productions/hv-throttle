use std::collections::BTreeSet;
use std::fs;

use serde_json::Value;

#[test]
fn operations_sections_table_matches_the_declared_items() {
    let path = format!(
        "{}/conformance/operations/sections.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let document: Value =
        serde_json::from_str(&fs::read_to_string(path).expect("operations table"))
            .expect("operations table JSON");
    assert_eq!(
        document.get("schema").and_then(Value::as_str),
        Some("hypervibe.operations-sections/1")
    );

    let sections = document
        .get("sections")
        .and_then(Value::as_array)
        .expect("sections array");
    let expected = [
        (
            "health",
            [
                "reactor/installation.readiness",
                "reactor/supervisor.reading",
                "reactor/supervisor.roles",
                "reactor/operation.progress",
                "reactor/installation.release",
                "reactor/installation.last_change",
                "reactor/installation.update",
                "reactor/installation.operation",
                "reactor/supervisor.release",
            ]
            .as_slice(),
        ),
        ("builds", ["reactor/builds.jobs"].as_slice()),
    ];

    assert_eq!(sections.len(), expected.len());
    let mut all_items = BTreeSet::new();
    for ((expected_id, expected_items), section) in expected.iter().zip(sections) {
        assert_eq!(section.get("id").and_then(Value::as_str), Some(*expected_id));
        let items = section
            .get("items")
            .and_then(Value::as_array)
            .expect("section items");
        assert_eq!(items.len(), expected_items.len());
        for (expected_item, item) in expected_items.iter().zip(items) {
            assert_eq!(item.as_str(), Some(*expected_item));
            assert!(all_items.insert(*expected_item), "duplicate item {expected_item}");
        }
    }
}
