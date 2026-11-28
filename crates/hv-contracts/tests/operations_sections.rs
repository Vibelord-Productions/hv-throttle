use std::collections::BTreeSet;
use std::fs;

use serde_json::Value;

fn fixture_ids(path: &str) -> BTreeSet<String> {
    let path = format!("{}/{}", env!("CARGO_MANIFEST_DIR"), path);
    let document: Value =
        serde_json::from_str(&fs::read_to_string(path).expect("Operations fixture"))
            .expect("Operations fixture JSON");
    document
        .get("readings")
        .and_then(Value::as_array)
        .expect("Operations readings")
        .iter()
        .map(|reading| {
            reading
                .get("id")
                .and_then(Value::as_str)
                .expect("Operations reading id")
                .to_owned()
        })
        .collect()
}

#[test]
fn operations_sections_table_matches_writer_fixtures_in_both_directions() {
    let path = format!(
        "{}/conformance/operations/sections.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let document: Value =
        serde_json::from_str(&fs::read_to_string(path).expect("Operations table"))
            .expect("Operations table JSON");
    assert_eq!(
        document.get("schema").and_then(Value::as_str),
        Some("hypervibe.operations-sections/1")
    );
    assert_eq!(
        document.get("reader").and_then(Value::as_str),
        Some("Operations health glance on web, terminal and phone")
    );

    let source_fixtures = document
        .get("source_fixtures")
        .and_then(Value::as_array)
        .expect("source fixtures");
    let mut emitted = BTreeSet::new();
    for fixture in source_fixtures {
        let fixture = fixture.as_str().expect("fixture path");
        emitted.extend(fixture_ids(fixture));
    }

    let sections = document
        .get("sections")
        .and_then(Value::as_array)
        .expect("sections array");
    let mut table = BTreeSet::new();
    for section in sections {
        let id = section
            .get("id")
            .and_then(Value::as_str)
            .expect("section id");
        assert_eq!(id, "health", "the Operations glance has one section");
        for item in section
            .get("items")
            .and_then(Value::as_array)
            .expect("section items")
        {
            let item = item.as_str().expect("item id");
            assert!(table.insert(item), "duplicate item {item}");
        }
    }

    let missing: BTreeSet<_> = emitted.difference(&table).cloned().collect();
    let extra: BTreeSet<_> = table.difference(&emitted).cloned().collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "Operations section table mismatch: missing writer IDs {missing:?}; extra table IDs {extra:?}"
    );
}
