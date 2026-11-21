//! The checked-in capability registry schemas match the shared exporter.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::registry::schema;
use hv_contracts::schema::{DIALECT, render};

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/registry")
}

fn expected() -> BTreeMap<String, String> {
    schema::documents()
        .into_iter()
        .map(|(name, document)| (name, render(&document)))
        .collect()
}

fn write_all(dir: &Path, files: &BTreeMap<String, String>) {
    fs::create_dir_all(dir).expect("create registry schema directory");
    for (name, text) in files {
        fs::write(dir.join(name), text).expect("write registry schema");
    }
}

#[test]
fn checked_in_registry_schema_matches_the_export() {
    let dir = export_dir();
    let files = expected();
    assert_eq!(files.len(), 2);
    if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        if dir.exists() {
            for entry in fs::read_dir(&dir).expect("read registry schema directory") {
                let path = entry.expect("schema entry").path();
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default();
                if !files.contains_key(name) {
                    fs::remove_file(path).expect("remove stale registry schema");
                }
            }
        }
        write_all(&dir, &files);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write_all(&Path::new(&out).join("registry"), &files);
    }

    let mut problems = Vec::new();
    for (name, text) in &files {
        match fs::read_to_string(dir.join(name)) {
            Ok(found) if found == *text => {}
            Ok(_) => problems.push(format!("{name}: differs from generated schema")),
            Err(_) => problems.push(format!("{name}: missing")),
        }
    }
    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !files.contains_key(&name) {
                problems.push(format!("{name}: stale extra schema"));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "registry schema drift:\n{}",
        problems.join("\n")
    );
    println!("observation: capability registry schema export has no drift");
}

#[test]
fn registry_schemas_have_metadata_and_strict_objects() {
    let documents = schema::documents();
    assert_eq!(
        documents
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [
            "capability_projection_show_request.schema.json",
            "capability_projection_show_reply.schema.json",
        ]
    );
    for (name, document) in documents {
        assert_eq!(document["$id"], name);
        assert_eq!(document["$schema"], DIALECT);
        assert_eq!(document["additionalProperties"], false);
    }
    println!("observation: capability registry schemas declare metadata and strict objects");
}
