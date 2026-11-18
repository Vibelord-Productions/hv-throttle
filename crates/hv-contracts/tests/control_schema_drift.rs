//! The checked-in control schemas match the shared exporter.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::control::schema;
use hv_contracts::schema::{DIALECT, render};

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/control")
}

/// Every file the export must hold, with its exact bytes.
fn expected() -> BTreeMap<String, String> {
    schema::documents()
        .into_iter()
        .map(|(name, document)| (name, render(&document)))
        .collect()
}

fn write_all(dir: &Path, files: &BTreeMap<String, String>) {
    fs::create_dir_all(dir).expect("create the export directory");
    for (name, text) in files {
        fs::write(dir.join(name), text).expect("write a schema file");
    }
}

#[test]
fn checked_in_export_matches_the_generated_documents() {
    let dir = export_dir();
    let files = expected();
    assert_eq!(files.len(), 4, "the four control command documents");
    let before: BTreeMap<_, _> = files
        .keys()
        .map(|name| (name.clone(), fs::read_to_string(dir.join(name)).ok()))
        .collect();
    let differed = files
        .iter()
        .any(|(name, text)| before.get(name).and_then(Option::as_deref) != Some(text));
    let mode = if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        "bless"
    } else {
        "check"
    };
    eprintln!("control schema export: mode={mode} differed={differed}");
    if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        if dir.exists() {
            for entry in fs::read_dir(&dir).expect("read the export directory") {
                let path = entry.expect("entry").path();
                let name = path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                if !files.contains_key(name) {
                    fs::remove_file(&path).expect("remove a stale file");
                }
            }
        }
        write_all(&dir, &files);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write_all(&Path::new(&out).join("control"), &files);
    }

    let mut problems = Vec::new();
    for (name, text) in &files {
        match fs::read_to_string(dir.join(name)) {
            Ok(found) if found == *text => {}
            Ok(_) => problems.push(format!("{name}: differs from the generated document")),
            Err(_) => problems.push(format!("{name}: missing")),
        }
    }
    let entries = fs::read_dir(&dir).map(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>()
    });
    for name in entries.unwrap_or_default() {
        if !files.contains_key(&name) {
            problems.push(format!("{name}: stale extra file"));
        }
    }
    assert!(
        problems.is_empty(),
        "schema export drift (bless with HV_SCHEMA_BLESS=1):\n{}",
        problems.join("\n")
    );
}

#[test]
fn document_metadata_and_strict_objects_are_exported() {
    let documents = schema::documents();
    assert_eq!(
        documents
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>(),
        [
            "config_show_arguments.schema.json",
            "config_show_answer.schema.json",
            "operation_show_arguments.schema.json",
            "operation_status.schema.json",
        ]
    );
    for (name, document) in documents {
        assert_eq!(document["$id"], name);
        assert_eq!(document["$schema"], DIALECT);
        assert_eq!(document["additionalProperties"], false);
    }
}
