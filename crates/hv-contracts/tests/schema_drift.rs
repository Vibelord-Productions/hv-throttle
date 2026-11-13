//! Spec 1.14 (e): the checked-in schema export is exactly what
//! `schema::documents` renders, modelled on `lanes-protocol`
//! `tests/schema_drift.rs`.
//!
//! A missing, differing or stale extra file fails. The export holds every
//! document's schema, every exported value (`presentation.json`) and
//! `DIGEST`, which must hold `registration::schema_digest()`. `HV_SCHEMA_BLESS=1` rewrites the
//! directory; `HV_SCHEMA_OUT=<dir>` also writes a copy there (a buildctl job
//! artifact), since a managed job cannot write the source tree back.
#![cfg(feature = "conv-rocket-app")]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::conversation::rocket_app::{registration, schema};

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/conversation/rocket.app")
}

/// Every file the export must hold, with its exact bytes.
fn expected() -> BTreeMap<String, String> {
    let mut files: BTreeMap<String, String> = schema::documents()
        .into_iter()
        .chain(schema::values())
        .map(|(name, document)| (name, schema::render(&document)))
        .collect();
    files.insert(
        "DIGEST".to_owned(),
        format!("{}\n", registration::schema_digest()),
    );
    files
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
    assert_eq!(
        files.len(),
        27,
        "twenty-five documents, the presentation value and DIGEST"
    );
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
    eprintln!("conversation schema export: mode={mode} differed={differed}");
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
        write_all(Path::new(&out), &files);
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
fn the_digest_covers_every_document_in_order() {
    let digest = registration::schema_digest();
    assert!(digest.as_str().starts_with("sha256:"));
    assert_eq!(digest.as_str().len(), 71);
    // The same documents always give the same digest.
    assert_eq!(digest, registration::schema_digest());
    let names: Vec<String> = schema::documents()
        .into_iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        names,
        [
            "rpc_request",
            "rpc_response",
            "rpc_error",
            "rpc_notification",
            "event",
            "item",
            "thread",
            "turn",
            "turn_outcome",
            "server_request",
            "answer",
            "withdrawal",
            "input_disposition",
            "decision_identity",
            "agent_card",
            "workflow_stage",
            "plan",
            "presentation",
            "workflow_run",
            "model_entry",
            "model_capabilities",
            "usage_report",
            "exec_line",
            "exec_result",
            "conformance_expectation",
        ]
        .map(schema::file_name)
    );
    let values: Vec<String> = schema::values().into_iter().map(|(name, _)| name).collect();
    assert_eq!(values, ["presentation.json"]);
    for (name, document) in schema::documents() {
        assert_eq!(document["$id"], name.as_str());
        assert_eq!(document["$schema"], schema::DIALECT);
        let title = document["title"].as_str().expect("title");
        assert!(title.ends_with(" rocket.app/1 (PRD 5B.12)"), "{title}");
        assert_eq!(schema::schema_by_name(&name), Some(document.clone()));
        let stem = name.trim_end_matches(".schema.json");
        assert_eq!(schema::schema_by_name(stem), Some(document));
    }
    assert_eq!(schema::schema_by_name("envelope"), None);
}
