//! 0.2-C perf-baseline freeze validator (plan checklist item 10).
//!
//! Validates the frozen artifact pair
//! `docs/v1/assessments/perf-baseline-<sha8>.md` +
//! `docs/v1/assessments/perf-baseline-<sha8>.json`
//! (schema `throttle-v1/perf-baseline@1`).
//!
//! Default tier: imports only `std` and `serde_json` (a `[dependencies]`
//! entry available to integration tests) — no sqlite-gated modules, so no
//! `[[test]]` / `required-features` entry in Cargo.toml and the default
//! build stays whole.
//!
//! Fails closed: a repo with zero pairs is a red gate ("no perf-baseline
//! pair found"), because this detector lands in the same commit as the
//! first pair. A re-freeze on a new exit SHA is a new pair, never an edit
//! of an old one; every pair present must validate.
//!
//! Succession coverage (0.3.6 hardening, watched red on the real
//! `8933b20b` artifact's 12 then-undeclared drops before its declaration
//! landed): each chronological successor (ordered by `recorded_at`) must
//! carry every predecessor figure id or declare each dropped id, with a
//! non-empty reason, in a top-level `dropped_figures` array — a partial
//! successor must never validate silently, because the artifact is the
//! non-regression floor and figure-set shrinkage is exactly the silent
//! channel the per-pair checks cannot see.

use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;

const SCHEMA: &str = "throttle-v1/perf-baseline@1";
const QUALIFIER_DEFECTS: [&str; 3] = ["DEF-265", "DEF-266", "DEF-273"];
const LABELS: [&str; 3] = ["measured", "inferred", "omitted"];

fn assessments_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/donor/docs/v1/assessments")
}

fn is_lower_hex(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn nonempty_str(v: Option<&Value>) -> Option<&str> {
    v.and_then(Value::as_str).filter(|s| !s.is_empty())
}

/// Every `perf-baseline-<sha8>.json` under docs/v1/assessments, with its
/// filename-stem sha8, sorted for determinism.
fn discover_pairs() -> Vec<(PathBuf, String)> {
    let dir = assessments_dir();
    let entries =
        fs::read_dir(&dir).unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()));
    let mut pairs = Vec::new();
    for entry in entries {
        let path = entry.expect("readable directory entry").path();
        let stem = match path
            .file_name()
            .and_then(|n| n.to_str())
            .and_then(|n| n.strip_prefix("perf-baseline-"))
            .and_then(|rest| rest.strip_suffix(".json"))
        {
            Some(s) => s.to_string(),
            None => continue,
        };
        pairs.push((path, stem));
    }
    pairs.sort();
    pairs
}

/// The executable authority for `throttle-v1/perf-baseline@1` (the JSON
/// block in the design doc is informal). Returns a named failure message.
fn validate(doc: &Value, md: &str, stem_sha8: &str) -> Result<(), String> {
    // Schema const.
    if doc.get("schema").and_then(Value::as_str) != Some(SCHEMA) {
        return Err(format!(
            "schema: expected const {SCHEMA:?}, got {:?}",
            doc.get("schema")
        ));
    }

    // BASE_SHA identity and filename coherence.
    let sha = doc
        .get("sha")
        .and_then(Value::as_str)
        .ok_or_else(|| "sha: missing or not a string".to_string())?;
    if sha.len() != 40 || !is_lower_hex(sha) {
        return Err(format!("sha: {sha:?} is not 40 lowercase hex chars"));
    }
    if stem_sha8.len() != 8 || !is_lower_hex(stem_sha8) {
        return Err(format!(
            "filename stem sha8 {stem_sha8:?} is not 8 lowercase hex chars"
        ));
    }
    if &sha[..8] != stem_sha8 {
        return Err(format!(
            "sha/stem mismatch: sha starts with {:?} but the filename stem is {stem_sha8:?}",
            &sha[..8]
        ));
    }

    // Fail-closed evidence-scope booleans (a flip needs a schema revision,
    // never a restamp).
    let status = doc
        .get("status")
        .ok_or_else(|| "status: missing".to_string())?;
    if status.get("real_cli_measured") != Some(&Value::Bool(false)) {
        return Err("status.real_cli_measured: must be the const false".to_string());
    }
    if status.get("release_binary_measured") != Some(&Value::Bool(false)) {
        return Err("status.release_binary_measured: must be the const false".to_string());
    }
    let qualifiers: Vec<&str> = status
        .get("qualifier_defects")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if qualifiers != QUALIFIER_DEFECTS {
        return Err(format!(
            "status.qualifier_defects: expected {QUALIFIER_DEFECTS:?}, got {qualifiers:?}"
        ));
    }

    // Figures: required fields, label discipline, truth-label sourcing.
    let figures = doc
        .get("figures")
        .and_then(Value::as_array)
        .ok_or_else(|| "figures: missing or not an array".to_string())?;
    if figures.is_empty() {
        return Err("figures: empty array".to_string());
    }
    let mut seen_ids = HashSet::new();
    for (i, fig) in figures.iter().enumerate() {
        let id = nonempty_str(fig.get("id"))
            .ok_or_else(|| format!("figures[{i}]: missing or empty id"))?;
        if !seen_ids.insert(id.to_string()) {
            return Err(format!("figures[{i}] ({id}): duplicate figure id"));
        }
        for key in ["id", "value", "unit", "source_run", "label", "prior"] {
            if fig.get(key).is_none() {
                return Err(format!("figure {id}: required field {key:?} missing"));
            }
        }
        let label = fig.get("label").and_then(Value::as_str).unwrap_or("");
        if !LABELS.contains(&label) {
            return Err(format!("figure {id}: label {label:?} not in {LABELS:?}"));
        }
        let value_is_null = fig.get("value") == Some(&Value::Null);
        if label == "omitted" && !value_is_null {
            return Err(format!(
                "figure {id}: label is \"omitted\" but value is non-null"
            ));
        }
        if label != "omitted" && value_is_null {
            return Err(format!(
                "figure {id}: value is null but label is {label:?} (value is null iff omitted)"
            ));
        }
        if label == "measured" {
            if nonempty_str(fig.get("command")).is_none() {
                return Err(format!(
                    "figure {id}: label \"measured\" requires a non-empty command"
                ));
            }
            if nonempty_str(fig.get("source_run")).is_none() {
                return Err(format!(
                    "figure {id}: label \"measured\" requires a non-empty source_run"
                ));
            }
        }
        if label == "inferred" && nonempty_str(fig.get("source_run")).is_none() {
            return Err(format!(
                "figure {id}: label \"inferred\" requires a non-empty source_run (the basis)"
            ));
        }
        if label == "omitted" && nonempty_str(fig.get("gap_owner")).is_none() {
            return Err(format!(
                "figure {id}: label \"omitted\" requires a non-empty gap_owner"
            ));
        }
        if label != "omitted" && nonempty_str(fig.get("unit")).is_none() {
            return Err(format!(
                "figure {id}: unit must be non-empty unless label is \"omitted\""
            ));
        }
        let prior = fig
            .get("prior")
            .and_then(Value::as_object)
            .ok_or_else(|| format!("figure {id}: prior must be an object"))?;
        if !prior.contains_key("value") || !prior.contains_key("source") {
            return Err(format!(
                "figure {id}: prior must carry \"value\" and \"source\""
            ));
        }
        if !md.contains(id) {
            return Err(format!(
                "figure {id}: id does not appear verbatim in the md sibling"
            ));
        }
    }

    // Named gaps G1..G7 (at least seven, each owned).
    let gaps = doc
        .get("gaps")
        .and_then(Value::as_array)
        .ok_or_else(|| "gaps: missing or not an array".to_string())?;
    if gaps.len() < 7 {
        return Err(format!(
            "gaps: expected at least 7 named gaps (G1..G7), found {}",
            gaps.len()
        ));
    }
    for (i, gap) in gaps.iter().enumerate() {
        for key in ["id", "title", "owner"] {
            if nonempty_str(gap.get(key)).is_none() {
                return Err(format!("gaps[{i}]: missing or empty {key:?}"));
            }
        }
    }

    // Provenance block.
    let prov = doc
        .get("provenance")
        .ok_or_else(|| "provenance: missing".to_string())?;
    let base_sha = nonempty_str(prov.get("base_sha"))
        .ok_or_else(|| "provenance.base_sha: missing or empty".to_string())?;
    if base_sha != sha {
        return Err(format!(
            "provenance.base_sha {base_sha:?} != sha {sha:?} (one freeze, one SHA)"
        ));
    }
    if prov
        .get("pr_lineage")
        .and_then(Value::as_array)
        .is_none_or(|a| a.is_empty())
    {
        return Err("provenance.pr_lineage: missing or empty array".to_string());
    }
    let battery = prov
        .get("battery_runs")
        .and_then(Value::as_object)
        .ok_or_else(|| "provenance.battery_runs: missing or not an object".to_string())?;
    for key in ["nightly_run_id", "shadow_battery_run_id"] {
        if battery
            .get(key)
            .and_then(Value::as_str)
            .is_none_or(|s| s.is_empty())
        {
            return Err(format!("provenance.battery_runs.{key}: missing or empty"));
        }
    }
    if nonempty_str(prov.get("quiet_host_receipts")).is_none() {
        return Err("provenance.quiet_host_receipts: missing or empty".to_string());
    }
    if nonempty_str(prov.get("log_manifest_sha256")).is_none() {
        return Err("provenance.log_manifest_sha256: missing or empty".to_string());
    }

    // md sibling contracts.
    if !md.contains(sha) {
        return Err(format!(
            "md sibling does not contain the full 40-hex sha {sha}"
        ));
    }
    if !md.contains("Truth label:") {
        return Err("md sibling is missing the truth-label header line".to_string());
    }
    for def in QUALIFIER_DEFECTS {
        if !md.contains(def) {
            return Err(format!(
                "md sibling is missing the evidence-scope qualifier literal {def}"
            ));
        }
    }

    Ok(())
}

/// The figure-id set of a document (`figures[].id`).
fn figure_id_set(doc: &Value) -> Result<HashSet<String>, String> {
    let figures = doc
        .get("figures")
        .and_then(Value::as_array)
        .ok_or_else(|| "figures: missing or not an array".to_string())?;
    let mut ids = HashSet::new();
    for (i, fig) in figures.iter().enumerate() {
        let id = nonempty_str(fig.get("id"))
            .ok_or_else(|| format!("figures[{i}]: missing or empty id"))?;
        ids.insert(id.to_string());
    }
    Ok(ids)
}

/// Cross-pair succession coverage — FAIL CLOSED on silent figure drops.
///
/// The chronological successor must carry every predecessor figure id, or
/// name each dropped id in a top-level `dropped_figures` array
/// (`[{ "id": …, "reason": … }]`). Every declaration must be real: a
/// non-empty reason, no duplicates, the id present in the predecessor and
/// ABSENT from the successor (a hollow declaration would let real drops
/// hide behind it), and the id disclosed verbatim in the successor's md
/// sibling.
fn validate_succession(pred: &Value, succ: &Value, succ_md: &str) -> Result<(), String> {
    let pred_ids = figure_id_set(pred).map_err(|e| format!("predecessor {e}"))?;
    let succ_ids = figure_id_set(succ).map_err(|e| format!("successor {e}"))?;

    let mut declared: HashSet<String> = HashSet::new();
    if let Some(list) = succ.get("dropped_figures") {
        let list = list
            .as_array()
            .ok_or_else(|| "dropped_figures: not an array".to_string())?;
        for (i, entry) in list.iter().enumerate() {
            let id = nonempty_str(entry.get("id"))
                .ok_or_else(|| format!("dropped_figures[{i}]: missing or empty id"))?;
            if nonempty_str(entry.get("reason")).is_none() {
                return Err(format!(
                    "dropped_figures[{i}] ({id}): missing or empty reason — every drop \
                     carries its one-line why"
                ));
            }
            if !declared.insert(id.to_string()) {
                return Err(format!(
                    "dropped_figures[{i}] ({id}): duplicate declaration"
                ));
            }
            if !pred_ids.contains(id) || succ_ids.contains(id) {
                return Err(format!(
                    "dropped_figures[{i}] ({id}): declares a figure that is not actually \
                     dropped (must be present in the predecessor and absent from the \
                     successor) — a hollow declaration must never pad the list"
                ));
            }
            if !succ_md.contains(id) {
                return Err(format!(
                    "dropped_figures[{i}] ({id}): dropped id is not disclosed verbatim \
                     in the md sibling"
                ));
            }
        }
    }

    let mut silent: Vec<&String> = pred_ids
        .iter()
        .filter(|id| !succ_ids.contains(*id) && !declared.contains(*id))
        .collect();
    silent.sort();
    if !silent.is_empty() {
        return Err(format!(
            "successor drops {} predecessor figure id(s) SILENTLY — carry each figure \
             or declare it in dropped_figures with a reason: {silent:?}",
            silent.len()
        ));
    }
    Ok(())
}

#[test]
fn freeze_artifact_pair_exists_and_validates() {
    let pairs = discover_pairs();
    assert!(
        !pairs.is_empty(),
        "no perf-baseline pair found under {} — the 0.2-C freeze pair \
         (perf-baseline-<sha8>.md + perf-baseline-<sha8>.json) must exist; \
         this gate fails closed on an empty repo",
        assessments_dir().display()
    );
    for (json_path, stem) in pairs {
        let raw = fs::read_to_string(&json_path)
            .unwrap_or_else(|e| panic!("{}: unreadable: {e}", json_path.display()));
        let doc: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("{}: invalid JSON: {e}", json_path.display()));
        let md_path = json_path.with_extension("md");
        assert!(
            md_path.is_file(),
            "{}: md sibling {} missing — the pair is always md + json",
            json_path.display(),
            md_path.display()
        );
        let md = fs::read_to_string(&md_path)
            .unwrap_or_else(|e| panic!("{}: unreadable: {e}", md_path.display()));
        if let Err(msg) = validate(&doc, &md, &stem) {
            panic!("{}: {msg}", json_path.display());
        }
    }
}

/// Prove-the-detector arms: in-memory mutations of a minimal valid fixture
/// (never sabotaged committed files) must each be rejected.
fn minimal_valid_fixture() -> (Value, String, String) {
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let doc = serde_json::json!({
        "schema": SCHEMA,
        "sha": sha,
        "recorded_at": "2026-08-16T00:00:00Z",
        "host": {
            "os": "linux",
            "kernel": "k",
            "cores": 1,
            "rustc": "r",
            "cargo": "c",
            "worktree": "/w"
        },
        "status": {
            "evidence_scope": "linux-shaped-loopback-debug-harness",
            "real_cli_measured": false,
            "release_binary_measured": false,
            "qualifier_defects": ["DEF-265", "DEF-266", "DEF-273"]
        },
        "figures": [
            {
                "id": "fixture.measured_ms",
                "value": 1,
                "unit": "ms",
                "source_run": "step-00-fixture.log @ sha256 deadbeef",
                "label": "measured",
                "command": "cargo test --test fixture",
                "prior": { "value": null, "source": "—", "note": "first measurement" }
            },
            {
                "id": "fixture.omitted_gap",
                "value": null,
                "unit": "",
                "source_run": "",
                "label": "omitted",
                "gap_owner": "DL4",
                "prior": { "value": null, "source": "—" }
            }
        ],
        "gaps": [
            { "id": "G1", "title": "gap one", "owner": "DL4" },
            { "id": "G2", "title": "gap two", "owner": "DL4" },
            { "id": "G3", "title": "gap three", "owner": "0.3.5 item 4" },
            { "id": "G4", "title": "gap four", "owner": "0.3.5 item 4" },
            { "id": "G5", "title": "gap five", "owner": "DL4" },
            { "id": "G6", "title": "gap six", "owner": "DL4" },
            { "id": "G7", "title": "gap seven", "owner": "0.2-C (this lane)" }
        ],
        "provenance": {
            "base_sha": sha,
            "pr_lineage": ["#0 — fixture"],
            "battery_runs": {
                "nightly_run_id": "1",
                "shadow_battery_run_id": "2"
            },
            "quiet_host_receipts": "fixture/quiet-receipts.txt",
            "log_manifest_sha256": "deadbeef"
        }
    });
    let md = format!(
        "# Perf baseline @ 01234567\n\n\
         **Truth label: measured pre-improvement baseline, frozen at `{sha}`.**\n\n\
         DEF-265, DEF-266, DEF-273 qualify every figure.\n\n\
         - `fixture.measured_ms`\n\
         - `fixture.omitted_gap`\n"
    );
    (doc, md, "01234567".to_string())
}

#[test]
fn validator_rejects_sabotaged_documents() {
    let (doc, md, stem) = minimal_valid_fixture();
    if let Err(msg) = validate(&doc, &md, &stem) {
        panic!("minimal fixture must validate before the sabotage arms run: {msg}");
    }

    // (a) measured figure with an empty source_run
    let mut d = doc.clone();
    d["figures"][0]["source_run"] = Value::String(String::new());
    assert!(
        validate(&d, &md, &stem).is_err(),
        "sabotage (a): measured figure with empty source_run must be rejected"
    );

    // (b) unknown label
    let mut d = doc.clone();
    d["figures"][0]["label"] = Value::String("estimated".to_string());
    assert!(
        validate(&d, &md, &stem).is_err(),
        "sabotage (b): unknown label \"estimated\" must be rejected"
    );

    // (c) md with a qualifier-defect literal stripped
    let md_stripped = md.replace("DEF-273", "DEF-XXX");
    assert!(
        validate(&doc, &md_stripped, &stem).is_err(),
        "sabotage (c): md missing the DEF-273 qualifier literal must be rejected"
    );

    // (d) sha not matching the filename stem
    assert!(
        validate(&doc, &md, "89abcdef").is_err(),
        "sabotage (d): sha/filename-stem mismatch must be rejected"
    );

    // (e) duplicate figure id
    let mut d = doc.clone();
    let dup = d["figures"][0].clone();
    d["figures"].as_array_mut().unwrap().push(dup);
    assert!(
        validate(&d, &md, &stem).is_err(),
        "sabotage (e): duplicate figure id must be rejected"
    );

    // (f) omitted figure with a non-null value
    let mut d = doc.clone();
    d["figures"][1]["value"] = Value::from(7);
    assert!(
        validate(&d, &md, &stem).is_err(),
        "sabotage (f): omitted figure with a non-null value must be rejected"
    );

    // (g) provenance missing its log manifest digest
    let mut d = doc.clone();
    d["provenance"]
        .as_object_mut()
        .unwrap()
        .remove("log_manifest_sha256");
    assert!(
        validate(&d, &md, &stem).is_err(),
        "sabotage (g): provenance without log_manifest_sha256 must be rejected"
    );
}

/// Succession coverage over the REAL committed pairs: order every pair by
/// `recorded_at` and hold each adjacent (predecessor, successor) edge to
/// `validate_succession` — a partial successor must never validate silently.
#[test]
fn successor_coverage_no_silent_figure_drops() {
    let pairs = discover_pairs();
    assert!(
        !pairs.is_empty(),
        "no perf-baseline pair found under {} — this gate fails closed on an empty repo",
        assessments_dir().display()
    );
    let mut loaded: Vec<(String, Value, String, PathBuf)> = Vec::new();
    for (json_path, _stem) in pairs {
        let raw = fs::read_to_string(&json_path)
            .unwrap_or_else(|e| panic!("{}: unreadable: {e}", json_path.display()));
        let doc: Value = serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("{}: invalid JSON: {e}", json_path.display()));
        let recorded_at = doc
            .get("recorded_at")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                panic!(
                    "{}: recorded_at missing or empty — the succession chain orders by it",
                    json_path.display()
                )
            })
            .to_string();
        let md_path = json_path.with_extension("md");
        let md = fs::read_to_string(&md_path)
            .unwrap_or_else(|e| panic!("{}: unreadable: {e}", md_path.display()));
        loaded.push((recorded_at, doc, md, json_path));
    }
    // RFC 3339 UTC strings order lexicographically; equal stamps cannot order
    // the chain, so they fail closed.
    loaded.sort_by(|a, b| a.0.cmp(&b.0));
    for w in loaded.windows(2) {
        assert_ne!(
            w[0].0,
            w[1].0,
            "{} and {} share recorded_at {:?} — the succession chain cannot be ordered",
            w[0].3.display(),
            w[1].3.display(),
            w[0].0
        );
        if let Err(msg) = validate_succession(&w[0].1, &w[1].1, &w[1].2) {
            panic!(
                "succession {} -> {}: {msg}",
                w[0].3.display(),
                w[1].3.display()
            );
        }
    }
}

/// Minimal succession fixture for the prove-the-detector arms: a predecessor
/// with two figures and a successor that drops one WITH a declaration.
fn minimal_succession_fixture() -> (Value, Value, String) {
    let pred = serde_json::json!({
        "figures": [
            { "id": "fixture.kept_ms" },
            { "id": "fixture.retired_ms" }
        ]
    });
    let succ = serde_json::json!({
        "figures": [
            { "id": "fixture.kept_ms" }
        ],
        "dropped_figures": [
            {
                "id": "fixture.retired_ms",
                "reason": "instrument retired; superseded by fixture.kept_ms"
            }
        ]
    });
    let md =
        "- `fixture.kept_ms`\n- `fixture.retired_ms` — dropped, instrument retired\n".to_string();
    (pred, succ, md)
}

/// Prove-the-detector arms for the succession rule: in-memory mutations of a
/// minimal valid succession (never sabotaged committed files) must each be
/// rejected, and full coverage must pass without any declaration.
#[test]
fn succession_validator_rejects_silent_and_hollow_drops() {
    let (pred, succ, md) = minimal_succession_fixture();
    if let Err(msg) = validate_succession(&pred, &succ, &md) {
        panic!("minimal succession fixture must validate before the sabotage arms run: {msg}");
    }

    // (a) the silent drop: same figure loss, declaration removed
    let mut s = succ.clone();
    s.as_object_mut().unwrap().remove("dropped_figures");
    assert!(
        validate_succession(&pred, &s, &md).is_err(),
        "sabotage (a): an undeclared figure drop must be rejected"
    );

    // (b) a declaration with an empty reason
    let mut s = succ.clone();
    s["dropped_figures"][0]["reason"] = Value::String(String::new());
    assert!(
        validate_succession(&pred, &s, &md).is_err(),
        "sabotage (b): a dropped_figures entry with an empty reason must be rejected"
    );

    // (c) a hollow declaration: names a figure the successor still carries
    let mut s = succ.clone();
    s["dropped_figures"][0]["id"] = Value::String("fixture.kept_ms".to_string());
    assert!(
        validate_succession(&pred, &s, &md).is_err(),
        "sabotage (c): declaring a still-carried figure as dropped must be rejected"
    );

    // (d) a declaration naming an id the predecessor never had
    let mut s = succ.clone();
    s["dropped_figures"][0]["id"] = Value::String("fixture.never_existed".to_string());
    assert!(
        validate_succession(&pred, &s, &md).is_err(),
        "sabotage (d): declaring a never-existing figure as dropped must be rejected"
    );

    // (e) the dropped id undisclosed in the md sibling
    let md_stripped = md.replace("fixture.retired_ms", "fixture.other");
    assert!(
        validate_succession(&pred, &succ, &md_stripped).is_err(),
        "sabotage (e): a dropped id absent from the md sibling must be rejected"
    );

    // (f) duplicate declaration of the same dropped id
    let mut s = succ.clone();
    let dup = s["dropped_figures"][0].clone();
    s["dropped_figures"].as_array_mut().unwrap().push(dup);
    assert!(
        validate_succession(&pred, &s, &md).is_err(),
        "sabotage (f): a duplicate dropped_figures declaration must be rejected"
    );

    // (g) full coverage passes with no declaration at all
    let full = serde_json::json!({
        "figures": [
            { "id": "fixture.kept_ms" },
            { "id": "fixture.retired_ms" }
        ]
    });
    assert!(
        validate_succession(&pred, &full, &md).is_ok(),
        "control (g): a successor carrying every predecessor figure needs no declaration"
    );
}
