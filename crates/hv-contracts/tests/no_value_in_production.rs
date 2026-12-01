//! SPEC-TOOLS section 10.2, `no_value_in_production.rs`: no production
//! source of `hv-contracts` or `hv-engine` builds an untyped JSON value
//! (decision D-T1; the hard rule "no `serde_json::Value` in production").
//!
//! The scan reads every `.rs` file under the two `src` trees with `std::fs`
//! only, blanks comments and string literals (raw strings included) and
//! skips `#[cfg(test)]` items. It looks for `serde_json::Value`,
//! `serde_json::from_value`, `serde_json::to_value`, `Value::`, `json!` and
//! a `use serde_json::` that imports `Value` or `json`. The files that carry
//! JSON values by design are named below with their reason, and each must
//! still need its exemption. `crates/hv-policy/src` joins the list when
//! that crate lands.

use std::fs;
use std::path::{Path, PathBuf};

/// The source trees scanned, relative to the repository root.
const TREES: &[&str] = &["crates/hv-contracts/src", "crates/hv-engine/src"];

/// The files that carry JSON values by design, with the reason.
const EXEMPT: &[(&str, &str)] = &[
    (
        "crates/hv-contracts/src/settings.rs",
        "decision R10: a setting's value is JSON, validated against its descriptor",
    ),
    (
        "crates/hv-contracts/src/ports/settings.rs",
        "decision R10: the read port returns the resolved JSON value",
    ),
    (
        "crates/hv-contracts/src/control.rs",
        "control wire contract: resolved setting values and retained operation answers carry their owner's JSON payload",
    ),
    (
        "crates/hv-contracts/src/relay_documents.rs",
        "decision R10: a relay setting's value is the resolved JSON value, a bool, number, string or null by the relay rule",
    ),
    (
        "crates/hv-contracts/src/control/schema.rs",
        "the control command schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/registry/schema.rs",
        "the capability registry command schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/schema.rs",
        "the shared schema helpers moved from rocket.app build JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/conversation/rocket_app/schema.rs",
        "the rocket.app/1 schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/conversation/session_read/schema.rs",
        "S15 r9, Rocket!'s: the hv.session/1 schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/conversation/session_list/schema.rs",
        "Rocket!'s session list, cut by integration: the hv.session-list/1 schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/ports/work/unresolved/schema.rs",
        "the unresolved work body: the hv.work-unresolved/1 schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/ports/work/tasks_schema.rs",
        "the task list page (VIBE-3861 section 6): the work-tasks schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/ports/work/task_view_schema.rs",
        "the task view (row 4, command.work.show): the work-task-view schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/conversation/schema.rs",
        "LNS-FR-15 and LNS-FR-16, Lanes': the decision documents' schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/installation/mod.rs",
        "HV-INST-01, the installer's: a document is walked as JSON for unresolved placeholders",
    ),
    (
        "crates/hv-contracts/src/run_receipt/schema.rs",
        "HV-06, the run receipt's: the `hypervibe.run-receipt/1` schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/identity/device_grant/schema.rs",
        "BEY-8017, the service's: the `hypervibe.device-grants/1` schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/workspace/schema.rs",
        "HV-01 S14, the service's: the `hypervibe.workspace-enrollment/1` schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/projection_facts/schema.rs",
        "VIBE-3861 section 4, integration's: the `hypervibe.projection-facts/1` schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/operations/schema.rs",
        "VIBE-3445, Operations': the `hypervibe.operations-readings/1` schema export builds JSON Schema documents",
    ),
    (
        "crates/hv-contracts/src/build/job.rs",
        "HV-REACTOR-03, Reactor's: the BuildCTL worker receipt keeps a foreign writer's additive keys unchanged in `JobReceipt::extra`",
    ),
    (
        "crates/hv-contracts/src/graph/store/payload.rs",
        "C2, BEY-7715 (ruling Q11): `GraphPayload` is the one private holder of a graph node's or edge's JSON record, so no public field names the value",
    ),
    (
        "crates/hv-engine/src/config.rs",
        "SPEC-TOOLS section 10.2: the one typed read of a resolved setting",
    ),
];

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|error| panic!("{}: {error}", dir.display())) {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// `text` with comments, string literals and character literals blanked;
/// line breaks are kept.
fn code_only(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let blank = |c: char| if c == '\n' { '\n' } else { ' ' };
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        let word_before = i > 0 && (chars[i - 1].is_alphanumeric() || chars[i - 1] == '_');
        let raw = if word_before {
            None
        } else {
            raw_string_end(&chars, i)
        };
        if c == '/' && next == Some('/') {
            while i < chars.len() && chars[i] != '\n' {
                out.push(' ');
                i += 1;
            }
        } else if c == '/' && next == Some('*') {
            let end = (i + 2..chars.len())
                .find(|&j| chars[j] == '*' && chars.get(j + 1) == Some(&'/'))
                .map_or(chars.len(), |j| j + 2);
            out.extend(chars[i..end].iter().map(|&skipped| blank(skipped)));
            i = end;
        } else if let Some(end) = raw {
            out.extend(chars[i..end].iter().map(|&skipped| blank(skipped)));
            i = end;
        } else if c == '"' {
            out.push(' ');
            i += 1;
            while i < chars.len() && chars[i] != '"' {
                if chars[i] == '\\' {
                    out.push(' ');
                    i += 1;
                }
                if i < chars.len() {
                    out.push(blank(chars[i]));
                    i += 1;
                }
            }
            out.push(' ');
            i += 1;
        } else if let Some(end) = char_literal_end(&chars, i) {
            out.push_str(&" ".repeat(end + 1 - i));
            i = end + 1;
        } else {
            out.push(c);
            i += 1;
        }
    }
    out
}

/// The index after a raw string (`r"…"`, `r#"…"#`, `br#"…"#`) that starts
/// at `start`, or `None` when none starts there.
fn raw_string_end(chars: &[char], start: usize) -> Option<usize> {
    let mut at = start;
    if chars.get(at) == Some(&'b') {
        at += 1;
    }
    if chars.get(at) != Some(&'r') {
        return None;
    }
    at += 1;
    let mut hashes = 0;
    while chars.get(at) == Some(&'#') {
        hashes += 1;
        at += 1;
    }
    if chars.get(at) != Some(&'"') {
        return None;
    }
    at += 1;
    while at < chars.len() {
        if chars[at] == '"' && (1..=hashes).all(|k| chars.get(at + k) == Some(&'#')) {
            return Some(at + 1 + hashes);
        }
        at += 1;
    }
    Some(chars.len())
}

/// The index of the closing quote of a character literal that starts at
/// `start`, or `None` when the quote starts a lifetime.
fn char_literal_end(chars: &[char], start: usize) -> Option<usize> {
    if chars[start] != '\'' {
        return None;
    }
    if chars.get(start + 1) == Some(&'\\') {
        let last = chars.len().min(start + 12);
        (start + 2..last).find(|&j| chars[j] == '\'')
    } else if chars.get(start + 2) == Some(&'\'') {
        Some(start + 2)
    } else {
        None
    }
}

/// `code` with every `#[cfg(test)]` item blanked, up to its closing brace
/// or its semicolon.
fn without_test_items(code: &str) -> String {
    let mut out: Vec<char> = code.chars().collect();
    let marker: Vec<char> = "#[cfg(test)]".chars().collect();
    let mut i = 0;
    while i + marker.len() <= out.len() {
        if out[i..i + marker.len()] != marker[..] {
            i += 1;
            continue;
        }
        let mut j = i + marker.len();
        while j < out.len() && out[j] != '{' && out[j] != ';' {
            j += 1;
        }
        let mut end = j;
        if j < out.len() && out[j] == '{' {
            let mut depth = 0usize;
            while end < out.len() {
                match out[end] {
                    '{' => depth += 1,
                    '}' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                end += 1;
            }
        }
        let stop = end.min(out.len().saturating_sub(1));
        for c in &mut out[i..=stop] {
            if *c != '\n' {
                *c = ' ';
            }
        }
        i = stop + 1;
    }
    out.into_iter().collect()
}

fn word_at(code: &str, at: usize) -> bool {
    code[..at]
        .chars()
        .next_back()
        .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
}

/// The lines of `text` that build or name an untyped JSON value.
fn faults(text: &str) -> Vec<usize> {
    let code = without_test_items(&code_only(text));
    let mut lines = Vec::new();
    let line_of = |at: usize| code[..at].matches('\n').count() + 1;
    for needle in [
        "serde_json::Value",
        "serde_json::from_value",
        "serde_json::to_value",
        "Value::",
        "json!",
    ] {
        for (at, _) in code.match_indices(needle) {
            if word_at(&code, at) {
                lines.push(line_of(at));
            }
        }
    }
    for (at, _) in code.match_indices("use serde_json::") {
        let statement = code[at..].split(';').next().unwrap_or_default();
        let imports = statement
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|word| word == "Value" || word == "json");
        if imports {
            lines.push(line_of(at));
        }
    }
    lines.sort_unstable();
    lines.dedup();
    lines
}

// req: INT-FR-63
#[test]
fn no_production_source_builds_an_untyped_json_value() {
    let root = root();
    let mut files = Vec::new();
    for tree in TREES {
        rust_files(&root.join(tree), &mut files);
    }
    files.sort();
    assert!(files.len() > 40, "the scan reads both trees");
    let mut exempt_seen = Vec::new();
    for path in &files {
        let relative = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = fs::read_to_string(path).expect("a source file");
        let found = faults(&text);
        if let Some((_, reason)) = EXEMPT.iter().find(|(file, _)| *file == relative) {
            assert!(
                !found.is_empty(),
                "{relative} no longer needs its exemption ({reason}); remove it"
            );
            exempt_seen.push(relative);
        } else {
            assert!(
                found.is_empty(),
                "{relative}: untyped JSON at lines {found:?}"
            );
        }
    }
    assert_eq!(exempt_seen.len(), EXEMPT.len(), "every exempt file exists");
}

#[test]
fn the_scan_catches_what_it_names() {
    // Sabotage legs: each planted form is caught.
    assert_eq!(faults("use serde_json::Value;\nfn f(v: Value) {}\n"), [1]);
    assert_eq!(
        faults("fn f() {\n    let v = serde_json::json!({});\n}\n"),
        [2]
    );
    assert_eq!(faults("use serde_json::{json, to_string};\n"), [1]);
    assert_eq!(
        faults("fn f(t: &str) {\n    serde_json::from_value(x);\n}\n"),
        [2]
    );
    assert_eq!(faults("fn f() { let n = Value::Null; }\n"), [1]);
    // A raw string with an inner quote does not hide the code after it (a
    // scanner that read it as a plain string would swallow line 3).
    let raw = "fn f() {\n    let s = r#\"a\"b\"#;\n    let v = Value::Null;\n}\n";
    assert_eq!(faults(raw), [3]);
    assert!(faults("fn f() { let s = r#\"serde_json::Value\"#; }\n").is_empty());
    // And these are not faults: text in comments and strings, a test item,
    // a type that merely ends in `Value`, a serde visitor's `Value` type.
    assert!(faults("// serde_json::Value\nfn f() {}\n").is_empty());
    assert!(faults("fn f() { let s = \"serde_json::Value\"; }\n").is_empty());
    assert!(faults("fn f() {}\n#[cfg(test)]\nmod tests {\n    use serde_json::json;\n    fn g() { json!({}); }\n}\n").is_empty());
    assert!(faults("fn f() -> ResolvedValue { ResolvedValue::new() }\n").is_empty());
    assert!(faults("impl Visitor for V {\n    type Value = u8;\n}\n").is_empty());
    assert!(faults("use serde_json::from_str;\n").is_empty());
}
