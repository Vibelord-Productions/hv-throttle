//! Spec 1.14 (g), O-HC5 option (c): the `rocket.app/1` body module stays out
//! of the node host and control.
//!
//! A crate whose name starts with `hv-node`, `hv-control`, `hv-service`,
//! `hv-inference` or `hv-capabilities` may not enable `conv-rocket-app` on
//! `hv-contracts`, and may not depend on `hv-client` or `hv-engine` (the
//! renderer and the engine, which both enable it). The test reads the
//! workspace member manifests from disk with `std::fs` only, and a sabotage
//! case proves the detector catches each planted edge. This test has no
//! feature gate: it runs in every build.

use std::fs;
use std::path::{Path, PathBuf};

/// Crate-name prefixes that must never see the body module.
const FORBIDDEN: &[&str] = &[
    "hv-node",
    "hv-control",
    "hv-service",
    "hv-inference",
    "hv-capabilities",
];

/// Crates that enable the body module themselves.
const BODY_CRATES: &[&str] = &["hv-client", "hv-engine"];

const FEATURE: &str = "conv-rocket-app";

fn workspace_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read the root manifest");
    assert!(
        manifest.contains(r#"members = ["crates/*", "apps/*"]"#),
        "the workspace member globs changed; update the dependency gate"
    );
    root
}

/// The `name` of the `[package]` table of a manifest.
fn package_name(manifest: &str) -> Option<String> {
    let mut in_package = false;
    for line in manifest.lines().map(strip_comment) {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim() == "name" {
                    return Some(unquote(value.trim()).to_owned());
                }
            }
        }
    }
    None
}

/// Every workspace member manifest under `crates/*` and `apps/*`, as
/// `(crate name, manifest text)`.
fn member_manifests(root: &Path) -> Vec<(String, String)> {
    let mut manifests = Vec::new();
    for group in ["crates", "apps"] {
        let Ok(entries) = fs::read_dir(root.join(group)) else {
            continue;
        };
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path().join("Cargo.toml");
            if let Ok(text) = fs::read_to_string(&path) {
                let name = package_name(&text)
                    .unwrap_or_else(|| panic!("{}: no [package] name", path.display()));
                manifests.push((name, text));
            }
        }
    }
    manifests.sort();
    manifests
}

/// `line` without a `#` comment, ignoring `#` inside quoted strings.
fn strip_comment(line: &str) -> &str {
    let mut quote = None;
    for (index, c) in line.char_indices() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(open), _) if c == open => quote = None,
            (None, '#') => return &line[..index],
            _ => {}
        }
    }
    line
}

fn unquote(text: &str) -> &str {
    text.trim_matches(|c| c == '"' || c == '\'')
}

/// Bracket depth change of `text`, outside quoted strings.
fn depth_change(text: &str) -> i32 {
    let mut quote = None;
    let mut depth = 0;
    for c in text.chars() {
        match (quote, c) {
            (None, '"' | '\'') => quote = Some(c),
            (Some(open), _) if c == open => quote = None,
            (None, '[' | '{') => depth += 1,
            (None, ']' | '}') => depth -= 1,
            _ => {}
        }
    }
    depth
}

/// Whether a table header names a dependency table: `[dependencies]`,
/// `[dev-dependencies]`, `[build-dependencies]`, or a target-specific one.
fn is_dependency_table(header: &str) -> bool {
    let inner = header.trim_start_matches('[').trim_end_matches(']').trim();
    ["dependencies", "dev-dependencies", "build-dependencies"]
        .iter()
        .any(|table| inner == *table || inner.ends_with(&format!(".{table}")))
}

/// The dependency a `[dependencies.<name>]` header (or its dev, build or
/// target form) names.
fn dependency_table_name(header: &str) -> Option<String> {
    let inner = header.trim_start_matches('[').trim_end_matches(']').trim();
    let at = inner.rfind("dependencies.")?;
    Some(unquote(&inner[at + "dependencies.".len()..]).to_owned())
}

/// The dependency a dependency-table line declares: its key, or the
/// `package = "..."` it renames.
fn declared_dependency(line: &str) -> Option<String> {
    let (key, value) = line.split_once('=')?;
    let key = unquote(key.trim());
    let key = key.split('.').next().unwrap_or(key);
    if let Some(at) = value.find("package") {
        let rest = value[at + "package".len()..].trim_start();
        if let Some(rest) = rest.strip_prefix('=') {
            let package = rest
                .trim_start()
                .trim_start_matches(['"', '\''])
                .split(['"', '\''])
                .next()
                .unwrap_or_default();
            return Some(package.to_owned());
        }
    }
    Some(key.to_owned())
}

/// Every forbidden edge in `manifests`, as `"<crate>: <table>: <line>"`.
pub fn violations(manifests: &[(String, String)]) -> Vec<String> {
    let mut found = Vec::new();
    for (name, text) in manifests {
        if !FORBIDDEN.iter().any(|prefix| name.starts_with(prefix)) {
            continue;
        }
        let mut table = String::new();
        // Open brackets of a multi-line `hv-contracts` value still being read.
        let mut contracts_value_depth = 0;
        for raw in text.lines() {
            let line = strip_comment(raw).trim();
            if line.is_empty() {
                continue;
            }
            let mut report = |line: &str| found.push(format!("{name}: {table}: {line}"));
            if contracts_value_depth > 0 {
                if line.contains(FEATURE) {
                    report(line);
                }
                contracts_value_depth += depth_change(line);
                continue;
            }
            if line.starts_with('[') && depth_change(line) == 0 && !line.contains('=') {
                table = line.to_owned();
                if let Some(dependency) = dependency_table_name(&table) {
                    if BODY_CRATES.contains(&dependency.as_str()) {
                        found.push(format!("{name}: {table}: {table}"));
                    }
                }
                continue;
            }
            if table == "[features]" {
                if line.contains("hv-contracts") && line.contains(FEATURE) {
                    report(line);
                }
                continue;
            }
            if dependency_table_name(&table).as_deref() == Some("hv-contracts") {
                if line.contains(FEATURE) {
                    report(line);
                }
                continue;
            }
            if is_dependency_table(&table) {
                let Some(dependency) = declared_dependency(line) else {
                    continue;
                };
                if BODY_CRATES.contains(&dependency.as_str()) {
                    report(line);
                } else if dependency == "hv-contracts" {
                    if line.contains(FEATURE) {
                        report(line);
                    }
                    contracts_value_depth = depth_change(line).max(0);
                }
            }
        }
    }
    found
}

#[test]
fn no_node_or_control_crate_reaches_the_body_module() {
    let root = workspace_root();
    let manifests = member_manifests(&root);
    assert!(
        manifests.iter().any(|(name, _)| name == "hv-contracts"),
        "the member scan missed hv-contracts itself"
    );
    let found = violations(&manifests);
    assert!(found.is_empty(), "forbidden edges:\n{}", found.join("\n"));
}

fn planted(name: &str, body: &str) -> (String, String) {
    (
        name.to_owned(),
        format!("[package]\nname = \"{name}\"\nversion = \"0.1.0\"\n\n{body}\n"),
    )
}

#[test]
fn the_detector_catches_every_planted_edge() {
    let cases = [
        planted(
            "hv-node-runtime",
            "[dependencies]\nhv-client = { path = \"../hv-client\" }",
        ),
        planted(
            "hv-node-runtime",
            "[dev-dependencies]\nhv-engine = \"0.1.0\"",
        ),
        planted(
            "hv-node-runtime",
            "[dependencies]\nhv-contracts = { path = \"..\", features = [\"conv-rocket-app\"] }",
        ),
        planted(
            "hv-node-runtime",
            "[dependencies.hv-contracts]\npath = \"../hv-contracts\"\nfeatures = ['conv-rocket-app']",
        ),
        planted(
            "hv-control",
            "[features]\nrocket = [\"hv-contracts/conv-rocket-app\"]",
        ),
        planted(
            "hv-capabilities",
            "[target.'cfg(unix)'.dependencies]\nhv-engine = { path = \"../hv-engine\" }",
        ),
        // Beyond the six of the spec: a multi-line feature list, a renamed
        // package, a weak feature and an inline dependency table.
        planted(
            "hv-service",
            "[dependencies]\nhv-contracts = { path = \"..\", features = [\n  \"conv-rocket-app\",\n] }",
        ),
        planted(
            "hv-inference",
            "[dependencies]\nclient = { package = \"hv-client\", path = \"../hv-client\" }",
        ),
        planted(
            "hv-node",
            "[features]\nrocket = [\"hv-contracts?/conv-rocket-app\"]",
        ),
        planted(
            "hv-node",
            "[dev-dependencies.hv-engine]\npath = \"../hv-engine\"",
        ),
    ];
    for case in &cases {
        let found = violations(std::slice::from_ref(case));
        assert_eq!(found.len(), 1, "{}: {found:?}", case.1);
        assert!(found[0].starts_with(&format!("{}: ", case.0)), "{found:?}");
    }
    assert_eq!(violations(&cases).len(), cases.len());

    // Not a forbidden crate: the terminal may enable the body module.
    let terminal = planted(
        "hv-terminal",
        "[dependencies]\nhv-client = { path = \"../hv-client\" }\nhv-contracts = { path = \"..\", features = [\"conv-rocket-app\"] }",
    );
    assert!(violations(&[terminal]).is_empty());
    // A forbidden crate that only mentions the feature in comments, and
    // depends on hv-contracts without it.
    let commented = planted(
        "hv-node",
        "[dependencies]\n# hv-contracts = { features = [\"conv-rocket-app\"] }\nhv-contracts = { path = \"..\" } # not conv-rocket-app\n[features]\n# rocket = [\"hv-contracts/conv-rocket-app\"]",
    );
    assert!(violations(&[commented]).is_empty());
}

#[test]
fn package_names_come_from_the_package_table() {
    let manifest =
        "[package]\nname = \"hv-contracts\" # the crate\n[dependencies]\nname = \"other\"";
    assert_eq!(package_name(manifest).as_deref(), Some("hv-contracts"));
    assert_eq!(package_name("[dependencies]\nname = \"x\""), None);
}
