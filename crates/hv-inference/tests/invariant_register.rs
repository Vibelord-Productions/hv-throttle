//! Each of INV-01 through INV-18 has exactly one holder kind.
//! `Test` requires a test declaration whose name contains the invariant ID.
//! `Named(crate, test, reason)` requires that exact test in the workspace crate's
//! src/ or tests/ and a one-line explanation of the invariant it proves.
//! `Pending` names a sorted, pinned set of invariant/package pairs that may only
//! shrink, as may its first-file pins. A package lands when its first listed file
//! changes from the pinned HV-TRR-03 bytes (or appears when pinned absent);
//! then a test naming the invariant is mandatory.
//! Any edit to a pinned first file, including an unrelated edit, changes its bytes
//! from the HV-TRR-03 pin and turns the register red early.
//! The only two ways out are a test naming the invariant when the package has
//! landed or a stated re-pin of that file's new bytes in this register, recorded
//! in the PR that makes the edit; the pins only shrink in number and never move
//! silently.
//! `Receipt` is restricted to process invariants: INV-09 uses the WP-5 measured
//! comparison, HV-TRR-17 (OD-6), BEY-7938. This is a receipt obligation, not a pass.
//! Missing or duplicate holders, unexplained mappings, and uncovered landed
//! packages fail. Named mappings require the owning lane's acknowledgement in PR review.
//! Source declarations prove names; managed behavioral suites prove execution.
//! Source: HV-TRR-87 (BEY-7959), lane owner round-3 dispositions.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const ARCHITECTURE: &str =
    include_str!("../../../docs/implementation/inference/runtime-architecture.md");
const PACKAGES: &str =
    include_str!("../../../docs/implementation/inference/runtime-refactor-packages.json");

#[derive(Clone, Copy)]
struct NamedTest {
    crate_name: &'static str,
    test: &'static str,
    reason: &'static str,
}

#[derive(Clone, Copy)]
enum Holder {
    Test,
    Named(&'static [NamedTest]),
    Pending(&'static [&'static str]),
    Receipt(&'static str),
}

// This ceiling is independent of REGISTER. Removing a pending holder cannot
// admit a new pair. A replacement must satisfy its Test or Named obligation.
const PENDING_CEILING: &[(&str, &str)] = &[
    ("INV-01", "HV-TRR-63"),
    ("INV-11", "HV-TRR-66"),
    ("INV-15", "HV-TRR-50"),
];

// HV-TRR-03 declared later packages' public types in these files. Keep their
// exact byte digests until the pending pairs retire; never refresh these pins.
const PENDING_FIRST_FILE_PINS: &[(&str, &str)] = &[
    (
        "crates/hv-inference/src/accounts/view.rs",
        "a5e3b34873767e1ef2671b71a10f6e97d07ff8b59db10f9bdbff6049bd779c29",
    ),
    (
        "crates/hv-inference/src/http/facts.rs",
        "4a1811eed5db9b88c010fff9e27dfe1032f36873561fc016d23bd4137b7f6ac6",
    ),
    ("crates/throttle/src/state_engine/ingest_queue.rs", "absent"),
];

const REGISTER: &[(&str, &[Holder])] = &[
    ("INV-01", &[Holder::Pending(&["HV-TRR-63"])]),
    (
        "INV-02",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "paid_tap_usage_preserves_unknown_holds_and_accepts_observed_zero_in_both_branches",
            reason: "Unknown usage retains the reserved paid hold, while observed zero remains a definitive settlement.",
        }])],
    ),
    (
        "INV-03",
        &[Holder::Named(&[
            NamedTest {
                crate_name: "throttle",
                test: "handoff_is_round_robin_across_traces",
                reason: "Round-robin handoff and bank ordering prevent newcomers from overtaking eligible waiters.",
            },
            NamedTest {
                crate_name: "throttle",
                test: "paid_lane_waiters_are_served_in_bank_order_and_never_overtaken",
                reason: "Round-robin handoff and bank ordering prevent newcomers from overtaking eligible waiters.",
            },
        ])],
    ),
    (
        "INV-04",
        &[Holder::Named(&[
            NamedTest {
                crate_name: "throttle",
                test: "seat_choice_never_moves_the_caller_meter_and_fleet_keeps_account_facts",
                reason: "The serving seat's quota never reaches the caller as its meter: seat choice leaves the caller budget unchanged and every unified seat header is dropped.",
            },
            NamedTest {
                crate_name: "throttle",
                test: "client_facing_meter_omits_every_unified_seat_header_and_keeps_the_rest",
                reason: "The serving seat's quota never reaches the caller as its meter: seat choice leaves the caller budget unchanged and every unified seat header is dropped.",
            },
        ])],
    ),
    (
        "INV-05",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "gateway_hints_and_metadata_user_id_are_never_routing_inputs",
            reason: "Hint headers and metadata user IDs never determine routing.",
        }])],
    ),
    (
        "INV-06",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "a_priority_waiter_is_never_queued_behind_a_capped_lane_bus_burst",
            reason: "A capped lane-bus burst cannot place a priority engine waiter behind it.",
        }])],
    ),
    (
        "INV-07",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "pre_content_replay_is_capped_and_inside_the_attempt_ceiling",
            reason: "Replay stops at committed content and remains within the attempt ceiling.",
        }])],
    ),
    (
        "INV-08",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "native_inference_refusal_rows_are_one_status_per_code",
            reason: "Each native refusal code has exactly one HTTP status.",
        }])],
    ),
    (
        "INV-09",
        &[Holder::Receipt("WP-5; HV-TRR-17; OD-6; BEY-7938")],
    ),
    (
        "INV-10",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "the_record_carries_the_stamp_and_never_a_credential",
            reason: "The durable remote record carries an identity stamp and no credential.",
        }])],
    ),
    ("INV-11", &[Holder::Pending(&["HV-TRR-66"])]),
    (
        "INV-12",
        &[Holder::Named(&[
            NamedTest {
                crate_name: "throttle",
                test: "a_process_lost_between_commit_and_dispatch_leaves_the_row_and_no_model_call_local",
                reason: "A committed claim survives process loss and recovery without another model dispatch.",
            },
            NamedTest {
                crate_name: "throttle",
                test: "a_process_lost_between_commit_and_dispatch_leaves_the_row_and_no_model_call_remote",
                reason: "A committed claim survives process loss and recovery without another model dispatch.",
            },
            NamedTest {
                crate_name: "throttle",
                test: "a_fresh_process_answers_a_committed_operation_from_the_durable_record_without_dispatch",
                reason: "A committed claim survives process loss and recovery without another model dispatch.",
            },
        ])],
    ),
    (
        "INV-13",
        &[Holder::Named(&[
            NamedTest {
                crate_name: "throttle",
                test: "bey_7767_cancelled_recovery_handoff_returns_both_permits",
                reason: "Cancellation returns both permits and the configured overflow limit bounds live streams.",
            },
            NamedTest {
                crate_name: "throttle",
                test: "configured_overflow_streams_bound_the_paid_lane",
                reason: "Cancellation returns both permits and the configured overflow limit bounds live streams.",
            },
        ])],
    ),
    (
        "INV-14",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "bey_7767_adaptive_recovery_fills_waiters_in_round_robin_order",
            reason: "Recovery fills available capacity in round-robin order.",
        }])],
    ),
    ("INV-15", &[Holder::Pending(&["HV-TRR-50"])]),
    ("INV-16", &[Holder::Test]),
    (
        "INV-17",
        &[Holder::Named(&[NamedTest {
            crate_name: "throttle",
            test: "responses_sse_usage_and_rate_limits_are_tapped_without_changing_bytes",
            reason: "The SSE tap extracts observations without changing response bytes.",
        }])],
    ),
    ("INV-18", &[Holder::Test]),
];

fn architecture_ids(source: &str) -> BTreeSet<String> {
    source
        .lines()
        .filter_map(|line| line.strip_prefix("| INV-"))
        .map(|row| format!("INV-{}", row.split('|').next().unwrap().trim()))
        .collect()
}

// Ignore Rust comments and literals, so a fixture or a commented-out test cannot
// satisfy a binding. Only identifiers and punctuation enter the declaration scan.
fn tokens(source: &str) -> Vec<&str> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at].is_ascii_whitespace() {
            at += 1;
        } else if source[at..].starts_with("//") {
            at += source[at..].find('\n').unwrap_or(bytes.len() - at);
        } else if source[at..].starts_with("/*") {
            at += 2;
            let mut depth = 1;
            while at < bytes.len() && depth > 0 {
                if source[at..].starts_with("/*") {
                    depth += 1;
                    at += 2;
                } else if source[at..].starts_with("*/") {
                    depth -= 1;
                    at += 2;
                } else {
                    at += source[at..].chars().next().unwrap().len_utf8();
                }
            }
        } else if let Some(end) = literal_end(source, at) {
            at = end;
        } else if bytes[at].is_ascii_alphabetic() || bytes[at] == b'_' {
            let start = at;
            at += 1;
            while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                at += 1;
            }
            out.push(&source[start..at]);
        } else {
            let end = at + source[at..].chars().next().unwrap().len_utf8();
            out.push(&source[at..end]);
            at = end;
        }
    }
    out
}

fn literal_end(source: &str, start: usize) -> Option<usize> {
    let bytes = source.as_bytes();
    let mut at = start;
    if matches!(bytes[at], b'b' | b'c') {
        at += 1;
    }
    if bytes.get(at) == Some(&b'r') {
        at += 1;
        let hashes = at;
        while bytes.get(at) == Some(&b'#') {
            at += 1;
        }
        if bytes.get(at) != Some(&b'"') {
            return None;
        }
        let closing = format!("\"{}", "#".repeat(at - hashes));
        return Some(
            source[at + 1..]
                .find(&closing)
                .map_or(bytes.len(), |end| at + 1 + end + closing.len()),
        );
    }
    let quote = *bytes.get(at)?;
    if quote != b'"' && quote != b'\'' {
        return None;
    }
    // A lifetime starts with an apostrophe too. A character literal closes after
    // one character or one escape, whereas a lifetime has no closing apostrophe.
    if quote == b'\'' {
        let rest = source.get(at + 1..)?;
        let width = if rest.starts_with('\\') {
            rest.find('\'')?
        } else {
            rest.chars().next()?.len_utf8()
        };
        if bytes.get(at + 1 + width) != Some(&b'\'') {
            return None;
        }
    }
    at += 1;
    while at < bytes.len() {
        if bytes[at] == b'\\' {
            at = (at + 2).min(bytes.len());
        } else if bytes[at] == quote {
            return Some(at + 1);
        } else {
            at += 1;
        }
    }
    Some(bytes.len())
}

fn test_names(source: &str) -> BTreeSet<String> {
    let words = tokens(source);
    let mut names = BTreeSet::new();
    let mut pending = false;
    for (at, word) in words.iter().enumerate() {
        if *word == "#" && words.get(at + 1) == Some(&"[") {
            let end = words[at + 2..].iter().position(|word| *word == "]");
            if let Some(end) = end {
                let attribute = &words[at + 2..at + 2 + end];
                if attribute == ["test"] || attribute.starts_with(&["tokio", ":", ":", "test"]) {
                    pending = true;
                }
            }
        } else if *word == "fn" && pending {
            if let Some(name) = words.get(at + 1) {
                names.insert((*name).to_owned());
            }
            pending = false;
        } else if matches!(*word, "{" | "}" | ";") {
            pending = false;
        }
    }
    names
}

fn named_ids(name: &str) -> BTreeSet<String> {
    let parts: Vec<_> = name.rsplit("::").next().unwrap().split('_').collect();
    parts
        .windows(2)
        .filter(|pair| {
            pair[0].eq_ignore_ascii_case("inv") && pair[1].bytes().all(|b| b.is_ascii_digit())
        })
        .map(|pair| format!("INV-{}", pair[1]))
        .collect()
}

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

// Read only Rust source files; never inspect crash dumps named `core`.
fn rust_sources(path: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    if !path.exists() {
        return files;
    }
    for entry in std::fs::read_dir(path)
        .expect("source directory")
        .map(Result::unwrap)
    {
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            files.extend(rust_sources(&path));
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn source(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn workspace_tests() -> BTreeSet<String> {
    let root = root();
    let manifest = source(&root.join("Cargo.toml"));
    let members = manifest
        .split_once("members = [")
        .expect("workspace members")
        .1
        .split_once(']')
        .expect("closed member list")
        .0;
    let mut tests = BTreeSet::new();
    for line in members
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('"'))
    {
        let member = line.split('"').nth(1).unwrap();
        let path = root.join(member);
        let manifest = source(&path.join("Cargo.toml"));
        let crate_name = manifest
            .lines()
            .find_map(|line| line.strip_prefix("name = "))
            .expect("package name")
            .trim_matches('"');
        let paths = rust_sources(&path.join("src"))
            .into_iter()
            .chain(rust_sources(&path.join("tests")));
        for path in paths {
            tests.extend(
                test_names(&source(&path))
                    .into_iter()
                    .map(|name| format!("{crate_name}::{name}")),
            );
        }
    }
    assert!(!tests.is_empty(), "workspace inventory is empty");
    tests
}

fn landed_packages() -> BTreeMap<String, bool> {
    let plan: serde_json::Value = serde_json::from_str(PACKAGES).expect("package plan");
    plan["packages"]
        .as_array()
        .expect("packages")
        .iter()
        .filter(|package| {
            PENDING_CEILING
                .iter()
                .any(|(_, id)| Some(*id) == package["id"].as_str())
        })
        .map(|package| {
            let id = package["id"].as_str().expect("package id").to_owned();
            let file = package["files"]
                .as_array()
                .expect("package files")
                .first()
                .and_then(|file| file.as_str())
                .expect("pending package first source");
            let pin = PENDING_FIRST_FILE_PINS
                .iter()
                .find_map(|(path, pin)| (*path == file).then_some(*pin))
                .expect("pending package first source must have an HV-TRR-03 pin");
            let landed = match std::fs::read(root().join(file)) {
                Ok(bytes) => pin == "absent" || format!("{:x}", Sha256::digest(&bytes)) != pin,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
                Err(error) => panic!("{file}: {error}"),
            };
            (id, landed)
        })
        .collect()
}

fn coverage_errors(
    register: &[(&str, &[Holder])],
    tests: &BTreeSet<String>,
    landed: &BTreeMap<String, bool>,
) -> BTreeSet<String> {
    let keys: BTreeSet<_> = register.iter().map(|(id, _)| (*id).to_owned()).collect();
    let mut errors = BTreeSet::new();
    if keys.len() != register.len() {
        errors.insert("duplicate invariant row".to_owned());
    }
    for (id, holders) in register {
        if holders.len() != 1 {
            errors.insert(format!(
                "{id}: expected exactly one holder, got {}",
                holders.len()
            ));
        }
        for holder in *holders {
            match holder {
                Holder::Test => {
                    if !tests.iter().any(|name| named_ids(name).contains(*id)) {
                        errors.insert(format!("{id}: no named test"));
                    }
                }
                Holder::Named(bindings) => {
                    if bindings.is_empty() {
                        errors.insert(format!("{id}: empty Named holder"));
                    }
                    for binding in *bindings {
                        let name = format!("{}::{}", binding.crate_name, binding.test);
                        if binding.reason.trim().is_empty() || binding.reason.lines().count() != 1 {
                            errors.insert(format!("{id}: unexplained Named mapping: {name}"));
                        }
                        if !tests.contains(&name) {
                            errors.insert(format!("{id}: named test missing: {name}"));
                        }
                    }
                }
                Holder::Pending(packages) => {
                    if packages.is_empty() || packages.windows(2).any(|pair| pair[0] >= pair[1]) {
                        errors.insert(format!(
                            "{id}: pending packages must be nonempty, unique and sorted"
                        ));
                    }
                    for package in *packages {
                        if !PENDING_CEILING.contains(&(*id, *package)) {
                            errors.insert(format!(
                                "{id}: pending pair exceeds pinned ceiling: {package}"
                            ));
                        }
                        match landed.get(*package) {
                            None => {
                                errors.insert(format!("{id}: unknown pending package: {package}"));
                            }
                            Some(true)
                                if !tests.iter().any(|name| named_ids(name).contains(*id)) =>
                            {
                                errors.insert(format!("{id}: {package} first source changed since HV-TRR-03 without a test naming the invariant"));
                            }
                            _ => {}
                        }
                    }
                }
                Holder::Receipt(ticket) => {
                    if *id != "INV-09" || *ticket != "WP-5; HV-TRR-17; OD-6; BEY-7938" {
                        errors.insert(format!("{id}: invalid process receipt: {ticket}"));
                    }
                }
            }
        }
    }
    for name in tests {
        for id in named_ids(name).difference(&keys) {
            errors.insert(format!(
                "{id}: test names an unregistered invariant: {name}"
            ));
        }
    }
    errors
}

#[test]
fn architecture_and_register_pin_the_sorted_invariant_keys() {
    let expected = BTreeSet::from([
        "INV-01", "INV-02", "INV-03", "INV-04", "INV-05", "INV-06", "INV-07", "INV-08", "INV-09",
        "INV-10", "INV-11", "INV-12", "INV-13", "INV-14", "INV-15", "INV-16", "INV-17", "INV-18",
    ]);
    let keys: Vec<_> = REGISTER.iter().map(|(id, _)| *id).collect();
    assert_eq!(keys, expected.iter().copied().collect::<Vec<_>>());
    assert_eq!(
        architecture_ids(ARCHITECTURE),
        expected.iter().map(|id| (*id).to_owned()).collect()
    );
    assert_eq!(
        PENDING_CEILING,
        [
            ("INV-01", "HV-TRR-63"),
            ("INV-11", "HV-TRR-66"),
            ("INV-15", "HV-TRR-50")
        ]
    );
    assert!(PENDING_CEILING.windows(2).all(|pair| pair[0] < pair[1]));
    assert!(PENDING_FIRST_FILE_PINS
        .windows(2)
        .all(|pair| pair[0].0 < pair[1].0));
    assert!(PENDING_FIRST_FILE_PINS.iter().all(|(_, pin)| {
        *pin == "absent"
            || (pin.len() == 64
                && pin
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()))
    }));
    let plan: serde_json::Value = serde_json::from_str(PACKAGES).unwrap();
    let first_files: BTreeSet<_> = plan["packages"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|package| {
            PENDING_CEILING
                .iter()
                .any(|(_, id)| Some(*id) == package["id"].as_str())
        })
        .map(|package| package["files"][0].as_str().unwrap())
        .collect();
    assert_eq!(
        first_files,
        PENDING_FIRST_FILE_PINS
            .iter()
            .map(|(path, _)| *path)
            .collect()
    );
}

#[test]
fn each_invariant_has_a_named_test_and_each_named_id_is_registered() {
    assert_eq!(
        coverage_errors(REGISTER, &workspace_tests(), &landed_packages()),
        BTreeSet::new()
    );
}

#[test]
fn detector_rejects_missing_tests_and_unregistered_invariants() {
    let register: &[(&str, &[Holder])] = &[
        (
            "INV-01",
            &[Holder::Named(&[NamedTest {
                crate_name: "fixture",
                test: "existing",
                reason: "Fixture tests the named binding.",
            }])],
        ),
        ("INV-02", &[Holder::Test]),
    ];
    let tests = BTreeSet::from(["fixture::inv_19_unmapped".to_owned()]);
    assert_eq!(
        coverage_errors(register, &tests, &BTreeMap::new()),
        BTreeSet::from([
            "INV-01: named test missing: fixture::existing".to_owned(),
            "INV-02: no named test".to_owned(),
            "INV-19: test names an unregistered invariant: fixture::inv_19_unmapped".to_owned(),
        ])
    );
}

#[test]
fn holders_reject_duplicates_missing_reasons_and_landed_pending_packages() {
    let register: &[(&str, &[Holder])] = &[
        ("INV-01", &[Holder::Pending(&["HV-TRR-63"])]),
        ("INV-02", &[]),
        ("INV-03", &[Holder::Test, Holder::Test]),
        (
            "INV-04",
            &[Holder::Named(&[NamedTest {
                crate_name: "fixture",
                test: "existing",
                reason: "",
            }])],
        ),
        ("INV-05", &[Holder::Receipt("not a process invariant")]),
        ("INV-06", &[Holder::Pending(&["HV-TRR-99"])]),
    ];
    let tests = BTreeSet::from([
        "fixture::existing".to_owned(),
        "fixture::inv_03_example".to_owned(),
    ]);
    let landed = BTreeMap::from([("HV-TRR-63".to_owned(), true)]);
    assert_eq!(
        coverage_errors(register, &tests, &landed),
        BTreeSet::from([
            "INV-01: HV-TRR-63 first source changed since HV-TRR-03 without a test naming the invariant"
                .to_owned(),
            "INV-02: expected exactly one holder, got 0".to_owned(),
            "INV-03: expected exactly one holder, got 2".to_owned(),
            "INV-04: unexplained Named mapping: fixture::existing".to_owned(),
            "INV-05: invalid process receipt: not a process invariant".to_owned(),
            "INV-06: pending pair exceeds pinned ceiling: HV-TRR-99".to_owned(),
            "INV-06: unknown pending package: HV-TRR-99".to_owned(),
        ])
    );
    let pending: &[(&str, &[Holder])] = &[("INV-01", &[Holder::Pending(&["HV-TRR-63"])])];
    assert!(coverage_errors(
        pending,
        &BTreeSet::new(),
        &BTreeMap::from([("HV-TRR-63".to_owned(), false)])
    )
    .is_empty());
    assert!(coverage_errors(
        pending,
        &BTreeSet::from(["fixture::inv_01_real_test".to_owned()]),
        &landed
    )
    .is_empty());
}

#[test]
fn landed_accounts_view_without_an_invariant_named_test_fails() {
    let register: &[(&str, &[Holder])] = &[("INV-01", &[Holder::Pending(&["HV-TRR-63"])])];
    let landed = BTreeMap::from([("HV-TRR-63".to_owned(), true)]);
    assert_eq!(
        coverage_errors(register, &BTreeSet::new(), &landed),
        BTreeSet::from([
            "INV-01: HV-TRR-63 first source changed since HV-TRR-03 without a test naming the invariant".to_owned(),
        ])
    );
}

#[test]
fn inventory_accepts_test_declarations_and_rejects_comments_literals_and_helpers() {
    let source = concat!(
        "// #[test] fn comment() {}\n",
        "/* outer /* #[test] fn nested() {} */ */\n",
        "const FIXTURE: &str = r#\"#[test] fn literal() {}\"#;\n",
        "fn helper() {}\n",
        "#[test]\nfn ordinary() {}\n",
        "#[tokio::test(flavor = \"current_thread\")]\nasync fn asynchronous() {}\n",
        "#[test]\n#[cfg(feature = \"sqlite\")]\nfn conditional() {}\n",
    );
    assert_eq!(
        test_names(source),
        BTreeSet::from([
            "asynchronous".to_owned(),
            "conditional".to_owned(),
            "ordinary".to_owned(),
        ]),
    );
}

// A locally declared type can share a short name with a store type (Refusal).
// Qualified store references always fail, including aliases in use statements.
fn public_types(words: &[&str]) -> BTreeSet<String> {
    words
        .windows(3)
        .filter(|part| part[0] == "pub" && matches!(part[1], "struct" | "enum" | "trait" | "type"))
        .filter(|part| {
            part[2]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
        .map(|part| part[2].to_owned())
        .collect()
}

fn store_hits(text: &str, store_types: &BTreeSet<String>) -> BTreeSet<String> {
    store_hits_with_imports(text, store_types, &BTreeMap::new())
}

fn store_hits_with_imports(
    text: &str,
    store_types: &BTreeSet<String>,
    declarations: &BTreeMap<String, BTreeSet<String>>,
) -> BTreeSet<String> {
    let words = tokens(text);
    let mut local = public_types(&words);
    // Resolve imports by module path and actual declaration, not by a list of
    // approved short names. A same-named store import still contains `store`.
    for (at, word) in words.iter().enumerate() {
        if *word != "use" {
            continue;
        }
        let end = words[at..]
            .iter()
            .position(|word| *word == ";")
            .unwrap_or(words.len() - at);
        let import = &words[at + 1..at + end];
        let joined = import.join("");
        for (module, names) in declarations {
            let prefix = format!("{module}::");
            if joined.starts_with(&prefix) {
                for name in names {
                    if import.contains(&name.as_str()) {
                        local.insert(name.clone());
                    }
                }
            }
        }
    }
    words
        .iter()
        .enumerate()
        .filter(|(at, word)| {
            let lower = word.to_ascii_lowercase();
            lower.contains("sqlite")
                || lower.contains("postgres")
                || **word == "store"
                || (store_types.contains(**word)
                    && !local.contains(**word)
                    && !reached_through_foreign_path(&words, *at))
        })
        .map(|(_, word)| (*word).to_owned())
        .collect()
}

/// Whether the identifier at `at` is the tail of a qualified path whose root
/// is another crate (`serde_json::Value`), so it cannot name a store type.
/// Paths rooted at `crate`, `super`, `self` or `store` keep failing, and a
/// bare identifier is never a foreign path.
fn reached_through_foreign_path(words: &[&str], at: usize) -> bool {
    let mut root = at;
    while root >= 3 && words[root - 1] == ":" && words[root - 2] == ":" {
        let head = words[root - 3];
        let ident = head.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        if !ident {
            break;
        }
        root -= 3;
    }
    root != at && !matches!(words[root], "crate" | "super" | "self" | "store")
}

#[test]
fn inv_16_no_store_call_runs_on_a_data_runtime_worker() {
    let root = root();
    let store_types = rust_sources(&root.join("crates/hv-inference/src/store"))
        .iter()
        .flat_map(|path| public_types(&tokens(&source(path))))
        .collect();
    let src = root.join("crates/hv-inference/src");
    let declarations = rust_sources(&src)
        .into_iter()
        .filter(|path| !path.starts_with(src.join("store")))
        .map(|path| {
            let relative = path.strip_prefix(&src).unwrap().with_extension("");
            let mut parts: Vec<_> = relative.iter().map(|part| part.to_str().unwrap()).collect();
            if parts.last() == Some(&"mod") {
                parts.pop();
            }
            let module = format!("crate::{}", parts.join("::"));
            (module, public_types(&tokens(&source(&path))))
        })
        .collect();
    let mut paths = rust_sources(&root.join("crates/hv-inference/src/dispatch"));
    let owner = root.join("crates/hv-inference/src/admission/owner/core.rs");
    assert!(owner.is_file(), "the owner core must be scanned");
    assert!(!paths.is_empty(), "dispatch must be scanned");
    paths.push(owner);
    let hits: BTreeSet<_> = paths
        .iter()
        .flat_map(|path| {
            store_hits_with_imports(&source(path), &store_types, &declarations)
                .into_iter()
                .map(|hit| format!("{}: {hit}", path.strip_prefix(&root).unwrap().display()))
        })
        .collect();
    assert_eq!(hits, BTreeSet::new(), "store identifiers on the data path");
}

// No helper currently needs a real-time wait. Every future exception must name
// one path and function, with a one-line reason, in this sorted pinned set.
const ALLOWED_WAIT_HELPERS: &[(&str, &str, &str)] = &[];

fn wait_functions(text: &str) -> BTreeSet<String> {
    let words = tokens(text);
    let mut hits = BTreeSet::new();
    for (at, word) in words.iter().enumerate() {
        if *word != "fn" {
            continue;
        }
        let Some(name) = words.get(at + 1) else {
            continue;
        };
        let Some(open) = words[at + 2..]
            .iter()
            .position(|word| matches!(*word, "{" | ";"))
        else {
            continue;
        };
        let open = at + 2 + open;
        if words[open] != "{" {
            continue;
        }
        let mut depth = 1;
        let mut close = open + 1;
        while close < words.len() && depth > 0 {
            match words[close] {
                "{" => depth += 1,
                "}" => depth -= 1,
                _ => {}
            }
            close += 1;
        }
        let body = &words[open + 1..close];
        // Also catch unqualified imports and aliases whose imports occur in the
        // function. Reads used for accounting or rewinding a fixture are not waits.
        let sleeps = body
            .iter()
            .any(|word| matches!(*word, "sleep" | "sleep_until"));
        let polling = body.iter().any(|word| matches!(*word, "while" | "loop"))
            && (body
                .windows(4)
                .any(|part| part == ["Instant", ":", ":", "now"])
                || body
                    .iter()
                    .any(|word| matches!(*word, "elapsed" | "duration_since")));
        if sleeps || polling {
            hits.insert((*name).to_owned());
        }
    }
    // File-level alias imports must not hide sleep from the function scan.
    for part in words.windows(3) {
        if matches!(part[0], "sleep" | "sleep_until") && part[1] == "as" {
            hits.insert(format!("sleep alias {}", part[2]));
        }
    }
    hits
}

#[test]
fn inv_18_no_test_or_acceptance_item_waits_for_wall_clock_time() {
    assert_eq!(
        ALLOWED_WAIT_HELPERS,
        [],
        "the pinned allow set can only shrink"
    );
    assert!(ALLOWED_WAIT_HELPERS
        .windows(2)
        .all(|pair| (pair[0].0, pair[0].1) < (pair[1].0, pair[1].1)));
    assert!(ALLOWED_WAIT_HELPERS
        .iter()
        .all(|(_, _, reason)| !reason.trim().is_empty() && reason.lines().count() == 1));
    let root = root();
    let paths = rust_sources(&root.join("crates/hv-inference/src"))
        .into_iter()
        .chain(rust_sources(&root.join("crates/hv-inference/tests")));
    let hits: BTreeSet<_> = paths
        .flat_map(|path| {
            let relative = path
                .strip_prefix(&root)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            wait_functions(&source(&path))
                .into_iter()
                .filter_map(move |function| {
                    if ALLOWED_WAIT_HELPERS
                        .iter()
                        .any(|(file, name, _)| *file == relative && *name == function)
                    {
                        None
                    } else {
                        Some(format!("{relative}::{function}"))
                    }
                })
        })
        .collect();
    assert_eq!(
        hits,
        BTreeSet::new(),
        "wall-clock waits require an explicit helper and reason"
    );
}

#[test]
fn static_detectors_reject_store_calls_and_real_time_waits() {
    let store_types = BTreeSet::from(["SqliteStore".to_owned(), "Refusal".to_owned()]);
    assert_eq!(
        store_hits("fn data() { SqliteStore::open(); }", &store_types),
        BTreeSet::from(["SqliteStore".to_owned()])
    );
    assert_eq!(
        store_hits("use crate::store::Refusal as Other;", &store_types),
        BTreeSet::from(["Refusal".to_owned(), "store".to_owned()])
    );
    assert!(store_hits(
        "pub enum Refusal { Full } fn pure() -> Refusal { Refusal::Full }",
        &store_types
    )
    .is_empty());
    // A store type's short name reached through another crate's path is that
    // crate's type, not the store's (HV-TRR-51's tap reads `serde_json::Value`).
    let value_types = BTreeSet::from(["Value".to_owned(), "SqliteStore".to_owned()]);
    assert!(store_hits(
        "fn scan(bytes: &[u8]) -> Option<u64> { \
         serde_json::from_slice::<serde_json::Value>(bytes).ok()?.as_u64() }",
        &value_types
    )
    .is_empty());
    assert!(store_hits(
        "fn map() -> Map<String, serde_json::Value> { Map::new() }",
        &value_types
    )
    .is_empty());
    // Sabotage legs: the same short name through a crate-rooted path, a
    // store-rooted path, or bare, still fails.
    assert_eq!(
        store_hits("fn data() -> crate::store::Value { todo!() }", &value_types),
        BTreeSet::from(["Value".to_owned(), "store".to_owned()])
    );
    assert_eq!(
        store_hits("fn data() -> super::Value { todo!() }", &value_types),
        BTreeSet::from(["Value".to_owned()])
    );
    assert_eq!(
        store_hits("fn data(v: Value) {}", &value_types),
        BTreeSet::from(["Value".to_owned()])
    );
    assert_eq!(
        store_hits(
            "fn data() { serde_json::Value::Null; SqliteStore::open(); }",
            &value_types
        ),
        BTreeSet::from(["SqliteStore".to_owned()])
    );
    let declarations = BTreeMap::from([(
        "crate::pure".to_owned(),
        BTreeSet::from(["Refusal".to_owned()]),
    )]);
    assert!(store_hits_with_imports(
        "use crate::pure::Refusal; fn pure() -> Refusal {}",
        &store_types,
        &declarations
    )
    .is_empty());
    assert!(
        !store_hits_with_imports("use crate::store::Refusal;", &store_types, &declarations)
            .is_empty()
    );
    assert!(
        !store_hits_with_imports("use crate::missing::Refusal;", &store_types, &declarations)
            .is_empty()
    );
    for body in [
        "fn blocked() { std::thread::sleep(d); }",
        "async fn blocked() { tokio::time::sleep(d).await; }",
        "fn blocked() { let start = Instant::now(); while start.elapsed() < d {} }",
        "fn blocked() { while Instant::now() < deadline {} }",
    ] {
        assert_eq!(wait_functions(body), BTreeSet::from(["blocked".to_owned()]));
    }
    assert!(!wait_functions("use std::thread::sleep as nap; fn blocked() { nap(d); }").is_empty());
    assert!(wait_functions("fn fixture() { let old = Instant::now() - duration; }").is_empty());
    assert!(wait_functions("// fn blocked() { std::thread::sleep(d); }\nconst FIXTURE: &str = r#\"fn blocked() { tokio::time::sleep(d); }\"#;").is_empty());
}
