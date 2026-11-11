//! Every runtime invariant has a named test, and every test's invariant is registered.
//! The register pins sorted keys, reports missing coverage, and never grants an exemption.
//! Test declarations are source evidence only; the managed suites prove execution.
//! Source: HV-TRR-87.

use std::collections::BTreeSet;

const ARCHITECTURE: &str =
    include_str!("../../../docs/implementation/inference/runtime-architecture.md");

// Empty bindings expose missing tests. A future package must supply real coverage
// before it can replace an empty binding with a test name.
const REGISTER: &[(&str, &[&str])] = &[
    ("INV-01", &[]),
    (
        "INV-02",
        &["proxy::paid_tap_usage_preserves_unknown_holds_and_accepts_observed_zero_in_both_branches"],
    ),
    (
        "INV-03",
        &[
            "pressure::handoff_is_round_robin_across_traces",
            "pressure::paid_lane_waiters_are_served_in_bank_order_and_never_overtaken",
        ],
    ),
    ("INV-04", &[]),
    (
        "INV-05",
        &["proxy::gateway_hints_and_metadata_user_id_are_never_routing_inputs"],
    ),
    (
        "INV-06",
        &["host::a_priority_waiter_is_never_queued_behind_a_capped_lane_bus_burst"],
    ),
    (
        "INV-07",
        &["proxy::pre_content_replay_is_capped_and_inside_the_attempt_ceiling"],
    ),
    (
        "INV-08",
        &["native_inference::native_inference_refusal_rows_are_one_status_per_code"],
    ),
    ("INV-09", &[]),
    (
        "INV-10",
        &["remote::the_record_carries_the_stamp_and_never_a_credential"],
    ),
    ("INV-11", &[]),
    ("INV-12", &[]),
    (
        "INV-13",
        &[
            "pressure::bey_7767_cancelled_recovery_handoff_returns_both_permits",
            "pressure::configured_overflow_streams_bound_the_paid_lane",
        ],
    ),
    (
        "INV-14",
        &["pressure::bey_7767_adaptive_recovery_fills_waiters_in_round_robin_order"],
    ),
    ("INV-15", &[]),
    ("INV-16", &[]),
    (
        "INV-17",
        &["quota::responses_sse_usage_and_rate_limits_are_tapped_without_changing_bytes"],
    ),
    ("INV-18", &[]),
];

// Explicit source inputs keep the inventory reproducible under Cargo and Bazel.
// New coverage adds its source here and its qualified test name above together.
const SOURCES: &[(&str, &str)] = &[
    (
        "host",
        include_str!("../../throttle/src/state_engine/host.rs"),
    ),
    (
        "native_inference",
        include_str!("../../throttle/src/native_inference.rs"),
    ),
    ("pressure", include_str!("../../throttle/src/pressure.rs")),
    ("proxy", include_str!("../../throttle/src/proxy.rs")),
    ("quota", include_str!("../../throttle/src/quota.rs")),
    ("register", include_str!("invariant_register.rs")),
    (
        "remote",
        include_str!("../../throttle/src/native_inference/remote.rs"),
    ),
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

fn coverage_errors(register: &[(&str, &[&str])], tests: &BTreeSet<String>) -> BTreeSet<String> {
    let keys: BTreeSet<_> = register.iter().map(|(id, _)| (*id).to_owned()).collect();
    let mut errors = BTreeSet::new();
    for (id, bindings) in register {
        let identified = tests.iter().any(|name| named_ids(name).contains(*id));
        if bindings.is_empty() && !identified {
            errors.insert(format!("{id}: no named test"));
        }
        for name in *bindings {
            if !tests.contains(*name) {
                errors.insert(format!("{id}: named test missing: {name}"));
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
        expected.iter().map(|id| (*id).to_owned()).collect(),
    );
}

#[test]
fn each_invariant_has_a_named_test_and_each_named_id_is_registered() {
    let tests = SOURCES
        .iter()
        .flat_map(|(module, source)| {
            test_names(source)
                .into_iter()
                .map(move |name| format!("{module}::{name}"))
        })
        .collect();
    assert_eq!(coverage_errors(REGISTER, &tests), BTreeSet::new());
}

#[test]
fn detector_rejects_missing_tests_and_unregistered_invariants() {
    let register: &[(&str, &[&str])] = &[("INV-01", &["fixture::existing"]), ("INV-02", &[])];
    let tests = BTreeSet::from(["fixture::inv_19_unmapped".to_owned()]);
    assert_eq!(
        coverage_errors(register, &tests),
        BTreeSet::from([
            "INV-01: named test missing: fixture::existing".to_owned(),
            "INV-02: no named test".to_owned(),
            "INV-19: test names an unregistered invariant: fixture::inv_19_unmapped".to_owned(),
        ]),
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

#[test]
fn inv_19_unmapped_invariant_plant() {}
