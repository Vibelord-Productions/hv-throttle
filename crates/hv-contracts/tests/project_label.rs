//! ONE-PROJECT-LABEL-RULE (VIBE-3817): the one rule for what a beta project
//! label holds, and the shared case file every other reader takes its cases
//! from. `HV_SCHEMA_BLESS=1 cargo test -p hv-contracts --test project_label`
//! writes `conformance/project-label/cases.json` from the type; without it
//! the test refuses a file the type would write differently.

use hv_contracts::relay_documents::{
    PROJECT_NAME_MAX_CHARS, ProjectLabel, ProjectLabelInvalid, SessionsRelayDocument,
    is_project_label_edge,
};
use serde_json::{Value, json};

const CASES: &str = "conformance/project-label/cases.json";

/// Every input the case file lists: the review's four labels first.
fn inputs() -> Vec<(&'static str, String)> {
    vec![
        ("an ordinary label", "work".to_owned()),
        ("U+FEFF inside the label", "wo\u{feff}rk".to_owned()),
        ("U+FEFF at the start", "\u{feff}work".to_owned()),
        ("U+FEFF at the end", "work\u{feff}".to_owned()),
        ("spaces at both edges", "  Docs  ".to_owned()),
        ("a no-break space at the start", "\u{a0}Docs".to_owned()),
        ("an ideographic space at the end", "Docs\u{3000}".to_owned()),
        ("a line separator at the end", "Docs\u{2028}".to_owned()),
        ("a next-line control at the start", "\u{85}Docs".to_owned()),
        ("a space inside the label", "release notes".to_owned()),
        ("case and letters beyond ASCII", "Überblick Été".to_owned()),
        ("a left-to-right mark inside", "a\u{200e}b".to_owned()),
        ("64 characters", "a".repeat(PROJECT_NAME_MAX_CHARS as usize)),
        (
            "64 characters and an edge space",
            format!("{} ", "é".repeat(64)),
        ),
        (
            "65 characters",
            "a".repeat(PROJECT_NAME_MAX_CHARS as usize + 1),
        ),
        ("empty", String::new()),
        ("only spaces", "   ".to_owned()),
        ("only U+FEFF", "\u{feff}".to_owned()),
        ("a tab inside", "a\tb".to_owned()),
        ("a newline inside", "a\nb".to_owned()),
        ("a next-line control inside", "a\u{85}b".to_owned()),
        ("a right-to-left override inside", "a\u{202e}b".to_owned()),
        ("a first-strong isolate inside", "a\u{2068}b".to_owned()),
    ]
}

fn admit_value(input: &str) -> Value {
    match ProjectLabel::admit(input) {
        Ok(label) => json!({ "label": label.as_str() }),
        Err(refused) => json!({ "refused": refused.code() }),
    }
}

fn decode_value(input: &str) -> Value {
    match serde_json::from_value::<ProjectLabel>(Value::String(input.to_owned())) {
        Ok(label) => {
            assert_eq!(
                label.as_str(),
                input,
                "a decoded label is its text, byte for byte"
            );
            json!("ok")
        }
        Err(_) => match ProjectLabel::try_from(input.to_owned()) {
            Ok(_) => panic!("{input:?}: the decoder refused what TryFrom takes"),
            Err(refused) => json!(refused.code()),
        },
    }
}

/// JSON with every character beyond ASCII written as `\u` escapes, so an
/// invisible character can be read in the file.
fn ascii_json(value: &Value) -> String {
    let text = serde_json::to_string_pretty(value).expect("the cases encode");
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_ascii() {
            out.push(c);
        } else {
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                out.push_str(&format!("\\u{unit:04x}"));
            }
        }
    }
    out.push('\n');
    out
}

fn written() -> String {
    let cases: Vec<Value> = inputs()
        .into_iter()
        .map(|(name, input)| {
            json!({
                "name": name,
                "input": input,
                "admit": admit_value(&input),
                "decode": decode_value(&input),
            })
        })
        .collect();
    ascii_json(&json!({
        "rule": "beta project label",
        "grammar": "1 to 64 characters (Unicode scalar values); no control character; no direction control (U+202A to U+202E, U+2066 to U+2069); no edge character at the start or the end. Edge characters are Unicode White_Space and U+FEFF, which hold every character JavaScript's String.prototype.trim removes.",
        "sources": [
            "crates/hv-contracts/src/relay_documents.rs (ProjectLabel, is_project_label_edge, PROJECT_NAME_MAX_CHARS)",
            "crates/hv-contracts/tests/project_label.rs (writes this file)"
        ],
        "how_to_read": "admit is what the service does with text a person typed: the label it stores, or the refusal code. decode is what a reader of a document does with the text as it stands: ok, or the refusal code. A reader accepts exactly the cases whose decode is ok, byte for byte; it never trims.",
        "note": "ONE-PROJECT-LABEL-RULE (VIBE-3817, 26 November 2026): the service admitted a label with U+FEFF at an edge because Rust's trim keeps it, and the page refused the whole session list because JavaScript's trim removes it. Integration keeps the rule; the service's admission and every reader take it from here.",
        "cases": cases,
    }))
}

#[test]
fn the_case_file_is_the_one_the_type_writes() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(CASES);
    let expected = written();
    if std::env::var_os("HV_SCHEMA_BLESS").is_some() {
        std::fs::create_dir_all(path.parent().expect("a folder")).expect("the folder");
        std::fs::write(&path, &expected).expect("the case file is written");
    }
    let committed = std::fs::read_to_string(&path).unwrap_or_default();
    assert!(
        committed == expected,
        "{CASES} differs from what ProjectLabel writes; run HV_SCHEMA_BLESS=1 cargo test -p hv-contracts --test project_label"
    );
}

#[test]
fn the_review_s_four_labels_read_as_the_issue_requires() {
    assert_eq!(
        ProjectLabel::admit("work").map(String::from),
        Ok("work".to_owned())
    );
    assert_eq!(
        ProjectLabel::admit("wo\u{feff}rk").map(String::from),
        Ok("wo\u{feff}rk".to_owned()),
        "U+FEFF inside a label stays"
    );
    for edge in ["\u{feff}work", "work\u{feff}"] {
        assert_eq!(
            ProjectLabel::admit(edge).map(String::from),
            Ok("work".to_owned()),
            "EXPECTED {edge:?} admitted as its normal form"
        );
        assert_eq!(
            ProjectLabel::try_from(edge.to_owned()),
            Err(ProjectLabelInvalid::EdgeCharacter),
            "EXPECTED {edge:?} refused by a decoder"
        );
    }
}

#[test]
fn every_admitted_label_decodes_and_equals_its_browser_trim() {
    // The JavaScript trim set, written out (ECMA-262 WhiteSpace and
    // LineTerminator): every one is an edge character here.
    let js_trim = [
        '\u{9}', '\u{a}', '\u{b}', '\u{c}', '\u{d}', ' ', '\u{a0}', '\u{1680}', '\u{2000}',
        '\u{2001}', '\u{2002}', '\u{2003}', '\u{2004}', '\u{2005}', '\u{2006}', '\u{2007}',
        '\u{2008}', '\u{2009}', '\u{200a}', '\u{2028}', '\u{2029}', '\u{202f}', '\u{205f}',
        '\u{3000}', '\u{feff}',
    ];
    for c in js_trim {
        assert!(
            is_project_label_edge(c),
            "EXPECTED {c:?} to be an edge character"
        );
        let admitted = ProjectLabel::admit(&format!("{c}x{c}")).expect("admitted");
        assert_eq!(admitted.as_str(), "x");
    }
    for (name, input) in inputs() {
        if let Ok(label) = ProjectLabel::admit(&input) {
            let text = label.as_str().to_owned();
            assert_eq!(
                ProjectLabel::try_from(text.clone()).map(String::from),
                Ok(text.clone()),
                "{name}: an admitted label decodes as itself"
            );
            assert_eq!(
                text.trim_matches(|c| js_trim.contains(&c)),
                text,
                "{name}: an admitted label equals its browser trim"
            );
        }
    }
}

#[test]
fn a_sessions_relay_page_refuses_a_label_or_project_with_an_edge_character() {
    let page = |project: &str, labels: Vec<&str>| {
        json!({
            "schema": "hypervibe.sessions-relay/1", "observed_at_unix_ms": 1_795_000_100_000u64,
            "project_name_max_chars": 64,
            "rows": [{"session": "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA", "registered_at_unix_ms": 1_795_000_000_000u64, "project": project}],
            "labels": labels,
        })
    };
    let read = |doc: Value| serde_json::from_value::<SessionsRelayDocument>(doc);
    assert!(
        read(page("work", vec!["work"])).is_ok(),
        "an ordinary page reads"
    );
    assert!(
        read(page("wo\u{feff}rk", vec!["wo\u{feff}rk"])).is_ok(),
        "U+FEFF inside reads"
    );
    assert!(
        read(page("\u{feff}work", vec!["work"])).is_err(),
        "a row's project with an edge character is refused"
    );
    assert!(
        read(page("work", vec!["work\u{feff}"])).is_err(),
        "a listed label with an edge character is refused"
    );
}
