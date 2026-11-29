//! Word 12 (VIBE-4048; integration's ruling of 29 November 2026, agreed by
//! Rocket!): the typed head of a grep, glob or ls result may carry `unread`,
//! the number of files and folders the walk met and could not read. It is
//! absent when nothing was unread, a present 0 or null is refused, and a
//! result with nothing unread keeps its bytes, so an older reader meets the
//! member only on a session raised to word 12 and refuses it by that word.
#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::word12;
use hv_contracts::tools::result::StructuredResult;

#[test]
fn word_12_admits_unread_on_a_walks_result() {
    assert_eq!(word12::WORD, 12);
    let rows: Vec<(&str, &str, &str, u32)> = word12::WORD12_MEMBERS
        .iter()
        .map(|row| (row.document, row.type_name, row.member, row.word))
        .collect();
    assert_eq!(
        rows,
        vec![("rocket.engine-journal", "StructuredResult", "unread", 12)],
        "OBSERVED word 12's members {rows:?}; EXPECTED the one absent-only member unread"
    );
    assert!(word12::WORD12_VALUES.is_empty());
    assert!(word12::WORD12_KINDS.is_empty());
}

const WALKS: [(&str, &str); 3] = [
    ("grep", r#""matches":[],"total":0"#),
    ("glob", r#""paths":[],"total":0"#),
    ("ls", r#""entries":[],"total":0"#),
];

#[test]
fn unread_decodes_on_grep_glob_and_ls_with_one_spelling() {
    for (kind, body) in WALKS {
        let with = format!(r#"{{"kind":"{kind}","body":{{{body},"unread":3}}}}"#);
        let decoded = serde_json::from_str::<StructuredResult>(&with);
        assert!(
            decoded.is_ok(),
            "OBSERVED {kind} with unread 3 refused ({:?}); EXPECTED it decodes",
            decoded.as_ref().err()
        );
        let again = serde_json::to_string(&decoded.expect("decoded")).expect("encode");
        assert_eq!(again, with, "{kind}: unread survives a round trip");
        for refused in ["0", "null"] {
            let text = format!(r#"{{"kind":"{kind}","body":{{{body},"unread":{refused}}}}}"#);
            assert!(
                serde_json::from_str::<StructuredResult>(&text).is_err(),
                "OBSERVED {kind} with unread {refused} decoded; EXPECTED it refused (one spelling: absent)"
            );
        }
    }
}

#[test]
fn a_result_with_nothing_unread_keeps_its_bytes() {
    for (kind, body) in WALKS {
        let without = format!(r#"{{"kind":"{kind}","body":{{{body}}}}}"#);
        let decoded: StructuredResult = serde_json::from_str(&without).expect("decodes");
        assert_eq!(
            serde_json::to_string(&decoded).expect("encode"),
            without,
            "OBSERVED other bytes for {kind}; EXPECTED a result with nothing unread to encode as before"
        );
    }
}
