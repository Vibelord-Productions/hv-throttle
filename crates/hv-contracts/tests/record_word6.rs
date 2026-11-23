//! The conversation record's word 6: integration's ruling on G24, G25 and
//! the next word (21 November 2026, with Amendment 1), integration's answer
//! to record-format's form, and the coordinator's numbering (both 23 November
//! 2026). These are the readers, first.
//!
//! For every rocket.app/1 row of `word6::WORD6_MEMBERS`:
//! - the record written before word 6 decodes and re-encodes unchanged,
//!   with no new member;
//! - each present value decodes and re-encodes to its own bytes;
//! - `null` is refused, and so is each refused instance listed for the row.
//!
//! No writer writes a word-6 member yet. The engine-record rows
//! (`QueuedTurn.principal` and the `RefusedBeforeSend` value) are the
//! engine's own types, and the engine's tests read them.
#![cfg(feature = "conv-rocket-app")]

mod common;

use hv_contracts::conversation::rocket_app::word6::{
    self, AbsentOnlyMember, WORD6_KINDS, WORD6_MEMBERS, WORD6_VALUES,
};
use hv_contracts::conversation::rocket_app::*;
use hv_contracts::run_receipt::NotSentCause;
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

fn tool_value() -> Value {
    let ItemBody::Tool(tool) = common::tool() else {
        panic!("the tool fixture is a tool body")
    };
    serde_json::to_value(tool).expect("encode the tool body")
}

fn approval_value() -> Value {
    let ItemBody::Approval(approval) = common::approval(None) else {
        panic!("the approval fixture is an approval body")
    };
    serde_json::to_value(approval).expect("encode the approval body")
}

/// An error item with `code`, as written before word 6.
fn error_value(code: &str) -> Value {
    let ItemBody::Error(error) = common::error_item() else {
        panic!("the error fixture is an error body")
    };
    let mut value = serde_json::to_value(error).expect("encode the error body");
    value["code"] = json!(code);
    value
}

fn artifact_value() -> Value {
    let ItemBody::Artifact(artifact) = common::artifact() else {
        panic!("the artifact fixture is an artifact body")
    };
    serde_json::to_value(artifact).expect("encode the artifact body")
}

/// A resolved context reference at one provider revision.
fn mention(n: u32) -> Value {
    json!({
        "provider": "linear",
        "kind": "context",
        "id": format!("doc-{n}"),
        "revision": format!("rev-{n}"),
        "label": format!("Design note {n}")
    })
}

/// The mention shapes the reference type refuses: a route id without its
/// prefix, an unknown kind, an unknown member.
fn refused_mentions() -> Vec<Value> {
    let mut bad_route = mention(3);
    bad_route["kind"] = json!("route");
    let mut bad_kind = mention(3);
    bad_kind["kind"] = json!("page");
    let mut extra = mention(3);
    extra["url"] = json!("https://example.invalid/doc-3");
    vec![bad_route, bad_kind, extra]
}

/// The table's rows the hv-contracts readers decode.
fn rocket_app_rows() -> impl Iterator<Item = &'static AbsentOnlyMember> {
    WORD6_MEMBERS
        .iter()
        .filter(|row| row.document == "rocket.app/1")
}

/// The table is the decision row's eight members, all of word 6, none listed
/// twice and none listed by word 4 as well. It has one value and no kind. No
/// MentionRef member is named `source`, which keeps its one meaning.
#[test]
fn w6_the_table_is_the_decision_rows_bound() {
    assert_eq!(WORD6_MEMBERS.len(), 8, "the decision row's bound");
    let mut seen = std::collections::BTreeSet::new();
    for row in WORD6_MEMBERS {
        assert_eq!(row.word, word6::WORD, "{}.{}", row.type_name, row.member);
        assert_ne!(row.type_name, "Thread", "E2: {}", row.member);
        assert_ne!(row.member, "source", "{}: Amendment 1", row.type_name);
        assert!(
            seen.insert((row.type_name, row.member)),
            "{}.{} is listed twice",
            row.type_name,
            row.member
        );
        assert!(
            !word4::ABSENT_ONLY_MEMBERS
                .iter()
                .any(|old| old.type_name == row.type_name && old.member == row.member),
            "{}.{} is word 4's",
            row.type_name,
            row.member
        );
    }
    assert_eq!(WORD6_VALUES.len(), 1);
    assert!(WORD6_VALUES.iter().all(|value| value.word == word6::WORD));
    assert!(WORD6_KINDS.is_empty(), "word 6 adds no record kind");
}

/// The detail table has one row: a budget refusal's three words.
#[test]
fn w6_error_details_is_one_row() {
    assert_eq!(
        ERROR_DETAILS,
        &[ErrorDetails {
            code: "budget_refused",
            details: &["daily_own", "daily_team", "commission"],
        }]
    );
}

/// The run receipt's not-sent cause reads `budget`. The receipt is no journal
/// record, so the value is no row of the table.
#[test]
fn w6_not_sent_cause_budget_reads() {
    let cause: NotSentCause = serde_json::from_value(json!("budget")).expect("decode budget");
    assert_eq!(
        serde_json::to_value(cause).expect("encode"),
        json!("budget")
    );
}

// ---------------------------------------------------------------------------
// The shared fixture set, by word 4's form: for each rocket.app/1 row,
// `<row>.absent.json`, `<row>.present.<n>.json`, `<row>.null.json` and
// `<row>.refused.<n>.json` under `tests/fixtures/rocket.app/word6/`.
// `HV_WORD6_FIXTURES_BLESS=1` writes them from the values below; they are
// never edited by hand.

/// The fixture folder.
fn word6_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rocket.app/word6")
}

/// A row's file stem: the type in snake case, then the member.
fn row_id(row: &AbsentOnlyMember) -> String {
    let mut stem = String::new();
    for (index, c) in row.type_name.chars().enumerate() {
        if c.is_ascii_uppercase() {
            if index > 0 {
                stem.push('_');
            }
            stem.push(c.to_ascii_lowercase());
        } else {
            stem.push(c);
        }
    }
    format!("{stem}.{}", row.member)
}

/// Decode `text` as the row's type and encode it again, compact: the bytes,
/// or the decoder's refusal.
fn reencode(type_name: &str, text: &str) -> Result<String, String> {
    fn again<T: Serialize + DeserializeOwned>(text: &str) -> Result<String, String> {
        let decoded: T = serde_json::from_str(text).map_err(|e| e.to_string())?;
        serde_json::to_string(&decoded).map_err(|e| e.to_string())
    }
    match type_name {
        "ErrorBody" => again::<ErrorBody>(text),
        "ToolBody" => again::<ToolBody>(text),
        "ApprovalBody" => again::<ApprovalBody>(text),
        "ArtifactBody" => again::<ArtifactBody>(text),
        other => panic!("no decoder arm for {other}"),
    }
}

/// A row's instances: the form before word 6, the member's present values,
/// and whole instances the reader must refuse besides `null`.
struct RowInstances {
    absent: Value,
    present: Vec<Value>,
    refused: Vec<Value>,
}

/// `base` with `member` set to `value`.
fn with_member(base: &Value, member: &str, value: Value) -> Value {
    let mut out = base.clone();
    out.as_object_mut()
        .expect("a body is an object")
        .insert(member.to_owned(), value);
    out
}

fn row_instances(row: &AbsentOnlyMember) -> RowInstances {
    let member = row.member;
    match (row.type_name, member) {
        ("ErrorBody", "detail") => {
            let absent = error_value("budget_refused");
            RowInstances {
                present: vec![json!("daily_own"), json!("daily_team"), json!("commission")],
                refused: vec![
                    // A word outside the code's list.
                    with_member(&absent, member, json!("daily")),
                    // A detail on a code with no row.
                    with_member(&error_value("pool_refused"), member, json!("daily_own")),
                ],
                absent,
            }
        }
        ("ToolBody", "refused_by") => RowInstances {
            absent: tool_value(),
            present: vec![
                json!({"kind": "rule",
                       "body": {"id": "no-network", "effect": "deny"}}),
                json!({"kind": "protected_floor",
                       "body": {"pattern": "~/.ssh/**"}}),
            ],
            refused: vec![with_member(
                &tool_value(),
                member,
                json!({"kind": "guessed", "body": {}}),
            )],
        },
        ("ToolBody", "mention") => RowInstances {
            absent: tool_value(),
            present: vec![mention(1)],
            refused: refused_mentions()
                .into_iter()
                .map(|bad| with_member(&tool_value(), member, bad))
                .collect(),
        },
        ("ApprovalBody", "summary_cut") => RowInstances {
            absent: approval_value(),
            present: vec![json!(true), json!(false)],
            refused: vec![with_member(&approval_value(), member, json!("yes"))],
        },
        ("ApprovalBody", "answered_via") => RowInstances {
            absent: approval_value(),
            present: vec![
                json!("desk"),
                json!("phone"),
                json!("conversation"),
                json!("directory"),
            ],
            refused: vec![with_member(&approval_value(), member, json!("watch"))],
        },
        ("ArtifactBody", "title") => RowInstances {
            absent: artifact_value(),
            present: vec![json!("Select timings, before and after")],
            refused: vec![with_member(&artifact_value(), member, json!(""))],
        },
        ("ArtifactBody", "mention") => RowInstances {
            absent: artifact_value(),
            present: vec![mention(2)],
            refused: refused_mentions()
                .into_iter()
                .map(|bad| with_member(&artifact_value(), member, bad))
                .collect(),
        },
        (type_name, member) => panic!("no instances for {type_name}.{member}: add them"),
    }
}

/// Every file of the fixture set, by name, with its bytes: what the bless
/// writes and what the check reads. A present form that the reader refuses
/// panics here, naming the row.
fn word6_fixture_files() -> Vec<(String, String)> {
    let mut files = Vec::new();
    for row in rocket_app_rows() {
        let id = row_id(row);
        let RowInstances {
            absent,
            present,
            refused,
        } = row_instances(row);
        assert!(
            absent.get(row.member).is_none(),
            "{id}: the form before word 6 has no {}",
            row.member
        );
        let absent_text = serde_json::to_string(&absent).expect("encode");
        let absent_bytes =
            reencode(row.type_name, &absent_text).unwrap_or_else(|e| panic!("{id} absent: {e}"));
        files.push((format!("{id}.absent.json"), absent_bytes));
        for (n, value) in present.iter().enumerate() {
            let text = serde_json::to_string(&with_member(&absent, row.member, value.clone()))
                .expect("encode");
            let bytes = reencode(row.type_name, &text)
                .unwrap_or_else(|e| panic!("{id} present {}: {e}", n + 1));
            files.push((format!("{id}.present.{}.json", n + 1), bytes));
        }
        files.push((
            format!("{id}.null.json"),
            serde_json::to_string(&with_member(&absent, row.member, Value::Null)).expect("encode"),
        ));
        for (n, value) in refused.iter().enumerate() {
            files.push((
                format!("{id}.refused.{}.json", n + 1),
                serde_json::to_string(value).expect("encode"),
            ));
        }
    }
    files
}

/// The bless: `HV_WORD6_FIXTURES_BLESS=1` writes the fixture set.
#[test]
fn w6_fixtures_bless() {
    if std::env::var_os("HV_WORD6_FIXTURES_BLESS").is_none() {
        return;
    }
    let dir = word6_dir();
    std::fs::create_dir_all(&dir).expect("the fixture folder");
    for (name, bytes) in word6_fixture_files() {
        std::fs::write(dir.join(&name), format!("{bytes}\n")).expect("write a fixture");
    }
}

/// Read by value, with no file: the form before word 6 decodes to the same
/// value, every present value decodes and re-encodes to the same value, and
/// `null` and every refused instance are refused. Values are compared as
/// JSON, not text: a `Value` encodes its members in key order, the type in
/// member order. The fixture walk below holds the bytes.
#[test]
fn w6_every_member_reads_absent_and_present_and_refuses_the_rest() {
    let mut failures = Vec::new();
    for row in rocket_app_rows() {
        let id = row_id(row);
        let RowInstances {
            absent,
            present,
            refused,
        } = row_instances(row);
        let same = |text: &str, bytes: &str| {
            serde_json::from_str::<Value>(text).ok() == serde_json::from_str::<Value>(bytes).ok()
        };
        let absent_text = serde_json::to_string(&absent).expect("encode");
        match reencode(row.type_name, &absent_text) {
            Ok(bytes) if same(&absent_text, &bytes) => {}
            Ok(bytes) => failures.push(format!("{id} absent: re-encodes to {bytes}")),
            Err(e) => failures.push(format!("{id} absent: refused: {e}")),
        }
        for (n, value) in present.into_iter().enumerate() {
            let text =
                serde_json::to_string(&with_member(&absent, row.member, value)).expect("encode");
            match reencode(row.type_name, &text) {
                Ok(bytes) if same(&text, &bytes) => {}
                Ok(bytes) => {
                    failures.push(format!("{id} present {}: re-encodes to {bytes}", n + 1))
                }
                Err(e) => failures.push(format!("{id} present {}: refused: {e}", n + 1)),
            }
        }
        let null = with_member(&absent, row.member, Value::Null);
        if reencode(row.type_name, &null.to_string()).is_ok() {
            failures.push(format!("{id} null: must be refused"));
        }
        for (n, value) in refused.into_iter().enumerate() {
            if reencode(row.type_name, &value.to_string()).is_ok() {
                failures.push(format!("{id} refused {}: must be refused", n + 1));
            }
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// One test walks the committed set: each file is what the bless writes, the
/// absent and present files re-encode to their own bytes, and the null and
/// refused files are refused. Every row has its files.
#[test]
fn w6_every_listed_member_reads_absent_and_present_and_refuses_null() {
    let dir = word6_dir();
    let mut failures = Vec::new();
    for (name, expected) in word6_fixture_files() {
        let path = dir.join(&name);
        let Ok(committed) = std::fs::read_to_string(&path) else {
            failures.push(format!(
                "{name}: missing (bless with HV_WORD6_FIXTURES_BLESS=1)"
            ));
            continue;
        };
        let committed = committed
            .strip_suffix('\n')
            .unwrap_or(&committed)
            .to_owned();
        if committed != expected {
            failures.push(format!("{name}: differs from what the bless writes"));
        }
        let row = rocket_app_rows()
            .find(|row| name.starts_with(&format!("{}.", row_id(row))))
            .expect("the file's row");
        let refused = name.ends_with(".null.json") || name.contains(".refused.");
        match (reencode(row.type_name, &committed), refused) {
            (Ok(bytes), false) if bytes == committed => {}
            (Ok(bytes), false) => failures.push(format!("{name}: re-encodes to {bytes}")),
            (Err(e), false) => failures.push(format!("{name}: refused: {e}")),
            (Ok(_), true) => failures.push(format!("{name}: must be refused")),
            (Err(_), true) => {}
        }
    }
    let rows_with_files = rocket_app_rows()
        .filter(|row| dir.join(format!("{}.absent.json", row_id(row))).exists())
        .count();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    assert_eq!(
        rows_with_files,
        rocket_app_rows().count(),
        "every row has its files"
    );
}

// ---------------------------------------------------------------------------
// ToolBody.refused_by's twin of the policy's decision source (integration's
// two conditions, 23 November 2026).

use hv_contracts::ident::{ID_MAX_BYTES, LABEL_MAX_BYTES};
use hv_contracts::ports::hooks::HookClass;
use hv_contracts::ports::policy::{
    DECISION_SOURCES, DecisionSource, Layer, PermissionMode, RuleEffect, WorkspaceTrust,
};

/// One decision source of every kind, in the order of `DECISION_SOURCES`.
fn every_decision_source() -> Vec<DecisionSource> {
    vec![
        DecisionSource::ProtectedFloor {
            pattern: "~/.ssh/**".to_owned(),
            layer: Layer::Shipped,
        },
        DecisionSource::Rule {
            id: "no-network".to_owned(),
            layer: Layer::Workspace,
            effect: RuleEffect::Deny,
        },
        DecisionSource::Grant {
            request: "req-1".to_owned(),
        },
        DecisionSource::GrantExpired {
            request: "req-2".to_owned(),
            expires_at_unix_ms: 1_000,
        },
        DecisionSource::Mode {
            mode: PermissionMode::Default,
        },
        DecisionSource::Trust {
            trust: WorkspaceTrust::Untrusted,
        },
        DecisionSource::Hook {
            id: "hook-1".to_owned(),
            class: HookClass::Security,
        },
        DecisionSource::Sandbox,
        DecisionSource::Opaque,
        DecisionSource::Approval {
            request: "req-3".to_owned(),
            answered_via: Some("phone".to_owned()),
        },
        DecisionSource::Expiry {
            request: "req-4".to_owned(),
        },
    ]
}

/// Condition (1): every kind maps to the twin under the same wire word, and
/// the twin's form reads back as itself.
#[test]
fn w6_every_decision_source_maps_to_the_same_wire_word() {
    let sources = every_decision_source();
    let kinds: Vec<String> = sources
        .iter()
        .map(|source| {
            serde_json::to_value(source).expect("encode")["kind"]
                .as_str()
                .expect("a kind word")
                .to_owned()
        })
        .collect();
    assert_eq!(
        kinds, DECISION_SOURCES,
        "one source of every kind, in order"
    );
    for (source, kind) in sources.iter().zip(&kinds) {
        let twin = ToolDecisionSource::try_from(source)
            .unwrap_or_else(|e| panic!("{kind}: within its bounds, refused: {e}"));
        let value = serde_json::to_value(&twin).expect("encode the twin");
        assert_eq!(value["kind"], json!(kind), "{kind}: the same wire word");
        assert!(value.get("body").is_some(), "{kind}: every kind has a body");
        assert!(
            value["body"].get("layer").is_none(),
            "{kind}: the policy layer stays policy's own fact"
        );
        let back: ToolDecisionSource =
            serde_json::from_value(value.clone()).unwrap_or_else(|e| panic!("{kind}: {e}"));
        assert_eq!(back, twin, "{kind}: reads back as itself");
    }
}

/// A rule of the board layer maps like any other: the twin carries its id
/// and effect and no layer word, since `board` is a Lanes surface that no
/// rocket.app/1 document names.
#[test]
fn w6_a_board_layer_rule_maps_without_its_layer() {
    let source = DecisionSource::Rule {
        id: "no-network".to_owned(),
        layer: Layer::Board,
        effect: RuleEffect::Deny,
    };
    let twin = ToolDecisionSource::try_from(&source).expect("within its bounds");
    assert_eq!(
        serde_json::to_value(&twin).expect("encode"),
        json!({"kind": "rule", "body": {"id": "no-network", "effect": "deny"}})
    );
}

/// Condition (2): a pattern or an id past its bound is refused, never cut;
/// at the bound it is accepted.
#[test]
fn w6_an_over_bound_pattern_or_id_is_refused_and_at_the_bound_accepted() {
    let floor = |pattern: String| DecisionSource::ProtectedFloor {
        pattern,
        layer: Layer::Shipped,
    };
    let rule = |id: String| DecisionSource::Rule {
        id,
        layer: Layer::Workspace,
        effect: RuleEffect::Deny,
    };
    assert!(ToolDecisionSource::try_from(&floor("p".repeat(LABEL_MAX_BYTES))).is_ok());
    assert!(ToolDecisionSource::try_from(&floor("p".repeat(LABEL_MAX_BYTES + 1))).is_err());
    assert!(ToolDecisionSource::try_from(&rule("r".repeat(ID_MAX_BYTES))).is_ok());
    assert!(ToolDecisionSource::try_from(&rule("r".repeat(ID_MAX_BYTES + 1))).is_err());
}

/// The detail check reads the item's own code: a word of another code's row,
/// or any word on a code with no row, is refused.
#[test]
fn w6_detail_admitted_reads_the_codes_own_row() {
    for word in ["daily_own", "daily_team", "commission"] {
        assert!(ErrorBody::detail_admitted("budget_refused", word), "{word}");
        assert!(!ErrorBody::detail_admitted("pool_refused", word), "{word}");
    }
    assert!(!ErrorBody::detail_admitted("budget_refused", "daily"));
}
