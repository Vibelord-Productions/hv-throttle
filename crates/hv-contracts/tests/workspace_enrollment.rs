//! `hypervibe.workspace-enrollment/1` (HV-01, GOAL-05, S14): the document's
//! wire form, the dirty-input digest rule and the workspace id rule.
//!
//! The digests and ids below were computed outside this crate, by a separate
//! script that writes the rule's preimage byte for byte (14 November 2026),
//! so a test here fails when the code drifts from the written rule rather
//! than agreeing with itself. The schema export test blesses and compares
//! `schema/workspace/` like the other exports.

use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::ident::{Id, Label};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::checkout::GitObjectId;
use hv_contracts::schema::{DIALECT, render};
use hv_contracts::workspace::{
    AgentsMdKind, DirtyInput, DirtyInputsError, DirtyValue, EnrollmentRefusal, HeadState,
    WORKSPACE_ENROLLMENT_SCHEMA, WorkspaceEnrollment, agents_md_digest, dirty_inputs, schema,
    workspace_id,
};
use serde_json::{Value, json};

const ENROLLMENT: &str = include_str!("fixtures/workspace/enrollment.json");

/// SHA-256 of `bytes`, as the observer would hand it over.
fn sha(bytes: &[u8]) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(bytes).into()
}

fn file(path: &[u8], bytes: &[u8]) -> DirtyInput {
    DirtyInput {
        path: path.to_vec(),
        value: DirtyValue::File(sha(bytes)),
    }
}

fn mixed() -> Vec<DirtyInput> {
    vec![
        file(b"new.txt", b"renamed\n"),
        DirtyInput {
            path: b"old.txt".to_vec(),
            value: DirtyValue::Deleted,
        },
        DirtyInput {
            path: b"link".to_vec(),
            value: DirtyValue::Symlink(sha(b"target")),
        },
        DirtyInput {
            path: b"vendor/lib".to_vec(),
            value: DirtyValue::Submodule(
                GitObjectId::parse("0123456789abcdef0123456789abcdef01234567").expect("an oid"),
            ),
        },
        file(b"a\tb", b"tab\n"),
        file(b"dir\\x\ny", b""),
    ]
}

#[test]
fn the_dirty_input_digest_follows_the_written_rule() {
    let clean = dirty_inputs(&[]).expect("a clean checkout");
    assert_eq!(clean.count, 0);
    assert_eq!(
        clean.digest.as_str(),
        "sha256:045221612a55f426880f2c7ce39e652467b2181457fc8f5a4ce2896808b1e7bc",
        "a clean checkout digests the header alone"
    );

    // S14's witness repository: an edited README.md and an untracked file.
    let witness = [
        file(b"scratch.txt", b"untracked work\n"),
        file(b"README.md", b"before\nedited, not committed\n"),
    ];
    let summary = dirty_inputs(&witness).expect("two inputs");
    assert_eq!(summary.count, 2);
    assert_eq!(
        summary.digest.as_str(),
        "sha256:954b5280f71aee14dc04af830609f9f2a91845b616d049f92827f5b68f544949"
    );

    // Every value form, a rename's two entries, and paths that need escaping.
    let mut entries = mixed();
    let forward = dirty_inputs(&entries).expect("six inputs");
    assert_eq!(forward.count, 6);
    assert_eq!(
        forward.digest.as_str(),
        "sha256:cee3ee7cf7a3595f83af8baed3f6625f5e4ca8f5fac7829d309df8500bd349ca"
    );
    entries.reverse();
    assert_eq!(
        dirty_inputs(&entries).expect("the same inputs reversed"),
        forward,
        "the digest does not depend on the order git reports"
    );
}

#[test]
fn escaping_keeps_a_tab_or_newline_in_a_path_distinct() {
    let real_tab = dirty_inputs(&[file(b"a\tb", b"x")]).expect("one input");
    let backslash_t = dirty_inputs(&[file(b"a\\tb", b"x")]).expect("one input");
    assert_ne!(real_tab.digest, backslash_t.digest);
    let real_newline = dirty_inputs(&[file(b"a\nb", b"x")]).expect("one input");
    let backslash_n = dirty_inputs(&[file(b"a\\nb", b"x")]).expect("one input");
    assert_ne!(real_newline.digest, backslash_n.digest);
}

#[test]
fn a_value_change_moves_the_digest() {
    let edited = dirty_inputs(&[file(b"README.md", b"one\n")]).expect("one input");
    let again = dirty_inputs(&[file(b"README.md", b"two\n")]).expect("one input");
    assert_ne!(edited.digest, again.digest);
    let deleted = dirty_inputs(&[DirtyInput {
        path: b"README.md".to_vec(),
        value: DirtyValue::Deleted,
    }])
    .expect("one input");
    assert_ne!(edited.digest, deleted.digest);
}

#[test]
fn an_empty_or_repeated_path_is_refused() {
    assert_eq!(
        dirty_inputs(&[file(b"", b"x")]),
        Err(DirtyInputsError::EmptyPath)
    );
    assert_eq!(
        dirty_inputs(&[file(b"a", b"x"), file(b"a", b"y")]),
        Err(DirtyInputsError::DuplicatePath(b"a".to_vec()))
    );
}

#[test]
fn the_workspace_id_follows_the_written_rule() {
    let installation = Id::new("inst-0001").expect("an id");
    assert_eq!(
        workspace_id(Some(&installation), b"/home/person/repo").as_str(),
        "ws-8ab0535f0a6fa9846c3446722e910f95"
    );
    assert_eq!(
        workspace_id(None, b"/home/person/repo").as_str(),
        "ws-1903cc7fb7056d906106dcbb46646a83"
    );
    assert_eq!(
        workspace_id(Some(&installation), b"/home/person/repo"),
        workspace_id(Some(&installation), b"/home/person/repo"),
        "the same checkout under the same installation is the same workspace"
    );
    assert_ne!(
        workspace_id(Some(&installation), b"/home/person/repo"),
        workspace_id(Some(&installation), b"/home/person/other"),
    );
}

#[test]
fn the_agents_md_digest_is_the_sha256_of_its_bytes() {
    assert_eq!(
        agents_md_digest(b"# Agents\n\nRun the tests before you propose a change.\n").as_str(),
        "sha256:9916a94320dbb76e84c14eeeeaed32bc5b5a1779e11a0076dba8860992a3d4ea"
    );
}

fn fixture() -> Value {
    serde_json::from_str(ENROLLMENT).expect("the fixture is JSON")
}

fn decode(value: &Value) -> Result<WorkspaceEnrollment, serde_json::Error> {
    serde_json::from_value(value.clone())
}

#[test]
fn an_enrollment_round_trips_byte_for_byte() {
    let value = fixture();
    let enrollment = decode(&value).expect("the fixture decodes");
    assert_eq!(
        enrollment.head,
        HeadState::Branch {
            branch: Label::new("main").expect("a label"),
            commit: GitObjectId::parse("0123456789abcdef0123456789abcdef01234567").expect("an oid"),
        }
    );
    assert_eq!(
        enrollment.agents_md.as_ref().map(|agents| agents.kind),
        Some(AgentsMdKind::File)
    );
    assert_eq!(
        serde_json::to_value(&enrollment).expect("encodes"),
        value,
        "encoding the decoded fixture gives the fixture back"
    );
}

#[test]
fn every_member_is_required_and_no_other_is_accepted() {
    let value = fixture();
    let Value::Object(members) = &value else {
        panic!("the fixture is an object");
    };
    for name in members.keys() {
        let mut without = value.clone();
        without
            .as_object_mut()
            .expect("an object")
            .remove(name.as_str());
        assert!(
            decode(&without).is_err(),
            "a record without `{name}` must be refused"
        );
    }
    let mut extra = value.clone();
    extra["path"] = json!("/home/person/repo");
    assert!(decode(&extra).is_err(), "an unknown member is refused");
}

#[test]
fn the_nullable_members_take_null_and_nothing_else_empty() {
    let mut value = fixture();
    value["installation_id"] = Value::Null;
    value["agents_md"] = Value::Null;
    value["recipe"] = Value::Null;
    let enrollment = decode(&value).expect("null installation, AGENTS.md and recipe");
    assert!(enrollment.installation_id.is_none());
    assert!(enrollment.agents_md.is_none());
    for name in [
        "workspace_id",
        "operation_id",
        "receipt_id",
        "root",
        "head",
        "dirty",
    ] {
        let mut nulled = fixture();
        nulled[name] = Value::Null;
        assert!(decode(&nulled).is_err(), "`{name}` may not be null");
    }
    value["recipe"] = json!({
        "id": "recipe.rust",
        "version": "1.2.0",
        "digest": "sha256:045221612a55f426880f2c7ce39e652467b2181457fc8f5a4ce2896808b1e7bc"
    });
    decode(&value).expect("a resolved recipe");
}

#[test]
fn the_schema_word_is_checked_on_decode() {
    let mut value = fixture();
    assert_eq!(value["schema"], json!(WORKSPACE_ENROLLMENT_SCHEMA));
    value["schema"] = json!("hypervibe.workspace-enrollment/2");
    assert!(decode(&value).is_err());
}

#[test]
fn head_states_are_closed() {
    let detached =
        json!({"state": "detached", "commit": "0123456789abcdef0123456789abcdef01234567"});
    let unborn = json!({"state": "unborn", "branch": "main"});
    for head in [&detached, &unborn] {
        let mut value = fixture();
        value["head"] = head.clone();
        decode(&value).expect("a closed head state");
    }
    for head in [
        json!({"state": "merging", "commit": "0123456789abcdef0123456789abcdef01234567"}),
        json!({"state": "unborn", "branch": "main", "commit": "0123456789abcdef0123456789abcdef01234567"}),
        json!({"state": "detached", "commit": "0123456789ABCDEF0123456789ABCDEF01234567"}),
        json!({"state": "branch", "branch": "main"}),
    ] {
        let mut value = fixture();
        value["head"] = head.clone();
        assert!(decode(&value).is_err(), "{head} must be refused");
    }
}

#[test]
fn digests_and_kinds_are_checked() {
    let mut value = fixture();
    value["dirty"]["digest"] = json!("sha256:XYZ");
    assert!(decode(&value).is_err(), "a malformed dirty digest");
    let mut value = fixture();
    value["agents_md"]["kind"] = json!("folder");
    assert!(decode(&value).is_err(), "an unknown AGENTS.md kind");
    let mut value = fixture();
    value["dirty"]["count"] = json!(-1);
    assert!(decode(&value).is_err(), "a negative count");
}

#[test]
fn refusals_have_their_words_and_exit_3() {
    let words: Vec<&str> = EnrollmentRefusal::ALL
        .iter()
        .map(|refusal| refusal.wire())
        .collect();
    assert_eq!(
        words,
        [
            "not_a_repository",
            "too_many_dirty_inputs",
            "dirty_input_too_large",
            "checkout_unrepresentable"
        ]
    );
    for refusal in EnrollmentRefusal::ALL {
        assert_eq!(
            refusal.exit().0,
            3,
            "{refusal} refuses with nothing changed"
        );
    }
}

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/workspace")
}

fn write(dir: &Path, text: &str) {
    fs::create_dir_all(dir).expect("create the workspace export directory");
    fs::write(dir.join(schema::FILE_NAME), text).expect("write the workspace schema");
}

#[test]
fn checked_in_workspace_export_matches_the_generated_schema() {
    let dir = export_dir();
    let expected = render(&schema::document());
    let path = dir.join(schema::FILE_NAME);
    let differed = fs::read_to_string(&path).ok().as_deref() != Some(expected.as_str());
    let bless = std::env::var_os("HV_SCHEMA_BLESS").is_some();
    eprintln!(
        "workspace schema: mode={} differed={differed}",
        if bless { "bless" } else { "check" }
    );
    if bless {
        write(&dir, &expected);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write(&Path::new(&out).join("workspace"), &expected);
    }
    let found = fs::read_to_string(path)
        .expect("workspace schema missing; bless with HV_SCHEMA_BLESS=1 in a managed job");
    assert_eq!(
        found, expected,
        "workspace schema drift; bless with HV_SCHEMA_BLESS=1 in a managed job"
    );
    let mut names: Vec<_> = fs::read_dir(&dir)
        .expect("read the export directory")
        .map(|entry| entry.expect("schema entry").file_name())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [std::ffi::OsString::from(schema::FILE_NAME)],
        "stale workspace schema files"
    );
}

/// The keywords the lanes2 subset allows (as `schema_subset.rs` lists them).
const ALLOWED: &[&str] = &[
    "$schema",
    "$id",
    "title",
    "description",
    "type",
    "properties",
    "required",
    "additionalProperties",
    "enum",
    "pattern",
    "const",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "maxItems",
    "items",
    "oneOf",
    "x-lanes-max-bytes",
    "x-lanes-alphabet",
];

fn keywords_in_subset(schema: &Value, path: &str, problems: &mut Vec<String>) {
    let Value::Object(map) = schema else {
        return;
    };
    for (key, value) in map {
        if !ALLOWED.contains(&key.as_str()) {
            problems.push(format!("{path}: `{key}`"));
        }
        match key.as_str() {
            "properties" => {
                if let Value::Object(members) = value {
                    for (name, member) in members {
                        keywords_in_subset(member, &format!("{path}.{name}"), problems);
                    }
                }
            }
            "oneOf" => {
                if let Value::Array(options) = value {
                    for (index, option) in options.iter().enumerate() {
                        keywords_in_subset(option, &format!("{path}|{index}"), problems);
                    }
                }
            }
            "items" => keywords_in_subset(value, &format!("{path}[]"), problems),
            _ => {}
        }
    }
}

#[test]
fn the_document_names_its_dialect_and_stays_in_the_subset() {
    let document = schema::document();
    assert_eq!(document["$schema"], json!(DIALECT));
    assert_eq!(document["$id"], json!(schema::FILE_NAME));
    assert_eq!(document["additionalProperties"], json!(false));
    let mut problems = Vec::new();
    keywords_in_subset(&document, "$", &mut problems);
    assert!(problems.is_empty(), "outside the subset: {problems:?}");
    let required: Vec<&str> = document["required"]
        .as_array()
        .expect("required")
        .iter()
        .filter_map(Value::as_str)
        .collect();
    let mut fixture_members: Vec<String> = fixture()
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    fixture_members.sort();
    let mut required_sorted: Vec<String> = required.iter().map(|name| (*name).to_owned()).collect();
    required_sorted.sort();
    assert_eq!(
        required_sorted, fixture_members,
        "the schema requires exactly the record's members"
    );
}
