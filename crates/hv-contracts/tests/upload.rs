//! The upload contract (row 5c-18; the coordinator's fold D1 to D6): a reference, never bytes; one outcome
//! per dropped file with a closed refusal word; the attachment facts as one closed word.

use hv_contracts::ident::{Id, Name};
use hv_contracts::model::WireEnum;
use std::num::NonZeroU32;

use hv_contracts::upload::{
    AttachmentFact, STORED_NAME_MAX_BYTES, StagedName, UploadFormError, UploadOutcome, UploadRef,
    UploadRefusal, place_dir, staged_name, staging_dir, stored_name,
};
use serde_json::{Value, json};

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn reference() -> Value {
    json!({"id": "up-1", "name": "u-0001.png", "media_type": "image/png", "bytes": 42, "sha256": SHA})
}

fn with(mut v: Value, key: &str, value: Value) -> Value {
    v[key] = value;
    v
}

#[test]
fn a_reference_is_a_product_name_a_size_and_a_digest_and_refuses_any_other_member() {
    let read: UploadRef = serde_json::from_value(reference()).expect("a whole reference reads");
    assert_eq!(
        serde_json::to_value(&read).unwrap(),
        reference(),
        "it writes back the same members"
    );
    for (why, bad) in [
        (
            "a name the product did not make",
            with(reference(), "name", json!("../notes.txt")),
        ),
        ("a hidden name", with(reference(), "name", json!(".env"))),
        (
            "a name with a space",
            with(reference(), "name", json!("my notes.txt")),
        ),
        (
            "a digest in capitals",
            with(reference(), "sha256", json!(SHA.to_uppercase())),
        ),
        (
            "a short digest",
            with(reference(), "sha256", json!(&SHA[..63])),
        ),
        ("an empty copy", with(reference(), "bytes", json!(0))),
        ("an id that climbs", with(reference(), "id", json!("../x"))),
        ("an id with a slash", with(reference(), "id", json!("a/b"))),
        ("a hidden id", with(reference(), "id", json!(".env"))),
        (
            "a name that reads as an option",
            with(reference(), "name", json!("-rf")),
        ),
        (
            "an id that reads as an option",
            with(reference(), "id", json!("-rf")),
        ),
        (
            "the bytes themselves",
            with(reference(), "data", json!("aGVsbG8=")),
        ),
        (
            "a path beside the reference",
            with(reference(), "path", json!("/home/a/uploads/u-0001.png")),
        ),
        (
            "an absolute path as its name",
            with(reference(), "name", json!("/tmp/u-0001.png")),
        ),
        (
            "a Windows path as its name",
            with(reference(), "name", json!("C:\\u-0001.png")),
        ),
    ] {
        assert!(
            serde_json::from_value::<UploadRef>(bad).is_err(),
            "{why} must be refused"
        );
    }
}

#[test]
fn an_outcome_is_stored_with_its_reference_or_refused_with_its_word_never_both() {
    let stored =
        json!({"dropped": "holiday photo.png", "outcome": "stored", "upload": reference()});
    let refused = json!({"dropped": "big.iso", "outcome": "refused", "refusal": "too_large"});
    let s: UploadOutcome = serde_json::from_value(stored.clone()).expect("a stored outcome reads");
    let r: UploadOutcome =
        serde_json::from_value(refused.clone()).expect("a refused outcome reads");
    assert_eq!(serde_json::to_value(&s).unwrap(), stored);
    assert_eq!(serde_json::to_value(&r).unwrap(), refused);
    assert_eq!(
        s.dropped().as_str(),
        "holiday photo.png",
        "the dropped name is kept as data"
    );
    for (why, bad) in [
        (
            "stored without its reference",
            json!({"dropped": "a", "outcome": "stored"}),
        ),
        (
            "stored with a refusal",
            json!({"dropped": "a", "outcome": "stored", "upload": reference(), "refusal": "too_large"}),
        ),
        (
            "refused without its word",
            json!({"dropped": "a", "outcome": "refused"}),
        ),
        (
            "refused with a reference",
            json!({"dropped": "a", "outcome": "refused", "refusal": "too_large", "upload": reference()}),
        ),
        (
            "an outcome word of its own",
            json!({"dropped": "a", "outcome": "partial", "upload": reference()}),
        ),
        (
            "an unknown member",
            json!({"dropped": "a", "outcome": "refused", "refusal": "too_large", "path": "/tmp/a"}),
        ),
    ] {
        assert!(
            serde_json::from_value::<UploadOutcome>(bad).is_err(),
            "{why} must be refused"
        );
    }
}

#[test]
fn the_refusal_and_the_fact_are_closed_words_in_this_order() {
    let refusals: Vec<&str> = UploadRefusal::ALL.iter().map(|w| w.wire()).collect();
    assert_eq!(
        refusals,
        [
            "too_large",
            "too_many",
            "place_full",
            "kind_refused",
            "not_the_input_holder",
            "other_machine",
            "interrupted",
            "empty"
        ]
    );
    let facts: Vec<&str> = AttachmentFact::ALL.iter().map(|w| w.wire()).collect();
    assert_eq!(
        facts,
        [
            "received",
            "prepared",
            "authorized",
            "bound",
            "used_as_input"
        ]
    );
    assert!(
        serde_json::from_value::<UploadRefusal>(json!("quota")).is_err(),
        "a refusal word of its own is refused"
    );
    assert!(
        serde_json::from_value::<AttachmentFact>(json!("seen")).is_err(),
        "a fact word of its own is refused"
    );
}

fn attempt(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("an attempt counts from 1")
}

#[test]
fn a_stored_name_is_derived_once_from_the_dropped_name_and_its_attempt() {
    for (dropped, n, want) in [
        ("report-final.pdf", 1, "report-final.pdf"),
        ("Report Final.PDF", 1, "Report-Final.pdf"),
        ("holiday photo.png", 2, "holiday-photo-2.png"),
        ("archive.tar.gz", 1, "archive-tar.gz"),
        ("noext", 3, "noext-3"),
        ("../../etc/passwd", 1, "passwd"),
        ("C:\\Users\\a\\notes.txt", 1, "notes.txt"),
        (".env", 1, "env"),
        ("-rf", 1, "rf"),
        ("\u{5199}\u{771f}.png", 1, "file.png"),
        ("", 1, "file"),
        ("CON.txt", 1, "file-CON.txt"),
        ("nul", 2, "file-nul-2"),
        ("a.verylongextension12345", 1, "a-verylongextension12345"),
        ("notes.\u{65e5}\u{672c}", 1, "notes"),
    ] {
        let got = stored_name(dropped, attempt(n)).expect("a stored name");
        assert_eq!(got.as_str(), want, "{dropped:?} at attempt {n}");
    }
}

#[test]
fn every_stored_name_is_a_name_a_reference_takes_and_attempts_never_meet() {
    let long = format!("{}.pdf", "x".repeat(300));
    let corpus = [
        "report-final.pdf",
        "../../../../root/.ssh/id_ed25519",
        "....",
        "---",
        ". .",
        "a\u{0}b.txt",
        "line\nbreak.md",
        "tab\there.csv",
        "\u{1f600}\u{1f600}.jpg",
        "x.",
        ".x.",
        "LPT9.log",
        "com1",
        long.as_str(),
        "y.abcdefghijklmnopq",
    ];
    for dropped in corpus {
        let mut seen = Vec::new();
        for n in [1, 2, 3, 10, u32::MAX] {
            let got = stored_name(dropped, attempt(n)).expect("a stored name");
            assert!(
                got.as_str().len() <= STORED_NAME_MAX_BYTES,
                "{dropped:?}: {got}"
            );
            let read = UploadRef::new(
                Id::new("up-1").expect("an id"),
                got.clone(),
                Name::new("application/octet-stream").expect("a kind"),
                1,
                Name::new(SHA).expect("a digest"),
            );
            assert!(
                read.is_ok(),
                "{dropped:?} at {n}: {got} is not a name a reference takes"
            );
            assert_eq!(
                stored_name(dropped, attempt(n)).expect("again"),
                got,
                "one derivation"
            );
            assert!(
                !seen.contains(&got),
                "{dropped:?}: attempt {n} meets an earlier one"
            );
            seen.push(got);
        }
    }
    let longest = stored_name(&long, attempt(u32::MAX)).expect("a stored name");
    assert!(longest.as_str().ends_with("-4294967295.pdf"), "{longest}");
}

#[test]
fn a_staged_name_is_minted_from_entropy_and_reads_back() {
    assert_eq!(
        staged_name([0; 16]).as_str(),
        format!("stage-{}", "0".repeat(32))
    );
    assert_eq!(
        staged_name([0xab; 16]).as_str(),
        format!("stage-{}", "ab".repeat(16))
    );
    let minted = staged_name([0x0f; 16]);
    assert_eq!(
        StagedName::parse(minted.as_str()),
        Ok(minted.clone()),
        "a minted name parses as itself"
    );
}

#[test]
fn a_commit_can_name_only_a_minted_staged_name() {
    let hex = "0123456789abcdef0123456789abcdef";
    assert!(StagedName::parse(&format!("stage-{hex}")).is_ok());
    for bad in [
        String::new(),
        format!("stage-{}", hex.to_uppercase()),
        format!("stage-{}", &hex[..31]),
        format!("stage-{hex}0"),
        format!("../stage-{hex}"),
        format!("stage-{hex}/x"),
        format!("Stage-{hex}"),
        "report.pdf".to_owned(),
        format!("stage-{}", "g".repeat(32)),
    ] {
        assert_eq!(
            StagedName::parse(&bad),
            Err(UploadFormError::StagedName),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn the_staging_folder_is_the_places_one_form() {
    let session =
        hv_contracts::ports::identity::NativeSessionId::parse("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA")
            .expect("a session id");
    assert_eq!(
        staging_dir(std::path::Path::new("/h"), &session),
        std::path::PathBuf::from(
            "/h/state/hypervibe-service/uploads/rk_01JC3X9V8Q7M5N4P2R1T0W6YZA/.staging"
        )
    );
}

#[test]
fn the_place_folder_holds_the_staging_folder() {
    let session =
        hv_contracts::ports::identity::NativeSessionId::parse("rk_01JC3X9V8Q7M5N4P2R1T0W6YZA")
            .expect("a session id");
    let home = std::path::Path::new("/h");
    assert_eq!(
        place_dir(home, &session),
        std::path::PathBuf::from(
            "/h/state/hypervibe-service/uploads/rk_01JC3X9V8Q7M5N4P2R1T0W6YZA"
        )
    );
    assert_eq!(
        staging_dir(home, &session),
        place_dir(home, &session).join(".staging")
    );
}

/// The shared upload outcomes table (row 5c-18-corpus): every case decodes as its `ok` says, and a taken case
/// is the type's own encoding. The Hyper page's list reads the same table (apps/hyper-web/test/uploads.test.mjs),
/// so the page and the contract cannot drift apart unseen. A case that disagrees is named, never skipped.
#[test]
fn every_case_of_the_shared_upload_outcomes_table_decodes_as_its_ok_says() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("conformance/upload/outcomes.json");
    let text =
        std::fs::read_to_string(&path).expect("the shared upload outcomes table is readable");
    let table: Value = serde_json::from_str(&text).expect("the table is JSON");
    assert_eq!(table["schema"], "hypervibe.upload-outcomes/1");
    let cases = table["cases"]
        .as_array()
        .expect("the table holds its cases");
    assert!(
        cases.len() >= 40,
        "the table holds every case ({} found)",
        cases.len()
    );
    let mut wrong = Vec::new();
    for case in cases {
        let why = case["why"].as_str().expect("each case says why");
        let ok = case["ok"].as_bool().expect("each case says ok");
        let wire = case["wire"]
            .as_str()
            .expect("each case's wire is JSON text");
        match (ok, serde_json::from_str::<UploadOutcome>(wire)) {
            (true, Ok(read)) => {
                let again = serde_json::to_value(&read).expect("an outcome encodes");
                let given: Value = serde_json::from_str(wire).expect("a taken case is JSON");
                if again != given {
                    wrong.push(format!("{why}: taken, but its own encoding is {again}"));
                }
            }
            (true, Err(error)) => wrong.push(format!("{why}: refused ({error})")),
            (false, Ok(_)) => wrong.push(format!("{why}: taken")),
            (false, Err(_)) => {}
        }
    }
    assert!(
        wrong.is_empty(),
        "cases that disagree with their ok:\n{}",
        wrong.join("\n")
    );
}
