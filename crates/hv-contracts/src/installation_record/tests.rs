//! The installation record's pure rules, its reading and its readiness word
//! (row 5a-16, member 2). The rules' case table is member 1b's, unchanged
//! (integration's condition 2): the same rows give the same verdicts here as
//! they gave in hv-control, and hv-control's own walk tests still run the
//! whole road through these functions.

use std::path::{Path, PathBuf};

use super::{
    MAX_RECORD_BYTES, OWN_RECORD_LEAD, ReadinessFacts, Reading, RecordRefusal,
    STARTED_WITHOUT_SUBJECT, STARTED_WITHOUT_SUBJECT_SENTENCE, SUBJECT_MISMATCH,
    SUBJECT_MISMATCH_SENTENCE, Step, StepKind, SubjectReadiness, SubjectWord, UntrustedCause,
    Walked, folder_custody, is_installation_id, judge_step, parse, reading_of, record_custody,
    rule_phrase,
};
use crate::model::WireEnum as _;

/// Member 1b's fixture record (hv-control record/tests.rs), its values copied whole.
fn record_text(id: &str, uid: u32) -> String {
    format!(
        r#"{{"schema":"hypervibe.service-local/1","profile":"local","authority_id":"example-authority-id","store":{{"kind":"sqlite","store_id":"example-control-store"}},"key":{{"source":"key-file","file":"control-store.key"}},"installation":{{"id":"{id}","operation_id":"01890a5d-ac96-7000-8000-000000000001","owner":{{"uid":{uid},"login":"alice"}}}}}}"#
    )
}

fn record_path() -> PathBuf {
    PathBuf::from("/home/alice/.hyper/state/hypervibe-service/local.json")
}

#[test]
fn member_1bs_custody_table_gives_the_same_verdicts() {
    // (starting uid, inside the home, folder uid, mode, trusted): member 1b's rows.
    let folders = [
        (1000, true, 1000, 0o700, true),
        (1000, true, 1000, 0o750, true),
        (1000, true, 1001, 0o700, false),
        (1000, true, 0, 0o755, false),
        (1000, true, 1000, 0o720, false),
        (1000, true, 1000, 0o702, false),
        (1000, false, 0, 0o755, true),
        (1000, false, 1000, 0o755, true),
        (1000, false, 1001, 0o755, false),
        (1000, false, 0, 0o1777, false),
        (1000, false, 0, 0o775, false),
    ];
    let wrong_folders: Vec<_> = folders
        .iter()
        .filter(|(uid, inside, owner, bits, trusted)| {
            folder_custody(*uid, *inside, *owner, *bits).is_ok() != *trusted
        })
        .collect();
    // (starting uid, file uid, mode, trusted).
    let files = [
        (1000, 1000, 0o600, true),
        (1000, 1000, 0o400, true),
        (1000, 1001, 0o600, false),
        (1000, 0, 0o600, false),
        (1000, 1000, 0o640, false),
        (1000, 1000, 0o604, false),
        (1000, 1000, 0o200, false),
        (1000, 1000, 0o000, false),
    ];
    let wrong_files: Vec<_> = files
        .iter()
        .filter(|(uid, owner, bits, trusted)| {
            record_custody(*uid, *owner, *bits).is_ok() != *trusted
        })
        .collect();
    let sticky = folder_custody(1000, false, 0, 0o1777)
        .err()
        .map(|refusal| refusal.detail)
        .unwrap_or_default();
    assert!(
        wrong_folders.is_empty() && wrong_files.is_empty() && sticky.contains("sticky"),
        "OBSERVED folder rows decided wrongly {wrong_folders:?}, file rows decided wrongly {wrong_files:?}, the sticky refusal {sticky:?}; EXPECTED every row as member 1b listed it and the sticky folder named"
    );
}

#[test]
fn each_refusal_names_its_cause() {
    let causes = [
        (
            folder_custody(1000, true, 1001, 0o700),
            UntrustedCause::ForeignOwner,
        ),
        (
            folder_custody(1000, false, 1001, 0o755),
            UntrustedCause::ForeignOwner,
        ),
        (
            folder_custody(1000, true, 1000, 0o720),
            UntrustedCause::WritableByOthers,
        ),
        (
            folder_custody(1000, false, 0, 0o1777),
            UntrustedCause::WritableByOthers,
        ),
        (
            record_custody(1000, 1001, 0o600),
            UntrustedCause::ForeignOwner,
        ),
        (
            record_custody(1000, 1000, 0o620),
            UntrustedCause::WritableByOthers,
        ),
        (
            record_custody(1000, 1000, 0o602),
            UntrustedCause::WritableByOthers,
        ),
        (
            record_custody(1000, 1000, 0o640),
            UntrustedCause::ReadableByOthers,
        ),
        (
            record_custody(1000, 1000, 0o604),
            UntrustedCause::ReadableByOthers,
        ),
        (
            record_custody(1000, 1000, 0o200),
            UntrustedCause::Unreadable,
        ),
    ];
    let wrong: Vec<_> = causes
        .iter()
        .enumerate()
        .filter(|(_, (verdict, cause))| verdict.as_ref().err().map(|u| u.cause) != Some(*cause))
        .map(|(index, (verdict, cause))| (index, verdict.clone(), *cause))
        .collect();
    assert!(
        wrong.is_empty(),
        "OBSERVED rows with another verdict or cause {wrong:?}; EXPECTED each row refused for its listed cause"
    );
}

#[test]
fn the_judge_looks_at_the_kind_before_the_custody() {
    let path = Path::new("/home/alice");
    let step = |kind, last, mode| Step {
        path,
        inside_home: true,
        last,
        uid: 1000,
        mode,
        kind,
    };
    let rows = [
        (step(StepKind::Folder, false, 0o700), None),
        (
            step(StepKind::Link, false, 0o700),
            Some(UntrustedCause::Link),
        ),
        (
            step(StepKind::File, false, 0o700),
            Some(UntrustedCause::WrongKind),
        ),
        (
            step(StepKind::Other, false, 0o700),
            Some(UntrustedCause::WrongKind),
        ),
        (step(StepKind::File, true, 0o600), None),
        (
            step(StepKind::Link, true, 0o600),
            Some(UntrustedCause::Link),
        ),
        (
            step(StepKind::Folder, true, 0o700),
            Some(UntrustedCause::WrongKind),
        ),
        (
            step(StepKind::Other, true, 0o600),
            Some(UntrustedCause::WrongKind),
        ),
        (
            step(StepKind::File, true, 0o644),
            Some(UntrustedCause::ReadableByOthers),
        ),
    ];
    let wrong: Vec<_> = rows
        .iter()
        .filter(|(step, cause)| judge_step(1000, step).err().map(|u| u.cause) != *cause)
        .map(|(step, cause)| (step.kind, step.last, step.mode, *cause))
        .collect();
    assert!(
        wrong.is_empty(),
        "OBSERVED steps judged otherwise {wrong:?}; EXPECTED a link and a wrong kind refused before any custody rule, and the record's custody after its kind"
    );
}

#[test]
fn a_walks_end_gives_one_reading() {
    let path = record_path();
    let trusted = reading_of(
        Walked::Bytes(record_text("installation:00000000000000a1", 1000).into_bytes()),
        &path,
        1000,
    );
    let other = reading_of(
        Walked::Bytes(record_text("installation:00000000000000a1", 1001).into_bytes()),
        &path,
        1000,
    );
    let long = reading_of(
        Walked::Bytes(vec![b' '; usize::try_from(MAX_RECORD_BYTES).unwrap() + 1]),
        &path,
        1000,
    );
    let too_large = reading_of(Walked::TooLarge, &path, 1000);
    let not_utf8 = reading_of(Walked::Bytes(vec![0xff, 0xfe]), &path, 1000);
    let malformed = reading_of(Walked::Bytes(b"{}".to_vec()), &path, 1000);
    let absent = reading_of(Walked::Absent, &path, 1000);
    let unreadable = reading_of(
        Walked::Unreadable {
            path: PathBuf::from("/home/alice"),
            last: false,
            detail: "cannot be looked at".to_owned(),
        },
        &path,
        1000,
    );
    let cause = |reading: &Reading| match reading {
        Reading::NotTrusted { untrusted, .. } => Some(untrusted.cause),
        _ => None,
    };
    let observed = (
        matches!(trusted, Reading::Trusted(ref record) if record.owner.uid == 1000),
        cause(&other),
        matches!(long, Reading::Refused(RecordRefusal::Unreadable { .. })),
        long == too_large,
        matches!(not_utf8, Reading::Refused(RecordRefusal::Unparsable { .. })),
        matches!(
            malformed,
            Reading::Refused(RecordRefusal::WrongSchema { .. })
        ),
        absent == Reading::NoInstallation,
        cause(&unreadable),
    );
    assert_eq!(
        observed,
        (
            true,
            Some(UntrustedCause::AnotherInstaller),
            true,
            true,
            true,
            true,
            true,
            Some(UntrustedCause::Unreadable)
        ),
        "OBSERVED (trusted, another installer, over the bound, TooLarge equal, not UTF-8, malformed, absent, unreadable step) = {observed:?}; EXPECTED the record, another_installer, refused unreadable twice alike, refused unparsable, refused wrong schema, no installation, unreadable"
    );
}

#[test]
fn the_readiness_words_are_the_wire_words() {
    let words: Vec<_> = SubjectWord::ALL.iter().map(|word| word.wire()).collect();
    let causes: Vec<_> = UntrustedCause::ALL
        .iter()
        .map(|cause| cause.wire())
        .collect();
    assert_eq!(
        (words, causes),
        (
            vec![
                "subject",
                "no_installation",
                "record_not_trusted",
                "record_refused",
                "home_in_workspace"
            ],
            vec![
                "link",
                "wrong_kind",
                "foreign_owner",
                "writable_by_others",
                "readable_by_others",
                "unreadable",
                "another_installer"
            ]
        ),
        "the closed readiness word and cause are wire words, pinned (integration's condition 4)"
    );
}

#[test]
fn each_word_says_its_one_sentence() {
    let home = Path::new("/home/alice/.hyper");
    let record = parse(&record_text("installation:00000000000000a1", 1000)).unwrap();
    let not_trusted = |path: &str, last, cause| SubjectReadiness {
        facts: ReadinessFacts::NotTrusted {
            path: PathBuf::from(path),
            last,
            cause,
        },
    };
    let rows = [
        (
            SubjectReadiness::of(&Reading::Trusted(record), home),
            SubjectWord::Subject,
            "Runs here are yours, on installation installation:00000000000000a1.",
        ),
        (
            SubjectReadiness::of(&Reading::NoInstallation, home),
            SubjectWord::NoInstallation,
            "No installation record in /home/alice/.hyper, so runs use the product's settings only.",
        ),
        (
            not_trusted(
                "/home/alice/.hyper/state",
                false,
                UntrustedCause::WritableByOthers,
            ),
            SubjectWord::RecordNotTrusted,
            "The installation record is not trusted, so runs use the product's settings only: /home/alice/.hyper/state can be written by others. Make the record and each folder on its path yours alone, then run hyper setup status again.",
        ),
        (
            not_trusted("/home/alice/.hyper", false, UntrustedCause::Link),
            SubjectWord::RecordNotTrusted,
            "The installation record is not trusted, so runs use the product's settings only: /home/alice/.hyper is a link. Put a real folder or file in its place, then run hyper setup status again.",
        ),
        (
            SubjectReadiness::of(
                &Reading::Refused(RecordRefusal::Unparsable {
                    detail: "expected value at line 1 column 1".to_owned(),
                }),
                home,
            ),
            SubjectWord::RecordRefused,
            "The installation record cannot be read: it is not a well-formed installation record. Runs do not start until it can be read; Details names its path.",
        ),
        (
            SubjectReadiness::home_in_workspace(home),
            SubjectWord::HomeInWorkspace,
            "/home/alice/.hyper is inside this workspace, so runs use the product's settings only.",
        ),
    ];
    let wrong: Vec<_> = rows
        .iter()
        .filter(|(readiness, word, sentence)| {
            readiness.word() != *word || readiness.sentence() != *sentence
        })
        .map(|(readiness, word, _)| (*word, readiness.word(), readiness.sentence()))
        .collect();
    assert!(
        wrong.is_empty(),
        "OBSERVED (expected word, word, sentence) not as ruled {wrong:?}; EXPECTED rocket-ux-mockup's FINAL sentences (e80167e2ff97def0)"
    );
}

#[test]
fn each_cause_has_its_one_rule_phrase() {
    let phrases: Vec<_> = UntrustedCause::ALL
        .iter()
        .map(|cause| {
            (
                cause.wire(),
                rule_phrase(*cause, false),
                rule_phrase(*cause, true),
            )
        })
        .collect();
    assert_eq!(
        phrases,
        vec![
            ("link", "is a link", "is a link"),
            ("wrong_kind", "is not a folder", "is not a file"),
            (
                "foreign_owner",
                "belongs to another user",
                "belongs to another user"
            ),
            (
                "writable_by_others",
                "can be written by others",
                "can be written by others"
            ),
            (
                "readable_by_others",
                "can be read by others",
                "can be read by others"
            ),
            ("unreadable", "could not be read", "could not be read"),
            (
                "another_installer",
                "was made by another user",
                "was made by another user"
            ),
        ],
        "each cause's person phrase is rocket-ux-mockup's (r2), a wrong kind by where it is"
    );
}

#[test]
fn a_refused_record_is_said_in_plain_words_never_the_parsers() {
    let refusal = parse("{ not json").unwrap_err();
    let plain = refusal.plain();
    assert!(
        matches!(refusal, RecordRefusal::Unparsable { .. })
            && plain == "it is not a well-formed installation record"
            && !plain.contains("line")
            && !plain.contains("column"),
        "OBSERVED {refusal:?} said as {plain:?}; EXPECTED the plain sentence, no parser account"
    );
}

#[test]
fn the_installation_id_keeps_its_one_form() {
    let rows = [
        ("installation:00000000000000a1", true),
        ("installation:00000000000000A1", false),
        ("installation:00000000000000a", false),
        ("installation:00000000000000a12", false),
        ("install:00000000000000a1", false),
    ];
    let wrong: Vec<_> = rows
        .iter()
        .filter(|(text, ok)| is_installation_id(text) != *ok)
        .collect();
    assert!(wrong.is_empty(), "OBSERVED ids judged wrongly {wrong:?}");
}

#[test]
fn a_start_of_another_subjects_session_is_refused_in_ruled_words() {
    assert_eq!(
        (SUBJECT_MISMATCH, SUBJECT_MISMATCH_SENTENCE),
        (
            "subject_mismatch",
            "This conversation belongs to another installation or person, so it does not open here. Its turns were not read, and nothing was changed."
        ),
        "the mismatch refusal's code word and sentence are rocket-ux-mockup's (r3, 9de0efda55e2913d)"
    );
}

#[test]
fn a_conversation_that_began_without_a_subject_says_so_in_ruled_words() {
    assert_eq!(
        (STARTED_WITHOUT_SUBJECT, STARTED_WITHOUT_SUBJECT_SENTENCE),
        (
            "started_without_subject",
            "This conversation began without a trusted installation record, so it still uses the product's settings only."
        ),
        "the word and sentence are rocket-ux-mockup's (r4, bd60e9f4540ad8c3)"
    );
}

#[test]
fn a_start_refused_on_its_own_record_leads_then_says_the_readiness() {
    let untrusted = SubjectReadiness {
        facts: ReadinessFacts::NotTrusted {
            path: PathBuf::from("/home/alice/.hyper/state"),
            last: false,
            cause: UntrustedCause::WritableByOthers,
        },
    };
    let absent = SubjectReadiness::of(&Reading::NoInstallation, Path::new("/home/alice/.hyper"));
    let lead = "This conversation was started with a trusted installation record, and none is trusted here now, so it does not open. Its turns were not read, and nothing was changed.";
    let observed = (
        OWN_RECORD_LEAD,
        untrusted.own_record_sentence(),
        absent.own_record_sentence(),
    );
    let expected = (
        lead,
        format!(
            "{lead} The installation record is not trusted, so runs use the product's settings only: /home/alice/.hyper/state can be written by others. Make the record and each folder on its path yours alone, then run hyper setup status again."
        ),
        format!(
            "{lead} No installation record in /home/alice/.hyper, so runs use the product's settings only."
        ),
    );
    assert_eq!(
        observed, expected,
        "the own-record refusal is r6's lead then the readiness sentence verbatim, never the readiness sentence alone"
    );
}
