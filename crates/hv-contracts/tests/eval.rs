//! The evaluation contracts (BEY-7593) and the receiver's disposition
//! (C-10): wire spellings, refusal of unknown members, the candidate ref
//! grammar and every pure check, each with the case that must pass beside
//! the cases that must be refused.

use hv_contracts::conversation::index::AnsweredVia;
use hv_contracts::eval::{
    AWAITING_ACCEPTANCE, CandidateRef, CheckSpec, Disposition, DispositionWord, EvalCase, EvalRun,
    EvidenceRef, Outcome, RefError, RejectCategory, RejectReason, Verdict, VerdictRefusal,
    same_principal,
};
use hv_contracts::ident::{BoundedVec, Digest, Id, Name, ShortText, TEXT_MAX_BYTES};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::checkout::GitObjectId;
use serde_json::{Value, json};

/// One named change to a fixture.
type Mutate<T> = Box<dyn Fn(&mut T)>;

const BASE: &str = "1111111111111111111111111111111111111111";
const CANDIDATE: &str = "2222222222222222222222222222222222222222";
const REWRITTEN: &str = "3333333333333333333333333333333333333333";

fn oid(text: &str) -> GitObjectId {
    GitObjectId::parse(text).expect("object id")
}

fn id(text: &str) -> Id {
    Id::new(text).expect("id")
}

fn producer() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::LaneAgent, "@hypervibe.rocket", "personal").expect("producer")
}

fn verifier() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::Machine, "reactor-node-1", "personal").expect("verifier")
}

fn case() -> EvalCase {
    EvalCase {
        id: id("case-1"),
        repository: id("bwllaming/hypervibe"),
        base: oid(BASE),
        candidate_ref: CandidateRef::parse("refs/heads/candidate/1").expect("ref"),
        candidate: oid(CANDIDATE),
        producer: producer(),
        check: CheckSpec {
            profile: Name::new("rust-node").expect("profile"),
            command: BoundedVec::new(vec![
                ShortText::new("bash").expect("arg"),
                ShortText::new("-c").expect("arg"),
                ShortText::new("cargo test --locked").expect("arg"),
            ])
            .expect("command"),
            timeout_seconds: Some(3600),
        },
    }
}

fn run() -> EvalRun {
    EvalRun {
        case: id("case-1"),
        job: id("9e62ad33eedd4a1d9f56559c28a58f36"),
        attempt: Some(id("81ed06d2671c4cca86097ca43fb187d0")),
        source_revision: oid(CANDIDATE),
    }
}

fn pass() -> Verdict {
    Verdict {
        case: id("case-1"),
        outcome: Outcome::Pass,
        candidate: oid(CANDIDATE),
        base: oid(BASE),
        verifier: verifier(),
        evidence: EvidenceRef {
            job: id("9e62ad33eedd4a1d9f56559c28a58f36"),
            attempt: Some(id("81ed06d2671c4cca86097ca43fb187d0")),
            worker: Some(id("worker-a")),
            state: Name::new("passed").expect("state"),
            error_class: None,
            error_cause: None,
            exit_code: Some(0),
            source_revision: Some(oid(CANDIDATE)),
            artifact: Some(
                Digest::new(
                    "sha256:035e1de2b6f993cd968104a287be4c15c2c2dab328c19188f479abc20ed02502",
                )
                .expect("digest"),
            ),
        },
    }
}

// Wire ---------------------------------------------------------------------

#[test]
fn every_document_round_trips() {
    let case = case();
    let back: EvalCase = serde_json::from_value(serde_json::to_value(&case).unwrap()).unwrap();
    assert_eq!(back, case);
    let run = run();
    let back: EvalRun = serde_json::from_value(serde_json::to_value(&run).unwrap()).unwrap();
    assert_eq!(back, run);
    let verdict = pass();
    let value = serde_json::to_value(&verdict).unwrap();
    assert_eq!(value["outcome"], json!("pass"));
    assert_eq!(value["candidate"], json!(CANDIDATE));
    assert_eq!(value["base"], json!(BASE));
    let back: Verdict = serde_json::from_value(value).unwrap();
    assert_eq!(back, verdict);
}

// req: EV-03, INT-FR-15
#[test]
fn outcome_spellings_are_the_four_words() {
    let words: Vec<Value> = Outcome::ALL
        .iter()
        .map(|o| serde_json::to_value(o).unwrap())
        .collect();
    assert_eq!(
        words,
        vec![
            json!("pass"),
            json!("fail"),
            json!("inconclusive"),
            json!("error")
        ]
    );
    for outcome in Outcome::ALL {
        assert_eq!(
            serde_json::to_value(outcome).unwrap(),
            json!(outcome.as_str())
        );
    }
    for refused in ["passed", "not_checked", "blocked", "accepted", "Pass"] {
        assert!(
            serde_json::from_value::<Outcome>(json!(refused)).is_err(),
            "{refused} is not an outcome"
        );
    }
}

/// Insert `extra` at `path` (a list of object keys) and expect the decode to fail.
fn refuses_unknown<T: serde::de::DeserializeOwned>(mut value: Value, path: &[&str]) {
    let mut at = &mut value;
    for key in path {
        at = &mut at[*key];
    }
    at.as_object_mut()
        .expect("an object")
        .insert("extra".to_owned(), json!(true));
    assert!(
        serde_json::from_value::<T>(value).is_err(),
        "an unknown member at {path:?} is refused"
    );
}

// req: INT-FR-63
#[test]
fn every_struct_refuses_unknown_members() {
    let pinned = serde_json::to_value(case()).unwrap();
    refuses_unknown::<EvalCase>(pinned.clone(), &[]);
    refuses_unknown::<EvalCase>(pinned.clone(), &["check"]);
    refuses_unknown::<EvalCase>(pinned, &["producer"]);
    refuses_unknown::<EvalRun>(serde_json::to_value(run()).unwrap(), &[]);
    let verdict = serde_json::to_value(pass()).unwrap();
    refuses_unknown::<Verdict>(verdict.clone(), &[]);
    refuses_unknown::<Verdict>(verdict.clone(), &["evidence"]);
    refuses_unknown::<Verdict>(verdict, &["verifier"]);
}

#[test]
fn malformed_values_are_refused_at_decode() {
    let mut value = serde_json::to_value(case()).unwrap();
    value["candidate"] = json!("2222");
    assert!(serde_json::from_value::<EvalCase>(value).is_err());
    let mut value = serde_json::to_value(case()).unwrap();
    value["candidate_ref"] = json!("main");
    assert!(serde_json::from_value::<EvalCase>(value).is_err());
    let mut value = serde_json::to_value(pass()).unwrap();
    value["evidence"]["artifact"] = json!("035e1de2b6f993cd968104a287be4c15");
    assert!(serde_json::from_value::<Verdict>(value).is_err());
}

// Candidate ref --------------------------------------------------------------

#[test]
fn a_candidate_ref_is_a_full_unambiguous_ref_name() {
    for good in [
        "refs/heads/candidate/7",
        "refs/hyper/candidates/case-1",
        "refs/heads/rocket/fix_2",
    ] {
        assert_eq!(CandidateRef::parse(good).expect(good).as_str(), good);
    }
    let cases: &[(&str, RefError)] = &[
        ("main", RefError::NotFull),
        ("heads/main", RefError::NotFull),
        ("-refs/heads/x", RefError::NotFull),
        ("refs/heads/a b", RefError::Character),
        ("refs/heads/a~1", RefError::Character),
        ("refs/heads/a^", RefError::Character),
        ("refs/heads/a:b", RefError::Character),
        ("refs/heads/a\\b", RefError::Character),
        ("refs/heads/a..b", RefError::Form),
        ("refs/heads/a@{1}", RefError::Form),
        ("refs/heads/", RefError::Form),
        ("refs//x", RefError::Form),
        ("refs/heads/.hidden", RefError::Form),
        ("refs/heads/x.lock", RefError::Form),
        ("refs/heads/x.", RefError::Form),
    ];
    for (bad, error) in cases {
        assert_eq!(CandidateRef::parse(bad), Err(*error), "{bad}");
    }
    let long = format!("refs/heads/{}", "a".repeat(250));
    assert_eq!(CandidateRef::parse(&long), Err(RefError::TooLong));
}

// Pure checks ------------------------------------------------------------------

#[test]
fn a_bound_verdict_from_an_independent_verifier_is_accepted() {
    pass().check(&case(), &run()).expect("a bound pass");
}

#[test]
fn a_run_or_receipt_on_another_commit_is_refused() {
    let mut wrong = run();
    wrong.source_revision = oid(REWRITTEN);
    assert!(matches!(
        wrong.check(&case()),
        Err(VerdictRefusal::SourceRevisionMismatch { .. })
    ));
    assert!(matches!(
        pass().check(&case(), &wrong),
        Err(VerdictRefusal::SourceRevisionMismatch { .. })
    ));

    // The receipt's own statement is checked too, for every outcome.
    for outcome in Outcome::ALL {
        let mut verdict = pass();
        verdict.outcome = outcome;
        verdict.evidence.source_revision = Some(oid(REWRITTEN));
        assert_eq!(
            verdict.check(&case(), &run()),
            Err(VerdictRefusal::SourceRevisionMismatch {
                candidate: CANDIDATE.to_owned(),
                source_revision: REWRITTEN.to_owned(),
            }),
            "{outcome}"
        );
    }
}

// req: EV-02, HV-07
#[test]
fn the_producer_cannot_verify_its_own_candidate() {
    let mut verdict = pass();
    verdict.verifier = producer();
    assert!(matches!(
        verdict.check(&case(), &run()),
        Err(VerdictRefusal::SelfVerification { .. })
    ));

    // The same principal acting in another organization is still the producer.
    verdict.verifier =
        PrincipalRef::new(PrincipalKind::LaneAgent, "@hypervibe.rocket", "other-org").unwrap();
    assert!(matches!(
        verdict.check(&case(), &run()),
        Err(VerdictRefusal::SelfVerification { .. })
    ));

    // A self-verifying verdict is refused for every outcome, not only a pass.
    for outcome in Outcome::ALL {
        let mut verdict = pass();
        verdict.outcome = outcome;
        verdict.verifier = producer();
        assert!(verdict.check(&case(), &run()).is_err(), "{outcome}");
    }

    assert!(same_principal(&producer(), &producer()));
    assert!(!same_principal(&producer(), &verifier()));
}

#[test]
fn a_rewritten_candidate_is_refused() {
    case().check_candidate(&oid(CANDIDATE)).expect("unchanged");
    assert_eq!(
        case().check_candidate(&oid(REWRITTEN)),
        Err(VerdictRefusal::CandidateRewritten {
            candidate: CANDIDATE.to_owned(),
            observed: REWRITTEN.to_owned(),
        })
    );
}

#[test]
fn a_verdict_for_another_case_candidate_base_job_or_attempt_is_refused() {
    let mutations: Vec<(&str, Mutate<Verdict>)> = vec![
        ("case", Box::new(|v: &mut Verdict| v.case = id("case-2"))),
        (
            "candidate",
            Box::new(|v: &mut Verdict| v.candidate = oid(REWRITTEN)),
        ),
        ("base", Box::new(|v: &mut Verdict| v.base = oid(REWRITTEN))),
        (
            "job",
            Box::new(|v: &mut Verdict| v.evidence.job = id("another-job")),
        ),
        (
            "attempt",
            Box::new(|v: &mut Verdict| v.evidence.attempt = Some(id("another-attempt"))),
        ),
    ];
    for (field, mutate) in mutations {
        let mut verdict = pass();
        mutate(&mut verdict);
        match verdict.check(&case(), &run()) {
            Err(VerdictRefusal::Mismatch { field: found, .. }) => assert_eq!(found, field),
            other => panic!("{field}: expected a mismatch, got {other:?}"),
        }
    }
    let mut other_case = run();
    other_case.case = id("case-2");
    assert!(matches!(
        pass().check(&case(), &other_case),
        Err(VerdictRefusal::Mismatch { field: "case", .. })
    ));
}

#[test]
fn missing_evidence_is_never_a_pass() {
    let mutations: Vec<(&str, Mutate<EvidenceRef>)> = vec![
        ("attempt", Box::new(|e: &mut EvidenceRef| e.attempt = None)),
        (
            "source_revision",
            Box::new(|e: &mut EvidenceRef| e.source_revision = None),
        ),
        (
            "exit_code 0",
            Box::new(|e: &mut EvidenceRef| e.exit_code = None),
        ),
        (
            "exit_code 0",
            Box::new(|e: &mut EvidenceRef| e.exit_code = Some(1)),
        ),
        (
            "artifact",
            Box::new(|e: &mut EvidenceRef| e.artifact = None),
        ),
        (
            "an error-free receipt",
            Box::new(|e: &mut EvidenceRef| e.error_class = Some(Name::new("exit").unwrap())),
        ),
        (
            "an error-free receipt",
            Box::new(|e: &mut EvidenceRef| {
                e.error_cause = Some(Name::new("test_failure").unwrap())
            }),
        ),
    ];
    for (missing, mutate) in mutations {
        let mut verdict = pass();
        mutate(&mut verdict.evidence);
        assert_eq!(
            verdict.check(&case(), &run()),
            Err(VerdictRefusal::PassWithoutEvidence { missing }),
        );
        // The same evidence carries any other outcome.
        for outcome in [Outcome::Fail, Outcome::Inconclusive, Outcome::Error] {
            verdict.outcome = outcome;
            verdict
                .check(&case(), &run())
                .unwrap_or_else(|e| panic!("{outcome} with {missing} absent: {e}"));
            verdict.outcome = Outcome::Pass;
        }
    }
}

// req: HV-07
#[test]
fn a_pass_alone_reads_awaiting_acceptance() {
    assert_eq!(Outcome::Pass.reading(), "awaiting acceptance");
    assert!(Outcome::Pass.awaits_acceptance());
    for outcome in [Outcome::Fail, Outcome::Inconclusive, Outcome::Error] {
        assert!(!outcome.awaits_acceptance(), "{outcome}");
        assert!(!outcome.reading().contains("accept"), "{outcome}");
    }
    for outcome in Outcome::ALL {
        assert_ne!(outcome.reading(), "accepted", "no outcome reads accepted");
    }
    assert_eq!(Outcome::Inconclusive.reading(), "inconclusive");
}

// The receiver's disposition (C-10) ------------------------------------------

fn receiver() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::Person, "owner", "personal").expect("receiver")
}

fn accepted() -> Disposition {
    Disposition::Accepted {
        receiver: receiver(),
        candidate: oid(CANDIDATE),
        answered_via: None,
    }
}

fn rejected(category: RejectCategory, text: Option<&str>) -> Disposition {
    Disposition::Rejected {
        receiver: receiver(),
        candidate: oid(CANDIDATE),
        reason: RejectReason {
            category,
            text: text.map(|t| ShortText::new(t).expect("text")),
        },
        answered_via: None,
    }
}

fn round_trip(disposition: &Disposition) -> Value {
    let value = serde_json::to_value(disposition).expect("encode");
    let back: Disposition = serde_json::from_value(value.clone()).expect("decode");
    assert_eq!(&back, disposition);
    value
}

#[test]
fn both_dispositions_round_trip_with_every_category() {
    let value = round_trip(&accepted());
    assert_eq!(
        value,
        json!({
            "kind": "accepted",
            "receiver": {"kind": "person", "id": "owner", "org": "personal"},
            "candidate": CANDIDATE,
        })
    );

    for category in RejectCategory::ALL {
        for text in [
            None,
            Some("The migration drops a column the reader still uses."),
        ] {
            let value = round_trip(&rejected(category, text));
            assert_eq!(value["kind"], json!("rejected"));
            assert_eq!(value["candidate"], json!(CANDIDATE));
            assert_eq!(value["reason"]["category"], json!(category.as_str()));
            assert_eq!(value["reason"]["text"], json!(text));
        }
    }
}

/// A disposition stored before `answered_via` existed, as written then.
const STORED_ACCEPTED: &str = r#"{"kind":"accepted","receiver":{"kind":"person","id":"owner","org":"personal"},"candidate":"2222222222222222222222222222222222222222"}"#;
const STORED_REJECTED: &str = r#"{"kind":"rejected","receiver":{"kind":"person","id":"owner","org":"personal"},"candidate":"2222222222222222222222222222222222222222","reason":{"category":"needs_revision","text":null}}"#;

#[test]
fn a_disposition_stored_without_answered_via_reads_none_and_re_encodes_byte_for_byte() {
    for stored in [STORED_ACCEPTED, STORED_REJECTED] {
        let disposition: Disposition = serde_json::from_str(stored).expect("an old row decodes");
        assert_eq!(
            disposition.answered_via(),
            None,
            "absent reads not recorded"
        );
        assert_eq!(
            serde_json::to_string(&disposition).expect("encode"),
            stored,
            "an old row re-encodes byte for byte"
        );
    }
}

#[test]
fn answered_via_round_trips_on_both_dispositions_with_every_word() {
    let words = [
        (AnsweredVia::Desk, "desk"),
        (AnsweredVia::Phone, "phone"),
        (AnsweredVia::Conversation, "conversation"),
        (AnsweredVia::Directory, "directory"),
    ];
    assert_eq!(words.len(), AnsweredVia::ALL.len(), "every word is covered");
    for (via, word) in words {
        for mut disposition in [accepted(), rejected(RejectCategory::NeedsRevision, None)] {
            match &mut disposition {
                Disposition::Accepted { answered_via, .. }
                | Disposition::Rejected { answered_via, .. } => *answered_via = Some(via),
            }
            let value = round_trip(&disposition);
            assert_eq!(value["answered_via"], json!(word));
            assert_eq!(disposition.answered_via(), Some(via));
            assert_eq!(
                DispositionWord::from(&disposition),
                if disposition.is_accepted() {
                    DispositionWord::Accepted
                } else {
                    DispositionWord::Rejected
                },
                "answered_via is not a disposition word"
            );
        }
    }
    let phone: Disposition = serde_json::from_str(
        r#"{"kind":"accepted","receiver":{"kind":"person","id":"owner","org":"personal"},"candidate":"2222222222222222222222222222222222222222","answered_via":"phone"}"#,
    )
    .expect("a phone answer decodes");
    assert_eq!(phone.answered_via(), Some(AnsweredVia::Phone));
}

#[test]
fn answered_via_null_an_unknown_word_and_an_unknown_member_beside_it_are_refused() {
    for stored in [STORED_ACCEPTED, STORED_REJECTED] {
        let base: Value = serde_json::from_str(stored).unwrap();

        let mut null = base.clone();
        null["answered_via"] = Value::Null;
        assert!(
            serde_json::from_value::<Disposition>(null).is_err(),
            "a present null is a second encoding of not recorded"
        );

        for word in ["Phone", "mobile", "", "unknown"] {
            let mut unknown_word = base.clone();
            unknown_word["answered_via"] = json!(word);
            assert!(
                serde_json::from_value::<Disposition>(unknown_word).is_err(),
                "answered_via {word:?} is refused"
            );
        }

        let mut beside = base.clone();
        beside["answered_via"] = json!("phone");
        refuses_unknown::<Disposition>(beside.clone(), &[]);
        beside["answered_on"] = json!("phone");
        assert!(
            serde_json::from_value::<Disposition>(beside).is_err(),
            "an unknown member next to answered_via is refused"
        );
    }
}

#[test]
fn a_disposition_binds_the_receiver_and_the_verdicts_candidate_type() {
    let disposition = accepted();
    assert_eq!(disposition.receiver(), &receiver());
    assert_eq!(disposition.candidate(), &pass().candidate);
    assert!(disposition.is_accepted());
    assert_eq!(disposition.rejection(), None);

    assert!(
        !disposition.asks_for_revision(),
        "an acceptance asks for none"
    );

    let revision = rejected(RejectCategory::NeedsRevision, None);
    assert!(!revision.is_accepted());
    assert_eq!(
        revision.rejection().map(|reason| reason.category),
        Some(RejectCategory::NeedsRevision)
    );
    for category in RejectCategory::ALL {
        assert_eq!(
            rejected(category, None).asks_for_revision(),
            category == RejectCategory::NeedsRevision,
            "{category}"
        );
    }
}

#[test]
fn an_unknown_kind_category_or_member_is_refused() {
    // "Needs revision" is a rejection's category, "pending" is None,
    // "blocked" is a Work state and "inconclusive" is a verdict state: none
    // is a disposition kind.
    for kind in [
        "rework",
        "needs_revision",
        "pending",
        "blocked",
        "inconclusive",
        "Accepted",
    ] {
        let mut value = serde_json::to_value(accepted()).unwrap();
        value["kind"] = json!(kind);
        assert!(
            serde_json::from_value::<Disposition>(value).is_err(),
            "kind {kind} is refused"
        );
    }
    for category in ["rework", "NeedsRevision", "blocked", "unknown"] {
        let mut value = serde_json::to_value(rejected(RejectCategory::Other, None)).unwrap();
        value["reason"]["category"] = json!(category);
        assert!(
            serde_json::from_value::<Disposition>(value).is_err(),
            "category {category} is refused"
        );
    }

    let accepted_value = serde_json::to_value(accepted()).unwrap();
    let rejected_value =
        serde_json::to_value(rejected(RejectCategory::Incorrect, Some("why"))).unwrap();
    refuses_unknown::<Disposition>(accepted_value.clone(), &[]);
    refuses_unknown::<Disposition>(accepted_value.clone(), &["receiver"]);
    refuses_unknown::<Disposition>(rejected_value.clone(), &[]);
    refuses_unknown::<Disposition>(rejected_value.clone(), &["reason"]);

    // A decider, a timestamp or a reason on an acceptance is not a member.
    for (member, extra) in [
        (
            "decider",
            json!({"kind": "machine", "id": "timer", "org": "personal"}),
        ),
        ("decided_at", json!(1)),
        ("reason", json!({"category": "other", "text": null})),
    ] {
        let mut value = accepted_value.clone();
        value[member] = extra;
        assert!(
            serde_json::from_value::<Disposition>(value).is_err(),
            "{member} on an acceptance is refused"
        );
    }

    // Each required member is required.
    for (mut value, member) in [
        (accepted_value.clone(), "receiver"),
        (accepted_value, "candidate"),
        (rejected_value.clone(), "reason"),
    ] {
        value.as_object_mut().unwrap().remove(member);
        assert!(
            serde_json::from_value::<Disposition>(value).is_err(),
            "a missing {member} is refused"
        );
    }
    let mut value = rejected_value;
    value["reason"].as_object_mut().unwrap().remove("category");
    assert!(serde_json::from_value::<Disposition>(value).is_err());

    // The candidate is the verdict's commit id, never a free string.
    let mut value = serde_json::to_value(accepted()).unwrap();
    value["candidate"] =
        json!("sha256:035e1de2b6f993cd968104a287be4c15c2c2dab328c19188f479abc20ed02502");
    assert!(serde_json::from_value::<Disposition>(value).is_err());
}

#[test]
fn rejection_text_is_bounded_text() {
    let with_text = |text: &str| {
        let mut value = serde_json::to_value(rejected(RejectCategory::Other, None)).unwrap();
        value["reason"]["text"] = json!(text);
        serde_json::from_value::<Disposition>(value)
    };
    let at_bound = "a".repeat(TEXT_MAX_BYTES);
    let decoded = with_text(&at_bound).expect("the bound is accepted");
    assert_eq!(
        decoded
            .rejection()
            .and_then(|r| r.text.as_ref())
            .map(|t| t.as_str().len()),
        Some(TEXT_MAX_BYTES)
    );
    assert!(
        with_text(&"a".repeat(TEXT_MAX_BYTES + 1)).is_err(),
        "one byte over the bound is refused"
    );
    assert!(
        with_text("line one\nline two\tindented").is_ok(),
        "newline and tab are text"
    );
    assert!(
        with_text("bell \u{7}").is_err(),
        "a control character is refused"
    );
    assert!(with_text("escape \u{1b}[31m").is_err());
    assert!(
        with_text("").is_err(),
        "no text is spelled null, never empty"
    );
}

#[test]
fn no_disposition_is_json_null_and_reads_awaiting_acceptance() {
    let none: Option<Disposition> = None;
    assert_eq!(serde_json::to_value(&none).unwrap(), Value::Null);
    let back: Option<Disposition> = serde_json::from_str("null").expect("null");
    assert_eq!(back, None);
    let some: Option<Disposition> =
        serde_json::from_value(serde_json::to_value(accepted()).unwrap()).expect("some");
    assert_eq!(some, Some(accepted()));

    assert_eq!(AWAITING_ACCEPTANCE, "awaiting acceptance");
    assert_eq!(Disposition::reading_of(None), AWAITING_ACCEPTANCE);
    assert_eq!(Disposition::reading_of(None), Outcome::Pass.reading());
    assert_eq!(Disposition::reading_of(Some(&accepted())), "accepted");
    for category in RejectCategory::ALL {
        assert_eq!(
            Disposition::reading_of(Some(&rejected(category, None))),
            "rejected"
        );
    }
}
