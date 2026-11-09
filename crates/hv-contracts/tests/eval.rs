//! The evaluation contracts (BEY-7593): wire spellings, refusal of unknown
//! members, the candidate ref grammar and every pure check, each with the
//! case that must pass beside the cases that must be refused.

use hv_contracts::eval::{
    CandidateRef, CheckSpec, EvalCase, EvalRun, EvidenceRef, Outcome, RefError, Verdict,
    VerdictRefusal, same_principal,
};
use hv_contracts::ident::{BoundedVec, Digest, Id, Name, ShortText};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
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
