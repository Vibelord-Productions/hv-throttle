//! Whose a run is (row 5a-16): the contract's wire form of the subject and
//! of the answer, held to one spelling for the engine and the service.

use hv_contracts::identity::run_subject::{NoSubjectReason, RunSubject, RunSubjectAnswer};
use hv_contracts::model::WireEnum;
use serde_json::{Value, json};

const ACCOUNT: &str = "6f1c1a4e-2b1d-8c7a-9a5e-0d5b3f1e2a10";
const DEVICE: &str = "0b6a4e0c-8d4f-8a1b-9c2d-3e4f5a6b7c8d";

fn subject() -> RunSubject {
    serde_json::from_value(json!({"account": ACCOUNT, "device": DEVICE})).unwrap()
}

/// A subject is exactly its two ids; a member it does not declare is refused,
/// so no reader takes a third field (a role, a payer) as part of whose a run
/// is.
#[test]
fn a_subject_is_its_account_and_device_and_refuses_any_other_member() {
    let written = serde_json::to_value(subject()).unwrap();
    let extra: Result<RunSubject, _> =
        serde_json::from_value(json!({"account": ACCOUNT, "device": DEVICE, "role": "owner"}));
    let missing: Result<RunSubject, _> = serde_json::from_value(json!({"account": ACCOUNT}));
    assert!(
        written == json!({"account": ACCOUNT, "device": DEVICE})
            && extra.is_err()
            && missing.is_err(),
        "OBSERVED written {written}, an extra member read as {extra:?}, a missing device read as {missing:?}; EXPECTED exactly the two ids, an extra member refused and a missing one refused"
    );
}

/// The answer names its outcome: a subject, or no subject with a closed
/// reason word, never a bare null that a reader could take for "the owner".
#[test]
fn the_answer_names_its_outcome_and_a_no_subject_answer_carries_its_reason() {
    let observed: Vec<Value> = [
        RunSubjectAnswer::Subject { subject: subject() },
        RunSubjectAnswer::NoSubject {
            reason: NoSubjectReason::AnotherUser,
        },
    ]
    .iter()
    .map(|answer| serde_json::to_value(answer).unwrap())
    .collect();
    let expected = vec![
        json!({"outcome": "subject", "subject": {"account": ACCOUNT, "device": DEVICE}}),
        json!({"outcome": "no_subject", "reason": "another_user"}),
    ];
    let mixed: Result<RunSubjectAnswer, _> = serde_json::from_value(
        json!({"outcome": "no_subject", "reason": "another_user", "subject": {"account": ACCOUNT, "device": DEVICE}}),
    );
    assert!(
        observed == expected && mixed.is_err(),
        "OBSERVED {observed:?} and a no-subject answer that also carries a subject read as {mixed:?}; EXPECTED {expected:?} and that mixed answer refused"
    );
}

/// Each reason is one closed word: the run's uid is another user's; no
/// installation record; a record the kernel-read uid does not own alone; a
/// home inside the workspace root. Any other word refuses.
#[test]
fn every_no_subject_reason_is_one_closed_word() {
    let words = [
        "another_user",
        "no_installation",
        "record_not_trusted",
        "home_in_workspace",
    ];
    let mut observed = Vec::new();
    for word in words {
        let read: Result<NoSubjectReason, _> = serde_json::from_value(json!(word));
        match read {
            Ok(reason) if reason.wire() == word => {}
            other => observed.push(format!("{word}: {other:?}")),
        }
    }
    for refused in ["Another_User", "", "owner", "unknown"] {
        if serde_json::from_value::<NoSubjectReason>(json!(refused)).is_ok() {
            observed.push(format!("{refused:?} was read"));
        }
    }
    assert!(
        observed.is_empty(),
        "OBSERVED {observed:?}; EXPECTED the four reason words read and written as themselves, and every other word refused"
    );
}
