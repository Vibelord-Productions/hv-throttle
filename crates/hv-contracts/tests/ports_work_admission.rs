//! The Work admission plan and its receipts
//! (`hv_contracts::ports::work::admission`; L24 A07 as amended;
//! `docs/contracts/hypervibe-service/work-admission-plan.md`): every part
//! state, plan and receipt has a golden that decodes typed, re-encodes byte
//! for byte and passes its check; the refused fixtures show what decoding
//! refuses (an omitted or unknown part state, inference `unreserved`, zero
//! counts, an empty amount, a present `null`, an unknown member, an
//! over-long or ill-formed owner word) and what the check refuses naming
//! the field (no producer demand, a floor above its ceiling, a ceiling or
//! floor without the member its class binds, empty or repeated resource
//! units, a receipt whose members disagree); the registered words are
//! spelled as registered; and no member is credential-shaped.

mod contract_values;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use contract_values::forbidden_keys;
use hv_contracts::model::WireEnum;
use hv_contracts::ports::inference::CapacityClass;
use hv_contracts::ports::work::admission::{
    AdmissionPlan, EnvelopeRole, ExecutionPart, InferenceAmount, InferencePart, InferenceUnit,
    OwnerAmount, RefusalReceipt, ReleaseEvent, ReleaseReceipt, ReservationOwner,
    ReservationReceipt, ReservationState, UnreservedReason, WorkRefusalWord, binding_unit,
};
use hv_contracts::refusal::RefusalCode;
use serde::Serialize;
use serde::de::DeserializeOwned;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ports/work/admission")
}

fn golden(name: &str) -> String {
    let path = dir().join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn refused(name: &str) -> String {
    let path = dir().join("refused").join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

/// Decode `text` as a `T` and re-encode it byte for byte.
fn round_trip<T: DeserializeOwned + Serialize + PartialEq + std::fmt::Debug>(
    name: &str,
    text: &str,
) -> T {
    let value: T =
        serde_json::from_str(text).unwrap_or_else(|error| panic!("{name} decodes: {error}"));
    let encoded = format!("{}\n", serde_json::to_string(&value).expect("encodes"));
    assert_eq!(encoded, text, "{name} re-encodes byte for byte");
    let again: T = serde_json::from_str(&encoded).expect("the re-encoding decodes");
    assert_eq!(again, value, "{name}");
    value
}

const PART_GOLDENS: [&str; 5] = [
    "part.inference.held.json",
    "part.inference.not_required.json",
    "part.execution.held.json",
    "part.execution.not_required.json",
    "part.execution.unreserved.json",
];

const PLAN_GOLDENS: [&str; 3] = [
    "plan.coding_commission.json",
    "plan.person_verifier.json",
    "plan.after_cutover.json",
];

const RESERVATION_GOLDENS: [&str; 2] = [
    "receipt.reservation.inference.json",
    "receipt.reservation.execution.json",
];

const RELEASE_GOLDENS: [&str; 1] = ["receipt.release.retained_unknown.json"];

const REFUSAL_GOLDENS: [&str; 4] = [
    "receipt.refusal.owner_word.json",
    "receipt.refusal.work_word.json",
    "receipt.refusal.released.json",
    "receipt.refusal.fenced.json",
];

/// Decoding refuses these, with the given text in the error.
const REFUSED_ON_DECODE: [(&str, &str); 20] = [
    ("plan.part_state_omitted.json", "missing field `state`"),
    ("plan.part_state_unknown.json", "unknown variant `reserved`"),
    (
        "plan.inference_unreserved.json",
        "unknown variant `unreserved`",
    ),
    (
        "plan.unreserved_reason_unknown.json",
        "unknown variant `queue_priority`",
    ),
    ("plan.verifications_zero.json", "nonzero"),
    ("plan.plan_revision_zero.json", "nonzero"),
    ("plan.jobs_zero.json", "nonzero"),
    (
        "plan.amount_empty.json",
        "an inference amount states micros, tokens or both",
    ),
    ("plan.amount_member_null.json", "invalid type: null"),
    ("plan.unknown_member.json", "unknown field `balance`"),
    ("plan.part_unknown_member.json", "unknown field `hold`"),
    ("plan.reason_empty.json", "bound: empty value"),
    (
        "receipt.refusal.owner_code_too_long.json",
        "bound: 65 bytes exceed the 64-byte bound",
    ),
    ("receipt.refusal.owner_code_null.json", "invalid type: null"),
    (
        "receipt.refusal.owner_code_uppercase.json",
        "bound: owner-code alphabet refuses U+0043",
    ),
    (
        "receipt.refusal.owner_code_missing.json",
        "missing field `owner_code`",
    ),
    (
        "receipt.refusal.class_missing.json",
        "missing field `class`",
    ),
    (
        "receipt.refusal.code_unknown.json",
        "unknown variant `budget_refused`",
    ),
    ("receipt.refusal.role_null.json", "invalid type: null"),
    (
        "receipt.reservation.state_unknown.json",
        "unknown variant `pending`",
    ),
];

/// Decoding refuses these too; their fixtures name a bound or an owner
/// word rather than a serde message.
const REFUSED_ON_DECODE_BOUNDS: [(&str, &str); 2] = [
    (
        "receipt.reservation.reservation_empty.json",
        "bound: empty value",
    ),
    (
        "receipt.reservation.owner_unknown.json",
        "unknown variant `buildctl`",
    ),
];

/// These decode, and the plan's check refuses them naming the field.
const PLANS_REFUSED_BY_CHECK: [(&str, &str); 6] = [
    ("plan.no_producer_demand.json", "plan.producer"),
    (
        "plan.floor_above_ceiling.json",
        "plan.producer.inference.demand.floor",
    ),
    (
        "plan.ceiling_without_binding_member.json",
        "plan.producer.inference.demand.ceiling",
    ),
    (
        "plan.floor_without_binding_member.json",
        "plan.producer.inference.demand.floor",
    ),
    (
        "plan.resources_empty.json",
        "plan.verifier.execution.demand.resources",
    ),
    (
        "plan.resource_unit_repeated.json",
        "plan.producer.execution.demand.resources",
    ),
];

/// These decode, and the receipt's check refuses them naming the field.
const REFUSALS_REFUSED_BY_CHECK: [(&str, &str); 3] = [
    ("receipt.refusal.role_without_owner.json", "owner"),
    ("receipt.refusal.owner_without_role.json", "role"),
    ("receipt.refusal.work_word_mismatch.json", "owner_code"),
];

const RESERVATIONS_REFUSED_BY_CHECK: [(&str, &str); 2] = [
    ("receipt.reservation.amount_owner_mismatch.json", "asked"),
    ("receipt.reservation.granted_owner_mismatch.json", "granted"),
];

#[test]
fn every_part_state_has_a_round_trip_golden() {
    let inference: Vec<InferencePart> = PART_GOLDENS[..2]
        .iter()
        .map(|name| round_trip(name, &golden(name)))
        .collect();
    let execution: Vec<ExecutionPart> = PART_GOLDENS[2..]
        .iter()
        .map(|name| round_trip(name, &golden(name)))
        .collect();
    // Every variant of each part is covered by exactly one golden, in the
    // listed order: a variant added to a part is red until its golden is.
    assert!(matches!(inference[0], InferencePart::Held { .. }));
    assert!(matches!(inference[1], InferencePart::NotRequired { .. }));
    for part in &inference {
        match part {
            InferencePart::Held { demand } => {
                assert_eq!(demand.capacity_class, CapacityClass::Overflow);
                assert!(demand.floor.within(&demand.ceiling));
                assert!(part.is_reservable());
            }
            InferencePart::NotRequired { reason } => {
                assert_eq!(reason.as_str(), "a person reviews the candidate");
                assert!(!part.is_reservable());
                assert!(part.demand().is_none());
            }
        }
    }
    assert!(matches!(execution[0], ExecutionPart::Held { .. }));
    assert!(matches!(execution[1], ExecutionPart::NotRequired { .. }));
    assert!(matches!(execution[2], ExecutionPart::Unreserved { .. }));
    for part in &execution {
        match part {
            ExecutionPart::Held { demand } => {
                assert_eq!(demand.resources.len(), 2);
                assert!(part.is_reservable());
            }
            ExecutionPart::NotRequired { .. } => {
                assert!(part.demand().is_none());
                assert!(!part.is_reservable());
            }
            ExecutionPart::Unreserved { demand, reason } => {
                assert_eq!(*reason, UnreservedReason::AuthorityCannotReserve);
                assert_eq!(demand.jobs.get(), 2);
                // Required and declared, and still never asked for.
                assert!(part.demand().is_some());
                assert!(!part.is_reservable());
            }
        }
    }
}

#[test]
fn every_plan_golden_round_trips_and_passes_the_check() {
    for name in PLAN_GOLDENS {
        let plan: AdmissionPlan = round_trip(name, &golden(name));
        assert_eq!(plan.check(), Ok(()), "{name}");
        assert!(plan.producer.has_demand(), "{name}");
        assert_eq!(plan.envelope(EnvelopeRole::Producer), &plan.producer);
        assert_eq!(plan.envelope(EnvelopeRole::Verifier), &plan.verifier);
    }
    // The v1 shape: inference held, required execution unreserved with the
    // decided reason, on both envelopes, and no reservation invented.
    let v1: AdmissionPlan = serde_json::from_str(&golden("plan.coding_commission.json")).unwrap();
    for role in EnvelopeRole::ALL {
        let envelope = v1.envelope(*role);
        assert!(envelope.inference.is_reservable(), "{role}");
        assert!(matches!(
            envelope.execution,
            ExecutionPart::Unreserved {
                reason: UnreservedReason::AuthorityCannotReserve,
                ..
            }
        ));
    }
    assert_eq!(v1.verifications.get(), 2);
    assert_eq!(v1.plan_revision.get(), 1);
    // A person verifying: both verifier parts not required is valid.
    let person: AdmissionPlan = serde_json::from_str(&golden("plan.person_verifier.json")).unwrap();
    assert!(!person.verifier.has_demand());
    assert_eq!(person.plan_revision.get(), 2);
}

#[test]
fn every_receipt_golden_round_trips_and_passes_the_check() {
    for name in RESERVATION_GOLDENS {
        let receipt: ReservationReceipt = round_trip(name, &golden(name));
        assert_eq!(receipt.check(), Ok(()), "{name}");
        assert_eq!(receipt.asked.owner(), receipt.owner);
    }
    let inference: ReservationReceipt =
        serde_json::from_str(&golden("receipt.reservation.inference.json")).unwrap();
    assert_eq!(inference.owner, ReservationOwner::Throttle);
    assert_eq!(inference.state, ReservationState::Held);
    // Throttle granted less than asked, beside what was asked.
    match (&inference.asked, &inference.granted) {
        (OwnerAmount::Inference(asked), OwnerAmount::Inference(granted)) => {
            assert!(granted.within(asked));
            assert_ne!(asked, granted);
        }
        other => panic!("inference amounts: {other:?}"),
    }
    let execution: ReservationReceipt =
        serde_json::from_str(&golden("receipt.reservation.execution.json")).unwrap();
    assert_eq!(execution.owner, ReservationOwner::Reactor);
    // Execution granted more than asked (the profile memory floor).
    match (&execution.asked, &execution.granted) {
        (OwnerAmount::Execution(asked), OwnerAmount::Execution(granted)) => {
            assert_eq!(asked[0].unit, granted[0].unit);
            assert!(asked[0].amount < granted[0].amount);
        }
        other => panic!("execution amounts: {other:?}"),
    }

    for name in RELEASE_GOLDENS {
        let receipt: ReleaseReceipt = round_trip(name, &golden(name));
        assert_eq!(receipt.event, ReleaseEvent::ProductionEndedWithCandidate);
    }

    for name in REFUSAL_GOLDENS {
        let receipt: RefusalReceipt = round_trip(name, &golden(name));
        assert_eq!(receipt.check(), Ok(()), "{name}");
        assert_eq!(receipt.role.is_some(), receipt.owner.is_some(), "{name}");
    }
    // The owner's word rides verbatim beside the §8 class, which says
    // whether a retry can help without reading the word.
    let owner_word: RefusalReceipt =
        serde_json::from_str(&golden("receipt.refusal.owner_word.json")).unwrap();
    assert_eq!(owner_word.code, WorkRefusalWord::VerificationUnreserved);
    assert_eq!(owner_word.owner, Some(ReservationOwner::Throttle));
    assert_eq!(owner_word.role, Some(EnvelopeRole::Verifier));
    assert_eq!(owner_word.class, RefusalCode::BudgetExhausted);
    assert!(owner_word.class.retryable());
    assert_eq!(owner_word.owner_code.as_str(), "capacity");
    assert_eq!(owner_word.retry_after_ms, Some(60_000));
    assert!(owner_word.released.is_empty());
    // Work's own refusal carries Work's word as the owner's word.
    let work_word: RefusalReceipt =
        serde_json::from_str(&golden("receipt.refusal.work_word.json")).unwrap();
    assert_eq!(work_word.code, WorkRefusalWord::TaskSpecInvalid);
    assert_eq!(work_word.owner_code.as_str(), "task_spec_invalid");
    assert_eq!(
        work_word.detail.as_ref().map(|d| d.as_str()),
        Some("plan.producer")
    );
    assert!(!work_word.class.retryable());
    // A refusal after the verifier envelope was held releases it.
    let released: RefusalReceipt =
        serde_json::from_str(&golden("receipt.refusal.released.json")).unwrap();
    assert_eq!(released.code, WorkRefusalWord::ProductionUnreserved);
    assert_eq!(released.released.len(), 1);
    assert_eq!(released.released[0].event, ReleaseEvent::AdmissionRefused);
    // A stale Work store owner epoch: the existing `fenced`, class
    // `stale_epoch`, with the current epoch in the detail.
    let fenced: RefusalReceipt =
        serde_json::from_str(&golden("receipt.refusal.fenced.json")).unwrap();
    assert_eq!(fenced.class, RefusalCode::StaleEpoch);
    assert_eq!(fenced.owner_code.as_str(), "fenced");
    assert_eq!(fenced.detail.as_ref().map(|d| d.as_str()), Some("epoch 9"));
}

#[test]
fn a_malformed_plan_or_receipt_is_refused_on_decode() {
    for (name, expected) in REFUSED_ON_DECODE.iter().chain(&REFUSED_ON_DECODE_BOUNDS) {
        let text = refused(name);
        let error = if name.starts_with("plan.") {
            serde_json::from_str::<AdmissionPlan>(&text).err()
        } else if name.starts_with("receipt.refusal.") {
            serde_json::from_str::<RefusalReceipt>(&text).err()
        } else {
            serde_json::from_str::<ReservationReceipt>(&text).err()
        };
        let error = error.unwrap_or_else(|| panic!("{name} decoded"));
        let expected: &str = expected;
        assert!(
            error.to_string().contains(expected),
            "{name}: {error} does not say {expected}"
        );
    }
}

#[test]
fn a_malformed_plan_is_refused_by_the_check_naming_the_field() {
    for (name, field) in PLANS_REFUSED_BY_CHECK {
        let plan: AdmissionPlan = serde_json::from_str(&refused(name))
            .unwrap_or_else(|error| panic!("{name} decodes: {error}"));
        let invalid = plan.check().expect_err(name);
        assert_eq!(invalid.field(), field, "{name}");
        assert_eq!(invalid.to_string(), format!("task_spec_invalid: {field}"));
    }
}

#[test]
fn a_receipt_whose_members_disagree_is_refused_by_the_check_naming_the_field() {
    for (name, field) in REFUSALS_REFUSED_BY_CHECK {
        let receipt: RefusalReceipt = serde_json::from_str(&refused(name))
            .unwrap_or_else(|error| panic!("{name} decodes: {error}"));
        let invalid = receipt.check().expect_err(name);
        assert_eq!(invalid.field, field, "{name}");
        assert_eq!(invalid.to_string(), format!("receipt_invalid: {field}"));
    }
    for (name, field) in RESERVATIONS_REFUSED_BY_CHECK {
        let receipt: ReservationReceipt = serde_json::from_str(&refused(name))
            .unwrap_or_else(|error| panic!("{name} decodes: {error}"));
        assert_eq!(receipt.check().expect_err(name).field, field, "{name}");
    }
}

#[test]
fn an_inference_amount_states_at_least_one_member_and_the_class_says_which_binds() {
    assert!(InferenceAmount::new(None, None).is_err());
    let both = InferenceAmount::new(Some(hv_contracts::money::MicroDollars(5)), Some(7)).unwrap();
    assert!(both.states(InferenceUnit::Micros));
    assert!(both.states(InferenceUnit::Tokens));
    assert_eq!(both.to_string(), "5 micros and 7 tokens");
    assert_eq!(InferenceAmount::tokens(7).to_string(), "7 tokens");
    assert!(InferenceAmount::tokens(7).within(&both));
    assert!(!InferenceAmount::tokens(8).within(&both));
    // A member only one side states does not bind the comparison.
    assert!(
        InferenceAmount::micros(hv_contracts::money::MicroDollars(9))
            .within(&InferenceAmount::tokens(1))
    );
    assert_eq!(binding_unit(CapacityClass::Overflow), InferenceUnit::Micros);
    assert_eq!(binding_unit(CapacityClass::ApiKey), InferenceUnit::Micros);
    assert_eq!(
        binding_unit(CapacityClass::Subscription),
        InferenceUnit::Tokens
    );
    assert_eq!(binding_unit(CapacityClass::Reserved), InferenceUnit::Tokens);
    assert_eq!(
        serde_json::to_string(&both).unwrap(),
        r#"{"micros":5,"tokens":7}"#
    );
}

#[test]
fn the_words_are_spelled_as_registered() {
    assert_eq!(
        WorkRefusalWord::ALL
            .iter()
            .map(|w| w.wire())
            .collect::<Vec<_>>(),
        [
            "task_spec_invalid",
            "commission_open",
            "operation_conflict",
            "revision_conflict",
            "verification_unreserved",
            "production_unreserved",
            "commission_not_admitted",
            "envelope_role_mismatch",
        ]
    );
    assert_eq!(
        ReservationState::ALL
            .iter()
            .map(|w| w.wire())
            .collect::<Vec<_>>(),
        ["held", "released", "retained_unknown", "expired"]
    );
    assert_eq!(
        UnreservedReason::ALL
            .iter()
            .map(|w| w.wire())
            .collect::<Vec<_>>(),
        ["authority_cannot_reserve"]
    );
    assert_eq!(
        EnvelopeRole::ALL
            .iter()
            .map(|w| w.wire())
            .collect::<Vec<_>>(),
        ["producer", "verifier"]
    );
    assert_eq!(
        ReservationOwner::ALL
            .iter()
            .map(|w| w.wire())
            .collect::<Vec<_>>(),
        ["throttle", "reactor"]
    );
    assert_eq!(
        ReleaseEvent::ALL
            .iter()
            .map(|w| w.wire())
            .collect::<Vec<_>>(),
        [
            "acceptance_closed",
            "revision_admitted",
            "production_ended_without_candidate",
            "production_ended_with_candidate",
            "verdict_recorded",
            "admission_refused",
            "task_cancelled",
        ]
    );
    // Only the registered spelling decodes.
    for word in [
        "\"VerificationUnreserved\"",
        "\"verification-unreserved\"",
        "\"\"",
    ] {
        assert!(
            serde_json::from_str::<WorkRefusalWord>(word).is_err(),
            "{word}"
        );
    }
}

#[test]
fn no_golden_carries_a_credential_shaped_member() {
    const FORBIDDEN: [&str; 8] = [
        "token",
        "secret",
        "api_key",
        "authorization",
        "password",
        "credential",
        "account",
        "balance",
    ];
    for name in PART_GOLDENS
        .iter()
        .chain(&PLAN_GOLDENS)
        .chain(&RESERVATION_GOLDENS)
        .chain(&RELEASE_GOLDENS)
        .chain(&REFUSAL_GOLDENS)
    {
        let value: serde_json::Value = serde_json::from_str(&golden(name)).unwrap();
        assert_eq!(
            forbidden_keys(&value, &FORBIDDEN),
            Vec::<String>::new(),
            "{name}"
        );
    }
}

#[test]
fn every_fixture_in_the_directory_is_read_by_a_test() {
    let listed = |path: &Path| -> BTreeSet<String> {
        fs::read_dir(path)
            .expect("the fixture directory")
            .map(|entry| entry.expect("an entry").path())
            .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    };
    let goldens: BTreeSet<String> = PART_GOLDENS
        .iter()
        .chain(&PLAN_GOLDENS)
        .chain(&RESERVATION_GOLDENS)
        .chain(&RELEASE_GOLDENS)
        .chain(&REFUSAL_GOLDENS)
        .map(|name| (*name).to_owned())
        .collect();
    assert_eq!(listed(&dir()), goldens);
    let refused: BTreeSet<String> = REFUSED_ON_DECODE
        .iter()
        .chain(&REFUSED_ON_DECODE_BOUNDS)
        .chain(&PLANS_REFUSED_BY_CHECK)
        .chain(&REFUSALS_REFUSED_BY_CHECK)
        .chain(&RESERVATIONS_REFUSED_BY_CHECK)
        .map(|(name, _)| (*name).to_owned())
        .collect();
    assert_eq!(listed(&dir().join("refused")), refused);
}
