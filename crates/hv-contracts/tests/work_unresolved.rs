//! `hv.work-unresolved/1`: the recorded bodies round-trip byte for byte and
//! equal what the constructor builds, the one table holds the decided rows,
//! every refused shape is refused by its own typed error, and the export
//! under `schema/work-unresolved/` is what the types render.
//!
//! The fixtures under `tests/fixtures/work_unresolved/` were written from
//! the table of causes: at least one for each pair of reason and act that
//! the table produces, and one for each target of an inspect reference that
//! `work_unreachable` allows. No code of this crate produced them.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::command::{COMMANDS, CliEnvelope, CliError, CliIdentity, CliOutputError, by_id};
use hv_contracts::ident::{BoundError, Name, OperationId};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::work::AttemptId;
use hv_contracts::ports::work::unresolved::{
    ACTION_ID_MAX_BYTES, ATTEMPT_ID_MAX_BYTES, ActOwed, BODY_MAX_BYTES, BodyMember, CauseRow,
    REFERENCE_MAX_BYTES, REFERENCE_MIN_BYTES, ReferenceError, ReferenceTarget, SCHEMA_ID,
    TargetKind, UnresolvedCause, UnresolvedKind, UnresolvedReason, WorkReference, WorkUnresolved,
    WorkUnresolvedError, cause_rows, schema,
};
use hv_contracts::schema::{DIALECT, render};
use serde::Serialize;
use serde_json::{Value, json};

const SESSION: &str = "rk_01KA7WQ3ZT5N8M2V4X6C0B9D1F";
const OPERATION: &str = "0193a5b2-7c4e-7d21-9f3a-5b6c7d8e9f01";
const ATTEMPT: &str = "attempt-0193a5b2-7c4e-7d21-9f3a-5b6c7d8e9f01";

/// The three forms of a typed reference, as the fixtures hold them.
const BY_SESSION: &str = "session:rk_01KA7WQ3ZT5N8M2V4X6C0B9D1F";
const BY_OPERATION: &str =
    "session:rk_01KA7WQ3ZT5N8M2V4X6C0B9D1F/operation:0193a5b2-7c4e-7d21-9f3a-5b6c7d8e9f01";
const BY_ATTEMPT: &str =
    "session:rk_01KA7WQ3ZT5N8M2V4X6C0B9D1F/attempt:attempt-0193a5b2-7c4e-7d21-9f3a-5b6c7d8e9f01";

/// The inspect action of every fixture.
const SHOW: &str = "command.work.show";

/// The command whose envelope carries the body.
const RECONCILE: &str = "command.work.reconcile";

/// A well-formed ActionId that the registry does not hold.
const NOT_REGISTERED: &str = "command.work.settle";

/// The same attempt under another session.
const BY_ATTEMPT_ELSEWHERE: &str =
    "session:rk_01KA7WQ3ZT5N8M2V4X6C0B9D1G/attempt:attempt-0193a5b2-7c4e-7d21-9f3a-5b6c7d8e9f01";

/// The recorded bodies: the file, its reference as a person passes it, the
/// reference of its inspect, and its cause. There is at least one for each
/// pair of reason and act that the table produces, and one for each of the
/// two targets that `work_unreachable` allows.
const RECORDED: [(&str, &str, &str, UnresolvedCause); 8] = [
    (
        "pending_reconcile_again.json",
        BY_ATTEMPT,
        BY_ATTEMPT,
        UnresolvedCause::AttemptRunning,
    ),
    (
        "conflict_check_by_hand.json",
        BY_OPERATION,
        BY_ATTEMPT,
        UnresolvedCause::OwnerNamesAnotherEffect,
    ),
    (
        "unavailable_check_by_hand.json",
        BY_SESSION,
        BY_SESSION,
        UnresolvedCause::EffectJournalUnreadable,
    ),
    (
        "unavailable_reconcile_again.json",
        BY_OPERATION,
        BY_OPERATION,
        UnresolvedCause::WorkUnreachable,
    ),
    (
        "unavailable_reconcile_again_by_attempt.json",
        BY_ATTEMPT,
        BY_ATTEMPT,
        UnresolvedCause::WorkUnreachable,
    ),
    (
        "indeterminate_check_by_hand.json",
        BY_SESSION,
        BY_OPERATION,
        UnresolvedCause::WorkCannotSay,
    ),
    (
        "indeterminate_name_attempt.json",
        BY_ATTEMPT,
        BY_OPERATION,
        UnresolvedCause::ReferenceNamesAnotherAttempt,
    ),
    (
        "lost_check_by_hand.json",
        BY_ATTEMPT,
        BY_ATTEMPT,
        UnresolvedCause::ExecutorGone,
    ),
];

/// The decided column of the table, word for word: for each cause, the
/// targets the reference of its inspect may have. It is written here a
/// second time on purpose, as the table below is.
const INSPECT_TARGETS: [(&str, &[&str]); 15] = [
    ("work_undecided", &["operation"]),
    ("attempt_running", &["attempt"]),
    ("executor_may_settle", &["attempt"]),
    ("work_payloads_disagree", &["operation"]),
    ("owner_names_another_effect", &["attempt"]),
    ("effect_journal_unreadable", &["session"]),
    ("work_unreachable", &["operation", "attempt"]),
    ("ledger_folder_unreadable", &["operation"]),
    ("owner_record_unreadable", &["attempt"]),
    ("work_cannot_say", &["operation"]),
    ("reference_names_another_attempt", &["operation"]),
    ("owner_record_not_an_outcome", &["attempt"]),
    ("lost_record_unreadable", &["attempt"]),
    ("executor_gone", &["attempt"]),
    ("owner_record_gone", &["operation"]),
];

/// The decided table, word for word: cause, reason, kind, `retry_helps`,
/// act. It is written here a second time on purpose, so that a changed row
/// in the contract fails against it.
const TABLE: [(&str, &str, &str, bool, &str); 15] = [
    (
        "work_undecided",
        "reconcile_pending",
        "effect_unconfirmed",
        true,
        "reconcile_again",
    ),
    (
        "attempt_running",
        "reconcile_pending",
        "effect_unconfirmed",
        true,
        "reconcile_again",
    ),
    (
        "executor_may_settle",
        "reconcile_pending",
        "effect_unconfirmed",
        true,
        "reconcile_again",
    ),
    (
        "work_payloads_disagree",
        "reconcile_conflict",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "owner_names_another_effect",
        "reconcile_conflict",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "effect_journal_unreadable",
        "reconcile_unavailable",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "work_unreachable",
        "reconcile_unavailable",
        "effect_unconfirmed",
        true,
        "reconcile_again",
    ),
    (
        "ledger_folder_unreadable",
        "reconcile_unavailable",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "owner_record_unreadable",
        "reconcile_unavailable",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "work_cannot_say",
        "reconcile_indeterminate",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "reference_names_another_attempt",
        "reconcile_indeterminate",
        "effect_unconfirmed",
        false,
        "name_attempt",
    ),
    (
        "owner_record_not_an_outcome",
        "reconcile_indeterminate",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "lost_record_unreadable",
        "reconcile_indeterminate",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "executor_gone",
        "reconcile_lost",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
    (
        "owner_record_gone",
        "reconcile_lost",
        "effect_unconfirmed",
        false,
        "check_by_hand",
    ),
];

fn fixture_text(name: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/work_unresolved")
        .join(name);
    fs::read_to_string(&path).unwrap_or_else(|error| panic!("{}: {error}", path.display()))
}

fn fixture(name: &str) -> Value {
    serde_json::from_str(&fixture_text(name)).unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// The recorded body `name`, decoded.
fn recorded(name: &str) -> WorkUnresolved {
    WorkUnresolved::decode(fixture_text(name).as_bytes())
        .unwrap_or_else(|error| panic!("{name}: {error}"))
}

/// The recorded pending body, the base of most refused shapes.
fn good() -> Value {
    fixture("pending_reconcile_again.json")
}

fn session() -> NativeSessionId {
    NativeSessionId::parse(SESSION).expect("a native session id")
}

fn reference(text: &str) -> WorkReference {
    WorkReference::parse(text).unwrap_or_else(|error| panic!("{text}: {error}"))
}

/// The targets the decided column gives `cause`, as words.
fn decided_targets(cause: UnresolvedCause) -> &'static [&'static str] {
    INSPECT_TARGETS
        .iter()
        .find(|(word, _)| *word == cause.wire())
        .map(|(_, targets)| *targets)
        .unwrap_or_else(|| panic!("{cause}: no row in the decided column"))
}

/// The reference of this file's session and ids that names a target of
/// the kind `word`.
fn reference_of_kind(word: &str) -> &'static str {
    match word {
        "session" => BY_SESSION,
        "operation" => BY_OPERATION,
        "attempt" => BY_ATTEMPT,
        other => panic!("no target kind {other}"),
    }
}

/// An inspect reference the decided column allows for `cause`: its first.
fn inspect_text(cause: UnresolvedCause) -> &'static str {
    reference_of_kind(decided_targets(cause)[0])
}

/// What the constructor builds for `cause` at the reference `text`, with
/// the inspect reference `inspect`.
fn built_with(text: &str, cause: UnresolvedCause, inspect: &str) -> WorkUnresolved {
    WorkUnresolved::new(reference(text), cause, SHOW, reference(inspect))
        .unwrap_or_else(|error| panic!("{cause}: {error}"))
}

/// What the constructor builds for `cause` at the reference `text`, with
/// an inspect reference its row allows.
fn built(text: &str, cause: UnresolvedCause) -> WorkUnresolved {
    built_with(text, cause, inspect_text(cause))
}

/// What the constructor builds for `cause`, as a JSON value to change.
fn built_value(cause: UnresolvedCause) -> Value {
    serde_json::to_value(built(BY_ATTEMPT, cause)).expect("a body encodes")
}

fn decode(value: &Value) -> Result<WorkUnresolved, WorkUnresolvedError> {
    WorkUnresolved::decode(value.to_string().as_bytes())
}

/// The typed error that refuses `value`.
fn refusal(value: &Value) -> WorkUnresolvedError {
    match decode(value) {
        Err(error) => error,
        Ok(body) => panic!("expected a refusal, found {body:?}"),
    }
}

fn pretty<T: Serialize>(value: &T) -> String {
    let mut text = serde_json::to_string_pretty(value).expect("encodes");
    text.push('\n');
    text
}

/// The member at `pointer`, to change in place.
fn at<'a>(value: &'a mut Value, pointer: &str) -> &'a mut Value {
    value
        .pointer_mut(pointer)
        .unwrap_or_else(|| panic!("no member at {pointer}"))
}

/// `value` with the member at `pointer` set to `member`.
fn with(mut value: Value, pointer: &str, member: Value) -> Value {
    *at(&mut value, pointer) = member;
    value
}

/// `value` without the member `name` of the object at `pointer`.
fn without(mut value: Value, pointer: &str, name: &str) -> Value {
    let removed = at(&mut value, pointer)
        .as_object_mut()
        .and_then(|members| members.remove(name));
    assert!(removed.is_some(), "no member {name} at {pointer}");
    value
}

/// `value` with the new member `name` in the object at `pointer`.
fn adding(mut value: Value, pointer: &str, name: &str, member: Value) -> Value {
    at(&mut value, pointer)[name] = member;
    value
}

fn words<E: WireEnum>() -> Vec<&'static str> {
    E::ALL.iter().map(|word| word.wire()).collect()
}

fn name(text: &str) -> Name {
    Name::new(text).expect("a short name")
}

fn disagrees(member: BodyMember, cause: UnresolvedCause) -> WorkUnresolvedError {
    WorkUnresolvedError::Disagrees { member, cause }
}

// The recorded bodies.

#[test]
fn every_recorded_body_round_trips_and_equals_what_the_constructor_builds() {
    for (name, text, inspect, cause) in RECORDED {
        let recorded_text = fixture_text(name);
        let decoded = recorded(name);
        assert_eq!(
            pretty(&decoded),
            recorded_text,
            "{name}: decoding then encoding gives the recorded bytes"
        );
        let compact = decoded
            .encode()
            .unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(
            WorkUnresolved::decode(&compact),
            Ok(decoded.clone()),
            "{name}"
        );
        assert_eq!(
            decoded,
            built_with(text, cause, inspect),
            "{name}: the constructor"
        );
        // The serde decoder reads the same body.
        let by_serde: WorkUnresolved =
            serde_json::from_str(&recorded_text).unwrap_or_else(|error| panic!("{name}: {error}"));
        assert_eq!(by_serde, decoded, "{name}");
    }
}

#[test]
fn the_recorded_bodies_hold_one_body_for_each_reason_and_act_of_the_table() {
    let produced: BTreeSet<(UnresolvedReason, ActOwed)> =
        cause_rows().map(|row| (row.reason, row.act_owed)).collect();
    let held: BTreeSet<(UnresolvedReason, ActOwed)> = RECORDED
        .iter()
        .map(|(name, _, _, _)| {
            let body = recorded(name);
            (body.reason(), body.act_owed())
        })
        .collect();
    assert_eq!(held, produced);
    assert_eq!((produced.len(), RECORDED.len()), (7, 8));
    assert!(produced.contains(&(UnresolvedReason::Lost, ActOwed::CheckByHand)));
    // Each file is named for its pair.
    for (name, _, _, _) in RECORDED {
        let body = recorded(name);
        let reason = body.reason().wire().trim_start_matches("reconcile_");
        let pair = format!("{reason}_{}", body.act_owed());
        assert!(name.starts_with(&pair), "{name} is not named for {pair}");
    }
    // Both targets that `work_unreachable` allows are held.
    let unreachable: BTreeSet<TargetKind> = RECORDED
        .iter()
        .filter(|(_, _, _, cause)| *cause == UnresolvedCause::WorkUnreachable)
        .map(|(name, _, _, _)| recorded(name).inspect().reference().target_kind())
        .collect();
    assert_eq!(
        unreachable,
        BTreeSet::from([TargetKind::Operation, TargetKind::Attempt])
    );
    // The two references of a body may differ: three recorded bodies show
    // it, one of them with the session alone as the body's reference.
    let differing: Vec<&str> = RECORDED
        .iter()
        .filter(|(_, text, inspect, _)| text != inspect)
        .map(|(name, _, _, _)| *name)
        .collect();
    assert_eq!(
        differing,
        [
            "conflict_check_by_hand.json",
            "indeterminate_check_by_hand.json",
            "indeterminate_name_attempt.json"
        ]
    );
    let by_session = recorded("indeterminate_check_by_hand.json");
    assert_eq!(by_session.reference(), &reference(BY_SESSION));
    assert_eq!(by_session.inspect().reference(), &reference(BY_OPERATION));
}

#[test]
fn a_recorded_body_states_its_members() {
    let body = recorded("lost_check_by_hand.json");
    assert_eq!(body.reference(), &reference(BY_ATTEMPT));
    assert_eq!(body.kind(), UnresolvedKind::EffectUnconfirmed);
    assert_eq!(body.reason(), UnresolvedReason::Lost);
    assert_eq!(body.cause(), UnresolvedCause::ExecutorGone);
    assert_eq!(body.act_owed(), ActOwed::CheckByHand);
    assert!(!body.retry_helps());
    assert_eq!(body.served_act(), None);
    assert_eq!(body.schema_id(), SCHEMA_ID);
    let inspect = body.inspect();
    assert_eq!(inspect.action(), SHOW);
    assert_eq!(inspect.reference(), &reference(BY_ATTEMPT));
    assert!(inspect.is_registered());
    assert!(by_id(RECONCILE).is_some() && by_id(SHOW).is_some());
    // The body of a refusal says so; the lost outcome is no refusal.
    assert!(!body.reason().is_refusal());
    assert!(
        recorded("pending_reconcile_again.json")
            .reason()
            .is_refusal()
    );
    assert!(recorded("pending_reconcile_again.json").retry_helps());
}

// The table.

#[test]
fn every_cause_has_exactly_one_row_and_the_rows_are_the_decided_table() {
    assert_eq!(UnresolvedCause::ALL.len(), 15);
    let rows: Vec<(&str, &str, &str, bool, &str)> = cause_rows()
        .map(|row| {
            (
                row.cause.wire(),
                row.reason.wire(),
                row.kind.wire(),
                row.retry_helps,
                row.act_owed.wire(),
            )
        })
        .collect();
    assert_eq!(rows, TABLE);
    for cause in UnresolvedCause::ALL {
        let of_cause: Vec<CauseRow> = cause_rows().filter(|row| row.cause == *cause).collect();
        assert_eq!(of_cause, [cause.row()], "{cause}");
    }
    let distinct: BTreeSet<&str> = TABLE.iter().map(|row| row.0).collect();
    assert_eq!(distinct.len(), TABLE.len(), "no cause word stands twice");
    // `outcome_unknown` is a class word of the refusal registry, never a cause.
    assert!(!distinct.contains("outcome_unknown"));
}

#[test]
fn the_thirteen_refusal_causes_count_four_eight_and_one_by_act() {
    let refusals: Vec<CauseRow> = cause_rows().filter(|row| row.reason.is_refusal()).collect();
    assert_eq!(refusals.len(), 13);
    let count = |act: ActOwed| refusals.iter().filter(|row| row.act_owed == act).count();
    assert_eq!(count(ActOwed::ReconcileAgain), 4);
    assert_eq!(count(ActOwed::CheckByHand), 8);
    assert_eq!(count(ActOwed::NameAttempt), 1);
    let named: Vec<UnresolvedCause> = refusals
        .iter()
        .filter(|row| row.act_owed == ActOwed::NameAttempt)
        .map(|row| row.cause)
        .collect();
    assert_eq!(named, [UnresolvedCause::ReferenceNamesAnotherAttempt]);
}

#[test]
fn the_two_lost_causes_owe_a_check_by_hand_and_a_retry_does_not_help() {
    let lost: Vec<UnresolvedCause> = UnresolvedReason::Lost.causes().collect();
    assert_eq!(
        lost,
        [
            UnresolvedCause::ExecutorGone,
            UnresolvedCause::OwnerRecordGone
        ]
    );
    for cause in lost {
        let row = cause.row();
        assert_eq!(row.act_owed, ActOwed::CheckByHand, "{cause}");
        assert!(!row.retry_helps, "{cause}");
        assert_eq!(row.kind, UnresolvedKind::EffectUnconfirmed, "{cause}");
    }
    // No row pairs the lost outcome with running the reconcile again.
    assert!(
        !cause_rows()
            .any(|row| row.reason == UnresolvedReason::Lost
                && row.act_owed == ActOwed::ReconcileAgain)
    );
}

#[test]
fn a_retry_helps_for_a_reason_only_when_every_cause_of_the_reason_clears() {
    let expected = [
        (UnresolvedReason::Pending, 3, true),
        (UnresolvedReason::Conflict, 2, false),
        (UnresolvedReason::Unavailable, 4, false),
        (UnresolvedReason::Indeterminate, 4, false),
        (UnresolvedReason::Lost, 2, false),
    ];
    assert_eq!(expected.len(), UnresolvedReason::ALL.len());
    for (reason, causes, helps) in expected {
        let of_reason: Vec<UnresolvedCause> = reason.causes().collect();
        assert_eq!(of_reason.len(), causes, "{reason}");
        let every_cause_clears = of_reason.iter().all(|cause| cause.row().retry_helps);
        assert_eq!(every_cause_clears, helps, "{reason}");
        for cause in of_reason {
            assert_eq!(cause.row().reason, reason, "{cause}");
        }
    }
    // One cause of `reconcile_unavailable` clears and three do not, so the
    // reason alone cannot say: the cause does.
    let unavailable: Vec<bool> = UnresolvedReason::Unavailable
        .causes()
        .map(|cause| cause.row().retry_helps)
        .collect();
    assert_eq!(unavailable, [false, true, false, false]);
}

#[test]
fn the_two_kinds_no_cause_builds_are_specified_and_not_producible() {
    assert_eq!(
        words::<UnresolvedKind>(),
        ["effect_unconfirmed", "cleanup_stuck", "obligation_unplaced"]
    );
    assert!(UnresolvedKind::EffectUnconfirmed.is_producible());
    for kind in [
        UnresolvedKind::CleanupStuck,
        UnresolvedKind::ObligationUnplaced,
    ] {
        // Specified: the word is in the closed set and decodes as a word.
        assert_eq!(UnresolvedKind::from_wire(kind.wire()), Some(kind));
        // Not producible: no row yields it, so the constructor cannot.
        assert!(!kind.is_producible(), "{kind}");
        assert!(!cause_rows().any(|row| row.kind == kind), "{kind}");
        // And a body that carries it is refused under every cause.
        for cause in UnresolvedCause::ALL {
            let value = with(built_value(*cause), "/kind", json!(kind.wire()));
            assert_eq!(
                refusal(&value),
                disagrees(BodyMember::Kind, *cause),
                "{kind}"
            );
        }
    }
    for (file, cause) in [
        (
            "refused/kind_cleanup_stuck.json",
            UnresolvedCause::AttemptRunning,
        ),
        (
            "refused/kind_obligation_unplaced.json",
            UnresolvedCause::AttemptRunning,
        ),
    ] {
        assert_eq!(
            refusal(&fixture(file)),
            disagrees(BodyMember::Kind, cause),
            "{file}"
        );
    }
}

#[test]
fn every_closed_set_holds_its_words() {
    assert_eq!(SCHEMA_ID, "hv.work-unresolved/1");
    assert_eq!(
        words::<UnresolvedReason>(),
        [
            "reconcile_pending",
            "reconcile_conflict",
            "reconcile_unavailable",
            "reconcile_indeterminate",
            "reconcile_lost"
        ]
    );
    assert_eq!(
        words::<ActOwed>(),
        ["reconcile_again", "check_by_hand", "name_attempt"]
    );
    let causes: Vec<&str> = TABLE.iter().map(|row| row.0).collect();
    assert_eq!(words::<UnresolvedCause>(), causes);
    assert_eq!(
        words::<BodyMember>(),
        [
            "schema",
            "reference",
            "kind",
            "reason",
            "cause",
            "act_owed",
            "inspect",
            "inspect.action",
            "inspect.reference",
            "retry_helps",
            "served_act"
        ]
    );
}

// The constructor.

#[test]
fn a_built_body_of_every_cause_carries_its_row_and_round_trips() {
    for (cause, reason, kind, retry_helps, act_owed) in TABLE {
        let cause = UnresolvedCause::from_wire(cause).expect("a cause word");
        let inspect = inspect_text(cause);
        for text in [BY_SESSION, BY_OPERATION, BY_ATTEMPT] {
            let body = built(text, cause);
            let expected = json!({
                "schema": SCHEMA_ID,
                "reference": text,
                "kind": kind,
                "reason": reason,
                "cause": cause.wire(),
                "act_owed": act_owed,
                "inspect": { "action": SHOW, "reference": inspect },
                "retry_helps": retry_helps
            });
            let encoded = body.encode().expect("a built body encodes");
            let read: Value = serde_json::from_slice(&encoded).expect("JSON");
            assert_eq!(read, expected, "{cause}");
            // The members stand in the documented order.
            let ordered = format!(
                "{{\"schema\":\"{SCHEMA_ID}\",\
                 \"reference\":\"{text}\",\"kind\":\"{kind}\",\"reason\":\"{reason}\",\
                 \"cause\":\"{cause}\",\"act_owed\":\"{act_owed}\",\
                 \"inspect\":{{\"action\":\"{SHOW}\",\"reference\":\"{inspect}\"}},\
                 \"retry_helps\":{retry_helps}}}"
            );
            assert_eq!(
                String::from_utf8(encoded.clone()).expect("UTF-8"),
                ordered,
                "{cause}"
            );
            assert_eq!(WorkUnresolved::decode(&encoded), Ok(body), "{cause}");
        }
    }
}

#[test]
fn the_constructor_takes_a_registered_action_id_and_nothing_else() {
    let cause = UnresolvedCause::AttemptRunning;
    assert!(by_id(NOT_REGISTERED).is_none());
    assert_eq!(
        WorkUnresolved::new(
            reference(BY_ATTEMPT),
            cause,
            NOT_REGISTERED,
            reference(BY_ATTEMPT)
        ),
        Err(WorkUnresolvedError::ActionNotRegistered {
            member: BodyMember::InspectAction
        })
    );
    let long = format!("command.{}", "a".repeat(ACTION_ID_MAX_BYTES));
    for not_an_id in [
        "",
        "hyper work show",
        "hyper work show session:rk_01KA7WQ3ZT5N8M2V4X6C0B9D1F",
        "/var/lib/hyper/ledger/attempts/record.json",
        "command",
        "Command.Work.Show",
        "work.show",
        long.as_str(),
    ] {
        assert_eq!(
            WorkUnresolved::new(
                reference(BY_ATTEMPT),
                cause,
                not_an_id,
                reference(BY_ATTEMPT)
            ),
            Err(WorkUnresolvedError::NotAnActionId {
                member: BodyMember::InspectAction
            }),
            "{not_an_id:?}"
        );
    }
    // Every ActionId of the registry has the shape a decoded body is held to.
    assert!(COMMANDS.len() > 100);
    for descriptor in COMMANDS {
        assert!(
            descriptor.id.len() <= ACTION_ID_MAX_BYTES,
            "{}",
            descriptor.id
        );
        let inspect = reference(BY_ATTEMPT);
        let body = WorkUnresolved::new(reference(BY_SESSION), cause, descriptor.id, inspect)
            .unwrap_or_else(|error| panic!("{}: {error}", descriptor.id));
        let encoded = body.encode().expect("encodes");
        assert_eq!(
            WorkUnresolved::decode(&encoded),
            Ok(body),
            "{}",
            descriptor.id
        );
    }
}

// The reference.

#[test]
fn a_typed_reference_names_a_session_and_at_most_one_operation_or_attempt() {
    assert_eq!((REFERENCE_MIN_BYTES, REFERENCE_MAX_BYTES), (37, 174));
    assert_eq!(ATTEMPT_ID_MAX_BYTES, 128);
    let operation = OperationId::new(OPERATION).expect("an operation id");
    let attempt = AttemptId(ATTEMPT.to_owned());

    let by_session = WorkReference::for_session(session());
    assert_eq!(by_session.to_string(), BY_SESSION);
    assert_eq!(by_session.to_string().len(), REFERENCE_MIN_BYTES);
    assert_eq!(by_session.target(), None);
    assert_eq!(by_session.session(), &session());

    let by_operation = WorkReference::for_operation(session(), operation.clone());
    assert_eq!(by_operation.to_string(), BY_OPERATION);
    assert_eq!(
        by_operation.target(),
        Some(&ReferenceTarget::Operation(operation))
    );

    let by_attempt = WorkReference::for_attempt(session(), &attempt).expect("an attempt");
    assert_eq!(by_attempt.to_string(), BY_ATTEMPT);
    assert_eq!(
        by_attempt.target(),
        Some(&ReferenceTarget::Attempt(attempt))
    );

    for (text, built) in [
        (BY_SESSION, by_session),
        (BY_OPERATION, by_operation),
        (BY_ATTEMPT, by_attempt),
    ] {
        assert_eq!(WorkReference::parse(text), Ok(built.clone()), "{text}");
        let quoted = serde_json::to_string(&built).expect("encodes");
        assert_eq!(quoted, format!("\"{text}\""));
        let read: WorkReference = serde_json::from_str(&quoted).expect("decodes");
        assert_eq!(read, built);
    }
    assert!(serde_json::from_str::<WorkReference>("\"session:rk_short\"").is_err());
}

#[test]
fn a_typed_reference_takes_its_bound_and_refuses_one_byte_over() {
    let longest = format!("{BY_SESSION}/attempt:{}", "a".repeat(ATTEMPT_ID_MAX_BYTES));
    assert_eq!(longest.len(), REFERENCE_MAX_BYTES);
    assert!(WorkReference::parse(&longest).is_ok());
    let over = format!("{longest}a");
    let too_long = ReferenceError::TooLong {
        max: REFERENCE_MAX_BYTES,
        len: REFERENCE_MAX_BYTES + 1,
    };
    assert_eq!(WorkReference::parse(&over), Err(too_long.clone()));

    // In a body: at the bound it decodes, one byte over it is refused.
    let at_bound = with(
        with(good(), "/reference", json!(longest)),
        "/inspect/reference",
        json!(longest),
    );
    assert!(decode(&at_bound).is_ok());
    let recorded_over = fixture("refused/over_long_reference.json");
    assert_eq!(recorded_over["reference"], json!(over));
    assert_eq!(
        refusal(&recorded_over),
        WorkUnresolvedError::Reference {
            member: BodyMember::Reference,
            error: too_long.clone(),
        }
    );
    let inspect_over = with(good(), "/inspect/reference", json!(over));
    assert_eq!(
        refusal(&inspect_over),
        WorkUnresolvedError::Reference {
            member: BodyMember::InspectReference,
            error: too_long,
        }
    );
    // The attempt id has its own bound when a reference is built from one.
    let long_attempt = AttemptId("a".repeat(ATTEMPT_ID_MAX_BYTES + 1));
    assert_eq!(
        WorkReference::for_attempt(session(), &long_attempt),
        Err(ReferenceError::Attempt(BoundError::TooLong {
            max: ATTEMPT_ID_MAX_BYTES,
            len: ATTEMPT_ID_MAX_BYTES + 1,
        }))
    );
}

#[test]
fn a_text_outside_the_reference_grammar_is_refused_by_its_error() {
    let cases = [
        (String::new(), ReferenceError::Session),
        (
            "hyper work show attempt-7".to_owned(),
            ReferenceError::Session,
        ),
        ("session:rk_short".to_owned(), ReferenceError::Session),
        (
            "session:rk_01ka7wq3zt5n8m2v4x6c0b9d1f".to_owned(),
            ReferenceError::Session,
        ),
        (format!("operation:{OPERATION}"), ReferenceError::Session),
        (format!("{BY_SESSION}/"), ReferenceError::Part),
        (format!("{BY_SESSION}/job:7"), ReferenceError::Part),
        (format!("{BY_SESSION}/attempt:a/b"), ReferenceError::Part),
        (
            format!("{BY_ATTEMPT}/operation:{OPERATION}"),
            ReferenceError::Part,
        ),
        (
            format!("{BY_SESSION}/operation:op-1"),
            ReferenceError::Operation,
        ),
        (
            format!("{BY_OPERATION}/attempt:{ATTEMPT}"),
            ReferenceError::Operation,
        ),
        (
            format!("{BY_SESSION}/attempt:"),
            ReferenceError::Attempt(BoundError::Empty),
        ),
    ];
    for (text, error) in cases {
        assert_eq!(WorkReference::parse(&text), Err(error.clone()), "{text:?}");
        let value = with(good(), "/reference", json!(text));
        assert_eq!(
            refusal(&value),
            WorkUnresolvedError::Reference {
                member: BodyMember::Reference,
                error,
            },
            "{text:?}"
        );
    }
    assert!(matches!(
        WorkReference::parse(&format!("{BY_SESSION}/attempt:a b")),
        Err(ReferenceError::Attempt(BoundError::Alphabet { .. }))
    ));
    assert_eq!(
        WorkReference::for_attempt(session(), &AttemptId("a/b".to_owned())),
        Err(ReferenceError::Part)
    );
}

// The reference of inspect.

#[test]
fn the_table_says_which_targets_the_inspect_reference_of_a_cause_may_have() {
    assert_eq!(words::<TargetKind>(), ["session", "operation", "attempt"]);
    let column: Vec<(&str, Vec<&str>)> = cause_rows()
        .map(|row| {
            let targets = row.inspect_targets.iter().map(|kind| kind.wire()).collect();
            (row.cause.wire(), targets)
        })
        .collect();
    let decided: Vec<(&str, Vec<&str>)> = INSPECT_TARGETS
        .iter()
        .map(|(cause, targets)| (*cause, targets.to_vec()))
        .collect();
    assert_eq!(column, decided);
    // Every cause allows at least one target, and no target twice.
    for row in cause_rows() {
        assert!(!row.inspect_targets.is_empty(), "{}", row.cause);
        let distinct: BTreeSet<TargetKind> = row.inspect_targets.iter().copied().collect();
        assert_eq!(distinct.len(), row.inspect_targets.len(), "{}", row.cause);
    }
    // Only `work_unreachable` allows two.
    let two: Vec<UnresolvedCause> = cause_rows()
        .filter(|row| row.inspect_targets.len() > 1)
        .map(|row| row.cause)
        .collect();
    assert_eq!(two, [UnresolvedCause::WorkUnreachable]);
    assert_eq!(
        UnresolvedCause::WorkUnreachable.row().inspect_targets,
        [TargetKind::Operation, TargetKind::Attempt]
    );
    // The counts by target, taken from the table and from the decided
    // column by program.
    for kind in TargetKind::ALL {
        let in_table = cause_rows()
            .filter(|row| row.inspect_targets.contains(kind))
            .count();
        let in_column = INSPECT_TARGETS
            .iter()
            .filter(|(_, targets)| targets.contains(&kind.wire()))
            .count();
        assert_eq!(in_table, in_column, "{kind}");
        let expected = match kind {
            TargetKind::Session => 1,
            TargetKind::Operation => 7,
            TargetKind::Attempt => 8,
        };
        assert_eq!(in_table, expected, "{kind}");
    }
    // The form of a reference is its target kind.
    for (text, kind) in [
        (BY_SESSION, TargetKind::Session),
        (BY_OPERATION, TargetKind::Operation),
        (BY_ATTEMPT, TargetKind::Attempt),
    ] {
        assert_eq!(reference(text).target_kind(), kind, "{text}");
        assert_eq!(reference_of_kind(kind.wire()), text);
    }
}

#[test]
fn an_inspect_target_the_row_does_not_allow_is_refused_when_built_and_when_decoded() {
    assert_eq!(
        refusal(&fixture("refused/inspect_target_not_allowed.json")),
        WorkUnresolvedError::InspectTargetNotAllowed {
            cause: UnresolvedCause::AttemptRunning,
            target: TargetKind::Operation,
        }
    );
    let journal = refusal(&fixture("refused/inspect_journal_given_operation.json"));
    assert_eq!(
        journal,
        WorkUnresolvedError::InspectTargetNotAllowed {
            cause: UnresolvedCause::EffectJournalUnreadable,
            target: TargetKind::Operation,
        }
    );
    assert_eq!(
        journal.to_string(),
        "work unresolved: the row of cause effect_journal_unreadable allows no \
         inspect.reference of the operation form"
    );
    // Every cause with every form, whatever the body's own reference is.
    for cause in UnresolvedCause::ALL {
        let allowed = decided_targets(*cause);
        for kind in TargetKind::ALL {
            let inspect = reference_of_kind(kind.wire());
            let refused = WorkUnresolvedError::InspectTargetNotAllowed {
                cause: *cause,
                target: *kind,
            };
            for text in [BY_SESSION, BY_OPERATION, BY_ATTEMPT] {
                let built = WorkUnresolved::new(reference(text), *cause, SHOW, reference(inspect));
                let value = with(
                    with(built_value(*cause), "/reference", json!(text)),
                    "/inspect/reference",
                    json!(inspect),
                );
                let decoded = decode(&value);
                if allowed.contains(&kind.wire()) {
                    let body = built.unwrap_or_else(|error| panic!("{cause}: {error}"));
                    assert_eq!(body.inspect().reference(), &reference(inspect));
                    assert_eq!(body.reference(), &reference(text));
                    assert_eq!(decoded, Ok(body), "{cause} with the {kind} form");
                } else {
                    assert_eq!(built, Err(refused.clone()), "{cause}: built");
                    assert_eq!(decoded, Err(refused.clone()), "{cause}: decoded");
                }
            }
        }
    }
}

#[test]
fn an_inspect_reference_of_another_session_is_refused_when_built_and_when_decoded() {
    let recorded = refusal(&fixture("refused/inspect_other_session.json"));
    assert_eq!(recorded, WorkUnresolvedError::InspectOtherSession);
    assert_eq!(
        recorded.to_string(),
        "work unresolved: inspect.reference names another session than reference"
    );
    let elsewhere = BY_ATTEMPT_ELSEWHERE.split_once('/').expect("a part").0;
    for cause in UnresolvedCause::ALL {
        // The same target in another session: allowed by the row, refused
        // for the session.
        let here = inspect_text(*cause);
        let inspect = match here.split_once('/') {
            Some((_, part)) => format!("{elsewhere}/{part}"),
            None => elsewhere.to_owned(),
        };
        assert_eq!(
            reference(&inspect).target_kind(),
            reference(here).target_kind()
        );
        assert_ne!(reference(&inspect).session(), reference(here).session());
        for text in [BY_SESSION, BY_OPERATION, BY_ATTEMPT] {
            assert_eq!(
                WorkUnresolved::new(reference(text), *cause, SHOW, reference(&inspect)),
                Err(WorkUnresolvedError::InspectOtherSession),
                "{cause}: built"
            );
            let value = with(
                with(built_value(*cause), "/reference", json!(text)),
                "/inspect/reference",
                json!(inspect),
            );
            assert_eq!(
                refusal(&value),
                WorkUnresolvedError::InspectOtherSession,
                "{cause}: decoded"
            );
        }
    }
    // The session is judged before the target.
    let both = WorkUnresolved::new(
        reference(BY_ATTEMPT),
        UnresolvedCause::EffectJournalUnreadable,
        SHOW,
        reference(BY_ATTEMPT_ELSEWHERE),
    );
    assert_eq!(both, Err(WorkUnresolvedError::InspectOtherSession));
}

// Refused shapes, each by its typed error.

#[test]
fn the_body_names_its_schema_first_and_refuses_any_other_value() {
    for (file, _, _, _) in RECORDED {
        assert!(
            fixture_text(file).starts_with("{\n  \"schema\": \"hv.work-unresolved/1\",\n"),
            "{file}: schema stands first"
        );
        assert_eq!(recorded(file).schema_id(), SCHEMA_ID, "{file}");
    }
    // The constructor writes it: nobody passes it.
    let encoded = built(BY_SESSION, UnresolvedCause::WorkUndecided)
        .encode()
        .expect("a built body encodes");
    assert!(encoded.starts_with(b"{\"schema\":\"hv.work-unresolved/1\","));

    // A body without it is refused by the member's name.
    let missing = WorkUnresolvedError::MissingMember {
        member: BodyMember::Schema,
    };
    assert_eq!(refusal(&fixture("refused/schema_missing.json")), missing);
    assert_eq!(missing.to_string(), "work unresolved: schema is missing");
    for cause in UnresolvedCause::ALL {
        let value = without(built_value(*cause), "", "schema");
        assert_eq!(refusal(&value), missing, "{cause}");
    }

    // Another version is another body.
    let another = refusal(&fixture("refused/schema_another_version.json"));
    assert_eq!(
        another,
        WorkUnresolvedError::WrongSchema {
            found: Some(name("hv.work-unresolved/2"))
        }
    );
    assert_eq!(
        another.to_string(),
        "work unresolved: schema `hv.work-unresolved/2` is not hv.work-unresolved/1"
    );
    for word in [
        "hv.work-unresolved/2",
        "hv.work-unresolved/0",
        "hv.work-unresolved",
        "hv.session-list/1",
        "hyper.cli",
        "HV.WORK-UNRESOLVED/1",
    ] {
        let value = with(good(), "/schema", json!(word));
        assert_eq!(
            refusal(&value),
            WorkUnresolvedError::WrongSchema {
                found: Some(name(word))
            },
            "{word}"
        );
    }
    // A value that is no short word is refused the same way, whatever its
    // type: an empty or over-long string, a number, null, a boolean, a list
    // or an object.
    let nameless = WorkUnresolvedError::WrongSchema { found: None };
    assert_eq!(
        nameless.to_string(),
        "work unresolved: schema is not hv.work-unresolved/1"
    );
    for other in [
        json!(""),
        json!("w".repeat(65)),
        json!(1),
        json!(-1),
        json!(1.5),
        Value::Null,
        json!(true),
        json!([SCHEMA_ID]),
        json!({ "id": SCHEMA_ID }),
    ] {
        let value = with(good(), "/schema", other.clone());
        assert_eq!(refusal(&value), nameless, "{other}");
    }
    // Given twice, it is refused as every doubled member is.
    let twice = good().to_string().replacen(
        "\"schema\":",
        "\"schema\":\"hv.work-unresolved/1\",\"schema\":",
        1,
    );
    assert_eq!(
        WorkUnresolved::decode(twice.as_bytes()),
        Err(WorkUnresolvedError::DuplicateMember {
            member: BodyMember::Schema
        })
    );
}

#[test]
fn an_unknown_member_is_refused_wherever_it_stands() {
    assert_eq!(
        refusal(&fixture("refused/unknown_member.json")),
        WorkUnresolvedError::UnknownMember {
            name: Some(name("note"))
        }
    );
    for (pointer, member) in [
        ("", "word"),
        ("", "version"),
        ("", "inspect.action"),
        ("", "action"),
        ("/inspect", "path"),
        ("/inspect", "argv"),
        ("/inspect", "kind"),
    ] {
        let value = adding(good(), pointer, member, json!("x"));
        assert_eq!(
            refusal(&value),
            WorkUnresolvedError::UnknownMember {
                name: Some(name(member))
            },
            "{pointer:?} with {member}"
        );
    }
    // A name over the short name bound is refused and not kept.
    let long = "n".repeat(65);
    assert_eq!(
        refusal(&adding(good(), "", &long, json!(true))),
        WorkUnresolvedError::UnknownMember { name: None }
    );
    // Whatever an unknown member holds, it is refused the same way.
    let nested = adding(good(), "", "extra", json!({ "deep": [1, { "x": null }] }));
    assert_eq!(
        refusal(&nested),
        WorkUnresolvedError::UnknownMember {
            name: Some(name("extra"))
        }
    );
}

#[test]
fn an_unknown_word_is_refused_in_every_closed_member() {
    let recorded = [
        ("refused/unknown_kind_word.json", BodyMember::Kind),
        ("refused/unknown_reason_word.json", BodyMember::Reason),
        ("refused/unknown_cause_word.json", BodyMember::Cause),
        ("refused/unknown_act_word.json", BodyMember::ActOwed),
    ];
    for (file, member) in recorded {
        assert_eq!(
            refusal(&fixture(file)),
            WorkUnresolvedError::UnknownWord { member },
            "{file}"
        );
    }
    let long = "w".repeat(300);
    for (pointer, member) in [
        ("/kind", BodyMember::Kind),
        ("/reason", BodyMember::Reason),
        ("/cause", BodyMember::Cause),
        ("/act_owed", BodyMember::ActOwed),
    ] {
        for word in ["maybe", "", "Reconcile_Pending", "pending", long.as_str()] {
            let value = with(good(), pointer, json!(word));
            assert_eq!(
                refusal(&value),
                WorkUnresolvedError::UnknownWord { member },
                "{pointer}: {word:?}"
            );
        }
    }
    // A word of one set is no word of another.
    let value = with(good(), "/reason", json!("attempt_running"));
    assert_eq!(
        refusal(&value),
        WorkUnresolvedError::UnknownWord {
            member: BodyMember::Reason
        }
    );
}

#[test]
fn a_cause_under_another_reason_is_refused() {
    assert_eq!(
        refusal(&fixture("refused/cause_under_wrong_reason.json")),
        disagrees(BodyMember::Reason, UnresolvedCause::AttemptRunning)
    );
    for cause in UnresolvedCause::ALL {
        let row = cause.row();
        for reason in UnresolvedReason::ALL {
            if *reason == row.reason {
                continue;
            }
            let value = with(built_value(*cause), "/reason", json!(reason.wire()));
            let expected =
                if *reason == UnresolvedReason::Lost && row.act_owed == ActOwed::ReconcileAgain {
                    WorkUnresolvedError::LostWithReconcileAgain
                } else {
                    disagrees(BodyMember::Reason, *cause)
                };
            assert_eq!(refusal(&value), expected, "{cause} under {reason}");
        }
    }
}

#[test]
fn a_body_whose_retry_helps_disagrees_with_its_cause_is_refused_by_name() {
    let recorded = refusal(&fixture("refused/retry_helps_disagrees.json"));
    assert_eq!(
        recorded,
        disagrees(
            BodyMember::RetryHelps,
            UnresolvedCause::OwnerNamesAnotherEffect
        )
    );
    assert_eq!(
        recorded.to_string(),
        "work unresolved: retry_helps disagrees with the row of cause owner_names_another_effect"
    );
    for cause in UnresolvedCause::ALL {
        let flipped = !cause.row().retry_helps;
        let value = with(built_value(*cause), "/retry_helps", json!(flipped));
        assert_eq!(
            refusal(&value),
            disagrees(BodyMember::RetryHelps, *cause),
            "{cause}"
        );
    }
}

#[test]
fn an_act_owed_that_disagrees_with_its_cause_is_refused() {
    assert_eq!(
        refusal(&fixture("refused/act_owed_disagrees.json")),
        disagrees(BodyMember::ActOwed, UnresolvedCause::WorkCannotSay)
    );
    for cause in UnresolvedCause::ALL {
        let row = cause.row();
        for act in ActOwed::ALL {
            if *act == row.act_owed {
                continue;
            }
            let value = with(built_value(*cause), "/act_owed", json!(act.wire()));
            let expected =
                if row.reason == UnresolvedReason::Lost && *act == ActOwed::ReconcileAgain {
                    WorkUnresolvedError::LostWithReconcileAgain
                } else {
                    disagrees(BodyMember::ActOwed, *cause)
                };
            assert_eq!(refusal(&value), expected, "{cause} with {act}");
        }
    }
}

#[test]
fn reconcile_lost_is_never_paired_with_reconcile_again() {
    assert_eq!(
        refusal(&fixture("refused/lost_with_reconcile_again.json")),
        WorkUnresolvedError::LostWithReconcileAgain
    );
    // Under every cause, whatever the other members say.
    for cause in UnresolvedCause::ALL {
        let value = with(
            with(built_value(*cause), "/reason", json!("reconcile_lost")),
            "/act_owed",
            json!("reconcile_again"),
        );
        assert_eq!(
            refusal(&value),
            WorkUnresolvedError::LostWithReconcileAgain,
            "{cause}"
        );
    }
}

#[test]
fn a_kind_other_than_the_row_of_the_cause_is_refused() {
    for cause in UnresolvedCause::ALL {
        for kind in UnresolvedKind::ALL {
            if *kind == cause.row().kind {
                continue;
            }
            let value = with(built_value(*cause), "/kind", json!(kind.wire()));
            assert_eq!(
                refusal(&value),
                disagrees(BodyMember::Kind, *cause),
                "{cause} as {kind}"
            );
        }
    }
}

#[test]
fn served_act_is_absent_or_an_action_id_and_never_null() {
    assert_eq!(
        refusal(&fixture("refused/served_act_null.json")),
        WorkUnresolvedError::NullServedAct
    );
    for (file, _, _, _) in RECORDED {
        assert_eq!(recorded(file).served_act(), None, "{file}: absent");
        let null = adding(fixture(file), "", "served_act", Value::Null);
        assert_eq!(refusal(&null), WorkUnresolvedError::NullServedAct, "{file}");
    }
    // A present ActionId decodes, stands last, and equals the built body.
    let value = adding(good(), "", "served_act", json!(SHOW));
    let decoded = decode(&value).expect("a served act");
    assert_eq!(decoded.served_act(), Some(SHOW));
    let built = built(BY_ATTEMPT, UnresolvedCause::AttemptRunning)
        .with_served_act(SHOW)
        .expect("a registered ActionId");
    assert_eq!(decoded, built);
    assert!(pretty(&decoded).ends_with("\"served_act\": \"command.work.show\"\n}\n"));
    // A decoded ActionId need not be in this build's registry; a built one is.
    let newer = adding(good(), "", "served_act", json!(NOT_REGISTERED));
    assert_eq!(
        decode(&newer).expect("well formed").served_act(),
        Some(NOT_REGISTERED)
    );
    assert_eq!(
        built.clone().with_served_act(NOT_REGISTERED),
        Err(WorkUnresolvedError::ActionNotRegistered {
            member: BodyMember::ServedAct
        })
    );
    for not_an_id in ["hyper work settle", "/usr/bin/hyper", ""] {
        let value = adding(good(), "", "served_act", json!(not_an_id));
        assert_eq!(
            refusal(&value),
            WorkUnresolvedError::NotAnActionId {
                member: BodyMember::ServedAct
            },
            "{not_an_id:?}"
        );
        assert_eq!(
            built.clone().with_served_act(not_an_id),
            Err(WorkUnresolvedError::NotAnActionId {
                member: BodyMember::ServedAct
            }),
            "{not_an_id:?}"
        );
    }
}

#[test]
fn a_body_that_drops_act_owed_is_refused_by_name() {
    let recorded = refusal(&fixture("refused/missing_act_owed.json"));
    assert_eq!(
        recorded,
        WorkUnresolvedError::MissingMember {
            member: BodyMember::ActOwed
        }
    );
    assert_eq!(recorded.to_string(), "work unresolved: act_owed is missing");
    for cause in UnresolvedCause::ALL {
        let value = without(built_value(*cause), "", "act_owed");
        assert_eq!(
            refusal(&value),
            WorkUnresolvedError::MissingMember {
                member: BodyMember::ActOwed
            },
            "{cause}"
        );
    }
}

#[test]
fn every_required_member_is_required() {
    let members = [
        ("", "reference", BodyMember::Reference),
        ("", "kind", BodyMember::Kind),
        ("", "reason", BodyMember::Reason),
        ("", "cause", BodyMember::Cause),
        ("", "act_owed", BodyMember::ActOwed),
        ("", "inspect", BodyMember::Inspect),
        ("", "retry_helps", BodyMember::RetryHelps),
        ("/inspect", "action", BodyMember::InspectAction),
        ("/inspect", "reference", BodyMember::InspectReference),
    ];
    for (pointer, name, member) in members {
        let absent = without(good(), pointer, name);
        assert_eq!(
            refusal(&absent),
            WorkUnresolvedError::MissingMember { member },
            "{member}"
        );
        // A required member is never null either.
        let null = with(good(), &format!("{pointer}/{name}"), Value::Null);
        assert!(
            matches!(refusal(&null), WorkUnresolvedError::Decode { .. }),
            "{member}: null"
        );
    }
    assert_eq!(
        refusal(&json!({})),
        WorkUnresolvedError::MissingMember {
            member: BodyMember::Schema
        }
    );
}

#[test]
fn inspect_is_an_action_id_with_the_reference_never_a_command_line_or_a_path() {
    assert_eq!(
        refusal(&fixture("refused/inspect_command_line.json")),
        WorkUnresolvedError::NotAnActionId {
            member: BodyMember::InspectAction
        }
    );
    for not_an_id in [
        "hyper work show",
        "/var/lib/hyper/ledger/attempts/record.json",
        "ledger/attempts/record.json",
        "work.show",
        "",
    ] {
        let value = with(good(), "/inspect/action", json!(not_an_id));
        assert_eq!(
            refusal(&value),
            WorkUnresolvedError::NotAnActionId {
                member: BodyMember::InspectAction
            },
            "{not_an_id:?}"
        );
    }
    // A well-formed ActionId that this build does not know still decodes.
    let newer = with(good(), "/inspect/action", json!(NOT_REGISTERED));
    let decoded = decode(&newer).expect("well formed");
    assert_eq!(decoded.inspect().action(), NOT_REGISTERED);
    assert!(!decoded.inspect().is_registered());
    // Inspect is an object: a bare string is no inspect.
    let bare = with(good(), "/inspect", json!(SHOW));
    assert!(matches!(refusal(&bare), WorkUnresolvedError::Decode { .. }));
}

#[test]
fn a_member_given_twice_an_array_and_other_shapes_are_refused() {
    let compact = good().to_string();
    for (member, key) in [
        (BodyMember::Kind, "\"kind\":"),
        (BodyMember::RetryHelps, "\"retry_helps\":"),
        (BodyMember::Inspect, "\"inspect\":"),
    ] {
        let twice = compact.replacen(key, &format!("{key}null,{key}"), 1);
        assert_ne!(twice, compact, "{member}");
        // The first value is read before the second is met.
        assert!(
            matches!(
                WorkUnresolved::decode(twice.as_bytes()),
                Err(WorkUnresolvedError::Decode { .. })
            ),
            "{member}: null then a value"
        );
    }
    let twice = compact.replacen("\"kind\":", "\"kind\":\"effect_unconfirmed\",\"kind\":", 1);
    assert_eq!(
        WorkUnresolved::decode(twice.as_bytes()),
        Err(WorkUnresolvedError::DuplicateMember {
            member: BodyMember::Kind
        })
    );
    let twice = compact.replacen(
        "\"action\":",
        "\"action\":\"command.work.show\",\"action\":",
        1,
    );
    assert_eq!(
        WorkUnresolved::decode(twice.as_bytes()),
        Err(WorkUnresolvedError::DuplicateMember {
            member: BodyMember::InspectAction
        })
    );
    // A body is one object: its members written as an array are refused.
    let array = json!([
        BY_ATTEMPT,
        "effect_unconfirmed",
        "reconcile_pending",
        "attempt_running",
        "reconcile_again",
        { "action": SHOW, "reference": BY_ATTEMPT },
        true
    ]);
    assert!(matches!(
        refusal(&array),
        WorkUnresolvedError::Decode { .. }
    ));
    let inspect_array = with(good(), "/inspect", json!([SHOW, BY_ATTEMPT]));
    assert!(matches!(
        refusal(&inspect_array),
        WorkUnresolvedError::Decode { .. }
    ));
    for not_a_body in ["", "null", "\"reconcile_pending\"", "{", "{} {}"] {
        assert!(
            matches!(
                WorkUnresolved::decode(not_a_body.as_bytes()),
                Err(WorkUnresolvedError::Decode { .. })
            ),
            "{not_a_body:?}"
        );
    }
    // `retry_helps` is a boolean, never a word or a number.
    for value in [json!("true"), json!(1)] {
        let wrong = with(good(), "/retry_helps", value);
        assert!(matches!(
            refusal(&wrong),
            WorkUnresolvedError::Decode { .. }
        ));
    }
}

#[test]
fn the_serde_decoder_refuses_what_decode_refuses() {
    for file in [
        "refused/unknown_member.json",
        "refused/unknown_kind_word.json",
        "refused/unknown_reason_word.json",
        "refused/unknown_cause_word.json",
        "refused/unknown_act_word.json",
        "refused/cause_under_wrong_reason.json",
        "refused/retry_helps_disagrees.json",
        "refused/act_owed_disagrees.json",
        "refused/served_act_null.json",
        "refused/missing_act_owed.json",
        "refused/over_long_reference.json",
        "refused/kind_cleanup_stuck.json",
        "refused/kind_obligation_unplaced.json",
        "refused/lost_with_reconcile_again.json",
        "refused/inspect_command_line.json",
        "refused/inspect_other_session.json",
        "refused/inspect_target_not_allowed.json",
        "refused/inspect_journal_given_operation.json",
        "refused/schema_missing.json",
        "refused/schema_another_version.json",
    ] {
        let text = fixture_text(file);
        let typed = match WorkUnresolved::decode(text.as_bytes()) {
            Err(error) => error,
            Ok(body) => panic!("{file}: expected a refusal, found {body:?}"),
        };
        let by_serde = serde_json::from_str::<WorkUnresolved>(&text)
            .expect_err("the serde decoder refuses it too")
            .to_string();
        assert!(
            by_serde.starts_with(&typed.to_string()),
            "{file}: {by_serde}"
        );
    }
}

// Bounds.

#[test]
fn the_largest_body_stays_under_the_body_bound() {
    assert_eq!((BODY_MAX_BYTES, ACTION_ID_MAX_BYTES), (4096, 64));
    let longest = format!("{BY_SESSION}/attempt:{}", "a".repeat(ATTEMPT_ID_MAX_BYTES));
    let action = format!("command.{}", "a".repeat(ACTION_ID_MAX_BYTES - 8));
    assert_eq!(action.len(), ACTION_ID_MAX_BYTES);
    // For each cause, the largest body: every string at its bound, and the
    // longest inspect reference that the cause's row allows.
    let mut sizes: Vec<(usize, UnresolvedCause)> = Vec::new();
    for (cause, reason, kind, retry_helps, act_owed) in TABLE {
        let targets = decided_targets(UnresolvedCause::from_wire(cause).expect("a cause"));
        let inspect = if targets.contains(&"attempt") {
            longest.as_str()
        } else if targets.contains(&"operation") {
            BY_OPERATION
        } else {
            BY_SESSION
        };
        let value = json!({
            "schema": SCHEMA_ID,
            "reference": longest,
            "kind": kind,
            "reason": reason,
            "cause": cause,
            "act_owed": act_owed,
            "inspect": { "action": action, "reference": inspect },
            "retry_helps": retry_helps,
            "served_act": action
        });
        let body = decode(&value).unwrap_or_else(|error| panic!("{cause}: {error}"));
        let encoded = body.encode().expect("the body encodes");
        assert!(pretty(&body).len() <= BODY_MAX_BYTES, "{cause}");
        sizes.push((encoded.len(), body.cause()));
    }
    let largest = sizes.iter().copied().max().expect("fifteen bodies");
    assert_eq!(
        largest,
        (727, UnresolvedCause::OwnerRecordNotAnOutcome),
        "the documented size of the largest body"
    );
    assert!(largest.0 <= BODY_MAX_BYTES / 4 && largest.0 > BODY_MAX_BYTES / 8);
    let value = with(
        with(good(), "/reference", json!(longest)),
        "/inspect/reference",
        json!(longest),
    );
    assert!(decode(&value).is_ok());
    // One byte more in an ActionId is no ActionId.
    let over = with(value, "/inspect/action", json!(format!("{action}a")));
    assert_eq!(
        refusal(&over),
        WorkUnresolvedError::NotAnActionId {
            member: BodyMember::InspectAction
        }
    );
    // One byte over the body bound is refused before anything is parsed.
    let padded = vec![b' '; BODY_MAX_BYTES + 1];
    assert_eq!(
        WorkUnresolved::decode(&padded),
        Err(WorkUnresolvedError::TooLarge {
            max: BODY_MAX_BYTES,
            len: BODY_MAX_BYTES + 1,
        })
    );
}

// The envelope.

#[test]
fn the_body_rides_in_the_data_of_the_command_envelope() {
    let identity = || CliIdentity::new("0.7.0", None).expect("an identity");
    for (file, _, _, _) in RECORDED {
        let body = recorded(file);
        let reason = body.reason();
        let envelope = if reason.is_refusal() {
            // A refusal: the reason is the envelope's `error.kind`.
            let error = CliError::new(reason.wire(), "Not confirmed.").expect("a kind");
            CliEnvelope::error(RECONCILE, error, identity())
                .expect("a registered command")
                .with_data(body.clone())
        } else {
            // The lost outcome: a success with the same body.
            CliEnvelope::ok(RECONCILE, Some(body.clone()), identity())
                .expect("a registered command")
        };
        let mut line = Vec::new();
        envelope.write_line(&mut line).expect("writes");
        let read = CliEnvelope::<WorkUnresolved>::from_json(&line).expect("decodes");
        assert_eq!(read.data(), Some(&body), "{file}");
        assert_eq!(read.is_ok(), !reason.is_refusal(), "{file}");
        let kind = if reason.is_refusal() {
            Some(reason.wire())
        } else {
            None
        };
        assert_eq!(read.error_detail().map(CliError::kind), kind, "{file}");
        // An envelope whose body disagrees with the table does not decode.
        let mut planted: Value = serde_json::from_slice(&line).expect("JSON");
        let flipped = !body.retry_helps();
        *at(&mut planted, "/data/retry_helps") = json!(flipped);
        assert!(
            matches!(
                CliEnvelope::<WorkUnresolved>::from_json(planted.to_string().as_bytes()),
                Err(CliOutputError::Json(_))
            ),
            "{file}"
        );
    }
}

// The schema export.

fn export_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("schema")
        .join(schema::EXPORT_DIR)
}

/// Every file the export must hold, with its exact bytes.
fn expected() -> BTreeMap<String, String> {
    schema::documents()
        .into_iter()
        .map(|(name, document)| (name, render(&document)))
        .collect()
}

fn write_all(dir: &Path, files: &BTreeMap<String, String>) {
    fs::create_dir_all(dir).expect("create the export directory");
    for (name, text) in files {
        fs::write(dir.join(name), text).expect("write a schema file");
    }
}

/// The checked-in export is exactly what the types render: a missing, a
/// differing or a stale extra file fails. `HV_SCHEMA_BLESS=1` rewrites the
/// folder; `HV_SCHEMA_OUT=<dir>` also writes a copy under
/// `<dir>/work-unresolved/` (a managed job's artifact).
#[test]
fn checked_in_export_matches_the_generated_documents() {
    let dir = export_dir();
    let files = expected();
    assert_eq!(files.len(), 1, "the body");
    let differed = files
        .iter()
        .any(|(name, text)| fs::read_to_string(dir.join(name)).ok().as_ref() != Some(text));
    let bless = std::env::var_os("HV_SCHEMA_BLESS").is_some();
    eprintln!(
        "work unresolved schema export: mode={} differed={differed}",
        if bless { "bless" } else { "check" }
    );
    if bless {
        if dir.exists() {
            for entry in fs::read_dir(&dir).expect("read the export directory") {
                let path = entry.expect("entry").path();
                let name = path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .unwrap_or_default();
                if !files.contains_key(name) {
                    fs::remove_file(&path).expect("remove a stale file");
                }
            }
        }
        write_all(&dir, &files);
    }
    if let Some(out) = std::env::var_os("HV_SCHEMA_OUT") {
        write_all(&Path::new(&out).join(schema::EXPORT_DIR), &files);
    }

    let mut problems = Vec::new();
    for (name, text) in &files {
        match fs::read_to_string(dir.join(name)) {
            Ok(found) if found == *text => {}
            Ok(_) => problems.push(format!("{name}: differs from the generated document")),
            Err(_) => problems.push(format!("{name}: missing")),
        }
    }
    let entries = fs::read_dir(&dir).map(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| entry.file_name().into_string().ok())
            .collect::<Vec<_>>()
    });
    for name in entries.unwrap_or_default() {
        if !files.contains_key(&name) {
            problems.push(format!("{name}: stale extra file"));
        }
    }
    assert!(
        problems.is_empty(),
        "schema export drift (bless with HV_SCHEMA_BLESS=1 in a managed job):\n{}",
        problems.join("\n")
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

/// What in `schema` is outside the subset, unbounded or not strict.
fn subset_problems(schema: &Value, path: &str, problems: &mut Vec<String>) {
    let Value::Object(map) = schema else {
        problems.push(format!("{path}: not an object"));
        return;
    };
    for key in map.keys() {
        if !ALLOWED.contains(&key.as_str()) {
            problems.push(format!("{path}: keyword `{key}`"));
        }
    }
    let kind = map.get("type").and_then(Value::as_str);
    let free_text = !map.contains_key("const") && !map.contains_key("enum");
    if kind == Some("string") && free_text {
        let bytes = map.get("x-lanes-max-bytes").and_then(Value::as_u64);
        let longest = map.get("maxLength").and_then(Value::as_u64);
        let bounded = bytes.is_some_and(|bytes| bytes > 0) && longest == bytes;
        if !bounded || !map.contains_key("x-lanes-alphabet") {
            problems.push(format!("{path}: a string with no byte bound or alphabet"));
        }
    }
    if kind == Some("array") && map.get("maxItems").and_then(Value::as_u64).is_none() {
        problems.push(format!("{path}: an array with no item bound"));
    }
    if kind == Some("object") && map.get("additionalProperties") != Some(&Value::Bool(false)) {
        problems.push(format!("{path}: an object that takes unknown members"));
    }
    if let Some(Value::Object(members)) = map.get("properties") {
        for (name, member) in members {
            subset_problems(member, &format!("{path}.{name}"), problems);
        }
    }
    if let Some(Value::Array(options)) = map.get("oneOf") {
        for (index, option) in options.iter().enumerate() {
            subset_problems(option, &format!("{path}|{index}"), problems);
        }
    }
    if let Some(items) = map.get("items") {
        subset_problems(items, &format!("{path}[]"), problems);
    }
}

/// The first way `instance` breaks `schema`, for the keywords the export
/// uses. Lengths are bytes, as the decoder counts them.
fn schema_problem(schema: &Value, instance: &Value, path: &str) -> Option<String> {
    if let Some(options) = schema.get("oneOf").and_then(Value::as_array) {
        let matching = options
            .iter()
            .filter(|option| schema_problem(option, instance, path).is_none())
            .count();
        if matching != 1 {
            return Some(format!("{path}: {matching} alternatives match"));
        }
    }
    if let Some(constant) = schema.get("const")
        && constant != instance
    {
        return Some(format!("{path}: not the constant {constant}"));
    }
    if let Some(words) = schema.get("enum").and_then(Value::as_array)
        && !words.contains(instance)
    {
        return Some(format!("{path}: {instance} is not a word of the set"));
    }
    if let Some(kind) = schema.get("type").and_then(Value::as_str) {
        let matches = match kind {
            "object" => instance.is_object(),
            "array" => instance.is_array(),
            "string" => instance.is_string(),
            "boolean" => instance.is_boolean(),
            "null" => instance.is_null(),
            "integer" => instance.is_u64(),
            _ => false,
        };
        if !matches {
            return Some(format!("{path}: not {kind}"));
        }
    }
    let bound = |keyword: &str| schema.get(keyword).and_then(Value::as_u64);
    if let Some(text) = instance.as_str() {
        let len = text.len() as u64;
        if bound("minLength").is_some_and(|min| len < min)
            || bound("maxLength").is_some_and(|max| len > max)
        {
            return Some(format!("{path}: {len} bytes"));
        }
    }
    if let Some(members) = instance.as_object() {
        let required = schema.get("required").and_then(Value::as_array);
        for name in required.into_iter().flatten().filter_map(Value::as_str) {
            if !members.contains_key(name) {
                return Some(format!("{path}: no member {name}"));
            }
        }
        let properties = schema.get("properties").and_then(Value::as_object);
        let strict = schema.get("additionalProperties") == Some(&Value::Bool(false));
        for (name, member) in members {
            match properties.and_then(|known| known.get(name)) {
                Some(member_schema) => {
                    let problem = schema_problem(member_schema, member, &format!("{path}/{name}"));
                    if problem.is_some() {
                        return problem;
                    }
                }
                None if strict => return Some(format!("{path}: unknown member {name}")),
                None => {}
            }
        }
    }
    None
}

/// Whether `reference` matches `pattern`, for the three shapes of pattern
/// the export writes for an inspect reference: a session alone, a session
/// and one part of a named kind, or either.
fn pattern_allows(pattern: &str, reference: &str) -> bool {
    let one_part = pattern
        .strip_prefix("^session:[^/]+/(")
        .and_then(|rest| rest.strip_suffix("):[^/]+$"));
    let optional_part = pattern
        .strip_prefix("^session:[^/]+(/(")
        .and_then(|rest| rest.strip_suffix("):[^/]+)?$"));
    let (alone, kinds): (bool, Vec<&str>) = match (pattern, one_part, optional_part) {
        ("^session:[^/]+$", _, _) => (true, Vec::new()),
        (_, Some(kinds), _) => (false, kinds.split('|').collect()),
        (_, _, Some(kinds)) => (true, kinds.split('|').collect()),
        _ => panic!("a pattern shape this test does not read: {pattern}"),
    };
    let Some(rest) = reference.strip_prefix("session:") else {
        return false;
    };
    match rest.split_once('/') {
        None => alone && !rest.is_empty(),
        Some((session, part)) => match part.split_once(':') {
            Some((kind, id)) => {
                !session.is_empty() && kinds.contains(&kind) && !id.is_empty() && !id.contains('/')
            }
            None => false,
        },
    }
}

/// Whether the alternative of the body's cause, in the exported `schema`,
/// allows the body's inspect reference.
fn export_allows_inspect(schema: &Value, body: &Value) -> bool {
    let alternative = schema["oneOf"]
        .as_array()
        .expect("the table")
        .iter()
        .find(|alternative| alternative["properties"]["cause"]["const"] == body["cause"])
        .unwrap_or_else(|| panic!("no alternative for {}", body["cause"]));
    let pattern = alternative["properties"]["inspect"]["properties"]["reference"]["pattern"]
        .as_str()
        .expect("a pattern");
    let reference = body["inspect"]["reference"].as_str().expect("a reference");
    pattern_allows(pattern, reference)
}

/// The exported schema of the body.
fn body_schema() -> Value {
    let mut documents = schema::documents();
    assert_eq!(documents.len(), 1);
    documents.remove(0).1
}

#[test]
fn the_export_names_its_dialect_bounds_every_string_and_states_the_table() {
    let documents = schema::documents();
    let names: Vec<&str> = documents.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["work_unresolved.schema.json"]);
    let (name, document) = &documents[0];
    assert_eq!(document["$id"], json!(name));
    assert_eq!(document["$schema"], json!(DIALECT));
    assert!(
        document["title"]
            .as_str()
            .is_some_and(|title| title.contains(SCHEMA_ID))
    );
    let mut problems = Vec::new();
    subset_problems(document, "$", &mut problems);
    assert!(problems.is_empty(), "{problems:?}");

    let properties = &document["properties"];
    assert_eq!(
        properties["reference"]["maxLength"],
        json!(REFERENCE_MAX_BYTES)
    );
    assert_eq!(
        properties["inspect"]["properties"]["action"]["maxLength"],
        json!(ACTION_ID_MAX_BYTES)
    );
    assert_eq!(
        properties["kind"]["enum"],
        json!(words::<UnresolvedKind>()),
        "the export names the three kinds"
    );
    assert_eq!(
        document["required"],
        json!([
            "schema",
            "reference",
            "kind",
            "reason",
            "cause",
            "act_owed",
            "inspect",
            "retry_helps"
        ]),
        "served_act is optional"
    );
    assert_eq!(properties["schema"]["const"], json!(SCHEMA_ID));
    // One alternative for each cause, holding the row of the decided table.
    let alternatives = document["oneOf"].as_array().expect("the table");
    assert_eq!(alternatives.len(), TABLE.len());
    for (alternative, (cause, reason, kind, retry_helps, act_owed)) in
        alternatives.iter().zip(TABLE)
    {
        let fixed = &alternative["properties"];
        assert_eq!(fixed["cause"]["const"], json!(cause));
        assert_eq!(fixed["reason"]["const"], json!(reason), "{cause}");
        assert_eq!(fixed["kind"]["const"], json!(kind), "{cause}");
        assert_eq!(fixed["retry_helps"]["const"], json!(retry_helps), "{cause}");
        assert_eq!(fixed["act_owed"]["const"], json!(act_owed), "{cause}");
    }
    // Each alternative states the targets of its inspect reference.
    for (alternative, (cause, targets)) in alternatives.iter().zip(INSPECT_TARGETS) {
        assert_eq!(alternative["properties"]["cause"]["const"], json!(cause));
        let expected = if targets == ["session"] {
            "^session:[^/]+$".to_owned()
        } else {
            format!("^session:[^/]+/({}):[^/]+$", targets.join("|"))
        };
        assert_eq!(
            alternative["properties"]["inspect"]["properties"]["reference"]["pattern"],
            json!(expected),
            "{cause}"
        );
    }
    assert!(pattern_allows("^session:[^/]+$", BY_SESSION));
    assert!(!pattern_allows("^session:[^/]+$", BY_ATTEMPT));
    assert!(pattern_allows(
        "^session:[^/]+/(attempt):[^/]+$",
        BY_ATTEMPT
    ));
    assert!(!pattern_allows(
        "^session:[^/]+/(attempt):[^/]+$",
        BY_OPERATION
    ));
    assert!(!pattern_allows(
        "^session:[^/]+/(attempt):[^/]+$",
        BY_SESSION
    ));
    assert!(pattern_allows(
        "^session:[^/]+(/(operation):[^/]+)?$",
        BY_SESSION
    ));
    // A planted unbounded string and an open object are each caught.
    let planted = json!({
        "type": "object",
        "properties": { "note": { "type": "string" } }
    });
    let mut problems = Vec::new();
    subset_problems(&planted, "$", &mut problems);
    assert_eq!(problems.len(), 2, "{problems:?}");
}

#[test]
fn every_recorded_and_every_built_body_validates_against_the_export() {
    let schema = body_schema();
    for (file, _, _, _) in RECORDED {
        assert_eq!(schema_problem(&schema, &fixture(file), "$"), None, "{file}");
    }
    for cause in UnresolvedCause::ALL {
        assert_eq!(
            schema_problem(&schema, &built_value(*cause), "$"),
            None,
            "{cause}"
        );
    }
    let served = adding(good(), "", "served_act", json!(SHOW));
    assert_eq!(schema_problem(&schema, &served, "$"), None);
}

#[test]
fn the_export_refuses_what_the_decoder_refuses() {
    let schema = body_schema();
    let mut refused: Vec<Value> = [
        "refused/unknown_member.json",
        "refused/unknown_kind_word.json",
        "refused/unknown_reason_word.json",
        "refused/unknown_cause_word.json",
        "refused/unknown_act_word.json",
        "refused/cause_under_wrong_reason.json",
        "refused/retry_helps_disagrees.json",
        "refused/act_owed_disagrees.json",
        "refused/served_act_null.json",
        "refused/missing_act_owed.json",
        "refused/over_long_reference.json",
        "refused/kind_cleanup_stuck.json",
        "refused/kind_obligation_unplaced.json",
        "refused/lost_with_reconcile_again.json",
        "refused/inspect_command_line.json",
        "refused/schema_missing.json",
        "refused/schema_another_version.json",
    ]
    .into_iter()
    .map(fixture)
    .collect();
    refused.extend([
        adding(good(), "/inspect", "path", json!("/var/x")),
        without(good(), "/inspect", "reference"),
        without(good(), "", "retry_helps"),
        with(good(), "/retry_helps", json!("true")),
        with(good(), "/inspect", json!(SHOW)),
        with(good(), "/reference", json!("session:rk_short")),
    ]);
    for cause in UnresolvedCause::ALL {
        let flipped = !cause.row().retry_helps;
        refused.push(with(built_value(*cause), "/retry_helps", json!(flipped)));
    }
    for (index, value) in refused.iter().enumerate() {
        assert!(decode(value).is_err(), "case {index}: the decoder");
        assert!(
            schema_problem(&schema, value, "$").is_some(),
            "case {index}: the export"
        );
    }
    // The target of the inspect reference is stated as a pattern in the
    // alternative of the cause. `schema_problem` reads no pattern, so the
    // pattern is read here.
    for file in [
        "refused/inspect_target_not_allowed.json",
        "refused/inspect_journal_given_operation.json",
    ] {
        let value = fixture(file);
        assert!(decode(&value).is_err(), "{file}: the decoder");
        assert!(
            !export_allows_inspect(&schema, &value),
            "{file}: the export"
        );
    }
    for (file, _, _, _) in RECORDED {
        assert!(export_allows_inspect(&schema, &fixture(file)), "{file}");
    }
    for cause in UnresolvedCause::ALL {
        for kind in TargetKind::ALL {
            let inspect = reference_of_kind(kind.wire());
            let value = with(built_value(*cause), "/inspect/reference", json!(inspect));
            assert_eq!(
                export_allows_inspect(&schema, &value),
                decode(&value).is_ok(),
                "{cause} with the {kind} form"
            );
        }
    }
    // One rule is the decoder's only: the inspect reference names the
    // session of the body's reference.
    let elsewhere = fixture("refused/inspect_other_session.json");
    assert_eq!(
        refusal(&elsewhere),
        WorkUnresolvedError::InspectOtherSession
    );
    assert_eq!(schema_problem(&schema, &elsewhere, "$"), None);
    assert!(export_allows_inspect(&schema, &elsewhere));
}
