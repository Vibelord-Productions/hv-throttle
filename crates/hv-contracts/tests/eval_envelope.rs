//! The trial evidence envelope (VIBE-2084's Harbor adapter, VIBE-3730): the
//! two made-up fixtures decode, pass the envelope's own rules and encode
//! back to the same document; every optional member has one spelling of
//! "none" (absence); unknown members are refused; and each rule of
//! `TrialEnvelope::check` refuses its case by name, beside the case it
//! admits.

use hv_contracts::eval::{EnvelopeField, EnvelopeRefusal, Trajectory, TrialEnvelope, TrialStop};
use hv_contracts::ident::{Id, LIST_MAX};
use hv_contracts::model::WireEnum;
use serde_json::{Value, json};

const FINISHED: &str = include_str!("fixtures/eval_envelope/finished.json");
const NEVER_STARTED: &str = include_str!("fixtures/eval_envelope/never_started.json");

/// The optional members by their wire name, beside the field word that
/// names each one in `missing`.
const OPTIONAL: [(&str, EnvelopeField); 5] = [
    ("started_at_unix_ms", EnvelopeField::StartedAt),
    ("verified_at_unix_ms", EnvelopeField::VerifiedAt),
    ("exit_code", EnvelopeField::ExitCode),
    ("external_reward", EnvelopeField::ExternalReward),
    ("workspace_output", EnvelopeField::WorkspaceOutput),
];

fn value(text: &str) -> Value {
    serde_json::from_str(text).expect("fixture JSON")
}

fn decode(document: Value) -> Result<TrialEnvelope, serde_json::Error> {
    serde_json::from_value(document)
}

fn finished() -> TrialEnvelope {
    decode(value(FINISHED)).expect("the finished fixture decodes")
}

fn never_started() -> TrialEnvelope {
    decode(value(NEVER_STARTED)).expect("the never-started fixture decodes")
}

#[test]
fn both_fixtures_decode_pass_the_rules_and_encode_back_unchanged() {
    for text in [FINISHED, NEVER_STARTED] {
        let document = value(text);
        let envelope = decode(document.clone()).expect("decodes");
        assert_eq!(envelope.check(), Ok(()));
        assert_eq!(serde_json::to_value(&envelope).expect("encodes"), document);
    }
}

#[test]
fn the_finished_fixture_reads_as_written() {
    let envelope = finished();
    assert_eq!(envelope.stop, TrialStop::Completed);
    assert_eq!(envelope.started_at_unix_ms, Some(1_700_000_000_500));
    assert_eq!(envelope.verified_at_unix_ms, Some(1_700_000_090_000));
    assert!(envelope.trajectory.auditable());
    assert!(envelope.replaces.is_none());
    for (_, field) in OPTIONAL {
        assert!(envelope.has(field), "{field} is present");
    }
}

#[test]
fn the_never_started_fixture_names_every_absent_member() {
    let envelope = never_started();
    assert_eq!(envelope.stop, TrialStop::Unavailable);
    assert_eq!(envelope.trajectory, Trajectory::Missing);
    assert!(!envelope.trajectory.auditable());
    assert_eq!(envelope.replaces, Some(Id::new("e-0004-B-0").expect("id")));
    for (_, field) in OPTIONAL {
        assert!(!envelope.has(field), "{field} is absent");
        assert!(envelope.missing.iter().any(|named| *named == field));
    }
}

#[test]
fn a_present_null_is_refused_for_every_optional_member() {
    let mut members: Vec<&str> = OPTIONAL.iter().map(|(name, _)| *name).collect();
    members.push("replaces");
    for member in members {
        let mut document = value(FINISHED);
        document[member] = Value::Null;
        assert!(
            decode(document).is_err(),
            "a present null {member} is refused"
        );
    }
}

#[test]
fn an_absent_member_decodes_and_stays_absent_on_encoding() {
    let mut document = value(FINISHED);
    document
        .as_object_mut()
        .expect("object")
        .remove("exit_code");
    document["missing"] = json!(["exit_code"]);
    let envelope = decode(document.clone()).expect("decodes");
    assert_eq!(envelope.exit_code, None);
    assert_eq!(envelope.check(), Ok(()));
    let encoded = serde_json::to_value(&envelope).expect("encodes");
    assert!(
        encoded.get("exit_code").is_none(),
        "absence is the one spelling"
    );
    assert_eq!(encoded, document);
}

#[test]
fn unknown_members_are_refused_at_every_level() {
    let mut top = value(FINISHED);
    top["score"] = json!(1);
    assert!(decode(top).is_err(), "an unknown top-level member");
    for nested in ["case", "work", "runner", "trajectory"] {
        let mut document = value(FINISHED);
        document[nested]["extra"] = json!("x");
        assert!(decode(document).is_err(), "an unknown member in {nested}");
    }
}

#[test]
fn the_closed_words_decode_and_an_unknown_word_is_refused() {
    let stops = [
        ("completed", TrialStop::Completed),
        ("timeout", TrialStop::Timeout),
        ("agent_error", TrialStop::AgentError),
        ("infrastructure", TrialStop::Infrastructure),
        ("unavailable", TrialStop::Unavailable),
        ("cancelled", TrialStop::Cancelled),
    ];
    assert_eq!(TrialStop::ALL.len(), stops.len());
    for (word, stop) in stops {
        assert_eq!(stop.wire(), word);
        let mut document = value(FINISHED);
        document["stop"] = json!(word);
        assert_eq!(decode(document).expect("decodes").stop, stop);
    }
    let mut document = value(FINISHED);
    document["stop"] = json!("passed");
    assert!(decode(document).is_err(), "an unknown stop word");
    let mut document = value(FINISHED);
    document["missing"] = json!(["reward"]);
    assert!(decode(document).is_err(), "an unknown field word");
    let mut document = value(FINISHED);
    document["trajectory"] = json!({"state": "partial"});
    assert!(decode(document).is_err(), "an unknown trajectory state");
    let words: Vec<&str> = EnvelopeField::ALL
        .iter()
        .map(|field| field.wire())
        .collect();
    assert_eq!(
        words,
        [
            "started_at",
            "verified_at",
            "exit_code",
            "external_reward",
            "workspace_output"
        ]
    );
}

#[test]
fn an_invalid_trajectory_is_kept_and_is_not_auditable() {
    let mut document = value(FINISHED);
    document["trajectory"]["state"] = json!("invalid");
    let envelope = decode(document).expect("decodes");
    assert!(!envelope.trajectory.auditable());
    assert_eq!(envelope.check(), Ok(()));
}

#[test]
fn the_missing_list_is_bounded() {
    let mut document = value(NEVER_STARTED);
    document["missing"] = Value::Array(vec![json!("exit_code"); LIST_MAX + 1]);
    assert!(decode(document).is_err(), "one over the list bound");
}

#[test]
fn an_execution_never_replaces_itself() {
    let mut envelope = never_started();
    envelope.replaces = Some(envelope.execution.clone());
    assert_eq!(envelope.check(), Err(EnvelopeRefusal::ReplacesItself));
}

#[test]
fn blocks_count_from_one() {
    let mut envelope = finished();
    envelope.block = 0;
    assert_eq!(envelope.check(), Err(EnvelopeRefusal::BlockZero));
    envelope.block = 1;
    assert_eq!(envelope.check(), Ok(()));
}

#[test]
fn the_times_keep_their_order() {
    let mut envelope = finished();
    envelope.started_at_unix_ms = Some(envelope.queued_at_unix_ms - 1);
    assert_eq!(
        envelope.check(),
        Err(EnvelopeRefusal::TimeOrder {
            earlier: "queued_at_unix_ms",
            later: "started_at_unix_ms",
        })
    );
    let mut envelope = finished();
    envelope.verified_at_unix_ms = envelope.started_at_unix_ms.map(|started| started - 1);
    assert_eq!(
        envelope.check(),
        Err(EnvelopeRefusal::TimeOrder {
            earlier: "started_at_unix_ms",
            later: "verified_at_unix_ms",
        })
    );
    let mut envelope = finished();
    envelope.started_at_unix_ms = Some(envelope.queued_at_unix_ms);
    envelope.verified_at_unix_ms = Some(envelope.queued_at_unix_ms);
    assert_eq!(envelope.check(), Ok(()), "equal times keep the order");
}

#[test]
fn a_trial_that_never_started_has_no_verdict_time() {
    let mut envelope = never_started();
    envelope.verified_at_unix_ms = Some(envelope.queued_at_unix_ms + 1);
    envelope.missing = hv_contracts::ident::BoundedVec::new(
        envelope
            .missing
            .iter()
            .copied()
            .filter(|field| *field != EnvelopeField::VerifiedAt)
            .collect(),
    )
    .expect("bounded");
    assert_eq!(envelope.check(), Err(EnvelopeRefusal::VerifiedNeverStarted));
}

#[test]
fn every_absent_member_is_named_and_no_present_one_is() {
    for (_, field) in OPTIONAL {
        let mut envelope = never_started();
        envelope.missing = hv_contracts::ident::BoundedVec::new(
            envelope
                .missing
                .iter()
                .copied()
                .filter(|named| *named != field)
                .collect(),
        )
        .expect("bounded");
        assert_eq!(
            envelope.check(),
            Err(EnvelopeRefusal::AbsentUnnamed(field)),
            "{field} absent and unnamed"
        );
        let mut envelope = finished();
        envelope.missing = hv_contracts::ident::BoundedVec::new(vec![field]).expect("bounded");
        assert_eq!(
            envelope.check(),
            Err(EnvelopeRefusal::PresentNamedMissing(field)),
            "{field} present and named"
        );
    }
}

#[test]
fn a_member_is_named_missing_once() {
    let mut envelope = never_started();
    let mut twice: Vec<EnvelopeField> = envelope.missing.iter().copied().collect();
    twice.push(EnvelopeField::ExitCode);
    envelope.missing = hv_contracts::ident::BoundedVec::new(twice).expect("bounded");
    assert_eq!(
        envelope.check(),
        Err(EnvelopeRefusal::NamedTwice(EnvelopeField::ExitCode))
    );
}
