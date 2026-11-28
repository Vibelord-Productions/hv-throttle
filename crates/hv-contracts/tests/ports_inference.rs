//! The inference port's wire documents (BEY-7522, wave 1 PR 1): the
//! one-text shortcut and its refusals, message parts with inline
//! attachments, request controls with the catalogue revision and the custody
//! session, the controls receipt, the start errors with typed refusals and
//! the capacity refusal's cause and scope (wave 1 PR 1b), and the catalogue
//! document, each as a round-trip fixture under
//! `tests/fixtures/ports/inference/`; the frozen tables of the new wire
//! enums; and the largest legal document of each new shape against its
//! bound. The L11 wave-1 contract adds provider artefacts (one golden per
//! kind), replay dispositions, the catalogue's capability record and
//! tool-call finality, with a refused twin for each closed vocabulary.
//!
//! The pool, model, tool, beta and option names in the fixtures are
//! illustrative fixture values (PRD section 10.1, class 5), not catalogue
//! data.

use std::collections::BTreeSet;
use std::fmt::{Debug, Display};
use std::fs;
use std::io;
use std::path::PathBuf;

use hv_contracts::account_identity::AccountRef;
use hv_contracts::ident::{
    BoundError, BoundedVec, CONTENT_MAX_BYTES, Content, Digest, ID_MAX_BYTES, Id, LABEL_MAX_BYTES,
    Label, NAME_MAX_BYTES, Name, OPAQUE_MAX_BYTES, OperationId, ShortText, TEXT_MAX_BYTES, Text,
    Token,
};
use hv_contracts::model::{Engine, ModelRef, ReasoningForm, RequestClass, WireEnum};
use hv_contracts::money::ApiPriceRates;
use hv_contracts::ports::inference::*;
use serde::Serialize;
use serde::de::DeserializeOwned;

/// The conversation body bound the crate's tests use (`CONVERSATION_BODY_MAX_BYTES`
/// fixture, harness model HC-3 item 4).
const BODY_MAX: usize = 1_032_192;

fn fixture(name: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/ports/inference")
        .join(name);
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    text.strip_suffix('\n').unwrap_or(&text).to_owned()
}

/// Decode fixture `name`, encode it again and require the fixture's bytes.
fn round_trip<T: Serialize + DeserializeOwned + Debug>(name: &str) -> T {
    let json = fixture(name);
    let value: T = serde_json::from_str(&json).unwrap_or_else(|e| panic!("{name}: {e}"));
    let again = serde_json::to_string(&value).expect("encode");
    assert_eq!(again, json, "{name} re-encodes byte for byte");
    value
}

/// Decode fixture `refused/name`, require a refusal and return its text.
fn refused<T: DeserializeOwned + Debug>(name: &str) -> String {
    match serde_json::from_str::<T>(&fixture(&format!("refused/{name}"))) {
        Ok(value) => panic!("refused/{name} decoded: {value:?}"),
        Err(error) => error.to_string(),
    }
}

fn content(text: &str) -> Content {
    Content::new(text).expect("content")
}

fn name(text: &str) -> Name {
    Name::new(text).expect("name")
}

#[test]
fn usage_read_owner_document_round_trips_with_a_scoped_watermark() {
    let document: UsageRead = round_trip("usage.read.json");
    assert_eq!(document.facts_scope.as_str(), "local");
    assert_eq!(document.facts_through, 1);
    assert_eq!(document.facts.len(), 1);
}

#[test]
fn usage_journal_sibling_round_trips_as_its_own_document() {
    let document: UsageJournalRead = round_trip("usage.journal.json");
    assert_eq!(document.records.len(), 1);
    assert_eq!(
        document.records[0].operation_id.as_str(),
        "01890a5d-ac96-774b-bcce-b302099a8057"
    );
}

#[test]
fn usage_documents_refuse_unknown_members() {
    // `mutate` asserts the pattern occurs exactly once, so the planted
    // member can never silently miss the fixture again.
    let json = mutate(
        &fixture("usage.read.json"),
        r#""facts_scope":"local""#,
        r#""facts_scope":"local","extra":true"#,
    );
    let error = serde_json::from_str::<UsageRead>(&json).expect_err("unknown member");
    assert!(
        error.to_string().contains("unknown field `extra`"),
        "{error}"
    );
}

/// Replace exactly one occurrence of `from` in `json`.
fn mutate(json: &str, from: &str, to: &str) -> String {
    assert_eq!(json.matches(from).count(), 1, "{from} occurs once");
    json.replacen(from, to, 1)
}

/// The shape `PromptMessage` had before parts (#93's struct), written as its
/// derive wrote it: `role`, `text`, then `provenance`.
#[derive(Serialize)]
struct BeforeParts<'a> {
    role: &'a PromptRole,
    text: &'a str,
    provenance: Provenance,
}

#[test]
fn the_one_text_shape_before_parts_is_byte_identical() {
    let before = BeforeParts {
        role: &PromptRole::User,
        text: "Make select faster",
        provenance: Provenance::Human,
    };
    let before = serde_json::to_string(&before).expect("encode");
    assert_eq!(before, fixture("message.user_text.json"));
    let message: PromptMessage = round_trip("message.user_text.json");
    assert_eq!(
        message,
        PromptMessage::from_text(
            PromptRole::User,
            content("Make select faster"),
            Provenance::Human
        )
    );
    // A message without the member is a person's, as before parts.
    let without: PromptMessage =
        serde_json::from_str(r#"{"role":"user","text":"Make select faster"}"#).expect("decode");
    assert_eq!(without, message);
    assert_eq!(message.parts().len(), 1);
    assert_eq!(
        message.text().map(|text| text.as_str()),
        Some("Make select faster")
    );

    let tool: PromptMessage = round_trip("message.tool_text.json");
    assert_eq!(
        tool.role,
        PromptRole::Tool {
            call_id: Token::new("toolu_01").expect("id"),
            is_error: false,
        }
    );
    assert_eq!(
        tool.text().map(|text| text.as_str()),
        Some("14 passed\nexit code 0")
    );
    assert_eq!(tool.provenance, Provenance::Tool);
}

#[test]
fn one_text_part_spelled_as_parts_is_refused() {
    let error = refused::<PromptMessage>("message.parts_single_text.json");
    assert!(error.contains("spelled `{role, text}`"), "{error}");
    // Built from parts, the same message still encodes in the shortcut, so
    // the shortcut is the one encoding.
    let parts = BoundedVec::new(vec![Part::Text {
        text: content("Make select faster"),
    }])
    .expect("one part");
    let message =
        PromptMessage::new(PromptRole::User, parts, Provenance::Human).expect("a message");
    let json = serde_json::to_string(&message).expect("encode");
    assert_eq!(json, fixture("message.user_text.json"));
}

#[test]
fn text_and_parts_together_are_refused() {
    let error = refused::<PromptMessage>("message.text_and_parts.json");
    assert!(error.contains("both `text` and `parts`"), "{error}");
}

#[test]
fn a_message_without_parts_is_refused() {
    let error = refused::<PromptMessage>("message.no_parts.json");
    assert!(error.contains("has no parts"), "{error}");
    let error = refused::<PromptMessage>("message.neither.json");
    assert!(error.contains("neither `text` nor `parts`"), "{error}");
    let error = refused::<PromptMessage>("message.empty_text.json");
    assert!(error.contains("bound: empty value"), "{error}");
    assert_eq!(
        PromptMessage::new(PromptRole::User, BoundedVec::empty(), Provenance::Human),
        Err(BoundError::Empty)
    );
}

#[test]
fn unknown_and_repeated_members_are_refused() {
    let error = refused::<PromptMessage>("message.unknown_member.json");
    assert!(error.contains("unknown field `name`"), "{error}");
    let error = refused::<PromptMessage>("message.duplicate_text.json");
    assert!(error.contains("duplicate field `text`"), "{error}");
    let twice = r#"{"role":"user","text":"go","provenance":"human","provenance":"tool"}"#;
    let error = serde_json::from_str::<PromptMessage>(twice).expect_err("twice");
    assert!(
        error.to_string().contains("duplicate field `provenance`"),
        "{error}"
    );
    let missing_role = r#"{"text":"Make select faster"}"#;
    let error = serde_json::from_str::<PromptMessage>(missing_role).expect_err("no role");
    assert!(
        error.to_string().contains("missing field `role`"),
        "{error}"
    );
    // A part refuses unknown members too. (`is_error` is a member of a tool
    // result since VIBE-3628, so the unknown member here is another.)
    let json = mutate(
        &fixture("message.user_results.json"),
        r#""content":"14 passed\nexit code 0""#,
        r#""content":"14 passed\nexit code 0","status":"ok""#,
    );
    let error = serde_json::from_str::<PromptMessage>(&json).expect_err("unknown member");
    assert!(
        error.to_string().contains("unknown field `status`"),
        "{error}"
    );
}

#[test]
fn multi_part_messages_round_trip() {
    let assistant: PromptMessage = round_trip("message.assistant_parts.json");
    assert_eq!(assistant.role, PromptRole::Assistant);
    assert_eq!(assistant.text(), None);
    match assistant.parts() {
        [
            Part::Reasoning {
                form,
                origin,
                scope,
                block_ref,
                bytes,
                artefact: None,
            },
            Part::Text { .. },
            Part::ToolUse {
                tool,
                artefact: None,
                ..
            },
        ] => {
            assert_eq!(*form, ReasoningForm::Opaque);
            assert_eq!(origin.engine, Engine::Native);
            assert_eq!(origin.served_model.model.as_str(), "fable");
            assert_eq!(scope.as_ref().map(|scope| scope.as_str()), Some("scope-1"));
            assert_eq!(block_ref.as_str(), "blk-1");
            assert_eq!(*bytes, 3100);
            assert_eq!(tool.as_str(), "shell");
        }
        other => panic!("unexpected parts {other:?}"),
    }

    let user: PromptMessage = round_trip("message.user_results.json");
    assert!(matches!(
        user.parts(),
        [
            Part::ToolResult { .. },
            Part::Attachment(_),
            Part::Text { .. }
        ]
    ));
    match &user.parts()[1] {
        Part::Attachment(blob) => {
            assert_eq!(blob.media_type().as_str(), "image/png");
            assert_eq!(blob.data().as_slice(), b"\x89PNG\r\n\x1a\n");
            assert_eq!(
                blob.digest().as_str(),
                "sha256:4c4b6a3be1314ab86138bef4314dde022e600960d8689a2c8f8631802d20dab6"
            );
        }
        other => panic!("unexpected part {other:?}"),
    }
    // One part that is not text keeps the `parts` spelling.
    let one: PromptMessage = round_trip("message.one_tool_result.json");
    assert_eq!(one.parts().len(), 1);
    assert_eq!(one.text(), None);
}

// VIBE-3628: a tool result carries the engine's error flag, so a denied or
// refused call reaches the provider as an error, never as a success.
#[test]
fn a_tool_result_carries_the_engines_error_flag() {
    let denied: PromptMessage = round_trip("message.denied_tool_result.json");
    assert_eq!(denied.parts().len(), 1);
    // The flag has one encoding (record word 4's absent-only rule): absent
    // is `false`, so the earlier golden decodes and re-encodes byte for
    // byte, and an explicit `false` is refused.
    let earlier = fixture("message.one_tool_result.json");
    let decoded: PromptMessage = serde_json::from_str(&earlier).expect("the earlier golden");
    assert_eq!(serde_json::to_string(&decoded).expect("encode"), earlier);
    let spelled = mutate(
        &earlier,
        r#""content":"14 passed""#,
        r#""content":"14 passed","is_error":false"#,
    );
    assert!(serde_json::from_str::<PromptMessage>(&spelled).is_err());
    // `null` is not a flag.
    let null = mutate(
        &earlier,
        r#""content":"14 passed""#,
        r#""content":"14 passed","is_error":null"#,
    );
    assert!(serde_json::from_str::<PromptMessage>(&null).is_err());
}

// VIBE-3628: the flag is a typed member of the part, and a result built
// with it set writes it.
#[test]
fn the_error_flag_is_typed_and_written_when_set() {
    let denied: PromptMessage = round_trip("message.denied_tool_result.json");
    assert!(matches!(
        &denied.parts()[0],
        Part::ToolResult { is_error: true, content, .. } if content.as_str() == "not run"
    ));
    let built = Part::ToolResult {
        call_id: Id::new("toolu_01").expect("id"),
        content: content("not run"),
        is_error: true,
    };
    assert_eq!(
        serde_json::to_string(&built).expect("encode"),
        r#"{"tool_result":{"call_id":"toolu_01","content":"not run","is_error":true}}"#
    );
}

// VIBE-3628, the coordinator's last word (a): the engine's results are
// Tool-role messages, so the Tool role carries the same additive error flag
// as the ToolResult part; a result has exactly one carrier.
#[test]
fn a_tool_role_carries_the_engines_error_flag() {
    let denied: PromptMessage = round_trip("message.denied_tool_text.json");
    assert_eq!(denied.provenance, Provenance::Tool);
    // The flag has one encoding (record word 4's absent-only rule): absent
    // is `false`, so the earlier golden decodes and re-encodes byte for
    // byte, and an explicit `false` is refused.
    let earlier = fixture("message.tool_text.json");
    let decoded: PromptMessage = serde_json::from_str(&earlier).expect("the earlier golden");
    assert_eq!(serde_json::to_string(&decoded).expect("encode"), earlier);
    let spelled = mutate(
        &earlier,
        r#""call_id":"toolu_01""#,
        r#""call_id":"toolu_01","is_error":false"#,
    );
    assert!(serde_json::from_str::<PromptMessage>(&spelled).is_err());
    let null = mutate(
        &earlier,
        r#""call_id":"toolu_01""#,
        r#""call_id":"toolu_01","is_error":null"#,
    );
    assert!(serde_json::from_str::<PromptMessage>(&null).is_err());
}

// req: THR-FR-02
#[test]
fn a_reasoning_part_carries_no_payload() {
    // The block stays with Throttle (T12): a payload member is refused.
    let json = mutate(
        &fixture("message.assistant_parts.json"),
        r#""bytes":3100"#,
        r#""bytes":3100,"payload":"c2lnbmF0dXJl""#,
    );
    let error = serde_json::from_str::<PromptMessage>(&json).expect_err("payload");
    assert!(
        error.to_string().contains("unknown field `payload`"),
        "{error}"
    );
}

#[test]
fn requests_carry_controls_and_the_catalogue_revision() {
    let request: InferenceRequest = round_trip("request.controls.json");
    assert_eq!(request.messages.len(), 4);
    assert_eq!(request.catalog_revision, CatalogRevision(7));
    let controls = &request.controls;
    assert_eq!(controls.effort, Some(Effort::Hyperthink));
    assert_eq!(controls.temperature_milli, Some(700));
    assert_eq!(
        controls.tool_choice,
        Some(ToolChoice::Named {
            tool: Token::new("shell").expect("name")
        })
    );
    assert_eq!(controls.service_tier, Some(ServiceTier::Priority));
    assert_eq!(
        controls.family_options.as_slice(),
        [
            (
                name("speed"),
                OptionScalar::Name(Token::new("fast").expect("name"))
            ),
            (name("interleaved"), OptionScalar::Bool(true)),
        ]
    );

    assert_eq!(
        request.session.as_ref().map(|session| session.as_str()),
        Some("sess-01")
    );

    let unset: InferenceRequest = round_trip("request.unset_controls.json");
    assert_eq!(unset.controls, RequestControls::default());
    assert_eq!(unset.catalog_revision, CatalogRevision(0));
    // No custody session: the request fails closed for reasoning.
    assert_eq!(unset.session, None);
}

#[test]
fn controls_are_strict_and_absent_request_members_read_unset() {
    // Inside `controls` every member is present, null when unset, so the
    // controls have one encoding.
    let json = mutate(
        &fixture("request.unset_controls.json"),
        r#""effort":null,"#,
        "",
    );
    let error = serde_json::from_str::<InferenceRequest>(&json).expect_err("missing");
    assert!(
        error.to_string().contains("missing field `effort`"),
        "{error}"
    );
    // The request's own members decode as #93's do: absent reads unset, as
    // `ports_inference_ext.rs` requires of old messages. No controls,
    // revision 0, and no custody session, which fails closed for reasoning.
    let unset: InferenceRequest = round_trip("request.unset_controls.json");
    for member in [
        r#","controls":{"effort":null,"thinking_budget":null,"reasoning_summary":null,"verbosity":null,"temperature_milli":null,"top_p_milli":null,"top_k":null,"max_output_tokens":null,"stop":[],"tool_choice":null,"parallel_tool_calls":null,"response_format":null,"service_tier":null,"betas":[],"family_options":[]}"#,
        r#","catalog_revision":0"#,
        r#","session":null"#,
    ] {
        let json = mutate(&fixture("request.unset_controls.json"), member, "");
        let absent: InferenceRequest = serde_json::from_str(&json).expect("absent reads unset");
        assert_eq!(absent, unset, "{member}");
    }
    assert_eq!(unset.session, None);
}

#[test]
fn every_control_names_one_request_controls_field_in_order() {
    let request: InferenceRequest = round_trip("request.controls.json");
    let json = serde_json::to_string(&request.controls).expect("encode");
    let mut members: Vec<String> = serde_json::from_str::<serde_json::Value>(&json)
        .expect("an object")
        .as_object()
        .expect("an object")
        .keys()
        .cloned()
        .collect();
    let mut controls: Vec<String> = Control::ALL
        .iter()
        .map(|control| control.wire().to_owned())
        .collect();
    // Compared as sets here; the order is checked by position below.
    members.sort();
    controls.sort();
    assert_eq!(members, controls, "one control per field");
    let positions: Vec<usize> = Control::ALL
        .iter()
        .map(|control| {
            json.find(&format!("\"{}\":", control.wire()))
                .expect("a member")
        })
        .collect();
    assert!(
        positions.windows(2).all(|pair| pair[0] < pair[1]),
        "Control lists the fields in their order"
    );
}

// req: THR-FR-11
#[test]
fn outcomes_carry_the_controls_receipt() {
    let outcome: InferenceOutcome = round_trip("outcome.receipt.json");
    assert_eq!(
        outcome.request_id.as_ref().map(|id| id.as_str()),
        Some("req_0193")
    );
    let receipt = &outcome.controls;
    assert_eq!(
        receipt.forwarded.as_slice(),
        [Control::Effort, Control::MaxOutputTokens, Control::Betas]
    );
    assert_eq!(receipt.stripped[0].item, None);
    assert_eq!(
        receipt.stripped[1].item.as_ref().map(|item| item.as_str()),
        Some("context-1m-2025-08-07")
    );
    assert_eq!(receipt.stripped[1].reason, StripReason::UnsupportedByModel);
    assert_eq!(receipt.stripped[1].policy.as_str(), "context-1m-beta");
    assert!(matches!(
        receipt.reasoning.as_slice(),
        [
            ReasoningDisposition::ForwardedVerbatim { .. },
            ReasoningDisposition::Refused {
                reason: InferenceRefusal::ReasoningBlockUnavailable,
                ..
            }
        ]
    ));
    // An outcome that reports no replay decision omits the member.
    assert!(outcome.replay.is_empty());
}

/// The provider's stop reason, normalized (VIBE-3682 item 2): the five
/// words of `StopReason`, in the order they are declared.
const STOP_WORDS: [&str; 5] = [
    "end_turn",
    "output_limit",
    "tool_use",
    "stop_sequence",
    "refused",
];

/// VIBE-3682 item 2: an outcome names why the reply stopped, one golden for
/// each word of the closed set, decoded and re-encoded byte for byte. A
/// reply cut at its output limit says `output_limit`; no other word means
/// "cut".
#[test]
fn an_outcome_names_why_the_reply_stopped() {
    for word in STOP_WORDS {
        let name = format!("outcome.stop.{word}.json");
        let decoded = serde_json::from_str::<InferenceOutcome>(&fixture(&name));
        assert!(
            decoded.is_ok(),
            "OBSERVED {name} refused ({:?}); EXPECTED the stop reason `{word}` decoded",
            decoded.err()
        );
        let outcome: InferenceOutcome = round_trip(&name);
        let value = serde_json::to_value(&outcome).expect("encode");
        assert_eq!(value["stop"], word, "{name}");
    }
}

/// VIBE-3682 item 2: the test's word list is the closed set itself, and
/// the turn reason a person reads is the stop word of the same name, so
/// the engine and the view key on one constant.
#[test]
fn the_stop_words_are_the_closed_set_and_output_limit_is_one_word() {
    let words: Vec<&str> = StopReason::ALL.iter().map(|w| w.wire()).collect();
    assert_eq!(words, STOP_WORDS);
    // The turn reason lives in the engine's body protocol, behind its feature.
    #[cfg(feature = "conv-rocket-app")]
    assert_eq!(
        hv_contracts::conversation::rocket_app::outcome::OUTPUT_LIMIT,
        StopReason::OutputLimit.wire()
    );
}

/// VIBE-3682 item 2, the mixed-version case a new decoder meets: an outcome
/// written before the member (every golden above it) decodes with no stop
/// reason, reads as "not reported", and re-encodes byte for byte. The other
/// direction (an older decoder meeting `stop`) refuses, because the outcome
/// is `deny_unknown_fields`: the engine's reader lands with or before the
/// writer (decisions.md, the amendment row).
#[test]
fn an_outcome_without_a_stop_reason_reads_as_not_reported() {
    let outcome: InferenceOutcome = round_trip("outcome.receipt.json");
    let value = serde_json::to_value(&outcome).expect("encode");
    assert!(value.get("stop").is_none(), "{value}");
}

/// VIBE-3682 item 2: the set is closed and the member has one spelling of
/// "not reported", its absence. A provider word outside the set and a
/// present `null` are refused.
#[test]
fn a_stop_reason_outside_the_set_or_null_is_refused() {
    let unknown = refused::<InferenceOutcome>("outcome.stop_unknown.json");
    assert!(
        unknown.contains("unknown variant `max_tokens`"),
        "OBSERVED {unknown}; EXPECTED the closed set to name the refused word"
    );
    let null = refused::<InferenceOutcome>("outcome.stop_null.json");
    assert!(
        !null.contains("unknown field"),
        "OBSERVED {null}; EXPECTED a present null refused as a value, not the member as unknown"
    );
}

/// The provider's refusal categories, normalized (VIBE-3682 repair item 2):
/// the provider's five words, `other` for a word outside them and
/// `unstated` when the provider names none.
const REFUSAL_CATEGORIES: [&str; 7] = [
    "cyber",
    "bio",
    "frontier_llm",
    "reasoning_extraction",
    "general_harms",
    "other",
    "unstated",
];

/// VIBE-3682 repair item 2: a call the provider declined names why, one
/// golden per category, decoded and re-encoded byte for byte. The
/// explanation is the provider's text, carried as bounded text; a refusal
/// without one carries `null`.
#[test]
fn a_declined_call_names_its_category() {
    for category in REFUSAL_CATEGORIES {
        let name = format!("outcome.refusal.{category}.json");
        let decoded = serde_json::from_str::<InferenceOutcome>(&fixture(&name));
        assert!(
            decoded.is_ok(),
            "OBSERVED {name} refused ({:?}); EXPECTED the refusal `{category}` decoded",
            decoded.err()
        );
        let outcome: InferenceOutcome = round_trip(&name);
        let value = serde_json::to_value(&outcome).expect("encode");
        assert_eq!(value["stop"], "refused", "{name}");
        assert_eq!(value["refusal"]["category"], category, "{name}");
    }
    let name = "outcome.refusal.no_explanation.json";
    let decoded = serde_json::from_str::<InferenceOutcome>(&fixture(name));
    assert!(
        decoded.is_ok(),
        "OBSERVED {name} refused ({:?})",
        decoded.err()
    );
    let outcome: InferenceOutcome = round_trip(name);
    let value = serde_json::to_value(&outcome).expect("encode");
    assert!(value["refusal"]["explanation"].is_null(), "{value}");
}

/// VIBE-3682 repair item 2, the mixed-version case: a declined call whose
/// writer reported no category (chain 22's outcome with `stop: refused`
/// and no `refusal`) still decodes, and carries no refusal member.
#[test]
fn a_refused_stop_without_a_refusal_member_decodes() {
    let outcome: InferenceOutcome = round_trip("outcome.stop.refused.json");
    let value = serde_json::to_value(&outcome).expect("encode");
    assert!(value.get("refusal").is_none(), "{value}");
}

/// VIBE-3682 repair item 2: the refusal is present only when the reply
/// stopped as refused. It is refused beside another stop reason, without a
/// stop reason, as a present `null`, with a category outside the set, and
/// with a member the type does not have.
#[test]
fn a_refusal_outside_a_refused_stop_is_refused() {
    for name in [
        "outcome.refusal_beside_end_turn.json",
        "outcome.refusal_without_stop.json",
    ] {
        let error = refused::<InferenceOutcome>(name);
        assert!(
            error.contains("a refusal is present only when the reply stopped as refused"),
            "OBSERVED {error}; EXPECTED {name} refused by the refusal's own rule"
        );
    }
    let null = refused::<InferenceOutcome>("outcome.refusal_null.json");
    assert!(
        !null.contains("unknown field"),
        "OBSERVED {null}; EXPECTED a present null refused as a value, not the member as unknown"
    );
    let unknown = refused::<InferenceOutcome>("outcome.refusal_unknown_category.json");
    assert!(
        unknown.contains("unknown variant `violence`"),
        "OBSERVED {unknown}; EXPECTED the closed category set to name the refused word"
    );
    let member = refused::<InferenceOutcome>("outcome.refusal_member_unknown.json");
    assert!(
        member.contains("unknown field `type`"),
        "OBSERVED {member}; EXPECTED the refusal's own members only"
    );
}

#[test]
fn the_wrapped_disposition_is_refused() {
    // L11 ruling Q1: nothing produced `wrapped`, so the row is removed
    // without a schema-id bump and its word is refused. The fixture is the
    // receipt golden as it stood with the row.
    let error = refused::<InferenceOutcome>("outcome.wrapped_disposition.json");
    assert!(error.contains("unknown variant `wrapped`"), "{error}");
    let row = r#"{"wrapped":{"block_ref":"blk-2"}}"#;
    assert!(serde_json::from_str::<ReasoningDisposition>(row).is_err());
    // The same document without the row decodes: only the word is refused.
    let without = fixture("refused/outcome.wrapped_disposition.json").replacen(
        r#"{"wrapped":{"block_ref":"blk-2"}},"#,
        "",
        1,
    );
    assert_eq!(without, fixture("outcome.receipt.json"));
    serde_json::from_str::<InferenceOutcome>(&without).expect("decode");
}

// req: THR-FR-11
#[test]
fn an_outcome_without_a_receipt_reads_as_unknown() {
    let outcome: InferenceOutcome =
        serde_json::from_str(&fixture("outcome.no_receipt.json")).expect("decode");
    // An empty receipt names no control and no reasoning part, so every
    // control and part reads as unknown, never as forwarded.
    assert_eq!(outcome.controls, ControlsReceipt::default());
    assert!(outcome.controls.forwarded.is_empty());
    assert!(outcome.controls.reasoning.is_empty());
    let with_receipt: InferenceOutcome = round_trip("outcome.receipt.json");
    assert_eq!(outcome.served_model, with_receipt.served_model);
    assert_eq!(outcome.usage, with_receipt.usage);
}

// req: THR-FR-02
#[test]
fn opaque_reasoning_carries_a_block_reference() {
    let event: InferenceEvent = round_trip("event.opaque_reasoning.json");
    match event {
        InferenceEvent::OpaqueReasoning {
            bytes,
            reasoning_scope,
            block_ref,
        } => {
            assert_eq!(bytes, 3100);
            assert_eq!(reasoning_scope.as_deref(), Some("scope-1"));
            assert_eq!(block_ref.as_str(), "blk-1");
        }
        other => panic!("unexpected event {other:?}"),
    }
    let json = mutate(
        &fixture("event.opaque_reasoning.json"),
        r#","block_ref":"blk-1""#,
        "",
    );
    let error = serde_json::from_str::<InferenceEvent>(&json).expect_err("no reference");
    assert!(
        error.to_string().contains("missing field `block_ref`"),
        "{error}"
    );
}

#[test]
fn a_refusal_is_a_typed_row() {
    let error: InferenceError = round_trip("error.refused.json");
    assert_eq!(
        error,
        InferenceError::Refused {
            refusal: InferenceRefusal::ControlUnsupportedByModel,
            control: Some(Control::TemperatureMilli),
            part_index: None,
        }
    );
    assert_eq!(
        error.to_string(),
        "inference refused: control_unsupported_by_model"
    );
    // A reasoning part's refusal names the part, counted across messages.
    let part = InferenceError::Refused {
        refusal: InferenceRefusal::ReasoningBlockUnavailable,
        control: None,
        part_index: Some(4),
    };
    let json = serde_json::to_string(&part).expect("encode");
    assert_eq!(
        json,
        r#"{"refused":{"refusal":"reasoning_block_unavailable","control":null,"part_index":4}}"#
    );
    assert_eq!(
        serde_json::from_str::<InferenceError>(&json).expect("decode"),
        part
    );
    // The free-text form the port carried before no longer decodes.
    let free_text = refused::<InferenceError>("error.free_text_reason.json");
    assert!(free_text.contains("unknown field `reason`"), "{free_text}");
}

#[test]
fn a_redelivery_names_both_requests_and_has_a_closed_bounded_shape() {
    assert!(
        refused::<InferenceEvent>("event.redelivered_unknown_content.json")
            .contains("content_replay")
    );
    assert!(
        refused::<InferenceEvent>("event.redelivered_content_field.json")
            .contains("unknown field `text`")
    );
    let event: InferenceEvent = round_trip("event.redelivered.json");
    let InferenceEvent::Redelivered {
        original_request_id,
        request_id,
        operation_id,
        content,
    } = event
    else {
        panic!("not redelivered")
    };
    assert_eq!(original_request_id.as_str(), "req-original");
    assert_eq!(request_id.as_str(), "req-redelivery");
    assert_eq!(
        operation_id.as_str(),
        "01932384-7190-7000-8000-000000000001"
    );
    assert_eq!(content, RedeliveredContent::MetadataOnly);
    let mut json: serde_json::Value =
        serde_json::from_str(&fixture("event.redelivered.json")).unwrap();
    for field in [
        "original_request_id",
        "request_id",
        "operation_id",
        "content",
    ] {
        let mut missing = json.clone();
        missing["redelivered"]
            .as_object_mut()
            .unwrap()
            .remove(field);
        assert!(
            serde_json::from_value::<InferenceEvent>(missing).is_err(),
            "{field}"
        );
    }
    json["redelivered"]["content"] = serde_json::json!("content_replay");
    assert!(serde_json::from_value::<InferenceEvent>(json.clone()).is_err());
    json["redelivered"]["content"] = serde_json::json!("metadata_only");
    json["redelivered"]["text"] = serde_json::json!("unrecorded content");
    assert!(serde_json::from_value::<InferenceEvent>(json.clone()).is_err());
    json["redelivered"].as_object_mut().unwrap().remove("text");
    for field in ["original_request_id", "request_id"] {
        json["redelivered"][field] = serde_json::json!("r".repeat(ID_MAX_BYTES));
    }
    let max: InferenceEvent = serde_json::from_value(json.clone()).unwrap();
    assert!(serde_json::to_vec(&max).unwrap().len() + 1 < INFERENCE_EVENT_LINE_MAX_BYTES);
    for field in ["original_request_id", "request_id"] {
        let mut over = json.clone();
        over["redelivered"][field] = serde_json::json!("r".repeat(ID_MAX_BYTES + 1));
        assert!(
            serde_json::from_value::<InferenceEvent>(over).is_err(),
            "{field}"
        );
    }
}

// req: THR-FR-108
#[test]
fn request_refusal_fixtures_carry_typed_rows_and_bounded_detail() {
    assert!(
        refused::<InferenceRequestRefusal>("error.request_unknown_refusal.json")
            .contains("unregistered")
    );
    for (file, row, request_id) in [
        (
            "error.operation_conflict.json",
            InferenceRefusal::OperationConflict,
            "req-original",
        ),
        (
            "error.operation_in_custody.json",
            InferenceRefusal::OperationInCustody,
            "req-running",
        ),
        (
            "error.request_invalid.json",
            InferenceRefusal::RequestInvalid,
            "tool `read`",
        ),
    ] {
        let refusal: InferenceRequestRefusal = round_trip(file);
        assert_eq!(refusal.refusal, row);
        assert!(refusal.detail.as_str().contains(request_id));
        let mut json = serde_json::to_value(&refusal).unwrap();
        json["unregistered"] = serde_json::json!(true);
        assert!(serde_json::from_value::<InferenceRequestRefusal>(json).is_err());
        let mut json = serde_json::to_value(&refusal).unwrap();
        json["refusal"] = serde_json::json!("unregistered");
        assert!(serde_json::from_value::<InferenceRequestRefusal>(json).is_err());
        let mut json = serde_json::to_value(&refusal).unwrap();
        json["detail"] = serde_json::json!("x".repeat(TEXT_MAX_BYTES));
        let max: InferenceRequestRefusal = serde_json::from_value(json.clone()).unwrap();
        assert!(serde_json::to_vec(&max).unwrap().len() < BODY_MAX);
        json["detail"] = serde_json::json!("x".repeat(TEXT_MAX_BYTES + 1));
        assert!(serde_json::from_value::<InferenceRequestRefusal>(json).is_err());
    }
}

// req: THR-FR-108
#[test]
fn request_refused_errors_preserve_the_typed_row_and_detail() {
    let unknown = refused::<InferenceError>("error.request_refused.unknown_row.json");
    assert!(
        unknown.contains("unknown variant `unregistered`"),
        "{unknown}"
    );
    for (file, row, detail) in [
        (
            "error.request_refused.request_invalid.json",
            InferenceRefusal::RequestInvalid,
            "tool `read` input schema is not a JSON object",
        ),
        (
            "error.request_refused.operation_conflict.json",
            InferenceRefusal::OperationConflict,
            "operation 01932384-7190-7000-8000-000000000001 is held by request req-original with another payload digest",
        ),
        (
            "error.request_refused.operation_in_custody.json",
            InferenceRefusal::OperationInCustody,
            "operation 01932384-7190-7000-8000-000000000001 is still running as request req-running; it is not dispatched again",
        ),
        (
            "error.request_refused.stream_retention_exceeded.json",
            InferenceRefusal::StreamRetentionExceeded,
            "stream retained bytes exceeded 1048576 for request req-stream",
        ),
    ] {
        let error: InferenceError = round_trip(file);
        assert_eq!(
            error,
            InferenceError::RequestRefused(InferenceRequestRefusal {
                refusal: row,
                detail: ShortText::new(detail).unwrap(),
            })
        );
        assert_eq!(
            error.to_string(),
            format!("inference request refused: {row}: {detail}")
        );
        let json = serde_json::to_value(&error).unwrap();
        let mut unknown_field = json.clone();
        unknown_field["request_refused"]["extra"] = serde_json::json!(true);
        assert!(serde_json::from_value::<InferenceError>(unknown_field).is_err());
        for field in ["refusal", "detail"] {
            let mut missing = json.clone();
            missing["request_refused"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            assert!(serde_json::from_value::<InferenceError>(missing).is_err());
        }
        let mut max = json;
        max["request_refused"]["detail"] = serde_json::json!("x".repeat(TEXT_MAX_BYTES));
        let accepted: InferenceError = serde_json::from_value(max.clone()).unwrap();
        assert!(serde_json::to_vec(&accepted).unwrap().len() < BODY_MAX);
        max["request_refused"]["detail"] = serde_json::json!("x".repeat(TEXT_MAX_BYTES + 1));
        assert!(serde_json::from_value::<InferenceError>(max).is_err());
    }
}

#[test]
fn no_capacity_is_its_own_error() {
    let error: InferenceError = round_trip("error.capacity.json");
    assert_eq!(
        error,
        InferenceError::Capacity {
            cause: CapacityCause::Pool,
            scope: CapacityScope::Person,
            retry_after_ms: Some(60_000),
            run_budget: None,
            detail: ShortText::new("5h window full until 16:00 UTC").expect("text"),
        }
    );
    assert_eq!(
        error.to_string(),
        "pool refused (person): 5h window full until 16:00 UTC"
    );
}

#[test]
fn a_capacity_refusal_names_its_cause_and_scope() {
    // The team budget stop is an admission refusal (coordinator ruling,
    // 9 November 2026): cause `budget`, scope `team`, and no retry time
    // unless the next UTC boundary is known.
    let budget: InferenceError = round_trip("error.capacity_budget.json");
    assert_eq!(
        budget,
        InferenceError::Capacity {
            cause: CapacityCause::Budget,
            scope: CapacityScope::Team,
            retry_after_ms: None,
            run_budget: None,
            detail: ShortText::new("team daily budget reached").expect("text"),
        }
    );
    assert_eq!(
        budget.to_string(),
        "budget refused (team): team daily budget reached"
    );
    // The per-person cap: cause `concurrency`, scope `person`, with the time
    // until a permit in flight returns.
    let cap: InferenceError = round_trip("error.capacity_concurrency.json");
    assert!(
        matches!(
            cap,
            InferenceError::Capacity {
                cause: CapacityCause::Concurrency,
                scope: CapacityScope::Person,
                retry_after_ms: Some(1_500),
                ..
            }
        ),
        "{cap:?}"
    );
    // Every cause with every scope encodes its members in order and decodes
    // back to the same bytes.
    for cause in CapacityCause::ALL {
        for scope in CapacityScope::ALL {
            let error = InferenceError::Capacity {
                cause: *cause,
                scope: *scope,
                retry_after_ms: Some(1),
                run_budget: None,
                detail: ShortText::new("x").expect("text"),
            };
            let json = serde_json::to_string(&error).expect("encode");
            assert_eq!(
                json,
                format!(
                    r#"{{"capacity":{{"cause":"{cause}","scope":"{scope}","retry_after_ms":1,"detail":"x"}}}}"#
                )
            );
            let back: InferenceError = serde_json::from_str(&json).expect("decode");
            assert_eq!(back, error);
            assert_eq!(serde_json::to_string(&back).expect("encode"), json);
        }
    }
}

#[test]
fn a_capacity_refusal_without_a_known_cause_and_scope_is_refused() {
    let error = refused::<InferenceError>("error.capacity_unknown_cause.json");
    assert!(
        error.contains("unknown variant `credit`, expected one of `pool`, `concurrency`, `budget`"),
        "{error}"
    );
    let error = refused::<InferenceError>("error.capacity_unknown_scope.json");
    assert!(
        error.contains("unknown variant `organization`, expected one of `team`, `person`"),
        "{error}"
    );
    // Both members are required: an absent scope is refused, never read as
    // a default, and the shape before the members no longer decodes.
    let error = refused::<InferenceError>("error.capacity_missing_scope.json");
    assert!(error.contains("missing field `scope`"), "{error}");
    let error = refused::<InferenceError>("error.capacity_without_cause.json");
    assert!(error.contains("missing field `cause`"), "{error}");
    let error = refused::<InferenceError>("error.capacity_unknown_member.json");
    assert!(error.contains("unknown field `pool`"), "{error}");
}

#[test]
fn attachments_are_canonical_base64_checked_against_their_digest() {
    // RFC 4648 section 10 test vectors.
    let vectors: [(&[u8], &str); 6] = [
        (b"f", "Zg=="),
        (b"fo", "Zm8="),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg=="),
        (b"fooba", "Zm9vYmE="),
        (b"foobar", "Zm9vYmFy"),
    ];
    for (bytes, encoded) in vectors {
        let data = InlineBytes::new(bytes.to_vec()).expect("bytes");
        assert_eq!(
            serde_json::to_string(&data).expect("encode"),
            format!("\"{encoded}\"")
        );
        let back: InlineBytes = serde_json::from_str(&format!("\"{encoded}\"")).expect("decode");
        assert_eq!(back, data);
    }
    let error = refused::<PromptMessage>("message.attachment_digest_mismatch.json");
    assert!(error.contains("is not its data's"), "{error}");
    let error = refused::<PromptMessage>("message.attachment_noncanonical.json");
    assert!(
        error.contains("bits after the data are not zero"),
        "{error}"
    );
    let error = refused::<PromptMessage>("message.attachment_unpadded.json");
    assert!(error.contains("not a multiple of four"), "{error}");
    for (text, why) in [
        ("\"\"", "bound: empty value"),
        ("\"Zm9v\\nYm9\"", "outside the standard alphabet"),
        ("\"Zm9-\"", "outside the standard alphabet"),
        ("\"Zg=a\"", "outside the standard alphabet"),
        ("\"Z===\"", "more than two padding symbols"),
        ("\"Zg==Zg==\"", "outside the standard alphabet"),
    ] {
        let error = serde_json::from_str::<InlineBytes>(text).expect_err(text);
        assert!(error.to_string().contains(why), "{text}: {error}");
    }
    // The encoded bound is checked before decoding; the decoded bound after.
    let over = format!("\"{}\"", "A".repeat(ATTACHMENT_MAX_ENCODED_BYTES + 4));
    let error = serde_json::from_str::<InlineBytes>(&over).expect_err("too long");
    assert!(
        error
            .to_string()
            .contains("6990512 bytes exceed the 6990508-byte bound"),
        "{error}"
    );
    let at_encoded_bound = format!("\"{}\"", "A".repeat(ATTACHMENT_MAX_ENCODED_BYTES));
    let error = serde_json::from_str::<InlineBytes>(&at_encoded_bound).expect_err("too many bytes");
    assert!(
        error
            .to_string()
            .contains("5242881 bytes exceed the 5242880-byte bound"),
        "{error}"
    );
    assert_eq!(
        InlineBytes::new(vec![0; ATTACHMENT_MAX_BYTES + 1]),
        Err(BoundError::TooLong {
            max: ATTACHMENT_MAX_BYTES,
            len: ATTACHMENT_MAX_BYTES + 1
        })
    );
    assert_eq!(InlineBytes::new(Vec::new()), Err(BoundError::Empty));
    assert_eq!(ATTACHMENT_MAX_ENCODED_BYTES, 6_990_508);
}

/// A catalogue read port that serves one fixed document.
struct FixedCatalog(CatalogDocument);

impl CatalogReadPort for FixedCatalog {
    fn catalog(&self) -> Result<CatalogDocument, InferenceError> {
        Ok(self.0.clone())
    }
}

#[test]
fn the_catalogue_document_is_read_through_its_port() {
    let document: CatalogDocument = round_trip("catalog.json");
    let controls: ModelControls = round_trip("model_controls.json");
    let entry = &document.models[0];
    assert_eq!(entry.controls, controls);
    // The entry keeps #93's members; its capability epoch is the document's
    // revision.
    assert_eq!(entry.model.model.as_str(), "fable");
    assert_eq!(entry.aliases.as_slice(), [name("fable-latest")]);
    assert_eq!(entry.efforts.len(), 5);
    assert_eq!(entry.context_window, Some(200_000));
    assert_eq!(entry.output_reserve, Some(32_000));
    assert!(entry.admitted);
    let port: &dyn CatalogReadPort = &FixedCatalog(document.clone());
    let read = port.catalog().expect("the catalogue");
    assert_eq!(read, document);
    // A request names the revision of the document its controls were
    // validated against.
    let request: InferenceRequest = round_trip("request.controls.json");
    assert_eq!(request.catalog_revision, read.revision);
}

#[test]
fn model_controls_round_trip() {
    let controls: ModelControls = round_trip("model_controls.json");
    let family_max: Vec<Effort> = controls
        .effort_levels
        .iter()
        .filter(|level| level.family_max)
        .map(|level| level.level)
        .collect();
    assert_eq!(family_max, [Effort::Max]);
    assert!(
        controls
            .effort_levels
            .iter()
            .all(|level| level.level != Effort::Hyperthink)
    );
    assert_eq!(
        controls.ranges.thinking_budget,
        Some(ControlRange {
            min: 1024,
            max: 64_000
        })
    );
    assert_eq!(controls.ranges.temperature_milli, None);
    assert_eq!(controls.family_options[0].kind, OptionKind::Name);
    assert_eq!(controls.source.kind, CatalogSourceKind::ProviderCorpus);
}

/// A text of three chunks: a character straddles the first chunk boundary,
/// and two- and four-byte characters fill the rest.
fn three_chunk_text() -> String {
    let mut text = "a".repeat(CONTENT_MAX_BYTES - 1);
    text.push('€');
    text.push_str(&"é".repeat(100_000));
    text.push_str(&"😀".repeat(10));
    text.push_str("\n\tend");
    text
}

/// The text parts of `message`.
fn text_chunks(message: &PromptMessage) -> Vec<&str> {
    message
        .parts()
        .iter()
        .map(|part| match part {
            Part::Text { text } => text.as_str(),
            other => panic!("expected text parts, got {other:?}"),
        })
        .collect()
}

/// Every way `chunks` fails to be the deterministic split of `text`: they
/// must concatenate to `text` byte for byte, and each must be the longest
/// prefix of the rest that ends on a character boundary within one content
/// chunk.
fn split_problems(text: &str, chunks: &[&str]) -> Vec<String> {
    let mut problems = Vec::new();
    if chunks.concat().as_bytes() != text.as_bytes() {
        problems.push("the parts do not concatenate to the text".to_owned());
    }
    let mut rest = text;
    for (index, chunk) in chunks.iter().enumerate() {
        let mut end = rest.len().min(CONTENT_MAX_BYTES);
        while !rest.is_char_boundary(end) {
            end -= 1;
        }
        if chunk.len() != end || !rest.starts_with(chunk) {
            problems.push(format!(
                "part {index} is not the longest prefix within one chunk"
            ));
            break;
        }
        rest = &rest[end..];
    }
    problems
}

#[test]
fn chunked_parts_concatenate_byte_identically() {
    let text = three_chunk_text();
    let message = PromptMessage::from_long_text(PromptRole::User, &text, Provenance::Tool)
        .expect("a long message");
    let chunks = text_chunks(&message);
    assert_eq!(chunks.len(), 3);
    assert_eq!(
        chunks[0].len(),
        CONTENT_MAX_BYTES - 1,
        "the euro sign moves on"
    );
    assert_eq!(split_problems(&text, &chunks), Vec::<String>::new());
    assert_eq!(chunks.concat().as_bytes(), text.as_bytes());
    // The split is deterministic.
    let again = PromptMessage::from_long_text(PromptRole::User, &text, Provenance::Tool)
        .expect("a long message");
    assert_eq!(again, message);
    // Nothing is rewritten or dropped: the text is refused instead.
    assert!(matches!(
        PromptMessage::from_long_text(PromptRole::User, "partial\r\nanswer", Provenance::Model),
        Err(BoundError::Alphabet { .. })
    ));
    assert_eq!(
        PromptMessage::from_long_text(PromptRole::User, "", Provenance::Model),
        Err(BoundError::Empty)
    );
    let at_bound = "a".repeat(PROMPT_PARTS_MAX * CONTENT_MAX_BYTES);
    let full = PromptMessage::from_long_text(PromptRole::User, &at_bound, Provenance::Tool)
        .expect("exactly the parts bound");
    assert_eq!(full.parts().len(), PROMPT_PARTS_MAX);
    let over = "a".repeat(PROMPT_PARTS_MAX * CONTENT_MAX_BYTES + 1);
    assert_eq!(
        PromptMessage::from_long_text(PromptRole::User, &over, Provenance::Tool),
        Err(BoundError::TooMany {
            max: PROMPT_PARTS_MAX,
            len: PROMPT_PARTS_MAX + 1
        })
    );
}

#[test]
fn a_perturbed_split_is_caught() {
    let text = three_chunk_text();
    let message = PromptMessage::from_long_text(PromptRole::User, &text, Provenance::Tool)
        .expect("a long message");
    let chunks = text_chunks(&message);
    // Move the first boundary back by one character: the bytes survive, the
    // split is no longer the deterministic one.
    let (cut, _) = chunks[0].char_indices().last().expect("a character");
    let second = format!("{}{}", &chunks[0][cut..], chunks[1]);
    let moved = [&chunks[0][..cut], second.as_str(), chunks[2]];
    assert_eq!(moved.concat(), text);
    assert_eq!(
        split_problems(&text, &moved),
        ["part 0 is not the longest prefix within one chunk"]
    );
    // Drop the last byte: the concatenation no longer reproduces the text.
    let last = &chunks[2][..chunks[2].len() - 1];
    let lossy = [chunks[0], chunks[1], last];
    assert!(
        split_problems(&text, &lossy)
            .contains(&"the parts do not concatenate to the text".to_owned())
    );
}

/// The attachments of the cap recipe fixture, and its role and provenance.
fn cap_recipe() -> (Vec<Part>, String, String) {
    let recipe: serde_json::Value = serde_json::from_str(&fixture(
        "refused/message.parts_over_message_cap.recipe.json",
    ))
    .expect("the recipe");
    let count = recipe["attachments"].as_u64().expect("a count");
    let bytes = recipe["attachment_bytes"].as_u64().expect("a size");
    let fill = u8::try_from(recipe["fill_byte"].as_u64().expect("a byte")).expect("a byte");
    let media_type = name(recipe["media_type"].as_str().expect("a media type"));
    let data = InlineBytes::new(vec![fill; usize::try_from(bytes).expect("a size")])
        .expect("within the attachment bound");
    let part = Part::Attachment(InlineBlob::new(media_type, data));
    let parts = (0..count).map(|_| part.clone()).collect();
    let role = recipe["role"].as_str().expect("a role").to_owned();
    let provenance = recipe["provenance"]
        .as_str()
        .expect("a provenance")
        .to_owned();
    (parts, role, provenance)
}

/// The wire message of `parts`.
fn message_json(parts: &[Part], role: &str, provenance: &str) -> String {
    let parts: Vec<String> = parts
        .iter()
        .map(|part| serde_json::to_string(part).expect("encode"))
        .collect();
    format!(
        r#"{{"role":"{role}","parts":[{}],"provenance":"{provenance}"}}"#,
        parts.join(",")
    )
}

#[test]
fn a_message_past_the_encoded_cap_is_refused() {
    let (parts, role, provenance) = cap_recipe();
    assert_eq!(parts.len(), 5);
    for part in &parts {
        assert!(
            size(part) <= PROMPT_PART_MAX_BYTES,
            "each part is within its bound"
        );
    }
    let sum: usize = parts.iter().map(size).sum();
    assert_eq!(sum, 34_953_210);
    // Decoding keeps a running sum and refuses at the part that passes.
    let error = serde_json::from_str::<PromptMessage>(&message_json(&parts, &role, &provenance))
        .expect_err("over the cap");
    assert!(
        error
            .to_string()
            .contains("bound: 34953210 bytes exceed the 33554432-byte bound"),
        "{error}"
    );
    // Building refuses the same parts.
    let built = PromptMessage::new(
        PromptRole::User,
        BoundedVec::new(parts.clone()).expect("five parts"),
        Provenance::Human,
    );
    assert_eq!(
        built,
        Err(BoundError::TooLong {
            max: PROMPT_MESSAGE_ENCODED_MAX,
            len: 34_953_210
        })
    );
    // One attachment fewer is legal.
    let legal = &parts[..4];
    let message: PromptMessage =
        serde_json::from_str(&message_json(legal, &role, &provenance)).expect("within the cap");
    assert_eq!(message.parts().len(), 4);
}

fn wires<E: WireEnum>() -> Vec<&'static str> {
    E::ALL.iter().map(|variant| variant.wire()).collect()
}

/// Every variant has one spelling, serde reads and writes exactly it,
/// `Display` prints it, and an unknown spelling is refused.
fn agrees<E: WireEnum + Serialize + DeserializeOwned + Debug + Display>() {
    let mut seen = BTreeSet::new();
    for variant in E::ALL {
        let wire = variant.wire();
        assert!(seen.insert(wire), "{wire} spelled twice");
        let json = serde_json::to_string(variant).expect("encode");
        assert_eq!(json, format!("\"{wire}\""));
        assert_eq!(serde_json::from_str::<E>(&json).expect("decode"), *variant);
        assert_eq!(variant.to_string(), wire);
        assert_eq!(E::from_wire(wire), Some(*variant));
    }
    assert!(serde_json::from_str::<E>("\"no_such_value\"").is_err());
}

#[test]
fn every_new_wire_enum_has_its_frozen_table() {
    agrees::<Effort>();
    assert_eq!(
        wires::<Effort>(),
        ["low", "medium", "high", "xhigh", "max", "hyperthink"]
    );
    agrees::<ReasoningSummary>();
    assert_eq!(
        wires::<ReasoningSummary>(),
        ["none", "auto", "concise", "detailed"]
    );
    agrees::<Verbosity>();
    assert_eq!(wires::<Verbosity>(), ["low", "medium", "high"]);
    agrees::<ServiceTier>();
    assert_eq!(
        wires::<ServiceTier>(),
        ["auto", "standard", "priority", "flex"]
    );
    agrees::<Control>();
    assert_eq!(
        wires::<Control>(),
        [
            "effort",
            "thinking_budget",
            "reasoning_summary",
            "verbosity",
            "temperature_milli",
            "top_p_milli",
            "top_k",
            "max_output_tokens",
            "stop",
            "tool_choice",
            "parallel_tool_calls",
            "response_format",
            "service_tier",
            "betas",
            "family_options",
        ]
    );
    agrees::<StripReason>();
    assert_eq!(
        wires::<StripReason>(),
        [
            "unsupported_by_model",
            "unsupported_by_route",
            "local_policy",
            "catalogue_unknown",
        ]
    );
    // Request-level rows are typed too; a spent budget stays a capacity cause.
    agrees::<InferenceRefusal>();
    assert_eq!(
        wires::<InferenceRefusal>(),
        [
            "no_account_connected",
            "custody_not_attached",
            "provider_unreachable",
            "confirmation_required",
            "confirmation_expired",
            "code_not_accepted",
            "no_code",
            "oauth_not_allowed_for_organization",
            "recording_invalid",
            "recording_exhausted",
            "reasoning_route_unavailable",
            "reasoning_block_unavailable",
            "control_unsupported_by_model",
            "control_unsupported_by_route",
            "family_options_invalid",
            "request_invalid",
            "operation_conflict",
            "operation_in_custody",
            "stream_retention_exceeded",
        ]
    );
    agrees::<RedeliveredContent>();
    assert_eq!(wires::<RedeliveredContent>(), ["metadata_only"]);
    agrees::<CapacityCause>();
    assert_eq!(
        wires::<CapacityCause>(),
        ["pool", "concurrency", "budget", "commission_budget"]
    );
    agrees::<CapacityScope>();
    assert_eq!(wires::<CapacityScope>(), ["team", "person"]);
    agrees::<OptionKind>();
    assert_eq!(wires::<OptionKind>(), ["bool", "integer", "milli", "name"]);
    agrees::<CatalogSourceKind>();
    assert_eq!(
        wires::<CatalogSourceKind>(),
        ["discovery", "provider_corpus"]
    );
}

#[test]
fn the_data_enums_keep_their_spellings() {
    let choices = [
        (ToolChoice::Auto, r#""auto""#),
        (ToolChoice::None, r#""none""#),
        (ToolChoice::Required, r#""required""#),
        (
            ToolChoice::Named {
                tool: Token::new("shell").expect("name"),
            },
            r#"{"named":{"tool":"shell"}}"#,
        ),
    ];
    for (choice, json) in choices {
        assert_eq!(serde_json::to_string(&choice).expect("encode"), json);
        assert_eq!(
            serde_json::from_str::<ToolChoice>(json).expect("decode"),
            choice
        );
    }
    let formats = [
        (ResponseFormat::Text, r#""text""#),
        (
            ResponseFormat::JsonSchema {
                name: name("answer"),
                schema: content(r#"{"type":"object"}"#),
                strict: true,
            },
            r#"{"json_schema":{"name":"answer","schema":"{\"type\":\"object\"}","strict":true}}"#,
        ),
    ];
    for (format, json) in formats {
        assert_eq!(serde_json::to_string(&format).expect("encode"), json);
        assert_eq!(
            serde_json::from_str::<ResponseFormat>(json).expect("decode"),
            format
        );
    }
    let scalars = [
        (OptionScalar::Bool(true), r#"{"bool":true}"#),
        (OptionScalar::Integer(-3), r#"{"integer":-3}"#),
        (OptionScalar::Milli(250), r#"{"milli":250}"#),
        (
            OptionScalar::Name(Token::new("fast").expect("name")),
            r#"{"name":"fast"}"#,
        ),
    ];
    for (scalar, json) in scalars {
        assert_eq!(serde_json::to_string(&scalar).expect("encode"), json);
        assert_eq!(
            serde_json::from_str::<OptionScalar>(json).expect("decode"),
            scalar
        );
    }
    // A family option value is a closed scalar, never a generic value.
    assert!(serde_json::from_str::<OptionScalar>(r#"{"object":{}}"#).is_err());
    assert!(serde_json::from_str::<OptionScalar>("[1,2]").is_err());
}

/// Whether `text` holds the retired spelling of the family maximum. The
/// planted case is built at run time, so no source file holds it.
fn holds_retired_spelling(text: &str) -> bool {
    text.to_ascii_lowercase().contains(&["ul", "tra"].concat())
}

#[test]
fn the_family_maximum_is_spelled_hyperthink_only() {
    // Prove the detector before trusting it.
    let planted = format!("effort {}think", ["Ul", "tra"].concat());
    assert!(holds_retired_spelling(&planted));
    assert!(!holds_retired_spelling("effort hyperthink"));

    let mut sources = vec![
        (
            "src/ports/inference.rs",
            include_str!("../src/ports/inference.rs").to_owned(),
        ),
        (
            "src/ports/inference/artefact.rs",
            include_str!("../src/ports/inference/artefact.rs").to_owned(),
        ),
        (
            "tests/ports_inference.rs",
            include_str!("ports_inference.rs").to_owned(),
        ),
    ];
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/ports/inference");
    for sub in [dir.clone(), dir.join("refused")] {
        for entry in fs::read_dir(sub).expect("the fixture directory") {
            let path = entry.expect("an entry").path();
            if path.extension().is_some_and(|ext| ext == "json") {
                let text = fs::read_to_string(path).expect("a fixture");
                sources.push(("fixture", text));
            }
        }
    }
    assert!(sources.len() > 20, "the fixtures were read");
    for (name, text) in &sources {
        assert!(!holds_retired_spelling(text), "{name} holds a retired name");
    }
    for wire in wires::<Effort>() {
        assert!(!holds_retired_spelling(wire));
    }
}

#[test]
fn list_bounds_are_refused_while_decoding() {
    let over = [r#"{"text":{"text":"x"}}"#; PROMPT_PARTS_MAX + 1].join(",");
    let error =
        serde_json::from_str::<PromptMessage>(&format!(r#"{{"role":"user","parts":[{over}]}}"#))
            .expect_err("65 parts");
    assert!(
        error
            .to_string()
            .contains("65 items exceed the bound of 64"),
        "{error}"
    );
    let exact = [r#"{"text":{"text":"x"}}"#; PROMPT_PARTS_MAX].join(",");
    let message: PromptMessage =
        serde_json::from_str(&format!(r#"{{"role":"user","parts":[{exact}]}}"#)).expect("64");
    assert_eq!(message.parts().len(), PROMPT_PARTS_MAX);

    let unset = fixture("request.unset_controls.json");
    let stops = [r#""x""#; STOP_MAX + 1].join(",");
    let json = mutate(&unset, r#""stop":[]"#, &format!(r#""stop":[{stops}]"#));
    let error = serde_json::from_str::<InferenceRequest>(&json).expect_err("9 stops");
    assert!(
        error.to_string().contains("9 items exceed the bound of 8"),
        "{error}"
    );
    let betas = [r#""b""#; BETAS_MAX + 1].join(",");
    let json = mutate(&unset, r#""betas":[]"#, &format!(r#""betas":[{betas}]"#));
    let error = serde_json::from_str::<InferenceRequest>(&json).expect_err("17 betas");
    assert!(
        error
            .to_string()
            .contains("17 items exceed the bound of 16"),
        "{error}"
    );
    let long_ref = "r".repeat(ID_MAX_BYTES + 1);
    let json = mutate(
        &fixture("event.opaque_reasoning.json"),
        r#""blk-1""#,
        &format!("\"{long_ref}\""),
    );
    let error = serde_json::from_str::<InferenceEvent>(&json).expect_err("a long reference");
    assert!(
        error
            .to_string()
            .contains("129 bytes exceed the 128-byte bound"),
        "{error}"
    );
}

/// A token of exactly `N` bytes, distinct per `n`.
fn token<const N: usize>(n: usize) -> Token<N> {
    let prefix = n.to_string();
    Token::new(&(prefix.clone() + &"t".repeat(N - prefix.len()))).expect("token")
}

/// The worst case for JSON: every byte doubles when escaped.
fn text<const N: usize>() -> Text<N> {
    Text::new(&"\"".repeat(N)).expect("text")
}

fn full<T, const N: usize>(make: impl Fn(usize) -> T) -> BoundedVec<T, N> {
    BoundedVec::new((0..N).map(make).collect()).expect("a full list")
}

/// Counts the bytes written to it.
struct Count(usize);

impl io::Write for Count {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 += bytes.len();
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The encoded size of `document`, counted without keeping the bytes.
fn size<T: Serialize>(document: &T) -> usize {
    let mut count = Count(0);
    serde_json::to_writer(&mut count, document).expect("encode");
    count.0
}

fn full_model() -> ModelRef {
    ModelRef {
        pool: token(0),
        model: token(1),
        effort: Some(token(2)),
    }
}

/// The largest attachment: [`ATTACHMENT_MAX_BYTES`] bytes, whose base64 is
/// [`ATTACHMENT_MAX_ENCODED_BYTES`] long whatever the bytes are.
fn largest_attachment() -> Part {
    let data = InlineBytes::new(vec![0xff; ATTACHMENT_MAX_BYTES]).expect("the largest data");
    Part::Attachment(InlineBlob::new(token(0), data))
}

/// The parts of the largest legal message: four worst-case attachments,
/// seventeen of the largest tool uses, and one text part that brings the sum
/// of their encodings to exactly [`PROMPT_MESSAGE_ENCODED_MAX`].
fn largest_message_parts() -> Vec<Part> {
    let attachment = largest_attachment();
    let mut parts: Vec<Part> = (0..4)
        .map(|_| attachment.clone())
        .chain((0..17).map(|n| Part::ToolUse {
            call_id: token(n),
            tool: token(n),
            arguments: text::<CONTENT_MAX_BYTES>(),
            artefact: None,
        }))
        .collect();
    let sum: usize = parts.iter().map(size).sum();
    let filler = PROMPT_MESSAGE_ENCODED_MAX - sum - size(&Part::Text { text: content("x") }) + 1;
    parts.push(Part::Text {
        text: content(&"x".repeat(filler)),
    });
    parts
}

/// The largest legal message: a tool role, the longest provenance, and parts
/// whose encodings sum to exactly [`PROMPT_MESSAGE_ENCODED_MAX`].
fn largest_message() -> PromptMessage {
    let parts = BoundedVec::new(largest_message_parts()).expect("22 parts");
    PromptMessage::new(tool_role(), parts, Provenance::LaneMessage).expect("at the cap")
}

/// The largest legal catalogue entry: every capability-record member set
/// (L11 wave 1), each at its longest spelling and every list full.
fn largest_catalog_model() -> CatalogModel {
    CatalogModel {
        model: full_model(),
        aliases: full(token),
        efforts: full(token),
        context_window: Some(u64::MAX),
        output_reserve: Some(u64::MAX),
        admitted: false,
        controls: largest_model_controls(),
        replay_rule: Some(ReplayRule::AllTurnsWhenTools),
        binding_scope: Some(BindingScope::ModelSet),
        cache_mechanism: Some(CacheMechanism::ExplicitBreakpoints {
            max: u32::MAX,
            ttls: full(|_| u64::MAX),
        }),
        thinking_modes: Some(full(|_| ThinkingMode::BudgetTokens)),
        tool_choice_under_thinking: Some(ToolChoiceUnderThinking::AutoAndNone),
        tariff: Some(ApiPriceRates {
            input: u64::MAX,
            cache_read: u64::MAX,
            cache_creation: u64::MAX,
            cache_creation_1h: Some(u64::MAX),
            output: u64::MAX,
        }),
        interleaved_field: Some(InterleavedField::ReasoningContent),
        reasoning_mode: Some(ReasoningMode::Summarized),
        tool_style: Some(ToolStyle::Native),
        strict_schema: Some(false),
        parallel_tools: Some(false),
    }
}

fn tool_role() -> PromptRole {
    PromptRole::Tool {
        call_id: token::<ID_MAX_BYTES>(0),
        is_error: false,
    }
}

/// The largest part of each kind.
fn largest_parts() -> Vec<Part> {
    vec![
        Part::Text {
            text: text::<CONTENT_MAX_BYTES>(),
        },
        Part::Reasoning {
            form: ReasoningForm::Readable,
            origin: ReasoningOrigin {
                served_model: full_model(),
                family: token(0),
                engine: Engine::ClaudeCode,
                response_id: Some(token::<OPAQUE_MAX_BYTES>(0)),
            },
            scope: Some(token(0)),
            block_ref: token(0),
            bytes: u64::MAX,
            artefact: None,
        },
        Part::ToolUse {
            call_id: token(0),
            tool: token(0),
            arguments: text::<CONTENT_MAX_BYTES>(),
            artefact: None,
        },
        Part::ToolResult {
            call_id: token(0),
            content: text::<CONTENT_MAX_BYTES>(),
            is_error: false,
        },
        largest_attachment(),
    ]
}

/// The largest legal controls: every option set, every list full, each
/// value at its longest spelling.
fn largest_controls() -> RequestControls {
    RequestControls {
        effort: Some(Effort::Hyperthink),
        thinking_budget: Some(u64::MAX),
        reasoning_summary: Some(ReasoningSummary::Detailed),
        verbosity: Some(Verbosity::Medium),
        temperature_milli: Some(u32::MAX),
        top_p_milli: Some(u32::MAX),
        top_k: Some(u32::MAX),
        max_output_tokens: Some(u64::MAX),
        stop: full(|_| text::<TEXT_MAX_BYTES>()),
        tool_choice: Some(ToolChoice::Named { tool: token(0) }),
        parallel_tool_calls: Some(false),
        response_format: Some(ResponseFormat::JsonSchema {
            name: token(0),
            schema: text::<CONTENT_MAX_BYTES>(),
            strict: false,
        }),
        service_tier: Some(ServiceTier::Priority),
        betas: full(token),
        family_options: full(|n| (token(n), OptionScalar::Name(token(n)))),
    }
}

/// The largest legal receipt: every list full of its longest entries.
fn largest_receipt() -> ControlsReceipt {
    ControlsReceipt {
        forwarded: full(|_| Control::ParallelToolCalls),
        refused: full(|n| RefusedControl {
            control: Control::ParallelToolCalls,
            item: Some(token(n)),
            reason: InferenceRefusal::ControlUnsupportedByModel,
        }),
        stripped: full(|n| StrippedControl {
            control: Control::ParallelToolCalls,
            item: Some(token(n)),
            reason: StripReason::UnsupportedByModel,
            policy: token(n),
        }),
        reasoning: full(|n| ReasoningDisposition::Refused {
            block_ref: token(n),
            reason: InferenceRefusal::ControlUnsupportedByModel,
        }),
    }
}

/// The largest legal catalogue controls. `hyperthink` is never listed as a
/// level, so the longest listed level is `medium`.
fn largest_model_controls() -> ModelControls {
    let range64 = Some(ControlRange {
        min: u64::MAX,
        max: u64::MAX,
    });
    let range32 = Some(ControlRange {
        min: u32::MAX,
        max: u32::MAX,
    });
    ModelControls {
        supported: full(|_| Control::ParallelToolCalls),
        reasoning_forms: full(|_| ReasoningForm::Readable),
        effort_levels: full(|_| EffortLevel {
            level: Effort::Medium,
            family_max: false,
        }),
        ranges: ControlRanges {
            thinking_budget: range64,
            temperature_milli: range32,
            top_p_milli: range32,
            top_k: range32,
            max_output_tokens: range64,
        },
        family_options: full(|n| FamilyOptionSpec {
            name: token(n),
            kind: OptionKind::Integer,
            min: Some(i64::MIN),
            max: Some(i64::MIN),
            choices: full(token),
        }),
        source: CatalogSource {
            kind: CatalogSourceKind::ProviderCorpus,
            reference: token(0),
            as_of_unix_ms: u64::MAX,
        },
    }
}

fn decodes_back<T: Serialize + DeserializeOwned + PartialEq + Debug>(document: &T) {
    let bytes = serde_json::to_vec(document).expect("encode");
    let back: T = serde_json::from_slice(&bytes).expect("the largest document is legal");
    assert_eq!(&back, document);
}

#[test]
fn every_new_document_fits_its_bound_at_its_worst() {
    // A part, each kind at its worst; an attachment is the largest.
    let parts = largest_parts();
    for part in &parts {
        let bytes = size(part);
        assert!(
            bytes <= PROMPT_PART_MAX_BYTES,
            "{bytes} bytes exceed {PROMPT_PART_MAX_BYTES}: {part:?}"
        );
    }
    let sizes: Vec<usize> = parts.iter().map(size).collect();
    assert_eq!(sizes, [327_700, 1_161, 327_924, 327_851, 6_990_697]);
    decodes_back(&largest_attachment());

    // The largest legal message: its parts sum to exactly the cap, it holds
    // worst-case encoded attachments, and one more byte is refused.
    let message_parts = largest_message_parts();
    let sum: usize = message_parts.iter().map(size).sum();
    assert_eq!(sum, PROMPT_MESSAGE_ENCODED_MAX);
    let message = largest_message();
    decodes_back(&message);
    assert_eq!(size(&message), 33_554_652);
    assert!(size(&message) <= PROMPT_MESSAGE_MAX_BYTES);
    assert_eq!(PROMPT_MESSAGE_ENCODED_MAX, 33_554_432);
    assert_eq!(PROMPT_MESSAGE_MAX_BYTES, 33_555_520);
    let mut over = message_parts;
    over.push(Part::Text { text: content("x") });
    let over = PromptMessage::new(
        tool_role(),
        BoundedVec::new(over).expect("23 parts"),
        Provenance::LaneMessage,
    );
    assert!(matches!(over, Err(BoundError::TooLong { .. })));

    // A request: its members other than the conversation, with #93's
    // attribution and cache intent unset (their members are #93's
    // unbounded strings and lists), fit one conversation body, and with the
    // largest message the request fits the transport bound.
    let controls = largest_controls();
    decodes_back(&controls);
    assert_eq!(size(&controls), 397_191);
    let request = InferenceRequest {
        operation_id: OperationId::new("018f6b1e-7c3a-7d4e-9f00-0123456789ab").expect("op"),
        request_class: RequestClass::SideQuestion,
        model: full_model(),
        messages: BoundedVec::empty(),
        tools: BoundedVec::empty(),
        attribution: Attribution::default(),
        cache_intent: None,
        substitution: Substitution::None,
        reasoning_scope: None,
        deadline_unix_ms: None,
        controls,
        catalog_revision: CatalogRevision(u64::MAX),
        session: Some(token(0)),
        run_budget: None,
    };
    decodes_back(&request);
    assert_eq!(size(&request), 397_932);
    assert!(size(&request) <= BODY_MAX);
    let with_message = InferenceRequest {
        messages: BoundedVec::new(vec![message]).unwrap(),
        ..request.clone()
    };
    assert_eq!(size(&with_message), size(&request) + 33_554_652);
    assert!(size(&with_message) <= INFERENCE_REQUEST_MAX_BYTES);
    assert_eq!(INFERENCE_REQUEST_MAX_BYTES, 34_604_096);

    // An outcome with the largest receipt, #93's route, cache, attempts,
    // settlement and turn key unset.
    let outcome = InferenceOutcome {
        served_model: full_model(),
        usage: Usage {
            input_tokens: Some(u64::MAX),
            output_tokens: Some(u64::MAX),
            cache_read_tokens: Some(u64::MAX),
            cache_write_tokens: Some(u64::MAX),
            reasoning_tokens: Some(u64::MAX),
        },
        request_id: Some(token(0)),
        route: None,
        cache: None,
        attempts: Vec::new(),
        settlement: None,
        turn_key: None,
        controls: largest_receipt(),
        replay: Vec::new(),
        stop: None,
        refusal: None,
    };
    decodes_back(&outcome);
    assert_eq!(size(&outcome), 25_693);
    assert!(size(&outcome) <= BODY_MAX);

    // The start errors.
    let refused = InferenceError::Refused {
        refusal: InferenceRefusal::ControlUnsupportedByModel,
        control: Some(Control::ParallelToolCalls),
        part_index: Some(u32::MAX),
    };
    decodes_back(&refused);
    // The longest cause and scope words.
    let capacity = InferenceError::Capacity {
        cause: CapacityCause::Concurrency,
        scope: CapacityScope::Person,
        retry_after_ms: Some(u64::MAX),
        run_budget: None,
        detail: text::<TEXT_MAX_BYTES>(),
    };
    decodes_back(&capacity);
    assert_eq!(size(&capacity), 8_295);

    // A catalogue entry, and the catalogue document full of them.
    let entry = largest_catalog_model();
    decodes_back(&entry);
    assert_eq!(size(&entry.controls), 21_391);
    // 26,580 bytes before the capability record; its eleven members add 732.
    assert_eq!(size(&entry), 27_312);
    assert!(size(&entry) <= BODY_MAX);
    let document = CatalogDocument {
        revision: CatalogRevision(u64::MAX),
        models: full(|_| entry.clone()),
        default_model: None,
    };
    decodes_back(&document);
    // No default model: the member is skipped, not written as null.
    assert_eq!(size(&document), 13_656_544);
    // The recorded account's default model: three NAME_MAX_BYTES (64-byte)
    // names under their keys are 226 bytes; the member's key and its comma
    // add 17.
    assert_eq!(size(&full_model()), 226);
    let document = CatalogDocument {
        default_model: Some(full_model()),
        ..document
    };
    decodes_back(&document);
    assert_eq!(size(&document), 13_656_544 + 17 + 226);
    assert_eq!(size(&document), 13_656_787);
}

#[test]
fn the_event_line_bound_is_the_one_bus_codec_line_cap() {
    // One MiB, newline included; the request frame is the larger bound.
    assert_eq!(INFERENCE_EVENT_LINE_MAX_BYTES, 1_048_576);
    const { assert!(INFERENCE_EVENT_LINE_MAX_BYTES < INFERENCE_REQUEST_MAX_BYTES) };
}

/// A tool call built through each member's checked type.
fn tool_call(
    call_id: &str,
    tool: &str,
    arguments: String,
    summary: &str,
) -> Result<InferenceEvent, BoundError> {
    Ok(InferenceEvent::ToolCall {
        call_id: Id::new(call_id)?,
        tool: Name::new(tool)?,
        arguments: ToolCallArguments::new(arguments)?,
        summary: Label::new(summary)?,
    })
}

/// Decode a tool call event whose members are as given, unchecked.
fn decode_tool_call(
    call_id: &str,
    tool: &str,
    arguments: &str,
    summary: &str,
) -> Result<InferenceEvent, String> {
    let members = serde_json::json!({
        "call_id": call_id,
        "tool": tool,
        "arguments": arguments,
        "summary": summary,
    });
    let line = serde_json::to_string(&serde_json::json!({ "tool_call": members })).expect("json");
    serde_json::from_str(&line).map_err(|error| error.to_string())
}

/// The refusal one byte past `max`.
fn one_past(max: usize) -> BoundError {
    BoundError::TooLong { max, len: max + 1 }
}

#[test]
fn a_tool_call_within_its_bounds_is_one_event_line() {
    assert_eq!(TOOL_CALL_RESERVE_BYTES, 1024);
    assert_eq!(
        TOOL_CALL_ARGUMENTS_MAX_BYTES,
        INFERENCE_EVENT_LINE_MAX_BYTES - TOOL_CALL_RESERVE_BYTES
    );
    assert_eq!(TOOL_CALL_ARGUMENTS_MAX_BYTES, 1_047_552);
    // The largest legal tool call: every member at its bound, and a summary
    // of quotes, each of which the encoding escapes into two bytes.
    let largest = tool_call(
        &"c".repeat(ID_MAX_BYTES),
        &"n".repeat(NAME_MAX_BYTES),
        "x".repeat(TOOL_CALL_ARGUMENTS_MAX_BYTES - 2),
        &"\"".repeat(LABEL_MAX_BYTES),
    )
    .expect("within every bound");
    decodes_back(&largest);
    let InferenceEvent::ToolCall { arguments, .. } = &largest else {
        unreachable!("a tool call")
    };
    assert_eq!(arguments.encoded_len(), TOOL_CALL_ARGUMENTS_MAX_BYTES);
    // The line, newline included: the rest of it fits the reserve.
    let line = size(&largest) + 1;
    assert_eq!(line - arguments.encoded_len(), 769);
    assert!(line - arguments.encoded_len() <= TOOL_CALL_RESERVE_BYTES);
    assert!(line <= INFERENCE_EVENT_LINE_MAX_BYTES, "{line}");
    // The wire shape is the one the event had before its bounds.
    let json = r#"{"tool_call":{"call_id":"toolu_01","tool":"read_file","arguments":"{\"path\":\"src/lib.rs\"}","summary":"read_file src/lib.rs"}}"#;
    let event: InferenceEvent = serde_json::from_str(json).expect("a tool call");
    assert_eq!(serde_json::to_string(&event).expect("encode"), json);
}

#[test]
fn tool_call_arguments_are_bounded_by_their_encoding_when_built() {
    let max = TOOL_CALL_ARGUMENTS_MAX_BYTES;
    // At the bound: the text and its two quotes.
    let at = ToolCallArguments::new("x".repeat(max - 2)).expect("at the bound");
    assert_eq!(at.encoded_len(), max);
    assert_eq!(at.as_str().len(), max - 2);
    // One byte past it.
    assert_eq!(
        ToolCallArguments::new("x".repeat(max - 1)),
        Err(one_past(max))
    );
    // The bound is on the encoding, not the text: an escaped quote is two
    // bytes, so half as many quotes reach it.
    let quotes = "\"".repeat((max - 2) / 2);
    let escaped = ToolCallArguments::new(quotes.clone()).expect("escaped, at the bound");
    assert_eq!(escaped.encoded_len(), max);
    assert_eq!(escaped.as_str().len(), (max - 2) / 2);
    assert_eq!(
        ToolCallArguments::new(format!("{quotes}x")),
        Err(one_past(max))
    );
    // A control character without a short escape is six bytes, `\u0001`.
    let control = ToolCallArguments::new("\u{1}").expect("a control character");
    assert_eq!(control.encoded_len(), 8);
    // The model may send none; the type keeps them as given.
    assert_eq!(ToolCallArguments::new("").expect("empty").encoded_len(), 2);
    assert_eq!(control.into_string(), "\u{1}");
    // The refusal reads back from its text, as every bound error does.
    let refusal = one_past(max);
    assert_eq!(
        BoundError::from_message(&refusal.to_string()),
        Some(refusal)
    );
}

#[test]
fn a_tool_call_member_past_its_bound_is_refused_when_built() {
    let call_id = |text: &str| tool_call(text, "shell", "{}".to_owned(), "shell");
    let tool = |text: &str| tool_call("toolu_01", text, "{}".to_owned(), "shell");
    let summary = |text: &str| tool_call("toolu_01", "shell", "{}".to_owned(), text);
    // At each bound.
    assert!(call_id(&"c".repeat(ID_MAX_BYTES)).is_ok());
    assert!(tool(&"n".repeat(NAME_MAX_BYTES)).is_ok());
    assert!(summary(&"s".repeat(LABEL_MAX_BYTES)).is_ok());
    // One byte past each.
    assert_eq!(
        call_id(&"c".repeat(ID_MAX_BYTES + 1)),
        Err(one_past(ID_MAX_BYTES))
    );
    assert_eq!(
        tool(&"n".repeat(NAME_MAX_BYTES + 1)),
        Err(one_past(NAME_MAX_BYTES))
    );
    assert_eq!(
        summary(&"s".repeat(LABEL_MAX_BYTES + 1)),
        Err(one_past(LABEL_MAX_BYTES))
    );
    // Each member's type keeps its other rules: no empty value, and its
    // alphabet (a token has no space; a label has no carriage return).
    assert_eq!(call_id(""), Err(BoundError::Empty));
    assert!(matches!(
        tool("read file"),
        Err(BoundError::Alphabet { .. })
    ));
    assert!(matches!(
        summary("read\rfile"),
        Err(BoundError::Alphabet { .. })
    ));
}

#[test]
fn a_tool_call_past_a_bound_is_refused_when_decoded() {
    let max = TOOL_CALL_ARGUMENTS_MAX_BYTES;
    // At every bound, it decodes.
    let at = decode_tool_call(
        &"c".repeat(ID_MAX_BYTES),
        &"n".repeat(NAME_MAX_BYTES),
        &"x".repeat(max - 2),
        &"s".repeat(LABEL_MAX_BYTES),
    )
    .expect("at every bound");
    let InferenceEvent::ToolCall { arguments, .. } = &at else {
        unreachable!("a tool call")
    };
    assert_eq!(arguments.encoded_len(), max);
    // One byte past the arguments' bound, in plain text and escaped.
    let past = decode_tool_call("toolu_01", "shell", &"x".repeat(max - 1), "shell")
        .expect_err("past the arguments' bound");
    assert!(past.contains(&one_past(max).to_string()), "{past}");
    let quotes = "\"".repeat((max - 2) / 2);
    assert!(decode_tool_call("toolu_01", "shell", &quotes, "shell").is_ok());
    let past = decode_tool_call("toolu_01", "shell", &format!("{quotes}x"), "shell")
        .expect_err("past the arguments' bound, escaped");
    assert!(past.contains(&one_past(max).to_string()), "{past}");
    // One byte past the call id's, the tool's and the summary's bounds.
    let cases = [
        (
            "call_id",
            "c".repeat(ID_MAX_BYTES + 1),
            "shell".to_owned(),
            "shell".to_owned(),
            ID_MAX_BYTES,
        ),
        (
            "tool",
            "toolu_01".to_owned(),
            "n".repeat(NAME_MAX_BYTES + 1),
            "shell".to_owned(),
            NAME_MAX_BYTES,
        ),
        (
            "summary",
            "toolu_01".to_owned(),
            "shell".to_owned(),
            "s".repeat(LABEL_MAX_BYTES + 1),
            LABEL_MAX_BYTES,
        ),
    ];
    for (member, call_id, tool, summary, bound) in cases {
        let refused = decode_tool_call(&call_id, &tool, "{}", &summary).expect_err(member);
        assert!(
            refused.contains(&one_past(bound).to_string()),
            "{member}: {refused}"
        );
    }
}

#[test]
fn an_attempt_reports_its_cost_basis_and_unknown_is_never_zero() {
    agrees::<CostBasisKind>();
    assert_eq!(
        wires::<CostBasisKind>(),
        ["subscription", "paid", "unknown"]
    );
    agrees::<QuotaWindow>();
    assert_eq!(wires::<QuotaWindow>(), ["five_hour", "seven_day"]);
    let basis = AttemptCostBasis {
        basis: CostBasisKind::Subscription,
        allocated_fee: None,
        quota_movement: QuotaMovements::new(vec![
            QuotaMovement::new(QuotaWindow::FiveHour, 120_000, 121_500).unwrap(),
        ])
        .unwrap(),
    };
    let json = serde_json::to_value(&basis).unwrap();
    // Not computed reads as unknown: null, never 0.
    assert_eq!(json["allocated_fee"], serde_json::Value::Null);
    assert_eq!(json["quota_movement"][0]["window"], "five_hour");
    assert_eq!(json["quota_movement"][0]["after_ppm"], 121_500);
    assert_eq!(
        serde_json::from_value::<AttemptCostBasis>(json).unwrap(),
        basis
    );
    // An unset allocation is present as null, never left out.
    let missing = r#"{"basis":"subscription","quota_movement":[]}"#;
    let error = serde_json::from_str::<AttemptCostBasis>(missing).expect_err("missing");
    assert!(
        error.to_string().contains("missing field `allocated_fee`"),
        "{error}"
    );
    // More windows than the bound are refused while decoding.
    let window = r#"{"window":"five_hour","before_ppm":0,"after_ppm":1}"#;
    let five = format!(
        r#"{{"basis":"subscription","allocated_fee":null,"quota_movement":[{}]}}"#,
        [window; QUOTA_WINDOWS_MAX + 1].join(",")
    );
    assert!(serde_json::from_str::<AttemptCostBasis>(&five).is_err());
    // A reading is at most the whole window, on construction and on decode;
    // the whole window itself is a reading.
    assert_eq!(QUOTA_PPM_MAX, 1_000_000);
    assert!(QuotaMovement::new(QuotaWindow::SevenDay, 0, QUOTA_PPM_MAX).is_ok());
    assert_eq!(
        QuotaMovement::new(QuotaWindow::SevenDay, QUOTA_PPM_MAX + 1, 0),
        Err(BoundError::OutOfRange {
            min: 0,
            max: 1_000_000,
            value: 1_000_001
        })
    );
    let accepted: AttemptCostBasis = round_trip("cost_basis.subscription.json");
    assert_eq!(accepted.quota_movement.len(), 2);
    let over = refused::<AttemptCostBasis>("cost_basis.ppm_over_window.json");
    assert!(over.contains("1000001 is outside 0..=1000000"), "{over}");
    // At most one movement per window, on construction and on decode.
    let five = QuotaMovement::new(QuotaWindow::FiveHour, 100_000, 110_000).unwrap();
    let seven = QuotaMovement::new(QuotaWindow::SevenDay, 10_000, 10_500).unwrap();
    assert!(QuotaMovements::new(vec![five, seven]).is_ok());
    assert_eq!(
        QuotaMovements::new(vec![five, seven, five]),
        Err(QuotaMovementsError::RepeatedWindow(QuotaWindow::FiveHour))
    );
    let repeated = refused::<AttemptCostBasis>("cost_basis.repeated_window.json");
    assert!(
        repeated.contains("window five_hour is reported twice"),
        "{repeated}"
    );
    // An attempt without a basis decodes, and reads as unknown.
    let attempt: AttemptFact = serde_json::from_str(
        r#"{"attempt":1,"served_model":null,"capacity_class":null,"terminal_reason":null,"started_unix_ms":null,"duration_ms":null,"settled_micros":null}"#,
    )
    .unwrap();
    assert_eq!(attempt.cost_basis, None);
}

// L11 wave 1: provider artefacts, replay dispositions, the capability
// record and tool-call finality. The account references, prices and model
// names in these fixtures are illustrative fixture values, not catalogue
// data.

/// One golden per provider artefact kind: `artefact.<kind>.json`.
const ARTEFACT_KINDS: [(ArtefactKind, ProviderApi); 8] = [
    (
        ArtefactKind::AnthropicThinkingSignature,
        ProviderApi::AnthropicMessages,
    ),
    (
        ArtefactKind::AnthropicRedactedThinking,
        ProviderApi::AnthropicMessages,
    ),
    (
        ArtefactKind::AnthropicCompaction,
        ProviderApi::AnthropicMessages,
    ),
    (
        ArtefactKind::OpenaiEncryptedReasoning,
        ProviderApi::OpenaiResponses,
    ),
    (ArtefactKind::OpenaiCompaction, ProviderApi::OpenaiResponses),
    (
        ArtefactKind::GeminiThoughtSignature,
        ProviderApi::GeminiGenerateContent,
    ),
    (
        ArtefactKind::OpenaiCompatReasoningContent,
        ProviderApi::OpenaiCompatChat,
    ),
    (
        ArtefactKind::OpenrouterReasoningDetails,
        ProviderApi::OpenaiCompatChat,
    ),
];

// req: THR-FR-09
#[test]
fn every_wave1_wire_enum_has_its_frozen_table() {
    agrees::<ArtefactKind>();
    assert_eq!(
        wires::<ArtefactKind>(),
        [
            "anthropic.thinking_signature",
            "anthropic.redacted_thinking",
            "anthropic.compaction",
            "openai.encrypted_reasoning",
            "openai.compaction",
            "gemini.thought_signature",
            "openai_compat.reasoning_content",
            "openrouter.reasoning_details",
        ]
    );
    agrees::<ProviderApi>();
    assert_eq!(
        wires::<ProviderApi>(),
        [
            "anthropic.messages",
            "openai.responses",
            "openai_compat.chat",
            "gemini.generate_content",
        ]
    );
    agrees::<ReplayRule>();
    assert_eq!(
        wires::<ReplayRule>(),
        ["never", "current_turn", "all_turns_when_tools", "all_turns"]
    );
    agrees::<BindingScope>();
    assert_eq!(
        wires::<BindingScope>(),
        ["none", "model_set", "prefix", "account"]
    );
    agrees::<ThinkingMode>();
    assert_eq!(
        wires::<ThinkingMode>(),
        [
            "disabled",
            "budget_tokens",
            "effort",
            "adaptive",
            "always_on"
        ]
    );
    agrees::<ToolChoiceUnderThinking>();
    assert_eq!(
        wires::<ToolChoiceUnderThinking>(),
        ["all", "auto_and_none", "no_tools"]
    );
    agrees::<InterleavedField>();
    assert_eq!(
        wires::<InterleavedField>(),
        ["reasoning_content", "reasoning_details", "none"]
    );
    agrees::<ReasoningMode>();
    assert_eq!(
        wires::<ReasoningMode>(),
        ["none", "readable", "summarized", "opaque"]
    );
    agrees::<ToolStyle>();
    assert_eq!(wires::<ToolStyle>(), ["native", "none"]);
}

// req: THR-FR-09
#[test]
fn every_provider_artefact_kind_has_its_golden() {
    for (kind, api) in ARTEFACT_KINDS {
        let artefact: ProviderArtefact = round_trip(&format!("artefact.{kind}.json"));
        assert_eq!(artefact.kind, kind);
        assert_eq!(artefact.provenance.api, api, "{kind}");
        assert_eq!(artefact.provenance.catalog_revision, CatalogRevision(7));
    }
    // The table names every kind exactly once.
    let named: BTreeSet<&str> = ARTEFACT_KINDS.iter().map(|(kind, _)| kind.wire()).collect();
    assert_eq!(named.len(), ArtefactKind::ALL.len());
}

// req: THR-FR-09
#[test]
fn an_unknown_artefact_kind_and_unknown_members_are_refused() {
    let error = refused::<ProviderArtefact>("artefact.unknown_kind.json");
    assert!(
        error.contains("unknown variant `anthropic.thinking`"),
        "{error}"
    );
    let golden = fixture("artefact.gemini.thought_signature.json");
    // Provider bytes never cross the port: a bytes member is refused.
    let json = mutate(
        &golden,
        r#""payload":"art_gem_sig_01","#,
        r#""payload":"art_gem_sig_01","bytes":"c2ln","#,
    );
    let error = serde_json::from_str::<ProviderArtefact>(&json).expect_err("bytes");
    assert!(
        error.to_string().contains("unknown field `bytes`"),
        "{error}"
    );
    // Provenance is strict and complete.
    let json = mutate(
        &golden,
        r#""provider":"gemini","#,
        r#""provider":"gemini","account":"me","#,
    );
    let error = serde_json::from_str::<ProviderArtefact>(&json).expect_err("account");
    assert!(
        error.to_string().contains("unknown field `account`"),
        "{error}"
    );
    let json = mutate(&golden, r#""account_ref":"acct-hk-2d6f8810","#, "");
    let error = serde_json::from_str::<ProviderArtefact>(&json).expect_err("no account_ref");
    assert!(
        error.to_string().contains("missing field `account_ref`"),
        "{error}"
    );
    // The prefix digest is the crate's payload digest, nothing looser.
    let json = mutate(
        &golden,
        r#""prefix_digest":"sha256:"#,
        r#""prefix_digest":"md5:"#,
    );
    assert!(serde_json::from_str::<ProviderArtefact>(&json).is_err());
}

// req: THR-FR-09
#[test]
fn artefacts_attach_to_reasoning_tool_use_and_the_assistant_message() {
    let message: PromptMessage = round_trip("message.assistant_artefacts.json");
    match message.parts() {
        [
            Part::Reasoning {
                artefact: Some(reasoning),
                block_ref,
                ..
            },
            Part::Text { .. },
            Part::ToolUse {
                artefact: Some(tool),
                ..
            },
        ] => {
            assert_eq!(reasoning.kind, ArtefactKind::AnthropicThinkingSignature);
            assert_eq!(block_ref.as_str(), "blk-1");
            assert_eq!(tool.kind, ArtefactKind::GeminiThoughtSignature);
        }
        other => panic!("unexpected parts {other:?}"),
    }
    assert_eq!(
        message.artefact().map(|artefact| artefact.kind),
        Some(ArtefactKind::OpenaiCompatReasoningContent)
    );
    // The one-text shortcut keeps its spelling with a message artefact.
    let text: PromptMessage = round_trip("message.assistant_text_artefact.json");
    assert_eq!(
        text.text().map(|text| text.as_str()),
        Some("The answer is 42.")
    );
    assert!(text.artefact().is_some());
    // Built, it encodes the same bytes.
    let artefact: ProviderArtefact = round_trip("artefact.openai_compat.reasoning_content.json");
    let built = PromptMessage::from_text(
        PromptRole::Assistant,
        content("The answer is 42."),
        Provenance::Model,
    )
    .with_artefact(artefact.clone())
    .expect("an assistant message");
    assert_eq!(
        serde_json::to_string(&built).expect("encode"),
        fixture("message.assistant_text_artefact.json")
    );
    // Only an assistant message carries one.
    let user = PromptMessage::from_text(PromptRole::User, content("go"), Provenance::Human);
    assert_eq!(
        user.with_artefact(artefact),
        Err(MessageArtefactError::NotAssistant)
    );
    let error = refused::<PromptMessage>("message.artefact_on_user.json");
    assert!(error.contains("only on an assistant message"), "{error}");
}

#[test]
fn every_earlier_document_decodes_and_reencodes_unchanged() {
    // The wave-1 members are additive: absent, they are not written, so
    // every earlier golden is byte for byte what it was.
    let assistant: PromptMessage = round_trip("message.assistant_parts.json");
    assert_eq!(assistant.artefact(), None);
    for name in [
        "message.user_text.json",
        "message.tool_text.json",
        "message.user_results.json",
        "message.one_tool_result.json",
    ] {
        let message: PromptMessage = round_trip(name);
        assert_eq!(message.artefact(), None, "{name}");
    }
    let _: InferenceRequest = round_trip("request.controls.json");
    let _: InferenceRequest = round_trip("request.unset_controls.json");
    let outcome: InferenceOutcome = round_trip("outcome.receipt.json");
    assert!(outcome.replay.is_empty());
    let catalog: CatalogDocument = round_trip("catalog.json");
    let model = &catalog.models[0];
    assert_eq!(model.replay_rule, None);
    assert_eq!(model.tariff, None);
    assert_eq!(model.parallel_tools, None);
    let _: InferenceEvent = round_trip("event.opaque_reasoning.json");
}

// req: THR-FR-09
#[test]
fn an_absent_artefact_has_one_spelling() {
    // `null` is not a second spelling of an absent artefact.
    let error = refused::<PromptMessage>("message.artefact_null.json");
    assert!(error.contains("invalid type: null"), "{error}");
    let json = mutate(
        &fixture("message.assistant_parts.json"),
        r#""bytes":3100"#,
        r#""bytes":3100,"artefact":null"#,
    );
    let error = serde_json::from_str::<PromptMessage>(&json).expect_err("null");
    assert!(error.to_string().contains("invalid type: null"), "{error}");
    let json = mutate(
        &fixture("message.assistant_parts.json"),
        r#""arguments":"{\"command\":\"cargo test\"}""#,
        r#""arguments":"{\"command\":\"cargo test\"}","artefact":null"#,
    );
    assert!(serde_json::from_str::<PromptMessage>(&json).is_err());
}

#[test]
fn replay_dispositions_round_trip_and_name_their_artefact() {
    let rows: Vec<ReplayDisposition> = round_trip("replay.dispositions.json");
    let names: Vec<String> = rows
        .iter()
        .map(|row| {
            let json = serde_json::to_value(row).expect("encode");
            json.as_object()
                .and_then(|object| object.keys().next().cloned())
                .unwrap_or_default()
        })
        .collect();
    assert_eq!(
        names,
        [
            "sent",
            "dropped_unreadable",
            "dropped_prefix_changed",
            "dropped_account_bound",
            "dropped_scope_changed",
            "substituted",
            "refused_open_turn",
        ]
    );
    let artefacts: Vec<&str> = rows.iter().map(|row| row.artefact().as_str()).collect();
    assert_eq!(
        artefacts,
        [
            "art_anth_sig_01",
            "art_anth_red_01",
            "art_anth_cmp_01",
            "art_oai_enc_01",
            "art_scope_changed_01",
            "art_or_rd_01",
            "art_gem_sig_01",
        ]
    );
    let outcome: InferenceOutcome = round_trip("outcome.replay.json");
    assert_eq!(outcome.replay, rows);
}

#[test]
fn a_substitution_names_what_was_sent_by_type() {
    let row: ReplayDisposition = round_trip("replay.substituted.json");
    assert_eq!(
        row,
        ReplayDisposition::Substituted {
            artefact: Token::new("art_or_rd_01").expect("a token"),
            with: ReplaySubstitute::Artefact {
                kind: ArtefactKind::OpenaiCompatReasoningContent,
                payload: Token::new("art_compat_rc_02").expect("a token"),
            },
        }
    );
    let neutral: ReplayDisposition = round_trip("replay.substituted_neutral.json");
    assert!(matches!(
        neutral,
        ReplayDisposition::Substituted {
            with: ReplaySubstitute::Neutral,
            ..
        }
    ));
    // `with` is typed: a free word, or no `with`, is refused.
    let error = refused::<ReplayDisposition>("replay.substituted_untyped.json");
    assert!(
        error.contains("unknown variant `reasoning_content`"),
        "{error}"
    );
    let error = refused::<ReplayDisposition>("replay.substituted_without_with.json");
    assert!(error.contains("missing field `with`"), "{error}");
}

#[test]
fn an_unknown_replay_disposition_is_refused() {
    let error = refused::<ReplayDisposition>("replay.unknown_disposition.json");
    assert!(error.contains("unknown variant `dropped`"), "{error}");
    // The removed reasoning row's word is not a replay row either.
    assert!(serde_json::from_str::<ReplayDisposition>(r#"{"wrapped":{"artefact":"a"}}"#).is_err());
    let json = mutate(
        &fixture("replay.substituted.json"),
        r#""kind":"openai_compat.reasoning_content""#,
        r#""kind":"openai_compat.reasoning""#,
    );
    assert!(serde_json::from_str::<ReplayDisposition>(&json).is_err());
    let json = mutate(
        &fixture("replay.substituted_neutral.json"),
        r#""neutral""#,
        r#""summary""#,
    );
    assert!(serde_json::from_str::<ReplayDisposition>(&json).is_err());
    let json = mutate(
        &fixture("replay.substituted.json"),
        r#""artefact":"art_or_rd_01""#,
        r#""artefact":"art_or_rd_01","reason":"x""#,
    );
    let error = serde_json::from_str::<ReplayDisposition>(&json).expect_err("member");
    assert!(
        error.to_string().contains("unknown field `reason`"),
        "{error}"
    );
}

#[test]
fn the_catalogue_carries_the_capability_record() {
    let document: CatalogDocument = round_trip("catalog.capabilities.json");
    let [claude, compat] = document.models.as_slice() else {
        panic!("two models");
    };
    assert_eq!(claude.replay_rule, Some(ReplayRule::AllTurnsWhenTools));
    assert_eq!(claude.binding_scope, Some(BindingScope::ModelSet));
    match &claude.cache_mechanism {
        Some(CacheMechanism::ExplicitBreakpoints { max, ttls }) => {
            assert_eq!(*max, 4);
            assert_eq!(ttls.as_slice(), [300, 3600]);
        }
        other => panic!("unexpected mechanism {other:?}"),
    }
    assert_eq!(
        claude.tool_choice_under_thinking,
        Some(ToolChoiceUnderThinking::AutoAndNone)
    );
    // The tariff is the money module's integer rates, with the cache-write
    // TTL split.
    let tariff = claude.tariff.expect("a tariff");
    assert_eq!(tariff.cache_creation, 6_250_000);
    assert_eq!(tariff.cache_creation_1h, Some(10_000_000));
    // An unstated cell is absent, never defaulted.
    assert_eq!(claude.interleaved_field, None);
    assert_eq!(
        compat.cache_mechanism,
        Some(CacheMechanism::AutomaticPrefix)
    );
    assert_eq!(
        compat.interleaved_field,
        Some(InterleavedField::ReasoningContent)
    );
    assert_eq!(compat.tariff.and_then(|t| t.cache_creation_1h), None);
    assert_eq!(compat.strict_schema, Some(false));
    // A stated cell is never `null`.
    let error = refused::<CatalogDocument>("catalog.capability_null.json");
    assert!(error.contains("invalid type: null"), "{error}");
}

#[test]
fn the_capability_vocabularies_refuse_unknown_spellings() {
    let golden = fixture("catalog.capabilities.json");
    for (from, to) in [
        (
            r#""replay_rule":"current_turn""#,
            r#""replay_rule":"sometimes""#,
        ),
        (r#""binding_scope":"none""#, r#""binding_scope":"org""#),
        (
            r#""cache_mechanism":"automatic_prefix""#,
            r#""cache_mechanism":"implicit""#,
        ),
        (
            r#""thinking_modes":["always_on"]"#,
            r#""thinking_modes":["on"]"#,
        ),
        (
            r#""tool_choice_under_thinking":"all""#,
            r#""tool_choice_under_thinking":"any""#,
        ),
        (
            r#""interleaved_field":"reasoning_content""#,
            r#""interleaved_field":"reasoning""#,
        ),
        (
            r#""reasoning_mode":"readable""#,
            r#""reasoning_mode":"visible""#,
        ),
        (r#""strict_schema":false"#, r#""strict_schema":"no""#),
        (
            r#""output":1680000}"#,
            r#""output":1680000,"cache_creation_30m":1}"#,
        ),
        (r#""input":560000"#, r#""input":0.56"#),
    ] {
        let json = mutate(&golden, from, to);
        assert!(
            serde_json::from_str::<CatalogDocument>(&json).is_err(),
            "{to} decoded"
        );
    }
    let json = mutate(
        &golden,
        r#""tool_style":"native","strict_schema":false"#,
        r#""tool_style":"prompted","strict_schema":false"#,
    );
    assert!(serde_json::from_str::<CatalogDocument>(&json).is_err());
    let over = ["300"; CACHE_TTLS_MAX + 1].join(",");
    let json = mutate(
        &golden,
        r#""ttls":[300,3600]"#,
        &format!(r#""ttls":[{over}]"#),
    );
    assert!(serde_json::from_str::<CatalogDocument>(&json).is_err());
}

#[test]
fn a_tool_call_is_final_and_a_delta_is_provisional() {
    let delta: InferenceEvent = round_trip("event.tool_call_delta.json");
    assert_eq!(
        delta,
        InferenceEvent::ToolCallDelta {
            call_id: Id::new("toolu_01").unwrap(),
            tool: "shell".to_owned(),
            arguments_delta: r#"{"command":"car"#.to_owned(),
        }
    );
    let call: InferenceEvent = round_trip("event.tool_call.json");
    let InferenceEvent::ToolCall {
        call_id, arguments, ..
    } = call
    else {
        panic!("a tool call");
    };
    assert_eq!(call_id.as_str(), "toolu_01");
    assert_eq!(arguments.as_str(), r#"{"command":"cargo test"}"#);
    // The delta carries no final arguments, and the final event no delta.
    let json = mutate(
        &fixture("event.tool_call_delta.json"),
        r#""arguments_delta""#,
        r#""arguments""#,
    );
    assert!(serde_json::from_str::<InferenceEvent>(&json).is_err());
    let json = mutate(
        &fixture("event.tool_call.json"),
        r#""summary":"shell: cargo test""#,
        r#""summary":"shell: cargo test","arguments_delta":"x""#,
    );
    assert!(serde_json::from_str::<InferenceEvent>(&json).is_err());
}

/// The largest legal provider artefact: the longest kind and wire, every
/// token at its bound.
fn largest_artefact() -> ProviderArtefact {
    ProviderArtefact {
        kind: ArtefactKind::OpenaiCompatReasoningContent,
        payload: token::<OPAQUE_MAX_BYTES>(0),
        provenance: ArtefactProvenance {
            provider: token(0),
            api: ProviderApi::GeminiGenerateContent,
            served_model: full_model(),
            account_ref: AccountRef::new(token::<OPAQUE_MAX_BYTES>(0).as_str()).expect("a ref"),
            prefix_digest: Digest::new(&format!("sha256:{}", "0".repeat(64))).expect("a digest"),
            catalog_revision: CatalogRevision(u64::MAX),
            produced_at_unix_ms: u64::MAX,
        },
    }
}

// req: THR-FR-09
#[test]
fn artefact_bearing_documents_fit_their_bounds_at_their_worst() {
    let artefact = largest_artefact();
    decodes_back(&artefact);
    assert_eq!(size(&artefact), 1_636);
    // A part with the largest artefact: 12 bytes of member name beside it.
    let mut parts = largest_parts();
    for part in &mut parts {
        if let Part::Reasoning { artefact: slot, .. } | Part::ToolUse { artefact: slot, .. } = part
        {
            *slot = Some(artefact.clone());
        }
    }
    let sizes: Vec<usize> = parts.iter().map(size).collect();
    assert_eq!(sizes, [327_700, 2_809, 329_572, 327_851, 6_990_697]);
    for part in &parts {
        assert!(size(part) <= PROMPT_PART_MAX_BYTES);
        decodes_back(part);
    }

    // A message-level artefact counts in the message's encoded sum: on the
    // largest parts it is refused, and on parts short of the cap by its size
    // it fits, within the message bound.
    let at_cap = PromptMessage::new(
        PromptRole::Assistant,
        BoundedVec::new(largest_message_parts()).expect("22 parts"),
        Provenance::Model,
    )
    .expect("at the cap");
    assert!(matches!(
        at_cap.with_artefact(artefact.clone()),
        Err(MessageArtefactError::Bound(BoundError::TooLong { .. }))
    ));
    let mut short = largest_message_parts();
    let Some(Part::Text { text: filler }) = short.pop() else {
        panic!("the filler is the last part");
    };
    short.push(Part::Text {
        text: content(&filler.as_str()[size(&artefact)..]),
    });
    let sum: usize = short.iter().map(size).sum();
    assert_eq!(sum + size(&artefact), PROMPT_MESSAGE_ENCODED_MAX);
    let message = PromptMessage::new(
        PromptRole::Assistant,
        BoundedVec::new(short).expect("22 parts"),
        Provenance::Model,
    )
    .expect("short of the cap")
    .with_artefact(artefact)
    .expect("at the cap with the artefact");
    decodes_back(&message);
    assert_eq!(size(&message), 33_554_517);
    assert!(size(&message) <= PROMPT_MESSAGE_MAX_BYTES);
}

#[test]
fn account_connect_wire_matches_the_ruled_shape_and_bounds() {
    use hv_contracts::ports::inference::*;
    for size in [0, ACCOUNT_CONNECT_CODE_MAX] {
        let json = serde_json::to_string(&"x".repeat(size)).unwrap();
        let paste: PastedCode = serde_json::from_str(&json).unwrap();
        assert_eq!(paste.as_str().len(), size);
        assert_eq!(serde_json::to_string(&paste).unwrap(), json);
        assert_eq!(format!("{paste:?}"), "PastedCode([REDACTED])");
    }
    let too_long = serde_json::to_string(&"x".repeat(ACCOUNT_CONNECT_CODE_MAX + 1)).unwrap();
    assert!(serde_json::from_str::<PastedCode>(&too_long).is_err());
    assert!(serde_json::from_str::<PastedCode>(r#"{"code":"secret"}"#).is_err());
    assert!(
        serde_json::from_value::<AccountConnectMessage>(serde_json::json!({
            "start_recording": {"recording": "/x", "extra": 1}
        }))
        .is_err()
    );
    assert!(
        serde_json::from_str::<AccountConnectStart>(r#"{"provider":"claude","confirmed":true}"#)
            .is_err()
    );
    assert!(serde_json::from_str::<AccountConnectStart>(r#"{"provider":"codex"}"#).is_err());
    let op = OperationId::from_fields(1_800_000_000_000, 7, 11);
    let finish = serde_json::json!({"operation_id":op,"paste":"code#state"});
    let decoded: AccountConnectFinish = serde_json::from_value(finish.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), finish);
    let mut with_confirmation = finish;
    with_confirmation["confirmed_unix_ms"] = serde_json::json!(1_800_000_000_001_u64);
    assert!(serde_json::from_value::<AccountConnectFinish>(with_confirmation).is_err());
    let recording = serde_json::json!({"start_recording":{"recording":"/tmp/fixture.sse"}});
    let decoded: AccountConnectMessage = serde_json::from_value(recording.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), recording);
    let extra = serde_json::json!({"start_recording":{"recording":"/tmp/fixture.sse","extra":1}});
    assert!(serde_json::from_value::<AccountConnectMessage>(extra).is_err());
    assert_eq!(ConnectProvider::Recorded.to_string(), "recorded");
    let confirmation =
        serde_json::json!({"operation_id":op,"confirmed_unix_ms":1_800_000_000_001_u64});
    let decoded: PersonPresentConfirmation = serde_json::from_value(confirmation.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), confirmation);
    let receipt = serde_json::json!({"schema":"hypervibe.inference.account.connect/1","operation_id":op,"account":{"account_ref":"acct-local-1","email":"ana@example.com","revision":1},"availability":"unknown","custody":{"mode":"claude-account","text":"Throttle holds it on this machine"}});
    let decoded: AccountConnectReceipt = serde_json::from_value(receipt.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), receipt);
    let recorded = serde_json::json!({"schema":"hypervibe.inference.account.connect/1","operation_id":op,"account":{"account_ref":"recorded/fixture","email":null,"revision":1},"availability":"unknown","custody":{"mode":"recorded","text":"recorded"}});
    let decoded: AccountConnectReceipt = serde_json::from_value(recorded.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), recorded);
}

#[test]
fn account_connect_recording_operation_id_is_optional_and_never_null() {
    use hv_contracts::ident::OperationId;
    let operation = OperationId::from_fields(1_800_000_000_000, 7, 11);
    let absent = serde_json::json!({
        "start_recording": {"recording": "/tmp/fixture.sse"}
    });
    let with_operation = serde_json::json!({
        "start_recording": {
            "recording": "/tmp/fixture.sse",
            "operation_id": operation
        }
    });
    let decoded: AccountConnectMessage = serde_json::from_value(with_operation.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), with_operation);
    let decoded: AccountConnectMessage = serde_json::from_value(absent.clone()).unwrap();
    assert_eq!(serde_json::to_value(decoded).unwrap(), absent);
    assert!(
        serde_json::from_value::<AccountConnectMessage>(serde_json::json!({
            "start_recording": {"recording": "/tmp/fixture.sse", "operation_id": null}
        }))
        .is_err(),
        "OBSERVED null operation_id accepted; EXPECTED a decode refusal"
    );
}

/// The custody statement is a closed pair: exactly `mode` and `text`, in one
/// of the two combinations the daemon writes. Anything else is refused, so a
/// reader never takes a third member, a crossed pair or a different text for
/// a custody claim. The scan test `no_value_in_production` keeps the decoder
/// typed; this test keeps it closed.
#[test]
fn account_connect_custody_is_a_closed_pair() {
    let encrypted =
        serde_json::json!({"mode":"claude-account","text":"Throttle holds it on this machine"});
    let decoded: AccountConnectCustody = serde_json::from_value(encrypted.clone()).unwrap();
    assert_eq!(decoded, AccountConnectCustody::Encrypted);
    assert_eq!(serde_json::to_value(decoded).unwrap(), encrypted);
    let recorded = serde_json::json!({"mode":"recorded","text":"recorded"});
    let decoded: AccountConnectCustody = serde_json::from_value(recorded.clone()).unwrap();
    assert_eq!(decoded, AccountConnectCustody::Recorded);
    assert_eq!(serde_json::to_value(decoded).unwrap(), recorded);
    let refused = [
        (
            "an unknown third member",
            serde_json::json!({"mode":"recorded","text":"recorded","extra":1}),
        ),
        ("a missing text", serde_json::json!({"mode":"recorded"})),
        ("a missing mode", serde_json::json!({"text":"recorded"})),
        ("an empty object", serde_json::json!({})),
        (
            "a crossed pair, recorded mode with the claude-account text",
            serde_json::json!({"mode":"recorded","text":"Throttle holds it on this machine"}),
        ),
        (
            "a crossed pair, claude-account mode with the recorded text",
            serde_json::json!({"mode":"claude-account","text":"recorded"}),
        ),
        (
            "a wrong text",
            serde_json::json!({"mode":"claude-account","text":"encrypted"}),
        ),
        (
            "an unknown mode",
            serde_json::json!({"mode":"vault","text":"recorded"}),
        ),
        (
            "a null text",
            serde_json::json!({"mode":"recorded","text":null}),
        ),
        ("a bare string", serde_json::json!("recorded")),
    ];
    for (name, value) in refused {
        assert!(
            serde_json::from_value::<AccountConnectCustody>(value).is_err(),
            "OBSERVED {name} decoded as a custody statement; EXPECTED a refusal"
        );
    }
}

fn bound_decode<T: DeserializeOwned + Debug>(value: serde_json::Value, expected: BoundError) {
    let error = serde_json::from_value::<T>(value).unwrap_err();
    assert_eq!(BoundError::from_message(&error.to_string()), Some(expected));
}

fn bound_round_trip<T: Serialize + DeserializeOwned + Debug>(value: &T) -> usize {
    let bytes = serde_json::to_vec(value).unwrap();
    let decoded: T = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
    bytes.len()
}

#[test]
fn inference_messages_max_fill_and_one_over() {
    let message = PromptMessage::from_text(PromptRole::User, content("x"), Provenance::Human);
    let mut request: InferenceRequest =
        serde_json::from_str(&fixture("request.unset_controls.json")).unwrap();
    request.messages = BoundedVec::new(vec![message.clone(); INFERENCE_MESSAGES_MAX]).unwrap();
    bound_round_trip(&request);
    let over = vec![message; INFERENCE_MESSAGES_MAX + 1];
    let expected = BoundError::TooMany {
        max: INFERENCE_MESSAGES_MAX,
        len: INFERENCE_MESSAGES_MAX + 1,
    };
    assert_eq!(
        BoundedVec::<_, INFERENCE_MESSAGES_MAX>::new(over.clone()),
        Err(expected.clone())
    );
    let mut wire = serde_json::to_value(&request).unwrap();
    wire["messages"] = serde_json::to_value(over).unwrap();
    bound_decode::<InferenceRequest>(wire, expected);
}

#[test]
fn inference_tools_max_fill_and_one_over() {
    let tool = ToolSpec::new("shell", "Run a command.", None).unwrap();
    let mut request: InferenceRequest =
        serde_json::from_str(&fixture("request.unset_controls.json")).unwrap();
    request.tools = BoundedVec::new(vec![tool.clone(); INFERENCE_TOOLS_MAX]).unwrap();
    bound_round_trip(&request);
    // Independent fixed contract boundary: raising the implementation limit
    // must make this refusal red, rather than moving the test with it.
    let over = vec![tool; 257];
    let expected = BoundError::TooMany { max: 256, len: 257 };
    assert_eq!(
        BoundedVec::<_, INFERENCE_TOOLS_MAX>::new(over.clone()),
        Err(expected.clone())
    );
    let mut wire = serde_json::to_value(&request).unwrap();
    wire["tools"] = serde_json::to_value(over).unwrap();
    bound_decode::<InferenceRequest>(wire, expected);
}

#[test]
fn tool_spec_members_max_fill_and_one_over() {
    let tool = ToolSpec::new(
        &"n".repeat(NAME_MAX_BYTES),
        &"\n".repeat(CONTENT_MAX_BYTES),
        Some("x".repeat(TOOL_INPUT_SCHEMA_MAX_BYTES - 2)),
    )
    .unwrap();
    let measured = bound_round_trip(&tool);
    println!("MEASURED largest ToolSpec encoding: {measured} bytes");
    assert_eq!(measured, 1_375_340);
    assert_eq!(
        tool.input_schema.as_ref().unwrap().encoded_len(),
        TOOL_INPUT_SCHEMA_MAX_BYTES
    );
    for (field, max, over) in [
        ("name", NAME_MAX_BYTES, "n".repeat(NAME_MAX_BYTES + 1)),
        (
            "description",
            CONTENT_MAX_BYTES,
            "x".repeat(CONTENT_MAX_BYTES + 1),
        ),
        (
            "input_schema",
            TOOL_INPUT_SCHEMA_MAX_BYTES,
            "x".repeat(TOOL_INPUT_SCHEMA_MAX_BYTES - 1),
        ),
    ] {
        let expected = BoundError::TooLong { max, len: max + 1 };
        let built = match field {
            "name" => ToolSpec::new(&over, "description", None),
            "description" => ToolSpec::new("shell", &over, None),
            _ => ToolSpec::new("shell", "description", Some(over.clone())),
        };
        assert_eq!(built, Err(expected.clone()));
        let mut wire = serde_json::to_value(&tool).unwrap();
        wire[field] = serde_json::json!(over);
        bound_decode::<ToolSpec>(wire, expected);
    }
    let escaped = "\n".repeat((TOOL_INPUT_SCHEMA_MAX_BYTES - 2) / 2);
    let schema = ToolInputSchema::new(escaped.clone()).unwrap();
    assert_eq!(bound_round_trip(&schema), TOOL_INPUT_SCHEMA_MAX_BYTES);
    let over = format!("{escaped}x");
    let expected = BoundError::TooLong {
        max: TOOL_INPUT_SCHEMA_MAX_BYTES,
        len: TOOL_INPUT_SCHEMA_MAX_BYTES + 1,
    };
    assert_eq!(ToolInputSchema::new(over.clone()), Err(expected.clone()));
    bound_decode::<ToolInputSchema>(serde_json::json!(over), expected);
    assert_eq!(ToolSpec::new("", "", None), Err(BoundError::Empty));
    bound_decode::<ToolSpec>(
        serde_json::json!({"name":"", "description":"", "input_schema":null}),
        BoundError::Empty,
    );
    let error = Content::new("\u{1}").unwrap_err();
    assert_eq!(ToolSpec::new("shell", "\u{1}", None), Err(error.clone()));
    bound_decode::<ToolSpec>(
        serde_json::json!({"name":"shell", "description":"\u{1}", "input_schema":null}),
        error,
    );
}

#[test]
fn inference_event_members_max_fill_and_one_over() {
    for reasoning in [false, true] {
        let text = content(&"\n".repeat(CONTENT_MAX_BYTES));
        let event = if reasoning {
            InferenceEvent::ReasoningDelta {
                form: ReasoningForm::Readable,
                text,
            }
        } else {
            InferenceEvent::TextDelta { text }
        };
        let measured = bound_round_trip(&event) + 1;
        println!("MEASURED delta reasoning={reasoning}: {measured} bytes including newline");
        assert!(measured <= INFERENCE_EVENT_LINE_MAX_BYTES);
        assert_eq!(measured, if reasoning { 327_730 } else { 327_698 });
        let over = "x".repeat(CONTENT_MAX_BYTES + 1);
        let expected = BoundError::TooLong {
            max: CONTENT_MAX_BYTES,
            len: CONTENT_MAX_BYTES + 1,
        };
        assert_eq!(Content::new(&over), Err(expected.clone()));
        let mut wire = serde_json::to_value(&event).unwrap();
        if reasoning {
            wire["reasoning_delta"]["text"] = serde_json::json!(over);
        } else {
            wire["text_delta"] = serde_json::json!(over);
        }
        bound_decode::<InferenceEvent>(wire, expected);
    }
    let delta = InferenceEvent::ToolCallDelta {
        call_id: Id::new(&"i".repeat(ID_MAX_BYTES)).unwrap(),
        tool: "shell".into(),
        arguments_delta: String::new(),
    };
    bound_round_trip(&delta);
    let over = "i".repeat(ID_MAX_BYTES + 1);
    let expected = BoundError::TooLong {
        max: ID_MAX_BYTES,
        len: ID_MAX_BYTES + 1,
    };
    assert_eq!(Id::new(&over), Err(expected.clone()));
    let mut wire = serde_json::to_value(delta).unwrap();
    wire["tool_call_delta"]["call_id"] = serde_json::json!(over);
    bound_decode::<InferenceEvent>(wire, expected);
    let failure = InferenceEvent::Failed {
        reason: name(&"r".repeat(NAME_MAX_BYTES)),
        retryable: false,
    };
    bound_round_trip(&failure);
    let over = "r".repeat(NAME_MAX_BYTES + 1);
    let expected = BoundError::TooLong {
        max: NAME_MAX_BYTES,
        len: NAME_MAX_BYTES + 1,
    };
    assert_eq!(Name::new(&over), Err(expected.clone()));
    bound_decode::<InferenceEvent>(
        serde_json::json!({"failed":{"reason":over,"retryable":false}}),
        expected,
    );
    bound_round_trip(&InferenceEvent::Failed {
        reason: name("tool_call_too_large"),
        retryable: false,
    });
}

#[test]
fn inference_failure_names_and_refusal_fixtures_fit() {
    #[cfg(feature = "conv-rocket-app")]
    for reason in hv_contracts::conversation::rocket_app::ExitReason::ALL {
        Name::new(reason.wire()).unwrap();
    }
    let reasons = [
        "budget_refused",
        "event_too_large",
        "inference_refused",
        "messages_too_many",
        "metered_attempt_unanswered",
        "stream_interrupted",
        "stream_retention_exceeded",
        "tool_call_invalid",
        "tool_call_too_large",
        "tool_spec_too_large",
        "tools_too_many",
        "upstream_api",
        "upstream_authentication",
        "upstream_error",
        "upstream_invalid_request",
        "upstream_not_found",
        "upstream_overloaded",
        "upstream_permission",
        "upstream_rate_limit",
        "upstream_request_too_large",
    ];
    for reason in reasons {
        let value = Name::new(reason).unwrap();
        assert!(
            value
                .as_str()
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_')
        );
        bound_round_trip(&InferenceEvent::Failed {
            reason: value,
            retryable: false,
        });
    }
    for status in 100..=999 {
        Name::new(&format!("upstream_status_{status}")).unwrap();
    }
    for reason in [
        "messages_too_many",
        "tools_too_many",
        "tool_spec_too_large",
        "event_too_large",
    ] {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(format!("{reason}.json"));
        let bytes = fs::read(path).unwrap();
        let event: InferenceEvent = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            event,
            InferenceEvent::Failed {
                reason: name(reason),
                retryable: false
            }
        );
        assert_eq!(
            serde_json::to_vec(&event).unwrap(),
            bytes.strip_suffix(b"\n").unwrap()
        );
    }
}

/// The paid start answers no `auth_url`: the member is absent on the wire,
/// never null, and a null refuses on decode (AR-3).
#[test]
fn account_connect_started_auth_url_is_absent_never_null() {
    use hv_contracts::ports::inference::AccountConnectStarted;
    let op = OperationId::from_fields(1_800_000_000_000, 7, 11);
    let paid: AccountConnectStarted =
        serde_json::from_value(serde_json::json!({"operation_id": op})).unwrap();
    assert!(paid.auth_url.is_none());
    let encoded = serde_json::to_value(&paid).unwrap();
    assert!(
        encoded.get("auth_url").is_none(),
        "OBSERVED {encoded}; EXPECTED no auth_url member"
    );
    let subscription: AccountConnectStarted = serde_json::from_value(serde_json::json!({
        "operation_id": op,
        "auth_url": "https://claude.ai/oauth/authorize?state=fixture-state"
    }))
    .unwrap();
    assert!(subscription.auth_url.is_some());
    assert!(
        serde_json::from_value::<AccountConnectStarted>(
            serde_json::json!({"operation_id": op, "auth_url": null})
        )
        .is_err(),
        "OBSERVED a null auth_url accepted; EXPECTED a decode refusal"
    );
}

// VIBE-3628 (a): the Tool role's flag is typed; a role built with it set
// writes it, and an ordinary result writes nothing new.
#[test]
fn the_tool_role_flag_is_typed_and_written_when_set() {
    let denied: PromptMessage = round_trip("message.denied_tool_text.json");
    assert!(matches!(
        &denied.role,
        PromptRole::Tool { call_id, is_error: true } if call_id.as_str() == "toolu_01"
    ));
    let role = PromptRole::Tool {
        call_id: Id::new("toolu_01").expect("id"),
        is_error: true,
    };
    assert_eq!(
        serde_json::to_string(&role).expect("encode"),
        r#"{"tool":{"call_id":"toolu_01","is_error":true}}"#
    );
    let ordinary = PromptRole::Tool {
        call_id: Id::new("toolu_01").expect("id"),
        is_error: false,
    };
    assert_eq!(
        serde_json::to_string(&ordinary).expect("encode"),
        r#"{"tool":{"call_id":"toolu_01"}}"#
    );
}

/// CAD-3765's FINAL line for the end of a wait for the model service, and
/// its opening words, are the letters a program copied from the ticket's
/// comment 50845426 (updatedAt 2026-11-27T00:31:22.941Z) into the fixture:
/// one source for the engine's error item and the row's key.
#[test]
fn the_model_service_away_ending_is_cad_3765s_final_line() {
    use hv_contracts::ports::inference::{MODEL_SERVICE_AWAY_ENDING, MODEL_SERVICE_AWAY_OPENING};
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/cad-3765-final-50845426.json"))
            .expect("the FINAL fixture");
    assert_eq!(fixture["comment"], "50845426-3355-493a-85a8-777887322ed0");
    assert_eq!(
        MODEL_SERVICE_AWAY_ENDING,
        fixture["line"].as_str().expect("line")
    );
    assert_eq!(
        MODEL_SERVICE_AWAY_OPENING,
        fixture["opening"].as_str().expect("opening")
    );
    assert!(
        MODEL_SERVICE_AWAY_ENDING.starts_with(&format!("{MODEL_SERVICE_AWAY_OPENING} \u{b7} "))
    );
    assert!(
        !MODEL_SERVICE_AWAY_ENDING.contains('\u{2019}'),
        "OBSERVED the typographic apostrophe U+2019; EXPECTED the plain apostrophe, byte 0x27"
    );
    assert!(
        MODEL_SERVICE_AWAY_OPENING.is_ascii(),
        "the opening is ASCII"
    );
    assert_eq!(
        MODEL_SERVICE_AWAY_OPENING
            .bytes()
            .filter(|byte| *byte == 0x27)
            .count(),
        1,
        "one plain apostrophe, byte 0x27"
    );
}

/// CAD-3768's FINAL line for a model call that ended at once is the letters
/// a program copied from the ticket's comment f1862ba1 (updatedAt
/// 2026-11-27T00:55:33.500Z) into the fixture.
#[test]
fn the_model_call_failed_sentence_is_cad_3768s_final_line() {
    use hv_contracts::ports::inference::MODEL_CALL_FAILED_SENTENCE;
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("fixtures/cad-3768-final-f1862ba1.json"))
            .expect("the FINAL fixture");
    assert_eq!(fixture["comment"], "f1862ba1-c361-44e8-ad6f-c2ae9180cb3c");
    assert_eq!(
        MODEL_CALL_FAILED_SENTENCE,
        fixture["line"].as_str().expect("line")
    );
    assert!(
        !MODEL_CALL_FAILED_SENTENCE.contains('\u{2019}'),
        "OBSERVED the typographic apostrophe U+2019; EXPECTED none"
    );
}
