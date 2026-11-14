//! The commission card (S15, HV-02): the `/hypercode` draft as a `commission`
//! item, the `work/commission` server request it opens, and the answer that
//! commits it or revises it as a new commission. Written before the types
//! (tests first, the standing method): every case is red by name at the base,
//! where `rocket.app/1` has no commission item and no commission request.
//!
//! The wire forms are fixed here, byte for byte, as the J13 provisional row
//! r7 in `docs/architecture/decisions.md` spells them; the schema export,
//! the goldens and the conformance kit that carry them are integrate's
//! re-bless at composition.

#![cfg(feature = "conv-rocket-app")]

use hv_contracts::conversation::rocket_app::{
    AnswerBody, BoundedVec, CommissionAnswer, CommissionCard, CommissionDecision, CommissionRecipe,
    CommissionState, CommissionTerms, ItemBody, ItemKind, Name, ServerRequestPayload, ShortText,
    WireEnum,
};
use hv_contracts::ports::work::{CommissionDeadline, RecipePin};
use hv_contracts::workspace::DirtyInputs;

/// A draft card's terms, as the engine composes them from `/hypercode`.
const TERMS: &str = r#"{"objective":"Fix the anchor parser so select:: keeps nested anchors, with a regression test.","source":{"repository":null,"base":"3f574290aa1b2c3d4e5f60718293a4b5c6d7e8f9","dirty":null},"recipe":{"profile":"rust-node","argv":["scripts/check.sh","--fast"],"pin":{"digest":"sha256:f833673e2c3ac8cc8c20393fde437cc631d3059a22843162feb8a63f644c5ad6","settings_revision":17}},"deadline":{"minutes":2880},"deadline_at_unix_ms":null}"#;

/// The recipe's pin: the SHA-256 of `{"argv":["scripts/check.sh","--fast"],"profile":"rust-node"}`
/// (compact, sorted keys), read at settings revision 17.
const RECIPE_DIGEST: &str =
    "sha256:f833673e2c3ac8cc8c20393fde437cc631d3059a22843162feb8a63f644c5ad6";

fn card_json(state: &str) -> String {
    format!(
        r#"{{"request":"req-6","operation_id":"0193f1c2-7a4e-7d10-9b2c-3f5e6a7b8c9d","revision":1,"generation":1,"commission":{TERMS},"state":{state}}}"#
    )
}

#[test]
fn a_draft_commission_card_decodes_and_re_encodes_byte_for_byte() {
    let json = card_json(r#"{"kind":"draft","body":{}}"#);
    let card: CommissionCard = serde_json::from_str(&json).expect("a draft commission card");
    assert_eq!(card.state, CommissionState::Draft {});
    assert_eq!(
        card.commission.objective.as_str(),
        "Fix the anchor parser so select:: keeps nested anchors, with a regression test."
    );
    assert_eq!(card.commission.recipe.profile.as_str(), "rust-node");
    assert_eq!(card.commission.deadline.minutes.get(), 2880);
    let encoded = serde_json::to_string(&card).expect("encode");
    assert_eq!(
        encoded, json,
        "OBSERVED the re-encoded draft card differs; EXPECTED byte parity with the fixture"
    );
}

#[test]
fn a_commissioned_card_names_its_commission_and_a_superseded_one_its_successor() {
    let commissioned = card_json(r#"{"kind":"commissioned","body":{"commission":"c-7f3a2"}}"#);
    let card: CommissionCard = serde_json::from_str(&commissioned).expect("a commissioned card");
    assert!(matches!(
        &card.state,
        CommissionState::Commissioned { commission } if commission.as_str() == "c-7f3a2"
    ));
    assert_eq!(serde_json::to_string(&card).unwrap(), commissioned);
    let superseded =
        card_json(r#"{"kind":"superseded","body":{"commission":"c-7f3a2","by":"c-8b1d4"}}"#);
    let card: CommissionCard = serde_json::from_str(&superseded).expect("a superseded card");
    assert!(matches!(
        &card.state,
        CommissionState::Superseded { commission, by }
            if commission.as_str() == "c-7f3a2" && by.as_str() == "c-8b1d4"
    ));
    assert_eq!(serde_json::to_string(&card).unwrap(), superseded);
}

#[test]
fn the_commission_item_kind_and_request_payload_are_spelled_commission() {
    assert_eq!(ItemKind::Commission.wire(), "commission");
    let item = format!(
        r#"{{"kind":"commission","body":{}}}"#,
        card_json(r#"{"kind":"draft","body":{}}"#)
    );
    let body: ItemBody = serde_json::from_str(&item).expect("a commission item body");
    assert!(matches!(body, ItemBody::Commission(_)));
    assert_eq!(serde_json::to_string(&body).unwrap(), item);
    let payload = format!(r#"{{"kind":"work/commission","body":{TERMS}}}"#);
    let request: ServerRequestPayload =
        serde_json::from_str(&payload).expect("a work/commission payload");
    assert!(matches!(request, ServerRequestPayload::Commission(_)));
    assert_eq!(serde_json::to_string(&request).unwrap(), payload);
    let options: Vec<String> = CommissionDecision::options()
        .into_iter()
        .map(|option| option.id.to_string())
        .collect();
    assert_eq!(
        options,
        ["commit", "revise"],
        "the card's two options, in order"
    );
}

#[test]
fn the_answer_commits_or_revises_and_nothing_else() {
    for (json, decision) in [
        (
            r#"{"kind":"commission","body":{"kind":"commit","body":{}}}"#,
            CommissionDecision::Commit,
        ),
        (
            r#"{"kind":"commission","body":{"kind":"revise","body":{}}}"#,
            CommissionDecision::Revise,
        ),
    ] {
        let body: AnswerBody = serde_json::from_str(json).expect("a commission answer");
        let AnswerBody::Commission(answer) = &body else {
            panic!("OBSERVED {body:?}; EXPECTED a commission answer");
        };
        assert_eq!(answer.decision(), decision);
        assert_eq!(serde_json::to_string(&body).unwrap(), json);
    }
    assert!(
        serde_json::from_str::<CommissionAnswer>(r#"{"kind":"accept","body":{}}"#).is_err(),
        "a result word is not a commission answer"
    );
    let _: CommissionTerms = serde_json::from_str(TERMS).unwrap();
}

#[test]
fn a_zero_deadline_is_refused_at_decode() {
    let zero_deadline = TERMS.replace(r#""minutes":2880"#, r#""minutes":0"#);
    assert!(serde_json::from_str::<CommissionTerms>(&zero_deadline).is_err());
}

// ---- S15 r8: the seven facts' wire half (EXP-FR-40, the coordinator's route (a)) ----

#[test]
fn the_recipe_pin_is_the_digest_of_profile_and_argv_at_the_settings_revision() {
    // req: EXP-FR-40
    let argv = BoundedVec::new(vec![
        ShortText::new("scripts/check.sh").unwrap(),
        ShortText::new("--fast").unwrap(),
    ])
    .unwrap();
    let pin = RecipePin::of(&Name::new("rust-node").unwrap(), argv.as_slice(), Some(17));
    assert_eq!(
        pin.digest.as_str(),
        RECIPE_DIGEST,
        "OBSERVED {}; EXPECTED the sha256 of the compact sorted recipe document",
        pin.digest.as_str()
    );
    assert_eq!(pin.settings_revision, Some(17));
    let pinned = CommissionRecipe::pinned(Name::new("rust-node").unwrap(), argv.clone(), Some(17));
    assert_eq!(pinned.pin, pin, "pinned() and of() agree");
    // A file-sourced recipe has the same digest and no settings revision.
    let from_file = RecipePin::of(&Name::new("rust-node").unwrap(), argv.as_slice(), None);
    assert_eq!(from_file.digest, pin.digest);
    assert_eq!(from_file.settings_revision, None);
    // Another argv is another digest: the pin binds the command, not the name.
    let other = RecipePin::of(
        &Name::new("rust-node").unwrap(),
        &[ShortText::new("scripts/check.sh").unwrap()],
        Some(17),
    );
    assert_ne!(other.digest, pin.digest);
    // On the wire the pin is always present: an unpinned recipe is refused.
    let unpinned = TERMS.replace(
        &format!(r#","pin":{{"digest":"{RECIPE_DIGEST}","settings_revision":17}}"#),
        "",
    );
    assert_ne!(unpinned, TERMS);
    assert!(
        serde_json::from_str::<CommissionTerms>(&unpinned).is_err(),
        "OBSERVED an unpinned recipe decoded; EXPECTED refused (plant: never unpinned)"
    );
}

#[test]
fn the_source_carries_s14s_dirty_inputs_or_null_for_a_workspace_not_checked() {
    // req: EXP-FR-40
    let terms: CommissionTerms = serde_json::from_str(TERMS).unwrap();
    assert_eq!(
        terms.source.dirty, None,
        "null reads `workspace not checked`"
    );
    let clean = TERMS.replace(
        r#""dirty":null"#,
        r#""dirty":{"count":0,"digest":"sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"#,
    );
    let terms: CommissionTerms = serde_json::from_str(&clean).expect("a clean workspace");
    let dirty: DirtyInputs = terms.source.dirty.clone().expect("observed");
    assert_eq!(dirty.count, 0, "a count of zero reads `clean`");
    assert_eq!(serde_json::to_string(&terms).unwrap(), clean);
    let three = clean.replace(r#""count":0"#, r#""count":3"#);
    let terms: CommissionTerms = serde_json::from_str(&three).expect("a dirty workspace");
    assert_eq!(
        terms.source.dirty.map(|d| d.count),
        Some(3),
        "reads `dirty`"
    );
    // The member is required: a source with a bare base is refused (plant 5).
    let bare = TERMS.replace(r#","dirty":null"#, "");
    assert_ne!(bare, TERMS);
    assert!(
        serde_json::from_str::<CommissionTerms>(&bare).is_err(),
        "OBSERVED a bare base decoded; EXPECTED the dirty member required"
    );
}

#[test]
fn a_draft_deadline_carries_minutes_and_a_sealed_one_its_instant() {
    // req: EXP-FR-40
    let deadline = CommissionDeadline::minutes(std::num::NonZeroU32::new(2880).unwrap());
    assert_eq!(
        serde_json::to_string(&deadline).unwrap(),
        r#"{"minutes":2880}"#,
        "the deadline's own spelling is unchanged"
    );
    assert_eq!(
        deadline.instant_at(1_763_128_800_000),
        1_763_128_800_000 + 2880 * 60_000,
        "the instant is the commit time plus the minutes"
    );
    let draft: CommissionTerms = serde_json::from_str(TERMS).unwrap();
    assert_eq!(
        draft.deadline_at_unix_ms, None,
        "a draft carries no instant"
    );
    // The member is required: absent reads as a refusal, null is the draft.
    let absent = TERMS.replace(r#","deadline_at_unix_ms":null"#, "");
    assert_ne!(absent, TERMS);
    assert!(serde_json::from_str::<CommissionTerms>(&absent).is_err());
    // A commissioned card carries the sealed instant in its terms.
    let committed = card_json(r#"{"kind":"commissioned","body":{"commission":"c-7f3a2"}}"#)
        .replace(
            r#""deadline_at_unix_ms":null"#,
            r#""deadline_at_unix_ms":1763301600000"#,
        );
    let card: CommissionCard = serde_json::from_str(&committed).expect("a commissioned card");
    assert_eq!(card.commission.deadline_at_unix_ms, Some(1_763_301_600_000));
    assert_eq!(card.commission.deadline.minutes.get(), 2880);
    assert_eq!(serde_json::to_string(&card).unwrap(), committed);
}

#[test]
fn the_card_state_words_are_draft_commissioned_and_superseded_and_never_commit() {
    // req: EXP-FR-40 (plant 3: `commit` is a wire option id, never a state word)
    let commission = hv_contracts::ports::work::CommissionId::new("c-7f3a2").unwrap();
    let by = hv_contracts::ports::work::CommissionId::new("c-8b1d4").unwrap();
    let words: Vec<String> = [
        CommissionState::Draft {},
        CommissionState::Commissioned {
            commission: commission.clone(),
        },
        CommissionState::Superseded { commission, by },
    ]
    .iter()
    .map(|state| {
        serde_json::to_value(state).unwrap()["kind"]
            .as_str()
            .unwrap()
            .to_owned()
    })
    .collect();
    assert_eq!(
        words,
        ["draft", "commissioned", "superseded"],
        "OBSERVED {words:?}; EXPECTED the e2e goldens' three state words"
    );
    assert!(
        !words
            .iter()
            .any(|word| word == "commit" || word == "committed"),
        "the option id `commit` is never a state word"
    );
    assert!(
        serde_json::from_str::<CommissionState>(r#"{"kind":"commit"}"#).is_err(),
        "a state spelled by the option word is refused"
    );
}
