//! Spec B section 1.4 test 5: the session identities' grammars (PRD section
//! 5B.19, RKT-CM-8; harness model HC-5 items 7 and 8) and the
//! metadata-only observation (DM-SESSION-OBSERVATION).

mod contract_values;

use std::collections::BTreeSet;

use contract_values::keys_of;
use hv_contracts::ident::Generation;
use hv_contracts::ports::identity::{
    CustomName, IdentityError, NativeSessionId, ObservationKind, SessionAlias, SessionObservation,
    SessionRef, SessionUlid,
};
use hv_contracts::ports::messaging::LaneAddress;

const NATIVE: &str = "rk_01JC3X9V8Q7M5N4P2R1T0W6YZA";

#[test]
fn native_session_ids_follow_the_registered_grammar() {
    assert_eq!(NativeSessionId::parse(NATIVE).unwrap().as_str(), NATIVE);
    let body = &NATIVE[3..];
    for bad in [
        "rk_01jc3x9v8q7m5n4p2r1t0w6yza".to_owned(),
        format!("rk_{}", &body[..25]),
        format!("rk_{body}A"),
        format!("rk_{}I", &body[..25]),
        format!("rk_{}L", &body[..25]),
        format!("rk_{}O", &body[..25]),
        format!("rk_{}U", &body[..25]),
        format!("rk_{}-", &body[..25]),
        format!("rk-{body}"),
        body.to_owned(),
        String::new(),
    ] {
        assert!(NativeSessionId::parse(&bad).is_err(), "{bad:?} parsed");
    }
    assert!(serde_json::from_str::<NativeSessionId>("\"rk_short\"").is_err());
}

#[test]
fn ulids_are_crockford() {
    assert!(SessionUlid::parse("01JC3X9V8Q7M5N4P2R1T0W6YZA").is_ok());
    assert!(SessionUlid::parse("01JC3X9V8Q7M5N4P2R1T0W6YZ").is_err());
    assert!(SessionUlid::parse("01JC3X9V8Q7M5N4P2R1T0W6YZI").is_err());
}

#[test]
fn aliases_are_three_lowercase_words() {
    assert!(SessionAlias::parse("brisk-amber-lantern").is_ok());
    // The word bounds are inclusive: three and twelve letters pass.
    assert!(SessionAlias::parse("abc-defghijklmno-xyz").is_ok());
    for bad in [
        "@board.slug",
        "brisk-amber",
        "brisk-amber-lantern-four",
        "Brisk-amber-lantern",
        "br-amber-lantern",
        "brisk-amber-lanternlanterns",
        "brisk_amber_lantern",
        "brisk-amber-lantern2",
    ] {
        assert!(SessionAlias::parse(bad).is_err(), "{bad:?} parsed");
    }
}

#[test]
fn an_alias_is_never_a_lane_address_and_a_name_never_starts_with_at() {
    assert!(LaneAddress::parse("brisk-amber-lantern").is_err());
    assert!(CustomName::parse("@x").is_err());
    assert!(CustomName::parse("").is_err());
    assert!(CustomName::parse("Release review").is_ok());
    assert!(CustomName::parse(&"n".repeat(64)).is_ok());
    assert!(CustomName::parse(&"n".repeat(65)).is_err());
    assert!(CustomName::parse("line\nbreak").is_err());
}

#[test]
fn observations_carry_no_content() {
    let observation = SessionObservation {
        native_session_id: NativeSessionId::parse(NATIVE).unwrap(),
        generation: Generation(2),
        kind: ObservationKind::TurnCompleted,
        at_unix_ms: 1_762_610_460_000,
    };
    let keys = keys_of(&observation);
    for content in ["text", "content", "prompt"] {
        assert!(!keys.contains(content), "an observation carries {content}");
    }
    let expected: BTreeSet<String> = ["native_session_id", "generation", "kind", "at_unix_ms"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(keys, expected);
    let json = serde_json::to_value(&observation).unwrap();
    assert_eq!(json["kind"], "turn_completed");
}

#[test]
fn references_are_tagged_by_kind() {
    let reference = SessionRef::Alias(SessionAlias::parse("brisk-amber-lantern").unwrap());
    let json = serde_json::to_value(&reference).unwrap();
    assert_eq!(
        json,
        serde_json::json!({ "kind": "alias", "value": "brisk-amber-lantern" })
    );
    assert_eq!(
        serde_json::from_value::<SessionRef>(json).unwrap(),
        reference
    );
    let planted = serde_json::json!({ "kind": "alias", "value": "@board.slug" });
    assert!(serde_json::from_value::<SessionRef>(planted).is_err());
}

#[test]
fn refusals_have_the_exec_reason_spellings() {
    let taken = serde_json::to_value(IdentityError::SessionNameTaken).unwrap();
    assert_eq!(taken, "session_name_taken");
    let disabled = serde_json::to_value(IdentityError::RegistryDisabled).unwrap();
    assert_eq!(disabled, "registry_disabled");
    let invalid = serde_json::to_value(IdentityError::Invalid {
        reason: "the session cursor is invalid".to_owned(),
    })
    .unwrap();
    assert_eq!(
        invalid,
        serde_json::json!({ "invalid": { "reason": "the session cursor is invalid" } })
    );
    let exit_reasons = contract_values::list("exec.exit_reasons", "values");
    assert!(exit_reasons.contains(&"session_name_taken".to_owned()));
}
