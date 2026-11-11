//! Mention contract checks for HV-38, PRD-RKT RKT-UX-26, and A36.
//! Vocabulary pins use the registry overlay; the donor copies stay verbatim.

mod contract_values;

use std::collections::HashSet;

use hv_contracts::ident::{LABEL_MAX_BYTES, NAME_MAX_BYTES, OPAQUE_MAX_BYTES};
use hv_contracts::mention::{
    MentionKind, MentionOrigin, MentionRef, MentionRefusal, ReservedPrefix,
};
use hv_contracts::model::WireEnum;
use serde_json::{Value, json};

const REFERENCE: &str = r#"{"provider":"throttle","kind":"route","id":"model:pool/model","revision":"catalog:revision-a","label":"Display model"}"#;

fn reference() -> MentionRef {
    serde_json::from_str(REFERENCE).expect("the independent reference fixture")
}

fn words<E: WireEnum>() -> Vec<&'static str> {
    E::ALL.iter().map(|value| value.wire()).collect()
}

fn check_vocabulary<
    E: WireEnum + serde::Serialize + serde::de::DeserializeOwned + std::fmt::Debug,
>(
    member: &str,
    expected: &[&str],
) {
    assert_eq!(words::<E>(), expected, "the specification's wire order");
    assert_eq!(words::<E>(), contract_values::list("mention", member));
    for value in E::ALL {
        let encoded = serde_json::to_string(value).expect("encode a vocabulary word");
        assert_eq!(encoded, format!("\"{}\"", value.wire()));
        assert_eq!(serde_json::from_str::<E>(&encoded).unwrap(), *value);
    }
    for unknown in [r#""unknown""#, r#"{"kind":"context"}"#, "null", "0"] {
        assert!(serde_json::from_str::<E>(unknown).is_err(), "{unknown}");
    }
}

#[test]
fn vocabularies_are_closed_and_pinned_in_contract_order() {
    check_vocabulary::<MentionKind>("kinds", &["context", "address", "route", "invoke"]);
    check_vocabulary::<MentionOrigin>(
        "origins",
        &[
            "typed",
            "picked",
            "pasted",
            "output",
            "tool_result",
            "attachment",
        ],
    );
    check_vocabulary::<ReservedPrefix>(
        "prefixes",
        &[
            "gh", "lin", "model", "file", "lane", "res", "skill", "tool", "ds",
        ],
    );
    check_vocabulary::<MentionRefusal>("refusals", &["unavailable", "stale", "ambiguous"]);
    for revealing in [r#""no_access""#, r#""not_found""#] {
        assert!(serde_json::from_str::<MentionRefusal>(revealing).is_err());
    }
}

#[test]
fn a_reference_round_trips_with_exact_fields_and_display_text() {
    let expected: Value = serde_json::from_str(REFERENCE).unwrap();
    let decoded = reference();
    assert_eq!(serde_json::to_value(&decoded).unwrap(), expected);
    assert_eq!(serde_json::to_string(&decoded).unwrap(), REFERENCE);
    assert_eq!(decoded.provider.as_str(), "throttle");
    assert_eq!(decoded.kind, MentionKind::Route);
    assert_eq!(decoded.id.as_str(), "model:pool/model");
    assert_eq!(decoded.revision.as_str(), "catalog:revision-a");
    assert_eq!(decoded.label.as_str(), "Display model");
    for kind in MentionKind::ALL {
        let mut document = expected.clone();
        document["kind"] = json!(kind.wire());
        let decoded: MentionRef = serde_json::from_value(document.clone()).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), document);
    }
}

#[test]
fn every_string_refuses_empty_over_bound_and_invalid_alphabet() {
    let mut maximum: Value = serde_json::from_str(REFERENCE).unwrap();
    maximum["kind"] = json!("context");
    for (field, bound) in [
        ("provider", NAME_MAX_BYTES),
        ("id", OPAQUE_MAX_BYTES),
        ("revision", OPAQUE_MAX_BYTES),
        ("label", LABEL_MAX_BYTES),
    ] {
        maximum[field] = json!("x".repeat(bound));
        for invalid in [String::new(), "x".repeat(bound + 1), "bad\u{0}".to_owned()] {
            let mut document = maximum.clone();
            document[field] = json!(invalid);
            assert!(
                serde_json::from_value::<MentionRef>(document).is_err(),
                "{field} must refuse an invalid value"
            );
        }
        if field != "label" {
            let mut document = maximum.clone();
            document[field] = json!("not a token");
            assert!(
                serde_json::from_value::<MentionRef>(document).is_err(),
                "{field}"
            );
        }
    }
    let decoded: MentionRef = serde_json::from_value(maximum.clone()).expect("all fields at bound");
    assert_eq!(serde_json::to_value(decoded).unwrap(), maximum);
    let mut unicode = maximum;
    unicode["label"] = json!("é".repeat(LABEL_MAX_BYTES / "é".len()));
    assert!(serde_json::from_value::<MentionRef>(unicode.clone()).is_ok());
    unicode["label"] = json!(format!("{}x", unicode["label"].as_str().unwrap()));
    assert!(
        serde_json::from_value::<MentionRef>(unicode).is_err(),
        "the bound counts bytes"
    );
}

#[test]
fn unknown_and_missing_fields_are_refused() {
    let original: Value = serde_json::from_str(REFERENCE).unwrap();
    let mut unknown = original.clone();
    unknown["access"] = json!("allowed");
    let error = serde_json::from_value::<MentionRef>(unknown).unwrap_err();
    assert!(
        error.to_string().contains("unknown field `access`"),
        "{error}"
    );
    for field in ["provider", "kind", "id", "revision", "label"] {
        let mut document = original.clone();
        assert!(document.as_object_mut().unwrap().remove(field).is_some());
        assert!(
            serde_json::from_value::<MentionRef>(document).is_err(),
            "{field}"
        );
    }
}

#[test]
fn labels_never_identify_and_revision_changes_identity() {
    let original = reference();
    let mut relabeled = original.clone();
    relabeled.label = "Another display label".try_into().unwrap();
    assert_eq!(original.key(), relabeled.key());
    assert_eq!(original, relabeled);
    let mut identities = HashSet::new();
    assert!(identities.insert(original.clone()));
    assert!(
        !identities.insert(relabeled.clone()),
        "hashing must also exclude the label"
    );
    assert_ne!(
        serde_json::to_value(&original).unwrap(),
        serde_json::to_value(&relabeled).unwrap()
    );

    let mut revised = relabeled;
    revised.revision = "catalog:revision-b".try_into().unwrap();
    assert_ne!(original.key(), revised.key());
    assert_ne!(original, revised);
    assert!(identities.insert(revised));
    let mut provider = original.clone();
    provider.provider = "another-provider".try_into().unwrap();
    assert_ne!(original.key(), provider.key());
    let mut kind = original.clone();
    kind.kind = MentionKind::Context;
    assert_ne!(original.key(), kind.key());
    let mut id = original.clone();
    id.id = "role:control".try_into().unwrap();
    assert_ne!(original.key(), id.key());
}

#[test]
fn only_typed_and_picked_origins_are_live() {
    assert!(MentionOrigin::Typed.is_live());
    assert!(MentionOrigin::Picked.is_live());
    for origin in ["pasted", "output", "tool_result", "attachment"] {
        let decoded: MentionOrigin = serde_json::from_value(json!(origin)).unwrap();
        assert!(!decoded.is_live(), "{origin} text must stay inert");
    }
    let live: Vec<_> = MentionOrigin::ALL
        .iter()
        .filter(|origin| origin.is_live())
        .copied()
        .collect();
    assert_eq!(live, [MentionOrigin::Typed, MentionOrigin::Picked]);
}

#[test]
fn resources_admit_context_and_invoke_and_refuse_route_and_address() {
    assert!(ReservedPrefix::Res.admits(MentionKind::Context));
    assert!(ReservedPrefix::Res.admits(MentionKind::Invoke));
    assert!(!ReservedPrefix::Res.admits(MentionKind::Route));
    assert!(!ReservedPrefix::Res.admits(MentionKind::Address));
    for prefix in ReservedPrefix::ALL {
        if *prefix != ReservedPrefix::Res {
            for kind in MentionKind::ALL {
                assert!(
                    prefix.admits(*kind),
                    "other prefixes defer kind checks to providers"
                );
            }
        }
    }
}

#[test]
fn routes_use_only_nonempty_model_or_role_ids() {
    let original: Value = serde_json::from_str(REFERENCE).unwrap();
    for id in ["model:pool/model", "role:control"] {
        let mut document = original.clone();
        document["id"] = json!(id);
        assert!(
            serde_json::from_value::<MentionRef>(document).is_ok(),
            "{id}"
        );
    }
    for id in [
        "model:",
        "role:",
        "pool/model",
        "lane:worker",
        "resource:cpu",
    ] {
        let mut document = original.clone();
        document["id"] = json!(id);
        assert!(
            serde_json::from_value::<MentionRef>(document).is_err(),
            "{id}"
        );
    }
}

#[test]
fn the_registration_applies_to_both_copies_and_retires_when_the_registry_catches_up() {
    let overlay = contract_values::overlay();
    let rows = contract_values::parse_registrations(&overlay).unwrap();
    let mention = rows
        .iter()
        .find(|row| row.value == "mention")
        .expect("the overlay registers mention");
    assert_eq!(mention.value, "mention");
    assert_eq!(mention.owner, "rocket");
    assert_eq!(mention.authority, "PRD-RKT RKT-UX-26; decision A36");
    assert_eq!(mention.tracking, "HV-38");
    assert_eq!(
        mention
            .members
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["kinds", "origins", "prefixes", "refusals"]
    );
    for mut values in [
        contract_values::pinned_values(),
        contract_values::pinned_registry()["values"].clone(),
    ] {
        assert!(
            values.get("mention").is_none(),
            "the pinned copies stay verbatim"
        );
        contract_values::try_amend(&mut values).expect("the overlay applies");
        assert_eq!(
            values["mention"],
            serde_json::to_value(&mention.members).unwrap()
        );
        let error = contract_values::try_register_with(&mut values, std::slice::from_ref(mention))
            .expect_err("retire a stale registration");
        assert!(
            error.contains("mention already exists: retire the registration"),
            "{error}"
        );
    }
    assert_eq!(
        contract_values::values()["mention"],
        contract_values::registry()["values"]["mention"]
    );
}

#[test]
fn malformed_registration_provenance_and_vocabularies_are_refused() {
    let original = contract_values::overlay();
    for field in ["value", "members", "owner", "authority", "tracking"] {
        let mut document = original.clone();
        assert!(
            document["registrations"][0]
                .as_object_mut()
                .unwrap()
                .remove(field)
                .is_some()
        );
        assert!(
            contract_values::parse_registrations(&document).is_err(),
            "missing {field}"
        );
    }
    for field in ["value", "owner", "authority", "tracking"] {
        let mut document = original.clone();
        document["registrations"][0][field] = json!("");
        assert!(
            contract_values::parse_registrations(&document).is_err(),
            "empty {field}"
        );
    }
    let mut unknown = original.clone();
    unknown["registrations"][0]["trackng"] = json!("HV-38");
    assert!(contract_values::parse_registrations(&unknown).is_err());
    for members in [
        json!({}),
        json!({"kinds": []}),
        json!({"kinds": [""]}),
        json!({"kinds": ["context", "context"]}),
        json!({"": ["context"]}),
    ] {
        let mut document = original.clone();
        document["registrations"][0]["members"] = members;
        assert!(contract_values::parse_registrations(&document).is_err());
    }
    let rows = contract_values::parse_registrations(&original).unwrap();
    let mut values = contract_values::pinned_values();
    let duplicate = [rows[0].clone(), rows[0].clone()];
    assert!(contract_values::try_register_with(&mut values, &duplicate).is_err());
}
