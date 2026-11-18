//! DA-ENGINE additions are registered in Integration's existing words overlay.
#![cfg(feature = "conv-rocket-app")]
mod common;
mod contract_values;
use hv_contracts::conversation::rocket_app::schema::WireSchema;
use hv_contracts::conversation::rocket_app::*;
use serde_json::Value;

fn registered(overlay: &Value, kind: &str, member: &str) -> bool {
    overlay["rocket_app_words"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| {
            row["type"] == kind
                && row["owner"] == "integration"
                && row["authority"].as_str().is_some_and(|s| !s.is_empty())
                && row["tracking"] == "DA-ENGINE"
                && row["members"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|word| word == member)
        })
}

#[test]
fn new_protocol_words_have_a_registration_and_a_schema_member() {
    let overlay = contract_values::overlay();
    for (kind, shape) in [
        ("EffectChange", EffectChange::schema()),
        ("ItemStatus", ItemStatus::schema()),
        ("ApprovalBody", ApprovalBody::schema()),
        ("ApprovalPolicy", ApprovalPolicy::schema()),
        ("GrantCeiling", GrantCeiling::schema()),
        ("ErrorBody", ErrorBody::schema()),
        ("InferenceRefusalDetail", InferenceRefusalDetail::schema()),
        ("ExecResult", ExecResult::schema()),
        ("MessageBody", MessageBody::schema()),
        ("ReplyControls", ReplyControls::schema()),
        ("OmissionReason", OmissionReason::schema()),
    ] {
        let row = overlay["rocket_app_words"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["type"] == kind)
            .unwrap();
        for member in row["members"].as_array().unwrap() {
            let word = member.as_str().unwrap();
            assert!(registered(&overlay, kind, word));
            assert!(
                shape["properties"].get(word).is_some()
                    || shape["enum"]
                        .as_array()
                        .is_some_and(|values| values.contains(member)),
                "{kind}.{word} is absent from its schema"
            );
            let mut sabotage = overlay.clone();
            sabotage["rocket_app_words"] = Value::Array(Vec::new());
            assert!(
                !registered(&sabotage, kind, word),
                "an unregistered word must fail"
            );
        }
    }
}

#[test]
fn cancellation_and_denial_are_terminal_and_refuse_unknown_fields() {
    for status in [ItemStatus::Cancelled, ItemStatus::Denied] {
        assert!(status.is_terminal());
        let item = common::item(1, status, common::error_item());
        let mut wire = serde_json::to_value(&item).unwrap();
        assert_eq!(serde_json::from_value::<Item>(wire.clone()).unwrap(), item);
        wire["body"]["body"]["unregistered"] = Value::Bool(true);
        assert!(serde_json::from_value::<Item>(wire).is_err());
    }
}

// req: HV-03
#[test]
fn approval_withdrawn_is_optional_and_rejects_present_null() {
    let schema = ApprovalBody::schema();
    let properties = schema["properties"].as_object().unwrap();
    assert_eq!(
        properties["withdrawn"]["type"],
        Value::String("string".to_owned())
    );
    assert_eq!(
        properties["withdrawn"]["enum"],
        serde_json::json!(["stale_revision", "withdrawn", "generation_ended"])
    );
    assert!(
        !schema["required"]
            .as_array()
            .unwrap()
            .iter()
            .any(|name| name == "withdrawn")
    );
    assert!(properties["withdrawn"].get("oneOf").is_none());

    let ItemBody::Approval(body) = common::approval(None) else {
        panic!("expected approval body");
    };
    let absent = serde_json::to_value(&body).expect("approval encodes");
    assert!(!absent.as_object().unwrap().contains_key("withdrawn"));
    let mut null = absent;
    null["withdrawn"] = Value::Null;
    assert!(serde_json::from_value::<ApprovalBody>(null).is_err());
}
