//! Additive rollback metadata on /1 and its single wire encodings.

use hv_contracts::installation::migration::{StoreStatus, decode_result};
use hv_contracts::installation::{StateOwner, StoreClass};
use hv_contracts::ports::store::OwnerEpoch;
use serde_json::Value;

const AUTHORITATIVE: &str = include_str!("fixtures/installation/rollback/owner.authoritative.json");

#[test]
fn every_store_class_has_a_golden_and_unknown_values_are_refused() {
    for (text, class) in [
        (AUTHORITATIVE, StoreClass::Authoritative),
        (
            include_str!("fixtures/installation/rollback/owner.derived.json"),
            StoreClass::Derived,
        ),
        (
            include_str!("fixtures/installation/rollback/owner.disposable.json"),
            StoreClass::Disposable,
        ),
    ] {
        let owner: StateOwner = serde_json::from_str(text).expect("known store class");
        assert_eq!(owner.store_class, class);
        assert_eq!(
            serde_json::to_value(owner).expect("encode"),
            serde_json::from_str::<Value>(text).expect("golden")
        );
    }
    assert!(
        serde_json::from_str::<StateOwner>(include_str!(
            "fixtures/installation/rollback/refused/owner.unknown-class.json"
        ))
        .is_err()
    );
    let mut legacy: Value = serde_json::from_str(AUTHORITATIVE).expect("golden");
    legacy.as_object_mut().expect("owner").remove("store_class");
    assert_eq!(
        serde_json::from_value::<StateOwner>(legacy)
            .expect("old declaration")
            .store_class,
        StoreClass::Authoritative
    );
}

#[test]
fn epoch_schema_is_absent_or_a_number_and_never_null() {
    for (text, expected) in [
        (AUTHORITATIVE, None),
        (
            include_str!("fixtures/installation/rollback/owner.epoch-schema.json"),
            Some(87),
        ),
    ] {
        let owner: StateOwner = serde_json::from_str(text).expect("owner");
        assert_eq!(owner.owner_epoch_schema, expected);
        assert_eq!(
            serde_json::to_value(owner).expect("encode"),
            serde_json::from_str::<Value>(text).expect("golden")
        );
    }
    assert!(
        serde_json::from_str::<StateOwner>(include_str!(
            "fixtures/installation/rollback/refused/owner.null-epoch-schema.json"
        ))
        .is_err()
    );
}

#[test]
fn status_epoch_uses_the_service_token_and_is_never_null() {
    for (text, expected) in [
        (
            include_str!("fixtures/installation/rollback/status.without-epoch.json"),
            None,
        ),
        (
            include_str!("fixtures/installation/rollback/status.with-epoch.json"),
            Some(OwnerEpoch(7)),
        ),
    ] {
        let status: StoreStatus = decode_result(text.as_bytes()).expect("status on /1");
        assert_eq!(status.owner_epoch, expected);
        assert_eq!(
            serde_json::to_value(status).expect("encode"),
            serde_json::from_str::<Value>(text).expect("golden")
        );
    }
    assert!(
        decode_result::<StoreStatus>(include_bytes!(
            "fixtures/installation/rollback/refused/status.null-epoch.json"
        ))
        .is_err()
    );
}
