//! L16 profile wire boundaries and independent examples. The store port has
//! no schema exporter; rocket.app's schema export is a separate protocol.

use hv_contracts::ident::{ID_MAX_BYTES, LABEL_MAX_BYTES, NAME_MAX_BYTES};
use hv_contracts::installation::migration::BackupMethod;
use hv_contracts::ports::store::{
    BackupSupport, CommitBeforeEffect, DurabilityProfile, EFFECT_CLASSES_MAX, PROFILE_SETTINGS_MAX,
    StoreError, StoreSetting, SyncLevel, below_profile,
};
use serde_json::{Value, json};

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/store/durability-profile.json")).unwrap()
}

#[test]
fn profile_round_trips_and_prints_only_qualified_covers() {
    let value = fixture();
    let profile: DurabilityProfile = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&profile).unwrap(), value);
    assert_eq!(
        profile.to_string(),
        "store: control-sqlite\nsynchronous: full\nbackup: sqlite-backup-api\nprocess_loss: qualified (store_crash::kill_nine_keeps_every_witnessed_commit)\npower_loss: unqualified\nstorage_loss: unqualified\njournal_mode: wal\ncontrol.work.attempts: committed"
    );
    let refusal = below_profile(StoreSetting::Synchronous, "2", "1");
    assert!(refusal.wrote_nothing());
    assert_eq!(
        serde_json::to_value(&refusal).unwrap(),
        json!({"below_profile": {
            "setting": "synchronous", "required": "2", "found": "1"
        }})
    );
    assert_eq!(
        serde_json::from_value::<StoreError>(serde_json::to_value(&refusal).unwrap()).unwrap(),
        refusal
    );
}

#[test]
fn backup_method_display_matches_the_migration_kind() {
    for method in [
        BackupMethod::FileCopyAfterTruncate { wal_pages: 0 },
        BackupMethod::SqliteBackupApi {},
        BackupMethod::PgDump {},
        BackupMethod::ProviderSnapshot {},
    ] {
        let value = serde_json::to_value(method).unwrap();
        assert_eq!(
            BackupSupport::Method(method).to_string(),
            value["kind"].as_str().unwrap()
        );
    }
}

#[test]
fn profile_settings_refuse_both_synchronous_names() {
    for setting in ["synchronous", "synchronous_commit"] {
        let mut value = fixture();
        value["settings"].as_array_mut().unwrap().push(json!({
            "setting": setting, "required": "off"
        }));
        let error = serde_json::from_value::<DurabilityProfile>(value).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("synchronization belongs only to the synchronous field"),
            "{setting}: {error}"
        );
    }
}

#[test]
fn below_profile_replaces_out_of_grammar_values_with_unknown() {
    let refusal = below_profile(
        StoreSetting::JournalMode,
        "wal",
        "an invalid observed value",
    );
    assert_eq!(
        serde_json::to_value(&refusal).unwrap(),
        json!({"below_profile": {
            "setting": "journal_mode", "required": "wal", "found": "unknown"
        }})
    );
    assert!(refusal.wrote_nothing());
    assert_eq!(
        below_profile(StoreSetting::JournalMode, "invalid required value", "wal"),
        StoreError::BelowProfile {
            setting: StoreSetting::JournalMode,
            required: hv_contracts::ident::Name::new("unknown").unwrap(),
            found: hv_contracts::ident::Name::new("wal").unwrap(),
        }
    );
}

#[test]
fn unknown_is_explicit_and_closed_vocabularies_refuse_other_words() {
    let mut value = fixture();
    value["synchronous"] = json!("unknown");
    value["backup"] = json!("unknown");
    value["effects"][0]["commit_before_effect"] = json!("unknown");
    let profile: DurabilityProfile = serde_json::from_value(value).unwrap();
    assert_eq!(profile.synchronous, SyncLevel::Unknown);
    assert_eq!(profile.backup, BackupSupport::Unknown);
    assert_eq!(
        profile.effects[0].commit_before_effect,
        CommitBeforeEffect::Unknown
    );
    for pointer in [
        "/synchronous",
        "/backup",
        "/covers/power_loss",
        "/effects/0/commit_before_effect",
        "/settings/0/setting",
    ] {
        let mut value = fixture();
        *value.pointer_mut(pointer).unwrap() = json!("invented");
        assert!(
            serde_json::from_value::<DurabilityProfile>(value).is_err(),
            "{pointer}"
        );
    }
    // The method is the migration contract's closed vocabulary.
    for method in [
        json!({"kind": "invented"}),
        json!({"kind": "sqlite-backup-api", "unexpected": 1}),
    ] {
        let mut value = fixture();
        value["backup"] = json!({ "method": method });
        assert!(
            serde_json::from_value::<DurabilityProfile>(value).is_err(),
            "{method}"
        );
    }
}

#[test]
fn every_required_field_refuses_absence_null_and_unknown_members() {
    for pointer in [
        "",
        "/covers",
        "/covers/covers",
        "/covers/process_loss/qualified",
        "/effects/0",
        "/settings/0",
    ] {
        let fields: Vec<_> = fixture()
            .pointer(pointer)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for field in fields {
            let mut value = fixture();
            value
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(&field);
            assert!(
                serde_json::from_value::<DurabilityProfile>(value).is_err(),
                "absent {pointer}/{field}"
            );
            let mut value = fixture();
            value.pointer_mut(pointer).unwrap()[&field] = Value::Null;
            assert!(
                serde_json::from_value::<DurabilityProfile>(value).is_err(),
                "null {pointer}/{field}"
            );
        }
        let mut value = fixture();
        value.pointer_mut(pointer).unwrap()["extra"] = json!(0);
        assert!(
            serde_json::from_value::<DurabilityProfile>(value).is_err(),
            "extra at {pointer}"
        );
    }
}

#[test]
fn profile_max_fill_and_one_over_bounds() {
    let mut value = fixture();
    value["store"] = json!("s".repeat(ID_MAX_BYTES));
    value["covers"]["process_loss"]["qualified"]["test"] = json!("t".repeat(LABEL_MAX_BYTES));
    value["covers"]["power_loss"] = value["covers"]["process_loss"].clone();
    value["covers"]["storage_loss"] = value["covers"]["process_loss"].clone();
    value["covers"]["covers"]["storage_loss"] = json!(true);
    value["effects"][0]["commit_before_effect"] = json!("write_behind");
    value["settings"][0]["setting"] = json!("checkpoint_fullfsync");
    value["effects"][0]["class"] = json!("e".repeat(ID_MAX_BYTES));
    value["settings"][0]["required"] = json!("r".repeat(NAME_MAX_BYTES));
    value["effects"] = json!(vec![value["effects"][0].clone(); EFFECT_CLASSES_MAX]);
    value["settings"] = json!(vec![value["settings"][0].clone(); PROFILE_SETTINGS_MAX]);
    let profile: DurabilityProfile = serde_json::from_value(value.clone()).unwrap();
    // 64 bounded effect records and 64 settings plus three 256-byte test
    // names fit below 32 KiB, including JSON field names and punctuation.
    assert!(serde_json::to_vec(&profile).unwrap().len() < 32 * 1024);
    for (pointer, bound) in [
        ("/store", ID_MAX_BYTES),
        ("/covers/process_loss/qualified/test", LABEL_MAX_BYTES),
        ("/effects/0/class", ID_MAX_BYTES),
        ("/settings/0/required", NAME_MAX_BYTES),
    ] {
        for invalid in [String::new(), "x".repeat(bound + 1)] {
            let mut bad = value.clone();
            *bad.pointer_mut(pointer).unwrap() = json!(invalid);
            assert!(
                serde_json::from_value::<DurabilityProfile>(bad).is_err(),
                "{pointer}"
            );
        }
    }
    for field in ["effects", "settings"] {
        let mut bad = value.clone();
        let list = bad[field].as_array_mut().unwrap();
        list.push(list[0].clone());
        assert!(
            serde_json::from_value::<DurabilityProfile>(bad).is_err(),
            "{field}"
        );
    }
}
