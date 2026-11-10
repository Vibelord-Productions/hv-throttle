//! Descriptor-only acceptance for LNS-FR-35 P35-1 and LNS-FR-18 18a.
use hv_contracts::settings::{EditMerge, Registry, Scope, SettingError, ValueError, ValueType};
use serde_json::{Value, json};

fn registry() -> Registry {
    Registry::from_json(include_str!("fixtures/lanes.settings.json")).unwrap()
}

#[test]
fn saved_layouts_descriptor_refuses_item_and_byte_overflow() {
    let registry = registry();
    let key = "lanes.presentation.layouts";
    let d = registry.get(key).expect("saved layout descriptor");
    assert_eq!(d.default, json!([]));
    assert_eq!(d.scopes, [Scope::Account, Scope::Workspace]);
    assert_eq!(
        d.edit_merge,
        EditMerge::KeyedMax {
            member_key: "name".into(),
            field: "saved_revision".into()
        }
    );
    assert_eq!(
        d.value_type,
        ValueType::RecordSet {
            schema: "lanes.layout/1".into(),
            max_items: 24,
            max_bytes: 1048576
        }
    );
    let layouts = |count: usize| {
        Value::Array(
            (0..count)
                .map(|i| json!({"name":format!("layout-{i}"), "saved_revision":1}))
                .collect(),
        )
    };
    let allowed = layouts(24);
    assert!(d.check_value(&allowed).is_ok());
    let overflow = layouts(25);
    assert!(matches!(
        d.check_value(&overflow),
        Err(ValueError::OutOfRange(_))
    ));
    assert_eq!(
        overflow.as_array().unwrap().len(),
        25,
        "refuse, never truncate"
    );
    let too_large = json!([{"name":"large", "model":"x".repeat(1048576)}]);
    assert!(matches!(
        d.check_value(&too_large),
        Err(ValueError::OutOfRange(_))
    ));
    assert!(matches!(
        registry.check_value(key, Scope::Account, &overflow),
        Err(SettingError::Value {
            error: ValueError::OutOfRange(_),
            ..
        })
    ));
}

#[test]
fn measured_and_stale_ranges_refuse_outside_bounds() {
    let registry = registry();
    for (key, accepted, refused) in [
        (
            "lanes.host.peers",
            json!(["0", "agents", "all"]),
            json!("shells"),
        ),
        (
            "lanes.host.site_hook",
            json!(["warn", "refuse"]),
            json!("/bin/hook"),
        ),
        ("lanes.device.palette", json!([false, true]), json!("dark")),
    ] {
        let d = registry.get(key).unwrap();
        for value in accepted.as_array().unwrap() {
            assert!(d.check_value(value).is_ok(), "{key}: {value}");
        }
        assert!(d.check_value(&refused).is_err(), "{key}: {refused}");
    }
    for (key, low, high, below, above) in [
        (
            "lanes.host.enrol.port",
            json!(0),
            json!(65535),
            json!(-1),
            json!(65536),
        ),
        (
            "lanes.device.display_backlog_bytes",
            json!(131072),
            json!(268435456),
            json!(131071),
            json!(268435457),
        ),
        (
            "lanes.device.display_stall_s",
            json!(1),
            json!(600),
            json!(0.999),
            json!(600.001),
        ),
        (
            "lanes.host.gc_idle_s",
            json!(3600),
            json!(2592000),
            json!(3599),
            json!(2592001),
        ),
        (
            "lanes.host.status_interval_s",
            json!(0.5),
            json!(60),
            json!(0.499),
            json!(60.001),
        ),
        (
            "lanes.host.inbox_lanes_max",
            json!(1),
            json!(65536),
            json!(0),
            json!(65537),
        ),
        (
            "lanes.decisions.stale_after",
            json!(1000),
            json!(86400000),
            json!(999),
            json!(86400001),
        ),
    ] {
        let d = registry.get(key).unwrap_or_else(|| panic!("missing {key}"));
        assert!(d.check_value(&low).is_ok(), "{key}: low");
        assert!(d.check_value(&high).is_ok(), "{key}: high");
        assert!(
            matches!(d.check_value(&below), Err(ValueError::OutOfRange(_))),
            "{key}: below"
        );
        assert!(
            matches!(d.check_value(&above), Err(ValueError::OutOfRange(_))),
            "{key}: above"
        );
    }
}
