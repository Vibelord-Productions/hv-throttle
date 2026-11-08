//! Tests of the settings descriptor model (HV-DUP-03).
//!
//! The Lanes presentation registry in `tests/fixtures` describes the Lanes
//! shared preference set (PV-10). Its parity tests read the sources by text:
//! the record in `hv-control::profile` (moved from
//! `lanes-runtime::preferences` in #36) and the wire bounds in
//! `lanes-protocol`. A field added to or dropped from `SHARED_HOMES`, or a
//! changed bound, fails here until the registry follows. They read text, not
//! the types: a dev-dependency on `hv-control` would cycle once `hv-control`
//! depends on this crate.

use std::path::PathBuf;

use hv_contracts::settings::{
    DescriptorError, KeyError, Merge, REGISTRY_SCHEMA, Registry, RegistryDocument, RegistryError,
    RegistryLoadError, Scope, SettingDescriptor, SettingError, SettingKey, Unit, ValueError,
    ValueType,
};
use serde_json::{Value, json};

const LANES_FIXTURE: &str = include_str!("fixtures/lanes-presentation.settings.json");

fn lanes() -> Registry {
    Registry::from_json(LANES_FIXTURE).expect("the Lanes presentation registry is valid")
}

fn workspace_file(path: &str) -> String {
    let file = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("..")
        .join(path);
    std::fs::read_to_string(&file).unwrap_or_else(|e| panic!("read {}: {e}", file.display()))
}

/// The text between `start` and the next `end` after it.
fn between<'a>(text: &'a str, start: &str, end: &str) -> &'a str {
    let from = text
        .find(start)
        .unwrap_or_else(|| panic!("{start:?} not found"))
        + start.len();
    let to = text[from..]
        .find(end)
        .unwrap_or_else(|| panic!("{end:?} not found"))
        + from;
    &text[from..to]
}

/// Every double-quoted string in `text`, in order.
fn quoted(text: &str) -> Vec<String> {
    text.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_owned)
        .collect()
}

/// A `pub const NAME: TYPE = VALUE;` value, as text.
fn constant(text: &str, name: &str) -> String {
    between(text, &format!("pub const {name}:"), ";")
        .split_once('=')
        .unwrap_or_else(|| panic!("{name} has no value"))
        .1
        .trim()
        .to_owned()
}

fn integer(text: &str) -> u64 {
    let mut value = 1u64;
    for factor in text.split('*') {
        value *= factor
            .trim()
            .parse::<u64>()
            .unwrap_or_else(|e| panic!("{text:?}: {e}"));
    }
    value
}

/// A valid descriptor to mutate in the refusal cases.
fn base() -> SettingDescriptor {
    serde_json::from_value(json!({
        "key": "example.queue.max_items",
        "owner": "example",
        "summary": "The most items one queue holds.",
        "type": { "kind": "integer", "min": 1, "max": 1000 },
        "unit": "count",
        "default": 64,
        "scopes": ["product", "organization", "account"],
        "merge": "replace"
    }))
    .expect("the base descriptor parses")
}

fn registry_of(settings: Vec<SettingDescriptor>) -> Result<Registry, RegistryError> {
    Registry::from_document(RegistryDocument {
        schema: REGISTRY_SCHEMA.to_owned(),
        settings,
    })
}

fn refused(descriptor: SettingDescriptor) -> DescriptorError {
    match registry_of(vec![descriptor]) {
        Err(RegistryError::Descriptor { error, .. }) => error,
        other => panic!("expected a descriptor refusal, got {other:?}"),
    }
}

#[test]
fn the_lanes_registry_covers_the_shared_set_field_for_field() {
    let record = workspace_file("hv-control/src/profile/record.rs");
    let homes = between(&record, "pub const SHARED_HOMES", "];");
    // Each entry is ("the specification's words", "field"): every second string.
    let fields: Vec<String> = quoted(homes).into_iter().skip(1).step_by(2).collect();
    assert_eq!(fields.len(), 9, "SHARED_HOMES has nine items: {fields:?}");

    let registry = lanes();
    let mut expected = Vec::new();
    for field in &fields {
        if field == "appearance" {
            for part in ["mode", "colour_tier", "glyphs"] {
                expected.push(format!("lanes.presentation.appearance.{part}"));
            }
        } else {
            expected.push(format!("lanes.presentation.{field}"));
        }
    }
    expected.sort();
    let keys: Vec<String> = registry.iter().map(|d| d.key.to_string()).collect();
    assert_eq!(
        keys, expected,
        "one key per shared field; appearance splits in three"
    );
    assert!(
        registry
            .iter()
            .all(|d| d.owner == "lanes" && d.scopes == [Scope::Account])
    );
}

#[test]
fn the_lanes_registry_keeps_the_lanes_bounds_and_defaults() {
    let limits = workspace_file("lanes-protocol/src/limits.rs");
    let record = workspace_file("hv-control/src/profile/record.rs");
    let list_max = integer(&constant(&limits, "PREFERENCE_LIST_MAX"));
    let id_max = integer(&constant(&limits, "ID_MAX_BYTES"));
    let frame_max = integer(&constant(&limits, "FRAME_MAX_BYTES"));
    let theme_id = constant(&record, "DEFAULT_THEME_ID")
        .trim_matches('"')
        .to_owned();
    let theme_revision = integer(&constant(&record, "DEFAULT_THEME_REVISION"));

    for descriptor in lanes().iter() {
        match &descriptor.value_type {
            ValueType::IdSet {
                max_items,
                max_id_chars,
            }
            | ValueType::IdList {
                max_items,
                max_id_chars,
            } => {
                assert_eq!(u64::from(*max_items), list_max, "{}", descriptor.key);
                assert_eq!(u64::from(*max_id_chars), id_max, "{}", descriptor.key);
            }
            ValueType::RecordSet {
                max_items,
                max_bytes,
                ..
            } => {
                assert_eq!(u64::from(*max_items), list_max, "{}", descriptor.key);
                assert_eq!(u64::from(*max_bytes), frame_max, "{}", descriptor.key);
            }
            ValueType::Structured { max_bytes, .. } => {
                assert_eq!(u64::from(*max_bytes), frame_max, "{}", descriptor.key);
            }
            ValueType::Choice { .. } | ValueType::Bool => {}
            other => panic!("{}: unexpected type {other:?}", descriptor.key),
        }
    }
    let theme = lanes()
        .get("lanes.presentation.theme")
        .expect("theme")
        .default
        .clone();
    assert_eq!(
        theme,
        json!({ "theme_id": theme_id, "theme_revision": theme_revision })
    );
    let fold = lanes()
        .get("lanes.presentation.fleet_fold")
        .expect("fold")
        .default
        .clone();
    assert_eq!(
        fold,
        json!(false),
        "SharedPreferences::default has fleet_fold false"
    );
}

#[test]
fn the_appearance_choices_are_the_lanes_wire_spellings() {
    let record = workspace_file("hv-control/src/profile/record.rs");
    let registry = lanes();
    let choices = |key: &str| match &registry.get(key).expect(key).value_type {
        ValueType::Choice { values } => values.clone(),
        other => panic!("{key}: {other:?}"),
    };
    // ColourTier renames every variant; AppearanceMode and GlyphMode are lowercase names.
    let tier = between(&record, "pub enum ColourTier", "}");
    let renamed: Vec<String> = quoted(tier);
    assert_eq!(
        choices("lanes.presentation.appearance.colour_tier"),
        renamed
    );
    for (key, enum_name) in [
        (
            "lanes.presentation.appearance.mode",
            "pub enum AppearanceMode",
        ),
        ("lanes.presentation.appearance.glyphs", "pub enum GlyphMode"),
    ] {
        let body = between(&record, enum_name, "}");
        let variants: Vec<String> = body
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with("//") && l.ends_with(','))
            .map(|l| l.trim_end_matches(',').to_lowercase())
            .collect();
        assert_eq!(choices(key), variants, "{key}");
    }
}

#[test]
fn a_registry_round_trips_through_json() {
    let registry = lanes();
    let text = serde_json::to_string_pretty(&registry.to_document()).expect("serialize");
    let again = Registry::from_json(&text).expect("reload");
    assert_eq!(again, registry);
    assert_eq!(again.len(), 11);
}

#[test]
fn documentation_writes_key_equals_default() {
    let lines = lanes().doc_lines();
    assert!(lines.contains(&"lanes.presentation.fleet_fold = false".to_owned()));
    assert!(lines.contains(&"lanes.presentation.appearance.mode = null".to_owned()));
    assert!(lines.contains(
        &r#"lanes.presentation.theme = {"theme_id":"lanes","theme_revision":2}"#.to_owned()
    ));
    assert_eq!(base().doc_line(), "example.queue.max_items = 64");
}

#[test]
fn keys_follow_the_grammar() {
    assert_eq!(
        SettingKey::parse("lanes").unwrap_err(),
        KeyError::TooFewSegments
    );
    assert_eq!(
        SettingKey::parse("a.b.c.d.e.f.g.h.i").unwrap_err(),
        KeyError::TooManySegments
    );
    assert!(matches!(
        SettingKey::parse("Lanes.x"),
        Err(KeyError::BadSegment(_))
    ));
    assert!(matches!(
        SettingKey::parse("lanes.9x"),
        Err(KeyError::BadSegment(_))
    ));
    assert!(matches!(
        SettingKey::parse("lanes..x"),
        Err(KeyError::BadSegment(_))
    ));
    assert!(matches!(
        SettingKey::parse("lanes.x-y"),
        Err(KeyError::BadSegment(_))
    ));
    let long = format!("lanes.{}", "a".repeat(49));
    assert!(matches!(
        SettingKey::parse(&long),
        Err(KeyError::BadSegment(_))
    ));
    let longer = ["abcdefghijklmnopqrst"; 8].join(".");
    assert_eq!(SettingKey::parse(&longer).unwrap_err(), KeyError::TooLong);
    let key = SettingKey::parse("rocket.turn.max_tokens").expect("valid");
    assert_eq!(key.namespace(), "rocket");
    let bad: Result<SettingDescriptor, _> =
        serde_json::from_value(json!({ "key": "Bad", "owner": "x" }));
    assert!(bad.is_err(), "deserializing parses the key");
}

#[test]
fn a_descriptor_with_an_incoherent_declaration_is_refused() {
    let mut d = base();
    d.owner = "lanes".into();
    assert!(matches!(refused(d), DescriptorError::OwnerNamespace { .. }));

    let mut d = base();
    d.summary = " ".into();
    assert_eq!(refused(d), DescriptorError::Summary);
    let mut d = base();
    d.summary = "two\nlines".into();
    assert_eq!(refused(d), DescriptorError::Summary);

    let mut d = base();
    d.scopes.clear();
    assert_eq!(refused(d), DescriptorError::NoScope);
    let mut d = base();
    d.scopes.push(Scope::Account);
    assert_eq!(refused(d), DescriptorError::RepeatedScope(Scope::Account));

    let mut d = base();
    d.value_type = ValueType::Integer { min: 5, max: 4 };
    assert!(matches!(refused(d), DescriptorError::Range(_)));

    let mut d = base();
    d.value_type = ValueType::Bool;
    d.default = json!(true);
    assert_eq!(refused(d), DescriptorError::UnitOnNonInteger);

    let mut d = base();
    d.unit = Unit::None;
    d.value_type = ValueType::IdList {
        max_items: 4,
        max_id_chars: 8,
    };
    d.default = json!([]);
    d.merge = Merge::SetUnion;
    assert_eq!(refused(d), DescriptorError::SetUnionOnNonSet);

    let mut d = base();
    d.default = json!(1001);
    assert!(matches!(
        refused(d),
        DescriptorError::Default(ValueError::OutOfRange(_))
    ));

    let mut d = base();
    d.default = Value::Null;
    assert_eq!(refused(d), DescriptorError::Default(ValueError::Unset));

    let mut d = base();
    d.unit = Unit::None;
    d.value_type = ValueType::Choice {
        values: vec!["a".into(), "a".into()],
    };
    d.default = json!("a");
    assert!(matches!(refused(d), DescriptorError::Range(_)));
    let mut d = base();
    d.unit = Unit::None;
    d.value_type = ValueType::Choice { values: vec![] };
    d.default = json!("a");
    assert!(matches!(refused(d), DescriptorError::Range(_)));

    let mut d = base();
    d.unit = Unit::None;
    d.value_type = ValueType::IdSet {
        max_items: 0,
        max_id_chars: 8,
    };
    d.default = json!([]);
    assert!(matches!(refused(d), DescriptorError::Range(_)));

    for schema in ["lanes.resume", "Lanes/1", "lanes/x", "/1"] {
        let mut d = base();
        d.unit = Unit::None;
        d.value_type = ValueType::Structured {
            schema: schema.into(),
            max_bytes: 64,
        };
        d.default = json!({});
        assert!(matches!(refused(d), DescriptorError::Range(_)), "{schema}");
    }
}

#[test]
fn a_document_is_refused_whole() {
    let doc = RegistryDocument {
        schema: "hypervibe.settings-registry/2".into(),
        settings: vec![],
    };
    assert!(matches!(
        Registry::from_document(doc),
        Err(RegistryError::Schema(_))
    ));

    let twice = registry_of(vec![base(), base()]);
    assert!(matches!(twice, Err(RegistryError::DuplicateKey(_))));

    let extra = LANES_FIXTURE.replacen(
        "\"merge\": \"replace\"",
        "\"merge\": \"replace\", \"note\": 1",
        1,
    );
    assert!(matches!(
        Registry::from_json(&extra),
        Err(RegistryLoadError::Json(_))
    ));

    let one = registry_of(vec![base()]).expect("valid");
    assert!(matches!(Registry::join([lanes(), one.clone()]), Ok(r) if r.len() == 12));
    assert!(matches!(
        Registry::join([one.clone(), one]),
        Err(RegistryError::DuplicateKey(_))
    ));
}

#[test]
fn a_value_is_checked_against_its_key_scope_and_range() {
    let r = lanes();
    let lane = json!({ "authority": "lanes", "workspace_id": "ws1", "lane_id": "l1" });

    assert!(
        r.check("lanes.presentation.pinned", Scope::Account, &json!([lane]))
            .is_ok()
    );
    assert!(matches!(
        r.check("lanes.presentation.pinned", Scope::Device, &json!([])),
        Err(SettingError::Scope {
            scope: Scope::Device,
            ..
        })
    ));
    assert!(matches!(
        r.check("lanes.presentation.missing", Scope::Account, &json!(true)),
        Err(SettingError::UnknownKey(_))
    ));
    let value_error = |key: &str, value: Value| match r.check(key, Scope::Account, &value) {
        Err(SettingError::Value { error, .. }) => error,
        other => panic!("{key}: expected a value refusal, got {other:?}"),
    };
    assert!(matches!(
        value_error("lanes.presentation.pinned", json!([lane, lane])),
        ValueError::OutOfRange(_)
    ));
    assert_eq!(
        value_error("lanes.presentation.pinned", json!(["l1"])),
        ValueError::WrongType("an array of objects")
    );
    assert!(matches!(
        value_error("lanes.presentation.hidden_boards", json!(["a", "a"])),
        ValueError::OutOfRange(_)
    ));
    let too_many: Vec<String> = (0..641).map(|i| format!("w{i}")).collect();
    assert!(matches!(
        value_error("lanes.presentation.board_order", json!(too_many)),
        ValueError::OutOfRange(_)
    ));
    assert!(matches!(
        value_error("lanes.presentation.board_order", json!(["x".repeat(129)])),
        ValueError::OutOfRange(_)
    ));
    assert!(matches!(
        value_error("lanes.presentation.appearance.mode", json!("sepia")),
        ValueError::OutOfRange(_)
    ));
    assert_eq!(
        value_error("lanes.presentation.fleet_fold", Value::Null),
        ValueError::Unset
    );
    assert_eq!(
        value_error("lanes.presentation.fleet_fold", json!("yes")),
        ValueError::WrongType("a boolean")
    );
    assert!(
        r.check(
            "lanes.presentation.appearance.mode",
            Scope::Account,
            &Value::Null
        )
        .is_ok()
    );
    assert!(
        r.check(
            "lanes.presentation.appearance.mode",
            Scope::Account,
            &json!("auto")
        )
        .is_ok()
    );

    let one = registry_of(vec![base()]).expect("valid");
    assert!(
        one.check("example.queue.max_items", Scope::Product, &json!(1000))
            .is_ok()
    );
    assert!(matches!(
        one.check("example.queue.max_items", Scope::Product, &json!(0)),
        Err(SettingError::Value {
            error: ValueError::OutOfRange(_),
            ..
        })
    ));
    assert!(matches!(
        one.check("example.queue.max_items", Scope::Device, &json!(5)),
        Err(SettingError::Scope { .. })
    ));
}

#[test]
fn text_and_structured_values_keep_their_bounds() {
    let mut text = base();
    text.key = SettingKey::parse("example.queue.label").expect("key");
    text.unit = Unit::None;
    text.value_type = ValueType::Text { max_chars: 4 };
    text.default = json!("main");
    let mut blob = base();
    blob.key = SettingKey::parse("example.queue.layout").expect("key");
    blob.unit = Unit::None;
    blob.value_type = ValueType::Structured {
        schema: "example.layout/1".into(),
        max_bytes: 16,
    };
    blob.default = json!({});
    let r = registry_of(vec![text, blob]).expect("valid");

    assert!(
        r.check("example.queue.label", Scope::Account, &json!("ok"))
            .is_ok()
    );
    assert!(
        r.check("example.queue.label", Scope::Account, &json!("toolong"))
            .is_err()
    );
    assert!(
        r.check("example.queue.label", Scope::Account, &json!("a\u{7}"))
            .is_err()
    );
    assert!(
        r.check("example.queue.layout", Scope::Account, &json!({ "a": 1 }))
            .is_ok()
    );
    assert!(matches!(
        r.check(
            "example.queue.layout",
            Scope::Account,
            &json!({ "a": "0123456789" })
        ),
        Err(SettingError::Value {
            error: ValueError::OutOfRange(_),
            ..
        })
    ));
}
