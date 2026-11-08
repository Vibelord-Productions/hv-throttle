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
    BoundTargetError, Chain, DescriptorError, EditMerge, KeyError, Kind, Merge, ParameterDomain,
    REGISTRY_SCHEMA, RangeStatus, Registry, RegistryDocument, RegistryError, RegistryLoadError,
    Reload, Scope, SettingDescriptor, SettingError, SettingKey, TextFormat, TieBreak, Unit,
    ValueError, ValueType,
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
    // The owner is declared and need not equal the key's namespace.
    let mut d = base();
    d.owner = "rocket-client".into();
    assert!(registry_of(vec![d]).is_ok());
    for owner in ["Rocket", "1rocket", "rocket client", ""] {
        let mut d = base();
        d.owner = owner.into();
        assert_eq!(
            refused(d),
            DescriptorError::Owner(owner.to_owned()),
            "{owner:?}"
        );
    }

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
    d.value_type = ValueType::Integer {
        min: 5,
        max: 4,
        lower_from: None,
        upper_from: None,
    };
    assert!(matches!(refused(d), DescriptorError::Range(_)));

    let mut d = base();
    d.value_type = ValueType::Bool;
    d.default = json!(true);
    assert_eq!(refused(d), DescriptorError::UnitOnNonNumeric);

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
    text.value_type = ValueType::Text {
        max_chars: 4,
        min_chars: None,
        format: None,
    };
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

#[test]
fn scopes_run_from_the_widest_to_the_narrowest_with_their_chains() {
    let mut sorted = Scope::ALL;
    sorted.sort();
    assert_eq!(sorted, Scope::ALL, "declaration order is the scope order");
    assert_eq!(
        Scope::ALL.map(Scope::as_str),
        [
            "product",
            "organization",
            "machine",
            "account",
            "plugin",
            "workspace",
            "repository",
            "lane",
            "device",
            "run",
            "workflow",
            "child"
        ]
    );
    assert!(Scope::Workspace < Scope::Lane && Scope::Lane < Scope::Device);
    assert!(
        Scope::Organization < Scope::Machine && Scope::Machine < Scope::Account,
        "a machine value sits between the organization and the account"
    );
    assert!(!Scope::Machine.is_narrow_only());
    assert_eq!(Scope::Machine.chain(), Chain::Profile);
    // Lanes' one-profile spelling of the machine scope.
    assert_eq!(Scope::from_import("host"), Some(Scope::Machine));
    for scope in Scope::ALL {
        assert_eq!(
            serde_json::to_value(scope).expect("serialize"),
            json!(scope.as_str())
        );
        assert_eq!(Scope::from_import(scope.as_str()), Some(scope));
        let run = matches!(scope, Scope::Run | Scope::Workflow | Scope::Child);
        assert_eq!(
            scope.chain(),
            if run { Chain::Run } else { Chain::Profile },
            "{scope:?}"
        );
        let narrow = matches!(
            scope,
            Scope::Repository | Scope::Workflow | Scope::Plugin | Scope::Child
        );
        assert_eq!(scope.is_narrow_only(), narrow, "{scope:?}");
    }
    // Rocket!'s `scopes` list, spelled as its registry spells it.
    let rocket = [
        "org",
        "board",
        "workspace",
        "user",
        "device",
        "repository",
        "workflow",
        "plugin",
        "run",
        "child",
    ];
    let imported: Vec<Option<Scope>> = rocket.into_iter().map(Scope::from_import).collect();
    assert_eq!(
        imported,
        [
            Scope::Organization,
            Scope::Workspace,
            Scope::Workspace,
            Scope::Account,
            Scope::Device,
            Scope::Repository,
            Scope::Workflow,
            Scope::Plugin,
            Scope::Run,
            Scope::Child,
        ]
        .map(Some)
    );
    for unknown in ["Org", "team", "", "site"] {
        assert_eq!(Scope::from_import(unknown), None, "{unknown:?}");
    }
}

#[test]
fn the_new_fields_default_so_the_lanes_fixture_round_trips_unchanged() {
    let document: RegistryDocument = serde_json::from_str(LANES_FIXTURE).expect("parse");
    for d in &document.settings {
        assert_eq!(d.kind, Kind::Preference, "{}", d.key);
        assert_eq!(d.chain, Chain::Profile, "{}", d.key);
        assert_eq!(d.reload, Reload::Hot, "{}", d.key);
        assert_eq!(d.range_status, RangeStatus::Qualified, "{}", d.key);
        assert!(!d.protected && d.order.is_none() && d.requirements.is_empty());
        assert_eq!(d.edit_merge, EditMerge::Conflict, "{}", d.key);
    }
    let written = serde_json::to_value(&document).expect("serialize");
    let original: Value = serde_json::from_str(LANES_FIXTURE).expect("parse");
    assert_eq!(written, original, "no default is written out");
}

/// A descriptor of the given type, with no unit and that default.
fn typed(value_type: Value, default: Value) -> SettingDescriptor {
    let mut d = base();
    d.unit = Unit::None;
    d.value_type = serde_json::from_value(value_type).expect("type");
    d.default = default;
    d
}

#[test]
fn every_new_field_round_trips_when_set() {
    let descriptor: SettingDescriptor = serde_json::from_value(json!({
        "key": "policy.permission_mode",
        "owner": "policy",
        "summary": "The permission mode; narrowing layers move it toward plan.",
        "type": { "kind": "choice", "values": ["default", "plan", "auto"] },
        "unit": "none",
        "default": "default",
        "scopes": ["organization", "account", "repository"],
        "merge": "replace",
        "kind": "restriction",
        "chain": "run",
        "reload": "stage_boundary",
        "protected": true,
        "order": ["plan", "default", "auto"],
        "requirements": ["RKT-SF-1", "RKT-CF-7"],
        "edit_merge": { "rule": "join", "tie_break": { "rule": "declaration_order" } }
    }))
    .expect("parse");
    assert_eq!(descriptor.kind, Kind::Restriction);
    assert_eq!(descriptor.chain, Chain::Run);
    assert_eq!(descriptor.reload, Reload::StageBoundary);
    assert!(descriptor.protected);
    assert_eq!(descriptor.order_index("plan"), Some(0));
    assert_eq!(descriptor.order_index("auto"), Some(2));
    assert_eq!(descriptor.order_index("sepia"), None);
    assert_eq!(
        descriptor.edit_merge,
        EditMerge::Join {
            tie_break: TieBreak::DeclarationOrder
        }
    );
    let registry = registry_of(vec![descriptor]).expect("valid");
    let text = serde_json::to_string(&registry.to_document()).expect("serialize");
    assert_eq!(Registry::from_json(&text).expect("reload"), registry);

    let pending: SettingDescriptor = serde_json::from_value(json!({
        "key": "workflow.stall_ms",
        "owner": "workflow",
        "summary": "A workflow step silent this long is stalled; while unset, none is.",
        "type": { "kind": "integer", "min": 1, "max": 3600000 },
        "unit": "milliseconds",
        "default": null,
        "nullable": true,
        "scopes": ["organization"],
        "merge": "replace",
        "kind": "ceiling",
        "range_status": { "status": "pending", "evidence": "set at M6" },
        "edit_merge": { "rule": "conflict" }
    }))
    .expect("parse");
    assert_eq!(
        pending.range_status,
        RangeStatus::Pending {
            evidence: "set at M6".into()
        }
    );
    let written = serde_json::to_value(&pending).expect("serialize");
    assert_eq!(
        written["range_status"],
        json!({ "status": "pending", "evidence": "set at M6" })
    );
    assert!(
        written.get("edit_merge").is_none(),
        "a default edit merge is not written"
    );
    let bad: Result<SettingDescriptor, _> = serde_json::from_value(json!({
        "key": "workflow.stall_ms", "owner": "workflow", "summary": "s",
        "type": { "kind": "structured", "schema": "workflow.stall/1", "max_bytes": 64 },
        "unit": "none", "default": {},
        "scopes": ["organization"], "merge": "replace",
        "edit_merge": {
            "rule": "join",
            "tie_break": { "rule": "fields", "fields": ["at"], "extra": 1 }
        }
    }));
    assert!(bad.is_err(), "a tie-break refuses unknown fields");
}

#[test]
fn a_number_is_checked_as_a_fraction_in_its_range() {
    let mut fraction = typed(
        json!({ "kind": "number", "min": 0.0, "max": 0.9 }),
        json!(0.1),
    );
    fraction.unit = Unit::Fraction;
    let r = registry_of(vec![fraction.clone()]).expect("valid");
    let key = "example.queue.max_items";
    for ok in [json!(0), json!(0.0), json!(0.5), json!(0.9)] {
        assert!(r.check(key, Scope::Account, &ok).is_ok(), "{ok}");
    }
    for out in [json!(-0.01), json!(0.91), json!(1)] {
        assert!(
            matches!(
                r.check(key, Scope::Account, &out),
                Err(SettingError::Value {
                    error: ValueError::OutOfRange(_),
                    ..
                })
            ),
            "{out}"
        );
    }
    assert!(matches!(
        r.check(key, Scope::Account, &json!("0.5")),
        Err(SettingError::Value {
            error: ValueError::WrongType("a number"),
            ..
        })
    ));

    let mut d = fraction.clone();
    d.value_type =
        serde_json::from_value(json!({ "kind": "number", "min": 1.5, "max": 0.5 })).expect("type");
    assert!(matches!(refused(d), DescriptorError::Range(_)));
    let mut d = fraction.clone();
    d.value_type =
        serde_json::from_value(json!({ "kind": "number", "min": 0, "max": 1e300 })).expect("type");
    assert!(matches!(refused(d), DescriptorError::Range(_)));
    let mut d = fraction;
    d.default = json!(2.5);
    assert!(matches!(
        refused(d),
        DescriptorError::Default(ValueError::OutOfRange(_))
    ));
}

#[test]
fn an_integer_list_checks_each_element_and_its_length() {
    let mut list = typed(
        json!({ "kind": "integer_list", "min": 1, "max": 2000, "max_items": 4 }),
        json!([120, 40, 250, 300]),
    );
    list.unit = Unit::Milliseconds;
    let r = registry_of(vec![list.clone()]).expect("valid");
    let key = "example.queue.max_items";
    assert!(r.check(key, Scope::Account, &json!([])).is_ok());
    assert!(
        r.check(key, Scope::Account, &json!([1, 1, 2000])).is_ok(),
        "repeats are legal"
    );
    let value_error = |value: Value| match r.check(key, Scope::Account, &value) {
        Err(SettingError::Value { error, .. }) => error,
        other => panic!("{value}: expected a value refusal, got {other:?}"),
    };
    assert!(matches!(
        value_error(json!([1, 2001])),
        ValueError::OutOfRange(_)
    ));
    assert!(matches!(value_error(json!([0])), ValueError::OutOfRange(_)));
    assert!(matches!(
        value_error(json!([1, 2, 3, 4, 5])),
        ValueError::OutOfRange(_)
    ));
    assert_eq!(
        value_error(json!([1.5])),
        ValueError::WrongType("an array of integers")
    );
    assert_eq!(
        value_error(json!(5)),
        ValueError::WrongType("an array of integers")
    );

    for bad in [
        json!({ "kind": "integer_list", "min": 5, "max": 4, "max_items": 4 }),
        json!({ "kind": "integer_list", "min": 1, "max": 4, "max_items": 0 }),
        json!({ "kind": "integer_list", "min": 1, "max": 4, "max_items": 1025 }),
    ] {
        let mut d = list.clone();
        d.value_type = serde_json::from_value(bad.clone()).expect("type");
        d.default = json!([]);
        assert!(matches!(refused(d), DescriptorError::Range(_)), "{bad}");
    }
}

#[test]
fn a_unit_fits_only_a_numeric_type() {
    for unit in [
        Unit::Days,
        Unit::Hertz,
        Unit::Lines,
        Unit::Chars,
        Unit::Items,
        Unit::Fraction,
        Unit::Usd,
    ] {
        let mut d = base();
        d.unit = unit;
        assert!(registry_of(vec![d]).is_ok(), "{unit:?} on an integer");
    }
    assert_eq!(
        serde_json::to_value([Unit::Hertz, Unit::Chars, Unit::Usd]).expect("serialize"),
        json!(["hertz", "chars", "usd"])
    );
    let mut d = typed(json!({ "kind": "text", "max_chars": 8 }), json!("x"));
    d.unit = Unit::Chars;
    assert_eq!(refused(d), DescriptorError::UnitOnNonNumeric);
    assert!(
        ValueType::Integer {
            min: 0,
            max: 1,
            lower_from: None,
            upper_from: None,
        }
        .is_numeric()
    );
    assert!(!ValueType::Bool.is_numeric());
}

#[test]
fn a_bound_kind_fits_its_type() {
    let mut d = base();
    d.kind = Kind::Ceiling;
    assert!(registry_of(vec![d]).is_ok());
    let mut d = typed(
        json!({ "kind": "number", "min": 0.0, "max": 0.9 }),
        json!(0.1),
    );
    d.kind = Kind::Floor;
    assert!(registry_of(vec![d]).is_ok());

    let mut d = typed(json!({ "kind": "bool" }), json!(true));
    d.kind = Kind::Floor;
    assert_eq!(refused(d), DescriptorError::BoundOnNonNumeric);
    let mut d = typed(
        json!({ "kind": "choice", "values": ["a", "b"] }),
        json!("a"),
    );
    d.kind = Kind::Ceiling;
    assert_eq!(refused(d), DescriptorError::BoundOnNonNumeric);

    let adoption = || {
        let mut d = typed(
            json!({ "kind": "choice", "values": ["off", "observe", "shadow", "enforce"] }),
            json!("shadow"),
        );
        d.kind = Kind::Restriction;
        d.order = Some(
            ["off", "observe", "shadow", "enforce"]
                .map(String::from)
                .to_vec(),
        );
        d
    };
    assert!(registry_of(vec![adoption()]).is_ok());
    for order in [
        None,
        Some(vec!["off", "observe", "shadow"]),
        Some(vec!["off", "observe", "shadow", "shadow"]),
        Some(vec!["off", "observe", "shadow", "enforce", "extra"]),
        Some(vec!["off", "observe", "shadow", "other"]),
    ] {
        let mut d = adoption();
        d.order = order.map(|o| o.into_iter().map(String::from).collect());
        assert_eq!(refused(d), DescriptorError::RestrictionOrder);
    }
    let mut d = base();
    d.kind = Kind::Restriction;
    assert_eq!(refused(d), DescriptorError::RestrictionOrder);
    let mut d = adoption();
    d.kind = Kind::Preference;
    assert_eq!(refused(d), DescriptorError::OrderWithoutRestriction);
}

#[test]
fn an_unqualified_range_never_carries_an_invented_default() {
    let pending = || {
        let mut d = base();
        d.nullable = true;
        d.default = Value::Null;
        d.range_status = RangeStatus::Pending {
            evidence: "set at M2 from measurement".into(),
        };
        d
    };
    assert!(registry_of(vec![pending()]).is_ok());
    let mut d = pending();
    d.range_status = RangeStatus::External {
        contract: "T2 capabilities".into(),
    };
    assert!(registry_of(vec![d]).is_ok());

    let mut d = pending();
    d.default = json!(64);
    assert_eq!(refused(d), DescriptorError::UnqualifiedDefault);
    let mut d = pending();
    d.nullable = false;
    assert_eq!(refused(d), DescriptorError::UnqualifiedDefault);
    let mut d = pending();
    d.range_status = RangeStatus::External {
        contract: String::new(),
    };
    assert_eq!(refused(d), DescriptorError::RangeStatusText);
    let mut d = pending();
    d.range_status = RangeStatus::Pending {
        evidence: "two\nlines".into(),
    };
    assert_eq!(refused(d), DescriptorError::RangeStatusText);
}

#[test]
fn an_edit_merge_rule_fits_its_type() {
    let id_set = || {
        typed(
            json!({ "kind": "id_set", "max_items": 4, "max_id_chars": 8 }),
            json!([]),
        )
    };
    let id_list = || {
        typed(
            json!({ "kind": "id_list", "max_items": 4, "max_id_chars": 8 }),
            json!([]),
        )
    };
    let records = || {
        typed(
            json!({ "kind": "record_set", "schema": "example.mark/1", "max_items": 4, "max_bytes": 1024 }),
            json!([]),
        )
    };
    let structured = || {
        typed(
            json!({ "kind": "structured", "schema": "example.layout/1", "max_bytes": 64 }),
            json!({}),
        )
    };
    let choice = || {
        typed(
            json!({ "kind": "choice", "values": ["a", "b"] }),
            json!("a"),
        )
    };
    let boolean = || typed(json!({ "kind": "bool" }), json!(false));
    let join = |tie_break: TieBreak| EditMerge::Join { tie_break };
    let keyed = |member_key: &str, field: &str| EditMerge::KeyedMax {
        member_key: member_key.into(),
        field: field.into(),
    };
    fn fields(names: &[&str]) -> TieBreak {
        TieBreak::Fields {
            fields: names.iter().map(|n| (*n).to_owned()).collect(),
        }
    }

    let accepted = [
        (id_set(), EditMerge::SetAlgebra),
        (records(), EditMerge::SetAlgebra),
        (records(), keyed("lane", "done_revision")),
        (choice(), join(TieBreak::DeclarationOrder)),
        (boolean(), join(TieBreak::TrueWins)),
        (structured(), join(fields(&["theme_revision", "theme_id"]))),
        (records(), join(fields(&["done_revision"]))),
        (id_list(), join(TieBreak::Lexicographic)),
        (base(), join(TieBreak::Lexicographic)),
        (base(), EditMerge::Conflict),
    ];
    for (mut d, rule) in accepted {
        d.edit_merge = rule.clone();
        assert!(registry_of(vec![d]).is_ok(), "{rule:?}");
    }
    let refused_rules = [
        (id_list(), EditMerge::SetAlgebra),
        (base(), EditMerge::SetAlgebra),
        (id_set(), keyed("lane", "done_revision")),
        (records(), keyed("Lane", "done_revision")),
        (records(), keyed("lane", "lane")),
        (boolean(), join(TieBreak::DeclarationOrder)),
        (choice(), join(TieBreak::TrueWins)),
        (base(), join(fields(&["n"]))),
        (structured(), join(fields(&[]))),
        (structured(), join(fields(&["a", "a"]))),
        (structured(), join(fields(&["a-b"]))),
        (
            structured(),
            join(fields(&["a", "b", "c", "d", "e", "f", "g", "h", "i"])),
        ),
    ];
    for (mut d, rule) in refused_rules {
        d.edit_merge = rule.clone();
        assert!(
            matches!(refused(d), DescriptorError::EditMerge(_)),
            "{rule:?}"
        );
    }
}

#[test]
fn requirement_ids_are_bounded_and_distinct() {
    let mut d = base();
    d.requirements = vec!["RKT-SF-1".into(), "HVT-DUP-02".into(), "PV-10".into()];
    assert!(registry_of(vec![d]).is_ok());
    for bad in [
        vec!["".to_owned()],
        vec!["RKT SF 1".to_owned()],
        vec!["x".repeat(65)],
        vec!["RKT-SF-1".to_owned(), "RKT-SF-1".to_owned()],
        (0..33).map(|i| format!("R-{i}")).collect(),
    ] {
        let mut d = base();
        d.requirements = bad;
        assert!(matches!(refused(d), DescriptorError::Requirements(_)));
    }
}

#[test]
fn rocket_shaped_descriptors_load_as_data() {
    // Keys shaped like Rocket! registry entries (docs/contracts/rocket/
    // settings-registry.json at bw-tools tools-e2e), with Rocket!'s scope
    // spellings read through Scope::from_import.
    fn scopes(names: &[&str]) -> Vec<Scope> {
        names
            .iter()
            .map(|n| Scope::from_import(n).expect("a Rocket! scope"))
            .collect()
    }
    let text = json!({
        "schema": REGISTRY_SCHEMA,
        "settings": [
            {
                "key": "tui.frame_rate_max_hz",
                "owner": "tui",
                "summary": "The most frames the terminal paints per second.",
                "type": { "kind": "integer", "min": 30, "max": 240 },
                "unit": "hertz",
                "default": 120,
                "scopes": scopes(&["org", "workspace", "user", "device"]),
                "merge": "replace",
                "kind": "ceiling",
                "chain": "run",
                "requirements": ["RKT-PF-3"]
            },
            {
                "key": "tui.stream.chunking_ms",
                "owner": "tui",
                "summary": "The stream chunking delays.",
                "type": { "kind": "integer_list", "min": 1, "max": 2000, "max_items": 8 },
                "unit": "milliseconds",
                "default": [120, 40, 250, 300],
                "scopes": scopes(&["org", "board", "user", "device"]),
                "merge": "replace"
            },
            {
                "key": "tokenomics.adoption",
                "owner": "tokenomics",
                "summary": "How far the tokenomics policy acts on a run.",
                "type": { "kind": "choice", "values": ["off", "observe", "shadow", "enforce"] },
                "unit": "none",
                "default": "shadow",
                "scopes": scopes(&["org", "workspace", "user", "repository", "workflow", "plugin", "run", "child"]),
                "merge": "replace",
                "kind": "restriction",
                "order": ["off", "observe", "shadow", "enforce"],
                "chain": "run",
                "reload": "stage_boundary"
            },
            {
                "key": "policy.min_headroom",
                "owner": "policy",
                "summary": "The fraction of a pool window a run leaves free.",
                "type": { "kind": "number", "min": 0.0, "max": 0.9 },
                "unit": "fraction",
                "default": 0.1,
                "scopes": scopes(&["org", "workspace", "user"]),
                "merge": "replace",
                "kind": "floor",
                "chain": "run"
            },
            {
                "key": "composer.paste_collapse_lines",
                "owner": "composer",
                "summary": "Pasted text over this many lines collapses; while unset, nothing collapses.",
                "type": { "kind": "integer", "min": 1, "max": 100000 },
                "unit": "lines",
                "default": null,
                "nullable": true,
                "scopes": scopes(&["org", "board", "user", "device"]),
                "merge": "replace",
                "range_status": { "status": "pending", "evidence": "pending: set at M2 from measurement" }
            },
            {
                "key": "engine.verify_before_finish",
                "owner": "engine",
                "summary": "The least verification a run does before it finishes.",
                "type": { "kind": "choice", "values": ["none", "tests", "full"] },
                "unit": "none",
                "default": "tests",
                "scopes": scopes(&["org", "workspace", "user"]),
                "merge": "replace",
                "kind": "restriction",
                "order": ["full", "tests", "none"],
                "protected": true,
                "chain": "run"
            }
        ]
    })
    .to_string();
    let registry = Registry::from_json(&text).expect("the Rocket!-shaped registry is valid");
    assert_eq!(registry.len(), 6);
    let adoption = registry.get("tokenomics.adoption").expect("adoption");
    assert!(adoption.scopes.iter().any(|s| s.is_narrow_only()));
    assert!(adoption.scopes.iter().any(|s| s.chain() == Chain::Run));
    assert!(
        registry
            .doc_lines()
            .contains(&"policy.min_headroom = 0.1".to_owned())
    );
    assert!(
        registry
            .doc_lines()
            .contains(&"composer.paste_collapse_lines = null".to_owned())
    );
}

// Key families, cross-key bounds, text formats and choice subsets.

/// A choice descriptor of `key` with the given parameter domains (`null`
/// for none).
fn family(key: &str, parameters: Value) -> SettingDescriptor {
    let mut d = typed(
        json!({ "kind": "choice", "values": ["low", "high"] }),
        json!("low"),
    );
    d.key = SettingKey::parse(key).expect("key");
    d.parameters = serde_json::from_value(parameters).expect("parameters");
    d
}

fn open_domain(max_chars: u32) -> Value {
    json!({ "kind": "open", "max_chars": max_chars })
}

fn closed_domain(values: &[&str]) -> Value {
    json!({ "kind": "closed", "values": values })
}

#[test]
fn template_keys_follow_the_grammar() {
    let key = SettingKey::parse("roles.<role>.effort").expect("a template");
    assert!(key.is_template());
    assert_eq!(key.parameters().collect::<Vec<_>>(), ["role"]);
    assert_eq!(key.namespace(), "roles");
    let two = SettingKey::parse("tokenomics.peers.<role>.<task_class>").expect("two parameters");
    assert_eq!(two.parameters().collect::<Vec<_>>(), ["role", "task_class"]);
    let concrete = SettingKey::parse("roles.planner.effort").expect("concrete");
    assert!(!concrete.is_template());
    assert_eq!(concrete.parameters().count(), 0);

    assert_eq!(
        SettingKey::parse("<role>.effort").unwrap_err(),
        KeyError::ParameterFirst
    );
    assert_eq!(
        SettingKey::parse("a.<b>.<c>.<d>").unwrap_err(),
        KeyError::TooManyParameters
    );
    assert_eq!(
        SettingKey::parse("a.<b>.c.<b>").unwrap_err(),
        KeyError::RepeatedParameter("b".into())
    );
    for bad in [
        "a.<Role>", "a.<>", "a.<role", "a.role>", "a.<9x>", "a.<x-y>", "a.<<x>>",
    ] {
        assert!(
            matches!(SettingKey::parse(bad), Err(KeyError::BadSegment(_))),
            "{bad}"
        );
    }
    let long = format!("a.<{}>", "x".repeat(49));
    assert!(matches!(
        SettingKey::parse(&long),
        Err(KeyError::BadSegment(_))
    ));
    // Deserializing reads a template through the same grammar.
    let parsed: SettingKey = serde_json::from_value(json!("roles.<role>.pin")).expect("parse");
    assert!(parsed.is_template());
    assert!(serde_json::from_value::<SettingKey>(json!("<x>.y")).is_err());
}

#[test]
fn a_template_descriptor_declares_one_domain_per_parameter() {
    let role = json!({ "role": open_domain(32) });
    assert!(registry_of(vec![family("roles.<role>.effort", role.clone())]).is_ok());
    let peers = json!({
        "role": closed_domain(&["control", "review"]),
        "task_class": open_domain(48)
    });
    assert!(registry_of(vec![family("tokenomics.peers.<role>.<task_class>", peers)]).is_ok());

    let parameters = |d: SettingDescriptor| matches!(refused(d), DescriptorError::Parameters(_));
    // A template without domains, a concrete key with them, and domains
    // that miss or add a name.
    assert!(parameters(family("roles.<role>.effort", Value::Null)));
    assert!(parameters(family("roles.planner.effort", role.clone())));
    assert!(parameters(family("roles.planner.effort", json!({}))));
    assert!(parameters(family("roles.<role>.effort", json!({}))));
    assert!(parameters(family(
        "roles.<role>.effort",
        json!({ "role": open_domain(8), "other": open_domain(8) })
    )));
    assert!(parameters(family(
        "roles.<role>.effort",
        json!({ "rol": open_domain(8) })
    )));
    // Each domain is coherent: literal segments, unique, not empty; an open
    // bound within a segment's length.
    let too_many: Vec<String> = (0..257).map(|i| format!("r{i}")).collect();
    for domain in [
        json!({ "kind": "closed", "values": [] }),
        closed_domain(&["a", "a"]),
        closed_domain(&["Planner"]),
        closed_domain(&["plan-ner"]),
        closed_domain(&["9lives"]),
        json!({ "kind": "closed", "values": too_many }),
        open_domain(0),
        open_domain(49),
    ] {
        assert!(
            parameters(family(
                "roles.<role>.effort",
                json!({ "role": domain.clone() })
            )),
            "{domain}"
        );
    }
    assert!(
        serde_json::from_value::<ParameterDomain>(
            json!({ "kind": "open", "max_chars": 8, "extra": 1 })
        )
        .is_err()
    );

    let open: ParameterDomain = serde_json::from_value(open_domain(4)).expect("open");
    assert!(open.contains("abcd") && open.contains("a_1"));
    for outside in ["abcde", "Abc", "a-b", "", "9a"] {
        assert!(!open.contains(outside), "{outside:?}");
    }
    let closed: ParameterDomain =
        serde_json::from_value(closed_domain(&["control"])).expect("closed");
    assert!(closed.contains("control") && !closed.contains("review"));

    let d = family("roles.<role>.effort", role.clone());
    let written = serde_json::to_value(&d).expect("serialize");
    assert_eq!(written["parameters"], role);
    let again: SettingDescriptor = serde_json::from_value(written).expect("parse");
    assert_eq!(again, d);
    assert!(
        serde_json::to_value(base())
            .expect("serialize")
            .get("parameters")
            .is_none(),
        "a key without parameters writes none"
    );
}

#[test]
fn a_concrete_key_finds_its_template_or_is_refused() {
    let mut effort = family("roles.<role>.effort", json!({ "role": open_domain(12) }));
    effort.scopes = vec![Scope::Organization, Scope::Account];
    let peers = family(
        "tokenomics.peers.<role>.<task_class>",
        json!({
            "role": closed_domain(&["control", "review"]),
            "task_class": open_domain(16)
        }),
    );
    let r = registry_of(vec![effort, peers, base()]).expect("valid");

    // The exact key first, then the one template.
    let (key, descriptor) = r.lookup("example.queue.max_items").expect("exact");
    assert_eq!(
        (key.as_str(), descriptor.key.as_str()),
        ("example.queue.max_items", "example.queue.max_items")
    );
    let (key, descriptor) = r.lookup("roles.planner.effort").expect("an instance");
    assert_eq!(key.as_str(), "roles.planner.effort");
    assert_eq!(descriptor.key.as_str(), "roles.<role>.effort");
    assert!(descriptor.matches(&key));
    assert_eq!(
        r.get("roles.planner.effort").map(|d| d.key.as_str()),
        Some("roles.<role>.effort")
    );
    assert_eq!(
        r.get("roles.<role>.effort").map(|d| d.key.as_str()),
        Some("roles.<role>.effort")
    );
    assert_eq!(r.templates().count(), 2);
    assert!(r.lookup("tokenomics.peers.review.refactor").is_ok());

    // The literals match, a value lies outside its domain.
    assert_eq!(
        r.lookup("tokenomics.peers.oracle.refactor").unwrap_err(),
        SettingError::OutsideDomain {
            key: SettingKey::parse("tokenomics.peers.oracle.refactor").expect("key"),
            template: SettingKey::parse("tokenomics.peers.<role>.<task_class>").expect("key"),
            parameter: "role".into(),
        }
    );
    assert!(matches!(
        r.lookup("roles.a_long_role_name.effort"),
        Err(SettingError::OutsideDomain { ref parameter, .. }) if parameter == "role"
    ));
    assert!(r.get("roles.a_long_role_name.effort").is_none());
    // Other literals or another length are unknown; a template spelling is
    // not concrete.
    for unknown in [
        "roles.planner.pin",
        "roles.planner.effort.extra",
        "rolez.planner.effort",
        "Roles.x",
    ] {
        assert!(
            matches!(r.lookup(unknown), Err(SettingError::UnknownKey(_))),
            "{unknown}"
        );
    }
    for template in ["roles.<role>.effort", "roles.<other>.effort"] {
        assert!(
            matches!(r.lookup(template), Err(SettingError::NotConcrete(_))),
            "{template}"
        );
    }

    // A check takes a concrete key, its scope and its value.
    assert!(
        r.check("roles.planner.effort", Scope::Account, &json!("high"))
            .is_ok()
    );
    assert!(matches!(
        r.check("roles.planner.effort", Scope::Product, &json!("high")),
        Err(SettingError::Scope { ref key, .. }) if key.as_str() == "roles.planner.effort"
    ));
    assert!(matches!(
        r.check("roles.planner.effort", Scope::Account, &json!("max")),
        Err(SettingError::Value {
            error: ValueError::OutOfRange(_),
            ..
        })
    ));
    assert!(matches!(
        r.check("roles.<role>.effort", Scope::Account, &json!("high")),
        Err(SettingError::NotConcrete(_))
    ));
    assert!(matches!(
        r.check("tokenomics.peers.oracle.x", Scope::Account, &json!("low")),
        Err(SettingError::OutsideDomain { .. })
    ));
    assert!(
        r.doc_lines()
            .contains(&r#"roles.<role>.effort = "low""#.to_owned())
    );
}

#[test]
fn families_that_can_name_one_concrete_key_are_refused() {
    let overlap = |a: SettingDescriptor, b: SettingDescriptor| {
        matches!(
            registry_of(vec![a, b]),
            Err(RegistryError::OverlappingKeys { .. })
        )
    };
    // A template and an exact key of its family.
    assert!(overlap(
        family("roles.<role>.effort", json!({ "role": open_domain(16) })),
        family("roles.planner.effort", Value::Null)
    ));
    // Two templates whose literals and domains meet.
    assert!(overlap(
        family("roles.<role>.effort", json!({ "role": open_domain(16) })),
        family(
            "roles.<name>.effort",
            json!({ "name": closed_domain(&["planner"]) })
        )
    ));
    assert!(overlap(
        family("a.<x>.b", json!({ "x": open_domain(4) })),
        family("a.<y>.b", json!({ "y": open_domain(48) }))
    ));
    assert!(overlap(
        family("a.<x>.c", json!({ "x": open_domain(8) })),
        family("a.b.<y>", json!({ "y": closed_domain(&["c"]) }))
    ));
    // Outside the domain, another length or another literal: no overlap.
    for (a, b) in [
        (
            family(
                "roles.<role>.effort",
                json!({ "role": closed_domain(&["review"]) }),
            ),
            family("roles.planner.effort", Value::Null),
        ),
        (
            family("a.<x>.b", json!({ "x": closed_domain(&["p", "q"]) })),
            family("a.<y>.b", json!({ "y": closed_domain(&["r"]) })),
        ),
        (
            family("a.<x>.b", json!({ "x": closed_domain(&["planner_long"]) })),
            family("a.<y>.b", json!({ "y": open_domain(4) })),
        ),
        (
            family("a.<x>.c", json!({ "x": open_domain(8) })),
            family("a.b.<y>", json!({ "y": closed_domain(&["d"]) })),
        ),
        (
            family("a.<x>.b", json!({ "x": open_domain(8) })),
            family("a.<x>.b.c", json!({ "x": open_domain(8) })),
        ),
        (
            family("a.<x>.b", json!({ "x": open_domain(8) })),
            family("a.<x>.c", json!({ "x": open_domain(8) })),
        ),
    ] {
        let keys = (a.key.to_string(), b.key.to_string());
        assert!(registry_of(vec![a, b]).is_ok(), "{keys:?}");
    }
    // A join applies the same rule across parts.
    let template = registry_of(vec![family(
        "roles.<role>.effort",
        json!({ "role": open_domain(16) }),
    )])
    .expect("valid");
    let exact = registry_of(vec![family("roles.planner.effort", Value::Null)]).expect("valid");
    assert_eq!(
        Registry::join([template, exact]),
        Err(RegistryError::OverlappingKeys {
            first: SettingKey::parse("roles.<role>.effort").expect("key"),
            second: SettingKey::parse("roles.planner.effort").expect("key"),
        })
    );
}

/// A count key in `1..=1000` bounded by the named keys.
fn bounded(key: &str, lower_from: Option<&str>, upper_from: Option<&str>) -> SettingDescriptor {
    let mut d = base();
    d.key = SettingKey::parse(key).expect("key");
    d.value_type = ValueType::Integer {
        min: 1,
        max: 1000,
        lower_from: lower_from.map(|k| SettingKey::parse(k).expect("lower_from")),
        upper_from: upper_from.map(|k| SettingKey::parse(k).expect("upper_from")),
    };
    d
}

const LIMIT: &str = "throttle.per_trace_in_flight_limit";
const AGENTS: &str = "delegation.max_concurrent_subagents";

/// The Throttle limit imported as a descriptor with an external range.
fn external_limit() -> SettingDescriptor {
    let mut d = base();
    d.key = SettingKey::parse(LIMIT).expect("key");
    d.owner = "throttle".into();
    d.nullable = true;
    d.default = Value::Null;
    d.range_status = RangeStatus::External {
        contract: "T2 capabilities".into(),
    };
    d
}

#[test]
fn a_cross_key_bound_names_an_exact_numeric_key_of_the_same_unit() {
    let agents = || bounded(AGENTS, None, Some(LIMIT));
    let r = registry_of(vec![agents(), external_limit()]).expect("an external bound target");
    let limit = SettingKey::parse(LIMIT).expect("key");
    assert_eq!(
        r.get(AGENTS).expect("agents").value_type.bound_keys(),
        (None, Some(&limit))
    );
    // A value is checked against the envelope; the writer applies the bound.
    assert!(r.check(AGENTS, Scope::Account, &json!(1000)).is_ok());

    // A part may name another owner's key; a join requires it.
    let target = |error| RegistryError::BoundTarget {
        key: SettingKey::parse(AGENTS).expect("key"),
        target: limit.clone(),
        error,
    };
    let part = registry_of(vec![agents()]).expect("a part may name another owner's key");
    assert_eq!(
        Registry::join([part.clone()]),
        Err(target(BoundTargetError::Unknown))
    );
    let owner = registry_of(vec![external_limit()]).expect("valid");
    assert!(Registry::join([part, owner]).is_ok());

    // Another unit, a type that is not one number, a template or an
    // instance of one.
    let mut seconds = external_limit();
    seconds.unit = Unit::Seconds;
    assert_eq!(
        registry_of(vec![agents(), seconds]),
        Err(target(BoundTargetError::Unit))
    );
    let mut list = external_limit();
    list.value_type = serde_json::from_value(
        json!({ "kind": "integer_list", "min": 1, "max": 9, "max_items": 2 }),
    )
    .expect("type");
    assert_eq!(
        registry_of(vec![agents(), list]),
        Err(target(BoundTargetError::NotNumeric))
    );
    let mut flag = external_limit();
    flag.unit = Unit::None;
    flag.value_type = ValueType::Bool;
    assert_eq!(
        registry_of(vec![agents(), flag]),
        Err(target(BoundTargetError::NotNumeric))
    );
    let mut role_limit = base();
    role_limit.key = SettingKey::parse("roles.<role>.limit").expect("key");
    role_limit.parameters =
        serde_json::from_value(json!({ "role": open_domain(16) })).expect("parameters");
    for named in ["roles.<role>.limit", "roles.planner.limit"] {
        assert!(
            matches!(
                registry_of(vec![bounded(AGENTS, None, Some(named)), role_limit.clone()]),
                Err(RegistryError::BoundTarget {
                    error: BoundTargetError::Template,
                    ..
                })
            ),
            "{named}"
        );
    }
    assert!(
        matches!(
            registry_of(vec![bounded(AGENTS, None, Some("roles.<role>.limit"))]),
            Err(RegistryError::BoundTarget {
                error: BoundTargetError::Template,
                ..
            })
        ),
        "a template spelling is refused even in a part"
    );

    // A number and an integer list carry the same bounds; no other type
    // does.
    let number: ValueType = serde_json::from_value(json!({
        "kind": "number", "min": 0.0, "max": 1.0, "lower_from": "policy.min_headroom"
    }))
    .expect("number");
    assert_eq!(
        number.bound_keys().0.map(SettingKey::as_str),
        Some("policy.min_headroom")
    );
    assert_eq!(
        serde_json::to_value(&number).expect("serialize")["lower_from"],
        json!("policy.min_headroom")
    );
    let list: ValueType = serde_json::from_value(json!({
        "kind": "integer_list", "min": 1, "max": 10, "max_items": 3, "upper_from": "x.y"
    }))
    .expect("integer_list");
    assert_eq!(
        list.envelope(),
        Some((serde_json::Number::from(1), serde_json::Number::from(10)))
    );
    assert_eq!(list.bound_keys().1.map(SettingKey::as_str), Some("x.y"));
    assert!(
        serde_json::from_value::<ValueType>(
            json!({ "kind": "text", "max_chars": 4, "upper_from": "x.y" })
        )
        .is_err()
    );
    assert_eq!(ValueType::Bool.bound_keys(), (None, None));
    assert_eq!(ValueType::Bool.envelope(), None);
}

#[test]
fn cross_key_bounds_never_form_a_cycle() {
    let cycle = |r: Result<Registry, RegistryError>| match r {
        Err(RegistryError::BoundCycle(keys)) => {
            keys.iter().map(ToString::to_string).collect::<Vec<_>>()
        }
        other => panic!("expected a cycle, got {other:?}"),
    };
    assert_eq!(
        cycle(registry_of(vec![bounded("a.self", None, Some("a.self"))])),
        ["a.self"]
    );
    assert_eq!(
        cycle(registry_of(vec![
            bounded("a.low", None, Some("a.high")),
            bounded("a.high", Some("a.low"), None),
        ])),
        ["a.high", "a.low"]
    );
    // Across parts, found when they join.
    let a = registry_of(vec![bounded("x.a", None, Some("x.b"))]).expect("a part");
    let b = registry_of(vec![bounded("x.b", None, Some("x.c"))]).expect("a part");
    let c = registry_of(vec![bounded("x.c", Some("x.a"), None)]).expect("a part");
    assert_eq!(
        cycle(Registry::join([a.clone(), b.clone(), c])),
        ["x.a", "x.b", "x.c"]
    );
    // A chain is no cycle.
    let end = registry_of(vec![bounded("x.c", None, None)]).expect("valid");
    assert!(Registry::join([a, b, end]).is_ok());
}

#[test]
fn each_text_format_accepts_and_refuses() {
    let key = "example.queue.max_items";
    let check = |format: Value, accepted: &[&str], refused_values: &[&str]| {
        let d = typed(
            json!({ "kind": "text", "max_chars": 256, "format": format.clone() }),
            json!(accepted[0]),
        );
        let r = registry_of(vec![d]).unwrap_or_else(|e| panic!("{format}: {e}"));
        for ok in accepted {
            assert!(
                r.check(key, Scope::Account, &json!(ok)).is_ok(),
                "{format} accepts {ok:?}"
            );
        }
        for bad in refused_values {
            assert!(
                matches!(
                    r.check(key, Scope::Account, &json!(bad)),
                    Err(SettingError::Value {
                        error: ValueError::Format(_),
                        ..
                    })
                ),
                "{format} refuses {bad:?}"
            );
        }
    };
    check(
        json!({ "kind": "https_url" }),
        &[
            "https://example.com",
            "https://api.example.com:8443/v1/x?y=1#z",
            "https://[::1]:8080/",
            "https://a-b.example",
        ],
        &[
            "http://example.com",
            "ftp://example.com",
            "https://",
            "https:///path",
            "https://user:secret@example.com/",
            "https://exa mple.com",
            "https://example.com:0/",
            "https://example.com:99999/",
            "https://example.com:8x/",
            "https://-x.example",
            "https://ex_ample.com",
            "https://[::1",
            "https://[zz]/",
        ],
    );
    check(
        json!({ "kind": "absolute_path" }),
        &["/srv/hypervibe/cache", "/"],
        &["", "relative/path", "~/x", "./x"],
    );
    check(
        json!({ "kind": "project_path" }),
        &["src/main.rs", ".github/workflows", "a/b..c/d", "..x"],
        &[
            "",
            "/etc/passwd",
            "../sibling",
            "a/../../b",
            "a/..",
            "\\abs",
            "a\\..\\b",
        ],
    );
    check(
        json!({ "kind": "identifier", "forbidden": ["hyper"] }),
        &["planner", "_x", "Plan-2", "A"],
        &["hyper", "9x", "-x", "a b", "a.b", ""],
    );
    check(
        json!({ "kind": "prefix", "forbidden_prefixes": ["!hyper", "/", "@"] }),
        &["!r", "!", "%%", "r:"],
        &["", "!hyper", "!hyperdrive", "/r", "@r", "! r"],
    );

    // Plain text writes no format; a format is part of the type.
    assert_eq!(
        serde_json::to_value(ValueType::Text {
            max_chars: 4,
            min_chars: None,
            format: None
        })
        .expect("serialize"),
        json!({ "kind": "text", "max_chars": 4 })
    );
    let prefix: ValueType = serde_json::from_value(json!({
        "kind": "text", "max_chars": 8, "format": { "kind": "prefix", "forbidden_prefixes": ["/"] }
    }))
    .expect("type");
    assert_eq!(
        prefix,
        ValueType::Text {
            max_chars: 8,
            min_chars: None,
            format: Some(TextFormat::Prefix {
                forbidden_prefixes: vec!["/".into()]
            })
        }
    );
    assert_eq!(
        serde_json::to_value(TextFormat::Identifier { forbidden: vec![] }).expect("serialize"),
        json!({ "kind": "identifier" })
    );
    assert!(
        serde_json::from_value::<TextFormat>(
            json!({ "kind": "identifier", "forbidden": [], "extra": 1 })
        )
        .is_err()
    );
    assert!(serde_json::from_value::<TextFormat>(json!({ "kind": "email" })).is_err());

    // A malformed format declaration, and a default its format refuses.
    let too_many: Vec<String> = (0..65).map(|i| format!("p{i}")).collect();
    for format in [
        json!({ "kind": "identifier", "forbidden": ["9x"] }),
        json!({ "kind": "identifier", "forbidden": ["a", "a"] }),
        json!({ "kind": "prefix", "forbidden_prefixes": [""] }),
        json!({ "kind": "prefix", "forbidden_prefixes": ["a b"] }),
        json!({ "kind": "prefix", "forbidden_prefixes": ["/", "/"] }),
        json!({ "kind": "prefix", "forbidden_prefixes": ["x".repeat(65)] }),
        json!({ "kind": "prefix", "forbidden_prefixes": too_many }),
    ] {
        let d = typed(
            json!({ "kind": "text", "max_chars": 8, "format": format.clone() }),
            json!("ok"),
        );
        assert!(matches!(refused(d), DescriptorError::Format(_)), "{format}");
    }
    let d = typed(
        json!({ "kind": "text", "max_chars": 8, "format": { "kind": "project_path" } }),
        json!("../x"),
    );
    assert!(matches!(
        refused(d),
        DescriptorError::Default(ValueError::Format(_))
    ));
}

#[test]
fn a_choice_set_and_a_choice_list_check_their_members() {
    let set = typed(
        json!({ "kind": "choice_set", "values": ["read", "write", "exec"] }),
        json!(["read"]),
    );
    let mut list = typed(
        json!({ "kind": "choice_list", "values": ["model", "engine", "context", "cost"], "max_items": 3 }),
        json!(["model", "engine"]),
    );
    list.key = SettingKey::parse("example.status.segments").expect("key");
    let r = registry_of(vec![set, list]).expect("valid");
    let (set_key, list_key) = ("example.queue.max_items", "example.status.segments");
    for ok in [
        json!([]),
        json!(["exec", "read"]),
        json!(["read", "write", "exec"]),
    ] {
        assert!(r.check(set_key, Scope::Account, &ok).is_ok(), "{ok}");
    }
    for ok in [
        json!([]),
        json!(["cost", "model"]),
        json!(["context", "engine", "model"]),
    ] {
        assert!(r.check(list_key, Scope::Account, &ok).is_ok(), "{ok}");
    }
    let value_error = |key: &str, value: Value| match r.check(key, Scope::Account, &value) {
        Err(SettingError::Value { error, .. }) => error,
        other => panic!("{key} {value}: expected a value refusal, got {other:?}"),
    };
    for (key, bad) in [
        (set_key, json!(["read", "read"])),
        (set_key, json!(["admin"])),
        (list_key, json!(["model", "engine", "context", "cost"])),
        (list_key, json!(["model", "model"])),
        (list_key, json!(["sepia"])),
    ] {
        assert!(
            matches!(value_error(key, bad.clone()), ValueError::OutOfRange(_)),
            "{key} {bad}"
        );
    }
    assert_eq!(
        value_error(set_key, json!("read")),
        ValueError::WrongType("an array of choices")
    );
    assert_eq!(
        value_error(list_key, json!([1])),
        ValueError::WrongType("an array of choices")
    );

    for bad in [
        json!({ "kind": "choice_set", "values": [] }),
        json!({ "kind": "choice_set", "values": ["a", "a"] }),
        json!({ "kind": "choice_list", "values": ["a", "b"], "max_items": 0 }),
        json!({ "kind": "choice_list", "values": ["a", "b"], "max_items": 3 }),
        json!({ "kind": "choice_list", "values": [], "max_items": 1 }),
    ] {
        assert!(
            matches!(
                refused(typed(bad.clone(), json!([]))),
                DescriptorError::Range(_)
            ),
            "{bad}"
        );
    }
    assert!(matches!(
        refused(typed(
            json!({ "kind": "choice_set", "values": ["a"] }),
            json!(["b"])
        )),
        DescriptorError::Default(ValueError::OutOfRange(_))
    ));
    // A choice set is a set, so set_union fits it; a choice list is ordered.
    let mut union = typed(
        json!({ "kind": "choice_set", "values": ["a", "b"] }),
        json!([]),
    );
    union.merge = Merge::SetUnion;
    assert!(registry_of(vec![union]).is_ok());
    let mut ordered = typed(
        json!({ "kind": "choice_list", "values": ["a", "b"], "max_items": 2 }),
        json!([]),
    );
    ordered.merge = Merge::SetUnion;
    assert_eq!(refused(ordered), DescriptorError::SetUnionOnNonSet);
    assert!(
        ValueType::ChoiceSet {
            values: vec!["a".into()]
        }
        .is_set()
    );
    assert!(
        !ValueType::ChoiceList {
            values: vec!["a".into()],
            max_items: 1
        }
        .is_set()
    );
}

#[test]
fn the_choice_subsets_fit_their_edit_merge_rules() {
    let set = || {
        typed(
            json!({ "kind": "choice_set", "values": ["a", "b"] }),
            json!([]),
        )
    };
    let list = || {
        typed(
            json!({ "kind": "choice_list", "values": ["a", "b"], "max_items": 2 }),
            json!([]),
        )
    };
    let join = |tie_break: TieBreak| EditMerge::Join { tie_break };
    for (mut d, rule) in [
        (set(), EditMerge::SetAlgebra),
        (set(), join(TieBreak::Lexicographic)),
        (set(), EditMerge::Conflict),
        (list(), join(TieBreak::Lexicographic)),
        (list(), EditMerge::Conflict),
    ] {
        d.edit_merge = rule.clone();
        assert!(registry_of(vec![d]).is_ok(), "{rule:?}");
    }
    for (mut d, rule) in [
        (list(), EditMerge::SetAlgebra),
        (set(), join(TieBreak::DeclarationOrder)),
        (list(), join(TieBreak::DeclarationOrder)),
        (set(), join(TieBreak::TrueWins)),
        (
            set(),
            EditMerge::KeyedMax {
                member_key: "a".into(),
                field: "b".into(),
            },
        ),
    ] {
        d.edit_merge = rule.clone();
        assert!(
            matches!(refused(d), DescriptorError::EditMerge(_)),
            "{rule:?}"
        );
    }
}

/// A document of the first model in compact JSON, settings by key and each
/// descriptor's fields in declaration order: one key of each of its types
/// and each of its optional fields.
const FIRST_MODEL_DOCUMENT: &str = concat!(
    r#"{"schema":"hypervibe.settings-registry/1","settings":["#,
    r#"{"key":"example.a.flag","owner":"example","summary":"A flag.","type":{"kind":"bool"},"unit":"none","default":false,"scopes":["account"],"merge":"replace","edit_merge":{"rule":"join","tie_break":{"rule":"true_wins"}}},"#,
    r#"{"key":"example.b.count","owner":"example","summary":"A count.","type":{"kind":"integer","min":1,"max":10},"unit":"count","default":4,"scopes":["organization","account"],"merge":"replace","kind":"ceiling","chain":"run","reload":"stage_boundary","requirements":["RKT-UC-9"]},"#,
    r#"{"key":"example.c.share","owner":"example","summary":"A share.","type":{"kind":"number","min":0.0,"max":0.5},"unit":"fraction","default":null,"nullable":true,"scopes":["organization"],"merge":"replace","kind":"floor","range_status":{"status":"pending","evidence":"set at M2"}},"#,
    r#"{"key":"example.d.delays","owner":"example","summary":"Delays.","type":{"kind":"integer_list","min":1,"max":2000,"max_items":4},"unit":"milliseconds","default":[120,40],"scopes":["account","device"],"merge":"replace"},"#,
    r#"{"key":"example.e.label","owner":"example","summary":"A label.","type":{"kind":"text","max_chars":16},"unit":"none","default":"main","scopes":["account"],"merge":"replace"},"#,
    r#"{"key":"example.f.mode","owner":"example","summary":"A mode.","type":{"kind":"choice","values":["off","on"]},"unit":"none","default":"on","scopes":["organization","repository"],"merge":"replace","kind":"restriction","protected":true,"order":["off","on"]},"#,
    r#"{"key":"example.g.ids","owner":"example","summary":"Ids.","type":{"kind":"id_set","max_items":8,"max_id_chars":16},"unit":"none","default":["a"],"scopes":["workspace"],"merge":"set_union","edit_merge":{"rule":"set_algebra"}},"#,
    r#"{"key":"example.h.order","owner":"example","summary":"An order.","type":{"kind":"id_list","max_items":8,"max_id_chars":16},"unit":"none","default":[],"scopes":["account"],"merge":"replace","edit_merge":{"rule":"join","tie_break":{"rule":"lexicographic"}}},"#,
    r#"{"key":"example.i.marks","owner":"example","summary":"Marks.","type":{"kind":"record_set","schema":"example.mark/1","max_items":8,"max_bytes":1024},"unit":"none","default":[],"scopes":["account"],"merge":"replace","edit_merge":{"rule":"keyed_max","member_key":"lane","field":"done_revision"}},"#,
    r#"{"key":"example.j.layout","owner":"example","summary":"A layout.","type":{"kind":"structured","schema":"example.layout/1","max_bytes":64},"unit":"none","default":null,"nullable":true,"scopes":["machine"],"merge":"replace","range_status":{"status":"external","contract":"T2 capabilities"},"edit_merge":{"rule":"join","tie_break":{"rule":"fields","fields":["at"]}}}"#,
    r#"]}"#
);

#[test]
fn a_first_model_document_loads_and_writes_byte_for_byte() {
    let registry = Registry::from_json(FIRST_MODEL_DOCUMENT).expect("the document loads");
    assert_eq!(registry.len(), 10);
    assert_eq!(registry.templates().count(), 0);
    for d in registry.iter() {
        assert!(d.parameters.is_none(), "{}", d.key);
        assert_eq!(d.value_type.bound_keys(), (None, None), "{}", d.key);
    }
    assert_eq!(
        serde_json::to_string(&registry.to_document()).expect("serialize"),
        FIRST_MODEL_DOCUMENT
    );
    assert_eq!(
        Registry::join([registry.clone()]).expect("it joins"),
        registry
    );
}

#[test]
fn a_rocket_shaped_document_with_families_bounds_formats_and_lists_loads() {
    // Keys shaped like the Rocket! registry's template keys, cross-key
    // bound, prefix and ordered segment list, with its scope spellings.
    fn scopes(names: &[&str]) -> Vec<Scope> {
        names
            .iter()
            .map(|n| Scope::from_import(n).expect("a Rocket! scope"))
            .collect()
    }
    let text = json!({
        "schema": REGISTRY_SCHEMA,
        "settings": [
            {
                "key": "roles.<role>.effort",
                "owner": "rocket-route",
                "summary": "The effort a role's stages request; while unset, the class default applies.",
                "type": { "kind": "choice", "values": ["low", "medium", "high", "max"] },
                "unit": "none",
                "default": null,
                "nullable": true,
                "scopes": scopes(&["org", "workspace", "user", "run"]),
                "merge": "replace",
                "chain": "run",
                "reload": "stage_boundary",
                "requirements": ["RKT-UC-2"],
                "parameters": { "role": { "kind": "open", "max_chars": 32 } }
            },
            {
                "key": "tokenomics.peers.<role>.<task_class>",
                "owner": "rocket-route",
                "summary": "Operator-declared peer models for one role and task class.",
                "type": { "kind": "id_list", "max_items": 16, "max_id_chars": 128 },
                "unit": "none",
                "default": [],
                "scopes": scopes(&["org", "user"]),
                "merge": "replace",
                "chain": "run",
                "parameters": {
                    "role": {
                        "kind": "closed",
                        "values": ["control", "implement", "review", "research", "mechanical", "fast", "oracle"]
                    },
                    "task_class": { "kind": "open", "max_chars": 32 }
                }
            },
            {
                "key": LIMIT,
                "owner": "throttle",
                "summary": "The most requests one trace keeps in flight; while unset, requests serialize.",
                "type": { "kind": "integer", "min": 1, "max": 4096 },
                "unit": "count",
                "default": null,
                "nullable": true,
                "scopes": scopes(&["org"]),
                "merge": "replace",
                "kind": "ceiling",
                "range_status": { "status": "external", "contract": "T2 capabilities" }
            },
            {
                "key": AGENTS,
                "owner": "rocket-engine",
                "summary": "The most subagents one run keeps running at once.",
                "type": { "kind": "integer", "min": 1, "max": 256, "upper_from": LIMIT },
                "unit": "count",
                "default": 20,
                "scopes": scopes(&["org", "workspace", "user", "repository", "workflow", "plugin", "run", "child"]),
                "merge": "replace",
                "kind": "ceiling",
                "chain": "run",
                "reload": "stage_boundary",
                "requirements": ["RKT-UC-9"]
            },
            {
                "key": "composer.intent_prefix",
                "owner": "rocket-tui",
                "summary": "The prefix that marks composer input as a Rocket! intent.",
                "type": {
                    "kind": "text",
                    "max_chars": 16,
                    "format": { "kind": "prefix", "forbidden_prefixes": ["!hyper", "/", "@"] }
                },
                "unit": "none",
                "default": "!r",
                "scopes": scopes(&["board", "user", "device", "run"]),
                "merge": "replace",
                "requirements": ["RKT-TL-4"]
            },
            {
                "key": "ui.status.segments",
                "owner": "rocket-tui",
                "summary": "The status line segments, in order.",
                "type": {
                    "kind": "choice_list",
                    "values": ["model_effort", "engine", "context", "workflow", "run_tokens", "cost", "branch"],
                    "max_items": 7
                },
                "unit": "none",
                "default": ["model_effort", "engine", "context", "workflow", "run_tokens"],
                "scopes": scopes(&["board", "user", "device", "run"]),
                "merge": "replace",
                "edit_merge": { "rule": "join", "tie_break": { "rule": "lexicographic" } }
            }
        ]
    })
    .to_string();
    let registry = Registry::from_json(&text).expect("the Rocket!-shaped registry is valid");
    assert_eq!(registry.len(), 6);
    assert_eq!(registry.templates().count(), 2);
    assert_eq!(
        Registry::join([registry.clone()]).expect("every bound target is registered"),
        registry
    );

    assert!(
        registry
            .check("roles.planner.effort", Scope::Account, &json!("high"))
            .is_ok()
    );
    assert!(matches!(
        registry.check("roles.<role>.effort", Scope::Account, &json!("high")),
        Err(SettingError::NotConcrete(_))
    ));
    assert!(
        registry
            .check(
                "tokenomics.peers.review.refactor",
                Scope::Account,
                &json!(["model-a"])
            )
            .is_ok()
    );
    assert!(matches!(
        registry.check(
            "tokenomics.peers.intern.refactor",
            Scope::Account,
            &json!([])
        ),
        Err(SettingError::OutsideDomain { .. })
    ));
    assert!(
        registry
            .check("composer.intent_prefix", Scope::Device, &json!("!rk"))
            .is_ok()
    );
    for taken in ["!hyper", "/r", "@r", "", "! r"] {
        assert!(
            matches!(
                registry.check("composer.intent_prefix", Scope::Device, &json!(taken)),
                Err(SettingError::Value {
                    error: ValueError::Format(_),
                    ..
                })
            ),
            "{taken:?}"
        );
    }
    assert!(
        registry
            .check(
                "ui.status.segments",
                Scope::Device,
                &json!(["context", "model_effort"])
            )
            .is_ok()
    );
    assert!(matches!(
        registry.check(
            "ui.status.segments",
            Scope::Device,
            &json!(["engine", "engine"])
        ),
        Err(SettingError::Value { .. })
    ));
    let agents = registry.get(AGENTS).expect("agents");
    assert_eq!(
        agents.value_type.bound_keys().1.map(SettingKey::as_str),
        Some(LIMIT)
    );
    assert_eq!(
        registry.get(LIMIT).expect("limit").range_status,
        RangeStatus::External {
            contract: "T2 capabilities".into()
        }
    );
    let lines = registry.doc_lines();
    for line in [
        "roles.<role>.effort = null",
        "delegation.max_concurrent_subagents = 20",
        r#"composer.intent_prefix = "!r""#,
        r#"ui.status.segments = ["model_effort","engine","context","workflow","run_tokens"]"#,
    ] {
        assert!(lines.contains(&line.to_owned()), "{line}");
    }
    let written = serde_json::to_string(&registry.to_document()).expect("serialize");
    assert_eq!(Registry::from_json(&written).expect("reload"), registry);
    let document: Value = serde_json::from_str(&written).expect("parse");
    let effort = document["settings"]
        .as_array()
        .expect("settings")
        .iter()
        .find(|d| d["key"] == "roles.<role>.effort")
        .expect("effort");
    assert_eq!(
        effort["parameters"],
        json!({ "role": { "kind": "open", "max_chars": 32 } })
    );
}

#[test]
fn text_may_declare_a_minimum_length() {
    // `composer.intent_prefix`: `!r` is legal, a bare `!` and empty are not.
    let ty: ValueType = serde_json::from_value(json!({
        "kind": "text", "max_chars": 8, "min_chars": 2,
        "format": { "kind": "prefix", "forbidden_prefixes": ["!hyper", "/", "@"] }
    }))
    .expect("type");
    let mut d = base();
    d.key = SettingKey::parse("composer.intent_prefix").expect("key");
    d.unit = Unit::None;
    d.value_type = ty.clone();
    d.default = json!("!r");
    let registry = Registry::from_document(RegistryDocument {
        schema: REGISTRY_SCHEMA.to_owned(),
        settings: vec![d],
    })
    .expect("registry");
    let scope = registry
        .get("composer.intent_prefix")
        .expect("descriptor")
        .scopes[0];
    assert!(
        registry
            .check("composer.intent_prefix", scope, &json!("!r"))
            .is_ok()
    );
    for bad in ["!", "", "/r", "!hyper"] {
        assert!(
            registry
                .check("composer.intent_prefix", scope, &json!(bad))
                .is_err(),
            "{bad:?} accepted"
        );
    }
    // A minimum above the maximum, or zero, is refused.
    for min in [0, 9] {
        let mut d = base();
        d.unit = Unit::None;
        d.value_type = ValueType::Text {
            max_chars: 8,
            min_chars: Some(min),
            format: None,
        };
        d.default = json!("abcd");
        assert!(
            Registry::from_document(RegistryDocument {
                schema: REGISTRY_SCHEMA.to_owned(),
                settings: vec![d],
            })
            .is_err(),
            "min_chars {min} accepted"
        );
    }
    // Absent, it is not written.
    let plain = ValueType::Text {
        max_chars: 4,
        min_chars: None,
        format: None,
    };
    assert_eq!(
        serde_json::to_value(plain).expect("serialize"),
        json!({ "kind": "text", "max_chars": 4 })
    );
}
