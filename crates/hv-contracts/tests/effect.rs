//! Decision A47: the one effect vocabulary and the one exposure vocabulary,
//! and each projection as a total function from the class.

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use hv_contracts::effect::{Effect, Exposure, REGISTRY_EFFECT_WORDS};
use hv_contracts::ports::capability::{EffectClass, VisibilityClass};
use serde_json::Value;

#[test]
fn effect_wire_words_are_the_serde_spelling() {
    let words: Vec<&str> = Effect::ALL.iter().map(|e| e.as_str()).collect();
    assert_eq!(
        words,
        [
            "read",
            "local_write",
            "owner_record",
            "authority",
            "work_control",
            "send",
            "external_write",
            "execution",
            "unknown",
        ]
    );
    for effect in Effect::ALL {
        assert_eq!(
            serde_json::to_value(effect).expect("serializes"),
            Value::from(effect.as_str())
        );
        let back: Effect =
            serde_json::from_value(Value::from(effect.as_str())).expect("deserializes");
        assert_eq!(back, effect);
        assert_eq!(Effect::from_wire(effect.as_str()), Some(effect));
    }
    assert_eq!(Effect::from_wire("local-write"), None);
    assert!(serde_json::from_value::<Effect>(Value::from("local-write")).is_err());
}

#[test]
fn unknown_is_the_default_and_the_only_undeclarable_class() {
    assert_eq!(Effect::default(), Effect::Unknown);
    let declarable: BTreeSet<&str> = Effect::DECLARABLE.iter().map(|e| e.as_str()).collect();
    let all: BTreeSet<&str> = Effect::ALL.iter().map(|e| e.as_str()).collect();
    assert_eq!(
        all.difference(&declarable).copied().collect::<Vec<_>>(),
        ["unknown"]
    );
    for effect in Effect::ALL {
        assert_eq!(
            effect.is_declarable(),
            Effect::DECLARABLE.contains(&effect),
            "{effect:?}"
        );
    }
}

#[test]
fn effect_class_projection_is_total() {
    for effect in Effect::ALL {
        let expected = match effect {
            Effect::Read => EffectClass::PureRead,
            Effect::LocalWrite => EffectClass::Workspace,
            Effect::Unknown => EffectClass::Unknown,
            _ => EffectClass::External,
        };
        assert_eq!(effect.effect_class(), expected, "{effect:?}");
        assert_eq!(EffectClass::from(effect), expected, "{effect:?}");
    }
    // The spellings Rocket!'s settings registry pins.
    let spelled: Vec<Value> = [
        Effect::Read,
        Effect::LocalWrite,
        Effect::Send,
        Effect::Unknown,
    ]
    .iter()
    .map(|e| serde_json::to_value(e.effect_class()).expect("serializes"))
    .collect();
    assert_eq!(
        spelled,
        ["pure_read", "workspace", "external", "unknown"].map(Value::from)
    );
    // Only unknown projects to unknown: no declared class reads as unknown.
    for effect in Effect::DECLARABLE {
        assert_ne!(effect.effect_class(), EffectClass::Unknown, "{effect:?}");
    }
}

#[test]
fn gateway_projection_is_total() {
    for effect in Effect::ALL {
        let expected = match effect {
            Effect::Read => "read",
            Effect::Execution => "exec",
            _ => "write",
        };
        assert_eq!(effect.gateway_word(), expected, "{effect:?}");
    }
    // Unknown is never a read on the gateway either.
    assert_eq!(Effect::Unknown.gateway_word(), "write");
}

#[test]
fn registry_word_table_has_one_row_per_word() {
    let words: BTreeSet<&str> = REGISTRY_EFFECT_WORDS.iter().map(|(w, _)| *w).collect();
    assert_eq!(words.len(), REGISTRY_EFFECT_WORDS.len(), "a word twice");
    for (word, effect) in REGISTRY_EFFECT_WORDS {
        assert_eq!(Effect::from_registry_word(word), Some(effect), "{word}");
        assert!(effect.is_declarable(), "{word} maps to unknown");
    }
    assert_eq!(Effect::from_registry_word("Write"), None);
    assert_eq!(Effect::from_registry_word("inspect"), None);
}

/// Every string value under an `effect` key, at any depth.
fn effect_words(value: &Value, out: &mut BTreeSet<String>) {
    match value {
        Value::Object(map) => {
            for (k, v) in map {
                if k == "effect"
                    && let Some(word) = v.as_str()
                {
                    out.insert(word.to_owned());
                }
                effect_words(v, out);
            }
        }
        Value::Array(items) => items.iter().for_each(|v| effect_words(v, out)),
        _ => {}
    }
}

#[test]
fn every_command_registry_effect_word_maps_to_a_class() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/brand/command-registry.json");
    let text = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let registry: Value = serde_json::from_str(&text).expect("the registry is JSON");
    let mut used = BTreeSet::new();
    effect_words(&registry, &mut used);
    assert!(!used.is_empty(), "no effect words in the registry");
    let unmapped: Vec<&String> = used
        .iter()
        .filter(|w| Effect::from_registry_word(w).is_none())
        .collect();
    assert!(
        unmapped.is_empty(),
        "registry words with no class: {unmapped:?}"
    );
    // The registry uses all 17 words today; a word nobody uses is a stale row.
    let table: BTreeSet<String> = REGISTRY_EFFECT_WORDS
        .iter()
        .map(|(w, _)| (*w).to_owned())
        .collect();
    assert_eq!(used, table);
}

#[test]
fn exposure_vocabulary_and_visibility_projection() {
    assert_eq!(Exposure::default(), Exposure::Internal);
    let words: Vec<&str> = Exposure::ALL.iter().map(|e| e.as_str()).collect();
    assert_eq!(words, ["common", "advanced", "internal"]);
    for exposure in Exposure::ALL {
        assert_eq!(
            serde_json::to_value(exposure).expect("serializes"),
            Value::from(exposure.as_str())
        );
        assert_eq!(Exposure::from_wire(exposure.as_str()), Some(exposure));
        let expected = match exposure {
            Exposure::Common => VisibilityClass::Core,
            Exposure::Advanced => VisibilityClass::Discoverable,
            Exposure::Internal => VisibilityClass::Hidden,
        };
        assert_eq!(exposure.visibility_class(), expected, "{exposure:?}");
        assert_eq!(VisibilityClass::from(exposure), expected, "{exposure:?}");
        assert_eq!(
            exposure.allows_mcp_edge(),
            exposure != Exposure::Internal,
            "{exposure:?}"
        );
    }
    // The manifest's old exposure word is a separate field now.
    assert_eq!(Exposure::from_wire("external"), None);
    assert!(serde_json::from_value::<Exposure>(Value::from("external")).is_err());
}

/// Registry 0.17.16 (integration's rulings of 22 November 2026): the
/// service's session history read is Inspect, and the beta's three writes to
/// the service's own session record are Configuration, a revisioned owner
/// record, never Local write; the label takes a name or `--clear`.
#[test]
fn the_session_history_and_beta_record_rows_carry_their_ruled_effects() {
    let rows = [
        (
            "command.session.history",
            "Inspect",
            "hyper session history [--after <cursor>]",
        ),
        (
            "command.session.label",
            "Configuration",
            "hyper session label <session> [<name>] [--clear] [--expected-revision <n>]",
        ),
        (
            "command.session.archive",
            "Configuration",
            "hyper session archive <session> [--expected-revision <n>]",
        ),
        (
            "command.session.unarchive",
            "Configuration",
            "hyper session unarchive <session> [--expected-revision <n>]",
        ),
    ];
    for (id, effect, cli) in rows {
        let Some(row) = hv_contracts::command::by_id(id) else {
            panic!("OBSERVED no {id} in the catalogue; EXPECTED registry 0.17.16's row");
        };
        assert_eq!(
            (row.effect, row.cli),
            (effect, cli),
            "OBSERVED {id}'s effect and form; EXPECTED the ruled ones"
        );
    }
}
