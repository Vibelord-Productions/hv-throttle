//! Spec B section 1.6 test 5: the settings read port has no write method
//! (decision R10: `hv-control::profile` is the only writer, HVT-DUP-02), as a
//! source scan with a sabotage leg, and a reader resolves through the
//! descriptor registry.

use std::fs;
use std::path::Path;

use hv_contracts::ports::settings::{ResolvedValue, SettingsReadError, SettingsReadPort};
use hv_contracts::settings::{Registry, SettingKey};
use serde_json::Value;

/// Method names a read port must never have.
const WRITE_PREFIXES: &[&str] = &["set", "write", "apply"];

/// The names of the methods declared in `trait <name> { ... }` of `source`.
fn trait_methods(source: &str, name: &str) -> Vec<String> {
    let header = format!("pub trait {name} {{");
    let start = source
        .find(&header)
        .unwrap_or_else(|| panic!("no trait {name}"));
    let body = &source[start + header.len()..];
    let end = body.find("\n}").expect("the trait ends");
    body[..end]
        .lines()
        .filter_map(|line| line.trim().strip_prefix("fn "))
        .filter_map(|rest| rest.split('(').next())
        .map(str::to_owned)
        .collect()
}

/// The methods of `trait <name>` in `source` whose names start with a write
/// prefix.
fn write_methods(source: &str, name: &str) -> Vec<String> {
    trait_methods(source, name)
        .into_iter()
        .filter(|method| {
            WRITE_PREFIXES
                .iter()
                .any(|prefix| method.starts_with(prefix))
        })
        .collect()
}

#[test]
fn the_read_port_has_no_write_method() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ports/settings.rs");
    let source = fs::read_to_string(path).expect("read the port source");
    let methods = trait_methods(&source, "SettingsReadPort");
    assert_eq!(methods, ["registry", "value", "revision"]);
    assert!(write_methods(&source, "SettingsReadPort").is_empty());
}

#[test]
fn the_detector_catches_a_planted_writer() {
    let planted = "pub trait SettingsReadPort {\n    fn value(&self, key: &str);\n    fn set_value(&mut self, key: &str);\n    fn apply(&mut self);\n}\n";
    assert_eq!(
        write_methods(planted, "SettingsReadPort"),
        ["set_value", "apply"]
    );
}

const DOCUMENT: &str = r#"{
  "schema": "hypervibe.settings-registry/1",
  "settings": [
    {
      "key": "engine.checkpoint_every_deltas",
      "owner": "engine",
      "summary": "Checkpoint a streaming item every this many deltas.",
      "type": { "kind": "integer", "min": 1, "max": 256 },
      "unit": "count",
      "default": 8,
      "scopes": ["product", "account"],
      "merge": "replace"
    }
  ]
}"#;

/// A reader that answers each key's default.
struct Defaults(Registry);

impl SettingsReadPort for Defaults {
    fn registry(&self) -> &Registry {
        &self.0
    }

    fn value(&self, key: &str) -> Result<ResolvedValue, SettingsReadError> {
        let descriptor = self
            .0
            .get(key)
            .ok_or_else(|| SettingsReadError::UnknownKey(key.to_owned()))?;
        Ok(ResolvedValue {
            key: descriptor.key.clone(),
            value: descriptor.default.clone(),
            scope: None,
            revision: self.revision(),
        })
    }

    fn revision(&self) -> u64 {
        1
    }
}

#[test]
fn a_reader_resolves_through_the_registry() {
    let reader = Defaults(Registry::from_json(DOCUMENT).unwrap());
    let value = reader.value("engine.checkpoint_every_deltas").unwrap();
    assert_eq!(
        value.key,
        SettingKey::parse("engine.checkpoint_every_deltas").unwrap()
    );
    assert_eq!(value.value, Value::from(8));
    assert_eq!(value.scope, None);
    assert_eq!(
        reader.value("engine.tool_pack"),
        Err(SettingsReadError::UnknownKey("engine.tool_pack".to_owned()))
    );
    assert_eq!(reader.registry().len(), 1);
}
