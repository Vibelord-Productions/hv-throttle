//! Spec B section 1.6 test 5: the settings read port has no write method
//! (decision R10: `hv-control::profile` is the only writer, HVT-DUP-02), as a
//! source scan with a sabotage leg, and a reader resolves through the
//! descriptor registry. The write port (ruling Q6) takes only stored profile
//! layers: a device layer or a run-chain layer is not expressible.

use std::fs;
use std::path::Path;

use hv_contracts::ident::Revision;
use hv_contracts::ports::settings::{
    ResolvedValue, SettingsLayer, SettingsReadError, SettingsReadPort, SettingsWriteRefusal,
};
use hv_contracts::settings::{Chain, Registry, Scope, SettingKey};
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
      "merge": "replace",
      "guard": "none"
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

#[test]
fn the_write_port_takes_no_device_or_run_chain_layer() {
    for scope in Scope::ALL {
        let layer = SettingsLayer::new(scope, "subject-1");
        if scope == Scope::Device || scope.chain() == Chain::Run {
            assert!(!SettingsLayer::writable(scope), "{scope:?}");
            assert_eq!(
                layer,
                Err(SettingsWriteRefusal::ScopeNotAllowed { scope, key: None }),
                "{scope:?}"
            );
        } else {
            assert!(SettingsLayer::writable(scope), "{scope:?}");
            let layer = layer.expect("a stored profile layer");
            assert_eq!((layer.scope(), layer.subject()), (scope, "subject-1"));
        }
    }
    let writable = Scope::ALL
        .into_iter()
        .filter(|scope| SettingsLayer::writable(*scope))
        .count();
    assert_eq!(
        writable, 8,
        "product to lane, without device and the run chain"
    );
}

#[test]
fn the_write_ports_layer_has_no_public_constructor_but_new() {
    // The layer's fields are private, so `SettingsLayer::new` is the only way
    // to name one and the device refusal cannot be bypassed. A struct literal
    // outside the crate does not compile; this scan keeps the fields private.
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/ports/settings.rs");
    let source = fs::read_to_string(path).expect("read the port source");
    let header = "pub struct SettingsLayer {";
    let start = source.find(header).expect("the layer");
    let body = &source[start + header.len()..];
    let body = &body[..body.find("\n}").expect("the struct ends")];
    assert!(!body.contains("pub "), "a public field on SettingsLayer");
}

#[test]
fn a_stale_write_reports_the_expected_and_current_layer_revisions() {
    let refusal = SettingsWriteRefusal::StaleRevision {
        expected: Revision(0),
        current: Revision(2),
        conflicting: Vec::new(),
    };
    assert_eq!(
        refusal.to_string(),
        "the write expected revision 0, but the layer is at 2; read it again"
    );
}
