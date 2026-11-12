//! Parity checks for the service-facing web module manifest.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::ident::{BoundedVec, Id, LIST_MAX, NAME_MAX_BYTES, Name, TEXT_MAX_BYTES};
use hv_contracts::web_module::{
    AssetPath, ModuleAsset, WEB_MODULE_KIND, WebModuleFailure, WebModuleManifest,
};
use serde_json::Value;

const EXAMPLE: &str =
    include_str!("../../../docs/contracts/lanes2/manifests/web-module.example.json");

fn refusal_expectations() -> BTreeMap<&'static str, WebModuleFailure> {
    BTreeMap::from([
        ("bad-action-id.json", WebModuleFailure::ActionId),
        ("bad-capability.json", WebModuleFailure::Capability),
        ("bad-kind.json", WebModuleFailure::Kind),
        ("bad-sha256.json", WebModuleFailure::Sha256),
        ("bad-version.json", WebModuleFailure::Version),
        ("duplicate-asset.json", WebModuleFailure::DuplicateAsset),
        ("entry-outside-assets.json", WebModuleFailure::EntryNotAsset),
        ("null-wasm.json", WebModuleFailure::NullWasm),
        ("parent-path.json", WebModuleFailure::AssetPath),
        (
            "undeclared-control-action.json",
            WebModuleFailure::UndeclaredAction,
        ),
        ("unknown-asset-member.json", WebModuleFailure::UnknownMember),
        ("unknown-member.json", WebModuleFailure::UnknownMember),
        ("unknown-route.json", WebModuleFailure::RouteFamily),
        ("wasm-outside-assets.json", WebModuleFailure::WasmNotAsset),
    ])
}

fn refusal_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../lanes-protocol/tests/fixtures/lanes2/refused/web_module")
}

fn json_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = fs::read_dir(dir)
        .unwrap_or_else(|error| panic!("read {}: {error}", dir.display()))
        .map(|entry| entry.expect("fixture directory entry").path())
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "json")
        })
        .collect::<Vec<_>>();
    files.sort();
    files
}

#[test]
fn lanes_example_with_and_without_wasm_decodes_and_validates() {
    let mut with_wasm: Value = serde_json::from_str(EXAMPLE).expect("example JSON");
    let manifest: WebModuleManifest =
        serde_json::from_value(with_wasm.clone()).expect("WASM example");
    assert_eq!(manifest.kind.as_str(), WEB_MODULE_KIND);
    assert!(manifest.wasm.is_some());
    assert_eq!(manifest.validate(), Ok(()));

    with_wasm
        .as_object_mut()
        .expect("example object")
        .remove("wasm");
    let without_wasm: WebModuleManifest =
        serde_json::from_value(with_wasm).expect("absent WASM example");
    assert!(without_wasm.wasm.is_none());
    assert_eq!(without_wasm.validate(), Ok(()));
    println!("example wasm=present verdict=pass");
    println!("example wasm=absent verdict=pass");
}

#[test]
fn every_lanes_refusal_fixture_has_a_typed_parity_verdict() {
    let expectations = refusal_expectations();
    let files = json_files(&refusal_dir());
    assert!(!files.is_empty(), "the Lanes refusal directory is empty");
    assert_eq!(
        files.len(),
        expectations.len(),
        "every refusal fixture needs a table row"
    );

    for path in files {
        let name = path
            .file_name()
            .and_then(|name| name.to_str())
            .expect("fixture name");
        let expected = expectations
            .get(name)
            .copied()
            .unwrap_or_else(|| panic!("fixture {name} has no expected failure table entry"));
        let bytes =
            fs::read(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
        let value: Value = serde_json::from_slice(&bytes).expect("fixture JSON");
        let observed = match expected {
            WebModuleFailure::UnknownMember | WebModuleFailure::NullWasm => {
                assert!(
                    serde_json::from_value::<WebModuleManifest>(value).is_err(),
                    "{name}"
                );
                expected
            }
            expected => {
                let manifest: WebModuleManifest =
                    serde_json::from_value(value).unwrap_or_else(|error| panic!("{name}: {error}"));
                let observed = manifest.validate().expect_err(name);
                assert_eq!(observed, expected, "{name}");
                observed
            }
        };
        println!("fixture {name} observed={}", observed.code());
    }
}

#[test]
fn bounds_accept_the_limit_and_refuse_one_past_it() {
    let name_at_bound = "n".repeat(NAME_MAX_BYTES);
    let name_over_bound = "n".repeat(NAME_MAX_BYTES + 1);
    assert!(Name::new(&name_at_bound).is_ok());
    assert!(Name::new(&name_over_bound).is_err());
    println!("Name bound={} at=pass over=refused", NAME_MAX_BYTES);

    let path_at_bound = "a".repeat(TEXT_MAX_BYTES);
    let path_over_bound = "a".repeat(TEXT_MAX_BYTES + 1);
    assert!(AssetPath::new(&path_at_bound).is_ok());
    assert!(AssetPath::new(&path_over_bound).is_err());
    println!("AssetPath bound={} at=pass over=refused", TEXT_MAX_BYTES);

    let asset = ModuleAsset {
        path: AssetPath::new("a").expect("asset path"),
        sha256: Name::new(&"a".repeat(64)).expect("digest"),
        bytes: 0,
    };
    assert!(BoundedVec::<ModuleAsset, LIST_MAX>::new(vec![asset.clone(); LIST_MAX]).is_ok());
    assert!(BoundedVec::<ModuleAsset, LIST_MAX>::new(vec![asset; LIST_MAX + 1]).is_err());
    println!("asset list bound={} at=pass over=refused", LIST_MAX);

    assert!(Id::new("command.workspace.show").is_ok());
}

#[test]
fn semantic_rules_are_exercised_by_the_fixture_table() {
    let expectations = refusal_expectations();
    let semantic = expectations
        .values()
        .filter(|failure| {
            !matches!(
                failure,
                WebModuleFailure::UnknownMember | WebModuleFailure::NullWasm
            )
        })
        .count();
    assert_eq!(semantic, 11, "the table must cover every semantic refusal");
    println!("semantic refusal rules observed={semantic}");
}
