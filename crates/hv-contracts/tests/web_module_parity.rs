//! Parity checks for the service-facing web module manifest.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::ident::{LIST_MAX, NAME_MAX_BYTES, TEXT_MAX_BYTES};
use hv_contracts::web_module::{
    MODULE_ASSET_BYTES_MAX, MODULE_ASSETS_MAX, ManifestError, WEB_MODULE_KIND, WebModuleFailure,
    WebModuleManifest,
};
use serde_json::Value;

/// Pinned copy of Lanes' W1 example (see `tests/fixtures/web_module/README.md`).
const EXAMPLE: &str = include_str!("fixtures/web_module/web-module.example.json");

#[derive(Clone, Copy)]
enum ExpectedFailure {
    Decode,
    Invalid(WebModuleFailure),
}

fn refusal_expectations() -> BTreeMap<&'static str, ExpectedFailure> {
    BTreeMap::from([
        (
            "bad-action-id.json",
            ExpectedFailure::Invalid(WebModuleFailure::ActionId),
        ),
        (
            "bad-capability.json",
            ExpectedFailure::Invalid(WebModuleFailure::Capability),
        ),
        (
            "bad-kind.json",
            ExpectedFailure::Invalid(WebModuleFailure::Kind),
        ),
        (
            "bad-sha256.json",
            ExpectedFailure::Invalid(WebModuleFailure::Sha256),
        ),
        (
            "bad-version.json",
            ExpectedFailure::Invalid(WebModuleFailure::Version),
        ),
        (
            "duplicate-asset.json",
            ExpectedFailure::Invalid(WebModuleFailure::DuplicateAsset),
        ),
        (
            "entry-outside-assets.json",
            ExpectedFailure::Invalid(WebModuleFailure::EntryNotAsset),
        ),
        ("null-wasm.json", ExpectedFailure::Decode),
        (
            "parent-path.json",
            ExpectedFailure::Invalid(WebModuleFailure::AssetPath),
        ),
        (
            "undeclared-control-action.json",
            ExpectedFailure::Invalid(WebModuleFailure::UndeclaredAction),
        ),
        ("unknown-asset-member.json", ExpectedFailure::Decode),
        ("unknown-member.json", ExpectedFailure::Decode),
        (
            "unknown-route.json",
            ExpectedFailure::Invalid(WebModuleFailure::RouteFamily),
        ),
        (
            "wasm-outside-assets.json",
            ExpectedFailure::Invalid(WebModuleFailure::WasmNotAsset),
        ),
    ])
}

/// Lanes' W1 fixtures, pinned in this crate until W1 merges onto the re-export.
fn pinned_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/web_module")
}

fn refusal_dir() -> PathBuf {
    pinned_dir().join("refused")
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
    let manifest = WebModuleManifest::parse(EXAMPLE.as_bytes()).expect("WASM example");
    assert_eq!(manifest.kind.as_str(), WEB_MODULE_KIND);
    assert!(manifest.wasm.is_some());

    with_wasm
        .as_object_mut()
        .expect("example object")
        .remove("wasm");
    let without_wasm =
        WebModuleManifest::parse(&serde_json::to_vec(&with_wasm).expect("absent WASM JSON"))
            .expect("absent WASM example");
    assert!(without_wasm.wasm.is_none());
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
        let observed = WebModuleManifest::parse(&bytes);
        let seen = verdict(&observed);
        println!("fixture {name} observed={seen}");
        let wanted = match expected {
            ExpectedFailure::Decode => "decode",
            ExpectedFailure::Invalid(failure) => failure.code(),
        };
        assert_eq!(seen, wanted, "{name}: {observed:?}");
    }
}

/// The parse outcome as one word: `accepted`, `decode`, or the failure code.
fn verdict(observed: &Result<WebModuleManifest, ManifestError>) -> &'static str {
    match observed {
        Ok(_) => "accepted",
        Err(ManifestError::Decode(_)) => "decode",
        Err(ManifestError::Invalid(failure)) => failure.code(),
    }
}

#[test]
fn bounds_accept_the_limit_and_refuse_one_past_it() {
    let name_at_bound = "n".repeat(NAME_MAX_BYTES);
    let name_over_bound = "n".repeat(NAME_MAX_BYTES + 1);
    let mut value: Value = serde_json::from_str(EXAMPLE).expect("example JSON");
    value["kind"] = Value::String(name_at_bound.clone());
    assert!(matches!(
        WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()),
        Err(ManifestError::Invalid(WebModuleFailure::Kind))
    ));
    value["kind"] = Value::String(name_over_bound);
    assert!(matches!(
        WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()),
        Err(ManifestError::Decode(_))
    ));
    println!("Name bound={NAME_MAX_BYTES} at=pass over=refused");

    let path_at_bound = "a".repeat(TEXT_MAX_BYTES);
    let path_over_bound = "a".repeat(TEXT_MAX_BYTES + 1);
    value = serde_json::from_str(EXAMPLE).expect("example JSON");
    value["entry"] = Value::String(path_at_bound);
    assert!(matches!(
        WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()),
        Err(ManifestError::Invalid(WebModuleFailure::EntryNotAsset))
    ));
    value["entry"] = Value::String(path_over_bound);
    assert!(matches!(
        WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()),
        Err(ManifestError::Decode(_))
    ));
    println!("AssetPath bound={TEXT_MAX_BYTES} at=pass over=refused");

    let mut value = manifest_value(MODULE_ASSETS_MAX);
    assert!(WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()).is_ok());
    value = manifest_value(MODULE_ASSETS_MAX + 1);
    assert!(matches!(
        WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()),
        Err(ManifestError::Decode(_))
    ));
    println!("asset list bound={MODULE_ASSETS_MAX} at=pass over=refused");

    value = manifest_value(1);
    value["assets"][0]["bytes"] = Value::from(MODULE_ASSET_BYTES_MAX);
    assert!(WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()).is_ok());
    value["assets"][0]["bytes"] = Value::from(MODULE_ASSET_BYTES_MAX + 1);
    assert!(matches!(
        WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()),
        Err(ManifestError::Decode(_))
    ));
    println!("asset bytes bound={MODULE_ASSET_BYTES_MAX} at=pass over=refused");

    for (field, values) in [
        (
            "routes",
            (0..LIST_MAX)
                .map(|_| Value::from("docs"))
                .collect::<Vec<_>>(),
        ),
        (
            "action_ids",
            (0..LIST_MAX)
                .map(|i| Value::from(format!("command.workspace.a{i}")))
                .collect::<Vec<_>>(),
        ),
        (
            "capabilities",
            (0..LIST_MAX)
                .map(|i| Value::from(format!("lanes.workspace.read{i}")))
                .collect::<Vec<_>>(),
        ),
    ] {
        value = manifest_value(1);
        value[field] = Value::Array(values.clone());
        assert!(
            WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()).is_ok(),
            "{field} at bound"
        );
        value[field] = Value::Array(values.into_iter().chain([Value::from("docs")]).collect());
        assert!(
            matches!(
                WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap()),
                Err(ManifestError::Decode(_))
            ),
            "{field} over bound"
        );
        println!("{field} bound={LIST_MAX} at=pass over=refused");
    }
}

#[test]
fn semantic_rules_are_exercised_by_the_fixture_table() {
    let expectations = refusal_expectations();
    let semantic = expectations
        .values()
        .filter(|failure| matches!(failure, ExpectedFailure::Invalid(_)))
        .count();
    assert_eq!(semantic, 11, "the table must cover every semantic refusal");
    println!("semantic refusal rules observed={semantic}");
}

#[test]
fn first_semantic_rule_wins_when_two_rules_fail() {
    let mut value: Value = serde_json::from_str(EXAMPLE).expect("example JSON");
    value["kind"] = Value::String("wrong.kind".to_owned());
    value["version"] = Value::String("wrong.version".to_owned());
    let observed = WebModuleManifest::parse(&serde_json::to_vec(&value).expect("manifest JSON"));
    assert!(matches!(
        observed,
        Err(ManifestError::Invalid(WebModuleFailure::Kind))
    ));
    println!("two-fault order observed=web_module.kind before=web_module.version");
}

#[test]
fn registry_has_manifest_refusal_and_detail_words() {
    let registry: Value =
        serde_json::from_str(include_str!("../../../docs/brand/command-registry.json"))
            .expect("command registry JSON");
    let refusal = registry["refusalCodes"]
        .as_array()
        .expect("refusalCodes")
        .iter()
        .find(|row| row["code"] == "module_manifest_invalid")
        .expect("module_manifest_invalid row");
    assert_eq!(refusal["owner"], "hypervibe-service");
    assert_eq!(refusal["class"], "profile_unqualified");
    assert_eq!(
        refusal["meaning"],
        "The Workspace module's manifest is not a valid lanes.web-module/1 document."
    );
    let detail = registry["scopedDetailVocabularies"]
        .as_array()
        .expect("scopedDetailVocabularies")
        .iter()
        .find(|row| row["id"] == "web_module.failure")
        .expect("web_module.failure vocabulary");
    let words = detail["words"].as_array().expect("detail words");
    let observed = words
        .iter()
        .map(|word| word["word"].as_str().expect("word").to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        observed,
        [
            "kind",
            "version",
            "asset_path",
            "duplicate_asset",
            "sha256",
            "entry_not_asset",
            "wasm_not_asset",
            "route_family",
            "action_id",
            "undeclared_action",
            "capability",
        ]
    );
    println!(
        "registry module_manifest_invalid=present detail_words={} exact",
        words.len()
    );
}

fn manifest_value(asset_count: usize) -> Value {
    let assets = (0..asset_count)
        .map(|index| {
            serde_json::json!({
                "path": if index == 0 { "entry.js".to_owned() } else { format!("asset-{index}.js") },
                "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "bytes": 0,
            })
        })
        .collect::<Vec<_>>();
    serde_json::json!({
        "kind": WEB_MODULE_KIND,
        "version": "1.0.0",
        "entry": "entry.js",
        "assets": assets,
        "routes": [],
        "action_ids": [],
        "capabilities": [],
    })
}

/// The pinned copies are byte-identical to Lanes' W1 commit named in the
/// README. Each file's sha256 is recorded there, so a silent edit to a copy
/// fails here, and a re-pin is a deliberate change to the README table.
#[test]
fn pinned_copies_match_their_recorded_digests() {
    use sha2::{Digest as _, Sha256};
    let dir = pinned_dir();
    let readme = fs::read_to_string(dir.join("README.md")).expect("the provenance README");
    let rows: Vec<(String, String)> = readme
        .lines()
        .filter_map(|line| {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let file = cells.get(1)?.strip_prefix('`')?.strip_suffix('`')?;
            let digest = cells.get(2)?.strip_prefix('`')?.strip_suffix('`')?;
            (digest.len() == 64).then(|| (file.to_owned(), digest.to_owned()))
        })
        .collect();
    assert_eq!(
        rows.len(),
        15,
        "the README records the example and the 14 refused fixtures"
    );
    for (file, recorded) in &rows {
        let bytes = fs::read(dir.join(file)).unwrap_or_else(|error| panic!("{file}: {error}"));
        let observed = hex::encode(Sha256::digest(&bytes));
        println!("pinned copy {file}: recorded {recorded} observed {observed}");
        assert_eq!(&observed, recorded, "{file} differs from its pinned digest");
    }
    let listed: Vec<&str> = rows.iter().map(|(file, _)| file.as_str()).collect();
    for path in json_files(&refusal_dir()) {
        let name = format!("refused/{}", path.file_name().unwrap().to_string_lossy());
        assert!(
            listed.contains(&name.as_str()),
            "{name} is not in the README table"
        );
    }
}

/// lanes-web's row 16 (the web lane directory, 0.7): the Workspace module reads
/// the lane directory through the named relay class `lane_directory`, never by
/// naming the service's path. The manifest accepts the class; it still refuses
/// the literal service prefix as a route family. Read by the route's word, so
/// the case compiles before the class is listed.
#[test]
fn the_lane_directory_relay_class_is_accepted_and_its_literal_prefix_is_not() {
    let mut value: Value = serde_json::from_str(EXAMPLE).expect("the example");
    value["routes"] = serde_json::json!(["device", "lane_directory"]);
    let accepted = WebModuleManifest::parse(&serde_json::to_vec(&value).unwrap());
    assert!(accepted.is_ok(), "lane_directory: {accepted:?}");
    value["routes"] = serde_json::json!(["/platform/api/lanes/directory"]);
    assert_eq!(
        verdict(&WebModuleManifest::parse(
            &serde_json::to_vec(&value).unwrap()
        )),
        "web_module.route_family"
    );
}
