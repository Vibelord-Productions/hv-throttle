//! `hypervibe.version/1`: the report every root prints with `version --json`.

use std::path::{Path, PathBuf};

use hv_contracts::installation::version::{
    SOURCE_REVISION_ENV, VERSION_SCHEMA, VersionError, VersionReport, is_full_commit,
};

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/installation/version")
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

#[test]
fn every_golden_report_parses_checks_and_round_trips() {
    for name in [
        "hyper",
        "hv-agent",
        "hv-inferenced.team-server.dev",
        "hv-service.served",
    ] {
        let text = read(&dir().join(format!("{name}.json")));
        let report = VersionReport::parse(&text).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(
            report.to_json(),
            text.trim_end(),
            "{name} round-trips byte for byte"
        );
    }
}

#[test]
fn hyper_carries_the_command_registry_and_its_variant_features() {
    let hyper = VersionReport::parse(&read(&dir().join("hyper.json"))).unwrap();
    assert_eq!(
        hyper.command_registry.as_ref().map(|v| v.as_str()),
        Some("0.13.0")
    );
    assert!(hyper.has_feature("activation") && hyper.has_feature("supervisor"));
    let agent = VersionReport::parse(&read(&dir().join("hv-agent.json"))).unwrap();
    assert!(agent.command_registry.is_none(), "only hyper carries it");
    let server =
        VersionReport::parse(&read(&dir().join("hv-inferenced.team-server.dev.json"))).unwrap();
    assert!(server.has_feature("team-server"));
    assert_eq!(
        server.source_revision, None,
        "a build without the variable reports null"
    );
}

#[test]
fn every_refused_fixture_is_refused() {
    let mut seen = 0;
    for entry in std::fs::read_dir(dir().join("refused")).unwrap() {
        let path = entry.unwrap().path();
        assert!(
            VersionReport::parse(&read(&path)).is_err(),
            "{} must be refused",
            path.display()
        );
        seen += 1;
    }
    assert_eq!(seen, 14, "every refused fixture is read");
}

#[test]
fn the_refusals_name_their_rule() {
    let refused =
        |name: &str| VersionReport::parse(&read(&dir().join("refused").join(name))).unwrap_err();
    assert_eq!(refused("other_schema.json"), VersionError::Schema);
    assert_eq!(refused("short_revision.json"), VersionError::SourceRevision);
    assert_eq!(
        refused("uppercase_revision.json"),
        VersionError::SourceRevision
    );
    assert_eq!(refused("features_unsorted.json"), VersionError::Features);
    assert_eq!(refused("features_twice.json"), VersionError::Features);
    // An empty version is no text at all: refused while decoding.
    assert!(matches!(
        refused("empty_version.json"),
        VersionError::Decode(_)
    ));
    assert!(matches!(
        refused("unknown_member.json"),
        VersionError::Decode(_)
    ));
    assert!(matches!(
        refused("missing_revision.json"),
        VersionError::Decode(_)
    ));
}

#[test]
fn new_sorts_and_dedups_features_and_reads_an_empty_revision_as_none() {
    let report = VersionReport::new(
        "hyper",
        "0.1.0",
        Some(""),
        &["supervisor", "activation", "supervisor"],
        Some("0.13.0"),
    )
    .unwrap();
    let names: Vec<&str> = report
        .features
        .as_slice()
        .iter()
        .map(|n| n.as_str())
        .collect();
    assert_eq!(names, ["activation", "supervisor"]);
    assert_eq!(report.source_revision, None);
    assert_eq!(report.schema, VERSION_SCHEMA);
    assert_eq!(
        VersionReport::new("hyper", "0.1.0", Some("abc"), &[], None),
        Err(VersionError::SourceRevision)
    );
    assert!(VersionReport::new("hy per", "0.1.0", None, &[], None).is_err());
}

#[test]
fn the_contract_constants() {
    assert_eq!(VERSION_SCHEMA, "hypervibe.version/1");
    assert_eq!(SOURCE_REVISION_ENV, "HYPER_SOURCE_REVISION");
    assert!(is_full_commit("0123456789abcdef0123456789abcdef01234567"));
    assert!(!is_full_commit("0123456789abcdef0123456789abcdef0123456"));
}

#[test]
fn a_supervisor_observation_is_optional_bounded_and_closed() {
    use hv_contracts::ident::NAME_MAX_BYTES;
    use serde_json::json;

    let report = VersionReport::new("hyper", "0.1.0", None, &[], None).unwrap();
    let mut value = serde_json::to_value(&report).unwrap();
    assert!(value.get("supervisor").is_none());
    value["supervisor"] = json!({"incarnation": "x".repeat(NAME_MAX_BYTES), "current": false});
    let read = VersionReport::parse(&value.to_string()).unwrap();
    let observed = read.supervisor.as_ref().unwrap();
    assert_eq!(observed.incarnation.as_str().len(), NAME_MAX_BYTES);
    assert!(!observed.current);
    assert_eq!(VersionReport::parse(&read.to_json()).unwrap(), read);
    value["supervisor"]["incarnation"] = json!("x".repeat(NAME_MAX_BYTES + 1));
    assert!(VersionReport::parse(&value.to_string()).is_err());
    value["supervisor"] = json!({"incarnation": "sup-a", "current": true, "extra": false});
    assert!(VersionReport::parse(&value.to_string()).is_err());
    value["supervisor"] = json!({"incarnation": "sup-a"});
    assert!(VersionReport::parse(&value.to_string()).is_err());
}

/// `served_actions` (integration's ruling of 22 November 2026): only
/// hv-service carries it; it is sorted, each ActionId once, never empty
/// (absent is the one spelling of "not said"), and at most
/// MAX_SERVED_ACTIONS long. Mutation that must make this red: the check
/// lets an unsorted, a repeated or an empty list through.
#[test]
fn the_served_actions_are_sorted_each_once_and_never_empty() {
    let refusal = |name: &str| {
        VersionReport::parse(&read(&dir().join("refused").join(name)))
            .err()
            .map(|error| format!("{error:?}"))
    };
    let observed = [
        refusal("served_actions_unsorted.json"),
        refusal("served_actions_twice.json"),
        refusal("served_actions_empty.json"),
    ];
    let expected = [
        Some(format!("{:?}", VersionError::ServedActions)),
        Some(format!("{:?}", VersionError::ServedActions)),
        Some(format!("{:?}", VersionError::ServedActions)),
    ];
    assert_eq!(
        observed, expected,
        "OBSERVED {observed:?}; EXPECTED each list refused by the served-actions rule"
    );
    // Absent is the one spelling of "not said": an explicit null is refused
    // while decoding (integration's condition).
    let null = refusal("served_actions_null.json").unwrap_or_default();
    assert!(
        null.starts_with("Decode("),
        "OBSERVED {null}; EXPECTED a null served_actions refused while decoding"
    );
    let over = refusal("served_actions_over_bound.json").unwrap_or_default();
    assert!(
        over.starts_with("Decode("),
        "OBSERVED {over}; EXPECTED 257 ActionIds refused while decoding"
    );
    let served = VersionReport::parse(&read(&dir().join("hv-service.served.json"))).unwrap();
    let agent = VersionReport::parse(&read(&dir().join("hv-agent.json"))).unwrap();
    assert_eq!(
        (
            served
                .served_actions
                .as_ref()
                .map(|list| list.as_slice().len()),
            agent.served_actions.is_none()
        ),
        (Some(3), true),
        "OBSERVED hv-service's list and hv-agent's absence"
    );
}
