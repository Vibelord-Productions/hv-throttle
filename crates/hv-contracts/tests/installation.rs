//! The installation contracts (HV-INST-01) against the examples under
//! `docs/operations/examples/`, plus the safety rules each document carries.

use hv_contracts::identity::SigningPurpose;
use hv_contracts::installation::{
    ActivationReceipt, Artifact, Bootstrap, Change, ChangeKind, Closure, ContractError,
    DoctorReport, DoctorState, Document, ExternalArtifact, FolderEntry, INSTALLER_NEED_MAX_BYTES,
    INSTALLER_NEED_STORE_CUTOVER, InstallationPolicy, KeyPurpose, LocalInstallation, NodeBootstrap,
    Publication, ReadinessResult, ReleaseSet, ReleaseSigning, SETTINGS_LAYER_SCHEMA, SettingsLayer,
    SetupOutcome, SetupResult, StagedArtifact, TrustPolicy, UNRESOLVED, UNSIGNED,
    check_settings_layer, is_installer_need, sha256_digest, staged_artifacts,
};
use serde::de::DeserializeOwned;

fn example(name: &str) -> String {
    example_file(&format!("{name}.toml.example"))
}

const RECEIPT_BEFORE_READINESS: &str =
    include_str!("fixtures/installation/activation-receipt-before-readiness.json");

#[test]
fn a_receipt_without_typed_readiness_round_trips_byte_for_byte() {
    let receipt: ActivationReceipt = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
    assert_eq!(receipt.schema, "hypervibe.activation-receipt/1");
    assert_eq!(receipt.role_steps.len(), 1);
    assert_eq!(receipt.role_steps[0].readiness_result, None);
    assert_eq!(receipt.worker_host, None);
    assert_eq!(receipt.machine_team, None);
    assert_eq!(
        serde_json::to_string(&receipt).unwrap(),
        RECEIPT_BEFORE_READINESS
    );
}

#[test]
fn worker_host_and_machine_team_round_trip_on_a_receipt() {
    let mut value: serde_json::Value = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
    value["worker_host"] = serde_json::json!("worker-host-1");
    value["machine_team"] = serde_json::json!({
        "machine_team_id": "machine-team-1",
        "revision": 7
    });
    let receipt: ActivationReceipt = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(
        receipt.worker_host.as_ref().unwrap().as_str(),
        "worker-host-1"
    );
    let membership = receipt.machine_team.as_ref().unwrap();
    assert_eq!(membership.machine_team_id.as_str(), "machine-team-1");
    assert_eq!(membership.revision, hv_contracts::ident::Revision(7));
    assert_eq!(serde_json::to_value(&receipt).unwrap(), value);
    assert_eq!(
        serde_json::from_str::<ActivationReceipt>(&serde_json::to_string(&receipt).unwrap())
            .unwrap(),
        receipt
    );
}

#[test]
fn present_null_and_unknown_receipt_members_are_refused() {
    for member in ["worker_host", "machine_team"] {
        let mut value: serde_json::Value = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
        value[member] = serde_json::Value::Null;
        assert!(serde_json::from_value::<ActivationReceipt>(value).is_err());
    }
    let mut value: serde_json::Value = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
    value["unknown_member"] = serde_json::json!("surprise");
    assert!(serde_json::from_value::<ActivationReceipt>(value).is_err());
}

#[test]
fn worker_host_id_is_bounded_in_a_receipt() {
    let mut value: serde_json::Value = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
    value["worker_host"] = serde_json::json!("h".repeat(hv_contracts::ident::ID_MAX_BYTES + 1));
    assert!(serde_json::from_value::<ActivationReceipt>(value).is_err());
}

#[test]
fn typed_readiness_round_trips_with_each_wire_word() {
    for (word, result) in [
        ("ready", ReadinessResult::Ready),
        ("failed", ReadinessResult::Failed),
        ("not_probed", ReadinessResult::NotProbed),
    ] {
        let mut value: serde_json::Value = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
        value["role_steps"][0]["readiness_result"] = word.into();
        let receipt: ActivationReceipt = serde_json::from_value(value.clone()).unwrap();
        assert_eq!(receipt.role_steps[0].readiness_result, Some(result));
        assert_eq!(serde_json::to_value(&receipt).unwrap(), value);
        let encoded = serde_json::to_string(&receipt).unwrap();
        assert_eq!(
            serde_json::from_str::<ActivationReceipt>(&encoded).unwrap(),
            receipt
        );
    }
}

#[test]
fn present_null_and_unknown_readiness_are_refused() {
    for invalid in [serde_json::Value::Null, serde_json::json!("unknown")] {
        let mut value: serde_json::Value = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
        value["role_steps"][0]["readiness_result"] = invalid;
        assert!(serde_json::from_value::<ActivationReceipt>(value).is_err());
    }
}

#[test]
fn failed_roles_reads_only_failed_steps_in_step_order() {
    let mut receipt: ActivationReceipt = serde_json::from_str(RECEIPT_BEFORE_READINESS).unwrap();
    let template = receipt.role_steps[0].clone();
    receipt.role_steps = [
        ("ready-role", Some(ReadinessResult::Ready)),
        ("second-role", Some(ReadinessResult::Failed)),
        ("unprobed-role", Some(ReadinessResult::NotProbed)),
        ("legacy-role", None),
        ("first-role", Some(ReadinessResult::Failed)),
    ]
    .into_iter()
    .enumerate()
    .map(
        |(index, (role, readiness_result))| hv_contracts::installation::RoleStep {
            role: role.into(),
            step_operation_id: format!("step:{index}"),
            readiness_result,
            ..template.clone()
        },
    )
    .collect();
    receipt.check().unwrap();
    assert_eq!(
        receipt.failed_roles().collect::<Vec<_>>(),
        ["second-role", "first-role"]
    );
}

fn example_file(file: &str) -> String {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../docs/operations/examples")
        .join(file);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn parse<T: DeserializeOwned>(text: &str) -> T {
    toml::from_str(text).unwrap_or_else(|e| panic!("parse: {e}"))
}

/// `text` with one exact substring replaced; the substring must be present.
fn edit(text: &str, old: &str, new: &str) -> String {
    assert!(text.contains(old), "the example no longer contains {old:?}");
    text.replacen(old, new, 1)
}

/// Every quoted value holding the marker replaced by a distinct resolved value.
fn resolve_all(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut n = 0;
    while let Some(start) = rest.find('"') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('"') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let value = &after[..end];
        if value.contains(UNRESOLVED) {
            n += 1;
            out.push_str(&format!("\"resolved-{n}\""));
        } else {
            out.push('"');
            out.push_str(value);
            out.push('"');
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

fn invalid<T: std::fmt::Debug>(result: Result<T, ContractError>) -> String {
    match result {
        Err(ContractError::Invalid { detail, .. }) => detail,
        other => panic!("expected an invalid document, got {other:?}"),
    }
}

/// HV-10, Gate 01 record item 10: each managed file has a sha256 digest and
/// is listed once; an empty list is omitted, so older receipts round-trip.
#[test]
fn a_receipts_managed_files_have_sha256_digests_and_distinct_paths() {
    let mut receipt: ActivationReceipt = parse(&example("activation-receipt"));
    receipt
        .check()
        .expect("the example's managed file is valid");
    assert_eq!(receipt.managed_files.len(), 1);
    let mut twice = receipt.clone();
    twice.managed_files.push(twice.managed_files[0].clone());
    assert!(twice.check().is_err(), "a path listed twice is refused");
    let mut bad = receipt.clone();
    bad.managed_files[0].digest = "sha256:XYZ".into();
    assert!(
        bad.check().is_err(),
        "a digest that is not sha256 is refused"
    );
    receipt.managed_files.clear();
    let text = serde_json::to_string(&receipt).expect("encode");
    assert!(
        !text.contains("managed_files"),
        "an empty list is omitted, as before the field"
    );
}

#[test]
fn every_installation_example_parses_and_passes_its_structural_check() {
    parse::<ReleaseSet>(&example("release-set"))
        .check()
        .expect("release set");
    parse::<InstallationPolicy>(&example("installation-policy"))
        .check()
        .expect("installation policy");
    parse::<ActivationReceipt>(&example("activation-receipt"))
        .check()
        .expect("activation receipt");
    parse::<Bootstrap>(&example("bootstrap"))
        .check()
        .expect("bootstrap");
    parse::<NodeBootstrap>(&example("node-bootstrap"))
        .check()
        .expect("node bootstrap");
}

#[test]
fn an_example_is_not_a_published_release() {
    let release: ReleaseSet = parse(&example("release-set"));
    match release.check_resolved() {
        Err(ContractError::Unresolved { paths, .. }) => {
            assert!(paths.contains(&"/id".to_owned()), "{paths:?}");
            assert!(
                paths.contains(&"/artifacts/0/digest".to_owned()),
                "{paths:?}"
            );
            assert!(
                paths.contains(&"/signing/signer_key".to_owned()),
                "{paths:?}"
            );
        }
        other => panic!("an example must not resolve: {other:?}"),
    }
    for unresolved in [
        parse::<InstallationPolicy>(&example("installation-policy")).unresolved(),
        parse::<ActivationReceipt>(&example("activation-receipt")).unresolved(),
        parse::<NodeBootstrap>(&example("node-bootstrap")).unresolved(),
    ] {
        assert!(!unresolved.is_empty());
    }
    assert!(
        parse::<Bootstrap>(&example("bootstrap"))
            .unresolved()
            .is_empty(),
        "the bootstrap example holds no placeholder"
    );
}

#[test]
fn resolving_every_placeholder_is_all_a_release_set_lacks_and_its_payload_omits_the_envelope() {
    let release: ReleaseSet = parse(&resolve_all(&example("release-set")));
    release.check_resolved().expect("resolved release set");
    assert!(release.publication.is_some());
    let payload = release.signed_payload();
    assert!(payload.publication.is_none());
    let json = serde_json::to_value(&payload).expect("payload");
    assert!(json.get("publication").is_none(), "{json}");
    assert_eq!(
        ReleaseSet {
            publication: release.publication.clone(),
            ..payload
        },
        release,
        "only the envelope differs"
    );
}

#[test]
fn unknown_fields_and_other_schemas_are_refused() {
    let release = example("release-set");
    let surprise = edit(&release, "schema = ", "surprise = 1\nschema = ");
    assert!(toml::from_str::<ReleaseSet>(&surprise).is_err());
    let misspelt = edit(
        &example("installation-policy"),
        "require_installation_fence = true",
        "require_instalation_fence = true",
    );
    assert!(
        toml::from_str::<InstallationPolicy>(&misspelt).is_err(),
        "a misspelt safety field never parses as absent"
    );
    let other: ReleaseSet = parse(&edit(
        &release,
        "hypervibe.release-set/1",
        "hypervibe.release-set/2",
    ));
    assert!(matches!(other.check(), Err(ContractError::Schema { .. })));
}

#[test]
fn a_release_set_names_artifacts_once() {
    let text = resolve_all(&example("release-set"));
    let mut release: ReleaseSet = parse(&text);
    release.artifacts[1].id = release.artifacts[0].id.clone();
    assert!(invalid(release.check()).contains("appears twice"));
    let mut empty: ReleaseSet = parse(&text);
    empty.artifacts.clear();
    assert!(invalid(empty.check()).contains("no artifact"));
}

/// A48: Throttle's local signer admits a purpose only for an executable whose
/// artifact lists it; each purpose once, only on an executable, and an
/// artifact is at most one kind of executable.
#[test]
fn an_executable_lists_each_signer_purpose_once() {
    let text = resolve_all(&example("release-set"));
    let release: ReleaseSet = parse(&text);
    let find = |pick: &dyn Fn(&Artifact) -> bool| {
        release
            .artifacts
            .iter()
            .position(pick)
            .expect("the example artifact")
    };
    let hyper = find(&|a| a.public_executable.as_deref() == Some("hyper"));
    assert_eq!(
        release.artifacts[hyper].signer_purposes,
        [SigningPurpose::AttachRemote, SigningPurpose::Usage]
    );
    let helper = find(&|a| a.helper.as_deref() == Some("throttle-rc"));
    assert_eq!(
        release.artifacts[helper].signer_purposes,
        [SigningPurpose::PlatformAdmin, SigningPurpose::Session]
    );
    let node = find(&|a| a.role.as_deref() == Some("hv-node"));
    assert!(
        release.artifacts[node].signer_purposes.is_empty(),
        "absent is none"
    );

    let mut twice = release.clone();
    twice.artifacts[hyper].signer_purposes = vec![SigningPurpose::Usage, SigningPurpose::Usage];
    assert!(invalid(twice.check()).contains("appears twice"));
    let mut not_executable = release.clone();
    not_executable.artifacts[helper].helper = None;
    assert!(invalid(not_executable.check()).contains("is no executable"));
    let mut two_kinds = release.clone();
    two_kinds.artifacts[helper].role = Some("hv-node".into());
    assert!(invalid(two_kinds.check()).contains("more than one of"));

    let unknown = edit(
        &text,
        r#"signer_purposes = ["attach-remote", "usage"]"#,
        r#"signer_purposes = ["helper"]"#,
    );
    assert!(
        toml::from_str::<ReleaseSet>(&unknown).is_err(),
        "an unknown purpose"
    );
    let wire = [
        (SigningPurpose::Inference, "inference"),
        (SigningPurpose::AttachRemote, "attach-remote"),
        (SigningPurpose::Usage, "usage"),
        (SigningPurpose::PlatformAdmin, "platform-admin"),
        (SigningPurpose::Session, "session"),
        (SigningPurpose::Worker, "worker"),
    ];
    for (purpose, word) in wire {
        let json = serde_json::to_string(&purpose).expect("serialize");
        assert_eq!(json, format!("\"{word}\""));
        assert_eq!(
            serde_json::from_str::<SigningPurpose>(&json).expect("round trip"),
            purpose
        );
    }
}

#[test]
fn release_set_closure_digest_is_order_independent_and_binds_digests() {
    let mut release: ReleaseSet = parse(&resolve_all(&example("release-set")));
    release.deployment_profiles = vec!["integrated-local".into()];
    release.artifacts.truncate(3);
    release.artifacts[0].id = "artifact:hyper".into();
    release.artifacts[0].digest = "sha256:".to_owned() + &"a".repeat(64);
    release.artifacts[1].id = "artifact:agent".into();
    release.artifacts[1].digest = "sha256:".to_owned() + &"b".repeat(64);
    release.artifacts[2].id = "artifact:inferenced".into();
    release.artifacts[2].digest = "sha256:".to_owned() + &"c".repeat(64);
    release.closures = vec![Closure {
        deployment_profile: "integrated-local".into(),
        artifacts: vec![
            "artifact:inferenced".into(),
            "artifact:hyper".into(),
            "artifact:agent".into(),
        ],
        basis: "decision:docs/architecture/decisions.md@revision#L7".into(),
    }];
    release.check().expect("closure structure");
    let first = release.closure_digest("integrated-local").expect("digest");
    release.closures[0].artifacts.reverse();
    assert_eq!(
        release.closure_digest("integrated-local"),
        Some(first.clone())
    );
    release.artifacts[1].digest = "sha256:".to_owned() + &"d".repeat(64);
    assert_ne!(release.closure_digest("integrated-local"), Some(first));
}

#[test]
fn release_set_closure_rejects_unknown_artifacts_and_unoffered_profiles() {
    let mut release: ReleaseSet = parse(&resolve_all(&example("release-set")));
    release.deployment_profiles = vec!["integrated-local".into()];
    release.closures = vec![Closure {
        deployment_profile: "other".into(),
        artifacts: vec![release.artifacts[0].id.clone()],
        basis: "decision:test".into(),
    }];
    assert!(invalid(release.check()).contains("not for an offered deployment profile"));
    release.closures[0].deployment_profile = "integrated-local".into();
    release.closures[0].artifacts = vec!["artifact:missing".into()];
    assert!(invalid(release.check()).contains("not in the set"));
}

/// The recipe's `closureDigest` (build/release-set.mjs, CLOSURE_DIGEST_FIXTURE)
/// digests the same fixture to the same value: one line format, one byte order.
#[test]
fn release_set_closure_digest_matches_the_recipe() {
    let mut release: ReleaseSet = parse(&resolve_all(&example("release-set")));
    release.deployment_profiles = vec!["integrated-local".into()];
    release.artifacts.truncate(3);
    for (artifact, (id, fill)) in release.artifacts.iter_mut().zip([
        ("artifact:hyper", "a"),
        ("artifact:agent", "b"),
        ("artifact:inferenced", "c"),
    ]) {
        artifact.id = id.into();
        artifact.digest = "sha256:".to_owned() + &fill.repeat(64);
    }
    release.closures = vec![Closure {
        deployment_profile: "integrated-local".into(),
        artifacts: vec![
            "artifact:inferenced".into(),
            "artifact:hyper".into(),
            "artifact:agent".into(),
        ],
        basis: "decision:test".into(),
    }];
    assert_eq!(
        release.closure_digest("integrated-local").as_deref(),
        Some("sha256:056455ae91a7339e95c580002402725028cf7a8e00d705adce126d99f658ae1d")
    );
}

#[test]
fn release_set_closure_rejects_an_empty_or_repeating_closure() {
    let mut release: ReleaseSet = parse(&resolve_all(&example("release-set")));
    release.deployment_profiles = vec!["integrated-local".into()];
    release.closures = vec![Closure {
        deployment_profile: "integrated-local".into(),
        artifacts: vec![],
        basis: "decision:test".into(),
    }];
    assert!(invalid(release.check()).contains("names no artifact"));
    let id = release.artifacts[0].id.clone();
    release.closures[0].artifacts = vec![id.clone(), id];
    assert!(
        release.check().is_err(),
        "a closure naming one artifact twice is refused"
    );
}

#[test]
fn closure_and_external_artifact_refuse_unknown_fields() {
    // Each document parses as written, so the refusal below is the extra field's.
    let closure = r#"{"deployment_profile":"p","artifacts":["a"],"basis":"b""#;
    serde_json::from_str::<Closure>(&format!("{closure}}}")).expect("a closure parses");
    assert!(serde_json::from_str::<Closure>(&format!("{closure},\"extra\":1}}")).is_err());
    let external = r#"{"id":"x","source_repository":"r","client":"c","protocol":"p","provider":"v","schema_revision":"s","projector_revision":"j","resource_profile":"rp","retention_profile":"tp""#;
    serde_json::from_str::<ExternalArtifact>(&format!("{external}}}"))
        .expect("an external artifact parses");
    assert!(
        serde_json::from_str::<ExternalArtifact>(&format!("{external},\"extra\":1}}")).is_err()
    );
}

/// The internal (unsigned) release-set example with its build-time values
/// filled in, as the packaging recipe writes them.
/// A set of four artifacts whose `integrated-local` closure names the first
/// three, in another order than the manifest's. The fourth, a team server's
/// build, is in the set and outside that closure. Each file is three bytes.
fn set_with_one_artifact_outside_the_closure() -> ReleaseSet {
    let mut release: ReleaseSet = parse(&resolve_all(&example("release-set")));
    release.deployment_profiles = vec!["integrated-local".into()];
    release.artifacts.truncate(3);
    for (artifact, (id, fill)) in release.artifacts.iter_mut().zip([
        ("artifact:hyper", "a"),
        ("artifact:agent", "b"),
        ("artifact:inferenced", "c"),
    ]) {
        artifact.id = id.into();
        artifact.digest = "sha256:".to_owned() + &fill.repeat(64);
        artifact.size = Some(3);
    }
    let mut team = release.artifacts[0].clone();
    team.id = "artifact:service-team".into();
    team.digest = "sha256:".to_owned() + &"d".repeat(64);
    release.artifacts.push(team);
    release.closures = vec![Closure {
        deployment_profile: "integrated-local".into(),
        artifacts: vec![
            "artifact:inferenced".into(),
            "artifact:hyper".into(),
            "artifact:agent".into(),
        ],
        basis: "decision:docs/architecture/decisions.md@revision#L7".into(),
    }];
    release
}

/// A regular file of three bytes under the name and digest of `fill`.
fn folder_file(fill: &str) -> FolderEntry {
    FolderEntry {
        name: format!("sha256-{}", fill.repeat(64)),
        file: Some((3, "sha256:".to_owned() + &fill.repeat(64))),
    }
}

/// The folder as the publishing step leaves it for `integrated-local`.
fn the_closures_files() -> Vec<FolderEntry> {
    ["a", "b", "c"].map(folder_file).to_vec()
}

fn published_refusal(set: &ReleaseSet, entries: &[FolderEntry]) -> String {
    match set.check_published_folder("integrated-local", entries) {
        Ok(files) => panic!("OBSERVED accepted with {files} file(s); EXPECTED a refusal"),
        Err(refusal) => refusal,
    }
}

#[test]
fn a_published_folder_that_holds_exactly_the_closures_files_is_accepted() {
    let set = set_with_one_artifact_outside_the_closure();
    assert_eq!(
        set.check_published_folder("integrated-local", &the_closures_files()),
        Ok(3),
        "EXPECTED the three files the closure names, in any listing order"
    );
    let mut reversed = the_closures_files();
    reversed.reverse();
    assert_eq!(
        set.check_published_folder("integrated-local", &reversed),
        Ok(3)
    );
}

#[test]
fn a_published_folder_that_lacks_a_file_of_the_closure_is_refused_by_the_artifacts_name() {
    let set = set_with_one_artifact_outside_the_closure();
    let mut entries = the_closures_files();
    entries.remove(1);
    let refusal = published_refusal(&set, &entries);
    assert_eq!(
        refusal,
        format!(
            "artifact:agent: its file sha256-{} is not in the folder",
            "b".repeat(64)
        )
    );
    let refusal = published_refusal(&set, &[]);
    assert!(
        refusal.starts_with("artifact:hyper: its file "),
        "OBSERVED {refusal}; EXPECTED the first artifact of the closure in the manifest's order"
    );
}

#[test]
fn a_published_folder_whose_closure_file_differs_in_size_or_bytes_is_refused() {
    let set = set_with_one_artifact_outside_the_closure();
    let mut entries = the_closures_files();
    entries[2].file = Some((4, "sha256:".to_owned() + &"c".repeat(64)));
    let refusal = published_refusal(&set, &entries);
    assert_eq!(
        refusal,
        format!(
            "artifact:inferenced: sha256-{} is 4 bytes, the manifest names 3",
            "c".repeat(64)
        )
    );
    let mut entries = the_closures_files();
    entries[0].file = Some((3, "sha256:".to_owned() + &"e".repeat(64)));
    let refusal = published_refusal(&set, &entries);
    assert_eq!(
        refusal,
        format!(
            "artifact:hyper: sha256-{} has the digest sha256:{}, the manifest names sha256:{}",
            "a".repeat(64),
            "e".repeat(64),
            "a".repeat(64)
        )
    );
    // A manifest that names no size still holds the bytes by their digest.
    let mut unsized_set = set.clone();
    for artifact in &mut unsized_set.artifacts {
        artifact.size = None;
    }
    let mut entries = the_closures_files();
    entries[2].file = Some((4, "sha256:".to_owned() + &"c".repeat(64)));
    assert_eq!(
        unsized_set.check_published_folder("integrated-local", &entries),
        Ok(3)
    );
    entries[2].file = Some((4, "sha256:".to_owned() + &"e".repeat(64)));
    let refusal = published_refusal(&unsized_set, &entries);
    assert!(
        refusal.starts_with("artifact:inferenced: ") && refusal.contains(" has the digest "),
        "OBSERVED {refusal}; EXPECTED the digest refusal"
    );
}

#[test]
fn the_file_of_an_artifact_outside_the_named_closure_is_refused_by_name() {
    let set = set_with_one_artifact_outside_the_closure();
    let mut entries = the_closures_files();
    entries.push(folder_file("d"));
    let refusal = published_refusal(&set, &entries);
    assert_eq!(
        refusal,
        format!(
            "artifact:service-team: its file sha256-{} is in the folder and the artifact is outside integrated-local's closure",
            "d".repeat(64)
        )
    );
    // The whole set in one folder, as a recipe writes it, is not a folder
    // published for one profile; and the outside file's own bytes do not
    // matter to the refusal.
    entries[3].file = Some((9, "sha256:".to_owned() + &"f".repeat(64)));
    assert!(published_refusal(&set, &entries).starts_with("artifact:service-team: "));
}

#[test]
fn a_folder_entry_that_no_artifact_of_the_set_names_is_refused_by_name() {
    let set = set_with_one_artifact_outside_the_closure();
    for stray in [format!("sha256-{}", "e".repeat(64)), "notes.txt".to_owned()] {
        let mut entries = the_closures_files();
        entries.push(FolderEntry {
            name: stray.clone(),
            file: Some((3, "sha256:".to_owned() + &"a".repeat(64))),
        });
        assert_eq!(
            published_refusal(&set, &entries),
            format!("{stray}: it is in the folder and no artifact of the set names it")
        );
    }
}

#[test]
fn an_outside_artifact_that_shares_a_closure_files_digest_is_not_an_outside_file() {
    let mut set = set_with_one_artifact_outside_the_closure();
    set.artifacts[3].digest = set.artifacts[0].digest.clone();
    assert_eq!(
        set.check_published_folder("integrated-local", &the_closures_files()),
        Ok(3),
        "EXPECTED one file for two artifacts of one digest, named by the closure's artifact"
    );
    // Two artifacts of the closure with one digest are one file of the folder.
    let mut set = set_with_one_artifact_outside_the_closure();
    set.artifacts[1].digest = set.artifacts[0].digest.clone();
    let entries = [folder_file("a"), folder_file("c")];
    assert_eq!(
        set.check_published_folder("integrated-local", &entries),
        Ok(2)
    );
}

#[test]
fn a_folder_entry_that_is_no_regular_file_or_is_listed_twice_is_refused() {
    let set = set_with_one_artifact_outside_the_closure();
    let mut entries = the_closures_files();
    entries[1].file = None;
    assert_eq!(
        published_refusal(&set, &entries),
        format!(
            "artifact:agent: sha256-{} is in the folder and is no regular file",
            "b".repeat(64)
        )
    );
    let mut entries = the_closures_files();
    entries.push(FolderEntry {
        name: "old".into(),
        file: None,
    });
    assert_eq!(
        published_refusal(&set, &entries),
        "old: it is in the folder and no artifact of the set names it"
    );
    let mut entries = the_closures_files();
    entries.push(folder_file("a"));
    assert_eq!(
        published_refusal(&set, &entries),
        format!(
            "sha256-{}: the folder's listing names it twice",
            "a".repeat(64)
        )
    );
}

#[test]
fn a_profile_without_a_closure_or_a_closure_naming_no_artifact_of_the_set_is_refused() {
    let set = set_with_one_artifact_outside_the_closure();
    assert_eq!(
        set.check_published_folder("control.team", &the_closures_files()),
        Err("the set declares no closure for control.team: nothing is published for it".to_owned())
    );
    let mut set = set_with_one_artifact_outside_the_closure();
    set.closures[0].artifacts.push("artifact:absent".into());
    assert_eq!(
        published_refusal(&set, &the_closures_files()),
        "artifact:absent: integrated-local's closure names it and the set carries no such artifact"
    );
    let mut set = set_with_one_artifact_outside_the_closure();
    set.artifacts[2].digest = "c".repeat(64);
    assert_eq!(
        published_refusal(&set, &the_closures_files()),
        "artifact:inferenced: digest without its prefix"
    );
}

fn internal_release_set() -> (String, ReleaseSet) {
    let mut text = example_file("release-set-internal.json.example");
    for (marker, value) in [
        ("UNRESOLVED_REVISION_PREFIX", "277102c85fba"),
        (
            "UNRESOLVED_SOURCE_REVISION",
            "277102c85fbaaeeedbf33c6eb109d43b5db89c8d",
        ),
        ("UNRESOLVED_JOB_ID", "hv-reactor-j13-1"),
        ("UNRESOLVED_DIGEST_PREFIX", "4f4b14680547"),
        (
            "UNRESOLVED_ARTIFACT_DIGEST",
            "4f4b146805470000000000000000000000000000000000000000000000000000",
        ),
        ("UNRESOLVED_GLIBC", "2.34"),
        ("UNRESOLVED_NEEDED", "libc.so.6,libgcc_s.so.1"),
    ] {
        assert!(
            text.contains(marker),
            "the example no longer holds {marker}"
        );
        text = text.replace(marker, value);
    }
    let set = serde_json::from_str(&text).unwrap_or_else(|e| panic!("parse: {e}"));
    (text, set)
}

#[test]
fn the_internal_example_is_not_a_release_until_its_build_fills_it() {
    let open: ReleaseSet =
        serde_json::from_str(&example_file("release-set-internal.json.example")).expect("parse");
    open.check().expect("structure");
    assert!(open.signing.is_unsigned());
    assert!(matches!(
        open.check_unsigned(),
        Err(ContractError::Unresolved { .. })
    ));
    let (_, built) = internal_release_set();
    built
        .check_unsigned()
        .expect("a built internal release set");
    assert_eq!(built.signing, ReleaseSigning::unsigned());
    assert!(built.publication.is_none());
}

/// `StateOwner.deployment_profiles` (`hypervibe.release-set/1` revision 2,
/// BEY-8427). Absence means every profile and is omitted on the wire. A list
/// is non-empty, distinct, and names only the set's own profiles. A present
/// null is refused.
#[test]
fn a_state_owner_may_name_the_deployment_profiles_that_hold_its_store() {
    let (_, set) = internal_release_set();
    let row = set
        .state_owners
        .iter()
        .position(|owner| owner.store == "inference-postgres")
        .expect("the example declares inference-postgres");
    // The example scopes the team-only store to the team profiles.
    assert_eq!(
        set.state_owners[row].deployment_profiles.as_deref(),
        Some(&["team-server".to_owned(), "hosted-server".to_owned()][..])
    );
    assert!(!set.state_owners[row].applies_to("integrated-local"));

    let mut every = set.clone();
    every.state_owners[row].deployment_profiles = None;
    every.check_unsigned().expect("an unscoped row");
    assert!(every.state_owners[row].applies_to("integrated-local"));
    let wire = serde_json::to_value(&every.state_owners[row]).expect("serialize");
    assert!(
        wire.get("deployment_profiles").is_none(),
        "absence is omitted: {wire}"
    );

    let mut scoped = set.clone();
    scoped.state_owners[row].deployment_profiles =
        Some(vec!["team-server".into(), "hosted-server".into()]);
    scoped.check_unsigned().expect("a scoped row");
    assert!(scoped.state_owners[row].applies_to("team-server"));
    assert!(!scoped.state_owners[row].applies_to("integrated-local"));
    let wire = serde_json::to_value(&scoped.state_owners[row]).expect("serialize");
    assert_eq!(
        wire["deployment_profiles"],
        serde_json::json!(["team-server", "hosted-server"])
    );
    let back: hv_contracts::installation::StateOwner =
        serde_json::from_value(wire.clone()).expect("round trip");
    assert_eq!(back, scoped.state_owners[row]);

    let mut empty = set.clone();
    empty.state_owners[row].deployment_profiles = Some(Vec::new());
    assert!(invalid(empty.check_unsigned()).contains("deployment_profiles is empty"));

    let mut unknown = set.clone();
    unknown.state_owners[row].deployment_profiles = Some(vec!["team-servers".into()]);
    assert!(
        invalid(unknown.check_unsigned())
            .contains("\"team-servers\" is not one of the set's deployment_profiles")
    );

    let mut twice = set.clone();
    twice.state_owners[row].deployment_profiles =
        Some(vec!["team-server".into(), "team-server".into()]);
    assert!(invalid(twice.check_unsigned()).contains("appears twice"));

    let mut null = wire;
    null["deployment_profiles"] = serde_json::Value::Null;
    assert!(
        serde_json::from_value::<hv_contracts::installation::StateOwner>(null).is_err(),
        "a present null is refused"
    );
}

/// `ReleaseSet.settings_layers` (`hypervibe.release-set/1` revision 3, S6):
/// at most one shipped product layer per offered profile, at
/// `settings/<profile>.layer.json`, pinned by digest; omitted when empty.
/// [`check_settings_layer`] checks a layer's bytes: the digest and the
/// `hypervibe.settings-layer/1` envelope (scope product, the profile as
/// subject, keys in the setting-key grammar, no other field).
#[test]
fn a_release_set_ships_at_most_one_product_settings_layer_per_profile() {
    // The example manifest ships Just me's layer, as the release job writes it.
    let (_, example) = internal_release_set();
    assert_eq!(
        example
            .settings_layers
            .iter()
            .map(|layer| (layer.deployment_profile.as_str(), layer.file.as_str()))
            .collect::<Vec<_>>(),
        [("integrated-local", "settings/integrated-local.layer.json")]
    );
    example.check_unsigned().expect("the example's layer entry");
    let mut set = example;
    set.settings_layers.clear();
    assert!(
        serde_json::to_value(&set)
            .expect("serialize")
            .get("settings_layers")
            .is_none(),
        "an empty list is omitted"
    );
    let document = serde_json::json!({
        "schema": SETTINGS_LAYER_SCHEMA,
        "scope": "product",
        "subject": "integrated-local",
        "revision": 1,
        "values": {"policy.rules": []}
    });
    let bytes = serde_json::to_vec(&document).expect("bytes");
    let layer = SettingsLayer {
        deployment_profile: "integrated-local".into(),
        file: SettingsLayer::file_for("integrated-local"),
        digest: sha256_digest(&bytes),
    };
    assert_eq!(layer.file, "settings/integrated-local.layer.json");
    let mut shipped = set.clone();
    shipped.settings_layers.push(layer.clone());
    shipped.check_unsigned().expect("a shipped layer");

    let mut unknown = shipped.clone();
    unknown.settings_layers[0].deployment_profile = "team-servers".into();
    unknown.settings_layers[0].file = SettingsLayer::file_for("team-servers");
    assert!(
        invalid(unknown.check_unsigned()).contains("is not one of the set's deployment_profiles")
    );
    let mut misnamed = shipped.clone();
    misnamed.settings_layers[0].file = "settings/../integrated-local.layer.json".into();
    assert!(
        invalid(misnamed.check_unsigned())
            .contains("is not \"settings/integrated-local.layer.json\"")
    );
    let mut twice = shipped.clone();
    twice.settings_layers.push(layer.clone());
    assert!(invalid(twice.check_unsigned()).contains("appears twice"));
    let mut undigested = shipped.clone();
    undigested.settings_layers[0].digest = "sha256:ABC".into();
    assert!(invalid(undigested.check_unsigned()).contains("64 lowercase hex"));

    let checked = check_settings_layer(&layer, &bytes).expect("the shipped layer");
    assert_eq!(checked.subject, "integrated-local");
    assert!(
        check_settings_layer(&layer, b"{}")
            .expect_err("other bytes")
            .contains("is not the pinned")
    );
    for (field, value, expected) in [
        (
            "schema",
            serde_json::json!("hypervibe.settings-layer/2"),
            "is not \"hypervibe.settings-layer/1\"",
        ),
        ("scope", serde_json::json!("account"), "is not \"product\""),
        (
            "subject",
            serde_json::json!("team-server"),
            "is not the profile",
        ),
        (
            "values",
            serde_json::json!({"Policy Rules": []}),
            "is not a setting key",
        ),
        ("extra", serde_json::json!(1), "unknown field"),
        (
            "revision",
            serde_json::json!(0),
            "revision 0 is not a revision",
        ),
    ] {
        let mut changed = document.clone();
        changed[field] = value;
        let bytes = serde_json::to_vec(&changed).expect("bytes");
        let pinned = SettingsLayer {
            digest: sha256_digest(&bytes),
            ..layer.clone()
        };
        let refusal = check_settings_layer(&pinned, &bytes).expect_err(field);
        assert!(refusal.contains(expected), "{field}: {refusal}");
    }
}

#[test]
fn an_unsigned_release_set_says_so_everywhere_and_carries_no_signature() {
    let (text, set) = internal_release_set();
    assert_eq!(UNSIGNED, "none", "the wire spelling of unsigned");
    assert!(text.contains("\"format\": \"none\""), "{text}");
    let mut partial = set.clone();
    partial.signing.format = "minisign".into();
    assert!(invalid(partial.check()).contains("every signing field"));
    let mut enveloped = set.clone();
    enveloped.publication = Some(Publication {
        payload_digest: "sha256:00".into(),
        signature: "AAAA".into(),
    });
    assert!(invalid(enveloped.check()).contains("no publication envelope"));
    // A signed set takes the signature route, never the unsigned one.
    let signed: ReleaseSet = parse(&resolve_all(&example("release-set")));
    signed.check_resolved().expect("a resolved signed set");
    assert!(!signed.signing.is_unsigned());
    assert!(invalid(signed.check_unsigned()).contains("trust policy"));
}

#[test]
fn an_unsigned_release_set_pins_sha256_digests_and_full_commits() {
    let (_, set) = internal_release_set();
    let hex = "4f4b146805470000000000000000000000000000000000000000000000000000";
    for digest in [
        "sha256:4f4b14680547".to_owned(),
        hex.to_owned(),
        format!("sha512:{hex}"),
        format!("sha256:{}", hex.to_uppercase()),
        format!("sha256:{hex}0"),
    ] {
        let mut bad = set.clone();
        bad.artifacts[0].digest = digest.clone();
        assert!(
            invalid(bad.check_unsigned()).contains("64 lowercase hex"),
            "{digest}"
        );
    }
    for revision in [
        "277102c8",
        "HEAD",
        "277102C85FBAAEEEDBF33C6EB109D43B5DB89C8D",
    ] {
        let mut bad = set.clone();
        bad.artifacts[0].source_revision = revision.into();
        assert!(
            invalid(bad.check_unsigned()).contains("full Git commit"),
            "{revision}"
        );
    }
    let mut sha256_repo = set.clone();
    sha256_repo.artifacts[0].source_revision = hex.into();
    sha256_repo
        .check_unsigned()
        .expect("a SHA-256 repository's commit id");
}

/// The installed path declares state with the closed artifact vocabulary.
#[test]
fn artifacts_keep_the_installed_path_state_declaration() {
    use hv_contracts::installation::ArtifactState;
    let (_, mut set) = internal_release_set();
    for artifact in &set.artifacts {
        let expected = if artifact.component == "hyper-cli" {
            ArtifactState::Stateless
        } else {
            ArtifactState::Stateful
        };
        assert_eq!(artifact.state, Some(expected), "{}", artifact.id);
    }
    // Older manifests omit the declaration; decoding and re-encoding preserves that absence.
    let mut legacy = serde_json::to_value(&set).expect("encode");
    for artifact in legacy["artifacts"].as_array_mut().expect("artifacts") {
        artifact.as_object_mut().expect("artifact").remove("state");
    }
    let legacy: ReleaseSet = serde_json::from_value(legacy).expect("decode without state");
    assert!(legacy.artifacts.iter().all(|a| a.state.is_none()));
    legacy
        .check_unsigned()
        .expect("legacy structure still installs");
    assert!(
        !serde_json::to_value(&legacy).expect("encode")["artifacts"][0]
            .as_object()
            .expect("artifact")
            .contains_key("state")
    );
    for state in [ArtifactState::Stateful, ArtifactState::Stateless] {
        set.artifacts[0].state = Some(state);
        let value = serde_json::to_value(&set).expect("encode");
        let decoded: ReleaseSet = serde_json::from_value(value).expect("decode");
        assert_eq!(decoded.artifacts[0].state, Some(state));
        decoded
            .check_unsigned()
            .expect("the structure still installs");
    }
}

#[test]
fn the_installation_policy_keeps_the_safety_model() {
    let policy = example("installation-policy");
    for (old, new, rule) in [
        (
            "require_installation_fence = true",
            "require_installation_fence = false",
            "installation fence",
        ),
        (
            "require_expected_desired_generation = true",
            "require_expected_desired_generation = false",
            "desired generation",
        ),
        (
            "upgrade_unrequested_roles = false",
            "upgrade_unrequested_roles = true",
            "A18",
        ),
        (
            "require_state_compatibility = true",
            "require_state_compatibility = false",
            "state compatibility",
        ),
        (
            "respect_release_revocations = true",
            "respect_release_revocations = false",
            "revocations",
        ),
        (
            "outside_active_role_generation = true",
            "outside_active_role_generation = false",
            "outside",
        ),
        (
            "preserve_active_work = true",
            "preserve_active_work = false",
            "active work",
        ),
    ] {
        let mutated: InstallationPolicy = parse(&edit(&policy, old, new));
        let detail = invalid(mutated.check());
        assert!(detail.contains(rule), "{old} -> {detail}");
    }
}

#[test]
fn disconnection_never_creates_authority() {
    let node = example("node-bootstrap");
    for (old, new) in [
        (
            "new_authority_allowed = false",
            "new_authority_allowed = true",
        ),
        (
            "ambient_credential_fallback = false",
            "ambient_credential_fallback = true",
        ),
    ] {
        let mutated: NodeBootstrap = parse(&edit(&node, old, new));
        assert!(invalid(mutated.check()).contains("A02"));
    }
    let local: NodeBootstrap = parse(&edit(
        &node,
        "mode = \"enrolled-node\"",
        "mode = \"isolated-local\"",
    ));
    assert!(invalid(local.check()).contains("enrolled-node"));
}

#[test]
fn a_bootstrap_selects_one_of_its_own_contexts() {
    let bootstrap: Bootstrap = parse(&edit(
        &example("bootstrap"),
        "current_context = \"example-org\"",
        "current_context = \"elsewhere\"",
    ));
    assert!(invalid(bootstrap.check()).contains("elsewhere"));
}

#[test]
fn absent_required_evidence_never_supports_a_usable_claim() {
    let resolved = resolve_all(&example("activation-receipt"));
    let mut receipt: ActivationReceipt = parse(&resolved);
    receipt.state = "usable".into();
    receipt.usable_claim().expect("complete evidence");
    let original = serde_json::to_value(&receipt).unwrap();
    for path in [
        "/selected_closure_digest",
        "/resolved_bindings_digest",
        "/preflight/publisher_verification",
        "/preflight/active_peer_compatibility",
        "/preflight/dependency_readiness",
        "/preflight/checkpoint",
        "/preflight/checkpoint_watermark",
    ] {
        let mut value = original.clone();
        *value.pointer_mut(path).unwrap() = hv_contracts::installation::NONE.into();
        let receipt: ActivationReceipt = serde_json::from_value(value).unwrap();
        receipt.check_resolved().expect("absence is a fact");
        assert!(
            matches!(receipt.usable_claim(), Err(ContractError::Unresolved { paths, .. }) if paths == [path])
        );
    }
}

#[test]
fn a_receipt_supports_a_usable_claim_only_when_resolved_and_usable() {
    let receipt = example("activation-receipt");
    let open: ActivationReceipt = parse(&receipt);
    assert!(matches!(
        open.usable_claim(),
        Err(ContractError::Unresolved { .. })
    ));
    assert_eq!(open.activation_state(), None, "UNRESOLVED is no state");

    let resolved = resolve_all(&receipt);
    let held: ActivationReceipt = parse(&resolved);
    assert!(
        invalid(held.usable_claim()).contains("not usable"),
        "a resolved receipt in another state is not success"
    );
    let state_line = resolved
        .lines()
        .find(|line| line.starts_with("state = "))
        .expect("state line")
        .to_owned();
    let usable: ActivationReceipt = parse(&edit(&resolved, &state_line, "state = \"usable\""));
    usable.usable_claim().expect("resolved and usable");

    let mut half: ActivationReceipt = parse(&resolved);
    half.node_id = None;
    assert!(invalid(half.check()).contains("both"));
    let mut local: ActivationReceipt = parse(&resolved);
    local.node_id = None;
    local.authority_id = None;
    local.check().expect("an unenrolled receipt names neither");
}

const LOCAL: &str = r#"
schema = "hypervibe.local-installation/1"
installation_id = "installation:7f3a"
installation_root = "/home/person/.local/share/hypervibe"
installation_scope = "user"
revision = 3
deployment_profile = "deployment-profile:integrated-local"
channel = "stable"
release_set = "release:2026.11.0"
trust_policy = "trust-policy:hypervibe-publisher"
written_by = "hyper setup"
"#;

#[test]
fn local_desired_state_has_one_writer() {
    let local: LocalInstallation = parse(LOCAL);
    local.check_resolved().expect("local installation");
    let other: LocalInstallation = parse(&edit(
        LOCAL,
        "written_by = \"hyper setup\"",
        "written_by = \"lanes update\"",
    ));
    assert!(invalid(other.check()).contains("only \"hyper setup\""));
}

const TRUST: &str = r#"
schema = "hypervibe.trust-policy/1"
id = "trust-policy:hypervibe-publisher"
revision = 1
minimum_security_generation = 4
channels = ["stable", "beta"]

[[publishers]]
key_id = "root-2026"
algorithm = "ed25519"
public_key = "AAAA"

[[publishers]]
key_id = "release-2026-11"
algorithm = "ed25519"
public_key = "BBBB"
certified_by = "root-2026"
purpose = "release"
not_after = "1803000000"
[publishers.certificate]
payload = '{"algorithm":"ed25519","certified_by":"root-2026","key_id":"release-2026-11","not_after":"1803000000","public_key":"BBBB","purpose":"release","schema":"hypervibe.key-certificate/1"}'
signature = "structural fixture"

[revocation]
list_ref = "https://get.hypervibe.example/revocations.json"
max_age_seconds = 86400
"#;

#[test]
fn a_trust_policy_holds_its_whole_key_chain() {
    let policy: TrustPolicy = parse(TRUST);
    policy.check_resolved().expect("trust policy");
    for (old, new, why) in [
        (
            "certified_by = \"root-2026\"",
            "certified_by = \"elsewhere\"",
            "does not hold",
        ),
        (
            "certified_by = \"root-2026\"",
            "certified_by = \"release-2026-11\"",
            "certifies itself",
        ),
        (
            "key_id = \"release-2026-11\"",
            "key_id = \"root-2026\"",
            "appears twice",
        ),
        ("max_age_seconds = 86400", "max_age_seconds = 0", "positive"),
    ] {
        let mutated: TrustPolicy = parse(&edit(TRUST, old, new));
        assert!(invalid(mutated.check()).contains(why), "{old} -> {why}");
    }
    let mut none: TrustPolicy = parse(TRUST);
    none.publishers.clear();
    assert!(invalid(none.check()).contains("no publisher"));
}

#[test]
fn doctor_rows_are_never_green_unless_ok() {
    let report: DoctorReport = serde_json::from_value(serde_json::json!({
        "schema": "hypervibe.doctor/1",
        "operation_id": "operation:doc-1",
        "installation_id": "installation:7f3a",
        "generated_at": "2026-11-08T12:00:00Z",
        "exit": 3,
        "rows": [
            {"id": "activation-owner", "section": "install", "state": "blocked",
             "evidence": ["2 owners for ~/.local/bin/throttle"],
             "next": {"action_id": "action.installation.adopt-legacy", "argv": ["hyper"]}},
            {"id": "machine-standing", "section": "remote", "state": "stale"},
            {"id": "session", "section": "identity", "state": "ok"},
            {"id": "harness", "section": "harnesses", "state": "unknown"}
        ]
    }))
    .expect("doctor report");
    report.check_resolved().expect("doctor report");
    let green: Vec<&str> = report
        .rows
        .iter()
        .filter(|r| r.state.is_green())
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(green, ["session"]);
    assert!(!DoctorState::Unknown.is_green());
    assert!(serde_json::from_str::<DoctorState>("\"green\"").is_err());
    let mut twice = report.clone();
    twice.rows.push(twice.rows[0].clone());
    assert!(invalid(twice.check()).contains("appears twice"));
}

#[test]
fn setup_exit_codes_and_what_changed() {
    let outcome = |result, changes: Vec<Change>| SetupOutcome {
        result,
        operation_id: "operation:setup-1".into(),
        changes,
    };
    let config = vec![Change {
        kind: ChangeKind::ConfigWritten,
        target: "~/.config/hypervibe/bootstrap.toml".into(),
    }];
    assert_eq!(outcome(SetupResult::Ready, vec![]).exit_code(), 0);
    assert_eq!(outcome(SetupResult::Usage, vec![]).exit_code(), 2);
    let refused = outcome(SetupResult::Refused, vec![]);
    assert_eq!(refused.exit_code(), 3);
    assert!(refused.nothing_changed());
    let partial = outcome(SetupResult::Refused, config.clone());
    assert_eq!(
        partial.exit_code(),
        7,
        "a refusal after a recorded change is not 'nothing changed'"
    );
    assert!(!partial.nothing_changed());
    assert_eq!(outcome(SetupResult::Unknown, vec![]).exit_code(), 4);
    assert_eq!(outcome(SetupResult::NeedsDecision, vec![]).exit_code(), 5);
    assert_eq!(outcome(SetupResult::NotReady, vec![]).exit_code(), 6);
    // command.setup.status: 4 when nothing is installed (run hyper setup).
    assert_eq!(outcome(SetupResult::NotInstalled, vec![]).exit_code(), 4);
}

/// Decision A32's seven exits, one per ending, and the constants that name
/// them.
#[test]
fn every_a32_exit_has_exactly_one_ending() {
    let outcome = |result, changes: Vec<Change>| SetupOutcome {
        result,
        operation_id: "operation:setup-1".into(),
        changes,
    };
    let staged = || {
        vec![Change {
            kind: ChangeKind::ArtifactsStaged,
            target: "~/.hyper/versions/r1".into(),
        }]
    };
    let endings = [
        (
            outcome(SetupResult::Ready, vec![]),
            SetupOutcome::EXIT_READY,
            0,
        ),
        (
            outcome(SetupResult::Usage, vec![]),
            SetupOutcome::EXIT_USAGE,
            2,
        ),
        (
            outcome(SetupResult::Refused, vec![]),
            SetupOutcome::EXIT_REFUSED_UNCHANGED,
            3,
        ),
        (
            outcome(SetupResult::Unknown, staged()),
            SetupOutcome::EXIT_UNKNOWN,
            4,
        ),
        (
            outcome(SetupResult::NeedsDecision, staged()),
            SetupOutcome::EXIT_NEEDS_DECISION,
            5,
        ),
        (
            outcome(SetupResult::NotReady, staged()),
            SetupOutcome::EXIT_NOT_READY,
            6,
        ),
        (
            outcome(SetupResult::Refused, staged()),
            SetupOutcome::EXIT_REFUSED_CHANGED,
            7,
        ),
    ];
    let mut seen = std::collections::BTreeSet::new();
    for (ending, constant, code) in &endings {
        assert_eq!(constant, code, "{ending:?}");
        assert_eq!(ending.exit_code(), *code, "{ending:?}");
        assert!(seen.insert(*code), "exit {code} has two endings");
    }
    assert_eq!(seen.len(), 7);
}

// req: EXP-FR-34
#[test]
fn a_refusal_after_any_change_is_never_3_or_5() {
    for kind in [
        ChangeKind::ConfigWritten,
        ChangeKind::ArtifactsStaged,
        ChangeKind::ActivationSwitched,
        ChangeKind::MigrationApplied,
        ChangeKind::ServiceRegistered,
    ] {
        let refused = SetupOutcome {
            result: SetupResult::Refused,
            operation_id: "operation:setup-1".into(),
            changes: vec![Change {
                kind,
                target: "~/.hyper".into(),
            }],
        };
        let code = refused.exit_code();
        assert_eq!(code, SetupOutcome::EXIT_REFUSED_CHANGED, "{kind:?}");
        assert_ne!(code, SetupOutcome::EXIT_REFUSED_UNCHANGED);
        assert_ne!(code, SetupOutcome::EXIT_NEEDS_DECISION);
    }
}

#[test]
fn not_installed_is_a_kebab_case_word_on_the_wire() {
    let outcome = SetupOutcome {
        result: SetupResult::NotInstalled,
        operation_id: "operation:none".into(),
        changes: vec![],
    };
    let text = serde_json::to_string(&outcome).expect("encode");
    assert!(text.contains(r#""result":"not-installed""#), "{text}");
    let back: SetupOutcome = serde_json::from_str(&text).expect("decode");
    assert_eq!(back, outcome);
}

#[test]
fn not_ready_is_a_kebab_case_word_on_the_wire() {
    let outcome = SetupOutcome {
        result: SetupResult::NotReady,
        operation_id: "operation:setup-1".into(),
        changes: vec![],
    };
    let text = serde_json::to_string(&outcome).expect("encode");
    assert!(text.contains(r#""result":"not-ready""#), "{text}");
    let back: SetupOutcome = serde_json::from_str(&text).expect("decode");
    assert_eq!(back, outcome);
    let refused: SetupOutcome = serde_json::from_str(
        r#"{"result":"refused","operation_id":"op","changes":[{"kind":"config-written","target":"x"}]}"#,
    )
    .expect("decode");
    assert_eq!(refused.exit_code(), 7);
}

#[test]
fn publisher_certificates_are_required_only_for_one_level_of_certified_keys() {
    let policy: TrustPolicy = parse(TRUST);
    let mut missing = policy.clone();
    missing.publishers[1].certificate = None;
    let encoded = serde_json::to_value(&missing).unwrap();
    assert!(encoded["publishers"][1].get("certificate").is_none());
    let decoded: TrustPolicy = serde_json::from_value(encoded).unwrap();
    assert!(invalid(decoded.check_structure()).contains("has no certificate"));

    let mut root = policy.clone();
    root.publishers[0].certificate = policy.publishers[1].certificate.clone();
    assert!(invalid(root.check_structure()).contains("root key must carry no certificate"));

    let mut deeper = policy.clone();
    let mut child = deeper.publishers[1].clone();
    child.key_id = "third-level".into();
    child.certified_by = Some(deeper.publishers[1].key_id.clone());
    child.certificate.as_mut().unwrap().payload = child.certificate_payload().unwrap();
    deeper.publishers.push(child);
    assert!(invalid(deeper.check_structure()).contains("one level"));

    let mut roots_only = policy.clone();
    roots_only.publishers.pop();
    roots_only.check_resolved().unwrap();
    let json = serde_json::to_value(&roots_only).unwrap();
    assert!(json["publishers"][0].get("certificate").is_none());
    assert_eq!(
        serde_json::from_value::<TrustPolicy>(json).unwrap(),
        roots_only
    );
}

#[test]
fn certificate_payloads_match_every_key_field_and_have_one_encoding() {
    let policy: TrustPolicy = parse(TRUST);
    let original = policy.publishers[1].certificate.as_ref().unwrap();
    assert_eq!(
        policy.publishers[1].certificate_payload().as_deref(),
        Some(original.payload.as_str())
    );
    for field in [
        "schema",
        "key_id",
        "algorithm",
        "public_key",
        "not_after",
        "certified_by",
        "purpose",
    ] {
        let mut changed = policy.clone();
        let mut payload: serde_json::Value = serde_json::from_str(&original.payload).unwrap();
        payload[field] = "another value".into();
        changed.publishers[1].certificate.as_mut().unwrap().payload =
            serde_json::to_string(&payload).unwrap();
        assert!(
            invalid(changed.check_structure()).contains("canonical JSON"),
            "{field}"
        );
    }
    for payload in [
        format!("{}\n", original.payload),
        "{}".into(),
        "not JSON".into(),
        original.payload.replace("{", "{\"extra\":true,"),
    ] {
        let mut changed = policy.clone();
        changed.publishers[1].certificate.as_mut().unwrap().payload = payload;
        assert!(invalid(changed.check_structure()).contains("canonical JSON"));
    }
    let mut unlimited = policy.clone();
    unlimited.publishers[1].not_after = None;
    unlimited.publishers[1]
        .certificate
        .as_mut()
        .unwrap()
        .payload = unlimited.publishers[1].certificate_payload().unwrap();
    unlimited.check_structure().unwrap();
    let payload = &unlimited.publishers[1]
        .certificate
        .as_ref()
        .unwrap()
        .payload;
    assert!(!payload.contains("not_after"));
    assert_eq!(
        serde_json::from_str::<TrustPolicy>(&serde_json::to_string(&unlimited).unwrap()).unwrap(),
        unlimited
    );
}

#[test]
fn certified_keys_require_a_purpose_and_roots_forbid_one() {
    let mut missing: TrustPolicy = parse(TRUST);
    missing.publishers[1].purpose = None;
    let encoded = serde_json::to_value(&missing).unwrap();
    assert!(encoded["publishers"][1].get("purpose").is_none());
    let decoded: TrustPolicy = serde_json::from_value(encoded).unwrap();
    assert!(invalid(decoded.check_structure()).contains("certified key must carry a purpose"));

    let mut root: TrustPolicy = parse(TRUST);
    assert!(
        serde_json::to_value(&root).unwrap()["publishers"][0]
            .get("purpose")
            .is_none()
    );
    root.publishers[0].purpose = Some(KeyPurpose::Release);
    assert!(invalid(root.check_structure()).contains("root key must carry no purpose"));
}

#[test]
fn certificate_payload_binds_the_key_purpose() {
    for purpose in [KeyPurpose::Release, KeyPurpose::Revocation] {
        let encoded = serde_json::to_value(purpose).unwrap();
        assert_eq!(encoded.as_str(), Some(purpose.wire()));
        assert_eq!(
            serde_json::from_value::<KeyPurpose>(encoded).unwrap(),
            purpose
        );
    }
    let mut policy: TrustPolicy = parse(TRUST);
    let release = policy.publishers[1].certificate_payload().unwrap();
    assert!(release.contains(r#""purpose":"release""#));
    policy.publishers[1].purpose = Some(KeyPurpose::Revocation);
    let revocation = policy.publishers[1].certificate_payload().unwrap();
    assert!(revocation.contains(r#""purpose":"revocation""#));
    assert_ne!(release, revocation);
    assert!(invalid(policy.check_structure()).contains("canonical JSON"));
    policy.publishers[1].certificate.as_mut().unwrap().payload = revocation;
    policy.check_structure().unwrap();
}

#[test]
fn not_after_is_unix_seconds_as_one_to_twelve_ascii_digits() {
    let policy: TrustPolicy = parse(TRUST);
    // The trust documents' one exception to RFC 3339: `^[0-9]{1,12}$`.
    for good in ["0", "1803000000", "999999999999"] {
        let mut changed = policy.clone();
        changed.publishers[1].not_after = Some(good.into());
        changed.publishers[1].certificate.as_mut().unwrap().payload =
            changed.publishers[1].certificate_payload().unwrap();
        changed.check_structure().unwrap();
    }
    for bad in [
        "",
        "1000000000000",
        "-1",
        "+1",
        "1e9",
        "1803000000 ",
        "2027-01-01T00:00:00Z",
        "\u{0661}",
    ] {
        for key in [0, 1] {
            let mut changed = policy.clone();
            changed.publishers[key].not_after = Some(bad.into());
            if changed.publishers[key].certified_by.is_some() {
                changed.publishers[key]
                    .certificate
                    .as_mut()
                    .unwrap()
                    .payload = changed.publishers[key].certificate_payload().unwrap();
            }
            assert!(
                invalid(changed.check_structure()).contains("1 to 12 ASCII digits"),
                "{bad:?} on key {key}"
            );
        }
    }
}

#[test]
fn certificate_values_are_printable_ascii_so_every_producer_signs_the_same_bytes() {
    let policy: TrustPolicy = parse(TRUST);
    // A non-ASCII value would be rendered differently by Node's
    // JSON.stringify and serde_json only through escaping choices; refusing
    // it keeps one byte form. Each payload member is checked.
    for (member, value) in [
        ("key_id", "release-2026-11-\u{e9}"),
        ("algorithm", "ed25519\u{2028}"),
        ("public_key", "BBBB\u{7f}"),
        ("key_id", "tab\there"),
    ] {
        let mut changed = policy.clone();
        let key = &mut changed.publishers[1];
        match member {
            "key_id" => key.key_id = value.into(),
            "algorithm" => key.algorithm = value.into(),
            _ => key.public_key = value.into(),
        }
        key.certificate.as_mut().unwrap().payload = key.certificate_payload().unwrap();
        assert!(
            invalid(changed.check_structure()).contains("printable ASCII"),
            "{member}: {value:?}"
        );
    }
    // The fixture's certified key is printable ASCII and passes.
    policy.check_structure().unwrap();
}

#[test]
fn certificate_fields_refuse_unknown_members_and_enforce_byte_bounds() {
    use hv_contracts::installation::{KEY_CERTIFICATE_MAX_BYTES, KeyCertificate};
    for field in ["payload", "signature"] {
        let mut value = serde_json::json!({"payload": "{}", "signature": "signature"});
        value[field] = "x".repeat(KEY_CERTIFICATE_MAX_BYTES).into();
        serde_json::from_value::<KeyCertificate>(value.clone()).unwrap();
        value[field] = "x".repeat(KEY_CERTIFICATE_MAX_BYTES + 1).into();
        assert!(serde_json::from_value::<KeyCertificate>(value).is_err());
    }
    assert!(
        serde_json::from_value::<KeyCertificate>(serde_json::json!({
            "payload": "{}", "signature": "signature", "extra": true,
        }))
        .is_err()
    );
    let mut policy: TrustPolicy = parse(TRUST);
    policy.publishers[1].certificate.as_mut().unwrap().signature =
        "x".repeat(KEY_CERTIFICATE_MAX_BYTES + 1);
    assert!(invalid(policy.check_structure()).contains("byte limit"));
}

/// `ReleaseSet.installer_needs` (`hypervibe.release-set/1` revision 5): the
/// words for what the installing program must know how to do. A set without
/// a need is written without the member, so every set made before the
/// member reads the same and an older program still reads a set that needs
/// nothing.
#[test]
fn a_release_set_without_an_installer_need_is_written_without_the_member() {
    // The example offers integrated-local, whose activation cuts a store over, so it names
    // `store-cutover` (build/release-set.mjs installerNeedsFor); the set with no need is
    // the same example with the need taken away.
    let (_, mut example) = internal_release_set();
    assert_eq!(
        example.installer_needs,
        vec![INSTALLER_NEED_STORE_CUTOVER.to_owned()],
        "the example names the cutover's need, as the recipe derives it"
    );
    example.installer_needs.clear();
    let written = serde_json::to_value(&example).expect("serialize");
    assert!(
        written.get("installer_needs").is_none(),
        "OBSERVED the member in a set with no need; EXPECTED it omitted"
    );
    let read: ReleaseSet = serde_json::from_value(written).expect("read back");
    assert_eq!(read, example);
    assert_eq!(read.installer_needs_unknown(&[]), Vec::<&str>::new());
}

/// A set that names a need carries it through a write and a read, passes
/// the check, and keeps the member in its signed payload: a need is part of
/// what a publisher signs.
#[test]
fn a_release_set_carries_its_installer_needs_through_a_write_and_a_read() {
    let (_, mut set) = internal_release_set();
    set.installer_needs = vec![INSTALLER_NEED_STORE_CUTOVER.to_owned()];
    set.check_unsigned().expect("a set with the cutover's need");
    let written = serde_json::to_value(&set).expect("serialize");
    assert_eq!(
        written.get("installer_needs"),
        Some(&serde_json::json!(["store-cutover"])),
        "the member as a list of words"
    );
    let read: ReleaseSet = serde_json::from_value(written).expect("read back");
    assert_eq!(read, set);
    assert_eq!(
        read.signed_payload().installer_needs,
        ["store-cutover"],
        "the signed payload keeps the needs"
    );
}

/// The lever the member rests on: a program from before a member cannot
/// read a set that carries it, because the document denies unknown members.
/// Shown with a member no program knows; the same holds for
/// `installer_needs` in a program built before it.
#[test]
fn a_set_with_a_member_the_reader_does_not_know_is_refused_whole() {
    let (_, set) = internal_release_set();
    let mut later = serde_json::to_value(&set).expect("serialize");
    later.as_object_mut().expect("an object").insert(
        "member_of_a_later_revision".to_owned(),
        serde_json::json!(["x"]),
    );
    let refused = serde_json::from_value::<ReleaseSet>(later).expect_err("an unknown member");
    assert!(
        refused.to_string().contains("member_of_a_later_revision"),
        "OBSERVED {refused}; EXPECTED the refusal to name the member"
    );
}

/// What the installing program cannot do for a set: the set's needs that
/// are not among the words the program knows, in the set's order.
#[test]
fn the_needs_an_installing_program_does_not_know_are_named_in_the_sets_order() {
    let (_, mut set) = internal_release_set();
    set.installer_needs = vec![
        "later-step".to_owned(),
        INSTALLER_NEED_STORE_CUTOVER.to_owned(),
        "another-step".to_owned(),
    ];
    set.check_unsigned().expect("three words of the form");
    assert_eq!(
        set.installer_needs_unknown(&[INSTALLER_NEED_STORE_CUTOVER]),
        ["later-step", "another-step"],
        "a program that knows the cutover step alone"
    );
    assert_eq!(
        set.installer_needs_unknown(&[]),
        ["later-step", "store-cutover", "another-step"],
        "a program that knows the member and no word"
    );
    assert_eq!(
        set.installer_needs_unknown(&["another-step", "later-step", "store-cutover", "unused"]),
        Vec::<&str>::new(),
        "a program that knows every word"
    );
}

/// The check holds the words' form and refuses a word twice. It does not
/// judge whether a word is known: a later set's word must reach the
/// installing program's own refusal, with its sentence.
#[test]
fn the_check_holds_the_form_of_an_installer_need_and_refuses_a_word_twice() {
    let longest = "a".repeat(INSTALLER_NEED_MAX_BYTES);
    for word in ["store-cutover", "a", "x9", "a-b-c", longest.as_str()] {
        assert!(
            is_installer_need(word),
            "OBSERVED {word:?} refused; EXPECTED the form"
        );
    }
    let long = "a".repeat(INSTALLER_NEED_MAX_BYTES + 1);
    let not_words = [
        "",
        "Store-cutover",
        "store_cutover",
        "store cutover",
        "-store",
        "store-",
        "store--cutover",
        "store;cutover",
        "store=cutover",
        "st\u{f6}re",
        "6.5",
        long.as_str(),
    ];
    for word in not_words {
        assert!(
            !is_installer_need(word),
            "OBSERVED {word:?} taken; EXPECTED it refused"
        );
        let (_, mut set) = internal_release_set();
        set.installer_needs = vec![INSTALLER_NEED_STORE_CUTOVER.to_owned(), word.to_owned()];
        let refused = set
            .check_unsigned()
            .expect_err("a word that is not of the form");
        assert!(
            matches!(&refused, ContractError::Invalid { document, detail } if *document == "release set" && detail.contains("installer need")),
            "OBSERVED {refused:?} for {word:?}; EXPECTED the release set refused for its installer need"
        );
    }
    let (_, mut twice) = internal_release_set();
    twice.installer_needs = vec![
        INSTALLER_NEED_STORE_CUTOVER.to_owned(),
        "later-step".to_owned(),
        INSTALLER_NEED_STORE_CUTOVER.to_owned(),
    ];
    let refused = twice.check_unsigned().expect_err("a word twice");
    assert!(
        matches!(&refused, ContractError::Invalid { detail, .. } if detail.contains("installer need") && detail.contains("store-cutover") && detail.contains("twice")),
        "OBSERVED {refused:?}; EXPECTED the word named as appearing twice"
    );
}

/// The closure set of [`set_with_one_artifact_outside_the_closure`], named
/// as staging names them: `hyper` by its public executable, the others by
/// their roles. The team server's build is outside the closure.
fn staged_names_set() -> Vec<u8> {
    let mut release = set_with_one_artifact_outside_the_closure();
    for (artifact, (public, role)) in release.artifacts.iter_mut().zip([
        (Some("hyper"), None),
        (None, Some("hv-agent")),
        (None, Some("lanes-host")),
        (None, Some("hv-service")),
    ]) {
        artifact.public_executable = public.map(str::to_owned);
        artifact.role = role.map(str::to_owned);
        artifact.helper = None;
    }
    serde_json::to_vec(&release).expect("the set serializes")
}

fn names(list: &[&str]) -> std::collections::BTreeSet<String> {
    list.iter().map(|name| (*name).to_owned()).collect()
}

fn ids(staged: &[StagedArtifact]) -> Vec<&str> {
    staged.iter().map(|artifact| artifact.id.as_str()).collect()
}

/// The relay admission and the inventory read a generation through one
/// rule: the profile's closure, staged in `bin/`, and nothing else.
#[test]
fn staged_artifacts_are_the_closures_artifacts_found_in_bin_and_nothing_else() {
    let manifest = staged_names_set();
    let every = names(&["hyper", "hv-agent", "lanes-host", "hv-service", "intruder"]);

    let staged = staged_artifacts(&manifest, Some("integrated-local"), &every).expect("a set");
    assert_eq!(
        ids(&staged),
        ["artifact:hyper", "artifact:agent", "artifact:inferenced"],
        "OBSERVED a file outside the closure, or one no artifact names, read as staged"
    );
    let relay: Vec<&StagedArtifact> = staged
        .iter()
        .filter(|artifact| artifact.role.as_deref() == Some("lanes-host"))
        .collect();
    assert_eq!(relay.len(), 1);
    assert_eq!(relay[0].digest, format!("sha256:{}", "c".repeat(64)));

    // A closure artifact whose file is not in bin/ was not staged.
    let without_relay = names(&["hyper", "hv-agent", "intruder"]);
    let staged =
        staged_artifacts(&manifest, Some("integrated-local"), &without_relay).expect("a set");
    assert_eq!(
        ids(&staged),
        ["artifact:hyper", "artifact:agent"],
        "OBSERVED an artifact read as staged with no file in bin/"
    );

    // No profile, or one the set has no closure for: every artifact, as the
    // stager falls back, and still only those found in bin/.
    for profile in [None, Some("team-server")] {
        let staged = staged_artifacts(&manifest, profile, &every).expect("a set");
        assert_eq!(
            ids(&staged),
            [
                "artifact:hyper",
                "artifact:agent",
                "artifact:inferenced",
                "artifact:service-team"
            ],
            "{profile:?}"
        );
    }
    assert!(
        staged_artifacts(&manifest, None, &names(&["intruder"]))
            .expect("a set")
            .is_empty()
    );

    // Bytes that are not a release set refuse; nothing is admitted.
    assert!(staged_artifacts(b"{not a set", None, &every).is_err());
}
