//! `hypervibe.projection-facts/1` (VIBE-3861 section 4, the common
//! projection rule): the golden documents round-trip byte for byte; every
//! refused document under `fixtures/projection_facts/refused/` is refused
//! whole; the reason vocabulary is the registered one and shares no word
//! with any other reason set, so no word takes a second meaning; staleness
//! is decided from the reader's clock; and GraphLake's derived reads and
//! Operations' readings map onto the facts without changing their own wire.

mod contract_values;

use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::graph::read::{
    CoverageGap, CoverageState as GraphCoverageState, DerivedReadResult, ReadStatus,
    ReadStatusReason, RedactionSummary, RowsOrArtifact, SourceCoverage, TerminalVerification,
};
use hv_contracts::graph::vocab::Authority;
use hv_contracts::ident::{BoundedVec, Id, Label, Name};
use hv_contracts::model::WireEnum;
use hv_contracts::operations::{self, AbsentCode};
use hv_contracts::projection_facts::{
    ActionStanding, Attestation, CoverageState, PROJECTION_FACTS_MAX_BYTES, ProjectionCoverage,
    ProjectionFacts, ProjectionReason, ProjectionSource, decode, reason_words,
};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/projection_facts")
}

fn files(dir: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(dir)
        .expect("read the fixture directory")
        .map(|entry| entry.expect("fixture entry").path())
        .filter(|path| path.extension().is_some_and(|ext| ext == "json"))
        .filter(|path| path.file_name().is_some_and(|name| name != "index.json"))
        .collect();
    found.sort();
    found
}

fn name(text: &str) -> Name {
    Name::new(text).expect("a fixture name")
}

fn source() -> ProjectionSource {
    ProjectionSource {
        owner: name("work"),
        revision: Id::new("r1").expect("a fixture revision"),
    }
}

fn complete() -> ProjectionCoverage {
    ProjectionCoverage {
        state: CoverageState::Complete,
        reason: None,
    }
}

#[test]
fn every_golden_document_round_trips_byte_for_byte() {
    let goldens = files(&fixtures());
    assert_eq!(goldens.len(), 3, "the three golden documents");
    for path in goldens {
        let bytes = fs::read(&path).expect("read a golden");
        let facts = decode(&bytes).unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        assert_eq!(
            serde_json::to_vec(&facts).expect("encode"),
            bytes,
            "{} re-encodes byte for byte",
            path.display()
        );
    }
}

#[test]
fn every_refused_document_is_refused_whole() {
    let refused = files(&fixtures().join("refused"));
    assert_eq!(refused.len(), 14, "the fourteen refused documents");
    for path in refused {
        let bytes = fs::read(&path).expect("read a refused document");
        assert!(
            decode(&bytes).is_err(),
            "{} must be refused",
            path.display()
        );
    }
}

#[test]
fn a_reason_stands_exactly_where_a_fact_is_not_whole() {
    let partial_without = ProjectionCoverage {
        state: CoverageState::Partial,
        reason: None,
    };
    assert!(
        ProjectionFacts::new(
            source(),
            Attestation::OwnerRecord,
            1,
            None,
            partial_without,
            vec![]
        )
        .is_err()
    );
    let complete_with = ProjectionCoverage {
        state: CoverageState::Complete,
        reason: Some(ProjectionReason::SourceStale),
    };
    assert!(
        ProjectionFacts::new(
            source(),
            Attestation::OwnerRecord,
            1,
            None,
            complete_with,
            vec![]
        )
        .is_err()
    );
    let unavailable = ActionStanding {
        action: name("task.cancel"),
        available: false,
        reason: None,
        performable_by: None,
    };
    assert!(
        ProjectionFacts::new(
            source(),
            Attestation::OwnerRecord,
            1,
            None,
            complete(),
            vec![unavailable]
        )
        .is_err()
    );
    let performer = ActionStanding {
        action: name("config.set"),
        available: false,
        reason: Some(ProjectionReason::UnsupportedOnHost),
        performable_by: Some(Label::new("The team owner").expect("a label")),
    };
    assert!(
        ProjectionFacts::new(
            source(),
            Attestation::OwnerRecord,
            1,
            None,
            complete(),
            vec![performer]
        )
        .is_err()
    );
}

#[test]
fn the_document_byte_bound_is_checked_before_parsing() {
    let mut bytes = fs::read(fixtures().join("record-complete.json")).expect("read a golden");
    bytes.resize(PROJECTION_FACTS_MAX_BYTES + 1, b' ');
    assert!(decode(&bytes).is_err());
}

#[test]
fn the_reason_vocabulary_is_the_registered_one() {
    assert_eq!(
        reason_words(),
        contract_values::list("projection.reasons", "values")
    );
    assert!(reason_words().contains(&"no_applicable_action"));
    assert!(reason_words().contains(&"unsupported_in_build"));
    // The design master's FINAL of 28 November 2026 (ds-board words/projection-facts-two-reasons-20261128.md,
    // 1dd0095c6998e87b): a source that answered with a value over its bound, or with no measured value, has a
    // reason of its own, never source_unreachable.
    assert!(
        reason_words().contains(&"over_bound") && reason_words().contains(&"not_measured"),
        "over_bound and not_measured are reasons of their own"
    );
}

/// Every other reason set this crate carries, by its words. A reason word
/// here that is also a word there would carry two meanings.
fn other_reason_sets() -> Vec<(&'static str, Vec<String>)> {
    #[allow(unused_mut)]
    let mut sets: Vec<(&'static str, Vec<String>)> = vec![
        (
            "graph ReadStatusReason",
            ReadStatusReason::ALL
                .iter()
                .map(|r| r.wire().to_owned())
                .collect(),
        ),
        (
            "operations AbsentCode",
            AbsentCode::ALL
                .iter()
                .map(|code| {
                    serde_json::to_value(code)
                        .expect("encode")
                        .as_str()
                        .expect("a word")
                        .to_owned()
                })
                .collect(),
        ),
        (
            "graph CoverageGap",
            CoverageGap::ALL
                .iter()
                .map(|gap| gap.wire().to_owned())
                .collect(),
        ),
        (
            "device grant withheld reasons",
            hv_contracts::identity::device_grant::DeviceGrantWithheldReason::ALL
                .iter()
                .map(|r| r.wire().to_owned())
                .collect(),
        ),
        (
            "the word budget_exceeded",
            vec!["budget_exceeded".to_owned()],
        ),
    ];
    #[cfg(feature = "conv-rocket-app")]
    {
        use hv_contracts::conversation::rocket_app::ERROR_REASONS;
        use hv_contracts::conversation::rocket_app::exec::ExitReason;
        sets.push((
            "rocket.app ERROR_REASONS",
            ERROR_REASONS.iter().map(|r| (*r).to_owned()).collect(),
        ));
        sets.push((
            "rocket.app exec ExitReason",
            ExitReason::ALL
                .iter()
                .map(|r| r.wire().to_owned())
                .collect(),
        ));
    }
    sets
}

/// The words a reason shares with another set because they name the SAME cause, by the design master's ruling:
/// Operations' absent codes over_bound and not_measured are the facts' reasons of those names, one word per cause.
const SAME_CAUSE: &[(&str, &str)] = &[
    ("operations AbsentCode", "over_bound"),
    ("operations AbsentCode", "not_measured"),
];

#[test]
fn no_reason_word_is_a_word_of_another_reason_set() {
    for (set, words) in other_reason_sets() {
        assert!(!words.is_empty(), "{set} is empty");
        for word in reason_words() {
            if SAME_CAUSE.contains(&(set, word)) {
                continue;
            }
            assert!(
                !words.iter().any(|other| other == word),
                "{word} is also a word of {set}"
            );
        }
    }
}

#[test]
fn staleness_is_decided_from_the_readers_clock() {
    let bounded = ProjectionFacts::new(
        source(),
        Attestation::OwnerRecord,
        1_000,
        Some(500),
        complete(),
        vec![],
    )
    .expect("bounded facts");
    assert!(!bounded.is_stale(1_500), "at the bound it is not stale yet");
    assert!(bounded.is_stale(1_501), "past the bound it is stale");
    assert!(
        !bounded.is_stale(10),
        "a clock behind the observation is not stale"
    );
    let record = ProjectionFacts::new(
        source(),
        Attestation::OwnerRecord,
        1_000,
        None,
        complete(),
        vec![],
    )
    .expect("a record");
    assert!(
        !record.is_stale(u64::MAX),
        "a record's age is not staleness"
    );
    let kept = ProjectionCoverage {
        state: CoverageState::Partial,
        reason: Some(ProjectionReason::SourceStale),
    };
    let kept = ProjectionFacts::new(
        source(),
        Attestation::OwnerRecord,
        1_000,
        None,
        kept,
        vec![],
    )
    .expect("kept stale");
    assert!(kept.is_stale(1_000), "a fact kept as source_stale is stale");
}

fn derived(
    status: ReadStatus,
    reason: Option<ReadStatusReason>,
    gap: Option<CoverageGap>,
) -> DerivedReadResult<()> {
    let coverage = match gap {
        Some(gap) => vec![SourceCoverage {
            authority: Authority::Service,
            store: None,
            store_id: None,
            through: None,
            state: GraphCoverageState::NotCovered,
            gap: Some(gap),
        }],
        None => Vec::new(),
    };
    DerivedReadResult {
        request_id: Id::new("req-1").expect("an id"),
        product_revision: 3,
        status,
        reason,
        read_basis: None,
        source_coverage: BoundedVec::new(coverage).expect("bounded coverage"),
        missing_obligations: BoundedVec::empty(),
        redaction_summary: RedactionSummary::None,
        rows_or_artifact: RowsOrArtifact::Inline {
            rows: BoundedVec::empty(),
        },
        row_count: 0,
        result_digest: None,
        terminal_verification: TerminalVerification::Failed,
        continuation: None,
        warnings: BoundedVec::empty(),
    }
}

#[test]
fn a_derived_read_maps_onto_the_facts_and_keeps_its_wire() {
    let cases = [
        (
            derived(ReadStatus::Complete, None, None),
            CoverageState::Complete,
            None,
        ),
        (
            derived(
                ReadStatus::Partial,
                None,
                Some(CoverageGap::SourceUnavailable),
            ),
            CoverageState::Partial,
            Some(ProjectionReason::SourceUnreachable),
        ),
        (
            derived(ReadStatus::Partial, None, Some(CoverageGap::NotProjected)),
            CoverageState::Partial,
            Some(ProjectionReason::SourceStale),
        ),
        (
            derived(
                ReadStatus::Refused,
                Some(ReadStatusReason::Unauthorized),
                None,
            ),
            CoverageState::None,
            Some(ProjectionReason::NotAuthorized),
        ),
        (
            derived(
                ReadStatus::Unavailable,
                None,
                Some(CoverageGap::SourceUnavailable),
            ),
            CoverageState::None,
            Some(ProjectionReason::SourceUnreachable),
        ),
    ];
    for (read, state, reason) in cases {
        let facts = ProjectionFacts::from_derived_read(&read, name("graphlake"), 42)
            .unwrap_or_else(|error| panic!("{:?}: {error}", read.status));
        assert_eq!(facts.coverage().state, state, "{:?}", read.status);
        assert_eq!(facts.coverage().reason, reason, "{:?}", read.status);
        assert_eq!(facts.observed_at_unix_ms(), 42, "no seal: the read time");
        assert_eq!(facts.source().revision.as_str(), "3@none");
        assert_eq!(facts.attestation(), Attestation::OwnerRecord);
        assert!(facts.actions().is_empty());
    }
}

/// rocket-review's P1 on 5829b92c3a2d: a sealed derived read's revision is "<product revision>@<seal digest>" and its
/// observation the seal's time; at the largest product revision the revision still fits its Id bound.
#[test]
fn a_sealed_derived_read_names_its_seal_and_fits_the_revision_bound() {
    use hv_contracts::graph::read::ReadBasis;
    use hv_contracts::graph::seal::{EngineDeployment, ReadToken};
    use hv_contracts::ident::{Digest, Generation, ID_MAX_BYTES, Revision};

    let digest = Digest::new(&format!("sha256:{}", "a".repeat(64))).expect("a seal digest");
    let mut read = derived(ReadStatus::Complete, None, None);
    read.product_revision = u32::MAX;
    read.read_basis = Some(ReadBasis {
        deployment: EngineDeployment {
            service_id: Id::new("hv-install-1").expect("an id"),
            engine_digest: Digest::new(&format!("sha256:{}", "9".repeat(64)))
                .expect("an engine digest"),
        },
        read_token: ReadToken::new(&format!("glt1.{}", "0".repeat(1000)))
            .expect("a long read token"),
        purge_generation: Generation(0),
        authorization_revision: Revision(5),
        projection_seal_ref: digest.clone(),
        sealed_at_unix_ms: Some(1_795_850_000_000),
    });
    let facts =
        ProjectionFacts::from_derived_read(&read, name("graphlake"), 42).expect("sealed facts");
    let expected = format!("{}@{}", u32::MAX, digest.as_str());
    assert_eq!(facts.source().revision.as_str(), expected);
    assert!(expected.len() <= ID_MAX_BYTES, "{} bytes", expected.len());
    assert_eq!(
        facts.observed_at_unix_ms(),
        1_795_850_000_000,
        "the seal's time, not the read time"
    );
}

#[test]
fn an_operations_reading_maps_onto_the_facts_and_keeps_its_wire() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/operations");
    let mut absent_seen = 0;
    for path in files(&dir) {
        let Ok(document) = operations::decode(&fs::read(&path).expect("read a readings fixture"))
        else {
            continue;
        };
        for reading in document.readings.iter() {
            let facts = ProjectionFacts::from_operations_reading(
                reading,
                source(),
                document.read_at_unix_ms,
            )
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            assert_eq!(
                facts.observed_at_unix_ms(),
                reading
                    .observed_at_unix_ms
                    .unwrap_or(document.read_at_unix_ms)
            );
            match &reading.outcome {
                operations::Outcome::Value(_) if reading.stale_age_ms.is_some() => {
                    assert_eq!(facts.coverage().reason, Some(ProjectionReason::SourceStale));
                }
                operations::Outcome::Value(_) => {
                    assert_eq!(facts.coverage().state, CoverageState::Complete)
                }
                operations::Outcome::Absent(_) if reading.partial.is_some() => {
                    assert_eq!(facts.coverage().state, CoverageState::Partial);
                    // A partial sum stands beside absent not_measured only: the source answered.
                    assert_eq!(
                        facts.coverage().reason.map(|reason| reason.wire()),
                        Some("not_measured")
                    );
                }
                operations::Outcome::Absent(absent) => {
                    absent_seen += 1;
                    assert_eq!(facts.coverage().state, CoverageState::None);
                    let expected = match absent.code {
                        AbsentCode::NotServed => ProjectionReason::UnsupportedInBuild,
                        AbsentCode::Refused
                        | AbsentCode::NotVisible
                        | AbsentCode::AccessNotVerified => ProjectionReason::NotAuthorized,
                        _ => ProjectionReason::SourceUnreachable,
                    };
                    let expected = match absent.code {
                        AbsentCode::OverBound => "over_bound",
                        AbsentCode::NotMeasured => "not_measured",
                        _ => expected.wire(),
                    };
                    assert_eq!(
                        facts.coverage().reason.map(|reason| reason.wire()),
                        Some(expected),
                        "{:?}",
                        absent.code
                    );
                }
            }
        }
    }
    assert!(
        absent_seen > 0,
        "the readings fixtures hold absent readings"
    );
}

/// The emulator collector's index (hypervibe-plugins' form, `hypervibe.emulator-fixtures/1`, VIBE-3861): one
/// top-level `root` that is the index's own folder, and rows whose cases (positive, partial, unknown, refused,
/// recovery) list `{file, reader, expect}` entries or name their gap. Every fixture under the root is listed exactly
/// once, a golden as `ok` and a refused document as `refused`, and each entry's expectation is what `decode` does.
/// The reader is named `<module>#<export>`, and a case holds one kind: the `refused` case lists only refused
/// documents, every other case only documents that decode (hypervibe-plugins' preferred form, 28 Nov 15:34Z).
#[test]
fn the_emulator_index_lists_every_fixture_once_with_what_decode_does() {
    let root = fixtures();
    let index: serde_json::Value = serde_json::from_slice(
        &fs::read(root.join("index.json")).expect("the emulator index exists"),
    )
    .expect("the index is JSON");
    assert_eq!(index["schema"], "hypervibe.emulator-fixtures/1");
    assert_eq!(
        index["root"],
        "crates/hv-contracts/tests/fixtures/projection_facts"
    );
    let mut listed = Vec::new();
    for row in index["rows"].as_array().expect("rows") {
        for (case, entries) in row["cases"].as_object().expect("cases") {
            assert!(
                ["positive", "partial", "unknown", "refused", "recovery"].contains(&case.as_str()),
                "{case}"
            );
            let Some(entries) = entries.as_array() else {
                assert!(
                    entries.get("not_applicable").is_some(),
                    "{case} names its gap"
                );
                continue;
            };
            for entry in entries {
                let file = entry["file"].as_str().expect("a file").to_owned();
                assert_eq!(entry["reader"], "hv_contracts::projection_facts#decode");
                let decoded = decode(&fs::read(root.join(&file)).expect("a listed fixture"));
                let expect = if decoded.is_ok() { "ok" } else { "refused" };
                assert_eq!(entry["expect"], expect, "{file}");
                assert_eq!(
                    expect == "refused",
                    case == "refused",
                    "{file} sits in the case of its kind"
                );
                listed.push(file);
            }
        }
    }
    let mut present: Vec<String> = files(&root)
        .into_iter()
        .chain(files(&root.join("refused")))
        .map(|path| {
            path.strip_prefix(&root)
                .expect("under the root")
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    present.sort();
    listed.sort();
    assert_eq!(listed, present, "every fixture is listed exactly once");
}

/// The index's row carries the members Hyper's index rows carry (hypervibe-plugins' shape, 28 Nov 17:16Z): `kind`,
/// `route` (none: this is a document every projection carries, not a read of its own), `type`, `type_owner`, the
/// row's `reader`, which every entry names, and `projection`, whose five members each name a path the complete
/// golden holds.
#[test]
fn the_emulator_index_row_names_its_type_reader_and_projection_members() {
    let root = fixtures();
    let index: serde_json::Value = serde_json::from_slice(
        &fs::read(root.join("index.json")).expect("the emulator index exists"),
    )
    .expect("the index is JSON");
    let golden: serde_json::Value = serde_json::from_slice(
        &fs::read(root.join("record-complete.json")).expect("the complete golden"),
    )
    .expect("the golden is JSON");
    let rows = index["rows"].as_array().expect("rows");
    assert_eq!(rows.len(), 1, "one row");
    let row = &rows[0];
    let observed = (
        row["kind"].clone(),
        row["route"].clone(),
        row["type"].clone(),
        row["type_owner"].clone(),
        row["reader"].clone(),
    );
    assert_eq!(
        observed,
        (
            serde_json::json!("document"),
            serde_json::Value::Null,
            serde_json::json!("hypervibe.projection-facts/1"),
            serde_json::json!("@hypervibe.integration"),
            serde_json::json!("hv_contracts::projection_facts#decode"),
        ),
        "OBSERVED (kind, route, type, type_owner, reader) {observed:?}"
    );
    for entries in row["cases"].as_object().expect("cases").values() {
        for entry in entries.as_array().into_iter().flatten() {
            assert_eq!(entry["reader"], row["reader"], "{entry}");
        }
    }
    let projection = row["projection"].as_object().expect("a projection object");
    let mut keys: Vec<&str> = projection.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "action_availability",
            "coverage",
            "freshness",
            "revision",
            "source_owner"
        ]
    );
    let unheld: Vec<String> = projection
        .iter()
        .filter_map(|(member, path)| {
            let path = path.as_str().expect("a member path");
            let held = path
                .split('.')
                .try_fold(&golden, |value, step| {
                    value.get(step.trim_end_matches("[]"))
                })
                .is_some();
            (!held).then(|| format!("{member}: {path}"))
        })
        .collect();
    assert!(
        unheld.is_empty(),
        "OBSERVED projection paths the complete golden does not hold: {unheld:?}"
    );
}
