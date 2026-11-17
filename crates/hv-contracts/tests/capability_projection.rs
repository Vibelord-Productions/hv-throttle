//! Pure capability registry projection tests and shared byte goldens.

use std::fs;
use std::path::PathBuf;

use hv_contracts::effect::Exposure;
use hv_contracts::ident::{BoundedVec, Digest, Id, Name, Revision, Text};
use hv_contracts::package::PackageId;
use hv_contracts::registry::{
    CapabilitySnapshot, CompletionKind, GenerationState, ListingBudgets, PackageRevision,
    Projection, ProjectionEntry, SkillContribution, SnapshotError, ToolContribution, View, project,
};

const ROLE: &str = "developer";

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/capability_projection")
}

fn fixture(name: &str) -> String {
    fs::read_to_string(fixture_dir().join(name)).expect("capability projection fixture")
}

fn digest(nibble: char) -> Digest {
    Digest::new(&format!("sha256:{}", nibble.to_string().repeat(64))).expect("digest")
}

fn name(value: &str) -> Name {
    Name::new(value).expect("name")
}

fn text(value: &str) -> Text<4096> {
    Text::new(value).expect("text")
}

fn package(
    id: &str,
    generation: GenerationState,
    enabled: bool,
    authorized: bool,
    skill_id: &str,
    description: &str,
) -> PackageRevision {
    PackageRevision {
        package: PackageId::new(id).expect("package id"),
        version: name("1.0.0"),
        manifest_digest: digest('0'),
        artifact_digest: digest('1'),
        installed: true,
        enabled,
        authorized,
        generation,
        blocked: false,
        skills: BoundedVec::new(vec![SkillContribution {
            id: name(skill_id),
            roles: BoundedVec::new(vec![name(ROLE)]).expect("roles"),
            description: text(description),
        }])
        .expect("skills"),
        tools: BoundedVec::new(vec![ToolContribution {
            action: name(&format!("action.{id}")),
            description: text(description),
            exposure: Exposure::Common,
        }])
        .expect("tools"),
    }
}

fn snapshot(packages: Vec<PackageRevision>) -> CapabilitySnapshot {
    CapabilitySnapshot::new(
        Id::new("workspace-main").expect("workspace"),
        Revision(7),
        BoundedVec::new(packages).expect("packages"),
    )
    .expect("snapshot")
}

fn golden_view(file_name: &str) -> View {
    match file_name {
        "skill_listing.json" => View::SkillListing { role: name(ROLE) },
        "tool_listing.json" => View::ToolListing,
        "package_listing.json" => View::PackageListing,
        "completion_skill.json" => View::CompletionNames {
            kind: CompletionKind::Skill,
        },
        "completion_tool.json" => View::CompletionNames {
            kind: CompletionKind::Tool,
        },
        "completion_package.json" => View::CompletionNames {
            kind: CompletionKind::Package,
        },
        other => panic!("unknown golden {other}"),
    }
}

#[test]
fn the_same_snapshot_gives_byte_identical_projections() {
    let snapshot: CapabilitySnapshot =
        serde_json::from_str(&fixture("snapshot.json")).expect("snapshot");
    let view = View::SkillListing { role: name(ROLE) };
    let budgets = ListingBudgets::default();
    let first = serde_json::to_vec(&project(&snapshot, &view, &budgets)).expect("projection");
    let second = serde_json::to_vec(&project(&snapshot, &view, &budgets)).expect("projection");
    assert_eq!(first, second);
    println!("observation: repeated projection bytes are identical");
}

#[test]
fn entry_order_does_not_depend_on_input_order() {
    let first = snapshot(vec![
        package(
            "ai.beta",
            GenerationState::PublishedDefault,
            true,
            true,
            "zeta",
            "z",
        ),
        package(
            "ai.alpha",
            GenerationState::PublishedDefault,
            true,
            true,
            "alpha",
            "a",
        ),
    ]);
    let second = snapshot(vec![
        package(
            "ai.alpha",
            GenerationState::PublishedDefault,
            true,
            true,
            "alpha",
            "a",
        ),
        package(
            "ai.beta",
            GenerationState::PublishedDefault,
            true,
            true,
            "zeta",
            "z",
        ),
    ]);
    let view = View::SkillListing { role: name(ROLE) };
    let budgets = ListingBudgets::default();
    assert_eq!(
        project(&first, &view, &budgets),
        project(&second, &view, &budgets)
    );
    println!("observation: projection order is independent of snapshot input order");
}

#[test]
fn disabled_and_unauthorized_packages_are_absent_from_active_views() {
    let snapshot = snapshot(vec![
        package(
            "ai.disabled",
            GenerationState::PublishedDefault,
            false,
            true,
            "disabled",
            "disabled",
        ),
        package(
            "ai.unauthorized",
            GenerationState::PublishedDefault,
            true,
            false,
            "unauthorized",
            "unauthorized",
        ),
    ]);
    let budgets = ListingBudgets::default();
    for view in [
        View::SkillListing { role: name(ROLE) },
        View::ToolListing,
        View::CompletionNames {
            kind: CompletionKind::Skill,
        },
    ] {
        assert!(project(&snapshot, &view, &budgets).entries.is_empty());
    }
    println!("observation: disabled and unauthorized packages are absent from active views");
}

#[test]
fn over_budget_descriptions_are_listed_by_name_only() {
    let snapshot = snapshot(vec![package(
        "ai.long",
        GenerationState::PublishedDefault,
        true,
        true,
        "long-skill",
        &"x".repeat(251),
    )]);
    let projection = project(
        &snapshot,
        &View::SkillListing { role: name(ROLE) },
        &ListingBudgets::default(),
    );
    assert!(matches!(
        &projection.entries[0],
        ProjectionEntry::Skill {
            description: None,
            description_on_request: true,
            ..
        }
    ));
    println!("observation: over-budget descriptions keep the name and mark on-request");
}

#[test]
fn skill_listing_budget_boundary_is_exact_and_never_truncates() {
    let mut exact_packages = Vec::new();
    for index in 0..16 {
        exact_packages.push(package(
            &format!("ai.p{index:02}"),
            GenerationState::PublishedDefault,
            true,
            true,
            &format!("skill{index:02}"),
            &"a".repeat(250),
        ));
    }
    exact_packages.push(package(
        "ai.p16",
        GenerationState::PublishedDefault,
        true,
        true,
        "skill16",
        &"b".repeat(96),
    ));
    let first = snapshot(exact_packages);
    let exact = project(
        &first,
        &View::SkillListing { role: name(ROLE) },
        &ListingBudgets::default(),
    );
    assert!(exact.entries.iter().all(|entry| matches!(
        entry,
        ProjectionEntry::Skill {
            description: Some(_),
            description_on_request: false,
            ..
        }
    )));

    let mut over_packages = Vec::new();
    for index in 0..16 {
        over_packages.push(package(
            &format!("ai.p{index:02}"),
            GenerationState::PublishedDefault,
            true,
            true,
            &format!("skill{index:02}"),
            &"a".repeat(250),
        ));
    }
    over_packages.push(package(
        "ai.p16",
        GenerationState::PublishedDefault,
        true,
        true,
        "skill16",
        &"b".repeat(97),
    ));
    let over = snapshot(over_packages);
    let over = project(
        &over,
        &View::SkillListing { role: name(ROLE) },
        &ListingBudgets::default(),
    );
    assert!(matches!(
        &over.entries[16],
        ProjectionEntry::Skill {
            description: None,
            description_on_request: true,
            ..
        }
    ));
    println!("observation: 4096 bytes pass and one byte over becomes name-only");
}

#[test]
fn a_description_byte_changes_the_digest() {
    let first = snapshot(vec![package(
        "ai.alpha",
        GenerationState::PublishedDefault,
        true,
        true,
        "alpha",
        "alpha",
    )]);
    let second = snapshot(vec![package(
        "ai.alpha",
        GenerationState::PublishedDefault,
        true,
        true,
        "alpha",
        "alphb",
    )]);
    let view = View::SkillListing { role: name(ROLE) };
    assert_ne!(
        project(&first, &view, &ListingBudgets::default()).digest,
        project(&second, &view, &ListingBudgets::default()).digest
    );
    println!("observation: one description byte changes the projection digest");
}

#[test]
fn shared_goldens_match_byte_for_byte() {
    let snapshot: CapabilitySnapshot =
        serde_json::from_str(&fixture("snapshot.json")).expect("snapshot");
    let budgets = ListingBudgets::default();
    for name in [
        "skill_listing.json",
        "tool_listing.json",
        "package_listing.json",
        "completion_skill.json",
        "completion_tool.json",
        "completion_package.json",
    ] {
        let actual = serde_json::to_string(&project(&snapshot, &golden_view(name), &budgets))
            .expect("projection bytes")
            + "\n";
        assert_eq!(actual, fixture(name), "golden {name}");
    }
    println!("observation: capability registry projection goldens match byte for byte");
}

#[test]
fn every_wire_type_refuses_an_unknown_field() {
    let cases = [
        (
            "skill",
            r#"{"id":"skill","roles":["developer"],"description":"x","extra":true}"#,
        ),
        (
            "tool",
            r#"{"action":"action.x","description":"x","exposure":"common","extra":true}"#,
        ),
        (
            "package",
            r#"{"package":"ai.x","version":"1.0.0","manifest_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","artifact_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","installed":true,"enabled":true,"authorized":true,"generation":"published_default","blocked":false,"skills":[],"tools":[],"extra":true}"#,
        ),
        (
            "snapshot",
            r#"{"workspace":"workspace","revision":1,"packages":[],"extra":true}"#,
        ),
        ("view", r#"{"tool_listing":"x","extra":true}"#),
        ("entry", r#"{"kind":"completion","name":"x","extra":true}"#),
        (
            "projection",
            r#"{"revision":1,"digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","entries":[],"extra":true}"#,
        ),
        (
            "request",
            r#"{"workspace":"workspace","view":"tool_listing","extra":true}"#,
        ),
        (
            "budgets",
            r#"{"skill_listing_bytes":4096,"skill_description_bytes":250,"tool_description_bytes":400,"extra":true}"#,
        ),
    ];
    for (kind, json) in cases {
        let refused = match kind {
            "skill" => serde_json::from_str::<SkillContribution>(json).is_err(),
            "tool" => serde_json::from_str::<ToolContribution>(json).is_err(),
            "package" => serde_json::from_str::<PackageRevision>(json).is_err(),
            "snapshot" => serde_json::from_str::<CapabilitySnapshot>(json).is_err(),
            "view" => serde_json::from_str::<View>(json).is_err(),
            "entry" => serde_json::from_str::<ProjectionEntry>(json).is_err(),
            "projection" => serde_json::from_str::<Projection>(json).is_err(),
            "request" => {
                serde_json::from_str::<hv_contracts::registry::ProjectionRequest>(json).is_err()
            }
            "budgets" => serde_json::from_str::<ListingBudgets>(json).is_err(),
            _ => unreachable!(),
        };
        assert!(refused, "{kind} accepted an unknown field");
    }
    println!("observation: every capability projection wire type refuses unknown fields");
}

#[test]
fn retired_and_revoked_generations_are_absent_from_skill_listing() {
    let snapshot = snapshot(vec![
        package(
            "ai.retired",
            GenerationState::Retired,
            true,
            true,
            "retired",
            "retired",
        ),
        package(
            "ai.revoked",
            GenerationState::Revoked,
            true,
            true,
            "revoked",
            "revoked",
        ),
    ]);
    let projection = project(
        &snapshot,
        &View::SkillListing { role: name(ROLE) },
        &ListingBudgets::default(),
    );
    assert!(projection.entries.is_empty());
    println!("observation: retired and revoked skills are absent from skill listing");
}

#[test]
fn soft_blocked_default_stays_in_skill_and_package_listings() {
    let mut blocked = package(
        "ai.blocked",
        GenerationState::PublishedDefault,
        true,
        true,
        "blocked",
        "blocked",
    );
    blocked.blocked = true;
    let snapshot = snapshot(vec![blocked]);
    let budgets = ListingBudgets::default();
    assert_eq!(
        project(
            &snapshot,
            &View::SkillListing { role: name(ROLE) },
            &budgets
        )
        .entries
        .len(),
        1
    );
    assert!(matches!(
        &project(&snapshot, &View::PackageListing, &budgets).entries[0],
        ProjectionEntry::Package {
            blocked: true,
            generation: GenerationState::PublishedDefault,
            ..
        }
    ));
    println!("observation: a soft-blocked default remains listed and marked");
}

#[test]
fn generation_words_are_closed_and_unknown_words_name_the_word() {
    let error = serde_json::from_str::<GenerationState>(r#""unknown_state""#)
        .expect_err("unknown generation state");
    assert!(error.to_string().contains("unknown_state"));
    println!("observation: unknown generation words are refused with the word named");
}

#[test]
fn two_published_defaults_for_one_package_are_refused() {
    let first = package(
        "ai.same",
        GenerationState::PublishedDefault,
        true,
        true,
        "one",
        "one",
    );
    let second = package(
        "ai.same",
        GenerationState::PublishedDefault,
        true,
        true,
        "two",
        "two",
    );
    let error = CapabilitySnapshot::new(
        Id::new("workspace").expect("workspace"),
        Revision(1),
        BoundedVec::new(vec![first, second]).expect("packages"),
    )
    .expect_err("two defaults must be refused");
    assert!(matches!(
        error,
        SnapshotError::MultiplePublishedDefaults { .. }
    ));
    assert!(error.to_string().contains("ai.same"));
    println!("observation: two published defaults for one package are refused");
}
