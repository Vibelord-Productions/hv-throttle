//! Pure capability registry projection tests and shared byte goldens.

use std::fs;
use std::path::PathBuf;

use hv_contracts::effect::Exposure;
use hv_contracts::ident::{BoundedVec, Digest, Id, Name, Revision, Text};
use hv_contracts::package::PackageId;
use hv_contracts::registry::{
    APPLIED_KINDS, CONTRIBUTIONS_MAX, CapabilitySnapshot, CompletionKind, DECLARED_KINDS_MAX,
    DeclaredKind, GenerationState, KindStanding, LastCheck, ListingBudgets, PACKAGE_REVISIONS_MAX,
    PROJECTION_ENTRIES_MAX, PackageRevision, Projection, ProjectionEntry, ProjectionError,
    SkillContribution, SnapshotError, ToolContribution, View, applied_by_this_build,
    project as try_project,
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

fn declared(kinds: &[(&str, u32)]) -> BoundedVec<DeclaredKind, DECLARED_KINDS_MAX> {
    BoundedVec::new(
        kinds
            .iter()
            .map(|(kind, count)| DeclaredKind {
                kind: name(kind),
                count: *count,
            })
            .collect(),
    )
    .expect("declared kinds")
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
        last_check: LastCheck::NotChecked {},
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
        declared: declared(&[]),
    }
}

/// The projection of a view the test keeps inside its bound.
fn project(snapshot: &CapabilitySnapshot, view: &View, budgets: &ListingBudgets) -> Projection {
    try_project(snapshot, view, budgets).expect("projection within its entry bound")
}

/// One published, installed, enabled and authorized revision with
/// `contributions` skills (for the test role) and as many tools, every name
/// distinct across revisions.
fn wide_package(index: usize, contributions: usize) -> PackageRevision {
    PackageRevision {
        package: PackageId::new(&format!("ai.wide{index}")).expect("package id"),
        version: name("1.0.0"),
        manifest_digest: digest('0'),
        artifact_digest: digest('1'),
        installed: true,
        enabled: true,
        authorized: true,
        generation: GenerationState::PublishedDefault,
        blocked: false,
        last_check: LastCheck::NotChecked {},
        skills: BoundedVec::new(
            (0..contributions)
                .map(|n| SkillContribution {
                    id: name(&format!("skill-{index}-{n}")),
                    roles: BoundedVec::new(vec![name(ROLE)]).expect("roles"),
                    description: text("d"),
                })
                .collect(),
        )
        .expect("skills"),
        tools: BoundedVec::new(
            (0..contributions)
                .map(|n| ToolContribution {
                    action: name(&format!("action.wide{index}.t{n}")),
                    description: text("d"),
                    exposure: Exposure::Common,
                })
                .collect(),
        )
        .expect("tools"),
        declared: declared(&[]),
    }
}

/// A snapshot whose active views each list `total` skills, tools, skill
/// names and tool names, spread over revisions of at most
/// [`CONTRIBUTIONS_MAX`] contributions.
fn wide_snapshot(total: usize) -> CapabilitySnapshot {
    let mut packages = Vec::new();
    let mut left = total;
    while left > 0 {
        let count = left.min(CONTRIBUTIONS_MAX);
        packages.push(wide_package(packages.len(), count));
        left -= count;
    }
    snapshot(packages)
}

/// The views whose entries grow with contributions, with their wire words.
fn contribution_views() -> Vec<(View, &'static str)> {
    vec![
        (View::SkillListing { role: name(ROLE) }, "skill_listing"),
        (View::ToolListing, "tool_listing"),
        (
            View::CompletionNames {
                kind: CompletionKind::Skill,
            },
            "completion_names",
        ),
        (
            View::CompletionNames {
                kind: CompletionKind::Tool,
            },
            "completion_names",
        ),
    ]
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
            r#"{"package":"ai.x","version":"1.0.0","manifest_digest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","artifact_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111","installed":true,"enabled":true,"authorized":true,"generation":"published_default","blocked":false,"last_check":{"verdict":"not_checked"},"skills":[],"tools":[],"declared":[],"extra":true}"#,
        ),
        (
            "declared_kind",
            r#"{"kind":"themes","count":1,"extra":true}"#,
        ),
        (
            "kind_standing",
            r#"{"kind":"themes","count":1,"applied":false,"extra":true}"#,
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
        ("last_check", r#"{"verdict":"not_checked","extra":true}"#),
        (
            "last_check",
            r#"{"verdict":"passed","at_unix_ms":1,"extra":true}"#,
        ),
        (
            "last_check",
            r#"{"verdict":"failed","at_unix_ms":1,"reason":"probe_timeout","extra":true}"#,
        ),
    ];
    for (kind, json) in cases {
        let refused = match kind {
            "skill" => serde_json::from_str::<SkillContribution>(json).is_err(),
            "tool" => serde_json::from_str::<ToolContribution>(json).is_err(),
            "package" => serde_json::from_str::<PackageRevision>(json).is_err(),
            "declared_kind" => serde_json::from_str::<DeclaredKind>(json).is_err(),
            "kind_standing" => serde_json::from_str::<KindStanding>(json).is_err(),
            "snapshot" => serde_json::from_str::<CapabilitySnapshot>(json).is_err(),
            "view" => serde_json::from_str::<View>(json).is_err(),
            "entry" => serde_json::from_str::<ProjectionEntry>(json).is_err(),
            "projection" => serde_json::from_str::<Projection>(json).is_err(),
            "request" => {
                serde_json::from_str::<hv_contracts::registry::ProjectionRequest>(json).is_err()
            }
            "budgets" => serde_json::from_str::<ListingBudgets>(json).is_err(),
            "last_check" => serde_json::from_str::<LastCheck>(json).is_err(),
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

fn package_last_checks(projection: &Projection) -> Vec<&LastCheck> {
    projection
        .entries
        .iter()
        .map(|entry| match entry {
            ProjectionEntry::Package { last_check, .. } => last_check,
            other => panic!("a package listing holds package entries only: {other:?}"),
        })
        .collect()
}

#[test]
fn a_revision_nothing_has_checked_reads_not_checked_never_passed() {
    let fresh = package(
        "ai.fresh",
        GenerationState::PublishedDefault,
        true,
        true,
        "fresh",
        "fresh",
    );
    let projection = project(
        &snapshot(vec![fresh]),
        &View::PackageListing,
        &ListingBudgets::default(),
    );
    let checks = package_last_checks(&projection);
    assert_eq!(
        checks,
        vec![&LastCheck::NotChecked {}],
        "property: a revision nothing has checked must read not_checked, never passed"
    );
    println!(
        "observation: a revision nothing has checked reads not_checked in the package listing"
    );
}

#[test]
fn the_last_check_reaches_the_package_listing_with_its_time_and_reason() {
    let mut passed = package(
        "ai.passed",
        GenerationState::PublishedDefault,
        true,
        true,
        "passed",
        "passed",
    );
    passed.last_check = LastCheck::Passed {
        at_unix_ms: 1_700_000_000_000,
    };
    let mut failed = package(
        "ai.failed",
        GenerationState::PublishedDefault,
        true,
        true,
        "failed",
        "failed",
    );
    failed.last_check = LastCheck::Failed {
        at_unix_ms: 1_700_000_060_000,
        reason: name("probe_timeout"),
    };
    let projection = project(
        &snapshot(vec![passed, failed]),
        &View::PackageListing,
        &ListingBudgets::default(),
    );
    assert_eq!(
        package_last_checks(&projection),
        vec![
            &LastCheck::Failed {
                at_unix_ms: 1_700_000_060_000,
                reason: name("probe_timeout"),
            },
            &LastCheck::Passed {
                at_unix_ms: 1_700_000_000_000,
            },
        ],
        "property: each package entry carries its own last check, its time and its reason"
    );
    println!(
        "observation: passed and failed checks reach the package listing with time and reason"
    );
}

#[test]
fn a_failed_last_check_is_an_observation_and_the_skill_stays_listed() {
    let mut failed = package(
        "ai.failed",
        GenerationState::PublishedDefault,
        true,
        true,
        "checked",
        "checked",
    );
    failed.last_check = LastCheck::Failed {
        at_unix_ms: 1,
        reason: name("probe_timeout"),
    };
    let listed = project(
        &snapshot(vec![failed]),
        &View::SkillListing { role: name(ROLE) },
        &ListingBudgets::default(),
    )
    .entries
    .len();
    assert_eq!(
        listed, 1,
        "property: a failed last check is an observation, not a state; the skill stays listed"
    );
    println!("observation: a failed last check leaves the skill listing unchanged");
}

#[test]
fn last_check_words_are_closed_and_a_failure_names_its_reason() {
    let unknown = serde_json::from_str::<LastCheck>(r#"{"verdict":"healthy"}"#)
        .expect_err("unknown verdict word");
    assert!(unknown.to_string().contains("healthy"), "{unknown}");
    let reasonless = serde_json::from_str::<LastCheck>(r#"{"verdict":"failed","at_unix_ms":1}"#)
        .expect_err("a failed check without its reason");
    assert!(reasonless.to_string().contains("reason"), "{reasonless}");
    println!("observation: unknown verdict words and a failure without a reason are refused");
}

#[test]
fn a_view_at_the_entry_bound_is_listed_whole() {
    let snapshot = wide_snapshot(PROJECTION_ENTRIES_MAX);
    let budgets = ListingBudgets::default();
    for (view, _) in contribution_views() {
        let projection = try_project(&snapshot, &view, &budgets).expect("at the bound");
        assert_eq!(projection.entries.len(), PROJECTION_ENTRIES_MAX, "{view:?}");
    }
    println!(
        "observation: each contribution view lists exactly {PROJECTION_ENTRIES_MAX} entries whole"
    );
}

#[test]
fn a_view_over_the_entry_bound_is_refused_by_name_and_count() {
    let budgets = ListingBudgets::default();
    for total in [PROJECTION_ENTRIES_MAX + 1, 5 * CONTRIBUTIONS_MAX] {
        let snapshot = wide_snapshot(total);
        for (view, word) in contribution_views() {
            assert_eq!(
                try_project(&snapshot, &view, &budgets),
                Err(ProjectionError::TooManyEntries {
                    view: word,
                    entries: total,
                    max: PROJECTION_ENTRIES_MAX,
                }),
                "{view:?} at {total}"
            );
        }
    }
    println!("observation: 513 and 640 entries are refused by view and count, never cut");
}

#[test]
fn the_largest_snapshot_the_wire_admits_is_refused_and_does_not_stop_the_process() {
    let total = PACKAGE_REVISIONS_MAX * CONTRIBUTIONS_MAX;
    let snapshot = wide_snapshot(total);
    let budgets = ListingBudgets::default();
    for (view, word) in contribution_views() {
        let refusal = try_project(&snapshot, &view, &budgets).expect_err("over the bound");
        assert_eq!(
            refusal.to_string(),
            format!(
                "capability registry view {word} would list {total} entries; one projection carries at most {PROJECTION_ENTRIES_MAX}"
            )
        );
    }
    assert_eq!(
        project(&snapshot, &View::PackageListing, &budgets)
            .entries
            .len(),
        PACKAGE_REVISIONS_MAX
    );
    println!(
        "observation: a snapshot of 128 revisions of 128 contributions is refused by view, the package listing still answers"
    );
}

#[test]
fn a_revision_not_installed_is_absent_from_active_views_and_listed_as_not_installed() {
    let mut removed = package(
        "ai.removed",
        GenerationState::PublishedDefault,
        true,
        true,
        "removed",
        "removed",
    );
    removed.installed = false;
    let snapshot = snapshot(vec![removed]);
    let budgets = ListingBudgets::default();
    for view in [
        View::SkillListing { role: name(ROLE) },
        View::ToolListing,
        View::CompletionNames {
            kind: CompletionKind::Skill,
        },
        View::CompletionNames {
            kind: CompletionKind::Tool,
        },
        View::CompletionNames {
            kind: CompletionKind::Package,
        },
    ] {
        assert!(
            project(&snapshot, &view, &budgets).entries.is_empty(),
            "{view:?}"
        );
    }
    let listed = project(&snapshot, &View::PackageListing, &budgets);
    assert!(
        matches!(
            listed.entries.as_slice(),
            [ProjectionEntry::Package {
                installed: false,
                ..
            }]
        ),
        "{listed:?}"
    );
    println!(
        "observation: a revision not installed leaves every active view and is listed as not installed"
    );
}

/// One kind of a package entry: (kind, count, applied).
type Standing = (String, u32, bool);

/// A declared-kind refusal case: the kinds, the refused word, the reason.
type DeclaredCase = (&'static [(&'static str, u32)], &'static str, &'static str);

/// Each package entry's kinds, by package.
fn package_kinds(projection: &Projection) -> Vec<(String, Vec<Standing>)> {
    projection
        .entries
        .iter()
        .filter_map(|entry| match entry {
            ProjectionEntry::Package {
                package,
                contributions,
                ..
            } => Some((
                package.as_id().as_str().to_owned(),
                contributions
                    .iter()
                    .map(|standing| {
                        (
                            standing.kind.as_str().to_owned(),
                            standing.count,
                            standing.applied,
                        )
                    })
                    .collect(),
            )),
            _ => None,
        })
        .collect()
}

#[test]
fn the_package_listing_names_every_kind_a_package_contributes_as_declared_not_applied() {
    let mut styled = package(
        "ai.styled",
        GenerationState::PublishedDefault,
        true,
        true,
        "styled",
        "styled",
    );
    styled.declared = declared(&[("themes", 2), ("conversation_styles", 1)]);
    let mut bare = package(
        "ai.bare",
        GenerationState::PublishedDefault,
        false,
        true,
        "bare",
        "bare",
    );
    bare.skills = BoundedVec::new(Vec::new()).expect("no skills");
    bare.tools = BoundedVec::new(Vec::new()).expect("no tools");
    let listed = project(
        &snapshot(vec![styled, bare]),
        &View::PackageListing,
        &ListingBudgets::default(),
    );
    let kinds = |rows: &[(&str, u32)]| -> Vec<Standing> {
        rows.iter()
            .map(|(kind, count)| ((*kind).to_owned(), *count, false))
            .collect()
    };
    assert_eq!(
        package_kinds(&listed),
        vec![
            ("ai.bare".to_owned(), kinds(&[])),
            (
                "ai.styled".to_owned(),
                kinds(&[
                    ("conversation_styles", 1),
                    ("skills", 1),
                    ("themes", 2),
                    ("tools", 1),
                ])
            ),
        ]
    );
    assert!(APPLIED_KINDS.is_empty());
    for (_, standings) in package_kinds(&listed) {
        for (kind, _, applied) in standings {
            assert_eq!(applied, applied_by_this_build(&kind), "{kind}");
        }
    }
    println!(
        "observation: the package listing names conversation_styles 1, skills 1, themes 2 and tools 1, each declared, not applied by this build"
    );
}

#[test]
fn a_declared_kind_that_repeats_is_empty_or_names_skills_or_tools_is_refused_by_name() {
    let cases: [DeclaredCase; 4] = [
        (&[("themes", 1), ("themes", 2)], "themes", "twice"),
        (&[("panels", 0)], "panels", "with no contribution"),
        (&[("skills", 1)], "skills", "carried item by item"),
        (&[("tools", 3)], "tools", "carried item by item"),
    ];
    for (kinds, word, reason) in cases {
        let mut revision = package(
            "ai.alpha",
            GenerationState::PublishedDefault,
            true,
            true,
            "alpha",
            "alpha",
        );
        revision.declared = declared(kinds);
        let wire = serde_json::json!({
            "workspace": "workspace-main",
            "revision": 7,
            "packages": [serde_json::to_value(&revision).expect("revision value")],
        });
        let refusal = CapabilitySnapshot::new(
            Id::new("workspace-main").expect("workspace"),
            Revision(7),
            BoundedVec::new(vec![revision]).expect("packages"),
        )
        .expect_err("declared kind refused");
        assert!(
            matches!(&refusal, SnapshotError::DeclaredKind { kind, .. } if kind.as_str() == word),
            "{refusal:?}"
        );
        let text = refusal.to_string();
        for part in ["ai.alpha", word, reason] {
            assert!(text.contains(part), "{text} lacks {part}");
        }
        let over_the_wire = serde_json::from_value::<CapabilitySnapshot>(wire)
            .expect_err("declared kind refused on the wire")
            .to_string();
        assert!(over_the_wire.contains(reason), "{over_the_wire}");
    }
    println!(
        "observation: a repeated kind, a kind with no contribution, and skills or tools among declared kinds are refused by package, kind and reason"
    );
}
