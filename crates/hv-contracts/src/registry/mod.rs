//! Pure capability registry snapshots and bounded projections.

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::effect::Exposure;
use crate::ident::{BoundedVec, Digest, Id, Name, Revision, ShortText, TEXT_MAX_BYTES, Text};
use crate::model::wire_enum;
use crate::package::PackageId;
use crate::tools::native::text_digest;

pub mod schema;

/// Maximum number of package revisions in one capability registry snapshot.
pub const PACKAGE_REVISIONS_MAX: usize = 128;
/// Maximum number of contributions in one package revision.
pub const CONTRIBUTIONS_MAX: usize = 128;
/// Maximum number of roles on one skill contribution.
pub const SKILL_ROLES_MAX: usize = crate::ident::LIST_MAX;
/// Maximum number of entries in one projection.
pub const PROJECTION_ENTRIES_MAX: usize = 512;
/// Maximum bytes in a skill listing for one role.
pub const SKILL_LISTING_MAX_BYTES: usize = 4096;
/// Maximum bytes in one skill description in a listing.
pub const SKILL_DESCRIPTION_MAX_BYTES: usize = 250;
/// Maximum bytes in one tool description in a listing.
pub const TOOL_DESCRIPTION_MAX_BYTES: usize = 400;
/// Maximum number of kinds, besides skills and tools, that one package
/// revision declares. The extension contract accepts 28 kinds.
pub const DECLARED_KINDS_MAX: usize = 64;
/// Maximum number of contribution kinds one package entry lists: the
/// declared kinds, skills and tools.
pub const PACKAGE_KINDS_MAX: usize = DECLARED_KINDS_MAX + 2;

/// The contribution kinds a host of this build applies, by their manifest
/// table word. A kind enters this list only in the member that makes a host
/// read it, with that host's test. Every other kind a package declares is
/// listed as declared, not applied by this build (row 5c-15). Today no host
/// on an installed node reads a package contribution, so the list is empty.
pub const APPLIED_KINDS: [&str; 0] = [];

/// Whether a host of this build applies the contribution kind `kind`.
pub fn applied_by_this_build(kind: &str) -> bool {
    APPLIED_KINDS.contains(&kind)
}

/// An ActionId contributed by a package. The command registry remains the
/// authority for which ActionIds exist; this contract only projects names.
pub type ActionId = Name;

wire_enum! {
    /// The state of one package generation in a capability registry snapshot.
    pub enum GenerationState {
        PublishedDefault = "published_default",
        RunAdopted = "run_adopted",
        Retired = "retired",
        Revoked = "revoked",
    }
}

impl GenerationState {
    /// The source disagreement order, highest first.
    ///
    /// This matches `Broker::generation_state` in
    /// `hv-capabilities/src/compat/broker.rs`: revoked, published default,
    /// retired, then run adopted.
    pub const PRECEDENCE: [Self; 4] = [
        Self::Revoked,
        Self::PublishedDefault,
        Self::Retired,
        Self::RunAdopted,
    ];
}

/// Resolve one generation state when sources disagree.
pub fn resolve_generation_state(states: &[GenerationState]) -> Option<GenerationState> {
    GenerationState::PRECEDENCE
        .iter()
        .copied()
        .find(|candidate| states.contains(candidate))
}

/// The last check of a package revision (EXP-FR-105): an observation with
/// its time, never a further state. It does not decide whether a revision is
/// listed; only the generation and the installed, enabled and authorized
/// facts do. A revision that nothing has checked reads `not_checked`, never
/// `passed`. The reader works out the check's age from `at_unix_ms`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "verdict", deny_unknown_fields)]
pub enum LastCheck {
    /// Nothing has checked this revision yet.
    #[serde(rename = "not_checked")]
    NotChecked {},
    /// The last check passed at this time.
    #[serde(rename = "passed")]
    Passed { at_unix_ms: u64 },
    /// The last check failed at this time, for this reason code.
    #[serde(rename = "failed")]
    Failed { at_unix_ms: u64, reason: Name },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SkillContribution {
    pub id: Name,
    pub roles: BoundedVec<Name, SKILL_ROLES_MAX>,
    pub description: Text<TEXT_MAX_BYTES>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ToolContribution {
    pub action: ActionId,
    pub description: Text<TEXT_MAX_BYTES>,
    pub exposure: Exposure,
}

/// A kind a package revision declares besides skills and tools, by its
/// manifest table word, with the number of contributions of that kind.
/// Skills and tools are carried item by item and never appear here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredKind {
    pub kind: Name,
    pub count: u32,
}

/// One contribution kind of a package, as the package listing shows it:
/// the kind's manifest table word, how many contributions of it the
/// revision declares, and whether a host of this build applies it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KindStanding {
    pub kind: Name,
    pub count: u32,
    pub applied: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PackageRevision {
    pub package: PackageId,
    pub version: Name,
    pub manifest_digest: Digest,
    pub artifact_digest: Digest,
    pub installed: bool,
    pub enabled: bool,
    pub authorized: bool,
    /// The revision's generation. A hard block from the revocation list is
    /// the generation `revoked`: the revision leaves every skill and tool
    /// listing (PLG-FR-17).
    pub generation: GenerationState,
    /// A soft block from the revocation list is in force (PLG-FR-17): the
    /// revision stays listed and usable, and surfaces show a warning beside
    /// its facts.
    pub blocked: bool,
    pub last_check: LastCheck,
    pub skills: BoundedVec<SkillContribution, CONTRIBUTIONS_MAX>,
    pub tools: BoundedVec<ToolContribution, CONTRIBUTIONS_MAX>,
    /// The kinds the revision declares besides skills and tools.
    pub declared: BoundedVec<DeclaredKind, DECLARED_KINDS_MAX>,
}

impl<'de> Deserialize<'de> for PackageRevision {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            package: PackageId,
            version: Name,
            manifest_digest: Digest,
            artifact_digest: Digest,
            installed: bool,
            enabled: bool,
            authorized: bool,
            generation: GenerationState,
            blocked: bool,
            last_check: LastCheck,
            skills: BoundedVec<SkillContribution, CONTRIBUTIONS_MAX>,
            tools: BoundedVec<ToolContribution, CONTRIBUTIONS_MAX>,
            declared: BoundedVec<DeclaredKind, DECLARED_KINDS_MAX>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            package: wire.package,
            version: wire.version,
            manifest_digest: wire.manifest_digest,
            artifact_digest: wire.artifact_digest,
            installed: wire.installed,
            enabled: wire.enabled,
            authorized: wire.authorized,
            generation: wire.generation,
            blocked: wire.blocked,
            last_check: wire.last_check,
            skills: wire.skills,
            tools: wire.tools,
            declared: wire.declared,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    #[error("capability registry package {package} has more than one published_default revision")]
    MultiplePublishedDefaults { package: PackageId },
    #[error("capability registry package {package} declares the kind {kind} {reason}")]
    DeclaredKind {
        package: PackageId,
        kind: Name,
        reason: &'static str,
    },
}

/// The kinds carried item by item, which a declared kind never names.
const ITEM_KINDS: [&str; 2] = ["skills", "tools"];

fn check_declared(package: &PackageRevision) -> Result<(), SnapshotError> {
    let mut seen = std::collections::BTreeSet::new();
    for declared in &package.declared {
        let reason = if ITEM_KINDS.contains(&declared.kind.as_str()) {
            Some("among its declared kinds; skills and tools are carried item by item")
        } else if declared.count == 0 {
            Some("with no contribution")
        } else if !seen.insert(declared.kind.as_str()) {
            Some("twice")
        } else {
            None
        };
        if let Some(reason) = reason {
            return Err(SnapshotError::DeclaredKind {
                package: package.package.clone(),
                kind: declared.kind.clone(),
                reason,
            });
        }
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySnapshot {
    pub workspace: Id,
    pub revision: Revision,
    pub packages: BoundedVec<PackageRevision, PACKAGE_REVISIONS_MAX>,
}

impl<'de> Deserialize<'de> for CapabilitySnapshot {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            workspace: Id,
            revision: Revision,
            packages: BoundedVec<PackageRevision, PACKAGE_REVISIONS_MAX>,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::new(wire.workspace, wire.revision, wire.packages).map_err(de::Error::custom)
    }
}

impl CapabilitySnapshot {
    /// Construct a snapshot. Refuse two published defaults for one package,
    /// and a declared kind that is repeated, has no contribution, or names
    /// skills or tools.
    pub fn new(
        workspace: Id,
        revision: Revision,
        packages: BoundedVec<PackageRevision, PACKAGE_REVISIONS_MAX>,
    ) -> Result<Self, SnapshotError> {
        let mut published = std::collections::BTreeSet::new();
        for package in &packages {
            check_declared(package)?;
            if package.generation == GenerationState::PublishedDefault
                && !published.insert(package.package.clone())
            {
                return Err(SnapshotError::MultiplePublishedDefaults {
                    package: package.package.clone(),
                });
            }
        }
        Ok(Self {
            workspace,
            revision,
            packages,
        })
    }
}

wire_enum! {
    /// The kind of names returned by a completion projection.
    pub enum CompletionKind {
        Package = "package",
        Skill = "skill",
        Tool = "tool",
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub enum View {
    #[serde(rename = "skill_listing")]
    SkillListing { role: Name },
    #[serde(rename = "tool_listing")]
    ToolListing,
    #[serde(rename = "package_listing")]
    PackageListing,
    #[serde(rename = "completion_names")]
    CompletionNames { kind: CompletionKind },
}

impl View {
    /// The view's wire word, as a refusal names it.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SkillListing { .. } => "skill_listing",
            Self::ToolListing => "tool_listing",
            Self::PackageListing => "package_listing",
            Self::CompletionNames { .. } => "completion_names",
        }
    }
}

/// A view that cannot be answered within one projection's bounds.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProjectionError {
    /// The view would list more entries than one projection carries. A
    /// snapshot inside its own bounds can reach this: 128 revisions of 128
    /// contributions each list up to 16384 skills or tools. The view is
    /// refused whole, never cut.
    #[error(
        "capability registry view {view} would list {entries} entries; one projection carries at most {max}"
    )]
    TooManyEntries {
        view: &'static str,
        entries: usize,
        max: usize,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum ProjectionEntry {
    #[serde(rename = "skill")]
    Skill {
        id: Name,
        roles: BoundedVec<Name, SKILL_ROLES_MAX>,
        #[serde(deserialize_with = "crate::ident::nullable")]
        description: Option<ShortText>,
        description_on_request: bool,
    },
    #[serde(rename = "tool")]
    Tool {
        action: ActionId,
        #[serde(deserialize_with = "crate::ident::nullable")]
        description: Option<ShortText>,
        description_on_request: bool,
        exposure: Exposure,
    },
    #[serde(rename = "package")]
    Package {
        package: PackageId,
        version: Name,
        manifest_digest: Digest,
        artifact_digest: Digest,
        installed: bool,
        enabled: bool,
        authorized: bool,
        generation: GenerationState,
        /// A soft block is in force; the package stays listed (PLG-FR-17).
        blocked: bool,
        last_check: LastCheck,
        /// Every kind the revision contributes, in the order of the kind's
        /// word, each with its count and whether this build applies it.
        contributions: BoundedVec<KindStanding, PACKAGE_KINDS_MAX>,
    },
    #[serde(rename = "completion")]
    Completion { name: Id },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    pub revision: Revision,
    pub digest: Digest,
    pub entries: BoundedVec<ProjectionEntry, PROJECTION_ENTRIES_MAX>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionRequest {
    pub workspace: Id,
    pub view: View,
}

pub type ProjectionShowArguments = ProjectionRequest;
pub type ProjectionShowAnswer = Projection;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ListingBudgets {
    pub skill_listing_bytes: u32,
    pub skill_description_bytes: u32,
    pub tool_description_bytes: u32,
}

impl<'de> Deserialize<'de> for ListingBudgets {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Wire {
            skill_listing_bytes: u32,
            skill_description_bytes: u32,
            tool_description_bytes: u32,
        }

        let wire = Wire::deserialize(deserializer)?;
        Self::new(
            wire.skill_listing_bytes,
            wire.skill_description_bytes,
            wire.tool_description_bytes,
        )
        .map_err(de::Error::custom)
    }
}

impl ListingBudgets {
    /// Construct budgets within the PLG-FR-41 contract limits.
    pub fn new(
        skill_listing_bytes: u32,
        skill_description_bytes: u32,
        tool_description_bytes: u32,
    ) -> Result<Self, &'static str> {
        if skill_listing_bytes as usize > SKILL_LISTING_MAX_BYTES {
            return Err("skill listing budget exceeds PLG-FR-41");
        }
        if skill_description_bytes as usize > SKILL_DESCRIPTION_MAX_BYTES {
            return Err("skill description budget exceeds PLG-FR-41");
        }
        if tool_description_bytes as usize > TOOL_DESCRIPTION_MAX_BYTES {
            return Err("tool description budget exceeds PLG-FR-41");
        }
        Ok(Self {
            skill_listing_bytes,
            skill_description_bytes,
            tool_description_bytes,
        })
    }
}

impl Default for ListingBudgets {
    fn default() -> Self {
        Self {
            skill_listing_bytes: SKILL_LISTING_MAX_BYTES as u32,
            skill_description_bytes: SKILL_DESCRIPTION_MAX_BYTES as u32,
            tool_description_bytes: TOOL_DESCRIPTION_MAX_BYTES as u32,
        }
    }
}

#[derive(Serialize)]
struct Canonical<'a> {
    revision: Revision,
    entries: &'a BoundedVec<ProjectionEntry, PROJECTION_ENTRIES_MAX>,
}

fn projection_digest(
    revision: Revision,
    entries: &BoundedVec<ProjectionEntry, PROJECTION_ENTRIES_MAX>,
) -> Digest {
    let canonical = serde_json::to_string(&Canonical { revision, entries })
        .unwrap_or_else(|_| unreachable!("projection entries are serializable"));
    Digest::new(&text_digest(&canonical))
        .unwrap_or_else(|_| unreachable!("text_digest returns a valid digest"))
}

fn eligible(package: &PackageRevision) -> bool {
    package.generation == GenerationState::PublishedDefault
        && package.installed
        && package.enabled
        && package.authorized
}

fn description(
    value: &Text<TEXT_MAX_BYTES>,
    used: usize,
    listing_budget: usize,
    description_budget: usize,
) -> (Option<ShortText>, bool, usize) {
    let bytes = value.as_str().len();
    if bytes <= description_budget && used.saturating_add(bytes) <= listing_budget {
        (
            Some(ShortText::new(value.as_str()).unwrap_or_else(|_| unreachable!())),
            false,
            used + bytes,
        )
    } else {
        (None, true, used)
    }
}

/// The package listing's contribution kinds for one revision: each declared
/// kind, skills and tools when the revision has any, in the order of the
/// kind's word, each marked with whether a host of this build applies it.
fn kind_standings(package: &PackageRevision) -> BoundedVec<KindStanding, PACKAGE_KINDS_MAX> {
    let item_kinds = [
        ("skills", package.skills.len()),
        ("tools", package.tools.len()),
    ];
    let mut standings = package
        .declared
        .iter()
        .map(|declared| (declared.kind.clone(), declared.count))
        .chain(
            item_kinds
                .into_iter()
                .filter(|(_, count)| *count > 0)
                .map(|(kind, count)| {
                    (
                        Name::new(kind).unwrap_or_else(|_| unreachable!("a kind word is a name")),
                        u32::try_from(count)
                            .unwrap_or_else(|_| unreachable!("a contribution list is bounded")),
                    )
                }),
        )
        .map(|(kind, count)| KindStanding {
            applied: applied_by_this_build(kind.as_str()),
            kind,
            count,
        })
        .collect::<Vec<_>>();
    standings.sort_by(|left, right| left.kind.cmp(&right.kind));
    BoundedVec::new(standings)
        .unwrap_or_else(|_| unreachable!("declared kinds and the two item kinds are in bounds"))
}

/// Project one deterministic capability registry view.
///
/// A view that would list more than [`PROJECTION_ENTRIES_MAX`] entries is
/// refused with [`ProjectionError::TooManyEntries`], naming the view and the
/// count; nothing is listed and nothing is cut.
pub fn project(
    snapshot: &CapabilitySnapshot,
    view: &View,
    budgets: &ListingBudgets,
) -> Result<Projection, ProjectionError> {
    let mut output = Vec::new();
    match view {
        View::SkillListing { role } => {
            let mut contributions = snapshot
                .packages
                .iter()
                .filter(|package| eligible(package))
                .flat_map(|package| {
                    package
                        .skills
                        .iter()
                        .filter(|skill| skill.roles.iter().any(|candidate| candidate == role))
                        .map(move |skill| (package, skill))
                })
                .collect::<Vec<_>>();
            contributions.sort_by(|(left_package, left), (right_package, right)| {
                left.id
                    .cmp(&right.id)
                    .then(left_package.package.cmp(&right_package.package))
                    .then(left_package.version.cmp(&right_package.version))
                    .then(
                        left_package
                            .artifact_digest
                            .cmp(&right_package.artifact_digest),
                    )
                    .then(left.description.cmp(&right.description))
                    .then(left.roles.cmp(&right.roles))
            });
            let mut used = 0;
            for (_, skill) in contributions {
                let (description, on_request, next_used) = description(
                    &skill.description,
                    used,
                    budgets.skill_listing_bytes as usize,
                    budgets.skill_description_bytes as usize,
                );
                used = next_used;
                output.push(ProjectionEntry::Skill {
                    id: skill.id.clone(),
                    roles: skill.roles.clone(),
                    description,
                    description_on_request: on_request,
                });
            }
        }
        View::ToolListing => {
            let mut contributions = snapshot
                .packages
                .iter()
                .filter(|package| eligible(package))
                .flat_map(|package| package.tools.iter().map(move |tool| (package, tool)))
                .collect::<Vec<_>>();
            contributions.sort_by(|(left_package, left), (right_package, right)| {
                left.action
                    .cmp(&right.action)
                    .then(left_package.package.cmp(&right_package.package))
                    .then(left_package.version.cmp(&right_package.version))
                    .then(
                        left_package
                            .artifact_digest
                            .cmp(&right_package.artifact_digest),
                    )
                    .then(left.description.cmp(&right.description))
                    .then(left.exposure.as_str().cmp(right.exposure.as_str()))
            });
            let mut used = 0;
            for (_, tool) in contributions {
                let (description, on_request, next_used) = description(
                    &tool.description,
                    used,
                    budgets.skill_listing_bytes as usize,
                    budgets.tool_description_bytes as usize,
                );
                used = next_used;
                output.push(ProjectionEntry::Tool {
                    action: tool.action.clone(),
                    description,
                    description_on_request: on_request,
                    exposure: tool.exposure,
                });
            }
        }
        View::PackageListing => {
            let mut packages = snapshot.packages.iter().collect::<Vec<_>>();
            packages.sort_by(|left, right| {
                left.package
                    .cmp(&right.package)
                    .then(left.version.cmp(&right.version))
                    .then(left.artifact_digest.cmp(&right.artifact_digest))
            });
            for package in packages {
                output.push(ProjectionEntry::Package {
                    package: package.package.clone(),
                    version: package.version.clone(),
                    manifest_digest: package.manifest_digest.clone(),
                    artifact_digest: package.artifact_digest.clone(),
                    installed: package.installed,
                    enabled: package.enabled,
                    authorized: package.authorized,
                    generation: package.generation,
                    blocked: package.blocked,
                    last_check: package.last_check.clone(),
                    contributions: kind_standings(package),
                });
            }
        }
        View::CompletionNames { kind } => {
            let mut names = Vec::new();
            for package in snapshot.packages.iter().filter(|package| eligible(package)) {
                match kind {
                    CompletionKind::Package => names.push(package.package.as_id().clone()),
                    CompletionKind::Skill => names.extend(package.skills.iter().map(|skill| {
                        Id::new(skill.id.as_str()).unwrap_or_else(|_| unreachable!())
                    })),
                    CompletionKind::Tool => names.extend(package.tools.iter().map(|tool| {
                        Id::new(tool.action.as_str()).unwrap_or_else(|_| unreachable!())
                    })),
                }
            }
            names.sort();
            names.dedup();
            output.extend(
                names
                    .into_iter()
                    .map(|name| ProjectionEntry::Completion { name }),
            );
        }
    }

    let listed = output.len();
    let entries = BoundedVec::new(output).map_err(|_| ProjectionError::TooManyEntries {
        view: view.as_str(),
        entries: listed,
        max: PROJECTION_ENTRIES_MAX,
    })?;
    Ok(Projection {
        revision: snapshot.revision,
        digest: projection_digest(snapshot.revision, &entries),
        entries,
    })
}
