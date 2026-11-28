//! `hypervibe.projection-facts/1`: the common facts every added projection
//! carries (VIBE-3861 section 4, the common projection rule; integration's
//! form of 28 November 2026, placed by the coordinator).
//!
//! A projection is one owner's fact as a client shows it. Whatever its own
//! shape, it carries these facts beside it, so every client can say the same
//! things the same way:
//!
//! - **Source.** The owner whose fact it is and the owner's revision of it,
//!   and whether the owner recorded it or a child reported it
//!   ([`Attestation`]): a child-authored report is never shown as a verified
//!   fact (state 1).
//! - **Freshness.** When the owner observed it, and the age after which a
//!   reader marks it stale. A record whose age is not staleness (a receipt)
//!   has no bound.
//! - **Coverage.** Whether the projection is complete, partial or empty, and
//!   why when it is not complete.
//! - **Actions.** For each action the projection offers: whether it is
//!   available now, and when it is not, one closed reason
//!   ([`ProjectionReason`]); for a withheld action, where the owner's
//!   disclosure permits, who can perform it (state 8).
//!
//! The reasons are ONE closed vocabulary. It keeps "no applicable action
//! now" (`no_applicable_action`) apart from "unsupported in this build or
//! version" (`unsupported_in_build`) and "unsupported on this host"
//! (`unsupported_on_host`, state 7), and a title the owner withholds after
//! access was lost is `access_lost` (state 4; the disclosure policy itself
//! stays the owner's). A source that answered with a value over its bound or
//! with no measured value is `over_bound` or `not_measured`, never
//! `source_unreachable`. No word here is any other reason set's word in
//! another meaning (`tests/projection_facts.rs` holds the sets apart; the two
//! words shared with Operations' absent codes name the same cause), so none
//! takes a second meaning. The one wording a client shows per reason is keyed by the word
//! and owned by the design system, never written here.
//!
//! The other state additions of section 4 are owner facts in the owners'
//! own types: input custody (rocket.app/1's input disposition), a panel-tree
//! node's state word (`hypervibe.panel-tree/1`), a connector's unknown remote
//! write and revoked binding (the connector owner, with `outcome_unknown` and
//! `binding_revoked` from this vocabulary), served effort (rocket.app/1's
//! turn), and a package's lifecycle facts (the Plugins registry and SDK).
//!
//! Existing contracts keep their wire and map onto these facts with a pure
//! function: GraphLake's [`DerivedReadResult`] ([`ProjectionFacts::from_derived_read`])
//! and Operations' readings ([`ProjectionFacts::from_operations_reading`]).
//!
//! - **Closed.** Unknown members, reasons and words are refused at every
//!   level; a present-only member has one spelling (absent), never `null`.
//! - **Bounded.** Every string and list has a named bound, and the document
//!   one byte bound that [`decode`] checks before it parses.
//! - **Consistent.** A reason stands exactly where the fact is not whole: on
//!   a coverage that is not complete and on an action that is not available;
//!   `performable_by` only on an action withheld as `not_authorized`; action
//!   ids are unique. [`ProjectionFacts::new`] and [`decode`] refuse the rest.
//! - **Pure.** No I/O and no clock: [`ProjectionFacts::is_stale`] takes the
//!   reader's time.

pub mod schema;

use serde::{Deserialize, Serialize};

use crate::graph::read::{CoverageGap, DerivedReadResult, ReadStatus, ReadStatusReason};
use crate::ident::{BoundedVec, Id, LIST_MAX, Label, Name};
use crate::model::{WireEnum, wire_enum};
use crate::operations::{AbsentCode, Outcome, Reading};

/// The versioned schema of the facts document.
pub const PROJECTION_FACTS_SCHEMA: &str = "hypervibe.projection-facts/1";
/// Maximum encoded document size, checked before JSON parsing.
pub const PROJECTION_FACTS_MAX_BYTES: usize = 32_768;
/// Maximum actions one projection offers.
pub const PROJECTION_ACTIONS_MAX: usize = LIST_MAX;

wire_enum! {
    /// Why a fact is not whole: an action not available now, or a coverage
    /// that is not complete. One closed vocabulary for every projection.
    pub enum ProjectionReason {
        /// Nothing this action applies to now: the state does not call for
        /// it. Not a missing capability.
        NoApplicableAction = "no_applicable_action",
        /// This build or version does not support it.
        UnsupportedInBuild = "unsupported_in_build",
        /// This host (terminal, web, phone) does not support it.
        UnsupportedOnHost = "unsupported_on_host",
        /// The viewer's grant does not allow it.
        NotAuthorized = "not_authorized",
        /// The viewer lost access; the owner's disclosure policy withholds
        /// what it no longer shows (a title, for example).
        AccessLost = "access_lost",
        /// The owner could not be reached.
        SourceUnreachable = "source_unreachable",
        /// The fact is older than its bound and kept with that limitation.
        SourceStale = "source_stale",
        /// An effect's outcome is not known yet; acting again could repeat it.
        OutcomeUnknown = "outcome_unknown",
        /// The binding the action needs was revoked.
        BindingRevoked = "binding_revoked",
        /// The source answered with a value larger than its kind allows, so
        /// it is not shown (the design master's FINAL of 28 November 2026;
        /// Operations' absent code of the same word and cause).
        OverBound = "over_bound",
        /// The source answered, but this value was not measured (the same
        /// FINAL; Operations' absent code of the same word and cause).
        NotMeasured = "not_measured",
    }
}

wire_enum! {
    /// Whose word a fact is.
    pub enum Attestation {
        /// The owner recorded it: a verified fact.
        OwnerRecord = "owner_record",
        /// A child (an agent run, a helper) reported it; the owner has not
        /// verified it.
        Reported = "reported",
    }
}

wire_enum! {
    /// How much of the projection the facts cover.
    pub enum CoverageState {
        /// Everything the projection names.
        Complete = "complete",
        /// Some of it; the reason says why not all.
        Partial = "partial",
        /// None of it; the reason says why.
        None = "none",
    }
}

/// Why the facts were refused. The detail is local: it never crosses the
/// wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProjectionFactsError {
    /// What did not hold.
    pub detail: &'static str,
}

impl std::fmt::Display for ProjectionFactsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid projection facts: {}", self.detail)
    }
}

impl std::error::Error for ProjectionFactsError {}

fn invalid(detail: &'static str) -> ProjectionFactsError {
    ProjectionFactsError { detail }
}

/// The owner whose fact it is, and the owner's revision of it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionSource {
    /// The owner's name (a lane or a domain owner, as the owner names
    /// itself).
    pub owner: Name,
    /// The owner's revision of the fact, opaque to the reader.
    pub revision: Id,
}

/// How much the facts cover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionCoverage {
    /// The state.
    pub state: CoverageState,
    /// Why it is not complete; present exactly when it is not.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<ProjectionReason>,
}

/// One action the projection offers, and whether it is available now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActionStanding {
    /// The action's id (the ActionId's name).
    pub action: Name,
    /// Whether it is available now.
    pub available: bool,
    /// Why it is not available; present exactly when it is not.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub reason: Option<ProjectionReason>,
    /// Who can perform it (a role, an owner or a scope), where the owner's
    /// disclosure permits; only on an action withheld as `not_authorized`.
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    pub performable_by: Option<Label>,
}

/// The common facts of one projection. Private fields and checked decoding
/// keep the rules in Rust too.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "ProjectionFactsWire", into = "ProjectionFactsWire")]
pub struct ProjectionFacts {
    source: ProjectionSource,
    attestation: Attestation,
    observed_at_unix_ms: u64,
    stale_after_ms: Option<u64>,
    coverage: ProjectionCoverage,
    actions: BoundedVec<ActionStanding, PROJECTION_ACTIONS_MAX>,
}

impl ProjectionFacts {
    /// Check and build the facts: a positive observation time, a positive
    /// staleness bound when there is one, a coverage reason exactly when the
    /// coverage is not complete (never `no_applicable_action`, which is an
    /// action's word), an action reason exactly when it is not available,
    /// `performable_by` only on `not_authorized`, unique action ids, and at
    /// most [`PROJECTION_FACTS_MAX_BYTES`] encoded.
    pub fn new(
        source: ProjectionSource,
        attestation: Attestation,
        observed_at_unix_ms: u64,
        stale_after_ms: Option<u64>,
        coverage: ProjectionCoverage,
        actions: Vec<ActionStanding>,
    ) -> Result<Self, ProjectionFactsError> {
        let actions = BoundedVec::new(actions).map_err(|_| invalid("actions bound"))?;
        let facts = Self {
            source,
            attestation,
            observed_at_unix_ms,
            stale_after_ms,
            coverage,
            actions,
        };
        facts.check()?;
        let bytes = serde_json::to_vec(&facts).map_err(|_| invalid("encoding"))?;
        if bytes.len() > PROJECTION_FACTS_MAX_BYTES {
            return Err(invalid("document byte bound"));
        }
        Ok(facts)
    }

    fn check(&self) -> Result<(), ProjectionFactsError> {
        if self.observed_at_unix_ms == 0 {
            return Err(invalid("observation time"));
        }
        if self.stale_after_ms == Some(0) {
            return Err(invalid("staleness bound"));
        }
        match (self.coverage.state, self.coverage.reason) {
            (CoverageState::Complete, None) => {}
            (CoverageState::Complete, Some(_)) => {
                return Err(invalid("reason on complete coverage"));
            }
            (_, None) => return Err(invalid("coverage not complete without a reason")),
            (_, Some(ProjectionReason::NoApplicableAction)) => {
                return Err(invalid("no_applicable_action on coverage"));
            }
            (_, Some(_)) => {}
        }
        for (index, standing) in self.actions.iter().enumerate() {
            if self.actions[..index]
                .iter()
                .any(|prior| prior.action == standing.action)
            {
                return Err(invalid("duplicate action"));
            }
            match (standing.available, standing.reason) {
                (true, Some(_)) => return Err(invalid("reason on an available action")),
                (false, None) => return Err(invalid("unavailable action without a reason")),
                _ => {}
            }
            if standing.performable_by.is_some()
                && standing.reason != Some(ProjectionReason::NotAuthorized)
            {
                return Err(invalid("performable_by without not_authorized"));
            }
        }
        Ok(())
    }

    /// The owner and its revision.
    pub fn source(&self) -> &ProjectionSource {
        &self.source
    }

    /// Whose word the fact is.
    pub fn attestation(&self) -> Attestation {
        self.attestation
    }

    /// When the owner observed it, in Unix milliseconds.
    pub fn observed_at_unix_ms(&self) -> u64 {
        self.observed_at_unix_ms
    }

    /// The age after which a reader marks it stale; `None` for a record
    /// whose age is not staleness.
    pub fn stale_after_ms(&self) -> Option<u64> {
        self.stale_after_ms
    }

    /// How much the facts cover.
    pub fn coverage(&self) -> &ProjectionCoverage {
        &self.coverage
    }

    /// The actions offered, in the owner's order.
    pub fn actions(&self) -> &[ActionStanding] {
        &self.actions
    }

    /// Whether a reader at `now_unix_ms` marks the fact stale: past its
    /// bound, or covered as `source_stale`. A fact with no bound is stale
    /// only by its coverage. A clock behind the observation is not stale.
    pub fn is_stale(&self, now_unix_ms: u64) -> bool {
        self.coverage.reason == Some(ProjectionReason::SourceStale)
            || self
                .stale_after_ms
                .is_some_and(|bound| now_unix_ms.saturating_sub(self.observed_at_unix_ms) > bound)
    }

    /// The facts of a GraphLake derived read, which keeps its own wire
    /// (VIBE-3861 section 4's mapping). The source is the owner's name with
    /// `<product revision>@<projection seal digest>` as its revision (the
    /// read token is longer than a revision may be); the observation is the
    /// seal's time, or `read_at_unix_ms` when the seal has none; complete and
    /// partial map to themselves (a partial's reason is `source_unreachable`
    /// when a source could not be read, else `source_stale`: the projection
    /// is behind its source); a refusal for authority is
    /// `none` / `not_authorized`, any other refusal or an unavailable
    /// product `none` / `source_unreachable`. A derived read offers no
    /// action and has no staleness bound of its own.
    pub fn from_derived_read<R>(
        read: &DerivedReadResult<R>,
        owner: Name,
        read_at_unix_ms: u64,
    ) -> Result<Self, ProjectionFactsError> {
        let revision = match &read.read_basis {
            Some(basis) => Id::new(&format!(
                "{}@{}",
                read.product_revision,
                basis.projection_seal_ref.as_str()
            ))
            .map_err(|_| invalid("seal reference"))?,
            None => Id::new(&format!("{}@none", read.product_revision))
                .map_err(|_| invalid("product revision"))?,
        };
        let observed = read
            .read_basis
            .as_ref()
            .and_then(|basis| basis.sealed_at_unix_ms)
            .unwrap_or(read_at_unix_ms);
        let coverage = match read.status {
            ReadStatus::Complete => ProjectionCoverage {
                state: CoverageState::Complete,
                reason: None,
            },
            ReadStatus::Partial => {
                let unreachable = read
                    .source_coverage
                    .iter()
                    .any(|source| source.gap == Some(CoverageGap::SourceUnavailable));
                ProjectionCoverage {
                    state: CoverageState::Partial,
                    reason: Some(if unreachable {
                        ProjectionReason::SourceUnreachable
                    } else {
                        ProjectionReason::SourceStale
                    }),
                }
            }
            ReadStatus::Refused if read.reason == Some(ReadStatusReason::Unauthorized) => {
                ProjectionCoverage {
                    state: CoverageState::None,
                    reason: Some(ProjectionReason::NotAuthorized),
                }
            }
            ReadStatus::Refused | ReadStatus::Unavailable => ProjectionCoverage {
                state: CoverageState::None,
                reason: Some(ProjectionReason::SourceUnreachable),
            },
        };
        Self::new(
            ProjectionSource { owner, revision },
            Attestation::OwnerRecord,
            observed,
            None,
            coverage,
            Vec::new(),
        )
    }

    /// The facts of one Operations reading, which keeps its wire (pinned to
    /// the design system's `OperationsReading`). The caller names the source
    /// the reading came from. The observation is the owner's
    /// `observed_at_unix_ms`, or the document's `read_at_unix_ms` when the
    /// owner gave none. A value is complete, and a stale value
    /// (`stale_age_ms` set) partial / `source_stale`, its value kept; a
    /// partial sum (beside `not_measured` only) is partial / `not_measured`.
    /// An absent reading covers nothing: `not_served` is
    /// `unsupported_in_build`; `refused`, `not_visible` and
    /// `access_not_verified` are `not_authorized`; `over_bound` and
    /// `not_measured` keep their own word, because the source answered; and
    /// `no_source`, `no_reading` and `unreadable` are `source_unreachable`. A
    /// reading offers no action.
    pub fn from_operations_reading(
        reading: &Reading,
        source: ProjectionSource,
        read_at_unix_ms: u64,
    ) -> Result<Self, ProjectionFactsError> {
        let coverage = match &reading.outcome {
            Outcome::Value(_) if reading.stale_age_ms.is_some() => ProjectionCoverage {
                state: CoverageState::Partial,
                reason: Some(ProjectionReason::SourceStale),
            },
            Outcome::Value(_) => ProjectionCoverage {
                state: CoverageState::Complete,
                reason: None,
            },
            Outcome::Absent(_) if reading.partial.is_some() => ProjectionCoverage {
                state: CoverageState::Partial,
                reason: Some(ProjectionReason::NotMeasured),
            },
            Outcome::Absent(absent) => ProjectionCoverage {
                state: CoverageState::None,
                reason: Some(match absent.code {
                    AbsentCode::NotServed => ProjectionReason::UnsupportedInBuild,
                    AbsentCode::Refused
                    | AbsentCode::NotVisible
                    | AbsentCode::AccessNotVerified => ProjectionReason::NotAuthorized,
                    AbsentCode::OverBound => ProjectionReason::OverBound,
                    AbsentCode::NotMeasured => ProjectionReason::NotMeasured,
                    AbsentCode::NoSource | AbsentCode::NoReading | AbsentCode::Unreadable => {
                        ProjectionReason::SourceUnreachable
                    }
                }),
            },
        };
        Self::new(
            source,
            Attestation::OwnerRecord,
            reading.observed_at_unix_ms.unwrap_or(read_at_unix_ms),
            None,
            coverage,
            Vec::new(),
        )
    }
}

/// The strict typed wire form, with the schema member.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectionFactsWire {
    schema: Name,
    source: ProjectionSource,
    attestation: Attestation,
    observed_at_unix_ms: u64,
    #[serde(
        default,
        deserialize_with = "crate::ident::present",
        skip_serializing_if = "Option::is_none"
    )]
    stale_after_ms: Option<u64>,
    coverage: ProjectionCoverage,
    actions: BoundedVec<ActionStanding, PROJECTION_ACTIONS_MAX>,
}

impl TryFrom<ProjectionFactsWire> for ProjectionFacts {
    type Error = ProjectionFactsError;

    fn try_from(wire: ProjectionFactsWire) -> Result<Self, Self::Error> {
        if wire.schema.as_str() != PROJECTION_FACTS_SCHEMA {
            return Err(invalid("schema"));
        }
        Self::new(
            wire.source,
            wire.attestation,
            wire.observed_at_unix_ms,
            wire.stale_after_ms,
            wire.coverage,
            wire.actions.into_inner(),
        )
    }
}

impl From<ProjectionFacts> for ProjectionFactsWire {
    fn from(facts: ProjectionFacts) -> Self {
        Self {
            schema: Name::new(PROJECTION_FACTS_SCHEMA).expect("bounded schema constant"),
            source: facts.source,
            attestation: facts.attestation,
            observed_at_unix_ms: facts.observed_at_unix_ms,
            stale_after_ms: facts.stale_after_ms,
            coverage: facts.coverage,
            actions: facts.actions,
        }
    }
}

/// The reason words, in their declared order: the registered vocabulary
/// (`contract_values`'s `projection.reasons`).
pub fn reason_words() -> Vec<&'static str> {
    ProjectionReason::ALL
        .iter()
        .map(|reason| reason.wire())
        .collect()
}

/// Decode one facts document. Oversized input is refused before parsing;
/// unknown members, reasons and words, a present `null`, and any broken rule
/// refuse the whole document.
pub fn decode(bytes: &[u8]) -> Result<ProjectionFacts, ProjectionFactsError> {
    if bytes.len() > PROJECTION_FACTS_MAX_BYTES {
        return Err(invalid("input byte bound"));
    }
    serde_json::from_slice(bytes).map_err(|_| invalid("parse or validation"))
}
