//! The derived-read envelope: one bounded read of a named graph product
//! (SPEC-GL GL-06 to GL-08, "Proposed facade envelope"; L23, plugins'
//! `hypervibe.graph` package).
//!
//! A tool caller sends a [`ProductCall`]: the product's typed parameters
//! and, for a later page, the continuation token. In v1 a tool caller
//! cannot set bounds or a required source cut. The host builds the
//! [`DerivedReadRequest`] with [`DerivedReadRequest::from_call`]: it fills
//! the product revision, the freshness policy (the latest seal) and its
//! policy's bounds. Identity and permissions are never request fields: the
//! host derives them from the authenticated native request.
//!
//! The bounds are registered settings ([`READ_DEADLINE_MS_KEY`],
//! [`READ_ROWS_KEY`], [`READ_PAGE_MAX_BYTES_KEY`],
//! [`READ_TRAVERSED_EDGES_KEY`], owner `graphlake`), each with a default and
//! a structural ceiling: 5 s, 1,000 rows, 1 MiB and 10,000 edges.
//! `page_max_bytes` bounds the whole serialized [`DerivedReadResult`],
//! envelope included ([`DerivedReadResult::check_encoded`]). The envelope's
//! worst case, with [`READ_COVERAGE_MAX`] coverage entries carrying 1 KiB
//! cursors and [`READ_OBLIGATIONS_MAX`] missing obligations, is at most
//! [`READ_ENVELOPE_WORST_CASE_BYTES`], so a page at the default bound always
//! has room for rows.
//!
//! A [`DerivedReadResult`] states its status (complete, partial,
//! unavailable or refused) and, unless it served rows, a typed
//! [`ReadStatusReason`]; the read basis it was served at; its source
//! coverage and missing obligations; a redaction summary; its rows or an
//! artifact reference; the row count; the result digest; its terminal
//! verification; a continuation; and a set of warnings. Results carry
//! pointers and coverage, never content.
//!
//! Rules the types carry ([`DerivedReadResult::check`]):
//!
//! - **Coverage is a typed list.** A source the read did not cover is a
//!   [`SourceCoverage`] entry with its [`CoverageGap`]. The list is empty
//!   exactly when the result is refused, so a refused caller never learns
//!   the source set. A source that reported its records of a family the
//!   read needs as lost is `source_records_lost`, for good
//!   ([`SourceCoverage::of_watermark`]).
//! - **Complete means complete.** A complete result has a read basis, a
//!   verified terminal state, a result digest, every source covered and no
//!   missing obligation. Anything less is partial, unavailable or refused.
//! - **Every non-serving status says why.** `reason` is `null` exactly when
//!   the status is complete or partial, and a refusal reason never labels an
//!   unavailable result or the reverse.
//! - **A page is not a dataset.** A result with a continuation says so with
//!   [`ReadWarning::MorePages`]. The continuation is one host-minted, sealed,
//!   opaque token. The host binds it to the read token, the product
//!   revision, the parameters and the authorization revision
//!   ([`continuation_binding`], the host's internal check, never a field the
//!   caller sees), and refuses one whose binding changed.
//! - **Unavailable and refused carry nothing.** No rows, no digest, no
//!   continuation.
//! - **Warnings are a set.** No warning is listed twice.

use serde::{Deserialize, Serialize};

use crate::graph::fact::{FactSource, Subject, sha256_digest};
use crate::graph::products::{PRODUCT_REVISION, ProductId, ProductParameters};
use crate::graph::seal::{Completeness, EngineDeployment, ReadToken, SEAL_SOURCES_MAX, Watermark};
use crate::graph::vocab::{Authority, RecordFamily};
use crate::ident::{
    BoundError, BoundedVec, Digest, Generation, ID_MAX_BYTES, Id, LIST_MAX, Opaque, PAGE_MAX_ITEMS,
    Revision, Token, is_payload_digest,
};
use crate::model::wire_enum;
use crate::ports::store::{OutboxCursor, StoreId, StoreIdentity};
use crate::refusal::RefusalCode;
use crate::tools::result::ArtifactRef;

/// The setting key of [`ReadBounds::deadline_ms`].
pub const READ_DEADLINE_MS_KEY: &str = "graph.read.deadline_ms";
/// `graph.read.deadline_ms = 5000`.
pub const READ_DEADLINE_MS_DEFAULT: u32 = 5_000;
/// The longest deadline any policy may set, in milliseconds.
pub const READ_DEADLINE_MS_CEILING: u32 = READ_DEADLINE_MS_DEFAULT;
/// The setting key of [`ReadBounds::rows`].
pub const READ_ROWS_KEY: &str = "graph.read.rows";
/// `graph.read.rows = 1000`.
pub const READ_ROWS_DEFAULT: u32 = 1_000;
/// The most rows any page may hold.
pub const READ_ROWS_CEILING: usize = 1_000;
/// The setting key of [`ReadBounds::bytes`].
pub const READ_PAGE_MAX_BYTES_KEY: &str = "graph.read.page_max_bytes";
/// `graph.read.page_max_bytes = 1048576` (1 MiB). The engine has no
/// result-byte limit, so the facade enforces this one.
pub const READ_PAGE_MAX_BYTES_DEFAULT: u64 = 1_048_576;
/// The most bytes any serialized result may take.
pub const READ_PAGE_MAX_BYTES_CEILING: u64 = READ_PAGE_MAX_BYTES_DEFAULT;
/// The setting key of [`ReadBounds::traversed_edges`].
pub const READ_TRAVERSED_EDGES_KEY: &str = "graph.read.traversed_edges";
/// `graph.read.traversed_edges = 10000`.
pub const READ_TRAVERSED_EDGES_DEFAULT: u32 = 10_000;
/// The most edges any read may traverse.
pub const READ_TRAVERSED_EDGES_CEILING: u32 = READ_TRAVERSED_EDGES_DEFAULT;
/// The owner of the `graph.read.*` settings.
pub const READ_SETTINGS_OWNER: &str = "graphlake";
/// The most source coverage entries of one result: one per sealed source.
pub const READ_COVERAGE_MAX: usize = SEAL_SOURCES_MAX;
/// The most missing obligations of one result.
pub const READ_OBLIGATIONS_MAX: usize = PAGE_MAX_ITEMS;
/// An upper bound on the serialized size of a result with no rows: every
/// list at its bound, every string at its byte bound and every number at
/// its widest. `tests/graph_read.rs` builds that envelope and measures it.
pub const READ_ENVELOPE_WORST_CASE_BYTES: u64 = 512 * 1024;
/// The media type of a result artifact holding one JSON array of rows.
pub const RESULT_MEDIA_TYPE_JSON: &str = "application/json";
/// The media type of a result artifact holding one row per line.
pub const RESULT_MEDIA_TYPE_JSONL: &str = "application/jsonl";
/// The version prefix of the result digest's canonical encoding.
pub const RESULT_DIGEST_ENCODING: &str = "hv.graph.result/1\n";
/// The version prefix of the continuation binding's canonical encoding.
pub const CONTINUATION_ENCODING: &str = "hv.graph.continuation/1\n";

wire_enum! {
    /// The memory class a read may use.
    pub enum MemoryClass {
        /// The default class of an interactive read.
        Small = "small",
        /// A larger class a host policy may allow.
        Standard = "standard",
    }
}

/// The bounds of one read. In v1 they are always the host policy's.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBounds {
    /// The deadline, in milliseconds: 1 to [`READ_DEADLINE_MS_CEILING`].
    pub deadline_ms: u32,
    /// The most rows of the page: 1 to [`READ_ROWS_CEILING`].
    pub rows: u32,
    /// The most bytes of the whole serialized result, envelope included: 1
    /// to [`READ_PAGE_MAX_BYTES_CEILING`].
    pub bytes: u64,
    /// The most edges the read may traverse: 1 to
    /// [`READ_TRAVERSED_EDGES_CEILING`].
    pub traversed_edges: u32,
    /// The memory class.
    pub memory_class: MemoryClass,
}

impl ReadBounds {
    /// The registered defaults: 5 s, 1,000 rows, 1 MiB, 10,000 edges, the
    /// small memory class.
    pub const DEFAULT: ReadBounds = ReadBounds {
        deadline_ms: READ_DEADLINE_MS_DEFAULT,
        rows: READ_ROWS_DEFAULT,
        bytes: READ_PAGE_MAX_BYTES_DEFAULT,
        traversed_edges: READ_TRAVERSED_EDGES_DEFAULT,
        memory_class: MemoryClass::Small,
    };

    /// Refuse a zero bound or one above its ceiling, never clamping it.
    pub fn check(&self) -> Result<(), ReadError> {
        let rows_ceiling = u64::try_from(READ_ROWS_CEILING).unwrap_or(u64::MAX);
        let checks: [(&'static str, u64, u64); 4] = [
            (
                "bounds.deadline_ms",
                u64::from(self.deadline_ms),
                u64::from(READ_DEADLINE_MS_CEILING),
            ),
            ("bounds.rows", u64::from(self.rows), rows_ceiling),
            ("bounds.bytes", self.bytes, READ_PAGE_MAX_BYTES_CEILING),
            (
                "bounds.traversed_edges",
                u64::from(self.traversed_edges),
                u64::from(READ_TRAVERSED_EDGES_CEILING),
            ),
        ];
        for (field, value, max) in checks {
            if !(1..=max).contains(&value) {
                return Err(ReadError::Bound {
                    field,
                    error: BoundError::OutOfRange { min: 1, max, value },
                });
            }
        }
        Ok(())
    }

    /// The narrower of these bounds and a host policy's, member by member.
    pub fn narrowest(self, policy: ReadBounds) -> ReadBounds {
        ReadBounds {
            deadline_ms: self.deadline_ms.min(policy.deadline_ms),
            rows: self.rows.min(policy.rows),
            bytes: self.bytes.min(policy.bytes),
            traversed_edges: self.traversed_edges.min(policy.traversed_edges),
            memory_class: self.memory_class.min(policy.memory_class),
        }
    }
}

impl Default for ReadBounds {
    fn default() -> Self {
        ReadBounds::DEFAULT
    }
}

wire_enum! {
    /// What a read does about freshness. Freshness is stated by cursor,
    /// never by elapsed time.
    pub enum FreshnessPolicy {
        /// Serve at the newest seal; coverage says how far it reaches.
        LatestSeal = "latest_seal",
        /// Serve only at a seal that covers the required source cut;
        /// otherwise the result is unavailable. A component is covered only
        /// when [`crate::graph::seal::ProjectionSeal::cut_coverage`] says
        /// so: a cursor the owner cannot order against the seal's is
        /// coverage unknown, reported `below_required_cut`, never covered.
        RequireCut = "require_cut",
    }
}

/// A keyset continuation: one host-minted, sealed, opaque token. The caller
/// passes it back unchanged and can read nothing from it; the host keeps the
/// position and its [`continuation_binding`] inside the seal.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Continuation(Opaque);

impl Continuation {
    /// Wrap a host-minted token.
    pub fn new(token: &str) -> Result<Self, BoundError> {
        Opaque::new(token).map(Self)
    }

    /// The token.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// What a tool caller sends: the product's parameters and, for a later
/// page, the continuation. Nothing else is the caller's to set in v1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProductCall<P> {
    /// The product's typed parameters.
    pub parameters: P,
    /// The continuation of an earlier page.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub continuation: Option<Continuation>,
}

/// One read of a named product, as the host runs it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedReadRequest {
    /// The product's typed parameters, tagged by the product's id in
    /// `product`.
    pub parameters: ProductParameters,
    /// The product revision ([`PRODUCT_REVISION`]).
    pub product_revision: u32,
    /// The source cut the read must cover, under
    /// [`FreshnessPolicy::RequireCut`]; `null` otherwise.
    #[serde(deserialize_with = "crate::ident::nullable")]
    /// Each component is a [`FactSource`]: a store incarnation and the
    /// cursor every fact up to which must be covered. A fact's source and a
    /// cut's component are the same thing, a position in one store's
    /// outbox, so they are one type.
    pub required_source_cut: Option<BoundedVec<FactSource, SEAL_SOURCES_MAX>>,
    /// The freshness policy.
    pub freshness_policy: FreshnessPolicy,
    /// The bounds.
    pub bounds: ReadBounds,
    /// The continuation of an earlier page.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub continuation: Option<Continuation>,
}

impl DerivedReadRequest {
    /// The host's request for a tool call to `product`: the call's
    /// parameters and continuation, the current product revision, the
    /// latest seal and `policy`'s bounds. Refuses parameters of another
    /// product and refused policy bounds.
    pub fn from_call<P: Into<ProductParameters>>(
        product: ProductId,
        call: ProductCall<P>,
        policy: ReadBounds,
    ) -> Result<Self, ReadError> {
        let parameters = call.parameters.into();
        if parameters.product() != product {
            return Err(ReadError::ProductMismatch);
        }
        policy.check()?;
        Ok(Self {
            parameters,
            product_revision: PRODUCT_REVISION,
            required_source_cut: None,
            freshness_policy: FreshnessPolicy::LatestSeal,
            bounds: policy,
            continuation: call.continuation,
        })
    }

    /// The product.
    pub fn product(&self) -> ProductId {
        self.parameters.product()
    }

    /// Refuse a request whose product revision is not [`PRODUCT_REVISION`],
    /// whose freshness policy and source cut disagree, whose cut is empty,
    /// or whose bounds are refused.
    pub fn check(&self) -> Result<(), ReadError> {
        if self.product_revision != PRODUCT_REVISION {
            return Err(ReadError::ProductRevision {
                found: self.product_revision,
            });
        }
        match (self.freshness_policy, &self.required_source_cut) {
            (FreshnessPolicy::RequireCut, Some(cut)) if !cut.is_empty() => {}
            (FreshnessPolicy::LatestSeal, None) => {}
            _ => return Err(ReadError::Freshness),
        }
        self.bounds.check()
    }
}

wire_enum! {
    /// A result's status.
    pub enum ReadStatus {
        /// Every required source is covered at the read basis, the terminal
        /// state is verified, and nothing is missing.
        Complete = "complete",
        /// Rows were served, and coverage or obligations say what is
        /// missing.
        Partial = "partial",
        /// The product could not be served.
        Unavailable = "unavailable",
        /// The request was refused.
        Refused = "refused",
    }
}

wire_enum! {
    /// Why a result is refused or unavailable.
    pub enum ReadStatusReason {
        /// Refused: the caller is not authorized. §8
        /// `authority_forbidden`; do not resend without new authority.
        Unauthorized = "graph_read_not_granted",
        /// Refused: the request does not decode or check. §8
        /// `profile_unqualified`; fix the request.
        Malformed = "graph_request_malformed",
        /// Refused: the continuation's binding no longer holds. §8
        /// `revision_conflict`; restart at a new cut, without the
        /// continuation.
        StaleContinuation = "stale_continuation",
        /// Refused: the product revision is not served. §8
        /// `profile_unqualified`; fix the request.
        ProductRevision = "product_revision",
        /// Refused: the bounds are refused. §8 `profile_unqualified`; fix
        /// the request.
        Bounds = "bounds",
        /// Unavailable: no seal covers what the request needs. §8
        /// `authority_unavailable`; retry later.
        NoQualifyingSeal = "no_qualifying_seal",
        /// Unavailable: the engine cannot be reached. §8
        /// `authority_unavailable`; retry later.
        EngineUnavailable = "engine_unavailable",
        /// Unavailable: the caller's read grants cannot be checked now, so
        /// nothing was read or disclosed. §8 `authority_unavailable`; retry
        /// later. An outage of the grant view, never a denial: a denial is
        /// `graph_read_not_granted`.
        GrantUnavailable = "graph_grant_unavailable",
        /// Unavailable: the engine answered and refused this read. §8
        /// `profile_unqualified`: the same request fails the same way. A
        /// fault of this installation's graph client or store, not of the
        /// request and not of reachability; never retry.
        EngineRefused = "engine_refused",
        /// Unavailable: the deadline was reached before any row. §8
        /// `capacity_wait`; retry later.
        DeadlineReached = "deadline_reached",
        /// Unavailable: the byte bound was reached before any row. §8
        /// `profile_unqualified`: a v1 caller cannot change the bounds, so
        /// the same request fails the same way.
        BytesReached = "bytes_reached",
    }
}

impl ReadStatusReason {
    /// The contracts §8 refusal class of this reason
    /// ([`RefusalCode`], whose [`RefusalCode::retryable`] says whether the
    /// same request may be sent again). The mapping is integration's
    /// (registry §8); each word's docs give the finer hint.
    pub fn class(self) -> RefusalCode {
        match self {
            ReadStatusReason::Unauthorized => RefusalCode::AuthorityForbidden,
            ReadStatusReason::Malformed
            | ReadStatusReason::ProductRevision
            | ReadStatusReason::Bounds
            | ReadStatusReason::BytesReached
            | ReadStatusReason::EngineRefused => RefusalCode::ProfileUnqualified,
            ReadStatusReason::StaleContinuation => RefusalCode::RevisionConflict,
            ReadStatusReason::NoQualifyingSeal
            | ReadStatusReason::EngineUnavailable
            | ReadStatusReason::GrantUnavailable => RefusalCode::AuthorityUnavailable,
            ReadStatusReason::DeadlineReached => RefusalCode::CapacityWait,
        }
    }

    /// The status this reason explains: refused or unavailable.
    pub fn status(self) -> ReadStatus {
        match self {
            ReadStatusReason::Unauthorized
            | ReadStatusReason::Malformed
            | ReadStatusReason::StaleContinuation
            | ReadStatusReason::ProductRevision
            | ReadStatusReason::Bounds => ReadStatus::Refused,
            ReadStatusReason::NoQualifyingSeal
            | ReadStatusReason::EngineUnavailable
            | ReadStatusReason::GrantUnavailable
            | ReadStatusReason::DeadlineReached
            | ReadStatusReason::BytesReached
            | ReadStatusReason::EngineRefused => ReadStatus::Unavailable,
        }
    }
}

/// The exact basis a result was served at.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBasis {
    /// The engine deployment.
    pub deployment: EngineDeployment,
    /// The read token the query executed at.
    pub read_token: ReadToken,
    /// The purge generation at that token.
    pub purge_generation: Generation,
    /// The authorization revision the read was authorized under.
    pub authorization_revision: Revision,
    /// The digest of the [`crate::graph::seal::ProjectionSeal`] the coverage
    /// comes from.
    pub projection_seal_ref: Digest,
    /// When that seal was written, in Unix milliseconds
    /// ([`crate::graph::seal::ProjectionSeal::sealed_at_unix_ms`], copied):
    /// the read point's age is the reader's clock less this. Absent when the
    /// seal has no time: never `null` and never 0. Shown, never decided on.
    #[serde(
        default,
        deserialize_with = "crate::graph::seal::present_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub sealed_at_unix_ms: Option<u64>,
}

wire_enum! {
    /// How far a source is covered.
    pub enum CoverageState {
        /// Every fact up to `through` is covered.
        Covered = "covered",
        /// Facts up to `through` were read, with a gap below it.
        Gapped = "gapped",
        /// The source is not covered.
        NotCovered = "not_covered",
    }
}

wire_enum! {
    /// Why a source is not fully covered.
    pub enum CoverageGap {
        /// The source has not been projected yet.
        NotProjected = "not_projected",
        /// Facts below the cursor were quarantined.
        Quarantined = "quarantined",
        /// The source could not be read.
        SourceUnavailable = "source_unavailable",
        /// The owner has not produced this record family yet.
        NotYetProduced = "not_yet_produced",
        /// The seal does not reach the required cut.
        BelowRequiredCut = "below_required_cut",
        /// A purge after the seal invalidated it for this source.
        Purged = "purged",
        /// The source reported that its records of a family the read needs
        /// are gone (`feed.gap.recorded`). The loss is permanent: no later
        /// projection covers those records.
        SourceRecordsLost = "source_records_lost",
    }
}

/// The store id of the retained-context store (decision A63: a store of its
/// own under the service's writer, with its own incarnation, owner epoch and
/// outbox). It is a second store of the authority `service`, so a read that
/// needs it names it by this id beside the authority.
pub const CONTEXT_STORE_ID: &str = "ctx";

/// One source's coverage. A source the read did not cover is an entry
/// whose state is not `covered`, with its gap; it is never omitted.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCoverage {
    /// The source's authority.
    pub authority: Authority,
    /// The source store instance; `null` when no instance is known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub store: Option<StoreIdentity>,
    /// The id of a store the read needs by name and no source of the
    /// install carries, so no instance is known and `store` is `null`: for
    /// example the context store ([`CONTEXT_STORE_ID`]) before anything
    /// writes it. It tells that entry from an uncovered store of the same
    /// authority. `null` in every other entry; an entry never has both.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub store_id: Option<StoreId>,
    /// The cursor coverage reaches; `null` when none.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub through: Option<OutboxCursor>,
    /// The state.
    pub state: CoverageState,
    /// Why the source is not fully covered; `null` exactly when covered.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub gap: Option<CoverageGap>,
}

impl SourceCoverage {
    /// The coverage a seal's watermark gives a read of `families`, the
    /// record families the read needs from that source:
    ///
    /// - `snapshot_complete` and `tail_through` are covered;
    /// - `gapped` is gapped, `quarantined`;
    /// - `snapshot_in_progress` and `not_started` are not covered,
    ///   `not_projected`;
    /// - `unavailable` is not covered, `source_unavailable`.
    ///
    /// When the watermark lists one of `families` as lost, the gap is
    /// `source_records_lost` instead, and a covered source is gapped: the
    /// loss is permanent, so it outranks every other reason. A lost family
    /// the read does not need changes nothing. The entry is consistent when
    /// the seal is ([`crate::graph::seal::ProjectionSeal::check`]).
    pub fn of_watermark(mark: &Watermark, families: &[RecordFamily]) -> SourceCoverage {
        let (mut state, mut gap) = match mark.completeness {
            Completeness::SnapshotComplete | Completeness::TailThrough => {
                (CoverageState::Covered, None)
            }
            Completeness::Gapped => (CoverageState::Gapped, Some(CoverageGap::Quarantined)),
            Completeness::SnapshotInProgress | Completeness::NotStarted => {
                (CoverageState::NotCovered, Some(CoverageGap::NotProjected))
            }
            Completeness::Unavailable => (
                CoverageState::NotCovered,
                Some(CoverageGap::SourceUnavailable),
            ),
        };
        if mark.lost_any(families) {
            gap = Some(CoverageGap::SourceRecordsLost);
            if state == CoverageState::Covered {
                state = CoverageState::Gapped;
            }
        }
        SourceCoverage {
            authority: mark.authority,
            store: mark.store.clone(),
            store_id: None,
            through: mark.cursor.clone(),
            state,
            gap,
        }
    }

    fn check(&self) -> Result<(), ReadError> {
        let consistent = match self.state {
            CoverageState::Covered => {
                self.gap.is_none() && self.store.is_some() && self.through.is_some()
            }
            CoverageState::Gapped => {
                self.gap.is_some() && self.store.is_some() && self.through.is_some()
            }
            CoverageState::NotCovered => self.gap.is_some(),
        };
        // A store named by its id alone is one whose instance is unknown:
        // it is never covered and never beside an instance.
        let named = self.store_id.is_none()
            || (self.store.is_none() && self.state == CoverageState::NotCovered);
        if consistent && named {
            Ok(())
        } else {
            Err(inconsistent("a coverage entry contradicts its state"))
        }
    }
}

wire_enum! {
    /// Why a dependency of the result is missing.
    pub enum ObligationReason {
        /// A ref names a target the graph has not received yet.
        UnresolvedTarget = "unresolved_target",
        /// The fact that would satisfy it was quarantined.
        Quarantined = "quarantined",
        /// The owner has not produced it yet.
        NotYetProduced = "not_yet_produced",
    }
}

/// One missing dependency: the result cannot claim full lineage or a
/// complete total while it is missing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MissingObligation {
    /// The record family that is missing.
    pub family: RecordFamily,
    /// The missing subject, when it is known.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub subject: Option<Subject>,
    /// Why.
    pub reason: ObligationReason,
}

wire_enum! {
    /// Whether the facade withheld anything. It says no more than that, so
    /// a redaction never discloses a count of hidden facts.
    pub enum RedactionSummary {
        /// Nothing was withheld.
        None = "none",
        /// Something was withheld under the caller's grants.
        Applied = "applied",
    }
}

/// A page's rows, inline or as a staged artifact
/// ([`crate::tools::result::ArtifactRef`], whose media type is
/// [`RESULT_MEDIA_TYPE_JSON`] or [`RESULT_MEDIA_TYPE_JSONL`]).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case", deny_unknown_fields)]
pub enum RowsOrArtifact<R> {
    /// The rows, inline.
    Inline {
        /// The rows.
        rows: BoundedVec<R, READ_ROWS_CEILING>,
    },
    /// The rows, staged as an artifact.
    Artifact {
        /// The artifact.
        artifact: ArtifactRef,
    },
}

wire_enum! {
    /// Whether the facade verified the read's terminal state (SPEC-GL
    /// GL-07: terminal status, row count, schema, digest and read basis).
    pub enum TerminalVerification {
        /// Verified.
        Verified = "verified",
        /// Not verified: a provisional preview, never authoritative
        /// evidence.
        Provisional = "provisional",
        /// Verification failed.
        Failed = "failed",
    }
}

wire_enum! {
    /// A warning about a result.
    pub enum ReadWarning {
        /// The host narrowed the bounds.
        BoundsNarrowed = "bounds_narrowed",
        /// More pages remain: the page is complete for its window, not a
        /// complete dataset.
        MorePages = "more_pages",
        /// A ranked search stopped at its top-k.
        TopKBounded = "top_k_bounded",
        /// A traversal stopped at its edge bound.
        TraversalBounded = "traversal_bounded",
    }
}

/// The result of one derived read, generic over the product's row type.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedReadResult<R> {
    /// The host's request id.
    pub request_id: Id,
    /// The product revision served.
    pub product_revision: u32,
    /// The status.
    pub status: ReadStatus,
    /// Why the result is refused or unavailable; `null` exactly when it is
    /// complete or partial.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub reason: Option<ReadStatusReason>,
    /// The read basis; `null` only when unavailable or refused.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub read_basis: Option<ReadBasis>,
    /// Every required source's coverage; empty exactly when refused.
    pub source_coverage: BoundedVec<SourceCoverage, READ_COVERAGE_MAX>,
    /// The missing dependencies.
    pub missing_obligations: BoundedVec<MissingObligation, READ_OBLIGATIONS_MAX>,
    /// Whether anything was withheld.
    pub redaction_summary: RedactionSummary,
    /// The rows, or the artifact holding them.
    pub rows_or_artifact: RowsOrArtifact<R>,
    /// How many rows the page holds.
    pub row_count: u32,
    /// [`result_digest`] of the rows; `null` only when unavailable or
    /// refused.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub result_digest: Option<Digest>,
    /// The terminal verification.
    pub terminal_verification: TerminalVerification,
    /// The continuation to the next page.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub continuation: Option<Continuation>,
    /// The warnings, each at most once.
    pub warnings: BoundedVec<ReadWarning, LIST_MAX>,
}

fn inconsistent(reason: &'static str) -> ReadError {
    ReadError::Inconsistent { reason }
}

fn check_artifact(artifact: &ArtifactRef) -> Result<(), ReadError> {
    if Token::<ID_MAX_BYTES>::new(&artifact.id).is_err() {
        return Err(inconsistent("the artifact id is not a bounded id"));
    }
    if !is_payload_digest(&artifact.digest) {
        return Err(inconsistent("the artifact digest is not a payload digest"));
    }
    if artifact.bytes > READ_PAGE_MAX_BYTES_CEILING {
        return Err(inconsistent("the artifact is larger than a page"));
    }
    if artifact.media_type != RESULT_MEDIA_TYPE_JSON
        && artifact.media_type != RESULT_MEDIA_TYPE_JSONL
    {
        return Err(inconsistent("the artifact media type is not JSON or JSONL"));
    }
    Ok(())
}

impl<R: Serialize> DerivedReadResult<R> {
    /// Refuse a result that contradicts the rules in the module docs.
    pub fn check(&self) -> Result<(), ReadError> {
        let refused = self.status == ReadStatus::Refused;
        if self.source_coverage.is_empty() != refused {
            return Err(if refused {
                inconsistent("a refused result discloses its sources")
            } else {
                ReadError::NoCoverage
            });
        }
        for coverage in &self.source_coverage {
            coverage.check()?;
        }
        let serving = matches!(self.status, ReadStatus::Complete | ReadStatus::Partial);
        match self.reason {
            None if serving => {}
            Some(reason) if !serving && reason.status() == self.status => {}
            _ => {
                return Err(inconsistent(
                    "reason is null exactly when rows are served, and names the status",
                ));
            }
        }
        for (index, warning) in self.warnings.iter().enumerate() {
            if self.warnings[..index].contains(warning) {
                return Err(inconsistent("a warning is listed twice"));
            }
        }
        match &self.rows_or_artifact {
            RowsOrArtifact::Inline { rows } => {
                if u64::try_from(rows.len()).unwrap_or(u64::MAX) != u64::from(self.row_count) {
                    return Err(inconsistent("row_count is not the number of rows"));
                }
                if let Some(digest) = &self.result_digest
                    && *digest != result_digest(rows.as_slice())
                {
                    return Err(inconsistent("result_digest is not the digest of the rows"));
                }
            }
            RowsOrArtifact::Artifact { artifact } => check_artifact(artifact)?,
        }
        if self.continuation.is_some() && !self.warnings.contains(&ReadWarning::MorePages) {
            return Err(inconsistent(
                "a continuation without the more_pages warning",
            ));
        }
        match self.status {
            ReadStatus::Complete => {
                let covered = self
                    .source_coverage
                    .iter()
                    .all(|coverage| coverage.state == CoverageState::Covered);
                if self.read_basis.is_none()
                    || self.result_digest.is_none()
                    || self.terminal_verification != TerminalVerification::Verified
                    || !covered
                    || !self.missing_obligations.is_empty()
                {
                    return Err(inconsistent(
                        "a complete result without full coverage, a verified terminal state, a basis and a digest",
                    ));
                }
            }
            ReadStatus::Partial => {
                if self.read_basis.is_none() || self.result_digest.is_none() {
                    return Err(inconsistent(
                        "a partial result without a basis and a digest",
                    ));
                }
            }
            ReadStatus::Unavailable | ReadStatus::Refused => {
                let empty = match &self.rows_or_artifact {
                    RowsOrArtifact::Inline { rows } => rows.is_empty(),
                    RowsOrArtifact::Artifact { .. } => false,
                };
                if !empty
                    || self.row_count != 0
                    || self.result_digest.is_some()
                    || self.continuation.is_some()
                {
                    return Err(inconsistent(
                        "an unavailable or refused result carries rows, a digest or a continuation",
                    ));
                }
            }
        }
        Ok(())
    }

    /// [`DerivedReadResult::check`] the result, then refuse it when its
    /// compact JSON, envelope included, is larger than `bounds.bytes`.
    /// Answers the encoded size.
    pub fn check_encoded(&self, bounds: &ReadBounds) -> Result<u64, ReadError> {
        self.check()?;
        let len = serde_json::to_vec(self)
            .map(|bytes| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .map_err(|_| inconsistent("the result does not encode"))?;
        if len > bounds.bytes {
            return Err(ReadError::Bound {
                field: "bounds.bytes",
                error: BoundError::OutOfRange {
                    min: 0,
                    max: bounds.bytes,
                    value: len,
                },
            });
        }
        Ok(len)
    }
}

/// The digest of a page's rows: `sha256:` and the hex SHA-256 of
/// [`RESULT_DIGEST_ENCODING`] followed by the rows' compact JSON array.
pub fn result_digest<R: Serialize>(rows: &[R]) -> Digest {
    let mut bytes = RESULT_DIGEST_ENCODING.as_bytes().to_vec();
    match serde_json::to_vec(rows) {
        Ok(json) => bytes.extend_from_slice(&json),
        Err(error) => unreachable!("typed rows always encode: {error}"),
    }
    sha256_digest(&bytes)
}

/// What a continuation is bound to, in canonical order.
#[derive(Serialize)]
struct ContinuationBinding<'a> {
    read_token: &'a ReadToken,
    product_revision: u32,
    parameters: &'a ProductParameters,
    authorization_revision: Revision,
}

/// The host's internal binding of a continuation: `sha256:` and the hex
/// SHA-256 of [`CONTINUATION_ENCODING`] followed by the compact JSON of the
/// read token, product revision, parameters (product included) and
/// authorization revision. The host seals it into the continuation token it
/// mints, and refuses a returned token whose binding no longer matches the
/// request; the caller never sees it.
pub fn continuation_binding(
    read_token: &ReadToken,
    product_revision: u32,
    parameters: &ProductParameters,
    authorization_revision: Revision,
) -> Digest {
    let binding = ContinuationBinding {
        read_token,
        product_revision,
        parameters,
        authorization_revision,
    };
    let mut bytes = CONTINUATION_ENCODING.as_bytes().to_vec();
    match serde_json::to_vec(&binding) {
        Ok(json) => bytes.extend_from_slice(&json),
        Err(error) => unreachable!("a continuation binding always encodes: {error}"),
    }
    sha256_digest(&bytes)
}

/// Why a request or a result was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ReadError {
    /// A value is outside its bound.
    #[error("derived read: {field}: {error}")]
    Bound {
        /// The field.
        field: &'static str,
        /// The bound it broke.
        error: BoundError,
    },
    /// The parameters name another product than the call.
    #[error("derived read: the parameters name another product")]
    ProductMismatch,
    /// The product revision is not [`PRODUCT_REVISION`].
    #[error("derived read: product revision {found}, expected {expected}", expected = PRODUCT_REVISION)]
    ProductRevision {
        /// The revision it names.
        found: u32,
    },
    /// The freshness policy and the source cut disagree.
    #[error("derived read: require_cut needs a non-empty source cut, and latest_seal takes none")]
    Freshness,
    /// A served result with no coverage entry.
    #[error("derived read: a served or unavailable result states no source coverage")]
    NoCoverage,
    /// A result that contradicts itself.
    #[error("derived read: {reason}")]
    Inconsistent {
        /// What is wrong.
        reason: &'static str,
    },
}
