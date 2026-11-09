//! The derived-read envelope: one bounded read of a named graph product
//! (SPEC-GL GL-06 to GL-08, "Proposed facade envelope"; L23, plugins'
//! `hypervibe.graph` package).
//!
//! A [`DerivedReadRequest`] names a product, its revision and typed
//! parameters, an optional required source cut with its freshness policy,
//! bounds and an optional continuation. Identity and permissions are not
//! request fields: the host derives them from the authenticated native
//! request. The host's effective bounds are the narrower of the request's
//! and its policy's ([`ReadBounds::narrowest`]); the defaults and the
//! maxima are a 5 s deadline, 1,000 rows and 1 MiB per page.
//!
//! A [`DerivedReadResult`] states its status (complete, partial,
//! unavailable or refused), the read basis it was served at, its source
//! coverage and missing obligations, a redaction summary, its rows or an
//! artifact reference, the row count, the result digest, its terminal
//! verification, a continuation and warnings. Results carry pointers and
//! coverage, never content.
//!
//! Rules the types carry ([`DerivedReadResult::check`]):
//!
//! - **Coverage is never an empty list.** A source the read did not cover is
//!   a typed [`SourceCoverage`] entry with its [`CoverageGap`].
//! - **Complete means complete.** A complete result has a read basis, a
//!   verified terminal state, a result digest, every source covered and no
//!   missing obligation. Anything less is partial, unavailable or refused.
//! - **A page is not a dataset.** A result with a continuation says so with
//!   [`ReadWarning::MorePages`]; the continuation is bound to the read
//!   token, the product revision, the parameters and the authorization
//!   revision ([`continuation_binding`]), and a changed one is refused.
//! - **Unavailable and refused carry nothing.** No rows, no digest, no
//!   continuation.

use serde::{Deserialize, Serialize};

use crate::graph::fact::{Subject, sha256_digest};
use crate::graph::products::{PRODUCT_REVISION, ProductId, ProductParameters};
use crate::graph::seal::{EngineDeployment, ReadToken, SEAL_SOURCES_MAX};
use crate::graph::vocab::{Authority, RecordFamily};
use crate::ident::{
    BoundError, BoundedVec, Digest, Generation, Id, LIST_MAX, Opaque, PAGE_MAX_ITEMS, Revision,
};
use crate::model::wire_enum;
use crate::ports::store::{OutboxCursor, StoreIdentity};

/// The longest deadline of one read, in milliseconds, and the default.
pub const READ_DEADLINE_MS_MAX: u32 = 5_000;
/// The most rows of one page, and the default.
pub const READ_ROWS_MAX: usize = 1_000;
/// The most bytes of one page, and the default: 1 MiB. The engine has no
/// result-byte limit, so the facade enforces this one.
pub const READ_BYTES_MAX: u64 = 1_048_576;
/// The most edges one read may traverse, and the default.
pub const READ_EDGES_MAX: u32 = 10_000;
/// The most source coverage entries of one result.
pub const READ_COVERAGE_MAX: usize = SEAL_SOURCES_MAX;
/// The most missing obligations of one result.
pub const READ_OBLIGATIONS_MAX: usize = PAGE_MAX_ITEMS;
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

/// The bounds of one read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadBounds {
    /// The deadline, in milliseconds: 1 to [`READ_DEADLINE_MS_MAX`].
    pub deadline_ms: u32,
    /// The most rows of the page: 1 to [`READ_ROWS_MAX`].
    pub rows: u32,
    /// The most bytes of the page: 1 to [`READ_BYTES_MAX`].
    pub bytes: u64,
    /// The most edges the read may traverse: 1 to [`READ_EDGES_MAX`].
    pub traversed_edges: u32,
    /// The memory class.
    pub memory_class: MemoryClass,
}

impl ReadBounds {
    /// The default bounds: 5 s, 1,000 rows, 1 MiB, [`READ_EDGES_MAX`] edges,
    /// the small memory class.
    pub const DEFAULT: ReadBounds = ReadBounds {
        deadline_ms: READ_DEADLINE_MS_MAX,
        rows: 1_000,
        bytes: READ_BYTES_MAX,
        traversed_edges: READ_EDGES_MAX,
        memory_class: MemoryClass::Small,
    };

    /// Refuse a zero bound or one above its maximum, never clamping it.
    pub fn check(&self) -> Result<(), ReadError> {
        let rows_max = u64::try_from(READ_ROWS_MAX).unwrap_or(u64::MAX);
        let checks: [(&'static str, u64, u64); 4] = [
            (
                "bounds.deadline_ms",
                u64::from(self.deadline_ms),
                u64::from(READ_DEADLINE_MS_MAX),
            ),
            ("bounds.rows", u64::from(self.rows), rows_max),
            ("bounds.bytes", self.bytes, READ_BYTES_MAX),
            (
                "bounds.traversed_edges",
                u64::from(self.traversed_edges),
                u64::from(READ_EDGES_MAX),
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

/// One component of a required source cut: a store incarnation and the
/// cursor the read must cover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceCut {
    /// The store instance.
    pub store: StoreIdentity,
    /// The cursor every fact up to which must be covered.
    pub cursor: OutboxCursor,
}

wire_enum! {
    /// What a read does about freshness. Freshness is stated by cursor,
    /// never by elapsed time.
    pub enum FreshnessPolicy {
        /// Serve at the newest seal; coverage says how far it reaches.
        LatestSeal = "latest_seal",
        /// Serve only at a seal that covers the required source cut;
        /// otherwise the result is unavailable.
        RequireCut = "require_cut",
    }
}

/// A keyset continuation. Its `binding` is [`continuation_binding`] of the
/// page it continues; a host refuses a continuation whose binding does not
/// match the next request's.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Continuation {
    /// The keyset position, opaque.
    pub key: Opaque,
    /// What the continuation is bound to.
    pub binding: Digest,
}

/// One read of a named product.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DerivedReadRequest {
    /// The product.
    pub product: ProductId,
    /// The product revision ([`PRODUCT_REVISION`]).
    pub product_revision: u32,
    /// The product's typed parameters; their product must be `product`.
    pub parameters: ProductParameters,
    /// The source cut the read must cover, under
    /// [`FreshnessPolicy::RequireCut`]; `null` otherwise.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub required_source_cut: Option<BoundedVec<SourceCut, SEAL_SOURCES_MAX>>,
    /// The freshness policy.
    pub freshness_policy: FreshnessPolicy,
    /// The bounds.
    pub bounds: ReadBounds,
    /// The continuation of an earlier page.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub continuation: Option<Continuation>,
}

impl DerivedReadRequest {
    /// A first-page request for `parameters` at the newest seal, with the
    /// default bounds.
    pub fn new(parameters: ProductParameters) -> Self {
        Self {
            product: parameters.product(),
            product_revision: PRODUCT_REVISION,
            parameters,
            required_source_cut: None,
            freshness_policy: FreshnessPolicy::LatestSeal,
            bounds: ReadBounds::DEFAULT,
            continuation: None,
        }
    }

    /// Refuse a request whose parameters name another product, whose
    /// product revision is not [`PRODUCT_REVISION`], whose freshness policy
    /// and source cut disagree, whose cut is empty, or whose bounds or
    /// parameters are refused.
    pub fn check(&self) -> Result<(), ReadError> {
        if self.parameters.product() != self.product {
            return Err(ReadError::ProductMismatch);
        }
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
        self.bounds.check()?;
        self.parameters.check()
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
        /// The product could not be served (no qualifying seal, the engine
        /// unreachable, a bound reached before any row).
        Unavailable = "unavailable",
        /// The request was refused (not authorized, malformed, a stale
        /// continuation).
        Refused = "refused",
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
    }
}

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
        if consistent {
            Ok(())
        } else {
            Err(ReadError::Inconsistent {
                reason: "a coverage entry contradicts its state",
            })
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

/// A staged result artifact, for a page served by reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactRef {
    /// The artifact's digest.
    pub digest: Digest,
    /// Its size in bytes, at most [`READ_BYTES_MAX`].
    pub bytes: u64,
}

/// A page's rows, inline or by artifact reference.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "form", rename_all = "snake_case", deny_unknown_fields)]
pub enum RowsOrArtifact<R> {
    /// The rows, inline.
    Inline {
        /// The rows.
        rows: BoundedVec<R, READ_ROWS_MAX>,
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
        /// The host narrowed the request's bounds.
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
    /// The read basis; `null` only when unavailable or refused.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub read_basis: Option<ReadBasis>,
    /// Every required source's coverage; never empty.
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
    /// The warnings.
    pub warnings: BoundedVec<ReadWarning, LIST_MAX>,
}

impl<R: Serialize> DerivedReadResult<R> {
    /// Refuse a result that contradicts the rules in the module docs.
    pub fn check(&self) -> Result<(), ReadError> {
        if self.source_coverage.is_empty() {
            return Err(ReadError::NoCoverage);
        }
        for coverage in &self.source_coverage {
            coverage.check()?;
        }
        if let RowsOrArtifact::Inline { rows } = &self.rows_or_artifact {
            if u64::try_from(rows.len()).unwrap_or(u64::MAX) != u64::from(self.row_count) {
                return Err(ReadError::Inconsistent {
                    reason: "row_count is not the number of rows",
                });
            }
            if let Some(digest) = &self.result_digest
                && *digest != result_digest(rows.as_slice())
            {
                return Err(ReadError::Inconsistent {
                    reason: "result_digest is not the digest of the rows",
                });
            }
        }
        if let RowsOrArtifact::Artifact { artifact } = &self.rows_or_artifact
            && artifact.bytes > READ_BYTES_MAX
        {
            return Err(ReadError::Inconsistent {
                reason: "the artifact is larger than a page",
            });
        }
        if self.continuation.is_some() && !self.warnings.contains(&ReadWarning::MorePages) {
            return Err(ReadError::Inconsistent {
                reason: "a continuation without the more_pages warning",
            });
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
                    return Err(ReadError::Inconsistent {
                        reason: "a complete result without full coverage, a verified terminal state, a basis and a digest",
                    });
                }
            }
            ReadStatus::Partial => {
                if self.read_basis.is_none() || self.result_digest.is_none() {
                    return Err(ReadError::Inconsistent {
                        reason: "a partial result without a basis and a digest",
                    });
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
                    return Err(ReadError::Inconsistent {
                        reason: "an unavailable or refused result carries rows, a digest or a continuation",
                    });
                }
            }
        }
        Ok(())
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
    product: ProductId,
    product_revision: u32,
    parameters: &'a ProductParameters,
    authorization_revision: Revision,
}

/// The binding of a continuation: `sha256:` and the hex SHA-256 of
/// [`CONTINUATION_ENCODING`] followed by the compact JSON of the read token,
/// product, product revision, parameters and authorization revision. A
/// changed token, policy or parameter gives another binding, so the host
/// refuses the continuation and the reader restarts at a new cut.
pub fn continuation_binding(
    read_token: &ReadToken,
    product_revision: u32,
    parameters: &ProductParameters,
    authorization_revision: Revision,
) -> Digest {
    let binding = ContinuationBinding {
        read_token,
        product: parameters.product(),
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
    /// The parameters name another product than the request.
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
    /// The parameters are refused.
    #[error("derived read: parameters: {reason}")]
    Parameters {
        /// What is wrong.
        reason: &'static str,
    },
    /// A result with no coverage entry.
    #[error("derived read: a result states no source coverage")]
    NoCoverage,
    /// A result that contradicts itself.
    #[error("derived read: {reason}")]
    Inconsistent {
        /// What is wrong.
        reason: &'static str,
    },
}
