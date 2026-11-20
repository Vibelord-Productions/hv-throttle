//! The `ProjectionSeal`: the persisted evidence of what one projection
//! covers (SPEC-GL GL-06, "Read basis, completeness, and result contract").
//!
//! A graph epoch describes a graph snapshot; it does not prove that every
//! owner stream reached a revision. A seal does. It records:
//!
//! - the **access domain** it covers;
//! - a **watermark vector**: for each source store incarnation, the cursor
//!   coverage reaches, how it was reached and how complete it is
//!   ([`Watermark`]): a complete snapshot (`snapshot_complete`) is told
//!   apart from a tail read through a cursor (`tail_through`). A quiet
//!   source is never read as empty: its entry still names the cursor of its
//!   last sealed cut. A snapshot writes a checkpoint for every provider of
//!   the store; a tail cut writes only the providers it touches, and one
//!   that touches none is sealed with no engine commit. Each entry also
//!   lists the record families whose source records the store reported
//!   lost (`feed.gap.recorded`): a lost family stays listed for good,
//!   through later snapshots and incarnations, and its readers report it
//!   `source_records_lost`
//!   ([`crate::graph::read::SourceCoverage::of_watermark`]);
//! - the **provider and partition content versions** the projection
//!   committed ([`ContentVersion`]);
//! - the **projector and schema revisions**;
//! - the **engine deployment identity**, the exact **read token** the
//!   coverage was verified at, the **purge generation** and the
//!   **authorization revision**;
//! - the **time** it was written (`sealed_at_unix_ms`), by the clock the
//!   projector's host hands it, when there is one. A read basis copies it,
//!   so a reader can say how old its read point is. It is shown, never
//!   decided on: no seal choice, cut, freshness rule or refusal reads it;
//! - a **digest** over all of the above ([`ProjectionSeal::compute_digest`]),
//!   which a read basis names as its `projection_seal_ref`.
//!
//! A source the projector has never read has no store instance yet: its
//! watermark's `store` is `null`, and only `not_started` may say so.
//!
//! **Covering a required cut.** A read that requires a source cut needs
//! each component's cursor to be at or below the seal's. Cursors are
//! ordered only by their owner ([`FactFeed::cursor_order`]), so
//! [`ProjectionSeal::cut_coverage`] asks the cut's own feed. An equal
//! cursor is covered without asking; an order the owner cannot give is
//! [`CutCoverage::Unknown`], which a seal and a read basis treat as
//! "coverage unknown", never as covered.
//!
//! A purge or an access change after sealing invalidates the seal for new
//! reads: a reader compares the purge generation and authorization revision
//! it reads at with the seal's and restarts or refuses on a difference. An
//! old seal never certifies that its source versions are still visible.
//!
//! A seal may be renewed: the same coverage verified again at a later read
//! token, with no fact read and nothing committed. A renewal is a new seal
//! with its own digest; the seal it renews stays as it was.

use core::cmp::Ordering;

use serde::{Deserialize, Serialize};

use crate::graph::fact::{AccessDomain, FEED_GAP_FAMILIES_MAX, FactSource, sha256_digest};
use crate::graph::feed::FactFeed;
use crate::graph::vocab::{Authority, GRAPH_VOCAB_REVISION, RecordFamily};
use crate::ident::{BoundedVec, Digest, Generation, Id, Name, Revision, Token};
use crate::model::wire_enum;
use crate::ports::store::{OutboxCursor, RECORD_MAX_BYTES_DEFAULT, StoreId, StoreIdentity};

/// The most source store incarnations one seal names.
pub const SEAL_SOURCES_MAX: usize = 256;
/// The most providers an explicit provider set may name: GraphLake's
/// per-query provider-set bound.
pub const PROVIDER_SET_MAX: usize = 1024;
/// The most partition content versions one seal names. With
/// [`SEAL_SOURCES_MAX`] watermarks it keeps the worst-case seal under
/// [`SEAL_MAX_BYTES`].
pub const SEAL_CONTENT_VERSIONS_MAX: usize = 448;
/// The most bytes an encoded seal may take: the store's record bound
/// (`store.record_max_bytes`), so one seal is always one store record.
/// `tests/graph_feed_seal.rs` builds the worst-case seal and measures it.
pub const SEAL_MAX_BYTES: usize = RECORD_MAX_BYTES_DEFAULT;
/// The largest GraphLake read token, in bytes.
pub const READ_TOKEN_MAX_BYTES: usize = 1024;
/// The version prefix of the seal digest's canonical encoding.
pub const SEAL_DIGEST_ENCODING: &str = "hv.graph.projection-seal/1\n";

/// The largest provider content version, in bytes: GraphLake's
/// source-version limit.
pub const PROVIDER_VERSION_MAX_BYTES: usize = 1024;

/// A GraphLake read token: opaque, compared for equality only.
pub type ReadToken = Token<READ_TOKEN_MAX_BYTES>;

/// A provider partition's content version as GraphLake reports it: an
/// opaque token of at most [`PROVIDER_VERSION_MAX_BYTES`], compared for
/// equality only. A token never needs a JSON escape, so its encoded size is
/// its byte size.
pub type ProviderVersion = Token<PROVIDER_VERSION_MAX_BYTES>;

wire_enum! {
    /// How one source's coverage was reached, and how complete it is up to
    /// its cursor. A complete snapshot and a tail read through a cursor are
    /// different evidence, so they are different words
    /// ([`crate::graph::feed`]).
    pub enum Completeness {
        /// A complete snapshot, generated by the owner from its records at
        /// one read point, covers every live record as of `cursor` (the
        /// snapshot's `resume_after`), and the tail has not been read past
        /// it.
        SnapshotComplete = "snapshot_complete",
        /// Every fact up to `cursor` was read from the outbox tail, after a
        /// complete snapshot or from the first fact, and none was
        /// quarantined.
        TailThrough = "tail_through",
        /// Facts up to `cursor` were read, and at least one was quarantined:
        /// a coverage gap below the cursor.
        Gapped = "gapped",
        /// A snapshot has started and not completed: no coverage is claimed.
        SnapshotInProgress = "snapshot_in_progress",
        /// The source has not been read in this incarnation.
        NotStarted = "not_started",
        /// The source could not be read; its coverage is unknown.
        Unavailable = "unavailable",
    }
}

impl Completeness {
    /// Whether this completeness covers its cursor without a gap.
    pub fn is_covered(self) -> bool {
        matches!(
            self,
            Completeness::SnapshotComplete | Completeness::TailThrough
        )
    }
}

/// One entry of the watermark vector.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Watermark {
    /// The source's authority.
    pub authority: Authority,
    /// The source store instance; `null` when the projector has never read
    /// the source, so no incarnation or owner epoch is known. Only a
    /// `not_started` watermark may have none ([`ProjectionSeal::check`]);
    /// a placeholder incarnation is never written in its place.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub store: Option<StoreIdentity>,
    /// The cursor coverage reaches: the snapshot's `resume_after` or the
    /// last tail cursor read. `null` when no coverage is claimed.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub cursor: Option<OutboxCursor>,
    /// How the coverage up to `cursor` was reached, and how complete it is.
    pub completeness: Completeness,
    /// The record families whose source records the store reported lost
    /// (`feed.gap.recorded`), each of the watermark's authority, none twice.
    /// A loss is permanent: no later snapshot, tail or incarnation clears
    /// it. `completeness` speaks for the store's cursor; a read of a lost
    /// family is reported `source_records_lost` whatever the cursor
    /// reaches.
    pub lost_families: BoundedVec<RecordFamily, FEED_GAP_FAMILIES_MAX>,
}

impl Watermark {
    /// Whether the store lost source records of any of `families`.
    pub fn lost_any(&self, families: &[RecordFamily]) -> bool {
        self.lost_families
            .iter()
            .any(|family| families.contains(family))
    }
}

/// One provider partition's committed content version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentVersion {
    /// The provider.
    pub provider: Id,
    /// The partition.
    pub partition: Id,
    /// The content version GraphLake reported for it, opaque.
    pub version: ProviderVersion,
}

/// The GraphLake deployment a seal was verified against.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EngineDeployment {
    /// The engine's service id (`--service-id`).
    pub service_id: Id,
    /// The digest of the pinned engine artifact.
    pub engine_digest: Digest,
}

/// The persisted evidence of what a projection covers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProjectionSeal {
    /// The access domain the seal covers: a completeness claim is about one
    /// domain's providers, never a mix (lock A11, L24).
    pub domain: AccessDomain,
    /// The watermark vector: one entry per source store incarnation.
    pub watermarks: BoundedVec<Watermark, SEAL_SOURCES_MAX>,
    /// The provider partitions' content versions.
    pub content_versions: BoundedVec<ContentVersion, SEAL_CONTENT_VERSIONS_MAX>,
    /// The projector's revision.
    pub projector_revision: Name,
    /// The graph vocabulary revision the projector applied
    /// ([`GRAPH_VOCAB_REVISION`]).
    pub schema_revision: u32,
    /// The engine deployment.
    pub deployment: EngineDeployment,
    /// The read token the coverage was verified at.
    pub read_token: ReadToken,
    /// The engine's purge generation at that token.
    pub purge_generation: Generation,
    /// The authorization revision the projection was published under.
    pub authorization_revision: Revision,
    /// When the projector wrote this seal, in Unix milliseconds, by the
    /// clock its host hands each cycle. Absent on a seal written before this
    /// member existed, and on one whose clock read 0: never `null` and never
    /// 0, and such a seal's read point has no age. Shown, never decided on:
    /// no seal choice, cut, freshness rule or refusal reads it; the
    /// watermarks and their cursors stay the only order.
    #[serde(
        default,
        deserialize_with = "present_time",
        skip_serializing_if = "Option::is_none"
    )]
    pub sealed_at_unix_ms: Option<u64>,
    /// [`ProjectionSeal::compute_digest`].
    pub digest: Digest,
}

/// Decode a time that is present: a whole number of Unix milliseconds above
/// 0. With `#[serde(default)]` an absent member is `None`; `null` and 0 are
/// refused, since a time that is not known is left out.
pub(crate) fn present_time<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let time = u64::deserialize(deserializer)?;
    if time == 0 {
        return Err(serde::de::Error::custom(
            "a time of 0 is no time: leave the member out",
        ));
    }
    Ok(Some(time))
}

/// The seal without its digest, in the field order of the wire form: the
/// digest's canonical input.
#[derive(Serialize)]
struct SealBody<'a> {
    domain: &'a AccessDomain,
    watermarks: &'a BoundedVec<Watermark, SEAL_SOURCES_MAX>,
    content_versions: &'a BoundedVec<ContentVersion, SEAL_CONTENT_VERSIONS_MAX>,
    projector_revision: &'a Name,
    schema_revision: u32,
    deployment: &'a EngineDeployment,
    read_token: &'a ReadToken,
    purge_generation: Generation,
    authorization_revision: Revision,
    #[serde(skip_serializing_if = "Option::is_none")]
    sealed_at_unix_ms: Option<u64>,
}

/// Why a seal was refused.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SealError {
    /// The seal names another vocabulary revision.
    #[error("projection seal: schema revision {found}, expected {expected}", expected = GRAPH_VOCAB_REVISION)]
    Schema {
        /// The revision it names.
        found: u32,
    },
    /// The digest is not the digest of the seal's content.
    #[error("projection seal: digest mismatch (expected {expected})")]
    Digest {
        /// The digest the content gives.
        expected: Digest,
    },
    /// Two watermarks name one store incarnation.
    #[error("projection seal: store {store_id} incarnation {incarnation} is listed twice")]
    DuplicateSource {
        /// The store.
        store_id: StoreId,
        /// The incarnation.
        incarnation: u64,
    },
    /// The encoded seal is larger than [`SEAL_MAX_BYTES`].
    #[error("projection seal: {len} bytes exceed the {max}-byte bound", max = SEAL_MAX_BYTES)]
    TooLarge {
        /// The encoded size.
        len: usize,
    },
    /// Two content versions name one provider partition.
    #[error("projection seal: provider {provider} partition {partition} is listed twice")]
    DuplicatePartition {
        /// The provider.
        provider: Id,
        /// The partition.
        partition: Id,
    },
    /// A snapshot-complete, tail-through or gapped watermark has no cursor,
    /// one that claims no coverage has one, or one other than `not_started`
    /// names no store.
    #[error(
        "projection seal: the {authority} watermark of store {} contradicts its completeness",
        .store_id.as_ref().map_or("(none)", StoreId::as_str)
    )]
    Watermark {
        /// The source's authority.
        authority: Authority,
        /// The store, when the watermark names one.
        store_id: Option<StoreId>,
    },
    /// A watermark lists a lost family of another authority, or one family
    /// twice.
    #[error("projection seal: the {authority} watermark lists lost family {family} wrongly")]
    LostFamily {
        /// The source's authority.
        authority: Authority,
        /// The family.
        family: RecordFamily,
    },
    /// The seal's time is 0: a seal with no time leaves the member out.
    #[error("projection seal: a time of 0 is no time")]
    ZeroTime,
}

/// Whether a seal covers one component of a required source cut
/// ([`ProjectionSeal::cut_coverage`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CutCoverage {
    /// Every fact up to the cut's cursor is covered: the seal's watermark
    /// for the cut's store incarnation is `snapshot_complete` or
    /// `tail_through`, and its cursor is the cut's or the owner orders it
    /// after the cut's.
    Covered,
    /// The seal does not cover the cut: it has no watermark for the cut's
    /// store incarnation, its watermark claims no complete coverage
    /// (`gapped`, `snapshot_in_progress`, `not_started` or `unavailable`),
    /// or the owner orders its cursor before the cut's.
    NotCovered,
    /// Coverage unknown: the watermark claims complete coverage, but its
    /// cursor is not the cut's and the owner cannot order the two
    /// ([`FactFeed::cursor_order`] answered `None`). It is never read as
    /// covered; a read that requires the cut reports the source
    /// `below_required_cut`.
    Unknown,
}

impl CutCoverage {
    /// Whether the cut is covered. Only [`CutCoverage::Covered`] is.
    pub fn is_covered(self) -> bool {
        self == CutCoverage::Covered
    }
}

impl ProjectionSeal {
    /// The canonical digest of the seal's content: `sha256:` and the hex
    /// SHA-256 of [`SEAL_DIGEST_ENCODING`] followed by the compact JSON of
    /// every member except `digest`, in wire order. The members hold no map
    /// and no float, so the encoding is deterministic. An absent time is left
    /// out, so a seal with no time has the digest it had before the time
    /// existed.
    pub fn compute_digest(&self) -> Digest {
        let body = SealBody {
            domain: &self.domain,
            watermarks: &self.watermarks,
            content_versions: &self.content_versions,
            projector_revision: &self.projector_revision,
            schema_revision: self.schema_revision,
            deployment: &self.deployment,
            read_token: &self.read_token,
            purge_generation: self.purge_generation,
            authorization_revision: self.authorization_revision,
            sealed_at_unix_ms: self.sealed_at_unix_ms,
        };
        let mut bytes = SEAL_DIGEST_ENCODING.as_bytes().to_vec();
        match serde_json::to_vec(&body) {
            Ok(json) => bytes.extend_from_slice(&json),
            Err(error) => unreachable!("a seal body always encodes: {error}"),
        }
        sha256_digest(&bytes)
    }

    /// [`ProjectionSeal::check`] the seal and encode it as compact JSON,
    /// refusing more than [`SEAL_MAX_BYTES`].
    pub fn encode(&self) -> Result<Vec<u8>, SealError> {
        self.check()?;
        let bytes = match serde_json::to_vec(self) {
            Ok(bytes) => bytes,
            Err(error) => unreachable!("a seal always encodes: {error}"),
        };
        if bytes.len() > SEAL_MAX_BYTES {
            return Err(SealError::TooLarge { len: bytes.len() });
        }
        Ok(bytes)
    }

    /// Whether the seal covers `cut`, one component of a required source
    /// cut, given `feed`, the feed of the cut's store, for its cursor order
    /// ([`CutCoverage`]). The seal's watermark for the cut's store, its
    /// creation and its incarnation is the one compared; the owner epoch is not, since it
    /// fences writers and leaves the incarnation's cursor order as it is. An
    /// equal cursor is covered without asking the feed. The answer is only
    /// as good as the seal: [`ProjectionSeal::check`] it first.
    pub fn cut_coverage<F: FactFeed + ?Sized>(&self, cut: &FactSource, feed: &F) -> CutCoverage {
        let mark = self.watermarks.iter().find(|mark| {
            mark.store.as_ref().is_some_and(|store| {
                store.store_id == cut.store.store_id
                    && store.creation == cut.store.creation
                    && store.incarnation == cut.store.incarnation
            })
        });
        let Some(mark) = mark else {
            return CutCoverage::NotCovered;
        };
        let Some(cursor) = &mark.cursor else {
            return CutCoverage::NotCovered;
        };
        if !mark.completeness.is_covered() {
            return CutCoverage::NotCovered;
        }
        if *cursor == cut.cursor {
            return CutCoverage::Covered;
        }
        match feed.cursor_order(cursor, &cut.cursor) {
            Some(Ordering::Greater | Ordering::Equal) => CutCoverage::Covered,
            Some(Ordering::Less) => CutCoverage::NotCovered,
            None => CutCoverage::Unknown,
        }
    }

    /// Refuse a seal whose schema revision is not this vocabulary's, whose
    /// digest is not its content's, that names a store incarnation or a
    /// provider partition twice, or whose watermark contradicts its
    /// completeness: a cursor where none is claimed or none where one is,
    /// or no store on a watermark other than `not_started`. A watermark's
    /// lost family must be of its authority and listed once. A time of 0 is
    /// refused: a seal with no time leaves the member out.
    pub fn check(&self) -> Result<(), SealError> {
        if self.schema_revision != GRAPH_VOCAB_REVISION {
            return Err(SealError::Schema {
                found: self.schema_revision,
            });
        }
        if self.sealed_at_unix_ms == Some(0) {
            return Err(SealError::ZeroTime);
        }
        for (index, mark) in self.watermarks.iter().enumerate() {
            if let Some(store) = &mark.store {
                let twice = self.watermarks[..index].iter().any(|earlier| {
                    earlier.store.as_ref().is_some_and(|earlier| {
                        earlier.store_id == store.store_id
                            && earlier.creation == store.creation
                            && earlier.incarnation == store.incarnation
                    })
                });
                if twice {
                    return Err(SealError::DuplicateSource {
                        store_id: store.store_id.clone(),
                        incarnation: store.incarnation.0,
                    });
                }
            }
            let cursor_consistent = match mark.completeness {
                Completeness::SnapshotComplete
                | Completeness::TailThrough
                | Completeness::Gapped => mark.cursor.is_some(),
                Completeness::SnapshotInProgress | Completeness::NotStarted => {
                    mark.cursor.is_none()
                }
                Completeness::Unavailable => true,
            };
            let store_consistent =
                mark.store.is_some() || mark.completeness == Completeness::NotStarted;
            if !(cursor_consistent && store_consistent) {
                return Err(SealError::Watermark {
                    authority: mark.authority,
                    store_id: mark.store.as_ref().map(|store| store.store_id.clone()),
                });
            }
            for (at, family) in mark.lost_families.iter().enumerate() {
                if family.authority() != Some(mark.authority)
                    || mark.lost_families[..at].contains(family)
                {
                    return Err(SealError::LostFamily {
                        authority: mark.authority,
                        family: *family,
                    });
                }
            }
        }
        for (index, version) in self.content_versions.iter().enumerate() {
            let twice = self.content_versions[..index].iter().any(|earlier| {
                earlier.provider == version.provider && earlier.partition == version.partition
            });
            if twice {
                return Err(SealError::DuplicatePartition {
                    provider: version.provider.clone(),
                    partition: version.partition.clone(),
                });
            }
        }
        let expected = self.compute_digest();
        if self.digest != expected {
            return Err(SealError::Digest { expected });
        }
        Ok(())
    }
}
