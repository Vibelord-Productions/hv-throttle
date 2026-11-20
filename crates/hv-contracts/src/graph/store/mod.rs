//! The backend-neutral graph store contract (D31, D34; design 2 and 9).
//!
//! **Moved from `throttle-observatory::graphstore` in C2 (BEY-7715), with no
//! change of meaning.** This module holds the [`GraphStore`] and
//! [`GraphStoreTx`] traits, every value type that they use, the pure
//! validators and the limits; the identifiers in [`ids`]; the node and edge
//! payload [`GraphPayload`]; the in-memory backend [`mem::MemGraphStore`];
//! and, with the cargo feature `conformance`, the 15-case conformance suite
//! (`conformance`). `throttle-observatory` re-exports all of it from its
//! `graphstore`, `ids` and `run` modules, so its callers keep their paths.
//! The one change of form is `Node.data` and `Edge.data`: they are a
//! [`GraphPayload`], whose wire form is the JSON value that they held before.
//!
//! **Truth label: contract frozen in O0; both backends built in O1.** This
//! module freezes the trait every backend implements and the pure limit
//! validators. Since the O1 pg-store lane, [`mem::MemGraphStore`] (tests
//! only) and the platform's PostgreSQL store (`PgGraphStore` over schema
//! `observatory_graph`) implement it and pass the same 15 conformance
//! cases (the PostgreSQL run is PR CI `platform-pg` only). In the real
//! daemon the platform publish transaction drives [`GraphStoreTx`] (O1
//! commit lane), inert on every deployment until O-dev. One known
//! disagreement is open: a key or `data` string carrying U+0000 is
//! admitted by the validators and the in-memory store but refused untyped
//! by PostgreSQL (DEF-2120).
//!
//! # The rules the seam preserves regardless of backend
//!
//! * **One home per key.** A node key `(key, type)` or edge key
//!   `(from, type, to)` lives in exactly one partition of a provider; writing
//!   it into a second partition is [`GraphError::OneHome`].
//! * **Replace vs patch.** A [`BatchMode::Replace`] partition write replaces
//!   that partition's whole content; [`BatchMode::Patch`] upserts its nodes
//!   and edges and applies its tombstones.
//! * **Opaque source versions.** Every partition write carries the
//!   [`SourceVersion`] of its intended materialization (D33). A batch whose
//!   every partition version already matches is
//!   [`CommitOutcome::Unchanged`]: no epoch moves and the checkpoint does not
//!   advance. A batch with no partitions is a checkpoint-only batch.
//! * **Checkpoint CAS.** `expected_checkpoint` must equal the provider's
//!   current checkpoint (`None` = the provider has none) or the outcome is
//!   [`CommitOutcome::CheckpointConflict`] with the current value. A
//!   checkpoint is at most 64 KiB.
//! * **Idempotent by provider and batch id.** A batch id is the host's
//!   choice and is unique only within its provider (its capture stream):
//!   two providers may each publish the same batch id and each keeps its own
//!   outcome (O0 fix cycle 2). `begin` of the same batch returns the same
//!   id; `commit(provider, batch)` of a committed batch returns the retained
//!   outcome (168 h). Past retention, `commit` is
//!   [`GraphError::RetryExpired`] and the publisher reconciles by version
//!   comparison — never by assuming success. `batch_result(provider, batch)`
//!   is the ONE lost-acknowledgment authority (D34): a caller learns only
//!   its own stream's outcomes, and no other record (in particular not the
//!   platform's immutable batch row) answers a retry.
//! * **One payload per batch id.** A batch's identity is its id AND its
//!   payload: [`batch_payload_digest`] (SHA-256 of the canonical JSON). A
//!   different payload under an id its provider already used — recorded
//!   with an outcome (retained or past retention), or begun on this store
//!   handle and not yet committed — is [`GraphError::Refused`] at `begin`,
//!   never answered with the first payload's outcome (a false completion).
//!   The PostgreSQL store keeps only the digest of a recorded batch
//!   (`observatory_graph.batch_results.payload_digest`) and never reads the
//!   platform's batch row, so every backend compares digests (O0 fix cycle
//!   4).
//! * **Row bounds are the contract's, not a backend's.** [`validate_batch`]
//!   refuses, typed and before any write, every value a v1 row would refuse:
//!   an empty key or one above [`MAX_KEY_BYTES`], a sequence outside
//!   `1..=`[`MAX_BATCH_SEQ`], an oversized checkpoint, source version or
//!   payload. So `MemGraphStore` can never accept a batch the PostgreSQL
//!   backend's CHECKs refuse (the platform's `observatory::schema` tests pin
//!   each constant to its CHECK).
//! * **A key is named once per batch.** [`validate_batch`] also refuses, as
//!   [`GraphError::Refused`] before any write, a node `(key, type)` or an
//!   edge `(from, type, to)` written twice anywhere in one batch, a
//!   tombstone named twice in one partition write, and a key one partition
//!   write both writes and tombstones (O0 fix cycle 3). The PostgreSQL rows
//!   would raise an untyped unique violation on the second insert of one key
//!   at one commit epoch (`nodes_key`, `nodes_one_home_uq`); a backend that
//!   silently kept the last write would disagree with it. A tombstone in one
//!   partition and a write of the same key into another partition of the
//!   same batch is an explicit move and stays admitted.
//! * **One stream sequence, consumed by every recorded outcome.** A batch's
//!   `seq` is its provider's stream sequence. Every batch whose outcome the
//!   store RECORDS — `Committed`, `Unchanged` and `CheckpointConflict` alike
//!   — consumes its sequence, and [`ProviderState::last_seq`] is the
//!   sequence of the provider's newest recorded outcome. A host that
//!   corrects its checkpoint after a conflict republishes under a NEW batch
//!   id at a HIGHER sequence; `begin` of a new batch id at a sequence at or
//!   below `last_seq` is [`GraphError::Refused`] (a stale producer), while a
//!   retry of a recorded batch id is answered from its retained outcome and
//!   never refused. A batch refused before its outcome is recorded (a bound,
//!   a stale sequence, [`GraphError::OneHome`]) consumes nothing. The
//!   platform writes its immutable batch row for every recorded outcome in
//!   the same transaction, so `observatory.batches`' sequences and the
//!   store's `last_seq` never disagree (O0 fix cycle 3).
//! * **Epoch-bound reads.** A [`ReadToken`] selects one exact epoch. A
//!   superseded epoch past retention (24 h) is [`GraphError::EpochExpired`];
//!   a token from another store incarnation is [`GraphError::TokenReset`].
//! * **Provider-scoped reads.** Every [`ReadQuery`] names its provider. One
//!   home is per provider and node keys are not provider-qualified, so two
//!   providers (two workspaces analysing one repository) may hold the same
//!   key in the same partition; a read returns and counts only its own
//!   provider's rows.
//! * **Retention is judged by the caller's clock and is logical.**
//!   `expire_epochs(now)` MARKS every epoch superseded more than 24 h before
//!   `now` and every batch result committed more than 168 h before `now`;
//!   from then on a read at a marked epoch is `EpochExpired`, a marked
//!   result answers `None` and its id commits as `RetryExpired`. A backend
//!   may also judge the windows by its own clock as a second belt (never to
//!   extend one). Physically reclaiming marked rows is a backend's own,
//!   later concern, not a trait operation.
//! * **Purge keeps the checkpoint.** `purge_provider` and
//!   `rollback_partition` clear source versions (and the purged content) but
//!   keep the provider checkpoint; a checkpoint alone never proves the graph
//!   still holds a run. Like a commit, a purge or rollback takes effect at a
//!   NEW epoch: a read under an earlier retained token still sees the
//!   content it saw, never a silently emptied page (O0 fix cycle 4; the
//!   PostgreSQL rows close at the new epoch, they are not deleted).
//! * **Provider state is current.** v1 keeps no history of a provider's
//!   checkpoint, partition versions or last sequence (the PostgreSQL rows are
//!   single current rows, not epoch ranges). `provider_state(provider,
//!   Some(token))` judges the token exactly as a read does and then requires
//!   it to name the store's CURRENT epoch: an older retained epoch is
//!   [`GraphError::Refused`], never the current state under the old token's
//!   label (O0 fix cycle 4).
//! * **Bounded reads.** `limit` is 1..=1000 and bounds a page's nodes and
//!   edges TOGETHER (`nodes.len() + edges.len() <= limit`); a page that
//!   stops early says `truncated` and carries the `next` cursor. One read is
//!   ONE ordered stream (O0 fix cycle 4):
//!   a [`PartitionOrType::Partition`] read is the partition's nodes in key
//!   order FOLLOWED BY the edges homed in it in `(from, edge_type, to)`
//!   order; a [`PartitionOrType::Type`] read is the nodes of that type across
//!   its partitions, interleaved in key order, and returns no edges (an edge
//!   is read through the partition that homes it; an edge-type scan is not a
//!   v1 operation). `key_prefix` filters node keys and edge `from` keys.
//!   Key order is the BYTE order of the UTF-8 text (Rust `str` order; the
//!   PostgreSQL key columns are `COLLATE "C"`), so every backend sorts and
//!   bounds a prefix range alike. One home makes a node key unique per
//!   provider and type, and an edge key unique per provider, at an epoch;
//!   a partition holds only its own entity type's nodes ([`validate_batch`]
//!   refuses any other), so one read's node stream is ONE type — a partition
//!   read's, or the type read's — and two rows `(k, t1)` and `(k, t2)` never
//!   share a stream. Each order is therefore total and a cursor is a
//!   POSITION in the stream —
//!   [`ReadPosition::Node`] (a key) or [`ReadPosition::Edge`] (the FULL
//!   edge key: a cursor on `from` alone would repeat or drop the edges that
//!   share one source key at a page boundary) — never a `(partition, key)`
//!   pair, which would turn a `key_prefix` type read into a scan of every
//!   bucket (O0 fix cycle 3; the PostgreSQL store's `READ_PAGE_BY_TYPE`
//!   walks `(provider, type, node)`). [`Cursor::after`] is the one cursor
//!   encoding, so a cursor means the same position on every backend.

use std::collections::HashSet;
use std::future::Future;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[cfg(feature = "conformance")]
pub mod conformance;
pub mod ids;
pub mod mem;
mod payload;

pub use ids::{
    BatchId, EntityType, Epoch, IdError, MAX_ENTITY_TYPE_BYTES, PARTITION_BUCKETS,
    PROJECTION_STORE_DIGEST_HEX, PROJECTION_WORKSPACE_ENCODING, PartitionId, ProviderId, ReadToken,
    SourceVersion, UnixMillis, WorkspaceKey,
};
pub use payload::GraphPayload;

/// The store namespace of the observatory (design 9, proposed).
pub const NAMESPACE: &str = "workspace-context/v1";
/// Largest `ReadQuery::limit`.
pub const MAX_READ_LIMIT: u32 = 1000;
/// Largest span text a batch carries (D35).
pub const MAX_SPAN_TEXT_BYTES: usize = 4096;
/// Largest provider checkpoint.
pub const MAX_CHECKPOINT_BYTES: usize = 64 * 1024;
/// Largest opaque source version.
pub const MAX_SOURCE_VERSION_BYTES: usize = 1024;
/// Largest graph batch payload: the bytes of the batch's canonical JSON
/// serialization ([`batch_payload_len`]), which the platform stores as the
/// immutable `observatory.batches.payload` row. ONE number for the whole
/// contract: [`Capabilities::v1`] advertises it, [`validate_batch`] refuses
/// above it as [`GraphError::PayloadTooLarge`], and the row's CHECK is
/// pinned equal to it (`observatory::schema` tests). 16 MiB (design 6 first
/// proposed 64 MiB for a remote engine; the v1 PostgreSQL row and the
/// platform request bound take the tighter figure, and a host splits a
/// larger run into more batches).
pub const MAX_BATCH_PAYLOAD_BYTES: u64 = 16 * 1024 * 1024;
/// Batch results are retained this long for lost-ack reconciliation (D34).
pub const BATCH_RESULT_RETENTION_HOURS: u32 = 168;
/// The length of [`batch_payload_digest`] (SHA-256): the v1
/// `batch_results.payload_digest` CHECK (pinned by the platform's
/// `observatory::schema` tests).
pub const BATCH_PAYLOAD_DIGEST_BYTES: usize = 32;
/// Longest node key, edge endpoint (`from`, `to`) or tombstone key, in
/// bytes; an empty key is refused too. Equals the v1 rows'
/// `length(node|"from"|"to") BETWEEN 1 AND 1024` CHECKs (pinned by the
/// platform's `observatory::schema` tests).
pub const MAX_KEY_BYTES: usize = 1024;
/// Largest batch sequence: the v1 row stores it as a PostgreSQL `bigint`
/// (`seq >= 1`), so the contract admits `1..=i64::MAX` and nothing a row
/// would refuse.
pub const MAX_BATCH_SEQ: u64 = 9_223_372_036_854_775_807;
/// Superseded epochs stay readable this long.
pub const SUPERSEDED_EPOCH_RETENTION_HOURS: u32 = 24;

/// Every store refusal, typed (frozen in O0).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GraphError {
    /// The store refuses the request (shape, unknown batch, not built yet).
    #[error("refused: {0}")]
    Refused(String),
    /// The store read the query and will not run it, now or later, whatever
    /// it holds: its parse, analysis or parameter error, or a query form it
    /// does not support. A fault of the client that wrote the query, not of
    /// the request and not of reachability.
    #[error("query refused: {0}")]
    QueryRefused(String),
    /// The read token is malformed or names another service.
    #[error("read token invalid")]
    TokenInvalid,
    /// The read token names a previous store incarnation: resnapshot.
    #[error("read token reset: the store incarnation changed")]
    TokenReset,
    /// The token's epoch is past retention: restart the view coherently.
    #[error("epoch expired")]
    EpochExpired,
    /// The batch result is past retention: reconcile by version comparison.
    #[error("retry expired: the batch result is no longer retained")]
    RetryExpired,
    /// A span, checkpoint, source version or payload exceeds its bound.
    #[error("payload too large")]
    PayloadTooLarge,
    /// `key` already has a home in `existing_partition` of this provider.
    #[error("one-home violation: `{key}` already lives in partition {existing_partition}")]
    OneHome {
        /// The node or edge key.
        key: String,
        /// Its existing home.
        existing_partition: PartitionId,
    },
    /// The backend failed (connection, transaction, serialization).
    #[error("store i/o: {0}")]
    Io(String),
}

/// A provider registration: one per authorized workspace capture stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSpec {
    /// The provider.
    pub provider: ProviderId,
    /// Always [`NAMESPACE`] in v1.
    pub namespace: String,
    /// The entity and relationship types this provider writes.
    pub entity_types: Vec<EntityType>,
}

/// How a batch applies to each partition it names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchMode {
    /// The partition's content becomes exactly the written nodes and edges.
    Replace,
    /// Upsert the written nodes and edges; apply the tombstones.
    Patch,
}

/// A graph node. `(key, node_type)` has one home per provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    /// The node key (an occurrence, assessment, document or finding id).
    pub key: String,
    /// The entity type; equals the partition's entity type.
    pub node_type: EntityType,
    /// Typed record payload (bounded by the batch payload limit).
    pub data: GraphPayload,
}

/// A graph edge. `(from, edge_type, to)` has one home per provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    /// Source node key.
    pub from: String,
    /// Relationship type (`references`, `defines`, `repeats`, …).
    pub edge_type: EntityType,
    /// Target node key.
    pub to: String,
    /// Supporting spans, interpretation version, confidence, review state.
    pub data: GraphPayload,
}

impl Edge {
    /// The edge's one-home key text, as [`GraphError::OneHome`] reports it.
    #[must_use]
    pub fn home_key(&self) -> String {
        format!("{}-[{}]->{}", self.from, self.edge_type, self.to)
    }
}

/// A deletion inside a [`BatchMode::Patch`] partition write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Tombstone {
    /// Delete node `(key, node_type)`.
    Node {
        /// The node key.
        key: String,
        /// Its type.
        node_type: EntityType,
    },
    /// Delete edge `(from, edge_type, to)`.
    Edge {
        /// Source node key.
        from: String,
        /// Relationship type.
        edge_type: EntityType,
        /// Target node key.
        to: String,
    },
}

/// One partition's part of a batch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionWrite {
    /// The partition home.
    pub partition: PartitionId,
    /// The digest of the partition's complete intended materialization.
    pub source_version: SourceVersion,
    /// Nodes (all of the partition's entity type).
    #[serde(default)]
    pub nodes: Vec<Node>,
    /// Edges homed in this partition.
    #[serde(default)]
    pub edges: Vec<Edge>,
    /// Deletions (patch batches).
    #[serde(default)]
    pub tombstones: Vec<Tombstone>,
}

/// An immutable publication batch of one provider (D34).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    /// The provider (capture stream).
    pub provider: ProviderId,
    /// Idempotency key of the whole delivery.
    pub batch_id: BatchId,
    /// Replace or patch.
    pub mode: BatchMode,
    /// Partition writes; empty = a checkpoint-only batch.
    pub partitions: Vec<PartitionWrite>,
    /// The checkpoint this batch was computed against (CAS).
    #[serde(default, with = "checkpoint_hex")]
    pub expected_checkpoint: Option<Vec<u8>>,
    /// The checkpoint to install on commit (≤ 64 KiB).
    #[serde(default, with = "checkpoint_hex")]
    pub new_checkpoint: Option<Vec<u8>>,
    /// The provider's stream sequence for this batch, `1..=`[`MAX_BATCH_SEQ`]
    /// and above [`ProviderState::last_seq`] for a new batch id: every
    /// recorded outcome (`Committed`, `Unchanged`, `CheckpointConflict`)
    /// consumes its sequence, so a batch republished after a conflict takes
    /// a new id and a higher sequence (O0 fix cycle 3).
    pub seq: u64,
}

/// A backend-assigned content version of one committed partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ContentVersion(pub u64);

/// The content version a commit assigned to one partition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PartitionContentVersion {
    /// The partition.
    pub partition: PartitionId,
    /// Its new content version.
    pub content_version: ContentVersion,
}

/// The outcome of a commit (frozen in O0). Retained 168 h by batch id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum CommitOutcome {
    /// Applied at a new epoch.
    Committed {
        /// The new epoch.
        epoch: Epoch,
        /// A token reading exactly that epoch.
        read_token: ReadToken,
        /// Content versions of the partitions that changed.
        content_versions: Vec<PartitionContentVersion>,
    },
    /// Every partition's source version already matched: nothing moved.
    Unchanged {
        /// The current epoch.
        epoch: Epoch,
        /// A token reading it.
        read_token: ReadToken,
    },
    /// `expected_checkpoint` did not match; nothing was applied.
    CheckpointConflict {
        /// The provider's current checkpoint.
        #[serde(default, with = "checkpoint_hex")]
        current: Option<Vec<u8>>,
    },
}

/// A provider's state at an epoch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderState {
    /// The provider.
    pub provider: ProviderId,
    /// The store's current epoch when this state was read: provider state
    /// is not epoch-ranged in v1, so it is always the current one (O0 fix
    /// cycle 4).
    pub epoch: Epoch,
    /// The current checkpoint.
    #[serde(default, with = "checkpoint_hex")]
    pub checkpoint: Option<Vec<u8>>,
    /// Current source version per partition (cleared by purge/rollback).
    pub partition_versions: Vec<(PartitionId, SourceVersion)>,
    /// The sequence of the provider's newest RECORDED outcome — committed,
    /// unchanged or conflicted alike (O0 fix cycle 3); `None` before the
    /// first. A new batch id must carry a higher sequence.
    pub last_seq: Option<u64>,
}

/// What a read scans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum PartitionOrType {
    /// One partition.
    Partition(PartitionId),
    /// Every partition of one entity type.
    Type(EntityType),
}

/// A continuation cursor: the canonical JSON of the [`ReadPosition`] a page
/// ended at ([`Cursor::after`]). Opaque to callers, but ONE encoding for
/// every backend, so a cursor names the same position everywhere (O0 fix
/// cycle 4).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Cursor(pub String);

/// A position in one read's ordered stream: the last row a page returned
/// (O0 fix cycle 4). A continuation returns the rows strictly AFTER it.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum ReadPosition {
    /// After this node key (key order, within the read's partition or type).
    Node {
        /// The node key.
        key: String,
    },
    /// After this edge key, in `(from, edge_type, to)` order. Only a
    /// partition read has an edge stream (after all of its nodes).
    Edge {
        /// Source node key.
        from: String,
        /// Relationship type.
        edge_type: EntityType,
        /// Target node key.
        to: String,
    },
}

impl Cursor {
    /// The cursor that continues strictly after `position`.
    #[must_use]
    pub fn after(position: &ReadPosition) -> Cursor {
        // A position is strings only: serialization cannot fail.
        Cursor(serde_json::to_string(position).unwrap_or_default())
    }

    /// The position this cursor continues after.
    ///
    /// # Errors
    /// [`GraphError::Refused`] for a cursor no store issued (not the
    /// canonical JSON of a [`ReadPosition`], or naming an empty key);
    /// [`GraphError::PayloadTooLarge`] for a key above [`MAX_KEY_BYTES`].
    pub fn position(&self) -> Result<ReadPosition, GraphError> {
        let position: ReadPosition = serde_json::from_str(&self.0)
            .map_err(|_| GraphError::Refused("a read cursor no store issued".to_owned()))?;
        if Cursor::after(&position) != *self {
            return Err(GraphError::Refused(
                "a read cursor that is not a position's canonical form".to_owned(),
            ));
        }
        match &position {
            ReadPosition::Node { key } => validate_key(key)?,
            ReadPosition::Edge { from, to, .. } => {
                validate_key(from)?;
                validate_key(to)?;
            }
        }
        Ok(position)
    }
}

/// A bounded, epoch-bound, provider-scoped read.
///
/// `cursor` is an additive O0 field beyond the frozen four: a truncated
/// page's `next` cursor is passed back here to continue under the same token.
/// `provider` is the O0 fix-cycle amendment: node keys are not
/// provider-qualified (`occ1.<revision>.<digest>`), so two providers of one
/// tenant analysing the same repository share keys in the same partition; a
/// read names the one provider whose rows it returns and counts. The
/// platform resolves it from the route's workspace (its capture streams)
/// before it reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadQuery {
    /// The provider whose rows this read returns (never another's).
    pub provider: ProviderId,
    /// A partition or every partition of a type.
    pub partition_or_type: PartitionOrType,
    /// Only keys with this prefix.
    #[serde(default)]
    pub key_prefix: Option<String>,
    /// 1..=1000; above is [`GraphError::Refused`], never silently clamped.
    pub limit: u32,
    /// The epoch to read.
    pub token: ReadToken,
    /// Continue after a previous page.
    #[serde(default)]
    pub cursor: Option<Cursor>,
}

impl ReadQuery {
    /// The pure bound and cursor check every backend applies before
    /// reading.
    ///
    /// # Errors
    /// [`GraphError::Refused`] when `limit` is 0 or above [`MAX_READ_LIMIT`],
    /// when the cursor is not one a store issued ([`Cursor::position`]), or
    /// when a [`PartitionOrType::Type`] read carries an edge position (a
    /// type read has no edge stream).
    pub fn validate(&self) -> Result<(), GraphError> {
        if self.limit == 0 || self.limit > MAX_READ_LIMIT {
            return Err(GraphError::Refused(format!(
                "read limit {} outside 1..={MAX_READ_LIMIT}",
                self.limit
            )));
        }
        if let Some(cursor) = &self.cursor {
            let position = cursor.position()?;
            if matches!(
                (&self.partition_or_type, &position),
                (PartitionOrType::Type(_), ReadPosition::Edge { .. })
            ) {
                return Err(GraphError::Refused(
                    "a type read has no edge stream to continue".to_owned(),
                ));
            }
        }
        Ok(())
    }
}

/// One bounded page of one read's ordered stream (O0 fix cycle 4: see the
/// module's "Bounded reads" rule).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReadPage {
    /// Nodes, ascending by key (one partition's, or one type's across its
    /// partitions). They come first in the stream.
    pub nodes: Vec<Node>,
    /// Edges homed in the read partition, ascending by
    /// `(from, edge_type, to)`; they follow EVERY node of the partition, so
    /// a page holds edges only once its node stream is exhausted. A type
    /// read returns none.
    pub edges: Vec<Edge>,
    /// Present exactly when the page stopped early: [`Cursor::after`] the
    /// page's LAST row (its last edge when it holds any, else its last
    /// node). A continuation under the same token returns every later row
    /// exactly once.
    pub next: Option<Cursor>,
    /// `nodes.len() + edges.len() == limit` and more rows follow.
    pub truncated: bool,
}

/// The limits a backend enforces (it reports them; it never widens them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// [`MAX_READ_LIMIT`].
    pub max_read_limit: u32,
    /// [`MAX_SPAN_TEXT_BYTES`].
    pub max_span_text_bytes: usize,
    /// [`MAX_CHECKPOINT_BYTES`].
    pub max_checkpoint_bytes: usize,
    /// [`MAX_SOURCE_VERSION_BYTES`].
    pub max_source_version_bytes: usize,
    /// [`MAX_BATCH_PAYLOAD_BYTES`].
    pub max_batch_payload_bytes: u64,
    /// [`BATCH_RESULT_RETENTION_HOURS`].
    pub batch_result_retention_hours: u32,
    /// [`SUPERSEDED_EPOCH_RETENTION_HOURS`].
    pub superseded_epoch_retention_hours: u32,
    /// Whether the backend also implements [`GraphStoreTx`] (commits inside a
    /// caller-supplied transaction).
    pub transactional: bool,
}

impl Capabilities {
    /// The v1 limits.
    #[must_use]
    pub const fn v1(transactional: bool) -> Capabilities {
        Capabilities {
            max_read_limit: MAX_READ_LIMIT,
            max_span_text_bytes: MAX_SPAN_TEXT_BYTES,
            max_checkpoint_bytes: MAX_CHECKPOINT_BYTES,
            max_source_version_bytes: MAX_SOURCE_VERSION_BYTES,
            max_batch_payload_bytes: MAX_BATCH_PAYLOAD_BYTES,
            batch_result_retention_hours: BATCH_RESULT_RETENTION_HOURS,
            superseded_epoch_retention_hours: SUPERSEDED_EPOCH_RETENTION_HOURS,
            transactional,
        }
    }
}

/// Span text carried for Inspect while the host is offline (D35).
///
/// # Errors
/// [`GraphError::PayloadTooLarge`] above [`MAX_SPAN_TEXT_BYTES`].
pub fn validate_span_text(text: &str) -> Result<(), GraphError> {
    if text.len() > MAX_SPAN_TEXT_BYTES {
        return Err(GraphError::PayloadTooLarge);
    }
    Ok(())
}

/// A provider checkpoint.
///
/// # Errors
/// [`GraphError::PayloadTooLarge`] above [`MAX_CHECKPOINT_BYTES`].
pub fn validate_checkpoint(checkpoint: Option<&[u8]>) -> Result<(), GraphError> {
    match checkpoint {
        Some(bytes) if bytes.len() > MAX_CHECKPOINT_BYTES => Err(GraphError::PayloadTooLarge),
        _ => Ok(()),
    }
}

/// Counts serialized bytes and stops the serializer as soon as the payload
/// bound is passed, so measuring an oversized batch costs at most the bound.
struct PayloadMeter {
    len: u64,
}

impl std::io::Write for PayloadMeter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.len = self
            .len
            .saturating_add(u64::try_from(buf.len()).unwrap_or(u64::MAX));
        if self.len > MAX_BATCH_PAYLOAD_BYTES {
            return Err(std::io::Error::other("batch payload bound passed"));
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The byte length of a batch's payload: its canonical JSON serialization
/// (`serde_json`, the bytes the platform stores as the immutable batch row).
///
/// # Errors
/// [`GraphError::PayloadTooLarge`] above [`MAX_BATCH_PAYLOAD_BYTES`] (the
/// measurement stops at the bound); [`GraphError::Io`] if serialization
/// fails for another reason.
pub fn batch_payload_len(batch: &Batch) -> Result<u64, GraphError> {
    let mut meter = PayloadMeter { len: 0 };
    match serde_json::to_writer(&mut meter, batch) {
        Ok(()) => Ok(meter.len),
        Err(_) if meter.len > MAX_BATCH_PAYLOAD_BYTES => Err(GraphError::PayloadTooLarge),
        Err(error) => Err(GraphError::Io(error.to_string())),
    }
}

/// A batch's payload identity (O0 fix cycle 4): the SHA-256 of its canonical
/// JSON serialization (the bytes [`batch_payload_len`] measures). `begin`
/// compares it to refuse a different payload under a used batch id; the
/// PostgreSQL store records it with the outcome
/// (`observatory_graph.batch_results.payload_digest`).
///
/// # Errors
/// [`GraphError::PayloadTooLarge`] above [`MAX_BATCH_PAYLOAD_BYTES`] (the
/// digest stops at the bound); [`GraphError::Io`] if serialization fails
/// for another reason.
pub fn batch_payload_digest(batch: &Batch) -> Result<[u8; BATCH_PAYLOAD_DIGEST_BYTES], GraphError> {
    let mut hasher = PayloadHasher {
        meter: PayloadMeter { len: 0 },
        digest: Sha256::new(),
    };
    match serde_json::to_writer(&mut hasher, batch) {
        Ok(()) => Ok(hasher.digest.finalize().into()),
        Err(_) if hasher.meter.len > MAX_BATCH_PAYLOAD_BYTES => Err(GraphError::PayloadTooLarge),
        Err(error) => Err(GraphError::Io(error.to_string())),
    }
}

/// Hashes the bytes the payload meter admits.
struct PayloadHasher {
    meter: PayloadMeter,
    digest: Sha256,
}

impl std::io::Write for PayloadHasher {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let written = std::io::Write::write(&mut self.meter, buf)?;
        self.digest.update(&buf[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One node key, edge endpoint or tombstone key: 1..=[`MAX_KEY_BYTES`].
///
/// # Errors
/// [`GraphError::Refused`] for an empty key; [`GraphError::PayloadTooLarge`]
/// above [`MAX_KEY_BYTES`].
pub fn validate_key(key: &str) -> Result<(), GraphError> {
    if key.is_empty() {
        return Err(GraphError::Refused("an empty graph key".to_owned()));
    }
    if key.len() > MAX_KEY_BYTES {
        return Err(GraphError::PayloadTooLarge);
    }
    Ok(())
}

/// Every key one partition write names: its nodes, both edge endpoints and
/// every tombstone.
fn validate_write_keys(write: &PartitionWrite) -> Result<(), GraphError> {
    for node in &write.nodes {
        validate_key(&node.key)?;
    }
    for edge in &write.edges {
        validate_key(&edge.from)?;
        validate_key(&edge.to)?;
    }
    for tombstone in &write.tombstones {
        match tombstone {
            Tombstone::Node { key, .. } => validate_key(key)?,
            Tombstone::Edge { from, to, .. } => {
                validate_key(from)?;
                validate_key(to)?;
            }
        }
    }
    Ok(())
}

/// Every key one batch names is named once: a node `(key, type)` or an
/// edge `(from, type, to)` is written at most once in the whole batch, a
/// tombstone is named at most once per partition write, and no partition
/// write both writes and tombstones one key (O0 fix cycle 3).
fn validate_distinct_keys(batch: &Batch) -> Result<(), GraphError> {
    let mut written_nodes: HashSet<(&str, &str)> = HashSet::new();
    let mut written_edges: HashSet<(&str, &str, &str)> = HashSet::new();
    for write in &batch.partitions {
        let mut own_nodes: HashSet<(&str, &str)> = HashSet::with_capacity(write.nodes.len());
        for node in &write.nodes {
            let key = (node.key.as_str(), node.node_type.as_str());
            if !written_nodes.insert(key) {
                return Err(GraphError::Refused(format!(
                    "node `{}` of type {} is written twice in one batch",
                    node.key, node.node_type
                )));
            }
            own_nodes.insert(key);
        }
        let mut own_edges: HashSet<(&str, &str, &str)> = HashSet::with_capacity(write.edges.len());
        for edge in &write.edges {
            let key = (
                edge.from.as_str(),
                edge.edge_type.as_str(),
                edge.to.as_str(),
            );
            if !written_edges.insert(key) {
                return Err(GraphError::Refused(format!(
                    "edge `{}` is written twice in one batch",
                    edge.home_key()
                )));
            }
            own_edges.insert(key);
        }
        let mut retired_nodes: HashSet<(&str, &str)> = HashSet::new();
        let mut retired_edges: HashSet<(&str, &str, &str)> = HashSet::new();
        for tombstone in &write.tombstones {
            match tombstone {
                Tombstone::Node { key, node_type } => {
                    let named = (key.as_str(), node_type.as_str());
                    if !retired_nodes.insert(named) {
                        return Err(GraphError::Refused(format!(
                            "node `{key}` is tombstoned twice in partition {}",
                            write.partition
                        )));
                    }
                    if own_nodes.contains(&named) {
                        return Err(GraphError::Refused(format!(
                            "node `{key}` is both written and tombstoned in partition {}",
                            write.partition
                        )));
                    }
                }
                Tombstone::Edge {
                    from,
                    edge_type,
                    to,
                } => {
                    let named = (from.as_str(), edge_type.as_str(), to.as_str());
                    if !retired_edges.insert(named) {
                        return Err(GraphError::Refused(format!(
                            "edge `{from}-[{edge_type}]->{to}` is tombstoned twice in partition {}",
                            write.partition
                        )));
                    }
                    if own_edges.contains(&named) {
                        return Err(GraphError::Refused(format!(
                            "edge `{from}-[{edge_type}]->{to}` is both written and tombstoned in partition {}",
                            write.partition
                        )));
                    }
                }
            }
        }
    }
    Ok(())
}

/// The pure batch validation every backend applies in `begin` (and the
/// platform applies again before opening its transaction).
///
/// # Errors
/// [`GraphError::PayloadTooLarge`] for an oversized checkpoint, source
/// version, key or whole payload ([`batch_payload_len`] above
/// [`MAX_BATCH_PAYLOAD_BYTES`]); [`GraphError::Refused`] for a sequence
/// outside `1..=`[`MAX_BATCH_SEQ`], an empty key, a partition named twice,
/// a node whose type is not its partition's entity type, or a key named
/// twice (a node or edge written twice in the batch, a tombstone named twice
/// in one write, a key one write both writes and tombstones).
pub fn validate_batch(batch: &Batch) -> Result<(), GraphError> {
    if batch.seq == 0 || batch.seq > MAX_BATCH_SEQ {
        return Err(GraphError::Refused(format!(
            "batch sequence {} outside 1..={MAX_BATCH_SEQ}",
            batch.seq
        )));
    }
    validate_checkpoint(batch.expected_checkpoint.as_deref())?;
    validate_checkpoint(batch.new_checkpoint.as_deref())?;
    let mut seen: Vec<&PartitionId> = Vec::with_capacity(batch.partitions.len());
    for write in &batch.partitions {
        write.source_version.validate()?;
        validate_write_keys(write)?;
        if seen.contains(&&write.partition) {
            return Err(GraphError::Refused(format!(
                "partition {} written twice in one batch",
                write.partition
            )));
        }
        seen.push(&write.partition);
        let entity_type = write.partition.entity_type();
        if let Some(node) = write
            .nodes
            .iter()
            .find(|node| node.node_type.as_str() != entity_type)
        {
            return Err(GraphError::Refused(format!(
                "node `{}` of type {} cannot live in partition {}",
                node.key, node.node_type, write.partition
            )));
        }
    }
    validate_distinct_keys(batch)?;
    batch_payload_len(batch)?;
    Ok(())
}

/// The object-safe store (frozen in O0): no generics, no async, `Send`.
///
/// Unit tests and the conformance suite drive it as `&mut dyn GraphStore`;
/// producers and readers never name a backend.
pub trait GraphStore: Send {
    /// Register (idempotently) a provider. An identical spec again is `Ok`.
    fn register_provider(&mut self, spec: ProviderSpec) -> Result<(), GraphError>;
    /// Validate and persist the immutable batch; returns its id. Idempotent
    /// for the same batch (same id, same [`batch_payload_digest`]); a
    /// different payload under an id its provider already used — recorded
    /// with an outcome (retained or past retention), or begun on this store
    /// handle and not yet committed — is [`GraphError::Refused`] (O0 fix
    /// cycle 4: compared by digest, the one form every backend keeps).
    /// Another provider's use of the same id is no conflict: batch ids are
    /// unique per provider. A NEW batch id whose `seq` is at or below the
    /// provider's `last_seq` is refused (every recorded outcome consumed its
    /// sequence, O0 fix cycle 3).
    fn begin(&mut self, batch: &Batch) -> Result<BatchId, GraphError>;
    /// Apply `provider`'s begun batch (or return its retained outcome).
    fn commit(&mut self, provider: ProviderId, batch: BatchId)
    -> Result<CommitOutcome, GraphError>;
    /// The retained outcome of `provider`'s batch; `None` when unknown,
    /// another provider's, or expired. The ONE lost-acknowledgment
    /// authority (D34): a retry is answered from here, never from a
    /// platform row and never by assuming success.
    fn batch_result(
        &self,
        provider: ProviderId,
        batch: BatchId,
    ) -> Result<Option<CommitOutcome>, GraphError>;
    /// A provider's CURRENT checkpoint, partition versions and last
    /// sequence. `at = Some(token)` judges the token as a read does
    /// ([`GraphError::TokenInvalid`], [`GraphError::TokenReset`],
    /// [`GraphError::EpochExpired`]) and then requires it to name the
    /// store's current epoch: an older retained epoch is
    /// [`GraphError::Refused`] — v1 keeps no history of provider state, and
    /// the current state is never answered under an older token's label (O0
    /// fix cycle 4).
    fn provider_state(
        &self,
        provider: ProviderId,
        at: Option<&ReadToken>,
    ) -> Result<ProviderState, GraphError>;
    /// A bounded, epoch-bound read of one provider's rows.
    fn read(&self, query: ReadQuery) -> Result<ReadPage, GraphError>;
    /// A token for the current epoch.
    fn current_token(&self) -> Result<ReadToken, GraphError>;
    /// Clear one partition's content and source version at a NEW epoch (an
    /// earlier retained token still reads the content); keep the
    /// checkpoint.
    fn rollback_partition(
        &mut self,
        provider: ProviderId,
        partition: PartitionId,
    ) -> Result<(), GraphError>;
    /// Clear a provider's content and source versions at a NEW epoch (an
    /// earlier retained token still reads the content); keep its
    /// checkpoint and registration.
    fn purge_provider(&mut self, provider: ProviderId) -> Result<(), GraphError>;
    /// Mark expired, judged by the CALLER's clock `now`, every epoch
    /// superseded more than 24 h before `now` and every batch result
    /// committed more than 168 h before `now`; returns how many epochs and
    /// results it newly marked. From then on a read at a marked epoch is
    /// [`GraphError::EpochExpired`], a marked result is `None` and its id
    /// commits as [`GraphError::RetryExpired`]. The current epoch never
    /// expires. Retention is logical: marking removes nothing; physically
    /// reclaiming marked rows is a backend concern outside this trait.
    fn expire_epochs(&mut self, now: UnixMillis) -> Result<u64, GraphError>;
    /// The limits this backend enforces.
    fn capabilities(&self) -> Capabilities;
}

/// The transactional form of [`GraphStore`], used by the PostgreSQL store
/// inside the platform publish transaction (`commit_in`): the batch row,
/// the graph apply, the outcome row and the `current_runs` pointer commit
/// together or not at all (D34).
///
/// Same operations as [`GraphStore`], each taking the caller's transaction
/// first and suffixed `_in` so a type implementing both traits never has two
/// methods of one name. The platform's transaction is an async
/// `tokio_postgres::Transaction<'t>`, so the operations return `Send`
/// futures instead of blocking the runtime inside the transaction. This
/// trait is not object-safe and does not need to be; [`GraphStore`] is.
pub trait GraphStoreTx<'t> {
    /// The caller-supplied transaction handle.
    type Tx;
    /// [`GraphStore::register_provider`] inside `tx`.
    fn register_provider_in(
        &mut self,
        tx: &mut Self::Tx,
        spec: ProviderSpec,
    ) -> impl Future<Output = Result<(), GraphError>> + Send;
    /// [`GraphStore::begin`] inside `tx`.
    fn begin_in(
        &mut self,
        tx: &mut Self::Tx,
        batch: &Batch,
    ) -> impl Future<Output = Result<BatchId, GraphError>> + Send;
    /// [`GraphStore::commit`] inside `tx`.
    fn commit_in(
        &mut self,
        tx: &mut Self::Tx,
        provider: ProviderId,
        batch: BatchId,
    ) -> impl Future<Output = Result<CommitOutcome, GraphError>> + Send;
    /// [`GraphStore::batch_result`] inside `tx`.
    fn batch_result_in(
        &self,
        tx: &mut Self::Tx,
        provider: ProviderId,
        batch: BatchId,
    ) -> impl Future<Output = Result<Option<CommitOutcome>, GraphError>> + Send;
    /// [`GraphStore::provider_state`] inside `tx`.
    fn provider_state_in(
        &self,
        tx: &mut Self::Tx,
        provider: ProviderId,
        at: Option<&ReadToken>,
    ) -> impl Future<Output = Result<ProviderState, GraphError>> + Send;
    /// [`GraphStore::read`] inside `tx`.
    fn read_in(
        &self,
        tx: &mut Self::Tx,
        query: ReadQuery,
    ) -> impl Future<Output = Result<ReadPage, GraphError>> + Send;
    /// [`GraphStore::current_token`] inside `tx`.
    fn current_token_in(
        &self,
        tx: &mut Self::Tx,
    ) -> impl Future<Output = Result<ReadToken, GraphError>> + Send;
    /// [`GraphStore::rollback_partition`] inside `tx`.
    fn rollback_partition_in(
        &mut self,
        tx: &mut Self::Tx,
        provider: ProviderId,
        partition: PartitionId,
    ) -> impl Future<Output = Result<(), GraphError>> + Send;
    /// [`GraphStore::purge_provider`] inside `tx`.
    fn purge_provider_in(
        &mut self,
        tx: &mut Self::Tx,
        provider: ProviderId,
    ) -> impl Future<Output = Result<(), GraphError>> + Send;
    /// [`GraphStore::expire_epochs`] inside `tx`.
    fn expire_epochs_in(
        &mut self,
        tx: &mut Self::Tx,
        now: UnixMillis,
    ) -> impl Future<Output = Result<u64, GraphError>> + Send;
    /// [`GraphStore::capabilities`].
    fn capabilities(&self) -> Capabilities;
}

/// Checkpoints travel as lowercase hex on the wire and in JSON columns.
mod checkpoint_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(
        value: &Option<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(bytes) => serializer.serialize_some(&hex::encode(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<Vec<u8>>, D::Error> {
        let text: Option<String> = Option::deserialize(deserializer)?;
        match text {
            Some(text) => hex::decode(text)
                .map(Some)
                .map_err(serde::de::Error::custom),
            None => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::GraphPayload;
    use super::mem::MemGraphStore;
    use super::{
        BATCH_PAYLOAD_DIGEST_BYTES, Batch, BatchMode, Capabilities, CommitOutcome, Cursor, Edge,
        GraphError, GraphStore, MAX_BATCH_PAYLOAD_BYTES, MAX_BATCH_SEQ, MAX_CHECKPOINT_BYTES,
        MAX_KEY_BYTES, MAX_SOURCE_VERSION_BYTES, MAX_SPAN_TEXT_BYTES, Node, PartitionOrType,
        PartitionWrite, ReadPosition, ReadQuery, Tombstone, batch_payload_digest,
        batch_payload_len, validate_batch, validate_checkpoint, validate_key, validate_span_text,
    };
    use super::{
        BatchId, EntityType, Epoch, PartitionId, ProviderId, ReadToken, SourceVersion, WorkspaceKey,
    };

    /// A payload built in a test.
    fn payload(value: serde_json::Value) -> GraphPayload {
        GraphPayload::new(value).expect("a test payload is within the bound")
    }

    /// A payload as the wire decodes it: not measured until the batch is.
    fn wire_payload(value: serde_json::Value) -> GraphPayload {
        serde_json::from_value(value).expect("a JSON value decodes as a payload")
    }

    fn provider() -> ProviderId {
        ProviderId::new(&WorkspaceKey::from_bytes([3; 16]), "repo").expect("provider")
    }

    fn token() -> ReadToken {
        ReadToken::new("svc", "inc", Epoch(1)).expect("token")
    }

    fn batch(partitions: Vec<PartitionWrite>) -> Batch {
        Batch {
            provider: provider(),
            batch_id: BatchId::from_parts(1, [1; 10]),
            mode: BatchMode::Replace,
            partitions,
            expected_checkpoint: None,
            new_checkpoint: None,
            seq: 1,
        }
    }

    fn write(partition: PartitionId, version: &str, nodes: Vec<Node>) -> PartitionWrite {
        PartitionWrite {
            partition,
            source_version: SourceVersion::from_opaque(version),
            nodes,
            edges: Vec::new(),
            tombstones: Vec::new(),
        }
    }

    #[test]
    fn read_query_limit_above_1000_is_refused() {
        let span = EntityType::new("span").expect("type");
        let mut query = ReadQuery {
            provider: provider(),
            partition_or_type: PartitionOrType::Type(span),
            key_prefix: None,
            limit: 1000,
            token: token(),
            cursor: None,
        };
        assert_eq!(query.validate(), Ok(()));
        query.limit = 1001;
        assert!(matches!(query.validate(), Err(GraphError::Refused(_))));
        query.limit = u32::MAX;
        assert!(matches!(query.validate(), Err(GraphError::Refused(_))));
        query.limit = 0;
        assert!(matches!(query.validate(), Err(GraphError::Refused(_))));
        query.limit = 1;
        assert_eq!(query.validate(), Ok(()));
    }

    /// A partition holds only its entity type's nodes, so one read's node
    /// stream is ONE type (a partition read: the partition's type; a type
    /// read: the named type) and the node key alone orders it totally —
    /// why [`ReadPosition::Node`] carries a key and no type. Two current
    /// rows `(k, doc)` and `(k, heading)` are distinct one-home keys, but
    /// each lives in its own type's partition, never in one stream (O1 fix
    /// cycle 1).
    ///
    /// SABOTAGE ARM: drop the partition-type check from `validate_batch` ⇒
    /// a `heading` node is admitted into a `doc` partition ⇒ red (and a
    /// key-only cursor could then skip the second of two same-key rows at
    /// a page boundary).
    #[test]
    fn a_partition_holds_only_its_entity_types_nodes() {
        let doc = EntityType::new("doc").expect("type");
        let heading = EntityType::new("heading").expect("type");
        let node = |node_type: &EntityType| Node {
            key: "k".to_owned(),
            node_type: node_type.clone(),
            data: payload(serde_json::json!({})),
        };
        let own = batch(vec![write(
            PartitionId::new(&doc, 1),
            "sv1.a",
            vec![node(&doc)],
        )]);
        assert_eq!(validate_batch(&own), Ok(()));
        let foreign = batch(vec![write(
            PartitionId::new(&doc, 1),
            "sv1.a",
            vec![node(&heading)],
        )]);
        assert!(matches!(
            validate_batch(&foreign),
            Err(GraphError::Refused(_))
        ));
        let both = batch(vec![
            write(PartitionId::new(&doc, 1), "sv1.a", vec![node(&doc)]),
            write(PartitionId::new(&heading, 1), "sv1.b", vec![node(&heading)]),
        ]);
        assert_eq!(validate_batch(&both), Ok(()));
    }

    /// One cursor encoding for every backend (O0 fix cycle 4): a cursor is
    /// the canonical JSON of a stream position — a node key, or the FULL
    /// edge key — so a continuation means the same row on every store, and
    /// a forged or non-canonical cursor is refused before any read.
    ///
    /// SABOTAGE ARM: drop the canonical-form comparison from
    /// `Cursor::position` ⇒ red (the padded cursor is admitted).
    #[test]
    fn a_cursor_is_one_canonical_stream_position() {
        let references = EntityType::new("references").expect("type");
        let node = ReadPosition::Node {
            key: "k1".to_owned(),
        };
        let edge = ReadPosition::Edge {
            from: "k1".to_owned(),
            edge_type: references,
            to: "k2".to_owned(),
        };
        for position in [&node, &edge] {
            assert_eq!(Cursor::after(position).position(), Ok(position.clone()));
        }
        assert_eq!(
            Cursor::after(&node).0,
            r#"{"node":{"key":"k1"}}"#,
            "the encoding is frozen"
        );
        for forged in [
            "k1",
            r#"{"node":{"key":""}}"#,
            r#"{ "node":{"key":"k1"}}"#,
            r#"{"edge":{"from":"k1","edge_type":"references"}}"#,
        ] {
            assert!(
                matches!(
                    Cursor(forged.to_owned()).position(),
                    Err(GraphError::Refused(_))
                ),
                "{forged} must be refused"
            );
        }
        assert_eq!(
            Cursor::after(&ReadPosition::Node {
                key: "k".repeat(MAX_KEY_BYTES + 1)
            })
            .position(),
            Err(GraphError::PayloadTooLarge)
        );
        let doc = EntityType::new("doc").expect("type");
        let mut query = ReadQuery {
            provider: provider(),
            partition_or_type: PartitionOrType::Partition(PartitionId::new(&doc, 1)),
            key_prefix: None,
            limit: 10,
            token: token(),
            cursor: Some(Cursor::after(&edge)),
        };
        assert_eq!(query.validate(), Ok(()), "a partition read continues edges");
        query.partition_or_type = PartitionOrType::Type(doc);
        assert!(
            matches!(query.validate(), Err(GraphError::Refused(_))),
            "a type read has no edge stream"
        );
        query.cursor = Some(Cursor::after(&node));
        assert_eq!(query.validate(), Ok(()));
        query.cursor = Some(Cursor("forged".to_owned()));
        assert!(matches!(query.validate(), Err(GraphError::Refused(_))));
    }

    /// A batch's payload identity is the digest of its canonical JSON (O0
    /// fix cycle 4): equal batches agree, any payload change moves it, and
    /// the digest stops at the payload bound like the length does.
    #[test]
    fn the_payload_digest_is_the_canonical_json_sha256() {
        let doc = EntityType::new("doc").expect("type");
        let node = |key: &str| Node {
            key: key.to_owned(),
            node_type: doc.clone(),
            data: GraphPayload::null(),
        };
        let first = batch(vec![write(
            PartitionId::new(&doc, 1),
            "v1",
            vec![node("a")],
        )]);
        let digest = batch_payload_digest(&first).expect("digest");
        assert_eq!(digest.len(), BATCH_PAYLOAD_DIGEST_BYTES);
        assert_eq!(batch_payload_digest(&first), Ok(digest), "deterministic");
        let canonical = serde_json::to_vec(&first).expect("serialize");
        assert_eq!(
            hex::encode(digest),
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(canonical.as_slice()))
        );
        let mut other = first.clone();
        other.partitions[0].nodes = vec![node("b")];
        assert_ne!(batch_payload_digest(&other), Ok(digest));
        let mut resequenced = first.clone();
        resequenced.seq = 2;
        assert_ne!(batch_payload_digest(&resequenced), Ok(digest));
        let limit = usize::try_from(MAX_BATCH_PAYLOAD_BYTES).expect("bound fits usize");
        let mut oversized = first;
        oversized.partitions[0].nodes[0].data =
            wire_payload(serde_json::Value::String("x".repeat(limit)));
        assert_eq!(
            batch_payload_digest(&oversized),
            Err(GraphError::PayloadTooLarge)
        );
    }

    #[test]
    fn batch_span_over_4096_bytes_is_payload_too_large() {
        assert_eq!(validate_span_text(&"x".repeat(MAX_SPAN_TEXT_BYTES)), Ok(()));
        assert_eq!(
            validate_span_text(&"x".repeat(MAX_SPAN_TEXT_BYTES + 1)),
            Err(GraphError::PayloadTooLarge)
        );
        // Bytes, not chars: 1366 three-byte chars are 4098 bytes.
        assert_eq!(
            validate_span_text(&"\u{20ac}".repeat(1366)),
            Err(GraphError::PayloadTooLarge)
        );
        let span = EntityType::new("span").expect("type");
        let partition = PartitionId::new(&span, 7);
        let at_bound = batch(vec![write(
            partition.clone(),
            &"v".repeat(MAX_SOURCE_VERSION_BYTES),
            Vec::new(),
        )]);
        assert_eq!(validate_batch(&at_bound), Ok(()));
        let oversized = batch(vec![write(
            partition,
            &"v".repeat(MAX_SOURCE_VERSION_BYTES + 1),
            Vec::new(),
        )]);
        assert_eq!(validate_batch(&oversized), Err(GraphError::PayloadTooLarge));
    }

    /// One payload bound for the whole contract (16 MiB): `validate_batch`
    /// refuses a batch whose serialized payload passes it as the typed
    /// `PayloadTooLarge` (never an I/O error from a later CHECK), and
    /// `Capabilities` advertises exactly it.
    ///
    /// SABOTAGE ARM: drop the `batch_payload_len(batch)?` call from
    /// `validate_batch` ⇒ the oversized batch validates and this reds.
    #[test]
    fn batch_payload_over_16_mib_is_payload_too_large() {
        assert_eq!(MAX_BATCH_PAYLOAD_BYTES, 16 * 1024 * 1024);
        assert_eq!(
            Capabilities::v1(true).max_batch_payload_bytes,
            MAX_BATCH_PAYLOAD_BYTES
        );
        let doc = EntityType::new("doc").expect("type");
        let partition = PartitionId::new(&doc, 9);
        let with_text = |bytes: usize| {
            batch(vec![write(
                partition.clone(),
                "v1",
                vec![Node {
                    key: "k".to_owned(),
                    node_type: doc.clone(),
                    data: wire_payload(serde_json::Value::String("x".repeat(bytes))),
                }],
            )])
        };
        let small = with_text(1024);
        let measured = batch_payload_len(&small).expect("a small batch measures");
        assert_eq!(
            measured,
            u64::try_from(serde_json::to_vec(&small).expect("serialize").len()).expect("len"),
            "the payload is the batch's canonical JSON"
        );
        assert_eq!(validate_batch(&small), Ok(()));
        let limit = usize::try_from(MAX_BATCH_PAYLOAD_BYTES).expect("bound fits usize");
        let oversized = with_text(limit);
        assert_eq!(
            batch_payload_len(&oversized),
            Err(GraphError::PayloadTooLarge)
        );
        assert_eq!(validate_batch(&oversized), Err(GraphError::PayloadTooLarge));
        // Just under the bound (the envelope around the text is far below
        // 4 KiB) is admitted.
        let under = with_text(limit - 4096);
        assert_eq!(validate_batch(&under), Ok(()));
    }

    #[test]
    fn checkpoint_over_64kib_is_payload_too_large() {
        let at_bound = vec![0u8; MAX_CHECKPOINT_BYTES];
        let over_bound = vec![0u8; MAX_CHECKPOINT_BYTES + 1];
        assert_eq!(validate_checkpoint(Some(at_bound.as_slice())), Ok(()));
        assert_eq!(
            validate_checkpoint(Some(over_bound.as_slice())),
            Err(GraphError::PayloadTooLarge)
        );
        assert_eq!(validate_checkpoint(None), Ok(()));
        let mut expected = batch(Vec::new());
        expected.expected_checkpoint = Some(vec![1; MAX_CHECKPOINT_BYTES + 1]);
        assert_eq!(validate_batch(&expected), Err(GraphError::PayloadTooLarge));
        let mut installed = batch(Vec::new());
        installed.new_checkpoint = Some(vec![1; MAX_CHECKPOINT_BYTES + 1]);
        assert_eq!(validate_batch(&installed), Err(GraphError::PayloadTooLarge));
        let mut fine = batch(Vec::new());
        fine.new_checkpoint = Some(vec![1; MAX_CHECKPOINT_BYTES]);
        assert_eq!(validate_batch(&fine), Ok(()));
    }

    #[test]
    fn batch_shape_rules_refuse_duplicate_partitions_and_foreign_node_types() {
        let span = EntityType::new("span").expect("type");
        let claim = EntityType::new("claim").expect("type");
        let partition = PartitionId::new(&span, 1);
        let twice = batch(vec![
            write(partition.clone(), "v1", Vec::new()),
            write(partition.clone(), "v2", Vec::new()),
        ]);
        assert!(matches!(
            validate_batch(&twice),
            Err(GraphError::Refused(_))
        ));
        let foreign = batch(vec![write(
            partition,
            "v1",
            vec![Node {
                key: "k".to_owned(),
                node_type: claim,
                data: GraphPayload::null(),
            }],
        )]);
        assert!(matches!(
            validate_batch(&foreign),
            Err(GraphError::Refused(_))
        ));
    }

    /// `validate_batch` mirrors every row CHECK a v1 backend would hit: a
    /// key is 1..=1024 bytes wherever it appears (node, both edge
    /// endpoints, both tombstone forms) and the sequence is
    /// `1..=i64::MAX`, each refused typed before any write, so the
    /// in-memory store can never accept a batch the PostgreSQL rows refuse.
    /// And a key is named once per batch (O0 fix cycle 3): a node or edge
    /// written twice, a tombstone named twice in one write, or a key one
    /// write both writes and tombstones is `Refused` — the PostgreSQL rows
    /// would raise an untyped unique violation on the second insert.
    ///
    /// SABOTAGE ARM: drop the `validate_write_keys(write)?` call (or the
    /// sequence check, or the `validate_distinct_keys(batch)?` call) from
    /// `validate_batch` ⇒ red.
    #[test]
    fn batch_keys_and_sequence_mirror_the_v1_row_bounds() {
        assert_eq!(MAX_KEY_BYTES, 1024);
        assert_eq!(Some(MAX_BATCH_SEQ), u64::try_from(i64::MAX).ok());
        assert_eq!(validate_key("k"), Ok(()));
        assert_eq!(validate_key(&"k".repeat(MAX_KEY_BYTES)), Ok(()));
        assert!(matches!(validate_key(""), Err(GraphError::Refused(_))));
        assert_eq!(
            validate_key(&"k".repeat(MAX_KEY_BYTES + 1)),
            Err(GraphError::PayloadTooLarge)
        );
        let doc = EntityType::new("doc").expect("type");
        let refs = EntityType::new("references").expect("type");
        let partition = PartitionId::new(&doc, 2);
        let node = |key: &str| Node {
            key: key.to_owned(),
            node_type: doc.clone(),
            data: GraphPayload::null(),
        };
        let edge = |from: &str, to: &str| Edge {
            from: from.to_owned(),
            edge_type: refs.clone(),
            to: to.to_owned(),
            data: GraphPayload::null(),
        };
        let with = |nodes: Vec<Node>, edges: Vec<Edge>, tombstones: Vec<Tombstone>| {
            let mut write = write(partition.clone(), "v1", nodes);
            write.edges = edges;
            write.tombstones = tombstones;
            batch(vec![write])
        };
        let long = "k".repeat(MAX_KEY_BYTES + 1);
        assert_eq!(
            validate_batch(&with(
                vec![node(&"k".repeat(MAX_KEY_BYTES))],
                vec![edge("a", "b")],
                Vec::new()
            )),
            Ok(())
        );
        for (what, refused) in [
            (
                "empty node key",
                with(vec![node("")], Vec::new(), Vec::new()),
            ),
            (
                "empty edge source",
                with(Vec::new(), vec![edge("", "b")], Vec::new()),
            ),
            (
                "empty edge target",
                with(Vec::new(), vec![edge("a", "")], Vec::new()),
            ),
            (
                "empty node tombstone",
                with(
                    Vec::new(),
                    Vec::new(),
                    vec![Tombstone::Node {
                        key: String::new(),
                        node_type: doc.clone(),
                    }],
                ),
            ),
        ] {
            assert!(
                matches!(validate_batch(&refused), Err(GraphError::Refused(_))),
                "{what} must be the typed Refused"
            );
        }
        for (what, oversized) in [
            ("node key", with(vec![node(&long)], Vec::new(), Vec::new())),
            (
                "edge source",
                with(Vec::new(), vec![edge(&long, "b")], Vec::new()),
            ),
            (
                "edge target",
                with(Vec::new(), vec![edge("a", &long)], Vec::new()),
            ),
            (
                "edge tombstone",
                with(
                    Vec::new(),
                    Vec::new(),
                    vec![Tombstone::Edge {
                        from: "a".to_owned(),
                        edge_type: refs.clone(),
                        to: long.clone(),
                    }],
                ),
            ),
        ] {
            assert_eq!(
                validate_batch(&oversized),
                Err(GraphError::PayloadTooLarge),
                "a 1025-byte {what} must be the typed PayloadTooLarge"
            );
        }
        let mut zero = batch(Vec::new());
        zero.seq = 0;
        assert!(matches!(validate_batch(&zero), Err(GraphError::Refused(_))));
        let mut past = batch(Vec::new());
        past.seq = MAX_BATCH_SEQ + 1;
        assert!(matches!(validate_batch(&past), Err(GraphError::Refused(_))));
        let mut last = batch(Vec::new());
        last.seq = MAX_BATCH_SEQ;
        assert_eq!(validate_batch(&last), Ok(()));

        // A key is named once per batch.
        let claim = EntityType::new("claim").expect("type");
        let defines = EntityType::new("defines").expect("type");
        let other = PartitionId::new(&doc, 3);
        let node_tombstone = |key: &str| Tombstone::Node {
            key: key.to_owned(),
            node_type: doc.clone(),
        };
        let edge_tombstone = |from: &str, to: &str| Tombstone::Edge {
            from: from.to_owned(),
            edge_type: refs.clone(),
            to: to.to_owned(),
        };
        for (what, refused) in [
            (
                "one node key written twice in one write",
                with(vec![node("a"), node("a")], Vec::new(), Vec::new()),
            ),
            (
                "one node key written into two partitions of one batch",
                batch(vec![
                    write(partition.clone(), "v1", vec![node("a")]),
                    write(other.clone(), "v1", vec![node("a")]),
                ]),
            ),
            (
                "one edge written twice",
                with(Vec::new(), vec![edge("a", "b"), edge("a", "b")], Vec::new()),
            ),
            (
                "a node both written and tombstoned in one write",
                with(vec![node("a")], Vec::new(), vec![node_tombstone("a")]),
            ),
            (
                "an edge both written and tombstoned in one write",
                with(
                    Vec::new(),
                    vec![edge("a", "b")],
                    vec![edge_tombstone("a", "b")],
                ),
            ),
            (
                "one node tombstoned twice in one write",
                with(
                    Vec::new(),
                    Vec::new(),
                    vec![node_tombstone("a"), node_tombstone("a")],
                ),
            ),
            (
                "one edge tombstoned twice in one write",
                with(
                    Vec::new(),
                    Vec::new(),
                    vec![edge_tombstone("a", "b"), edge_tombstone("a", "b")],
                ),
            ),
        ] {
            assert!(
                matches!(validate_batch(&refused), Err(GraphError::Refused(_))),
                "{what} must be the typed Refused"
            );
        }
        // Distinct keys stay admitted: one key under two types (two
        // partitions), one endpoint pair under two edge types, and an
        // explicit move (tombstone in one partition, write in another).
        let moved = write(other, "v1", vec![node("a")]);
        let mut retired = write(partition.clone(), "v1", Vec::new());
        retired.tombstones = vec![node_tombstone("a")];
        for (what, admitted) in [
            (
                "one key under two types",
                batch(vec![
                    write(partition.clone(), "v1", vec![node("a")]),
                    write(
                        PartitionId::new(&claim, 2),
                        "v1",
                        vec![Node {
                            key: "a".to_owned(),
                            node_type: claim.clone(),
                            data: GraphPayload::null(),
                        }],
                    ),
                ]),
            ),
            (
                "one endpoint pair under two edge types",
                with(
                    Vec::new(),
                    vec![
                        edge("a", "b"),
                        Edge {
                            from: "a".to_owned(),
                            edge_type: defines.clone(),
                            to: "b".to_owned(),
                            data: GraphPayload::null(),
                        },
                    ],
                    Vec::new(),
                ),
            ),
            ("an explicit move", batch(vec![retired, moved])),
        ] {
            assert_eq!(validate_batch(&admitted), Ok(()), "{what} is admitted");
        }
    }

    #[test]
    fn the_trait_is_object_safe() {
        let mut stores: Vec<Box<dyn GraphStore>> = vec![Box::new(MemGraphStore::new())];
        let store: &mut dyn GraphStore = stores[0].as_mut();
        assert_eq!(store.capabilities().max_read_limit, 1000);
        fn takes_dyn(store: &dyn GraphStore) -> u32 {
            store.capabilities().max_read_limit
        }
        assert_eq!(takes_dyn(stores[0].as_ref()), 1000);
    }

    #[test]
    fn commit_outcomes_and_batches_round_trip_strictly() {
        let outcome = CommitOutcome::CheckpointConflict {
            current: Some(vec![0xde, 0xad]),
        };
        let json = serde_json::to_string(&outcome).expect("serialize");
        assert_eq!(json, r#"{"checkpoint_conflict":{"current":"dead"}}"#);
        let back: CommitOutcome = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, outcome);
        let mut value = serde_json::to_value(batch(Vec::new())).expect("batch to value");
        assert_eq!(value["expected_checkpoint"], serde_json::Value::Null);
        value["unexpected"] = serde_json::Value::Bool(true);
        assert!(
            serde_json::from_value::<Batch>(value).is_err(),
            "unknown field refused"
        );
    }
}
