//! `MemGraphStore`: the in-memory backend for unit tests and the
//! conformance suite.
//!
//! **Built by the O1 pg-store lane; test-only by design.** It implements
//! every rule of the store contract (the module docs of
//! [`crate::graph::store`]) and passes all fifteen conformance cases
//! (`tests/conformance_mem.rs`). No production path uses it: in the real
//! daemon the platform publish transaction drives the PostgreSQL store
//! (`observatory::graph_pg::PgGraphStore`, composed by the platform
//! composition root since the O1 Integrate step). It mirrors that backend's
//! row model so the two can
//! be compared rule for rule:
//!
//! * **Epoch-ranged rows.** Nodes and edges carry `valid_from` /
//!   `valid_to` epochs per provider and partition; a row is current while
//!   `valid_to` is `None`, and a read at epoch `E` sees
//!   `valid_from <= E < valid_to`. A commit, a rollback and a purge each
//!   open a NEW epoch (the previous one is stamped superseded), so an earlier
//!   retained token still reads what it read.
//! * **One store-wide epoch line.** Like the PostgreSQL store's per-tenant
//!   epochs, every provider's commits share one epoch counter; epoch `0` is
//!   the origin before the first commit (it reads empty while current and is
//!   expired once superseded, since no record of it exists).
//! * **Service and incarnation.** Tokens are
//!   `obs1.mem.<incarnation>.<epoch>`; [`MemGraphStore::reincarnate`]
//!   simulates a restore, after which every earlier token is
//!   [`GraphError::TokenReset`]. The store has no service identity until its
//!   first provider registers (the PostgreSQL store mints its tenant's
//!   service row with the first registration), so a token or read before
//!   then is [`GraphError::Refused`].
//! * **No clock of its own.** The crate is pure, so the store's clock is a
//!   value the test sets ([`MemGraphStore::at`], [`MemGraphStore::set_clock`];
//!   [`MemGraphStore::new`] starts at the Unix epoch origin). Commits stamp
//!   `committed_at` / `superseded_at` with it. Retention is MARKED only by
//!   [`GraphStore::expire_epochs`] judged by the CALLER's `now`; the store
//!   clock is the second belt the PostgreSQL store's `now()` is (a read
//!   refuses a row the store clock already puts past its window), never a
//!   way to extend one.
//! * **Begun batches live on the handle.** `begin` validates the batch
//!   ([`validate_batch`]), digests its payload ([`batch_payload_digest`]) and
//!   keeps it until `commit`; a recorded outcome keeps the sequence and the
//!   payload digest, so a retry is answered from it and another payload under
//!   a used id is refused.
//!
//! What it deliberately does not model: physical reclamation (marked epochs
//! and results stay, as in the PostgreSQL rows: DEF-2103) and transactions
//! (each call is atomic: a refusal mutates nothing).

use std::collections::{BTreeMap, BTreeSet, HashSet};

use crate::graph::store::{
    BATCH_PAYLOAD_DIGEST_BYTES, BATCH_RESULT_RETENTION_HOURS, Batch, BatchMode, Capabilities,
    CommitOutcome, ContentVersion, Cursor, Edge, GraphError, GraphStore, NAMESPACE, Node,
    PartitionContentVersion, PartitionOrType, PartitionWrite, ProviderSpec, ProviderState,
    ReadPage, ReadPosition, ReadQuery, SUPERSEDED_EPOCH_RETENTION_HOURS, Tombstone,
    batch_payload_digest, validate_batch,
};
use crate::graph::store::{
    BatchId, Epoch, PartitionId, ProviderId, ReadToken, SourceVersion, UnixMillis,
};

/// The service label of every `MemGraphStore` read token.
pub const SERVICE: &str = "mem";

/// The refusal before the first provider registration: there is no service
/// identity to mint or judge a token against yet.
pub const NO_SERVICE: &str = "the store has no service identity until its first provider registers";

const HOUR_MILLIS: u64 = 3_600_000;

/// `stamp + hours <= now`: the window that started at `stamp` has passed at
/// `now` (the PostgreSQL spelling is `stamp <= now - interval 'hours'`).
fn window_passed(stamp: UnixMillis, hours: u32, now: UnixMillis) -> bool {
    stamp
        .0
        .saturating_add(u64::from(hours).saturating_mul(HOUR_MILLIS))
        <= now.0
}

/// A row is visible at epoch `e` when `valid_from <= e < valid_to`.
fn visible(valid_from: u64, valid_to: Option<u64>, e: u64) -> bool {
    valid_from <= e && valid_to.is_none_or(|to| to > e)
}

/// One epoch's stamps (the `observatory_graph.epochs` row): `committed_at`
/// and `superseded_at` by the store clock, `expired_at` by the caller's
/// `now` that marked it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpochRecord {
    /// When the epoch opened (store clock).
    pub committed_at: UnixMillis,
    /// When a newer epoch replaced it as current (store clock); `None` for
    /// the current epoch.
    pub superseded_at: Option<UnixMillis>,
    /// When `expire_epochs(now)` marked it (the caller's `now`).
    pub expired_at: Option<UnixMillis>,
}

#[derive(Debug, Clone, PartialEq)]
struct NodeRow {
    provider: ProviderId,
    partition: PartitionId,
    node: Node,
    valid_from: u64,
    valid_to: Option<u64>,
}

impl NodeRow {
    fn is_current(&self) -> bool {
        self.valid_to.is_none()
    }

    fn names(&self, key: &str, node_type: &str) -> bool {
        self.node.key == key && self.node.node_type.as_str() == node_type
    }
}

#[derive(Debug, Clone, PartialEq)]
struct EdgeRow {
    provider: ProviderId,
    partition: PartitionId,
    edge: Edge,
    valid_from: u64,
    valid_to: Option<u64>,
}

impl EdgeRow {
    fn is_current(&self) -> bool {
        self.valid_to.is_none()
    }

    fn names(&self, from: &str, edge_type: &str, to: &str) -> bool {
        self.edge.from == from && self.edge.edge_type.as_str() == edge_type && self.edge.to == to
    }

    fn sort_key(&self) -> (&str, &str, &str) {
        (
            self.edge.from.as_str(),
            self.edge.edge_type.as_str(),
            self.edge.to.as_str(),
        )
    }
}

/// A retired key, recorded at the epoch that closed it (the
/// `observatory_graph.tombstones` row; not readable through the trait).
#[derive(Debug, Clone, PartialEq)]
struct TombstoneRow {
    provider: ProviderId,
    partition: PartitionId,
    key: String,
    epoch: u64,
}

/// One partition's recorded version (the `observatory_graph.
/// partition_versions` row).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PartitionVersionRecord {
    /// The source version of its last applied write; `None` once a rollback
    /// or purge cleared it.
    pub source_version: Option<SourceVersion>,
    /// The content version that write was assigned (its commit epoch);
    /// `None` once cleared.
    pub content_version: Option<ContentVersion>,
    /// The epoch of the last change to this row.
    pub epoch: Epoch,
}

#[derive(Debug, Clone, PartialEq)]
struct ResultRow {
    seq: u64,
    payload_digest: [u8; BATCH_PAYLOAD_DIGEST_BYTES],
    outcome: CommitOutcome,
    committed_at: UnixMillis,
    expired_at: Option<UnixMillis>,
}

#[derive(Debug, Clone, PartialEq)]
struct Begun {
    batch: Batch,
    payload_digest: [u8; BATCH_PAYLOAD_DIGEST_BYTES],
}

type BatchKey = (ProviderId, BatchId);

/// The in-memory store (test-only; see the module docs).
#[derive(Debug, Clone, PartialEq)]
pub struct MemGraphStore {
    incarnation: u64,
    clock: UnixMillis,
    current: u64,
    epochs: BTreeMap<u64, EpochRecord>,
    providers: BTreeSet<ProviderId>,
    nodes: Vec<NodeRow>,
    edges: Vec<EdgeRow>,
    tombstones: Vec<TombstoneRow>,
    versions: BTreeMap<(ProviderId, PartitionId), PartitionVersionRecord>,
    checkpoints: BTreeMap<ProviderId, Vec<u8>>,
    results: BTreeMap<BatchKey, ResultRow>,
    begun: BTreeMap<BatchKey, Begun>,
}

impl Default for MemGraphStore {
    fn default() -> Self {
        MemGraphStore::new()
    }
}

impl MemGraphStore {
    /// An empty store whose clock sits at the Unix epoch origin.
    #[must_use]
    pub fn new() -> MemGraphStore {
        MemGraphStore::at(UnixMillis(0))
    }

    /// An empty store whose clock reads `now`.
    #[must_use]
    pub fn at(now: UnixMillis) -> MemGraphStore {
        MemGraphStore {
            incarnation: 1,
            clock: now,
            current: 0,
            epochs: BTreeMap::new(),
            providers: BTreeSet::new(),
            nodes: Vec::new(),
            edges: Vec::new(),
            tombstones: Vec::new(),
            versions: BTreeMap::new(),
            checkpoints: BTreeMap::new(),
            results: BTreeMap::new(),
            begun: BTreeMap::new(),
        }
    }

    /// Move the store's own clock (the stamp of later commits and the second
    /// retention belt). It never marks anything: marking is
    /// [`GraphStore::expire_epochs`]'s, judged by the caller's `now`.
    pub fn set_clock(&mut self, now: UnixMillis) {
        self.clock = now;
    }

    /// The store's own clock.
    #[must_use]
    pub fn clock(&self) -> UnixMillis {
        self.clock
    }

    /// Simulate a restore: a new incarnation, after which every token the
    /// store issued before is [`GraphError::TokenReset`] (resnapshot).
    pub fn reincarnate(&mut self) {
        self.incarnation = self.incarnation.saturating_add(1);
    }

    /// The current incarnation label of this store's tokens.
    #[must_use]
    pub fn incarnation(&self) -> String {
        self.incarnation.to_string()
    }

    /// The tombstones recorded for `provider`, as `(partition, key, epoch)`
    /// (an inspection aid for unit tests; the trait does not read them).
    #[must_use]
    pub fn tombstones_of(&self, provider: &ProviderId) -> Vec<(PartitionId, String, Epoch)> {
        self.tombstones
            .iter()
            .filter(|row| &row.provider == provider)
            .map(|row| (row.partition.clone(), row.key.clone(), Epoch(row.epoch)))
            .collect()
    }

    /// One partition's recorded version row (an inspection aid for unit
    /// tests; `provider_state` reports only the uncleared source versions).
    #[must_use]
    pub fn partition_version(
        &self,
        provider: &ProviderId,
        partition: &PartitionId,
    ) -> Option<PartitionVersionRecord> {
        self.versions
            .get(&(provider.clone(), partition.clone()))
            .cloned()
    }

    /// One epoch's stamps (an inspection aid for unit tests); `None` for the
    /// origin epoch `0`, which has no record.
    #[must_use]
    pub fn epoch_record(&self, epoch: Epoch) -> Option<EpochRecord> {
        self.epochs.get(&epoch.0).copied()
    }

    fn token(&self, epoch: u64) -> Result<ReadToken, GraphError> {
        ReadToken::new(SERVICE, &self.incarnation(), Epoch(epoch))
    }

    fn require_service(&self) -> Result<(), GraphError> {
        if self.providers.is_empty() {
            Err(GraphError::Refused(NO_SERVICE.to_owned()))
        } else {
            Ok(())
        }
    }

    fn require_provider(&self, provider: &ProviderId) -> Result<(), GraphError> {
        if self.providers.contains(provider) {
            Ok(())
        } else {
            Err(GraphError::Refused(format!(
                "provider {provider} is not registered"
            )))
        }
    }

    fn epoch_past_retention(&self, record: &EpochRecord) -> bool {
        record.expired_at.is_some()
            || record
                .superseded_at
                .is_some_and(|at| window_passed(at, SUPERSEDED_EPOCH_RETENTION_HOURS, self.clock))
    }

    fn result_retained(&self, row: &ResultRow) -> bool {
        row.expired_at.is_none()
            && !window_passed(row.committed_at, BATCH_RESULT_RETENTION_HOURS, self.clock)
    }

    /// Judge a token exactly as a read does; the epoch it may read.
    fn judge(&self, token: &ReadToken) -> Result<u64, GraphError> {
        self.require_service()?;
        if token.service() != SERVICE {
            return Err(GraphError::TokenInvalid);
        }
        if token.incarnation() != self.incarnation() {
            return Err(GraphError::TokenReset);
        }
        let epoch = token.epoch().0;
        if epoch == self.current {
            return Ok(epoch);
        }
        match self.epochs.get(&epoch) {
            Some(record) if self.epoch_past_retention(record) => Err(GraphError::EpochExpired),
            Some(_) => Ok(epoch),
            // The origin epoch, superseded by the first commit, has no record.
            None if epoch == 0 => Err(GraphError::EpochExpired),
            None => Err(GraphError::TokenInvalid),
        }
    }

    fn last_seq(&self, provider: &ProviderId) -> Option<u64> {
        self.results
            .iter()
            .filter(|((owner, _), _)| owner == provider)
            .map(|(_, row)| row.seq)
            .max()
    }

    /// Open a new epoch stamped by the store clock; the previous current
    /// epoch becomes superseded.
    fn open_epoch(&mut self) -> u64 {
        let previous = self.current;
        if let Some(record) = self.epochs.get_mut(&previous)
            && record.superseded_at.is_none()
        {
            record.superseded_at = Some(self.clock);
        }
        let epoch = previous.saturating_add(1);
        self.epochs.insert(
            epoch,
            EpochRecord {
                committed_at: self.clock,
                superseded_at: None,
                expired_at: None,
            },
        );
        self.current = epoch;
        epoch
    }

    fn version_matches(&self, provider: &ProviderId, write: &PartitionWrite) -> bool {
        self.versions
            .get(&(provider.clone(), write.partition.clone()))
            .and_then(|row| row.source_version.as_ref())
            == Some(&write.source_version)
    }

    fn record(&mut self, key: BatchKey, begun: &Begun, outcome: CommitOutcome) -> CommitOutcome {
        self.begun.remove(&key);
        self.results.insert(
            key,
            ResultRow {
                seq: begun.batch.seq,
                payload_digest: begun.payload_digest,
                outcome: outcome.clone(),
                committed_at: self.clock,
                expired_at: None,
            },
        );
        outcome
    }

    /// The current rows this batch's changed partition writes close: a
    /// `Replace` write's whole partition, a `Patch` write's same-partition
    /// rows of the keys it writes, and every tombstoned key of the write's
    /// partition. Closes never reach another partition (one home is the
    /// store's, not a writer's convention).
    fn closed_rows(
        &self,
        provider: &ProviderId,
        mode: BatchMode,
        changed: &[&PartitionWrite],
    ) -> (HashSet<usize>, HashSet<usize>) {
        let mut nodes = HashSet::new();
        let mut edges = HashSet::new();
        for write in changed {
            let in_partition_node = |row: &NodeRow| {
                &row.provider == provider && row.partition == write.partition && row.is_current()
            };
            let in_partition_edge = |row: &EdgeRow| {
                &row.provider == provider && row.partition == write.partition && row.is_current()
            };
            for (index, row) in self.nodes.iter().enumerate() {
                if !in_partition_node(row) {
                    continue;
                }
                let written = match mode {
                    BatchMode::Replace => true,
                    BatchMode::Patch => write
                        .nodes
                        .iter()
                        .any(|node| row.names(&node.key, node.node_type.as_str())),
                };
                let retired = write.tombstones.iter().any(|tombstone| match tombstone {
                    Tombstone::Node { key, node_type } => row.names(key, node_type.as_str()),
                    Tombstone::Edge { .. } => false,
                });
                if written || retired {
                    nodes.insert(index);
                }
            }
            for (index, row) in self.edges.iter().enumerate() {
                if !in_partition_edge(row) {
                    continue;
                }
                let written = match mode {
                    BatchMode::Replace => true,
                    BatchMode::Patch => write
                        .edges
                        .iter()
                        .any(|edge| row.names(&edge.from, edge.edge_type.as_str(), &edge.to)),
                };
                let retired = write.tombstones.iter().any(|tombstone| match tombstone {
                    Tombstone::Edge {
                        from,
                        edge_type,
                        to,
                    } => row.names(from, edge_type.as_str(), to),
                    Tombstone::Node { .. } => false,
                });
                if written || retired {
                    edges.insert(index);
                }
            }
        }
        (nodes, edges)
    }

    /// One home: after this batch's closes, no key it inserts may still be
    /// current in another partition of the provider. Checked in insert order
    /// (partition by partition, nodes before edges), the order the
    /// PostgreSQL store's unique indexes would raise in, so both backends
    /// name the same first violation.
    fn check_one_home(
        &self,
        provider: &ProviderId,
        changed: &[&PartitionWrite],
        closed: &(HashSet<usize>, HashSet<usize>),
    ) -> Result<(), GraphError> {
        for write in changed {
            for node in &write.nodes {
                let home = self.nodes.iter().enumerate().find(|(index, row)| {
                    &row.provider == provider
                        && row.is_current()
                        && row.names(&node.key, node.node_type.as_str())
                        && !closed.0.contains(index)
                });
                if let Some((_, row)) = home
                    && row.partition != write.partition
                {
                    return Err(GraphError::OneHome {
                        key: node.key.clone(),
                        existing_partition: row.partition.clone(),
                    });
                }
            }
            for edge in &write.edges {
                let home = self.edges.iter().enumerate().find(|(index, row)| {
                    &row.provider == provider
                        && row.is_current()
                        && row.names(&edge.from, edge.edge_type.as_str(), &edge.to)
                        && !closed.1.contains(index)
                });
                if let Some((_, row)) = home
                    && row.partition != write.partition
                {
                    return Err(GraphError::OneHome {
                        key: edge.home_key(),
                        existing_partition: row.partition.clone(),
                    });
                }
            }
        }
        Ok(())
    }

    /// Apply the changed partition writes at `epoch`: every close first,
    /// then every insert, then the partition versions.
    fn apply(
        &mut self,
        provider: &ProviderId,
        changed: &[&PartitionWrite],
        closed: &(HashSet<usize>, HashSet<usize>),
        epoch: u64,
    ) {
        for index in &closed.0 {
            if let Some(row) = self.nodes.get_mut(*index) {
                row.valid_to = Some(epoch);
            }
        }
        for index in &closed.1 {
            if let Some(row) = self.edges.get_mut(*index) {
                row.valid_to = Some(epoch);
            }
        }
        for write in changed {
            for tombstone in &write.tombstones {
                let key = match tombstone {
                    Tombstone::Node { key, .. } => key.clone(),
                    Tombstone::Edge {
                        from,
                        edge_type,
                        to,
                    } => format!("{from}-[{edge_type}]->{to}"),
                };
                self.tombstones.push(TombstoneRow {
                    provider: provider.clone(),
                    partition: write.partition.clone(),
                    key,
                    epoch,
                });
            }
        }
        for write in changed {
            for node in &write.nodes {
                self.nodes.push(NodeRow {
                    provider: provider.clone(),
                    partition: write.partition.clone(),
                    node: node.clone(),
                    valid_from: epoch,
                    valid_to: None,
                });
            }
            for edge in &write.edges {
                self.edges.push(EdgeRow {
                    provider: provider.clone(),
                    partition: write.partition.clone(),
                    edge: edge.clone(),
                    valid_from: epoch,
                    valid_to: None,
                });
            }
        }
        for write in changed {
            self.versions.insert(
                (provider.clone(), write.partition.clone()),
                PartitionVersionRecord {
                    source_version: Some(write.source_version.clone()),
                    content_version: Some(ContentVersion(epoch)),
                    epoch: Epoch(epoch),
                },
            );
        }
    }

    /// Close one partition's whole current content at `epoch` and clear its
    /// source version (rollback, purge).
    fn clear_partition(&mut self, provider: &ProviderId, partition: &PartitionId, epoch: u64) {
        for row in &mut self.nodes {
            if &row.provider == provider && &row.partition == partition && row.is_current() {
                row.valid_to = Some(epoch);
            }
        }
        for row in &mut self.edges {
            if &row.provider == provider && &row.partition == partition && row.is_current() {
                row.valid_to = Some(epoch);
            }
        }
        if let Some(row) = self
            .versions
            .get_mut(&(provider.clone(), partition.clone()))
        {
            row.source_version = None;
            row.content_version = None;
            row.epoch = Epoch(epoch);
        }
    }
}

impl GraphStore for MemGraphStore {
    fn register_provider(&mut self, spec: ProviderSpec) -> Result<(), GraphError> {
        if spec.namespace != NAMESPACE {
            return Err(GraphError::Refused(format!(
                "namespace {} is not {NAMESPACE}",
                spec.namespace
            )));
        }
        // v1 records the provider identity only (the PostgreSQL row has no
        // entity-type column), so a re-registration is idempotent.
        self.providers.insert(spec.provider);
        Ok(())
    }

    fn begin(&mut self, batch: &Batch) -> Result<BatchId, GraphError> {
        validate_batch(batch)?;
        let payload_digest = batch_payload_digest(batch)?;
        self.require_provider(&batch.provider)?;
        let key = (batch.provider.clone(), batch.batch_id.clone());
        if let Some(row) = self.results.get(&key) {
            // A retry of a recorded id (retained or past retention) is
            // admitted only with its own payload; no sequence check, since
            // its outcome already consumed its sequence.
            return if row.payload_digest == payload_digest {
                Ok(batch.batch_id.clone())
            } else {
                Err(GraphError::Refused(format!(
                    "batch {} of provider {} was recorded with another payload",
                    batch.batch_id, batch.provider
                )))
            };
        }
        if let Some(begun) = self.begun.get(&key) {
            return if begun.payload_digest == payload_digest {
                Ok(batch.batch_id.clone())
            } else {
                Err(GraphError::Refused(format!(
                    "batch {} of provider {} was begun with another payload",
                    batch.batch_id, batch.provider
                )))
            };
        }
        if let Some(last) = self.last_seq(&batch.provider)
            && batch.seq <= last
        {
            return Err(GraphError::Refused(format!(
                "batch sequence {} is at or below provider {}'s last recorded sequence {last}",
                batch.seq, batch.provider
            )));
        }
        self.begun.insert(
            key,
            Begun {
                batch: batch.clone(),
                payload_digest,
            },
        );
        Ok(batch.batch_id.clone())
    }

    fn commit(
        &mut self,
        provider: ProviderId,
        batch: BatchId,
    ) -> Result<CommitOutcome, GraphError> {
        let key = (provider, batch);
        if let Some(row) = self.results.get(&key) {
            return if self.result_retained(row) {
                Ok(row.outcome.clone())
            } else {
                Err(GraphError::RetryExpired)
            };
        }
        let Some(begun) = self.begun.get(&key).cloned() else {
            return Err(GraphError::Refused(format!(
                "batch {} of provider {} was never begun on this store",
                key.1, key.0
            )));
        };
        let provider = key.0.clone();
        if let Some(last) = self.last_seq(&provider)
            && begun.batch.seq <= last
        {
            self.begun.remove(&key);
            return Err(GraphError::Refused(format!(
                "batch sequence {} is at or below provider {provider}'s last recorded sequence {last}",
                begun.batch.seq
            )));
        }
        let current_checkpoint = self.checkpoints.get(&provider).cloned();
        if begun.batch.expected_checkpoint != current_checkpoint {
            let outcome = CommitOutcome::CheckpointConflict {
                current: current_checkpoint,
            };
            return Ok(self.record(key, &begun, outcome));
        }
        let changed: Vec<&PartitionWrite> = begun
            .batch
            .partitions
            .iter()
            .filter(|write| !self.version_matches(&provider, write))
            .collect();
        if !begun.batch.partitions.is_empty() && changed.is_empty() {
            // Every partition already holds its source version: nothing
            // moves, not the epoch and not the checkpoint.
            let outcome = CommitOutcome::Unchanged {
                epoch: Epoch(self.current),
                read_token: self.token(self.current)?,
            };
            return Ok(self.record(key, &begun, outcome));
        }
        let closed = self.closed_rows(&provider, begun.batch.mode, &changed);
        if let Err(refusal) = self.check_one_home(&provider, &changed, &closed) {
            // Refused before any write and before the outcome: consumes
            // nothing.
            self.begun.remove(&key);
            return Err(refusal);
        }
        let epoch = self.open_epoch();
        if let Some(checkpoint) = &begun.batch.new_checkpoint {
            self.checkpoints
                .insert(provider.clone(), checkpoint.clone());
        }
        self.apply(&provider, &changed, &closed, epoch);
        let content_versions = changed
            .iter()
            .map(|write| PartitionContentVersion {
                partition: write.partition.clone(),
                content_version: ContentVersion(epoch),
            })
            .collect();
        let outcome = CommitOutcome::Committed {
            epoch: Epoch(epoch),
            read_token: self.token(epoch)?,
            content_versions,
        };
        Ok(self.record(key, &begun, outcome))
    }

    fn batch_result(
        &self,
        provider: ProviderId,
        batch: BatchId,
    ) -> Result<Option<CommitOutcome>, GraphError> {
        Ok(self
            .results
            .get(&(provider, batch))
            .filter(|row| self.result_retained(row))
            .map(|row| row.outcome.clone()))
    }

    fn provider_state(
        &self,
        provider: ProviderId,
        at: Option<&ReadToken>,
    ) -> Result<ProviderState, GraphError> {
        self.require_provider(&provider)?;
        if let Some(token) = at {
            let epoch = self.judge(token)?;
            if epoch != self.current {
                return Err(GraphError::Refused(format!(
                    "provider state is current-only: the token reads epoch {epoch}, the current epoch is {}",
                    self.current
                )));
            }
        }
        let partition_versions = self
            .versions
            .iter()
            .filter(|((owner, _), _)| owner == &provider)
            .filter_map(|((_, partition), row)| {
                row.source_version
                    .clone()
                    .map(|version| (partition.clone(), version))
            })
            .collect();
        Ok(ProviderState {
            epoch: Epoch(self.current),
            checkpoint: self.checkpoints.get(&provider).cloned(),
            partition_versions,
            last_seq: self.last_seq(&provider),
            provider,
        })
    }

    fn read(&self, query: ReadQuery) -> Result<ReadPage, GraphError> {
        query.validate()?;
        let epoch = self.judge(&query.token)?;
        let position = query.cursor.as_ref().map(Cursor::position).transpose()?;
        let prefix = query.key_prefix.as_deref().unwrap_or("");
        let limit = usize::try_from(query.limit)
            .map_err(|_| GraphError::Refused("read limit does not fit".to_owned()))?;

        let after_node = match &position {
            Some(ReadPosition::Node { key }) => Some(key.as_str()),
            _ => None,
        };
        let skip_nodes = matches!(position, Some(ReadPosition::Edge { .. }));
        let mut nodes: Vec<&Node> = if skip_nodes {
            Vec::new()
        } else {
            self.nodes
                .iter()
                .filter(|row| row.provider == query.provider)
                .filter(|row| visible(row.valid_from, row.valid_to, epoch))
                .filter(|row| match &query.partition_or_type {
                    PartitionOrType::Partition(partition) => &row.partition == partition,
                    PartitionOrType::Type(entity_type) => &row.node.node_type == entity_type,
                })
                .filter(|row| row.node.key.starts_with(prefix))
                .filter(|row| after_node.is_none_or(|after| row.node.key.as_str() > after))
                .map(|row| &row.node)
                .collect()
        };
        nodes.sort_by(|a, b| {
            (a.key.as_str(), a.node_type.as_str()).cmp(&(b.key.as_str(), b.node_type.as_str()))
        });

        if nodes.len() > limit {
            nodes.truncate(limit);
            let next = nodes.last().map(|node| {
                Cursor::after(&ReadPosition::Node {
                    key: node.key.clone(),
                })
            });
            return Ok(ReadPage {
                nodes: nodes.into_iter().cloned().collect(),
                edges: Vec::new(),
                next,
                truncated: true,
            });
        }

        let mut edges: Vec<&EdgeRow> = match &query.partition_or_type {
            // A type read has no edge stream.
            PartitionOrType::Type(_) => Vec::new(),
            PartitionOrType::Partition(partition) => self
                .edges
                .iter()
                .filter(|row| row.provider == query.provider && &row.partition == partition)
                .filter(|row| visible(row.valid_from, row.valid_to, epoch))
                .filter(|row| row.edge.from.starts_with(prefix))
                .filter(|row| match &position {
                    Some(ReadPosition::Edge {
                        from,
                        edge_type,
                        to,
                    }) => row.sort_key() > (from.as_str(), edge_type.as_str(), to.as_str()),
                    _ => true,
                })
                .collect(),
        };
        edges.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));

        let remaining = limit - nodes.len();
        let (edges, next) = if edges.len() > remaining {
            edges.truncate(remaining);
            let next = match edges.last() {
                Some(row) => Cursor::after(&ReadPosition::Edge {
                    from: row.edge.from.clone(),
                    edge_type: row.edge.edge_type.clone(),
                    to: row.edge.to.clone(),
                }),
                // The node stream filled the page exactly and edges follow.
                None => match nodes.last() {
                    Some(node) => Cursor::after(&ReadPosition::Node {
                        key: node.key.clone(),
                    }),
                    None => {
                        return Err(GraphError::Refused(
                            "an empty page cannot be truncated".to_owned(),
                        ));
                    }
                },
            };
            (edges, Some(next))
        } else {
            (edges, None)
        };
        let truncated = next.is_some();
        Ok(ReadPage {
            nodes: nodes.into_iter().cloned().collect(),
            edges: edges.into_iter().map(|row| row.edge.clone()).collect(),
            next,
            truncated,
        })
    }

    fn current_token(&self) -> Result<ReadToken, GraphError> {
        self.require_service()?;
        self.token(self.current)
    }

    fn rollback_partition(
        &mut self,
        provider: ProviderId,
        partition: PartitionId,
    ) -> Result<(), GraphError> {
        self.require_provider(&provider)?;
        let epoch = self.open_epoch();
        self.clear_partition(&provider, &partition, epoch);
        Ok(())
    }

    fn purge_provider(&mut self, provider: ProviderId) -> Result<(), GraphError> {
        self.require_provider(&provider)?;
        let epoch = self.open_epoch();
        let partitions: Vec<PartitionId> = self
            .versions
            .keys()
            .filter(|(owner, _)| owner == &provider)
            .map(|(_, partition)| partition.clone())
            .collect();
        for partition in &partitions {
            self.clear_partition(&provider, partition, epoch);
        }
        Ok(())
    }

    fn expire_epochs(&mut self, now: UnixMillis) -> Result<u64, GraphError> {
        let mut marked = 0_u64;
        for record in self.epochs.values_mut() {
            let passed = record
                .superseded_at
                .is_some_and(|at| window_passed(at, SUPERSEDED_EPOCH_RETENTION_HOURS, now));
            if record.expired_at.is_none() && passed {
                record.expired_at = Some(now);
                marked += 1;
            }
        }
        for row in self.results.values_mut() {
            if row.expired_at.is_none()
                && window_passed(row.committed_at, BATCH_RESULT_RETENTION_HOURS, now)
            {
                row.expired_at = Some(now);
                marked += 1;
            }
        }
        Ok(marked)
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities::v1(false)
    }
}

#[cfg(test)]
mod tests {
    use super::{MemGraphStore, NO_SERVICE, SERVICE};
    use crate::graph::store::{
        Batch, BatchMode, CommitOutcome, ContentVersion, Cursor, Edge, GraphError, GraphStore,
        NAMESPACE, Node, PartitionOrType, PartitionWrite, ProviderSpec, ReadPage, ReadPosition,
        ReadQuery, Tombstone,
    };
    use crate::graph::store::{
        BatchId, EntityType, Epoch, GraphPayload, PartitionId, ProviderId, ReadToken,
        SourceVersion, UnixMillis, WorkspaceKey,
    };

    const HOUR: u64 = 3_600_000;
    const T0: u64 = 1_760_000_000_000;

    fn doc() -> EntityType {
        EntityType::new("doc").expect("type")
    }

    fn refs() -> EntityType {
        EntityType::new("references").expect("type")
    }

    fn registered(store: &mut MemGraphStore, stream: &str) -> ProviderId {
        let provider =
            ProviderId::new(&WorkspaceKey::from_bytes([9; 16]), stream).expect("provider");
        store
            .register_provider(ProviderSpec {
                provider: provider.clone(),
                namespace: NAMESPACE.to_owned(),
                entity_types: vec![doc(), refs()],
            })
            .expect("register");
        provider
    }

    fn node(key: &str) -> Node {
        Node {
            key: key.to_owned(),
            node_type: doc(),
            data: GraphPayload::string(key).expect("a test key is a small payload"),
        }
    }

    fn edge(from: &str, to: &str) -> Edge {
        Edge {
            from: from.to_owned(),
            edge_type: refs(),
            to: to.to_owned(),
            data: GraphPayload::null(),
        }
    }

    fn write(bucket: u8, version: &str, keys: &[&str]) -> PartitionWrite {
        PartitionWrite {
            partition: PartitionId::new(&doc(), bucket),
            source_version: SourceVersion::from_opaque(version),
            nodes: keys.iter().map(|key| node(key)).collect(),
            edges: Vec::new(),
            tombstones: Vec::new(),
        }
    }

    fn batch(
        provider: &ProviderId,
        seq: u8,
        mode: BatchMode,
        writes: Vec<PartitionWrite>,
    ) -> Batch {
        Batch {
            provider: provider.clone(),
            batch_id: BatchId::from_parts(T0, [7, seq, 0, 0, 0, 0, 0, 0, 0, 0]),
            mode,
            partitions: writes,
            expected_checkpoint: None,
            new_checkpoint: None,
            seq: u64::from(seq),
        }
    }

    fn committed_token(store: &mut MemGraphStore, batch: &Batch) -> ReadToken {
        let id = store.begin(batch).expect("begin");
        match store.commit(batch.provider.clone(), id).expect("commit") {
            CommitOutcome::Committed { read_token, .. } => read_token,
            other => panic!("expected Committed, got {other:?}"),
        }
    }

    fn read(
        store: &MemGraphStore,
        provider: &ProviderId,
        bucket: u8,
        token: &ReadToken,
        limit: u32,
        cursor: Option<Cursor>,
    ) -> Result<ReadPage, GraphError> {
        store.read(ReadQuery {
            provider: provider.clone(),
            partition_or_type: PartitionOrType::Partition(PartitionId::new(&doc(), bucket)),
            key_prefix: None,
            limit,
            token: token.clone(),
            cursor,
        })
    }

    fn keys(page: &ReadPage) -> Vec<&str> {
        page.nodes.iter().map(|node| node.key.as_str()).collect()
    }

    /// Retention is MARKED only by `expire_epochs(now)`, judged by the
    /// CALLER's clock against the store's stamps: an epoch superseded at
    /// `T` is marked at `now = T + 24 h` and not a millisecond earlier; a
    /// result committed at `T` is marked at `T + 168 h`; the current epoch is
    /// never marked, at any `now`.
    #[test]
    fn expire_epochs_marks_by_the_callers_clock_and_never_the_current_epoch() {
        let mut store = MemGraphStore::at(UnixMillis(T0));
        let p = registered(&mut store, "expiry");
        let first = batch(&p, 1, BatchMode::Replace, vec![write(1, "v1", &["a"])]);
        let old = committed_token(&mut store, &first);
        store.set_clock(UnixMillis(T0 + HOUR));
        let second = batch(&p, 2, BatchMode::Replace, vec![write(1, "v2", &["b"])]);
        let current = committed_token(&mut store, &second);
        let superseded = store.epoch_record(old.epoch()).expect("record");
        assert_eq!(superseded.committed_at, UnixMillis(T0));
        assert_eq!(superseded.superseded_at, Some(UnixMillis(T0 + HOUR)));
        assert_eq!(
            store.epoch_record(Epoch(0)),
            None,
            "the origin has no record"
        );

        let window_end = T0 + HOUR + 24 * HOUR;
        assert_eq!(store.expire_epochs(UnixMillis(window_end - 1)), Ok(0));
        let inside = read(&store, &p, 1, &old, 10, None).expect("inside the window");
        assert_eq!(keys(&inside), ["a"]);
        assert_eq!(store.expire_epochs(UnixMillis(window_end)), Ok(1));
        assert_eq!(
            store.epoch_record(old.epoch()).expect("record").expired_at,
            Some(UnixMillis(window_end)),
            "marked with the caller's now"
        );
        assert_eq!(
            read(&store, &p, 1, &old, 10, None),
            Err(GraphError::EpochExpired)
        );
        assert_eq!(
            store.expire_epochs(UnixMillis(window_end)),
            Ok(0),
            "marks once"
        );

        // Results: the first committed at T0, the second at T0 + 1 h.
        assert_eq!(store.expire_epochs(UnixMillis(T0 + 168 * HOUR - 1)), Ok(0));
        assert_eq!(store.expire_epochs(UnixMillis(T0 + 168 * HOUR)), Ok(1));
        assert_eq!(
            store.batch_result(p.clone(), first.batch_id.clone()),
            Ok(None)
        );
        assert_eq!(
            store.commit(p.clone(), first.batch_id.clone()),
            Err(GraphError::RetryExpired)
        );
        let kept = store.batch_result(p.clone(), second.batch_id.clone());
        assert!(matches!(kept, Ok(Some(_))), "{kept:?}");

        assert_eq!(
            store.expire_epochs(UnixMillis(u64::MAX)),
            Ok(1),
            "the second result"
        );
        let now = read(&store, &p, 1, &current, 10, None).expect("the current epoch");
        assert_eq!(keys(&now), ["b"]);
        let record = store.epoch_record(current.epoch()).expect("record");
        assert_eq!(record.expired_at, None);
    }

    /// The store's own clock is only the second belt (the PostgreSQL
    /// store's `now()`): once it passes a window a read refuses the epoch,
    /// but it never MARKS anything, and the caller's earlier clock still
    /// marks nothing.
    #[test]
    fn the_store_clock_is_a_second_belt_that_never_marks() {
        let mut store = MemGraphStore::at(UnixMillis(T0));
        let p = registered(&mut store, "belt");
        let first = batch(&p, 1, BatchMode::Replace, vec![write(1, "v1", &["a"])]);
        let old = committed_token(&mut store, &first);
        let second = batch(&p, 2, BatchMode::Replace, vec![write(1, "v2", &["b"])]);
        committed_token(&mut store, &second);
        store.set_clock(UnixMillis(T0 + 24 * HOUR));
        assert_eq!(
            read(&store, &p, 1, &old, 10, None),
            Err(GraphError::EpochExpired)
        );
        assert_eq!(store.expire_epochs(UnixMillis(T0)), Ok(0));
        let record = store.epoch_record(old.epoch()).expect("record");
        assert_eq!(record.expired_at, None, "the store clock never marks");
        store.set_clock(UnixMillis(T0 + 168 * HOUR));
        assert_eq!(
            store.batch_result(p.clone(), first.batch_id.clone()),
            Ok(None)
        );
        assert_eq!(
            store.commit(p, first.batch_id),
            Err(GraphError::RetryExpired)
        );
    }

    /// A restore (new incarnation) turns every earlier token into the typed
    /// `TokenReset`; a token naming another service, or an epoch the store
    /// never issued, is `TokenInvalid`; the origin epoch reads empty while
    /// current and is expired once the first commit supersedes it.
    #[test]
    fn a_new_incarnation_resets_every_earlier_token() {
        let mut store = MemGraphStore::new();
        assert_eq!(
            store.current_token(),
            Err(GraphError::Refused(NO_SERVICE.to_owned())),
            "no service identity before the first registration"
        );
        let p = registered(&mut store, "incarnation");
        let origin = store.current_token().expect("origin token");
        assert_eq!(origin.epoch(), Epoch(0));
        assert_eq!(origin.service(), SERVICE);
        let empty = read(&store, &p, 1, &origin, 10, None).expect("the origin reads");
        assert!(empty.nodes.is_empty());
        let token = committed_token(
            &mut store,
            &batch(&p, 1, BatchMode::Replace, vec![write(1, "v1", &["a"])]),
        );
        assert_eq!(
            read(&store, &p, 1, &origin, 10, None),
            Err(GraphError::EpochExpired),
            "the superseded origin"
        );
        let foreign = ReadToken::new("other", &store.incarnation(), token.epoch()).expect("token");
        assert_eq!(
            read(&store, &p, 1, &foreign, 10, None),
            Err(GraphError::TokenInvalid)
        );
        let ahead = Epoch(token.epoch().0 + 5);
        let future = ReadToken::new(SERVICE, &store.incarnation(), ahead).expect("token");
        assert_eq!(
            read(&store, &p, 1, &future, 10, None),
            Err(GraphError::TokenInvalid)
        );

        let before = store.incarnation();
        store.reincarnate();
        assert_ne!(store.incarnation(), before);
        assert_eq!(
            read(&store, &p, 1, &token, 10, None),
            Err(GraphError::TokenReset)
        );
        assert_eq!(
            store.provider_state(p.clone(), Some(&token)),
            Err(GraphError::TokenReset)
        );
        let fresh = store.current_token().expect("token");
        assert_eq!(fresh.epoch(), token.epoch(), "the content is unchanged");
        let page = read(&store, &p, 1, &fresh, 10, None).expect("read");
        assert_eq!(keys(&page), ["a"]);
    }

    /// A truncated page's `next` is exactly `Cursor::after` of its LAST
    /// row — the canonical JSON every backend issues — for a node and for a
    /// full edge key; a page holding exactly the rest of the stream is not
    /// truncated; a padded cursor is refused; and a limit outside 1..=1000 is
    /// refused, never clamped.
    #[test]
    fn a_page_cursor_is_the_canonical_position_of_its_last_row() {
        let mut store = MemGraphStore::new();
        let p = registered(&mut store, "cursor");
        let mut fan = write(2, "v1", &["n0", "n1"]);
        fan.edges = vec![edge("n0", "t1"), edge("n0", "t2")];
        let token = committed_token(&mut store, &batch(&p, 1, BatchMode::Replace, vec![fan]));

        let first = read(&store, &p, 2, &token, 1, None).expect("page 1");
        assert!(first.truncated);
        let after_n0 = Cursor::after(&ReadPosition::Node {
            key: "n0".to_owned(),
        });
        assert_eq!(first.next, Some(after_n0));
        assert_eq!(
            first.next.as_ref().map(|cursor| cursor.0.as_str()),
            Some(r#"{"node":{"key":"n0"}}"#)
        );
        let second = read(&store, &p, 2, &token, 2, first.next).expect("page 2");
        assert_eq!(keys(&second), ["n1"]);
        assert_eq!(second.edges, vec![edge("n0", "t1")]);
        let after_t1 = Cursor::after(&ReadPosition::Edge {
            from: "n0".to_owned(),
            edge_type: refs(),
            to: "t1".to_owned(),
        });
        assert_eq!(second.next, Some(after_t1));
        let last = read(&store, &p, 2, &token, 1, second.next).expect("page 3");
        assert_eq!(last.edges, vec![edge("n0", "t2")]);
        assert!(
            !last.truncated && last.next.is_none(),
            "exactly the rest: complete"
        );

        // A node page that fills the limit while edges follow continues
        // after its last node.
        let nodes_only = read(&store, &p, 2, &token, 2, None).expect("nodes");
        assert_eq!(keys(&nodes_only), ["n0", "n1"]);
        assert!(nodes_only.edges.is_empty() && nodes_only.truncated);
        let rest = read(&store, &p, 2, &token, 5, nodes_only.next).expect("edges");
        assert!(rest.nodes.is_empty());
        assert_eq!(rest.edges.len(), 2);

        let padded = Cursor(r#"{ "node":{"key":"n0"}}"#.to_owned());
        assert!(matches!(
            read(&store, &p, 2, &token, 1, Some(padded)),
            Err(GraphError::Refused(_))
        ));
        for limit in [0, 1001, u32::MAX] {
            assert!(
                matches!(
                    read(&store, &p, 2, &token, limit, None),
                    Err(GraphError::Refused(_))
                ),
                "limit {limit} must be refused, never clamped"
            );
        }
        let whole = read(&store, &p, 2, &token, 1000, None).expect("1000");
        assert_eq!(whole.edges.len(), 2);
    }

    /// One home is checked after the batch's own closes and before any
    /// write: a key homed elsewhere is `OneHome` and the store is exactly as
    /// it was (no epoch, no checkpoint, no sequence); the same key moves when
    /// the batch's `Replace` of its old partition closes it first, or when a
    /// tombstone there retires it.
    #[test]
    fn a_one_home_refusal_writes_nothing_and_a_batch_may_move_a_key() {
        let mut store = MemGraphStore::new();
        let p = registered(&mut store, "home");
        committed_token(
            &mut store,
            &batch(&p, 1, BatchMode::Replace, vec![write(1, "v1", &["a", "b"])]),
        );
        let mut elsewhere = batch(&p, 2, BatchMode::Patch, vec![write(2, "v1", &["a"])]);
        elsewhere.new_checkpoint = Some(b"moved".to_vec());
        let id = store.begin(&elsewhere).expect("begin");
        let snapshot = store.clone();
        let refused = store.commit(p.clone(), id.clone());
        assert_eq!(
            refused,
            Err(GraphError::OneHome {
                key: "a".to_owned(),
                existing_partition: PartitionId::new(&doc(), 1),
            })
        );
        let mut expected = snapshot;
        expected.begun.clear();
        assert_eq!(store, expected, "a OneHome refusal mutates nothing else");
        assert!(
            matches!(store.commit(p.clone(), id), Err(GraphError::Refused(_))),
            "a refused batch is no longer begun"
        );

        // Replace partition 1 without `a` and write `a` into partition 2:
        // the close comes first, so the key moves.
        let token = committed_token(
            &mut store,
            &batch(
                &p,
                3,
                BatchMode::Replace,
                vec![write(1, "v2", &["b"]), write(2, "v1", &["a"])],
            ),
        );
        let moved = read(&store, &p, 2, &token, 10, None).expect("read");
        assert_eq!(keys(&moved), ["a"]);
        // An explicit move by tombstone.
        let mut retire = write(2, "v2", &[]);
        retire.tombstones = vec![Tombstone::Node {
            key: "a".to_owned(),
            node_type: doc(),
        }];
        let token = committed_token(
            &mut store,
            &batch(
                &p,
                4,
                BatchMode::Patch,
                vec![retire, write(3, "v1", &["a"])],
            ),
        );
        let moved = read(&store, &p, 3, &token, 10, None).expect("read");
        assert_eq!(keys(&moved), ["a"]);
        assert_eq!(
            store.tombstones_of(&p),
            vec![(PartitionId::new(&doc(), 2), "a".to_owned(), token.epoch())]
        );
    }

    /// A batch with no new checkpoint leaves the provider's checkpoint where
    /// it is (the PostgreSQL store has no statement that removes one), and
    /// rollback clears a partition's version row at its new epoch.
    #[test]
    fn checkpoints_and_partition_versions_follow_the_v1_rows() {
        let mut store = MemGraphStore::new();
        let p = registered(&mut store, "rows");
        let mut seed = batch(&p, 1, BatchMode::Replace, vec![write(4, "v1", &["a"])]);
        seed.new_checkpoint = Some(b"c1".to_vec());
        let seeded = committed_token(&mut store, &seed);
        let partition = PartitionId::new(&doc(), 4);
        let row = store.partition_version(&p, &partition).expect("row");
        assert_eq!(row.content_version, Some(ContentVersion(seeded.epoch().0)));
        let mut keep = batch(&p, 2, BatchMode::Patch, vec![write(4, "v2", &["b"])]);
        keep.expected_checkpoint = Some(b"c1".to_vec());
        committed_token(&mut store, &keep);
        let state = store.provider_state(p.clone(), None).expect("state");
        assert_eq!(state.checkpoint, Some(b"c1".to_vec()));
        store
            .rollback_partition(p.clone(), partition.clone())
            .expect("rollback");
        let row = store.partition_version(&p, &partition).expect("row");
        assert_eq!(row.source_version, None);
        assert_eq!(row.content_version, None);
        assert_eq!(row.epoch, store.current_token().expect("token").epoch());
        let state = store.provider_state(p, None).expect("state");
        assert!(state.partition_versions.is_empty());
    }
}
