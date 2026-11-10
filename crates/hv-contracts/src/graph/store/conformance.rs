//! The reusable conformance suite every [`GraphStore`] backend must pass
//! (compiled under feature `conformance`).
//!
//! Each [`Case`] drives the store only through the trait and asserts one
//! frozen rule of the store contract (see the module docs of
//! [`crate::graph::store`]). [`run`] executes every case and never stops at a
//! failure, so a report always accounts for all fifteen.
//!
//! **O1 state (pg-store lane):** the suite passes 15/15 against
//! `MemGraphStore` (`tests/conformance_mem.rs`, proven in the lane's managed
//! job) and runs against the PostgreSQL store through a test-only blocking
//! adapter in `crates/throttle-platform/tests/pg_observatory_graph.rs` (PR
//! CI `platform-pg` only: the build worker has no PostgreSQL sidecar, so
//! that half is CI-only proof). At O0 every case failed at its first store
//! call with the inert store's typed refusal, so no case could pass
//! vacuously. A later backend is a new implementation that passes this same
//! suite.
//!
//! The suite assumes a fresh store: each case uses its own provider streams
//! and its own batch-id prefix, so cases never observe each other. Cases
//! that need a second provider (one-home, retained-result,
//! batch-ids-are-per-provider) register it under their own stream name and
//! prefix (14, 15, 17); batch-ids-are-per-provider reuses ONE batch id
//! across its two providers on purpose, because a batch id is unique only
//! within its provider (O0 fix cycle 2).
//!
//! The two cases added at O0 fix cycle 2 close the "fixture more capable
//! than reality" gap of the original thirteen: `batch-ids-are-per-provider`
//! (a second provider's commit of an id the first already used is its own
//! batch, never swallowed and never answered with the other's outcome) and
//! `row-bounds-refused-typed` (an empty key, a key above
//! [`MAX_KEY_BYTES`] and sequence 0 are refused typed at `begin` with
//! nothing written — the values the v1 PostgreSQL rows refuse, which the
//! original cases' short keys and positive sequences never exercised).
//!
//! Retention is driven by the CALLER's clock, and both halves of the rule
//! are proven: `expire_epochs(EPOCH_ORIGIN)` (1970-01-01, before anything a
//! store ever committed) must mark NOTHING — every result stays retained,
//! a retry still answers its outcome and a superseded epoch still reads —
//! and only then `expire_epochs(FAR_FUTURE)` must mark every superseded
//! epoch and every retained result. So neither a backend that judges the
//! windows only by its own clock (e.g. SQL `now()`) nor one that ignores
//! `now` and marks everything (or uses a zero-hour window) can pass
//! `retained-result-and-retry-expired` or `epoch-expiry` (O0 fix cycle 3
//! added the origin half).
//!
//! Fix cycle 3 also added arms inside existing cases, so the count stays
//! fifteen: `checkpoint-cas-conflict` proves a conflicted batch consumes its
//! sequence (its outcome is retained, a new batch id at the same sequence
//! is refused at `begin`, the corrected batch at the next sequence
//! commits); `bounded-reads-truncate` reads by TYPE across two partitions
//! and proves the key order and the cursor continuation; and
//! `row-bounds-refused-typed` refuses a key named twice in one batch.
//!
//! Fix cycle 4 added arms inside existing cases (the count stays fifteen)
//! for the rules the two backends could otherwise disagree on undetected:
//! `idempotent-commit` refuses a different payload under a begun and under
//! a recorded batch id (the payload digest); `purge-clears-versions-keeps-
//! checkpoint` rolls back one partition and purges, each at a NEW epoch an
//! earlier token still reads through; `epoch-expiry` proves provider state
//! is current-only (an older retained token is `Refused`, an expired one
//! `EpochExpired`); and `bounded-reads-truncate` pages ONE partition stream
//! — a node, then edges sharing one source key past the limit — so a cursor
//! on `from` alone (repeating or dropping that key's edges) fails, `limit`
//! bounds nodes and edges together, and a type read returns no edges and
//! refuses an edge cursor.
//!
//! The O1 pg-store lane added arms inside existing cases (the count stays
//! fifteen) for rules the cases named but did not yet bind:
//! `idempotent-commit` also refuses a different payload under a recorded id
//! whose result the caller's clock has expired (and admits the same payload
//! at `begin`, whose commit is then `RetryExpired`); `all-match-unchanged`
//! proves the unchanged batch is a RECORDED outcome that consumed its
//! sequence (`last_seq`, the retained `Unchanged`); and
//! `row-bounds-refused-typed` refuses a sequence above [`MAX_BATCH_SEQ`] and
//! one key written into two partitions of one batch.

use crate::graph::store::{
    Batch, BatchId, BatchMode, CommitOutcome, Cursor, Edge, EntityType, Epoch, GraphError,
    GraphPayload, GraphStore, MAX_BATCH_SEQ, MAX_KEY_BYTES, NAMESPACE, Node, PartitionId,
    PartitionOrType, PartitionWrite, ProviderId, ProviderSpec, ProviderState, ReadPage,
    ReadPosition, ReadQuery, ReadToken, SourceVersion, Tombstone, UnixMillis, WorkspaceKey,
};

/// The result of one case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaseOutcome {
    /// Every assertion held.
    Passed,
    /// The first assertion or store call that failed, described.
    Failed(String),
}

impl From<Result<(), String>> for CaseOutcome {
    fn from(result: Result<(), String>) -> Self {
        match result {
            Ok(()) => CaseOutcome::Passed,
            Err(reason) => CaseOutcome::Failed(reason),
        }
    }
}

/// One named conformance case.
#[derive(Debug, Clone, Copy)]
pub struct Case {
    /// The frozen case name.
    pub name: &'static str,
    /// Drives the store through the trait.
    pub run: fn(&mut dyn GraphStore) -> CaseOutcome,
}

/// One case's result in a [`Report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaseResult {
    /// The case name.
    pub name: &'static str,
    /// Its outcome.
    pub outcome: CaseOutcome,
}

/// The suite's report: one entry per case, in suite order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// Every case's result.
    pub results: Vec<CaseResult>,
}

impl Report {
    /// How many cases passed.
    #[must_use]
    pub fn passed(&self) -> usize {
        self.results
            .iter()
            .filter(|result| result.outcome == CaseOutcome::Passed)
            .count()
    }

    /// How many cases failed.
    #[must_use]
    pub fn failed(&self) -> usize {
        self.results.len() - self.passed()
    }

    /// True when every case passed and the suite was not empty.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        !self.results.is_empty() && self.failed() == 0
    }
}

/// The fifteen frozen cases (thirteen at O0, two added at fix cycle 2).
pub const CASES: [Case; 15] = [
    Case {
        name: "one-home",
        run: one_home,
    },
    Case {
        name: "replace-vs-patch",
        run: replace_vs_patch,
    },
    Case {
        name: "tombstones",
        run: tombstones,
    },
    Case {
        name: "idempotent-commit",
        run: idempotent_commit,
    },
    Case {
        name: "retained-result-and-retry-expired",
        run: retained_result_and_retry_expired,
    },
    Case {
        name: "all-match-unchanged",
        run: all_match_unchanged,
    },
    Case {
        name: "partial-match-proceeds",
        run: partial_match_proceeds,
    },
    Case {
        name: "checkpoint-cas-conflict",
        run: checkpoint_cas_conflict,
    },
    Case {
        name: "checkpoint-only-batch",
        run: checkpoint_only_batch,
    },
    Case {
        name: "purge-clears-versions-keeps-checkpoint",
        run: purge_clears_versions_keeps_checkpoint,
    },
    Case {
        name: "epoch-expiry",
        run: epoch_expiry,
    },
    Case {
        name: "incarnation-reset",
        run: incarnation_reset,
    },
    Case {
        name: "bounded-reads-truncate",
        run: bounded_reads_truncate,
    },
    Case {
        name: "batch-ids-are-per-provider",
        run: batch_ids_are_per_provider,
    },
    Case {
        name: "row-bounds-refused-typed",
        run: row_bounds_refused_typed,
    },
];

/// Run every case against `store`; never short-circuits.
pub fn run(store: &mut dyn GraphStore) -> Report {
    let mut results = Vec::with_capacity(CASES.len());
    for case in CASES {
        results.push(CaseResult {
            name: case.name,
            outcome: (case.run)(store),
        });
    }
    Report { results }
}

/// 9999-12-31T23:59:59Z: expires every superseded epoch and every retained
/// batch result, never the current epoch.
const FAR_FUTURE: UnixMillis = UnixMillis(253_402_300_799_000);
/// 1970-01-01T00:00:00Z: before anything a store committed, so no window
/// has passed and `expire_epochs` must mark nothing.
const EPOCH_ORIGIN: UnixMillis = UnixMillis(0);
const BATCH_MILLIS: u64 = 1_760_000_000_000;
const CONFORMANCE_WORKSPACE: [u8; 16] = [
    0x0c, 0x0f, 0x0e, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
];

type Steps = Result<(), String>;

fn step<T>(label: &str, result: Result<T, GraphError>) -> Result<T, String> {
    result.map_err(|error| format!("{label}: {error:?}"))
}

fn ensure(condition: bool, what: &str) -> Steps {
    if condition {
        Ok(())
    } else {
        Err(format!("assertion failed: {what}"))
    }
}

struct Fixture {
    case: u8,
    provider: ProviderId,
    entity_type: EntityType,
    edge_type: EntityType,
}

impl Fixture {
    fn register(store: &mut dyn GraphStore, case: u8, stream: &str) -> Result<Fixture, String> {
        let provider = ProviderId::new(&WorkspaceKey::from_bytes(CONFORMANCE_WORKSPACE), stream)
            .map_err(|error| format!("fixture provider: {error}"))?;
        let entity_type =
            EntityType::new("doc").map_err(|error| format!("fixture type: {error}"))?;
        let edge_type =
            EntityType::new("references").map_err(|error| format!("fixture type: {error}"))?;
        step(
            "register_provider",
            store.register_provider(ProviderSpec {
                provider: provider.clone(),
                namespace: NAMESPACE.to_owned(),
                entity_types: vec![entity_type.clone(), edge_type.clone()],
            }),
        )?;
        Ok(Fixture {
            case,
            provider,
            entity_type,
            edge_type,
        })
    }

    fn partition(&self, bucket: u8) -> PartitionId {
        PartitionId::new(&self.entity_type, bucket)
    }

    /// A fixture node, whose payload is its key as a JSON string. A fixture
    /// key is at most a few KiB, far below the payload bound, so
    /// [`GraphPayload::string`] does not refuse it. If it did, the payload
    /// would be `null` in the written node and in the expected node alike.
    fn node(&self, key: &str) -> Node {
        Node {
            key: key.to_owned(),
            node_type: self.entity_type.clone(),
            data: GraphPayload::string(key).unwrap_or(GraphPayload::null()),
        }
    }

    fn edge(&self, from: &str, to: &str) -> Edge {
        Edge {
            from: from.to_owned(),
            edge_type: self.edge_type.clone(),
            to: to.to_owned(),
            data: GraphPayload::null(),
        }
    }

    fn write(&self, partition: &PartitionId, version: &str, keys: &[&str]) -> PartitionWrite {
        PartitionWrite {
            partition: partition.clone(),
            source_version: SourceVersion::from_opaque(version),
            nodes: keys.iter().map(|key| self.node(key)).collect(),
            edges: Vec::new(),
            tombstones: Vec::new(),
        }
    }

    fn batch(
        &self,
        n: u8,
        mode: BatchMode,
        partitions: Vec<PartitionWrite>,
        checkpoints: (Option<&[u8]>, Option<&[u8]>),
    ) -> Batch {
        let (expected, new) = checkpoints;
        Batch {
            provider: self.provider.clone(),
            batch_id: BatchId::from_parts(BATCH_MILLIS, [self.case, n, 0, 0, 0, 0, 0, 0, 0, 0]),
            mode,
            partitions,
            expected_checkpoint: expected.map(<[u8]>::to_vec),
            new_checkpoint: new.map(<[u8]>::to_vec),
            seq: u64::from(n),
        }
    }

    fn commit(&self, store: &mut dyn GraphStore, batch: &Batch) -> Result<CommitOutcome, String> {
        let id = step("begin", store.begin(batch))?;
        ensure(id == batch.batch_id, "begin returns the batch's own id")?;
        step("commit", store.commit(self.provider.clone(), id))
    }

    fn committed(
        &self,
        store: &mut dyn GraphStore,
        batch: &Batch,
    ) -> Result<(Epoch, ReadToken), String> {
        match self.commit(store, batch)? {
            CommitOutcome::Committed {
                epoch, read_token, ..
            } => Ok((epoch, read_token)),
            other => Err(format!("expected Committed, got {other:?}")),
        }
    }

    fn page(
        &self,
        store: &mut dyn GraphStore,
        partition: &PartitionId,
        token: &ReadToken,
        limit: u32,
        cursor: Option<crate::graph::store::Cursor>,
    ) -> Result<ReadPage, GraphError> {
        store.read(ReadQuery {
            provider: self.provider.clone(),
            partition_or_type: PartitionOrType::Partition(partition.clone()),
            key_prefix: None,
            limit,
            token: token.clone(),
            cursor,
        })
    }

    fn type_page(
        &self,
        store: &mut dyn GraphStore,
        token: &ReadToken,
        limit: u32,
        cursor: Option<crate::graph::store::Cursor>,
    ) -> Result<ReadPage, GraphError> {
        store.read(ReadQuery {
            provider: self.provider.clone(),
            partition_or_type: PartitionOrType::Type(self.entity_type.clone()),
            key_prefix: None,
            limit,
            token: token.clone(),
            cursor,
        })
    }

    fn keys(
        &self,
        store: &mut dyn GraphStore,
        partition: &PartitionId,
        token: &ReadToken,
    ) -> Result<Vec<String>, String> {
        let page = step("read", self.page(store, partition, token, 1000, None))?;
        ensure(
            !page.truncated,
            "a 1000-row page of a small partition is complete",
        )?;
        Ok(page.nodes.into_iter().map(|node| node.key).collect())
    }

    fn state(&self, store: &mut dyn GraphStore) -> Result<ProviderState, String> {
        step(
            "provider_state",
            store.provider_state(self.provider.clone(), None),
        )
    }
}

fn sorted(mut keys: Vec<String>) -> Vec<String> {
    keys.sort();
    keys
}

fn names(keys: &[&str]) -> Vec<String> {
    keys.iter().map(|key| (*key).to_owned()).collect()
}

fn one_home(store: &mut dyn GraphStore) -> CaseOutcome {
    one_home_steps(store).into()
}

fn one_home_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 1, "conformance-one-home")?;
    let (first, second) = (f.partition(0x01), f.partition(0x02));
    let home = f.batch(
        1,
        BatchMode::Replace,
        vec![f.write(&first, "v1", &["k1"])],
        (None, None),
    );
    f.committed(store, &home)?;
    let elsewhere = f.batch(
        2,
        BatchMode::Patch,
        vec![f.write(&second, "v1", &["k1"])],
        (None, None),
    );
    let refused = match store.begin(&elsewhere) {
        Err(error) => error,
        Ok(id) => match store.commit(f.provider.clone(), id) {
            Err(error) => error,
            Ok(outcome) => return Err(format!("a second home was accepted: {outcome:?}")),
        },
    };
    ensure(
        refused
            == GraphError::OneHome {
                key: "k1".to_owned(),
                existing_partition: first.clone(),
            },
        "a key written into a second partition is OneHome naming the existing home",
    )?;
    let token = step("current_token", store.current_token())?;
    ensure(
        f.keys(store, &first, &token)? == names(&["k1"]),
        "the original home is intact",
    )?;
    ensure(
        f.keys(store, &second, &token)?.is_empty(),
        "nothing landed in the second partition",
    )?;
    // One home is PER PROVIDER, and reads are provider-scoped: another
    // provider (another workspace analysing the same repository) may home the
    // same key in the second partition, and neither provider's read returns
    // or counts the other's row.
    let other = Fixture::register(store, 14, "conformance-one-home-other")?;
    let (_, token) = other.committed(
        store,
        &other.batch(
            1,
            BatchMode::Replace,
            vec![other.write(&second, "v1", &["k1"])],
            (None, None),
        ),
    )?;
    ensure(
        other.keys(store, &second, &token)? == names(&["k1"]),
        "the same key homes under another provider",
    )?;
    ensure(
        f.keys(store, &second, &token)?.is_empty(),
        "a provider's read never returns another provider's row",
    )?;
    ensure(
        f.keys(store, &first, &token)? == names(&["k1"]),
        "the first provider's home is unchanged",
    )
}

fn replace_vs_patch(store: &mut dyn GraphStore) -> CaseOutcome {
    replace_vs_patch_steps(store).into()
}

fn replace_vs_patch_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 2, "conformance-replace-patch")?;
    let p = f.partition(0x03);
    f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p, "v1", &["a", "b"])],
            (None, None),
        ),
    )?;
    let (_, token) = f.committed(
        store,
        &f.batch(
            2,
            BatchMode::Replace,
            vec![f.write(&p, "v2", &["a"])],
            (None, None),
        ),
    )?;
    ensure(
        sorted(f.keys(store, &p, &token)?) == names(&["a"]),
        "replace drops unwritten rows",
    )?;
    let (_, token) = f.committed(
        store,
        &f.batch(
            3,
            BatchMode::Patch,
            vec![f.write(&p, "v3", &["c"])],
            (None, None),
        ),
    )?;
    ensure(
        sorted(f.keys(store, &p, &token)?) == names(&["a", "c"]),
        "patch keeps unwritten rows",
    )
}

fn tombstones(store: &mut dyn GraphStore) -> CaseOutcome {
    tombstones_steps(store).into()
}

fn tombstones_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 3, "conformance-tombstones")?;
    let p = f.partition(0x04);
    let mut seed = f.write(&p, "v1", &["a", "b"]);
    seed.edges = vec![f.edge("a", "b")];
    f.committed(
        store,
        &f.batch(1, BatchMode::Replace, vec![seed], (None, None)),
    )?;
    let mut delete = f.write(&p, "v2", &[]);
    delete.tombstones = vec![
        Tombstone::Node {
            key: "b".to_owned(),
            node_type: f.entity_type.clone(),
        },
        Tombstone::Edge {
            from: "a".to_owned(),
            edge_type: f.edge_type.clone(),
            to: "b".to_owned(),
        },
    ];
    let (_, token) = f.committed(
        store,
        &f.batch(2, BatchMode::Patch, vec![delete], (None, None)),
    )?;
    let page = step("read", f.page(store, &p, &token, 1000, None))?;
    let keys: Vec<String> = page.nodes.iter().map(|node| node.key.clone()).collect();
    ensure(
        keys == names(&["a"]),
        "the tombstoned node is gone, the other stays",
    )?;
    ensure(page.edges.is_empty(), "the tombstoned edge is gone")
}

fn idempotent_commit(store: &mut dyn GraphStore) -> CaseOutcome {
    idempotent_commit_steps(store).into()
}

fn idempotent_commit_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 4, "conformance-idempotent")?;
    let p = f.partition(0x05);
    let batch = f.batch(
        1,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &["a"])],
        (None, None),
    );
    let first_id = step("begin", store.begin(&batch))?;
    let again_id = step("begin again", store.begin(&batch))?;
    ensure(first_id == again_id, "begin is idempotent by batch id")?;
    // One payload per batch id (fix cycle 4): the same id with another
    // payload is refused while the first is begun ...
    let mut altered = f.batch(
        1,
        BatchMode::Replace,
        vec![f.write(&p, "v2", &["b"])],
        (None, None),
    );
    ensure(
        altered.batch_id == batch.batch_id,
        "the altered batch reuses the id",
    )?;
    ensure(
        matches!(store.begin(&altered), Err(GraphError::Refused(_))),
        "a different payload under a begun batch id is refused",
    )?;
    let first = step("commit", store.commit(f.provider.clone(), first_id.clone()))?;
    ensure(
        matches!(first, CommitOutcome::Committed { .. }),
        "the first commit applies",
    )?;
    // ... and once its outcome is recorded, even at a fresh sequence: a
    // retry is answered only for the SAME payload, never the first
    // payload's outcome handed to another (a false completion).
    altered.seq = batch.seq + 1;
    ensure(
        matches!(store.begin(&altered), Err(GraphError::Refused(_))),
        "a different payload under a recorded batch id is refused",
    )?;
    ensure(
        step("begin the recorded batch again", store.begin(&batch))? == batch.batch_id,
        "a retry of the recorded batch with its own payload is admitted",
    )?;
    let again = step("commit again", store.commit(f.provider.clone(), first_id))?;
    ensure(
        again == first,
        "a repeated commit returns the retained outcome",
    )?;
    let token = step("current_token", store.current_token())?;
    if let CommitOutcome::Committed { epoch, .. } = first {
        ensure(
            token.epoch() == epoch,
            "a repeated commit does not open a second epoch",
        )?;
    }
    // ... and once the caller's clock has put its result past retention: an
    // expired outcome still marks a USED id, so another payload under it is
    // refused, while the same payload is admitted at `begin` and its commit
    // is `RetryExpired` — never a second apply, never an assumed success.
    step("expire_epochs", store.expire_epochs(FAR_FUTURE))?;
    ensure(
        step(
            "batch_result after expiry",
            store.batch_result(f.provider.clone(), batch.batch_id.clone()),
        )?
        .is_none(),
        "the expired result is no longer answered",
    )?;
    altered.seq = batch.seq + 2;
    ensure(
        matches!(store.begin(&altered), Err(GraphError::Refused(_))),
        "a different payload under an expired recorded batch id is refused",
    )?;
    ensure(
        step("begin the expired batch again", store.begin(&batch))? == batch.batch_id,
        "a retry of the expired batch with its own payload is admitted at begin",
    )?;
    ensure(
        store.commit(f.provider.clone(), batch.batch_id.clone()) == Err(GraphError::RetryExpired),
        "the expired batch commits as RetryExpired, never a second apply",
    )
}

fn retained_result_and_retry_expired(store: &mut dyn GraphStore) -> CaseOutcome {
    retained_result_and_retry_expired_steps(store).into()
}

fn retained_result_and_retry_expired_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 5, "conformance-retained")?;
    let p = f.partition(0x06);
    let batch = f.batch(
        1,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &["a"])],
        (None, None),
    );
    let outcome = f.commit(store, &batch)?;
    let retained = step(
        "batch_result",
        store.batch_result(f.provider.clone(), batch.batch_id.clone()),
    )?;
    ensure(
        retained == Some(outcome),
        "the outcome is retained by batch id",
    )?;
    let unknown = f.batch(9, BatchMode::Replace, Vec::new(), (None, None));
    let never = step(
        "batch_result unknown",
        store.batch_result(f.provider.clone(), unknown.batch_id),
    )?;
    ensure(never.is_none(), "an unknown batch has no result")?;
    let other = Fixture::register(store, 15, "conformance-retained-other")?;
    let foreign = step(
        "batch_result under another provider",
        store.batch_result(other.provider.clone(), batch.batch_id.clone()),
    )?;
    ensure(
        foreign.is_none(),
        "another provider never learns this provider's outcome",
    )?;
    // Inside the window by the caller's clock: nothing is marked, the
    // result stays retained and a retry still answers it.
    let marked = step(
        "expire_epochs at the epoch origin",
        store.expire_epochs(EPOCH_ORIGIN),
    )?;
    ensure(
        marked == 0,
        "a caller's clock inside every window marks nothing",
    )?;
    ensure(
        step(
            "batch_result inside the window",
            store.batch_result(f.provider.clone(), batch.batch_id.clone()),
        )? == retained,
        "a result inside its window stays retained",
    )?;
    ensure(
        Some(step(
            "commit inside the window",
            store.commit(f.provider.clone(), batch.batch_id.clone()),
        )?) == retained,
        "a retry inside the window answers the retained outcome",
    )?;
    step("expire_epochs", store.expire_epochs(FAR_FUTURE))?;
    let expired = step(
        "batch_result expired",
        store.batch_result(f.provider.clone(), batch.batch_id.clone()),
    )?;
    ensure(
        expired.is_none(),
        "a result the caller's clock puts past retention answers None",
    )?;
    ensure(
        store.commit(f.provider.clone(), batch.batch_id) == Err(GraphError::RetryExpired),
        "committing past retention is RetryExpired, never an assumed success",
    )
}

fn all_match_unchanged(store: &mut dyn GraphStore) -> CaseOutcome {
    all_match_unchanged_steps(store).into()
}

fn all_match_unchanged_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 6, "conformance-all-match")?;
    let (p1, p2) = (f.partition(0x07), f.partition(0x08));
    let c1: &[u8] = b"checkpoint-1";
    let c2: &[u8] = b"checkpoint-2";
    let seed = f.batch(
        1,
        BatchMode::Replace,
        vec![f.write(&p1, "v1", &["a"]), f.write(&p2, "v1", &["b"])],
        (None, Some(c1)),
    );
    let (epoch, _) = f.committed(store, &seed)?;
    let same = f.batch(
        2,
        BatchMode::Patch,
        vec![f.write(&p1, "v1", &["a"]), f.write(&p2, "v1", &["b"])],
        (Some(c1), Some(c2)),
    );
    match f.commit(store, &same)? {
        CommitOutcome::Unchanged { epoch: now, .. } => {
            ensure(now == epoch, "an all-match batch moves no epoch")?;
        }
        other => return Err(format!("expected Unchanged, got {other:?}")),
    }
    let state = f.state(store)?;
    ensure(
        state.checkpoint.as_deref() == Some(c1),
        "an all-match batch does not advance the checkpoint",
    )?;
    // Unchanged is a RECORDED outcome (fix cycle 3): it is retained by batch
    // id and it consumed its sequence, though nothing else moved.
    ensure(
        state.last_seq == Some(same.seq),
        "an all-match batch consumes its sequence",
    )?;
    let retained = step(
        "batch_result of the unchanged batch",
        store.batch_result(f.provider.clone(), same.batch_id.clone()),
    )?;
    ensure(
        matches!(retained, Some(CommitOutcome::Unchanged { epoch: kept, .. }) if kept == epoch),
        "the unchanged outcome is retained by batch id",
    )?;
    let token = step("current_token", store.current_token())?;
    ensure(token.epoch() == epoch, "the current epoch is unchanged")
}

fn partial_match_proceeds(store: &mut dyn GraphStore) -> CaseOutcome {
    partial_match_proceeds_steps(store).into()
}

fn partial_match_proceeds_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 7, "conformance-partial-match")?;
    let (p1, p2) = (f.partition(0x09), f.partition(0x0a));
    let (first, _) = f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p1, "v1", &["a"]), f.write(&p2, "v1", &["b"])],
            (None, None),
        ),
    )?;
    let (second, token) = f.committed(
        store,
        &f.batch(
            2,
            BatchMode::Replace,
            vec![f.write(&p1, "v1", &["a"]), f.write(&p2, "v2", &["b", "c"])],
            (None, None),
        ),
    )?;
    ensure(
        second > first,
        "a partially matching batch commits at a new epoch",
    )?;
    ensure(
        sorted(f.keys(store, &p2, &token)?) == names(&["b", "c"]),
        "the changed partition applied",
    )?;
    ensure(
        f.keys(store, &p1, &token)? == names(&["a"]),
        "the matching partition is intact",
    )?;
    let mut versions = f.state(store)?.partition_versions;
    versions.sort();
    ensure(
        versions
            == vec![
                (p1, SourceVersion::from_opaque("v1")),
                (p2, SourceVersion::from_opaque("v2")),
            ],
        "partition versions record the reused and the new version",
    )
}

fn checkpoint_cas_conflict(store: &mut dyn GraphStore) -> CaseOutcome {
    checkpoint_cas_conflict_steps(store).into()
}

fn checkpoint_cas_conflict_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 8, "conformance-cas")?;
    let p = f.partition(0x0b);
    let c1: &[u8] = b"checkpoint-1";
    let stale: &[u8] = b"checkpoint-0";
    f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p, "v1", &["a"])],
            (None, Some(c1)),
        ),
    )?;
    let conflicting = f.batch(
        2,
        BatchMode::Replace,
        vec![f.write(&p, "v2", &["b"])],
        (Some(stale), Some(b"checkpoint-2".as_slice())),
    );
    match f.commit(store, &conflicting)? {
        CommitOutcome::CheckpointConflict { current } => {
            ensure(
                current.as_deref() == Some(c1),
                "the conflict reports the current checkpoint",
            )?;
        }
        other => return Err(format!("expected CheckpointConflict, got {other:?}")),
    }
    ensure(
        f.state(store)?.checkpoint.as_deref() == Some(c1),
        "the checkpoint did not move",
    )?;
    let token = step("current_token", store.current_token())?;
    ensure(
        f.keys(store, &p, &token)? == names(&["a"]),
        "a conflicting batch applies nothing",
    )?;
    // The conflict is a RECORDED outcome: it is retained and it consumed
    // its sequence (O0 fix cycle 3).
    ensure(
        step(
            "batch_result of the conflict",
            store.batch_result(f.provider.clone(), conflicting.batch_id.clone()),
        )? == Some(CommitOutcome::CheckpointConflict {
            current: Some(c1.to_vec()),
        }),
        "a conflict outcome is retained by batch id",
    )?;
    ensure(
        f.state(store)?.last_seq == Some(conflicting.seq),
        "a conflicted batch consumes its sequence",
    )?;
    let c2: &[u8] = b"checkpoint-2";
    let mut same_seq = f.batch(
        3,
        BatchMode::Replace,
        vec![f.write(&p, "v2", &["b"])],
        (Some(c1), Some(c2)),
    );
    same_seq.seq = conflicting.seq;
    ensure(
        matches!(store.begin(&same_seq), Err(GraphError::Refused(_))),
        "a new batch id at a consumed sequence is refused at begin",
    )?;
    let mut corrected = f.batch(
        4,
        BatchMode::Replace,
        vec![f.write(&p, "v2", &["b"])],
        (Some(c1), Some(c2)),
    );
    corrected.seq = conflicting.seq + 1;
    let (_, token) = f.committed(store, &corrected)?;
    let state = f.state(store)?;
    ensure(
        state.last_seq == Some(corrected.seq) && state.checkpoint.as_deref() == Some(c2),
        "the corrected batch at the next sequence commits and advances",
    )?;
    ensure(
        f.keys(store, &p, &token)? == names(&["b"]),
        "the corrected batch applies",
    )
}

fn checkpoint_only_batch(store: &mut dyn GraphStore) -> CaseOutcome {
    checkpoint_only_batch_steps(store).into()
}

fn checkpoint_only_batch_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 9, "conformance-checkpoint-only")?;
    let p = f.partition(0x0c);
    let c1: &[u8] = b"checkpoint-1";
    let c2: &[u8] = b"checkpoint-2";
    f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p, "v1", &["a"])],
            (None, Some(c1)),
        ),
    )?;
    f.committed(
        store,
        &f.batch(2, BatchMode::Patch, Vec::new(), (Some(c1), Some(c2))),
    )?;
    let state = f.state(store)?;
    ensure(
        state.checkpoint.as_deref() == Some(c2),
        "a checkpoint-only batch installs the checkpoint",
    )?;
    ensure(
        state.partition_versions == vec![(p.clone(), SourceVersion::from_opaque("v1"))],
        "a checkpoint-only batch leaves partition versions alone",
    )?;
    let token = step("current_token", store.current_token())?;
    ensure(
        f.keys(store, &p, &token)? == names(&["a"]),
        "a checkpoint-only batch leaves content alone",
    )
}

fn purge_clears_versions_keeps_checkpoint(store: &mut dyn GraphStore) -> CaseOutcome {
    purge_clears_versions_keeps_checkpoint_steps(store).into()
}

fn purge_clears_versions_keeps_checkpoint_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 10, "conformance-purge")?;
    let p = f.partition(0x0d);
    let r = f.partition(0x15);
    let c1: &[u8] = b"checkpoint-1";
    let (_, seeded) = f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p, "v1", &["a"]), f.write(&r, "v1", &["b"])],
            (None, Some(c1)),
        ),
    )?;
    // A rollback clears exactly its partition, at a NEW epoch an earlier
    // token still reads through (fix cycle 4).
    step(
        "rollback_partition",
        store.rollback_partition(f.provider.clone(), r.clone()),
    )?;
    let state = f.state(store)?;
    ensure(
        state.partition_versions == vec![(p.clone(), SourceVersion::from_opaque("v1"))],
        "rollback clears exactly its partition's source version",
    )?;
    ensure(
        state.checkpoint.as_deref() == Some(c1),
        "rollback keeps the checkpoint",
    )?;
    let rolled = step("current_token after rollback", store.current_token())?;
    ensure(
        rolled.epoch() > seeded.epoch(),
        "a rollback takes effect at a new epoch",
    )?;
    ensure(
        f.keys(store, &r, &rolled)?.is_empty(),
        "rollback removes its partition's content",
    )?;
    ensure(
        f.keys(store, &p, &rolled)? == names(&["a"]),
        "rollback leaves the other partitions alone",
    )?;
    ensure(
        f.keys(store, &r, &seeded)? == names(&["b"]),
        "a read under the earlier token still sees the rolled-back content",
    )?;
    step("purge_provider", store.purge_provider(f.provider.clone()))?;
    let state = f.state(store)?;
    ensure(
        state.partition_versions.is_empty(),
        "purge clears every source version",
    )?;
    ensure(
        state.checkpoint.as_deref() == Some(c1),
        "purge keeps the checkpoint",
    )?;
    let token = step("current_token", store.current_token())?;
    ensure(
        token.epoch() > rolled.epoch(),
        "a purge takes effect at a new epoch",
    )?;
    ensure(
        f.keys(store, &p, &token)?.is_empty(),
        "purge removes the content",
    )?;
    ensure(
        f.keys(store, &p, &seeded)? == names(&["a"]),
        "a read under an earlier token still sees the purged content, never an emptied page",
    )?;
    let replay = f.batch(
        2,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &["a"])],
        (Some(c1), Some(c1)),
    );
    match f.commit(store, &replay)? {
        CommitOutcome::Committed { .. } => Ok(()),
        other => Err(format!(
            "after a purge the same source version must re-apply (a checkpoint alone is not proof), got {other:?}"
        )),
    }
}

fn epoch_expiry(store: &mut dyn GraphStore) -> CaseOutcome {
    epoch_expiry_steps(store).into()
}

fn epoch_expiry_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 11, "conformance-epoch-expiry")?;
    let p = f.partition(0x0e);
    let (_, old) = f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p, "v1", &["a"])],
            (None, None),
        ),
    )?;
    let (_, current) = f.committed(
        store,
        &f.batch(
            2,
            BatchMode::Replace,
            vec![f.write(&p, "v2", &["b"])],
            (None, None),
        ),
    )?;
    ensure(
        current.epoch() > old.epoch(),
        "the second commit opened a newer epoch",
    )?;
    // Provider state is current-only (fix cycle 4): the current token reads
    // it, an older retained token is refused rather than answered with the
    // current state under its label.
    let at_current = step(
        "provider_state at the current token",
        store.provider_state(f.provider.clone(), Some(&current)),
    )?;
    ensure(
        at_current.epoch == current.epoch(),
        "provider_state at the current token reads the current epoch",
    )?;
    ensure(
        matches!(
            store.provider_state(f.provider.clone(), Some(&old)),
            Err(GraphError::Refused(_))
        ),
        "provider state keeps no history: an older retained token is Refused",
    )?;
    ensure(
        f.keys(store, &p, &old)? == names(&["a"]),
        "a retained epoch reads its own content",
    )?;
    let unmarked = step(
        "expire_epochs at the epoch origin",
        store.expire_epochs(EPOCH_ORIGIN),
    )?;
    ensure(
        unmarked == 0,
        "a caller's clock inside the 24 h window marks no epoch",
    )?;
    ensure(
        f.keys(store, &p, &old)? == names(&["a"]),
        "a superseded epoch inside its window still reads",
    )?;
    let marked = step("expire_epochs", store.expire_epochs(FAR_FUTURE))?;
    ensure(
        marked >= 1,
        "expiry, judged by the caller's clock, reports what it marked",
    )?;
    ensure(
        f.page(store, &p, &old, 10, None) == Err(GraphError::EpochExpired),
        "an expired epoch is the typed EpochExpired, never an empty page",
    )?;
    ensure(
        store.provider_state(f.provider.clone(), Some(&old)) == Err(GraphError::EpochExpired),
        "an expired token is EpochExpired on provider_state as on a read",
    )?;
    ensure(
        f.keys(store, &p, &current)? == names(&["b"]),
        "the current epoch never expires",
    )
}

fn incarnation_reset(store: &mut dyn GraphStore) -> CaseOutcome {
    incarnation_reset_steps(store).into()
}

fn incarnation_reset_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 12, "conformance-incarnation")?;
    let p = f.partition(0x0f);
    let (_, token) = f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p, "v1", &["a"])],
            (None, None),
        ),
    )?;
    let other = if token.incarnation() == "0" { "1" } else { "0" };
    let forged = ReadToken::new(token.service(), other, token.epoch())
        .map_err(|error| format!("forged token: {error}"))?;
    ensure(
        f.page(store, &p, &forged, 10, None) == Err(GraphError::TokenReset),
        "a token from another incarnation is TokenReset on read",
    )?;
    ensure(
        store.provider_state(f.provider.clone(), Some(&forged)) == Err(GraphError::TokenReset),
        "a token from another incarnation is TokenReset on provider_state",
    )
}

fn bounded_reads_truncate(store: &mut dyn GraphStore) -> CaseOutcome {
    bounded_reads_truncate_steps(store).into()
}

fn bounded_reads_truncate_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 13, "conformance-bounded-reads")?;
    let p = f.partition(0x10);
    let q = f.partition(0x13);
    let all = ["k0", "k1", "k2", "k3", "k4"];
    let (_, token) = f.committed(
        store,
        &f.batch(
            1,
            BatchMode::Replace,
            vec![f.write(&p, "v1", &all), f.write(&q, "v1", &["k1a", "k5"])],
            (None, None),
        ),
    )?;
    let first = step("read page 1", f.page(store, &p, &token, 2, None))?;
    ensure(first.nodes.len() == 2, "a limit-2 page holds two rows")?;
    ensure(first.truncated, "a page that stops early says truncated")?;
    let Some(next) = first.next.clone() else {
        return Err("a truncated page carries a next cursor".to_owned());
    };
    let second = step("read page 2", f.page(store, &p, &token, 2, Some(next)))?;
    let first_keys: Vec<String> = first.nodes.into_iter().map(|node| node.key).collect();
    let second_keys: Vec<String> = second.nodes.into_iter().map(|node| node.key).collect();
    ensure(
        first_keys == names(&["k0", "k1"]),
        "pages are ordered by key",
    )?;
    ensure(
        second_keys == names(&["k2", "k3"]),
        "the cursor continues after the first page",
    )?;
    ensure(
        matches!(
            f.page(store, &p, &token, 1001, None),
            Err(GraphError::Refused(_))
        ),
        "a limit above 1000 is refused, never clamped",
    )?;
    let whole = step("read whole", f.page(store, &p, &token, 1000, None))?;
    ensure(
        whole.nodes.len() == all.len(),
        "a large enough page holds every row",
    )?;
    ensure(
        !whole.truncated && whole.next.is_none(),
        "a complete page is not truncated",
    )?;
    // A TYPE read spans the type's partitions, interleaved in key order,
    // and its cursor continues in the same order (O0 fix cycle 3).
    let mut by_type = Vec::new();
    let mut cursor = None;
    for page_number in 1..=3 {
        let page = step("read by type", f.type_page(store, &token, 3, cursor.take()))?;
        let truncated = page.truncated;
        let next = page.next.clone();
        by_type.push(
            page.nodes
                .into_iter()
                .map(|node| node.key)
                .collect::<Vec<String>>(),
        );
        if page_number < 3 {
            ensure(truncated, "a full type page says truncated")?;
            let Some(next) = next else {
                return Err("a truncated type page carries a next cursor".to_owned());
            };
            cursor = Some(next);
        } else {
            ensure(
                !truncated && next.is_none(),
                "the last type page is complete",
            )?;
        }
    }
    ensure(
        by_type
            == vec![
                names(&["k0", "k1", "k1a"]),
                names(&["k2", "k3", "k4"]),
                names(&["k5"]),
            ],
        "a type read is ordered by key across partitions and the cursor continues it",
    )?;
    // A partition read is ONE stream (fix cycle 4): its nodes, then the
    // edges homed in it in (from, edge_type, to) order. `limit` bounds both
    // together and the cursor is the FULL edge key, so a source key with
    // more edges than the limit pages through exactly once.
    let r = f.partition(0x14);
    let mut fan = f.write(&r, "v1", &["m0"]);
    fan.edges = vec![
        f.edge("m0", "t1"),
        f.edge("m0", "t2"),
        f.edge("m0", "t3"),
        f.edge("m1", "t1"),
    ];
    let (_, token) = f.committed(
        store,
        &f.batch(2, BatchMode::Patch, vec![fan], (None, None)),
    )?;
    let mut stream: Vec<String> = Vec::new();
    let mut sizes: Vec<usize> = Vec::new();
    let mut cursor = None;
    for _ in 0..8 {
        let page = step(
            "read a partition stream",
            f.page(store, &r, &token, 2, cursor.take()),
        )?;
        sizes.push(page.nodes.len() + page.edges.len());
        stream.extend(page.nodes.iter().map(|node| format!("node {}", node.key)));
        stream.extend(
            page.edges
                .iter()
                .map(|edge| format!("edge {}", edge.home_key())),
        );
        match (page.truncated, page.next) {
            (true, Some(next)) => cursor = Some(next),
            (false, None) => break,
            other => return Err(format!("truncated and next disagree: {other:?}")),
        }
    }
    ensure(
        stream
            == names(&[
                "node m0",
                "edge m0-[references]->t1",
                "edge m0-[references]->t2",
                "edge m0-[references]->t3",
                "edge m1-[references]->t1",
            ]),
        "a partition read is its nodes then its edges in key order, every row exactly once across pages",
    )?;
    ensure(
        sizes == vec![2, 2, 1],
        "limit bounds nodes and edges together and only the last page is short",
    )?;
    let typed = step(
        "read by type over a partition homing edges",
        f.type_page(store, &token, 1000, None),
    )?;
    ensure(
        typed.edges.is_empty(),
        "a type read returns no edges, even of a partition that homes edges",
    )?;
    ensure(
        typed
            .nodes
            .into_iter()
            .map(|node| node.key)
            .collect::<Vec<String>>()
            == names(&["k0", "k1", "k1a", "k2", "k3", "k4", "k5", "m0"]),
        "a type read is every node of the type in key order",
    )?;
    let edge_cursor = Cursor::after(&ReadPosition::Edge {
        from: "m0".to_owned(),
        edge_type: f.edge_type.clone(),
        to: "t1".to_owned(),
    });
    ensure(
        matches!(
            f.type_page(store, &token, 2, Some(edge_cursor)),
            Err(GraphError::Refused(_))
        ),
        "a type read has no edge stream to continue",
    )
}

fn batch_ids_are_per_provider(store: &mut dyn GraphStore) -> CaseOutcome {
    batch_ids_are_per_provider_steps(store).into()
}

fn batch_ids_are_per_provider_steps(store: &mut dyn GraphStore) -> Steps {
    let a = Fixture::register(store, 16, "conformance-per-provider")?;
    let b = Fixture::register(store, 17, "conformance-per-provider-other")?;
    let p = a.partition(0x11);
    let first = a.batch(
        1,
        BatchMode::Replace,
        vec![a.write(&p, "v1", &["a"])],
        (None, None),
    );
    // The SAME batch id under another provider: two hosts choose their own
    // ids, so a collision across providers is that provider's own batch.
    let mut second = b.batch(
        1,
        BatchMode::Replace,
        vec![b.write(&p, "v1", &["b"])],
        (None, None),
    );
    second.batch_id = first.batch_id.clone();
    let id = first.batch_id.clone();
    let a_outcome = a.commit(store, &first)?;
    ensure(
        matches!(a_outcome, CommitOutcome::Committed { .. }),
        "the first provider's batch applies",
    )?;
    let b_outcome = b.commit(store, &second)?;
    ensure(
        matches!(b_outcome, CommitOutcome::Committed { .. }),
        "another provider's batch under a used id applies as its own batch",
    )?;
    ensure(
        a_outcome != b_outcome,
        "each provider's commit has its own outcome",
    )?;
    ensure(
        step(
            "batch_result first provider",
            store.batch_result(a.provider.clone(), id.clone()),
        )? == Some(a_outcome.clone()),
        "the first provider's outcome is retained under its own provider",
    )?;
    ensure(
        step(
            "batch_result second provider",
            store.batch_result(b.provider.clone(), id.clone()),
        )? == Some(b_outcome),
        "the second provider's outcome is retained, never swallowed by the first's",
    )?;
    ensure(
        step("commit again", store.commit(a.provider.clone(), id))? == a_outcome,
        "a retried commit answers its own provider's retained outcome",
    )?;
    let token = step("current_token", store.current_token())?;
    ensure(
        a.keys(store, &p, &token)? == names(&["a"]),
        "the first provider holds its own rows",
    )?;
    ensure(
        b.keys(store, &p, &token)? == names(&["b"]),
        "the second provider holds its own rows",
    )
}

fn row_bounds_refused_typed(store: &mut dyn GraphStore) -> CaseOutcome {
    row_bounds_refused_typed_steps(store).into()
}

fn row_bounds_refused_typed_steps(store: &mut dyn GraphStore) -> Steps {
    let f = Fixture::register(store, 18, "conformance-row-bounds")?;
    let p = f.partition(0x12);
    let long_key = "k".repeat(MAX_KEY_BYTES + 1);
    let empty_key = f.batch(
        1,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &[""])],
        (None, None),
    );
    let oversized_key = f.batch(
        2,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &[long_key.as_str()])],
        (None, None),
    );
    let mut unsequenced = f.batch(
        3,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &["a"])],
        (None, None),
    );
    unsequenced.seq = 0;
    let named_twice = f.batch(
        4,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &["a", "a"])],
        (None, None),
    );
    let mut written_and_retired = f.write(&p, "v1", &["a"]);
    written_and_retired.tombstones = vec![Tombstone::Node {
        key: "a".to_owned(),
        node_type: f.entity_type.clone(),
    }];
    let written_and_retired = f.batch(5, BatchMode::Patch, vec![written_and_retired], (None, None));
    let mut past_bound = f.batch(
        6,
        BatchMode::Replace,
        vec![f.write(&p, "v1", &["a"])],
        (None, None),
    );
    past_bound.seq = MAX_BATCH_SEQ + 1;
    let two_homes = f.batch(
        7,
        BatchMode::Replace,
        vec![
            f.write(&p, "v1", &["a"]),
            f.write(&f.partition(0x16), "v1", &["a"]),
        ],
        (None, None),
    );
    for (what, batch, payload_too_large) in [
        ("an empty key", &empty_key, false),
        ("a key above MAX_KEY_BYTES", &oversized_key, true),
        ("sequence 0", &unsequenced, false),
        ("a sequence above MAX_BATCH_SEQ", &past_bound, false),
        ("a key written twice in one batch", &named_twice, false),
        (
            "a key written into two partitions of one batch",
            &two_homes,
            false,
        ),
        (
            "a key written and tombstoned in one write",
            &written_and_retired,
            false,
        ),
    ] {
        match store.begin(batch) {
            Err(GraphError::PayloadTooLarge) if payload_too_large => {}
            Err(GraphError::Refused(_)) if !payload_too_large => {}
            Err(other) => {
                return Err(format!(
                    "{what} must be refused typed at begin, got {other:?}"
                ));
            }
            Ok(id) => return Err(format!("{what} was admitted as {id:?}")),
        }
    }
    let state = f.state(store)?;
    ensure(
        state.partition_versions.is_empty() && state.last_seq.is_none(),
        "a refused batch writes nothing",
    )
}
