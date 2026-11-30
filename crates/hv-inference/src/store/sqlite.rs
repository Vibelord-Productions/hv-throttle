//! The owner SQLite adapter (Just me).
//!
//! The workspace's one approved SQLite build (rusqlite with
//! `bundled-sqlcipher-vendored-openssl`, as lanes-runtime and throttle-rc
//! use). A file store runs in WAL with `synchronous=FULL`; every write is one
//! IMMEDIATE transaction, so the single writer serializes. The adapter
//! assigns `ingest_xid8` as the store's commit sequence: one value per write
//! transaction, one more than the greatest stored.
//!
//! The request-class fold is [`REFRESH_REQUEST_CLASS_DAILY`]: delete then
//! insert one organization-day, composed from the same fragments as the
//! PostgreSQL adapter's.

use std::path::Path;

use hv_contracts::ident::{Id, Name, OperationId};
use hv_contracts::model::RequestClass;
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::Usage;
use hv_contracts::ports::store::OwnerEpoch;
use hv_contracts::run_receipt::{
    CapacityBasis, Settlement, UsageRecord, Valuation, RUN_RECEIPT_LINES_MAX,
};
use hv_sys::crypto_init::ensure;
use rusqlite::types::Value as SqlValue;
use rusqlite::{
    ffi, params, params_from_iter, Connection, OpenFlags, OptionalExtension, TransactionBehavior,
};

use super::catalogue::{named_checks_in_sql, Catalogue, ColumnShape, TableShape};
use super::client::{RequestClose, RequestJournalRow, SignAuditRow};
use super::fact::{validate_uuids, FactDimensions, FactRow, RunLedger, Value};
use super::migrations::{self, Dialect, JournalRow, WRITER_SCHEMA};
use super::request::{request_column_names, AdmissionRow, IntrospectionVerdictRow, RequestRow};
use super::rollup::{
    day_bounds_us, limit_for, GrainCounts, RequestClassDailyRow, RequestClassRead, ROW_PIN,
};
use super::sql::insert_sql;
use super::{now_ms, require_uuid, MigrationRefusal, Refusal, StoreError};

// The team usage read (team wave PR 8): the snapshot, the audit row and the
// quota readings, in their own file.
mod team_usage;
// The team daily budget's transactions (team wave PR 6): a child module, so
// they share this adapter's error mapping and its one fact writer.
pub mod client_journal;
pub mod peek;
mod team_budget;
// An owner's backup copy in the shared rule's rollback form (VIBE-4031).
pub mod backup_copy;

/// The fold of one organization-day: `?1` organization, `?2` the day
/// (YYYY-MM-DD), `?3`/`?4` its `[start, end)` in microseconds. The class
/// labels pass through `src` exactly as the facts store them.
pub const REFRESH_REQUEST_CLASS_DAILY: &str = concat!(
    "WITH src AS (
  SELECT deployment_id, organization_id, team_id, user_id, attribution_grain,
         provider, model,
         capacity_class,
         request_class,
         service_tier,
         kind, input_tokens, cache_write_tokens, cache_read_tokens, output_tokens,
         delivered_output_tokens, native_cache_write_5m_tokens,
         native_cache_write_1h_tokens, settled_cost_micros, list_cost_micros,
         ingest_xid8 AS watermark
    FROM hv_inference_usage_facts
   WHERE organization_id = ?1
     AND occurred_at >= ?3 AND occurred_at < ?4
     AND kind IN ('request', 'refusal')
)
INSERT INTO hv_inference_request_class_daily (
   ",
    request_class_insert_columns!(),
    ")
",
    request_class_branches!("?2", "NULL")
);

/// Seed an organization's cursor at 1 before its first fact (0004).
pub const LOCAL_SCOPE: &str = "local";

const SEED_FACT_SEQ: &str = "INSERT INTO hv_inference_fact_seq_cursors (scope_key, next_seq)
     VALUES (?1, 1) ON CONFLICT (scope_key) DO NOTHING";

/// The organization's next `fact_seq`. The single-writer IMMEDIATE
/// transaction stands in for PostgreSQL's `FOR UPDATE` on the cursor row.
const READ_FACT_SEQ: &str =
    "SELECT next_seq FROM hv_inference_fact_seq_cursors WHERE scope_key = ?1";

/// Move the cursor past the value just assigned.
const ADVANCE_FACT_SEQ: &str =
    "UPDATE hv_inference_fact_seq_cursors SET next_seq = ?2 WHERE scope_key = ?1";

// The numeric no-op on `fact_seq` keeps result order while preventing SQLite
// from choosing the scope/order index and filtering operation ids row by row.
// `?3` is the run receipt's line bound plus one (VIBE-3864): no more rows
// than that are read or decoded, and the extra row says the read is over
// the bound.
const FACTS_FOR_OPERATIONS_SQL: &str = "SELECT fact_seq, operation_id, request_id, request_class,
                    coalesce(served_model, model), input_tokens, output_tokens,
                    cache_read_tokens, cache_write_tokens, settled_cost_micros,
                    list_cost_micros, basis, settlement_coverage,
                    catalog_revision, capacity_class, team_id
               FROM hv_inference_usage_facts
              WHERE scope_key = ?1
                AND operation_id IN (SELECT value FROM json_each(?2))
              ORDER BY fact_seq + 0
              LIMIT ?3";

// The probe before that read (VIBE-3864 b): the same scope and operations,
// with NO order, so SQLite stops after `?3` matching entries of the
// operation index instead of visiting every matching row for a sort. When it
// finds the bound plus one, the read is refused before any row is sorted or
// decoded; otherwise the ordered read sorts at most the bound. The ordered
// read keeps its own LIMIT and refusal, so a fact written between the two
// statements still reaches that refusal.
const FACTS_FOR_OPERATIONS_PROBE_SQL: &str = "SELECT 1
               FROM hv_inference_usage_facts
              WHERE scope_key = ?1
                AND operation_id IN (SELECT value FROM json_each(?2))
              LIMIT ?3";

const DELETE_REQUEST_CLASS_DAY: &str =
    "DELETE FROM hv_inference_request_class_daily WHERE organization_id = ?1 AND bucket_date = ?2";

/// The bounded read: `?1` organization, `?2`/`?3` the inclusive day range,
/// `?4` the pin plus one. Every key is ordered, NULLs last, in byte order.
pub const READ_REQUEST_CLASS_DAILY: &str = concat!(
    "SELECT c.bucket_date, c.deployment_id,
       ",
    request_class_read_columns!(),
    "
  FROM hv_inference_request_class_daily c
 WHERE c.organization_id = ?1 AND c.grain_mask = 3
   AND c.bucket_date >= ?2 AND c.bucket_date <= ?3
 ORDER BY c.bucket_date DESC,
          c.request_class ASC NULLS LAST,
          c.capacity_class ASC NULLS LAST,
          c.service_tier ASC NULLS LAST,
          c.provider ASC NULLS LAST,
          c.model ASC NULLS LAST,
          c.attribution_grain ASC NULLS LAST,
          c.deployment_id ASC
 LIMIT ?4"
);

/// One owner SQLite store.
pub struct SqliteStore {
    conn: Connection,
}

/// The outcome of a bounded usage-facts read.
#[derive(Debug)]
pub enum BoundedFacts {
    /// The read found no more than the run receipt bound.
    Within(Vec<UsageRecord>),
    /// The read found more facts than the run receipt bound and carries no rows.
    OverBound { bound: usize },
}

impl SqliteStore {
    /// Commit a live proof's spend. `false` means this key already spent it.
    /// Prune only proofs strictly past their freshness window.
    pub fn spend_jti(
        &mut self,
        key_thumbprint: &str,
        jti: &str,
        iat: i64,
        now: i64,
        window_secs: i64,
    ) -> Result<bool, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        // Subtract in Rust to avoid SQL integer overflow. At the lower bound
        // no representable iat has expired, so the strict comparison keeps all.
        let cutoff = now.saturating_sub(window_secs);
        tx.execute(
            "DELETE FROM hv_inference_spent_jti WHERE iat < ?1",
            [cutoff],
        )
        .map_err(map_err)?;
        let inserted = tx
            .execute(
                "INSERT INTO hv_inference_spent_jti (key_thumbprint, jti, iat)
             VALUES (?1, ?2, ?3) ON CONFLICT (key_thumbprint, jti) DO NOTHING",
                params![key_thumbprint, jti, iat],
            )
            .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(inserted == 1)
    }

    /// Make the next proof insert succeed but its COMMIT fail a deferred FK.
    /// This fault seam is absent from every release feature set.
    #[cfg(feature = "test-support")]
    pub fn fail_spent_jti_commit_for_test(&mut self) -> Result<(), StoreError> {
        self.conn
            .execute_batch(
                "PRAGMA foreign_keys = ON;
             CREATE TABLE spent_test_parent (id INTEGER PRIMARY KEY);
             CREATE TABLE spent_test_child (id INTEGER REFERENCES spent_test_parent(id)
                 DEFERRABLE INITIALLY DEFERRED);
             CREATE TRIGGER spent_test_fail AFTER INSERT ON hv_inference_spent_jti
             BEGIN INSERT INTO spent_test_child VALUES (1); END;",
            )
            .map_err(map_err)
    }

    /// Open (creating when absent) the store file at `path` in WAL with
    /// `synchronous=FULL`. It does not migrate.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        ensure().map_err(|error| StoreError::Backend(format!("crypto_init: {error}")))?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).map_err(map_err)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(map_err)?;
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))
            .map_err(map_err)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StoreError::Backend(format!(
                "journal_mode is {mode}, not WAL"
            )));
        }
        // 2 = FULL.
        conn.pragma_update(None, "synchronous", 2_i64)
            .map_err(map_err)?;
        Ok(SqliteStore { conn })
    }

    /// An in-memory store, for tests. `RemoteRecords::in_memory` reaches it
    /// from product code, so it initialises libcrypto like every other opener:
    /// a first in-process open that skips `ensure` cannot be repaired later.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        ensure().map_err(|error| StoreError::Backend(format!("crypto_init: {error}")))?;
        Ok(SqliteStore {
            conn: Connection::open_in_memory().map_err(map_err)?,
        })
    }

    /// The journal, oldest first; empty for an absent store.
    pub fn journal(&self) -> Result<Vec<JournalRow>, StoreError> {
        read_journal(&self.conn)
    }

    /// The highest applied version; 0 for an absent store.
    pub fn writer_schema(&self) -> Result<u64, StoreError> {
        Ok(migrations::writer_schema(&self.journal()?))
    }

    /// Read the store's current owner epoch without changing it.
    pub fn owner_epoch(&self) -> Result<OwnerEpoch, StoreError> {
        read_owner_epoch(&self.conn)
    }

    /// Take the store as a writer and return the new fencing epoch.
    pub fn take_writer_epoch(&mut self) -> Result<OwnerEpoch, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let current: i64 = tx
            .query_row(
                "SELECT epoch FROM hv_inference_owner_epochs WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .map_err(map_err)?;
        let current = u64::try_from(current)
            .map_err(|_| StoreError::Backend("the owner epoch is negative".to_owned()))?;
        let next = OwnerEpoch(current).successor();
        let changed = tx
            .execute(
                "UPDATE hv_inference_owner_epochs SET epoch = ?1 WHERE singleton = 1",
                [version_i64(next.0)],
            )
            .map_err(map_err)?;
        if changed != 1 {
            return Err(StoreError::Backend(
                "the owner-epoch record did not move".to_owned(),
            ));
        }
        tx.commit().map_err(map_err)?;
        Ok(next)
    }

    /// Migrate to this build's [`WRITER_SCHEMA`]; the versions applied.
    pub fn migrate(&mut self) -> Result<Vec<u64>, StoreError> {
        self.migrate_to(WRITER_SCHEMA)
    }

    /// Migrate to `target`, one IMMEDIATE transaction per pair, each with its
    /// journal row. A file holding this namespace's tables without a journal
    /// is foreign and refused; so is everything [`migrations::pending`]
    /// refuses.
    pub fn migrate_to(&mut self, target: u64) -> Result<Vec<u64>, StoreError> {
        let journal = self.journal()?;
        if journal.is_empty() {
            let foreign = namespace_tables(&self.conn)?;
            if !foreign.is_empty() {
                return Err(MigrationRefusal::Foreign {
                    detail: format!("tables {} without a journal", foreign.join(", ")),
                }
                .into());
            }
        }
        let plan = migrations::pending(Dialect::Sqlite, &journal, target)?;
        let mut applied = Vec::new();
        for migration in plan {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(map_err)?;
            let found = migrations::writer_schema(&read_journal(&tx)?);
            if found + 1 != migration.version {
                return Err(MigrationRefusal::Concurrent {
                    expected: migration.version - 1,
                    found,
                }
                .into());
            }
            tx.execute_batch(migration.sqlite).map_err(map_err)?;
            tx.execute(
                "INSERT INTO hv_inference_schema_migrations (version, applied_ms, sha256)
                 VALUES (?1, ?2, ?3)",
                params![
                    version_i64(migration.version),
                    now_ms(),
                    migration.sha256(Dialect::Sqlite)
                ],
            )
            .map_err(map_err)?;
            tx.commit().map_err(map_err)?;
            applied.push(migration.version);
        }
        Ok(applied)
    }

    #[cfg(test)]
    pub(super) fn test_connection(&self) -> &Connection {
        &self.conn
    }

    /// Insert one fact in its own transaction.
    pub fn insert_fact(&mut self, fact: &FactRow) -> Result<(), StoreError> {
        self.insert_facts(std::slice::from_ref(fact)).map(drop)
    }

    /// Insert `facts` in one transaction: all land, or none (the first
    /// refusal is returned). They share one commit sequence, and each takes
    /// its organization's next `fact_seq` from the cursor row, which the same
    /// transaction advances, so a refused batch burns no number.
    pub fn insert_facts(&mut self, facts: &[FactRow]) -> Result<usize, StoreError> {
        for fact in facts {
            validate_uuids(fact)?;
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        insert_facts_in(&tx, facts)?;
        tx.commit().map_err(map_err)?;
        Ok(facts.len())
    }

    /// Facts stored for one organization.
    pub fn count_facts(&self, organization_id: &str) -> Result<i64, StoreError> {
        require_uuid("organization", organization_id)?;
        self.conn
            .query_row(
                "SELECT count(*) FROM hv_inference_usage_facts WHERE organization_id = ?1",
                [organization_id],
                |row| row.get(0),
            )
            .map_err(map_err)
    }

    /// The six tokenomics columns of one fact, by organization and id.
    pub fn fact_dimensions(
        &self,
        organization_id: &str,
        id: &str,
    ) -> Result<Option<FactDimensions>, StoreError> {
        require_uuid("organization", organization_id)?;
        require_uuid("fact id", id)?;
        self.conn
            .query_row(
                "SELECT native_cache_write_5m_tokens, native_cache_write_1h_tokens,
                        request_class, capacity_class, client_class, service_tier
                   FROM hv_inference_usage_facts
                  WHERE organization_id = ?1 AND id = ?2
                  ORDER BY occurred_at
                  LIMIT 1",
                [organization_id, id],
                |row| {
                    Ok(FactDimensions {
                        native_cache_write_5m_tokens: row.get(0)?,
                        native_cache_write_1h_tokens: row.get(1)?,
                        request_class: row.get(2)?,
                        capacity_class: row.get(3)?,
                        client_class: row.get(4)?,
                        service_tier: row.get(5)?,
                    })
                },
            )
            .optional()
            .map_err(map_err)
    }

    /// One organization's facts after the watermark `after`, in `fact_seq`
    /// order, at most `limit`: `(id, fact_seq)`. A reader states the
    /// watermark it read up to (the team wave spec's R5 join).
    pub fn fact_seqs_after(
        &self,
        organization_id: &str,
        after: i64,
        limit: usize,
    ) -> Result<Vec<(String, i64)>, StoreError> {
        let scope = valid_scope(organization_id)?;
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidInput(format!("limit {limit} is out of range")))?;
        let mut statement = self
            .conn
            .prepare(
                "SELECT id, fact_seq FROM hv_inference_usage_facts
                  WHERE scope_key = ?1 AND fact_seq > ?2
                  ORDER BY fact_seq
                  LIMIT ?3",
            )
            .map_err(map_err)?;
        let rows = statement
            .query_map(params![scope, after, limit], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        Ok(rows)
    }

    /// The organization's cursor: the next `fact_seq` it assigns, or `None`
    /// before its first fact.
    pub fn fact_seq_cursor(&self, organization_id: &str) -> Result<Option<i64>, StoreError> {
        let scope = valid_scope(organization_id)?;
        self.conn
            .query_row(READ_FACT_SEQ, [scope], |row| row.get(0))
            .optional()
            .map_err(map_err)
    }

    /// Read the usage facts for a bounded set of operation ids in one counting
    /// scope. The scope comes from admission, never from a query member.
    pub fn facts_for_operations(
        &self,
        scope: &str,
        operations: &[OperationId],
    ) -> Result<Vec<UsageRecord>, StoreError> {
        match self.facts_within_bound(scope, operations)? {
            BoundedFacts::Within(rows) => Ok(rows),
            BoundedFacts::OverBound { bound } => Err(StoreError::InvalidInput(format!(
                "more than {bound} usage facts exceed the run receipt bound {bound}"
            ))),
        }
    }

    /// Read usage facts for a bounded set of operation ids and report an
    /// over-bound result without returning a partial list.
    pub fn facts_within_bound(
        &self,
        scope: &str,
        operations: &[OperationId],
    ) -> Result<BoundedFacts, StoreError> {
        let scope = valid_scope(scope)?;
        if operations.len() > RUN_RECEIPT_LINES_MAX {
            return Err(StoreError::InvalidInput(format!(
                "{} operation ids exceed the run receipt bound {}",
                operations.len(),
                RUN_RECEIPT_LINES_MAX
            )));
        }
        if operations.is_empty() {
            return Ok(BoundedFacts::Within(Vec::new()));
        }
        // Static SQL: the operation ids travel as one JSON array parameter
        // and `json_each` unnests them, so no SQL text is assembled from the
        // ask (decision L25.6 (b)); the bound above keeps the array small.
        let operations_json = serde_json::to_string(
            &operations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        )
        .map_err(|error| StoreError::InvalidInput(error.to_string()))?;
        // At most the bound plus one row is read and decoded (VIBE-3864):
        // the store is held for this read, and a read over the bound is
        // refused whole, so the rows past the extra one are never wanted.
        let read_at_most = i64::try_from(RUN_RECEIPT_LINES_MAX + 1)
            .map_err(|error| StoreError::InvalidInput(error.to_string()))?;
        // Over the bound is an outcome with no rows (VIBE-3886): the probe and
        // the read below both answer it, and `facts_for_operations` turns it
        // into its refusal.
        let over_the_bound = || BoundedFacts::OverBound {
            bound: RUN_RECEIPT_LINES_MAX,
        };
        // The probe first (VIBE-3864 b): it visits at most the bound plus one
        // matching entries, and an ask over the bound ends here.
        let mut probe = self
            .conn
            .prepare(FACTS_FOR_OPERATIONS_PROBE_SQL)
            .map_err(map_err)?;
        let mut entries = probe
            .query(rusqlite::params![scope, operations_json, read_at_most])
            .map_err(map_err)?;
        let mut matching = 0_usize;
        while entries.next().map_err(map_err)?.is_some() {
            matching += 1;
        }
        drop(entries);
        if matching > RUN_RECEIPT_LINES_MAX {
            return Ok(over_the_bound());
        }
        let mut statement = self
            .conn
            .prepare(FACTS_FOR_OPERATIONS_SQL)
            .map_err(map_err)?;
        let rows = statement
            .query_map(
                rusqlite::params![scope, operations_json, read_at_most],
                read_usage_record,
            )
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        if rows.len() > RUN_RECEIPT_LINES_MAX {
            return Ok(over_the_bound());
        }
        Ok(BoundedFacts::Within(rows))
    }

    /// Fold facts for one commission in one counting scope. Missing settled
    /// values remain explicit unknowns and never become zero-cost calls.
    pub fn commission_ledger(
        &self,
        scope: &str,
        commission_id: &str,
    ) -> Result<RunLedger, StoreError> {
        commission_ledger_on(&self.conn, scope, commission_id)
    }

    /// Fold the facts of every commission whose id begins with `prefix` in
    /// one counting scope: the seven sums of [`Self::commission_ledger`] over
    /// the range from `prefix` up to its successor, a range of the index
    /// `facts_scope_commission_key`, with no day bound (VIBE-3730: the trials
    /// of one benchmark campaign share the prefix `ct/<campaign>/`, and the
    /// campaign's cap sums them all). `prefix` is 1 to 128 bytes of visible
    /// ASCII, as a commission id is; anything else is refused before the
    /// statement, so no prefix folds the whole scope.
    pub fn commission_prefix_ledger(
        &self,
        scope: &str,
        prefix: &str,
    ) -> Result<RunLedger, StoreError> {
        let scope = valid_scope(scope)?;
        let end = super::fact::commission_prefix_end(prefix)?;
        self.conn
            .query_row(
                "SELECT coalesce(sum(settled_cost_micros), 0),
                    coalesce(sum(CASE WHEN settled_cost_micros IS NULL
                                       AND coalesce(basis, '') <> 'subscription'
                                      THEN list_cost_micros END), 0),
                    sum(CASE WHEN settled_cost_micros IS NULL
                              AND coalesce(basis, '') <> 'subscription'
                              AND list_cost_micros IS NULL THEN 1 ELSE 0 END),
                    sum(CASE WHEN settled_cost_micros IS NULL
                              AND basis = 'subscription' THEN 1 ELSE 0 END),
                    sum(CASE WHEN settled_cost_micros IS NOT NULL
                               OR (coalesce(basis, '') <> 'subscription'
                                   AND list_cost_micros IS NOT NULL) THEN 1 ELSE 0 END),
                    sum(CASE WHEN settled_cost_micros IS NULL
                              AND coalesce(basis, '') <> 'subscription'
                              AND list_cost_micros IS NULL
                              AND capacity_class = 'api_key' THEN 1 ELSE 0 END),
                    count(*)
               FROM hv_inference_usage_facts
              WHERE scope_key = ?1 AND commission_id >= ?2 AND commission_id < ?3",
                params![scope, prefix, end],
                |row| {
                    let mut sums = [0i64; 7];
                    for (index, sum) in sums.iter_mut().enumerate() {
                        *sum = row.get::<_, Option<i64>>(index)?.unwrap_or_default();
                    }
                    Ok(sums)
                },
            )
            .map_err(map_err)
            .and_then(RunLedger::from_sums)
    }

    /// The request ids of `commission_id`'s served calls whose outcome is not
    /// recorded (VIBE-3660a): claim rows of `organization` (none: this
    /// computer's own) with route `served`, outcome NULL and a payload digest,
    /// the live set the partial indexes of migration 0011 hold, filtered by
    /// the commission the row's `attribution` names. A call cut by a stop
    /// stays in this set; so does a call still in flight, which the caller
    /// tells apart. The commission is read from the stored attribution
    /// document. A claim admitted on a pool that holds subscription accounts
    /// only (`dispatch_billing`, 0018) is left out: nothing bills such a
    /// call. Every other billing stays in, and so does a row with none
    /// recorded, which is every claim written before 0018.
    pub fn unsettled_served_request_ids(
        &self,
        organization: Option<&str>,
        commission_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        let (sql, rows) = match organization {
            None => (
                "SELECT request_id FROM hv_inference_requests \
                 WHERE organization_id IS NULL AND route = 'served' AND outcome IS NULL \
                 AND payload_digest IS NOT NULL \
                 AND dispatch_billing IS NOT 'subscription_only' \
                 AND json_extract(attribution, '$.commission') = ?1 \
                 ORDER BY request_id",
                vec![commission_id.to_owned()],
            ),
            Some(organization) => {
                require_uuid("organization", organization)?;
                (
                    "SELECT request_id FROM hv_inference_requests \
                     WHERE organization_id = ?2 AND route = 'served' AND outcome IS NULL \
                     AND payload_digest IS NOT NULL \
                     AND dispatch_billing IS NOT 'subscription_only' \
                     AND json_extract(attribution, '$.commission') = ?1 \
                     ORDER BY request_id",
                    vec![commission_id.to_owned(), organization.to_owned()],
                )
            }
        };
        let mut statement = self.conn.prepare(sql).map_err(map_err)?;
        let ids = statement
            .query_map(rusqlite::params_from_iter(rows.iter()), |row| {
                row.get::<_, String>(0)
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        Ok(ids)
    }

    /// The served claim rows with no recorded outcome whose commission
    /// begins with `commission_prefix`, in `organization`'s scope (none:
    /// this computer's own): each row's commission and request id, ordered
    /// by commission, then request id, at most `limit` rows (VIBE-3831).
    ///
    /// The live set is [`Self::unsettled_served_request_ids`]'s, clause for
    /// clause: route `served`, outcome NULL, a payload digest, and a billing
    /// that is not `subscription_only`. Read only: one SELECT.
    ///
    /// The prefix is compared with the commission as stored, exactly, by
    /// `substr`, never by LIKE: no character of it is a wildcard. An empty
    /// prefix is refused before any statement. A row whose attribution names
    /// no commission, or one that is not text (a number, an object, null),
    /// is never a match and is no error. A row of the live set whose
    /// attribution is not valid JSON cannot be told from a match, so the
    /// whole read fails ([`StoreError::Backend`]) and answers no rows: a
    /// caller that counts money by these rows must refuse, never count none.
    /// Such a row sorts first, so the bound never hides it.
    ///
    /// The bound is the statement's own LIMIT under that order: a caller
    /// that passes its bound plus one and gets that many rows knows there
    /// are more than its bound.
    pub fn unsettled_served_under_prefix(
        &self,
        organization: Option<&str>,
        commission_prefix: &str,
        limit: u32,
    ) -> Result<Vec<(String, String)>, StoreError> {
        if commission_prefix.is_empty() {
            return Err(StoreError::InvalidInput(
                "an empty commission prefix; a prefix read names its prefix".to_owned(),
            ));
        }
        let prefix = rusqlite::types::Value::Text(commission_prefix.to_owned());
        let bound = rusqlite::types::Value::Integer(i64::from(limit));
        // Two statements of fixed text, one a scope, as the exact reader has
        // them: nothing is put into the SQL but its numbered parameters.
        let (sql, values) = match organization {
            None => (
                "SELECT json_valid(attribution), \
                 CASE WHEN json_valid(attribution) \
                 THEN json_extract(attribution, '$.commission') END, \
                 request_id \
                 FROM hv_inference_requests \
                 WHERE organization_id IS NULL AND route = 'served' AND outcome IS NULL \
                 AND payload_digest IS NOT NULL \
                 AND dispatch_billing IS NOT 'subscription_only' \
                 AND attribution IS NOT NULL \
                 AND CASE WHEN json_valid(attribution) \
                 THEN json_type(attribution, '$.commission') = 'text' \
                 AND substr(json_extract(attribution, '$.commission'), 1, length(?1)) = ?1 \
                 ELSE 1 END \
                 ORDER BY 1, 2, 3 LIMIT ?2",
                vec![prefix, bound],
            ),
            Some(organization) => {
                require_uuid("organization", organization)?;
                (
                    "SELECT json_valid(attribution), \
                     CASE WHEN json_valid(attribution) \
                     THEN json_extract(attribution, '$.commission') END, \
                     request_id \
                     FROM hv_inference_requests \
                     WHERE organization_id = ?3 AND route = 'served' AND outcome IS NULL \
                     AND payload_digest IS NOT NULL \
                     AND dispatch_billing IS NOT 'subscription_only' \
                     AND attribution IS NOT NULL \
                     AND CASE WHEN json_valid(attribution) \
                     THEN json_type(attribution, '$.commission') = 'text' \
                     AND substr(json_extract(attribution, '$.commission'), 1, length(?1)) = ?1 \
                     ELSE 1 END \
                     ORDER BY 1, 2, 3 LIMIT ?2",
                    vec![
                        prefix,
                        bound,
                        rusqlite::types::Value::Text(organization.to_owned()),
                    ],
                )
            }
        };
        let mut statement = self.conn.prepare(sql).map_err(map_err)?;
        let rows = statement
            .query_map(rusqlite::params_from_iter(values.iter()), |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        let mut found = Vec::with_capacity(rows.len());
        for (valid, commission, request_id) in rows {
            let Some(commission) = commission.filter(|_| valid == 1) else {
                return Err(StoreError::Backend(format!(
                    "the attribution of the served claim row {request_id} is not valid JSON"
                )));
            };
            found.push((commission, request_id));
        }
        Ok(found)
    }

    /// The ledger of `commission_id` in `scope` AND which of `request_ids`
    /// have a usage fact of that commission, both read in ONE read
    /// transaction, so one snapshot (VIBE-3660a, rocket-review's condition):
    /// a fact committed while the gate reads is either in both answers or in
    /// neither, never only in the one the gate does not count. At most
    /// [`UNSETTLED_REQUEST_IDS_MAX`] ids, each the facts' canonical lowercase
    /// uuid; anything else is refused before any statement.
    pub fn commission_ledger_with_facts(
        &mut self,
        scope: &str,
        commission_id: &str,
        request_ids: &[String],
    ) -> Result<(RunLedger, std::collections::BTreeSet<String>), StoreError> {
        if request_ids.len() > UNSETTLED_REQUEST_IDS_MAX {
            return Err(StoreError::InvalidInput(format!(
                "{} request ids; at most {UNSETTLED_REQUEST_IDS_MAX} are read at once",
                request_ids.len()
            )));
        }
        for id in request_ids {
            require_uuid("request", id)?;
        }
        let tx = self.conn.transaction().map_err(map_err)?;
        let ledger = commission_ledger_on(&tx, scope, commission_id)?;
        let mut with_fact = std::collections::BTreeSet::new();
        {
            let mut statement = tx
                .prepare(
                    "SELECT 1 FROM hv_inference_usage_facts \
                     WHERE scope_key = ?1 AND commission_id = ?2 AND request_id = ?3 LIMIT 1",
                )
                .map_err(map_err)?;
            for id in request_ids {
                if statement
                    .exists(params![scope, commission_id, id])
                    .map_err(map_err)?
                {
                    with_fact.insert(id.clone());
                }
            }
        }
        tx.commit().map_err(map_err)?;
        Ok((ledger, with_fact))
    }

    /// Fold the facts of one session in one scope: the seven sums of
    /// [`Self::commission_ledger`] over every fact that carries the session,
    /// a commission's facts inside it included (VIBE-3289). `session_id` is
    /// the native session id's 128 bits in the canonical UUID text the fact
    /// writer stores. Another spelling of the same bits is refused before the
    /// statement: SQLite compares the column as text, so it would find no row
    /// and read as a ledger of zero, and a bound that reads zero never binds.
    pub fn session_ledger(&self, scope: &str, session_id: &str) -> Result<RunLedger, StoreError> {
        let scope = valid_scope(scope)?;
        require_uuid("session", session_id)?;
        self.conn
            .query_row(
                "SELECT coalesce(sum(settled_cost_micros), 0),
                        coalesce(sum(CASE WHEN settled_cost_micros IS NULL
                                           AND coalesce(basis, '') <> 'subscription'
                                          THEN list_cost_micros END), 0),
                        sum(CASE WHEN settled_cost_micros IS NULL
                                  AND coalesce(basis, '') <> 'subscription'
                                  AND list_cost_micros IS NULL THEN 1 ELSE 0 END),
                        sum(CASE WHEN settled_cost_micros IS NULL
                                  AND basis = 'subscription' THEN 1 ELSE 0 END),
                        sum(CASE WHEN settled_cost_micros IS NOT NULL
                                   OR (coalesce(basis, '') <> 'subscription'
                                       AND list_cost_micros IS NOT NULL) THEN 1 ELSE 0 END),
                        sum(CASE WHEN settled_cost_micros IS NULL
                                  AND coalesce(basis, '') <> 'subscription'
                                  AND list_cost_micros IS NULL
                                  AND capacity_class = 'api_key' THEN 1 ELSE 0 END),
                        count(*)
                   FROM hv_inference_usage_facts
                  WHERE scope_key = ?1 AND session_id = ?2",
                params![scope, session_id],
                |row| {
                    let mut sums = [0i64; 7];
                    for (index, sum) in sums.iter_mut().enumerate() {
                        *sum = row.get::<_, Option<i64>>(index)?.unwrap_or_default();
                    }
                    Ok(sums)
                },
            )
            .map_err(map_err)
            .and_then(RunLedger::from_sums)
    }

    /// Fold one organization's UTC day into `hv_inference_request_class_daily`
    /// (delete then insert, one transaction); the rows written.
    pub fn refresh_request_class_daily(
        &mut self,
        organization_id: &str,
        bucket_date: &str,
    ) -> Result<usize, StoreError> {
        require_uuid("organization", organization_id)?;
        let (start, end) = day_bounds_us(bucket_date)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        tx.execute(DELETE_REQUEST_CLASS_DAY, [organization_id, bucket_date])
            .map_err(map_err)?;
        let written = tx
            .execute(
                REFRESH_REQUEST_CLASS_DAILY,
                params![organization_id, bucket_date, start, end],
            )
            .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(written)
    }

    /// The bounded read at [`ROW_PIN`].
    pub fn read_request_class_daily(
        &self,
        organization_id: &str,
        from: &str,
        to: &str,
    ) -> Result<RequestClassRead, StoreError> {
        self.read_request_class_daily_pinned(organization_id, from, to, ROW_PIN)
    }

    /// The bounded read at an explicit pin (tests use a small one).
    pub fn read_request_class_daily_pinned(
        &self,
        organization_id: &str,
        from: &str,
        to: &str,
        pin: usize,
    ) -> Result<RequestClassRead, StoreError> {
        require_uuid("organization", organization_id)?;
        day_bounds_us(from)?;
        day_bounds_us(to)?;
        let limit = limit_for(pin)?;
        let mut statement = self
            .conn
            .prepare(READ_REQUEST_CLASS_DAILY)
            .map_err(map_err)?;
        let rows = statement
            .query_map(params![organization_id, from, to, limit], read_row)
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        Ok(RequestClassRead::from_rows(rows, pin))
    }

    /// The fold rows of one organization-day at each grain.
    pub fn rollup_grain_counts(
        &self,
        organization_id: &str,
        bucket_date: &str,
    ) -> Result<GrainCounts, StoreError> {
        require_uuid("organization", organization_id)?;
        day_bounds_us(bucket_date)?;
        self.conn
            .query_row(
                "SELECT count(*) FILTER (WHERE grain_mask = 3),
                        count(*) FILTER (WHERE grain_mask = 1),
                        count(*) FILTER (WHERE grain_mask = 0)
                   FROM hv_inference_request_class_daily
                  WHERE organization_id = ?1 AND bucket_date = ?2",
                [organization_id, bucket_date],
                |row| {
                    Ok(GrainCounts {
                        organization: row.get(0)?,
                        team: row.get(1)?,
                        user: row.get(2)?,
                    })
                },
            )
            .map_err(map_err)
    }

    /// Record one request, its introspection verdict when it asked the
    /// socket and its admission row when the per-person cap decided it, in
    /// one IMMEDIATE transaction (0005): all land, or none.
    pub fn insert_request(
        &mut self,
        request: &RequestRow,
        verdict: Option<&IntrospectionVerdictRow>,
        admission: Option<&AdmissionRow>,
    ) -> Result<(), StoreError> {
        self.write_request(request, verdict, admission, false)
    }

    /// Claim an existing listener admission without replacing its identity or verdict.
    /// A missing or already claimed admission is refused. The live index and
    /// terminal digest check apply in the same transaction as this transition.
    pub fn claim_admitted_request(&mut self, request: &RequestRow) -> Result<(), StoreError> {
        self.write_request(request, None, None, true)
    }

    fn write_request(
        &mut self,
        request: &RequestRow,
        verdict: Option<&IntrospectionVerdictRow>,
        admission: Option<&AdmissionRow>,
        claim_admitted: bool,
    ) -> Result<(), StoreError> {
        request.validate()?;
        if let Some(verdict) = verdict {
            verdict.validate(request)?;
        }
        if let Some(admission) = admission {
            admission.validate(request)?;
        }
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        if claim_admitted {
            if !request.is_live_claim() {
                return Err(StoreError::Refused(Refusal::NotFound));
            }
            let changed = tx
                .execute(
                    "UPDATE hv_inference_requests SET outcome = NULL
                 WHERE request_id = ?1 AND organization_id IS ?2 AND operation_id = ?3
                   AND payload_digest = ?4 AND principal_id = ?5
                   AND outcome = 'admitted' AND route = 'served'",
                    params![
                        request.request_id,
                        request.organization_id,
                        request.operation_id,
                        request.payload_digest,
                        request.principal_id
                    ],
                )
                .map_err(map_err)?;
            if changed != 1 {
                return Err(StoreError::Refused(Refusal::NotFound));
            }
        } else {
            insert_row(&tx, "hv_inference_requests", &request.columns())?;
        }
        // Insert first: the partial unique index wins over digest checking.
        // The IMMEDIATE transaction keeps the claim and retry check atomic.
        if request.is_live_claim() {
            let conflict: bool = tx
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM hv_inference_requests
                 WHERE organization_id IS ?1 AND operation_id = ?2
                   AND request_id <> ?3 AND route = 'served' AND outcome = 'terminal'
                   AND payload_digest <> ?4)",
                    params![
                        request.organization_id,
                        request.operation_id,
                        request.request_id,
                        request.payload_digest
                    ],
                    |row| row.get(0),
                )
                .map_err(map_err)?;
            if conflict {
                return Err(StoreError::Refused(Refusal::OperationConflict));
            }
        }
        if let Some(verdict) = verdict {
            insert_row(
                &tx,
                "hv_inference_introspection_verdicts",
                &verdict.columns(),
            )?;
        }
        if let Some(admission) = admission {
            insert_row(&tx, "hv_inference_admissions", &admission.columns())?;
        }
        tx.commit().map_err(map_err)?;
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_blanket_request_upsert(
        &self,
        request: &RequestRow,
    ) -> Result<(), StoreError> {
        let columns = request.columns();
        let names: Vec<_> = columns.iter().map(|(name, _)| *name).collect();
        let placeholders: Vec<_> = (1..=names.len()).map(|i| format!("?{i}")).collect();
        let sql = format!(
            "INSERT INTO hv_inference_requests ({}) VALUES ({}) ON CONFLICT (request_id)
             DO UPDATE SET route = excluded.route, refusal = excluded.refusal,
             capacity_cause = excluded.capacity_cause, capacity_scope = excluded.capacity_scope",
            names.join(", "),
            placeholders.join(", "),
        );
        let values: Vec<_> = columns.iter().map(|(_, value)| sql_value(*value)).collect();
        self.conn
            .execute(&sql, params_from_iter(values))
            .map_err(map_err)?;
        Ok(())
    }

    /// Read a committed native claim by its principal and operation.
    pub fn native_claim(
        &self,
        organization: Option<&str>,
        operation: &str,
    ) -> Result<Option<RequestRow>, StoreError> {
        let sql = native_claim_sql(&request_column_names())?;
        self.conn
            .query_row(&sql, params![organization, operation], read_request)
            .optional()
            .map_err(map_err)
    }

    /// Update only an existing request's route, refusal and capacity projection.
    /// Identity, custody outcome and introspection evidence remain unchanged.
    /// A missing request in this organization is refused as `NotFound`.
    pub fn update_request_projection(&mut self, request: &RequestRow) -> Result<(), StoreError> {
        request.validate()?;
        let changed = self
            .conn
            .execute(
                "UPDATE hv_inference_requests SET route = ?1, refusal = ?2,
             capacity_cause = ?3, capacity_scope = ?4
             WHERE request_id = ?5 AND organization_id IS ?6",
                params![
                    request.route,
                    request.refusal,
                    request.capacity_cause,
                    request.capacity_scope,
                    request.request_id,
                    request.organization_id
                ],
            )
            .map_err(map_err)?;
        if changed != 1 {
            return Err(StoreError::Refused(Refusal::NotFound));
        }
        Ok(())
    }

    /// Release custody only after a known terminal outcome, by request id.
    pub fn finish_native_claim(&mut self, request_id: &str) -> Result<(), StoreError> {
        self.conn
            .execute(
                "UPDATE hv_inference_requests SET outcome = 'terminal'
             WHERE request_id = ?1 AND outcome IS NULL",
                [request_id],
            )
            .map_err(map_err)?;
        Ok(())
    }

    /// One request's admission row, when the per-person cap decided it.
    pub fn admission(
        &self,
        organization_id: &str,
        request_id: &str,
    ) -> Result<Option<AdmissionRow>, StoreError> {
        require_uuid("organization", organization_id)?;
        require_uuid("request", request_id)?;
        self.conn
            .query_row(
                "SELECT request_id, organization_id, principal_id, in_flight_before, cap,
                        cap_source, verdict, cause, scope, detail, retry_after_ms,
                        budget_domain, reserved_micros, burn_before_micros,
                        operation_id, catalog_revision
                   FROM hv_inference_admissions
                  WHERE request_id = ?1 AND organization_id = ?2",
                params![request_id, organization_id],
                |row| {
                    Ok(AdmissionRow {
                        request_id: row.get(0)?,
                        organization_id: row.get(1)?,
                        principal_id: row.get(2)?,
                        in_flight_before: row.get(3)?,
                        cap: row.get(4)?,
                        cap_source: row.get(5)?,
                        verdict: row.get(6)?,
                        cause: row.get(7)?,
                        scope: row.get(8)?,
                        detail: row.get(9)?,
                        retry_after_ms: row.get(10)?,
                        budget_domain: row.get(11)?,
                        reserved_micros: row.get(12)?,
                        burn_before_micros: row.get(13)?,
                        operation_id: row.get(14)?,
                        catalog_revision: row.get(15)?,
                    })
                },
            )
            .optional()
            .map_err(map_err)
    }

    /// One request record of `organization_id` (`None`: a record refused
    /// before any organization was known).
    pub fn request(
        &self,
        organization_id: Option<&str>,
        request_id: &str,
    ) -> Result<Option<RequestRow>, StoreError> {
        require_uuid("request", request_id)?;
        if let Some(organization_id) = organization_id {
            require_uuid("organization", organization_id)?;
        }
        let sql = request_sql(&request_column_names())?;
        self.conn
            .query_row(&sql, params![request_id, organization_id], read_request)
            .optional()
            .map_err(map_err)
    }

    /// The request ids one operation of `organization_id` was recorded
    /// under, oldest first: one per attempt.
    pub fn request_ids_for_operation(
        &self,
        organization_id: Option<&str>,
        operation_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        require_uuid("operation", operation_id)?;
        if let Some(organization_id) = organization_id {
            require_uuid("organization", organization_id)?;
        }
        let mut statement = self
            .conn
            .prepare(
                "SELECT request_id FROM hv_inference_requests
                  WHERE operation_id = ?1 AND organization_id IS ?2
                  ORDER BY received_at, request_id",
            )
            .map_err(map_err)?;
        let rows = statement
            .query_map(params![operation_id, organization_id], |row| row.get(0))
            .map_err(map_err)?
            .collect::<Result<Vec<String>, _>>()
            .map_err(map_err)?;
        Ok(rows)
    }

    /// One request's introspection verdict, when it asked the socket.
    pub fn introspection_verdict(
        &self,
        organization_id: Option<&str>,
        request_id: &str,
    ) -> Result<Option<IntrospectionVerdictRow>, StoreError> {
        require_uuid("request", request_id)?;
        if let Some(organization_id) = organization_id {
            require_uuid("organization", organization_id)?;
        }
        self.conn
            .query_row(
                "SELECT request_id, organization_id, verdict, answered_ms
                   FROM hv_inference_introspection_verdicts
                  WHERE request_id = ?1 AND organization_id IS ?2",
                params![request_id, organization_id],
                |row| {
                    Ok(IntrospectionVerdictRow {
                        request_id: row.get(0)?,
                        organization_id: row.get(1)?,
                        verdict: row.get(2)?,
                        answered_ms: row.get(3)?,
                    })
                },
            )
            .optional()
            .map_err(map_err)
    }

    /// Append one DM-HVI-SIGN row ([`SignAuditRow`]). The named CHECKs of
    /// 0007 refuse a path without its digest and every value outside the
    /// row's vocabularies.
    pub fn record_sign_audit(&mut self, row: &SignAuditRow) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT INTO hv_inference_sign_audit
                   (at, op, purpose, server, htm, route, peer_uid, identified_by, artifact_id,
                    artifact_digest, executable_path, release_id, outcome, lease_expires_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
                params![
                    row.at_us,
                    row.op,
                    row.purpose,
                    row.server,
                    row.htm,
                    row.route,
                    row.peer_uid,
                    row.identified_by,
                    row.artifact_id,
                    row.artifact_digest,
                    row.executable_path,
                    row.release_id,
                    row.outcome,
                    row.lease_expires_at_us
                ],
            )
            .map_err(map_err)?;
        Ok(())
    }

    /// The newest `limit` DM-HVI-SIGN rows, oldest first.
    pub fn sign_audit(&self, limit: u32) -> Result<Vec<SignAuditRow>, StoreError> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT at, op, purpose, server, htm, route, peer_uid, identified_by, artifact_id,
                        artifact_digest, executable_path, release_id, outcome, lease_expires_at
                   FROM hv_inference_sign_audit
                  ORDER BY rowid DESC
                  LIMIT ?1",
            )
            .map_err(map_err)?;
        let mut rows = statement
            .query_map([i64::from(limit)], |row| {
                Ok(SignAuditRow {
                    at_us: row.get(0)?,
                    op: row.get(1)?,
                    purpose: row.get(2)?,
                    server: row.get(3)?,
                    htm: row.get(4)?,
                    route: row.get(5)?,
                    peer_uid: row.get(6)?,
                    identified_by: row.get(7)?,
                    artifact_id: row.get(8)?,
                    artifact_digest: row.get(9)?,
                    executable_path: row.get(10)?,
                    release_id: row.get(11)?,
                    outcome: row.get(12)?,
                    lease_expires_at_us: row.get(13)?,
                })
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        rows.reverse();
        Ok(rows)
    }

    /// Open one DM-HVI-CLIENT-JOURNAL row for a forwarded `infer` frame. Its
    /// key is `(operation_id, started_at)`: a retry under the same operation
    /// id is a second row.
    pub fn open_request(
        &mut self,
        operation_id: &str,
        server: &str,
        started_at_us: i64,
    ) -> Result<(), StoreError> {
        self.conn
            .execute(
                "INSERT INTO hv_inference_request_journal (operation_id, server, started_at)
                 VALUES (?1, ?2, ?3)",
                params![operation_id, server, started_at_us],
            )
            .map_err(map_err)?;
        Ok(())
    }

    /// Close an open journal row with its outcome. `Ok(false)` when no open
    /// row has that key: a row is closed once.
    pub fn close_request(&mut self, close: &RequestClose) -> Result<bool, StoreError> {
        let changed = self
            .conn
            .execute(
                "UPDATE hv_inference_request_journal
                    SET request_id = ?3, ended_at = ?4, outcome = ?5, settings_revision_seen = ?6
                  WHERE operation_id = ?1 AND started_at = ?2 AND ended_at IS NULL",
                params![
                    close.operation_id,
                    close.started_at_us,
                    close.request_id,
                    close.ended_at_us,
                    close.outcome,
                    close.settings_revision_seen
                ],
            )
            .map_err(map_err)?;
        Ok(changed > 0)
    }

    /// The newest `limit` DM-HVI-CLIENT-JOURNAL rows, oldest first.
    pub fn request_journal(&self, limit: u32) -> Result<Vec<RequestJournalRow>, StoreError> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT operation_id, request_id, server, started_at, ended_at, outcome,
                        settings_revision_seen
                   FROM hv_inference_request_journal
                  ORDER BY started_at DESC, operation_id DESC
                  LIMIT ?1",
            )
            .map_err(map_err)?;
        let mut rows = statement
            .query_map([i64::from(limit)], |row| {
                Ok(RequestJournalRow {
                    operation_id: row.get(0)?,
                    request_id: row.get(1)?,
                    server: row.get(2)?,
                    started_at_us: row.get(3)?,
                    ended_at_us: row.get(4)?,
                    outcome: row.get(5)?,
                    settings_revision_seen: row.get(6)?,
                })
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        rows.reverse();
        Ok(rows)
    }

    /// Delete the DM-HVI-SIGN rows answered and the DM-HVI-CLIENT-JOURNAL
    /// rows started before `before_us`, in one transaction (the retention of
    /// `inference.client.journal_retention`). The rows removed.
    pub fn prune_client_records(&mut self, before_us: i64) -> Result<usize, StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let audit = tx
            .execute(
                "DELETE FROM hv_inference_sign_audit WHERE at < ?1",
                [before_us],
            )
            .map_err(map_err)?;
        let journal = tx
            .execute(
                "DELETE FROM hv_inference_request_journal WHERE started_at < ?1",
                [before_us],
            )
            .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(audit + journal)
    }

    /// The store's introspected catalogue: every `hv_inference_*` table's
    /// columns (`pragma_table_xinfo`), primary key, unique constraints and
    /// other indexes (`pragma_index_list`/`pragma_index_info`), and named
    /// CHECKs (from the stored `CREATE TABLE` text).
    pub fn catalogue(&self) -> Result<Catalogue, StoreError> {
        let mut catalogue = Catalogue::default();
        let mut tables_statement = self
            .conn
            .prepare(
                r"SELECT name, sql FROM sqlite_schema
                   WHERE type = 'table' AND name LIKE 'hv\_inference\_%' ESCAPE '\'
                   ORDER BY name",
            )
            .map_err(map_err)?;
        let tables: Vec<(String, String)> = tables_statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        let mut columns_statement = self
            .conn
            .prepare("SELECT name, type, \"notnull\", pk FROM pragma_table_xinfo(?1) ORDER BY cid")
            .map_err(map_err)?;
        let mut indexes_statement = self
            .conn
            .prepare("SELECT name, origin, \"unique\" FROM pragma_index_list(?1)")
            .map_err(map_err)?;
        let mut index_columns_statement = self
            .conn
            .prepare("SELECT name FROM pragma_index_info(?1) ORDER BY seqno")
            .map_err(map_err)?;
        for (physical, sql) in tables {
            let logical = physical
                .strip_prefix("hv_inference_")
                .unwrap_or(&physical)
                .to_owned();
            let mut shape = TableShape::default();
            let columns = columns_statement
                .query_map([&physical], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, i64>(3)?,
                    ))
                })
                .map_err(map_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_err)?;
            let mut key: Vec<(i64, String)> = Vec::new();
            for (name, physical_type, not_null, pk) in columns {
                if pk > 0 {
                    key.push((pk, name.clone()));
                }
                shape.columns.push(ColumnShape {
                    name,
                    physical_type,
                    nullable: not_null == 0,
                });
            }
            key.sort();
            shape.primary_key = key.into_iter().map(|(_, name)| name).collect();
            let indexes: Vec<(String, String, i64)> = indexes_statement
                .query_map([&physical], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?))
                })
                .map_err(map_err)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(map_err)?;
            for (index, origin, unique) in indexes {
                let index_columns = index_columns_statement
                    .query_map([&index], |row| row.get::<_, String>(0))
                    .map_err(map_err)?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(map_err)?;
                match (origin.as_str(), unique != 0) {
                    // A UNIQUE constraint, or a unique index standing in for
                    // one (SQLite cannot add a table constraint).
                    ("u", _) | ("c", true) => {
                        shape.uniques.insert(index_columns);
                    }
                    ("c", false) => {
                        shape.indexes.insert(index, index_columns);
                    }
                    // The primary key's own index; the key is read above.
                    _ => {}
                }
            }
            shape.checks = named_checks_in_sql(&sql);
            catalogue.tables.insert(logical, shape);
        }
        Ok(catalogue)
    }
}

/// Write `facts` inside the caller's IMMEDIATE transaction: one commit
/// sequence for the batch, and each fact's organization's next `fact_seq`
/// from its cursor row, which the same transaction advances. The one fact
/// writer of this adapter: [`SqliteStore::insert_facts`] and the team budget's
/// settlement (team wave PR 6) both write through it.
fn insert_facts_in(tx: &rusqlite::Transaction<'_>, facts: &[FactRow]) -> Result<(), StoreError> {
    let sequence: i64 = tx
        .query_row(
            "SELECT coalesce(max(ingest_xid8), 0) + 1 FROM hv_inference_usage_facts",
            [],
            |row| row.get(0),
        )
        .map_err(map_err)?;
    for fact in facts {
        let columns = fact.columns();
        let scope = fact.organization_id.as_deref().unwrap_or(LOCAL_SCOPE);
        tx.execute(SEED_FACT_SEQ, [scope]).map_err(map_err)?;
        let fact_seq: i64 = tx
            .query_row(READ_FACT_SEQ, [scope], |row| row.get(0))
            .map_err(map_err)?;
        tx.execute(ADVANCE_FACT_SEQ, params![scope, fact_seq + 1])
            .map_err(map_err)?;
        let sql = fact_insert_sql(&columns)?;
        let mut values: Vec<SqlValue> =
            columns.iter().map(|(_, value)| sql_value(*value)).collect();
        values.push(SqlValue::Integer(sequence));
        values.push(SqlValue::Integer(fact_seq));
        tx.prepare_cached(&sql)
            .and_then(|mut statement| statement.execute(params_from_iter(values)))
            .map_err(map_err)?;
    }
    Ok(())
}

/// The seven ledger sums of one commission in one scope, on `conn` (the
/// store's connection or a transaction of it).
fn commission_ledger_on(
    conn: &Connection,
    scope: &str,
    commission_id: &str,
) -> Result<RunLedger, StoreError> {
    let scope = valid_scope(scope)?;
    conn.query_row(
        "SELECT coalesce(sum(settled_cost_micros), 0),
                    coalesce(sum(CASE WHEN settled_cost_micros IS NULL
                                       AND coalesce(basis, '') <> 'subscription'
                                      THEN list_cost_micros END), 0),
                    sum(CASE WHEN settled_cost_micros IS NULL
                              AND coalesce(basis, '') <> 'subscription'
                              AND list_cost_micros IS NULL THEN 1 ELSE 0 END),
                    sum(CASE WHEN settled_cost_micros IS NULL
                              AND basis = 'subscription' THEN 1 ELSE 0 END),
                    sum(CASE WHEN settled_cost_micros IS NOT NULL
                               OR (coalesce(basis, '') <> 'subscription'
                                   AND list_cost_micros IS NOT NULL) THEN 1 ELSE 0 END),
                    sum(CASE WHEN settled_cost_micros IS NULL
                              AND coalesce(basis, '') <> 'subscription'
                              AND list_cost_micros IS NULL
                              AND capacity_class = 'api_key' THEN 1 ELSE 0 END),
                    count(*)
               FROM hv_inference_usage_facts
              WHERE scope_key = ?1 AND commission_id = ?2",
        params![scope, commission_id],
        |row| {
            let mut sums = [0i64; 7];
            for (index, sum) in sums.iter_mut().enumerate() {
                *sum = row.get::<_, Option<i64>>(index)?.unwrap_or_default();
            }
            Ok(sums)
        },
    )
    .map_err(map_err)
    .and_then(RunLedger::from_sums)
}

/// The most request ids [`SqliteStore::commission_ledger_with_facts`] reads
/// at once (VIBE-3660a); past it the gate refuses, which fails closed.
pub const UNSETTLED_REQUEST_IDS_MAX: usize = 1000;

fn valid_scope(scope: &str) -> Result<&str, StoreError> {
    if scope == LOCAL_SCOPE {
        return Ok(scope);
    }
    require_uuid("organization", scope)?;
    Ok(scope)
}

fn micro(value: Option<i64>) -> Option<MicroDollars> {
    value
        .and_then(|value| u64::try_from(value).ok())
        .map(MicroDollars)
}

fn usage(value: Option<i64>) -> Option<u64> {
    value.and_then(|value| u64::try_from(value).ok())
}

#[cfg(test)]
thread_local! {
    /// The usage records decoded on this thread: a test reads the work one
    /// read did (VIBE-3864). A read decodes on the calling thread.
    static USAGE_RECORDS_DECODED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn read_usage_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<UsageRecord> {
    #[cfg(test)]
    USAGE_RECORDS_DECODED.with(|count| count.set(count.get() + 1));
    let operation_id: Option<String> = row.get(1)?;
    let request_id: Option<String> = row.get(2)?;
    let request_class: Option<String> = row.get(3)?;
    let model: Option<String> = row.get(4)?;
    let basis: Option<String> = row.get(11)?;
    let settlement_coverage: Option<String> = row.get(12)?;
    let catalog_revision: Option<String> = row.get(13)?;
    let capacity_class: Option<String> = row.get(14)?;
    let holder: Option<String> = row.get(15)?;
    Ok(UsageRecord {
        fact_seq: row.get::<_, i64>(0)?.try_into().unwrap_or_default(),
        operation_id: operation_id
            .as_deref()
            .and_then(|value| OperationId::new(value).ok()),
        request_id: request_id.as_deref().and_then(|value| Id::new(value).ok()),
        request_class: request_class.as_deref().and_then(|value| {
            serde_json::from_value::<RequestClass>(serde_json::Value::String(value.to_owned())).ok()
        }),
        model: model.as_deref().and_then(|value| Name::new(value).ok()),
        tokens: Usage {
            input_tokens: usage(row.get(5)?),
            output_tokens: usage(row.get(6)?),
            cache_read_tokens: usage(row.get(7)?),
            cache_write_tokens: usage(row.get(8)?),
            reasoning_tokens: None,
        },
        settled_micros: micro(row.get(9)?),
        list_micros: micro(row.get(10)?),
        valuation: Some(match basis.as_deref() {
            Some("overflow_list_price") => Valuation::ListPrice,
            Some("subscription") => Valuation::AllocatedFee,
            _ => Valuation::Unknown,
        }),
        settlement: Some(match settlement_coverage.as_deref() {
            Some("known") => Settlement::Known,
            Some("pending") => Settlement::Pending,
            _ => Settlement::Unknown,
        }),
        catalog_revision: catalog_revision
            .as_deref()
            .and_then(|value| Name::new(value).ok()),
        capacity_basis: capacity_class.as_deref().and_then(|value| match value {
            "subscription" => Some(CapacityBasis::Subscription),
            "api_key" => Some(CapacityBasis::ApiKey),
            "overflow" => Some(CapacityBasis::Overflow),
            "reserved" => Some(CapacityBasis::Reserved),
            _ => None,
        }),
        holder: holder.as_deref().and_then(|value| Id::new(value).ok()),
    })
}

fn version_i64(version: u64) -> i64 {
    i64::try_from(version).unwrap_or(i64::MAX)
}

fn read_journal(conn: &Connection) -> Result<Vec<JournalRow>, StoreError> {
    let exists: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_schema
              WHERE type = 'table' AND name = 'hv_inference_schema_migrations'",
            [],
            |row| row.get(0),
        )
        .map_err(map_err)?;
    if exists == 0 {
        return Ok(Vec::new());
    }
    let mut statement = conn
        .prepare(
            "SELECT version, applied_ms, sha256 FROM hv_inference_schema_migrations ORDER BY version",
        )
        .map_err(map_err)?;
    let rows = statement
        .query_map([], |row| {
            Ok(JournalRow {
                version: u64::try_from(row.get::<_, i64>(0)?).unwrap_or_default(),
                applied_ms: row.get(1)?,
                sha256: row.get(2)?,
            })
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;
    Ok(rows)
}

fn read_owner_epoch(conn: &Connection) -> Result<OwnerEpoch, StoreError> {
    let epoch: i64 = conn
        .query_row(
            "SELECT epoch FROM hv_inference_owner_epochs WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(map_err)?;
    let epoch = u64::try_from(epoch)
        .map_err(|_| StoreError::Backend("the owner epoch is negative".to_owned()))?;
    if epoch < OwnerEpoch::FIRST.0 {
        return Err(StoreError::Backend(
            "the stored owner epoch is 0".to_owned(),
        ));
    }
    Ok(OwnerEpoch(epoch))
}

fn namespace_tables(conn: &Connection) -> Result<Vec<String>, StoreError> {
    let mut statement = conn
        .prepare(
            r"SELECT name FROM sqlite_schema
               WHERE type = 'table' AND name LIKE 'hv\_inference\_%' ESCAPE '\'
               ORDER BY name",
        )
        .map_err(map_err)?;
    let rows = statement
        .query_map([], |row| row.get(0))
        .map_err(map_err)?
        .collect::<Result<Vec<String>, _>>()
        .map_err(map_err)?;
    Ok(rows)
}

fn sql_value(value: Value<'_>) -> SqlValue {
    match value {
        Value::Uuid(text) | Value::Text(text) => {
            text.map_or(SqlValue::Null, |text| SqlValue::Text(text.to_owned()))
        }
        Value::Timestamp(micros) => SqlValue::Integer(micros),
        Value::Int16(n) => n.map_or(SqlValue::Null, |n| SqlValue::Integer(i64::from(n))),
        Value::Int32(n) => n.map_or(SqlValue::Null, |n| SqlValue::Integer(i64::from(n))),
        Value::Int64(n) => n.map_or(SqlValue::Null, SqlValue::Integer),
        Value::Bool(b) => b.map_or(SqlValue::Null, |b| SqlValue::Integer(i64::from(b))),
    }
}

/// Insert one row of `columns` into `table`, inside the caller's transaction.
fn insert_row(
    conn: &Connection,
    table: &str,
    columns: &[(&'static str, Value<'_>)],
) -> Result<(), StoreError> {
    let sql = insert_sql(Dialect::Sqlite, table, columns)?;
    let values: Vec<SqlValue> = columns.iter().map(|(_, value)| sql_value(*value)).collect();
    conn.prepare_cached(&sql)
        .and_then(|mut statement| statement.execute(params_from_iter(values)))
        .map_err(map_err)?;
    Ok(())
}

/// One request record, in [`RequestRow::columns`] order.
fn read_request(row: &rusqlite::Row<'_>) -> rusqlite::Result<RequestRow> {
    Ok(RequestRow {
        request_id: row.get(0)?,
        operation_id: row.get(1)?,
        received_at_us: row.get(2)?,
        ingress: row.get(3)?,
        route: row.get(4)?,
        refusal: row.get(5)?,
        principal_kind: row.get(6)?,
        principal_id: row.get(7)?,
        organization_id: row.get(8)?,
        machine_id: row.get(9)?,
        session_method: row.get(10)?,
        key_thumbprint: row.get(11)?,
        actor_kind: row.get(12)?,
        actor_id: row.get(13)?,
        role: row.get(14)?,
        lane: row.get(15)?,
        attribution: row.get(16)?,
        settings_revision: row.get(17)?,
        capacity_cause: row.get(18)?,
        capacity_scope: row.get(19)?,
        payload_digest: row.get(20)?,
        request_class: row.get(21)?,
        catalog_revision: row.get(22)?,
        outcome: row.get(23)?,
        dispatch_billing: row.get(24)?,
    })
}

fn read_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RequestClassDailyRow> {
    Ok(RequestClassDailyRow {
        bucket_date: row.get(0)?,
        deployment_id: row.get(1)?,
        attribution_grain: row.get(2)?,
        provider: row.get(3)?,
        model: row.get(4)?,
        capacity_class: row.get(5)?,
        request_class: row.get(6)?,
        service_tier: row.get(7)?,
        request_count: row.get(8)?,
        refusal_count: row.get(9)?,
        input_tokens_sum: row.get(10)?,
        input_tokens_measured: row.get(11)?,
        cache_write_tokens_sum: row.get(12)?,
        cache_write_tokens_measured: row.get(13)?,
        cache_read_tokens_sum: row.get(14)?,
        cache_read_tokens_measured: row.get(15)?,
        output_tokens_sum: row.get(16)?,
        output_tokens_measured: row.get(17)?,
        delivered_output_tokens_sum: row.get(18)?,
        delivered_output_tokens_measured: row.get(19)?,
        cache_write_5m_tokens_sum: row.get(20)?,
        cache_write_5m_tokens_measured: row.get(21)?,
        cache_write_1h_tokens_sum: row.get(22)?,
        cache_write_1h_tokens_measured: row.get(23)?,
        settled_cost_micros_sum: row.get(24)?,
        settled_cost_micros_measured: row.get(25)?,
        list_cost_micros_sum: row.get(26)?,
        list_cost_micros_measured: row.get(27)?,
    })
}

/// A refusal by the constraint that refused, named as PostgreSQL names it;
/// anything else is a backend failure.
fn map_err(error: rusqlite::Error) -> StoreError {
    if let rusqlite::Error::SqliteFailure(failure, message) = &error {
        if failure.code == rusqlite::ErrorCode::ConstraintViolation {
            let message = message.clone().unwrap_or_default();
            return StoreError::Refused(match failure.extended_code {
                ffi::SQLITE_CONSTRAINT_CHECK => Refusal::Check(after_colon(&message).to_owned()),
                ffi::SQLITE_CONSTRAINT_NOTNULL => Refusal::NotNull(
                    constraint_columns(&message)
                        .into_iter()
                        .next()
                        .unwrap_or_default(),
                ),
                ffi::SQLITE_CONSTRAINT_UNIQUE | ffi::SQLITE_CONSTRAINT_PRIMARYKEY => {
                    let columns = constraint_columns(&message);
                    if message.contains("hv_inference_requests.")
                        && (columns == ["organization_id", "operation_id"]
                            || columns == ["operation_id"])
                    {
                        Refusal::OperationInCustody
                    } else {
                        Refusal::Unique(columns)
                    }
                }
                _ => Refusal::Other(message),
            });
        }
    }
    StoreError::Backend(error.to_string())
}

fn after_colon(message: &str) -> &str {
    message.split_once(": ").map_or(message, |(_, rest)| rest)
}

/// `UNIQUE constraint failed: t.a, t.b` as `["a", "b"]`.
fn constraint_columns(message: &str) -> Vec<String> {
    after_colon(message)
        .split(", ")
        .map(|qualified| qualified.rsplit('.').next().unwrap_or(qualified).to_owned())
        .collect()
}

fn fact_insert_sql(columns: &[(&str, Value<'_>)]) -> Result<String, StoreError> {
    let mut statement_columns = columns.to_vec();
    statement_columns.push(("ingest_xid8", Value::Int64(None)));
    statement_columns.push(("fact_seq", Value::Int64(None)));
    insert_sql(
        Dialect::Sqlite,
        "hv_inference_usage_facts",
        &statement_columns,
    )
}

fn native_claim_sql(names: &[&str]) -> Result<String, StoreError> {
    let mut sql = String::from("SELECT ");
    sql.push_str(&super::sql::column_names(names.iter().copied())?);
    sql.push_str(" FROM hv_inference_requests WHERE organization_id IS ?1 \
             AND operation_id = ?2 AND route = 'served' AND outcome IS NULL AND payload_digest IS NOT NULL \
             ORDER BY received_at DESC LIMIT 1");
    Ok(sql)
}

fn request_sql(names: &[&str]) -> Result<String, StoreError> {
    let mut sql = String::from("SELECT ");
    sql.push_str(&super::sql::column_names(names.iter().copied())?);
    sql.push_str(" FROM hv_inference_requests WHERE request_id = ?1 AND organization_id IS ?2");
    Ok(sql)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::catalogue::expected;
    use crate::store::migrations::MIGRATIONS;
    use crate::store::vocab::is_client_class;
    use hv_contracts::ports::store::OwnerEpoch;

    const ORG: &str = "22222222-2222-4222-8222-222222222222";

    fn migrated() -> SqliteStore {
        let mut store = SqliteStore::open_in_memory().expect("open");
        store.migrate().expect("migrate");
        store
    }

    /// A native claim row of `commission` (VIBE-3660a): route `served`, the
    /// payload digest of a live claim, and `outcome` as given.
    fn claim_row(
        request_id: &str,
        organization: Option<&str>,
        commission: &str,
        outcome: Option<&str>,
    ) -> RequestRow {
        RequestRow {
            request_id: request_id.to_owned(),
            operation_id: Some(request_id.replace("-4000-", "-4111-")),
            received_at_us: 1,
            ingress: "uds".to_owned(),
            route: "served".to_owned(),
            organization_id: organization.map(str::to_owned),
            payload_digest: Some(format!("sha256:{}", "a".repeat(64))),
            outcome: outcome.map(str::to_owned),
            attribution: Some(format!(
                r#"{{"session":null,"agent":null,"commission":"{commission}"}}"#
            )),
            ..RequestRow::default()
        }
    }

    /// VIBE-3660a: the unsettled read answers exactly this computer's served
    /// claims of the commission whose outcome is not recorded; a finished
    /// call, a refused one, another commission's and another organization's
    /// are not in it, and an organization's own read answers its own.
    #[test]
    fn unsettled_served_request_ids_answers_the_commissions_open_claims_only() {
        let mut store = migrated();
        let open = "00000000-0000-4000-8000-000000000031";
        let finished = "00000000-0000-4000-8000-000000000032";
        let other_commission = "00000000-0000-4000-8000-000000000033";
        let organizations = "00000000-0000-4000-8000-000000000034";
        let refused = "00000000-0000-4000-8000-000000000035";
        store
            .insert_request(&claim_row(open, None, "commission-a", None), None, None)
            .expect("open claim");
        store
            .insert_request(
                &claim_row(finished, None, "commission-a", Some("terminal")),
                None,
                None,
            )
            .expect("finished claim");
        store
            .insert_request(
                &claim_row(other_commission, None, "commission-b", None),
                None,
                None,
            )
            .expect("another commission's claim");
        store
            .insert_request(
                &claim_row(organizations, Some(ORG), "commission-a", None),
                None,
                None,
            )
            .expect("an organization's claim");
        let mut refusal = claim_row(refused, None, "commission-a", None);
        refusal.route = "refused".to_owned();
        refusal.refusal = Some("request_invalid".to_owned());
        refusal.payload_digest = None;
        store
            .insert_request(&refusal, None, None)
            .expect("a refused request");
        assert_eq!(
            store
                .unsettled_served_request_ids(None, "commission-a")
                .expect("local read"),
            vec![open.to_owned()],
            "OBSERVED another row in this computer's unsettled claims; EXPECTED the open one alone"
        );
        assert_eq!(
            store
                .unsettled_served_request_ids(Some(ORG), "commission-a")
                .expect("organization read"),
            vec![organizations.to_owned()]
        );
        assert!(store
            .unsettled_served_request_ids(None, "commission-none")
            .expect("empty read")
            .is_empty());
    }

    /// VIBE-3660, second part: a claim admitted on a pool that holds
    /// subscription accounts only is left out of the unsettled calls, since
    /// nothing bills such a call. Every other claim stays in: one an API key
    /// can serve, a team's (the trial gate finds a trial's cut call through
    /// these rows), and one with no billing recorded, which is every row
    /// written before 0018.
    #[test]
    fn a_claim_admitted_on_a_subscription_only_pool_is_left_out_of_the_unsettled_calls() {
        let mut store = migrated();
        let cases = [
            (
                "00000000-0000-4000-8000-0000000000d1",
                Some("subscription_only"),
            ),
            (
                "00000000-0000-4000-8000-0000000000d2",
                Some("api_key_can_serve"),
            ),
            ("00000000-0000-4000-8000-0000000000d3", Some("team_settled")),
            ("00000000-0000-4000-8000-0000000000d4", None),
        ];
        for organization in [None, Some(ORG)] {
            for (n, (request_id, billing)) in cases.into_iter().enumerate() {
                // One row an organization, one row this computer: distinct ids.
                let request_id = match organization {
                    None => request_id.to_owned(),
                    Some(_) => request_id.replace("-0000000000d", "-0000000000e"),
                };
                let mut row = claim_row(&request_id, organization, "commission-b", None);
                row.received_at_us = i64::try_from(n).expect("a small index") + 1;
                row.dispatch_billing = billing.map(str::to_owned);
                store
                    .insert_request(&row, None, None)
                    .unwrap_or_else(|error| panic!("the claim {request_id}: {error:?}"));
            }
            let suffix = if organization.is_some() { "e" } else { "d" };
            let expected: Vec<String> = [2, 3, 4]
                .iter()
                .map(|n| format!("00000000-0000-4000-8000-0000000000{suffix}{n}"))
                .collect();
            let unsettled = store
                .unsettled_served_request_ids(organization, "commission-b")
                .expect("the read");
            assert_eq!(
                unsettled, expected,
                "OBSERVED the unsettled calls of {organization:?} over four claims (subscription \
                 only, an API key can serve, team settled, no billing recorded); EXPECTED the \
                 last three"
            );
        }
        // The value is the store's to keep: a word outside the set is refused.
        let mut invalid = claim_row(
            "00000000-0000-4000-8000-0000000000d9",
            None,
            "commission-b",
            None,
        );
        invalid.dispatch_billing = Some("free".to_owned());
        assert!(
            store.insert_request(&invalid, None, None).is_err(),
            "a billing word outside the set is refused by the store"
        );
    }

    /// One campaign's prefix, with its closing slash, and two of its trials.
    const CAMPAIGN: &str = "ct/0123456789abcdef0123456789abcdef/";
    const TRIAL_A: &str = "ct/0123456789abcdef0123456789abcdef/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TRIAL_B: &str = "ct/0123456789abcdef0123456789abcdef/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    /// A served claim row with no outcome whose attribution is `attribution`
    /// as given, byte for byte.
    fn claim_with_attribution(request_id: &str, attribution: Option<&str>) -> RequestRow {
        let mut row = claim_row(request_id, None, "unused", None);
        row.attribution = attribution.map(str::to_owned);
        row
    }

    fn pairs(found: &[(String, String)]) -> Vec<(&str, &str)> {
        found
            .iter()
            .map(|(commission, request_id)| (commission.as_str(), request_id.as_str()))
            .collect()
    }

    /// VIBE-3831: the prefix read answers the open served claims whose
    /// commission begins with the prefix, each with its commission, in
    /// order. A commission that only begins the same way before the slash,
    /// another campaign's, and another organization's are not in it. And the
    /// live set is the exact reader's: a row that reader does not answer for
    /// its own commission (a finished call, a refused request, a claim on a
    /// subscription-only pool) is never answered by the prefix read either.
    #[test]
    fn unsettled_served_under_prefix_answers_the_prefixes_open_claims_and_no_row_the_exact_read_leaves_out(
    ) {
        let mut store = migrated();
        let a1 = "00000000-0000-4000-8000-0000000000a1";
        let a2 = "00000000-0000-4000-8000-0000000000a2";
        let b1 = "00000000-0000-4000-8000-0000000000b1";
        let near = "00000000-0000-4000-8000-0000000000c1";
        let other_campaign = "00000000-0000-4000-8000-0000000000c2";
        let finished = "00000000-0000-4000-8000-0000000000c3";
        let refused = "00000000-0000-4000-8000-0000000000c4";
        let subscription = "00000000-0000-4000-8000-0000000000c5";
        let organizations = "00000000-0000-4000-8000-0000000000c6";
        let near_commission =
            "ct/0123456789abcdef0123456789abcdef0/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let other_commission =
            "ct/fedcba9876543210fedcba9876543210/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        // Inserted out of order: the read orders them.
        for (request_id, commission) in [(b1, TRIAL_B), (a2, TRIAL_A), (a1, TRIAL_A)] {
            store
                .insert_request(&claim_row(request_id, None, commission, None), None, None)
                .expect("an open claim of the campaign");
        }
        store
            .insert_request(&claim_row(near, None, near_commission, None), None, None)
            .expect("a commission that begins the same way before the slash");
        store
            .insert_request(
                &claim_row(other_campaign, None, other_commission, None),
                None,
                None,
            )
            .expect("another campaign's claim");
        store
            .insert_request(
                &claim_row(finished, None, TRIAL_A, Some("terminal")),
                None,
                None,
            )
            .expect("a finished call");
        let mut refusal = claim_row(refused, None, TRIAL_A, None);
        refusal.route = "refused".to_owned();
        refusal.refusal = Some("request_invalid".to_owned());
        refusal.payload_digest = None;
        store
            .insert_request(&refusal, None, None)
            .expect("a refused request");
        let mut on_subscription = claim_row(subscription, None, TRIAL_A, None);
        on_subscription.dispatch_billing = Some("subscription_only".to_owned());
        store
            .insert_request(&on_subscription, None, None)
            .expect("a claim on a subscription-only pool");
        store
            .insert_request(
                &claim_row(organizations, Some(ORG), TRIAL_A, None),
                None,
                None,
            )
            .expect("an organization's claim");
        // The gate's read on a team server is the organization's: the same
        // row is left out there.
        let mut organizations_on_subscription = claim_row(
            "00000000-0000-4000-8000-0000000000c7",
            Some(ORG),
            TRIAL_A,
            None,
        );
        organizations_on_subscription.dispatch_billing = Some("subscription_only".to_owned());
        store
            .insert_request(&organizations_on_subscription, None, None)
            .expect("an organization's claim on a subscription-only pool");

        let found = store
            .unsettled_served_under_prefix(None, CAMPAIGN, 100)
            .expect("this computer's read");
        assert_eq!(
            pairs(&found),
            vec![(TRIAL_A, a1), (TRIAL_A, a2), (TRIAL_B, b1)],
            "OBSERVED this computer's open claims under the campaign's prefix; EXPECTED the \
             three open ones, by commission and then request id"
        );
        let of_organization = store
            .unsettled_served_under_prefix(Some(ORG), CAMPAIGN, 100)
            .expect("the organization's read");
        assert_eq!(pairs(&of_organization), vec![(TRIAL_A, organizations)]);

        // The live set is the exact reader's: what it leaves out for the
        // row's own commission, the prefix read leaves out too.
        let exact = store
            .unsettled_served_request_ids(None, TRIAL_A)
            .expect("the exact read");
        assert_eq!(exact, vec![a1.to_owned(), a2.to_owned()]);
        for left_out in [finished, refused, subscription] {
            assert!(
                !exact.iter().any(|id| id == left_out)
                    && !found.iter().any(|(_, id)| id == left_out),
                "OBSERVED {left_out} in one of the two reads; EXPECTED it in neither"
            );
        }
        assert!(matches!(
            store.unsettled_served_under_prefix(Some("not-a-uuid"), CAMPAIGN, 100),
            Err(StoreError::InvalidInput(_))
        ));
    }

    /// The owner's first condition: an empty prefix is an error of the
    /// method, never a read of every commission. And the prefix is text,
    /// compared exactly: a `%` or `_` in it is that character.
    #[test]
    fn unsettled_served_under_prefix_refuses_an_empty_prefix_and_takes_no_wildcard() {
        let mut store = migrated();
        let plain = "00000000-0000-4000-8000-0000000000d1";
        let percent = "00000000-0000-4000-8000-0000000000d2";
        store
            .insert_request(&claim_row(plain, None, "ct/x", None), None, None)
            .expect("a claim");
        store
            .insert_request(&claim_row(percent, None, "ct/%y", None), None, None)
            .expect("a claim whose commission holds a percent sign");
        assert!(
            matches!(
                store.unsettled_served_under_prefix(None, "", 100),
                Err(StoreError::InvalidInput(_))
            ),
            "OBSERVED an empty prefix read; EXPECTED the method's own refusal"
        );
        for (prefix, expected) in [
            ("ct/%", vec![("ct/%y", percent)]),
            ("ct/_", vec![]),
            ("ct/", vec![("ct/%y", percent), ("ct/x", plain)]),
        ] {
            let found = store
                .unsettled_served_under_prefix(None, prefix, 100)
                .expect("the read");
            assert_eq!(pairs(&found), expected, "the prefix {prefix:?}");
        }
    }

    /// The owner's second condition. A stored commission that is not text
    /// (a number, an object, null), an attribution with no commission, and a
    /// row with no attribution are never a match and are no error. A row of
    /// the live set whose attribution is not valid JSON fails the whole
    /// read; the same text on a row outside the live set does not.
    #[test]
    fn a_commission_that_is_not_text_never_matches_and_a_live_row_that_is_not_json_fails_the_read()
    {
        let mut store = migrated();
        let matching = "00000000-0000-4000-8000-0000000000e1";
        store
            .insert_request(&claim_row(matching, None, "7/trial", None), None, None)
            .expect("a claim whose commission is the text 7/trial");
        for (n, attribution) in [
            Some(r#"{"commission":7}"#),
            Some(r#"{"commission":{"7":"7"}}"#),
            Some(r#"{"commission":null}"#),
            Some(r#"{"session":"7"}"#),
            None,
        ]
        .into_iter()
        .enumerate()
        {
            let request_id = format!("00000000-0000-4000-8000-0000000000f{n}");
            store
                .insert_request(
                    &claim_with_attribution(&request_id, attribution),
                    None,
                    None,
                )
                .unwrap_or_else(|error| panic!("the row {attribution:?}: {error:?}"));
        }
        // Not valid JSON, and outside the live set (the call has finished).
        let mut finished = claim_with_attribution(
            "00000000-0000-4000-8000-0000000000e2",
            Some("7 is not JSON here {"),
        );
        finished.outcome = Some("terminal".to_owned());
        store
            .insert_request(&finished, None, None)
            .expect("a finished call with a broken attribution");
        let found = store
            .unsettled_served_under_prefix(None, "7", 100)
            .expect("no row of the live set is broken");
        assert_eq!(
            pairs(&found),
            vec![("7/trial", matching)],
            "OBSERVED the rows under the prefix 7; EXPECTED the one whose commission is text"
        );
        // The same broken text on a row of the live set.
        let broken = "00000000-0000-4000-8000-0000000000e3";
        store
            .insert_request(
                &claim_with_attribution(broken, Some("7 is not JSON here {")),
                None,
                None,
            )
            .expect("an open claim with a broken attribution");
        for limit in [1, 100] {
            match store.unsettled_served_under_prefix(None, "7", limit) {
                Err(StoreError::Backend(detail)) => {
                    assert!(detail.contains(broken), "the error names the row: {detail}")
                }
                other => panic!(
                    "OBSERVED {other:?} with an open claim whose attribution is not JSON (limit \
                     {limit}); EXPECTED the whole read to fail"
                ),
            }
        }
    }

    /// The owner's third condition: the bound is the statement's own, under
    /// the read's order. Three rows match: a bound of three answers three, a
    /// bound of two the first two, and a caller that asks for its bound plus
    /// one learns whether there are more.
    #[test]
    fn unsettled_served_under_prefix_answers_at_most_its_bound_in_its_order() {
        let mut store = migrated();
        let ids = [
            "00000000-0000-4000-8000-000000000a03",
            "00000000-0000-4000-8000-000000000a01",
            "00000000-0000-4000-8000-000000000a02",
        ];
        for request_id in ids {
            store
                .insert_request(&claim_row(request_id, None, TRIAL_A, None), None, None)
                .expect("an open claim");
        }
        let read = |limit: u32| {
            store
                .unsettled_served_under_prefix(None, CAMPAIGN, limit)
                .expect("the read")
                .into_iter()
                .map(|(_, request_id)| request_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(read(3), vec![ids[1], ids[2], ids[0]], "exactly the bound");
        assert_eq!(
            read(2),
            vec![ids[1], ids[2]],
            "above the bound: the first two"
        );
        assert_eq!(read(4).len(), 3, "the bound plus one: no more than three");
        assert!(read(0).is_empty());
    }

    /// VIBE-3660a: the ledger read with the fact check answers the same
    /// ledger as `commission_ledger`, and of the ids asked, exactly those
    /// with a fact of this commission in this scope. Too many ids, or one
    /// that is not a canonical uuid, are refused before any statement.
    #[test]
    fn commission_ledger_with_facts_answers_the_ledger_and_which_ids_have_a_fact() {
        let mut store = migrated();
        let deployment = "11111111-1111-4111-8111-111111111111";
        let commission = "commission-run-2";
        let with_fact = "00000000-0000-4000-8000-000000000041";
        let without_fact = "00000000-0000-4000-8000-000000000042";
        let mut fact = FactRow::new_local(
            "00000000-0000-4000-8000-000000000043",
            1,
            deployment,
            "request",
            "test",
            "event-43",
        );
        fact.commission_id = Some(commission.to_owned());
        fact.catalog_revision = Some("0123456789abc".to_owned());
        fact.settled_cost_micros = Some(25);
        fact.request_id = Some(with_fact.to_owned());
        store.insert_fact(&fact).expect("fact");
        let (ledger, found) = store
            .commission_ledger_with_facts(
                "local",
                commission,
                &[with_fact.to_owned(), without_fact.to_owned()],
            )
            .expect("read");
        assert_eq!(
            ledger,
            store
                .commission_ledger("local", commission)
                .expect("ledger")
        );
        assert_eq!(
            found,
            std::collections::BTreeSet::from([with_fact.to_owned()])
        );
        let (_, none) = store
            .commission_ledger_with_facts(ORG, commission, &[with_fact.to_owned()])
            .expect("another scope");
        assert!(none.is_empty(), "OBSERVED {none:?} in another scope");
        assert!(matches!(
            store.commission_ledger_with_facts("local", commission, &["NOT-A-UUID".to_owned()]),
            Err(StoreError::InvalidInput(_))
        ));
        let too_many = vec![with_fact.to_owned(); UNSETTLED_REQUEST_IDS_MAX + 1];
        assert!(matches!(
            store.commission_ledger_with_facts("local", commission, &too_many),
            Err(StoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn commission_ledger_sums_settled_and_counts_unpriced_within_scope() {
        let mut store = migrated();
        let deployment = "11111111-1111-4111-8111-111111111111";
        let commission = "commission-run-1";
        let mut settled = FactRow::new_local(
            "00000000-0000-4000-8000-000000000021",
            1,
            deployment,
            "request",
            "test",
            "event-21",
        );
        settled.commission_id = Some(commission.to_owned());
        settled.catalog_revision = Some("0123456789abc".to_owned());
        settled.settled_cost_micros = Some(40);
        let mut unpriced = FactRow::new_local(
            "00000000-0000-4000-8000-000000000022",
            2,
            deployment,
            "request",
            "test",
            "event-22",
        );
        unpriced.commission_id = Some(commission.to_owned());
        unpriced.catalog_revision = Some("0123456789abc".to_owned());
        let mut other_scope = FactRow::new(
            "00000000-0000-4000-8000-000000000023",
            3,
            deployment,
            ORG,
            "request",
            "test",
            "event-23",
        );
        other_scope.commission_id = Some(commission.to_owned());
        other_scope.catalog_revision = Some("0123456789abc".to_owned());
        other_scope.settled_cost_micros = Some(900);
        store.insert_fact(&settled).expect("settled");
        store.insert_fact(&unpriced).expect("unpriced");
        store.insert_fact(&other_scope).expect("other scope");
        assert_eq!(
            store
                .commission_ledger("local", commission)
                .expect("ledger"),
            RunLedger {
                settled_micros: 40,
                unpriced_calls: 1,
                counted_calls: 1,
                facts: 2,
                ..RunLedger::default()
            }
        );
        assert_eq!(
            store.commission_ledger(ORG, commission).expect("ledger"),
            RunLedger {
                settled_micros: 900,
                counted_calls: 1,
                facts: 1,
                ..RunLedger::default()
            }
        );
    }

    #[test]
    fn owner_epoch_take_moves_on_each_writer_open() {
        let mut store = migrated();
        assert_eq!(
            store.owner_epoch().expect("read owner epoch"),
            OwnerEpoch::FIRST
        );
        assert_eq!(
            store.take_writer_epoch().expect("take first writer epoch"),
            OwnerEpoch(2)
        );
        assert_eq!(
            store.take_writer_epoch().expect("take second writer epoch"),
            OwnerEpoch(3)
        );
        assert_eq!(
            store.owner_epoch().expect("read owner epoch"),
            OwnerEpoch(3)
        );
    }

    #[test]
    fn read_only_owner_epoch_observation_does_not_move_the_record() {
        let dir = std::env::temp_dir().join(format!(
            "hv-inference-owner-epoch-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("inference.sqlite");
        let mut writer = SqliteStore::open(&path).expect("open writer");
        writer.migrate().expect("migrate");
        assert_eq!(
            writer.take_writer_epoch().expect("take epoch"),
            OwnerEpoch(2)
        );
        drop(writer);

        assert_eq!(
            super::peek::owner_epoch(&path, crate::store::registration::INFERENCE_SQLITE)
                .expect("read owner epoch"),
            OwnerEpoch(2)
        );
        let reopened = SqliteStore::open(&path).expect("reopen writer");
        assert_eq!(
            reopened.owner_epoch().expect("read owner epoch"),
            OwnerEpoch(2)
        );
        drop(reopened);
        std::fs::remove_dir_all(dir).expect("remove scratch directory");
    }

    #[test]
    fn an_absent_store_migrates_to_the_writer_schema_and_journals_each_pair() {
        let mut store = SqliteStore::open_in_memory().expect("open");
        assert_eq!(store.writer_schema().expect("schema"), 0);
        assert_eq!(
            store.migrate().expect("migrate"),
            (1..=WRITER_SCHEMA).collect::<Vec<_>>()
        );
        assert_eq!(store.writer_schema().expect("schema"), WRITER_SCHEMA);
        let journal = store.journal().expect("journal");
        for (row, migration) in journal.iter().zip(MIGRATIONS) {
            assert_eq!(row.version, migration.version);
            assert_eq!(row.sha256, migration.sha256(Dialect::Sqlite));
            assert!(row.applied_ms > 0);
        }
        assert!(
            store.migrate().expect("re-run").is_empty(),
            "a second run applies nothing"
        );
    }

    #[test]
    fn each_version_has_the_pinned_catalogue() {
        let mut store = SqliteStore::open_in_memory().expect("open");
        for version in MIGRATIONS.iter().map(|m| m.version) {
            store.migrate_to(version).expect("migrate");
            assert_eq!(
                store.catalogue().expect("catalogue"),
                expected(Dialect::Sqlite, version),
                "schema {version}"
            );
        }
    }

    /// A store at 0001 holding a fact gains the six columns as NULL: the
    /// upgrade to 0003 is additive and writes no default. 0004 then refuses
    /// with nothing changed: `fact_seq` is NOT NULL and there is no backfill
    /// (the store starts empty; no producer writes to it yet).
    #[test]
    fn an_upgrade_from_0001_keeps_the_rows_and_reads_the_new_columns_as_null() {
        let mut store = SqliteStore::open_in_memory().expect("open");
        store.migrate_to(1).expect("0001");
        store
            .conn
            .execute(
                "INSERT INTO hv_inference_usage_facts
                   (id, occurred_at, deployment_id, organization_id, kind, source,
                    source_watermark, source_event_id, ingest_xid8)
                 VALUES ('00000000-0000-4000-8000-000000000001', 1,
                         '11111111-1111-4111-8111-111111111111', ?1, 'request', 'edge', 0,
                         'evt-1', 1)",
                [ORG],
            )
            .expect("a schema-1 fact");
        assert_eq!(store.migrate_to(3).expect("upgrade"), vec![2, 3]);
        assert_eq!(store.count_facts(ORG).expect("count"), 1);
        assert_eq!(
            store
                .fact_dimensions(ORG, "00000000-0000-4000-8000-000000000001")
                .expect("read"),
            Some(FactDimensions::default())
        );
        assert!(store.migrate().is_err(), "0004 has no backfill");
        assert_eq!(store.writer_schema().expect("schema"), 3, "nothing moved");
        assert_eq!(store.count_facts(ORG).expect("count"), 1);
    }

    /// The per-organization key refuses a duplicate `fact_seq` on its own,
    /// whatever wrote it, and an insert that omits `fact_seq` is refused (the
    /// SQLite default 0 can never be stored).
    #[test]
    fn a_duplicate_or_absent_fact_seq_is_refused() {
        let mut store = migrated();
        let mut fact = FactRow::new(
            "00000000-0000-4000-8000-000000000001",
            1,
            "11111111-1111-4111-8111-111111111111",
            ORG,
            "request",
            "edge",
            "evt-1",
        );
        fact.catalog_revision = Some("0123456789abc".to_owned());
        store.insert_fact(&fact).expect("the first fact");
        assert_eq!(store.fact_seq_cursor(ORG), Ok(Some(2)));
        let raw = |id: &str, fact_seq: Option<i64>| {
            let (column, value) = match fact_seq {
                Some(seq) => (", fact_seq", format!(", {seq}")),
                None => ("", String::new()),
            };
            store
                .conn
                .execute(
                    &format!(
                        "INSERT INTO hv_inference_usage_facts
                           (id, occurred_at, deployment_id, organization_id, kind, source,
                            source_watermark, source_event_id, ingest_xid8, catalog_revision{column})
                         VALUES (?1, 1, '11111111-1111-4111-8111-111111111111', ?2,
                                 'request', 'edge', 0, ?1, 9, '0123456789abc'{value})"
                    ),
                    [id, ORG],
                )
                .map(drop)
                .map_err(map_err)
        };
        assert_eq!(
            raw("00000000-0000-4000-8000-000000000002", Some(1)),
            Err(StoreError::Refused(Refusal::Unique(vec![
                "scope_key".to_owned(),
                "fact_seq".to_owned(),
            ])))
        );
        assert_eq!(
            raw("00000000-0000-4000-8000-000000000003", None),
            Err(StoreError::Refused(Refusal::Check(
                "facts_fact_seq_check".to_owned()
            )))
        );
        assert_eq!(raw("00000000-0000-4000-8000-000000000004", Some(2)), Ok(()));
    }

    #[test]
    fn a_journal_ahead_of_this_build_is_refused() {
        let mut store = migrated();
        store
            .conn
            .execute(
                "INSERT INTO hv_inference_schema_migrations VALUES (?1, 0, ?2)",
                params![version_i64(WRITER_SCHEMA + 1), "a".repeat(64)],
            )
            .expect("plant a newer journal row");
        assert_eq!(
            store.migrate(),
            Err(StoreError::Migration(MigrationRefusal::Ahead {
                writer_schema: WRITER_SCHEMA + 1,
                known: WRITER_SCHEMA
            }))
        );
    }

    #[test]
    fn a_migration_edited_after_it_applied_is_refused() {
        let mut store = SqliteStore::open_in_memory().expect("open");
        store.migrate_to(1).expect("0001");
        store
            .conn
            .execute(
                "UPDATE hv_inference_schema_migrations SET sha256 = ?1 WHERE version = 1",
                ["0".repeat(64)],
            )
            .expect("tamper");
        assert!(matches!(
            store.migrate(),
            Err(StoreError::Migration(MigrationRefusal::Drift {
                version: 1,
                ..
            }))
        ));
        assert_eq!(store.writer_schema().expect("schema"), 1, "nothing moved");
    }

    #[test]
    fn a_file_with_this_namespace_but_no_journal_is_foreign() {
        let mut store = SqliteStore::open_in_memory().expect("open");
        store
            .conn
            .execute_batch("CREATE TABLE hv_inference_usage_facts (id TEXT)")
            .expect("plant");
        assert!(matches!(
            store.migrate(),
            Err(StoreError::Migration(MigrationRefusal::Foreign { .. }))
        ));
    }

    #[test]
    fn a_file_store_runs_in_wal() {
        let dir = std::env::temp_dir().join(format!(
            "hv-inference-store-{}-{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let path = dir.join("hv_inference.sqlite");
        {
            let mut store = SqliteStore::open(&path).expect("open");
            store.migrate().expect("migrate");
            let mode: String = store
                .conn
                .query_row("PRAGMA journal_mode", [], |row| row.get(0))
                .expect("mode");
            assert_eq!(mode.to_ascii_lowercase(), "wal");
        }
        let reopened = SqliteStore::open(&path).expect("reopen");
        assert_eq!(reopened.writer_schema().expect("schema"), WRITER_SCHEMA);
        drop(reopened);
        std::fs::remove_dir_all(&dir).expect("remove scratch dir");
    }

    /// The Rust grammar twin and the SQLite CHECK agree on every candidate.
    #[test]
    fn the_client_class_twin_agrees_with_the_check() {
        let mut store = migrated();
        let candidates = [
            "claude-code",
            "a",
            "ab-",
            "codex-cli-2",
            &"x".repeat(64),
            "",
            "A",
            "a b",
            "1a",
            "a_b",
            "-a",
            "aé",
            "a\n",
            &"x".repeat(65),
        ];
        for (index, candidate) in candidates.iter().enumerate() {
            let mut fact = FactRow::new(
                &format!("00000000-0000-4000-8000-{:012x}", index + 1),
                1,
                "11111111-1111-4111-8111-111111111111",
                ORG,
                "request",
                "edge",
                &format!("evt-{index}"),
            );
            fact.catalog_revision = Some("0123456789abc".to_owned());
            fact.client_class = Some((*candidate).to_owned());
            let stored = store.insert_fact(&fact);
            if is_client_class(candidate) {
                assert_eq!(stored, Ok(()), "{candidate:?}");
            } else {
                assert_eq!(
                    stored,
                    Err(StoreError::Refused(Refusal::Check(
                        "facts_client_class_check".to_owned()
                    ))),
                    "{candidate:?}"
                );
            }
        }
    }

    #[test]
    fn one_batch_shares_a_commit_sequence_and_the_next_batch_moves_it() {
        let mut store = migrated();
        let fact = |n: u32| {
            let mut fact = FactRow::new(
                &format!("00000000-0000-4000-8000-{n:012x}"),
                1,
                "11111111-1111-4111-8111-111111111111",
                ORG,
                "request",
                "edge",
                &format!("evt-{n}"),
            );
            fact.catalog_revision = Some("0123456789abc".to_owned());
            fact
        };
        store.insert_facts(&[fact(1), fact(2)]).expect("batch one");
        store.insert_facts(&[fact(3)]).expect("batch two");
        let mut statement = store
            .conn
            .prepare("SELECT ingest_xid8 FROM hv_inference_usage_facts ORDER BY id")
            .expect("prepare");
        let sequences: Vec<i64> = statement
            .query_map([], |row| row.get(0))
            .expect("query")
            .collect::<Result<Vec<_>, _>>()
            .expect("rows");
        drop(statement);
        assert_eq!(sequences, vec![1, 1, 2]);
        // A refused batch lands nothing.
        let mut bad = fact(5);
        bad.lane = Some("overflow".to_owned());
        assert!(store.insert_facts(&[fact(4), bad]).is_err());
        assert_eq!(store.count_facts(ORG).expect("count"), 3);
        // ... and burns no fact_seq: the cursor is where the third fact left it.
        assert_eq!(store.fact_seq_cursor(ORG), Ok(Some(4)));
        let seqs: Vec<i64> = store
            .fact_seqs_after(ORG, 0, 10)
            .expect("read")
            .into_iter()
            .map(|(_, seq)| seq)
            .collect();
        assert_eq!(seqs, vec![1, 2, 3]);
    }

    #[test]
    fn a_personal_cursor_uses_the_reserved_local_scope() {
        let mut store = migrated();
        assert_eq!(store.fact_seq_cursor("local").expect("local cursor"), None);
        let local = |n: u32| {
            let mut fact = FactRow::new_local(
                &format!("00000000-0000-4000-8000-{n:012x}"),
                i64::from(n),
                "11111111-1111-4111-8111-111111111111",
                "request",
                "edge",
                &format!("local-{n}"),
            );
            fact.catalog_revision = Some("0123456789abc".to_owned());
            fact
        };
        store
            .insert_facts(&[local(1), local(2)])
            .expect("local facts");
        assert_eq!(
            store.fact_seq_cursor("local").expect("local cursor"),
            Some(3)
        );
        let mut org = FactRow::new(
            "00000000-0000-4000-8000-000000000003",
            3,
            "11111111-1111-4111-8111-111111111111",
            ORG,
            "request",
            "edge",
            "org-3",
        );
        org.catalog_revision = Some("0123456789abc".to_owned());
        store.insert_fact(&org).expect("org fact");
        assert_eq!(store.fact_seq_cursor(ORG).expect("org cursor"), Some(2));
        let mut refused = local(4);
        refused.lane = Some("invalid".to_owned());
        assert!(store.insert_facts(&[local(3), refused]).is_err());
        assert_eq!(
            store.fact_seq_cursor("local").expect("local cursor"),
            Some(3)
        );
        let seqs: Vec<i64> = store
            .fact_seqs_after("local", 0, 10)
            .expect("local facts")
            .into_iter()
            .map(|(_, seq)| seq)
            .collect();
        assert_eq!(seqs, vec![1, 2]);
    }

    #[test]
    fn facts_for_operations_reads_only_the_named_operations_in_fact_order() {
        let mut store = migrated();
        let operation =
            |n: u32| OperationId::new(&format!("0192a4c2-7d3e-7a10-8b2c-{n:012x}")).unwrap();
        let fact = |n: u32| {
            let mut fact = FactRow::new_local(
                &format!("00000000-0000-4000-8000-{n:012x}"),
                i64::from(n),
                "11111111-1111-4111-8111-111111111111",
                "request",
                "edge",
                &format!("local-{n}"),
            );
            fact.catalog_revision = Some("0123456789abc".to_owned());
            fact.operation_id = Some(operation(n).to_string());
            fact
        };
        store
            .insert_facts(&[fact(1), fact(2), fact(3)])
            .expect("local facts");
        let read = store
            .facts_for_operations("local", &[operation(3), operation(1), operation(9)])
            .expect("facts");
        let operations: Vec<String> = read
            .iter()
            .map(|record| {
                record
                    .operation_id
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(
            operations,
            vec![operation(1).to_string(), operation(3).to_string()],
            "OBSERVED {operations:?}; EXPECTED only the named operations, in fact order"
        );
        assert!(store
            .facts_for_operations("local", &[])
            .expect("empty")
            .is_empty());
        assert!(store
            .facts_for_operations("local", &[operation(9)])
            .expect("absent")
            .is_empty());
        // A fact with the same operation id in another scope stays unread:
        // the scope comes from admission, and the read never crosses it.
        let mut org = FactRow::new(
            "00000000-0000-4000-8000-000000000011",
            1,
            "11111111-1111-4111-8111-111111111111",
            ORG,
            "request",
            "edge",
            "org-1",
        );
        org.catalog_revision = Some("0123456789abc".to_owned());
        org.operation_id = Some(operation(1).to_string());
        store.insert_fact(&org).expect("org fact");
        let local_again: Vec<u64> = store
            .facts_for_operations("local", &[operation(1)])
            .expect("local read")
            .iter()
            .map(|record| record.fact_seq)
            .collect();
        assert_eq!(
            local_again,
            vec![1],
            "OBSERVED {local_again:?}; EXPECTED the local scope's one fact only, never the organization's"
        );
        let org_read = store
            .facts_for_operations(ORG, &[operation(1), operation(2)])
            .expect("org read");
        assert_eq!(
            org_read.len(),
            1,
            "OBSERVED {org_read:?}; EXPECTED the organization's one fact only"
        );
    }

    /// VIBE-3864: a read whose matching facts pass the run receipt's line
    /// bound is refused after AT MOST the bound plus one decoded row, not
    /// after decoding every matching fact while the store is held. The real
    /// store, with two scopes, requested and unrequested operations.
    #[test]
    fn facts_for_operations_reads_at_most_the_bound_plus_one_row() {
        let mut store = migrated();
        let operation =
            |n: usize| OperationId::new(&format!("0192a4c2-7d3e-7a10-8b2c-{n:012x}")).unwrap();
        // Operation k (1..=4096) has two local facts, 2k-1 and 2k: 8,192 in all.
        let local = |n: usize, op: usize| {
            let mut fact = FactRow::new_local(
                &format!("00000000-0000-4000-8000-{n:012x}"),
                i64::try_from(n).unwrap(),
                "11111111-1111-4111-8111-111111111111",
                "request",
                "edge",
                &format!("local-{n}"),
            );
            fact.catalog_revision = Some("0123456789abc".to_owned());
            fact.operation_id = Some(operation(op).to_string());
            fact
        };
        let mut facts: Vec<FactRow> = (1..=8192).map(|n| local(n, n.div_ceil(2))).collect();
        // One more operation with one fact, so one read can match 4,097.
        facts.push(local(8193, 9000));
        store.insert_facts(&facts).expect("local facts");
        // The same operations in an organization's scope stay unread.
        let org: Vec<FactRow> = (1..=64)
            .map(|n| {
                let mut fact = FactRow::new(
                    &format!("00000000-0000-4000-9000-{n:012x}"),
                    i64::try_from(n).unwrap(),
                    "11111111-1111-4111-8111-111111111111",
                    ORG,
                    "request",
                    "edge",
                    &format!("org-{n}"),
                );
                fact.catalog_revision = Some("0123456789abc".to_owned());
                fact.operation_id = Some(operation(n).to_string());
                fact
            })
            .collect();
        store.insert_facts(&org).expect("org facts");
        let decoded = || USAGE_RECORDS_DECODED.with(std::cell::Cell::get);
        let reset = || USAGE_RECORDS_DECODED.with(|count| count.set(0));

        // Exactly the bound: operations 1..=2048 match 4,096 local facts.
        reset();
        let exact: Vec<OperationId> = (1..=2048).map(operation).collect();
        let read = store
            .facts_for_operations("local", &exact)
            .expect("exactly the bound is answered");
        assert_eq!(read.len(), RUN_RECEIPT_LINES_MAX);
        assert!(
            read.windows(2)
                .all(|pair| pair[0].fact_seq < pair[1].fact_seq),
            "OBSERVED facts out of fact order; EXPECTED fact order"
        );
        let named: std::collections::HashSet<String> =
            exact.iter().map(ToString::to_string).collect();
        assert!(
            read.iter().all(|record| record
                .operation_id
                .as_ref()
                .is_some_and(|id| named.contains(&id.to_string()))),
            "OBSERVED a fact of an operation not asked; EXPECTED only the named operations"
        );

        // The bound plus one: refused whole.
        let mut over: Vec<OperationId> = exact;
        over.push(operation(9000));
        assert!(
            matches!(
                store.facts_for_operations("local", &over),
                Err(StoreError::InvalidInput(_))
            ),
            "OBSERVED an answer for 4,097 matching facts; EXPECTED the whole read refused"
        );

        // 8,192 matching: refused whole, and after at most the bound plus one
        // decoded row.
        reset();
        let all: Vec<OperationId> = (1..=4096).map(operation).collect();
        assert!(
            matches!(
                store.facts_for_operations("local", &all),
                Err(StoreError::InvalidInput(_))
            ),
            "OBSERVED an answer for 8,192 matching facts; EXPECTED the whole read refused"
        );
        let read_rows = decoded();
        assert!(
            read_rows <= RUN_RECEIPT_LINES_MAX + 1,
            "OBSERVED {read_rows} rows decoded for a refused read of 8,192 matching facts; EXPECTED at most {}",
            RUN_RECEIPT_LINES_MAX + 1
        );
    }

    /// VIBE-3864 b: a read whose matching facts pass the run receipt's line
    /// bound is refused before ANY row is decoded or sorted. A probe stops
    /// at the bound plus one matching entries, so the ordered read never
    /// runs for an oversized ask; an ask at the bound is answered whole.
    #[test]
    fn an_oversized_usage_read_is_refused_before_any_row_is_decoded() {
        let mut store = migrated();
        let operation =
            |n: usize| OperationId::new(&format!("0192a4c2-7d3e-7a10-8b2c-{n:012x}")).unwrap();
        // Operation k (1..=4096) has two local facts, 2k-1 and 2k; operation
        // 9000 has one more, so one read can match exactly 4,097.
        let facts: Vec<FactRow> = (1..=8193)
            .map(|n: usize| {
                let mut fact = FactRow::new_local(
                    &format!("00000000-0000-4000-8000-{n:012x}"),
                    i64::try_from(n).unwrap(),
                    "11111111-1111-4111-8111-111111111111",
                    "request",
                    "edge",
                    &format!("local-{n}"),
                );
                fact.catalog_revision = Some("0123456789abc".to_owned());
                let op = if n <= 8192 { n.div_ceil(2) } else { 9000 };
                fact.operation_id = Some(operation(op).to_string());
                fact
            })
            .collect();
        store.insert_facts(&facts).expect("local facts");
        let decoded = || USAGE_RECORDS_DECODED.with(std::cell::Cell::get);
        let reset = || USAGE_RECORDS_DECODED.with(|count| count.set(0));
        let refusal = format!(
            "more than {RUN_RECEIPT_LINES_MAX} usage facts exceed the run receipt bound {RUN_RECEIPT_LINES_MAX}"
        );

        let exact: Vec<OperationId> = (1..=2048).map(operation).collect();
        let mut over = exact.clone();
        over.push(operation(9000));
        let all: Vec<OperationId> = (1..=4096).map(operation).collect();
        for (ask, matching) in [(&over, "4,097"), (&all, "8,192")] {
            reset();
            match store.facts_for_operations("local", ask) {
                Err(StoreError::InvalidInput(text)) => assert_eq!(
                    text, refusal,
                    "OBSERVED the refusal {text:?} for {matching} matching facts; EXPECTED {refusal:?}"
                ),
                other => panic!(
                    "OBSERVED {} for {matching} matching facts; EXPECTED the whole read refused",
                    match other {
                        Ok(rows) => format!("{} rows answered", rows.len()),
                        Err(error) => format!("the error {error:?}"),
                    }
                ),
            }
            let read_rows = decoded();
            assert_eq!(
                read_rows, 0,
                "OBSERVED {read_rows} rows decoded for a refused read of {matching} matching facts; EXPECTED none"
            );
        }

        reset();
        let read = store
            .facts_for_operations("local", &exact)
            .expect("exactly the bound is answered");
        assert_eq!(read.len(), RUN_RECEIPT_LINES_MAX);
        let read_rows = decoded();
        assert_eq!(
            read_rows, RUN_RECEIPT_LINES_MAX,
            "OBSERVED {read_rows} rows decoded for a read of exactly the bound; EXPECTED {RUN_RECEIPT_LINES_MAX}"
        );
    }

    /// VIBE-3864 b: the probe runs on the operation index with no sort, so
    /// its LIMIT stops the visit after the bound plus one matching entries.
    /// A temporary B-tree for an ORDER BY would visit every matching row
    /// first.
    #[test]
    fn the_usage_read_probe_runs_on_the_operation_index_without_a_sort() {
        let store = migrated();
        let operations_json = serde_json::to_string(&[
            "0192a4c2-7d3e-7a10-8b2c-000000000001",
            "0192a4c2-7d3e-7a10-8b2c-000000000002",
        ])
        .expect("operation ids");
        let explain = format!("EXPLAIN QUERY PLAN {FACTS_FOR_OPERATIONS_PROBE_SQL}");
        let mut statement = store.conn.prepare(&explain).expect("explain");
        let details: Vec<String> = statement
            .query_map(
                params![
                    "local",
                    operations_json,
                    i64::try_from(RUN_RECEIPT_LINES_MAX + 1).unwrap()
                ],
                |row| row.get(3),
            )
            .expect("plan")
            .collect::<Result<_, _>>()
            .expect("plan rows");
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("INDEX facts_scope_operation_key")),
            "OBSERVED {details:?}; EXPECTED the probe on the operation index facts_scope_operation_key"
        );
        assert!(
            !details.iter().any(|detail| detail.contains("TEMP B-TREE")),
            "OBSERVED {details:?}; EXPECTED no temporary B-tree: the probe must stop at its LIMIT, not sort first"
        );
    }

    #[test]
    fn facts_over_the_bound_are_a_typed_outcome_carrying_the_bound_and_no_rows() {
        let mut store = migrated();
        let over_operation =
            OperationId::new("0192a4c2-7d3e-7a10-8b2c-000000000001").expect("operation id");
        let exact_operation =
            OperationId::new("0192a4c2-7d3e-7a10-8b2c-000000000002").expect("operation id");
        let fact = |n: usize, operation: &OperationId| {
            let mut fact = FactRow::new_local(
                &format!("00000000-0000-4000-8000-{n:012x}"),
                i64::try_from(n).expect("fact timestamp"),
                "11111111-1111-4111-8111-111111111111",
                "request",
                "edge",
                &format!("local-{n}"),
            );
            fact.catalog_revision = Some("0123456789abc".to_owned());
            fact.operation_id = Some(operation.to_string());
            fact
        };
        let mut facts: Vec<FactRow> = (1..=RUN_RECEIPT_LINES_MAX)
            .map(|n| fact(n, &exact_operation))
            .collect();
        facts.extend(
            (RUN_RECEIPT_LINES_MAX + 1..=2 * RUN_RECEIPT_LINES_MAX + 1)
                .map(|n| fact(n, &over_operation)),
        );
        store.insert_facts(&facts).expect("local facts");

        assert!(matches!(
            store.facts_within_bound("local", std::slice::from_ref(&over_operation)),
            Ok(BoundedFacts::OverBound { bound }) if bound == RUN_RECEIPT_LINES_MAX
        ));
        assert!(matches!(
            store.facts_within_bound("local", &[exact_operation]),
            Ok(BoundedFacts::Within(rows)) if rows.len() == RUN_RECEIPT_LINES_MAX
        ));

        let too_many_operations: Vec<OperationId> = (0..=RUN_RECEIPT_LINES_MAX)
            .map(|n| {
                OperationId::new(&format!("0192a4c2-7d3e-7a10-8b2c-{n:012x}"))
                    .expect("operation id")
            })
            .collect();
        assert!(matches!(
            store.facts_for_operations("local", &too_many_operations),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.facts_for_operations("local", std::slice::from_ref(&over_operation)),
            Err(StoreError::InvalidInput(_))
        ));
        println!("facts_over_the_bound_are_a_typed_outcome_carrying_the_bound_and_no_rows_cases=4");
    }

    #[test]
    fn facts_for_operations_uses_the_operation_index() {
        let mut store = migrated();
        let operation =
            |n: u32| OperationId::new(&format!("0192a4c2-7d3e-7a10-8b2c-{n:012x}")).unwrap();
        let fact = |n: u32| {
            let mut fact = FactRow::new_local(
                &format!("00000000-0000-4000-8000-{n:012x}"),
                i64::from(n),
                "11111111-1111-4111-8111-111111111111",
                "request",
                "edge",
                &format!("local-{n}"),
            );
            fact.catalog_revision = Some("0123456789abc".to_owned());
            fact.operation_id = Some(operation(n).to_string());
            fact
        };
        store
            .insert_facts(&[fact(1), fact(2), fact(3)])
            .expect("local facts");
        let operations = [operation(3), operation(1), operation(9)];
        let operations_json = serde_json::to_string(
            &operations
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
        )
        .expect("operation ids");
        let explain = format!("EXPLAIN QUERY PLAN {FACTS_FOR_OPERATIONS_SQL}");
        let mut statement = store.conn.prepare(&explain).expect("explain");
        let details: Vec<String> = statement
            .query_map(
                params![
                    "local",
                    operations_json,
                    i64::try_from(RUN_RECEIPT_LINES_MAX + 1).unwrap()
                ],
                |row| row.get(3),
            )
            .expect("plan")
            .collect::<Result<_, _>>()
            .expect("plan rows");
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("USING INDEX facts_scope_operation_key")),
            "OBSERVED {details:?}; EXPECTED the operation index facts_scope_operation_key"
        );

        let read = store
            .facts_for_operations("local", &operations)
            .expect("facts");
        let operations_read: Vec<String> = read
            .iter()
            .map(|record| {
                record
                    .operation_id
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default()
            })
            .collect();
        assert_eq!(
            operations_read,
            vec![operation(1).to_string(), operation(3).to_string()],
            "OBSERVED {operations_read:?}; EXPECTED only the named operations, in fact order"
        );
    }
}

#[cfg(test)]
mod sql_identifier_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn previous_insert(table: &str, columns: &[(&str, Value<'_>)]) -> String {
        let names: Vec<_> = columns.iter().map(|(name, _)| *name).collect();
        let placeholders = (1..=names.len())
            .map(|i| format!("?{i}"))
            .collect::<Vec<_>>();
        format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            names.join(", "),
            placeholders.join(", ")
        )
    }

    #[test]
    fn fact_insert_preserves_previous_bytes_except_identifier_quotes() {
        let fact = FactRow::default();
        let columns = fact.columns();
        let mut previous_columns = columns.clone();
        previous_columns.push(("ingest_xid8", Value::Int64(None)));
        previous_columns.push(("fact_seq", Value::Int64(None)));
        let actual = fact_insert_sql(&columns).unwrap();
        assert_eq!(
            actual.replace('"', ""),
            previous_insert("hv_inference_usage_facts", &previous_columns)
        );
        assert!(actual.starts_with("INSERT INTO \"hv_inference_usage_facts\" ("));
        assert!(matches!(
            fact_insert_sql(&[("bad\"name", Value::Text(None))]),
            Err(StoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn row_insert_preserves_previous_bytes_except_identifier_quotes() {
        let columns = [
            ("id", Value::Uuid(None)),
            ("at", Value::Timestamp(0)),
            ("small", Value::Int16(None)),
            ("medium", Value::Int32(None)),
            ("large", Value::Int64(None)),
            ("label", Value::Text(Some("'); DROP TABLE records; --"))),
            ("flag", Value::Bool(None)),
        ];
        let actual = insert_sql(Dialect::Sqlite, "hv_inference_usage_facts", &columns).unwrap();
        assert_eq!(
            actual.replace('"', ""),
            previous_insert("hv_inference_usage_facts", &columns)
        );
        assert_eq!(actual, "INSERT INTO \"hv_inference_usage_facts\" (\"id\", \"at\", \"small\", \"medium\", \"large\", \"label\", \"flag\") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)");
    }

    #[test]
    fn refused_identifier_key_set_never_produces_an_executable_insert() {
        let cases = [
            ("table_quote", "hv_inference_bad\"", "id"),
            ("table_empty", "", "id"),
            ("table_uppercase", "hv_inference_Bad", "id"),
            ("column_quote", "hv_inference_usage_facts", "id\""),
            ("column_empty", "hv_inference_usage_facts", ""),
            ("column_digit", "hv_inference_usage_facts", "1id"),
        ];
        let refused: BTreeSet<_> = cases
            .into_iter()
            .filter_map(|(key, table, column)| {
                let result = insert_sql(Dialect::Sqlite, table, &[(column, Value::Text(None))]);
                matches!(result, Err(StoreError::InvalidInput(_))).then_some(key)
            })
            .collect();
        assert_eq!(
            refused,
            BTreeSet::from([
                "column_digit",
                "column_empty",
                "column_quote",
                "table_empty",
                "table_quote",
                "table_uppercase",
            ])
        );
    }
}

#[cfg(test)]
mod request_sql_tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn native_claim_preserves_previous_bytes_except_identifier_quotes() {
        let names = request_column_names();
        let actual = native_claim_sql(&names).unwrap();
        let previous = format!(
            "SELECT {} FROM hv_inference_requests WHERE organization_id IS ?1 \
             AND operation_id = ?2 AND route = 'served' AND outcome IS NULL AND payload_digest IS NOT NULL \
             ORDER BY received_at DESC LIMIT 1",
            names.join(", ")
        );
        assert_eq!(actual.replace('"', ""), previous);
        assert!(actual.starts_with("SELECT \"request_id\", \"operation_id\""));
        assert!(matches!(
            native_claim_sql(&["bad\""]),
            Err(StoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn request_preserves_previous_bytes_except_identifier_quotes() {
        let names = request_column_names();
        let actual = request_sql(&names).unwrap();
        let previous = format!(
            "SELECT {} FROM hv_inference_requests WHERE request_id = ?1 AND organization_id IS ?2",
            names.join(", ")
        );
        assert_eq!(actual.replace('"', ""), previous);
        assert!(actual.starts_with("SELECT \"request_id\", \"operation_id\""));
        assert!(matches!(
            request_sql(&["bad\""]),
            Err(StoreError::InvalidInput(_))
        ));
    }

    #[test]
    fn refused_names_do_not_reach_sqlite_and_hostile_values_are_bound() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute("CREATE TABLE records (value TEXT)", [])
            .unwrap();
        let cases = [
            ("table_quote", "records\"", "value"),
            ("table_empty", "", "value"),
            ("table_uppercase", "Records", "value"),
            ("column_quote", "records", "value\""),
            ("column_empty", "records", ""),
            ("column_digit", "records", "1value"),
        ];
        let refused: BTreeSet<_> = cases
            .into_iter()
            .filter_map(|(key, table, column)| {
                let result = insert_row(&conn, table, &[(column, Value::Text(Some("poison")))]);
                matches!(result, Err(StoreError::InvalidInput(_))).then_some(key)
            })
            .collect();
        assert_eq!(
            refused,
            BTreeSet::from([
                "column_digit",
                "column_empty",
                "column_quote",
                "table_empty",
                "table_quote",
                "table_uppercase",
            ])
        );
        let read = || {
            conn.prepare("SELECT value FROM records ORDER BY value")
                .unwrap()
                .query_map([], |row| row.get::<_, String>(0))
                .unwrap()
                .collect::<Result<BTreeSet<_>, _>>()
                .unwrap()
        };
        assert_eq!(read(), BTreeSet::new());
        let hostile = "'); DROP TABLE records; --";
        insert_row(&conn, "records", &[("value", Value::Text(Some(hostile)))]).unwrap();
        assert_eq!(read(), BTreeSet::from([hostile.to_owned()]));
    }
}
