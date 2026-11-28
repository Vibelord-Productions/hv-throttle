//! The PostgreSQL adapter (team and hosted servers).
//!
//! tokio-postgres on a client the caller owns: connection custody, TLS and
//! pool sizing stay with the composition root, as in throttle-platform's
//! repository layer. Everything lives in the `hv_inference` schema; the journal
//! is `hv_inference.schema_migrations`, never the donor chain's
//! `public.schema_migrations`. Each migration runs in one transaction under a
//! transaction-scoped advisory lock with its journal row. Every org-scoped
//! statement runs in a transaction that sets `app.current_org`, the setting
//! the tables' row-level security reads.
//!
//! The request-class fold is [`REFRESH_REQUEST_CLASS_DAILY`], composed from
//! the same fragments as the SQLite adapter's. Day bounds are bound as
//! microsecond integers, so the session time zone never decides a day.
//!
//! UNPROVEN IN THIS REPOSITORY: no Hypervibe job has a PostgreSQL server yet
//! (Fleet's Postgres build profile, hypervibe #148). The parity test's
//! PostgreSQL half (feature `pg-tests`) runs only where one is named.

use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::Client;

use super::catalogue::{key_columns, Catalogue, ColumnShape, TableShape};
use super::fact::{validate_uuids, FactDimensions, FactRow, RunLedger, Value};
use super::migrations::{self, Dialect, JournalRow, WRITER_SCHEMA};
use super::request::{AdmissionRow, IntrospectionVerdictRow, RequestRow};
use super::rollup::{
    day_bounds_us, limit_for, GrainCounts, RequestClassDailyRow, RequestClassRead, ROW_PIN,
};
use super::sql::insert_sql;
use super::{now_ms, require_uuid, MigrationRefusal, Refusal, StoreError};

// The team usage read (team wave PR 8): the snapshot, the audit row, the
// quota readings and the economics ledger read, in their own file.
mod team_usage;
pub use team_usage::ECONOMICS_READER_ROLE;
// The team daily budget's transactions (team wave PR 6): a child module, so
// they share this adapter's error mapping, its organization-scoped
// transactions and its one fact writer.
mod team_budget;

/// The fold of one organization-day: `$1` organization, `$2` the day,
/// `$3`/`$4` its `[start, end)` in microseconds since the epoch.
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
         ingest_xid8::text::bigint AS watermark
    FROM hv_inference.usage_facts
   WHERE organization_id = $1::text::uuid
     AND occurred_at >= timestamptz 'epoch' + $3::bigint * interval '1 microsecond'
     AND occurred_at < timestamptz 'epoch' + $4::bigint * interval '1 microsecond'
     AND kind IN ('request', 'refusal')
)
INSERT INTO hv_inference.request_class_daily (
   ",
    request_class_insert_columns!(),
    ")
",
    request_class_branches!("$2::text::date", "CAST(NULL AS uuid)")
);

const DELETE_REQUEST_CLASS_DAY: &str = "DELETE FROM hv_inference.request_class_daily
  WHERE organization_id = $1::text::uuid AND bucket_date = $2::text::date";

/// The bounded read: `$1` organization, `$2`/`$3` the inclusive day range,
/// `$4` the pin plus one. The day is rendered with `to_char`, so no
/// DateStyle setting changes its spelling. Text keys order by byte (`COLLATE "C"`), as
/// SQLite's BINARY does, NULLs last; the deployment orders as a uuid, which
/// is the byte order of its canonical text.
pub const READ_REQUEST_CLASS_DAILY: &str = concat!(
    "SELECT to_char(c.bucket_date, 'YYYY-MM-DD'), c.deployment_id::text,
       ",
    request_class_read_columns!(),
    "
  FROM hv_inference.request_class_daily c
 WHERE c.organization_id = $1::text::uuid AND c.grain_mask = 3
   AND c.bucket_date >= $2::text::date AND c.bucket_date <= $3::text::date
 ORDER BY c.bucket_date DESC,
          c.request_class COLLATE \"C\" ASC NULLS LAST,
          c.capacity_class COLLATE \"C\" ASC NULLS LAST,
          c.service_tier COLLATE \"C\" ASC NULLS LAST,
          c.provider COLLATE \"C\" ASC NULLS LAST,
          c.model COLLATE \"C\" ASC NULLS LAST,
          c.attribution_grain COLLATE \"C\" ASC NULLS LAST,
          c.deployment_id ASC
 LIMIT $4"
);

/// The advisory lock every migration transaction takes.
const MIGRATION_LOCK: i64 = 0x6876_2d69_6e66; // "hv-inf"

/// One PostgreSQL store on a caller-owned client.
pub struct PgStore {
    client: Client,
}

impl PgStore {
    /// Commit a live proof's spend, retaining it through `iat + window_secs`.
    /// `false` means the same proving key already spent this identifier.
    pub async fn spend_jti(
        &mut self,
        key_thumbprint: &str,
        jti: &str,
        iat: i64,
        now: i64,
        window_secs: i64,
    ) -> Result<bool, StoreError> {
        let tx = self.client.transaction().await.map_err(map_err)?;
        let cutoff = now.saturating_sub(window_secs);
        tx.execute(
            "DELETE FROM hv_inference.spent_jti WHERE iat < $1",
            &[&cutoff],
        )
        .await
        .map_err(map_err)?;
        let inserted = tx
            .execute(
                "INSERT INTO hv_inference.spent_jti (key_thumbprint, jti, iat)
             VALUES ($1, $2, $3) ON CONFLICT (key_thumbprint, jti) DO NOTHING",
                &[&key_thumbprint, &jti, &iat],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(inserted == 1)
    }

    /// Wrap a connected client. It does not migrate.
    pub fn new(client: Client) -> Self {
        PgStore { client }
    }

    /// The client back.
    pub fn into_client(self) -> Client {
        self.client
    }

    /// The journal, oldest first; empty for an absent store.
    pub async fn journal(&self) -> Result<Vec<JournalRow>, StoreError> {
        read_journal(&self.client).await
    }

    /// The highest applied version; 0 for an absent store.
    pub async fn writer_schema(&self) -> Result<u64, StoreError> {
        Ok(migrations::writer_schema(&self.journal().await?))
    }

    /// Migrate to this build's [`WRITER_SCHEMA`]; the versions applied.
    pub async fn migrate(&mut self) -> Result<Vec<u64>, StoreError> {
        self.migrate_to(WRITER_SCHEMA).await
    }

    /// Migrate to `target`: one transaction per pair, under the advisory
    /// lock, with its journal row. An `hv_inference` schema without a journal is
    /// foreign and refused; so is everything [`migrations::pending`] refuses.
    pub async fn migrate_to(&mut self, target: u64) -> Result<Vec<u64>, StoreError> {
        let journal = self.journal().await?;
        if journal.is_empty() {
            let schema: Option<String> = self
                .client
                .query_opt(
                    "SELECT nspname::text FROM pg_namespace WHERE nspname = 'hv_inference'",
                    &[],
                )
                .await
                .map_err(map_err)?
                .map(|row| row.get(0));
            if schema.is_some() {
                return Err(MigrationRefusal::Foreign {
                    detail: "schema hv_inference exists without a journal".to_owned(),
                }
                .into());
            }
        }
        let plan = migrations::pending(Dialect::Postgres, &journal, target)?;
        let mut applied = Vec::new();
        for migration in plan {
            let tx = self.client.transaction().await.map_err(map_err)?;
            tx.execute("SELECT pg_advisory_xact_lock($1)", &[&MIGRATION_LOCK])
                .await
                .map_err(map_err)?;
            let found = migrations::writer_schema(&read_journal(&tx).await?);
            if found + 1 != migration.version {
                return Err(MigrationRefusal::Concurrent {
                    expected: migration.version - 1,
                    found,
                }
                .into());
            }
            tx.batch_execute(migration.postgres)
                .await
                .map_err(map_err)?;
            let version = i64::try_from(migration.version).unwrap_or(i64::MAX);
            tx.execute(
                "INSERT INTO hv_inference.schema_migrations (version, applied_ms, sha256)
                 VALUES ($1, $2, $3)",
                &[&version, &now_ms(), &migration.sha256(Dialect::Postgres)],
            )
            .await
            .map_err(map_err)?;
            tx.commit().await.map_err(map_err)?;
            applied.push(migration.version);
        }
        Ok(applied)
    }

    // Only the parity test's PostgreSQL half (`pg-tests`) calls this; gate it
    // the same way so a default-features test build does not warn it unused.
    #[cfg(all(test, feature = "pg-tests"))]
    pub(super) fn test_client(&self) -> &tokio_postgres::Client {
        &self.client
    }

    /// Insert one fact in its own transaction.
    pub async fn insert_fact(&mut self, fact: &FactRow) -> Result<(), StoreError> {
        self.insert_facts(std::slice::from_ref(fact))
            .await
            .map(drop)
    }

    /// Insert `facts` (all of one organization) in one transaction: all land
    /// or none. `ingest_xid8` takes the transaction's id by default. The
    /// organization's cursor row is taken `FOR UPDATE`, its `n` facts get
    /// `next_seq .. next_seq + n - 1`, and `next_seq + n` is written back in
    /// the same transaction (0004): concurrent writers serialize on the row,
    /// and a refused batch burns no number.
    pub async fn insert_facts(&mut self, facts: &[FactRow]) -> Result<usize, StoreError> {
        let Some(first) = facts.first() else {
            return Ok(0);
        };
        let Some(first_organization) = first.organization_id.as_deref() else {
            return Err(StoreError::InvalidInput(
                "personal facts use the SQLite local store".to_owned(),
            ));
        };
        for fact in facts {
            validate_uuids(fact)?;
            if fact.organization_id != first.organization_id {
                return Err(StoreError::InvalidInput(
                    "one transaction writes one organization's facts".to_owned(),
                ));
            }
        }
        let tx = self.client.transaction().await.map_err(map_err)?;
        tx.execute(
            "SELECT set_config('app.current_org', $1, true)",
            &[&first_organization],
        )
        .await
        .map_err(map_err)?;
        insert_facts_in(&tx, first_organization, facts).await?;
        tx.commit().await.map_err(map_err)?;
        Ok(facts.len())
    }

    /// Facts stored for one organization.
    pub async fn count_facts(&mut self, organization_id: &str) -> Result<i64, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let count: i64 = tx
            .query_one(
                "SELECT count(*) FROM hv_inference.usage_facts WHERE organization_id = $1::text::uuid",
                &[&organization_id],
            )
            .await
            .map_err(map_err)?
            .get(0);
        tx.commit().await.map_err(map_err)?;
        Ok(count)
    }

    /// Fold facts for one commission in one organization scope. Missing
    /// settled values remain explicit unknowns and never become zero-cost
    /// calls.
    pub async fn commission_ledger(
        &mut self,
        organization_id: &str,
        commission_id: &str,
    ) -> Result<RunLedger, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_one(
                "SELECT coalesce(sum(settled_cost_micros), 0)::bigint,
                        coalesce(sum(CASE WHEN settled_cost_micros IS NULL
                                           AND coalesce(basis, '') <> 'subscription'
                                          THEN list_cost_micros END), 0)::bigint,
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
                   FROM hv_inference.usage_facts
                  WHERE scope_key = $1 AND commission_id = $2",
                &[&organization_id, &commission_id],
            )
            .await
            .map_err(map_err)?;
        let mut sums = [0i64; 7];
        for (index, sum) in sums.iter_mut().enumerate() {
            *sum = row.get::<_, Option<i64>>(index).unwrap_or_default();
        }
        tx.commit().await.map_err(map_err)?;
        RunLedger::from_sums(sums)
    }

    /// Fold the facts of every commission whose id begins with `prefix` in
    /// one organization scope: the seven sums of [`Self::commission_ledger`]
    /// over the range from `prefix` up to its successor, with no day bound
    /// (VIBE-3730: the trials of one benchmark campaign share the prefix
    /// `ct/<campaign>/`). The range is compared in the `C` collation, so it
    /// is the byte range SQLite reads whatever the database's locale.
    /// `prefix` is refused before the statement as on SQLite.
    pub async fn commission_prefix_ledger(
        &mut self,
        organization_id: &str,
        prefix: &str,
    ) -> Result<RunLedger, StoreError> {
        require_uuid("organization", organization_id)?;
        let end = super::fact::commission_prefix_end(prefix)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_one(
                "SELECT coalesce(sum(settled_cost_micros), 0)::bigint,
                        coalesce(sum(CASE WHEN settled_cost_micros IS NULL
                                           AND coalesce(basis, '') <> 'subscription'
                                          THEN list_cost_micros END), 0)::bigint,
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
                   FROM hv_inference.usage_facts
                  WHERE scope_key = $1
                    AND commission_id COLLATE \"C\" >= $2
                    AND commission_id COLLATE \"C\" < $3",
                &[&organization_id, &prefix, &end],
            )
            .await
            .map_err(map_err)?;
        let mut sums = [0i64; 7];
        for (index, sum) in sums.iter_mut().enumerate() {
            *sum = row.get::<_, Option<i64>>(index).unwrap_or_default();
        }
        tx.commit().await.map_err(map_err)?;
        RunLedger::from_sums(sums)
    }

    /// Fold the facts of one session in one organization scope: the seven
    /// sums of [`Self::commission_ledger`] over every fact that carries the
    /// session, a commission's facts inside it included (VIBE-3289).
    /// `session_id` is the native session id's 128 bits in the canonical UUID
    /// text the fact writer stores; another spelling is refused before the
    /// statement, as on SQLite, so both adapters answer a wrong form alike.
    pub async fn session_ledger(
        &mut self,
        organization_id: &str,
        session_id: &str,
    ) -> Result<RunLedger, StoreError> {
        require_uuid("organization", organization_id)?;
        require_uuid("session", session_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_one(
                "SELECT coalesce(sum(settled_cost_micros), 0)::bigint,
                        coalesce(sum(CASE WHEN settled_cost_micros IS NULL
                                           AND coalesce(basis, '') <> 'subscription'
                                          THEN list_cost_micros END), 0)::bigint,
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
                   FROM hv_inference.usage_facts
                  WHERE scope_key = $1 AND session_id = $2::text::uuid",
                &[&organization_id, &session_id],
            )
            .await
            .map_err(map_err)?;
        let mut sums = [0i64; 7];
        for (index, sum) in sums.iter_mut().enumerate() {
            *sum = row.get::<_, Option<i64>>(index).unwrap_or_default();
        }
        tx.commit().await.map_err(map_err)?;
        RunLedger::from_sums(sums)
    }

    /// The six tokenomics columns of one fact, by organization and id.
    pub async fn fact_dimensions(
        &mut self,
        organization_id: &str,
        id: &str,
    ) -> Result<Option<FactDimensions>, StoreError> {
        require_uuid("organization", organization_id)?;
        require_uuid("fact id", id)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_opt(
                "SELECT native_cache_write_5m_tokens, native_cache_write_1h_tokens,
                        request_class, capacity_class, client_class, service_tier
                   FROM hv_inference.usage_facts
                  WHERE organization_id = $1::text::uuid AND id = $2::text::uuid
                  ORDER BY occurred_at
                  LIMIT 1",
                &[&organization_id, &id],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(row.map(|row| FactDimensions {
            native_cache_write_5m_tokens: row.get(0),
            native_cache_write_1h_tokens: row.get(1),
            request_class: row.get(2),
            capacity_class: row.get(3),
            client_class: row.get(4),
            service_tier: row.get(5),
        }))
    }

    /// One organization's facts after the watermark `after`, in `fact_seq`
    /// order, at most `limit`: `(id, fact_seq)`.
    pub async fn fact_seqs_after(
        &mut self,
        organization_id: &str,
        after: i64,
        limit: usize,
    ) -> Result<Vec<(String, i64)>, StoreError> {
        require_uuid("organization", organization_id)?;
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidInput(format!("limit {limit} is out of range")))?;
        let tx = self.org_transaction(organization_id).await?;
        let rows = tx
            .query(
                "SELECT id::text, fact_seq FROM hv_inference.usage_facts
                  WHERE organization_id = $1::text::uuid AND fact_seq > $2
                  ORDER BY fact_seq
                  LIMIT $3",
                &[&organization_id, &after, &limit],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(rows.iter().map(|row| (row.get(0), row.get(1))).collect())
    }

    /// The organization's cursor: the next `fact_seq` it assigns, or `None`
    /// before its first fact.
    pub async fn fact_seq_cursor(
        &mut self,
        organization_id: &str,
    ) -> Result<Option<i64>, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_opt(
                "SELECT next_seq FROM hv_inference.fact_seq_cursors
                  WHERE scope_key = $1::text",
                &[&organization_id],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(row.map(|row| row.get(0)))
    }

    /// Fold one organization's UTC day into `hv_inference.request_class_daily`
    /// (delete then insert, one transaction); the rows written.
    pub async fn refresh_request_class_daily(
        &mut self,
        organization_id: &str,
        bucket_date: &str,
    ) -> Result<u64, StoreError> {
        require_uuid("organization", organization_id)?;
        let (start, end) = day_bounds_us(bucket_date)?;
        let tx = self.org_transaction(organization_id).await?;
        tx.execute(DELETE_REQUEST_CLASS_DAY, &[&organization_id, &bucket_date])
            .await
            .map_err(map_err)?;
        let written = tx
            .execute(
                REFRESH_REQUEST_CLASS_DAILY,
                &[&organization_id, &bucket_date, &start, &end],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(written)
    }

    /// The bounded read at [`ROW_PIN`].
    pub async fn read_request_class_daily(
        &mut self,
        organization_id: &str,
        from: &str,
        to: &str,
    ) -> Result<RequestClassRead, StoreError> {
        self.read_request_class_daily_pinned(organization_id, from, to, ROW_PIN)
            .await
    }

    /// The bounded read at an explicit pin.
    pub async fn read_request_class_daily_pinned(
        &mut self,
        organization_id: &str,
        from: &str,
        to: &str,
        pin: usize,
    ) -> Result<RequestClassRead, StoreError> {
        require_uuid("organization", organization_id)?;
        day_bounds_us(from)?;
        day_bounds_us(to)?;
        let limit = limit_for(pin)?;
        let tx = self.org_transaction(organization_id).await?;
        let rows = tx
            .query(
                READ_REQUEST_CLASS_DAILY,
                &[&organization_id, &from, &to, &limit],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        let rows = rows
            .iter()
            .map(|row| RequestClassDailyRow {
                bucket_date: row.get(0),
                deployment_id: row.get(1),
                attribution_grain: row.get(2),
                provider: row.get(3),
                model: row.get(4),
                capacity_class: row.get(5),
                request_class: row.get(6),
                service_tier: row.get(7),
                request_count: row.get(8),
                refusal_count: row.get(9),
                input_tokens_sum: row.get(10),
                input_tokens_measured: row.get(11),
                cache_write_tokens_sum: row.get(12),
                cache_write_tokens_measured: row.get(13),
                cache_read_tokens_sum: row.get(14),
                cache_read_tokens_measured: row.get(15),
                output_tokens_sum: row.get(16),
                output_tokens_measured: row.get(17),
                delivered_output_tokens_sum: row.get(18),
                delivered_output_tokens_measured: row.get(19),
                cache_write_5m_tokens_sum: row.get(20),
                cache_write_5m_tokens_measured: row.get(21),
                cache_write_1h_tokens_sum: row.get(22),
                cache_write_1h_tokens_measured: row.get(23),
                settled_cost_micros_sum: row.get(24),
                settled_cost_micros_measured: row.get(25),
                list_cost_micros_sum: row.get(26),
                list_cost_micros_measured: row.get(27),
            })
            .collect();
        Ok(RequestClassRead::from_rows(rows, pin))
    }

    /// The fold rows of one organization-day at each grain.
    pub async fn rollup_grain_counts(
        &mut self,
        organization_id: &str,
        bucket_date: &str,
    ) -> Result<GrainCounts, StoreError> {
        require_uuid("organization", organization_id)?;
        day_bounds_us(bucket_date)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_one(
                "SELECT count(*) FILTER (WHERE grain_mask = 3),
                        count(*) FILTER (WHERE grain_mask = 1),
                        count(*) FILTER (WHERE grain_mask = 0)
                   FROM hv_inference.request_class_daily
                  WHERE organization_id = $1::text::uuid AND bucket_date = $2::text::date",
                &[&organization_id, &bucket_date],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(GrainCounts {
            organization: row.get(0),
            team: row.get(1),
            user: row.get(2),
        })
    }

    /// Record one request, and its introspection verdict when it asked the
    /// socket, in one transaction scoped to the record's organization (an
    /// empty `app.current_org` for a record with none): both land, or
    /// neither (0005).
    pub async fn insert_request(
        &mut self,
        request: &RequestRow,
        verdict: Option<&IntrospectionVerdictRow>,
        admission: Option<&AdmissionRow>,
    ) -> Result<(), StoreError> {
        self.write_request(request, verdict, admission, false).await
    }

    /// Claim an existing listener admission without replacing its identity or verdict.
    /// A missing or already claimed admission is refused. The live index and
    /// terminal digest check apply in the same transaction as this transition.
    pub async fn claim_admitted_request(&mut self, request: &RequestRow) -> Result<(), StoreError> {
        self.write_request(request, None, None, true).await
    }

    async fn write_request(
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
            .scoped_transaction(request.organization_id.as_deref())
            .await?;
        if claim_admitted {
            if !request.is_live_claim() {
                return Err(StoreError::Refused(Refusal::NotFound));
            }
            let changed = tx.execute(
                "UPDATE hv_inference.requests SET outcome = NULL
                 WHERE request_id = $1::text::uuid AND organization_id IS NOT DISTINCT FROM $2::text::uuid
                   AND operation_id = $3::text::uuid AND payload_digest = $4
                   AND principal_id = $5 AND outcome = 'admitted' AND route = 'served'",
                &[&request.request_id, &request.organization_id, &request.operation_id,
                  &request.payload_digest, &request.principal_id],
            ).await.map_err(map_err)?;
            if changed != 1 {
                return Err(StoreError::Refused(Refusal::NotFound));
            }
        } else {
            insert_row(&tx, "hv_inference.requests", &request.columns()).await?;
        }
        // The partial unique index arbitrates concurrent claims before the
        // terminal digest check. A mismatch rolls this transaction back.
        if request.is_live_claim() {
            let conflict: bool = tx
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM hv_inference.requests
                 WHERE organization_id IS NOT DISTINCT FROM $1::text::uuid
                   AND operation_id = $2::text::uuid AND request_id <> $3::text::uuid
                   AND route = 'served' AND outcome = 'terminal' AND payload_digest <> $4)",
                    &[
                        &request.organization_id,
                        &request.operation_id,
                        &request.request_id,
                        &request.payload_digest,
                    ],
                )
                .await
                .map_err(map_err)?
                .get(0);
            if conflict {
                return Err(StoreError::Refused(Refusal::OperationConflict));
            }
        }
        if let Some(verdict) = verdict {
            insert_row(
                &tx,
                "hv_inference.introspection_verdicts",
                &verdict.columns(),
            )
            .await?;
        }
        if let Some(admission) = admission {
            insert_row(&tx, "hv_inference.admissions", &admission.columns()).await?;
        }
        tx.commit().await.map_err(map_err)?;
        Ok(())
    }

    /// Update only an existing request's route, refusal and capacity projection.
    /// Identity, custody outcome and introspection evidence remain unchanged.
    /// A missing request in this organization is refused as `NotFound`.
    pub async fn update_request_projection(
        &mut self,
        request: &RequestRow,
    ) -> Result<(), StoreError> {
        request.validate()?;
        let tx = self
            .scoped_transaction(request.organization_id.as_deref())
            .await?;
        let changed = tx.execute(
            "UPDATE hv_inference.requests SET route = $1, refusal = $2,
             capacity_cause = $3, capacity_scope = $4
             WHERE request_id = $5::text::uuid AND organization_id IS NOT DISTINCT FROM $6::text::uuid",
            &[&request.route, &request.refusal, &request.capacity_cause,
              &request.capacity_scope, &request.request_id, &request.organization_id],
        ).await.map_err(map_err)?;
        if changed != 1 {
            return Err(StoreError::Refused(Refusal::NotFound));
        }
        tx.commit().await.map_err(map_err)
    }

    /// Release one request's custody after a known terminal outcome.
    pub async fn finish_native_claim(
        &mut self,
        organization_id: Option<&str>,
        request_id: &str,
    ) -> Result<(), StoreError> {
        let tx = self.scoped_transaction(organization_id).await?;
        tx.execute(
            "UPDATE hv_inference.requests SET outcome = 'terminal'
             WHERE request_id = $1::text::uuid AND outcome IS NULL",
            &[&request_id],
        )
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)
    }

    /// One request's admission row, when the per-person cap decided it.
    pub async fn admission(
        &mut self,
        organization_id: &str,
        request_id: &str,
    ) -> Result<Option<AdmissionRow>, StoreError> {
        require_uuid("request", request_id)?;
        let tx = self.scoped_transaction(Some(organization_id)).await?;
        let row = tx
            .query_opt(
                "SELECT request_id::text, organization_id::text, principal_id,
                        in_flight_before, cap, cap_source, verdict, cause, scope, detail,
                        retry_after_ms, budget_domain, reserved_micros, burn_before_micros,
                        operation_id::text, catalog_revision
                   FROM hv_inference.admissions
                  WHERE request_id = $1::text::uuid",
                &[&request_id],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(row.map(|row| AdmissionRow {
            request_id: row.get(0),
            organization_id: row.get(1),
            principal_id: row.get(2),
            in_flight_before: row.get(3),
            cap: row.get(4),
            cap_source: row.get(5),
            verdict: row.get(6),
            cause: row.get(7),
            scope: row.get(8),
            detail: row.get(9),
            retry_after_ms: row.get(10),
            budget_domain: row.get(11),
            reserved_micros: row.get(12),
            burn_before_micros: row.get(13),
            operation_id: row.get(14),
            catalog_revision: row.get(15),
        }))
    }

    /// One request record of `organization_id` (`None`: a record refused
    /// before any organization was known). The query filters the nullable
    /// organization explicitly, independently of row-level security.
    pub async fn request(
        &mut self,
        organization_id: Option<&str>,
        request_id: &str,
    ) -> Result<Option<RequestRow>, StoreError> {
        require_uuid("request", request_id)?;
        let tx = self.scoped_transaction(organization_id).await?;
        let row = tx
            .query_opt(
                "SELECT request_id::text, operation_id::text,
                        (extract(epoch FROM received_at) * 1000000)::bigint,
                        ingress, route, refusal, principal_kind, principal_id,
                        organization_id::text, machine_id, session_method, key_thumbprint,
                        actor_kind, actor_id, role, lane, attribution, settings_revision,
                        capacity_cause, capacity_scope, payload_digest, request_class, catalog_revision, outcome,
                        dispatch_billing
                   FROM hv_inference.requests
                  WHERE request_id = $1::text::uuid
                    AND organization_id IS NOT DISTINCT FROM $2::text::uuid",
                &[&request_id, &organization_id],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(row.map(|row| RequestRow {
            request_id: row.get(0),
            operation_id: row.get(1),
            received_at_us: row.get(2),
            ingress: row.get(3),
            route: row.get(4),
            refusal: row.get(5),
            principal_kind: row.get(6),
            principal_id: row.get(7),
            organization_id: row.get(8),
            machine_id: row.get(9),
            session_method: row.get(10),
            key_thumbprint: row.get(11),
            actor_kind: row.get(12),
            actor_id: row.get(13),
            role: row.get(14),
            lane: row.get(15),
            attribution: row.get(16),
            settings_revision: row.get(17),
            capacity_cause: row.get(18),
            capacity_scope: row.get(19),
            payload_digest: row.get(20),
            request_class: row.get(21),
            catalog_revision: row.get(22),
            outcome: row.get(23),
            dispatch_billing: row.get(24),
        }))
    }

    /// The request ids one operation of `organization_id` was recorded
    /// under, oldest first: one per attempt.
    pub async fn request_ids_for_operation(
        &mut self,
        organization_id: Option<&str>,
        operation_id: &str,
    ) -> Result<Vec<String>, StoreError> {
        require_uuid("operation", operation_id)?;
        let tx = self.scoped_transaction(organization_id).await?;
        let rows = tx
            .query(
                "SELECT request_id::text FROM hv_inference.requests
                  WHERE operation_id = $1::text::uuid
                  ORDER BY received_at, request_id",
                &[&operation_id],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(rows.iter().map(|row| row.get(0)).collect())
    }

    /// One request's introspection verdict, when it asked the socket.
    pub async fn introspection_verdict(
        &mut self,
        organization_id: Option<&str>,
        request_id: &str,
    ) -> Result<Option<IntrospectionVerdictRow>, StoreError> {
        require_uuid("request", request_id)?;
        let tx = self.scoped_transaction(organization_id).await?;
        let row = tx
            .query_opt(
                "SELECT request_id::text, organization_id::text, verdict, answered_ms
                   FROM hv_inference.introspection_verdicts
                  WHERE request_id = $1::text::uuid",
                &[&request_id],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(row.map(|row| IntrospectionVerdictRow {
            request_id: row.get(0),
            organization_id: row.get(1),
            verdict: row.get(2),
            answered_ms: row.get(3),
        }))
    }

    /// The store's introspected catalogue: each `hv_inference` table's columns
    /// (`information_schema.columns`), primary key and unique constraints
    /// (`table_constraints` + `key_column_usage`), indexes that back no
    /// constraint (`pg_index`; a unique one counts as a key) and named
    /// CHECKs (`pg_constraint`).
    pub async fn catalogue(&self) -> Result<Catalogue, StoreError> {
        let mut catalogue = Catalogue::default();
        let tables = self
            .client
            .query(
                "SELECT table_name::text FROM information_schema.tables
                  WHERE table_schema = 'hv_inference' ORDER BY table_name",
                &[],
            )
            .await
            .map_err(map_err)?;
        for table in tables {
            let name: String = table.get(0);
            let mut shape = TableShape::default();
            for row in self
                .client
                .query(
                    "SELECT column_name::text, data_type::text, is_nullable::text
                       FROM information_schema.columns
                      WHERE table_schema = 'hv_inference' AND table_name = $1
                      ORDER BY ordinal_position",
                    &[&name],
                )
                .await
                .map_err(map_err)?
            {
                shape.columns.push(ColumnShape {
                    name: row.get(0),
                    physical_type: row.get(1),
                    nullable: row.get::<_, String>(2) == "YES",
                });
            }
            let mut keys: Vec<(String, String, Vec<String>)> = Vec::new();
            for row in self
                .client
                .query(
                    "SELECT tc.constraint_type::text, tc.constraint_name::text, kcu.column_name::text
                       FROM information_schema.table_constraints tc
                       JOIN information_schema.key_column_usage kcu
                         ON kcu.constraint_schema = tc.constraint_schema
                        AND kcu.constraint_name = tc.constraint_name
                        AND kcu.table_name = tc.table_name
                      WHERE tc.table_schema = 'hv_inference' AND tc.table_name = $1
                        AND tc.constraint_type IN ('PRIMARY KEY', 'UNIQUE')
                      ORDER BY tc.constraint_name, kcu.ordinal_position",
                    &[&name],
                )
                .await
                .map_err(map_err)?
            {
                let (kind, constraint, column): (String, String, String) =
                    (row.get(0), row.get(1), row.get(2));
                let continues = keys.last().is_some_and(|(_, last, _)| *last == constraint);
                match keys.last_mut() {
                    Some((_, _, columns)) if continues => columns.push(column),
                    _ => keys.push((kind, constraint, vec![column])),
                }
            }
            for (kind, _, columns) in keys {
                if kind == "PRIMARY KEY" {
                    shape.primary_key = columns;
                } else {
                    shape.uniques.insert(columns);
                }
            }
            // Indexes that back no constraint, by name: a unique one is a key
            // (as SQLite's unique index stands in for a constraint).
            let mut indexes: std::collections::BTreeMap<String, (bool, Vec<String>)> =
                std::collections::BTreeMap::new();
            for row in self
                .client
                .query(
                    "SELECT ic.relname::text, a.attname::text, i.indisunique
                       FROM pg_index i
                       JOIN pg_class ic ON ic.oid = i.indexrelid
                       JOIN pg_class t ON t.oid = i.indrelid
                       JOIN pg_namespace n ON n.oid = t.relnamespace
                       CROSS JOIN LATERAL unnest(i.indkey::int2[]) WITH ORDINALITY AS k(attnum, ord)
                       JOIN pg_attribute a ON a.attrelid = t.oid AND a.attnum = k.attnum
                      WHERE n.nspname = 'hv_inference' AND t.relname = $1
                        AND NOT EXISTS (SELECT 1 FROM pg_constraint c WHERE c.conindid = i.indexrelid)
                      ORDER BY ic.relname, k.ord",
                    &[&name],
                )
                .await
                .map_err(map_err)?
            {
                let entry = indexes
                    .entry(row.get::<_, String>(0))
                    .or_insert_with(|| (row.get::<_, bool>(2), Vec::new()));
                entry.1.push(row.get(1));
            }
            for (index, (unique, columns)) in indexes {
                if unique {
                    shape.uniques.insert(columns);
                } else {
                    shape.indexes.insert(index, columns);
                }
            }
            for row in self
                .client
                .query(
                    "SELECT c.conname::text
                       FROM pg_constraint c
                       JOIN pg_class t ON t.oid = c.conrelid
                       JOIN pg_namespace n ON n.oid = t.relnamespace
                      WHERE n.nspname = 'hv_inference' AND t.relname = $1 AND c.contype = 'c'",
                    &[&name],
                )
                .await
                .map_err(map_err)?
            {
                shape.checks.insert(row.get(0));
            }
            catalogue.tables.insert(name, shape);
        }
        Ok(catalogue)
    }

    /// A transaction under `organization_id`'s row-level security, or under
    /// none (an empty `app.current_org`) for a record with no organization.
    async fn scoped_transaction(
        &mut self,
        organization_id: Option<&str>,
    ) -> Result<tokio_postgres::Transaction<'_>, StoreError> {
        if let Some(organization_id) = organization_id {
            require_uuid("organization", organization_id)?;
        }
        self.org_transaction(organization_id.unwrap_or("")).await
    }

    async fn org_transaction(
        &mut self,
        organization_id: &str,
    ) -> Result<tokio_postgres::Transaction<'_>, StoreError> {
        let tx = self.client.transaction().await.map_err(map_err)?;
        tx.execute(
            "SELECT set_config('app.current_org', $1, true)",
            &[&organization_id],
        )
        .await
        .map_err(map_err)?;
        Ok(tx)
    }
}

/// Write `facts`, all of `organization_id`, inside the caller's transaction,
/// which has set `app.current_org` to it: the organization's cursor row,
/// keyed since 0013 by `scope_key` (the organization's canonical lower-case
/// uuid as text; the table's scope check and its row-security policy refuse
/// any other spelling), is taken `FOR UPDATE`, its `n` facts get `next_seq .. next_seq + n - 1`, and
/// `next_seq + n` is written back in the same transaction (0004). The one
/// fact writer of this adapter: [`PgStore::insert_facts`] and the team
/// budget's settlement (team wave PR 6) both write through it.
async fn insert_facts_in(
    tx: &tokio_postgres::Transaction<'_>,
    organization_id: &str,
    facts: &[FactRow],
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO hv_inference.fact_seq_cursors (scope_key, next_seq)
         VALUES ($1::text, 1) ON CONFLICT (scope_key) DO NOTHING",
        &[&organization_id],
    )
    .await
    .map_err(map_err)?;
    let next_seq: i64 = tx
        .query_one(
            "SELECT next_seq FROM hv_inference.fact_seq_cursors
              WHERE scope_key = $1::text
              FOR UPDATE",
            &[&organization_id],
        )
        .await
        .map_err(map_err)?
        .get(0);
    let count = i64::try_from(facts.len())
        .map_err(|_| StoreError::InvalidInput("too many facts in one batch".to_owned()))?;
    tx.execute(
        "UPDATE hv_inference.fact_seq_cursors SET next_seq = $2
          WHERE scope_key = $1::text",
        &[&organization_id, &(next_seq + count)],
    )
    .await
    .map_err(map_err)?;
    for (offset, fact) in (0_i64..).zip(facts) {
        let fact_seq = next_seq + offset;
        let columns = fact.columns();
        let sql = fact_insert_sql(&columns)?;
        let owned: Vec<Box<dyn ToSql + Sync + Send + '_>> =
            columns.iter().map(|(_, value)| boxed(*value)).collect();
        let mut params: Vec<&(dyn ToSql + Sync)> = owned
            .iter()
            .map(|value| &**value as &(dyn ToSql + Sync))
            .collect();
        params.push(&fact_seq);
        tx.execute(sql.as_str(), &params).await.map_err(map_err)?;
    }
    Ok(())
}

async fn read_journal<C: tokio_postgres::GenericClient>(
    client: &C,
) -> Result<Vec<JournalRow>, StoreError> {
    let exists: bool = client
        .query_one(
            "SELECT to_regclass('hv_inference.schema_migrations') IS NOT NULL",
            &[],
        )
        .await
        .map_err(map_err)?
        .get(0);
    if !exists {
        return Ok(Vec::new());
    }
    let rows = client
        .query(
            "SELECT version, applied_ms, sha256 FROM hv_inference.schema_migrations ORDER BY version",
            &[],
        )
        .await
        .map_err(map_err)?;
    Ok(rows
        .iter()
        .map(|row| JournalRow {
            version: u64::try_from(row.get::<_, i64>(0)).unwrap_or_default(),
            applied_ms: row.get(1),
            sha256: row.get(2),
        })
        .collect())
}

/// Insert one row of `columns` into `table`, inside the caller's transaction.
async fn insert_row(
    tx: &tokio_postgres::Transaction<'_>,
    table: &str,
    columns: &[(&'static str, Value<'_>)],
) -> Result<(), StoreError> {
    let sql = insert_sql(Dialect::Postgres, table, columns)?;
    let owned: Vec<Box<dyn ToSql + Sync + Send + '_>> =
        columns.iter().map(|(_, value)| boxed(*value)).collect();
    let params: Vec<&(dyn ToSql + Sync)> = owned
        .iter()
        .map(|value| &**value as &(dyn ToSql + Sync))
        .collect();
    tx.execute(sql.as_str(), &params).await.map_err(map_err)?;
    Ok(())
}

/// The placeholder for parameter `index`, cast so the bound Rust type is
/// text, bigint, integer, smallint or boolean whatever the column's type.
#[cfg(test)]
fn placeholder(index: usize, value: &Value<'_>) -> String {
    match value {
        Value::Uuid(_) => format!("${index}::text::uuid"),
        Value::Timestamp(_) => {
            format!("timestamptz 'epoch' + ${index}::bigint * interval '1 microsecond'")
        }
        Value::Int16(_) => format!("${index}::smallint"),
        Value::Int32(_) => format!("${index}::integer"),
        Value::Int64(_) => format!("${index}::bigint"),
        Value::Text(_) => format!("${index}::text"),
        Value::Bool(_) => format!("${index}::boolean"),
    }
}

fn boxed<'a>(value: Value<'a>) -> Box<dyn ToSql + Sync + Send + 'a> {
    match value {
        Value::Uuid(text) | Value::Text(text) => Box::new(text),
        Value::Timestamp(micros) => Box::new(micros),
        Value::Int16(n) => Box::new(n),
        Value::Int32(n) => Box::new(n),
        Value::Int64(n) => Box::new(n),
        Value::Bool(b) => Box::new(b),
    }
}

/// A refusal by the constraint that refused; anything else is a backend
/// failure. A key is reported by its columns, as SQLite reports it.
fn map_err(error: tokio_postgres::Error) -> StoreError {
    if let Some(db) = error.as_db_error() {
        let code = db.code();
        if *code == SqlState::CHECK_VIOLATION {
            return StoreError::Refused(Refusal::Check(
                db.constraint().unwrap_or_default().to_owned(),
            ));
        }
        if *code == SqlState::NOT_NULL_VIOLATION {
            return StoreError::Refused(Refusal::NotNull(
                db.column().unwrap_or_default().to_owned(),
            ));
        }
        if *code == SqlState::UNIQUE_VIOLATION {
            let table = db.table().unwrap_or_default();
            let constraint = db.constraint().unwrap_or_default();
            if table == "requests"
                && matches!(
                    constraint,
                    "requests_live_operation_key" | "requests_live_local_operation_key"
                )
            {
                return StoreError::Refused(Refusal::OperationInCustody);
            }
            return StoreError::Refused(match key_columns(table, constraint) {
                Some(columns) => Refusal::Unique(columns),
                None => Refusal::Other(format!("unique {constraint} on {table}")),
            });
        }
        return StoreError::Backend(format!("{}: {}", code.code(), db.message()));
    }
    StoreError::Backend(error.to_string())
}

fn fact_insert_sql(columns: &[(&str, Value<'_>)]) -> Result<String, StoreError> {
    let mut statement_columns = columns.to_vec();
    statement_columns.push(("fact_seq", Value::Int64(None)));
    insert_sql(
        Dialect::Postgres,
        "hv_inference.usage_facts",
        &statement_columns,
    )
}

#[cfg(test)]
mod sql_identifier_tests {
    use super::*;
    use std::collections::BTreeSet;

    fn previous_insert(table: &str, columns: &[(&str, Value<'_>)]) -> String {
        let names: Vec<_> = columns.iter().map(|(name, _)| *name).collect();
        let placeholders = columns
            .iter()
            .enumerate()
            .map(|(i, (_, value))| placeholder(i + 1, value))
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

        previous_columns.push(("fact_seq", Value::Int64(None)));
        let actual = fact_insert_sql(&columns).unwrap();
        assert_eq!(
            actual.replace('"', ""),
            previous_insert("hv_inference.usage_facts", &previous_columns)
        );
        assert!(actual.starts_with("INSERT INTO \"hv_inference\".\"usage_facts\" ("));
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
        let actual = insert_sql(Dialect::Postgres, "hv_inference.usage_facts", &columns).unwrap();
        assert_eq!(
            actual.replace('"', ""),
            previous_insert("hv_inference.usage_facts", &columns)
        );
        assert_eq!(actual, "INSERT INTO \"hv_inference\".\"usage_facts\" (\"id\", \"at\", \"small\", \"medium\", \"large\", \"label\", \"flag\") VALUES ($1::text::uuid, timestamptz 'epoch' + $2::bigint * interval '1 microsecond', $3::smallint, $4::integer, $5::bigint, $6::text, $7::boolean)");
    }

    #[test]
    fn refused_identifier_key_set_never_produces_an_executable_insert() {
        let cases = [
            ("table_quote", "hv_inference.bad\"", "id"),
            ("table_empty", "", "id"),
            ("table_uppercase", "hv_inference.Bad", "id"),
            ("column_quote", "hv_inference.usage_facts", "id\""),
            ("column_empty", "hv_inference.usage_facts", ""),
            ("column_digit", "hv_inference.usage_facts", "1id"),
        ];
        let refused: BTreeSet<_> = cases
            .into_iter()
            .filter_map(|(key, table, column)| {
                let result = insert_sql(Dialect::Postgres, table, &[(column, Value::Text(None))]);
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
