//! The team usage read on the owner SQLite store (team wave PR 8): one
//! IMMEDIATE transaction reads the snapshot, lets the caller decide, and
//! writes the read's audit row only when the caller served a document.

use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};

use super::{map_err, SqliteStore};
use crate::store::usage_rows::{
    attribution_members, basis, class_tokens, count, ppm, principal, request_class, route, usage,
    QuotaObservationRow, SnapshotRequest, UsageReadRow, FACTS_PIN, PERIOD_PIN, QUOTA_PAIRS_PIN,
    REQUESTS_PIN,
};
use crate::store::StoreError;
use crate::usage::allocation::{MeterReading, SubscriptionUse};
use crate::usage::{BudgetRecord, FactRecord, QuotaEnds, RequestRecord, UsageSnapshot};

fn pin(limit: usize) -> i64 {
    i64::try_from(limit + 1).unwrap_or(i64::MAX)
}

/// The requests received in the window, oldest first.
const READ_REQUESTS: &str = "SELECT request_id, operation_id, received_at, route, principal_kind,
       principal_id, attribution
  FROM hv_inference_requests
 WHERE organization_id = ?1 AND received_at >= ?2 AND received_at < ?3
 ORDER BY received_at, request_id
 LIMIT ?4";

/// The window's facts at or below the watermark: those of the window's
/// requests, and those of the window that name no stored request.
const READ_FACTS: &str = "SELECT f.fact_seq, f.request_id, f.commission, f.occurred_at, f.basis,
       f.pool, f.turn_key, f.request_class, coalesce(f.served_model, f.model),
       f.input_tokens, f.output_tokens, f.cache_read_tokens, f.cache_write_tokens,
       f.native_reasoning_tokens,
       CASE WHEN f.basis = 'overflow_list_price' THEN coalesce(f.list_cost_micros, f.settled_cost_micros) ELSE f.list_cost_micros END,
       f.settled_cost_micros, f.operation_id, f.settlement_coverage, f.capacity_class, coalesce(f.team_id, f.user_id)
  FROM hv_inference_usage_facts f
 WHERE f.organization_id = ?1 AND f.fact_seq <= ?4 AND f.kind IN ('request', 'refusal')
   AND (f.request_id IN
          (SELECT r.request_id FROM hv_inference_requests r
            WHERE r.organization_id = ?1 AND r.received_at >= ?2 AND r.received_at < ?3)
     OR (f.occurred_at >= ?2 AND f.occurred_at < ?3
         AND NOT EXISTS
           (SELECT 1 FROM hv_inference_requests r
             WHERE r.organization_id = ?1 AND r.request_id = f.request_id)))
 ORDER BY f.fact_seq
 LIMIT ?5";

/// The latest reading at or before each end of the window, per pool and
/// meter observed before the window's end.
const READ_QUOTA_ENDS: &str = "SELECT q.pool, q.kind,
       (SELECT a.utilisation_ppm FROM hv_inference_quota_observations a
         WHERE a.organization_id = ?1 AND a.pool = q.pool AND a.kind = q.kind
           AND a.observed_at <= ?2
         ORDER BY a.observed_at DESC LIMIT 1),
       (SELECT a.utilisation_ppm FROM hv_inference_quota_observations a
         WHERE a.organization_id = ?1 AND a.pool = q.pool AND a.kind = q.kind
           AND a.observed_at < ?3
         ORDER BY a.observed_at DESC LIMIT 1)
  FROM (SELECT DISTINCT pool, kind FROM hv_inference_quota_observations
         WHERE organization_id = ?1 AND observed_at < ?3) q
 ORDER BY q.pool, q.kind
 LIMIT ?4";

/// The fee period's served subscription facts, with the stamped person.
const READ_PERIOD_USES: &str =
    "SELECT r.principal_kind, r.principal_id, f.occurred_at, f.input_tokens,
       f.cache_read_tokens, f.cache_write_tokens, f.output_tokens, f.pool
  FROM hv_inference_usage_facts f
  JOIN hv_inference_requests r
    ON r.request_id = f.request_id AND r.organization_id = f.organization_id
 WHERE f.organization_id = ?1 AND f.basis = 'subscription' AND f.kind = 'request'
   AND f.fact_seq <= ?4 AND f.occurred_at >= ?2 AND f.occurred_at < ?3
 ORDER BY f.fact_seq
 LIMIT ?5";

/// The allocation meter's readings over the fee period.
const READ_METER: &str = "SELECT observed_at, utilisation_ppm FROM hv_inference_quota_observations
 WHERE organization_id = ?1 AND pool = ?2 AND kind = ?3
   AND observed_at >= ?4 AND observed_at <= ?5
 ORDER BY observed_at
 LIMIT ?6";

/// PR 6's burn row for the day.
const READ_BUDGET: &str =
    "SELECT pool, kind, utc_day, amount_micros, burn_micros, burn_known_micros, held_micros
  FROM hv_inference_team_budget_burn
 WHERE organization_id = ?1 AND utc_day = ?2
 ORDER BY pool, kind
 LIMIT 1";

/// The settings revision hv-inferenced last applied (PR 6).
const READ_SETTINGS_REVISION: &str = "SELECT max(settings_revision)
  FROM hv_inference_policy_applications
 WHERE organization_id = ?1 AND applied_at IS NOT NULL";

const INSERT_USAGE_READ: &str = "INSERT INTO hv_inference_usage_reads
  (read_id, read_at, reader_principal_id, organization_id, role, window_from, window_to,
   commission, facts_through)
  VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)";

const INSERT_QUOTA_OBSERVATION: &str = "INSERT INTO hv_inference_quota_observations
  (organization_id, pool, kind, observed_at, utilisation_ppm, source)
  VALUES (?1, ?2, ?3, ?4, ?5, ?6)";

fn snapshot(tx: &Transaction<'_>, request: &SnapshotRequest) -> Result<UsageSnapshot, StoreError> {
    let org = request.organization_id.as_str();
    let facts_through: i64 = tx
        .query_row(
            "SELECT coalesce(max(fact_seq), 0) FROM hv_inference_usage_facts WHERE organization_id = ?1",
            params![org],
            |row| row.get(0),
        )
        .map_err(map_err)?;
    let last_served: Option<i64> = tx
        .query_row(
            "SELECT max(facts_through) FROM hv_inference_usage_reads WHERE organization_id = ?1",
            params![org],
            |row| row.get(0),
        )
        .map_err(map_err)?;
    let settings_revision: Option<i64> = tx
        .query_row(READ_SETTINGS_REVISION, params![org], |row| row.get(0))
        .map_err(map_err)?;

    let mut requests = Vec::new();
    {
        let mut statement = tx.prepare(READ_REQUESTS).map_err(map_err)?;
        let mut rows = statement
            .query(params![
                org,
                request.from_us,
                request.to_us,
                pin(REQUESTS_PIN)
            ])
            .map_err(map_err)?;
        while let Some(row) = rows.next().map_err(map_err)? {
            let route_text: String = row.get(3).map_err(map_err)?;
            let Some(route) = route(&route_text) else {
                continue;
            };
            let kind: Option<String> = row.get(4).map_err(map_err)?;
            let id: Option<String> = row.get(5).map_err(map_err)?;
            let attribution: Option<String> = row.get(6).map_err(map_err)?;
            let (commission, turn_key) = attribution_members(attribution.as_deref());
            requests.push(RequestRecord {
                request_id: row.get(0).map_err(map_err)?,
                operation_id: row.get(1).map_err(map_err)?,
                received_at_us: row.get(2).map_err(map_err)?,
                route,
                principal: principal(kind.as_deref(), id.as_deref(), org),
                commission,
                turn_key,
            });
        }
    }
    let requests_over_pin = requests.len() > REQUESTS_PIN;

    let mut facts = Vec::new();
    {
        let mut statement = tx.prepare(READ_FACTS).map_err(map_err)?;
        let mut rows = statement
            .query(params![
                org,
                request.from_us,
                request.to_us,
                facts_through,
                pin(FACTS_PIN)
            ])
            .map_err(map_err)?;
        while let Some(row) = rows.next().map_err(map_err)? {
            let basis_text: Option<String> = row.get(4).map_err(map_err)?;
            let class_text: Option<String> = row.get(7).map_err(map_err)?;
            facts.push(FactRecord {
                fact_seq: count(row.get(0).map_err(map_err)?).unwrap_or(0),
                request_id: row.get(1).map_err(map_err)?,
                operation_id: row.get(16).map_err(map_err)?,
                settlement: crate::store::usage_rows::settlement(
                    row.get::<_, Option<String>>(17)
                        .map_err(map_err)?
                        .as_deref(),
                ),
                commission: row.get(2).map_err(map_err)?,
                occurred_at_us: row.get(3).map_err(map_err)?,
                basis: basis(basis_text.as_deref()),
                capacity_basis: row.get::<_, Option<String>>(18).map_err(map_err)?.and_then(
                    |value| serde_json::from_value(serde_json::Value::String(value)).ok(),
                ),
                holder: row
                    .get::<_, Option<String>>(19)
                    .map_err(map_err)?
                    .and_then(|value| hv_contracts::ident::Id::new(&value).ok()),
                pool: row.get(5).map_err(map_err)?,
                turn_key: row.get(6).map_err(map_err)?,
                request_class: request_class(class_text.as_deref()),
                model: row.get(8).map_err(map_err)?,
                tokens: usage(
                    row.get(9).map_err(map_err)?,
                    row.get(10).map_err(map_err)?,
                    row.get(11).map_err(map_err)?,
                    row.get(12).map_err(map_err)?,
                    row.get(13).map_err(map_err)?,
                ),
                list_micros: row.get(14).map_err(map_err)?,
                settled_micros: row.get(15).map_err(map_err)?,
            });
        }
    }
    let facts_over_pin = facts.len() > FACTS_PIN;

    let mut quota = Vec::new();
    {
        let mut statement = tx.prepare(READ_QUOTA_ENDS).map_err(map_err)?;
        let mut rows = statement
            .query(params![
                org,
                request.from_us,
                request.to_us,
                i64::try_from(QUOTA_PAIRS_PIN).unwrap_or(i64::MAX)
            ])
            .map_err(map_err)?;
        while let Some(row) = rows.next().map_err(map_err)? {
            quota.push(QuotaEnds {
                pool: row.get(0).map_err(map_err)?,
                kind: row.get(1).map_err(map_err)?,
                at_from_ppm: ppm(row.get(2).map_err(map_err)?),
                at_to_ppm: ppm(row.get(3).map_err(map_err)?),
            });
        }
    }

    let budget = tx
        .query_row(READ_BUDGET, params![org, request.budget_day], |row| {
            Ok(BudgetRecord {
                pool: row.get(0)?,
                kind: row.get(1)?,
                utc_day: row.get(2)?,
                amount_micros: row.get(3)?,
                burn_micros: row.get(4)?,
                settled_micros: row.get(5)?,
                held_micros: row.get(6)?,
            })
        })
        .optional()
        .map_err(map_err)?;

    let mut period_uses = Vec::new();
    let mut meter_readings = Vec::new();
    let mut allocation_incomplete = false;
    if let Some((period_from, period_to)) = request.period {
        let mut pools = std::collections::BTreeSet::new();
        {
            let mut statement = tx.prepare(READ_PERIOD_USES).map_err(map_err)?;
            let mut rows = statement
                .query(params![
                    org,
                    period_from,
                    period_to,
                    facts_through,
                    pin(PERIOD_PIN)
                ])
                .map_err(map_err)?;
            while let Some(row) = rows.next().map_err(map_err)? {
                let kind: Option<String> = row.get(0).map_err(map_err)?;
                let id: Option<String> = row.get(1).map_err(map_err)?;
                let pool: Option<String> = row.get(7).map_err(map_err)?;
                let Some(person) = principal(kind.as_deref(), id.as_deref(), org) else {
                    allocation_incomplete = true;
                    continue;
                };
                pools.insert(pool);
                period_uses.push(SubscriptionUse {
                    principal: person,
                    occurred_at_us: row.get(2).map_err(map_err)?,
                    tokens: class_tokens(
                        row.get(3).map_err(map_err)?,
                        row.get(4).map_err(map_err)?,
                        row.get(5).map_err(map_err)?,
                        row.get(6).map_err(map_err)?,
                    ),
                });
            }
        }
        allocation_incomplete |= period_uses.len() > PERIOD_PIN || pools.len() > 1;
        if let Some(Some(pool)) = pools.iter().next().filter(|_| pools.len() == 1) {
            let mut statement = tx.prepare(READ_METER).map_err(map_err)?;
            let mut rows = statement
                .query(params![
                    org,
                    pool,
                    request.allocation_meter,
                    period_from,
                    period_to,
                    pin(PERIOD_PIN)
                ])
                .map_err(map_err)?;
            while let Some(row) = rows.next().map_err(map_err)? {
                meter_readings.push(MeterReading {
                    observed_at_us: row.get(0).map_err(map_err)?,
                    utilisation_ppm: ppm(row.get(1).map_err(map_err)?),
                });
            }
            allocation_incomplete |= meter_readings.len() > PERIOD_PIN;
        } else if !pools.is_empty() {
            // A use with no pool, or uses of more than one pool: no one meter
            // measures them.
            allocation_incomplete = true;
        }
    }

    Ok(UsageSnapshot {
        facts_through: count(Some(facts_through)).unwrap_or(0),
        last_served: count(last_served),
        settings_revision: count(settings_revision),
        requests,
        facts,
        quota,
        budget,
        meter_readings,
        period_uses,
        requests_over_pin: requests_over_pin || facts_over_pin,
        allocation_incomplete,
    })
}

fn insert_usage_read(tx: &Transaction<'_>, row: &UsageReadRow) -> Result<(), StoreError> {
    row.validate()?;
    tx.execute(
        INSERT_USAGE_READ,
        params![
            row.read_id,
            row.read_at_us,
            row.reader_principal_id,
            row.organization_id,
            row.role,
            row.window_from_us,
            row.window_to_us,
            row.commission,
            i64::try_from(row.facts_through).unwrap_or(i64::MAX)
        ],
    )
    .map_err(map_err)?;
    Ok(())
}

impl SqliteStore {
    /// Serve one team usage read: in one IMMEDIATE transaction, read the
    /// snapshot `request` names, let `decide` answer it, and write the read's
    /// audit row when `decide` served a document. A refused read writes
    /// nothing.
    pub fn serve_team_usage<T, E>(
        &mut self,
        request: &SnapshotRequest,
        decide: impl FnOnce(&UsageSnapshot) -> Result<(T, UsageReadRow), E>,
    ) -> Result<Result<T, E>, StoreError> {
        request.validate()?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let snapshot = snapshot(&tx, request)?;
        let (answer, row) = match decide(&snapshot) {
            Ok(served) => served,
            Err(refused) => return Ok(Err(refused)),
        };
        insert_usage_read(&tx, &row)?;
        tx.commit().map_err(map_err)?;
        Ok(Ok(answer))
    }

    /// The snapshot alone, read in its own transaction: for tests and the
    /// doctor, never a substitute for [`SqliteStore::serve_team_usage`].
    pub fn team_usage_snapshot(
        &mut self,
        request: &SnapshotRequest,
    ) -> Result<UsageSnapshot, StoreError> {
        request.validate()?;
        let tx = self.conn.transaction().map_err(map_err)?;
        let read = snapshot(&tx, request)?;
        tx.commit().map_err(map_err)?;
        Ok(read)
    }

    /// Record one served read's audit row in its own transaction: what
    /// [`SqliteStore::serve_team_usage`] writes, for a restore drill and the
    /// watermark tests.
    pub fn record_usage_read(&mut self, row: &UsageReadRow) -> Result<(), StoreError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        insert_usage_read(&tx, row)?;
        tx.commit().map_err(map_err)
    }

    /// Record one quota reading.
    pub fn record_quota_observation(
        &mut self,
        row: &QuotaObservationRow,
    ) -> Result<(), StoreError> {
        row.validate()?;
        self.conn
            .execute(
                INSERT_QUOTA_OBSERVATION,
                params![
                    row.organization_id,
                    row.pool,
                    row.kind,
                    row.observed_at_us,
                    row.utilisation_ppm.map(i64::from),
                    row.source
                ],
            )
            .map_err(map_err)?;
        Ok(())
    }

    /// The audit rows of one organization's reads, oldest first:
    /// `(reader_principal_id, role, facts_through)`.
    pub fn usage_reads(
        &self,
        organization_id: &str,
    ) -> Result<Vec<(String, String, u64)>, StoreError> {
        crate::store::require_uuid("organization", organization_id)?;
        let mut statement = self
            .conn
            .prepare(
                "SELECT reader_principal_id, role, facts_through FROM hv_inference_usage_reads
                  WHERE organization_id = ?1 ORDER BY read_at, read_id",
            )
            .map_err(map_err)?;
        let rows = statement
            .query_map(params![organization_id], |row| {
                Ok((row.get(0)?, row.get(1)?, count(row.get(2)?).unwrap_or(0)))
            })
            .map_err(map_err)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_err)
    }
}
