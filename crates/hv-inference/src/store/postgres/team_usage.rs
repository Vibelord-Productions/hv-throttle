//! The team usage read on the PostgreSQL adapter (team wave PR 8): the
//! snapshot under the organization's row-level security, and Throttle's
//! economics ledger read through the read-only role of migration 0008.
//!
//! UNPROVEN IN THIS REPOSITORY'S JOBS until a job runs the `pg-tests` half
//! against a server: it compiles under `--all-features`, and the SQLite
//! adapter's twin is what the route tests exercise.

use std::collections::BTreeMap;

use tokio_postgres::Transaction;

use super::{map_err, PgStore};
use crate::store::usage_rows::{
    attribution_members, basis, class_tokens, count, ppm, principal, request_class, route, usage,
    QuotaObservationRow, SnapshotRequest, UsageReadRow, FACTS_PIN, PERIOD_PIN, QUOTA_PAIRS_PIN,
    REQUESTS_PIN,
};
use crate::store::{require_uuid, StoreError};
use crate::usage::allocation::{
    CalibratedSegment, FeePeriod, MeterReading, SubscriptionUse, ESTIMATOR_VERSION,
};
use crate::usage::{
    BudgetRecord, EconomicsRead, FactRecord, QuotaEnds, RequestRecord, UsageSnapshot,
};

/// The read-only role of migration 0008.
pub const ECONOMICS_READER_ROLE: &str = "hv_inference_economics_reader";

fn pin(limit: usize) -> i64 {
    i64::try_from(limit + 1).unwrap_or(i64::MAX)
}

macro_rules! at {
    ($n:literal) => {
        concat!(
            "(timestamptz 'epoch' + $",
            $n,
            "::bigint * interval '1 microsecond')"
        )
    };
}

macro_rules! us {
    ($column:literal) => {
        concat!("floor(extract(epoch FROM ", $column, ") * 1000000)::bigint")
    };
}

const READ_REQUESTS: &str = concat!(
    "SELECT request_id::text, operation_id::text, ",
    us!("received_at"),
    ", route, principal_kind, principal_id, attribution
  FROM hv_inference.requests
 WHERE organization_id = $1::text::uuid AND received_at >= ",
    at!("2"),
    " AND received_at < ",
    at!("3"),
    "
 ORDER BY received_at, request_id
 LIMIT $4"
);

const READ_FACTS: &str = concat!(
    "SELECT f.fact_seq, f.request_id::text, f.commission, ",
    us!("f.occurred_at"),
    ", f.basis, f.pool, f.turn_key, f.request_class, coalesce(f.served_model, f.model),
       f.input_tokens::bigint, f.output_tokens::bigint, f.cache_read_tokens::bigint,
       f.cache_write_tokens::bigint, f.native_reasoning_tokens::bigint,
       CASE WHEN f.basis = 'overflow_list_price' THEN coalesce(f.list_cost_micros, f.settled_cost_micros) ELSE f.list_cost_micros END::bigint,
       f.settled_cost_micros::bigint, f.operation_id::text, f.settlement_coverage, f.capacity_class, coalesce(f.team_id, f.user_id)::text
  FROM hv_inference.usage_facts f
 WHERE f.organization_id = $1::text::uuid AND f.fact_seq <= $4 AND f.kind IN ('request', 'refusal')
   AND (f.request_id IN
          (SELECT r.request_id FROM hv_inference.requests r
            WHERE r.organization_id = $1::text::uuid AND r.received_at >= ",
    at!("2"),
    " AND r.received_at < ",
    at!("3"),
    ")
     OR (f.occurred_at >= ",
    at!("2"),
    " AND f.occurred_at < ",
    at!("3"),
    "
         AND NOT EXISTS
           (SELECT 1 FROM hv_inference.requests r
             WHERE r.organization_id = $1::text::uuid AND r.request_id = f.request_id)))
 ORDER BY f.fact_seq
 LIMIT $5"
);

const READ_QUOTA_ENDS: &str = concat!(
    "SELECT q.pool, q.kind,
       (SELECT a.utilisation_ppm::bigint FROM hv_inference.quota_observations a
         WHERE a.organization_id = $1::text::uuid AND a.pool = q.pool AND a.kind = q.kind
           AND a.observed_at <= ",
    at!("2"),
    "
         ORDER BY a.observed_at DESC LIMIT 1),
       (SELECT a.utilisation_ppm::bigint FROM hv_inference.quota_observations a
         WHERE a.organization_id = $1::text::uuid AND a.pool = q.pool AND a.kind = q.kind
           AND a.observed_at < ",
    at!("3"),
    "
         ORDER BY a.observed_at DESC LIMIT 1)
  FROM (SELECT DISTINCT pool, kind FROM hv_inference.quota_observations
         WHERE organization_id = $1::text::uuid AND observed_at < ",
    at!("3"),
    ") q
 ORDER BY q.pool COLLATE \"C\", q.kind COLLATE \"C\"
 LIMIT $4"
);

const READ_PERIOD_USES: &str = concat!(
    "SELECT r.principal_kind, r.principal_id, ",
    us!("f.occurred_at"),
    ", f.input_tokens::bigint,
       f.cache_read_tokens::bigint, f.cache_write_tokens::bigint, f.output_tokens::bigint, f.pool
  FROM hv_inference.usage_facts f
  JOIN hv_inference.requests r
    ON r.request_id = f.request_id AND r.organization_id = f.organization_id
 WHERE f.organization_id = $1::text::uuid AND f.basis = 'subscription'
   AND f.kind = 'request' AND f.fact_seq <= $4
   AND f.occurred_at >= ",
    at!("2"),
    " AND f.occurred_at < ",
    at!("3"),
    "
 ORDER BY f.fact_seq
 LIMIT $5"
);

const READ_METER: &str = concat!(
    "SELECT ",
    us!("observed_at"),
    ", utilisation_ppm::bigint FROM hv_inference.quota_observations
 WHERE organization_id = $1::text::uuid AND pool = $2 AND kind = $3
   AND observed_at >= ",
    at!("4"),
    " AND observed_at <= ",
    at!("5"),
    "
 ORDER BY observed_at
 LIMIT $6"
);

const READ_BUDGET: &str = "SELECT pool, kind, to_char(utc_day, 'YYYY-MM-DD'),
       amount_micros::bigint, burn_micros::bigint, burn_known_micros::bigint, held_micros::bigint
  FROM hv_inference.team_budget_burn
 WHERE organization_id = $1::text::uuid AND utc_day = $2::text::date
 ORDER BY pool COLLATE \"C\", kind COLLATE \"C\"
 LIMIT 1";

const READ_SETTINGS_REVISION: &str = "SELECT max(settings_revision)::bigint
  FROM hv_inference.policy_applications
 WHERE organization_id = $1::text::uuid AND applied_at IS NOT NULL";

const INSERT_USAGE_READ: &str = concat!(
    "INSERT INTO hv_inference.usage_reads
  (read_id, read_at, reader_principal_id, organization_id, role, window_from, window_to,
   commission, facts_through)
  VALUES ($1::text::uuid, ",
    at!("2"),
    ", $3, $4::text::uuid, $5, ",
    at!("6"),
    ", ",
    at!("7"),
    ", $8, $9)"
);

const INSERT_QUOTA_OBSERVATION: &str = concat!(
    "INSERT INTO hv_inference.quota_observations
  (organization_id, pool, kind, observed_at, utilisation_ppm, source)
  VALUES ($1::text::uuid, $2, $3, ",
    at!("4"),
    ", $5, $6)"
);

/// The service periods that cover the window, with the signed sum of their
/// fee components in micro-dollars, through the read role's views.
const READ_FEE_PERIODS: &str = concat!(
    "SELECT ",
    us!("sp.period_from"),
    ", ",
    us!("sp.period_to"),
    ", sp.currency,
       (SELECT (sum(fc.amount) * 1000000)::bigint
          FROM hv_inference_economics.fee_components fc
         WHERE fc.service_period_id = sp.id AND fc.currency = sp.currency)
  FROM hv_inference_economics.service_periods sp
 WHERE sp.organization_id = $1::text::uuid
   AND sp.period_from <= ",
    at!("2"),
    " AND sp.period_to >= ",
    at!("3"),
    "
 ORDER BY sp.period_from
 LIMIT 2"
);

/// The allocation meter's calibration segments over the period, each with
/// its current results of the interval estimator, through the views.
const READ_SEGMENTS: &str = concat!(
    "SELECT s.id::text, ",
    us!("s.opened_at"),
    ", ",
    us!("s.closed_at"),
    ", r.token_class, r.publication_state, r.estimate::float8, r.lower::float8, r.upper::float8
  FROM hv_inference_economics.segments s
  LEFT JOIN hv_inference_economics.calibration_results r
    ON r.segment_id = s.id AND r.estimator_version = $4 AND r.superseded_by IS NULL
   AND r.window_slot = s.slot
 WHERE s.organization_id = $1::text::uuid AND s.slot = $5 AND s.superseded_by IS NULL
   AND s.opened_at < ",
    at!("3"),
    " AND s.closed_at > ",
    at!("2"),
    "
 ORDER BY s.opened_at, s.id
 LIMIT $6"
);

fn class_index(token_class: &str) -> Option<usize> {
    ["input", "cache_read", "cache_write", "output"]
        .iter()
        .position(|class| *class == token_class)
}

async fn snapshot(
    tx: &Transaction<'_>,
    request: &SnapshotRequest,
) -> Result<UsageSnapshot, StoreError> {
    let org = request.organization_id.as_str();
    let facts_through: i64 = tx
        .query_one(
            "SELECT coalesce(max(fact_seq), 0)::bigint FROM hv_inference.usage_facts
              WHERE organization_id = $1::text::uuid",
            &[&org],
        )
        .await
        .map_err(map_err)?
        .get(0);
    let last_served: Option<i64> = tx
        .query_one(
            "SELECT max(facts_through)::bigint FROM hv_inference.usage_reads
              WHERE organization_id = $1::text::uuid",
            &[&org],
        )
        .await
        .map_err(map_err)?
        .get(0);
    let settings_revision: Option<i64> = tx
        .query_one(READ_SETTINGS_REVISION, &[&org])
        .await
        .map_err(map_err)?
        .get(0);

    let mut requests = Vec::new();
    for row in tx
        .query(
            READ_REQUESTS,
            &[&org, &request.from_us, &request.to_us, &pin(REQUESTS_PIN)],
        )
        .await
        .map_err(map_err)?
    {
        let route_text: String = row.get(3);
        let Some(route) = route(&route_text) else {
            continue;
        };
        let kind: Option<String> = row.get(4);
        let id: Option<String> = row.get(5);
        let attribution: Option<String> = row.get(6);
        let (commission, turn_key) = attribution_members(attribution.as_deref());
        requests.push(RequestRecord {
            request_id: row.get(0),
            operation_id: row.get(1),
            received_at_us: row.get(2),
            route,
            principal: principal(kind.as_deref(), id.as_deref(), org),
            commission,
            turn_key,
        });
    }
    let requests_over_pin = requests.len() > REQUESTS_PIN;

    let mut facts = Vec::new();
    for row in tx
        .query(
            READ_FACTS,
            &[
                &org,
                &request.from_us,
                &request.to_us,
                &facts_through,
                &pin(FACTS_PIN),
            ],
        )
        .await
        .map_err(map_err)?
    {
        let basis_text: Option<String> = row.get(4);
        let class_text: Option<String> = row.get(7);
        facts.push(FactRecord {
            fact_seq: count(Some(row.get::<_, i64>(0))).unwrap_or(0),
            request_id: row.get(1),
            operation_id: row.get(16),
            settlement: crate::store::usage_rows::settlement(
                row.get::<_, Option<String>>(17).as_deref(),
            ),
            commission: row.get(2),
            occurred_at_us: row.get(3),
            basis: basis(basis_text.as_deref()),
            capacity_basis: row
                .get::<_, Option<String>>(18)
                .and_then(|value| serde_json::from_value(serde_json::Value::String(value)).ok()),
            holder: row
                .get::<_, Option<String>>(19)
                .and_then(|value| hv_contracts::ident::Id::new(&value).ok()),
            pool: row.get(5),
            turn_key: row.get(6),
            request_class: request_class(class_text.as_deref()),
            model: row.get(8),
            tokens: usage(
                row.get(9),
                row.get(10),
                row.get(11),
                row.get(12),
                row.get(13),
            ),
            list_micros: row.get(14),
            settled_micros: row.get(15),
        });
    }
    let facts_over_pin = facts.len() > FACTS_PIN;

    let mut quota = Vec::new();
    let pairs_pin = i64::try_from(QUOTA_PAIRS_PIN).unwrap_or(i64::MAX);
    for row in tx
        .query(
            READ_QUOTA_ENDS,
            &[&org, &request.from_us, &request.to_us, &pairs_pin],
        )
        .await
        .map_err(map_err)?
    {
        quota.push(QuotaEnds {
            pool: row.get(0),
            kind: row.get(1),
            at_from_ppm: ppm(row.get(2)),
            at_to_ppm: ppm(row.get(3)),
        });
    }

    let budget = tx
        .query_opt(READ_BUDGET, &[&org, &request.budget_day])
        .await
        .map_err(map_err)?
        .map(|row| BudgetRecord {
            pool: row.get(0),
            kind: row.get(1),
            utc_day: row.get(2),
            amount_micros: row.get(3),
            burn_micros: row.get(4),
            settled_micros: row.get(5),
            held_micros: row.get(6),
        });

    let mut period_uses = Vec::new();
    let mut meter_readings = Vec::new();
    let mut allocation_incomplete = false;
    if let Some((period_from, period_to)) = request.period {
        let mut pools = std::collections::BTreeSet::new();
        for row in tx
            .query(
                READ_PERIOD_USES,
                &[
                    &org,
                    &period_from,
                    &period_to,
                    &facts_through,
                    &pin(PERIOD_PIN),
                ],
            )
            .await
            .map_err(map_err)?
        {
            let kind: Option<String> = row.get(0);
            let id: Option<String> = row.get(1);
            let pool: Option<String> = row.get(7);
            let Some(person) = principal(kind.as_deref(), id.as_deref(), org) else {
                allocation_incomplete = true;
                continue;
            };
            pools.insert(pool);
            period_uses.push(SubscriptionUse {
                principal: person,
                occurred_at_us: row.get(2),
                tokens: class_tokens(row.get(3), row.get(4), row.get(5), row.get(6)),
            });
        }
        allocation_incomplete |= period_uses.len() > PERIOD_PIN || pools.len() > 1;
        if let Some(Some(pool)) = pools.iter().next().filter(|_| pools.len() == 1) {
            for row in tx
                .query(
                    READ_METER,
                    &[
                        &org,
                        pool,
                        &request.allocation_meter,
                        &period_from,
                        &period_to,
                        &pin(PERIOD_PIN),
                    ],
                )
                .await
                .map_err(map_err)?
            {
                meter_readings.push(MeterReading {
                    observed_at_us: row.get(0),
                    utilisation_ppm: ppm(row.get(1)),
                });
            }
            allocation_incomplete |= meter_readings.len() > PERIOD_PIN;
        } else if !pools.is_empty() {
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

impl PgStore {
    /// Serve one team usage read: in one transaction under the
    /// organization's row-level security, read the snapshot, let `decide`
    /// answer it, and write the read's audit row when `decide` served a
    /// document. A refused read writes nothing.
    pub async fn serve_team_usage<T, E>(
        &mut self,
        request: &SnapshotRequest,
        decide: impl FnOnce(&UsageSnapshot) -> Result<(T, UsageReadRow), E>,
    ) -> Result<Result<T, E>, StoreError> {
        request.validate()?;
        let tx = self.org_transaction(&request.organization_id).await?;
        let snapshot = snapshot(&tx, request).await?;
        let (answer, row) = match decide(&snapshot) {
            Ok(served) => served,
            Err(refused) => return Ok(Err(refused)),
        };
        row.validate()?;
        let facts_through = i64::try_from(row.facts_through).unwrap_or(i64::MAX);
        tx.execute(
            INSERT_USAGE_READ,
            &[
                &row.read_id,
                &row.read_at_us,
                &row.reader_principal_id,
                &row.organization_id,
                &row.role,
                &row.window_from_us,
                &row.window_to_us,
                &row.commission,
                &facts_through,
            ],
        )
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(Ok(answer))
    }

    /// Record one quota reading under the organization's row-level security.
    pub async fn record_quota_observation(
        &mut self,
        row: &QuotaObservationRow,
    ) -> Result<(), StoreError> {
        row.validate()?;
        let utilisation = row.utilisation_ppm.map(|ppm| ppm as i32);
        let tx = self.org_transaction(&row.organization_id).await?;
        tx.execute(
            INSERT_QUOTA_OBSERVATION,
            &[
                &row.organization_id,
                &row.pool,
                &row.kind,
                &row.observed_at_us,
                &utilisation,
                &row.source,
            ],
        )
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(())
    }

    /// Read the fee period that covers `[from_us, to_us)` and the allocation
    /// meter's calibration segments over it, from Throttle's economics
    /// ledger, as [`ECONOMICS_READER_ROLE`] (`SET LOCAL ROLE`) under the
    /// organization's row-level security: the views of migration 0010, never
    /// the base tables. No period, or more than one, is no period: the
    /// allocated fee then reads unknown. A period whose currency is not USD,
    /// or that has no fee component, has no fee.
    pub async fn economics_read(
        &mut self,
        organization_id: &str,
        from_us: i64,
        to_us: i64,
        allocation_meter: &str,
    ) -> Result<EconomicsRead, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        tx.batch_execute(&format!("SET LOCAL ROLE {ECONOMICS_READER_ROLE}"))
            .await
            .map_err(map_err)?;
        let periods = tx
            .query(READ_FEE_PERIODS, &[&organization_id, &from_us, &to_us])
            .await
            .map_err(map_err)?;
        let period = match periods.as_slice() {
            [row] => {
                let currency: String = row.get(2);
                let fee: Option<i64> = row.get(3);
                Some(FeePeriod {
                    from_us: row.get(0),
                    to_us: row.get(1),
                    fee_micros: fee.filter(|_| currency == "USD"),
                })
            }
            _ => None,
        };
        let mut segments: BTreeMap<String, CalibratedSegment> = BTreeMap::new();
        if let Some(period) = &period {
            for row in tx
                .query(
                    READ_SEGMENTS,
                    &[
                        &organization_id,
                        &period.from_us,
                        &period.to_us,
                        &ESTIMATOR_VERSION,
                        &allocation_meter,
                        &pin(PERIOD_PIN),
                    ],
                )
                .await
                .map_err(map_err)?
            {
                let id: String = row.get(0);
                let segment = segments.entry(id).or_insert(CalibratedSegment {
                    from_us: row.get(1),
                    to_us: row.get(2),
                    coefficients: [None; 4],
                });
                let token_class: Option<String> = row.get(3);
                let state: Option<String> = row.get(4);
                if let (Some(index), Some(state)) =
                    (token_class.as_deref().and_then(class_index), state)
                {
                    segment.coefficients[index] =
                        CalibratedSegment::coefficient(&state, row.get(5), row.get(6), row.get(7));
                }
            }
        }
        tx.commit().await.map_err(map_err)?;
        Ok(EconomicsRead {
            period,
            segments: segments.into_values().collect(),
        })
    }
}
