//! The team daily budget on the PostgreSQL adapter (team wave PR 6,
//! BEY-7684): the policy application record (0006) and the team budget
//! authority (0006), the team server's store. Every statement runs in a
//! transaction scoped to the organization (`app.current_org`, which the
//! tables' row-level security reads), and an admission takes the domain's
//! row `FOR UPDATE`, so concurrent admissions of one domain serialize.

use tokio_postgres::Row;

use super::{insert_facts_in, insert_row, map_err, PgStore};
use crate::store::fact::{validate_uuids, FactRow};
use crate::store::{require_uuid, StoreError};
use crate::team_budget::{
    settlement_parts, utc_day, Admission, BudgetKind, BudgetPool, BudgetRefusal, BudgetRow,
    Coverage, FactKeys, Hold, PolicyApplication,
};

/// The policy application's columns as read back: uuids as text, instants as
/// microseconds since the epoch.
macro_rules! policy_select {
    () => {
        "SELECT organization_id::text, settings_revision,
        (extract(epoch FROM observed_at) * 1000000)::bigint,
        (extract(epoch FROM applied_at) * 1000000)::bigint,
        default_model, daily_budget_pool, daily_budget_kind, daily_budget_micros,
        per_person_concurrency, cap_source, source, default_model_refusal,
        budget_valuation_basis
   FROM hv_inference.policy_applications"
    };
}

#[cfg(test)]
const POLICY_SELECT: &str = "SELECT organization_id::text, settings_revision,
        (extract(epoch FROM observed_at) * 1000000)::bigint,
        (extract(epoch FROM applied_at) * 1000000)::bigint,
        default_model, daily_budget_pool, daily_budget_kind, daily_budget_micros,
        per_person_concurrency, cap_source, source, default_model_refusal,
        budget_valuation_basis
   FROM hv_inference.policy_applications";

/// The burn row's columns as read back: the day as `YYYY-MM-DD`.
macro_rules! burn_select {
    () => {
        "SELECT organization_id::text, pool, kind,
        to_char(utc_day, 'YYYY-MM-DD'), amount_micros, burn_micros, held_micros,
        settings_revision, (extract(epoch FROM updated_at) * 1000000)::bigint,
        valuation_basis, burn_known_micros, burn_unknown_micros, settled_calls,
        unknown_calls, pending_calls
   FROM hv_inference.team_budget_burn"
    };
}

#[cfg(test)]
const BURN_SELECT: &str = "SELECT organization_id::text, pool, kind,
        to_char(utc_day, 'YYYY-MM-DD'), amount_micros, burn_micros, held_micros,
        settings_revision, (extract(epoch FROM updated_at) * 1000000)::bigint,
        valuation_basis, burn_known_micros, burn_unknown_micros, settled_calls,
        unknown_calls, pending_calls
   FROM hv_inference.team_budget_burn";

/// The domain's row: `$1` organization, `$2` pool, `$3` kind, `$4` day.
macro_rules! domain {
    () => {
        "organization_id = $1::text::uuid AND pool = $2::text
    AND kind = $3::text AND utc_day = $4::text::date"
    };
}

#[cfg(test)]
const DOMAIN: &str = "organization_id = $1::text::uuid AND pool = $2::text
    AND kind = $3::text AND utc_day = $4::text::date";

/// Milliseconds since the epoch as the store's microseconds.
fn micros(epoch_ms: u64) -> i64 {
    i64::try_from(epoch_ms)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000)
}

fn signed(what: &str, value: u64) -> Result<i64, StoreError> {
    i64::try_from(value)
        .map_err(|_| StoreError::InvalidInput(format!("{what} {value} is out of range")))
}

fn read_policy(row: &Row) -> PolicyApplication {
    PolicyApplication {
        organization_id: row.get(0),
        settings_revision: row.get(1),
        observed_at_us: row.get(2),
        applied_at_us: row.get(3),
        default_model: row.get(4),
        daily_budget_pool: row.get(5),
        daily_budget_kind: row.get(6),
        daily_budget_micros: row.get(7),
        per_person_concurrency: row.get(8),
        cap_source: row.get(9),
        source: row.get(10),
        default_model_refusal: row.get(11),
        budget_valuation_basis: row.get(12),
    }
}

fn read_burn(row: &Row) -> BudgetRow {
    BudgetRow {
        organization_id: row.get(0),
        pool: row.get(1),
        kind: row.get(2),
        utc_day: row.get(3),
        amount_micros: row.get(4),
        burn_micros: row.get(5),
        held_micros: row.get(6),
        settings_revision: row.get(7),
        updated_at_us: row.get(8),
        valuation_basis: row.get(9),
        burn_known_micros: row.get(10),
        burn_unknown_micros: row.get(11),
        settled_calls: row.get(12),
        unknown_calls: row.get(13),
        pending_calls: row.get(14),
    }
}

async fn latest_applied(
    tx: &tokio_postgres::Transaction<'_>,
    organization_id: &str,
) -> Result<Option<PolicyApplication>, StoreError> {
    let row = tx
        .query_opt(
            latest_applied_sql(),
            &[&organization_id],
        )
        .await
        .map_err(map_err)?;
    Ok(row.as_ref().map(read_policy))
}

async fn seed_if_absent(
    tx: &tokio_postgres::Transaction<'_>,
    row: &BudgetRow,
) -> Result<(), StoreError> {
    tx.execute(
        "INSERT INTO hv_inference.team_budget_burn
           (organization_id, pool, kind, utc_day, amount_micros, burn_micros, held_micros,
            settings_revision, updated_at, valuation_basis, burn_known_micros,
            burn_unknown_micros, settled_calls, unknown_calls, pending_calls)
         VALUES ($1::text::uuid, $2::text, $3::text, $4::text::date, $5::bigint, $6::bigint,
                 $7::bigint, $8::bigint, timestamptz 'epoch' + $9::bigint * interval '1 microsecond',
                 $10::text, $11::bigint, $12::bigint, $13::bigint, $14::bigint, $15::bigint)
         ON CONFLICT (organization_id, pool, kind, utc_day) DO NOTHING",
        &[
            &row.organization_id,
            &row.pool,
            &row.kind,
            &row.utc_day,
            &row.amount_micros,
            &row.burn_micros,
            &row.held_micros,
            &row.settings_revision,
            &row.updated_at_us,
            &row.valuation_basis,
            &row.burn_known_micros,
            &row.burn_unknown_micros,
            &row.settled_calls,
            &row.unknown_calls,
            &row.pending_calls,
        ],
    )
    .await
    .map_err(map_err)?;
    Ok(())
}

async fn read_day_for_update(
    tx: &tokio_postgres::Transaction<'_>,
    organization_id: &str,
    day: &str,
) -> Result<Option<BudgetRow>, StoreError> {
    let row = tx
        .query_opt(
            read_locked_sql(),
            &[
                &organization_id,
                &BudgetPool::Overflow.wire(),
                &BudgetKind::Daily.wire(),
                &day,
            ],
        )
        .await
        .map_err(map_err)?;
    Ok(row.as_ref().map(read_burn))
}

impl PgStore {
    /// Record a settings revision as a proposal (`applied_at` NULL). A
    /// revision recorded twice is refused by `policy_applications_pkey`.
    pub async fn record_policy_proposal(
        &mut self,
        proposal: &PolicyApplication,
    ) -> Result<(), StoreError> {
        require_uuid("organization", &proposal.organization_id)?;
        let tx = self.org_transaction(&proposal.organization_id).await?;
        tx.execute(
            "INSERT INTO hv_inference.policy_applications
               (organization_id, settings_revision, observed_at, applied_at, default_model,
                daily_budget_pool, daily_budget_kind, daily_budget_micros,
                per_person_concurrency, cap_source, source, default_model_refusal,
                budget_valuation_basis)
             VALUES ($1::text::uuid, $2::bigint,
                     timestamptz 'epoch' + $3::bigint * interval '1 microsecond',
                     timestamptz 'epoch' + $4::bigint * interval '1 microsecond',
                     $5::text, $6::text, $7::text, $8::bigint, $9::integer, $10::text, $11::text,
                     $12::text, $13::text)",
            &[
                &proposal.organization_id,
                &proposal.settings_revision,
                &proposal.observed_at_us,
                &proposal.applied_at_us,
                &proposal.default_model,
                &proposal.daily_budget_pool,
                &proposal.daily_budget_kind,
                &proposal.daily_budget_micros,
                &proposal.per_person_concurrency,
                &proposal.cap_source,
                &proposal.source,
                &proposal.default_model_refusal,
                &proposal.budget_valuation_basis,
            ],
        )
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(())
    }

    /// Apply a recorded proposal in one transaction: mark it applied and seed
    /// the day's row from it when the day has none. A revision that is not
    /// after the organization's applied one is refused, so revisions apply in
    /// order. The day's row, as it stands after the application.
    pub async fn apply_policy(
        &mut self,
        organization_id: &str,
        settings_revision: i64,
        now_ms: u64,
    ) -> Result<BudgetRow, StoreError> {
        require_uuid("organization", organization_id)?;
        let now_us = micros(now_ms);
        let tx = self.org_transaction(organization_id).await?;
        if let Some(applied) = latest_applied(&tx, organization_id).await? {
            if applied.settings_revision >= settings_revision {
                return Err(StoreError::InvalidInput(format!(
                    "revision {settings_revision} is not after the applied revision {}",
                    applied.settings_revision
                )));
            }
        }
        let marked = tx
            .execute(
                "UPDATE hv_inference.policy_applications
                    SET applied_at = timestamptz 'epoch' + $3::bigint * interval '1 microsecond'
                  WHERE organization_id = $1::text::uuid AND settings_revision = $2::bigint
                    AND applied_at IS NULL",
                &[&organization_id, &settings_revision, &now_us],
            )
            .await
            .map_err(map_err)?;
        if marked != 1 {
            return Err(StoreError::InvalidInput(format!(
                "no proposal of revision {settings_revision} to apply"
            )));
        }
        let policy = latest_applied(&tx, organization_id).await?.ok_or_else(|| {
            StoreError::Backend("the applied revision is not readable".to_owned())
        })?;
        let day = utc_day(now_ms);
        seed_if_absent(&tx, &BudgetRow::seeded(&policy, &day, now_us)).await?;
        let row = read_day_for_update(&tx, organization_id, &day)
            .await?
            .ok_or_else(|| StoreError::Backend("the seeded row is not readable".to_owned()))?;
        tx.commit().await.map_err(map_err)?;
        Ok(row)
    }

    /// Admit one call reserving `reserve_micros` before any upstream byte, in
    /// one transaction: seed the day's row from the latest applied revision
    /// when absent, take it `FOR UPDATE`, then hold the reservation if the
    /// row admits it, or refuse before any debit. No applied revision refuses
    /// fail-closed.
    pub async fn admit_team_budget(
        &mut self,
        organization_id: &str,
        reserve_micros: u64,
        now_ms: u64,
    ) -> Result<Admission, StoreError> {
        self.admit_team_budget_request(organization_id, reserve_micros, now_ms, None)
            .await
    }

    /// Admit and record this request's budget decision in the same transaction.
    pub async fn admit_team_budget_request(
        &mut self,
        organization_id: &str,
        reserve_micros: u64,
        now_ms: u64,
        context: Option<&crate::team_budget::AdmissionContext>,
    ) -> Result<Admission, StoreError> {
        require_uuid("organization", organization_id)?;
        let reserve = signed("reservation", reserve_micros)?;
        let now_us = micros(now_ms);
        let tx = self.org_transaction(organization_id).await?;
        let Some(policy) = latest_applied(&tx, organization_id).await? else {
            return Ok(Admission::Refused(
                BudgetRefusal::settings_revision_missing(organization_id, now_ms),
            ));
        };
        let day = utc_day(now_ms);
        seed_if_absent(&tx, &BudgetRow::seeded(&policy, &day, now_us)).await?;
        let row = read_day_for_update(&tx, organization_id, &day)
            .await?
            .ok_or_else(|| StoreError::Backend("the seeded row is not readable".to_owned()))?;
        let refusal = (!row.admits(reserve_micros)).then(|| {
            BudgetRefusal::spent(&row, policy.seed_amount_micros(), reserve_micros, now_ms)
        });
        if let Some(context) = context {
            require_uuid("request", &context.request_id)?;
            let decision = context.row(&row, &policy, reserve, refusal.as_ref());
            insert_row(&tx, "hv_inference.admissions", &decision.columns()).await?;
        }
        if let Some(refusal) = refusal {
            tx.commit().await.map_err(map_err)?;
            return Ok(Admission::Refused(refusal));
        }
        tx.execute(
            admit_team_budget_sql(),
            &[
                &organization_id,
                &row.pool,
                &row.kind,
                &day,
                &reserve,
                &now_us,
            ],
        )
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(Admission::Admitted(Hold {
            organization_id: organization_id.to_owned(),
            pool: row.pool,
            kind: row.kind,
            utc_day: day,
            reserved_micros: reserve_micros,
            settings_revision: row.settings_revision,
        }))
    }

    /// Settle a hold in one transaction: write its usage facts (the call's
    /// request fact and an attempt fact for each provider attempt that did
    /// not serve it) and move the hold's reservation out of `held` and
    /// `burn_micros` into `burn`, on the hold's own day. All land, or none; a
    /// hold that is not open on its row is refused and nothing is written.
    pub async fn settle_team_budget(
        &mut self,
        hold: &Hold,
        burn_micros: u64,
        coverage: Coverage,
        facts: &[FactRow],
        now_ms: u64,
    ) -> Result<(), StoreError> {
        require_uuid("organization", &hold.organization_id)?;
        for fact in facts {
            validate_uuids(fact)?;
            if fact.organization_id != hold.organization_id {
                return Err(StoreError::InvalidInput(
                    "a settlement's facts belong to its hold's organization".to_owned(),
                ));
            }
        }
        let reserved = signed("reservation", hold.reserved_micros)?;
        let burn = signed("burn", burn_micros)?;
        let (known, unknown, settled_calls, unknown_calls) = settlement_parts(coverage, burn)
            .ok_or_else(|| StoreError::InvalidInput("a settlement is never pending".to_owned()))?;
        let now_us = micros(now_ms);
        let tx = self.org_transaction(&hold.organization_id).await?;
        if !facts.is_empty() {
            insert_facts_in(&tx, &hold.organization_id, facts).await?;
        }
        let moved = tx
            .execute(
                settle_team_budget_sql(),
                &[
                    &hold.organization_id,
                    &hold.pool,
                    &hold.kind,
                    &hold.utc_day,
                    &reserved,
                    &burn,
                    &now_us,
                    &known,
                    &unknown,
                    &settled_calls,
                    &unknown_calls,
                ],
            )
            .await
            .map_err(map_err)?;
        if moved != 1 {
            return Err(StoreError::InvalidInput(format!(
                "no open hold of {reserved} micros on {} {}",
                hold.organization_id, hold.utc_day
            )));
        }
        tx.commit().await.map_err(map_err)?;
        Ok(())
    }

    /// Book every hold a stopped process left on the organization's rows as
    /// burn, conservatively: run before the organization's first admission in
    /// a process. The micros booked.
    pub async fn recover_team_budget_holds(
        &mut self,
        organization_id: &str,
        now_ms: u64,
    ) -> Result<i64, StoreError> {
        require_uuid("organization", organization_id)?;
        let now_us = micros(now_ms);
        let tx = self.org_transaction(organization_id).await?;
        let held: i64 = tx
            .query_one(
                "SELECT coalesce(sum(held_micros), 0)::bigint FROM hv_inference.team_budget_burn
                  WHERE organization_id = $1::text::uuid",
                &[&organization_id],
            )
            .await
            .map_err(map_err)?
            .get(0);
        tx.execute(
            "UPDATE hv_inference.team_budget_burn
                SET burn_micros = burn_micros + held_micros,
                    burn_unknown_micros = burn_unknown_micros + held_micros,
                    unknown_calls = unknown_calls + pending_calls,
                    held_micros = 0, pending_calls = 0,
                    updated_at = timestamptz 'epoch' + $2::bigint * interval '1 microsecond'
              WHERE organization_id = $1::text::uuid AND (held_micros > 0 OR pending_calls > 0)",
            &[&organization_id, &now_us],
        )
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(held)
    }

    /// The organization's latest applied revision.
    pub async fn latest_applied_policy(
        &mut self,
        organization_id: &str,
    ) -> Result<Option<PolicyApplication>, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let policy = latest_applied(&tx, organization_id).await?;
        tx.commit().await.map_err(map_err)?;
        Ok(policy)
    }

    /// One recorded revision, applied or proposed.
    pub async fn policy_application(
        &mut self,
        organization_id: &str,
        settings_revision: i64,
    ) -> Result<Option<PolicyApplication>, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_opt(
                policy_application_sql(),
                &[&organization_id, &settings_revision],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(row.as_ref().map(read_policy))
    }

    /// One day's row of the organization.
    pub async fn team_budget_row(
        &mut self,
        organization_id: &str,
        day: &str,
    ) -> Result<Option<BudgetRow>, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let row = tx
            .query_opt(
                team_budget_row_sql(),
                &[
                    &organization_id,
                    &BudgetPool::Overflow.wire(),
                    &BudgetKind::Daily.wire(),
                    &day,
                ],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(row.as_ref().map(read_burn))
    }

    /// The organization's rows, newest day first, at most `limit`.
    pub async fn team_budget_rows(
        &mut self,
        organization_id: &str,
        limit: usize,
    ) -> Result<Vec<BudgetRow>, StoreError> {
        require_uuid("organization", organization_id)?;
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidInput(format!("limit {limit} is out of range")))?;
        let tx = self.org_transaction(organization_id).await?;
        let rows = tx
            .query(
                team_budget_rows_sql(),
                &[&organization_id, &limit],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(rows.iter().map(read_burn).collect())
    }

    /// The organization's facts' join keys and cost, in `fact_seq` order.
    pub async fn fact_keys(&mut self, organization_id: &str) -> Result<Vec<FactKeys>, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self.org_transaction(organization_id).await?;
        let rows = tx
            .query(
                "SELECT request_id::text, operation_id::text, basis, settled_cost_micros,
                        turn_key, commission, settlement_coverage
                   FROM hv_inference.usage_facts
                  WHERE organization_id = $1::text::uuid
                  ORDER BY fact_seq",
                &[&organization_id],
            )
            .await
            .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(rows
            .iter()
            .map(|row| FactKeys {
                request_id: row.get(0),
                operation_id: row.get(1),
                basis: row.get(2),
                settled_cost_micros: row.get(3),
                turn_key: row.get(4),
                commission: row.get(5),
                settlement_coverage: row.get(6),
            })
            .collect())
    }

    /// Plant a burn row as given, without the seed rule: the parity
    /// fixture's way to reach each CHECK.
    #[cfg(all(test, feature = "pg-tests"))]
    pub(crate) async fn plant_team_budget_row(
        &mut self,
        row: &BudgetRow,
    ) -> Result<(), StoreError> {
        let tx = self.org_transaction(&row.organization_id).await?;
        tx.execute(
            "INSERT INTO hv_inference.team_budget_burn
               (organization_id, pool, kind, utc_day, amount_micros, burn_micros, held_micros,
                settings_revision, updated_at, valuation_basis, burn_known_micros,
                burn_unknown_micros, settled_calls, unknown_calls, pending_calls)
             VALUES ($1::text::uuid, $2::text, $3::text, $4::text::date, $5::bigint, $6::bigint,
                     $7::bigint, $8::bigint,
                     timestamptz 'epoch' + $9::bigint * interval '1 microsecond',
                     $10::text, $11::bigint, $12::bigint, $13::bigint, $14::bigint, $15::bigint)",
            &[
                &row.organization_id,
                &row.pool,
                &row.kind,
                &row.utc_day,
                &row.amount_micros,
                &row.burn_micros,
                &row.held_micros,
                &row.settings_revision,
                &row.updated_at_us,
                &row.valuation_basis,
                &row.burn_known_micros,
                &row.burn_unknown_micros,
                &row.settled_calls,
                &row.unknown_calls,
                &row.pending_calls,
            ],
        )
        .await
        .map_err(map_err)?;
        tx.commit().await.map_err(map_err)?;
        Ok(())
    }
}

fn latest_applied_sql() -> &'static str {
    concat!(
        policy_select!(),
        "
                  WHERE organization_id = $1::text::uuid AND applied_at IS NOT NULL
                  ORDER BY settings_revision DESC
                  LIMIT 1"
    )
}

fn read_locked_sql() -> &'static str {
    concat!(
        burn_select!(),
        " WHERE ",
        domain!(),
        " FOR UPDATE"
    )
}

fn admit_team_budget_sql() -> &'static str {
    concat!(
        "UPDATE hv_inference.team_budget_burn
                    SET held_micros = held_micros + $5::bigint,
                        pending_calls = pending_calls + 1,
                        updated_at = timestamptz 'epoch' + $6::bigint * interval '1 microsecond'
                  WHERE ",
        domain!()
    )
}

fn settle_team_budget_sql() -> &'static str {
    concat!(
        "UPDATE hv_inference.team_budget_burn
                        SET held_micros = held_micros - $5::bigint,
                            pending_calls = pending_calls - 1,
                            burn_micros = burn_micros + $6::bigint,
                            burn_known_micros = burn_known_micros + $8::bigint,
                            burn_unknown_micros = burn_unknown_micros + $9::bigint,
                            settled_calls = settled_calls + $10::bigint,
                            unknown_calls = unknown_calls + $11::bigint,
                            updated_at = timestamptz 'epoch' + $7::bigint * interval '1 microsecond'
                      WHERE ",
        domain!(),
        " AND held_micros >= $5::bigint AND pending_calls >= 1"
    )
}

fn policy_application_sql() -> &'static str {
    concat!(
        policy_select!(),
        "
                      WHERE organization_id = $1::text::uuid AND settings_revision = $2::bigint"
    )
}

fn team_budget_row_sql() -> &'static str {
    concat!(
        burn_select!(),
        " WHERE ",
        domain!()
    )
}

fn team_budget_rows_sql() -> &'static str {
    concat!(
        burn_select!(),
        "
                      WHERE organization_id = $1::text::uuid
                      ORDER BY utc_day DESC, pool COLLATE \"C\", kind COLLATE \"C\"
                      LIMIT $2"
    )
}

#[cfg(test)]
mod sql_text_tests {
    use super::*;

    #[test]
    fn latest_applied_sql_preserves_bytes() {
        assert_eq!(
            latest_applied_sql(),
            format!(
                "{POLICY_SELECT}
                  WHERE organization_id = $1::text::uuid AND applied_at IS NOT NULL
                  ORDER BY settings_revision DESC
                  LIMIT 1"
            )
        );
    }

    #[test]
    fn read_locked_sql_preserves_bytes() {
        assert_eq!(
            read_locked_sql(),
            format!("{BURN_SELECT} WHERE {DOMAIN} FOR UPDATE")
        );
    }

    #[test]
    fn admit_team_budget_sql_preserves_bytes() {
        assert_eq!(
            admit_team_budget_sql(),
            format!(
                "UPDATE hv_inference.team_budget_burn
                    SET held_micros = held_micros + $5::bigint,
                        pending_calls = pending_calls + 1,
                        updated_at = timestamptz 'epoch' + $6::bigint * interval '1 microsecond'
                  WHERE {DOMAIN}"
            )
        );
    }

    #[test]
    fn settle_team_budget_sql_preserves_bytes() {
        assert_eq!(
            settle_team_budget_sql(),
            format!(
                    "UPDATE hv_inference.team_budget_burn
                        SET held_micros = held_micros - $5::bigint,
                            pending_calls = pending_calls - 1,
                            burn_micros = burn_micros + $6::bigint,
                            burn_known_micros = burn_known_micros + $8::bigint,
                            burn_unknown_micros = burn_unknown_micros + $9::bigint,
                            settled_calls = settled_calls + $10::bigint,
                            unknown_calls = unknown_calls + $11::bigint,
                            updated_at = timestamptz 'epoch' + $7::bigint * interval '1 microsecond'
                      WHERE {DOMAIN} AND held_micros >= $5::bigint AND pending_calls >= 1"
                )
        );
    }

    #[test]
    fn policy_application_sql_preserves_bytes() {
        assert_eq!(
            policy_application_sql(),
            format!(
                    "{POLICY_SELECT}
                      WHERE organization_id = $1::text::uuid AND settings_revision = $2::bigint"
                )
        );
    }

    #[test]
    fn team_budget_row_sql_preserves_bytes() {
        assert_eq!(
            team_budget_row_sql(),
            format!("{BURN_SELECT} WHERE {DOMAIN}")
        );
    }

    #[test]
    fn team_budget_rows_sql_preserves_bytes() {
        assert_eq!(
            team_budget_rows_sql(),
            format!(
                    "{BURN_SELECT}
                      WHERE organization_id = $1::text::uuid
                      ORDER BY utc_day DESC, pool COLLATE \"C\", kind COLLATE \"C\"
                      LIMIT $2"
                )
        );
    }
}
