//! The team daily budget on the owner SQLite store (team wave PR 6,
//! BEY-7684): the policy application record (0006) and the team budget
//! authority (0006). Every write is one IMMEDIATE transaction, so the single
//! writer serializes admissions and settlements of a domain.

use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};

use super::{insert_facts_in, insert_row, map_err, SqliteStore};
use crate::store::fact::{validate_uuids, FactRow};
use crate::store::{require_uuid, StoreError};
use crate::team_budget::{
    settlement_parts, utc_day, Admission, BudgetKind, BudgetPool, BudgetRefusal, BudgetRow,
    Coverage, FactKeys, Hold, PolicyApplication,
};

macro_rules! policy_columns {
    () => {
        "organization_id, settings_revision, observed_at, applied_at, \
     default_model, daily_budget_pool, daily_budget_kind, daily_budget_micros, \
     per_person_concurrency, cap_source, source, default_model_refusal, budget_valuation_basis"
    };
}

#[cfg(test)]
const POLICY_COLUMNS: &str = "organization_id, settings_revision, observed_at, applied_at, \
     default_model, daily_budget_pool, daily_budget_kind, daily_budget_micros, \
     per_person_concurrency, cap_source, source, default_model_refusal, budget_valuation_basis";

macro_rules! burn_columns {
    () => {
        "organization_id, pool, kind, utc_day, amount_micros, burn_micros, \
     held_micros, settings_revision, updated_at, valuation_basis, burn_known_micros, \
     burn_unknown_micros, settled_calls, unknown_calls, pending_calls"
    };
}

#[cfg(test)]
const BURN_COLUMNS: &str = "organization_id, pool, kind, utc_day, amount_micros, burn_micros, \
     held_micros, settings_revision, updated_at, valuation_basis, burn_known_micros, \
     burn_unknown_micros, settled_calls, unknown_calls, pending_calls";

/// The burn row's fifteen values, in the insert column order.
macro_rules! burn_params {
    ($row:expr) => {
        params![
            $row.organization_id,
            $row.pool,
            $row.kind,
            $row.utc_day,
            $row.amount_micros,
            $row.burn_micros,
            $row.held_micros,
            $row.settings_revision,
            $row.updated_at_us,
            $row.valuation_basis,
            $row.burn_known_micros,
            $row.burn_unknown_micros,
            $row.settled_calls,
            $row.unknown_calls,
            $row.pending_calls,
        ]
    };
}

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

fn read_policy(row: &rusqlite::Row<'_>) -> rusqlite::Result<PolicyApplication> {
    Ok(PolicyApplication {
        organization_id: row.get(0)?,
        settings_revision: row.get(1)?,
        observed_at_us: row.get(2)?,
        applied_at_us: row.get(3)?,
        default_model: row.get(4)?,
        daily_budget_pool: row.get(5)?,
        daily_budget_kind: row.get(6)?,
        daily_budget_micros: row.get(7)?,
        per_person_concurrency: row.get(8)?,
        cap_source: row.get(9)?,
        source: row.get(10)?,
        default_model_refusal: row.get(11)?,
        budget_valuation_basis: row.get(12)?,
    })
}

fn read_burn(row: &rusqlite::Row<'_>) -> rusqlite::Result<BudgetRow> {
    Ok(BudgetRow {
        organization_id: row.get(0)?,
        pool: row.get(1)?,
        kind: row.get(2)?,
        utc_day: row.get(3)?,
        amount_micros: row.get(4)?,
        burn_micros: row.get(5)?,
        held_micros: row.get(6)?,
        settings_revision: row.get(7)?,
        updated_at_us: row.get(8)?,
        valuation_basis: row.get(9)?,
        burn_known_micros: row.get(10)?,
        burn_unknown_micros: row.get(11)?,
        settled_calls: row.get(12)?,
        unknown_calls: row.get(13)?,
        pending_calls: row.get(14)?,
    })
}

/// The organization's latest applied revision: the rollover target every
/// new day's row is seeded from.
fn latest_applied(
    conn: &Connection,
    organization_id: &str,
) -> Result<Option<PolicyApplication>, StoreError> {
    conn.query_row(
        latest_applied_sql(),
        [organization_id],
        read_policy,
    )
    .optional()
    .map_err(map_err)
}

/// Seed `row` when its domain has none; an existing row is never rewritten.
fn seed_if_absent(conn: &Connection, row: &BudgetRow) -> Result<(), StoreError> {
    conn.execute(
        seed_if_absent_sql(),
        burn_params!(row),
    )
    .map_err(map_err)?;
    Ok(())
}

fn read_day(
    conn: &Connection,
    organization_id: &str,
    day: &str,
) -> Result<Option<BudgetRow>, StoreError> {
    conn.query_row(
        read_day_sql(),
        params![
            organization_id,
            BudgetPool::Overflow.wire(),
            BudgetKind::Daily.wire(),
            day
        ],
        read_burn,
    )
    .optional()
    .map_err(map_err)
}

impl SqliteStore {
    /// Record a settings revision as a proposal (`applied_at` NULL). A
    /// revision recorded twice is refused by `policy_applications_pkey`.
    pub fn record_policy_proposal(
        &mut self,
        proposal: &PolicyApplication,
    ) -> Result<(), StoreError> {
        require_uuid("organization", &proposal.organization_id)?;
        self.conn
            .execute(
                record_policy_proposal_sql(),
                params![
                    proposal.organization_id,
                    proposal.settings_revision,
                    proposal.observed_at_us,
                    proposal.applied_at_us,
                    proposal.default_model,
                    proposal.daily_budget_pool,
                    proposal.daily_budget_kind,
                    proposal.daily_budget_micros,
                    proposal.per_person_concurrency,
                    proposal.cap_source,
                    proposal.source,
                    proposal.default_model_refusal,
                    proposal.budget_valuation_basis,
                ],
            )
            .map_err(map_err)?;
        Ok(())
    }

    /// Apply a recorded proposal in one transaction: mark it applied and seed
    /// the day's row from it when the day has none. A revision that is not
    /// after the organization's applied one is refused, so revisions apply in
    /// order. The day's row, as it stands after the application.
    pub fn apply_policy(
        &mut self,
        organization_id: &str,
        settings_revision: i64,
        now_ms: u64,
    ) -> Result<BudgetRow, StoreError> {
        require_uuid("organization", organization_id)?;
        let now_us = micros(now_ms);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        if let Some(applied) = latest_applied(&tx, organization_id)? {
            if applied.settings_revision >= settings_revision {
                return Err(StoreError::InvalidInput(format!(
                    "revision {settings_revision} is not after the applied revision {}",
                    applied.settings_revision
                )));
            }
        }
        let marked = tx
            .execute(
                "UPDATE hv_inference_policy_applications SET applied_at = ?3
                  WHERE organization_id = ?1 AND settings_revision = ?2 AND applied_at IS NULL",
                params![organization_id, settings_revision, now_us],
            )
            .map_err(map_err)?;
        if marked != 1 {
            return Err(StoreError::InvalidInput(format!(
                "no proposal of revision {settings_revision} to apply"
            )));
        }
        let policy = latest_applied(&tx, organization_id)?.ok_or_else(|| {
            StoreError::Backend("the applied revision is not readable".to_owned())
        })?;
        let day = utc_day(now_ms);
        seed_if_absent(&tx, &BudgetRow::seeded(&policy, &day, now_us))?;
        let row = read_day(&tx, organization_id, &day)?
            .ok_or_else(|| StoreError::Backend("the seeded row is not readable".to_owned()))?;
        tx.commit().map_err(map_err)?;
        Ok(row)
    }

    /// Admit one call reserving `reserve_micros` before any upstream byte, in
    /// one transaction: seed the day's row from the latest applied revision
    /// when absent, then hold the reservation if the row admits it, or
    /// refuse before any debit. No applied revision refuses fail-closed.
    pub fn admit_team_budget(
        &mut self,
        organization_id: &str,
        reserve_micros: u64,
        now_ms: u64,
    ) -> Result<Admission, StoreError> {
        self.admit_team_budget_request(organization_id, reserve_micros, now_ms, None)
    }

    /// Admit and record this request's budget decision in the same transaction.
    pub fn admit_team_budget_request(
        &mut self,
        organization_id: &str,
        reserve_micros: u64,
        now_ms: u64,
        context: Option<&crate::team_budget::AdmissionContext>,
    ) -> Result<Admission, StoreError> {
        require_uuid("organization", organization_id)?;
        let reserve = signed("reservation", reserve_micros)?;
        let now_us = micros(now_ms);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let Some(policy) = latest_applied(&tx, organization_id)? else {
            return Ok(Admission::Refused(
                BudgetRefusal::settings_revision_missing(organization_id, now_ms),
            ));
        };
        let day = utc_day(now_ms);
        seed_if_absent(&tx, &BudgetRow::seeded(&policy, &day, now_us))?;
        let row = read_day(&tx, organization_id, &day)?
            .ok_or_else(|| StoreError::Backend("the seeded row is not readable".to_owned()))?;
        let refusal = (!row.admits(reserve_micros)).then(|| {
            BudgetRefusal::spent(&row, policy.seed_amount_micros(), reserve_micros, now_ms)
        });
        if let Some(context) = context {
            require_uuid("request", &context.request_id)?;
            let decision = context.row(&row, &policy, reserve, refusal.as_ref());
            insert_row(&tx, "hv_inference_admissions", &decision.columns())?;
        }
        if let Some(refusal) = refusal {
            tx.commit().map_err(map_err)?;
            return Ok(Admission::Refused(refusal));
        }
        tx.execute(
            "UPDATE hv_inference_team_budget_burn
                SET held_micros = held_micros + ?5, pending_calls = pending_calls + 1,
                    updated_at = ?6
              WHERE organization_id = ?1 AND pool = ?2 AND kind = ?3 AND utc_day = ?4",
            params![organization_id, row.pool, row.kind, day, reserve, now_us],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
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
    pub fn settle_team_budget(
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
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        if !facts.is_empty() {
            insert_facts_in(&tx, facts)?;
        }
        let moved = tx
            .execute(
                "UPDATE hv_inference_team_budget_burn
                    SET held_micros = held_micros - ?5,
                        pending_calls = pending_calls - 1,
                        burn_micros = burn_micros + ?6,
                        burn_known_micros = burn_known_micros + ?8,
                        burn_unknown_micros = burn_unknown_micros + ?9,
                        settled_calls = settled_calls + ?10,
                        unknown_calls = unknown_calls + ?11,
                        updated_at = ?7
                  WHERE organization_id = ?1 AND pool = ?2 AND kind = ?3 AND utc_day = ?4
                    AND held_micros >= ?5 AND pending_calls >= 1",
                params![
                    hold.organization_id,
                    hold.pool,
                    hold.kind,
                    hold.utc_day,
                    reserved,
                    burn,
                    micros(now_ms),
                    known,
                    unknown,
                    settled_calls,
                    unknown_calls
                ],
            )
            .map_err(map_err)?;
        if moved != 1 {
            return Err(StoreError::InvalidInput(format!(
                "no open hold of {reserved} micros on {} {}",
                hold.organization_id, hold.utc_day
            )));
        }
        tx.commit().map_err(map_err)?;
        Ok(())
    }

    /// Book every hold a stopped process left on the organization's rows as
    /// burn, conservatively (an unknown cost is never zero): run before the
    /// organization's first admission in a process. The micros booked.
    pub fn recover_team_budget_holds(
        &mut self,
        organization_id: &str,
        now_ms: u64,
    ) -> Result<i64, StoreError> {
        require_uuid("organization", organization_id)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let held: i64 = tx
            .query_row(
                "SELECT coalesce(sum(held_micros), 0) FROM hv_inference_team_budget_burn
                  WHERE organization_id = ?1",
                [organization_id],
                |row| row.get(0),
            )
            .map_err(map_err)?;
        tx.execute(
            "UPDATE hv_inference_team_budget_burn
                SET burn_micros = burn_micros + held_micros,
                    burn_unknown_micros = burn_unknown_micros + held_micros,
                    unknown_calls = unknown_calls + pending_calls,
                    held_micros = 0, pending_calls = 0, updated_at = ?2
              WHERE organization_id = ?1 AND (held_micros > 0 OR pending_calls > 0)",
            params![organization_id, micros(now_ms)],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(held)
    }

    /// The organization's latest applied revision.
    pub fn latest_applied_policy(
        &self,
        organization_id: &str,
    ) -> Result<Option<PolicyApplication>, StoreError> {
        require_uuid("organization", organization_id)?;
        latest_applied(&self.conn, organization_id)
    }

    /// One recorded revision, applied or proposed.
    pub fn policy_application(
        &self,
        organization_id: &str,
        settings_revision: i64,
    ) -> Result<Option<PolicyApplication>, StoreError> {
        require_uuid("organization", organization_id)?;
        self.conn
            .query_row(
                policy_application_sql(),
                params![organization_id, settings_revision],
                read_policy,
            )
            .optional()
            .map_err(map_err)
    }

    /// One day's row of the organization.
    pub fn team_budget_row(
        &self,
        organization_id: &str,
        day: &str,
    ) -> Result<Option<BudgetRow>, StoreError> {
        require_uuid("organization", organization_id)?;
        read_day(&self.conn, organization_id, day)
    }

    /// The organization's rows, newest day first, at most `limit`.
    pub fn team_budget_rows(
        &self,
        organization_id: &str,
        limit: usize,
    ) -> Result<Vec<BudgetRow>, StoreError> {
        require_uuid("organization", organization_id)?;
        let limit = i64::try_from(limit)
            .map_err(|_| StoreError::InvalidInput(format!("limit {limit} is out of range")))?;
        let mut statement = self
            .conn
            .prepare(team_budget_rows_sql())
            .map_err(map_err)?;
        let rows = statement
            .query_map(params![organization_id, limit], read_burn)
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        Ok(rows)
    }

    /// The organization's facts' join keys and cost, in `fact_seq` order.
    pub fn fact_keys(&self, organization_id: &str) -> Result<Vec<FactKeys>, StoreError> {
        require_uuid("organization", organization_id)?;
        let mut statement = self
            .conn
            .prepare(
                "SELECT request_id, operation_id, basis, settled_cost_micros, turn_key, commission,
                        settlement_coverage
                   FROM hv_inference_usage_facts
                  WHERE organization_id = ?1
                  ORDER BY fact_seq",
            )
            .map_err(map_err)?;
        let rows = statement
            .query_map([organization_id], |row| {
                Ok(FactKeys {
                    request_id: row.get(0)?,
                    operation_id: row.get(1)?,
                    basis: row.get(2)?,
                    settled_cost_micros: row.get(3)?,
                    turn_key: row.get(4)?,
                    commission: row.get(5)?,
                    settlement_coverage: row.get(6)?,
                })
            })
            .map_err(map_err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(map_err)?;
        Ok(rows)
    }

    /// Plant a burn row as given, without the seed rule: the parity
    /// fixture's way to reach each CHECK.
    #[cfg(test)]
    pub(crate) fn plant_team_budget_row(&mut self, row: &BudgetRow) -> Result<(), StoreError> {
        self.conn
            .execute(
                &format!(
                    "INSERT INTO hv_inference_team_budget_burn ({BURN_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)"
                ),
                burn_params!(row),
            )
            .map_err(map_err)?;
        Ok(())
    }
}

#[cfg(test)]
mod request_tests {
    use super::*;
    use crate::team_budget::{AdmissionContext, TeamSettingsDocument, DAILY_BUDGET_KEY};

    macro_rules! org {
    () => {
        "22222222-2222-4222-8222-222222222222"
    };
}

#[cfg(test)]
const ORG: &str = "22222222-2222-4222-8222-222222222222";
    macro_rules! request {
    () => {
        "11111111-1111-4111-8111-111111111111"
    };
}

#[cfg(test)]
const REQUEST: &str = "11111111-1111-4111-8111-111111111111";
    macro_rules! refused {
    () => {
        "33333333-3333-4333-8333-333333333333"
    };
}

#[cfg(test)]
const REFUSED: &str = "33333333-3333-4333-8333-333333333333";

    fn store() -> SqliteStore {
        let mut store = SqliteStore::open_in_memory().unwrap();
        store.migrate().unwrap();
        let policy = PolicyApplication::observe(
            &TeamSettingsDocument {
                organization_id: ORG.to_owned(),
                revision: 7,
                values: serde_json::from_value(serde_json::json!({
                    DAILY_BUDGET_KEY: {"pool": "overflow", "kind": "daily", "amount_micros": 100}
                }))
                .unwrap(),
            },
            0,
            &|_| true,
        )
        .unwrap();
        store.record_policy_proposal(&policy).unwrap();
        store.apply_policy(ORG, 7, 1).unwrap();
        store
    }

    fn context(id: &str) -> AdmissionContext {
        AdmissionContext {
            request_id: id.to_owned(),
            operation_id: id.to_owned(),
            principal_id: "oidc-person".to_owned(),
            catalog_revision: Some("7".to_owned()),
        }
    }

    fn assert_decision(store: &SqliteStore, id: &str, verdict: &str) {
        let row = store
            .admission(ORG, id)
            .unwrap()
            .expect("budget decision recorded");
        assert_eq!(row.verdict, verdict);
        assert_eq!(row.reserved_micros, Some(100));
        assert_eq!(row.burn_before_micros, Some(0));
        let domain: serde_json::Value =
            serde_json::from_str(row.budget_domain.as_deref().unwrap()).unwrap();
        assert_eq!(
            domain,
            serde_json::json!({"pool": "overflow", "kind": "daily", "utc_day": "1970-01-01"})
        );
        assert_eq!(row.principal_id, "oidc-person");
        assert_eq!(row.operation_id.as_deref(), Some(id));
        assert_eq!(row.catalog_revision.as_deref(), Some("7"));
    }

    #[test]
    fn budget_admission_and_refusal_record_the_domain_before_any_debit() {
        let mut store = store();
        assert!(matches!(
            store
                .admit_team_budget_request(ORG, 100, 2, Some(&context(REQUEST)))
                .unwrap(),
            Admission::Admitted(_)
        ));
        assert_decision(&store, REQUEST, "admitted");
        let before = store.team_budget_rows(ORG, 1).unwrap();
        assert!(matches!(
            store
                .admit_team_budget_request(ORG, 100, 3, Some(&context(REFUSED)))
                .unwrap(),
            Admission::Refused(_)
        ));
        assert_decision(&store, REFUSED, "refused_budget");
        let refused = store.admission(ORG, REFUSED).unwrap().unwrap();
        assert_eq!(refused.cause.as_deref(), Some("budget"));
        assert_eq!(refused.scope.as_deref(), Some("team"));
        assert_eq!(refused.retry_after_ms, Some(86_400_000 - 3));
        assert_eq!(store.team_budget_rows(ORG, 1).unwrap(), before);
    }

    #[test]
    fn a_failed_decision_insert_rolls_back_the_hold() {
        let mut store = store();
        store
            .admit_team_budget_request(ORG, 10, 2, Some(&context(REQUEST)))
            .unwrap();
        let before = store.team_budget_rows(ORG, 1).unwrap();
        assert!(store
            .admit_team_budget_request(ORG, 10, 3, Some(&context(REQUEST)))
            .is_err());
        assert_eq!(store.team_budget_rows(ORG, 1).unwrap(), before);
    }

    #[test]
    fn sabotage_omitting_the_budget_decision_turns_the_record_check_red() {
        let mut store = store();
        store.admit_team_budget(ORG, 100, 2).unwrap();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            assert_decision(&store, REQUEST, "admitted")
        }));
        assert!(
            caught.is_err(),
            "the check must see a hold without a decision record"
        );
    }
}

fn latest_applied_sql() -> &'static str {
    concat!(
        "SELECT ",
        policy_columns!(),
        " FROM hv_inference_policy_applications
              WHERE organization_id = ?1 AND applied_at IS NOT NULL
              ORDER BY settings_revision DESC
              LIMIT 1"
    )
}

fn seed_if_absent_sql() -> &'static str {
    concat!(
        "INSERT INTO hv_inference_team_budget_burn (",
        burn_columns!(),
        ")
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT (organization_id, pool, kind, utc_day) DO NOTHING"
    )
}

fn read_day_sql() -> &'static str {
    concat!(
        "SELECT ",
        burn_columns!(),
        " FROM hv_inference_team_budget_burn
              WHERE organization_id = ?1 AND pool = ?2 AND kind = ?3 AND utc_day = ?4"
    )
}

fn record_policy_proposal_sql() -> &'static str {
    concat!(
        "INSERT INTO hv_inference_policy_applications (",
        policy_columns!(),
        ")
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
    )
}

fn policy_application_sql() -> &'static str {
    concat!(
        "SELECT ",
        policy_columns!(),
        " FROM hv_inference_policy_applications
                      WHERE organization_id = ?1 AND settings_revision = ?2"
    )
}

fn team_budget_rows_sql() -> &'static str {
    concat!(
        "SELECT ",
        burn_columns!(),
        " FROM hv_inference_team_budget_burn
                  WHERE organization_id = ?1
                  ORDER BY utc_day DESC, pool, kind
                  LIMIT ?2"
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
            "SELECT {POLICY_COLUMNS} FROM hv_inference_policy_applications
              WHERE organization_id = ?1 AND applied_at IS NOT NULL
              ORDER BY settings_revision DESC
              LIMIT 1"
        )
        );
    }

    #[test]
    fn seed_if_absent_sql_preserves_bytes() {
        assert_eq!(
            seed_if_absent_sql(),
            format!(
            "INSERT INTO hv_inference_team_budget_burn ({BURN_COLUMNS})
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
             ON CONFLICT (organization_id, pool, kind, utc_day) DO NOTHING"
        )
        );
    }

    #[test]
    fn read_day_sql_preserves_bytes() {
        assert_eq!(
            read_day_sql(),
            format!(
            "SELECT {BURN_COLUMNS} FROM hv_inference_team_budget_burn
              WHERE organization_id = ?1 AND pool = ?2 AND kind = ?3 AND utc_day = ?4"
        )
        );
    }

    #[test]
    fn record_policy_proposal_sql_preserves_bytes() {
        assert_eq!(
            record_policy_proposal_sql(),
            format!(
                    "INSERT INTO hv_inference_policy_applications ({POLICY_COLUMNS})
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)"
                )
        );
    }

    #[test]
    fn policy_application_sql_preserves_bytes() {
        assert_eq!(
            policy_application_sql(),
            format!(
                    "SELECT {POLICY_COLUMNS} FROM hv_inference_policy_applications
                      WHERE organization_id = ?1 AND settings_revision = ?2"
                )
        );
    }

    #[test]
    fn team_budget_rows_sql_preserves_bytes() {
        assert_eq!(
            team_budget_rows_sql(),
            format!(
                "SELECT {BURN_COLUMNS} FROM hv_inference_team_budget_burn
                  WHERE organization_id = ?1
                  ORDER BY utc_day DESC, pool, kind
                  LIMIT ?2"
            )
        );
    }
}
