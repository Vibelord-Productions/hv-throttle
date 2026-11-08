use std::collections::BTreeMap;

// The static I3 detector deliberately treats the trailing literal
// `#[cfg(test)]` module as the end of production SQL. Keep these non-production
// probes visible to rustdoc as well so placing hooks beside the measured
// statements cannot hide later queries from that detector.
#[cfg(any(test, doc))]
use std::cell::RefCell;

#[cfg(any(test, doc))]
use rusqlite::StatementStatus;
use rusqlite::{params, OptionalExtension};

use super::super::projection::checked_limit;
use super::super::wire::{
    BurnBucket, CapacityAlert, CapacityEvent, PoolSnapshot, ReservedCapacitySnapshot,
    SNAPSHOT_SCHEMA_V1,
};
use super::*;

// `ACQUIRED` is an intentionally tiny pre-handoff state. A full minute avoids
// flagging a live writer handoff while still making a stranded claim visible
// well before its booking epoch can silently end.
const ORPHANED_ACQUIRED_AFTER_MS: u64 = 60_000;

#[cfg(any(test, doc))]
#[derive(Clone, Debug, PartialEq, Eq)]
struct SnapshotStatementWork {
    label: &'static str,
    sql: String,
    vm_steps: i32,
    fullscan_steps: i32,
}

#[cfg(any(test, doc))]
thread_local! {
    static SNAPSHOT_WORK_PROBE: RefCell<Option<Vec<SnapshotStatementWork>>> =
        const { RefCell::new(None) };
}

#[cfg(any(test, doc))]
fn begin_snapshot_work_probe() {
    SNAPSHOT_WORK_PROBE.with(|probe| {
        assert!(
            probe.borrow_mut().replace(Vec::new()).is_none(),
            "snapshot work probe was already active on this test thread"
        );
    });
}

#[cfg(any(test, doc))]
fn take_snapshot_work_probe() -> Vec<SnapshotStatementWork> {
    SNAPSHOT_WORK_PROBE.with(|probe| {
        probe
            .borrow_mut()
            .take()
            .expect("snapshot work probe was not active on this test thread")
    })
}

#[cfg(any(test, doc))]
fn record_snapshot_statement(label: &'static str, statement: &rusqlite::Statement<'_>) {
    SNAPSHOT_WORK_PROBE.with(|probe| {
        let mut probe = probe.borrow_mut();
        let Some(records) = probe.as_mut() else {
            return;
        };
        records.push(SnapshotStatementWork {
            label,
            sql: statement.expanded_sql().unwrap_or_default(),
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
    });
}

pub(super) const RECOVERED_SUBMITTING_ALERT_QUERY: &str = "SELECT d.booking_id,b.pool_id
     FROM capacity_dispatches d
          INDEXED BY capacity_dispatches_recovered_submitting_alert
     JOIN capacity_bookings b ON b.booking_id=d.booking_id
     WHERE d.state='PROVISIONAL'
       AND d.terminal_kind='restart_recovered_submitting'
     ORDER BY d.terminal_ms DESC,d.dispatch_id LIMIT ?1";

pub(super) const EXPIRED_BOOKING_ALERT_QUERY: &str = "SELECT booking_id,pool_id
     FROM capacity_bookings INDEXED BY capacity_bookings_expired_alert
     WHERE state='EXPIRED'
     ORDER BY terminal_ms DESC,booking_id LIMIT ?1";

pub(super) const PROVISIONAL_ACCOUNTING_ALERT_QUERY: &str = "SELECT d.booking_id,b.pool_id
     FROM capacity_dispatches d INDEXED BY capacity_dispatches_recovery
     JOIN capacity_bookings b ON b.booking_id=d.booking_id
     WHERE d.state='PROVISIONAL'
     ORDER BY d.acquired_ms,d.dispatch_id LIMIT ?1";

impl Store {
    pub(in crate::reserved_capacity) fn snapshot_latest(
        &self,
        now_ms: u64,
        request_id: String,
        statuses: &BTreeMap<ReservedProvider, CapabilityStatus>,
    ) -> Result<ReservedCapacitySnapshot, ReservedError> {
        let result = self
            .open_reader()?
            .snapshot_latest(now_ms, request_id, statuses);
        if let Err(error) = &result {
            self.latch_authority_error(error);
        }
        result
    }
}

impl Reader {
    fn snapshot_latest(
        &self,
        now_ms: u64,
        request_id: String,
        statuses: &BTreeMap<ReservedProvider, CapabilityStatus>,
    ) -> Result<ReservedCapacitySnapshot, ReservedError> {
        self.conn
            .execute_batch("BEGIN DEFERRED TRANSACTION;")
            .map_err(|_| store_unavailable())?;
        let result = self.snapshot_latest_in_read_transaction(now_ms, request_id, statuses);
        match result {
            Ok(snapshot) => {
                self.conn
                    .execute_batch("COMMIT;")
                    .map_err(|_| store_unavailable())?;
                Ok(snapshot)
            }
            Err(error) => {
                let _ = self.conn.execute_batch("ROLLBACK;");
                Err(error)
            }
        }
    }

    /// Every component of one projection must observe the same SQLite
    /// snapshot. Without this explicit read transaction, a writer commit
    /// between the pool, booking, burn, and event statements can produce a
    /// response that never existed as authority state.
    fn snapshot_latest_in_read_transaction(
        &self,
        now_ms: u64,
        request_id: String,
        statuses: &BTreeMap<ReservedProvider, CapabilityStatus>,
    ) -> Result<ReservedCapacitySnapshot, ReservedError> {
        let (generation, latest_event_seq, source_updated_ms) = self
            .conn
            .query_row(
                "SELECT generation,latest_event_seq,updated_ms
                 FROM capacity_projection_meta WHERE slot=0",
                [],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .map_err(|_| store_unavailable())?;
        let pools = self.pool_snapshots(now_ms, statuses)?;
        let bookings = self.booking_tail(now_ms, &request_id)?;
        let burn = self.burn_tail()?;
        let (events, events_truncated) = self.event_latest()?;
        let mut alerts = build_alerts(&pools, &bookings);
        alerts.extend(self.current_condition_alerts(now_ms)?);
        let source_updated_ms = from_i64(source_updated_ms)?;
        Ok(ReservedCapacitySnapshot {
            schema: SNAPSHOT_SCHEMA_V1.to_owned(),
            projection_version: super::super::wire::PROJECTION_VERSION_V1,
            generation: from_i64(generation)?,
            generated_at: super::super::wire::unix_ms_to_rfc3339(now_ms),
            source_updated_at: super::super::wire::unix_ms_to_rfc3339(source_updated_ms),
            stale_ms: now_ms.saturating_sub(source_updated_ms),
            event_cursor: from_i64(latest_event_seq)?,
            events_truncated,
            burn_bucket_secs: self.limits.burn_bucket_secs,
            pools,
            bookings,
            burn,
            events,
            alerts,
        })
    }

    fn pool_snapshots(
        &self,
        now_ms: u64,
        statuses: &BTreeMap<ReservedProvider, CapabilityStatus>,
    ) -> Result<Vec<PoolSnapshot>, ReservedError> {
        let day_key = super::super::wire::unix_ms_to_day_key(now_ms);
        let mut statement = self
            .conn
            .prepare(
                "SELECT pool_id,provider,generation,allowed_models_json,
                        daily_authorized_micros,concurrency_ceiling,starts_per_epoch,
                        booking_epoch_secs
                 FROM reserved_pools ORDER BY pool_id",
            )
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                ))
            })
            .map_err(|_| store_unavailable())?;
        let mut pools = Vec::with_capacity(2);
        for row in rows {
            let row = row.map_err(|_| store_unavailable())?;
            let provider = match row.1.as_str() {
                "anthropic" => ReservedProvider::Anthropic,
                "openai" => ReservedProvider::OpenAi,
                _ => return Err(integrity("reserved-capacity pool has invalid provider")),
            };
            let models = serde_json::from_str::<Vec<String>>(&row.3)
                .map_err(|_| integrity("reserved-capacity allowed-model policy is malformed"))?;
            let epoch_ms = checked_mul(from_i64(row.7)?, 1_000)?;
            let epoch_start_ms = now_ms / epoch_ms * epoch_ms;
            let day = self
                .conn
                .query_row(
                    "SELECT authorized_micros,unbooked_available_micros,
                            committed_final_micros,provisional_consumed_micros
                     FROM reserved_pool_days WHERE pool_id=?1 AND day_key=?2",
                    params![row.0, day_key],
                    |record| {
                        Ok((
                            record.get::<_, i64>(0)?,
                            record.get::<_, i64>(1)?,
                            record.get::<_, i64>(2)?,
                            record.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|_| store_unavailable())?;
            // Pool cards claim current counters. Burn rows are bounded
            // historical observations, so source the card from the
            // trigger-maintained composite-key aggregate instead.
            let aggregate = self
                .conn
                .query_row(
                    BOOKING_DAY_TOTALS_LOOKUP_SQL,
                    params![row.0, day_key],
                    |record| {
                        Ok((
                            record.get::<_, i64>(0)?,
                            record.get::<_, i64>(1)?,
                            record.get::<_, i64>(2)?,
                        ))
                    },
                )
                .optional()
                .map_err(|_| store_unavailable())?;
            let epoch = self
                .conn
                .query_row(
                    "SELECT slot_ceiling,start_ceiling,booked_slots,booked_starts
                     FROM reserved_pool_epochs WHERE pool_id=?1 AND epoch_start_ms=?2",
                    params![row.0, to_i64(epoch_start_ms)?],
                    |record| {
                        Ok((
                            record.get::<_, i64>(0)?,
                            record.get::<_, i64>(1)?,
                            record.get::<_, i64>(2)?,
                            record.get::<_, i64>(3)?,
                        ))
                    },
                )
                .optional()
                .map_err(|_| store_unavailable())?;
            if day.is_some() != aggregate.is_some() {
                return Err(integrity(
                    "reserved-capacity pool-day aggregate is missing or orphaned",
                ));
            }
            let day = day.unwrap_or((row.4, row.4, 0, 0));
            let aggregate = aggregate.unwrap_or((0, 0, 0));
            let epoch = epoch.unwrap_or((row.5, row.6, 0, 0));
            pools.push(PoolSnapshot {
                pool_id: row.0,
                provider,
                status: statuses
                    .get(&provider)
                    .copied()
                    .unwrap_or(CapabilityStatus::StoreUnavailable),
                generation: from_i64(row.2)?,
                allowed_models: models,
                day_key: day_key.clone(),
                epoch_start: super::super::wire::unix_ms_to_rfc3339(epoch_start_ms),
                authorized_micros: from_i64(day.0)?,
                unbooked_available_micros: from_i64(day.1)?,
                booking_remaining_micros: from_i64(aggregate.0)?,
                active_holds_micros: from_i64(aggregate.1)?,
                committed_final_micros: from_i64(day.2)?,
                provisional_micros: from_i64(day.3)?,
                released_history_micros: from_i64(aggregate.2)?,
                concurrency_ceiling: from_i64(epoch.0)?,
                booked_slots: from_i64(epoch.2)?,
                starts_ceiling: from_i64(epoch.1)?,
                booked_starts: from_i64(epoch.3)?,
            });
        }
        Ok(pools)
    }

    fn booking_tail(
        &self,
        now_ms: u64,
        request_id: &str,
    ) -> Result<Vec<BookingResource>, ReservedError> {
        let mut statement = self
            .conn
            .prepare(
                "SELECT booking_id,authority_id,pool_id,pool_generation,provider,model,day_key,
                        epoch_start_ms,end_ms,original_hold_micros,remaining_micros,
                        active_dispatch_holds_micros,committed_final_micros,
                        provisional_consumed_micros,released_micros,concurrency_slots,
                        starts_reserved,starts_held,starts_consumed,active_dispatches,state,
                        resource_version,epoch_closed,created_ms,updated_ms,terminal_ms
                 FROM capacity_bookings
                 ORDER BY CASE state
                    WHEN 'ACTIVE' THEN 0 WHEN 'RESERVED' THEN 1 WHEN 'EXHAUSTED' THEN 2
                    WHEN 'EXPIRED' THEN 3 ELSE 4 END,
                    epoch_start_ms,updated_ms DESC,booking_id
                 LIMIT ?1",
            )
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map(
                params![checked_limit(self.limits.booking_table_limit)?],
                booking_from_row,
            )
            .map_err(|_| store_unavailable())?;
        let mut bookings = Vec::with_capacity(self.limits.booking_table_limit);
        for row in rows {
            bookings.push(
                row.map_err(|_| store_unavailable())?
                    .to_resource(now_ms, request_id.to_owned()),
            );
        }
        #[cfg(any(test, doc))]
        record_snapshot_statement("booking_tail", &statement);
        Ok(bookings)
    }

    fn burn_tail(&self) -> Result<Vec<BurnBucket>, ReservedError> {
        let mut output = Vec::with_capacity(self.limits.burn_bucket_limit * 2);
        for pool_id in [
            super::super::config::RESERVED_ANTHROPIC_POOL_ID,
            super::super::config::RESERVED_OPENAI_POOL_ID,
        ] {
            let mut statement = self
                .conn
                .prepare(
                    "SELECT pool_id,day_key,bucket_start_ms,unbooked_available_micros,
                            booking_remaining_micros,active_holds_micros,
                            committed_final_micros,provisional_micros,released_history_micros
                     FROM capacity_burn_buckets WHERE pool_id=?1
                     ORDER BY bucket_start_ms DESC LIMIT ?2",
                )
                .map_err(|_| store_unavailable())?;
            let rows = statement
                .query_map(
                    params![pool_id, checked_limit(self.limits.burn_bucket_limit)?],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, i64>(2)?,
                            row.get::<_, i64>(3)?,
                            row.get::<_, i64>(4)?,
                            row.get::<_, i64>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, i64>(7)?,
                            row.get::<_, i64>(8)?,
                        ))
                    },
                )
                .map_err(|_| store_unavailable())?;
            for row in rows {
                let row = row.map_err(|_| store_unavailable())?;
                output.push(BurnBucket {
                    pool_id: row.0,
                    day_key: row.1,
                    bucket_start: super::super::wire::unix_ms_to_rfc3339(from_i64(row.2)?),
                    bucket_start_ms: from_i64(row.2)?,
                    unbooked_available_micros: from_i64(row.3)?,
                    booking_remaining_micros: from_i64(row.4)?,
                    active_holds_micros: from_i64(row.5)?,
                    committed_final_micros: from_i64(row.6)?,
                    provisional_micros: from_i64(row.7)?,
                    released_history_micros: from_i64(row.8)?,
                });
            }
            #[cfg(any(test, doc))]
            record_snapshot_statement(
                if pool_id == super::super::config::RESERVED_ANTHROPIC_POOL_ID {
                    "burn_tail_anthropic"
                } else {
                    "burn_tail_openai"
                },
                &statement,
            );
        }
        output.sort_by(|left, right| left.bucket_start.cmp(&right.bucket_start));
        Ok(output)
    }

    fn event_latest(&self) -> Result<(Vec<CapacityEvent>, bool), ReservedError> {
        let fetch_limit = self.limits.event_limit.checked_add(1).ok_or_else(|| {
            ReservedError::new(ErrorCode::InvalidRequest, "event limit overflowed")
        })?;
        let mut statement = self
            .conn
            .prepare(
                "SELECT seq,booking_id,pool_id,kind,resource_version,payload_json,created_ms
                 FROM capacity_events ORDER BY seq DESC LIMIT ?1",
            )
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map(params![checked_limit(fetch_limit)?], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(|_| store_unavailable())?;
        let mut events = Vec::with_capacity(fetch_limit);
        for row in rows {
            let row = row.map_err(|_| store_unavailable())?;
            events.push(CapacityEvent {
                seq: from_i64(row.0)?,
                booking_id: row.1,
                pool_id: row.2,
                kind: row.3,
                resource_version: row.4.map(from_i64).transpose()?,
                payload: serde_json::from_str(&row.5)
                    .map_err(|_| integrity("reserved-capacity event payload is malformed"))?,
                created_at: super::super::wire::unix_ms_to_rfc3339(from_i64(row.6)?),
            });
        }
        #[cfg(any(test, doc))]
        record_snapshot_statement("event_latest", &statement);
        let truncated = events.len() > self.limits.event_limit;
        events.truncate(self.limits.event_limit);
        events.reverse();
        Ok((events, truncated))
    }

    fn current_condition_alerts(&self, now_ms: u64) -> Result<Vec<CapacityAlert>, ReservedError> {
        let mut alerts = Vec::new();
        let limit = checked_limit(self.limits.booking_table_limit)?;

        if let Some(cutoff_ms) = now_ms.checked_sub(ORPHANED_ACQUIRED_AFTER_MS) {
            let mut statement = self
                .conn
                .prepare(
                    "SELECT d.booking_id,b.pool_id
                     FROM capacity_dispatches d
                     JOIN capacity_bookings b ON b.booking_id=d.booking_id
                     WHERE d.state='ACQUIRED' AND d.acquired_ms<=?1
                     ORDER BY d.acquired_ms,d.dispatch_id LIMIT ?2",
                )
                .map_err(|_| store_unavailable())?;
            let rows = statement
                .query_map(params![to_i64(cutoff_ms)?, limit], |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
                })
                .map_err(|_| store_unavailable())?;
            for row in rows {
                let (booking_id, pool_id) = row.map_err(|_| store_unavailable())?;
                alerts.push(CapacityAlert {
                    code: "orphan_hold".to_owned(),
                    pool_id: Some(pool_id),
                    booking_id: Some(booking_id),
                    message: "dispatch remained ACQUIRED without transport handoff".to_owned(),
                });
            }
            #[cfg(any(test, doc))]
            record_snapshot_statement("alert_orphaned_acquired", &statement);
        }

        let mut statement = self
            .conn
            .prepare(RECOVERED_SUBMITTING_ALERT_QUERY)
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map(params![limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| store_unavailable())?;
        for row in rows {
            let (booking_id, pool_id) = row.map_err(|_| store_unavailable())?;
            alerts.push(CapacityAlert {
                code: "recovered_submitting".to_owned(),
                pool_id: Some(pool_id),
                booking_id: Some(booking_id),
                message: "restart recovered an outcome-unknown SUBMITTING dispatch".to_owned(),
            });
        }
        #[cfg(any(test, doc))]
        record_snapshot_statement("alert_recovered_submitting", &statement);

        // Provisional accounting is a dispatch lifecycle condition, not a
        // property of whichever UTC pool day happens to be current. Reading
        // the state-prefixed recovery index keeps this persistent across day
        // rollover, bounded by the response limit, and self-clearing when a
        // correction moves the dispatch to CORRECTED.
        let mut statement = self
            .conn
            .prepare(PROVISIONAL_ACCOUNTING_ALERT_QUERY)
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map(params![limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| store_unavailable())?;
        for row in rows {
            let (booking_id, pool_id) = row.map_err(|_| store_unavailable())?;
            alerts.push(CapacityAlert {
                code: "accounting_provisional".to_owned(),
                pool_id: Some(pool_id),
                booking_id: Some(booking_id),
                message: "provider outcome requires accounting review".to_owned(),
            });
        }
        #[cfg(any(test, doc))]
        record_snapshot_statement("alert_provisional_accounting", &statement);

        let mut statement = self
            .conn
            .prepare(EXPIRED_BOOKING_ALERT_QUERY)
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map(params![limit], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(|_| store_unavailable())?;
        for row in rows {
            let (booking_id, pool_id) = row.map_err(|_| store_unavailable())?;
            alerts.push(CapacityAlert {
                code: ErrorCode::BookingExpired.as_str().to_owned(),
                pool_id: Some(pool_id),
                booking_id: Some(booking_id),
                message: "capacity booking has expired".to_owned(),
            });
        }
        #[cfg(any(test, doc))]
        record_snapshot_statement("alert_expired_booking", &statement);

        let mut statement = self
            .conn
            .prepare(
                "SELECT pool_id FROM reserved_pools
                 WHERE degraded_reason='actual_exceeded_hold'
                 ORDER BY pool_id LIMIT 2",
            )
            .map_err(|_| store_unavailable())?;
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|_| store_unavailable())?;
        for row in rows {
            alerts.push(CapacityAlert {
                code: ErrorCode::ActualExceededHold.as_str().to_owned(),
                pool_id: Some(row.map_err(|_| store_unavailable())?),
                booking_id: None,
                message: "reported actual usage exceeded the durable hard hold".to_owned(),
            });
        }

        Ok(alerts)
    }
}

fn build_alerts(pools: &[PoolSnapshot], bookings: &[BookingResource]) -> Vec<CapacityAlert> {
    let mut alerts = Vec::new();
    for pool in pools {
        if !matches!(
            pool.status,
            CapabilityStatus::Ready | CapabilityStatus::Disabled
        ) {
            // Credential and policy details remain on the redacted pool
            // status. The external alert vocabulary deliberately collapses
            // those readiness failures to the stable v1 condition code.
            let code = match pool.status {
                CapabilityStatus::CredentialMissing
                | CapabilityStatus::CredentialGenerationMismatch
                | CapabilityStatus::PolicyMismatch => ErrorCode::CredentialDegraded.as_str(),
                _ => pool.status.as_str(),
            };
            alerts.push(CapacityAlert {
                code: code.to_owned(),
                pool_id: Some(pool.pool_id.clone()),
                booking_id: None,
                message: "reserved-capacity pool is not ready".to_owned(),
            });
        }
        if pool.status != CapabilityStatus::Disabled
            && pool.authorized_micros > 0
            && pool.unbooked_available_micros == 0
        {
            alerts.push(CapacityAlert {
                code: ErrorCode::MoneyUnavailable.as_str().to_owned(),
                pool_id: Some(pool.pool_id.clone()),
                booking_id: None,
                message: "pool-day money is fully reserved or consumed".to_owned(),
            });
        }
        if pool.status != CapabilityStatus::Disabled
            && pool.concurrency_ceiling > 0
            && pool.booked_slots >= pool.concurrency_ceiling
        {
            alerts.push(CapacityAlert {
                code: ErrorCode::SlotsUnavailable.as_str().to_owned(),
                pool_id: Some(pool.pool_id.clone()),
                booking_id: None,
                message: "current pool epoch has no unbooked slots".to_owned(),
            });
        }
        if pool.status != CapabilityStatus::Disabled
            && pool.starts_ceiling > 0
            && pool.booked_starts >= pool.starts_ceiling
        {
            alerts.push(CapacityAlert {
                code: ErrorCode::StartsUnavailable.as_str().to_owned(),
                pool_id: Some(pool.pool_id.clone()),
                booking_id: None,
                message: "current pool epoch has no unbooked starts".to_owned(),
            });
        }
    }
    for booking in bookings {
        if booking.state == BookingState::Exhausted {
            alerts.push(CapacityAlert {
                code: ErrorCode::BookingExhausted.as_str().to_owned(),
                pool_id: Some(booking.pool_id.clone()),
                booking_id: Some(booking.booking_id.clone()),
                message: "capacity booking has no remaining money or starts".to_owned(),
            });
        }
        if booking.epoch_closed && booking.active_dispatches > 0 {
            alerts.push(CapacityAlert {
                code: "epoch_closed".to_owned(),
                pool_id: Some(booking.pool_id.clone()),
                booking_id: Some(booking.booking_id.clone()),
                message: "booking epoch closed with an active dispatch".to_owned(),
            });
        }
    }
    alerts
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeSet, HashMap};
    use std::ffi::OsString;
    use std::path::{Path, PathBuf};

    use rusqlite::{Connection, OpenFlags};

    use super::*;
    use crate::reserved_capacity::{
        AcquireDispatch, CreateBooking, CreateBookingRequest, DefinitiveSettlement,
        DispatchAcquireOutcome, MarkSubmittingOutcome, ProjectionLimits, ReleaseBooking,
        RequestDigest, ReservedCapacityPolicy, ReservedCapacityService, ReservedCredentials,
        ReservedPoolPolicy, ReservedProvider,
    };

    const BOOKING_LIMIT: usize = 4;
    const EVENT_LIMIT: usize = 5;
    const BURN_LIMIT: usize = 3;
    const SMALL_HISTORY: usize = 8;
    const LARGE_HISTORY: usize = 512;
    const EPOCH_START: &str = "2026-08-10T12:00:00Z";

    #[derive(Debug)]
    struct DirectStatementWork {
        rows: usize,
        vm_steps: i32,
        fullscan_steps: i32,
    }

    #[test]
    fn snapshot_growing_history_keeps_statement_work_bounded_and_detects_full_scan() {
        let (small_service, small_directory) = seeded_service(SMALL_HISTORY);
        let (large_service, large_directory) = seeded_service(LARGE_HISTORY);
        let snapshot_at =
            super::super::super::wire::parse_rfc3339_utc_ms(EPOCH_START).unwrap() + 600_000;

        let (small_snapshot, small_work) = measured_snapshot(&small_service, snapshot_at);
        let (large_snapshot, large_work) = measured_snapshot(&large_service, snapshot_at);

        for snapshot in [&small_snapshot, &large_snapshot] {
            assert_eq!(snapshot.bookings.len(), BOOKING_LIMIT);
            assert_eq!(snapshot.events.len(), EVENT_LIMIT);
            assert!(snapshot.events_truncated);
            assert!(snapshot.burn.len() <= BURN_LIMIT * 2);
            assert_eq!(
                snapshot
                    .burn
                    .iter()
                    .filter(|bucket| {
                        bucket.pool_id == super::super::super::config::RESERVED_ANTHROPIC_POOL_ID
                    })
                    .count(),
                BURN_LIMIT,
                "the burn limit must bind against populated production history"
            );
        }

        let expected_labels = [
            "booking_tail",
            "burn_tail_anthropic",
            "burn_tail_openai",
            "event_latest",
            "alert_orphaned_acquired",
            "alert_recovered_submitting",
            "alert_provisional_accounting",
            "alert_expired_booking",
        ];
        assert_eq!(
            small_work
                .iter()
                .map(|record| record.label)
                .collect::<Vec<_>>(),
            expected_labels.to_vec()
        );
        assert!(
            small_work.iter().all(|record| !record.sql.is_empty()),
            "every measured statement must retain its actual prepared SQL"
        );
        assert!(
            small_work.iter().all(|record| record.vm_steps > 0),
            "every labeled production statement must prove that the VM probe is live"
        );
        assert_eq!(
            large_work, small_work,
            "VM and full-scan work for every growing-table statement must be history-independent"
        );

        let production_booking = large_work
            .iter()
            .find(|record| record.label == "booking_tail")
            .expect("booking-tail statement was measured");
        let sabotaged_sql = production_booking.sql.replacen(
            "FROM capacity_bookings",
            "FROM capacity_bookings NOT INDEXED",
            1,
        );
        assert_ne!(
            sabotaged_sql, production_booking.sql,
            "negative control must mutate the captured production statement"
        );

        let small_sabotage = measure_direct_statement(
            &small_directory.join(super::super::DATABASE_FILE),
            &sabotaged_sql,
        );
        let large_sabotage = measure_direct_statement(
            &large_directory.join(super::super::DATABASE_FILE),
            &sabotaged_sql,
        );
        assert_eq!(small_sabotage.rows, BOOKING_LIMIT);
        assert_eq!(large_sabotage.rows, BOOKING_LIMIT);
        let minimum_fullscan_growth = i32::try_from((LARGE_HISTORY - SMALL_HISTORY) / 2).unwrap();
        assert!(
            large_sabotage.fullscan_steps - small_sabotage.fullscan_steps
                >= minimum_fullscan_growth,
            "NOT INDEXED must expose table-size work: small={small_sabotage:?}, large={large_sabotage:?}"
        );
        assert!(
            large_sabotage.vm_steps > small_sabotage.vm_steps,
            "the sabotaged VM work must grow with history: small={small_sabotage:?}, large={large_sabotage:?}"
        );
        assert!(
            large_sabotage.fullscan_steps > production_booking.fullscan_steps
                && large_sabotage.vm_steps > production_booking.vm_steps,
            "the negative control must be measurably worse than the production large-history query"
        );

        drop((small_service, large_service));
        std::fs::remove_dir_all(small_directory).unwrap();
        std::fs::remove_dir_all(large_directory).unwrap();
    }

    fn measured_snapshot(
        service: &ReservedCapacityService,
        now_ms: u64,
    ) -> (ReservedCapacitySnapshot, Vec<SnapshotStatementWork>) {
        begin_snapshot_work_probe();
        let snapshot = service.snapshot(now_ms, 0, None);
        let work = take_snapshot_work_probe();
        (snapshot.unwrap(), work)
    }

    fn measure_direct_statement(path: &Path, sql: &str) -> DirectStatementWork {
        let connection = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .unwrap();
        connection.execute_batch("PRAGMA query_only=ON;").unwrap();
        let mut statement = connection.prepare(sql).unwrap();
        begin_snapshot_work_probe();
        let rows = {
            let mut rows = statement.query([]).unwrap();
            let mut count = 0;
            while rows.next().unwrap().is_some() {
                count += 1;
            }
            count
        };
        record_snapshot_statement("booking_tail_not_indexed", &statement);
        let mut work = take_snapshot_work_probe();
        assert_eq!(work.len(), 1);
        let work = work.pop().unwrap();
        DirectStatementWork {
            rows,
            vm_steps: work.vm_steps,
            fullscan_steps: work.fullscan_steps,
        }
    }

    fn seeded_service(history_len: usize) -> (ReservedCapacityService, PathBuf) {
        let directory = std::env::temp_dir().join(format!(
            "throttle-reserved-snapshot-work-{history_len}-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&directory).unwrap();
        let epoch_start_ms = super::super::super::wire::parse_rfc3339_utc_ms(EPOCH_START).unwrap();
        let service = ReservedCapacityService::open_with_credentials(
            &directory,
            test_policy(),
            test_credentials(),
            "local-install:snapshot-work".to_owned(),
            epoch_start_ms - 60_000,
        )
        .unwrap();

        for index in 0..history_len {
            let operation_ms = epoch_start_ms + u64::try_from(index).unwrap() * 1_000;
            let booking = service
                .create_booking(create_command(index), operation_ms)
                .unwrap();
            let dispatch = match service
                .claim_dispatch(
                    acquire_command(&booking.booking_id, index),
                    operation_ms + 1,
                )
                .unwrap()
            {
                DispatchAcquireOutcome::Acquired(dispatch) => dispatch,
                DispatchAcquireOutcome::Replay(_) => panic!("first dispatch claim replayed"),
            };
            assert!(matches!(
                service
                    .mark_submitting(&dispatch.dispatch_id, operation_ms + 2)
                    .unwrap(),
                MarkSubmittingOutcome::SendOnce(_)
            ));
            service
                .complete_definitive(
                    DefinitiveSettlement {
                        dispatch_id: dispatch.dispatch_id,
                        actual_micros: 3,
                        token_spend_json: Some(
                            r#"{"uncached_input":1,"cache_read":1,"cache_creation":0,"output":1}"#
                                .to_owned(),
                        ),
                    },
                    operation_ms + 3,
                )
                .unwrap();
            service
                .release_booking(
                    release_command(&booking.booking_id, index),
                    operation_ms + 4,
                )
                .unwrap();
        }

        (service, directory)
    }

    fn test_policy() -> ReservedCapacityPolicy {
        let pool = |provider| ReservedPoolPolicy {
            provider,
            enabled: true,
            generation: 1,
            daily_authorized_micros: 1_000_000,
            concurrency_slots: 1_024,
            starts_per_epoch: 1_024,
            max_output_tokens: 1_024,
            allowed_models: BTreeSet::from([match provider {
                ReservedProvider::Anthropic => "claude-sonnet-5".to_owned(),
                ReservedProvider::OpenAi => "gpt-5.4".to_owned(),
            }]),
        };
        ReservedCapacityPolicy {
            enabled: true,
            booking_epoch_secs: 3_600,
            max_future_epochs: 24,
            projection: ProjectionLimits {
                booking_table_limit: BOOKING_LIMIT,
                event_limit: EVENT_LIMIT,
                burn_bucket_secs: 1,
                burn_bucket_limit: BURN_LIMIT,
            },
            anthropic: pool(ReservedProvider::Anthropic),
            openai: pool(ReservedProvider::OpenAi),
        }
    }

    fn test_credentials() -> ReservedCredentials {
        let values = HashMap::from([
            ("ANTHROPIC_API_KEY2", "anthropic-test-secret"),
            ("OPENAI_API_KEY", "openai-test-secret"),
        ]);
        ReservedCredentials::from_lookup(b"snapshot-work-test-key", move |name| {
            values.get(name).map(OsString::from)
        })
        .unwrap()
    }

    fn create_command(index: usize) -> CreateBooking {
        let request = CreateBookingRequest {
            schema: super::super::super::wire::BOOKING_SCHEMA_V1.to_owned(),
            provider: ReservedProvider::Anthropic,
            model: "claude-sonnet-5".to_owned(),
            epoch_start: EPOCH_START.to_owned(),
            hold_micros: 10,
            concurrency_slots: 1,
            starts: 1,
        };
        let body = serde_json::to_vec(&request).unwrap();
        let digest = RequestDigest::from_exact_body(&body).canonical_header();
        CreateBooking::from_exact_body(format!("snapshot-booking-{index:04}"), &digest, &body)
            .unwrap()
    }

    fn acquire_command(booking_id: &str, index: usize) -> AcquireDispatch {
        let body = br#"{"model":"claude-sonnet-5","max_tokens":1024}"#;
        let digest = RequestDigest::from_exact_body(body).canonical_header();
        AcquireDispatch::verify(
            booking_id,
            format!("snapshot-dispatch-{index:04}"),
            &digest,
            body,
            ReservedProvider::Anthropic,
            "claude-sonnet-5",
            5,
            "pricing-v1",
        )
        .unwrap()
    }

    fn release_command(booking_id: &str, index: usize) -> ReleaseBooking {
        let body = b"{}";
        let digest = RequestDigest::from_exact_body(body).canonical_header();
        ReleaseBooking::verify(
            booking_id,
            format!("snapshot-release-{index:04}"),
            &digest,
            body,
        )
        .unwrap()
    }
}
