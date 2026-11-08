use rusqlite::Connection;

use super::*;

const MAX_REPORTED_VIOLATIONS: usize = 100;

pub(super) fn audit_connection(conn: &Connection) -> Result<ConservationReport, ReservedError> {
    conn.execute_batch("BEGIN DEFERRED TRANSACTION;")
        .map_err(|_| store_unavailable())?;
    let result = audit_connection_in_read_transaction(conn);
    match result {
        Ok(report) => {
            conn.execute_batch("COMMIT;")
                .map_err(|_| store_unavailable())?;
            Ok(report)
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK;");
            Err(error)
        }
    }
}

fn audit_connection_in_read_transaction(
    conn: &Connection,
) -> Result<ConservationReport, ReservedError> {
    let checked_bookings = count(conn, "capacity_bookings")?;
    let checked_pool_days = count(conn, "reserved_pool_days")?;
    let checked_pool_epochs = count(conn, "reserved_pool_epochs")?;
    let mut violations = Vec::new();

    collect_foreign_key_violations(conn, &mut violations)?;
    collect_booking_equations(conn, &mut violations)?;
    collect_dispatch_equations(conn, &mut violations)?;
    collect_dispatch_state_equations(conn, &mut violations)?;
    collect_usage_entry_equations(conn, &mut violations)?;
    collect_booking_day_aggregate_equations(conn, &mut violations)?;
    collect_pool_day_equations(conn, &mut violations)?;
    collect_pool_epoch_equations(conn, &mut violations)?;
    collect_projection_meta_equations(conn, &mut violations)?;
    collect_latest_burn_bucket_equations(conn, &mut violations)?;

    Ok(ConservationReport {
        ok: violations.is_empty(),
        checked_bookings,
        checked_pool_days,
        checked_pool_epochs,
        violations,
    })
}

fn collect_foreign_key_violations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare("PRAGMA foreign_key_check")
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, Option<i64>>(1)?,
                row.get::<_, String>(2)?,
            ))
        })
        .map_err(|_| store_unavailable())?;
    for row in rows {
        let (table, rowid, parent) = row.map_err(|_| store_unavailable())?;
        push_violation(
            violations,
            "foreign_key",
            format!(
                "{table}:{}",
                rowid.map_or_else(|| "unknown".to_owned(), |id| id.to_string())
            ),
            &format!("row references a missing {parent} parent"),
        );
    }
    Ok(())
}

fn collect_booking_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "SELECT booking_id FROM capacity_bookings
             WHERE original_hold_micros != remaining_micros
                    + active_dispatch_holds_micros
                    + committed_final_micros
                    + provisional_consumed_micros
                    + released_micros
                OR active_dispatches > concurrency_slots
                OR starts_held + starts_consumed > starts_reserved
                OR ((state IN ('RELEASED','EXPIRED')) != (terminal_ms IS NOT NULL))
             ORDER BY booking_id",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| store_unavailable())?;
    for row in rows {
        push_violation(
            violations,
            "booking",
            row.map_err(|_| store_unavailable())?,
            "original = remaining + active + final + provisional + released",
        );
    }
    Ok(())
}

fn collect_dispatch_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "SELECT b.booking_id,
                    b.active_dispatches,
                    b.active_dispatch_holds_micros,
                    b.starts_held,
                    b.starts_consumed,
                    b.committed_final_micros,
                    b.provisional_consumed_micros,
                    COALESCE(SUM(CASE WHEN d.state IN ('ACQUIRED','SUBMITTING') THEN 1 ELSE 0 END),0),
                    COALESCE(SUM(CASE WHEN d.state IN ('ACQUIRED','SUBMITTING') THEN d.held_micros ELSE 0 END),0),
                    COALESCE(SUM(d.start_held),0),
                    COALESCE(SUM(d.start_consumed),0),
                    COALESCE(SUM(d.final_micros),0),
                    COALESCE(SUM(d.provisional_micros),0)
             FROM capacity_bookings b
             LEFT JOIN capacity_dispatches d ON d.booking_id=b.booking_id
             GROUP BY b.booking_id
             ORDER BY b.booking_id",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, i64>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, i64>(5)?,
                row.get::<_, i64>(6)?,
                row.get::<_, i64>(7)?,
                row.get::<_, i64>(8)?,
                row.get::<_, i64>(9)?,
                row.get::<_, i64>(10)?,
                row.get::<_, i64>(11)?,
                row.get::<_, i64>(12)?,
            ))
        })
        .map_err(|_| store_unavailable())?;
    for row in rows {
        let row = row.map_err(|_| store_unavailable())?;
        if (row.1, row.2, row.3, row.4, row.5, row.6)
            != (row.7, row.8, row.9, row.10, row.11, row.12)
        {
            push_violation(
                violations,
                "booking_dispatches",
                row.0,
                "booking dispatch counters = durable dispatch receipts",
            );
        }
    }
    Ok(())
}

fn collect_usage_entry_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "SELECT d.dispatch_id
             FROM capacity_dispatches d
             LEFT JOIN capacity_usage_entries u ON u.dispatch_id=d.dispatch_id
             GROUP BY d.dispatch_id
             HAVING NOT (
                COALESCE(SUM(CASE
                    WHEN u.entry_id IS NOT NULL AND u.booking_id != d.booking_id THEN 1
                    ELSE 0 END),0)=0
                AND COALESCE(SUM(CASE
                    WHEN u.entry_id IS NOT NULL AND u.held_micros != d.held_micros THEN 1
                    ELSE 0 END),0)=0
                AND (
                    (d.state IN ('ACQUIRED','SUBMITTING') AND COUNT(u.entry_id)=0)
                    OR
                    (d.state='FINAL'
                        AND COUNT(u.entry_id)=1
                        AND SUM(CASE WHEN u.kind='final' THEN 1 ELSE 0 END)=1
                        AND COALESCE(SUM(u.final_micros),0)=d.final_micros
                        AND COALESCE(SUM(u.provisional_micros),0)=0
                        AND COALESCE(SUM(u.released_micros),0)=d.held_micros-d.final_micros
                        AND d.provisional_micros=0)
                    OR
                    (d.state='PROVISIONAL'
                        AND COUNT(u.entry_id)=1
                        AND SUM(CASE WHEN u.kind IN ('provisional','actual_exceeded_hold')
                            THEN 1 ELSE 0 END)=1
                        AND COALESCE(SUM(u.final_micros),0)=0
                        AND COALESCE(SUM(u.provisional_micros),0)=d.provisional_micros
                        AND d.provisional_micros=d.held_micros
                        AND COALESCE(SUM(u.released_micros),0)=0)
                    OR
                    (d.state='RECOVERED_ACQUIRED'
                        AND COUNT(u.entry_id)=1
                        AND SUM(CASE WHEN u.kind='recovered_acquired' THEN 1 ELSE 0 END)=1
                        AND COALESCE(SUM(u.final_micros),0)=0
                        AND COALESCE(SUM(u.provisional_micros),0)=0
                        AND COALESCE(SUM(u.released_micros),0)=d.held_micros)
                    OR
                    (d.state='CORRECTED'
                        AND COUNT(u.entry_id)=2
                        AND SUM(CASE WHEN u.kind IN ('provisional','actual_exceeded_hold')
                            THEN 1 ELSE 0 END)=1
                        AND SUM(CASE WHEN u.kind='correction' THEN 1 ELSE 0 END)=1
                        AND SUM(CASE WHEN u.kind='correction'
                            AND EXISTS (
                                SELECT 1 FROM capacity_usage_entries prior
                                WHERE prior.entry_id=u.supersedes_entry_id
                                  AND prior.dispatch_id=d.dispatch_id
                                  AND prior.kind IN ('provisional','actual_exceeded_hold')
                            ) THEN 1 ELSE 0 END)=1
                        AND COALESCE(SUM(u.final_micros),0)=d.final_micros
                        AND COALESCE(SUM(u.provisional_micros),0)=d.held_micros
                        AND COALESCE(SUM(u.released_micros),0)=d.held_micros-d.final_micros
                        AND d.provisional_micros=0)
                )
             )
             ORDER BY d.dispatch_id",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| store_unavailable())?;
    for row in rows {
        push_violation(
            violations,
            "usage_entries",
            row.map_err(|_| store_unavailable())?,
            "dispatch state = complete append-only usage evidence",
        );
    }
    Ok(())
}

fn collect_dispatch_state_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "SELECT dispatch_id FROM capacity_dispatches
             WHERE NOT (
                (state='ACQUIRED'
                    AND start_held=1 AND start_consumed=0
                    AND transport_handoff_ms IS NULL AND terminal_ms IS NULL
                    AND terminal_kind IS NULL AND usage_completeness IS NULL
                    AND final_micros=0 AND provisional_micros=0)
                OR
                (state='SUBMITTING'
                    AND start_held=0 AND start_consumed=1
                    AND transport_handoff_ms IS NOT NULL AND terminal_ms IS NULL
                    AND terminal_kind IS NULL AND usage_completeness IS NULL
                    AND final_micros=0 AND provisional_micros=0)
                OR
                (state='FINAL'
                    AND start_held=0 AND start_consumed=1
                    AND transport_handoff_ms IS NOT NULL AND terminal_ms IS NOT NULL
                    AND terminal_kind='definitive_usage'
                    AND usage_completeness='definitive'
                    AND provisional_micros=0)
                OR
                (state='PROVISIONAL'
                    AND start_held=0 AND start_consumed=1
                    AND transport_handoff_ms IS NOT NULL AND terminal_ms IS NOT NULL
                    AND terminal_kind IS NOT NULL AND length(terminal_kind)>0
                    AND usage_completeness IS NOT NULL AND length(usage_completeness)>0
                    AND final_micros=0 AND provisional_micros=held_micros)
                OR
                (state='RECOVERED_ACQUIRED'
                    AND start_held=0 AND start_consumed=0
                    AND transport_handoff_ms IS NULL AND terminal_ms IS NOT NULL
                    AND terminal_kind='restart_recovered_acquired'
                    AND usage_completeness='absent'
                    AND final_micros=0 AND provisional_micros=0)
                OR
                (state='CORRECTED'
                    AND start_held=0 AND start_consumed=1
                    AND transport_handoff_ms IS NOT NULL AND terminal_ms IS NOT NULL
                    AND terminal_kind='usage_correction'
                    AND usage_completeness='definitive'
                    AND provisional_micros=0)
             )
             ORDER BY dispatch_id",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| store_unavailable())?;
    for row in rows {
        push_violation(
            violations,
            "dispatch_state",
            row.map_err(|_| store_unavailable())?,
            "dispatch state = exact handoff, start, terminal, and accounting evidence shape",
        );
    }
    Ok(())
}

/// Compare the constant-size write-path aggregate with its full-history
/// oracle. This intentionally remains an O(history) maintenance audit; normal
/// authority writes and polled snapshots never execute it.
fn collect_booking_day_aggregate_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "WITH history AS (
                SELECT pool_id,day_key,
                       COALESCE(SUM(remaining_micros),0) AS remaining_micros,
                       COALESCE(SUM(active_dispatch_holds_micros),0)
                           AS active_dispatch_holds_micros,
                       COALESCE(SUM(committed_final_micros),0) AS committed_final_micros,
                       COALESCE(SUM(provisional_consumed_micros),0)
                           AS provisional_consumed_micros,
                       COALESCE(SUM(released_micros),0) AS released_micros
                FROM capacity_bookings
                GROUP BY pool_id,day_key
             ), keys AS (
                SELECT pool_id,day_key FROM reserved_pool_days
                UNION
                SELECT pool_id,day_key FROM history
                UNION
                SELECT pool_id,day_key FROM capacity_booking_day_totals
             )
             SELECT keys.pool_id,keys.day_key
             FROM keys
             LEFT JOIN history h
               ON h.pool_id=keys.pool_id AND h.day_key=keys.day_key
             LEFT JOIN capacity_booking_day_totals a
               ON a.pool_id=keys.pool_id AND a.day_key=keys.day_key
             WHERE a.pool_id IS NULL
                OR COALESCE(a.remaining_micros,0) != COALESCE(h.remaining_micros,0)
                OR COALESCE(a.active_dispatch_holds_micros,0)
                    != COALESCE(h.active_dispatch_holds_micros,0)
                OR COALESCE(a.committed_final_micros,0)
                    != COALESCE(h.committed_final_micros,0)
                OR COALESCE(a.provisional_consumed_micros,0)
                    != COALESCE(h.provisional_consumed_micros,0)
                OR COALESCE(a.released_micros,0) != COALESCE(h.released_micros,0)
             ORDER BY keys.pool_id,keys.day_key",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })
        .map_err(|_| store_unavailable())?;
    for row in rows {
        let (pool_id, day_key) = row.map_err(|_| store_unavailable())?;
        push_violation(
            violations,
            "booking_day_aggregate",
            format!("{pool_id}:{day_key}"),
            "materialized booking totals = full booking history",
        );
    }
    Ok(())
}

fn collect_pool_day_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "SELECT d.pool_id,d.day_key,d.authorized_micros,d.unbooked_available_micros,
                    d.committed_final_micros,d.provisional_consumed_micros,
                    COALESCE(a.remaining_micros,0),
                    COALESCE(a.active_dispatch_holds_micros,0),
                    COALESCE(a.committed_final_micros,0),
                    COALESCE(a.provisional_consumed_micros,0)
             FROM reserved_pool_days d
             LEFT JOIN capacity_booking_day_totals a
                ON a.pool_id=d.pool_id AND a.day_key=d.day_key
             ORDER BY d.pool_id,d.day_key",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| {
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
                row.get::<_, i64>(9)?,
            ))
        })
        .map_err(|_| store_unavailable())?;
    for row in rows {
        let row = row.map_err(|_| store_unavailable())?;
        let authorized = u128::try_from(row.2).ok();
        let conserved =
            [row.3, row.6, row.7, row.4, row.5]
                .into_iter()
                .try_fold(0u128, |sum, value| {
                    u128::try_from(value)
                        .ok()
                        .and_then(|value| sum.checked_add(value))
                });
        if conserved != authorized || row.4 != row.8 || row.5 != row.9 {
            push_violation(
                violations,
                "pool_day",
                format!("{}:{}", row.0, row.1),
                "authorized = unbooked + booking remaining + active + final + provisional",
            );
        }
    }
    Ok(())
}

fn collect_pool_epoch_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "WITH booking_totals AS (
                SELECT pool_id,epoch_start_ms,
                       COALESCE(SUM(CASE
                           WHEN state IN ('RELEASED','EXPIRED') THEN 0
                           ELSE concurrency_slots END),0) AS booked_slots,
                       COALESCE(SUM(CASE
                           WHEN state IN ('RELEASED','EXPIRED') THEN starts_consumed
                           ELSE starts_reserved END),0) AS booked_starts
                FROM capacity_bookings
                GROUP BY pool_id,epoch_start_ms
             ), keys AS (
                SELECT pool_id,epoch_start_ms FROM reserved_pool_epochs
                UNION
                SELECT pool_id,epoch_start_ms FROM booking_totals
             )
             SELECT keys.pool_id,keys.epoch_start_ms
             FROM keys
             LEFT JOIN reserved_pool_epochs e
               ON e.pool_id=keys.pool_id AND e.epoch_start_ms=keys.epoch_start_ms
             LEFT JOIN booking_totals b
               ON b.pool_id=keys.pool_id AND b.epoch_start_ms=keys.epoch_start_ms
             WHERE e.pool_id IS NULL
                OR e.booked_slots != COALESCE(b.booked_slots,0)
                OR e.booked_starts != COALESCE(b.booked_starts,0)
                OR e.booked_slots > e.slot_ceiling
                OR e.booked_starts > e.start_ceiling
             ORDER BY keys.pool_id,keys.epoch_start_ms",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
        })
        .map_err(|_| store_unavailable())?;
    for row in rows {
        let (pool_id, epoch_start_ms) = row.map_err(|_| store_unavailable())?;
        push_violation(
            violations,
            "pool_epoch",
            format!("{pool_id}:{epoch_start_ms}"),
            "epoch authority exists and booked slots/starts = open reservations + consumed starts <= ceilings",
        );
    }
    Ok(())
}

fn collect_projection_meta_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let (projected, authoritative) = conn
        .query_row(
            "SELECT
                COALESCE((SELECT latest_event_seq
                          FROM capacity_projection_meta WHERE slot=0),-1),
                COALESCE((SELECT MAX(seq) FROM capacity_events),0)",
            [],
            |row| Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?)),
        )
        .map_err(|_| store_unavailable())?;
    if projected != authoritative {
        push_violation(
            violations,
            "projection_meta",
            "slot:0".to_owned(),
            "latest_event_seq = authoritative MAX(capacity_events.seq)",
        );
    }
    Ok(())
}

/// A retained burn row is an observation, not replayable authority. Only the
/// newest retained row for each `(pool_id, day_key)` claims to be the current
/// materialization and can therefore be checked against current source rows.
/// Older rows deliberately remain historical samples; bounded retention may
/// also remove every sample for an older pool/day without violating authority.
///
/// The newest materialized pool/day for each pool is different: every
/// successful authority mutation appends an event and materializes that key in
/// the same transaction, and the validated per-pool retention limit is never
/// zero. Include that event-derived key even when every one of its buckets was
/// deleted, so the audit cannot pass vacuously on only the rows that survived.
/// Booking events use the booking's immutable day. A pool-policy event uses
/// its UTC day when present, or the last future day resized by that event's
/// ordered policy-adoption pass when no current-day row exists.
fn collect_latest_burn_bucket_equations(
    conn: &Connection,
    violations: &mut Vec<super::super::wire::ConservationViolation>,
) -> Result<(), ReservedError> {
    let mut statement = conn
        .prepare(
            "WITH booking_history AS (
                SELECT pool_id,day_key,
                       COALESCE(SUM(remaining_micros),0) AS remaining_micros,
                       COALESCE(SUM(active_dispatch_holds_micros),0) AS active_holds_micros,
                       COALESCE(SUM(committed_final_micros),0) AS committed_final_micros,
                       COALESCE(SUM(provisional_consumed_micros),0)
                           AS provisional_consumed_micros,
                       COALESCE(SUM(released_micros),0) AS released_micros
                FROM capacity_bookings
                GROUP BY pool_id,day_key
             ), latest_keys AS (
                SELECT pool_id,day_key,MAX(bucket_start_ms) AS bucket_start_ms
                FROM capacity_burn_buckets
                GROUP BY pool_id,day_key
             ), latest AS (
                SELECT bucket.*
                FROM capacity_burn_buckets bucket
                JOIN latest_keys latest_key
                  ON latest_key.pool_id=bucket.pool_id
                 AND latest_key.day_key=bucket.day_key
                 AND latest_key.bucket_start_ms=bucket.bucket_start_ms
             ), materialized_events AS (
                SELECT event.seq,event.pool_id,booking.day_key
                FROM capacity_events event
                JOIN capacity_bookings booking
                  ON booking.booking_id=event.booking_id
                 AND booking.pool_id=event.pool_id
                UNION ALL
                SELECT event.seq,event.pool_id,day.day_key
                FROM capacity_events event
                JOIN reserved_pool_days day
                  ON event.booking_id IS NULL
                 AND event.kind='pool_policy_observed'
                 AND day.pool_id=event.pool_id
                 AND day.day_key=strftime(
                     '%Y-%m-%d', event.created_ms / 1000, 'unixepoch'
                 )
                UNION ALL
                SELECT event.seq,event.pool_id,MAX(day.day_key)
                FROM capacity_events event
                JOIN reserved_pool_days day
                  ON day.pool_id=event.pool_id
                 AND day.updated_ms=event.created_ms
                WHERE event.booking_id IS NULL
                  AND event.kind='pool_policy_observed'
                  AND NOT EXISTS (
                      SELECT 1 FROM reserved_pool_days current_day
                      WHERE current_day.pool_id=event.pool_id
                        AND current_day.day_key=strftime(
                            '%Y-%m-%d', event.created_ms / 1000, 'unixepoch'
                        )
                  )
                GROUP BY event.seq,event.pool_id
             ), latest_materialized_keys AS (
                SELECT materialized.pool_id,materialized.day_key
                FROM materialized_events materialized
                JOIN (
                    SELECT pool_id,MAX(seq) AS seq
                    FROM materialized_events
                    GROUP BY pool_id
                ) newest
                  ON newest.pool_id=materialized.pool_id
                 AND newest.seq=materialized.seq
             ), audit_keys AS (
                SELECT pool_id,day_key FROM latest
                UNION
                SELECT pool_id,day_key FROM latest_materialized_keys
             )
             SELECT audit_keys.pool_id,audit_keys.day_key,latest.bucket_start_ms
             FROM audit_keys
             LEFT JOIN latest
               ON latest.pool_id=audit_keys.pool_id
              AND latest.day_key=audit_keys.day_key
             LEFT JOIN reserved_pool_days day
               ON day.pool_id=audit_keys.pool_id AND day.day_key=audit_keys.day_key
             LEFT JOIN booking_history booking
               ON booking.pool_id=audit_keys.pool_id
              AND booking.day_key=audit_keys.day_key
             WHERE latest.pool_id IS NULL
                OR day.pool_id IS NULL
                OR latest.unbooked_available_micros != day.unbooked_available_micros
                OR latest.booking_remaining_micros
                    != COALESCE(booking.remaining_micros,0)
                OR latest.active_holds_micros
                    != COALESCE(booking.active_holds_micros,0)
                OR latest.committed_final_micros != day.committed_final_micros
                OR latest.committed_final_micros
                    != COALESCE(booking.committed_final_micros,0)
                OR latest.provisional_micros != day.provisional_consumed_micros
                OR latest.provisional_micros
                    != COALESCE(booking.provisional_consumed_micros,0)
                OR latest.released_history_micros
                    != COALESCE(booking.released_micros,0)
             ORDER BY audit_keys.pool_id,audit_keys.day_key,latest.bucket_start_ms",
        )
        .map_err(|_| store_unavailable())?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, Option<i64>>(2)?,
            ))
        })
        .map_err(|_| store_unavailable())?;
    for row in rows {
        let (pool_id, day_key, bucket_start_ms) = row.map_err(|_| store_unavailable())?;
        push_violation(
            violations,
            "burn_bucket_projection",
            format!(
                "{pool_id}:{day_key}:{}",
                bucket_start_ms.map_or_else(|| "missing".to_owned(), |value| value.to_string())
            ),
            "newest materialized pool/day bucket exists; latest retained bucket = current pool-day authority + full booking history",
        );
    }
    Ok(())
}

fn count(conn: &Connection, table: &str) -> Result<u64, ReservedError> {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    let count = conn
        .query_row(&sql, [], |row| row.get::<_, i64>(0))
        .map_err(|_| store_unavailable())?;
    from_i64(count)
}

fn push_violation(
    violations: &mut Vec<super::super::wire::ConservationViolation>,
    scope: &str,
    resource_id: String,
    equation: &str,
) {
    if violations.len() < MAX_REPORTED_VIOLATIONS {
        violations.push(super::super::wire::ConservationViolation {
            scope: scope.to_owned(),
            resource_id,
            equation: equation.to_owned(),
        });
    }
}
