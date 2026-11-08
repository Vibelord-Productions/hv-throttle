//! SQLite schema for the dedicated reserved-capacity authority.

pub(super) const MIGRATIONS: &[(u32, &str)] = &[
    (
        1,
        r#"
        CREATE TABLE IF NOT EXISTS reserved_pools(
            pool_id TEXT PRIMARY KEY
                CHECK(pool_id IN ('reserved-anthropic-api','reserved-openai-api')),
            provider TEXT NOT NULL CHECK(provider IN ('anthropic','openai')),
            generation INTEGER NOT NULL CHECK(generation > 0),
            source_kind TEXT NOT NULL CHECK(source_kind = 'process_env'),
            credential_fingerprint TEXT,
            enabled INTEGER NOT NULL CHECK(enabled IN (0,1)),
            degraded_reason TEXT,
            allowed_models_json TEXT NOT NULL,
            daily_authorized_micros INTEGER NOT NULL CHECK(daily_authorized_micros > 0),
            concurrency_ceiling INTEGER NOT NULL CHECK(concurrency_ceiling > 0),
            starts_per_epoch INTEGER NOT NULL CHECK(starts_per_epoch > 0),
            booking_epoch_secs INTEGER NOT NULL CHECK(booking_epoch_secs > 0),
            max_output_tokens INTEGER NOT NULL CHECK(max_output_tokens > 0),
            updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0)
        );

        CREATE TABLE IF NOT EXISTS reserved_pool_days(
            pool_id TEXT NOT NULL REFERENCES reserved_pools(pool_id),
            day_key TEXT NOT NULL,
            authorized_micros INTEGER NOT NULL CHECK(authorized_micros >= 0),
            unbooked_available_micros INTEGER NOT NULL CHECK(unbooked_available_micros >= 0),
            committed_final_micros INTEGER NOT NULL DEFAULT 0 CHECK(committed_final_micros >= 0),
            provisional_consumed_micros INTEGER NOT NULL DEFAULT 0
                CHECK(provisional_consumed_micros >= 0),
            updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0),
            PRIMARY KEY(pool_id, day_key),
            CHECK(unbooked_available_micros <= authorized_micros)
        );

        CREATE TABLE IF NOT EXISTS reserved_pool_epochs(
            pool_id TEXT NOT NULL REFERENCES reserved_pools(pool_id),
            epoch_start_ms INTEGER NOT NULL CHECK(epoch_start_ms >= 0),
            slot_ceiling INTEGER NOT NULL CHECK(slot_ceiling > 0),
            start_ceiling INTEGER NOT NULL CHECK(start_ceiling > 0),
            booked_slots INTEGER NOT NULL DEFAULT 0 CHECK(booked_slots >= 0),
            booked_starts INTEGER NOT NULL DEFAULT 0 CHECK(booked_starts >= 0),
            updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0),
            PRIMARY KEY(pool_id, epoch_start_ms),
            CHECK(booked_slots <= slot_ceiling),
            CHECK(booked_starts <= start_ceiling)
        );

        CREATE TABLE IF NOT EXISTS capacity_bookings(
            booking_id TEXT PRIMARY KEY,
            authority_id TEXT NOT NULL,
            pool_id TEXT NOT NULL REFERENCES reserved_pools(pool_id),
            pool_generation INTEGER NOT NULL CHECK(pool_generation > 0),
            provider TEXT NOT NULL CHECK(provider IN ('anthropic','openai')),
            model TEXT NOT NULL,
            day_key TEXT NOT NULL,
            epoch_start_ms INTEGER NOT NULL CHECK(epoch_start_ms >= 0),
            end_ms INTEGER NOT NULL CHECK(end_ms > epoch_start_ms),
            original_hold_micros INTEGER NOT NULL CHECK(original_hold_micros > 0),
            remaining_micros INTEGER NOT NULL CHECK(remaining_micros >= 0),
            active_dispatch_holds_micros INTEGER NOT NULL DEFAULT 0
                CHECK(active_dispatch_holds_micros >= 0),
            committed_final_micros INTEGER NOT NULL DEFAULT 0
                CHECK(committed_final_micros >= 0),
            provisional_consumed_micros INTEGER NOT NULL DEFAULT 0
                CHECK(provisional_consumed_micros >= 0),
            released_micros INTEGER NOT NULL DEFAULT 0 CHECK(released_micros >= 0),
            concurrency_slots INTEGER NOT NULL CHECK(concurrency_slots > 0),
            starts_reserved INTEGER NOT NULL CHECK(starts_reserved > 0),
            starts_held INTEGER NOT NULL DEFAULT 0 CHECK(starts_held >= 0),
            starts_consumed INTEGER NOT NULL DEFAULT 0 CHECK(starts_consumed >= 0),
            active_dispatches INTEGER NOT NULL DEFAULT 0 CHECK(active_dispatches >= 0),
            state TEXT NOT NULL
                CHECK(state IN ('RESERVED','ACTIVE','EXHAUSTED','RELEASED','EXPIRED')),
            resource_version INTEGER NOT NULL CHECK(resource_version > 0),
            epoch_closed INTEGER NOT NULL DEFAULT 0 CHECK(epoch_closed IN (0,1)),
            created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
            updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0),
            terminal_ms INTEGER CHECK(terminal_ms IS NULL OR terminal_ms >= created_ms),
            CHECK(
                original_hold_micros = remaining_micros
                    + active_dispatch_holds_micros
                    + committed_final_micros
                    + provisional_consumed_micros
                    + released_micros
            ),
            CHECK(active_dispatches <= concurrency_slots),
            CHECK(starts_held + starts_consumed <= starts_reserved),
            CHECK((state IN ('RELEASED','EXPIRED')) = (terminal_ms IS NOT NULL))
        );

        CREATE TABLE IF NOT EXISTS capacity_idempotency(
            authority_id TEXT NOT NULL,
            operation TEXT NOT NULL,
            idempotency_key TEXT NOT NULL,
            request_digest BLOB NOT NULL CHECK(length(request_digest) = 32),
            resource_id TEXT NOT NULL,
            response_status INTEGER NOT NULL CHECK(response_status BETWEEN 100 AND 599),
            response_json TEXT NOT NULL,
            created_ms INTEGER NOT NULL CHECK(created_ms >= 0),
            PRIMARY KEY(authority_id, operation, idempotency_key)
        );

        CREATE TABLE IF NOT EXISTS capacity_dispatches(
            dispatch_id TEXT PRIMARY KEY,
            booking_id TEXT NOT NULL REFERENCES capacity_bookings(booking_id),
            idempotency_key TEXT NOT NULL,
            request_digest BLOB NOT NULL CHECK(length(request_digest) = 32),
            state TEXT NOT NULL CHECK(state IN (
                'ACQUIRED','SUBMITTING','FINAL','PROVISIONAL','RECOVERED_ACQUIRED','CORRECTED'
            )),
            held_micros INTEGER NOT NULL CHECK(held_micros > 0),
            final_micros INTEGER NOT NULL DEFAULT 0 CHECK(final_micros >= 0),
            provisional_micros INTEGER NOT NULL DEFAULT 0 CHECK(provisional_micros >= 0),
            start_held INTEGER NOT NULL CHECK(start_held IN (0,1)),
            start_consumed INTEGER NOT NULL CHECK(start_consumed IN (0,1)),
            acquired_ms INTEGER NOT NULL CHECK(acquired_ms >= 0),
            transport_handoff_ms INTEGER,
            terminal_ms INTEGER,
            terminal_kind TEXT,
            usage_completeness TEXT,
            pricing_version TEXT NOT NULL,
            UNIQUE(booking_id, idempotency_key),
            CHECK(final_micros + provisional_micros <= held_micros),
            CHECK(NOT (start_held = 1 AND start_consumed = 1)),
            CHECK((state IN ('ACQUIRED','SUBMITTING')) = (terminal_ms IS NULL)),
            CHECK((state = 'SUBMITTING') = (transport_handoff_ms IS NOT NULL AND terminal_ms IS NULL)
                OR state != 'SUBMITTING')
        );

        CREATE TABLE IF NOT EXISTS capacity_usage_entries(
            entry_id TEXT PRIMARY KEY,
            booking_id TEXT NOT NULL REFERENCES capacity_bookings(booking_id),
            dispatch_id TEXT NOT NULL REFERENCES capacity_dispatches(dispatch_id),
            kind TEXT NOT NULL,
            held_micros INTEGER NOT NULL CHECK(held_micros >= 0),
            final_micros INTEGER NOT NULL CHECK(final_micros >= 0),
            provisional_micros INTEGER NOT NULL CHECK(provisional_micros >= 0),
            released_micros INTEGER NOT NULL CHECK(released_micros >= 0),
            token_spend_json TEXT,
            supersedes_entry_id TEXT REFERENCES capacity_usage_entries(entry_id),
            created_ms INTEGER NOT NULL CHECK(created_ms >= 0)
        );

        CREATE TABLE IF NOT EXISTS capacity_events(
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            booking_id TEXT,
            pool_id TEXT,
            kind TEXT NOT NULL,
            resource_version INTEGER,
            payload_json TEXT NOT NULL,
            created_ms INTEGER NOT NULL CHECK(created_ms >= 0)
        );

        CREATE TABLE IF NOT EXISTS capacity_burn_buckets(
            pool_id TEXT NOT NULL REFERENCES reserved_pools(pool_id),
            day_key TEXT NOT NULL,
            bucket_start_ms INTEGER NOT NULL CHECK(bucket_start_ms >= 0),
            unbooked_available_micros INTEGER NOT NULL CHECK(unbooked_available_micros >= 0),
            booking_remaining_micros INTEGER NOT NULL CHECK(booking_remaining_micros >= 0),
            active_holds_micros INTEGER NOT NULL CHECK(active_holds_micros >= 0),
            committed_final_micros INTEGER NOT NULL CHECK(committed_final_micros >= 0),
            provisional_micros INTEGER NOT NULL CHECK(provisional_micros >= 0),
            released_history_micros INTEGER NOT NULL CHECK(released_history_micros >= 0),
            PRIMARY KEY(pool_id, day_key, bucket_start_ms)
        );

        CREATE TABLE IF NOT EXISTS capacity_projection_meta(
            slot INTEGER PRIMARY KEY CHECK(slot = 0),
            generation INTEGER NOT NULL CHECK(generation >= 0),
            latest_event_seq INTEGER NOT NULL CHECK(latest_event_seq >= 0),
            updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0)
        );
        "#,
    ),
    (
        2,
        r#"
        CREATE INDEX IF NOT EXISTS capacity_bookings_projection
            ON capacity_bookings(state, epoch_start_ms, updated_ms DESC, booking_id);
        CREATE INDEX IF NOT EXISTS capacity_bookings_pool_day
            ON capacity_bookings(pool_id, day_key, state);
        CREATE INDEX IF NOT EXISTS capacity_bookings_expiry
            ON capacity_bookings(end_ms, state, booking_id);
        CREATE INDEX IF NOT EXISTS capacity_dispatches_recovery
            ON capacity_dispatches(state, acquired_ms, dispatch_id);
        CREATE INDEX IF NOT EXISTS capacity_dispatches_booking_state
            ON capacity_dispatches(booking_id, state);
        CREATE INDEX IF NOT EXISTS capacity_usage_dispatch
            ON capacity_usage_entries(dispatch_id, created_ms);
        CREATE INDEX IF NOT EXISTS capacity_events_cursor
            ON capacity_events(seq);
        CREATE INDEX IF NOT EXISTS capacity_burn_tail
            ON capacity_burn_buckets(pool_id, bucket_start_ms DESC);
        INSERT OR IGNORE INTO capacity_projection_meta(
            slot, generation, latest_event_seq, updated_ms
        ) VALUES (0, 0, 0, 0);
        "#,
    ),
    (
        3,
        r#"
        CREATE INDEX IF NOT EXISTS capacity_bookings_projection_rank
            ON capacity_bookings(
                CASE state
                    WHEN 'ACTIVE' THEN 0
                    WHEN 'RESERVED' THEN 1
                    WHEN 'EXHAUSTED' THEN 2
                    WHEN 'EXPIRED' THEN 3
                    ELSE 4
                END,
                epoch_start_ms,
                updated_ms DESC,
                booking_id
            );
        CREATE INDEX IF NOT EXISTS capacity_bookings_expiry_actionable
            ON capacity_bookings(end_ms, booking_id)
            WHERE state NOT IN ('RELEASED','EXPIRED')
              AND NOT (epoch_closed=1 AND active_dispatches>0);
        "#,
    ),
    (
        4,
        r#"
        CREATE INDEX IF NOT EXISTS capacity_dispatches_recovered_submitting_alert
            ON capacity_dispatches(terminal_ms DESC, dispatch_id, booking_id)
            WHERE state='PROVISIONAL'
              AND terminal_kind='restart_recovered_submitting';
        CREATE INDEX IF NOT EXISTS capacity_bookings_expired_alert
            ON capacity_bookings(terminal_ms DESC, booking_id, pool_id)
            WHERE state='EXPIRED';
        "#,
    ),
    (
        5,
        r#"
        CREATE TABLE capacity_booking_day_totals(
            pool_id TEXT NOT NULL,
            day_key TEXT NOT NULL,
            remaining_micros INTEGER NOT NULL
                CHECK(typeof(remaining_micros) = 'integer' AND remaining_micros >= 0),
            active_dispatch_holds_micros INTEGER NOT NULL
                CHECK(typeof(active_dispatch_holds_micros) = 'integer'
                    AND active_dispatch_holds_micros >= 0),
            committed_final_micros INTEGER NOT NULL
                CHECK(typeof(committed_final_micros) = 'integer'
                    AND committed_final_micros >= 0),
            provisional_consumed_micros INTEGER NOT NULL
                CHECK(typeof(provisional_consumed_micros) = 'integer'
                    AND provisional_consumed_micros >= 0),
            released_micros INTEGER NOT NULL
                CHECK(typeof(released_micros) = 'integer' AND released_micros >= 0),
            PRIMARY KEY(pool_id, day_key),
            FOREIGN KEY(pool_id, day_key) REFERENCES reserved_pool_days(pool_id, day_key)
        );

        -- This is the only history-sized operation. Migration runs it once,
        -- crash-atomically with the trigger installation and version receipt.
        INSERT INTO capacity_booking_day_totals(
            pool_id,day_key,remaining_micros,active_dispatch_holds_micros,
            committed_final_micros,provisional_consumed_micros,released_micros
        )
        SELECT d.pool_id,d.day_key,
               COALESCE(SUM(b.remaining_micros),0),
               COALESCE(SUM(b.active_dispatch_holds_micros),0),
               COALESCE(SUM(b.committed_final_micros),0),
               COALESCE(SUM(b.provisional_consumed_micros),0),
               COALESCE(SUM(b.released_micros),0)
        FROM reserved_pool_days d
        LEFT JOIN capacity_bookings b
          ON b.pool_id=d.pool_id AND b.day_key=d.day_key
        GROUP BY d.pool_id,d.day_key;

        CREATE TRIGGER capacity_booking_day_totals_after_pool_day_insert
        AFTER INSERT ON reserved_pool_days
        BEGIN
            INSERT INTO capacity_booking_day_totals(
                pool_id,day_key,remaining_micros,active_dispatch_holds_micros,
                committed_final_micros,provisional_consumed_micros,released_micros
            ) VALUES (NEW.pool_id,NEW.day_key,0,0,0,0,0);
        END;

        CREATE TRIGGER capacity_booking_day_totals_before_booking_insert
        BEFORE INSERT ON capacity_bookings
        WHEN NOT EXISTS (
            SELECT 1 FROM capacity_booking_day_totals
            WHERE pool_id=NEW.pool_id AND day_key=NEW.day_key
        )
        BEGIN
            SELECT RAISE(ABORT, 'capacity booking day aggregate is missing or corrupt');
        END;

        CREATE TRIGGER capacity_booking_day_totals_after_insert
        AFTER INSERT ON capacity_bookings
        BEGIN
            UPDATE capacity_booking_day_totals SET
                remaining_micros=remaining_micros+NEW.remaining_micros,
                active_dispatch_holds_micros=active_dispatch_holds_micros
                    + NEW.active_dispatch_holds_micros,
                committed_final_micros=committed_final_micros
                    + NEW.committed_final_micros,
                provisional_consumed_micros=provisional_consumed_micros
                    + NEW.provisional_consumed_micros,
                released_micros=released_micros+NEW.released_micros
            WHERE pool_id=NEW.pool_id AND day_key=NEW.day_key;
        END;

        CREATE TRIGGER capacity_booking_day_totals_identity_immutable
        BEFORE UPDATE OF pool_id,day_key ON capacity_bookings
        WHEN OLD.pool_id IS NOT NEW.pool_id OR OLD.day_key IS NOT NEW.day_key
        BEGIN
            SELECT RAISE(ABORT, 'capacity booking pool/day identity is immutable');
        END;

        CREATE TRIGGER capacity_booking_day_totals_before_update
        BEFORE UPDATE OF remaining_micros,active_dispatch_holds_micros,
            committed_final_micros,provisional_consumed_micros,released_micros
        ON capacity_bookings
        WHEN NOT EXISTS (
            SELECT 1 FROM capacity_booking_day_totals
            WHERE pool_id=OLD.pool_id AND day_key=OLD.day_key
              AND remaining_micros>=OLD.remaining_micros
              AND active_dispatch_holds_micros>=OLD.active_dispatch_holds_micros
              AND committed_final_micros>=OLD.committed_final_micros
              AND provisional_consumed_micros>=OLD.provisional_consumed_micros
              AND released_micros>=OLD.released_micros
        )
        BEGIN
            SELECT RAISE(ABORT, 'capacity booking day aggregate is missing or corrupt');
        END;

        CREATE TRIGGER capacity_booking_day_totals_after_update
        AFTER UPDATE OF remaining_micros,active_dispatch_holds_micros,
            committed_final_micros,provisional_consumed_micros,released_micros
        ON capacity_bookings
        BEGIN
            UPDATE capacity_booking_day_totals SET
                remaining_micros=remaining_micros-OLD.remaining_micros
                    + NEW.remaining_micros,
                active_dispatch_holds_micros=active_dispatch_holds_micros
                    - OLD.active_dispatch_holds_micros
                    + NEW.active_dispatch_holds_micros,
                committed_final_micros=committed_final_micros
                    - OLD.committed_final_micros
                    + NEW.committed_final_micros,
                provisional_consumed_micros=provisional_consumed_micros
                    - OLD.provisional_consumed_micros
                    + NEW.provisional_consumed_micros,
                released_micros=released_micros-OLD.released_micros
                    + NEW.released_micros
            WHERE pool_id=OLD.pool_id AND day_key=OLD.day_key;
        END;

        CREATE TRIGGER capacity_booking_day_totals_before_delete
        BEFORE DELETE ON capacity_bookings
        WHEN NOT EXISTS (
            SELECT 1 FROM capacity_booking_day_totals
            WHERE pool_id=OLD.pool_id AND day_key=OLD.day_key
              AND remaining_micros>=OLD.remaining_micros
              AND active_dispatch_holds_micros>=OLD.active_dispatch_holds_micros
              AND committed_final_micros>=OLD.committed_final_micros
              AND provisional_consumed_micros>=OLD.provisional_consumed_micros
              AND released_micros>=OLD.released_micros
        )
        BEGIN
            SELECT RAISE(ABORT, 'capacity booking day aggregate is missing or corrupt');
        END;

        CREATE TRIGGER capacity_booking_day_totals_after_delete
        AFTER DELETE ON capacity_bookings
        BEGIN
            UPDATE capacity_booking_day_totals SET
                remaining_micros=remaining_micros-OLD.remaining_micros,
                active_dispatch_holds_micros=active_dispatch_holds_micros
                    - OLD.active_dispatch_holds_micros,
                committed_final_micros=committed_final_micros
                    - OLD.committed_final_micros,
                provisional_consumed_micros=provisional_consumed_micros
                    - OLD.provisional_consumed_micros,
                released_micros=released_micros-OLD.released_micros
            WHERE pool_id=OLD.pool_id AND day_key=OLD.day_key;
        END;
        "#,
    ),
];

#[cfg(test)]
mod tests {
    use rusqlite::Connection;

    use super::super::snapshot::{
        EXPIRED_BOOKING_ALERT_QUERY, PROVISIONAL_ACCOUNTING_ALERT_QUERY,
        RECOVERED_SUBMITTING_ALERT_QUERY,
    };
    use super::MIGRATIONS;

    #[test]
    fn actionable_booking_tail_uses_the_rank_index_without_a_full_sort() {
        let conn = Connection::open_in_memory().unwrap();
        for (_, ddl) in MIGRATIONS {
            conn.execute_batch(ddl).unwrap();
        }
        let mut statement = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT booking_id FROM capacity_bookings
                 ORDER BY CASE state
                    WHEN 'ACTIVE' THEN 0 WHEN 'RESERVED' THEN 1 WHEN 'EXHAUSTED' THEN 2
                    WHEN 'EXPIRED' THEN 3 ELSE 4 END,
                    epoch_start_ms,updated_ms DESC,booking_id
                 LIMIT 200",
            )
            .unwrap();
        let details = statement
            .query_map([], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("capacity_bookings_projection_rank")),
            "bounded booking projection lost its rank index: {details:?}"
        );
        assert!(
            details
                .iter()
                .all(|detail| !detail.contains("USE TEMP B-TREE")),
            "bounded booking projection regressed to a full-table sort: {details:?}"
        );
    }

    #[test]
    fn expiry_batch_skips_closed_active_rows_in_the_index() {
        let conn = Connection::open_in_memory().unwrap();
        for (_, ddl) in MIGRATIONS {
            conn.execute_batch(ddl).unwrap();
        }
        let mut statement = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT booking_id FROM capacity_bookings
                 WHERE state NOT IN ('RELEASED','EXPIRED') AND end_ms<=?1
                   AND NOT (epoch_closed=1 AND active_dispatches>0)
                 ORDER BY end_ms,booking_id LIMIT ?2",
            )
            .unwrap();
        let details = statement
            .query_map([i64::MAX, 256], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("capacity_bookings_expiry_actionable")),
            "bounded expiry lost its actionable partial index: {details:?}"
        );
    }

    #[test]
    fn recovered_submitting_alert_uses_its_partial_index() {
        let conn = Connection::open_in_memory().unwrap();
        for (_, ddl) in MIGRATIONS {
            conn.execute_batch(ddl).unwrap();
        }
        let sql = format!("EXPLAIN QUERY PLAN {RECOVERED_SUBMITTING_ALERT_QUERY}");
        let mut statement = conn.prepare(&sql).unwrap();
        let details = statement
            .query_map([256], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("capacity_dispatches_recovered_submitting_alert")),
            "bounded recovered-SUBMITTING alerts lost their partial index: {details:?}"
        );
        assert!(
            details
                .iter()
                .all(|detail| !detail.contains("USE TEMP B-TREE")),
            "bounded recovered-SUBMITTING alerts regained a full sort: {details:?}"
        );
    }

    #[test]
    fn provisional_accounting_alert_uses_the_state_prefixed_recovery_index() {
        let conn = Connection::open_in_memory().unwrap();
        for (_, ddl) in MIGRATIONS {
            conn.execute_batch(ddl).unwrap();
        }
        let sql = format!("EXPLAIN QUERY PLAN {PROVISIONAL_ACCOUNTING_ALERT_QUERY}");
        let mut statement = conn.prepare(&sql).unwrap();
        let details = statement
            .query_map([256], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details.iter().any(|detail| {
                detail.contains("SEARCH d USING INDEX capacity_dispatches_recovery")
                    && detail.contains("state=?")
            }),
            "bounded provisional-accounting alerts lost their state-prefixed index: {details:?}"
        );
        assert!(
            details
                .iter()
                .all(|detail| !detail.contains("USE TEMP B-TREE")),
            "bounded provisional-accounting alerts regained a full sort: {details:?}"
        );
    }

    #[test]
    fn aged_acquired_alert_uses_the_recovery_index() {
        let conn = Connection::open_in_memory().unwrap();
        for (_, ddl) in MIGRATIONS {
            conn.execute_batch(ddl).unwrap();
        }
        let mut statement = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT d.booking_id,b.pool_id
                 FROM capacity_dispatches d
                 JOIN capacity_bookings b ON b.booking_id=d.booking_id
                 WHERE d.state='ACQUIRED' AND d.acquired_ms<=?1
                 ORDER BY d.acquired_ms,d.dispatch_id LIMIT ?2",
            )
            .unwrap();
        let details = statement
            .query_map([i64::MAX, 256], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("capacity_dispatches_recovery")),
            "bounded aged-ACQUIRED alerts lost their recovery index: {details:?}"
        );
    }

    #[test]
    fn expired_booking_alert_uses_its_partial_index() {
        let conn = Connection::open_in_memory().unwrap();
        for (_, ddl) in MIGRATIONS {
            conn.execute_batch(ddl).unwrap();
        }
        let sql = format!("EXPLAIN QUERY PLAN {EXPIRED_BOOKING_ALERT_QUERY}");
        let mut statement = conn.prepare(&sql).unwrap();
        let details = statement
            .query_map([256], |row| row.get::<_, String>(3))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        assert!(
            details
                .iter()
                .any(|detail| detail.contains("capacity_bookings_expired_alert")),
            "bounded expired-booking alerts lost their partial index: {details:?}"
        );
        assert!(
            details
                .iter()
                .all(|detail| !detail.contains("USE TEMP B-TREE")),
            "bounded expired-booking alerts regained a full sort: {details:?}"
        );
    }
}
