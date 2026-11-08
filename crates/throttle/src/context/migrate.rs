//! Set-difference schema migrations for the context store, copied from the
//! ledger's model (`src/control/ledger.rs::migrate_through_at`).
//!
//! **Discovery is per-version SET-DIFFERENCE, never a MAX threshold.** A
//! migration applies iff its version has no `context_schema_migrations` row.
//! Under MAX-based discovery, a version later merged into a gap would be
//! silently skipped on every store that had already opened at a higher
//! version — permanent fleet divergence a MAX read cannot see.
//!
//! Each version's DDL and its version-row INSERT commit together in ONE
//! `BEGIN IMMEDIATE` transaction, so a crash leaves either both or neither.
//! `ALTER TABLE ADD COLUMN` "duplicate column name" errors are tolerated so
//! a crash between DDL persistence and version-row commit reconverges on the
//! next open (v1 has no ALTERs; the mechanism is kept for later versions).

use rusqlite::Connection;

use crate::context::store::StoreError;

/// Highest schema version this build knows. DM-CONTEXT-INDEX v1.
pub const CONTEXT_SCHEMA_VERSION: u32 = 1;

/// Version 1 creates the five workspace tables plus the identity tables of
/// docs/master-datamodel.md §8.2 in one batch. Content-related columns
/// (head/sealed/materialized offsets, mode, prefix hash) exist but stay NULL
/// in this slice — no event log or projection machinery is present.
const MIGRATIONS: &[(u32, &str)] = &[(
    1,
    "CREATE TABLE IF NOT EXISTS sessions(
         ulid TEXT PRIMARY KEY,
         alias TEXT NOT NULL UNIQUE,
         custom_name TEXT UNIQUE,
         cwd TEXT,
         authority TEXT,
         state TEXT NOT NULL DEFAULT 'active',
         created_ms INTEGER NOT NULL,
         updated_ms INTEGER NOT NULL,
         head_offset INTEGER,
         sealed_offset INTEGER,
         parent_ulid TEXT,
         fork_offset INTEGER
     );
     CREATE TABLE IF NOT EXISTS alias_tombstones(
         alias TEXT PRIMARY KEY,
         session_ulid TEXT NOT NULL,
         kind TEXT NOT NULL,
         recorded_ms INTEGER NOT NULL
     );
     CREATE TABLE IF NOT EXISTS harness_bindings(
         session_ulid TEXT NOT NULL,
         harness TEXT NOT NULL,
         native_id TEXT NOT NULL,
         generation INTEGER NOT NULL DEFAULT 0,
         harness_version TEXT,
         created_ms INTEGER NOT NULL,
         updated_ms INTEGER NOT NULL,
         materialized_offset INTEGER,
         mode TEXT,
         prefix_sha256 TEXT,
         PRIMARY KEY(session_ulid, harness),
         UNIQUE(harness, native_id)
     );
     CREATE TABLE IF NOT EXISTS native_observations(
         id TEXT PRIMARY KEY,
         harness TEXT NOT NULL,
         native_id TEXT,
         event_kind TEXT NOT NULL,
         origin TEXT NOT NULL,
         cwd TEXT,
         client_version TEXT,
         observed_ms INTEGER NOT NULL,
         metadata_json TEXT,
         resolved_session_ulid TEXT
     );
     CREATE TABLE IF NOT EXISTS settings(
         key TEXT PRIMARY KEY,
         value TEXT NOT NULL
     );
     CREATE TABLE IF NOT EXISTS workspace_terminal_bindings(
         workspace_key TEXT NOT NULL,
         binding_id TEXT NOT NULL,
         manifest_relpath TEXT NOT NULL,
         manifest_sha256 TEXT NOT NULL,
         entry_sha256 TEXT NOT NULL,
         declared_socket_name TEXT NOT NULL,
         declared_session_name TEXT NOT NULL,
         relative_cwd TEXT,
         expected_harnesses_json TEXT NOT NULL DEFAULT '[]',
         state TEXT NOT NULL,
         imported_ms INTEGER NOT NULL,
         updated_ms INTEGER NOT NULL,
         retired_ms INTEGER,
         PRIMARY KEY(workspace_key, binding_id)
     );
     CREATE TABLE IF NOT EXISTS terminal_binding_tombstones(
         workspace_key TEXT NOT NULL,
         binding_id TEXT NOT NULL,
         entry_sha256 TEXT NOT NULL,
         retired_ms INTEGER NOT NULL,
         PRIMARY KEY(workspace_key, binding_id)
     );
     CREATE TABLE IF NOT EXISTS tmux_observations(
         observation_id TEXT PRIMARY KEY,
         host_instance_id TEXT NOT NULL,
         uid INTEGER NOT NULL,
         socket_name TEXT NOT NULL,
         server_generation TEXT NOT NULL,
         tmux_session_id TEXT NOT NULL,
         tmux_session_name TEXT NOT NULL,
         tmux_window_id TEXT NOT NULL,
         tmux_window_index INTEGER NOT NULL,
         tmux_pane_id TEXT NOT NULL,
         tmux_pane_index INTEGER NOT NULL,
         pane_tty TEXT,
         pane_pid INTEGER,
         observed_ms INTEGER NOT NULL,
         ended_ms INTEGER,
         metadata_json TEXT
     );
     CREATE TABLE IF NOT EXISTS session_terminal_links(
         link_id TEXT PRIMARY KEY,
         session_ulid TEXT NOT NULL REFERENCES sessions(ulid),
         workspace_key TEXT NOT NULL,
         binding_id TEXT NOT NULL,
         tmux_observation_id TEXT,
         source TEXT NOT NULL,
         linked_ms INTEGER NOT NULL,
         unlinked_ms INTEGER,
         FOREIGN KEY(workspace_key, binding_id)
             REFERENCES workspace_terminal_bindings(workspace_key, binding_id)
     );
     CREATE TABLE IF NOT EXISTS workspace_import_runs(
         import_id TEXT PRIMARY KEY,
         workspace_key TEXT NOT NULL,
         manifest_sha256 TEXT NOT NULL,
         composite_receipt_path TEXT NOT NULL,
         started_ms INTEGER NOT NULL,
         completed_ms INTEGER,
         state TEXT NOT NULL,
         error_code TEXT
     );
     CREATE INDEX IF NOT EXISTS idx_native_obs_unresolved
         ON native_observations(resolved_session_ulid)
         WHERE resolved_session_ulid IS NULL;
     CREATE INDEX IF NOT EXISTS idx_tmux_obs_live
         ON tmux_observations(ended_ms)
         WHERE ended_ms IS NULL;",
)];

/// Validate an injected wall stamp into SQLite's signed integer domain before
/// any DDL runs: a clock outside the domain is a total migration refusal, not
/// permission to leave an unreceipted DDL prefix.
pub(crate) fn durable_ms(now_ms: u64) -> Result<i64, StoreError> {
    i64::try_from(now_ms)
        .map_err(|_| StoreError::InvalidInput(format!("timestamp {now_ms} exceeds i64 domain")))
}

/// Run all pending migrations on `conn`. Re-running on a current store is a
/// no-op; an applied version the binary does not declare (a newer schema)
/// refuses as [`StoreError::Corrupt`] rather than guessing at forward
/// compatibility.
pub fn migrate(conn: &Connection, now_ms: u64) -> Result<(), StoreError> {
    let applied_ms = durable_ms(now_ms)?;
    // Bootstrap journal, unconditionally first: applied-version discovery
    // needs the table before any migration can be reasoned about.
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS context_schema_migrations(\
             version INTEGER PRIMARY KEY, applied_ms INTEGER NOT NULL);",
    )?;
    let applied = read_applied_versions(conn)?;

    for (version, ddl) in MIGRATIONS {
        if *version <= CONTEXT_SCHEMA_VERSION && !applied.contains(version) {
            // Manual BEGIN IMMEDIATE (the shared &Connection precludes
            // rusqlite's transaction guard): take the write lock up front so
            // a racing writer resolves through busy_timeout, not
            // SQLITE_BUSY_SNAPSHOT mid-transaction.
            conn.execute_batch("BEGIN IMMEDIATE")?;
            let result = apply_one(conn, *version, ddl, applied_ms);
            match result {
                Ok(()) => conn.execute_batch("COMMIT")?,
                Err(e) => {
                    // Rollback failure is unreachable in practice and the
                    // original error is the one that matters.
                    let _ = conn.execute_batch("ROLLBACK");
                    return Err(e);
                }
            }
        }
    }
    Ok(())
}

fn apply_one(
    conn: &Connection,
    version: u32,
    ddl: &str,
    applied_ms: i64,
) -> Result<(), StoreError> {
    if let Err(e) = conn.execute_batch(ddl) {
        // Crash-reconverge path: the column persisted but the version row was
        // lost. The effect is present, so only the version row is replayed.
        // Any other DDL error fails closed.
        if !e.to_string().contains("duplicate column name") {
            return Err(e.into());
        }
    }
    conn.execute(
        "INSERT INTO context_schema_migrations(version, applied_ms) VALUES (?1, ?2)",
        rusqlite::params![i64::from(version), applied_ms],
    )?;
    Ok(())
}

/// Every applied version, validated: zero, negative, out-of-u32, or
/// undeclared versions are corrupt authority and fail the whole read.
fn read_applied_versions(conn: &Connection) -> Result<std::collections::HashSet<u32>, StoreError> {
    let mut stmt = conn.prepare("SELECT version FROM context_schema_migrations")?;
    let rows = stmt.query_map([], |row| row.get::<_, i64>(0))?;
    let mut applied = std::collections::HashSet::new();
    for row in rows {
        let raw = row?;
        let version = u32::try_from(raw).map_err(|_| {
            StoreError::Corrupt(format!(
                "context_schema_migrations version {raw} out of domain"
            ))
        })?;
        if version == 0 || !MIGRATIONS.iter().any(|(declared, _)| *declared == version) {
            return Err(StoreError::Corrupt(format!(
                "context_schema_migrations declares unknown version {version}; \
                 refusing a newer or corrupt schema"
            )));
        }
        applied.insert(version);
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED_TABLES: [&str; 11] = [
        "context_schema_migrations",
        "sessions",
        "alias_tombstones",
        "harness_bindings",
        "native_observations",
        "settings",
        "workspace_terminal_bindings",
        "terminal_binding_tombstones",
        "tmux_observations",
        "session_terminal_links",
        "workspace_import_runs",
    ];

    fn schema_dump(conn: &Connection) -> Vec<(String, String, Option<String>)> {
        let mut stmt = conn
            .prepare("SELECT type, name, sql FROM sqlite_master ORDER BY type, name")
            .expect("prepare");
        let rows = stmt
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .expect("query");
        rows.map(|r| r.expect("row")).collect()
    }

    #[test]
    fn migrate_creates_every_table_and_both_partial_indexes() {
        let conn = Connection::open_in_memory().expect("open");
        migrate(&conn, 1_000).expect("migrate");
        for table in EXPECTED_TABLES {
            let present: bool = conn
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name=?1)",
                    [table],
                    |r| r.get(0),
                )
                .expect("probe");
            assert!(present, "missing table {table}");
        }
        for (index, clause) in [
            ("idx_native_obs_unresolved", "resolved_session_ulid IS NULL"),
            ("idx_tmux_obs_live", "ended_ms IS NULL"),
        ] {
            let sql: String = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type='index' AND name=?1",
                    [index],
                    |r| r.get(0),
                )
                .unwrap_or_else(|_| panic!("missing index {index}"));
            assert!(sql.contains(clause), "{index} not partial: {sql}");
        }
    }

    #[test]
    fn migrate_twice_is_idempotent_with_one_version_row() {
        let conn = Connection::open_in_memory().expect("open");
        migrate(&conn, 1_000).expect("first migrate");
        let first = schema_dump(&conn);
        migrate(&conn, 2_000).expect("second migrate");
        assert_eq!(first, schema_dump(&conn), "schema changed on re-migrate");

        let (rows, version, applied_ms): (i64, i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), MAX(version), MAX(applied_ms) FROM context_schema_migrations",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .expect("journal read");
        assert_eq!(rows, 1);
        assert_eq!(version, i64::from(CONTEXT_SCHEMA_VERSION));
        // The second call must not have re-applied (and re-stamped) v1.
        assert_eq!(applied_ms, 1_000);
    }

    #[test]
    fn out_of_domain_timestamp_refuses_before_any_ddl() {
        let conn = Connection::open_in_memory().expect("open");
        match migrate(&conn, u64::MAX) {
            Err(StoreError::InvalidInput(_)) => {}
            other => panic!("expected InvalidInput, got {other:?}"),
        }
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type='table'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(tables, 0, "refusal must precede all DDL");
    }

    #[test]
    fn newer_schema_version_refuses_as_corrupt() {
        let conn = Connection::open_in_memory().expect("open");
        migrate(&conn, 1_000).expect("migrate");
        conn.execute(
            "INSERT INTO context_schema_migrations(version, applied_ms) VALUES (99, 1000)",
            [],
        )
        .expect("simulate newer schema");
        match migrate(&conn, 2_000) {
            Err(StoreError::Corrupt(msg)) => assert!(msg.contains("99"), "{msg}"),
            other => panic!("expected Corrupt, got {other:?}"),
        }
    }

    #[test]
    fn zero_and_negative_versions_refuse_as_corrupt() {
        for bad in [0i64, -3] {
            let conn = Connection::open_in_memory().expect("open");
            migrate(&conn, 1_000).expect("migrate");
            conn.execute(
                "INSERT OR REPLACE INTO context_schema_migrations(version, applied_ms) \
                 VALUES (?1, 1000)",
                [bad],
            )
            .expect("corrupt journal");
            assert!(
                matches!(migrate(&conn, 2_000), Err(StoreError::Corrupt(_))),
                "version {bad} accepted"
            );
        }
    }
}
