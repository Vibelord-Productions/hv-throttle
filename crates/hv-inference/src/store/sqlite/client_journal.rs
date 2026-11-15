//! The remote client's metadata-only SQLite store. It shares row codecs with
//! the owner adapter, never its money schema or migration planner.

use super::*;
use hv_sys::crypto_init::crypto_init;

/// The owner/store key used by ReleaseSet `state_owners`.
pub const STATE_OWNER: (&str, &str) = ("hv-inferenced", "client-journal");
/// This independent chain starts at one; inference's chain stays contiguous.
pub const WRITER_SCHEMA: u64 = 1;
const SQL: &str = include_str!("../../../migrations/client-journal/0001_metadata.sql");
const JOURNAL: &str = "hv_client_journal_schema_migrations";

/// Only metadata methods are exposed. The inner owner adapter supplies the
/// existing row codecs, but its migrations and money methods are inaccessible.
pub struct ClientJournalStore {
    rows: SqliteStore,
}

impl ClientJournalStore {
    /// Open the dedicated file, refusing an owner store before writing pragmas.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let provider_search_dir = path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("openssl-modules");
        crypto_init(&provider_search_dir)
            .map_err(|error| StoreError::Backend(format!("crypto_init: {error}")))?;
        if path.exists() {
            let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
                .map_err(map_err)?;
            validate(&conn)?;
        }
        Ok(Self {
            rows: SqliteStore::open(path)?,
        })
    }

    /// An isolated in-memory client store for tests.
    pub fn open_in_memory() -> Result<Self, StoreError> {
        Ok(Self {
            rows: SqliteStore::open_in_memory()?,
        })
    }

    /// Apply the independent forward-only chain atomically with its journal.
    pub fn migrate(&mut self) -> Result<Vec<u64>, StoreError> {
        let tx = self
            .rows
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(map_err)?;
        let schema = validate(&tx)?;
        if schema == WRITER_SCHEMA {
            return Ok(Vec::new());
        }
        tx.execute_batch(SQL).map_err(map_err)?;
        tx.execute(
            "INSERT INTO hv_client_journal_schema_migrations (version, applied_ms, sha256)
             VALUES (1, ?1, ?2)",
            params![now_ms(), migrations::sha256_hex(SQL.as_bytes())],
        )
        .map_err(map_err)?;
        tx.commit().map_err(map_err)?;
        Ok(vec![1])
    }

    /// Read and validate the schema without changing the store.
    pub fn writer_schema(&self) -> Result<u64, StoreError> {
        validate(&self.rows.conn)
    }

    /// Append a signer audit row using the shared constraints and codec.
    pub fn record_sign_audit(&mut self, row: &SignAuditRow) -> Result<(), StoreError> {
        self.rows.record_sign_audit(row)
    }

    /// Read the newest bounded audit rows, oldest first.
    pub fn sign_audit(&self, limit: u32) -> Result<Vec<SignAuditRow>, StoreError> {
        self.rows.sign_audit(limit)
    }

    /// Open the metadata row for one forwarded request.
    pub fn open_request(
        &mut self,
        operation_id: &str,
        server: &str,
        started_at_us: i64,
    ) -> Result<(), StoreError> {
        self.rows.open_request(operation_id, server, started_at_us)
    }

    /// Close a request once, preserving its operation and request identities.
    pub fn close_request(&mut self, close: &RequestClose) -> Result<bool, StoreError> {
        self.rows.close_request(close)
    }

    /// Read the newest bounded request rows, oldest first.
    pub fn request_journal(&self, limit: u32) -> Result<Vec<RequestJournalRow>, StoreError> {
        self.rows.request_journal(limit)
    }

    /// Prune audit and request rows together at the configured retention cut.
    pub fn prune_client_records(&mut self, before_us: i64) -> Result<usize, StoreError> {
        self.rows.prune_client_records(before_us)
    }
}

fn validate(conn: &Connection) -> Result<u64, StoreError> {
    let mut statement = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name").map_err(map_err)?;
    let tables = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;
    if tables.is_empty() {
        return Ok(0);
    }
    let expected = [
        JOURNAL,
        "hv_inference_request_journal",
        "hv_inference_sign_audit",
    ];
    if tables.iter().map(String::as_str).collect::<Vec<_>>() != expected {
        return Err(MigrationRefusal::Foreign {
            detail: "client-journal requires only its journal and two metadata tables".to_owned(),
        }
        .into());
    }
    let mut statement = conn
        .prepare("SELECT version, sha256 FROM hv_client_journal_schema_migrations ORDER BY version")
        .map_err(map_err)?;
    let rows = statement
        .query_map([], |row| {
            Ok((
                u64::try_from(row.get::<_, i64>(0)?).unwrap_or_default(),
                row.get::<_, String>(1)?,
            ))
        })
        .map_err(map_err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(map_err)?;
    let found: Vec<u64> = rows.iter().map(|r| r.0).collect();
    if rows.is_empty() || found.iter().enumerate().any(|(i, v)| *v != i as u64 + 1) {
        return Err(MigrationRefusal::Gap { found }.into());
    }
    let current = rows.last().expect("nonempty journal").0;
    if current > WRITER_SCHEMA {
        return Err(MigrationRefusal::Ahead {
            writer_schema: current,
            known: WRITER_SCHEMA,
        }
        .into());
    }
    let embedded = migrations::sha256_hex(SQL.as_bytes());
    if rows[0].1 != embedded {
        return Err(MigrationRefusal::Drift {
            version: 1,
            recorded: rows[0].1.clone(),
            embedded,
        }
        .into());
    }
    Ok(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_chain_contains_only_metadata_and_preserves_rows_on_remigrate() {
        let mut store = ClientJournalStore::open_in_memory().unwrap();
        assert_eq!(store.writer_schema().unwrap(), 0);
        assert_eq!(store.migrate().unwrap(), vec![1]);
        assert_eq!(store.writer_schema().unwrap(), 1);
        assert!(store.migrate().unwrap().is_empty());
        assert_eq!(STATE_OWNER, ("hv-inferenced", "client-journal"));
        store
            .open_request("operation", "https://team.example.test", 1)
            .unwrap();
        assert!(store.migrate().unwrap().is_empty());
        assert_eq!(store.request_journal(10).unwrap().len(), 1);
        let names = namespace_tables(&store.rows.conn).unwrap();
        assert_eq!(
            names,
            ["hv_inference_request_journal", "hv_inference_sign_audit"]
        );
    }

    #[test]
    fn client_chain_refuses_owner_money_schema_and_invalid_history() {
        let mut owner = SqliteStore::open_in_memory().unwrap();
        owner.migrate().unwrap();
        assert!(matches!(
            validate(&owner.conn),
            Err(StoreError::Migration(MigrationRefusal::Foreign { .. }))
        ));
        for (sql, kind) in [
            ("DELETE FROM hv_client_journal_schema_migrations", "gap"),
            (
                "UPDATE hv_client_journal_schema_migrations SET version = 2",
                "gap",
            ),
            (
                "INSERT INTO hv_client_journal_schema_migrations VALUES (2, 0, 'future')",
                "ahead",
            ),
            (
                "UPDATE hv_client_journal_schema_migrations SET sha256 = 'changed'",
                "drift",
            ),
        ] {
            let mut store = ClientJournalStore::open_in_memory().unwrap();
            store.migrate().unwrap();
            store.rows.conn.execute_batch(sql).unwrap();
            let error = store.migrate().unwrap_err();
            match kind {
                "gap" => assert!(matches!(
                    error,
                    StoreError::Migration(MigrationRefusal::Gap { .. })
                )),
                "ahead" => assert!(matches!(
                    error,
                    StoreError::Migration(MigrationRefusal::Ahead { .. })
                )),
                "drift" => assert!(matches!(
                    error,
                    StoreError::Migration(MigrationRefusal::Drift { .. })
                )),
                _ => unreachable!(),
            }
        }
    }
}
