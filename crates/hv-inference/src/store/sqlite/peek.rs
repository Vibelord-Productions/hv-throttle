//! Side-effect-free schema inspection for the owner's migration command.
//!
//! Immutable read-only SQLite avoids even WAL/SHM creation. A store with any
//! sidecar is unknown: ignoring a WAL could report a stale schema. Activation
//! must quiesce the writer before inspecting a checkpointed file. This does
//! not open the serving adapter, acquire its writer lock, or run recovery.
//! A valid SQLite file without the store's journal table is unknown because
//! the inspector did not observe a schema marker.

use std::fs;
use std::io;
use std::path::Path;

use rusqlite::{Connection, OpenFlags};

use crate::store::registration::{StoreRegistration, CLIENT_JOURNAL, INFERENCE_SQLITE};

/// Inspect the current schema, never the build's target schema. Missing files
/// are schema zero; a file without the journal is unknown. An unreadable file,
/// sidecar, or malformed marker is also unknown.
pub fn writer_schema(path: &Path, store: StoreRegistration) -> Option<u64> {
    let (table, schema_query) = match store {
        INFERENCE_SQLITE => (
            "hv_inference_schema_migrations",
            "SELECT min(version), max(version), count(*) FROM hv_inference_schema_migrations",
        ),
        CLIENT_JOURNAL => (
            "hv_client_journal_schema_migrations",
            "SELECT min(version), max(version), count(*) FROM hv_client_journal_schema_migrations",
        ),
        _ => return None,
    };
    if !no_sidecars(path) {
        return None;
    }
    let before = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(0),
        Ok(meta) if meta.is_file() => meta,
        _ => return None,
    };
    let absolute = fs::canonicalize(path).ok()?;
    let mut uri = String::from("file:");
    for byte in absolute.as_os_str().as_encoded_bytes() {
        use std::fmt::Write as _;
        write!(uri, "%{byte:02X}").ok()?;
    }
    uri.push_str("?mode=ro&immutable=1");
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .ok()?;
    let present: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type = 'table' AND name = ?1)",
            [table],
            |row| row.get(0),
        )
        .ok()?;
    let schema = if present {
        // Each registration selects a fixed query; no identifier is interpolated.
        let (min, max, count): (i64, i64, i64) = conn
            .query_row(schema_query, [], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .ok()?;
        if min != 1 || max != count {
            return None;
        }
        u64::try_from(max).ok()?
    } else {
        return None;
    };
    let after = fs::symlink_metadata(path).ok()?;
    if !no_sidecars(path)
        || before.len() != after.len()
        || before.modified().ok()? != after.modified().ok()?
    {
        return None;
    }
    Some(schema)
}

fn no_sidecars(path: &Path) -> bool {
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        match fs::symlink_metadata(sidecar) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return false,
        }
    }
    true
}
