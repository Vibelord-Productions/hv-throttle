//! Side-effect-free schema inspection for the owner's migration command.
//! The inspector initializes libcrypto without creating anything.
//!
//! Immutable read-only SQLite never creates sidecars. Empty WAL and rollback
//! journal files, and empty or stale SHM files, are idle. A non-empty WAL or
//! rollback journal makes the schema unknown, with its cause reported.
//! The serving adapter takes SQLite's IMMEDIATE transaction lock, not a
//! separate lock file. A non-immutable connection can change WAL/SHM files,
//! so this inspector cannot safely probe that lock. Activation must drain
//! and hold the writers before inspection; lock state alone is treated as idle.
//! A valid SQLite file without the store's migration journal is unknown.

use std::fs;
use std::io;
use std::path::Path;

use hv_contracts::ports::store::OwnerEpoch;
use hv_sys::crypto_init::ensure;
use rusqlite::{Connection, OpenFlags};

use crate::store::registration::{StoreRegistration, CLIENT_JOURNAL, INFERENCE_SQLITE};

/// The reason immutable inspection cannot establish the writer schema.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SchemaUnknown {
    /// Committed or uncheckpointed WAL bytes may contain a newer schema.
    WalNonEmpty,
    /// A rollback journal may require recovery before the store can be read.
    JournalPresent,
    /// The file, metadata, or migration marker could not be validated.
    Unobserved,
}

impl std::fmt::Display for SchemaUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::WalNonEmpty => "wal_non_empty",
            Self::JournalPresent => "journal_present",
            Self::Unobserved => "schema_unobserved",
        })
    }
}

impl std::error::Error for SchemaUnknown {}

/// Why the inspector refused before it could answer the schema question.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PeekRefusal {
    /// The process-wide OpenSSL policy could not be established.
    CryptoInit(String),
    /// The SQLite state could not be observed without side effects.
    SchemaUnknown(SchemaUnknown),
}

impl std::fmt::Display for PeekRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CryptoInit(detail) => write!(f, "crypto_init: {detail}"),
            Self::SchemaUnknown(cause) => cause.fmt(f),
        }
    }
}

impl std::error::Error for PeekRefusal {}

impl From<SchemaUnknown> for PeekRefusal {
    fn from(cause: SchemaUnknown) -> Self {
        Self::SchemaUnknown(cause)
    }
}

/// Inspect the current schema without creating, recovering, or migrating state.
/// Missing files are schema zero. Empty WAL/journal files and stale SHM files
/// permit inspection; a non-empty WAL or rollback journal returns its cause.
/// Writer locks cannot be probed without risking side effects and are treated
/// as idle. Activation must first drain and hold the writers. Missing migration
/// markers, malformed files, and metadata changes also return unknown.
pub fn writer_schema(path: &Path, store: StoreRegistration) -> Result<u64, PeekRefusal> {
    ensure(
        &path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("openssl-modules"),
    )
    .map_err(|error| PeekRefusal::CryptoInit(error.to_string()))?;
    idle_sidecars(path).map_err(PeekRefusal::from)?;
    let schema = read_schema(path, store);
    idle_sidecars(path).map_err(PeekRefusal::from)?;
    schema
        .ok_or(SchemaUnknown::Unobserved)
        .map_err(PeekRefusal::from)
}

/// Read the SQLite store's owner epoch without creating sidecars or moving it.
pub fn owner_epoch(path: &Path, store: StoreRegistration) -> Result<OwnerEpoch, PeekRefusal> {
    ensure(
        &path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("openssl-modules"),
    )
    .map_err(|error| PeekRefusal::CryptoInit(error.to_string()))?;
    if store != INFERENCE_SQLITE {
        return Err(PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved));
    }
    idle_sidecars(path).map_err(PeekRefusal::from)?;
    let before = fs::symlink_metadata(path)
        .map_err(|_| PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved))?;
    if !before.is_file() {
        return Err(PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved));
    }
    let absolute = fs::canonicalize(path)
        .map_err(|_| PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved))?;
    let mut uri = String::from("file:");
    for byte in absolute.as_os_str().as_encoded_bytes() {
        use std::fmt::Write as _;
        write!(uri, "%{byte:02X}")
            .map_err(|_| PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved))?;
    }
    uri.push_str("?mode=ro&immutable=1");
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|_| PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved))?;
    let epoch: i64 = conn
        .query_row(
            "SELECT epoch FROM hv_inference_owner_epochs WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(|_| PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved))?;
    let epoch =
        u64::try_from(epoch).map_err(|_| PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved))?;
    if epoch < OwnerEpoch::FIRST.0 {
        return Err(PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved));
    }
    let after = fs::symlink_metadata(path)
        .map_err(|_| PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved))?;
    if before.len() != after.len() || before.modified().ok() != after.modified().ok() {
        return Err(PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved));
    }
    idle_sidecars(path).map_err(PeekRefusal::from)?;
    Ok(OwnerEpoch(epoch))
}

fn read_schema(path: &Path, store: StoreRegistration) -> Option<u64> {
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
    let before = match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Some(0),
        Ok(meta) if meta.is_file() => meta,
        _ => return None,
    };
    let absolute = fs::canonicalize(path).ok()?;
    ensure(
        &path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("openssl-modules"),
    )
    .ok()?;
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
    if before.len() != after.len() || before.modified().ok()? != after.modified().ok()? {
        return None;
    }
    Some(schema)
}

fn idle_sidecars(path: &Path) -> Result<(), SchemaUnknown> {
    for (suffix, cause) in [
        ("-wal", SchemaUnknown::WalNonEmpty),
        ("-journal", SchemaUnknown::JournalPresent),
    ] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        match fs::symlink_metadata(sidecar) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Ok(meta) if meta.is_file() => {
                if meta.len() > 0 {
                    return Err(cause);
                }
            }
            _ => return Err(SchemaUnknown::Unobserved),
        }
    }
    Ok(())
}
