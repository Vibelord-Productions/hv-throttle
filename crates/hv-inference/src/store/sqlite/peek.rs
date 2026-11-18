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
    ensure().map_err(|error| PeekRefusal::CryptoInit(error.to_string()))?;
    idle_sidecars(path).map_err(PeekRefusal::from)?;
    let schema = read_schema(path, store);
    idle_sidecars(path).map_err(PeekRefusal::from)?;
    schema
        .ok_or(SchemaUnknown::Unobserved)
        .map_err(PeekRefusal::from)
}

/// Read the SQLite store's owner epoch without creating sidecars or moving it.
pub fn owner_epoch(path: &Path, store: StoreRegistration) -> Result<OwnerEpoch, PeekRefusal> {
    ensure().map_err(|error| PeekRefusal::CryptoInit(error.to_string()))?;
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
    let mut uri = String::from("file:");
    for byte in absolute.as_os_str().as_encoded_bytes() {
        use std::fmt::Write as _;
        write!(uri, "%{byte:02X}").ok()?;
    }
    uri.push_str("?mode=ro&immutable=1");
    ensure().ok()?;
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

/// What the inference store answers beside its own live writer: the schema
/// and the owner-epoch record of one read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LiveReading {
    /// The highest applied migration.
    pub writer_schema: u64,
    /// The owner-epoch record as committed at the read.
    pub owner_epoch: OwnerEpoch,
}

/// How long the read beside a live writer may wait on the store before its
/// answer is the refusal.
pub const LIVE_READ_BOUND: std::time::Duration = std::time::Duration::from_secs(1);

/// Read the schema and the owner-epoch record of the inference store while
/// its own live writer holds it (M28, R307).
///
/// The inspectors above never read a store whose write-ahead log is above
/// zero, because an immutable read does not see what the log holds. A serving
/// daemon's store always has such a log, so the owner's status could not
/// answer for a store its own service holds. This function is that one case:
/// `writer_is_live` is the caller's proof that the store's writer is alive,
/// asked before the read and again after it.
///
/// Tests first: this body refuses as the inspectors do; the read follows.
pub fn beside_live_writer(
    path: &Path,
    store: StoreRegistration,
    writer_is_live: &dyn Fn() -> bool,
) -> Result<LiveReading, PeekRefusal> {
    let _ = (path, store, writer_is_live);
    Err(PeekRefusal::SchemaUnknown(SchemaUnknown::WalNonEmpty))
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::{Duration, Instant, SystemTime};

    use super::*;
    use crate::store::sqlite::SqliteStore;

    const REFUSED: Result<LiveReading, PeekRefusal> =
        Err(PeekRefusal::SchemaUnknown(SchemaUnknown::WalNonEmpty));

    /// A scratch folder with the inference store in it and a writer that
    /// migrated the store and took it: its log holds the commit that raised
    /// the owner epoch, as a serving daemon's does.
    fn held_store(tag: &str) -> (PathBuf, PathBuf, SqliteStore, OwnerEpoch) {
        let dir = std::env::temp_dir().join(format!(
            "hv-inference-live-read-{tag}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("hv-inference.sqlite");
        let mut writer = SqliteStore::open(&path).expect("open writer");
        writer.migrate().expect("migrate");
        let taken = writer.take_writer_epoch().expect("take epoch");
        assert!(
            fs::metadata(sidecar(&path, "-wal")).expect("the log").len() > 0,
            "the fixture's log is empty: nothing would be read through it"
        );
        (dir, path, writer, taken)
    }

    fn sidecar(path: &Path, suffix: &str) -> PathBuf {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        name.into()
    }

    /// Length and modification time of the store's file, its log and its
    /// shared index.
    fn stamps(path: &Path) -> Vec<Option<(u64, SystemTime)>> {
        [
            path.to_path_buf(),
            sidecar(path, "-wal"),
            sidecar(path, "-shm"),
        ]
        .iter()
        .map(|file| {
            fs::symlink_metadata(file)
                .ok()
                .map(|meta| (meta.len(), meta.modified().expect("a modification time")))
        })
        .collect()
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .expect("list the scratch folder")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        names
    }

    /// The store's own record, read through the log: the epoch the live
    /// writer took and still holds in its log. The immutable inspector
    /// refuses the same store in the same moment, which is the fault this
    /// read exists for. No byte of the store's file or of the log moves.
    #[test]
    fn a_live_writers_store_answers_the_epoch_its_log_holds_and_no_byte_of_store_or_log_moves() {
        let (dir, path, writer, taken) = held_store("answers");
        assert!(taken.0 > OwnerEpoch::FIRST.0, "the writer took the store");
        assert_eq!(
            owner_epoch(&path, INFERENCE_SQLITE),
            Err(PeekRefusal::SchemaUnknown(SchemaUnknown::WalNonEmpty)),
            "the immutable inspector refuses a store whose log is above zero"
        );
        let log = sidecar(&path, "-wal");
        let store_before = fs::read(&path).expect("the store's file");
        let log_before = fs::read(&log).expect("the log");

        let reading = beside_live_writer(&path, INFERENCE_SQLITE, &|| true);

        assert_eq!(
            reading,
            Ok(LiveReading {
                writer_schema: INFERENCE_SQLITE.writer_schema(),
                owner_epoch: taken,
            }),
            "OBSERVED another answer beside a live writer; EXPECTED the schema and the epoch \
             the writer took, read through its log"
        );
        assert!(
            fs::read(&path).expect("the store's file") == store_before,
            "OBSERVED the store's file changed by the read; EXPECTED it byte for byte the same"
        );
        assert!(
            fs::read(&log).expect("the log") == log_before,
            "OBSERVED the log changed by the read; EXPECTED its frames byte for byte the same"
        );
        assert_eq!(writer.owner_epoch().expect("the writer reads"), taken);
        drop(writer);
        fs::remove_dir_all(dir).expect("remove scratch directory");
    }

    /// No live writer, a log above zero: the refusal as before, after one
    /// look and with no read attempted. Nothing of the store is created or
    /// changed, the shared index included.
    #[test]
    fn with_no_live_writer_a_log_above_zero_is_refused_as_before_and_nothing_is_touched() {
        let (dir, path, writer, _taken) = held_store("refused");
        let before = stamps(&path);
        let names_before = names(&dir);
        let looks = AtomicUsize::new(0);

        let reading = beside_live_writer(&path, INFERENCE_SQLITE, &|| {
            looks.fetch_add(1, Ordering::SeqCst);
            false
        });

        assert_eq!(reading, REFUSED);
        assert_eq!(
            looks.load(Ordering::SeqCst),
            1,
            "OBSERVED another number of looks at the writer; EXPECTED one, and no read after it"
        );
        assert_eq!(
            stamps(&path),
            before,
            "OBSERVED a file of the store changed with no live writer; EXPECTED none touched"
        );
        assert_eq!(names(&dir), names_before, "a file was created or removed");
        drop(writer);
        fs::remove_dir_all(dir).expect("remove scratch directory");
    }

    /// The writer commits while the read runs, again and again, and right
    /// after it: no commit is refused, none waits out the store's busy bound,
    /// and the last read answers the last epoch committed.
    #[test]
    fn the_writer_commits_during_and_after_the_read_with_no_refusal_and_no_delay() {
        let (dir, path, mut writer, taken) = held_store("commits");
        let stop = AtomicBool::new(false);
        let mut last = taken;
        let mut slowest = Duration::ZERO;

        let reads = std::thread::scope(|scope| {
            let reader = scope.spawn(|| {
                let mut reads = 0_u32;
                while !stop.load(Ordering::SeqCst) {
                    let reading = beside_live_writer(&path, INFERENCE_SQLITE, &|| true)
                        .expect("a read beside the committing writer");
                    assert!(reading.owner_epoch.0 >= taken.0, "the epoch went back");
                    reads += 1;
                }
                reads
            });
            for _ in 0..50 {
                let started = Instant::now();
                last = writer.take_writer_epoch().expect(
                    "OBSERVED a commit refused while a status read ran; EXPECTED every commit \
                     to pass",
                );
                slowest = slowest.max(started.elapsed());
            }
            stop.store(true, Ordering::SeqCst);
            reader.join().expect("the reading thread")
        });

        assert!(reads > 0, "no read ran while the writer committed");
        assert!(
            slowest < Duration::from_secs(2),
            "OBSERVED a commit that took {slowest:?} beside the reads; EXPECTED none delayed"
        );
        assert_eq!(
            beside_live_writer(&path, INFERENCE_SQLITE, &|| true),
            Ok(LiveReading {
                writer_schema: INFERENCE_SQLITE.writer_schema(),
                owner_epoch: last,
            }),
            "the read after the last commit answers the last epoch committed"
        );
        drop(writer);
        fs::remove_dir_all(dir).expect("remove scratch directory");
    }

    /// The writer is alive at the first look and gone at the second: the
    /// refusal, never the number. A log read while its writer ended is not
    /// answered as a live writer's.
    #[test]
    fn a_writer_gone_between_the_two_looks_is_refused_and_no_number_is_given() {
        let (dir, path, writer, _taken) = held_store("gone");
        let looks = AtomicUsize::new(0);

        let reading = beside_live_writer(&path, INFERENCE_SQLITE, &|| {
            looks.fetch_add(1, Ordering::SeqCst) == 0
        });

        assert_eq!(reading, REFUSED);
        assert_eq!(
            looks.load(Ordering::SeqCst),
            2,
            "OBSERVED another number of looks at the writer; EXPECTED one before the read and \
             one after it"
        );
        drop(writer);
        fs::remove_dir_all(dir).expect("remove scratch directory");
    }
}
