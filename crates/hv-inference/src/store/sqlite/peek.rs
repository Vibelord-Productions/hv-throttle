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
//!
//! One function here is not an immutable inspection: [`beside_live_writer`]
//! reads the inference store through its log while the store's own live
//! writer holds it, on the caller's proof that the writer is alive. It is the
//! owner's status for a serving daemon's store and nothing else calls it.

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
/// The read is one read-only connection that follows the log (opened by URI
/// with `mode=ro`, never immutable, never creating), one read transaction
/// for both rows, and it is closed before this function returns. It runs no
/// pragma, takes no epoch, writes no row and makes no checkpoint. Of the
/// store's files it touches the shared index only (SQLite's reader protocol
/// in the `-shm` file), never the store's file and never the log.
///
/// The answer is the refusal the inspectors give for a log above zero
/// (`wal_non_empty`) when the writer is not alive at the first look, when it
/// is gone at the second, and when the store did not let the read in within
/// [`LIVE_READ_BOUND`].
///
/// What "alive" proves is the caller's. The daemon's proof is that a process
/// holds its path lock, and a daemon holds that lock before it opens the
/// store. So after a killed daemon the next one can hold the lock while the
/// log is still the dead writer's: both looks then say alive, the read
/// follows that log and answers the record as last committed, which is the
/// epoch of before. That answer is a number, not a refusal; it is the
/// store's record all the same, and a reader that wants the new writer's
/// take reads it only after that writer reported ready.
pub fn beside_live_writer(
    path: &Path,
    store: StoreRegistration,
    writer_is_live: &dyn Fn() -> bool,
) -> Result<LiveReading, PeekRefusal> {
    ensure().map_err(|error| PeekRefusal::CryptoInit(error.to_string()))?;
    if store != INFERENCE_SQLITE {
        return Err(PeekRefusal::SchemaUnknown(SchemaUnknown::Unobserved));
    }
    if !writer_is_live() {
        return Err(PeekRefusal::SchemaUnknown(SchemaUnknown::WalNonEmpty));
    }
    let reading = read_following_log(path);
    // The second look comes after the connection is closed: a writer that
    // ended during the read left a log that is not answered as a live one's.
    if !writer_is_live() {
        return Err(PeekRefusal::SchemaUnknown(SchemaUnknown::WalNonEmpty));
    }
    reading.map_err(PeekRefusal::from)
}

/// Open the store read-only so that reads follow its write-ahead log.
///
/// Every opener initialises libcrypto in its own body (the crypto-init
/// rule judges each function alone), so this one does too, although its
/// caller has done it: the call is idempotent.
fn open_following_log(path: &Path) -> Result<Connection, SchemaUnknown> {
    ensure().map_err(|_| SchemaUnknown::Unobserved)?;
    let meta = fs::symlink_metadata(path).map_err(|_| SchemaUnknown::Unobserved)?;
    if !meta.is_file() {
        return Err(SchemaUnknown::Unobserved);
    }
    let absolute = fs::canonicalize(path).map_err(|_| SchemaUnknown::Unobserved)?;
    let mut uri = String::from("file:");
    for byte in absolute.as_os_str().as_encoded_bytes() {
        use std::fmt::Write as _;
        write!(uri, "%{byte:02X}").map_err(|_| SchemaUnknown::Unobserved)?;
    }
    uri.push_str("?mode=ro");
    let conn = Connection::open_with_flags(
        uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )
    .map_err(|error| live_read_fault(&error))?;
    conn.busy_timeout(LIVE_READ_BOUND)
        .map_err(|error| live_read_fault(&error))?;
    Ok(conn)
}

/// Both rows from one read transaction, with the connection closed after it.
fn read_following_log(path: &Path) -> Result<LiveReading, SchemaUnknown> {
    let mut conn = open_following_log(path)?;
    let reading = read_both_rows(&mut conn);
    // Closed here whatever the read answered. A close that fails drops the
    // connection, which closes it too.
    let _ = conn.close();
    reading
}

fn read_both_rows(conn: &mut Connection) -> Result<LiveReading, SchemaUnknown> {
    let tx = conn
        .transaction()
        .map_err(|error| live_read_fault(&error))?;
    let (min, max, count): (i64, i64, i64) = tx
        .query_row(
            "SELECT min(version), max(version), count(*) FROM hv_inference_schema_migrations",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .map_err(|error| live_read_fault(&error))?;
    if min != 1 || max != count {
        return Err(SchemaUnknown::Unobserved);
    }
    let writer_schema = u64::try_from(max).map_err(|_| SchemaUnknown::Unobserved)?;
    let epoch: i64 = tx
        .query_row(
            "SELECT epoch FROM hv_inference_owner_epochs WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .map_err(|error| live_read_fault(&error))?;
    let epoch = u64::try_from(epoch).map_err(|_| SchemaUnknown::Unobserved)?;
    if epoch < OwnerEpoch::FIRST.0 {
        return Err(SchemaUnknown::Unobserved);
    }
    Ok(LiveReading {
        writer_schema,
        owner_epoch: OwnerEpoch(epoch),
    })
}

/// A store that did not let the read in within its bound answers as a held
/// log does; every other fault leaves the store unobserved.
fn live_read_fault(error: &rusqlite::Error) -> SchemaUnknown {
    match error.sqlite_error_code() {
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked) => {
            SchemaUnknown::WalNonEmpty
        }
        _ => SchemaUnknown::Unobserved,
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::SystemTime;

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

    /// The answer is the store's record at the read, never a number the
    /// function makes: a writer that opened and migrated the store and did
    /// NOT take it leaves the seeded epoch, and that is what is read.
    #[test]
    fn a_writer_that_never_took_the_store_reads_the_seeded_epoch_and_no_other() {
        let dir = std::env::temp_dir().join(format!(
            "hv-inference-live-read-seeded-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("scratch directory");
        let path = dir.join("hv-inference.sqlite");
        let mut writer = SqliteStore::open(&path).expect("open writer");
        writer.migrate().expect("migrate");
        assert!(
            fs::metadata(sidecar(&path, "-wal")).expect("the log").len() > 0,
            "the fixture's log is empty: nothing would be read through it"
        );

        assert_eq!(
            beside_live_writer(&path, INFERENCE_SQLITE, &|| true),
            Ok(LiveReading {
                writer_schema: INFERENCE_SQLITE.writer_schema(),
                owner_epoch: OwnerEpoch::FIRST,
            }),
            "OBSERVED another epoch for a store its writer never took; EXPECTED the seeded \
             record as it stands"
        );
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

    /// The writer commits while a read is OPEN, again and again, and after
    /// it. No commit is refused, and none waits for the read: the read does
    /// not end while they commit, so a commit that had to wait for it would
    /// not come back. The open read keeps the snapshot it began with, and a
    /// new read answers the last epoch committed. No clock is read here: the
    /// crate's tests do not wait on wall-clock time.
    #[test]
    fn the_writer_commits_during_and_after_the_read_with_no_refusal_and_no_delay() {
        let (dir, path, mut writer, taken) = held_store("commits");
        let seen = |tx: &rusqlite::Transaction<'_>| -> u64 {
            let epoch: i64 = tx
                .query_row(
                    "SELECT epoch FROM hv_inference_owner_epochs WHERE singleton = 1",
                    [],
                    |row| row.get(0),
                )
                .expect("the epoch through the log");
            u64::try_from(epoch).expect("an epoch")
        };
        let mut reader = open_following_log(&path).expect("open beside the writer");
        let tx = reader.transaction().expect("a read transaction");
        assert_eq!(seen(&tx), taken.0);

        let mut last = taken;
        for _ in 0..50 {
            last = writer.take_writer_epoch().expect(
                "OBSERVED a commit refused while a status read was open; EXPECTED every commit \
                 to pass beside it",
            );
        }
        assert!(last.0 > taken.0, "the writer's commits moved the record");
        assert_eq!(
            seen(&tx),
            taken.0,
            "the open read keeps the snapshot it began with"
        );
        drop(tx);
        reader.close().expect("close the reader");

        last = writer.take_writer_epoch().expect("a commit after the read");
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

    /// What a clean stop leaves when it falls inside a read (pinned as
    /// measured): the writer closes while a reading connection is still
    /// open, so its close makes no checkpoint, and the reader's close makes
    /// none either. The log stays above zero with no writer alive, and the
    /// inspectors refuse that store until a writer opens and closes it. So
    /// the status is asked of this store only while its service is fully
    /// stopped or fully serving, never while it is being stopped.
    #[test]
    fn a_clean_stop_inside_a_read_leaves_the_log_and_the_next_writer_clears_it() {
        let (dir, path, writer, taken) = held_store("stop");
        let mut reader = open_following_log(&path).expect("open beside the writer");
        let tx = reader.transaction().expect("a read transaction");
        let seen: i64 = tx
            .query_row(
                "SELECT epoch FROM hv_inference_owner_epochs WHERE singleton = 1",
                [],
                |row| row.get(0),
            )
            .expect("the epoch through the log");
        assert_eq!(u64::try_from(seen).expect("an epoch"), taken.0);

        // The writer stops cleanly while the read is open.
        drop(writer);
        drop(tx);
        reader.close().expect("close the reader");

        assert_eq!(
            writer_schema(&path, INFERENCE_SQLITE),
            Err(PeekRefusal::SchemaUnknown(SchemaUnknown::WalNonEmpty)),
            "OBSERVED another answer after a clean stop inside a read; EXPECTED the log left \
             above zero and refused"
        );
        assert_eq!(
            beside_live_writer(&path, INFERENCE_SQLITE, &|| false),
            REFUSED
        );

        // The next writer's open and clean close clear the log.
        let next = SqliteStore::open(&path).expect("the next writer opens");
        assert_eq!(next.owner_epoch().expect("the record"), taken);
        drop(next);
        assert_eq!(
            writer_schema(&path, INFERENCE_SQLITE),
            Ok(INFERENCE_SQLITE.writer_schema()),
            "the inspector reads the store again after the next writer's clean close"
        );
        assert_eq!(owner_epoch(&path, INFERENCE_SQLITE), Ok(taken));
        fs::remove_dir_all(dir).expect("remove scratch directory");
    }

    /// The window the proof leaves open: the store's writer is gone and left
    /// its log, and the proof says alive (the next daemon holds its lock and
    /// has not opened the store yet). The read follows the log the dead
    /// writer left and answers the record as last committed, and the store's
    /// file and that log stay byte for byte as they were. The shared index
    /// (the `-shm` file) may be created or changed by this read: it is the
    /// first connection to a log with no valid index, and SQLite rebuilds
    /// the index there. Nothing is asserted of that file.
    #[test]
    fn a_proof_that_says_alive_over_a_gone_writers_log_answers_the_record_as_committed() {
        let (dir, path, writer, taken) = held_store("window");
        // The files as a killed writer leaves them: the store's file and its
        // log, copied while the writer holds them, with no shared index.
        let left = dir.join("left");
        fs::create_dir_all(&left).expect("the folder of the left store");
        let left_path = left.join("hv-inference.sqlite");
        fs::copy(&path, &left_path).expect("copy the store's file");
        fs::copy(sidecar(&path, "-wal"), sidecar(&left_path, "-wal")).expect("copy the log");
        drop(writer);
        let store_before = fs::read(&left_path).expect("the store's file");
        let log_before = fs::read(sidecar(&left_path, "-wal")).expect("the log");
        assert!(!log_before.is_empty(), "the left log is empty");

        let reading = beside_live_writer(&left_path, INFERENCE_SQLITE, &|| true);

        assert_eq!(
            reading,
            Ok(LiveReading {
                writer_schema: INFERENCE_SQLITE.writer_schema(),
                owner_epoch: taken,
            }),
            "OBSERVED another answer over a gone writer's log; EXPECTED the record as that \
             writer last committed it"
        );
        assert!(
            fs::read(&left_path).expect("the store's file") == store_before,
            "OBSERVED the store's file changed by the read; EXPECTED it byte for byte the same"
        );
        assert!(
            fs::read(sidecar(&left_path, "-wal")).expect("the log") == log_before,
            "OBSERVED the log changed by the read; EXPECTED its frames byte for byte the same"
        );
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
