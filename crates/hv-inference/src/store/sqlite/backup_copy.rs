//! The rollback form of an owner's plaintext backup copy (VIBE-4031, option
//! (b)). hv-contracts' `sqlite_copy_form` is the one byte rule for an
//! owner's backup copy: the copy stands alone, so both journal-mode bytes
//! (18 and 19) must be 1. A file copy of a WAL store keeps its source's WAL
//! bytes (2 and 2), so the owner sets the copy's journal mode to DELETE before
//! it digests the copy. SQLite's own switch writes those bytes and keeps the
//! change counter and version-valid-for (bytes 24 and 92) in step, which a
//! hand edit of bytes 18 and 19 would not.
//!
//! The switch runs under an exclusive lock, so SQLite keeps the WAL index in
//! memory and makes no `-shm` file; it leaves no `-wal` or `-journal` file
//! either, and the caller is told if one stands beside the copy afterwards.

use std::path::{Path, PathBuf};

use hv_sys::crypto_init::ensure;
use rusqlite::{Connection, OpenFlags};

/// Why [`set_rollback_journal`] did not leave the copy in the rollback form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackFormError {
    /// SQLite could not open the copy or switch its journal mode.
    Sqlite(String),
    /// The switch answered a journal mode other than `delete`.
    Mode(String),
    /// A log or journal file stands beside the copy after the switch.
    Sidecar(PathBuf),
}

impl std::fmt::Display for RollbackFormError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Sqlite(error) => write!(f, "sqlite: {error}"),
            Self::Mode(mode) => write!(f, "journal_mode is {mode}, not delete"),
            Self::Sidecar(path) => write!(f, "{} stands beside the copy", path.display()),
        }
    }
}

impl std::error::Error for RollbackFormError {}

/// The files SQLite may keep beside `copy`: its `-wal`, `-shm` and
/// `-journal`.
pub fn sidecars(copy: &Path) -> [PathBuf; 3] {
    ["-wal", "-shm", "-journal"].map(|suffix| {
        let mut name = copy.as_os_str().to_owned();
        name.push(suffix);
        PathBuf::from(name)
    })
}

/// Set the journal mode of the plaintext SQLite file at `copy` to DELETE,
/// the rollback form `sqlite_copy_form` accepts. The file must exist; it is
/// never created. Nothing else in the file changes but what SQLite's switch
/// writes in its header.
pub fn set_rollback_journal(copy: &Path) -> Result<(), RollbackFormError> {
    ensure().map_err(|error| RollbackFormError::Sqlite(format!("crypto_init: {error}")))?;
    {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(copy, flags)
            .map_err(|error| RollbackFormError::Sqlite(error.to_string()))?;
        conn.pragma_update(None, "locking_mode", "EXCLUSIVE")
            .map_err(|error| RollbackFormError::Sqlite(error.to_string()))?;
        let mode: String = conn
            .pragma_update_and_check(None, "journal_mode", "DELETE", |row| row.get(0))
            .map_err(|error| RollbackFormError::Sqlite(error.to_string()))?;
        if !mode.eq_ignore_ascii_case("delete") {
            return Err(RollbackFormError::Mode(mode));
        }
        conn.close()
            .map_err(|(_, error)| RollbackFormError::Sqlite(error.to_string()))?;
    }
    for sidecar in sidecars(copy) {
        if std::fs::symlink_metadata(&sidecar).is_ok() {
            return Err(RollbackFormError::Sidecar(sidecar));
        }
    }
    Ok(())
}
