//! The per-user encrypted context store (DM-CONTEXT-INDEX v1): SQLCipher
//! substrate, single mutex-wrapped write connection, `BEGIN IMMEDIATE`
//! write transactions, WAL + `synchronous=NORMAL` + 5,000 ms busy timeout —
//! the SQLite discipline adopted verbatim from the ledger (store design §2).
//!
//! This slice stores identity metadata only: sessions, aliases, bindings,
//! observations, and the reserved workspace/terminal tables. Every
//! content-related column stays NULL. Nothing here may reach `src/control`,
//! `src/proxy`, or provider modules, and no context state feeds admission,
//! routing, or billing.

use std::cell::RefCell;
use std::path::{Path, PathBuf};

use hv_sys::crypto_init::ensure;
use parking_lot::Mutex;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use zeroize::{Zeroize, Zeroizing};

use crate::context::alias::{mint_alias, AliasCatalog, AliasMintError};
use crate::context::custody::{refuse_networked_fs, KeyCustody};
use crate::context::migrate::{durable_ms, migrate};
use crate::context::resolve::SessionView;
use crate::context::types::{validate_event_id, validate_native_id, Harness, NativeObservation};

/// Alias generate-check-retry budget per mint (identity rule 5). With a
/// ~2,000-word list the space is ~10^9 triples; 64 collisions in a row means
/// the registry, not the randomness, is the problem.
const ALIAS_MINT_ATTEMPTS: u32 = 64;

/// Observer ingress accepts at most 64 KiB (plan §7.0); the store re-checks
/// so the bound holds even for in-process callers.
const MAX_METADATA_JSON: usize = 64 * 1024;
const MAX_CWD: usize = 4096;
const MAX_CLIENT_VERSION: usize = 128;
const MAX_CUSTOM_NAME: usize = 64;

#[derive(Debug)]
pub enum StoreError {
    /// The directory sits on a filesystem where WAL locking is unreliable.
    NetworkedFilesystem {
        magic: i64,
    },
    /// The keyfile does not decrypt the database.
    WrongKey,
    /// The statement that carries the store key failed (VIBE-3229). Nothing
    /// of the statement or of the library's error is kept, and there is no
    /// source: the library keeps the whole statement in a prepare error, and
    /// SQLite's own message can quote the key literal as the token it
    /// refused.
    KeyNotApplied,
    /// Key custody refused: symlink, loose mode, malformed keyfile, missing
    /// randomness, or an unsafe store directory.
    Custody(String),
    Io(std::io::Error),
    Sqlite(rusqlite::Error),
    /// Store contents violate an invariant the schema cannot express.
    Corrupt(String),
    InvalidInput(String),
    /// Alias minting exhausted its bounded retry budget.
    AliasExhausted,
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NetworkedFilesystem { magic } => write!(
                f,
                "context store refused: networked filesystem (statfs magic {magic:#x}); \
                 the WAL-backed store requires local storage"
            ),
            Self::WrongKey => write!(f, "context store key does not decrypt the database"),
            Self::KeyNotApplied => write!(f, "context store key could not be applied"),
            Self::Custody(msg) => write!(f, "context key custody refused: {msg}"),
            Self::Io(e) => write!(f, "context store I/O: {e}"),
            Self::Sqlite(e) => write!(f, "context store sqlite: {e}"),
            Self::Corrupt(msg) => write!(f, "context store corrupt: {msg}"),
            Self::InvalidInput(msg) => write!(f, "invalid context input: {msg}"),
            Self::AliasExhausted => {
                write!(f, "alias minting exhausted its collision retry budget")
            }
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Sqlite(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for StoreError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

/// Result of ingesting one native observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObserveOutcome {
    pub session_ulid: String,
    pub alias: String,
    /// True iff THIS call created the session; redeliveries and update hits
    /// report false even when the session was minted by an earlier delivery.
    pub minted: bool,
}

/// One row of the session registry, metadata only (content offsets are not
/// surfaced because they stay NULL in this slice).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRecord {
    pub ulid: String,
    pub alias: String,
    pub custom_name: Option<String>,
    pub cwd: Option<String>,
    pub authority: Option<String>,
    pub state: String,
    pub created_ms: u64,
    pub updated_ms: u64,
}

pub struct ContextStore {
    /// The one write connection; every mutation runs `BEGIN IMMEDIATE` on it.
    write: Mutex<Connection>,
    path: PathBuf,
}

impl std::fmt::Debug for ContextStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ContextStore")
            .field("path", &self.path)
            .finish_non_exhaustive()
    }
}

impl ContextStore {
    /// Open (creating if needed) the per-user store at
    /// `user_dir/context.sqlite`. Order is load-bearing: private directory,
    /// substrate refusal, key custody, `PRAGMA key` as the connection's first
    /// statement, wrong-key probe, then journal pragmas and migrations —
    /// nothing touches database pages before the key is applied and proven.
    pub fn open(user_dir: &Path, now_ms: u64) -> Result<Self, StoreError> {
        ensure_private_dir(user_dir)?;
        refuse_networked_fs(user_dir)?;
        let custody = KeyCustody::load_or_create(user_dir)?;
        let db_path = user_dir.join("context.sqlite");
        ensure().map_err(|error| StoreError::Custody(format!("crypto_init: {error}")))?;
        let conn = Connection::open(&db_path)?;
        apply_key(&conn, &custody)?;
        probe_key(&conn)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; \
             PRAGMA busy_timeout=5000; PRAGMA foreign_keys=ON;",
        )?;
        migrate(&conn, now_ms)?;
        Ok(Self {
            write: Mutex::new(conn),
            path: db_path,
        })
    }

    /// A read-only `NO_MUTEX` projection connection (store design §2). The
    /// keyfile must already exist: a read-only accessor never creates key
    /// material.
    pub fn open_read_only(user_dir: &Path) -> Result<Connection, StoreError> {
        let keyfile = user_dir.join("context.key");
        let custody = KeyCustody::try_load(&keyfile)?.ok_or_else(|| {
            StoreError::Custody(format!("keyfile {} does not exist", keyfile.display()))
        })?;
        ensure().map_err(|error| StoreError::Custody(format!("crypto_init: {error}")))?;
        let conn = Connection::open_with_flags(
            user_dir.join("context.sqlite"),
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        apply_key(&conn, &custody)?;
        probe_key(&conn)?;
        conn.execute_batch("PRAGMA busy_timeout=5000;")?;
        Ok(conn)
    }

    /// Path of the underlying database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Ingest one normalized native observation in ONE IMMEDIATE transaction:
    /// record the observation row (idempotent on `event_id`), then resolve it
    /// against `UNIQUE(harness, native_id)` — an existing binding keeps its
    /// ULID and every alias (identity rule 4); a miss mints one ULID and one
    /// alias (identity rule 5). `rng` feeds ULID entropy and alias word
    /// selection only; alias collisions retry inside `alias::mint_alias` with
    /// a 64-attempt budget, surfacing [`StoreError::AliasExhausted`] when it
    /// is spent.
    pub fn observe_native(
        &self,
        obs: &NativeObservation,
        now_ms: u64,
        rng: &mut dyn FnMut(&mut [u8]),
    ) -> Result<ObserveOutcome, StoreError> {
        let now = durable_ms(now_ms)?;
        validate_observation(obs)?;
        let mut guard = self.write.lock();
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let outcome = observe_in_tx(&tx, obs, now, now_ms, rng)?;
        tx.commit()?;
        Ok(outcome)
    }

    /// Set (or replace) the optional custom name. The generated alias is
    /// never touched; a replaced custom name is tombstoned with kind
    /// `rename` and can never be reused (restore design §1: rename adds,
    /// never replaces).
    pub fn rename(&self, ulid: &str, new_name: &str, now_ms: u64) -> Result<(), StoreError> {
        let now = durable_ms(now_ms)?;
        let name = normalize_custom_name(new_name)?;
        let mut guard = self.write.lock();
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        rename_in_tx(&tx, ulid, &name, now)?;
        tx.commit()?;
        Ok(())
    }

    /// Registry snapshot, most recently updated first. The registry holds
    /// metadata stubs only and is small by design, so a full scan is the
    /// bounded read.
    pub fn list_sessions(&self) -> Result<Vec<SessionRecord>, StoreError> {
        let guard = self.write.lock();
        query_sessions(&guard).map_err(StoreError::Sqlite)
    }

    /// Exact reverse binding lookup for one harness.
    pub fn lookup_by_native(
        &self,
        harness: Harness,
        native_id: &str,
    ) -> Result<Option<SessionRecord>, StoreError> {
        let guard = self.write.lock();
        query_by_harness_native(&guard, harness, native_id).map_err(StoreError::Sqlite)
    }

    /// Exact ULID / generated-alias / custom-name lookup, case-insensitive
    /// (all three are stored lowercase). The richer ref grammar — word and
    /// prefix matching, `@last`, tombstones — lives in `resolve.rs` over
    /// [`SessionView`].
    pub fn lookup_by_ulid_or_alias(
        &self,
        reference: &str,
    ) -> Result<Option<SessionRecord>, StoreError> {
        let guard = self.write.lock();
        query_by_ulid_or_alias(&guard, reference).map_err(StoreError::Sqlite)
    }

    /// Upsert one `settings` value. Keys are code-owned constants (plan §5.2:
    /// schema/key/inbox and feature-state metadata), never caller input.
    /// There is deliberately NO write-side read accessor: production readers
    /// (`doctor`) go through [`ContextStore::open_read_only`], never the
    /// daemon's write connection.
    pub fn put_setting(&self, key: &str, value: &str) -> Result<(), StoreError> {
        validate_setting_key(key)?;
        if value.len() > MAX_SETTING_VALUE || value.chars().any(char::is_control) {
            return Err(StoreError::InvalidInput(format!(
                "setting value over {MAX_SETTING_VALUE} bytes or contains control characters"
            )));
        }
        let guard = self.write.lock();
        guard.execute(
            "INSERT INTO settings(key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Saturatingly add `delta` to the u64 counter stored under `key`
    /// (absent or unparseable = 0), in one IMMEDIATE transaction; returns the
    /// new value. The observation-ingress actor uses this for the durable
    /// `observer_gap_count` (plan §7.2 rule 5).
    pub fn add_setting_counter(&self, key: &str, delta: u64) -> Result<u64, StoreError> {
        validate_setting_key(key)?;
        let mut guard = self.write.lock();
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current: Option<String> = tx
            .query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
                row.get(0)
            })
            .optional()?;
        let current = current
            .as_deref()
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0);
        let next = current.saturating_add(delta);
        tx.execute(
            "INSERT INTO settings(key, value) VALUES (?1, ?2) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, next.to_string()],
        )?;
        tx.commit()?;
        Ok(next)
    }
}

/// Bound for `settings` values; keys are code-owned constants.
const MAX_SETTING_VALUE: usize = 256;
const MAX_SETTING_KEY: usize = 64;

fn validate_setting_key(key: &str) -> Result<(), StoreError> {
    if key.is_empty()
        || key.len() > MAX_SETTING_KEY
        || !key.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-' | b'.')
        })
    {
        return Err(StoreError::InvalidInput(format!(
            "setting key outside [a-z0-9._-] or over {MAX_SETTING_KEY} bytes"
        )));
    }
    Ok(())
}

impl SessionView for ContextStore {
    fn by_alias_or_name(&self, s: &str) -> Result<Option<String>, String> {
        let guard = self.write.lock();
        view_by_alias_or_name(&guard, s)
    }

    fn by_word(&self, w: &str) -> Result<Vec<String>, String> {
        let guard = self.write.lock();
        view_by_word(&guard, w)
    }

    fn by_alias_prefix(&self, p: &str) -> Result<Vec<String>, String> {
        let guard = self.write.lock();
        view_by_alias_prefix(&guard, p)
    }

    fn by_ulid_prefix(&self, p: &str) -> Result<Vec<String>, String> {
        let guard = self.write.lock();
        view_by_ulid_prefix(&guard, p)
    }

    fn by_native_id(&self, s: &str) -> Result<Vec<String>, String> {
        let guard = self.write.lock();
        view_by_native_id(&guard, s)
    }

    fn last(&self, harness: Option<Harness>) -> Result<Option<String>, String> {
        let guard = self.write.lock();
        view_last(&guard, harness)
    }

    fn tombstone(&self, s: &str) -> Result<Option<String>, String> {
        let guard = self.write.lock();
        view_tombstone(&guard, s)
    }
}

/// [`SessionView`] over a caller-provided read connection (typically from
/// [`ContextStore::open_read_only`]), so pure resolution can run without the
/// write lock.
pub struct ReadView<'a> {
    pub conn: &'a Connection,
}

impl SessionView for ReadView<'_> {
    fn by_alias_or_name(&self, s: &str) -> Result<Option<String>, String> {
        view_by_alias_or_name(self.conn, s)
    }

    fn by_word(&self, w: &str) -> Result<Vec<String>, String> {
        view_by_word(self.conn, w)
    }

    fn by_alias_prefix(&self, p: &str) -> Result<Vec<String>, String> {
        view_by_alias_prefix(self.conn, p)
    }

    fn by_ulid_prefix(&self, p: &str) -> Result<Vec<String>, String> {
        view_by_ulid_prefix(self.conn, p)
    }

    fn by_native_id(&self, s: &str) -> Result<Vec<String>, String> {
        view_by_native_id(self.conn, s)
    }

    fn last(&self, harness: Option<Harness>) -> Result<Option<String>, String> {
        view_last(self.conn, harness)
    }

    fn tombstone(&self, s: &str) -> Result<Option<String>, String> {
        view_tombstone(self.conn, s)
    }
}

/// Create the store directory `0700` and verify it stayed private: a
/// pre-existing directory with group/other bits would expose the keyfile's
/// parent, so it refuses rather than silently tightening.
fn ensure_private_dir(user_dir: &Path) -> Result<(), StoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(user_dir)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    Ok(())
                } else {
                    Err(e)
                }
            })?;
        let md = std::fs::metadata(user_dir)?;
        if !md.is_dir() {
            return Err(StoreError::Custody(format!(
                "{} exists and is not a directory",
                user_dir.display()
            )));
        }
        let mode = md.permissions().mode();
        if mode & 0o077 != 0 {
            return Err(StoreError::Custody(format!(
                "store directory {} mode {:o} grants group/other access; require 0700",
                user_dir.display(),
                mode & 0o777
            )));
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(user_dir)?;
    Ok(())
}

/// `PRAGMA key` must be the connection's FIRST statement, and the raw-key
/// literal must be double-quoted: single quotes demote `x'…'` to a
/// passphrase and SQLCipher would derive a different key.
fn apply_key(conn: &Connection, custody: &KeyCustody) -> Result<(), StoreError> {
    const HEAD: &str = "PRAGMA key = \"";
    const TAIL: &str = "\";";
    let value = custody.pragma_key_value();
    // One buffer of the final size: the statement is never copied while it
    // is built, so the wipe at drop reaches every byte of it this crate
    // wrote.
    let mut stmt = Zeroizing::new(String::with_capacity(HEAD.len() + value.len() + TAIL.len()));
    stmt.push_str(HEAD);
    stmt.push_str(&value);
    stmt.push_str(TAIL);
    run_key_statement(conn, &stmt)
}

/// Run the one statement that carries the store key. Its failure never
/// leaves this function as the library's error ([`key_statement_error`]).
fn run_key_statement(conn: &Connection, stmt: &str) -> Result<(), StoreError> {
    conn.execute_batch(stmt).map_err(key_statement_error)
}

/// What a failure of the key statement becomes: one fixed error with no text
/// and no source (VIBE-3229). The library's error is consumed here. Its
/// message and its copy of the statement are wiped before they are freed,
/// best effort, and nothing of it is formatted, logged or kept.
///
/// For the pinned rusqlite and SQLCipher a real key statement is read to
/// fail only with a fixed message and no statement text; this mapping is
/// what makes that true of our own code whatever the library returns.
fn key_statement_error(error: rusqlite::Error) -> StoreError {
    match error {
        rusqlite::Error::SqlInputError {
            mut msg, mut sql, ..
        } => {
            msg.zeroize();
            sql.zeroize();
        }
        rusqlite::Error::SqliteFailure(_, Some(mut msg)) => msg.zeroize(),
        _ => {}
    }
    StoreError::KeyNotApplied
}

/// SQLCipher reports a wrong key only when a read first touches encrypted
/// pages; the first `sqlite_master` read surfaces it as `NotADatabase`.
fn probe_key(conn: &Connection) -> Result<(), StoreError> {
    match conn.query_row("SELECT count(*) FROM sqlite_master", [], |r| {
        r.get::<_, i64>(0)
    }) {
        Ok(_) => Ok(()),
        Err(rusqlite::Error::SqliteFailure(e, _))
            if e.code == rusqlite::ErrorCode::NotADatabase =>
        {
            Err(StoreError::WrongKey)
        }
        Err(e) => Err(StoreError::Sqlite(e)),
    }
}

/// [`AliasCatalog`] over the open transaction. The trait's error channel is
/// `String`, so the first underlying `rusqlite::Error` is parked in `failure`
/// and recovered by the caller to avoid stringly-typed database errors.
struct TxnAliasCatalog<'a> {
    conn: &'a Connection,
    failure: RefCell<Option<rusqlite::Error>>,
}

impl<'a> TxnAliasCatalog<'a> {
    fn new(conn: &'a Connection) -> Self {
        Self {
            conn,
            failure: RefCell::new(None),
        }
    }

    fn park(&self, e: rusqlite::Error) -> String {
        let msg = e.to_string();
        *self.failure.borrow_mut() = Some(e);
        msg
    }
}

impl AliasCatalog for TxnAliasCatalog<'_> {
    fn is_taken(&self, candidate: &str) -> Result<bool, String> {
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions WHERE alias = ?1)
                     OR EXISTS(SELECT 1 FROM sessions WHERE lower(custom_name) = ?1)
                     OR EXISTS(SELECT 1 FROM alias_tombstones WHERE alias = ?1)",
                [candidate],
                |r| r.get(0),
            )
            .map_err(|e| self.park(e))
    }

    fn word_conflicts(&self, word: &str) -> Result<bool, String> {
        // Word freshness spans tombstones too: a retired alias keeps its
        // words reserved so historical single-word refs stay unambiguous.
        let pattern = format!("%-{}-%", escape_like(word));
        self.conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM sessions \
                     WHERE '-'||alias||'-' LIKE ?1 ESCAPE '\\')
                     OR EXISTS(SELECT 1 FROM alias_tombstones \
                     WHERE '-'||alias||'-' LIKE ?1 ESCAPE '\\')",
                [pattern],
                |r| r.get(0),
            )
            .map_err(|e| self.park(e))
    }
}

fn observe_in_tx(
    conn: &Connection,
    obs: &NativeObservation,
    now: i64,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<ObserveOutcome, StoreError> {
    let observed = durable_ms(obs.observed_ms)?;
    let inserted = conn.execute(
        "INSERT OR IGNORE INTO native_observations(
             id, harness, native_id, event_kind, origin, cwd, client_version,
             observed_ms, metadata_json, resolved_session_ulid)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, NULL)",
        params![
            obs.event_id,
            obs.harness.as_str(),
            obs.native_id,
            obs.event_kind.as_str(),
            obs.origin.as_str(),
            obs.cwd,
            obs.client_version,
            observed,
            obs.metadata_json,
        ],
    )?;
    if inserted == 0 {
        // Redelivered event id. Already resolved: the earlier outcome stands.
        // Unresolved cannot survive a committed transaction, but tolerating
        // it (falling through to resolution) keeps redelivery convergent.
        let resolved: Option<Option<String>> = conn
            .query_row(
                "SELECT resolved_session_ulid FROM native_observations WHERE id = ?1",
                [&obs.event_id],
                |r| r.get(0),
            )
            .optional()?;
        match resolved {
            Some(Some(ulid)) => {
                let alias = session_alias(conn, &ulid)?;
                return Ok(ObserveOutcome {
                    session_ulid: ulid,
                    alias,
                    minted: false,
                });
            }
            Some(None) => {}
            None => {
                return Err(StoreError::Corrupt(format!(
                    "observation {} ignored on insert yet absent",
                    obs.event_id
                )))
            }
        }
    }

    let bound: Option<String> = conn
        .query_row(
            "SELECT session_ulid FROM harness_bindings WHERE harness = ?1 AND native_id = ?2",
            params![obs.harness.as_str(), obs.native_id],
            |r| r.get(0),
        )
        .optional()?;

    if let Some(ulid) = bound {
        // Identity rule 4: same ULID, every alias retained; only freshness
        // metadata moves. COALESCE keeps the last known version when the
        // observation carries none.
        conn.execute(
            "UPDATE harness_bindings
             SET updated_ms = ?1, harness_version = COALESCE(?2, harness_version)
             WHERE harness = ?3 AND native_id = ?4",
            params![now, obs.client_version, obs.harness.as_str(), obs.native_id],
        )?;
        conn.execute(
            "UPDATE sessions SET updated_ms = ?1 WHERE ulid = ?2",
            params![now, ulid],
        )?;
        conn.execute(
            "UPDATE native_observations SET resolved_session_ulid = ?1 WHERE id = ?2",
            params![ulid, obs.event_id],
        )?;
        let alias = session_alias(conn, &ulid)?;
        return Ok(ObserveOutcome {
            session_ulid: ulid,
            alias,
            minted: false,
        });
    }

    // Identity rule 5: one ULID and one alias, minted inside this same
    // transaction. Alias minting precedes the inserts so exhaustion leaves
    // no partial session behind.
    let ulid = crate::context::ulid::new_ulid(now_ms, rng);
    let catalog = TxnAliasCatalog::new(conn);
    let alias = match mint_alias(&catalog, rng, ALIAS_MINT_ATTEMPTS) {
        Ok(alias) => alias,
        Err(AliasMintError::Exhausted { .. }) => return Err(StoreError::AliasExhausted),
        Err(AliasMintError::Catalog(msg)) => {
            return Err(match catalog.failure.into_inner() {
                Some(e) => StoreError::Sqlite(e),
                None => StoreError::Corrupt(format!("alias catalog: {msg}")),
            })
        }
    };
    conn.execute(
        "INSERT INTO sessions(ulid, alias, custom_name, cwd, authority, state,
                              created_ms, updated_ms)
         VALUES (?1, ?2, NULL, ?3, NULL, 'active', ?4, ?4)",
        params![ulid, alias, obs.cwd, now],
    )?;
    conn.execute(
        "INSERT INTO harness_bindings(session_ulid, harness, native_id, generation,
                                      harness_version, created_ms, updated_ms)
         VALUES (?1, ?2, ?3, 0, ?4, ?5, ?5)",
        params![
            ulid,
            obs.harness.as_str(),
            obs.native_id,
            obs.client_version,
            now
        ],
    )?;
    conn.execute(
        "UPDATE native_observations SET resolved_session_ulid = ?1 WHERE id = ?2",
        params![ulid, obs.event_id],
    )?;
    Ok(ObserveOutcome {
        session_ulid: ulid,
        alias,
        minted: true,
    })
}

fn rename_in_tx(conn: &Connection, ulid: &str, name: &str, now: i64) -> Result<(), StoreError> {
    let existing: Option<Option<String>> = conn
        .query_row(
            "SELECT custom_name FROM sessions WHERE ulid = ?1",
            [ulid],
            |r| r.get(0),
        )
        .optional()?;
    let Some(old_name) = existing else {
        return Err(StoreError::InvalidInput(format!("unknown session {ulid}")));
    };
    if old_name.as_deref() == Some(name) {
        return Ok(());
    }
    let taken: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sessions WHERE alias = ?1)
             OR EXISTS(SELECT 1 FROM sessions WHERE lower(custom_name) = ?1)
             OR EXISTS(SELECT 1 FROM alias_tombstones WHERE alias = ?1)",
        [name],
        |r| r.get(0),
    )?;
    if taken {
        return Err(StoreError::InvalidInput(format!(
            "name '{name}' is already in use or permanently tombstoned"
        )));
    }
    if let Some(old) = old_name {
        // Tombstones are permanent (never-recycle contract); a duplicate here
        // would mean the name was live and tombstoned at once, so the PK
        // violation is allowed to surface.
        conn.execute(
            "INSERT INTO alias_tombstones(alias, session_ulid, kind, recorded_ms)
             VALUES (?1, ?2, 'rename', ?3)",
            params![old, ulid, now],
        )?;
    }
    conn.execute(
        "UPDATE sessions SET custom_name = ?1, updated_ms = ?2 WHERE ulid = ?3",
        params![name, now, ulid],
    )?;
    Ok(())
}

fn session_alias(conn: &Connection, ulid: &str) -> Result<String, StoreError> {
    conn.query_row("SELECT alias FROM sessions WHERE ulid = ?1", [ulid], |r| {
        r.get(0)
    })
    .optional()?
    .ok_or_else(|| StoreError::Corrupt(format!("resolved session {ulid} has no sessions row")))
}

const SESSION_COLUMNS: &str =
    "ulid, alias, custom_name, cwd, authority, state, created_ms, updated_ms";

fn record_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SessionRecord> {
    // Stamps are written through `durable_ms` and are never negative; the
    // saturating fold cannot lose real data.
    let created: i64 = row.get(6)?;
    let updated: i64 = row.get(7)?;
    Ok(SessionRecord {
        ulid: row.get(0)?,
        alias: row.get(1)?,
        custom_name: row.get(2)?,
        cwd: row.get(3)?,
        authority: row.get(4)?,
        state: row.get(5)?,
        created_ms: u64::try_from(created).unwrap_or(0),
        updated_ms: u64::try_from(updated).unwrap_or(0),
    })
}

fn query_sessions(conn: &Connection) -> Result<Vec<SessionRecord>, rusqlite::Error> {
    let mut stmt = conn.prepare(&format!(
        "SELECT {SESSION_COLUMNS} FROM sessions ORDER BY updated_ms DESC, ulid"
    ))?;
    let rows = stmt.query_map([], record_from_row)?;
    rows.collect()
}

fn query_by_harness_native(
    conn: &Connection,
    harness: Harness,
    native_id: &str,
) -> Result<Option<SessionRecord>, rusqlite::Error> {
    conn.query_row(
        &format!(
            "SELECT {SESSION_COLUMNS} FROM sessions
             WHERE ulid = (SELECT session_ulid FROM harness_bindings
                           WHERE harness = ?1 AND native_id = ?2)"
        ),
        params![harness.as_str(), native_id],
        record_from_row,
    )
    .optional()
}

fn query_by_ulid_or_alias(
    conn: &Connection,
    reference: &str,
) -> Result<Option<SessionRecord>, rusqlite::Error> {
    let folded = reference.to_lowercase();
    // Preference order mirrors the resolution contract: ULID beats alias
    // beats custom name when one string somehow matches several.
    conn.query_row(
        &format!(
            "SELECT {SESSION_COLUMNS} FROM sessions
             WHERE ulid = ?1 OR alias = ?1 OR lower(custom_name) = ?1
             ORDER BY CASE WHEN ulid = ?1 THEN 0 WHEN alias = ?1 THEN 1 ELSE 2 END
             LIMIT 1"
        ),
        [folded],
        record_from_row,
    )
    .optional()
}

/// Escape SQLite `LIKE` metacharacters for use with `ESCAPE '\'`: without
/// this, a ref containing `%`/`_` would silently widen a prefix match.
fn escape_like(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | '%' | '_') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn ulids(rows: Result<Vec<String>, rusqlite::Error>) -> Result<Vec<String>, String> {
    rows.map_err(|e| e.to_string())
}

fn view_by_alias_or_name(conn: &Connection, s: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT ulid FROM sessions WHERE alias = ?1 OR lower(custom_name) = ?1 LIMIT 1",
        [s],
        |r| r.get(0),
    )
    .optional()
    .map_err(|e| e.to_string())
}

fn view_by_word(conn: &Connection, w: &str) -> Result<Vec<String>, String> {
    let pattern = format!("%-{}-%", escape_like(w));
    let collect = || -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = conn.prepare(
            "SELECT ulid FROM sessions WHERE '-'||alias||'-' LIKE ?1 ESCAPE '\\' ORDER BY ulid",
        )?;
        let rows = stmt.query_map([&pattern], |r| r.get(0))?;
        rows.collect()
    };
    ulids(collect())
}

fn view_by_alias_prefix(conn: &Connection, p: &str) -> Result<Vec<String>, String> {
    let pattern = format!("{}%", escape_like(p));
    let collect = || -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = conn
            .prepare("SELECT ulid FROM sessions WHERE alias LIKE ?1 ESCAPE '\\' ORDER BY ulid")?;
        let rows = stmt.query_map([&pattern], |r| r.get(0))?;
        rows.collect()
    };
    ulids(collect())
}

fn view_by_ulid_prefix(conn: &Connection, p: &str) -> Result<Vec<String>, String> {
    let pattern = format!("{}%", escape_like(p));
    let collect = || -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt =
            conn.prepare("SELECT ulid FROM sessions WHERE ulid LIKE ?1 ESCAPE '\\' ORDER BY ulid")?;
        let rows = stmt.query_map([&pattern], |r| r.get(0))?;
        rows.collect()
    };
    ulids(collect())
}

fn view_by_native_id(conn: &Connection, s: &str) -> Result<Vec<String>, String> {
    let collect = || -> Result<Vec<String>, rusqlite::Error> {
        let mut stmt = conn.prepare(
            "SELECT session_ulid FROM harness_bindings WHERE native_id = ?1 \
             ORDER BY session_ulid",
        )?;
        let rows = stmt.query_map([s], |r| r.get(0))?;
        rows.collect()
    };
    ulids(collect())
}

fn view_last(conn: &Connection, harness: Option<Harness>) -> Result<Option<String>, String> {
    let row = match harness {
        Some(h) => conn
            .query_row(
                "SELECT ulid FROM sessions
                 WHERE ulid IN (SELECT session_ulid FROM harness_bindings WHERE harness = ?1)
                 ORDER BY updated_ms DESC, ulid LIMIT 1",
                [h.as_str()],
                |r| r.get(0),
            )
            .optional(),
        None => conn
            .query_row(
                "SELECT ulid FROM sessions ORDER BY updated_ms DESC, ulid LIMIT 1",
                [],
                |r| r.get(0),
            )
            .optional(),
    };
    row.map_err(|e| e.to_string())
}

fn view_tombstone(conn: &Connection, s: &str) -> Result<Option<String>, String> {
    conn.query_row(
        "SELECT session_ulid FROM alias_tombstones WHERE alias = ?1",
        [s],
        |r| r.get(0),
    )
    .optional()
    .map_err(|e| e.to_string())
}

/// Bounded-input discipline for one observation. Harness, kind, and origin
/// are closed enums by type; the ids re-validate against the pinned shapes so
/// a bad adapter cannot store divergent identity rows.
fn validate_observation(obs: &NativeObservation) -> Result<(), StoreError> {
    validate_event_id(&obs.event_id)
        .map_err(|e| StoreError::InvalidInput(format!("event id: {e}")))?;
    validate_native_id(obs.harness, &obs.native_id)
        .map_err(|e| StoreError::InvalidInput(format!("native id: {e}")))?;
    if obs.cwd.as_deref().is_some_and(|c| c.len() > MAX_CWD) {
        return Err(StoreError::InvalidInput(format!(
            "cwd exceeds {MAX_CWD} bytes"
        )));
    }
    if obs
        .client_version
        .as_deref()
        .is_some_and(|v| v.len() > MAX_CLIENT_VERSION)
    {
        return Err(StoreError::InvalidInput(format!(
            "client_version exceeds {MAX_CLIENT_VERSION} bytes"
        )));
    }
    if obs
        .metadata_json
        .as_deref()
        .is_some_and(|m| m.len() > MAX_METADATA_JSON)
    {
        return Err(StoreError::InvalidInput(format!(
            "metadata_json exceeds {MAX_METADATA_JSON} bytes"
        )));
    }
    Ok(())
}

/// Custom names are case-insensitive and stored lowercase (restore design
/// §1). The charset keeps the ref grammar unambiguous: a custom name can
/// never contain the separators or whitespace other ref forms use.
fn normalize_custom_name(raw: &str) -> Result<String, StoreError> {
    let name = raw.trim().to_lowercase();
    if name.is_empty() || name.len() > MAX_CUSTOM_NAME {
        return Err(StoreError::InvalidInput(format!(
            "custom name length {} outside 1..={MAX_CUSTOM_NAME}",
            name.len()
        )));
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(StoreError::InvalidInput(
            "custom name may contain only [a-z0-9._-]".into(),
        ));
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::types::{EventKind, ObservationOrigin};
    use std::sync::atomic::{AtomicU64, Ordering};

    // Valid 26-char Crockford ULIDs (event ids) and lowercase-UUID native
    // ids matching the pinned claude/codex shape.
    const EVT_1: &str = "01arz3ndektsv4rrffq69g5fa0";
    const EVT_2: &str = "01arz3ndektsv4rrffq69g5fa1";
    const EVT_3: &str = "01arz3ndektsv4rrffq69g5fa2";
    const NATIVE_A: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
    const NATIVE_B: &str = "6ba7b811-9dad-11d1-80b4-00c04fd430c8";

    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "throttle_context_store_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&d).expect("create test dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                .expect("chmod test dir");
        }
        d
    }

    /// Deterministic injected randomness: a distinct seed yields a distinct
    /// byte stream; the same seed replays the same stream. xorshift64's full
    /// 2^64-1 period matters — a short-period byte generator can starve
    /// `mint_alias`'s rejection sampling and distinct-words loop forever.
    fn seeded_rng(seed: u64) -> impl FnMut(&mut [u8]) {
        let mut state = seed | 1;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state >> 32) as u8;
            }
        }
    }

    /// A rng whose 4-byte index draws cycle 1, 2, 0 forever (the last byte is
    /// the call counter mod 3), so `mint_alias` regenerates the identical
    /// word triple on every attempt — deterministic alias collision without a
    /// constant stream, which would spin the distinct-words loop instead.
    fn cycling_rng() -> impl FnMut(&mut [u8]) {
        let mut call: u8 = 0;
        move |buf: &mut [u8]| {
            buf.fill(0);
            if let Some(last) = buf.last_mut() {
                *last = call % 3;
            }
            call = call.wrapping_add(1);
        }
    }

    fn obs(event_id: &str, harness: Harness, native_id: &str) -> NativeObservation {
        NativeObservation {
            event_id: event_id.to_string(),
            harness,
            native_id: native_id.to_string(),
            event_kind: EventKind::Startup,
            origin: ObservationOrigin::Hook,
            cwd: Some("/tmp/project".to_string()),
            client_version: Some("1.2.3".to_string()),
            observed_ms: 111,
            metadata_json: None,
        }
    }

    fn count(store: &ContextStore, sql: &str) -> i64 {
        let guard = store.write.lock();
        guard.query_row(sql, [], |r| r.get(0)).expect("count query")
    }

    /// A key no store uses, in the shape `pragma_key_value` gives.
    const PLANTED_KEY_HEX: &str =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    /// Every text a caller can get out of an error: its display, its debug
    /// form, and both forms of every error in its source chain.
    fn every_text_of(error: &StoreError) -> String {
        let mut text = format!("{error}\n{error:?}");
        let mut source = std::error::Error::source(error);
        while let Some(inner) = source {
            text.push_str(&format!("\n{inner}\n{inner:?}"));
            source = inner.source();
        }
        text
    }

    /// No eight consecutive characters of the planted key, and no statement
    /// text, in any text of `error`. The message never prints the text it
    /// searched: it may hold the key.
    fn assert_carries_no_key(case: &str, error: &StoreError) {
        let text = every_text_of(error);
        for start in 0..=PLANTED_KEY_HEX.len() - 8 {
            assert!(
                !text.contains(&PLANTED_KEY_HEX[start..start + 8]),
                "OBSERVED part of the store key's hex in an error of the key statement \
                 ({case}); EXPECTED no text of the statement or of the library in it"
            );
        }
        assert!(
            !text.contains("PRAGMA"),
            "OBSERVED statement text in an error of the key statement ({case})"
        );
        assert_eq!(
            format!("{error}"),
            "context store key could not be applied",
            "OBSERVED another sentence for a failed key statement ({case}); EXPECTED the one \
             fixed sentence"
        );
    }

    /// VIBE-3229: the statement that carries the store key must never reach
    /// an error a caller prints or logs. The library keeps the whole
    /// statement in a prepare error (`SqlInputError`), and SQLite's own
    /// message can quote the key literal as the token it refused. Both are
    /// handed to the mapping as values, and both are produced for real by a
    /// key statement planted to fail at prepare.
    #[test]
    fn a_failed_key_statement_never_carries_the_key_in_its_error() {
        let statement = format!("PRAGMA key = \"x'{PLANTED_KEY_HEX}'\";");

        let keeps_the_statement = rusqlite::Error::SqlInputError {
            error: rusqlite::ffi::Error::new(1),
            msg: "near \"this\": syntax error".to_owned(),
            sql: statement.clone(),
            offset: 80,
        };
        assert_carries_no_key(
            "a prepare error that keeps the statement",
            &key_statement_error(keeps_the_statement),
        );

        let quotes_the_token = rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(1),
            Some(format!("unrecognized token: \"x'{PLANTED_KEY_HEX}'")),
        );
        assert_carries_no_key(
            "a message that quotes the key literal",
            &key_statement_error(quotes_the_token),
        );

        let conn = Connection::open_in_memory().expect("a connection");
        let followed_by_text = format!("PRAGMA key = \"x'{PLANTED_KEY_HEX}'\" this cannot be;");
        let error = run_key_statement(&conn, &followed_by_text)
            .expect_err("a key statement followed by text does not prepare");
        assert_carries_no_key("a real prepare failure after the literal", &error);

        let never_closed = format!("PRAGMA key = \"x'{PLANTED_KEY_HEX}'");
        let error = run_key_statement(&conn, &never_closed)
            .expect_err("a key statement whose string is never closed does not prepare");
        assert_carries_no_key("a real prepare failure inside the literal", &error);
    }

    /// The real key statement still opens a store: the mapping changes what
    /// a failure says, not what a success does.
    #[test]
    fn the_key_statement_of_a_real_custody_is_applied() {
        let dir = test_dir("keyok");
        let custody = KeyCustody::load_or_create(&dir).expect("custody");
        let conn = Connection::open(dir.join("context.sqlite")).expect("a connection");
        apply_key(&conn, &custody).expect("the key statement of a real custody");
        probe_key(&conn).expect("the key reads the store");
    }

    #[test]
    fn open_creates_key_db_and_reopens() {
        let dir = test_dir("open");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        assert!(dir.join("context.key").exists());
        assert!(dir.join("context.sqlite").exists());
        assert_eq!(store.list_sessions().expect("list").len(), 0);
        drop(store);
        let store = ContextStore::open(&dir, 2_000).expect("reopen");
        assert_eq!(store.list_sessions().expect("list").len(), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn observe_mints_then_redelivery_and_update_paths_reuse_identity() {
        let dir = test_dir("observe");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng = seeded_rng(1);

        let first = store
            .observe_native(&obs(EVT_1, Harness::Claude, NATIVE_A), 2_000, &mut rng)
            .expect("mint");
        assert!(first.minted);
        assert!(!first.alias.is_empty());
        assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions"), 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM harness_bindings"), 1);
        assert_eq!(
            count(
                &store,
                "SELECT COUNT(*) FROM native_observations \
                 WHERE resolved_session_ulid IS NOT NULL"
            ),
            1
        );

        // Exact redelivery of the same event id: identical outcome, no growth.
        let redelivered = store
            .observe_native(&obs(EVT_1, Harness::Claude, NATIVE_A), 3_000, &mut rng)
            .expect("redelivery");
        assert_eq!(redelivered.session_ulid, first.session_ulid);
        assert_eq!(redelivered.alias, first.alias);
        assert!(!redelivered.minted);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions"), 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM native_observations"), 1);

        // New event, same (harness, native_id): update path keeps the ULID
        // and alias and bumps freshness.
        let mut updated_obs = obs(EVT_2, Harness::Claude, NATIVE_A);
        updated_obs.client_version = Some("1.3.0".to_string());
        let updated = store
            .observe_native(&updated_obs, 4_000, &mut rng)
            .expect("update");
        assert_eq!(updated.session_ulid, first.session_ulid);
        assert_eq!(updated.alias, first.alias);
        assert!(!updated.minted);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions"), 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM native_observations"), 2);
        let (session_ms, binding_ms, version): (i64, i64, String) = {
            let guard = store.write.lock();
            guard
                .query_row(
                    "SELECT s.updated_ms, b.updated_ms, b.harness_version
                     FROM sessions s JOIN harness_bindings b ON b.session_ulid = s.ulid",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .expect("freshness")
        };
        assert_eq!(session_ms, 4_000);
        assert_eq!(binding_ms, 4_000);
        assert_eq!(version, "1.3.0");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn distinct_native_ids_mint_distinct_sessions() {
        let dir = test_dir("distinct");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng_a = seeded_rng(1);
        let mut rng_b = seeded_rng(2);
        let a = store
            .observe_native(&obs(EVT_1, Harness::Claude, NATIVE_A), 2_000, &mut rng_a)
            .expect("a");
        let b = store
            .observe_native(&obs(EVT_2, Harness::Codex, NATIVE_B), 3_000, &mut rng_b)
            .expect("b");
        assert!(a.minted && b.minted);
        assert_ne!(a.session_ulid, b.session_ulid);
        assert_ne!(a.alias, b.alias);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions"), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn malformed_ids_are_refused_and_unrecorded() {
        let dir = test_dir("badids");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng = seeded_rng(1);
        // Non-ULID event id; empty native id; cross-harness native shape
        // (kimi-prefixed id observed under claude); oversized metadata.
        let bad_event = obs("evt-1", Harness::Claude, NATIVE_A);
        let mut empty_native = obs(EVT_1, Harness::Claude, NATIVE_A);
        empty_native.native_id = String::new();
        let cross_shape = obs(
            EVT_2,
            Harness::Claude,
            "session_6ba7b810-9dad-11d1-80b4-00c04fd430c8",
        );
        let mut fat_metadata = obs(EVT_3, Harness::Claude, NATIVE_A);
        fat_metadata.metadata_json = Some("x".repeat(MAX_METADATA_JSON + 1));
        for bad in [bad_event, empty_native, cross_shape, fat_metadata] {
            assert!(
                matches!(
                    store.observe_native(&bad, 2_000, &mut rng),
                    Err(StoreError::InvalidInput(_))
                ),
                "accepted {bad:?}"
            );
        }
        assert_eq!(count(&store, "SELECT COUNT(*) FROM native_observations"), 0);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions"), 0);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn alias_exhaustion_surfaces_after_bounded_retries() {
        let dir = test_dir("exhaust");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut fixed = cycling_rng();
        store
            .observe_native(&obs(EVT_1, Harness::Claude, NATIVE_A), 2_000, &mut fixed)
            .expect("first mint");
        // A fresh cycling stream regenerates the identical triple on every
        // attempt, so the second mint must exhaust its budget and leave no
        // partial session behind.
        let mut fixed = cycling_rng();
        match store.observe_native(&obs(EVT_2, Harness::Claude, NATIVE_B), 3_000, &mut fixed) {
            Err(StoreError::AliasExhausted) => {}
            other => panic!("expected AliasExhausted, got {other:?}"),
        }
        assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions"), 1);
        assert_eq!(count(&store, "SELECT COUNT(*) FROM harness_bindings"), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rename_tombstones_old_name_and_never_recycles() {
        let dir = test_dir("rename");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng = seeded_rng(1);
        let a = store
            .observe_native(&obs(EVT_1, Harness::Claude, NATIVE_A), 2_000, &mut rng)
            .expect("mint a");
        let b = store
            .observe_native(&obs(EVT_2, Harness::Codex, NATIVE_B), 2_500, &mut rng)
            .expect("mint b");

        store
            .rename(&a.session_ulid, "Milestone-F", 3_000)
            .expect("rename");
        let hit = store
            .lookup_by_ulid_or_alias("milestone-f")
            .expect("lookup")
            .expect("hit");
        assert_eq!(hit.ulid, a.session_ulid);
        assert_eq!(hit.custom_name.as_deref(), Some("milestone-f"));
        // The generated alias stays valid after rename.
        assert!(store
            .lookup_by_ulid_or_alias(&a.alias)
            .expect("lookup alias")
            .is_some());

        store
            .rename(&a.session_ulid, "phase-two", 4_000)
            .expect("re-rename");
        let (kind, ulid): (String, String) = {
            let guard = store.write.lock();
            guard
                .query_row(
                    "SELECT kind, session_ulid FROM alias_tombstones WHERE alias = 'milestone-f'",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("tombstone row")
        };
        assert_eq!(kind, "rename");
        assert_eq!(ulid, a.session_ulid);
        // The tombstone is visible through the resolution surface.
        assert_eq!(
            SessionView::tombstone(&store, "milestone-f").expect("view"),
            Some(a.session_ulid.clone())
        );

        // Tombstoned names never come back, for anyone.
        assert!(matches!(
            store.rename(&b.session_ulid, "milestone-f", 5_000),
            Err(StoreError::InvalidInput(_))
        ));
        // A live custom name and a live generated alias are equally taken.
        assert!(matches!(
            store.rename(&b.session_ulid, "phase-two", 5_000),
            Err(StoreError::InvalidInput(_))
        ));
        assert!(matches!(
            store.rename(&b.session_ulid, &a.alias, 5_000),
            Err(StoreError::InvalidInput(_))
        ));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn lookup_and_session_view_paths_agree() {
        let dir = test_dir("lookup");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng = seeded_rng(1);
        let a = store
            .observe_native(&obs(EVT_1, Harness::Claude, NATIVE_A), 2_000, &mut rng)
            .expect("a");
        let b = store
            .observe_native(&obs(EVT_2, Harness::Codex, NATIVE_B), 3_000, &mut rng)
            .expect("b");

        let by_ulid = store
            .lookup_by_ulid_or_alias(&a.session_ulid)
            .expect("by ulid")
            .expect("hit");
        assert_eq!(by_ulid.ulid, a.session_ulid);
        // Aliases are case-insensitive.
        let by_alias = store
            .lookup_by_ulid_or_alias(&a.alias.to_uppercase())
            .expect("by alias")
            .expect("hit");
        assert_eq!(by_alias.ulid, a.session_ulid);
        assert!(store
            .lookup_by_ulid_or_alias("no-such-ref")
            .expect("miss")
            .is_none());

        let native = store
            .lookup_by_native(Harness::Codex, NATIVE_B)
            .expect("native")
            .expect("hit");
        assert_eq!(native.ulid, b.session_ulid);
        assert!(store
            .lookup_by_native(Harness::Claude, NATIVE_B)
            .expect("cross-harness miss")
            .is_none());

        // SessionView arms over the store.
        assert_eq!(
            store.by_alias_or_name(&a.alias).expect("alias arm"),
            Some(a.session_ulid.clone())
        );
        let first_word = a.alias.split('-').next().expect("word");
        assert_eq!(
            store.by_word(first_word).expect("word arm"),
            vec![a.session_ulid.clone()]
        );
        assert_eq!(
            store.by_alias_prefix(&a.alias).expect("prefix arm"),
            vec![a.session_ulid.clone()]
        );
        assert_eq!(
            store
                .by_ulid_prefix(&a.session_ulid[..10])
                .expect("ulid arm"),
            vec![a.session_ulid.clone()]
        );
        assert_eq!(
            store.by_native_id(NATIVE_A).expect("native arm"),
            vec![a.session_ulid.clone()]
        );
        // A LIKE metacharacter must not widen a prefix match.
        assert!(store.by_alias_prefix("%").expect("escaped").is_empty());
        assert_eq!(
            SessionView::last(&store, None).expect("last"),
            Some(b.session_ulid.clone())
        );
        assert_eq!(
            SessionView::last(&store, Some(Harness::Claude)).expect("last claude"),
            Some(a.session_ulid.clone())
        );

        // The read-only projection sees the same registry and cannot write.
        let read = ContextStore::open_read_only(&dir).expect("read conn");
        let view = ReadView { conn: &read };
        assert_eq!(
            view.by_alias_or_name(&b.alias).expect("ro alias"),
            Some(b.session_ulid.clone())
        );
        assert_eq!(
            view.by_native_id(NATIVE_A).expect("ro native"),
            vec![a.session_ulid.clone()]
        );
        assert_eq!(
            view.last(None).expect("ro last"),
            Some(b.session_ulid.clone())
        );
        assert!(read.execute("DELETE FROM sessions", []).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wrong_key_is_refused_on_reopen() {
        let dir = test_dir("wrongkey");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng = seeded_rng(1);
        store
            .observe_native(&obs(EVT_1, Harness::Claude, NATIVE_A), 2_000, &mut rng)
            .expect("mint");
        drop(store);

        let keyfile = dir.join("context.key");
        std::fs::write(&keyfile, format!("{}\n", "42".repeat(32))).expect("swap key");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&keyfile, std::fs::Permissions::from_mode(0o600))
                .expect("chmod");
        }
        match ContextStore::open(&dir, 3_000) {
            Err(StoreError::WrongKey) => {}
            other => panic!("expected WrongKey, got {other:?}"),
        }
        match ContextStore::open_read_only(&dir) {
            Err(StoreError::WrongKey) => {}
            other => panic!("expected WrongKey on read-only open, got {other:?}"),
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The build route a test binary comes from: `cargo` (the default) or
    /// `bazel`. The Bazel graph sets it on the root package's unit tests
    /// (tools/bazel/rust_tests.bzl).
    const OPENSSL_ROUTE_ENV: &str = "THROTTLE_SQLCIPHER_OPENSSL_ROUTE";
    /// MODULE.bazel's dependency on the BCR `openssl` module, up to its version.
    const BCR_OPENSSL_DEP: &str = r#"bazel_dep(name = "openssl", version = ""#;

    /// BEY-7340 O1a: the OpenSSL release the keyed store links, measured
    /// through SQLCipher on a keyed connection and compared with the release
    /// the build route declares. The bundled SQLCipher's OpenSSL provider
    /// answers `PRAGMA cipher_provider_version` with
    /// `OpenSSL_version(OPENSSL_VERSION)` (libsqlite3-sys 0.38.1,
    /// `sqlcipher_openssl_get_provider_version`), so the text comes from the
    /// linked library, not from a header. Cargo vendors openssl-src, which
    /// every Cargo build, hosted CI run and release binary links (Cargo.lock
    /// declares the release). The Bazel graph links the BCR `openssl` module
    /// (MODULE.bazel declares the release). tools/bazel/parity.json
    /// `divergences` names this test as the measurement of that difference.
    #[test]
    fn keyed_store_links_the_expected_openssl() {
        let (route, source, expected) = declared_openssl_release();
        let dir = test_dir("openssl");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let (provider, version_text) = {
            let guard = store.write.lock();
            let provider = guard
                .query_row("PRAGMA cipher_provider", [], |r| r.get::<_, String>(0))
                .expect("a keyed connection answers PRAGMA cipher_provider");
            let version_text = guard
                .query_row("PRAGMA cipher_provider_version", [], |r| {
                    r.get::<_, String>(0)
                })
                .expect("a keyed connection answers PRAGMA cipher_provider_version");
            (provider, version_text)
        };
        drop(store);
        std::fs::remove_dir_all(&dir).ok();
        assert_eq!(provider, "openssl", "SQLCipher's crypto provider");
        let mut words = version_text.split_whitespace();
        assert_eq!(
            words.next(),
            Some("OpenSSL"),
            "cipher_provider_version {version_text:?} names no OpenSSL release"
        );
        let measured = words.next().unwrap_or_default();
        println!("keyed store links {version_text:?}; {route} route declares {expected}");
        assert_eq!(
            measured, expected,
            "the keyed store links OpenSSL {measured} ({version_text:?}), but the {route} \
             route declares {expected} in {source}"
        );
    }

    /// (route, declaring file, release) for this test binary's build route,
    /// read from the file that declares the release.
    fn declared_openssl_release() -> (String, &'static str, String) {
        // The lock and the Bazel module live at the workspace root; this
        // crate sits at `<workspace>/crates/throttle`.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let root = root.as_path();
        let route = std::env::var(OPENSSL_ROUTE_ENV).unwrap_or_else(|_| "cargo".to_owned());
        let (source, release) = match route.as_str() {
            "cargo" => {
                let lock = read_declaration(root, "Cargo.lock");
                ("Cargo.lock openssl-src", openssl_src_release(&lock))
            }
            "bazel" => {
                let module = read_declaration(root, "MODULE.bazel");
                ("MODULE.bazel openssl", bcr_openssl_release(&module))
            }
            other => panic!("{OPENSSL_ROUTE_ENV}={other:?} is neither cargo nor bazel"),
        };
        match release {
            Some(release) => (route, source, release),
            None => panic!("{source} declares no single OpenSSL release"),
        }
    }

    fn read_declaration(root: &Path, name: &str) -> String {
        let path = root.join(name);
        match std::fs::read_to_string(&path) {
            Ok(text) => text,
            Err(e) => panic!("read {}: {e}", path.display()),
        }
    }

    /// `300.6.1+3.6.3` -> `3.6.3`: openssl-src's build metadata names the
    /// upstream OpenSSL release it vendors.
    fn openssl_src_release(lock: &str) -> Option<String> {
        let lines: Vec<&str> = lock.lines().map(str::trim).collect();
        let found: Vec<String> = lines
            .windows(2)
            .filter(|pair| pair[0] == r#"name = "openssl-src""#)
            .filter_map(|pair| {
                let version = pair[1].strip_prefix("version = \"")?.strip_suffix('"')?;
                Some(version.split_once('+')?.1.to_owned())
            })
            .collect();
        match found.as_slice() {
            [release] => Some(release.clone()),
            _ => None,
        }
    }

    /// `3.5.5.bcr.0` -> `3.5.5`: a BCR module version is the upstream
    /// release plus a `.bcr.N` suffix.
    fn bcr_openssl_release(module: &str) -> Option<String> {
        let found: Vec<String> = module
            .lines()
            .filter_map(|line| {
                let rest = line.trim().strip_prefix(BCR_OPENSSL_DEP)?;
                let version = rest.split('"').next()?;
                Some(version.split(".bcr.").next()?.to_owned())
            })
            .collect();
        match found.as_slice() {
            [release] => Some(release.clone()),
            _ => None,
        }
    }

    #[test]
    fn declared_openssl_releases_parse_the_lock_and_module_shapes() {
        let lock = "[[package]]\nname = \"openssl-src\"\nversion = \"300.6.1+3.6.3\"\n";
        assert_eq!(openssl_src_release(lock).as_deref(), Some("3.6.3"));
        assert_eq!(openssl_src_release(&lock.repeat(2)), None);
        assert_eq!(openssl_src_release("name = \"openssl-sys\"\n"), None);
        let module = "bazel_dep(name = \"openssl\", version = \"3.5.5.bcr.0\")\n";
        assert_eq!(bcr_openssl_release(module).as_deref(), Some("3.5.5"));
        assert_eq!(bcr_openssl_release("bazel_dep(name = \"llvm\")\n"), None);
    }

    #[test]
    fn custom_name_normalization_is_bounded() {
        assert_eq!(
            normalize_custom_name("  Mixed-Case.Name  ").expect("ok"),
            "mixed-case.name"
        );
        for bad in ["", "has space", "sla/sh", &"x".repeat(65)] {
            assert!(
                matches!(normalize_custom_name(bad), Err(StoreError::InvalidInput(_))),
                "accepted {bad:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// tmux observation ingress — appended section (plan §7.3, terminal subset of
// DM-CONTEXT-INDEX v1). Everything above is the untouched Wave-3 surface.
// ---------------------------------------------------------------------------

/// Ceiling on tmux-reported free-text coordinates (names, generations, ttys);
/// matches `tmux_topology`'s strict-parse bound.
const MAX_TMUX_FIELD: usize = 256;
/// One live generation per running tmux server on one host; more than this in
/// one reconciliation pass is corrupt input, and the cap bounds the
/// dynamically built `NOT IN` list.
const MAX_LIVE_GENERATIONS: usize = 256;
const MAX_LINK_SOURCE: usize = 64;

/// One durable tmux pane observation, mirroring the caller-writable columns
/// of `tmux_observations` (plan §5.2). `ended_ms` is deliberately absent: it
/// is lifecycle state owned by [`ContextStore::end_stale_tmux_generations`],
/// never caller input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxObservationRow {
    /// Injected 26-char Crockford ULID minted by the caller (clock rule: the
    /// store never reads wall time or entropy for this row).
    pub observation_id: String,
    pub host_instance_id: String,
    pub uid: u32,
    pub socket_name: String,
    /// `"<socket_name>:<server_pid>"` — `tmux_topology::server_generation`.
    pub server_generation: String,
    /// tmux session id, `"$N"`.
    pub tmux_session_id: String,
    pub tmux_session_name: String,
    /// tmux window id, `"@N"`.
    pub tmux_window_id: String,
    pub tmux_window_index: u32,
    /// tmux pane id, `"%N"`.
    pub tmux_pane_id: String,
    pub tmux_pane_index: u32,
    pub pane_tty: Option<String>,
    pub pane_pid: Option<u32>,
    pub observed_ms: u64,
    /// Schema-versioned, bounded tmux/process coordinates only (plan §5.2);
    /// never a bag for provider payloads.
    pub metadata_json: Option<String>,
}

impl ContextStore {
    /// Record one tmux pane observation, idempotent on `observation_id`
    /// (`INSERT OR IGNORE`): a redelivered drain of the same event is a
    /// no-op, never an error. The row lands with `ended_ms` NULL — live until
    /// Test-facing full-form recorder. The production ingest path records
    /// hint-grade rows via `record_tmux_hint_observation` (DEF-558 wiring);
    /// this full-form variant currently has no daemon caller.
    /// a reconciliation pass ends its generation.
    pub fn record_tmux_observation(
        &self,
        obs: &TmuxObservationRow,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        // The injected clock is validated even though this insert stamps only
        // `observed_ms`: an out-of-domain drain clock is a refusal, not data.
        durable_ms(now_ms)?;
        let observed = durable_ms(obs.observed_ms)?;
        validate_tmux_observation(obs)?;
        let guard = self.write.lock();
        guard.execute(
            "INSERT OR IGNORE INTO tmux_observations(
                 observation_id, host_instance_id, uid, socket_name,
                 server_generation, tmux_session_id, tmux_session_name,
                 tmux_window_id, tmux_window_index, tmux_pane_id,
                 tmux_pane_index, pane_tty, pane_pid, observed_ms,
                 ended_ms, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                     ?14, NULL, ?15)",
            params![
                obs.observation_id,
                obs.host_instance_id,
                i64::from(obs.uid),
                obs.socket_name,
                obs.server_generation,
                obs.tmux_session_id,
                obs.tmux_session_name,
                obs.tmux_window_id,
                i64::from(obs.tmux_window_index),
                obs.tmux_pane_id,
                i64::from(obs.tmux_pane_index),
                obs.pane_tty,
                obs.pane_pid.map(i64::from),
                observed,
                obs.metadata_json,
            ],
        )?;
        Ok(())
    }

    /// End every still-live observation of `host_instance_id` whose
    /// `server_generation` is not in `live_generations`, stamping
    /// `ended_ms = now_ms`. Bounded by construction: the scan walks only the
    /// `ended_ms IS NULL` partial index (`idx_tmux_obs_live`) and the live
    /// set is capped. Idempotent — a second identical pass returns 0. Returns
    /// the number of observations ended.
    pub fn end_stale_tmux_generations(
        &self,
        host_instance_id: &str,
        live_generations: &[String],
        now_ms: u64,
    ) -> Result<u32, StoreError> {
        let now = durable_ms(now_ms)?;
        validate_tmux_field("host_instance_id", host_instance_id)?;
        if live_generations.len() > MAX_LIVE_GENERATIONS {
            return Err(StoreError::InvalidInput(format!(
                "{} live generations exceed the {MAX_LIVE_GENERATIONS} cap",
                live_generations.len()
            )));
        }
        for generation in live_generations {
            validate_tmux_field("live generation", generation)?;
        }
        let mut sql = String::from(
            "UPDATE tmux_observations SET ended_ms = ?1 \
             WHERE host_instance_id = ?2 AND ended_ms IS NULL",
        );
        if !live_generations.is_empty() {
            sql.push_str(" AND server_generation NOT IN (");
            for i in 0..live_generations.len() {
                if i > 0 {
                    sql.push(',');
                }
                sql.push_str(&format!("?{}", i + 3));
            }
            sql.push(')');
        }
        let mut binds: Vec<&dyn rusqlite::ToSql> = Vec::with_capacity(live_generations.len() + 2);
        binds.push(&now);
        binds.push(&host_instance_id);
        for generation in live_generations {
            binds.push(generation);
        }
        let guard = self.write.lock();
        let affected = guard.execute(&sql, binds.as_slice())?;
        Ok(u32::try_from(affected).unwrap_or(u32::MAX))
    }

    /// Link a session to the terminal binding its pane observation matched
    /// (identity rule 6: one exact unambiguous match only — the CALLER owns
    /// the matching; this method only persists an already-resolved link).
    ///
    /// When `workspace_key` and `binding_id` are both absent there is no
    /// terminal binding yet, and v1 stays honest: nothing durable happens
    /// beyond the already-recorded `tmux_observations` row and the call
    /// returns `Ok` — unbound sessions are visible through the absence of
    /// links, and the importer wave adds binding-backed links later
    /// (identity rule 7). Naming exactly one half of a binding is a caller
    /// bug and refuses.
    ///
    /// The inserted `link_id` is derived (SHA-256 over the identifying
    /// tuple), so replaying the same resolved link is idempotent while a new
    /// session in the same pane always gets its own historical link
    /// (identity rule 8: links append, never overwrite).
    ///
    /// Returns whether THIS call inserted a new link row: a replayed
    /// resolution (same derived `link_id`) commits nothing and reports
    /// `false`, which is what lets the daemon's periodic reconcile count only
    /// genuinely new links.
    pub fn link_session_pane(
        &self,
        session_ulid: &str,
        tmux_observation_id: &str,
        workspace_key: Option<&str>,
        binding_id: Option<&str>,
        source: &str,
        now_ms: u64,
    ) -> Result<bool, StoreError> {
        let now = durable_ms(now_ms)?;
        validate_event_id(session_ulid)
            .map_err(|e| StoreError::InvalidInput(format!("session ulid: {e}")))?;
        validate_event_id(tmux_observation_id)
            .map_err(|e| StoreError::InvalidInput(format!("tmux observation id: {e}")))?;
        validate_link_source(source)?;
        let (workspace_key, binding_id) = match (workspace_key, binding_id) {
            (Some(w), Some(b)) => (w, b),
            (None, None) => return Ok(false),
            _ => {
                return Err(StoreError::InvalidInput(
                    "workspace_key and binding_id must be present together".to_string(),
                ))
            }
        };
        validate_tmux_field("workspace_key", workspace_key)?;
        validate_tmux_field("binding_id", binding_id)?;

        let link_id = derive_link_id(
            session_ulid,
            tmux_observation_id,
            workspace_key,
            binding_id,
            source,
        );
        let mut guard = self.write.lock();
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let observed: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM tmux_observations WHERE observation_id = ?1)",
            [tmux_observation_id],
            |r| r.get(0),
        )?;
        if !observed {
            return Err(StoreError::InvalidInput(format!(
                "tmux observation {tmux_observation_id} is not recorded"
            )));
        }
        // Session and binding existence are enforced by the schema's foreign
        // keys (`PRAGMA foreign_keys=ON` at open); a violation surfaces as
        // the sqlite error rather than being silently swallowed.
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO session_terminal_links(
                 link_id, session_ulid, workspace_key, binding_id,
                 tmux_observation_id, source, linked_ms, unlinked_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, NULL)",
            params![
                link_id,
                session_ulid,
                workspace_key,
                binding_id,
                tmux_observation_id,
                source,
                now,
            ],
        )?;
        tx.commit()?;
        Ok(inserted > 0)
    }
}

/// Marker stored in the NOT NULL topology columns a HINT-grade tmux
/// observation cannot know (session name and window id travel only through
/// the full self-observation path, never through the `$TMUX` hint). It is
/// deliberately NOT a valid `$N`/`@N` id, so any consumer that strictly
/// parses coordinates refuses hint rows instead of mistaking a fabricated
/// coordinate for a measured one; `metadata_json.source == "hint"` is the
/// authoritative grade marker.
pub const TMUX_HINT_UNKNOWN: &str = "-";

/// `metadata_json.source` value stamped on hint-grade tmux observations.
pub const TMUX_HINT_SOURCE: &str = "hint";

/// The tmux coordinates a `$TMUX`+`$TMUX_PANE` observation hint genuinely
/// carries (plan §7.0 `tmux` object): everything here is measured — parsed
/// from the inherited environment — with no subprocess involved. The columns
/// the hint cannot know are stored as [`TMUX_HINT_UNKNOWN`] / `0`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TmuxHintObservation {
    /// The committed observation's event ULID (identity, injected).
    pub observation_id: String,
    pub host_instance_id: String,
    pub uid: u32,
    pub socket_name: String,
    /// `"<socket_name>:<server_pid>"` — `tmux_topology::server_generation`.
    pub server_generation: String,
    /// `"$N"` — `$TMUX`'s third field is the numeric session id.
    pub tmux_session_id: String,
    /// `"%N"` — the wire hint's `paneId`.
    pub tmux_pane_id: String,
    /// Absolute socket path from `$TMUX` (kept in `metadata_json`; the
    /// column schema stores only the socket NAME).
    pub socket_path: String,
    pub observed_ms: u64,
}

impl ContextStore {
    /// Record one HINT-grade tmux pane observation — the daemon ingest path's
    /// per-observation step (no tmux subprocess in the drain hot path) —
    /// idempotent on `observation_id` exactly like the full-grade recorder.
    /// The row lands live (`ended_ms` NULL) with the unknown coordinates
    /// stored as the explicit [`TMUX_HINT_UNKNOWN`] markers and a
    /// `{"v":1,"source":"hint","socketPath":...}` metadata object, so hint
    /// rows are never mistaken for measured full topology.
    pub fn record_tmux_hint_observation(
        &self,
        obs: &TmuxHintObservation,
        now_ms: u64,
    ) -> Result<(), StoreError> {
        durable_ms(now_ms)?;
        let observed = durable_ms(obs.observed_ms)?;
        validate_event_id(&obs.observation_id)
            .map_err(|e| StoreError::InvalidInput(format!("observation id: {e}")))?;
        validate_tmux_field("host_instance_id", &obs.host_instance_id)?;
        validate_tmux_field("socket_name", &obs.socket_name)?;
        validate_tmux_field("server_generation", &obs.server_generation)?;
        validate_server_generation(&obs.socket_name, &obs.server_generation)?;
        validate_tmux_id("tmux session id", &obs.tmux_session_id, '$')?;
        validate_tmux_id("tmux pane id", &obs.tmux_pane_id, '%')?;
        validate_tmux_field("socket path", &obs.socket_path)?;
        if !obs.socket_path.starts_with('/') {
            return Err(StoreError::InvalidInput(
                "socket path is not absolute".to_string(),
            ));
        }
        let metadata = serde_json::json!({
            "v": 1,
            "source": TMUX_HINT_SOURCE,
            "socketPath": obs.socket_path,
        })
        .to_string();
        let guard = self.write.lock();
        guard.execute(
            "INSERT OR IGNORE INTO tmux_observations(
                 observation_id, host_instance_id, uid, socket_name,
                 server_generation, tmux_session_id, tmux_session_name,
                 tmux_window_id, tmux_window_index, tmux_pane_id,
                 tmux_pane_index, pane_tty, pane_pid, observed_ms,
                 ended_ms, metadata_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, 0, ?9, 0, NULL, NULL,
                     ?10, NULL, ?11)",
            params![
                obs.observation_id,
                obs.host_instance_id,
                i64::from(obs.uid),
                obs.socket_name,
                obs.server_generation,
                obs.tmux_session_id,
                TMUX_HINT_UNKNOWN,
                TMUX_HINT_UNKNOWN,
                obs.tmux_pane_id,
                observed,
                metadata,
            ],
        )?;
        Ok(())
    }

    /// The LATEST still-live observation per `(server_generation, pane)` of
    /// one host, joined to its resolved session and alias — the daemon
    /// reconcile's one bounded read for link anchoring and pane-option
    /// repair. Walks only the `ended_ms IS NULL` partial index
    /// (`idx_tmux_obs_live`); live rows are pruned as their generation ends.
    pub fn latest_live_tmux_panes(
        &self,
        host_instance_id: &str,
    ) -> Result<Vec<LivePaneObservationRow>, StoreError> {
        validate_tmux_field("host_instance_id", host_instance_id)?;
        let guard = self.write.lock();
        let mut stmt = guard.prepare(
            "SELECT t.socket_name, t.server_generation, t.tmux_pane_id, \
                    t.observation_id, n.resolved_session_ulid, s.alias, \
                    t.observed_ms \
             FROM tmux_observations t \
             LEFT JOIN native_observations n ON n.id = t.observation_id \
             LEFT JOIN sessions s ON s.ulid = n.resolved_session_ulid \
             WHERE t.host_instance_id = ?1 AND t.ended_ms IS NULL \
             ORDER BY t.observed_ms ASC, t.observation_id ASC",
        )?;
        let rows = stmt.query_map([host_instance_id], |row| {
            let observed: i64 = row.get(6)?;
            Ok(LivePaneObservationRow {
                socket_name: row.get(0)?,
                server_generation: row.get(1)?,
                tmux_pane_id: row.get(2)?,
                observation_id: row.get(3)?,
                session_ulid: row.get(4)?,
                alias: row.get(5)?,
                observed_ms: u64::try_from(observed).unwrap_or(0),
            })
        })?;
        // Ascending scan + overwrite folds to the latest row per key; the
        // BTreeMap keeps the returned order deterministic.
        let mut latest = std::collections::BTreeMap::new();
        for row in rows {
            let row = row?;
            latest.insert(
                (row.server_generation.clone(), row.tmux_pane_id.clone()),
                row,
            );
        }
        Ok(latest.into_values().collect())
    }

    /// Every ACTIVE imported terminal binding across all workspaces, for the
    /// daemon reconcile's declared `(socket, session-name)` matching.
    /// Binding sets are small by design (per-workspace manifests), so the
    /// state-filtered scan is the bounded read.
    pub fn active_terminal_bindings(&self) -> Result<Vec<ActiveTerminalBinding>, StoreError> {
        let guard = self.write.lock();
        let mut stmt = guard.prepare(
            "SELECT workspace_key, binding_id, declared_socket_name, \
                    declared_session_name \
             FROM workspace_terminal_bindings WHERE state = 'active' \
             ORDER BY workspace_key, binding_id",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ActiveTerminalBinding {
                workspace_key: row.get(0)?,
                binding_id: row.get(1)?,
                declared_socket_name: row.get(2)?,
                declared_session_name: row.get(3)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::Sqlite)
    }
}

/// One folded `latest_live_tmux_panes` row: the newest live observation of
/// one `(server_generation, pane)` plus its resolved session identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LivePaneObservationRow {
    pub socket_name: String,
    pub server_generation: String,
    pub tmux_pane_id: String,
    pub observation_id: String,
    pub session_ulid: Option<String>,
    pub alias: Option<String>,
    pub observed_ms: u64,
}

/// One active `workspace_terminal_bindings` row reduced to the fields the
/// daemon reconcile matches on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTerminalBinding {
    pub workspace_key: String,
    pub binding_id: String,
    pub declared_socket_name: String,
    pub declared_session_name: String,
}

/// Deterministic link identity over the resolved tuple (time excluded, so a
/// redelivered resolution converges on one row). The `\u{1f}` separator
/// cannot occur in any validated component.
fn derive_link_id(
    session_ulid: &str,
    tmux_observation_id: &str,
    workspace_key: &str,
    binding_id: &str,
    source: &str,
) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    for part in [
        "session-terminal-link.v1",
        session_ulid,
        tmux_observation_id,
        workspace_key,
        binding_id,
        source,
    ] {
        hasher.update(part.as_bytes());
        hasher.update([0x1f]);
    }
    hex::encode(hasher.finalize())
}

/// Bounded free-text tmux coordinate: non-empty, capped, control-free.
fn validate_tmux_field(what: &str, value: &str) -> Result<(), StoreError> {
    if value.is_empty() || value.len() > MAX_TMUX_FIELD || value.chars().any(char::is_control) {
        return Err(StoreError::InvalidInput(format!(
            "{what} is empty, over {MAX_TMUX_FIELD} bytes, or contains control characters"
        )));
    }
    Ok(())
}

/// tmux ids are `<prefix>N` (`$N` / `@N` / `%N`), exactly as the strict
/// `tmux_topology` parser emits them.
fn validate_tmux_id(what: &str, value: &str, prefix: char) -> Result<(), StoreError> {
    let digits = value.strip_prefix(prefix).unwrap_or("");
    if digits.is_empty()
        || value.len() > MAX_TMUX_FIELD
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(StoreError::InvalidInput(format!(
            "{what} {value:?} is not {prefix}N"
        )));
    }
    Ok(())
}

/// The generation must be the row's own socket plus a server pid; anything
/// else would let one malformed ingest poison generation reconciliation.
fn validate_server_generation(
    socket_name: &str,
    server_generation: &str,
) -> Result<(), StoreError> {
    let generation_pid = server_generation
        .strip_prefix(socket_name)
        .and_then(|rest| rest.strip_prefix(':'))
        .unwrap_or("");
    if generation_pid.is_empty() || !generation_pid.bytes().all(|b| b.is_ascii_digit()) {
        return Err(StoreError::InvalidInput(format!(
            "server_generation {server_generation:?} is not <socket_name>:<server_pid>"
        )));
    }
    Ok(())
}

fn validate_link_source(source: &str) -> Result<(), StoreError> {
    if source.is_empty()
        || source.len() > MAX_LINK_SOURCE
        || !source.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
        })
    {
        return Err(StoreError::InvalidInput(format!(
            "link source {source:?} outside [a-z0-9._-] or over {MAX_LINK_SOURCE} bytes"
        )));
    }
    Ok(())
}

fn validate_tmux_observation(obs: &TmuxObservationRow) -> Result<(), StoreError> {
    validate_event_id(&obs.observation_id)
        .map_err(|e| StoreError::InvalidInput(format!("observation id: {e}")))?;
    validate_tmux_field("host_instance_id", &obs.host_instance_id)?;
    validate_tmux_field("socket_name", &obs.socket_name)?;
    validate_tmux_field("server_generation", &obs.server_generation)?;
    validate_server_generation(&obs.socket_name, &obs.server_generation)?;
    validate_tmux_id("tmux session id", &obs.tmux_session_id, '$')?;
    validate_tmux_field("tmux session name", &obs.tmux_session_name)?;
    validate_tmux_id("tmux window id", &obs.tmux_window_id, '@')?;
    validate_tmux_id("tmux pane id", &obs.tmux_pane_id, '%')?;
    if let Some(tty) = obs.pane_tty.as_deref() {
        validate_tmux_field("pane tty", tty)?;
    }
    if obs
        .metadata_json
        .as_deref()
        .is_some_and(|m| m.len() > MAX_METADATA_JSON)
    {
        return Err(StoreError::InvalidInput(format!(
            "metadata_json exceeds {MAX_METADATA_JSON} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tmux_tests {
    use super::*;
    use crate::context::types::{EventKind, Harness, ObservationOrigin};
    use std::sync::atomic::{AtomicU64, Ordering};

    const OBS_1: &str = "01arz3ndektsv4rrffq69g5fb0";
    const OBS_2: &str = "01arz3ndektsv4rrffq69g5fb1";
    const OBS_3: &str = "01arz3ndektsv4rrffq69g5fb2";
    const EVT_A: &str = "01arz3ndektsv4rrffq69g5fb3";
    const NATIVE: &str = "6ba7b812-9dad-11d1-80b4-00c04fd430c8";

    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "throttle_context_tmux_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&d).expect("create test dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                .expect("chmod test dir");
        }
        d
    }

    fn seeded_rng(seed: u64) -> impl FnMut(&mut [u8]) {
        let mut state = seed | 1;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state >> 32) as u8;
            }
        }
    }

    fn tmux_row(observation_id: &str, generation_pid: u32) -> TmuxObservationRow {
        TmuxObservationRow {
            observation_id: observation_id.to_string(),
            host_instance_id: "host-a".to_string(),
            uid: 1000,
            socket_name: "default".to_string(),
            server_generation: format!("default:{generation_pid}"),
            tmux_session_id: "$3".to_string(),
            tmux_session_name: "throttle_wave4".to_string(),
            tmux_window_id: "@7".to_string(),
            tmux_window_index: 2,
            tmux_pane_id: "%11".to_string(),
            tmux_pane_index: 0,
            pane_tty: Some("/dev/pts/4".to_string()),
            pane_pid: Some(52_001),
            observed_ms: 5_000,
            metadata_json: None,
        }
    }

    fn count(store: &ContextStore, sql: &str) -> i64 {
        let guard = store.write.lock();
        guard.query_row(sql, [], |r| r.get(0)).expect("count query")
    }

    #[test]
    fn tmux_observation_record_is_idempotent_and_validated() {
        let dir = test_dir("record");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let row = tmux_row(OBS_1, 41_213);
        store
            .record_tmux_observation(&row, 2_000)
            .expect("first record");
        store
            .record_tmux_observation(&row, 3_000)
            .expect("redelivery");
        assert_eq!(count(&store, "SELECT COUNT(*) FROM tmux_observations"), 1);
        let (generation, ended): (String, Option<i64>) = {
            let guard = store.write.lock();
            guard
                .query_row(
                    "SELECT server_generation, ended_ms FROM tmux_observations \
                     WHERE observation_id = ?1",
                    [OBS_1],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("row")
        };
        assert_eq!(generation, "default:41213");
        assert_eq!(ended, None, "a fresh observation must land live");

        // Malformed coordinates are refused and leave no row behind.
        let mut bad_pane = tmux_row(OBS_2, 41_213);
        bad_pane.tmux_pane_id = "11".to_string();
        let mut bad_generation = tmux_row(OBS_2, 41_213);
        bad_generation.server_generation = "other:41213".to_string();
        let mut bad_id = tmux_row(OBS_2, 41_213);
        bad_id.observation_id = "not-a-ulid".to_string();
        for bad in [bad_pane, bad_generation, bad_id] {
            assert!(
                matches!(
                    store.record_tmux_observation(&bad, 2_000),
                    Err(StoreError::InvalidInput(_))
                ),
                "accepted {bad:?}"
            );
        }
        assert_eq!(count(&store, "SELECT COUNT(*) FROM tmux_observations"), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stale_generations_end_and_live_plus_foreign_hosts_survive() {
        let dir = test_dir("stale");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        store
            .record_tmux_observation(&tmux_row(OBS_1, 41_213), 2_000)
            .expect("old generation");
        store
            .record_tmux_observation(&tmux_row(OBS_2, 52_000), 2_100)
            .expect("live generation");
        let mut foreign = tmux_row(OBS_3, 41_213);
        foreign.host_instance_id = "host-b".to_string();
        store
            .record_tmux_observation(&foreign, 2_200)
            .expect("foreign host");

        let ended = store
            .end_stale_tmux_generations("host-a", &["default:52000".to_string()], 9_000)
            .expect("reconcile");
        assert_eq!(ended, 1, "exactly the dead generation ends");
        let stamps: Vec<(String, Option<i64>)> = {
            let guard = store.write.lock();
            let mut stmt = guard
                .prepare(
                    "SELECT observation_id, ended_ms FROM tmux_observations \
                     ORDER BY observation_id",
                )
                .expect("prepare");
            let rows = stmt
                .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
                .expect("query");
            rows.map(|r| r.expect("row")).collect()
        };
        assert_eq!(
            stamps,
            vec![
                (OBS_1.to_string(), Some(9_000)),
                (OBS_2.to_string(), None),
                (OBS_3.to_string(), None),
            ]
        );

        // Idempotent: nothing live matches the stale predicate any more.
        let again = store
            .end_stale_tmux_generations("host-a", &["default:52000".to_string()], 9_500)
            .expect("second pass");
        assert_eq!(again, 0);

        // An empty live set ends everything still live on that host.
        let swept = store
            .end_stale_tmux_generations("host-a", &[], 9_900)
            .expect("empty live set");
        assert_eq!(swept, 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn unbound_link_is_a_durable_no_op_and_half_bindings_refuse() {
        let dir = test_dir("unbound");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng = seeded_rng(3);
        let session = store
            .observe_native(
                &NativeObservation {
                    event_id: EVT_A.to_string(),
                    harness: Harness::Claude,
                    native_id: NATIVE.to_string(),
                    event_kind: EventKind::Startup,
                    origin: ObservationOrigin::Launcher,
                    cwd: None,
                    client_version: None,
                    observed_ms: 111,
                    metadata_json: None,
                },
                2_000,
                &mut rng,
            )
            .expect("mint session");
        store
            .record_tmux_observation(&tmux_row(OBS_1, 41_213), 2_000)
            .expect("record");

        store
            .link_session_pane(&session.session_ulid, OBS_1, None, None, "launcher", 3_000)
            .expect("unbound no-op");
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM session_terminal_links"),
            0,
            "no binding yet, so nothing durable beyond the observation row"
        );
        for (w, b) in [(Some("ws"), None), (None, Some("bind"))] {
            assert!(
                matches!(
                    store.link_session_pane(&session.session_ulid, OBS_1, w, b, "launcher", 3_000),
                    Err(StoreError::InvalidInput(_))
                ),
                "accepted half binding ({w:?}, {b:?})"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn bound_link_inserts_once_and_enforces_its_authorities() {
        let dir = test_dir("bound");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let mut rng = seeded_rng(4);
        let session = store
            .observe_native(
                &NativeObservation {
                    event_id: EVT_A.to_string(),
                    harness: Harness::Claude,
                    native_id: NATIVE.to_string(),
                    event_kind: EventKind::Startup,
                    origin: ObservationOrigin::Launcher,
                    cwd: None,
                    client_version: None,
                    observed_ms: 111,
                    metadata_json: None,
                },
                2_000,
                &mut rng,
            )
            .expect("mint session");
        store
            .record_tmux_observation(&tmux_row(OBS_1, 41_213), 2_000)
            .expect("record");
        {
            let guard = store.write.lock();
            guard
                .execute(
                    "INSERT INTO workspace_terminal_bindings(
                         workspace_key, binding_id, manifest_relpath,
                         manifest_sha256, entry_sha256, declared_socket_name,
                         declared_session_name, relative_cwd,
                         expected_harnesses_json, state, imported_ms,
                         updated_ms, retired_ms)
                     VALUES ('ws1','b1','terminals.toml','aa','bb','default',
                             'throttle_wave4',NULL,'[]','active',1000,1000,NULL)",
                    [],
                )
                .expect("seed binding");
        }

        store
            .link_session_pane(
                &session.session_ulid,
                OBS_1,
                Some("ws1"),
                Some("b1"),
                "launcher",
                3_000,
            )
            .expect("link");
        // Replaying the identical resolved link converges on one row.
        store
            .link_session_pane(
                &session.session_ulid,
                OBS_1,
                Some("ws1"),
                Some("b1"),
                "launcher",
                4_000,
            )
            .expect("replay");
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM session_terminal_links"),
            1
        );
        let (ulid, obs_id, linked_ms): (String, String, i64) = {
            let guard = store.write.lock();
            guard
                .query_row(
                    "SELECT session_ulid, tmux_observation_id, linked_ms \
                     FROM session_terminal_links",
                    [],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .expect("link row")
        };
        assert_eq!(ulid, session.session_ulid);
        assert_eq!(obs_id, OBS_1);
        assert_eq!(linked_ms, 3_000, "replay must not restamp the first link");

        // An unrecorded observation cannot be linked.
        assert!(matches!(
            store.link_session_pane(
                &session.session_ulid,
                OBS_2,
                Some("ws1"),
                Some("b1"),
                "launcher",
                5_000,
            ),
            Err(StoreError::InvalidInput(_))
        ));
        // A binding the registry does not hold refuses through the FK.
        assert!(store
            .link_session_pane(
                &session.session_ulid,
                OBS_1,
                Some("ws1"),
                Some("no-such-binding"),
                "launcher",
                5_000,
            )
            .is_err());
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM session_terminal_links"),
            1
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}

// ---------------------------------------------------------------------------
// Terminal-manifest import writes — appended section (plan §4.2/§6.2,
// terminal subset of DM-CONTEXT-INDEX v1). Everything above is the untouched
// Wave-3/4 surface. These methods serve the Wave-7 import coordinator, which
// is the SECOND documented bounded exception to the CLI-process-never-writes
// rule (the first is `sessions rename`): `tools workspace import` is an
// explicit, rare operator action, WAL serializes its writes with the daemon,
// and the shared 5,000 ms busy timeout bounds contention.
// ---------------------------------------------------------------------------

use std::collections::{BTreeMap, BTreeSet};

use crate::context::manifest::{is_sha256_hex, ManifestDigests, ValidatedBinding};

/// Ceiling on `workspace_import_runs.composite_receipt_path`.
const MAX_RECEIPT_PATH: usize = 4096;
/// Ceiling on `workspace_import_runs.error_code`.
const MAX_ERROR_CODE: usize = 64;
/// Ceiling on `workspace_terminal_bindings.manifest_relpath`.
const MAX_MANIFEST_RELPATH: usize = 1024;

/// Outcome of one [`ContextStore::apply_terminal_manifest`] transaction. All
/// vectors carry binding ids, sorted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ManifestApplyReport {
    /// Ids inserted as new `active` rows.
    pub added: Vec<String>,
    /// Active ids whose entry digest changed.
    pub updated: Vec<String>,
    /// Retired/tombstoned ids reactivated by an identical entry digest.
    pub restored: Vec<String>,
    /// Active ids absent from the manifest, now retired and tombstoned.
    pub retired: Vec<String>,
    /// Active ids whose entry digest is unchanged.
    pub unchanged: Vec<String>,
    /// Ids whose tombstone digest conflicted with the manifest entry. A
    /// non-empty set refuses the WHOLE transaction before any mutation
    /// ([`StoreError::InvalidInput`] names the ids), so an `Ok` report always
    /// carries an empty list; the field keeps the classification shape whole
    /// for the coordinator's dry-run plan rendering.
    pub conflicts: Vec<String>,
}

impl ManifestApplyReport {
    /// True iff the apply changed nothing (the byte/state-idempotent re-run).
    pub fn is_noop(&self) -> bool {
        self.added.is_empty()
            && self.updated.is_empty()
            && self.restored.is_empty()
            && self.retired.is_empty()
            && self.conflicts.is_empty()
    }
}

/// One `workspace_terminal_bindings` row (plan §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminalBindingRow {
    pub workspace_key: String,
    pub binding_id: String,
    pub manifest_relpath: String,
    pub manifest_sha256: String,
    pub entry_sha256: String,
    pub declared_socket_name: String,
    pub declared_session_name: String,
    pub relative_cwd: Option<String>,
    pub expected_harnesses_json: String,
    pub state: String,
    pub imported_ms: u64,
    pub updated_ms: u64,
    pub retired_ms: Option<u64>,
}

/// Closed lifecycle vocabulary for `workspace_import_runs.state`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportRunState {
    Started,
    Completed,
    Failed,
}

impl ImportRunState {
    pub fn as_str(self) -> &'static str {
        match self {
            ImportRunState::Started => "started",
            ImportRunState::Completed => "completed",
            ImportRunState::Failed => "failed",
        }
    }
}

/// One `workspace_import_runs` row (plan §6.2 steps 7/10). The coordinator
/// records `Started` before its first mutation and upserts the terminal state
/// after receipt verification; identity fields are immutable across the
/// upsert.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportRunRecord {
    /// Caller-minted 26-char Crockford ULID (clock rule: injected identity).
    pub import_id: String,
    pub workspace_key: String,
    pub manifest_sha256: String,
    pub composite_receipt_path: String,
    pub started_ms: u64,
    pub completed_ms: Option<u64>,
    pub state: ImportRunState,
    pub error_code: Option<String>,
}

impl ContextStore {
    /// Reconcile the durable terminal bindings of `workspace_key` with one
    /// validated manifest read, in ONE IMMEDIATE transaction (plan §6.2 steps
    /// 3/7/8):
    ///
    /// - a new binding id inserts an `active` row — unless the id sits in
    ///   `terminal_binding_tombstones` with a DIFFERENT entry digest, which
    ///   refuses the whole transaction (tombstoned ids never repurpose);
    /// - a tombstoned id re-added with the IDENTICAL entry digest is an
    ///   explicit restoration: the row reactivates and the tombstone lifts;
    /// - a changed entry digest updates the declared fields and `updated_ms`;
    /// - a binding present in the store but absent from the manifest retires
    ///   (state, `retired_ms`, tombstone row) — session links and history are
    ///   never deleted;
    /// - an unchanged entry digest writes nothing except a silent whole-file
    ///   digest refresh, so a byte-identical re-import reports a no-op.
    pub fn apply_terminal_manifest(
        &self,
        workspace_key: &str,
        manifest_relpath: &str,
        digests: &ManifestDigests,
        bindings: &[ValidatedBinding],
        now_ms: u64,
    ) -> Result<ManifestApplyReport, StoreError> {
        let now = durable_ms(now_ms)?;
        validate_tmux_field("workspace_key", workspace_key)?;
        validate_manifest_relpath(manifest_relpath)?;
        validate_sha256_hex("manifest digest", &digests.manifest_sha256)?;
        if digests.entries.len() != bindings.len() {
            return Err(StoreError::InvalidInput(format!(
                "digest map carries {} entries for {} bindings",
                digests.entries.len(),
                bindings.len()
            )));
        }
        let mut ids = BTreeSet::new();
        for binding in bindings {
            binding
                .validate()
                .map_err(|e| StoreError::InvalidInput(format!("binding: {e}")))?;
            if !ids.insert(binding.binding_id.as_str()) {
                return Err(StoreError::InvalidInput(format!(
                    "binding id {:?} appears twice in the apply set",
                    binding.binding_id
                )));
            }
            match digests.entries.get(&binding.binding_id) {
                Some(digest) if digest == &binding.entry_sha256 => {}
                Some(_) => {
                    return Err(StoreError::InvalidInput(format!(
                        "binding {:?} disagrees with its digest-map entry",
                        binding.binding_id
                    )))
                }
                None => {
                    return Err(StoreError::InvalidInput(format!(
                        "binding {:?} is absent from the digest map",
                        binding.binding_id
                    )))
                }
            }
        }
        let mut guard = self.write.lock();
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let report =
            apply_manifest_in_tx(&tx, workspace_key, manifest_relpath, digests, bindings, now)?;
        tx.commit()?;
        Ok(report)
    }

    /// Every terminal-binding row of one workspace (active and retired),
    /// ordered by binding id. The per-workspace binding set is small by
    /// design, so a full scan of the key is the bounded read.
    pub fn terminal_bindings(
        &self,
        workspace_key: &str,
    ) -> Result<Vec<TerminalBindingRow>, StoreError> {
        validate_tmux_field("workspace_key", workspace_key)?;
        let guard = self.write.lock();
        let mut stmt = guard.prepare(
            "SELECT workspace_key, binding_id, manifest_relpath, manifest_sha256, \
                    entry_sha256, declared_socket_name, declared_session_name, \
                    relative_cwd, expected_harnesses_json, state, imported_ms, \
                    updated_ms, retired_ms \
             FROM workspace_terminal_bindings WHERE workspace_key = ?1 \
             ORDER BY binding_id",
        )?;
        let rows = stmt.query_map([workspace_key], terminal_binding_from_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::Sqlite)
    }

    /// Record (or advance) one `workspace_import_runs` row, idempotent on
    /// `import_id`: `Started` lands first, the terminal `Completed`/`Failed`
    /// upsert follows. Identity fields are immutable across redelivery, and a
    /// terminal state never regresses.
    pub fn record_import_run(&self, run: &ImportRunRecord) -> Result<(), StoreError> {
        validate_event_id(&run.import_id)
            .map_err(|e| StoreError::InvalidInput(format!("import id: {e}")))?;
        validate_tmux_field("workspace_key", &run.workspace_key)?;
        validate_sha256_hex("manifest digest", &run.manifest_sha256)?;
        if run.composite_receipt_path.is_empty()
            || run.composite_receipt_path.len() > MAX_RECEIPT_PATH
            || run.composite_receipt_path.chars().any(char::is_control)
        {
            return Err(StoreError::InvalidInput(format!(
                "composite receipt path is empty, over {MAX_RECEIPT_PATH} bytes, \
                 or contains control characters"
            )));
        }
        let started = durable_ms(run.started_ms)?;
        let completed = run.completed_ms.map(durable_ms).transpose()?;
        match run.state {
            ImportRunState::Started => {
                if completed.is_some() || run.error_code.is_some() {
                    return Err(StoreError::InvalidInput(
                        "a started import run cannot carry completion or error state".to_string(),
                    ));
                }
            }
            ImportRunState::Completed => {
                if completed.is_none() || run.error_code.is_some() {
                    return Err(StoreError::InvalidInput(
                        "a completed import run needs completed_ms and no error code".to_string(),
                    ));
                }
            }
            ImportRunState::Failed => {
                if completed.is_none() || run.error_code.is_none() {
                    return Err(StoreError::InvalidInput(
                        "a failed import run needs completed_ms and an error code".to_string(),
                    ));
                }
            }
        }
        if let Some(code) = run.error_code.as_deref() {
            if code.is_empty()
                || code.len() > MAX_ERROR_CODE
                || !code.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_' | b'.')
                })
            {
                return Err(StoreError::InvalidInput(format!(
                    "error code outside [a-z0-9._-] or over {MAX_ERROR_CODE} bytes"
                )));
            }
        }
        let mut guard = self.write.lock();
        let tx = guard.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let existing: Option<(String, String, i64, String)> = tx
            .query_row(
                "SELECT workspace_key, manifest_sha256, started_ms, state \
                 FROM workspace_import_runs WHERE import_id = ?1",
                [&run.import_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        if let Some((workspace_key, manifest_sha256, started_ms, state)) = existing {
            if workspace_key != run.workspace_key
                || manifest_sha256 != run.manifest_sha256
                || started_ms != started
            {
                return Err(StoreError::InvalidInput(format!(
                    "import run {} redelivered with different identity fields",
                    run.import_id
                )));
            }
            if state != ImportRunState::Started.as_str() && state != run.state.as_str() {
                return Err(StoreError::InvalidInput(format!(
                    "import run {} is already terminal ({state}); refusing {}",
                    run.import_id,
                    run.state.as_str()
                )));
            }
        }
        tx.execute(
            "INSERT INTO workspace_import_runs(
                 import_id, workspace_key, manifest_sha256,
                 composite_receipt_path, started_ms, completed_ms, state,
                 error_code)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)
             ON CONFLICT(import_id) DO UPDATE SET
                 completed_ms = excluded.completed_ms,
                 state = excluded.state,
                 error_code = excluded.error_code",
            params![
                run.import_id,
                run.workspace_key,
                run.manifest_sha256,
                run.composite_receipt_path,
                started,
                completed,
                run.state.as_str(),
                run.error_code,
            ],
        )?;
        tx.commit()?;
        Ok(())
    }
}

/// The columns of one stored binding the classifier compares against.
struct ExistingTerminalRow {
    entry_sha256: String,
    state: String,
    manifest_sha256: String,
    manifest_relpath: String,
}

fn apply_manifest_in_tx(
    conn: &Connection,
    workspace_key: &str,
    manifest_relpath: &str,
    digests: &ManifestDigests,
    bindings: &[ValidatedBinding],
    now: i64,
) -> Result<ManifestApplyReport, StoreError> {
    let mut existing: BTreeMap<String, ExistingTerminalRow> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT binding_id, entry_sha256, state, manifest_sha256, manifest_relpath \
             FROM workspace_terminal_bindings WHERE workspace_key = ?1",
        )?;
        let rows = stmt.query_map([workspace_key], |r| {
            Ok((
                r.get::<_, String>(0)?,
                ExistingTerminalRow {
                    entry_sha256: r.get(1)?,
                    state: r.get(2)?,
                    manifest_sha256: r.get(3)?,
                    manifest_relpath: r.get(4)?,
                },
            ))
        })?;
        for row in rows {
            let (id, row) = row?;
            existing.insert(id, row);
        }
    }
    let mut tombstones: BTreeMap<String, String> = BTreeMap::new();
    {
        let mut stmt = conn.prepare(
            "SELECT binding_id, entry_sha256 FROM terminal_binding_tombstones \
             WHERE workspace_key = ?1",
        )?;
        let rows = stmt.query_map([workspace_key], |r| Ok((r.get(0)?, r.get(1)?)))?;
        for row in rows {
            let (id, digest): (String, String) = row?;
            tombstones.insert(id, digest);
        }
    }

    // Conflict pass first: tombstoned ids never repurpose, and the refusal
    // must land before any mutation. When the tombstone row is missing for a
    // retired row (unreachable via this writer), the retired row's own digest
    // is the fallback authority.
    let mut conflicts = Vec::new();
    for binding in bindings {
        let row = existing.get(&binding.binding_id);
        let retired_or_absent = row.is_none_or(|r| r.state == "retired");
        if !retired_or_absent {
            continue;
        }
        let authority = tombstones
            .get(&binding.binding_id)
            .or_else(|| row.map(|r| &r.entry_sha256));
        if authority.is_some_and(|digest| digest != &binding.entry_sha256) {
            conflicts.push(binding.binding_id.clone());
        }
    }
    if !conflicts.is_empty() {
        conflicts.sort_unstable();
        return Err(StoreError::InvalidInput(format!(
            "tombstoned binding ids never repurpose; the manifest entry digest \
             differs for: {}",
            conflicts.join(", ")
        )));
    }

    let mut report = ManifestApplyReport::default();
    for binding in bindings {
        match existing.get(&binding.binding_id) {
            None => {
                insert_binding_row(conn, workspace_key, manifest_relpath, digests, binding, now)?;
                if tombstones.contains_key(&binding.binding_id) {
                    lift_tombstone(conn, workspace_key, &binding.binding_id)?;
                    report.restored.push(binding.binding_id.clone());
                } else {
                    report.added.push(binding.binding_id.clone());
                }
            }
            Some(row) if row.state == "retired" => {
                reactivate_binding_row(
                    conn,
                    workspace_key,
                    manifest_relpath,
                    digests,
                    binding,
                    now,
                )?;
                lift_tombstone(conn, workspace_key, &binding.binding_id)?;
                report.restored.push(binding.binding_id.clone());
            }
            Some(row) => {
                if row.entry_sha256 != binding.entry_sha256 {
                    reactivate_binding_row(
                        conn,
                        workspace_key,
                        manifest_relpath,
                        digests,
                        binding,
                        now,
                    )?;
                    report.updated.push(binding.binding_id.clone());
                } else {
                    if row.manifest_sha256 != digests.manifest_sha256
                        || row.manifest_relpath != manifest_relpath
                    {
                        // Whole-file freshness only: no declared field moved,
                        // so `updated_ms` stays put and nothing is reported.
                        conn.execute(
                            "UPDATE workspace_terminal_bindings \
                             SET manifest_sha256 = ?1, manifest_relpath = ?2 \
                             WHERE workspace_key = ?3 AND binding_id = ?4",
                            params![
                                digests.manifest_sha256,
                                manifest_relpath,
                                workspace_key,
                                binding.binding_id
                            ],
                        )?;
                    }
                    report.unchanged.push(binding.binding_id.clone());
                }
            }
        }
    }

    // Retirements: active rows the manifest no longer declares. Session
    // links and observation history stay untouched (plan §6.2 step 8).
    let manifest_ids: BTreeSet<&str> = bindings.iter().map(|b| b.binding_id.as_str()).collect();
    for (id, row) in &existing {
        if row.state != "active" || manifest_ids.contains(id.as_str()) {
            continue;
        }
        conn.execute(
            "UPDATE workspace_terminal_bindings \
             SET state = 'retired', retired_ms = ?1, updated_ms = ?1 \
             WHERE workspace_key = ?2 AND binding_id = ?3",
            params![now, workspace_key, id],
        )?;
        conn.execute(
            "INSERT INTO terminal_binding_tombstones(
                 workspace_key, binding_id, entry_sha256, retired_ms)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(workspace_key, binding_id) DO UPDATE SET
                 entry_sha256 = excluded.entry_sha256,
                 retired_ms = excluded.retired_ms",
            params![workspace_key, id, row.entry_sha256, now],
        )?;
        report.retired.push(id.clone());
    }

    report.added.sort_unstable();
    report.updated.sort_unstable();
    report.restored.sort_unstable();
    report.retired.sort_unstable();
    report.unchanged.sort_unstable();
    Ok(report)
}

fn insert_binding_row(
    conn: &Connection,
    workspace_key: &str,
    manifest_relpath: &str,
    digests: &ManifestDigests,
    binding: &ValidatedBinding,
    now: i64,
) -> Result<(), StoreError> {
    conn.execute(
        "INSERT INTO workspace_terminal_bindings(
             workspace_key, binding_id, manifest_relpath, manifest_sha256,
             entry_sha256, declared_socket_name, declared_session_name,
             relative_cwd, expected_harnesses_json, state, imported_ms,
             updated_ms, retired_ms)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'active', ?10, ?10, NULL)",
        params![
            workspace_key,
            binding.binding_id,
            manifest_relpath,
            digests.manifest_sha256,
            binding.entry_sha256,
            binding.socket_name,
            binding.session_name,
            binding.working_directory,
            binding.expected_harnesses_json(),
            now,
        ],
    )?;
    Ok(())
}

/// Full declared-field refresh used by both the update and the
/// row-reactivating restoration path; `imported_ms` is preserved.
fn reactivate_binding_row(
    conn: &Connection,
    workspace_key: &str,
    manifest_relpath: &str,
    digests: &ManifestDigests,
    binding: &ValidatedBinding,
    now: i64,
) -> Result<(), StoreError> {
    conn.execute(
        "UPDATE workspace_terminal_bindings SET
             manifest_relpath = ?1, manifest_sha256 = ?2, entry_sha256 = ?3,
             declared_socket_name = ?4, declared_session_name = ?5,
             relative_cwd = ?6, expected_harnesses_json = ?7,
             state = 'active', retired_ms = NULL, updated_ms = ?8
         WHERE workspace_key = ?9 AND binding_id = ?10",
        params![
            manifest_relpath,
            digests.manifest_sha256,
            binding.entry_sha256,
            binding.socket_name,
            binding.session_name,
            binding.working_directory,
            binding.expected_harnesses_json(),
            now,
            workspace_key,
            binding.binding_id,
        ],
    )?;
    Ok(())
}

/// Restoration lifts the tombstone: a tombstone row exists iff its binding is
/// retired, so the repurpose guard stays exact across retire/restore cycles.
fn lift_tombstone(
    conn: &Connection,
    workspace_key: &str,
    binding_id: &str,
) -> Result<(), StoreError> {
    conn.execute(
        "DELETE FROM terminal_binding_tombstones \
         WHERE workspace_key = ?1 AND binding_id = ?2",
        params![workspace_key, binding_id],
    )?;
    Ok(())
}

fn terminal_binding_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TerminalBindingRow> {
    // Stamps are written through `durable_ms` and are never negative; the
    // saturating fold cannot lose real data.
    let imported: i64 = row.get(10)?;
    let updated: i64 = row.get(11)?;
    let retired: Option<i64> = row.get(12)?;
    Ok(TerminalBindingRow {
        workspace_key: row.get(0)?,
        binding_id: row.get(1)?,
        manifest_relpath: row.get(2)?,
        manifest_sha256: row.get(3)?,
        entry_sha256: row.get(4)?,
        declared_socket_name: row.get(5)?,
        declared_session_name: row.get(6)?,
        relative_cwd: row.get(7)?,
        expected_harnesses_json: row.get(8)?,
        state: row.get(9)?,
        imported_ms: u64::try_from(imported).unwrap_or(0),
        updated_ms: u64::try_from(updated).unwrap_or(0),
        retired_ms: retired.map(|ms| u64::try_from(ms).unwrap_or(0)),
    })
}

fn validate_sha256_hex(what: &str, value: &str) -> Result<(), StoreError> {
    if !is_sha256_hex(value) {
        return Err(StoreError::InvalidInput(format!(
            "{what} is not 64 lowercase hex chars"
        )));
    }
    Ok(())
}

fn validate_manifest_relpath(relpath: &str) -> Result<(), StoreError> {
    if relpath.is_empty()
        || relpath.len() > MAX_MANIFEST_RELPATH
        || relpath.chars().any(char::is_control)
        || relpath.starts_with('/')
        || relpath
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(StoreError::InvalidInput(format!(
            "manifest relpath must be a normalized workspace-relative path \
             of at most {MAX_MANIFEST_RELPATH} bytes"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod terminal_manifest_tests {
    use super::*;
    use crate::context::types::{EventKind, Harness, ObservationOrigin};
    use std::sync::atomic::{AtomicU64, Ordering};

    const RUN_1: &str = "01arz3ndektsv4rrffq69g5fc0";
    const OBS_1: &str = "01arz3ndektsv4rrffq69g5fc1";
    const EVT_1: &str = "01arz3ndektsv4rrffq69g5fc2";
    const NATIVE: &str = "6ba7b813-9dad-11d1-80b4-00c04fd430c8";
    const RELPATH: &str = ".vscode/terminals.json";
    const WS: &str = "wsk";

    fn test_dir(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let d = std::env::temp_dir().join(format!(
            "throttle_context_terminals_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&d).expect("create test dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700))
                .expect("chmod test dir");
        }
        d
    }

    fn digest_of(seed: &str) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(seed.as_bytes()))
    }

    fn binding(id: &str, session: &str) -> ValidatedBinding {
        ValidatedBinding {
            terminal_name: format!("Terminal {id}"),
            binding_id: id.to_string(),
            role: None,
            expected_harnesses: vec![],
            working_directory: Some(".".to_string()),
            socket_name: "default".to_string(),
            session_name: session.to_string(),
            entry_sha256: digest_of(&format!("{id}:{session}")),
            deprecated: false,
        }
    }

    fn digests_for(file_seed: &str, bindings: &[ValidatedBinding]) -> ManifestDigests {
        ManifestDigests {
            manifest_sha256: digest_of(file_seed),
            entries: bindings
                .iter()
                .map(|b| (b.binding_id.clone(), b.entry_sha256.clone()))
                .collect(),
        }
    }

    fn count(store: &ContextStore, sql: &str) -> i64 {
        let guard = store.write.lock();
        guard.query_row(sql, [], |r| r.get(0)).expect("count query")
    }

    #[test]
    fn apply_adds_reapplies_idempotently_and_updates_on_digest_change() {
        let dir = test_dir("apply");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let alpha = binding("alpha", "w1");
        let beta = binding("beta", "w2");
        let set = vec![alpha.clone(), beta.clone()];
        let digests = digests_for("m1", &set);

        let report = store
            .apply_terminal_manifest(WS, RELPATH, &digests, &set, 2_000)
            .expect("first apply");
        assert_eq!(report.added, vec!["alpha", "beta"]);
        assert!(report.updated.is_empty() && report.restored.is_empty());
        assert!(report.retired.is_empty() && report.conflicts.is_empty());
        assert!(!report.is_noop());

        // Idempotent re-apply: same digests, zero changes reported.
        let report = store
            .apply_terminal_manifest(WS, RELPATH, &digests, &set, 3_000)
            .expect("re-apply");
        assert!(report.is_noop(), "re-apply must be a no-op: {report:?}");
        assert_eq!(report.unchanged, vec!["alpha", "beta"]);
        let rows = store.terminal_bindings(WS).expect("rows");
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r.updated_ms == 2_000), "{rows:?}");

        // A changed entry digest updates exactly that binding.
        let beta2 = binding("beta", "w3");
        let set2 = vec![alpha.clone(), beta2.clone()];
        let digests2 = digests_for("m2", &set2);
        let report = store
            .apply_terminal_manifest(WS, RELPATH, &digests2, &set2, 4_000)
            .expect("update apply");
        assert_eq!(report.updated, vec!["beta"]);
        assert_eq!(report.unchanged, vec!["alpha"]);
        assert!(report.added.is_empty() && report.retired.is_empty());
        let rows = store.terminal_bindings(WS).expect("rows");
        let get = |id: &str| {
            rows.iter()
                .find(|r| r.binding_id == id)
                .unwrap_or_else(|| panic!("row {id}"))
        };
        assert_eq!(get("beta").declared_session_name, "w3");
        assert_eq!(get("beta").updated_ms, 4_000);
        assert_eq!(get("beta").entry_sha256, beta2.entry_sha256);
        // Alpha's declared fields did not move, but the whole-file digest
        // silently refreshed without touching updated_ms.
        assert_eq!(get("alpha").updated_ms, 2_000);
        assert_eq!(get("alpha").manifest_sha256, digests2.manifest_sha256);
        assert_eq!(get("alpha").imported_ms, 2_000);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn retire_tombstones_and_keeps_session_history() {
        let dir = test_dir("retire");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let alpha = binding("alpha", "w1");
        let set = vec![alpha.clone()];
        store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m1", &set), &set, 2_000)
            .expect("apply");

        // Bind a session to the terminal so retirement has history to keep.
        let mut state = 7u64;
        let mut rng = move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state >> 32) as u8;
            }
        };
        let session = store
            .observe_native(
                &NativeObservation {
                    event_id: EVT_1.to_string(),
                    harness: Harness::Claude,
                    native_id: NATIVE.to_string(),
                    event_kind: EventKind::Startup,
                    origin: ObservationOrigin::Launcher,
                    cwd: None,
                    client_version: None,
                    observed_ms: 111,
                    metadata_json: None,
                },
                2_100,
                &mut rng,
            )
            .expect("mint session");
        store
            .record_tmux_observation(
                &TmuxObservationRow {
                    observation_id: OBS_1.to_string(),
                    host_instance_id: "host-a".to_string(),
                    uid: 1000,
                    socket_name: "default".to_string(),
                    server_generation: "default:41213".to_string(),
                    tmux_session_id: "$1".to_string(),
                    tmux_session_name: "w1".to_string(),
                    tmux_window_id: "@1".to_string(),
                    tmux_window_index: 0,
                    tmux_pane_id: "%1".to_string(),
                    tmux_pane_index: 0,
                    pane_tty: None,
                    pane_pid: None,
                    observed_ms: 2_200,
                    metadata_json: None,
                },
                2_200,
            )
            .expect("record pane");
        store
            .link_session_pane(
                &session.session_ulid,
                OBS_1,
                Some(WS),
                Some("alpha"),
                "launcher",
                2_300,
            )
            .expect("link");

        // The manifest drops the binding: retire, tombstone, keep history.
        let report = store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m2", &[]), &[], 5_000)
            .expect("retiring apply");
        assert_eq!(report.retired, vec!["alpha"]);
        let rows = store.terminal_bindings(WS).expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].state, "retired");
        assert_eq!(rows[0].retired_ms, Some(5_000));
        let (tomb_digest, tomb_ms): (String, i64) = {
            let guard = store.write.lock();
            guard
                .query_row(
                    "SELECT entry_sha256, retired_ms FROM terminal_binding_tombstones \
                     WHERE workspace_key = ?1 AND binding_id = 'alpha'",
                    [WS],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .expect("tombstone row")
        };
        assert_eq!(tomb_digest, alpha.entry_sha256);
        assert_eq!(tomb_ms, 5_000);
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM session_terminal_links"),
            1,
            "retirement must keep session links"
        );
        assert_eq!(count(&store, "SELECT COUNT(*) FROM sessions"), 1);

        // Retiring again is a no-op: the row is already retired.
        let report = store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m2", &[]), &[], 6_000)
            .expect("second retiring apply");
        assert!(report.is_noop(), "{report:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn tombstone_repurpose_refuses_and_identical_digest_restores() {
        let dir = test_dir("tombstone");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let alpha = binding("alpha", "w1");
        let set = vec![alpha.clone()];
        store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m1", &set), &set, 2_000)
            .expect("apply");
        store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m2", &[]), &[], 3_000)
            .expect("retire");

        // Same id, different entry digest: the id never repurposes and the
        // whole transaction refuses before mutating anything.
        let evil = binding("alpha", "w9");
        assert_ne!(evil.entry_sha256, alpha.entry_sha256);
        let evil_set = vec![evil];
        match store.apply_terminal_manifest(
            WS,
            RELPATH,
            &digests_for("m3", &evil_set),
            &evil_set,
            4_000,
        ) {
            Err(StoreError::InvalidInput(msg)) => {
                assert!(msg.contains("alpha"), "{msg}");
                assert!(msg.contains("never repurpose"), "{msg}");
            }
            other => panic!("expected InvalidInput, got {other:?}"),
        }
        let rows = store.terminal_bindings(WS).expect("rows");
        assert_eq!(rows[0].state, "retired");
        assert_eq!(rows[0].entry_sha256, alpha.entry_sha256);
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM terminal_binding_tombstones"),
            1
        );

        // The identical digest restores: reactivated row, tombstone lifted,
        // original import stamp preserved.
        let report = store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m4", &set), &set, 5_000)
            .expect("restore");
        assert_eq!(report.restored, vec!["alpha"]);
        assert!(report.added.is_empty());
        let rows = store.terminal_bindings(WS).expect("rows");
        assert_eq!(rows[0].state, "active");
        assert_eq!(rows[0].retired_ms, None);
        assert_eq!(rows[0].imported_ms, 2_000);
        assert_eq!(rows[0].updated_ms, 5_000);
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM terminal_binding_tombstones"),
            0
        );

        // Tombstone-only restoration (row manually gone, e.g. a repaired
        // store): the identical digest re-inserts as restored.
        store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m5", &[]), &[], 6_000)
            .expect("re-retire");
        {
            let guard = store.write.lock();
            guard
                .execute(
                    "DELETE FROM workspace_terminal_bindings \
                     WHERE workspace_key = ?1 AND binding_id = 'alpha'",
                    [WS],
                )
                .expect("drop row");
        }
        let report = store
            .apply_terminal_manifest(WS, RELPATH, &digests_for("m6", &set), &set, 7_000)
            .expect("tombstone-only restore");
        assert_eq!(report.restored, vec!["alpha"]);
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM terminal_binding_tombstones"),
            0
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn digest_map_and_binding_set_must_agree() {
        let dir = test_dir("digests");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let alpha = binding("alpha", "w1");
        let set = vec![alpha.clone()];

        let mut wrong = digests_for("m1", &set);
        wrong
            .entries
            .insert("alpha".to_string(), digest_of("other"));
        let mut missing = digests_for("m1", &set);
        missing.entries.clear();
        missing
            .entries
            .insert("ghost".to_string(), digest_of("ghost"));
        let mut extra = digests_for("m1", &set);
        extra
            .entries
            .insert("ghost".to_string(), digest_of("ghost"));
        for digests in [wrong, missing, extra] {
            assert!(
                matches!(
                    store.apply_terminal_manifest(WS, RELPATH, &digests, &set, 2_000),
                    Err(StoreError::InvalidInput(_))
                ),
                "accepted {digests:?}"
            );
        }
        // Duplicate ids in the apply set refuse.
        let dup = vec![alpha.clone(), alpha.clone()];
        let mut dup_digests = digests_for("m1", &set);
        dup_digests
            .entries
            .insert("padding".to_string(), digest_of("padding"));
        assert!(matches!(
            store.apply_terminal_manifest(WS, RELPATH, &dup_digests, &dup, 2_000),
            Err(StoreError::InvalidInput(_))
        ));
        // A non-normalized relpath refuses.
        assert!(matches!(
            store.apply_terminal_manifest(
                "wsk",
                "/etc/terminals.json",
                &digests_for("m1", &set),
                &set,
                2_000
            ),
            Err(StoreError::InvalidInput(_))
        ));
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM workspace_terminal_bindings"),
            0,
            "refusals must leave no rows"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn import_runs_record_start_completion_and_refuse_drift() {
        let dir = test_dir("runs");
        let store = ContextStore::open(&dir, 1_000).expect("open");
        let started = ImportRunRecord {
            import_id: RUN_1.to_string(),
            workspace_key: WS.to_string(),
            manifest_sha256: digest_of("m1"),
            composite_receipt_path: "/state/receipts/run.json".to_string(),
            started_ms: 2_000,
            completed_ms: None,
            state: ImportRunState::Started,
            error_code: None,
        };
        store.record_import_run(&started).expect("start");
        store.record_import_run(&started).expect("redelivery");
        assert_eq!(
            count(&store, "SELECT COUNT(*) FROM workspace_import_runs"),
            1
        );

        let completed = ImportRunRecord {
            completed_ms: Some(3_000),
            state: ImportRunState::Completed,
            ..started.clone()
        };
        store.record_import_run(&completed).expect("complete");
        let (state, completed_ms, error): (String, Option<i64>, Option<String>) = {
            let guard = store.write.lock();
            guard
                .query_row(
                    "SELECT state, completed_ms, error_code FROM workspace_import_runs \
                     WHERE import_id = ?1",
                    [RUN_1],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .expect("run row")
        };
        assert_eq!(state, "completed");
        assert_eq!(completed_ms, Some(3_000));
        assert_eq!(error, None);

        // A terminal state never regresses, and identity fields never drift.
        assert!(matches!(
            store.record_import_run(&started),
            Err(StoreError::InvalidInput(_))
        ));
        let drifted = ImportRunRecord {
            manifest_sha256: digest_of("m2"),
            ..completed.clone()
        };
        assert!(matches!(
            store.record_import_run(&drifted),
            Err(StoreError::InvalidInput(_))
        ));

        // Shape refusals: started-with-completion, failed-without-code, and a
        // malformed import id.
        let bad_started = ImportRunRecord {
            completed_ms: Some(9_000),
            ..started.clone()
        };
        let bad_failed = ImportRunRecord {
            state: ImportRunState::Failed,
            completed_ms: Some(9_000),
            error_code: None,
            ..started.clone()
        };
        let bad_id = ImportRunRecord {
            import_id: "not-a-ulid".to_string(),
            ..started.clone()
        };
        for bad in [bad_started, bad_failed, bad_id] {
            assert!(
                matches!(
                    store.record_import_run(&bad),
                    Err(StoreError::InvalidInput(_))
                ),
                "accepted {bad:?}"
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
