//! Reasoning custody: the opaque reasoning blocks Throttle holds for the
//! native route (`hv.inference/1`; BEY-7522 wave 1 PR 3, plan decision 6,
//! Rocket! sketch revision 4).
//!
//! The engine never holds provider reasoning bytes (PRD RKT-CM-6). When the
//! native route streams a thinking block (thinking text with its signature,
//! or a redacted block), it stores the block's bytes here and reports only a
//! `block_ref` (`InferenceEvent::OpaqueReasoning`). A later request presents
//! the reference as a reasoning part, and [`ReasoningCustody::lookup`] returns
//! the stored bytes only when **every** key matches what produced the block:
//! the served model, the engine kind, the reasoning scope, the authenticated
//! principal and the custody session ([`CustodyKey`]). Custody records a
//! SHA-256 digest beside the exact bytes at write time and recomputes it at
//! read time. A missing, expired, or mismatched-key block answers `None`, while
//! a digest mismatch returns a typed error that the validator turns into
//! `reasoning_block_unavailable` with the cause `custody_digest_mismatch`.
//!
//! # Store
//!
//! One SQLite file, `reasoning-custody.sqlite`, under the daemon's store root
//! (for `hv-inferenced` in Just me, `$HYPER_HOME/state/throttle`), mode
//! `0600`. It is deliberately not a table of the actuator's state engine:
//! the engine store is the actuator's fail-closed decision store (its open
//! probes refuse the whole engine on a missing index), and a custody failure
//! must never degrade routing. The table follows the metadata-plus-bytes
//! adoption shape of the engine's lane-bus custody tables: one row per block,
//! keyed by `block_ref`, with the match keys, the size, the creation time, the
//! bytes, and their digest. The schema version is SQLite's `user_version` (2); a newer
//! on-disk version refuses to open. Data-model row: `hv-inference`'s
//! `reasoning_blocks` (`docs/architecture/data-model/hv-inference.md`).
//!
//! # Retention
//!
//! Three settings bound the store ([`CustodyLimits`]):
//! `inference.reasoning_block_retention` (seconds, default 604800 = 168 h),
//! `inference.reasoning_block_max_bytes` and
//! `inference.reasoning_blocks_max_count`. [`ReasoningCustody::gc`] removes
//! expired rows, then the oldest rows until both bounds hold; it runs after
//! every store, so the store never stays above a bound. A block larger than
//! the byte bound is refused, never stored.

use std::path::Path;
#[cfg(feature = "test-support")]
use std::sync::atomic::{AtomicBool, Ordering};

use hv_contracts::ident::Id;
use hv_contracts::model::Engine;
use hv_sys::crypto_init::crypto_init;
use sha2::{Digest, Sha256};

/// Everything a stored block is keyed by. A lookup matches only when every
/// field is equal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustodyKey {
    /// The model the provider served the block's call with.
    pub served_model: String,
    /// The engine kind that made the call (never an instance or generation).
    pub engine: Engine,
    /// The reasoning scope token (T12) the block is valid in; empty when the
    /// call named none.
    pub scope: String,
    /// The authenticated principal (`local:<uid>` for the Just-me person).
    pub principal: String,
    /// The custody session (`InferenceRequest.session`).
    pub session: String,
}

/// The store's bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CustodyLimits {
    /// How long a block is kept, in milliseconds.
    pub retention_ms: u64,
    /// The most bytes kept across every block.
    pub max_bytes: u64,
    /// The most blocks kept.
    pub max_count: u64,
}

/// What [`ReasoningCustody::gc`] removed.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GcReport {
    /// Rows past their retention.
    pub expired: u64,
    /// Rows removed, oldest first, to bring the store under its bounds.
    pub evicted: u64,
}

/// Why custody refused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyError {
    /// This build or this host has no custody store.
    Unavailable(String),
    /// The store's file is from a newer schema.
    SchemaAhead(u32),
    /// The block is larger than the byte bound.
    TooLarge {
        /// The block's size.
        bytes: u64,
        /// The bound.
        max: u64,
    },
    /// SQLite failed.
    Store(String),
}

/// A custody read found bytes whose digest does not match the digest recorded
/// at write time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CustodyLookupError {
    /// The stored bytes changed after custody recorded them.
    DigestMismatch { block_ref: String },
}

impl std::fmt::Display for CustodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(why) => write!(f, "reasoning custody unavailable: {why}"),
            Self::SchemaAhead(version) => write!(
                f,
                "reasoning custody store is schema {version}, newer than this build's {SCHEMA_VERSION}"
            ),
            Self::TooLarge { bytes, max } => write!(
                f,
                "reasoning block of {bytes} bytes exceeds the custody bound of {max} bytes"
            ),
            Self::Store(why) => write!(f, "reasoning custody store: {why}"),
        }
    }
}

impl std::error::Error for CustodyError {}

/// The custody store's file name under the store root.
pub const FILE_NAME: &str = "reasoning-custody.sqlite";

/// The schema this build writes (`PRAGMA user_version`).
pub const SCHEMA_VERSION: u32 = 2;

/// The prefix of every issued `block_ref`.
pub const BLOCK_REF_PREFIX: &str = "rb_";

fn digest_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(feature = "sqlite")]
const DDL: &str = "
CREATE TABLE IF NOT EXISTS reasoning_blocks (
    block_ref     TEXT PRIMARY KEY NOT NULL,
    served_model  TEXT NOT NULL,
    engine        TEXT NOT NULL,
    scope         TEXT NOT NULL,
    principal     TEXT NOT NULL,
    session       TEXT NOT NULL,
    size          INTEGER NOT NULL,
    created_ms    INTEGER NOT NULL,
    bytes         BLOB NOT NULL,
    bytes_sha256  TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_reasoning_blocks_created
    ON reasoning_blocks (created_ms, block_ref);
";

/// The custody store.
pub struct ReasoningCustody {
    #[cfg(feature = "sqlite")]
    conn: parking_lot::Mutex<rusqlite::Connection>,
    limits: CustodyLimits,
    #[cfg(feature = "test-support")]
    digest_check_enabled: AtomicBool,
}

impl std::fmt::Debug for ReasoningCustody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReasoningCustody")
            .field("limits", &self.limits)
            .finish_non_exhaustive()
    }
}

impl ReasoningCustody {
    /// Open (creating when absent) the store at `path`.
    pub fn open(path: &Path, limits: CustodyLimits) -> Result<Self, CustodyError> {
        #[cfg(feature = "sqlite")]
        {
            sqlite::open(path, limits)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (path, limits);
            Err(CustodyError::Unavailable(
                "this build has no sqlite feature".to_owned(),
            ))
        }
    }

    /// The store's bounds.
    pub fn limits(&self) -> CustodyLimits {
        self.limits
    }

    /// Store `bytes` under `key` at `now_ms` and issue its reference, then
    /// bring the store under its bounds.
    pub fn store(&self, key: &CustodyKey, bytes: &[u8], now_ms: u64) -> Result<Id, CustodyError> {
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if size > self.limits.max_bytes {
            return Err(CustodyError::TooLarge {
                bytes: size,
                max: self.limits.max_bytes,
            });
        }
        let block_ref = issue_block_ref()?;
        #[cfg(feature = "sqlite")]
        {
            let conn = self.conn.lock();
            sqlite::insert(&conn, block_ref.as_str(), key, bytes, size, now_ms)?;
            sqlite::gc(&conn, self.limits, now_ms)?;
            Ok(block_ref)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (key, now_ms, block_ref);
            Err(CustodyError::Unavailable(
                "this build has no sqlite feature".to_owned(),
            ))
        }
    }

    /// The bytes stored under `block_ref`, only when the block is held, is
    /// within retention at `now_ms`, and every field of `key` matches.
    /// A changed byte returns a typed digest mismatch before the bytes leave
    /// custody. A missing, expired, or mismatched-key block returns `None`.
    pub fn lookup(
        &self,
        block_ref: &str,
        key: &CustodyKey,
        now_ms: u64,
    ) -> Result<Option<Vec<u8>>, CustodyLookupError> {
        #[cfg(feature = "sqlite")]
        {
            let conn = self.conn.lock();
            let Some(row) = sqlite::row(&conn, block_ref).ok().flatten() else {
                return Ok(None);
            };
            let fresh = row
                .created_ms
                .checked_add(self.limits.retention_ms)
                .is_none_or(|expires| expires >= now_ms);
            let same_identity = row.key.served_model == key.served_model
                && row.key.engine == key.engine
                && row.key.principal == key.principal
                && row.key.session == key.session;
            let same_scope = key.scope.is_empty() || row.key.scope == key.scope;
            if !fresh || !same_identity || !same_scope {
                return Ok(None);
            }
            #[cfg(feature = "test-support")]
            let digest_check_enabled = self.digest_check_enabled.load(Ordering::Relaxed);
            #[cfg(not(feature = "test-support"))]
            let digest_check_enabled = true;
            if digest_check_enabled && row.bytes_sha256 != digest_hex(&row.bytes) {
                return Err(CustodyLookupError::DigestMismatch {
                    block_ref: block_ref.to_owned(),
                });
            }
            Ok(Some(row.bytes))
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = (block_ref, key, now_ms);
            Ok(None)
        }
    }

    /// Disable or enable the digest check for a test-support sabotage twin.
    #[cfg(feature = "test-support")]
    pub fn set_digest_check_enabled_for_test(&self, enabled: bool) {
        self.digest_check_enabled.store(enabled, Ordering::Relaxed);
    }

    /// Flip one stored byte while leaving its custody digest unchanged.
    #[cfg(all(feature = "sqlite", feature = "test-support"))]
    pub fn flip_stored_byte_for_test(
        &self,
        block_ref: &str,
        offset: usize,
    ) -> Result<(), CustodyError> {
        let conn = self.conn.lock();
        sqlite::flip_byte(&conn, block_ref, offset)
    }

    /// Remove expired rows, then the oldest rows until both bounds hold.
    pub fn gc(&self, now_ms: u64) -> Result<GcReport, CustodyError> {
        #[cfg(feature = "sqlite")]
        {
            let conn = self.conn.lock();
            sqlite::gc(&conn, self.limits, now_ms)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            let _ = now_ms;
            Ok(GcReport::default())
        }
    }

    /// The number of blocks held and their total size.
    pub fn totals(&self) -> Result<(u64, u64), CustodyError> {
        #[cfg(feature = "sqlite")]
        {
            let conn = self.conn.lock();
            sqlite::totals(&conn)
        }
        #[cfg(not(feature = "sqlite"))]
        {
            Ok((0, 0))
        }
    }
}

/// A fresh, unguessable block reference: [`BLOCK_REF_PREFIX`] and 32
/// lowercase hex digits of a random UUID.
fn issue_block_ref() -> Result<Id, CustodyError> {
    let text = format!("{BLOCK_REF_PREFIX}{}", uuid::Uuid::new_v4().simple());
    Id::new(&text).map_err(|error| CustodyError::Store(format!("block_ref bound: {error}")))
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use rusqlite::{params, Connection, OptionalExtension};

    pub(super) struct Row {
        pub key: CustodyKey,
        pub created_ms: u64,
        pub bytes: Vec<u8>,
        pub bytes_sha256: String,
    }

    fn store_error(error: rusqlite::Error) -> CustodyError {
        CustodyError::Store(error.to_string())
    }

    fn to_i64(value: u64) -> i64 {
        i64::try_from(value).unwrap_or(i64::MAX)
    }

    pub(super) fn open(
        path: &Path,
        limits: CustodyLimits,
    ) -> Result<ReasoningCustody, CustodyError> {
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent).map_err(|error| {
                CustodyError::Unavailable(format!("creating {}: {error}", parent.display()))
            })?;
        }
        crypto_init(
            &path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("openssl-modules"),
        )
        .map_err(|error| CustodyError::Unavailable(format!("crypto_init: {error}")))?;
        let conn = Connection::open(path).map_err(store_error)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).map_err(
                |error| {
                    CustodyError::Unavailable(format!("restricting {}: {error}", path.display()))
                },
            )?;
        }
        conn.pragma_update(None, "journal_mode", "wal")
            .map_err(store_error)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(store_error)?;
        let version: u32 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .map_err(store_error)?;
        match version {
            0 => {
                conn.execute_batch(DDL).map_err(store_error)?;
                conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                    .map_err(store_error)?;
            }
            1 => migrate_v1(&conn)?,
            SCHEMA_VERSION => {
                // Idempotent: a store that lost its index regains it.
                conn.execute_batch(DDL).map_err(store_error)?;
            }
            newer => return Err(CustodyError::SchemaAhead(newer)),
        }
        Ok(ReasoningCustody {
            conn: parking_lot::Mutex::new(conn),
            limits,
            #[cfg(feature = "test-support")]
            digest_check_enabled: AtomicBool::new(true),
        })
    }

    fn migrate_v1(conn: &Connection) -> Result<(), CustodyError> {
        conn.execute_batch(
            "BEGIN IMMEDIATE;
             ALTER TABLE reasoning_blocks ADD COLUMN bytes_sha256 TEXT NOT NULL DEFAULT '';",
        )
        .map_err(store_error)?;
        let result = (|| {
            let rows: Vec<(String, Vec<u8>)> = {
                let mut statement = conn
                    .prepare("SELECT block_ref, bytes FROM reasoning_blocks")
                    .map_err(store_error)?;
                let mapped = statement
                    .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
                    .map_err(store_error)?;
                mapped.collect::<Result<_, _>>().map_err(store_error)?
            };
            for (block_ref, bytes) in rows {
                conn.execute(
                    "UPDATE reasoning_blocks SET bytes_sha256 = ?1 WHERE block_ref = ?2",
                    params![digest_hex(&bytes), block_ref],
                )
                .map_err(store_error)?;
            }
            conn.pragma_update(None, "user_version", SCHEMA_VERSION)
                .map_err(store_error)?;
            conn.execute_batch("COMMIT;").map_err(store_error)
        })();
        if result.is_err() {
            let _ = conn.execute_batch("ROLLBACK;");
        }
        result
    }

    pub(super) fn insert(
        conn: &Connection,
        block_ref: &str,
        key: &CustodyKey,
        bytes: &[u8],
        size: u64,
        now_ms: u64,
    ) -> Result<(), CustodyError> {
        conn.execute(
            "INSERT INTO reasoning_blocks
                 (block_ref, served_model, engine, scope, principal, session, size, created_ms, bytes, bytes_sha256)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            params![
                block_ref,
                key.served_model,
                hv_contracts::model::WireEnum::wire(key.engine),
                key.scope,
                key.principal,
                key.session,
                to_i64(size),
                to_i64(now_ms),
                bytes,
                digest_hex(bytes),
            ],
        )
        .map_err(store_error)?;
        Ok(())
    }

    pub(super) fn row(conn: &Connection, block_ref: &str) -> Result<Option<Row>, CustodyError> {
        conn.query_row(
            "SELECT served_model, engine, scope, principal, session, created_ms, bytes, bytes_sha256
               FROM reasoning_blocks WHERE block_ref = ?1",
            params![block_ref],
            |row| {
                let engine: String = row.get(1)?;
                let created: i64 = row.get(5)?;
                Ok((
                    row.get::<_, String>(0)?,
                    engine,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    created,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, String>(7)?,
                ))
            },
        )
        .optional()
        .map_err(store_error)
        .map(|found| {
            found.and_then(
                |(served_model, engine, scope, principal, session, created, bytes, bytes_sha256)| {
                    // An engine spelling this build does not know cannot
                    // match any request: treat the row as absent.
                    let engine = <Engine as hv_contracts::model::WireEnum>::from_wire(&engine)?;
                    Some(Row {
                        key: CustodyKey {
                            served_model,
                            engine,
                            scope,
                            principal,
                            session,
                        },
                        created_ms: u64::try_from(created).unwrap_or(0),
                        bytes,
                        bytes_sha256,
                    })
                },
            )
        })
    }

    #[cfg(feature = "test-support")]
    pub(super) fn flip_byte(
        conn: &Connection,
        block_ref: &str,
        offset: usize,
    ) -> Result<(), CustodyError> {
        let mut bytes: Vec<u8> = conn
            .query_row(
                "SELECT bytes FROM reasoning_blocks WHERE block_ref = ?1",
                params![block_ref],
                |row| row.get(0),
            )
            .map_err(store_error)?;
        let Some(byte) = bytes.get_mut(offset) else {
            return Err(CustodyError::Store(format!(
                "test byte offset {offset} is outside custody block `{block_ref}`"
            )));
        };
        *byte ^= 1;
        conn.execute(
            "UPDATE reasoning_blocks SET bytes = ?1 WHERE block_ref = ?2",
            params![bytes, block_ref],
        )
        .map_err(store_error)?;
        Ok(())
    }

    pub(super) fn totals(conn: &Connection) -> Result<(u64, u64), CustodyError> {
        conn.query_row(
            "SELECT COUNT(*), COALESCE(SUM(size), 0) FROM reasoning_blocks",
            [],
            |row| {
                let count: i64 = row.get(0)?;
                let bytes: i64 = row.get(1)?;
                Ok((
                    u64::try_from(count).unwrap_or(0),
                    u64::try_from(bytes).unwrap_or(0),
                ))
            },
        )
        .map_err(store_error)
    }

    pub(super) fn gc(
        conn: &Connection,
        limits: CustodyLimits,
        now_ms: u64,
    ) -> Result<GcReport, CustodyError> {
        let cutoff = now_ms.saturating_sub(limits.retention_ms);
        let expired = conn
            .execute(
                "DELETE FROM reasoning_blocks WHERE created_ms < ?1",
                params![to_i64(cutoff)],
            )
            .map_err(store_error)?;
        let mut report = GcReport {
            expired: u64::try_from(expired).unwrap_or(u64::MAX),
            evicted: 0,
        };
        let (mut count, mut bytes) = totals(conn)?;
        while count > limits.max_count || bytes > limits.max_bytes {
            let oldest: Option<(String, i64)> = conn
                .query_row(
                    "SELECT block_ref, size FROM reasoning_blocks
                      ORDER BY created_ms, block_ref LIMIT 1",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
                .map_err(store_error)?;
            let Some((block_ref, size)) = oldest else {
                break;
            };
            conn.execute(
                "DELETE FROM reasoning_blocks WHERE block_ref = ?1",
                params![block_ref],
            )
            .map_err(store_error)?;
            report.evicted += 1;
            count = count.saturating_sub(1);
            bytes = bytes.saturating_sub(u64::try_from(size).unwrap_or(0));
        }
        Ok(report)
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod tests {
    use super::*;

    const HOUR_MS: u64 = 3_600_000;

    fn key() -> CustodyKey {
        CustodyKey {
            served_model: "claude-opus-4-8".to_owned(),
            engine: Engine::Native,
            scope: "rs-1".to_owned(),
            principal: "local:1000".to_owned(),
            session: "rk_session_1".to_owned(),
        }
    }

    fn limits() -> CustodyLimits {
        CustodyLimits {
            retention_ms: 168 * HOUR_MS,
            max_bytes: 1024,
            max_count: 3,
        }
    }

    fn open(dir: &tempfile::TempDir, limits: CustodyLimits) -> ReasoningCustody {
        ReasoningCustody::open(&dir.path().join("state").join(FILE_NAME), limits).unwrap()
    }

    const BLOCK: &[u8] = br#"{"signature":"c2ln","thinking":"plan","type":"thinking"}"#;

    #[test]
    fn reasoning_custody_round_trips_bytes_by_reference() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, limits());
        let block_ref = custody.store(&key(), BLOCK, 1_000).unwrap();
        assert!(block_ref.as_str().starts_with(BLOCK_REF_PREFIX));
        assert_eq!(block_ref.as_str().len(), BLOCK_REF_PREFIX.len() + 32);
        assert_eq!(
            custody
                .lookup(block_ref.as_str(), &key(), 2_000)
                .unwrap()
                .as_deref(),
            Some(BLOCK)
        );
        // Two stores issue two references.
        let other = custody.store(&key(), BLOCK, 1_001).unwrap();
        assert_ne!(other, block_ref);
    }

    #[test]
    fn reasoning_custody_match_rule_refuses_every_mismatch_alike() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, limits());
        let block_ref = custody.store(&key(), BLOCK, 1_000).unwrap();
        let mismatches = [
            CustodyKey {
                served_model: "claude-sonnet-4-6".to_owned(),
                ..key()
            },
            CustodyKey {
                engine: Engine::ClaudeCode,
                ..key()
            },
            CustodyKey {
                scope: "rs-2".to_owned(),
                ..key()
            },
            CustodyKey {
                principal: "local:1001".to_owned(),
                ..key()
            },
            CustodyKey {
                session: "rk_session_2".to_owned(),
                ..key()
            },
        ];
        for mismatch in &mismatches {
            assert_eq!(
                custody.lookup(block_ref.as_str(), mismatch, 2_000).unwrap(),
                None,
                "{mismatch:?}"
            );
        }
        // An unknown reference answers exactly as a mismatch does.
        assert_eq!(custody.lookup("rb_unknown", &key(), 2_000).unwrap(), None);
        // The matching key still replays: a refusal deletes nothing.
        assert!(custody
            .lookup(block_ref.as_str(), &key(), 2_000)
            .unwrap()
            .is_some());
    }

    #[cfg(feature = "test-support")]
    #[test]
    fn reasoning_custody_refuses_bytes_that_drift_after_write() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, limits());
        let block_ref = custody.store(&key(), BLOCK, 1_000).unwrap();
        custody
            .flip_stored_byte_for_test(block_ref.as_str(), 0)
            .unwrap();
        assert_eq!(
            custody.lookup(block_ref.as_str(), &key(), 2_000),
            Err(CustodyLookupError::DigestMismatch {
                block_ref: block_ref.as_str().to_owned()
            })
        );
    }

    #[test]
    fn reasoning_custody_expires_by_retention() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, limits());
        let block_ref = custody.store(&key(), BLOCK, 1_000).unwrap();
        let expiry = 1_000 + 168 * HOUR_MS;
        assert!(custody
            .lookup(block_ref.as_str(), &key(), expiry)
            .unwrap()
            .is_some());
        assert_eq!(
            custody
                .lookup(block_ref.as_str(), &key(), expiry + 1)
                .unwrap(),
            None
        );
        let report = custody.gc(expiry + 1).unwrap();
        assert_eq!(report.expired, 1);
        assert_eq!(custody.totals().unwrap(), (0, 0));
    }

    #[test]
    fn reasoning_custody_gc_keeps_count_and_bytes_bounds() {
        let dir = tempfile::tempdir().unwrap();
        let custody = open(&dir, limits());
        let first = custody.store(&key(), BLOCK, 1).unwrap();
        for at in 2..=4 {
            custody.store(&key(), BLOCK, at).unwrap();
        }
        // Count bound 3: the oldest went.
        assert_eq!(custody.totals().unwrap().0, 3);
        assert_eq!(custody.lookup(first.as_str(), &key(), 10).unwrap(), None);
        // Bytes bound 1024: a 600-byte block pushes the older ones out.
        let big = [b'x'; 600];
        let big_ref = custody.store(&key(), &big, 5).unwrap();
        let (count, bytes) = custody.totals().unwrap();
        assert!(bytes <= 1024, "{bytes}");
        assert!(count <= 3);
        assert_eq!(
            custody
                .lookup(big_ref.as_str(), &key(), 10)
                .unwrap()
                .map(|b| b.len()),
            Some(600)
        );
        // A block over the byte bound is refused, never stored.
        let refused = custody.store(&key(), &[b'y'; 2048], 6).unwrap_err();
        assert_eq!(
            refused,
            CustodyError::TooLarge {
                bytes: 2048,
                max: 1024
            }
        );
    }

    #[test]
    fn reasoning_custody_store_is_owner_only_and_refuses_a_newer_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(FILE_NAME);
        let custody = ReasoningCustody::open(&path, limits()).unwrap();
        drop(custody);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Reopen at the same version: fine, and data survives.
        let custody = ReasoningCustody::open(&path, limits()).unwrap();
        let block_ref = custody.store(&key(), BLOCK, 1).unwrap();
        drop(custody);
        let custody = ReasoningCustody::open(&path, limits()).unwrap();
        assert!(custody
            .lookup(block_ref.as_str(), &key(), 2)
            .unwrap()
            .is_some());
        drop(custody);
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", SCHEMA_VERSION + 1)
            .unwrap();
        drop(conn);
        assert_eq!(
            ReasoningCustody::open(&path, limits()).unwrap_err(),
            CustodyError::SchemaAhead(SCHEMA_VERSION + 1)
        );
    }
}
