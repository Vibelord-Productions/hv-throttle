//! Durable dirty-work consumption (0.3.4-B2b / SM1b): the level-triggered
//! keyed work queue ported from the frozen materializer's claim/commit shape
//! (`materializer/mod.rs` `process_claim`, `workqueue.rs`
//! `GlobalWorkTokenBucket`) and re-expressed over the B2a store.
//!
//! The apply transaction PUBLISHES durable work (ordinals, per-key work rows,
//! dirty marks — see [`super::store`]); this module CONSUMES it: one
//! [`run_one`] claims the dirty key with the oldest pending ordinal, folds
//! one bounded page of its events into the keyed reducer state, completes the
//! page, and moves the consumer cursor — all in ONE transaction, so a crash
//! between any two steps leaves the durable queue authoritative and the next
//! process resumes exactly where the last one stopped (losing every wake
//! costs latency, never work — the DEF-537 wake-not-payload idiom).
//!
//! Cost contract: a claim is O(page + affected key), never O(retained
//! history) and never O(backlog). Every hot statement names its index
//! (`INDEXED BY`), and every [`ReduceReceipt`] carries the measured per-
//! statement SQLite VM steps, so the differential harness holds flatness
//! under 10× history growth as a red gate with production-real numbers
//! rather than a fixture-only probe.
//!
//! Clock rule (A11): `now_wall_ms`/`now_mono_ms` are caller inputs; nothing
//! here samples a clock.

use rusqlite::{params, OptionalExtension, StatementStatus};

use super::events::decode_event;
use super::reducers::{KeyedReducerState, ReduceError, KEYED_REDUCER_CONSUMER, REDUCER_EVENT_PAGE};
use super::store::{
    StateEngineStore, CLAIM_DIRTY_STATEMENT, DELETE_WORK_PAGE_STATEMENT,
    LOAD_REDUCER_STATE_STATEMENT, WORK_MIN_REMAINING_STATEMENT, WORK_PAGE_STATEMENT,
};

/// Process-local global limiter for the durable level-triggered queue
/// (ported verbatim from the frozen `workqueue.rs`: capacity 256 units,
/// refilling 8 per monotonic millisecond).
pub const GLOBAL_WORK_BUCKET_CAPACITY: u64 = 256;
pub const GLOBAL_WORK_REFILL_PER_MS: u64 = 8;

#[derive(Clone, Debug)]
pub struct GlobalWorkTokenBucket {
    tokens: u64,
    last_mono_ms: u64,
}

impl GlobalWorkTokenBucket {
    pub fn new(now_mono_ms: u64) -> Self {
        Self {
            tokens: GLOBAL_WORK_BUCKET_CAPACITY,
            last_mono_ms: now_mono_ms,
        }
    }

    /// Take one work token, refilling from monotonic elapsed time first.
    pub fn take(&mut self, now_mono_ms: u64) -> bool {
        if now_mono_ms > self.last_mono_ms {
            let elapsed = now_mono_ms - self.last_mono_ms;
            self.tokens = self
                .tokens
                .saturating_add(elapsed.saturating_mul(GLOBAL_WORK_REFILL_PER_MS))
                .min(GLOBAL_WORK_BUCKET_CAPACITY);
            self.last_mono_ms = now_mono_ms;
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }

    pub fn tokens(&self) -> u64 {
        self.tokens
    }
}

/// The typed failure surface of one reducer page transaction.
#[derive(Debug)]
pub enum DirtyWorkError {
    Reduce(ReduceError),
    /// A durable queue/state row failed its own shape contract.
    Corrupt(&'static str),
    Storage(rusqlite::Error),
}

impl std::fmt::Display for DirtyWorkError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Reduce(error) => write!(formatter, "keyed reduce failure: {error}"),
            Self::Corrupt(what) => {
                write!(
                    formatter,
                    "durable dirty-work row failed its contract: {what}"
                )
            }
            Self::Storage(error) => write!(formatter, "dirty-work store failure: {error}"),
        }
    }
}

impl std::error::Error for DirtyWorkError {}

impl From<rusqlite::Error> for DirtyWorkError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

impl From<ReduceError> for DirtyWorkError {
    fn from(value: ReduceError) -> Self {
        Self::Reduce(value)
    }
}

/// The committed outcome of one claimed page, with production-real SQLite VM
/// step accounting per hot statement (label, vm_steps, fullscan_steps).
#[derive(Clone, Debug)]
pub struct ReduceReceipt {
    pub reducer_kind: String,
    pub canonical_id: String,
    pub events_folded: u64,
    pub through_accepted_ordinal: u64,
    pub remaining_pending: u64,
    pub state_sha256: String,
    pub statement_work: Vec<StatementWork>,
}

impl ReduceReceipt {
    pub fn total_vm_steps(&self) -> i64 {
        self.statement_work
            .iter()
            .map(|work| i64::from(work.vm_steps))
            .sum()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct StatementWork {
    pub label: &'static str,
    pub vm_steps: i32,
    pub fullscan_steps: i32,
}

/// One durable `engine_reducer_states` row as loaded: (algorithm_version,
/// through_accepted_ordinal, through_cursor, applied_event_count,
/// last_input_sha256, state_sha256, state_bytes).
type StoredStateRow = (i64, i64, i64, i64, String, String, Vec<u8>);

fn db_u64(value: i64, what: &'static str) -> Result<u64, DirtyWorkError> {
    u64::try_from(value).map_err(|_| DirtyWorkError::Corrupt(what))
}

fn db_i64(value: u64, what: &'static str) -> Result<i64, DirtyWorkError> {
    i64::try_from(value).map_err(|_| DirtyWorkError::Corrupt(what))
}

/// Claim and complete ONE bounded page of keyed work. Returns `Ok(None)` when
/// the durable queue is empty. Everything — claim, state load, page fold,
/// state commit, page completion, dirty-mark move, consumer-cursor MAX-upsert
/// — is one transaction.
pub fn run_one(
    store: &mut StateEngineStore,
    now_wall_ms: u64,
) -> Result<Option<ReduceReceipt>, DirtyWorkError> {
    let conn = store.connection();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut work = Vec::new();

    // 1. Claim the dirty key with the oldest pending ordinal.
    let claimed: Option<(String, String, i64, i64)> = {
        let mut statement = tx.prepare(CLAIM_DIRTY_STATEMENT)?;
        let row = statement
            .query_row([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })
            .optional()?;
        work.push(StatementWork {
            label: "claim-dirty",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        row
    };
    let Some((kind, canonical_id, pending_count, _first_pending)) = claimed else {
        drop(tx);
        return Ok(None);
    };
    let pending_count = db_u64(pending_count, "engine_dirty_keys.pending_count")?;

    // 2. Load the keyed reducer's durable state (frozen decode discipline).
    let stored: Option<StoredStateRow> = {
        let mut statement = tx.prepare(LOAD_REDUCER_STATE_STATEMENT)?;
        let row = statement
            .query_row(params![kind, canonical_id], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                    row.get(6)?,
                ))
            })
            .optional()?;
        work.push(StatementWork {
            label: "load-state",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        row
    };
    let mut state = match &stored {
        None => KeyedReducerState::empty(&kind, &canonical_id),
        Some((
            algorithm_version,
            through_ordinal,
            through_cursor,
            applied_count,
            last_input,
            stored_sha,
            bytes,
        )) => {
            let stored_sha_expected = sha256_hex(bytes);
            if *stored_sha != stored_sha_expected {
                return Err(DirtyWorkError::Reduce(ReduceError::StateIdentity));
            }
            let algorithm_version = u32::try_from(*algorithm_version)
                .map_err(|_| DirtyWorkError::Corrupt("engine_reducer_states.algorithm_version"))?;
            KeyedReducerState::decode(
                &kind,
                &canonical_id,
                algorithm_version,
                db_u64(
                    *through_ordinal,
                    "engine_reducer_states.through_accepted_ordinal",
                )?,
                db_u64(*through_cursor, "engine_reducer_states.through_cursor")?,
                db_u64(*applied_count, "engine_reducer_states.applied_event_count")?,
                last_input,
                bytes,
            )?
        }
    };

    // 3. One bounded page of this key's work, oldest ordinal first.
    let page: Vec<(i64, i64)> = {
        let mut statement = tx.prepare(WORK_PAGE_STATEMENT)?;
        let rows = statement
            .query_map(
                params![kind, canonical_id, REDUCER_EVENT_PAGE as i64],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        work.push(StatementWork {
            label: "load-page",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        rows
    };
    if page.is_empty() {
        // A dirty mark with no work rows violates the publication contract.
        return Err(DirtyWorkError::Corrupt("dirty mark without work rows"));
    }

    // 4. Fold each event (rowid lookup per cursor is O(1)).
    let mut folded = 0u64;
    let mut last_ordinal = 0u64;
    {
        let mut event_statement =
            tx.prepare("SELECT event_bytes FROM engine_events WHERE cursor = ?1")?;
        for (ordinal, cursor) in &page {
            let bytes: Vec<u8> = event_statement.query_row(params![cursor], |row| row.get(0))?;
            let event = decode_event(&bytes).map_err(|_| ReduceError::Decode)?;
            let ordinal = db_u64(*ordinal, "engine_key_work.accepted_ordinal")?;
            let cursor = db_u64(*cursor, "engine_key_work.cursor")?;
            state.apply(ordinal, cursor, &event)?;
            folded += 1;
            last_ordinal = ordinal;
        }
        work.push(StatementWork {
            label: "load-events",
            vm_steps: event_statement.get_status(StatementStatus::VmStep),
            fullscan_steps: event_statement.get_status(StatementStatus::FullscanStep),
        });
    }

    // 5. Commit the folded state.
    let state_bytes = state.encode()?;
    let state_sha256 = sha256_hex(&state_bytes);
    {
        let mut statement = tx.prepare(
            "INSERT INTO engine_reducer_states(
                 reducer_kind, canonical_id, algorithm_version,
                 through_accepted_ordinal, through_cursor, applied_event_count,
                 last_input_sha256, state_sha256, state_bytes, updated_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
             ON CONFLICT(reducer_kind, canonical_id) DO UPDATE SET
                 algorithm_version = excluded.algorithm_version,
                 through_accepted_ordinal = excluded.through_accepted_ordinal,
                 through_cursor = excluded.through_cursor,
                 applied_event_count = excluded.applied_event_count,
                 last_input_sha256 = excluded.last_input_sha256,
                 state_sha256 = excluded.state_sha256,
                 state_bytes = excluded.state_bytes,
                 updated_ms = excluded.updated_ms",
        )?;
        statement.execute(params![
            kind,
            canonical_id,
            i64::from(state.algorithm_version),
            db_i64(state.through_accepted_ordinal, "through_accepted_ordinal")?,
            db_i64(state.through_cursor, "through_cursor")?,
            db_i64(state.input_event_count, "applied_event_count")?,
            state.last_input_sha256,
            state_sha256,
            state_bytes,
            db_i64(now_wall_ms, "updated_ms")?,
        ])?;
        work.push(StatementWork {
            label: "commit-state",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
    }

    // 6. Complete the consumed page.
    {
        let mut statement = tx.prepare(DELETE_WORK_PAGE_STATEMENT)?;
        statement.execute(params![
            kind,
            canonical_id,
            db_i64(last_ordinal, "ordinal")?
        ])?;
        work.push(StatementWork {
            label: "delete-work",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
    }

    // 7. Move or clear the dirty mark (O(1) index-head remaining lookup —
    //    pending_count is tracked arithmetically, never recounted).
    let remaining_pending = pending_count.saturating_sub(folded);
    {
        let mut statement = tx.prepare(WORK_MIN_REMAINING_STATEMENT)?;
        let next_pending: Option<i64> = statement
            .query_row(params![kind, canonical_id], |row| row.get(0))
            .optional()?;
        work.push(StatementWork {
            label: "next-remaining",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        match next_pending {
            None => {
                if remaining_pending != 0 {
                    return Err(DirtyWorkError::Corrupt(
                        "dirty pending_count disagrees with empty work queue",
                    ));
                }
                tx.execute(
                    "DELETE FROM engine_dirty_keys INDEXED BY idx_engine_dirty_keys_identity
                      WHERE reducer_kind = ?1 AND canonical_id = ?2",
                    params![kind, canonical_id],
                )?;
            }
            Some(next_first) => {
                if remaining_pending == 0 {
                    return Err(DirtyWorkError::Corrupt(
                        "dirty pending_count disagrees with remaining work rows",
                    ));
                }
                tx.execute(
                    "UPDATE engine_dirty_keys INDEXED BY idx_engine_dirty_keys_identity
                        SET pending_count = ?3, first_pending_ordinal = ?4
                      WHERE reducer_kind = ?1 AND canonical_id = ?2",
                    params![
                        kind,
                        canonical_id,
                        db_i64(remaining_pending, "pending_count")?,
                        next_first
                    ],
                )?;
            }
        }
    }

    // 8. Consumer cursor: durable monotonic MAX-upsert (DEF-537 idiom).
    tx.execute(
        "INSERT INTO engine_consumer_cursors(consumer, applied_through_ordinal)
         VALUES (?1, ?2)
         ON CONFLICT(consumer) DO UPDATE SET
             applied_through_ordinal =
                 MAX(applied_through_ordinal, excluded.applied_through_ordinal)",
        params![KEYED_REDUCER_CONSUMER, db_i64(last_ordinal, "ordinal")?],
    )?;

    tx.commit()?;
    Ok(Some(ReduceReceipt {
        reducer_kind: kind,
        canonical_id,
        events_folded: folded,
        through_accepted_ordinal: last_ordinal,
        remaining_pending,
        state_sha256,
        statement_work: work,
    }))
}

/// The committed outcome of one bounded drain turn.
#[derive(Clone, Debug, Default)]
pub struct DrainReceipt {
    pub pages_completed: u64,
    pub events_folded: u64,
    /// `true` when the turn stopped because the token bucket ran dry rather
    /// than because the durable queue emptied.
    pub throttled: bool,
}

/// Drain the durable queue under the global token bucket: one token per
/// completed page, stopping on an empty queue or an empty bucket. Clocks are
/// caller inputs.
pub fn drain(
    store: &mut StateEngineStore,
    bucket: &mut GlobalWorkTokenBucket,
    now_mono_ms: u64,
    now_wall_ms: u64,
) -> Result<DrainReceipt, DirtyWorkError> {
    let mut receipt = DrainReceipt::default();
    loop {
        if !bucket.take(now_mono_ms) {
            receipt.throttled = true;
            return Ok(receipt);
        }
        match run_one(store, now_wall_ms)? {
            None => return Ok(receipt),
            Some(page) => {
                receipt.pages_completed += 1;
                receipt.events_folded += page.events_folded;
            }
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    use std::fmt::Write as _;
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_bucket_depletes_and_refills_from_monotonic_time() {
        let mut bucket = GlobalWorkTokenBucket::new(1_000);
        for _ in 0..GLOBAL_WORK_BUCKET_CAPACITY {
            assert!(bucket.take(1_000));
        }
        assert!(
            !bucket.take(1_000),
            "empty bucket refuses at the same instant"
        );
        // 4 ms elapsed refills 4 * 8 = 32 tokens, capped at capacity.
        assert!(bucket.take(1_004));
        assert_eq!(bucket.tokens(), 31);
        // A large gap refills only to capacity.
        assert!(bucket.take(1_000_000));
        assert_eq!(bucket.tokens(), GLOBAL_WORK_BUCKET_CAPACITY - 1);
        // Monotonic regression never mints tokens.
        let before = bucket.tokens();
        assert!(bucket.take(999));
        assert_eq!(bucket.tokens(), before - 1);
    }
}
