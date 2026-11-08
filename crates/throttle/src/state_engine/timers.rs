//! Durable semantic timers and engine retention (0.3.4-B2c / SM1c), ported
//! from the frozen `feat/reconciler-phase2-build @ 8783b61f` timer mechanisms
//! (`materializer/timers.rs` `for_event`/`spec`/`apply` shapes and the ledger
//! `semantic_timers` due-claim discipline) and re-expressed over the landed
//! B2a/B2b engine.
//!
//! **Timers.** Deferred actuator work is a durable row, never a scan:
//! [`for_event`] derives exact wall-clock semantic timers from accepted
//! events (`window-reset` from a provider-declared reset boundary,
//! `cooldown-expiry` from a benched model family, `retry-eligibility` from an
//! account-wide bench), [`arm_in_transaction`] arms them ATOMICALLY with the
//! event's acceptance or promotion (idempotent per semantic identity — a
//! re-declared boundary dedupes onto its existing row), and [`fire_one`]
//! claims the earliest due timer through the named partial index and emits
//! the corresponding write-once `window-roll`/`cooldown-expiry` engine event
//! in the SAME transaction as the pending→fired transition. Fire-once is
//! structural: a crash before commit leaves the timer pending and the
//! uncommitted event rolled back; after commit the state is no longer
//! `pending` and the emitted event is write-once. The frozen branch's direct
//! reducer-state mutation on fire is deliberately re-expressed as event
//! emission so reducer state stays a pure fold of the journal (the B2b
//! byte-identity gate keeps holding); a fired `window-reset` therefore
//! RECORDS the boundary (roll counters) without changing any routing
//! decision — the landed `routing_view` already anchors lapsed resets on its
//! clock input. A fired breaker-family timer likewise grants only retry
//! eligibility; it never clears the bench latch ("a timer grants only the
//! right to attempt the governed probe; it never declares the account
//! healthy by itself" — frozen `timers.rs`).
//!
//! **Retention** (in-module per SM1c): [`run_retention`] prunes, in ONE
//! transaction, (a) the CONSUMED accepted-event prefix — at or below every
//! required consumer cursor AND below the minimum unconsumed work ordinal —
//! whose ingest age exceeds the caller's horizon, together with each pruned
//! event's affected-key rows and apply receipt, (b) FIRED timers by age, and
//! (c) CLOSED gap rows by age, then advances the single-slot
//! `engine_retention` watermark receipt in that same transaction. Cost is
//! O(deleted rows + their affected keys), never O(retained history): every
//! victim is found through a named index walked from the durable watermark.
//! Because acceptance ordinals are dense and pruning is prefix-only, the
//! invariant `min(remaining accepted ordinal) == pruned_through + 1` is an
//! O(1) consistency oracle — [`verify_retention_consistency`] turns any
//! out-of-band deletion or receipt-without-deletions into a typed
//! [`RetentionError::Inconsistent`], and a run that observes it refuses and
//! retains last-good state (continuity P1.6; the hosted engine surfaces that
//! refusal on the B2d health axis). Quarantined events, pending timers, open
//! gaps, source watermarks, reducer states, and cursors are never pruned.
//!
//! Clock rule (A11): every `now`/horizon here is a caller input; nothing in
//! this module samples a clock. Hosted since B2e: the `engine-host`
//! maintenance thread (`super::host`) drives `fire_one`/`run_retention`;
//! `dirty::run_one`'s sibling discipline applies — one process-wide writer
//! owns the store.

use rusqlite::{params, Connection, OptionalExtension, StatementStatus, Transaction};
use sha2::{Digest, Sha256};

use super::dirty::StatementWork;
use super::events::{AffectedKey, EngineEvent, EventError};
use super::store::{ApplyError, StateEngineStore};

pub const TIMER_KIND_WINDOW_RESET: &str = "window-reset";
pub const TIMER_KIND_COOLDOWN_EXPIRY: &str = "cooldown-expiry";
pub const TIMER_KIND_RETRY_ELIGIBILITY: &str = "retry-eligibility";

/// Producer role of the events a fired timer emits.
pub const TIMER_EVENT_SOURCE_ROLE: &str = "engine-timer";

/// Durable consumers retention must never prune ahead of.
pub const REQUIRED_RETENTION_CONSUMERS: &[&str] = &[super::reducers::KEYED_REDUCER_CONSUMER];

pub const TIMER_DUE_STATEMENT: &str =
    "SELECT timer_id FROM engine_timers INDEXED BY idx_engine_timers_due
      WHERE state = 'pending' AND due_wall_ms <= ?1
      ORDER BY due_wall_ms, timer_id LIMIT 1";

pub const TIMER_IDENTITY_STATEMENT: &str =
    "SELECT owner_kind, owner_canonical_id, timer_kind, semantic_key, provider, account,
            window_label, family, due_wall_ms, state
       FROM engine_timers INDEXED BY idx_engine_timers_identity
      WHERE timer_id = ?1";

pub const TIMER_FIRE_TRANSITION_STATEMENT: &str =
    "UPDATE engine_timers INDEXED BY idx_engine_timers_identity
        SET state = 'fired', fired_ms = ?2, fired_cursor = ?3
      WHERE timer_id = ?1 AND state = 'pending'";

pub const TIMER_FIRED_PRUNE_STATEMENT: &str =
    "SELECT timer_id FROM engine_timers INDEXED BY idx_engine_timers_fired
      WHERE state = 'fired' AND fired_ms < ?1
      ORDER BY fired_ms, timer_id LIMIT ?2";

pub const TIMER_DELETE_STATEMENT: &str =
    "DELETE FROM engine_timers INDEXED BY idx_engine_timers_identity
      WHERE timer_id = ?1";

pub const GAP_CLOSED_PRUNE_STATEMENT: &str =
    "SELECT gap_id FROM engine_event_gaps INDEXED BY idx_engine_event_gaps_closed
      WHERE state = 'closed' AND closed_ms < ?1
      ORDER BY closed_ms, gap_id LIMIT ?2";

pub const RETENTION_PREFIX_STATEMENT: &str =
    "SELECT cursor, accepted_ordinal, event_id, ingest_wall_ms
       FROM engine_events INDEXED BY idx_engine_events_accepted_ordinal
      WHERE accepted_ordinal IS NOT NULL AND accepted_ordinal >= ?1
      ORDER BY accepted_ordinal LIMIT ?2";

pub const RETENTION_MIN_ACCEPTED_STATEMENT: &str =
    "SELECT accepted_ordinal FROM engine_events INDEXED BY idx_engine_events_accepted_ordinal
      WHERE accepted_ordinal IS NOT NULL
      ORDER BY accepted_ordinal LIMIT 1";

pub const RETENTION_MIN_WORK_STATEMENT: &str =
    "SELECT accepted_ordinal FROM engine_key_work INDEXED BY idx_engine_key_work_ordinal
      ORDER BY accepted_ordinal LIMIT 1";

pub const RETENTION_DELETE_AFFECTED_KEYS_STATEMENT: &str =
    "DELETE FROM engine_affected_keys INDEXED BY idx_engine_affected_keys_cursor
      WHERE cursor = ?1";

pub const RETENTION_DELETE_RECEIPT_STATEMENT: &str =
    "DELETE FROM engine_apply_receipts INDEXED BY idx_engine_apply_receipts_event_id
      WHERE event_id = ?1";

pub const RETENTION_DELETE_EVENT_STATEMENT: &str = "DELETE FROM engine_events WHERE cursor = ?1";

pub const RETENTION_DELETE_GAP_STATEMENT: &str = "DELETE FROM engine_event_gaps WHERE gap_id = ?1";

/// Every DELETE retention executes, one per pruned table. Engine migration
/// 5's `lane_messages` is deliberately absent: its metadata prune is the
/// inbox's own unlatched step (`store::LANE_BUS_PRUNE_DELETE_STATEMENTS`,
/// executed by `LaneMessageStore::expire`), never this latching transaction.
pub const RETENTION_DELETE_STATEMENTS: &[&str] = &[
    RETENTION_DELETE_AFFECTED_KEYS_STATEMENT,
    RETENTION_DELETE_RECEIPT_STATEMENT,
    RETENTION_DELETE_EVENT_STATEMENT,
    TIMER_DELETE_STATEMENT,
    RETENTION_DELETE_GAP_STATEMENT,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimerSpec {
    pub timer_id: String,
    pub owner: AffectedKey,
    pub timer_kind: &'static str,
    pub idempotency_key: String,
    pub semantic_key: String,
    pub provider: String,
    pub account: String,
    pub window: super::events::WindowKind,
    pub family: Option<String>,
    pub due_wall_ms: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingTimer {
    pub timer_id: String,
    pub timer_kind: String,
    pub owner_kind: String,
    pub owner_canonical_id: String,
    pub semantic_key: String,
    pub due_wall_ms: u64,
}

#[derive(Clone, Debug)]
pub struct FiredTimer {
    pub timer_id: String,
    pub timer_kind: String,
    pub owner_kind: String,
    pub owner_canonical_id: String,
    pub due_wall_ms: u64,
    pub fired_event_id: String,
    pub fired_cursor: u64,
    pub statement_work: Vec<StatementWork>,
}

#[derive(Debug)]
pub enum TimerError {
    Apply(ApplyError),
    Event(EventError),
    Corrupt(&'static str),
    Storage(rusqlite::Error),
}

impl std::fmt::Display for TimerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Apply(error) => write!(formatter, "timer event apply failure: {error}"),
            Self::Event(error) => write!(formatter, "invalid fired timer event: {error}"),
            Self::Corrupt(what) => {
                write!(formatter, "durable timer row failed its contract: {what}")
            }
            Self::Storage(error) => write!(formatter, "timer store failure: {error}"),
        }
    }
}

impl std::error::Error for TimerError {}

impl From<rusqlite::Error> for TimerError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

impl From<ApplyError> for TimerError {
    fn from(value: ApplyError) -> Self {
        Self::Apply(value)
    }
}

impl From<EventError> for TimerError {
    fn from(value: EventError) -> Self {
        Self::Event(value)
    }
}

#[derive(Debug)]
pub enum RetentionError {
    InvalidBounds(&'static str),
    /// The durable watermark and the remaining accepted prefix disagree — a
    /// deletion happened outside the retention transaction (or the receipt
    /// advanced without its deletions). Retention refuses and retains
    /// last-good state.
    Inconsistent {
        pruned_through_ordinal: u64,
        acceptance_head: u64,
        min_remaining_accepted: Option<u64>,
    },
    Corrupt(&'static str),
    Storage(rusqlite::Error),
}

impl std::fmt::Display for RetentionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidBounds(what) => write!(formatter, "invalid retention bound: {what}"),
            Self::Inconsistent {
                pruned_through_ordinal,
                acceptance_head,
                min_remaining_accepted,
            } => write!(
                formatter,
                "retention watermark {pruned_through_ordinal} disagrees with the accepted prefix \
                 (head {acceptance_head}, min remaining {min_remaining_accepted:?})"
            ),
            Self::Corrupt(what) => {
                write!(
                    formatter,
                    "durable retention row failed its contract: {what}"
                )
            }
            Self::Storage(error) => write!(formatter, "retention store failure: {error}"),
        }
    }
}

impl std::error::Error for RetentionError {}

impl From<rusqlite::Error> for RetentionError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetentionWatermarks {
    pub pruned_through_ordinal: u64,
    pub acceptance_head: u64,
    pub min_remaining_accepted: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionStop {
    Exhausted,
    Unconsumed,
    InsideWindow,
    Batch,
}

#[derive(Clone, Debug)]
pub struct RetentionReceipt {
    pub events_pruned: u64,
    pub affected_key_rows_pruned: u64,
    pub receipts_pruned: u64,
    pub timers_pruned: u64,
    pub gaps_pruned: u64,
    pub pruned_through_ordinal: u64,
    pub cutoff_wall_ms: u64,
    pub stopped: RetentionStop,
    pub statement_work: Vec<StatementWork>,
}

impl TimerSpec {
    /// Derive one sealed spec. The content-derived `timer_id` binds the owner
    /// key, kind, and idempotency key with length-prefixed fields (the frozen
    /// `spec()` hashing shape, domain-separated).
    #[allow(clippy::too_many_arguments)] // mirrors the durable column set 1:1
    fn derive(
        timer_kind: &'static str,
        owner: AffectedKey,
        semantic_key: String,
        provider: String,
        account: String,
        window: super::events::WindowKind,
        family: Option<String>,
        due_wall_ms: u64,
    ) -> Self {
        let mut digest = Sha256::new();
        digest.update(b"throttle.engine-semantic-timer/v1\0");
        for field in [
            owner.kind.as_bytes(),
            owner.canonical_id.as_bytes(),
            timer_kind.as_bytes(),
            semantic_key.as_bytes(),
        ] {
            digest.update((field.len() as u64).to_be_bytes());
            digest.update(field);
        }
        let bytes = digest.finalize();
        let mut timer_id = String::with_capacity(64);
        use std::fmt::Write as _;
        for byte in bytes {
            let _ = write!(timer_id, "{byte:02x}");
        }
        Self {
            timer_id,
            owner,
            timer_kind,
            idempotency_key: semantic_key.clone(),
            semantic_key,
            provider,
            account,
            window,
            family,
            due_wall_ms,
        }
    }
}

/// Derive the exact semantic timers an ACCEPTED event arms. Pure and
/// deterministic; a validated event can only produce well-formed specs, and a
/// degenerate epoch-zero reset is not a boundary (the fact still folds; no
/// timer is armed for it). The events a fired timer emits (`window-roll`,
/// `cooldown-expiry`) deliberately derive nothing — the due-set cannot
/// self-perpetuate.
pub fn for_event(event: &EngineEvent) -> Vec<TimerSpec> {
    use super::events::{BenchEdgeKind, EnginePayload};
    use super::reducers::{account_key, window_label};
    match &event.payload {
        EnginePayload::ProviderObservation(payload) => match payload.reset_wall_ms {
            Some(due) if due > 0 => vec![TimerSpec::derive(
                TIMER_KIND_WINDOW_RESET,
                account_key(&payload.provider, &payload.account),
                format!("{}:{due}", window_label(payload.window)),
                payload.provider.clone(),
                payload.account.clone(),
                payload.window,
                None,
                due,
            )],
            _ => Vec::new(),
        },
        EnginePayload::BenchEdge(payload) if payload.edge == BenchEdgeKind::Benched => {
            match payload.reset_wall_ms {
                Some(due) if due > 0 => {
                    let label = window_label(payload.window);
                    let (timer_kind, semantic_key, family) = match &payload.family {
                        Some(family) => (
                            TIMER_KIND_COOLDOWN_EXPIRY,
                            format!("{label}/{family}:{due}"),
                            Some(family.clone()),
                        ),
                        None => (TIMER_KIND_RETRY_ELIGIBILITY, format!("{label}:{due}"), None),
                    };
                    vec![TimerSpec::derive(
                        timer_kind,
                        account_key(&payload.provider, &payload.account),
                        semantic_key,
                        payload.provider.clone(),
                        payload.account.clone(),
                        payload.window,
                        family,
                        due,
                    )]
                }
                _ => Vec::new(),
            }
        }
        _ => Vec::new(),
    }
}

fn arm_i64(value: u64, what: &'static str) -> Result<i64, ApplyError> {
    i64::try_from(value).map_err(|_| ApplyError::Corrupt(what))
}

/// Arm an accepted (or just-promoted) event's timers inside the caller's
/// apply/migration transaction. Idempotent per semantic identity: a bare
/// `ON CONFLICT DO NOTHING` covers both the content-derived `timer_id` and
/// the `(owner, kind, idempotency)` uniqueness — a re-declared boundary (or a
/// backfill re-run) arms nothing new, and an already-FIRED identity is never
/// re-armed. Returns how many rows this call inserted.
pub(in crate::state_engine) fn arm_in_transaction(
    tx: &Transaction<'_>,
    armed_cursor: u64,
    armed_ms: u64,
    event: &EngineEvent,
) -> Result<u64, ApplyError> {
    let mut armed = 0u64;
    for spec in for_event(event) {
        let changed = tx
            .execute(
                "INSERT INTO engine_timers(
                     timer_id, owner_kind, owner_canonical_id, timer_kind,
                     idempotency_key, semantic_key, provider, account,
                     window_label, family, due_wall_ms, armed_cursor, armed_ms,
                     state, fired_ms, fired_cursor
                 ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                           'pending', NULL, NULL)
                 ON CONFLICT DO NOTHING",
                params![
                    spec.timer_id,
                    spec.owner.kind,
                    spec.owner.canonical_id,
                    spec.timer_kind,
                    spec.idempotency_key,
                    spec.semantic_key,
                    spec.provider,
                    spec.account,
                    super::reducers::window_label(spec.window),
                    spec.family,
                    arm_i64(spec.due_wall_ms, "engine_timers.due_wall_ms")?,
                    arm_i64(armed_cursor, "engine_timers.armed_cursor")?,
                    arm_i64(armed_ms, "engine_timers.armed_ms")?,
                ],
            )
            .map_err(ApplyError::Storage)?;
        armed = armed.saturating_add(changed as u64);
    }
    Ok(armed)
}

/// Engine migration 3 backfill: arm timers for every already-accepted event
/// in acceptance-ordinal order, stamping `armed_ms` from the durable
/// `accepted_ms` (directly-accepted rows carry their own ingest there;
/// promoted rows carry the promoting event's — exactly what live arming
/// would have stamped), so an upgraded predecessor arms the identical timer
/// set a fresh replay would. One-time O(table) pass by design.
pub(in crate::state_engine) fn backfill_timers(tx: &Transaction<'_>) -> Result<(), ApplyError> {
    let accepted: Vec<(i64, i64)> = {
        let mut statement = tx
            .prepare(
                "SELECT cursor, accepted_ms FROM engine_events
                  WHERE accepted_ordinal IS NOT NULL ORDER BY accepted_ordinal",
            )
            .map_err(ApplyError::Storage)?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .map_err(ApplyError::Storage)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(ApplyError::Storage)?;
        rows
    };
    for (cursor, accepted_ms) in accepted {
        let cursor =
            u64::try_from(cursor).map_err(|_| ApplyError::Corrupt("backfill_timers.cursor"))?;
        let armed_ms = u64::try_from(accepted_ms)
            .map_err(|_| ApplyError::Corrupt("backfill_timers.accepted_ms"))?;
        let bytes: Vec<u8> = tx
            .query_row(
                "SELECT event_bytes FROM engine_events WHERE cursor = ?1",
                params![arm_i64(cursor, "backfill_timers.cursor")?],
                |row| row.get(0),
            )
            .map_err(ApplyError::Storage)?;
        let event = super::events::decode_event(&bytes)?;
        arm_in_transaction(tx, cursor, armed_ms, &event)?;
    }
    Ok(())
}

/// The durable watermark the pruned-duplicate apply branch consults.
pub(in crate::state_engine) fn read_pruned_through(conn: &Connection) -> Result<u64, ApplyError> {
    let value: Option<i64> = conn
        .query_row(
            "SELECT pruned_through_ordinal FROM engine_retention WHERE slot = 0",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(ApplyError::Storage)?;
    match value {
        None => Err(ApplyError::Corrupt("engine_retention slot missing")),
        Some(v) => u64::try_from(v).map_err(|_| ApplyError::Corrupt("pruned_through_ordinal")),
    }
}

/// Pending timers in due order — the durable due-set's observable face.
pub fn pending_timers(store: &mut StateEngineStore) -> Result<Vec<PendingTimer>, TimerError> {
    let conn = store.connection();
    let mut statement = conn.prepare(
        "SELECT timer_id, timer_kind, owner_kind, owner_canonical_id, semantic_key, due_wall_ms
           FROM engine_timers INDEXED BY idx_engine_timers_due
          WHERE state = 'pending'
          ORDER BY due_wall_ms, timer_id",
    )?;
    let rows = statement
        .query_map([], |row| {
            Ok(PendingTimer {
                timer_id: row.get(0)?,
                timer_kind: row.get(1)?,
                owner_kind: row.get(2)?,
                owner_canonical_id: row.get(3)?,
                semantic_key: row.get(4)?,
                due_wall_ms: row.get::<_, i64>(5)? as u64,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Claim and fire ONE due timer. Returns `Ok(None)` when nothing is due at
/// `now_wall_ms` (a caller input — A11). Everything — the due-set claim, the
/// write-once emission of the fired event through the ordinary apply
/// discipline (which publishes its reducer work and arms nothing, since
/// fired-event kinds derive no timers), and the pending→fired transition —
/// is ONE transaction, so firing is exactly-once across any crash.
///
/// `incarnation`/`binary_version` identify the hosting process as the
/// producer of the emitted events (role [`TIMER_EVENT_SOURCE_ROLE`]); its
/// per-source sequence continues from the store's durable watermark.
pub fn fire_one(
    store: &mut StateEngineStore,
    now_wall_ms: u64,
    incarnation: &str,
    binary_version: &str,
) -> Result<Option<FiredTimer>, TimerError> {
    use super::events::{
        AffectedKey, CooldownExpiryPayload, EnginePayload, EventSource, EventTimes,
        WindowRollPayload,
    };
    if now_wall_ms == 0 {
        return Err(TimerError::Corrupt("fire clock input is zero"));
    }
    let conn = store.connection();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut work = Vec::new();

    // 1. Claim the earliest due pending timer (named partial index; the
    //    sabotage-sensitive probe — a scan here fails the fullscan gate).
    let claimed: Option<String> = {
        let mut statement = tx.prepare(TIMER_DUE_STATEMENT)?;
        let row = statement
            .query_row(params![fire_i64(now_wall_ms, "now_wall_ms")?], |row| {
                row.get(0)
            })
            .optional()?;
        work.push(StatementWork {
            label: "claim-due",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        row
    };
    let Some(timer_id) = claimed else {
        drop(tx);
        return Ok(None);
    };

    // 2. Read the claimed row's self-contained payload columns.
    let row: TimerRow = {
        let mut statement = tx.prepare(TIMER_IDENTITY_STATEMENT)?;
        let row = statement
            .query_row(params![timer_id], |row| {
                Ok(TimerRow {
                    owner_kind: row.get(0)?,
                    owner_canonical_id: row.get(1)?,
                    timer_kind: row.get(2)?,
                    provider: row.get(4)?,
                    account: row.get(5)?,
                    window_label: row.get(6)?,
                    family: row.get(7)?,
                    due_wall_ms: row.get(8)?,
                    state: row.get(9)?,
                })
            })
            .map_err(|_| TimerError::Corrupt("claimed timer row unreadable"))?;
        work.push(StatementWork {
            label: "read-claimed",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        row
    };
    let due_wall_ms = u64::try_from(row.due_wall_ms)
        .map_err(|_| TimerError::Corrupt("engine_timers.due_wall_ms"))?;
    if row.state != "pending" || due_wall_ms > now_wall_ms {
        return Err(TimerError::Corrupt(
            "claimed timer is not a due pending row",
        ));
    }

    // 3. Build the fired fact in the actuator's event vocabulary.
    let window = match row.window_label.as_str() {
        "5h" => super::events::WindowKind::FiveHour,
        "7d" => super::events::WindowKind::SevenDay,
        _ => return Err(TimerError::Corrupt("engine_timers.window_label")),
    };
    let payload = match row.timer_kind.as_str() {
        TIMER_KIND_WINDOW_RESET => EnginePayload::WindowRoll(WindowRollPayload {
            account: row.account.clone(),
            provider: row.provider.clone(),
            window,
            reset_wall_ms: due_wall_ms,
        }),
        TIMER_KIND_COOLDOWN_EXPIRY => {
            let family = row
                .family
                .clone()
                .ok_or(TimerError::Corrupt("cooldown timer without family"))?;
            EnginePayload::CooldownExpiry(CooldownExpiryPayload {
                account: row.account.clone(),
                provider: row.provider.clone(),
                family: Some(family),
                expires_wall_ms: due_wall_ms,
            })
        }
        TIMER_KIND_RETRY_ELIGIBILITY => EnginePayload::CooldownExpiry(CooldownExpiryPayload {
            account: row.account.clone(),
            provider: row.provider.clone(),
            family: None,
            expires_wall_ms: due_wall_ms,
        }),
        _ => return Err(TimerError::Corrupt("engine_timers.timer_kind")),
    };

    // 4. Emit it as a write-once engine event from the timer producer role,
    //    continuing that source's durable sequence.
    let next_sequence = super::store::read_source(&tx, TIMER_EVENT_SOURCE_ROLE, incarnation)?
        .map_or(0, |source| source.highest_seen_sequence)
        .checked_add(1)
        .ok_or(TimerError::Corrupt("timer source sequence overflow"))?;
    let event = EngineEvent::new(
        EventSource {
            role: TIMER_EVENT_SOURCE_ROLE.to_owned(),
            incarnation: incarnation.to_owned(),
            binary_version: binary_version.to_owned(),
        },
        next_sequence,
        EventTimes {
            event_wall_ms: Some(due_wall_ms),
            event_mono_ms: None,
            ingest_wall_ms: now_wall_ms,
        },
        vec![AffectedKey {
            kind: row.owner_kind.clone(),
            canonical_id: row.owner_canonical_id.clone(),
        }],
        payload,
    )?;
    let encoded = super::events::encode_event(&event)?;
    let receipt = super::store::apply_in_transaction(&tx, &event, &encoded)?;
    if receipt.replayed || receipt.disposition != super::store::EventDisposition::Accepted {
        return Err(TimerError::Corrupt("fired event was not freshly accepted"));
    }

    // 5. pending → fired, atomically with the emission.
    let changed = {
        let mut statement = tx.prepare(TIMER_FIRE_TRANSITION_STATEMENT)?;
        let changed = statement.execute(params![
            timer_id,
            fire_i64(now_wall_ms, "fired_ms")?,
            fire_i64(receipt.cursor, "fired_cursor")?,
        ])?;
        work.push(StatementWork {
            label: "fire-transition",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        changed
    };
    if changed != 1 {
        return Err(TimerError::Corrupt(
            "fire transition matched no pending row",
        ));
    }
    tx.commit()?;
    Ok(Some(FiredTimer {
        timer_id,
        timer_kind: row.timer_kind,
        owner_kind: row.owner_kind,
        owner_canonical_id: row.owner_canonical_id,
        due_wall_ms,
        fired_event_id: event.event_id.clone(),
        fired_cursor: receipt.cursor,
        statement_work: work,
    }))
}

struct TimerRow {
    owner_kind: String,
    owner_canonical_id: String,
    timer_kind: String,
    provider: String,
    account: String,
    window_label: String,
    family: Option<String>,
    due_wall_ms: i64,
    state: String,
}

fn fire_i64(value: u64, what: &'static str) -> Result<i64, TimerError> {
    i64::try_from(value).map_err(|_| TimerError::Corrupt(what))
}

fn retention_i64(value: u64, what: &'static str) -> Result<i64, RetentionError> {
    i64::try_from(value).map_err(|_| RetentionError::Corrupt(what))
}

/// One production-cadence retention cycle: verify the durable watermark,
/// prune the consumed-and-aged accepted prefix (events + affected keys +
/// receipts), prune fired timers and closed gaps by age, and advance the
/// single-slot receipt — all in ONE transaction. Refuses (deleting nothing)
/// on an inconsistent watermark. `now_wall_ms`/`horizon_ms` are caller
/// inputs; `max_rows_per_cycle` bounds every walk so one cycle's work is
/// O(deleted rows + affected keys), independent of retained history.
pub fn run_retention(
    store: &mut StateEngineStore,
    now_wall_ms: u64,
    horizon_ms: u64,
    max_rows_per_cycle: u64,
) -> Result<RetentionReceipt, RetentionError> {
    if now_wall_ms == 0 {
        return Err(RetentionError::InvalidBounds("now_wall_ms"));
    }
    if horizon_ms == 0 {
        return Err(RetentionError::InvalidBounds("horizon_ms"));
    }
    if max_rows_per_cycle == 0 {
        return Err(RetentionError::InvalidBounds("max_rows_per_cycle"));
    }
    let cutoff_wall_ms = now_wall_ms.saturating_sub(horizon_ms);
    let conn = store.connection();
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let mut work = Vec::new();

    // 0. Fail closed on a torn prefix BEFORE any deletion (retain last-good).
    let watermarks = watermarks_in_conn(&tx)?;

    // 1. The consumption floor: never prune at or above an unconsumed work
    //    ordinal, nor above any required consumer's durable cursor (DEF-537
    //    idiom — retention follows the cursors). Both lookups are O(1) index
    //    heads.
    let mut floor = watermarks.acceptance_head;
    for consumer in REQUIRED_RETENTION_CONSUMERS {
        let cursor: Option<i64> = tx
            .query_row(
                "SELECT applied_through_ordinal FROM engine_consumer_cursors
                  WHERE consumer = ?1",
                params![consumer],
                |row| row.get(0),
            )
            .optional()?;
        let cursor = cursor
            .map(|v| u64::try_from(v).map_err(|_| RetentionError::Corrupt("consumer cursor")))
            .transpose()?
            .unwrap_or(0);
        floor = floor.min(cursor);
    }
    {
        let mut statement = tx.prepare(RETENTION_MIN_WORK_STATEMENT)?;
        let min_work: Option<i64> = statement.query_row([], |row| row.get(0)).optional()?;
        work.push(StatementWork {
            label: "min-unconsumed-work",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        if let Some(min_work) = min_work {
            let min_work =
                u64::try_from(min_work).map_err(|_| RetentionError::Corrupt("work ordinal"))?;
            floor = floor.min(min_work.saturating_sub(1));
        }
    }

    // 2. Walk the accepted prefix from the durable watermark; stop at the
    //    first unconsumed or still-inside-window row (prefix-only pruning is
    //    what keeps the consistency oracle O(1)).
    let fetched: Vec<(i64, i64, String, i64)> = {
        let mut statement = tx.prepare(RETENTION_PREFIX_STATEMENT)?;
        let rows = statement
            .query_map(
                params![
                    retention_i64(
                        watermarks.pruned_through_ordinal.saturating_add(1),
                        "walk start"
                    )?,
                    retention_i64(max_rows_per_cycle, "max_rows_per_cycle")?
                ],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        work.push(StatementWork {
            label: "prefix-walk",
            vm_steps: statement.get_status(StatementStatus::VmStep),
            fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
        });
        rows
    };
    let mut stopped = if (fetched.len() as u64) < max_rows_per_cycle {
        RetentionStop::Exhausted
    } else {
        RetentionStop::Batch
    };
    let mut victims = Vec::new();
    for (cursor, ordinal, event_id, ingest_wall_ms) in &fetched {
        let ordinal =
            u64::try_from(*ordinal).map_err(|_| RetentionError::Corrupt("accepted_ordinal"))?;
        let ingest_wall_ms = u64::try_from(*ingest_wall_ms)
            .map_err(|_| RetentionError::Corrupt("ingest_wall_ms"))?;
        if ordinal > floor {
            stopped = RetentionStop::Unconsumed;
            break;
        }
        if ingest_wall_ms >= cutoff_wall_ms {
            stopped = RetentionStop::InsideWindow;
            break;
        }
        let cursor = u64::try_from(*cursor).map_err(|_| RetentionError::Corrupt("cursor"))?;
        victims.push((cursor, ordinal, event_id.clone()));
    }

    // 3. Delete each victim's affected keys, receipt, and event row —
    //    O(victims + their keys), all through named or rowid-intrinsic
    //    lookups.
    let mut affected_key_rows_pruned = 0u64;
    let mut receipts_pruned = 0u64;
    let mut events_pruned = 0u64;
    let mut pruned_through_ordinal = watermarks.pruned_through_ordinal;
    {
        let mut delete_keys = tx.prepare(RETENTION_DELETE_AFFECTED_KEYS_STATEMENT)?;
        let mut delete_receipt = tx.prepare(RETENTION_DELETE_RECEIPT_STATEMENT)?;
        let mut delete_event = tx.prepare(RETENTION_DELETE_EVENT_STATEMENT)?;
        for (cursor, ordinal, event_id) in &victims {
            let cursor_param = retention_i64(*cursor, "victim cursor")?;
            affected_key_rows_pruned = affected_key_rows_pruned
                .saturating_add(delete_keys.execute(params![cursor_param])? as u64);
            if delete_receipt.execute(params![event_id])? != 1 {
                return Err(RetentionError::Corrupt("victim without an apply receipt"));
            }
            receipts_pruned = receipts_pruned.saturating_add(1);
            if delete_event.execute(params![cursor_param])? != 1 {
                return Err(RetentionError::Corrupt(
                    "victim event row vanished mid-cycle",
                ));
            }
            events_pruned = events_pruned.saturating_add(1);
            pruned_through_ordinal = *ordinal;
        }
        work.push(StatementWork {
            label: "delete-affected-keys",
            vm_steps: delete_keys.get_status(StatementStatus::VmStep),
            fullscan_steps: delete_keys.get_status(StatementStatus::FullscanStep),
        });
        work.push(StatementWork {
            label: "delete-receipts",
            vm_steps: delete_receipt.get_status(StatementStatus::VmStep),
            fullscan_steps: delete_receipt.get_status(StatementStatus::FullscanStep),
        });
        work.push(StatementWork {
            label: "delete-events",
            vm_steps: delete_event.get_status(StatementStatus::VmStep),
            fullscan_steps: delete_event.get_status(StatementStatus::FullscanStep),
        });
    }

    // 4. Fired timers prune by fired age (pending rows are live state).
    let mut timers_pruned = 0u64;
    {
        let fired: Vec<String> = {
            let mut statement = tx.prepare(TIMER_FIRED_PRUNE_STATEMENT)?;
            let rows = statement
                .query_map(
                    params![
                        retention_i64(cutoff_wall_ms, "cutoff")?,
                        retention_i64(max_rows_per_cycle, "max_rows_per_cycle")?
                    ],
                    |row| row.get(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            work.push(StatementWork {
                label: "fired-timer-walk",
                vm_steps: statement.get_status(StatementStatus::VmStep),
                fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
            });
            rows
        };
        let mut delete_timer = tx.prepare(TIMER_DELETE_STATEMENT)?;
        for timer_id in &fired {
            if delete_timer.execute(params![timer_id])? != 1 {
                return Err(RetentionError::Corrupt("fired timer vanished mid-cycle"));
            }
            timers_pruned = timers_pruned.saturating_add(1);
        }
        work.push(StatementWork {
            label: "delete-timers",
            vm_steps: delete_timer.get_status(StatementStatus::VmStep),
            fullscan_steps: delete_timer.get_status(StatementStatus::FullscanStep),
        });
    }

    // 5. Closed gaps prune by closed age (open rows are live repair state).
    let mut gaps_pruned = 0u64;
    {
        let closed: Vec<i64> = {
            let mut statement = tx.prepare(GAP_CLOSED_PRUNE_STATEMENT)?;
            let rows = statement
                .query_map(
                    params![
                        retention_i64(cutoff_wall_ms, "cutoff")?,
                        retention_i64(max_rows_per_cycle, "max_rows_per_cycle")?
                    ],
                    |row| row.get(0),
                )?
                .collect::<Result<Vec<_>, _>>()?;
            work.push(StatementWork {
                label: "closed-gap-walk",
                vm_steps: statement.get_status(StatementStatus::VmStep),
                fullscan_steps: statement.get_status(StatementStatus::FullscanStep),
            });
            rows
        };
        let mut delete_gap = tx.prepare(RETENTION_DELETE_GAP_STATEMENT)?;
        for gap_id in &closed {
            if delete_gap.execute(params![gap_id])? != 1 {
                return Err(RetentionError::Corrupt("closed gap vanished mid-cycle"));
            }
            gaps_pruned = gaps_pruned.saturating_add(1);
        }
        work.push(StatementWork {
            label: "delete-gaps",
            vm_steps: delete_gap.get_status(StatementStatus::VmStep),
            fullscan_steps: delete_gap.get_status(StatementStatus::FullscanStep),
        });
    }

    // 6. Advance the receipt in the SAME transaction as its deletions — the
    //    same-transaction pattern the ledger's housekeeping outcomes use.
    let changed = tx.execute(
        "UPDATE engine_retention SET
             pruned_through_ordinal = ?1,
             last_cutoff_wall_ms = ?2,
             last_run_wall_ms = ?3,
             cycles = cycles + 1,
             events_pruned_total = events_pruned_total + ?4,
             timers_pruned_total = timers_pruned_total + ?5,
             gaps_pruned_total = gaps_pruned_total + ?6
         WHERE slot = 0",
        params![
            retention_i64(pruned_through_ordinal, "pruned_through_ordinal")?,
            retention_i64(cutoff_wall_ms, "last_cutoff_wall_ms")?,
            retention_i64(now_wall_ms, "last_run_wall_ms")?,
            retention_i64(events_pruned, "events_pruned")?,
            retention_i64(timers_pruned, "timers_pruned")?,
            retention_i64(gaps_pruned, "gaps_pruned")?,
        ],
    )?;
    if changed != 1 {
        return Err(RetentionError::Corrupt("engine_retention slot missing"));
    }
    tx.commit()?;
    Ok(RetentionReceipt {
        events_pruned,
        affected_key_rows_pruned,
        receipts_pruned,
        timers_pruned,
        gaps_pruned,
        pruned_through_ordinal,
        cutoff_wall_ms,
        stopped,
        statement_work: work,
    })
}

/// The O(1) consistency oracle: acceptance ordinals are dense and pruning is
/// prefix-only, so a consistent store satisfies exactly
/// `min(remaining accepted ordinal) == pruned_through + 1` (or, with nothing
/// remaining, `pruned_through == acceptance head`). Any deletion outside the
/// retention transaction — or a receipt advanced without its deletions — is
/// a typed [`RetentionError::Inconsistent`]. The hosted engine surfaces this
/// refusal on the health axis (B2d); nothing repairs silently.
pub fn verify_retention_consistency(
    store: &mut StateEngineStore,
) -> Result<RetentionWatermarks, RetentionError> {
    watermarks_in_conn(store.connection())
}

fn watermarks_in_conn(conn: &Connection) -> Result<RetentionWatermarks, RetentionError> {
    let pruned_through_ordinal =
        read_pruned_through(conn).map_err(|_| RetentionError::Corrupt("engine_retention"))?;
    let acceptance_head = super::store::read_ordinal_head(conn)
        .map_err(|_| RetentionError::Corrupt("ordinal head"))?;
    let min_remaining_accepted: Option<i64> = conn
        .query_row(RETENTION_MIN_ACCEPTED_STATEMENT, [], |row| row.get(0))
        .optional()?;
    let min_remaining_accepted = min_remaining_accepted
        .map(|v| u64::try_from(v).map_err(|_| RetentionError::Corrupt("accepted_ordinal")))
        .transpose()?;
    let consistent = match min_remaining_accepted {
        None => pruned_through_ordinal == acceptance_head,
        Some(min_remaining) => min_remaining == pruned_through_ordinal.saturating_add(1),
    };
    if !consistent {
        return Err(RetentionError::Inconsistent {
            pruned_through_ordinal,
            acceptance_head,
            min_remaining_accepted,
        });
    }
    Ok(RetentionWatermarks {
        pruned_through_ordinal,
        acceptance_head,
        min_remaining_accepted,
    })
}
