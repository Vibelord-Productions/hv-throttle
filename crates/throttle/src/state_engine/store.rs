//! Durable write-once event store (`state-engine.sqlite`) — the SM1a apply
//! discipline ported from `feat/reconciler-phase2-build @ 8783b61f`
//! (`event_apply` mechanisms), re-expressed for the actuator:
//!
//! * **Write-once idempotency.** The content-derived `event_id` is the
//!   idempotency key: a replayed event returns its ORIGINAL durable receipt
//!   with zero new rows; the same `(source, sequence)` with different content
//!   is a permanent provenance conflict, never a duplicate.
//! * **Per-source ordering with bounded quarantine.** Each
//!   `(role, incarnation)` source has an `accepted_through_sequence`; the
//!   contiguous next sequence is accepted, anything later is quarantined
//!   behind a durable gap row, bounded at
//!   [`MAX_QUARANTINED_EVENTS_PER_SOURCE`](super::events::MAX_QUARANTINED_EVENTS_PER_SOURCE).
//!   Filling a gap promotes the contiguous quarantined tail in the same
//!   transaction.
//! * **`REQUIRED_EVENT_INDEXES` + `INDEXED BY` probes.** Every hot statement
//!   names its index explicitly; SQLite refuses to prepare a statement whose
//!   named index is missing, so an index regression is a loud open/apply
//!   failure instead of a silent O(table) scan (an index the no-stats planner
//!   merely *could* use is not a bound).
//!
//! One `apply` is ONE transaction: event row, affected-key rows, gap
//! bookkeeping, receipt, promotions, and the source cursor move atomically or
//! not at all.
//!
//! Schema custody: this store is its own durable artifact with its own
//! schema version — it is NOT the v2 plane ledger and never replays that
//! lineage's migration numbers. Per the base-DDL rule, `V1_DDL` is frozen at
//! version 1; every later change lands as a new numbered engine migration
//! applied on open, never as an edit to `V1_DDL`.
//!
//! Engine migration 2 (0.3.4-B2b / SM1b) adds the keyed-reducer
//! materialization substrate: acceptance ordinals (the deterministic fold
//! order), per-key durable work rows, level-triggered dirty-key marks, keyed
//! reducer state rows, and the DEF-537-shaped consumer cursor. The apply
//! transaction PUBLISHES this work — accepted and promoted events allocate
//! ordinals and upsert dirty marks in the same write-once transaction — and
//! [`super::dirty`] consumes it one bounded page per transaction. An
//! upgrading v1 store backfills ordinals/work/dirty for its already-accepted
//! events in cursor order inside the migration transaction, so a predecessor
//! store materializes exactly what a fresh replay would.
//!
//! Engine migration 3 (0.3.4-B2c / SM1c) adds the durable semantic-timer
//! substrate and the retention receipt: `engine_timers` (armed in the SAME
//! apply transaction that accepts or promotes the deriving event — see
//! [`super::timers`]), the single-slot `engine_retention` watermark row, and
//! the retention/due-set indexes. An upgrading v2 store backfills timers for
//! its already-accepted events in acceptance-ordinal order, so an upgraded
//! predecessor arms exactly the timer set a fresh replay would. Retention
//! prunes the CONSUMED accepted-event prefix (plus fired timers and closed
//! gaps) by age; a replay of a pruned event resolves as
//! [`EventDisposition::PrunedDuplicate`] via the never-pruned per-source
//! watermark — write-once holds beyond the audit window, though the original
//! receipt is no longer reproducible there.
//!
//! Engine migration 4 (0.3.4-B2d / SM1d) adds the monitor-continuity
//! substrate ([`super::monitor`]): the bounded per-key compact record
//! registry, the count/byte-bounded delta tail fed by the reducer fold
//! transaction, last-complete artifact custody (current + previous
//! generation), and the single-slot materialization/trip authority. An
//! upgrading v1/v2/v3 store backfills monitor records and deltas from its
//! durable reducer-state rows (identity order, reusing each row's durable
//! `updated_ms`), so an upgraded predecessor materializes exactly what a
//! fresh replay would.
//!
//! Engine migration 5 (Lanes W15 T1/T2, the lane messaging bus) adds two
//! lane-bus tables that are NOT actuator state and never feed a decision
//! read: `lane_addresses` (the write-behind copy of the resident
//! `lane_bus::registry::LaneRegistry`, held at ≤ `REGISTRY_CAP` rows by its
//! flush, which inserts a new row only into room left under the cap) and
//! `lane_messages` (the per-trace durable inbox; acked/expired metadata
//! pruned `INBOX_METADATA_RETENTION_MS` past expiry by the inbox's own
//! unlatched `LaneMessageStore::expire` step through the state-guarded
//! [`LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT`] /
//! [`LANE_MESSAGES_METADATA_DELETE_STATEMENT`] — the ONE lane-message prune
//! path, never inside the latching `run_retention` transaction). Every lane-bus
//! read/write goes through `EngineHost::with_store_unlatched`, so a lane-bus
//! failure can never latch the engine fault and degrade actuator reads. The
//! lane-bus indexes are deliberately NOT on the engine's fail-closed open
//! probe ([`REQUIRED_EVENT_INDEXES`] / [`REQUIRED_INDEXED_STATEMENTS`]): a
//! missing lane-bus index must never refuse the open and detach the whole
//! actuator engine. They are listed in [`LANE_BUS_INDEXES`] /
//! [`LANE_BUS_INDEXED_STATEMENTS`] and probed and repaired, unlatched, by
//! [`StateEngineStore::ensure_lane_bus_schema`] (the registry's boot load
//! runs it; a failure suspends only the lane bus). No backfill: both tables
//! start empty on an upgraded store.

use std::path::Path;

use hv_sys::crypto_init::crypto_init;
use rusqlite::{params, Connection, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};

use super::events::{EngineEvent, EventError, MAX_QUARANTINED_EVENTS_PER_SOURCE};

/// Current engine store schema version (fresh mint; see module docs).
pub const STATE_ENGINE_SCHEMA_VERSION: u32 = 5;

/// Promotion bound per apply: one gap repair can promote at most the full
/// quarantine ceiling plus the applied event itself.
const MAX_PROMOTIONS_PER_APPLY: usize = MAX_QUARANTINED_EVENTS_PER_SOURCE + 1;

/// The durable consumer name the W2 fleet exporter advances
/// ([`StateEngineStore::advance_consumer_cursor`]).
///
/// Deliberately **absent** from
/// [`super::timers::REQUIRED_RETENTION_CONSUMERS`] (analytics design D6): a
/// platform outage must never grow `state-engine.sqlite` without bound, so
/// retention prunes past a lagging exporter and the exporter reports the loss
/// explicitly instead (`export-gap`). Detector
/// `tests::the_fleet_export_consumer_is_not_a_required_retention_consumer`.
pub const FLEET_EXPORT_CONSUMER: &str = "fleet-export";

/// Hard ceiling on one [`StateEngineStore::accepted_events_after`] page. The
/// caller's `limit` is CLAMPED to it, never trusted: the exporter runs on the
/// serve process and one page is decoded fully into memory.
pub const FLEET_EXPORT_PAGE_MAX: usize = 256;

/// Paged read of accepted events by acceptance ordinal, named index only.
const ACCEPTED_AFTER_STATEMENT: &str = "SELECT accepted_ordinal, event_bytes FROM engine_events
        INDEXED BY idx_engine_events_accepted_ordinal
      WHERE accepted_ordinal IS NOT NULL AND accepted_ordinal > ?1
      ORDER BY accepted_ordinal LIMIT ?2";

/// Indexes every hot statement depends on. Each is named explicitly in an
/// `INDEXED BY` statement below; SQLite cannot silently plan around a missing
/// one — the statement fails to prepare instead.
pub const REQUIRED_EVENT_INDEXES: &[&str] = &[
    "idx_engine_events_event_id",
    "idx_engine_events_source_sequence",
    "idx_engine_events_source_state_sequence",
    "idx_engine_affected_keys_identity",
    "idx_engine_affected_keys_cursor",
    "idx_engine_event_sources_identity",
    "idx_engine_event_gaps_open_lookup",
    "idx_engine_apply_receipts_event_id",
    "idx_engine_key_work_page",
    "idx_engine_dirty_keys_claim",
    "idx_engine_dirty_keys_identity",
    "idx_engine_reducer_states_identity",
    // Engine migration 3 (B2c / SM1c): the due-set, fired-prune, and
    // retention-walk indexes. `idx_engine_events_accepted_ordinal` predates
    // migration 3 (it is migration 2's uniqueness pin) but becomes REQUIRED
    // here because the retention prefix walk names it.
    "idx_engine_events_accepted_ordinal",
    "idx_engine_key_work_ordinal",
    "idx_engine_timers_identity",
    "idx_engine_timers_due",
    "idx_engine_timers_fired",
    "idx_engine_event_gaps_closed",
    // Engine migration 4 (B2d / SM1d): the monitor-continuity record/delta/
    // artifact indexes and the bounded open-gap census the health composition
    // walks.
    "idx_engine_monitor_records_identity",
    "idx_engine_monitor_records_updated",
    "idx_engine_monitor_deltas_cursor",
    "idx_engine_monitor_artifacts_generation",
    "idx_engine_event_gaps_open_count",
    "idx_engine_dirty_keys_age",
    // Engine migration 5's lane-bus indexes are deliberately absent: see
    // `LANE_BUS_INDEXES` (probed unlatched, never by the engine open).
];

/// Engine migration 5 (Lanes W15) lane-bus indexes: the registry recency
/// index, the inbox recipient/expiry indexes, and the two state-partial
/// inbox indexes (`lane_messages_metadata_expires` over acked/expired rows
/// serves the metadata prune walk; `lane_messages_live_to` over
/// queued/delivered rows serves the inbox's open-time pending rebuild). NOT on
/// [`REQUIRED_EVENT_INDEXES`]: the engine's open probe fails closed, and a
/// lane-bus index fault must never detach the actuator engine. Probed and
/// repaired by [`StateEngineStore::ensure_lane_bus_schema`] under
/// `EngineHost::with_store_unlatched`.
pub const LANE_BUS_INDEXES: &[&str] = &[
    "lane_addresses_last_seen",
    "lane_messages_to_state",
    "lane_messages_expires",
    "lane_messages_metadata_expires",
    "lane_messages_live_to",
];

/// The ONE lane-message metadata prune (DM-LANE-BUS-INBOX retention): one
/// bounded page of ACKED/EXPIRED rows whose `expires_ms` is older than the
/// cutoff, walked through the metadata-only partial index. `?1` = cutoff
/// (`now - INBOX_METADATA_RETENTION_MS`), `?2` = page bound
/// (`INBOX_EXPIRE_PAGE`). A LIVE (queued/delivered) row is never walked,
/// however far past its expiry: the inbox owns live rows (its expiry page
/// drops the text and counts `lanes_messages_expired`), so the prune never
/// deletes a row whose text the inbox has not dropped. Executed only by the
/// inbox's `LaneMessageStore::expire` step under
/// `EngineHost::with_store_unlatched` (its errors count in
/// `lanes_messages_store_errors`); never by `timers::run_retention`, whose
/// failure latches the engine. `EngineInbox` executes exactly these two
/// constants (`lane_bus::inbox::{PRUNE_WALK_STATEMENT,
/// DELETE_METADATA_STATEMENT}` are aliases of them): one prune path.
pub const LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT: &str =
    "SELECT id FROM lane_messages INDEXED BY lane_messages_metadata_expires
      WHERE state IN ('acked', 'expired') AND expires_ms < ?1
      ORDER BY expires_ms LIMIT ?2";

/// Delete one walked row by primary key. The state guard makes a live row
/// undeletable by the prune even if a walk ever named one.
pub const LANE_MESSAGES_METADATA_DELETE_STATEMENT: &str =
    "DELETE FROM lane_messages WHERE id = ?1 AND state IN ('acked', 'expired')";

/// Every lane-bus prune DELETE (the `PRUNED_BY_LANE_BUS` retention triage in
/// `tests/state_engine_timers.rs` binds to this list, and requires each to
/// be absent from `timers::RETENTION_DELETE_STATEMENTS`).
pub const LANE_BUS_PRUNE_DELETE_STATEMENTS: &[&str] = &[
    LANE_MESSAGES_METADATA_DELETE_STATEMENT,
    LANE_MESSAGE_OPERATIONS_TOMBSTONE_DELETE_STATEMENT,
];

/// Lane-bus custody indexes (lanes2 D2, INT-07): the receipt-only and the
/// tombstone-only partial indexes of `lane_message_operations`. Like
/// [`LANE_BUS_INDEXES`] they are NOT on the engine's fail-closed open probe;
/// [`StateEngineStore::ensure_lane_bus_custody_schema`] repairs them
/// unlatched (the inbox open only — never the registry's boot load, so a
/// custody fault cannot suspend the registry). A separate list so the W15
/// index set stays exactly the five migration-5 indexes.
pub const LANE_BUS_CUSTODY_INDEXES: &[&str] = &[
    "lane_message_operations_receipts",
    "lane_message_operations_tombstones",
];

/// Custody receipts issued before `?1` (now − the retry horizon, which is
/// inclusive: an id is honoured while `now <= issued + horizon`), oldest
/// first, at most `?2`: the page the inbox's maintenance step turns into
/// tombstones. `lane_bus::inbox::OPERATION_RECEIPT_WALK_STATEMENT` is an
/// alias of it.
pub const LANE_MESSAGE_OPERATIONS_RECEIPT_WALK_STATEMENT: &str =
    "SELECT scope, operation_id, from_trace FROM lane_message_operations
        INDEXED BY lane_message_operations_receipts
      WHERE state = 'receipt' AND issued_ms < ?1
      ORDER BY issued_ms LIMIT ?2";

/// Every custody receipt's `(scope, from_trace)`, at most `?1`: the inbox
/// open's rebuild of the per-principal and per-sender receipt shares (a
/// receipt is never evicted, so the table holds at most `OPERATION_MAX_ROWS`
/// of them). `lane_bus::inbox::OPERATION_RECEIPT_SHARES_STATEMENT` is an
/// alias of it.
pub const LANE_MESSAGE_OPERATIONS_RECEIPT_SHARES_STATEMENT: &str =
    "SELECT scope, from_trace FROM lane_message_operations
        INDEXED BY lane_message_operations_receipts
      WHERE state = 'receipt' LIMIT ?1";

/// Custody tombstones issued before `?1`, oldest first, at most `?2`: the
/// retention prune page (`?1` = now − `OPERATION_TOMBSTONE_RETENTION_MS`)
/// and the at-bound eviction page (`?1` = `i64::MAX`). A receipt is not in
/// the index, so neither page can reach one.
pub const LANE_MESSAGE_OPERATIONS_TOMBSTONE_WALK_STATEMENT: &str =
    "SELECT scope, operation_id FROM lane_message_operations
        INDEXED BY lane_message_operations_tombstones
      WHERE state = 'tombstone' AND issued_ms < ?1
      ORDER BY issued_ms LIMIT ?2";

/// Delete one walked tombstone by key. The state guard makes a receipt
/// (inside its retry horizon: the anti-replay evidence) undeletable.
pub const LANE_MESSAGE_OPERATIONS_TOMBSTONE_DELETE_STATEMENT: &str =
    "DELETE FROM lane_message_operations
      WHERE scope = ?1 AND operation_id = ?2 AND state IN ('tombstone')";

/// One custody record by its key `(scope, operation_id)`: the replay and
/// lookup point read. `lane_bus::inbox::OPERATION_BY_KEY_STATEMENT` is an
/// alias of it.
pub const LANE_MESSAGE_OPERATIONS_BY_KEY_STATEMENT: &str =
    "SELECT operation_id, payload_digest, message_id, from_trace, to_trace, issued_ms,
            committed_ms, expires_ms, state, source_revision
       FROM lane_message_operations WHERE scope = ?1 AND operation_id = ?2";

/// The custody record, written in the SAME transaction as its message row.
/// `lane_bus::inbox::OPERATION_INSERT_STATEMENT` is an alias of it.
pub const LANE_MESSAGE_OPERATIONS_INSERT_STATEMENT: &str = "INSERT INTO lane_message_operations
        (scope, operation_id, payload_digest, message_id, state, issued_ms, committed_ms,
         from_trace, to_trace, expires_ms, source_revision)
     VALUES (?1, ?2, ?3, ?4, 'receipt', ?5, ?6, ?7, ?8, ?9, ?10)";

/// A receipt past its retry horizon becomes a tombstone: recipient and
/// expiry dropped; sender, message id and digest kept for lookup.
/// `lane_bus::inbox::OPERATION_TOMBSTONE_STATEMENT` is an alias of it.
pub const LANE_MESSAGE_OPERATIONS_TOMBSTONE_STATEMENT: &str =
    "UPDATE lane_message_operations SET state = 'tombstone', to_trace = NULL, expires_ms = NULL
      WHERE scope = ?1 AND operation_id = ?2 AND state = 'receipt'";

/// The custody statements that name a [`LANE_BUS_CUSTODY_INDEXES`] index,
/// prepared by [`StateEngineStore::ensure_lane_bus_custody_schema`].
pub const LANE_BUS_CUSTODY_INDEXED_STATEMENTS: &[&str] = &[
    LANE_MESSAGE_OPERATIONS_RECEIPT_WALK_STATEMENT,
    LANE_MESSAGE_OPERATIONS_RECEIPT_SHARES_STATEMENT,
    LANE_MESSAGE_OPERATIONS_TOMBSTONE_WALK_STATEMENT,
];

/// EVERY statement the custody path executes, exactly as executed: the
/// indexed walks plus the write and point-read SQL that names each column
/// (`source_revision`, `payload_digest`, `message_id`, `committed_ms`,
/// `to_trace`, `expires_ms`). [`StateEngineStore::ensure_lane_bus_custody_schema`]
/// prepares all of them, so a table whose columns drifted fails the inbox
/// open by name (custody suspended, loudly) instead of answering every
/// request `503` at runtime.
pub const LANE_BUS_CUSTODY_PROBE_STATEMENTS: &[&str] = &[
    LANE_MESSAGE_OPERATIONS_RECEIPT_WALK_STATEMENT,
    LANE_MESSAGE_OPERATIONS_RECEIPT_SHARES_STATEMENT,
    LANE_MESSAGE_OPERATIONS_TOMBSTONE_WALK_STATEMENT,
    LANE_MESSAGE_OPERATIONS_TOMBSTONE_DELETE_STATEMENT,
    LANE_MESSAGE_OPERATIONS_BY_KEY_STATEMENT,
    LANE_MESSAGE_OPERATIONS_INSERT_STATEMENT,
    LANE_MESSAGE_OPERATIONS_TOMBSTONE_STATEMENT,
];

/// `engine_meta` key recording the custody table's shape
/// ([`LANE_BUS_CUSTODY_SHAPE`]); written by
/// [`StateEngineStore::ensure_lane_bus_custody_schema`] in the same
/// transaction as any repair.
pub const LANE_BUS_CUSTODY_SHAPE_KEY: &str = "lane_bus_custody_shape";

/// The custody table shape this build reads and writes. Shape 2: the
/// `source_revision` column, and `scope` = `<principal>|lane-message.create|
/// <from trace>` (the acting lane is part of the key). Unmarked tables are
/// the pre-marker shapes of unpublished builds of this lane (no
/// `source_revision` column, and/or `scope` without the lane): the repair
/// adds the column (`'unrecorded'` for old rows) and appends `|<from_trace>`
/// to every scope, so a committed operation keeps its anti-replay row under
/// the new key. A marker above this shape (a newer build wrote the table) is
/// refused: custody stays suspended rather than misread.
pub const LANE_BUS_CUSTODY_SHAPE: u32 = 2;

/// The lane-bus hot statements that name a [`LANE_BUS_INDEXES`] index,
/// exactly as executed, prepared by
/// [`StateEngineStore::ensure_lane_bus_schema`] (never by the engine's open
/// probe). The registry's own statements live in
/// `lane_bus::registry::LaneRegistry::{load,flush_dirty}` and are prepared
/// there after the repair.
pub const LANE_BUS_INDEXED_STATEMENTS: &[&str] = &[LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT];

/// The hot statements, exactly as executed, for the open-time probe. A
/// dropped/renamed index makes the matching `prepare` fail here and in the
/// transaction path.
pub const REQUIRED_INDEXED_STATEMENTS: &[&str] = &[
    "SELECT receipt_id, cursor, source_sequence, disposition, applied_ms, result_sha256
       FROM engine_apply_receipts INDEXED BY idx_engine_apply_receipts_event_id
      WHERE event_id = ?1",
    "SELECT event_id FROM engine_events INDEXED BY idx_engine_events_source_sequence
      WHERE source_role = ?1 AND source_incarnation = ?2 AND source_sequence = ?3",
    "SELECT source_row, accepted_through_sequence, highest_seen_sequence
       FROM engine_event_sources INDEXED BY idx_engine_event_sources_identity
      WHERE source_role = ?1 AND source_incarnation = ?2",
    "SELECT COUNT(*) FROM engine_events INDEXED BY idx_engine_events_source_state_sequence
      WHERE source_role = ?1 AND source_incarnation = ?2 AND application_state = 'quarantined'",
    "SELECT gap_id, first_missing_sequence, last_missing_sequence
       FROM engine_event_gaps INDEXED BY idx_engine_event_gaps_open_lookup
      WHERE source_role = ?1 AND source_incarnation = ?2 AND state = 'open'
        AND first_missing_sequence <= ?3 AND last_missing_sequence >= ?3",
    "SELECT cursor FROM engine_events INDEXED BY idx_engine_events_source_state_sequence
      WHERE source_role = ?1 AND source_incarnation = ?2
        AND application_state = 'quarantined' AND source_sequence = ?3",
    "SELECT cursor FROM engine_affected_keys INDEXED BY idx_engine_affected_keys_identity
      WHERE kind = ?1 AND canonical_id = ?2 ORDER BY cursor DESC LIMIT 1",
    CLAIM_DIRTY_STATEMENT,
    WORK_PAGE_STATEMENT,
    WORK_MIN_REMAINING_STATEMENT,
    DELETE_WORK_PAGE_STATEMENT,
    LOAD_REDUCER_STATE_STATEMENT,
    PROMOTED_KEYS_STATEMENT,
    DIRTY_KEY_LOOKUP_STATEMENT,
    // Engine migration 3 (B2c / SM1c): the timer and retention hot
    // statements, shared with the executing path in `super::timers` so the
    // probe can never green a statement retention does not actually run.
    // (The two bare-rowid deletes — events by `cursor`, gaps by `gap_id` —
    // are intrinsic rowid lookups and take no `INDEXED BY`.)
    super::timers::TIMER_DUE_STATEMENT,
    super::timers::TIMER_IDENTITY_STATEMENT,
    super::timers::TIMER_FIRE_TRANSITION_STATEMENT,
    super::timers::TIMER_FIRED_PRUNE_STATEMENT,
    super::timers::TIMER_DELETE_STATEMENT,
    super::timers::GAP_CLOSED_PRUNE_STATEMENT,
    super::timers::RETENTION_PREFIX_STATEMENT,
    super::timers::RETENTION_MIN_ACCEPTED_STATEMENT,
    super::timers::RETENTION_MIN_WORK_STATEMENT,
    super::timers::RETENTION_DELETE_AFFECTED_KEYS_STATEMENT,
    super::timers::RETENTION_DELETE_RECEIPT_STATEMENT,
    // Engine migration 5's lane-message prune walk is deliberately absent:
    // see `LANE_BUS_INDEXED_STATEMENTS`.
];

// ---------------------------------------------------------------------------
// Keyed-reducer hot statements (engine migration 2). One set of strings: the
// open-time probe and the executing path share these constants, so the probe
// can never green a statement the consumer does not actually run.
// ---------------------------------------------------------------------------

/// Claim the dirty key with the OLDEST pending ordinal (fairness: completing
/// a page moves a key's `first_pending_ordinal` forward, so backlogged keys
/// round-robin instead of one hot key starving the rest — the DEF-537
/// fairness-interleave idiom re-expressed as a durable level-triggered queue).
pub const CLAIM_DIRTY_STATEMENT: &str =
    "SELECT reducer_kind, canonical_id, pending_count, first_pending_ordinal, last_pending_ordinal
       FROM engine_dirty_keys INDEXED BY idx_engine_dirty_keys_claim
      ORDER BY first_pending_ordinal LIMIT 1";

/// One bounded per-key work page, oldest first. Cost is O(page), never
/// O(retained history): the work table holds only unconsumed rows.
pub const WORK_PAGE_STATEMENT: &str =
    "SELECT accepted_ordinal, cursor FROM engine_key_work INDEXED BY idx_engine_key_work_page
      WHERE reducer_kind = ?1 AND canonical_id = ?2
      ORDER BY accepted_ordinal LIMIT ?3";

/// The key's next unconsumed ordinal after a page completes (O(1) index head).
pub const WORK_MIN_REMAINING_STATEMENT: &str =
    "SELECT accepted_ordinal FROM engine_key_work INDEXED BY idx_engine_key_work_page
      WHERE reducer_kind = ?1 AND canonical_id = ?2
      ORDER BY accepted_ordinal LIMIT 1";

/// Complete a consumed page (same transaction as the state commit).
pub const DELETE_WORK_PAGE_STATEMENT: &str =
    "DELETE FROM engine_key_work INDEXED BY idx_engine_key_work_page
      WHERE reducer_kind = ?1 AND canonical_id = ?2 AND accepted_ordinal <= ?3";

/// Load one keyed reducer's durable state row.
pub const LOAD_REDUCER_STATE_STATEMENT: &str =
    "SELECT algorithm_version, through_accepted_ordinal, through_cursor, applied_event_count,
            last_input_sha256, state_sha256, state_bytes
       FROM engine_reducer_states INDEXED BY idx_engine_reducer_states_identity
      WHERE reducer_kind = ?1 AND canonical_id = ?2";

/// A promoted event's affected keys (bounded at
/// [`super::events::MAX_AFFECTED_KEYS_PER_EVENT`] rows per cursor).
pub const PROMOTED_KEYS_STATEMENT: &str =
    "SELECT kind, canonical_id FROM engine_affected_keys INDEXED BY idx_engine_affected_keys_cursor
      WHERE cursor = ?1 ORDER BY key_ordinal";

/// Read one dirty mark by identity (publication upsert + completion update).
pub const DIRTY_KEY_LOOKUP_STATEMENT: &str =
    "SELECT dirty_row, pending_count, first_pending_ordinal, last_pending_ordinal
       FROM engine_dirty_keys INDEXED BY idx_engine_dirty_keys_identity
      WHERE reducer_kind = ?1 AND canonical_id = ?2";

/// Frozen at version 1 — later schema changes are new numbered migrations,
/// never edits here (base-DDL rule).
const V1_DDL: &str = "
CREATE TABLE IF NOT EXISTS engine_meta (
    key   TEXT PRIMARY KEY NOT NULL,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS engine_events (
    cursor             INTEGER PRIMARY KEY AUTOINCREMENT,
    source_role        TEXT NOT NULL,
    source_incarnation TEXT NOT NULL,
    source_sequence    INTEGER NOT NULL,
    event_id           TEXT NOT NULL,
    event_kind         TEXT NOT NULL,
    event_version      INTEGER NOT NULL,
    event_wall_ms      INTEGER,
    event_mono_ms      INTEGER,
    ingest_wall_ms     INTEGER NOT NULL,
    affected_key_count INTEGER NOT NULL,
    event_bytes        BLOB NOT NULL,
    application_state  TEXT NOT NULL,
    accepted_ms        INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_events_event_id
    ON engine_events(event_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_events_source_sequence
    ON engine_events(source_role, source_incarnation, source_sequence);
CREATE INDEX IF NOT EXISTS idx_engine_events_source_state_sequence
    ON engine_events(source_role, source_incarnation, application_state, source_sequence);
CREATE TABLE IF NOT EXISTS engine_affected_keys (
    cursor       INTEGER NOT NULL,
    key_ordinal  INTEGER NOT NULL,
    kind         TEXT NOT NULL,
    canonical_id TEXT NOT NULL,
    PRIMARY KEY (cursor, key_ordinal)
);
CREATE INDEX IF NOT EXISTS idx_engine_affected_keys_identity
    ON engine_affected_keys(kind, canonical_id, cursor);
CREATE TABLE IF NOT EXISTS engine_event_sources (
    source_row                INTEGER PRIMARY KEY AUTOINCREMENT,
    source_role               TEXT NOT NULL,
    source_incarnation        TEXT NOT NULL,
    accepted_through_sequence INTEGER NOT NULL,
    highest_seen_sequence     INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_event_sources_identity
    ON engine_event_sources(source_role, source_incarnation);
CREATE TABLE IF NOT EXISTS engine_event_gaps (
    gap_id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    source_role            TEXT NOT NULL,
    source_incarnation     TEXT NOT NULL,
    first_missing_sequence INTEGER NOT NULL,
    last_missing_sequence  INTEGER NOT NULL,
    detected_cursor        INTEGER NOT NULL,
    detected_ms            INTEGER NOT NULL,
    state                  TEXT NOT NULL,
    closed_cursor          INTEGER,
    closed_ms              INTEGER
);
CREATE INDEX IF NOT EXISTS idx_engine_event_gaps_open_lookup
    ON engine_event_gaps(source_role, source_incarnation, state, first_missing_sequence);
CREATE TABLE IF NOT EXISTS engine_apply_receipts (
    receipt_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id           TEXT NOT NULL,
    cursor             INTEGER NOT NULL,
    source_role        TEXT NOT NULL,
    source_incarnation TEXT NOT NULL,
    source_sequence    INTEGER NOT NULL,
    disposition        TEXT NOT NULL,
    applied_ms         INTEGER NOT NULL,
    payload_sha256     TEXT NOT NULL,
    result_sha256      TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_apply_receipts_event_id
    ON engine_apply_receipts(event_id);
";

/// Engine migration 2 (0.3.4-B2b / SM1b): keyed-reducer materialization.
/// Applied to a fresh mint after `V1_DDL` and to an upgrading v1 store, so an
/// upgraded database and a fresh one share one schema shape (base-DDL rule:
/// `V1_DDL` itself never changes).
const V2_MIGRATION_DDL: &str = "
ALTER TABLE engine_events ADD COLUMN accepted_ordinal INTEGER;
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_events_accepted_ordinal
    ON engine_events(accepted_ordinal) WHERE accepted_ordinal IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_engine_affected_keys_cursor
    ON engine_affected_keys(cursor, key_ordinal);
CREATE TABLE IF NOT EXISTS engine_reducer_states (
    state_row                INTEGER PRIMARY KEY AUTOINCREMENT,
    reducer_kind             TEXT NOT NULL,
    canonical_id             TEXT NOT NULL,
    algorithm_version        INTEGER NOT NULL,
    through_accepted_ordinal INTEGER NOT NULL,
    through_cursor           INTEGER NOT NULL,
    applied_event_count      INTEGER NOT NULL,
    last_input_sha256        TEXT NOT NULL,
    state_sha256             TEXT NOT NULL,
    state_bytes              BLOB NOT NULL,
    updated_ms               INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_reducer_states_identity
    ON engine_reducer_states(reducer_kind, canonical_id);
CREATE TABLE IF NOT EXISTS engine_key_work (
    work_row         INTEGER PRIMARY KEY AUTOINCREMENT,
    reducer_kind     TEXT NOT NULL,
    canonical_id     TEXT NOT NULL,
    accepted_ordinal INTEGER NOT NULL,
    cursor           INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_key_work_page
    ON engine_key_work(reducer_kind, canonical_id, accepted_ordinal);
CREATE TABLE IF NOT EXISTS engine_dirty_keys (
    dirty_row             INTEGER PRIMARY KEY AUTOINCREMENT,
    reducer_kind          TEXT NOT NULL,
    canonical_id          TEXT NOT NULL,
    pending_count         INTEGER NOT NULL,
    first_pending_ordinal INTEGER NOT NULL,
    last_pending_ordinal  INTEGER NOT NULL,
    marked_ms             INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_dirty_keys_identity
    ON engine_dirty_keys(reducer_kind, canonical_id);
CREATE INDEX IF NOT EXISTS idx_engine_dirty_keys_claim
    ON engine_dirty_keys(first_pending_ordinal);
CREATE TABLE IF NOT EXISTS engine_consumer_cursors (
    consumer                TEXT PRIMARY KEY NOT NULL,
    applied_through_ordinal INTEGER NOT NULL
);
";

/// Engine migration 3 (0.3.4-B2c / SM1c): durable semantic timers and the
/// retention receipt. Applied to a fresh mint after `V2_MIGRATION_DDL` and to
/// an upgrading v1/v2 store, so an upgraded database and a fresh one share
/// one schema shape (base-DDL rule: earlier DDL never changes).
///
/// Timer rows are self-contained (payload columns denormalized) so firing
/// never joins back to a possibly-pruned arming event; `armed_cursor` /
/// `fired_cursor` are audit provenance only and may dangle after retention.
const V3_MIGRATION_DDL: &str = "
CREATE TABLE IF NOT EXISTS engine_timers (
    timer_id           TEXT PRIMARY KEY NOT NULL CHECK(length(timer_id) = 64),
    owner_kind         TEXT NOT NULL CHECK(length(owner_kind) > 0),
    owner_canonical_id TEXT NOT NULL CHECK(length(owner_canonical_id) > 0),
    timer_kind         TEXT NOT NULL
        CHECK(timer_kind IN ('window-reset', 'cooldown-expiry', 'retry-eligibility')),
    idempotency_key    TEXT NOT NULL CHECK(length(idempotency_key) > 0),
    semantic_key       TEXT NOT NULL CHECK(length(semantic_key) > 0),
    provider           TEXT NOT NULL CHECK(length(provider) > 0),
    account            TEXT NOT NULL CHECK(length(account) > 0),
    window_label       TEXT NOT NULL CHECK(window_label IN ('5h', '7d')),
    family             TEXT,
    due_wall_ms        INTEGER NOT NULL CHECK(due_wall_ms > 0),
    armed_cursor       INTEGER NOT NULL CHECK(armed_cursor > 0),
    armed_ms           INTEGER NOT NULL CHECK(armed_ms > 0),
    state              TEXT NOT NULL CHECK(state IN ('pending', 'fired')),
    fired_ms           INTEGER,
    fired_cursor       INTEGER,
    CHECK((timer_kind = 'cooldown-expiry' AND family IS NOT NULL AND length(family) > 0)
       OR (timer_kind <> 'cooldown-expiry' AND family IS NULL)),
    CHECK((state = 'pending' AND fired_ms IS NULL AND fired_cursor IS NULL)
       OR (state = 'fired' AND fired_ms > 0 AND fired_cursor > 0)),
    UNIQUE(owner_kind, owner_canonical_id, timer_kind, idempotency_key)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_timers_identity
    ON engine_timers(timer_id);
CREATE INDEX IF NOT EXISTS idx_engine_timers_due
    ON engine_timers(due_wall_ms, timer_id) WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS idx_engine_timers_fired
    ON engine_timers(fired_ms, timer_id) WHERE state = 'fired';
CREATE INDEX IF NOT EXISTS idx_engine_event_gaps_closed
    ON engine_event_gaps(closed_ms, gap_id) WHERE state = 'closed';
CREATE INDEX IF NOT EXISTS idx_engine_key_work_ordinal
    ON engine_key_work(accepted_ordinal);
CREATE TABLE IF NOT EXISTS engine_retention (
    slot                   INTEGER PRIMARY KEY CHECK(slot = 0),
    pruned_through_ordinal INTEGER NOT NULL CHECK(pruned_through_ordinal >= 0),
    last_cutoff_wall_ms    INTEGER NOT NULL CHECK(last_cutoff_wall_ms >= 0),
    last_run_wall_ms       INTEGER NOT NULL CHECK(last_run_wall_ms >= 0),
    cycles                 INTEGER NOT NULL CHECK(cycles >= 0),
    events_pruned_total    INTEGER NOT NULL CHECK(events_pruned_total >= 0),
    timers_pruned_total    INTEGER NOT NULL CHECK(timers_pruned_total >= 0),
    gaps_pruned_total      INTEGER NOT NULL CHECK(gaps_pruned_total >= 0)
);
INSERT OR IGNORE INTO engine_retention(
    slot, pruned_through_ordinal, last_cutoff_wall_ms, last_run_wall_ms,
    cycles, events_pruned_total, timers_pruned_total, gaps_pruned_total
) VALUES (0, 0, 0, 0, 0, 0, 0, 0);
";

/// Engine migration 4 (0.3.4-B2d / SM1d): monitor continuity — the bounded
/// per-key compact record registry, the bounded delta tail, last-complete
/// artifact custody, and the single-slot materialization/trip authority.
/// Applied to a fresh mint after `V3_MIGRATION_DDL` and to an upgrading
/// v1/v2/v3 store, so an upgraded database and a fresh one share one schema
/// shape (base-DDL rule: earlier DDL never changes).
///
/// Bounds (mirroring the frozen `feat/reconciler-phase2-build @ 8783b61f`
/// monitor tables): records are one row per keyed reducer (key-domain PK);
/// the delta tail is pruned to `MONITOR_DELTA_BATCH_LIMIT` rows /
/// `MONITOR_DELTA_BYTE_LIMIT` bytes inside every emitting transaction;
/// artifacts hold at most the current + previous generation (custody delete
/// in the publish transaction); the authority is a single fixed slot.
const V4_MIGRATION_DDL: &str = "
CREATE TABLE IF NOT EXISTS engine_monitor_records (
    reducer_kind     TEXT NOT NULL CHECK(length(reducer_kind) > 0),
    canonical_id     TEXT NOT NULL CHECK(length(canonical_id) > 0),
    through_accepted_ordinal INTEGER NOT NULL CHECK(through_accepted_ordinal > 0),
    through_cursor   INTEGER NOT NULL CHECK(through_cursor > 0),
    record_sha256    TEXT NOT NULL CHECK(length(record_sha256) = 64),
    record_bytes     BLOB NOT NULL,
    record_bytes_len INTEGER NOT NULL CHECK(record_bytes_len > 0),
    updated_ms       INTEGER NOT NULL CHECK(updated_ms > 0),
    PRIMARY KEY (reducer_kind, canonical_id)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_monitor_records_identity
    ON engine_monitor_records(reducer_kind, canonical_id);
CREATE INDEX IF NOT EXISTS idx_engine_monitor_records_updated
    ON engine_monitor_records(updated_ms, reducer_kind, canonical_id);
CREATE TABLE IF NOT EXISTS engine_monitor_deltas (
    delta_cursor     INTEGER NOT NULL CHECK(delta_cursor > 0),
    reducer_kind     TEXT NOT NULL CHECK(length(reducer_kind) > 0),
    canonical_id     TEXT NOT NULL CHECK(length(canonical_id) > 0),
    through_accepted_ordinal INTEGER NOT NULL CHECK(through_accepted_ordinal > 0),
    through_cursor   INTEGER NOT NULL CHECK(through_cursor > 0),
    record_sha256    TEXT NOT NULL CHECK(length(record_sha256) = 64),
    record_bytes     BLOB NOT NULL,
    record_bytes_len INTEGER NOT NULL CHECK(record_bytes_len > 0),
    emitted_ms       INTEGER NOT NULL CHECK(emitted_ms > 0)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_monitor_deltas_cursor
    ON engine_monitor_deltas(delta_cursor);
CREATE TABLE IF NOT EXISTS engine_monitor_artifacts (
    artifact_generation  INTEGER NOT NULL CHECK(artifact_generation > 0),
    snapshot_version     INTEGER NOT NULL,
    through_delta_cursor INTEGER NOT NULL CHECK(through_delta_cursor >= 0),
    through_accepted_ordinal INTEGER NOT NULL CHECK(through_accepted_ordinal >= 0),
    snapshot_sha256      TEXT NOT NULL CHECK(length(snapshot_sha256) = 64),
    snapshot_bytes       BLOB NOT NULL,
    health_state         TEXT NOT NULL CHECK(health_state IN
        ('current','lagging','rebuilding','faulted','tripped')),
    built_by_incarnation TEXT NOT NULL CHECK(length(built_by_incarnation) > 0),
    created_ms           INTEGER NOT NULL CHECK(created_ms > 0)
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_engine_monitor_artifacts_generation
    ON engine_monitor_artifacts(artifact_generation);
CREATE INDEX IF NOT EXISTS idx_engine_event_gaps_open_count
    ON engine_event_gaps(gap_id) WHERE state = 'open';
CREATE INDEX IF NOT EXISTS idx_engine_dirty_keys_age
    ON engine_dirty_keys(marked_ms, reducer_kind, canonical_id);
CREATE TABLE IF NOT EXISTS engine_monitor_authority (
    authority_id INTEGER PRIMARY KEY CHECK(authority_id = 1),
    next_artifact_generation INTEGER NOT NULL CHECK(next_artifact_generation > 0),
    current_artifact_generation INTEGER NOT NULL CHECK(current_artifact_generation >= 0),
    previous_artifact_generation INTEGER NOT NULL CHECK(previous_artifact_generation >= 0),
    through_delta_cursor INTEGER NOT NULL CHECK(through_delta_cursor >= 0),
    latest_delta_cursor INTEGER NOT NULL CHECK(latest_delta_cursor >= 0),
    retained_delta_count INTEGER NOT NULL CHECK(retained_delta_count >= 0),
    retained_delta_bytes INTEGER NOT NULL CHECK(retained_delta_bytes >= 0),
    trip_state TEXT NOT NULL CHECK(trip_state IN ('closed','degraded','tripped','half-open')),
    trip_reason TEXT,
    tripped_at_ms INTEGER,
    recovery_eligible_since_ms INTEGER,
    consecutive_failures INTEGER NOT NULL CHECK(consecutive_failures >= 0),
    last_failure_code TEXT,
    last_failure_ms INTEGER,
    probe_attempt INTEGER NOT NULL CHECK(probe_attempt >= 0),
    next_probe_ms INTEGER,
    last_probe_ms INTEGER,
    last_probe_result TEXT,
    claim_token INTEGER,
    claim_kind TEXT CHECK(claim_kind IN ('build','probe')),
    claim_claimed_ms INTEGER,
    claim_expires_ms INTEGER,
    claimed_current_generation INTEGER,
    claimed_through_delta_cursor INTEGER,
    claimed_target_delta_cursor INTEGER,
    next_build_ms INTEGER NOT NULL CHECK(next_build_ms >= 0),
    updated_ms INTEGER NOT NULL CHECK(updated_ms >= 0)
);
INSERT OR IGNORE INTO engine_monitor_authority(
    authority_id, next_artifact_generation, current_artifact_generation,
    previous_artifact_generation, through_delta_cursor, latest_delta_cursor,
    retained_delta_count, retained_delta_bytes, trip_state,
    consecutive_failures, probe_attempt, next_build_ms, updated_ms
) VALUES (1, 1, 0, 0, 0, 0, 0, 0, 'closed', 0, 0, 0, 0);
INSERT OR IGNORE INTO engine_meta(key, value) VALUES ('monitor_delta_head', '0');
INSERT OR IGNORE INTO engine_meta(key, value) VALUES ('monitor_claim_seq', '0');
";

/// Engine migration 5 (Lanes W15 T1/T2): the lane-bus tables. Neither is
/// read by any actuator decision path. `lane_addresses` is key-domain bounded
/// (one row per exact `lanes/<ws>/<id>` trace, held at ≤ `REGISTRY_CAP` by
/// the registry flush); `lane_messages` metadata is pruned by age, acked and
/// expired rows only ([`LANE_MESSAGES_METADATA_DELETE_STATEMENT`], run
/// unlatched by the inbox's expire step). Every statement is `IF NOT EXISTS`, so
/// [`StateEngineStore::ensure_lane_bus_schema`] re-applies it as the
/// lane-bus repair. `client_last_seen_ms` is the primary client's OWN last
/// sighting (the registry restores its membership from it, so a restart never
/// extends a client's authority past its own `REGISTRY_TTL_MS`).
const V5_MIGRATION_DDL: &str = "
CREATE TABLE IF NOT EXISTS lane_addresses (
    trace               TEXT PRIMARY KEY,
    address             TEXT,
    harness             TEXT NOT NULL,
    client_id           TEXT NOT NULL,
    host                TEXT,
    first_seen_ms       INTEGER NOT NULL,
    last_seen_ms        INTEGER NOT NULL,
    last_model          TEXT,
    requests_24h        INTEGER NOT NULL DEFAULT 0,
    client_last_seen_ms INTEGER NOT NULL DEFAULT 0
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS lane_addresses_last_seen ON lane_addresses(last_seen_ms);
CREATE TABLE IF NOT EXISTS lane_messages (
    id           TEXT PRIMARY KEY,
    from_trace   TEXT NOT NULL,
    to_trace     TEXT NOT NULL,
    state        TEXT NOT NULL,
    text         TEXT,
    text_bytes   INTEGER NOT NULL,
    queued_ms    INTEGER NOT NULL,
    expires_ms   INTEGER NOT NULL,
    delivered_ms INTEGER,
    acked_ms     INTEGER
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS lane_messages_to_state ON lane_messages(to_trace, state, queued_ms);
CREATE INDEX IF NOT EXISTS lane_messages_expires ON lane_messages(expires_ms);
CREATE INDEX IF NOT EXISTS lane_messages_metadata_expires ON lane_messages(expires_ms)
    WHERE state IN ('acked', 'expired');
CREATE INDEX IF NOT EXISTS lane_messages_live_to ON lane_messages(to_trace, queued_ms)
    WHERE state IN ('queued', 'delivered');
";

/// Lane-bus custody migration (lanes2 Round 1 D2, INT-07; Linear BEY-6988),
/// inside engine schema 5: `lane_message_operations`, the `(scope, operation
/// id) -> message id` custody record of an idempotent `PUT
/// /v1/lanes/message-operations/<operation id>`, written in the SAME
/// transaction (under `synchronous = FULL`) as its `lane_messages` row, with
/// the committing build's `source_revision`. Not actuator state and never
/// read by a decision path. Additive and idempotent (`IF NOT EXISTS`) rather
/// than a schema-version bump: a version bump would make every older binary
/// refuse the store (`SchemaAhead`) and detach the WHOLE actuator engine for
/// a lane-bus-only table, while an older binary simply ignores this one —
/// and, since it does not serve the `PUT` route, answers a create there with
/// a 404/405 instead of minting (rollback never turns a retry into a new
/// send). Applied with
/// `V5_MIGRATION_DDL` on a fresh mint and on every upgrade, and to an
/// existing v5 store by [`StateEngineStore::ensure_lane_bus_custody_schema`]
/// (the inbox open only) — never by the fail-closed open of a v5 store. Its
/// shape is versioned in `engine_meta` ([`LANE_BUS_CUSTODY_SHAPE_KEY`],
/// [`LANE_BUS_CUSTODY_SHAPE`]) and probed by preparing every statement the
/// custody path executes. Key-domain bounded (`PRIMARY KEY (scope,
/// operation_id)` with the acting lane inside `scope`,
/// `OPERATION_MAX_ROWS`); receipts become tombstones past the retry horizon
/// and tombstones are pruned, state-guarded, past their retention by the
/// inbox's own unlatched maintenance step.
const LANE_BUS_CUSTODY_DDL: &str = "
CREATE TABLE IF NOT EXISTS lane_message_operations (
    scope          TEXT NOT NULL,
    operation_id   TEXT NOT NULL,
    payload_digest TEXT NOT NULL,
    message_id     TEXT NOT NULL,
    state          TEXT NOT NULL,
    issued_ms      INTEGER NOT NULL,
    committed_ms   INTEGER NOT NULL,
    from_trace     TEXT NOT NULL,
    to_trace       TEXT,
    expires_ms     INTEGER,
    source_revision TEXT NOT NULL,
    PRIMARY KEY (scope, operation_id)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS lane_message_operations_receipts
    ON lane_message_operations(issued_ms) WHERE state = 'receipt';
CREATE INDEX IF NOT EXISTS lane_message_operations_tombstones
    ON lane_message_operations(issued_ms) WHERE state = 'tombstone';
";

/// `engine_meta` key holding the highest allocated acceptance ordinal. The
/// apply transaction allocates the next ordinal from here; keeping it in meta
/// makes allocation explicit and transactional instead of relying on an
/// index-max scan.
const ACCEPTED_ORDINAL_HEAD_KEY: &str = "accepted_ordinal_head";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventDisposition {
    Accepted,
    Quarantined,
    /// A replay recognized as already-applied by the never-pruned per-source
    /// watermark AFTER retention removed its rows (B2c). Never stored: no
    /// durable row carries this value, and the receipt-identity fields on the
    /// returned [`ApplyReceipt`] are zero/empty because the original receipt
    /// is outside the audit window. Beyond that window a mutated replay is
    /// indistinguishable from an identical one — the guarantee that survives
    /// retention is no-second-fold, not content re-verification.
    PrunedDuplicate,
}

impl EventDisposition {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Quarantined => "quarantined",
            Self::PrunedDuplicate => "pruned-duplicate",
        }
    }

    fn parse(value: &str) -> Result<Self, ApplyError> {
        match value {
            "accepted" => Ok(Self::Accepted),
            "quarantined" => Ok(Self::Quarantined),
            _ => Err(ApplyError::Corrupt("engine_apply_receipts.disposition")),
        }
    }
}

/// The durable outcome of one apply. On replay the identity fields
/// (`cursor`, `source_sequence`, `disposition`, `applied_ms`,
/// `result_sha256`) come verbatim from the ORIGINAL durable receipt;
/// `accepted_through_sequence` reports the source's current watermark and
/// `promoted_cursors` is empty because a replay performs no work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApplyReceipt {
    pub cursor: u64,
    pub event_id: String,
    pub source_sequence: u64,
    pub disposition: EventDisposition,
    pub applied_ms: u64,
    pub result_sha256: String,
    pub accepted_through_sequence: u64,
    pub promoted_cursors: Vec<u64>,
    /// Acceptance ordinals this apply allocated (the applied event's, then
    /// each promoted event's, in acceptance order) — the durable fold order
    /// the keyed reducers consume. Empty on replay and on quarantine.
    pub published_ordinals: Vec<u64>,
    pub replayed: bool,
}

#[derive(Debug)]
pub enum ApplyError {
    /// The event failed its own contract validation; nothing was written.
    Event(EventError),
    /// Same source sequence, different content — a permanent provenance
    /// conflict, never a duplicate.
    ProvenanceConflict {
        source_sequence: u64,
    },
    /// The per-source quarantine ceiling would be exceeded.
    QuarantineCeiling {
        ceiling: usize,
    },
    /// A sequence at or below the highest seen has no open gap to land in —
    /// fail closed rather than guess.
    MissingGap {
        source_sequence: u64,
    },
    /// A durable row failed its own shape contract.
    Corrupt(&'static str),
    Storage(rusqlite::Error),
}

impl std::fmt::Display for ApplyError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Event(error) => write!(formatter, "invalid engine event: {error}"),
            Self::ProvenanceConflict { source_sequence } => write!(
                formatter,
                "source sequence {source_sequence} already carries different content"
            ),
            Self::QuarantineCeiling { ceiling } => write!(
                formatter,
                "per-source quarantine ceiling {ceiling} reached; refusing further out-of-order events"
            ),
            Self::MissingGap { source_sequence } => write!(
                formatter,
                "source sequence {source_sequence} is below the highest seen but no open gap contains it"
            ),
            Self::Corrupt(what) => write!(formatter, "durable engine row failed its contract: {what}"),
            Self::Storage(error) => write!(formatter, "engine store failure: {error}"),
        }
    }
}

impl std::error::Error for ApplyError {}

impl From<rusqlite::Error> for ApplyError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

impl From<EventError> for ApplyError {
    fn from(value: EventError) -> Self {
        Self::Event(value)
    }
}

/// Bind a u64 into SQLite's signed 64-bit space, refusing the impossible
/// upper half instead of wrapping.
fn db_i64(value: u64, what: &'static str) -> Result<i64, ApplyError> {
    i64::try_from(value).map_err(|_| ApplyError::Corrupt(what))
}

fn db_i64_opt(value: Option<u64>, what: &'static str) -> Result<Option<i64>, ApplyError> {
    value.map(|inner| db_i64(inner, what)).transpose()
}

/// Read a durable non-negative integer back into u64.
fn db_u64(value: i64, what: &'static str) -> Result<u64, ApplyError> {
    u64::try_from(value).map_err(|_| ApplyError::Corrupt(what))
}

#[derive(Debug)]
pub enum StoreOpenError {
    /// OpenSSL initialization was refused before SQLite opened the store.
    CryptoInit(String),
    /// The on-disk schema version is newer than this binary understands.
    SchemaAhead {
        on_disk: u32,
        supported: u32,
    },
    /// A required index is absent — refuse rather than run unbounded scans.
    MissingIndex(&'static str),
    /// A hot statement no longer prepares against its named index.
    IndexProbe {
        statement: &'static str,
        error: rusqlite::Error,
    },
    /// The v1→v2 ordinal/work/dirty backfill found a row violating its own
    /// durable contract — refuse rather than materialize from corrupt input.
    MigrationBackfill,
    Storage(rusqlite::Error),
}

impl std::fmt::Display for StoreOpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::CryptoInit(detail) => write!(
                formatter,
                "state-engine crypto initialization refused: {detail}"
            ),
            Self::SchemaAhead { on_disk, supported } => write!(
                formatter,
                "state-engine schema {on_disk} is ahead of supported {supported}; refusing"
            ),
            Self::MissingIndex(name) => {
                write!(formatter, "state-engine required index {name} is missing")
            }
            Self::IndexProbe { statement, error } => write!(
                formatter,
                "state-engine indexed statement failed to prepare ({error}): {statement}"
            ),
            Self::MigrationBackfill => formatter.write_str(
                "state-engine v1->v2 backfill found a corrupt predecessor row; refusing",
            ),
            Self::Storage(error) => write!(formatter, "state-engine store failure: {error}"),
        }
    }
}

impl std::error::Error for StoreOpenError {}

impl From<rusqlite::Error> for StoreOpenError {
    fn from(value: rusqlite::Error) -> Self {
        Self::Storage(value)
    }
}

/// The durable engine store. One writer per process is the intended shape
/// (mirroring the ledger's one-`Arc`-writer discipline); this type is `Send`
/// but deliberately not `Clone`.
pub struct StateEngineStore {
    conn: Connection,
}

impl StateEngineStore {
    /// Open (creating if absent) the store at `path`, minting schema
    /// version 1 on a fresh file, refusing a future on-disk version, and
    /// probing every required index and hot statement before returning.
    pub fn open(path: &Path) -> Result<Self, StoreOpenError> {
        crypto_init(
            &path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join("openssl-modules"),
        )
        .map_err(|error| StoreOpenError::CryptoInit(error.to_string()))?;
        let mut conn = Connection::open(path)?;
        conn.pragma_update(None, "journal_mode", "wal")?;
        conn.pragma_update(None, "synchronous", "normal")?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;

        // A fresh file has no engine_meta table at all; only that exact shape
        // is "fresh" — any other read failure propagates.
        let meta_exists: Option<String> = conn
            .query_row(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'engine_meta'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        let on_disk: Option<u32> = if meta_exists.is_some() {
            conn.query_row(
                "SELECT value FROM engine_meta WHERE key = 'schema_version'",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()?
            .map(|raw| raw.parse::<u32>().unwrap_or(u32::MAX))
        } else {
            None
        };
        match on_disk {
            None => {
                let tx = conn.transaction()?;
                tx.execute_batch(V1_DDL)?;
                tx.execute_batch(V2_MIGRATION_DDL)?;
                tx.execute_batch(V3_MIGRATION_DDL)?;
                tx.execute_batch(V4_MIGRATION_DDL)?;
                tx.execute_batch(V5_MIGRATION_DDL)?;
                tx.execute_batch(LANE_BUS_CUSTODY_DDL)?;
                tx.execute(
                    "INSERT OR REPLACE INTO engine_meta(key, value) VALUES (?1, '0')",
                    params![ACCEPTED_ORDINAL_HEAD_KEY],
                )?;
                tx.execute(
                    "INSERT OR REPLACE INTO engine_meta(key, value)
                     VALUES ('schema_version', ?1)",
                    params![STATE_ENGINE_SCHEMA_VERSION.to_string()],
                )?;
                tx.commit()?;
            }
            Some(1) => {
                // Engine migrations 2 + 3 + 4 in one transaction: the DDL, the
                // ordinal/work/dirty backfill for already-accepted events (in
                // cursor order — the v1 store recorded no finer acceptance
                // order), the timer backfill (ordinal order), the monitor
                // record/delta backfill (from the durable reducer-state rows,
                // identity order), and the version stamp. A migration is a
                // one-time O(table) pass by design; the per-poll paths stay
                // bounded.
                let tx = conn.transaction()?;
                tx.execute_batch(V2_MIGRATION_DDL)?;
                let head = backfill_acceptance_ordinals(&tx)
                    .map_err(|_| StoreOpenError::MigrationBackfill)?;
                tx.execute(
                    "INSERT OR REPLACE INTO engine_meta(key, value) VALUES (?1, ?2)",
                    params![ACCEPTED_ORDINAL_HEAD_KEY, head.to_string()],
                )?;
                tx.execute_batch(V3_MIGRATION_DDL)?;
                super::timers::backfill_timers(&tx)
                    .map_err(|_| StoreOpenError::MigrationBackfill)?;
                tx.execute_batch(V4_MIGRATION_DDL)?;
                tx.execute_batch(V5_MIGRATION_DDL)?;
                tx.execute_batch(LANE_BUS_CUSTODY_DDL)?;
                tx.execute(
                    "INSERT OR REPLACE INTO engine_meta(key, value)
                     VALUES ('schema_version', ?1)",
                    params![STATE_ENGINE_SCHEMA_VERSION.to_string()],
                )?;
                tx.commit()?;
            }
            Some(2) => {
                // Engine migrations 3 + 4: one transaction owns the DDL, the
                // timer backfill for already-accepted events (acceptance-
                // ordinal order — the durable fold order), the monitor
                // record/delta backfill, and the version stamp, so an
                // upgraded v2 predecessor arms and materializes exactly what
                // a fresh replay would.
                let tx = conn.transaction()?;
                tx.execute_batch(V3_MIGRATION_DDL)?;
                super::timers::backfill_timers(&tx)
                    .map_err(|_| StoreOpenError::MigrationBackfill)?;
                tx.execute_batch(V4_MIGRATION_DDL)?;
                tx.execute_batch(V5_MIGRATION_DDL)?;
                tx.execute_batch(LANE_BUS_CUSTODY_DDL)?;
                tx.execute(
                    "INSERT OR REPLACE INTO engine_meta(key, value)
                     VALUES ('schema_version', ?1)",
                    params![STATE_ENGINE_SCHEMA_VERSION.to_string()],
                )?;
                tx.commit()?;
            }
            Some(3) => {
                // Engine migration 4: one transaction owns the DDL, the
                // monitor record/delta backfill from the durable
                // reducer-state rows (identity order, `updated_ms` reused
                // verbatim — clocks are inputs and a migration has none), and
                // the version stamp, so an upgraded v3 predecessor
                // materializes exactly the monitor records a fresh replay
                // would.
                let tx = conn.transaction()?;
                tx.execute_batch(V4_MIGRATION_DDL)?;
                tx.execute_batch(V5_MIGRATION_DDL)?;
                tx.execute_batch(LANE_BUS_CUSTODY_DDL)?;
                tx.execute(
                    "INSERT OR REPLACE INTO engine_meta(key, value)
                     VALUES ('schema_version', ?1)",
                    params![STATE_ENGINE_SCHEMA_VERSION.to_string()],
                )?;
                tx.commit()?;
            }
            Some(4) => {
                // Engine migration 5 (Lanes W15): the two lane-bus tables and
                // their indexes, no backfill (both start empty), and the
                // version stamp in one transaction.
                let tx = conn.transaction()?;
                tx.execute_batch(V5_MIGRATION_DDL)?;
                tx.execute_batch(LANE_BUS_CUSTODY_DDL)?;
                tx.execute(
                    "INSERT OR REPLACE INTO engine_meta(key, value)
                     VALUES ('schema_version', ?1)",
                    params![STATE_ENGINE_SCHEMA_VERSION.to_string()],
                )?;
                tx.commit()?;
            }
            Some(version) if version == STATE_ENGINE_SCHEMA_VERSION => {}
            Some(version) => {
                return Err(StoreOpenError::SchemaAhead {
                    on_disk: version,
                    supported: STATE_ENGINE_SCHEMA_VERSION,
                });
            }
        }

        let store = Self { conn };
        store.probe_required_indexes()?;
        Ok(store)
    }

    /// Fail closed unless every required index exists AND every hot statement
    /// prepares against its named index.
    fn probe_required_indexes(&self) -> Result<(), StoreOpenError> {
        for index in REQUIRED_EVENT_INDEXES {
            let present: Option<String> = self
                .conn
                .query_row(
                    "SELECT name FROM sqlite_master WHERE type = 'index' AND name = ?1",
                    params![index],
                    |row| row.get(0),
                )
                .optional()?;
            if present.is_none() {
                return Err(StoreOpenError::MissingIndex(index));
            }
        }
        for statement in REQUIRED_INDEXED_STATEMENTS {
            if let Err(error) = self.conn.prepare(statement) {
                return Err(StoreOpenError::IndexProbe { statement, error });
            }
        }
        Ok(())
    }

    /// Apply one event: validate, then one write-once transaction.
    pub fn apply(&mut self, event: &EngineEvent) -> Result<ApplyReceipt, ApplyError> {
        event.validate()?;
        let encoded = super::events::encode_event(event)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let receipt = apply_in_transaction(&tx, event, &encoded)?;
        tx.commit()?;
        Ok(receipt)
    }

    /// The source's durable contiguous watermark (0 when never seen).
    pub fn accepted_through(&self, role: &str, incarnation: &str) -> Result<u64, ApplyError> {
        Ok(read_source(&self.conn, role, incarnation)?
            .map_or(0, |source| source.accepted_through_sequence))
    }

    /// Currently quarantined events for one source.
    pub fn quarantined_count(&self, role: &str, incarnation: &str) -> Result<u64, ApplyError> {
        quarantined_count(&self.conn, role, incarnation)
    }

    /// Open gaps for one source as `(first_missing, last_missing)` pairs.
    pub fn open_gaps(&self, role: &str, incarnation: &str) -> Result<Vec<(u64, u64)>, ApplyError> {
        let mut statement = self.conn.prepare(
            "SELECT first_missing_sequence, last_missing_sequence
               FROM engine_event_gaps INDEXED BY idx_engine_event_gaps_open_lookup
              WHERE source_role = ?1 AND source_incarnation = ?2 AND state = 'open'
              ORDER BY first_missing_sequence",
        )?;
        let rows = statement
            .query_map(params![role, incarnation], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, i64>(1)?))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(first, last)| {
                Ok((
                    db_u64(first, "engine_event_gaps.first_missing_sequence")?,
                    db_u64(last, "engine_event_gaps.last_missing_sequence")?,
                ))
            })
            .collect()
    }

    /// Total rows per table — the zero-new-rows oracle for replay tests.
    pub fn row_counts(&self) -> Result<std::collections::BTreeMap<&'static str, u64>, ApplyError> {
        let mut out = std::collections::BTreeMap::new();
        for table in [
            "engine_events",
            "engine_affected_keys",
            "engine_event_sources",
            "engine_event_gaps",
            "engine_apply_receipts",
            "engine_reducer_states",
            "engine_key_work",
            "engine_dirty_keys",
            "engine_consumer_cursors",
            "engine_timers",
            "engine_retention",
        ] {
            let count: i64 =
                self.conn
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })?;
            out.insert(table, db_u64(count, "row_counts")?);
        }
        Ok(out)
    }

    /// Decode one stored event by id (round-trip/durability oracle).
    pub fn event_by_id(&self, event_id: &str) -> Result<Option<EngineEvent>, ApplyError> {
        let bytes: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT event_bytes FROM engine_events
                    INDEXED BY idx_engine_events_event_id
                  WHERE event_id = ?1",
                params![event_id],
                |row| row.get(0),
            )
            .optional()?;
        match bytes {
            None => Ok(None),
            Some(bytes) => Ok(Some(super::events::decode_event(&bytes)?)),
        }
    }

    /// Currently dirty reducer keys as
    /// `(kind, canonical_id, pending_count, first_pending_ordinal)`, oldest
    /// first — the level-triggered durable queue's observable face.
    pub fn dirty_keys(&self) -> Result<Vec<(String, String, u64, u64)>, ApplyError> {
        let mut statement = self.conn.prepare(
            "SELECT reducer_kind, canonical_id, pending_count, first_pending_ordinal
               FROM engine_dirty_keys INDEXED BY idx_engine_dirty_keys_claim
              ORDER BY first_pending_ordinal",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(kind, id, pending, first)| {
                Ok((
                    kind,
                    id,
                    db_u64(pending, "engine_dirty_keys.pending_count")?,
                    db_u64(first, "engine_dirty_keys.first_pending_ordinal")?,
                ))
            })
            .collect()
    }

    /// A consumer's durable applied-through ordinal (0 when never seen).
    pub fn consumer_cursor(&self, consumer: &str) -> Result<u64, ApplyError> {
        let value: Option<i64> = self
            .conn
            .query_row(
                "SELECT applied_through_ordinal FROM engine_consumer_cursors
                  WHERE consumer = ?1",
                params![consumer],
                |row| row.get(0),
            )
            .optional()?;
        value.map_or(Ok(0), |v| {
            db_u64(v, "engine_consumer_cursors.applied_through_ordinal")
        })
    }

    /// The highest allocated acceptance ordinal.
    pub fn acceptance_ordinal_head(&self) -> Result<u64, ApplyError> {
        read_ordinal_head(&self.conn)
    }

    /// One page of ACCEPTED events strictly above `after_ordinal`, in
    /// acceptance order, as `(accepted_ordinal, event)`.
    ///
    /// `limit` is clamped to [`FLEET_EXPORT_PAGE_MAX`] — a caller cannot ask
    /// the serve process to decode an unbounded page — and the walk names
    /// `idx_engine_events_accepted_ordinal` explicitly, so a missing index
    /// fails to prepare rather than planning a table scan (the
    /// no-stats-planner rule: an index the planner declines is not a bound).
    ///
    /// Quarantined rows carry a NULL `accepted_ordinal` and are therefore
    /// never returned: only the durable accepted prefix is exportable.
    ///
    /// Driver: the RC agent's `fleet_export::FleetExporter` (W2). Nothing in
    /// the root crate reads this.
    pub fn accepted_events_after(
        &self,
        after_ordinal: u64,
        limit: usize,
    ) -> Result<Vec<(u64, EngineEvent)>, ApplyError> {
        let limit = limit.min(FLEET_EXPORT_PAGE_MAX);
        if limit == 0 {
            return Ok(Vec::new());
        }
        let mut statement = self.conn.prepare(ACCEPTED_AFTER_STATEMENT)?;
        let rows = statement
            .query_map(
                params![
                    db_i64(after_ordinal, "after_ordinal")?,
                    i64::try_from(limit).unwrap_or(FLEET_EXPORT_PAGE_MAX as i64)
                ],
                |row| Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?)),
            )?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(ordinal, bytes)| {
                Ok((
                    db_u64(ordinal, "engine_events.accepted_ordinal")?,
                    super::events::decode_event(&bytes)?,
                ))
            })
            .collect()
    }

    /// Advance a named consumer's durable cursor — the DEF-537 monotonic
    /// MAX-upsert, ONE statement, so a retry or an out-of-order caller can
    /// never move a cursor backwards and re-export a settled ordinal.
    pub fn advance_consumer_cursor(
        &mut self,
        consumer: &str,
        ordinal: u64,
    ) -> Result<(), ApplyError> {
        self.conn.execute(
            "INSERT INTO engine_consumer_cursors(consumer, applied_through_ordinal)
             VALUES (?1, ?2)
             ON CONFLICT(consumer) DO UPDATE SET
                 applied_through_ordinal =
                     MAX(applied_through_ordinal, excluded.applied_through_ordinal)",
            params![consumer, db_i64(ordinal, "ordinal")?],
        )?;
        Ok(())
    }

    /// The retention watermark: the highest acceptance ordinal whose event
    /// row has been pruned. An exporter whose cursor sits below this has
    /// LOST the range in between — the gap it must report rather than skip.
    pub fn retention_pruned_through(&self) -> Result<u64, ApplyError> {
        let value: i64 = self.conn.query_row(
            "SELECT pruned_through_ordinal FROM engine_retention WHERE slot = 0",
            [],
            |row| row.get(0),
        )?;
        db_u64(value, "engine_retention.pruned_through_ordinal")
    }

    /// Every materialized reducer state row as
    /// `((kind, canonical_id), (state_sha256, state_bytes))` — the
    /// byte-identity oracle for the differential replay gate.
    pub fn reducer_state_rows(&self) -> Result<ReducerStateRows, ApplyError> {
        let mut statement = self.conn.prepare(
            "SELECT reducer_kind, canonical_id, state_sha256, state_bytes
               FROM engine_reducer_states ORDER BY reducer_kind, canonical_id",
        )?;
        let rows = statement
            .query_map([], |row| {
                Ok((
                    (row.get::<_, String>(0)?, row.get::<_, String>(1)?),
                    (row.get::<_, String>(2)?, row.get::<_, Vec<u8>>(3)?),
                ))
            })?
            .collect::<Result<std::collections::BTreeMap<_, _>, _>>()?;
        Ok(rows)
    }

    /// The highest source sequence the store has seen for one
    /// `(role, incarnation)` producer — the durable continuation point the
    /// composition-root host ([`super::host`]) allocates its next actuator
    /// sequence from. 0 for a producer the store has never seen.
    pub fn highest_seen_sequence(
        &mut self,
        role: &str,
        incarnation: &str,
    ) -> Result<u64, ApplyError> {
        Ok(read_source(&self.conn, role, incarnation)?
            .map_or(0, |source| source.highest_seen_sequence))
    }

    /// Load ONE keyed reducer state through the pinned identity index — the
    /// bounded per-key readback the composition-root host uses to refresh the
    /// decision-read projection after a fold. Mirrors the dirty page
    /// transaction's decode discipline exactly: the stored digest and every
    /// identity/watermark field must agree or the row is refused, never
    /// reinterpreted.
    pub fn reducer_state(
        &mut self,
        kind: &str,
        canonical_id: &str,
    ) -> Result<Option<super::reducers::KeyedReducerState>, ApplyError> {
        /// One durable `engine_reducer_states` row as loaded (the same shape
        /// the dirty page transaction reads).
        type StoredStateRow = (i64, i64, i64, i64, String, String, Vec<u8>);
        let row: Option<StoredStateRow> = self
            .conn
            .prepare(LOAD_REDUCER_STATE_STATEMENT)?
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
        let Some((
            algorithm_version,
            through_ordinal,
            through_cursor,
            applied_count,
            last_input,
            stored_sha,
            bytes,
        )) = row
        else {
            return Ok(None);
        };
        if stored_sha != sha256_hex(&bytes) {
            return Err(ApplyError::Corrupt("engine_reducer_states.state_sha256"));
        }
        let algorithm_version = u32::try_from(algorithm_version)
            .map_err(|_| ApplyError::Corrupt("engine_reducer_states.algorithm_version"))?;
        let to_u64 = |value: i64, what: &'static str| -> Result<u64, ApplyError> {
            u64::try_from(value).map_err(|_| ApplyError::Corrupt(what))
        };
        super::reducers::KeyedReducerState::decode(
            kind,
            canonical_id,
            algorithm_version,
            to_u64(
                through_ordinal,
                "engine_reducer_states.through_accepted_ordinal",
            )?,
            to_u64(through_cursor, "engine_reducer_states.through_cursor")?,
            to_u64(applied_count, "engine_reducer_states.applied_event_count")?,
            &last_input,
            &bytes,
        )
        .map(Some)
        .map_err(|_| ApplyError::Corrupt("engine_reducer_states decode"))
    }

    /// Lane-bus schema probe and repair (engine migration 5). Re-applies the
    /// idempotent `V5_MIGRATION_DDL` — re-creating any missing lane-bus table
    /// or [`LANE_BUS_INDEXES`] index — then prepares every
    /// [`LANE_BUS_INDEXED_STATEMENTS`] statement. Run ONLY through
    /// `EngineHost::with_store_unlatched` (the lane registry's boot load; the
    /// inbox open): an error is that caller's, counted and never latching, so
    /// a lane-bus schema fault suspends the lane bus and nothing else. The
    /// custody table is NOT probed here (its own
    /// [`Self::ensure_lane_bus_custody_schema`], run by the inbox open only),
    /// so a custody fault can never suspend the registry write-behind.
    pub fn ensure_lane_bus_schema(&mut self) -> rusqlite::Result<()> {
        self.conn.execute_batch(V5_MIGRATION_DDL)?;
        for statement in LANE_BUS_INDEXED_STATEMENTS {
            self.conn.prepare(statement)?;
        }
        Ok(())
    }

    /// Lane-bus custody probe and repair (lanes2 D2), in ONE IMMEDIATE
    /// transaction: read the shape marker ([`LANE_BUS_CUSTODY_SHAPE_KEY`]);
    /// refuse a marker above [`LANE_BUS_CUSTODY_SHAPE`]; bring an unmarked
    /// existing table to the current shape (add `source_revision` when
    /// missing, append `|<from_trace>` to every scope — a one-time
    /// O(table) pass bounded by `OPERATION_MAX_ROWS`); apply the idempotent
    /// `LANE_BUS_CUSTODY_DDL` (re-creating the table or a
    /// [`LANE_BUS_CUSTODY_INDEXES`] index if missing); prepare EVERY
    /// [`LANE_BUS_CUSTODY_PROBE_STATEMENTS`] statement; stamp the marker.
    /// The ONLY path that brings the table to a store already at schema 5,
    /// called by the inbox open alone (never the registry's boot load), only
    /// through `EngineHost::with_store_unlatched`: an error suspends
    /// idempotent custody, never the registry, the W15 inbox or the engine.
    pub fn ensure_lane_bus_custody_schema(&mut self) -> rusqlite::Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let marker: Option<String> = tx
            .query_row(
                "SELECT value FROM engine_meta WHERE key = ?1",
                params![LANE_BUS_CUSTODY_SHAPE_KEY],
                |row| row.get(0),
            )
            .optional()?;
        let existed = tx
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type = 'table'
                  AND name = 'lane_message_operations'",
                [],
                |_| Ok(()),
            )
            .optional()?
            .is_some();
        match marker.as_deref().map(str::parse::<u32>) {
            Some(Ok(shape)) if shape == LANE_BUS_CUSTODY_SHAPE => {}
            Some(_) => {
                return Err(rusqlite::Error::SqliteFailure(
                    rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_MISMATCH),
                    Some(format!(
                        "lane_message_operations shape {:?} is not this build's shape \
                         {LANE_BUS_CUSTODY_SHAPE}; idempotent custody stays suspended",
                        marker.unwrap_or_default()
                    )),
                ))
            }
            None if existed => {
                let has_revision = tx
                    .prepare(
                        "SELECT 1 FROM pragma_table_info('lane_message_operations')
                          WHERE name = 'source_revision'",
                    )?
                    .exists([])?;
                if !has_revision {
                    tx.execute_batch(
                        "ALTER TABLE lane_message_operations
                           ADD COLUMN source_revision TEXT NOT NULL DEFAULT 'unrecorded'",
                    )?;
                }
                tx.execute(
                    "UPDATE lane_message_operations SET scope = scope || '|' || from_trace",
                    [],
                )?;
            }
            None => {}
        }
        tx.execute_batch(LANE_BUS_CUSTODY_DDL)?;
        for statement in LANE_BUS_CUSTODY_PROBE_STATEMENTS {
            tx.prepare(statement)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO engine_meta(key, value) VALUES (?1, ?2)",
            params![
                LANE_BUS_CUSTODY_SHAPE_KEY,
                LANE_BUS_CUSTODY_SHAPE.to_string()
            ],
        )?;
        tx.commit()
    }

    /// Connection seam for the sibling consumer module ([`super::dirty`]):
    /// one process-wide writer owns this store, and the reducer page
    /// transaction runs on the same connection as apply. Crate-visible since
    /// engine migration 5 so the lane-bus registry/inbox can run their own
    /// bounded statements under `EngineHost::with_store_unlatched`.
    pub(crate) fn connection(&mut self) -> &mut Connection {
        &mut self.conn
    }
}

/// Materialized reducer state keyed `(kind, canonical_id)` mapping to
/// `(state_sha256, state_bytes)` — the differential gate's byte-identity
/// oracle shape.
pub type ReducerStateRows = std::collections::BTreeMap<(String, String), (String, Vec<u8>)>;

/// Allocate the next acceptance ordinal from the durable head counter.
fn allocate_acceptance_ordinal(tx: &Transaction<'_>) -> Result<u64, ApplyError> {
    let head = read_ordinal_head(tx)?;
    let next = head
        .checked_add(1)
        .ok_or(ApplyError::Corrupt("accepted_ordinal_head overflow"))?;
    tx.execute(
        "INSERT OR REPLACE INTO engine_meta(key, value) VALUES (?1, ?2)",
        params![ACCEPTED_ORDINAL_HEAD_KEY, next.to_string()],
    )?;
    Ok(next)
}

pub(in crate::state_engine) fn read_ordinal_head(conn: &Connection) -> Result<u64, ApplyError> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT value FROM engine_meta WHERE key = ?1",
            params![ACCEPTED_ORDINAL_HEAD_KEY],
            |row| row.get(0),
        )
        .optional()?;
    raw.map_or(Ok(0), |raw| {
        raw.parse::<u64>()
            .map_err(|_| ApplyError::Corrupt("accepted_ordinal_head"))
    })
}

/// Publish one accepted event's reducer work: stamp its acceptance ordinal,
/// enqueue one durable work row per affected key, and upsert the dirty marks
/// — all inside the caller's apply/migration transaction.
fn enqueue_reducer_work<'k>(
    tx: &Transaction<'_>,
    ordinal: u64,
    cursor: u64,
    keys: impl Iterator<Item = (&'k str, &'k str)>,
    marked_ms: u64,
) -> Result<(), ApplyError> {
    tx.execute(
        "UPDATE engine_events SET accepted_ordinal = ?2 WHERE cursor = ?1",
        params![db_i64(cursor, "cursor")?, db_i64(ordinal, "ordinal")?],
    )?;
    for (kind, canonical_id) in keys {
        tx.execute(
            "INSERT INTO engine_key_work(reducer_kind, canonical_id, accepted_ordinal, cursor)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                kind,
                canonical_id,
                db_i64(ordinal, "ordinal")?,
                db_i64(cursor, "cursor")?
            ],
        )?;
        tx.execute(
            "INSERT INTO engine_dirty_keys(
                 reducer_kind, canonical_id, pending_count, first_pending_ordinal,
                 last_pending_ordinal, marked_ms
             ) VALUES (?1, ?2, 1, ?3, ?3, ?4)
             ON CONFLICT(reducer_kind, canonical_id) DO UPDATE SET
                 pending_count = pending_count + 1,
                 first_pending_ordinal = MIN(first_pending_ordinal, excluded.first_pending_ordinal),
                 last_pending_ordinal = MAX(last_pending_ordinal, excluded.last_pending_ordinal),
                 marked_ms = excluded.marked_ms",
            params![
                kind,
                canonical_id,
                db_i64(ordinal, "ordinal")?,
                db_i64(marked_ms, "marked_ms")?
            ],
        )?;
    }
    Ok(())
}

/// One stored event's canonical bytes by rowid (intrinsic O(1) lookup).
fn event_bytes_of_cursor(tx: &Transaction<'_>, cursor: u64) -> Result<Vec<u8>, ApplyError> {
    Ok(tx.query_row(
        "SELECT event_bytes FROM engine_events WHERE cursor = ?1",
        params![db_i64(cursor, "cursor")?],
        |row| row.get(0),
    )?)
}

/// A promoted event's affected keys, read back from its durable rows.
fn affected_keys_of_cursor(
    tx: &Transaction<'_>,
    cursor: u64,
) -> Result<Vec<(String, String)>, ApplyError> {
    let mut statement = tx.prepare(PROMOTED_KEYS_STATEMENT)?;
    let rows = statement
        .query_map(params![db_i64(cursor, "cursor")?], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Engine migration 2 backfill: give every already-accepted v1 event an
/// acceptance ordinal (cursor order) and publish its work/dirty rows, so an
/// upgraded predecessor store materializes exactly what a fresh replay would.
/// Returns the new ordinal head.
fn backfill_acceptance_ordinals(tx: &Transaction<'_>) -> Result<u64, ApplyError> {
    let accepted: Vec<(i64, i64)> = {
        let mut statement = tx.prepare(
            "SELECT cursor, ingest_wall_ms FROM engine_events
              WHERE application_state = 'accepted' ORDER BY cursor",
        )?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        rows
    };
    let mut head = 0u64;
    for (cursor, ingest_wall_ms) in accepted {
        head = head
            .checked_add(1)
            .ok_or(ApplyError::Corrupt("backfill ordinal overflow"))?;
        let cursor = db_u64(cursor, "backfill.cursor")?;
        let marked_ms = db_u64(ingest_wall_ms, "backfill.ingest_wall_ms")?;
        let keys = affected_keys_of_cursor(tx, cursor)?;
        enqueue_reducer_work(
            tx,
            head,
            cursor,
            keys.iter().map(|(kind, id)| (kind.as_str(), id.as_str())),
            marked_ms,
        )?;
    }
    Ok(head)
}

pub(in crate::state_engine) struct SourceRow {
    pub(in crate::state_engine) accepted_through_sequence: u64,
    pub(in crate::state_engine) highest_seen_sequence: u64,
}

pub(in crate::state_engine) fn read_source(
    conn: &Connection,
    role: &str,
    incarnation: &str,
) -> Result<Option<SourceRow>, ApplyError> {
    let row: Option<(i64, i64)> = conn
        .query_row(
            "SELECT source_row, accepted_through_sequence, highest_seen_sequence
               FROM engine_event_sources INDEXED BY idx_engine_event_sources_identity
              WHERE source_role = ?1 AND source_incarnation = ?2",
            params![role, incarnation],
            |row| Ok((row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    row.map(|(accepted, highest)| {
        Ok(SourceRow {
            accepted_through_sequence: db_u64(
                accepted,
                "engine_event_sources.accepted_through_sequence",
            )?,
            highest_seen_sequence: db_u64(highest, "engine_event_sources.highest_seen_sequence")?,
        })
    })
    .transpose()
}

fn quarantined_count(conn: &Connection, role: &str, incarnation: &str) -> Result<u64, ApplyError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM engine_events INDEXED BY idx_engine_events_source_state_sequence
          WHERE source_role = ?1 AND source_incarnation = ?2 AND application_state = 'quarantined'",
        params![role, incarnation],
        |row| row.get(0),
    )?;
    db_u64(count, "quarantined_count")
}

struct OpenGap {
    gap_id: i64,
    first_missing: u64,
    last_missing: u64,
}

fn find_open_gap_containing(
    conn: &Connection,
    role: &str,
    incarnation: &str,
    sequence: u64,
) -> Result<Option<OpenGap>, ApplyError> {
    let row: Option<(i64, i64, i64)> = conn
        .query_row(
            "SELECT gap_id, first_missing_sequence, last_missing_sequence
               FROM engine_event_gaps INDEXED BY idx_engine_event_gaps_open_lookup
              WHERE source_role = ?1 AND source_incarnation = ?2 AND state = 'open'
                AND first_missing_sequence <= ?3 AND last_missing_sequence >= ?3",
            params![role, incarnation, db_i64(sequence, "sequence")?],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )
        .optional()?;
    row.map(|(gap_id, first, last)| {
        Ok(OpenGap {
            gap_id,
            first_missing: db_u64(first, "engine_event_gaps.first_missing_sequence")?,
            last_missing: db_u64(last, "engine_event_gaps.last_missing_sequence")?,
        })
    })
    .transpose()
}

/// The durable identity half of an [`ApplyReceipt`], as stored.
struct StoredReceipt {
    cursor: u64,
    source_sequence: u64,
    disposition: EventDisposition,
    applied_ms: u64,
    result_sha256: String,
}

fn stored_receipt(conn: &Connection, event_id: &str) -> Result<Option<StoredReceipt>, ApplyError> {
    let row: Option<(i64, i64, String, i64, String)> = conn
        .query_row(
            "SELECT receipt_id, cursor, source_sequence, disposition, applied_ms, result_sha256
               FROM engine_apply_receipts INDEXED BY idx_engine_apply_receipts_event_id
              WHERE event_id = ?1",
            params![event_id],
            |row| {
                Ok((
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                    row.get(5)?,
                ))
            },
        )
        .optional()?;
    match row {
        None => Ok(None),
        Some((cursor, sequence, disposition, applied_ms, result)) => Ok(Some(StoredReceipt {
            cursor: db_u64(cursor, "engine_apply_receipts.cursor")?,
            source_sequence: db_u64(sequence, "engine_apply_receipts.source_sequence")?,
            disposition: EventDisposition::parse(&disposition)?,
            applied_ms: db_u64(applied_ms, "engine_apply_receipts.applied_ms")?,
            result_sha256: result,
        })),
    }
}

/// Hex SHA-256 of raw bytes (the stored-state digest check shared with the
/// dirty page transaction's decode discipline).
fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    use std::fmt::Write as _;
    for byte in digest {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

fn receipt_digest(
    cursor: u64,
    source_sequence: u64,
    event_id: &str,
    payload_sha256: &str,
    disposition: EventDisposition,
    promoted: usize,
) -> String {
    let mut digest = Sha256::new();
    digest.update(b"throttle.engine-apply-receipt/v1\0");
    digest.update(cursor.to_be_bytes());
    digest.update(source_sequence.to_be_bytes());
    digest.update(event_id.as_bytes());
    digest.update(payload_sha256.as_bytes());
    digest.update(disposition.as_str().as_bytes());
    digest.update((promoted as u64).to_be_bytes());
    let bytes = digest.finalize();
    let mut out = String::with_capacity(64);
    use std::fmt::Write as _;
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

pub(in crate::state_engine) fn apply_in_transaction(
    tx: &Transaction<'_>,
    event: &EngineEvent,
    encoded: &[u8],
) -> Result<ApplyReceipt, ApplyError> {
    let role = event.source.role.as_str();
    let incarnation = event.source.incarnation.as_str();

    // Write-once: a known event id returns its original durable receipt.
    if let Some(stored) = stored_receipt(tx, &event.event_id)? {
        let accepted_through = read_source(tx, role, incarnation)?
            .map_or(0, |source| source.accepted_through_sequence);
        return Ok(ApplyReceipt {
            cursor: stored.cursor,
            event_id: event.event_id.clone(),
            source_sequence: stored.source_sequence,
            disposition: stored.disposition,
            applied_ms: stored.applied_ms,
            result_sha256: stored.result_sha256,
            accepted_through_sequence: accepted_through,
            promoted_cursors: Vec::new(),
            published_ordinals: Vec::new(),
            replayed: true,
        });
    }

    // Same source sequence with a different content-derived id is a permanent
    // provenance conflict, never a duplicate.
    let existing_id: Option<String> = tx
        .query_row(
            "SELECT event_id FROM engine_events INDEXED BY idx_engine_events_source_sequence
              WHERE source_role = ?1 AND source_incarnation = ?2 AND source_sequence = ?3",
            params![
                role,
                incarnation,
                db_i64(event.source_sequence, "source_sequence")?
            ],
            |row| row.get(0),
        )
        .optional()?;
    if existing_id.is_some() {
        return Err(ApplyError::ProvenanceConflict {
            source_sequence: event.source_sequence,
        });
    }

    let source = read_source(tx, role, incarnation)?;
    let accepted_before = source
        .as_ref()
        .map_or(0, |row| row.accepted_through_sequence);
    let highest_before = source.as_ref().map_or(0, |row| row.highest_seen_sequence);
    if event.source_sequence <= accepted_before {
        // No receipt and no event row at an already-accepted sequence: either
        // retention pruned the original (benign duplicate beyond the audit
        // window — write-once still holds via this watermark, no second fold)
        // or, absent any prune activity, a torn store (fail closed).
        let pruned_through = super::timers::read_pruned_through(tx)?;
        if pruned_through > 0 {
            return Ok(ApplyReceipt {
                cursor: 0,
                event_id: event.event_id.clone(),
                source_sequence: event.source_sequence,
                disposition: EventDisposition::PrunedDuplicate,
                applied_ms: 0,
                result_sha256: String::new(),
                accepted_through_sequence: accepted_before,
                promoted_cursors: Vec::new(),
                published_ordinals: Vec::new(),
                replayed: true,
            });
        }
        return Err(ApplyError::ProvenanceConflict {
            source_sequence: event.source_sequence,
        });
    }

    let late_gap = if event.source_sequence <= highest_before {
        Some(
            find_open_gap_containing(tx, role, incarnation, event.source_sequence)?.ok_or(
                ApplyError::MissingGap {
                    source_sequence: event.source_sequence,
                },
            )?,
        )
    } else {
        None
    };

    let disposition = if event.source_sequence == accepted_before.saturating_add(1) {
        EventDisposition::Accepted
    } else {
        if quarantined_count(tx, role, incarnation)? >= MAX_QUARANTINED_EVENTS_PER_SOURCE as u64 {
            return Err(ApplyError::QuarantineCeiling {
                ceiling: MAX_QUARANTINED_EVENTS_PER_SOURCE,
            });
        }
        EventDisposition::Quarantined
    };

    tx.execute(
        "INSERT INTO engine_events(
             source_role, source_incarnation, source_sequence, event_id,
             event_kind, event_version, event_wall_ms, event_mono_ms,
             ingest_wall_ms, affected_key_count, event_bytes,
             application_state, accepted_ms
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            role,
            incarnation,
            db_i64(event.source_sequence, "source_sequence")?,
            event.event_id,
            event.payload.kind(),
            event.event_version,
            db_i64_opt(event.event_wall_ms, "event_wall_ms")?,
            db_i64_opt(event.event_mono_ms, "event_mono_ms")?,
            db_i64(event.ingest_wall_ms, "ingest_wall_ms")?,
            event.affected_keys.len() as i64,
            encoded,
            disposition.as_str(),
            (disposition == EventDisposition::Accepted)
                .then_some(db_i64(event.ingest_wall_ms, "accepted_ms")?),
        ],
    )?;
    let cursor = db_u64(tx.last_insert_rowid(), "engine_events.cursor")?;

    for (ordinal, key) in event.affected_keys.iter().enumerate() {
        tx.execute(
            "INSERT INTO engine_affected_keys(cursor, key_ordinal, kind, canonical_id)
             VALUES (?1, ?2, ?3, ?4)",
            params![
                db_i64(cursor, "cursor")?,
                ordinal as i64,
                key.kind,
                key.canonical_id
            ],
        )?;
    }

    // Gap bookkeeping: a leap opens one; a late fill splits/closes one.
    if event.source_sequence > highest_before.saturating_add(1) {
        tx.execute(
            "INSERT INTO engine_event_gaps(
                 source_role, source_incarnation, first_missing_sequence,
                 last_missing_sequence, detected_cursor, detected_ms, state,
                 closed_cursor, closed_ms
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, 'open', NULL, NULL)",
            params![
                role,
                incarnation,
                db_i64(highest_before.saturating_add(1), "gap.first")?,
                db_i64(event.source_sequence.saturating_sub(1), "gap.last")?,
                db_i64(cursor, "gap.detected_cursor")?,
                db_i64(event.ingest_wall_ms, "gap.detected_ms")?,
            ],
        )?;
    } else if let Some(gap) = late_gap {
        split_resolved_gap(
            tx,
            &gap,
            event.source_sequence,
            cursor,
            event.ingest_wall_ms,
        )?;
    }

    let result_sha256 = receipt_digest(
        cursor,
        event.source_sequence,
        &event.event_id,
        &event.payload_sha256,
        disposition,
        0,
    );
    tx.execute(
        "INSERT INTO engine_apply_receipts(
             event_id, cursor, source_role, source_incarnation, source_sequence,
             disposition, applied_ms, payload_sha256, result_sha256
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        params![
            event.event_id,
            db_i64(cursor, "cursor")?,
            role,
            incarnation,
            db_i64(event.source_sequence, "source_sequence")?,
            disposition.as_str(),
            db_i64(event.ingest_wall_ms, "applied_ms")?,
            event.payload_sha256,
            result_sha256,
        ],
    )?;

    // Promote the contiguous quarantined tail, bounded by the ceiling.
    // Acceptance PUBLISHES reducer work: the applied event and every
    // promotion allocate the next acceptance ordinal and upsert durable
    // work/dirty rows in this same transaction (SM1b keyed transaction
    // pattern — the event apply publishes durable dirty marks; the consumer
    // in `super::dirty` completes bounded pages).
    let mut promoted_cursors = Vec::new();
    let mut published_ordinals = Vec::new();
    let mut accepted_through = accepted_before;
    if disposition == EventDisposition::Accepted {
        accepted_through = event.source_sequence;
        let ordinal = allocate_acceptance_ordinal(tx)?;
        enqueue_reducer_work(
            tx,
            ordinal,
            cursor,
            event
                .affected_keys
                .iter()
                .map(|key| (key.kind.as_str(), key.canonical_id.as_str())),
            event.ingest_wall_ms,
        )?;
        // B2c (SM1c): acceptance also ARMS the event's durable semantic
        // timers, atomically with the work publication — a quarantined event
        // arms nothing until its promotion below.
        super::timers::arm_in_transaction(tx, cursor, event.ingest_wall_ms, event)?;
        published_ordinals.push(ordinal);
        for _ in 0..MAX_PROMOTIONS_PER_APPLY {
            let next: Option<i64> = tx
                .query_row(
                    "SELECT cursor FROM engine_events
                        INDEXED BY idx_engine_events_source_state_sequence
                      WHERE source_role = ?1 AND source_incarnation = ?2
                        AND application_state = 'quarantined' AND source_sequence = ?3",
                    params![
                        role,
                        incarnation,
                        db_i64(accepted_through.saturating_add(1), "promotion.sequence")?
                    ],
                    |row| row.get(0),
                )
                .optional()?;
            let Some(promote_cursor) = next else { break };
            tx.execute(
                "UPDATE engine_events SET application_state = 'accepted', accepted_ms = ?2
                  WHERE cursor = ?1",
                params![promote_cursor, db_i64(event.ingest_wall_ms, "accepted_ms")?],
            )?;
            let promoted_cursor = db_u64(promote_cursor, "promotion.cursor")?;
            let ordinal = allocate_acceptance_ordinal(tx)?;
            let promoted_keys = affected_keys_of_cursor(tx, promoted_cursor)?;
            enqueue_reducer_work(
                tx,
                ordinal,
                promoted_cursor,
                promoted_keys
                    .iter()
                    .map(|(kind, id)| (kind.as_str(), id.as_str())),
                event.ingest_wall_ms,
            )?;
            // A promotion is the promoted event's acceptance: arm ITS timers
            // now, in this same transaction (O(1) rowid decode per promotion,
            // bounded by the quarantine ceiling).
            let promoted_event = event_bytes_of_cursor(tx, promoted_cursor)
                .and_then(|bytes| Ok(super::events::decode_event(&bytes)?))?;
            super::timers::arm_in_transaction(
                tx,
                promoted_cursor,
                event.ingest_wall_ms,
                &promoted_event,
            )?;
            published_ordinals.push(ordinal);
            promoted_cursors.push(promoted_cursor);
            accepted_through = accepted_through.saturating_add(1);
        }
    }

    let highest_seen = highest_before.max(event.source_sequence);
    tx.execute(
        "INSERT INTO engine_event_sources(
             source_role, source_incarnation, accepted_through_sequence,
             highest_seen_sequence
         ) VALUES (?1, ?2, ?3, ?4)
         ON CONFLICT(source_role, source_incarnation) DO UPDATE SET
             accepted_through_sequence = excluded.accepted_through_sequence,
             highest_seen_sequence = excluded.highest_seen_sequence",
        params![
            role,
            incarnation,
            db_i64(accepted_through, "accepted_through_sequence")?,
            db_i64(highest_seen, "highest_seen_sequence")?
        ],
    )?;

    Ok(ApplyReceipt {
        cursor,
        event_id: event.event_id.clone(),
        source_sequence: event.source_sequence,
        disposition,
        applied_ms: event.ingest_wall_ms,
        result_sha256,
        accepted_through_sequence: accepted_through,
        promoted_cursors,
        published_ordinals,
        replayed: false,
    })
}

/// A late arrival resolved one sequence inside an open gap: shrink, split, or
/// close the durable gap row.
fn split_resolved_gap(
    tx: &Transaction<'_>,
    gap: &OpenGap,
    resolved: u64,
    resolved_cursor: u64,
    resolved_ms: u64,
) -> Result<(), ApplyError> {
    if gap.first_missing == gap.last_missing {
        tx.execute(
            "UPDATE engine_event_gaps SET state = 'closed', closed_cursor = ?2, closed_ms = ?3
              WHERE gap_id = ?1",
            params![
                gap.gap_id,
                db_i64(resolved_cursor, "gap.closed_cursor")?,
                db_i64(resolved_ms, "gap.closed_ms")?
            ],
        )?;
    } else if resolved == gap.first_missing {
        tx.execute(
            "UPDATE engine_event_gaps SET first_missing_sequence = ?2 WHERE gap_id = ?1",
            params![gap.gap_id, db_i64(resolved.saturating_add(1), "gap.first")?],
        )?;
    } else if resolved == gap.last_missing {
        tx.execute(
            "UPDATE engine_event_gaps SET last_missing_sequence = ?2 WHERE gap_id = ?1",
            params![gap.gap_id, db_i64(resolved.saturating_sub(1), "gap.last")?],
        )?;
    } else {
        tx.execute(
            "UPDATE engine_event_gaps SET last_missing_sequence = ?2 WHERE gap_id = ?1",
            params![gap.gap_id, db_i64(resolved.saturating_sub(1), "gap.last")?],
        )?;
        tx.execute(
            "INSERT INTO engine_event_gaps(
                 source_role, source_incarnation, first_missing_sequence,
                 last_missing_sequence, detected_cursor, detected_ms, state,
                 closed_cursor, closed_ms
             ) SELECT source_role, source_incarnation, ?2, ?3, detected_cursor,
                      detected_ms, 'open', NULL, NULL
                 FROM engine_event_gaps WHERE gap_id = ?1",
            params![
                gap.gap_id,
                db_i64(resolved.saturating_add(1), "gap.split_first")?,
                db_i64(gap.last_missing, "gap.split_last")?
            ],
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_engine::dirty::{drain, GlobalWorkTokenBucket};
    use crate::state_engine::events::{
        AffectedKey, EnginePayload, EventSource, EventTimes, ObservedU64,
        ProviderObservationPayload, WindowKind, WindowStatus,
    };
    use crate::state_engine::timers::{run_retention, REQUIRED_RETENTION_CONSUMERS};

    fn temp_store(label: &str) -> (tempfile::TempDir, StateEngineStore) {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join(format!("{label}-state-engine.sqlite"));
        let store = StateEngineStore::open(&path).expect("fresh store opens");
        (dir, store)
    }

    fn source() -> EventSource {
        EventSource {
            role: "actuator".into(),
            incarnation: "fleet-export-incarnation-1".into(),
            binary_version: "test".into(),
        }
    }

    /// One accepted provider observation at `seq`. Clocks are inputs (A11):
    /// every `now` here is derived from the caller's literal.
    fn observation(seq: u64, ingest_wall_ms: u64, account: &str) -> EngineEvent {
        EngineEvent::new(
            source(),
            seq,
            EventTimes {
                event_wall_ms: Some(ingest_wall_ms),
                event_mono_ms: None,
                ingest_wall_ms,
            },
            vec![AffectedKey {
                kind: "account".into(),
                canonical_id: format!("claude/{account}"),
            }],
            EnginePayload::ProviderObservation(ProviderObservationPayload {
                account: account.into(),
                provider: "claude".into(),
                window: WindowKind::FiveHour,
                utilization: Some(0.5),
                reset_wall_ms: Some(ingest_wall_ms + 1_000),
                status: WindowStatus::Allowed,
                quota_units: ObservedU64::uninspected(),
                observed_wall_ms: ingest_wall_ms,
            }),
        )
        .expect("well-formed observation event")
    }

    /// Plant `count` accepted events, returning their acceptance ordinals in
    /// acceptance order.
    fn plant(store: &mut StateEngineStore, count: u64) -> Vec<u64> {
        let mut ordinals = Vec::new();
        for seq in 1..=count {
            let receipt = store
                .apply(&observation(seq, 1_000_000 + seq, "acct-a"))
                .expect("apply");
            ordinals.extend(receipt.published_ordinals);
        }
        ordinals
    }

    #[test]
    fn accepted_events_after_pages_by_ordinal_and_clamps_the_limit_to_256() {
        let (_dir, mut store) = temp_store("paging");
        let ordinals = plant(&mut store, 300);
        assert_eq!(ordinals.len(), 300, "300 events were accepted");

        // A caller asking for more than the page ceiling gets the ceiling.
        let first = store
            .accepted_events_after(0, 10_000)
            .expect("first page reads");
        assert_eq!(
            first.len(),
            FLEET_EXPORT_PAGE_MAX,
            "the limit is clamped to the page ceiling, never the caller's number"
        );
        let read: Vec<u64> = first.iter().map(|(ordinal, _)| *ordinal).collect();
        let mut sorted = read.clone();
        sorted.sort_unstable();
        assert_eq!(read, sorted, "the page is in acceptance-ordinal order");
        assert_eq!(read[0], ordinals[0], "the page starts after the cursor");

        // The next page picks up at the last ordinal the first page carried.
        let last = *read.last().expect("a non-empty page");
        let second = store
            .accepted_events_after(last, FLEET_EXPORT_PAGE_MAX)
            .expect("second page reads");
        assert_eq!(second.len(), 300 - FLEET_EXPORT_PAGE_MAX);
        assert_eq!(
            second[0].0,
            last + 1,
            "the second page resumes at the first ordinal above the cursor"
        );
        // The decoded payload is the planted event, not a placeholder.
        assert_eq!(second[0].1.payload.kind(), "provider-observation");
    }

    #[test]
    fn advance_consumer_cursor_is_a_max_upsert_that_never_moves_backwards() {
        let (_dir, mut store) = temp_store("cursor");
        store
            .advance_consumer_cursor(FLEET_EXPORT_CONSUMER, 40)
            .expect("advance to 40");
        assert_eq!(
            store.consumer_cursor(FLEET_EXPORT_CONSUMER).expect("read"),
            40
        );
        store
            .advance_consumer_cursor(FLEET_EXPORT_CONSUMER, 30)
            .expect("advance to 30 is accepted and ignored");
        assert_eq!(
            store.consumer_cursor(FLEET_EXPORT_CONSUMER).expect("read"),
            40,
            "a lower ordinal never moves the durable cursor backwards"
        );
        store
            .advance_consumer_cursor(FLEET_EXPORT_CONSUMER, 41)
            .expect("advance to 41");
        assert_eq!(
            store.consumer_cursor(FLEET_EXPORT_CONSUMER).expect("read"),
            41
        );
    }

    #[test]
    fn the_fleet_export_consumer_is_not_a_required_retention_consumer() {
        // The PROPERTY first, so this arm's sabotage (adding the consumer to
        // the required list) is caught by the behaviour and not merely by the
        // list-membership restatement below.
        let (_dir, mut store) = temp_store("retention");
        plant(&mut store, 40);
        // Drain the required consumer so the export cursor is the only lag.
        let mut bucket = GlobalWorkTokenBucket::new(0);
        loop {
            let receipt = drain(&mut store, &mut bucket, u64::MAX, 2_000_000).expect("drain");
            if !receipt.throttled {
                break;
            }
        }
        store
            .advance_consumer_cursor(FLEET_EXPORT_CONSUMER, 1)
            .expect("the exporter has consumed exactly one ordinal");

        let receipt = run_retention(&mut store, 5_000_000, 1_000, 1_000).expect("retention runs");
        assert!(
            receipt.events_pruned > 1,
            "D6: retention must prune PAST a lagging export cursor (pruned {}, \
             export cursor 1) — a platform outage must never grow the SQLite file",
            receipt.events_pruned
        );
        assert!(
            store.retention_pruned_through().expect("watermark") > 1,
            "the retention watermark passed the export cursor"
        );

        assert!(
            !REQUIRED_RETENTION_CONSUMERS.contains(&FLEET_EXPORT_CONSUMER),
            "and the list says so too: retention never waits for the fleet exporter"
        );
    }
}
