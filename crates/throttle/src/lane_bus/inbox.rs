//! Lane inbox (Lanes W15 T2): the durable per-trace message store and its
//! three control-listener routes.
//!
//! - **Store.** [`EngineInbox`] keeps messages in the state engine's
//!   `lane_messages` table (engine migration 5) through
//!   `EngineHost::with_store_unlatched`: it shares the engine store mutex but
//!   never sets the engine fault latch, so an inbox failure cannot degrade
//!   the actuator's decision reads. Text is retained until ack or TTL; at
//!   either, the text column is set to NULL. Only the inbox's own write
//!   transactions (queue, `mark_delivered`, ack and its lazy expiry, the
//!   expiry and prune pages) run with `PRAGMA secure_delete = ON`, switched
//!   on for that transaction and restored to the connection's prior value
//!   after it ([`EngineInbox::open`] reads the prior value), so the dropped
//!   text — and the copy a first-delivery rewrite frees — is overwritten in
//!   the database file, on its b-tree page and on any freed overflow page,
//!   while the actuator's own writes (`ingest_observation`, the retention
//!   cycle) keep the connection's setting. SQLite does not scrub a page's
//!   unallocated area when it rebuilds a page during a b-tree split, so a
//!   fragment of a still-live row moved by a split can remain there until
//!   that area is reused. [`EngineInbox::open`] also sets
//!   `PRAGMA journal_size_limit = 0` ([`ENGINE_WAL_SIZE_LIMIT_BYTES`]): an
//!   older page image that still holds the text in
//!   `state-engine.sqlite-wal` stays there until that WAL frame is
//!   overwritten or the WAL is truncated, and with the limit at zero the
//!   first commit after SQLite restarts the WAL (after a complete
//!   checkpoint; the auto-checkpoint runs every 1,000 frames) truncates the
//!   file to that commit's own frames. The inbox prunes its own metadata
//!   `INBOX_METADATA_RETENTION_MS` past `expires_ms` (one bounded page per
//!   [`LaneMessageStore::expire`] call, state-guarded: acked/expired
//!   metadata only, a live row is the inbox's to expire). That unlatched
//!   step is the ONE lane-message prune: the engine's latching event-spine
//!   retention cycle never touches `lane_messages`, so its retention never
//!   waits on, and a lane-bus fault never latches, the engine.
//! - **Resident pending index.** `has_pending` is the only call the serve
//!   path makes when nothing is pending, so it reads a resident
//!   trace -> pending-ids map (plus an expiry-ordered set that drives the
//!   bounded expiry page, per-sender and per-(sender, recipient) live
//!   counts for the quotas). The map is rebuilt at open by an index-only
//!   walk over the recipients that hold LIVE rows (the LIVE-only partial
//!   index `lane_messages_live_to`): a recipient holding only acked or
//!   expired metadata is never visited, so the rebuild costs O(live rows)
//!   and is bounded by `INBOX_MAX_ROWS`.
//! - **Bounds.** Admission counts LIVE (queued or delivered) rows only: at
//!   most `INBOX_MAX_PENDING_PER_TRACE` per recipient, of which one sender
//!   trace may hold at most [`INBOX_MAX_LIVE_PER_PAIR`] (so no single sender
//!   can fill another lane's inbox), [`INBOX_MAX_LIVE_PER_SENDER`] per sender
//!   trace and `INBOX_MAX_ROWS` per daemon, plus
//!   [`INBOX_MAX_ADMISSIONS_PER_SENDER`] admissions per sender per
//!   [`INBOX_ADMISSION_WINDOW_MS`]. Acked and expired metadata never blocks a
//!   new message: when the table itself reaches `INBOX_MAX_ROWS` rows, the
//!   queue evicts one bounded page ([`INBOX_EVICT_PAGE`]) of the oldest
//!   metadata in the same transaction as the insert, walking the
//!   METADATA-only partial index `lane_messages_metadata_expires` — so no
//!   number of live rows ahead of it can hide evictable metadata, and a live
//!   row is never evicted. Text at most `INBOX_MAX_TEXT_BYTES`; a request
//!   body at most [`LANE_BUS_MAX_BODY_BYTES`] (the routes' body limit; the
//!   handler maps the extractor's rejection to the typed, counted
//!   `413 lane_message_too_large`, so no buffering is spent past it); TTL in
//!   `1..=INBOX_MAX_TTL_S`; every per-request read is LIMIT-bounded through a
//!   named index (`lane_messages_to_state`, `lane_messages_live_to`,
//!   `lane_messages_expires` or `lane_messages_metadata_expires`) as a seek
//!   or range, never a full scan; one expiry or prune page is
//!   `INBOX_EXPIRE_PAGE` rows. The row census ([`ROW_COUNT_STATEMENT`]) is
//!   O(min(rows, `INBOX_MAX_ROWS` + 1)): it runs once at open and otherwise
//!   only when the table is at its bound with nothing evictable, at most
//!   once per [`INBOX_RECOUNT_INTERVAL_MS`]. Every row-count change happens
//!   under the engine store mutex, so an in-flight insert can never be
//!   forgotten by a census.
//! - **Store admission.** Parsing, the sender rule, the routing rule and the
//!   recipient check run on the request's own task and touch no store; only
//!   the store call itself runs on the blocking pool behind one process-wide
//!   gate of [`LANE_BUS_STORE_CONCURRENCY`] permits. A request that cannot
//!   get a permit within [`LANE_BUS_STORE_WAIT_MS`] answers
//!   `503 lane_bus_unavailable`, so a burst never parks runtime workers on
//!   the engine store mutex, and a refused request never holds a permit.
//! - **Serve-path tenancy.** Turn delivery (T3) calls `pending` and
//!   `mark_delivered` from the model-request pipeline. Both take the engine
//!   store mutex through `EngineHost::try_with_store_unlatched`, waiting at
//!   most [`INBOX_SERVE_PATH_LOCK_WAIT_MS`]; on contention they answer
//!   `InboxError::Unavailable` (delivery skips the turn and the request goes
//!   out unmodified) instead of parking a runtime worker behind control-plane
//!   store work. `has_pending` never touches the store.
//! - **Sender rule.** [`caller_serves`]: the caller's client id
//!   (`<pool>@<install authority>`, or `remote-key@<install authority>` for a
//!   caller that presented `server.remote_key` — no exemption) must be in the
//!   SET of clients that served the trace within `REGISTRY_TTL_MS`
//!   (`LaneRegistry::serves`, an O(1) point read of the resident registry,
//!   never SQLite). A later client that serves the same trace (a Codex bridge
//!   child inheriting its parent's trace) joins the set and never displaces
//!   the first, so neither can lock the other out. The same rule authorizes
//!   `GET ?to=` and ack. Identity is therefore per install and per client
//!   token, NOT per lane: any managed pool token on this install that has
//!   carried a trace once on a model request serves it, and may send as,
//!   read and acknowledge (and so suppress) that trace's messages. The one
//!   exception is a ROLE trace (the fleet admin, a configured coordinator):
//!   sending as it, reading it and acknowledging for it require the trace's
//!   PRIMARY client — the first client that served it, which a later client
//!   never displaces (the registry row's `client_id`) — so one request that
//!   merely carries a role trace never claims the role ([`role_primary`]).
//! - **Routing rule (Lanes W15 L2b; 2.0 spec §3.2).** Fleet and
//!   infrastructure requests travel lane -> its board's coordinator -> fleet
//!   admin. The rule is the registry's ([`LaneRegistry::routing_refusal`]
//!   over the ONE role authority, `registry::LaneRoles`, Lanes'
//!   `lane_core.routing_check` over the same keys): a message whose `to` is
//!   the fleet admin's trace is accepted only when `from` is a coordinator
//!   (of any board), the fleet admin itself, a lane of the fleet admin's own
//!   board, or a lane of a board whose coordinator IS the fleet admin; any
//!   other sender is refused `403 lane_use_coordinator` naming its board's
//!   coordinator. With no `[server] lane_fleet_admin` the bus knows no role
//!   and refuses no route, exactly as Lanes enforces nothing while site.conf
//!   names no fleet admin. The roles come only from the daemon's loaded
//!   settings (`[server] lane_fleet_admin`, `[server.lane_coordinators]`,
//!   installed at boot by `LaneRegistry::set_roles`), never from a request:
//!   the handler reads no header (`x-throttle-lane-address` is display
//!   metadata) and ignores any role text in the body; `from` itself passes
//!   the sender rule (and, for a role trace, the primary-client rule) first.
//!   Throttle does not read the Lanes manifests: the operator mirrors each
//!   board's designated coordinator into `[server.lane_coordinators]`
//!   (Linear BEY-6864 tracks a projection that would keep them in step).
//! - **Redaction.** Message text is user content: it is never logged, never
//!   returned to anyone but a client in the recipient trace's serving set
//!   (the recipient's primary client for a role trace), and never present in
//!   a metric. Any managed token of this install that once carried the
//!   recipient's trace is in that set (see the sender rule).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use axum::response::{IntoResponse as _, Response};

use super::registry::LaneRegistry;
use super::{
    inbox_store, refuse, AddressRow, InboxError, LaneBusCaller, LaneMessageStore, LaneTrace,
    MessageId, QueueRequest, RefusalSite, INBOX_DEFAULT_TTL_S, INBOX_MAX_TEXT_BYTES, REGISTRY_CAP,
    REGISTRY_TTL_MS,
};

const MESSAGE_INVALID: RefusalSite = RefusalSite {
    status: 400,
    code: "lane_message_invalid",
    file: "src/lane_bus/inbox.rs",
};
const SENDER_NOT_SERVED: RefusalSite = RefusalSite {
    status: 403,
    code: "lane_sender_not_served",
    file: "src/lane_bus/inbox.rs",
};
const NOT_RECIPIENT: RefusalSite = RefusalSite {
    status: 403,
    code: "lane_not_recipient",
    file: "src/lane_bus/inbox.rs",
};
const RECIPIENT_UNKNOWN: RefusalSite = RefusalSite {
    status: 404,
    code: "lane_recipient_unknown",
    file: "src/lane_bus/inbox.rs",
};
const MESSAGE_UNKNOWN: RefusalSite = RefusalSite {
    status: 404,
    code: "lane_message_unknown",
    file: "src/lane_bus/inbox.rs",
};
const INBOX_FULL: RefusalSite = RefusalSite {
    status: 409,
    code: "lane_inbox_full",
    file: "src/lane_bus/inbox.rs",
};
const MESSAGE_EXPIRED: RefusalSite = RefusalSite {
    status: 410,
    code: "lane_message_expired",
    file: "src/lane_bus/inbox.rs",
};
const MESSAGE_TOO_LARGE: RefusalSite = RefusalSite {
    status: 413,
    code: "lane_message_too_large",
    file: "src/lane_bus/inbox.rs",
};
const BUS_UNAVAILABLE: RefusalSite = RefusalSite {
    status: 503,
    code: "lane_bus_unavailable",
    file: "src/lane_bus/inbox.rs",
};

/// Every (status, code) the three inbox routes can answer, registered with
/// the lane-bus refusal gate (`src/lane_bus/refusals.rs`) AND the root
/// refusal registry (`src/refusal_taxonomy.rs`
/// `REGISTERED_LANE_BUS_REFUSALS`, plan condition 2).
pub const REFUSALS: &[RefusalSite] = &[
    MESSAGE_INVALID,
    SENDER_NOT_SERVED,
    NOT_RECIPIENT,
    RECIPIENT_UNKNOWN,
    MESSAGE_UNKNOWN,
    INBOX_FULL,
    MESSAGE_EXPIRED,
    MESSAGE_TOO_LARGE,
    BUS_UNAVAILABLE,
];

/// Recipient view page bound (`GET /v1/lanes/messages?limit=`).
pub const LIST_MAX_LIMIT: usize = 200;
/// Default recipient view page when `limit` is absent.
pub const LIST_DEFAULT_LIMIT: usize = 50;
/// Minimum spacing of the bounded row census on the at-bound path (the open
/// census is unconditional). The census corrects rows the engine retention
/// cycle deleted behind the inbox's back; between censuses the count only
/// over-states the table, which can make eviction early, never a cap late.
pub const INBOX_RECOUNT_INTERVAL_MS: u64 = 60_000;
/// Live (queued or delivered) messages one sender trace may hold across all
/// recipients: one looping lane cannot occupy the daemon's live capacity
/// (`INBOX_MAX_ROWS`).
pub const INBOX_MAX_LIVE_PER_SENDER: usize = 4_096;
/// Live messages one sender trace may hold in ONE recipient's inbox: a
/// quarter of `INBOX_MAX_PENDING_PER_TRACE`, so one sender can never fill
/// another lane's inbox and lock every other sender out of it (nor own the
/// recipient's turn deliveries until its TTL ends).
pub const INBOX_MAX_LIVE_PER_PAIR: usize = 16;
// A sender's share must leave room for other senders in the same inbox.
const _: () = assert!(INBOX_MAX_LIVE_PER_PAIR < super::INBOX_MAX_PENDING_PER_TRACE);
/// Messages one sender trace may queue per [`INBOX_ADMISSION_WINDOW_MS`]
/// window, acknowledged or not: bounds how fast one lane can churn rows
/// (and so evict other lanes' retained metadata).
pub const INBOX_MAX_ADMISSIONS_PER_SENDER: u32 = 600;
/// The fixed admission window (`now_ms / INBOX_ADMISSION_WINDOW_MS`).
pub const INBOX_ADMISSION_WINDOW_MS: u64 = 60_000;
/// Distinct senders tracked in one admission window; a new sender past this
/// bound is refused until the window rolls (the resident map stays bounded).
pub const INBOX_ADMISSION_SENDERS_MAX: usize = REGISTRY_CAP;
/// Metadata rows one queue may evict when the table is at `INBOX_MAX_ROWS`.
pub const INBOX_EVICT_PAGE: usize = 64;
/// Lane-bus store operations admitted at once (blocking-pool tenants; they
/// serialize on the engine store mutex anyway).
pub const LANE_BUS_STORE_CONCURRENCY: usize = 2;
/// How long a request waits for a store permit before `503 lane_bus_unavailable`.
pub const LANE_BUS_STORE_WAIT_MS: u64 = 2_000;
/// The longest a serve-path inbox call (`pending`, `mark_delivered`) waits
/// for the engine store mutex before answering `InboxError::Unavailable`.
pub const INBOX_SERVE_PATH_LOCK_WAIT_MS: u64 = 5;
/// The largest request body a lane-bus route buffers: a JSON-escaped
/// 4 KiB text (at most six bytes per byte, `\u00XX`) plus 1 KiB for the
/// traces and keys. Applied as the routes' `DefaultBodyLimit` (axum's
/// default would buffer 2 MiB). A larger body stops buffering at the bound,
/// and the handler answers the typed, counted `413 lane_message_too_large`.
pub const LANE_BUS_MAX_BODY_BYTES: usize = 6 * INBOX_MAX_TEXT_BYTES + 1_024;
/// `PRAGMA journal_size_limit` on the engine connection, set by
/// [`EngineInbox::open`]: zero, so the first commit after SQLite restarts the
/// write-ahead log truncates `state-engine.sqlite-wal` to that commit's own
/// frames, and no older page image (which can hold dropped message text)
/// survives past a WAL restart. Cost: one `ftruncate` per WAL restart.
pub const ENGINE_WAL_SIZE_LIMIT_BYTES: i64 = 0;

/// Every refusal the three inbox routes answered (any cause, after auth).
static ROUTE_REFUSALS: AtomicU64 = AtomicU64::new(0);

// ---------------------------------------------------------------------------
// Hot statements. One set of strings: the executing path and the VM-step
// detectors in `tests/lane_bus_inbox.rs` share these constants, so a probe can
// never green a statement the inbox does not actually run. Every read names
// its index; SQLite refuses to prepare a statement whose named index is
// missing, so an index regression is a loud store error, never a silent scan.
// ---------------------------------------------------------------------------

/// Open-time recipient walk: the next distinct recipient after `?1` that
/// holds a LIVE row (an O(log n) seek of the LIVE-only partial index
/// `lane_messages_live_to`, one row). A recipient holding only acked or
/// expired metadata is not in that index, so the rebuild visits live
/// recipients only and its cost is independent of the retained metadata
/// and of how many recipients hold it.
pub const INDEX_NEXT_TRACE_STATEMENT: &str =
    "SELECT to_trace FROM lane_messages INDEXED BY lane_messages_live_to
      WHERE state IN ('queued', 'delivered') AND to_trace > ?1
      ORDER BY to_trace LIMIT 1";

/// Open-time live rows of one recipient, oldest first, from the same
/// LIVE-only index (queued and delivered in one ordered read).
pub const INDEX_TRACE_STATE_STATEMENT: &str = "SELECT id, queued_ms, expires_ms, from_trace
       FROM lane_messages INDEXED BY lane_messages_live_to
      WHERE state IN ('queued', 'delivered') AND to_trace = ?1
      ORDER BY queued_ms, id LIMIT ?2";

/// Bounded row census: `?1` = `INBOX_MAX_ROWS + 1`, so the count stops one
/// past the table bound however large the table has grown — O(min(rows,
/// bound + 1)), never O(rows). Runs at open and on the at-bound path only.
pub const ROW_COUNT_STATEMENT: &str = "SELECT count(*) FROM (
        SELECT 1 FROM lane_messages INDEXED BY lane_messages_expires
         ORDER BY expires_ms LIMIT ?1)";

/// At-bound eviction page: the `?1` oldest acked/expired METADATA rows by
/// `expires_ms`, read from the METADATA-only partial index
/// `lane_messages_metadata_expires` (engine migration 5). Live rows are not
/// in that index, so however many of them expire earlier than the metadata
/// (an ack keeps the row's original, possibly day-long, `expires_ms`), the
/// page costs O(page) and finds every evictable row. The `expires_ms >= 0`
/// bound (every stored `expires_ms` is a non-negative epoch millisecond,
/// written only from a `u64`) makes the read a range seek of the index
/// rather than an unbounded scan of it, as the prune walk's `< ?1` does.
pub const EVICT_PAGE_STATEMENT: &str =
    "SELECT id FROM lane_messages INDEXED BY lane_messages_metadata_expires
      WHERE state IN ('acked', 'expired') AND expires_ms >= 0
      ORDER BY expires_ms LIMIT ?1";

/// The inbox's own metadata retention walk: acked/expired rows whose
/// `expires_ms` is older than `?1` (`now - INBOX_METADATA_RETENTION_MS`),
/// oldest first, at most `?2`, through the same METADATA-only index. It IS
/// the engine store's shared `LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT`:
/// the inbox's unlatched expiry step is the ONE lane-message prune path
/// (nothing prunes `lane_messages` inside the latching `run_retention`).
#[cfg(feature = "sqlite")]
pub const PRUNE_WALK_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT;

/// Delete one metadata row by its key-domain primary key. The state guard
/// makes a live row undeletable by eviction or prune. The engine store's
/// shared `LANE_MESSAGES_METADATA_DELETE_STATEMENT`.
#[cfg(feature = "sqlite")]
pub const DELETE_METADATA_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGES_METADATA_DELETE_STATEMENT;

/// Turn-delivery read: live rows of one recipient in one pending state,
/// oldest first, LIMIT-bounded.
pub const PENDING_STATEMENT: &str =
    "SELECT id, from_trace, text, queued_ms, expires_ms, delivered_ms
       FROM lane_messages INDEXED BY lane_messages_to_state
      WHERE to_trace = ?1 AND state = ?2 AND expires_ms > ?3
      ORDER BY queued_ms, id LIMIT ?4";

/// Recipient view: one state's newest rows, LIMIT-bounded.
pub const LIST_STATEMENT: &str =
    "SELECT id, from_trace, state, text, text_bytes, queued_ms, expires_ms, delivered_ms, acked_ms
       FROM lane_messages INDEXED BY lane_messages_to_state
      WHERE to_trace = ?1 AND state = ?2
      ORDER BY queued_ms DESC, id DESC LIMIT ?3";

/// One row by its key-domain primary key (the `WITHOUT ROWID` intrinsic key).
pub const ROW_BY_ID_STATEMENT: &str =
    "SELECT id, from_trace, to_trace, state, text, text_bytes, queued_ms, expires_ms,
            delivered_ms, acked_ms
       FROM lane_messages WHERE id = ?1";

pub const INSERT_STATEMENT: &str = "INSERT INTO lane_messages
        (id, from_trace, to_trace, state, text, text_bytes, queued_ms, expires_ms)
     VALUES (?1, ?2, ?3, 'queued', ?4, ?5, ?6, ?7)";

/// First delivery only: `delivered_ms` is set once.
pub const DELIVER_STATEMENT: &str =
    "UPDATE lane_messages SET state = 'delivered', delivered_ms = ?2
      WHERE id = ?1 AND state = 'queued' AND expires_ms > ?2";

/// Ack drops the text and keeps the metadata.
pub const ACK_STATEMENT: &str =
    "UPDATE lane_messages SET state = 'acked', text = NULL, acked_ms = ?2
      WHERE id = ?1 AND state IN ('queued', 'delivered')";

/// Expiry drops the text and keeps the metadata.
pub const EXPIRE_STATEMENT: &str = "UPDATE lane_messages SET state = 'expired', text = NULL
      WHERE id = ?1 AND state IN ('queued', 'delivered') AND expires_ms <= ?2";

// ---------------------------------------------------------------------------
// Custody statements (lanes2 D2, INT-07): `lane_message_operations`, the
// lane-bus custody migration inside engine schema 5
// (`store::LANE_BUS_CUSTODY_DDL`). Every read is a primary-key point read or
// a LIMIT-bounded walk of a state-partial index.
// ---------------------------------------------------------------------------

/// One custody record by its key `(scope, operation_id)`. The engine
/// store's shared constant (prepared by its custody probe).
#[cfg(feature = "sqlite")]
pub const OPERATION_BY_KEY_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGE_OPERATIONS_BY_KEY_STATEMENT;

/// The custody record, written in the SAME transaction as its message row.
/// The engine store's shared constant (prepared by its custody probe).
#[cfg(feature = "sqlite")]
pub const OPERATION_INSERT_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGE_OPERATIONS_INSERT_STATEMENT;

/// A receipt past its retry horizon becomes a tombstone: recipient and
/// expiry dropped; sender, message id and digest kept for lookup. The engine
/// store's shared constant (prepared by its custody probe).
#[cfg(feature = "sqlite")]
pub const OPERATION_TOMBSTONE_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGE_OPERATIONS_TOMBSTONE_STATEMENT;

/// Bounded custody census: `?1` = the bound + 1, so O(min(rows, bound + 1)).
pub const OPERATION_ROW_COUNT_STATEMENT: &str = "SELECT count(*) FROM (
        SELECT 1 FROM lane_message_operations LIMIT ?1)";

/// Receipts issued before `?1`, oldest first, at most `?2` (the
/// receipt-only partial index), with their sender. The engine store's shared
/// constant.
#[cfg(feature = "sqlite")]
pub const OPERATION_RECEIPT_WALK_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGE_OPERATIONS_RECEIPT_WALK_STATEMENT;

/// Every receipt's `(scope, from_trace)`, at most `?1` (the receipt-only
/// partial index): the open-time rebuild of the per-principal and per-sender
/// receipt shares. The engine store's shared constant.
#[cfg(feature = "sqlite")]
pub const OPERATION_RECEIPT_SHARES_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGE_OPERATIONS_RECEIPT_SHARES_STATEMENT;

/// Tombstones issued before `?1`, oldest first, at most `?2` (the
/// tombstone-only partial index). The engine store's shared constant.
#[cfg(feature = "sqlite")]
pub const OPERATION_TOMBSTONE_WALK_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGE_OPERATIONS_TOMBSTONE_WALK_STATEMENT;

/// Delete one walked tombstone by key; the state guard keeps every receipt.
#[cfg(feature = "sqlite")]
pub const OPERATION_TOMBSTONE_DELETE_STATEMENT: &str =
    crate::state_engine::store::LANE_MESSAGE_OPERATIONS_TOMBSTONE_DELETE_STATEMENT;

#[cfg(feature = "sqlite")]
const STATE_QUEUED: &str = "queued";
#[cfg(feature = "sqlite")]
const STATE_DELIVERED: &str = "delivered";
#[cfg(feature = "sqlite")]
const STATE_ACKED: &str = "acked";
#[cfg(feature = "sqlite")]
const STATE_EXPIRED: &str = "expired";

#[cfg(feature = "sqlite")]
fn state_name(state: super::MessageState) -> &'static str {
    match state {
        super::MessageState::Queued => STATE_QUEUED,
        super::MessageState::Delivered => STATE_DELIVERED,
        super::MessageState::Acked => STATE_ACKED,
        super::MessageState::Expired => STATE_EXPIRED,
    }
}

#[cfg(feature = "sqlite")]
fn parse_state(raw: &str) -> Option<super::MessageState> {
    match raw {
        STATE_QUEUED => Some(super::MessageState::Queued),
        STATE_DELIVERED => Some(super::MessageState::Delivered),
        STATE_ACKED => Some(super::MessageState::Acked),
        STATE_EXPIRED => Some(super::MessageState::Expired),
        _ => None,
    }
}

/// A recipient-facing message id: 32 lowercase hex (`MessageId::mint`).
fn parse_message_id(raw: &str) -> Option<MessageId> {
    (raw.len() == 32
        && raw
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
    .then(|| MessageId(raw.to_owned()))
}

// ---------------------------------------------------------------------------
// Sender rule
// ---------------------------------------------------------------------------

/// The registry row for `trace`, if it was seen within `REGISTRY_TTL_MS`:
/// one O(1) point read of the resident projection (`LaneRegistry::get`),
/// never a projection walk and never SQLite. Used only for the
/// recipient-exists check; identity is [`caller_serves`].
fn registry_row_in(registry: &LaneRegistry, trace: &LaneTrace, now_ms: u64) -> Option<AddressRow> {
    registry
        .get(trace)
        .filter(|row| row.last_seen.saturating_add(REGISTRY_TTL_MS) >= now_ms)
}

/// Sender rule: `caller.client_id()` must be in the set of clients that
/// served `trace` within `REGISTRY_TTL_MS` (`LaneRegistry::serves`, the
/// registry's own sender predicate). A caller that presented
/// `server.remote_key` gets no exemption: its client id is
/// `remote-key@<install>`, which serves only a trace the serve path observed
/// under that credential. The same rule authorizes `GET ?to=` and ack, and
/// turn delivery must apply it too, so a client can never be delivered text
/// it cannot acknowledge.
pub fn caller_serves(caller: &LaneBusCaller, trace: &LaneTrace, now_ms: u64) -> bool {
    caller_serves_in(LaneRegistry::global(), caller, trace, now_ms)
}

/// [`caller_serves`] over an explicit registry (private test registries).
pub(crate) fn caller_serves_in(
    registry: &LaneRegistry,
    caller: &LaneBusCaller,
    trace: &LaneTrace,
    now_ms: u64,
) -> bool {
    registry.serves(trace, &caller.client_id(), now_ms)
}

// ---------------------------------------------------------------------------
// Role traces (Lanes W15 L2b): one role authority, `registry::LaneRoles`
// ---------------------------------------------------------------------------

/// The primary-client rule for a ROLE trace: `true` unless `trace` holds a
/// role in the registry's role authority (`registry::LaneRoles::is_role`:
/// the fleet admin, or a lane some board names as its coordinator) and
/// `caller` is not the trace's PRIMARY client — the first client that served
/// it, which the registry keeps as the row's `client_id` and a later client
/// never displaces. A managed token that merely carried a role trace on one
/// model request joins the trace's serving set ([`caller_serves`]) but
/// cannot send as the role, read its inbox or acknowledge for it. Two O(1)
/// registry point reads; never SQLite.
pub fn role_primary(registry: &LaneRegistry, caller: &LaneBusCaller, trace: &LaneTrace) -> bool {
    !registry.is_role(trace)
        || registry
            .get(trace)
            .is_some_and(|row| row.client_id == caller.client_id())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

#[derive(serde::Deserialize)]
struct PostBody {
    to: String,
    from: String,
    text: String,
    #[serde(default)]
    ttl_s: Option<u64>,
    /// lanes2 D2: named only to be REFUSED (`lookup::misrouted_operation`).
    /// The idempotent create is `PUT /v1/lanes/message-operations/<id>`; a
    /// silently ignored operation id here would mint on every retry.
    #[serde(default)]
    operation_id: Option<serde::de::IgnoredAny>,
    #[serde(default)]
    payload_digest: Option<serde::de::IgnoredAny>,
}

/// The body of the idempotent create (lanes2 D2, INT-07): `PUT
/// /v1/lanes/message-operations/<operation id>`. Strict: an unknown field
/// (an `operation_id` in the body included) refuses rather than vanishing.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OperationBody {
    to: String,
    from: String,
    text: String,
    #[serde(default)]
    ttl_s: Option<u64>,
    /// `sha256:<hex>` over the canonical v1 form of this create.
    #[serde(default)]
    payload_digest: Option<String>,
}

#[derive(serde::Deserialize)]
struct AckBody {
    to: String,
}

fn counted(response: Response) -> Response {
    if response.status().is_client_error() || response.status().is_server_error() {
        ROUTE_REFUSALS.fetch_add(1, Ordering::Relaxed);
    }
    response
}

pub(crate) fn unavailable_for(error: &InboxError) -> Response {
    match error {
        InboxError::Store(_) => refuse(BUS_UNAVAILABLE, "the lane inbox store failed"),
        _ => refuse(BUS_UNAVAILABLE, "the lane inbox is unavailable"),
    }
}

fn not_hosted() -> Response {
    refuse(
        BUS_UNAVAILABLE,
        "the lane inbox is not hosted (no state engine)",
    )
}

/// A create that passed every store-free check: what `queue` needs.
pub(crate) struct AdmittedPost {
    from: LaneTrace,
    to: LaneTrace,
    text: String,
    ttl_s: u64,
    /// The admitted caller operation (lanes2 D2), or `None` for a W15 create.
    operation: Option<super::lookup::AdmittedOperation>,
    /// The CHANGEABLE routing rules' refusal of an idempotent create,
    /// deferred to the store: it applies only when no custody record exists
    /// for the operation (a committed operation replays first). Always
    /// `None` for a W15 create, whose routing refusal is immediate.
    deferred: Option<Response>,
    now_ms: u64,
}

/// [`admit_post_with`] over the process-wide role authority.
// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn admit_post(
    registry: &LaneRegistry,
    caller: &LaneBusCaller,
    body: &[u8],
    now_ms: u64,
) -> Result<AdmittedPost, Response> {
    admit_post_with(registry, super::roles::authority(), caller, body, now_ms)
}

/// The W15 create (`POST /v1/lanes/messages`): its body, then
/// [`admit_create`] with no operation. A body naming `operation_id` or
/// `payload_digest` is refused (`lookup::misrouted_operation`).
// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn admit_post_with(
    registry: &LaneRegistry,
    roles: &super::roles::RoleAuthority,
    caller: &LaneBusCaller,
    body: &[u8],
    now_ms: u64,
) -> Result<AdmittedPost, Response> {
    let Ok(body) = serde_json::from_slice::<PostBody>(body) else {
        return Err(refuse(
            MESSAGE_INVALID,
            "body must be {\"to\",\"from\",\"text\",\"ttl_s\"?}",
        ));
    };
    if body.operation_id.is_some() || body.payload_digest.is_some() {
        return Err(super::lookup::misrouted_operation());
    }
    admit_create(
        registry,
        roles,
        caller,
        CreateFields {
            from: &body.from,
            to: &body.to,
            text: body.text,
            ttl_s: body.ttl_s,
        },
        None,
        now_ms,
    )
}

/// The idempotent create (`PUT /v1/lanes/message-operations/<id>`, lanes2
/// D2): its strict body, then [`admit_create`] with the operation.
// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn admit_operation_create(
    registry: &LaneRegistry,
    roles: &super::roles::RoleAuthority,
    caller: &LaneBusCaller,
    operation_id: &str,
    body: &[u8],
    now_ms: u64,
) -> Result<AdmittedPost, Response> {
    let Ok(body) = serde_json::from_slice::<OperationBody>(body) else {
        return Err(refuse(
            MESSAGE_INVALID,
            "body must be {\"to\",\"from\",\"text\",\"ttl_s\"?,\"payload_digest\"} (the \
             operation id is the route's last segment)",
        ));
    };
    admit_create(
        registry,
        roles,
        caller,
        CreateFields {
            from: &body.from,
            to: &body.to,
            text: body.text,
            ttl_s: body.ttl_s,
        },
        Some((operation_id, body.payload_digest.as_deref())),
        now_ms,
    )
}

/// The refusal of a create — and of an outcome lookup, which must be exactly
/// as strict — whose caller may not act as the sender lane (`auth::act_as`):
/// `None` when granted. It depends only on the caller and the lane, never on
/// stored custody state, so it cannot reveal whether an operation exists.
pub(crate) fn sender_refusal(authority: super::auth::LaneAuthority) -> Option<Response> {
    match authority {
        super::auth::LaneAuthority::Granted => None,
        super::auth::LaneAuthority::NotServed => Some(refuse(
            SENDER_NOT_SERVED,
            "`from` is not a lane trace this client token has served",
        )),
        super::auth::LaneAuthority::NotRolePrimary => Some(refuse(
            SENDER_NOT_SERVED,
            "`from` is a role trace (the fleet admin or a workspace coordinator); only the \
             client that served it first may act as it",
        )),
    }
}

/// The fields both create shapes carry.
struct CreateFields<'a> {
    from: &'a str,
    to: &'a str,
    text: String,
    ttl_s: Option<u64>,
}

/// Every store-free check of a create, in order: trace grammar, non-empty
/// text, the role authority's availability (`roles::RoleAuthority::
/// availability_refusal`, a transient 503), the per-lane authority over
/// `from` (`auth::act_as`: the sender rule and, for a role trace, the
/// primary-client rule — the same check the outcome lookup applies), the
/// custody admission of an operation id (`lookup::admit_operation`: shape,
/// retry horizon, canonical digest), then the CHANGEABLE routing rules: the
/// role projection's fail-closed rule (`roles::RoleAuthority::
/// route_refusal`), the coordinator rule and the recipient. A W15 create
/// answers a routing refusal at once; an idempotent create carries it as
/// [`AdmittedPost::deferred`], applied by the store only when no custody
/// record exists, so a committed operation replays its original result even
/// after a role revision, a projection expiry or a registry reset. Runs on
/// the request's own task, never under the store gate.
// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
fn admit_create(
    registry: &LaneRegistry,
    roles: &super::roles::RoleAuthority,
    caller: &LaneBusCaller,
    fields: CreateFields<'_>,
    operation: Option<(&str, Option<&str>)>,
    now_ms: u64,
) -> Result<AdmittedPost, Response> {
    let (Some(from), Some(to)) = (LaneTrace::parse(fields.from), LaneTrace::parse(fields.to))
    else {
        return Err(refuse(
            MESSAGE_INVALID,
            "`from` and `to` must be lane traces of the form lanes/<ws>/<id>",
        ));
    };
    let text = fields.text;
    if text.is_empty() {
        return Err(refuse(MESSAGE_INVALID, "`text` must not be empty"));
    }
    if let Some(refusal) = roles.availability_refusal() {
        return Err(refusal);
    }
    if let Some(refusal) = sender_refusal(super::auth::act_as(registry, caller, &from, now_ms)) {
        return Err(refusal);
    }
    let ttl_s = fields.ttl_s.unwrap_or(INBOX_DEFAULT_TTL_S);
    let operation = match operation {
        None => None,
        Some((raw_id, raw_digest)) => Some(super::lookup::admit_operation(
            caller,
            &from,
            raw_id,
            raw_digest,
            || super::lookup::PayloadDigest::of_lane_message(&from, &to, ttl_s, &text),
            now_ms,
        )?),
    };
    let routing = roles
        .route_refusal(&to, now_ms)
        .or_else(|| registry.routing_refusal(&from, &to))
        .or_else(|| {
            registry_row_in(registry, &to, now_ms).is_none().then(|| {
                refuse(
                    RECIPIENT_UNKNOWN,
                    "`to` is not a lane trace seen by this Throttle in the last 7 days",
                )
            })
        });
    let deferred = match (routing, operation.is_some()) {
        (Some(refusal), false) => return Err(refusal),
        (routing, _) => routing,
    };
    Ok(AdmittedPost {
        from,
        to,
        text,
        ttl_s,
        operation,
        deferred,
        now_ms,
    })
}

/// The store half of a create (under the store gate on the route). With an
/// admitted operation id the create is idempotent
/// (`LaneMessageStore::queue_operation`): a commit or a replay answers the
/// original `202` plus its receipt, and a deferred routing refusal applies
/// only when no custody record exists; without one it is the W15 create.
pub(crate) fn queue_admitted(store: &dyn LaneMessageStore, post: AdmittedPost) -> Response {
    let request = QueueRequest {
        from: &post.from,
        to: &post.to,
        text: &post.text,
        ttl_s: post.ttl_s,
        now_ms: post.now_ms,
    };
    if let Some(operation) = post.operation.as_ref() {
        let deferred = post.deferred;
        return match store.queue_operation(request, &operation.request(deferred.is_none())) {
            Ok(outcome) => super::lookup::operation_response(outcome, &operation.owner, deferred),
            Err(error) => queue_refusal(error),
        };
    }
    match store.queue(request) {
        Ok(meta) => (
            axum::http::StatusCode::ACCEPTED,
            axum::Json(serde_json::json!({
                "v": 1,
                "id": meta.id,
                "state": "queued",
                "expires_at": meta.expires_at,
            })),
        )
            .into_response(),
        Err(error) => queue_refusal(error),
    }
}

/// The registered refusal of a failed queue (either create shape).
fn queue_refusal(error: InboxError) -> Response {
    match error {
        InboxError::TextTooLarge { bytes, max } => refuse(
            MESSAGE_TOO_LARGE,
            format!("`text` is {bytes} bytes; at most {max} are accepted"),
        ),
        InboxError::TtlOutOfRange => refuse(
            MESSAGE_INVALID,
            format!("`ttl_s` must be 1..={}", super::INBOX_MAX_TTL_S),
        ),
        InboxError::InboxFull => refuse(
            INBOX_FULL,
            "the recipient's inbox, this sender's share of it, this Throttle's inbox, or its \
             operation custody table is full",
        ),
        error => unavailable_for(&error),
    }
}

/// A GET that passed every store-free check.
pub(crate) struct AdmittedList {
    to: LaneTrace,
    include_text: bool,
    limit: usize,
    now_ms: u64,
}

// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn admit_list(
    registry: &LaneRegistry,
    caller: &LaneBusCaller,
    raw_query: Option<&str>,
    now_ms: u64,
) -> Result<AdmittedList, Response> {
    let mut to = None;
    let mut include_text = false;
    let mut limit = LIST_DEFAULT_LIMIT;
    for (key, value) in url::form_urlencoded::parse(raw_query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "to" => to = Some(value.into_owned()),
            "include_text" => match value.as_ref() {
                "1" | "true" => include_text = true,
                "0" | "false" => include_text = false,
                _ => return Err(refuse(MESSAGE_INVALID, "`include_text` must be 0 or 1")),
            },
            "limit" => match value.parse::<usize>() {
                Ok(parsed) if (1..=LIST_MAX_LIMIT).contains(&parsed) => limit = parsed,
                _ => return Err(refuse(MESSAGE_INVALID, "`limit` must be 1..=200")),
            },
            _ => {}
        }
    }
    let Some(to) = to.as_deref().and_then(LaneTrace::parse) else {
        return Err(refuse(
            MESSAGE_INVALID,
            "`to` is required and must be a lane trace lanes/<ws>/<id>",
        ));
    };
    if !caller_serves_in(registry, caller, &to, now_ms) {
        return Err(refuse(
            NOT_RECIPIENT,
            "this client token does not serve the `to` lane trace",
        ));
    }
    if let Some(refusal) = super::roles::authority().availability_refusal() {
        return Err(refusal);
    }
    if !role_primary(registry, caller, &to) {
        return Err(refuse(
            NOT_RECIPIENT,
            "`to` is a role trace; only the client that served it first may read its inbox",
        ));
    }
    Ok(AdmittedList {
        to,
        include_text,
        limit,
        now_ms,
    })
}

pub(crate) fn list_admitted(store: &dyn LaneMessageStore, list: &AdmittedList) -> Response {
    match store.list(&list.to, list.include_text, list.limit, list.now_ms) {
        Ok(messages) => {
            axum::Json(serde_json::json!({ "v": 1, "messages": messages })).into_response()
        }
        Err(error) => unavailable_for(&error),
    }
}

/// An ack that passed every store-free check.
pub(crate) struct AdmittedAck {
    id: MessageId,
    to: LaneTrace,
    now_ms: u64,
}

// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn admit_ack(
    registry: &LaneRegistry,
    caller: &LaneBusCaller,
    id: &str,
    body: &[u8],
    now_ms: u64,
) -> Result<AdmittedAck, Response> {
    let Some(id) = parse_message_id(id) else {
        return Err(refuse(
            MESSAGE_INVALID,
            "the message id must be 32 lowercase hex",
        ));
    };
    let Some(to) = serde_json::from_slice::<AckBody>(body)
        .ok()
        .and_then(|body| LaneTrace::parse(&body.to))
    else {
        return Err(refuse(
            MESSAGE_INVALID,
            "body must be {\"to\": \"lanes/<ws>/<id>\"}",
        ));
    };
    if !caller_serves_in(registry, caller, &to, now_ms) {
        return Err(refuse(
            NOT_RECIPIENT,
            "this client token does not serve the `to` lane trace",
        ));
    }
    if let Some(refusal) = super::roles::authority().availability_refusal() {
        return Err(refusal);
    }
    if !role_primary(registry, caller, &to) {
        return Err(refuse(
            NOT_RECIPIENT,
            "`to` is a role trace; only the client that served it first may acknowledge for it",
        ));
    }
    Ok(AdmittedAck { id, to, now_ms })
}

pub(crate) fn ack_admitted(store: &dyn LaneMessageStore, ack: &AdmittedAck) -> Response {
    match store.ack(&ack.id, &ack.to, ack.now_ms) {
        Ok(meta) => axum::Json(serde_json::json!({
            "v": 1,
            "id": meta.id,
            "state": "acked",
            "acked_at": meta.acked_at,
        }))
        .into_response(),
        Err(InboxError::NotFound) => refuse(MESSAGE_UNKNOWN, "no such message"),
        Err(InboxError::NotRecipient) => refuse(
            NOT_RECIPIENT,
            "the message is addressed to another lane trace",
        ),
        Err(InboxError::Expired) => refuse(
            MESSAGE_EXPIRED,
            "the message expired before it was acknowledged",
        ),
        Err(error) => unavailable_for(&error),
    }
}

/// The process-wide store gate: [`LANE_BUS_STORE_CONCURRENCY`] permits.
pub(crate) fn store_gate() -> &'static tokio::sync::Semaphore {
    static GATE: OnceLock<tokio::sync::Semaphore> = OnceLock::new();
    GATE.get_or_init(|| tokio::sync::Semaphore::new(LANE_BUS_STORE_CONCURRENCY))
}

/// Run one route's synchronous store work on the blocking pool under a
/// permit of `gate`, waiting at most `wait` for it. The permit moves into the
/// blocking closure, so it is held until the SQLite work actually ends even
/// if the request future is dropped. No permit in time, or a blocking task
/// that stopped, is `503 lane_bus_unavailable`; no runtime worker ever waits
/// on the engine store mutex.
pub(crate) async fn gated<F>(
    gate: &'static tokio::sync::Semaphore,
    wait: std::time::Duration,
    work: F,
) -> Response
where
    F: FnOnce() -> Response + Send + 'static,
{
    let permit = match tokio::time::timeout(wait, gate.acquire()).await {
        Ok(Ok(permit)) => permit,
        _ => {
            return refuse(
                BUS_UNAVAILABLE,
                "the lane inbox is busy; retry the request shortly",
            )
        }
    };
    match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        work()
    })
    .await
    {
        Ok(response) => response,
        Err(_) => refuse(
            BUS_UNAVAILABLE,
            "the lane inbox operation stopped unexpectedly",
        ),
    }
}

/// The route wrapper: the store-free admission (`admit`) runs first on the
/// request's own task and answers every refusal without a permit; only an
/// admitted request's store call (`store_work`) runs under the store gate.
/// No hosted store answers 503 once admission passed.
pub(crate) async fn routed<A, F>(admit: Result<A, Response>, store_work: F) -> Response
where
    A: Send + 'static,
    F: FnOnce(&'static dyn LaneMessageStore, A) -> Response + Send + 'static,
{
    let response = match admit {
        Err(refusal) => refusal,
        Ok(admitted) => match inbox_store() {
            None => not_hosted(),
            Some(store) => {
                gated(
                    store_gate(),
                    std::time::Duration::from_millis(LANE_BUS_STORE_WAIT_MS),
                    move || store_work(store, admitted),
                )
                .await
            }
        },
    };
    counted(response)
}

/// The request body the route buffered, or the typed refusal for an
/// extractor rejection: a body past [`LANE_BUS_MAX_BODY_BYTES`] (the routes'
/// `DefaultBodyLimit`) is `413 lane_message_too_large`, any other buffering
/// failure `400 lane_message_invalid` — never axum's untyped plain-text
/// answer. The caller counts the refusal like every other.
// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn buffered_body(
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> Result<bytes::Bytes, Response> {
    body.map_err(|rejection| {
        // 413: axum's length-limit rejection (compared as a number so the
        // refusal gate's raw-status scan stays exact).
        if rejection.status().as_u16() == 413 {
            refuse(
                MESSAGE_TOO_LARGE,
                format!("the request body is larger than {LANE_BUS_MAX_BODY_BYTES} bytes"),
            )
        } else {
            refuse(MESSAGE_INVALID, "the request body could not be read")
        }
    })
}

/// `POST /v1/lanes/messages {to, from, text, ttl_s?}` -> `202 {v, id, state, expires_at}`.
///
/// The body arrives as the extractor's `Result` (an amendment of the frozen
/// S0 signature, which took `bytes::Bytes`), so an oversized body is the
/// typed, counted `413 lane_message_too_large`.
pub async fn post_message_handler(
    axum::Extension(caller): axum::Extension<LaneBusCaller>,
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> axum::response::Response {
    let now_ms = crate::state::now_ms_pub();
    // lanes2 E1 (QI-06): an RC daemon is never a second custody owner.
    let admitted = match (
        super::lookup::w15_owner_refusal(super::lookup::custody_owner()),
        buffered_body(body),
    ) {
        (Some(refusal), _) => Err(refusal),
        (None, Ok(body)) => admit_post(LaneRegistry::global(), &caller, &body, now_ms),
        (None, Err(refusal)) => Err(refusal),
    };
    routed(admitted, queue_admitted).await
}

/// `GET /v1/lanes/messages?to=&include_text=&limit=` -> `200 {v, messages}`.
pub async fn get_messages_handler(
    axum::Extension(caller): axum::Extension<LaneBusCaller>,
    axum::extract::RawQuery(q): axum::extract::RawQuery,
) -> axum::response::Response {
    let now_ms = crate::state::now_ms_pub();
    let admitted = match super::lookup::w15_owner_refusal(super::lookup::custody_owner()) {
        Some(refusal) => Err(refusal),
        None => admit_list(LaneRegistry::global(), &caller, q.as_deref(), now_ms),
    };
    routed(admitted, |store, list| list_admitted(store, &list)).await
}

/// `POST /v1/lanes/messages/<id>/ack {to}` -> `200 {v, id, state, acked_at}`.
///
/// The path id and the body arrive as the extractors' `Result`s
/// (an amendment of the frozen S0 signature), so a path that does not
/// decode is `400 lane_message_invalid` and an oversized body
/// `413 lane_message_too_large`, both typed and counted.
pub async fn ack_handler(
    axum::Extension(caller): axum::Extension<LaneBusCaller>,
    id: Result<axum::extract::Path<String>, axum::extract::rejection::PathRejection>,
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> axum::response::Response {
    let now_ms = crate::state::now_ms_pub();
    let admitted = match (
        super::lookup::w15_owner_refusal(super::lookup::custody_owner()),
        id,
    ) {
        (Some(refusal), _) => Err(refusal),
        (None, Err(_)) => Err(refuse(
            MESSAGE_INVALID,
            "the message id must be 32 lowercase hex",
        )),
        (None, Ok(axum::extract::Path(id))) => match buffered_body(body) {
            Ok(body) => admit_ack(LaneRegistry::global(), &caller, &id, &body, now_ms),
            Err(refusal) => Err(refusal),
        },
    };
    routed(admitted, |store, ack| ack_admitted(store, &ack)).await
}

/// The seven `lanes_messages_*` series, process-wide and unlabelled.
/// `lanes_messages_refused` counts every refusal the three inbox routes
/// answered after authentication; the rest come from the installed store
/// (zero when none is hosted).
pub fn render(include_help: bool) -> String {
    use std::fmt::Write as _;
    let metrics = inbox_store()
        .map(|store| store.metrics())
        .unwrap_or_default();
    let (operation_rows, operations_refused) = inbox_store()
        .map(|store| store.operation_metrics())
        .unwrap_or_default();
    let custody_available = inbox_store().is_some_and(|store| store.custody_available());
    let mut body = String::new();
    for (name, kind, help, value) in [
        (
            "lanes_messages_queued",
            "counter",
            "Lane messages accepted into the inbox.",
            metrics.queued,
        ),
        (
            "lanes_messages_delivered",
            "counter",
            "Lane messages delivered for the first time (queued -> delivered).",
            metrics.delivered,
        ),
        (
            "lanes_messages_acked",
            "counter",
            "Lane messages acknowledged by their recipient.",
            metrics.acked,
        ),
        (
            "lanes_messages_expired",
            "counter",
            "Lane messages that reached their TTL unacknowledged.",
            metrics.expired,
        ),
        (
            "lanes_messages_refused",
            "counter",
            "Refusals answered by the lane inbox routes after authentication.",
            ROUTE_REFUSALS.load(Ordering::Relaxed),
        ),
        (
            "lanes_messages_store_errors",
            "counter",
            "Lane inbox store failures (never latch the state engine).",
            metrics.store_errors,
        ),
        (
            "lanes_messages_rows",
            "gauge",
            "Lane inbox rows (pending plus retained metadata).",
            metrics.rows,
        ),
        (
            "lanes_message_operations_rows",
            "gauge",
            "Lane message custody records (receipts plus tombstones).",
            operation_rows,
        ),
        (
            "lanes_message_operations_refused",
            "counter",
            "Idempotent lane message creates refused at a custody share or the custody bound.",
            operations_refused,
        ),
        (
            "lanes_message_operations_custody",
            "gauge",
            "1 when idempotent message custody opened on this inbox, 0 when it is suspended \
             (no inbox, or its custody table failed the open-time shape probe).",
            u64::from(custody_available),
        ),
    ] {
        if include_help {
            let _ = writeln!(body, "# HELP {name} {help}");
            let _ = writeln!(body, "# TYPE {name} {kind}");
        }
        let _ = writeln!(body, "{name} {value}");
    }
    body
}

// ---------------------------------------------------------------------------
// The state-engine store
// ---------------------------------------------------------------------------

#[cfg(feature = "sqlite")]
pub use engine::{EngineInbox, Limits, OpenWork, OperationLimits, RetentionCounts};

#[cfg(feature = "sqlite")]
mod engine {
    use std::collections::{BTreeSet, HashMap, VecDeque};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;

    use parking_lot::Mutex as ParkingMutex;
    use rusqlite::{params, OptionalExtension as _};

    use super::super::lookup::{
        outcome_for, scope_share, source_revision, OperationId, OperationOutcome, OperationRecord,
        OperationRequest, OperationScope, OPERATION_EVICT_PAGE, OPERATION_MAX_PER_SCOPE,
        OPERATION_MAX_PER_SENDER, OPERATION_MAX_ROWS, OPERATION_PAGE, OPERATION_RETRY_HORIZON_MS,
        OPERATION_TOMBSTONE_RETENTION_MS,
    };
    use super::super::{
        Envelope, InboxError, InboxMetrics, LaneMessageStore, LaneTrace, MessageId, MessageMeta,
        MessageState, PendingBatch, QueueRequest, INBOX_EXPIRE_PAGE, INBOX_MAX_PENDING_PER_TRACE,
        INBOX_MAX_ROWS, INBOX_MAX_TEXT_BYTES, INBOX_MAX_TTL_S, INBOX_METADATA_RETENTION_MS,
    };
    use super::{
        parse_state, state_name, ACK_STATEMENT, DELETE_METADATA_STATEMENT, DELIVER_STATEMENT,
        EVICT_PAGE_STATEMENT, EXPIRE_STATEMENT, INBOX_ADMISSION_SENDERS_MAX,
        INBOX_ADMISSION_WINDOW_MS, INBOX_EVICT_PAGE, INBOX_MAX_ADMISSIONS_PER_SENDER,
        INBOX_MAX_LIVE_PER_PAIR, INBOX_MAX_LIVE_PER_SENDER, INBOX_RECOUNT_INTERVAL_MS,
        INBOX_SERVE_PATH_LOCK_WAIT_MS, INDEX_NEXT_TRACE_STATEMENT, INDEX_TRACE_STATE_STATEMENT,
        INSERT_STATEMENT, LANE_BUS_STORE_WAIT_MS, LIST_MAX_LIMIT, LIST_STATEMENT,
        OPERATION_BY_KEY_STATEMENT, OPERATION_INSERT_STATEMENT, OPERATION_RECEIPT_SHARES_STATEMENT,
        OPERATION_RECEIPT_WALK_STATEMENT, OPERATION_ROW_COUNT_STATEMENT,
        OPERATION_TOMBSTONE_DELETE_STATEMENT, OPERATION_TOMBSTONE_STATEMENT,
        OPERATION_TOMBSTONE_WALK_STATEMENT, PENDING_STATEMENT, PRUNE_WALK_STATEMENT,
        ROW_BY_ID_STATEMENT, ROW_COUNT_STATEMENT, STATE_DELIVERED, STATE_QUEUED,
    };
    use crate::state_engine::host::EngineHost;

    fn sql_i64(value: u64) -> i64 {
        i64::try_from(value).unwrap_or(i64::MAX)
    }

    fn sql_u64(value: i64) -> u64 {
        u64::try_from(value).unwrap_or(0)
    }

    fn corrupt(what: &str) -> rusqlite::Error {
        rusqlite::Error::FromSqlConversionFailure(
            0,
            rusqlite::types::Type::Text,
            format!("lane_messages {what}").into(),
        )
    }

    /// The inbox's admission bounds. Production uses [`Limits::PRODUCTION`];
    /// the reduced-limit seam ([`EngineInbox::with_limits`]) drives the SAME
    /// queue path with small numbers so every refusal and the eviction are
    /// provable without tens of thousands of rows.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct Limits {
        /// Live rows per daemon, and the table's total row bound.
        pub max_rows: usize,
        /// Live rows per recipient trace.
        pub per_trace: usize,
        /// Live rows per sender trace.
        pub per_sender_live: usize,
        /// Live rows one sender trace may hold in one recipient's inbox.
        pub per_pair: usize,
        /// Admissions per sender trace per admission window.
        pub per_sender_admissions: u32,
    }

    impl Limits {
        pub const PRODUCTION: Limits = Limits {
            max_rows: INBOX_MAX_ROWS,
            per_trace: INBOX_MAX_PENDING_PER_TRACE,
            per_sender_live: INBOX_MAX_LIVE_PER_SENDER,
            per_pair: INBOX_MAX_LIVE_PER_PAIR,
            per_sender_admissions: INBOX_MAX_ADMISSIONS_PER_SENDER,
        };
    }

    /// The custody table's bounds (lanes2 D2). Production uses
    /// [`OperationLimits::PRODUCTION`]; the reduced-bound seam
    /// ([`EngineInbox::with_operation_limits`]) drives the SAME create path
    /// with small numbers.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct OperationLimits {
        /// Custody records (receipts plus tombstones) per daemon.
        pub max_rows: usize,
        /// Receipts one principal (custody scope) may hold.
        pub per_scope: usize,
        /// Receipts one sender lane trace may hold.
        pub per_sender: usize,
    }

    impl OperationLimits {
        pub const PRODUCTION: OperationLimits = OperationLimits {
            max_rows: OPERATION_MAX_ROWS,
            per_scope: OPERATION_MAX_PER_SCOPE,
            per_sender: OPERATION_MAX_PER_SENDER,
        };
    }

    /// One live (queued or delivered) row in the resident index.
    struct Live {
        to: LaneTrace,
        from: String,
        expires_ms: u64,
    }

    /// Resident index: every live (queued or delivered) row, by recipient
    /// (oldest first), by expiry, by sender and by (sender, recipient); the
    /// current admission window; and the table's row count. Bounded by the
    /// live cap.
    #[derive(Default)]
    pub(super) struct PendingIndex {
        by_trace: HashMap<LaneTrace, VecDeque<String>>,
        entries: HashMap<String, Live>,
        by_expiry: BTreeSet<(u64, String)>,
        by_sender: HashMap<String, usize>,
        by_pair: HashMap<(String, LaneTrace), usize>,
        admission_window: u64,
        admissions: HashMap<String, u32>,
        /// Rows in the table (live plus metadata). Changed ONLY while the
        /// engine store mutex is held (insert, eviction, prune, census), so a
        /// census can never overwrite an insert still in flight. Rows the
        /// engine retention cycle deletes are invisible until the next
        /// census, so this may over-state the table, never under-state it.
        rows: u64,
        next_census_ms: u64,
        /// Custody records (`lane_message_operations`), receipts plus
        /// tombstones. Changed ONLY under the engine store mutex (create,
        /// eviction, prune, the open census); only the inbox writes the
        /// table, so the count is exact.
        operations: u64,
        /// Receipts (inside their retry horizon) per custody scope and per
        /// sender trace: the custody shares. Changed ONLY under the engine
        /// store mutex (create, tombstoning, the open rebuild); bounded by
        /// the receipts the table holds.
        /// Receipts per principal share key (`OperationScope::share`:
        /// principal plus kind, every lane of the principal).
        receipts_by_scope: HashMap<String, u64>,
        receipts_by_sender: HashMap<String, u64>,
    }

    impl PendingIndex {
        fn insert(&mut self, id: &str, to: &LaneTrace, from: &str, expires_ms: u64) {
            if self.entries.contains_key(id) {
                return;
            }
            self.entries.insert(
                id.to_owned(),
                Live {
                    to: to.clone(),
                    from: from.to_owned(),
                    expires_ms,
                },
            );
            self.by_trace
                .entry(to.clone())
                .or_default()
                .push_back(id.to_owned());
            self.by_expiry.insert((expires_ms, id.to_owned()));
            *self.by_sender.entry(from.to_owned()).or_default() += 1;
            *self
                .by_pair
                .entry((from.to_owned(), to.clone()))
                .or_default() += 1;
        }

        fn remove(&mut self, id: &str) -> bool {
            let Some(live) = self.entries.remove(id) else {
                return false;
            };
            self.by_expiry.remove(&(live.expires_ms, id.to_owned()));
            if let Some(queue) = self.by_trace.get_mut(&live.to) {
                queue.retain(|queued| queued != id);
                if queue.is_empty() {
                    self.by_trace.remove(&live.to);
                }
            }
            if let Some(count) = self.by_sender.get_mut(&live.from) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.by_sender.remove(&live.from);
                }
            }
            let pair = (live.from, live.to);
            if let Some(count) = self.by_pair.get_mut(&pair) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    self.by_pair.remove(&pair);
                }
            }
            true
        }

        fn pending_for(&self, to: &LaneTrace) -> usize {
            self.by_trace.get(to).map_or(0, VecDeque::len)
        }

        fn live_from(&self, from: &str) -> usize {
            self.by_sender.get(from).copied().unwrap_or(0)
        }

        fn live_pair(&self, from: &str, to: &LaneTrace) -> usize {
            self.by_pair
                .get(&(from.to_owned(), to.clone()))
                .copied()
                .unwrap_or(0)
        }

        /// Count one admission for `from` in the window holding `now_ms`;
        /// `false` (nothing counted) past the per-sender or sender-map bound.
        fn admit(&mut self, from: &str, now_ms: u64, max: u32) -> bool {
            let window = now_ms / INBOX_ADMISSION_WINDOW_MS;
            if window != self.admission_window {
                self.admission_window = window;
                self.admissions.clear();
            }
            if let Some(count) = self.admissions.get_mut(from) {
                if *count >= max {
                    return false;
                }
                *count += 1;
                return true;
            }
            if max == 0 || self.admissions.len() >= INBOX_ADMISSION_SENDERS_MAX {
                return false;
            }
            self.admissions.insert(from.to_owned(), 1);
            true
        }

        /// Return an admission whose insert failed (same window only).
        fn unadmit(&mut self, from: &str, now_ms: u64) {
            if now_ms / INBOX_ADMISSION_WINDOW_MS != self.admission_window {
                return;
            }
            if let Some(count) = self.admissions.get_mut(from) {
                *count = count.saturating_sub(1);
            }
        }

        /// `share` is the principal share key (`OperationScope::share`).
        fn add_receipt(&mut self, share: &str, from: &str) {
            *self.receipts_by_scope.entry(share.to_owned()).or_default() += 1;
            *self.receipts_by_sender.entry(from.to_owned()).or_default() += 1;
        }

        fn drop_receipt(&mut self, share: &str, from: &str) {
            fn decrement(map: &mut HashMap<String, u64>, key: &str) {
                if let Some(count) = map.get_mut(key) {
                    *count = count.saturating_sub(1);
                    if *count == 0 {
                        map.remove(key);
                    }
                }
            }
            decrement(&mut self.receipts_by_scope, share);
            decrement(&mut self.receipts_by_sender, from);
        }

        /// `(receipts of the principal share, receipts of the sender)`.
        fn receipt_shares(&self, share: &str, from: &str) -> (u64, u64) {
            (
                self.receipts_by_scope.get(share).copied().unwrap_or(0),
                self.receipts_by_sender.get(from).copied().unwrap_or(0),
            )
        }

        fn due(&self, now_ms: u64, page: usize) -> Vec<String> {
            self.by_expiry
                .iter()
                .take_while(|(expires_ms, _)| *expires_ms <= now_ms)
                .take(page)
                .map(|(_, id)| id.clone())
                .collect()
        }
    }

    /// The `lane_messages` inbox on the state engine (DM-LANE-BUS-INBOX).
    pub struct EngineInbox {
        host: Arc<EngineHost>,
        index: ParkingMutex<PendingIndex>,
        limits: Limits,
        queued: AtomicU64,
        delivered: AtomicU64,
        acked: AtomicU64,
        expired: AtomicU64,
        refused: AtomicU64,
        store_errors: AtomicU64,
        evicted: AtomicU64,
        pruned: AtomicU64,
        evicted_operations: AtomicU64,
        pruned_operations: AtomicU64,
        contended: AtomicU64,
        open_work: OpenWork,
        /// The custody table's bounds (`OperationLimits::PRODUCTION`; the
        /// reduced-bound seam [`EngineInbox::with_operation_limits`]).
        operation_limits: OperationLimits,
        /// Custody creates refused at a custody share or the custody bound.
        operations_refused: AtomicU64,
        /// The engine connection's `secure_delete` before the inbox opened
        /// (0 OFF, 1 ON, 2 FAST): restored after every inbox write, so the
        /// actuator's own writes keep the connection's setting.
        secure_delete_prior: i64,
        /// The engine connection's `synchronous` before the inbox opened
        /// (the engine opens it `NORMAL`): restored after every custody
        /// commit, which runs `FULL` (see `durable`).
        synchronous_prior: i64,
        /// The `synchronous` level the last custody commit read INSIDE its
        /// own transaction (-1 before any): the durability detector's
        /// evidence.
        custody_commit_synchronous: std::sync::atomic::AtomicI64,
        /// Single flight per custody key: the `(scope, operation id)` of
        /// every idempotent create in progress. A second create of the same
        /// key waits (bounded) for the first to finish, so an identical
        /// retry never meets the first attempt's reservation as a quota
        /// refusal. Bounded by the concurrent callers.
        in_flight: ParkingMutex<std::collections::HashSet<(String, String)>>,
        in_flight_done: parking_lot::Condvar,
        /// Detector seam ([`EngineInbox::with_reservation_hook`]): called
        /// after a create's quota reservation, before its transaction (the
        /// single-flight detector parks a first create there). `None` in
        /// production.
        reservation_hook: Option<Arc<dyn Fn() + Send + Sync>>,
        /// Set when the open-time custody probe failed: idempotent custody is
        /// suspended (creates and lookups `Unavailable`), nothing else is.
        custody_fault: Option<String>,
    }

    /// Holds one custody key in [`EngineInbox::in_flight`]; releasing it
    /// wakes every create waiting on the same key.
    struct Flight<'a> {
        inbox: &'a EngineInbox,
        key: (String, String),
    }

    impl Drop for Flight<'_> {
        fn drop(&mut self) {
            self.inbox.in_flight.lock().remove(&self.key);
            self.inbox.in_flight_done.notify_all();
        }
    }

    /// `PRAGMA synchronous` FULL: WAL frames synced at every commit.
    const SYNCHRONOUS_FULL: i64 = 2;

    /// Run one custody write with `PRAGMA synchronous = FULL` and restore
    /// `prior` after it, whether it committed or failed. The pragma cannot
    /// change inside a transaction, so it is set before the IMMEDIATE
    /// transaction begins; the engine's own writes keep the connection's
    /// `NORMAL` (RT §6.1: authoritative custody is FULL; X05: WAL NORMAL may
    /// lose recent commits on power loss).
    fn durable<R>(
        conn: &mut rusqlite::Connection,
        prior: i64,
        work: impl FnOnce(&mut rusqlite::Connection) -> rusqlite::Result<R>,
    ) -> rusqlite::Result<R> {
        conn.pragma_update(None, "synchronous", SYNCHRONOUS_FULL)?;
        let result = work(conn);
        let restored = conn.pragma_update(None, "synchronous", prior);
        let value = result?;
        restored?;
        Ok(value)
    }

    fn serve_path_wait() -> std::time::Duration {
        std::time::Duration::from_millis(INBOX_SERVE_PATH_LOCK_WAIT_MS)
    }

    /// Run one inbox write transaction with `PRAGMA secure_delete = ON` and
    /// restore `prior` after it, whether it committed or failed. `ON` zeroes
    /// the cell space a rewritten or deleted row frees AND every page it
    /// frees (a 4 KiB text spills to overflow pages, which `FAST` would leave
    /// on the freelist intact), so a dropped text — and the older copy a
    /// first-delivery rewrite leaves behind — is overwritten in the database
    /// file. The pragma is a flag on the connection's b-tree, read when a
    /// cell or page is freed, so scoping it to the inbox's own transactions
    /// (under the engine store mutex) keeps the actuator's writes
    /// (`ingest_observation`, the retention cycle) at the connection's own
    /// setting and cost. SQLite does not scrub a page's unallocated area when
    /// a b-tree page is rebuilt during a split, so a fragment of a LIVE row
    /// moved by a split can remain there until the area is reused.
    fn scrubbed<R>(
        conn: &mut rusqlite::Connection,
        prior: i64,
        work: impl FnOnce(&mut rusqlite::Connection) -> rusqlite::Result<R>,
    ) -> rusqlite::Result<R> {
        conn.pragma_update(None, "secure_delete", 1i64)?;
        let result = work(conn);
        let restored = conn.pragma_update(None, "secure_delete", prior);
        let value = result?;
        restored?;
        Ok(value)
    }

    /// Rows the inbox itself removed from the table (never a metric series:
    /// the `lanes_messages_*` names are frozen; the detectors read these).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct RetentionCounts {
        /// Metadata rows evicted by a queue at the table bound.
        pub evicted: u64,
        /// Metadata rows pruned `INBOX_METADATA_RETENTION_MS` past expiry.
        pub pruned: u64,
    }

    /// The outcome of one queue transaction.
    enum Queued {
        Inserted {
            evicted: usize,
            operations_evicted: usize,
        },
        Full,
        /// The custody table holds no evictable tombstone at its bound.
        OperationsFull,
        /// An identical-scope create committed first (re-read inside the
        /// owner transaction).
        Existing(OperationRecord),
    }

    /// What [`EngineInbox::queue_custody`] did.
    enum Custody {
        Inserted(MessageMeta),
        Existing(OperationOutcome),
    }

    impl EngineInbox {
        /// Open the inbox on an attached engine host: record the
        /// connection's `secure_delete` (each inbox write switches it on for
        /// its own transaction only, see `scrubbed`), cap the write-ahead log
        /// at [`super::ENGINE_WAL_SIZE_LIMIT_BYTES`] past a WAL restart, run
        /// the bounded row census and rebuild the resident index by an
        /// index-only walk over the recipients holding live rows (bounded by
        /// `INBOX_MAX_ROWS`).
        pub fn open(host: Arc<EngineHost>, now_ms: u64) -> Result<Self, String> {
            // Idempotent custody first and ON ITS OWN: the custody table is
            // probed and repaired here only (never by the registry's boot
            // load, never by the engine's fail-closed open). A fault — a
            // drifted column set, an unknown shape, a broken index — suspends
            // custody alone, loudly (boot warning, the
            // `lanes_message_operations_custody` gauge at 0, creates and
            // lookups `503`); the W15 inbox below still opens.
            let custody = host
                .with_store_unlatched(|store| {
                    store.ensure_lane_bus_custody_schema()?;
                    let conn = store.connection();
                    Ok((operation_census(conn)?, receipt_share_rows(conn)?))
                })
                .map_err(|error| format!("lane message custody suspended: {error}"));
            if let Err(fault) = &custody {
                tracing::warn!(
                    %fault,
                    "idempotent lane message custody suspended at inbox open; PUT/GET \
                     /v1/lanes/message-operations answer 503, the lane registry and the W15 \
                     inbox are unaffected"
                );
            }
            let (index, open_work, secure_delete_prior, synchronous_prior) = host
                .with_store_unlatched(|store| {
                    let conn = store.connection();
                    let prior: i64 =
                        conn.pragma_query_value(None, "secure_delete", |row| row.get(0))?;
                    let synchronous: i64 =
                        conn.pragma_query_value(None, "synchronous", |row| row.get(0))?;
                    // A dropped text's older page images can sit in
                    // `state-engine.sqlite-wal` until their frame is
                    // overwritten or the WAL is truncated: with the limit at
                    // zero, the first commit after SQLite restarts the WAL
                    // truncates the file to that commit's frames.
                    conn.pragma_update(
                        None,
                        "journal_size_limit",
                        super::ENGINE_WAL_SIZE_LIMIT_BYTES,
                    )?;
                    let (index, work) = rebuild_index(conn, INBOX_MAX_ROWS)?;
                    Ok((index, work, prior, synchronous))
                })
                .map_err(|error| format!("lane inbox open: {error}"))?;
            let (operations, shares, custody_fault) = match custody {
                Ok((operations, shares)) => (operations, shares, None),
                Err(fault) => (0, Vec::new(), Some(fault)),
            };
            let mut index = PendingIndex {
                next_census_ms: now_ms.saturating_add(INBOX_RECOUNT_INTERVAL_MS),
                operations,
                ..index
            };
            for (scope, from) in &shares {
                index.add_receipt(scope_share(scope, from), from);
            }
            Ok(Self {
                host,
                index: ParkingMutex::new(index),
                limits: Limits::PRODUCTION,
                queued: AtomicU64::new(0),
                delivered: AtomicU64::new(0),
                acked: AtomicU64::new(0),
                expired: AtomicU64::new(0),
                refused: AtomicU64::new(0),
                store_errors: AtomicU64::new(0),
                evicted: AtomicU64::new(0),
                pruned: AtomicU64::new(0),
                evicted_operations: AtomicU64::new(0),
                pruned_operations: AtomicU64::new(0),
                contended: AtomicU64::new(0),
                open_work,
                operation_limits: OperationLimits::PRODUCTION,
                operations_refused: AtomicU64::new(0),
                secure_delete_prior,
                synchronous_prior,
                custody_commit_synchronous: std::sync::atomic::AtomicI64::new(-1),
                in_flight: ParkingMutex::new(std::collections::HashSet::new()),
                in_flight_done: parking_lot::Condvar::new(),
                reservation_hook: None,
                custody_fault,
            })
        }

        /// Why idempotent custody is suspended (the open-time probe failed),
        /// or `None` when it is available.
        pub fn custody_fault(&self) -> Option<&str> {
            self.custody_fault.as_deref()
        }

        /// `Unavailable` (503, retryable) while custody is suspended.
        fn require_custody(&self) -> Result<(), InboxError> {
            match self.custody_fault {
                None => Ok(()),
                Some(_) => Err(InboxError::Unavailable),
            }
        }

        /// Reduced-bound seam for the custody-bound detectors: the SAME
        /// create path with a smaller custody table (each share at the whole
        /// table, so only the global bound binds).
        pub fn with_operation_bound(self, max_operations: usize) -> Self {
            self.with_operation_limits(OperationLimits {
                max_rows: max_operations,
                per_scope: max_operations,
                per_sender: max_operations,
            })
        }

        /// Reduced-bound seam for the custody-share detectors: the SAME
        /// create path with smaller custody bounds and shares.
        pub fn with_operation_limits(mut self, limits: OperationLimits) -> Self {
            self.operation_limits = limits;
            self
        }

        /// Detector seam for the single-flight detector: `hook` runs after
        /// every create's quota reservation and before its transaction. No
        /// production caller.
        pub fn with_reservation_hook(mut self, hook: Arc<dyn Fn() + Send + Sync>) -> Self {
            self.reservation_hook = Some(hook);
            self
        }

        /// Custody creates refused at a custody share or the custody bound
        /// since open (the `lanes_message_operations_refused` series).
        pub fn operations_refused(&self) -> u64 {
            self.operations_refused.load(Ordering::Relaxed)
        }

        /// The `synchronous` level the last custody commit read inside its
        /// own transaction (`None` before any), and the engine connection's
        /// level now. The durability detector in `tests/lane_bus_custody.rs`
        /// binds both: FULL (2) inside, the engine's prior after.
        pub fn custody_durability(&self) -> Result<(Option<i64>, i64), String> {
            let inside = self.custody_commit_synchronous.load(Ordering::Relaxed);
            let now = self
                .host
                .with_store_unlatched(|store| {
                    store
                        .connection()
                        .pragma_query_value(None, "synchronous", |row| row.get::<_, i64>(0))
                })
                .map_err(|error| format!("lane inbox synchronous: {error}"))?;
            Ok(((inside >= 0).then_some(inside), now))
        }

        /// Enter the single flight of one custody key, waiting at most
        /// `LANE_BUS_STORE_WAIT_MS` IN TOTAL for an identical create in
        /// progress: one deadline for the whole wait, however many other
        /// keys' completions wake it (every `Flight` drop notifies all).
        /// Past the deadline: `Unavailable` (503, retryable), never a
        /// refusal a client would treat as final.
        fn enter_flight(&self, operation: &OperationRequest<'_>) -> Result<Flight<'_>, InboxError> {
            let key = (
                operation.scope.as_str().to_owned(),
                operation.id.as_str().to_owned(),
            );
            let deadline = std::time::Instant::now()
                + std::time::Duration::from_millis(LANE_BUS_STORE_WAIT_MS);
            let mut in_flight = self.in_flight.lock();
            while in_flight.contains(&key) {
                if self
                    .in_flight_done
                    .wait_until(&mut in_flight, deadline)
                    .timed_out()
                    && in_flight.contains(&key)
                {
                    return Err(InboxError::Unavailable);
                }
            }
            in_flight.insert(key.clone());
            Ok(Flight { inbox: self, key })
        }

        /// Custody records the inbox accounts for (receipts plus tombstones;
        /// the `lanes_message_operations_rows` gauge).
        pub fn operation_rows(&self) -> u64 {
            self.index.lock().operations
        }

        /// The open-time rebuild's measured cost (the VM-step detector in
        /// `tests/lane_bus_inbox.rs` binds it).
        pub fn open_work(&self) -> OpenWork {
            self.open_work
        }

        /// Metadata rows this inbox evicted and pruned since open.
        pub fn retention_counts(&self) -> RetentionCounts {
            RetentionCounts {
                evicted: self.evicted.load(Ordering::Relaxed),
                pruned: self.pruned.load(Ordering::Relaxed),
            }
        }

        /// Reduced-limit seam for the cap detectors: the SAME queue path with
        /// smaller bounds.
        pub fn with_limits(mut self, limits: Limits) -> Self {
            self.limits = limits;
            self
        }

        /// The engine connection's `(secure_delete, journal_size_limit)` as
        /// the inbox leaves them between its own transactions. Read by the
        /// erasure detectors in `tests/lane_bus_inbox.rs`, which cannot reach
        /// the crate-private connection seam; no production caller.
        pub fn engine_erasure_settings(&self) -> Result<(i64, i64), String> {
            self.host
                .with_store_unlatched(|store| {
                    let conn = store.connection();
                    let secure_delete: i64 =
                        conn.pragma_query_value(None, "secure_delete", |row| row.get(0))?;
                    let wal_limit: i64 =
                        conn.pragma_query_value(None, "journal_size_limit", |row| row.get(0))?;
                    Ok((secure_delete, wal_limit))
                })
                .map_err(|error| format!("lane inbox erasure settings: {error}"))
        }

        /// Sabotage seam for the WAL-erasure detector: put the engine
        /// connection's `journal_size_limit` at `limit_bytes` (production
        /// keeps [`super::ENGINE_WAL_SIZE_LIMIT_BYTES`], set by [`Self::open`]).
        pub fn with_engine_wal_size_limit(self, limit_bytes: i64) -> Result<Self, String> {
            self.host
                .with_store_unlatched(|store| {
                    store
                        .connection()
                        .pragma_update(None, "journal_size_limit", limit_bytes)
                })
                .map_err(|error| format!("lane inbox WAL size limit: {error}"))?;
            Ok(self)
        }

        fn store_error(&self, error: impl std::fmt::Display) -> InboxError {
            self.store_errors.fetch_add(1, Ordering::Relaxed);
            InboxError::Store(error.to_string())
        }

        fn note_refusal(&self, error: InboxError) -> InboxError {
            self.refused.fetch_add(1, Ordering::Relaxed);
            error
        }

        /// A serve-path call that found the store mutex held past
        /// `INBOX_SERVE_PATH_LOCK_WAIT_MS`: not a store error.
        fn contended(&self) -> InboxError {
            self.contended.fetch_add(1, Ordering::Relaxed);
            InboxError::Unavailable
        }

        /// Serve-path calls (`pending`, `mark_delivered`) that skipped
        /// because the engine store mutex stayed held past
        /// `INBOX_SERVE_PATH_LOCK_WAIT_MS`.
        pub fn serve_path_contended(&self) -> u64 {
            self.contended.load(Ordering::Relaxed)
        }

        /// The inbox's own metadata retention: one bounded page of acked or
        /// expired rows older than `INBOX_METADATA_RETENTION_MS` past their
        /// expiry, deleted by primary key. Unlatched, and independent of the
        /// engine's event-spine retention cycle and its watermark.
        fn prune_metadata(&self, now_ms: u64) -> Result<usize, InboxError> {
            let cutoff = now_ms.saturating_sub(INBOX_METADATA_RETENTION_MS);
            if cutoff == 0 {
                return Ok(0);
            }
            let pruned = self
                .host
                .with_store_unlatched(|store| {
                    scrubbed(store.connection(), self.secure_delete_prior, |conn| {
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let mut walk = tx.prepare(PRUNE_WALK_STATEMENT)?;
                        let ids = walk
                            .query_map(
                                params![sql_i64(cutoff), sql_i64(INBOX_EXPIRE_PAGE as u64)],
                                |row| row.get::<_, String>(0),
                            )?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        drop(walk);
                        let deleted = delete_metadata(&tx, &ids)?;
                        tx.commit()?;
                        if deleted > 0 {
                            let mut index = self.index.lock();
                            index.rows = index.rows.saturating_sub(deleted as u64);
                        }
                        Ok(deleted)
                    })
                })
                .map_err(|error| self.store_error(error))?;
            self.pruned.fetch_add(pruned as u64, Ordering::Relaxed);
            Ok(pruned)
        }

        /// The custody table's own maintenance (lanes2 D2), one IMMEDIATE
        /// transaction per tick and none while the table is empty: one page of
        /// receipts past the retry horizon becomes tombstones, and one page of
        /// tombstones past `OPERATION_TOMBSTONE_RETENTION_MS` is deleted
        /// (state-guarded). Unlatched, like every lane-bus step.
        fn maintain_operations(&self, now_ms: u64) -> Result<usize, InboxError> {
            if self.custody_fault.is_some() || self.index.lock().operations == 0 {
                return Ok(0);
            }
            let receipt_cutoff = now_ms.saturating_sub(OPERATION_RETRY_HORIZON_MS);
            let tombstone_cutoff = now_ms.saturating_sub(OPERATION_TOMBSTONE_RETENTION_MS);
            let pruned = self
                .host
                .with_store_unlatched(|store| {
                    scrubbed(store.connection(), self.secure_delete_prior, |conn| {
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let mut walk = tx.prepare(OPERATION_RECEIPT_WALK_STATEMENT)?;
                        let keys = walk
                            .query_map(
                                params![sql_i64(receipt_cutoff), sql_i64(OPERATION_PAGE as u64)],
                                |row| {
                                    Ok((
                                        row.get::<_, String>(0)?,
                                        row.get::<_, String>(1)?,
                                        row.get::<_, String>(2)?,
                                    ))
                                },
                            )?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        drop(walk);
                        let mut tombstoned = Vec::with_capacity(keys.len());
                        {
                            let mut tombstone = tx.prepare(OPERATION_TOMBSTONE_STATEMENT)?;
                            for (scope, operation_id, from) in &keys {
                                if tombstone.execute(params![scope, operation_id])? == 1 {
                                    tombstoned.push((scope, from));
                                }
                            }
                        }
                        let pruned = if tombstone_cutoff == 0 {
                            0
                        } else {
                            delete_tombstones(&tx, sql_i64(tombstone_cutoff), OPERATION_PAGE)?
                        };
                        tx.commit()?;
                        if pruned > 0 || !tombstoned.is_empty() {
                            let mut index = self.index.lock();
                            index.operations = index.operations.saturating_sub(pruned as u64);
                            for (scope, from) in tombstoned {
                                index.drop_receipt(scope_share(scope, from), from);
                            }
                        }
                        Ok(pruned)
                    })
                })
                .map_err(|error| self.store_error(error))?;
            self.pruned_operations
                .fetch_add(pruned as u64, Ordering::Relaxed);
            Ok(pruned)
        }

        /// Custody records evicted at the bound and pruned past retention
        /// since open (not a metric series; the detectors read these).
        pub fn operation_retention_counts(&self) -> (u64, u64) {
            (
                self.evicted_operations.load(Ordering::Relaxed),
                self.pruned_operations.load(Ordering::Relaxed),
            )
        }

        /// The ONE queue path, for the W15 create (`operation` = `None`)
        /// and the idempotent create (lanes2 D2). With an operation, the
        /// create first enters the key's single flight, then reads the
        /// custody record: a committed operation replays (or conflicts)
        /// without touching any quota or routing rule, so a lost response
        /// stays recoverable even once the inbox is full or the routing
        /// answer changed. With no record, a deferred routing refusal
        /// (`admits_new_work` false) answers `Refused` and writes nothing.
        /// Otherwise the message row and the custody record commit in ONE
        /// IMMEDIATE transaction under `synchronous = FULL`, which re-reads
        /// the record and checks the custody shares and bound.
        fn queue_custody(
            &self,
            req: QueueRequest<'_>,
            operation: Option<&OperationRequest<'_>>,
        ) -> Result<Custody, InboxError> {
            let bytes = req.text.len();
            if bytes > INBOX_MAX_TEXT_BYTES {
                return Err(self.note_refusal(InboxError::TextTooLarge {
                    bytes,
                    max: INBOX_MAX_TEXT_BYTES,
                }));
            }
            if !(1..=INBOX_MAX_TTL_S).contains(&req.ttl_s) {
                return Err(self.note_refusal(InboxError::TtlOutOfRange));
            }
            if operation.is_some() {
                self.require_custody()?;
            }
            // Single flight per custody key: an identical create in progress
            // finishes first, so this one's pre-read sees its record and never
            // meets its reservation as a quota refusal.
            let _flight = operation
                .map(|operation| self.enter_flight(operation))
                .transpose()?;
            if let Some(operation) = operation {
                let existing = self
                    .host
                    .with_store_unlatched(|store| read_operation(store.connection(), operation))
                    .map_err(|error| self.store_error(error))?;
                if let Some(existing) = existing {
                    return Ok(Custody::Existing(outcome_for(existing, operation.digest)));
                }
                // No record: the deferred routing refusal applies now, before
                // any quota is touched and before anything is written.
                if !operation.admits_new_work {
                    return Ok(Custody::Existing(OperationOutcome::Refused));
                }
            }
            let expires_ms = req.now_ms.saturating_add(req.ttl_s.saturating_mul(1_000));
            let id = MessageId::mint();
            let from = req.from.as_str();
            let limits = self.limits;
            // Reserve under the index lock (never held across SQLite): every
            // live-row bound counts the reservation at once, so concurrent
            // queues cannot overshoot any of them; a failed or refused insert
            // releases it below. Admission counts LIVE rows only — retained
            // metadata never blocks a new message — and one sender's share of
            // one recipient is bounded, so it can never fill that inbox.
            {
                let mut index = self.index.lock();
                let refused = index.entries.len() >= limits.max_rows
                    || index.pending_for(req.to) >= limits.per_trace
                    || index.live_pair(from, req.to) >= limits.per_pair
                    || index.live_from(from) >= limits.per_sender_live
                    || !index.admit(from, req.now_ms, limits.per_sender_admissions);
                if refused {
                    drop(index);
                    return Err(self.note_refusal(InboxError::InboxFull));
                }
                index.insert(&id.0, req.to, from, expires_ms);
            }
            if let Some(hook) = self.reservation_hook.as_ref() {
                hook();
            }
            // The table bound: at `max_rows` rows the SAME transaction evicts
            // one bounded page of the oldest metadata before inserting. Only
            // when nothing in the walk is evictable does it re-count (bounded,
            // at most once per interval) and, still at the bound, refuse.
            let max_rows = limits.max_rows as u64;
            let operation_limits = self.operation_limits;
            let revision = operation.map(|_| source_revision());
            let outcome = self.host.with_store_unlatched(|store| {
                let write = |conn: &mut rusqlite::Connection| {
                    scrubbed(conn, self.secure_delete_prior, |conn| {
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        // Custody first: a record committed since the read
                        // above replays; one sender's or one principal's
                        // receipts stop at their share, so neither can
                        // exhaust the table for the others; at the custody
                        // bound one page of the oldest TOMBSTONES gives way
                        // (a receipt inside its retry horizon never does),
                        // else the create is refused.
                        let mut operations_evicted = 0usize;
                        if let Some(operation) = operation {
                            if let Some(existing) = read_operation(&tx, operation)? {
                                return Ok(Queued::Existing(existing));
                            }
                            let (scope_receipts, sender_receipts) = self
                                .index
                                .lock()
                                .receipt_shares(operation.scope.share(), from);
                            if scope_receipts >= operation_limits.per_scope as u64
                                || sender_receipts >= operation_limits.per_sender as u64
                            {
                                return Ok(Queued::OperationsFull);
                            }
                            if self.index.lock().operations >= operation_limits.max_rows as u64 {
                                operations_evicted =
                                    delete_tombstones(&tx, i64::MAX, OPERATION_EVICT_PAGE)?;
                                if operations_evicted == 0 {
                                    return Ok(Queued::OperationsFull);
                                }
                            }
                        }
                        let rows = self.index.lock().rows;
                        let mut evicted = 0usize;
                        if rows >= max_rows {
                            evicted = evict_metadata(&tx)?;
                            if evicted == 0 {
                                let census_due = req.now_ms >= self.index.lock().next_census_ms;
                                let counted = if census_due {
                                    let counted = census(&tx, limits.max_rows)?;
                                    let mut index = self.index.lock();
                                    index.rows = counted;
                                    index.next_census_ms =
                                        req.now_ms.saturating_add(INBOX_RECOUNT_INTERVAL_MS);
                                    counted
                                } else {
                                    rows
                                };
                                if counted >= max_rows {
                                    return Ok(Queued::Full);
                                }
                            }
                        }
                        tx.execute(
                            INSERT_STATEMENT,
                            params![
                                id.0,
                                from,
                                req.to.as_str(),
                                req.text,
                                sql_i64(bytes as u64),
                                sql_i64(req.now_ms),
                                sql_i64(expires_ms),
                            ],
                        )?;
                        if let Some(operation) = operation {
                            tx.execute(
                                OPERATION_INSERT_STATEMENT,
                                params![
                                    operation.scope.as_str(),
                                    operation.id.as_str(),
                                    operation.digest.as_str(),
                                    id.0,
                                    sql_i64(operation.id.issued_ms()),
                                    sql_i64(req.now_ms),
                                    from,
                                    req.to.as_str(),
                                    sql_i64(expires_ms),
                                    revision.as_deref().unwrap_or_default(),
                                ],
                            )?;
                            // D08: no custody receipt from a commit a power
                            // loss could undo. Read the level this very
                            // transaction commits under; refuse below FULL.
                            let level: i64 =
                                tx.pragma_query_value(None, "synchronous", |row| row.get(0))?;
                            self.custody_commit_synchronous
                                .store(level, Ordering::Relaxed);
                            if level < SYNCHRONOUS_FULL {
                                return Err(corrupt("custody commit below synchronous=FULL"));
                            }
                        }
                        tx.commit()?;
                        let mut index = self.index.lock();
                        index.rows = index.rows.saturating_sub(evicted as u64).saturating_add(1);
                        if let Some(operation) = operation {
                            index.operations = index
                                .operations
                                .saturating_sub(operations_evicted as u64)
                                .saturating_add(1);
                            index.add_receipt(operation.scope.share(), from);
                        }
                        Ok(Queued::Inserted {
                            evicted,
                            operations_evicted,
                        })
                    })
                };
                if operation.is_some() {
                    durable(store.connection(), self.synchronous_prior, write)
                } else {
                    write(store.connection())
                }
            });
            let release = |this: &Self| {
                let mut index = this.index.lock();
                index.remove(&id.0);
                index.unadmit(from, req.now_ms);
            };
            match outcome {
                Ok(Queued::Inserted {
                    evicted,
                    operations_evicted,
                }) => {
                    self.evicted.fetch_add(evicted as u64, Ordering::Relaxed);
                    self.evicted_operations
                        .fetch_add(operations_evicted as u64, Ordering::Relaxed);
                }
                Ok(Queued::Full) => {
                    release(self);
                    return Err(self.note_refusal(InboxError::InboxFull));
                }
                Ok(Queued::OperationsFull) => {
                    release(self);
                    self.operations_refused.fetch_add(1, Ordering::Relaxed);
                    return Err(self.note_refusal(InboxError::InboxFull));
                }
                Ok(Queued::Existing(existing)) => {
                    release(self);
                    let outcome = match operation {
                        Some(operation) => outcome_for(existing, operation.digest),
                        None => OperationOutcome::Conflict,
                    };
                    return Ok(Custody::Existing(outcome));
                }
                Err(error) => {
                    release(self);
                    return Err(self.store_error(error));
                }
            }
            self.queued.fetch_add(1, Ordering::Relaxed);
            Ok(Custody::Inserted(MessageMeta {
                id,
                from: from.to_owned(),
                to: req.to.as_str().to_owned(),
                state: MessageState::Queued,
                queued_at: req.now_ms,
                expires_at: expires_ms,
                delivered_at: None,
                acked_at: None,
                text_bytes: bytes,
                text: None,
            }))
        }
    }

    /// What the open-time walk cost, read from the walk's own prepared
    /// statements (`sqlite3_stmt_status`). The bounded row census is
    /// excluded: it is a separate count, O(min(rows, `INBOX_MAX_ROWS` + 1)).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub struct OpenWork {
        /// Distinct recipients the walk visited (only those holding a live
        /// row).
        pub recipients: usize,
        /// Pending ids indexed.
        pub indexed: usize,
        /// VM steps of the recipient seek and the per-state pending reads.
        pub walk_vm_steps: u64,
        /// Full-scan steps of the same statements (0 = index seeks only).
        pub walk_fullscan_steps: u64,
    }

    /// The bounded row census (`ROW_COUNT_STATEMENT`), stopping at
    /// `max_rows + 1`.
    fn census(conn: &rusqlite::Connection, max_rows: usize) -> rusqlite::Result<u64> {
        conn.query_row(
            ROW_COUNT_STATEMENT,
            params![sql_i64((max_rows as u64).saturating_add(1))],
            |row| row.get::<_, i64>(0),
        )
        .map(sql_u64)
    }

    /// The open-time walk: the bounded row census, then one seek of the
    /// LIVE-only index per recipient that holds a live row, and that
    /// recipient's live rows in one ordered read, at most `max_rows` ids.
    /// A recipient holding only metadata is never visited.
    pub(super) fn rebuild_index(
        conn: &mut rusqlite::Connection,
        max_rows: usize,
    ) -> rusqlite::Result<(PendingIndex, OpenWork)> {
        let mut index = PendingIndex {
            rows: census(conn, max_rows)?,
            ..PendingIndex::default()
        };
        let mut next_trace = conn.prepare(INDEX_NEXT_TRACE_STATEMENT)?;
        let mut trace_state = conn.prepare(INDEX_TRACE_STATE_STATEMENT)?;
        let mut cursor = String::new();
        let mut recipients = 0usize;
        while index.entries.len() < max_rows && recipients < max_rows {
            let Some(trace) = next_trace
                .query_row(params![cursor], |row| row.get::<_, String>(0))
                .optional()?
            else {
                break;
            };
            recipients += 1;
            let budget = sql_i64((max_rows - index.entries.len()) as u64);
            let rows = trace_state
                .query_map(params![trace, budget], |row| {
                    Ok((
                        sql_u64(row.get::<_, i64>(1)?),
                        row.get::<_, String>(0)?,
                        sql_u64(row.get::<_, i64>(2)?),
                        row.get::<_, String>(3)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            if let Some(lane) = LaneTrace::parse(&trace) {
                for (_, id, expires_ms, from) in rows {
                    if index.entries.len() >= max_rows {
                        break;
                    }
                    index.insert(&id, &lane, &from, expires_ms);
                }
            }
            cursor = trace;
        }
        let status = |statement: &rusqlite::Statement<'_>, kind| {
            u64::try_from(statement.get_status(kind)).unwrap_or(0)
        };
        let work = OpenWork {
            recipients,
            indexed: index.entries.len(),
            walk_vm_steps: status(&next_trace, rusqlite::StatementStatus::VmStep)
                + status(&trace_state, rusqlite::StatementStatus::VmStep),
            walk_fullscan_steps: status(&next_trace, rusqlite::StatementStatus::FullscanStep)
                + status(&trace_state, rusqlite::StatementStatus::FullscanStep),
        };
        drop(next_trace);
        drop(trace_state);
        Ok((index, work))
    }

    /// One bounded eviction page at the table bound: the `INBOX_EVICT_PAGE`
    /// oldest METADATA rows by expiry, read from the METADATA-only partial
    /// index (so live rows can never hide them), deleted by primary key (the
    /// state guard keeps every live row).
    fn evict_metadata(tx: &rusqlite::Transaction<'_>) -> rusqlite::Result<usize> {
        let mut walk = tx.prepare(EVICT_PAGE_STATEMENT)?;
        let ids = walk
            .query_map(params![sql_i64(INBOX_EVICT_PAGE as u64)], |row| {
                row.get::<_, String>(0)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(walk);
        delete_metadata(tx, &ids)
    }

    /// The bounded custody census (`OPERATION_ROW_COUNT_STATEMENT`),
    /// stopping at `OPERATION_MAX_ROWS + 1`.
    fn operation_census(conn: &rusqlite::Connection) -> rusqlite::Result<u64> {
        conn.query_row(
            OPERATION_ROW_COUNT_STATEMENT,
            params![sql_i64((OPERATION_MAX_ROWS as u64).saturating_add(1))],
            |row| row.get::<_, i64>(0),
        )
        .map(sql_u64)
    }

    /// Every receipt's `(scope, from_trace)`, read once at open through the
    /// receipt-only partial index and bounded at `OPERATION_MAX_ROWS` (a
    /// receipt is never evicted, so the table holds at most that many).
    fn receipt_share_rows(conn: &rusqlite::Connection) -> rusqlite::Result<Vec<(String, String)>> {
        let mut walk = conn.prepare(OPERATION_RECEIPT_SHARES_STATEMENT)?;
        let rows = walk
            .query_map(params![sql_i64(OPERATION_MAX_ROWS as u64)], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The custody record of one create's `(scope, operation id)`.
    fn read_operation(
        conn: &rusqlite::Connection,
        operation: &OperationRequest<'_>,
    ) -> rusqlite::Result<Option<OperationRecord>> {
        read_operation_key(conn, operation.scope.as_str(), operation.id.as_str())
    }

    /// One custody record by key: a primary-key point read.
    fn read_operation_key(
        conn: &rusqlite::Connection,
        scope: &str,
        operation_id: &str,
    ) -> rusqlite::Result<Option<OperationRecord>> {
        conn.query_row(
            OPERATION_BY_KEY_STATEMENT,
            params![scope, operation_id],
            |row| {
                let state: String = row.get(8)?;
                let tombstone = match state.as_str() {
                    "receipt" => false,
                    "tombstone" => true,
                    _ => return Err(corrupt("operation state")),
                };
                Ok(OperationRecord {
                    operation_id: row.get(0)?,
                    payload_digest: row.get(1)?,
                    message_id: MessageId(row.get(2)?),
                    from: row.get(3)?,
                    to: row.get(4)?,
                    issued_ms: sql_u64(row.get(5)?),
                    committed_ms: sql_u64(row.get(6)?),
                    expires_ms: opt_u64(row.get(7)?),
                    source_revision: row.get(9)?,
                    tombstone,
                })
            },
        )
        .optional()
    }

    /// Delete at most `page` tombstones issued before `cutoff_ms`, oldest
    /// first, walked through the tombstone-only partial index and deleted by
    /// key with the state guard (a receipt is never deleted). `cutoff_ms` =
    /// `i64::MAX` is the at-bound eviction page.
    fn delete_tombstones(
        tx: &rusqlite::Transaction<'_>,
        cutoff_ms: i64,
        page: usize,
    ) -> rusqlite::Result<usize> {
        let mut walk = tx.prepare(OPERATION_TOMBSTONE_WALK_STATEMENT)?;
        let keys = walk
            .query_map(params![cutoff_ms, sql_i64(page as u64)], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        drop(walk);
        if keys.is_empty() {
            return Ok(0);
        }
        let mut delete = tx.prepare(OPERATION_TOMBSTONE_DELETE_STATEMENT)?;
        let mut deleted = 0usize;
        for (scope, operation_id) in &keys {
            deleted += delete.execute(params![scope, operation_id])?;
        }
        Ok(deleted)
    }

    /// Delete walked metadata rows by primary key; the statement's state
    /// guard means eviction and prune can never delete a live row.
    fn delete_metadata(tx: &rusqlite::Transaction<'_>, ids: &[String]) -> rusqlite::Result<usize> {
        if ids.is_empty() {
            return Ok(0);
        }
        let mut delete = tx.prepare(DELETE_METADATA_STATEMENT)?;
        let mut deleted = 0usize;
        for id in ids {
            deleted += delete.execute(params![id])?;
        }
        Ok(deleted)
    }

    struct Row {
        id: String,
        from: String,
        to: String,
        state: MessageState,
        text: Option<String>,
        text_bytes: usize,
        queued_ms: u64,
        expires_ms: u64,
        delivered_ms: Option<u64>,
        acked_ms: Option<u64>,
    }

    impl Row {
        /// Recipient view at `now_ms`: a live-state row past its expiry is
        /// presented as Expired (the next expiry page makes that durable),
        /// and text appears only for a live row when asked for.
        fn meta(self, include_text: bool, now_ms: u64) -> MessageMeta {
            let live = matches!(self.state, MessageState::Queued | MessageState::Delivered);
            let state = if live && self.expires_ms <= now_ms {
                MessageState::Expired
            } else {
                self.state
            };
            let show_text =
                include_text && matches!(state, MessageState::Queued | MessageState::Delivered);
            MessageMeta {
                id: MessageId(self.id),
                from: self.from,
                to: self.to,
                state,
                queued_at: self.queued_ms,
                expires_at: self.expires_ms,
                delivered_at: self.delivered_ms,
                acked_at: self.acked_ms,
                text_bytes: self.text_bytes,
                text: if show_text { self.text } else { None },
            }
        }
    }

    fn opt_u64(value: Option<i64>) -> Option<u64> {
        value.map(sql_u64)
    }

    fn row_by_id(conn: &rusqlite::Connection, id: &str) -> rusqlite::Result<Option<Row>> {
        conn.query_row(ROW_BY_ID_STATEMENT, params![id], |row| {
            let state: String = row.get(3)?;
            Ok(Row {
                id: row.get(0)?,
                from: row.get(1)?,
                to: row.get(2)?,
                state: parse_state(&state).ok_or_else(|| corrupt("state"))?,
                text: row.get(4)?,
                text_bytes: usize::try_from(row.get::<_, i64>(5)?).unwrap_or(0),
                queued_ms: sql_u64(row.get(6)?),
                expires_ms: sql_u64(row.get(7)?),
                delivered_ms: opt_u64(row.get(8)?),
                acked_ms: opt_u64(row.get(9)?),
            })
        })
        .optional()
    }

    enum AckOutcome {
        NotFound,
        NotRecipient,
        Expired { newly: bool },
        Acked { meta: MessageMeta, newly: bool },
    }

    impl LaneMessageStore for EngineInbox {
        fn queue(&self, req: QueueRequest<'_>) -> Result<MessageMeta, InboxError> {
            match self.queue_custody(req, None)? {
                Custody::Inserted(meta) => Ok(meta),
                // Without an operation no custody record is read.
                Custody::Existing(_) => Err(InboxError::Unavailable),
            }
        }

        fn queue_operation(
            &self,
            req: QueueRequest<'_>,
            operation: &OperationRequest<'_>,
        ) -> Result<OperationOutcome, InboxError> {
            match self.queue_custody(req, Some(operation))? {
                Custody::Inserted(meta) => Ok(OperationOutcome::Committed(OperationRecord {
                    operation_id: operation.id.as_str().to_owned(),
                    payload_digest: operation.digest.as_str().to_owned(),
                    message_id: meta.id,
                    from: meta.from,
                    to: Some(meta.to),
                    issued_ms: operation.id.issued_ms(),
                    committed_ms: meta.queued_at,
                    expires_ms: Some(meta.expires_at),
                    // The revision `queue_custody` stored with the record
                    // (this build's, the committing daemon's).
                    source_revision: source_revision(),
                    tombstone: false,
                })),
                Custody::Existing(outcome) => Ok(outcome),
            }
        }

        fn lookup_operation(
            &self,
            scope: &OperationScope,
            id: &OperationId,
        ) -> Result<Option<OperationRecord>, InboxError> {
            self.require_custody()?;
            self.host
                .with_store_unlatched(|store| {
                    read_operation_key(store.connection(), scope.as_str(), id.as_str())
                })
                .map_err(|error| self.store_error(error))
        }

        fn custody_available(&self) -> bool {
            self.custody_fault.is_none()
        }

        fn list(
            &self,
            to: &LaneTrace,
            include_text: bool,
            limit: usize,
            now_ms: u64,
        ) -> Result<Vec<MessageMeta>, InboxError> {
            let limit = limit.clamp(1, LIST_MAX_LIMIT);
            let mut rows = self
                .host
                .with_store_unlatched(|store| {
                    let conn = store.connection();
                    let mut statement = conn.prepare(LIST_STATEMENT)?;
                    let mut rows = Vec::new();
                    for state in [
                        MessageState::Queued,
                        MessageState::Delivered,
                        MessageState::Acked,
                        MessageState::Expired,
                    ] {
                        let page = statement
                            .query_map(
                                params![to.as_str(), state_name(state), sql_i64(limit as u64)],
                                |row| {
                                    Ok(Row {
                                        id: row.get(0)?,
                                        from: row.get(1)?,
                                        to: to.as_str().to_owned(),
                                        state,
                                        text: row.get(3)?,
                                        text_bytes: usize::try_from(row.get::<_, i64>(4)?)
                                            .unwrap_or(0),
                                        queued_ms: sql_u64(row.get(5)?),
                                        expires_ms: sql_u64(row.get(6)?),
                                        delivered_ms: opt_u64(row.get(7)?),
                                        acked_ms: opt_u64(row.get(8)?),
                                    })
                                },
                            )?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        rows.extend(page);
                    }
                    Ok(rows)
                })
                .map_err(|error| self.store_error(error))?;
            rows.sort_by(|a, b| b.queued_ms.cmp(&a.queued_ms).then_with(|| b.id.cmp(&a.id)));
            rows.truncate(limit);
            Ok(rows
                .into_iter()
                .map(|row| row.meta(include_text, now_ms))
                .collect())
        }

        fn pending(
            &self,
            to: &LaneTrace,
            max_messages: usize,
            max_bytes: usize,
            now_ms: u64,
        ) -> Result<PendingBatch, InboxError> {
            if max_messages == 0 || !self.has_pending(to) {
                return Ok(PendingBatch::default());
            }
            let limit = sql_i64(max_messages.min(INBOX_MAX_PENDING_PER_TRACE) as u64);
            // Serve-path tenant of the engine store mutex: bounded wait, then
            // `Unavailable` (turn delivery skips this turn) rather than park a
            // runtime worker behind control-plane store work.
            let mut rows = self
                .host
                .try_with_store_unlatched(serve_path_wait(), |store| {
                    let conn = store.connection();
                    let mut statement = conn.prepare(PENDING_STATEMENT)?;
                    let mut rows = Vec::new();
                    for state in [STATE_QUEUED, STATE_DELIVERED] {
                        let page = statement
                            .query_map(
                                params![to.as_str(), state, sql_i64(now_ms), limit],
                                |row| {
                                    Ok((
                                        sql_u64(row.get(3)?),
                                        row.get::<_, String>(0)?,
                                        row.get::<_, String>(1)?,
                                        row.get::<_, Option<String>>(2)?,
                                        sql_u64(row.get(4)?),
                                        opt_u64(row.get(5)?),
                                    ))
                                },
                            )?
                            .collect::<rusqlite::Result<Vec<_>>>()?;
                        rows.extend(page);
                    }
                    Ok(rows)
                })
                .map_err(|error| self.store_error(error))?
                .ok_or_else(|| self.contended())?;
            rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
            let mut batch = PendingBatch::default();
            for (queued_ms, id, from, text, expires_ms, delivered_ms) in rows {
                let Some(text) = text else {
                    continue;
                };
                if batch.envelopes.len() >= max_messages
                    || batch.bytes.saturating_add(text.len()) > max_bytes
                {
                    break;
                }
                batch.bytes += text.len();
                batch.envelopes.push(Envelope {
                    id: MessageId(id),
                    from,
                    to: to.as_str().to_owned(),
                    text,
                    queued_at: queued_ms,
                    expires_at: expires_ms,
                    delivered_at: delivered_ms,
                });
            }
            Ok(batch)
        }

        fn has_pending(&self, to: &LaneTrace) -> bool {
            self.index.lock().pending_for(to) > 0
        }

        fn mark_delivered(&self, ids: &[MessageId], now_ms: u64) -> Result<usize, InboxError> {
            if ids.is_empty() {
                return Ok(0);
            }
            let first = self
                .host
                .try_with_store_unlatched(serve_path_wait(), |store| {
                    scrubbed(store.connection(), self.secure_delete_prior, |conn| {
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let mut changed = 0usize;
                        {
                            let mut statement = tx.prepare(DELIVER_STATEMENT)?;
                            for id in ids {
                                changed += statement.execute(params![id.0, sql_i64(now_ms)])?;
                            }
                        }
                        tx.commit()?;
                        Ok(changed)
                    })
                })
                .map_err(|error| self.store_error(error))?
                .ok_or_else(|| self.contended())?;
            self.delivered.fetch_add(first as u64, Ordering::Relaxed);
            Ok(first)
        }

        fn ack(
            &self,
            id: &MessageId,
            caller: &LaneTrace,
            now_ms: u64,
        ) -> Result<MessageMeta, InboxError> {
            let outcome = self
                .host
                .with_store_unlatched(|store| {
                    scrubbed(store.connection(), self.secure_delete_prior, |conn| {
                        let tx = conn
                            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                        let Some(row) = row_by_id(&tx, &id.0)? else {
                            return Ok(AckOutcome::NotFound);
                        };
                        if row.to != caller.as_str() {
                            return Ok(AckOutcome::NotRecipient);
                        }
                        let state = row.state;
                        let outcome = match state {
                            MessageState::Acked => AckOutcome::Acked {
                                meta: row.meta(false, now_ms),
                                newly: false,
                            },
                            MessageState::Expired => AckOutcome::Expired { newly: false },
                            MessageState::Queued | MessageState::Delivered
                                if row.expires_ms <= now_ms =>
                            {
                                tx.execute(EXPIRE_STATEMENT, params![id.0, sql_i64(now_ms)])?;
                                AckOutcome::Expired { newly: true }
                            }
                            MessageState::Queued | MessageState::Delivered => {
                                tx.execute(ACK_STATEMENT, params![id.0, sql_i64(now_ms)])?;
                                let acked = row_by_id(&tx, &id.0)?.ok_or_else(|| corrupt("ack"))?;
                                AckOutcome::Acked {
                                    meta: acked.meta(false, now_ms),
                                    newly: true,
                                }
                            }
                        };
                        tx.commit()?;
                        Ok(outcome)
                    })
                })
                .map_err(|error| self.store_error(error))?;
            match outcome {
                AckOutcome::NotFound => Err(self.note_refusal(InboxError::NotFound)),
                AckOutcome::NotRecipient => Err(self.note_refusal(InboxError::NotRecipient)),
                AckOutcome::Expired { newly } => {
                    self.index.lock().remove(&id.0);
                    if newly {
                        self.expired.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(self.note_refusal(InboxError::Expired))
                }
                AckOutcome::Acked { meta, newly } => {
                    self.index.lock().remove(&id.0);
                    if newly {
                        self.acked.fetch_add(1, Ordering::Relaxed);
                    }
                    Ok(meta)
                }
            }
        }

        fn expire(&self, now_ms: u64) -> Result<usize, InboxError> {
            let due = self.index.lock().due(now_ms, INBOX_EXPIRE_PAGE);
            let mut expired = 0usize;
            if !due.is_empty() {
                expired = self
                    .host
                    .with_store_unlatched(|store| {
                        scrubbed(store.connection(), self.secure_delete_prior, |conn| {
                            let tx = conn.transaction_with_behavior(
                                rusqlite::TransactionBehavior::Immediate,
                            )?;
                            let mut changed = 0usize;
                            {
                                let mut statement = tx.prepare(EXPIRE_STATEMENT)?;
                                for id in &due {
                                    changed += statement.execute(params![id, sql_i64(now_ms)])?;
                                }
                            }
                            tx.commit()?;
                            Ok(changed)
                        })
                    })
                    .map_err(|error| self.store_error(error))?;
                let mut index = self.index.lock();
                for id in &due {
                    index.remove(id);
                }
                drop(index);
                self.expired.fetch_add(expired as u64, Ordering::Relaxed);
            }
            // The inbox's own metadata retention page, every call: it never
            // waits on the engine retention cycle (event-spine watermark,
            // fault latch) to drop metadata past its 7-day horizon.
            self.prune_metadata(now_ms)?;
            // The custody table's tombstone and prune pages (lanes2 D2).
            self.maintain_operations(now_ms)?;
            Ok(expired)
        }

        fn operation_metrics(&self) -> (u64, u64) {
            (
                self.index.lock().operations,
                self.operations_refused.load(Ordering::Relaxed),
            )
        }

        fn metrics(&self) -> InboxMetrics {
            InboxMetrics {
                queued: self.queued.load(Ordering::Relaxed),
                delivered: self.delivered.load(Ordering::Relaxed),
                acked: self.acked.load(Ordering::Relaxed),
                expired: self.expired.load(Ordering::Relaxed),
                refused: self.refused.load(Ordering::Relaxed),
                store_errors: self.store_errors.load(Ordering::Relaxed),
                rows: self.index.lock().rows,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;
    #[cfg(feature = "sqlite")]
    use crate::lane_bus::MessageState;
    use crate::lane_bus::{Harness, RegistryObservation};

    /// A whole POST against explicit authorities, synchronously (tests and the
    /// sync composition of the two halves).
    pub(super) fn post_message_in(
        store: Option<&dyn LaneMessageStore>,
        registry: &LaneRegistry,
        caller: &LaneBusCaller,
        body: &[u8],
        now_ms: u64,
    ) -> Response {
        match admit_post(registry, caller, body, now_ms) {
            Err(refusal) => refusal,
            Ok(post) => match store {
                None => not_hosted(),
                Some(store) => queue_admitted(store, post),
            },
        }
    }

    /// A whole POST against the process-wide registry and roles.
    pub(super) fn post_message(
        store: Option<&dyn LaneMessageStore>,
        caller: &LaneBusCaller,
        body: &[u8],
        now_ms: u64,
    ) -> Response {
        post_message_in(store, LaneRegistry::global(), caller, body, now_ms)
    }

    pub(super) fn get_messages(
        store: Option<&dyn LaneMessageStore>,
        caller: &LaneBusCaller,
        raw_query: Option<&str>,
        now_ms: u64,
    ) -> Response {
        match admit_list(LaneRegistry::global(), caller, raw_query, now_ms) {
            Err(refusal) => refusal,
            Ok(list) => match store {
                None => not_hosted(),
                Some(store) => list_admitted(store, &list),
            },
        }
    }

    pub(super) fn ack_message(
        store: Option<&dyn LaneMessageStore>,
        caller: &LaneBusCaller,
        id: &str,
        body: &[u8],
        now_ms: u64,
    ) -> Response {
        match admit_ack(LaneRegistry::global(), caller, id, body, now_ms) {
            Err(refusal) => refusal,
            Ok(ack) => match store {
                None => not_hosted(),
                Some(store) => ack_admitted(store, &ack),
            },
        }
    }

    pub(super) const NOW: u64 = 1_800_000_000_000;
    pub(super) const AUTHORITY: &str = "local-install:00112233445566778899aabbccddeeff";

    pub(super) fn trace(raw: &str) -> LaneTrace {
        LaneTrace::parse(raw).unwrap()
    }

    pub(super) fn caller(pool: &str) -> LaneBusCaller {
        LaneBusCaller {
            pool: Some(pool.to_owned()),
            install_authority: AUTHORITY.to_owned(),
            via_remote_key: false,
        }
    }

    #[cfg(feature = "sqlite")]
    pub(super) fn remote_key() -> LaneBusCaller {
        LaneBusCaller {
            pool: None,
            install_authority: AUTHORITY.to_owned(),
            via_remote_key: true,
        }
    }

    /// Register `raw` in the process-wide registry as served by `pool` on
    /// this install, exactly as the serve-path hook does.
    pub(super) fn seed(raw: &str, pool: &str, now_ms: u64) {
        LaneRegistry::global().observe(RegistryObservation {
            trace: &trace(raw),
            pool,
            install_authority: AUTHORITY,
            harness: Harness::Claude,
            model: "claude-test",
            address: None,
            host: None,
            now_ms,
        });
    }

    pub(super) fn status_and_code(response: Response) -> (u16, Option<String>, serde_json::Value) {
        let status = response.status().as_u16();
        let body = futures_util::FutureExt::now_or_never(axum::body::to_bytes(
            response.into_body(),
            1 << 20,
        ))
        .expect("an in-memory body is ready")
        .expect("body reads");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let code = json["error"]["code"].as_str().map(str::to_owned);
        (status, code, json)
    }

    fn registered(status: u16, code: &str) -> bool {
        REFUSALS
            .iter()
            .any(|site| site.status == status && site.code == code)
    }

    /// Admission runs first (store-free); an ADMITTED request on a build
    /// with no hosted store answers 503.
    #[test]
    fn inbox_store_absent_is_503_lane_bus_unavailable() {
        let _registry = crate::lane_bus::hold_global_registry_blocking();
        let sender = caller("claude");
        seed("lanes/t-absent/b", "claude", NOW);
        seed("lanes/t-absent/c", "claude", NOW);
        for response in [
            post_message(
                None,
                &sender,
                br#"{"to":"lanes/t-absent/b","from":"lanes/t-absent/c","text":"x"}"#,
                NOW,
            ),
            get_messages(None, &sender, Some("to=lanes/t-absent/b"), NOW),
            ack_message(
                None,
                &sender,
                "0123456789abcdef0123456789abcdef",
                br#"{"to":"lanes/t-absent/b"}"#,
                NOW,
            ),
        ] {
            let (status, code, _) = status_and_code(response);
            assert_eq!(status, 503);
            assert_eq!(code.as_deref(), Some("lane_bus_unavailable"));
            assert!(registered(503, "lane_bus_unavailable"));
        }
    }

    #[test]
    fn render_emits_the_seven_lanes_messages_and_three_custody_series_once_each() {
        let body = render(true);
        for name in [
            "lanes_messages_queued",
            "lanes_messages_delivered",
            "lanes_messages_acked",
            "lanes_messages_expired",
            "lanes_messages_refused",
            "lanes_messages_store_errors",
            "lanes_messages_rows",
            "lanes_message_operations_rows",
            "lanes_message_operations_refused",
            "lanes_message_operations_custody",
        ] {
            assert_eq!(
                body.matches(&format!("# TYPE {name} ")).count(),
                1,
                "{name} in {body}"
            );
            assert!(body
                .lines()
                .any(|line| line.starts_with(&format!("{name} "))));
        }
        assert!(!body.contains('{'), "process-wide series carry no labels");
        assert!(!render(false).contains("# HELP"));
    }

    /// The sender rule is one O(1) point read of the registry, never a walk
    /// of its projection: with the registry at `REGISTRY_CAP` rows the OLDEST
    /// row (the last page of a recency walk, the row a concurrent observe
    /// could move past a walk's cursor) is still found and still bound to its
    /// own client id. Structural arm: the production text of this module
    /// calls no `snapshot` at all.
    #[test]
    fn the_sender_rule_is_one_point_read_at_registry_cap() {
        let registry = LaneRegistry::new();
        for n in 0..REGISTRY_CAP as u64 {
            registry.observe(RegistryObservation {
                trace: &trace(&format!("lanes/t-cap/r{n}")),
                pool: if n == 0 { "codex" } else { "claude" },
                install_authority: AUTHORITY,
                harness: Harness::Claude,
                model: "claude-test",
                address: None,
                host: None,
                now_ms: NOW + n,
            });
        }
        let now = NOW + REGISTRY_CAP as u64;
        let oldest = trace("lanes/t-cap/r0");
        let newest = trace(&format!("lanes/t-cap/r{}", REGISTRY_CAP - 1));
        assert!(caller_serves_in(&registry, &caller("codex"), &oldest, now));
        assert!(!caller_serves_in(
            &registry,
            &caller("claude"),
            &oldest,
            now
        ));
        assert!(caller_serves_in(&registry, &caller("claude"), &newest, now));
        assert!(!caller_serves_in(
            &registry,
            &caller("codex"),
            &oldest,
            NOW + REGISTRY_TTL_MS + 1
        ));
        let source = include_str!("inbox.rs");
        let production = &source[..source
            .find("#[cfg(test)]\nmod tests")
            .expect("the test module marker")];
        assert!(
            !production.contains(".snapshot("),
            "the sender rule must not walk the registry projection"
        );
        assert!(production.contains(".get(trace)"));
        assert!(
            production.contains("registry.serves(trace, &caller.client_id(), now_ms)"),
            "the sender rule is the registry's served-set predicate"
        );
    }

    /// The served SET, not one wire `client_id`: a second client that serves
    /// a trace (a Codex bridge child inheriting its parent's trace) joins
    /// the set and never displaces the first, the wire `client_id` stays the
    /// first client, and a client that never served the trace is refused.
    #[test]
    fn a_later_serving_client_joins_the_set_and_never_locks_the_first_out() {
        let registry = LaneRegistry::new();
        let lane = trace("lanes/t-set/lane");
        for (pool, at) in [("claude", NOW), ("codex", NOW + 10), ("claude", NOW + 20)] {
            registry.observe(RegistryObservation {
                trace: &lane,
                pool,
                install_authority: AUTHORITY,
                harness: Harness::Claude,
                model: "m",
                address: None,
                host: None,
                now_ms: at,
            });
        }
        let now = NOW + 30;
        assert!(caller_serves_in(&registry, &caller("claude"), &lane, now));
        assert!(caller_serves_in(&registry, &caller("codex"), &lane, now));
        assert!(!caller_serves_in(&registry, &caller("kimi"), &lane, now));
        assert_eq!(
            registry.get(&lane).unwrap().client_id,
            format!("claude@{AUTHORITY}"),
            "the wire client_id is the first client and never moves"
        );
        // Each member ages out on its own last sighting.
        assert!(!caller_serves_in(
            &registry,
            &caller("codex"),
            &lane,
            NOW + 10 + REGISTRY_TTL_MS + 1
        ));
        assert!(caller_serves_in(
            &registry,
            &caller("claude"),
            &lane,
            NOW + 10 + REGISTRY_TTL_MS + 1
        ));
    }

    /// Real Lanes traces, exactly as Lanes stamps them: the lane id is
    /// `<ws>--<slug>` (`lanes_lib.lane_id_for`) and the trace
    /// `lanes/<ws>/<lane id>` (`lane_trace`); the Lanes unit tests pin
    /// `x-throttle-trace: lanes/tools/tools--agent`.
    const WORKER: &str = "lanes/bw-tools/bw-tools--lanes-zellij";
    const PEER: &str = "lanes/bw-tools/bw-tools--throttle-service";
    const COORDINATOR: &str = "lanes/bw-tools/bw-tools--coordinator";
    const GRANITE: &str = "lanes/granite/granite--granite";
    const FLEET_SIBLING: &str = "lanes/fleet-management/fleet-management--infra";

    /// The fleet admin the operator designated on 2026-10-25, as the trace
    /// Lanes stamps on `@fleet-management.fleet-management`
    /// (`lanes/<board>/<board>--<slug>`).
    const FLEET: &str = "lanes/fleet-management/fleet-management--fleet-management";

    /// A private registry carrying `roles` (the boot installs the process
    /// registry's through `LaneRegistry::set_roles`).
    fn registry_with_roles(fleet: Option<&str>, coordinators: &[(&str, &str)]) -> LaneRegistry {
        let registry = LaneRegistry::new();
        registry.set_roles(
            crate::lane_bus::registry::LaneRoles::parse(
                fleet,
                &coordinators
                    .iter()
                    .map(|(board, trace)| ((*board).to_owned(), (*trace).to_owned()))
                    .collect(),
            )
            .unwrap(),
        );
        registry
    }

    /// Lanes W15 L2b at bus ingress, over real Lanes traces: fleet and
    /// infrastructure requests travel lane -> board coordinator -> fleet
    /// admin. The rule reads the authenticated `from` against the ONE role
    /// authority (`registry::LaneRoles`, installed on the registry); role
    /// text in the body is ignored, a caller cannot claim a coordinator
    /// trace its client never served, the fleet admin's own board reaches it
    /// (Lanes' `routing_check`), a board with no coordinator is told so, and
    /// with no fleet admin configured the bus refuses no route (Lanes
    /// enforces nothing while site.conf names no fleet admin).
    #[test]
    fn the_fleet_admin_takes_fleet_requests_only_from_coordinators() {
        let configured = registry_with_roles(Some(FLEET), &[("bw-tools", COORDINATOR)]);
        let unconfigured = registry_with_roles(None, &[("bw-tools", COORDINATOR)]);
        for registry in [&configured, &unconfigured] {
            for (raw, pool) in [
                (WORKER, "claude"),
                (PEER, "claude"),
                (COORDINATOR, "codex"),
                (FLEET, "zai"),
                (FLEET_SIBLING, "zai"),
                (GRANITE, "kimi"),
            ] {
                registry.observe(RegistryObservation {
                    trace: &trace(raw),
                    pool,
                    install_authority: AUTHORITY,
                    harness: Harness::Claude,
                    model: "m",
                    address: None,
                    host: None,
                    now_ms: NOW,
                });
            }
        }
        // No store: an admitted POST reaches the store step and answers 503,
        // so 503 here means "past every rule".
        let post = |registry: &LaneRegistry, sender: &str, from: &str, to: &str, extra: &str| {
            let body = format!(
                r#"{{"from":"{from}","to":"{to}","text":"restart the build worker"{extra}}}"#
            );
            status_and_code(post_message_in(
                None,
                registry,
                &caller(sender),
                body.as_bytes(),
                NOW,
            ))
        };
        let roles = &configured;
        let (status, code, body) = post(roles, "claude", WORKER, FLEET, "");
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("lane_use_coordinator"))
        );
        let message = body["error"]["message"].as_str().unwrap();
        assert!(message.contains(COORDINATOR), "{message}");
        // Caller-supplied role text is not authority.
        let (status, code, _) = post(
            roles,
            "claude",
            WORKER,
            FLEET,
            r#","role":"coordinator","address":"@bw-tools.coordinator""#,
        );
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("lane_use_coordinator"))
        );
        // A client that never served the coordinator trace cannot claim it.
        let (status, code, _) = post(roles, "kimi", COORDINATOR, FLEET, "");
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("lane_sender_not_served"))
        );
        // The coordinator, the fleet admin itself and a lane of the fleet
        // admin's own board are admitted.
        assert_eq!(post(roles, "codex", COORDINATOR, FLEET, "").0, 503);
        assert_eq!(post(roles, "zai", FLEET, FLEET, "").0, 503);
        assert_eq!(post(roles, "zai", FLEET_SIBLING, FLEET, "").0, 503);
        // A board with no coordinator is told so.
        let (status, code, body) = post(roles, "kimi", GRANITE, FLEET, "");
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("lane_use_coordinator"))
        );
        assert!(body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("has none configured"));
        // Everything that is not addressed to the fleet admin is unaffected.
        assert_eq!(post(roles, "claude", WORKER, COORDINATOR, "").0, 503);
        assert_eq!(post(roles, "claude", WORKER, PEER, "").0, 503);
        assert_eq!(post(roles, "claude", WORKER, GRANITE, "").0, 503);
        assert_eq!(post(roles, "zai", FLEET, WORKER, "").0, 503);
        // No fleet admin configured: no role, no route refused.
        assert_eq!(post(&unconfigured, "claude", WORKER, FLEET, "").0, 503);
        assert_eq!(post(&unconfigured, "kimi", GRANITE, FLEET, "").0, 503);
        // The refusal is the registry's registered row, not an inbox one.
        assert!(!registered(403, "lane_use_coordinator"));
        assert!(crate::lane_bus::registry::REFUSALS
            .iter()
            .any(|site| site.status == 403 && site.code == "lane_use_coordinator"));
    }

    /// Join-then-claim: one model request that merely CARRIES a role trace
    /// puts its client in that trace's serving set, but never lets it act
    /// as the role. A kimi client that observed the coordinator trace once
    /// (and a claude client that observed the fleet-admin trace once) is
    /// refused when it sends as the role, reads the role's inbox or acks
    /// for it; the role's primary client — the first that served it — is
    /// not. An ordinary trace keeps the served-set rule (a later client
    /// joins and may act), so the role rule binds role traces only.
    #[test]
    fn a_client_that_joined_a_role_trace_once_cannot_act_as_the_role() {
        let registry = registry_with_roles(Some(FLEET), &[("bw-tools", COORDINATOR)]);
        let observe = |raw: &str, pool: &str, at: u64| {
            registry.observe(RegistryObservation {
                trace: &trace(raw),
                pool,
                install_authority: AUTHORITY,
                harness: Harness::Claude,
                model: "m",
                address: None,
                host: None,
                now_ms: at,
            })
        };
        observe(COORDINATOR, "codex", NOW);
        observe(FLEET, "zai", NOW);
        observe(WORKER, "claude", NOW);
        // The joins: one request each carrying a role trace.
        observe(COORDINATOR, "kimi", NOW + 1);
        observe(FLEET, "claude", NOW + 1);
        observe(WORKER, "kimi", NOW + 1);
        assert!(caller_serves_in(
            &registry,
            &caller("kimi"),
            &trace(COORDINATOR),
            NOW + 2
        ));
        let post = |sender: &str, from: &str, to: &str| {
            let body = format!(r#"{{"from":"{from}","to":"{to}","text":"fleet request"}}"#);
            status_and_code(post_message_in(
                None,
                &registry,
                &caller(sender),
                body.as_bytes(),
                NOW + 2,
            ))
        };
        // The joined clients cannot send as the roles.
        let (status, code, _) = post("kimi", COORDINATOR, FLEET);
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("lane_sender_not_served"))
        );
        let (status, code, _) = post("claude", FLEET, WORKER);
        assert_eq!(
            (status, code.as_deref()),
            (403, Some("lane_sender_not_served"))
        );
        // The primaries can.
        assert_eq!(post("codex", COORDINATOR, FLEET).0, 503);
        assert_eq!(post("zai", FLEET, WORKER).0, 503);
        // An ordinary trace keeps the served SET: the joined kimi client
        // may send as the worker (to a non-fleet recipient).
        assert_eq!(post("kimi", WORKER, COORDINATOR).0, 503);
        // Reading and acknowledging a role's inbox need the primary too.
        for (joined, primary, role) in [("kimi", "codex", COORDINATOR), ("claude", "zai", FLEET)] {
            let query = format!("to={role}&include_text=1");
            let (status, code, _) =
                admit_list(&registry, &caller(joined), Some(query.as_str()), NOW + 2)
                    .map(|_| (200, None, serde_json::Value::Null))
                    .unwrap_or_else(status_and_code);
            assert_eq!(
                (status, code.as_deref()),
                (403, Some("lane_not_recipient")),
                "{role}"
            );
            assert!(admit_list(&registry, &caller(primary), Some(query.as_str()), NOW + 2).is_ok());
            let ack_body = serde_json::json!({ "to": role }).to_string();
            let id = "0123456789abcdef0123456789abcdef";
            let refused = admit_ack(&registry, &caller(joined), id, ack_body.as_bytes(), NOW + 2);
            let (status, code, _) = status_and_code(refused.err().expect("refused"));
            assert_eq!(
                (status, code.as_deref()),
                (403, Some("lane_not_recipient")),
                "{role}"
            );
            assert!(admit_ack(
                &registry,
                &caller(primary),
                id,
                ack_body.as_bytes(),
                NOW + 2
            )
            .is_ok());
        }
        // SABOTAGE ARM: with no role authority the same joined clients pass
        // (the served-set rule alone), so the refusals above are the
        // role-primary rule's.
        let plain = LaneRegistry::new();
        for (raw, pool, at) in [
            (COORDINATOR, "codex", NOW),
            (COORDINATOR, "kimi", NOW + 1),
            (WORKER, "claude", NOW),
        ] {
            plain.observe(RegistryObservation {
                trace: &trace(raw),
                pool,
                install_authority: AUTHORITY,
                harness: Harness::Claude,
                model: "m",
                address: None,
                host: None,
                now_ms: at,
            });
        }
        let body = format!(r#"{{"from":"{COORDINATOR}","to":"{WORKER}","text":"x"}}"#);
        let (status, _, _) = status_and_code(post_message_in(
            None,
            &plain,
            &caller("kimi"),
            body.as_bytes(),
            NOW + 2,
        ));
        assert_eq!(status, 503, "without a role the joined client is admitted");
    }

    /// The store gate bounds blocking-pool tenancy: with every permit held a
    /// request answers `503 lane_bus_unavailable` after the wait and its work
    /// never runs; with a permit free the work runs on the blocking pool and
    /// the permit returns when it ends.
    #[tokio::test]
    async fn a_saturated_store_gate_answers_503_and_never_runs_the_work() {
        use axum::response::IntoResponse as _;
        use std::sync::atomic::AtomicBool;
        use std::sync::Arc;

        static GATE: std::sync::OnceLock<tokio::sync::Semaphore> = std::sync::OnceLock::new();
        let gate = GATE.get_or_init(|| tokio::sync::Semaphore::new(1));
        let wait = std::time::Duration::from_millis(50);
        let held = gate.acquire().await.unwrap();
        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        let response = gated(gate, wait, move || {
            flag.store(true, Ordering::SeqCst);
            axum::http::StatusCode::OK.into_response()
        })
        .await;
        let (status, code, _) = status_and_code(response);
        assert_eq!(
            (status, code.as_deref()),
            (503, Some("lane_bus_unavailable"))
        );
        assert!(!ran.load(Ordering::SeqCst), "no permit, no store work");
        drop(held);
        let flag = ran.clone();
        let response = gated(gate, wait, move || {
            flag.store(true, Ordering::SeqCst);
            axum::http::StatusCode::OK.into_response()
        })
        .await;
        assert_eq!(response.status().as_u16(), 200);
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(gate.available_permits(), 1, "the permit came back");
    }

    /// Both production router shapes (the split control listener and the
    /// combined single-port app) put every inbox route behind the lane-bus
    /// auth layer: no token, a wrong token, a bridge or tool-gateway token,
    /// and a wrong x-api-key in front of a right Bearer are all 401
    /// `lane_auth_required`; every managed pool token and the remote key
    /// reach the handler.
    #[tokio::test]
    async fn both_production_router_shapes_require_lane_bus_auth_for_post_get_and_ack() {
        let tokens = router::tokens();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        for combined in [false, true] {
            let app = router::control_app(&tokens, combined, Some("lane-remote-secret"));
            let (addr, _stop) = router::serve(app).await;
            let claude = tokens.for_pool("claude").unwrap().to_owned();
            let routes = [
                (reqwest::Method::GET, "/v1/lanes/messages?to=lanes/ws/r"),
                (reqwest::Method::POST, "/v1/lanes/messages"),
                (
                    reqwest::Method::POST,
                    "/v1/lanes/messages/0123456789abcdef0123456789abcdef/ack",
                ),
            ];
            for (method, path) in routes {
                let url = format!("http://{addr}{path}");
                let body = r#"{"to":"lanes/ws/r","from":"lanes/ws/s","text":"hi"}"#;
                // `server.remote_key` reads `GET /v1/lanes/addresses` only:
                // it is no lane identity, so every message route refuses it
                // (`http::routes`, the read-only route group).
                for (api_key, bearer) in [
                    (None, None),
                    (None, Some("wrong-token".to_owned())),
                    (None, Some(tokens.bridge().to_owned())),
                    (None, Some(tokens.tool_gateway().to_owned())),
                    (Some("wrong-token".to_owned()), Some(claude.clone())),
                    (None, Some("lane-remote-secret".to_owned())),
                    (Some("lane-remote-secret".to_owned()), None),
                ] {
                    let response =
                        router::send(&client, method.clone(), &url, body, api_key, bearer).await;
                    assert_eq!(response.0, 401, "{method} {path} combined={combined}");
                    assert_eq!(response.1.as_deref(), Some("lane_auth_required"));
                }
                let mut admitted: Vec<(Option<String>, Option<String>)> =
                    ["claude", "codex", "kimi", "deepseek", "muse-code", "zai"]
                        .iter()
                        .map(|pool| (None, Some(tokens.for_pool(pool).unwrap().to_owned())))
                        .collect();
                admitted.push((Some(claude.clone()), None));
                admitted.push((Some(claude.clone()), Some("wrong-token".to_owned())));
                for (api_key, bearer) in admitted {
                    let response =
                        router::send(&client, method.clone(), &url, body, api_key, bearer).await;
                    assert_ne!(response.0, 401, "{method} {path} combined={combined}");
                    assert_ne!(response.1.as_deref(), Some("lane_auth_required"));
                    assert!(
                        response.1.is_none()
                            || response.1.as_deref().is_some_and(|code| {
                                REFUSALS.iter().any(|site| site.code == code)
                            }),
                        "an admitted request reaches the inbox handler: {response:?}"
                    );
                }
            }
        }
    }

    /// Spoofing a role at the router: the routing rule reads the
    /// authenticated `from` against the configured roles only, so neither an
    /// `x-throttle-lane-address` naming the fleet admin, a role header, nor
    /// role text in the body moves an ordinary lane past it — on both
    /// production router shapes, with the lane's own valid token.
    #[tokio::test]
    async fn a_spoofed_address_or_role_never_passes_the_coordinator_rule_on_either_router() {
        let _registry = crate::lane_bus::hold_global_registry().await;
        let tokens = router::tokens();
        let authority = tokens
            .reserved_capacity_install_authority()
            .local_authority_id()
            .to_owned();
        let worker = trace("lanes/t-spoof/t-spoof--worker");
        // The process registry's role authority (what the boot installs);
        // a fleet admin no other test names, and no coordinator for the
        // worker's board.
        let fleet = "lanes/t-spoof-fleet/t-spoof-fleet--admin";
        LaneRegistry::global().set_roles(
            crate::lane_bus::registry::LaneRoles::parse(Some(fleet), &BTreeMap::new()).unwrap(),
        );
        // Seeded at `max(real clock, NOW)`. Two hazards meet here: this
        // module's other process-registry seeds run at the fixed future
        // `NOW` and expire every row older than `NOW - REGISTRY_TTL_MS`, so a
        // plain real-clock sighting can vanish between the two router shapes
        // (managed job 4727d918377b450aa76ae867284cc0b6: the 403 became
        // `lane_sender_not_served`); and the handler checks the sender at
        // the REAL clock, so a plain `NOW` sighting falls below its
        // `now - REGISTRY_TTL_MS` floor from 2027-01-22T08:00Z on. Before
        // `NOW` this seeds at `NOW` (never expired by a `seed(.., NOW)`);
        // after it, at the real clock (above `NOW - REGISTRY_TTL_MS`, and
        // served by the handler on any date).
        LaneRegistry::global().observe(RegistryObservation {
            trace: &worker,
            pool: "claude",
            install_authority: &authority,
            harness: Harness::Claude,
            model: "m",
            address: Some("@fleet-management.fleet-management"),
            host: None,
            now_ms: crate::state::now_ms_pub().max(NOW),
        });
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        let claude = tokens.for_pool("claude").unwrap().to_owned();
        let body = format!(
            r#"{{"from":"{}","to":"{fleet}","text":"restart the build worker","role":"coordinator","address":"@fleet-management.fleet-management"}}"#,
            worker.as_str()
        );
        for combined in [false, true] {
            let app = router::control_app(&tokens, combined, None);
            let (addr, _stop) = router::serve(app).await;
            let response = client
                .post(format!("http://{addr}/v1/lanes/messages"))
                .header("x-api-key", claude.as_str())
                .header(
                    "x-throttle-lane-address",
                    "@fleet-management.fleet-management",
                )
                .header("x-throttle-lane-role", "coordinator")
                .header("content-type", "application/json")
                .body(body.clone())
                .send()
                .await
                .unwrap();
            assert_eq!(response.status().as_u16(), 403, "combined={combined}");
            let json: serde_json::Value = response.json().await.unwrap_or_default();
            assert_eq!(
                json["error"]["code"], "lane_use_coordinator",
                "combined={combined}: {json}"
            );
        }
    }

    /// The lane-bus routes buffer at most `LANE_BUS_MAX_BODY_BYTES`: a larger
    /// body stops buffering at the bound and is the TYPED, COUNTED
    /// `413 lane_message_too_large` in the lane-bus envelope (never axum's
    /// plain-text answer), before admission or any store permit; an ack
    /// path whose id does not decode is the typed `400 lane_message_invalid`;
    /// and a worst-case JSON-escaped 4 KiB text still reaches the handler
    /// (positive control: it answers a registered lane-bus code).
    #[tokio::test]
    async fn a_body_over_the_lane_bus_bound_is_a_typed_counted_413_on_both_router_shapes() {
        let tokens = router::tokens();
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(5))
            .build()
            .unwrap();
        let claude = tokens.for_pool("claude").unwrap().to_owned();
        let oversized = "x".repeat(LANE_BUS_MAX_BODY_BYTES + 1);
        let escaped = "\\u0001".repeat(INBOX_MAX_TEXT_BYTES);
        let fits =
            format!(r#"{{"from":"lanes/t-limit/s","to":"lanes/t-limit/r","text":"{escaped}"}}"#);
        assert!(fits.len() <= LANE_BUS_MAX_BODY_BYTES, "{}", fits.len());
        let refused_before = ROUTE_REFUSALS.load(Ordering::Relaxed);
        let mut typed = 0u64;
        for combined in [false, true] {
            let app = router::control_app(&tokens, combined, None);
            let (addr, _stop) = router::serve(app).await;
            for path in [
                "/v1/lanes/messages",
                "/v1/lanes/messages/0123456789abcdef0123456789abcdef/ack",
            ] {
                let response = client
                    .post(format!("http://{addr}{path}"))
                    .header("x-api-key", claude.as_str())
                    .header("content-type", "application/json")
                    .body(oversized.clone())
                    .send()
                    .await
                    .unwrap();
                let status = response.status().as_u16();
                let json: serde_json::Value = response.json().await.unwrap_or_default();
                assert_eq!(status, 413, "{path} combined={combined}");
                assert_eq!(json["error"]["type"], "lane_bus", "{path}: {json}");
                assert_eq!(
                    json["error"]["code"], "lane_message_too_large",
                    "{path} combined={combined}: {json}"
                );
                typed += 1;
            }
            // A path id that does not percent-decode to UTF-8 is the typed
            // 400, not axum's plain-text path rejection.
            let response = client
                .post(format!("http://{addr}/v1/lanes/messages/%FF/ack"))
                .header("x-api-key", claude.as_str())
                .header("content-type", "application/json")
                .body(r#"{"to":"lanes/t-limit/r"}"#)
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let json: serde_json::Value = response.json().await.unwrap_or_default();
            assert_eq!(status, 400, "combined={combined}: {json}");
            assert_eq!(json["error"]["type"], "lane_bus", "{json}");
            assert_eq!(json["error"]["code"], "lane_message_invalid", "{json}");
            typed += 1;
            let response = client
                .post(format!("http://{addr}/v1/lanes/messages"))
                .header("x-api-key", claude.as_str())
                .header("content-type", "application/json")
                .body(fits.clone())
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let json: serde_json::Value = response.json().await.unwrap_or_default();
            let code = json["error"]["code"]
                .as_str()
                .unwrap_or_default()
                .to_owned();
            assert_ne!(status, 413, "combined={combined}");
            assert!(
                REFUSALS.iter().any(|site| site.code == code),
                "the handler parsed the body (combined={combined}): {status} {json}"
            );
        }
        // `lanes_messages_refused` counted every typed refusal above (the
        // counter is process-wide, so other tests can only add to it).
        assert!(
            ROUTE_REFUSALS.load(Ordering::Relaxed) - refused_before >= typed,
            "every extractor refusal is counted"
        );
        assert!(registered(413, "lane_message_too_large"));
    }

    #[test]
    fn get_without_to_is_400() {
        let store = engine_tests::fresh("get-without-to");
        let sender = caller("claude");
        for query in [
            None,
            Some(""),
            Some("include_text=1"),
            Some("to=not-a-lane"),
            Some("to=lanes/ws/r&limit=0"),
            Some("to=lanes/ws/r&limit=201"),
            Some("to=lanes/ws/r&include_text=maybe"),
        ] {
            let (status, code, _) =
                status_and_code(get_messages(Some(store.inbox()), &sender, query, NOW));
            assert_eq!(status, 400, "{query:?}");
            assert_eq!(code.as_deref(), Some("lane_message_invalid"));
            assert!(registered(400, "lane_message_invalid"));
        }
    }

    mod router {
        use std::net::SocketAddr;
        use std::sync::Arc;

        use crate::config::{AccountConfig, Config, ServerConfig};
        use crate::credential::Credential;
        use crate::oauth::OAuthCredential;
        use crate::provider::Provider;
        use crate::proxy::Runtime;
        use crate::state::StateStore;

        /// One install identity for every router test in this module. The
        /// install-identity mutation lock is process-wide with a 2 s
        /// deadline, so several tests establishing at once on a loaded host
        /// can time out with "install-identity lock busy" (managed job
        /// 7078950f3b8c4ccc92c7f2f9c68f0b9b); the identity is established
        /// once, with a bounded retry on that one transient refusal.
        pub(super) fn tokens() -> throttle_base::ManagedLocalClientTokens {
            static SHARED: std::sync::OnceLock<(
                tempfile::TempDir,
                throttle_base::ManagedLocalClientTokens,
            )> = std::sync::OnceLock::new();
            SHARED
                .get_or_init(|| {
                    let scratch = tempfile::tempdir().unwrap();
                    let paths = throttle_base::product::RuntimePaths::from_roots(
                        &throttle_base::product::PRODUCTION_IDENTITY,
                        scratch.path().join("config"),
                        scratch.path().join("data"),
                    );
                    let mut attempts = 0;
                    let tokens = loop {
                        match throttle_base::ManagedLocalClientTokens::establish_for(
                            &throttle_base::product::PRODUCTION_IDENTITY,
                            &paths,
                        ) {
                            Ok(tokens) => break tokens,
                            Err(error)
                                if attempts < 20 && format!("{error:#}").contains("lock busy") =>
                            {
                                attempts += 1;
                                std::thread::sleep(std::time::Duration::from_millis(100));
                            }
                            Err(error) => panic!("establish the test install identity: {error:#}"),
                        }
                    };
                    (scratch, tokens)
                })
                .1
                .clone()
        }

        fn config(upstream_url: &str, remote_key: Option<&str>) -> Config {
            Config {
                server: ServerConfig {
                    upstream_url: upstream_url.to_owned(),
                    host: "127.0.0.1".into(),
                    port: 0,
                    log_level: "error".into(),
                    telemetry: false,
                    remote_key: remote_key.map(str::to_owned),
                    ..ServerConfig::default()
                },
                accounts: vec![AccountConfig {
                    name: "lane-bus-acct".into(),
                    plan_type: "pro".into(),
                    provider: Provider::Anthropic,
                    credential: Some(Credential::Oauth(OAuthCredential {
                        email: None,
                        access_token: "lane-bus-oauth-token".into(),
                        refresh_token: "lane-bus-refresh".into(),
                        expires_at: u64::MAX / 2,
                        id_token: None,
                        chatgpt_account_id: None,
                        chatgpt_account_is_fedramp: false,
                        kimi_device_id: None,
                    })),
                    broker_lease: None,
                    upstream_url: None,
                    model: None,
                    fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
                    billing_target: Default::default(),
                    fable_credit_budget_usd: None,
                    on_credit_cap: Default::default(),
                    team_id: None,
                }],
                config_file: std::path::PathBuf::from("/dev/null"),
                model_mapping: Default::default(),
                api_overflow: Default::default(),
                schema_version: crate::config::CONFIG_SCHEMA_VERSION,
                pools: Default::default(),
                secrets: Default::default(),
                classifier: Default::default(),
                bridge: Default::default(),
                capacity: Default::default(),
                budgets: Default::default(),
                context: Default::default(),
                tier_targets: Default::default(),
            }
        }

        pub(super) fn control_app(
            tokens: &throttle_base::ManagedLocalClientTokens,
            combined: bool,
            remote_key: Option<&str>,
        ) -> axum::Router {
            let config = config("http://127.0.0.1:9", remote_key);
            if combined {
                crate::proxy::create_app_with_state_and_tokens(
                    config,
                    StateStore::new_empty(),
                    None,
                    tokens,
                )
                .unwrap()
                .0
            } else {
                crate::proxy::create_control_app_with_tokens(
                    config,
                    StateStore::new_empty(),
                    &Arc::new(Runtime::new()),
                    tokens,
                )
                .unwrap()
            }
        }

        pub(super) async fn serve(
            app: axum::Router,
        ) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                let _ = axum::serve(listener, app)
                    .with_graceful_shutdown(async {
                        let _ = stopped.await;
                    })
                    .await;
            });
            (addr, stop)
        }

        pub(super) async fn send(
            client: &reqwest::Client,
            method: reqwest::Method,
            url: &str,
            body: &str,
            api_key: Option<String>,
            bearer: Option<String>,
        ) -> (u16, Option<String>) {
            let mut request = client.request(method.clone(), url);
            if method == reqwest::Method::POST {
                request = request
                    .header("content-type", "application/json")
                    .body(body.to_owned());
            }
            if let Some(api_key) = api_key {
                request = request.header("x-api-key", api_key);
            }
            if let Some(bearer) = bearer {
                request = request.bearer_auth(bearer);
            }
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            let json: serde_json::Value = response.json().await.unwrap_or_default();
            (status, json["error"]["code"].as_str().map(str::to_owned))
        }
    }

    #[cfg(feature = "sqlite")]
    pub(super) mod engine_tests {
        use std::collections::HashMap;
        use std::sync::Arc;

        use super::*;
        use crate::lane_bus::{
            MessageMeta, INBOX_EXPIRE_PAGE, INBOX_MAX_PENDING_PER_TRACE, INBOX_MAX_TEXT_BYTES,
            INBOX_MAX_TTL_S,
        };
        use crate::state_engine::host::EngineHost;

        pub(crate) struct Fixture {
            pub(crate) _dir: tempfile::TempDir,
            pub(crate) host: Arc<EngineHost>,
            pub(crate) inbox: EngineInbox,
        }

        impl Fixture {
            pub(crate) fn inbox(&self) -> &dyn LaneMessageStore {
                &self.inbox
            }

            pub(crate) fn db(&self) -> rusqlite::Connection {
                rusqlite::Connection::open(crate::state_engine::state_engine_db_path(
                    self._dir.path(),
                ))
                .unwrap()
            }
        }

        pub(crate) fn fresh(label: &str) -> Fixture {
            let dir = tempfile::Builder::new()
                .prefix(&format!("lane-inbox-{label}-"))
                .tempdir()
                .unwrap();
            let host = Arc::new(
                EngineHost::open(
                    dir.path(),
                    HashMap::new(),
                    format!("inc-{label}"),
                    "test".into(),
                    NOW,
                    0,
                )
                .unwrap(),
            );
            let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
            Fixture {
                _dir: dir,
                host,
                inbox,
            }
        }

        /// Reduced bounds: `max_rows` live/table rows, production per-trace,
        /// per-sender and admission quotas.
        fn limits(max_rows: usize) -> Limits {
            Limits {
                max_rows,
                ..Limits::PRODUCTION
            }
        }

        fn post(
            store: &dyn LaneMessageStore,
            sender: &LaneBusCaller,
            from: &str,
            to: &str,
            text: &str,
            ttl_s: Option<u64>,
        ) -> (u16, Option<String>, serde_json::Value) {
            let mut body = serde_json::json!({"from": from, "to": to, "text": text});
            if let Some(ttl_s) = ttl_s {
                body["ttl_s"] = ttl_s.into();
            }
            status_and_code(post_message(
                Some(store),
                sender,
                body.to_string().as_bytes(),
                NOW,
            ))
        }

        fn queue(
            store: &dyn LaneMessageStore,
            from: &str,
            to: &str,
            text: &str,
            ttl_s: u64,
        ) -> MessageMeta {
            store
                .queue(QueueRequest {
                    from: &trace(from),
                    to: &trace(to),
                    text,
                    ttl_s,
                    now_ms: NOW,
                })
                .unwrap()
        }

        /// Single flight per custody key (lanes2 D2): an identical create
        /// that arrives while the first one holds the LAST per-pair slot
        /// (reserved, not yet committed) waits for it and replays the
        /// original — never a quota refusal for a message that was queued.
        /// SABOTAGE (recorded in the receipt): drop the `enter_flight` call
        /// in `queue_custody` and the second create answers `InboxFull`.
        #[test]
        fn an_identical_create_during_the_first_ones_reservation_replays_never_refuses() {
            use std::sync::atomic::AtomicBool;

            use crate::lane_bus::lookup::{
                OperationId, OperationOutcome, OperationRequest, OperationScope, PayloadDigest,
            };

            let dir = tempfile::tempdir().unwrap();
            let host = Arc::new(
                EngineHost::open(
                    dir.path(),
                    HashMap::new(),
                    "inc-single-flight".into(),
                    "test".into(),
                    NOW,
                    0,
                )
                .unwrap(),
            );
            let (reserved_tx, reserved_rx) = std::sync::mpsc::channel::<()>();
            let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
            let reserved_tx = parking_lot::Mutex::new(reserved_tx);
            let release_rx = parking_lot::Mutex::new(release_rx);
            let parked = AtomicBool::new(false);
            let inbox = EngineInbox::open(host, NOW)
                .unwrap()
                .with_limits(Limits {
                    per_pair: 1,
                    ..Limits::PRODUCTION
                })
                .with_reservation_hook(Arc::new(move || {
                    // Park only the FIRST create between its reservation and
                    // its transaction.
                    if !parked.swap(true, std::sync::atomic::Ordering::SeqCst) {
                        let _ = reserved_tx.lock().send(());
                        let _ = release_rx
                            .lock()
                            .recv_timeout(std::time::Duration::from_secs(20));
                    }
                }));
            let (from, to) = (trace("lanes/t-flight/a"), trace("lanes/t-flight/b"));
            let scope = OperationScope::lane_message_create(
                &crate::lane_bus::auth::Principal::of(&caller("claude")).unwrap(),
                &from,
            );
            let id = OperationId::compose(NOW, 0xF1);
            let digest = PayloadDigest::of_lane_message(&from, &to, 3_600, "once");
            let create = || {
                inbox.queue_operation(
                    QueueRequest {
                        from: &from,
                        to: &to,
                        text: "once",
                        ttl_s: 3_600,
                        now_ms: NOW,
                    },
                    &OperationRequest {
                        scope: &scope,
                        id: &id,
                        digest: &digest,
                        admits_new_work: true,
                    },
                )
            };
            let outcomes = std::thread::scope(|threads| {
                let first = threads.spawn(create);
                reserved_rx
                    .recv_timeout(std::time::Duration::from_secs(20))
                    .expect("the first create reached its reservation");
                let second = threads.spawn(create);
                // Let the second create reach its wait (or, sabotaged, its
                // quota check against the first one's reservation).
                std::thread::sleep(std::time::Duration::from_millis(200));
                release_tx.send(()).unwrap();
                [first.join().unwrap(), second.join().unwrap()]
            });
            let mut ids = std::collections::BTreeSet::new();
            for outcome in outcomes {
                match outcome {
                    Ok(
                        OperationOutcome::Committed(record) | OperationOutcome::Replayed(record),
                    ) => {
                        ids.insert(record.message_id.0);
                    }
                    other => panic!(
                        "an identical create during the first one's reservation answered \
                         {other:?}"
                    ),
                }
            }
            assert_eq!(ids.len(), 1, "both callers saw the one message id");
            assert_eq!(inbox.operation_rows(), 1);
        }

        #[test]
        fn queue_refuses_oversize_text_bad_ttl_and_full_inbox_with_the_registered_codes() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("refusals");
            let (from, to) = ("lanes/t-refusals/sender", "lanes/t-refusals/recipient");
            seed(from, "claude", NOW);
            seed(to, "codex", NOW);
            let sender = caller("claude");
            let store = fixture.inbox();

            let oversize = "x".repeat(INBOX_MAX_TEXT_BYTES + 1);
            let (status, code, _) = post(store, &sender, from, to, &oversize, None);
            assert_eq!(
                (status, code.as_deref()),
                (413, Some("lane_message_too_large"))
            );
            let exact = "y".repeat(INBOX_MAX_TEXT_BYTES);
            assert_eq!(post(store, &sender, from, to, &exact, None).0, 202);

            for ttl in [0, INBOX_MAX_TTL_S + 1] {
                let (status, code, _) = post(store, &sender, from, to, "ttl", Some(ttl));
                assert_eq!(
                    (status, code.as_deref()),
                    (400, Some("lane_message_invalid"))
                );
            }
            let (status, _, body) =
                post(store, &sender, from, to, "max ttl", Some(INBOX_MAX_TTL_S));
            assert_eq!(status, 202);
            assert_eq!(body["expires_at"], NOW + INBOX_MAX_TTL_S * 1_000);
            let (status, _, body) = post(store, &sender, from, to, "default ttl", None);
            assert_eq!(status, 202);
            assert_eq!(body["state"], "queued");
            assert_eq!(body["v"], 1);
            assert_eq!(body["id"].as_str().unwrap().len(), 32);
            assert_eq!(
                body["expires_at"],
                NOW + crate::lane_bus::INBOX_DEFAULT_TTL_S * 1_000
            );
            let (status, code, _) = post(store, &sender, from, to, "", None);
            assert_eq!(
                (status, code.as_deref()),
                (400, Some("lane_message_invalid"))
            );

            // Per-recipient cap: 3 queued so far; fill to the cap from
            // several senders (one sender holds at most its per-pair share,
            // `INBOX_MAX_LIVE_PER_PAIR`), then any sender is refused 409.
            let senders: Vec<String> = (0..INBOX_MAX_PENDING_PER_TRACE / INBOX_MAX_LIVE_PER_PAIR)
                .map(|n| format!("lanes/t-refusals/sender{n}"))
                .collect();
            for extra in &senders {
                seed(extra, "claude", NOW);
            }
            let mut queued = 3;
            for extra in &senders {
                while queued < INBOX_MAX_PENDING_PER_TRACE {
                    let (status, code, _) =
                        post(store, &sender, extra, to, &format!("m{queued}"), None);
                    if status == 409 {
                        assert_eq!(code.as_deref(), Some("lane_inbox_full"));
                        break;
                    }
                    assert_eq!(status, 202);
                    queued += 1;
                }
            }
            assert_eq!(queued, INBOX_MAX_PENDING_PER_TRACE);
            let (status, code, _) = post(store, &sender, from, to, "one too many", None);
            assert_eq!((status, code.as_deref()), (409, Some("lane_inbox_full")));
            let (status, code, _) = post(store, &sender, &senders[0], to, "still full", None);
            assert_eq!((status, code.as_deref()), (409, Some("lane_inbox_full")));
            // A different recipient is not affected by another's full inbox.
            let other = "lanes/t-refusals/other";
            seed(other, "kimi", NOW);
            assert_eq!(post(store, &sender, from, other, "fine", None).0, 202);

            // Daemon-wide LIVE cap, through the SAME path with reduced bounds.
            let small = fresh("row-cap");
            let capped = EngineInbox::open(small.host.clone(), NOW)
                .unwrap()
                .with_limits(limits(2));
            assert_eq!(post(&capped, &sender, from, to, "a", None).0, 202);
            assert_eq!(post(&capped, &sender, from, other, "b", None).0, 202);
            let (status, code, _) = post(&capped, &sender, from, other, "c", None);
            assert_eq!((status, code.as_deref()), (409, Some("lane_inbox_full")));
            // Ack frees a live slot. The table is still at its 2-row bound
            // (one live row, one acked metadata row), so the next queue
            // evicts the oldest metadata in its own transaction instead of
            // refusing: retained receipts never block a new message.
            let listed = capped.list(&trace(to), false, 10, NOW).unwrap();
            let acked = listed[0].id.clone();
            capped.ack(&acked, &trace(to), NOW).unwrap();
            assert_eq!(post(&capped, &sender, from, other, "d", None).0, 202);
            assert_eq!(capped.retention_counts().evicted, 1);
            assert_eq!(
                capped.metrics().rows,
                2,
                "the table never exceeds its bound"
            );
            let left: i64 = small
                .db()
                .query_row(
                    "SELECT COUNT(*) FROM lane_messages WHERE id = ?1",
                    [&acked.0],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(left, 0, "the oldest metadata row was evicted");
            // Two live rows again: the live cap still refuses, and eviction
            // never touches a live row.
            let (status, code, _) = post(&capped, &sender, from, to, "e", None);
            assert_eq!((status, code.as_deref()), (409, Some("lane_inbox_full")));
            let live: i64 = small
                .db()
                .query_row(
                    "SELECT COUNT(*) FROM lane_messages WHERE state = 'queued'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(live, 2);

            for (status, code) in [
                (413, "lane_message_too_large"),
                (400, "lane_message_invalid"),
                (409, "lane_inbox_full"),
            ] {
                assert!(registered(status, code));
            }
        }

        fn send(
            inbox: &EngineInbox,
            from: &str,
            to: &str,
            now_ms: u64,
        ) -> Result<MessageMeta, InboxError> {
            inbox.queue(QueueRequest {
                from: &trace(from),
                to: &trace(to),
                text: "x",
                ttl_s: 600,
                now_ms,
            })
        }

        /// One looping sender can neither take the daemon's live capacity nor
        /// lock the table with metadata: its per-sender live quota binds
        /// first, and a self-send + ack loop (the shape that used to fill the
        /// row cap with retained receipts for 7 days) only ever evicts the
        /// oldest metadata, never a live row, so another sender's message is
        /// still admitted and still pending afterwards.
        #[test]
        fn one_sender_cannot_fill_the_daemon_and_metadata_never_blocks_another_sender() {
            let fixture = fresh("sender-quota");
            let inbox = EngineInbox::open(fixture.host.clone(), NOW)
                .unwrap()
                .with_limits(Limits {
                    max_rows: 6,
                    per_sender_live: 2,
                    ..Limits::PRODUCTION
                });
            let (loud, quiet) = ("lanes/t-quota/loud", "lanes/t-quota/quiet");
            let (r1, r2) = ("lanes/t-quota/r1", "lanes/t-quota/r2");
            let first = send(&inbox, loud, r1, NOW).unwrap();
            let second = send(&inbox, loud, r2, NOW + 1).unwrap();
            assert_eq!(
                send(&inbox, loud, "lanes/t-quota/r3", NOW + 2).unwrap_err(),
                InboxError::InboxFull,
                "the per-sender live quota binds before the daemon cap"
            );
            let kept = send(&inbox, quiet, r1, NOW + 3).unwrap();
            inbox.ack(&first.id, &trace(r1), NOW + 4).unwrap();
            inbox.ack(&second.id, &trace(r2), NOW + 5).unwrap();
            for round in 0..40u64 {
                let meta = send(&inbox, loud, loud, NOW + 10 + round).unwrap();
                inbox.ack(&meta.id, &trace(loud), NOW + 10 + round).unwrap();
                assert!(inbox.metrics().rows <= 6, "round {round}");
            }
            let rows: i64 = fixture
                .db()
                .query_row("SELECT COUNT(*) FROM lane_messages", [], |row| row.get(0))
                .unwrap();
            assert!(rows <= 6, "the table stays inside its bound: {rows}");
            assert!(inbox.retention_counts().evicted >= 43 - 6);
            // The other sender is still admitted, and its live message
            // survived every eviction page.
            send(&inbox, quiet, r2, NOW + 60).unwrap();
            let pending = inbox.pending(&trace(r1), 5, 4_096, NOW + 61).unwrap();
            assert_eq!(pending.envelopes.len(), 1);
            assert_eq!(pending.envelopes[0].id, kept.id);
        }

        /// The admission window bounds how fast one sender can churn rows
        /// (and so evict other lanes' receipts): past its quota it is refused
        /// 409 for the rest of the window while another sender is admitted,
        /// and the next window admits it again.
        #[test]
        fn the_admission_window_bounds_one_senders_churn() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("admissions");
            let inbox = EngineInbox::open(fixture.host.clone(), NOW)
                .unwrap()
                .with_limits(Limits {
                    per_sender_admissions: 3,
                    ..Limits::PRODUCTION
                });
            let (loud, quiet) = ("lanes/t-admit/loud", "lanes/t-admit/quiet");
            seed(loud, "claude", NOW);
            seed(quiet, "codex", NOW);
            for n in 0..3u64 {
                let meta = send(&inbox, loud, loud, NOW + n).unwrap();
                inbox.ack(&meta.id, &trace(loud), NOW + n).unwrap();
            }
            assert_eq!(
                send(&inbox, loud, loud, NOW + 10).unwrap_err(),
                InboxError::InboxFull
            );
            let (status, code, _) = post(&inbox, &caller("claude"), loud, quiet, "more", None);
            assert_eq!((status, code.as_deref()), (409, Some("lane_inbox_full")));
            send(&inbox, quiet, loud, NOW + 11).unwrap();
            send(&inbox, loud, loud, NOW + INBOX_ADMISSION_WINDOW_MS).unwrap();
        }

        #[test]
        fn queue_requires_sender_served_by_the_caller_token() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("sender");
            let store = fixture.inbox();
            let (from, to) = ("lanes/t-sender/x", "lanes/t-sender/y");
            seed(from, "claude", NOW);
            seed(to, "codex", NOW);

            let (status, code, _) = post(store, &caller("codex"), from, to, "spoof", None);
            assert_eq!(
                (status, code.as_deref()),
                (403, Some("lane_sender_not_served"))
            );
            let foreign = LaneBusCaller {
                install_authority: "local-install:ffffffffffffffffffffffffffffffff".into(),
                ..caller("claude")
            };
            assert_eq!(
                post(store, &foreign, from, to, "other install", None).0,
                403
            );
            assert_eq!(
                post(store, &caller("claude"), from, to, "served", None).0,
                202
            );
            // The remote key has NO exemption: it is a bearer every remote
            // client presents, so it serves only a trace whose registry row
            // the serve path recorded as `remote-key@<install>` — never a
            // trace a pool token served, and never a trace nobody served.
            let (status, code, _) = post(store, &remote_key(), from, to, "operator", None);
            assert_eq!(
                (status, code.as_deref()),
                (403, Some("lane_sender_not_served"))
            );
            let unseen = "lanes/t-sender/never-seen";
            for sender in [caller("claude"), remote_key()] {
                let (status, code, _) = post(store, &sender, unseen, to, "who", None);
                assert_eq!(
                    (status, code.as_deref()),
                    (403, Some("lane_sender_not_served")),
                    "{sender:?}"
                );
            }
            // Not even a trace "observed" under the remote key: the
            // registry ignores such an observation (`REMOTE_KEY_CLIENT` is
            // never a serving client), so the trace stays unseen and both the
            // remote key and a pool token are refused as its sender.
            let remote_lane = "lanes/t-sender/remote";
            seed(remote_lane, "remote-key", NOW);
            assert!(LaneRegistry::global().get(&trace(remote_lane)).is_none());
            for sender in [remote_key(), caller("claude")] {
                let (status, code, _) = post(store, &sender, remote_lane, to, "remote", None);
                assert_eq!(
                    (status, code.as_deref()),
                    (403, Some("lane_sender_not_served")),
                    "{sender:?}"
                );
            }

            // Stale: last seen more than REGISTRY_TTL_MS ago.
            let stale = "lanes/t-sender/stale";
            seed(stale, "claude", NOW - REGISTRY_TTL_MS - 1);
            let (status, code, _) = post(store, &caller("claude"), stale, to, "old", None);
            assert_eq!(
                (status, code.as_deref()),
                (403, Some("lane_sender_not_served"))
            );
            assert!(registered(403, "lane_sender_not_served"));
        }

        #[test]
        fn queue_requires_a_registered_recipient() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("recipient");
            let store = fixture.inbox();
            let from = "lanes/t-recipient/sender";
            seed(from, "claude", NOW);
            let (status, code, _) = post(
                store,
                &caller("claude"),
                from,
                "lanes/t-recipient/ghost",
                "hello",
                None,
            );
            assert_eq!(
                (status, code.as_deref()),
                (404, Some("lane_recipient_unknown"))
            );
            // The remote key never serves a trace (the registry ignores an
            // observation naming it), so its post is refused by the sender
            // rule before the recipient check can answer.
            let remote_from = "lanes/t-recipient/remote";
            seed(remote_from, "remote-key", NOW);
            let (status, code, _) = post(
                store,
                &remote_key(),
                remote_from,
                "lanes/t-recipient/ghost",
                "hello",
                None,
            );
            assert_eq!(
                (status, code.as_deref()),
                (403, Some("lane_sender_not_served"))
            );
            let (status, code, _) = post(store, &caller("claude"), from, "not/a/lane", "x", None);
            assert_eq!(
                (status, code.as_deref()),
                (400, Some("lane_message_invalid"))
            );
            assert!(registered(404, "lane_recipient_unknown"));
            assert_eq!(fixture.inbox.metrics().queued, 0);
        }

        /// No one sender can fill another lane's inbox: past its per-pair
        /// share (`INBOX_MAX_LIVE_PER_PAIR`) it is refused 409 while a
        /// second sender is still admitted to the same recipient and the
        /// first sender can still reach other recipients; an ack frees the
        /// share again.
        #[test]
        fn one_sender_cannot_fill_a_recipients_inbox() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("pair");
            let store = fixture.inbox();
            let (loud, quiet, to, elsewhere) = (
                "lanes/t-pair/loud",
                "lanes/t-pair/quiet",
                "lanes/t-pair/r",
                "lanes/t-pair/other",
            );
            for lane in [loud, quiet, to, elsewhere] {
                seed(lane, "claude", NOW);
            }
            let sender = caller("claude");
            let mut first = None;
            for n in 0..INBOX_MAX_LIVE_PER_PAIR {
                let (status, _, body) = post(store, &sender, loud, to, &format!("l{n}"), None);
                assert_eq!(status, 202, "message {n}");
                if first.is_none() {
                    first = Some(body["id"].as_str().unwrap().to_owned());
                }
            }
            let (status, code, _) = post(store, &sender, loud, to, "one more", None);
            assert_eq!((status, code.as_deref()), (409, Some("lane_inbox_full")));
            assert_eq!(post(store, &sender, quiet, to, "still room", None).0, 202);
            assert_eq!(
                post(store, &sender, loud, elsewhere, "elsewhere", None).0,
                202
            );
            store
                .ack(&MessageId(first.unwrap()), &trace(to), NOW)
                .unwrap();
            assert_eq!(post(store, &sender, loud, to, "after ack", None).0, 202);
        }

        /// The composed sender rule end to end: a lane served first by its
        /// claude client and later also by a codex client (a bridge child on
        /// the same trace) stays fully usable by BOTH on POST, GET and ack,
        /// and a client that never served it is refused on all three.
        #[test]
        fn every_serving_client_keeps_post_get_and_ack() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("served-set");
            let store = fixture.inbox();
            let (lane, peer) = ("lanes/t-set2/lane", "lanes/t-set2/peer");
            seed(lane, "claude", NOW);
            seed(lane, "codex", NOW + 1);
            seed(peer, "kimi", NOW);
            for (pool, text) in [("claude", "from claude"), ("codex", "from codex")] {
                assert_eq!(post(store, &caller(pool), lane, peer, text, None).0, 202);
            }
            let (status, code, _) = post(store, &caller("zai"), lane, peer, "never", None);
            assert_eq!(
                (status, code.as_deref()),
                (403, Some("lane_sender_not_served"))
            );
            let inbound = queue(store, peer, lane, "for the lane", 600);
            let query = format!("to={lane}&include_text=1");
            for pool in ["claude", "codex"] {
                let (status, _, body) = status_and_code(get_messages(
                    Some(store),
                    &caller(pool),
                    Some(query.as_str()),
                    NOW + 2,
                ));
                assert_eq!(status, 200, "{pool}");
                assert_eq!(body["messages"][0]["text"], "for the lane");
            }
            let (status, code, _) = status_and_code(get_messages(
                Some(store),
                &caller("zai"),
                Some(query.as_str()),
                NOW + 2,
            ));
            assert_eq!((status, code.as_deref()), (403, Some("lane_not_recipient")));
            let ack_body = serde_json::json!({ "to": lane }).to_string();
            let (status, code, _) = status_and_code(ack_message(
                Some(store),
                &caller("zai"),
                &inbound.id.0,
                ack_body.as_bytes(),
                NOW + 3,
            ));
            assert_eq!((status, code.as_deref()), (403, Some("lane_not_recipient")));
            let (status, _, _) = status_and_code(ack_message(
                Some(store),
                &caller("claude"),
                &inbound.id.0,
                ack_body.as_bytes(),
                NOW + 3,
            ));
            assert_eq!(status, 200, "the first client still acks");
        }

        #[test]
        fn ack_drops_text_keeps_metadata_and_requires_the_recipient() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("ack");
            let store = fixture.inbox();
            let (from, to, bystander) = ("lanes/t-ack/s", "lanes/t-ack/r", "lanes/t-ack/b");
            seed(from, "claude", NOW);
            seed(to, "codex", NOW);
            seed(bystander, "kimi", NOW);
            let meta = queue(store, from, to, "please ack", 600);
            let ack_body = |to: &str| serde_json::json!({ "to": to }).to_string();

            // A caller that does not serve the recipient trace.
            let (status, code, _) = status_and_code(ack_message(
                Some(store),
                &caller("kimi"),
                &meta.id.0,
                ack_body(to).as_bytes(),
                NOW,
            ));
            assert_eq!((status, code.as_deref()), (403, Some("lane_not_recipient")));
            // The remote key cannot ack for a trace a pool token served.
            let (status, code, _) = status_and_code(ack_message(
                Some(store),
                &remote_key(),
                &meta.id.0,
                ack_body(to).as_bytes(),
                NOW,
            ));
            assert_eq!((status, code.as_deref()), (403, Some("lane_not_recipient")));
            // A caller that serves a DIFFERENT trace names it as `to`.
            let (status, code, _) = status_and_code(ack_message(
                Some(store),
                &caller("kimi"),
                &meta.id.0,
                ack_body(bystander).as_bytes(),
                NOW,
            ));
            assert_eq!((status, code.as_deref()), (403, Some("lane_not_recipient")));
            assert_eq!(
                store.ack(&meta.id, &trace(bystander), NOW).unwrap_err(),
                InboxError::NotRecipient
            );
            assert!(store.has_pending(&trace(to)));

            // The recipient acks: text gone, metadata kept.
            let (status, _, body) = status_and_code(ack_message(
                Some(store),
                &caller("codex"),
                &meta.id.0,
                ack_body(to).as_bytes(),
                NOW + 5,
            ));
            assert_eq!(status, 200);
            assert_eq!(body["state"], "acked");
            assert_eq!(body["acked_at"], NOW + 5);
            assert!(!store.has_pending(&trace(to)));
            let listed = store.list(&trace(to), true, 10, NOW + 6).unwrap();
            assert_eq!(listed.len(), 1);
            assert_eq!(listed[0].state, MessageState::Acked);
            assert_eq!(listed[0].text, None);
            assert_eq!(listed[0].text_bytes, "please ack".len());
            assert_eq!(listed[0].from, from);
            let text: Option<String> = fixture
                .db()
                .query_row(
                    "SELECT text FROM lane_messages WHERE id = ?1",
                    [&meta.id.0],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(text, None, "the durable row no longer holds the text");
            // Idempotent second ack; unknown id is 404; malformed id is 400.
            assert_eq!(
                store.ack(&meta.id, &trace(to), NOW + 7).unwrap().acked_at,
                Some(NOW + 5)
            );
            let (status, code, _) = status_and_code(ack_message(
                Some(store),
                &caller("codex"),
                "ffffffffffffffffffffffffffffffff",
                ack_body(to).as_bytes(),
                NOW,
            ));
            assert_eq!(
                (status, code.as_deref()),
                (404, Some("lane_message_unknown"))
            );
            let (status, code, _) = status_and_code(ack_message(
                Some(store),
                &caller("codex"),
                "NOT-AN-ID",
                ack_body(to).as_bytes(),
                NOW,
            ));
            assert_eq!(
                (status, code.as_deref()),
                (400, Some("lane_message_invalid"))
            );

            // An expired message is 410 and its text is dropped at that point.
            let late = queue(store, from, to, "too late", 1);
            let (status, code, _) = status_and_code(ack_message(
                Some(store),
                &caller("codex"),
                &late.id.0,
                ack_body(to).as_bytes(),
                NOW + 1_000,
            ));
            assert_eq!(
                (status, code.as_deref()),
                (410, Some("lane_message_expired"))
            );
            let listed = store.list(&trace(to), true, 10, NOW + 1_000).unwrap();
            let late_row = listed.iter().find(|row| row.id == late.id).unwrap();
            assert_eq!(late_row.state, MessageState::Expired);
            assert_eq!(late_row.text, None);
            assert!(!store.has_pending(&trace(to)));
            for (status, code) in [
                (403, "lane_not_recipient"),
                (404, "lane_message_unknown"),
                (410, "lane_message_expired"),
            ] {
                assert!(registered(status, code));
            }
            let metrics = fixture.inbox.metrics();
            assert_eq!((metrics.queued, metrics.acked, metrics.expired), (2, 1, 1));
        }

        #[test]
        fn expire_drops_text_pages_bounded_and_keeps_metadata() {
            let fixture = fresh("expire");
            let store = fixture.inbox();
            let total = INBOX_EXPIRE_PAGE + 44;
            let recipients = total.div_ceil(INBOX_MAX_PENDING_PER_TRACE);
            for n in 0..total {
                let recipient = format!("lanes/t-expire/r{}", n / INBOX_MAX_PENDING_PER_TRACE);
                // Eight senders per recipient: each stays inside its
                // per-pair share of the recipient's inbox.
                let sender = format!("lanes/t-expire/s{}", n % 8);
                queue(store, &sender, &recipient, "bye", 1);
            }
            // A live message with a longer TTL survives every page.
            let keeper = queue(
                store,
                "lanes/t-expire/s",
                "lanes/t-expire/keep",
                "stay",
                600,
            );

            assert_eq!(store.expire(NOW + 999).unwrap(), 0, "not yet due");
            assert_eq!(store.expire(NOW + 1_000).unwrap(), INBOX_EXPIRE_PAGE);
            assert_eq!(store.expire(NOW + 1_000).unwrap(), 44);
            assert_eq!(store.expire(NOW + 1_000).unwrap(), 0);
            assert_eq!(fixture.inbox.metrics().expired, total as u64);
            assert_eq!(fixture.inbox.metrics().rows, total as u64 + 1);

            let db = fixture.db();
            let (expired, with_text): (i64, i64) = db
                .query_row(
                    "SELECT COUNT(*), COUNT(text) FROM lane_messages WHERE state = 'expired'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(expired, total as i64, "metadata kept for every expired row");
            assert_eq!(with_text, 0, "no expired row keeps its text");
            for r in 0..recipients {
                assert!(!store.has_pending(&trace(&format!("lanes/t-expire/r{r}"))));
            }
            assert!(store.has_pending(&trace("lanes/t-expire/keep")));
            let pending = store
                .pending(&trace("lanes/t-expire/keep"), 5, 4_096, NOW + 1_000)
                .unwrap();
            assert_eq!(pending.envelopes.len(), 1);
            assert_eq!(pending.envelopes[0].id, keeper.id);
        }

        #[test]
        fn has_pending_index_tracks_queue_ack_expire_and_rebuilds_on_open() {
            let fixture = fresh("index");
            let store = fixture.inbox();
            let (a, b, c) = ("lanes/t-index/a", "lanes/t-index/b", "lanes/t-index/c");
            assert!(!store.has_pending(&trace(a)));
            let first = queue(store, c, a, "one", 600);
            let second = queue(store, c, a, "two", 600);
            let short = queue(store, c, b, "short", 1);
            assert!(store.has_pending(&trace(a)) && store.has_pending(&trace(b)));
            store.ack(&first.id, &trace(a), NOW + 1).unwrap();
            assert!(store.has_pending(&trace(a)), "one of two still pending");
            assert_eq!(store.expire(NOW + 1_000).unwrap(), 1);
            assert!(!store.has_pending(&trace(b)));
            // Delivered rows stay pending until ack or TTL.
            assert_eq!(
                store
                    .mark_delivered(std::slice::from_ref(&second.id), NOW + 2)
                    .unwrap(),
                1
            );
            assert_eq!(
                store
                    .mark_delivered(std::slice::from_ref(&second.id), NOW + 3)
                    .unwrap(),
                0
            );
            assert!(store.has_pending(&trace(a)));

            let reopened = EngineInbox::open(fixture.host.clone(), NOW + 4).unwrap();
            assert!(reopened.has_pending(&trace(a)));
            assert!(!reopened.has_pending(&trace(b)));
            assert!(!reopened.has_pending(&trace(c)));
            let batch = reopened.pending(&trace(a), 5, 4_096, NOW + 4).unwrap();
            assert_eq!(batch.envelopes.len(), 1);
            assert_eq!(batch.envelopes[0].id, second.id);
            assert_eq!(batch.envelopes[0].delivered_at, Some(NOW + 2));
            assert_eq!(reopened.metrics().rows, 3);
            let _ = short;
        }

        #[test]
        fn rebuild_never_indexes_more_than_max_rows() {
            let fixture = fresh("rebuild-cap");
            for n in 0..10 {
                queue(
                    fixture.inbox(),
                    "lanes/t-cap/s",
                    &format!("lanes/t-cap/r{}", n % 3),
                    "x",
                    600,
                );
            }
            let rebuild = |max_rows| {
                fixture
                    .host
                    .with_store_unlatched(|store| {
                        super::super::engine::rebuild_index(store.connection(), max_rows)
                    })
                    .unwrap()
                    .1
            };
            let capped = rebuild(4);
            assert_eq!(capped.indexed, 4, "the walk stops at its row bound");
            let full = rebuild(crate::lane_bus::INBOX_MAX_ROWS);
            assert_eq!((full.indexed, full.recipients), (10, 3));
            assert_eq!(full.walk_fullscan_steps, 0, "index seeks only");
            assert_eq!(fixture.inbox.open_work().indexed, 0, "opened empty");
        }

        #[test]
        fn pending_is_oldest_first_and_stops_at_the_message_and_byte_bounds() {
            let fixture = fresh("pending");
            let store = fixture.inbox();
            let to = "lanes/t-pending/r";
            let mut ids = Vec::new();
            for n in 0..8u64 {
                let meta = store
                    .queue(QueueRequest {
                        from: &trace("lanes/t-pending/s"),
                        to: &trace(to),
                        text: &format!("message-{n}"),
                        ttl_s: 600,
                        now_ms: NOW + n,
                    })
                    .unwrap();
                ids.push(meta.id);
            }
            store.mark_delivered(&ids[1..2], NOW + 20).unwrap();
            let batch = store.pending(&trace(to), 5, 4_096, NOW + 30).unwrap();
            assert_eq!(
                batch
                    .envelopes
                    .iter()
                    .map(|e| e.id.clone())
                    .collect::<Vec<_>>(),
                ids[..5].to_vec(),
                "queued and delivered rows interleave oldest first"
            );
            assert_eq!(batch.bytes, 5 * "message-0".len());
            let tight = store
                .pending(&trace(to), 5, 2 * "message-0".len(), NOW + 30)
                .unwrap();
            assert_eq!(tight.envelopes.len(), 2);
            assert!(store
                .pending(&trace(to), 0, 4_096, NOW)
                .unwrap()
                .envelopes
                .is_empty());
            assert!(store
                .pending(&trace("lanes/t-pending/none"), 5, 4_096, NOW)
                .unwrap()
                .envelopes
                .is_empty());
        }

        #[test]
        fn list_include_text_is_recipient_only() {
            let _registry = crate::lane_bus::hold_global_registry_blocking();
            let fixture = fresh("list");
            let store = fixture.inbox();
            let (from, to) = ("lanes/t-list/s", "lanes/t-list/r");
            seed(from, "claude", NOW);
            seed(to, "codex", NOW);
            queue(store, from, to, "for the recipient only", 600);
            for reader in [caller("claude"), remote_key()] {
                for query in [format!("to={to}&include_text=1"), format!("to={to}")] {
                    let (status, code, body) = status_and_code(get_messages(
                        Some(store),
                        &reader,
                        Some(query.as_str()),
                        NOW,
                    ));
                    assert_eq!(
                        (status, code.as_deref()),
                        (403, Some("lane_not_recipient")),
                        "{reader:?}"
                    );
                    assert!(!body.to_string().contains("for the recipient only"));
                }
            }
            let (status, _, body) = status_and_code(get_messages(
                Some(store),
                &caller("codex"),
                Some(format!("to={to}&include_text=1").as_str()),
                NOW,
            ));
            assert_eq!(status, 200);
            assert_eq!(body["v"], 1);
            assert_eq!(body["messages"][0]["text"], "for the recipient only");
            assert_eq!(body["messages"][0]["state"], "queued");
            let (status, _, body) = status_and_code(get_messages(
                Some(store),
                &caller("codex"),
                Some(format!("to={to}").as_str()),
                NOW,
            ));
            assert_eq!(status, 200);
            assert!(body["messages"][0].get("text").is_none());
            assert_eq!(
                body["messages"][0]["text_bytes"],
                "for the recipient only".len()
            );
        }
    }

    #[cfg(not(feature = "sqlite"))]
    pub(super) mod engine_tests {
        /// Without the state engine there is no inbox store; the 400 path is
        /// still reached before any store call, so a refusing stub serves.
        pub(crate) struct Fixture(Unavailable);
        pub(crate) struct Unavailable;
        impl crate::lane_bus::LaneMessageStore for Unavailable {
            fn queue(
                &self,
                _: crate::lane_bus::QueueRequest<'_>,
            ) -> Result<crate::lane_bus::MessageMeta, crate::lane_bus::InboxError> {
                Err(crate::lane_bus::InboxError::Unavailable)
            }
            fn list(
                &self,
                _: &crate::lane_bus::LaneTrace,
                _: bool,
                _: usize,
                _: u64,
            ) -> Result<Vec<crate::lane_bus::MessageMeta>, crate::lane_bus::InboxError>
            {
                Err(crate::lane_bus::InboxError::Unavailable)
            }
            fn pending(
                &self,
                _: &crate::lane_bus::LaneTrace,
                _: usize,
                _: usize,
                _: u64,
            ) -> Result<crate::lane_bus::PendingBatch, crate::lane_bus::InboxError> {
                Err(crate::lane_bus::InboxError::Unavailable)
            }
            fn has_pending(&self, _: &crate::lane_bus::LaneTrace) -> bool {
                false
            }
            fn mark_delivered(
                &self,
                _: &[crate::lane_bus::MessageId],
                _: u64,
            ) -> Result<usize, crate::lane_bus::InboxError> {
                Err(crate::lane_bus::InboxError::Unavailable)
            }
            fn ack(
                &self,
                _: &crate::lane_bus::MessageId,
                _: &crate::lane_bus::LaneTrace,
                _: u64,
            ) -> Result<crate::lane_bus::MessageMeta, crate::lane_bus::InboxError> {
                Err(crate::lane_bus::InboxError::Unavailable)
            }
            fn expire(&self, _: u64) -> Result<usize, crate::lane_bus::InboxError> {
                Err(crate::lane_bus::InboxError::Unavailable)
            }
            fn metrics(&self) -> crate::lane_bus::InboxMetrics {
                crate::lane_bus::InboxMetrics::default()
            }
        }
        impl Fixture {
            pub(crate) fn inbox(&self) -> &dyn crate::lane_bus::LaneMessageStore {
                &self.0
            }
        }
        pub(crate) fn fresh(_label: &str) -> Fixture {
            Fixture(Unavailable)
        }
    }
}
