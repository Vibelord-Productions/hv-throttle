//! Lane messaging bus (Lanes W15, `docs/superpowers/plans/2026-10-25-lanes-messaging-bus.md`
//! T1-T4): Throttle is the registry, the durable inbox and the universal
//! delivery path for messages between lanes of any harness.
//!
//! * [`registry`] (T1) — the resident address registry fed by one in-memory
//!   observation per admitted request whose `x-throttle-trace` is EXACTLY
//!   `lanes/<ws>/<id>`; `GET /v1/lanes/addresses` is a projection of that
//!   resident state, never a per-poll table read (invariant I3).
//! * [`inbox`] (T2) — the per-trace durable inbox behind
//!   [`LaneMessageStore`].
//! * [`delivery`] (T3) — the default-off trailing-user-block turn delivery.
//! * [`http`] — the control-listener routes and the data-plane refusal.
//! * [`lookup`] (lanes2 D2, INT-07) — idempotent create custody: caller
//!   operation ids, the canonical payload digest, the retry horizon and the
//!   authenticated outcome lookup.
//! * [`auth`] / [`roles`] (lanes2 D3, INT-03) — the scoped command boundary:
//!   principal and per-lane authority, and the revisioned, origin-verified
//!   role projection that replaces the `[server]` role keys once present.
//!
//! Identity is the trace; `x-throttle-lane-address` is display metadata only.
//! Clock rule (A11): nothing in this module tree reads a clock except the
//! HTTP handlers, which sample [`crate::state::now_ms_pub`] once per request
//! and pass it down.
//!
//! Composition (`wave/throttle-messaging`): lanes A (registry), B (inbox)
//! and C (turn delivery) each built against a local reconstruction of the
//! frozen S0 interface; this file is the composed S0. Beyond the frozen
//! signatures it carries: `LaneTrace::parse` admits only Lanes `IDENT`
//! segments (first byte `[A-Za-z0-9_]`, so `.`/`..` and a leading `-` are
//! refused); `RegistryObservation::pool` is the managed pool whose client
//! token the request PRESENTED, not merely the listener's; [`REMOTE_KEY_CLIENT`]
//! names the `server.remote_key` caller, a read-only registry reader and never
//! a lane identity; and the additive [`LaneRole`] / [`AddressRow::role`] and
//! [`TurnDelivery`] / [`AddressRow::turn_delivery`] wire fields.
//!
//! Composition decisions (the reasons are recorded at each symbol):
//! (a) V5 DDL: the registry's `lane_addresses` (with `client_last_seen_ms`)
//!     plus the inbox's two state-partial indexes; the lane-bus indexes stay
//!     OFF the engine's fail-closed open probe (`store::LANE_BUS_INDEXES`,
//!     never-detach).
//! (b) ONE lane-message prune: the inbox's unlatched `expire` step over the
//!     state-guarded `store::LANE_MESSAGES_METADATA_*` statements; nothing
//!     prunes `lane_messages` inside the latching `run_retention`.
//! (c) http.rs: the remote key reads `/addresses` only; the data plane is
//!     guarded inside `proxy_handler` (`proxy::is_lane_bus_path`, which also
//!     folds case and finds a doubled `/v1` base).
//! (d) Roles: ONE authority, [`registry::LaneRoles`] in registry.rs, with ONE
//!     `lane_use_coordinator` site ([`registry::USE_COORDINATOR`]). The inbox
//!     applies `LaneRegistry::routing_refusal` and reads
//!     `LaneRegistry::is_role` for its role-primary rule; delivery reads
//!     `roles().role_of` for the envelope's `role=`. No `[server]
//!     lane_fleet_admin` = no rule (Lanes' `routing_check` enforces nothing
//!     while site.conf names no fleet admin; a Throttle-only default would
//!     refuse what Lanes routes). Cross-board coordinators are accepted (Lanes'
//!     `routing_check` has the `coordinator_of(board) == admin` arm).
//! (e) `Harness::classify`: the union of the Codex header spellings.
//! (f) `turn_delivery` on each address row is `delivery::lane_turn_delivery`
//!     over the same predicates delivery applies, reported at H1.

use std::sync::OnceLock;

use axum::response::IntoResponse;

pub mod auth;
pub mod delivery;
pub mod http;
pub mod identity;
pub mod inbox;
pub mod lookup;
pub mod refusals;
pub mod registry;
pub mod roles;

pub const LANE_TRACE_PREFIX: &str = "lanes/";
pub const LANE_ADDRESS_MAX_BYTES: usize = 64; // x-throttle-lane-address, display only
pub const REGISTRY_CAP: usize = 10_000; // LRU cap (plan: 10 000)
pub const REGISTRY_TTL_MS: u64 = 7 * 86_400_000; // 7 d
pub const REGISTRY_FLUSH_PAGE: usize = 256; // dirty rows written per maintenance tick
pub const ADDRESSES_DEFAULT_SINCE_S: u64 = 86_400;
pub const ADDRESSES_MAX_SINCE_S: u64 = 604_800;
pub const ADDRESSES_DEFAULT_LIMIT: usize = 500;
pub const ADDRESSES_MAX_LIMIT: usize = 2_000;
pub const INBOX_MAX_TEXT_BYTES: usize = 4_096;
pub const INBOX_MAX_PENDING_PER_TRACE: usize = 64;
pub const INBOX_MAX_ROWS: usize = 50_000; // metadata rows per daemon
pub const INBOX_DEFAULT_TTL_S: u64 = 3_600;
pub const INBOX_MAX_TTL_S: u64 = 86_400;
pub const INBOX_METADATA_RETENTION_MS: u64 = 7 * 86_400_000; // metadata kept this long past expires_ms
pub const INBOX_EXPIRE_PAGE: usize = 256;
pub const DELIVERY_MAX_MESSAGES: usize = 5;
pub const DELIVERY_MAX_BYTES: usize = 4_096; // rendered envelope text, UTF-8 bytes

/// Longest trace `throttle_trace_header` admits.
const TRACE_MAX_BYTES: usize = 256;
/// Longest `<ws>` or `<id>` segment.
const SEGMENT_MAX_BYTES: usize = 64;

/// Exact form `lanes/<ws>/<id>`, ws and id each a Lanes `IDENT` of 1..=64 bytes —
/// `[A-Za-z0-9_][A-Za-z0-9._-]*` (`lanes_lib.IDENT`), so `.`, `..` and a leading `-`/`.`
/// never parse — and no further '/'. Already within throttle_trace_header's grammar;
/// anything else is NOT a lane (ignored, never refused).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LaneTrace(String);

impl LaneTrace {
    pub fn parse(trace: &str) -> Option<Self> {
        if trace.len() > TRACE_MAX_BYTES {
            return None;
        }
        let rest = trace.strip_prefix(LANE_TRACE_PREFIX)?;
        let (workspace, id) = rest.split_once('/')?;
        (valid_segment(workspace) && valid_segment(id)).then(|| Self(trace.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn workspace(&self) -> &str {
        self.segments().0
    }

    pub fn id(&self) -> &str {
        self.segments().1
    }

    fn segments(&self) -> (&str, &str) {
        // `parse` is the only constructor, so the prefix and exactly one
        // further '/' are present.
        let rest = self.0.get(LANE_TRACE_PREFIX.len()..).unwrap_or_default();
        rest.split_once('/').unwrap_or((rest, ""))
    }
}

/// One `<ws>`/`<id>` segment: the Lanes identifier grammar
/// (`IDENT = ^[A-Za-z0-9_][A-Za-z0-9_.-]*$` in `lanes/libexec/lanes_lib.py`
/// and `lanes/container/lane_core.py`) capped at 64 bytes. The first-byte
/// rule refuses `.`, `..` and leading-dot/dash segments, so no published
/// address can carry a path-traversal component into a consumer that joins
/// `<ws>/<id>` onto a directory.
pub(crate) fn valid_segment(segment: &str) -> bool {
    let bytes = segment.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= SEGMENT_MAX_BYTES
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Harness {
    Claude,
    Codex,
    Kimi,
    MuseCode,
    Zai,
    Deepseek,
    Unknown,
}

impl Harness {
    /// pool name first (kimi/muse-code/zai/deepseek/codex), then x-claude-code-session-id => Claude,
    /// codex session-id/conversation_id headers => Codex, else Unknown. Pure, no I/O.
    ///
    /// The Codex header set is the UNION the lanes reconstructed (S0 decision (e)): the
    /// hyphenated `session-id` / `thread-id` Codex sends today (the forwarder's
    /// `CODEX_ALLOWED` list) plus the `session_id` / `conversation_id` /
    /// `conversation-id` spellings of older clients. `harness` is display metadata, so a
    /// wider set only turns an `unknown` into `codex`; it never changes identity.
    pub fn classify(pool: &str, headers: &axum::http::HeaderMap) -> Harness {
        match pool {
            "kimi" => return Harness::Kimi,
            "muse-code" => return Harness::MuseCode,
            "zai" => return Harness::Zai,
            "deepseek" => return Harness::Deepseek,
            "codex" => return Harness::Codex,
            _ => {}
        }
        let present = |name: &str| {
            headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| !value.trim().is_empty())
        };
        if present("x-claude-code-session-id") {
            return Harness::Claude;
        }
        if [
            "session-id",
            "session_id",
            "thread-id",
            "conversation_id",
            "conversation-id",
        ]
        .into_iter()
        .any(present)
        {
            return Harness::Codex;
        }
        Harness::Unknown
    }

    /// The wire (kebab-case) spelling, also the durable `harness` column.
    pub fn as_str(self) -> &'static str {
        match self {
            Harness::Claude => "claude",
            Harness::Codex => "codex",
            Harness::Kimi => "kimi",
            Harness::MuseCode => "muse-code",
            Harness::Zai => "zai",
            Harness::Deepseek => "deepseek",
            Harness::Unknown => "unknown",
        }
    }

    /// Inverse of [`Self::as_str`]; anything unrecognised reads as `Unknown`.
    pub fn from_wire(value: &str) -> Harness {
        match value {
            "claude" => Harness::Claude,
            "codex" => Harness::Codex,
            "kimi" => Harness::Kimi,
            "muse-code" => Harness::MuseCode,
            "zai" => Harness::Zai,
            "deepseek" => Harness::Deepseek,
            _ => Harness::Unknown,
        }
    }
}

/// The client name a `server.remote_key` caller carries in
/// [`LaneBusCaller::client_id`] (`"remote-key@<install authority>"`). Never a
/// pool name and never a lane identity: plan condition 2 makes the sender the
/// install-derived local client token of the requesting harness, and the
/// remote key is a static operator secret shared by every remote client. The
/// serve path never records it (`proxy::lane_observation_client`), the
/// registry refuses it in every serving set (`LaneRegistry::serves`), and the
/// lane-bus auth admits it on `GET /v1/lanes/addresses` and the read-only
/// runtime routes only.
pub const REMOTE_KEY_CLIENT: &str = "remote-key";

/// A lane's role in the operator's role authority (plan L2b): the board
/// coordinator, or the site's fleet admin. Wire spelling kebab-case, the
/// same words Lanes uses (`role: coordinator|fleet-admin`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LaneRole {
    Coordinator,
    FleetAdmin,
}

/// Whether Throttle's turn delivery (T3) can reach a lane, from the pool of
/// the trace's PRIMARY client and the live config (computed at H1 by
/// [`delivery::lane_turn_delivery`]): `on` — `[server] lane_messaging` is on
/// and that pool admits delivery (a Claude or Codex subscription/OAuth
/// account); `measure` — only through an exact M8
/// `lane_messaging_measure_traces` entry while the flag is off (the only way
/// a Kimi lane is reached); `none` — every other pool (Muse Code, Z.ai,
/// DeepSeek, API-key-only pools), or delivery off. A `none` lane's inbox is
/// read only through `GET /v1/lanes/messages`, so Lanes must not choose the
/// `throttle_turn` adapter for it. Wire spelling kebab-case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TurnDelivery {
    On,
    Measure,
    None,
}

/// Non-secret caller identity set by the lane-bus auth middleware (request extension).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaneBusCaller {
    pub pool: Option<String>, // the managed pool token that matched; None when via_remote_key
    pub install_authority: String, // ReservedCapacityInstallAuthority::local_authority_id ("local-install:" + 32 lowercase hex)
    pub via_remote_key: bool,
}

impl LaneBusCaller {
    /// `"<pool>@<install_authority>"` or `"remote-key@<install_authority>"`.
    pub fn client_id(&self) -> String {
        match (&self.pool, self.via_remote_key) {
            (Some(pool), false) => format!("{pool}@{}", self.install_authority),
            _ => format!("{REMOTE_KEY_CLIENT}@{}", self.install_authority),
        }
    }
}

/// Resident registry row == the wire row Lanes consumes.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AddressRow {
    pub trace: String,
    pub address: Option<String>,
    pub harness: Harness,
    pub client_id: String,
    pub host: Option<String>,
    pub first_seen: u64,
    pub last_seen: u64,
    pub last_model: Option<String>,
    pub requests_24h: u64,
    /// The trace's role in the operator's role authority (`[server]
    /// lane_fleet_admin` / `[server.lane_coordinators]`), `null` for every
    /// other lane. Additive within wire v1.
    #[serde(default)]
    pub role: Option<LaneRole>,
    /// Whether turn delivery can reach this lane ([`TurnDelivery`]), from
    /// its primary client's most recent request; `null` until that client's
    /// first request since this daemon started (config-derived, never
    /// persisted). Additive within wire v1.
    #[serde(default)]
    pub turn_delivery: Option<TurnDelivery>,
}

/// One serve-path observation per admitted request. Caller samples the clock (A11).
///
/// `pool` is the managed pool whose install-derived client token the request
/// PRESENTED on that pool's own listener — never the listener alone: a
/// token-less (`local_open`) request, another pool's token or
/// `server.remote_key` is not observed at all
/// (`proxy::lane_observation_client`), and the registry ignores an
/// observation whose `pool` is [`REMOTE_KEY_CLIENT`].
pub struct RegistryObservation<'a> {
    pub trace: &'a LaneTrace,
    pub pool: &'a str,
    pub install_authority: &'a str,
    pub harness: Harness,
    pub model: &'a str,
    pub address: Option<&'a str>,
    pub host: Option<&'a str>,
    pub now_ms: u64,
}

pub struct AddressesQuery {
    pub since_s: u64,
    pub limit: usize,
    pub after: Option<String>,
    pub if_none_match: Option<String>,
}

#[derive(serde::Serialize)]
pub struct AddressesPage {
    pub v: u8,
    pub at: u64,
    pub since: u64,
    pub addresses: Vec<AddressRow>,
    pub next_after: Option<String>,
    #[serde(skip)]
    pub etag: String,
}

pub enum AddressesOutcome {
    NotModified { etag: String },
    Page(AddressesPage),
}

#[derive(Clone, Copy, Default, Debug)]
pub struct RegistryMetrics {
    pub observed: u64,
    pub evicted: u64,
    pub expired: u64,
    pub flush_errors: u64,
    pub rows: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MessageState {
    Queued,
    Delivered,
    Acked,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub struct MessageId(pub String); // 32 lowercase hex, random

impl MessageId {
    /// 32 lowercase hex characters from the crate's existing v4 UUID source.
    pub fn mint() -> Self {
        Self(uuid::Uuid::new_v4().simple().to_string())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Envelope {
    pub id: MessageId,
    pub from: String,
    pub to: String,
    pub text: String,
    pub queued_at: u64,
    pub expires_at: u64,
    pub delivered_at: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct MessageMeta {
    pub id: MessageId,
    pub from: String,
    pub to: String,
    pub state: MessageState,
    pub queued_at: u64,
    pub expires_at: u64,
    pub delivered_at: Option<u64>,
    pub acked_at: Option<u64>,
    pub text_bytes: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

pub struct QueueRequest<'a> {
    pub from: &'a LaneTrace,
    pub to: &'a LaneTrace,
    pub text: &'a str,
    pub ttl_s: u64,
    pub now_ms: u64,
}

#[derive(Default)]
pub struct PendingBatch {
    pub envelopes: Vec<Envelope>,
    pub bytes: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub enum InboxError {
    TextTooLarge { bytes: usize, max: usize },
    TtlOutOfRange,
    InboxFull,
    NotFound,
    Expired,
    NotRecipient,
    Unavailable,
    Store(String),
}

#[derive(Clone, Copy, Default, Debug)]
pub struct InboxMetrics {
    pub queued: u64,
    pub delivered: u64,
    pub acked: u64,
    pub expired: u64,
    pub refused: u64,
    pub store_errors: u64,
    pub rows: u64,
}

/// Durable inbox. Clock-free (A11): every method takes now_ms. All reads are bounded.
pub trait LaneMessageStore: Send + Sync {
    fn queue(&self, req: QueueRequest<'_>) -> Result<MessageMeta, InboxError>;
    /// Recipient view. include_text only returns text for Queued|Delivered rows. limit ≤ 200.
    fn list(
        &self,
        to: &LaneTrace,
        include_text: bool,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<MessageMeta>, InboxError>;
    /// Oldest-first Queued|Delivered, not expired, ≤ max_messages and ≤ max_bytes of text.
    fn pending(
        &self,
        to: &LaneTrace,
        max_messages: usize,
        max_bytes: usize,
        now_ms: u64,
    ) -> Result<PendingBatch, InboxError>;
    /// O(1) resident index; the ONLY call the serve path makes when nothing is pending.
    fn has_pending(&self, to: &LaneTrace) -> bool;
    fn mark_delivered(&self, ids: &[MessageId], now_ms: u64) -> Result<usize, InboxError>;
    /// Drops text, keeps metadata. Err(NotRecipient) unless `caller` == row.to.
    fn ack(
        &self,
        id: &MessageId,
        caller: &LaneTrace,
        now_ms: u64,
    ) -> Result<MessageMeta, InboxError>;
    /// Bounded page (INBOX_EXPIRE_PAGE): Queued|Delivered past expires_ms -> Expired, text dropped.
    fn expire(&self, now_ms: u64) -> Result<usize, InboxError>;
    fn metrics(&self) -> InboxMetrics;
    /// Idempotent create (lanes2 D2, INT-07; [`lookup`]): in ONE owner
    /// transaction, commit the message and its `(scope, operation id)`
    /// custody record, or return the record an earlier identical create
    /// committed (`Replayed`), or `Conflict` for a different payload. The
    /// default is a store without custody: `Unavailable` (503), never a
    /// silent non-idempotent queue.
    fn queue_operation(
        &self,
        _req: QueueRequest<'_>,
        _operation: &lookup::OperationRequest<'_>,
    ) -> Result<lookup::OperationOutcome, InboxError> {
        Err(InboxError::Unavailable)
    }
    /// Custody gauges (lanes2 D2): `(custody records, custody creates
    /// refused at a share or the bound)`. A store without custody: zeros.
    fn operation_metrics(&self) -> (u64, u64) {
        (0, 0)
    }
    /// Whether idempotent custody is available on this store (the
    /// `lanes_message_operations_custody` gauge). A store without custody,
    /// or one whose custody table failed its open-time probe: `false`.
    fn custody_available(&self) -> bool {
        false
    }
    /// The custody record of `(scope, id)`, if retained (one point read).
    fn lookup_operation(
        &self,
        _scope: &lookup::OperationScope,
        _id: &lookup::OperationId,
    ) -> Result<Option<lookup::OperationRecord>, InboxError> {
        Err(InboxError::Unavailable)
    }
}

static INBOX_STORE: OnceLock<Box<dyn LaneMessageStore>> = OnceLock::new();

/// The installed durable inbox; `None` => 503 lane_bus_unavailable.
pub fn inbox_store() -> Option<&'static dyn LaneMessageStore> {
    INBOX_STORE.get().map(|store| store.as_ref())
}

/// Install the process inbox once; false if one is already installed.
pub fn install_inbox_store(store: Box<dyn LaneMessageStore>) -> bool {
    INBOX_STORE.set(store).is_ok()
}

/// Frozen refusal vocabulary. JSON body: {"error":{"type":"lane_bus","code":<code>,"message":<text>}}.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefusalSite {
    pub status: u16,
    pub code: &'static str,
    pub file: &'static str,
}

/// Render one registered refusal. Every lane-bus 4xx/5xx goes through here
/// (the `refusals` gate forbids a direct status emission elsewhere).
pub fn refuse(site: RefusalSite, message: impl Into<String>) -> axum::response::Response {
    let status = axum::http::StatusCode::from_u16(site.status)
        .ok()
        .filter(|status| status.is_client_error() || status.is_server_error())
        .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
    (
        status,
        axum::Json(serde_json::json!({
            "error": {
                "type": "lane_bus",
                "code": site.code,
                "message": message.into(),
            }
        })),
    )
        .into_response()
}

/// Prometheus text, process-wide, NO labels. Appended ONCE by aggregate_metrics_handler on the
/// control plane (never inside per-pool render_metrics). Each lane owns its render fn; the names
/// are frozen here (the S0 list plus the additive series the review rounds added):
/// lanes_registry_observed lanes_registry_evicted lanes_registry_expired
/// lanes_registry_flush_errors lanes_registry_rows lanes_registry_roles_configured
/// lanes_registry_roles_unobserved lanes_registry_boards_without_coordinator
/// lanes_messages_queued lanes_messages_delivered lanes_messages_acked lanes_messages_expired
/// lanes_messages_refused lanes_messages_store_errors lanes_messages_rows
/// lanes_delivery_eligible lanes_delivery_skipped lanes_delivery_shape_errors
/// lanes_delivery_bytes lanes_delivery_rejected
/// lanes_message_operations_rows lanes_message_operations_refused
/// lanes_message_operations_custody (lanes2 D2)
/// lanes_roles_projection_state lanes_roles_projection_revision
/// lanes_roles_projection_valid_until_ms (lanes2 D3)
pub fn render_metrics(include_help: bool) -> String {
    let mut body = registry::LaneRegistry::render(include_help);
    body.push_str(&inbox::render(include_help));
    body.push_str(&delivery::render(include_help));
    body.push_str(&roles::render(include_help));
    body
}

/// Test isolation for the process-wide [`registry::LaneRegistry::global`]
/// (BEY-7361). The registry is a process global by design: the serve-path
/// observation, the maintenance-thread write-behind, the boot restore, the
/// inbox sender rule, the role authority and delivery all address it, and no
/// router or app state carries a registry handle. A row leaves it by LRU
/// eviction at [`REGISTRY_CAP`] or by the TTL expiry each observation (and
/// each write-behind flush) runs against its OWN clock sample (rows unseen
/// since `now_ms - REGISTRY_TTL_MS`, oldest first). One test's observation at
/// a later clock therefore expires another test's older rows: the inbox
/// fixtures observe at a fixed 2027 clock and the HTTP route fixtures at the
/// wall clock, so a concurrent inbox seed could expire a route test's
/// `after=` cursor between its observation and its paged poll (`400
/// lane_query_invalid`, not `200`).
///
/// Every lib test that names the process registry or seeds it holds this
/// lock for its whole body, so no other such test writes the registry while
/// it runs; `tests::every_lib_test_that_touches_the_process_registry_holds_its_lock`
/// enforces that for this module tree. It is a tokio mutex: an async test
/// holds it across `.await`, and a panicking holder releases it unpoisoned.
/// Production eviction and expiry are unchanged.
#[cfg(test)]
static GLOBAL_REGISTRY_TESTS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Hold [`GLOBAL_REGISTRY_TESTS`] in an async test.
#[cfg(test)]
pub(crate) async fn hold_global_registry() -> tokio::sync::MutexGuard<'static, ()> {
    GLOBAL_REGISTRY_TESTS.lock().await
}

/// Hold [`GLOBAL_REGISTRY_TESTS`] in a synchronous test (never inside a
/// runtime).
#[cfg(test)]
pub(crate) fn hold_global_registry_blocking() -> tokio::sync::MutexGuard<'static, ()> {
    GLOBAL_REGISTRY_TESTS.blocking_lock()
}

/// [`GLOBAL_REGISTRY_TESTS`] without waiting: `None` while another test
/// holds it.
#[cfg(test)]
pub(crate) fn try_hold_global_registry() -> Option<tokio::sync::MutexGuard<'static, ()>> {
    GLOBAL_REGISTRY_TESTS.try_lock().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lane_trace_admits_only_the_exact_two_segment_form() {
        let trace = LaneTrace::parse("lanes/bw-tools/lanes-zellij").unwrap();
        assert_eq!(trace.workspace(), "bw-tools");
        assert_eq!(trace.id(), "lanes-zellij");
        for refused in [
            "lanes/",
            "lanes/ws",
            "lanes/ws/",
            "lanes//id",
            "lanes/ws/id/extra",
            "cc-session/abc",
            "lanes/ws/id with space",
            "Lanes/ws/id",
            "lanes/../x",
            "lanes/./x",
            "lanes/-a/x",
            "lanes/x/.hidden",
        ] {
            assert!(LaneTrace::parse(refused).is_none(), "{refused}");
        }
        let long = format!("lanes/{}/id", "w".repeat(65));
        assert!(LaneTrace::parse(&long).is_none());
        assert!(LaneTrace::parse("lanes/_ws/a.b-c").is_some());
    }

    #[test]
    fn message_ids_are_32_lowercase_hex() {
        let id = MessageId::mint();
        assert_eq!(id.0.len(), 32);
        assert!(id
            .0
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)));
        assert_ne!(id, MessageId::mint());
    }

    /// The process-registry markers, spelled in pieces so this scanner's own
    /// source never matches them.
    const GLOBAL_REGISTRY: &str = concat!("LaneRegistry::", "global()");
    const INBOX_SEED: &str = concat!("se", "ed(");
    const LOCK_HOLD: &str = concat!("hold_", "global_registry");

    /// Each `#[test]` / `#[tokio::test]` function of `source`'s test module
    /// that names the process registry or seeds it (comment lines skipped),
    /// with whether its body holds [`GLOBAL_REGISTRY_TESTS`]. A body ends at
    /// the first closing brace at the function's own indentation (rustfmt
    /// layout).
    fn process_registry_tests(source: &str) -> Vec<(String, bool)> {
        let Some(start) = source.find("#[cfg(test)]\nmod tests") else {
            return Vec::new();
        };
        let lines: Vec<&str> = source[start..].lines().collect();
        let mut found = Vec::new();
        let mut index = 0;
        while index < lines.len() {
            let attribute = lines[index].trim();
            index += 1;
            if attribute != "#[test]" && !attribute.starts_with("#[tokio::test") {
                continue;
            }
            let Some(offset) = lines[index..].iter().position(|line| {
                let line = line.trim_start();
                line.starts_with("fn ") || line.starts_with("async fn ")
            }) else {
                break;
            };
            let head = lines[index + offset];
            let indent = head.len() - head.trim_start().len();
            let name = head
                .split("fn ")
                .nth(1)
                .and_then(|rest| rest.split('(').next())
                .unwrap_or_default()
                .to_owned();
            let close = format!("{}}}", " ".repeat(indent));
            let body_end = lines[index + offset..]
                .iter()
                .position(|line| *line == close)
                .map_or(lines.len(), |end| index + offset + end + 1);
            let body: Vec<&str> = lines[index + offset..body_end]
                .iter()
                .copied()
                .filter(|line| !line.trim_start().starts_with("//"))
                .collect();
            let body = body.join("\n");
            if body.contains(GLOBAL_REGISTRY) || body.contains(INBOX_SEED) {
                found.push((name, body.contains(LOCK_HOLD)));
            }
            index = body_end;
        }
        found
    }

    /// BEY-7361: every lib test of this module tree that names
    /// `LaneRegistry::global()` or seeds it (`inbox::tests::seed`) holds
    /// [`GLOBAL_REGISTRY_TESTS`]. No lib test outside `lane_bus` touches the
    /// process registry (the serve-path observation is driven only by the
    /// integration binaries, which are separate processes). Prove the
    /// detector: a planted writer without the lock is reported, the same
    /// writer holding it is not.
    #[test]
    fn every_lib_test_that_touches_the_process_registry_holds_its_lock() {
        let sources = [
            ("auth.rs", include_str!("auth.rs")),
            ("delivery.rs", include_str!("delivery.rs")),
            ("http.rs", include_str!("http.rs")),
            ("identity.rs", include_str!("identity.rs")),
            ("inbox.rs", include_str!("inbox.rs")),
            ("lookup.rs", include_str!("lookup.rs")),
            ("mod.rs", include_str!("mod.rs")),
            ("refusals.rs", include_str!("refusals.rs")),
            ("registry.rs", include_str!("registry.rs")),
            ("roles.rs", include_str!("roles.rs")),
        ];
        let mut guarded = 0;
        for (file, source) in sources {
            for (test, holds) in process_registry_tests(source) {
                assert!(
                    holds,
                    "{file}: `{test}` touches the process-wide lane registry without holding \
                     `GLOBAL_REGISTRY_TESTS` (take `hold_global_registry` first)"
                );
                guarded += 1;
            }
        }
        // The route, sender-rule, delivery, inbox and spoof fixtures plus
        // the isolation detector: an empty scan cannot pass.
        assert!(guarded >= 15, "only {guarded} process-registry tests found");

        let planted = |holds: &str| {
            format!(
                "#[cfg(test)]\nmod tests {{\n    #[test]\n    fn planted() {{\n{holds}        \
                 {GLOBAL_REGISTRY}.observe(observation);\n    }}\n\n    #[tokio::test]\n    \
                 async fn planted_seeder() {{\n{holds}        {INBOX_SEED}\"lanes/p/q\", \
                 \"claude\", NOW);\n    }}\n}}\n"
            )
        };
        assert_eq!(
            process_registry_tests(&planted("")),
            vec![
                ("planted".to_owned(), false),
                ("planted_seeder".to_owned(), false)
            ]
        );
        let held = format!("        let _registry = crate::lane_bus::{LOCK_HOLD}_blocking();\n");
        assert_eq!(
            process_registry_tests(&planted(&held)),
            vec![
                ("planted".to_owned(), true),
                ("planted_seeder".to_owned(), true)
            ]
        );
    }
}
