//! Lane-bus idempotent message custody and outcome lookup (lanes2 Round 1
//! D2; Lanes–Throttle integration INT-07, TI §6; QI-05/QI-06; Linear
//! BEY-6988).
//!
//! `PUT /v1/lanes/message-operations/<operation id>` with the body
//! `{to, from, text, ttl_s?, payload_digest}` is the idempotent create. The
//! inbox commits the message row AND the `(scope, operation id) -> message
//! id` custody record in ONE engine transaction (`inbox::EngineInbox`), so:
//!
//! * an identical retry (a lost `202`, a Lanes host restart, a client
//!   timeout) returns the ORIGINAL message id and receipt — never a second
//!   message;
//! * the same operation id with a different payload is the typed conflict
//!   `409 lane_operation_conflict`;
//! * an operation id issued outside the retry horizon is refused
//!   `410 lane_operation_expired` before any store work and can never start
//!   new work;
//! * `GET /v1/lanes/message-operations/<operation id>?from=<sender trace>`
//!   recovers the owner's result after a lost response, authenticated as
//!   strictly as creation: the same principal, and the caller must be able
//!   to act as the sender lane (`auth::act_as`) — checked BEFORE the store
//!   is read, so a lane the caller cannot act for answers the create's own
//!   refusal whether or not an operation exists (QI-13: no existence
//!   oracle).
//!
//! **Why a route of its own (rollback safety).** The published W15 daemons
//! (v0.6.56, v0.6.57) serve `POST /v1/lanes/messages` with a body that
//! silently ignores unknown fields: an operation id sent there would be
//! dropped and every retry would mint a new message. They do not serve this
//! route at all, so an older or rolled-back daemon answers a create here with
//! a 404/405 and never mints. For the same reason the new `POST` REFUSES a
//! body naming `operation_id` or `payload_digest` (`400
//! lane_operation_invalid`) instead of ignoring it. A `202` without a
//! `receipt` object means no custody was taken.
//!
//! The W15 `POST /v1/lanes/messages` keeps its meaning (compatibility): every
//! attempt mints a new message id, so such a send is NOT recoverable — a lost
//! response cannot be told apart from a lost request. A create whose
//! response was lost is UNKNOWN until the lookup (or an identical retry)
//! resolves it; a timeout is never permission to mint a new operation id.
//!
//! **Replay before routing.** Authentication (a managed client token, never
//! `server.remote_key`) and the per-lane authority over `from`
//! (`auth::act_as`, the same check the lookup applies) run first. The
//! CHANGEABLE routing rules — the role projection's fail-closed rule, the
//! coordinator rule, the recipient-seen rule — are carried as a deferred
//! refusal and applied by the store only when no custody record exists for
//! the key: a committed operation answers its original `202` (or the
//! conflict) even after a role revision, a projection expiry or a registry
//! reset changed the routing answer, exactly as the lookup would.
//!
//! **Frozen together (TI §6).**
//!
//! * *Namespace.* An operation id is a UUIDv7 (RFC 9562) in canonical
//!   lowercase hyphenated form ([`OperationId`]); its 48-bit Unix-millisecond
//!   timestamp is the operation's issue time, so the epoch travels inside the
//!   id and cannot be re-declared by a retry. The scope is the authenticated
//!   principal, the operation kind and the acting (sender) lane
//!   ([`OperationScope`], `<pool>@<install authority>|lane-message.create|
//!   <from trace>`; RT §6.2), so one lane of a principal can neither replay,
//!   conflict with nor look up another lane's operation: the create and the
//!   lookup both prove `act_as` over the scope's lane before the store.
//! * *Contract fixture.* The canonical form, the id grammar, the horizon,
//!   skew and retention values and the receipt field set are exported as
//!   `docs/contracts/lanes2/lane-message-create.v1.json`; the unit test reads
//!   that file, so the code and the fixture cannot drift (Z3's
//!   `lanes-protocol` adopts it at I1, BEY-6988).
//! * *Canonicalisation.* [`canonical_lane_message`]: a versioned,
//!   length-prefixed byte form of `from`, `to`, the effective `ttl_s` (3,600
//!   when omitted) and the exact UTF-8 text; the digest is
//!   `sha256:<64 lowercase hex>` ([`PayloadDigest`]). The caller sends its
//!   digest and the bus refuses a body whose canonical digest differs
//!   (`400 lane_operation_invalid`), so both sides provably agree.
//! * *Retry horizon.* [`OPERATION_RETRY_HORIZON_MS`] (24 h) from the issue
//!   time; an id more than [`OPERATION_MAX_FUTURE_SKEW_MS`] in the future is
//!   invalid.
//! * *Receipt retention.* The detailed receipt (sender, recipient, expiry)
//!   lives for the retry horizon; then the maintenance step turns it into a
//!   tombstone (sender, message id, digest and source revision only).
//! * *Tombstone retention.* [`OPERATION_TOMBSTONE_RETENTION_MS`] (7 d) from
//!   the issue time, then pruned. At the custody bound
//!   ([`OPERATION_MAX_ROWS`]) a create evicts the oldest tombstones; a
//!   receipt inside its retry horizon is NEVER evicted — with none to evict
//!   the create is refused (`409 lane_inbox_full`), fail-closed.
//! * *Shares (defect class 6).* One sender lane holds at most
//!   [`OPERATION_MAX_PER_SENDER`] receipts and one principal (all its lanes,
//!   [`OperationScope::share`]) at most [`OPERATION_MAX_PER_SCOPE`], checked before the global bound in the
//!   same transaction, so neither can exhaust the table for the others. The
//!   bound also caps the SUSTAINED idempotent create rate: 50,000 receipts
//!   per 24 h horizon is about 34.7 creates per minute per daemon (one lane
//!   about 2.2 per minute); above it creates refuse until receipts age into
//!   tombstones. The M0 message-rate manifest must size it (open item).
//! * *Expiry refusal.* Anti-replay is complete at every age: inside the
//!   retry horizon the receipt row answers every create (replay or
//!   conflict); outside it the id's own timestamp refuses the create, with or
//!   without a retained row. So an expired detailed receipt never lets the
//!   original id become a new operation.
//! * *Durability (D08, RT §6.1/X05).* The custody commit runs with
//!   `PRAGMA synchronous = FULL` (the engine connection otherwise keeps
//!   `NORMAL`, restored after the commit), and the commit refuses unless it
//!   reads FULL inside its own transaction, so a `202` with `certainty:
//!   "definite"` is never answered from a commit a power loss could undo.
//!
//! **Custody owner per deployment mode (TI §6, plan decision 9).** Selected
//! once at boot ([`select_custody_owner`], [`CustodyOwner::for_identity`]):
//! the classic daemon's owner is its state engine (`lane_messages` +
//! `lane_message_operations`); the RC/platform owner is `lanes.messages`
//! on the `throttle-rc server` (lane E1, `/api/v1/lanes/messages`), so an
//! RC daemon (the RC agent) takes NO lane-message custody at all: its
//! idempotent creates and lookups AND its W15 message routes (`POST`/`GET
//! /v1/lanes/messages`, the ack; [`w15_owner_refusal`]) answer `503
//! lane_operation_owner_unavailable`, so two accepting owners can never
//! coexist in one deployment. No relay owns final delivery. The receipt
//! names the owner.
//!
//! **Activation (INT-11).** The custody commit fsyncs the engine WAL
//! (`synchronous = FULL`) while it holds the engine store mutex, the same
//! mutex synchronous provider-observation ingest takes on the serve path.
//! Until that cost is qualified against a store-lock budget (lane D6's
//! wait/hold instrumentation, QI-09), classic custody is OFF by default:
//! `[server] lane_message_custody = true` activates it
//! ([`CustodyOwner::StateEngineInactive`] otherwise, `503
//! lane_operation_owner_unavailable`), so no default daemon pays the fsync
//! under the actuator's mutex. `tests/lane_bus_custody.rs` records the
//! measured wait and hold for the qualification.
//!
//! Clock rule (A11): only the HTTP handlers sample the clock.

use axum::response::{IntoResponse as _, Response};
use sha2::{Digest as _, Sha256};

use std::sync::OnceLock;

use super::auth::Principal;
use super::registry::LaneRegistry;
use super::{refuse, LaneBusCaller, LaneMessageStore, LaneTrace, MessageId, RefusalSite};

pub const OPERATION_INVALID: RefusalSite = RefusalSite {
    status: 400,
    code: "lane_operation_invalid",
    file: "src/lane_bus/lookup.rs",
};
pub const OPERATION_UNKNOWN: RefusalSite = RefusalSite {
    status: 404,
    code: "lane_operation_unknown",
    file: "src/lane_bus/lookup.rs",
};
pub const OPERATION_CONFLICT: RefusalSite = RefusalSite {
    status: 409,
    code: "lane_operation_conflict",
    file: "src/lane_bus/lookup.rs",
};
pub const OPERATION_EXPIRED: RefusalSite = RefusalSite {
    status: 410,
    code: "lane_operation_expired",
    file: "src/lane_bus/lookup.rs",
};
pub const OPERATION_OWNER_UNAVAILABLE: RefusalSite = RefusalSite {
    status: 503,
    code: "lane_operation_owner_unavailable",
    file: "src/lane_bus/lookup.rs",
};

/// Every (status, code) the custody half answers, registered with the
/// lane-bus refusal gate (`src/lane_bus/refusals.rs`) AND the root refusal
/// registry (`src/refusal_taxonomy.rs` `REGISTERED_LANE_BUS_REFUSALS`).
pub const REFUSALS: &[RefusalSite] = &[
    OPERATION_INVALID,
    OPERATION_UNKNOWN,
    OPERATION_CONFLICT,
    OPERATION_EXPIRED,
    OPERATION_OWNER_UNAVAILABLE,
];

/// The operation kind of a lane-message create (half of the scope).
pub const LANE_MESSAGE_CREATE: &str = "lane-message.create";
/// The first line of the canonical byte form (kind and canonical version).
pub const CANONICAL_LANE_MESSAGE_V1: &[u8] = b"lane-message.create/v1\n";
/// How long after its issue time an operation id is honoured by a create.
pub const OPERATION_RETRY_HORIZON_MS: u64 = 86_400_000;
/// How far in the future an operation id's issue time may be.
pub const OPERATION_MAX_FUTURE_SKEW_MS: u64 = 300_000;
/// How long after its issue time a tombstone is kept for lookup.
pub const OPERATION_TOMBSTONE_RETENTION_MS: u64 = 7 * 86_400_000;
/// Custody records per daemon (receipts plus tombstones).
pub const OPERATION_MAX_ROWS: usize = super::INBOX_MAX_ROWS;
/// Receipts (inside their retry horizon) one sender lane trace may hold: a
/// sixteenth of the table, the W15 inbox's per-sender proportion.
pub const OPERATION_MAX_PER_SENDER: usize = OPERATION_MAX_ROWS / 16;
/// Receipts one principal (custody scope) may hold: half the table, so one
/// principal never exhausts it for every other principal.
pub const OPERATION_MAX_PER_SCOPE: usize = OPERATION_MAX_ROWS / 2;
/// Records one maintenance page turns into tombstones, and tombstones one
/// page prunes.
pub const OPERATION_PAGE: usize = super::INBOX_EXPIRE_PAGE;
/// Tombstones one create may evict at the custody bound.
pub const OPERATION_EVICT_PAGE: usize = 64;
/// The idempotent create (`PUT`) and outcome lookup (`GET`) route; the
/// operation id follows it.
pub const LOOKUP_ROUTE_PREFIX: &str = "/v1/lanes/message-operations/";

const _: () = assert!(OPERATION_RETRY_HORIZON_MS < OPERATION_TOMBSTONE_RETENTION_MS);
const _: () = assert!(OPERATION_MAX_PER_SENDER < OPERATION_MAX_PER_SCOPE);
const _: () = assert!(OPERATION_MAX_PER_SCOPE < OPERATION_MAX_ROWS);

/// Which store owns idempotent message custody in this deployment mode
/// (TI §6, plan decision 9). Exactly one per process, selected at boot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CustodyOwner {
    /// The classic daemon with `[server] lane_message_custody = true`: this
    /// daemon's state engine.
    StateEngine,
    /// The classic daemon with custody NOT activated (the default until the
    /// INT-11 store-lock budget is qualified): the state engine is still the
    /// deployment's ONE owner, but it takes no idempotent custody (`503
    /// lane_operation_owner_unavailable`), so the custody commit's WAL fsync
    /// never runs under the engine store mutex on a default daemon.
    StateEngineInactive,
    /// RC/platform: `lanes.messages` (lane E1). Until E1 activates it, this
    /// daemon takes no idempotent custody (`503
    /// lane_operation_owner_unavailable`), so no second owner can exist.
    Platform,
}

impl CustodyOwner {
    /// The owner of a daemon composed for `identity`: the production
    /// (classic) identity owns custody in its state engine — active only
    /// with `custody_activated` (`[server] lane_message_custody`); every
    /// other composition (the RC agent) defers to the platform owner,
    /// whatever the key says.
    pub fn for_identity(
        identity: &throttle_base::product::ProductIdentity,
        custody_activated: bool,
    ) -> Self {
        match (
            *identity == throttle_base::product::PRODUCTION_IDENTITY,
            custody_activated,
        ) {
            (true, true) => CustodyOwner::StateEngine,
            (true, false) => CustodyOwner::StateEngineInactive,
            (false, _) => CustodyOwner::Platform,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            CustodyOwner::StateEngine => "state-engine",
            CustodyOwner::StateEngineInactive => "state-engine-inactive",
            CustodyOwner::Platform => "platform",
        }
    }
}

static CUSTODY_OWNER: OnceLock<CustodyOwner> = OnceLock::new();

/// Select this process's custody owner (boot, once). A second selection of
/// a DIFFERENT owner is refused (`Err` with the owner already selected), so
/// one process can never serve two owners.
pub fn select_custody_owner(owner: CustodyOwner) -> Result<(), CustodyOwner> {
    let selected = *CUSTODY_OWNER.get_or_init(|| owner);
    if selected == owner {
        Ok(())
    } else {
        Err(selected)
    }
}

/// This process's custody owner, `None` before boot selected one.
pub fn custody_owner() -> Option<CustodyOwner> {
    CUSTODY_OWNER.get().copied()
}

/// The refusal of an idempotent create or lookup on a process whose custody
/// owner is not this daemon's state engine (fail-closed: unselected too).
pub(crate) fn owner_refusal(owner: Option<CustodyOwner>) -> Option<Response> {
    match owner {
        Some(CustodyOwner::StateEngine) => None,
        Some(CustodyOwner::StateEngineInactive) => Some(refuse(
            OPERATION_OWNER_UNAVAILABLE,
            "idempotent message custody is not activated on this daemon: `[server] \
             lane_message_custody = true` activates it once its store-lock cost is qualified \
             (INT-11); this daemon takes no idempotent custody",
        )),
        Some(CustodyOwner::Platform) => Some(platform_owns_custody()),
        None => Some(refuse(
            OPERATION_OWNER_UNAVAILABLE,
            "no message custody owner is selected for this daemon",
        )),
    }
}

/// The refusal every lane-message route of an RC daemon answers: custody
/// belongs to the platform's `lanes.messages` (lane E1).
fn platform_owns_custody() -> Response {
    refuse(
        OPERATION_OWNER_UNAVAILABLE,
        "this deployment's message custody owner is the platform (lanes.messages): send, \
         read and acknowledge lane messages at /api/v1/lanes/messages on the throttle-rc \
         server; this daemon takes no lane-message custody",
    )
}

/// The refusal of a W15 message route (`POST`/`GET /v1/lanes/messages`,
/// `POST /v1/lanes/messages/<id>/ack`) on a process whose custody owner is
/// the PLATFORM (lanes2 E1, TI §6 INT-07, QI-06): the RC agent opens an
/// `EngineInbox` on its engine host like every engine-hosting boot, and
/// without this fence its W15 `POST` would keep committing messages (a fresh
/// id per attempt) beside the platform's `lanes.messages` — two accepting
/// custody owners in one deployment mode. With it the RC agent's inbox
/// accepts, serves and acknowledges nothing; the platform is the one owner.
///
/// The classic owner (`StateEngine`) serves the W15 routes unchanged. An
/// UNSELECTED owner (`None`) also passes: every `edge_runtime::serve` boot
/// selects its owner before any listener binds, so `None` is only a
/// composition that never booted (a router built in a test), and the W15
/// routes take no idempotent custody to protect (the idempotent create and
/// lookup stay fail-closed on `None`, `owner_refusal`).
pub fn w15_owner_refusal(owner: Option<CustodyOwner>) -> Option<Response> {
    match owner {
        Some(CustodyOwner::Platform) => Some(platform_owns_custody()),
        Some(CustodyOwner::StateEngine) | Some(CustodyOwner::StateEngineInactive) | None => None,
    }
}

/// The source revision a receipt names: the package version and build
/// commit of the daemon that COMMITTED the operation (stored with the
/// record, so a replay after an upgrade still names the committing build).
pub fn source_revision() -> String {
    format!(
        "throttle/{}+{}",
        env!("CARGO_PKG_VERSION"),
        crate::provenance::BUILD_COMMIT
    )
}

/// A caller operation id: a UUIDv7 (RFC 9562), canonical lowercase
/// hyphenated form only (one spelling per id, so no case alias can become a
/// second operation). Its first 48 bits are the issue time in Unix ms.
///
/// The type is `hv_contracts::ident::OperationId`, the one definition of an
/// operation id (AR-3, BEY-7629), re-exported here; it accepts exactly this
/// grammar and its canonical text is what the store keeps. The bus's
/// constructors and its retry-horizon checks are [`OperationIdExt`].
pub use hv_contracts::ident::OperationId;

/// The lane bus's constructors and horizon checks of an [`OperationId`].
/// Bring the trait into scope to call `OperationId::parse`,
/// `OperationId::compose` and the horizon methods.
pub trait OperationIdExt: Sized {
    /// The id `raw` spells, or `None` unless it is the canonical lowercase
    /// hyphenated form of a UUIDv7 of the RFC 9562 variant.
    fn parse(raw: &str) -> Option<Self>;

    /// A UUIDv7 with the given issue time and entropy (callers mint their
    /// own ids; this is the conformance and test constructor): the low 48
    /// bits of `issued_ms`, then bits 64 to 75 of `entropy` as `rand_a` and
    /// its low 62 bits as `rand_b`.
    fn compose(issued_ms: u64, entropy: u128) -> Self;

    /// The last instant a create with this id is honoured.
    fn retry_until_ms(&self) -> u64;

    fn within_retry_horizon(&self, now_ms: u64) -> bool;

    fn issued_in_the_future(&self, now_ms: u64) -> bool;
}

impl OperationIdExt for OperationId {
    fn parse(raw: &str) -> Option<Self> {
        OperationId::new(raw).ok()
    }

    fn compose(issued_ms: u64, entropy: u128) -> Self {
        let rand_a = ((entropy >> 64) as u16) & 0x0FFF;
        let rand_b = (entropy as u64) & 0x3FFF_FFFF_FFFF_FFFF;
        OperationId::from_fields(issued_ms, rand_a, rand_b)
    }

    fn retry_until_ms(&self) -> u64 {
        self.issued_ms().saturating_add(OPERATION_RETRY_HORIZON_MS)
    }

    fn within_retry_horizon(&self, now_ms: u64) -> bool {
        now_ms <= self.retry_until_ms()
    }

    fn issued_in_the_future(&self, now_ms: u64) -> bool {
        self.issued_ms() > now_ms.saturating_add(OPERATION_MAX_FUTURE_SKEW_MS)
    }
}

/// `sha256:<64 lowercase hex>` over [`canonical_lane_message`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PayloadDigest(String);

/// The digest algorithm prefix of a [`PayloadDigest`].
pub const PAYLOAD_DIGEST_PREFIX: &str = "sha256:";

impl PayloadDigest {
    pub fn parse(raw: &str) -> Option<Self> {
        let hex = raw.strip_prefix(PAYLOAD_DIGEST_PREFIX)?;
        (hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
        .then(|| Self(raw.to_owned()))
    }

    /// The digest of one lane-message create (`ttl_s` is the EFFECTIVE TTL:
    /// 3,600 when the body omitted it).
    pub fn of_lane_message(from: &LaneTrace, to: &LaneTrace, ttl_s: u64, text: &str) -> Self {
        let hex = hex::encode(Sha256::digest(canonical_lane_message(
            from, to, ttl_s, text,
        )));
        Self(format!("sha256:{hex}"))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The canonical byte form of a lane-message create, version 1:
///
/// ```text
/// lane-message.create/v1\n
/// <byte length of from>:<from>\n
/// <byte length of to>:<to>\n
/// <ttl_s in decimal>\n
/// <byte length of text>:<text>\n
/// ```
///
/// Lengths are decimal byte counts of the exact UTF-8 (no normalisation, no
/// trimming), so no field can absorb a delimiter of another.
pub fn canonical_lane_message(from: &LaneTrace, to: &LaneTrace, ttl_s: u64, text: &str) -> Vec<u8> {
    fn field(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(bytes.len().to_string().as_bytes());
        out.push(b':');
        out.extend_from_slice(bytes);
        out.push(b'\n');
    }
    let mut out = Vec::with_capacity(
        CANONICAL_LANE_MESSAGE_V1.len() + from.as_str().len() + to.as_str().len() + text.len() + 48,
    );
    out.extend_from_slice(CANONICAL_LANE_MESSAGE_V1);
    field(&mut out, from.as_str().as_bytes());
    field(&mut out, to.as_str().as_bytes());
    out.extend_from_slice(ttl_s.to_string().as_bytes());
    out.push(b'\n');
    field(&mut out, text.as_bytes());
    out
}

/// The custody scope: the authenticated principal, the operation kind and
/// the acting (sender) lane — `<principal>|lane-message.create|<from>` (RT
/// §6.2: principal, operation kind and target). One lane of a principal can
/// neither replay, conflict with nor look up another lane's operation, so a
/// lane the caller cannot act for has no observable custody state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationScope {
    key: String,
    /// Byte length of the principal-and-kind prefix ([`Self::share`]).
    share: usize,
}

impl OperationScope {
    pub fn lane_message_create(principal: &Principal, from: &LaneTrace) -> Self {
        let share = format!("{}|{LANE_MESSAGE_CREATE}", principal.as_str());
        let len = share.len();
        Self {
            key: format!("{share}|{}", from.as_str()),
            share: len,
        }
    }

    /// The stored key (`lane_message_operations.scope`).
    pub fn as_str(&self) -> &str {
        &self.key
    }

    /// The principal's custody share key (principal plus kind, every lane
    /// of the principal): the per-principal receipt share.
    pub fn share(&self) -> &str {
        self.key.get(..self.share).unwrap_or(&self.key)
    }
}

/// The principal share key of a stored `(scope, from_trace)` row: the scope
/// without its `|<from>` suffix (the open-time share rebuild and the
/// maintenance step, which read rows, not an [`OperationScope`]).
pub fn scope_share<'a>(scope: &'a str, from: &str) -> &'a str {
    scope
        .strip_suffix(from)
        .and_then(|rest| rest.strip_suffix('|'))
        .unwrap_or(scope)
}

/// One idempotent create, as the store needs it.
pub struct OperationRequest<'a> {
    pub scope: &'a OperationScope,
    pub id: &'a OperationId,
    pub digest: &'a PayloadDigest,
    /// Whether the CHANGEABLE routing rules (role projection, coordinator
    /// route, recipient seen) admit NEW work for this create. `false`: only
    /// an existing custody record answers (replay, conflict, expired); with
    /// none the store answers [`OperationOutcome::Refused`] and writes
    /// nothing, and the route returns the deferred routing refusal.
    pub admits_new_work: bool,
}

/// One custody record (`lane_message_operations`). A tombstone keeps the
/// sender, the message id, the digest and the source revision; its
/// recipient and expiry are gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OperationRecord {
    pub operation_id: String,
    pub payload_digest: String,
    pub message_id: MessageId,
    pub from: String,
    pub to: Option<String>,
    pub issued_ms: u64,
    pub committed_ms: u64,
    pub expires_ms: Option<u64>,
    /// [`source_revision`] of the daemon that committed the record.
    pub source_revision: String,
    pub tombstone: bool,
}

/// What an idempotent create did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OperationOutcome {
    /// This call committed the message and its custody record.
    Committed(OperationRecord),
    /// An earlier call committed this exact payload: its original result.
    Replayed(OperationRecord),
    /// The id was used with a different payload.
    Conflict,
    /// The id's record is a tombstone: outside the retry horizon.
    Expired,
    /// No record exists and the routing rules refused new work
    /// ([`OperationRequest::admits_new_work`] was `false`): nothing written.
    Refused,
}

/// The outcome of a create whose `(scope, id)` already holds `existing`.
pub fn outcome_for(existing: OperationRecord, digest: &PayloadDigest) -> OperationOutcome {
    if existing.tombstone {
        OperationOutcome::Expired
    } else if existing.payload_digest == digest.as_str() {
        OperationOutcome::Replayed(existing)
    } else {
        OperationOutcome::Conflict
    }
}

/// The recovery lookup of one operation: its route with the sender lane the
/// lookup proves `act_as` over (lane traces are query-safe: `[A-Za-z0-9_.-/]`).
pub fn lookup_route(operation_id: &str, from: &str) -> String {
    format!("{LOOKUP_ROUTE_PREFIX}{operation_id}?from={from}")
}

/// The OwnerOperationReceipt (TI §3) of one custody record: the field set
/// lanes-protocol's `OwnerOperationReceipt` decodes strictly (lanes2 final
/// contract decision FC-D9), pinned with the answer envelopes below to
/// `docs/contracts/lanes2/fixtures/owner-operation-receipt.v1.golden.json`.
pub fn receipt_json(record: &OperationRecord, owner: &str) -> serde_json::Value {
    serde_json::json!({
        "operation_id": record.operation_id,
        "operation_kind": LANE_MESSAGE_CREATE,
        "payload_digest": record.payload_digest,
        "owner": owner,
        "owner_operation_ref": record.message_id,
        "custody": "committed",
        "certainty": "definite",
        "retained": if record.tombstone { "tombstone" } else { "receipt" },
        "source_revision": record.source_revision,
        "committed_at": record.committed_ms,
        "retry_until": record.issued_ms.saturating_add(OPERATION_RETRY_HORIZON_MS),
        "lookup": lookup_route(&record.operation_id, &record.from),
    })
}

/// The create answer of one custody record (`{v, id, state: "queued",
/// expires_at, receipt}` with `receipt.replayed`): lanes-protocol's
/// `OwnerCreateAnswer`.
pub fn create_answer_json(
    record: &OperationRecord,
    owner: &str,
    replayed: bool,
) -> serde_json::Value {
    let mut receipt = receipt_json(record, owner);
    receipt["replayed"] = replayed.into();
    serde_json::json!({
        "v": 1,
        "id": record.message_id,
        "state": "queued",
        "expires_at": record.expires_ms,
        "receipt": receipt,
    })
}

/// The lookup answer of one custody record (`{v, id, expires_at,
/// receipt}`; a tombstone's `expires_at` is null): lanes-protocol's
/// `OwnerLookupAnswer`.
pub fn lookup_answer_json(record: &OperationRecord, owner: &str) -> serde_json::Value {
    serde_json::json!({
        "v": 1,
        "id": record.message_id,
        "expires_at": record.expires_ms,
        "receipt": receipt_json(record, owner),
    })
}

/// The owner identity a receipt names: this install's lane bus and its
/// custody owner (only the state-engine owner ever writes a receipt here;
/// [`owner_refusal`] keeps every other mode out).
fn owner_of(caller: &LaneBusCaller) -> String {
    format!(
        "lane-bus/{}@{}",
        CustodyOwner::StateEngine.as_str(),
        caller.install_authority
    )
}

fn expired_refusal(id: &OperationId) -> Response {
    refuse(
        OPERATION_EXPIRED,
        format!(
            "operation id {} was issued more than {} h ago, outside the retry horizon: it can \
             never start new work; GET {LOOKUP_ROUTE_PREFIX}{}?from=<sender> reads a retained \
             outcome",
            id.as_str(),
            OPERATION_RETRY_HORIZON_MS / 3_600_000,
            id.as_str()
        ),
    )
}

/// An admitted operation of a POST: the custody scope, the id, the digest
/// the bus computed (equal to the one the caller sent) and the receipt owner.
pub(crate) struct AdmittedOperation {
    pub(crate) scope: OperationScope,
    pub(crate) id: OperationId,
    pub(crate) digest: PayloadDigest,
    pub(crate) owner: String,
}

impl AdmittedOperation {
    pub(crate) fn request(&self, admits_new_work: bool) -> OperationRequest<'_> {
        OperationRequest {
            scope: &self.scope,
            id: &self.id,
            digest: &self.digest,
            admits_new_work,
        }
    }
}

/// The refusal of a W15 `POST /v1/lanes/messages` body that names
/// `operation_id` or `payload_digest`: the idempotent create has its own
/// route, and a silently ignored operation id would mint on every retry.
pub(crate) fn misrouted_operation() -> Response {
    refuse(
        OPERATION_INVALID,
        format!(
            "POST /v1/lanes/messages takes no `operation_id`/`payload_digest`: an idempotent \
             create is PUT {LOOKUP_ROUTE_PREFIX}<operation id> with \
             {{to, from, text, ttl_s?, payload_digest}}"
        ),
    )
}

/// The store-free custody admission of an idempotent create: the id (from
/// the route) and the digest (from the body) must be well-formed, the id
/// inside its retry horizon and not from the future, and the sent digest
/// equal to the canonical one (`computed`).
// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn admit_operation(
    caller: &LaneBusCaller,
    from: &LaneTrace,
    raw_id: &str,
    payload_digest: Option<&str>,
    computed: impl FnOnce() -> PayloadDigest,
    now_ms: u64,
) -> Result<AdmittedOperation, Response> {
    let Some(raw_digest) = payload_digest else {
        return Err(refuse(
            OPERATION_INVALID,
            "an idempotent create carries `payload_digest` (sha256 over the canonical v1 form)",
        ));
    };
    let Some(id) = OperationId::parse(raw_id) else {
        return Err(refuse(
            OPERATION_INVALID,
            "`operation_id` must be a UUIDv7 (RFC 9562) in lowercase hyphenated form",
        ));
    };
    let Some(sent) = PayloadDigest::parse(raw_digest) else {
        return Err(refuse(
            OPERATION_INVALID,
            "`payload_digest` must be sha256:<64 lowercase hex> over the canonical v1 form",
        ));
    };
    let Some(principal) = Principal::of(caller) else {
        return Err(refuse(
            OPERATION_INVALID,
            "an operation id is owned by a managed client token, never server.remote_key",
        ));
    };
    if id.issued_in_the_future(now_ms) {
        return Err(refuse(
            OPERATION_INVALID,
            format!(
                "`operation_id` was issued more than {} s in the future",
                OPERATION_MAX_FUTURE_SKEW_MS / 1_000
            ),
        ));
    }
    if !id.within_retry_horizon(now_ms) {
        return Err(expired_refusal(&id));
    }
    let digest = computed();
    if digest != sent {
        return Err(refuse(
            OPERATION_INVALID,
            format!(
                "`payload_digest` is not the canonical digest of this body ({})",
                digest.as_str()
            ),
        ));
    }
    Ok(AdmittedOperation {
        scope: OperationScope::lane_message_create(&principal, from),
        id,
        digest,
        owner: owner_of(caller),
    })
}

/// The response to an idempotent create: the original result for a commit
/// or a replay (`202 {v, id, state:"queued", expires_at, receipt}`), the
/// typed conflict, the typed expiry, or — no record and the routing rules
/// refused new work — the deferred routing refusal.
pub(crate) fn operation_response(
    outcome: OperationOutcome,
    owner: &str,
    deferred: Option<Response>,
) -> Response {
    let (record, replayed) = match outcome {
        OperationOutcome::Refused => {
            // Only a create admitted with a deferred refusal can be refused;
            // a missing one is answered retryable, never as new work.
            return deferred
                .unwrap_or_else(|| super::inbox::unavailable_for(&super::InboxError::Unavailable));
        }
        OperationOutcome::Committed(record) => (record, false),
        OperationOutcome::Replayed(record) => (record, true),
        OperationOutcome::Conflict => {
            return refuse(
                OPERATION_CONFLICT,
                "this operation id was already used with a different payload; a changed \
                 message needs a new operation id",
            )
        }
        OperationOutcome::Expired => {
            return refuse(
                OPERATION_EXPIRED,
                "this operation id is outside its retry horizon and can never start new work",
            )
        }
    };
    (
        axum::http::StatusCode::ACCEPTED,
        axum::Json(create_answer_json(&record, owner, replayed)),
    )
        .into_response()
}

/// A lookup that passed every store-free check.
pub(crate) struct AdmittedLookup {
    scope: OperationScope,
    id: OperationId,
    from: LaneTrace,
    owner: String,
    now_ms: u64,
}

/// The store-free half of a lookup, as strict as a create: the role
/// authority's availability, the id, the principal, the sender lane named by
/// `?from=` and the per-lane authority over it (`auth::act_as`, the create's
/// own check and refusal). The authority check runs BEFORE any store read,
/// so a lane the caller cannot act for answers the same bytes whether an
/// operation exists for it or not, at any age (QI-13).
// `Response` is the refusal itself (the `scoped_pool_state` precedent).
#[allow(clippy::result_large_err)]
pub(crate) fn admit_lookup(
    roles: &super::roles::RoleAuthority,
    registry: &LaneRegistry,
    caller: &LaneBusCaller,
    raw_id: &str,
    raw_query: Option<&str>,
    now_ms: u64,
) -> Result<AdmittedLookup, Response> {
    // The per-lane authority over the sender needs the role authority: with
    // a trust anchor and no verified projection it cannot be evaluated
    // (transient 503, retryable).
    if let Some(refusal) = roles.availability_refusal() {
        return Err(refusal);
    }
    let Some(id) = OperationId::parse(raw_id) else {
        return Err(refuse(
            OPERATION_INVALID,
            "the operation id must be a UUIDv7 (RFC 9562) in lowercase hyphenated form",
        ));
    };
    let Some(principal) = Principal::of(caller) else {
        return Err(refuse(
            OPERATION_INVALID,
            "an operation id is owned by a managed client token, never server.remote_key",
        ));
    };
    let mut from = None;
    for (key, value) in url::form_urlencoded::parse(raw_query.unwrap_or_default().as_bytes()) {
        match key.as_ref() {
            "from" if from.is_none() => from = Some(value.into_owned()),
            _ => {
                return Err(refuse(
                    OPERATION_INVALID,
                    "a lookup takes exactly one query parameter: `from`, the sender lane trace",
                ))
            }
        }
    }
    let Some(from) = from.as_deref().and_then(LaneTrace::parse) else {
        return Err(refuse(
            OPERATION_INVALID,
            "a lookup names the operation's sender: ?from=lanes/<ws>/<id> (the custody scope's \
             lane)",
        ));
    };
    if id.issued_in_the_future(now_ms) {
        return Err(refuse(
            OPERATION_INVALID,
            "the operation id was issued in the future",
        ));
    }
    if let Some(refusal) =
        super::inbox::sender_refusal(super::auth::act_as(registry, caller, &from, now_ms))
    {
        return Err(refusal);
    }
    Ok(AdmittedLookup {
        scope: OperationScope::lane_message_create(&principal, &from),
        id,
        from,
        owner: owner_of(caller),
        now_ms,
    })
}

/// The store half of a lookup: one primary-key point read in the caller's
/// own scope (principal, kind and the sender lane `admit_lookup` proved
/// `act_as` over). A record of another principal or another lane is outside
/// the scope and invisible; a stored sender that is not the scope's lane
/// (impossible by construction, defensive) answers exactly like an absent
/// record: `404` inside the retry horizon, `410` outside, the same bytes.
pub(crate) fn lookup_admitted(store: &dyn LaneMessageStore, lookup: &AdmittedLookup) -> Response {
    let record = match store.lookup_operation(&lookup.scope, &lookup.id) {
        Ok(record) => record.filter(|record| record.from == lookup.from.as_str()),
        Err(error) => return super::inbox::unavailable_for(&error),
    };
    match record {
        Some(record) => axum::Json(lookup_answer_json(&record, &lookup.owner)).into_response(),
        None if lookup.id.within_retry_horizon(lookup.now_ms) => refuse(
            OPERATION_UNKNOWN,
            "no operation with this id committed for this client token and sender lane; a \
             create retry with the same operation id and payload is safe",
        ),
        None => expired_refusal(&lookup.id),
    }
}

fn path_refusal() -> Response {
    refuse(
        OPERATION_INVALID,
        "the operation id must be a UUIDv7 (RFC 9562) in lowercase hyphenated form",
    )
}

/// `GET /v1/lanes/message-operations/<operation id>?from=<sender trace>` ->
/// `200 {v, id, expires_at, receipt}`. Same auth layer, store gate and body
/// limit as the message routes.
pub async fn operation_handler(
    axum::Extension(caller): axum::Extension<LaneBusCaller>,
    id: Result<axum::extract::Path<String>, axum::extract::rejection::PathRejection>,
    axum::extract::RawQuery(query): axum::extract::RawQuery,
) -> Response {
    let now_ms = crate::state::now_ms_pub();
    let admitted = match (owner_refusal(custody_owner()), id) {
        (Some(refusal), _) => Err(refusal),
        (None, Ok(axum::extract::Path(id))) => admit_lookup(
            super::roles::authority(),
            LaneRegistry::global(),
            &caller,
            &id,
            query.as_deref(),
            now_ms,
        ),
        (None, Err(_)) => Err(path_refusal()),
    };
    super::inbox::routed(admitted, |store, lookup| lookup_admitted(store, &lookup)).await
}

/// `PUT /v1/lanes/message-operations/<operation id>` with
/// `{to, from, text, ttl_s?, payload_digest}` -> `202 {v, id, state,
/// expires_at, receipt}` (the original result on a replay, `receipt.replayed`
/// true), or a registered refusal. The idempotent create; same auth layer,
/// store gate and body limit as the message routes.
pub async fn create_handler(
    axum::Extension(caller): axum::Extension<LaneBusCaller>,
    id: Result<axum::extract::Path<String>, axum::extract::rejection::PathRejection>,
    body: Result<bytes::Bytes, axum::extract::rejection::BytesRejection>,
) -> Response {
    let now_ms = crate::state::now_ms_pub();
    let admitted = match (owner_refusal(custody_owner()), id) {
        (Some(refusal), _) => Err(refusal),
        (None, Err(_)) => Err(path_refusal()),
        (None, Ok(axum::extract::Path(id))) => match super::inbox::buffered_body(body) {
            Ok(body) => super::inbox::admit_operation_create(
                LaneRegistry::global(),
                super::roles::authority(),
                &caller,
                &id,
                &body,
                now_ms,
            ),
            Err(refusal) => Err(refusal),
        },
    };
    super::inbox::routed(admitted, super::inbox::queue_admitted).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_800_000_000_000;
    const AUTHORITY: &str = "local-install:00112233445566778899aabbccddeeff";

    fn caller(pool: &str) -> LaneBusCaller {
        LaneBusCaller {
            pool: Some(pool.to_owned()),
            install_authority: AUTHORITY.to_owned(),
            via_remote_key: false,
        }
    }

    fn trace(raw: &str) -> LaneTrace {
        LaneTrace::parse(raw).unwrap()
    }

    fn code(response: Response) -> (u16, Option<String>) {
        let status = response.status().as_u16();
        let body = futures_util::FutureExt::now_or_never(axum::body::to_bytes(
            response.into_body(),
            1 << 20,
        ))
        .expect("an in-memory body is ready")
        .expect("body reads");
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        (status, json["error"]["code"].as_str().map(str::to_owned))
    }

    #[test]
    fn operation_ids_are_canonical_uuidv7_carrying_their_issue_time() {
        let id = OperationId::compose(NOW, 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef);
        assert_eq!(id.as_str(), "01a3185c-5000-7def-8123-456789abcdef");
        assert_eq!(id.issued_ms(), NOW);
        assert_eq!(OperationId::parse(id.as_str()), Some(id.clone()));
        // AR-3 (BEY-7629): the id is hv-contracts' one definition, and the
        // bytes the store keeps (`as_str`) and the JSON string a receipt
        // carries are the canonical text, as before the dedupe.
        let home: hv_contracts::ident::OperationId = id.clone();
        assert_eq!(
            home.as_str().as_bytes(),
            b"01a3185c-5000-7def-8123-456789abcdef"
        );
        assert_eq!(
            serde_json::to_string(&id).unwrap(),
            "\"01a3185c-5000-7def-8123-456789abcdef\""
        );
        for refused in [
            "01A3185C-5000-7DEF-8123-456789ABCDEF", // uppercase alias
            "01a3185c-5000-4def-8123-456789abcdef", // version 4
            "01a3185c-5000-7def-c123-456789abcdef", // wrong variant
            "01a3185c50007def8123456789abcdef",     // unhyphenated
            "01a3185c-5000-7def-8123-456789abcde",  // short
            "",
        ] {
            assert_eq!(OperationId::parse(refused), None, "{refused}");
        }
        assert!(id.within_retry_horizon(NOW + OPERATION_RETRY_HORIZON_MS));
        assert!(!id.within_retry_horizon(NOW + OPERATION_RETRY_HORIZON_MS + 1));
        assert!(!id.issued_in_the_future(NOW - OPERATION_MAX_FUTURE_SKEW_MS));
        assert!(id.issued_in_the_future(NOW - OPERATION_MAX_FUTURE_SKEW_MS - 1));
    }

    /// The canonical form is a frozen contract the Lanes client computes too:
    /// this golden vector (computed independently with Python's hashlib over
    /// the documented byte layout) turns red on any drift.
    #[test]
    fn the_canonical_payload_digest_matches_the_golden_vector() {
        let from = trace("lanes/bw-tools/bw-tools--a");
        let to = trace("lanes/bw-tools/bw-tools--b");
        let text = "build is green: \u{e9}";
        assert_eq!(
            canonical_lane_message(&from, &to, 3_600, text),
            b"lane-message.create/v1\n26:lanes/bw-tools/bw-tools--a\n26:lanes/bw-tools/bw-tools--b\n3600\n18:build is green: \xc3\xa9\n"
                .to_vec()
        );
        assert_eq!(
            PayloadDigest::of_lane_message(&from, &to, 3_600, text).as_str(),
            "sha256:373878dacf5ae8e91c79db648c01976787a39fe69e919825a6533ea8149001c6"
        );
        // Every field moves the digest.
        let base = PayloadDigest::of_lane_message(&from, &to, 3_600, text);
        assert_ne!(
            PayloadDigest::of_lane_message(&to, &from, 3_600, text),
            base
        );
        assert_ne!(
            PayloadDigest::of_lane_message(&from, &to, 3_601, text),
            base
        );
        assert_ne!(PayloadDigest::of_lane_message(&from, &to, 3_600, "x"), base);
        assert!(PayloadDigest::parse(base.as_str()).is_some());
        assert!(PayloadDigest::parse("sha256:ABC").is_none());
        assert!(PayloadDigest::parse(&base.as_str().replace("sha256", "sha512")).is_none());
    }

    /// The frozen contract is EXPORTED, not private to this file
    /// (`docs/contracts/lanes2/lane-message-create.v1.json`, TI §3/§6): the
    /// constants, the id grammar, the scope, the receipt field set and every
    /// golden vector (computed independently with Python's hashlib) are read
    /// from the fixture and checked against the code, so neither can drift.
    #[test]
    fn the_exported_contract_fixture_matches_the_code() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/donor/docs/contracts/lanes2/lane-message-create.v1.json");
        let fixture: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert_eq!(fixture["contract"], LANE_MESSAGE_CREATE);
        assert_eq!(fixture["version"], 1);
        assert_eq!(
            fixture["canonical_form"]["prefix"]
                .as_str()
                .unwrap()
                .as_bytes(),
            CANONICAL_LANE_MESSAGE_V1
        );
        assert_eq!(fixture["retry_horizon_ms"], OPERATION_RETRY_HORIZON_MS);
        assert_eq!(fixture["max_future_skew_ms"], OPERATION_MAX_FUTURE_SKEW_MS);
        assert_eq!(
            fixture["tombstone_retention_ms"],
            OPERATION_TOMBSTONE_RETENTION_MS
        );
        assert_eq!(fixture["default_ttl_s"], super::super::INBOX_DEFAULT_TTL_S);
        assert_eq!(fixture["max_ttl_s"], super::super::INBOX_MAX_TTL_S);
        assert_eq!(
            fixture["routes"]["lookup"],
            format!("GET {LOOKUP_ROUTE_PREFIX}<operation_id>?from=<from trace>")
        );
        // The id grammar: the example composes, parses and carries its time.
        let example = &fixture["operation_id"]["example"];
        let entropy = u128::from_str_radix(example["entropy_hex"].as_str().unwrap(), 16).unwrap();
        let id = OperationId::compose(example["issued_ms"].as_u64().unwrap(), entropy);
        assert_eq!(id.as_str(), example["operation_id"]);
        assert_eq!(
            OperationId::parse(example["operation_id"].as_str().unwrap()).map(|id| id.issued_ms()),
            example["issued_ms"].as_u64()
        );
        // The scope shape names the acting lane.
        let principal = Principal::of(&caller("claude")).unwrap();
        let from = trace("lanes/bw-tools/bw-tools--a");
        assert!(fixture["scope"]
            .as_str()
            .unwrap()
            .starts_with("<principal>|lane-message.create|<from trace>"));
        assert_eq!(
            OperationScope::lane_message_create(&principal, &from).as_str(),
            format!(
                "{}|{LANE_MESSAGE_CREATE}|{}",
                principal.as_str(),
                from.as_str()
            )
        );
        // The receipt field set, exactly.
        let record = OperationRecord {
            operation_id: id.as_str().to_owned(),
            payload_digest: format!("sha256:{}", "a".repeat(64)),
            message_id: MessageId("0".repeat(32)),
            from: from.as_str().to_owned(),
            to: Some("lanes/bw-tools/bw-tools--b".into()),
            issued_ms: NOW,
            committed_ms: NOW,
            expires_ms: Some(NOW + 1),
            source_revision: source_revision(),
            tombstone: false,
        };
        let mut fields: Vec<String> = receipt_json(&record, "o")
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        fields.sort();
        let mut frozen: Vec<String> = fixture["receipt_fields"]
            .as_array()
            .unwrap()
            .iter()
            .map(|field| field.as_str().unwrap().to_owned())
            .collect();
        frozen.sort();
        assert_eq!(fields, frozen);
        // The custody refusals both sides test (FC-O1): this module's
        // REFUSALS and the inbox's `409 lane_inbox_full`, each once, with
        // the lanes-protocol class it maps to.
        let mut registered: Vec<(u64, String)> = REFUSALS
            .iter()
            .map(|site| (u64::from(site.status), site.code.to_owned()))
            .collect();
        let inbox_full = super::super::inbox::REFUSALS
            .iter()
            .find(|site| site.code == "lane_inbox_full")
            .expect("the inbox registers lane_inbox_full");
        registered.push((u64::from(inbox_full.status), inbox_full.code.to_owned()));
        registered.sort();
        let mut listed: Vec<(u64, String)> = fixture["refusals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|refusal| {
                assert!(refusal["custody"].is_string(), "{refusal}");
                (
                    refusal["status"].as_u64().unwrap(),
                    refusal["code"].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        listed.sort();
        assert_eq!(listed, registered);
        // Every golden vector: the canonical bytes and the digest.
        let vectors = fixture["vectors"].as_array().unwrap();
        assert!(vectors.len() >= 3);
        for vector in vectors {
            let (from, to) = (
                trace(vector["from"].as_str().unwrap()),
                trace(vector["to"].as_str().unwrap()),
            );
            let ttl_s = vector["ttl_s"].as_u64().unwrap();
            let text = vector["text"].as_str().unwrap();
            assert_eq!(
                hex::encode(canonical_lane_message(&from, &to, ttl_s, text)),
                vector["canonical_hex"],
                "{vector}"
            );
            assert_eq!(
                PayloadDigest::of_lane_message(&from, &to, ttl_s, text).as_str(),
                vector["payload_digest"],
                "{vector}"
            );
        }
    }

    /// FC-D9: the receipt and both answer envelopes this owner emits are the
    /// exported golden's state-engine documents, field for field (the
    /// platform pins its own to the same file), which lanes-protocol decodes
    /// strictly as `OwnerCreateAnswer` and `OwnerLookupAnswer`.
    ///
    /// SABOTAGE ARM: rename one `receipt_json` field => red.
    #[test]
    fn receipt_json_matches_the_exported_golden() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/donor/docs/contracts/lanes2/fixtures/owner-operation-receipt.v1.golden.json");
        let golden: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let inputs = &golden["inputs"];
        let engine = &inputs["state_engine"];
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        let id = OperationId::parse(inputs["operation_id"].as_str().unwrap()).unwrap();
        assert_eq!(Some(id.issued_ms()), inputs["issued_ms"].as_u64());
        let record = OperationRecord {
            operation_id: id.as_str().to_owned(),
            payload_digest: text(&inputs["payload_digest"]),
            message_id: MessageId(text(&engine["message_id"])),
            from: text(&inputs["from"]),
            to: Some(text(&inputs["to"])),
            issued_ms: id.issued_ms(),
            committed_ms: inputs["committed_ms"].as_u64().unwrap(),
            expires_ms: inputs["expires_ms"].as_u64(),
            source_revision: text(&engine["source_revision"]),
            tombstone: false,
        };
        let owner = text(&engine["owner"]);
        let answers = &golden["state_engine"];
        assert_eq!(
            receipt_json(&record, &owner),
            answers["lookup"]["receipt"],
            "receipt_json"
        );
        assert_eq!(
            create_answer_json(&record, &owner, false),
            answers["create"]
        );
        assert_eq!(create_answer_json(&record, &owner, true), answers["replay"]);
        assert_eq!(lookup_answer_json(&record, &owner), answers["lookup"]);
        let tombstone = OperationRecord {
            to: None,
            expires_ms: None,
            tombstone: true,
            ..record
        };
        assert_eq!(
            lookup_answer_json(&tombstone, &owner),
            answers["tombstone_lookup"]
        );
    }

    #[test]
    fn custody_admission_refuses_missing_malformed_future_expired_and_mismatched_ids() {
        let sender = caller("claude");
        let (from, to) = (trace("lanes/t-adm/a"), trace("lanes/t-adm/b"));
        let digest = || PayloadDigest::of_lane_message(&from, &to, 3_600, "hello");
        let id = OperationId::compose(NOW, 1);
        let good = digest();
        let admitted = admit_operation(
            &sender,
            &from,
            id.as_str(),
            Some(good.as_str()),
            digest,
            NOW,
        )
        .ok()
        .unwrap();
        assert_eq!(admitted.id, id);
        // The acting lane is part of the key; the share is the principal's.
        assert_eq!(
            admitted.scope.as_str(),
            format!("claude@{AUTHORITY}|lane-message.create|lanes/t-adm/a")
        );
        assert_eq!(
            admitted.scope.share(),
            format!("claude@{AUTHORITY}|lane-message.create")
        );
        assert_eq!(
            scope_share(admitted.scope.as_str(), from.as_str()),
            admitted.scope.share()
        );
        assert_eq!(admitted.owner, format!("lane-bus/state-engine@{AUTHORITY}"));
        let refusal = |result: Result<AdmittedOperation, Response>| match result {
            Err(response) => code(response),
            Ok(_) => panic!("admitted"),
        };
        let invalid = (400, Some("lane_operation_invalid".to_owned()));
        assert_eq!(
            refusal(admit_operation(
                &sender,
                &from,
                id.as_str(),
                None,
                digest,
                NOW
            )),
            invalid
        );
        assert_eq!(
            refusal(admit_operation(
                &sender,
                &from,
                "not-a-uuid",
                Some(good.as_str()),
                digest,
                NOW
            )),
            invalid
        );
        let future = OperationId::compose(NOW + OPERATION_MAX_FUTURE_SKEW_MS + 1, 2);
        assert_eq!(
            refusal(admit_operation(
                &sender,
                &from,
                future.as_str(),
                Some(good.as_str()),
                digest,
                NOW
            )),
            invalid
        );
        let stale = OperationId::compose(NOW - OPERATION_RETRY_HORIZON_MS - 1, 3);
        assert_eq!(
            refusal(admit_operation(
                &sender,
                &from,
                stale.as_str(),
                Some(good.as_str()),
                digest,
                NOW
            )),
            (410, Some("lane_operation_expired".into()))
        );
        let other = PayloadDigest::of_lane_message(&from, &to, 3_600, "changed");
        assert_eq!(
            refusal(admit_operation(
                &sender,
                &from,
                id.as_str(),
                Some(other.as_str()),
                digest,
                NOW
            )),
            invalid
        );
        let remote = LaneBusCaller {
            pool: None,
            install_authority: AUTHORITY.to_owned(),
            via_remote_key: true,
        };
        assert_eq!(
            refusal(admit_operation(
                &remote,
                &from,
                id.as_str(),
                Some(good.as_str()),
                digest,
                NOW
            )),
            invalid
        );
    }

    /// Rollback safety: the W15 POST never silently drops an operation id
    /// (a v0.6.57 daemon would, and mint per retry); it refuses it, naming
    /// the idempotent route.
    #[test]
    fn a_w15_post_naming_an_operation_id_is_refused_never_ignored() {
        let registry = LaneRegistry::new();
        let roles = super::super::roles::RoleAuthority::new();
        for body in [
            serde_json::json!({"from": "lanes/t/a", "to": "lanes/t/b", "text": "x",
                               "operation_id": OperationId::compose(NOW, 1).as_str()}),
            serde_json::json!({"from": "lanes/t/a", "to": "lanes/t/b", "text": "x",
                               "payload_digest": format!("sha256:{}", "a".repeat(64))}),
        ] {
            let refused = match super::super::inbox::admit_post_with(
                &registry,
                &roles,
                &caller("claude"),
                body.to_string().as_bytes(),
                NOW,
            ) {
                Err(response) => code(response),
                Ok(_) => panic!("an operation id was accepted by the W15 POST"),
            };
            assert_eq!(refused, (400, Some("lane_operation_invalid".into())));
        }
    }

    #[test]
    fn one_custody_owner_per_deployment_mode() {
        use throttle_base::product::{PRODUCTION_IDENTITY, RC_IDENTITY};
        assert_eq!(
            CustodyOwner::for_identity(&PRODUCTION_IDENTITY, true),
            CustodyOwner::StateEngine
        );
        // INT-11: the classic owner takes no custody until activated.
        assert_eq!(
            CustodyOwner::for_identity(&PRODUCTION_IDENTITY, false),
            CustodyOwner::StateEngineInactive
        );
        for activated in [true, false] {
            assert_eq!(
                CustodyOwner::for_identity(&RC_IDENTITY, activated),
                CustodyOwner::Platform
            );
        }
        assert!(owner_refusal(Some(CustodyOwner::StateEngine)).is_none());
        let unavailable = (503, Some("lane_operation_owner_unavailable".to_owned()));
        assert_eq!(
            code(owner_refusal(Some(CustodyOwner::StateEngineInactive)).unwrap()),
            unavailable
        );
        assert_eq!(
            code(owner_refusal(Some(CustodyOwner::Platform)).unwrap()),
            unavailable
        );
        assert_eq!(code(owner_refusal(None).unwrap()), unavailable);
    }

    /// lanes2 E1 (QI-06): the W15 message routes of a process whose owner is
    /// the platform refuse with the same typed 503, so an RC agent's inbox is
    /// never a second accepting owner; the classic owner and an unbooted
    /// composition serve them unchanged. The RC agent's composed proof is
    /// `apps/throttle-rc/src/agent.rs`
    /// `the_rc_agent_is_never_a_second_lane_message_custody_owner`.
    ///
    /// SABOTAGE ARM: answer `None` for `Some(CustodyOwner::Platform)` in
    /// `w15_owner_refusal` ⇒ red here and in the RC agent's proof.
    #[test]
    fn the_w15_routes_refuse_only_when_the_platform_owns_custody() {
        use throttle_base::product::{PRODUCTION_IDENTITY, RC_IDENTITY};
        let unavailable = (503, Some("lane_operation_owner_unavailable".to_owned()));
        for activated in [true, false] {
            assert_eq!(
                code(
                    w15_owner_refusal(Some(CustodyOwner::for_identity(&RC_IDENTITY, activated)))
                        .expect("the RC agent's W15 routes refuse")
                ),
                unavailable
            );
            // lanes2 D2+D3 (INT-11): the classic owner serves the W15 routes
            // whether or not idempotent custody is activated.
            assert!(w15_owner_refusal(Some(CustodyOwner::for_identity(
                &PRODUCTION_IDENTITY,
                activated
            )))
            .is_none());
        }
        assert!(w15_owner_refusal(None).is_none());
    }

    #[test]
    fn a_tombstone_never_replays_and_a_changed_digest_conflicts() {
        let id = OperationId::compose(NOW, 4);
        let digest = PayloadDigest::parse(&format!("sha256:{}", "a".repeat(64))).unwrap();
        let record = OperationRecord {
            operation_id: id.as_str().to_owned(),
            payload_digest: digest.as_str().to_owned(),
            message_id: MessageId("0".repeat(32)),
            from: "lanes/t/a".into(),
            to: Some("lanes/t/b".into()),
            issued_ms: NOW,
            committed_ms: NOW,
            expires_ms: Some(NOW + 1),
            source_revision: source_revision(),
            tombstone: false,
        };
        assert_eq!(
            outcome_for(record.clone(), &digest),
            OperationOutcome::Replayed(record.clone())
        );
        let changed = PayloadDigest::parse(&format!("sha256:{}", "b".repeat(64))).unwrap();
        assert_eq!(
            outcome_for(record.clone(), &changed),
            OperationOutcome::Conflict
        );
        let receipt = receipt_json(&record, "o");
        assert_eq!(receipt["source_revision"], source_revision());
        assert_eq!(
            receipt["lookup"],
            format!("{LOOKUP_ROUTE_PREFIX}{}?from=lanes/t/a", id.as_str())
        );
        assert!(receipt["source_revision"]
            .as_str()
            .unwrap()
            .starts_with("throttle/"));
        let tombstone = OperationRecord {
            tombstone: true,
            ..record
        };
        assert_eq!(outcome_for(tombstone, &digest), OperationOutcome::Expired);
        assert_eq!(
            code(operation_response(OperationOutcome::Conflict, "o", None)),
            (409, Some("lane_operation_conflict".into()))
        );
        assert_eq!(
            code(operation_response(OperationOutcome::Expired, "o", None)),
            (410, Some("lane_operation_expired".into()))
        );
        // A refused create answers its deferred routing refusal verbatim.
        assert_eq!(
            code(operation_response(
                OperationOutcome::Refused,
                "o",
                Some(refuse(OPERATION_UNKNOWN, "deferred"))
            )),
            (404, Some("lane_operation_unknown".into()))
        );
    }

    /// The route-level QI-05 shapes on a real engine inbox, through the
    /// production admission (`admit_operation_create`) and store half
    /// (`queue_admitted`).
    #[cfg(feature = "sqlite")]
    mod engine {
        use std::collections::{BTreeMap, HashMap};
        use std::sync::Arc;

        use super::*;
        use crate::lane_bus::inbox::{admit_operation_create, queue_admitted, EngineInbox};
        use crate::lane_bus::registry::LaneRoles;
        use crate::lane_bus::roles::{
            sign_projection, RoleAuthority, RolesProjectionPayload, RolesTrust, PROJECTION_KIND,
            PROJECTION_VERSION,
        };
        use crate::lane_bus::{Harness, RegistryObservation};
        use crate::state_engine::host::EngineHost;

        const HOUR: u64 = 3_600_000;

        fn json(response: Response) -> (u16, serde_json::Value) {
            let status = response.status().as_u16();
            let body = futures_util::FutureExt::now_or_never(axum::body::to_bytes(
                response.into_body(),
                1 << 20,
            ))
            .unwrap()
            .unwrap();
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        fn observe(registry: &LaneRegistry, raw: &str, pool: &str, now_ms: u64) {
            registry.observe(RegistryObservation {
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

        fn inbox(dir: &std::path::Path, label: &str) -> EngineInbox {
            let host = Arc::new(
                EngineHost::open(dir, HashMap::new(), label.into(), "test".into(), NOW, 0).unwrap(),
            );
            EngineInbox::open(host, NOW).unwrap()
        }

        fn body(from: &str, to: &str, text: &str) -> String {
            let digest = PayloadDigest::of_lane_message(&trace(from), &trace(to), 3_600, text);
            serde_json::json!({
                "from": from, "to": to, "text": text, "payload_digest": digest.as_str(),
            })
            .to_string()
        }

        /// One idempotent create through the production halves.
        fn put(
            inbox: &EngineInbox,
            registry: &LaneRegistry,
            roles: &RoleAuthority,
            caller: &LaneBusCaller,
            id: &OperationId,
            body: &str,
            now_ms: u64,
        ) -> (u16, serde_json::Value) {
            match admit_operation_create(
                registry,
                roles,
                caller,
                id.as_str(),
                body.as_bytes(),
                now_ms,
            ) {
                Ok(admitted) => json(queue_admitted(inbox, admitted)),
                Err(refusal) => json(refusal),
            }
        }

        /// One lookup through the production halves, naming `from` as the
        /// `?from=` sender lane.
        #[allow(clippy::too_many_arguments)]
        fn lookup_from(
            inbox: &EngineInbox,
            registry: &LaneRegistry,
            roles: &RoleAuthority,
            caller: &LaneBusCaller,
            raw: &str,
            from: &str,
            now_ms: u64,
        ) -> (u16, serde_json::Value) {
            let query = format!("from={from}");
            match admit_lookup(roles, registry, caller, raw, Some(&query), now_ms) {
                Ok(admitted) => json(lookup_admitted(inbox, &admitted)),
                Err(refusal) => json(refusal),
            }
        }

        /// The raw response bytes of a lookup (the QI-13 byte comparisons).
        fn lookup_bytes(
            inbox: &EngineInbox,
            registry: &LaneRegistry,
            roles: &RoleAuthority,
            caller: &LaneBusCaller,
            raw: &str,
            from: &str,
            now_ms: u64,
        ) -> (u16, Vec<u8>) {
            let query = format!("from={from}");
            let response = match admit_lookup(roles, registry, caller, raw, Some(&query), now_ms) {
                Ok(admitted) => lookup_admitted(inbox, &admitted),
                Err(refusal) => refusal,
            };
            let status = response.status().as_u16();
            let body = futures_util::FutureExt::now_or_never(axum::body::to_bytes(
                response.into_body(),
                1 << 20,
            ))
            .unwrap()
            .unwrap();
            (status, body.to_vec())
        }

        fn signing_key() -> ed25519_dalek::SigningKey {
            ed25519_dalek::SigningKey::from_bytes(&[7; 32])
        }

        fn projection(revision: u64, admin: &str, coordinators: &[(&str, &str)]) -> String {
            sign_projection(
                &RolesProjectionPayload {
                    kind: PROJECTION_KIND.into(),
                    v: PROJECTION_VERSION,
                    origin: "platform:test".into(),
                    revision,
                    issued_at_ms: NOW,
                    valid_until_ms: NOW + HOUR,
                    fleet_admin: Some(admin.into()),
                    coordinators: coordinators
                        .iter()
                        .map(|(board, lane)| ((*board).to_owned(), (*lane).to_owned()))
                        .collect::<BTreeMap<_, _>>(),
                },
                &signing_key(),
            )
        }

        fn trust() -> RolesTrust {
            RolesTrust::new(
                "platform:test",
                &hex::encode(signing_key().verifying_key().to_bytes()),
            )
            .unwrap()
        }

        #[test]
        fn a_lost_response_is_recovered_by_retry_and_lookup_never_by_a_new_id() {
            let dir = tempfile::tempdir().unwrap();
            let inbox = inbox(dir.path(), "inc-custody-route");
            let registry = LaneRegistry::new();
            let roles = RoleAuthority::new();
            let (from, to) = (
                "lanes/t-custody/t-custody--a",
                "lanes/t-custody/t-custody--b",
            );
            observe(&registry, from, "claude", NOW);
            observe(&registry, to, "codex", NOW);
            let sender = caller("claude");
            let id = OperationId::compose(NOW, 7);
            let create = |text: &str, op: &OperationId, now_ms: u64| {
                put(
                    &inbox,
                    &registry,
                    &roles,
                    &sender,
                    op,
                    &body(from, to, text),
                    now_ms,
                )
            };

            let (status, first) = create("hello", &id, NOW);
            assert_eq!(status, 202, "{first}");
            assert_eq!(first["receipt"]["replayed"], false);
            assert_eq!(first["receipt"]["source_revision"], source_revision());
            // The response is lost: the identical retry returns the original.
            let (status, retry) = create("hello", &id, NOW + 5);
            assert_eq!(status, 202, "{retry}");
            assert_eq!(retry["id"], first["id"], "a retry never mints a new id");
            assert_eq!(retry["expires_at"], first["expires_at"]);
            assert_eq!(retry["receipt"]["replayed"], true);
            assert_eq!(
                retry["receipt"]["payload_digest"],
                first["receipt"]["payload_digest"]
            );
            let to_lane = trace(to);
            use crate::lane_bus::LaneMessageStore as _;
            let listed = inbox.list(&to_lane, false, 50, NOW + 6).unwrap();
            assert_eq!(listed.len(), 1, "exactly one message in custody");

            // Same id, changed payload: the typed conflict, no second row.
            let (status, conflict) = create("changed", &id, NOW + 7);
            assert_eq!(status, 409, "{conflict}");
            assert_eq!(conflict["error"]["code"], "lane_operation_conflict");

            // An id outside the retry horizon creates no work.
            let stale = OperationId::compose(NOW - OPERATION_RETRY_HORIZON_MS - 1, 8);
            let (status, expired) = create("late", &stale, NOW + 8);
            assert_eq!(status, 410, "{expired}");
            assert_eq!(inbox.list(&to_lane, false, 50, NOW + 9).unwrap().len(), 1);

            // An operation id inside the body of the idempotent route refuses.
            let (status, _) = match admit_operation_create(
                &registry,
                &roles,
                &sender,
                id.as_str(),
                serde_json::json!({"from": from, "to": to, "text": "x",
                                   "operation_id": id.as_str()})
                .to_string()
                .as_bytes(),
                NOW + 10,
            ) {
                Ok(_) => panic!("an unknown body field was admitted"),
                Err(refusal) => json(refusal),
            };
            assert_eq!(status, 400);

            // The lookup recovers the original result for the same principal.
            let (status, found) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &sender,
                id.as_str(),
                from,
                NOW + 11,
            );
            assert_eq!(status, 200, "{found}");
            assert_eq!(found["id"], first["id"]);
            assert_eq!(found["receipt"]["retained"], "receipt");
            assert_eq!(
                found["receipt"]["lookup"],
                format!("{LOOKUP_ROUTE_PREFIX}{}?from={from}", id.as_str())
            );
            // Another principal cannot act as the sender: the create's own
            // refusal, before any store read.
            let (status, hidden) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &caller("codex"),
                id.as_str(),
                from,
                NOW + 12,
            );
            assert_eq!(status, 403, "{hidden}");
            assert_eq!(hidden["error"]["code"], "lane_sender_not_served");
            // Naming its OWN lane, it reads its own (empty) scope only.
            let (status, hidden) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &caller("codex"),
                id.as_str(),
                to,
                NOW + 12,
            );
            assert_eq!(status, 404, "{hidden}");
            assert_eq!(hidden["error"]["code"], "lane_operation_unknown");
            // A fresh id that never committed is unknown (a retry is safe);
            // an expired one that never committed is expired.
            let fresh = OperationId::compose(NOW, 9);
            let (status, _) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &sender,
                fresh.as_str(),
                from,
                NOW + 13,
            );
            assert_eq!(status, 404);
            let (status, _) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &sender,
                stale.as_str(),
                from,
                NOW + 14,
            );
            assert_eq!(status, 410);
            let (status, _) =
                lookup_from(&inbox, &registry, &roles, &sender, "nope", from, NOW + 15);
            assert_eq!(status, 400);
            // A lookup must name its sender lane, and nothing else.
            for query in [
                None,
                Some("from=nope"),
                Some("to=lanes/t/b"),
                Some("from=x&from=y"),
            ] {
                let refused =
                    match admit_lookup(&roles, &registry, &sender, id.as_str(), query, NOW) {
                        Err(response) => json(response),
                        Ok(_) => {
                            panic!("a lookup without one valid `from` was admitted: {query:?}")
                        }
                    };
                assert_eq!(refused.0, 400, "{query:?}");
                assert_eq!(refused.1["error"]["code"], "lane_operation_invalid");
            }
        }

        /// INT-07 "identical retry returns the original result" holds even
        /// when the CHANGEABLE routing answer moved after the commit: a role
        /// revision that demotes the sending coordinator, a registry reset
        /// that forgot the recipient, and the projection's expiry each
        /// refuse NEW work (403, 404, 503) while the committed operation's
        /// retry still answers its original 202 — never a final refusal
        /// that would make a client mint a new id and send twice. SABOTAGE
        /// (recorded in the receipt): apply the routing refusals in front of
        /// the custody pre-read and every replay arm goes red.
        #[test]
        fn a_committed_operation_replays_after_a_role_revision_a_registry_reset_and_expiry() {
            let dir = tempfile::tempdir().unwrap();
            let roles_path = dir.path().join("lane-roles.projection");
            let inbox = inbox(dir.path(), "inc-custody-replay");
            let admin = "lanes/t-fleet/t-fleet--admin";
            let coordinator = "lanes/t-rev/t-rev--coordinator";
            let successor = "lanes/t-rev/t-rev--successor";
            let registry = LaneRegistry::new();
            observe(&registry, coordinator, "claude", NOW);
            observe(&registry, admin, "codex", NOW);
            observe(&registry, successor, "kimi", NOW);
            let roles = RoleAuthority::new();
            roles.configure(&registry, Some(trust()), Some(roles_path.clone()), NOW);
            roles
                .apply(
                    &registry,
                    &projection(1, admin, &[("t-rev", coordinator)]),
                    NOW,
                )
                .unwrap();
            let sender = caller("claude");
            let id = OperationId::compose(NOW, 0xC0);
            let request = body(coordinator, admin, "fleet: ship it");

            let (status, first) = put(&inbox, &registry, &roles, &sender, &id, &request, NOW);
            assert_eq!(status, 202, "{first}");
            assert_eq!(first["receipt"]["replayed"], false);

            // Revision 2 names another coordinator for the board: the sender
            // may no longer start NEW work toward the fleet admin ...
            roles
                .apply(
                    &registry,
                    &projection(2, admin, &[("t-rev", successor)]),
                    NOW + 1,
                )
                .unwrap();
            let fresh = OperationId::compose(NOW, 0xC1);
            let (status, refused) = put(
                &inbox,
                &registry,
                &roles,
                &sender,
                &fresh,
                &body(coordinator, admin, "again"),
                NOW + 2,
            );
            assert_eq!(status, 403, "{refused}");
            assert_eq!(refused["error"]["code"], "lane_use_coordinator");
            // ... but the committed operation's retry is its original 202.
            let (status, retry) = put(&inbox, &registry, &roles, &sender, &id, &request, NOW + 3);
            assert_eq!(status, 202, "{retry}");
            assert_eq!(retry["id"], first["id"]);
            assert_eq!(retry["receipt"]["replayed"], true);
            // The lookup agrees at the same moment.
            let (status, found) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &sender,
                id.as_str(),
                coordinator,
                NOW + 3,
            );
            assert_eq!(status, 200, "{found}");
            assert_eq!(found["id"], first["id"]);

            // A daemon restart whose registry restore lost the recipient: the
            // sender is re-observed by its next model request, the admin is
            // not; the roles resume from the persisted revision 2.
            let reset = LaneRegistry::new();
            observe(&reset, coordinator, "claude", NOW + 4);
            let restarted = RoleAuthority::new();
            restarted.configure(&reset, Some(trust()), Some(roles_path), NOW + 4);
            assert_eq!(restarted.status(NOW + 4).revision, Some(2));
            let (status, unknown) = put(
                &inbox,
                &reset,
                &restarted,
                &sender,
                &OperationId::compose(NOW, 0xC2),
                &body(coordinator, "lanes/t-gone/t-gone--x", "anyone?"),
                NOW + 5,
            );
            assert_eq!(status, 404, "{unknown}");
            assert_eq!(unknown["error"]["code"], "lane_recipient_unknown");
            let (status, retry) = put(&inbox, &reset, &restarted, &sender, &id, &request, NOW + 5);
            assert_eq!(status, 202, "{retry}");
            assert_eq!(retry["id"], first["id"]);
            assert_eq!(retry["receipt"]["replayed"], true);

            // The projection expires (an outage): new work to the fleet admin
            // fails closed 503, the committed retry still replays.
            observe(&reset, admin, "codex", NOW + HOUR);
            let (status, closed) = put(
                &inbox,
                &reset,
                &restarted,
                &sender,
                &OperationId::compose(NOW + HOUR, 0xC3),
                &body(coordinator, admin, "late"),
                NOW + HOUR,
            );
            assert_eq!(status, 503, "{closed}");
            let (status, retry) = put(
                &inbox,
                &reset,
                &restarted,
                &sender,
                &id,
                &request,
                NOW + HOUR,
            );
            assert_eq!(status, 202, "{retry}");
            assert_eq!(retry["id"], first["id"]);
            use crate::lane_bus::LaneMessageStore as _;
            assert_eq!(
                inbox
                    .list(&trace(admin), false, 50, NOW + 10)
                    .unwrap()
                    .len(),
                1,
                "exactly one message, never a second send"
            );
        }

        /// QI-13 / INT-07 "authenticate replay and lookup as strictly as
        /// creation": the custody scope carries the acting lane and both the
        /// create and the lookup prove `auth::act_as` over it BEFORE the
        /// store, so a lane the caller cannot act for has no observable
        /// custody state. Here the sender becomes a role trace whose primary
        /// client is another pool: the principal that created the operation
        /// can no longer act as it, and the lookup answers BYTE-IDENTICALLY
        /// for the committed id and for a never-used id — inside the retry
        /// horizon and past it. A create naming another lane of the same
        /// principal with the same operation id is an independent operation
        /// (`202`, never a `409` that would reveal the first). SABOTAGE
        /// (recorded in the receipt): scope by principal only
        /// (`OperationScope::lane_message_create` without the lane) and the
        /// independent-create arm goes red (409); move the lookup's
        /// `act_as` behind the store read (the earlier "visible" check) and
        /// the byte comparisons go red.
        #[test]
        fn a_lane_the_caller_cannot_act_for_reveals_no_operation_at_any_age() {
            let dir = tempfile::tempdir().unwrap();
            let inbox = inbox(dir.path(), "inc-custody-visibility");
            let registry = LaneRegistry::new();
            let roles = RoleAuthority::new();
            let from = "lanes/t-vis/t-vis--lane";
            let sibling = "lanes/t-vis/t-vis--sibling";
            let to = "lanes/t-vis/t-vis--peer";
            // codex served the trace first (its primary client); claude
            // joined its serving set later. claude also serves a sibling.
            observe(&registry, from, "codex", NOW);
            observe(&registry, from, "claude", NOW + 1);
            observe(&registry, sibling, "claude", NOW + 1);
            observe(&registry, to, "kimi", NOW);
            let sender = caller("claude");
            let id = OperationId::compose(NOW, 0x515);
            let never = OperationId::compose(NOW, 0x516);
            let (status, created) = put(
                &inbox,
                &registry,
                &roles,
                &sender,
                &id,
                &body(from, to, "hi"),
                NOW + 2,
            );
            assert_eq!(status, 202, "{created}");
            let (status, _) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &sender,
                id.as_str(),
                from,
                NOW + 3,
            );
            assert_eq!(status, 200, "visible while claude may act as the sender");
            // The same principal's sibling lane reuses the id: an
            // independent operation, not a conflict with the first.
            let (status, independent) = put(
                &inbox,
                &registry,
                &roles,
                &sender,
                &id,
                &body(sibling, to, "hi"),
                NOW + 3,
            );
            assert_eq!(status, 202, "{independent}");
            assert_eq!(independent["receipt"]["replayed"], false);
            assert_ne!(independent["id"], created["id"]);
            // The sender becomes its board's coordinator: only its primary
            // client (codex) may act as it now.
            registry.set_roles(
                LaneRoles::parse(
                    None,
                    &BTreeMap::from([("t-vis".to_owned(), from.to_owned())]),
                )
                .unwrap(),
            );
            for now in [NOW + 4, NOW + OPERATION_RETRY_HORIZON_MS + 4] {
                observe(&registry, from, "claude", now);
                let committed =
                    lookup_bytes(&inbox, &registry, &roles, &sender, id.as_str(), from, now);
                let absent = lookup_bytes(
                    &inbox,
                    &registry,
                    &roles,
                    &sender,
                    never.as_str(),
                    from,
                    now,
                );
                assert_eq!(
                    committed.0,
                    403,
                    "{}",
                    String::from_utf8_lossy(&committed.1)
                );
                assert_eq!(
                    committed, absent,
                    "an invisible operation answers byte-identically to an absent one at {now}"
                );
                // A create retry of the committed id from the lane it can no
                // longer act as: the same refusal, no conflict, no replay.
                let (status, refused) = put(
                    &inbox,
                    &registry,
                    &roles,
                    &sender,
                    &id,
                    &body(from, to, "hi"),
                    now.min(NOW + OPERATION_RETRY_HORIZON_MS),
                );
                assert_eq!(status, 403, "{refused}");
                assert_eq!(refused["error"]["code"], "lane_sender_not_served");
            }
            // Its primary client (another principal) sees only its own,
            // empty scope: unknown, never the claude operation.
            let (status, other) = lookup_from(
                &inbox,
                &registry,
                &roles,
                &caller("codex"),
                id.as_str(),
                from,
                NOW + 5,
            );
            assert_eq!(status, 404, "{other}");
            assert_eq!(other["error"]["code"], "lane_operation_unknown");
        }

        /// With a trust anchor and no verified projection the role
        /// authority cannot be evaluated: create and lookup answer the
        /// retryable 503, never a final refusal.
        #[test]
        fn an_anchored_authority_without_a_projection_fails_closed_and_retryable() {
            let dir = tempfile::tempdir().unwrap();
            let inbox = inbox(dir.path(), "inc-custody-anchored");
            let registry = LaneRegistry::new();
            let (from, to) = ("lanes/t-anc/t-anc--a", "lanes/t-anc/t-anc--b");
            observe(&registry, from, "claude", NOW);
            observe(&registry, to, "codex", NOW);
            let roles = RoleAuthority::new();
            roles.configure(
                &registry,
                Some(trust()),
                Some(dir.path().join("absent.projection")),
                NOW,
            );
            let id = OperationId::compose(NOW, 0xA);
            let unavailable = |(status, value): (u16, serde_json::Value)| {
                assert_eq!(status, 503, "{value}");
                assert_eq!(value["error"]["code"], "lane_roles_unavailable");
            };
            unavailable(put(
                &inbox,
                &registry,
                &roles,
                &caller("claude"),
                &id,
                &body(from, to, "x"),
                NOW,
            ));
            unavailable(lookup_from(
                &inbox,
                &registry,
                &roles,
                &caller("claude"),
                id.as_str(),
                from,
                NOW,
            ));
        }
    }
}
