//! The remote listener of `hv.inference/1` (team wave PR 5; owner
//! @hypervibe.throttle-runtime, BEY-7457): the team server's second mount of
//! the native route, behind Caddy.
//!
//! # Where it listens and who it admits
//!
//! Caddy on the team server terminates TLS on the team origin and forwards
//! the `/hv.inference/1/` prefix to this listener, a local socket the
//! composition root (`hv-inferenced`, `team-server` build) binds; the socket
//! is never the peer-credential socket of the local route, which refuses the
//! bearer and proof this path requires. Every accepted connection is decided
//! by its peer credentials before any byte is read ([`NativeAdmission`]): the
//! forwarder's uid only (Caddy's), else `403 native_peer_not_admitted`.
//!
//! # What it serves
//!
//! The two paths of this PR, `POST /hv.inference/1/infer` and
//! `GET /hv.inference/1/catalog`, under the `hv.inference/1` media type; any
//! other path or method answers `404 native_route_unknown_path` (the team
//! usage path is PR 8's), and a missing media type `415
//! native_media_type_required`. The documents are the local route's: the
//! admitted request runs through the same handler, validation, custody and
//! strip ledger.
//!
//! # Admission, per request
//!
//! 1. The request carries `Authorization: Bearer <session id>` and one
//!    `DPoP` proof, or it is refused `401 malformed_credential` before any
//!    body byte is read.
//! 2. The composition root's [`RemoteAdmission`] decides: it verifies the
//!    proof with the platform's one shared verifier against this listener's
//!    own public origin, spends the `jti` in its own replay cache, asks
//!    hv-service's session-introspection socket whether the session is live
//!    and bound to the proving key, checks the route's role, and takes the
//!    person's concurrency permit at the team settings revision. A refusal is
//!    one of [`REMOTE_REFUSALS`]: `401` with `InferenceError::NotAdmitted`
//!    (not retried), or `503` with `InferenceError::Unreachable` (an
//!    introspection with no answer; retry allowed) or
//!    `InferenceError::Capacity` (the person's cap, or no settings revision).
//!    Never `429`, and an authentication fault is never `Capacity`.
//! 3. Admitted, the bearer and proof are removed from the request, the person
//!    the introspection named is the request's principal
//!    ([`NativePrincipal::remote_person`]), and the request runs through the
//!    native handler with the listener's [`RemoteRequestId`], which the serve
//!    loop takes as its request id. The person's permit is held until the
//!    response body ends: after `Completed`, on a cancel, or when the
//!    connection drops.
//!
//! # The request record
//!
//! Every request that passed the forwarder check is recorded once, served or
//! refused, through [`RemoteAdmission::record`]: one `hv_inference.requests`
//! row (DM-HVI-REQUEST) and, when the socket was asked, one
//! `hv_inference.introspection_verdicts` row (DM-HVI-INTROSPECTION). The
//! stamp is the introspection's; the request's `operation_id`, `Attribution`
//! and claimed lane are recorded beside it as attribution, never as
//! authority. No session id, bearer or proof is stored or logged.

use std::any::Any;
use std::future::Future;
use std::os::fd::AsRawFd as _;
use std::pin::Pin;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::Response;
use axum::Router;
use futures_util::StreamExt as _;
use hv_contracts::ident::{OperationId, ShortText};
use hv_contracts::model::WireEnum as _;
use hv_contracts::ports::inference::{Attribution, CapacityCause, CapacityScope, InferenceError};
use hv_inference::admission::identity::{LeaseActorIdentity, LeaseActorKind};
use hv_inference::store::request::{AdmissionRow, IntrospectionVerdictRow, RequestRow};
use tokio::io::AsyncWriteExt as _;
use tokio_util::sync::CancellationToken;

use super::socket::NativeAdmission;
use super::{
    accepts_v1, refusal_body, refusal_response, selects_v1, NativeConnection, NativePrincipal,
    NativeRefusal, NativeRefusalRow, NativeServices, CATALOG_PATH, NATIVE_ROUTE_PATH,
    REQUEST_MAX_BYTES,
};

/// The file every remote-admission refusal is registered against.
pub const REMOTE_REFUSAL_FILE: &str = "src/native_inference/remote.rs";

/// The proof header (RFC 9449 section 4.1).
pub const DPOP_HEADER: &str = "dpop";

/// The largest refusal body the listener reads back from the handler to name
/// the refusal on the request record.
pub const REFUSAL_BODY_MAX_BYTES: usize = 64 * 1024;

const fn site(status: u16, code: &'static str) -> NativeRefusalRow {
    NativeRefusalRow {
        status,
        code,
        file: REMOTE_REFUSAL_FILE,
        retryability: super::NativeRetryability::Final,
    }
}

/// Every refusal the remote admission emits, one status per code. The words
/// are existing ones: the platform's proof stages (`malformed_credential`,
/// `proof_stale`, `proof_invalid`), the session introspection's
/// (`not_live`, `scoped_session`), contracts section 8's
/// `authority_forbidden`, the port's `unreachable`, the capacity cause
/// `concurrency` and Integration's closed detail `settings_revision_missing`.
/// No row is a `429`: capacity is `503` on the native route.
pub const REMOTE_REFUSALS: &[NativeRefusalRow] = &[
    site(401, "malformed_credential"),
    site(401, "proof_stale"),
    site(401, "proof_invalid"),
    site(401, "not_live"),
    site(401, "scoped_session"),
    site(401, "authority_forbidden"),
    site(503, "unreachable"),
    site(503, "concurrency"),
    site(503, "settings_revision_missing"),
];

/// Why the remote admission refused a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RemoteRefusal {
    /// No bearer, no proof, more than one of either, or a bearer that is
    /// not a session id.
    MalformedCredential,
    /// The proof's `iat` is outside the window: the client's clock.
    ProofStale,
    /// The proof did not verify for this request (signature, `typ`/`alg`,
    /// `htm`/`htu`, `ath`), or its `jti` was already spent.
    ProofInvalid,
    /// The introspection answered `not_live`: unknown, expired, revoked or
    /// bound to another key, one answer for the four.
    NotLive,
    /// The introspection answered `scoped_session`: a machine standing or a
    /// device token, which v1 never admits on the inference path.
    ScopedSession,
    /// A live session whose role lacks the route's scope.
    AuthorityForbidden,
    /// The introspection socket gave no valid answer or answered that it
    /// could not (`peer_refused`, `busy`, `too_large`, `malformed`,
    /// `unavailable`), or the replay cache refused for room: retry allowed.
    Unreachable,
    /// The person's concurrency cap at the team settings revision (cause
    /// `concurrency`, scope `person`).
    Concurrency,
    /// No team settings revision applies (cause `pool`, scope `team`, the
    /// closed detail `settings_revision_missing`).
    SettingsRevisionMissing,
}

impl RemoteRefusal {
    /// Every refusal, in [`REMOTE_REFUSALS`] order.
    pub const ALL: [RemoteRefusal; 9] = [
        RemoteRefusal::MalformedCredential,
        RemoteRefusal::ProofStale,
        RemoteRefusal::ProofInvalid,
        RemoteRefusal::NotLive,
        RemoteRefusal::ScopedSession,
        RemoteRefusal::AuthorityForbidden,
        RemoteRefusal::Unreachable,
        RemoteRefusal::Concurrency,
        RemoteRefusal::SettingsRevisionMissing,
    ];

    /// The machine code: the request record's `refusal`.
    pub fn code(self) -> &'static str {
        match self {
            Self::MalformedCredential => "malformed_credential",
            Self::ProofStale => "proof_stale",
            Self::ProofInvalid => "proof_invalid",
            Self::NotLive => "not_live",
            Self::ScopedSession => "scoped_session",
            Self::AuthorityForbidden => "authority_forbidden",
            Self::Unreachable => "unreachable",
            Self::Concurrency => "concurrency",
            Self::SettingsRevisionMissing => "settings_revision_missing",
        }
    }

    /// The registered row.
    pub fn site(self) -> NativeRefusalRow {
        let code = self.code();
        REMOTE_REFUSALS
            .iter()
            .copied()
            .find(|site| site.code == code)
            .unwrap_or(NativeRefusalRow {
                status: 500,
                code,
                file: REMOTE_REFUSAL_FILE,
                retryability: super::NativeRetryability::Final,
            })
    }

    /// The HTTP status.
    pub fn status(self) -> StatusCode {
        StatusCode::from_u16(self.site().status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }

    /// The closed cause and scope of a `Capacity` refusal (the port's
    /// variant since bwllaming/hypervibe#255), also on the request record.
    pub fn capacity(self) -> Option<(CapacityCause, CapacityScope)> {
        match self {
            Self::Concurrency => Some((CapacityCause::Concurrency, CapacityScope::Person)),
            Self::SettingsRevisionMissing => Some((CapacityCause::Pool, CapacityScope::Team)),
            _ => None,
        }
    }

    /// The port's start error the response body is.
    pub fn error(self, detail: &str, retry_after_ms: Option<u64>) -> InferenceError {
        let capacity = |cause, scope, detail: &str| InferenceError::Capacity {
            cause,
            scope,
            retry_after_ms,
            run_budget: None,
            detail: ShortText::new(detail)
                .unwrap_or_else(|_| ShortText::new("no capacity").expect("a static text")),
        };
        match self {
            Self::Unreachable => InferenceError::Unreachable,
            Self::Concurrency => {
                capacity(CapacityCause::Concurrency, CapacityScope::Person, detail)
            }
            // Integration's closed detail word, never a cause.
            Self::SettingsRevisionMissing => {
                capacity(CapacityCause::Pool, CapacityScope::Team, self.code())
            }
            _ => InferenceError::NotAdmitted {
                reason: format!("{}: {detail}", self.code()),
            },
        }
    }
}

/// The request id the remote listener records a call under; the native
/// handler hands it to the serve loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRequestId(pub String);

/// One request as the remote admission sees it: the method and path as they
/// arrived, the presented bearer and proof, and the listener's clock.
pub struct RemoteCall {
    /// The request record's id.
    pub request_id: String,
    /// The request method (the proof's `htm`).
    pub method: String,
    /// The request path as it arrived (the proof's `htu` path).
    pub path: String,
    /// The presented bearer: the session id. Never logged or stored.
    pub bearer: String,
    /// The presented DPoP proof. Never logged or stored.
    pub proof: String,
    /// The listener's clock, Unix seconds.
    pub now_secs: i64,
    /// Whether the call takes a per-person concurrency permit (an
    /// inference; the catalogue read takes none).
    pub takes_permit: bool,
    /// The uid of the forwarder the request arrived through.
    pub forwarder_uid: u32,
}

impl std::fmt::Debug for RemoteCall {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteCall")
            .field("request_id", &self.request_id)
            .field("method", &self.method)
            .field("path", &self.path)
            .field("bearer", &"<redacted>")
            .field("proof", &"<redacted>")
            .field("now_secs", &self.now_secs)
            .field("takes_permit", &self.takes_permit)
            .field("forwarder_uid", &self.forwarder_uid)
            .finish()
    }
}

/// What the admission learned about a request, for its record: the stamp is
/// the live introspection answer's, the thumbprint the verified proof's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteStamp {
    /// The live answer's principal id (`oidc-…`).
    pub principal_id: Option<String>,
    /// The live answer's organization: the team id.
    pub organization_id: Option<String>,
    /// The live answer's machine id.
    pub machine_id: Option<String>,
    /// The live answer's session method.
    pub session_method: Option<String>,
    /// The thumbprint of the key whose proof verified.
    pub key_thumbprint: Option<String>,
    /// The live answer's membership role.
    pub role: Option<String>,
    /// The lease actor: `LeaseActorIdentity::human(<principal id>)`.
    pub actor: Option<LeaseActorIdentity>,
    /// The team settings revision the call was admitted or refused under.
    pub settings_revision: Option<i64>,
    /// The introspection's verdict and how long it took, milliseconds, when
    /// the socket was asked.
    pub introspection: Option<(String, i64)>,
    /// The person's calls in flight when the cap decided this one.
    pub in_flight_before: Option<u32>,
    /// The cap at the team settings revision, when one applied.
    pub cap: Option<u32>,
    /// Where the cap came from: `default` (the registered default) or
    /// `team:<revision>`.
    pub cap_source: Option<String>,
    /// When to retry, milliseconds, only when the admission knows.
    pub retry_after_ms: Option<u64>,
}

/// An admitted request.
pub struct RemoteAdmitted {
    /// The person the request runs as.
    pub principal: NativePrincipal,
    /// The stamp for the request record.
    pub stamp: RemoteStamp,
    /// The person's concurrency permit, held until the response body ends.
    pub hold: Option<Box<dyn Any + Send + Sync>>,
    /// The grant of a campaign trial session, `None` for every other
    /// session. The gate hands it to the route as a request extension.
    pub trial: Option<TrialTicket>,
}

/// The session method's wire word of a benchmark campaign's trial session
/// (hv-contracts `SessionMethod::CampaignTrial`). The stamp carries the
/// method as its wire word, and what a trial may do keys on this word,
/// never on the principal's kind: `machine` is shared with other sessions.
pub const CAMPAIGN_TRIAL_METHOD: &str = "campaign_trial";

/// What the admission hands the inference route of a campaign trial's grant
/// (VIBE-3730): the key its spend is summed under, the one model it may
/// call, and its ceiling. It carries no session id, no bearer and no proof.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrialTicket {
    /// The ledger key: `ct/<campaign>/<execution>`, each part 32 hex digits
    /// of the SHA-256 of the campaign principal's id and of the execution's
    /// id. Server-assigned; no request names it.
    pub key: String,
    /// The one model the grant names.
    pub model: hv_contracts::model::ModelRef,
    /// The trial's spend ceiling, micro-dollars.
    pub ceiling_micros: u64,
}

/// A refused request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RemoteRefused {
    /// Which registered refusal.
    pub refusal: RemoteRefusal,
    /// Why, for a person; never a credential.
    pub detail: String,
    /// When to retry, milliseconds, only when known (a capacity refusal).
    pub retry_after_ms: Option<u64>,
    /// What was learned before the refusal.
    pub stamp: RemoteStamp,
}

impl RemoteRefused {
    /// A refusal with nothing learned.
    pub fn new(refusal: RemoteRefusal, detail: impl Into<String>) -> Self {
        Self {
            refusal,
            detail: detail.into(),
            retry_after_ms: None,
            stamp: RemoteStamp::default(),
        }
    }
}

/// The future [`RemoteAdmission::admit`] returns.
pub type AdmitFuture<'a> =
    Pin<Box<dyn Future<Output = Result<RemoteAdmitted, RemoteRefused>> + Send + 'a>>;

/// The per-request admission of the remote listener. The composition root
/// implements it (`hv-inferenced`'s team-server admission): the proof check,
/// the replay cache, the introspection, the route scope and the person's
/// cap; and the request record's writer.
pub trait RemoteAdmission: Send + Sync + 'static {
    /// Decide `call`.
    fn admit(&self, call: RemoteCall) -> AdmitFuture<'_>;

    /// The authenticated team usage reader, when this listener serves it.
    fn team_usage(&self) -> Option<Arc<dyn super::usage::TeamUsageReader>> {
        None
    }

    /// Update the route of an already recorded admission after a handler refusal.
    fn update_projection(&self, request: RequestRow) -> Result<(), String>;

    /// Write one request record, its introspection verdict when the socket
    /// was asked, and its admission row when the per-person cap refused it
    /// (DM-HVI-ADMISSION). Called once per request, served or refused, off the
    /// runtime's worker threads.
    fn record(
        &self,
        request: RequestRow,
        verdict: Option<IntrospectionVerdictRow>,
        admission: Option<AdmissionRow>,
    ) -> Result<(), String>;
}

/// What a remote listener's mount needs: the bound socket, who may forward
/// to it, the per-request admission, and the store root that holds
/// reasoning custody.
pub struct RemoteInferenceMount {
    /// The bound, listening socket.
    pub listener: std::os::unix::net::UnixListener,
    /// The forwarder admission: Caddy's uid only.
    pub forwarder: Arc<dyn NativeAdmission>,
    /// The per-request admission and record writer.
    pub admission: Arc<dyn RemoteAdmission>,
    /// The team daily budget authority (PR 6).
    pub team_budget: Option<super::team_budget::TeamBudgetMount>,
    /// What the campaign trial gate is built from (VIBE-3730): the daemon
    /// adds its own claim rows. `None` refuses every trial call.
    pub trial_budget: Option<super::trial_budget::TrialBudgetParts>,
    /// The directory that holds `reasoning-custody.sqlite`.
    pub store_root: std::path::PathBuf,
    /// What the binder holds for the socket's lifetime.
    pub path_lock: Option<Box<dyn Any + Send + Sync>>,
}

impl std::fmt::Debug for RemoteInferenceMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RemoteInferenceMount")
            .field("listener", &self.listener)
            .field("store_root", &self.store_root)
            .finish_non_exhaustive()
    }
}

/// The one `Authorization: Bearer <token>` value, when exactly one
/// well-formed header carries one.
pub fn presented_bearer(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(header::AUTHORIZATION).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && !token.contains(' '))
        .then(|| token.to_owned())
}

/// The one `DPoP` proof, when exactly one header carries one.
pub fn presented_proof(headers: &HeaderMap) -> Option<String> {
    let mut values = headers.get_all(DPOP_HEADER).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    let proof = value.to_str().ok()?.trim();
    (!proof.is_empty()).then(|| proof.to_owned())
}

/// The lane a caller claimed with `x-throttle-trace: lanes/<workspace>/<lane>`,
/// as the `LaneIdentity` member names under the team organization's
/// authority: attribution, never authority.
pub fn claimed_lane(headers: &HeaderMap, organization: Option<&str>) -> Option<String> {
    let trace = headers.get("x-throttle-trace")?.to_str().ok()?;
    let (workspace, lane) = trace.strip_prefix("lanes/")?.split_once('/')?;
    let bounded = |part: &str| {
        !part.is_empty()
            && part.len() <= 128
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    (bounded(workspace) && bounded(lane)).then(|| {
        serde_json::json!({
            "authority": organization,
            "workspace_id": workspace,
            "lane_id": lane,
        })
        .to_string()
    })
}

/// The request's own claims: read from its body for the record only.
#[derive(serde::Deserialize)]
struct Claims {
    operation_id: OperationId,
    #[serde(default)]
    attribution: Attribution,
}

/// How the native handler answered an admitted request, for its record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RemoteRoute {
    /// Dispatched (or the catalogue served).
    Served,
    /// Refused, with the refusal's code and a capacity cause and scope.
    Refused {
        /// The refusal's code.
        code: String,
        /// The capacity cause and scope, on a capacity refusal.
        capacity: Option<(&'static str, &'static str)>,
    },
}

/// The handler's refusal, named from `InferenceError` or the request-level
/// `InferenceRequestRefusal` body:
/// a refusal row's word, a `not_admitted` reason's code, or the error's own
/// word; a body that is not one names its status.
pub fn handler_refusal(status: StatusCode, body: &[u8]) -> RemoteRoute {
    if let Ok(refusal) =
        serde_json::from_slice::<hv_contracts::ports::inference::InferenceRequestRefusal>(body)
    {
        return RemoteRoute::Refused {
            code: refusal.refusal.wire().to_owned(),
            capacity: None,
        };
    }
    let (code, capacity) = match serde_json::from_slice::<InferenceError>(body) {
        Ok(InferenceError::Refused { refusal, .. }) => (refusal.wire().to_owned(), None),
        Ok(InferenceError::NotAdmitted { reason }) => (
            reason
                .split(':')
                .next()
                .unwrap_or_default()
                .trim()
                .to_owned(),
            None,
        ),
        Ok(InferenceError::Capacity { cause, scope, .. }) => {
            ("capacity".to_owned(), Some((cause.wire(), scope.wire())))
        }
        Ok(other) => (error_word(&other), None),
        Err(_) => (format!("http_{}", status.as_u16()), None),
    };
    RemoteRoute::Refused {
        code: if code.is_empty() {
            format!("http_{}", status.as_u16())
        } else {
            code
        },
        capacity,
    }
}

/// The wire word of an `InferenceError` variant.
fn error_word(error: &InferenceError) -> String {
    match serde_json::to_value(error) {
        Ok(serde_json::Value::String(word)) => word,
        Ok(serde_json::Value::Object(map)) => map.keys().next().cloned().unwrap_or_default(),
        _ => String::new(),
    }
}

/// The record of one request: the listener's facts, the admission's stamp
/// and the route.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pending {
    /// The immutable frame digest, when the body is available.
    pub payload_digest: Option<String>,
    /// The decoded request class.
    pub request_class: Option<String>,
    /// The decoded catalogue revision.
    pub catalog_revision: Option<String>,
    /// The record's id.
    pub request_id: String,
    /// When the listener received it, microseconds since the epoch.
    pub received_at_us: i64,
    /// The engine's operation id, once the body was read.
    pub operation_id: Option<String>,
    /// The request's `Attribution`, as compact JSON.
    pub attribution: Option<String>,
    /// The claimed lane, as compact JSON.
    pub lane: Option<String>,
}

impl Pending {
    /// The request row and its verdict row.
    pub fn complete(
        &self,
        stamp: &RemoteStamp,
        route: &RemoteRoute,
    ) -> (RequestRow, Option<IntrospectionVerdictRow>) {
        let (route_word, refusal, capacity) = match route {
            RemoteRoute::Served => ("served", None, None),
            RemoteRoute::Refused { code, capacity } => ("refused", Some(code.clone()), *capacity),
        };
        // A campaign trial is stamped as its machine, by its METHOD
        // (VIBE-3730; migration 0017 ties the method to both kinds). Every
        // other session is a person's, as before: a machine actor beside
        // another method is never a remote inference stamp (HV-30).
        let trial = stamp.session_method.as_deref() == Some(CAMPAIGN_TRIAL_METHOD);
        let kind = if trial { "machine" } else { "person" };
        let actor_id = stamp.actor.as_ref().and_then(|actor| match actor.kind {
            LeaseActorKind::Human if !trial => actor.id().map(str::to_owned),
            LeaseActorKind::Machine if trial => actor.id().map(str::to_owned),
            LeaseActorKind::Human | LeaseActorKind::Machine => None,
        });
        let row = RequestRow {
            outcome: Some("admitted".to_owned()),
            // A remote call is a team's: the team budget settles it.
            dispatch_billing: Some(
                crate::native_inference::run_budget::PoolBilling::TeamSettled
                    .wire()
                    .to_owned(),
            ),
            payload_digest: self.payload_digest.clone(),
            request_class: self.request_class.clone(),
            catalog_revision: self.catalog_revision.clone(),
            request_id: self.request_id.clone(),
            operation_id: self.operation_id.clone(),
            received_at_us: self.received_at_us,
            ingress: "remote".to_owned(),
            route: route_word.to_owned(),
            refusal,
            principal_kind: stamp.principal_id.as_ref().map(|_| kind.to_owned()),
            principal_id: stamp.principal_id.clone(),
            organization_id: stamp.organization_id.clone(),
            machine_id: stamp.machine_id.clone(),
            session_method: stamp.session_method.clone(),
            key_thumbprint: stamp.key_thumbprint.clone(),
            actor_kind: actor_id.as_ref().map(|_| kind.to_owned()),
            actor_id,
            role: stamp.role.clone(),
            lane: self.lane.clone(),
            attribution: self.attribution.clone(),
            settings_revision: stamp.settings_revision,
            capacity_cause: capacity.map(|(cause, _)| cause.to_owned()),
            capacity_scope: capacity.map(|(_, scope)| scope.to_owned()),
        };
        let verdict =
            stamp
                .introspection
                .as_ref()
                .map(|(verdict, answered_ms)| IntrospectionVerdictRow {
                    request_id: self.request_id.clone(),
                    organization_id: stamp.organization_id.clone(),
                    verdict: verdict.clone(),
                    answered_ms: *answered_ms,
                });
        (row, verdict)
    }

    /// The per-person cap's admission row (DM-HVI-ADMISSION) of a request
    /// the cap (`concurrency`) or a missing settings revision
    /// (`settings_revision_missing`) refused; `None` for every other
    /// request. PR 5 owns the limiter and writes these refusal rows.
    pub fn admission(&self, stamp: &RemoteStamp, route: &RemoteRoute) -> Option<AdmissionRow> {
        let RemoteRoute::Refused { code, capacity } = route else {
            return None;
        };
        let (verdict, detail) = match code.as_str() {
            "concurrency" => ("refused_cap", None),
            "settings_revision_missing" => (
                "refused_unknown_revision",
                Some("settings_revision_missing".to_owned()),
            ),
            _ => return None,
        };
        let (cause, scope) = capacity.map(|(cause, scope)| (cause.to_owned(), scope.to_owned()))?;
        Some(AdmissionRow {
            request_id: self.request_id.clone(),
            organization_id: stamp.organization_id.clone()?,
            principal_id: stamp.principal_id.clone()?,
            in_flight_before: stamp
                .in_flight_before
                .map(|count| i32::try_from(count).unwrap_or(i32::MAX)),
            cap: stamp.cap.map(|cap| i32::try_from(cap).unwrap_or(i32::MAX)),
            cap_source: stamp.cap_source.clone(),
            verdict: verdict.to_owned(),
            cause: Some(cause),
            scope: Some(scope),
            detail,
            retry_after_ms: stamp
                .retry_after_ms
                .map(|ms| i64::try_from(ms).unwrap_or(i64::MAX)),
            ..Default::default()
        })
    }
}

/// A remote-admission refusal as a response: its registered status, the
/// port's error as the body, and a `Retry-After` when the retry is known.
pub fn remote_refusal_response(refused: &RemoteRefused) -> Response {
    let error = refused
        .refusal
        .error(&refused.detail, refused.retry_after_ms);
    let body = serde_json::to_vec(&error).unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = refused.refusal.status();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    if let Some(ms) = refused.retry_after_ms {
        let seconds = ms.div_ceil(1000).max(1);
        if let Ok(value) = HeaderValue::from_str(&seconds.to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, value);
        }
    }
    response
}

/// The per-connection state of the gate.
#[derive(Clone)]
struct Gate {
    admission: Arc<dyn RemoteAdmission>,
    services: Arc<NativeServices>,
    forwarder_uid: u32,
}

impl Gate {
    /// Write the record off the runtime's workers, and wait for it.
    async fn record(
        &self,
        pending: &Pending,
        stamp: &RemoteStamp,
        route: &RemoteRoute,
    ) -> Result<(), String> {
        let (row, verdict) = pending.complete(stamp, route);
        let refusal = pending.admission(stamp, route);
        let admission = self.admission.clone();
        tokio::task::spawn_blocking(move || admission.record(row, verdict, refusal))
            .await
            .map_err(|error| error.to_string())?
    }

    /// Refuse with one of the native route's rows, recorded.
    async fn refuse_native(
        &self,
        pending: &Pending,
        stamp: &RemoteStamp,
        refusal: NativeRefusal,
        detail: &str,
    ) -> Response {
        let route = RemoteRoute::Refused {
            code: refusal.code().to_owned(),
            capacity: None,
        };
        let _ = self.record(pending, stamp, &route).await;
        refusal_response(refusal, None, None, detail)
    }

    /// Refuse with one of the remote admission's rows, recorded.
    async fn refuse(&self, pending: &Pending, refused: &RemoteRefused) -> Response {
        let mut stamp = refused.stamp.clone();
        stamp.retry_after_ms = refused.retry_after_ms;
        let route = RemoteRoute::Refused {
            code: refused.refusal.code().to_owned(),
            capacity: refused
                .refusal
                .capacity()
                .map(|(cause, scope)| (cause.wire(), scope.wire())),
        };
        let _ = self.record(pending, &stamp, &route).await;
        remote_refusal_response(refused)
    }
}

/// Hold `hold` until `response`'s body ends or is dropped.
fn hold_until_body_ends(response: Response, hold: Option<Box<dyn Any + Send + Sync>>) -> Response {
    let Some(hold) = hold else {
        return response;
    };
    let (parts, body) = response.into_parts();
    let mut data = body.into_data_stream();
    let stream = async_stream::stream! {
        let _hold = hold;
        while let Some(chunk) = data.next().await {
            yield chunk;
        }
    };
    Response::from_parts(parts, Body::from_stream(stream))
}

/// The gate every request of an admitted forwarder connection passes.
async fn remote_gate(State(gate): State<Gate>, request: Request, next: Next) -> Response {
    let received_ms = crate::state::now_ms_pub();
    let mut pending = Pending {
        request_id: uuid::Uuid::new_v4().to_string(),
        received_at_us: i64::try_from(received_ms)
            .unwrap_or(i64::MAX)
            .saturating_mul(1000),
        ..Pending::default()
    };
    let nothing = RemoteStamp::default();
    let path = request.uri().path().to_owned();
    let infer = path == NATIVE_ROUTE_PATH && request.method() == Method::POST;
    let catalog = path == CATALOG_PATH && request.method() == Method::GET;
    if path == super::usage::TEAM_USAGE_PATH && request.method() == Method::GET {
        return super::usage::serve_remote(
            gate.admission.clone(),
            request,
            received_ms,
            gate.forwarder_uid,
        )
        .await;
    }
    if !infer && !catalog {
        return gate
            .refuse_native(
                &pending,
                &nothing,
                NativeRefusal::UnknownPath,
                "this listener serves POST /hv.inference/1/infer GET /hv.inference/1/catalog and GET /hv.inference/1/usage/team",
            )
            .await;
    }
    let (Some(bearer), Some(proof)) = (
        presented_bearer(request.headers()),
        presented_proof(request.headers()),
    ) else {
        let refused = RemoteRefused::new(
            RemoteRefusal::MalformedCredential,
            "one Authorization: Bearer session id and one DPoP proof are required",
        );
        return gate.refuse(&pending, &refused).await;
    };
    if infer && !selects_v1(request.headers()) {
        return gate
            .refuse_native(
                &pending,
                &nothing,
                NativeRefusal::MediaTypeRequired,
                "content-type application/vnd.hypervibe.inference.v1+json",
            )
            .await;
    }
    if catalog && !accepts_v1(request.headers()) {
        return gate
            .refuse_native(
                &pending,
                &nothing,
                NativeRefusal::MediaTypeRequired,
                "accept application/vnd.hypervibe.inference.v1+json",
            )
            .await;
    }
    let call = RemoteCall {
        request_id: pending.request_id.clone(),
        method: request.method().as_str().to_owned(),
        path,
        bearer,
        proof,
        now_secs: i64::try_from(received_ms / 1000).unwrap_or(i64::MAX),
        takes_permit: infer,
        forwarder_uid: gate.forwarder_uid,
    };
    let RemoteAdmitted {
        principal,
        stamp,
        hold,
        trial,
    } = match gate.admission.admit(call).await {
        Ok(admitted) => admitted,
        Err(refused) => return gate.refuse(&pending, &refused).await,
    };
    let (mut parts, body) = request.into_parts();
    // The credential stops here: the handler never sees the bearer or proof.
    parts.headers.remove(header::AUTHORIZATION);
    parts.headers.remove(DPOP_HEADER);
    pending.lane = claimed_lane(&parts.headers, stamp.organization_id.as_deref());
    parts.extensions.insert(NativeConnection {
        principal,
        services: gate.services.clone(),
    });
    // A campaign trial's grant goes to the route with the request, as the
    // admission read it from the live session; no header carries it.
    let trial_key = trial.as_ref().map(|ticket| ticket.key.clone());
    if let Some(ticket) = trial {
        parts.extensions.insert(ticket);
    }
    parts
        .extensions
        .insert(RemoteRequestId(pending.request_id.clone()));
    let body = if infer {
        let bytes = match axum::body::to_bytes(body, REQUEST_MAX_BYTES).await {
            Ok(bytes) => bytes,
            Err(_) => {
                return gate
                    .refuse_native(
                        &pending,
                        &stamp,
                        NativeRefusal::RequestTooLarge,
                        "the request body is unreadable or larger than the native route's bound",
                    )
                    .await;
            }
        };
        if let Ok(mut claims) = serde_json::from_slice::<Claims>(&bytes) {
            pending.operation_id = Some(claims.operation_id.as_str().to_owned());
            // The record names a trial by its ledger key, never by its
            // body's claim, and never by another call's claim of the
            // trials' reserved prefix.
            super::trial_budget::stamp_claim(&mut claims.attribution, trial_key.as_deref());
            pending.attribution = serde_json::to_string(&claims.attribution).ok();
        }
        pending.payload_digest = Some(super::payload_digest(&bytes));
        if let Ok(decoded) =
            serde_json::from_slice::<hv_contracts::ports::inference::InferenceRequest>(&bytes)
        {
            pending.request_class =
                Some(hv_contracts::model::WireEnum::wire(decoded.request_class).to_owned());
            pending.catalog_revision = Some(decoded.catalog_revision.0.to_string());
        }
        Body::from(bytes)
    } else {
        body
    };
    if gate
        .record(&pending, &stamp, &RemoteRoute::Served)
        .await
        .is_err()
    {
        return refusal_response(
            NativeRefusal::RecordUnavailable,
            None,
            None,
            "the remote request record is unavailable; no dispatch occurred",
        );
    }
    // The listener record is admission evidence. The common handler's
    // acknowledged daemon row below is the restart custody authority.
    // Catalog reads have no operation identity and are outside this seam.
    #[cfg(feature = "test-support")]
    if let (true, Ok(marker)) = (infer, std::env::var("HV_CP17_PAUSE_AFTER_LISTENER_COMMIT")) {
        std::fs::write(marker, pending.request_id.as_bytes()).expect("listener proof marker");
        std::future::pending::<()>().await;
    }
    let response = next.run(Request::from_parts(parts, body)).await;
    if response.status() == StatusCode::OK {
        return hold_until_body_ends(response, hold);
    }
    // Refused by the handler: its body is a small `InferenceError`; read it
    // to name the refusal on the record, then answer it unchanged. The
    // permit returns now.
    drop(hold);
    let (parts, body) = response.into_parts();
    let bytes = axum::body::to_bytes(body, REFUSAL_BODY_MAX_BYTES)
        .await
        .unwrap_or_default();
    let route = handler_refusal(parts.status, &bytes);
    let (projection, _) = pending.complete(&stamp, &route);
    let admission = gate.admission.clone();
    let _ = tokio::task::spawn_blocking(move || admission.update_projection(projection)).await;
    Response::from_parts(parts, Body::from(bytes))
}

/// Answer a refused forwarder once, without reading from it, and close.
async fn refuse_forwarder(mut stream: tokio::net::UnixStream, detail: String) {
    let refusal = NativeRefusal::PeerNotAdmitted;
    let body = refusal_body(refusal, None, None, &detail);
    let status = refusal.status();
    let head = format!(
        "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        status.as_u16(),
        status.canonical_reason().unwrap_or("Forbidden"),
        body.len()
    );
    let _ = stream.write_all(head.as_bytes()).await;
    let _ = stream.write_all(&body).await;
    let _ = stream.shutdown().await;
}

/// Serve `app`'s native route on the remote `listener` until `shutdown`:
/// each connection decided by `forwarder` before any byte is read, each
/// request by `admission`.
pub async fn serve(
    listener: tokio::net::UnixListener,
    app: Router,
    forwarder: Arc<dyn NativeAdmission>,
    admission: Arc<dyn RemoteAdmission>,
    services: Arc<NativeServices>,
    shutdown: CancellationToken,
) -> std::io::Result<()> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        tokio::select! {
            biased;
            _ = shutdown.cancelled() => break,
            Some(joined) = connections.join_next(), if !connections.is_empty() => {
                if let Err(error) = joined {
                    tracing::warn!(%error, "remote inference connection task failed");
                }
            }
            accepted = listener.accept() => {
                let stream = match accepted {
                    Ok((stream, _)) => stream,
                    Err(error) => {
                        tracing::warn!(%error, "remote inference accept failed");
                        tokio::select! {
                            biased;
                            _ = shutdown.cancelled() => break,
                            _ = tokio::time::sleep(std::time::Duration::from_millis(100)) => {}
                        }
                        continue;
                    }
                };
                let forwarded_by = match forwarder.admit(stream.as_raw_fd()) {
                    Ok(principal) => principal,
                    Err(detail) => {
                        tracing::warn!(%detail, "remote inference forwarder refused before any byte was read");
                        connections.spawn(refuse_forwarder(stream, detail));
                        continue;
                    }
                };
                let gate = Gate {
                    admission: admission.clone(),
                    services: services.clone(),
                    forwarder_uid: forwarded_by.uid,
                };
                let app = app
                    .clone()
                    .layer(axum::middleware::from_fn_with_state(gate, remote_gate));
                let shutdown = shutdown.clone();
                connections.spawn(async move {
                    let io = hyper_util::rt::TokioIo::new(stream);
                    let service = hyper_util::service::TowerToHyperService::new(app);
                    let builder =
                        hyper_util::server::conn::auto::Builder::new(hyper_util::rt::TokioExecutor::new());
                    let connection = builder.serve_connection(io, service);
                    tokio::pin!(connection);
                    tokio::select! {
                        result = connection.as_mut() => {
                            if let Err(error) = result {
                                tracing::debug!(%error, "remote inference connection closed");
                            }
                        }
                        _ = shutdown.cancelled() => {
                            connection.as_mut().graceful_shutdown();
                            if let Err(error) = connection.await {
                                tracing::debug!(%error, "remote inference connection drain closed");
                            }
                        }
                    }
                });
            }
        }
    }
    drop(listener);
    connections.shutdown().await;
    Ok(())
}

/// The doctor row `inference.remote-route`: whether the remote listener is
/// on, where it listens and what it asks.
pub fn doctor_verdict(settings: &crate::config::InferenceConfig) -> (bool, String) {
    let remote = &settings.remote;
    if !remote.enabled {
        return (
            true,
            "remote listener off (inference.remote.enabled = false); hv.inference/1 is served on the local socket only"
                .to_owned(),
        );
    }
    if !settings.native_route {
        return (
            false,
            "inference.remote.enabled = true but inference.native_route = false: the remote listener serves the native route and binds nothing without it"
                .to_owned(),
        );
    }
    let (Some(origin), Some(uid)) = (remote.public_base_url.as_deref(), remote.forward_peer_uid)
    else {
        return (
            false,
            "inference.remote.enabled = true without public_base_url and forward_peer_uid"
                .to_owned(),
        );
    };
    let path = |configured: Option<&std::path::PathBuf>, default: &str| {
        configured.map_or_else(|| default.to_owned(), |path| path.display().to_string())
    };
    (
        true,
        format!(
            "remote listener on; socket {}; forwarder uid {uid}; DPoP target origin {origin}; \
             introspection {} (timeout {} ms); team settings via {} (poll {} s, timeout {} ms); \
             replay cache {} keys x {} jtis",
            path(
                remote.socket_path.as_ref(),
                "$HYPER_HOME/run/hv-inferenced/remote.sock"
            ),
            path(
                remote.introspection_socket.as_ref(),
                "$HYPER_HOME/run/hypervibe-service/session.sock"
            ),
            remote.introspection_timeout_ms,
            path(
                remote.service_socket.as_ref(),
                "$HYPER_HOME/run/hv-service.sock"
            ),
            remote.settings_poll_interval_secs,
            remote.settings_timeout_ms,
            remote.replay_keys_max,
            remote.replay_jtis_per_key_max,
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_refusal_rows_are_one_status_per_code_and_never_capacity_for_authentication() {
        let mut codes = std::collections::BTreeSet::new();
        for site in REMOTE_REFUSALS {
            assert!(codes.insert(site.code), "{} listed twice", site.code);
            assert!(matches!(site.status, 401 | 503), "{}", site.code);
        }
        assert_eq!(RemoteRefusal::ALL.len(), REMOTE_REFUSALS.len());
        for refusal in RemoteRefusal::ALL {
            assert_ne!(refusal.site().status, 500, "{refusal:?} is not registered");
            let error = refusal.error("detail", None);
            match refusal {
                RemoteRefusal::Unreachable => {
                    assert_eq!(error, InferenceError::Unreachable);
                    assert_eq!(refusal.status(), StatusCode::SERVICE_UNAVAILABLE);
                }
                RemoteRefusal::Concurrency | RemoteRefusal::SettingsRevisionMissing => {
                    assert!(matches!(error, InferenceError::Capacity { .. }));
                    assert_eq!(refusal.status(), StatusCode::SERVICE_UNAVAILABLE);
                    assert!(refusal.capacity().is_some());
                }
                _ => {
                    // An authentication fault is NotAdmitted, never Capacity.
                    assert!(matches!(error, InferenceError::NotAdmitted { .. }));
                    assert_eq!(refusal.status(), StatusCode::UNAUTHORIZED);
                    assert!(refusal.capacity().is_none());
                }
            }
        }
        assert_eq!(
            RemoteRefusal::SettingsRevisionMissing.capacity(),
            Some((CapacityCause::Pool, CapacityScope::Team))
        );
        assert_eq!(
            RemoteRefusal::Concurrency.capacity(),
            Some((CapacityCause::Concurrency, CapacityScope::Person))
        );
        let cap = RemoteRefusal::Concurrency.error("2 in flight", Some(1_000));
        assert_eq!(
            serde_json::to_value(&cap).unwrap()["capacity"]["cause"],
            "concurrency"
        );
        assert_eq!(
            serde_json::to_value(&cap).unwrap()["capacity"]["scope"],
            "person"
        );
        let missing = RemoteRefusal::SettingsRevisionMissing.error("x", None);
        assert_eq!(
            serde_json::to_value(&missing).unwrap()["capacity"]["detail"],
            "settings_revision_missing"
        );
    }

    #[test]
    fn remote_credentials_are_read_once_each_and_a_second_header_is_malformed() {
        let mut headers = HeaderMap::new();
        assert_eq!(presented_bearer(&headers), None);
        headers.insert(
            header::AUTHORIZATION,
            "Bearer 0b6e9c1e-6d43-4c1f-9f55-3c2b8f0e7a21"
                .parse()
                .unwrap(),
        );
        headers.insert(DPOP_HEADER, "a.b.c".parse().unwrap());
        assert_eq!(
            presented_bearer(&headers).as_deref(),
            Some("0b6e9c1e-6d43-4c1f-9f55-3c2b8f0e7a21")
        );
        assert_eq!(presented_proof(&headers).as_deref(), Some("a.b.c"));
        let mut twice = headers.clone();
        twice.append(header::AUTHORIZATION, "Bearer other".parse().unwrap());
        twice.append(DPOP_HEADER, "d.e.f".parse().unwrap());
        assert_eq!(presented_bearer(&twice), None);
        assert_eq!(presented_proof(&twice), None);
        let mut basic = HeaderMap::new();
        basic.insert(header::AUTHORIZATION, "Basic abc".parse().unwrap());
        assert_eq!(presented_bearer(&basic), None);
    }

    #[test]
    fn a_claimed_lane_is_attribution_under_the_team_authority() {
        let mut headers = HeaderMap::new();
        headers.insert("x-throttle-trace", "lanes/alpha/review".parse().unwrap());
        let lane: serde_json::Value =
            serde_json::from_str(&claimed_lane(&headers, Some("org-1")).unwrap()).unwrap();
        assert_eq!(
            lane,
            serde_json::json!({"authority": "org-1", "workspace_id": "alpha", "lane_id": "review"})
        );
        headers.insert("x-throttle-trace", "lanes/alpha".parse().unwrap());
        assert_eq!(claimed_lane(&headers, Some("org-1")), None);
        headers.insert("x-throttle-trace", "cc-session/abc".parse().unwrap());
        assert_eq!(claimed_lane(&headers, Some("org-1")), None);
    }

    #[test]
    fn a_handler_refusal_is_named_from_its_body() {
        for (row, status) in [
            (
                hv_contracts::ports::inference::InferenceRefusal::RequestInvalid,
                StatusCode::BAD_REQUEST,
            ),
            (
                hv_contracts::ports::inference::InferenceRefusal::OperationConflict,
                StatusCode::CONFLICT,
            ),
            (
                hv_contracts::ports::inference::InferenceRefusal::OperationInCustody,
                StatusCode::CONFLICT,
            ),
        ] {
            let body =
                serde_json::to_vec(&hv_contracts::ports::inference::InferenceRequestRefusal {
                    refusal: row,
                    detail: ShortText::new("request req-original").unwrap(),
                })
                .unwrap();
            assert_eq!(
                handler_refusal(status, &body),
                RemoteRoute::Refused {
                    code: row.wire().to_owned(),
                    capacity: None,
                }
            );
        }
        let refused = serde_json::to_vec(&InferenceError::Refused {
            refusal: hv_contracts::ports::inference::InferenceRefusal::ReasoningBlockUnavailable,
            control: None,
            part_index: Some(2),
        })
        .unwrap();
        assert_eq!(
            handler_refusal(StatusCode::UNPROCESSABLE_ENTITY, &refused),
            RemoteRoute::Refused {
                code: "reasoning_block_unavailable".to_owned(),
                capacity: None
            }
        );
        let invalid = serde_json::to_vec(&InferenceError::NotAdmitted {
            reason: "native_request_invalid: not an InferenceRequest".to_owned(),
        })
        .unwrap();
        assert_eq!(
            handler_refusal(StatusCode::BAD_REQUEST, &invalid),
            RemoteRoute::Refused {
                code: "native_request_invalid".to_owned(),
                capacity: None
            }
        );
        let pool = serde_json::to_vec(&InferenceError::Capacity {
            cause: CapacityCause::Pool,
            scope: CapacityScope::Team,
            retry_after_ms: Some(7_000),
            run_budget: None,
            detail: ShortText::new("full").unwrap(),
        })
        .unwrap();
        assert_eq!(
            handler_refusal(StatusCode::SERVICE_UNAVAILABLE, &pool),
            RemoteRoute::Refused {
                code: "capacity".to_owned(),
                capacity: Some(("pool", "team"))
            }
        );
        let off = serde_json::to_vec(&InferenceError::Unreachable).unwrap();
        assert_eq!(
            handler_refusal(StatusCode::SERVICE_UNAVAILABLE, &off),
            RemoteRoute::Refused {
                code: "unreachable".to_owned(),
                capacity: None
            }
        );
        assert_eq!(
            handler_refusal(StatusCode::BAD_GATEWAY, b"not json"),
            RemoteRoute::Refused {
                code: "http_502".to_owned(),
                capacity: None
            }
        );
    }

    #[test]
    fn the_record_carries_the_stamp_and_never_a_credential() {
        let pending = Pending {
            request_id: "00000000-0000-4000-8000-000000000001".to_owned(),
            received_at_us: 1,
            operation_id: Some("01890a5d-ac96-774b-bcce-b302099a8057".to_owned()),
            attribution: Some("{}".to_owned()),
            lane: None,
            ..Default::default()
        };
        let stamp = RemoteStamp {
            principal_id: Some("oidc-ana".to_owned()),
            organization_id: Some("22222222-2222-4222-8222-222222222222".to_owned()),
            machine_id: Some("machine-a".to_owned()),
            session_method: Some("browser_pkce".to_owned()),
            key_thumbprint: Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs".to_owned()),
            role: Some("member".to_owned()),
            actor: Some(LeaseActorIdentity::human("oidc-ana".to_owned())),
            settings_revision: Some(3),
            introspection: Some(("live".to_owned(), 4)),
            ..RemoteStamp::default()
        };
        let (row, verdict) = pending.complete(&stamp, &RemoteRoute::Served);
        assert_eq!(row.route, "served");
        assert_eq!(row.refusal, None);
        assert_eq!(row.actor_kind.as_deref(), Some("person"));
        assert_eq!(row.actor_id.as_deref(), Some("oidc-ana"));
        assert_eq!(row.principal_kind.as_deref(), Some("person"));
        let verdict = verdict.unwrap();
        assert_eq!(verdict.verdict, "live");
        assert_eq!(verdict.organization_id, row.organization_id);
        let refused = RemoteRefused {
            refusal: RemoteRefusal::Concurrency,
            detail: "two in flight".to_owned(),
            retry_after_ms: None,
            stamp: stamp.clone(),
        };
        let route = RemoteRoute::Refused {
            code: refused.refusal.code().to_owned(),
            capacity: refused
                .refusal
                .capacity()
                .map(|(cause, scope)| (cause.wire(), scope.wire())),
        };
        let (row, _) = pending.complete(&stamp, &route);
        assert_eq!(row.capacity_cause.as_deref(), Some("concurrency"));
        assert_eq!(row.capacity_scope.as_deref(), Some("person"));
        let admission = pending
            .admission(&stamp, &route)
            .expect("the cap's refusal has its admission row");
        assert_eq!(admission.verdict, "refused_cap");
        assert_eq!(admission.principal_id, "oidc-ana");
        assert_eq!(pending.admission(&stamp, &RemoteRoute::Served), None);
        let response = remote_refusal_response(&refused);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().get(header::RETRY_AFTER).is_none());
        let call = RemoteCall {
            request_id: pending.request_id.clone(),
            method: "POST".to_owned(),
            path: NATIVE_ROUTE_PATH.to_owned(),
            bearer: "0b6e9c1e-6d43-4c1f-9f55-3c2b8f0e7a21".to_owned(),
            proof: "header.claims.signature".to_owned(),
            now_secs: 1,
            takes_permit: true,
            forwarder_uid: 33,
        };
        let shown = format!("{call:?}");
        assert!(!shown.contains("0b6e9c1e"), "{shown}");
        assert!(!shown.contains("claims"), "{shown}");
    }

    #[test]
    fn the_doctor_row_reads_the_remote_table() {
        let off = crate::config::InferenceConfig::default();
        let (ok, detail) = doctor_verdict(&off);
        assert!(ok);
        assert!(detail.contains("remote listener off"), "{detail}");
        let mut on = crate::config::InferenceConfig::default();
        on.remote.enabled = true;
        on.remote.public_base_url = Some("https://team.example".to_owned());
        on.remote.forward_peer_uid = Some(33);
        let (ok, detail) = doctor_verdict(&on);
        assert!(ok);
        assert!(detail.contains("forwarder uid 33"), "{detail}");
        assert!(detail.contains("https://team.example"), "{detail}");
        on.native_route = false;
        assert!(!doctor_verdict(&on).0);
    }
}
