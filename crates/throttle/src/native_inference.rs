//! `hv.inference/1`: Throttle's native inference route (BEY-7522 wave 1
//! PR 3; owner @hypervibe.throttle-runtime).
//!
//! # Wire
//!
//! The route is served **only** on the Throttle-owned local socket
//! (`$HYPER_HOME/run/hv-inferenced.sock`; one-bus design of 8 November,
//! section 2), never on a TCP listener: a request that reaches it any other
//! way answers `404 native_route_socket_only`. On the socket a client sends
//!
//! ```text
//! POST /hv.inference/1/infer
//! Content-Type: application/vnd.hypervibe.inference.v1+json
//!
//! <one InferenceRequest, serde_json>
//! ```
//!
//! and, once the request is admitted, reads `200` with
//! `Content-Type: application/x-ndjson`: one compact `InferenceEvent` per
//! line, in stream order. On a first serve `ServedModel` comes first; `TextDelta`,
//! `ReasoningDelta`, `ToolCall` and `OpaqueReasoning { block_ref }` follow as
//! the provider streams them (an opaque block's reference is issued the
//! moment custody stores it). `Attempt(AttemptFact)` reports each attempt
//! the serve loop made as it settles (BEY-7675): the attempts that ended
//! before the serving response's head (a non-2xx status, no head at all, or
//! a stream replaced before content) right after `ServedModel`, the serving
//! attempt once its body ends, every one before the terminal line and each
//! with its cost basis (`unknown` for an attempt that ended at the header
//! stage). The last line is `Completed(InferenceOutcome)` with the controls
//! receipt and the same facts in `outcome.attempts`, the authoritative list,
//! or `Failed`, or `Interrupted` when the provider's stream ended before
//! `message_stop`. A dispatched request the serve loop answers with another
//! status (not a capacity refusal) reads its attempts' lines and one
//! `Failed`.
//!
//! An identical settled repeat opens with exactly one `Redelivered` naming
//! the original terminal's request id, this delivery's own request id and
//! the operation, with `content = metadata_only`. Only recorded
//! `ServedModel`, `Attempt` and terminal lines follow; no text, reasoning,
//! opaque reasoning or tool-call content is replayed. Its `redelivered`
//! request row is an arrival audit, with no usage fact or physical attempt.
//! The original request id remains the usage dedupe key.
//!
//! A request refused before dispatch answers its registered status with the
//! port's `InferenceError`: `refused` for a control or part refusal.
//! Request-level 400/409
//! responses carry `InferenceRequestRefusal { refusal, detail }` instead:
//! `request_invalid`, `operation_conflict` or `operation_in_custody`, with
//! the original/running request id in a 409 detail. The registered native
//! invalid-request code stays `native_request_invalid`. `not_admitted`
//! (reason `<code>: <detail>`) covers a refused peer or presented credential;
//! `unreachable` covers a request
//! that is not on the socket's routes or a disabled route, and `capacity` for
//! a pool with no capacity: status [`CAPACITY_STATUS`] (`503`, never `429`;
//! coordinator ruling XC-01, THR-FR-31) with the serve loop's `Retry-After`.
//! The classic edge keeps its `429`. The rows are [`REFUSALS`], registered in
//! `refusal_taxonomy`.
//!
//! `GET /hv.inference/1/catalog` with `Accept: application/vnd.hypervibe.inference.v1+json`
//! answers the catalogue document on the same socket: PR 2b's
//! `CachedCatalog::inference_catalog_body`, the exact `CatalogDocument` bytes
//! of the model catalogue's current projection, whose revision a request
//! names and whose `ModelControls` the validator reads ([`catalog`]).
//!
//! The socket authenticates every connection by its peer credentials before
//! any byte is read (the composition root's [`socket::NativeAdmission`]) and
//! maps it to a principal (`local:<uid>` for the Just-me person). No
//! credential crosses this route: a request carrying `Authorization`,
//! `Proxy-Authorization` or `x-api-key` is refused
//! (`400 local_socket_credential_presented`), so no client learns to send one.
//!
//! # Dispatch
//!
//! The handler validates the request ([`validate`]), renders one Anthropic
//! Messages body ([`render`]) and re-enters the unchanged serve pipeline
//! in-process with a [`NativeRouteContext`]. On that request the serve loop
//! excludes every account that is not Anthropic-native
//! ([`serves_native_route`]), skips the operator fallback model and the fleet
//! body-override injections, and writes every strip it still performs to the
//! context's ledger (`crate::strip_ledger`). The response stream is decoded
//! by [`stream::SseDecoder`].

pub(crate) mod cache_marks;
pub mod catalog;
pub mod operations;
pub(crate) mod pacing;
pub mod remote;
mod render;
pub mod run_budget;
pub mod socket;
mod stream;
pub mod team_budget;
pub mod trial_budget;
pub mod usage;
mod validate;

pub use render::{render, RenderError, Rendered};
pub use stream::{line, lines, LineTooLarge, SseDecoder, Step, StopDetails, StreamLimits};
pub use validate::{open_turn, plan, set_controls, Env, Plan, Refusal, NATIVE_POOL};

/// A test-only guard that disables the native stream's aggregate retention
/// check until it is dropped. The release build has no such switch.
#[cfg(feature = "test-support")]
pub struct AggregateCheckSabotage;

#[cfg(feature = "test-support")]
impl Drop for AggregateCheckSabotage {
    fn drop(&mut self) {
        stream::enable_aggregate_check();
    }
}

/// Disable the production aggregate retention check for a sabotage twin.
#[cfg(feature = "test-support")]
pub fn disable_aggregate_check_for_test() -> AggregateCheckSabotage {
    stream::disable_aggregate_check();
    AggregateCheckSabotage
}

use std::collections::{HashMap, HashSet};
use std::os::fd::OwnedFd;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::Response;
use bytes::Bytes;
use futures_util::StreamExt as _;
use hv_contracts::ident::{BoundedVec, Id, Name, ShortText};
use hv_contracts::model::{Engine, ModelRef};
use hv_contracts::ports::inference::{
    AttemptCostBasis, AttemptFact, AttemptOwner, CacheWriteBucket, CapacityCause, CapacityClass,
    CapacityScope, Control, ControlsReceipt, CostBasisKind, InferenceError, InferenceEvent,
    InferenceOutcome, InferenceRefusal, InferenceRequest, InferenceRequestRefusal, NativeCounters,
    ProviderRefusal, QuotaMovement, QuotaMovements, QuotaWindow, ReasoningDisposition,
    RedeliveredContent, RefusalCategory, RefusedControl, ReplayDisposition, ServedRoute,
    Settlement, SettlementStatus, StopReason, Usage, CONTROLS_MAX, INFERENCE_EVENT_LINE_MAX_BYTES,
    REASONING_DISPOSITIONS_MAX,
};
use parking_lot::Mutex;
use sha2::Digest as _;

use crate::provider::Provider;
use crate::reasoning_custody::{CustodyKey, ReasoningCustody};
use crate::strip_ledger::StripLedger;

/// The route's path on the socket.
pub const NATIVE_ROUTE_PATH: &str = "/hv.inference/1/infer";

/// The catalogue document's path on the socket (`GET`).
pub const CATALOG_PATH: &str = "/hv.inference/1/catalog";

/// The owner-socket route that hands the installed Reactor supervisor two
/// token slots through `SCM_RIGHTS`.
pub const ENGINE_TOKEN_PATH: &str = "/hv.inference/1/credential/engine-token";

/// The owner-socket route that gives the installed GraphLake projector a
/// short-lived bearer lease.
pub const CREDENTIAL_LEASE_PATH: &str = "/hv.inference/1/credential/lease";

/// The request media type that selects `hv.inference/1`.
pub const MEDIA_TYPE: &str = "application/vnd.hypervibe.inference.v1+json";

/// The response media type: one event per line.
pub const EVENT_STREAM_MEDIA_TYPE: &str = "application/x-ndjson";

/// One GraphLake credential lease. The bearer is returned only in this
/// response and is never written to a journal or log by the owner route.
/// Its `Debug` form is written by hand and leaves the token out (VIBE-3382).
#[derive(Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CredentialLease {
    /// The wire schema.
    pub schema: String,
    /// Stable across renewals.
    pub lease_id: String,
    /// The short-lived bearer.
    pub token: String,
    /// UTC milliseconds when this answer was issued.
    pub issued_at: u64,
    /// UTC milliseconds when the lease expires.
    pub expires_at: u64,
    /// UTC milliseconds when the holder should renew.
    pub renew_after: u64,
}

impl std::fmt::Debug for CredentialLease {
    /// Every field but the token: a lease in a log line, a panic message or
    /// an assertion's text shows which lease it is and never what it grants.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredentialLease")
            .field("schema", &self.schema)
            .field("lease_id", &self.lease_id)
            .field("issued_at", &self.issued_at)
            .field("expires_at", &self.expires_at)
            .field("renew_after", &self.renew_after)
            .finish_non_exhaustive()
    }
}

/// Refusals owned by the GraphLake credential routes. These words remain
/// outside the closed inference-call refusal enum because they are route
/// admission and custody conditions, not model-call refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialRouteRefusal {
    /// The owner has not seeded a token.
    CredentialAbsent,
    /// The requested holder or role is outside the closed allow-list.
    HolderNotAdmitted,
    /// The custody record cannot be read or written now.
    LeaseUnavailable,
    /// The connecting process is not the admitted installed peer.
    NativePeerNotAdmitted,
}

impl CredentialRouteRefusal {
    /// The stable refusal word on the owner socket.
    pub const fn word(self) -> &'static str {
        match self {
            Self::CredentialAbsent => "credential_absent",
            Self::HolderNotAdmitted => "holder_not_admitted",
            Self::LeaseUnavailable => "lease_unavailable",
            Self::NativePeerNotAdmitted => "native_peer_not_admitted",
        }
    }

    /// The HTTP status for this refusal.
    pub const fn status(self) -> u16 {
        match self {
            Self::CredentialAbsent | Self::LeaseUnavailable => 503,
            Self::HolderNotAdmitted | Self::NativePeerNotAdmitted => 403,
        }
    }
}

/// The credential custody owner mounted by hv-inferenced. The route layer
/// supplies the authenticated principal; the implementation decides whether
/// that peer is the installed role for this generation.
pub trait CredentialRoute: std::fmt::Debug + Send + Sync + 'static {
    /// Return the two writable token slots for an admitted Reactor role.
    fn engine_token_fds(
        &self,
        principal: &NativePrincipal,
        role: &str,
    ) -> Result<[OwnedFd; 2], CredentialRouteRefusal>;

    /// Issue or renew a lease for an admitted GraphLake holder.
    fn lease_credential(
        &self,
        principal: &NativePrincipal,
        holder: &str,
        renew: Option<&str>,
    ) -> Result<CredentialLease, CredentialRouteRefusal>;
}

/// The largest request frame, in bytes: the port's
/// [`INFERENCE_REQUEST_MAX_BYTES`](hv_contracts::ports::inference::INFERENCE_REQUEST_MAX_BYTES)
/// (34,604,096), the transport bound both ends enforce on the one frame a
/// request is. A larger body is refused `413 native_request_too_large`
/// before it is decoded and before any upstream byte; the serve loop's
/// ingress manifest bounds the rendered Anthropic body again.
pub const REQUEST_MAX_BYTES: usize = hv_contracts::ports::inference::INFERENCE_REQUEST_MAX_BYTES;

/// How long the route waits, after the provider's stream ends, for the serve
/// loop to record the serving attempt. Past it, the route reports the
/// attempts it has seen; the serving attempt's fact is then absent, so its
/// cost reads unknown, never free.
pub const ATTEMPT_RECORD_WAIT: Duration = Duration::from_secs(2);

/// The terminal reason of an attempt the serve loop replaced before any
/// content reached the route (a failed event-stream prefix).
pub const REPLACED_BEFORE_CONTENT: &str = "replaced_before_content";

/// The file every native-route refusal is registered against.
pub const REFUSAL_FILE: &str = "src/native_inference.rs";

/// The engine's retry policy for a registered native-route refusal.
/// This metadata does not change the refusal's wire representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeRetryability {
    /// The refusal is final.
    Final,
    /// The engine may retry once in the open turn.
    EngineOnceInOpenTurn,
}

use NativeRetryability::{EngineOnceInOpenTurn, Final};

/// One registered refusal of the native route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NativeRefusalRow {
    /// The HTTP status.
    pub status: u16,
    /// The machine code.
    pub code: &'static str,
    /// The registering file.
    pub file: &'static str,
    /// Whether the engine may retry this refusal.
    pub retryability: NativeRetryability,
}

const fn site(
    status: u16,
    code: &'static str,
    retryability: NativeRetryability,
) -> NativeRefusalRow {
    NativeRefusalRow {
        status,
        code,
        file: REFUSAL_FILE,
        retryability,
    }
}

/// Every refusal the native route registers, one status per code. The control
/// and part refusal rows come first; a pool with no capacity is not a row:
/// Capacity is 503 on the native route, never 429 ([`capacity_response`]);
/// the classic edge keeps its 429.
pub const REFUSALS: &[NativeRefusalRow] = &[
    site(409, "custody_not_attached", Final),
    site(503, "provider_unreachable", Final),
    site(403, "confirmation_required", Final),
    site(403, "confirmation_expired", Final),
    site(409, "no_account_connected", Final),
    site(400, "code_not_accepted", Final),
    site(400, "no_code", Final),
    site(403, "oauth_not_allowed_for_organization", Final),
    site(422, "recording_invalid", Final),
    site(422, "reasoning_route_unavailable", Final),
    site(422, "reasoning_block_unavailable", EngineOnceInOpenTurn),
    site(422, "control_unsupported_by_model", Final),
    site(422, "control_unsupported_by_route", Final),
    site(422, "family_options_invalid", Final),
    site(404, "native_route_socket_only", Final),
    site(404, "native_route_unknown_path", Final),
    site(403, "native_peer_not_admitted", Final),
    site(
        400,
        hv_contracts::refusal::codes::LOCAL_SOCKET_CREDENTIAL_PRESENTED,
        Final,
    ),
    site(415, "native_media_type_required", Final),
    site(400, "native_request_invalid", Final),
    site(400, "request_invalid", Final),
    site(413, "native_request_too_large", Final),
    site(503, "native_route_disabled", Final),
    site(503, "native_catalog_unavailable", Final),
    site(503, "native_record_unavailable", Final),
    site(409, "operation_conflict", Final),
    site(409, "operation_in_custody", Final),
    site(400, "usage_operations_too_many", Final),
    site(400, "usage_facts_too_many", Final),
    site(422, "stream_retention_exceeded", Final),
];

/// A refusal of the native route.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeRefusal {
    /// One of the port's typed rows.
    Inference(InferenceRefusal),
    /// The request did not arrive on the native socket.
    SocketOnly,
    /// The socket serves one path.
    UnknownPath,
    /// The peer's credentials are not admitted.
    PeerNotAdmitted,
    /// The request carried a credential.
    CredentialPresented,
    /// The request did not select `hv.inference/1` by media type.
    MediaTypeRequired,
    /// The body is not an `InferenceRequest`, or cannot be rendered.
    RequestInvalid,
    /// The body is larger than [`REQUEST_MAX_BYTES`].
    RequestTooLarge,
    /// `inference.native_route = false`.
    Disabled,
    /// The model catalogue cannot be projected into a catalogue document.
    CatalogUnavailable,
    /// Durable request custody could not be acknowledged.
    RecordUnavailable,
    /// The request's `operation_id` is held by a request with another
    /// payload digest (L24 A02, DR-19): the dedupe word `operation_conflict`.
    OperationConflict,
    /// An identical repeat whose original is in custody: running, ended with
    /// its effect unknown, or on the durable record only. No second dispatch
    /// (L24 A02, DUR-14).
    OperationInCustody,
    /// The usage read contains more operation ids than a run receipt can
    /// carry. The owner refuses the request instead of truncating it.
    UsageOperationsTooMany,
    /// The usage read contains more facts than a run receipt can carry. The
    /// owner refuses the request instead of truncating it.
    UsageFactsTooMany,
}

impl NativeRefusal {
    /// The machine code.
    pub fn code(self) -> &'static str {
        match self {
            Self::Inference(InferenceRefusal::RequestInvalid) => "native_request_invalid",
            Self::Inference(refusal) => hv_contracts::model::WireEnum::wire(refusal),
            Self::SocketOnly => "native_route_socket_only",
            Self::UnknownPath => "native_route_unknown_path",
            Self::PeerNotAdmitted => "native_peer_not_admitted",
            Self::CredentialPresented => {
                hv_contracts::refusal::codes::LOCAL_SOCKET_CREDENTIAL_PRESENTED
            }
            Self::MediaTypeRequired => "native_media_type_required",
            Self::RequestInvalid => "native_request_invalid",
            Self::RequestTooLarge => "native_request_too_large",
            Self::Disabled => "native_route_disabled",
            Self::CatalogUnavailable => "native_catalog_unavailable",
            Self::RecordUnavailable => "native_record_unavailable",
            Self::OperationConflict => "operation_conflict",
            Self::OperationInCustody => "operation_in_custody",
            Self::UsageOperationsTooMany => "usage_operations_too_many",
            Self::UsageFactsTooMany => "usage_facts_too_many",
        }
    }

    /// The registered row.
    pub fn site(self) -> NativeRefusalRow {
        let code = self.code();
        REFUSALS
            .iter()
            .copied()
            .find(|site| site.code == code)
            .unwrap_or(NativeRefusalRow {
                status: 500,
                code,
                file: REFUSAL_FILE,
                retryability: Final,
            })
    }

    /// The HTTP status.
    pub fn status(self) -> StatusCode {
        StatusCode::from_u16(self.site().status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
    }
}

/// The port's start error for a refusal.
pub fn refusal_error(
    refusal: NativeRefusal,
    control: Option<Control>,
    part_index: Option<u32>,
    detail: &str,
) -> InferenceError {
    match refusal {
        NativeRefusal::Inference(refusal) => InferenceError::Refused {
            refusal,
            control,
            part_index,
        },
        NativeRefusal::RequestInvalid
        | NativeRefusal::OperationConflict
        | NativeRefusal::OperationInCustody => InferenceError::Refused {
            refusal: match refusal {
                NativeRefusal::RequestInvalid => InferenceRefusal::RequestInvalid,
                NativeRefusal::OperationConflict => InferenceRefusal::OperationConflict,
                _ => InferenceRefusal::OperationInCustody,
            },
            control,
            part_index,
        },
        NativeRefusal::SocketOnly
        | NativeRefusal::UnknownPath
        | NativeRefusal::Disabled
        | NativeRefusal::CatalogUnavailable => InferenceError::Unreachable,
        NativeRefusal::RecordUnavailable
        | NativeRefusal::PeerNotAdmitted
        | NativeRefusal::CredentialPresented
        | NativeRefusal::MediaTypeRequired
        | NativeRefusal::RequestTooLarge => InferenceError::NotAdmitted {
            reason: format!("{}: {detail}", refusal.code()),
        },
        NativeRefusal::UsageOperationsTooMany => InferenceError::NotAdmitted {
            reason: format!("{}: {detail}", refusal.code()),
        },
        NativeRefusal::UsageFactsTooMany => InferenceError::NotAdmitted {
            reason: format!("{}: {detail}", refusal.code()),
        },
    }
}

/// The body of a refusal: `InferenceRequestRefusal` for request-level
/// 400/409 rows, otherwise the port's `InferenceError`, as JSON.
pub fn refusal_body(
    refusal: NativeRefusal,
    control: Option<Control>,
    part_index: Option<u32>,
    detail: &str,
) -> Vec<u8> {
    if let InferenceError::Refused {
        refusal:
            row @ (InferenceRefusal::RequestInvalid
            | InferenceRefusal::OperationConflict
            | InferenceRefusal::OperationInCustody),
        ..
    } = refusal_error(refusal, control, part_index, detail)
    {
        return serde_json::to_vec(&InferenceRequestRefusal {
            refusal: row,
            detail: ShortText::new(detail).unwrap_or_else(|_| {
                ShortText::new(refusal.code()).expect("registered refusal code is short text")
            }),
        })
        .unwrap_or_default();
    }
    serde_json::to_vec(&refusal_error(refusal, control, part_index, detail)).unwrap_or_default()
}

/// A refusal as a response.
pub fn refusal_response(
    refusal: NativeRefusal,
    control: Option<Control>,
    part_index: Option<u32>,
    detail: &str,
) -> Response {
    let body = refusal_body(refusal, control, part_index, detail);
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = refusal.status();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    response
}

/// Answer when no configured placement can serve the request's named scope.
pub fn reasoning_scope_changed_response(scope: Option<String>) -> Response {
    let body = serde_json::to_vec(&InferenceError::ReasoningScopeChanged {
        reasoning_scope: scope,
    })
    .unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = StatusCode::UNPROCESSABLE_ENTITY;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

/// Whether `headers` accept the `hv.inference/1` media type.
pub fn accepts_v1(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|range| range.split(';').next())
        .any(|media| media.trim().eq_ignore_ascii_case(MEDIA_TYPE))
}

/// The status of the native route's `InferenceError::Capacity`: `503`, never
/// `429` (coordinator ruling XC-01, THR-FR-31). The classic `/v1/messages`
/// edge keeps its typed `429`.
pub const CAPACITY_STATUS: StatusCode = StatusCode::SERVICE_UNAVAILABLE;

/// A pool with no capacity: [`CAPACITY_STATUS`] with the serve loop's
/// `Retry-After` (seconds) and the port's typed `InferenceError::Capacity`
/// body, whose `retry_after_ms` is that header in milliseconds. The serve
/// loop's refusal reaches this route as a status and headers only, so the
/// cause is `pool` (the pool has no capacity now) and the scope `person`,
/// whose local pool it is; a typed `concurrency` or `budget` cause comes
/// with the admission checks that know it (team wave PR 6).
pub fn capacity_response(headers: &HeaderMap, detail: &str) -> Response {
    capacity_response_with(CapacityCause::Pool, headers, detail)
}

/// [`capacity_response`] under `cause`: the pool's own refusal is
/// [`CapacityCause::Pool`]; a refusal of the model service's own intake
/// (VIBE-4059) is [`CapacityCause::Concurrency`], since the ingress
/// manifest says its pressure is not a provider or pool capacity statement.
pub fn capacity_response_with(cause: CapacityCause, headers: &HeaderMap, detail: &str) -> Response {
    let retry_after_ms = headers
        .get(header::RETRY_AFTER)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|seconds| seconds.saturating_mul(1000));
    let detail_text = ShortText::new(detail)
        .unwrap_or_else(|_| ShortText::new("no capacity").expect("a static text"));
    let error = InferenceError::Capacity {
        cause,
        scope: CapacityScope::Person,
        retry_after_ms,
        run_budget: None,
        detail: detail_text,
    };
    let body = serde_json::to_vec(&error).unwrap_or_default();
    let mut response = Response::new(Body::from(body));
    *response.status_mut() = CAPACITY_STATUS;
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    if let Some(value) = headers.get(header::RETRY_AFTER) {
        response
            .headers_mut()
            .insert(header::RETRY_AFTER, value.clone());
    }
    response
}

/// Whether `headers` carry a credential (never accepted on this route).
pub fn presents_credential(headers: &HeaderMap) -> bool {
    headers.contains_key(header::AUTHORIZATION)
        || headers.contains_key(header::PROXY_AUTHORIZATION)
        || headers.contains_key("x-api-key")
}

/// Whether `headers` select `hv.inference/1` by media type.
pub fn selects_v1(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case(MEDIA_TYPE))
}

/// Whether an account of `provider` serves the native route: the Anthropic
/// subscription and the Anthropic API, the only routes a Claude thinking
/// signature replays on. Every translated wire, and every foreign provider
/// that speaks the Anthropic wire (Kimi, Muse Code, Z.ai), is excluded.
pub fn serves_native_route(provider: &Provider) -> bool {
    matches!(provider, Provider::Anthropic | Provider::AnthropicApi)
}

/// The names of the configured accounts an API key serves on the native
/// route: every account that bills per call ([`account_bills_per_call`]).
/// The paid overflow lane's account is one of them; the serve loop's own
/// `paid` mark tells its attempts apart, and an attempt is never both.
pub fn api_key_account_names(config: &crate::config::Config) -> HashSet<String> {
    config
        .accounts
        .iter()
        .filter(|account| account_bills_per_call(account))
        .map(|account| account.name.clone())
        .collect()
}

/// Whether a configured account serves the native route billed per call
/// (VIBE-3851): provider `anthropic-api`, or provider `anthropic` holding an
/// API key, whether the key was written inline, named by an environment
/// variable or kept in the local store (each resolves to the same
/// credential). A signed-in account and an account with no credential are
/// not. The recorded test account is billed by no provider and is not
/// counted, by its KEY alone: a key that names a recording (the recorded
/// source's marker, or the replay key the daemon mints). The recorded plan
/// alone never exempts an account (recorded_binding.rs: the plan alone never
/// makes an account recorded); the loader refuses a file that names that plan
/// or writes a key with the replay prefix (review-inference's P1 and
/// rocket-review's P1, the coordinator's rulings, 29 Nov).
pub fn account_bills_per_call(account: &crate::config::AccountConfig) -> bool {
    if !serves_native_route(&account.provider) {
        return false;
    }
    if account.provider == Provider::AnthropicApi {
        return true;
    }
    matches!(
        &account.credential,
        Some(crate::credential::Credential::Apikey { key })
            if !crate::credential::is_recorded_key(key)
    )
}

/// Whether a configured account can serve the native route: an Anthropic
/// native provider that holds a credential (a resolved one, the recorded
/// source's marker included) or a broker lease. The built-in default's
/// placeholder (`credential_source = "none"`, loaded with no credential and
/// no lease) is not an account a call can use: a request against it
/// answers the typed `no_account_connected` (THR-FR-55, THR-FR-136), never
/// a capacity shortage that tells a person to wait.
pub fn account_serves_native_route(
    provider: &Provider,
    has_credential: bool,
    has_broker_lease: bool,
) -> bool {
    serves_native_route(provider) && (has_credential || has_broker_lease)
}

/// The principal an admitted connection speaks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativePrincipal {
    /// The principal: `local:<uid>` for the Just-me person.
    pub principal: String,
    /// The authenticated principal id, without the custody key's kind or
    /// organization: the live introspection answer's `PrincipalRef.id`.
    pub principal_id: String,
    /// The peer's user id.
    pub uid: u32,
    /// The team the principal speaks for, as a canonical organization uuid:
    /// the organization a team server's introspection named (team wave
    /// PR 5), never a claim of the request. `None` for the Just-me person,
    /// who passes no team budget (team wave PR 6, [`team_budget`]).
    pub organization: Option<String>,
}

impl NativePrincipal {
    /// The local person behind `uid` (the `local:<uid>` form Lanes derives
    /// from the same kernel credential).
    pub fn local_person(uid: u32) -> Self {
        Self {
            principal: format!("local:{uid}"),
            principal_id: format!("local:{uid}"),
            uid,
            organization: None,
        }
    }

    /// A team member admitted on a team server: `principal_id` speaks for
    /// `organization`, whose daily budget the call passes before any
    /// upstream byte.
    pub fn team_person(principal_id: String, uid: u32, organization: String) -> Self {
        Self {
            principal: format!("person:{principal_id}@{organization}"),
            principal_id,
            uid,
            organization: Some(organization),
        }
    }

    /// The person a team server's remote listener admitted (team wave PR 5):
    /// the introspected principal's `<kind>:<id>@<org>` form, which keys
    /// reasoning custody and the serve loop's attribution, and the uid of
    /// the forwarder (Caddy) the request arrived through. It comes from the
    /// live introspection answer only, never from the request.
    pub fn remote_person(
        principal: &hv_contracts::identity::PrincipalRef,
        forwarder_uid: u32,
    ) -> Self {
        Self {
            principal: principal.to_string(),
            principal_id: principal.id.as_str().to_owned(),
            uid: forwarder_uid,
            organization: Some(principal.org.as_str().to_owned()),
        }
    }

    /// The reference the serve loop's attribution keys on (`sha256:<hex>`),
    /// never a credential.
    pub fn credential_ref(&self) -> String {
        let digest = sha2::Sha256::digest(format!("hv.inference/1 {}", self.principal));
        format!("sha256:{}", hex::encode(digest))
    }
}

/// The services every connection of the socket shares.
#[derive(Debug, Default)]
pub struct NativeServices {
    /// Reasoning custody; `None` fails closed (no reference is issued and
    /// every reasoning part is refused).
    pub custody: Option<Arc<ReasoningCustody>>,
    /// The team budget authority (team wave PR 6). A call of a team
    /// principal is refused, fail closed, when the composition mounted none.
    pub team_budget: Option<team_budget::TeamBudgetMount>,
    /// The campaign trial gate (VIBE-3730). A campaign trial's call is
    /// refused, fail closed, when the composition mounted none.
    pub trial_budget: Option<trial_budget::TrialBudgetMount>,
    /// The per-commission run-budget authority checked before upstream bytes.
    pub run_budget: Option<run_budget::RunBudgetMount>,
    /// The operation index (L24 A02): one dispatch per operation while its
    /// original may run, identical repeats reconciled, conflicting payloads
    /// refused. One per daemon, shared by the local socket and the remote
    /// listener.
    pub operations: Arc<operations::NativeOperations>,
    /// The personal profile's usage writer and owner-socket reader.
    pub usage: Option<Arc<dyn PersonalUsageSink>>,
    /// GraphLake credential custody and its two owner-socket routes.
    pub credentials: Option<Arc<dyn CredentialRoute>>,
}

/// What the personal usage sink did with one call's fact (VIBE-3167). A
/// run's budget reads it to decide what becomes of the call's reservation,
/// so the four cases are never folded into one answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UsageFact {
    /// A fact was written and carries an amount: a settled one or a
    /// list-price estimate.
    WithAmount,
    /// A fact was written and carries no amount.
    WithoutAmount,
    /// No fact was written: the store refused it.
    NotWritten,
    /// Not this writer's call. A team identity's fact is written by the team
    /// path and its call is settled by the team budget.
    NotThisWriter,
}

/// Why a personal usage read did not produce its document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UsageReadFailure {
    /// The matching facts exceed the run receipt document bound.
    FactsOverBound { bound: usize },
    /// The reader could not answer for an operational reason.
    Unavailable(String),
}

/// The one writer seam for personal native-route usage facts.
pub trait PersonalUsageSink: std::fmt::Debug + Send + Sync + 'static {
    /// Persist one completed native call without changing its outcome, and
    /// say what was done with its fact ([`UsageFact`]).
    fn record(
        &self,
        identity: &NativeIdentity,
        request: &InferenceRequest,
        outcome: &InferenceOutcome,
    ) -> UsageFact;

    /// Persist one interrupted native call (the provider's stream ended
    /// before its end, its caller hung up mid-stream, or the stream ended
    /// with its own `failed` line): the usage seen so far, unknown where none was seen,
    /// never absent, so a receipt can show a call the provider bills
    /// (VIBE-3092 K6). `served_model` is the model the stream named, when it
    /// got that far, and `capacity` the capacity that served the call, when
    /// an attempt got as far as a body (VIBE-3166).
    fn record_interrupted(
        &self,
        identity: &NativeIdentity,
        request: &InferenceRequest,
        served_model: Option<&str>,
        usage: &Usage,
        capacity: Option<CapacityClass>,
    ) -> UsageFact;

    /// [`Self::record_interrupted`] with the serve loop's request id of the
    /// attempt that served the call, when one got as far as a body. The run
    /// receipt gives a usage fact to its call through that id: a fact
    /// written without one is listed apart from the call it belongs to. The
    /// default writes the fact without the id.
    fn record_interrupted_of(
        &self,
        identity: &NativeIdentity,
        request: &InferenceRequest,
        request_id: Option<&str>,
        served_model: Option<&str>,
        usage: &Usage,
        capacity: Option<CapacityClass>,
    ) -> UsageFact {
        let _ = request_id;
        self.record_interrupted(identity, request, served_model, usage, capacity)
    }

    /// Read settled and unpriced facts for one commission and scope.
    fn commission_ledger(
        &self,
        _scope: &str,
        _commission_id: &str,
    ) -> Result<hv_inference::store::fact::RunLedger, String> {
        Err("commission ledger reader is unavailable".to_owned())
    }

    /// The ledger of one commission and scope AND which of `request_ids`
    /// have a usage fact of that commission, read in ONE snapshot
    /// (VIBE-3660a). The default refuses, so a gate that asks it fails
    /// closed on a reader that cannot answer.
    fn commission_ledger_with_facts(
        &self,
        _scope: &str,
        _commission_id: &str,
        _request_ids: &[String],
    ) -> Result<
        (
            hv_inference::store::fact::RunLedger,
            std::collections::BTreeSet<String>,
        ),
        String,
    > {
        Err("commission ledger with facts reader is unavailable".to_owned())
    }

    /// Read the facts of one session and scope, where a budgeted request
    /// names no commission (VIBE-3289). `session_id` is the native session
    /// id's 128 bits in canonical UUID text, the form the writer stores.
    fn session_ledger(
        &self,
        _scope: &str,
        _session_id: &str,
    ) -> Result<hv_inference::store::fact::RunLedger, String> {
        Err("session ledger reader is unavailable".to_owned())
    }

    /// Read usage facts for the admitted scope.
    fn read(
        &self,
        _scope: &str,
        _operations: &[hv_contracts::ident::OperationId],
    ) -> Result<hv_contracts::run_receipt::UsageReadDocument, UsageReadFailure> {
        Err(UsageReadFailure::Unavailable(
            "usage reader is unavailable".to_owned(),
        ))
    }

    /// Read client-journal rows for the admitted scope.
    fn journal(
        &self,
        _operations: &[hv_contracts::ident::OperationId],
    ) -> Result<hv_contracts::run_receipt::UsageJournalRead, String> {
        Err("usage journal reader is unavailable".to_owned())
    }
}

impl NativeServices {
    /// Build the shared index from the machine's registered setting.
    pub fn new(
        config: &crate::config::InferenceConfig,
        custody: Option<Arc<ReasoningCustody>>,
    ) -> Self {
        Self {
            custody,
            team_budget: None,
            trial_budget: None,
            run_budget: None,
            operations: Arc::new(operations::NativeOperations::new(
                config.operations.settled_max,
            )),
            usage: None,
            credentials: None,
        }
    }
}

/// The extension every request of an admitted socket connection carries.
/// A network caller cannot set one, so its absence means "not the socket".
#[derive(Clone, Debug)]
pub struct NativeConnection {
    /// Who.
    pub principal: NativePrincipal,
    /// Shared services.
    pub services: Arc<NativeServices>,
}

/// What a composition root hands the daemon to serve the route: the bound
/// socket, its admission, and the store root
/// that holds reasoning custody.
pub struct NativeInferenceMount {
    /// The bound, listening socket.
    pub listener: std::os::unix::net::UnixListener,
    /// Who the socket admits.
    pub admission: Arc<dyn socket::NativeAdmission>,
    /// The directory that holds `reasoning-custody.sqlite`.
    pub store_root: std::path::PathBuf,
    /// The optional personal usage writer mounted by hv-inferenced.
    pub usage: Option<Arc<dyn PersonalUsageSink>>,
    /// The optional GraphLake credential custody mounted by hv-inferenced.
    pub credentials: Option<Arc<dyn CredentialRoute>>,
    /// What the binder holds for the socket's lifetime (the root passes
    /// local-socket path lock); the serve task keeps it until
    /// the socket stops serving.
    pub path_lock: Option<Box<dyn std::any::Any + Send + Sync>>,
}

impl std::fmt::Debug for NativeInferenceMount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeInferenceMount")
            .field("listener", &self.listener)
            .field("store_root", &self.store_root)
            .finish_non_exhaustive()
    }
}

/// The provider's token counts for one attempt, as the serve loop's row
/// states them (VIBE-3730, the metered settlement of a campaign trial).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttemptUsage {
    /// Uncached prompt tokens.
    pub input: u64,
    /// Output tokens the provider generated.
    pub output: u64,
    /// Cache-read prompt tokens.
    pub cache_read: u64,
    /// Cache-write prompt tokens: one figure, with no five-minute or
    /// one-hour split.
    pub cache_creation: u64,
    /// The attempt was dispatched at the fast speed, which bills at the fast
    /// rate.
    pub fast: bool,
    /// The counts are whole: a provider terminal was observed with explicit
    /// input and output counts. Counts that are not whole (a stream cut
    /// before its end, no usage stated, a malformed usage) understate what
    /// the provider bills, and are never priced.
    pub whole: bool,
}

/// One attempt the serve loop recorded for a native-route request. Its
/// utilisation readings are floats, so it is `PartialEq` only.
#[derive(Clone, Debug, PartialEq)]
pub struct NativeAttempt {
    /// The serve loop's request id.
    pub request_id: String,
    /// The call's `operation_id`: with `request_id`, the request record this
    /// physical attempt is bound to (L24 A02). A body-stage attempt takes it
    /// from the row the serve loop wrote; a header-stage one from the
    /// route's context.
    pub operation_id: String,
    /// The upstream attempt number, from 1 (0 unknown).
    pub upstream_attempt: u16,
    /// The account's name (never on the wire: only its capacity class is).
    pub account: String,
    /// Served on the paid lane.
    pub paid: bool,
    /// Served by an API-key account outside the paid lane (VIBE-3166): the
    /// provider meters and bills the call, and Throttle settles nothing for
    /// it. Never set together with `paid`.
    pub api_key: bool,
    /// The model the attempt recorded.
    pub model: String,
    /// Its HTTP status; 0 when no response head arrived.
    pub status: u16,
    /// Its duration, in milliseconds.
    pub duration_ms: u64,
    /// When it was recorded, in milliseconds.
    pub recorded_ms: u64,
    /// Its settlement as the serve loop observed it.
    pub settlement: crate::inference_outcome::SettlementStatus,
    /// Its settled micros, when it settled money.
    pub settled_micros: Option<u64>,
    /// The account's five-hour and seven-day utilisation before dispatch.
    pub before: (Option<f64>, Option<f64>),
    /// The same after the attempt.
    pub after: (Option<f64>, Option<f64>),
    /// The serve loop replaced it before any content reached the route
    /// (`lineage.parked`): it is not the serving attempt.
    pub parked: bool,
    /// `Some` when it ended at the header stage, before any body the route
    /// reads: its terminal reason (`http_<status>`, `timeout` or
    /// `transport`). The body tap never measured it, so its cost basis is
    /// `unknown`.
    pub header_stage: Option<String>,
    /// The provider's token counts, when the serve loop's row carries them;
    /// `None` for an attempt that ended at the header stage.
    pub usage: Option<AttemptUsage>,
}

impl NativeAttempt {
    /// The capacity that served this attempt, as the port's class: the paid
    /// overflow lane, an API-key account, or a subscription.
    pub fn capacity_class(&self) -> CapacityClass {
        if self.paid {
            CapacityClass::Overflow
        } else if self.api_key {
            CapacityClass::ApiKey
        } else {
            CapacityClass::Subscription
        }
    }

    /// Whether this is the serving attempt's record: a 2xx body the route
    /// read, neither replaced before content nor ended at the header stage.
    pub fn serves(&self) -> bool {
        self.header_stage.is_none() && !self.parked && (200..300).contains(&self.status)
    }
}

/// An attempt of a native-route request that ended at the header stage, as
/// the serve loop saw it (BEY-7675): a non-2xx status, or no response head
/// at all. The forwarder's `Refusal` usage fact for the same attempt
/// (DEF-724), when the composition has a usage sink, is keyed
/// `<request id>/a<attempt_ordinal>`; the attempt's fact numbers it
/// `attempt_ordinal + 1`.
#[derive(Clone, Copy, Debug)]
pub struct HeaderStageEnd<'a> {
    /// The serve loop's request id.
    pub request_id: &'a str,
    /// The serve loop's zero-based attempt ordinal.
    pub attempt_ordinal: usize,
    /// The account's name (never on the wire).
    pub account: &'a str,
    /// Dispatched on the paid lane.
    pub paid: bool,
    /// The model sent upstream.
    pub model: &'a str,
    /// The response status; `None` when no head arrived.
    pub status: Option<u16>,
    /// No head arrived because the request's time budget ran out.
    pub timed_out: bool,
    /// When it was dispatched, in milliseconds.
    pub started_ms: u64,
}

/// `sha256:<hex>` over a request frame's bytes exactly as the route
/// received them: the immutable payload digest of L24 A02. Canonical means
/// the frame as received, excluding nothing; the route computes it once,
/// before the request is decoded or anything of it is changed.
pub fn payload_digest(frame: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(frame)))
}

/// The ingress identity of one native-route call (L24 A02, DUR-14, DR-20):
/// the request's `operation_id`, the serve loop's request id (minted once,
/// before dispatch, or the remote listener's), the request class, the
/// principal and attribution, and the immutable payload digest. It rides
/// the route's context into the serve loop and is stamped on every row of
/// the call ([`Self::stamp`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeIdentity {
    /// The request's `operation_id`.
    pub operation_id: String,
    /// The serve loop's request id for this call.
    pub request_id: String,
    /// The request's `request_class`, its wire spelling.
    pub request_class: String,
    /// The principal the admitted connection speaks for.
    pub principal: String,
    /// The admitted organization; absent on Just me.
    pub organization: Option<String>,
    /// The request's unsigned attribution members.
    pub attribution: hv_contracts::ports::inference::Attribution,
    /// [`payload_digest`] of the request frame.
    pub payload_digest: String,
    /// The catalogue revision the request named, in decimal text; empty
    /// where a stand-in identity names none.
    pub catalog_revision: String,
}

impl NativeIdentity {
    /// The identity of `request`, received as a frame whose digest is
    /// `payload_digest` from `principal`, served under `request_id`.
    pub fn of(
        request: &InferenceRequest,
        principal: &NativePrincipal,
        request_id: String,
        payload_digest: String,
    ) -> Self {
        Self {
            operation_id: request.operation_id.as_str().to_owned(),
            request_id,
            request_class: hv_contracts::model::WireEnum::wire(request.request_class).to_owned(),
            principal: principal.principal.clone(),
            organization: principal.organization.clone(),
            attribution: request.attribution.clone(),
            payload_digest,
            catalog_revision: request.catalog_revision.0.to_string(),
        }
    }

    /// The operation this call claims: its `operation_id` under its
    /// principal.
    pub fn operation_key(&self) -> operations::OperationKey {
        operations::OperationKey {
            organization: self.organization.clone(),
            principal: self.principal.clone(),
            operation_id: self.operation_id.clone(),
        }
    }

    /// The row's ingress value; `holds_operation` says whether the row's
    /// call holds its operation.
    pub fn ingress(&self, holds_operation: bool) -> crate::inference_outcome::NativeIngress {
        crate::inference_outcome::NativeIngress {
            request_class: self.request_class.clone(),
            principal: self.principal.clone(),
            attribution: self.attribution.clone(),
            payload_digest: self.payload_digest.clone(),
            holds_operation,
            catalog_revision: self.catalog_revision.clone(),
        }
    }

    /// Stamp a row of this call: its `operation_id` and ingress. The row's
    /// `request_id` is the writer's own (the serve loop's, which is this
    /// identity's), never rewritten here, so a row that did not take the
    /// call's id stays visibly unbound.
    pub fn stamp(
        &self,
        lineage: &mut crate::inference_outcome::RequestLineage,
        holds_operation: bool,
    ) {
        lineage.operation_id = Some(self.operation_id.clone());
        lineage.ingress = Some(self.ingress(holds_operation));
    }
}

/// The newest row of the durable request record that holds `key`: the
/// operation index's fallback when its in-memory entry is gone (L24 rule
/// 2). A read of the request log only: no external effect, no model call
/// (L24 rule 3). A row refused before dispatch, or answered without a
/// stream, never holds its operation.
pub fn durable_match(
    state: &crate::state::StateStore,
    key: &operations::OperationKey,
) -> Result<Option<operations::DurableMatch>, String> {
    state
        .native_record(key.organization.as_deref(), &key.operation_id)
        .map(|row| {
            row.map(|row| operations::DurableMatch {
                request_id: row.request_id,
                payload_digest: row.payload_digest.unwrap_or_default(),
            })
        })
        .map_err(|error| error.to_string())
}

/// The claim row of a served call on the local socket: its identity, its
/// frame digest, and the billing of the pool it was admitted under.
fn claim_row(
    identity: &NativeIdentity,
    catalog_revision: String,
    billing: run_budget::PoolBilling,
    now_ms: u64,
) -> hv_inference::store::request::RequestRow {
    hv_inference::store::request::RequestRow {
        // The gate's own word for the pool the call was admitted under,
        // written once with the claim (VIBE-3660, second part). After a
        // restart it tells a cut subscription call, which nothing bills,
        // from one an API key may have billed.
        dispatch_billing: Some(billing.wire().to_owned()),
        request_id: identity.request_id.clone(),
        operation_id: Some(identity.operation_id.clone()),
        principal_id: Some(identity.principal.clone()),
        organization_id: identity.organization.clone(),
        payload_digest: Some(identity.payload_digest.clone()),
        request_class: Some(identity.request_class.clone()),
        catalog_revision: Some(catalog_revision),
        received_at_us: i64::try_from(now_ms.saturating_mul(1000)).unwrap_or(i64::MAX),
        ingress: "uds".to_owned(),
        route: "served".to_owned(),
        attribution: serde_json::to_string(&identity.attribution).ok(),
        ..Default::default()
    }
}

/// The claim row of the call `context` serves: its identity, and the billing
/// of the pool that serves it, both read from the route context, so the
/// handler names neither.
fn claim_row_of(
    context: &NativeRouteContext,
    catalog_revision: String,
    now_ms: u64,
) -> hv_inference::store::request::RequestRow {
    let billing = run_budget::PoolBilling::of(context);
    claim_row(context.identity(), catalog_revision, billing, now_ms)
}

/// Claim custody and acknowledge its durable row before the caller dispatches.
/// The index serializes concurrent requests within this daemon. A dropped
/// future retains custody; only a confirmed failure before commit releases it.
pub async fn claim_before_dispatch(
    state: &crate::state::StateStore,
    operations: &Arc<operations::NativeOperations>,
    request: &InferenceRequest,
    context: &NativeRouteContext,
    now_ms: u64,
) -> Result<operations::OperationClaim, operations::Decision> {
    let identity = context.identity();
    let key = identity.operation_key();
    let claim = operations.claim(
        key.clone(),
        &identity.payload_digest,
        &identity.request_id,
        || durable_match(state, &key),
    )?;
    let mut display = refused_row(request, identity, 0, ControlsReceipt::default(), now_ms);
    let lineage = display.lineage.as_mut().expect("native lineage");
    lineage.route = crate::inference_outcome::RouteReason::Unknown;
    identity.stamp(lineage, true);
    let row = claim_row_of(context, request.catalog_revision.0.to_string(), now_ms);
    #[cfg(feature = "test-support")]
    if std::env::var("HV_CP17_SEAM").as_deref() == Ok("dispatch_before_commit") {
        return Ok(claim.defer_commit(state.clone(), row, display));
    }
    // Test-only barrier: both independent processes finish their optimistic
    // lookup before either INSERT. The database must arbitrate this race.
    #[cfg(feature = "test-support")]
    if let (Ok(root), Ok(racer)) = (
        std::env::var("HV_CP17_ROOT"),
        std::env::var("HV_CP17_RACER"),
    ) {
        let root = std::path::Path::new(&root);
        std::fs::write(root.join(format!("ready-{racer}")), b"ready").expect("race ready");
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            while !root.join("race-go").exists() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("race barrier released");
    }
    let writer = state.clone();
    let committed =
        tokio::task::spawn_blocking(move || writer.commit_native_record(&row, display)).await;
    if let Ok(Err(error)) = &committed {
        use hv_inference::store::{Refusal, StoreError};
        match error.downcast_ref::<StoreError>() {
            Some(StoreError::Refused(Refusal::OperationInCustody)) => {
                claim.reject();
                return Err(operations::Decision::DurableInCustody);
            }
            Some(StoreError::Refused(Refusal::OperationConflict)) => {
                claim.reject();
                return Err(operations::Decision::DurableConflict);
            }
            _ => {}
        }
    }
    if !matches!(committed, Ok(Ok(()))) {
        // A failed acknowledgement can follow a successful commit. Keep the
        // claim uncertain, so even that window cannot produce a second call.
        return Err(operations::Decision::RecordUnavailable);
    }
    #[cfg(feature = "test-support")]
    if let Ok(marker) = std::env::var("HV_CP17_PAUSE_AFTER_COMMIT") {
        std::fs::write(marker, identity.request_id.as_bytes()).expect("proof marker");
        std::future::pending::<()>().await;
    }
    Ok(claim.with_durable_record(state.clone(), identity.request_id.clone()))
}

/// The row a native-route request refused before dispatch leaves: route
/// `refused`, `status`, the receipt, and the call's identity (never holding
/// its operation). A request-log row only: nothing was dispatched, so no
/// usage fact is delivered for it.
pub fn refused_row(
    request: &InferenceRequest,
    identity: &NativeIdentity,
    status: u16,
    controls: ControlsReceipt,
    now_ms: u64,
) -> crate::state::RequestLog {
    let model = request.model.model.as_str().to_owned();
    let mut lineage = crate::inference_outcome::RequestLineage {
        version: crate::inference_outcome::REQUEST_LINEAGE_VERSION,
        request_id: identity.request_id.clone(),
        route: crate::inference_outcome::RouteReason::Refused,
        controls: Some(controls),
        ..Default::default()
    };
    identity.stamp(&mut lineage, false);
    crate::state::RequestLog {
        ts_ms: now_ms,
        model: model.clone(),
        requested_model: model,
        status,
        session_id: request
            .session
            .as_ref()
            .map(|session| session.as_str().to_owned())
            .unwrap_or_default(),
        lineage: Some(lineage),
        ..Default::default()
    }
}

/// The row a dispatched native-route call leaves when the serve loop
/// answered it without a stream (a non-2xx status before any body, or a
/// capacity refusal): route `unserved`, the status, the receipt as far as
/// it got and the call's identity. Nothing was generated, so the row does
/// not hold the operation, and no usage fact is minted for it here.
pub fn unserved_row(
    request: &InferenceRequest,
    context: &NativeRouteContext,
    status: u16,
    started_ms: u64,
    now_ms: u64,
) -> crate::state::RequestLog {
    let model = request.model.model.as_str().to_owned();
    let mut lineage = crate::inference_outcome::RequestLineage {
        version: crate::inference_outcome::REQUEST_LINEAGE_VERSION,
        request_id: context.request_id().to_owned(),
        route: crate::inference_outcome::RouteReason::Unserved,
        controls: Some(context.receipt()),
        ..Default::default()
    };
    context.identity().stamp(&mut lineage, false);
    crate::state::RequestLog {
        ts_ms: started_ms,
        model: model.clone(),
        requested_model: model,
        status,
        duration_ms: now_ms.saturating_sub(started_ms),
        session_id: request
            .session
            .as_ref()
            .map(|session| session.as_str().to_owned())
            .unwrap_or_default(),
        lineage: Some(lineage),
        ..Default::default()
    }
}

/// The response header an answer re-served from the operation index
/// carries: the original's request id.
pub const RECONCILED_HEADER: &str = "hv-inference-reconciled";

/// The answer to a repeat of an operation the route holds (L24 A02): a
/// conflict or an operation in custody is refused before dispatch, typed,
/// naming the original, and leaves a `refused` row with the call's identity;
/// a settled original opens with `Redelivered` and its metadata lines are
/// re-served, `200`, under the [`RECONCILED_HEADER`], with one arrival audit.
/// No path here reaches the serve loop or a provider.
pub fn operation_response(
    state: &crate::state::StateStore,
    request: &InferenceRequest,
    identity: &NativeIdentity,
    decision: operations::Decision,
    now_ms: u64,
) -> Response {
    use operations::Decision;
    let (refusal, detail) = match decision {
        Decision::Reconcile { request_id, lines } => {
            let mut row = refused_row(request, identity, 200, ControlsReceipt::default(), now_ms);
            if let Some(lineage) = row.lineage.as_mut() {
                lineage.route = crate::inference_outcome::RouteReason::Redelivered;
                lineage.original_request_id = Some(request_id.clone());
            }
            state.record_request(row);
            return reconciled_response(request, identity, &request_id, &lines);
        }
        Decision::DurableInCustody => (
            NativeRefusal::OperationInCustody,
            format!("operation {} is in durable custody; no dispatch occurred", identity.operation_id),
        ),
        Decision::DurableConflict => (
            NativeRefusal::OperationConflict,
            format!("operation {} has a prior request with another payload digest; no dispatch occurred", identity.operation_id),
        ),
        Decision::RecordUnavailable => (
            NativeRefusal::RecordUnavailable,
            "the durable request record is unavailable; no dispatch occurred".to_owned(),
        ),
        Decision::Conflict { request_id } => (
            NativeRefusal::OperationConflict,
            format!(
                "operation {} is held by request {request_id} with another payload digest",
                identity.operation_id
            ),
        ),
        Decision::InCustody {
            request_id,
            custody,
        } => (
            NativeRefusal::OperationInCustody,
            format!(
                "operation {} {} as request {request_id}; it is not dispatched again",
                identity.operation_id,
                custody.describe()
            ),
        ),
    };
    state.record_request(refused_row(
        request,
        identity,
        refusal.site().status,
        ControlsReceipt::default(),
        now_ms,
    ));
    refusal_response(refusal, None, None, &detail)
}

/// A settled original's recorded lines, re-served after one `Redelivered`
/// marker: `200` NDJSON whose head names the original's request id. Zero
/// upstream calls, no content replay and no fresh usage or attempt fact.
pub fn reconciled_response(
    request: &InferenceRequest,
    identity: &NativeIdentity,
    original_request_id: &str,
    recorded: &[u8],
) -> Response {
    let marker = InferenceEvent::Redelivered {
        original_request_id: Id::new(original_request_id).expect("serve-loop request id"),
        request_id: Id::new(&identity.request_id).expect("serve-loop request id"),
        operation_id: request.operation_id.clone(),
        content: RedeliveredContent::MetadataOnly,
    };
    let mut bytes = line(&marker);
    bytes.extend_from_slice(recorded);
    let mut response = Response::new(Body::from(bytes));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(EVENT_STREAM_MEDIA_TYPE),
    );
    if let Ok(value) = axum::http::HeaderValue::from_str(original_request_id) {
        response.headers_mut().insert(RECONCILED_HEADER, value);
    }
    response
}

/// The request-scoped context of one native-route request, carried into the
/// serve loop as a request extension.
#[derive(Debug)]
pub struct NativeRouteContext {
    /// What the body sent to the provider held (VIBE-3682), for the terminal
    /// log line; zeros until the route sets it.
    request_shape: Mutex<RequestShape>,
    ledger: StripLedger,
    base: ControlsReceipt,
    capability_epoch: Option<u64>,
    before: HashMap<String, (Option<f64>, Option<f64>)>,
    /// The names of the accounts an API key serves ([`api_key_account_names`]).
    api_key_accounts: HashSet<String>,
    attempts: Mutex<Vec<NativeAttempt>>,
    recorded: tokio::sync::Notify,
    reasoning: Mutex<ReasoningState>,
    /// What the usage sink did with the call's fact, once the stream asked
    /// it ([`PersonalUsageSink::record`]); `None` until then, and for a call
    /// whose stream never got that far.
    usage_fact: Mutex<Option<UsageFact>>,
    /// Wakes whoever waits for the note above ([`Self::usage_fact_within`]).
    fact_noted: tokio::sync::Notify,
    /// Whether the call's stream has a usage sink, so that a fact will be
    /// noted for it ([`Self::expect_usage_fact`]).
    fact_expected: std::sync::atomic::AtomicBool,
    /// The call's ingress identity: the serve loop takes its request id, so
    /// the outcome's `request_id` is the request record's, and stamps it on
    /// every row it writes for the call.
    identity: NativeIdentity,
    /// The body's twin with the provider's cache marks, and where it may be
    /// sent ([`Self::marked_body_for`]); `None` for a call the route does not
    /// mark.
    cache_twin: Mutex<Option<CacheTwin>>,
}

/// A marked call's two bodies (THR-FR-17): the plain one the serve loop
/// starts from, its twin with the cache marks, and the first account the loop
/// asked the twin for.
struct CacheTwin {
    plain: Bytes,
    marked: Bytes,
    first_account: Option<String>,
}

/// Counts and the account's name only: the two bodies are a person's
/// conversation and never go into a debug line.
impl std::fmt::Debug for CacheTwin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CacheTwin")
            .field("plain_bytes", &self.plain.len())
            .field("marked_bytes", &self.marked.len())
            .field("first_account", &self.first_account)
            .finish()
    }
}

/// What the body sent to the provider held, counted (VIBE-3682): the
/// request's replayed reasoning blocks, forwarded and refused, and its
/// messages by role as sent. No content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestShape {
    /// Reasoning blocks replayed byte for byte.
    pub reasoning_forwarded: u64,
    /// Reasoning parts not replayed (custody did not hold them).
    pub reasoning_refused: u64,
    /// `user` messages in the body.
    pub user_messages: u64,
    /// `assistant` messages in the body.
    pub assistant_messages: u64,
}

/// The [`RequestShape`] of a planned and rendered request (VIBE-3682).
pub fn request_shape(plan: &Plan, rendered: &Rendered) -> RequestShape {
    let mut shape = RequestShape {
        user_messages: rendered.user_messages,
        assistant_messages: rendered.assistant_messages,
        ..RequestShape::default()
    };
    for disposition in &plan.reasoning {
        match disposition {
            ReasoningDisposition::ForwardedVerbatim { .. } => {
                shape.reasoning_forwarded = shape.reasoning_forwarded.saturating_add(1);
            }
            ReasoningDisposition::Refused { .. } => {
                shape.reasoning_refused = shape.reasoning_refused.saturating_add(1);
            }
        }
    }
    shape
}

/// VIBE-3682 part 1a: the provider's refusal categories (its refusal page,
/// read 23 Nov 2026). An unknown category is logged as `other` and never as
/// itself.
const STOP_CATEGORIES: &[&str] = &[
    "cyber",
    "bio",
    "frontier_llm",
    "reasoning_extraction",
    "general_harms",
];

/// The category of a stop as a closed word for the "native call ended"
/// line: a provider category, `other` for an unknown one, `uncategorized`
/// when stop_details named none, `no_details` when stop_details was null and
/// `absent` when none was read. The explanation never reaches the line.
fn stop_category_word(details: &StopDetails) -> &'static str {
    match details {
        StopDetails::Absent => "absent",
        StopDetails::Null => "no_details",
        StopDetails::Category(None) => "uncategorized",
        StopDetails::Category(Some(word)) => STOP_CATEGORIES
            .iter()
            .copied()
            .find(|known| *known == word)
            .unwrap_or("other"),
    }
}

/// The provider's stop words the terminal line names as they are
/// (VIBE-3682). Any other word is logged as `other`.
const STOP_WORDS: &[&str] = &[
    "end_turn",
    "max_tokens",
    "tool_use",
    "stop_sequence",
    "refusal",
    "pause_turn",
    "model_context_window_exceeded",
];

/// How many characters of an unknown stop word the line keeps.
const STOP_RAW_CHARS: usize = 64;

/// The stop word the terminal line logs, from a closed set (VIBE-3682
/// review, class C). The provider's string is never written raw into a
/// person-read log: a known word is logged as itself, an absent one as
/// `none`, and any other as `other` with the word itself beside it, cut to
/// [`STOP_RAW_CHARS`] characters (a cut word ends in `~`) and escaped so
/// it holds printable ASCII and no space.
fn stop_word(raw: Option<&str>) -> (&'static str, Option<String>) {
    let Some(word) = raw else {
        return ("none", None);
    };
    if let Some(known) = STOP_WORDS.iter().copied().find(|known| *known == word) {
        return (known, None);
    }
    let mut shown = String::new();
    for c in word.chars().take(STOP_RAW_CHARS) {
        if c == ' ' {
            shown.push_str("\\u{20}");
        } else {
            shown.extend(c.escape_default());
        }
    }
    if word.chars().nth(STOP_RAW_CHARS).is_some() {
        shown.push('~');
    }
    ("other", Some(shown))
}

/// One opaque block held for this request. The scope is the token carried by
/// the block's own `OpaqueReasoning` event.
#[derive(Clone, Debug)]
pub struct HeldReasoning {
    /// The custody reference.
    pub block_ref: Id,
    /// The block's production scope, when it carried one.
    pub scope: Option<String>,
    /// The provider bytes held by custody.
    pub bytes: Vec<u8>,
}

#[derive(Default, Debug)]
struct ReasoningState {
    current_scope: Option<String>,
    held: Vec<HeldReasoning>,
    dropped: HashSet<String>,
    replay: Vec<ReplayDisposition>,
}

/// Mint the stable opaque scope token for one served placement.
pub fn reasoning_scope_token(served_model: &str, engine: Engine, placement_scope: &str) -> String {
    let mut digest = sha2::Sha256::new();
    digest.update(b"hypervibe.reasoning-scope\0");
    digest.update(served_model.as_bytes());
    digest.update([0]);
    digest.update(hv_contracts::model::WireEnum::wire(engine).as_bytes());
    digest.update([0]);
    digest.update(placement_scope.as_bytes());
    let digest = hex::encode(digest.finalize());
    // `Part::Reasoning.scope` is a bounded `Name`; keep the opaque token
    // below that contract's 64-byte ceiling while retaining 240 bits.
    format!("rs_{}", &digest[..60])
}

impl NativeRouteContext {
    /// A context whose pre-dispatch receipt is `base`, whose accounts'
    /// utilisation before dispatch is `before`, whose catalogue revision
    /// (the T2 capability epoch the controls were validated under) is
    /// `capability_epoch`, and whose call is `identity`.
    pub fn new(
        base: ControlsReceipt,
        before: HashMap<String, (Option<f64>, Option<f64>)>,
        capability_epoch: Option<u64>,
        identity: NativeIdentity,
    ) -> Self {
        Self {
            request_shape: Mutex::new(RequestShape::default()),
            ledger: StripLedger::new(),
            base,
            capability_epoch,
            before,
            api_key_accounts: HashSet::new(),
            attempts: Mutex::new(Vec::new()),
            recorded: tokio::sync::Notify::new(),
            reasoning: Mutex::new(ReasoningState::default()),
            usage_fact: Mutex::new(None),
            fact_noted: tokio::sync::Notify::new(),
            fact_expected: std::sync::atomic::AtomicBool::new(false),
            identity,
            cache_twin: Mutex::new(None),
        }
    }

    /// Give the call its marked twin: `plain` is the body the serve loop
    /// starts from, `marked` the same body with the provider's cache marks.
    pub fn set_marked_body(&self, plain: Bytes, marked: Bytes) {
        *self.cache_twin.lock() = Some(CacheTwin {
            plain,
            marked,
            first_account: None,
        });
    }

    /// The marked twin, when this attempt may send it: the attempt goes to
    /// the call's first account (the first one this is asked for), and
    /// `current`, the body the serve loop holds for the attempt, is still the
    /// plain body byte for byte. `None` for an attempt replayed to another
    /// account (a cache written there is one the conversation's next call
    /// does not read), for a body the loop rewrote (a strip, a reasoning
    /// block dropped for the account), and for a call with no twin: the
    /// attempt then sends what the loop holds, with no mark.
    pub fn marked_body_for(&self, account: &str, current: &[u8]) -> Option<Bytes> {
        let mut state = self.cache_twin.lock();
        let twin = state.as_mut()?;
        let first = twin.first_account.get_or_insert_with(|| account.to_owned());
        (first.as_str() == account && twin.plain.as_ref() == current).then(|| twin.marked.clone())
    }

    /// Take a rendered call's marked twin, when it has one
    /// ([`Self::set_marked_body`]), and answer the body the budgets hold the
    /// call for: the twin with its marks, the longer of the two bodies and
    /// the one the first attempt sends, or the plain body of a call that is
    /// not marked.
    pub fn take_marked_twin<'a>(&self, rendered: &'a Rendered) -> &'a [u8] {
        match rendered.marked_body.as_deref() {
            Some(marked) => {
                self.set_marked_body(
                    Bytes::copy_from_slice(&rendered.body),
                    Bytes::copy_from_slice(marked),
                );
                marked
            }
            None => &rendered.body,
        }
    }

    /// The two bodies of one attempt on `account`, each prepared for the
    /// account's `scope` ([`Self::prepare_reasoning_body`]): the body the
    /// serve loop holds, and beside it the call's marked twin when this
    /// attempt may send it ([`Self::marked_body_for`], asked on the body as
    /// the loop holds it, before it is prepared).
    pub fn prepare_attempt_bodies(
        &self,
        account: &str,
        body: &[u8],
        scope: String,
    ) -> (Bytes, Option<Bytes>) {
        let marked = self
            .marked_body_for(account, body)
            .map(|marked| Bytes::from(self.prepare_reasoning_body(&marked, scope.clone())));
        (
            Bytes::from(self.prepare_reasoning_body(body, scope)),
            marked,
        )
    }

    /// Whether an API-key account can serve this call: the pool holds one.
    pub fn api_key_can_serve(&self) -> bool {
        !self.api_key_accounts.is_empty()
    }

    /// Whether the serving attempt recorded so far ran on an API key.
    pub fn served_on_api_key(&self) -> bool {
        self.attempts
            .lock()
            .iter()
            .rev()
            .find(|attempt| attempt.serves())
            .is_some_and(|attempt| attempt.capacity_class() == CapacityClass::ApiKey)
    }

    /// Note what the usage sink did with the call's fact, and wake whoever
    /// waits for it.
    pub fn note_usage_fact(&self, fact: UsageFact) {
        *self.usage_fact.lock() = Some(fact);
        self.fact_noted.notify_waiters();
    }

    /// What [`Self::note_usage_fact`] noted, if the stream asked the sink.
    pub fn usage_fact(&self) -> Option<UsageFact> {
        *self.usage_fact.lock()
    }

    /// Say that the call's stream has a usage sink, so that a fact will be
    /// noted for it (VIBE-3219): also when the caller hangs up mid-stream,
    /// where the fact is written off the stream a moment later.
    pub fn expect_usage_fact(&self) {
        self.fact_expected
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a fact will be noted for the call ([`Self::expect_usage_fact`]).
    pub fn usage_fact_expected(&self) -> bool {
        self.fact_expected.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// What the usage sink did with the call's fact, waiting up to `wait`
    /// for the note; `None` when nothing was noted in that time.
    pub async fn usage_fact_within(&self, wait: Duration) -> Option<UsageFact> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            // Made before the read: a note between the read and the wait
            // still wakes it.
            let noted = self.fact_noted.notified();
            if let Some(fact) = self.usage_fact() {
                return Some(fact);
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return None;
            }
            let _ = tokio::time::timeout(deadline - now, noted).await;
        }
    }

    /// The same context, knowing which accounts an API key serves, so an
    /// attempt on one of them outside the paid lane is recorded as API-key
    /// capacity and never as a subscription (VIBE-3166).
    pub fn with_api_key_accounts(mut self, names: HashSet<String>) -> Self {
        self.api_key_accounts = names;
        self
    }

    /// Record what the body sent to the provider held (VIBE-3682).
    pub fn set_request_shape(&self, shape: RequestShape) {
        *self.request_shape.lock() = shape;
    }

    /// What the body sent to the provider held; zeros until set.
    pub fn request_shape(&self) -> RequestShape {
        *self.request_shape.lock()
    }

    /// Attach the request's held opaque blocks before the serve loop starts.
    pub fn set_reasoning_replay(&self, _request_scope: Option<String>, held: Vec<HeldReasoning>) {
        let mut state = self.reasoning.lock();
        state.held = held;
    }

    /// Set the scope of the placement selected for the current attempt.
    pub fn set_serving_scope(&self, scope: String) {
        self.reasoning.lock().current_scope = Some(scope);
    }

    /// The scope of the placement that served this call.
    pub fn reasoning_scope(&self) -> Option<String> {
        self.reasoning.lock().current_scope.clone()
    }

    /// Remove held opaque blocks whose own scope differs from the selected
    /// placement. The body is rebuilt before the first upstream byte.
    pub fn prepare_reasoning_body(&self, body: &[u8], scope: String) -> Vec<u8> {
        let mut state = self.reasoning.lock();
        state.current_scope = Some(scope.clone());
        let stale: Vec<HeldReasoning> = state
            .held
            .iter()
            .filter(|held| {
                held.scope
                    .as_deref()
                    .is_some_and(|held_scope| held_scope != scope.as_str())
            })
            .cloned()
            .collect();
        if stale.is_empty() {
            return body.to_vec();
        }
        for held in &stale {
            let key = held.block_ref.as_str().to_owned();
            if state.dropped.insert(key) {
                state.replay.push(ReplayDisposition::DroppedScopeChanged {
                    artefact: hv_contracts::ident::Opaque::new(held.block_ref.as_str())
                        .expect("an id always fits the opaque artefact bound"),
                    artefact_scope: held.scope.clone(),
                });
            }
        }
        let stale_values: Vec<serde_json::Value> = stale
            .iter()
            .filter_map(|held| serde_json::from_slice(&held.bytes).ok())
            .collect();
        let Some(mut value) = serde_json::from_slice::<serde_json::Value>(body).ok() else {
            return b"{}".to_vec();
        };
        fn remove(value: &mut serde_json::Value, stale: &[serde_json::Value]) {
            match value {
                serde_json::Value::Array(items) => {
                    items.retain(|item| !stale.iter().any(|candidate| candidate == item));
                    for item in items {
                        remove(item, stale);
                    }
                }
                serde_json::Value::Object(fields) => {
                    for item in fields.values_mut() {
                        remove(item, stale);
                    }
                }
                _ => {}
            }
        }
        remove(&mut value, &stale_values);
        serde_json::to_vec(&value).unwrap_or_default()
    }

    /// Replay dispositions recorded while preparing the upstream body.
    pub fn replay(&self) -> Vec<ReplayDisposition> {
        self.reasoning.lock().replay.clone()
    }

    /// The request id the serve loop takes for this call: minted once by
    /// the route before dispatch, or the remote listener's.
    pub fn request_id(&self) -> &str {
        &self.identity.request_id
    }

    /// The call's ingress identity.
    pub fn identity(&self) -> &NativeIdentity {
        &self.identity
    }

    /// Stamp a row the serve loop wrote for this call: the controls receipt
    /// and the call's identity.
    pub fn stamp(&self, lineage: &mut crate::inference_outcome::RequestLineage) {
        lineage.controls = Some(self.receipt());
        self.identity.stamp(lineage, true);
    }

    /// The strip ledger the serve loop writes.
    pub fn ledger(&self) -> &StripLedger {
        &self.ledger
    }

    /// The receipt: the pre-dispatch decisions plus every strip the serve
    /// loop recorded.
    pub fn receipt(&self) -> ControlsReceipt {
        let mut receipt = self.base.clone();
        let mut stripped = receipt.stripped.clone().into_inner();
        for entry in self.ledger.stripped_controls() {
            if !stripped.contains(&entry) && stripped.len() < CONTROLS_MAX {
                stripped.push(entry);
            }
        }
        receipt.stripped = BoundedVec::new(stripped).unwrap_or_default();
        receipt
    }

    /// Record one attempt row the serve loop wrote; `after` is the account's
    /// utilisation once the attempt's response was read.
    pub fn observe(&self, log: &crate::state::RequestLog, after: (Option<f64>, Option<f64>)) {
        let lineage = log.lineage.clone().unwrap_or_default();
        let attempt = NativeAttempt {
            request_id: lineage.request_id.clone(),
            operation_id: lineage.operation_id.clone().unwrap_or_default(),
            upstream_attempt: lineage.upstream_attempt,
            account: log.account.clone(),
            paid: log.paid,
            api_key: !log.paid && self.api_key_accounts.contains(&log.account),
            model: log.model.clone(),
            status: log.status,
            duration_ms: log.duration_ms,
            recorded_ms: log.ts_ms,
            settlement: lineage.settlement,
            settled_micros: lineage.settled_cost_micros,
            before: self
                .before
                .get(&log.account)
                .copied()
                .unwrap_or((None, None)),
            after,
            parked: lineage.parked,
            header_stage: None,
            usage: Some(AttemptUsage {
                input: log.input_tokens,
                output: log.output_tokens,
                cache_read: log.cache_read_tokens,
                cache_creation: log.cache_creation_tokens,
                fast: log.fast,
                whole: log.outcome.as_ref().is_some_and(|outcome| {
                    outcome.usage_completeness == crate::quota::UsageCompleteness::Definitive
                }),
            }),
        };
        self.push(attempt);
    }

    /// Record an attempt that ended at the header stage (BEY-7675): the
    /// body tap never sees it, so the serve loop reports it here, at
    /// `now_ms`, with its cost basis unknown, never free.
    pub fn observe_header_stage(&self, end: &HeaderStageEnd<'_>, now_ms: u64) {
        let reason = match (end.status, end.timed_out) {
            (Some(status), _) => format!("http_{status}"),
            (None, true) => "timeout".to_owned(),
            (None, false) => "transport".to_owned(),
        };
        self.push(NativeAttempt {
            request_id: end.request_id.to_owned(),
            operation_id: self.identity.operation_id.clone(),
            upstream_attempt: u16::try_from(end.attempt_ordinal.saturating_add(1))
                .unwrap_or(u16::MAX),
            account: end.account.to_owned(),
            paid: end.paid,
            api_key: !end.paid && self.api_key_accounts.contains(end.account),
            model: end.model.to_owned(),
            status: end.status.unwrap_or(0),
            duration_ms: now_ms.saturating_sub(end.started_ms),
            recorded_ms: now_ms,
            settlement: crate::inference_outcome::SettlementStatus::Unknown,
            settled_micros: None,
            before: (None, None),
            after: (None, None),
            parked: false,
            header_stage: Some(reason),
            usage: None,
        });
    }

    fn push(&self, attempt: NativeAttempt) {
        self.attempts.lock().push(attempt);
        self.recorded.notify_one();
    }

    /// The attempts recorded so far, in record order.
    pub fn attempts(&self) -> Vec<NativeAttempt> {
        self.attempts.lock().clone()
    }

    /// The attempts recorded so far, waiting up to `wait` for the serving
    /// attempt's record ([`NativeAttempt::serves`]); an attempt replaced
    /// before content, or one that ended at the header stage, does not end
    /// the wait.
    pub async fn attempts_after(&self, wait: Duration) -> Vec<NativeAttempt> {
        let deadline = tokio::time::Instant::now() + wait;
        loop {
            {
                let attempts = self.attempts.lock();
                if attempts.iter().any(NativeAttempt::serves) {
                    return attempts.clone();
                }
            }
            let now = tokio::time::Instant::now();
            if now >= deadline {
                return self.attempts.lock().clone();
            }
            let _ = tokio::time::timeout(deadline - now, self.recorded.notified()).await;
        }
    }
}

/// Parts per million of a utilisation fraction in `[0, 1]`.
fn ppm(fraction: f64) -> Option<u32> {
    if !fraction.is_finite() {
        return None;
    }
    let scaled = (fraction.clamp(0.0, 1.0) * 1_000_000.0).round();
    // In [0, 1e6] after the clamp, so the cast cannot truncate.
    Some(scaled as u32)
}

/// The cost basis of one attempt: a paid attempt's money is its settled
/// micros (on the fact); a subscription attempt reports the window
/// utilisation it moved, and its allocated fee as unknown, because the edge
/// does not compute the subscription allocation (Throttle's economics does,
/// platform-side). An attempt that ended at the header stage was never
/// measured: its basis is `unknown`, with no fee and no movement, never
/// free (BEY-7675).
pub fn cost_basis(attempt: &NativeAttempt) -> AttemptCostBasis {
    if attempt.header_stage.is_some() {
        return AttemptCostBasis {
            basis: CostBasisKind::Unknown,
            allocated_fee: None,
            quota_movement: QuotaMovements::default(),
        };
    }
    if attempt.paid {
        return AttemptCostBasis {
            basis: CostBasisKind::Paid,
            allocated_fee: None,
            quota_movement: QuotaMovements::default(),
        };
    }
    if attempt.api_key {
        // The provider bills an API-key call directly. Throttle settled
        // nothing for it and it moved no subscription window, so the basis
        // is unknown, never a subscription and never free (VIBE-3166). The
        // list-price estimate lives on the call's usage fact.
        return AttemptCostBasis {
            basis: CostBasisKind::Unknown,
            allocated_fee: None,
            quota_movement: QuotaMovements::default(),
        };
    }
    let mut movement = Vec::new();
    for (window, before, after) in [
        (QuotaWindow::FiveHour, attempt.before.0, attempt.after.0),
        (QuotaWindow::SevenDay, attempt.before.1, attempt.after.1),
    ] {
        if let (Some(before), Some(after)) = (before.and_then(ppm), after.and_then(ppm)) {
            // `ppm` clamps to the whole window, so the bound always holds;
            // a reading that did not would be reported as unknown.
            if let Ok(moved) = QuotaMovement::new(window, before, after) {
                movement.push(moved);
            }
        }
    }
    AttemptCostBasis {
        basis: CostBasisKind::Subscription,
        allocated_fee: None,
        // One movement per window by construction (the two windows above).
        quota_movement: QuotaMovements::new(movement).unwrap_or_default(),
    }
}

/// One recorded attempt as the port's attempt fact. `serving` is the
/// decoder's usage and `cache_write` its cache write by billed lifetime
/// ([`stream::SseDecoder::cache_write_buckets`]), which only the serving
/// attempt ([`NativeAttempt::serves`]) carries as its counters; every other
/// attempt's counters are unknown.
pub fn attempt_fact(
    attempt: &NativeAttempt,
    number: u32,
    requested: &ModelRef,
    serving: Option<&Usage>,
    cache_write: &[CacheWriteBucket],
) -> AttemptFact {
    use crate::inference_outcome::SettlementStatus as Observed;
    let served = attempt.serves();
    let settled_micros = match attempt.settlement {
        Observed::Exact | Observed::Conservative => attempt
            .settled_micros
            .and_then(|micros| i64::try_from(micros).ok()),
        _ => None,
    };
    let counters = match (served, serving) {
        (true, Some(usage)) => NativeCounters {
            input: usage.input_tokens,
            cache_read: usage.cache_read_tokens,
            cache_write: cache_write.to_vec(),
            output: usage.output_tokens,
            reasoning: usage.reasoning_tokens,
            reported_total_input: None,
        },
        _ => NativeCounters::default(),
    };
    AttemptFact {
        attempt: if attempt.upstream_attempt == 0 {
            number
        } else {
            u32::from(attempt.upstream_attempt)
        },
        owner: AttemptOwner::Throttle,
        served_model: served.then(|| ModelRef {
            pool: requested.pool.clone(),
            model: Name::new(&attempt.model).unwrap_or_else(|_| requested.model.clone()),
            effort: requested.effort.clone(),
        }),
        capacity_class: Some(attempt.capacity_class()),
        terminal_reason: (!served).then(|| terminal_reason(attempt)),
        started_unix_ms: Some(attempt.recorded_ms.saturating_sub(attempt.duration_ms)),
        duration_ms: Some(attempt.duration_ms),
        counters,
        settled_micros,
        cost_basis: Some(cost_basis(attempt)),
    }
}

/// Why an attempt that is not the serving one ended: its header-stage
/// reason, [`REPLACED_BEFORE_CONTENT`], or its status.
fn terminal_reason(attempt: &NativeAttempt) -> String {
    match &attempt.header_stage {
        Some(reason) => reason.clone(),
        None if attempt.parked => REPLACED_BEFORE_CONTENT.to_owned(),
        None => format!("http_{}", attempt.status),
    }
}

/// Every recorded attempt as the port's attempt fact, in record order: the
/// facts the stream reports as `Attempt` events and `Completed` lists in
/// `outcome.attempts`. `usage` and `cache_write` are the stream's; only the
/// serving attempt carries them.
pub fn attempt_facts(
    attempts: &[NativeAttempt],
    requested: &ModelRef,
    usage: &Usage,
    cache_write: &[CacheWriteBucket],
) -> Vec<AttemptFact> {
    attempts
        .iter()
        .enumerate()
        .map(|(index, attempt)| {
            let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
            attempt_fact(attempt, number, requested, Some(usage), cache_write)
        })
        .collect()
}

/// The outcome of a completed call: the served model and usage the stream
/// reported, the serve loop's request id, the receipt and every recorded
/// attempt with its cost basis.
/// The provider's refusal for the outcome (VIBE-3682 part 1b; integration's
/// contract member 050c66d7ef67): present only beside [`StopReason::Refused`],
/// its category a closed word (an unknown word is [`RefusalCategory::Other`]
/// and is never forwarded; none named, a null stop_details or none read is
/// [`RefusalCategory::Unstated`]) and its explanation the decoder's cleaned,
/// bounded text, absent when there is none.
fn provider_refusal(decoder: &SseDecoder) -> Option<ProviderRefusal> {
    if decoder.stop_reason().and_then(stop_reason_of) != Some(StopReason::Refused) {
        return None;
    }
    let category = match decoder.stop_details() {
        StopDetails::Category(Some(word)) => match word.as_str() {
            "cyber" => RefusalCategory::Cyber,
            "bio" => RefusalCategory::Bio,
            "frontier_llm" => RefusalCategory::FrontierLlm,
            "reasoning_extraction" => RefusalCategory::ReasoningExtraction,
            "general_harms" => RefusalCategory::GeneralHarms,
            _ => RefusalCategory::Other,
        },
        StopDetails::Category(None) | StopDetails::Null | StopDetails::Absent => {
            RefusalCategory::Unstated
        }
    };
    Some(ProviderRefusal {
        category,
        explanation: decoder
            .refusal_explanation()
            .and_then(|text| ShortText::new(text).ok()),
    })
}

/// The closed [`StopReason`] for a provider's own stop word (VIBE-3682 item
/// 2). A word this writer does not know claims nothing: the outcome's
/// `stop` stays absent, never a guess.
pub fn stop_reason_of(word: &str) -> Option<StopReason> {
    match word {
        "end_turn" => Some(StopReason::EndTurn),
        "max_tokens" => Some(StopReason::OutputLimit),
        "tool_use" => Some(StopReason::ToolUse),
        "stop_sequence" => Some(StopReason::StopSequence),
        "refusal" => Some(StopReason::Refused),
        _ => None,
    }
}

pub fn outcome(
    request: &InferenceRequest,
    decoder: &SseDecoder,
    context: &NativeRouteContext,
    attempts: &[NativeAttempt],
    now_ms: u64,
) -> InferenceOutcome {
    let usage = decoder.usage();
    let facts = attempt_facts(
        attempts,
        &request.model,
        &usage,
        &decoder.cache_write_buckets(),
    );
    let paid: Vec<&AttemptFact> = facts
        .iter()
        .filter(|fact| fact.capacity_class == Some(CapacityClass::Overflow))
        .collect();
    let settlement = (!paid.is_empty()).then(|| {
        let all_settled = paid.iter().all(|fact| fact.settled_micros.is_some());
        Settlement {
            micros: if all_settled {
                Some(paid.iter().filter_map(|fact| fact.settled_micros).sum())
            } else {
                None
            },
            status: if all_settled {
                SettlementStatus::Settled
            } else {
                SettlementStatus::Pending
            },
            as_of_unix_ms: Some(now_ms),
        }
    });
    let receipt = context.receipt();
    let stripped_betas = receipt
        .stripped
        .iter()
        .filter(|entry| entry.control == Control::Betas)
        .filter_map(|entry| entry.item.as_ref().map(|item| item.as_str().to_owned()))
        .collect();
    let serving = attempts.iter().rev().find(|attempt| attempt.serves());
    InferenceOutcome {
        served_model: decoder.served_model_ref(),
        usage,
        request_id: serving
            .or_else(|| attempts.last())
            .and_then(|attempt| Id::new(&attempt.request_id).ok()),
        route: Some(ServedRoute {
            pool: request.model.pool.as_str().to_owned(),
            lane: serving.map(|attempt| {
                if attempt.paid {
                    "paid".to_owned()
                } else {
                    "subscription".to_owned()
                }
            }),
            capacity_class: serving.map(NativeAttempt::capacity_class),
            attempts: u32::try_from(attempts.len()).unwrap_or(u32::MAX),
            stripped_betas,
            reasoning_scope: context.reasoning_scope(),
            capability_epoch: context.capability_epoch,
        }),
        cache: None,
        attempts: facts,
        settlement,
        turn_key: request.attribution.turn_key.clone(),
        controls: receipt,
        replay: context.replay(),
        stop: decoder.stop_reason().and_then(stop_reason_of),
        refusal: provider_refusal(decoder),
    }
}

/// The pre-dispatch receipt of an admitted request.
pub fn base_receipt(plan: &Plan) -> ControlsReceipt {
    ControlsReceipt {
        forwarded: BoundedVec::new(plan.forwarded.clone()).unwrap_or_default(),
        refused: BoundedVec::empty(),
        stripped: BoundedVec::new(plan.stripped.clone()).unwrap_or_default(),
        reasoning: BoundedVec::new(
            plan.reasoning
                .iter()
                .take(REASONING_DISPOSITIONS_MAX)
                .cloned()
                .collect(),
        )
        .unwrap_or_default(),
    }
}

/// Collect the held opaque blocks and their own scope tokens for the route
/// context. The provider body can drop them after placement selection.
pub fn held_reasoning(request: &InferenceRequest, plan: &Plan) -> Vec<HeldReasoning> {
    let mut held = Vec::new();
    let mut part_index = 0u32;
    for message in &request.messages {
        for part in message.parts() {
            if let hv_contracts::ports::inference::Part::Reasoning {
                block_ref, scope, ..
            } = part
            {
                if let Some(bytes) = plan.held.get(&part_index) {
                    held.push(HeldReasoning {
                        block_ref: block_ref.clone(),
                        scope: scope.as_ref().map(|scope| scope.as_str().to_owned()),
                        bytes: bytes.clone(),
                    });
                }
            }
            part_index = part_index.saturating_add(1);
        }
    }
    held
}

/// The receipt a refused request's row carries: the refused control, or the
/// refused open-turn part.
pub fn refused_receipt(request: &InferenceRequest, refusal: &Refusal) -> ControlsReceipt {
    let refused = refusal
        .control
        .map(|control| {
            vec![RefusedControl {
                control,
                item: None,
                reason: refusal.refusal,
            }]
        })
        .unwrap_or_default();
    let reasoning = refusal
        .part_index
        .and_then(|index| reasoning_ref_at(request, index))
        .map(|block_ref| {
            vec![ReasoningDisposition::Refused {
                block_ref,
                reason: refusal.refusal,
            }]
        })
        .unwrap_or_default();
    ControlsReceipt {
        forwarded: BoundedVec::empty(),
        refused: BoundedVec::new(refused).unwrap_or_default(),
        stripped: BoundedVec::empty(),
        reasoning: BoundedVec::new(reasoning).unwrap_or_default(),
    }
}

fn reasoning_ref_at(request: &InferenceRequest, index: u32) -> Option<Id> {
    request
        .messages
        .iter()
        .flat_map(|message| message.parts().iter())
        .nth(usize::try_from(index).ok()?)
        .and_then(|part| match part {
            hv_contracts::ports::inference::Part::Reasoning { block_ref, .. } => {
                Some(block_ref.clone())
            }
            _ => None,
        })
}

/// The status a request-log row carries when the native route's caller hung
/// up before the response head (the conventional "client closed request").
pub const CLIENT_CLOSED_STATUS: u16 = 499;

/// Armed across the native route's in-process dispatch, until the serve loop
/// answers the response head. When the caller hangs up first (it closes the
/// socket on its own interrupt or first-event timeout), the handler future is
/// dropped with the serve loop's: every admission and concurrency slot
/// releases through its own RAII guard, and this guard writes the call's
/// one durable row: route `interrupted`, status [`CLIENT_CLOSED_STATUS`],
/// never completed, usage dropped and effect unknown (the provider may have
/// started), the receipt as far as it got. No usage fact is minted: the
/// cost is unknown, never free (Rocket! wire review (a), BEY-7522 wave 1 PR 3).
/// The row carries the serve loop's request id (the route assigns it once,
/// before dispatch, [`NativeRouteContext::request_id`]; the guard never
/// mints one) and the call's identity (operation id, request class,
/// attribution, payload digest), so it joins the abandoned attempt's
/// records by key (L24 A02).
pub struct HeadGuard {
    state: crate::state::StateStore,
    model: String,
    session: String,
    context: Arc<NativeRouteContext>,
    started_ms: u64,
    armed: bool,
}

impl HeadGuard {
    /// Arm the guard for `request`, dispatched at `started_ms`.
    pub fn arm(
        state: crate::state::StateStore,
        request: &InferenceRequest,
        context: Arc<NativeRouteContext>,
        started_ms: u64,
    ) -> Self {
        Self {
            state,
            model: request.model.model.as_str().to_owned(),
            session: request
                .session
                .as_ref()
                .map(|session| session.as_str().to_owned())
                .unwrap_or_default(),
            context,
            started_ms,
            armed: true,
        }
    }

    /// The serve loop answered the head: the call's own records take over.
    pub fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for HeadGuard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        use crate::inference_outcome::{
            AttemptOutcome, EffectEvidence, FailureKind, FailureStage, RecoveryAction,
        };
        let now = crate::state::now_ms_pub();
        let mut lineage = crate::inference_outcome::RequestLineage {
            version: crate::inference_outcome::REQUEST_LINEAGE_VERSION,
            request_id: self.context.request_id().to_owned(),
            route: crate::inference_outcome::RouteReason::Interrupted,
            controls: Some(self.context.receipt()),
            ..Default::default()
        };
        // The call's identity, so the row joins its attempt records by key
        // and holds the operation (it was handed to the serve loop).
        self.context.identity().stamp(&mut lineage, true);
        self.state.record_request(crate::state::RequestLog {
            ts_ms: self.started_ms,
            model: self.model.clone(),
            requested_model: self.model.clone(),
            status: CLIENT_CLOSED_STATUS,
            outcome: Some(AttemptOutcome {
                version: 1,
                stage: FailureStage::UpstreamHeaders,
                failure: Some(FailureKind::Delivery),
                semantic_terminal: crate::quota::SseSemanticTerminal::Absent,
                usage_completeness: crate::quota::UsageCompleteness::Dropped,
                clean_eof: false,
                consumer_cancelled: Some(true),
                effect: EffectEvidence::Unknown,
                recovery: RecoveryAction::Cancelled,
            }),
            delivered_output_tokens: None,
            cancellation_origin: Some(crate::request_timing::CancellationOrigin::Consumer),
            duration_ms: now.saturating_sub(self.started_ms),
            session_id: self.session.clone(),
            lineage: Some(lineage),
            ..Default::default()
        });
    }
}

/// The `Failed` reason that ends a stream whose next event no line can
/// carry within [`INFERENCE_EVENT_LINE_MAX_BYTES`]: an existing
/// `exec.exit_reasons` value, not retryable (the same call would produce the
/// same event). Aggregate retention has its own typed refusal row below.
pub const LINE_BOUND_REASON: &str = "event_too_large";

/// The `Failed` reason for a stream that crosses either aggregate retention
/// setting. The bound detail stays in the refusal log; the wire reason is the
/// registered refusal row.
pub const STREAM_RETENTION_REASON: &str = "stream_retention_exceeded";

/// Log an event refused by the line bound.
fn warn_line_bound(refused: LineTooLarge) {
    tracing::warn!(
        bound = INFERENCE_EVENT_LINE_MAX_BYTES,
        kind = refused.kind,
        bytes = refused.bytes,
        reason = LINE_BOUND_REASON,
        "an hv.inference/1 event would pass the INFERENCE_EVENT_LINE_MAX_BYTES line bound; the stream ends with a typed Failed"
    );
}

fn warn_stream_retention(exceeded: stream::RetentionExceeded, request_id: &str) {
    let bound = match exceeded.bound {
        stream::RetentionBound::Bytes => "retained_bytes_max",
        stream::RetentionBound::Events => "events_max",
    };
    tracing::warn!(
        bound,
        observed = exceeded.observed,
        limit = exceeded.limit,
        request_id,
        reason = STREAM_RETENTION_REASON,
        "an hv.inference/1 stream exceeded its aggregate retention bound; the stream ends with a typed Failed"
    );
}

/// `facts` as `Attempt` lines, in order, up to the first that no line can
/// carry within the bound, which is returned (the stream then ends).
fn attempt_lines(facts: &[AttemptFact]) -> (Vec<u8>, Option<LineTooLarge>) {
    let mut out = Vec::new();
    for fact in facts {
        match lines(&InferenceEvent::Attempt(fact.clone())) {
            Ok(lines) => out.extend(lines.concat()),
            Err(refused) => return (out, Some(refused)),
        }
    }
    (out, None)
}

/// Stores each opaque block as the stream reaches it and turns decoder
/// steps into NDJSON lines.
struct Emitter {
    custody: Option<Arc<ReasoningCustody>>,
    principal: String,
    session: Option<String>,
    scope: Option<String>,
    fallback_model: String,
    request_id: String,
    /// The stream's terminal `Failed`, held until every attempt's fact is
    /// on the stream: no other event follows it.
    failed: Option<InferenceEvent>,
    /// The stream was ended here (the line bound), so the provider's stream
    /// is abandoned rather than read to its end.
    cut: bool,
}

impl Emitter {
    /// End the stream at the line bound: its terminal is the bound's
    /// `Failed`, unless a provider failure is already held.
    fn refuse(&mut self, refused: LineTooLarge) {
        warn_line_bound(refused);
        self.failed.get_or_insert(InferenceEvent::Failed {
            reason: hv_contracts::ident::Name::new(LINE_BOUND_REASON).expect("static refusal name"),
            retryable: false,
        });
        self.cut = true;
    }

    /// End the stream at an aggregate retention bound. The upstream body is
    /// dropped by the caller after this flag stops the decoder loop.
    fn refuse_retention(&mut self, exceeded: stream::RetentionExceeded) {
        warn_stream_retention(exceeded, &self.request_id);
        self.failed.get_or_insert(InferenceEvent::Failed {
            reason: hv_contracts::ident::Name::new(STREAM_RETENTION_REASON)
                .expect("static refusal name"),
            retryable: false,
        });
        self.cut = true;
    }

    /// `event` as its lines; `None` for an event no line can carry within
    /// the bound, which ends the stream.
    fn encode(&mut self, event: &InferenceEvent) -> Option<Vec<u8>> {
        match lines(event) {
            Ok(lines) => Some(lines.concat()),
            Err(refused) => {
                self.refuse(refused);
                None
            }
        }
    }

    /// `facts` as `Attempt` lines (BEY-7675), whatever terminal is held.
    fn report(&mut self, facts: &[AttemptFact]) -> Vec<u8> {
        let (out, refused) = attempt_lines(facts);
        if let Some(refused) = refused {
            self.refuse(refused);
        }
        out
    }

    fn emit(&mut self, step: Step, served_model: Option<&str>) -> Option<Vec<u8>> {
        if self.failed.is_some() {
            return None;
        }
        match step {
            Step::Event(event) => self.encode(&event),
            Step::Opaque(bytes) => {
                // No session: no reference is issued (fail closed). The
                // readable deltas already reached the client.
                let session = self.session.clone()?;
                let custody = self.custody.as_ref()?;
                let key = CustodyKey {
                    served_model: served_model
                        .unwrap_or(self.fallback_model.as_str())
                        .to_owned(),
                    engine: Engine::Native,
                    scope: self.scope.clone().unwrap_or_default(),
                    principal: self.principal.clone(),
                    session,
                };
                match custody.store(&key, &bytes, crate::state::now_ms_pub()) {
                    Ok(block_ref) => self.encode(&InferenceEvent::OpaqueReasoning {
                        bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
                        reasoning_scope: self.scope.clone(),
                        block_ref,
                    }),
                    Err(error) => {
                        tracing::warn!(%error, "reasoning block not taken into custody; no reference issued");
                        None
                    }
                }
            }
            Step::Stop => None,
            Step::Failed { reason, retryable } => {
                self.failed = Some(InferenceEvent::Failed { reason, retryable });
                None
            }
        }
    }
}

/// The `Attempt` lines of the attempts that settled before the serving
/// response's head and are not on the stream yet: every one recorded after
/// the first `reported`, up to the serving attempt's own record, whose
/// counters wait for the whole stream.
fn report_settled(
    emitter: &mut Emitter,
    context: &NativeRouteContext,
    requested: &ModelRef,
    reported: &mut usize,
) -> Vec<u8> {
    let attempts = context.attempts();
    let start = (*reported).min(attempts.len());
    let end = attempts[start..]
        .iter()
        .position(NativeAttempt::serves)
        .map_or(attempts.len(), |at| start + at);
    // None of these is the serving attempt: the stream's usage is not theirs.
    let facts = attempt_facts(&attempts[..end], requested, &Usage::default(), &[]);
    *reported = end;
    emitter.report(&facts[start..])
}

/// Leaves the interrupted fact of a call whose caller hung up mid-stream
/// (VIBE-3219). The stream owns it and tells it what the provider's stream
/// has carried so far. When the stream reaches its own end it asks the sink
/// itself and sets `asked`; when the stream is dropped before that, the
/// guard's drop writes the same fact a provider-side cut writes: the served
/// model and the usage seen so far, unknown where none was seen, and the
/// capacity that served the call. The write runs off the dropped stream, on
/// the runtime, and is noted on the call's context, so the call's
/// reservation is settled by a fact that exists. Outside a runtime nothing
/// can be written and nothing is noted.
struct CutGuard {
    usage: Option<Arc<dyn PersonalUsageSink>>,
    context: Arc<NativeRouteContext>,
    request: Arc<InferenceRequest>,
    served: Option<String>,
    seen: Usage,
    /// The stream asked the sink itself, or decided that no fact is written.
    asked: bool,
}

impl CutGuard {
    /// What the provider's stream has carried so far.
    fn see(&mut self, decoder: &SseDecoder) {
        self.served = decoder.served_model().map(str::to_owned);
        self.seen = decoder.usage();
    }

    /// The stream decides the call's fact itself from here: the guard's drop
    /// writes nothing.
    fn set_aside(&mut self) {
        self.asked = true;
    }
}

impl Drop for CutGuard {
    fn drop(&mut self) {
        if self.asked {
            return;
        }
        let Some(sink) = self.usage.take() else {
            return;
        };
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return;
        };
        let context = self.context.clone();
        let request = self.request.clone();
        let served = self.served.take();
        let seen = self.seen.clone();
        runtime.spawn(async move {
            // The serve loop records the serving attempt when the stream's
            // body is released; wait for that record as the stream's own end
            // does, bounded.
            let attempts = context.attempts_after(ATTEMPT_RECORD_WAIT).await;
            let capacity = attempts
                .iter()
                .rev()
                .find(|attempt| attempt.serves())
                .map(NativeAttempt::capacity_class);
            let request_id = fact_request_id(&attempts);
            let identity = context.identity().clone();
            let noting = context.clone();
            let written = tokio::task::spawn_blocking(move || {
                let fact = sink.record_interrupted_of(
                    &identity,
                    &request,
                    request_id.as_deref(),
                    served.as_deref(),
                    &seen,
                    capacity,
                );
                noting.note_usage_fact(fact);
            })
            .await;
            if written.is_err() {
                context.note_usage_fact(UsageFact::NotWritten);
            }
        });
    }
}

/// The serve loop's request id an interrupted call's fact is written with:
/// the serving attempt's, else the last attempt's, as a completed call's
/// outcome names it. None when no attempt was recorded. The run receipt
/// gives a fact to its call through this id.
fn fact_request_id(attempts: &[NativeAttempt]) -> Option<String> {
    attempts
        .iter()
        .rev()
        .find(|attempt| attempt.serves())
        .or_else(|| attempts.last())
        .and_then(|attempt| Id::new(&attempt.request_id).ok())
        .map(|id| id.as_str().to_owned())
}

/// The `200` NDJSON response for a dispatched request: the provider's SSE
/// stream decoded event by event, each attempt's fact as it settles, then
/// the terminal line. When the stream ends, `claim` settles the call's
/// operation with the stream's metadata lines (`ServedModel`, every
/// `Attempt`, the terminal), which an identical repeat is answered with; the
/// content lines are not kept. A stream dropped before its end leaves the
/// operation's effect unknown, and its usage fact is written all the same
/// (VIBE-3219): the provider bills what it wrote before the caller hung up.
// Eight parameters: the personal usage sink (S10) joined the route context,
// custody, claim and limits the dispatch already passes through; a struct
// would only rename the seam.
#[allow(clippy::too_many_arguments)]
pub fn stream_response(
    upstream: Response,
    request: InferenceRequest,
    context: Arc<NativeRouteContext>,
    custody: Option<Arc<ReasoningCustody>>,
    principal: String,
    claim: operations::OperationClaim,
    usage: Option<Arc<dyn PersonalUsageSink>>,
    limits: StreamLimits,
) -> Response {
    let mut emitter = Emitter {
        custody,
        principal,
        session: request
            .session
            .as_ref()
            .map(|session| session.as_str().to_owned()),
        scope: context.reasoning_scope(),
        fallback_model: request.model.model.as_str().to_owned(),
        request_id: context.request_id().to_owned(),
        failed: None,
        cut: false,
    };
    // The request is shared with the guard that writes a cut call's fact.
    let request = Arc::new(request);
    if usage.is_some() {
        context.expect_usage_fact();
    }
    let mut guard = CutGuard {
        usage: usage.clone(),
        context: context.clone(),
        request: request.clone(),
        served: None,
        seen: Usage::default(),
        asked: false,
    };
    // After the head every failure is one terminal `Failed` line, the last
    // line of the stream: never a second status. Every attempt's fact comes
    // before it (BEY-7675).
    let stream = async_stream::stream! {
        let mut data = upstream.into_body().into_data_stream();
        let mut decoder = SseDecoder::new(&request.model);
        // How many of the context's attempts the stream has reported.
        let mut reported = 0usize;
        // The metadata lines the operation settles with.
        let mut record: Vec<u8> = Vec::new();
        let mut open = true;
        // VIBE-3629 M2: when the route last sent a byte. While the provider's
        // stream is open and nothing else is sent (a tool call's input is
        // held whole until its block stops; a thinking block may send no
        // delta), a reader that takes liveness lines hears one at least every
        // `liveness_every`, so its idle bound does not end the call.
        let mut last_sent = tokio::time::Instant::now();
        while open && !emitter.cut {
            let next = match limits.liveness_every {
                Some(every) => {
                    let quiet = every.saturating_sub(last_sent.elapsed());
                    match tokio::time::timeout(quiet, data.next()).await {
                        Ok(next) => next,
                        Err(_) => {
                            yield Ok::<Bytes, std::convert::Infallible>(Bytes::from_static(
                                hv_contracts::ports::inference::INFERENCE_LIVENESS_LINE,
                            ));
                            last_sent = tokio::time::Instant::now();
                            continue;
                        }
                    }
                }
                None => data.next().await,
            };
            let decoded = match next {
                Some(Ok(chunk)) => decoder.push_limited(&chunk, limits),
                // The provider's stream ended (or failed): what remains.
                _ => {
                    open = false;
                    decoder.finish_limited(limits)
                }
            };
            // Before any of the chunk's lines is sent: a caller that hangs
            // up at one of them leaves a fact with what this chunk carried.
            guard.see(&decoder);
            let stream::LimitedDecode { steps, exceeded } = decoded;
            for step in steps {
                let head = matches!(step, Step::Event(InferenceEvent::ServedModel(_)));
                let served = decoder.served_model().map(str::to_owned);
                if let Some(bytes) = emitter.emit(step, served.as_deref()) {
                    if head {
                        record.extend_from_slice(&bytes);
                    }
                    last_sent = tokio::time::Instant::now();
                    yield Ok(Bytes::from(bytes));
                }
                if head && !emitter.cut {
                    // The attempts that ended before this response's head
                    // follow `ServedModel`, which stays first.
                    let bytes = report_settled(&mut emitter, &context, &request.model, &mut reported);
                    if !bytes.is_empty() {
                        record.extend_from_slice(&bytes);
                        yield Ok(Bytes::from(bytes));
                    }
                }
                if emitter.cut {
                    break;
                }
            }
            if !emitter.cut {
                if let Some(exceeded) = exceeded {
                    emitter.refuse_retention(exceeded);
                }
            }
        }
        // Release the serve loop's body so it records the serving attempt,
        // then wait for that record (bounded) and report every attempt not
        // yet on the stream before the terminal line.
        drop(data);
        let attempts = context.attempts_after(ATTEMPT_RECORD_WAIT).await;
        let facts = attempt_facts(
            &attempts,
            &request.model,
            &decoder.usage(),
            &decoder.cache_write_buckets(),
        );
        let bytes = emitter.report(&facts[reported.min(facts.len())..]);
        if !bytes.is_empty() {
            record.extend_from_slice(&bytes);
            yield Ok(Bytes::from(bytes));
        }
        // From here the stream decides the call's fact itself: a caller that
        // hangs up during a write below does not get a second one.
        guard.set_aside();
        // A stream that ends with its own `failed` line (the line bound, a
        // retention bound, a provider's error event) leaves the interrupted
        // fact below, as a stream the provider cut does: the provider bills
        // what it wrote before the failure (VIBE-3458).
        let failed = emitter.failed.take();
        let terminal = match failed {
            None if decoder.stopped() => {
                let completed = outcome(
                    &request,
                    &decoder,
                    &context,
                    &attempts,
                    crate::state::now_ms_pub(),
                );
                if let Some(sink) = usage.clone() {
                    let identity = context.identity().clone();
                    let request_for_sink = request.clone();
                    let outcome_for_sink = completed.clone();
                    // Noted where it is written: a caller that hangs up
                    // during the write drops this stream, not the write.
                    let noting = context.clone();
                    let fact = tokio::task::spawn_blocking(move || {
                        let fact = sink.record(&identity, &request_for_sink, &outcome_for_sink);
                        noting.note_usage_fact(fact);
                        fact
                    })
                    .await
                    .unwrap_or(UsageFact::NotWritten);
                    context.note_usage_fact(fact);
                }
                InferenceEvent::Completed(completed)
            }
            failed => {
                // An interrupted call leaves its fact too (VIBE-3092 K6):
                // the usage the stream carried, unknown where it did not.
                if let Some(sink) = usage.clone() {
                    let identity = context.identity().clone();
                    let request_for_sink = request.clone();
                    let served = decoder.served_model().map(str::to_owned);
                    let seen = decoder.usage();
                    let capacity = attempts
                        .iter()
                        .rev()
                        .find(|attempt| attempt.serves())
                        .map(NativeAttempt::capacity_class);
                    let request_id = fact_request_id(&attempts);
                    let noting = context.clone();
                    let fact = tokio::task::spawn_blocking(move || {
                        let fact = sink.record_interrupted_of(
                            &identity,
                            &request_for_sink,
                            request_id.as_deref(),
                            served.as_deref(),
                            &seen,
                            capacity,
                        );
                        noting.note_usage_fact(fact);
                        fact
                    })
                    .await
                    .unwrap_or(UsageFact::NotWritten);
                    context.note_usage_fact(fact);
                }
                failed.unwrap_or(InferenceEvent::Interrupted)
            }
        };
        let last = match emitter.encode(&terminal) {
            Some(bytes) => bytes,
            // A `Completed` no line can carry: the bound's `Failed` instead.
            None => line(emitter.failed.as_ref().unwrap_or(&terminal)),
        };
        // The outcome is recorded before its line is sent: a caller that
        // hangs up now is answered with it on an identical repeat.
        record.extend_from_slice(&last);
        // VIBE-3682: one line for every call that ends, with the provider's
        // stop reason as a closed word (`stop_word`) and what its stream
        // held by kind. No content: a turn that ended with no answer says
        // from here whether text was sent and why the provider stopped.
        let seen = decoder.seen();
        let sent = context.request_shape();
        let (stop, stop_raw) = stop_word(decoder.stop_reason());
        tracing::info!(
            request_id = %context.request_id(),
            stop_reason = %stop,
            stop_raw = stop_raw.as_deref().map(tracing::field::display),
            stop_category = %stop_category_word(decoder.stop_details()),
            thinking = seen.thinking,
            redacted = seen.redacted,
            text = seen.text,
            text_bytes = seen.text_bytes,
            tool_use = seen.tool_use,
            other = seen.other,
            skipped = seen.skipped,
            req_reasoning_forwarded = sent.reasoning_forwarded,
            req_reasoning_refused = sent.reasoning_refused,
            req_user_messages = sent.user_messages,
            req_assistant_messages = sent.assistant_messages,
            "native call ended"
        );
        claim.settle(record);
        yield Ok(Bytes::from(last));
    };
    let mut response = Response::new(Body::from_stream(stream));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(EVENT_STREAM_MEDIA_TYPE),
    );
    response
}

/// What the route answers a dispatched call whose serve loop answered
/// without a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnservedAnswer {
    /// The pool has no capacity now: the port's capacity answer, with the
    /// operation's claim released. The caller may send the same operation
    /// again, and the engine does.
    Capacity,
    /// The model service's own intake refused the call after its claim,
    /// before any provider attempt (VIBE-4059): the port's capacity answer
    /// under [`CapacityCause::Concurrency`], with the intake's Retry-After,
    /// and the claim released as a refusal.
    LocalCapacity,
    /// A failed call: the attempts' lines and one `Failed` line under this
    /// status. The engine sends nothing again on it.
    Failed(StatusCode),
}

/// The answer for `status` after `attempts`: the serve loop's 429 (no
/// account can take the call now) is the capacity answer, and every other
/// status is a failed call.
///
/// One 429 is a failed call too: the one that follows an attempt on a
/// metered lane (the overflow lane, or a key billed per call) that was sent
/// and never answered: its header stage ended by a timeout or a transport
/// end, or the serve loop replaced it before any content reached the route.
/// That attempt may still be billed, and the capacity answer would have the
/// engine send the same operation again, to be billed a second time. It is
/// answered as the transport end it was (502), which the engine never sends
/// again. On a prepaid subscription account nothing is billed twice, so the
/// capacity answer and the retry it allows stay.
pub fn unserved_answer(status: StatusCode, attempts: &[NativeAttempt]) -> UnservedAnswer {
    if status != StatusCode::TOO_MANY_REQUESTS {
        return UnservedAnswer::Failed(status);
    }
    if metered_attempt_unanswered(attempts) {
        UnservedAnswer::Failed(StatusCode::BAD_GATEWAY)
    } else {
        UnservedAnswer::Capacity
    }
}

/// The header that names a typed refusal of the serve pipeline
/// (`IngressRefusal::render`), and the prefix of the intake's own codes.
const PIPELINE_REFUSAL_HEADER: &str = "x-throttle-refusal";
const INGRESS_REFUSAL_PREFIX: &str = "ingress_";

/// The answer for `status` with its `headers` after `attempts`
/// ([`unserved_answer`], plus VIBE-4059): a 503 the serve pipeline's own
/// intake made (`x-throttle-refusal: ingress_…`), retryable (it carries a
/// `Retry-After`), after NO provider attempt, is
/// [`UnservedAnswer::LocalCapacity`]. A 503 after an attempt, or with no
/// intake code, is a provider's answer and stays a failed call.
pub fn unserved_answer_with(
    status: StatusCode,
    headers: &HeaderMap,
    attempts: &[NativeAttempt],
) -> UnservedAnswer {
    if status == StatusCode::SERVICE_UNAVAILABLE
        && attempts.is_empty()
        && headers.contains_key(header::RETRY_AFTER)
        && ingress_refusal_code(headers).is_some()
    {
        return UnservedAnswer::LocalCapacity;
    }
    unserved_answer(status, attempts)
}

/// The intake's refusal code in `headers`, when the serve pipeline's intake
/// made the answer.
fn ingress_refusal_code(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(PIPELINE_REFUSAL_HEADER)
        .and_then(|value| value.to_str().ok())
        .filter(|code| code.starts_with(INGRESS_REFUSAL_PREFIX))
}

/// The reason word of a call that ended failed after an attempt on an
/// account billed per call was sent and never answered (CAD-3799): the
/// engine prints its own sentence for it, and the call is marked not
/// retryable, because sending the same call again is what can be billed
/// twice.
pub const METERED_UNANSWERED_REASON: &str = "metered_attempt_unanswered";

/// Whether one of `attempts` was on an account billed per call (the paid
/// overflow lane, or a key billed per call) and was sent and never
/// answered: its header stage ended by a timeout or a transport end, or the
/// serve loop replaced it before any content reached the route. Such an
/// attempt may still be billed. An attempt on a subscription account never
/// counts, so a call whose attempts were all on subscription accounts never
/// carries [`METERED_UNANSWERED_REASON`].
pub fn metered_attempt_unanswered(attempts: &[NativeAttempt]) -> bool {
    attempts.iter().any(|attempt| {
        (attempt.paid || attempt.api_key)
            && (attempt.parked
                || matches!(
                    attempt.header_stage.as_deref(),
                    Some("timeout" | "transport")
                ))
    })
}

/// Answer a dispatched call whose serve loop answered without a stream, and
/// end its claim with that answer ([`unserved_answer`]): the capacity answer
/// releases the claim as a refusal, a failed call releases it as known.
pub fn answer_unserved(
    claim: operations::OperationClaim,
    status: StatusCode,
    headers: &HeaderMap,
    request: &InferenceRequest,
    context: &NativeRouteContext,
) -> Response {
    match unserved_answer_with(status, headers, &context.attempts()) {
        UnservedAnswer::Capacity => {
            claim.release_refused();
            capacity_response(headers, "the pool has no capacity for this call now")
        }
        UnservedAnswer::LocalCapacity => {
            claim.release_refused();
            // The detail is the intake's own refusal code, a machine word.
            let code = ingress_refusal_code(headers).unwrap_or(INGRESS_REFUSAL_PREFIX);
            capacity_response_with(CapacityCause::Concurrency, headers, code)
        }
        UnservedAnswer::Failed(status) => {
            claim.release();
            failed_response(status, request, context)
        }
    }
}

/// A dispatched request whose serve loop answered something other than a
/// stream or a capacity refusal: the fact of every attempt it made, as
/// `Attempt` lines (BEY-7675), then one `Failed` line. Its reason is the
/// status's (`upstream_status_<status>`, retryable for a server error),
/// except after an attempt on an account billed per call that was sent and
/// never answered ([`metered_attempt_unanswered`]): then it is
/// [`METERED_UNANSWERED_REASON`], not retryable, whichever of the three roads
/// (the serve loop's "no capacity", a transport end, the request's time
/// spent) ended the call.
pub fn failed_response(
    status: StatusCode,
    request: &InferenceRequest,
    context: &NativeRouteContext,
) -> Response {
    let facts = attempt_facts(&context.attempts(), &request.model, &Usage::default(), &[]);
    let (mut body, refused) = attempt_lines(&facts);
    let event = match refused {
        Some(refused) => {
            warn_line_bound(refused);
            InferenceEvent::Failed {
                reason: hv_contracts::ident::Name::new(LINE_BOUND_REASON)
                    .expect("static refusal name"),
                retryable: false,
            }
        }
        None if metered_attempt_unanswered(&context.attempts()) => InferenceEvent::Failed {
            reason: hv_contracts::ident::Name::new(METERED_UNANSWERED_REASON)
                .expect("static reason word"),
            retryable: false,
        },
        None => InferenceEvent::Failed {
            reason: hv_contracts::ident::Name::new(&format!("upstream_status_{}", status.as_u16()))
                .expect("HTTP status is a bounded integer"),
            retryable: status.is_server_error(),
        },
    };
    body.extend(line(&event));
    let mut response = Response::new(Body::from(body));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static(EVENT_STREAM_MEDIA_TYPE),
    );
    response
}

/// The doctor row `inference.native-route`: whether the route is on and
/// where its socket is.
pub fn doctor_verdict(settings: &crate::config::InferenceConfig) -> (bool, String) {
    if !settings.native_route {
        return (
            true,
            "native route off (inference.native_route = false); hv.inference/1 is not served"
                .to_owned(),
        );
    }
    let socket = settings.socket_path.as_ref().map_or_else(
        || "the composition root's default ($HYPER_HOME/run/hv-inferenced.sock)".to_owned(),
        |path| path.display().to_string(),
    );
    let remote = settings.remote_server.as_ref().map_or_else(
        || "not a team member (inference.remote.server unset)".to_owned(),
        |server| {
            format!(
                "remote-client to {server}, session lease {} s, client journal retention {} s",
                settings.session_lease_secs, settings.client_journal_retention_secs
            )
        },
    );
    (
        true,
        format!(
            "native route on; socket {socket}; reasoning custody retention {} s, {} bytes, {} blocks; {remote}",
            settings.reasoning_block_retention_secs,
            settings.reasoning_block_max_bytes,
            settings.reasoning_blocks_max_count
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inference_outcome::SettlementStatus as Observed;

    fn attempt(paid: bool, status: u16) -> NativeAttempt {
        NativeAttempt {
            request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned(),
            operation_id: "018f6b1e-7c3a-7d4e-9f00-0123456789ab".to_owned(),
            upstream_attempt: 1,
            account: "acct-1".to_owned(),
            paid,
            api_key: false,
            model: "claude-sonnet-4-6".to_owned(),
            status,
            duration_ms: 40,
            recorded_ms: 1_000,
            settlement: Observed::Included,
            settled_micros: None,
            before: (Some(0.10), None),
            after: (Some(0.12), None),
            parked: false,
            header_stage: None,
            usage: None,
        }
    }

    fn identity() -> NativeIdentity {
        NativeIdentity {
            operation_id: "018f6b1e-7c3a-7d4e-9f00-0123456789ab".to_owned(),
            request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455".to_owned(),
            request_class: "main".to_owned(),
            principal: "local:1000".to_owned(),
            organization: None,
            attribution: hv_contracts::ports::inference::Attribution::default(),
            payload_digest: payload_digest(b"{}"),
            catalog_revision: String::new(),
        }
    }

    /// The headers of a real intake refusal, as the serve pipeline renders
    /// them (`x-throttle-refusal`, `Retry-After`, `x-should-retry`).
    fn intake_refusal_headers(refusal: crate::ingress_manifest::IngressRefusal) -> HeaderMap {
        refusal.render(7).headers().clone()
    }

    /// VIBE-4059: a 503 the serve pipeline's own intake made after the claim,
    /// before any provider attempt, is the port's capacity answer under
    /// `concurrency`, with the intake's Retry-After; every retryable intake
    /// refusal is.
    #[test]
    fn a_local_intake_refusal_with_no_attempt_is_the_capacity_answer() {
        use crate::ingress_manifest::IngressRefusal;
        for refusal in [
            IngressRefusal::StreamsSaturated,
            IngressRefusal::BytesSaturated,
            IngressRefusal::ParseSaturated,
            IngressRefusal::ParseTimeout,
        ] {
            let headers = intake_refusal_headers(refusal);
            assert_eq!(
                unserved_answer_with(StatusCode::SERVICE_UNAVAILABLE, &headers, &[]),
                UnservedAnswer::LocalCapacity,
                "OBSERVED a failed call for the intake refusal {}; EXPECTED the capacity answer",
                refusal.code()
            );
        }
        let response = capacity_response_with(
            CapacityCause::Concurrency,
            &intake_refusal_headers(IngressRefusal::ParseTimeout),
            "ingress_parse_timeout",
        );
        assert_eq!(response.status(), CAPACITY_STATUS);
        assert_eq!(
            response
                .headers()
                .get(header::RETRY_AFTER)
                .and_then(|value| value.to_str().ok()),
            Some("7")
        );
    }

    /// VIBE-4059's counterexamples: a provider's own 503 (after an attempt,
    /// or with no intake code) stays a failed call, as does an intake code
    /// after an attempt and an intake refusal that is not retryable.
    #[test]
    fn a_real_upstream_503_stays_a_failed_call() {
        use crate::ingress_manifest::IngressRefusal;
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let mut plain = HeaderMap::new();
        plain.insert(header::RETRY_AFTER, HeaderValue::from_static("7"));
        assert_eq!(
            unserved_answer_with(unavailable, &plain, &[attempt(false, 503)]),
            UnservedAnswer::Failed(unavailable),
            "a provider's 503 after an attempt"
        );
        assert_eq!(
            unserved_answer_with(unavailable, &plain, &[]),
            UnservedAnswer::Failed(unavailable),
            "a 503 with no intake code"
        );
        assert_eq!(
            unserved_answer_with(
                unavailable,
                &intake_refusal_headers(IngressRefusal::ParseTimeout),
                &[attempt(false, 503)]
            ),
            UnservedAnswer::Failed(unavailable),
            "an intake code after a provider attempt"
        );
        let mut not_retryable = intake_refusal_headers(IngressRefusal::ParseTimeout);
        not_retryable.remove(header::RETRY_AFTER);
        assert_eq!(
            unserved_answer_with(unavailable, &not_retryable, &[]),
            UnservedAnswer::Failed(unavailable),
            "an intake refusal with no Retry-After"
        );
    }

    fn requested() -> ModelRef {
        ModelRef {
            pool: Name::new("claude").unwrap(),
            model: Name::new("claude-sonnet-4-6").unwrap(),
            effort: None,
        }
    }

    /// VIBE-3660, second part: the claim row says under which billing the
    /// call was admitted, in the store's own three words, so a restarted
    /// service can tell a cut subscription call from one an API key may
    /// have billed. The value is the gate's own, never the caller's.
    #[test]
    fn a_claim_row_carries_the_billing_its_call_was_admitted_under() {
        use run_budget::PoolBilling;
        for (billing, word) in [
            (PoolBilling::SubscriptionOnly, "subscription_only"),
            (PoolBilling::ApiKeyCanServe, "api_key_can_serve"),
            (PoolBilling::TeamSettled, "team_settled"),
        ] {
            let row = claim_row(&identity(), "7".to_owned(), billing, 5);
            assert_eq!(
                (
                    row.dispatch_billing.as_deref(),
                    row.route.as_str(),
                    row.outcome.as_deref(),
                    row.is_live_claim(),
                ),
                (Some(word), "served", None, true),
                "OBSERVED (billing, route, outcome, a claim) of the claim row of a call \
                 admitted under {billing:?}; EXPECTED the word {word:?} on a served claim"
            );
        }
    }

    /// The route hands the claim its context and nothing else: the claim
    /// row's billing is the context's own pool billing, and its identity the
    /// context's. A team's call is team-settled whatever accounts the pool
    /// holds.
    #[test]
    fn the_claim_row_of_a_call_takes_its_billing_and_its_identity_from_the_route_context() {
        for (organization, api_key, word) in [
            (None, false, "subscription_only"),
            (None, true, "api_key_can_serve"),
            (
                Some("0192a4c2-7d3e-7a10-8b2c-0000000000aa"),
                true,
                "team_settled",
            ),
        ] {
            let mut identity = identity();
            identity.organization = organization.map(str::to_owned);
            let mut context = NativeRouteContext::new(
                ControlsReceipt::default(),
                HashMap::new(),
                None,
                identity.clone(),
            );
            if api_key {
                context = context.with_api_key_accounts(HashSet::from(["main".to_owned()]));
            }
            let row = claim_row_of(&context, "7".to_owned(), 5);
            assert_eq!(
                (
                    row.dispatch_billing.as_deref(),
                    row.request_id.as_str(),
                    row.operation_id.as_deref(),
                    row.organization_id.as_deref(),
                    row.is_live_claim(),
                ),
                (
                    Some(word),
                    identity.request_id.as_str(),
                    Some(identity.operation_id.as_str()),
                    organization,
                    true,
                ),
                "OBSERVED (billing, request id, operation id, organization, a claim) of the \
                 claim row of a call with organization {organization:?} on a pool where an API \
                 key can serve = {api_key}; EXPECTED the context's own"
            );
        }
    }

    // req: THR-FR-108
    #[test]
    fn native_inference_refusal_rows_are_one_status_per_code() {
        let mut codes = std::collections::BTreeSet::new();
        for site in REFUSALS {
            assert!(codes.insert(site.code), "{} listed twice", site.code);
            assert_ne!(site.status, 429, "a capacity refusal is not a row");
        }
        for refusal in [
            InferenceRefusal::ReasoningRouteUnavailable,
            InferenceRefusal::ReasoningBlockUnavailable,
            InferenceRefusal::ControlUnsupportedByModel,
            InferenceRefusal::ControlUnsupportedByRoute,
            InferenceRefusal::FamilyOptionsInvalid,
        ] {
            assert_eq!(NativeRefusal::Inference(refusal).site().status, 422);
        }
        for (row, status, code) in [
            (
                InferenceRefusal::RequestInvalid,
                400,
                "native_request_invalid",
            ),
            (
                InferenceRefusal::OperationConflict,
                409,
                "operation_conflict",
            ),
            (
                InferenceRefusal::OperationInCustody,
                409,
                "operation_in_custody",
            ),
            (
                InferenceRefusal::StreamRetentionExceeded,
                422,
                "stream_retention_exceeded",
            ),
        ] {
            assert_eq!(NativeRefusal::Inference(row).site().status, status);
            assert_eq!(NativeRefusal::Inference(row).code(), code);
        }
        for refusal in [
            NativeRefusal::SocketOnly,
            NativeRefusal::UnknownPath,
            NativeRefusal::PeerNotAdmitted,
            NativeRefusal::CredentialPresented,
            NativeRefusal::MediaTypeRequired,
            NativeRefusal::RequestInvalid,
            NativeRefusal::RequestTooLarge,
            NativeRefusal::Disabled,
            NativeRefusal::CatalogUnavailable,
            NativeRefusal::OperationConflict,
            NativeRefusal::OperationInCustody,
        ] {
            assert_ne!(refusal.site().status, 500, "{refusal:?} is not registered");
        }
    }

    #[test]
    fn native_inference_identity_stamps_every_row_and_never_rewrites_its_request_id() {
        // The digest is over the frame as received: one byte changes it.
        assert_eq!(payload_digest(b"{}"), payload_digest(b"{}"));
        assert_ne!(payload_digest(b"{}"), payload_digest(b"{} "));
        assert!(payload_digest(b"{}").starts_with("sha256:"));
        assert_eq!(payload_digest(b"{}").len(), "sha256:".len() + 64);
        let identity = identity();
        let mut lineage = crate::inference_outcome::RequestLineage {
            request_id: "another-writer's-id".to_owned(),
            ..Default::default()
        };
        identity.stamp(&mut lineage, true);
        assert_eq!(
            lineage.operation_id.as_deref(),
            Some(identity.operation_id.as_str())
        );
        assert_eq!(lineage.request_id, "another-writer's-id", "never rewritten");
        let ingress = lineage.ingress.unwrap();
        assert_eq!(ingress.request_class, "main");
        assert_eq!(ingress.principal, "local:1000");
        assert_eq!(ingress.payload_digest, identity.payload_digest);
        assert!(ingress.holds_operation);
        // A conflict and an operation in custody are typed refusals.
        for (refusal, row) in [
            (
                NativeRefusal::OperationConflict,
                InferenceRefusal::OperationConflict,
            ),
            (
                NativeRefusal::OperationInCustody,
                InferenceRefusal::OperationInCustody,
            ),
        ] {
            assert_eq!(refusal.site().status, 409);
            let error: InferenceRequestRefusal =
                serde_json::from_slice(&refusal_body(refusal, None, None, "names req-1")).unwrap();
            assert_eq!(
                error,
                InferenceRequestRefusal {
                    refusal: row,
                    detail: ShortText::new("names req-1").unwrap(),
                }
            );
        }
    }

    #[test]
    fn native_inference_refusal_body_carries_the_typed_error() {
        let body = refusal_body(
            NativeRefusal::Inference(InferenceRefusal::ReasoningBlockUnavailable),
            None,
            Some(4),
            "a reasoning block of the open turn cannot be replayed",
        );
        // The body is the port's error itself: the client decodes it as one.
        let error: InferenceError = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            error,
            InferenceError::Refused {
                refusal: InferenceRefusal::ReasoningBlockUnavailable,
                control: None,
                part_index: Some(4),
            }
        );
        let credential: InferenceError = serde_json::from_slice(&refusal_body(
            NativeRefusal::CredentialPresented,
            None,
            None,
            "no credential on this route",
        ))
        .unwrap();
        assert_eq!(
            credential,
            InferenceError::NotAdmitted {
                reason: "local_socket_credential_presented: no credential on this route".to_owned(),
            }
        );
        let off: InferenceError =
            serde_json::from_slice(&refusal_body(NativeRefusal::Disabled, None, None, "off"))
                .unwrap();
        assert_eq!(off, InferenceError::Unreachable);
        let mut headers = HeaderMap::new();
        headers.insert(header::RETRY_AFTER, "7".parse().unwrap());
        let capacity = capacity_response(&headers, "5h window full");
        assert_eq!(capacity_problems(&capacity), Vec::<String>::new());
        assert_eq!(capacity.headers()[header::RETRY_AFTER], "7");
        // Twin: the classic edge's 429 is refused by the same check.
        let mut classic = capacity_response(&headers, "5h window full");
        *classic.status_mut() = StatusCode::TOO_MANY_REQUESTS;
        assert!(!capacity_problems(&classic).is_empty());
    }

    /// Why `response` is not the native route's capacity answer: `503`,
    /// never `429`, with a `Retry-After` header.
    fn capacity_problems(response: &Response) -> Vec<String> {
        let mut problems = Vec::new();
        if response.status() != StatusCode::SERVICE_UNAVAILABLE {
            problems.push(format!("status {} is not 503", response.status()));
        }
        if response.status() == StatusCode::TOO_MANY_REQUESTS {
            problems.push("a 429 on the native route".to_owned());
        }
        if !response.headers().contains_key(header::RETRY_AFTER) {
            problems.push("no Retry-After".to_owned());
        }
        problems
    }

    #[test]
    fn native_inference_selection_and_credentials_read_only_headers() {
        let mut headers = HeaderMap::new();
        assert!(!selects_v1(&headers));
        headers.insert(header::CONTENT_TYPE, MEDIA_TYPE.parse().unwrap());
        assert!(selects_v1(&headers));
        headers.insert(
            header::CONTENT_TYPE,
            "application/vnd.hypervibe.inference.v1+json; charset=utf-8"
                .parse()
                .unwrap(),
        );
        assert!(selects_v1(&headers));
        headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
        assert!(!selects_v1(&headers));
        assert!(!presents_credential(&headers));
        for name in ["authorization", "proxy-authorization", "x-api-key"] {
            let mut with = HeaderMap::new();
            with.insert(
                axum::http::HeaderName::from_static(name),
                "secret".parse().unwrap(),
            );
            assert!(presents_credential(&with), "{name}");
        }
    }

    #[test]
    fn native_inference_route_admits_only_anthropic_native_accounts() {
        assert!(serves_native_route(&Provider::Anthropic));
        assert!(serves_native_route(&Provider::AnthropicApi));
        for foreign in [
            Provider::Kimi,
            Provider::OpenAI,
            Provider::OpenRouter,
            Provider::DeepSeek,
        ] {
            assert!(!serves_native_route(&foreign), "{foreign:?}");
        }
    }

    // req: THR-FR-136
    #[test]
    fn the_placeholder_account_cannot_serve_the_native_route() {
        assert!(
            !account_serves_native_route(&Provider::Anthropic, false, false),
            "OBSERVED the placeholder counted as a native account; EXPECTED no account connected"
        );
        assert!(account_serves_native_route(
            &Provider::Anthropic,
            true,
            false
        ));
        assert!(account_serves_native_route(
            &Provider::Anthropic,
            false,
            true
        ));
        assert!(!account_serves_native_route(&Provider::OpenAI, true, false));
    }

    /// THR-FR-17: the attempt that served the call carries the stream's
    /// cache write by billed lifetime in its counters; an attempt that did
    /// not serve carries none (the control).
    // req: THR-FR-17
    #[test]
    fn the_serving_attempts_counters_carry_the_cache_write_by_lifetime() {
        let usage = Usage {
            input_tokens: Some(120),
            output_tokens: Some(10),
            cache_read_tokens: Some(30_000),
            cache_write_tokens: Some(2_700),
            ..Usage::default()
        };
        let buckets = [
            CacheWriteBucket {
                lifetime_s: Some(300),
                tokens: 2_000,
            },
            CacheWriteBucket {
                lifetime_s: Some(3_600),
                tokens: 700,
            },
        ];
        let served = attempt(false, 200);
        assert!(served.serves());
        let fact = attempt_fact(&served, 1, &requested(), Some(&usage), &buckets);
        assert_eq!(fact.counters.cache_write, buckets);
        assert_eq!(fact.counters.cache_read, Some(30_000));
        assert_eq!(fact.counters.input, Some(120));

        let refused = attempt(false, 529);
        assert!(!refused.serves());
        let fact = attempt_fact(&refused, 1, &requested(), Some(&usage), &buckets);
        assert!(fact.counters.cache_write.is_empty());
        assert_eq!(fact.counters, NativeCounters::default());
    }

    /// VIBE-3166: an attempt an API-key account served outside the paid lane
    /// is API-key capacity on the fact, with an unknown cost basis: never a
    /// subscription, never paid-and-settled, never free.
    #[test]
    fn an_api_key_attempt_is_api_key_capacity_with_an_unknown_cost_basis() {
        let mut served = attempt(false, 200);
        served.api_key = true;
        assert_eq!(served.capacity_class(), CapacityClass::ApiKey);
        let fact = attempt_fact(&served, 1, &requested(), None, &[]);
        assert_eq!(fact.capacity_class, Some(CapacityClass::ApiKey));
        assert_eq!(fact.settled_micros, None);
        let basis = fact.cost_basis.unwrap();
        assert_eq!(basis.basis, CostBasisKind::Unknown);
        assert_eq!(basis.allocated_fee, None);
        assert_eq!(basis.quota_movement, QuotaMovements::default());

        assert_eq!(
            attempt(true, 200).capacity_class(),
            CapacityClass::Overflow,
            "the paid lane stays overflow"
        );
        assert_eq!(
            attempt(false, 200).capacity_class(),
            CapacityClass::Subscription,
            "an attempt no API key served stays a subscription"
        );
    }

    /// VIBE-3166: on the team server an API-key attempt outside the paid lane
    /// settles as it did before: no attempt was paid, so the team budget
    /// burns nothing and the fact is written on the `subscription` basis
    /// with no amount. It never takes the list-price basis, which the team
    /// budget and the team usage read as paid overflow. (The API-key class
    /// and the list estimate reach the personal fact only.)
    #[test]
    fn a_team_call_an_api_key_attempt_served_never_takes_the_list_price_basis() {
        let mut served = attempt(false, 200);
        served.api_key = true;
        let observed = team_budget::observed(&served);
        assert!(
            !observed.paid && observed.served && observed.settled_micros.is_none(),
            "OBSERVED {observed:?}; EXPECTED a served attempt that is not paid and settles nothing"
        );
        let cost = hv_inference::team_budget::cost_of(&[observed], true);
        let hold = hv_inference::team_budget::Hold {
            organization_id: "22222222-2222-4222-8222-222222222222".to_owned(),
            pool: "overflow".to_owned(),
            kind: "daily".to_owned(),
            utc_day: "1970-01-01".to_owned(),
            reserved_micros: 700,
            settings_revision: 3,
        };
        assert_eq!(
            cost.burn_micros(&hold),
            0,
            "OBSERVED {cost:?}; EXPECTED no burn on the team budget"
        );
        let call = team_budget::SettledCall {
            model: Some("claude-haiku-5-5".to_owned()),
            ..team_budget::SettledCall::default()
        };
        let fact = call
            .fact(&hold, &cost, "11111111-1111-4111-8111-111111111111", 5)
            .expect("a fact");
        assert_eq!(
            (
                fact.basis.as_deref(),
                fact.lane.as_deref(),
                fact.settled_cost_micros,
                fact.list_cost_micros,
            ),
            (Some("subscription"), Some("subscription"), None, None),
            "OBSERVED (basis, lane, settled micros, list micros); \
             EXPECTED the subscription basis and no amount, never the list-price basis"
        );
    }

    /// VIBE-3166: the context marks an attempt as API-key capacity only for
    /// an account it was told an API key serves, and never when the serve
    /// loop marked the attempt paid.
    #[test]
    fn the_context_marks_api_key_attempts_by_account_and_never_on_the_paid_lane() {
        let context =
            NativeRouteContext::new(ControlsReceipt::default(), HashMap::new(), None, identity())
                .with_api_key_accounts(HashSet::from(["main".to_owned()]));
        for (account, paid) in [("main", false), ("other", false), ("main", true)] {
            context.observe_header_stage(
                &HeaderStageEnd {
                    request_id: "0b9d1c2e-5a6f-4c3d-9e8f-001122334455",
                    attempt_ordinal: 0,
                    account,
                    paid,
                    model: "claude-haiku-5-5",
                    status: Some(529),
                    timed_out: false,
                    started_ms: 1,
                },
                2,
            );
        }
        let classes: Vec<CapacityClass> = context
            .attempts()
            .iter()
            .map(NativeAttempt::capacity_class)
            .collect();
        assert_eq!(
            classes,
            vec![
                CapacityClass::ApiKey,
                CapacityClass::Subscription,
                CapacityClass::Overflow
            ]
        );
    }

    #[test]
    fn native_inference_cost_basis_subscription_reports_quota_movement_and_unknown_fee() {
        let fact = attempt_fact(&attempt(false, 200), 1, &requested(), None, &[]);
        let basis = fact.cost_basis.unwrap();
        assert_eq!(basis.basis, CostBasisKind::Subscription);
        assert_eq!(
            basis.allocated_fee, None,
            "not computed at the edge: unknown"
        );
        assert_eq!(
            basis.quota_movement.as_slice(),
            &[QuotaMovement::new(QuotaWindow::FiveHour, 100_000, 120_000).unwrap()]
        );
        assert_eq!(fact.capacity_class, Some(CapacityClass::Subscription));
        assert_eq!(fact.settled_micros, None);
        // Unmeasured windows are absent, never reported as zero movement.
        let mut unmeasured = attempt(false, 200);
        unmeasured.before = (None, None);
        let basis = cost_basis(&unmeasured);
        assert!(basis.quota_movement.is_empty());
    }

    #[test]
    fn native_inference_cost_basis_paid_reports_settled_micros_and_unpriced_unknown() {
        let mut settled = attempt(true, 200);
        settled.settlement = Observed::Exact;
        settled.settled_micros = Some(1_234);
        let fact = attempt_fact(&settled, 1, &requested(), None, &[]);
        assert_eq!(fact.settled_micros, Some(1_234));
        assert_eq!(fact.capacity_class, Some(CapacityClass::Overflow));
        assert_eq!(fact.cost_basis.unwrap().basis, CostBasisKind::Paid);
        // An unpriced paid attempt has no settlement: unknown, never 0.
        let mut unpriced = attempt(true, 200);
        unpriced.settlement = Observed::Unresolved;
        unpriced.settled_micros = None;
        let fact = attempt_fact(&unpriced, 1, &requested(), None, &[]);
        assert_eq!(fact.settled_micros, None);
        let json = serde_json::to_value(&fact).unwrap();
        assert!(json["settled_micros"].is_null());
        assert!(json["cost_basis"]["allocated_fee"].is_null());
    }

    /// THR-FR-17: the handler's one call takes a rendered call's twin and
    /// answers the body the budgets hold: the marked one. A call that is not
    /// marked leaves no twin and is held for its plain body (the control).
    // req: THR-FR-17
    #[test]
    fn a_rendered_calls_twin_is_taken_and_the_budgets_hold_the_marked_body() {
        let rendered = |marked: Option<&[u8]>| Rendered {
            body: br#"{"model":"m","messages":[]}"#.to_vec(),
            betas: Vec::new(),
            user_messages: 0,
            assistant_messages: 0,
            marked_body: marked.map(<[u8]>::to_vec),
        };
        let context =
            NativeRouteContext::new(ControlsReceipt::default(), HashMap::new(), None, identity());
        let plain = rendered(None);
        assert_eq!(context.take_marked_twin(&plain), plain.body.as_slice());
        assert_eq!(context.marked_body_for("acct-1", &plain.body), None);

        let twin: &[u8] = br#"{"model":"m","messages":[],"mark":1}"#;
        let marked = rendered(Some(twin));
        let context =
            NativeRouteContext::new(ControlsReceipt::default(), HashMap::new(), None, identity());
        assert_eq!(context.take_marked_twin(&marked), twin);
        assert_eq!(
            context.marked_body_for("acct-1", &marked.body).as_deref(),
            Some(twin),
            "the first attempt is handed the twin the handler took"
        );
    }

    /// THR-FR-17, m3: the marked twin goes to the call's first account, on
    /// the body's own bytes, and nowhere else. The first two asserts are the
    /// control of every `None` below: the twin IS handed out.
    // req: THR-FR-17
    #[test]
    fn the_marked_twin_goes_to_the_calls_first_account_on_the_bodys_own_bytes_and_nowhere_else() {
        let plain = Bytes::from_static(br#"{"model":"m","messages":[]}"#);
        let marked = Bytes::from_static(br#"{"model":"m","messages":[],"mark":1}"#);
        let context =
            NativeRouteContext::new(ControlsReceipt::default(), HashMap::new(), None, identity());
        assert_eq!(
            context.marked_body_for("acct-1", &plain),
            None,
            "a call with no twin has none to send"
        );
        context.set_marked_body(plain.clone(), marked.clone());
        let first = context.marked_body_for("acct-1", &plain);
        assert_eq!(
            first.as_ref(),
            Some(&marked),
            "OBSERVED {first:?} for the first attempt of the call; EXPECTED the marked twin"
        );
        let again = context.marked_body_for("acct-1", &plain);
        assert_eq!(
            again.as_ref(),
            Some(&marked),
            "OBSERVED {again:?} for a second attempt on the first account; EXPECTED the marked twin"
        );
        let replayed = context.marked_body_for("acct-2", &plain);
        assert_eq!(
            replayed, None,
            "OBSERVED the twin for an attempt replayed to another account"
        );
        let rewritten = context.marked_body_for("acct-1", br#"{"model":"m","messages":[],"x":0}"#);
        assert_eq!(
            rewritten, None,
            "OBSERVED the twin for a body the serve loop rewrote"
        );
        let back = context.marked_body_for("acct-1", &plain);
        assert_eq!(
            back.as_ref(),
            Some(&marked),
            "OBSERVED {back:?} for the first account after a replay elsewhere; EXPECTED the marked twin"
        );
    }

    #[test]
    fn native_inference_receipt_appends_serve_loop_strips() {
        let base = ControlsReceipt {
            forwarded: BoundedVec::new(vec![Control::MaxOutputTokens, Control::Betas]).unwrap(),
            ..ControlsReceipt::default()
        };
        let context = NativeRouteContext::new(base, HashMap::new(), None, identity());
        crate::strip_ledger::record(
            Some(context.ledger()),
            crate::strip_ledger::StripSite::LongContextBeta,
            Some("context-1m-2025-08-07"),
        );
        let receipt = context.receipt();
        assert_eq!(receipt.forwarded.len(), 2);
        assert_eq!(receipt.stripped.len(), 1);
        assert_eq!(receipt.stripped[0].control, Control::Betas);
    }

    #[tokio::test]
    async fn native_inference_attempts_wait_for_the_serving_record() {
        let context = Arc::new(NativeRouteContext::new(
            ControlsReceipt::default(),
            HashMap::new(),
            None,
            identity(),
        ));
        // Nothing recorded: the bounded wait returns empty.
        let none = context.attempts_after(Duration::from_millis(20)).await;
        assert!(none.is_empty());
        let observer = context.clone();
        let log = crate::state::RequestLog {
            account: "acct-1".to_owned(),
            status: 200,
            ..Default::default()
        };
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            observer.observe(&log, (None, None));
        });
        let seen = context.attempts_after(Duration::from_secs(5)).await;
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0].status, 200);
    }

    #[test]
    fn native_inference_descriptor_document_pins_the_config_defaults_and_ranges() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../docs/contracts/throttle/settings-registry.json");
        let text = std::fs::read_to_string(&path).unwrap();
        let registry = hv_contracts::settings::Registry::from_json(&text)
            .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
        // PR 3's six, the two stream keys, the three team keys, `inference.team.*`, that
        // hv-control's team layer stores and its tests pin (HVS-FR-16;
        // published by #334, which PR 5's limiter and settings read consume),
        // PR 5's eleven remote keys, PR 7's three member keys,
        // the machine operation bound, the account-connect confirmation TTL
        // (`inference.account.connect.confirmation_ttl_s`), and PR 8's two team
        // usage keys (`inference.usage.team_window_max`,
        // `inference.usage.allocation_meter`). The pin is the
        // sorted key set, never a hand-written count: an unlisted or a missing
        // key fails here, and a later key-adding PR edits this list.
        let expected_keys = [
            "inference.account.connect.confirmation_ttl_s",
            "inference.admission.burst_rpm_limit",
            "inference.allowed_peer_uids",
            "inference.client.journal_retention",
            "inference.identity.session_lease",
            "inference.ingress.parse_workers",
            "inference.ingress.retained_bytes",
            "inference.native_route",
            "inference.operations.settled_max",
            "inference.overflow.client_shards",
            "inference.overflow.max_in_flight",
            "inference.overflow.spill_after_ms",
            "inference.reasoning_block_max_bytes",
            "inference.reasoning_block_retention",
            "inference.reasoning_blocks_max_count",
            "inference.recorded.account_file",
            "inference.recorded.max_account_record_bytes",
            "inference.recorded.max_bytes",
            "inference.recorded.recordings_directory",
            "inference.remote.campaign_cap_micro_usd",
            "inference.remote.enabled",
            "inference.remote.forward_peer_uid",
            "inference.remote.introspection_socket",
            "inference.remote.introspection_timeout",
            "inference.remote.public_base_url",
            "inference.remote.replay_jtis_per_key_max",
            "inference.remote.replay_keys_max",
            "inference.remote.server",
            "inference.remote.service_socket",
            "inference.remote.settings_poll_interval",
            "inference.remote.settings_timeout",
            "inference.remote.socket_path",
            "inference.runtime.admission",
            "inference.runtime.attempts",
            "inference.runtime.control_workers",
            "inference.runtime.data_workers",
            "inference.runtime.engine_ingest",
            "inference.runtime.persist",
            "inference.runtime.release_at",
            "inference.runtime.stream_tap",
            "inference.socket_path",
            "inference.stream.events_max",
            "inference.stream.liveness_ms",
            "inference.stream.retained_bytes_max",
            "inference.team.daily_budget",
            "inference.team.default_model",
            "inference.team.per_person_concurrency",
            "inference.usage.allocation_meter",
            "inference.usage.team_window_max",
        ];
        let mut keys: Vec<&str> = registry
            .iter()
            .map(|descriptor| descriptor.key.as_str())
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, expected_keys);
        let defaults = crate::config::InferenceConfig::default();
        let descriptor = |key: &str| {
            registry
                .get(key)
                .unwrap_or_else(|| panic!("{key} is not in the descriptor document"))
        };
        assert_eq!(
            descriptor("inference.native_route").default,
            serde_json::json!(defaults.native_route)
        );
        assert!(descriptor("inference.socket_path").default.is_null());
        assert_eq!(
            descriptor("inference.allowed_peer_uids").default,
            serde_json::json!(defaults.allowed_peer_uids)
        );
        let integer = |key: &str| match &descriptor(key).value_type {
            // Static ranges only: none of Throttle's keys declares a cross-key
            // bound (settings model v3), so a bound here fails the pin.
            hv_contracts::settings::ValueType::Integer {
                min,
                max,
                lower_from: None,
                upper_from: None,
            } => (*min, *max),
            other => panic!("{key} is {other:?}"),
        };
        let widen =
            |(min, max): (u64, u64)| (i64::try_from(min).unwrap(), i64::try_from(max).unwrap());
        let (confirmation_default, confirmation_range) =
            crate::config::account_connect_confirmation_limits();
        let confirmation = descriptor("inference.account.connect.confirmation_ttl_s");
        assert_eq!(confirmation.default, serde_json::json!(120));
        assert_eq!(confirmation.unit, hv_contracts::settings::Unit::Seconds);
        assert_eq!(
            integer("inference.account.connect.confirmation_ttl_s"),
            (10, 600)
        );
        assert_eq!(defaults.account_connect_confirmation_ttl_s, 120);
        assert_eq!(
            confirmation.default,
            serde_json::json!(confirmation_default)
        );
        assert_eq!(
            integer("inference.account.connect.confirmation_ttl_s"),
            widen(confirmation_range)
        );
        assert_eq!(
            descriptor("inference.recorded.account_file").default,
            serde_json::json!("recorded.json")
        );
        assert_eq!(
            descriptor("inference.recorded.max_account_record_bytes").default,
            serde_json::json!(4096)
        );
        assert_eq!(
            integer("inference.recorded.max_account_record_bytes"),
            (1, 4096)
        );
        assert_eq!(
            descriptor("inference.recorded.max_bytes").default,
            serde_json::json!(1_048_576)
        );
        assert_eq!(integer("inference.recorded.max_bytes"), (1, 1_048_576));
        assert_eq!(
            descriptor("inference.recorded.recordings_directory").default,
            serde_json::json!("recordings")
        );
        let operations = descriptor("inference.operations.settled_max");
        assert_eq!(
            operations.default,
            serde_json::json!(defaults.operations.settled_max)
        );
        assert_eq!(integer("inference.operations.settled_max"), (256, 65_536));
        assert_eq!(
            crate::config::InferenceOperationsConfig::SETTLED_MAX_RANGE,
            (256, 65_536)
        );
        assert_eq!(operations.unit, hv_contracts::settings::Unit::Operations);
        assert_eq!(operations.owner, "throttle");
        assert_eq!(
            operations.scopes,
            vec![hv_contracts::settings::Scope::Machine]
        );
        let stream = crate::config::InferenceStreamConfig::default();
        let retained = descriptor("inference.stream.retained_bytes_max");
        assert_eq!(
            retained.default,
            serde_json::json!(stream.retained_bytes_max)
        );
        assert_eq!(
            integer("inference.stream.retained_bytes_max"),
            (1_048_576, 1_073_741_824)
        );
        assert_eq!(retained.unit, hv_contracts::settings::Unit::Bytes);
        assert_eq!(
            retained.scopes,
            vec![hv_contracts::settings::Scope::Machine]
        );
        let events = descriptor("inference.stream.events_max");
        assert_eq!(events.default, serde_json::json!(stream.events_max));
        assert_eq!(integer("inference.stream.events_max"), (256, 1_048_576));
        assert_eq!(events.unit, hv_contracts::settings::Unit::Events);
        assert_eq!(events.scopes, vec![hv_contracts::settings::Scope::Machine]);
        let liveness = descriptor("inference.stream.liveness_ms");
        assert_eq!(liveness.default, serde_json::json!(stream.liveness_ms));
        assert_eq!(integer("inference.stream.liveness_ms"), (10, 25_000));
        assert_eq!(liveness.unit, hv_contracts::settings::Unit::Milliseconds);
        assert_eq!(
            liveness.scopes,
            vec![hv_contracts::settings::Scope::Machine]
        );
        for (key, default, range) in [
            (
                "inference.reasoning_block_retention",
                defaults.reasoning_block_retention_secs,
                crate::config::InferenceConfig::RETENTION_SECS_RANGE,
            ),
            (
                "inference.reasoning_block_max_bytes",
                defaults.reasoning_block_max_bytes,
                crate::config::InferenceConfig::MAX_BYTES_RANGE,
            ),
            (
                "inference.reasoning_blocks_max_count",
                defaults.reasoning_blocks_max_count,
                crate::config::InferenceConfig::MAX_COUNT_RANGE,
            ),
            // Team wave PR 7: the remote-client signer's lease and journal.
            (
                "inference.identity.session_lease",
                defaults.session_lease_secs,
                crate::config::InferenceConfig::SESSION_LEASE_SECS_RANGE,
            ),
            (
                "inference.client.journal_retention",
                defaults.client_journal_retention_secs,
                crate::config::InferenceConfig::JOURNAL_RETENTION_SECS_RANGE,
            ),
        ] {
            assert_eq!(descriptor(key).default, serde_json::json!(default), "{key}");
            assert_eq!(integer(key), widen(range), "{key}");
        }
        // `inference.remote.server` has no default: unset is not a member.
        assert!(descriptor("inference.remote.server").default.is_null());
        assert_eq!(defaults.remote_server, None);
        match &descriptor("inference.remote.server").value_type {
            hv_contracts::settings::ValueType::Text {
                max_chars,
                min_chars,
                format,
            } => {
                assert_eq!(
                    usize::try_from(*max_chars).unwrap(),
                    crate::config::InferenceConfig::REMOTE_SERVER_MAX_CHARS
                );
                assert_eq!(*min_chars, None);
                assert_eq!(*format, None);
            }
            other => panic!("inference.remote.server is {other:?}"),
        }
        // The doctor row reads the same table.
        let (ok, detail) = doctor_verdict(&defaults);
        assert!(ok);
        assert!(detail.contains("604800"), "{detail}");
        assert!(detail.contains("not a team member"), "{detail}");

        // Team wave PR 5: `[inference.remote]` and the team value.
        let remote = crate::config::RemoteInferenceConfig::default();
        assert_eq!(
            descriptor("inference.remote.enabled").default,
            serde_json::json!(remote.enabled)
        );
        for key in [
            "inference.remote.socket_path",
            "inference.remote.forward_peer_uid",
            "inference.remote.public_base_url",
            "inference.remote.introspection_socket",
            "inference.remote.service_socket",
            "inference.remote.campaign_cap_micro_usd",
        ] {
            assert!(descriptor(key).default.is_null(), "{key}");
        }
        // VIBE-3730: the campaign cap is this machine's setting only (no
        // team document carries it), with no default and the code's range.
        assert_eq!(remote.campaign_cap_micro_usd, None);
        assert_eq!(
            integer("inference.remote.campaign_cap_micro_usd"),
            widen(crate::config::RemoteInferenceConfig::CAMPAIGN_CAP_MICRO_USD_RANGE)
        );
        assert_eq!(
            descriptor("inference.remote.campaign_cap_micro_usd").scopes,
            vec![hv_contracts::settings::Scope::Machine],
            "the campaign cap is settable on the team server's machine only"
        );
        for (key, default, range) in [
            (
                "inference.remote.introspection_timeout",
                remote.introspection_timeout_ms,
                crate::config::RemoteInferenceConfig::INTROSPECTION_TIMEOUT_MS_RANGE,
            ),
            (
                "inference.remote.settings_poll_interval",
                remote.settings_poll_interval_secs,
                crate::config::RemoteInferenceConfig::SETTINGS_POLL_INTERVAL_SECS_RANGE,
            ),
            (
                "inference.remote.settings_timeout",
                remote.settings_timeout_ms,
                crate::config::RemoteInferenceConfig::SETTINGS_TIMEOUT_MS_RANGE,
            ),
            (
                "inference.remote.replay_keys_max",
                remote.replay_keys_max,
                crate::config::RemoteInferenceConfig::REPLAY_KEYS_MAX_RANGE,
            ),
            (
                "inference.remote.replay_jtis_per_key_max",
                remote.replay_jtis_per_key_max,
                crate::config::RemoteInferenceConfig::REPLAY_JTIS_PER_KEY_MAX_RANGE,
            ),
        ] {
            assert_eq!(descriptor(key).default, serde_json::json!(default), "{key}");
            assert_eq!(integer(key), widen(range), "{key}");
        }
        // The team value: default 2, range 1 to 16, the organization scope
        // the team settings document (`team:<org>`) carries.
        let cap = descriptor("inference.team.per_person_concurrency");
        assert_eq!(cap.default, serde_json::json!(2));
        assert_eq!(integer("inference.team.per_person_concurrency"), (1, 16));
        assert!(cap.allows(hv_contracts::settings::Scope::Organization));
        // The other two team values have no default: unset is no team value.
        for key in [
            "inference.team.default_model",
            "inference.team.daily_budget",
        ] {
            let team = descriptor(key);
            assert!(team.default.is_null(), "{key}");
            assert!(team.nullable, "{key}");
            assert!(
                team.allows(hv_contracts::settings::Scope::Organization),
                "{key}"
            );
        }
        assert!(matches!(
            descriptor("inference.team.daily_budget").value_type,
            hv_contracts::settings::ValueType::Structured { .. }
        ));
    }

    #[test]
    fn native_inference_principal_is_the_local_person_and_never_a_credential() {
        let principal = NativePrincipal::local_person(1000);
        assert_eq!(principal.principal, "local:1000");
        let reference = principal.credential_ref();
        assert!(reference.starts_with("sha256:"));
        assert_eq!(reference.len(), "sha256:".len() + 64);
        assert_ne!(
            reference,
            NativePrincipal::local_person(1001).credential_ref()
        );
    }

    const SEQ: std::sync::atomic::Ordering = std::sync::atomic::Ordering::SeqCst;

    /// The arguments of one interrupted fact, as the sink was asked for it.
    #[derive(Clone, Debug)]
    struct CutFact {
        request_id: Option<String>,
        served: Option<String>,
        usage: Usage,
        capacity: Option<CapacityClass>,
    }

    /// The usage sink of the caller-cut tests (VIBE-3219): it counts the
    /// facts it is asked for, keeps the last interrupted fact's arguments,
    /// and can hold an interrupted write open until the test lets it go.
    #[derive(Debug, Default)]
    struct CutSink {
        completed: std::sync::atomic::AtomicUsize,
        interrupted: std::sync::atomic::AtomicUsize,
        last: std::sync::Mutex<Option<CutFact>>,
        hold_writes: std::sync::atomic::AtomicBool,
        entered: std::sync::atomic::AtomicBool,
        release: std::sync::atomic::AtomicBool,
    }

    impl PersonalUsageSink for CutSink {
        fn record(
            &self,
            _identity: &NativeIdentity,
            _request: &InferenceRequest,
            _outcome: &InferenceOutcome,
        ) -> UsageFact {
            self.completed.fetch_add(1, SEQ);
            UsageFact::WithAmount
        }

        fn record_interrupted(
            &self,
            identity: &NativeIdentity,
            request: &InferenceRequest,
            served_model: Option<&str>,
            usage: &Usage,
            capacity: Option<CapacityClass>,
        ) -> UsageFact {
            self.record_interrupted_of(identity, request, None, served_model, usage, capacity)
        }

        fn record_interrupted_of(
            &self,
            _identity: &NativeIdentity,
            _request: &InferenceRequest,
            request_id: Option<&str>,
            served_model: Option<&str>,
            usage: &Usage,
            capacity: Option<CapacityClass>,
        ) -> UsageFact {
            self.interrupted.fetch_add(1, SEQ);
            *self.last.lock().unwrap() = Some(CutFact {
                request_id: request_id.map(str::to_owned),
                served: served_model.map(str::to_owned),
                usage: usage.clone(),
                capacity,
            });
            self.entered.store(true, SEQ);
            if self.hold_writes.load(SEQ) {
                // Bounded, so a test that never lets go cannot hang a job.
                let deadline = std::time::Instant::now() + Duration::from_secs(20);
                while !self.release.load(SEQ) && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(2));
                }
            }
            UsageFact::WithoutAmount
        }
    }

    /// The serve loop's request id of the cut call's serving attempt.
    const CUT_REQUEST_ID: &str = "0b9d1c2e-5a6f-4c3d-9e8f-001122334455";

    const CUT_MESSAGE_START: &str = concat!(
        "event: message_start\n",
        "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"model\":\"claude-sonnet-4-6\",\"usage\":{\"input_tokens\":12,\"cache_read_input_tokens\":3,\"output_tokens\":1}}}\n\n",
    );

    /// A dispatched call on an API-key account whose provider stream the
    /// test feeds chunk by chunk: the response `stream_response` builds, the
    /// call's context, and the feed. Dropping the feed ends the provider's
    /// stream.
    fn cut_call(
        sink: Arc<CutSink>,
    ) -> (
        Response,
        Arc<NativeRouteContext>,
        tokio::sync::mpsc::UnboundedSender<Bytes>,
    ) {
        use hv_contracts::ident::{Content, OperationId};
        use hv_contracts::model::RequestClass;
        use hv_contracts::ports::inference::{
            Attribution, CatalogRevision, PromptMessage, PromptRole, Provenance, RequestControls,
            Substitution,
        };
        let request = InferenceRequest {
            operation_id: OperationId::new("0192a4c2-7d3e-7a10-8b2c-000000000001").unwrap(),
            request_class: RequestClass::Main,
            model: requested(),
            messages: vec![PromptMessage::from_text(
                PromptRole::User,
                Content::new("fixture question").unwrap(),
                Provenance::Human,
            )]
            .try_into()
            .unwrap(),
            tools: BoundedVec::new(Vec::new()).expect("an empty tool list fits the bound"),
            attribution: Attribution::default(),
            cache_intent: None,
            substitution: Substitution::None,
            reasoning_scope: None,
            deadline_unix_ms: None,
            controls: RequestControls {
                max_output_tokens: Some(4096),
                ..Default::default()
            },
            catalog_revision: CatalogRevision(1),
            session: Some(Id::new("cut_session").unwrap()),
            run_budget: None,
        };
        let context = Arc::new(
            NativeRouteContext::new(ControlsReceipt::default(), HashMap::new(), None, identity())
                .with_api_key_accounts(HashSet::from(["main".to_owned()])),
        );
        // The serving attempt's record, as the serve loop leaves it: a 2xx
        // body on the API-key account.
        context.observe(
            &crate::state::RequestLog {
                account: "main".to_owned(),
                status: 200,
                lineage: Some(crate::inference_outcome::RequestLineage {
                    request_id: CUT_REQUEST_ID.to_owned(),
                    ..Default::default()
                }),
                ..Default::default()
            },
            (None, None),
        );
        let (feed, mut chunks) = tokio::sync::mpsc::unbounded_channel::<Bytes>();
        let provider = async_stream::stream! {
            while let Some(chunk) = chunks.recv().await {
                yield Ok::<Bytes, std::convert::Infallible>(chunk);
            }
        };
        let index = Arc::new(operations::NativeOperations::new(0));
        let claim = index
            .claim(
                operations::OperationKey {
                    organization: None,
                    principal: "local:1000".to_owned(),
                    operation_id: "0192a4c2-7d3e-7a10-8b2c-000000000001".to_owned(),
                },
                "sha256:a",
                "0b9d1c2e-5a6f-4c3d-9e8f-001122334455",
                || Ok(None),
            )
            .expect("a first claim is dispatched");
        let usage: Arc<dyn PersonalUsageSink> = sink;
        let response = stream_response(
            Response::new(Body::from_stream(provider)),
            request,
            context.clone(),
            None,
            "local:1000".to_owned(),
            claim,
            Some(usage),
            StreamLimits {
                retained_bytes_max: 1 << 20,
                events_max: 10_000,
                liveness_every: None,
            },
        );
        (response, context, feed)
    }

    /// Ask `ready` every few milliseconds, for at most five seconds.
    async fn within_five_seconds(ready: impl Fn() -> bool) -> bool {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !ready() {
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        true
    }

    // req: THR-FR-44
    /// VIBE-3219: a caller that hangs up after the stream's first event
    /// leaves the same interrupted fact a provider-side cut leaves: the
    /// served model and the usage the stream carried so far, the capacity
    /// that served the call, written once and noted on the call's context.
    /// The provider bills what it wrote before the cut, so the call must not
    /// be invisible to the receipt.
    /// VIBE-3682: the request's shape counts the replayed reasoning by its
    /// disposition and takes the rendered body's messages by role.
    #[test]
    fn the_request_shape_counts_replayed_reasoning_and_messages_by_role() {
        let plan = Plan {
            reasoning: vec![
                ReasoningDisposition::ForwardedVerbatim {
                    block_ref: hv_contracts::ident::Id::new("blk_forwarded").unwrap(),
                },
                ReasoningDisposition::Refused {
                    block_ref: hv_contracts::ident::Id::new("blk_refused").unwrap(),
                    reason: InferenceRefusal::ReasoningBlockUnavailable,
                },
                ReasoningDisposition::Refused {
                    block_ref: hv_contracts::ident::Id::new("blk_refused_2").unwrap(),
                    reason: InferenceRefusal::ReasoningBlockUnavailable,
                },
            ],
            ..Plan::default()
        };
        let rendered = Rendered {
            body: Vec::new(),
            betas: Vec::new(),
            user_messages: 2,
            assistant_messages: 1,
            marked_body: None,
        };
        assert_eq!(
            request_shape(&plan, &rendered),
            RequestShape {
                reasoning_forwarded: 1,
                reasoning_refused: 2,
                user_messages: 2,
                assistant_messages: 1,
            },
            "OBSERVED the request shape {:?}",
            request_shape(&plan, &rendered)
        );
    }

    /// A writer the test reads: what a scoped subscriber writes.
    #[derive(Clone, Default)]
    struct Captured(Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// VIBE-3682: a call that ends writes ONE log line with the provider's
    /// stop reason and what its stream held by kind (thinking, text and its
    /// bytes, tool use, skipped payloads), no content. With it a turn that
    /// ended with no answer says whether text was sent and why it stopped.
    #[tokio::test]
    async fn a_completed_call_logs_its_stop_reason_and_block_counts_once() {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let sink = Arc::new(CutSink::default());
        let (response, context, feed) = cut_call(sink);
        context.set_request_shape(RequestShape {
            reasoning_forwarded: 1,
            reasoning_refused: 0,
            user_messages: 2,
            assistant_messages: 1,
        });
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        feed.send(Bytes::from_static(concat!(
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\",\"signature\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"Plan.\"}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "data: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"Done.\"}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":1}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":9}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        ).as_bytes()))
            .unwrap();
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        while let Ok(Some(Ok(_))) = tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
        }
        let text = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("native call ended"))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "OBSERVED {} terminal lines in {text:?}; EXPECTED one line saying how the call ended",
            lines.len()
        );
        for field in [
            "stop_reason=end_turn",
            "thinking=1",
            "text=1",
            "text_bytes=5",
            "tool_use=0",
            "skipped=0",
            "req_reasoning_forwarded=1",
            "req_reasoning_refused=0",
            "req_user_messages=2",
            "req_assistant_messages=1",
        ] {
            assert!(
                lines[0].contains(field),
                "OBSERVED the terminal line {:?}; EXPECTED it to carry {field}",
                lines[0]
            );
        }
        assert!(
            !lines[0].contains("Done.") && !lines[0].contains("Plan."),
            "OBSERVED content in the terminal line {:?}; EXPECTED counts only",
            lines[0]
        );
    }

    #[test]
    fn the_logged_stop_word_is_closed_and_an_unknown_word_is_escaped_and_cut() {
        for known in STOP_WORDS.iter().copied() {
            assert_eq!(
                stop_word(Some(known)),
                (known, None),
                "OBSERVED a known word not logged as itself; EXPECTED {known}"
            );
        }
        assert_eq!(stop_word(None), ("none", None));
        let (word, shown) = stop_word(Some("a b\n\u{1b}[2J\u{85}é"));
        assert_eq!(word, "other");
        let shown = shown.expect("an unknown word is kept beside other");
        assert_eq!(shown, "a\\u{20}b\\n\\u{1b}[2J\\u{85}\\u{e9}");
        let long = "x".repeat(STOP_RAW_CHARS * 4);
        let (_, cut) = stop_word(Some(&long));
        let cut = cut.expect("an unknown word is kept beside other");
        assert_eq!(cut, format!("{}~", "x".repeat(STOP_RAW_CHARS)));
        let (_, exact) = stop_word(Some(&long[..STOP_RAW_CHARS]));
        assert_eq!(exact.as_deref(), Some(&long[..STOP_RAW_CHARS]));
    }

    #[tokio::test]
    async fn a_stop_reason_holding_a_newline_and_an_escape_logs_one_line_with_neither_raw() {
        // VIBE-3682 review (class C): the stop reason is the provider's
        // string. A newline in it must not split the person-read line, and
        // an ESC byte must not reach the log raw.
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let sink = Arc::new(CutSink::default());
        let (response, context, feed) = cut_call(sink);
        context.set_request_shape(RequestShape {
            reasoning_forwarded: 0,
            reasoning_refused: 0,
            user_messages: 1,
            assistant_messages: 0,
        });
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        feed.send(Bytes::from_static(concat!(
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Done.\"}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end\\nstop_reason=end_turn \\u001b[2J\"},\"usage\":{\"output_tokens\":3}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        ).as_bytes()))
            .unwrap();
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        while let Ok(Some(Ok(_))) = tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
        }
        let text = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
        assert!(
            !text.contains('\u{1b}'),
            "OBSERVED a raw ESC byte in the log {text:?}; EXPECTED none"
        );
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("native call ended"))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "OBSERVED {} terminal lines in {text:?}; EXPECTED one",
            lines.len()
        );
        for field in [
            "stop_reason=other",
            "stop_raw=end\\nstop_reason=end_turn",
            "req_user_messages=1",
            "req_assistant_messages=0",
        ] {
            assert!(
                lines[0].contains(field),
                "OBSERVED the terminal line {:?} in {text:?}; EXPECTED it to carry {field}",
                lines[0]
            );
        }
        assert!(
            !text.lines().any(|line| line.starts_with("stop_reason=")),
            "OBSERVED a line the provider's word began in {text:?}; EXPECTED none"
        );
    }

    /// The "native call ended" line of one call whose stream ends with
    /// `delta` in its `message_delta` and no content block, as the empty
    /// refusals of testing's s3i-t3682 did (VIBE-3682).
    async fn ended_line_for(delta: &str) -> String {
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let sink = Arc::new(CutSink::default());
        let (response, _context, feed) = cut_call(sink);
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        feed.send(Bytes::from(format!(
            "data: {{\"type\":\"message_delta\",\"delta\":{delta},\"usage\":{{\"output_tokens\":0}}}}\n\n\
             data: {{\"type\":\"message_stop\"}}\n\n"
        )))
        .unwrap();
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        while let Ok(Some(Ok(_))) = tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
        }
        let text = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
        let lines: Vec<&str> = text
            .lines()
            .filter(|line| line.contains("native call ended"))
            .collect();
        assert_eq!(
            lines.len(),
            1,
            "OBSERVED {} terminal lines in {text:?}; EXPECTED one",
            lines.len()
        );
        text
    }

    /// VIBE-3682 part 1a: a refusal's category reaches the "native call
    /// ended" line as a closed word, and its explanation never does
    /// (rocket-review's boundary condition 2). The provider sends the detail
    /// on `message_delta.delta.stop_details` (the SDK's RawMessageDeltaEvent
    /// Delta): `{type, category, explanation}`, a category of null when the
    /// refusal maps to no named category, and `stop_details` null for other
    /// stops. `no_details` (stop_details null) and `absent` (no stop_details
    /// read) are told apart, so a paid reading can say where the detail came.
    #[tokio::test]
    async fn a_refusal_logs_its_category_as_a_closed_word_and_never_its_explanation() {
        for (delta, word, never) in [
            (
                r#"{"stop_reason":"refusal","stop_details":{"type":"refusal","category":"bio","explanation":"EXPLAIN-MARK \u001b[2J"}}"#,
                "stop_category=bio",
                Some("EXPLAIN-MARK"),
            ),
            (
                r#"{"stop_reason":"refusal","stop_details":{"type":"refusal","category":"weird_new","explanation":"EXPLAIN-MARK"}}"#,
                "stop_category=other",
                Some("weird_new"),
            ),
            (
                r#"{"stop_reason":"refusal","stop_details":{"type":"refusal","category":null,"explanation":null}}"#,
                "stop_category=uncategorized",
                None,
            ),
            (
                r#"{"stop_reason":"refusal","stop_details":null}"#,
                "stop_category=no_details",
                None,
            ),
            (r#"{"stop_reason":"refusal"}"#, "stop_category=absent", None),
            (
                r#"{"stop_reason":"end_turn"}"#,
                "stop_category=absent",
                None,
            ),
        ] {
            let text = ended_line_for(delta).await;
            assert!(
                text.contains(word),
                "OBSERVED {text:?} for the delta {delta}; EXPECTED the terminal line to carry {word}"
            );
            if let Some(never) = never {
                assert!(
                    !text.contains(never),
                    "OBSERVED {never:?} in the log {text:?}; EXPECTED the explanation and an unknown category never logged"
                );
            }
            assert!(
                !text.contains('\u{1b}'),
                "OBSERVED a raw ESC byte in the log {text:?}; EXPECTED none"
            );
        }
    }

    #[tokio::test]
    async fn a_stream_its_caller_drops_after_the_first_event_writes_one_interrupted_fact() {
        let sink = Arc::new(CutSink::default());
        let (response, context, feed) = cut_call(sink.clone());
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        let mut body = response.into_body().into_data_stream();
        let first = tokio::time::timeout(Duration::from_secs(5), body.next()).await;
        assert!(
            matches!(&first, Ok(Some(Ok(_)))),
            "OBSERVED {first:?} for the stream's first line; EXPECTED the served-model line"
        );
        // The caller hangs up. The provider's stream is still open.
        drop(body);
        let written = within_five_seconds(|| {
            sink.interrupted.load(SEQ) >= 1 && context.usage_fact().is_some()
        })
        .await;
        // Time for a second write, if anything would make one.
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            written,
            "OBSERVED {} interrupted fact(s) and the noted fact {:?} five seconds after the \
             caller hung up mid-stream; EXPECTED one interrupted fact, written and noted",
            sink.interrupted.load(SEQ),
            context.usage_fact()
        );
        assert_eq!(
            (sink.interrupted.load(SEQ), sink.completed.load(SEQ)),
            (1, 0),
            "OBSERVED (interrupted, completed) facts for one call its caller cut; EXPECTED \
             exactly one interrupted fact and no completed one"
        );
        let CutFact {
            request_id,
            served,
            usage,
            capacity,
        } = sink
            .last
            .lock()
            .unwrap()
            .clone()
            .expect("the interrupted fact's arguments");
        assert_eq!(
            request_id.as_deref(),
            Some(CUT_REQUEST_ID),
            "OBSERVED the request id the interrupted fact was written with; EXPECTED the serve \
             loop's request id of the attempt that served the call: without it the run receipt \
             lists the fact apart from its call"
        );
        assert_eq!(
            served.as_deref(),
            Some("claude-sonnet-4-6"),
            "OBSERVED the fact's served model; EXPECTED the model the stream named before the cut"
        );
        assert!(
            usage.input_tokens.is_some(),
            "OBSERVED usage {usage:?} on the fact; EXPECTED the input count the stream carried \
             before the cut"
        );
        assert_eq!(
            capacity,
            Some(CapacityClass::ApiKey),
            "OBSERVED the fact's capacity; EXPECTED the API-key capacity that served the call"
        );
        assert_eq!(
            context.usage_fact(),
            Some(UsageFact::WithoutAmount),
            "OBSERVED the fact noted on the call's context; EXPECTED the sink's answer"
        );
        drop(feed);
    }

    // req: THR-FR-44
    /// VIBE-3219: the caller's hang-up and the provider's own end can meet.
    /// The provider's stream ends early, the stream's own interrupted write
    /// is open at the sink, and the caller hangs up at that moment. The fact
    /// is written once, and it is noted on the call's context although the
    /// stream that asked for it is gone, so the call's reservation is
    /// settled by a fact that exists.
    #[tokio::test]
    async fn the_fact_is_written_once_and_noted_when_the_caller_hangs_up_while_the_provider_ends() {
        let sink = Arc::new(CutSink::default());
        sink.hold_writes.store(true, SEQ);
        let (response, context, feed) = cut_call(sink.clone());
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        // The provider's stream ends before its end event.
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        // Read the stream until its own interrupted write is open at the sink.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while !sink.entered.load(SEQ) && tokio::time::Instant::now() < deadline {
            let _ = tokio::time::timeout(Duration::from_millis(10), body.next()).await;
        }
        assert!(
            sink.entered.load(SEQ),
            "OBSERVED no interrupted write five seconds after the provider's stream ended early; \
             EXPECTED the stream's own interrupted write"
        );
        // The caller hangs up while that write is open; then the write ends.
        drop(body);
        sink.release.store(true, SEQ);
        let noted = within_five_seconds(|| context.usage_fact().is_some()).await;
        // Time for a second write, if anything would make one.
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(
            sink.interrupted.load(SEQ),
            1,
            "OBSERVED the number of interrupted facts written when the caller's hang-up met the \
             provider's own end; EXPECTED exactly one"
        );
        assert!(
            noted,
            "OBSERVED no fact noted on the call's context five seconds after the write ended; \
             EXPECTED the written fact noted although the caller had hung up"
        );
        assert_eq!(
            context.usage_fact(),
            Some(UsageFact::WithoutAmount),
            "OBSERVED the fact noted on the call's context; EXPECTED the sink's answer"
        );
    }

    /// A provider's error event inside the stream, as the provider writes it.
    const FAILED_ERROR_EVENT: &str = concat!(
        "event: error\n",
        "data: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n",
    );

    // req: THR-FR-44
    /// VIBE-3458: a provider's error event inside the stream ends the call
    /// with the stream's own `failed` line. The provider bills what it wrote
    /// before the error, so the call leaves the same interrupted fact a cut
    /// leaves: the served model and the usage the stream carried, the
    /// capacity that served the call, written once and noted on the call's
    /// context, and no completed fact.
    /// VIBE-3682 item 2: the provider's own stop word maps onto the closed
    /// set, and any other word, ours included, claims nothing.
    #[test]
    fn the_providers_stop_word_maps_onto_the_closed_set_and_an_unknown_word_claims_nothing() {
        for (word, expected) in [
            ("end_turn", Some(StopReason::EndTurn)),
            ("max_tokens", Some(StopReason::OutputLimit)),
            ("tool_use", Some(StopReason::ToolUse)),
            ("stop_sequence", Some(StopReason::StopSequence)),
            ("refusal", Some(StopReason::Refused)),
            ("pause_turn", None),
            ("model_context_window_exceeded", None),
            ("output_limit", None),
            ("END_TURN", None),
            ("", None),
        ] {
            assert_eq!(
                stop_reason_of(word),
                expected,
                "OBSERVED the stop for the provider word {word:?}; EXPECTED {expected:?}"
            );
        }
    }

    /// VIBE-3682 item 2, through the route: a reply the provider stopped at
    /// its output limit ends with a Completed outcome whose `stop` says so.
    #[tokio::test]
    async fn a_reply_stopped_at_its_output_limit_completes_with_stop_output_limit() {
        let sink = Arc::new(CutSink::default());
        let (response, _context, feed) = cut_call(sink);
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        feed.send(Bytes::from_static(concat!(
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"The first of\"}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"max_tokens\"},\"usage\":{\"output_tokens\":4}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        ).as_bytes()))
            .unwrap();
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        let mut sent = Vec::new();
        while let Ok(Some(Ok(bytes))) =
            tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
            sent.extend_from_slice(&bytes);
        }
        let text = String::from_utf8_lossy(&sent).into_owned();
        let terminal = text
            .lines()
            .rfind(|line| !line.trim().is_empty())
            .and_then(|line| serde_json::from_str::<InferenceEvent>(line).ok());
        let Some(InferenceEvent::Completed(outcome)) = terminal else {
            panic!("OBSERVED the stream's last line in {text:?}; EXPECTED a Completed outcome");
        };
        assert_eq!(
            outcome.stop,
            Some(StopReason::OutputLimit),
            "OBSERVED the outcome's stop {:?}; EXPECTED output_limit for a reply the provider \
             stopped at max_tokens",
            outcome.stop
        );
    }

    /// The Completed outcome of one call whose stream ends with `delta` in
    /// its `message_delta` and no content block, as testing's s3i-t3682
    /// refusals did (VIBE-3682).
    async fn completed_outcome_for(delta: &str) -> InferenceOutcome {
        let sink = Arc::new(CutSink::default());
        let (response, _context, feed) = cut_call(sink);
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        feed.send(Bytes::from(format!(
            "data: {{\"type\":\"message_delta\",\"delta\":{delta},\"usage\":{{\"output_tokens\":0}}}}\n\n\
             data: {{\"type\":\"message_stop\"}}\n\n"
        )))
        .unwrap();
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        let mut sent = Vec::new();
        while let Ok(Some(Ok(bytes))) =
            tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
            sent.extend_from_slice(&bytes);
        }
        let text = String::from_utf8_lossy(&sent).into_owned();
        let terminal = text
            .lines()
            .rfind(|line| !line.trim().is_empty())
            .and_then(|line| serde_json::from_str::<InferenceEvent>(line).ok());
        let Some(InferenceEvent::Completed(outcome)) = terminal else {
            panic!("OBSERVED the stream's last line in {text:?} for {delta}; EXPECTED a Completed outcome");
        };
        outcome
    }

    /// VIBE-3682 part 1b, the second shape (testing's F-c22-1 in C9's paid
    /// look): the provider declines in a text-only turn after part of an
    /// answer has streamed. The partial text is forwarded as it came, the
    /// outcome still ends `refused` with the provider's refusal, and the call
    /// line names the category. Nothing in the writer depends on what came
    /// before the decline.
    #[tokio::test]
    async fn a_decline_after_answer_text_keeps_the_text_and_ends_refused() {
        use hv_contracts::ports::inference::RefusalCategory;
        let captured = Captured::default();
        let writer = captured.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || writer.clone())
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);
        let sink = Arc::new(CutSink::default());
        let (response, _context, feed) = cut_call(sink);
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        feed.send(Bytes::from_static(concat!(
            "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
            "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Partial answer\"}}\n\n",
            "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
            "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"refusal\",\"stop_details\":{\"type\":\"refusal\",\"category\":\"bio\",\"explanation\":\"Declined.\"}},\"usage\":{\"output_tokens\":3}}\n\n",
            "data: {\"type\":\"message_stop\"}\n\n",
        ).as_bytes()))
            .unwrap();
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        let mut sent = Vec::new();
        while let Ok(Some(Ok(bytes))) =
            tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
            sent.extend_from_slice(&bytes);
        }
        let text = String::from_utf8_lossy(&sent).into_owned();
        let events: Vec<InferenceEvent> = text
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter_map(|line| serde_json::from_str::<InferenceEvent>(line).ok())
            .collect();
        let streamed: String = events
            .iter()
            .filter_map(|event| match event {
                InferenceEvent::TextDelta { text } => Some(text.as_str().to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(
            streamed, "Partial answer",
            "OBSERVED the forwarded text {streamed:?} in {text:?}; EXPECTED the partial answer as it came"
        );
        let Some(InferenceEvent::Completed(outcome)) = events.last() else {
            panic!("OBSERVED the last event in {text:?}; EXPECTED a Completed outcome");
        };
        assert_eq!(
            (
                outcome.stop,
                outcome.refusal.as_ref().map(|refusal| refusal.category)
            ),
            (Some(StopReason::Refused), Some(RefusalCategory::Bio)),
            "OBSERVED stop {:?} and refusal {:?} after a partial answer; EXPECTED refused with the provider's category",
            outcome.stop,
            outcome.refusal
        );
        let log = String::from_utf8_lossy(&captured.0.lock().unwrap()).into_owned();
        assert!(
            log.lines().any(|line| line.contains("native call ended")
                && line.contains("stop_reason=refusal")
                && line.contains("stop_category=bio")
                && line.contains("text=1")),
            "OBSERVED the log {log:?}; EXPECTED one call line with stop_reason=refusal, stop_category=bio and text=1"
        );
    }

    /// VIBE-3682 part 1b: a declined call hands the engine a typed declined
    /// end. Beside stop `refused` the outcome carries the provider's refusal
    /// (integration's contract member 050c66d7ef67): its category as a closed
    /// word (an unknown word reads `other`; none named, a null stop_details or
    /// none read reads `unstated`) and its explanation as bounded text, valid
    /// for the contract's ShortText (no control character but newline and tab,
    /// at most 4096 bytes), absent when the provider gave none or only
    /// characters the contract refuses. No other stop carries a refusal.
    #[tokio::test]
    async fn a_declined_call_completes_with_the_providers_refusal() {
        use hv_contracts::ports::inference::RefusalCategory;
        let declined = |category: &str, explanation: &str| {
            format!(
                r#"{{"stop_reason":"refusal","stop_details":{{"type":"refusal","category":{category},"explanation":{explanation}}}}}"#
            )
        };
        let long = "x".repeat(5000);
        for (delta, category, explanation) in [
            (
                declined("\"bio\"", "\"This request was declined.\""),
                RefusalCategory::Bio,
                Some("This request was declined."),
            ),
            (
                declined("\"weird_new\"", "\"Declined.\""),
                RefusalCategory::Other,
                Some("Declined."),
            ),
            (declined("null", "null"), RefusalCategory::Unstated, None),
            (declined("\"cyber\"", "\"\""), RefusalCategory::Cyber, None),
            (
                r#"{"stop_reason":"refusal","stop_details":null}"#.to_owned(),
                RefusalCategory::Unstated,
                None,
            ),
            (
                r#"{"stop_reason":"refusal"}"#.to_owned(),
                RefusalCategory::Unstated,
                None,
            ),
        ] {
            let outcome = completed_outcome_for(&delta).await;
            assert_eq!(
                outcome.stop,
                Some(StopReason::Refused),
                "OBSERVED stop {:?} for {delta}; EXPECTED refused",
                outcome.stop
            );
            let refusal = outcome.refusal.unwrap_or_else(|| {
                panic!("OBSERVED no refusal on the outcome for {delta}; EXPECTED the provider's refusal")
            });
            assert_eq!(
                (
                    refusal.category,
                    refusal.explanation.as_ref().map(|text| text.as_str())
                ),
                (category, explanation),
                "OBSERVED the refusal for {delta}; EXPECTED its closed category and explanation"
            );
        }
        let delta = declined(
            "\"general_harms\"",
            &serde_json::to_string(&format!("a\u{1b}[2Jb\u{7}c\nd\te {long}")).unwrap(),
        );
        let outcome = completed_outcome_for(&delta).await;
        let refusal = outcome
            .refusal
            .expect("OBSERVED no refusal; EXPECTED one beside stop refused");
        assert_eq!(refusal.category, RefusalCategory::GeneralHarms);
        let shown = refusal
            .explanation
            .expect("OBSERVED no explanation; EXPECTED the bounded, cleaned text");
        let shown = shown.as_str();
        assert!(
            shown.len() <= hv_contracts::ident::TEXT_MAX_BYTES
                && shown.starts_with("a")
                && shown.contains("c\nd\te ")
                && !shown
                    .chars()
                    .any(|c| c.is_control() && c != '\n' && c != '\t'),
            "OBSERVED the explanation {shown:?} ({} bytes); EXPECTED it within {} bytes, with no control character but newline and tab",
            shown.len(),
            hv_contracts::ident::TEXT_MAX_BYTES
        );
        let ended = completed_outcome_for(r#"{"stop_reason":"end_turn"}"#).await;
        assert_eq!(
            ended.refusal, None,
            "OBSERVED a refusal beside stop {:?}; EXPECTED none beside any stop but refused",
            ended.stop
        );
    }

    #[tokio::test]
    async fn a_stream_that_ends_with_its_own_failed_line_writes_one_interrupted_fact() {
        let sink = Arc::new(CutSink::default());
        let (response, context, feed) = cut_call(sink.clone());
        feed.send(Bytes::from_static(CUT_MESSAGE_START.as_bytes()))
            .unwrap();
        feed.send(Bytes::from_static(FAILED_ERROR_EVENT.as_bytes()))
            .unwrap();
        drop(feed);
        let mut body = response.into_body().into_data_stream();
        let mut sent = Vec::new();
        while let Ok(Some(Ok(bytes))) =
            tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
            sent.extend_from_slice(&bytes);
        }
        // The premise: the stream ended with its own `failed` line, not with
        // the interrupted line of a provider that only stopped sending.
        let text = String::from_utf8_lossy(&sent).into_owned();
        let last = text.lines().rfind(|line| !line.trim().is_empty());
        let terminal = last.and_then(|line| serde_json::from_str::<InferenceEvent>(line).ok());
        assert!(
            matches!(terminal, Some(InferenceEvent::Failed { .. })),
            "OBSERVED the stream's last line {last:?}; EXPECTED the stream's own failed line \
             after the provider's error event"
        );
        let noted = within_five_seconds(|| context.usage_fact().is_some()).await;
        assert_eq!(
            (sink.interrupted.load(SEQ), sink.completed.load(SEQ)),
            (1, 0),
            "OBSERVED (interrupted, completed) facts for a call whose stream ended with its own \
             failed line; EXPECTED exactly one interrupted fact and no completed one"
        );
        assert!(
            noted,
            "OBSERVED no fact noted on the call's context five seconds after the failed line; \
             EXPECTED the written fact noted"
        );
        let CutFact {
            request_id,
            served,
            usage,
            capacity,
        } = sink
            .last
            .lock()
            .unwrap()
            .clone()
            .expect("the interrupted fact's arguments");
        assert_eq!(
            request_id.as_deref(),
            Some(CUT_REQUEST_ID),
            "OBSERVED the request id the interrupted fact was written with; EXPECTED the serve \
             loop's request id of the attempt that served the call: without it the run receipt \
             lists the fact apart from its call"
        );
        assert_eq!(
            served.as_deref(),
            Some("claude-sonnet-4-6"),
            "OBSERVED the fact's served model; EXPECTED the model the stream named before the \
             provider's error event"
        );
        assert!(
            usage.input_tokens.is_some(),
            "OBSERVED usage {usage:?} on the fact; EXPECTED the input count the stream carried \
             before the provider's error event"
        );
        assert_eq!(
            capacity,
            Some(CapacityClass::ApiKey),
            "OBSERVED the fact's capacity; EXPECTED the API-key capacity that served the call"
        );
        assert_eq!(
            context.usage_fact(),
            Some(UsageFact::WithoutAmount),
            "OBSERVED the fact noted on the call's context; EXPECTED the sink's answer"
        );
    }
}

/// VIBE-3851: which configured accounts the native route reads as billed
/// per call. Shared with run_budget's tests.
#[cfg(test)]
pub(crate) mod per_call_account_tests {
    use super::*;
    use crate::config::{AccountConfig, Config};
    use crate::credential::Credential;

    /// An account of `provider` holding `credential`, under `plan_type`.
    pub(crate) fn account(
        name: &str,
        plan_type: &str,
        provider: Provider,
        credential: Option<Credential>,
    ) -> AccountConfig {
        AccountConfig {
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            name: name.to_owned(),
            plan_type: plan_type.to_owned(),
            provider,
            credential,
            broker_lease: None,
            upstream_url: None,
            model: None,
            team_id: None,
        }
    }

    /// A key-shaped value for a test; never a real key.
    pub(crate) fn key(value: &str) -> Option<Credential> {
        Some(Credential::Apikey {
            key: value.to_owned(),
        })
    }

    /// A configuration holding exactly `accounts`.
    pub(crate) fn config_with(accounts: Vec<AccountConfig>) -> Config {
        Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: Default::default(),
            accounts,
            config_file: "/dev/null".into(),
            model_mapping: Default::default(),
            api_overflow: Default::default(),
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

    /// A hand-written account of provider `anthropic` that holds an API key
    /// (inline, from the environment or from the local store: each resolves
    /// to the same credential) is billed per call, as `anthropic-api` is. A
    /// signed-in account and an account with no credential are not. The
    /// recorded test account is billed by no provider and is not counted, by
    /// its key alone (the replay key the daemon mints, or the recorded
    /// source's marker): an account of the recorded plan that holds a real
    /// key bills per call like any other (review-inference's P1, 29 Nov).
    #[test]
    fn every_account_that_holds_an_api_key_is_read_as_billed_per_call() {
        let config = config_with(vec![
            account(
                "hand-written-key",
                "max",
                Provider::Anthropic,
                key("planted-hand-written-key-0001"),
            ),
            account(
                "api",
                "api",
                Provider::AnthropicApi,
                key("planted-api-key-0002"),
            ),
            account(
                "signed-in",
                "max",
                Provider::Anthropic,
                Some(Credential::Oauth(crate::oauth::OAuthCredential {
                    email: None,
                    access_token: "planted-sign-in-access".into(),
                    refresh_token: "planted-sign-in-refresh".into(),
                    expires_at: u64::MAX / 2,
                    id_token: None,
                    chatgpt_account_id: None,
                    chatgpt_account_is_fedramp: false,
                    kimi_device_id: None,
                })),
            ),
            account("no-credential", "max", Provider::Anthropic, None),
            account(
                "recorded-replay",
                "max",
                Provider::Anthropic,
                key("recorded-0123456789abcdef0123456789abcdef"),
            ),
            account(
                "recorded-marker",
                "max",
                Provider::Anthropic,
                key(crate::credential::RECORDED_MARKER),
            ),
            account(
                "recorded-plan-with-a-real-key",
                "recorded",
                Provider::Anthropic,
                key("planted-replay-0003"),
            ),
            account(
                "deepseek-key",
                "api",
                Provider::DeepSeek,
                key("planted-deepseek-key-0004"),
            ),
            account(
                "muse-key",
                "api",
                Provider::MuseCode,
                key("planted-muse-key-0005"),
            ),
        ]);
        let mut names: Vec<String> = api_key_account_names(&config).into_iter().collect();
        names.sort();
        assert_eq!(
            names,
            vec![
                "api".to_owned(),
                "hand-written-key".to_owned(),
                "recorded-plan-with-a-real-key".to_owned()
            ],
            "OBSERVED the accounts read as billed per call; EXPECTED every account holding an API \
             key on the native route (provider anthropic or anthropic-api), and not the \
             signed-in account, the account with no credential, a recording's key or a key of \
             a provider the native route does not serve; the recorded plan alone exempts \
             nothing"
        );
    }
}

#[cfg(test)]
mod connect_refusal_tests {
    use super::*;

    #[test]
    fn connect_refusals_have_registered_final_statuses() {
        for (refusal, status) in [
            (InferenceRefusal::NoAccountConnected, 409),
            (InferenceRefusal::CustodyNotAttached, 409),
            (InferenceRefusal::ProviderUnreachable, 503),
            (InferenceRefusal::ConfirmationRequired, 403),
            (InferenceRefusal::ConfirmationExpired, 403),
            (InferenceRefusal::CodeNotAccepted, 400),
            (InferenceRefusal::NoCode, 400),
            (InferenceRefusal::OauthNotAllowedForOrganization, 403),
        ] {
            let row = NativeRefusal::Inference(refusal).site();
            assert_eq!(row.status, status);
            assert_eq!(row.retryability, Final);
            assert!(matches!(
                refusal_error(NativeRefusal::Inference(refusal), None, None, ""),
                InferenceError::Refused { .. }
            ));
        }
    }
}

#[cfg(test)]
mod lease_debug_tests {
    use super::CredentialLease;

    /// A lease formatted for a log line or a panic message shows no part of
    /// its token (VIBE-3382).
    #[test]
    fn a_formatted_credential_lease_shows_no_part_of_its_token() {
        let token = "glk-PLANTED-3382-z9Qw7Lm2Xc";
        let lease = CredentialLease {
            schema: "hv.inference.credential.lease/1".to_owned(),
            lease_id: "lease-01".to_owned(),
            token: token.to_owned(),
            issued_at: 11,
            expires_at: 22,
            renew_after: 33,
        };
        let granted: Result<CredentialLease, ()> = Ok(lease.clone());
        for shown in [
            format!("{lease:?}"),
            format!("{lease:#?}"),
            format!("{granted:?}"),
        ] {
            for start in 0..=token.len() - 6 {
                let part = &token[start..start + 6];
                assert!(
                    !shown.contains(part),
                    "OBSERVED {part:?} of the token in the formatted lease; EXPECTED no six \
                     characters of it"
                );
            }
            for kept in ["lease-01", "11", "22", "33"] {
                assert!(
                    shown.contains(kept),
                    "OBSERVED {shown:?}; EXPECTED the lease's other fields readable, {kept:?} \
                     among them"
                );
            }
        }
        // The wire form is unchanged: the token crosses in the answer's body.
        let wire = serde_json::to_string(&lease).expect("a lease encodes");
        assert!(wire.contains(token));
    }
}
