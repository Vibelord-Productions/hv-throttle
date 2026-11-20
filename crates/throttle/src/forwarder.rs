use anyhow::{bail, Context, Result};
use axum::body::Body;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Response};
use bytes::Bytes;
use parking_lot::RwLock;
use reqwest::Client;
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use crate::config::AccountConfig;
use crate::credential::Credential;
use crate::provider::{Provider, WireProtocol};

/// Connection-scoped headers that are meaningless to a new hop and must be
/// stripped in both directions.
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "host",
    "content-length",
];

/// Client request headers we deliberately relay upstream. Anything not on this
/// list is dropped (allowlist posture, #15).
const ALLOWED_REQUEST_HEADERS: &[&str] = &[
    "content-type",
    "accept",
    "anthropic-version",
    "anthropic-beta",
    "anthropic-dangerous-direct-browser-access",
    "x-request-id",
    "user-agent",
    // chatgpt.com sentinel token — injected by proxy, pass through
    "openai-sentinel-chat-requirements-token",
];

/// Response headers upstream must never be allowed to set on the client
/// response (cookies / CORS grants, #21).
const BLOCKED_RESPONSE_HEADERS: &[&str] = &[
    "set-cookie",
    "set-cookie2",
    "access-control-allow-origin",
    "access-control-allow-credentials",
    "access-control-allow-methods",
    "access-control-allow-headers",
];

fn is_hop_by_hop(name: &str) -> bool {
    HOP_BY_HOP.contains(&name.to_ascii_lowercase().as_str())
}

/// Reserved responses have a stricter reverse boundary than ordinary pooled
/// traffic. Header-name filtering catches aliases that may carry credentials;
/// the exact-value guard catches a reflecting upstream that places the fixed
/// key under an otherwise innocuous name. The body remains byte-transparent.
fn is_credential_shaped_response_header(name: &str) -> bool {
    // Match complete semantic components, including the concatenated spellings
    // seen in provider/gateway aliases. Matching generic `key`, `token`, or
    // `secret` substrings would unnecessarily strip unrelated provider metadata.
    let normalized = name.to_ascii_lowercase().replace('_', "-");
    let parts = normalized
        .split('-')
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>();
    parts.iter().any(|part| {
        matches!(
            *part,
            "authorization"
                | "authentication"
                | "apikey"
                | "apitoken"
                | "authtoken"
                | "accesstoken"
                | "clientsecret"
                | "secretkey"
                | "subscriptionkey"
        )
    }) || parts.windows(2).any(|pair| {
        (pair[0] == "api" && pair[1] == "key")
            || (pair[0] == "api" && pair[1] == "token")
            || (pair[0] == "auth" && pair[1] == "token")
            || (pair[0] == "access" && pair[1] == "token")
            || (pair[0] == "client" && pair[1] == "secret")
            || (pair[0] == "secret" && pair[1] == "key")
            || (pair[0] == "subscription" && pair[1] == "key")
    })
}

fn bytes_equal_constant_time(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0u8, |difference, (left, right)| difference | (left ^ right))
        == 0
}

fn header_value_contains_secret(value: &[u8], secret: &[u8]) -> bool {
    !secret.is_empty()
        && value
            .windows(secret.len())
            .any(|window| bytes_equal_constant_time(window, secret))
}

fn connection_nominated_headers(headers: &reqwest::header::HeaderMap) -> HashSet<String> {
    headers
        .get_all(reqwest::header::CONNECTION)
        .iter()
        .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
        .filter_map(|raw| {
            let start = raw
                .iter()
                .position(|byte| !byte.is_ascii_whitespace())
                .unwrap_or(raw.len());
            let end = raw
                .iter()
                .rposition(|byte| !byte.is_ascii_whitespace())
                .map_or(start, |index| index + 1);
            HeaderName::from_bytes(&raw[start..end]).ok()
        })
        .map(|name| name.as_str().to_ascii_lowercase())
        .collect()
}

fn response_header_is_blocked(
    name: &str,
    value: &[u8],
    connection_nominated: &HashSet<String>,
    reserved_secrets: Option<&[Option<&[u8]>; 2]>,
) -> bool {
    is_hop_by_hop(name)
        || connection_nominated.contains(name)
        || BLOCKED_RESPONSE_HEADERS.contains(&name)
        || reserved_secrets.is_some_and(|secrets| {
            is_credential_shaped_response_header(name)
                || secrets
                    .iter()
                    .flatten()
                    .any(|secret| header_value_contains_secret(value, secret))
        })
}

/// True for a Codex client header we are willing to relay upstream. Ordinary
/// subscription traffic retains the historical `x-codex-*` compatibility
/// namespace. Reserved OpenAI traffic does not: its pricing boundary is
/// deny-by-default, so only the fixed, reviewed names may reach the provider.
fn codex_header_allowed(lower: &str, allow_codex_namespace: bool) -> bool {
    const CODEX_ALLOWED: &[&str] = &[
        "content-type",
        "accept",
        "user-agent",
        "session-id",
        "thread-id",
        "x-client-request-id",
        "x-openai-subagent",
        "originator",
        "traceparent",
        "tracestate",
        "baggage",
        "openai-beta",
    ];
    // Native Codex metadata does not expand the fixed Reserved API contract.
    const NATIVE_CODEX_METADATA: &[&str] = &[
        "x-oai-attestation",
        "x-responsesapi-include-timing-metrics",
        "x-models-etag",
    ];
    CODEX_ALLOWED.contains(&lower)
        || (allow_codex_namespace
            && (lower.starts_with("x-codex-") || NATIVE_CODEX_METADATA.contains(&lower)))
}

/// Codex client headers that carry caller identity/auth and must be dropped —
/// routing identity is re-established from the selected credential.
fn codex_header_sensitive(lower: &str) -> bool {
    const CODEX_SENSITIVE: &[&str] = &[
        "authorization",
        "x-api-key",
        "chatgpt-account-id",
        "x-openai-fedramp",
        "openai-organization",
        "openai-project",
    ];
    CODEX_SENSITIVE.contains(&lower)
}

/// How `forward_once` re-establishes routing identity on the upstream request —
/// the one axis that distinguishes the two byte-transparent forward arms.
///
/// - `Token`: the Anthropic-dialect (native) lane. The provider decides its own
///   auth headers from the live bearer token and matching optional Kimi device
///   identity via `inject_auth_headers`. This is
///   also the lane that carries the chatgpt.com transport specializations
///   (sentinel-token fetch + 15s Cloudflare cap) when the account is
///   `OpenAIResponses`.
/// - `Codex`: the byte-transparent Codex lane. Auth is established inline from the
///   selected credential (Bearer + `chatgpt-account-id` + `x-openai-fedramp`),
///   never from a client header. It never fetches a sentinel nor applies the 15s
///   cap, even though a Codex account's wire protocol is `OpenAIResponses`.
pub enum ForwardAuth<'a> {
    /// Native lane: provider-injected bearer auth. `device` must come from the
    /// same live credential snapshot as `token`; a Kimi refresh may adopt an
    /// operator-replaced device identity while the daemon is running.
    Token {
        token: &'a str,
        device: Option<&'a crate::provider::KimiDeviceIdentity>,
    },
    /// Codex byte-transparent lane: credential-based inline auth.
    Codex(&'a Credential),
}

/// Time bounds for one upstream attempt (BEY-7179 WP-1 step 4).
///
/// The shared client carries no reqwest read timeout; every bound is applied
/// per attempt by [`PreparedForward::send`], so the Anthropic serve loop can
/// give header and non-streaming waits the configured request timeout while
/// every other caller keeps the historical inactivity shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForwardBounds {
    /// Historical shape: the stream inactivity timeout bounds the wait for
    /// response headers and every gap between body reads. Codex, Reserved,
    /// model discovery and the classifier keep it.
    Idle,
    /// The Anthropic serve loop: `timeout` (`[server].request_timeout_secs`)
    /// bounds the wait for response headers and, from the same dispatch
    /// instant, a non-streaming body. A `text/event-stream` body is bounded
    /// only by the stream inactivity timeout, never by its total duration.
    Request { timeout: Duration },
}

/// Which transport bound elapsed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutStage {
    /// No response headers within the attempt's header bound.
    Headers,
    /// A body gap outlived the stream inactivity timeout.
    BodyIdle,
    /// A non-streaming body did not finish within the request timeout.
    BodyDeadline,
}

/// A per-attempt transport bound elapsed. Typed so callers classify the
/// failure without parsing error prose.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTimeout {
    pub stage: TimeoutStage,
}

impl std::fmt::Display for TransportTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.stage {
            TimeoutStage::Headers => "upstream response headers did not arrive in time",
            TimeoutStage::BodyIdle => "upstream body was silent past the stream idle timeout",
            TimeoutStage::BodyDeadline => {
                "upstream non-streaming body did not finish within the request timeout"
            }
        })
    }
}

impl std::error::Error for TransportTimeout {}

/// The stage of a [`TransportTimeout`] anywhere in `error`'s chain.
pub fn transport_timeout_stage(error: &anyhow::Error) -> Option<TimeoutStage> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<TransportTimeout>())
        .map(|timeout| timeout.stage)
}

/// How a relayed body is bounded once headers have arrived.
#[derive(Debug, Clone, Copy)]
enum BodyBound {
    Idle(Duration),
    Deadline(tokio::time::Instant),
}

type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// Bound every body read: an idle gap or an absolute deadline ends the stream
/// with a typed [`TransportTimeout`]. Chunks pass through as they arrive; the
/// body is never collected.
fn bounded_body_stream<S>(
    upstream: S,
    bound: BodyBound,
) -> impl futures_util::Stream<Item = Result<Bytes, BoxError>> + Send
where
    S: futures_util::Stream<Item = reqwest::Result<Bytes>> + Send + 'static,
{
    use futures_util::StreamExt;
    async_stream::stream! {
        futures_util::pin_mut!(upstream);
        loop {
            let next = match bound {
                BodyBound::Idle(idle) => tokio::time::timeout(idle, upstream.next())
                    .await
                    .map_err(|_| TimeoutStage::BodyIdle),
                BodyBound::Deadline(deadline) => tokio::time::timeout_at(deadline, upstream.next())
                    .await
                    .map_err(|_| TimeoutStage::BodyDeadline),
            };
            match next {
                Ok(Some(Ok(chunk))) => yield Ok(chunk),
                Ok(Some(Err(error))) => {
                    yield Err(Box::new(error) as BoxError);
                    break;
                }
                Ok(None) => break,
                Err(stage) => {
                    yield Err(Box::new(TransportTimeout { stage }) as BoxError);
                    break;
                }
            }
        }
    }
}

/// A fully validated upstream request that has not yet crossed the transport
/// handoff boundary.
///
/// Building this value resolves the method and URL, applies the appropriate
/// client-header allowlist, injects provider authentication, and fixes the
/// exact request body. It performs no network I/O. Reserved-capacity callers
/// therefore prepare first, durably mark their dispatch `SUBMITTING`, and only
/// then consume this value with [`send`](Self::send). The consuming API also
/// makes an accidental second handoff impossible.
#[must_use = "a prepared forward has no provider effect until send() is awaited"]
pub struct PreparedForward {
    client: Client,
    request: reqwest::Request,
    failure_context: &'static str,
    /// Client-facing SSE keepalive for this response's stream (see
    /// `Forwarder::stream_keepalive`). Carried per-forward so `send` can wrap
    /// the body without reaching back into the `Forwarder`.
    stream_keepalive: Duration,
    /// The forwarder's stream inactivity timeout (`Forwarder::stream_idle_timeout`).
    stream_idle_timeout: Duration,
    /// This attempt's header/body bounds: [`ForwardBounds::Idle`] unless the
    /// caller selected another shape with [`PreparedForward::bounded`].
    bounds: ForwardBounds,
    /// Present only for the fixed reserved-API path. The selected credential
    /// and the other configured fixed credential are retained as at most two
    /// Arc owners, so reverse-header filtering never copies either raw key.
    reserved_response_credentials: Option<ReservedResponseCredentials>,
}

struct ReservedResponseCredentials {
    selected: Arc<Credential>,
    additional: Option<Arc<Credential>>,
}

impl PreparedForward {
    /// Select this attempt's transport bounds (default [`ForwardBounds::Idle`]).
    pub fn bounded(mut self, bounds: ForwardBounds) -> Self {
        self.bounds = bounds;
        self
    }

    /// Perform the one upstream transport handoff and relay its response.
    ///
    /// For reserved dispatches the durable `SUBMITTING` transition must happen
    /// immediately before this call. Any error returned after entry is
    /// conservatively outcome-unknown: reqwest cannot prove whether request
    /// bytes reached the provider.
    pub async fn send(self) -> Result<Response<Body>> {
        let Self {
            client,
            request,
            failure_context,
            reserved_response_credentials,
            stream_keepalive,
            stream_idle_timeout,
            bounds,
        } = self;
        let dispatched = tokio::time::Instant::now();
        let header_bound = match bounds {
            ForwardBounds::Idle => stream_idle_timeout,
            ForwardBounds::Request { timeout } => timeout,
        };
        let upstream = match tokio::time::timeout(header_bound, client.execute(request)).await {
            Ok(result) => result.context(failure_context)?,
            Err(_) => {
                return Err(anyhow::Error::new(TransportTimeout {
                    stage: TimeoutStage::Headers,
                })
                .context(failure_context))
            }
        };
        // A non-streaming body shares the header wait's request deadline; an
        // event stream is bounded by inactivity only (never total duration).
        let body_bound = |is_event_stream: bool| match bounds {
            ForwardBounds::Request { timeout } if !is_event_stream => dispatched
                .checked_add(timeout)
                .map_or(BodyBound::Idle(stream_idle_timeout), BodyBound::Deadline),
            _ => BodyBound::Idle(stream_idle_timeout),
        };
        Ok(relay_upstream_response(
            upstream,
            reserved_response_credentials.as_ref(),
            stream_keepalive,
            body_bound,
        ))
    }
}

pub struct Forwarder {
    /// Shared fallback client for any path that has no account context.
    client: Client,
    /// One client — and therefore one connection pool — per account, built
    /// lazily on first use. A single shared client multiplexes every
    /// account's traffic over one HTTP/2 connection per host, which under
    /// dozens of concurrent SSE streams hits h2 head-of-line contention and
    /// can fail streams (hyperium/h2#531, reqwest#1276). Per-account pools
    /// isolate a wedged or slow upstream connection to that one account and
    /// sidestep the single-connection multiplexing limit — a strict capacity
    /// increase for a multi-account pool.
    per_account: RwLock<HashMap<String, Client>>,
    connect_timeout: Duration,
    stream_idle_timeout: Duration,
    /// How long a streamed (`text/event-stream`) response may be quiet before a
    /// benign SSE comment heartbeat is sent to the CLIENT, so an idle-but-alive
    /// stream is not reaped by a keepalive-less intermediary (e.g. a socat/NAT
    /// hop on the way to a relay). `0` disables. Distinct from
    /// `stream_idle_timeout`, which *aborts* a stalled UPSTREAM.
    stream_keepalive: Duration,
}

/// Default client-facing SSE keepalive. Kept well under common NAT/idle
/// windows (typically 60 s) so a long quiet turn never looks dead to a hop in
/// the middle. Programmatic callers can override it; no TOML setting is wired.
const DEFAULT_STREAM_KEEPALIVE_SECS: u64 = 15;

/// Build an upstream client tuned for long-lived concurrent SSE streams.
/// All timeout/pool settings live here so per-account clients and the shared
/// fallback client are configured identically.
fn build_client(connect_timeout: Duration, stream_idle_timeout: Duration) -> Result<Client> {
    validate_transport_timeouts_at(
        tokio::time::Instant::now(),
        connect_timeout,
        stream_idle_timeout,
    )?;
    build_client_after_timeout_validation(connect_timeout)
}

/// Build after the caller has validated both timeouts against one current
/// monotonic sample. Keeping the infallible-authority boundary separate lets
/// `client_for` retain its shared-client fallback for reqwest builder failures
/// without ever treating an unrepresentable timeout as a builder failure.
///
/// The client carries no read or whole-request timeout: [`PreparedForward::send`]
/// bounds each attempt by its [`ForwardBounds`] (BEY-7179), so one connection
/// pool can serve the inactivity-bounded historical shape and the Anthropic
/// serve loop's request-bounded header and non-streaming waits. Neither shape
/// ever caps the total length of a healthy event stream.
fn build_client_after_timeout_validation(connect_timeout: Duration) -> Result<Client> {
    Client::builder()
        .connect_timeout(connect_timeout)
        .pool_max_idle_per_host(32)
        .pool_idle_timeout(Duration::from_secs(90))
        .tcp_keepalive(Duration::from_secs(60))
        .http2_keep_alive_interval(Duration::from_secs(30))
        .http2_keep_alive_while_idle(true)
        .http2_adaptive_window(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .context("Failed to build HTTP client")
}

fn validate_transport_timeouts_at(
    now: tokio::time::Instant,
    connect_timeout: Duration,
    stream_idle_timeout: Duration,
) -> Result<()> {
    for (label, timeout) in [
        ("connect", connect_timeout),
        ("stream idle", stream_idle_timeout),
    ] {
        now.checked_add(timeout)
            .with_context(|| format!("{label} timeout exceeds the monotonic clock domain"))?;
    }
    Ok(())
}

fn checked_transport_timeout(seconds: u64, label: &str) -> Result<Duration> {
    if seconds == 0 {
        bail!("{label} timeout must be greater than zero");
    }
    let timeout = Duration::from_secs(seconds);
    tokio::time::Instant::now()
        .checked_add(timeout)
        .with_context(|| format!("{label} timeout exceeds the monotonic clock domain"))?;
    Ok(timeout)
}

/// Translate a completed upstream `reqwest` response into the axum response we
/// hand back to the client: status is preserved, hop-by-hop and blocked
/// headers are filtered, and the body is streamed rather than buffered.
/// `body_bound` chooses the body's transport bound from whether the response
/// is an event stream.
fn relay_upstream_response(
    upstream: reqwest::Response,
    reserved_response_credentials: Option<&ReservedResponseCredentials>,
    stream_keepalive: Duration,
    body_bound: impl FnOnce(bool) -> BodyBound,
) -> Response<Body> {
    let mut builder = Response::builder().status(upstream.status().as_u16());
    // Decide heartbeating before the response is consumed by `bytes_stream`.
    // Only unencoded `text/event-stream` responses get the keepalive. This
    // client does not decompress content codings, so comment bytes would
    // corrupt an encoded stream as surely as a buffered JSON body.
    let is_event_stream = upstream
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"));
    let is_unencoded = !upstream
        .headers()
        .contains_key(reqwest::header::CONTENT_ENCODING);
    let connection_nominated = connection_nominated_headers(upstream.headers());
    let reserved_secrets = reserved_response_credentials.map(|credentials| {
        [
            Some(credentials.selected.bearer_token().as_bytes()),
            credentials
                .additional
                .as_deref()
                .map(Credential::bearer_token)
                .map(str::as_bytes),
        ]
    });
    for (name, value) in upstream.headers() {
        let lower = name.as_str().to_ascii_lowercase();
        if response_header_is_blocked(
            &lower,
            value.as_bytes(),
            &connection_nominated,
            reserved_secrets.as_ref(),
        ) {
            continue;
        }
        if let (Ok(n), Ok(v)) = (
            HeaderName::from_str(name.as_str()),
            HeaderValue::from_bytes(value.as_bytes()),
        ) {
            builder = builder.header(n, v);
        }
    }
    let bytes = bounded_body_stream(upstream.bytes_stream(), body_bound(is_event_stream));
    let body = if is_event_stream && is_unencoded && !stream_keepalive.is_zero() {
        sse_keepalive_body(bytes, stream_keepalive)
    } else {
        Body::from_stream(bytes)
    };
    builder.body(body).expect("response builder invariant")
}

/// Wrap an SSE byte stream so the CLIENT receives a benign comment heartbeat
/// (`:\n\n`, ignored by every SSE consumer) whenever the upstream stays quiet
/// for `keepalive`. Upstream bytes — and upstream errors — pass through
/// unchanged; a heartbeat is emitted only after a complete SSE event boundary.
/// Network chunks may split a line or an event, so silence alone is not a safe
/// insertion point. This keeps an
/// idle-but-alive stream from being reaped by a keepalive-less intermediary
/// (the socat/NAT hop toward a relay) during a long quiet turn. A mid-stream
/// upstream reset still surfaces as a body error to the client — the heartbeat
/// prevents idle reaping, it does not resurrect a dropped upstream.
fn sse_keepalive_body<S>(upstream: S, keepalive: Duration) -> Body
where
    S: futures_util::Stream<Item = Result<Bytes, BoxError>> + Send + 'static,
{
    Body::from_stream(sse_keepalive_stream(upstream, keepalive))
}

/// The keepalive combinator, split out so it is testable without constructing a
/// `Body`. Emits a `:\n\n` SSE comment when quiet between events; passes every
/// upstream item (data or error) through verbatim. Framing uses constant state
/// and accepts LF, CRLF (including split pairs), and CR line endings.
fn sse_keepalive_stream<S, E>(
    upstream: S,
    keepalive: Duration,
) -> impl futures_util::Stream<Item = Result<Bytes, E>> + Send
where
    S: futures_util::Stream<Item = Result<Bytes, E>> + Send + 'static,
    E: Send + 'static,
{
    use futures_util::StreamExt;
    async_stream::stream! {
        futures_util::pin_mut!(upstream);
        let mut between_events = true;
        let mut line_has_bytes = false;
        let mut previous_was_cr = false;
        loop {
            let next = if between_events {
                match tokio::time::timeout(keepalive, upstream.next()).await {
                    Ok(next) => next,
                    Err(_) => {
                        yield Ok::<Bytes, E>(Bytes::from_static(b":\n\n"));
                        continue;
                    }
                }
            } else {
                upstream.next().await
            };
            match next {
                Some(Ok(chunk)) => {
                    for &byte in chunk.as_ref() {
                        if byte == b'\n' && previous_was_cr {
                            previous_was_cr = false;
                            continue;
                        }
                        previous_was_cr = byte == b'\r';
                        if matches!(byte, b'\r' | b'\n') {
                            between_events = !line_has_bytes;
                            line_has_bytes = false;
                        } else {
                            line_has_bytes = true;
                            between_events = false;
                        }
                    }
                    yield Ok(chunk);
                }
                Some(Err(error)) => {
                    yield Err(error);
                    break;
                }
                None => break,
            }
        }
    }
}

impl Forwarder {
    pub fn new(connect_timeout_secs: u64, stream_idle_timeout_secs: u64) -> Result<Self> {
        let connect_timeout = checked_transport_timeout(connect_timeout_secs, "connect")?;
        let stream_idle_timeout =
            checked_transport_timeout(stream_idle_timeout_secs, "stream idle")?;
        Ok(Self {
            client: build_client(connect_timeout, stream_idle_timeout)?,
            per_account: RwLock::new(HashMap::new()),
            connect_timeout,
            stream_idle_timeout,
            stream_keepalive: Duration::from_secs(DEFAULT_STREAM_KEEPALIVE_SECS),
        })
    }

    /// Override the client-facing SSE keepalive (seconds; `0` disables).
    /// Default daemon construction uses `DEFAULT_STREAM_KEEPALIVE_SECS`;
    /// this builder option is not currently projected from daemon config.
    pub fn with_stream_keepalive_secs(mut self, secs: u64) -> Self {
        self.stream_keepalive = Duration::from_secs(secs);
        self
    }

    /// Return the per-account client, building and caching it on first use.
    /// `reqwest::Client` is an `Arc` internally, so the clone is cheap and
    /// every caller shares the same connection pool for a given account.
    /// Falls back to the shared client if a per-account build ever fails, so
    /// forwarding never errors on client construction.
    fn client_for_key(&self, pool_key: &str) -> Result<Client> {
        // Revalidate on every use, before even returning a cached client. A
        // duration representable when the Forwarder was constructed need not
        // remain representable later in the monotonic clock's finite domain.
        validate_transport_timeouts_at(
            tokio::time::Instant::now(),
            self.connect_timeout,
            self.stream_idle_timeout,
        )?;
        if let Some(existing) = self.per_account.read().get(pool_key) {
            return Ok(existing.clone());
        }
        // Build outside the write lock. Only a successful build is cached; on
        // the (settings-fixed, so unreachable) failure path we serve the shared
        // client for this call alone, leaving a later call free to establish
        // the isolated per-account pool instead of pinning to the fallback.
        let Ok(fresh) = build_client_after_timeout_validation(self.connect_timeout) else {
            return Ok(self.client.clone());
        };
        // If a concurrent caller inserted first, keep theirs so every stream
        // for this pool key shares a single stable pool.
        Ok(self
            .per_account
            .write()
            .entry(pool_key.to_owned())
            .or_insert(fresh)
            .clone())
    }

    fn client_for(&self, account: &AccountConfig) -> Result<Client> {
        self.client_for_key(&account.name)
    }

    fn prepare_request(
        &self,
        client: Client,
        url: String,
        method: &str,
        headers: reqwest::header::HeaderMap,
        body: Bytes,
        failure_context: &'static str,
    ) -> Result<PreparedForward> {
        let method = reqwest::Method::from_str(method).context("invalid method")?;
        let request = client
            .request(method, &url)
            .headers(headers)
            .body(body)
            .build()
            .context("failed to prepare upstream request")?;
        Ok(PreparedForward {
            client,
            request,
            failure_context,
            reserved_response_credentials: None,
            stream_keepalive: self.stream_keepalive,
            stream_idle_timeout: self.stream_idle_timeout,
            bounds: ForwardBounds::Idle,
        })
    }

    // Preparation is the audit boundary for method, URL, body, client header
    // policy, provider identity, credential, and connection pool. Keep those
    // inputs explicit so the reserved caller cannot inherit hidden defaults.
    #[allow(clippy::too_many_arguments)]
    fn prepare_native(
        &self,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        client_headers: &HeaderMap,
        provider: &Provider,
        token: &str,
        device: Option<&crate::provider::KimiDeviceIdentity>,
        client: Client,
    ) -> Result<PreparedForward> {
        let url = format!("{}{}", upstream, path);
        let mut upstream_headers = reqwest::header::HeaderMap::new();

        // #15: allowlist — copy only explicitly permitted client headers.
        for &name in ALLOWED_REQUEST_HEADERS {
            let Some(value) = client_headers.get(name) else {
                continue;
            };
            if let (Ok(n), Ok(v)) = (
                reqwest::header::HeaderName::from_str(name),
                reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
            ) {
                upstream_headers.insert(n, v);
            }
        }

        // Provider decides its own auth headers (Bearer token + protocol headers).
        // Kimi's device identity is paired with this exact live token by the
        // caller; consulting `account.credential` here would reintroduce the
        // startup snapshot after a refresh adopted an operator successor.
        provider
            .inject_auth_headers(&mut upstream_headers, token, device)
            .context("failed to inject auth headers")?;

        self.prepare_request(
            client,
            url,
            method,
            upstream_headers,
            body,
            "upstream request failed",
        )
    }

    // The final flag selects the ordinary Codex compatibility namespace versus
    // the stricter reserved allowlist; spelling every transport input out here
    // keeps that security distinction visible at each call site.
    #[allow(clippy::too_many_arguments)]
    fn prepare_codex_request(
        &self,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        client_headers: &HeaderMap,
        credential: &Credential,
        client: Client,
        allow_codex_namespace: bool,
    ) -> Result<PreparedForward> {
        let url = format!("{}{}", upstream.trim_end_matches('/'), path);
        let mut upstream_headers = reqwest::header::HeaderMap::new();
        for (name, value) in client_headers {
            let lower = name.as_str().to_ascii_lowercase();
            if !codex_header_allowed(&lower, allow_codex_namespace)
                || codex_header_sensitive(&lower)
                || is_hop_by_hop(&lower)
            {
                continue;
            }
            if let (Ok(n), Ok(v)) = (
                reqwest::header::HeaderName::from_str(&lower),
                reqwest::header::HeaderValue::from_bytes(value.as_bytes()),
            ) {
                upstream_headers.insert(n, v);
            }
        }

        // Re-establish routing identity from the credential.
        upstream_headers.insert(
            reqwest::header::AUTHORIZATION,
            reqwest::header::HeaderValue::from_str(&format!(
                "Bearer {}",
                credential.access_token()
            ))
            .context("invalid Codex access token")?,
        );
        if let Some(oauth) = credential.as_oauth() {
            if let Some(account_id) = oauth.chatgpt_account_id.as_deref() {
                upstream_headers.insert(
                    reqwest::header::HeaderName::from_static("chatgpt-account-id"),
                    reqwest::header::HeaderValue::from_str(account_id)
                        .context("invalid ChatGPT account id")?,
                );
            }
            if oauth.chatgpt_account_is_fedramp {
                upstream_headers.insert(
                    reqwest::header::HeaderName::from_static("x-openai-fedramp"),
                    reqwest::header::HeaderValue::from_static("true"),
                );
            }
        }

        self.prepare_request(
            client,
            url,
            method,
            upstream_headers,
            body,
            "Codex upstream request failed",
        )
    }

    /// Forward a request to the upstream using the given account's OAuth credential.
    ///
    /// - `upstream` overrides the base URL for this account (per-provider routing).
    /// - Strips `Authorization` and `x-api-key` from the client request.
    /// - Injects `Authorization: Bearer <token>` (live token, may differ from account.credential).
    /// - Keeps the upstream TCP connection alive for streaming responses.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward(
        &self,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        client_headers: &HeaderMap,
        account: &AccountConfig,
        token: &str,
        device: Option<&crate::provider::KimiDeviceIdentity>,
    ) -> Result<Response<Body>> {
        self.forward_within(
            upstream,
            method,
            path,
            body,
            client_headers,
            account,
            token,
            device,
            ForwardBounds::Idle,
        )
        .await
    }

    /// [`Forwarder::forward`] under explicit per-attempt [`ForwardBounds`].
    #[allow(clippy::too_many_arguments)]
    async fn forward_within(
        &self,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        client_headers: &HeaderMap,
        account: &AccountConfig,
        token: &str,
        device: Option<&crate::provider::KimiDeviceIdentity>,
        bounds: ForwardBounds,
    ) -> Result<Response<Body>> {
        self.prepare_native(
            upstream,
            method,
            path,
            body,
            client_headers,
            &account.provider,
            token,
            device,
            self.client_for(account)?,
        )?
        .bounded(bounds)
        .send()
        .await
    }

    /// Byte-transparent forwarding for stock Codex's Responses transport.
    /// Client identity/auth headers are always stripped; routing identity is
    /// injected from the selected Throttle credential instead.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_codex(
        &self,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        client_headers: &HeaderMap,
        account: &AccountConfig,
        credential: &Credential,
    ) -> Result<Response<Body>> {
        self.forward_codex_within(
            upstream,
            method,
            path,
            body,
            client_headers,
            account,
            credential,
            ForwardBounds::Idle,
        )
        .await
    }

    /// [`Forwarder::forward_codex`] under explicit per-attempt [`ForwardBounds`].
    #[allow(clippy::too_many_arguments)]
    async fn forward_codex_within(
        &self,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        client_headers: &HeaderMap,
        account: &AccountConfig,
        credential: &Credential,
        bounds: ForwardBounds,
    ) -> Result<Response<Body>> {
        self.prepare_codex_request(
            upstream,
            method,
            path,
            body,
            client_headers,
            credential,
            self.client_for(account)?,
            true,
        )?
        .bounded(bounds)
        .send()
        .await
    }

    /// Prepare one fixed paid-API request without opening a network
    /// connection. This is the reserved-capacity transport seam.
    ///
    /// Only the two v1 pools are accepted, and both require an in-memory API
    /// key. The provider chooses the existing production header policy:
    /// Anthropic Messages uses the native allowlist; OpenAI Responses uses
    /// the fixed part of the Codex allowlist. Both use API-key Bearer auth.
    /// Its ordinary `x-codex-*` compatibility wildcard is deliberately absent:
    /// future provider controls cannot silently widen this priced boundary.
    /// Caller-supplied auth and identity headers are never relayed.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_reserved_api(
        &self,
        provider: &Provider,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        client_headers: &HeaderMap,
        credential: Arc<Credential>,
        additional_response_credential: Option<Arc<Credential>>,
    ) -> Result<PreparedForward> {
        let Credential::Apikey { key } = credential.as_ref() else {
            anyhow::bail!("reserved API forwarding requires an API-key credential");
        };

        let mut prepared = match provider {
            Provider::AnthropicApi => self.prepare_native(
                upstream,
                method,
                path,
                body,
                client_headers,
                provider,
                key,
                None,
                self.client_for_key("reserved-capacity/anthropic-api")?,
            ),
            Provider::OpenAIApi => self.prepare_codex_request(
                upstream,
                method,
                path,
                body,
                client_headers,
                credential.as_ref(),
                self.client_for_key("reserved-capacity/openai-api")?,
                false,
            ),
            _ => anyhow::bail!("reserved API forwarding requires an API provider"),
        }?;
        prepared.reserved_response_credentials = Some(ReservedResponseCredentials {
            selected: credential,
            additional: additional_response_credential,
        });
        Ok(prepared)
    }

    /// The single forward seam both serve loops delegate to (arch #1, Phase 5
    /// Task 3). Keyed on the `(inbound, account)` `WireProtocol` pair, it folds
    /// `inject_auth -> forward -> relay` behind one entry point, dispatching to
    /// the two byte-transparent arms (`forward` / `forward_codex`) and folding the
    /// chatgpt.com transport specializations — the sentinel-token fetch and the
    /// 15s Cloudflare cap — as an `OpenAIResponses`-account TRANSPORT policy on
    /// the native (`Token`) lane only.
    ///
    /// Returns at RESPONSE HEADERS with a lazily-streamed body (exactly
    /// `relay_upstream_response`'s shape), so the caller's classify ladder still
    /// drives every non-terminal outcome (401 refresh, the 1M-strip same-account
    /// retry, failover) and no re-selection is possible once the success stream
    /// starts. This is SHADOW-neutral: it NEVER reads a ledger/plan/scheduler
    /// decision to actuate — legacy remains the sole actuator.
    ///
    /// This unattributed form emits no usage fact for a rejected attempt; the
    /// serve loops call [`Forwarder::forward_once_attributed`] so header-stage
    /// rejections become `UsageKind::Refusal` evidence (DEF-724). The forward
    /// itself is byte-identical between the two.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_once(
        &self,
        inbound: WireProtocol,
        account: &AccountConfig,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        headers: &HeaderMap,
        auth: ForwardAuth<'_>,
    ) -> Result<Response<Body>> {
        self.forward_once_attributed(
            inbound, account, upstream, method, path, body, headers, auth, None,
        )
        .await
    }

    /// [`Forwarder::forward_once`] plus the usage-fact emission handle for
    /// THIS attempt. When `usage` is `Some` and the attempt terminates at the
    /// header stage (non-2xx status, or a transport failure before headers —
    /// including a caller that rotates away and drops the future), the
    /// [`HeaderOutcomeGuard`] emits exactly one `UsageKind::Refusal` fact with
    /// `event_id = "{request_id}/a{attempt}"`. A 2xx response emits nothing
    /// here: the body tap owns the completed request's fact.
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_once_attributed(
        &self,
        inbound: WireProtocol,
        account: &AccountConfig,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        headers: &HeaderMap,
        auth: ForwardAuth<'_>,
        usage: Option<AttemptUsage>,
    ) -> Result<Response<Body>> {
        self.forward_once_attributed_within(
            inbound,
            account,
            upstream,
            method,
            path,
            body,
            headers,
            auth,
            usage,
            ForwardBounds::Idle,
        )
        .await
    }

    /// [`Forwarder::forward_once_attributed`] under explicit per-attempt
    /// [`ForwardBounds`]. The Anthropic serve loop passes
    /// [`ForwardBounds::Request`] so `[server].request_timeout_secs`, not the
    /// stream inactivity timeout, bounds its header and non-streaming waits
    /// (BEY-7179 WP-1 step 4); every other caller keeps [`ForwardBounds::Idle`].
    #[allow(clippy::too_many_arguments)]
    pub async fn forward_once_attributed_within(
        &self,
        inbound: WireProtocol,
        account: &AccountConfig,
        upstream: &str,
        method: &str,
        path: &str,
        body: Bytes,
        headers: &HeaderMap,
        auth: ForwardAuth<'_>,
        usage: Option<AttemptUsage>,
        bounds: ForwardBounds,
    ) -> Result<Response<Body>> {
        let acct_is_responses = account.provider.wire_protocol() == WireProtocol::OpenAIResponses;
        let mut outcome = HeaderOutcomeGuard {
            account: &account.name,
            terminal: Some(crate::inference_outcome::AttemptOutcome::http(0, true)),
            http_status: None,
            usage,
        };
        let result = match auth {
            ForwardAuth::Token { token, device } => {
                let mut headers = headers.clone();
                // chatgpt.com sentinel token — only for the chatgpt.com proprietary
                // path (Anthropic client -> OpenAIResponses account). Bounded by a
                // 3s timeout so a Cloudflare challenge can never block the forward.
                if inbound == WireProtocol::Anthropic && acct_is_responses {
                    tracing::info!(account = %account.name, upstream = %upstream, "routing to chatgpt.com — fetching sentinel");
                    let sentinel_client = crate::oauth::http_client();
                    let sentinel_opt = tokio::time::timeout(
                        Duration::from_secs(3),
                        crate::proxy::fetch_sentinel_token(&sentinel_client, upstream, token),
                    )
                    .await
                    .ok()
                    .flatten();
                    if let Some(sentinel) = sentinel_opt {
                        if let Ok(name) =
                            HeaderName::from_str("openai-sentinel-chat-requirements-token")
                        {
                            if let Ok(val) = HeaderValue::from_str(&sentinel) {
                                headers.insert(name, val);
                            }
                        }
                    }
                }
                if acct_is_responses {
                    // Apply a hard 15s cap only for chatgpt.com: Cloudflare may hold
                    // the TCP connection open indefinitely for certain TLS
                    // fingerprints. Standard API providers don't need this. On
                    // elapse the caller's ladder treats it exactly like a forward
                    // error for this lane (cool 5min + reconsider).
                    match tokio::time::timeout(
                        Duration::from_secs(15),
                        self.forward_within(
                            upstream, method, path, body, &headers, account, token, device, bounds,
                        ),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => Err(anyhow::anyhow!(
                            "chatgpt.com request timed out (Cloudflare)"
                        )),
                    }
                } else {
                    self.forward_within(
                        upstream, method, path, body, &headers, account, token, device, bounds,
                    )
                    .await
                }
            }
            ForwardAuth::Codex(credential) => {
                self.forward_codex_within(
                    upstream, method, path, body, headers, account, credential, bounds,
                )
                .await
            }
        };
        match &result {
            Ok(response) if response.status().is_success() => outcome.terminal = None,
            Ok(response) => {
                outcome.http_status = Some(response.status().as_u16());
                outcome.terminal = Some(crate::inference_outcome::AttemptOutcome::http(
                    response.status().as_u16(),
                    true,
                ))
            }
            Err(error) => {
                if let Some(terminal) = &mut outcome.terminal {
                    if transport_timeout_stage(error).is_some() {
                        // The attempt's own header bound elapsed (ForwardBounds).
                        terminal.failure = Some(crate::inference_outcome::FailureKind::Timeout);
                        terminal.recovery =
                            crate::inference_outcome::FailureKind::Timeout.recovery();
                    } else if let Some(error) = error
                        .chain()
                        .find_map(|cause| cause.downcast_ref::<reqwest::Error>())
                    {
                        terminal.failure = Some(if error.is_timeout() {
                            crate::inference_outcome::FailureKind::Timeout
                        } else if error.is_connect() {
                            crate::inference_outcome::FailureKind::Connect
                        } else {
                            crate::inference_outcome::FailureKind::Transport
                        });
                        terminal.recovery = terminal.failure.expect("classified error").recovery();
                    }
                }
            }
        }
        result
    }
}

/// The usage-fact emission handle a serve loop threads into ONE upstream
/// attempt: the edge's sink plus the attempt's string identity, gathered
/// before the forward so a header-stage rejection can be attributed without
/// the serve loop ever seeing the terminal (it may already have rotated away).
pub struct AttemptUsage {
    /// Where the refusal fact goes (the composition's sink, if any).
    pub sink: crate::usage_fact::SharedUsageFactSink,
    /// Who and what this attempt was.
    pub identity: crate::usage_fact::AttemptIdentity,
}

/// A cancelled pre-header future still has an outcome. Success hands terminal
/// ownership to the body tap; rejected/failed attempts finish here, including
/// attempts the selector rotates away from. It owns no body or credential.
///
/// When an [`AttemptUsage`] rides along, a rejected/failed attempt ALSO emits
/// exactly one `UsageKind::Refusal` fact (DEF-724): header-stage 401/403/429s
/// and pre-header transport failures used to reach neither the request ring
/// nor any usage fact. `http_status` is the real upstream status, or `None`
/// when no headers arrived — absence, never `0`. Success (`terminal = None`)
/// emits nothing; the body tap owns the completed request.
struct HeaderOutcomeGuard<'a> {
    account: &'a str,
    terminal: Option<crate::inference_outcome::AttemptOutcome>,
    http_status: Option<u16>,
    usage: Option<AttemptUsage>,
}

/// The closed class word of an upstream HTTP status, for the outcome log line
/// (VIBE-3433). The first real paid call was rejected by the provider and the
/// line named a failure kind and no status, so nobody could tell a refused
/// key from a refused request. The words say whose the rejection is: the
/// key's (`authentication`, `permission`, `billing`, `rate`), the request's
/// or the model's (`request`, `not_found`), or the provider's own
/// (`overloaded`, `server`). `no_status` when no response head arrived. The
/// line carries the number and this word, never a header or a body.
pub(crate) fn upstream_status_class(status: Option<u16>) -> &'static str {
    match status {
        None => "no_status",
        Some(401) => "authentication",
        Some(402) => "billing",
        Some(403) => "permission",
        Some(404) => "not_found",
        Some(429) => "rate",
        Some(503 | 529) => "overloaded",
        Some(400..=499) => "request",
        Some(500..=599) => "server",
        Some(_) => "other",
    }
}

impl Drop for HeaderOutcomeGuard<'_> {
    fn drop(&mut self) {
        if let Some(outcome) = &self.terminal {
            tracing::warn!(account = self.account, failure = ?outcome.failure,
                stage = ?outcome.stage, effect = ?outcome.effect,
                recovery = ?outcome.recovery, http_status = ?self.http_status,
                status_class = upstream_status_class(self.http_status),
                "upstream attempt outcome");
            if let Some(usage) = self.usage.take() {
                let now_ms = crate::state::now_ms_pub();
                let kind = outcome
                    .failure
                    .unwrap_or(crate::inference_outcome::FailureKind::Transport);
                let identity = usage.identity;
                usage.sink.deliver(crate::usage_fact::UsageFact {
                    event_id: crate::usage_fact::UsageFact::refusal_event_id(
                        &identity.request_id,
                        identity.attempt,
                    ),
                    kind: crate::usage_fact::UsageKind::Refusal,
                    lane: identity.lane,
                    actor: identity.actor,
                    model: identity.model,
                    requested_model: identity.requested_model,
                    pool: identity.pool,
                    http_status: self.http_status,
                    fast: identity.fast,
                    attempt: identity.attempt,
                    // A rejected attempt produced no usage: every token
                    // metric is OMITTED, never a fabricated zero.
                    input: None,
                    cache_read: None,
                    cache_creation: None,
                    output: None,
                    delivered_output_tokens: None,
                    latency_ms: now_ms.saturating_sub(identity.start_ms),
                    ttfb_ms: None,
                    failure: Some((kind, outcome.stage)),
                    // Nothing was settled and nothing was served to price.
                    settled_cost_micros: None,
                    list_cost_micros: None,
                    actor_kind: identity.actor_kind,
                    machine: identity.machine,
                    agent_id: identity.agent_id,
                    parent_agent_id: identity.parent_agent_id,
                    // A header-stage refusal never reached a served
                    // completion: no dispatch receipt is owed for it (the
                    // served attempt's tail records the receipt), and no
                    // usage evidence exists to base anything on.
                    dispatch: None,
                    completeness: crate::quota::UsageCompleteness::Absent,
                    edge_version: crate::usage_fact::EDGE_VERSION,
                    occurred_ms: now_ms,
                    // SEC-01 evidence: a refusal observed no usage and no
                    // served model. Every class is UNKNOWN with every count
                    // `None` (DEF-772: never a fabricated zero), the model is
                    // the sent one, and no tariff priced anything.
                    experiment_id: None,
                    segment_id: None,
                    tariff_version: None,
                    served_model: None,
                    model_provenance: crate::usage_fact::ModelProvenance::SentFallback,
                    token_states: crate::usage_fact::TokenEvidence::NONE.states,
                    token_vector: crate::usage_fact::TokenEvidence::NONE.vector,
                    native_input_tokens: None,
                    native_cache_read_tokens: None,
                    native_cache_write_tokens: None,
                    native_output_tokens: None,
                    native_reasoning_tokens: None,
                    input_includes_cache: None,
                    output_includes_reasoning: None,
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::provider::Provider;

    /// VIBE-3433: the outcome log line classes the upstream status in closed
    /// words, so a reader of the log can tell whose a rejection is without a
    /// header, a body or a secret.
    #[test]
    fn the_outcome_log_line_classes_the_upstream_status_in_closed_words() {
        for (status, class) in [
            (None, "no_status"),
            (Some(400), "request"),
            (Some(401), "authentication"),
            (Some(402), "billing"),
            (Some(403), "permission"),
            (Some(404), "not_found"),
            (Some(413), "request"),
            (Some(422), "request"),
            (Some(429), "rate"),
            (Some(500), "server"),
            (Some(503), "overloaded"),
            (Some(504), "server"),
            (Some(529), "overloaded"),
            (Some(302), "other"),
        ] {
            assert_eq!(
                upstream_status_class(status),
                class,
                "OBSERVED another class for the upstream status {status:?}; EXPECTED {class}"
            );
        }
    }
    use std::sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    };

    fn account(name: &str) -> AccountConfig {
        AccountConfig {
            name: name.to_owned(),
            plan_type: "max".to_owned(),
            provider: Provider::default(),
            credential: None,
            broker_lease: None,
            upstream_url: None,
            model: None,
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
        }
    }

    /// WP-2 steps 3 and 4 (BEY-7180): Claude Code's gateway hint headers
    /// (`x-claude-code-*`, enabled only by the opt-in attachment) are
    /// untrusted local attribution: the native allowlist never relays them,
    /// nor the session identity, nor the caller's local bearer or API key
    /// (gateway mode presents the local token as `Authorization: Bearer`).
    /// The provider credential replaces both. Protocol headers still pass.
    #[test]
    fn native_allowlist_keeps_gateway_hints_and_local_credentials_off_upstream() {
        let forwarder = Forwarder::new(5, 60).expect("forwarder");
        let local_token = format!("throttle_{}", "d".repeat(64));
        let mut client_headers = HeaderMap::new();
        for (name, value) in [
            ("x-claude-code-request-class", "main"),
            ("x-claude-code-agent-type", "subagent"),
            ("x-claude-code-prompt-id", "prompt-fixture"),
            ("x-claude-code-context-compacted", "true"),
            ("x-claude-code-compaction", "auto"),
            ("x-claude-code-prev-tool-durations", "12,40"),
            ("x-claude-code-session-id", "session-fixture"),
            ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "caller-feature-2099-01-01"),
        ] {
            client_headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        client_headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Bearer {local_token}")).unwrap(),
        );
        client_headers.insert(
            HeaderName::from_static("x-api-key"),
            HeaderValue::from_str(&local_token).unwrap(),
        );
        let prepared = forwarder
            .prepare_native(
                "http://127.0.0.1:9",
                "POST",
                "/v1/messages?beta=true",
                Bytes::from_static(b"{}"),
                &client_headers,
                &Provider::Anthropic,
                "account-access-token",
                None,
                forwarder.client.clone(),
            )
            .expect("prepared");
        let headers = prepared.request.headers();
        assert!(
            headers
                .keys()
                .all(|name| !name.as_str().starts_with("x-claude-code-")),
            "no Claude Code hint or session header may reach upstream"
        );
        for (name, value) in headers {
            let value = value.to_str().unwrap_or_default();
            assert!(
                !value.contains(&local_token),
                "{name} carries the local token"
            );
        }
        assert_eq!(
            headers
                .get(reqwest::header::AUTHORIZATION)
                .and_then(|value| value.to_str().ok()),
            Some("Bearer account-access-token")
        );
        assert_eq!(headers["anthropic-version"], "2023-06-01");
        assert!(headers["anthropic-beta"]
            .to_str()
            .unwrap()
            .contains("caller-feature-2099-01-01"));
        assert_eq!(prepared.request.url().query(), Some("beta=true"));
    }

    /// Spawn a localhost server whose response body trickles `chunks` SSE
    /// events with `gap` between them, then completes.
    async fn spawn_trickle_upstream(chunks: usize, gap: Duration) -> String {
        let handler = move || async move {
            let stream = async_stream::stream! {
                for i in 0..chunks {
                    if i > 0 {
                        tokio::time::sleep(gap).await;
                    }
                    yield Ok::<_, std::io::Error>(Bytes::from(format!("data: chunk{i}\n\n")));
                }
            };
            Response::builder()
                .status(200)
                .header("content-type", "text/event-stream")
                .body(Body::from_stream(stream))
                .unwrap()
        };
        let app = axum::Router::new().fallback(handler);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    async fn spawn_counting_upstream(attempts: Arc<AtomicUsize>) -> String {
        let app = axum::Router::new().fallback(move || {
            let attempts = attempts.clone();
            async move {
                attempts.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(200)
                    .body(Body::from("ok"))
                    .unwrap()
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    #[test]
    fn build_client_succeeds_with_tuned_settings() {
        build_client(Duration::from_secs(15), Duration::from_secs(120))
            .expect("tuned client builds");
    }

    #[test]
    fn forwarder_refuses_zero_transport_timeouts() {
        for (connect_timeout_secs, stream_idle_timeout_secs, expected) in [
            (0, 120, "connect timeout must be greater than zero"),
            (15, 0, "stream idle timeout must be greater than zero"),
        ] {
            let error = match Forwarder::new(connect_timeout_secs, stream_idle_timeout_secs) {
                Ok(_) => panic!("zero transport timing must be rejected structurally"),
                Err(error) => error.to_string(),
            };
            assert!(error.contains(expected), "unexpected error: {error}");
        }
    }

    #[test]
    fn codex_current_client_headers_are_forwardable_but_unknown_headers_are_not() {
        for name in [
            "x-oai-attestation",
            "x-responsesapi-include-timing-metrics",
            "x-models-etag",
        ] {
            assert!(codex_header_allowed(name, true), "{name}");
            assert!(!codex_header_allowed(name, false), "Reserved: {name}");
        }
        assert!(!codex_header_allowed("x-codex-future-secret", false));
    }

    /// Card P2.3 pin: the attempt carrier is dropped before upstream BY
    /// CONSTRUCTION. `codex_header_allowed` is an allowlist and does not name
    /// `x-throttle-attempt`, so neither the subscription namespace nor the
    /// Reserved contract can relay it, and a prepared Codex forward carries
    /// the ACCOUNT credential as its only `authorization` — never the
    /// grant, never the caller's bearer.
    #[test]
    fn attempt_carrier_is_never_relayed_to_the_codex_upstream() {
        use crate::execution_grant::ATTEMPT_CARRIER_HEADER;

        assert_eq!(ATTEMPT_CARRIER_HEADER, "x-throttle-attempt");
        assert!(!codex_header_allowed(ATTEMPT_CARRIER_HEADER, true));
        assert!(!codex_header_allowed(ATTEMPT_CARRIER_HEADER, false));
        // The whole `x-throttle-*` namespace is edge-local, not provider wire.
        for name in [
            "x-throttle-trace",
            "x-throttle-dispatch",
            "x-throttle-anything",
        ] {
            assert!(!codex_header_allowed(name, true), "{name}");
        }

        let forwarder = Forwarder::new(5, 60).expect("forwarder");
        let mut client_headers = HeaderMap::new();
        client_headers.insert(
            HeaderName::from_static(ATTEMPT_CARRIER_HEADER),
            HeaderValue::from_static("grant-payload.grant-signature"),
        );
        client_headers.insert(
            axum::http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer caller-relay-capability"),
        );
        client_headers.insert(
            HeaderName::from_static("session-id"),
            HeaderValue::from_static("session-under-test"),
        );
        let credential = Credential::Oauth(crate::oauth::OAuthCredential {
            access_token: "account-access-token".to_owned(),
            refresh_token: "account-refresh-token".to_owned(),
            expires_at: u64::MAX / 2,
            email: None,
            id_token: None,
            chatgpt_account_id: Some("account-under-test".to_owned()),
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        });
        for allow_codex_namespace in [true, false] {
            let prepared = forwarder
                .prepare_codex_request(
                    "http://127.0.0.1:9",
                    "POST",
                    "/backend-api/codex/responses",
                    Bytes::from_static(b"{}"),
                    &client_headers,
                    &credential,
                    forwarder.client.clone(),
                    allow_codex_namespace,
                )
                .expect("prepared");
            let headers = prepared.request.headers();
            assert!(
                headers.get(ATTEMPT_CARRIER_HEADER).is_none(),
                "the carrier must never reach upstream (allow_codex_namespace={allow_codex_namespace})"
            );
            assert!(
                headers
                    .keys()
                    .all(|name| !name.as_str().starts_with("x-throttle-")),
                "no x-throttle-* header may reach upstream"
            );
            assert_eq!(
                headers
                    .get(reqwest::header::AUTHORIZATION)
                    .and_then(|value| value.to_str().ok()),
                Some("Bearer account-access-token"),
                "authorization is the ACCOUNT credential, never the caller bearer or the grant"
            );
            assert_eq!(
                headers
                    .get("chatgpt-account-id")
                    .and_then(|value| value.to_str().ok()),
                Some("account-under-test")
            );
            assert_eq!(
                headers
                    .get("session-id")
                    .and_then(|value| value.to_str().ok()),
                Some("session-under-test"),
                "an allowlisted client header still passes"
            );
        }
    }

    #[test]
    fn forwarder_refuses_unrepresentable_transport_timeouts() {
        for (connect, idle) in [(u64::MAX, 120), (15, u64::MAX)] {
            let error = match Forwarder::new(connect, idle) {
                Ok(_) => panic!("unrepresentable transport timeout was accepted"),
                Err(error) => error.to_string(),
            };
            assert!(
                error.contains("monotonic clock domain"),
                "unexpected error: {error}"
            );
        }

        assert!(
            build_client(Duration::from_secs(u64::MAX), Duration::from_secs(120)).is_err(),
            "the direct client-builder boundary must validate current timer authority"
        );

        // Exercise the lazy cached-client path independently of construction:
        // validation must precede a cache hit, not just a fresh build.
        let cached_account = account("cached-unrepresentable");
        let ordinary_client = build_client(Duration::from_secs(15), Duration::from_secs(120))
            .expect("ordinary fixture client builds");
        let fwd = Forwarder {
            client: ordinary_client.clone(),
            per_account: RwLock::new(HashMap::from([(
                cached_account.name.clone(),
                ordinary_client,
            )])),
            connect_timeout: Duration::from_secs(u64::MAX),
            stream_idle_timeout: Duration::from_secs(120),
            stream_keepalive: Duration::from_secs(DEFAULT_STREAM_KEEPALIVE_SECS),
        };
        let error = match fwd.client_for(&cached_account) {
            Ok(_) => panic!("cached client bypassed current timeout validation"),
            Err(error) => error.to_string(),
        };
        assert!(error.contains("monotonic clock domain"), "{error}");

        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            let compacted: String = production
                .chars()
                .filter(|character| !character.is_whitespace())
                .collect();
            compacted.contains("checked_transport_timeout(connect_timeout_secs,\"connect\")?")
                && compacted
                    .contains("checked_transport_timeout(stream_idle_timeout_secs,\"streamidle\")?")
                && compacted.matches("validate_transport_timeouts_at(").count() == 3
                && compacted.contains("fnclient_for(&self,account:&AccountConfig)->Result<Client>")
                && compacted.contains("letOk(fresh)=build_client_after_timeout_validation(")
                && compacted.matches(".client_for(account)?").count() == 2
                && !compacted
                    .contains("letconnect_timeout=Duration::from_secs(connect_timeout_secs);")
                && !compacted.contains("fnclient_for(&self,account:&AccountConfig)->Client")
        }

        let source = include_str!("forwarder.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            (
                "let connect_timeout = checked_transport_timeout(connect_timeout_secs, \"connect\")?;",
                "let connect_timeout = Duration::from_secs(connect_timeout_secs);",
            ),
            (
                "fn client_for(&self, account: &AccountConfig) -> Result<Client>",
                "fn client_for(&self, account: &AccountConfig) -> Client",
            ),
            (".client_for(account)?", ".client_for(account)"),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "transport sabotage premise missing: {needle}"
            );
            assert!(
                !contract(&sabotaged),
                "timeout-authority bypass must turn the detector red: {needle}"
            );
        }
    }

    #[test]
    fn reserved_response_header_policy_catches_aliases_and_exact_secret_values() {
        for name in [
            "authorization",
            "x-authorization",
            "authentication",
            "x-authentication",
            "x-openai-api-key",
            "x_anthropic_api_key",
            "x-api-token",
            "x_api_token",
            "auth-token",
            "vendor-access-token",
            "x-client-secret",
            "x_client_secret",
            "x-secret-key",
            "x_secret_key",
            "subscription-key",
            "subscription_key",
            "apikey",
            "x-apikey",
            "vendor-apitoken",
            "vendor-authtoken",
            "x-accesstoken",
            "vendor-clientsecret",
            "vendor-secretkey",
            "vendor-subscriptionkey",
        ] {
            assert!(
                is_credential_shaped_response_header(name),
                "credential-shaped response header {name} escaped classification"
            );
        }
        for name in [
            "x-provider-request-id",
            "x-reserved-reflection-canary",
            "x-api-version",
            "x-client-request-id",
            "x-secret-rotation-id",
            "x-subscription-status",
        ] {
            assert!(
                !is_credential_shaped_response_header(name),
                "safe response header {name} was over-classified"
            );
        }

        let secret = b"reserved-response-secret";
        let selected_only = [Some(secret.as_slice()), None];
        assert!(header_value_contains_secret(
            b"prefix-reserved-response-secret-suffix",
            secret
        ));
        assert!(!header_value_contains_secret(
            b"safe-response-header-control",
            secret
        ));
        assert!(!header_value_contains_secret(b"anything", b""));

        let no_connection_nominations = HashSet::new();
        let independent_alias_value = b"independent-upstream-alias-value";
        assert!(
            !header_value_contains_secret(independent_alias_value, secret),
            "alias-name sabotage value must not exercise the exact-secret guard"
        );
        for name in [
            "x-api-token",
            "x-client-secret",
            "x-secret-key",
            "subscription-key",
        ] {
            assert!(
                response_header_is_blocked(
                    name,
                    independent_alias_value,
                    &no_connection_nominations,
                    Some(&selected_only),
                ),
                "credential alias {name} with an unrelated value escaped the name guard"
            );
        }
        assert!(response_header_is_blocked(
            "authorization",
            b"Bearer reserved-response-secret",
            &no_connection_nominations,
            Some(&selected_only),
        ));
        assert!(response_header_is_blocked(
            "x-reserved-reflection-canary",
            b"prefix-reserved-response-secret-suffix",
            &no_connection_nominations,
            Some(&selected_only),
        ));
        assert!(!response_header_is_blocked(
            "x-provider-request-id",
            b"safe-response-header-control",
            &no_connection_nominations,
            Some(&selected_only),
        ));
        assert!(!response_header_is_blocked(
            "authorization",
            b"ordinary-upstream-metadata",
            &no_connection_nominations,
            None,
        ));
        assert!(!response_header_is_blocked(
            "x-provider-request-id",
            b"ordinary-safe-response-control",
            &no_connection_nominations,
            None,
        ));

        let opposite_secret = b"opposite-provider-reserved-secret";
        let opposite_reflection = b"prefix-opposite-provider-reserved-secret-suffix";
        assert!(
            !response_header_is_blocked(
                "x-opposite-reflection-canary",
                opposite_reflection,
                &no_connection_nominations,
                Some(&selected_only),
            ),
            "selected-only sabotage must leave the opposite fixed key observable"
        );
        let both_provider_secrets = [Some(secret.as_slice()), Some(opposite_secret.as_slice())];
        assert!(
            response_header_is_blocked(
                "x-opposite-reflection-canary",
                opposite_reflection,
                &no_connection_nominations,
                Some(&both_provider_secrets),
            ),
            "the bounded two-key redaction set did not catch the opposite fixed key"
        );
    }

    #[test]
    fn response_hop_policy_includes_trailer_and_connection_nominations() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.append(
            reqwest::header::CONNECTION,
            reqwest::header::HeaderValue::from_static("keep-alive, x-private-hop"),
        );
        headers.append(
            reqwest::header::CONNECTION,
            reqwest::header::HeaderValue::from_static("x-second-hop"),
        );
        let nominated = connection_nominated_headers(&headers);
        assert!(nominated.contains("keep-alive"));
        assert!(nominated.contains("x-private-hop"));
        assert!(nominated.contains("x-second-hop"));
        assert!(response_header_is_blocked(
            "x-private-hop",
            b"connection-scoped-canary",
            &nominated,
            None,
        ));
        assert!(is_hop_by_hop("trailer"));
        assert!(!is_hop_by_hop("x-provider-request-id"));
    }

    #[tokio::test]
    async fn client_for_is_per_account_stable() {
        let fwd = Forwarder::new(15, 120).unwrap();
        let a = account("acct-a");
        let b = account("acct-b");

        let _ = fwd.client_for(&a).unwrap();
        let _ = fwd.client_for(&a).unwrap();
        assert_eq!(
            fwd.per_account.read().len(),
            1,
            "same account name must reuse the cached client"
        );

        let _ = fwd.client_for(&b).unwrap();
        assert_eq!(
            fwd.per_account.read().len(),
            2,
            "distinct account names get distinct clients"
        );
    }

    #[tokio::test]
    async fn reserved_anthropic_preparation_has_no_effect_before_consuming_send() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let upstream = spawn_counting_upstream(attempts.clone()).await;
        let forwarder = Forwarder::new(5, 2).unwrap();
        let credential = Arc::new(Credential::Apikey {
            key: "reserved-anthropic-key".to_owned(),
        });
        let mut headers = HeaderMap::new();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("authorization", HeaderValue::from_static("Bearer caller"));
        headers.insert("x-api-key", HeaderValue::from_static("caller-key"));
        headers.insert(
            "anthropic-dangerous-direct-browser-access",
            HeaderValue::from_static("true"),
        );

        let prepared = forwarder
            .prepare_reserved_api(
                &Provider::AnthropicApi,
                &upstream,
                "POST",
                "/v1/messages",
                Bytes::from_static(br#"{"model":"claude-sonnet-5"}"#),
                &headers,
                Arc::clone(&credential),
                None,
            )
            .unwrap();

        assert_eq!(attempts.load(Ordering::SeqCst), 0);
        assert_eq!(prepared.request.method(), reqwest::Method::POST);
        assert_eq!(prepared.request.url().path(), "/v1/messages");
        assert_eq!(
            prepared.request.headers()["authorization"],
            "Bearer reserved-anthropic-key"
        );
        assert_eq!(
            prepared.request.headers()["anthropic-version"],
            "2023-06-01"
        );
        assert!(prepared.request.headers()["authorization"].is_sensitive());
        assert_eq!(
            prepared
                .request
                .headers()
                .get_all("authorization")
                .iter()
                .count(),
            1
        );
        assert!(!prepared.request.headers().contains_key("x-api-key"));
        assert!(!prepared
            .request
            .headers()
            .contains_key("anthropic-dangerous-direct-browser-access"));
        assert_eq!(
            prepared.request.body().and_then(reqwest::Body::as_bytes),
            Some(br#"{"model":"claude-sonnet-5"}"#.as_slice())
        );

        let response = prepared.send().await.unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn reserved_openai_preparation_reestablishes_api_key_identity() {
        let forwarder = Forwarder::new(5, 2).unwrap();
        let credential = Arc::new(Credential::Apikey {
            key: "reserved-openai-key".to_owned(),
        });
        let mut headers = HeaderMap::new();
        headers.insert("authorization", HeaderValue::from_static("Bearer caller"));
        headers.insert("x-api-key", HeaderValue::from_static("caller-key"));
        headers.insert(
            "x-client-request-id",
            HeaderValue::from_static("kept-request-id"),
        );
        headers.insert(
            "x-codex-future-control",
            HeaderValue::from_static("must-be-dropped"),
        );
        headers.insert("openai-project", HeaderValue::from_static("caller-project"));

        let prepared = forwarder
            .prepare_reserved_api(
                &Provider::OpenAIApi,
                "https://api.openai.com/",
                "POST",
                "/v1/responses",
                Bytes::from_static(b"{}"),
                &headers,
                Arc::clone(&credential),
                None,
            )
            .unwrap();

        assert_eq!(
            prepared.request.url().as_str(),
            "https://api.openai.com/v1/responses"
        );
        assert_eq!(
            prepared.request.headers()["authorization"],
            "Bearer reserved-openai-key"
        );
        assert_eq!(
            prepared.request.headers()["x-client-request-id"],
            "kept-request-id"
        );
        assert!(!prepared
            .request
            .headers()
            .contains_key("x-codex-future-control"));
        assert!(!prepared.request.headers().contains_key("x-api-key"));
        assert!(!prepared.request.headers().contains_key("openai-project"));
    }

    #[test]
    fn reserved_preparation_rejects_non_api_provider_and_oauth_credential() {
        let forwarder = Forwarder::new(5, 2).unwrap();
        let api_key = Arc::new(Credential::Apikey {
            key: "test-key".to_owned(),
        });
        let result = forwarder.prepare_reserved_api(
            &Provider::Anthropic,
            "https://claude.ai",
            "POST",
            "/api/organizations/test/chat_conversations",
            Bytes::from_static(b"{}"),
            &HeaderMap::new(),
            api_key,
            None,
        );
        let Err(err) = result else {
            panic!("subscription provider must fail closed");
        };
        assert!(err.to_string().contains("requires an API provider"));

        let kimi_api_key = Arc::new(Credential::Apikey {
            key: "generic-kimi-key".to_owned(),
        });
        let result = forwarder.prepare_reserved_api(
            &Provider::Kimi,
            "https://api.kimi.com/coding",
            "POST",
            "/v1/messages",
            Bytes::from_static(b"{}"),
            &HeaderMap::new(),
            kimi_api_key,
            None,
        );
        let Err(err) = result else {
            panic!("Kimi must not be promoted into a reserved v1 provider");
        };
        assert!(err.to_string().contains("requires an API provider"));

        let kimi_credential = Arc::new(Credential::KimiApiKey {
            key: "typed-kimi-key".to_owned(),
            device_id: "typed-kimi-device".to_owned(),
        });
        let result = forwarder.prepare_reserved_api(
            &Provider::Kimi,
            "https://api.kimi.com/coding",
            "POST",
            "/v1/messages",
            Bytes::from_static(b"{}"),
            &HeaderMap::new(),
            kimi_credential,
            None,
        );
        let Err(err) = result else {
            panic!("Kimi credentials must not enter the fixed reserved v1 seam");
        };
        assert!(err.to_string().contains("requires an API-key credential"));

        // DeepSeek is a native paid POOL, never a reserved v1 provider
        // (deepseek-integration D2: money stays on the pool's own budget
        // fence, outside the fixed reserved money store).
        let deepseek_api_key = Arc::new(Credential::Apikey {
            key: "generic-deepseek-key".to_owned(),
        });
        let result = forwarder.prepare_reserved_api(
            &Provider::DeepSeek,
            "https://api.deepseek.com",
            "POST",
            "/chat/completions",
            Bytes::from_static(b"{}"),
            &HeaderMap::new(),
            deepseek_api_key,
            None,
        );
        let Err(err) = result else {
            panic!("DeepSeek must not be promoted into a reserved v1 provider");
        };
        assert!(err.to_string().contains("requires an API provider"));

        // Muse Code and Z.ai are native subscription POOLS with API-key
        // credentials; neither is a fixed reserved v1 provider.
        for (provider, upstream) in [
            (Provider::MuseCode, "https://api.meta.ai"),
            (Provider::Zai, "https://api.z.ai/api/anthropic"),
        ] {
            let result = forwarder.prepare_reserved_api(
                &provider,
                upstream,
                "POST",
                "/v1/messages",
                Bytes::from_static(b"{}"),
                &HeaderMap::new(),
                Arc::new(Credential::Apikey {
                    key: "generic-subscription-key".to_owned(),
                }),
                None,
            );
            let Err(err) = result else {
                panic!("{provider} must not be promoted into a reserved v1 provider");
            };
            assert!(err.to_string().contains("requires an API provider"));
        }

        let oauth = Arc::new(Credential::Oauth(crate::oauth::OAuthCredential {
            access_token: "oauth-access".to_owned(),
            refresh_token: "oauth-refresh".to_owned(),
            expires_at: u64::MAX,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        }));
        let result = forwarder.prepare_reserved_api(
            &Provider::OpenAIApi,
            "https://api.openai.com",
            "POST",
            "/v1/responses",
            Bytes::from_static(b"{}"),
            &HeaderMap::new(),
            oauth,
            None,
        );
        let Err(err) = result else {
            panic!("OAuth credential must fail closed");
        };
        assert!(err.to_string().contains("requires an API-key credential"));
    }

    /// A stream whose TOTAL duration exceeds the idle timeout, but whose
    /// per-chunk gaps stay under it, must complete: proves there is no
    /// whole-request cap and the idle timer resets on every read.
    #[tokio::test]
    async fn long_slow_stream_survives_idle_timeout() {
        // 8 chunks x 500ms gaps = ~3.5s total against a 2s idle timeout.
        let upstream = spawn_trickle_upstream(8, Duration::from_millis(500)).await;
        let fwd = Forwarder::new(5, 2).unwrap();

        let resp = fwd
            .forward(
                &upstream,
                "POST",
                "/v1/messages",
                Bytes::from_static(b"{}"),
                &HeaderMap::new(),
                &account("acct-a"),
                "test-token",
                None,
            )
            .await
            .expect("request must not be cut by a whole-request timeout");
        assert_eq!(resp.status(), 200);

        let body = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("healthy long stream must complete");
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("chunk0") && text.contains("chunk7"), "{text}");
    }

    /// A stream that goes silent for longer than the idle timeout must be
    /// cut: the idle-gap timeout still protects against a stalled upstream.
    #[tokio::test]
    async fn stalled_stream_is_cut_by_idle_timeout() {
        // One chunk, then a 30s silence — far past the 1s idle timeout.
        let upstream = spawn_trickle_upstream(2, Duration::from_secs(30)).await;
        let fwd = Forwarder::new(5, 1).unwrap();

        let resp = fwd
            .forward(
                &upstream,
                "POST",
                "/v1/messages",
                Bytes::from_static(b"{}"),
                &HeaderMap::new(),
                &account("acct-a"),
                "test-token",
                None,
            )
            .await
            .expect("headers arrive before the stall");

        let collected = tokio::time::timeout(
            Duration::from_secs(10),
            axum::body::to_bytes(resp.into_body(), usize::MAX),
        )
        .await
        .expect("idle timeout must fire well before the stalled chunk");
        assert!(
            collected.is_err(),
            "silent upstream past stream_idle_timeout must error, got {collected:?}"
        );
    }

    /// An upstream that answers after `header_delay` with `content_type`,
    /// then yields `chunks` body chunks `gap` apart.
    async fn spawn_shaped_upstream(
        header_delay: Duration,
        content_type: &'static str,
        chunks: usize,
        gap: Duration,
    ) -> String {
        let handler = move || async move {
            tokio::time::sleep(header_delay).await;
            let stream = async_stream::stream! {
                for i in 0..chunks {
                    if i > 0 {
                        tokio::time::sleep(gap).await;
                    }
                    yield Ok::<_, std::io::Error>(Bytes::from(format!("data: chunk{i}\n\n")));
                }
            };
            Response::builder()
                .status(200)
                .header("content-type", content_type)
                .body(Body::from_stream(stream))
                .unwrap()
        };
        let app = axum::Router::new().fallback(handler);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    async fn forward_bounded(
        fwd: &Forwarder,
        upstream: &str,
        bounds: ForwardBounds,
    ) -> Result<Response<Body>> {
        fwd.forward_once_attributed_within(
            WireProtocol::Anthropic,
            &account("acct-bounds"),
            upstream,
            "POST",
            "/v1/messages",
            Bytes::from_static(b"{}"),
            &HeaderMap::new(),
            ForwardAuth::Token {
                token: "test-token",
                device: None,
            },
            None,
            bounds,
        )
        .await
    }

    /// BEY-7179 (WP-1 step 4): request bounds give a slow non-streaming
    /// response the request timeout, not the shorter inactivity timeout, for
    /// its header wait; the historical `Idle` shape still cuts that wait at
    /// the inactivity timeout (Codex, Reserved, discovery keep it).
    #[tokio::test]
    async fn request_bounds_outlast_the_idle_timeout_for_a_slow_header_wait() {
        let upstream = spawn_shaped_upstream(
            Duration::from_millis(1_500),
            "application/json",
            1,
            Duration::ZERO,
        )
        .await;
        let fwd = Forwarder::new(5, 1).unwrap();
        let response = forward_bounded(
            &fwd,
            &upstream,
            ForwardBounds::Request {
                timeout: Duration::from_secs(4),
            },
        )
        .await
        .expect("headers after 1.5 s fit the 4 s request timeout");
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("the non-streaming body completes");
        assert_eq!(body.as_ref(), b"data: chunk0\n\n");

        let error = forward_bounded(&fwd, &upstream, ForwardBounds::Idle)
            .await
            .expect_err("the idle shape bounds the header wait by the 1 s idle timeout");
        assert_eq!(transport_timeout_stage(&error), Some(TimeoutStage::Headers));
    }

    /// The request timeout ends a header wait with a typed stage, promptly.
    #[tokio::test]
    async fn request_bounds_time_out_a_header_wait_with_a_typed_stage() {
        let upstream = spawn_shaped_upstream(
            Duration::from_secs(5),
            "application/json",
            1,
            Duration::ZERO,
        )
        .await;
        let fwd = Forwarder::new(5, 30).unwrap();
        let started = tokio::time::Instant::now();
        let error = forward_bounded(
            &fwd,
            &upstream,
            ForwardBounds::Request {
                timeout: Duration::from_millis(600),
            },
        )
        .await
        .expect_err("no headers within the request timeout");
        assert_eq!(transport_timeout_stage(&error), Some(TimeoutStage::Headers));
        assert!(started.elapsed() < Duration::from_secs(3));
        let unrelated = anyhow::anyhow!("connection reset");
        assert_eq!(transport_timeout_stage(&unrelated), None);
    }

    /// Under request bounds a non-streaming body shares the request deadline
    /// (here it outlives it), while an event stream is bounded by inactivity
    /// only: a stream longer than the request timeout completes, and silence
    /// past the inactivity timeout still cuts it.
    #[tokio::test]
    async fn request_bounds_cap_a_non_streaming_body_but_never_an_event_stream() {
        let bounds = ForwardBounds::Request {
            timeout: Duration::from_millis(800),
        };
        let fwd = Forwarder::new(5, 2).unwrap();

        // Non-streaming: headers at once, the body's second chunk after 1.5 s.
        let slow_json = spawn_shaped_upstream(
            Duration::ZERO,
            "application/json",
            2,
            Duration::from_millis(1_500),
        )
        .await;
        let response = forward_bounded(&fwd, &slow_json, bounds).await.unwrap();
        let error = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect_err("a non-streaming body past the request timeout is cut");
        let mut source: Option<&(dyn std::error::Error + 'static)> = Some(&error);
        let mut stage = None;
        while let Some(cause) = source {
            if let Some(timeout) = cause.downcast_ref::<TransportTimeout>() {
                stage = Some(timeout.stage);
                break;
            }
            source = cause.source();
        }
        assert_eq!(stage, Some(TimeoutStage::BodyDeadline));

        // Event stream: four chunks 500 ms apart (about 1.5 s) outlive the
        // 800 ms request timeout and complete under the 2 s inactivity bound.
        let long_stream = spawn_shaped_upstream(
            Duration::ZERO,
            "text/event-stream",
            4,
            Duration::from_millis(500),
        )
        .await;
        let response = forward_bounded(&fwd, &long_stream, bounds).await.unwrap();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .expect("an event stream is never capped by total duration");
        let text = String::from_utf8(body.to_vec()).unwrap();
        assert!(text.contains("chunk0") && text.contains("chunk3"), "{text}");

        // Event stream silence past the inactivity timeout is still cut.
        let silent = spawn_shaped_upstream(
            Duration::ZERO,
            "text/event-stream",
            2,
            Duration::from_secs(30),
        )
        .await;
        let response = forward_bounded(&fwd, &silent, bounds).await.unwrap();
        let cut = tokio::time::timeout(
            Duration::from_secs(10),
            axum::body::to_bytes(response.into_body(), usize::MAX),
        )
        .await
        .expect("the inactivity timeout fires well before the stalled chunk");
        assert!(cut.is_err(), "silent stream must be cut: {cut:?}");
    }

    /// Concurrent-stream load smoke (the duty-cycle test, plan §8.7 in
    /// miniature): 32 simultaneous SSE streams across 4 accounts against a
    /// mock upstream that trickles 200 events over ~2s per connection. All
    /// streams must complete without error and the total wall time must
    /// reflect concurrency, not serialization. Then a fifth account is
    /// pointed at an idle-silent upstream: only its stream is cut by the
    /// idle timeout while the healthy cohort finishes untouched.
    ///
    /// Ignored by default because it is wall-clock-sensitive on loaded CI
    /// machines. Run with:
    ///   cargo test --lib concurrent_stream_load_smoke -- --ignored --nocapture
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[ignore = "timing-sensitive load smoke; run explicitly"]
    async fn concurrent_stream_load_smoke() {
        const STREAMS: usize = 32;
        const ACCOUNTS: usize = 4;
        const EVENTS: usize = 200;
        // 200 events x 10ms gap ≈ 2s per connection.
        let healthy = spawn_trickle_upstream(EVENTS, Duration::from_millis(10)).await;
        // One chunk then 60s of silence — must be cut by the idle timeout.
        let silent = spawn_trickle_upstream(2, Duration::from_secs(60)).await;

        // Idle timeout 2s: gaps of 10ms never trip it; 60s of silence does.
        let fwd = std::sync::Arc::new(Forwarder::new(5, 2).unwrap());

        let started = std::time::Instant::now();
        let mut healthy_tasks = Vec::with_capacity(STREAMS);
        for i in 0..STREAMS {
            let fwd = fwd.clone();
            let upstream = healthy.clone();
            let acct = account(&format!("acct-{}", i % ACCOUNTS));
            healthy_tasks.push(tokio::spawn(async move {
                let t0 = std::time::Instant::now();
                let resp = fwd
                    .forward(
                        &upstream,
                        "POST",
                        "/v1/messages",
                        Bytes::from_static(b"{}"),
                        &HeaderMap::new(),
                        &acct,
                        "test-token",
                        None,
                    )
                    .await?;
                let ttfb = t0.elapsed();
                anyhow::ensure!(resp.status() == 200, "status {}", resp.status());
                let body = axum::body::to_bytes(resp.into_body(), usize::MAX).await?;
                let text = String::from_utf8_lossy(&body);
                let events = text.matches("data: chunk").count();
                anyhow::ensure!(events == EVENTS, "stream truncated: {events}/{EVENTS}");
                Ok::<(Duration, Duration, usize), anyhow::Error>((ttfb, t0.elapsed(), body.len()))
            }));
        }
        // The idle-silent account starts alongside the healthy cohort.
        let stalled = {
            let fwd = fwd.clone();
            let upstream = silent.clone();
            tokio::spawn(async move {
                let resp = fwd
                    .forward(
                        &upstream,
                        "POST",
                        "/v1/messages",
                        Bytes::from_static(b"{}"),
                        &HeaderMap::new(),
                        &account("acct-silent"),
                        "test-token",
                        None,
                    )
                    .await
                    .expect("headers arrive before the stall");
                axum::body::to_bytes(resp.into_body(), usize::MAX).await
            })
        };

        let mut ttfbs = Vec::with_capacity(STREAMS);
        let mut totals = Vec::with_capacity(STREAMS);
        let mut bytes_total = 0usize;
        for (i, task) in healthy_tasks.into_iter().enumerate() {
            let (ttfb, total, bytes) = task
                .await
                .expect("stream task panicked")
                .unwrap_or_else(|e| panic!("healthy stream {i} failed: {e:#}"));
            ttfbs.push(ttfb);
            totals.push(total);
            bytes_total += bytes;
        }
        let wall = started.elapsed();

        // Concurrency check: 32 x ~2s serialized would be ~64s. Anything
        // under 4x a single stream proves genuinely parallel streaming.
        let per_stream = Duration::from_millis(10 * EVENTS as u64);
        assert!(
            wall < per_stream * 4,
            "wall time {wall:?} does not reflect concurrency (single stream ~{per_stream:?})"
        );

        // The silent account's stream is cut by the idle timeout, and only it.
        let cut = tokio::time::timeout(Duration::from_secs(10), stalled)
            .await
            .expect("idle timeout must fire well before the 60s stall")
            .expect("stalled task panicked");
        assert!(
            cut.is_err(),
            "idle-silent stream must be cut, got {} bytes",
            cut.map(|b| b.len()).unwrap_or(0)
        );

        ttfbs.sort();
        totals.sort();
        let p = |v: &[Duration], q: f64| v[((v.len() - 1) as f64 * q) as usize];
        eprintln!(
            "load smoke: {STREAMS} streams x {EVENTS} events across {ACCOUNTS} accounts \
             in {wall:?} ({:.0} events/s, {:.1} KiB total); \
             ttfb p50={:?} p95={:?}; stream total p50={:?} p95={:?} max={:?}",
            (STREAMS * EVENTS) as f64 / wall.as_secs_f64(),
            bytes_total as f64 / 1024.0,
            p(&ttfbs, 0.5),
            p(&ttfbs, 0.95),
            p(&totals, 0.5),
            p(&totals, 0.95),
            p(&totals, 1.0),
        );
    }

    /// SEC-01 (Q03/Q04, DEF-772): a header-stage refusal observed no usage
    /// and no served model. Every class is `Unknown` with every count `None`,
    /// the provenance is the sent-model fallback, no tariff priced anything —
    /// and the collapsed `model` keeps the sent label it always carried.
    #[test]
    fn a_header_refusal_fact_claims_no_usage_and_no_served_model() {
        use crate::usage_fact::{
            AttemptIdentity, ModelProvenance, TokenEvidence, TokenValueState, TokenVector,
            UnsupportedReason, UsageActor, UsageFact, UsageFactSink, UsageKind, UsageLane,
        };
        #[derive(Default)]
        struct Recording(std::sync::Mutex<Vec<UsageFact>>);
        impl UsageFactSink for Recording {
            fn deliver(&self, fact: UsageFact) {
                self.0
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(fact);
            }
        }
        let sink = Arc::new(Recording::default());
        drop(HeaderOutcomeGuard {
            account: "acct",
            terminal: Some(crate::inference_outcome::AttemptOutcome::http(429, true)),
            http_status: Some(429),
            usage: Some(AttemptUsage {
                sink: sink.clone(),
                identity: AttemptIdentity {
                    request_id: "req-1".into(),
                    attempt: 0,
                    pool: "claude".into(),
                    lane: UsageLane::Paid,
                    actor: UsageActor {
                        account: "acct".into(),
                        provider: "anthropic".into(),
                        ..Default::default()
                    },
                    model: Some("claude-fable-5".into()),
                    requested_model: Some("claude-fable-5".into()),
                    fast: false,
                    actor_kind: None,
                    machine: None,
                    agent_id: None,
                    parent_agent_id: None,
                    start_ms: 1,
                },
            }),
        });
        let facts = sink
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        assert_eq!(
            facts.len(),
            1,
            "exactly one refusal fact per rejected attempt"
        );
        let fact = &facts[0];
        assert_eq!(fact.kind, UsageKind::Refusal);
        assert_eq!(fact.http_status, Some(429));
        assert_eq!(
            fact.model.as_deref(),
            Some("claude-fable-5"),
            "the collapsed label keeps the sent model"
        );
        assert_eq!(fact.served_model, None, "nothing served, nothing reported");
        assert_eq!(fact.model_provenance, ModelProvenance::SentFallback);
        for (class, state, count) in [
            ("input", fact.token_states.input, fact.input),
            ("cache_read", fact.token_states.cache_read, fact.cache_read),
            (
                "cache_write",
                fact.token_states.cache_write,
                fact.cache_creation,
            ),
            ("output", fact.token_states.output, fact.output),
            (
                "reasoning",
                fact.token_states.reasoning,
                fact.native_reasoning_tokens,
            ),
        ] {
            assert_eq!(state, TokenValueState::Unknown, "{class}");
            assert_eq!(count, None, "{class}: never a fabricated zero");
        }
        assert_eq!(
            fact.token_vector,
            TokenVector::Unsupported(UnsupportedReason::NoTokenEvidence)
        );
        assert_eq!(fact.token_evidence(), TokenEvidence::NONE);
        assert_eq!(fact.tariff_version, None);
        assert_eq!(fact.list_cost_micros, None);
        assert_eq!(fact.experiment_id, None);
        assert_eq!(fact.segment_id, None);
    }

    #[tokio::test(start_paused = true)]
    async fn sse_keepalive_preserves_encoded_responses_without_plaintext_comments() {
        use futures_util::StreamExt;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<reqwest::Result<Bytes>>();
        let upstream = tokio_stream::wrappers::UnboundedReceiverStream::new(rx);
        let response = reqwest::Response::from(
            Response::builder()
                .header("content-type", "text/event-stream")
                .header("content-encoding", "gzip")
                .body(reqwest::Body::wrap_stream(upstream))
                .unwrap(),
        );
        // An hour-long idle bound isolates the heartbeat property under test
        // from the (separately tested) body inactivity bound.
        let response = relay_upstream_response(response, None, Duration::from_secs(15), |_| {
            BodyBound::Idle(Duration::from_secs(3_600))
        });
        assert_eq!(response.headers()["content-encoding"], "gzip");
        let mut body = response.into_body().into_data_stream();
        assert!(
            tokio::time::timeout(Duration::from_secs(31), body.next())
                .await
                .is_err(),
            "an encoded response must not receive plaintext heartbeat bytes"
        );
        // A complete gzip member containing `data: {}\n\n`, not a fixture
        // that quietly supplies already-decoded SSE under an encoding header.
        let encoded = Bytes::from_static(&[
            31, 139, 8, 0, 0, 0, 0, 0, 2, 3, 75, 73, 44, 73, 180, 82, 168, 174, 229, 226, 2, 0,
            101, 87, 72, 235, 10, 0, 0, 0,
        ]);
        tx.send(Ok(encoded.clone())).unwrap();
        assert_eq!(body.next().await.unwrap().unwrap(), encoded);
        drop(tx);
        assert!(body.next().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn sse_keepalive_never_splits_an_event_across_network_chunks() {
        use futures_util::StreamExt;
        for chunks in [
            vec![b"data: {\"x\":".as_slice(), b"1}\n", b"\n"],
            vec![b"data: first\r".as_slice(), b"\ndata: second\r\n", b"\r\n"],
            vec![b"data: first\r".as_slice(), b"data: second\r", b"\r"],
        ] {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<reqwest::Result<Bytes>>();
            let upstream = tokio_stream::wrappers::UnboundedReceiverStream::new(rx);
            let mut out = Box::pin(sse_keepalive_stream(upstream, Duration::from_secs(15)));
            for (index, chunk) in chunks.iter().enumerate() {
                tx.send(Ok(Bytes::copy_from_slice(chunk))).unwrap();
                assert_eq!(out.next().await.unwrap().unwrap().as_ref(), *chunk);
                if index + 1 < chunks.len() {
                    assert!(
                        tokio::time::timeout(Duration::from_secs(31), out.next())
                            .await
                            .is_err(),
                        "a quiet partial event must not receive heartbeat bytes"
                    );
                }
            }
            assert_eq!(out.next().await.unwrap().unwrap().as_ref(), b":\n\n");
            drop(tx);
            assert!(out.next().await.is_none());
        }
    }

    #[tokio::test(start_paused = true)]
    async fn sse_keepalive_preserves_an_upstream_error_inside_an_event() {
        use futures_util::StreamExt;
        let error = reqwest::Client::new()
            .get("invalid URL")
            .build()
            .unwrap_err();
        let message = error.to_string();
        let upstream = futures_util::stream::iter(vec![
            Ok(Bytes::from_static(b"data: unfinished")),
            Err(error),
        ]);
        let mut out = Box::pin(sse_keepalive_stream(upstream, Duration::from_secs(15)));
        assert_eq!(
            out.next().await.unwrap().unwrap().as_ref(),
            b"data: unfinished"
        );
        assert_eq!(out.next().await.unwrap().unwrap_err().to_string(), message);
        assert!(out.next().await.is_none());
    }

    #[tokio::test(start_paused = true)]
    async fn sse_keepalive_injects_a_comment_when_quiet_then_passes_data_verbatim() {
        use futures_util::StreamExt;
        let (tx, rx) = tokio::sync::mpsc::unbounded_channel::<reqwest::Result<Bytes>>();
        let upstream = tokio_stream::wrappers::UnboundedReceiverStream::new(rx);
        let mut out = Box::pin(sse_keepalive_stream(upstream, Duration::from_secs(15)));

        // Upstream is quiet. With time auto-advancing under start_paused, the
        // keepalive interval elapses and a benign SSE comment is emitted.
        // SABOTAGE: drop the `Err(_elapsed)` heartbeat arm and this hangs/fails.
        let beat = out.next().await.expect("a heartbeat").expect("ok item");
        assert_eq!(
            beat.as_ref(),
            b":\n\n",
            "quiet upstream yields an SSE comment"
        );

        // A real event passes through byte-for-byte, no comment prepended to it.
        tx.send(Ok(Bytes::from_static(b"event: message\n\ndata: {}\n\n")))
            .unwrap();
        let data = out.next().await.expect("the event").expect("ok item");
        assert_eq!(data.as_ref(), b"event: message\n\ndata: {}\n\n");

        // Upstream end terminates the wrapped stream.
        drop(tx);
        assert!(out.next().await.is_none(), "stream ends when upstream ends");
    }
}
