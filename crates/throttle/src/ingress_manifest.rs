//! Lanes 2.0 INT-09 — the Throttle ingress manifest and its governor (plan
//! lane D4; TI §7).
//!
//! Before this module the shared `run_pipeline` prologue buffered any body up
//! to a flat 100 MiB and parsed it synchronously on the request task before
//! the provider pool ticket existed, so provider queue bounds never bounded
//! the bodies and parsed trees waiting in front of them (TI T09). The
//! manifest replaces that constant with bounds that are charged BEFORE the
//! memory they cover is allocated and released only when it is gone:
//!
//! * accepted connections per provider listener (enforced in
//!   `request_lifecycle::serve`, which stops accepting at the bound so new
//!   sockets wait in the kernel backlog instead of in process memory);
//! * concurrent request streams, with an essential-control reserve that only
//!   body-less or token-count requests may use, and a per-principal share
//!   (the principal is the credential the listener's authentication
//!   ACCEPTED). Both stream bounds are raised to at least the provider pools'
//!   own outstanding bounds (`max_in_flight + queue_capacity`, registered
//!   per pool at app build), so ingress never refuses a request the pool
//!   would have parked: provider wait semantics stay the separate layer;
//! * in-flight body count (bodies being received at once);
//! * aggregate retained bytes and a per-principal byte share: a declared
//!   `Content-Length` is reserved before a byte of it is read, an unknown or
//!   chunked length is charged frame by frame as it arrives, the contiguous
//!   copy that joins several frames is reserved before it is allocated
//!   (body/representation overlap), and the parsed JSON tree is reserved at
//!   its STRUCTURAL worst case ([`parse_tree_bound`]: one pass over the
//!   body counting values, array slots, object nodes and entries, string
//!   bytes and the longest escaped string) before the parser runs, so a
//!   legal body that expands 10-100x as a `serde_json::Value` is charged
//!   what it can really allocate, or refused `413 ingress_parse_too_large`
//!   when that can never fit; the reservation is released when the parsed
//!   tree is dropped, not when the response ends;
//! * parse workers and a bounded parse queue for bodies above
//!   `inline_parse_max_bytes`, which parse on the blocking pool so a large
//!   body never stalls the request executor;
//! * body-read and parse timeouts.
//!
//! A refusal happens BEFORE a limit is crossed (the read stops; the body is
//! never completed) and before any provider admission, account selection or
//! upstream contact. Every charge is owned by an [`IngressCharge`] or a
//! detached reservation whose `Drop` returns it: a disconnect drops the
//! handler future and with it the charge; a timed-out parse keeps its worker
//! permit, the body bytes it still reads and its tree reservation until the
//! blocking parse actually ends; an admitted request's stream and body bytes
//! ride its response body and are released when that body completes or is
//! dropped, while its parse-tree reservation ([`TreeReservation`]) is
//! released where the serve loop drops the tree. Provider fairness and wait semantics
//! are untouched: they remain the separate admission layer behind this one.
//!
//! The numeric defaults are the dev profile recorded in
//! `docs/contracts/lanes2/manifests/ingress.throttle.dev.json`; they are
//! planning numbers for the 32-lane workstation profile, not measured
//! qualification results.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::StatusCode;
use axum::response::Response;
use bytes::{Bytes, BytesMut};
use futures_util::StreamExt;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};

/// Manifest schema name (the JSON record in `docs/contracts/lanes2/manifests`).
pub const INGRESS_MANIFEST_SCHEMA: &str = "throttle.ingress-manifest";
/// Manifest schema version.
pub const INGRESS_MANIFEST_VERSION: u32 = 1;
/// The profile the defaults describe.
pub const DEV_PROFILE: &str = "dev";

const KIB: usize = 1024;
const MIB: usize = 1024 * KIB;
const GIB: usize = 1024 * MIB;
/// Sanity ceilings a configured manifest may not exceed.
const MAX_COUNT: usize = 65_536;
/// `parse_workers` ceiling: the shared edge policy's `ingress_parse` class
/// (Lanes 2.0 D6, TI INT-10), so no accepted configuration lets bulk parsing
/// occupy the edge's control reserve (formerly 64, the whole edge pool).
const MAX_PARSE_WORKERS: usize = crate::executor_policy::INGRESS_PARSE.max_in_flight;
const MAX_BODY_CEILING: usize = GIB;
const MAX_TIMEOUT_MS: u64 = 3_600_000;
/// The principal key of a request that presented no client credential.
pub const ANONYMOUS_PRINCIPAL: &str = "anonymous";

/// `[server.ingress]`: the Throttle side of the M0 ingress manifest (TI §7).
/// Every key is optional in `config.toml`; an omitted key takes the dev
/// profile value. Unknown keys refuse to load.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, default)]
pub struct IngressManifest {
    /// Profile label recorded with every receipt (`dev` by default).
    pub profile: String,
    /// Accepted connections per provider listener; at the bound the listener
    /// stops accepting (sockets wait in the kernel backlog).
    pub max_connections: usize,
    /// Concurrent request streams in the provider pipeline, from admission
    /// until the response body completes or is dropped.
    pub max_request_streams: usize,
    /// Streams one principal (presented client credential) may hold.
    pub max_streams_per_principal: usize,
    /// Request bodies being received at once.
    pub max_inflight_bodies: usize,
    /// One request body (replaces the former flat 100 MiB constant).
    pub max_body_bytes: usize,
    /// Aggregate charged bytes: bodies, join overlap and parse reservations.
    pub max_retained_bytes: usize,
    /// Charged bytes one principal may hold.
    pub max_retained_bytes_per_principal: usize,
    /// Floor on the parse-tree reservation as a multiple of the body length
    /// (>= 1). The reservation is the larger of this floor and the body's
    /// structural bound ([`parse_tree_bound`]), so a structure-heavy body is
    /// charged what it can really allocate whatever this value says.
    pub parse_expansion_factor: usize,
    /// Bodies at or below this size parse inline on the request task.
    pub inline_parse_max_bytes: usize,
    /// Blocking-pool parse workers for larger bodies.
    pub parse_workers: usize,
    /// Requests that may wait for a parse worker.
    pub parse_queue: usize,
    /// Whole-body receive deadline.
    pub body_read_timeout_ms: u64,
    /// Parse deadline including the wait for a worker.
    pub parse_timeout_ms: u64,
    /// Streams only essential requests (body-less, token counts) may use.
    pub essential_reserve_streams: usize,
    /// Bytes only essential requests may use.
    pub essential_reserve_bytes: usize,
    /// `Retry-After` on a retryable ingress refusal.
    pub retry_after_secs: u64,
}

impl Default for IngressManifest {
    fn default() -> Self {
        Self::dev_profile()
    }
}

impl IngressManifest {
    /// The Throttle dev profile (32-lane workstation planning numbers).
    ///
    /// Until the M0/G2 measurement exists the defaults keep classic serving
    /// behaviour: one body may be as large as the former flat constant
    /// (100 MiB), and a single principal may use the whole general byte
    /// budget (every Claude Code or Codex session of an install presents the
    /// same per-pool token, so a tighter default share would cap the whole
    /// fleet as one principal). A share binds only when configured below the
    /// total; the stream bounds rise to the served pools' own admission
    /// bounds ([`Self::with_pool_bounds`]).
    pub fn dev_profile() -> Self {
        Self {
            profile: DEV_PROFILE.to_owned(),
            max_connections: 1_024,
            max_request_streams: 512,
            max_streams_per_principal: 256,
            max_inflight_bodies: 128,
            max_body_bytes: 100 * MIB,
            max_retained_bytes: GIB,
            max_retained_bytes_per_principal: GIB,
            parse_expansion_factor: 1,
            inline_parse_max_bytes: 256 * KIB,
            parse_workers: 4,
            parse_queue: 64,
            body_read_timeout_ms: 120_000,
            parse_timeout_ms: 10_000,
            essential_reserve_streams: 16,
            essential_reserve_bytes: 16 * MIB,
            retry_after_secs: 2,
        }
    }

    /// Load-time validation: every bound is positive and finite, the reserves
    /// fit inside their totals, and one maximal body with its parse
    /// reservation fits inside both the general and the per-principal byte
    /// budget (otherwise the configured body cap would be a lie).
    pub fn validate(&self) -> Result<(), String> {
        if self.profile.is_empty()
            || self.profile.len() > 64
            || !self
                .profile
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err("server.ingress.profile must be 1..=64 of [A-Za-z0-9._-]".to_owned());
        }
        for (name, value, ceiling) in [
            ("max_connections", self.max_connections, MAX_COUNT),
            ("max_request_streams", self.max_request_streams, MAX_COUNT),
            (
                "max_streams_per_principal",
                self.max_streams_per_principal,
                MAX_COUNT,
            ),
            ("max_inflight_bodies", self.max_inflight_bodies, MAX_COUNT),
            ("max_body_bytes", self.max_body_bytes, MAX_BODY_CEILING),
            ("max_retained_bytes", self.max_retained_bytes, usize::MAX),
            (
                "max_retained_bytes_per_principal",
                self.max_retained_bytes_per_principal,
                usize::MAX,
            ),
            ("parse_expansion_factor", self.parse_expansion_factor, 64),
            ("parse_workers", self.parse_workers, MAX_PARSE_WORKERS),
            ("parse_queue", self.parse_queue, MAX_COUNT),
        ] {
            if value == 0 || value > ceiling {
                return Err(format!(
                    "server.ingress.{name} must be in 1..={ceiling}, got {value}"
                ));
            }
        }
        for (name, value) in [
            ("body_read_timeout_ms", self.body_read_timeout_ms),
            ("parse_timeout_ms", self.parse_timeout_ms),
            (
                "retry_after_secs",
                self.retry_after_secs.saturating_mul(1_000),
            ),
        ] {
            if value == 0 || value > MAX_TIMEOUT_MS {
                return Err(format!(
                    "server.ingress.{name} must be positive and at most one hour"
                ));
            }
        }
        if self.essential_reserve_streams >= self.max_request_streams {
            return Err(
                "server.ingress.essential_reserve_streams must be below max_request_streams"
                    .to_owned(),
            );
        }
        if self.essential_reserve_bytes >= self.max_retained_bytes {
            return Err(
                "server.ingress.essential_reserve_bytes must be below max_retained_bytes"
                    .to_owned(),
            );
        }
        if self.max_streams_per_principal > self.max_request_streams {
            return Err(
                "server.ingress.max_streams_per_principal must not exceed max_request_streams"
                    .to_owned(),
            );
        }
        if self.max_retained_bytes_per_principal > self.max_retained_bytes {
            return Err(
                "server.ingress.max_retained_bytes_per_principal must not exceed max_retained_bytes"
                    .to_owned(),
            );
        }
        if self.inline_parse_max_bytes > self.max_body_bytes {
            return Err(
                "server.ingress.inline_parse_max_bytes must not exceed max_body_bytes".to_owned(),
            );
        }
        let worst = self
            .max_body_bytes
            .checked_mul(self.parse_expansion_factor.saturating_add(1))
            .ok_or_else(|| "server.ingress body and parse reservation overflow".to_owned())?;
        let general = self.max_retained_bytes - self.essential_reserve_bytes;
        if worst > general || worst > self.max_retained_bytes_per_principal {
            return Err(format!(
                "server.ingress: one max_body_bytes body plus its parse reservation ({worst} bytes) must fit in both the general byte budget ({general}) and max_retained_bytes_per_principal ({})",
                self.max_retained_bytes_per_principal
            ));
        }
        Ok(())
    }

    /// The manifest with its stream bounds raised to the provider pools'
    /// own outstanding bounds: `pool_total` is the sum and `pool_largest`
    /// the largest of `max_in_flight + queue_capacity` over the pools served.
    /// Ingress therefore never refuses a request its pool would have parked
    /// (TI §7: provider fairness and wait semantics stay a separate layer);
    /// bytes, bodies and parse work remain this manifest's own bounds.
    pub fn with_pool_bounds(&self, pool_total: usize, pool_largest: usize) -> Self {
        let mut effective = self.clone();
        let general = self
            .max_request_streams
            .saturating_sub(self.essential_reserve_streams)
            .max(pool_total);
        effective.max_request_streams = general.saturating_add(self.essential_reserve_streams);
        // One credential can feed every served pool (the operator remote key
        // is accepted by each provider listener), so the per-principal share
        // rises to the SUM of the pools' bounds plus the essential reserve,
        // not the largest pool: ingress never refuses a stream any of those
        // pools would have parked, nor an essential request of that
        // principal while the reserve has room.
        let pooled_share = pool_total.max(pool_largest);
        effective.max_streams_per_principal = self
            .max_streams_per_principal
            .max(pooled_share.saturating_add(self.essential_reserve_streams));
        effective
    }

    /// The accepted-connection bound one provider listener needs so that
    /// every request its pool would admit or park (`pool_outstanding` =
    /// `max_in_flight + queue_capacity`) plus the essential reserve can hold
    /// its own HTTP/1 connection: the configured bound, raised when smaller.
    pub fn connection_bound(&self, pool_outstanding: usize) -> usize {
        self.max_connections
            .max(pool_outstanding.saturating_add(self.essential_reserve_streams))
    }

    fn stream_limit(&self, essential: bool) -> usize {
        if essential {
            self.max_request_streams
        } else {
            self.max_request_streams - self.essential_reserve_streams
        }
    }

    fn byte_limit(&self, essential: bool) -> usize {
        if essential {
            self.max_retained_bytes
        } else {
            self.max_retained_bytes - self.essential_reserve_bytes
        }
    }

    pub fn body_read_timeout(&self) -> Duration {
        Duration::from_millis(self.body_read_timeout_ms)
    }

    pub fn parse_timeout(&self) -> Duration {
        Duration::from_millis(self.parse_timeout_ms)
    }
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// Why ingress refused a request. Never a 429: ingress pressure is not a
/// provider or pool capacity statement (the root refusal registry pins
/// [`REFUSALS`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressRefusal {
    StreamsSaturated,
    PrincipalShare,
    BodiesSaturated,
    BytesSaturated,
    BodyTooLarge,
    BodyTimeout,
    ParseSaturated,
    ParseTimeout,
    ParseTooLarge,
    /// The provider listener holds its accepted-connection bound: the socket
    /// is answered with this refusal and closed instead of waiting silently
    /// in the kernel backlog (`request_lifecycle::serve`).
    ConnectionsSaturated,
}

/// Every ingress refusal `(status, code)`, registered in the root refusal
/// registry (`refusal_taxonomy` tests).
pub const REFUSALS: [(u16, &str); 10] = [
    (503, "ingress_streams_saturated"),
    (503, "ingress_principal_share"),
    (503, "ingress_bodies_saturated"),
    (503, "ingress_bytes_saturated"),
    (413, "ingress_body_too_large"),
    (408, "ingress_body_timeout"),
    (503, "ingress_parse_saturated"),
    (503, "ingress_parse_timeout"),
    (413, "ingress_parse_too_large"),
    (503, "ingress_connections_saturated"),
];

impl IngressRefusal {
    pub const ALL: [Self; 10] = [
        Self::StreamsSaturated,
        Self::PrincipalShare,
        Self::BodiesSaturated,
        Self::BytesSaturated,
        Self::BodyTooLarge,
        Self::BodyTimeout,
        Self::ParseSaturated,
        Self::ParseTimeout,
        Self::ParseTooLarge,
        Self::ConnectionsSaturated,
    ];

    pub fn code(self) -> &'static str {
        match self {
            Self::StreamsSaturated => "ingress_streams_saturated",
            Self::PrincipalShare => "ingress_principal_share",
            Self::BodiesSaturated => "ingress_bodies_saturated",
            Self::BytesSaturated => "ingress_bytes_saturated",
            Self::BodyTooLarge => "ingress_body_too_large",
            Self::BodyTimeout => "ingress_body_timeout",
            Self::ParseSaturated => "ingress_parse_saturated",
            Self::ParseTimeout => "ingress_parse_timeout",
            Self::ParseTooLarge => "ingress_parse_too_large",
            Self::ConnectionsSaturated => "ingress_connections_saturated",
        }
    }

    pub fn status(self) -> StatusCode {
        match self {
            Self::BodyTooLarge | Self::ParseTooLarge => StatusCode::PAYLOAD_TOO_LARGE,
            Self::BodyTimeout => StatusCode::REQUEST_TIMEOUT,
            Self::StreamsSaturated
            | Self::PrincipalShare
            | Self::BodiesSaturated
            | Self::BytesSaturated
            | Self::ParseSaturated
            | Self::ParseTimeout
            | Self::ConnectionsSaturated => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    /// Whether the same request may be retried later unchanged.
    pub fn retryable(self) -> bool {
        !matches!(self, Self::BodyTooLarge | Self::ParseTooLarge)
    }

    pub fn message(self) -> &'static str {
        match self {
            Self::StreamsSaturated => {
                "ingress request streams are at the manifest bound; retry shortly"
            }
            Self::PrincipalShare => {
                "this client credential holds its full ingress share; retry shortly"
            }
            Self::BodiesSaturated => {
                "request bodies in flight are at the manifest bound; retry shortly"
            }
            Self::BytesSaturated => {
                "retained request bytes are at the manifest bound; the body was not read further"
            }
            Self::BodyTooLarge => "the request body exceeds the ingress manifest's max_body_bytes",
            Self::BodyTimeout => "the request body did not arrive within the ingress read deadline",
            Self::ParseSaturated => "the request parse queue is full; retry shortly",
            Self::ParseTimeout => {
                "the request body could not be parsed within the ingress deadline"
            }
            Self::ParseTooLarge => {
                "the request body's parsed representation would exceed the ingress manifest's byte budget"
            }
            Self::ConnectionsSaturated => {
                "this provider listener holds its accepted-connection bound; retry shortly"
            }
        }
    }

    fn error_body(self) -> serde_json::Value {
        let kind = match self {
            Self::BodyTooLarge | Self::ParseTooLarge => "request_too_large",
            Self::BodyTimeout => "timeout_error",
            _ => "overloaded_error",
        };
        serde_json::json!({
            "type": "error",
            "error": {"type": kind, "code": self.code(), "message": self.message()}
        })
    }

    /// The same refusal as one complete HTTP/1.1 response with
    /// `Connection: close`, for a socket refused before any HTTP parser owns
    /// it (the accepted-connection bound). Same body and headers as
    /// [`Self::render`].
    pub fn raw_http1(self, retry_after_secs: u64) -> Vec<u8> {
        let body = self.error_body().to_string();
        let status = self.status();
        let mut head = format!(
            "HTTP/1.1 {} {}\r\ncontent-type: application/json\r\nx-throttle-refusal: {}\r\nconnection: close\r\ncontent-length: {}\r\n",
            status.as_u16(),
            status.canonical_reason().unwrap_or("Error"),
            self.code(),
            body.len()
        );
        if self.retryable() {
            head.push_str(&format!(
                "retry-after: {retry_after_secs}\r\nx-should-retry: true\r\n"
            ));
        }
        head.push_str("\r\n");
        let mut bytes = head.into_bytes();
        bytes.extend_from_slice(body.as_bytes());
        bytes
    }

    /// The typed refusal response: Anthropic-shaped error JSON (both wires'
    /// clients read `error.message`), `x-throttle-refusal: <code>`, and
    /// `Retry-After` plus `x-should-retry` only when retryable.
    pub fn render(self, retry_after_secs: u64) -> Response {
        let body = self.error_body();
        let mut builder = Response::builder()
            .status(self.status())
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header("x-throttle-refusal", self.code());
        if self.retryable() {
            builder = builder
                .header(
                    axum::http::header::RETRY_AFTER,
                    retry_after_secs.to_string(),
                )
                .header("x-should-retry", "true");
        }
        builder
            .body(Body::from(body.to_string()))
            .expect("typed ingress refusal response")
    }
}

/// Body-read failure: a typed refusal, or the client's own read error
/// (disconnect, malformed framing), which keeps the existing 400.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngressBodyError {
    Refused(IngressRefusal),
    Read,
}

// ---------------------------------------------------------------------------
// Governor
// ---------------------------------------------------------------------------

#[derive(Default, Clone, Copy)]
struct PrincipalUse {
    streams: usize,
    retained: usize,
}

#[derive(Default)]
struct Ledger {
    /// Each served pool's own outstanding bound (`max_in_flight +
    /// queue_capacity`), registered when its app state is built.
    pool_bounds: std::collections::BTreeMap<String, usize>,
    streams: usize,
    bodies: usize,
    retained: usize,
    /// Entries exist only while a principal holds a stream or bytes, so the
    /// map is bounded by live streams plus detached parse reservations.
    principals: HashMap<String, PrincipalUse>,
    peak_streams: usize,
    peak_bodies: usize,
    peak_retained: usize,
    refusals: u64,
}

/// The ledger's counters (tests, diagnostics). No request content.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct IngressSnapshot {
    pub streams: usize,
    pub bodies: usize,
    pub retained_bytes: usize,
    pub principals: usize,
    pub peak_streams: usize,
    pub peak_bodies: usize,
    pub peak_retained_bytes: usize,
    pub parse_waiting: usize,
    pub parse_executing: usize,
    pub refusals: u64,
}

/// The process-wide ingress authority one `proxy::Runtime` owns for every
/// provider listener it builds.
pub struct IngressGovernor {
    manifest: IngressManifest,
    /// The manifest with its stream bounds raised to the registered pools'
    /// outstanding bounds ([`IngressManifest::with_pool_bounds`]).
    effective: Mutex<IngressManifest>,
    ledger: Mutex<Ledger>,
    parse_slots: Arc<tokio::sync::Semaphore>,
    parse_waiting: AtomicUsize,
}

impl std::fmt::Debug for IngressGovernor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IngressGovernor")
            .field("profile", &self.manifest.profile)
            .finish_non_exhaustive()
    }
}

impl IngressGovernor {
    pub fn new(manifest: IngressManifest) -> Self {
        let workers = manifest.parse_workers.max(1);
        Self {
            effective: Mutex::new(manifest.clone()),
            manifest,
            ledger: Mutex::new(Ledger::default()),
            parse_slots: Arc::new(tokio::sync::Semaphore::new(workers)),
            parse_waiting: AtomicUsize::new(0),
        }
    }

    pub fn manifest(&self) -> &IngressManifest {
        &self.manifest
    }

    /// The manifest as enforced: the configured one with its stream bounds
    /// raised to the registered pools' outstanding bounds.
    pub fn effective_manifest(&self) -> IngressManifest {
        self.effective.lock().clone()
    }

    /// Register one provider pool this governor serves with its own
    /// outstanding bound (`max_in_flight + queue_capacity`). Called when the
    /// pool's app state is built, never per request; a pool registered twice
    /// keeps its larger bound.
    pub fn register_pool(&self, pool: &str, outstanding: usize) {
        let (total, largest) = {
            let mut ledger = self.ledger.lock();
            let bound = ledger.pool_bounds.entry(pool.to_owned()).or_insert(0);
            *bound = (*bound).max(outstanding);
            let total = ledger
                .pool_bounds
                .values()
                .fold(0usize, |sum, bound| sum.saturating_add(*bound));
            let largest = ledger.pool_bounds.values().copied().max().unwrap_or(0);
            (total, largest)
        };
        *self.effective.lock() = self.manifest.with_pool_bounds(total, largest);
    }

    pub fn snapshot(&self) -> IngressSnapshot {
        let ledger = self.ledger.lock();
        IngressSnapshot {
            streams: ledger.streams,
            bodies: ledger.bodies,
            retained_bytes: ledger.retained,
            principals: ledger.principals.len(),
            peak_streams: ledger.peak_streams,
            peak_bodies: ledger.peak_bodies,
            peak_retained_bytes: ledger.peak_retained,
            parse_waiting: self.parse_waiting.load(Ordering::Acquire),
            parse_executing: self
                .manifest
                .parse_workers
                .saturating_sub(self.parse_slots.available_permits()),
            refusals: ledger.refusals,
        }
    }

    fn note_refusal(&self) {
        let mut ledger = self.ledger.lock();
        ledger.refusals = ledger.refusals.saturating_add(1);
    }

    /// Admit one request stream for `principal`. `essential` requests may use
    /// the reserve. Nothing is allocated for the request yet.
    pub fn admit(
        self: &Arc<Self>,
        principal: &str,
        essential: bool,
    ) -> Result<IngressCharge, IngressRefusal> {
        let (stream_limit, principal_limit) = {
            let effective = self.effective.lock();
            (
                effective.stream_limit(essential),
                effective.max_streams_per_principal,
            )
        };
        let mut ledger = self.ledger.lock();
        if ledger.streams >= stream_limit {
            ledger.refusals = ledger.refusals.saturating_add(1);
            return Err(IngressRefusal::StreamsSaturated);
        }
        let held = ledger
            .principals
            .get(principal)
            .map_or(0, |usage| usage.streams);
        if held >= principal_limit {
            ledger.refusals = ledger.refusals.saturating_add(1);
            return Err(IngressRefusal::PrincipalShare);
        }
        ledger.streams += 1;
        ledger.peak_streams = ledger.peak_streams.max(ledger.streams);
        ledger
            .principals
            .entry(principal.to_owned())
            .or_default()
            .streams += 1;
        drop(ledger);
        Ok(IngressCharge {
            governor: Arc::clone(self),
            principal: principal.to_owned(),
            essential,
            stream: true,
            body: false,
            retained: 0,
        })
    }

    fn try_charge(
        &self,
        principal: &str,
        essential: bool,
        bytes: usize,
    ) -> Result<(), IngressRefusal> {
        if bytes == 0 {
            return Ok(());
        }
        let mut ledger = self.ledger.lock();
        let total = ledger.retained.checked_add(bytes);
        if total.is_none_or(|total| total > self.manifest.byte_limit(essential)) {
            ledger.refusals = ledger.refusals.saturating_add(1);
            return Err(IngressRefusal::BytesSaturated);
        }
        let held = ledger
            .principals
            .get(principal)
            .map_or(0, |usage| usage.retained);
        if held
            .checked_add(bytes)
            .is_none_or(|held| held > self.manifest.max_retained_bytes_per_principal)
        {
            ledger.refusals = ledger.refusals.saturating_add(1);
            return Err(IngressRefusal::PrincipalShare);
        }
        ledger.retained += bytes;
        ledger.peak_retained = ledger.peak_retained.max(ledger.retained);
        ledger
            .principals
            .entry(principal.to_owned())
            .or_default()
            .retained += bytes;
        Ok(())
    }

    fn release(&self, principal: &str, stream: bool, body: bool, bytes: usize) {
        if !stream && !body && bytes == 0 {
            return;
        }
        let mut ledger = self.ledger.lock();
        if stream {
            ledger.streams = ledger.streams.saturating_sub(1);
        }
        if body {
            ledger.bodies = ledger.bodies.saturating_sub(1);
        }
        ledger.retained = ledger.retained.saturating_sub(bytes);
        let remove = match ledger.principals.get_mut(principal) {
            Some(usage) => {
                if stream {
                    usage.streams = usage.streams.saturating_sub(1);
                }
                usage.retained = usage.retained.saturating_sub(bytes);
                usage.streams == 0 && usage.retained == 0
            }
            None => false,
        };
        if remove {
            ledger.principals.remove(principal);
        }
    }

    fn begin_body(&self) -> Result<(), IngressRefusal> {
        let mut ledger = self.ledger.lock();
        if ledger.bodies >= self.manifest.max_inflight_bodies {
            ledger.refusals = ledger.refusals.saturating_add(1);
            return Err(IngressRefusal::BodiesSaturated);
        }
        ledger.bodies += 1;
        ledger.peak_bodies = ledger.peak_bodies.max(ledger.bodies);
        Ok(())
    }

    /// Receive one request body under the manifest. `declared` is the
    /// request's `Content-Length`, if any: a declared length above
    /// `max_body_bytes` refuses before reading, and an admissible one is
    /// reserved in full before reading. Frames beyond the reservation (an
    /// unknown or chunked length) are charged as they arrive, before they are
    /// retained.
    pub async fn read_body(
        &self,
        charge: &mut IngressCharge,
        body: Body,
        declared: Option<u64>,
    ) -> Result<Bytes, IngressBodyError> {
        let declared = match declared {
            Some(length) => match usize::try_from(length)
                .ok()
                .filter(|length| *length <= self.manifest.max_body_bytes)
            {
                Some(length) => Some(length),
                None => {
                    self.note_refusal();
                    return Err(IngressBodyError::Refused(IngressRefusal::BodyTooLarge));
                }
            },
            None => None,
        };
        self.begin_body().map_err(IngressBodyError::Refused)?;
        charge.body = true;
        let outcome = tokio::time::timeout(
            self.manifest.body_read_timeout(),
            self.read_frames(charge, body, declared),
        )
        .await;
        charge.body = false;
        self.release(&charge.principal, false, true, 0);
        match outcome {
            Ok(result) => result,
            Err(_) => {
                self.note_refusal();
                Err(IngressBodyError::Refused(IngressRefusal::BodyTimeout))
            }
        }
    }

    async fn read_frames(
        &self,
        charge: &mut IngressCharge,
        body: Body,
        declared: Option<usize>,
    ) -> Result<Bytes, IngressBodyError> {
        let max = self.manifest.max_body_bytes;
        let mut charged = 0usize;
        if let Some(length) = declared {
            charge.charge(length).map_err(IngressBodyError::Refused)?;
            charged = length;
        }
        let mut chunks: Vec<Bytes> = Vec::new();
        let mut received = 0usize;
        let mut frames = body.into_data_stream();
        while let Some(frame) = frames.next().await {
            let chunk = frame.map_err(|_| IngressBodyError::Read)?;
            received = match received
                .checked_add(chunk.len())
                .filter(|total| *total <= max)
            {
                Some(total) => total,
                None => {
                    self.note_refusal();
                    return Err(IngressBodyError::Refused(IngressRefusal::BodyTooLarge));
                }
            };
            if received > charged {
                charge
                    .charge(received - charged)
                    .map_err(IngressBodyError::Refused)?;
                charged = received;
            }
            chunks.push(chunk);
        }
        if charged > received {
            charge.uncharge(charged - received);
        }
        let joined = match chunks.len() {
            0 => Bytes::new(),
            1 => chunks.pop().unwrap_or_default(),
            _ => {
                // The contiguous copy coexists with the received frames until
                // they are dropped: reserve the overlap before allocating it.
                charge.charge(received).map_err(IngressBodyError::Refused)?;
                let mut joined = BytesMut::with_capacity(received);
                for chunk in chunks.drain(..) {
                    joined.extend_from_slice(&chunk);
                }
                drop(chunks);
                charge.uncharge(received);
                joined.freeze()
            }
        };
        Ok(joined)
    }

    /// Parse a received body as JSON under the manifest. The tree is reserved
    /// at the larger of its structural bound ([`parse_tree_bound`]) and the
    /// `parse_expansion_factor` floor BEFORE the parser runs; a bound that
    /// can never fit the byte budget refuses `413 ingress_parse_too_large`.
    /// The reservation comes back as the [`TreeReservation`] the caller keeps
    /// exactly as long as the tree. A body that is not JSON returns `(None,
    /// None)` and releases it. Bodies above `inline_parse_max_bytes` wait in
    /// a bounded queue for one of `parse_workers` blocking-pool permits and
    /// hand the worker their body bytes' charge together with the tree
    /// reservation, so a parse that misses the deadline refuses the request
    /// while the worker keeps its permit, the body it still reads and the
    /// tree reservation until it really finishes.
    pub async fn parse_json(
        &self,
        charge: &mut IngressCharge,
        body: &Bytes,
    ) -> Result<(Option<serde_json::Value>, Option<TreeReservation>), IngressRefusal> {
        if body.is_empty() {
            return Ok((None, None));
        }
        let ceiling = self
            .manifest
            .byte_limit(charge.essential)
            .min(self.manifest.max_retained_bytes_per_principal);
        let factor = self.manifest.parse_expansion_factor;
        if body.len() <= self.manifest.inline_parse_max_bytes {
            let expansion = tree_reservation_for(body, factor);
            if expansion > ceiling {
                self.note_refusal();
                return Err(IngressRefusal::ParseTooLarge);
            }
            let reservation = charge.reserve_detached(expansion)?;
            return Ok(match serde_json::from_slice::<serde_json::Value>(body) {
                Ok(value) => (Some(value), Some(TreeReservation(reservation))),
                Err(_) => (None, None),
            });
        }
        let started = Instant::now();
        let deadline = self.manifest.parse_timeout();
        let queued = QueuedParse::enter(&self.parse_waiting, self.manifest.parse_queue)
            .ok_or_else(|| {
                self.note_refusal();
                IngressRefusal::ParseSaturated
            })?;
        let acquired =
            tokio::time::timeout(deadline, Arc::clone(&self.parse_slots).acquire_owned()).await;
        drop(queued);
        let permit = match acquired {
            Ok(Ok(permit)) => permit,
            Ok(Err(_closed)) => {
                self.note_refusal();
                return Err(IngressRefusal::ParseSaturated);
            }
            Err(_elapsed) => {
                self.note_refusal();
                return Err(IngressRefusal::ParseTimeout);
            }
        };
        let remaining = deadline.saturating_sub(started.elapsed());
        let bytes = body.clone();
        // The worker reads `bytes` (a handle on the request's own buffer), so
        // the buffer's charge moves to the worker's reservation: a timed-out
        // request releasing its charge can never leave a buffer the worker
        // still holds outside the ledger. The worker computes the structural
        // bound off the request executor and reserves it BEFORE parsing.
        let mut reservation = charge.reserve_detached(0)?;
        let body_bytes = charge.transfer_to(&mut reservation, body.len());
        let task = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let expansion = tree_reservation_for(&bytes, factor);
            if expansion > ceiling {
                return Err((IngressRefusal::ParseTooLarge, reservation));
            }
            if let Err(refusal) = reservation.grow(expansion) {
                return Err((refusal, reservation));
            }
            let parsed = serde_json::from_slice::<serde_json::Value>(&bytes).ok();
            drop(bytes);
            Ok((parsed, reservation))
        });
        match tokio::time::timeout(remaining, task).await {
            Ok(Ok(Ok((Some(value), mut reservation)))) => {
                // The body is the request's again; the tree keeps the rest.
                charge.take_back(&mut reservation, body_bytes);
                Ok((Some(value), Some(TreeReservation(reservation))))
            }
            Ok(Ok(Ok((None, mut reservation)))) => {
                charge.take_back(&mut reservation, body_bytes);
                Ok((None, None))
            }
            Ok(Ok(Err((refusal, mut reservation)))) => {
                charge.take_back(&mut reservation, body_bytes);
                self.note_refusal();
                Err(refusal)
            }
            Ok(Err(_join)) => Ok((None, None)),
            Err(_elapsed) => {
                self.note_refusal();
                Err(IngressRefusal::ParseTimeout)
            }
        }
    }
}

/// The parse-tree reservation for `body`: its structural bound, floored at
/// `factor` times its length.
fn tree_reservation_for(body: &[u8], factor: usize) -> usize {
    parse_tree_bound(body).max(body.len().saturating_mul(factor))
}

/// Structural upper bound on the heap a `serde_json::Value` tree parsed from
/// `body` can allocate (INT-09 "reserve for parser expansion before
/// allocating it"). One pass outside string literals counts:
///
/// * array slots (`[` and `,`): each element is a `Value` in a `Vec` whose
///   capacity starts at four and doubles, so one array holds at most four
///   slots plus three per element (final buffer plus the one it replaces);
/// * non-empty objects (the first `:` of an object) at one map node each, and
///   entries (`:`) at a per-entry share of map nodes — sized for the
///   standard B-tree map serde_json uses here, and also covering the
///   insertion-ordered map;
/// * string literals at an allocator overhead each plus every byte inside
///   them (an escape never decodes longer than its spelling);
/// * the parser's reusable scratch buffer (escaped strings and long
///   numbers): its capacity grows to at most twice the longest string or
///   token, and a reallocation briefly holds the old buffer beside the new
///   one, so three times the longest.
///
/// Numbers, booleans and null live inline in their slot. Depth beyond the
/// parser's recursion limit is counted conservatively (every `:` there opens
/// a new object). The result is the bound, never an estimate below it;
/// `tests/proxy_ingress_manifest.rs` measures real allocations against it.
pub fn parse_tree_bound(body: &[u8]) -> usize {
    const MAX_TRACKED_DEPTH: usize = 128;
    const ARRAY_SLOT_FACTOR: usize = 3;
    const MIN_ARRAY_CAPACITY: usize = 4;
    const MAP_NODE_BYTES: usize = 1_024;
    const MAP_ENTRY_BYTES: usize = 256;
    const STRING_ALLOCATION_BYTES: usize = 16;
    const SCRATCH_FACTOR: usize = 3;
    let value_bytes = std::mem::size_of::<serde_json::Value>();

    // Per tracked level: whether it is an object, and whether that object
    // already has an entry.
    let mut object_level = [false; MAX_TRACKED_DEPTH];
    let mut has_entry = [false; MAX_TRACKED_DEPTH];
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut current_string = 0usize;
    let mut current_token = 0usize;
    let mut longest = 0usize;
    let mut string_bytes = 0usize;
    let mut strings = 0usize;
    let mut arrays = 0usize;
    let mut array_slots = 0usize;
    let mut entries = 0usize;
    let mut nonempty_objects = 0usize;
    for &byte in body {
        if in_string {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                in_string = false;
                longest = longest.max(current_string);
                continue;
            }
            string_bytes += 1;
            current_string += 1;
            continue;
        }
        if !matches!(
            byte,
            b'"' | b'{' | b'[' | b'}' | b']' | b',' | b':' | b' ' | b'\t' | b'\r' | b'\n'
        ) {
            current_token += 1;
            continue;
        }
        longest = longest.max(current_token);
        current_token = 0;
        match byte {
            b'"' => {
                in_string = true;
                strings += 1;
                current_string = 0;
            }
            b'{' | b'[' => {
                if byte == b'[' {
                    arrays += 1;
                    array_slots += 1;
                }
                if depth < MAX_TRACKED_DEPTH {
                    object_level[depth] = byte == b'{';
                    has_entry[depth] = false;
                }
                depth += 1;
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' => array_slots += 1,
            b':' => {
                entries += 1;
                match depth.checked_sub(1) {
                    Some(level) if level < MAX_TRACKED_DEPTH => {
                        if object_level[level] && !has_entry[level] {
                            has_entry[level] = true;
                            nonempty_objects += 1;
                        }
                    }
                    _ => nonempty_objects += 1,
                }
            }
            _ => {}
        }
    }
    longest = longest.max(current_string).max(current_token);
    value_bytes
        .saturating_add(
            arrays
                .saturating_mul(MIN_ARRAY_CAPACITY)
                .saturating_mul(value_bytes),
        )
        .saturating_add(
            array_slots
                .saturating_mul(value_bytes)
                .saturating_mul(ARRAY_SLOT_FACTOR),
        )
        .saturating_add(nonempty_objects.saturating_mul(MAP_NODE_BYTES))
        .saturating_add(entries.saturating_mul(MAP_ENTRY_BYTES))
        .saturating_add(strings.saturating_mul(STRING_ALLOCATION_BYTES))
        .saturating_add(string_bytes)
        .saturating_add(longest.saturating_mul(SCRATCH_FACTOR))
}

/// One waiter in the bounded parse queue; leaving the queue (acquired, timed
/// out or dropped) decrements it.
struct QueuedParse<'a> {
    counter: &'a AtomicUsize,
}

impl<'a> QueuedParse<'a> {
    fn enter(counter: &'a AtomicUsize, bound: usize) -> Option<Self> {
        let previous = counter.fetch_add(1, Ordering::AcqRel);
        if previous >= bound {
            counter.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Self { counter })
    }
}

impl Drop for QueuedParse<'_> {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Everything one admitted request holds against the manifest: its stream,
/// its in-flight body slot while the body is being received, and its charged
/// bytes. Dropping it returns all of it.
pub struct IngressCharge {
    governor: Arc<IngressGovernor>,
    principal: String,
    essential: bool,
    stream: bool,
    body: bool,
    retained: usize,
}

impl std::fmt::Debug for IngressCharge {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("IngressCharge")
            .field("essential", &self.essential)
            .field("retained", &self.retained)
            .finish_non_exhaustive()
    }
}

impl IngressCharge {
    /// Bytes this request currently holds against the manifest.
    pub fn retained_bytes(&self) -> usize {
        self.retained
    }

    fn charge(&mut self, bytes: usize) -> Result<(), IngressRefusal> {
        self.governor
            .try_charge(&self.principal, self.essential, bytes)?;
        self.retained += bytes;
        Ok(())
    }

    /// Return `bytes` this request no longer holds.
    pub fn uncharge(&mut self, bytes: usize) {
        let bytes = bytes.min(self.retained);
        self.governor.release(&self.principal, false, false, bytes);
        self.retained -= bytes;
    }

    fn reserve_detached(&self, bytes: usize) -> Result<DetachedReservation, IngressRefusal> {
        self.governor
            .try_charge(&self.principal, self.essential, bytes)?;
        Ok(DetachedReservation {
            governor: Arc::clone(&self.governor),
            principal: self.principal.clone(),
            essential: self.essential,
            bytes,
        })
    }

    /// Reserve a tree the caller is about to build from an already-parsed
    /// one (the compatibility translation), released when the guard drops.
    pub fn reserve_tree(&self, bytes: usize) -> Result<TreeReservation, IngressRefusal> {
        self.reserve_detached(bytes).map(TreeReservation)
    }

    /// Move up to `bytes` of this charge into `reservation` (same principal,
    /// so the ledger total is unchanged). Returns the amount moved.
    fn transfer_to(&mut self, reservation: &mut DetachedReservation, bytes: usize) -> usize {
        let moved = bytes.min(self.retained);
        self.retained -= moved;
        reservation.bytes += moved;
        moved
    }

    /// Take `bytes` back from `reservation` (the inverse of `transfer_to`).
    fn take_back(&mut self, reservation: &mut DetachedReservation, bytes: usize) {
        let moved = bytes.min(reservation.bytes);
        reservation.bytes -= moved;
        self.retained += moved;
    }

    /// Serialize `value` into a buffer whose every capacity step is charged
    /// BEFORE it is allocated (the old buffer is counted while a reallocation
    /// holds both). On success the bytes stay charged to this request and the
    /// amount charged for them (their buffer's capacity) is returned with
    /// them; on a refusal nothing it charged remains.
    pub fn serialize_json(
        &mut self,
        value: &serde_json::Value,
    ) -> Result<(Bytes, usize), IngressRefusal> {
        let mut writer = ChargedWriter {
            charge: self,
            buffer: Vec::new(),
            charged: 0,
            refused: None,
        };
        let written = serde_json::to_writer(&mut writer, value);
        let ChargedWriter {
            charge,
            buffer,
            charged,
            refused,
        } = writer;
        match (written, refused) {
            // The conversion keeps the buffer's allocation (spare capacity
            // included), so the whole charged capacity stays charged.
            (Ok(()), None) => Ok((Bytes::from(buffer), charged)),
            (_, refusal) => {
                drop(buffer);
                charge.uncharge(charged);
                Err(refusal.unwrap_or(IngressRefusal::BytesSaturated))
            }
        }
    }

    /// Hand the charge to the response: it is released when the response
    /// body completes, fails or is dropped (client disconnect), i.e. when
    /// the request's buffers and the work streaming from them are gone.
    pub fn attach(self, response: Response) -> Response {
        let (parts, body) = response.into_parts();
        let charge = self;
        let stream = async_stream::stream! {
            let _charge = charge;
            let mut frames = body.into_data_stream();
            while let Some(frame) = frames.next().await {
                let failed = frame.is_err();
                yield frame;
                if failed {
                    break;
                }
            }
        };
        Response::from_parts(parts, Body::from_stream(stream))
    }
}

impl Drop for IngressCharge {
    fn drop(&mut self) {
        self.governor
            .release(&self.principal, self.stream, self.body, self.retained);
    }
}

/// `io::Write` over a `Vec` that charges each capacity increase first.
struct ChargedWriter<'a> {
    charge: &'a mut IngressCharge,
    buffer: Vec<u8>,
    /// Bytes currently charged for `buffer` (its requested capacity).
    charged: usize,
    refused: Option<IngressRefusal>,
}

impl std::io::Write for ChargedWriter<'_> {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let needed = self.buffer.len().saturating_add(data.len());
        if needed > self.buffer.capacity() {
            let grown = needed.max(self.charged.saturating_mul(2)).max(256);
            // The new buffer exists beside the old one while it is copied:
            // charge it in full first, release the old one after.
            if let Err(refusal) = self.charge.charge(grown) {
                self.refused = Some(refusal);
                return Err(std::io::Error::other("ingress byte budget"));
            }
            self.buffer.reserve_exact(grown - self.buffer.len());
            let previous = std::mem::replace(&mut self.charged, grown);
            self.charge.uncharge(previous);
        }
        self.buffer.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A byte reservation owned by work that may outlive the request (a parse on
/// the blocking pool). Released on drop.
struct DetachedReservation {
    governor: Arc<IngressGovernor>,
    principal: String,
    essential: bool,
    bytes: usize,
}

impl DetachedReservation {
    /// Reserve `bytes` more for the same principal, or refuse.
    fn grow(&mut self, bytes: usize) -> Result<(), IngressRefusal> {
        self.governor
            .try_charge(&self.principal, self.essential, bytes)?;
        self.bytes += bytes;
        Ok(())
    }
}

impl Drop for DetachedReservation {
    fn drop(&mut self) {
        self.governor
            .release(&self.principal, false, false, self.bytes);
    }
}

/// The parse-tree reservation of one parsed body. The holder keeps it
/// exactly as long as the tree it covers and drops it with the tree, so the
/// reservation never rides a long response stream after the tree is gone.
pub struct TreeReservation(DetachedReservation);

impl TreeReservation {
    /// Bytes reserved for the tree.
    pub fn bytes(&self) -> usize {
        self.0.bytes
    }
}

impl std::fmt::Debug for TreeReservation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TreeReservation")
            .field("bytes", &self.0.bytes)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn small() -> IngressManifest {
        IngressManifest {
            max_request_streams: 4,
            max_streams_per_principal: 3,
            max_inflight_bodies: 2,
            max_body_bytes: 1_000,
            max_retained_bytes: 10_000,
            max_retained_bytes_per_principal: 6_000,
            parse_expansion_factor: 2,
            inline_parse_max_bytes: 100,
            parse_workers: 1,
            parse_queue: 1,
            essential_reserve_streams: 1,
            essential_reserve_bytes: 1_000,
            ..IngressManifest::dev_profile()
        }
    }

    #[test]
    fn dev_profile_validates_and_refusal_table_matches_the_enum() {
        IngressManifest::dev_profile().validate().unwrap();
        small().validate().unwrap();
        let table: Vec<(u16, &str)> = IngressRefusal::ALL
            .iter()
            .map(|refusal| (refusal.status().as_u16(), refusal.code()))
            .collect();
        assert_eq!(table, REFUSALS.to_vec());
        assert!(REFUSALS.iter().all(|(status, _)| *status != 429));
    }

    #[test]
    fn validation_refuses_a_body_cap_the_byte_budget_cannot_hold() {
        let mut manifest = small();
        manifest.max_body_bytes = 5_000;
        manifest.inline_parse_max_bytes = 100;
        assert!(manifest.validate().is_err());
        let mut manifest = small();
        manifest.essential_reserve_streams = manifest.max_request_streams;
        assert!(manifest.validate().is_err());
        let mut manifest = small();
        manifest.parse_workers = 0;
        assert!(manifest.validate().is_err());
    }

    #[test]
    fn streams_respect_the_essential_reserve_and_the_principal_share() {
        let governor = Arc::new(IngressGovernor::new(small()));
        let a = governor.admit("p1", false).unwrap();
        let b = governor.admit("p1", false).unwrap();
        let c = governor.admit("p2", false).unwrap();
        // General limit = 4 - 1 reserve.
        assert_eq!(
            governor.admit("p2", false).unwrap_err(),
            IngressRefusal::StreamsSaturated
        );
        let essential = governor.admit("p2", true).unwrap();
        assert_eq!(governor.snapshot().streams, 4);
        drop(a);
        drop(b);
        drop(c);
        drop(essential);
        let snapshot = governor.snapshot();
        assert_eq!((snapshot.streams, snapshot.principals), (0, 0));
        let _one = governor.admit("p1", true).unwrap();
        let _two = governor.admit("p1", true).unwrap();
        let _three = governor.admit("p1", true).unwrap();
        assert_eq!(
            governor.admit("p1", true).unwrap_err(),
            IngressRefusal::PrincipalShare
        );
    }

    #[tokio::test]
    async fn chunked_bytes_are_charged_as_received_and_released_on_drop() {
        let governor = Arc::new(IngressGovernor::new(small()));
        let mut charge = governor.admit("p1", false).unwrap();
        let frames = futures_util::stream::iter(vec![
            Ok::<_, std::io::Error>(Bytes::from(vec![b'a'; 400])),
            Ok(Bytes::from(vec![b'b'; 400])),
        ]);
        let body = governor
            .read_body(&mut charge, Body::from_stream(frames), None)
            .await
            .unwrap();
        assert_eq!(body.len(), 800);
        assert_eq!(charge.retained_bytes(), 800);
        let snapshot = governor.snapshot();
        assert_eq!(snapshot.bodies, 0, "the body slot ends with the read");
        // The overlap of joining two frames was reserved while it existed.
        assert_eq!(snapshot.peak_retained_bytes, 1_600);
        drop(charge);
        assert_eq!(governor.snapshot().retained_bytes, 0);
    }

    #[tokio::test]
    async fn a_declared_length_over_the_cap_refuses_before_reading() {
        let governor = Arc::new(IngressGovernor::new(small()));
        let mut charge = governor.admit("p1", false).unwrap();
        let error = governor
            .read_body(&mut charge, Body::from("x"), Some(1_001))
            .await
            .unwrap_err();
        assert_eq!(
            error,
            IngressBodyError::Refused(IngressRefusal::BodyTooLarge)
        );
        assert_eq!(governor.snapshot().peak_retained_bytes, 0);
    }

    #[tokio::test]
    async fn parse_reserves_the_tree_until_the_tree_is_dropped_and_releases_it_for_non_json() {
        let governor = Arc::new(IngressGovernor::new(small()));
        let mut charge = governor.admit("p1", false).unwrap();
        let body = Bytes::from_static(br#"{"model":"m"}"#);
        let expected = parse_tree_bound(&body).max(body.len() * 2);
        let (parsed, tree) = governor.parse_json(&mut charge, &body).await.unwrap();
        assert!(parsed.is_some());
        let tree = tree.expect("a parsed tree carries its reservation");
        assert_eq!(tree.bytes(), expected);
        assert_eq!(charge.retained_bytes(), 0, "the tree is not the request's");
        assert_eq!(governor.snapshot().retained_bytes, expected);
        drop(parsed);
        drop(tree);
        assert_eq!(governor.snapshot().retained_bytes, 0);
        let junk = Bytes::from_static(b"not json");
        let (parsed, tree) = governor.parse_json(&mut charge, &junk).await.unwrap();
        assert!(parsed.is_none() && tree.is_none());
        assert_eq!(governor.snapshot().retained_bytes, 0);
    }

    /// The structural bound covers the shapes whose `Value` tree dwarfs the
    /// input (empty objects, one-entry objects, tiny arrays) and stays near
    /// the input for text-dominated bodies.
    #[test]
    fn the_parse_tree_bound_follows_structure_not_length() {
        let value = std::mem::size_of::<serde_json::Value>();
        let empties = format!("[{}]", vec!["{}"; 10_000].join(","));
        assert!(parse_tree_bound(empties.as_bytes()) >= 10_000 * value * 3);
        let singles = format!("[{}]", vec![r#"{"a":0}"#; 10_000].join(","));
        assert!(parse_tree_bound(singles.as_bytes()) >= 10_000 * (1_024 + 256));
        let nested = format!("[{}]", vec!["[0]"; 10_000].join(","));
        assert!(parse_tree_bound(nested.as_bytes()) >= 10_000 * value * (4 + 3));
        let text = format!(r#"{{"model":"m","input":"{}"}}"#, "x".repeat(1_000_000));
        let bound = parse_tree_bound(text.as_bytes());
        assert!(
            bound >= 4_000_000,
            "string bytes plus a doubling scratch buffer"
        );
        assert!(bound < 4 * text.len() + 4 * 1_024, "{bound}");
        // A long number token needs the scratch buffer too.
        let number = format!("[1.{}]", "1".repeat(100_000));
        assert!(parse_tree_bound(number.as_bytes()) >= 300_000);
        // A brace or colon inside a string is text, not structure.
        let quoted = format!(r#"{{"input":"{}"}}"#, "{:[,".repeat(10_000));
        assert!(parse_tree_bound(quoted.as_bytes()) < 5 * quoted.len());
        // Depth past the parser's recursion limit is still bounded.
        let deep = format!("{}0{}", "[".repeat(200), "]".repeat(200));
        assert!(parse_tree_bound(deep.as_bytes()) >= 200 * value * 3);
    }

    /// A body whose tree can never fit the byte budget is refused 413 before
    /// the parser runs, whatever its byte length; nothing stays charged.
    #[tokio::test]
    async fn a_tree_that_can_never_fit_is_refused_before_parsing() {
        let governor = Arc::new(IngressGovernor::new(small()));
        let mut charge = governor.admit("p1", false).unwrap();
        // 64 bytes of input, ~8 KiB of tree: past the 6,000-byte share.
        let body = Bytes::from(format!("[{}]", [r#"{"a":0}"#; 8].join(",")));
        assert!(body.len() <= small().max_body_bytes);
        let refused = governor.parse_json(&mut charge, &body).await.unwrap_err();
        assert_eq!(refused, IngressRefusal::ParseTooLarge);
        assert_eq!(refused.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!refused.retryable());
        assert_eq!(governor.snapshot().retained_bytes, 0);
        assert_eq!(governor.snapshot().peak_retained_bytes, 0);
    }

    /// Ingress never refuses a stream its pool would have parked: the stream
    /// bounds rise to the registered pools' outstanding bounds.
    #[test]
    fn registered_pools_raise_the_stream_bounds_to_their_own_outstanding_bounds() {
        let governor = Arc::new(IngressGovernor::new(small()));
        governor.register_pool("claude", 6);
        governor.register_pool("codex", 5);
        let effective = governor.effective_manifest();
        assert_eq!(
            effective.max_request_streams,
            11 + 1,
            "sum + essential reserve"
        );
        assert_eq!(
            effective.max_streams_per_principal,
            11 + 1,
            "one credential (the operator remote key) can feed both pools: the share rises to their sum + essential reserve"
        );
        let held: Vec<_> = (0..11)
            .map(|_| governor.admit("one-token", false).unwrap())
            .collect();
        // Past the pools' own outstanding bounds the general limit — never a
        // share below them — refuses; the reserve still admits an essential
        // request.
        assert_eq!(
            governor.admit("one-token", false).unwrap_err(),
            IngressRefusal::StreamsSaturated
        );
        let essential = governor.admit("one-token", true).unwrap();
        drop(essential);
        drop(held);
        // A share configured ABOVE the pools still binds a single principal
        // inside a larger general limit.
        let shared = Arc::new(IngressGovernor::new(IngressManifest {
            max_request_streams: 20,
            max_streams_per_principal: 12,
            ..small()
        }));
        shared.register_pool("codex", 5);
        assert_eq!(shared.effective_manifest().max_streams_per_principal, 12);
        let held: Vec<_> = (0..12)
            .map(|_| shared.admit("one-token", false).unwrap())
            .collect();
        assert_eq!(
            shared.admit("one-token", false).unwrap_err(),
            IngressRefusal::PrincipalShare
        );
        assert!(shared.admit("another-token", false).is_ok());
        drop(held);
        // A manifest already above the pools keeps its own bounds.
        let roomy = Arc::new(IngressGovernor::new(IngressManifest::dev_profile()));
        roomy.register_pool("codex", 3);
        assert_eq!(
            roomy.effective_manifest().max_request_streams,
            IngressManifest::dev_profile().max_request_streams
        );
    }

    /// Serialization charges each capacity step before allocating it, and a
    /// refusal leaves nothing charged.
    #[test]
    fn serialization_charges_capacity_before_allocating_it() {
        let governor = Arc::new(IngressGovernor::new(small()));
        let mut charge = governor.admit("p1", false).unwrap();
        let value = serde_json::json!({"text": "y".repeat(1_000)});
        let (bytes, charged) = charge.serialize_json(&value).unwrap();
        assert!(charged >= bytes.len());
        assert_eq!(charge.retained_bytes(), charged);
        assert!(governor.snapshot().peak_retained_bytes <= 3 * charged);
        drop(bytes);
        charge.uncharge(charged);
        let huge = serde_json::json!({"text": "z".repeat(20_000)});
        assert!(charge.serialize_json(&huge).is_err());
        assert_eq!(charge.retained_bytes(), 0);
        assert_eq!(governor.snapshot().retained_bytes, 0);
    }

    /// The published dev-profile record names exactly the code's defaults
    /// and refusal table, so the contract cannot drift from the source.
    #[test]
    fn the_published_dev_record_matches_the_code() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/donor/docs/contracts/lanes2/manifests/ingress.throttle.dev.json");
        let record: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let mut values = serde_json::to_value(IngressManifest::dev_profile()).unwrap();
        values.as_object_mut().unwrap().remove("profile");
        assert_eq!(record["values"], values);
        assert_eq!(record["profile"], DEV_PROFILE);
        let refusals: Vec<(u16, String, bool)> = record["refusals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["status"].as_u64().unwrap() as u16,
                    row["code"].as_str().unwrap().to_owned(),
                    row["retryable"].as_bool().unwrap(),
                )
            })
            .collect();
        let expected: Vec<(u16, String, bool)> = IngressRefusal::ALL
            .iter()
            .map(|refusal| {
                (
                    refusal.status().as_u16(),
                    refusal.code().to_owned(),
                    refusal.retryable(),
                )
            })
            .collect();
        assert_eq!(refusals, expected);
    }
}
