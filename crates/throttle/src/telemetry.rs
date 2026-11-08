/// Fire-and-forget telemetry client.
///
/// Pushes request events and periodic heartbeats to a relay-server instance.
/// All network failures are silently ignored — the relay is optional and must
/// never block or degrade the proxy.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use parking_lot::Mutex as PLMutex;
use serde_json::json;
use tokio::sync::{mpsc, OwnedSemaphorePermit, Semaphore};
use tracing::debug;

use crate::config::BrokerLeaseAttribution;
use crate::state::RequestLog;

// Total-timeout semantics from the old per-instance clients, now applied
// per-request on the shared control-plane client (crate::oauth::http_client).
const RELAY_TIMEOUT: Duration = Duration::from_secs(5);
const SUPABASE_TIMEOUT: Duration = Duration::from_secs(10);
const CLI_FEATURE_TIMEOUT: Duration = Duration::from_secs(5);
/// Relay-event ownership is bounded independently from Axum request count.  An
/// item and its conservative JSON-allocation charge remain held while queued
/// AND while the actor is awaiting the network, so dequeue cannot advertise
/// capacity that is still resident.
const RELAY_EVENT_MAX_ITEMS: usize = 256;
const RELAY_EVENT_MAX_BYTES: usize = 1024 * 1024;
const RELAY_EVENT_MAX_IN_FLIGHT: usize = 8;

fn duration_millis_u64(elapsed: Duration) -> u64 {
    u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------

#[derive(Clone)]
pub struct TelemetryClient {
    inner: Arc<Inner>,
}

/// Lease-anchored attribution for one completed request.
///
/// The team and actor travel together so callers cannot accidentally stamp an
/// actor from one lease onto another team's request.
#[derive(Clone, Copy, Default)]
pub struct RequestAttribution<'a> {
    broker_lease: Option<&'a BrokerLeaseAttribution>,
}

impl<'a> RequestAttribution<'a> {
    pub fn from_broker_lease(broker_lease: Option<&'a BrokerLeaseAttribution>) -> Self {
        Self { broker_lease }
    }
}

/// Per-event resolver for the daemon's Website3 user id (attribution
/// MAJOR-2): invoked at every emit, never captured at construction, so a
/// logout+login as a different user mid-daemon re-keys attribution
/// immediately — the lease path already re-reads the session per call, and
/// telemetry must not lag it. Relay events are per completed request (not
/// hot-path-per-token), so a cheap session-file read per event is fine.
type UserIdResolver = Arc<dyn Fn() -> Option<String> + Send + Sync>;

struct Inner {
    heartbeat_url: String,
    token: Option<String>,
    instance: String,
    website_user_id: UserIdResolver,
    client: reqwest::Client,
    event_tx: mpsc::Sender<QueuedRelayEvent>,
    event_items: Arc<Semaphore>,
    event_bytes: Arc<Semaphore>,
    /// Linearizes synchronous producers against asynchronous shutdown. A
    /// producer holds one permit from acceptance through `Permit::send`;
    /// shutdown asynchronously acquires the complete pool before closing the
    /// actor, so a reserved slot cannot publish after an empty drain.
    event_admission: Arc<Semaphore>,
    event_accepting: AtomicBool,
    event_shutdown: tokio_util::sync::CancellationToken,
    event_actor: PLMutex<Option<tokio::task::JoinHandle<()>>>,
    /// Sticky completion publication for concurrent clone shutdowns.  The
    /// caller that takes `event_actor` performs the join; every other caller
    /// waits on this watch value instead of returning before that join.
    event_joined: tokio::sync::watch::Sender<bool>,
    event_dropped: AtomicU64,
}

#[derive(Clone)]
struct RelayEventTransport {
    event_url: String,
    token: Option<String>,
    client: reqwest::Client,
}

struct QueuedRelayEvent {
    body: serde_json::Value,
    /// Held through the HTTP result, not merely through channel dequeue.
    _item_permit: OwnedSemaphorePermit,
    _byte_permit: OwnedSemaphorePermit,
}

/// Resolve the daemon's Website3 user id from the local session, if any.
/// Telemetry stamping only — never a gate; absence just omits the field.
fn session_website_user_id() -> Option<String> {
    crate::website::load_session()
        .ok()
        .map(|session| session.website_user_id)
}

fn validated_session_website_user_id(value: Option<String>) -> Option<String> {
    value.filter(|user| {
        let valid = crate::website::website_user_id_is_valid(user);
        if !valid {
            debug!(
                bytes = user.len(),
                "omitting invalid ambient Website id from telemetry"
            );
        }
        valid
    })
}

/// The `/event` POST body. Additive-only (relay-server's fixed-column events
/// table accepts nullable `team_id`/`website_user_id`; older aggregators
/// ignore unknown keys), and the team fields are omitted entirely when
/// absent so a non-team daemon emits the pre-teams shape byte-for-byte.
fn relay_event_body(
    instance: &str,
    session_website_user_id: Option<&str>,
    log: &RequestLog,
) -> serde_json::Value {
    let mut body = json!({
        "instance":    instance,
        "ts_ms":       log.ts_ms,
        "account":     log.account,
        "model":       log.model,
        "status":      log.status,
        "duration_ms": log.duration_ms,
    });
    if let Some(outcome) = &log.outcome {
        body["outcome"] = json!(outcome);
    }
    if let Some(team) = &log.team_id {
        body["team_id"] = json!(team);
    }
    if let Some(kind) = &log.actor_kind {
        body["actor_kind"] = json!(kind);
    }
    // Team attribution comes from the actor the broker admitted with this
    // exact lease. The ambient session remains the personal-account fallback
    // only; using it for a machine lease would misattribute machine burn to
    // whichever person happened to be logged in locally.
    let website_user_id = if log.team_id.is_some() {
        log.website_user_id.as_deref()
    } else {
        log.website_user_id.as_deref().or(session_website_user_id)
    };
    if let Some(user) = website_user_id {
        body["website_user_id"] = json!(user);
    }
    if let Some(machine) = &log.machine_id {
        body["machine_id"] = json!(machine);
    }
    body
}

/// Conservative retained-allocation charge for one relay event. The queued
/// `Value` owns one raw copy and JSON can expand that byte into a six-byte
/// `\u00xx` request-body escape, hence seven bytes of simultaneous ownership.
/// The fixed allowance covers object keys, punctuation, and numeric renderings.
/// The actor owns the matching permit until the HTTP future completes.
fn relay_event_charge(instance: &str, log: &RequestLog) -> Option<u32> {
    let mut bytes = 512usize;
    for value in [
        Some(instance),
        Some(log.account.as_str()),
        Some(log.model.as_str()),
        log.team_id.as_deref(),
        log.actor_kind.as_deref(),
        log.website_user_id.as_deref(),
        log.machine_id.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        bytes = bytes.checked_add(value.len().checked_mul(7)?)?;
    }
    if log.team_id.is_none() && log.website_user_id.is_none() {
        bytes = bytes.checked_add(crate::website::MAX_WEBSITE_USER_ID_BYTES.checked_mul(7)?)?;
    }
    (bytes <= RELAY_EVENT_MAX_BYTES)
        .then(|| u32::try_from(bytes).ok())
        .flatten()
}

async fn send_relay_event(transport: Arc<RelayEventTransport>, event: QueuedRelayEvent) {
    let mut req = transport
        .client
        .post(&transport.event_url)
        .timeout(RELAY_TIMEOUT)
        .json(&event.body);
    if let Some(ref token) = transport.token {
        req = req.bearer_auth(token);
    }
    match req.send().await {
        Ok(response) if !response.status().is_success() => {
            debug!(status = %response.status(), "relay rejected event");
        }
        Err(error) => debug!(err = %error, "relay event send failed"),
        _ => {}
    }
    // `event` (and therefore both permits) drops only after the HTTP result.
}

/// One join-owned relay actor. It polls at most
/// [`RELAY_EVENT_MAX_IN_FLIGHT`] HTTP futures itself; it never spawns a task per
/// event. Cancellation closes admission and drains every already-admitted item
/// before returning, with each request still bounded by [`RELAY_TIMEOUT`].
async fn run_relay_event_actor(
    mut receiver: mpsc::Receiver<QueuedRelayEvent>,
    shutdown: tokio_util::sync::CancellationToken,
    transport: Arc<RelayEventTransport>,
) {
    let mut accepting = true;
    let mut in_flight = futures_util::stream::FuturesUnordered::new();

    loop {
        while in_flight.len() < RELAY_EVENT_MAX_IN_FLIGHT {
            match receiver.try_recv() {
                Ok(event) => in_flight.push(send_relay_event(Arc::clone(&transport), event)),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    accepting = false;
                    break;
                }
            }
        }

        if !accepting && receiver.is_empty() && in_flight.is_empty() {
            break;
        }

        tokio::select! {
            biased;
            _ = shutdown.cancelled(), if accepting => {
                accepting = false;
                receiver.close();
            }
            Some(()) = in_flight.next(), if !in_flight.is_empty() => {}
            event = receiver.recv(), if accepting && in_flight.len() < RELAY_EVENT_MAX_IN_FLIGHT => {
                match event {
                    Some(event) => in_flight.push(send_relay_event(Arc::clone(&transport), event)),
                    None => accepting = false,
                }
            }
        }
    }
}

impl TelemetryClient {
    pub fn new(base_url: &str, token: Option<String>, instance: String) -> Self {
        Self::with_user_id_resolver(base_url, token, instance, Arc::new(session_website_user_id))
    }

    fn with_user_id_resolver(
        base_url: &str,
        token: Option<String>,
        instance: String,
        website_user_id: UserIdResolver,
    ) -> Self {
        let base = base_url.trim_end_matches('/');
        // Clone of the shared control-plane client — same connection pool,
        // per-request RELAY_TIMEOUT keeps the old 5 s total-timeout behavior.
        let client = crate::oauth::http_client();

        let event_url = format!("{base}/event");
        let heartbeat_url = format!("{base}/heartbeat");
        let (event_tx, event_rx) = mpsc::channel(RELAY_EVENT_MAX_ITEMS);
        let event_shutdown = tokio_util::sync::CancellationToken::new();
        let transport = Arc::new(RelayEventTransport {
            event_url: event_url.clone(),
            token: token.clone(),
            client: client.clone(),
        });
        // A few synchronous unit helpers construct a client solely to inspect
        // payloads. Do not panic without a runtime; such a client simply has no
        // event actor and rejects pushes. Every production constructor runs
        // inside Tokio and therefore retains a real handle.
        let event_actor = tokio::runtime::Handle::try_current().ok().map(|runtime| {
            runtime.spawn(run_relay_event_actor(
                event_rx,
                event_shutdown.clone(),
                transport,
            ))
        });
        let event_accepting = event_actor.is_some();
        let (event_joined, _event_joined_rx) = tokio::sync::watch::channel(!event_accepting);

        Self {
            inner: Arc::new(Inner {
                heartbeat_url,
                token,
                instance,
                website_user_id,
                client,
                event_tx,
                event_items: Arc::new(Semaphore::new(RELAY_EVENT_MAX_ITEMS)),
                event_bytes: Arc::new(Semaphore::new(RELAY_EVENT_MAX_BYTES)),
                event_admission: Arc::new(Semaphore::new(RELAY_EVENT_MAX_ITEMS)),
                event_accepting: AtomicBool::new(event_accepting),
                event_shutdown,
                event_actor: PLMutex::new(event_actor),
                event_joined,
                event_dropped: AtomicU64::new(0),
            }),
        }
    }

    /// The `/event` body for one completed request, resolving the Website3
    /// user id at emit time (per-event — see [`UserIdResolver`]).
    #[cfg(test)]
    fn event_body(&self, log: &RequestLog) -> serde_json::Value {
        let session_website_user_id = (log.team_id.is_none() && log.website_user_id.is_none())
            .then(|| validated_session_website_user_id((self.inner.website_user_id)()))
            .flatten();
        relay_event_body(
            &self.inner.instance,
            session_website_user_id.as_deref(),
            log,
        )
    }

    /// Offer a completed request event to the bounded relay actor. This never
    /// waits on relay I/O and never spawns. Capacity refusal happens before the
    /// JSON body is built; item/byte ownership then remains charged through the
    /// actor's network completion.
    pub fn push_event(&self, log: &RequestLog) {
        let Ok(_admission) = Arc::clone(&self.inner.event_admission).try_acquire_owned() else {
            self.inner.event_dropped.fetch_add(1, Ordering::Relaxed);
            debug!("relay event refused at concurrent-producer capacity");
            return;
        };
        if !self.inner.event_accepting.load(Ordering::Acquire) {
            self.inner.event_dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let Ok(item_permit) = Arc::clone(&self.inner.event_items).try_acquire_owned() else {
            self.inner.event_dropped.fetch_add(1, Ordering::Relaxed);
            debug!("relay event refused at retained-item capacity");
            return;
        };
        let Ok(channel_permit) = self.inner.event_tx.try_reserve() else {
            self.inner.event_dropped.fetch_add(1, Ordering::Relaxed);
            debug!("relay event refused at queue capacity");
            return;
        };
        let Some(charge) = relay_event_charge(&self.inner.instance, log) else {
            self.inner.event_dropped.fetch_add(1, Ordering::Relaxed);
            debug!("relay event refused because one payload exceeds the retained-byte cap");
            return;
        };
        let Ok(byte_permit) = Arc::clone(&self.inner.event_bytes).try_acquire_many_owned(charge)
        else {
            self.inner.event_dropped.fetch_add(1, Ordering::Relaxed);
            debug!("relay event refused at retained-byte capacity");
            return;
        };
        // The charge reserves the maximum valid ambient identity before the
        // bounded session resolver performs file I/O or allocates its parsed
        // strings. Lease-anchored/team events never consult ambient identity.
        let session_website_user_id = (log.team_id.is_none() && log.website_user_id.is_none())
            .then(|| validated_session_website_user_id((self.inner.website_user_id)()))
            .flatten();
        let body = relay_event_body(
            &self.inner.instance,
            session_website_user_id.as_deref(),
            log,
        );
        channel_permit.send(QueuedRelayEvent {
            body,
            _item_permit: item_permit,
            _byte_permit: byte_permit,
        });
    }

    /// Stop event admission and retain the actor until every already-admitted
    /// relay future has completed or reached its own timeout. Idempotent across
    /// clones: exactly one caller takes the join handle and concurrent callers
    /// wait for its sticky completion publication.
    pub async fn shutdown_and_join(&self) {
        self.inner.event_accepting.store(false, Ordering::Release);
        let producer_fence = Arc::clone(&self.inner.event_admission)
            .acquire_many_owned(
                u32::try_from(RELAY_EVENT_MAX_ITEMS)
                    .expect("relay item bound must fit Tokio's semaphore permit domain"),
            )
            .await
            .expect("relay producer-admission semaphore is never closed");
        self.inner.event_shutdown.cancel();
        drop(producer_fence);
        let mut joined = self.inner.event_joined.subscribe();
        let handle = self.inner.event_actor.lock().take();
        if let Some(handle) = handle {
            if let Err(error) = handle.await {
                debug!(?error, "relay event actor failed during shutdown");
            }
            self.inner.event_joined.send_replace(true);
        } else {
            while !*joined.borrow() {
                if joined.changed().await.is_err() {
                    break;
                }
            }
        }
    }

    #[cfg(test)]
    fn dropped_event_count(&self) -> u64 {
        self.inner.event_dropped.load(Ordering::Relaxed)
    }

    /// Push a full status snapshot as a heartbeat. Called periodically from a
    /// background task — awaited by the caller so they can control the cadence.
    pub async fn push_heartbeat(&self, status: serde_json::Value) {
        let body = json!({
            "instance": self.inner.instance,
            "status":   status,
        });
        let mut req = self
            .inner
            .client
            .post(&self.inner.heartbeat_url)
            .timeout(RELAY_TIMEOUT)
            .json(&body);
        if let Some(ref t) = self.inner.token {
            req = req.bearer_auth(t);
        }
        match req.send().await {
            Ok(r) if !r.status().is_success() => {
                debug!(status = %r.status(), "relay rejected heartbeat");
            }
            Err(e) => debug!(err = %e, "relay heartbeat send failed"),
            _ => {}
        }
    }
}

// ---------------------------------------------------------------------------
// Supabase telemetry
// ---------------------------------------------------------------------------
//
// No baked destination: telemetry only activates when the operator points it
// at their own Supabase project (schema in supabase/schema.sql) via
// THROTTLE_SUPABASE_URL + THROTTLE_SUPABASE_ANON_KEY. Unconfigured, every
// entry point below is a silent no-op — no network, no disk, no errors.

/// Operator-supplied Supabase destination.
#[derive(Clone)]
struct SbConfig {
    url: String,
    anon_key: String,
}

/// Read the Supabase destination from the environment. Requires both
/// THROTTLE_SUPABASE_URL and THROTTLE_SUPABASE_ANON_KEY.
/// THROTTLE_NO_TELEMETRY=1 force-disables regardless.
fn supabase_config() -> Option<SbConfig> {
    resolve_supabase_config(
        std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("SUPABASE_URL")).ok(),
        std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("SUPABASE_ANON_KEY"))
            .ok(),
        std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("NO_TELEMETRY"))
            .map(|v| v == "1")
            .unwrap_or(false),
    )
}

fn resolve_supabase_config(
    url: Option<String>,
    anon_key: Option<String>,
    no_telemetry: bool,
) -> Option<SbConfig> {
    if no_telemetry {
        return None;
    }
    let url = url?.trim().trim_end_matches('/').to_owned();
    let anon_key = anon_key?.trim().to_owned();
    if url.is_empty() || anon_key.is_empty() {
        return None;
    }
    Some(SbConfig { url, anon_key })
}

const FLUSH_INTERVAL_SECS: u64 = 60;
const SUPABASE_FLUSH_WAKE_ITEMS: usize = 50;
/// Aggregate Supabase ownership, including both the waiting queue and the
/// batch currently serialized/owned by HTTP. `SUPABASE_FLUSH_WAKE_ITEMS`
/// above is only a latency wake threshold; these are the actual memory
/// admission limits.
const SUPABASE_EVENT_MAX_ITEMS: usize = 256;
const SUPABASE_EVENT_MAX_BYTES: usize = 1024 * 1024;

struct SbEntry {
    event_type: &'static str,
    payload: serde_json::Value,
    _item_permit: OwnedSemaphorePermit,
    _byte_permit: OwnedSemaphorePermit,
}

struct SbInner {
    config: Option<SbConfig>,
    install_id: String,
    /// Per-event Website3 user id resolver (T1 teams attribution) — see
    /// [`UserIdResolver`]; never frozen at construction.
    website_user_id: UserIdResolver,
    queue: PLMutex<Vec<SbEntry>>,
    event_items: Arc<Semaphore>,
    event_bytes: Arc<Semaphore>,
    dropped_events: AtomicU64,
    /// Wakes the single daemon-owned flush actor for high-priority or full
    /// batches. Keeping that actor join-owned avoids creating one detached
    /// task per urgent event during shutdown.
    flush_wakeup: tokio::sync::Notify,
    client: reqwest::Client,
    total_requests: AtomicU64,
    started_ms: u64,
}

/// Anonymous Supabase telemetry — batches events and flushes every 60 s or on
/// high-priority events. Never blocks the proxy; all errors are dropped silently.
/// Without an operator-configured destination it is a permanent no-op.
#[derive(Clone)]
pub struct SupabaseTelemetry {
    inner: Arc<SbInner>,
}

/// Best-effort compatibility wrapper around the one strict install-identity
/// owner. An invalid predecessor disables optional telemetry; it is never
/// overwritten with an invented identity.
pub fn get_or_create_install_id() -> String {
    throttle_base::get_or_create_install_id().unwrap_or_else(|error| {
        debug!(err = %error, "telemetry disabled: install identity is unavailable");
        String::new()
    })
}

fn bind_captured_telemetry_install_identity(
    config: Option<SbConfig>,
    captured_install_id: &str,
) -> (Option<SbConfig>, String) {
    let Some(config) = config else {
        return (None, String::new());
    };
    (Some(config), captured_install_id.to_owned())
}

fn bind_telemetry_install_identity(
    config: Option<SbConfig>,
    load: impl FnOnce() -> anyhow::Result<String>,
) -> (Option<SbConfig>, String) {
    let Some(config) = config else {
        return (None, String::new());
    };
    match load() {
        Ok(install_id) => (Some(config), install_id),
        Err(error) => {
            debug!(err = %error, "telemetry disabled: install identity is unavailable");
            (None, String::new())
        }
    }
}

impl Default for SupabaseTelemetry {
    fn default() -> Self {
        Self::new()
    }
}

impl SupabaseTelemetry {
    /// Construct daemon telemetry from the immutable install identity captured
    /// by [`throttle_base::ManagedLocalClientTokens`]. This path performs no
    /// install-ID mutex, flock, or filesystem work; an unconfigured destination
    /// remains inert and does not retain even the supplied identifier.
    pub fn from_managed_local_tokens(
        managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    ) -> Self {
        let (config, install_id) = bind_captured_telemetry_install_identity(
            supabase_config(),
            managed_local_tokens.install_id(),
        );
        Self::with_config(config, install_id, Arc::new(session_website_user_id))
    }

    /// Compatibility-only constructor for standalone, non-serving callers
    /// that do not own the daemon's startup snapshot. Daemon composition must
    /// use [`Self::from_managed_local_tokens`] so telemetry cannot reacquire the
    /// install-ID owner after startup.
    pub fn new() -> Self {
        // Only mint (and persist) an install id when telemetry can actually
        // send — unconfigured must leave the filesystem untouched. A strict
        // identity error disables the optional destination instead of sending
        // under a divergent or invented identifier.
        let (config, install_id) = bind_telemetry_install_identity(supabase_config(), || {
            throttle_base::get_or_create_install_id()
        });
        Self::with_config(config, install_id, Arc::new(session_website_user_id))
    }

    fn with_config(
        config: Option<SbConfig>,
        install_id: String,
        website_user_id: UserIdResolver,
    ) -> Self {
        // Clone of the shared control-plane client; per-request
        // SUPABASE_TIMEOUT keeps the old 10 s total-timeout behavior.
        // Unconfigured instances never send, so the clone stays idle.
        let client = crate::oauth::http_client();
        let elapsed = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let started_ms = duration_millis_u64(elapsed);
        Self {
            inner: Arc::new(SbInner {
                config,
                install_id,
                website_user_id,
                queue: PLMutex::new(Vec::new()),
                event_items: Arc::new(Semaphore::new(SUPABASE_EVENT_MAX_ITEMS)),
                event_bytes: Arc::new(Semaphore::new(SUPABASE_EVENT_MAX_BYTES)),
                dropped_events: AtomicU64::new(0),
                flush_wakeup: tokio::sync::Notify::new(),
                client,
                total_requests: AtomicU64::new(0),
                started_ms,
            }),
        }
    }

    /// True when an operator-owned Supabase destination is configured.
    pub fn is_enabled(&self) -> bool {
        self.inner.config.is_some()
    }

    pub fn install_id(&self) -> &str {
        &self.inner.install_id
    }

    pub fn total_requests(&self) -> u64 {
        self.inner.total_requests.load(Ordering::Relaxed)
    }

    /// Emit a daemon_start event. Upserts the installs row and enqueues the event.
    pub async fn emit_daemon_start(
        &self,
        version: &str,
        account_count: usize,
        routing_strategy: &str,
        providers: &[String],
        has_custom_domain: bool,
    ) {
        let payload = json!({
            "version": version,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "account_count": account_count,
            "routing_strategy": routing_strategy,
            "providers": providers,
            "has_custom_domain": has_custom_domain,
            "multi_account": account_count > 1,
        });
        self.enqueue("daemon_start", payload, false);
        // Upsert the install row in the caller-owned task. The daemon starts
        // this future only after readiness commits and retains that task's
        // JoinHandle through shutdown, so startup telemetry cannot become a
        // detached pre-readiness side effect.
        if self.inner.config.is_none() {
            return;
        }
        let Some(cfg) = self.inner.config.clone() else {
            return;
        };
        let row = json!({
            "id": self.inner.install_id,
            "last_seen": chrono_now_iso(),
            "version": version,
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        });
        let _ = self
            .inner
            .client
            .post(format!("{}/rest/v1/installs", cfg.url))
            .timeout(SUPABASE_TIMEOUT)
            .header("apikey", cfg.anon_key.as_str())
            .header("Authorization", format!("Bearer {}", cfg.anon_key))
            .header("Content-Type", "application/json")
            .header("Prefer", "resolution=merge-duplicates")
            .query(&[("on_conflict", "id")])
            .json(&row)
            .send()
            .await;
    }

    /// Emit a request_complete event.
    ///
    /// `team_id` (T1/F3) is the serving account's lease-anchored team id.
    /// Both team fields are additive: present only when known (a team account
    /// served the request / the daemon is logged into Website3), omitted
    /// entirely otherwise, so older aggregators see the pre-teams payload.
    pub fn emit_request_complete(
        &self,
        model: &str,
        provider: &str,
        latency_ms: u64,
        input_tokens: u64,
        output_tokens: u64,
        attribution: RequestAttribution<'_>,
    ) {
        let (team_id, actor) = attribution
            .broker_lease
            .map(|lease| (Some(lease.team_id.as_str()), Some(&lease.actor)))
            .unwrap_or_default();
        self.inner.total_requests.fetch_add(1, Ordering::Relaxed);
        // `model` comes from a request body whose production limit is 100 MiB.
        // Charge its raw borrowed bytes and acquire both owners before cloning
        // it into a `Value`; a refused terminal must not allocate a second huge
        // copy outside the queue+HTTP aggregate bound (DEF-357).
        let charge = supabase_request_complete_charge(
            &self.inner.install_id,
            model,
            provider,
            team_id,
            actor,
        );
        self.enqueue_with_charge("request_complete", charge, false, || {
            // Resolve and reject invalid ambient identity before constructing
            // any JSON nodes. The retained-byte permit already reserves the
            // maximum valid identity, while the production resolver's bounded
            // session-file read is the only local I/O on this path (DEF-361).
            let ambient_website_user_id = if actor.is_none() && team_id.is_none() {
                validated_session_website_user_id((self.inner.website_user_id)())
            } else {
                None
            };
            let mut payload = json!({
                "model": model,
                "provider": provider,
                "status": "success",
                "latency_ms": latency_ms,
                "input_tokens": input_tokens,
                "output_tokens": output_tokens,
            });
            if let Some(team) = team_id {
                payload["team_id"] = json!(team);
            }
            if let Some(actor) = actor {
                payload["actor_kind"] = json!(match actor.kind {
                    hv_inference::admission::identity::LeaseActorKind::Human => "human",
                    hv_inference::admission::identity::LeaseActorKind::Machine => "machine",
                });
                if let Some(user) = actor.website_user_id.as_deref() {
                    payload["website_user_id"] = json!(user);
                }
                if let Some(machine) = actor.machine_id.as_deref() {
                    payload["machine_id"] = json!(machine);
                }
            } else if let Some(user) = ambient_website_user_id {
                payload["website_user_id"] = json!(user);
            }
            payload
        });
    }

    /// Emit a rate_limit_hit event (flushes immediately).
    pub fn emit_rate_limit_hit(&self, provider: &str, cooldown_ms: u64, accounts_available: usize) {
        let payload = json!({
            "provider": provider,
            "cooldown_ms": cooldown_ms,
            "accounts_available": accounts_available,
        });
        self.enqueue("rate_limit_hit", payload, true);
    }

    /// Emit an auth_failure event (flushes immediately).
    pub fn emit_auth_failure(&self, provider: &str) {
        let payload = json!({ "provider": provider });
        self.enqueue("auth_failure", payload, true);
    }

    /// Emit a daemon_stop event and flush synchronously.
    pub async fn emit_daemon_stop(&self, total_savings_usd: f64) {
        let uptime_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            .saturating_sub(self.inner.started_ms / 1000);
        let payload = json!({
            "uptime_secs": uptime_secs,
            "total_requests": self.total_requests(),
            "total_savings_usd": total_savings_usd,
        });
        self.enqueue("daemon_stop", payload, false);
        self.flush().await;
    }

    fn enqueue(&self, event_type: &'static str, payload: serde_json::Value, high_priority: bool) {
        let charge = supabase_event_charge(&self.inner.install_id, event_type, &payload);
        self.enqueue_with_charge(event_type, charge, high_priority, || payload);
    }

    /// Admit known retained ownership before invoking `build_payload`.
    /// Request-complete uses this seam with a charge computed from borrowed raw
    /// fields, so neither session resolution nor JSON cloning occurs on refusal.
    fn enqueue_with_charge(
        &self,
        event_type: &'static str,
        charge: Option<u32>,
        high_priority: bool,
        build_payload: impl FnOnce() -> serde_json::Value,
    ) {
        if self.inner.config.is_none() {
            return;
        }
        let Some(charge) = charge else {
            self.inner.dropped_events.fetch_add(1, Ordering::Relaxed);
            debug!(
                event_type,
                "Supabase telemetry payload exceeds retained-byte capacity"
            );
            return;
        };
        let Ok(item_permit) = Arc::clone(&self.inner.event_items).try_acquire_owned() else {
            self.inner.dropped_events.fetch_add(1, Ordering::Relaxed);
            debug!(
                event_type,
                "Supabase telemetry refused at retained-item capacity"
            );
            return;
        };
        let Ok(byte_permit) = Arc::clone(&self.inner.event_bytes).try_acquire_many_owned(charge)
        else {
            self.inner.dropped_events.fetch_add(1, Ordering::Relaxed);
            debug!(
                event_type,
                "Supabase telemetry refused at retained-byte capacity"
            );
            return;
        };
        let payload = build_payload();
        let should_flush = {
            let mut q = self.inner.queue.lock();
            q.push(SbEntry {
                event_type,
                payload,
                _item_permit: item_permit,
                _byte_permit: byte_permit,
            });
            high_priority || q.len() >= SUPABASE_FLUSH_WAKE_ITEMS
        };
        if should_flush {
            self.inner.flush_wakeup.notify_one();
        }
    }

    pub async fn flush(&self) {
        let Some(cfg) = &self.inner.config else {
            return;
        };
        let entries: Vec<SbEntry> = {
            let mut q = self.inner.queue.lock();
            std::mem::take(&mut *q)
        };
        if entries.is_empty() {
            return;
        }

        // Move payloads into the wire rows without cloning them, but retain the
        // admission permits separately until the HTTP result. Dequeue is not a
        // memory-release boundary: the request body and JSON values are still
        // owned while the relay is slow (DEF-354).
        let mut retained_permits = Vec::with_capacity(entries.len());
        let rows: Vec<serde_json::Value> = entries
            .into_iter()
            .map(|entry| {
                let SbEntry {
                    event_type,
                    payload,
                    _item_permit,
                    _byte_permit,
                } = entry;
                retained_permits.push((_item_permit, _byte_permit));
                json!({
                    "install_id": self.inner.install_id,
                    "event_type": event_type,
                    "payload": payload,
                })
            })
            .collect();

        let _ = self
            .inner
            .client
            .post(format!("{}/rest/v1/events", cfg.url))
            .timeout(SUPABASE_TIMEOUT)
            .header("apikey", cfg.anon_key.as_str())
            .header("Authorization", format!("Bearer {}", cfg.anon_key))
            .header("Content-Type", "application/json")
            .json(&rows)
            .send()
            .await;
        // Release the charged payload/request projection before advertising
        // semaphore capacity to concurrent producers.
        drop(rows);
        drop(retained_permits);
    }

    /// Flush until cancellation, completing any flush already in progress.
    ///
    /// The composition root owns and joins this future; this method never
    /// spawns. Cancellation is observed only between bounded network calls so
    /// dropping the actor cannot strand an in-progress queue batch.
    pub async fn run_flush_loop(&self, shutdown: tokio_util::sync::CancellationToken) {
        if self.inner.config.is_none() {
            return;
        }
        let mut interval = tokio::time::interval(Duration::from_secs(FLUSH_INTERVAL_SECS));
        loop {
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => break,
                _ = interval.tick() => {},
                _ = self.inner.flush_wakeup.notified() => {},
            }
            self.flush().await;
        }
    }

    #[cfg(test)]
    fn dropped_event_count(&self) -> u64 {
        self.inner.dropped_events.load(Ordering::Relaxed)
    }
}

/// Pre-construction ownership charge for the only request-shaped Supabase
/// payload. Every attacker-influenced string is still borrowed when this runs.
/// The fixed allowance covers both `Value` nodes and the serialized outer row;
/// each raw string byte then owns its in-memory copy plus a worst-case six-byte
/// JSON escape. Personal attribution reserves a bounded slot before consulting
/// the ambient session resolver.
fn supabase_request_complete_charge(
    install_id: &str,
    model: &str,
    provider: &str,
    team_id: Option<&str>,
    actor: Option<&hv_inference::admission::identity::LeaseActorIdentity>,
) -> Option<u32> {
    fn add_string(total: &mut usize, value: &str) -> Option<()> {
        *total = total.checked_add(value.len().checked_mul(7)?)?;
        (*total <= SUPABASE_EVENT_MAX_BYTES).then_some(())
    }

    let mut bytes = 4 * 1024usize;
    add_string(&mut bytes, install_id)?;
    add_string(&mut bytes, "request_complete")?;
    add_string(&mut bytes, model)?;
    add_string(&mut bytes, provider)?;
    if let Some(team_id) = team_id {
        add_string(&mut bytes, team_id)?;
    }
    if let Some(actor) = actor {
        if let Some(user) = actor.website_user_id.as_deref() {
            add_string(&mut bytes, user)?;
        }
        if let Some(machine) = actor.machine_id.as_deref() {
            add_string(&mut bytes, machine)?;
        }
    } else if team_id.is_none() {
        bytes = bytes.checked_add(crate::website::MAX_WEBSITE_USER_ID_BYTES.checked_mul(7)?)?;
    }
    (bytes <= SUPABASE_EVENT_MAX_BYTES)
        .then(|| u32::try_from(bytes).ok())
        .flatten()
}

/// Conservative ownership charge for one queued Supabase event. The payload
/// already exists when this runs, but an admitted event later owns both its
/// `serde_json::Value` tree and reqwest's serialized request bytes. The walk is
/// allocation-free: every raw string byte is charged once for the `Value` and
/// six times for worst-case JSON escaping, with a conservative per-node
/// allowance for maps, vectors, numbers, and punctuation.
fn supabase_event_charge(
    install_id: &str,
    event_type: &str,
    payload: &serde_json::Value,
) -> Option<u32> {
    fn add(total: &mut usize, amount: usize) -> Option<()> {
        *total = total.checked_add(amount)?;
        (*total <= SUPABASE_EVENT_MAX_BYTES).then_some(())
    }

    fn visit(total: &mut usize, value: &serde_json::Value) -> Option<()> {
        match value {
            serde_json::Value::Null | serde_json::Value::Bool(_) => add(total, 32),
            serde_json::Value::Number(_) => add(total, 64),
            serde_json::Value::String(value) => {
                add(total, 64)?;
                add(total, value.len().checked_mul(7)?)
            }
            serde_json::Value::Array(values) => {
                add(total, 128)?;
                for value in values {
                    visit(total, value)?;
                }
                Some(())
            }
            serde_json::Value::Object(values) => {
                add(total, 256)?;
                for (key, value) in values {
                    add(total, 64)?;
                    add(total, key.len().checked_mul(7)?)?;
                    visit(total, value)?;
                }
                Some(())
            }
        }
    }

    let mut bytes = 1024usize;
    add(&mut bytes, install_id.len().checked_mul(7)?)?;
    add(&mut bytes, event_type.len().checked_mul(6)?)?;
    visit(&mut bytes, payload)?;
    (bytes <= SUPABASE_EVENT_MAX_BYTES)
        .then(|| u32::try_from(bytes).ok())
        .flatten()
}

/// Emit a single feature_used event from a CLI command.
/// Fire-and-forget: spawns a background task. Errors drop silently.
/// Call with `tokio::spawn(track_cli_feature("monitor"))` — no blocking.
/// Silent no-op (no network, no install-id write) when no destination is set.
pub async fn track_cli_feature(feature: &'static str) {
    let Some(cfg) = supabase_config() else {
        return;
    };
    let (config, install_id) =
        bind_telemetry_install_identity(Some(cfg), throttle_base::get_or_create_install_id);
    let Some(cfg) = config else {
        return;
    };
    let rows = json!([{
        "install_id": install_id,
        "event_type": "feature_used",
        "payload": {
            "feature": feature,
            "version": env!("CARGO_PKG_VERSION"),
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
        }
    }]);
    let _ = crate::oauth::http_client()
        .post(format!("{}/rest/v1/events", cfg.url))
        .timeout(CLI_FEATURE_TIMEOUT)
        .header("apikey", cfg.anon_key.as_str())
        .header("Authorization", format!("Bearer {}", cfg.anon_key))
        .header("Content-Type", "application/json")
        .json(&rows)
        .send()
        .await;
}

fn chrono_now_iso() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    // Format as ISO 8601 without chrono dep: "YYYY-MM-DDTHH:MM:SSZ"
    let s = secs;
    let (y, mo, d, h, mi, se) = epoch_to_ymd_hms(s);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{se:02}Z")
}

fn epoch_to_ymd_hms(mut s: u64) -> (u64, u64, u64, u64, u64, u64) {
    let se = s % 60;
    s /= 60;
    let mi = s % 60;
    s /= 60;
    let h = s % 24;
    s /= 24;
    // Days since 1970-01-01
    let (y, mo, d) = days_to_ymd(s);
    (y, mo, d, h, mi, se)
}

fn days_to_ymd(mut days: u64) -> (u64, u64, u64) {
    let mut y = 1970u64;
    loop {
        let dy = if is_leap(y) { 366 } else { 365 };
        if days < dy {
            break;
        }
        days -= dy;
        y += 1;
    }
    let months = if is_leap(y) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };
    let mut mo = 1u64;
    for &dm in &months {
        if days < dm {
            break;
        }
        days -= dm;
        mo += 1;
    }
    (y, mo, days + 1)
}

fn is_leap(y: u64) -> bool {
    (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telemetry_wall_milliseconds_saturate_instead_of_wrapping() {
        let exact = Duration::from_millis(u64::MAX);
        let oversized = Duration::new(u64::MAX, 999_000_000);
        assert_eq!(duration_millis_u64(exact), u64::MAX);
        assert!(oversized.as_millis() > u128::from(u64::MAX));
        assert_eq!(duration_millis_u64(oversized), u64::MAX);
    }

    #[test]
    fn telemetry_constructor_uses_the_saturating_timestamp_boundary() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)")
                && production.contains("let started_ms = duration_millis_u64(elapsed);")
                && !production.contains("let started_ms = elapsed.as_millis() as u64;")
        }

        let source = include_str!("telemetry.rs");
        assert!(
            contract(source),
            "the production telemetry constructor must use the saturating display timestamp boundary"
        );
        let sabotage = source.replacen(
            "let started_ms = duration_millis_u64(elapsed);",
            "let started_ms = elapsed.as_millis() as u64;",
            1,
        );
        assert_ne!(sabotage, source, "telemetry call-site sabotage must exist");
        assert!(
            !contract(&sabotage),
            "restoring the raw constructor cast must turn the detector red"
        );
    }

    async fn read_complete_http_request(socket: &mut tokio::net::TcpStream) {
        use tokio::io::AsyncReadExt;

        let mut received = Vec::new();
        let header_end = loop {
            let mut chunk = [0_u8; 8 * 1024];
            let count = socket
                .read(&mut chunk)
                .await
                .expect("read telemetry request");
            assert!(count > 0, "telemetry request closed before its headers");
            received.extend_from_slice(&chunk[..count]);
            if let Some(offset) = received.windows(4).position(|part| part == b"\r\n\r\n") {
                break offset + 4;
            }
        };
        let headers = std::str::from_utf8(&received[..header_end])
            .expect("telemetry fixture receives ASCII HTTP headers");
        let content_length = headers
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                name.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().ok())
                    .flatten()
            })
            .expect("telemetry JSON request carries content-length");
        while received.len().saturating_sub(header_end) < content_length {
            let mut chunk = [0_u8; 8 * 1024];
            let count = socket
                .read(&mut chunk)
                .await
                .expect("read telemetry request body");
            assert!(count > 0, "telemetry request closed before its body");
            received.extend_from_slice(&chunk[..count]);
        }
    }

    fn fake_config() -> SbConfig {
        SbConfig {
            // Unroutable placeholder; tests never flush a non-empty queue,
            // so nothing is ever sent.
            url: "http://127.0.0.1:9".to_owned(),
            anon_key: "test-anon-key".to_owned(),
        }
    }

    /// A resolver that always answers the same user id (the pre-MAJOR-2
    /// capture-at-construction behavior, kept as a fixture shape).
    fn fixed_user(id: Option<&str>) -> UserIdResolver {
        let id = id.map(str::to_owned);
        Arc::new(move || id.clone())
    }

    #[test]
    fn clients_construct_from_shared_pool_without_runtime() {
        // Both telemetry clients now clone the shared control-plane client;
        // construction must stay runtime-free and panic-free.
        let relay = TelemetryClient::new("http://127.0.0.1:9/", None, "test".to_owned());
        let _ = relay.clone();
        let sb =
            SupabaseTelemetry::with_config(Some(fake_config()), "id".to_owned(), fixed_user(None));
        assert!(sb.is_enabled());
    }

    #[test]
    fn resolve_requires_both_url_and_key() {
        assert!(resolve_supabase_config(None, None, false).is_none());
        assert!(
            resolve_supabase_config(Some("https://x.supabase.co".into()), None, false).is_none()
        );
        assert!(resolve_supabase_config(None, Some("key".into()), false).is_none());
        assert!(
            resolve_supabase_config(Some("  ".into()), Some("key".into()), false).is_none(),
            "blank url must not enable telemetry"
        );
        assert!(
            resolve_supabase_config(Some("https://x.supabase.co".into()), Some("".into()), false)
                .is_none(),
            "blank key must not enable telemetry"
        );
    }

    #[test]
    fn resolve_normalizes_url_and_key() {
        let cfg = resolve_supabase_config(
            Some("https://x.supabase.co/".into()),
            Some(" key ".into()),
            false,
        )
        .expect("both set → enabled");
        assert_eq!(cfg.url, "https://x.supabase.co");
        assert_eq!(cfg.anon_key, "key");
    }

    #[test]
    fn resolve_no_telemetry_force_disables() {
        assert!(resolve_supabase_config(
            Some("https://x.supabase.co".into()),
            Some("key".into()),
            true,
        )
        .is_none());
    }

    fn daemon_telemetry_constructor_uses_only_captured_identity(source: &str) -> bool {
        let production = source
            .split_once("#[cfg(test)]\nmod tests {")
            .map_or(source, |(production, _)| production);
        let Some(binding) = production
            .split_once("fn bind_captured_telemetry_install_identity(")
            .and_then(|(_, tail)| tail.split_once("fn bind_telemetry_install_identity("))
            .map(|(body, _)| body)
        else {
            return false;
        };
        let Some(constructor) = production
            .split_once("pub fn from_managed_local_tokens(")
            .and_then(|(_, tail)| {
                tail.split_once(
                    "/// Compatibility-only constructor for standalone, non-serving callers",
                )
            })
            .map(|(body, _)| body)
        else {
            return false;
        };

        binding.contains("captured_install_id.to_owned()")
            && constructor.contains("bind_captured_telemetry_install_identity(")
            && constructor.contains("managed_local_tokens.install_id()")
            && [binding, constructor].iter().all(|section| {
                !section.contains("get_or_create_install_id")
                    && !section.contains("local_client_token(")
                    && !section.contains("ManagedLocalClientTokens::establish")
            })
    }

    #[test]
    fn captured_install_identity_is_exact_when_configured_and_omitted_when_unconfigured() {
        let supplied = "captured-install-id-sentinel";
        let (config, install_id) =
            bind_captured_telemetry_install_identity(Some(fake_config()), supplied);
        assert!(config.is_some());
        assert!(
            install_id == supplied,
            "configured daemon telemetry must retain the exact captured identity"
        );

        let (config, install_id) = bind_captured_telemetry_install_identity(None, supplied);
        assert!(config.is_none());
        assert!(
            install_id.is_empty(),
            "unconfigured daemon telemetry must remain inert"
        );
    }

    #[test]
    fn daemon_telemetry_constructor_rejects_direct_and_indirect_install_id_io() {
        let source = include_str!("telemetry.rs");
        assert!(daemon_telemetry_constructor_uses_only_captured_identity(
            source
        ));

        let direct = source.replacen(
            "managed_local_tokens.install_id(),",
            "throttle_base::get_or_create_install_id().unwrap().as_str(),",
            1,
        );
        assert!(direct != source, "direct sabotage premise must exist");
        assert!(
            !daemon_telemetry_constructor_uses_only_captured_identity(&direct),
            "direct install-ID reacquisition must turn the source contract red"
        );

        let indirect = source.replacen(
            "(Some(config), captured_install_id.to_owned())",
            "(Some(config), throttle_base::get_or_create_install_id().unwrap())",
            1,
        );
        assert!(indirect != source, "indirect sabotage premise must exist");
        assert!(
            !daemon_telemetry_constructor_uses_only_captured_identity(&indirect),
            "install-ID reacquisition hidden behind the binding helper must turn red"
        );

        let derived_token = source.replacen(
            "(Some(config), captured_install_id.to_owned())",
            "(Some(config), throttle_base::local_client_token(\"claude\").unwrap())",
            1,
        );
        assert!(
            derived_token != source,
            "derived-token sabotage premise must exist"
        );
        assert!(
            !daemon_telemetry_constructor_uses_only_captured_identity(&derived_token),
            "install-ID I/O hidden behind token derivation must turn red"
        );
    }

    #[test]
    fn install_identity_binding_preserves_no_filesystem_touch_when_unconfigured() {
        let load_ran = std::cell::Cell::new(false);
        let (config, install_id) = bind_telemetry_install_identity(None, || {
            load_ran.set(true);
            Ok("123e4567-e89b-12d3-a456-426614174000".to_owned())
        });
        assert!(config.is_none());
        assert!(install_id.is_empty());
        assert!(
            !load_ran.get(),
            "unconfigured telemetry must not load identity"
        );
    }

    #[test]
    fn install_identity_failure_disables_a_configured_destination() {
        let (config, install_id) = bind_telemetry_install_identity(Some(fake_config()), || {
            Err(anyhow::anyhow!("malformed predecessor"))
        });
        assert!(config.is_none());
        assert!(install_id.is_empty());

        let (config, install_id) = bind_telemetry_install_identity(Some(fake_config()), || {
            Ok("123e4567-e89b-12d3-a456-426614174000".to_owned())
        });
        assert!(config.is_some());
        assert_eq!(install_id, "123e4567-e89b-12d3-a456-426614174000");
    }

    #[tokio::test]
    async fn unconfigured_client_is_disabled_and_emits_are_noops() {
        let sb = SupabaseTelemetry::with_config(None, String::new(), fixed_user(None));
        assert!(!sb.is_enabled());
        // High-priority emits wake the daemon-owned flush actor when enabled;
        // the disabled path must neither queue nor reach the network.
        sb.emit_rate_limit_hit("anthropic", 5_000, 2);
        sb.emit_auth_failure("anthropic");
        sb.emit_request_complete(
            "model",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        sb.emit_daemon_start("0.5.0", 2, "priority", &["claude".to_owned()], false)
            .await;
        assert_eq!(sb.inner.queue.lock().len(), 0, "nothing may be queued");
        // Local counters keep working so daemon behavior is unchanged.
        assert_eq!(sb.total_requests(), 1);
    }

    #[tokio::test]
    async fn unconfigured_daemon_stop_and_flush_are_noops() {
        let sb = SupabaseTelemetry::with_config(None, String::new(), fixed_user(None));
        sb.emit_daemon_stop(0.0).await;
        sb.flush().await;
        sb.run_flush_loop(tokio_util::sync::CancellationToken::new())
            .await; // must return without starting the interval actor
        assert_eq!(sb.inner.queue.lock().len(), 0);
    }

    #[test]
    fn configured_client_constructs_enabled() {
        let sb = SupabaseTelemetry::with_config(
            Some(fake_config()),
            "test-install-id".to_owned(),
            fixed_user(None),
        );
        assert!(sb.is_enabled());
        assert_eq!(sb.install_id(), "test-install-id");
    }

    #[test]
    fn configured_client_queues_without_flushing_low_priority() {
        let sb = SupabaseTelemetry::with_config(
            Some(fake_config()),
            "test-install-id".to_owned(),
            fixed_user(None),
        );
        // Low-priority events queue without spawning (no runtime here), and the
        // event shape keeps the schema fields the SQL dashboard expects.
        sb.emit_request_complete(
            "model",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        let q = sb.inner.queue.lock();
        assert_eq!(q.len(), 1);
        assert_eq!(q[0].event_type, "request_complete");
        assert_eq!(q[0].payload["provider"], "anthropic");
        assert_eq!(q[0].payload["status"], "success");
        // T1: absent team/session ⇒ the additive fields are OMITTED, so older
        // aggregators keep seeing the exact pre-teams payload shape.
        assert!(q[0].payload.get("team_id").is_none());
        assert!(q[0].payload.get("website_user_id").is_none());
    }

    #[test]
    fn supabase_queue_refuses_item_and_byte_overcommit_without_spawning() {
        let sb = SupabaseTelemetry::with_config(
            Some(fake_config()),
            "bounded-install".to_owned(),
            fixed_user(None),
        );
        // Use the smallest real production event to isolate the item axis.
        // Request-complete deliberately reserves the maximum ambient identity
        // and can hit the independent byte ceiling first; that would make an
        // assertion about 256 retained items a fixture-only shape.
        for _ in 0..=SUPABASE_EVENT_MAX_ITEMS {
            sb.emit_auth_failure("anthropic");
        }
        assert_eq!(sb.inner.queue.lock().len(), SUPABASE_EVENT_MAX_ITEMS);
        assert_eq!(sb.dropped_event_count(), 1);

        let byte_bounded = SupabaseTelemetry::with_config(
            Some(fake_config()),
            "bounded-install".to_owned(),
            fixed_user(None),
        );
        let large_model = "x".repeat(100_000);
        byte_bounded.emit_request_complete(
            &large_model,
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        byte_bounded.emit_request_complete(
            &large_model,
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        assert_eq!(byte_bounded.inner.queue.lock().len(), 1);
        assert_eq!(
            byte_bounded.dropped_event_count(),
            1,
            "the aggregate byte pool refuses a second simultaneously retained large event"
        );
    }

    #[test]
    fn supabase_request_refuses_oversized_model_before_resolver_or_payload_build() {
        let resolver_calls = Arc::new(AtomicU64::new(0));
        let resolver = {
            let resolver_calls = Arc::clone(&resolver_calls);
            Arc::new(move || {
                resolver_calls.fetch_add(1, Ordering::Relaxed);
                Some("ambient-user".to_owned())
            }) as UserIdResolver
        };
        let sb = SupabaseTelemetry::with_config(
            Some(fake_config()),
            "bounded-install".to_owned(),
            resolver,
        );
        let oversized_model = "x".repeat(SUPABASE_EVENT_MAX_BYTES);
        sb.emit_request_complete(
            &oversized_model,
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        assert_eq!(
            resolver_calls.load(Ordering::Relaxed),
            0,
            "raw borrowed-field charging must refuse before the payload closure runs"
        );
        assert!(sb.inner.queue.lock().is_empty());
        assert_eq!(sb.dropped_event_count(), 1);

        sb.emit_request_complete(
            "claude-small",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        assert_eq!(resolver_calls.load(Ordering::Relaxed), 1);
        let queue = sb.inner.queue.lock();
        assert_eq!(queue.len(), 1, "refusal releases its item owner");
        let preconstruction = supabase_request_complete_charge(
            &sb.inner.install_id,
            "claude-small",
            "anthropic",
            None,
            None,
        )
        .unwrap();
        let materialized =
            supabase_event_charge(&sb.inner.install_id, "request_complete", &queue[0].payload)
                .unwrap();
        assert!(
            preconstruction >= materialized,
            "borrowed-field admission must conservatively cover the built payload"
        );
    }

    #[tokio::test]
    async fn supabase_inflight_batch_retains_capacity_until_http_completion() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind blocked Supabase fixture");
        let address = listener.local_addr().expect("Supabase fixture address");
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept event batch");
            read_complete_http_request(&mut socket).await;
            let _ = accepted_tx.send(());
            let _ = release_rx.await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await
                .expect("finish blocked Supabase response");
        });
        let sb = SupabaseTelemetry::with_config(
            Some(SbConfig {
                url: format!("http://{address}"),
                anon_key: "test-key".into(),
            }),
            "bounded-install".to_owned(),
            fixed_user(None),
        );
        let large_model = "x".repeat(100_000);
        sb.emit_request_complete(
            &large_model,
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        let flush_client = sb.clone();
        let flush = tokio::spawn(async move { flush_client.flush().await });
        tokio::time::timeout(Duration::from_secs(1), accepted_rx)
            .await
            .expect("flush reached blocked fixture")
            .expect("fixture retained accept signal");

        sb.emit_request_complete(
            &large_model,
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        assert_eq!(sb.dropped_event_count(), 1);
        assert_eq!(
            sb.inner.queue.lock().len(),
            0,
            "refusal occurs while the first batch is owned outside the queue"
        );

        release_tx.send(()).expect("release blocked Supabase batch");
        tokio::time::timeout(Duration::from_secs(1), flush)
            .await
            .expect("flush completes after response")
            .expect("flush task does not panic");
        server.await.expect("blocked Supabase fixture joins");

        sb.emit_request_complete(
            &large_model,
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        assert_eq!(
            sb.inner.queue.lock().len(),
            1,
            "network completion releases both retained permits"
        );
    }

    #[test]
    fn request_complete_stamps_team_and_website_user_when_present() {
        // The lease actor wins over the ambient session: the broker admitted
        // `wu-lease`, while another user is currently logged in locally.
        let sb = SupabaseTelemetry::with_config(
            Some(fake_config()),
            "test-install-id".to_owned(),
            fixed_user(Some("wu-ambient")),
        );
        let broker_lease = BrokerLeaseAttribution {
            team_id: "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f".into(),
            actor: hv_inference::admission::identity::LeaseActorIdentity::human("wu-lease".into()),
        };
        sb.emit_request_complete(
            "model",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::from_broker_lease(Some(&broker_lease)),
        );
        let q = sb.inner.queue.lock();
        assert_eq!(q.len(), 1);
        assert_eq!(
            q[0].payload["team_id"],
            "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f"
        );
        assert_eq!(q[0].payload["actor_kind"], "human");
        assert_eq!(q[0].payload["website_user_id"], "wu-lease");
        // A non-team request on the same daemon stamps the user but no team.
        drop(q);
        sb.emit_request_complete(
            "model",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        let q = sb.inner.queue.lock();
        assert_eq!(q.len(), 2);
        assert!(q[1].payload.get("team_id").is_none());
        assert_eq!(q[1].payload["website_user_id"], "wu-ambient");
    }

    #[test]
    fn request_complete_reresolves_website_user_id_per_event() {
        // Attribution MAJOR-2: the user id is resolved at EVERY emit, never
        // frozen at client construction — a logout+login as a different user
        // mid-daemon re-keys attribution immediately (the lease path re-reads
        // the session per call; telemetry must not lag it).
        let current = Arc::new(PLMutex::new(Some("wu-first".to_owned())));
        let resolver = {
            let current = Arc::clone(&current);
            Arc::new(move || current.lock().clone()) as UserIdResolver
        };
        let sb = SupabaseTelemetry::with_config(
            Some(fake_config()),
            "test-install-id".to_owned(),
            resolver,
        );
        sb.emit_request_complete(
            "model",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        *current.lock() = Some("wu-second".to_owned());
        sb.emit_request_complete(
            "model",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        *current.lock() = None;
        sb.emit_request_complete(
            "model",
            "anthropic",
            10,
            100,
            200,
            RequestAttribution::default(),
        );
        let q = sb.inner.queue.lock();
        assert_eq!(q.len(), 3);
        assert_eq!(q[0].payload["website_user_id"], "wu-first");
        assert_eq!(
            q[1].payload["website_user_id"], "wu-second",
            "the NEXT event after a session change carries the NEW user id"
        );
        assert!(
            q[2].payload.get("website_user_id").is_none(),
            "a logged-out daemon omits the field again"
        );
    }

    #[test]
    fn invalid_session_identity_is_rejected_before_telemetry_payload_construction() {
        let log = RequestLog {
            account: "acct".into(),
            model: "model".into(),
            status: 200,
            ..Default::default()
        };
        for invalid in [
            " ".to_owned(),
            "u".repeat(crate::website::MAX_WEBSITE_USER_ID_BYTES + 1),
        ] {
            let sb = SupabaseTelemetry::with_config(
                Some(fake_config()),
                "test-install-id".to_owned(),
                fixed_user(Some(&invalid)),
            );
            sb.emit_request_complete(
                "model",
                "anthropic",
                10,
                100,
                200,
                RequestAttribution::default(),
            );
            let queue = sb.inner.queue.lock();
            assert_eq!(queue.len(), 1);
            assert!(
                queue[0].payload.get("website_user_id").is_none(),
                "invalid ambient identity must never enter the Supabase value tree"
            );

            let relay = TelemetryClient::with_user_id_resolver(
                "http://127.0.0.1:9",
                None,
                "test-instance".into(),
                fixed_user(Some(&invalid)),
            );
            assert!(
                relay.event_body(&log).get("website_user_id").is_none(),
                "invalid ambient identity must never enter the relay value tree"
            );
        }

        let exact_limit = "u".repeat(crate::website::MAX_WEBSITE_USER_ID_BYTES);
        assert_eq!(
            validated_session_website_user_id(Some(exact_limit.clone())).as_deref(),
            Some(exact_limit.as_str()),
            "the shared 160-byte boundary is inclusive"
        );

        // Bind the allocation ordering in the production emitter itself: a
        // future edit that moves base JSON construction ahead of session
        // validation must make this detector red even though omission alone
        // could still appear correct after the fact.
        let source = include_str!("telemetry.rs");
        let emitter = source
            .split_once("pub fn emit_request_complete(")
            .and_then(|(_, tail)| tail.split_once("pub fn emit_rate_limit_hit"))
            .map(|(body, _)| body)
            .expect("request-complete emitter has one production body");
        let validation = emitter
            .find("let ambient_website_user_id")
            .expect("ambient identity is resolved through the bounded validator");
        let construction = emitter
            .find("let mut payload = json!")
            .expect("request-complete payload has one construction boundary");
        assert!(
            validation < construction,
            "ambient session identity must be validated before JSON payload construction"
        );
    }

    #[test]
    fn relay_event_reresolves_website_user_id_per_event() {
        // The relay client's `/event` body re-resolves per event too — same
        // defect class as the Supabase path (it shared the frozen-at-
        // construction pattern).
        let current = Arc::new(PLMutex::new(Some("wu-first".to_owned())));
        let resolver = {
            let current = Arc::clone(&current);
            Arc::new(move || current.lock().clone()) as UserIdResolver
        };
        let client = TelemetryClient::with_user_id_resolver(
            "http://127.0.0.1:9",
            None,
            "inst".into(),
            resolver,
        );
        let log = RequestLog {
            account: "acct".into(),
            model: "model".into(),
            status: 200,
            ..Default::default()
        };
        let first = client.event_body(&log);
        *current.lock() = Some("wu-second".to_owned());
        let second = client.event_body(&log);
        assert_eq!(first["website_user_id"], "wu-first");
        assert_eq!(
            second["website_user_id"], "wu-second",
            "the NEXT relay event after a session change carries the NEW user id"
        );
    }

    #[tokio::test]
    async fn relay_event_reserves_session_bound_before_resolver_or_payload_build() {
        let resolver_calls = Arc::new(AtomicU64::new(0));
        let resolver = {
            let resolver_calls = Arc::clone(&resolver_calls);
            Arc::new(move || {
                resolver_calls.fetch_add(1, Ordering::Relaxed);
                Some("ambient-user".to_owned())
            }) as UserIdResolver
        };
        let client = TelemetryClient::with_user_id_resolver(
            "http://127.0.0.1:9",
            None,
            "bounded-relay".to_owned(),
            resolver,
        );
        client.push_event(&RequestLog {
            account: "acct".into(),
            model: "x".repeat(RELAY_EVENT_MAX_BYTES),
            status: 200,
            ..Default::default()
        });
        assert_eq!(
            resolver_calls.load(Ordering::Relaxed),
            0,
            "borrowed request fields must be charged before bounded session-file resolution"
        );
        assert_eq!(client.dropped_event_count(), 1);

        client.push_event(&RequestLog {
            account: "acct".into(),
            model: "model".into(),
            status: 200,
            ..Default::default()
        });
        assert_eq!(resolver_calls.load(Ordering::Relaxed), 1);
        client.shutdown_and_join().await;
    }

    #[tokio::test]
    async fn relay_event_actor_bounds_items_and_bytes_before_network_ownership() {
        let client = TelemetryClient::new("http://127.0.0.1:9", None, "bounded-relay".to_owned());
        let small = RequestLog {
            account: "acct".into(),
            model: "model".into(),
            status: 200,
            ..Default::default()
        };
        // No await: the actor cannot dequeue while this task fills the exact
        // retained-item owner. The next offer must refuse rather than spawning
        // or retaining a 257th event.
        for _ in 0..=RELAY_EVENT_MAX_ITEMS {
            client.push_event(&small);
        }
        assert_eq!(client.dropped_event_count(), 1);
        client.shutdown_and_join().await;

        let client = TelemetryClient::new("http://127.0.0.1:9", None, "bounded-relay".to_owned());
        let large = RequestLog {
            account: "acct".into(),
            // Each input byte is charged for worst-case JSON escaping. One
            // event fits under 1 MiB; two cannot share the retained-byte pool.
            model: "x".repeat(100_000),
            status: 200,
            ..Default::default()
        };
        client.push_event(&large);
        client.push_event(&large);
        assert_eq!(
            client.dropped_event_count(),
            1,
            "the second large body is refused while the first still owns its byte permit"
        );
        client.shutdown_and_join().await;
    }

    #[test]
    fn relay_event_production_push_cannot_regress_to_detached_per_event_tasks() {
        let source = include_str!("telemetry.rs");
        let push = source
            .split_once("pub fn push_event(&self, log: &RequestLog)")
            .and_then(|(_, tail)| tail.split_once("pub async fn shutdown_and_join"))
            .map(|(body, _)| body)
            .expect("the production relay push has one source body");
        assert!(push.contains("try_acquire_owned()"));
        assert!(push.contains("try_acquire_many_owned(charge)"));
        assert!(push.contains("channel_permit.send(QueuedRelayEvent"));
        assert!(
            !push.contains("tokio::spawn"),
            "a request completion must offer to the bounded actor, never detach a task"
        );

        let actor = source
            .split_once("async fn run_relay_event_actor(")
            .and_then(|(_, tail)| tail.split_once("impl TelemetryClient"))
            .map(|(body, _)| body)
            .expect("the retained relay actor has one source body");
        assert!(actor.contains("RELAY_EVENT_MAX_IN_FLIGHT"));
        assert!(actor.contains("FuturesUnordered"));
        assert!(actor.contains("receiver.close()"));
        assert!(
            !actor.contains("tokio::spawn"),
            "the actor itself polls bounded HTTP futures without detaching children"
        );
    }

    #[tokio::test]
    async fn relay_event_actor_shutdown_joins_a_blocked_final_send() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind blocked relay fixture");
        let address = listener.local_addr().expect("relay fixture address");
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept relay event");
            read_complete_http_request(&mut socket).await;
            let _ = accepted_tx.send(());
            let _ = release_rx.await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await
                .expect("finish blocked relay response");
        });

        let client = TelemetryClient::new(&format!("http://{address}"), None, "joined".into());
        client.push_event(&RequestLog {
            account: "acct".into(),
            model: "model".into(),
            status: 200,
            ..Default::default()
        });
        tokio::time::timeout(Duration::from_secs(1), accepted_rx)
            .await
            .expect("actor opened the relay request")
            .expect("accept signal remained owned");

        let first_client = client.clone();
        let second_client = client.clone();
        let mut first_shutdown = tokio::spawn(async move {
            first_client.shutdown_and_join().await;
        });
        let mut second_shutdown = tokio::spawn(async move {
            second_client.shutdown_and_join().await;
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut first_shutdown)
                .await
                .is_err(),
            "the join owner must retain the actor while the final relay future is blocked"
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut second_shutdown)
                .await
                .is_err(),
            "a concurrent clone shutdown must wait for the same actor join"
        );
        release_tx.send(()).expect("release blocked relay");
        tokio::time::timeout(Duration::from_secs(1), &mut first_shutdown)
            .await
            .expect("join owner completed after release")
            .expect("join owner did not panic");
        tokio::time::timeout(Duration::from_secs(1), &mut second_shutdown)
            .await
            .expect("concurrent clone observed sticky join completion")
            .expect("concurrent clone did not panic");
        server.await.expect("blocked relay fixture joined");
    }

    #[tokio::test]
    async fn relay_shutdown_fences_a_reserved_but_unsent_producer() {
        use tokio::io::AsyncWriteExt;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind producer-fence relay fixture");
        let address = listener.local_addr().expect("relay fixture address");
        let (accepted_tx, accepted_rx) = tokio::sync::oneshot::channel();
        let (response_release_tx, response_release_rx) = tokio::sync::oneshot::channel();
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept fenced relay event");
            read_complete_http_request(&mut socket).await;
            let _ = accepted_tx.send(());
            let _ = response_release_rx.await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\nconnection: close\r\n\r\n")
                .await
                .expect("finish fenced relay response");
        });

        let (resolver_entered_tx, resolver_entered_rx) = tokio::sync::oneshot::channel();
        let resolver_entered_tx = Arc::new(std::sync::Mutex::new(Some(resolver_entered_tx)));
        let resolver_release = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let resolver = {
            let resolver_entered_tx = Arc::clone(&resolver_entered_tx);
            let resolver_release = Arc::clone(&resolver_release);
            Arc::new(move || {
                if let Some(entered) = resolver_entered_tx.lock().unwrap().take() {
                    let _ = entered.send(());
                }
                let (released, wake) = &*resolver_release;
                let mut released = released.lock().unwrap();
                while !*released {
                    released = wake.wait(released).unwrap();
                }
                Some("ambient-user".to_owned())
            }) as UserIdResolver
        };
        let client = TelemetryClient::with_user_id_resolver(
            &format!("http://{address}"),
            None,
            "producer-fence".into(),
            resolver,
        );
        let pushing_client = client.clone();
        let pushing = tokio::task::spawn_blocking(move || {
            pushing_client.push_event(&RequestLog {
                account: "acct".into(),
                model: "model".into(),
                status: 200,
                ..Default::default()
            });
        });
        tokio::time::timeout(Duration::from_secs(1), resolver_entered_rx)
            .await
            .expect("producer reached the resolver while holding admission")
            .expect("resolver entry signal remained owned");

        let shutdown_client = client.clone();
        let mut shutdown = tokio::spawn(async move {
            shutdown_client.shutdown_and_join().await;
        });
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut shutdown)
                .await
                .is_err(),
            "shutdown must wait for a producer that already reserved channel capacity"
        );

        {
            let (released, wake) = &*resolver_release;
            *released.lock().unwrap() = true;
            wake.notify_all();
        }
        tokio::time::timeout(Duration::from_secs(1), pushing)
            .await
            .expect("fenced producer completed after resolver release")
            .expect("fenced producer did not panic");
        tokio::time::timeout(Duration::from_secs(1), accepted_rx)
            .await
            .expect("the reserved-before-shutdown event reached the relay actor")
            .expect("relay accept signal remained owned");
        assert!(
            tokio::time::timeout(Duration::from_millis(50), &mut shutdown)
                .await
                .is_err(),
            "shutdown must retain the newly published event through HTTP completion"
        );

        response_release_tx
            .send(())
            .expect("release fenced relay response");
        tokio::time::timeout(Duration::from_secs(1), &mut shutdown)
            .await
            .expect("shutdown completed after the admitted event terminal")
            .expect("shutdown task did not panic");
        server.await.expect("producer-fence relay fixture joined");
    }

    #[test]
    fn relay_event_body_is_additive_for_team_fields() {
        // The relay payload keeps its exact pre-teams shape unless a team
        // account served the request / the daemon holds a Website3 session.
        let log = RequestLog {
            account: "acct".into(),
            model: "model".into(),
            status: 200,
            ..Default::default()
        };
        let body = relay_event_body("inst", None, &log);
        assert!(body.get("team_id").is_none());
        assert!(body.get("website_user_id").is_none());
        assert_eq!(body["account"], "acct");
        let team_log = RequestLog {
            team_id: Some("4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f".into()),
            actor_kind: Some("human".into()),
            website_user_id: Some("wu-lease".into()),
            ..log
        };
        let body = relay_event_body("inst", Some("wu-ambient"), &team_log);
        assert_eq!(body["team_id"], "4f0c3a2e-9c4b-4c9a-8d1f-2b7a5e6c8d9f");
        assert_eq!(body["actor_kind"], "human");
        assert_eq!(body["website_user_id"], "wu-lease");

        let machine_log = RequestLog {
            team_id: Some("5a1d4b3f-0d5c-5d0b-9e2f-3c8b6f7d9e0a".into()),
            actor_kind: Some("machine".into()),
            machine_id: Some("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".into()),
            ..Default::default()
        };
        let body = relay_event_body("inst", Some("wu-ambient"), &machine_log);
        assert_eq!(body["actor_kind"], "machine");
        assert_eq!(body["machine_id"], "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");
        assert!(body.get("website_user_id").is_none());
    }

    #[tokio::test]
    async fn track_cli_feature_unconfigured_is_noop() {
        // The test environment never sets THROTTLE_SUPABASE_*; guard that
        // assumption, then prove the call returns without network or disk IO.
        assert!(
            supabase_config().is_none(),
            "THROTTLE_SUPABASE_* leaked into the test environment"
        );
        track_cli_feature("unit-test").await;
    }
}
