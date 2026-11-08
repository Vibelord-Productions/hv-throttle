//! Lane-bus delivery evidence (lanes2 Round 1 D7; Lanes–Throttle integration
//! INT-08, TI §6; witnesses A05 and QI-06; Linear BEY-6988).
//!
//! Three contracts, each with its sabotage named at the test:
//!
//! 1. **The ladder is monotone.** Every receipt sits on accepted into custody
//!    -> delivery attempted -> native acceptance observed -> recipient
//!    acknowledged -> work outcome, names the witness of its rung and the
//!    target generation it was offered to, and only rises. A socket write
//!    (the shaped attempt leaving Throttle) is `delivery_attempted` and
//!    nothing above it; expiry and cancellation never erase an uncertain
//!    delivery. Proven over every event sequence up to length six (pure) and
//!    through the real serve path (a client that cancels its request while
//!    the shaped attempt is in flight, then the message's TTL).
//! 2. **Default-off is byte-exact on billed requests.** With
//!    `[server].lane_messaging = false` a subscription request with pending
//!    messages reaches the upstream byte-exact and leaves no evidence; with
//!    the flag on, the paid overflow attempt, an API-key pool and a Reserved
//!    booking carry nothing and record no attempt.
//! 3. **A recipient generation change refuses replay.** A message offered to
//!    one native session is never re-offered to a replacement session, nor,
//!    after a restart, to any session when the daemon holds no record of the
//!    generation that accepted it.
//! 4. **Held messages never starve fresh ones, and the evidence never
//!    starves delivery.** Withholding runs over the recipient's whole live
//!    window before the delivery bounds apply, so five held messages (or one
//!    held message of maximum size) at the head of the inbox never keep a
//!    fresh one from its first offer; an acknowledged message leaves its
//!    lane's evidence share, so a lane that acknowledges is never refused
//!    for a full share; and a durable delivery mark the detached write lost
//!    is repaired by the lane's next read.
//!
//! The inbox is an in-memory `LaneMessageStore` installed through
//! `install_inbox_store` (as in `tests/lane_bus_delivery.rs`); the requests
//! go through the real throttle app to a capturing mock upstream. Every test
//! takes one async lock: the inbox, the evidence ledger and the counters are
//! process-wide and the counter deltas below are exact.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::time::Duration;

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::Router;
use bytes::Bytes;
use reqwest::Client;
use tokio::net::TcpListener;

use throttle::config::{
    AccountConfig, ApiOverflowConfig, Config, PoolsConfig, RoutingStrategy, ServerConfig,
};
use throttle::credential::Credential;
use throttle::lane_bus::delivery::{
    compose_receipt, evidence, receipt as inbox_receipt, DeliveryEvent, DeliveryReceipt,
    DeliveryRung, DeliveryTerminal, DeliveryWitness, EvidenceRefusal, TargetGeneration,
    DELIVERY_EVIDENCE_PER_TRACE,
};
use throttle::lane_bus::registry::LaneRegistry;
use throttle::lane_bus::{
    install_inbox_store, Envelope, Harness, InboxError, InboxMetrics, LaneMessageStore, LaneTrace,
    MessageId, MessageMeta, MessageState, PendingBatch, QueueRequest, RegistryObservation,
    DELIVERY_MAX_MESSAGES, INBOX_MAX_TEXT_BYTES,
};
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::proxy::create_app_with_state_and_tokens;
use throttle::state::StateStore;
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

// ---------------------------------------------------------------------------
// In-memory inbox behind the frozen trait
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
struct Row {
    id: MessageId,
    from: String,
    to: String,
    text: String,
    queued_at: u64,
    expires_at: u64,
    delivered_at: Option<u64>,
    acked_at: Option<u64>,
}

#[derive(Default)]
struct MemInbox {
    rows: Mutex<Vec<Row>>,
    next: AtomicUsize,
    has_pending_calls: AtomicUsize,
    pending_calls: AtomicUsize,
    /// The next `mark_delivered` call that names this id fails (a store
    /// error): the detached delivery write lost.
    fail_mark_of: Mutex<Option<MessageId>>,
}

static MEM: LazyLock<MemInbox> = LazyLock::new(MemInbox::default);

impl MemInbox {
    fn put(&self, to: &str, text: &str) -> MessageId {
        self.put_with(to, text, None)
    }

    /// A message whose inbox delivery mark is already set: an earlier
    /// daemon's accepted 2xx this process holds no evidence for.
    fn put_delivered(&self, to: &str, text: &str) -> MessageId {
        self.put_with(to, text, Some(now_ms().saturating_sub(60_000)))
    }

    fn put_with(&self, to: &str, text: &str, delivered_at: Option<u64>) -> MessageId {
        let n = self.next.fetch_add(1, Ordering::SeqCst);
        let id = MessageId(format!("d7{n:030x}"));
        let now = now_ms();
        self.rows.lock().unwrap().push(Row {
            id: id.clone(),
            from: "lanes/bw-tools/sender".into(),
            to: to.into(),
            text: text.into(),
            queued_at: now.saturating_sub(1_000),
            expires_at: now + 3_600_000,
            delivered_at,
            acked_at: None,
        });
        id
    }

    fn expire_now(&self, id: &MessageId) {
        for row in self.rows.lock().unwrap().iter_mut() {
            if &row.id == id {
                row.expires_at = now_ms().saturating_sub(1);
            }
        }
    }

    fn row(&self, id: &MessageId) -> Row {
        self.rows
            .lock()
            .unwrap()
            .iter()
            .find(|row| &row.id == id)
            .cloned()
            .unwrap()
    }

    fn reads(&self) -> (usize, usize) {
        (
            self.has_pending_calls.load(Ordering::SeqCst),
            self.pending_calls.load(Ordering::SeqCst),
        )
    }

    fn meta(row: &Row, now_ms: u64) -> MessageMeta {
        MessageMeta {
            id: row.id.clone(),
            from: row.from.clone(),
            to: row.to.clone(),
            state: if row.acked_at.is_some() {
                MessageState::Acked
            } else if row.expires_at <= now_ms {
                MessageState::Expired
            } else if row.delivered_at.is_some() {
                MessageState::Delivered
            } else {
                MessageState::Queued
            },
            queued_at: row.queued_at,
            expires_at: row.expires_at,
            delivered_at: row.delivered_at,
            acked_at: row.acked_at,
            text_bytes: row.text.len(),
            text: None,
        }
    }

    /// The inbox's metadata of `id` (what a receipt lookup composes from).
    fn meta_of(&self, id: &MessageId) -> MessageMeta {
        MemInbox::meta(&self.row(id), now_ms())
    }
}

struct Handle;

impl LaneMessageStore for Handle {
    fn queue(&self, req: QueueRequest<'_>) -> Result<MessageMeta, InboxError> {
        let id = MEM.put(req.to.as_str(), req.text);
        Ok(MemInbox::meta(&MEM.row(&id), req.now_ms))
    }

    fn list(
        &self,
        to: &LaneTrace,
        _include_text: bool,
        limit: usize,
        now_ms: u64,
    ) -> Result<Vec<MessageMeta>, InboxError> {
        Ok(MEM
            .rows
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.to == to.as_str())
            .take(limit)
            .map(|row| MemInbox::meta(row, now_ms))
            .collect())
    }

    fn pending(
        &self,
        to: &LaneTrace,
        max_messages: usize,
        max_bytes: usize,
        now_ms: u64,
    ) -> Result<PendingBatch, InboxError> {
        MEM.pending_calls.fetch_add(1, Ordering::SeqCst);
        let mut batch = PendingBatch::default();
        for row in MEM.rows.lock().unwrap().iter() {
            if row.to != to.as_str() || row.acked_at.is_some() || row.expires_at <= now_ms {
                continue;
            }
            if batch.envelopes.len() == max_messages || batch.bytes + row.text.len() > max_bytes {
                break;
            }
            batch.bytes += row.text.len();
            batch.envelopes.push(Envelope {
                id: row.id.clone(),
                from: row.from.clone(),
                to: row.to.clone(),
                text: row.text.clone(),
                queued_at: row.queued_at,
                expires_at: row.expires_at,
                delivered_at: row.delivered_at,
            });
        }
        Ok(batch)
    }

    fn has_pending(&self, to: &LaneTrace) -> bool {
        MEM.has_pending_calls.fetch_add(1, Ordering::SeqCst);
        let now = now_ms();
        MEM.rows
            .lock()
            .unwrap()
            .iter()
            .any(|row| row.to == to.as_str() && row.acked_at.is_none() && row.expires_at > now)
    }

    fn mark_delivered(&self, ids: &[MessageId], now_ms: u64) -> Result<usize, InboxError> {
        {
            let mut fail = MEM.fail_mark_of.lock().unwrap();
            if fail.as_ref().is_some_and(|target| ids.contains(target)) {
                *fail = None;
                return Err(InboxError::Unavailable);
            }
        }
        let mut marked = 0;
        for row in MEM.rows.lock().unwrap().iter_mut() {
            if ids.contains(&row.id) {
                row.delivered_at.get_or_insert(now_ms);
                marked += 1;
            }
        }
        Ok(marked)
    }

    fn ack(
        &self,
        id: &MessageId,
        caller: &LaneTrace,
        now_ms: u64,
    ) -> Result<MessageMeta, InboxError> {
        let mut rows = MEM.rows.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|row| &row.id == id)
            .ok_or(InboxError::NotFound)?;
        if row.to != caller.as_str() {
            return Err(InboxError::NotRecipient);
        }
        row.acked_at.get_or_insert(now_ms);
        row.text.clear();
        Ok(MemInbox::meta(row, now_ms))
    }

    fn expire(&self, _now_ms: u64) -> Result<usize, InboxError> {
        Ok(0)
    }

    fn metrics(&self) -> InboxMetrics {
        InboxMetrics::default()
    }
}

/// Install the in-memory inbox and the log capture exactly once per process.
fn harness() -> &'static MemInbox {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        assert!(install_inbox_store(Box::new(Handle)), "first install wins");
        let logs = LOGS.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::INFO)
            .with_writer(move || LogWriter(logs.clone()))
            .finish();
        tracing::subscriber::set_global_default(subscriber).expect("one global subscriber");
    });
    &MEM
}

static LOGS: LazyLock<Arc<Mutex<Vec<u8>>>> = LazyLock::new(Default::default);

struct LogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for LogWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn logs() -> String {
    String::from_utf8_lossy(&LOGS.lock().unwrap()).into_owned()
}

fn counter(name: &str) -> u64 {
    throttle::lane_bus::render_metrics(false)
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{name} ")))
        .and_then(|value| value.parse().ok())
        .unwrap_or_else(|| panic!("{name} rendered"))
}

/// The detached delivery write and the acceptance evidence land after the
/// response: wait (at most 5 s) until `id`'s receipt reaches `rung`.
async fn receipt_reaches(id: &MessageId, rung: DeliveryRung) -> DeliveryReceipt {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(found) = evidence(id) {
            if found.rung >= rung || tokio::time::Instant::now() >= deadline {
                return found;
            }
        } else if tokio::time::Instant::now() >= deadline {
            panic!("no evidence for {id:?}");
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

// ---------------------------------------------------------------------------
// Servers, capture and fixtures
// ---------------------------------------------------------------------------

struct TestServer {
    addr: SocketAddr,
    _shutdown_tx: tokio::sync::oneshot::Sender<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    rx.await.ok();
                })
                .await
                .ok();
        });
        Self {
            addr,
            _shutdown_tx: tx,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }
}

#[derive(Clone)]
struct Captured {
    auth: String,
    body: Bytes,
}

#[derive(Clone, Default)]
struct Captures(Arc<Mutex<Vec<Captured>>>);

impl Captures {
    fn all(&self) -> Vec<Captured> {
        self.0.lock().unwrap().clone()
    }
    fn last(&self) -> Bytes {
        self.0.lock().unwrap().last().unwrap().body.clone()
    }
}

/// What the mock upstream answers, from (bearer, body).
type Responder = Arc<dyn Fn(&str, &[u8]) -> Response + Send + Sync>;

/// Every request is captured. A body that carries a lane block
/// (`[lanes`) is held for `hang_shaped` before the answer when set: the
/// shaped attempt has left Throttle and its outcome is unknown.
fn upstream(caps: Captures, responder: Responder, hang_shaped: Option<Duration>) -> Router {
    Router::new().fallback(move |req: Request| {
        let caps = caps.clone();
        let responder = responder.clone();
        async move {
            let (parts, body) = req.into_parts();
            let auth = parts
                .headers
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_owned();
            let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
            caps.0.lock().unwrap().push(Captured {
                auth: auth.clone(),
                body: body.clone(),
            });
            if let Some(hang) = hang_shaped {
                if occurrences(&body, b"[lanes") > 0 {
                    tokio::time::sleep(hang).await;
                }
            }
            responder(&auth, &body)
        }
    })
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64
}

const TOKEN_A: &str = "d7-token-A";

fn oauth(token: &str) -> Credential {
    Credential::Oauth(OAuthCredential {
        email: None,
        access_token: token.into(),
        refresh_token: "d7-refresh".into(),
        expires_at: u64::MAX / 2,
        id_token: None,
        chatgpt_account_id: None,
        chatgpt_account_is_fedramp: false,
        kimi_device_id: None,
    })
}

fn account(name: &str, provider: Provider, credential: Credential) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "pro".into(),
        provider,
        credential: Some(credential),
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

fn codex_solo(up: &TestServer) -> AccountConfig {
    let mut codex = account("codex/solo", Provider::OpenAI, oauth("solo"));
    codex.plan_type = "plus".into();
    codex.upstream_url = Some(up.url());
    if let Some(Credential::Oauth(oauth)) = codex.credential.as_mut() {
        oauth.chatgpt_account_id = Some("solo".into());
    }
    codex
}

/// `flag` = `[server].lane_messaging`; `None` leaves the whole `[server]`
/// lane-messaging surface at its shipped default.
fn cfg(upstream_url: String, accounts: Vec<AccountConfig>, flag: Option<bool>) -> Config {
    let mut pools = PoolsConfig::default();
    for traffic in [
        &mut pools.claude.traffic_control,
        &mut pools.codex.traffic_control,
    ] {
        traffic.queue_wait_ms = 1_200;
        traffic.initial_rpm_per_account = 120;
        traffic.max_rpm_per_account = 120;
    }
    let mut server = ServerConfig {
        upstream_url,
        host: "127.0.0.1".into(),
        port: 0,
        log_level: "error".into(),
        routing_strategy: RoutingStrategy::Carousel,
        request_timeout_secs: 2,
        max_startup_wait_ms: 0,
        ..ServerConfig::default()
    };
    if let Some(flag) = flag {
        server.lane_messaging = flag;
    }
    Config {
        server,
        accounts,
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 1,
        pools,
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}

fn ok_json() -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "application/json")
        .body(Body::from(
            serde_json::to_vec(&serde_json::json!({
                "id": "msg_ok",
                "type": "message",
                "role": "assistant",
                "model": "claude-fable-5",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {
                    "input_tokens": 3,
                    "cache_read_input_tokens": 1_000,
                    "cache_creation_input_tokens": 0,
                    "output_tokens": 1
                }
            }))
            .unwrap(),
        ))
        .unwrap()
}

fn always_ok() -> Responder {
    Arc::new(|_: &str, _: &[u8]| ok_json())
}

fn sse(body: &'static str) -> Response {
    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from(body))
        .unwrap()
}

fn tokens() -> &'static ManagedLocalClientTokens {
    static TOKENS: OnceLock<ManagedLocalClientTokens> = OnceLock::new();
    TOKENS.get_or_init(|| {
        let install = tempfile::tempdir().unwrap();
        let paths = RuntimePaths::from_roots(
            &PRODUCTION_IDENTITY,
            install.path().join("config"),
            install.path().join("data"),
        );
        ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).unwrap()
    })
}

fn token(pool: &str) -> &'static str {
    tokens().for_pool(pool).unwrap()
}

fn install_authority() -> String {
    tokens()
        .reserved_capacity_install_authority()
        .local_authority_id()
        .to_owned()
}

async fn proxy_for(config: Config) -> TestServer {
    let (app, _, _) =
        create_app_with_state_and_tokens(config, StateStore::new_empty(), None, tokens()).unwrap();
    TestServer::start(app).await
}

/// A Claude Code-shaped multi-turn request.
const TURN: &[u8] = b"{\"model\": \"claude-fable-5\",  \"max_tokens\":8,\"system\":[{\"type\":\"text\",\"text\":\"you are a lane\",\"cache_control\":{\"type\":\"ephemeral\"}}],\"messages\":[{\"role\":\"user\",\"content\":\"start\"},{\"role\":\"assistant\",\"content\":\"ok\"},{\"role\":\"user\",\"content\":[{\"type\":\"text\",\"text\":\"next\",\"cache_control\":{\"type\":\"ephemeral\"}}]}] ,\"tools\":[{\"name\":\"Bash\",\"input_schema\":{}}]}";

const CODEX_REQUEST: &[u8] = b"{\"model\":\"gpt-6-astra\",\"stream\":true,\"input\":[{\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"hi\"}]}]}";

const CODEX_SSE: &str = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_native\"}}\n\n\
event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"msg_native\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}}\n\n\
event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_native\",\"usage\":{\"input_tokens\":4,\"output_tokens\":1,\"total_tokens\":5}}}\n\n";

/// Record `trace` as served by `pool`'s managed client on this install, as
/// the serve path's H1 observation does for an own-token request.
fn register(trace: &str, pool: &str) {
    let lane = LaneTrace::parse(trace).expect("a lane trace");
    LaneRegistry::global().observe(RegistryObservation {
        trace: &lane,
        pool,
        install_authority: tokens()
            .reserved_capacity_install_authority()
            .local_authority_id(),
        harness: if pool == "codex" {
            Harness::Codex
        } else {
            Harness::Claude
        },
        model: "d7-test",
        address: None,
        host: None,
        now_ms: now_ms(),
    });
}

/// One lane turn with the listener's own managed token (Claude: `x-api-key`
/// on `/v1/messages`; Codex: `Bearer` on `/backend-api/codex/responses`).
/// `session` is the harness's native session header; `extra` adds headers.
async fn turn(
    client: &Client,
    proxy: &TestServer,
    trace: &str,
    session: Option<&str>,
    extra: &[(&str, &str)],
) -> Result<u16, reqwest::Error> {
    turn_on(client, proxy, "/v1/messages", trace, session, extra, TURN).await
}

async fn turn_on(
    client: &Client,
    proxy: &TestServer,
    path: &str,
    trace: &str,
    session: Option<&str>,
    extra: &[(&str, &str)],
    body: &[u8],
) -> Result<u16, reqwest::Error> {
    let codex = path.starts_with("/backend-api/codex");
    let pool = if codex { "codex" } else { "claude" };
    register(trace, pool);
    let mut request = client
        .post(format!("{}{path}", proxy.url()))
        .header("content-type", "application/json")
        .header("x-throttle-trace", trace)
        .body(body.to_vec());
    request = if codex {
        request.header("authorization", format!("Bearer {}", token(pool)))
    } else {
        request.header("x-api-key", token(pool))
    };
    if let Some(session) = session {
        let name = if codex {
            "session-id"
        } else {
            "x-claude-code-session-id"
        };
        request = request.header(name, session);
    }
    for (name, value) in extra {
        request = request.header(*name, *value);
    }
    let response = request.send().await?;
    let code = response.status().as_u16();
    let _ = response.bytes().await;
    Ok(code)
}

/// Byte-exact equality whose failure message shows both bodies as text.
#[track_caller]
fn assert_byte_exact(actual: &[u8], expected: &[u8], why: &str) {
    assert!(
        actual == expected,
        "{why}\n  sent upstream: {}\n  canonical:     {}",
        String::from_utf8_lossy(actual),
        String::from_utf8_lossy(expected)
    );
}

fn occurrences(haystack: &[u8], needle: &[u8]) -> usize {
    haystack
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

fn generation(session: &str) -> TargetGeneration {
    TargetGeneration {
        client_id: format!("claude@{}", install_authority()),
        native_session: Some(session.to_owned()),
    }
}

fn ack(id: &MessageId, trace: &str) {
    Handle
        .ack(id, &LaneTrace::parse(trace).unwrap(), now_ms())
        .unwrap();
}

// ---------------------------------------------------------------------------
// 1. The ladder (pure)
// ---------------------------------------------------------------------------

fn g(session: &str) -> TargetGeneration {
    TargetGeneration {
        client_id: "claude@local-install:pure".into(),
        native_session: Some(session.to_owned()),
    }
}

fn custody_only() -> DeliveryReceipt {
    DeliveryReceipt::in_custody(
        MessageId("d7ffffffffffffffffffffffffffffff".into()),
        "lanes/d7/pure",
        1_000,
        9_000,
    )
}

/// A shaped attempt of session `session`, made by its own request
/// (`req-<session>`), so the walk can tell whose attempt a witness names.
fn attempted(session: &str) -> DeliveryEvent {
    DeliveryEvent::Attempted {
        generation: g(session),
        request_id: format!("req-{session}"),
        provider: "anthropic".into(),
        at_ms: 2_000,
    }
}

/// The event alphabet of the exhaustive walk.
fn alphabet() -> Vec<DeliveryEvent> {
    vec![
        attempted("one"),
        attempted("two"),
        DeliveryEvent::Rejected { at_ms: 2_100 },
        DeliveryEvent::Accepted {
            request_id: "req-pure".into(),
            at_ms: 2_200,
        },
        DeliveryEvent::Acknowledged { acked_at_ms: 2_300 },
        DeliveryEvent::AckObserved {
            observed_at_ms: 2_350,
        },
        DeliveryEvent::Terminated(DeliveryTerminal::Expired { at_ms: 9_000 }),
        DeliveryEvent::Terminated(DeliveryTerminal::Cancelled { at_ms: 2_400 }),
    ]
}

/// What the walk has applied so far (for the invariants that need history).
#[derive(Clone, Default)]
struct History {
    acknowledged: bool,
    accepted: bool,
}

fn walk(receipt: &DeliveryReceipt, history: &History, depth: usize, visited: &mut usize) {
    if depth == 0 {
        return;
    }
    for event in alphabet() {
        *visited += 1;
        let before = receipt.clone();
        let mut after = receipt.clone();
        let outcome = after.apply(event.clone());
        let mut next = history.clone();
        match &event {
            DeliveryEvent::Acknowledged { .. } | DeliveryEvent::AckObserved { .. } => {
                next.acknowledged = true
            }
            DeliveryEvent::Accepted { .. } => next.accepted = true,
            _ => {}
        }
        // Monotone: the rung never falls.
        assert!(after.rung >= before.rung, "{event:?} lowered {before:?}");
        // The witness always names the rung it established.
        assert_eq!(after.witness.rung(), after.rung, "{after:?}");
        // An attempt witness is an attempt OF the target generation: after a
        // rebind (every earlier attempt definitely rejected) the receipt
        // never names the previous session's request as its witness.
        if let DeliveryWitness::ShapedAttemptReleased { request_id, .. } = &after.witness {
            let session = after
                .target_generation
                .as_ref()
                .and_then(|bound| bound.native_session.as_deref())
                .expect("an attempt binds a generation");
            assert_eq!(
                request_id,
                &format!("req-{session}"),
                "{event:?} -> {after:?}"
            );
        }
        // A refused attempt changes nothing.
        if outcome.is_err() {
            assert_eq!(after, before, "a refused {event:?} changed the receipt");
            assert!(matches!(event, DeliveryEvent::Attempted { .. }));
        }
        if let (Ok(_), DeliveryEvent::Attempted { generation, .. }) = (&outcome, &event) {
            assert_eq!(after.target_generation.as_ref(), Some(generation));
        }
        // Expiry and cancellation never erase uncertainty, never move the
        // rung or the generation, and a terminal fact stays.
        if let DeliveryEvent::Terminated(_) = event {
            assert_eq!(after.uncertain(), before.uncertain(), "{event:?}");
            assert_eq!(after.rung, before.rung);
            assert_eq!(after.target_generation, before.target_generation);
            assert_eq!(after.open_attempts, before.open_attempts);
        }
        if before.terminal.is_some() {
            assert_eq!(after.terminal, before.terminal, "a terminal fact stays");
        }
        // Only the recipient's acknowledgement acknowledges; only an observed
        // acceptance (or the acknowledgement) reaches native acceptance; no
        // event reaches work outcome.
        let applied = |flag: bool| flag && outcome.is_ok();
        let acknowledged = history.acknowledged || applied(next.acknowledged);
        let accepted = history.accepted || applied(next.accepted);
        assert_eq!(
            after.rung >= DeliveryRung::RecipientAcknowledged,
            acknowledged,
            "{event:?} -> {after:?}"
        );
        if after.rung >= DeliveryRung::NativeAcceptanceObserved {
            assert!(accepted || acknowledged, "{after:?}");
        }
        assert!(after.rung < DeliveryRung::WorkOutcome);
        // An uncertain receipt is pinned: no other generation is admitted.
        if after.uncertain() {
            let other = if after.target_generation == Some(g("one")) {
                g("two")
            } else {
                g("one")
            };
            assert!(after.admits(&other).is_err(), "{after:?}");
        }
        walk(&after, &next, depth - 1, visited);
    }
}

/// Every event sequence up to length six from a receipt in custody keeps the
/// ladder monotone, never acknowledges without the recipient's ack (the
/// route's, or the inbox's own removal of the message from its live window
/// before the TTL), never claims work outcome, never lets a terminal fact
/// erase uncertainty, and never names another generation's attempt as the
/// witness. Sabotage: mapping `ShapedAttemptReleased` (the socket write) to
/// `RecipientAcknowledged` in `DeliveryWitness::rung` turns the
/// acknowledgement assertion red at depth one; keeping the first
/// generation's attempt witness across a rebind turns the witness assertion
/// red at depth three (attempt, rejection, the other session's attempt).
#[test]
fn the_ladder_is_monotone_over_every_event_sequence() {
    let mut visited = 0;
    walk(&custody_only(), &History::default(), 6, &mut visited);
    let letters = alphabet().len();
    assert_eq!(visited, (1..=6).map(|k| letters.pow(k)).sum::<usize>());
}

/// The socket write of a shaped attempt is submission evidence only: it
/// establishes `delivery_attempted`, is uncertain until a definite witness
/// answers it, and is never an acknowledgement. Each witness establishes
/// exactly one rung. Sabotage: "mark acknowledged on socket write" (the
/// shaped-attempt witness mapped to `RecipientAcknowledged`, or
/// `record_delivered` applying an acknowledgement) turns this red.
#[test]
fn a_socket_write_never_acknowledges() {
    let mut receipt = custody_only();
    assert_eq!(receipt.apply(attempted("one")), Ok(true));
    assert_eq!(receipt.rung, DeliveryRung::DeliveryAttempted);
    assert!(matches!(
        receipt.witness,
        DeliveryWitness::ShapedAttemptReleased { .. }
    ));
    assert!(receipt.uncertain() && receipt.pinned());
    assert_eq!(receipt.target_generation, Some(g("one")));

    let table = [
        (
            DeliveryWitness::InboxCommit { queued_at_ms: 1 },
            DeliveryRung::AcceptedIntoCustody,
        ),
        (
            DeliveryWitness::ShapedAttemptReleased {
                request_id: "r".into(),
                provider: "p".into(),
                at_ms: 1,
            },
            DeliveryRung::DeliveryAttempted,
        ),
        (
            DeliveryWitness::UpstreamAccepted {
                request_id: "r".into(),
                at_ms: 1,
            },
            DeliveryRung::NativeAcceptanceObserved,
        ),
        (
            DeliveryWitness::InboxDeliveredMark { delivered_at_ms: 1 },
            DeliveryRung::NativeAcceptanceObserved,
        ),
        (
            DeliveryWitness::RecipientAck { acked_at_ms: 1 },
            DeliveryRung::RecipientAcknowledged,
        ),
    ];
    for (witness, rung) in table {
        assert_eq!(witness.rung(), rung, "{witness:?}");
    }

    // The provider's 2xx is native acceptance, still not an acknowledgement.
    assert_eq!(
        receipt.apply(DeliveryEvent::Accepted {
            request_id: "req-pure".into(),
            at_ms: 3,
        }),
        Ok(true)
    );
    assert_eq!(receipt.rung, DeliveryRung::NativeAcceptanceObserved);
    assert!(!receipt.uncertain());
    assert_eq!(
        receipt.apply(DeliveryEvent::Acknowledged { acked_at_ms: 4 }),
        Ok(true)
    );
    assert_eq!(receipt.rung, DeliveryRung::RecipientAcknowledged);
}

/// Cancellation and expiry are recorded beside the ladder and never erase an
/// earlier uncertain delivery, in the resident receipt and in the receipt
/// composed with the inbox's expired metadata. Sabotage: clearing
/// `open_attempts` on `Terminated` turns this red.
#[test]
fn cancellation_or_expiry_never_erases_an_uncertain_delivery() {
    let mut receipt = custody_only();
    receipt.apply(attempted("one")).unwrap();
    receipt
        .apply(DeliveryEvent::Terminated(DeliveryTerminal::Cancelled {
            at_ms: 5,
        }))
        .unwrap();
    assert!(receipt.uncertain(), "cancellation kept the uncertainty");
    assert_eq!(
        receipt.terminal,
        Some(DeliveryTerminal::Cancelled { at_ms: 5 })
    );
    receipt
        .apply(DeliveryEvent::Terminated(DeliveryTerminal::Expired {
            at_ms: 9_000,
        }))
        .unwrap();
    assert_eq!(
        receipt.terminal,
        Some(DeliveryTerminal::Cancelled { at_ms: 5 }),
        "the first terminal fact stays"
    );
    assert!(receipt.uncertain());
    assert_eq!(receipt.rung, DeliveryRung::DeliveryAttempted);
    assert_eq!(
        receipt.apply(attempted("one")),
        Err(EvidenceRefusal::Terminal)
    );
    assert!(matches!(
        receipt.admits(&g("two")),
        Err(EvidenceRefusal::Terminal)
    ));

    // Composed with the inbox: the message expired while its attempt was
    // uncertain.
    let mut resident = custody_only();
    resident.apply(attempted("one")).unwrap();
    let meta = MessageMeta {
        id: resident.message_id.clone(),
        from: "lanes/bw-tools/sender".into(),
        to: resident.recipient.clone(),
        state: MessageState::Expired,
        queued_at: resident.queued_at,
        expires_at: resident.expires_at,
        delivered_at: None,
        acked_at: None,
        text_bytes: 0,
        text: None,
    };
    let composed = compose_receipt(&meta, Some(resident.clone()), 10_000);
    assert!(composed.uncertain(), "expiry never erases it");
    assert_eq!(composed.rung, DeliveryRung::DeliveryAttempted);
    assert_eq!(composed.target_generation, Some(g("one")));
    assert_eq!(
        composed.terminal,
        Some(DeliveryTerminal::Expired { at_ms: 9_000 })
    );
    // An acknowledged message composes to the acknowledgement, whatever the
    // resident evidence held.
    let acked = MessageMeta {
        state: MessageState::Acked,
        acked_at: Some(7),
        ..meta
    };
    let composed = compose_receipt(&acked, Some(resident), 8);
    assert_eq!(composed.rung, DeliveryRung::RecipientAcknowledged);
    assert_eq!(
        composed.witness,
        DeliveryWitness::RecipientAck { acked_at_ms: 7 }
    );
    assert!(!composed.uncertain());
}

// ---------------------------------------------------------------------------
// 2. Default-off is byte-exact on billed requests
// ---------------------------------------------------------------------------

/// With the shipped default (`[server].lane_messaging` unset = false, no M8
/// measure trace) a subscription request on either wire, with a pending
/// message and a native session, reaches the upstream byte-exact, never
/// reads the inbox and leaves no evidence. With the flag ON, the paid
/// overflow attempt (after the subscription attempt's 429), an API-key pool
/// and a Reserved booking carrier carry nothing and record no attempt: the
/// only receipt is the subscription attempt's. Sabotage: shipping
/// `ServerConfig::default()` with `lane_messaging: true` turns the first
/// byte-exact assertion red. Forcing `delivery::switched_on` alone does NOT
/// (measured): `delivery::enabled` independently keeps a flag-off daemon
/// from resolving any lane caller, so the default holds at two gates.
#[tokio::test]
async fn default_off_is_byte_exact_on_billed_requests_and_records_no_evidence() {
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let client = Client::new();
    let attempts_before = counter("lanes_delivery_attempted");

    // Flag off, Claude subscription.
    let trace = "lanes/d7/off-claude";
    let id = inbox.put(trace, "default off: never appended");
    let caps = Captures::default();
    let up = TestServer::start(upstream(caps.clone(), always_ok(), None)).await;
    let proxy = proxy_for(cfg(
        up.url(),
        vec![account("acct-1", Provider::Anthropic, oauth(TOKEN_A))],
        None,
    ))
    .await;
    let reads = inbox.reads();
    assert_eq!(
        turn(&client, &proxy, trace, Some("session-off"), &[])
            .await
            .unwrap(),
        200
    );
    assert_byte_exact(&caps.last(), TURN, "default-off is byte-exact");
    assert_eq!(inbox.reads(), reads, "the inbox was never read");
    assert!(evidence(&id).is_none(), "no evidence without delivery");
    assert_eq!(inbox.row(&id).delivered_at, None);

    // Flag off, Codex subscription.
    let codex_trace = "lanes/d7/off-codex";
    let codex_id = inbox.put(codex_trace, "nor on the codex wire");
    let codex_caps = Captures::default();
    let codex_up = TestServer::start(upstream(
        codex_caps.clone(),
        Arc::new(|_: &str, _: &[u8]| sse(CODEX_SSE)),
        None,
    ))
    .await;
    let mut codex_config = cfg(codex_up.url(), vec![codex_solo(&codex_up)], Some(false));
    codex_config.schema_version = 2;
    let codex_proxy = proxy_for(codex_config).await;
    assert_eq!(
        turn_on(
            &client,
            &codex_proxy,
            "/backend-api/codex/responses",
            codex_trace,
            Some("codex-session"),
            &[],
            CODEX_REQUEST,
        )
        .await
        .unwrap(),
        200
    );
    assert_byte_exact(&codex_caps.last(), CODEX_REQUEST, "byte-exact");
    assert_eq!(inbox.reads(), reads, "the inbox was never read");
    assert!(evidence(&codex_id).is_none());
    assert_eq!(counter("lanes_delivery_attempted"), attempts_before);
    ack(&id, trace);
    ack(&codex_id, codex_trace);

    // Flag on: the subscription attempt is shaped, the paid overflow attempt
    // after its 429 is not, and only the subscription attempt is evidence.
    let trace = "lanes/d7/overflow";
    let id = inbox.put(trace, "the paid lane never carries this");
    let caps = Captures::default();
    let reset = now_ms() / 1_000 + 900;
    let token_a = format!("Bearer {TOKEN_A}");
    let up = TestServer::start(upstream(
        caps.clone(),
        Arc::new(move |auth: &str, _: &[u8]| {
            if auth == token_a {
                Response::builder()
                    .status(429)
                    .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
                    .header("anthropic-ratelimit-unified-5h-reset", reset.to_string())
                    .header("anthropic-ratelimit-unified-5h-status", "exhausted")
                    .body(Body::from(
                        r#"{"type":"error","error":{"type":"rate_limit_error"}}"#,
                    ))
                    .unwrap()
            } else {
                ok_json()
            }
        }),
        None,
    ))
    .await;
    let mut overflow_account = account(
        "api-overflow",
        Provider::AnthropicApi,
        Credential::Apikey {
            key: "sk-d7-overflow".into(),
        },
    );
    overflow_account.plan_type = "api-overflow".into();
    overflow_account.upstream_url = Some(up.url());
    let mut config = cfg(
        up.url(),
        vec![
            account("acct-1", Provider::Anthropic, oauth(TOKEN_A)),
            overflow_account,
        ],
        Some(true),
    );
    config.api_overflow = ApiOverflowConfig {
        enabled: true,
        account: Some("api-overflow".into()),
        daily_budget_usd: 100.0,
        warmup_requests: 0,
        warmup_ms: 0,
        ..ApiOverflowConfig::default()
    };
    let proxy = proxy_for(config).await;
    assert_eq!(
        turn(&client, &proxy, trace, Some("session-paid"), &[])
            .await
            .unwrap(),
        200
    );
    let all = caps.all();
    assert_eq!(all.len(), 2, "subscription first, then the paid lane");
    assert_eq!(all[1].auth, "Bearer sk-d7-overflow");
    assert_eq!(occurrences(&all[0].body, id.0.as_bytes()), 1, "shaped");
    assert_eq!(
        occurrences(&all[1].body, b"[lanes"),
        0,
        "the paid attempt carries no block"
    );
    let canonical: serde_json::Value = serde_json::from_slice(TURN).unwrap();
    let paid: serde_json::Value = serde_json::from_slice(&all[1].body).unwrap();
    assert_eq!(paid, canonical, "the paid lane sees the canonical request");
    let receipt = evidence(&id).expect("the subscription attempt is evidence");
    assert_eq!(receipt.attempts, 1, "the paid attempt recorded nothing");
    assert_eq!(receipt.rung, DeliveryRung::DeliveryAttempted);
    match &receipt.witness {
        DeliveryWitness::ShapedAttemptReleased { provider, .. } => {
            assert_eq!(provider, &Provider::Anthropic.to_string());
        }
        other => panic!("unexpected witness {other:?}"),
    }
    assert!(
        receipt.uncertain(),
        "a 429 is not a witness this path reports: the attempt stays uncertain"
    );
    assert_eq!(
        inbox.row(&id).delivered_at,
        None,
        "an unshaped 2xx marks nothing"
    );
    assert_eq!(counter("lanes_delivery_attempted"), attempts_before + 1);
    ack(&id, trace);

    // Flag on: an API-key pool never reads the inbox and records nothing.
    let trace = "lanes/d7/api-key";
    let id = inbox.put(trace, "no subscription can carry this");
    let caps = Captures::default();
    let up = TestServer::start(upstream(caps.clone(), always_ok(), None)).await;
    let mut api = account(
        "api-1",
        Provider::AnthropicApi,
        Credential::Apikey {
            key: "sk-d7-api".into(),
        },
    );
    api.upstream_url = Some(up.url());
    let proxy = proxy_for(cfg(up.url(), vec![api], Some(true))).await;
    let reads = inbox.reads();
    turn(&client, &proxy, trace, Some("session-api"), &[])
        .await
        .unwrap();
    assert_eq!(inbox.reads(), reads, "no inbox call at all");
    for capture in caps.all() {
        assert_eq!(occurrences(&capture.body, b"[lanes"), 0, "never shaped");
    }
    assert!(evidence(&id).is_none());

    // Flag on: a Reserved booking carrier branches out before both serve
    // loops (here Reserved is unconfigured and refuses): no inbox read, no
    // evidence, nothing upstream carries a block.
    let caps = Captures::default();
    let up = TestServer::start(upstream(caps.clone(), always_ok(), None)).await;
    let proxy = proxy_for(cfg(
        up.url(),
        vec![account("acct-1", Provider::Anthropic, oauth(TOKEN_A))],
        Some(true),
    ))
    .await;
    let reads = inbox.reads();
    turn(
        &client,
        &proxy,
        trace,
        Some("session-reserved"),
        &[("x-throttle-capacity-booking", "booking-d7")],
    )
    .await
    .unwrap();
    assert_eq!(
        inbox.reads(),
        reads,
        "the Reserved branch never reads the inbox"
    );
    for capture in caps.all() {
        assert_eq!(occurrences(&capture.body, b"[lanes"), 0);
    }
    assert!(evidence(&id).is_none());
    assert_eq!(counter("lanes_delivery_attempted"), attempts_before + 1);
    ack(&id, trace);
}

// ---------------------------------------------------------------------------
// 3. A recipient generation change refuses replay
// ---------------------------------------------------------------------------

/// A message offered to native session `one` (accepted there: the provider's
/// 2xx) is repeated on `one`'s turns (the W15 contract) but never offered to
/// a replacement session `two`: `two`'s turn reaches the upstream
/// byte-exact and counts `lanes_delivery_held`. A message queued after the
/// replacement is a first offer to `two`, and stays `two`'s. The receipt
/// names the witness, the generation it was offered to and the generation
/// it was withheld from, and its log line carries no message text.
/// Sabotage: dropping the replay rule (`admits` always `Ok`) turns the
/// byte-exact assertion on `two`'s turn red.
#[tokio::test]
async fn a_recipient_generation_change_refuses_replay() {
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let client = Client::new();
    let trace = "lanes/d7/generation";
    let first = inbox.put(trace, "first: for session one only");
    let caps = Captures::default();
    let up = TestServer::start(upstream(caps.clone(), always_ok(), None)).await;
    let proxy = proxy_for(cfg(
        up.url(),
        vec![account("acct-1", Provider::Anthropic, oauth(TOKEN_A))],
        Some(true),
    ))
    .await;

    assert_eq!(
        turn(&client, &proxy, trace, Some("one"), &[])
            .await
            .unwrap(),
        200
    );
    assert_eq!(occurrences(&caps.last(), first.0.as_bytes()), 1, "offered");
    let receipt = receipt_reaches(&first, DeliveryRung::NativeAcceptanceObserved).await;
    assert_eq!(receipt.rung, DeliveryRung::NativeAcceptanceObserved);
    assert!(matches!(
        receipt.witness,
        DeliveryWitness::UpstreamAccepted { .. }
    ));
    assert_eq!(receipt.target_generation, Some(generation("one")));
    assert!(!receipt.uncertain());

    // The same generation keeps seeing it until it acknowledges.
    turn(&client, &proxy, trace, Some("one"), &[])
        .await
        .unwrap();
    assert_eq!(occurrences(&caps.last(), first.0.as_bytes()), 1, "repeated");

    // A replacement session: no blind replay.
    let held = counter("lanes_delivery_held");
    turn(&client, &proxy, trace, Some("two"), &[])
        .await
        .unwrap();
    assert_byte_exact(
        &caps.last(),
        TURN,
        "the replacement session's turn is byte-exact",
    );
    assert_eq!(counter("lanes_delivery_held"), held + 1);
    let receipt = evidence(&first).unwrap();
    assert_eq!(receipt.target_generation, Some(generation("one")));
    assert_eq!(receipt.withheld_from, Some(generation("two")));

    // A message queued after the replacement is a first offer to `two`.
    let second = inbox.put(trace, "second: a first offer to session two");
    turn(&client, &proxy, trace, Some("two"), &[])
        .await
        .unwrap();
    let body = caps.last();
    assert_eq!(occurrences(&body, second.0.as_bytes()), 1);
    assert_eq!(occurrences(&body, first.0.as_bytes()), 0, "still withheld");
    let receipt = receipt_reaches(&second, DeliveryRung::NativeAcceptanceObserved).await;
    assert_eq!(receipt.target_generation, Some(generation("two")));

    // And `one` gets its own message only.
    turn(&client, &proxy, trace, Some("one"), &[])
        .await
        .unwrap();
    let body = caps.last();
    assert_eq!(occurrences(&body, first.0.as_bytes()), 1);
    assert_eq!(occurrences(&body, second.0.as_bytes()), 0);

    // The inbox-composed receipt agrees, and acknowledgement tops it.
    let composed = inbox_receipt(&inbox.meta_of(&first), now_ms());
    assert_eq!(composed.rung, DeliveryRung::NativeAcceptanceObserved);
    assert!(composed.terminal.is_none());
    ack(&first, trace);
    let composed = inbox_receipt(&inbox.meta_of(&first), now_ms());
    assert_eq!(composed.rung, DeliveryRung::RecipientAcknowledged);
    ack(&second, trace);

    let log = logs();
    assert!(log.contains("lanes_delivery_receipt"), "{log}");
    assert!(log.contains("withheld"), "the hold is logged");
    assert!(
        log.contains(&first.0),
        "the receipt line names the message id"
    );
    assert!(
        !log.contains("for session one only"),
        "message text is never logged"
    );
}

/// After a restart the daemon holds no evidence, but the inbox's durable
/// delivery mark proves an earlier generation accepted the message. Which
/// one is unrecorded, so no session receives it again: the turn is
/// byte-exact, the hold is counted and recorded with the inbox mark as its
/// witness. A fresh message is still offered. Sabotage: treating a missing
/// receipt as a first offer (ignoring `delivered_at`) replays it.
#[tokio::test]
async fn an_inbox_delivery_mark_from_before_a_restart_is_withheld_not_replayed() {
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let client = Client::new();
    let trace = "lanes/d7/restart";
    let marked = inbox.put_delivered(trace, "delivered by the previous daemon");
    let caps = Captures::default();
    let up = TestServer::start(upstream(caps.clone(), always_ok(), None)).await;
    let proxy = proxy_for(cfg(
        up.url(),
        vec![account("acct-1", Provider::Anthropic, oauth(TOKEN_A))],
        Some(true),
    ))
    .await;
    let held = counter("lanes_delivery_held");

    turn(&client, &proxy, trace, Some("after-restart"), &[])
        .await
        .unwrap();
    assert_byte_exact(&caps.last(), TURN, "no replay of an unrecorded delivery");
    assert_eq!(counter("lanes_delivery_held"), held + 1);
    let receipt = evidence(&marked).expect("the hold is recorded");
    assert_eq!(receipt.rung, DeliveryRung::NativeAcceptanceObserved);
    assert!(matches!(
        receipt.witness,
        DeliveryWitness::InboxDeliveredMark { .. }
    ));
    assert_eq!(receipt.target_generation, None, "generation unrecorded");
    assert_eq!(receipt.withheld_from, Some(generation("after-restart")));

    let fresh = inbox.put(trace, "a fresh message after the restart");
    turn(&client, &proxy, trace, Some("after-restart"), &[])
        .await
        .unwrap();
    let body = caps.last();
    assert_eq!(occurrences(&body, fresh.0.as_bytes()), 1, "a fresh offer");
    assert_eq!(occurrences(&body, marked.0.as_bytes()), 0);
    assert_eq!(
        counter("lanes_delivery_held"),
        held + 2,
        "the marked message is withheld on every turn"
    );
    ack(&marked, trace);
    ack(&fresh, trace);
}

/// The real-path uncertainty arm: a client cancels its request while the
/// shaped attempt is in flight at the upstream (it has left Throttle; its
/// outcome is unknown). The receipt stays `delivery_attempted` and
/// uncertain, a replacement session's turn is withheld (byte-exact), and
/// the message's TTL does not erase the uncertainty in the inbox-composed
/// receipt. Sabotage: clearing open attempts when a request is dropped or
/// the message expires, or replaying an uncertain message to a new
/// generation, turns this red.
#[tokio::test]
async fn an_uncertain_attempt_survives_cancellation_and_expiry_and_holds_against_a_new_generation()
{
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let trace = "lanes/d7/uncertain";
    let id = inbox.put(trace, "in flight when the client gave up");
    let caps = Captures::default();
    let hanging = TestServer::start(upstream(
        caps.clone(),
        always_ok(),
        Some(Duration::from_secs(30)),
    ))
    .await;
    let proxy = proxy_for(cfg(
        hanging.url(),
        vec![account("acct-1", Provider::Anthropic, oauth(TOKEN_A))],
        Some(true),
    ))
    .await;
    let impatient = Client::builder()
        .timeout(Duration::from_millis(800))
        .build()
        .unwrap();
    let outcome = turn(&impatient, &proxy, trace, Some("one"), &[]).await;
    assert!(outcome.is_err(), "the client cancelled: {outcome:?}");
    assert!(
        caps.all()
            .iter()
            .any(|capture| occurrences(&capture.body, id.0.as_bytes()) == 1),
        "the shaped attempt reached the upstream"
    );
    let receipt = evidence(&id).expect("the released attempt is evidence");
    assert_eq!(receipt.rung, DeliveryRung::DeliveryAttempted);
    assert!(receipt.uncertain(), "no outcome: uncertain");
    assert!(receipt.open_attempts >= 1);
    assert_eq!(receipt.target_generation, Some(generation("one")));
    assert_eq!(inbox.row(&id).delivered_at, None);

    // A replacement session on a healthy upstream: withheld, byte-exact.
    let healthy_caps = Captures::default();
    let healthy = TestServer::start(upstream(healthy_caps.clone(), always_ok(), None)).await;
    let healthy_proxy = proxy_for(cfg(
        healthy.url(),
        vec![account("acct-2", Provider::Anthropic, oauth("d7-token-B"))],
        Some(true),
    ))
    .await;
    let held = counter("lanes_delivery_held");
    assert_eq!(
        turn(&Client::new(), &healthy_proxy, trace, Some("two"), &[])
            .await
            .unwrap(),
        200
    );
    assert_byte_exact(&healthy_caps.last(), TURN, "no blind replay");
    assert_eq!(counter("lanes_delivery_held"), held + 1);

    // The TTL passes: the composed receipt is expired AND still uncertain.
    inbox.expire_now(&id);
    let composed = inbox_receipt(&inbox.meta_of(&id), now_ms());
    assert!(matches!(
        composed.terminal,
        Some(DeliveryTerminal::Expired { .. })
    ));
    assert!(
        composed.uncertain(),
        "expiry never erases an uncertain delivery"
    );
    assert_eq!(composed.rung, DeliveryRung::DeliveryAttempted);
    assert!(
        evidence(&id).unwrap().uncertain(),
        "nor does it in the ledger"
    );
    let gauges = throttle::lane_bus::render_metrics(false);
    let uncertain: u64 = gauges
        .lines()
        .find_map(|line| line.strip_prefix("lanes_delivery_evidence_uncertain "))
        .and_then(|value| value.parse().ok())
        .unwrap();
    assert!(uncertain >= 1, "{gauges}");
    let accounts: BTreeSet<String> = caps
        .all()
        .iter()
        .filter(|capture| occurrences(&capture.body, id.0.as_bytes()) > 0)
        .map(|capture| capture.auth.clone())
        .collect();
    assert_eq!(
        accounts,
        BTreeSet::from([format!("Bearer {TOKEN_A}")]),
        "only the cancelled request's account saw the message"
    );
}

// ---------------------------------------------------------------------------
// 4. Held messages never starve fresh ones; evidence never starves delivery
// ---------------------------------------------------------------------------

/// Wait (at most 5 s) until `check` holds; the detached delivery write and
/// its repair land after the response.
async fn eventually(what: &str, check: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// A Claude subscription proxy on a healthy upstream with the flag on.
async fn healthy_proxy() -> (Captures, TestServer, TestServer) {
    let caps = Captures::default();
    let up = TestServer::start(upstream(caps.clone(), always_ok(), None)).await;
    let proxy = proxy_for(cfg(
        up.url(),
        vec![account("acct-1", Provider::Anthropic, oauth(TOKEN_A))],
        Some(true),
    ))
    .await;
    (caps, up, proxy)
}

/// Session `one` accepted a full delivery batch (`DELIVERY_MAX_MESSAGES`
/// messages) and has not acknowledged it; the user starts a replacement
/// session `two` and a fresh message arrives. The held batch sits at the head
/// of the inbox, yet `two`'s turn carries the fresh message (and none of the
/// held ones): withholding runs over the recipient's whole live window
/// before the delivery bounds apply. The same holds behind ONE held message
/// of the maximum text size, which alone fills the delivery byte bound.
/// Sabotage: reading only `DELIVERY_MAX_MESSAGES` / `DELIVERY_MAX_BYTES`
/// before withholding (the previous read) leaves `two`'s turns empty, so the
/// fresh message is never offered.
#[tokio::test]
async fn held_messages_never_starve_a_fresh_offer_after_a_session_change() {
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let client = Client::new();
    let (caps, _up, proxy) = healthy_proxy().await;

    for (trace, texts) in [
        (
            "lanes/d7/hol-batch",
            (0..DELIVERY_MAX_MESSAGES)
                .map(|n| format!("held {n}: accepted by session one"))
                .collect::<Vec<_>>(),
        ),
        ("lanes/d7/hol-big", vec!["x".repeat(INBOX_MAX_TEXT_BYTES)]),
    ] {
        let held: Vec<MessageId> = texts.iter().map(|text| inbox.put(trace, text)).collect();
        assert_eq!(
            turn(&client, &proxy, trace, Some("one"), &[])
                .await
                .unwrap(),
            200
        );
        let offered = caps.last();
        for id in &held {
            // A truncated envelope names its id twice (header and the
            // truncation line).
            assert!(
                occurrences(&offered, id.0.as_bytes()) >= 1,
                "{trace}: offered"
            );
            receipt_reaches(id, DeliveryRung::NativeAcceptanceObserved).await;
        }

        let fresh = inbox.put(trace, "fresh: queued after the replacement");
        let held_before = counter("lanes_delivery_held");
        assert_eq!(
            turn(&client, &proxy, trace, Some("two"), &[])
                .await
                .unwrap(),
            200
        );
        let body = caps.last();
        assert_eq!(
            occurrences(&body, fresh.0.as_bytes()),
            1,
            "{trace}: the fresh message reaches the replacement session past the held head: {}",
            String::from_utf8_lossy(&body)
        );
        for id in &held {
            assert_eq!(
                occurrences(&body, id.0.as_bytes()),
                0,
                "{trace}: still held"
            );
        }
        assert_eq!(
            counter("lanes_delivery_held"),
            held_before + held.len() as u64
        );
        let receipt = receipt_reaches(&fresh, DeliveryRung::NativeAcceptanceObserved).await;
        assert_eq!(receipt.target_generation, Some(generation("two")));
        for id in held.iter().chain([&fresh]) {
            ack(id, trace);
        }
    }
}

/// After a restart every delivered, unacknowledged message is withheld from
/// every session (the daemon never recorded which one accepted it). Five of
/// them, or one of maximum size, ahead of a fresh message never keep the
/// fresh one from its first offer. Sabotage: the previous fixed read (the
/// delivery bounds before withholding) carries nothing on these turns.
#[tokio::test]
async fn after_a_restart_marked_messages_never_starve_a_fresh_offer() {
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let client = Client::new();
    let (caps, _up, proxy) = healthy_proxy().await;

    for (trace, texts) in [
        (
            "lanes/d7/restart-batch",
            (0..DELIVERY_MAX_MESSAGES)
                .map(|n| format!("marked {n}: delivered by the previous daemon"))
                .collect::<Vec<_>>(),
        ),
        (
            "lanes/d7/restart-big",
            vec!["y".repeat(INBOX_MAX_TEXT_BYTES)],
        ),
    ] {
        let marked: Vec<MessageId> = texts
            .iter()
            .map(|text| inbox.put_delivered(trace, text))
            .collect();
        let fresh = inbox.put(trace, "fresh: queued after the restart");
        assert_eq!(
            turn(&client, &proxy, trace, Some("after-restart"), &[])
                .await
                .unwrap(),
            200
        );
        let body = caps.last();
        assert_eq!(
            occurrences(&body, fresh.0.as_bytes()),
            1,
            "{trace}: a fresh offer past the marked head: {}",
            String::from_utf8_lossy(&body)
        );
        for id in &marked {
            assert_eq!(occurrences(&body, id.0.as_bytes()), 0, "{trace}: withheld");
        }
        for id in marked.iter().chain([&fresh]) {
            ack(id, trace);
        }
    }
}

/// A lane that acknowledges what it is sent never runs out of evidence
/// share: more than `DELIVERY_EVIDENCE_PER_TRACE` messages, each carried,
/// accepted and then acknowledged through the inbox (as the read route
/// does), inside one TTL window, and every batch is still shaped; nothing is
/// forwarded canonical for a full ledger. The turn-delivery read sees the
/// lane's complete live window, so an acknowledged message missing from it
/// before its TTL is recorded acknowledged (`inbox_ack_observed`) and leaves
/// the lane's share. Sabotage: skipping that reconciliation fills the
/// 256-receipt share after 51 batches, and the next batch goes out canonical.
#[tokio::test]
async fn acknowledged_messages_leave_the_lane_share_so_delivery_never_stops() {
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let client = Client::new();
    let (caps, _up, proxy) = healthy_proxy().await;
    let trace = "lanes/d7/ack-share";
    let refused = counter("lanes_delivery_evidence_refused");
    let rounds = DELIVERY_EVIDENCE_PER_TRACE / DELIVERY_MAX_MESSAGES + 2;
    let mut acknowledged: Vec<MessageId> = Vec::new();

    for round in 0..rounds {
        let batch: Vec<MessageId> = (0..DELIVERY_MAX_MESSAGES)
            .map(|n| inbox.put(trace, &format!("round {round} message {n}")))
            .collect();
        assert_eq!(
            turn(&client, &proxy, trace, Some("one"), &[])
                .await
                .unwrap(),
            200
        );
        let body = caps.last();
        for id in &batch {
            assert_eq!(
                occurrences(&body, id.0.as_bytes()),
                1,
                "round {round} of {rounds}: every message of a lane that acknowledges is shaped"
            );
        }
        for id in &batch {
            receipt_reaches(id, DeliveryRung::NativeAcceptanceObserved).await;
            ack(id, trace);
        }
        acknowledged.extend(batch);
    }
    assert!(acknowledged.len() > DELIVERY_EVIDENCE_PER_TRACE);
    assert_eq!(
        counter("lanes_delivery_evidence_refused"),
        refused,
        "no attempt was refused for a full share"
    );
    // The acknowledged receipts the reconciliation saw name it as witness.
    let observed = evidence(&acknowledged[0]).expect("an acknowledged receipt is kept");
    assert_eq!(observed.rung, DeliveryRung::RecipientAcknowledged);
    assert!(matches!(
        observed.witness,
        DeliveryWitness::InboxAckObserved { .. }
    ));
    assert!(!observed.uncertain());
    // The inbox-composed view tops it with the owner's own ack witness.
    let composed = inbox_receipt(&inbox.meta_of(&acknowledged[0]), now_ms());
    assert!(matches!(
        composed.witness,
        DeliveryWitness::RecipientAck { acked_at_ms } if acked_at_ms > 0
    ));
}

/// The detached durable delivery write can be lost (a full store gate, a
/// store error); the receipt then holds an observed acceptance the inbox does
/// not. The lane's next read that withholds the message repairs the mark
/// (detached and bounded), so a later restart withholds it instead of
/// offering it to any session. A lost write is counted in
/// `lanes_delivery_mark_skipped`. Sabotage: dropping the repair leaves the
/// inbox without its mark.
#[tokio::test]
async fn a_lost_delivery_mark_is_repaired_by_the_lanes_next_read() {
    let _serial = SERIAL.lock().await;
    let inbox = harness();
    let client = Client::new();
    let (caps, _up, proxy) = healthy_proxy().await;
    let trace = "lanes/d7/mark-repair";
    let id = inbox.put(trace, "accepted while the delivery write failed");
    let skipped = counter("lanes_delivery_mark_skipped");
    *inbox.fail_mark_of.lock().unwrap() = Some(id.clone());

    assert_eq!(
        turn(&client, &proxy, trace, Some("one"), &[])
            .await
            .unwrap(),
        200
    );
    assert_eq!(occurrences(&caps.last(), id.0.as_bytes()), 1);
    receipt_reaches(&id, DeliveryRung::NativeAcceptanceObserved).await;
    eventually("the lost write is counted", || {
        counter("lanes_delivery_mark_skipped") > skipped
    })
    .await;
    assert_eq!(inbox.row(&id).delivered_at, None, "the write was lost");

    // A replacement session's turn withholds it and repairs the mark.
    assert_eq!(
        turn(&client, &proxy, trace, Some("two"), &[])
            .await
            .unwrap(),
        200
    );
    assert_byte_exact(&caps.last(), TURN, "still no replay");
    eventually("the durable mark is repaired", || {
        inbox.row(&id).delivered_at.is_some()
    })
    .await;
    assert!(inbox.fail_mark_of.lock().unwrap().is_none());
    ack(&id, trace);
}
