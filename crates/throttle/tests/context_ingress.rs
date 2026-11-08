//! Observation-ingress end-to-end (plan
//! `docs/plans/workspace-session-registry-native-resume.md` §7.2): the
//! guarded `POST /context/observe` control route against a REAL spawned
//! single-writer ingest actor and a REAL SQLCipher context store in a scratch
//! dir — auth (reused control semantics), typed refusals that persist
//! nothing, deterministic channel-full backpressure via a held SQLite write
//! lock, the durable-inbox fallback drain with its durable gap counter, and
//! the tmux observation generation lifecycle. Plus the DeepSeek DS-1a leg:
//! the REAL binary's `sessions observe --harness deepseek` leaf feeding the
//! frozen fixtures through that same live route, endpoint-first.
//!
//! Isolation: `XDG_DATA_HOME` is redirected to an auto-created scratch dir so
//! the managed-local token / install id never touch the operator's real data
//! dir; every listener binds an ephemeral loopback port; no daemon spawns and
//! nothing queries the operator's 19081/8082/8083.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};

use axum::Router;
use reqwest::Client;
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, ContextConfig, ServerConfig};
use throttle::context::inbox::{deposit, InboxBounds, INBOX_DIRNAME};
use throttle::context::ingest::{
    run_drain_tick, run_drain_tick_with_tmux, run_tmux_reconcile, spawn_ingest_with, IngestHandle,
    LivePane, PaneEnumeration, TmuxIngestContext, TmuxReconcileReport, TmuxWiring,
    INGEST_CHANNEL_CAP, SETTING_OBSERVER_GAP_COUNT,
};
use throttle::context::observation::{MAX_WIRE_BYTES, WIRE_SCHEMA};
use throttle::context::store::{ContextStore, TmuxObservationRow};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::proxy::{create_control_app_with_context_ingest, Runtime};
use throttle::state::StateStore;
use throttle::tmux_topology::{
    TmuxError, PANE_OPT_RESUME_REF, PANE_OPT_SESSION_ULID, PANE_OPT_TERMINAL_BINDING,
    PANE_OPT_WORKSPACE,
};

const KEY: &str = "context-ingress-remote-key";

/// Serialize tests: process env (`XDG_DATA_HOME`) is shared state.
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn isolate_data_dir() {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    let dir = DIR.get_or_init(|| {
        let p =
            std::env::temp_dir().join(format!("throttle-context-ingress-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&p).unwrap();
        p
    });
    std::env::set_var("XDG_DATA_HOME", dir);
}

/// Fresh private scratch dir for one store; removed on success paths.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "throttle_context_ingress_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
                .expect("chmod scratch dir");
        }
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
}

fn oauth_account(name: &str) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "pro".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: "context-ingress-access".into(),
            refresh_token: "context-ingress-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

fn config(context_enabled: bool) -> Config {
    Config {
        server: ServerConfig {
            upstream_url: "http://127.0.0.1:9".into(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            remote_key: Some(KEY.into()),
            ..ServerConfig::default()
        },
        accounts: vec![oauth_account("context-ingress-acct")],
        config_file: PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 4,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: ContextConfig {
            enabled: context_enabled,
            ..Default::default()
        },
        tier_targets: Default::default(),
    }
}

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
        format!("http://127.0.0.1:{}/context/observe", self.addr.port())
    }
}

/// Build a control app carrying the injected ingest handle.
fn control_app(context_enabled: bool, handle: Option<IngestHandle>) -> Router {
    let runtime = Arc::new(Runtime::new());
    create_control_app_with_context_ingest(
        config(context_enabled),
        StateStore::new_empty(),
        &runtime,
        handle,
    )
    .expect("control app builds")
}

/// A valid 26-char Crockford ULID event id, unique per index.
fn evt(i: u64) -> String {
    format!("{i:026}")
}

fn wire_body(event_id: &str, native_id: &str) -> Vec<u8> {
    serde_json::json!({
        "schema": WIRE_SCHEMA,
        "version": 1,
        "eventId": event_id,
        "harness": "claude",
        "nativeSessionId": native_id,
        "eventKind": "startup",
        "origin": "hook",
        "cwd": "/tmp/throttle-context-ingress/project",
        "clientVersion": "2.1.232",
        "tmux": { "environment": "/tmp/tmux-1000/default,12345,0", "paneId": "%7" },
        "observedMs": 1_755_200_000_000u64
    })
    .to_string()
    .into_bytes()
}

const NATIVE_A: &str = "6ba7b810-9dad-11d1-80b4-00c04fd430c8";
const NATIVE_B: &str = "6ba7b811-9dad-11d1-80b4-00c04fd430c8";
const NATIVE_C: &str = "6ba7b812-9dad-11d1-80b4-00c04fd430c8";

/// Raw keyed read-only oracle: how many rows a table holds.
fn table_count(dir: &Path, table: &str) -> u32 {
    let conn = ContextStore::open_read_only(dir).expect("read-only open");
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))
        .expect("count")
}

/// Read one settings value the way production readers (`doctor`) do: through
/// a SEPARATE read-only connection, never the daemon's write handle.
fn read_setting(dir: &Path, key: &str) -> Option<String> {
    let conn = ContextStore::open_read_only(dir).expect("read-only open");
    conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |row| {
        row.get(0)
    })
    .ok()
}

/// Raw keyed WRITE connection using the store's own keyfile — the lock-holder
/// side door for the channel-full leg (`tests/context_store.rs` pattern; the
/// double-quoted raw-key pragma form is load-bearing).
fn keyed_conn(dir: &Path) -> rusqlite::Connection {
    let key_hex = std::fs::read_to_string(dir.join("context.key")).expect("read keyfile");
    let conn = rusqlite::Connection::open(dir.join("context.sqlite")).expect("raw open");
    conn.execute_batch(&format!("PRAGMA key = \"x'{}'\";", key_hex.trim()))
        .expect("apply key");
    conn.execute_batch("PRAGMA busy_timeout=100;")
        .expect("busy timeout");
    conn
}

/// An oversize POST has two legitimate refusal shapes: the typed HTTP
/// refusal, or a connection abort while the client is still writing the
/// body (the server's early close raced the write — observed as
/// `BrokenPipe` on loaded runners, nightly 31979137383). Returns `None`
/// for the abort shape; the caller still asserts nothing persisted.
async fn post_refusal_tolerating_abort(
    client: &Client,
    url: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> Option<(u16, serde_json::Value)> {
    let mut req = client.post(url).body(body);
    if let Some(t) = token {
        req = req.header("x-api-key", t);
    }
    match req.send().await {
        Ok(resp) => {
            let status = resp.status().as_u16();
            let text = resp.text().await.unwrap_or_default();
            let json = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
            Some((status, json))
        }
        Err(error) => {
            assert!(
                error.is_request(),
                "an oversize send may only fail as a transport abort, got: {error:?}"
            );
            None
        }
    }
}

async fn post(
    client: &Client,
    url: &str,
    token: Option<&str>,
    body: Vec<u8>,
) -> (u16, serde_json::Value) {
    let mut req = client.post(url).body(body);
    if let Some(t) = token {
        req = req.header("x-api-key", t);
    }
    let resp = req.send().await.expect("request reached the server");
    let status = resp.status().as_u16();
    let text = resp.text().await.unwrap_or_default();
    let json = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    (status, json)
}

// ===========================================================================
// (a) + (b): authorized observe round trip, idempotent redelivery, and the
// reused control auth semantics.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn observe_endpoint_round_trips_idempotently_and_requires_the_control_bearer() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("roundtrip");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let handle = spawn_ingest_with(
        store,
        scratch.path().join(INBOX_DIRNAME),
        InboxBounds::default(),
        None,
    );
    let server = TestServer::start(control_app(true, Some(handle))).await;
    let client = Client::new();

    // (b) missing bearer refuses with the reused control semantics.
    let (status, _body) = post(&client, &server.url(), None, wire_body(&evt(1), NATIVE_A)).await;
    assert_eq!(status, 401, "no bearer must be 401");
    let (status, _body) = post(
        &client,
        &server.url(),
        Some("wrong-token"),
        wire_body(&evt(1), NATIVE_A),
    )
    .await;
    assert_eq!(status, 401, "a wrong bearer must be 401");
    assert_eq!(
        table_count(scratch.path(), "sessions"),
        0,
        "an unauthorized submission persists nothing"
    );

    // (a) authorized observe mints once.
    let (status, body) = post(
        &client,
        &server.url(),
        Some(KEY),
        wire_body(&evt(1), NATIVE_A),
    )
    .await;
    assert_eq!(status, 200, "authorized observe succeeds: {body}");
    assert_eq!(body["schema"], "throttle.session-observation-reply");
    assert_eq!(body["version"], 1);
    assert_eq!(body["minted"], true);
    let ulid = body["sessionUlid"].as_str().expect("ulid").to_owned();
    let alias = body["alias"].as_str().expect("alias").to_owned();
    assert!(!alias.is_empty());

    // Redelivery of the SAME eventId: same identity, no second session, and
    // minted=false marks it as a redelivery rather than a fresh mint.
    let (status, body) = post(
        &client,
        &server.url(),
        Some(KEY),
        wire_body(&evt(1), NATIVE_A),
    )
    .await;
    assert_eq!(status, 200);
    assert_eq!(body["sessionUlid"], ulid.as_str());
    assert_eq!(body["alias"], alias.as_str());
    assert_eq!(body["minted"], false);
    assert_eq!(
        table_count(scratch.path(), "sessions"),
        1,
        "redelivery must not mint a second session"
    );
}

// ===========================================================================
// (c) disabled config: typed refusal.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn disabled_config_refuses_with_a_typed_404() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("disabled");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let handle = spawn_ingest_with(
        store,
        scratch.path().join(INBOX_DIRNAME),
        InboxBounds::default(),
        None,
    );
    // The handle exists, but the config gate fires first.
    let server = TestServer::start(control_app(false, Some(handle))).await;
    let client = Client::new();

    let (status, body) = post(
        &client,
        &server.url(),
        Some(KEY),
        wire_body(&evt(2), NATIVE_A),
    )
    .await;
    assert_eq!(status, 404, "disabled context is a 404-equivalent: {body}");
    assert_eq!(body["schema"], "throttle.session-observation-reply");
    assert_eq!(body["error"]["kind"], "disabled");
    assert_eq!(
        table_count(scratch.path(), "sessions"),
        0,
        "a disabled surface persists nothing"
    );
}

// ===========================================================================
// (d) oversize body + (e) planted content field: refusals persist nothing.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn oversize_and_content_carrying_bodies_refuse_and_persist_nothing() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("refusals");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let handle = spawn_ingest_with(
        store,
        scratch.path().join(INBOX_DIRNAME),
        InboxBounds::default(),
        None,
    );
    let server = TestServer::start(control_app(true, Some(handle))).await;
    let client = Client::new();

    // (d) one byte past the wire bound: the TYPED TooLarge refusal — or the
    // server's early close aborting the write mid-body (both refuse; the
    // zero-persistence assertions below bind either way).
    match post_refusal_tolerating_abort(
        &client,
        &server.url(),
        Some(KEY),
        vec![b'x'; MAX_WIRE_BYTES + 1],
    )
    .await
    {
        Some((status, body)) => {
            assert_eq!(status, 400, "oversize refuses: {body}");
            assert_eq!(body["error"]["kind"], "wire");
        }
        None => eprintln!("oversize (+1) refused at the transport (early close)"),
    }
    // Far past the bound: the transport cap answers before the handler — or
    // aborts the write outright.
    match post_refusal_tolerating_abort(
        &client,
        &server.url(),
        Some(KEY),
        vec![b'x'; MAX_WIRE_BYTES * 4],
    )
    .await
    {
        Some((status, _body)) => assert_eq!(
            status, 413,
            "a grossly oversize body is cut at the transport"
        ),
        None => eprintln!("oversize (4x) refused at the transport (early close)"),
    }

    // (e) a planted content-bearing field refuses NAMING ONLY THE FIELD.
    // Fresh client: the oversize legs above can leave reqwest's pooled
    // connection half-closed by the server's early abort, and a pooled reuse
    // then fails this ordinary-sized send with a BodyWrite BrokenPipe before
    // the request exists (nightly 32043887664, tests/context_ingress.rs:289).
    // A new pool removes that DEF-601-class race without loosening one assert:
    // this leg still demands the full typed 400 naming the planted field.
    let client = Client::new();
    let mut planted: serde_json::Value =
        serde_json::from_slice(&wire_body(&evt(3), NATIVE_A)).expect("wire json");
    planted["prompt"] = serde_json::json!("SECRET-PAYLOAD-CONTENT");
    let (status, body) = post(
        &client,
        &server.url(),
        Some(KEY),
        planted.to_string().into_bytes(),
    )
    .await;
    assert_eq!(status, 400, "planted field refuses: {body}");
    assert_eq!(body["error"]["kind"], "wire");
    let detail = body["error"]["detail"].as_str().unwrap_or_default();
    assert!(
        detail.contains("prompt"),
        "the refusal names the field: {detail}"
    );
    assert!(
        !body.to_string().contains("SECRET"),
        "planted content must never echo: {body}"
    );

    assert_eq!(
        table_count(scratch.path(), "sessions"),
        0,
        "refused observations persist nothing"
    );
    assert_eq!(
        table_count(scratch.path(), "native_observations"),
        0,
        "refused observations record no observation row"
    );
}

// ===========================================================================
// (f) channel-full backpressure: a stalled consumer (held SQLite write lock)
// fills the bounded channel; the endpoint answers 503 so clients fall back to
// the inbox.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_channel_answers_503_for_the_inbox_fallback() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("backpressure");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let handle = spawn_ingest_with(
        store,
        scratch.path().join(INBOX_DIRNAME),
        InboxBounds::default(),
        None,
    );
    let server = TestServer::start(control_app(true, Some(handle.clone()))).await;
    let client = Client::new();

    // Stall the actor: hold an IMMEDIATE write transaction on the store's own
    // database through the raw keyed side door. The actor's next
    // `observe_native` blocks on its 5 s busy timeout.
    let lock_holder = keyed_conn(scratch.path());
    lock_holder
        .execute_batch("BEGIN IMMEDIATE;")
        .expect("hold the write lock");

    // Fill the bounded channel. One message may be in flight (blocked on the
    // lock), so refusal must come by INGEST_CHANNEL_CAP + 2 submissions.
    let mut refused_at = None;
    for i in 0..(INGEST_CHANNEL_CAP + 2) {
        if handle.try_submit(wire_body(&evt(100), NATIVE_A)).is_none() {
            refused_at = Some(i);
            break;
        }
    }
    let refused_at = refused_at.expect("a bounded channel must refuse when the consumer stalls");
    assert!(
        refused_at <= INGEST_CHANNEL_CAP + 1,
        "refusal must come at capacity, not after: {refused_at}"
    );

    let (status, body) = post(
        &client,
        &server.url(),
        Some(KEY),
        wire_body(&evt(100), NATIVE_A),
    )
    .await;
    assert_eq!(status, 503, "a full channel is the inbox-fallback signal");
    assert_eq!(body["error"]["kind"], "busy");

    // Release the lock so the actor's backlog drains during teardown.
    lock_holder.execute_batch("ROLLBACK;").expect("release");
}

// ===========================================================================
// (g) durable-inbox fallback: published records drain idempotently; a poison
// record counts one durable gap and the drain continues.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inbox_fallback_drains_idempotently_and_counts_poison_as_a_durable_gap() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("inbox");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let inbox = scratch.path().join(INBOX_DIRNAME);
    let bounds = InboxBounds::default();

    for (i, native) in [(10u64, NATIVE_A), (11, NATIVE_B), (12, NATIVE_C)] {
        deposit(&inbox, &bounds, &evt(i), &wire_body(&evt(i), native)).expect("publish");
    }
    // A duplicate publish of a queued id is idempotent, not a second record.
    deposit(&inbox, &bounds, &evt(10), &wire_body(&evt(10), NATIVE_A)).expect("duplicate publish");

    // One deterministic drain tick — the exact code the actor runs.
    let report = run_drain_tick(&store, &inbox, &bounds, 10_000);
    assert_eq!(report.committed, 3, "all published records resolve");
    assert_eq!(report.gaps, 0);
    assert_eq!(
        read_setting(scratch.path(), SETTING_OBSERVER_GAP_COUNT),
        None,
        "no gap counter appears while nothing was dropped"
    );
    assert_eq!(table_count(scratch.path(), "sessions"), 3);

    // Redelivering the same records is idempotent: same sessions, no gaps.
    for (i, native) in [(10u64, NATIVE_A), (11, NATIVE_B), (12, NATIVE_C)] {
        deposit(&inbox, &bounds, &evt(i), &wire_body(&evt(i), native)).expect("republish");
    }
    let report = run_drain_tick(&store, &inbox, &bounds, 11_000);
    assert_eq!(report.committed, 3);
    assert_eq!(table_count(scratch.path(), "sessions"), 3, "idempotent");

    // A poison record (valid name, unparseable bytes) is ONE durable gap and
    // the drain continues past it to the good record in the same tick.
    deposit(&inbox, &bounds, &evt(13), b"{\"not\":\"an observation\"}").expect("publish poison");
    deposit(&inbox, &bounds, &evt(14), &wire_body(&evt(14), NATIVE_A)).expect("publish good");
    let report = run_drain_tick(&store, &inbox, &bounds, 12_000);
    assert_eq!(report.gaps, 1, "the poison record is one gap");
    assert_eq!(report.committed, 1, "the drain continues past the poison");
    assert_eq!(
        read_setting(scratch.path(), SETTING_OBSERVER_GAP_COUNT),
        Some("1".to_owned()),
        "the gap counter is durable"
    );
}

// ===========================================================================
// (h) duplicate %0 panes across two server generations never collide, and
// ending stale generations ends exactly the dead one.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn duplicate_pane_ids_across_generations_never_collide_and_end_exactly_the_dead_one() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("tmux");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");

    let row = |observation_id: &str, generation: &str| TmuxObservationRow {
        observation_id: observation_id.to_owned(),
        host_instance_id: "host-1".to_owned(),
        uid: 1000,
        socket_name: "default".to_owned(),
        server_generation: generation.to_owned(),
        tmux_session_id: "$1".to_owned(),
        tmux_session_name: "main".to_owned(),
        tmux_window_id: "@1".to_owned(),
        tmux_window_index: 0,
        tmux_pane_id: "%0".to_owned(),
        tmux_pane_index: 0,
        pane_tty: Some("/dev/pts/7".to_owned()),
        pane_pid: Some(4242),
        observed_ms: 5_000,
        metadata_json: None,
    };
    let dead = evt(20);
    let live = evt(21);
    store
        .record_tmux_observation(&row(&dead, "default:100"), 5_000)
        .expect("record dead-generation pane");
    store
        .record_tmux_observation(&row(&live, "default:200"), 5_000)
        .expect("record live-generation pane");
    assert_eq!(
        table_count(scratch.path(), "tmux_observations"),
        2,
        "the same %0 pane on two generations is two rows, never a collision"
    );

    let ended = store
        .end_stale_tmux_generations("host-1", &["default:200".to_owned()], 6_000)
        .expect("end stale generations");
    assert_eq!(ended, 1, "exactly the dead generation ends");

    let conn = ContextStore::open_read_only(scratch.path()).expect("read-only");
    let ended_id: String = conn
        .query_row(
            "SELECT observation_id FROM tmux_observations WHERE ended_ms IS NOT NULL",
            [],
            |r| r.get(0),
        )
        .expect("one ended row");
    assert_eq!(ended_id, dead, "the DEAD generation's row is the ended one");
    let live_open: u32 = conn
        .query_row(
            "SELECT COUNT(*) FROM tmux_observations WHERE ended_ms IS NULL",
            [],
            |r| r.get(0),
        )
        .expect("live count");
    assert_eq!(live_open, 1, "the live generation's row stays open");

    // Idempotent: a second identical pass ends nothing further.
    let ended = store
        .end_stale_tmux_generations("host-1", &["default:200".to_owned()], 7_000)
        .expect("second pass");
    assert_eq!(ended, 0);
}

// ===========================================================================
// The PRODUCTION handle lookup: with no injected handle, the handler reads
// the process-global installed handle (`install_context_ingest`) — proving
// the daemon wiring path, not only the test-injection path.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn installed_global_handle_serves_the_endpoint_when_none_is_injected() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("global");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let handle = spawn_ingest_with(
        store,
        scratch.path().join(INBOX_DIRNAME),
        InboxBounds::default(),
        None,
    );
    let client = Client::new();

    // No injected handle and no installed handle: typed 503.
    let server = TestServer::start(control_app(true, None)).await;
    let (status, body) = post(
        &client,
        &server.url(),
        Some(KEY),
        wire_body(&evt(30), NATIVE_A),
    )
    .await;
    assert_eq!(
        status, 503,
        "no ingress running is the inbox signal: {body}"
    );
    assert_eq!(body["error"]["kind"], "unavailable");

    // Install the production-global handle: the SAME app now serves.
    assert!(throttle::proxy::install_context_ingest(handle));
    let (status, body) = post(
        &client,
        &server.url(),
        Some(KEY),
        wire_body(&evt(30), NATIVE_A),
    )
    .await;
    assert_eq!(status, 200, "the installed global handle serves: {body}");
    assert_eq!(body["minted"], true);

    // Uninstall drops the last sender; leave the process clean for siblings.
    throttle::proxy::uninstall_context_ingest();
}

// ===========================================================================
// tmux hint ingestion (Wave 8 wiring): a committed observation whose wire
// carries the {"v":1,"tmux":{...}} hint lands a hint-grade tmux_observations
// row through a PURE $TMUX parse — no tmux server exists anywhere near these
// tests — and the periodic reconcile drives generation ending, binding links,
// and pane-option repair through injected seams.
// ===========================================================================

/// Wire body with an explicit tmux hint (or none).
fn wire_body_with(event_id: &str, native_id: &str, tmux: Option<(&str, &str)>) -> Vec<u8> {
    let mut body = serde_json::json!({
        "schema": WIRE_SCHEMA,
        "version": 1,
        "eventId": event_id,
        "harness": "claude",
        "nativeSessionId": native_id,
        "eventKind": "startup",
        "origin": "hook",
        "cwd": "/tmp/throttle-context-ingress/project",
        "clientVersion": "2.1.232",
        "observedMs": 1_755_200_000_000u64
    });
    if let Some((environment, pane)) = tmux {
        body["tmux"] = serde_json::json!({ "environment": environment, "paneId": pane });
    }
    body.to_string().into_bytes()
}

/// One tmux_observations row projected to its identifying columns.
#[allow(clippy::type_complexity)]
fn tmux_row_by_observation(
    dir: &Path,
    observation_id: &str,
) -> (
    String,
    String,
    String,
    String,
    String,
    u32,
    Option<i64>,
    Option<String>,
) {
    let conn = ContextStore::open_read_only(dir).expect("read-only open");
    conn.query_row(
        "SELECT host_instance_id, socket_name, server_generation, tmux_session_id, \
                tmux_pane_id, uid, ended_ms, metadata_json \
         FROM tmux_observations WHERE observation_id = ?1",
        [observation_id],
        |r| {
            Ok((
                r.get(0)?,
                r.get(1)?,
                r.get(2)?,
                r.get(3)?,
                r.get(4)?,
                r.get(5)?,
                r.get(6)?,
                r.get(7)?,
            ))
        },
    )
    .expect("tmux observation row")
}

/// The minted (ulid, alias) for one native session id.
fn session_identity(dir: &Path, native_id: &str) -> (String, String) {
    let conn = ContextStore::open_read_only(dir).expect("read-only open");
    conn.query_row(
        "SELECT s.ulid, s.alias FROM sessions s \
         JOIN harness_bindings b ON b.session_ulid = s.ulid \
         WHERE b.native_id = ?1",
        [native_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .expect("session identity")
}

/// Raw-insert one ACTIVE imported terminal binding (the importer's own path
/// is covered by `tests/workspace_import.rs`; this wiring test needs only a
/// matching durable row).
fn insert_active_binding(
    dir: &Path,
    workspace_key: &str,
    binding_id: &str,
    socket_name: &str,
    session_name: &str,
) {
    let conn = keyed_conn(dir);
    conn.execute(
        "INSERT INTO workspace_terminal_bindings(\
             workspace_key, binding_id, manifest_relpath, manifest_sha256, \
             entry_sha256, declared_socket_name, declared_session_name, \
             relative_cwd, expected_harnesses_json, state, imported_ms, \
             updated_ms, retired_ms) \
         VALUES (?1, ?2, '.vscode/terminals.json', ?3, ?3, ?4, ?5, NULL, '[]', \
                 'active', 1000, 1000, NULL)",
        rusqlite::params![
            workspace_key,
            binding_id,
            "a".repeat(64),
            socket_name,
            session_name
        ],
    )
    .expect("insert active binding");
}

#[test]
fn hint_carrying_drain_records_a_hint_grade_tmux_row() {
    let scratch = Scratch::new("tmuxhint");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let inbox = scratch.path().join(INBOX_DIRNAME);
    let bounds = InboxBounds::default();
    let ctx = TmuxIngestContext {
        host_instance_id: "host-h1".to_owned(),
        uid: 1234,
    };

    // The $TMUX-style env string is fixture-built; nothing here ever spawns
    // tmux — the drain path derives the generation by pure parse.
    let env = "/tmp/tmux-1000/hint-sock,4242,3";
    deposit(
        &inbox,
        &bounds,
        &evt(55),
        &wire_body_with(&evt(55), NATIVE_A, Some((env, "%9"))),
    )
    .expect("publish hint observation");
    let report = run_drain_tick_with_tmux(&store, &inbox, &bounds, 10_000, Some(&ctx));
    assert_eq!(report.committed, 1);
    assert_eq!(table_count(scratch.path(), "tmux_observations"), 1);

    let (host, socket, generation, session_id, pane, uid, ended, metadata) =
        tmux_row_by_observation(scratch.path(), &evt(55));
    assert_eq!(host, "host-h1");
    assert_eq!(socket, "hint-sock");
    assert_eq!(
        generation, "hint-sock:4242",
        "generation derives from $TMUX"
    );
    assert_eq!(session_id, "$3", "$TMUX's third field is the session id");
    assert_eq!(pane, "%9");
    assert_eq!(uid, 1234);
    assert_eq!(ended, None, "a fresh hint row lands live");
    let metadata: serde_json::Value =
        serde_json::from_str(metadata.as_deref().expect("metadata")).expect("metadata json");
    assert_eq!(metadata["v"], 1);
    assert_eq!(metadata["source"], "hint", "the grade marker is durable");
    assert_eq!(metadata["socketPath"], "/tmp/tmux-1000/hint-sock");

    // Redelivery is idempotent on the observation id.
    deposit(
        &inbox,
        &bounds,
        &evt(55),
        &wire_body_with(&evt(55), NATIVE_A, Some((env, "%9"))),
    )
    .expect("republish");
    run_drain_tick_with_tmux(&store, &inbox, &bounds, 11_000, Some(&ctx));
    assert_eq!(table_count(scratch.path(), "tmux_observations"), 1);

    // Without a tmux context (the plain tick), a hint records no row.
    deposit(
        &inbox,
        &bounds,
        &evt(56),
        &wire_body_with(&evt(56), NATIVE_B, Some((env, "%2"))),
    )
    .expect("publish");
    let report = run_drain_tick(&store, &inbox, &bounds, 12_000);
    assert_eq!(report.committed, 1);
    assert_eq!(table_count(scratch.path(), "tmux_observations"), 1);

    // A hintless observation records nothing even with a context.
    deposit(
        &inbox,
        &bounds,
        &evt(57),
        &wire_body_with(&evt(57), NATIVE_C, None),
    )
    .expect("publish");
    let report = run_drain_tick_with_tmux(&store, &inbox, &bounds, 13_000, Some(&ctx));
    assert_eq!(report.committed, 1);
    assert_eq!(table_count(scratch.path(), "tmux_observations"), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn actor_endpoint_path_records_the_hint_through_injected_wiring() {
    let scratch = Scratch::new("tmuxactor");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let ctx = TmuxIngestContext {
        host_instance_id: "host-e1".to_owned(),
        uid: 77,
    };
    let resolved = ctx.clone();
    // Injected wiring: the context is a fixture, the enumeration reports
    // itself INCOMPLETE (so the startup reconcile must not end anything),
    // and the projector is inert — no tmux server, no install id.
    let wiring = TmuxWiring {
        resolve_context: Box::new(move || Some(resolved)),
        enumerate: Box::new(|| PaneEnumeration {
            panes: Vec::new(),
            complete: false,
        }),
        project: Box::new(|_, _, _| Ok(())),
    };
    let handle = spawn_ingest_with(
        store,
        scratch.path().join(INBOX_DIRNAME),
        InboxBounds::default(),
        Some(wiring),
    );

    let env = "/tmp/tmux-1000/actor-sock,314,0";
    let rx = handle
        .try_submit(wire_body_with(&evt(60), NATIVE_C, Some((env, "%2"))))
        .expect("submit");
    let reply = rx.await.expect("reply").expect("ok");
    assert!(reply.minted);

    // The hint row is committed before the reply is sent.
    let (host, socket, generation, session_id, pane, uid, ended, _metadata) =
        tmux_row_by_observation(scratch.path(), &evt(60));
    assert_eq!(host, "host-e1");
    assert_eq!(socket, "actor-sock");
    assert_eq!(generation, "actor-sock:314");
    assert_eq!(session_id, "$0");
    assert_eq!(pane, "%2");
    assert_eq!(uid, 77);
    assert_eq!(
        ended, None,
        "an incomplete enumeration never ends generations"
    );
    drop(handle);
}

#[test]
fn reconcile_ends_stale_generations_links_bound_panes_and_repairs_options() {
    let scratch = Scratch::new("tmuxreconcile");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let inbox = scratch.path().join(INBOX_DIRNAME);
    let bounds = InboxBounds::default();
    let ctx = TmuxIngestContext {
        host_instance_id: "host-r1".to_owned(),
        uid: 1000,
    };

    // Two sessions observed on the SAME socket across two server
    // generations: pid 200 is (per the enumeration below) still live, pid
    // 100 died with the old server.
    deposit(
        &inbox,
        &bounds,
        &evt(50),
        &wire_body_with(
            &evt(50),
            NATIVE_A,
            Some(("/tmp/tmux-1000/reconsock,200,1", "%7")),
        ),
    )
    .expect("publish live-generation observation");
    deposit(
        &inbox,
        &bounds,
        &evt(51),
        &wire_body_with(
            &evt(51),
            NATIVE_B,
            Some(("/tmp/tmux-1000/reconsock,100,1", "%3")),
        ),
    )
    .expect("publish stale-generation observation");
    let report = run_drain_tick_with_tmux(&store, &inbox, &bounds, 10_000, Some(&ctx));
    assert_eq!(report.committed, 2);
    assert_eq!(table_count(scratch.path(), "tmux_observations"), 2);
    let (ulid_a, alias_a) = session_identity(scratch.path(), NATIVE_A);
    insert_active_binding(scratch.path(), "wsk", "b1", "reconsock", "agents");

    let live_pane = |session_ulid: Option<String>| LivePane {
        socket_path: "/tmp/tmux-1000/reconsock".to_owned(),
        socket_name: "reconsock".to_owned(),
        server_generation: "reconsock:200".to_owned(),
        session_name: "agents".to_owned(),
        pane_id: "%7".to_owned(),
        session_ulid,
    };
    type ProjectionCall = (String, String, Vec<(String, String)>);
    let projections: std::cell::RefCell<Vec<ProjectionCall>> = std::cell::RefCell::new(Vec::new());
    let mut project = |socket: &str, pane: &str, opts: &[(String, String)]| {
        projections
            .borrow_mut()
            .push((socket.to_owned(), pane.to_owned(), opts.to_vec()));
        Ok::<(), TmuxError>(())
    };

    // An INCOMPLETE enumeration must skip the stale-generation pass.
    let report = run_tmux_reconcile(
        &store,
        &ctx,
        20_000,
        &mut PaneEnumeration::default,
        &mut project,
    );
    assert_eq!(
        report,
        TmuxReconcileReport {
            generations_ended: 0,
            links_recorded: 0,
            panes_repaired: 0,
            end_skipped_incomplete: true,
        },
        "no generation may end on partial evidence"
    );

    // Complete enumeration: generation 100 ends, and the pane whose option
    // names the observed session links to the matching active binding.
    let enumeration = PaneEnumeration {
        panes: vec![live_pane(Some(ulid_a.clone()))],
        complete: true,
    };
    let report = run_tmux_reconcile(
        &store,
        &ctx,
        21_000,
        &mut || enumeration.clone(),
        &mut project,
    );
    assert_eq!(
        report.generations_ended, 1,
        "exactly the dead generation ends"
    );
    assert_eq!(report.links_recorded, 1);
    assert_eq!(report.panes_repaired, 0);
    assert!(!report.end_skipped_incomplete);
    {
        let conn = ContextStore::open_read_only(scratch.path()).expect("read-only");
        let ended_id: String = conn
            .query_row(
                "SELECT observation_id FROM tmux_observations WHERE ended_ms IS NOT NULL",
                [],
                |r| r.get(0),
            )
            .expect("one ended row");
        assert_eq!(
            ended_id,
            evt(51),
            "the dead generation's row is the ended one"
        );
        let (link_ulid, wk, bid, obs_id, source): (String, String, String, String, String) = conn
            .query_row(
                "SELECT session_ulid, workspace_key, binding_id, tmux_observation_id, \
                        source FROM session_terminal_links",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .expect("one link row");
        assert_eq!(link_ulid, ulid_a);
        assert_eq!(wk, "wsk");
        assert_eq!(bid, "b1");
        assert_eq!(obs_id, evt(50), "the link anchors on the live observation");
        assert_eq!(source, "reconcile");
    }

    // Idempotent: the identical pass ends nothing more and links nothing new.
    let report = run_tmux_reconcile(
        &store,
        &ctx,
        22_000,
        &mut || enumeration.clone(),
        &mut project,
    );
    assert_eq!(report.generations_ended, 0);
    assert_eq!(
        report.links_recorded, 0,
        "replayed links insert no second row"
    );
    assert_eq!(table_count(scratch.path(), "session_terminal_links"), 1);
    assert!(
        projections.borrow().is_empty(),
        "option-carrying panes are not repaired"
    );

    // Repair: the SAME pane with its @throttle_session_ulid option deleted
    // is re-projected from the store's latest observation of that
    // (generation, pane), through the injected projector seam.
    let enumeration = PaneEnumeration {
        panes: vec![live_pane(None)],
        complete: true,
    };
    let report = run_tmux_reconcile(
        &store,
        &ctx,
        23_000,
        &mut || enumeration.clone(),
        &mut project,
    );
    assert_eq!(report.panes_repaired, 1);
    assert_eq!(
        report.links_recorded, 0,
        "repair projects; it does not link"
    );
    let (socket, pane, opts) = projections.borrow_mut().pop().expect("one projection");
    assert!(projections.borrow().is_empty());
    assert_eq!(socket, "/tmp/tmux-1000/reconsock");
    assert_eq!(pane, "%7");
    assert_eq!(
        opts,
        vec![
            (PANE_OPT_SESSION_ULID.to_owned(), ulid_a.clone()),
            (PANE_OPT_RESUME_REF.to_owned(), alias_a.clone()),
            (PANE_OPT_WORKSPACE.to_owned(), "wsk".to_owned()),
            (PANE_OPT_TERMINAL_BINDING.to_owned(), "b1".to_owned()),
        ],
        "the repair re-projects identity plus the matched binding coordinates"
    );
}

// ===========================================================================
// DeepSeek hook ingestion end-to-end (deepseek-integration DS-1a): the REAL
// binary's `sessions observe --harness deepseek` leaf → the REAL control
// route → the REAL ingest actor → the store. Fixture-driven and
// endpoint-first (the CLI's durable inbox stays untouched), with the frozen
// NEGATIVE session-end fixture dying at the leaf's discard boundary.
// ===========================================================================

/// One frozen DeepSeek fixture's vendor `event` payload
/// (tests/fixtures/context/deepseek/; each fixture's `_meta` names its
/// sources and fidelity — SHAPED in the dsh bridge's Claude-hooks stdin
/// dialect, no credentialed dsh has fired a live hook yet).
fn deepseek_fixture_event(name: &str) -> serde_json::Value {
    let path = format!(
        "{}/tests/fixtures/context/deepseek/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let fixture: serde_json::Value =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"));
    fixture
        .get("event")
        .unwrap_or_else(|| panic!("{name}: fixture lost its event"))
        .clone()
}

/// Config for the spawned CLI: its control plane IS the ephemeral test
/// server, and `remote_key` matches the control app's `ControlAuth`.
fn write_cli_config(root: &Path, control_port: u16) -> PathBuf {
    let path = root.join("config.toml");
    std::fs::write(
        &path,
        format!(
            r#"schema_version = 3

[server]
host = "127.0.0.1"
control_port = {control_port}
remote_key = "{KEY}"

[context]
enabled = true

[[accounts]]
name = "fixture"
provider = "local"
upstream_url = "http://127.0.0.1:9"
model = "fixture"
credential_source = "none"
credential_id = "none:fixture"
"#
        ),
    )
    .expect("write cli config");
    path
}

/// Run the REAL binary's hidden observe leaf with `stdin_bytes` piped in,
/// scratch-isolated exactly like `tests/context_adapters.rs`.
fn run_observe_cli(
    root: &Path,
    config: &Path,
    harness: &str,
    stdin_bytes: &[u8],
) -> std::process::Output {
    use std::io::Write as _;
    let mut child = std::process::Command::new(cargo_bin_exe_throttle())
        .arg("--config")
        .arg(config)
        .args(["sessions", "observe", "--harness", harness])
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("HOME", root.join("home"))
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .current_dir(root)
        .spawn()
        .expect("spawn throttle binary");
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(stdin_bytes)
        .expect("write stdin");
    child.wait_with_output().expect("observe leaf exits")
}

/// How many bindings the store holds for one (harness, native id) identity.
fn binding_count(dir: &Path, harness: &str, native_id: &str) -> u32 {
    let conn = ContextStore::open_read_only(dir).expect("read-only open");
    conn.query_row(
        "SELECT COUNT(*) FROM harness_bindings WHERE harness = ?1 AND native_id = ?2",
        [harness, native_id],
        |r| r.get(0),
    )
    .expect("binding count")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deepseek_observe_leaf_commits_through_the_real_control_route() {
    let _guard = TEST_LOCK.lock().await;
    isolate_data_dir();
    let scratch = Scratch::new("deepseek_e2e");
    let store = ContextStore::open(scratch.path(), 1_000).expect("open store");
    let handle = spawn_ingest_with(
        store,
        scratch.path().join(INBOX_DIRNAME),
        InboxBounds::default(),
        None,
    );
    let server = TestServer::start(control_app(true, Some(handle))).await;
    let cli_root = scratch.path().join("cli");
    std::fs::create_dir_all(&cli_root).expect("create cli root");
    let config_path = write_cli_config(&cli_root, server.addr.port());

    // The frozen startup fixture commits endpoint-first through the live
    // route: exit 0, silent stdout, no inbox deposit, one bound identity.
    let event = deepseek_fixture_event("session-start.startup.json");
    let native_id = event["session_id"]
        .as_str()
        .expect("fixture session_id")
        .to_owned();
    let stdin = serde_json::to_vec(&event).expect("event bytes");
    let root = cli_root.clone();
    let cfg = config_path.clone();
    let output =
        tokio::task::spawn_blocking(move || run_observe_cli(&root, &cfg, "deepseek", &stdin))
            .await
            .expect("observe worker");
    assert_eq!(
        output.status.code(),
        Some(0),
        "exit 0 always: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stdout.is_empty(),
        "the observe leaf must write NO stdout byte: {}",
        String::from_utf8_lossy(&output.stdout)
    );
    let cli_user_dir = cli_root
        .join("data")
        .join("throttle")
        .join("context")
        .join(throttle::config::context_user_component());
    assert!(
        !cli_user_dir.join(INBOX_DIRNAME).exists(),
        "a committed observation must never touch the durable inbox"
    );
    let log = std::fs::read_to_string(cli_user_dir.join("observe-diagnostics.log"))
        .expect("diagnostics log");
    assert!(log.contains("committed alias="), "log: {log}");
    assert_eq!(
        binding_count(scratch.path(), "deepseek", &native_id),
        1,
        "the actor committed exactly the fixture identity"
    );
    assert_eq!(table_count(scratch.path(), "sessions"), 1);

    // The frozen NEGATIVE fixture (the measured dsh bridge event set has no
    // SessionEnd — pinned-cli-facts `hooks.events`) dies at the leaf's
    // discard boundary: exit 0, nothing new in the store, still no inbox.
    let end = deepseek_fixture_event("session-end.json");
    let stdin = serde_json::to_vec(&end).expect("event bytes");
    let root = cli_root.clone();
    let cfg = config_path.clone();
    let output =
        tokio::task::spawn_blocking(move || run_observe_cli(&root, &cfg, "deepseek", &stdin))
            .await
            .expect("observe worker");
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
    assert_eq!(
        table_count(scratch.path(), "sessions"),
        1,
        "the negative fixture must not mint a session"
    );
    assert!(
        !cli_user_dir.join(INBOX_DIRNAME).exists(),
        "a discard must never deposit"
    );
    let log = std::fs::read_to_string(cli_user_dir.join("observe-diagnostics.log"))
        .expect("diagnostics log");
    assert!(log.contains("discarded:unknown-event"), "log: {log}");
}

/// `CARGO_BIN_EXE_throttle` resolved once to an absolute path. Cargo already
/// hands an absolute path (this is then a no-op); Bazel hands one relative to
/// the runfiles root the test starts in (tools/bazel/rust_tests.bzl), which a
/// child spawned with `current_dir(...)` would resolve against its own
/// directory.
#[allow(dead_code)]
fn cargo_bin_exe_throttle() -> &'static str {
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        std::fs::canonicalize(env!("CARGO_BIN_EXE_throttle"))
            .expect("CARGO_BIN_EXE_throttle names the built binary")
            .into_os_string()
            .into_string()
            .expect("the binary's path is UTF-8")
    })
}
