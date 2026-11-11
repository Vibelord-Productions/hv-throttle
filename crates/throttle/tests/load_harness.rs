//! Load / soak harness — the standing regression gate for admission behavior
//! (plan §8.7).
//!
//! It stands up:
//!   * a localhost mock upstream that streams realistic Anthropic SSE and, per
//!     account, scripts rotating 429 rate-limit windows (with real
//!     `anthropic-ratelimit-*` reset headers), so the proxy's per-account
//!     failover + cooldown path is exercised end to end;
//!   * a real `throttle` app (`create_app_with_state`) backed by 9 mock
//!     accounts and a deliberately small pool `max_in_flight` so the
//!     PoolController fair queue is the binding constraint under load;
//!   * 30+ concurrent SSE sessions of mixed length driven closed-loop for a
//!     bounded run, split into an *interactive* cohort (many single-in-flight
//!     traces) and a *swarm* cohort (a few traces each holding a deep backlog).
//!
//! Gates asserted (all under `--ignored`, so a soak never runs in the normal
//! suite and can never flake it):
//!   1. zero client-visible errors at target load;
//!   2. fair-share — no flow is starved when a few swarm traces hold deep
//!      backlogs (per-trace round-robin makes workload labels irrelevant);
//!   3. no unbounded memory growth (RSS plateaus after warmup);
//!   4. bounded state-store write amplification (durable writes are coalesced
//!      by the 100 ms writer, so physical writes track wall-clock time, not
//!      request volume).
//!
//! Run the quick gate:
//!     cargo test --test load_harness -- --ignored --nocapture
//! Run a real soak (e.g. 30 min) by raising the duration:
//!     LOAD_HARNESS_SECS=1800 cargo test --test load_harness -- --ignored --nocapture
//!
//! Everything is deterministic in structure (fixed cohorts, scripted windows);
//! only wall-clock timing varies, and every threshold below carries a wide
//! margin so the gate is a genuine regression signal, not a coin flip.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use futures_util::StreamExt;
use reqwest::Client;
use tokio::net::TcpListener;

use throttle::config::{
    AccountConfig, Config, PoolConfig, PoolsConfig, ServerConfig, TrafficControlConfig,
};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::state::StateStore;

// ---------------------------------------------------------------------------
// Tunables
// ---------------------------------------------------------------------------

const NUM_ACCOUNTS: usize = 9; // matches the plan's "9+ subscription accounts"
const POOL_MAX_IN_FLIGHT: usize = 8; // small => the fair queue is the bottleneck
const INTERACTIVE_TRACES: usize = 6; // one single-in-flight session each
const SWARM_TRACES: usize = 4; // few traces...
const SWARM_DEPTH_PER_TRACE: usize = 6; // ...each flooding a deep in-flight backlog
                                        // => 6 + 4*6 = 30 concurrent sessions.
const WARMUP: Duration = Duration::from_millis(6000); // let the AIMD rpm ramp lift

// Scripted rate-limit windows: at most COOL_K of NUM_ACCOUNTS accounts are in a
// 429 window at any instant, so ample healthy capacity always remains and the
// client never sees an error — only the failover/cooldown machinery is
// stressed. Kept to a single rotating account so the scripted windows exercise
// failover without starving the pool.
const COOL_PERIOD_MS: u128 = 1500;
const COOL_K: usize = 1;

fn run_secs() -> u64 {
    // Default is a quick regression gate; a real soak sets LOAD_HARNESS_SECS.
    // The shipped Interactive-profile AIMD ramps rpm slowly, so a short run
    // measures a mid-ramp operating point (honest, but throughput is higher on
    // a long soak).
    std::env::var("LOAD_HARNESS_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20)
}

// ---------------------------------------------------------------------------
// Test server plumbing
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

// ---------------------------------------------------------------------------
// Mock upstream: realistic streaming SSE + scripted per-account 429 windows
// ---------------------------------------------------------------------------

#[derive(Default)]
struct UpstreamStats {
    ok: AtomicU64,
    throttled: AtomicU64,
    max_concurrent: AtomicUsize,
    concurrent: AtomicUsize,
    seq: AtomicU64,
}

fn account_index_from_auth(headers: &axum::http::HeaderMap) -> Option<usize> {
    let tok = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))?;
    tok.strip_prefix("tok-acct-").and_then(|n| n.parse().ok())
}

/// Rotating cooling schedule: account `i` is cooling when its slot lands in the
/// first `COOL_K` positions of an `NUM_ACCOUNTS`-wide window that advances every
/// `COOL_PERIOD_MS`. This bounds simultaneous cooling accounts to `COOL_K`.
fn account_cooling(i: usize, start: Instant) -> bool {
    let epoch = (start.elapsed().as_millis() / COOL_PERIOD_MS) as usize;
    ((i + epoch) % NUM_ACCOUNTS) < COOL_K
}

fn make_mock_upstream(stats: Arc<UpstreamStats>, start: Instant) -> Router {
    let handler_stats = stats.clone();
    let count_stats = stats.clone();
    Router::new()
        .route(
            "/v1/messages",
            post(move |req: Request| upstream_messages(req, handler_stats.clone(), start)),
        )
        .route(
            "/v1/messages/count_tokens",
            post(move || {
                count_stats.ok.fetch_add(0, Ordering::Relaxed);
                async { axum::Json(serde_json::json!({ "input_tokens": 42 })) }
            }),
        )
}

async fn upstream_messages(req: Request, stats: Arc<UpstreamStats>, start: Instant) -> Response {
    let idx = account_index_from_auth(req.headers()).unwrap_or(usize::MAX);

    // Scripted 429 window for this account.
    if idx != usize::MAX && account_cooling(idx, start) {
        stats.throttled.fetch_add(1, Ordering::Relaxed);
        // Short reset (~2s) so the proxy sets a brief cooldown and the account
        // rejoins the pool — we are stressing failover, not disabling accounts.
        let reset = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + 2;
        return Response::builder()
            .status(429)
            .header("content-type", "application/json")
            .header("anthropic-ratelimit-unified-5h-utilization", "1.0")
            .header("anthropic-ratelimit-unified-5h-reset", reset.to_string())
            .header("retry-after", "2")
            .body(Body::from(
                serde_json::to_vec(&serde_json::json!({
                    "type": "error",
                    "error": {"type": "rate_limit_error", "message": "slow down"}
                }))
                .unwrap(),
            ))
            .unwrap();
    }

    // Track live concurrency at the upstream for the report.
    let now = stats.concurrent.fetch_add(1, Ordering::AcqRel) + 1;
    stats.max_concurrent.fetch_max(now, Ordering::AcqRel);
    stats.ok.fetch_add(1, Ordering::Relaxed);

    // Mixed length: cycle deltas so sessions vary from short to long.
    let n = stats.seq.fetch_add(1, Ordering::Relaxed);
    let deltas = [4usize, 8, 14, 20][(n % 4) as usize];

    let stats_end = stats.clone();
    let body = async_stream::stream! {
        yield Ok::<_, std::io::Error>(bytes::Bytes::from_static(
            b"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_load\",\"usage\":{\"input_tokens\":21,\"output_tokens\":1}}}\n\n\
              event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
        ));
        for i in 0..deltas {
            // A small per-chunk gap makes the stream realistic and holds the
            // pool slot long enough for genuine contention to form.
            tokio::time::sleep(Duration::from_millis(2)).await;
            let _ = i;
            yield Ok(bytes::Bytes::from_static(
                b"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"tok \"}}\n\n",
            ));
            if i % 8 == 7 {
                yield Ok(bytes::Bytes::from_static(b"event: ping\ndata: {\"type\":\"ping\"}\n\n"));
            }
        }
        yield Ok(bytes::Bytes::from_static(
            b"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n\
              event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":37}}\n\n\
              event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n\
              data: [DONE]\n\n",
        ));
        stats_end.concurrent.fetch_sub(1, Ordering::AcqRel);
    };

    Response::builder()
        .status(200)
        .header("content-type", "text/event-stream")
        .body(Body::from_stream(body))
        .unwrap()
}

// ---------------------------------------------------------------------------
// Config: N accounts, small pool max_in_flight, generous queue
// ---------------------------------------------------------------------------

fn mock_accounts() -> Vec<AccountConfig> {
    (0..NUM_ACCOUNTS)
        .map(|i| AccountConfig {
            fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
            name: format!("acct-{i}"),
            plan_type: "pro".into(),
            provider: Provider::Anthropic,
            credential: Some(Credential::Oauth(OAuthCredential {
                email: None,
                access_token: format!("tok-acct-{i}"),
                refresh_token: "refresh".into(),
                expires_at: u64::MAX / 2, // never triggers a refresh
                id_token: None,
                chatgpt_account_id: None,
                chatgpt_account_is_fedramp: false,
                kimi_device_id: None,
            })),
            broker_lease: None,
            upstream_url: None,
            model: None,
        })
        .collect()
}

fn load_traffic_control() -> TrafficControlConfig {
    // Preserve the shipped admission behavior; only make the pool ceiling the
    // binding constraint (raising queue capacity/wait so parked work is served,
    // never rejected) — this raises effective capacity, never lowers it.
    TrafficControlConfig {
        max_in_flight: POOL_MAX_IN_FLIGHT,
        queue_capacity: 8192,
        queue_wait_ms: 120_000,
        ..TrafficControlConfig::default()
    }
}

fn load_config(upstream_url: String, config_file: std::path::PathBuf) -> Config {
    let mut pools = PoolsConfig::default();
    pools.claude = PoolConfig {
        traffic_control: load_traffic_control(),
        ..pools.claude
    };
    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: mock_accounts(),
        config_file,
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

// ---------------------------------------------------------------------------
// Metrics
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Samples {
    latencies_ms: Vec<f64>,
    errors: u64,
    completed: u64,
}

#[derive(Clone, Default)]
struct Metrics {
    interactive: Arc<Mutex<Samples>>,
    swarm: Arc<Mutex<Samples>>,
}

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return f64::NAN;
    }
    let rank = (p / 100.0 * (sorted.len() as f64 - 1.0)).round() as usize;
    sorted[rank.min(sorted.len() - 1)]
}

async fn one_request(client: &Client, url: &str, trace: &str) -> Result<f64, String> {
    let started = Instant::now();
    let resp = client
        .post(url)
        .header("content-type", "application/json")
        .header("accept", "text/event-stream")
        .header("x-throttle-trace", trace)
        .body(r#"{"model":"claude-opus-4-5","max_tokens":64,"stream":true,"messages":[{"role":"user","content":"hi"}]}"#)
        .send()
        .await
        .map_err(|e| format!("send: {e}"))?;
    if resp.status() != 200 {
        return Err(format!("status {}", resp.status()));
    }
    // Drain the full SSE body — a session is not "done" until the stream ends.
    let mut saw_stop = false;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| format!("body: {e}"))?;
        if chunk
            .windows(b"message_stop".len())
            .any(|w| w == b"message_stop")
        {
            saw_stop = true;
        }
    }
    if !saw_stop {
        return Err("truncated stream (no message_stop)".into());
    }
    Ok(started.elapsed().as_secs_f64() * 1000.0)
}

fn record(bucket: &Arc<Mutex<Samples>>, r: Result<f64, String>, warm: bool) {
    let mut s = bucket.lock().unwrap();
    match r {
        Ok(ms) => {
            s.completed += 1;
            if warm {
                s.latencies_ms.push(ms);
            }
        }
        Err(_) => s.errors += 1,
    }
}

// ---------------------------------------------------------------------------
// Memory + state-store write sampling
// ---------------------------------------------------------------------------

fn rss_bytes() -> u64 {
    // /proc/self/statm: field 2 (0-indexed 1) is resident set size in pages.
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap_or_default();
    let pages: u64 = statm
        .split_whitespace()
        .nth(1)
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    pages * 4096
}

/// Poll the state file's mtime; each distinct modification timestamp is one
/// physical durable write. Coalescing by the 100 ms writer means this count
/// tracks wall-clock time, not request volume.
fn spawn_write_sampler(
    path: std::path::PathBuf,
    stop: Arc<std::sync::atomic::AtomicBool>,
) -> std::thread::JoinHandle<u64> {
    std::thread::spawn(move || {
        let mut seen: std::collections::HashSet<u128> = std::collections::HashSet::new();
        while !stop.load(Ordering::Relaxed) {
            if let Ok(meta) = std::fs::metadata(&path) {
                if let Ok(mt) = meta.modified() {
                    if let Ok(d) = mt.duration_since(UNIX_EPOCH) {
                        seen.insert(d.as_nanos());
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        seen.len() as u64
    })
}

// ---------------------------------------------------------------------------
// The gate
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "heavy load/soak harness — run explicitly with --ignored (plan §8.7)"]
async fn load_harness_regression_gate() {
    let duration = Duration::from_secs(run_secs());
    let start = Instant::now();

    // Mock upstream.
    let ustats = Arc::new(UpstreamStats::default());
    let upstream = TestServer::start(make_mock_upstream(ustats.clone(), start)).await;

    // Real state store on a temp file so the durable writer thread runs and we
    // can measure write amplification.
    let state_path = std::env::temp_dir().join(format!(
        "throttle-load-{}-{}.json",
        std::process::id(),
        start.elapsed().as_nanos()
    ));
    let _ = std::fs::remove_file(&state_path);
    let state = StateStore::load(&state_path);

    // Config file on disk (attachment inventory reads it; empty is fine here).
    let cfg_path =
        std::env::temp_dir().join(format!("throttle-load-cfg-{}.toml", std::process::id()));
    std::fs::write(&cfg_path, "schema_version = 1\n").unwrap();

    let cfg = load_config(upstream.url(), cfg_path.clone());
    let (app, _creds, _tel) = create_app_with_state(cfg, state, None).unwrap();
    let proxy = TestServer::start(app).await;
    let url = format!("{}/v1/messages", proxy.url());

    let client = Client::builder()
        .pool_max_idle_per_host(64)
        .timeout(Duration::from_secs(180))
        .build()
        .unwrap();

    let metrics = Metrics::default();
    let deadline = start + WARMUP + duration;
    let warm_from = start + WARMUP;

    let stop_sampler = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler_start = Instant::now();
    let write_handle = spawn_write_sampler(state_path.clone(), stop_sampler.clone());

    let mut tasks = Vec::new();

    // Interactive cohort: each its own trace, strictly one request in flight,
    // closed loop. These are the sessions whose latency must stay healthy.
    for t in 0..INTERACTIVE_TRACES {
        let client = client.clone();
        let url = url.clone();
        let bucket = metrics.interactive.clone();
        let trace = format!("interactive-{t}");
        tasks.push(tokio::spawn(async move {
            while Instant::now() < deadline {
                let warm = Instant::now() >= warm_from;
                let r = one_request(&client, &url, &trace).await;
                record(&bucket, r, warm);
            }
        }));
    }

    // Swarm cohort: a few traces, each holding a deep backlog of concurrent
    // in-flight requests (all `SWARM_DEPTH_PER_TRACE` share one session trace,
    // so this cohort competes for the fair queue as `SWARM_TRACES` traces, not
    // as many). This is the load that saturates the pool.
    for t in 0..SWARM_TRACES {
        for _d in 0..SWARM_DEPTH_PER_TRACE {
            let client = client.clone();
            let url = url.clone();
            let bucket = metrics.swarm.clone();
            let session_trace = format!("swarm-session-{t}");
            tasks.push(tokio::spawn(async move {
                while Instant::now() < deadline {
                    let warm = Instant::now() >= warm_from;
                    let r = one_request(&client, &url, &session_trace).await;
                    record(&bucket, r, warm);
                }
            }));
        }
    }

    let total_sessions = INTERACTIVE_TRACES + SWARM_TRACES * SWARM_DEPTH_PER_TRACE;
    assert!(
        total_sessions >= 30,
        "harness must drive 30+ concurrent sessions (got {total_sessions})"
    );

    // Sample memory after warmup and again at the end.
    tokio::time::sleep_until(tokio::time::Instant::from_std(
        warm_from + Duration::from_millis(200),
    ))
    .await;
    let rss_warm = rss_bytes();

    for task in tasks {
        task.await.unwrap();
    }
    let rss_end = rss_bytes();

    stop_sampler.store(true, Ordering::Relaxed);
    let sampler_secs = sampler_start.elapsed().as_secs_f64();
    let physical_writes = write_handle.join().unwrap();

    // ---- Collect ----
    let (mut inter, mut swarm) = {
        let i = metrics.interactive.lock().unwrap();
        let s = metrics.swarm.lock().unwrap();
        (
            (i.latencies_ms.clone(), i.errors, i.completed),
            (s.latencies_ms.clone(), s.errors, s.completed),
        )
    };
    inter.0.sort_by(|a, b| a.partial_cmp(b).unwrap());
    swarm.0.sort_by(|a, b| a.partial_cmp(b).unwrap());

    let (i_lat, i_err, i_done) = inter;
    let (s_lat, s_err, s_done) = swarm;
    let total_done = i_done + s_done;
    let total_err = i_err + s_err;
    let secs = duration.as_secs_f64();
    let throughput = total_done as f64 / (secs + WARMUP.as_secs_f64());

    let i_p50 = percentile(&i_lat, 50.0);
    let i_p95 = percentile(&i_lat, 95.0);
    let i_p99 = percentile(&i_lat, 99.0);
    let s_p50 = percentile(&s_lat, 50.0);
    let s_p95 = percentile(&s_lat, 95.0);

    let rss_growth_mb = (rss_end as i64 - rss_warm as i64) as f64 / (1024.0 * 1024.0);
    // Two views of amplification:
    //  * writes/sec is the true invariant — the 100 ms writer coalesces all
    //    churn into <=10 durable writes/sec regardless of request volume.
    //  * writes/req is informational (falls as throughput rises).
    let write_rate = physical_writes as f64 / sampler_secs.max(0.001);
    let write_amp = if total_done > 0 {
        physical_writes as f64 / total_done as f64
    } else {
        f64::INFINITY
    };

    eprintln!("\n================ THROTTLE LOAD HARNESS ================");
    eprintln!(
        "accounts={NUM_ACCOUNTS} pool_max_in_flight={POOL_MAX_IN_FLIGHT} sessions={total_sessions} run={:.1}s (+{:.1}s warmup)",
        secs,
        WARMUP.as_secs_f64()
    );
    eprintln!(
        "requests: completed={total_done} errors={total_err}  throughput={throughput:.1} req/s  upstream_max_concurrent={}",
        ustats.max_concurrent.load(Ordering::Relaxed)
    );
    eprintln!(
        "upstream: ok={} throttled(429)={}",
        ustats.ok.load(Ordering::Relaxed),
        ustats.throttled.load(Ordering::Relaxed)
    );
    eprintln!(
        "interactive latency ms: p50={i_p50:.0} p95={i_p95:.0} p99={i_p99:.0}  (n={}, errors={i_err})",
        i_lat.len()
    );
    eprintln!(
        "swarm       latency ms: p50={s_p50:.0} p95={s_p95:.0}  (n={}, errors={s_err})",
        s_lat.len()
    );
    eprintln!(
        "memory: rss_warm={:.0}MB rss_end={:.0}MB growth={rss_growth_mb:.1}MB",
        rss_warm as f64 / 1048576.0,
        rss_end as f64 / 1048576.0
    );
    eprintln!(
        "state-store: physical_writes={physical_writes} over {sampler_secs:.1}s => {write_rate:.1} writes/s ({write_amp:.4} writes/req)"
    );
    eprintln!("=======================================================\n");

    // ---- Gates ----
    // 1. Zero client-visible errors at target load.
    assert_eq!(
        total_err, 0,
        "client-visible errors under scripted 429/failover load (interactive={i_err}, swarm={s_err})"
    );
    assert!(total_done > 0, "no requests completed");
    assert!(
        !i_lat.is_empty(),
        "no interactive latency samples collected"
    );
    assert!(!s_lat.is_empty(), "no swarm latency samples collected");

    // 2. Fair-share: a saturating swarm cannot starve the many shallow flows.
    // Per-trace round-robin gives each interactive trace (depth 1) an equal
    // slot turn, while each swarm trace's deep per-trace backlog inflates its
    // OWN latency, not the shallow traces'. Cohort names are descriptive and
    // never influence queue rank. The latency comparison is a structural
    // consequence of backlog depth, not an interactive reservation.
    assert!(
        i_p95 < s_p95,
        "fair-share violated: interactive p95 ({i_p95:.0}ms) >= swarm p95 ({s_p95:.0}ms)"
    );
    if s_lat.len() >= 10 {
        assert!(
            i_p95 <= s_p50,
            "fair-share weak: interactive p95 ({i_p95:.0}ms) should be <= swarm p50 ({s_p50:.0}ms)"
        );
    }

    // 3. No unbounded memory growth after warmup. Wide margin; the load is
    // bounded so RSS should plateau.
    assert!(
        rss_growth_mb < 192.0,
        "possible memory growth: RSS grew {rss_growth_mb:.1}MB after warmup"
    );

    // 4. Bounded state-store write amplification. The true invariant is that
    // durable writes are coalesced by the 100 ms writer to <=10/s REGARDLESS of
    // request volume — so the physical write RATE, not the count, is the gate.
    // (writes/req is reported but not asserted: it is only meaningful once
    // throughput has ramped, which a 15 s run only partially does.)
    assert!(
        write_rate < 15.0,
        "state-store write amplification unbounded: {write_rate:.1} writes/s (coalescing target is ~10/s)"
    );

    // Cleanup (best effort).
    let _ = std::fs::remove_file(&state_path);
    let _ = std::fs::remove_file(&cfg_path);
}
