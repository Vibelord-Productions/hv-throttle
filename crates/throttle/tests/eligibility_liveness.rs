//! 0.3.1-C eligibility-liveness fleet-case detectors.
//!
//! Three fleet-observed liveness cases that the existing suites did not pin
//! (see docs/v1/assessments/eligibility-liveness-sweep-a3abbca0.md §4):
//!
//! 1. COLD RESTART re-eligibility: a daemon restart with persisted-but-EXPIRED
//!    ineligibility state (past cooldown deadline, past-reset exhaustion
//!    windows) must come back eligible without any traffic or operator action.
//!    `tests/state_durability_characterization.rs` proves durable-verdict and
//!    ephemeral-counter behavior across reload, but not expired-state
//!    re-eligibility. The control twin proves the positive is not vacuous: an
//!    UNEXPIRED cooldown stays binding across the same reload.
//! 2. DISTINCT-SESSION SPREAD at the serve boundary: K distinct session
//!    fingerprints against state-equal idle accounts must land on more than
//!    one account (extends the router-unit rotation pin
//!    `optimal_fresh_pool_rotates_placements_across_sessions`, DEF-572, to the
//!    real serve loop). The control twin proves one session's follow-ups stay
//!    sticky — spread must never mean per-request churn.
//!
//! All assertions are deterministic decisions (which bearer served, which
//! account picked); no timing thresholds. The high-concurrency permit
//! conservation cases live in `crates/hv-inference/src/admission/limiter.rs` unit
//! tests (PR-CI unit tier).

use std::collections::HashSet;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use reqwest::Client;
use serde_json::json;
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, PoolsConfig, RoutingStrategy, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::router::pick_account;
use throttle::state::{RateLimitInfo, StateStore};

// ---------------------------------------------------------------------------
// Shared fixtures
// ---------------------------------------------------------------------------

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// Unique on-disk path per test; cleaned up by `Cleanup` on drop.
fn temp_state_path(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut p = std::env::temp_dir();
    p.push(format!(
        "throttle_eligibility_{tag}_{}_{nanos}.json",
        std::process::id()
    ));
    p
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
        let _ = std::fs::remove_file(self.0.with_extension("tmp"));
    }
}

fn oauth_account(name: &str, token: &str) -> AccountConfig {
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
            access_token: token.into(),
            refresh_token: "eligibility-refresh".into(),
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

/// An exhausted-then-lapsed provider record: both windows fully used, both
/// resets already in the PAST. After a restart this must read as fresh — a
/// lapsed window is capacity we already paid for.
fn lapsed_exhaustion(now: u64) -> RateLimitInfo {
    RateLimitInfo {
        utilization_5h: Some(1.0),
        reset_5h: Some(now.saturating_sub(60)),
        status_5h: Some("exhausted".to_owned()),
        utilization_7d: Some(1.0),
        reset_7d: Some(now.saturating_sub(30)),
        status_7d: Some("exhausted".to_owned()),
        updated_ms: now.saturating_mul(1_000),
        ..Default::default()
    }
}

// ---------------------------------------------------------------------------
// 1. Cold-restart re-eligibility
// ---------------------------------------------------------------------------

#[test]
fn restart_with_expired_cooldown_and_expired_windows_reloads_eligible() {
    let path = temp_state_path("expired");
    let _c = Cleanup(path.clone());

    {
        let store = StateStore::load(&path);
        // A short cooldown that will be EXPIRED (but still persisted verbatim)
        // by the time the "restarted daemon" reloads below.
        store.set_cooldown("acct-cold", 5);
        assert!(
            store.account_states()["acct-cold"].cooldown_until_ms > 0,
            "fixture must persist a real cooldown deadline"
        );
        store.update_rate_limits("acct-cold", lapsed_exhaustion(now_secs()));
        store.flush_sync();
    }

    // Let the 5 ms deadline lapse; the reload below is the restart.
    std::thread::sleep(Duration::from_millis(50));

    let reloaded = StateStore::load(&path);
    assert!(
        reloaded.is_available("acct-cold"),
        "expired cooldown must not survive as ineligibility across a restart"
    );
    assert!(
        !reloaded.is_exhausted("acct-cold"),
        "past-reset exhaustion windows must read as lapsed, not binding"
    );

    let snap = reloaded.routing_snapshot();
    let data = &snap.accounts["acct-cold"];
    assert!(
        data.available,
        "routing snapshot must mark the reloaded account available"
    );
    assert!(
        !data.exhausted,
        "routing snapshot must not resurrect a lapsed exhaustion window"
    );

    let accounts = vec![oauth_account("acct-cold", "token-cold")];
    let picked = pick_account(
        &accounts,
        &reloaded,
        &snap,
        None,
        &HashSet::new(),
        600_000,
        0,
        RoutingStrategy::Carousel,
        0,
        None,
    );
    assert_eq!(
        picked.map(|a| a.name.as_str()),
        Some("acct-cold"),
        "the router must admit the account immediately after restart"
    );
}

#[test]
fn restart_with_active_cooldown_stays_ineligible_until_expiry() {
    let path = temp_state_path("active");
    let _c = Cleanup(path.clone());

    {
        let store = StateStore::load(&path);
        // Ten minutes: still binding long after the reload below.
        store.set_cooldown("acct-cooling", 600_000);
        store.flush_sync();
    }

    let reloaded = StateStore::load(&path);
    assert!(
        !reloaded.is_available("acct-cooling"),
        "an unexpired cooldown must survive a restart as real ineligibility"
    );
    let snap = reloaded.routing_snapshot();
    assert!(
        !snap.accounts["acct-cooling"].available,
        "routing snapshot must keep the cooling account out"
    );

    let accounts = vec![
        oauth_account("acct-cooling", "token-cooling"),
        oauth_account("acct-fresh", "token-fresh"),
    ];
    let picked = pick_account(
        &accounts,
        &reloaded,
        &snap,
        None,
        &HashSet::new(),
        600_000,
        0,
        RoutingStrategy::Carousel,
        0,
        None,
    );
    assert_eq!(
        picked.map(|a| a.name.as_str()),
        Some("acct-fresh"),
        "routing must fail over to the fresh sibling, not the cooling account"
    );

    let only_cooling = vec![oauth_account("acct-cooling", "token-cooling")];
    let picked = pick_account(
        &only_cooling,
        &reloaded,
        &snap,
        None,
        &HashSet::new(),
        600_000,
        0,
        RoutingStrategy::Carousel,
        0,
        None,
    );
    assert!(
        picked.is_none(),
        "with every account cooling the router must admit nobody"
    );
}

// ---------------------------------------------------------------------------
// 2. Distinct-session spread at the serve boundary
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

/// Mock upstream that records the bearer of every served request and answers
/// a minimal successful message for all of them (state-equal accounts stay
/// state-equal: every lane sees only 200s with no rate-limit headers).
fn recording_upstream(bearers: Arc<Mutex<Vec<String>>>) -> Router {
    Router::new().route(
        "/v1/messages",
        post(move |req: Request| {
            let bearers = Arc::clone(&bearers);
            async move {
                let auth = req
                    .headers()
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_owned();
                bearers.lock().unwrap().push(auth);
                Response::builder()
                    .status(200)
                    .header("content-type", "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            "id": "msg_ok",
                            "type": "message",
                            "role": "assistant",
                            "model": "claude-fable-5",
                            "content": [{"type": "text", "text": "ok"}],
                            "usage": {"input_tokens": 1, "output_tokens": 1}
                        }))
                        .unwrap(),
                    ))
                    .unwrap()
            }
        }),
    )
}

/// Optimal-strategy config: rotation on exact ties is the mechanism under
/// test (DEF-572), and three token-distinct but state-equal OAuth accounts
/// are an exact tie.
fn spread_cfg(upstream_url: String) -> Config {
    let mut pools = PoolsConfig::default();
    // Deepen the per-account RPM burst bucket (default initial_rpm 20 =>
    // 3-token burst depth) so four fast same-session follow-ups are not
    // RPM-paced off their placed lane: this pair of detectors pins SESSION
    // placement semantics (rotation on new sessions, stickiness within one),
    // not the separately-pinned pacing yield (DEF-565/DEF-566 suites).
    pools.claude.traffic_control.initial_rpm_per_account = 100;
    pools.claude.traffic_control.max_rpm_per_account = 600;
    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            routing_strategy: RoutingStrategy::Optimal,
            request_timeout_secs: 2,
            max_startup_wait_ms: 0,
            ..ServerConfig::default()
        },
        accounts: vec![
            oauth_account("acct-1", "spread-token-1"),
            oauth_account("acct-2", "spread-token-2"),
            oauth_account("acct-3", "spread-token-3"),
        ],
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

/// One session = one (system, first-user-message) pair; the serve loop's
/// fingerprint is derived from exactly that content (`router::fingerprint`).
async fn post_session(client: &Client, proxy: &TestServer, session: &str) -> reqwest::Response {
    client
        .post(format!("{}/v1/messages", proxy.url()))
        .header("content-type", "application/json")
        .json(&json!({
            "model": "claude-fable-5",
            "max_tokens": 16,
            "system": format!("You are agent {session}"),
            "messages": [{"role": "user", "content": format!("task for {session}")}]
        }))
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn distinct_sessions_spread_across_idle_equal_accounts() {
    let bearers = Arc::new(Mutex::new(Vec::new()));
    let upstream = TestServer::start(recording_upstream(Arc::clone(&bearers))).await;
    let cfg = spread_cfg(upstream.url());
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Six DISTINCT sessions, sequential so every placement decision sees the
    // same idle, state-equal pool (no in-flight skew, no timing dependence).
    for session in ["s1", "s2", "s3", "s4", "s5", "s6"] {
        let resp = post_session(&client, &proxy, session).await;
        assert_eq!(
            resp.status(),
            200,
            "healthy pool must serve session {session}"
        );
    }

    let served: Vec<String> = bearers.lock().unwrap().clone();
    assert_eq!(
        served.len(),
        6,
        "every session reaches the upstream exactly once"
    );
    let distinct: HashSet<&String> = served.iter().collect();
    assert!(
        distinct.len() > 1,
        "six distinct sessions on three idle state-equal accounts must spread \
         beyond one account; all landed on {:?}",
        distinct
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn same_session_binding_stays_sticky_under_spread() {
    let bearers = Arc::new(Mutex::new(Vec::new()));
    let upstream = TestServer::start(recording_upstream(Arc::clone(&bearers))).await;
    let cfg = spread_cfg(upstream.url());
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // One session, four follow-ups: placements must never churn while the
    // placed account stays healthy — spread applies to NEW sessions only.
    for _ in 0..4 {
        let resp = post_session(&client, &proxy, "sticky-session").await;
        assert_eq!(resp.status(), 200);
    }

    let served: Vec<String> = bearers.lock().unwrap().clone();
    assert_eq!(served.len(), 4, "every follow-up reaches the upstream");
    let distinct: HashSet<&String> = served.iter().collect();
    assert_eq!(
        distinct.len(),
        1,
        "a placed session must stay sticky on its account, saw {:?} order {:?}",
        distinct,
        served
    );
}
