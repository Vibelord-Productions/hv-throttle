//! Characterization tests for the Codex pipeline (`codex_handler` in
//! `src/proxy.rs`) and its byte-transparent forwarder (`forward_codex` in
//! `src/forwarder.rs`).
//!
//! These tests pin the CURRENT wire behavior of the `/backend-api/codex/...`
//! path so it can be preserved verbatim through the planned Dialect-trait
//! refactor (docs/redesign-plan-v2.md, phase 5). They are intentionally
//! narrow and assert exact bytes/headers. If a refactor changes one of these
//! assertions, that is a regression to investigate — not a test to loosen.
//!
//! Self-contained helpers (each tests/ file is its own crate): a real axum
//! upstream on a TcpListener behind the real throttle app, exercised over TCP.

#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;

use isolated_install_identity::create_app_with_state;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use axum::Router;
use bytes::Bytes;
use serde_json::json;
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::state::{RateLimitInfo, StateStore};

// The diagnostic ring now includes failed HTTP-200 attempts. Independently
// count semantic successes and failures; HTTP status or total row count alone
// must never launder a capacity rejection into a completion.
fn assert_outcome_counts(state: &StateStore, successes: usize, failures: usize) {
    let rows = state.recent_requests_snapshot();
    assert_eq!(
        rows.len(),
        successes + failures,
        "one diagnostic per inspected attempt"
    );
    let mut actual_successes = 0;
    let mut actual_failures = 0;
    for row in rows {
        assert_eq!(row.status, 200, "HTTP headers remain an independent fact");
        let outcome = row
            .outcome
            .expect("every inspected attempt carries typed evidence");
        if outcome.failure.is_none() {
            assert_eq!(
                outcome.semantic_terminal,
                throttle::quota::SseSemanticTerminal::Completed
            );
            actual_successes += 1;
        } else {
            assert!(matches!(
                outcome.semantic_terminal,
                throttle::quota::SseSemanticTerminal::Failed(_)
            ));
            actual_failures += 1;
        }
    }
    assert_eq!((actual_successes, actual_failures), (successes, failures));
}

// ---------------------------------------------------------------------------
// Test server + capture harness (mirrors tests/integration.rs)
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

#[derive(Clone, Default)]
struct Captures {
    inner: Arc<Mutex<Vec<CapturedRequest>>>,
}

impl Captures {
    fn push(&self, r: CapturedRequest) {
        self.inner.lock().unwrap().push(r);
    }
    fn get(&self, i: usize) -> CapturedRequest {
        self.inner.lock().unwrap()[i].clone()
    }
    fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }
}

#[derive(Clone)]
struct CapturedRequest {
    headers: reqwest::header::HeaderMap,
    body: Bytes,
    uri: String,
}

fn to_reqwest_headers(h: &axum::http::HeaderMap) -> reqwest::header::HeaderMap {
    let mut out = reqwest::header::HeaderMap::new();
    for (k, v) in h.iter() {
        if let (Ok(n), Ok(v)) = (
            reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes()),
            reqwest::header::HeaderValue::from_bytes(v.as_bytes()),
        ) {
            out.insert(n, v);
        }
    }
    out
}

// The exact SSE the Codex Responses transport returns. Kept as a constant so a
// test can assert the client receives these bytes verbatim (response
// byte-transparency).
const CODEX_SSE: &str = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_native\"}}\n\n\
event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"msg_native\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}}\n\n\
event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_native\",\"usage\":{\"input_tokens\":4,\"output_tokens\":1,\"total_tokens\":5}}}\n\n";

/// Upstream that records every request and replies with a fixed 200 SSE stream
/// plus a server `x-codex-turn-state` header.
fn codex_upstream(captures: Captures) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let caps = captures.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .header("x-codex-turn-state", "server-turn-state")
                    .body(Body::from(CODEX_SSE))
                    .unwrap()
            }
        }),
    )
}

/// Production-shape regression: Codex treats a requested stream as SSE even
/// when the response Content-Type is missing or mislabeled. Throttle must make
/// the same classification, forward bytes immediately, and account from the
/// terminal event rather than buffering the transcript as non-streaming JSON.
#[tokio::test]
async fn codex_stream_intent_accounts_mislabeled_sse_codex() {
    let captures = Captures::default();
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let captures = captures.clone();
            move |req: Request| {
                let captures = captures.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    captures.push(CapturedRequest {
                        headers: to_reqwest_headers(&parts.headers),
                        body,
                        uri: parts.uri.to_string(),
                    });
                    Response::builder()
                        .status(200)
                        // This is the production failure mode: valid SSE bytes,
                        // but no event-stream response classification signal.
                        .header("content-type", "application/json")
                        .body(Body::from(CODEX_SSE))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let cfg = codex_config(vec![codex_account(
        "codex/native",
        "codex-access-token",
        upstream.url(),
        Some("workspace-1"),
        false,
    )]);
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;

    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5-codex","stream":true,"input":"status"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        CODEX_SSE.as_bytes()
    );

    let logs = state.recent_requests_snapshot();
    let completion = logs.first().expect("completion recorded at SSE EOF");
    assert_eq!((completion.input_tokens, completion.output_tokens), (4, 1));
    assert!(
        completion.ttfb_ms > 0,
        "request intent selected the streaming completion tail"
    );
}

fn codex_account(
    name: &str,
    token: &str,
    upstream_url: String,
    account_id: Option<&str>,
    fedramp: bool,
) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "plus".into(),
        provider: Provider::OpenAI,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: token.into(),
            refresh_token: "codex-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: account_id.map(ToOwned::to_owned),
            chatgpt_account_is_fedramp: fedramp,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: Some(upstream_url),
        model: None,
    }
}

fn codex_config(accounts: Vec<AccountConfig>) -> Config {
    Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts,
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 2,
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

const EARLY_CAPACITY_FAILURE: &str = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"status\":\"in_progress\",\"output\":[]}}\n\nevent: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"output\":[],\"error\":{\"code\":\"server_is_overloaded\"}}}\n\n";

#[tokio::test]
async fn codex_5xx_retry_after_benches_account_and_next_unbound_turn_uses_sibling() {
    for status in [502, 503, 529] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                move |req: Request| {
                    let calls = calls.clone();
                    async move {
                        let auth = req.headers()["authorization"].to_str().unwrap().to_owned();
                        calls.lock().unwrap().push(auth.clone());
                        if auth == "Bearer one" {
                            Response::builder()
                                .status(status)
                                .header("retry-after", "120")
                                .body(Body::from("temporarily unavailable"))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(200)
                                .header("content-type", "text/event-stream")
                                .body(Body::from(CODEX_SSE))
                                .unwrap()
                        }
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(vec![
            codex_account("codex/one", "one", upstream.url(), Some("one"), false),
            codex_account("codex/two", "two", upstream.url(), Some("two"), false),
        ]);
        let state = StateStore::new_empty();
        state.set_pinned(Some("codex/one".into()));
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let client = isolated_install_identity::managed_client();
        let first = client
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        // PR #313 made a long Retry-After account-local for unbound requests.
        // All three 5xx shapes must rotate to the available sibling without
        // discarding the first account's 120-second recovery horizon.
        assert_eq!(first.status().as_u16(), 200);
        assert_eq!(first.bytes().await.unwrap(), CODEX_SSE);
        assert_eq!(*calls.lock().unwrap(), ["Bearer one", "Bearer two"]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let remaining = state.account_states()["codex/one"]
            .cooldown_until_ms
            .saturating_sub(now);
        assert!(
            (115_000..=120_000).contains(&remaining),
            "HTTP {status}: {remaining}"
        );
        let next = client
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6-astra","stream":true,"input":"next turn"}))
            .send()
            .await
            .unwrap();
        assert_eq!(next.status(), 200);
        assert_eq!(next.bytes().await.unwrap(), CODEX_SSE);
        assert_eq!(
            calls
                .lock()
                .unwrap()
                .iter()
                .filter(|auth| *auth == "Bearer one")
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn codex_unknown_backend_paths_refuse_before_upstream_dispatch() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let cfg = codex_config(vec![codex_account(
        "codex/native",
        "token",
        upstream.url(),
        None,
        false,
    )]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    for path in [
        "/backend-api/wham/usage",
        "/backend-api/codex/unknown",
        "/backend-api/codex/responses/unknown",
    ] {
        let response = client
            .post(format!("{}{path}", proxy.url()))
            .json(&json!({"model":"gpt-6-astra","input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 404, "{path}");
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(body["error"]["code"], "unsupported_codex_route");
    }
    assert_eq!(caps.len(), 0);
    let response = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-6-astra","input":"hi","stream":true}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    response.bytes().await.unwrap();
    assert_eq!(caps.len(), 1, "the supported route still forwards");
}

/// The real forward path must recover without exposing the failed prefix.
/// HTTP refusal hints are account-local after PR #313; the SSE inspection
/// owner still waits for its original hint as well as exponential backoff.
#[tokio::test]
async fn codex_capacity_retry_recovers_with_backoff_and_no_false_completion() {
    // Reconstructed error-only wire shapes exercise the real TCP forwarder,
    // account rotation and diagnostic owner, not just the prefix parser.
    let nested_error = "event: error\ndata: {\"type\":\"error\",\"error\":{\"code\":\"server_is_overloaded\"}}\n\n";
    let flat_error =
        "event: error\ndata: {\"type\":\"error\",\"code\":\"server_is_overloaded\"}\n\n";
    for (status, first_body) in [
        (200, EARLY_CAPACITY_FAILURE),
        (429, EARLY_CAPACITY_FAILURE),
        (503, EARLY_CAPACITY_FAILURE),
        (200, nested_error),
        (200, flat_error),
    ] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                move |req: Request| {
                    let calls = calls.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                        let mut calls = calls.lock().unwrap();
                        calls.push((std::time::Instant::now(), parts.headers, body));
                        let first = calls.len() == 1;
                        Response::builder()
                            .status(if first { status } else { 200 })
                            // A mislabeled content type must not hide the SSE refusal.
                            .header("content-type", "application/json")
                            .header("retry-after", if first { "1" } else { "0" })
                            .body(Body::from(if first { first_body } else { CODEX_SSE }))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(vec![
            codex_account("codex/one", "one", upstream.url(), None, false),
            codex_account("codex/two", "two", upstream.url(), None, false),
        ]);
        let state = StateStore::new_empty().scoped("codex");
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let response = isolated_install_identity::managed_client()
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "initial HTTP {status}");
        assert_eq!(
            response.bytes().await.unwrap(),
            CODEX_SSE,
            "only the successful attempt reaches the client"
        );
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        let minimum_wait = if status == 200 { 2 } else { 1 };
        assert!(
            calls[1].0.duration_since(calls[0].0) >= std::time::Duration::from_secs(minimum_wait),
            "SSE Retry-After and HTTP account-local backoff have distinct owners (HTTP {status})"
        );
        assert_ne!(calls[0].1["authorization"], calls[1].1["authorization"]);
        assert_eq!(
            calls[0].2, calls[1].2,
            "retry preserves exact model and input"
        );
        assert_outcome_counts(&state, 1, usize::from(status == 200));
        if status == 200 {
            let failed = state
                .recent_requests_snapshot()
                .into_iter()
                .filter_map(|row| row.outcome)
                .find(|outcome| outcome.failure.is_some())
                .expect("the rejected attempt remains visible");
            assert_eq!(
                failed.semantic_terminal,
                throttle::quota::SseSemanticTerminal::Failed(
                    throttle::quota::ResponseFailureCode::ServerIsOverloaded
                )
            );
        }
    }
}

/// BEY-7192 review: the real Codex parked path writes its own lineage row.
/// An uncommitted capacity park on a subscription stream records attempt 1
/// as a parked, included attempt under the request's id; the rotated retry
/// records attempt 2 under the same id and turn; the turn resolves to one
/// request with both attempts, completed and included. Only `Provider::OpenAI`
/// streams are inspected for this park, so it never carries a paid liability.
#[tokio::test]
async fn codex_parked_capacity_retry_records_both_attempts_in_one_lineage() {
    use throttle::inference_outcome::{
        resolve_turns, LineageCoverage, RequestClass, RouteReason, SettlementStatus, TurnLiability,
        TurnStatus,
    };
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let calls = calls.clone();
            move || {
                let calls = calls.clone();
                async move {
                    let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(if first {
                            EARLY_CAPACITY_FAILURE
                        } else {
                            CODEX_SSE
                        }))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "one", upstream.url(), None, false),
        codex_account("codex/two", "two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header(
            "x-codex-turn-metadata",
            r#"{"turn_id":"turn-park-1","request_kind":"turn","thread_source":"user"}"#,
        )
        .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap(), CODEX_SSE);
    assert_eq!(calls.load(Ordering::SeqCst), 2, "one park, one retry");

    let rows = state.recent_requests_snapshot();
    assert_eq!(rows.len(), 2, "one row per attempt");
    let mut lineages: Vec<_> = rows
        .iter()
        .map(|row| {
            row.lineage
                .clone()
                .expect("every attempt row records lineage")
        })
        .collect();
    lineages.sort_by_key(|lineage| lineage.upstream_attempt);
    let (parked, served) = (&lineages[0], &lineages[1]);
    assert_eq!(parked.upstream_attempt, 1);
    assert!(parked.parked, "{parked:?}");
    assert_eq!(parked.settlement, SettlementStatus::Included);
    assert_eq!(
        parked.settlement_identity(),
        None,
        "a subscription park owes nothing"
    );
    assert_eq!(parked.route, RouteReason::Strategy);
    assert_eq!(served.upstream_attempt, 2);
    assert!(!served.parked);
    assert_eq!(served.settlement, SettlementStatus::Included);
    assert_eq!(served.route, RouteReason::Rotation);
    assert_eq!(served.request_id, parked.request_id);
    assert!(served.turn_key.is_some());
    assert_eq!(served.turn_key, parked.turn_key);
    assert_eq!(served.request_class, RequestClass::Main);
    let wire = serde_json::to_string(&lineages).unwrap();
    assert!(
        !wire.contains("turn-park-1"),
        "the raw turn id is never stored"
    );

    let turns = resolve_turns(&rows);
    assert_eq!(turns.len(), 1, "{turns:#?}");
    assert_eq!(turns[0].coverage, LineageCoverage::Complete);
    assert_eq!(turns[0].requests.len(), 1);
    assert_eq!(turns[0].requests[0].attempts.len(), 2);
    assert_eq!(turns[0].liability, TurnLiability::Included);
    assert_eq!(turns[0].status, TurnStatus::Completed);
}

/// Serve `first_body` once as an HTTP-200 refusal, then `CODEX_SSE`, through
/// the real TCP forwarder and two rotating accounts (the fixture of
/// `codex_capacity_retry_recovers_with_backoff_and_no_false_completion`).
async fn codex_leading_error_exchange(
    first_body: String,
) -> (StateStore, Vec<(axum::http::HeaderMap, Bytes)>, Bytes) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let calls = calls.clone();
            move |req: Request| {
                let calls = calls.clone();
                let first_body = first_body.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    let mut calls = calls.lock().unwrap();
                    calls.push((parts.headers, body));
                    let first = calls.len() == 1;
                    let body = if first {
                        first_body
                    } else {
                        CODEX_SSE.to_owned()
                    };
                    Response::builder()
                        .status(200)
                        .header("content-type", "application/json")
                        .header("retry-after", if first { "1" } else { "0" })
                        .body(Body::from(body))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "one", upstream.url(), None, false),
        codex_account("codex/two", "two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let delivered = response.bytes().await.unwrap();
    let calls = calls.lock().unwrap().clone();
    (state, calls, delivered)
}

fn codex_failed_outcome(state: &StateStore) -> throttle::quota::SseSemanticTerminal {
    state
        .recent_requests_snapshot()
        .into_iter()
        .filter_map(|row| row.outcome)
        .find(|outcome| outcome.failure.is_some())
        .expect("the rejected attempt remains visible")
        .semantic_terminal
}

/// DEF-2109: a leading `error` whose machine code is absent is neutral in
/// both classifiers, so the typed `response.failed` behind it replays the
/// uncommitted request on a sibling. The refusing account is not benched:
/// the typed code is the model-level `server_is_overloaded` (FLE-438).
#[tokio::test]
async fn codex_codeless_leading_error_then_capacity_failure_replays_and_rotates() {
    let capacity_failed = EARLY_CAPACITY_FAILURE
        .split_once("\n\n")
        .expect("created event precedes the terminal")
        .1;
    let codeless_error = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"server_error\",\"message\":\"An error occurred while processing your request.\"}}\n\n";
    let (state, calls, delivered) =
        codex_leading_error_exchange(format!("{codeless_error}{capacity_failed}")).await;
    assert_eq!(
        delivered, CODEX_SSE,
        "only the successful attempt reaches the client"
    );
    assert_eq!(calls.len(), 2);
    assert_ne!(calls[0].0["authorization"], calls[1].0["authorization"]);
    assert_eq!(
        calls[0].1, calls[1].1,
        "retry preserves exact model and input"
    );
    assert_outcome_counts(&state, 1, 1);
    assert_eq!(
        codex_failed_outcome(&state),
        throttle::quota::SseSemanticTerminal::Failed(
            throttle::quota::ResponseFailureCode::ServerIsOverloaded
        )
    );
    let refused = if calls[0].0["authorization"] == "Bearer one" {
        "codex/one"
    } else {
        "codex/two"
    };
    let cooldown = state
        .account_states()
        .get(refused)
        .map_or(0, |a| a.cooldown_until_ms);
    assert_eq!(
        cooldown, 0,
        "FLE-438: {refused} is not benched for a model-level overload"
    );
    assert!(state.is_available(refused), "{refused}");
}

/// DEF-2109 control: a present unknown leading code is a conflict in both
/// classifiers. The stream is committed verbatim with no replay, and the
/// later typed terminal cannot refine it into an account bench.
#[tokio::test]
async fn codex_present_unknown_leading_error_then_capacity_failure_is_delivered_unchanged() {
    let capacity_failed = EARLY_CAPACITY_FAILURE
        .split_once("\n\n")
        .expect("created event precedes the terminal")
        .1;
    let unknown_error =
        "event: error\ndata: {\"type\":\"error\",\"error\":{\"code\":\"invalid_request\"}}\n\n";
    let first_body = format!("{unknown_error}{capacity_failed}");
    let (state, calls, delivered) = codex_leading_error_exchange(first_body.clone()).await;
    assert_eq!(
        delivered, first_body,
        "the committed failure is passed through byte-for-byte"
    );
    assert_eq!(calls.len(), 1, "a present unknown code never replays");
    let accounts = state.account_states();
    for name in ["codex/one", "codex/two"] {
        let cooldown = accounts.get(name).map_or(0, |a| a.cooldown_until_ms);
        assert_eq!(cooldown, 0, "{name} must not be benched");
        assert!(state.is_available(name), "{name}");
    }
    assert_outcome_counts(&state, 0, 1);
    assert_eq!(
        codex_failed_outcome(&state),
        throttle::quota::SseSemanticTerminal::Failed(throttle::quota::ResponseFailureCode::Other)
    );
}

#[tokio::test]
async fn codex_persistent_capacity_stops_after_two_retries_and_honors_attempt_limit() {
    for (status, attempt_limit, expected, short_park) in [
        (200, 8, 3, false),
        (429, 8, 3, false),
        (503, 1, 1, false),
        // PR #313's immediate sibling rotation must consume the same two
        // retries when the parking budget cannot fit even the first backoff.
        (429, 8, 3, true),
    ] {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                move || {
                    let calls = calls.clone();
                    async move {
                        calls.lock().unwrap().push(std::time::Instant::now());
                        Response::builder()
                            .status(status)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(EARLY_CAPACITY_FAILURE))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let mut cfg = codex_config(
            (0..5)
                .map(|n| {
                    codex_account(
                        &format!("codex/{n}"),
                        &format!("token-{n}"),
                        upstream.url(),
                        None,
                        false,
                    )
                })
                .collect(),
        );
        cfg.pools.codex.traffic_control.max_upstream_attempts = attempt_limit;
        if short_park {
            cfg.server.max_startup_wait_ms = 0;
            cfg.pools.codex.traffic_control.queue_wait_ms = 600;
        }
        let state = StateStore::new_empty().scoped("codex");
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let response = isolated_install_identity::managed_client()
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.bytes().await.unwrap(), EARLY_CAPACITY_FAILURE);
        let calls = calls.lock().unwrap();
        assert_eq!(
            calls.len(),
            expected,
            "capacity budget cannot reset after account rotation"
        );
        if short_park {
            assert!(
                calls.last().unwrap().duration_since(calls[0]) < std::time::Duration::from_secs(1),
                "a short parking budget still permits immediate sibling recovery"
            );
        } else {
            for (i, pair) in calls.windows(2).enumerate() {
                assert!(
                    pair[1].duration_since(pair[0]) >= std::time::Duration::from_secs(1 << i),
                    "backoff grows between attempts"
                );
            }
        }
        assert_outcome_counts(&state, 0, if status == 200 { expected } else { 0 });
    }
}

/// A sole subscription remains a valid recovery target. An unknown turn-state
/// key must also keep its first selected account across a transparent replay.
#[tokio::test]
async fn codex_capacity_retry_recovers_one_account_and_unmapped_turn() {
    for account_count in [1, 2] {
        let captures = Captures::default();
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let captures = captures.clone();
                move |req: Request| {
                    let captures = captures.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        captures.push(CapturedRequest {
                            headers: to_reqwest_headers(&parts.headers),
                            body: axum::body::to_bytes(body, usize::MAX).await.unwrap(),
                            uri: parts.uri.to_string(),
                        });
                        let first = captures.len() == 1;
                        Response::builder()
                            .status(if first { 503 } else { 200 })
                            .body(Body::from(if first {
                                EARLY_CAPACITY_FAILURE
                            } else {
                                CODEX_SSE
                            }))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(
            (0..account_count)
                .map(|n| {
                    codex_account(
                        &format!("codex/{n}"),
                        &format!("token-{n}"),
                        upstream.url(),
                        None,
                        false,
                    )
                })
                .collect(),
        );
        let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let response = isolated_install_identity::managed_client()
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .header("x-codex-turn-state", "unmapped-turn")
            .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        assert_eq!(response.bytes().await.unwrap(), CODEX_SSE);
        assert_eq!(captures.len(), 2);
        assert_eq!(
            captures.get(0).headers["authorization"],
            captures.get(1).headers["authorization"]
        );
        assert_eq!(
            captures.get(1).headers["x-codex-turn-state"],
            "unmapped-turn"
        );
        assert_eq!(captures.get(0).body, captures.get(1).body);
    }
}

#[tokio::test]
async fn codex_capacity_retry_refuses_long_delay_and_hosted_tools_without_altering_failure() {
    for (status, retry_after, tools) in [
        (429, "120", json!([])),
        (503, "Fri, 01 Jan 2100 00:00:00 GMT", json!([])),
        (200, "120", json!([])),
        (200, "0", json!([{"type":"web_search"}])),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    async move {
                        Response::builder()
                            .status(status)
                            .header("retry-after", retry_after)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(EARLY_CAPACITY_FAILURE))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(vec![codex_account(
            "codex/one",
            "one",
            upstream.url(),
            None,
            false,
        )]);
        let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(3),
            isolated_install_identity::managed_client()
                .post(format!("{}/backend-api/codex/responses", proxy.url()))
                .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi","tools":tools}))
                .send(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.headers()["retry-after"], retry_after);
        assert_eq!(response.bytes().await.unwrap(), EARLY_CAPACITY_FAILURE);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }
}

/// The replay of a startup-only refusal never spends on a ready API account,
/// whether the refusing subscription stays available (the model-level
/// `server_is_overloaded`, FLE-438) or is benched for thirty seconds (the
/// account-scoped `slow_down`, the case this test held before FLE-438).
#[tokio::test]
async fn codex_capacity_retry_never_spends_on_a_ready_api_account() {
    for code in ["server_is_overloaded", "slow_down"] {
        codex_replay_beside_a_ready_api_account(code).await;
    }
}

async fn codex_replay_beside_a_ready_api_account(code: &str) {
    let refusal = EARLY_CAPACITY_FAILURE.replace("server_is_overloaded", code);
    let captures = Captures::default();
    let state = StateStore::new_empty().scoped("codex");
    state.set_cooldown("codex/api", 60_000);
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let captures = captures.clone();
            let state = state.clone();
            let refusal = refusal.clone();
            move |req: Request| {
                let captures = captures.clone();
                let state = state.clone();
                let refusal = refusal.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    captures.push(CapturedRequest {
                        headers: to_reqwest_headers(&parts.headers),
                        body: axum::body::to_bytes(body, usize::MAX).await.unwrap(),
                        uri: parts.uri.to_string(),
                    });
                    let first = captures.len() == 1;
                    // Paid capacity becomes available exactly as the sole
                    // subscription refuses at startup (and, for an
                    // account-scoped code, is benched by that refusal).
                    state.set_cooldown("codex/api", 0);
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(if first {
                            refusal
                        } else {
                            CODEX_SSE.to_owned()
                        }))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let mut api = codex_account("codex/api", "api", upstream.url(), None, false);
    api.provider = Provider::OpenAIApi;
    api.credential = Some(Credential::Apikey {
        key: "fixture-api-key".into(),
    });
    let cfg = codex_config(vec![
        codex_account(
            "codex/subscription",
            "subscription",
            upstream.url(),
            None,
            false,
        ),
        api,
    ]);
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200, "{code}");
    assert_eq!(response.bytes().await.unwrap(), CODEX_SSE, "{code}");
    assert_eq!(captures.len(), 2, "{code}");
    assert_eq!(
        captures.get(0).headers["authorization"],
        "Bearer subscription",
        "{code}"
    );
    assert_eq!(
        captures.get(1).headers["authorization"],
        "Bearer subscription",
        "{code}: the replay never moves to the API account"
    );
    assert_eq!(state.account_spend_today_usd("codex/api"), 0.0, "{code}");
}

#[tokio::test]
async fn codex_capacity_retry_disconnect_does_not_dispatch_again() {
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let calls = calls.clone();
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async {
                    Response::builder()
                        .status(200)
                        .header("retry-after", "2")
                        .body(Body::from(EARLY_CAPACITY_FAILURE))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "one", upstream.url(), None, false),
        codex_account("codex/two", "two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let url = format!("{}/backend-api/codex/responses", proxy.url());
    let request = tokio::spawn(async move {
        isolated_install_identity::managed_client()
            .post(url)
            .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
            .send()
            .await
    });
    // Observe the proxy's retry admission, not merely receipt at the fixture.
    // On this current-thread runtime the parked attempt's record is published
    // synchronously between retry admission and the timer await, so
    // cancellation reaches an actual parked retry. A detached retry would
    // still dispatch later. (The probe was the account cooldown until
    // FLE-438: a model-level overload no longer sets one.)
    tokio::time::timeout(std::time::Duration::from_secs(2), async {
        loop {
            // The parked attempt itself: a row recorded as parked, rejected
            // before output, to be retried after backoff. A terminal failure
            // with no retry admitted writes none of the three.
            if state.recent_requests_snapshot().iter().any(|row| {
                row.lineage.as_ref().is_some_and(|lineage| lineage.parked)
                    && row.outcome.as_ref().is_some_and(|outcome| {
                        outcome.effect
                            == throttle::inference_outcome::EffectEvidence::RejectedBeforeOutput
                            && outcome.recovery
                                == throttle::inference_outcome::RecoveryAction::Backoff
                    })
            }) {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("proxy admitted the retry before cancellation");
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the retry is parked after exactly one upstream attempt"
    );
    request.abort();
    assert!(request.await.unwrap_err().is_cancelled());
    // The scheduled retry would have fired within four seconds.
    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "a disconnected caller owns no retry"
    );
}

#[tokio::test]
async fn codex_bound_capacity_retry_preserves_turn_and_releases_serving_slot() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let one_calls = Arc::new(AtomicUsize::new(0));
    let refused = Arc::new(tokio::sync::Notify::new());
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let calls = calls.clone();
            let one_calls = one_calls.clone();
            let refused = refused.clone();
            move |req: Request| {
                let calls = calls.clone();
                let one_calls = one_calls.clone();
                let refused = refused.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    let one = parts.headers["authorization"] == "Bearer one";
                    let fail = one && one_calls.fetch_add(1, Ordering::SeqCst) == 1;
                    calls
                        .lock()
                        .unwrap()
                        .push((std::time::Instant::now(), parts.headers, body));
                    if fail {
                        refused.notify_one();
                    }
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .header(
                            "x-codex-turn-state",
                            if one { "turn-one" } else { "turn-two" },
                        )
                        .body(Body::from(if fail {
                            EARLY_CAPACITY_FAILURE
                        } else {
                            CODEX_SSE
                        }))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let mut cfg = codex_config(vec![
        codex_account("codex/one", "one", upstream.url(), None, false),
        codex_account("codex/two", "two", upstream.url(), None, false),
    ]);
    cfg.pools.codex.traffic_control.max_in_flight = 1;
    cfg.pools.codex.traffic_control.max_in_flight_per_trace = 1;
    let state = StateStore::new_empty().scoped("codex");
    state.set_pinned(Some("codex/one".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let url = format!("{}/backend-api/codex/responses", proxy.url());
    let body = json!({"model":"gpt-6-astra","stream":true,"input":"hi"});
    let first = isolated_install_identity::managed_client()
        .post(&url)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.bytes().await.unwrap(), CODEX_SSE);
    state.set_pinned(None);
    let bound = tokio::spawn({
        let url = url.clone();
        let body = body.clone();
        async move {
            isolated_install_identity::managed_client()
                .post(url)
                .header("x-codex-turn-state", "turn-one")
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    });
    tokio::time::timeout(std::time::Duration::from_secs(3), refused.notified())
        .await
        .unwrap();
    // This request needs the sole serving permit while the bound one sleeps.
    let sibling = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        isolated_install_identity::managed_client()
            .post(&url)
            .json(&body)
            .send(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(sibling.bytes().await.unwrap(), CODEX_SSE);
    let response = tokio::time::timeout(std::time::Duration::from_secs(40), bound)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(response.headers()["x-codex-turn-state"], "turn-one");
    assert_eq!(response.bytes().await.unwrap(), CODEX_SSE);
    let calls = calls.lock().unwrap();
    assert_eq!(calls.len(), 4);
    // FLE-438: the bound account is not benched for its in-stream overload,
    // so the unbound sibling may be served by either account. What this test
    // holds is that it was served while the bound request slept.
    assert!(
        calls[2].1.get("x-codex-turn-state").is_none(),
        "the unbound sibling is dispatched while the bound replay waits"
    );
    assert_eq!(calls[3].1["authorization"], "Bearer one");
    assert_eq!(calls[3].1["x-codex-turn-state"], "turn-one");
    assert_eq!(calls[1].2, calls[3].2);
    let replay_wait = calls[3].0.duration_since(calls[1].0);
    assert!(
        replay_wait >= std::time::Duration::from_secs(1),
        "the bound replay waits out the request's own backoff: {replay_wait:?}"
    );
    assert!(
        replay_wait < std::time::Duration::from_secs(30),
        "FLE-438: the bound replay never waits out an account bench for a \
         model-level overload: {replay_wait:?}"
    );
    assert!(
        state.is_available("codex/one"),
        "the bound account is not cooled for its in-stream overload"
    );
    assert_outcome_counts(&state, 3, 1);
}

// ---------------------------------------------------------------------------
// 1. Byte-transparency: request and response bytes forwarded unchanged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn codex_responses_forwards_request_and_response_bytes_unchanged_codex() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let cfg = codex_config(vec![codex_account(
        "codex/native",
        "codex-access-token",
        upstream.url(),
        Some("workspace-123"),
        false,
    )]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;

    // A non-JSON-canonical body with an explicit path+query. The handler parses
    // it for model/affinity but must forward the ORIGINAL bytes untouched.
    let body =
        br#"{"model":"gpt-5.4","stream":true,"input":[{"role":"user","content":"hi"}],"extra":1}"#;
    let response = isolated_install_identity::managed_client()
        .post(format!(
            "{}/backend-api/codex/responses?store=false&foo=bar",
            proxy.url()
        ))
        .header("content-type", "application/json")
        .header("x-oai-attestation", "fixture-attestation")
        .header("x-responsesapi-include-timing-metrics", "true")
        .header("x-models-etag", "fixture-etag")
        .header("x-unrecognized-client-header", "must-not-forward")
        .body(body.as_slice())
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), 200);
    assert_eq!(
        response.headers().get("x-codex-turn-state").unwrap(),
        "server-turn-state",
        "server turn-state header passes through to the client"
    );
    let returned = response.bytes().await.unwrap();
    assert_eq!(
        returned.as_ref(),
        CODEX_SSE.as_bytes(),
        "response body must be byte-identical to the upstream SSE"
    );

    assert_eq!(caps.len(), 1);
    let captured = caps.get(0);
    assert_eq!(captured.headers["x-oai-attestation"], "fixture-attestation");
    assert_eq!(
        captured.headers["x-responsesapi-include-timing-metrics"],
        "true"
    );
    assert_eq!(captured.headers["x-models-etag"], "fixture-etag");
    assert!(!captured
        .headers
        .contains_key("x-unrecognized-client-header"));
    assert_eq!(
        captured.body.as_ref(),
        body.as_slice(),
        "request body must be forwarded byte-for-byte"
    );
    assert_eq!(
        captured.uri, "/backend-api/codex/responses?store=false&foo=bar",
        "path and query are preserved unchanged"
    );
}

// ---------------------------------------------------------------------------
// 2. Identity injection: ChatGPT-Account-ID + FedRAMP flag from the credential
// ---------------------------------------------------------------------------

#[tokio::test]
async fn codex_injects_account_id_and_fedramp_headers_from_credential_codex() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let cfg = codex_config(vec![codex_account(
        "codex/native",
        "codex-access-token",
        upstream.url(),
        Some("workspace-123"),
        true, // fedramp workspace
    )]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;

    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.bytes().await.unwrap();

    let captured = caps.get(0);
    assert_eq!(
        captured.headers.get("authorization").unwrap(),
        "Bearer codex-access-token",
        "routing bearer is injected from the selected credential"
    );
    assert_eq!(
        captured.headers.get("chatgpt-account-id").unwrap(),
        "workspace-123",
        "ChatGPT-Account-ID is injected from the credential"
    );
    assert_eq!(
        captured.headers.get("x-openai-fedramp").unwrap(),
        "true",
        "FedRAMP flag is injected for a FedRAMP workspace"
    );
}

// ---------------------------------------------------------------------------
// 3. FedRAMP header omitted when the credential is not a FedRAMP workspace
// ---------------------------------------------------------------------------

#[tokio::test]
async fn codex_omits_fedramp_header_when_credential_not_fedramp_codex() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let cfg = codex_config(vec![codex_account(
        "codex/native",
        "codex-access-token",
        upstream.url(),
        Some("workspace-123"),
        false, // NOT fedramp
    )]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;

    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        // Client also tries to smuggle the flag in — it must be stripped, and
        // NOT re-injected, so the upstream sees no fedramp header at all.
        .header("x-openai-fedramp", "true")
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.bytes().await.unwrap();

    let captured = caps.get(0);
    assert_eq!(
        captured.headers.get("chatgpt-account-id").unwrap(),
        "workspace-123"
    );
    assert!(
        captured.headers.get("x-openai-fedramp").is_none(),
        "no FedRAMP header is sent for a non-FedRAMP credential"
    );
}

// ---------------------------------------------------------------------------
// 4. Client identity/auth headers are stripped; only injected identity survives
// ---------------------------------------------------------------------------

#[tokio::test]
async fn codex_strips_client_identity_and_auth_headers_codex() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let cfg = codex_config(vec![codex_account(
        "codex/native",
        "codex-access-token",
        upstream.url(),
        Some("workspace-123"),
        false,
    )]);
    let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
    let proxy = TestServer::start(app).await;

    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        // A hostile client trying to impersonate a workspace / pin an org.
        // Since VIBE-3916 the Codex pool port takes only its managed client
        // token on the bearer carrier; that client credential must still be
        // replaced by the account's, never forwarded.
        .header(
            "authorization",
            format!(
                "Bearer {}",
                isolated_install_identity::managed_local_client_token("codex")
            ),
        )
        .header("x-api-key", "client-supplied-key")
        .header("chatgpt-account-id", "hostile-workspace")
        .header("x-openai-fedramp", "true")
        .header("openai-organization", "org-hostile")
        .header("openai-project", "proj-hostile")
        // A benign allow-listed header that MUST pass through unchanged.
        .header("session-id", "session-abc")
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let _ = response.bytes().await.unwrap();

    let captured = caps.get(0);
    // Sensitive client identity is replaced by the credential's, never trusted.
    assert_eq!(
        captured.headers.get("authorization").unwrap(),
        "Bearer codex-access-token"
    );
    assert_eq!(
        captured.headers.get("chatgpt-account-id").unwrap(),
        "workspace-123"
    );
    assert!(captured.headers.get("x-openai-fedramp").is_none());
    assert!(
        captured.headers.get("x-api-key").is_none(),
        "client x-api-key must not reach the upstream"
    );
    assert!(
        captured.headers.get("openai-organization").is_none(),
        "client openai-organization must be stripped"
    );
    assert!(
        captured.headers.get("openai-project").is_none(),
        "client openai-project must be stripped"
    );
    // Allow-listed transport header survives.
    assert_eq!(captured.headers.get("session-id").unwrap(), "session-abc");
}

// ---------------------------------------------------------------------------
// 5. Soft session affinity: a bound session sticks to the same account
// ---------------------------------------------------------------------------

#[tokio::test]
async fn codex_soft_session_affinity_pins_subsequent_requests_to_same_account_codex() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "codex-one", upstream.url(), None, false),
        codex_account("codex/two", "codex-two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    // Force the first request onto codex/one to establish the soft binding.
    state.set_pinned(Some("codex/one".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let body = json!({"model":"gpt-5.4","stream":true,"input":"hi"});

    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "sticky-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.bytes().await.unwrap();

    // Release the pin. Selection is now free, but the session's soft key is
    // already bound to codex/one and must be reused.
    state.set_pinned(None);
    let second = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("session-id", "sticky-session")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 200);
    let _ = second.bytes().await.unwrap();

    assert_eq!(caps.len(), 2);
    assert_eq!(caps.get(0).headers["authorization"], "Bearer codex-one");
    assert_eq!(
        caps.get(1).headers["authorization"],
        "Bearer codex-one",
        "same session-id reuses the soft-bound account after the pin is released"
    );
}

// ---------------------------------------------------------------------------
// 5b. Side calls on another model never move the root binding (BEY-7212)
// ---------------------------------------------------------------------------

/// A Codex side call (reviewer, guardian, memory pass) shares the root
/// thread's `session-id` but names another model. Benched on the root's
/// account for that model, it is served elsewhere; the root thread's next
/// turn must still route to its original account, both through the
/// in-memory soft affinity and, after a restart wipes that map, through the
/// durable sticky. Detector: with the model filter reverted, the side call's
/// success rebinds `session-id` (and its strategy pick rewrites the durable
/// sticky) to the sibling, so both root assertions below fail.
#[tokio::test]
async fn codex_side_call_on_another_model_never_moves_the_root_binding_codex() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let accounts = || {
        vec![
            codex_account("codex/one", "codex-one", upstream.url(), None, false),
            codex_account("codex/two", "codex-two", upstream.url(), None, false),
        ]
    };
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(codex_config(accounts()), state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let send = |proxy_url: String, model: &'static str, input: &'static str| async move {
        let response = isolated_install_identity::managed_client()
            .post(format!("{proxy_url}/backend-api/codex/responses"))
            .header("session-id", "root-thread")
            .json(&json!({"model": model, "stream": true, "input": input}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let _ = response.bytes().await.unwrap();
    };

    // Root turn on model A: the strategy places the thread (no pin, so the
    // durable sticky is written too).
    send(proxy.url(), "gpt-6-astra", "root turn 1").await;
    let home_bearer = caps.get(0).headers["authorization"]
        .to_str()
        .unwrap()
        .to_owned();
    let (home, sibling_bearer) = if home_bearer == "Bearer codex-one" {
        ("codex/one", "Bearer codex-two")
    } else {
        ("codex/two", "Bearer codex-one")
    };

    // Side call on model B: the home account is benched for B only, so the
    // side call lands on the sibling.
    state.set_model_cooldown_staggered(home, "gpt-5.6-luna", 600_000);
    send(proxy.url(), "gpt-5.6-luna", "side call").await;
    assert_eq!(
        caps.get(1).headers["authorization"],
        sibling_bearer,
        "the side call is served away from the bound account"
    );

    // The next root turn still routes to the original account (in-memory
    // soft affinity keyed by session and model).
    send(proxy.url(), "gpt-6-astra", "root turn 2").await;
    assert_eq!(
        caps.get(2).headers["authorization"],
        home_bearer.as_str(),
        "a side call on another model must not move the root thread"
    );

    // Restart: the in-memory map is gone; the durable sticky, scoped by
    // model too, still routes the root thread home.
    let (restarted, _, _) =
        create_app_with_state(codex_config(accounts()), state.clone(), None).unwrap();
    let restarted = TestServer::start(restarted).await;
    send(restarted.url(), "gpt-6-astra", "root turn 3").await;
    assert_eq!(
        caps.get(3).headers["authorization"],
        home_bearer.as_str(),
        "the durable sticky must not follow the side call either"
    );
    assert_eq!(caps.len(), 4);
}

// ---------------------------------------------------------------------------
// 6. Turn-state affinity is strict: a bound turn does not fail over
// ---------------------------------------------------------------------------

#[tokio::test]
async fn codex_turn_state_affinity_is_strict_and_does_not_fail_over_codex() {
    let caps = Captures::default();
    // codex-one succeeds on its first call (so the turn binds), then 500s.
    let one_calls = Arc::new(AtomicUsize::new(0));
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let caps = caps.clone();
            let one_calls = one_calls.clone();
            move |req: Request| {
                let caps = caps.clone();
                let one_calls = one_calls.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let auth = parts
                        .headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    caps.push(CapturedRequest {
                        headers: to_reqwest_headers(&parts.headers),
                        body,
                        uri: parts.uri.to_string(),
                    });
                    let is_one = auth == "Bearer codex-one";
                    if is_one && one_calls.fetch_add(1, Ordering::SeqCst) > 0 {
                        return Response::builder()
                            .status(500)
                            .body(Body::from("boom"))
                            .unwrap();
                    }
                    let turn = if is_one { "turn-one" } else { "turn-two" };
                    let sse = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n";
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .header("x-codex-turn-state", turn)
                        .body(Body::from(sse))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "codex-one", upstream.url(), None, false),
        codex_account("codex/two", "codex-two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    state.set_pinned(Some("codex/one".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;

    // First call binds turn-one -> codex/one via the response turn-state header.
    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(
        first.headers().get("x-codex-turn-state").unwrap(),
        "turn-one"
    );
    let _ = first.bytes().await.unwrap();
    state.set_pinned(None);

    // Carrying that turn-state strictly binds to codex/one. codex/one now 500s,
    // and because the binding is strict the 500 is passed straight through —
    // NO failover to the healthy codex/two.
    let strict = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "turn-one")
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        strict.status(),
        500,
        "a strict turn binding surfaces the upstream error instead of failing over"
    );
    assert_eq!(caps.len(), 2, "codex/two is never tried for the bound turn");
    assert_eq!(caps.get(0).headers["authorization"], "Bearer codex-one");
    assert_eq!(caps.get(1).headers["authorization"], "Bearer codex-one");
}

// ---------------------------------------------------------------------------
// 7. Failover stops once output begins (HTTP 200 alone is not commitment)
// ---------------------------------------------------------------------------

#[tokio::test]
async fn codex_does_not_fail_over_once_a_200_stream_has_begun_codex() {
    let caps = Captures::default();
    let completed_stream = "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"input_tokens\":1,\"output_tokens\":1}}}\n\n";
    let buffered_failure = "{\"object\":\"response\",\"status\":\"failed\",\"error\":{\"code\":\"slow_down\",\"message\":\"capacity\"}}";
    // Exact Codex wire shape: the HTTP status is already 200, and only the
    // terminal event says this physical account was overloaded. Output has
    // already begun, so the new pre-commit retry policy must not replay it.
    let error_stream = "event: response.created\ndata: {\"type\":\"response.created\"}\n\n\
event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"started\"}\n\n\
event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_is_overloaded\",\"message\":\"model at capacity\"}}}\n\n";
    let one_calls = Arc::new(AtomicUsize::new(0));
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let caps = caps.clone();
            let one_calls = one_calls.clone();
            move |req: Request| {
                let caps = caps.clone();
                let one_calls = one_calls.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let auth = parts
                        .headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    let streaming = serde_json::from_slice::<serde_json::Value>(&body)
                        .ok()
                        .and_then(|value| value.get("stream").and_then(|flag| flag.as_bool()))
                        .unwrap_or(false);
                    caps.push(CapturedRequest {
                        headers: to_reqwest_headers(&parts.headers),
                        body,
                        uri: parts.uri.to_string(),
                    });
                    let (response_body, content_type) = if !streaming {
                        (buffered_failure, "application/json")
                    } else if auth == "Bearer codex-one"
                        && one_calls.fetch_add(1, Ordering::SeqCst) > 0
                    {
                        (error_stream, "text/event-stream")
                    } else {
                        (completed_stream, "text/event-stream")
                    };
                    Response::builder()
                        .status(200)
                        .header("content-type", content_type)
                        .header("x-codex-turn-state", "turn-one")
                        .body(Body::from(response_body))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "codex-one", upstream.url(), None, false),
        codex_account("codex/two", "codex-two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    state.set_pinned(Some("codex/one".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;

    // Establish the strict turn binding with a genuine completed terminal.
    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(first.headers()["x-codex-turn-state"], "turn-one");
    assert_eq!(
        first.bytes().await.unwrap().as_ref(),
        completed_stream.as_bytes()
    );
    state.set_pinned(None);

    let prior_failure = state
        .record_account_failure("codex/one", "billing_suspended")
        .expect("seed existing definitive failure evidence");
    assert_outcome_counts(&state, 1, 0);

    // The bound request must make exactly one upstream attempt. The committed
    // response remains byte-transparent; overload affects only future turns.
    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "turn-one")
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"bound"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let returned = response.bytes().await.unwrap();
    assert_eq!(
        returned.as_ref(),
        error_stream.as_bytes(),
        "the committed SSE failure is passed through byte-for-byte"
    );
    assert_eq!(
        caps.len(),
        2,
        "a semantic failure never replays the already-started request"
    );
    assert_eq!(caps.get(0).headers["authorization"], "Bearer codex-one");
    assert_eq!(
        caps.get(1).headers["authorization"],
        "Bearer codex-one",
        "strict affinity never rotates the in-progress request"
    );
    assert_outcome_counts(&state, 1, 1);
    assert_eq!(
        state.account_failure_snapshot()["codex/one"],
        prior_failure,
        "clean transport EOF must not clear prior failure evidence after response.failed"
    );
    assert!(
        state.is_available("codex/one"),
        "FLE-438: an in-stream server_is_overloaded is the provider's model-level \
         condition and never cools the physical account"
    );
    // The account-scoped `slow_down` below is exercised on the sibling, so
    // the rest of this test names its account instead of relying on a bench.
    state.set_pinned(Some("codex/two".into()));
    let next = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","stream":true,"input":"next"}))
        .send()
        .await
        .unwrap();
    assert_eq!(next.status(), 200);
    assert_eq!(
        next.bytes().await.unwrap().as_ref(),
        completed_stream.as_bytes()
    );
    assert_eq!(caps.len(), 3);
    assert_eq!(
        caps.get(2).headers["authorization"],
        "Bearer codex-two",
        "the pinned sibling serves the next turn"
    );

    // The same typed terminal cannot become a success merely because the
    // client requested a buffered Responses body instead of SSE.
    assert_outcome_counts(&state, 2, 1);
    let buffered = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.4","stream":false,"input":"buffered"}))
        .send()
        .await
        .unwrap();
    assert_eq!(buffered.status(), 200);
    assert_eq!(
        buffered.bytes().await.unwrap().as_ref(),
        buffered_failure.as_bytes(),
        "the buffered semantic failure stays byte-transparent"
    );
    assert_eq!(caps.len(), 4);
    assert_eq!(caps.get(3).headers["authorization"], "Bearer codex-two");
    assert_outcome_counts(&state, 2, 2);
    assert!(
        !state.is_available("codex/two"),
        "the exact buffered slow_down code cools its physical account"
    );
}

// ---------------------------------------------------------------------------
// FLE-438: an in-stream `server_is_overloaded` or `server_error` is the
// provider's model-level condition. It never benches the physical account:
// not by a cooldown, and not by the capacity flag's quarantine. The
// account-scoped codes (`slow_down`, `rate_limit_exceeded`) still do, as the
// test above pins.
// ---------------------------------------------------------------------------

const COMMITTED_MODEL_FAILURE: &str = "event: response.created\ndata: {\"type\":\"response.created\"}\n\n\
event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"started\"}\n\n\
event: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\",\"error\":{\"code\":\"server_is_overloaded\",\"message\":\"model at capacity\"}}}\n\n";

async fn codex_stream_turn(proxy_url: &str, patience_secs: u64, what: &str) -> reqwest::Response {
    tokio::time::timeout(
        std::time::Duration::from_secs(patience_secs),
        isolated_install_identity::managed_client()
            .post(format!("{proxy_url}/backend-api/codex/responses"))
            .json(&json!({"model":"gpt-6-astra","stream":true,"input":"hi"}))
            .send(),
    )
    .await
    .unwrap_or_else(|_| panic!("{what}: the request waited instead of being dispatched"))
    .unwrap()
}

/// The relay's case: output has begun, then the provider ends the stream with
/// a model-level failure. The client receives the provider's own bytes, the
/// request is not replayed, and the sole account stays available, so the next
/// request is dispatched at once and is never answered by a local 429 for a
/// pool that is "all cooling".
#[tokio::test]
async fn codex_committed_overload_reaches_the_client_as_itself_and_cools_no_account() {
    for code in ["server_is_overloaded", "server_error"] {
        let stream = COMMITTED_MODEL_FAILURE.replace("server_is_overloaded", code);
        let calls = Arc::new(AtomicUsize::new(0));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                let stream = stream.clone();
                move || {
                    calls.fetch_add(1, Ordering::SeqCst);
                    let stream = stream.clone();
                    async move {
                        Response::builder()
                            .status(200)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(stream))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(vec![codex_account(
            "codex/one",
            "one",
            upstream.url(),
            None,
            false,
        )]);
        let state = StateStore::new_empty().scoped("codex");
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        for turn in 1..=3usize {
            let response =
                codex_stream_turn(&proxy.url(), 5, &format!("turn {turn} after {code}")).await;
            assert_eq!(
                response.status(),
                200,
                "turn {turn} ({code}): the provider's answer, never a local 429"
            );
            assert_eq!(
                response.bytes().await.unwrap().as_ref(),
                stream.as_bytes(),
                "turn {turn} ({code}): the committed failure is the provider's own bytes"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                turn,
                "turn {turn} ({code}): nothing is replayed after a byte went out"
            );
            assert!(
                state.is_available("codex/one"),
                "turn {turn}: an in-stream {code} never cools the account"
            );
        }
    }
}

/// Before any byte reaches the client the request may be replayed: on a
/// sibling when the pool has one, otherwise on the same account after the
/// request's own jittered backoff. The replay carries the same model and
/// input, and no account is cooled for the provider's model-level refusal.
#[tokio::test]
async fn codex_uncommitted_overload_is_replayed_and_cools_no_account() {
    for (code, account_count) in [
        ("server_is_overloaded", 2usize),
        ("server_is_overloaded", 1),
        ("server_error", 1),
    ] {
        let case = format!("{code} with {account_count} account(s)");
        let refusal = EARLY_CAPACITY_FAILURE.replace("server_is_overloaded", code);
        let calls = Arc::new(Mutex::new(Vec::new()));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                let refusal = refusal.clone();
                move |req: Request| {
                    let calls = calls.clone();
                    let refusal = refusal.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                        let mut calls = calls.lock().unwrap();
                        calls.push((parts.headers, body));
                        let first = calls.len() == 1;
                        Response::builder()
                            .status(200)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(if first {
                                refusal
                            } else {
                                CODEX_SSE.to_owned()
                            }))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(
            (0..account_count)
                .map(|n| {
                    codex_account(
                        &format!("codex/{n}"),
                        &format!("token-{n}"),
                        upstream.url(),
                        None,
                        false,
                    )
                })
                .collect(),
        );
        let state = StateStore::new_empty().scoped("codex");
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        // Two retries of at most 1 s and 2 s plus jitter fit well inside this
        // patience; a thirty-second account bench does not.
        let response = codex_stream_turn(&proxy.url(), 12, &case).await;
        assert_eq!(response.status(), 200, "{case}");
        assert!(
            response
                .headers()
                .get("x-throttle-model-fallback")
                .is_none(),
            "{case}: a replay never switches the model"
        );
        assert_eq!(
            response.bytes().await.unwrap(),
            CODEX_SSE,
            "{case}: only the successful attempt reaches the client"
        );
        let calls = calls.lock().unwrap();
        assert_eq!(calls.len(), 2, "{case}");
        if account_count > 1 {
            assert_ne!(
                calls[0].0["authorization"], calls[1].0["authorization"],
                "{case}: the replay rotates to the sibling"
            );
        } else {
            assert_eq!(
                calls[0].0["authorization"], calls[1].0["authorization"],
                "{case}: the sole account is the replay target"
            );
        }
        assert_eq!(
            calls[0].1, calls[1].1,
            "{case}: the replay carries the same model and input"
        );
        for n in 0..account_count {
            assert!(
                state.is_available(&format!("codex/{n}")),
                "{case}: codex/{n} is not cooled for a model-level refusal"
            );
        }
    }
}

/// The capacity flag's five-minute quarantine is an account bench too. An
/// account whose in-stream failures are model-level is not quarantined, even
/// when it refuses far more often than the rest of the pool and has weekly
/// headroom left: the two conditions under which the flag benches.
#[tokio::test]
async fn codex_in_stream_model_failures_never_quarantine_an_account() {
    for code in ["server_error", "server_is_overloaded"] {
        let stream = COMMITTED_MODEL_FAILURE.replace("server_is_overloaded", code);
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let stream = stream.clone();
                move |req: Request| {
                    let stream = stream.clone();
                    async move {
                        let failing = req
                            .headers()
                            .get("authorization")
                            .and_then(|value| value.to_str().ok())
                            == Some("Bearer one");
                        Response::builder()
                            .status(200)
                            .header("content-type", "text/event-stream")
                            .body(Body::from(if failing {
                                stream
                            } else {
                                CODEX_SSE.to_owned()
                            }))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(vec![
            codex_account("codex/one", "one", upstream.url(), None, false),
            codex_account("codex/two", "two", upstream.url(), None, false),
        ]);
        let state = StateStore::new_empty().scoped("codex");
        state.update_rate_limits(
            "codex/one",
            RateLimitInfo {
                utilization_7d: Some(0.30),
                updated_ms: now_secs() * 1_000,
                ..Default::default()
            },
        );
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        // Healthy traffic on the sibling keeps the pool's refusal rate low.
        state.set_pinned(Some("codex/two".into()));
        for turn in 1..=16usize {
            let response =
                codex_stream_turn(&proxy.url(), 5, &format!("healthy turn {turn}")).await;
            assert_eq!(
                response.bytes().await.unwrap(),
                CODEX_SSE,
                "healthy turn {turn}"
            );
        }
        state.set_pinned(Some("codex/one".into()));
        for turn in 1..=10usize {
            let response = codex_stream_turn(&proxy.url(), 5, &format!("{code} turn {turn}")).await;
            assert_eq!(
                response.bytes().await.unwrap().as_ref(),
                stream.as_bytes(),
                "{code} turn {turn}: the provider's own bytes"
            );
            assert!(
                state.is_available("codex/one"),
                "after {turn} in-stream {code} failures the account is neither cooled nor quarantined"
            );
        }
    }
}

/// A model-level failure is no evidence about the account, so it must not
/// prime the capacity flag either. After a run of in-stream `server_error`
/// failures, one account-scoped `slow_down` on the same account benches it
/// for the standard thirty seconds; it does not find a refusal record that
/// the model-level failures filled and quarantine the account for five
/// minutes at once.
#[tokio::test]
async fn codex_model_failures_never_prime_the_quarantine_for_a_later_rate_refusal() {
    let model_failure = COMMITTED_MODEL_FAILURE.replace("server_is_overloaded", "server_error");
    let rate_refusal = COMMITTED_MODEL_FAILURE.replace("server_is_overloaded", "slow_down");
    let refuse_by_rate = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let refuse_by_rate = refuse_by_rate.clone();
            let model_failure = model_failure.clone();
            let rate_refusal = rate_refusal.clone();
            move |req: Request| {
                let refuse_by_rate = refuse_by_rate.clone();
                let model_failure = model_failure.clone();
                let rate_refusal = rate_refusal.clone();
                async move {
                    let failing = req
                        .headers()
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        == Some("Bearer one");
                    let body = if !failing {
                        CODEX_SSE.to_owned()
                    } else if refuse_by_rate.load(Ordering::SeqCst) {
                        rate_refusal
                    } else {
                        model_failure
                    };
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(body))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "one", upstream.url(), None, false),
        codex_account("codex/two", "two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    state.update_rate_limits(
        "codex/one",
        RateLimitInfo {
            utilization_7d: Some(0.30),
            updated_ms: now_secs() * 1_000,
            ..Default::default()
        },
    );
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    // Healthy traffic on the sibling keeps the pool's refusal rate low, which
    // is one of the two conditions the flag asks.
    state.set_pinned(Some("codex/two".into()));
    for turn in 1..=40usize {
        let response = codex_stream_turn(&proxy.url(), 5, &format!("healthy turn {turn}")).await;
        assert_eq!(
            response.bytes().await.unwrap(),
            CODEX_SSE,
            "healthy turn {turn}"
        );
    }
    state.set_pinned(Some("codex/one".into()));
    for turn in 1..=6usize {
        let response =
            codex_stream_turn(&proxy.url(), 5, &format!("server_error turn {turn}")).await;
        assert_eq!(
            response.bytes().await.unwrap().as_ref(),
            model_failure.as_bytes(),
            "server_error turn {turn}"
        );
        assert!(
            state.is_available("codex/one"),
            "server_error turn {turn}: a model-level failure benches nothing"
        );
    }
    refuse_by_rate.store(true, Ordering::SeqCst);
    let before_ms = now_secs() * 1_000;
    let response = codex_stream_turn(&proxy.url(), 5, "the slow_down turn").await;
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        rate_refusal.as_bytes(),
        "the account-scoped refusal reaches the client as the provider's own bytes"
    );
    let cooldown_until_ms = state
        .account_states()
        .get("codex/one")
        .map_or(0, |account| account.cooldown_until_ms);
    assert!(
        cooldown_until_ms > before_ms,
        "an account-scoped slow_down still benches the account"
    );
    let bench_ms = cooldown_until_ms.saturating_sub(before_ms);
    assert!(
        bench_ms <= 45_000,
        "one slow_down after six model-level failures is the standard bench (30 s, staggered), \
         never the five-minute quarantine: benched for {bench_ms} ms"
    );
}

// ---------------------------------------------------------------------------
// N5 (no-new-adaptive-loop guard, F2): the `codex.rate_limits` used_percent is
// ingested via `on_rate -> update_rate_limits`, but it is a CLASSIFICATION
// input to the existing 429 -> cooldown reaction ONLY. With used_percent < 100
// (< 1.0) and NO 429, nothing may cool, park, exhaust, or pace admission —
// there is deliberately NO pre-429 utilization gate. This test pins that: the
// signal is ingested yet changes zero admission state, and every request is
// still forwarded. If a future change adds a used_percent admission gate, this
// fails.
// ---------------------------------------------------------------------------

// A 200 SSE stream reporting 50% used on both windows (< 1.0 => "allowed",
// never exhausted). `reset_at` is far in the future so the window classifies
// stably. This is the ordinary "healthy, half-used" codex response.
const CODEX_RATE_50_SSE: &str = "event: codex.rate_limits\ndata: {\"type\":\"codex.rate_limits\",\"rate_limits\":{\"primary\":{\"used_percent\":50.0,\"reset_at\":9999999999},\"secondary\":{\"used_percent\":50.0,\"reset_at\":9999999999}}}\n\n\
event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-5-codex\",\"usage\":{\"input_tokens\":10,\"output_tokens\":4}}}\n\n";

fn codex_rate_upstream(captures: Captures) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let caps = captures.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                caps.push(CapturedRequest {
                    headers: to_reqwest_headers(&parts.headers),
                    body,
                    uri: parts.uri.to_string(),
                });
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .body(Body::from(CODEX_RATE_50_SSE))
                    .unwrap()
            }
        }),
    )
}

#[tokio::test]
async fn codex_used_percent_below_100_without_429_makes_no_admission_change_codex() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_rate_upstream(caps.clone())).await;
    let cfg = codex_config(vec![codex_account(
        "codex/native",
        "codex-access-token",
        upstream.url(),
        Some("workspace-1"),
        false,
    )]);
    // Keep a handle on the shared store so we can inspect admission state after.
    let state = StateStore::new_empty();
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;

    // Two ordinary 200 responses, each reporting used_percent = 50%. Draining
    // the body lets the streaming tap ingest the `codex.rate_limits` event.
    for _ in 0..2 {
        let resp = isolated_install_identity::managed_client()
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-5-codex","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            200,
            "a used_percent<1.0 response is a normal 200, never a synthetic throttle"
        );
        let _ = resp.bytes().await.unwrap();
    }

    // The SSE rate signal WAS ingested (proving used_percent is consumed)...
    let snap = state.rate_limit_snapshot();
    let rl = snap
        .get("codex/native")
        .expect("codex.rate_limits used_percent must be ingested via on_rate");
    assert!(
        rl.utilization_5h
            .map(|u| (u - 0.5).abs() < 1e-6)
            .unwrap_or(false),
        "used_percent 50 maps to utilization 0.5, got {:?}",
        rl.utilization_5h
    );
    assert_eq!(
        rl.status_5h.as_deref(),
        Some("allowed"),
        "under 100% is 'allowed' — never a pre-429 exhausted/park signal"
    );

    // ...but it changed NOTHING about admission: no cooldown, not exhausted,
    // fully available. used_percent < 1.0 does not gate admission before a 429.
    assert!(
        state.is_available("codex/native"),
        "used_percent<1.0 with no 429 must not cool or park the account"
    );
    assert!(
        !state.is_exhausted("codex/native"),
        "used_percent<1.0 is not exhaustion"
    );
    if let Some(st) = state.account_states().get("codex/native") {
        assert_eq!(
            st.cooldown_until_ms, 0,
            "no cooldown may be set absent a 429 (got {})",
            st.cooldown_until_ms
        );
    }
    // Both requests were admitted and forwarded — used_percent never throttled.
    assert_eq!(
        caps.len(),
        2,
        "both requests forwarded upstream; used_percent did not gate admission"
    );
}

// ---------------------------------------------------------------------------
// DEF-571: a strict turn bound to a window-exhausted account carries the REAL
// recovery horizon — never the flat 5 s fallback a client re-posts against
// for hours — and a short reset recovers IN PARK on the same account.
// ---------------------------------------------------------------------------

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("test host clock follows the Unix epoch")
        .as_secs()
}

fn exhausted_5h_until(reset_secs: u64) -> RateLimitInfo {
    RateLimitInfo {
        utilization_5h: Some(1.0),
        status_5h: Some("rejected".to_owned()),
        reset_5h: Some(reset_secs),
        updated_ms: now_secs() * 1_000,
        ..Default::default()
    }
}

#[tokio::test]
async fn codex_strict_turn_on_exhausted_account_carries_the_real_retry_horizon() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let mut cfg = codex_config(vec![
        codex_account("codex/one", "codex-one", upstream.url(), None, false),
        codex_account("codex/two", "codex-two", upstream.url(), None, false),
    ]);
    // Short parking budget so the refusal resolves quickly.
    cfg.pools.codex.traffic_control.queue_wait_ms = 600;
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let state = StateStore::new_empty().scoped("codex");
    state.set_pinned(Some("codex/one".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let body = json!({"model":"gpt-5.4","stream":true,"input":"hi"});

    // Bind the turn on codex/one, then release the pin.
    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.bytes().await.unwrap();
    state.set_pinned(None);

    // The bound account exhausts its 5h window with a reset two hours out.
    state.update_rate_limits("codex/one", exhausted_5h_until(now_secs() + 7_200));

    let started = std::time::Instant::now();
    let second = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "server-turn-state")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        429,
        "a strict turn may not rotate off its window-exhausted account"
    );
    let retry_after: u64 = second
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("honest 429 sets Retry-After");
    // BEY-7181: the Codex wire carries the true provider reset horizon (two
    // hours), never the 30 s Claude clamp that invited a retry against the
    // same exhausted authority, and never the flat 5 s fallback.
    assert!(
        (7_190..=7_200).contains(&retry_after),
        "the horizon is the provider reset itself (got {retry_after})"
    );
    let refusal: serde_json::Value = second.json().await.unwrap();
    assert_eq!(refusal["error"]["type"], "rate_limit_error");
    assert_eq!(
        refusal["error"]["code"], "capacity_wait",
        "a healthy sibling exists, so the pool is not usage-limited"
    );
    assert_eq!(refusal["error"]["reason"], "strict_binding_benched");
    assert_eq!(
        caps.len(),
        1,
        "nothing forwarded: not the dead account, never the sibling"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(3),
        "a beyond-deadline horizon refuses promptly instead of parking blind"
    );
}

#[tokio::test]
async fn codex_strict_turn_waits_out_a_short_window_reset_in_park() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let mut cfg = codex_config(vec![codex_account(
        "codex/one",
        "codex-one",
        upstream.url(),
        None,
        false,
    )]);
    cfg.pools.codex.traffic_control.queue_wait_ms = 10_000;
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let body = json!({"model":"gpt-5.4","stream":true,"input":"hi"});

    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.bytes().await.unwrap();

    // Exhaust the bound account with a reset about two seconds out — inside
    // the parking budget, so honest capacity means WAITING, not refusing.
    let reset_epoch = now_secs() + 2;
    state.update_rate_limits("codex/one", exhausted_5h_until(reset_epoch));

    let started = std::time::Instant::now();
    // `now_secs()` truncates, so the genuine distance to the reset is anywhere
    // in (1.0, 2.0] s depending on sub-second phase. Derive the minimum honest
    // wait from the wall clock at send time instead of hard-coding a constant
    // the setup cannot guarantee (a fixed 1.2 s bound flaked whenever the
    // fractional phase exceeded ~0.8). Computed after `started`, so the true
    // distance from `started` to the reset is at least this value.
    let min_wait_secs = reset_epoch as f64
        - std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("test host clock follows the Unix epoch")
            .as_secs_f64();
    let second = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "server-turn-state")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        200,
        "a reset inside the parking budget recovers in park on the SAME account"
    );
    let _ = second.bytes().await.unwrap();
    assert_eq!(caps.len(), 2);
    assert_eq!(
        caps.get(1).headers["authorization"],
        "Bearer codex-one",
        "the strict turn stayed on its bound account through the window reset"
    );
    let waited_secs = started.elapsed().as_secs_f64();
    assert!(
        waited_secs >= min_wait_secs - 0.05,
        "the request genuinely waited out the provider reset \
         (waited {waited_secs:.3}s, reset was {min_wait_secs:.3}s away at send)"
    );
}

/// DEF-572 step 4 (C1): the near-cap drain NEVER touches a strict turn — the
/// x-codex-turn-state contract (DEF-529) pins the turn to its account even at
/// 95% utilization; only the NEXT turn (a fresh token) migrates.
#[tokio::test]
async fn codex_near_cap_strict_turn_never_rebinds() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let cfg = codex_config(vec![
        codex_account("codex/one", "codex-one", upstream.url(), None, false),
        codex_account("codex/two", "codex-two", upstream.url(), None, false),
    ]);
    let state = StateStore::new_empty().scoped("codex");
    state.set_pinned(Some("codex/one".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let body = json!({"model":"gpt-5.4","stream":true,"input":"hi"});

    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.bytes().await.unwrap();
    state.set_pinned(None);

    // codex/one crosses the drain threshold with production-shaped evidence
    // (status allowed, util 95%, future reset).
    state.update_rate_limits(
        "codex/one",
        RateLimitInfo {
            utilization_7d: Some(0.95),
            status_7d: Some("allowed".to_owned()),
            reset_7d: Some(now_secs() + 200_000),
            updated_ms: now_secs() * 1_000,
            ..Default::default()
        },
    );

    let second = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "server-turn-state")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 200);
    let _ = second.bytes().await.unwrap();
    assert_eq!(caps.len(), 2);
    assert_eq!(
        caps.get(1).headers["authorization"],
        "Bearer codex-one",
        "a strict turn stays on its bound account regardless of utilization"
    );
}

/// Recoveries beyond the updated 45-second patience bound still refuse
/// immediately with the real horizon (uncapped on the Codex wire, BEY-7181). The old 25-second fixture
/// now belongs to recoverable parking, per the measured Codex 0.153.4 contract.
#[tokio::test]
async fn codex_strict_turn_beyond_patience_mints_fast_with_true_horizon() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let mut cfg = codex_config(vec![codex_account(
        "codex/one",
        "codex-one",
        upstream.url(),
        None,
        false,
    )]);
    cfg.pools.codex.traffic_control.queue_wait_ms = 60_000; // park budget ample
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let body = json!({"model":"gpt-5.4","stream":true,"input":"hi"});

    // Bind the turn, then cool the bound account for 55 s — inside the park
    // budget, but beyond the 45 s client-patience cap.
    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.bytes().await.unwrap();
    state.set_cooldown("codex/one", 55_000);

    let started = std::time::Instant::now();
    let second = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "server-turn-state")
        .json(&body)
        .send()
        .await
        .unwrap();
    let elapsed = started.elapsed();
    assert_eq!(second.status(), 429, "beyond patience: mint, never hold");
    let retry_after: u64 = second
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("honest 429 sets Retry-After");
    // BEY-7181: the true horizon, no longer cut to the 30 s clamp.
    assert!(
        (50..=55).contains(&retry_after),
        "Retry-After carries the real ~55 s horizon (got {retry_after})"
    );
    assert!(
        elapsed < std::time::Duration::from_secs(3),
        "the refusal is immediate, not a socket-hold (took {elapsed:?})"
    );
    assert_eq!(caps.len(), 1, "nothing forwarded to the cooling account");
    let status: serde_json::Value = isolated_install_identity::managed_client()
        .get(format!("{}/status", proxy.url()))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        status["local_429_reasons"]["strict_binding_benched"]
            .as_u64()
            .unwrap()
            >= 1
    );
}

/// DEF-586 control: a recovery INSIDE the patience cap still waits in park
/// and completes on the bound account with no client-visible failure. (The
/// DEF-571 short-reset twin `codex_strict_turn_waits_out_a_short_window_reset_in_park`
/// pins the same behavior for provider-window resets.)
#[tokio::test]
async fn codex_strict_turn_within_patience_still_waits_in_park() {
    let caps = Captures::default();
    let upstream = TestServer::start(codex_upstream(caps.clone())).await;
    let mut cfg = codex_config(vec![codex_account(
        "codex/one",
        "codex-one",
        upstream.url(),
        None,
        false,
    )]);
    cfg.pools.codex.traffic_control.queue_wait_ms = 30_000;
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let body = json!({"model":"gpt-5.4","stream":true,"input":"hi"});
    let first = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.bytes().await.unwrap();
    state.set_cooldown("codex/one", 2_000);

    let started = std::time::Instant::now();
    let second = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "server-turn-state")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(
        second.status(),
        200,
        "short recovery waits in park and serves"
    );
    let _ = second.bytes().await.unwrap();
    assert!(started.elapsed() >= std::time::Duration::from_millis(1_500));
    assert_eq!(caps.len(), 2);
    assert_eq!(caps.get(1).headers["authorization"], "Bearer codex-one");
}

// ---------------------------------------------------------------------------
// BEY-7181 (Throttle 0.6.58 WP-3): Codex 0.166.0 typed failures, nested tool
// declarations, provider Retry-After truth, local 429 kinds and the BEY-7007
// entitlement witness, through the real forwarder and serve loop.
// ---------------------------------------------------------------------------

fn early_failure_with_code(code: &str) -> String {
    EARLY_CAPACITY_FAILURE.replace("server_is_overloaded", code)
}

/// Capacity codes new in Codex 0.166.0 replay before commitment and rotate;
/// model, billing and policy codes are terminal for the client and are
/// delivered byte-for-byte without replay or an account bench. The request
/// log keeps the typed code in memory.
#[tokio::test]
async fn codex_0166_typed_failures_replay_only_capacity() {
    use throttle::quota::{ResponseFailureCode, SseSemanticTerminal};
    for (code, typed) in [
        (
            "rate_limit_exceeded",
            ResponseFailureCode::RateLimitExceeded,
        ),
        (
            "policy_capacity_unavailable",
            ResponseFailureCode::PolicyCapacityUnavailable,
        ),
    ] {
        let (state, calls, delivered) =
            codex_leading_error_exchange(early_failure_with_code(code)).await;
        assert_eq!(delivered, CODEX_SSE, "{code}: the replay serves the client");
        assert_eq!(calls.len(), 2, "{code}: one replay");
        assert_ne!(calls[0].0["authorization"], calls[1].0["authorization"]);
        assert_eq!(
            codex_failed_outcome(&state),
            SseSemanticTerminal::Failed(typed)
        );
    }
    for (code, typed) in [
        ("model_not_found", ResponseFailureCode::ModelNotFound),
        (
            "credit_balance_exhausted",
            ResponseFailureCode::CreditBalanceExhausted,
        ),
        ("flex_unavailable", ResponseFailureCode::FlexUnavailable),
    ] {
        let first_body = early_failure_with_code(code);
        let (state, calls, delivered) = codex_leading_error_exchange(first_body.clone()).await;
        assert_eq!(delivered, first_body, "{code}: delivered unchanged");
        assert_eq!(calls.len(), 1, "{code}: a terminal code never replays");
        for name in ["codex/one", "codex/two"] {
            assert!(state.is_available(name), "{code}: {name} stays routable");
        }
        assert_eq!(
            codex_failed_outcome(&state),
            SseSemanticTerminal::Failed(typed)
        );
    }
}

/// C2 detector: Codex 0.166.0 Responses Lite declares tools in an
/// `input[]` `additional_tools` item and omits the top-level `tools`. A
/// hosted tool there must disable replay exactly like a top-level one; the
/// predecessor predicate inspected only the top level and replayed. A
/// local-only nested declaration still replays (control).
#[tokio::test]
async fn codex_nested_additional_tools_hosted_declaration_disables_replay() {
    let lite_input = |tools: serde_json::Value| {
        json!([
            {"type":"additional_tools","role":"developer","tools":tools},
            {"type":"message","role":"user","content":[{"type":"input_text","text":"hi"}]}
        ])
    };
    for (tools, replay) in [
        (json!([{"type":"web_search"}]), false),
        (
            json!([{"type":"namespace","name":"web","tools":[{"type":"web_search"}]}]),
            false,
        ),
        (json!([{"type":"unrecognized_tool_kind"}]), false),
        (
            json!([{"type":"function","name":"exec"},{"type":"custom","name":"apply_patch"}]),
            true,
        ),
    ] {
        let calls = Arc::new(AtomicUsize::new(0));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                move || {
                    let first = calls.fetch_add(1, Ordering::SeqCst) == 0;
                    async move {
                        Response::builder()
                            .status(200)
                            .header("retry-after", "0")
                            .header("content-type", "text/event-stream")
                            .body(Body::from(if first {
                                EARLY_CAPACITY_FAILURE
                            } else {
                                CODEX_SSE
                            }))
                            .unwrap()
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(vec![
            codex_account("codex/one", "one", upstream.url(), None, false),
            codex_account("codex/two", "two", upstream.url(), None, false),
        ]);
        let (app, _, _) = create_app_with_state(cfg, StateStore::new_empty(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let response = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            isolated_install_identity::managed_client()
                .post(format!("{}/backend-api/codex/responses", proxy.url()))
                .json(&json!({"model":"gpt-6.1-terra","stream":true,"input":lite_input(tools.clone())}))
                .send(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(response.status(), 200);
        let delivered = response.bytes().await.unwrap();
        if replay {
            assert_eq!(delivered, CODEX_SSE, "{tools}: local tools replay");
            assert_eq!(calls.load(Ordering::SeqCst), 2, "{tools}");
        } else {
            assert_eq!(
                delivered, EARLY_CAPACITY_FAILURE,
                "{tools}: the failure is committed unchanged"
            );
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "{tools}: a nested hosted, unknown or ambiguous declaration never replays"
            );
        }
    }
}

fn http_date_after(delay: std::time::Duration) -> String {
    httpdate::fmt_http_date(std::time::SystemTime::now() + delay)
}

/// A provider Retry-After of 120 s in any of the three forms (seconds, HTTP
/// date, millisecond extension) benches the refusing account for the full
/// 120 s instead of the 15 s burst clamp, so the same authority is not
/// retried after 30 s; the unbound request still rotates to the sibling.
#[tokio::test]
async fn codex_429_provider_retry_after_forms_bench_the_account_for_the_full_horizon() {
    let forms = [
        ("retry-after", "120".to_owned()),
        (
            "retry-after",
            http_date_after(std::time::Duration::from_secs(120)),
        ),
        ("retry-after-ms", "120000".to_owned()),
    ];
    for (name, value) in forms {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let upstream = TestServer::start(Router::new().route(
            "/backend-api/codex/responses",
            post({
                let calls = calls.clone();
                let value = value.clone();
                move |req: Request| {
                    let calls = calls.clone();
                    let value = value.clone();
                    async move {
                        let auth = req.headers()["authorization"].to_str().unwrap().to_owned();
                        calls.lock().unwrap().push(auth.clone());
                        if auth == "Bearer one" {
                            Response::builder()
                                .status(429)
                                .header(name, value.as_str())
                                .header("content-type", "application/json")
                                .body(Body::from(
                                    r#"{"error":{"type":"rate_limit_error","code":"rate_limit_exceeded"}}"#,
                                ))
                                .unwrap()
                        } else {
                            Response::builder()
                                .status(200)
                                .header("content-type", "text/event-stream")
                                .body(Body::from(CODEX_SSE))
                                .unwrap()
                        }
                    }
                }
            }),
        ))
        .await;
        let cfg = codex_config(vec![
            codex_account("codex/one", "one", upstream.url(), Some("one"), false),
            codex_account("codex/two", "two", upstream.url(), Some("two"), false),
        ]);
        let state = StateStore::new_empty();
        state.set_pinned(Some("codex/one".into()));
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let response = isolated_install_identity::managed_client()
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6.1-terra","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200, "{name}: {value}");
        assert_eq!(response.bytes().await.unwrap(), CODEX_SSE);
        assert_eq!(*calls.lock().unwrap(), ["Bearer one", "Bearer two"]);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        let remaining = state.account_states()["codex/one"]
            .cooldown_until_ms
            .saturating_sub(now);
        assert!(
            (110_000..=120_000).contains(&remaining),
            "{name}: {value}: the provider horizon is a floor, got {remaining} ms"
        );
    }
}

/// Falsifier: a 120 s provider delay must not produce a retry against the
/// same authority after 30 s. With the only account benched by the
/// provider, the next request is refused at once with the true horizon in
/// Retry-After (Codex 0.166.0 honours it uncapped) and a typed
/// `capacity_wait` body, not the 30 s clamp.
#[tokio::test]
async fn codex_local_429_carries_the_uncapped_provider_horizon() {
    let calls = Arc::new(AtomicUsize::new(0));
    let upstream = TestServer::start(Router::new().route(
        "/backend-api/codex/responses",
        post({
            let calls = calls.clone();
            move || {
                calls.fetch_add(1, Ordering::SeqCst);
                async move {
                    Response::builder()
                        .status(429)
                        .header("retry-after", "120")
                        .header("content-type", "application/json")
                        .body(Body::from(r#"{"error":{"type":"rate_limit_error"}}"#))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let mut cfg = codex_config(vec![codex_account(
        "codex/one",
        "one",
        upstream.url(),
        None,
        false,
    )]);
    cfg.pools.codex.traffic_control.queue_wait_ms = 600;
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let state = StateStore::new_empty().scoped("codex");
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let body = json!({"model":"gpt-6.1-terra","stream":true,"input":"hi"});
    let first = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 429, "the authentic provider refusal");
    assert_eq!(first.headers()["retry-after"], "120");
    let _ = first.bytes().await.unwrap();

    let started = std::time::Instant::now();
    let second = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(second.status(), 429);
    assert!(started.elapsed() < std::time::Duration::from_secs(3));
    let retry_after: u64 = second.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(
        (100..=120).contains(&retry_after),
        "the provider's 120 s prohibition is not shortened (got {retry_after})"
    );
    assert_eq!(second.headers()["x-should-retry"], "true");
    let refusal: serde_json::Value = second.json().await.unwrap();
    assert_eq!(refusal["error"]["type"], "rate_limit_error");
    assert_eq!(refusal["error"]["code"], "capacity_wait");
    assert_eq!(refusal["error"]["reason"], "all_cooling");
    assert_eq!(
        refusal["error"]["retry_after_seconds"].as_u64(),
        Some(retry_after)
    );
    assert_eq!(
        calls.load(Ordering::SeqCst),
        1,
        "the benched authority is not retried"
    );
}

/// `usage_limit_reached` is claimed only on fresh evidence that every
/// eligible subscription is window-exhausted; it carries the earliest reset
/// and tells the client to stop. A sibling that is merely cooling (no window
/// evidence) downgrades the claim to a bounded `capacity_wait` with the true
/// horizon. (Stale evidence is covered by the `refusal_taxonomy` unit test:
/// `update_rate_limits` stamps the observation time.)
#[tokio::test]
async fn codex_local_429_claims_usage_limit_only_on_fresh_whole_pool_exhaustion() {
    for whole_pool_exhausted in [true, false] {
        let caps = Captures::default();
        let upstream = TestServer::start(codex_upstream(caps.clone())).await;
        let mut cfg = codex_config(vec![
            codex_account("codex/one", "one", upstream.url(), None, false),
            codex_account("codex/two", "two", upstream.url(), None, false),
        ]);
        cfg.pools.codex.traffic_control.queue_wait_ms = 600;
        cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
        let state = StateStore::new_empty().scoped("codex");
        let reset_one = now_secs() + 3_600;
        let reset_two = now_secs() + 7_200;
        state.update_rate_limits("codex/one", exhausted_5h_until(reset_one));
        if whole_pool_exhausted {
            state.update_rate_limits("codex/two", exhausted_5h_until(reset_two));
        } else {
            state.set_cooldown("codex/two", 7_200_000);
        }
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let response = isolated_install_identity::managed_client()
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6.1-terra","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 429, "whole={whole_pool_exhausted}");
        assert_eq!(caps.len(), 0, "nothing forwarded to an exhausted window");
        let retry_after: u64 = response.headers()["retry-after"]
            .to_str()
            .unwrap()
            .parse()
            .unwrap();
        assert!(
            (3_590..=3_600).contains(&retry_after),
            "whole={whole_pool_exhausted}: the earliest horizon (got {retry_after})"
        );
        let should_retry = response.headers()["x-should-retry"].to_owned();
        let refusal: serde_json::Value = response.json().await.unwrap();
        if whole_pool_exhausted {
            assert_eq!(refusal["error"]["type"], "usage_limit_reached");
            assert_eq!(refusal["error"]["code"], "usage_limit_reached");
            assert_eq!(refusal["error"]["resets_at"].as_u64(), Some(reset_one));
            assert_eq!(should_retry, "false");
        } else {
            assert_eq!(refusal["error"]["type"], "rate_limit_error");
            assert_eq!(refusal["error"]["code"], "capacity_wait");
            assert!(refusal["error"].get("resets_at").is_none());
            assert_eq!(should_retry, "true");
        }
    }
}

/// Renders an upstream entitlement refusal body for a model.
type RefusalBody = fn(&str) -> String;

/// Upstream that refuses `refused` models for account `Bearer a` with
/// `refusal` and serves every other request.
fn entitlement_gated_upstream(
    calls: Arc<Mutex<Vec<(String, String)>>>,
    refused: &'static [&'static str],
    status: u16,
    refusal: RefusalBody,
) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let calls = calls.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let model = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["model"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let auth = parts.headers["authorization"].to_str().unwrap().to_owned();
                calls.lock().unwrap().push((auth.clone(), model.clone()));
                if auth == "Bearer a" && refused.contains(&model.as_str()) {
                    Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(refusal(&model)))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(CODEX_SSE))
                        .unwrap()
                }
            }
        }),
    )
}

fn legacy_entitlement_body(model: &str) -> String {
    format!(
        "{{\"detail\":\"The '{model}' model is not supported when using Codex with a ChatGPT account.\"}}"
    )
}

fn typed_model_not_found_body(model: &str) -> String {
    format!(
        "{{\"error\":{{\"code\":\"model_not_found\",\"message\":\"The model {model} does not exist or you do not have access to it.\"}}}}"
    )
}

/// BEY-7007 witness: two refusals for two never-served models on a fresh
/// paid plan (the Codex 0.166.0 `promax` name, unrecognized by the
/// predecessor plan list) keep the account routable: only the two model
/// lanes are benched, no billing authority is written, and the pinned
/// account still serves a third model. The typed `model_not_found` 403 is
/// the same model outcome, never the 30-minute account-wide 403 bench.
#[tokio::test]
async fn codex_staggered_rollout_refusals_keep_a_fresh_paid_account_routable() {
    let cases: [(u16, RefusalBody); 2] = [
        (400, legacy_entitlement_body),
        (403, typed_model_not_found_body),
    ];
    for (status, refusal) in cases {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let upstream = TestServer::start(entitlement_gated_upstream(
            calls.clone(),
            &["gpt-6.1-terra", "gpt-6-sol"],
            status,
            refusal,
        ))
        .await;
        let cfg = codex_config(vec![
            codex_account("codex/a", "a", upstream.url(), Some("workspace-a"), false),
            codex_account("codex/b", "b", upstream.url(), Some("workspace-b"), false),
        ]);
        let state = StateStore::new_empty();
        let key = throttle::codex_resources::physical_credential_key(
            cfg.accounts[0]
                .credential
                .as_ref()
                .unwrap()
                .as_oauth()
                .unwrap(),
        );
        state.update_codex_resource_snapshot(
            &key,
            throttle::state::CodexResourceSnapshot {
                plan_type: Some("promax".into()),
                primary: None,
                secondary: None,
                paid_credits: None,
                reset_credits_available: None,
                reset_credits: vec![],
                provider_limit_reached: false,
                observed_at_ms: now_secs() * 1_000,
                auth_freshness: throttle::state::CodexAuthFreshness::Valid,
                last_error_code: None,
            },
        );
        state.set_pinned(Some("codex/a".into()));
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let client = isolated_install_identity::managed_client();
        for model in ["gpt-6.1-terra", "gpt-6-sol", "gpt-5.5"] {
            let response = client
                .post(format!("{}/backend-api/codex/responses", proxy.url()))
                .json(&json!({"model":model,"stream":true,"input":"hi"}))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), 200, "HTTP {status}: {model}");
            assert_eq!(response.bytes().await.unwrap(), CODEX_SSE);
        }
        let calls = calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            [
                ("Bearer a".to_owned(), "gpt-6.1-terra".to_owned()),
                ("Bearer b".to_owned(), "gpt-6.1-terra".to_owned()),
                ("Bearer a".to_owned(), "gpt-6-sol".to_owned()),
                ("Bearer b".to_owned(), "gpt-6-sol".to_owned()),
                ("Bearer a".to_owned(), "gpt-5.5".to_owned()),
            ],
            "HTTP {status}: the pinned account keeps serving every other model"
        );
        let states = state.account_states();
        assert!(
            !states["codex/a"].billing_status.blocks_routing(),
            "HTTP {status}: rollout refusals never write billing authority"
        );
        assert!(state.is_available("codex/a"), "HTTP {status}");
        for model in ["gpt-6.1-terra", "gpt-6-sol"] {
            assert!(
                !state.is_available_for_model("codex/a", model),
                "HTTP {status}: the refused {model} lane is benched"
            );
        }
        state.set_pinned(None);
    }
}

// ---------------------------------------------------------------------------
// BEY-7181 review fix (DEF-627): a model-lane-dry pool is a model outcome.
// When every in-scope account is benched for the requested model, the next
// turn gets the terminal 404 `model_not_found` the pinned Codex 0.166.0
// client maps to `ModelNotFound`, with no `Retry-After`. A pool that mixes a
// model bench with real capacity keeps `capacity_wait`, with the capacity
// horizon only, never the ~30 min model bench.
// ---------------------------------------------------------------------------

/// Upstream that refuses `gpt-6.1-terra` (with `refusal` at `status`) for
/// every bearer in `refusing`, serves every other request, and stamps a turn
/// state on a served response so a later turn can bind strictly.
fn terra_refusing_upstream(
    calls: Arc<Mutex<Vec<(String, String)>>>,
    refusing: &'static [&'static str],
    status: u16,
    refusal: RefusalBody,
) -> Router {
    Router::new().route(
        "/backend-api/codex/responses",
        post(move |req: Request| {
            let calls = calls.clone();
            async move {
                let (parts, body) = req.into_parts();
                let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                let model = serde_json::from_slice::<serde_json::Value>(&body).unwrap()["model"]
                    .as_str()
                    .unwrap()
                    .to_owned();
                let auth = parts.headers["authorization"].to_str().unwrap().to_owned();
                calls.lock().unwrap().push((auth.clone(), model.clone()));
                if model == "gpt-6.1-terra" && refusing.contains(&auth.as_str()) {
                    Response::builder()
                        .status(status)
                        .header("content-type", "application/json")
                        .body(Body::from(refusal(&model)))
                        .unwrap()
                } else {
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .header("x-codex-turn-state", "rollout-turn-state")
                        .body(Body::from(CODEX_SSE))
                        .unwrap()
                }
            }
        }),
    )
}

/// The client-visible terminal model outcome: 404 `model_not_found`, no
/// `Retry-After`, `x-should-retry: false`, and the typed provenance.
async fn assert_terminal_model_outcome(response: reqwest::Response, reason: &str, case: &str) {
    assert_eq!(
        response.status(),
        404,
        "{case}: a model-lane-dry pool is a model outcome, never a capacity 429"
    );
    assert!(
        response.headers().get("retry-after").is_none(),
        "{case}: no Retry-After, let alone the ~30 min model bench"
    );
    assert_eq!(
        response
            .headers()
            .get("x-should-retry")
            .and_then(|v| v.to_str().ok()),
        Some("false"),
        "{case}"
    );
    let refusal: serde_json::Value = response.json().await.unwrap();
    assert_eq!(refusal["type"], "error", "{case}");
    assert_eq!(refusal["error"]["code"], "model_not_found", "{case}");
    assert_eq!(refusal["error"]["type"], "invalid_request_error", "{case}");
    assert_eq!(refusal["error"]["param"], "model", "{case}");
    assert_eq!(refusal["error"]["reason"], reason, "{case}");
    assert!(
        refusal["error"].get("retry_after_seconds").is_none(),
        "{case}"
    );
}

/// The never-served rollout with no `fallback_models`: the first turn relays
/// the buffered upstream refusal, the next turn inside the bench is the
/// terminal model outcome without upstream contact, and the pool keeps
/// serving every other model.
#[tokio::test]
async fn codex_model_lane_dry_next_turn_is_terminal_model_not_found() {
    let cases: [(u16, RefusalBody); 2] = [
        (400, legacy_entitlement_body),
        (403, typed_model_not_found_body),
    ];
    for (status, refusal) in cases {
        let calls = Arc::new(Mutex::new(Vec::new()));
        let upstream = TestServer::start(terra_refusing_upstream(
            calls.clone(),
            &["Bearer a", "Bearer b"],
            status,
            refusal,
        ))
        .await;
        let mut cfg = codex_config(vec![
            codex_account("codex/a", "a", upstream.url(), Some("workspace-a"), false),
            codex_account("codex/b", "b", upstream.url(), Some("workspace-b"), false),
        ]);
        cfg.pools.codex.traffic_control.queue_wait_ms = 600;
        cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
        let state = StateStore::new_empty();
        let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
        let proxy = TestServer::start(app).await;
        let client = isolated_install_identity::managed_client();
        let terra = json!({"model":"gpt-6.1-terra","stream":true,"input":"hi"});

        let first = client
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&terra)
            .send()
            .await
            .unwrap();
        assert_eq!(
            first.status(),
            status,
            "HTTP {status}: the first turn relays the buffered upstream refusal"
        );
        let _ = first.bytes().await.unwrap();
        assert_eq!(calls.lock().unwrap().len(), 2, "HTTP {status}");
        for account in ["codex/a", "codex/b"] {
            assert!(state.is_available(account), "HTTP {status}: {account}");
            assert!(
                !state.is_available_for_model(account, "gpt-6.1-terra"),
                "HTTP {status}: {account} is benched for the refused model only"
            );
        }

        let next = client
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-6.1-terra","stream":true,"input":"next turn"}))
            .send()
            .await
            .unwrap();
        assert_terminal_model_outcome(next, "model_entitlement", &format!("HTTP {status}")).await;
        assert_eq!(
            calls.lock().unwrap().len(),
            2,
            "HTTP {status}: the bench answers locally, without upstream contact"
        );

        let other = client
            .post(format!("{}/backend-api/codex/responses", proxy.url()))
            .json(&json!({"model":"gpt-5.5","stream":true,"input":"hi"}))
            .send()
            .await
            .unwrap();
        assert_eq!(
            other.status(),
            200,
            "HTTP {status}: other models still serve"
        );
        assert_eq!(other.bytes().await.unwrap(), CODEX_SSE);
        let pool_status: serde_json::Value = client
            .get(format!("{}/status", proxy.url()))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert!(
            pool_status["local_429_reasons"]["model_entitlement"]
                .as_u64()
                .unwrap()
                >= 1,
            "HTTP {status}: the typed provenance is still counted"
        );
    }
}

/// A pool that mixes a model bench (account A refused the model) with real
/// capacity (account B cooling for an hour) keeps `capacity_wait`, and its
/// `Retry-After` is B's capacity horizon, never A's shorter model bench.
#[tokio::test]
async fn codex_mixed_model_bench_and_capacity_carries_only_the_capacity_horizon() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let upstream = TestServer::start(terra_refusing_upstream(
        calls.clone(),
        &["Bearer a"],
        403,
        typed_model_not_found_body,
    ))
    .await;
    let mut cfg = codex_config(vec![
        codex_account("codex/a", "a", upstream.url(), Some("workspace-a"), false),
        codex_account("codex/b", "b", upstream.url(), Some("workspace-b"), false),
    ]);
    cfg.pools.codex.traffic_control.queue_wait_ms = 600;
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let state = StateStore::new_empty();
    state.set_pinned(Some("codex/a".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();
    let terra = json!({"model":"gpt-6.1-terra","stream":true,"input":"hi"});

    // A refuses Terra and is benched for it (about 30 min); B serves.
    let first = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&terra)
        .send()
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    let _ = first.bytes().await.unwrap();
    state.set_pinned(None);
    assert!(!state.is_available_for_model("codex/a", "gpt-6.1-terra"));
    // B now cools on capacity for an hour, longer than A's model bench.
    state.set_cooldown("codex/b", 3_600_000);

    let next = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&terra)
        .send()
        .await
        .unwrap();
    assert_eq!(
        next.status(),
        429,
        "a capacity horizon exists: a bounded wait"
    );
    let retry_after: u64 = next
        .headers()
        .get("retry-after")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse().ok())
        .expect("capacity_wait sets Retry-After");
    assert!(
        (3_590..=3_600).contains(&retry_after),
        "Retry-After is B's capacity horizon, never A's ~1,800 s model bench (got {retry_after})"
    );
    let refusal: serde_json::Value = next.json().await.unwrap();
    assert_eq!(refusal["error"]["code"], "capacity_wait");
    assert_eq!(refusal["error"]["type"], "rate_limit_error");
    assert_eq!(refusal["error"]["reason"], "all_cooling");
    assert_eq!(calls.lock().unwrap().len(), 2, "nothing forwarded");
}

/// A strict turn bound to an account whose only blocker is its bench for the
/// requested model gets the terminal model outcome, not a `capacity_wait`
/// whose `Retry-After` is the model bench.
#[tokio::test]
async fn codex_strict_turn_on_a_model_benched_account_gets_the_model_outcome() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let upstream = TestServer::start(terra_refusing_upstream(
        calls.clone(),
        &["Bearer a"],
        403,
        typed_model_not_found_body,
    ))
    .await;
    let mut cfg = codex_config(vec![
        codex_account("codex/a", "a", upstream.url(), Some("workspace-a"), false),
        codex_account("codex/b", "b", upstream.url(), Some("workspace-b"), false),
    ]);
    cfg.pools.codex.traffic_control.queue_wait_ms = 600;
    cfg.pools.codex.traffic_control.subscription_wait_ms = 50;
    let state = StateStore::new_empty();
    state.set_pinned(Some("codex/a".into()));
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    // Bind the turn on A with a model A serves, then release the pin.
    let bind = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&json!({"model":"gpt-5.5","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(bind.status(), 200);
    let _ = bind.bytes().await.unwrap();
    state.set_pinned(None);

    // The strict turn asks A for Terra: A refuses, the strict binding may not
    // rotate, and the real upstream diagnostic is returned.
    let refused = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "rollout-turn-state")
        .json(&json!({"model":"gpt-6.1-terra","stream":true,"input":"hi"}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 403);
    let _ = refused.bytes().await.unwrap();
    assert!(state.is_available("codex/a"));
    assert!(!state.is_available_for_model("codex/a", "gpt-6.1-terra"));

    // The same strict turn inside the bench: the bound account's sole blocker
    // is its model bench, so this is the terminal model outcome.
    let next = client
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .header("x-codex-turn-state", "rollout-turn-state")
        .json(&json!({"model":"gpt-6.1-terra","stream":true,"input":"next"}))
        .send()
        .await
        .unwrap();
    assert_terminal_model_outcome(next, "strict_binding_benched", "strict turn").await;
    assert_eq!(
        calls.lock().unwrap().clone(),
        [
            ("Bearer a".to_owned(), "gpt-5.5".to_owned()),
            ("Bearer a".to_owned(), "gpt-6.1-terra".to_owned()),
        ],
        "a strict turn never rotates to B and the bench answers locally"
    );
}

// ---------------------------------------------------------------------------
// BEY-7223: the Codex paid lane prices the OpenAI `service_tier` it forwards.
// OpenAI bills `service_tier: "priority"` (Codex Fast) at 2x every class, so
// the pre-dispatch hold and the terminal settlement price the tier the final
// body selects; a tier with no priced row never reaches the paid lane.
// ---------------------------------------------------------------------------

const PAID_TIER_ACCOUNT: &str = "codex/api-overflow";
const PAID_TIER_RESERVATION_OUTPUT: u64 = 32;
const PAID_TIER_MAX_OUTPUT: u64 = 64;

/// An OpenAI API Responses stream whose terminal reports 1,000 prompt tokens
/// (200 of them cached) and 100 output tokens.
fn paid_tier_sse(model: &str) -> String {
    format!(
        "event: response.created\ndata: {{\"type\":\"response.created\",\"response\":{{\"id\":\"resp_paid\",\"model\":\"{model}\",\"status\":\"in_progress\",\"output\":[]}}}}\n\n\
event: response.completed\ndata: {{\"type\":\"response.completed\",\"response\":{{\"id\":\"resp_paid\",\"model\":\"{model}\",\"status\":\"completed\",\"output\":[],\"usage\":{{\"input_tokens\":1000,\"input_tokens_details\":{{\"cached_tokens\":200}},\"output_tokens\":100,\"total_tokens\":1100}}}}}}\n\n"
    )
}

/// What one request through a Codex pool whose only lane is a paid OpenAI
/// API account left behind.
struct PaidTierExchange {
    status: u16,
    retry_after: Option<String>,
    body: Bytes,
    hits: usize,
    /// The forwarded body and the live hold read while it was in flight.
    dispatched: Option<(Bytes, f64)>,
    settled: f64,
    paid_today: f64,
    reserved_after: f64,
    rows: Vec<throttle::state::RequestLog>,
}

impl PaidTierExchange {
    fn hold(&self) -> f64 {
        self.dispatched
            .as_ref()
            .expect("the request was dispatched")
            .1
    }

    fn forwarded(&self) -> serde_json::Value {
        let (body, _) = self
            .dispatched
            .as_ref()
            .expect("the request was dispatched");
        serde_json::from_slice(body).unwrap()
    }

    fn forwarded_len(&self) -> u64 {
        let (body, _) = self
            .dispatched
            .as_ref()
            .expect("the request was dispatched");
        body.len() as u64
    }
}

async fn codex_paid_tier_exchange(model: &str, request: serde_json::Value) -> PaidTierExchange {
    let state = StateStore::new_empty();
    let hits = Arc::new(AtomicUsize::new(0));
    let dispatched = Arc::new(Mutex::new(None::<(Bytes, f64)>));
    let sse = paid_tier_sse(model);
    let upstream = TestServer::start(Router::new().route(
        "/v1/responses",
        post({
            let state = state.clone();
            let hits = Arc::clone(&hits);
            let dispatched = Arc::clone(&dispatched);
            move |req: Request| {
                let state = state.clone();
                let hits = Arc::clone(&hits);
                let dispatched = Arc::clone(&dispatched);
                let sse = sse.clone();
                async move {
                    hits.fetch_add(1, Ordering::SeqCst);
                    let body = axum::body::to_bytes(req.into_body(), usize::MAX)
                        .await
                        .unwrap();
                    // The live pre-dispatch hold, read while the attempt is
                    // in flight at the provider.
                    let hold = state.reserved_today_usd(PAID_TIER_ACCOUNT);
                    *dispatched.lock().unwrap() = Some((body, hold));
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .body(Body::from(sse))
                        .unwrap()
                }
            }
        }),
    ))
    .await;
    let mut paid = codex_account(PAID_TIER_ACCOUNT, "unused", upstream.url(), None, false);
    paid.provider = Provider::OpenAIApi;
    paid.plan_type = "api-overflow".into();
    paid.credential = Some(Credential::Apikey {
        key: "fixture-codex-api-key".into(),
    });
    let mut cfg = codex_config(vec![paid]);
    cfg.server.max_startup_wait_ms = 0;
    cfg.server.request_timeout_secs = 5;
    let overflow = throttle::config::ApiOverflowConfig {
        enabled: true,
        account: Some(PAID_TIER_ACCOUNT.into()),
        daily_budget_usd: 100.0,
        budget_explicit: true,
        warmup_requests: 0,
        warmup_ms: 0,
        max_output_tokens: PAID_TIER_MAX_OUTPUT,
        reservation_output_tokens: PAID_TIER_RESERVATION_OUTPUT,
        ..Default::default()
    };
    cfg.pools.codex.overflow = overflow.clone();
    cfg.pools.codex.traffic_control.queue_wait_ms = 1_200;
    cfg.api_overflow = overflow;
    let (app, _, _) = create_app_with_state(cfg, state.clone(), None).unwrap();
    let proxy = TestServer::start(app).await;
    let response = isolated_install_identity::managed_client()
        .post(format!("{}/backend-api/codex/responses", proxy.url()))
        .json(&request)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let retry_after = response
        .headers()
        .get("retry-after")
        .and_then(|value| value.to_str().ok())
        .map(ToOwned::to_owned);
    let body = response.bytes().await.unwrap();
    let dispatched = dispatched.lock().unwrap().take();
    PaidTierExchange {
        status,
        retry_after,
        body,
        hits: hits.load(Ordering::SeqCst),
        dispatched,
        settled: state.account_spend_today_usd(PAID_TIER_ACCOUNT),
        paid_today: state.savings_snapshot().today_paid_usd,
        reserved_after: state.reserved_today_usd(PAID_TIER_ACCOUNT),
        rows: state.recent_requests_snapshot(),
    }
}

/// A Codex request body whose serialized length does not depend on the tier
/// it names: the `input` text absorbs the difference, so every tier forwards
/// the same byte count and the hold's prompt estimate is identical.
fn paid_tier_request(model: &str, tier: Option<serde_json::Value>) -> serde_json::Value {
    const WIDTH: usize = 128;
    let mut request = json!({"model": model, "stream": true, "input": ""});
    if let Some(tier) = tier {
        request["service_tier"] = tier;
    }
    let used = serde_json::to_vec(&request).unwrap().len();
    request["input"] = json!("x".repeat(WIDTH - used));
    request
}

/// BEY-7223 detector: on the same model and the same token counts, a
/// `service_tier: "priority"` request holds and settles at exactly twice the
/// Standard request, records `fast` on its request row, and forwards its tier
/// unchanged; an absent, `"default"` or `"auto"` tier prices exactly as
/// Standard. Covers a newly priced GPT-6 row (`gpt-6-sol`, whose pinned
/// client default tier is `priority`) and the flat GPT tier (`gpt-5.4`).
/// SABOTAGE: reserving at `fast = false` turns the hold assertion red;
/// carrying `fast = false` into the completion record turns the settlement
/// and row assertions red.
#[tokio::test]
async fn codex_paid_priority_tier_holds_and_settles_at_exactly_twice_standard() {
    let spend = throttle::pricing::TokenSpend {
        input: 800,
        cache_read: 200,
        output: 100,
        ..Default::default()
    };
    for model in ["gpt-6-sol", "gpt-5.4"] {
        let mut by_tier = Vec::new();
        for tier in [
            Some(json!("default")),
            None,
            Some(serde_json::Value::Null),
            Some(json!("auto")),
            Some(json!("priority")),
        ] {
            let label = format!("{model} tier={tier:?}");
            let exchange =
                codex_paid_tier_exchange(model, paid_tier_request(model, tier.clone())).await;
            assert_eq!(exchange.status, 200, "{label}");
            assert_eq!(exchange.hits, 1, "{label}: one paid dispatch");
            assert_eq!(
                exchange.forwarded().get("service_tier"),
                tier.as_ref(),
                "{label}: the tier is forwarded unchanged"
            );
            let fast = tier.as_ref().and_then(serde_json::Value::as_str) == Some("priority");
            let expected_hold = throttle::pricing::overflow_reservation_usd_at(
                model,
                fast,
                throttle::pricing::reservation_prompt_tokens(exchange.forwarded_len()),
                PAID_TIER_RESERVATION_OUTPUT,
                PAID_TIER_MAX_OUTPUT,
            )
            .unwrap();
            assert!(
                (exchange.hold() - expected_hold).abs() < 1e-12,
                "{label}: held {} expected {expected_hold}",
                exchange.hold()
            );
            let expected_settle =
                throttle::pricing::strict_api_cost_usd_at(model, fast, spend).unwrap();
            assert!(
                (exchange.settled - expected_settle).abs() < 1e-12,
                "{label}: settled {} expected {expected_settle}",
                exchange.settled
            );
            assert!(
                (exchange.paid_today - exchange.settled).abs() < 1e-12,
                "{label}: global paid spend uses the same settlement"
            );
            assert_eq!(
                exchange.reserved_after, 0.0,
                "{label}: the hold is consumed once"
            );
            assert_eq!(exchange.rows.len(), 1, "{label}");
            assert!(exchange.rows[0].paid, "{label}");
            assert_eq!(
                exchange.rows[0].fast, fast,
                "{label}: the row records the tier"
            );
            by_tier.push((label, exchange));
        }
        let (_, standard) = &by_tier[0];
        let (_, priority) = by_tier.last().unwrap();
        for (label, exchange) in &by_tier {
            assert_eq!(
                exchange.forwarded_len(),
                standard.forwarded_len(),
                "{label}: the same prompt estimate for every tier"
            );
        }
        for (label, exchange) in &by_tier[..by_tier.len() - 1] {
            assert_eq!(
                exchange.hold(),
                standard.hold(),
                "{label} holds as Standard"
            );
            assert_eq!(
                exchange.settled, standard.settled,
                "{label} settles as Standard"
            );
        }
        assert!(standard.hold() > 0.0 && standard.settled > 0.0, "{model}");
        assert!(
            (priority.hold() - 2.0 * standard.hold()).abs() < 1e-12,
            "{model}: priority holds {} vs Standard {}",
            priority.hold(),
            standard.hold()
        );
        assert!(
            (priority.settled - 2.0 * standard.settled).abs() < 1e-12,
            "{model}: priority settles {} vs Standard {}",
            priority.settled,
            standard.settled
        );
    }
}

/// BEY-7223 detector: a tier with no priced row — `"ultrafast"`, `"flex"`
/// (billed at Batch API rates, which no row carries), `"scale"` or a
/// non-string value — is refused on the paid lane with the typed
/// `overflow_unpriced` paid-lane-policy 429 before any hold or provider
/// effect; it is never priced conservatively. SABOTAGE: classifying an
/// unknown tier as Standard dispatches it and turns every assertion red.
#[tokio::test]
async fn codex_paid_unpriced_service_tier_never_reserves_or_dispatches() {
    for tier in [json!("ultrafast"), json!("flex"), json!("scale"), json!(2)] {
        let label = format!("tier={tier}");
        let exchange =
            codex_paid_tier_exchange("gpt-6-sol", paid_tier_request("gpt-6-sol", Some(tier))).await;
        assert_eq!(exchange.status, 429, "{label}");
        assert_eq!(exchange.retry_after.as_deref(), Some("60"), "{label}");
        let body: serde_json::Value = serde_json::from_slice(&exchange.body).unwrap();
        assert_eq!(body["error"]["code"], "paid_lane_policy", "{label}: {body}");
        assert_eq!(
            body["error"]["reason"], "overflow_unpriced",
            "{label}: {body}"
        );
        assert_eq!(exchange.hits, 0, "{label}: no provider effect");
        assert!(exchange.dispatched.is_none(), "{label}");
        assert_eq!(exchange.reserved_after, 0.0, "{label}: no hold");
        assert_eq!(exchange.settled, 0.0, "{label}: no spend");
        assert_eq!(exchange.paid_today, 0.0, "{label}");
    }
}

// ---------------------------------------------------------------------------
// BEY-7279: app starts never meet a busy install identity
// ---------------------------------------------------------------------------

/// Every app in this file starts through `isolated_install_identity`, which
/// establishes one install identity per process under a scratch root. Under
/// an ambient identity lock held by another process, as a sibling test
/// process holds it in the Bazel sqlite tier, eight apps still start at once;
/// the production constructor is the control and is refused there.
#[cfg(target_os = "linux")]
#[test]
fn concurrent_app_starts_never_meet_a_busy_install_identity() {
    isolated_install_identity::detect_concurrent_app_starts("isolated_identity_detector_child");
}

/// The detector's child (a no-op in an ordinary run).
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn isolated_identity_detector_child() {
    let config = || {
        codex_config(vec![codex_account(
            "codex/one",
            "token",
            "http://127.0.0.1:9".to_owned(),
            None,
            false,
        )])
    };
    isolated_install_identity::detector_child(
        isolated_install_identity::DETECTOR_APPS,
        || create_app_with_state(config(), StateStore::new_empty(), None).map(drop),
        || {
            throttle::proxy::create_app_with_state(config(), StateStore::new_empty(), None)
                .map(drop)
        },
    );
}
