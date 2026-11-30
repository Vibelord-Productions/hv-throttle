//! Containment-metrics characterization (Phase 1, Task 7).
//!
//! Drives N plain `/v1/messages` requests through a real throttle app over a
//! real TcpListener to a real mock upstream, then asserts `/metrics` exposes
//! the five additive containment series — request intents, upstream attempts,
//! client-delivered tokens, provider-consumed tokens — plus the derived
//! `throttle_attempt_amplification` (attempts / intents that received >= 1
//! attempt). Kept in its own integration crate so the process-global counter
//! store observes ONLY this test's driven load (deterministic absolute values).

use std::net::SocketAddr;

use axum::extract::Request;
use axum::response::IntoResponse;
use axum::routing::post;
use axum::Router;
use serde_json::json;
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;
use isolated_install_identity::create_app_with_state;
use throttle::state::StateStore;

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

const TOKEN_1: &str = "containment-oauth-token-account-1";

fn oauth_account(name: &str, token: &str) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        plan_type: "pro".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: token.into(),
            refresh_token: "containment-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: None,
        model: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
    }
}

fn single_account_cfg(upstream_url: String) -> Config {
    Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![oauth_account("acct-1", TOKEN_1)],
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 1,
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

/// Extract a single Prometheus sample value for `series{pool="claude"}`.
fn metric_value(body: &str, series: &str) -> Option<f64> {
    let needle = format!("{series}{{pool=\"claude\"}} ");
    body.lines()
        .find(|line| line.starts_with(&needle))
        .and_then(|line| line[needle.len()..].trim().parse::<f64>().ok())
}

#[tokio::test]
async fn metrics_expose_containment_series_and_amplification() {
    const N: u64 = 4;
    const INPUT: u64 = 11;
    const OUTPUT: u64 = 7;

    let upstream = TestServer::start(Router::new().route(
        "/v1/messages",
        post(|_req: Request| async move {
            axum::Json(json!({
                "id": "msg_containment",
                "type": "message",
                "role": "assistant",
                "model": "claude-fable-5",
                "content": [{"type": "text", "text": "ok"}],
                "usage": {"input_tokens": INPUT, "output_tokens": OUTPUT}
            }))
            .into_response()
        }),
    ))
    .await;

    let (app, _, _) = create_app_with_state(
        single_account_cfg(upstream.url()),
        StateStore::new_empty(),
        None,
    )
    .unwrap();
    let proxy = TestServer::start(app).await;
    let client = isolated_install_identity::managed_client();

    for _ in 0..N {
        let resp = client
            .post(format!("{}/v1/messages", proxy.url()))
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .body(r#"{"model":"claude-fable-5","max_tokens":16,"messages":[{"role":"user","content":"hi"}]}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let _ = resp.bytes().await.unwrap();
    }

    let body = client
        .get(format!("{}/metrics", proxy.url()))
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();

    // All five containment series are present on /metrics.
    let intents = metric_value(&body, "throttle_request_intents_total")
        .expect("throttle_request_intents_total missing");
    let attempts = metric_value(&body, "throttle_upstream_attempts_total")
        .expect("throttle_upstream_attempts_total missing");
    let delivered = metric_value(&body, "throttle_client_delivered_tokens_total")
        .expect("throttle_client_delivered_tokens_total missing");
    let consumed = metric_value(&body, "throttle_provider_consumed_tokens_total")
        .expect("throttle_provider_consumed_tokens_total missing");
    let amplification = metric_value(&body, "throttle_attempt_amplification")
        .expect("throttle_attempt_amplification missing");

    // Fresh process: exactly the driven load.
    assert_eq!(intents, N as f64, "one intent per driven request");
    assert_eq!(
        attempts, N as f64,
        "one upstream attempt per request (200 first try)"
    );
    assert_eq!(
        delivered,
        (N * (INPUT + OUTPUT)) as f64,
        "client-delivered tokens = sum of served input+output"
    );
    assert_eq!(
        consumed,
        (N * (INPUT + OUTPUT)) as f64,
        "provider-consumed tokens = sum of served input+output"
    );

    // Amplification equals attempts / intents-that-got-an-attempt. Here every
    // intent forwarded exactly once, so the ratio is 1.0.
    assert_eq!(
        amplification, 1.0,
        "attempts/intents amplification for the driven load"
    );
    assert!(
        (amplification - attempts / intents).abs() < 1e-9,
        "derived amplification must equal attempts/intents for this single-attempt load"
    );
}
