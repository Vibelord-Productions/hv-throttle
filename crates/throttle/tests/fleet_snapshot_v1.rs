//! Production-router contract for the reconciler-free Fleet v1 projection.

use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

use reqwest::Client;
use tokio::net::TcpListener;

use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::proxy::{create_control_app, Runtime};
use throttle::state::{RequestLog, StateStore};

const CONTROL_KEY: &str = "fleet-v1-control-key";
static TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

fn isolate_data_dir() -> &'static std::path::Path {
    static DIR: OnceLock<std::path::PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let path = std::env::temp_dir().join(format!("throttle-fleet-v1-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&path).expect("create Fleet v1 scratch root");
        std::env::set_var("XDG_DATA_HOME", &path);
        path
    })
}

fn account() -> AccountConfig {
    AccountConfig {
        name: "fleet-v1-claude".into(),
        plan_type: "pro".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: "fleet-v1-oauth".into(),
            refresh_token: "fleet-v1-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

fn config() -> Config {
    Config {
        server: ServerConfig {
            host: "127.0.0.1".into(),
            port: 0,
            remote_key: Some(CONTROL_KEY.into()),
            upstream_url: "http://127.0.0.1:9".into(),
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![account()],
        config_file: std::path::PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 4,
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

struct Server {
    address: SocketAddr,
    _stop: tokio::sync::oneshot::Sender<()>,
}

impl Server {
    async fn start(state: StateStore) -> Self {
        let app = create_control_app(config(), state, &Arc::new(Runtime::new()))
            .expect("build production control router");
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind Fleet v1 fixture");
        let address = listener.local_addr().expect("fixture address");
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await
                .expect("serve Fleet v1 fixture");
        });
        Self { address, _stop: tx }
    }

    fn url(&self, suffix: &str) -> String {
        format!("http://{}{}", self.address, suffix)
    }
}

#[tokio::test]
async fn production_fleet_v1_route_is_guarded_bounded_and_reconciler_free() {
    let _guard = TEST_LOCK.lock().await;
    let data_root = isolate_data_dir();
    let state = StateStore::new_empty();
    state.record_request(RequestLog {
        ts_ms: throttle::state::now_ms_pub().saturating_sub(100),
        account: "fleet-v1-claude".into(),
        model: "claude-opus-4-8".into(),
        requested_model: "claude-opus-4-8".into(),
        status: 200,
        output_tokens: 9,
        delivered_output_tokens: None,
        session_id: "unknown-delivery".into(),
        ..Default::default()
    });
    let server = Server::start(state).await;
    let client = Client::new();

    let unauth = client
        .get(server.url("/v1/fleet/snapshot"))
        .send()
        .await
        .expect("unauthenticated request");
    assert_eq!(
        unauth.status(),
        401,
        "Fleet v1 must stay control-auth guarded"
    );

    let response = client
        .get(server.url("/v1/fleet/snapshot?history_window=7d&events_after=0"))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .expect("Fleet v1 request")
        .error_for_status()
        .expect("Fleet v1 success");
    let body: serde_json::Value = response.json().await.expect("Fleet v1 JSON");
    assert_eq!(body["schema"], "throttle.fleet.v1");
    assert_eq!(body["version"], 1);
    assert_eq!(body["history_window"], "7d");
    let pools = body["pools"].as_object().expect("Fleet pools object");
    assert_eq!(
        pools.keys().map(String::as_str).collect::<Vec<_>>(),
        ["claude", "codex", "deepseek", "kimi", "muse-code", "zai"],
        "the production composer must enumerate every configured Fleet namespace"
    );
    let claude = &body["pools"]["claude"];
    assert!(claude["capacity_evidence"]["quota_sustainability"][0]["utilization_5h"].is_null());
    let admission = &claude["capacity_evidence"]["admission"];
    assert_eq!(admission["account_count"], 1);
    assert_eq!(admission["observed_accounts"], 0);
    assert!(admission["in_flight_total"].is_null());
    assert!(admission["limit_total"].is_null());
    assert!(admission["saturated_accounts"].is_null());
    assert!(claude["capacity_evidence"]["delivered_goodput"]["tok_per_min"].is_null());
    for key in ["shadow_lifecycle", "shadow_recorder", "shadow_health"] {
        assert!(
            claude["status"].get(key).is_none(),
            "Fleet v1 leaked reconciler-only status field {key}"
        );
    }
    for key in ["reconciler", "service_tiers"] {
        assert!(
            body.get(key).is_none(),
            "Fleet v1 leaked removed field {key}"
        );
    }
    let events = body["events"].as_array().expect("bounded Fleet event tail");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0]["kind"], "request_completed");
    assert_eq!(events[0]["pool"], "claude");
    assert_eq!(events[0]["cursor"], 1);
    let event_cursor = body["event_cursor"]
        .as_str()
        .expect("opaque Fleet event cursor");
    assert!(event_cursor.ends_with(":1"), "{event_cursor}");
    let stable_snapshot_id = body["snapshot_id"].as_str().unwrap().to_owned();

    let incremental: serde_json::Value = client
        .get(server.url(&format!(
            "/v1/fleet/snapshot?history_window=7d&events_after={event_cursor}"
        )))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .expect("incremental Fleet request")
        .error_for_status()
        .expect("incremental Fleet success")
        .json()
        .await
        .expect("incremental Fleet JSON");
    assert_eq!(incremental["snapshot_id"], stable_snapshot_id);
    assert_eq!(incremental["events"].as_array().map(Vec::len), Some(0));
    assert_eq!(incremental["event_cursor"], event_cursor);
    assert!(body["pools"]["claude"]["throughput"]["buckets"]
        .as_array()
        .is_some_and(|buckets| buckets.len() <= 10_080));
    assert!(
        !data_root.join("throttle/ledger.sqlite").exists(),
        "Fleet v1 must not create or open a reconciler ledger"
    );

    let invalid = client
        .get(server.url("/v1/fleet/snapshot?history_window=forever"))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .expect("invalid history request");
    assert_eq!(invalid.status(), 400);

    let retired_unauth = client
        .get(server.url("/v2/offers"))
        .send()
        .await
        .expect("unauthenticated retired route request");
    assert_eq!(retired_unauth.status(), 401);
    let retired = client
        .get(server.url("/v2/offers"))
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .expect("authenticated retired route request");
    assert_eq!(retired.status(), 410);
    let retired: serde_json::Value = retired.json().await.expect("retirement tombstone");
    assert_eq!(retired["error"]["code"], "reconciler_retired");
    assert_eq!(
        retired["error"]["monitor_replacement"],
        "/v1/fleet/snapshot"
    );
    assert!(
        !data_root.join("throttle/ledger.sqlite").exists(),
        "retired v2 tombstones must not open the historical ledger"
    );
}
