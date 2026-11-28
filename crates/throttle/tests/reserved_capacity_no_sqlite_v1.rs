#![cfg(all(not(feature = "sqlite"), target_os = "linux"))]

//! Production-router proof for the reserved-capacity no-SQLite build.
//!
//! The direct service and status-helper tests are not enough: a composition
//! root could still read the two reserved credentials, create its install
//! identity/database, or forget to guard the HTTP routes. This test captures
//! the managed-token snapshot first (the real daemon ordering), removes the
//! entire isolated state directory, and then drives the exact token-aware
//! control-router constructor. Both reserved environment values are present.
//! Entering either production credential/authority loader would recreate the
//! install identity, so the absent state directory is an observable trap rather
//! than an inference from a successful response.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::Router;
use reqwest::{Client, StatusCode};
use tokio::net::TcpListener;

use throttle::config::{
    Config, PoolsConfig, ReservedCapacityConfig, ReservedCapacityPoolConfig, ServerConfig,
};
use throttle::proxy::{create_control_app_with_tokens_and_reserved_capacity, Runtime};
use throttle::reserved_capacity::{
    unix_ms_to_rfc3339, CapabilitiesResponse, CapabilityStatus, CreateBookingRequest, ErrorCode,
    RequestDigest, ReservedCapacityPolicy, ReservedCapacityService, ReservedError,
    ReservedProvider, BOOKING_SCHEMA_V1, CAPABILITIES_SCHEMA_V1,
};
use throttle::state::{now_ms_pub, StateStore};
use throttle::throttle_base::ManagedLocalClientTokens;

const CONTROL_KEY: &str = "reserved-no-sqlite-control-fixture";
const ANTHROPIC_ENV: &str = "ANTHROPIC_API_KEY2";
const OPENAI_ENV: &str = "OPENAI_API_KEY";
const ANTHROPIC_SECRET: &str = "reserved-no-sqlite-anthropic-canary";
const OPENAI_SECRET: &str = "reserved-no-sqlite-openai-canary";
const BOOKING_EPOCH_SECS: u64 = 3_600;
const NON_GUARANTEE: &str = "provider-best-effort; no rate-limit, throughput, latency, availability, queue-position, or SLA guarantee";

struct ScratchDir(PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "throttle-reserved-no-sqlite-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&path).expect("create isolated no-SQLite scratch root");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct EnvRestore(Vec<(&'static str, Option<OsString>)>);

impl EnvRestore {
    fn set(values: &[(&'static str, OsString)]) -> Self {
        let previous = values
            .iter()
            .map(|(name, value)| {
                let previous = std::env::var_os(name);
                std::env::set_var(name, value);
                (*name, previous)
            })
            .collect();
        Self(previous)
    }
}

impl Drop for EnvRestore {
    fn drop(&mut self) {
        for (name, value) in self.0.drain(..).rev() {
            match value {
                Some(value) => std::env::set_var(name, value),
                None => std::env::remove_var(name),
            }
        }
    }
}

struct TestServer {
    address: SocketAddr,
    shutdown: Option<tokio::sync::oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(app: Router) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind no-SQLite control listener");
        let address = listener
            .local_addr()
            .expect("read control listener address");
        let (shutdown, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = stopped.await;
                })
                .await
                .expect("serve no-SQLite control router");
        });
        Self {
            address,
            shutdown: Some(shutdown),
            task,
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.address)
    }

    async fn stop(mut self) {
        if let Some(shutdown) = self.shutdown.take() {
            let _ = shutdown.send(());
        }
        self.task.await.expect("join no-SQLite control router");
    }
}

fn pool(
    enabled: bool,
    generation: u64,
    daily_authorized_micros: u64,
    model: &str,
) -> ReservedCapacityPoolConfig {
    ReservedCapacityPoolConfig {
        enabled,
        generation,
        daily_authorized_micros,
        concurrency_slots: 2,
        starts_per_epoch: 8,
        max_output_tokens: 4_096,
        allowed_models: BTreeSet::from([model.to_owned()]),
    }
}

fn config(scratch: &Path) -> Config {
    let reserved_capacity = ReservedCapacityConfig {
        enabled: true,
        booking_epoch_secs: BOOKING_EPOCH_SECS,
        max_future_epochs: 24,
        booking_table_limit: 8,
        event_limit: 8,
        burn_bucket_secs: 300,
        burn_bucket_limit: 8,
        anthropic: pool(true, 17, 5_000_000, "claude-sonnet-5"),
        // The disabled sibling is load-bearing: a no-SQLite build must not
        // flatten explicit pool disablement into `not_compiled`.
        openai: pool(false, 23, 7_000_000, "gpt-5.4"),
    };
    let server = ServerConfig {
        host: "127.0.0.1".to_owned(),
        port: 0,
        control_port: 0,
        remote_key: Some(CONTROL_KEY.to_owned()),
        health_check_enabled: false,
        telemetry: false,
        ..ServerConfig::default()
    };
    let classifier = throttle::config::ClassifierConfig {
        enabled: false,
        ..Default::default()
    };
    let bridge = throttle::config::BridgeConfig {
        enabled: false,
        ..Default::default()
    };

    Config {
        schema_version: 5,
        server,
        accounts: Vec::new(),
        config_file: scratch.join("config.toml"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        pools: PoolsConfig {
            reserved_capacity,
            ..PoolsConfig::default()
        },
        secrets: Default::default(),
        classifier,
        bridge,
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    }
}

fn assert_no_reserved_authority(state_dir: &Path) {
    assert!(
        !state_dir.exists(),
        "the no-SQLite stub created the isolated state directory"
    );
    for name in [
        "reserved-capacity.sqlite",
        "reserved-capacity.sqlite-wal",
        "reserved-capacity.sqlite-shm",
        "reserved-capacity.sqlite-journal",
    ] {
        assert!(
            !state_dir.join(name).exists(),
            "the no-SQLite stub created reserved-capacity authority artifact {name}"
        );
    }
}

fn assert_no_fixture_secret(bytes: &[u8]) {
    for secret in [ANTHROPIC_SECRET.as_bytes(), OPENAI_SECRET.as_bytes()] {
        assert!(
            !bytes.windows(secret.len()).any(|window| window == secret),
            "a no-SQLite control response exposed a planted reserved credential"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enabled_no_sqlite_config_exposes_only_guarded_stub_and_opens_no_authority() {
    let scratch = ScratchDir::new();
    let data_home = scratch.path().join("data");
    let config_home = scratch.path().join("config");
    let home = scratch.path().join("home");
    std::fs::create_dir_all(&data_home).expect("create isolated XDG data root");
    std::fs::create_dir_all(&config_home).expect("create isolated XDG config root");
    std::fs::create_dir_all(&home).expect("create isolated home root");
    let _env = EnvRestore::set(&[
        ("XDG_DATA_HOME", data_home.clone().into_os_string()),
        ("XDG_CONFIG_HOME", config_home.into_os_string()),
        ("HOME", home.into_os_string()),
        (ANTHROPIC_ENV, OsString::from(ANTHROPIC_SECRET)),
        (OPENAI_ENV, OsString::from(OPENAI_SECRET)),
    ]);

    assert!(std::env::var_os(ANTHROPIC_ENV).is_some());
    assert!(std::env::var_os(OPENAI_ENV).is_some());

    // Production establishes this snapshot before resolving reserved capacity.
    // Its creation is also the positive control for the artifact trap below.
    let managed_tokens = ManagedLocalClientTokens::establish()
        .expect("establish isolated production managed-token snapshot");
    let state_path = throttle::throttle_base::state_path();
    let state_dir = state_path
        .parent()
        .expect("state path has a parent")
        .to_path_buf();
    let install_id = throttle::throttle_base::install_id_path();
    assert!(state_dir.starts_with(&data_home));
    assert!(
        install_id.is_file(),
        "artifact trap positive control is live"
    );

    // Retain only the in-memory token snapshot. Any later loader entry that
    // rereads install identity (the compatibility
    // `load_reserved_capacity_install_authority` path) must recreate this
    // directory through its install-scoped key derivation.
    std::fs::remove_dir_all(&state_dir).expect("remove positive-control install identity");
    assert_no_reserved_authority(&state_dir);

    let config = config(scratch.path());
    let policy = ReservedCapacityPolicy::try_from(config.reserved_capacity())
        .expect("resolve valid enabled no-SQLite policy");
    let service =
        ReservedCapacityService::open_without_credentials(&state_dir, policy, now_ms_pub())
            .expect("open the non-SQLite capability stub without credential authority");
    assert!(
        service.database_path().is_none(),
        "a non-SQLite service must expose no database path"
    );
    assert_no_reserved_authority(&state_dir);

    let runtime = Arc::new(Runtime::new());
    let app = create_control_app_with_tokens_and_reserved_capacity(
        config,
        StateStore::new_empty(),
        &runtime,
        &managed_tokens,
        Some(Arc::new(service)),
    )
    .expect("construct the production token-aware control router");
    assert_no_reserved_authority(&state_dir);

    let server = TestServer::start(app).await;
    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .expect("build no-SQLite HTTP client");
    let capabilities_url = format!("{}/v1/reserved-capacity/capabilities", server.url());

    let unauthenticated = client
        .get(&capabilities_url)
        .send()
        .await
        .expect("call guarded capability route without authority");
    assert_eq!(
        unauthenticated.status(),
        StatusCode::UNAUTHORIZED,
        "the no-SQLite capability stub must remain behind control auth"
    );
    assert_no_reserved_authority(&state_dir);

    let authenticated = client
        .get(&capabilities_url)
        .header("x-api-key", CONTROL_KEY)
        .send()
        .await
        .expect("call guarded capability route with control authority");
    assert_eq!(authenticated.status(), StatusCode::OK);
    let capability_bytes = authenticated
        .bytes()
        .await
        .expect("read no-SQLite capability response");
    assert_no_fixture_secret(&capability_bytes);
    let capabilities: CapabilitiesResponse =
        serde_json::from_slice(&capability_bytes).expect("decode no-SQLite capabilities");
    assert_eq!(capabilities.schema, CAPABILITIES_SCHEMA_V1);
    assert_eq!(capabilities.pools.len(), 2);
    let anthropic = capabilities
        .pools
        .iter()
        .find(|pool| pool.provider == ReservedProvider::Anthropic)
        .expect("Anthropic capability is present");
    assert_eq!(anthropic.status, CapabilityStatus::NotCompiled);
    assert_eq!(anthropic.generation, Some(17));
    assert_eq!(anthropic.allowed_models, vec!["claude-sonnet-5"]);
    assert_eq!(anthropic.fulfillment, NON_GUARANTEE);
    let openai = capabilities
        .pools
        .iter()
        .find(|pool| pool.provider == ReservedProvider::OpenAi)
        .expect("OpenAI capability is present");
    assert_eq!(openai.status, CapabilityStatus::Disabled);
    assert_eq!(openai.generation, Some(23));
    assert_eq!(openai.allowed_models, vec!["gpt-5.4"]);
    assert_eq!(openai.fulfillment, NON_GUARANTEE);
    assert_no_reserved_authority(&state_dir);

    let now = now_ms_pub();
    let epoch_ms = BOOKING_EPOCH_SECS * 1_000;
    let epoch_start_ms = now
        .checked_div(epoch_ms)
        .and_then(|epoch| epoch.checked_add(1))
        .and_then(|epoch| epoch.checked_mul(epoch_ms))
        .expect("derive a representable next booking epoch");
    let booking_body = serde_json::to_vec(&CreateBookingRequest {
        schema: BOOKING_SCHEMA_V1.to_owned(),
        provider: ReservedProvider::Anthropic,
        model: "claude-sonnet-5".to_owned(),
        epoch_start: unix_ms_to_rfc3339(epoch_start_ms),
        hold_micros: 1_000_000,
        concurrency_slots: 1,
        starts: 1,
    })
    .expect("encode valid no-SQLite booking request");
    let booking_refusal = client
        .post(format!("{}/v1/capacity-bookings", server.url()))
        .header("x-api-key", CONTROL_KEY)
        .header("idempotency-key", "no-sqlite-booking-0001")
        .header(
            "content-digest",
            RequestDigest::from_exact_body(&booking_body).canonical_header(),
        )
        .header("content-type", "application/json")
        .body(booking_body)
        .send()
        .await
        .expect("submit authenticated no-SQLite booking");
    assert_eq!(
        booking_refusal.status(),
        StatusCode::SERVICE_UNAVAILABLE,
        "the capability stub must never accept a booking"
    );
    let refusal_bytes = booking_refusal
        .bytes()
        .await
        .expect("read no-SQLite booking refusal");
    assert_no_fixture_secret(&refusal_bytes);
    let refusal: ReservedError =
        serde_json::from_slice(&refusal_bytes).expect("decode typed no-SQLite refusal");
    assert_eq!(refusal.schema, BOOKING_SCHEMA_V1);
    assert_eq!(refusal.code, ErrorCode::NotCompiled);
    assert!(refusal.resource_id.is_none());
    assert_no_reserved_authority(&state_dir);

    server.stop().await;
    assert_no_reserved_authority(&state_dir);

    // Prove the absent-directory detector itself can go red: the same
    // install-scoped primitive reached by both reserved loaders recreates the
    // canonical identity immediately. Remove it again so this test leaves only
    // its outer scratch root for RAII cleanup.
    throttle::throttle_base::local_client_token("reserved-capacity-env-read-positive-control")
        .expect("exercise install-identity positive control");
    assert!(
        install_id.is_file(),
        "the credential/authority loader artifact trap is not live"
    );
    std::fs::remove_dir_all(&state_dir).expect("remove final positive-control identity");
    assert_no_reserved_authority(&state_dir);
}
