//! The team daily budget on the native route (team wave PR 6, BEY-7684): the
//! daemon's `hv.inference/1` served on a local socket through the real pool
//! app against a mock Anthropic upstream, with a recording budget gate.
//!
//! Proven here: a team principal's call is admitted by its team's gate with
//! the overflow lane's own reservation for the rendered body, before any
//! upstream byte; a refused admission answers `503` with the port's
//! `Capacity { cause: budget, scope: team }` and `Retry-After`, never `429`,
//! and the upstream is never called; a served call settles once, after the
//! stream's last line, with the serving attempt's request id and the
//! request's operation id and a subscription basis; a local person never
//! reaches the gate; and a team principal on a composition with no gate is
//! refused fail closed, `Capacity { cause: pool, scope: team }`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use hv_contracts::ports::inference::{
    CapacityCause, CapacityScope, InferenceError, InferenceEvent,
};
use hv_inference::team_budget::{
    Basis, BudgetRefusal, BudgetRefusalKind, BudgetRow, Cost, Hold, MS_PER_DAY,
};
use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::model_catalog::{Modality, ModelCapabilities, ModelDeclaration, ModelLimits};
use throttle::native_inference::socket::NativeAdmission;
use throttle::native_inference::team_budget::{
    GateFuture, ModelListing, SettledCall, TeamBudgetGate, TeamBudgetMount,
};
use throttle::native_inference::{NativePrincipal, NativeServices, MEDIA_TYPE};
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::state::StateStore;
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const ORG: &str = "22222222-2222-4222-8222-222222222222";
const OPERATION: &str = "018f6b1e-7c3a-7d4e-9f00-0123456789ab";

/// A recorded-shape Claude exchange: text, usage and stop.
const EXCHANGE: &str = concat!(
    "event: message_start\n",
    "data: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_01\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":12,\"output_tokens\":1}}}\n\n",
    "event: content_block_start\n",
    "data: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
    "event: content_block_delta\n",
    "data: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"Listing.\"}}\n\n",
    "event: content_block_stop\n",
    "data: {\"type\":\"content_block_stop\",\"index\":0}\n\n",
    "event: message_delta\n",
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":4}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

/// The mock upstream: it counts every call and streams the exchange.
async fn start_upstream(calls: Arc<AtomicUsize>) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v1/messages",
        post(move |request: Request| {
            let calls = calls.clone();
            async move {
                let _ = axum::body::to_bytes(request.into_body(), usize::MAX).await;
                calls.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(200)
                    .header("content-type", "text/event-stream")
                    .header("anthropic-ratelimit-unified-5h-utilization", "0.10")
                    .header("anthropic-ratelimit-unified-5h-reset", "4102444800")
                    .header("anthropic-ratelimit-unified-5h-status", "allowed")
                    .body(axum::body::Body::from(EXCHANGE))
                    .unwrap()
                    .into_response()
            }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    format!("http://{address}")
}

/// What the gate saw, and what it answers.
#[derive(Default)]
struct RecordingGate {
    refuse: bool,
    admitted: Mutex<Vec<(String, u64)>>,
    settled: Mutex<Vec<(Hold, Cost, SettledCall)>>,
    settled_once: tokio::sync::Notify,
}

fn hold(reserved_micros: u64) -> Hold {
    Hold {
        organization_id: ORG.to_owned(),
        pool: "overflow".to_owned(),
        kind: "daily".to_owned(),
        utc_day: "1970-01-01".to_owned(),
        reserved_micros,
        settings_revision: 1,
    }
}

impl TeamBudgetGate for RecordingGate {
    fn admit(
        &self,
        organization_id: &str,
        reserve_micros: u64,
        _lists_model: ModelListing,
    ) -> GateFuture<'_, Result<Hold, BudgetRefusal>> {
        self.admitted
            .lock()
            .unwrap()
            .push((organization_id.to_owned(), reserve_micros));
        let refuse = self.refuse;
        Box::pin(async move {
            if refuse {
                Err(BudgetRefusal {
                    kind: BudgetRefusalKind::Spent,
                    organization_id: ORG.to_owned(),
                    utc_day: "1970-01-01".to_owned(),
                    retry_after_ms: Some(MS_PER_DAY / 2),
                    detail: hv_inference::team_budget::BUDGET_SPENT_DETAIL.to_owned(),
                    settings_revision: Some(1),
                })
            } else {
                Ok(hold(reserve_micros))
            }
        })
    }

    fn settle(&self, hold: Hold, cost: Cost, call: SettledCall) -> GateFuture<'_, ()> {
        Box::pin(async move {
            self.settled.lock().unwrap().push((hold, cost, call));
            self.settled_once.notify_one();
        })
    }

    fn state(&self) -> GateFuture<'_, Vec<BudgetRow>> {
        Box::pin(async { Vec::new() })
    }
}

/// The socket's admission: a team member of `ORG`, or the local person.
struct Admit {
    team: bool,
}

impl NativeAdmission for Admit {
    fn admit(&self, _peer: std::os::fd::RawFd) -> Result<NativePrincipal, String> {
        Ok(if self.team {
            NativePrincipal::team_person("oidc-ana".to_owned(), 1000, ORG.to_owned())
        } else {
            NativePrincipal::local_person(1000)
        })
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
        plan_type: "max".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: "native-route-oauth-token".into(),
            refresh_token: "native-route-refresh".into(),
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

fn config(upstream_url: String) -> Config {
    let mut config = Config {
        server: ServerConfig {
            upstream_url,
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            ..ServerConfig::default()
        },
        accounts: vec![oauth_account("acct-1")],
        config_file: PathBuf::from("/dev/null"),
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
    };
    config.pools.model_catalog.automatic = false;
    config.pools.model_catalog.models = vec![ModelDeclaration {
        provider_id: "anthropic".into(),
        id: "claude-sonnet-4-6".into(),
        name: "Declared claude-sonnet-4-6".into(),
        enabled: true,
        pool: "claude".into(),
        request_model: "claude-sonnet-4-6".into(),
        limits: ModelLimits {
            context: 200_000,
            output: 64_000,
            input: None,
        },
        capabilities: ModelCapabilities {
            tools: true,
            input: vec![Modality::Text],
            output: vec![Modality::Text],
        },
    }];
    config
}

struct Daemon {
    _scratch: tempfile::TempDir,
    socket: PathBuf,
    calls: Arc<AtomicUsize>,
    shutdown: CancellationToken,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_daemon(team: bool, gate: Option<Arc<RecordingGate>>) -> Daemon {
    let scratch = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        scratch.path().join("config"),
        scratch.path().join("data"),
    );
    let tokens = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let url = start_upstream(calls.clone()).await;
    let runtime = Arc::new(throttle::proxy::Runtime::new());
    let (app, _) = throttle::proxy::create_proxy_app_with_telemetry_and_tokens(
        config(url),
        StateStore::load(&scratch.path().join("state.json")),
        None,
        None,
        None,
        &runtime,
        &tokens,
        None,
        None,
    )
    .unwrap();
    let socket = scratch.path().join("run").join("hv-inferenced.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let shutdown = CancellationToken::new();
    let team_budget = gate.map(|gate| {
        let gate: Arc<dyn TeamBudgetGate> = gate;
        TeamBudgetMount(gate)
    });
    tokio::spawn(throttle::native_inference::socket::serve(
        listener,
        app,
        Arc::new(Admit { team }),
        Arc::new(NativeServices {
            custody: None,
            team_budget,
            ..NativeServices::default()
        }),
        shutdown.clone(),
    ));
    Daemon {
        _scratch: scratch,
        socket,
        calls,
        shutdown,
    }
}

struct Reply {
    status: u16,
    head: String,
    body: Vec<u8>,
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let Some(end) = body.windows(2).position(|pair| pair == b"\r\n") else {
            return out;
        };
        let size_text = String::from_utf8_lossy(&body[..end]);
        let size =
            usize::from_str_radix(size_text.trim().split(';').next().unwrap(), 16).unwrap_or(0);
        body = &body[end + 2..];
        if size == 0 {
            return out;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[size + 2..];
    }
}

/// The catalogue document's revision, read through the socket as a client
/// reads it.
async fn catalog_revision(socket: &Path) -> serde_json::Value {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: hv-inferenced\r\naccept: {MEDIA_TYPE}\r\nconnection: close\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let rest = &raw[split + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    let document: serde_json::Value = serde_json::from_slice(&body).unwrap();
    document["revision"].clone()
}

/// One request with no controls, at the catalogue's revision.
fn request_body(revision: serde_json::Value) -> Vec<u8> {
    serde_json::to_vec(&serde_json::json!({
        "operation_id": OPERATION,
        "request_class": "main",
        "model": {"pool": "claude", "model": "claude-sonnet-4-6", "effort": null},
        "messages": [{"role": "user", "text": "list files"}],
        "tools": [],
        "controls": {"effort": null, "thinking_budget": null, "reasoning_summary": null,
            "verbosity": null, "temperature_milli": null, "top_p_milli": null, "top_k": null,
            "max_output_tokens": null, "stop": [], "tool_choice": null,
            "parallel_tool_calls": null, "response_format": null, "service_tier": null,
            "betas": [], "family_options": []},
        "catalog_revision": revision,
        "session": null
    }))
    .unwrap()
}

async fn infer(socket: &Path) -> Reply {
    let body = request_body(catalog_revision(socket).await);
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let head = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: hv-inferenced\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await.unwrap();
    stream.write_all(&body).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status: u16 = head.split_whitespace().nth(1).unwrap().parse().unwrap();
    let rest = &raw[split + 4..];
    let body = if head.contains("transfer-encoding: chunked") {
        dechunk(rest)
    } else {
        rest.to_vec()
    };
    Reply { status, head, body }
}

fn capacity(reply: &Reply) -> (CapacityCause, CapacityScope, Option<u64>) {
    match serde_json::from_slice::<InferenceError>(&reply.body) {
        Ok(InferenceError::Capacity {
            cause,
            scope,
            retry_after_ms,
            ..
        }) => (cause, scope, retry_after_ms),
        other => panic!(
            "not a Capacity refusal: {other:?}: {}",
            String::from_utf8_lossy(&reply.body)
        ),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_team_budget_refusal_is_503_with_cause_budget_and_scope_team_before_any_upstream_byte() {
    let gate = Arc::new(RecordingGate {
        refuse: true,
        ..RecordingGate::default()
    });
    let daemon = start_daemon(true, Some(gate.clone())).await;
    let reply = infer(&daemon.socket).await;
    assert_eq!(
        reply.status,
        503,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert_ne!(reply.status, 429);
    let body = String::from_utf8_lossy(&reply.body);
    assert!(
        !body.contains("amount_micros")
            && !body.contains("reserved_micros")
            && !body.contains("burn_micros"),
        "budget amounts must stay out of the Capacity body: {body}"
    );
    let (cause, scope, retry_after_ms) = capacity(&reply);
    assert_eq!(cause, CapacityCause::Budget);
    assert_eq!(scope, CapacityScope::Team);
    assert_eq!(retry_after_ms, Some(MS_PER_DAY / 2));
    assert!(reply.head.contains("retry-after: 43200"), "{}", reply.head);
    assert_eq!(
        daemon.calls.load(Ordering::SeqCst),
        0,
        "refused before any upstream byte"
    );
    let admitted = gate.admitted.lock().unwrap().clone();
    assert_eq!(admitted.len(), 1);
    assert_eq!(
        admitted[0].0, ORG,
        "the gate keys on the stamped organization"
    );
    assert!(
        admitted[0].1 > 0,
        "the reservation is the overflow lane's conservative hold, never zero for a priced model"
    );
    assert!(gate.settled.lock().unwrap().is_empty(), "nothing to settle");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_served_team_call_settles_once_after_its_last_line_with_both_join_keys() {
    let gate = Arc::new(RecordingGate::default());
    let daemon = start_daemon(true, Some(gate.clone())).await;
    let reply = infer(&daemon.socket).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let last = reply
        .body
        .split(|byte| *byte == b'\n')
        .rfind(|line| !line.is_empty())
        .expect("a last line");
    assert!(
        matches!(
            serde_json::from_slice::<InferenceEvent>(last),
            Ok(InferenceEvent::Completed(_))
        ),
        "{}",
        String::from_utf8_lossy(last)
    );
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        gate.settled_once.notified(),
    )
    .await
    .expect("the hold settles at the stream's end");
    let settled = gate.settled.lock().unwrap().clone();
    assert_eq!(settled.len(), 1, "settled exactly once");
    let (held, cost, call) = &settled[0];
    assert_eq!(held.organization_id, ORG);
    assert_eq!(
        *cost,
        Cost::Known {
            micros: 0,
            basis: Some(Basis::Subscription)
        },
        "the subscription served the call: no overflow money"
    );
    assert_eq!(call.operation_id.as_deref(), Some(OPERATION));
    let request_id = call
        .request_id
        .clone()
        .expect("the serve loop's request id");
    assert!(hv_inference::store::is_canonical_uuid(&request_id));
    let facts = call.facts(held, cost, "11111111-1111-4111-8111-111111111111", 5);
    assert_eq!(facts.len(), 1, "one request fact, no failed attempt");
    assert_eq!(facts[0].basis.as_deref(), Some("subscription"));
    assert_eq!(facts[0].request_id.as_deref(), Some(request_id.as_str()));
    assert_eq!(facts[0].operation_id.as_deref(), Some(OPERATION));
    assert_eq!(daemon.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_local_person_never_reaches_the_team_budget() {
    let gate = Arc::new(RecordingGate {
        refuse: true,
        ..RecordingGate::default()
    });
    let daemon = start_daemon(false, Some(gate.clone())).await;
    let reply = infer(&daemon.socket).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(gate.admitted.lock().unwrap().is_empty());
    assert_eq!(daemon.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_team_principal_without_a_mounted_gate_is_refused_fail_closed() {
    let daemon = start_daemon(true, None).await;
    let reply = infer(&daemon.socket).await;
    assert_eq!(
        reply.status,
        503,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let (cause, scope, retry_after_ms) = capacity(&reply);
    assert_eq!(cause, CapacityCause::Pool);
    assert_eq!(scope, CapacityScope::Team);
    assert_eq!(retry_after_ms, None, "no invented retry");
    assert!(!reply.head.contains("retry-after"), "{}", reply.head);
    assert_eq!(daemon.calls.load(Ordering::SeqCst), 0);
}
