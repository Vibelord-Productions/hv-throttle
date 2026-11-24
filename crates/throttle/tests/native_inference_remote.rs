//! hv.inference/1 on the team server's remote listener (team wave PR 5,
//! BEY-7457): the daemon's native route served through the remote mount,
//! with the per-request admission a test double (the real one, hv-inferenced's
//! team-server admission, has its own tests: the proof checks, the
//! introspection mapping, the person's cap and the settings read), against a
//! mock Anthropic upstream.
//!
//! Proven here: a forwarder other than the admitted uid is refused before
//! any byte; the listener serves `POST /hv.inference/1/infer` and
//! `GET /hv.inference/1/catalog` only, never the classic edge; a request
//! without one bearer and one proof is refused `401 malformed_credential`
//! before the admission is asked and before any body byte; a refusal of the
//! admission answers its registered status with the port's `InferenceError`
//! (`401 not_live`, `503 unreachable`, `503 capacity` with `Retry-After`,
//! never `429`) before any upstream byte; an admitted person's call is served
//! with the credential stripped and the outcome's `request_id` equal to the
//! request record's; a retried operation keeps one `operation_id` under a
//! gate record per request, and an identical repeat reconciles to the first
//! request's outcome with no second dispatch (L24 A02); every request
//! reaching the gate is recorded once
//! with the admission's stamp; the person's permit is held while the call is
//! in flight and returns when the connection drops; a call with a run budget
//! meets the budget's gate on this route as on the local socket, with the
//! ledger read under the admitted person's organization, its reservation
//! open while the call is in flight and nothing kept when it is over.

#[cfg(feature = "test-support")]
#[path = "support/cp17_probe.rs"]
mod cp17_probe;

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::extract::Request;
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::ports::inference::{
    CapacityCause, CapacityClass, CapacityScope, CatalogDocument, CatalogRevision, InferenceError,
    InferenceEvent, InferenceOutcome, InferenceRequest, RunBudget, RunUnpriced, Usage,
};
use hv_inference::admission::identity::LeaseActorIdentity;
use hv_inference::store::fact::RunLedger;
use hv_inference::store::request::{AdmissionRow, IntrospectionVerdictRow, RequestRow};
use hv_inference::team_budget::{BudgetRefusal, BudgetRow, Cost, Hold};
use throttle::config::{AccountConfig, Config, ServerConfig};
use throttle::credential::Credential;
use throttle::model_catalog::{Modality, ModelCapabilities, ModelDeclaration, ModelLimits};
use throttle::native_inference::remote::{
    AdmitFuture, RemoteAdmission, RemoteAdmitted, RemoteCall, RemoteRefusal, RemoteRefused,
    RemoteStamp,
};
use throttle::native_inference::run_budget::{RunBudgetGate, RunBudgetMount, REFUSED_DETAIL};
use throttle::native_inference::socket::NativeAdmission;
use throttle::native_inference::team_budget::{
    GateFuture, ModelListing, SettledCall, TeamBudgetGate, TeamBudgetMount,
};
use throttle::native_inference::{
    NativeIdentity, NativePrincipal, NativeServices, PersonalUsageSink, UsageFact, MEDIA_TYPE,
};
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::state::StateStore;
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY};
use throttle_base::ManagedLocalClientTokens;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

// ---------------------------------------------------------------------------
// The mock upstream
// ---------------------------------------------------------------------------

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
    "data: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\",\"stop_sequence\":null},\"usage\":{\"output_tokens\":7}}\n\n",
    "event: message_stop\n",
    "data: {\"type\":\"message_stop\"}\n\n",
);

/// A user text that makes the mock provider hold the call before its head.
const HOLD_BEFORE_HEAD: &str = "hold the call before the head";

#[derive(Clone, Default)]
struct Upstream {
    bodies: Arc<Mutex<Vec<Vec<u8>>>>,
    admission: Option<Arc<Double>>,
    rows_at_dispatch: Arc<Mutex<Vec<Vec<RequestRow>>>>,
}

impl Upstream {
    fn len(&self) -> usize {
        self.bodies.lock().unwrap().len()
    }

    async fn handle(&self, request: Request) -> Response {
        #[cfg(feature = "test-support")]
        if let Ok(root) = std::env::var("HV_CP17_ROOT") {
            cp17_probe::observe_dispatch(Path::new(&root));
        }
        if let Some(admission) = &self.admission {
            self.rows_at_dispatch.lock().unwrap().push(
                admission
                    .records()
                    .into_iter()
                    .map(|(row, _)| row)
                    .collect(),
            );
        }
        let body = axum::body::to_bytes(request.into_body(), usize::MAX)
            .await
            .unwrap();
        let hold = body
            .windows(HOLD_BEFORE_HEAD.len())
            .any(|window| window == HOLD_BEFORE_HEAD.as_bytes());
        self.bodies.lock().unwrap().push(body.to_vec());
        if hold {
            return std::future::pending::<Response>().await;
        }
        Response::builder()
            .status(200)
            .header("content-type", "text/event-stream")
            .body(axum::body::Body::from(EXCHANGE))
            .unwrap()
    }
}

async fn start_upstream(upstream: Upstream) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let app = Router::new().route(
        "/v1/messages",
        post(move |request: Request| {
            let upstream = upstream.clone();
            async move { upstream.handle(request).await.into_response() }
        }),
    );
    tokio::spawn(async move {
        axum::serve(listener, app).await.ok();
    });
    format!("http://{address}")
}

// ---------------------------------------------------------------------------
// The admission double
// ---------------------------------------------------------------------------

/// A session the double answers live.
const LIVE: &str = "11111111-1111-4111-8111-111111111111";
/// A session the double answers `not_live`.
const DEAD: &str = "22222222-2222-4222-8222-222222222222";
/// A session whose introspection gives no answer.
const SILENT: &str = "33333333-3333-4333-8333-333333333333";
/// A live person whose cap is full.
const FULL: &str = "44444444-4444-4444-8444-444444444444";
const ORG: &str = "55555555-5555-4555-8555-555555555555";
const PERSON: &str = "oidc-ana";
const THUMBPRINT: &str = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";
const PROOF: &str = "header.claims.signature";
const FORWARDER_UID: u32 = 33;

fn person() -> PrincipalRef {
    PrincipalRef::new(PrincipalKind::Person, PERSON, ORG).unwrap()
}

fn live_stamp() -> RemoteStamp {
    RemoteStamp {
        principal_id: Some(PERSON.to_owned()),
        organization_id: Some(ORG.to_owned()),
        machine_id: Some("machine-a".to_owned()),
        session_method: Some("browser_pkce".to_owned()),
        key_thumbprint: Some(THUMBPRINT.to_owned()),
        role: Some("member".to_owned()),
        actor: Some(LeaseActorIdentity::human(PERSON.to_owned())),
        settings_revision: Some(7),
        introspection: Some(("live".to_owned(), 2)),
        ..RemoteStamp::default()
    }
}

struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct Double {
    calls: AtomicUsize,
    in_flight: Arc<AtomicUsize>,
    peak: AtomicUsize,
    records: Mutex<Vec<(RequestRow, Option<IntrospectionVerdictRow>)>>,
    admissions: Mutex<Vec<AdmissionRow>>,
}

impl Double {
    fn records(&self) -> Vec<(RequestRow, Option<IntrospectionVerdictRow>)> {
        self.records.lock().unwrap().clone()
    }
}

impl RemoteAdmission for Double {
    fn update_projection(&self, request: RequestRow) -> Result<(), String> {
        #[cfg(feature = "test-support")]
        if let Ok(root) = std::env::var("HV_CP17_ROOT") {
            let mut store = hv_inference::store::sqlite::SqliteStore::open(
                &Path::new(&root).join("remote.sqlite"),
            )
            .map_err(|error| error.to_string())?;
            store
                .update_request_projection(&request)
                .map_err(|error| error.to_string())?;
        }
        let mut records = self.records.lock().unwrap();
        let (row, _) = records
            .iter_mut()
            .find(|(row, _)| row.request_id == request.request_id)
            .ok_or_else(|| "missing admission".to_owned())?;
        row.route = request.route;
        row.refusal = request.refusal;
        row.capacity_cause = request.capacity_cause;
        row.capacity_scope = request.capacity_scope;
        Ok(())
    }

    fn admit(&self, call: RemoteCall) -> AdmitFuture<'_> {
        Box::pin(async move {
            self.calls.fetch_add(1, Ordering::SeqCst);
            // The gate hands the proof and the forwarder through unchanged.
            assert_eq!(call.proof, PROOF);
            assert_eq!(call.forwarder_uid, FORWARDER_UID);
            match call.bearer.as_str() {
                LIVE => {
                    let hold = call.takes_permit.then(|| {
                        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
                        self.peak.fetch_max(now, Ordering::SeqCst);
                        Box::new(Permit(self.in_flight.clone()))
                            as Box<dyn std::any::Any + Send + Sync>
                    });
                    Ok(RemoteAdmitted {
                        principal: NativePrincipal::remote_person(&person(), call.forwarder_uid),
                        stamp: live_stamp(),
                        hold,
                        trial: None,
                    })
                }
                DEAD => Err(RemoteRefused {
                    refusal: RemoteRefusal::NotLive,
                    detail: "no live session is bound to that bearer under the proving key"
                        .to_owned(),
                    retry_after_ms: None,
                    stamp: RemoteStamp {
                        key_thumbprint: Some(THUMBPRINT.to_owned()),
                        introspection: Some(("not_live".to_owned(), 2)),
                        ..RemoteStamp::default()
                    },
                }),
                SILENT => Err(RemoteRefused {
                    refusal: RemoteRefusal::Unreachable,
                    detail: "the session introspection did not answer".to_owned(),
                    retry_after_ms: None,
                    stamp: RemoteStamp {
                        key_thumbprint: Some(THUMBPRINT.to_owned()),
                        introspection: Some(("unreachable".to_owned(), 10)),
                        ..RemoteStamp::default()
                    },
                }),
                FULL => Err(RemoteRefused {
                    refusal: RemoteRefusal::Concurrency,
                    detail: "2 requests of this person are in flight".to_owned(),
                    retry_after_ms: Some(1_500),
                    stamp: live_stamp(),
                }),
                _ => Err(RemoteRefused::new(
                    RemoteRefusal::MalformedCredential,
                    "the bearer is not a session id",
                )),
            }
        })
    }

    fn record(
        &self,
        request: RequestRow,
        verdict: Option<IntrospectionVerdictRow>,
        admission: Option<AdmissionRow>,
    ) -> Result<(), String> {
        #[cfg(feature = "test-support")]
        if let Ok(root) = std::env::var("HV_CP17_ROOT") {
            let mut store = hv_inference::store::sqlite::SqliteStore::open(
                &Path::new(&root).join("remote.sqlite"),
            )
            .map_err(|error| error.to_string())?;
            store.migrate().map_err(|error| error.to_string())?;
            store
                .insert_request(&request, verdict.as_ref(), admission.as_ref())
                .map_err(|error| error.to_string())?;
        }
        let mut records = self.records.lock().unwrap();
        records.retain(|(row, _)| row.request_id != request.request_id);
        records.push((request, verdict));
        self.admissions.lock().unwrap().extend(admission);
        Ok(())
    }
}

impl TeamBudgetGate for Double {
    fn admit(
        &self,
        organization_id: &str,
        reserve_micros: u64,
        _lists_model: ModelListing,
    ) -> GateFuture<'_, Result<Hold, BudgetRefusal>> {
        let hold = Hold {
            organization_id: organization_id.to_owned(),
            pool: "overflow".to_owned(),
            kind: "daily".to_owned(),
            utc_day: "1970-01-01".to_owned(),
            reserved_micros: reserve_micros,
            settings_revision: 7,
        };
        Box::pin(async { Ok(hold) })
    }

    fn settle(&self, _hold: Hold, _cost: Cost, _call: SettledCall) -> GateFuture<'_, ()> {
        Box::pin(async {})
    }

    fn state(&self) -> GateFuture<'_, Vec<BudgetRow>> {
        Box::pin(async { Vec::new() })
    }
}

struct Forwarder(Result<NativePrincipal, String>);

impl NativeAdmission for Forwarder {
    fn admit(&self, _peer: std::os::fd::RawFd) -> Result<NativePrincipal, String> {
        self.0.clone()
    }
}

/// A usage sink that answers one commission ledger and keeps who asked for
/// it. It writes no fact: a team identity's fact is the team path's.
#[derive(Debug)]
struct LedgerDouble {
    row: RunLedger,
    asked: Mutex<Vec<(String, String)>>,
}

impl LedgerDouble {
    fn asked(&self) -> Vec<(String, String)> {
        self.asked.lock().unwrap().clone()
    }
}

impl PersonalUsageSink for LedgerDouble {
    fn record(
        &self,
        _identity: &NativeIdentity,
        _request: &InferenceRequest,
        _outcome: &InferenceOutcome,
    ) -> UsageFact {
        UsageFact::NotThisWriter
    }

    fn record_interrupted(
        &self,
        _identity: &NativeIdentity,
        _request: &InferenceRequest,
        _served_model: Option<&str>,
        _usage: &Usage,
        _capacity: Option<CapacityClass>,
    ) -> UsageFact {
        UsageFact::NotThisWriter
    }

    fn commission_ledger(&self, scope: &str, commission_id: &str) -> Result<RunLedger, String> {
        self.asked
            .lock()
            .unwrap()
            .push((scope.to_owned(), commission_id.to_owned()));
        Ok(self.row)
    }
}

/// The run budget's authority over a [`LedgerDouble`] that answers `row`.
struct Budgeted {
    ledger: Arc<LedgerDouble>,
    gate: Arc<RunBudgetGate>,
}

impl Budgeted {
    fn over(row: RunLedger) -> Self {
        let ledger = Arc::new(LedgerDouble {
            row,
            asked: Mutex::default(),
        });
        let gate = Arc::new(RunBudgetGate::new(ledger.clone()));
        Self { ledger, gate }
    }

    /// Wait until no reservation of [`COMMISSION`] is open.
    async fn until_nothing_is_open(&self, what: &str) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while self.gate.open_reserved(COMMISSION) != 0 {
            assert!(tokio::time::Instant::now() < deadline, "{what}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

// ---------------------------------------------------------------------------
// The daemon side
// ---------------------------------------------------------------------------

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
            access_token: "remote-route-oauth-token".into(),
            refresh_token: "remote-route-refresh".into(),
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

fn claude_model(id: &str) -> ModelDeclaration {
    ModelDeclaration {
        provider_id: "anthropic".into(),
        id: id.into(),
        name: format!("Declared {id}"),
        enabled: true,
        pool: "claude".into(),
        request_model: id.into(),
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
    config.pools.model_catalog.models = vec![claude_model("claude-sonnet-4-6")];
    config
}

struct Daemon {
    _scratch: tempfile::TempDir,
    socket: PathBuf,
    upstream: Upstream,
    double: Arc<Double>,
    shutdown: CancellationToken,
    revision: CatalogRevision,
}

impl Drop for Daemon {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

async fn start_daemon(forwarder: Forwarder) -> Daemon {
    start_daemon_with(forwarder, None).await
}

/// [`start_daemon`], with the run budget mounted as the daemon mounts it
/// where `budget` is given: the gate, and the stream's fact writer, over one
/// usage sink.
async fn start_daemon_with(forwarder: Forwarder, budget: Option<&Budgeted>) -> Daemon {
    let scratch = tempfile::tempdir().unwrap();
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        scratch.path().join("config"),
        scratch.path().join("data"),
    );
    let tokens = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &paths).unwrap();
    let double = Arc::new(Double::default());
    let upstream = Upstream {
        admission: Some(double.clone()),
        ..Upstream::default()
    };
    let url = start_upstream(upstream.clone()).await;
    let state_path = scratch.path().join("state.json");
    #[cfg(feature = "test-support")]
    let state_path = std::env::var("HV_CP17_ROOT")
        .map(|root| PathBuf::from(root).join("state.json"))
        .unwrap_or(state_path);
    let runtime = Arc::new(throttle::proxy::Runtime::new());
    let (app, _) = throttle::proxy::create_proxy_app_with_telemetry_and_tokens(
        config(url),
        StateStore::load(&state_path),
        None,
        None,
        None,
        &runtime,
        &tokens,
        None,
        None,
    )
    .unwrap();
    let socket = scratch.path().join("run").join("remote.sock");
    std::fs::create_dir_all(socket.parent().unwrap()).unwrap();
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let shutdown = CancellationToken::new();
    // Only an admitted forwarder can read the catalogue revision first.
    let admitted = forwarder.0.is_ok();
    tokio::spawn(throttle::native_inference::remote::serve(
        listener,
        app,
        Arc::new(forwarder),
        double.clone(),
        Arc::new(NativeServices {
            team_budget: Some(TeamBudgetMount(double.clone())),
            run_budget: budget.map(|budget| RunBudgetMount(budget.gate.clone())),
            usage: budget.map(|budget| budget.ledger.clone() as Arc<dyn PersonalUsageSink>),
            ..NativeServices::default()
        }),
        shutdown.clone(),
    ));
    let mut daemon = Daemon {
        _scratch: scratch,
        socket,
        upstream,
        double,
        shutdown,
        revision: CatalogRevision(0),
    };
    if admitted {
        let reply = exchange(&daemon.socket, &catalog_head(LIVE)).await;
        if reply.status == 200 {
            let document: CatalogDocument = serde_json::from_slice(&reply.body).unwrap();
            daemon.revision = document.revision;
        }
        daemon.double.records.lock().unwrap().clear();
    }
    daemon
}

fn caddy() -> Forwarder {
    Forwarder(Ok(NativePrincipal {
        principal: format!("forwarder:{FORWARDER_UID}"),
        principal_id: format!("forwarder:{FORWARDER_UID}"),
        uid: FORWARDER_UID,
        organization: None,
    }))
}

// ---------------------------------------------------------------------------
// The client side: HTTP/1.1 over the socket, by hand
// ---------------------------------------------------------------------------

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

fn reply_of(raw: &[u8]) -> Reply {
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

async fn exchange(socket: &Path, request: &[u8]) -> Reply {
    let mut stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    stream.write_all(request).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    reply_of(&raw)
}

fn credentials(bearer: &str) -> String {
    format!("authorization: Bearer {bearer}\r\ndpop: {PROOF}\r\n")
}

fn catalog_head(bearer: &str) -> Vec<u8> {
    format!(
        "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: team.example\r\naccept: {MEDIA_TYPE}\r\n{}connection: close\r\n\r\n",
        credentials(bearer)
    )
    .into_bytes()
}

fn infer_request(extra_headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "POST /hv.inference/1/infer HTTP/1.1\r\nhost: team.example\r\ncontent-type: {MEDIA_TYPE}\r\naccept: {MEDIA_TYPE}\r\n{extra_headers}content-length: {}\r\nconnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

const OPERATION: &str = "018f6b1e-7c3a-7d4e-9f00-0123456789ab";

fn request_struct(revision: CatalogRevision, text: &str) -> InferenceRequest {
    let mut request: InferenceRequest = serde_json::from_value(serde_json::json!({
        "operation_id": OPERATION,
        "request_class": "main",
        "model": {"pool": "claude", "model": "claude-sonnet-4-6", "effort": null},
        "messages": [{"role": "user", "text": text}],
        "tools": [],
        "controls": {"effort": null, "thinking_budget": null, "reasoning_summary": null,
            "verbosity": null, "temperature_milli": null, "top_p_milli": null, "top_k": null,
            "max_output_tokens": 4096, "stop": [], "tool_choice": null,
            "parallel_tool_calls": null, "response_format": null, "service_tier": null,
            "betas": [], "family_options": []},
        "catalog_revision": 0,
        "session": null
    }))
    .unwrap();
    request.controls.max_output_tokens = Some(4096);
    request.catalog_revision = revision;
    request
}

fn request(revision: CatalogRevision, text: &str) -> Vec<u8> {
    serde_json::to_vec(&request_struct(revision, text)).unwrap()
}

/// The commission the budgeted requests name.
const COMMISSION: &str = "commission-remote-budget";
/// A ceiling no reservation of these tests reaches: 1,000 dollars.
const AMPLE_CEILING: u64 = 1_000_000_000;

/// The request of [`request_struct`] as its own operation, under a run
/// budget of `ceiling` micro-dollars on [`COMMISSION`].
fn budgeted(revision: CatalogRevision, operation: &str, text: &str, ceiling: u64) -> Vec<u8> {
    let mut request = request_struct(revision, text);
    request.operation_id = hv_contracts::ident::OperationId::new(operation).unwrap();
    request.attribution.commission =
        Some(hv_contracts::ports::work::CommissionId::new(COMMISSION).unwrap());
    request.run_budget = Some(RunBudget {
        ceiling_micro_usd: hv_contracts::money::MicroDollars(ceiling),
        unpriced: RunUnpriced::Allow,
    });
    serde_json::to_vec(&request).unwrap()
}

/// The figures of a commission-budget refusal with the budget's own word.
fn budget_refusal(reply: &Reply) -> hv_contracts::ports::inference::RunBudgetState {
    assert_eq!(
        reply.status,
        503,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    match error_of(reply) {
        InferenceError::Capacity {
            cause,
            detail,
            run_budget: Some(state),
            ..
        } => {
            assert_eq!(cause, CapacityCause::CommissionBudget);
            assert_eq!(detail.as_str(), REFUSED_DETAIL);
            state
        }
        other => panic!("OBSERVED {other:?}; EXPECTED the commission budget's refusal"),
    }
}

fn events(reply: &Reply) -> Vec<InferenceEvent> {
    reply
        .body
        .split(|byte| *byte == b'\n')
        .filter(|line| !line.is_empty())
        .map(|line| {
            serde_json::from_slice(line)
                .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(line)))
        })
        .collect()
}

fn completed_request_id(reply: &Reply) -> String {
    match events(reply).last() {
        Some(InferenceEvent::Completed(outcome)) => outcome
            .request_id
            .as_ref()
            .map(|id| id.as_str().to_owned())
            .expect("the outcome names its request id"),
        other => panic!("the stream did not end with Completed: {other:?}"),
    }
}

fn error_of(reply: &Reply) -> InferenceError {
    serde_json::from_slice(&reply.body)
        .unwrap_or_else(|error| panic!("{error}: {}", String::from_utf8_lossy(&reply.body)))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admitted_person_is_served_with_the_credential_stripped_and_the_record_stamped() {
    let daemon = start_daemon(caddy()).await;
    let body = request(daemon.revision, "list files");
    let reply = exchange(
        &daemon.socket,
        &infer_request(
            &format!(
                "{}x-throttle-trace: lanes/alpha/review\r\n",
                credentials(LIVE)
            ),
            &body,
        ),
    )
    .await;
    // Served: the handler refuses any credential header, so a 200 proves the
    // gate removed the bearer and the proof before it.
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    let request_id = completed_request_id(&reply);
    assert_eq!(daemon.upstream.len(), 1);
    let upstream_body =
        String::from_utf8(daemon.upstream.bodies.lock().unwrap()[0].clone()).unwrap();
    assert!(
        !upstream_body.contains(LIVE),
        "the session id never travels upstream"
    );
    assert!(
        !upstream_body.contains(PROOF),
        "the proof never travels upstream"
    );
    let records = daemon.double.records();
    assert_eq!(records.len(), 1, "one record per request");
    let (row, verdict) = &records[0];
    assert_eq!(
        row.request_id, request_id,
        "the outcome's request_id is the record's"
    );
    assert_eq!(row.route, "served");
    assert_eq!(row.refusal, None);
    assert_eq!(row.ingress, "remote");
    assert_eq!(row.operation_id.as_deref(), Some(OPERATION));
    assert_eq!(row.principal_id.as_deref(), Some(PERSON));
    assert_eq!(row.organization_id.as_deref(), Some(ORG));
    assert_eq!(row.actor_kind.as_deref(), Some("person"));
    assert_eq!(row.actor_id.as_deref(), Some(PERSON));
    assert_eq!(row.key_thumbprint.as_deref(), Some(THUMBPRINT));
    assert_eq!(row.session_method.as_deref(), Some("browser_pkce"));
    assert_eq!(row.settings_revision, Some(7));
    assert!(row.attribution.is_some());
    let lane: serde_json::Value = serde_json::from_str(row.lane.as_deref().unwrap()).unwrap();
    assert_eq!(
        lane,
        serde_json::json!({"authority": ORG, "workspace_id": "alpha", "lane_id": "review"}),
        "a claimed lane is recorded as attribution under the team authority"
    );
    assert_eq!(verdict.as_ref().map(|v| v.verdict.as_str()), Some("live"));
    // Nothing on the record is the bearer or the proof.
    let recorded = format!("{row:?} {verdict:?}");
    assert!(
        !recorded.contains(LIVE) && !recorded.contains(PROOF),
        "{recorded}"
    );
    assert_eq!(daemon.double.in_flight.load(Ordering::SeqCst), 0);
    assert_eq!(daemon.double.peak.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retried_operation_keeps_one_operation_id_and_a_request_id_per_attempt() {
    let daemon = start_daemon(caddy()).await;
    let body = request(daemon.revision, "list files");
    let first = exchange(&daemon.socket, &infer_request(&credentials(LIVE), &body)).await;
    let second = exchange(&daemon.socket, &infer_request(&credentials(LIVE), &body)).await;
    assert_eq!(first.status, 200);
    assert_eq!(second.status, 200);
    let records = daemon.double.records();
    assert_eq!(
        records.len(),
        2,
        "every request reaching the gate is recorded"
    );
    assert_eq!(records[0].0.operation_id.as_deref(), Some(OPERATION));
    assert_eq!(records[1].0.operation_id.as_deref(), Some(OPERATION));
    assert_ne!(records[0].0.request_id, records[1].0.request_id);
    assert_eq!(completed_request_id(&first), records[0].0.request_id);
    // L24 A02: the identical repeat reconciles to the first request's
    // recorded outcome, re-served under its request id; one dispatch only.
    assert_eq!(completed_request_id(&second), records[0].0.request_id);
    let first_line = second.body.split(|byte| *byte == b'\n').next().unwrap();
    let marker: hv_contracts::ports::inference::InferenceEvent =
        serde_json::from_slice(first_line).unwrap();
    let hv_contracts::ports::inference::InferenceEvent::Redelivered {
        original_request_id,
        request_id,
        operation_id,
        content,
    } = marker
    else {
        panic!("remote repeat has no redelivery marker")
    };
    assert_eq!(original_request_id.as_str(), records[0].0.request_id);
    assert_eq!(request_id.as_str(), records[1].0.request_id);
    assert_eq!(operation_id.as_str(), OPERATION);
    assert_eq!(
        content,
        hv_contracts::ports::inference::RedeliveredContent::MetadataOnly
    );
    assert!(
        second.head.contains(&format!(
            "hv-inference-reconciled: {}",
            records[0].0.request_id
        )),
        "{}",
        second.head
    );
    assert_eq!(daemon.upstream.len(), 1, "no second dispatch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_remote_request_without_a_live_session_is_refused_before_any_upstream_byte() {
    let daemon = start_daemon(caddy()).await;
    let body = request(daemon.revision, "list files");
    let reply = exchange(&daemon.socket, &infer_request(&credentials(DEAD), &body)).await;
    assert_eq!(reply.status, 401);
    match error_of(&reply) {
        InferenceError::NotAdmitted { reason } => {
            assert!(reason.starts_with("not_live:"), "{reason}")
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(daemon.upstream.len(), 0, "no upstream byte");
    let records = daemon.double.records();
    assert_eq!(records.len(), 1);
    let (row, verdict) = &records[0];
    assert_eq!(row.route, "refused");
    assert_eq!(row.refusal.as_deref(), Some("not_live"));
    assert_eq!(row.operation_id, None, "refused before its body was read");
    assert_eq!(row.principal_id, None);
    assert_eq!(row.key_thumbprint.as_deref(), Some(THUMBPRINT));
    assert_eq!(
        verdict.as_ref().map(|v| v.verdict.as_str()),
        Some("not_live")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_without_one_bearer_and_one_proof_is_refused_before_the_admission_is_asked() {
    let daemon = start_daemon(caddy()).await;
    let calls = daemon.double.calls.load(Ordering::SeqCst);
    let body = request(daemon.revision, "list files");
    for headers in [
        format!("authorization: Bearer {LIVE}\r\n"),
        format!("dpop: {PROOF}\r\n"),
        String::new(),
        format!("{}dpop: {PROOF}\r\n", credentials(LIVE)),
    ] {
        let reply = exchange(&daemon.socket, &infer_request(&headers, &body)).await;
        assert_eq!(reply.status, 401, "{headers}");
        match error_of(&reply) {
            InferenceError::NotAdmitted { reason } => {
                assert!(reason.starts_with("malformed_credential:"), "{reason}");
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(daemon.double.calls.load(Ordering::SeqCst), calls);
    assert_eq!(daemon.upstream.len(), 0);
    let records = daemon.double.records();
    assert_eq!(records.len(), 4);
    for (row, verdict) in &records {
        assert_eq!(row.refusal.as_deref(), Some("malformed_credential"));
        assert_eq!(*verdict, None, "the socket was never asked");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_introspection_answer_is_503_unreachable_never_capacity() {
    let daemon = start_daemon(caddy()).await;
    let body = request(daemon.revision, "list files");
    let reply = exchange(&daemon.socket, &infer_request(&credentials(SILENT), &body)).await;
    assert_eq!(reply.status, 503);
    assert_eq!(error_of(&reply), InferenceError::Unreachable);
    assert!(!reply.head.contains("retry-after"), "{}", reply.head);
    let records = daemon.double.records();
    assert_eq!(records[0].0.capacity_cause, None);
    assert_eq!(
        records[0].1.as_ref().map(|v| v.verdict.as_str()),
        Some("unreachable")
    );
    assert_eq!(daemon.upstream.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_person_s_cap_is_503_capacity_with_its_retry_after_never_429() {
    let daemon = start_daemon(caddy()).await;
    let body = request(daemon.revision, "list files");
    let reply = exchange(&daemon.socket, &infer_request(&credentials(FULL), &body)).await;
    assert_eq!(reply.status, 503);
    assert!(reply.head.contains("retry-after: 2"), "{}", reply.head);
    match error_of(&reply) {
        InferenceError::Capacity {
            cause,
            scope,
            retry_after_ms,
            detail,
            ..
        } => {
            assert_eq!(cause, CapacityCause::Concurrency);
            assert_eq!(scope, CapacityScope::Person);
            assert_eq!(retry_after_ms, Some(1_500));
            assert!(detail.as_str().contains("in flight"), "{}", detail.as_str());
        }
        other => panic!("{other:?}"),
    }
    let records = daemon.double.records();
    let row = &records[0].0;
    assert_eq!(row.refusal.as_deref(), Some("concurrency"));
    assert_eq!(row.capacity_cause.as_deref(), Some("concurrency"));
    assert_eq!(row.capacity_scope.as_deref(), Some("person"));
    // The cap's refusal also has its admission row (DM-HVI-ADMISSION).
    let admissions = daemon.double.admissions.lock().unwrap().clone();
    assert_eq!(admissions.len(), 1);
    assert_eq!(admissions[0].request_id, row.request_id);
    assert_eq!(admissions[0].verdict, "refused_cap");
    assert_eq!(admissions[0].principal_id, PERSON);
    assert_eq!(admissions[0].retry_after_ms, Some(1_500));
    assert_eq!(daemon.upstream.len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_permit_is_held_while_the_call_is_in_flight_and_returns_when_the_connection_drops() {
    let daemon = start_daemon(caddy()).await;
    let body = request(daemon.revision, HOLD_BEFORE_HEAD);
    let mut stream = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    stream
        .write_all(&infer_request(&credentials(LIVE), &body))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while daemon.upstream.len() == 0 {
        assert!(tokio::time::Instant::now() < deadline, "never dispatched");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        daemon.double.in_flight.load(Ordering::SeqCst),
        1,
        "the permit is held while the call is in flight"
    );
    drop(stream);
    while daemon.double.in_flight.load(Ordering::SeqCst) != 0 {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the permit never returned after the connection dropped"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_listener_serves_only_its_two_paths_and_never_the_classic_edge() {
    let daemon = start_daemon(caddy()).await;
    let calls = daemon.double.calls.load(Ordering::SeqCst);
    let body = request(daemon.revision, "list files");
    for path in [
        "/v1/messages",
        "/hv.inference/1/v1/messages",
        "/hv.inference/1/usage/team",
    ] {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nhost: team.example\r\ncontent-type: {MEDIA_TYPE}\r\n{}content-length: {}\r\nconnection: close\r\n\r\n",
            credentials(LIVE),
            body.len()
        );
        let mut bytes = raw.into_bytes();
        bytes.extend_from_slice(&body);
        let reply = exchange(&daemon.socket, &bytes).await;
        assert_eq!(reply.status, 404, "{path}");
        assert_eq!(error_of(&reply), InferenceError::Unreachable, "{path}");
    }
    // The catalogue path is GET only.
    let raw = format!(
        "POST /hv.inference/1/catalog HTTP/1.1\r\nhost: team.example\r\naccept: {MEDIA_TYPE}\r\n{}content-length: 0\r\nconnection: close\r\n\r\n",
        credentials(LIVE)
    );
    assert_eq!(exchange(&daemon.socket, raw.as_bytes()).await.status, 404);
    // The media type is required.
    let raw = format!(
        "GET /hv.inference/1/catalog HTTP/1.1\r\nhost: team.example\r\naccept: application/json\r\n{}connection: close\r\n\r\n",
        credentials(LIVE)
    );
    assert_eq!(exchange(&daemon.socket, raw.as_bytes()).await.status, 415);
    assert_eq!(daemon.double.calls.load(Ordering::SeqCst), calls);
    assert_eq!(daemon.upstream.len(), 0);
    let records = daemon.double.records();
    assert_eq!(
        records.len(),
        5,
        "every request reaching the gate is recorded"
    );
    assert!(records
        .iter()
        .all(|(row, verdict)| row.route == "refused" && verdict.is_none()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_catalogue_is_served_to_an_admitted_person_without_a_permit() {
    let daemon = start_daemon(caddy()).await;
    let reply = exchange(&daemon.socket, &catalog_head(LIVE)).await;
    assert_eq!(reply.status, 200);
    let document: CatalogDocument = serde_json::from_slice(&reply.body).unwrap();
    assert_eq!(document.revision, daemon.revision);
    assert_eq!(daemon.double.peak.load(Ordering::SeqCst), 0);
    let records = daemon.double.records();
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].0.route, "served");
    assert_eq!(
        records[0].0.operation_id, None,
        "a catalogue read has no operation"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forwarder_that_is_not_admitted_is_refused_before_any_byte() {
    let daemon = start_daemon(Forwarder(Err("uid 4242 is not the forwarder".to_owned()))).await;
    let mut stream = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let reply = reply_of(&raw);
    assert_eq!(reply.status, 403);
    assert!(
        String::from_utf8_lossy(&reply.body).contains("native_peer_not_admitted"),
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(daemon.double.records().is_empty());
    assert_eq!(daemon.double.calls.load(Ordering::SeqCst), 0);
}

// CP17: calling the writer is a necessary condition for committing its row.
// This first detector observes that condition at provider arrival. A passing
// result still requires a committed-store witness and crash recovery proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_request_row_commits_before_dispatch_on_the_remote_listener_path() {
    let daemon = start_daemon(caddy()).await;
    let reply = exchange(
        &daemon.socket,
        &infer_request(&credentials(LIVE), &request(daemon.revision, "list files")),
    )
    .await;
    assert_eq!(reply.status, 200);
    let request_id = completed_request_id(&reply);
    assert_eq!(daemon.upstream.len(), 1, "the real pipeline dispatched");
    let observations = daemon.upstream.rows_at_dispatch.lock().unwrap();
    assert_eq!(observations.len(), 1);
    let row = observations[0]
        .iter()
        .find(|row| row.request_id == request_id)
        .expect("CP17: the remote request writer must run before the provider receives the call");
    assert_eq!(row.operation_id.as_deref(), Some(OPERATION));
    assert_eq!(row.ingress, "remote");
}

/// A budgeted call on the remote listener's route meets the run budget's
/// gate before any upstream byte (VIBE-3433). The commission's ledger is
/// read under the admitted person's organization, never under the local
/// person's scope, and a commission whose ledger is over the ceiling is
/// refused with the budget's own word and the ledger's figure.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_budgeted_remote_call_over_its_ceiling_is_refused_on_the_organizations_ledger() {
    let budget = Budgeted::over(RunLedger {
        settled_micros: 5_000_000,
        counted_calls: 1,
        facts: 1,
        ..RunLedger::default()
    });
    let daemon = start_daemon_with(caddy(), Some(&budget)).await;
    let body = budgeted(
        daemon.revision,
        "018f6b1e-7c3a-7d4e-9f00-0123456789b1",
        "list files",
        1_000_000,
    );
    let reply = exchange(&daemon.socket, &infer_request(&credentials(LIVE), &body)).await;
    let state = budget_refusal(&reply);
    assert_eq!(state.ceiling_micro_usd.0, 1_000_000);
    assert_eq!(state.settled_micro_usd.0, 5_000_000);
    assert_eq!(state.reserved_micro_usd.0, 0);
    assert_eq!(
        budget.ledger.asked(),
        vec![(ORG.to_owned(), COMMISSION.to_owned())],
        "the ledger is read once, under the admitted person's organization"
    );
    assert_eq!(daemon.upstream.len(), 0, "refused before any upstream byte");
    assert_eq!(budget.gate.open_reserved(COMMISSION), 0);
    assert_eq!(budget.gate.kept_reserved(COMMISSION), 0);
}

/// Under its ceiling a remote call is sent with its reservation open, the
/// open reservation counts against the commission's next call, and nothing
/// is kept when a call is over: a team's call is settled by the team budget
/// and its fact is the team path's (`PoolBilling::TeamSettled`). So on this
/// route the gate bounds a commission by its ledger and by the calls in
/// flight, never by a kept reservation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_budgeted_remote_call_holds_its_reservation_in_flight_and_keeps_nothing_after() {
    let budget = Budgeted::over(RunLedger::default());
    let daemon = start_daemon_with(caddy(), Some(&budget)).await;

    // 1. A call that is served to its end.
    let served = budgeted(
        daemon.revision,
        "018f6b1e-7c3a-7d4e-9f00-0123456789b2",
        "list files",
        AMPLE_CEILING,
    );
    let reply = exchange(&daemon.socket, &infer_request(&credentials(LIVE), &served)).await;
    assert_eq!(
        reply.status,
        200,
        "{}",
        String::from_utf8_lossy(&reply.body)
    );
    assert!(
        matches!(events(&reply).last(), Some(InferenceEvent::Completed(_))),
        "the budgeted call was not served to its end"
    );
    assert_eq!(daemon.upstream.len(), 1);
    budget
        .until_nothing_is_open("the served call's reservation stayed open after its end")
        .await;
    assert_eq!(budget.gate.kept_reserved(COMMISSION), 0);

    // 2. A call the provider holds before its head: its reservation is open.
    let held = budgeted(
        daemon.revision,
        "018f6b1e-7c3a-7d4e-9f00-0123456789b3",
        HOLD_BEFORE_HEAD,
        AMPLE_CEILING,
    );
    let mut stream = tokio::net::UnixStream::connect(&daemon.socket)
        .await
        .unwrap();
    stream
        .write_all(&infer_request(&credentials(LIVE), &held))
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while daemon.upstream.len() == 1 {
        assert!(tokio::time::Instant::now() < deadline, "never dispatched");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let open = budget.gate.open_reserved(COMMISSION);
    assert!(
        open > 0,
        "OBSERVED no open reservation for a call in flight; EXPECTED the list price of its \
         output limit and prompt"
    );

    // 3. While it is open, a call whose ceiling is that reservation alone is
    //    refused: the open reservation and its own exceed the ceiling.
    let second = budgeted(
        daemon.revision,
        "018f6b1e-7c3a-7d4e-9f00-0123456789b4",
        "list files",
        open,
    );
    let reply = exchange(&daemon.socket, &infer_request(&credentials(LIVE), &second)).await;
    let state = budget_refusal(&reply);
    assert_eq!(state.ceiling_micro_usd.0, open);
    assert_eq!(state.reserved_micro_usd.0, open);
    assert_eq!(state.settled_micro_usd.0, 0);
    assert_eq!(
        daemon.upstream.len(),
        2,
        "the refused call reached no provider"
    );

    // 4. The caller of the held call goes away: nothing stays open or kept.
    drop(stream);
    budget
        .until_nothing_is_open("the reservation stayed open after its caller went away")
        .await;
    assert_eq!(budget.gate.kept_reserved(COMMISSION), 0);
    assert_eq!(
        budget.ledger.asked(),
        vec![(ORG.to_owned(), COMMISSION.to_owned()); 3],
        "each of the three calls read the organization's ledger for the commission"
    );
}

#[cfg(feature = "test-support")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cp17_process_helper() {
    let Ok(root) = std::env::var("HV_CP17_ROOT") else {
        return;
    };
    let root = PathBuf::from(root);
    let mode = std::env::var("HV_CP17_MODE").unwrap();
    let daemon = start_daemon(caddy()).await;
    let frame_path = root.join("frame.json");
    let call: InferenceRequest = if frame_path.exists() {
        serde_json::from_slice(&std::fs::read(&frame_path).unwrap()).unwrap()
    } else {
        let call = request_struct(daemon.revision, "list files");
        std::fs::write(&frame_path, serde_json::to_vec(&call).unwrap()).unwrap();
        call
    };
    if mode == "prepare" {
        let mut store =
            hv_inference::store::sqlite::SqliteStore::open(&root.join("state.sqlite")).unwrap();
        store.migrate().unwrap();
        return;
    }
    let call = if mode == "race" || mode == "terminal_conflict" {
        let racer = std::env::var("HV_CP17_RACER").unwrap_or_else(|_| "conflict".to_owned());
        let mut changed = request_struct(daemon.revision, &format!("race payload {racer}"));
        changed.operation_id = call.operation_id;
        std::fs::write(
            root.join(format!("frame-{racer}.json")),
            serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        changed
    } else {
        call
    };
    if mode == "fail" {
        let conn = rusqlite::Connection::open(root.join("remote.sqlite")).unwrap();
        conn.execute_batch("CREATE TRIGGER refuse_claim BEFORE INSERT ON hv_inference_requests BEGIN SELECT RAISE(ABORT, 'proof commit failure'); END;").unwrap();
    }
    let reply = exchange(
        &daemon.socket,
        &infer_request(&credentials(LIVE), &serde_json::to_vec(&call).unwrap()),
    )
    .await;
    std::fs::write(
        root.join(
            std::env::var("HV_CP17_RACER")
                .map(|id| format!("reply-{id}"))
                .unwrap_or_else(|_| "reply".to_owned()),
        ),
        format!("{}\n{}", reply.status, String::from_utf8_lossy(&reply.body)),
    )
    .unwrap();
    if mode == "race" {
        assert!(reply.status == 200 || reply.status == 409);
        if reply.status == 409 {
            assert!(String::from_utf8_lossy(&reply.body).contains("operation_in_custody"));
        }
    } else if mode == "terminal_conflict" {
        assert_eq!(reply.status, 409);
        assert!(String::from_utf8_lossy(&reply.body).contains("operation_conflict"));
    } else if mode == "replay" {
        assert_eq!(reply.status, 409);
        assert!(String::from_utf8_lossy(&reply.body).contains("operation_in_custody"));
        let mut conflict = request_struct(daemon.revision, "another payload");
        conflict.operation_id = call.operation_id;
        let refused = exchange(
            &daemon.socket,
            &infer_request(&credentials(LIVE), &serde_json::to_vec(&conflict).unwrap()),
        )
        .await;
        assert_eq!(refused.status, 409);
        assert!(String::from_utf8_lossy(&refused.body).contains("operation_in_custody"));
    } else if mode == "fail" {
        assert_eq!(reply.status, 503);
        assert!(String::from_utf8_lossy(&reply.body).contains("native_record_unavailable"));
    } else {
        assert_eq!(reply.status, 200);
    }
}
