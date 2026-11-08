//! Bounded downstream MCP transports.

use anyhow::{bail, Context, Result};
use futures_util::StreamExt as _;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};
use throttle_base::ordinary_tokio_child_command;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore};

use super::credentials::CredentialResolver;
use super::protocol::{
    parse_tools_result, response_result, select_downstream_revision, ToolDescriptor,
    NATIVE_REVISION,
};
use super::registry::{materialize_template, ResolvedServer, Transport};
use super::team::TeamGrant;

const BREAKER_THRESHOLD: u32 = 3;
const BREAKER_BASE_MS: u64 = 250;
const BREAKER_MAX_MS: u64 = 30_000;

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct TransportMetricsSnapshot {
    pub discoveries: u64,
    pub calls: u64,
    pub read_retries: u64,
    pub failures: u64,
    pub busy_refusals: u64,
    pub breaker_refusals: u64,
    pub breaker_opens: u64,
    pub child_starts: u64,
    pub child_reaps: u64,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct ServerHealthSnapshot {
    pub definition_sha256: String,
    pub consecutive_failures: u32,
    pub breaker_remaining_ms: u64,
    pub last_error: Option<String>,
}

#[derive(Default)]
struct TransportMetrics {
    discoveries: AtomicU64,
    calls: AtomicU64,
    read_retries: AtomicU64,
    failures: AtomicU64,
    busy_refusals: AtomicU64,
    breaker_refusals: AtomicU64,
    breaker_opens: AtomicU64,
    child_starts: AtomicU64,
    child_reaps: AtomicU64,
}

#[derive(Clone, Debug, Default)]
struct ServerHealth {
    consecutive_failures: u32,
    open_until: Option<Instant>,
    last_error: Option<String>,
}

#[derive(Debug)]
struct BeforeResponseFailure {
    message: String,
}

impl std::fmt::Display for BeforeResponseFailure {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for BeforeResponseFailure {}

fn before_response(error: impl std::fmt::Display) -> anyhow::Error {
    anyhow::Error::new(BeforeResponseFailure {
        message: error.to_string(),
    })
}

fn retryable_before_response(error: &anyhow::Error) -> bool {
    error.downcast_ref::<BeforeResponseFailure>().is_some()
}

#[derive(Clone, Debug)]
pub struct ServerCatalog {
    pub revision: String,
    pub tools: Vec<ToolDescriptor>,
    pub capabilities: Value,
    pub estimated_bytes: usize,
}

pub struct DispatchPermit(OwnedSemaphorePermit);

pub struct DownstreamCall<'a> {
    pub workspace_root: Option<&'a Path>,
    pub attachment: &'a str,
    pub revision: &'a str,
    pub tool: &'a str,
    pub arguments: Value,
}

pub struct DownstreamRead<'a> {
    pub workspace_root: Option<&'a Path>,
    pub attachment: &'a str,
    pub revision: &'a str,
    pub method: &'a str,
    pub params: Value,
}

struct HttpRequest<'a> {
    workspace_root: Option<&'a Path>,
    attachment: &'a str,
    revision: &'a str,
    method: &'a str,
    params: Value,
    tool: Option<&'a str>,
    team_grant: Option<&'a TeamGrant>,
}

#[derive(Clone)]
pub struct DownstreamPool {
    inner: Arc<DownstreamInner>,
}

struct DownstreamInner {
    credentials: CredentialResolver,
    http: reqwest::Client,
    global_children: Arc<Semaphore>,
    peers: Mutex<BTreeMap<String, Arc<Mutex<StdioPeer>>>>,
    concurrency: Mutex<BTreeMap<String, Arc<Semaphore>>>,
    http_sessions: Mutex<BTreeMap<String, String>>,
    health: StdMutex<BTreeMap<String, ServerHealth>>,
    metrics: TransportMetrics,
    max_output_bytes: usize,
}

struct StdioPeer {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
    revision: String,
    capabilities: Value,
    last_used: Instant,
    idle_reap_ms: u64,
    _global_slot: OwnedSemaphorePermit,
}

impl DownstreamPool {
    pub fn new(
        credentials: CredentialResolver,
        global_child_cap: usize,
        max_output_bytes: usize,
    ) -> Result<Self> {
        if global_child_cap == 0 || global_child_cap > 256 {
            bail!("tool child-process cap is outside the bounded range");
        }
        if max_output_bytes == 0 || max_output_bytes > 64 * 1024 * 1024 {
            bail!("tool output bound is outside the bounded range");
        }
        let http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .context("build tool HTTP client")?;
        Ok(Self {
            inner: Arc::new(DownstreamInner {
                credentials,
                http,
                global_children: Arc::new(Semaphore::new(global_child_cap)),
                peers: Mutex::new(BTreeMap::new()),
                concurrency: Mutex::new(BTreeMap::new()),
                http_sessions: Mutex::new(BTreeMap::new()),
                health: StdMutex::new(BTreeMap::new()),
                metrics: TransportMetrics::default(),
                max_output_bytes,
            }),
        })
    }

    pub async fn discover(
        &self,
        server: &ResolvedServer,
        workspace_root: Option<&Path>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<ServerCatalog> {
        self.admit_health(server)?;
        self.reap_idle().await;
        let _slot = self.try_server_slot(server).await?;
        let result: Result<ServerCatalog> = async {
            match server.definition.transport {
                Transport::Stdio => {
                    let peer = self
                        .peer(server, workspace_root, attachment, team_grant)
                        .await?;
                    let mut peer = peer.lock().await;
                    let capabilities = peer.capabilities.clone();
                    let tools_result = if advertises_capability(&capabilities, "tools") {
                        let response = peer
                            .request(
                                "tools/list",
                                json!({}),
                                None,
                                server.definition.call_timeout_ms,
                                self.inner.max_output_bytes,
                            )
                            .await?;
                        response_result(response)?
                    } else {
                        json!({"tools":[]})
                    };
                    let tools = parse_tools_result(&tools_result)?;
                    let estimated_bytes = serde_json::to_vec(&json!({
                        "tools":tools_result,
                        "capabilities":capabilities,
                    }))?
                    .len();
                    Ok(ServerCatalog {
                        revision: peer.revision.clone(),
                        estimated_bytes,
                        tools,
                        capabilities,
                    })
                }
                Transport::Http => {
                    let revision =
                        select_downstream_revision(&server.definition.protocol_versions)?;
                    let handshake = if revision != NATIVE_REVISION {
                        self.http_initialize(
                            server,
                            workspace_root,
                            attachment,
                            revision,
                            team_grant,
                        )
                        .await?
                    } else {
                        let response = self
                            .http_request(
                                server,
                                HttpRequest {
                                    workspace_root,
                                    attachment,
                                    revision,
                                    method: "server/discover",
                                    params: json!({}),
                                    tool: None,
                                    team_grant,
                                },
                            )
                            .await?;
                        response_result(response)?
                    };
                    let capabilities = handshake
                        .get("capabilities")
                        .cloned()
                        .unwrap_or_else(|| json!({}));
                    let tools_result = if advertises_capability(&capabilities, "tools") {
                        let response = self
                            .http_request(
                                server,
                                HttpRequest {
                                    workspace_root,
                                    attachment,
                                    revision,
                                    method: "tools/list",
                                    params: json!({}),
                                    tool: None,
                                    team_grant,
                                },
                            )
                            .await?;
                        response_result(response)?
                    } else {
                        json!({"tools":[]})
                    };
                    let tools = parse_tools_result(&tools_result)?;
                    let estimated_bytes = serde_json::to_vec(&json!({
                        "tools":tools_result,
                        "capabilities":capabilities,
                    }))?
                    .len();
                    Ok(ServerCatalog {
                        revision: revision.to_owned(),
                        estimated_bytes,
                        tools,
                        capabilities,
                    })
                }
                Transport::Builtin => bail!("compiled-in tools do not use downstream transport"),
            }
        }
        .await;
        match &result {
            Ok(_) => {
                self.inner
                    .metrics
                    .discoveries
                    .fetch_add(1, Ordering::Relaxed);
                self.record_success(server);
            }
            Err(error) => self.record_failure(server, error),
        }
        result
    }

    pub async fn reserve(&self, server: &ResolvedServer) -> Result<DispatchPermit> {
        self.admit_health(server)?;
        self.reap_idle().await;
        self.try_server_slot(server).await.map(DispatchPermit)
    }

    pub async fn call_reserved(
        &self,
        permit: DispatchPermit,
        server: &ResolvedServer,
        call: DownstreamCall<'_>,
        retry_read_before_response: bool,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        let DispatchPermit(_slot) = permit;
        self.inner.metrics.calls.fetch_add(1, Ordering::Relaxed);
        let mut attempts = 0_u8;
        loop {
            attempts += 1;
            let result = self.call_once(server, &call, team_grant).await;
            match result {
                Ok(result) => {
                    self.record_success(server);
                    return Ok(result);
                }
                Err(error)
                    if retry_read_before_response
                        && attempts == 1
                        && retryable_before_response(&error) =>
                {
                    self.inner
                        .metrics
                        .read_retries
                        .fetch_add(1, Ordering::Relaxed);
                    self.invalidate(server, call.attachment).await;
                }
                Err(error) => {
                    self.record_failure(server, &error);
                    return Err(error);
                }
            }
        }
    }

    /// Forward one side-effect-free resource or prompt request. The method
    /// allowlist prevents this generic transport seam from becoming a bypass
    /// around tool effect policy and write-ahead capture.
    pub async fn request_read(
        &self,
        server: &ResolvedServer,
        request: DownstreamRead<'_>,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        let DownstreamRead {
            workspace_root,
            attachment,
            revision,
            method,
            params,
        } = request;
        if !matches!(
            method,
            "resources/list" | "resources/read" | "prompts/list" | "prompts/get"
        ) {
            bail!("downstream method '{method}' is not in the read-only gateway allowlist");
        }
        self.admit_health(server)?;
        self.reap_idle().await;
        let _slot = self.try_server_slot(server).await?;
        let mut attempts = 0_u8;
        loop {
            attempts += 1;
            let response = match server.definition.transport {
                Transport::Stdio => {
                    let peer = self
                        .peer(server, workspace_root, attachment, team_grant)
                        .await
                        .map_err(before_response)?;
                    let mut peer = peer.lock().await;
                    if peer.revision != revision {
                        bail!("downstream MCP revision changed since discovery");
                    }
                    peer.request(
                        method,
                        params.clone(),
                        None,
                        server.definition.call_timeout_ms,
                        self.inner.max_output_bytes,
                    )
                    .await
                }
                Transport::Http => {
                    self.http_request(
                        server,
                        HttpRequest {
                            workspace_root,
                            attachment,
                            revision,
                            method,
                            params: params.clone(),
                            tool: None,
                            team_grant,
                        },
                    )
                    .await
                }
                Transport::Builtin => {
                    bail!("compiled-in tools do not expose downstream resources or prompts")
                }
            };
            match response.and_then(response_result) {
                Ok(result) => {
                    self.record_success(server);
                    return Ok(result);
                }
                Err(error) if attempts == 1 && retryable_before_response(&error) => {
                    self.inner
                        .metrics
                        .read_retries
                        .fetch_add(1, Ordering::Relaxed);
                    self.invalidate(server, attachment).await;
                }
                Err(error) => {
                    self.record_failure(server, &error);
                    return Err(error);
                }
            }
        }
    }

    async fn call_once(
        &self,
        server: &ResolvedServer,
        call: &DownstreamCall<'_>,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        let params = json!({"name":call.tool,"arguments":call.arguments.clone()});
        let response = match server.definition.transport {
            Transport::Stdio => {
                let peer = self
                    .peer(server, call.workspace_root, call.attachment, team_grant)
                    .await
                    .map_err(before_response)?;
                let mut peer = peer.lock().await;
                if peer.revision != call.revision {
                    bail!("downstream MCP revision changed since discovery");
                }
                peer.request(
                    "tools/call",
                    params,
                    Some(call.tool),
                    server.definition.call_timeout_ms,
                    self.inner.max_output_bytes,
                )
                .await?
            }
            Transport::Http => {
                self.http_request(
                    server,
                    HttpRequest {
                        workspace_root: call.workspace_root,
                        attachment: call.attachment,
                        revision: call.revision,
                        method: "tools/call",
                        params,
                        tool: Some(call.tool),
                        team_grant,
                    },
                )
                .await?
            }
            Transport::Builtin => bail!("compiled-in tools do not use downstream transport"),
        };
        response_result(response)
    }

    pub async fn invalidate(&self, server: &ResolvedServer, attachment: &str) {
        let shared_prefix = format!("{}:shared:", server.definition_digest);
        let session_prefix = format!("{}:session:{attachment}:", server.definition_digest);
        let removed = {
            let mut peers = self.inner.peers.lock().await;
            let keys = peers
                .keys()
                .filter(|key| key.starts_with(&shared_prefix) || key.starts_with(&session_prefix))
                .cloned()
                .collect::<Vec<_>>();
            keys.into_iter()
                .filter_map(|key| peers.remove(&key))
                .collect::<Vec<_>>()
        };
        for peer in removed {
            let mut peer = peer.lock().await;
            let _ = peer.child.start_kill();
            let _ = peer.child.wait().await;
            self.inner
                .metrics
                .child_reaps
                .fetch_add(1, Ordering::Relaxed);
        }
        let mut sessions = self.inner.http_sessions.lock().await;
        sessions.retain(|key, _| !key.starts_with(&server.definition_digest));
    }

    pub async fn shutdown(&self) {
        let peers = {
            let mut peers = self.inner.peers.lock().await;
            std::mem::take(&mut *peers)
                .into_values()
                .collect::<Vec<_>>()
        };
        for peer in peers {
            let mut peer = peer.lock().await;
            let _ = peer.child.start_kill();
            let _ = peer.child.wait().await;
            self.inner
                .metrics
                .child_reaps
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn try_server_slot(&self, server: &ResolvedServer) -> Result<OwnedSemaphorePermit> {
        let semaphore = {
            let mut concurrency = self.inner.concurrency.lock().await;
            concurrency
                .entry(server.definition_digest.clone())
                .or_insert_with(|| Arc::new(Semaphore::new(server.definition.concurrency)))
                .clone()
        };
        semaphore.try_acquire_owned().map_err(|_| {
            self.inner
                .metrics
                .busy_refusals
                .fetch_add(1, Ordering::Relaxed);
            anyhow::anyhow!("tool server '{}' is busy", server.wire_alias)
        })
    }

    async fn peer(
        &self,
        server: &ResolvedServer,
        workspace_root: Option<&Path>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Arc<Mutex<StdioPeer>>> {
        let workspace = workspace_root
            .map(|root| root.to_string_lossy().into_owned())
            .unwrap_or_default();
        let key = peer_key(server, &workspace, attachment, team_grant);
        if let Some(peer) = self.inner.peers.lock().await.get(&key).cloned() {
            return Ok(peer);
        }
        let peer = Arc::new(Mutex::new(
            self.spawn_peer(server, workspace_root, team_grant).await?,
        ));
        let mut peers = self.inner.peers.lock().await;
        Ok(peers.entry(key).or_insert_with(|| peer.clone()).clone())
    }

    async fn spawn_peer(
        &self,
        server: &ResolvedServer,
        workspace_root: Option<&Path>,
        team_grant: Option<&TeamGrant>,
    ) -> Result<StdioPeer> {
        let global_slot = Arc::clone(&self.inner.global_children)
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!("global tool child-process capacity is busy"))?;
        let command = server
            .definition
            .command
            .as_deref()
            .context("stdio tool server has no command")?;
        let mut process = ordinary_tokio_child_command(command);
        process.kill_on_drop(true);
        process
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        process.env_clear();
        for inherited in [
            "PATH",
            "HOME",
            "USER",
            "LANG",
            "LC_ALL",
            "TMPDIR",
            "XDG_CONFIG_HOME",
        ] {
            if let Some(value) = std::env::var_os(inherited) {
                process.env(inherited, value);
            }
        }
        for argument in &server.definition.args {
            process.arg(materialize_template(argument, workspace_root)?);
        }
        for (key, value) in &server.definition.env {
            process.env(key, materialize_template(value, workspace_root)?);
        }
        for (key, value) in self
            .inner
            .credentials
            .child_environment_async(&server.definition, team_grant)
            .await?
        {
            process.env(key, value.as_str());
        }
        if let Some(cwd) = &server.definition.cwd {
            let cwd = materialize_template(cwd, workspace_root)?;
            let canonical = Path::new(&cwd)
                .canonicalize()
                .with_context(|| format!("cannot canonicalize tool cwd '{cwd}'"))?;
            if let Some(root) = workspace_root {
                let root = root.canonicalize()?;
                if !canonical.starts_with(&root) {
                    bail!("tool cwd escapes the bound workspace");
                }
            }
            process.current_dir(canonical);
        }
        // The Tokio child builder's `spawn` is synchronous and returns once the
        // child exists; the configured spawn timeout bounds the first protocol
        // response below, which is the point at which the server is actually
        // usable.
        let mut child = process
            .spawn()
            .with_context(|| format!("spawn tool server '{}'", server.wire_alias))?;
        self.inner
            .metrics
            .child_starts
            .fetch_add(1, Ordering::Relaxed);
        let stdin = child
            .stdin
            .take()
            .context("tool server stdin was not piped")?;
        let stdout = child
            .stdout
            .take()
            .context("tool server stdout was not piped")?;
        let revision = select_downstream_revision(&server.definition.protocol_versions)?.to_owned();
        let mut peer = StdioPeer {
            child,
            stdin,
            stdout: BufReader::new(stdout),
            next_id: 1,
            revision,
            capabilities: json!({}),
            last_used: Instant::now(),
            idle_reap_ms: server.definition.idle_reap_ms,
            _global_slot: global_slot,
        };
        if peer.revision != NATIVE_REVISION {
            let params = json!({
                "protocolVersion":peer.revision,
                "capabilities":{},
                "clientInfo":{"name":"throttle-tool-gateway","version":env!("CARGO_PKG_VERSION")}
            });
            let response = peer
                .request(
                    "initialize",
                    params,
                    None,
                    server.definition.spawn_timeout_ms,
                    self.inner.max_output_bytes,
                )
                .await?;
            let handshake = response_result(response)?;
            peer.capabilities = handshake
                .get("capabilities")
                .cloned()
                .unwrap_or_else(|| json!({}));
            peer.notify("notifications/initialized", json!({})).await?;
        } else {
            let response = peer
                .request(
                    "server/discover",
                    json!({}),
                    None,
                    server.definition.spawn_timeout_ms,
                    self.inner.max_output_bytes,
                )
                .await?;
            let handshake = response_result(response)?;
            peer.capabilities = handshake
                .get("capabilities")
                .cloned()
                .unwrap_or_else(|| json!({}));
        }
        Ok(peer)
    }

    pub fn metrics_snapshot(&self) -> TransportMetricsSnapshot {
        let metrics = &self.inner.metrics;
        TransportMetricsSnapshot {
            discoveries: metrics.discoveries.load(Ordering::Relaxed),
            calls: metrics.calls.load(Ordering::Relaxed),
            read_retries: metrics.read_retries.load(Ordering::Relaxed),
            failures: metrics.failures.load(Ordering::Relaxed),
            busy_refusals: metrics.busy_refusals.load(Ordering::Relaxed),
            breaker_refusals: metrics.breaker_refusals.load(Ordering::Relaxed),
            breaker_opens: metrics.breaker_opens.load(Ordering::Relaxed),
            child_starts: metrics.child_starts.load(Ordering::Relaxed),
            child_reaps: metrics.child_reaps.load(Ordering::Relaxed),
        }
    }

    pub fn health_snapshot(&self) -> Vec<ServerHealthSnapshot> {
        let now = Instant::now();
        self.inner
            .health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .map(|(definition_sha256, health)| ServerHealthSnapshot {
                definition_sha256: definition_sha256.clone(),
                consecutive_failures: health.consecutive_failures,
                breaker_remaining_ms: health
                    .open_until
                    .map(|deadline| deadline.saturating_duration_since(now).as_millis())
                    .and_then(|remaining| u64::try_from(remaining).ok())
                    .unwrap_or(0),
                last_error: health.last_error.clone(),
            })
            .collect()
    }

    fn admit_health(&self, server: &ResolvedServer) -> Result<()> {
        let now = Instant::now();
        let health = self
            .inner
            .health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&server.definition_digest)
            .cloned();
        if let Some(deadline) = health
            .and_then(|health| health.open_until)
            .filter(|v| *v > now)
        {
            self.inner
                .metrics
                .breaker_refusals
                .fetch_add(1, Ordering::Relaxed);
            bail!(
                "tool server '{}' circuit breaker is open for {}ms",
                server.wire_alias,
                u64::try_from(deadline.saturating_duration_since(now).as_millis())
                    .unwrap_or(u64::MAX)
            );
        }
        Ok(())
    }

    fn record_success(&self, server: &ResolvedServer) {
        self.inner
            .health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&server.definition_digest);
    }

    fn record_failure(&self, server: &ResolvedServer, error: &anyhow::Error) {
        self.inner.metrics.failures.fetch_add(1, Ordering::Relaxed);
        let mut health = self
            .inner
            .health
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let state = health.entry(server.definition_digest.clone()).or_default();
        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
        state.last_error = Some(format!("{error:#}"));
        if state.consecutive_failures >= BREAKER_THRESHOLD {
            let exponent = state
                .consecutive_failures
                .saturating_sub(BREAKER_THRESHOLD)
                .min(16);
            let delay = BREAKER_BASE_MS
                .saturating_mul(1_u64 << exponent)
                .min(BREAKER_MAX_MS);
            state.open_until = Instant::now().checked_add(Duration::from_millis(delay));
            self.inner
                .metrics
                .breaker_opens
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn reap_idle(&self) {
        let now = Instant::now();
        let removed = {
            let mut peers = self.inner.peers.lock().await;
            let keys = peers.keys().cloned().collect::<Vec<_>>();
            let mut expired = Vec::new();
            for key in keys {
                let Some(peer) = peers.get(&key).cloned() else {
                    continue;
                };
                // The map plus this local clone must be the only owners. A
                // third strong reference is a caller that has selected this
                // peer and may be waiting for its mutex; reaping it would hand
                // that caller a killed child after the map entry disappeared.
                if Arc::strong_count(&peer) != 2 {
                    continue;
                }
                let Ok(locked) = peer.try_lock() else {
                    continue;
                };
                let idle = locked.idle_reap_ms > 0
                    && now.saturating_duration_since(locked.last_used)
                        >= Duration::from_millis(locked.idle_reap_ms);
                drop(locked);
                if idle {
                    expired.push(key);
                }
            }
            expired
                .into_iter()
                .filter_map(|key| peers.remove(&key))
                .collect::<Vec<_>>()
        };
        for peer in removed {
            let mut peer = peer.lock().await;
            let _ = peer.child.start_kill();
            let _ = peer.child.wait().await;
            self.inner
                .metrics
                .child_reaps
                .fetch_add(1, Ordering::Relaxed);
        }
    }

    async fn http_initialize(
        &self,
        server: &ResolvedServer,
        workspace_root: Option<&Path>,
        attachment: &str,
        revision: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        let params = json!({
            "protocolVersion":revision,
            "capabilities":{},
            "clientInfo":{"name":"throttle-tool-gateway","version":env!("CARGO_PKG_VERSION")}
        });
        let response = self
            .http_request(
                server,
                HttpRequest {
                    workspace_root,
                    attachment,
                    revision,
                    method: "initialize",
                    params,
                    tool: None,
                    team_grant,
                },
            )
            .await?;
        let handshake = response_result(response)?;
        self.http_notification(
            server,
            HttpRequest {
                workspace_root,
                attachment,
                revision,
                method: "notifications/initialized",
                params: json!({}),
                tool: None,
                team_grant,
            },
        )
        .await?;
        Ok(handshake)
    }

    async fn http_notification(
        &self,
        server: &ResolvedServer,
        request: HttpRequest<'_>,
    ) -> Result<()> {
        let HttpRequest {
            workspace_root,
            attachment,
            revision,
            method,
            params,
            tool: _,
            team_grant,
        } = request;
        let url = server
            .definition
            .url
            .as_deref()
            .context("HTTP tool server has no URL")?;
        let session = self
            .inner
            .http_sessions
            .lock()
            .await
            .get(&http_session_key(
                server,
                workspace_root,
                attachment,
                team_grant,
            ))
            .cloned();
        let credential_headers = self
            .inner
            .credentials
            .http_headers_async(&server.definition, team_grant)
            .await?;
        let mut request = self
            .inner
            .http
            .post(url)
            .timeout(Duration::from_millis(server.definition.call_timeout_ms))
            .header("Mcp-Method", method)
            .header("Mcp-Protocol-Version", revision)
            .headers(credential_headers)
            .json(&json!({
                "jsonrpc":"2.0",
                "method":method,
                "params":params,
                "_meta":{"protocolVersion":revision}
            }));
        if let Some(session) = session {
            request = request.header("Mcp-Session-Id", session);
        }
        let response = request
            .send()
            .await
            .context("tool HTTP notification failed")?;
        if !response.status().is_success() {
            bail!(
                "tool HTTP server rejected notification with status {}",
                response.status()
            );
        }
        Ok(())
    }

    async fn http_request(&self, server: &ResolvedServer, call: HttpRequest<'_>) -> Result<Value> {
        let url = server
            .definition
            .url
            .as_deref()
            .context("HTTP tool server has no URL")?;
        let session = if call.revision == NATIVE_REVISION {
            None
        } else {
            self.inner
                .http_sessions
                .lock()
                .await
                .get(&http_session_key(
                    server,
                    call.workspace_root,
                    call.attachment,
                    call.team_grant,
                ))
                .cloned()
        };
        let credential_headers = self
            .inner
            .credentials
            .http_headers_async(&server.definition, call.team_grant)
            .await?;
        let mut request = self
            .inner
            .http
            .post(url)
            .timeout(Duration::from_millis(server.definition.call_timeout_ms))
            .header("Mcp-Method", call.method)
            .header("Mcp-Protocol-Version", call.revision)
            .header("accept", "application/json, text/event-stream")
            .headers(credential_headers)
            .json(&json!({
                "jsonrpc":"2.0",
                "id":1,
                "method":call.method,
                "params":call.params,
                "_meta":{
                    "protocolVersion":call.revision,
                    "clientInfo":{"name":"throttle-tool-gateway","version":env!("CARGO_PKG_VERSION")}
                }
            }));
        if let Some(session) = session {
            request = request.header("Mcp-Session-Id", session);
        }
        if let Some(tool) = call.tool {
            request = request.header("Mcp-Name", tool);
        }
        let response = request
            .send()
            .await
            .map_err(|error| before_response(format!("tool HTTP transport failed: {error}")))?;
        if !response.status().is_success() {
            bail!("tool HTTP server returned status {}", response.status());
        }
        if response
            .content_length()
            .is_some_and(|length| length > self.inner.max_output_bytes as u64)
        {
            bail!("tool HTTP response exceeds the output limit");
        }
        if call.revision != NATIVE_REVISION {
            if let Some(session) = response
                .headers()
                .get("Mcp-Session-Id")
                .and_then(|value| value.to_str().ok())
            {
                if session.is_empty()
                    || session.len() > 512
                    || session.chars().any(char::is_control)
                {
                    bail!("tool HTTP server returned an invalid MCP session id");
                }
                self.inner.http_sessions.lock().await.insert(
                    http_session_key(
                        server,
                        call.workspace_root,
                        call.attachment,
                        call.team_grant,
                    ),
                    session.to_owned(),
                );
            }
        }
        let event_stream = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("text/event-stream"));
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.context("read tool HTTP response")?;
            if bytes.len().saturating_add(chunk.len()) > self.inner.max_output_bytes {
                bail!("tool HTTP response exceeds the output limit");
            }
            bytes.extend_from_slice(&chunk);
        }
        decode_http_response(&bytes, event_stream)
    }
}

fn advertises_capability(capabilities: &Value, name: &str) -> bool {
    match capabilities.get(name) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Null) | None => false,
        Some(_) => true,
    }
}

fn decode_http_response(bytes: &[u8], event_stream: bool) -> Result<Value> {
    if !event_stream {
        let response: Value =
            serde_json::from_slice(bytes).context("tool HTTP response is not JSON")?;
        if response.get("id").and_then(Value::as_u64) != Some(1) {
            bail!("tool HTTP server returned an unexpected response id");
        }
        return Ok(response);
    }

    let text = std::str::from_utf8(bytes).context("tool HTTP event stream is not UTF-8")?;
    let mut data = String::new();
    for raw in text.lines().chain(std::iter::once("")) {
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if line.is_empty() {
            if data.is_empty() {
                continue;
            }
            let payload = data.strip_suffix('\n').unwrap_or(&data);
            let response: Value =
                serde_json::from_str(payload).context("tool HTTP event-stream data is not JSON")?;
            data.clear();
            match response.get("id").and_then(Value::as_u64) {
                Some(1) => return Ok(response),
                Some(_) => bail!("tool HTTP server returned an unexpected response id"),
                None => continue,
            }
        }
        if let Some(value) = line.strip_prefix("data:") {
            data.push_str(value.strip_prefix(' ').unwrap_or(value));
            data.push('\n');
        }
    }
    bail!("tool HTTP event stream ended without the request response")
}

fn http_session_key(
    server: &ResolvedServer,
    workspace_root: Option<&Path>,
    attachment: &str,
    team_grant: Option<&TeamGrant>,
) -> String {
    let authority = authority_session_key(team_grant);
    match server.definition.isolation {
        super::registry::Isolation::Shared => {
            format!("{}:shared:{authority}", server.definition_digest)
        }
        super::registry::Isolation::PerSession => {
            let workspace = workspace_root
                .map(|root| root.to_string_lossy().into_owned())
                .unwrap_or_default();
            format!(
                "{}:session:{attachment}:{workspace}:{authority}",
                server.definition_digest
            )
        }
    }
}

fn peer_key(
    server: &ResolvedServer,
    workspace: &str,
    attachment: &str,
    team_grant: Option<&TeamGrant>,
) -> String {
    let authority = authority_session_key(team_grant);
    match server.definition.isolation {
        super::registry::Isolation::Shared => {
            format!(
                "{}:shared:{workspace}:{authority}",
                server.definition_digest
            )
        }
        super::registry::Isolation::PerSession => format!(
            "{}:session:{attachment}:{workspace}:{authority}",
            server.definition_digest
        ),
    }
}

fn authority_session_key(team_grant: Option<&TeamGrant>) -> String {
    team_grant.map_or_else(
        || "default".to_owned(),
        |grant| {
            format!(
                "team:{}:actor:{}:session:{}",
                grant.team_id(),
                grant.actor().id(),
                grant.session_id()
            )
        },
    )
}

impl StdioPeer {
    async fn request(
        &mut self,
        method: &str,
        params: Value,
        tool: Option<&str>,
        timeout_ms: u64,
        max_output_bytes: usize,
    ) -> Result<Value> {
        self.last_used = Instant::now();
        let id = self.next_id;
        self.next_id = self
            .next_id
            .checked_add(1)
            .context("tool request id exhausted")?;
        let mut request = json!({
            "jsonrpc":"2.0",
            "id":id,
            "method":method,
            "params":params,
            "_meta":{"protocolVersion":self.revision}
        });
        if let Some(tool) = tool {
            request["_meta"]["toolName"] = Value::String(tool.to_owned());
        }
        self.write(&request).await.map_err(before_response)?;
        let mut observed_response_bytes = false;
        let response = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
            loop {
                let line = match read_bounded_line(
                    &mut self.stdout,
                    max_output_bytes,
                    &mut observed_response_bytes,
                )
                .await
                {
                    Ok(line) => line,
                    Err(error) if !observed_response_bytes => {
                        return Err(before_response(error));
                    }
                    Err(error) => return Err(error),
                };
                let response: Value =
                    serde_json::from_slice(&line).context("tool stdio response is not JSON")?;
                if response.get("id").and_then(Value::as_u64) == Some(id) {
                    return Ok(response);
                }
                if response.get("id").is_some() {
                    bail!("tool stdio server returned an unexpected response id");
                }
            }
        })
        .await;
        let response = match response {
            Ok(response) => response?,
            Err(_) if !observed_response_bytes => {
                return Err(before_response("tool stdio request timed out"));
            }
            Err(_) => bail!("tool stdio request timed out after response bytes were observed"),
        };
        self.last_used = Instant::now();
        Ok(response)
    }

    async fn notify(&mut self, method: &str, params: Value) -> Result<()> {
        self.write(&json!({"jsonrpc":"2.0","method":method,"params":params}))
            .await
    }

    async fn write(&mut self, value: &Value) -> Result<()> {
        let mut bytes = serde_json::to_vec(value).context("encode tool stdio request")?;
        bytes.push(b'\n');
        self.stdin
            .write_all(&bytes)
            .await
            .context("write tool stdio request")?;
        self.stdin.flush().await.context("flush tool stdio request")
    }
}

async fn read_bounded_line(
    reader: &mut BufReader<ChildStdout>,
    max_bytes: usize,
    observed_response_bytes: &mut bool,
) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let available = reader
            .fill_buf()
            .await
            .context("read tool stdio response")?;
        if available.is_empty() {
            bail!("tool stdio server closed its output");
        }
        *observed_response_bytes = true;
        let consumed = available
            .iter()
            .position(|byte| *byte == b'\n')
            .map_or(available.len(), |position| position + 1);
        if line.len().saturating_add(consumed) > max_bytes {
            bail!("tool stdio response exceeds the output limit");
        }
        line.extend_from_slice(&available[..consumed]);
        reader.consume(consumed);
        if line.last() == Some(&b'\n') {
            line.pop();
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Ok(line);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tool_gateway::credentials::CredentialProvider;
    use crate::tool_gateway::registry::{
        CredentialRef, DefinitionVisibility, EffectClass, Isolation, ServerDefinition,
    };
    use std::collections::{BTreeMap, BTreeSet};
    use zeroize::Zeroizing;

    fn team_grant(team_id: &str, machine_id: &str, session_id: &str) -> TeamGrant {
        super::super::team::fixture_team_grant(team_id, machine_id, session_id)
    }

    struct FixtureCredentialProvider {
        values: BTreeMap<String, String>,
    }

    impl CredentialProvider for FixtureCredentialProvider {
        fn resolve(
            &self,
            reference: &CredentialRef,
            _team_grant: Option<&TeamGrant>,
        ) -> Result<Zeroizing<String>> {
            let CredentialRef::Environment(name) = reference else {
                bail!("fixture credential provider accepts environment references only");
            };
            let value = self
                .values
                .get(name)
                .with_context(|| format!("fixture credential reference '{name}' is missing"))?;
            Ok(Zeroizing::new(value.clone()))
        }
    }

    fn server() -> ResolvedServer {
        let definition = ServerDefinition {
            id: "fixture".to_owned(),
            alias: None,
            transport: Transport::Stdio,
            command: Some("sh".to_owned()),
            args: vec!["-c".to_owned(), "exit 0".to_owned()],
            url: None,
            cwd: None,
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            oauth: None,
            visibility: DefinitionVisibility {
                global: true,
                workspaces: BTreeSet::new(),
            },
            authorities: BTreeSet::from(["default".to_owned()]),
            default_effect: EffectClass::Read,
            allow_exec: false,
            enabled: true,
            always_advertise: false,
            allowed_tools: BTreeSet::new(),
            concurrency: 1,
            call_timeout_ms: 100,
            spawn_timeout_ms: 100,
            idle_reap_ms: 1_000,
            isolation: Isolation::Shared,
            protocol_versions: vec!["2024-11-05".to_owned()],
            tool_policies: Vec::new(),
            catalog_package: None,
            reviewed_tools: Vec::new(),
        };
        ResolvedServer {
            definition,
            wire_alias: "fixture".to_owned(),
            scope: super::super::registry::ServerScope::Global,
            shadows: None,
            definition_digest: "a".repeat(64),
            workspace_digest: None,
            allowed_tools: BTreeSet::new(),
            effect_ceiling: None,
            always_advertise: false,
        }
    }

    #[tokio::test]
    async fn per_server_capacity_refuses_instead_of_queueing() {
        let pool = DownstreamPool::new(CredentialResolver::default(), 1, 1024).unwrap();
        let server = server();
        let _held = pool.try_server_slot(&server).await.unwrap();
        assert!(pool.try_server_slot(&server).await.is_err());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_stdio_peer_discovers_lists_and_calls_over_the_production_framing() {
        let mut fixture = server();
        fixture.definition.command = Some("/bin/sh".to_owned());
        fixture.definition.args = vec![
            "-c".to_owned(),
            concat!(
                "while IFS= read -r line; do ",
                "case \"$line\" in ",
                "*server/discover*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2026-07-28\",\"capabilities\":{\"tools\":{},\"resources\":{},\"prompts\":{}}}}' ;; ",
                "*tools/list*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"read_fixture\",\"description\":\"Read the fixture\",\"inputSchema\":{\"type\":\"object\"}}]}}' ;; ",
                "*tools/call*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":3,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"fixture-ok\"}]}}' ;; ",
                "*resources/list*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":4,\"result\":{\"resources\":[{\"uri\":\"file:///fixture\",\"name\":\"fixture\"}]}}' ;; ",
                "*resources/read*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{\"contents\":[{\"uri\":\"file:///fixture\",\"text\":\"fixture-resource\"}]}}' ;; ",
                "*prompts/list*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{\"prompts\":[{\"name\":\"fixture_prompt\"}]}}' ;; ",
                "*prompts/get*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"description\":\"fixture-prompt\",\"messages\":[]}}' ;; ",
                "esac; done"
            )
            .to_owned(),
        ];
        fixture.definition.protocol_versions = vec![NATIVE_REVISION.to_owned()];
        fixture.definition.call_timeout_ms = 1_000;
        fixture.definition.spawn_timeout_ms = 1_000;

        let pool = DownstreamPool::new(CredentialResolver::default(), 1, 4_096).unwrap();
        let catalog = pool
            .discover(&fixture, None, "fixture-client", None)
            .await
            .unwrap();
        assert_eq!(catalog.revision, NATIVE_REVISION);
        assert_eq!(catalog.tools.len(), 1);
        assert_eq!(catalog.tools[0].name, "read_fixture");
        assert!(catalog.capabilities.get("resources").is_some());
        assert!(catalog.capabilities.get("prompts").is_some());

        let permit = pool.reserve(&fixture).await.unwrap();
        let result = pool
            .call_reserved(
                permit,
                &fixture,
                DownstreamCall {
                    workspace_root: None,
                    attachment: "fixture-client",
                    revision: NATIVE_REVISION,
                    tool: "read_fixture",
                    arguments: json!({}),
                },
                true,
                None,
            )
            .await
            .unwrap();
        assert_eq!(result["content"][0]["text"], "fixture-ok");
        let resources = pool
            .request_read(
                &fixture,
                DownstreamRead {
                    workspace_root: None,
                    attachment: "fixture-client",
                    revision: NATIVE_REVISION,
                    method: "resources/list",
                    params: json!({}),
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(resources["resources"][0]["uri"], "file:///fixture");
        let resource = pool
            .request_read(
                &fixture,
                DownstreamRead {
                    workspace_root: None,
                    attachment: "fixture-client",
                    revision: NATIVE_REVISION,
                    method: "resources/read",
                    params: json!({"uri":"file:///fixture"}),
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(resource["contents"][0]["text"], "fixture-resource");
        let prompts = pool
            .request_read(
                &fixture,
                DownstreamRead {
                    workspace_root: None,
                    attachment: "fixture-client",
                    revision: NATIVE_REVISION,
                    method: "prompts/list",
                    params: json!({}),
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(prompts["prompts"][0]["name"], "fixture_prompt");
        let prompt = pool
            .request_read(
                &fixture,
                DownstreamRead {
                    workspace_root: None,
                    attachment: "fixture-client",
                    revision: NATIVE_REVISION,
                    method: "prompts/get",
                    params: json!({"name":"fixture_prompt","arguments":{}}),
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(prompt["description"], "fixture-prompt");
        pool.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn resource_only_server_is_not_forced_through_tools_list() {
        let mut fixture = server();
        fixture.definition.command = Some("/bin/sh".to_owned());
        fixture.definition.args = vec![
            "-c".to_owned(),
            concat!(
                "while IFS= read -r line; do ",
                "case \"$line\" in ",
                "*server/discover*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2026-07-28\",\"capabilities\":{\"resources\":{}}}}' ;; ",
                "*tools/list*) exit 23 ;; ",
                "*resources/list*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"resources\":[]}}' ;; ",
                "esac; done"
            )
            .to_owned(),
        ];
        fixture.definition.protocol_versions = vec![NATIVE_REVISION.to_owned()];
        let pool = DownstreamPool::new(CredentialResolver::default(), 2, 4_096).unwrap();
        let catalog = pool
            .discover(&fixture, None, "resource-client", None)
            .await
            .unwrap();
        assert!(catalog.tools.is_empty());
        assert!(advertises_capability(&catalog.capabilities, "resources"));
        let result = pool
            .request_read(
                &fixture,
                DownstreamRead {
                    workspace_root: None,
                    attachment: "resource-client",
                    revision: &catalog.revision,
                    method: "resources/list",
                    params: json!({}),
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(result["resources"], json!([]));
        pool.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn read_retries_once_before_response_but_mutation_never_redispatches() {
        async fn exercise(retry: bool, partial_response: bool) -> (Result<Value>, u64) {
            let root =
                std::env::temp_dir().join(format!("tool-read-retry-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&root).unwrap();
            let counter = root.join("calls");
            let mut fixture = server();
            fixture.definition.command = Some("/bin/sh".to_owned());
            let first_response = if partial_response {
                "printf '%s' '{\"jsonrpc\"'; "
            } else {
                ""
            };
            fixture.definition.args = vec![
                "-c".to_owned(),
                format!(
                    concat!(
                        "counter='{}'; while IFS= read -r line; do ",
                        "case \"$line\" in ",
                        "*server/discover*) printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"protocolVersion\":\"2026-07-28\"}}}}' ;; ",
                        "*tools/list*) printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"tools\":[{{\"name\":\"read_fixture\",\"inputSchema\":{{\"type\":\"object\"}}}}]}}}}' ;; ",
                        "*tools/call*) n=0; [ ! -f \"$counter\" ] || n=$(cat \"$counter\"); n=$((n+1)); printf '%s' \"$n\" > \"$counter\"; ",
                        "if [ \"$n\" -eq 1 ]; then {}exit 0; fi; ",
                        "printf '%s\\n' '{{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{{\"content\":[{{\"type\":\"text\",\"text\":\"retried\"}}]}}}}' ;; ",
                        "esac; done"
                    ),
                    counter.display(),
                    first_response,
                ),
            ];
            fixture.definition.protocol_versions = vec![NATIVE_REVISION.to_owned()];
            fixture.definition.call_timeout_ms = 1_000;
            fixture.definition.spawn_timeout_ms = 1_000;
            let pool = DownstreamPool::new(CredentialResolver::default(), 2, 4_096).unwrap();
            let catalog = pool
                .discover(&fixture, None, "retry-client", None)
                .await
                .unwrap();
            let permit = pool.reserve(&fixture).await.unwrap();
            let result = pool
                .call_reserved(
                    permit,
                    &fixture,
                    DownstreamCall {
                        workspace_root: None,
                        attachment: "retry-client",
                        revision: &catalog.revision,
                        tool: "read_fixture",
                        arguments: json!({}),
                    },
                    retry,
                    None,
                )
                .await;
            let calls = std::fs::read_to_string(&counter)
                .unwrap()
                .parse::<u64>()
                .unwrap();
            pool.shutdown().await;
            let _ = std::fs::remove_dir_all(root);
            (result, calls)
        }

        let (read, read_calls) = exercise(true, false).await;
        assert_eq!(read.unwrap()["content"][0]["text"], "retried");
        assert_eq!(read_calls, 2, "read may redispatch exactly once");

        let (mutation, mutation_calls) = exercise(false, false).await;
        assert!(mutation.is_err());
        assert_eq!(
            mutation_calls, 1,
            "write/exec ambiguity must never redispatch"
        );

        let (partial, partial_calls) = exercise(true, true).await;
        assert!(partial.is_err());
        assert_eq!(
            partial_calls, 1,
            "a read must not redispatch after any response byte is observed"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn idle_reap_never_kills_a_peer_already_selected_by_a_caller() {
        let mut fixture = server();
        fixture.definition.command = Some("/bin/sh".to_owned());
        fixture.definition.args = vec![
            "-c".to_owned(),
            concat!(
                "while IFS= read -r line; do ",
                "case \"$line\" in ",
                "*server/discover*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2026-07-28\",\"capabilities\":{\"tools\":{}}}}' ;; ",
                "*tools/list*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[]}}' ;; ",
                "esac; done"
            )
            .to_owned(),
        ];
        fixture.definition.protocol_versions = vec![NATIVE_REVISION.to_owned()];
        fixture.definition.idle_reap_ms = 1;
        let pool = DownstreamPool::new(CredentialResolver::default(), 2, 4_096).unwrap();
        pool.discover(&fixture, None, "reap-client", None)
            .await
            .unwrap();
        let selected = pool
            .inner
            .peers
            .lock()
            .await
            .values()
            .next()
            .cloned()
            .unwrap();
        selected.lock().await.last_used =
            Instant::now().checked_sub(Duration::from_secs(1)).unwrap();

        pool.reap_idle().await;
        assert_eq!(pool.inner.peers.lock().await.len(), 1);
        assert_eq!(pool.metrics_snapshot().child_reaps, 0);

        drop(selected);
        pool.reap_idle().await;
        assert!(pool.inner.peers.lock().await.is_empty());
        assert_eq!(pool.metrics_snapshot().child_reaps, 1);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn repeated_crashes_open_the_visible_circuit_breaker() {
        let mut fixture = server();
        fixture.definition.command = Some("/bin/false".to_owned());
        fixture.definition.args.clear();
        fixture.definition.protocol_versions = vec![NATIVE_REVISION.to_owned()];
        let pool = DownstreamPool::new(CredentialResolver::default(), 4, 4_096).unwrap();
        for _ in 0..BREAKER_THRESHOLD {
            assert!(pool
                .discover(&fixture, None, "breaker-client", None)
                .await
                .is_err());
        }
        let starts = pool.metrics_snapshot().child_starts;
        let error = pool
            .discover(&fixture, None, "breaker-client", None)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("circuit breaker is open"));
        assert_eq!(pool.metrics_snapshot().child_starts, starts);
        let health = pool.health_snapshot();
        assert_eq!(health.len(), 1);
        assert!(health[0].breaker_remaining_ms > 0);
        pool.shutdown().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_stdio_peer_scrubs_reserved_authority_after_env_clear_and_secret_reinjection() {
        const SAFE_PLAIN_NAME: &str = "THROTTLE_TOOL_SAFE_PLAIN";
        const SAFE_PLAIN_VALUE: &str = "safe-plain-control";
        const SAFE_SECRET_NAME: &str = "THROTTLE_TOOL_SAFE_SECRET";
        const SAFE_SECRET_VALUE: &str = "safe-secret-control";

        let mut fixture = server();
        fixture.definition.command = Some("/bin/sh".to_owned());
        // Native discovery is capability-driven: advertise tools so this
        // custody detector reaches the production tools/list branch instead
        // of relying on the pre-capability fixture shape.
        fixture.definition.args = vec![
            "-c".to_owned(),
            concat!(
                "if [ \"${ANTHROPIC_API_KEY2+x}\" = x ] || [ \"${OPENAI_API_KEY+x}\" = x ]; then exit 91; fi; ",
                "[ \"${THROTTLE_TOOL_SAFE_PLAIN-}\" = 'safe-plain-control' ] || exit 92; ",
                "[ \"${THROTTLE_TOOL_SAFE_SECRET-}\" = 'safe-secret-control' ] || exit 93; ",
                "while IFS= read -r line; do ",
                "case \"$line\" in ",
                "*server/discover*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"protocolVersion\":\"2026-07-28\",\"capabilities\":{\"tools\":{}}}}' ;; ",
                "*tools/list*) printf '%s\\n' '{\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"read_fixture\",\"description\":\"Read the fixture\",\"inputSchema\":{\"type\":\"object\"}}]}}' ;; ",
                "esac; done"
            )
            .to_owned(),
        ];
        fixture
            .definition
            .env
            .insert(SAFE_PLAIN_NAME.to_owned(), SAFE_PLAIN_VALUE.to_owned());
        fixture.definition.secret_env = BTreeMap::from([
            (
                "ANTHROPIC_API_KEY2".to_owned(),
                CredentialRef::Environment("FIXTURE_ANTHROPIC_RESERVED".to_owned()),
            ),
            (
                "OPENAI_API_KEY".to_owned(),
                CredentialRef::Environment("FIXTURE_OPENAI_RESERVED".to_owned()),
            ),
            (
                SAFE_SECRET_NAME.to_owned(),
                CredentialRef::Environment("FIXTURE_SAFE_SECRET".to_owned()),
            ),
        ]);
        fixture.definition.protocol_versions = vec![NATIVE_REVISION.to_owned()];
        fixture.definition.call_timeout_ms = 1_000;
        fixture.definition.spawn_timeout_ms = 1_000;

        let credentials = CredentialResolver::new(Arc::new(FixtureCredentialProvider {
            values: BTreeMap::from([
                (
                    "FIXTURE_ANTHROPIC_RESERVED".to_owned(),
                    "reserved-anthropic-child-canary".to_owned(),
                ),
                (
                    "FIXTURE_OPENAI_RESERVED".to_owned(),
                    "reserved-openai-child-canary".to_owned(),
                ),
                (
                    "FIXTURE_SAFE_SECRET".to_owned(),
                    SAFE_SECRET_VALUE.to_owned(),
                ),
            ]),
        }));
        let pool = DownstreamPool::new(credentials, 1, 4_096).unwrap();
        let catalog = pool
            .discover(&fixture, None, "reserved-custody-fixture", None)
            .await
            .expect("production stdio peer must scrub only reserved provider authority");

        assert_eq!(catalog.revision, NATIVE_REVISION);
        assert_eq!(catalog.tools.len(), 1);
        assert_eq!(catalog.tools[0].name, "read_fixture");
        pool.shutdown().await;
    }

    #[test]
    fn peer_identity_respects_declared_isolation() {
        let shared = server();
        assert_eq!(
            peer_key(&shared, "/workspace", "codex", None),
            peer_key(&shared, "/workspace", "claude", None),
            "shared peers must not multiply by attachment"
        );

        let mut isolated = server();
        isolated.definition.isolation = Isolation::PerSession;
        assert_ne!(
            peer_key(&isolated, "/workspace", "codex", None),
            peer_key(&isolated, "/workspace", "claude", None),
            "per-session peers must include the attachment identity"
        );
        assert_eq!(
            http_session_key(&shared, Some(Path::new("/one")), "codex", None),
            http_session_key(&shared, Some(Path::new("/two")), "claude", None),
            "shared HTTP sessions must not multiply by attachment"
        );
        assert_ne!(
            http_session_key(&isolated, Some(Path::new("/workspace")), "codex", None),
            http_session_key(&isolated, Some(Path::new("/workspace")), "claude", None),
            "per-session HTTP state must include the attachment identity"
        );
        assert_ne!(
            http_session_key(&isolated, Some(Path::new("/one")), "codex", None),
            http_session_key(&isolated, Some(Path::new("/two")), "codex", None),
            "per-session HTTP state must include the workspace identity"
        );

        let team_a = team_grant(
            "550e8400-e29b-41d4-a716-446655440000",
            "11111111-2222-4333-8444-555555555555",
            "session-a",
        );
        let team_b = team_grant(
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "66666666-7777-4888-8999-aaaaaaaaaaaa",
            "session-b",
        );
        assert_ne!(
            peer_key(&shared, "/workspace", "worker", Some(&team_a)),
            peer_key(&shared, "/workspace", "worker", Some(&team_b)),
            "shared stdio peers must never cross team authority"
        );
        assert_ne!(
            http_session_key(
                &shared,
                Some(Path::new("/workspace")),
                "worker",
                Some(&team_a)
            ),
            http_session_key(
                &shared,
                Some(Path::new("/workspace")),
                "worker",
                Some(&team_b)
            ),
            "shared HTTP sessions must never cross team authority"
        );
        assert_ne!(
            authority_session_key(Some(&team_a)),
            authority_session_key(Some(&team_b)),
            "authority keys must retain the full canonical team UUID"
        );
    }

    #[test]
    fn streamable_http_sse_extracts_the_matching_json_rpc_response() {
        let bytes = concat!(
            ": keepalive\n\n",
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\"}\n\n",
            "event: message\n",
            "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n"
        );
        let response = decode_http_response(bytes.as_bytes(), true).unwrap();
        assert_eq!(response["result"]["ok"], true);
    }
}
