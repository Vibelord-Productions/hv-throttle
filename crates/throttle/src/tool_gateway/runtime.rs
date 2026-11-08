//! Registry-backed MCP discovery, disclosure and dispatch.

use anyhow::{bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use tokio::sync::Mutex;

use super::capture::{ActorStamp, CaptureLog, EventContext, WorkspaceStamp, DEFAULT_CAPTURE_QUEUE};
use super::credentials::CredentialResolver;
use super::protocol::{
    error, success, tool_error, tool_result, RequestEnvelope, ToolDescriptor, NATIVE_REVISION,
    SUPPORTED_REVISIONS,
};
use super::registry::{
    default_wire_name, policy_effect, team_wire_name, DisclosureMode, EffectClass,
    EffectiveRegistry, RegistryPaths, RegistrySnapshot, ResolvedServer,
};
use super::search::{search, SearchDocument};
use super::team::{TeamConcurrency, TeamGrant, TeamGrantVerifier};
use super::transport::{DownstreamCall, DownstreamPool, DownstreamRead, ServerCatalog};

const META_SEARCH: &str = "tools_search";
const META_DESCRIBE: &str = "tools_describe";
const META_INVOKE: &str = "tools_invoke";
const MAX_CATALOG_CACHE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CATALOG_CACHE_ENTRIES: usize = 256;
const MAX_EFFECTIVE_TOOL_COUNT: usize = 16_384;

#[derive(Clone)]
pub struct GatewayRuntime {
    inner: Arc<RuntimeInner>,
}

struct RuntimeInner {
    paths: RegistryPaths,
    snapshot: RegistrySnapshot,
    downstream: DownstreamPool,
    capture: CaptureLog,
    catalogs: Mutex<CatalogCache>,
    managed_tokens: throttle_base::ManagedLocalClientTokens,
    compatibility_hits: StdMutex<BTreeMap<String, u64>>,
    metrics: GatewayMetrics,
    capacity: Option<super::capacity::CapacityMcp>,
    credential: Option<super::credential::CredentialMcp>,
    /// The per-user integration lease source, when one is composed. Read ONLY
    /// through `cached()` on the dispatch path.
    integrations: Option<Arc<dyn super::integration::IntegrationLeaseSource>>,
    /// Built iff `integrations` is present.
    google: Option<super::google::GoogleMcp>,
    team_grants: Option<TeamGrantVerifier>,
    team_concurrency: TeamConcurrency,
    #[cfg(feature = "swarm")]
    config_path: PathBuf,
}

#[derive(Default)]
struct CatalogCache {
    entries: BTreeMap<String, ServerCatalog>,
    bytes: usize,
}

#[derive(Default)]
struct GatewayMetrics {
    searches: AtomicU64,
    describes: AtomicU64,
    meta_invokes: AtomicU64,
    advertised: AtomicU64,
    dispatched: AtomicU64,
}

#[derive(Clone)]
struct AdvertisedTool {
    descriptor: ToolDescriptor,
    wire_name: String,
    canonical: String,
    grant_name: Option<String>,
    effect: EffectClass,
    server_revision: String,
    server: Option<ResolvedServer>,
    downstream_name: String,
    always_advertise: bool,
    builtin: Option<BuiltinProvider>,
}

struct DispatchContext<'a> {
    workspace: Option<&'a str>,
    attachment: &'a str,
    client_revision: &'a str,
    disclosure: &'a str,
    team_grant: Option<&'a TeamGrant>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BuiltinProvider {
    Bridge,
    Governance,
    Capacity,
    Credential,
    Google,
}

#[derive(Clone, Debug, Serialize)]
pub struct GatewayStatus {
    pub enabled: bool,
    pub listen: String,
    pub operator_registry: PathBuf,
    pub capture_outbox: PathBuf,
    pub configured_servers: usize,
    pub bound_workspaces: usize,
    pub disclosure: DisclosureMode,
    pub team_authority: &'static str,
    pub compatibility_hits: BTreeMap<String, u64>,
    pub transport: super::transport::TransportMetricsSnapshot,
    pub server_health: Vec<super::transport::ServerHealthSnapshot>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PackageParityReport {
    pub workspace: Option<String>,
    pub attachment: String,
    pub packages: Vec<PackageParity>,
}

#[derive(Clone, Debug, Serialize)]
pub struct PackageParity {
    pub package: String,
    pub definition: String,
    pub downstream_revision: String,
    pub reviewed_tools: Vec<String>,
}

/// What a composition injects into the gateway beyond its registry.
///
/// A struct rather than more positional parameters because W2 made it two and
/// W3 will make it three: `load_with_capacity(paths, config, tokens, cap)`
/// grown to five positional `Option`s is exactly the signature where a caller
/// silently passes the wrong `None`.
#[derive(Default)]
pub struct GatewayComposition {
    /// The local reserved paid-API capacity authority, when enabled.
    pub reserved_capacity: Option<Arc<crate::reserved_capacity::ReservedCapacityService>>,
    /// The per-user integration lease source. `None` on the DEPLOYED
    /// production daemon, which is why the `google__*` family is absent there
    /// by design.
    pub integrations: Option<Arc<dyn super::integration::IntegrationLeaseSource>>,
}

impl GatewayRuntime {
    pub fn load(
        paths: RegistryPaths,
        config_path: PathBuf,
        managed_tokens: throttle_base::ManagedLocalClientTokens,
    ) -> Result<Option<Self>> {
        Self::load_with_composition(
            paths,
            config_path,
            managed_tokens,
            GatewayComposition::default(),
        )
    }

    /// Thin wrapper kept for the capacity-only callers.
    pub fn load_with_capacity(
        paths: RegistryPaths,
        config_path: PathBuf,
        managed_tokens: throttle_base::ManagedLocalClientTokens,
        reserved_capacity: Option<Arc<crate::reserved_capacity::ReservedCapacityService>>,
    ) -> Result<Option<Self>> {
        Self::load_with_composition(
            paths,
            config_path,
            managed_tokens,
            GatewayComposition {
                reserved_capacity,
                integrations: None,
            },
        )
    }

    pub fn load_with_composition(
        paths: RegistryPaths,
        config_path: PathBuf,
        managed_tokens: throttle_base::ManagedLocalClientTokens,
        composition: GatewayComposition,
    ) -> Result<Option<Self>> {
        let GatewayComposition {
            reserved_capacity,
            integrations,
        } = composition;
        #[cfg(not(feature = "swarm"))]
        let _ = &config_path;
        let Some(snapshot) = RegistrySnapshot::load(&paths)? else {
            return Ok(None);
        };
        if !snapshot.operator.gateway.enabled {
            return Ok(None);
        }
        let gateway = &snapshot.operator.gateway;
        let team_grants = match gateway.team_grant_public_key.as_deref() {
            Some(public_key) => Some(TeamGrantVerifier::with_revocations(
                URL_SAFE_NO_PAD
                    .decode(public_key.trim())
                    .context("team tool grant public key is not base64url")?,
                gateway.team_grant_revoked_grants.clone(),
                gateway.team_grant_revoked_machines.clone(),
            )?),
            None => None,
        };
        // An `oauth:` reference resolves from a cached integration lease ONLY
        // when a source exists. Without one the resolver keeps its historic
        // fail-closed default, so the deployed daemon's credential custody is
        // byte-identical to before this wave.
        let credential_resolver = match integrations.as_ref() {
            Some(source) => CredentialResolver::new(Arc::new(
                super::credentials::IntegrationCredentialProvider::new(Arc::clone(source)),
            )),
            None => CredentialResolver::default(),
        };
        let downstream = DownstreamPool::new(
            credential_resolver,
            gateway.global_child_cap,
            gateway.max_output_bytes,
        )?;
        let capture_path = paths
            .state
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join("tool-event-outbox.jsonl");
        let capture = CaptureLog::open(capture_path, DEFAULT_CAPTURE_QUEUE)?;
        // Wire the PRODUCTION `credential:lease` backend from the managed-local
        // bearer the daemon already holds — the sanctioned cupboard first cut
        // (`docs/authord/architecture/identity-and-credentials.md` §4). When no
        // source bearer is available the backend is `None`, so the family stays
        // unadvertised: the same fail-closed posture as before this wire. The
        // scoped BW-platform successor (O-A / L7) swaps in behind the same opaque
        // return with no change here.
        let credential =
            super::credential::CupboardLeaseBackend::from_managed_tokens(&managed_tokens)
                .map(|backend| super::credential::CredentialMcp::new(Arc::new(backend)));
        // The Google family exists only where a lease source does. On the
        // deployed daemon this stays `None` and `builtin_tools` therefore
        // advertises no `google__*` descriptor at all — absence by
        // construction, not a runtime refusal an operator has to read about.
        let google = integrations
            .as_ref()
            .map(|source| super::google::GoogleMcp::new(Arc::clone(source)));
        Ok(Some(Self {
            inner: Arc::new(RuntimeInner {
                paths,
                snapshot,
                downstream,
                capture,
                catalogs: Mutex::new(CatalogCache::default()),
                managed_tokens,
                compatibility_hits: StdMutex::new(BTreeMap::new()),
                metrics: GatewayMetrics::default(),
                capacity: reserved_capacity.map(super::capacity::CapacityMcp::new),
                // Installed above from the managed-local bearer when one is
                // available; `None` keeps the family fail-closed exactly as the
                // uninstalled keychain/OAuth custody providers do. Tests may
                // override this field with an injected backend.
                credential,
                integrations,
                google,
                team_grants,
                team_concurrency: TeamConcurrency::default(),
                #[cfg(feature = "swarm")]
                config_path,
            }),
        }))
    }

    pub fn listen(&self) -> &str {
        &self.inner.snapshot.operator.gateway.listen
    }

    pub fn token(&self) -> &str {
        self.inner.managed_tokens.tool_gateway()
    }

    pub fn max_request_bytes(&self) -> usize {
        self.inner.snapshot.operator.gateway.max_request_bytes
    }

    pub fn compatibility_workspace(&self, attachment: &str) -> Result<Option<String>> {
        self.inner
            .snapshot
            .operator
            .compatibility_views
            .iter()
            .find(|view| view.attachment == attachment)
            .map(|view| view.workspace.clone())
            .with_context(|| format!("unknown compatibility attachment '{attachment}'"))
    }

    pub fn status(&self) -> GatewayStatus {
        GatewayStatus {
            enabled: true,
            listen: self.listen().to_owned(),
            operator_registry: self.inner.paths.operator.clone(),
            capture_outbox: self.inner.capture.path().to_owned(),
            configured_servers: self.inner.snapshot.operator.servers.len(),
            bound_workspaces: self.inner.snapshot.state.workspaces.len(),
            disclosure: self.inner.snapshot.operator.gateway.disclosure,
            team_authority: "requires-signed-tool-gateway-grant",
            compatibility_hits: self
                .inner
                .compatibility_hits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            transport: self.inner.downstream.metrics_snapshot(),
            server_health: self.inner.downstream.health_snapshot(),
        }
    }

    pub fn prometheus_metrics(&self) -> String {
        let gateway = &self.inner.metrics;
        let transport = self.inner.downstream.metrics_snapshot();
        let mut output = format!(
            concat!(
                "# TYPE throttle_toolgw_disclosure_searches_total counter\n",
                "throttle_toolgw_disclosure_searches_total {}\n",
                "# TYPE throttle_toolgw_disclosure_describes_total counter\n",
                "throttle_toolgw_disclosure_describes_total {}\n",
                "# TYPE throttle_toolgw_disclosure_meta_invokes_total counter\n",
                "throttle_toolgw_disclosure_meta_invokes_total {}\n",
                "# TYPE throttle_toolgw_advertised_total counter\n",
                "throttle_toolgw_advertised_total {}\n",
                "# TYPE throttle_toolgw_dispatched_total counter\n",
                "throttle_toolgw_dispatched_total {}\n",
                "# TYPE throttle_toolgw_transport_failures_total counter\n",
                "throttle_toolgw_transport_failures_total {}\n",
                "# TYPE throttle_toolgw_read_retries_total counter\n",
                "throttle_toolgw_read_retries_total {}\n",
                "# TYPE throttle_toolgw_busy_refusals_total counter\n",
                "throttle_toolgw_busy_refusals_total {}\n",
                "# TYPE throttle_toolgw_breaker_refusals_total counter\n",
                "throttle_toolgw_breaker_refusals_total {}\n",
                "# TYPE throttle_toolgw_breaker_opens_total counter\n",
                "throttle_toolgw_breaker_opens_total {}\n",
                "# TYPE throttle_toolgw_child_starts_total counter\n",
                "throttle_toolgw_child_starts_total {}\n",
                "# TYPE throttle_toolgw_child_reaps_total counter\n",
                "throttle_toolgw_child_reaps_total {}\n"
            ),
            gateway.searches.load(Ordering::Relaxed),
            gateway.describes.load(Ordering::Relaxed),
            gateway.meta_invokes.load(Ordering::Relaxed),
            gateway.advertised.load(Ordering::Relaxed),
            gateway.dispatched.load(Ordering::Relaxed),
            transport.failures,
            transport.read_retries,
            transport.busy_refusals,
            transport.breaker_refusals,
            transport.breaker_opens,
            transport.child_starts,
            transport.child_reaps,
        );
        for (attachment, hits) in self
            .inner
            .compatibility_hits
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            output.push_str(&format!(
                "throttle_toolgw_compatibility_view_hits_total{{attachment=\"{attachment}\"}} {hits}\n"
            ));
        }
        output
    }

    pub async fn handle(
        &self,
        request: RequestEnvelope,
        workspace: Option<&str>,
        attachment: &str,
        client_revision: &str,
    ) -> Option<Value> {
        self.handle_authorized(request, workspace, attachment, client_revision, None)
            .await
    }

    pub async fn handle_team(
        &self,
        request: RequestEnvelope,
        workspace: &str,
        attachment: &str,
        client_revision: &str,
        grant_token: &str,
    ) -> Option<Value> {
        let id = request.id.clone();
        let grant = match self.verify_team_workspace(grant_token, workspace) {
            Ok(grant) => grant,
            Err(error) => {
                return id.map(|id| {
                    super::protocol::error(
                        id,
                        -32043,
                        "team tool grant refused",
                        Some(json!({"reason":error.to_string()})),
                    )
                })
            }
        };
        request.id.as_ref()?;
        self.handle_authorized(
            request,
            Some(workspace),
            attachment,
            client_revision,
            Some(&grant),
        )
        .await
    }

    fn verify_team_workspace(&self, token: &str, workspace: &str) -> Result<TeamGrant> {
        let verifier = self
            .inner
            .team_grants
            .as_ref()
            .context("team tool authority is not configured")?;
        // Verify the signed claims before consulting even the workspace alias
        // table. The path segment is never an authority assertion.
        let grant = verifier.verify_claims(token)?;
        if grant.workspace_alias() != workspace {
            bail!("team tool grant workspace alias does not match the request route");
        }
        let binding = self
            .inner
            .snapshot
            .state
            .workspace(workspace)
            .with_context(|| format!("unknown workspace alias '{workspace}'"))?;
        if binding.workspace_key != grant.workspace_key_sha256() || !binding.still_matches()? {
            bail!("team tool grant workspace binding is stale or mismatched");
        }
        // Consume the nonce only after the signed route and exact workspace
        // identity have both matched. A request sent to the wrong route must
        // not burn otherwise-valid authority.
        verifier.admit(&grant)?;
        Ok(grant)
    }

    async fn handle_authorized(
        &self,
        request: RequestEnvelope,
        workspace: Option<&str>,
        attachment: &str,
        client_revision: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Option<Value> {
        let id = request.id.clone()?;
        let Some(client_revision) = negotiated_client_revision(client_revision) else {
            return Some(error(
                id,
                -32602,
                "unsupported MCP protocol revision",
                Some(json!({"supported":SUPPORTED_REVISIONS})),
            ));
        };
        // Hold one fail-fast team/actor permit across every operation that can
        // resolve, discover, spawn, lease credentials, or contact downstream.
        // Local requests do not participate in the broker-issued team bounds.
        let _team_permit = team_grant
            .map(|grant| self.inner.team_concurrency.try_acquire(grant))
            .transpose();
        let _team_permit = match _team_permit {
            Ok(permit) => permit,
            Err(error) => {
                return Some(super::protocol::error(
                    id,
                    -32044,
                    "team tool concurrency refused",
                    Some(json!({"reason":error.to_string()})),
                ))
            }
        };
        let response = match request.method.as_str() {
            "initialize" => Ok(success(
                id.clone(),
                json!({
                    "protocolVersion": client_revision,
                    "capabilities":{
                        "tools":{"listChanged":false},
                        "resources":{"subscribe":false,"listChanged":false},
                        "prompts":{"listChanged":false}
                    },
                    "serverInfo":{"name":"throttle","version":env!("CARGO_PKG_VERSION")},
                    "instructions":"Use Throttle tools only within the active workspace and authority. Search before invoking when meta tools are advertised."
                }),
            )),
            "server/discover" => Ok(success(
                id.clone(),
                json!({
                    "protocolVersion":NATIVE_REVISION,
                    "capabilities":{
                        "tools":{},
                        "resources":{"subscribe":false,"listChanged":false},
                        "prompts":{"listChanged":false},
                        "sampling":false
                    },
                    "serverInfo":{"name":"throttle","version":env!("CARGO_PKG_VERSION")},
                    "resultType":"complete"
                }),
            )),
            "ping" => Ok(success(id.clone(), json!({"resultType":"complete"}))),
            "tools/list" => self
                .list_result(workspace, attachment, team_grant)
                .await
                .map(|result| success(id.clone(), result)),
            "resources/list" => self
                .list_resources(&request.params, workspace, attachment, team_grant)
                .await
                .map(|result| success(id.clone(), result)),
            "resources/read" => self
                .read_resource(&request.params, workspace, attachment, team_grant)
                .await
                .map(|result| success(id.clone(), result)),
            "prompts/list" => self
                .list_prompts(&request.params, workspace, attachment, team_grant)
                .await
                .map(|result| success(id.clone(), result)),
            "prompts/get" => self
                .get_prompt(&request.params, workspace, attachment, team_grant)
                .await
                .map(|result| success(id.clone(), result)),
            "tools/call" => {
                let name = request
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .context("tools/call requires params.name");
                let arguments = request
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match name {
                    Ok(name) => self
                        .call(
                            name,
                            arguments,
                            workspace,
                            attachment,
                            client_revision,
                            team_grant,
                        )
                        .await
                        .map(|value| tool_result(id.clone(), value)),
                    Err(error) => Err(error),
                }
            }
            method if method.starts_with("sampling/") => {
                return Some(unsupported_pair_error(
                    id,
                    method,
                    client_revision,
                    "refused-by-policy",
                ));
            }
            method
                if matches!(
                    method,
                    "resources/subscribe"
                        | "resources/unsubscribe"
                        | "resources/templates/list"
                        | "completion/complete"
                ) =>
            {
                return Some(unsupported_pair_error(
                    id,
                    method,
                    client_revision,
                    "not-negotiated",
                ));
            }
            _ => return Some(error(id, -32601, "method not found", None)),
        };
        let response = match response {
            Ok(value) => value,
            Err(error) if request.method == "tools/call" => {
                // A typed integration refusal crosses the wire as its full
                // JSON document, never the bare code its `Display` renders:
                // the agent acts on its fields (`max_bytes`,
                // `retry_after_secs`, `by`, `connect_url`, ...).
                let text = error
                    .chain()
                    .find_map(|cause| {
                        cause.downcast_ref::<super::integration::IntegrationRefusal>()
                    })
                    .map_or_else(
                        || format!("{error:#}"),
                        super::integration::IntegrationRefusal::wire_text,
                    );
                tool_error(id.clone(), text)
            }
            Err(error) => super::protocol::error(
                id.clone(),
                -32000,
                error.to_string(),
                Some(json!({"method":request.method})),
            ),
        };
        if serde_json::to_vec(&response)
            .is_ok_and(|bytes| bytes.len() > self.inner.snapshot.operator.gateway.max_output_bytes)
        {
            return Some(error(
                id,
                -32001,
                "tool-gateway response exceeds the configured output bound",
                None,
            ));
        }
        Some(response)
    }

    pub async fn list_effective(&self, workspace: Option<&str>, attachment: &str) -> Result<Value> {
        self.list_result(workspace, attachment, None).await
    }

    pub fn resolve_registry(&self, workspace: Option<&str>) -> Result<EffectiveRegistry> {
        self.inner
            .snapshot
            .resolve(&self.inner.paths, workspace, "default")
    }

    /// Prove that every requested package is active in this exact workspace
    /// view and that downstream discovery returns every selected descriptor at
    /// its reviewed schema and description digests. This performs discovery
    /// only; it never invokes a downstream tool.
    pub async fn prove_package_parity(
        &self,
        workspace: Option<&str>,
        attachment: &str,
        packages: &BTreeSet<String>,
    ) -> Result<PackageParityReport> {
        if packages.is_empty() {
            bail!("package parity requires at least one package");
        }
        let effective = self.resolve_registry(workspace)?;
        let workspace_root = self.workspace_root(workspace);
        let mut reports = Vec::with_capacity(packages.len());
        for package in packages {
            let matches = effective
                .servers
                .iter()
                .filter(|server| server.definition.catalog_package.as_deref() == Some(package))
                .collect::<Vec<_>>();
            let [server] = matches.as_slice() else {
                bail!(
                    "catalog package '{package}' must resolve exactly once in the selected workspace; resolved {} definitions",
                    matches.len()
                );
            };
            let catalog = self
                .catalog_for(server, workspace_root, workspace, attachment, None)
                .await
                .with_context(|| format!("discover package '{package}' for adoption parity"))?;
            let mut reviewed_tools = Vec::new();
            for reviewed in &server.definition.reviewed_tools {
                let descriptor = catalog
                    .tools
                    .iter()
                    .find(|descriptor| descriptor.name == reviewed.name)
                    .with_context(|| {
                        format!(
                            "package '{package}' no longer advertises reviewed tool '{}'",
                            reviewed.name
                        )
                    })?;
                if !reviewed.matches_descriptor(descriptor)? {
                    bail!(
                        "package '{package}' tool '{}' failed reviewed schema/description parity",
                        reviewed.name
                    );
                }
                reviewed_tools.push(reviewed.name.clone());
            }
            reviewed_tools.sort();
            if reviewed_tools.is_empty() {
                bail!("package '{package}' has no reviewed callable tools");
            }
            reports.push(PackageParity {
                package: package.clone(),
                definition: server.definition.id.clone(),
                downstream_revision: catalog.revision,
                reviewed_tools,
            });
        }
        reports.sort_by(|a, b| a.package.cmp(&b.package));
        Ok(PackageParityReport {
            workspace: workspace.map(ToOwned::to_owned),
            attachment: attachment.to_owned(),
            packages: reports,
        })
    }

    pub async fn shutdown(&self) {
        self.inner.downstream.shutdown().await;
        self.inner.capture.shutdown().await;
    }

    async fn list_result(
        &self,
        workspace: Option<&str>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        let full = self.full_view(workspace, attachment, team_grant).await?;
        let mode = disclosure_mode(
            self.inner.snapshot.operator.gateway.disclosure,
            self.inner
                .snapshot
                .operator
                .gateway
                .disclosure_threshold_tools,
            full.len(),
        );
        // Meta tools are native aggregation/invocation authority. Team grants
        // expose only exact external package tools named in the grant, so a
        // disclosure setting cannot reintroduce ungranted builtins.
        let advertised = if team_grant.is_some() {
            full
        } else {
            match mode {
                DisclosureMode::Full => full,
                DisclosureMode::Meta | DisclosureMode::Auto => meta_tools(),
                DisclosureMode::Hybrid => {
                    let mut tools = meta_tools();
                    tools.extend(full.into_iter().filter(|tool| tool.always_advertise));
                    tools
                }
            }
        };
        let mut tools = advertised
            .iter()
            .map(AdvertisedTool::wire_definition)
            .collect::<Vec<_>>();
        self.inner.metrics.advertised.fetch_add(
            u64::try_from(tools.len()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
        tools.sort_by(|a, b| {
            a.get("name")
                .and_then(Value::as_str)
                .cmp(&b.get("name").and_then(Value::as_str))
        });
        let mut result = json!({
            "tools":tools,
            "resultType":"complete",
            "ttlMs":30_000,
            "cacheScope":if workspace.is_some() { "private" } else { "installation" },
            "_meta":{"disclosure":format!("{mode:?}").to_ascii_lowercase()}
        });
        if workspace.is_some() {
            result["_meta"]["shared"] = Value::Bool(false);
        }
        if serde_json::to_vec(&result)?.len()
            > self.inner.snapshot.operator.gateway.max_output_bytes
        {
            bail!("effective tools/list response exceeds the configured output bound");
        }
        Ok(result)
    }

    async fn list_resources(
        &self,
        params: &Value,
        workspace: Option<&str>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        if team_grant.is_some() {
            bail!("team grants do not authorize MCP resources");
        }
        reject_aggregate_cursor(params, "resources/list")?;
        let effective = self.resolve_registry(workspace)?;
        let workspace_root = self.workspace_root(workspace);
        let compatibility = self.compatibility_view(attachment);
        let mut resources = Vec::new();
        for server in &effective.servers {
            if !compatibility_allows_server(compatibility, &server.wire_alias) {
                continue;
            }
            let catalog = self
                .catalog_for(server, workspace_root, workspace, attachment, None)
                .await?;
            if !catalog_has_capability(&catalog, "resources") {
                continue;
            }
            let result = self
                .inner
                .downstream
                .request_read(
                    server,
                    DownstreamRead {
                        workspace_root,
                        attachment,
                        revision: &catalog.revision,
                        method: "resources/list",
                        params: json!({}),
                    },
                    None,
                )
                .await
                .with_context(|| format!("list resources from '{}'", server.wire_alias))?;
            let listed = result
                .get("resources")
                .and_then(Value::as_array)
                .context("downstream resources/list result has no resources array")?;
            for resource in listed {
                let mut resource = resource
                    .as_object()
                    .cloned()
                    .context("downstream resource definition is not an object")?;
                let uri = resource
                    .get("uri")
                    .and_then(Value::as_str)
                    .context("downstream resource definition has no uri")?;
                if uri.len() > 8 * 1024 || uri.chars().any(char::is_control) {
                    bail!("downstream resource uri is empty, oversized, or invalid");
                }
                resource.insert(
                    "uri".to_owned(),
                    Value::String(gateway_resource_uri(&server.wire_alias, uri)?),
                );
                if let Some(name) = resource.get("name").and_then(Value::as_str) {
                    resource.insert(
                        "name".to_owned(),
                        Value::String(namespaced_display_name(&server.wire_alias, name)?),
                    );
                }
                let meta = resource
                    .entry("_meta".to_owned())
                    .or_insert_with(|| json!({}));
                let meta = meta
                    .as_object_mut()
                    .context("downstream resource _meta is not an object")?;
                meta.insert(
                    "throttleServer".to_owned(),
                    Value::String(server.wire_alias.clone()),
                );
                resources.push(Value::Object(resource));
                if resources.len() > MAX_EFFECTIVE_TOOL_COUNT {
                    bail!("effective resource view exceeds the aggregate item bound");
                }
            }
        }
        resources.sort_by(|a, b| {
            a.get("uri")
                .and_then(Value::as_str)
                .cmp(&b.get("uri").and_then(Value::as_str))
        });
        bounded_aggregate_result(
            &self.inner.snapshot.operator.gateway,
            workspace,
            "resources",
            resources,
        )
    }

    async fn read_resource(
        &self,
        params: &Value,
        workspace: Option<&str>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        if team_grant.is_some() {
            bail!("team grants do not authorize MCP resources");
        }
        let uri = params
            .get("uri")
            .and_then(Value::as_str)
            .context("resources/read requires params.uri")?;
        let (server_alias, upstream_uri) = parse_gateway_resource_uri(uri)?;
        let effective = self.resolve_registry(workspace)?;
        let compatibility = self.compatibility_view(attachment);
        if !compatibility_allows_server(compatibility, &server_alias) {
            bail!("resource server '{server_alias}' is unavailable in this compatibility view");
        }
        let server = effective
            .servers
            .iter()
            .find(|server| server.wire_alias == server_alias)
            .with_context(|| {
                format!("resource server '{server_alias}' is unavailable in this view")
            })?;
        let workspace_root = self.workspace_root(workspace);
        let catalog = self
            .catalog_for(server, workspace_root, workspace, attachment, None)
            .await?;
        if !catalog_has_capability(&catalog, "resources") {
            bail!("tool server '{server_alias}' does not advertise resources");
        }
        let mut result = self
            .inner
            .downstream
            .request_read(
                server,
                DownstreamRead {
                    workspace_root,
                    attachment,
                    revision: &catalog.revision,
                    method: "resources/read",
                    params: json!({"uri":upstream_uri}),
                },
                None,
            )
            .await?;
        if let Some(contents) = result.get_mut("contents").and_then(Value::as_array_mut) {
            for content in contents {
                if let Some(object) = content.as_object_mut() {
                    if let Some(uri) = object.get("uri").and_then(Value::as_str) {
                        object.insert(
                            "uri".to_owned(),
                            Value::String(gateway_resource_uri(&server_alias, uri)?),
                        );
                    }
                }
            }
        }
        ensure_bounded_value(
            &self.inner.snapshot.operator.gateway,
            "resources/read",
            result,
        )
    }

    async fn list_prompts(
        &self,
        params: &Value,
        workspace: Option<&str>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        if team_grant.is_some() {
            bail!("team grants do not authorize MCP prompts");
        }
        reject_aggregate_cursor(params, "prompts/list")?;
        let effective = self.resolve_registry(workspace)?;
        let workspace_root = self.workspace_root(workspace);
        let compatibility = self.compatibility_view(attachment);
        let mut prompts = Vec::new();
        for server in &effective.servers {
            if !compatibility_allows_server(compatibility, &server.wire_alias) {
                continue;
            }
            let catalog = self
                .catalog_for(server, workspace_root, workspace, attachment, None)
                .await?;
            if !catalog_has_capability(&catalog, "prompts") {
                continue;
            }
            let result = self
                .inner
                .downstream
                .request_read(
                    server,
                    DownstreamRead {
                        workspace_root,
                        attachment,
                        revision: &catalog.revision,
                        method: "prompts/list",
                        params: json!({}),
                    },
                    None,
                )
                .await
                .with_context(|| format!("list prompts from '{}'", server.wire_alias))?;
            let listed = result
                .get("prompts")
                .and_then(Value::as_array)
                .context("downstream prompts/list result has no prompts array")?;
            for prompt in listed {
                let mut prompt = prompt
                    .as_object()
                    .cloned()
                    .context("downstream prompt definition is not an object")?;
                let name = prompt
                    .get("name")
                    .and_then(Value::as_str)
                    .context("downstream prompt definition has no name")?;
                prompt.insert(
                    "name".to_owned(),
                    Value::String(gateway_prompt_name(&server.wire_alias, name)?),
                );
                prompts.push(Value::Object(prompt));
                if prompts.len() > MAX_EFFECTIVE_TOOL_COUNT {
                    bail!("effective prompt view exceeds the aggregate item bound");
                }
            }
        }
        prompts.sort_by(|a, b| {
            a.get("name")
                .and_then(Value::as_str)
                .cmp(&b.get("name").and_then(Value::as_str))
        });
        bounded_aggregate_result(
            &self.inner.snapshot.operator.gateway,
            workspace,
            "prompts",
            prompts,
        )
    }

    async fn get_prompt(
        &self,
        params: &Value,
        workspace: Option<&str>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        if team_grant.is_some() {
            bail!("team grants do not authorize MCP prompts");
        }
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .context("prompts/get requires params.name")?;
        let (server_alias, upstream_name) = parse_gateway_prompt_name(name)?;
        let effective = self.resolve_registry(workspace)?;
        let compatibility = self.compatibility_view(attachment);
        if !compatibility_allows_server(compatibility, &server_alias) {
            bail!("prompt server '{server_alias}' is unavailable in this compatibility view");
        }
        let server = effective
            .servers
            .iter()
            .find(|server| server.wire_alias == server_alias)
            .with_context(|| {
                format!("prompt server '{server_alias}' is unavailable in this view")
            })?;
        let workspace_root = self.workspace_root(workspace);
        let catalog = self
            .catalog_for(server, workspace_root, workspace, attachment, None)
            .await?;
        if !catalog_has_capability(&catalog, "prompts") {
            bail!("tool server '{server_alias}' does not advertise prompts");
        }
        self.inner
            .downstream
            .request_read(
                server,
                DownstreamRead {
                    workspace_root,
                    attachment,
                    revision: &catalog.revision,
                    method: "prompts/get",
                    params: json!({
                        "name":upstream_name,
                        "arguments":params.get("arguments").cloned().unwrap_or_else(|| json!({}))
                    }),
                },
                None,
            )
            .await
    }

    async fn call(
        &self,
        wire_name: &str,
        arguments: Value,
        workspace: Option<&str>,
        attachment: &str,
        client_revision: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Value> {
        let full = self.full_view(workspace, attachment, team_grant).await?;
        if wire_name == META_SEARCH {
            self.inner.metrics.searches.fetch_add(1, Ordering::Relaxed);
            let query = arguments
                .get("query")
                .and_then(Value::as_str)
                .context("tools_search requires query")?;
            let limit = arguments.get("limit").and_then(Value::as_u64).unwrap_or(10);
            let documents = full
                .iter()
                .map(|tool| SearchDocument {
                    canonical: tool.canonical.clone(),
                    wire_name: tool.wire_name.clone(),
                    description: tool.descriptor.description.clone().unwrap_or_default(),
                })
                .collect::<Vec<_>>();
            return Ok(serde_json::to_value(search(
                query,
                &documents,
                usize::try_from(limit).unwrap_or(100).min(100),
            ))?);
        }
        if wire_name == META_DESCRIBE {
            self.inner.metrics.describes.fetch_add(1, Ordering::Relaxed);
            let names = arguments
                .get("canonical")
                .and_then(Value::as_array)
                .context("tools_describe requires canonical array")?;
            if names.len() > 100 {
                bail!("tools_describe accepts at most 100 canonical names");
            }
            let requested = names
                .iter()
                .map(|value| value.as_str().context("canonical name must be a string"))
                .collect::<Result<BTreeSet<_>>>()?;
            let descriptions = full
                .iter()
                .filter(|tool| requested.contains(tool.canonical.as_str()))
                .map(|tool| tool.describe())
                .collect::<Vec<_>>();
            if descriptions.len() != requested.len() {
                bail!("one or more canonical tool names are unavailable in this view");
            }
            return Ok(json!({"tools":descriptions}));
        }
        let (resolved_name, resolved_arguments, disclosure) = if wire_name == META_INVOKE {
            self.inner
                .metrics
                .meta_invokes
                .fetch_add(1, Ordering::Relaxed);
            let canonical = arguments
                .get("canonical")
                .and_then(Value::as_str)
                .context("tools_invoke requires canonical")?;
            let arguments = arguments.get("args").cloned().unwrap_or_else(|| json!({}));
            (canonical, arguments, "meta")
        } else {
            (wire_name, arguments, "full")
        };
        let tool = full
            .iter()
            .find(|tool| {
                if disclosure == "meta" {
                    tool.canonical == resolved_name
                } else {
                    tool.wire_name == resolved_name
                }
            })
            .cloned()
            .with_context(|| format!("unknown or unavailable tool '{resolved_name}'"))?;
        self.dispatch(
            &tool,
            resolved_arguments,
            DispatchContext {
                workspace,
                attachment,
                client_revision,
                disclosure,
                team_grant,
            },
        )
        .await
    }

    async fn dispatch(
        &self,
        tool: &AdvertisedTool,
        arguments: Value,
        context: DispatchContext<'_>,
    ) -> Result<Value> {
        let DispatchContext {
            workspace,
            attachment,
            client_revision,
            disclosure,
            team_grant,
        } = context;
        if let Some(grant) = team_grant {
            if tool.builtin.is_some()
                || tool
                    .grant_name
                    .as_deref()
                    .is_none_or(|name| !grant.allows_tool(name))
            {
                bail!("team grant does not authorize this exact external tool");
            }
        }
        self.authorize_builtin(tool, workspace)?;
        self.inner
            .metrics
            .dispatched
            .fetch_add(1, Ordering::Relaxed);
        let workspace_stamp = workspace
            .map(|alias| {
                let binding = self
                    .inner
                    .snapshot
                    .state
                    .workspace(alias)
                    .with_context(|| format!("unknown workspace alias '{alias}'"))?;
                Ok::<WorkspaceStamp, anyhow::Error>(WorkspaceStamp {
                    alias: alias.to_owned(),
                    key_sha256: binding.workspace_key.clone(),
                })
            })
            .transpose()?;
        let context = EventContext {
            canonical: tool.canonical.clone(),
            wire_name: tool.wire_name.clone(),
            effect: tool.effect,
            authority: team_grant
                .map(|grant| grant.team_id().to_owned())
                .unwrap_or_else(|| "default".to_owned()),
            actor: team_grant.map(|grant| ActorStamp {
                kind: format!("{:?}", grant.actor().kind).to_ascii_lowercase(),
                id: grant.actor().id().to_owned(),
            }),
            session_id: team_grant.map(|grant| grant.session_id().to_owned()),
            grant_id: team_grant.map(|grant| grant.grant_id().to_owned()),
            attachment: attachment.to_owned(),
            client_revision: client_revision.to_owned(),
            server_revision: tool.server_revision.clone(),
            disclosure: disclosure.to_owned(),
            definition_sha256: tool
                .server
                .as_ref()
                .map(|server| server.definition_digest.clone()),
            schema_sha256: Some(tool.descriptor.schema_digest()?),
            workspace_request_sha256: tool
                .server
                .as_ref()
                .and_then(|server| server.workspace_digest.clone()),
            workspace: workspace_stamp,
        };
        let mut context = context;
        // ── The integration lease gate ──────────────────────────────────────
        //
        // It sits HERE, above `record_call`, for the same reason the
        // downstream permit does: admission precedes write-ahead capture, so a
        // refused call never manufactures a capture event for work that was
        // never dispatchable.
        //
        // It reads `cached()` ONLY. A cold, warming or refused lease is a
        // typed retryable refusal plus a `want()`; it is never a wait on the
        // platform, which is the off-path doctrine in the one place that could
        // break it. `google__status` is exempt — it is the tool that EXPLAINS
        // a refusal, so gating it would leave a stuck agent with no way to
        // learn why it is stuck.
        let integration_lease = if tool.builtin == Some(BuiltinProvider::Google)
            && tool.downstream_name != "google__status"
        {
            let source = self
                .inner
                .integrations
                .as_ref()
                .context("integration lease source is unavailable")?;
            let state = source.cached("google");
            match state.usable().cloned() {
                Some(lease) => {
                    // ── The per-tool CLAIM gate (W3 Drive, W4 Gmail and
                    //    Calendar) ─────────────────────────────────────
                    //
                    // A usable lease is not permission for every tool: the
                    // platform intersected the human's consent with the org
                    // and team ceilings into `claims`, and the edge refuses
                    // against them (it never widens them). Still above
                    // `record_call`, so a claim refusal manufactures no
                    // capture event. A false READ (or draft) claim is
                    // rendered as that product not being connected for the
                    // agent — the human's action is the same: connect or
                    // enable it at `connect_url`; a false WRITE claim is the
                    // human's (or an admin's) write toggle.
                    //
                    // `by` for a Gmail-send or Calendar-write refusal is
                    // `write_disabled_by(None)` = `"unknown"`: the lease
                    // wire carries provenance for the DRIVE toggle only
                    // (`drive_write_disabled_by`). Rendering `unknown` is
                    // honest; rendering a guessed `user` would send the
                    // human to flip a toggle an admin's ceiling overrides
                    // (`DEF-1171` — driver: a platform lane adding
                    // `gmail.send_disabled_by` / `calendar.write_disabled_by`).
                    if let Some(claim) =
                        super::google::GoogleMcp::required_claim(&tool.downstream_name)
                    {
                        let claims = &lease.claims;
                        let connect_url = || source.status("google").connect_url;
                        let product = claim.product();
                        let connected = claims.products.contains(product);
                        let not_connected = || {
                            Some(super::integration::IntegrationRefusal::IntegrationProductNotConnected {
                                connect_url: connect_url(),
                                products_required: vec![product.to_owned()],
                            })
                        };
                        let write_disabled = |provenance: Option<&str>| {
                            Some(
                                super::integration::IntegrationRefusal::IntegrationWriteDisabled {
                                    by: super::integration::write_disabled_by(provenance),
                                    connect_url: connect_url(),
                                },
                            )
                        };
                        let refusal = if !connected {
                            not_connected()
                        } else {
                            match claim {
                                super::google::GoogleClaim::DriveRead if !claims.drive_read => {
                                    not_connected()
                                }
                                super::google::GoogleClaim::DriveWrite if !claims.drive_write => {
                                    write_disabled(claims.drive_write_disabled_by.as_deref())
                                }
                                super::google::GoogleClaim::GmailRead if !claims.gmail_read => {
                                    not_connected()
                                }
                                // Drafting is a READ-shaped consent from the
                                // human's point of view — nothing leaves the
                                // mailbox — so a missing draft claim reads as
                                // "Gmail is not enabled for this agent".
                                super::google::GoogleClaim::GmailDraft if !claims.gmail_draft => {
                                    not_connected()
                                }
                                super::google::GoogleClaim::GmailSend if !claims.gmail_send => {
                                    write_disabled(None)
                                }
                                super::google::GoogleClaim::CalendarRead
                                    if !claims.calendar_read =>
                                {
                                    not_connected()
                                }
                                super::google::GoogleClaim::CalendarWrite
                                    if !claims.calendar_write =>
                                {
                                    write_disabled(None)
                                }
                                _ => None,
                            }
                        };
                        if let Some(refusal) = refusal {
                            return Err(refusal.into());
                        }
                    }
                    // Attribute the call to the HUMAN whose consent minted the
                    // lease, and to that exact lease, so the capture ledger can
                    // answer "whose Google authority did this spend".
                    context.actor = Some(ActorStamp {
                        kind: "human".to_owned(),
                        id: lease.user_id.clone(),
                    });
                    context.grant_id = Some(lease.lease_id.clone());
                    Some(lease)
                }
                None => {
                    source.want("google");
                    return Err(
                        super::integration::IntegrationRefusal::IntegrationLeaseRefused {
                            retryable: true,
                            state: state.label().to_owned(),
                        }
                        .into(),
                    );
                }
            }
        } else {
            None
        };
        // Admission precedes write-ahead capture so a busy refusal never
        // manufactures a call event for work that was not dispatchable.
        let downstream_permit = match &tool.server {
            Some(server) => Some(self.inner.downstream.reserve(server).await?),
            None => None,
        };
        // A builtin family takes no downstream permit, so the Google family
        // carries its own bound (`google::GOOGLE_DISPATCH_PERMITS`), admitted
        // here for the same reason and held until the dispatch returns. Only
        // a call that passed the lease gate needs one; `google__status`
        // allocates nothing and must never refuse.
        let _google_permit = match &integration_lease {
            Some(_) => Some(
                self.inner
                    .google
                    .as_ref()
                    .context("google integration family is unavailable")?
                    .admit()?,
            ),
            None => None,
        };
        let event_id = self.inner.capture.record_call(&context, &arguments).await?;
        let workspace_root = workspace.and_then(|alias| {
            self.inner
                .snapshot
                .state
                .workspace(alias)
                .map(|binding| binding.canonical_root.as_path())
        });
        let dispatched = match &tool.server {
            Some(server) => {
                self.inner
                    .downstream
                    .call_reserved(
                        downstream_permit.context("downstream permit vanished")?,
                        server,
                        DownstreamCall {
                            workspace_root,
                            attachment,
                            revision: &tool.server_revision,
                            tool: &tool.downstream_name,
                            arguments,
                        },
                        tool.effect == EffectClass::Read,
                        team_grant,
                    )
                    .await
            }
            None => {
                self.dispatch_builtin(
                    tool.builtin,
                    &tool.downstream_name,
                    arguments,
                    workspace,
                    attachment,
                    integration_lease.as_deref(),
                )
                .await
            }
        };
        match dispatched {
            Ok(result) => {
                self.inner
                    .capture
                    .record_result(event_id, &context, Some(&result), "complete")
                    .await?;
                Ok(result)
            }
            Err(error) => {
                let outcome = if tool.effect == EffectClass::Read {
                    "failed"
                } else {
                    "unknown_outcome"
                };
                self.inner
                    .capture
                    .record_result(event_id, &context, None, outcome)
                    .await?;
                Err(error)
            }
        }
    }

    async fn dispatch_builtin(
        &self,
        provider: Option<BuiltinProvider>,
        name: &str,
        arguments: Value,
        workspace: Option<&str>,
        attachment: &str,
        lease: Option<&super::integration::IntegrationLease>,
    ) -> Result<Value> {
        match provider {
            Some(BuiltinProvider::Governance) => {
                let workspace = workspace.context("governance tools require a bound workspace")?;
                let root = self
                    .workspace_root(Some(workspace))
                    .context("governance workspace binding disappeared")?;
                super::governance::GovernanceService::new(
                    root.to_path_buf(),
                    "default",
                    attachment,
                )?
                .dispatch(name, arguments)
            }
            Some(BuiltinProvider::Capacity) => self
                .inner
                .capacity
                .as_ref()
                .context("Reserved-capacity service is unavailable")?
                .dispatch(name, arguments),
            Some(BuiltinProvider::Credential) => {
                let workspace = workspace.context("credential tools require a bound workspace")?;
                self.inner
                    .credential
                    .as_ref()
                    .context("credential lease backend is unavailable")?
                    .dispatch(name, arguments, workspace, attachment)
            }
            Some(BuiltinProvider::Google) => {
                let workspace = workspace.context("google tools require a bound workspace")?;
                // The per-call root, exactly as the Governance arm resolves
                // it: two aliases in one runtime never share a root, and the
                // family holds none across calls.
                let root = self
                    .workspace_root(Some(workspace))
                    .context("google workspace binding disappeared")?;
                self.inner
                    .google
                    .as_ref()
                    .context("google integration family is unavailable")?
                    .dispatch(name, arguments, root, lease)
                    .await
            }
            Some(BuiltinProvider::Bridge) => {
                #[cfg(feature = "swarm")]
                {
                    crate::bridge::dispatch_tool(
                        name,
                        attachment,
                        arguments,
                        0,
                        &self.inner.managed_tokens,
                        Some(&self.inner.config_path),
                    )
                    .await
                }
                #[cfg(not(feature = "swarm"))]
                {
                    let _ = (name, arguments, attachment);
                    bail!("compiled-in bridge tools are unavailable in this build")
                }
            }
            None => bail!("tool has no native provider"),
        }
    }

    fn authorize_builtin(&self, tool: &AdvertisedTool, workspace: Option<&str>) -> Result<()> {
        if tool.server.is_some()
            || tool.effect == EffectClass::Read
            || tool.builtin == Some(BuiltinProvider::Bridge)
        {
            return Ok(());
        }
        let workspace = workspace.context("native mutation tools require a bound workspace")?;
        let grant = match tool.builtin {
            Some(BuiltinProvider::Governance) => "governance:write",
            Some(BuiltinProvider::Capacity) => "capacity:write",
            Some(BuiltinProvider::Credential) => "credential:lease",
            // W3: the mutating Drive tools (`google__drive_export` writes the
            // workspace tree; `_import`/`_update` write Drive). Read Google
            // tools returned above. The grant is the operator's
            // `throttle-rc tools grant <alias> integration:write` on the pilot
            // workspace (O-G5) — until then every Write Drive tool refuses
            // here, before capture and before any lease is read.
            Some(BuiltinProvider::Google) => "integration:write",
            _ => "native:write",
        };
        if !self
            .inner
            .snapshot
            .state
            .workspace_grants
            .get(workspace)
            .is_some_and(|grants| grants.contains(grant))
        {
            bail!("workspace '{workspace}' lacks operator grant '{grant}'");
        }
        Ok(())
    }

    fn workspace_root(&self, workspace: Option<&str>) -> Option<&Path> {
        workspace.and_then(|alias| {
            self.inner
                .snapshot
                .state
                .workspace(alias)
                .map(|binding| binding.canonical_root.as_path())
        })
    }

    fn compatibility_view(&self, attachment: &str) -> Option<&super::registry::CompatibilityView> {
        self.inner
            .snapshot
            .operator
            .compatibility_views
            .iter()
            .find(|view| view.attachment == attachment)
    }

    async fn catalog_for(
        &self,
        server: &ResolvedServer,
        workspace_root: Option<&Path>,
        workspace: Option<&str>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<ServerCatalog> {
        let cache_key = catalog_cache_key(server, workspace, attachment, team_grant);
        if let Some(catalog) = self
            .inner
            .catalogs
            .lock()
            .await
            .entries
            .get(&cache_key)
            .cloned()
        {
            return Ok(catalog);
        }
        let catalog = self
            .inner
            .downstream
            .discover(server, workspace_root, attachment, team_grant)
            .await
            .with_context(|| format!("discover tool server '{}'", server.wire_alias))?;
        let mut cache = self.inner.catalogs.lock().await;
        if !cache.entries.contains_key(&cache_key)
            && cache.entries.len() < MAX_CATALOG_CACHE_ENTRIES
            && cache.bytes.saturating_add(catalog.estimated_bytes) <= MAX_CATALOG_CACHE_BYTES
        {
            cache.bytes += catalog.estimated_bytes;
            cache.entries.insert(cache_key, catalog.clone());
        }
        Ok(catalog)
    }

    async fn full_view(
        &self,
        workspace: Option<&str>,
        attachment: &str,
        team_grant: Option<&TeamGrant>,
    ) -> Result<Vec<AdvertisedTool>> {
        // Resolution happens before discovery. This ordering is the fail-closed
        // boundary for unknown aliases and future authority grants.
        let authority = team_grant.map_or("default", TeamGrant::team_id);
        let effective =
            self.inner
                .snapshot
                .resolve_verified(&self.inner.paths, workspace, authority)?;
        let workspace_root = self.workspace_root(workspace);
        let compatibility = team_grant
            .is_none()
            .then(|| self.compatibility_view(attachment))
            .flatten();
        let mut view = if team_grant.is_some()
            || compatibility
                .and_then(|view| view.flatten_server.as_ref())
                .is_some()
        {
            Vec::new()
        } else {
            builtin_tools(
                workspace.is_some(),
                self.inner.capacity.is_some(),
                self.inner.credential.is_some(),
                self.inner.google.is_some(),
            )?
        };
        if let Some(compatibility) = compatibility {
            let mut hits = self
                .inner
                .compatibility_hits
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *hits.entry(compatibility.attachment.clone()).or_default() += 1;
        }
        for server in &effective.servers {
            if team_grant.is_some_and(|grant| !grant.allows_server(&server.definition.id)) {
                continue;
            }
            if !compatibility_allows_server(compatibility, &server.wire_alias) {
                continue;
            }
            let catalog = self
                .catalog_for(server, workspace_root, workspace, attachment, team_grant)
                .await?;
            for descriptor in catalog.tools {
                if !server.allowed_tools.is_empty()
                    && !server.allowed_tools.contains(&descriptor.name)
                {
                    continue;
                }
                let schema_digest = descriptor.schema_digest()?;
                let annotation_digest = descriptor.annotation_digest()?;
                let reviewed_match = server
                    .definition
                    .reviewed_tools
                    .iter()
                    .map(|reviewed| reviewed.matches_descriptor(&descriptor))
                    .collect::<Result<Vec<_>>>()?;
                if !reviewed_match.is_empty() && !reviewed_match.into_iter().any(|matched| matched)
                {
                    // A package-owned recipe is callable only for the exact
                    // reviewed schema and description. Drift hides the tool;
                    // it never silently falls back to the server default.
                    continue;
                }
                let (effect, _) = policy_effect(
                    &server.definition,
                    &descriptor.name,
                    &schema_digest,
                    annotation_digest.as_deref(),
                    descriptor.annotation_effect(),
                );
                if server
                    .effect_ceiling
                    .is_some_and(|ceiling| effect > ceiling)
                {
                    continue;
                }
                if effect == EffectClass::Exec && !server.definition.allow_exec {
                    continue;
                }
                let policy = server.definition.tool_policies.iter().find(|policy| {
                    policy.name == descriptor.name
                        && policy.schema_sha256 == schema_digest
                        && policy.annotation_sha256.as_deref() == annotation_digest.as_deref()
                });
                if policy.and_then(|policy| policy.enabled) == Some(false) {
                    continue;
                }
                let canonical = format!("{}/{}", server.wire_alias, descriptor.name);
                let grant_name = format!("{}/{}", server.definition.id, descriptor.name);
                if team_grant.is_some_and(|grant| !grant.allows_tool(&grant_name)) {
                    continue;
                }
                let wire_name = match team_grant {
                    Some(grant) => {
                        team_wire_name(grant.team_id(), &server.wire_alias, &descriptor.name)?
                    }
                    None => compatibility_wire_name(
                        compatibility,
                        &server.wire_alias,
                        &descriptor.name,
                    )?,
                };
                view.push(AdvertisedTool {
                    canonical,
                    grant_name: Some(grant_name),
                    downstream_name: descriptor.name.clone(),
                    descriptor,
                    wire_name,
                    effect,
                    server_revision: catalog.revision.clone(),
                    server: Some(server.clone()),
                    always_advertise: policy
                        .and_then(|policy| policy.always_advertise)
                        .unwrap_or(server.always_advertise),
                    builtin: None,
                });
                if view.len() > MAX_EFFECTIVE_TOOL_COUNT {
                    bail!("effective tool view exceeds the v1 aggregate tool-count bound");
                }
            }
        }
        view.sort_by(|a, b| a.wire_name.cmp(&b.wire_name));
        if view
            .windows(2)
            .any(|pair| pair[0].wire_name == pair[1].wire_name)
        {
            bail!("effective tool view contains a wire-name collision");
        }
        Ok(view)
    }
}

fn catalog_cache_key(
    server: &ResolvedServer,
    workspace: Option<&str>,
    attachment: &str,
    team_grant: Option<&TeamGrant>,
) -> String {
    let connection_scope = match server.definition.isolation {
        super::registry::Isolation::Shared => "shared".to_owned(),
        super::registry::Isolation::PerSession => {
            format!("session:{attachment}:{}", workspace.unwrap_or("global"))
        }
    };
    let authority_scope = team_grant.map_or_else(
        || "default".to_owned(),
        |grant| {
            format!(
                "team:{}:actor:{}:session:{}",
                grant.team_id(),
                grant.actor().id(),
                grant.session_id()
            )
        },
    );
    format!(
        "{}:{}:{}:{}",
        server.definition_digest,
        server.workspace_digest.as_deref().unwrap_or("global"),
        connection_scope,
        authority_scope,
    )
}

fn reject_aggregate_cursor(params: &Value, method: &str) -> Result<()> {
    if params.get("cursor").is_some_and(|cursor| !cursor.is_null()) {
        bail!(
            "{method} cursor fan-in is unsupported across downstream revisions; request the complete bounded aggregate"
        );
    }
    Ok(())
}

fn catalog_has_capability(catalog: &ServerCatalog, name: &str) -> bool {
    match catalog.capabilities.get(name) {
        Some(Value::Bool(value)) => *value,
        Some(Value::Null) | None => false,
        Some(_) => true,
    }
}

fn bounded_aggregate_result(
    gateway: &super::registry::GatewayConfig,
    workspace: Option<&str>,
    field: &str,
    items: Vec<Value>,
) -> Result<Value> {
    let mut result = json!({
        "resultType":"complete",
        "ttlMs":30_000,
        "cacheScope":if workspace.is_some() { "private" } else { "installation" },
        "_meta":{"shared":workspace.is_none()}
    });
    result[field] = Value::Array(items);
    if serde_json::to_vec(&result)?.len() > gateway.max_output_bytes {
        bail!("effective {field} response exceeds the configured output bound");
    }
    Ok(result)
}

fn ensure_bounded_value(
    gateway: &super::registry::GatewayConfig,
    label: &str,
    value: Value,
) -> Result<Value> {
    if serde_json::to_vec(&value)?.len() > gateway.max_output_bytes {
        bail!("effective {label} response exceeds the configured output bound");
    }
    Ok(value)
}

fn compatibility_allows_server(
    view: Option<&super::registry::CompatibilityView>,
    server_alias: &str,
) -> bool {
    view.and_then(|view| view.flatten_server.as_deref())
        .is_none_or(|flattened| flattened == server_alias)
}

fn namespaced_display_name(server_alias: &str, member: &str) -> Result<String> {
    let _ = default_wire_name(server_alias, "member")?;
    if member.is_empty() || member.len() > 8 * 1024 || member.chars().any(char::is_control) {
        bail!("downstream namespaced member is empty, oversized, or invalid");
    }
    Ok(format!("{server_alias}__{member}"))
}

fn gateway_resource_uri(server_alias: &str, upstream_uri: &str) -> Result<String> {
    if upstream_uri.is_empty()
        || upstream_uri.len() > 8 * 1024
        || upstream_uri.chars().any(char::is_control)
    {
        bail!("downstream resource uri is empty, oversized, or invalid");
    }
    // The registry already validates the alias; applying the normal wire-name
    // constructor here keeps this helper fail closed when used independently.
    let _ = default_wire_name(server_alias, "resource")?;
    Ok(format!(
        "throttle-resource://{server_alias}/{}",
        URL_SAFE_NO_PAD.encode(upstream_uri.as_bytes())
    ))
}

fn parse_gateway_resource_uri(uri: &str) -> Result<(String, String)> {
    let tail = uri
        .strip_prefix("throttle-resource://")
        .context("resources/read requires a throttle-resource URI returned by this gateway")?;
    let (server, encoded) = tail
        .split_once('/')
        .context("invalid throttle-resource URI")?;
    let _ = default_wire_name(server, "resource")?;
    let decoded = URL_SAFE_NO_PAD
        .decode(encoded)
        .context("invalid throttle-resource URI payload")?;
    if decoded.len() > 8 * 1024 {
        bail!("throttle-resource URI payload exceeds the bound");
    }
    let upstream = String::from_utf8(decoded).context("resource URI payload is not UTF-8")?;
    if upstream.is_empty() || upstream.chars().any(char::is_control) {
        bail!("resource URI payload is empty or invalid");
    }
    Ok((server.to_owned(), upstream))
}

const ENCODED_PROMPT_PREFIX: &str = "b64_";

fn gateway_prompt_name(server_alias: &str, upstream_name: &str) -> Result<String> {
    if upstream_name.is_empty()
        || upstream_name.len() > 8 * 1024
        || upstream_name.chars().any(char::is_control)
    {
        bail!("downstream prompt name is empty, oversized, or invalid");
    }
    if !upstream_name.contains("__")
        && !upstream_name.starts_with(ENCODED_PROMPT_PREFIX)
        && default_wire_name(server_alias, upstream_name).is_ok()
    {
        return default_wire_name(server_alias, upstream_name);
    }
    let encoded = URL_SAFE_NO_PAD.encode(upstream_name.as_bytes());
    let wire = format!("{server_alias}__{ENCODED_PROMPT_PREFIX}{encoded}");
    if wire.len() > 16 * 1024 {
        bail!("namespaced prompt name exceeds the aggregate name bound");
    }
    Ok(wire)
}

fn parse_gateway_prompt_name(name: &str) -> Result<(String, String)> {
    let (server, member) = name
        .split_once("__")
        .context("prompt name must use the canonical {server}__{prompt} form")?;
    let _ = default_wire_name(server, "prompt")?;
    if let Some(encoded) = member.strip_prefix(ENCODED_PROMPT_PREFIX) {
        let decoded = URL_SAFE_NO_PAD
            .decode(encoded)
            .context("prompt name contains an invalid encoded namespace segment")?;
        if decoded.len() > 8 * 1024 {
            bail!("encoded prompt name exceeds the downstream name bound");
        }
        let upstream = String::from_utf8(decoded).context("encoded prompt name is not UTF-8")?;
        if upstream.is_empty() || upstream.chars().any(char::is_control) {
            bail!("encoded prompt name is empty or invalid");
        }
        return Ok((server.to_owned(), upstream));
    }
    if member.is_empty() || member.contains("__") || member.starts_with(ENCODED_PROMPT_PREFIX) {
        bail!("prompt name contains an invalid or ambiguous namespace segment");
    }
    if default_wire_name(server, member)? != name {
        bail!("prompt name is not in canonical gateway form");
    }
    Ok((server.to_owned(), member.to_owned()))
}

fn unsupported_pair_error(
    id: Value,
    feature: &str,
    client_revision: &str,
    downstream_revision: &str,
) -> Value {
    error(
        id,
        -32042,
        format!(
            "MCP feature '{feature}' is unsupported for client {client_revision} and downstream {downstream_revision}"
        ),
        Some(json!({
            "feature":feature,
            "clientRevision":client_revision,
            "gatewayRevision":NATIVE_REVISION,
            "downstreamRevision":downstream_revision,
        })),
    )
}

fn compatibility_wire_name(
    view: Option<&super::registry::CompatibilityView>,
    current_server_alias: &str,
    tool: &str,
) -> Result<String> {
    let Some(view) = view else {
        return default_wire_name(current_server_alias, tool);
    };
    if view.flatten_server.as_deref() == Some(current_server_alias) {
        // The downstream parser has already bounded and validated the tool
        // segment. The complete-name ceiling still applies to predecessor
        // names even though no server segment is present.
        if tool.len() > super::registry::MAX_COMPLETE_WIRE_NAME_BYTES {
            bail!("compatibility MCP tool name exceeds the complete-name bound");
        }
        return Ok(tool.to_owned());
    }
    let alias = view
        .server_aliases
        .get(current_server_alias)
        .map_or(current_server_alias, String::as_str);
    default_wire_name(alias, tool)
}

impl AdvertisedTool {
    fn wire_definition(&self) -> Value {
        json!({
            "name":self.wire_name,
            "description":self.descriptor.description,
            "inputSchema":self.descriptor.input_schema,
            "outputSchema":self.descriptor.output_schema,
            "annotations":self.descriptor.annotations,
            "_meta":{
                "canonical":self.canonical,
                "effect":format!("{:?}", self.effect).to_ascii_lowercase(),
                "serverRevision":self.server_revision,
            }
        })
    }

    fn describe(&self) -> Value {
        json!({
            "canonical":self.canonical,
            "wireName":self.wire_name,
            "effect":format!("{:?}", self.effect).to_ascii_lowercase(),
            "serverRevision":self.server_revision,
            "definition":self.wire_definition()
        })
    }
}

fn negotiated_client_revision(requested: &str) -> Option<&str> {
    SUPPORTED_REVISIONS
        .into_iter()
        .find(|revision| *revision == requested)
}

fn disclosure_mode(configured: DisclosureMode, threshold: usize, count: usize) -> DisclosureMode {
    match configured {
        DisclosureMode::Auto if count > threshold => DisclosureMode::Meta,
        DisclosureMode::Auto => DisclosureMode::Full,
        mode => mode,
    }
}

fn meta_tools() -> Vec<AdvertisedTool> {
    vec![
        meta_tool(
            META_SEARCH,
            "Search the tools visible to this authority and workspace.",
            json!({"type":"object","properties":{"query":{"type":"string"},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["query"]}),
        ),
        meta_tool(
            META_DESCRIBE,
            "Return complete definitions for visible canonical tool names.",
            json!({"type":"object","properties":{"canonical":{"type":"array","maxItems":100,"items":{"type":"string"}}},"required":["canonical"]}),
        ),
        meta_tool(
            META_INVOKE,
            "Invoke one visible canonical tool through the normal policy and capture path.",
            json!({"type":"object","properties":{"canonical":{"type":"string"},"args":{"type":"object"}},"required":["canonical"]}),
        ),
    ]
}

fn meta_tool(name: &str, description: &str, input_schema: Value) -> AdvertisedTool {
    AdvertisedTool {
        descriptor: ToolDescriptor {
            name: name.to_owned(),
            description: Some(description.to_owned()),
            input_schema,
            output_schema: None,
            annotations: Some(json!({"readOnlyHint":name != META_INVOKE})),
        },
        wire_name: name.to_owned(),
        canonical: format!("throttle/{name}"),
        grant_name: None,
        effect: if name == META_INVOKE {
            EffectClass::Write
        } else {
            EffectClass::Read
        },
        server_revision: NATIVE_REVISION.to_owned(),
        server: None,
        downstream_name: name.to_owned(),
        always_advertise: true,
        builtin: None,
    }
}

fn builtin_tools(
    workspace_bound: bool,
    capacity_available: bool,
    credential_available: bool,
    google_available: bool,
) -> Result<Vec<AdvertisedTool>> {
    let mut tools = Vec::new();
    #[cfg(feature = "swarm")]
    {
        tools.extend(
            crate::bridge::tool_definitions()
                .into_iter()
                .map(|definition| {
                    let descriptor = ToolDescriptor::parse(definition)?;
                    let effect = match descriptor.name.as_str() {
                        "bridge_wait" => EffectClass::Read,
                        "bridge_cancel" => EffectClass::Write,
                        _ => EffectClass::Exec,
                    };
                    Ok(AdvertisedTool {
                        canonical: format!("throttle/{}", descriptor.name),
                        grant_name: None,
                        wire_name: descriptor.name.clone(),
                        downstream_name: descriptor.name.clone(),
                        descriptor,
                        effect,
                        server_revision: "2024-11-05".to_owned(),
                        server: None,
                        always_advertise: true,
                        builtin: Some(BuiltinProvider::Bridge),
                    })
                })
                .collect::<Result<Vec<_>>>()?,
        );
    }
    #[cfg(not(feature = "swarm"))]
    {
        let _ = &mut tools;
    }
    // Governance and capacity are workspace-native authorities. Even their
    // read surfaces stay out of the global attachment so an unbound client
    // cannot infer or exercise workspace state accidentally.
    if workspace_bound {
        tools.extend(native_tools(
            super::governance::GovernanceService::definitions(),
            BuiltinProvider::Governance,
        ));
    }
    if workspace_bound && capacity_available {
        tools.extend(native_tools(
            super::capacity::CapacityMcp::definitions(),
            BuiltinProvider::Capacity,
        ));
    }
    // The credential-lease family is likewise bound-workspace-only, and appears
    // only when a real lease backend is installed on the runtime.
    if workspace_bound && credential_available {
        tools.extend(native_tools(
            super::credential::CredentialMcp::definitions(),
            BuiltinProvider::Credential,
        ));
    }
    // The Google family is likewise bound-workspace-only, and appears only
    // where a lease source is composed. On the deployed production daemon
    // `google_available` is false, so no `google__*` descriptor is advertised
    // at all — the family is ABSENT rather than present-and-refusing.
    if workspace_bound && google_available {
        tools.extend(native_tools(
            super::google::GoogleMcp::definitions(),
            BuiltinProvider::Google,
        ));
    }
    Ok(tools)
}

fn native_tools(
    definitions: Vec<ToolDescriptor>,
    provider: BuiltinProvider,
) -> Vec<AdvertisedTool> {
    definitions
        .into_iter()
        .map(|descriptor| AdvertisedTool {
            canonical: format!("throttle/{}", descriptor.name),
            grant_name: None,
            wire_name: descriptor.name.clone(),
            downstream_name: descriptor.name.clone(),
            effect: descriptor.annotation_effect().unwrap_or(EffectClass::Read),
            descriptor,
            server_revision: NATIVE_REVISION.to_owned(),
            server: None,
            always_advertise: true,
            builtin: Some(provider),
        })
        .collect()
}

/// A composed runtime for the Google family's tests: two bound workspaces
/// (two aliases, two roots), a [`FakeLeaseSource`] holding a cached lease
/// with chosen claims, and the family pointed at the in-process Drive
/// fixture. Every call goes through the REAL `GatewayRuntime::dispatch` —
/// `authorize_builtin`, the lease and claim gates, capture — never a copy.
#[cfg(test)]
pub(crate) mod google_test_support {
    pub use super::super::integration::testing::FakeLeaseSource;
    use super::super::integration::{IntegrationClaims, IntegrationLeaseSource, LeaseState};
    use super::*;

    pub const FIRST_ALIAS: &str = "calm-river-owl";
    pub const SECOND_ALIAS: &str = "quiet-stone-fox";

    pub struct GoogleHarness {
        pub runtime: GatewayRuntime,
        pub source: Arc<FakeLeaseSource>,
        pub root: PathBuf,
        pub second_root: PathBuf,
        pub outbox: PathBuf,
    }

    /// Every claim for all three products, under the Drive `profile`.
    pub fn claims_all(profile: &str) -> IntegrationClaims {
        IntegrationClaims {
            products: ["drive", "gmail", "calendar"]
                .map(str::to_owned)
                .into_iter()
                .collect(),
            drive_read: true,
            drive_write: true,
            drive_write_disabled_by: None,
            gmail_read: true,
            gmail_draft: true,
            gmail_send: true,
            calendar_read: true,
            calendar_write: true,
            drive_scope_profile: profile.to_owned(),
        }
    }

    /// The claim-matrix builder: exactly `products` connected, and exactly
    /// the seven claim bits given, in the fixed order
    /// `[drive_read, drive_write, gmail_read, gmail_draft, gmail_send,
    /// calendar_read, calendar_write]`.
    ///
    /// Spelled positionally on purpose: a matrix row that named its bits by
    /// field would silently pass if a bit it never mentioned defaulted to
    /// `false`, and the row would then be proving the DEFAULT rather than
    /// the gate.
    pub fn claims_only(products: &[&str], bits: [bool; 7]) -> IntegrationClaims {
        IntegrationClaims {
            products: products.iter().map(|p| (*p).to_owned()).collect(),
            drive_read: bits[0],
            drive_write: bits[1],
            drive_write_disabled_by: None,
            gmail_read: bits[2],
            gmail_draft: bits[3],
            gmail_send: bits[4],
            calendar_read: bits[5],
            calendar_write: bits[6],
            drive_scope_profile: "files".to_owned(),
        }
    }

    /// A harness whose workspaces hold `integration:write`.
    pub async fn runtime_harness(
        drive: &super::super::google::fixture::imp::DriveFixture,
        label: &str,
        claims: IntegrationClaims,
    ) -> GoogleHarness {
        runtime_harness_with_grant(drive, label, claims, true).await
    }

    pub async fn runtime_harness_with_grant(
        drive: &super::super::google::fixture::imp::DriveFixture,
        label: &str,
        claims: IntegrationClaims,
        grant: bool,
    ) -> GoogleHarness {
        drive.set_profile(&claims.drive_scope_profile);
        let base =
            std::env::temp_dir().join(format!("google-harness-{label}-{}", uuid::Uuid::new_v4()));
        let config_dir = base.join("config");
        let root = base.join("workspace-one");
        let second_root = base.join("workspace-two");
        for dir in [&config_dir, &root, &second_root] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"));
        paths.state = base.join("state/tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        std::fs::write(
            &paths.operator,
            format!(
                "schema = \"{}\"\nversion = 1\n\n[gateway]\nenabled = true\nlisten = \"127.0.0.1:18083\"\n",
                super::super::registry::REGISTRY_SCHEMA
            ),
        )
        .unwrap();
        let store = super::super::registry::RegistryStateStore::new(paths.state.clone());
        store.bind_workspace(&root, Some(FIRST_ALIAS)).unwrap();
        store
            .bind_workspace(&second_root, Some(SECOND_ALIAS))
            .unwrap();
        if grant {
            for alias in [FIRST_ALIAS, SECOND_ALIAS] {
                store
                    .set_workspace_grant(alias, "integration:write", true)
                    .unwrap();
            }
        }
        let tokens = throttle_base::ManagedLocalClientTokens::establish().unwrap();
        let source = FakeLeaseSource::new();
        let mut lease = super::super::integration::testing::lease("user-word-id-1", u64::MAX);
        lease.claims = claims;
        source.put("google", LeaseState::Cached(Arc::new(lease)));
        let mut runtime = GatewayRuntime::load_with_composition(
            paths,
            config_dir.join("config.toml"),
            tokens,
            GatewayComposition {
                reserved_capacity: None,
                integrations: Some(Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>),
            },
        )
        .unwrap()
        .unwrap();
        let outbox = runtime.inner.capture.path().to_owned();
        Arc::get_mut(&mut runtime.inner)
            .expect("the harness holds the only runtime handle")
            .google = Some(super::super::google::GoogleMcp::with_api_base(
            Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>,
            &drive.base,
        ));
        GoogleHarness {
            runtime,
            source,
            root: root.canonicalize().unwrap(),
            second_root: second_root.canonicalize().unwrap(),
            outbox,
        }
    }

    impl GoogleHarness {
        /// Shorten the family's two hold-time bounds — the per-dispatch
        /// deadline and the Gmail metadata fan-out budget — so a stall arm
        /// proves them in milliseconds. Production reads both from consts;
        /// this seam exists only so the arm need not wait two minutes.
        pub fn with_test_deadlines(
            mut self,
            dispatch: std::time::Duration,
            gmail_search: std::time::Duration,
        ) -> Self {
            Arc::get_mut(&mut self.runtime.inner)
                .expect("the harness holds the only runtime handle")
                .google
                .as_mut()
                .expect("the family is composed")
                .set_test_deadlines(dispatch, gmail_search);
            self
        }

        /// Call an advertised Google tool on the first workspace.
        pub async fn call(&self, name: &str, arguments: Value) -> Result<Value> {
            self.call_in(FIRST_ALIAS, name, arguments).await
        }

        /// Call an advertised Google tool on `alias`, resolving the descriptor
        /// exactly as `full_view` advertises it (so its effect is the real
        /// one, not a planted one).
        pub async fn call_in(&self, alias: &str, name: &str, arguments: Value) -> Result<Value> {
            let tool = builtin_tools(true, false, false, true)?
                .into_iter()
                .find(|tool| tool.wire_name == name)
                .with_context(|| format!("{name} is not advertised"))?;
            self.runtime
                .dispatch(
                    &tool,
                    arguments,
                    DispatchContext {
                        workspace: Some(alias),
                        attachment: "codex",
                        client_revision: NATIVE_REVISION,
                        disclosure: "full",
                        team_grant: None,
                    },
                )
                .await
        }

        /// Drain the capture writer and return the outbox text.
        pub async fn shutdown(self) -> String {
            self.runtime.shutdown().await;
            std::fs::read_to_string(&self.outbox).unwrap_or_default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer as _, SigningKey};

    fn team_token(signing: &SigningKey, workspace_key: &str, nonce: &str, exp: u64) -> String {
        let body = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "schema":"throttle.tool-gateway-grant",
                "version":1,
                "iss":"website3-fabric",
                "aud":"tool-gateway",
                "grant_id":"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
                "team_id":"550e8400-e29b-41d4-a716-446655440000",
                "actor":{"kind":"machine","machine_id":"11111111-2222-4333-8444-555555555555"},
                "workspace_alias":"calm-river-owl",
                "workspace_key_sha256":workspace_key,
                "session_id":"autoswarm-session-1",
                "allowed_servers":["demo"],
                "allowed_tools":["demo/read"],
                "team_concurrency":2,
                "actor_concurrency":1,
                "iat":exp - 600,
                "nbf":exp - 600,
                "exp":exp,
                "nonce":nonce,
            }))
            .unwrap(),
        );
        let signature = signing.sign(body.as_bytes());
        format!("{body}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }

    #[test]
    fn automatic_disclosure_has_a_deterministic_threshold() {
        assert_eq!(
            disclosure_mode(DisclosureMode::Auto, 25, 25),
            DisclosureMode::Full
        );
        assert_eq!(
            disclosure_mode(DisclosureMode::Auto, 25, 26),
            DisclosureMode::Meta
        );
    }

    #[test]
    fn client_revision_negotiation_refuses_unknown_versions() {
        assert_eq!(negotiated_client_revision("2024-11-05"), Some("2024-11-05"));
        assert_eq!(negotiated_client_revision("2099-01-01"), None);
    }

    #[test]
    fn meta_surface_is_exact_and_stable() {
        let names = meta_tools()
            .into_iter()
            .map(|tool| tool.wire_name)
            .collect::<Vec<_>>();
        assert_eq!(names, vec![META_SEARCH, META_DESCRIBE, META_INVOKE]);
    }

    #[cfg(feature = "swarm")]
    #[test]
    fn builtin_bridge_names_are_not_prefixed_or_duplicated() {
        let names = builtin_tools(false, false, false, false)
            .unwrap()
            .into_iter()
            .map(|tool| tool.wire_name)
            .collect::<BTreeSet<_>>();
        assert!(names.contains("consult_codex"));
        assert!(names.contains("bridge_wait"));
        assert!(!names.iter().any(|name| name.starts_with("bridge__")));
        assert_eq!(names.len(), crate::bridge::tool_definitions().len());
    }

    // -----------------------------------------------------------------------
    // W2 — the Google family and the integration lease gate
    // -----------------------------------------------------------------------

    use super::super::integration::testing::FakeLeaseSource;
    use super::super::integration::{IntegrationLeaseSource, LeaseState};

    /// SABOTAGE-MARKER: google_family_absent_without_source
    ///
    /// The deployed daemon composes no lease source, so the `google__*` family
    /// must be ABSENT from its view — not present and refusing. Absence is the
    /// stronger property: a descriptor that exists but always fails teaches an
    /// agent to retry a tool that can never work on that host, and shows up in
    /// every `tools/list` an operator reads.
    ///
    /// Arm: advertise the family unconditionally (drop the `google_available`
    /// conjunct) ⇒ red.
    #[test]
    fn google_family_absent_without_source() {
        let names = |workspace_bound, google_available| {
            builtin_tools(workspace_bound, false, false, google_available)
                .unwrap()
                .into_iter()
                .map(|tool| tool.wire_name)
                .collect::<BTreeSet<_>>()
        };

        // The classic daemon: a bound workspace, but no source. W3: no
        // `google__drive_*` descriptor either — the Drive tools ride the
        // same conjunct as status.
        let classic = names(true, false);
        assert!(
            !classic.iter().any(|name| name.starts_with("google__")),
            "the production daemon must advertise no google__* tool: {classic:?}"
        );
        assert!(
            !classic
                .iter()
                .any(|name| name.starts_with("google__drive_")),
            "the production daemon must advertise no Drive tool: {classic:?}"
        );

        // With a source, and only then, the family appears: status plus the
        // five Drive, four Gmail and six Calendar tools.
        let composed = names(true, true);
        assert!(
            composed.contains("google__status"),
            "a composed source must advertise google__status: {composed:?}"
        );
        assert_eq!(
            composed
                .iter()
                .filter(|name| name.starts_with("google__"))
                .count(),
            16,
            "the family is status plus fifteen Drive/Gmail/Calendar tools"
        );
        for prefix in ["google__gmail_", "google__calendar_"] {
            assert!(
                !classic.iter().any(|name| name.starts_with(prefix)),
                "the production daemon must advertise no {prefix}* tool: {classic:?}"
            );
        }

        // And it stays workspace-bound: an unbound client never sees it.
        let unbound = names(false, true);
        assert!(!unbound.iter().any(|name| name.starts_with("google__")));
    }

    /// Build a runtime with a bound workspace and an injected lease source.
    fn runtime_with_lease_source(
        label: &str,
    ) -> (GatewayRuntime, Arc<FakeLeaseSource>, String, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("tool-runtime-{label}-{}", uuid::Uuid::new_v4()));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"));
        paths.state = root.join("state/tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        std::fs::write(
            &paths.operator,
            format!(
                "schema = \"{}\"\nversion = 1\n\n[gateway]\nenabled = true\nlisten = \"127.0.0.1:18083\"\n",
                super::super::registry::REGISTRY_SCHEMA
            ),
        )
        .unwrap();
        super::super::registry::RegistryStateStore::new(paths.state.clone())
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        let tokens = throttle_base::ManagedLocalClientTokens::establish().unwrap();
        let source = FakeLeaseSource::new();
        let mut runtime = GatewayRuntime::load_with_composition(
            paths,
            config_dir.join("config.toml"),
            tokens,
            GatewayComposition {
                reserved_capacity: None,
                integrations: Some(Arc::clone(&source) as Arc<dyn IntegrationLeaseSource>),
            },
        )
        .unwrap()
        .unwrap();
        let outbox = runtime.inner.capture.path().to_owned();
        let _ = Arc::get_mut(&mut runtime.inner);
        (runtime, source, "calm-river-owl".to_owned(), outbox)
    }

    /// A Google tool as the runtime sees it. `google__status` is the shipped
    /// one; the Write tool is PLANTED here because W2's shell advertises no
    /// mutating Google tool yet — and the gate it exercises is exactly what W3
    /// will hand its Drive tools.
    fn google_tool(name: &str, effect: EffectClass) -> AdvertisedTool {
        AdvertisedTool {
            descriptor: ToolDescriptor::parse(json!({
                "name": name,
                "inputSchema": {"type": "object"}
            }))
            .unwrap(),
            wire_name: name.to_owned(),
            canonical: format!("throttle/{name}"),
            grant_name: None,
            effect,
            server_revision: NATIVE_REVISION.to_owned(),
            server: None,
            downstream_name: name.to_owned(),
            always_advertise: true,
            builtin: Some(BuiltinProvider::Google),
        }
    }

    fn captured_canonicals(outbox: &Path) -> Vec<String> {
        let Ok(text) = std::fs::read_to_string(outbox) else {
            return Vec::new();
        };
        text.lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter_map(|event| {
                event
                    .get("canonical")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .collect()
    }

    /// SABOTAGE-MARKER: google_status_dispatch_is_exempt_from_the_lease_gate_but_other_google_tools_refuse_cold
    ///
    /// Two halves of one rule, and they must hold TOGETHER:
    ///
    /// * `google__status` answers on a cold cache. It is the tool that
    ///   explains a refusal, so gating it would leave a stuck agent unable to
    ///   learn whether the human must connect Google, flip agent access, or
    ///   simply wait.
    /// * Every other Google tool refuses cold, TYPED and retryable, and writes
    ///   NO capture event — because admission precedes write-ahead capture, so
    ///   a refused call must not manufacture a ledger entry for work that was
    ///   never dispatchable.
    ///
    /// Arm: move `record_call` above the lease gate ⇒ the refused call appears
    /// in the outbox ⇒ red.
    #[tokio::test]
    async fn google_status_dispatch_is_exempt_from_the_lease_gate_but_other_google_tools_refuse_cold(
    ) {
        let (runtime, source, workspace, outbox) = runtime_with_lease_source("google-gate");
        // Cold cache, and the fixture panics if anything mints inline.
        source
            .panic_on_refresh_from_dispatch
            .store(true, std::sync::atomic::Ordering::SeqCst);

        // 1. status answers anyway.
        let status = runtime
            .dispatch(
                &google_tool("google__status", EffectClass::Read),
                json!({}),
                DispatchContext {
                    workspace: Some(&workspace),
                    attachment: "codex",
                    client_revision: NATIVE_REVISION,
                    disclosure: "full",
                    team_grant: None,
                },
            )
            .await
            .expect("google__status is exempt from the lease gate");
        assert_eq!(status["lease_state"], "cold");
        assert_eq!(status["connected"], false);

        // 2. any other Google tool refuses, typed and retryable.
        let refused = runtime
            .dispatch(
                &google_tool("google__drive_read", EffectClass::Read),
                json!({}),
                DispatchContext {
                    workspace: Some(&workspace),
                    attachment: "codex",
                    client_revision: NATIVE_REVISION,
                    disclosure: "full",
                    team_grant: None,
                },
            )
            .await
            .expect_err("a cold lease must refuse");
        let refusal = refused
            .downcast_ref::<super::super::integration::IntegrationRefusal>()
            .expect("the refusal must be TYPED, not a bare anyhow string");
        assert_eq!(refusal.code(), "integration_lease_refused");
        assert!(refusal.retryable(), "a cold cache is worth polling through");

        // 3. it asked the refresher, and minted nothing on the dispatch path.
        assert!(source.wanted_providers().contains("google"));
        assert_eq!(
            source
                .refresh_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );

        // 4. and it wrote NO capture event. The capture writer is buffered, so
        //    the ledger is read only after `shutdown` has drained it —
        //    reading it live would assert an empty file for every call.
        runtime.shutdown().await;
        let captured = captured_canonicals(&outbox);
        assert!(
            !captured.iter().any(|c| c == "throttle/google__drive_read"),
            "a refused call must not manufacture a capture event: {captured:?}"
        );
        assert!(
            captured.iter().any(|c| c == "throttle/google__status"),
            "while the call that WAS dispatched is captured — so this is not \
             vacuously asserting an empty ledger: {captured:?}"
        );
    }

    /// A dispatched Google call is attributed to the HUMAN whose consent
    /// minted the lease, and to that exact lease. Without this the capture
    /// ledger could not answer "whose Google authority did this spend" —
    /// it would read `default`/`None`, indistinguishable from an unattributed
    /// local tool call.
    #[tokio::test]
    async fn google_dispatch_stamps_human_actor_and_lease_grant_id() {
        let (runtime, source, workspace, outbox) = runtime_with_lease_source("google-actor");
        source.put(
            "google",
            LeaseState::Cached(Arc::new(super::super::integration::testing::lease(
                "user-word-id-1",
                u64::MAX,
            ))),
        );

        runtime
            .dispatch(
                &google_tool("google__status", EffectClass::Read),
                json!({}),
                DispatchContext {
                    workspace: Some(&workspace),
                    attachment: "codex",
                    client_revision: NATIVE_REVISION,
                    disclosure: "full",
                    team_grant: None,
                },
            )
            .await
            .expect("status");

        runtime
            .dispatch(
                &google_tool("google__drive_read", EffectClass::Read),
                json!({}),
                DispatchContext {
                    workspace: Some(&workspace),
                    attachment: "codex",
                    client_revision: NATIVE_REVISION,
                    disclosure: "full",
                    team_grant: None,
                },
            )
            .await
            .expect_err("the W2 shell has no drive tool to dispatch to");

        // The capture writer is buffered; drain it before reading.
        runtime.shutdown().await;
        let text = std::fs::read_to_string(&outbox).unwrap_or_default();
        let event = |canonical: &str| -> Value {
            text.lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|e| e["canonical"] == canonical)
                .unwrap_or_else(|| panic!("no capture event for {canonical}:\n{text}"))
        };

        // `google__status` is exempt, so it carries NO lease attribution —
        // that is the point of the exemption, and pinning it here keeps the
        // next assertion from being explained by "everything is stamped".
        assert!(event("throttle/google__status")["actor"].is_null());

        let gated = event("throttle/google__drive_read");
        assert_eq!(gated["actor"]["kind"], "human");
        assert_eq!(gated["actor"]["id"], "user-word-id-1");
        assert_eq!(gated["grant_id"], "lease-user-word-id-1");
    }

    /// SABOTAGE-MARKER: google_dispatch_deadline_releases_the_permit
    ///
    /// `GOOGLE_DISPATCH_PERMITS` bounds how MANY calls hold the family at
    /// once; it says nothing about how LONG each one holds it. Before
    /// `GOOGLE_DISPATCH_DEADLINE` the only hold-time bound was the 30 s
    /// per-request socket timeout, which a multi-request tool multiplies —
    /// so four stalled calls could wedge every Gmail, Calendar and Drive
    /// tool (`DEF-1184`).
    ///
    /// Every permit is taken and released by a DEADLINE here: four stalled
    /// dispatches in a row each refuse typed and retryable with the
    /// `deadline_exceeded` state, and then a fifth ordinary call succeeds.
    /// The fifth is the load-bearing one — a dispatch that elapsed without
    /// releasing its permit would leave the family saturated and the fifth
    /// call would refuse `busy` instead of answering.
    ///
    /// Arm: drop the `tokio::time::timeout` in `GoogleMcp::dispatch` ⇒ the
    /// first call blocks for the stall and this arm's elapsed bound goes
    /// red.
    #[tokio::test]
    async fn google_dispatch_deadline_releases_the_permit() {
        const STALL: std::time::Duration = std::time::Duration::from_millis(3_000);
        const DEADLINE: std::time::Duration = std::time::Duration::from_millis(150);
        let fixture = super::super::google::fixture::imp::DriveFixture::start().await;
        let harness = google_test_support::runtime_harness(
            &fixture,
            "google-deadline",
            google_test_support::claims_all("files"),
        )
        .await
        .with_test_deadlines(DEADLINE, std::time::Duration::from_secs(30));
        fixture.set_mode(super::super::google::fixture::imp::FixtureMode::Stall {
            path_contains: "/messages/".to_owned(),
            millis: STALL.as_millis() as u64,
        });

        let started = std::time::Instant::now();
        for attempt in 0..super::super::google::GOOGLE_DISPATCH_PERMITS {
            let error = harness
                .call("google__gmail_get", json!({"message_id": "msg-thread-1"}))
                .await
                .expect_err("a stalled dispatch must refuse on its deadline");
            assert_eq!(
                error.downcast_ref::<super::super::integration::IntegrationRefusal>(),
                Some(
                    &super::super::integration::IntegrationRefusal::IntegrationLeaseRefused {
                        retryable: true,
                        state: "deadline_exceeded".to_owned(),
                    }
                ),
                "attempt {attempt}: {error:#}"
            );
        }
        assert!(
            started.elapsed() < STALL,
            "the deadline, not the stall, ended every call: {:?}",
            started.elapsed()
        );

        // The permit accounting, proved rather than asserted: with the stall
        // lifted a fifth call answers. It could not if any of the four
        // elapsed dispatches had kept its permit.
        fixture.set_mode(super::super::google::fixture::imp::FixtureMode::Normal);
        let message = harness
            .call("google__gmail_get", json!({"message_id": "msg-thread-1"}))
            .await
            .expect("every deadline released its permit");
        assert_eq!(message["message_id"], "msg-thread-1", "{message}");
        harness.shutdown().await;
    }

    /// The Google family is a builtin, so it takes no downstream permit; its
    /// own bound is `GOOGLE_DISPATCH_PERMITS`. With every permit held, the
    /// next gated call refuses TYPED, retryable, `state: "busy"`, and writes
    /// NO capture event (admission precedes write-ahead capture), while
    /// `google__status` still answers. Releasing one permit admits the next
    /// call, which IS captured — so the ledger assertion is not vacuous.
    /// Arm: drop the `admit()` in `dispatch` ⇒ the saturated call is
    /// dispatched and captured ⇒ red.
    #[tokio::test]
    async fn google_dispatch_is_bounded_by_its_own_permits_and_refuses_busy_before_capture() {
        let (runtime, source, workspace, outbox) = runtime_with_lease_source("google-bound");
        source.put(
            "google",
            LeaseState::Cached(Arc::new(super::super::integration::testing::lease(
                "user-word-id-1",
                u64::MAX,
            ))),
        );
        let family = runtime.inner.google.as_ref().expect("google family");
        let mut held: Vec<_> = (0..super::super::google::GOOGLE_DISPATCH_PERMITS)
            .map(|_| family.admit().expect("a free permit"))
            .collect();
        let context = || DispatchContext {
            workspace: Some(&workspace),
            attachment: "codex",
            client_revision: NATIVE_REVISION,
            disclosure: "full",
            team_grant: None,
        };

        let refused = runtime
            .dispatch(
                &google_tool("google__drive_read", EffectClass::Read),
                json!({}),
                context(),
            )
            .await
            .expect_err("a saturated family must refuse");
        let refusal = refused
            .downcast_ref::<super::super::integration::IntegrationRefusal>()
            .expect("the busy refusal must be TYPED");
        assert_eq!(
            refusal,
            &super::super::integration::IntegrationRefusal::IntegrationLeaseRefused {
                retryable: true,
                state: "busy".to_owned(),
            }
        );

        let status = runtime
            .dispatch(
                &google_tool("google__status", EffectClass::Read),
                json!({}),
                context(),
            )
            .await
            .expect("google__status is exempt from the family bound");
        assert!(status.is_object());

        held.pop();
        let admitted = runtime
            .dispatch(
                &google_tool("google__drive_read", EffectClass::Read),
                json!({}),
                context(),
            )
            .await
            .expect_err("no such drive tool, but it must pass admission");
        assert!(
            admitted
                .downcast_ref::<super::super::integration::IntegrationRefusal>()
                .is_none(),
            "a freed permit admits the call: {admitted:#}"
        );
        drop(held);

        runtime.shutdown().await;
        // Each dispatched call writes a call AND a result event under one
        // `event_id`, so count distinct ids, not lines.
        let text = std::fs::read_to_string(&outbox).unwrap_or_default();
        let drive_calls: std::collections::BTreeSet<String> = text
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| event["canonical"] == "throttle/google__drive_read")
            .filter_map(|event| event["event_id"].as_str().map(str::to_owned))
            .collect();
        assert_eq!(
            drive_calls.len(),
            1,
            "only the admitted call is captured:\n{text}"
        );
    }

    // -----------------------------------------------------------------------
    // W3 — the Drive tools: grant arm, claim gate, attribution, disclosure
    // -----------------------------------------------------------------------

    /// SABOTAGE-MARKER: google_write_tools_require_integration_write_grant
    ///
    /// Every Write tool in the family — the three Drive ones and the five
    /// W4 Gmail/Calendar ones — refuses on a workspace without the
    /// operator's `integration:write` grant, before capture and before any
    /// request, and the same call succeeds once the grant exists. Read
    /// tools need no grant.
    /// Arm: `Some(BuiltinProvider::Google) => return Ok(())` in
    /// `authorize_builtin` ⇒ the ungranted import succeeds ⇒ red.
    #[tokio::test]
    async fn google_write_tools_require_integration_write_grant() {
        use super::google_test_support::*;
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;
        let ungranted =
            runtime_harness_with_grant(&drive, "no-grant", claims_all("files"), false).await;
        std::fs::write(ungranted.root.join("weekly.md"), b"# weekly\n").unwrap();
        for (name, args) in [
            (
                "google__drive_import",
                json!({"path":"weekly.md","convert_to":"document"}),
            ),
            (
                "google__drive_update",
                json!({"file_id":"file-created-1","path":"weekly.md"}),
            ),
            (
                "google__drive_export",
                json!({"file_id":"file-created-1","format":"md","dest_path":"out.md"}),
            ),
            (
                "google__gmail_draft",
                json!({"to":["colleague@example.test"],"subject":"Hi","body_text":"x"}),
            ),
            ("google__gmail_send", json!({"draft_id":"draft-1"})),
            (
                "google__calendar_event_create",
                json!({
                    "summary":"Review",
                    "start":{"date_time":"2026-10-01T09:00:00Z"},
                    "end":{"date_time":"2026-10-01T10:00:00Z"}
                }),
            ),
            (
                "google__calendar_event_update",
                json!({"event_id":"event-oneoff-1","patch":{"location":"Room 1"}}),
            ),
            (
                "google__calendar_event_delete",
                json!({"event_id":"event-oneoff-1"}),
            ),
        ] {
            let error = ungranted
                .call(name, args)
                .await
                .expect_err("an ungranted write must refuse");
            assert!(
                format!("{error:#}").contains("lacks operator grant 'integration:write'"),
                "{name}: {error:#}"
            );
        }
        assert!(
            drive.requests().is_empty(),
            "the grant refusal precedes every Google request"
        );
        for (name, args) in [
            ("google__drive_get", json!({"file_id":"file-created-1"})),
            ("google__gmail_get", json!({"message_id":"msg-thread-1"})),
            ("google__calendar_list", json!({})),
        ] {
            ungranted
                .call(name, args)
                .await
                .unwrap_or_else(|error| panic!("{name}: a Read tool needs no grant: {error:#}"));
        }
        let outbox = ungranted.shutdown().await;
        for refused in [
            "google__drive_import",
            "google__gmail_draft",
            "google__gmail_send",
            "google__calendar_event_delete",
        ] {
            assert!(
                !outbox.contains(refused),
                "{refused}: refused before capture"
            );
        }

        let granted = runtime_harness(&drive, "grant", claims_all("files")).await;
        std::fs::write(granted.root.join("weekly.md"), b"# weekly\n").unwrap();
        granted
            .call(
                "google__drive_import",
                json!({"path":"weekly.md","convert_to":"document"}),
            )
            .await
            .expect("the granted import succeeds");
        granted
            .call(
                "google__gmail_draft",
                json!({"to":["colleague@example.test"],"subject":"Hi","body_text":"x"}),
            )
            .await
            .expect("the granted draft succeeds");
        granted.shutdown().await;
    }

    /// SABOTAGE-MARKER: google_claim_matrix_covers_all_sixteen_tools
    ///
    /// The table test over the WHOLE family: for each of the fifteen
    /// non-status tools, a lease with exactly that tool's claim bit false
    /// (every other bit true, all three products connected) must produce
    /// the expected pre-capture code, capture NOTHING, and reach the
    /// fixture NOT AT ALL — and with the bit true the same call reaches the
    /// fixture and is captured with `actor.kind:human` and the lease id as
    /// `grant_id`. `google__status` is exempt in both directions.
    ///
    /// Arm: delete one runtime arm (e.g. `GoogleClaim::GmailSend`) ⇒ that
    /// row's refusal assertion reds, and its "no request" assertion reds
    /// too, because the call falls through to the fixture.
    #[tokio::test]
    async fn google_claim_matrix_covers_all_sixteen_tools() {
        use super::super::google::GoogleClaim;
        use super::super::integration::IntegrationRefusal;
        use super::google_test_support::*;

        // (tool, claim, arguments). The claim decides which bit the row
        // clears and which refusal it expects.
        let rows: [(&str, GoogleClaim, Value); 15] = [
            (
                "google__drive_search",
                GoogleClaim::DriveRead,
                json!({"query":"weekly"}),
            ),
            (
                "google__drive_get",
                GoogleClaim::DriveRead,
                json!({"file_id":"file-created-1"}),
            ),
            (
                "google__drive_export",
                GoogleClaim::DriveRead,
                json!({"file_id":"file-created-1","format":"md","dest_path":"out.md"}),
            ),
            (
                "google__drive_import",
                GoogleClaim::DriveWrite,
                json!({"path":"weekly.md","convert_to":"document"}),
            ),
            (
                "google__drive_update",
                GoogleClaim::DriveWrite,
                json!({"file_id":"file-created-1","path":"weekly.md"}),
            ),
            (
                "google__gmail_search",
                GoogleClaim::GmailRead,
                json!({"query":"subject:weekly"}),
            ),
            (
                "google__gmail_get",
                GoogleClaim::GmailRead,
                json!({"message_id":"msg-thread-1"}),
            ),
            (
                "google__gmail_draft",
                GoogleClaim::GmailDraft,
                json!({"to":["colleague@example.test"],"subject":"Hi","body_text":"x"}),
            ),
            (
                "google__gmail_send",
                GoogleClaim::GmailSend,
                json!({"draft_id":"draft-1"}),
            ),
            (
                "google__calendar_list",
                GoogleClaim::CalendarRead,
                json!({}),
            ),
            (
                "google__calendar_events",
                GoogleClaim::CalendarRead,
                json!({"time_min":"2026-09-01T00:00:00Z","time_max":"2026-09-30T00:00:00Z"}),
            ),
            (
                "google__calendar_freebusy",
                GoogleClaim::CalendarRead,
                json!({
                    "emails":["bob@example.test"],
                    "time_min":"2026-09-01T00:00:00Z",
                    "time_max":"2026-09-08T00:00:00Z"
                }),
            ),
            (
                "google__calendar_event_create",
                GoogleClaim::CalendarWrite,
                json!({
                    "summary":"Review",
                    "start":{"date_time":"2026-10-01T09:00:00Z"},
                    "end":{"date_time":"2026-10-01T10:00:00Z"}
                }),
            ),
            (
                "google__calendar_event_update",
                GoogleClaim::CalendarWrite,
                json!({"event_id":"event-oneoff-1","patch":{"location":"Room 1"}}),
            ),
            (
                "google__calendar_event_delete",
                GoogleClaim::CalendarWrite,
                json!({"event_id":"event-oneoff-1"}),
            ),
        ];
        assert_eq!(
            rows.len() + 1,
            super::super::google::GoogleMcp::definitions().len(),
            "the matrix covers every advertised tool"
        );

        // Bit index per claim, matching `claims_only`'s fixed order.
        let index = |claim: GoogleClaim| match claim {
            GoogleClaim::DriveRead => 0,
            GoogleClaim::DriveWrite => 1,
            GoogleClaim::GmailRead => 2,
            GoogleClaim::GmailDraft => 3,
            GoogleClaim::GmailSend => 4,
            GoogleClaim::CalendarRead => 5,
            GoogleClaim::CalendarWrite => 6,
        };
        // A cleared WRITE bit is the human's (or an admin's) toggle; a
        // cleared read/draft bit reads as the product not being enabled.
        let expected = |claim: GoogleClaim| match claim {
            GoogleClaim::DriveWrite | GoogleClaim::GmailSend | GoogleClaim::CalendarWrite => {
                IntegrationRefusal::IntegrationWriteDisabled {
                    by: "unknown".to_owned(),
                    connect_url: "http://rc.test/user".to_owned(),
                }
            }
            other => IntegrationRefusal::IntegrationProductNotConnected {
                connect_url: "http://rc.test/user".to_owned(),
                products_required: vec![other.product().to_owned()],
            },
        };

        for (name, claim, arguments) in rows {
            let drive = super::super::google::fixture::imp::DriveFixture::start().await;
            let mut bits = [true; 7];
            bits[index(claim)] = false;
            let harness = runtime_harness(
                &drive,
                &format!("matrix-off-{name}"),
                claims_only(&["drive", "gmail", "calendar"], bits),
            )
            .await;
            std::fs::write(harness.root.join("weekly.md"), b"# weekly\n").unwrap();
            let outcome = harness.call(name, arguments.clone()).await;
            let error = match outcome {
                Err(error) => error,
                Ok(value) => panic!("{name}: a cleared claim bit must refuse, got {value}"),
            };
            assert_eq!(
                error.downcast_ref::<IntegrationRefusal>(),
                Some(&expected(claim)),
                "{name}: {error:#}"
            );
            assert!(
                drive.requests().is_empty(),
                "{name}: a claim refusal reaches no Google endpoint: {:?}",
                drive.requests()
            );
            let outbox = harness.shutdown().await;
            assert!(
                !outbox.contains(name),
                "{name}: a claim refusal manufactures no capture event:\n{outbox}"
            );

            // And with the bit set, the very same call is dispatched and
            // captured against the human whose consent minted the lease.
            let drive = super::super::google::fixture::imp::DriveFixture::start().await;
            let harness = runtime_harness(
                &drive,
                &format!("matrix-on-{name}"),
                claims_all("files_and_full"),
            )
            .await;
            std::fs::write(harness.root.join("weekly.md"), b"# weekly\n").unwrap();
            if name == "google__gmail_send" {
                // Send needs a draft to exist; make one through the family
                // itself, then send THAT id.
                let created = harness
                    .call(
                        "google__gmail_draft",
                        json!({
                            "to":["colleague@example.test"],
                            "subject":"Hi",
                            "body_text":"x"
                        }),
                    )
                    .await
                    .expect("the draft is created");
                harness
                    .call(
                        name,
                        json!({"draft_id": created["draft_id"].as_str().unwrap()}),
                    )
                    .await
                    .expect("the granted send succeeds");
            } else {
                harness
                    .call(name, arguments)
                    .await
                    .unwrap_or_else(|error| panic!("{name} with its claim set: {error:#}"));
            }
            assert!(
                !drive.requests().is_empty(),
                "{name}: with the claim set the call reaches the fixture"
            );
            let outbox = harness.shutdown().await;
            let event = outbox
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|event| event["canonical"] == format!("throttle/{name}"))
                .unwrap_or_else(|| panic!("{name} was captured:\n{outbox}"));
            assert_eq!(event["actor"]["kind"], "human", "{name}: {event}");
            assert_eq!(event["actor"]["id"], "user-word-id-1", "{name}: {event}");
            assert_eq!(
                event["grant_id"], "lease-user-word-id-1",
                "{name}: the lease IS the grant: {event}"
            );
        }
    }

    /// SABOTAGE-MARKER: gmail_send_refuses_without_send_claim_before_capture
    ///
    /// The one claim boundary the draft-first law rests on: a human who let
    /// the agent DRAFT has not thereby let it SEND. With
    /// `gmail_read/draft:true` and `gmail_send:false` the draft is created
    /// and the send refuses `integration_write_disabled{by:"unknown"}` —
    /// before capture, and the fixture never sees `/drafts/send`.
    ///
    /// Arm: make the gate read `gmail_draft` instead of `gmail_send` (or
    /// default `gmail_send` true in the harness lease) ⇒ red.
    #[tokio::test]
    async fn gmail_send_refuses_without_send_claim_before_capture() {
        use super::google_test_support::*;
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;
        let harness = runtime_harness(
            &drive,
            "gmail-send-claim",
            claims_only(
                &["drive", "gmail", "calendar"],
                [true, true, true, true, false, true, true],
            ),
        )
        .await;
        let created = harness
            .call(
                "google__gmail_draft",
                json!({"to":["colleague@example.test"],"subject":"Hi","body_text":"x"}),
            )
            .await
            .expect("drafting is allowed");
        let draft_id = created["draft_id"].as_str().expect("a draft id").to_owned();

        let error = harness
            .call("google__gmail_send", json!({"draft_id": draft_id}))
            .await
            .expect_err("sending is not");
        assert_eq!(
            error.downcast_ref::<super::super::integration::IntegrationRefusal>(),
            Some(
                &super::super::integration::IntegrationRefusal::IntegrationWriteDisabled {
                    by: "unknown".to_owned(),
                    connect_url: "http://rc.test/user".to_owned(),
                }
            ),
            "{error:#}"
        );
        assert!(
            !drive
                .requests()
                .iter()
                .any(|request| request.path.ends_with("/drafts/send")),
            "the send refusal precedes the request: {:?}",
            drive.requests()
        );
        let outbox = harness.shutdown().await;
        assert!(
            !outbox.contains("throttle/google__gmail_send"),
            "refused before capture:\n{outbox}"
        );
        assert!(
            outbox.contains("throttle/google__gmail_draft"),
            "the draft IS captured, so the scan is not vacuous:\n{outbox}"
        );
    }

    /// SABOTAGE-MARKER: demo_d2_draft_then_send_only_with_send_claim
    ///
    /// W4's acceptance shape on the fixture, through the same `handle`
    /// every transport shares: `google__gmail_draft` returns a `draft_id`,
    /// and `google__gmail_send {draft_id}` sends it. Both capture rows are
    /// `effect: write`, attributed to the human and the lease, and no
    /// bearer byte reaches the result or the ledger.
    ///
    /// Arm: return `Ok` from the send arm without consulting the claim ⇒
    /// the `gmail_send_refuses_without_send_claim_before_capture` half
    /// reds.
    #[tokio::test]
    async fn demo_d2_draft_then_send_only_with_send_claim() {
        use super::google_test_support::*;
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;
        let harness = runtime_harness(&drive, "demo-d2", claims_all("files")).await;
        let created = harness
            .call(
                "google__gmail_draft",
                json!({
                    "to":["colleague@example.test"],
                    "subject":"Weekly numbers",
                    "body_markdown":"## Weekly\n\nAttached tomorrow.\n"
                }),
            )
            .await
            .expect("Demo D2 step one: the draft");
        let draft_id = created["draft_id"].as_str().expect("a draft id").to_owned();
        assert_eq!(created["to"], json!(["colleague@example.test"]));
        assert!(created["bytes"].as_u64().is_some_and(|bytes| bytes > 0));

        let sent = harness
            .call("google__gmail_send", json!({"draft_id": draft_id}))
            .await
            .expect("Demo D2 step two: the human said send");
        assert!(sent["message_id"].is_string(), "{sent}");
        assert_eq!(sent["label_ids"], json!(["SENT"]), "{sent}");
        assert!(
            !sent
                .to_string()
                .contains(super::super::integration::testing::FIXTURE_TOKEN),
            "no bearer in the result"
        );

        let outbox = harness.shutdown().await;
        assert!(!outbox.contains(super::super::integration::testing::FIXTURE_TOKEN));
        for name in ["google__gmail_draft", "google__gmail_send"] {
            let event = outbox
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|event| event["canonical"] == format!("throttle/{name}"))
                .unwrap_or_else(|| panic!("{name} was captured:\n{outbox}"));
            assert_eq!(event["effect"], "write", "{name}: {event}");
            assert_eq!(event["actor"]["kind"], "human", "{name}: {event}");
            assert_eq!(event["grant_id"], "lease-user-word-id-1", "{name}: {event}");
        }
    }

    /// SABOTAGE-MARKER: google_read_refuses_before_capture_when_claim_false
    ///
    /// SABOTAGE-MARKER: google_refusal_fields_survive_the_tools_call_wire
    ///
    /// A typed refusal reaches the MCP client through `handle` (the serve
    /// path every transport shares) as its full JSON document, not the bare
    /// code: `integration_write_disabled` keeps `by` and `connect_url`, and
    /// `integration_product_not_connected` keeps `products_required`, and the
    /// Drive-side `export_format_unavailable` / `conversion_unsupported` are
    /// typed documents, not free text. The in-process tests downcast before
    /// the wire and cannot see this loss.
    /// Arm: render `format!("{error:#}")` for every tools/call error ⇒ the
    /// text is the bare code ⇒ the JSON parse or the field asserts fail ⇒ red.
    #[tokio::test]
    async fn google_refusal_fields_survive_the_tools_call_wire() {
        use super::google_test_support::*;
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;

        async fn wire_error(harness: &GoogleHarness, name: &str, arguments: Value) -> Value {
            let request = RequestEnvelope::parse(json!({
                "jsonrpc":"2.0",
                "id":7,
                "method":"tools/call",
                "params":{"name":name,"arguments":arguments}
            }))
            .unwrap();
            let response = harness
                .runtime
                .handle(request, Some(FIRST_ALIAS), "codex", NATIVE_REVISION)
                .await
                .expect("tools/call always answers");
            assert_eq!(response["result"]["isError"], true, "{response}");
            let text = response["result"]["content"][0]["text"]
                .as_str()
                .expect("error text");
            serde_json::from_str(text)
                .unwrap_or_else(|error| panic!("refusal text is not JSON ({error}): {text}"))
        }

        let mut claims = claims_all("files");
        claims.drive_write = false;
        claims.drive_write_disabled_by = Some("team".to_owned());
        let harness = runtime_harness(&drive, "wire-write", claims).await;
        std::fs::write(harness.root.join("a.md"), b"a").unwrap();
        let refusal = wire_error(&harness, "google__drive_import", json!({"path":"a.md"})).await;
        assert_eq!(
            refusal,
            json!({
                "code":"integration_write_disabled",
                "by":"team",
                "connect_url":"http://rc.test/user"
            })
        );
        harness.shutdown().await;

        let mut claims = claims_all("files");
        claims.products.clear();
        let harness = runtime_harness(&drive, "wire-product", claims).await;
        let refusal = wire_error(
            &harness,
            "google__drive_get",
            json!({"file_id":"file-created-1"}),
        )
        .await;
        assert_eq!(
            refusal,
            json!({
                "code":"integration_product_not_connected",
                "connect_url":"http://rc.test/user",
                "products_required":["drive"]
            })
        );
        harness.shutdown().await;
        assert!(drive.requests().is_empty());

        // The Drive-side refusals are typed too: `export_format_unavailable`
        // keeps `mime_type` and `format`, `conversion_unsupported` keeps the
        // supported source list the hub skill tells the agent to pick from.
        let harness = runtime_harness(&drive, "wire-export", claims_all("files")).await;
        let refusal = wire_error(
            &harness,
            "google__drive_export",
            json!({"file_id":"file-created-1","format":"original","dest_path":"x.gdoc"}),
        )
        .await;
        assert_eq!(
            refusal,
            json!({
                "code":"export_format_unavailable",
                "mime_type":"application/vnd.google-apps.document",
                "format":"original"
            })
        );
        std::fs::write(harness.root.join("b.md"), b"b").unwrap();
        let refusal = wire_error(
            &harness,
            "google__drive_import",
            json!({"path":"b.md","convert_to":"presentation"}),
        )
        .await;
        assert_eq!(
            refusal,
            json!({
                "code":"conversion_unsupported",
                "source_mime_type":"text/markdown",
                "convert_to":"presentation",
                "supported":[
                    "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                ]
            })
        );

        // And W4's three: the agent is told WHICH argument to narrow and to
        // WHAT, and which event it has not yet decided about.
        let refusal = wire_error(
            &harness,
            "google__calendar_events",
            json!({"time_min":"2026-01-01T00:00:00Z","time_max":"2026-03-05T00:00:00Z"}),
        )
        .await;
        assert_eq!(
            refusal,
            json!({"code":"window_too_wide","argument":"time_max","max_days":62})
        );
        let refusal = wire_error(
            &harness,
            "google__calendar_freebusy",
            json!({
                "emails": (0..21).map(|i| format!("p{i}@example.test")).collect::<Vec<_>>(),
                "time_min":"2026-09-01T00:00:00Z",
                "time_max":"2026-09-02T00:00:00Z"
            }),
        )
        .await;
        assert_eq!(
            refusal,
            json!({"code":"too_many_items","argument":"emails","max":20})
        );
        let refusal = wire_error(
            &harness,
            "google__calendar_event_delete",
            json!({"event_id":"event-weekly-20260907T090000Z"}),
        )
        .await;
        assert_eq!(
            refusal,
            json!({
                "code":"recurring_scope_required",
                "event_id":"event-weekly-20260907T090000Z"
            })
        );
        harness.shutdown().await;
    }

    /// A cached lease is not permission for every tool: with
    /// `claims.drive_read == false` a Drive read refuses TYPED and writes no
    /// capture event; with `drive_write == false` an import refuses
    /// `integration_write_disabled{by}` where `by` is the platform's
    /// provenance (`org` here) and `unknown` when the lease carries none —
    /// never a guessed `user`; without the Drive product it is
    /// `integration_product_not_connected`.
    /// Arms: move `record_call` above the pre-capture step ⇒ the refused call
    /// is captured ⇒ red; hardcode `by` ⇒ the `org`/`unknown` rows red.
    #[tokio::test]
    async fn google_read_refuses_before_capture_when_claim_false() {
        use super::google_test_support::*;
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;
        let mut claims = claims_all("files");
        claims.drive_read = false;
        let harness = runtime_harness(&drive, "claim-read", claims).await;
        let error = harness
            .call("google__drive_search", json!({"query":"weekly"}))
            .await
            .expect_err("no read claim");
        let refusal = error
            .downcast_ref::<super::super::integration::IntegrationRefusal>()
            .expect("typed");
        assert_eq!(refusal.code(), "integration_product_not_connected");
        harness
            .call("google__status", json!({}))
            .await
            .expect("status is exempt");
        assert!(drive.requests().is_empty());
        let outbox = harness.shutdown().await;
        assert!(
            !outbox.contains("throttle/google__drive_search"),
            "a claim refusal must not manufacture a capture event:\n{outbox}"
        );
        assert!(
            outbox.contains("throttle/google__status"),
            "the dispatched call IS captured, so the scan is not vacuous"
        );

        for (provenance, expected_by) in [(Some("org"), "org"), (None, "unknown")] {
            let mut claims = claims_all("files");
            claims.drive_write = false;
            claims.drive_write_disabled_by = provenance.map(str::to_owned);
            let harness =
                runtime_harness(&drive, &format!("claim-write-{expected_by}"), claims).await;
            std::fs::write(harness.root.join("a.md"), b"a").unwrap();
            let error = harness
                .call("google__drive_import", json!({"path":"a.md"}))
                .await
                .expect_err("no write claim");
            assert_eq!(
                error.downcast_ref::<super::super::integration::IntegrationRefusal>(),
                Some(
                    &super::super::integration::IntegrationRefusal::IntegrationWriteDisabled {
                        by: expected_by.to_owned(),
                        connect_url: "http://rc.test/user".to_owned(),
                    }
                )
            );
        }

        let mut claims = claims_all("files");
        claims.products.clear();
        let harness = runtime_harness(&drive, "claim-product", claims).await;
        let error = harness
            .call("google__drive_get", json!({"file_id":"file-created-1"}))
            .await
            .expect_err("drive not connected");
        assert_eq!(
            error.downcast_ref::<super::super::integration::IntegrationRefusal>(),
            Some(
                &super::super::integration::IntegrationRefusal::IntegrationProductNotConnected {
                    connect_url: "http://rc.test/user".to_owned(),
                    products_required: vec!["drive".to_owned()],
                }
            )
        );
    }

    /// SABOTAGE-MARKER: google_call_stamps_human_actor_and_lease_grant_before_capture
    ///
    /// Demo D1's evidence shape on the fixture: `google__drive_import` of
    /// `reports/weekly.md` as a Doc returns a `web_view_link`, and its
    /// capture row carries `effect: write`, `actor.kind: human`,
    /// `grant_id` = the lease id, and none of the bearer's bytes.
    #[tokio::test]
    async fn google_call_stamps_human_actor_and_lease_grant_before_capture() {
        use super::google_test_support::*;
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;
        let harness = runtime_harness(&drive, "d1", claims_all("files")).await;
        std::fs::create_dir_all(harness.root.join("reports")).unwrap();
        std::fs::write(harness.root.join("reports/weekly.md"), b"# Weekly\n").unwrap();
        let result = harness
            .call(
                "google__drive_import",
                json!({"path":"reports/weekly.md","convert_to":"document"}),
            )
            .await
            .expect("Demo D1 on the fixture");
        assert!(result["web_view_link"]
            .as_str()
            .is_some_and(|l| l.starts_with("https://")));
        let outbox = harness.shutdown().await;
        assert!(!outbox.contains(super::super::integration::testing::FIXTURE_TOKEN));
        let events = outbox
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|e| e["canonical"] == "throttle/google__drive_import")
            .collect::<Vec<_>>();
        assert!(!events.is_empty(), "the import was captured:\n{outbox}");
        for event in &events {
            assert_eq!(event["effect"], "write", "{event}");
            assert_eq!(event["actor"]["kind"], "human", "{event}");
            assert_eq!(event["actor"]["id"], "user-word-id-1", "{event}");
            assert_eq!(event["grant_id"], "lease-user-word-id-1", "{event}");
        }
    }

    /// SABOTAGE-MARKER: disclosure_meta_with_google_present
    ///
    /// The sixteen Google tools still do not cross the automatic disclosure
    /// threshold, and `tools_describe` lists all sixteen on a bound
    /// workspace. The threshold assertion is the one that would catch a W4
    /// family that grew past what a harness will show without disclosure.
    #[tokio::test]
    async fn disclosure_meta_with_google_present() {
        use super::google_test_support::*;
        let google = builtin_tools(true, false, false, true)
            .unwrap()
            .into_iter()
            .filter(|tool| tool.wire_name.starts_with("google__"))
            .map(|tool| tool.canonical)
            .collect::<Vec<_>>();
        assert_eq!(google.len(), 16);
        assert!(
            google.len() <= default_threshold_for_test(),
            "the family must stay under the automatic disclosure threshold ({})",
            default_threshold_for_test()
        );
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;
        let harness = runtime_harness(&drive, "disclosure", claims_all("files")).await;
        let described = harness
            .runtime
            .call(
                META_DESCRIBE,
                json!({"canonical": google}),
                Some(FIRST_ALIAS),
                "codex",
                NATIVE_REVISION,
                None,
            )
            .await
            .expect("tools_describe lists the family");
        assert_eq!(described["tools"].as_array().unwrap().len(), 16);
        harness.shutdown().await;
    }

    /// SABOTAGE-MARKER: hub_ritual_step_one_names_describe_on_the_fixture_runtime
    ///
    /// The bundled hub's LITERAL step-1 name list, parsed out of the
    /// embedded corpus, goes through `tools_describe` on a bound fixture
    /// runtime and answers all sixteen — so the skill and the gateway
    /// cannot drift apart. With W4 landed there is no longer an
    /// unadvertised block at all, and the hub must not keep one: a "not yet
    /// advertised" list naming tools this build DOES advertise would teach
    /// the agent not to use them.
    ///
    /// Arm: drop one name from the hub's step-1 block ⇒ the count reds;
    /// add a name the build does not advertise ⇒ the describe bails as a
    /// whole ⇒ red.
    #[tokio::test]
    async fn hub_ritual_step_one_names_describe_on_the_fixture_runtime() {
        use super::google_test_support::*;
        let hub = super::super::skills::GOOGLE_WORKSPACE_TOOLS.files[0].1;
        // Verbatim: the lines the agent copies ARE the canonical names sent.
        let step_one =
            super::super::skills::hub_fenced_names(hub, "## The three-call disclosure ritual");
        assert_eq!(step_one.len(), 16);
        assert!(
            !hub.contains("Not yet advertised"),
            "W4 advertises the whole family; the hub keeps no unadvertised block"
        );
        let drive = super::super::google::fixture::imp::DriveFixture::start().await;
        let harness = runtime_harness(&drive, "hub-ritual", claims_all("files")).await;
        let described = harness
            .runtime
            .call(
                META_DESCRIBE,
                json!({"canonical": step_one}),
                Some(FIRST_ALIAS),
                "codex",
                NATIVE_REVISION,
                None,
            )
            .await
            .expect("the hub's literal step 1 describes on this build");
        let tools = described["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 16, "{described}");
        assert!(drive.requests().is_empty(), "describe never reaches Google");
        harness.shutdown().await;
    }

    fn default_threshold_for_test() -> usize {
        super::super::registry::GatewayConfig::default().disclosure_threshold_tools
    }

    #[test]
    fn native_workspace_families_require_a_bound_workspace_and_their_authority() {
        let names = |workspace_bound, capacity_available, credential_available| {
            builtin_tools(
                workspace_bound,
                capacity_available,
                credential_available,
                false,
            )
            .unwrap()
            .into_iter()
            .map(|tool| tool.wire_name)
            .collect::<BTreeSet<_>>()
        };

        let global = names(false, true, true);
        assert!(!global.iter().any(|name| name.starts_with("governance__")));
        assert!(!global.iter().any(|name| name.starts_with("capacity__")));
        assert!(!global.iter().any(|name| name.starts_with("credential__")));

        let workspace = names(true, false, false);
        assert!(workspace.iter().any(|name| name == "governance__summary"));
        assert!(!workspace.iter().any(|name| name.starts_with("capacity__")));
        // Without an installed lease backend the credential family is inert.
        assert!(!workspace
            .iter()
            .any(|name| name.starts_with("credential__")));

        let reserved_workspace = names(true, true, false);
        assert!(reserved_workspace
            .iter()
            .any(|name| name == "governance__summary"));
        assert!(reserved_workspace
            .iter()
            .any(|name| name == "capacity__capabilities"));
        assert!(!reserved_workspace
            .iter()
            .any(|name| name.starts_with("credential__")));

        let credential_workspace = names(true, false, true);
        assert!(credential_workspace
            .iter()
            .any(|name| name == "credential__authorities"));
        assert!(credential_workspace
            .iter()
            .any(|name| name == "credential__lease"));
    }

    #[test]
    fn team_catalog_cache_keys_are_isolated_by_full_authority_actor_and_session() {
        let definition = super::super::registry::ServerDefinition {
            id: "demo".to_owned(),
            alias: None,
            transport: super::super::registry::Transport::Stdio,
            command: Some("demo".to_owned()),
            args: Vec::new(),
            url: None,
            cwd: None,
            env: BTreeMap::new(),
            secret_env: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            oauth: None,
            visibility: super::super::registry::DefinitionVisibility {
                global: false,
                workspaces: BTreeSet::from(["calm-river-owl".to_owned()]),
            },
            authorities: BTreeSet::from([
                "550e8400-e29b-41d4-a716-446655440000".to_owned(),
                "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned(),
            ]),
            default_effect: EffectClass::Read,
            allow_exec: false,
            enabled: true,
            always_advertise: false,
            allowed_tools: BTreeSet::new(),
            concurrency: 1,
            call_timeout_ms: 1_000,
            spawn_timeout_ms: 1_000,
            idle_reap_ms: 1_000,
            isolation: super::super::registry::Isolation::Shared,
            protocol_versions: vec![NATIVE_REVISION.to_owned()],
            tool_policies: Vec::new(),
            catalog_package: None,
            reviewed_tools: Vec::new(),
        };
        let server = ResolvedServer {
            definition,
            wire_alias: "demo".to_owned(),
            scope: super::super::registry::ServerScope::Global,
            shadows: None,
            definition_digest: "a".repeat(64),
            workspace_digest: Some("b".repeat(64)),
            allowed_tools: BTreeSet::new(),
            effect_ceiling: None,
            always_advertise: false,
        };
        let team_a = super::super::team::fixture_team_grant(
            "550e8400-e29b-41d4-a716-446655440000",
            "11111111-2222-4333-8444-555555555555",
            "session-a",
        );
        let team_b = super::super::team::fixture_team_grant(
            "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            "66666666-7777-4888-8999-aaaaaaaaaaaa",
            "session-b",
        );
        assert_ne!(
            catalog_cache_key(&server, Some("calm-river-owl"), "machine", Some(&team_a)),
            catalog_cache_key(&server, Some("calm-river-owl"), "machine", Some(&team_b))
        );
    }

    #[tokio::test]
    async fn team_notifications_verify_and_workspace_mismatch_does_not_burn_nonce() {
        let root = std::env::temp_dir().join(format!(
            "tool-runtime-team-notification-{}",
            uuid::Uuid::new_v4()
        ));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"));
        paths.state = root.join("state/tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        std::fs::write(
            &paths.operator,
            format!(
                "schema = \"{}\"\nversion = 1\n\n[gateway]\nenabled = true\nlisten = \"127.0.0.1:18083\"\ndisclosure = \"meta\"\n",
                super::super::registry::REGISTRY_SCHEMA
            ),
        )
        .unwrap();
        let binding = super::super::registry::RegistryStateStore::new(paths.state.clone())
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        let tokens = throttle_base::ManagedLocalClientTokens::establish().unwrap();
        let mut runtime = GatewayRuntime::load(paths, config_dir.join("config.toml"), tokens)
            .unwrap()
            .unwrap();
        let signing = SigningKey::from_bytes(&[9; 32]);
        let verifier =
            TeamGrantVerifier::for_tests_at(signing.verifying_key().as_bytes(), 16, 8 * 1024)
                .unwrap();
        Arc::get_mut(&mut runtime.inner).unwrap().team_grants = Some(verifier);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let list_token = team_token(&signing, &binding.workspace_key, "list-nonce", now + 600);
        let list = RequestEnvelope::parse(json!({
            "jsonrpc":"2.0",
            "id":0,
            "method":"tools/list"
        }))
        .unwrap();
        let listed = runtime
            .handle_team(list, "calm-river-owl", "test", "2024-11-05", &list_token)
            .await
            .unwrap();
        assert_eq!(listed["result"]["tools"], json!([]));
        assert!(!listed.to_string().contains("tools_search"));

        let token = team_token(&signing, &binding.workspace_key, "route-nonce", now + 600);
        let notification = RequestEnvelope::parse(json!({
            "jsonrpc":"2.0",
            "method":"notifications/initialized"
        }))
        .unwrap();
        assert!(runtime
            .handle_team(
                notification.clone(),
                "wrong-workspace",
                "test",
                "2024-11-05",
                &token
            )
            .await
            .is_none());
        assert!(runtime
            .handle_team(notification, "calm-river-owl", "test", "2024-11-05", &token)
            .await
            .is_none());
        let replay = RequestEnvelope::parse(json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"ping"
        }))
        .unwrap();
        assert!(runtime
            .handle_team(replay, "calm-river-owl", "test", "2024-11-05", &token)
            .await
            .unwrap()
            .to_string()
            .contains("already used"));
        runtime.shutdown().await;
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn missing_native_mutation_grant_refuses_before_capture() {
        let root = std::env::temp_dir().join(format!(
            "tool-runtime-native-grant-{}",
            uuid::Uuid::new_v4()
        ));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"));
        paths.state = root.join("state/tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        std::fs::write(
            &paths.operator,
            format!(
                "schema = \"{}\"\nversion = 1\n\n[gateway]\nenabled = true\nlisten = \"127.0.0.1:18083\"\n",
                super::super::registry::REGISTRY_SCHEMA
            ),
        )
        .unwrap();
        super::super::registry::RegistryStateStore::new(paths.state.clone())
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        let tokens = throttle_base::ManagedLocalClientTokens::establish().unwrap();
        let runtime = GatewayRuntime::load(paths.clone(), config_dir.join("config.toml"), tokens)
            .unwrap()
            .unwrap();
        let request = RequestEnvelope::parse(json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"tools/call",
            "params":{
                "name":"governance__capability_create",
                "arguments":{}
            }
        }))
        .unwrap();
        let response = runtime
            .handle(request, Some("calm-river-owl"), "test", "2024-11-05")
            .await
            .unwrap();
        assert!(response.to_string().contains("lacks operator grant"));
        let capture = runtime.status().capture_outbox;
        runtime.shutdown().await;
        assert!(std::fs::read(capture).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    /// Build a gateway with a bound workspace and an injected counting lease
    /// backend, optionally pre-granting `credential:lease` before load so the
    /// snapshot admits the mutation. Returns the runtime, the mint counter, the
    /// capture outbox path, and the temp root to clean up.
    async fn credential_runtime(
        grant_credential_lease: bool,
    ) -> (
        GatewayRuntime,
        Arc<std::sync::atomic::AtomicUsize>,
        PathBuf,
        PathBuf,
    ) {
        let root =
            std::env::temp_dir().join(format!("tool-runtime-credential-{}", uuid::Uuid::new_v4()));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"));
        paths.state = root.join("state/tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        std::fs::write(
            &paths.operator,
            format!(
                "schema = \"{}\"\nversion = 1\n\n[gateway]\nenabled = true\nlisten = \"127.0.0.1:18083\"\n",
                super::super::registry::REGISTRY_SCHEMA
            ),
        )
        .unwrap();
        let store = super::super::registry::RegistryStateStore::new(paths.state.clone());
        store
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        if grant_credential_lease {
            store
                .set_workspace_grant("calm-river-owl", "credential:lease", true)
                .unwrap();
        }
        let tokens = throttle_base::ManagedLocalClientTokens::establish().unwrap();
        let mut runtime = GatewayRuntime::load(paths, config_dir.join("config.toml"), tokens)
            .unwrap()
            .unwrap();
        let backend = Arc::new(super::super::credential::testing::CountingLeaseBackend::new());
        let mints = Arc::clone(&backend.mints);
        Arc::get_mut(&mut runtime.inner).unwrap().credential =
            Some(super::super::credential::CredentialMcp::new(backend));
        let capture = runtime.status().capture_outbox;
        (runtime, mints, capture, root)
    }

    #[tokio::test]
    async fn missing_credential_lease_grant_refuses_before_mint_and_capture() {
        use std::sync::atomic::Ordering;

        let call = |authority: &str| {
            RequestEnvelope::parse(json!({
                "jsonrpc":"2.0",
                "id":1,
                "method":"tools/call",
                "params":{"name":"credential__lease","arguments":{"authority":authority}}
            }))
            .unwrap()
        };

        // Ungranted: the mutation is refused before the backend is asked to mint
        // and before any call event is captured.
        let (runtime, mints, capture, root) = credential_runtime(false).await;
        let refused = runtime
            .handle(
                call("workspace:read"),
                Some("calm-river-owl"),
                "test",
                "2024-11-05",
            )
            .await
            .unwrap();
        assert!(refused.to_string().contains("lacks operator grant"));
        runtime.shutdown().await;
        assert_eq!(mints.load(Ordering::SeqCst), 0);
        assert!(std::fs::read(&capture).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(root);

        // Sabotage arm: flip only the grant. Now the same call mints exactly
        // once and the write path records a call event — proving the grant
        // string `credential:lease` is the load-bearing gate, not incidental.
        let (runtime, mints, capture, root) = credential_runtime(true).await;
        let minted = runtime
            .handle(
                call("workspace:read"),
                Some("calm-river-owl"),
                "test",
                "2024-11-05",
            )
            .await
            .unwrap();
        assert!(
            minted["result"]["content"].to_string().contains("handle")
                || minted.to_string().contains("lease-handle:")
        );
        assert!(!minted.to_string().contains("lacks operator grant"));
        runtime.shutdown().await;
        assert_eq!(mints.load(Ordering::SeqCst), 1);
        let captured = std::fs::read_to_string(&capture).unwrap();
        assert!(!captured.is_empty());
        // End-to-end redaction: no lease material reaches the capture ledger.
        assert!(!captured.contains(super::super::credential::testing::LEASE_MATERIAL_CANARY));
        let _ = std::fs::remove_dir_all(root);
    }

    /// Load a gateway whose PRODUCTION cupboard credential backend is auto-wired
    /// from the managed-local bearer (no injected test double), optionally
    /// pre-granting `credential:lease`. Returns the runtime, the exact bearer it
    /// leases (so a test can prove it never leaks), the capture outbox, and the
    /// temp root to clean up.
    async fn production_credential_runtime(
        grant_credential_lease: bool,
    ) -> (GatewayRuntime, String, PathBuf, PathBuf) {
        let root =
            std::env::temp_dir().join(format!("tool-runtime-cupboard-{}", uuid::Uuid::new_v4()));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(&config_dir).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"));
        paths.state = root.join("state/tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        // `disclosure = "full"` so `list_effective` returns the whole advertised
        // set directly: the combined native families exceed the default meta
        // threshold, which would otherwise hide them behind meta search.
        std::fs::write(
            &paths.operator,
            format!(
                "schema = \"{}\"\nversion = 1\n\n[gateway]\nenabled = true\nlisten = \"127.0.0.1:18083\"\ndisclosure = \"full\"\n",
                super::super::registry::REGISTRY_SCHEMA
            ),
        )
        .unwrap();
        let store = super::super::registry::RegistryStateStore::new(paths.state.clone());
        store
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        if grant_credential_lease {
            store
                .set_workspace_grant("calm-river-owl", "credential:lease", true)
                .unwrap();
        }
        let tokens = throttle_base::ManagedLocalClientTokens::establish().unwrap();
        // The wire leases exactly this bearer; capture it so the redaction
        // assertions below hunt for the real secret, not a canary stand-in.
        let bearer = tokens.bridge().to_owned();
        let runtime = GatewayRuntime::load(paths, config_dir.join("config.toml"), tokens)
            .unwrap()
            .unwrap();
        let capture = runtime.status().capture_outbox;
        (runtime, bearer, capture, root)
    }

    #[tokio::test]
    async fn production_cupboard_backend_advertises_and_leases_a_redacted_working_handle() {
        // The wire installs the cupboard backend from the managed-local bearer,
        // so a bound, granted workspace both SEES and can USE the family without
        // any injected test double.
        let (runtime, bearer, capture, root) = production_credential_runtime(true).await;
        assert!(!bearer.is_empty());

        // Advertised on the bound workspace.
        let advertised = runtime
            .list_effective(Some("calm-river-owl"), "test")
            .await
            .unwrap();
        assert!(advertised.to_string().contains("credential__lease"));

        // Leases a real, opaque handle for the cupboard's `bw:workspace` authority.
        let request = RequestEnvelope::parse(json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"tools/call",
            "params":{"name":"credential__lease","arguments":{"authority":"bw:workspace"}}
        }))
        .unwrap();
        let leased = runtime
            .handle(request, Some("calm-river-owl"), "test", "2024-11-05")
            .await
            .unwrap();
        assert!(leased.to_string().contains("credlease:"));
        assert!(!leased.to_string().contains("lacks operator grant"));
        // The managed-local bearer never appears in the tool result...
        assert!(!leased.to_string().contains(&bearer));

        runtime.shutdown().await;
        // ...nor in the capture ledger.
        let captured = std::fs::read_to_string(&capture).unwrap();
        assert!(!captured.is_empty());
        assert!(!captured.contains(&bearer));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn production_cupboard_backend_refuses_an_ungranted_workspace_before_capture() {
        // Without the credential:lease grant the production family refuses before
        // the cupboard is asked to mint and before any event is captured — the
        // grant string is the load-bearing gate (ablation: dropping the
        // `BuiltinProvider::Credential => "credential:lease"` arm in
        // `authorize_builtin` makes this mint instead of refuse).
        let (runtime, bearer, capture, root) = production_credential_runtime(false).await;
        assert!(!bearer.is_empty());
        let request = RequestEnvelope::parse(json!({
            "jsonrpc":"2.0",
            "id":1,
            "method":"tools/call",
            "params":{"name":"credential__lease","arguments":{"authority":"bw:workspace"}}
        }))
        .unwrap();
        let refused = runtime
            .handle(request, Some("calm-river-owl"), "test", "2024-11-05")
            .await
            .unwrap();
        assert!(refused.to_string().contains("lacks operator grant"));
        runtime.shutdown().await;
        assert!(std::fs::read(&capture).unwrap().is_empty());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn compatibility_views_remap_or_flatten_without_changing_canonical_identity() {
        let remapped = super::super::registry::CompatibilityView {
            attachment: "legacy".to_owned(),
            workspace: None,
            server_aliases: BTreeMap::from([("vibelord-beyond-work".to_owned(), "bw".to_owned())]),
            flatten_server: None,
            deprecated: true,
        };
        assert_eq!(
            compatibility_wire_name(Some(&remapped), "vibelord-beyond-work", "bw_run").unwrap(),
            "bw__bw_run"
        );
        let flattened = super::super::registry::CompatibilityView {
            attachment: "workblock-factory".to_owned(),
            workspace: None,
            server_aliases: BTreeMap::new(),
            flatten_server: Some("workblock-factory".to_owned()),
            deprecated: true,
        };
        assert_eq!(
            compatibility_wire_name(Some(&flattened), "workblock-factory", "wf_build").unwrap(),
            "wf_build"
        );
        assert!(compatibility_allows_server(
            Some(&flattened),
            "workblock-factory"
        ));
        assert!(!compatibility_allows_server(Some(&flattened), "linear"));
    }

    #[test]
    fn resource_uri_namespace_is_bounded_and_reversible() {
        let upstream = "file:///workspace/report.md?revision=one";
        let gateway = gateway_resource_uri("docs", upstream).unwrap();
        assert!(gateway.starts_with("throttle-resource://docs/"));
        assert_eq!(
            parse_gateway_resource_uri(&gateway).unwrap(),
            ("docs".to_owned(), upstream.to_owned())
        );
        assert!(parse_gateway_resource_uri("file:///unmediated").is_err());
    }

    #[test]
    fn prompt_namespace_and_unsupported_pair_errors_are_explicit() {
        assert_eq!(
            parse_gateway_prompt_name("docs__summarize").unwrap(),
            ("docs".to_owned(), "summarize".to_owned())
        );
        assert!(parse_gateway_prompt_name("summarize").is_err());
        let encoded = gateway_prompt_name("docs", "review__change").unwrap();
        assert_eq!(
            parse_gateway_prompt_name(&encoded).unwrap(),
            ("docs".to_owned(), "review__change".to_owned())
        );
        let error =
            unsupported_pair_error(json!(7), "resources/subscribe", "2026-07-28", "2024-11-05");
        assert_eq!(error["error"]["code"], -32042);
        assert_eq!(error["error"]["data"]["downstreamRevision"], "2024-11-05");
    }
}
