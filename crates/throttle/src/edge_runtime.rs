//! The edge boot seam — the daemon's one typed composition root.
//!
//! # Why this module exists
//!
//! Until Phase 0.5 the daemon was composed by `cli::serve_all_providers`: a
//! PRIVATE function inside the CLI that read its identity AMBIENTLY from
//! process-global path helpers (`crate::config::state_path()`,
//! `throttle_base::write_pid_locked()`, …). Two facts made that shape
//! untenable for the 1.0 release candidate.
//!
//! 1. **A second product must compose the same logic.** The RC runs as a
//!    sibling product on the operator's own machine, beside the production
//!    daemon, for the whole evolution (`docs/v1/plans/03-release-candidate-slice.md`).
//!    A private function cannot be called by an RC binary, and copying it
//!    would fork the composition — two roots drifting apart is precisely the
//!    failure the single-product 1.0 decision exists to avoid.
//! 2. **A composition that reads ambient globals cannot be told who it is.**
//!    An RC boot calling `crate::config::state_path()` would find
//!    PRODUCTION's state directory, whatever identity it believed it had. The
//!    disjointness Phase 0.4 reserved would be reserved on paper only.
//!
//! So the composition moved here, behind one public entry point
//! [`serve`], and its identity became an INPUT: [`EdgeBoot`] carries the
//! [`ProductIdentity`] and the [`RuntimePaths`] the daemon will use, and
//! `serve` derives every path it writes from them. Production and the RC then
//! run the SAME binary logic under DIFFERENT identities, which is the whole
//! point of the seam.
//!
//! # What did NOT move
//!
//! Routing behaviour. `AppState`, the handlers, translation, the
//! router/AIMD/cooldown/spill actuator, provider code, Reserved Capacity, and
//! every money store stay in their existing owners. There is still exactly one
//! runtime owner. This module composes; it does not decide.
//!
//! # The equivalence contract
//!
//! The moved body retains the composition markers its detectors anchor on:
//! DEF-321's fallible-listener-setup boundary and startup-failure owner
//! cleanup, DEF-318/350's normal cleanup and finalization order, DEF-563's
//! post-bind supervision-gated pidfile write, and DEF-504's custody deny-call.
//! Exactly four plumbing
//! substitutions were made, each recorded at its site:
//!
//! | was | is |
//! | --- | --- |
//! | `ManagedLocalClientTokens::establish()?` as serve's first statement | performed by [`EdgeBoot::establish_production`], handed to `serve` |
//! | `CancellationToken::new()` created inside serve | created by the boot constructor, carried on [`EdgeBoot::shutdown`] |
//! | `crate::config::state_path()` (one surviving state-engine use after reconciler retirement) | `paths.state_file()` |
//! | `write_pid()` → `write_pid_locked()` | `write_pid_locked_at(&paths)` |
//!
//! The first is the ONE deliberate ordering change in the lane: token
//! establishment happens the width of a constructor earlier, on the same
//! path, still after config/state load and still before any listener bind. It
//! is called out here because a silent ordering change in a composition root
//! is exactly the kind of thing that is invisible until it is a production
//! incident. The other three are identity-explicit spellings of the same
//! derivation and produce byte-identical paths under
//! [`PRODUCTION_IDENTITY`](throttle_base::product::PRODUCTION_IDENTITY).
//!
//! `tests/edge_runtime_shared_entry.rs` holds the seam's structural contract:
//! one composition root, no ambient identity read inside it, and no second
//! one anywhere under `src/`.

use anyhow::{bail, Context as _};
use throttle_base::product::{ProductIdentity, RuntimePaths};

/// Where a composed daemon sends its usage/telemetry stream.
///
/// Production composes its Supabase/relay sinks from config inside [`serve`],
/// byte-identically to before, under [`UsageSinkPolicy::FromConfig`]. The
/// [`UsageSinkPolicy::Platform`] variant carries the RC composition's concrete
/// edge→Platform usage-fact sink (RESCOPED 1.4-E): a boxed
/// [`crate::usage_fact::UsageFactSink`] the RC binary supplies, so the edge
/// stays platform-free while the composing crate owns identity resolution and
/// delivery. The variant is not `Copy`/`Eq` because it holds a trait object;
/// `Debug` is written by hand for the same reason.
///
/// Who selects which (analytics program W1): the production daemon always
/// boots `FromConfig` — `serve` resolves it to `None` and every record site's
/// `if let Some(sink)` stays cold, byte-identical to before W1. The RC agent
/// (`apps/throttle-rc/src/agent.rs::compose_boot`) boots `Platform` ONLY when
/// its `[agent.usage_producer] enabled = true` flag is set; the flag defaults
/// to `false`, so on every real install today the RC agent also boots
/// `FromConfig` and no fact leaves the edge. The seam is LANDED-BUT-INERT by
/// default; the driver is the operator setting the flag (design §12, gate 3)
/// once `usage.facts` partitions exist on the deployment.
///
/// The SEC-01 raw quota-observation sink (`crate::quota_observation`) is
/// deliberately NOT a variant here and not an `EdgeBoot` field: it attaches to
/// the store itself, through `StateStore::attach_quota_observation_sink`, so
/// every `scoped()` pool clone shares it. INERT in E1 — no composition calls
/// it. Driver: wave E2's `apps/throttle-rc/src/agent.rs::compose_boot`, after
/// `StateStore::load`, delivering through the same RC producer as the facts.
#[derive(Clone)]
pub enum UsageSinkPolicy {
    /// Compose the sinks the loaded configuration describes.
    FromConfig,
    /// Deliver usage facts — one per completed request at every record site,
    /// one `Refusal` per header-stage rejected attempt — to the caller-supplied
    /// sink, in addition to the config-described sinks. The concrete
    /// implementation is the RC composition's Platform sink; the edge never
    /// names it.
    Platform(crate::usage_fact::SharedUsageFactSink),
}

impl std::fmt::Debug for UsageSinkPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::FromConfig => f.write_str("FromConfig"),
            Self::Platform(_) => f.write_str("Platform(..)"),
        }
    }
}

/// Which execution authority the composed daemon consults for the
/// `x-throttle-attempt` carrier (card P2.3; the [`UsageSinkPolicy`] seam
/// pattern).
///
/// Production composes [`ExecutionAuthorityPolicy::None`]: the deployed
/// daemon issues no grants and holds no fence knowledge, so a request that
/// CARRIES the header is refused `503 authority_unavailable` before any
/// account selection (fail closed), and a request without it is byte-for-byte
/// the pre-P2.3 path. The RC composition boots
/// [`ExecutionAuthorityPolicy::Verifier`] with its concrete authority (the
/// deployment-key verifier plus the platform fence feed); the edge never
/// names it. Not `Copy`/`Eq` because it holds a trait object; `Debug` is
/// written by hand for the same reason.
#[derive(Clone)]
pub enum ExecutionAuthorityPolicy {
    /// Compose no authority: carriers are refused, plain traffic unchanged.
    None,
    /// Consult this authority before pool admission on every carried request.
    Verifier(crate::execution_grant::SharedExecutionAuthority),
}

impl std::fmt::Debug for ExecutionAuthorityPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Verifier(_) => f.write_str("Verifier(..)"),
        }
    }
}

/// Where a composed daemon gets per-user integration credentials.
///
/// The [`UsageSinkPolicy`] shape, for the same reason: it carries a trait
/// object, so it is neither `Copy` nor `Eq`, and its `Debug` is written by
/// hand — a derived one would render the source's innards into every boot log
/// that formats an `EdgeBoot`.
///
/// Who selects which: the DEPLOYED production daemon always boots
/// [`IntegrationCredentialPolicy::None`] —
/// [`EdgeBoot::establish_production`] says so in as many words — so the
/// `google__*` tool family is ABSENT from its view by construction, `oauth:`
/// credential references keep their historic fail-closed refusal, and no
/// refresher task is spawned. The RC agent
/// (`apps/throttle-rc/src/agent.rs::compose_boot`) boots `Platform` only when
/// exactly one stored session resolves its server.
///
/// LANDED-BUT-INERT on the classic daemon by design. In a real RC deployment
/// the refresher runs on an agent boot that ALSO composed a tool gateway (a
/// generated `tool-registry.toml` whose listen the fence admits — the gateway
/// is the only consumer of a lease, so `serve` starts no refresher without
/// one). What it then mints depends on the HUMAN, not on this code: nothing
/// until O-G4 (KEK, migration 0034, role grant), and after that one lease per
/// connection the human has connected AND left agent access on for. Note what
/// is NOT in that precondition: `tools bind`/`tools grant` govern which
/// WORKSPACE may call the family, not whether a lease is minted, so do not
/// read them as a mint fence.
#[derive(Clone)]
pub enum IntegrationCredentialPolicy {
    /// No source. The family is absent; nothing is spawned.
    None,
    /// The RC composition's platform-backed lease source.
    Platform(std::sync::Arc<dyn crate::tool_gateway::integration::IntegrationLeaseSource>),
}

impl std::fmt::Debug for IntegrationCredentialPolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Platform(_) => f.write_str("Platform(..)"),
        }
    }
}

/// Why a composed gateway listener was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewayListenRefusal {
    /// The listen string the registry asked for.
    pub listen: String,
    /// The production default port it collided with.
    pub port: u16,
    /// The identity that tried to bind it.
    pub identity: &'static str,
}

impl std::fmt::Display for GatewayListenRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "product `{}` may not listen on `{}`: port {} is a production default",
            self.identity, self.listen, self.port
        )
    }
}

/// May this identity bind this gateway listener?
///
/// Refuses IFF the boot is NOT the production identity AND the requested port
/// is one of production's defaults. Both halves are load-bearing:
///
/// * Without the port test it would refuse every non-production gateway,
///   including the RC one on its own `28083`.
/// * Without the IDENTITY test it would refuse the DEPLOYED daemon's own
///   gateway. `serve` is the one boot seam for both binaries, and the classic
///   daemon's only registry writer emits `DEFAULT_LISTEN` — `127.0.0.1:18083`
///   — so an unconditional rule would silently disable the tool gateway on
///   every installed host. `classic_gateway_on_production_default_listen_is_not_refused`
///   is the pin that keeps that from happening.
///
/// It mirrors the RC-only scope of
/// `apps/throttle-rc/src/agent.rs::resolve` → `PortCollidesWithProduction`.
/// A pure function of two values, so it is testable without booting anything.
pub fn gateway_listen_admitted(
    identity: &'static ProductIdentity,
    listen: &str,
) -> Result<(), GatewayListenRefusal> {
    // VALUE equality, deliberately not `std::ptr::eq`. `PRODUCTION_IDENTITY`
    // is a `const`, so every `&PRODUCTION_IDENTITY` is a fresh inlined
    // temporary with its own address: a pointer compare here is ALWAYS false,
    // which would have made this fence refuse the deployed daemon's own
    // gateway on every host. `classic_gateway_on_production_default_listen_is_not_refused`
    // caught exactly that while this function was first written with
    // `std::ptr::eq`.
    if *identity == throttle_base::product::PRODUCTION_IDENTITY {
        return Ok(());
    }
    let port = listen
        .rsplit(':')
        .next()
        .and_then(|port| port.parse::<u16>().ok());
    let Some(port) = port else {
        // An unparseable listen is the registry loader's problem, not this
        // fence's; it refuses nothing it cannot name.
        return Ok(());
    };
    if throttle_base::product::PRODUCTION_IDENTITY
        .default_ports
        .all()
        .contains(&port)
    {
        return Err(GatewayListenRefusal {
            listen: listen.to_owned(),
            port,
            identity: identity.app_name,
        });
    }
    Ok(())
}

/// Everything the daemon composition needs, supplied by its caller.
///
/// The fields are public because the second caller — the Phase 0.6 RC binary
/// — must be able to build one without new plumbing, which is the property
/// the whole seam exists to provide.
pub struct EdgeBoot {
    /// Which product this daemon IS. Not decoration: [`serve`] refuses a boot
    /// whose paths were derived from a different identity.
    pub identity: &'static ProductIdentity,
    /// The booted product's own version (its crate's `CARGO_PKG_VERSION`:
    /// the classic daemon's, or the RC binary's). Published as the lane-bus
    /// RuntimeBinding `product_version` (Lanes 2.0 D1, INT-01).
    pub product_version: &'static str,
    /// Every on-disk location this daemon may write. The only path authority
    /// in the composition — `serve` reads no ambient path helper.
    pub paths: RuntimePaths,
    /// Fully resolved and validated configuration.
    pub config: crate::config::Config,
    /// Loaded durable actuator state.
    pub state: crate::state::StateStore,
    /// Bind host for every data listener.
    pub host: String,
    /// The primary data port, as resolved by the caller's overrides.
    pub primary_port: u16,
    /// The daemon's request-serving credentials, established in ONE strict
    /// install-identity transaction by the boot constructor. Serve clones
    /// this snapshot into app construction and never re-enters install-ID
    /// custody itself (DEF-502).
    pub tokens: throttle_base::ManagedLocalClientTokens,
    /// Telemetry composition switch — see [`UsageSinkPolicy`].
    pub usage_sink: UsageSinkPolicy,
    /// Attempt-carrier authorization switch — see [`ExecutionAuthorityPolicy`].
    pub execution_authority: ExecutionAuthorityPolicy,
    /// Per-user integration credentials — see [`IntegrationCredentialPolicy`].
    /// Unconditional (no `cfg`): the seam must exist in every build variant,
    /// including `--no-default-features --features gateway`, or the RC
    /// composition could not name it.
    pub integrations: IntegrationCredentialPolicy,
    /// Which global client-routing surfaces this daemon owns. A non-canonical
    /// composition — including every future RC boot — passes this all-false
    /// and therefore mutates no client configuration on the host.
    pub client_routing: crate::cli::GlobalClientRoutingOwnership,
    /// Root level-triggered cancellation. Held by the caller so an embedding
    /// composition can stop the daemon it started.
    pub shutdown: tokio_util::sync::CancellationToken,
    /// Called exactly ONCE, inside [`serve`], immediately after
    /// [`crate::state::StateStore::attach_state_engine`] succeeded — and
    /// never when it refused or when no state directory resolved.
    ///
    /// This seam exists because the engine host is attached *inside* `serve`,
    /// after `boot` has been moved in: `StateStore.engine` is set at the
    /// composition root before the first `scoped()` clone, so a `StateStore`
    /// clone a caller took beforehand sees `None` forever. An embedding
    /// composition that wants the host — the RC agent's fleet exporter — can
    /// only be handed it from here.
    ///
    /// `None` for the production `throttle` binary
    /// ([`EdgeBoot::establish_production`] sets it so): the shipped daemon's
    /// behaviour is byte-identical with and without this field. Only the RC
    /// agent installs a hook, and only under
    /// `[agent.usage_producer] enabled = true`.
    ///
    /// The hook runs on the serve task, so it must not block: the RC hook
    /// only sends the `Arc` down a oneshot.
    #[cfg(feature = "sqlite")]
    pub on_engine_attached:
        Option<Box<dyn FnOnce(std::sync::Arc<crate::state_engine::host::EngineHost>) + Send>>,
    /// The native inference route's mount (`hv.inference/1`, BEY-7522 wave
    /// 1 PR 3): the socket a composition root bound, its peer admission and
    /// the store root that holds reasoning custody. `serve` answers the
    /// route on that socket from the Claude listener's app, and on no TCP
    /// listener. `None` for the production `throttle` binary and the RC: the
    /// shipped daemon serves exactly what it served before.
    pub native_inference: Option<crate::native_inference::NativeInferenceMount>,
    /// The native route's remote mount (team wave PR 5): the socket Caddy
    /// forwards the team origin's `/hv.inference/1/` prefix to, its
    /// forwarder admission and its per-request admission (bearer, DPoP
    /// proof, session introspection, the person's cap). `serve` answers the
    /// route there from the same Claude listener's app, sharing the local
    /// mount's reasoning custody. `None` everywhere but a team server's
    /// `hv-inferenced` with `inference.remote.enabled = true`.
    pub native_inference_remote: Option<crate::native_inference::remote::RemoteInferenceMount>,
    /// Shared account binding used by a live recorded connect.
    pub recorded_account: Option<crate::proxy::RecordedAccountBinding>,
    /// Whether this boot opens network listeners at all: each pool's proxy
    /// port, the control plane, the second (Shannon) gateway and the tool
    /// gateway. The stand-alone daemon binds them; a composition root that
    /// serves only on its unix sockets (hv-inferenced, on every profile)
    /// opens none, whatever its configuration file says.
    pub tcp_listeners: TcpListeners,
}

/// The network listeners a boot opens (VIBE-3029 C6, coordinator ruling 13
/// Nov; widened by the ruling of 24 Nov 2026: a boot that serves on unix
/// sockets opens no network listener, whatever a configuration file says).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpListeners {
    /// Each pool's proxy port and the control plane, as configured; the
    /// second gateway and the tool gateway where they are configured.
    Bind,
    /// None: the daemon serves on the unix sockets its composition root
    /// mounted (the native route and its connect socket). Every pool's app is
    /// still built, because the native route answers from the Claude app; the
    /// configured ports stay declared values and nothing listens on them. No
    /// tool registry is read and the second gateway's keys are ignored; each
    /// ignored setting is logged once by its name.
    UnixSocketsOnly,
}

/// The line a unix-sockets boot logs for a setting of the configuration that
/// would have opened a network listener. It names the setting, never its
/// value.
fn log_ignored_listener_setting(setting: &str) {
    tracing::warn!(
        setting,
        "ignored configuration setting {setting}: this service opens no network listener"
    );
}

impl EdgeBoot {
    /// Compose a boot for the DEPLOYED production product.
    ///
    /// This is the constructor the shipped binary uses, and the only one that
    /// exists in Phase 0.5 — no RC binary is built until Phase 0.6. It
    /// performs the daemon's one strict install-identity transaction, which
    /// used to be the first statement of the serve body; it now happens here,
    /// on the same path, before any listener is bound.
    pub fn establish_production(
        config: crate::config::Config,
        state: crate::state::StateStore,
        host: &str,
        primary_port: u16,
        client_routing: crate::cli::GlobalClientRoutingOwnership,
    ) -> anyhow::Result<Self> {
        let identity = &throttle_base::product::PRODUCTION_IDENTITY;
        Ok(Self {
            identity,
            product_version: env!("CARGO_PKG_VERSION"),
            paths: RuntimePaths::for_identity(identity),
            config,
            state,
            host: host.to_owned(),
            primary_port,
            // One strict install-ID transaction owns every daemon request
            // credential. Provider/control app construction receives only
            // clones of this immutable snapshot and cannot re-enter the
            // process mutex, flock, or filesystem.
            tokens: throttle_base::ManagedLocalClientTokens::establish()?,
            usage_sink: UsageSinkPolicy::FromConfig,
            // The deployed product composes no execution authority: carried
            // requests fail closed, plain traffic is unchanged.
            execution_authority: ExecutionAuthorityPolicy::None,
            // The DEPLOYED daemon composes NO integration lease source. The
            // `google__*` tool family is therefore absent from its view, an
            // `oauth:` credential reference keeps its historic fail-closed
            // refusal, and no lease refresher is spawned — the shipped
            // binary's tool gateway is byte-identical to before W2.
            integrations: IntegrationCredentialPolicy::None,
            client_routing,
            shutdown: tokio_util::sync::CancellationToken::new(),
            // The shipped daemon installs no engine hook: `serve` then runs
            // exactly the code it ran before the seam existed.
            #[cfg(feature = "sqlite")]
            on_engine_attached: None,
            // The shipped daemon mounts no native socket.
            native_inference: None,
            native_inference_remote: None,
            recorded_account: None,
            tcp_listeners: TcpListeners::Bind,
        })
    }
}

/// Build the proxy application used by the feature-gated daemon harness.
///
/// The harness must use the same composition owner as the installed daemon.
/// Keep this seam behind `test-support` so release builds have no new path.
#[cfg(feature = "test-support")]
pub fn test_support_app(
    config: crate::config::Config,
    state: crate::state::StateStore,
    runtime: &std::sync::Arc<crate::proxy::Runtime>,
    tokens: &throttle_base::ManagedLocalClientTokens,
    usage_sink: Option<crate::usage_fact::SharedUsageFactSink>,
) -> anyhow::Result<axum::Router> {
    let (app, _) = crate::proxy::create_proxy_app_with_telemetry_and_tokens(
        config, state, None, None, None, runtime, tokens, usage_sink, None,
    )?;
    Ok(app)
}

/// Compose and run the daemon described by `boot` until shutdown.
///
/// This body is `cli::serve_all_providers` moved verbatim except for the four
/// plumbing substitutions listed in the module documentation.
pub async fn serve(boot: EdgeBoot) -> anyhow::Result<()> {
    let EdgeBoot {
        identity,
        product_version,
        paths,
        config,
        state,
        host: host_owned,
        primary_port,
        tokens: managed_local_tokens,
        usage_sink,
        execution_authority,
        integrations,
        client_routing: client_routing_ownership,
        shutdown,
        #[cfg(feature = "sqlite")]
        on_engine_attached,
        native_inference,
        native_inference_remote,
        recorded_account,
        tcp_listeners,
    } = boot;
    // Taken by the Claude listener below when the route is on; dropped (the
    // socket closed) otherwise.
    let mut native_inference = native_inference.filter(|_| config.inference().native_route);
    // The remote mount serves the same route: on only with it, and only when
    // `inference.remote.enabled` (team wave PR 5).
    let mut native_inference_remote = native_inference_remote
        .filter(|_| config.inference().native_route && config.inference().remote.enabled);
    let host = host_owned.as_str();

    // Refusal before anything is opened. A boot that DECLARES one identity
    // but carries paths derived from another would write into the wrong
    // product's directories while reporting the right name — the co-tenancy
    // failure Phase 0.4 reserved the namespace to prevent, reintroduced one
    // layer up. Nothing has been created at this point, so refusing here
    // costs nothing and mutates nothing.
    if paths.identity() != identity {
        anyhow::bail!(
            "edge boot refuses a mismatched identity: declared `{}`, paths derived for `{}`",
            identity.app_name,
            paths.identity().app_name
        );
    }
    // Resolve the sink policy into an optional edge usage-fact sink. Production
    // boots `FromConfig` (no extra sink); the RC composition boots `Platform`
    // with its concrete Platform-delivering sink. The resolved handle is cloned
    // into every per-pool app below so a completed request on any listener
    // emits to it.
    let usage_sink: Option<crate::usage_fact::SharedUsageFactSink> = match usage_sink {
        UsageSinkPolicy::FromConfig => None,
        UsageSinkPolicy::Platform(sink) => Some(sink),
    };
    // Resolve the carrier policy the same way. `None` reaches every per-pool
    // app as "no authority": a carried request is refused 503 there, a plain
    // one is unchanged. Only the Codex dialect consults it (the carrier names
    // Codex model-route operations and nothing else).
    let execution_authority: Option<crate::execution_grant::SharedExecutionAuthority> =
        match execution_authority {
            ExecutionAuthorityPolicy::None => None,
            ExecutionAuthorityPolicy::Verifier(authority) => Some(authority),
        };

    use crate::provider::Provider;
    use std::collections::HashMap;

    // One strict install-ID transaction owns every daemon request credential.
    // Provider/control app construction receives only clones of this immutable
    // snapshot and cannot re-enter the process mutex, flock, or filesystem.
    // Phase 0.5: the transaction itself now runs in
    // [`EdgeBoot::establish_production`] — milliseconds earlier on the SAME
    // path, still after config/state load and still before any listener bind.
    // Serve receives the finished snapshot and, as before, establishes nothing
    // itself: exactly one establishment per daemon composition.

    // Save all accounts for the control plane before the provider loop consumes them.
    let all_accounts = config.accounts.clone();
    let control_port = config.server.control_port;

    // Lane bus runtime identity (Lanes 2.0 D1, INT-01): ONE RuntimeBinding
    // per boot, minted from THIS boot's declared product identity and
    // version — never from a listener port, which is a discovery hint only —
    // with the install authority, this host's machine/host facts, a boot id
    // minted here and the schema/capability epochs. It is a LOCAL of this
    // composition, threaded below into the control app this boot builds
    // (no process global), which then publishes it at `GET /v1/lanes/runtime`
    // and refuses a bound client whose declared product, install, schema or
    // boot does not match. Classic and the RC both reach this line through
    // this one `serve`. The mint is fallible, so it runs HERE, before the
    // Reserved Capacity authority or any other owner exists: a refusal
    // returns with nothing to clean up, and the region between the Reserved
    // maintenance worker and the DEF-321 ordered-cleanup arm keeps no early
    // `?` return.
    let runtime_binding = std::sync::Arc::new(crate::lane_bus::identity::RuntimeBinding::mint(
        identity,
        product_version,
        &managed_local_tokens,
        &crate::lane_bus::identity::HostFacts::observe(),
        control_port,
        crate::state::now_ms_pub(),
    )?);

    // N9/A2: apply the operator's authorization-day offset to the shared budget
    // window (default 0 = UTC). Operator-wide, so a single non-zero value from
    // either pool's overflow config governs every budget accessor.
    let budget_offset = config.budget_reset_offset_secs();
    state.set_budget_day_offset_secs(budget_offset);

    // Local reserved paid-API capacity is an independent serving authority.
    // Resolve it exactly once
    // at the daemon composition root and share that one Arc with every data
    // listener and the control app. A disabled policy reads no environment,
    // creates no install identity, and creates no database. On a non-SQLite
    // build an enabled policy publishes `not_compiled` without reading keys or
    // opening an authority; a compiled authority still fails startup unless it
    // can open/audit/recover conservatively.
    let reserved_capacity_startup = crate::cli::open_reserved_capacity_for_serve(
        &config,
        crate::state::now_ms_pub(),
        &managed_local_tokens,
    )?;
    // DEF-504: while this daemon holds reserved custody authority, same-UID
    // process-state recovery (environ/mem/maps reads, ptrace, coredumps) is
    // denied via dumpable=0 / PT_DENY_ATTACH. Gated on reserved-enabled so a
    // reserved-disabled deployment keeps ordinary debuggability. Fail-closed.
    if reserved_capacity_startup.enabled {
        throttle_base::deny_same_uid_process_state_inspection()
            .context("deny same-UID process-state inspection for reserved-capacity custody")?;
    }
    let reserved_capacity_enabled = reserved_capacity_startup.enabled;
    let reserved_capacity = reserved_capacity_startup.service;
    let mut reserved_capacity_worker = if reserved_capacity.database_path().is_some() {
        let worker = crate::reserved_capacity::lifecycle::ReservedCapacityMaintenanceWorker::start(
            reserved_capacity.as_ref().clone(),
        )?;
        let recovered = worker
            .client()
            .recover_audit_checkpoint(crate::state::now_ms_pub())
            .await?;
        tracing::info!(
            recovered_acquired = recovered.recovered_acquired,
            recovered_submitting = recovered.recovered_submitting,
            expired = recovered.expired,
            epoch_closed = recovered.epoch_closed,
            "reserved-capacity authority opened and recovered"
        );
        Some(worker)
    } else {
        None
    };

    match tcp_listeners {
        TcpListeners::Bind => tracing::info!(
            version = env!("CARGO_PKG_VERSION"),
            accounts = all_accounts.len(),
            data_listeners = ?crate::cli::startup_data_listeners(&config, host),
            control_port,
            "throttle proxy started"
        ),
        // VIBE-3029 C6: no port is named, because none is open.
        TcpListeners::UnixSocketsOnly => {
            // A host other than the loopback default would have opened the
            // pool and control ports to other machines.
            if host != "127.0.0.1" {
                log_ignored_listener_setting("server.host");
            }
            tracing::info!(
                version = env!("CARGO_PKG_VERSION"),
                accounts = all_accounts.len(),
                "throttle proxy started: unix sockets only, no TCP listener"
            )
        }
    }

    // Lane bus (Lanes W15 L2b): the operator's role authority — the fleet
    // admin's trace and each board's designated coordinator — from the
    // validated `[server] lane_fleet_admin` / `[server.lane_coordinators]`,
    // installed before any listener binds. The registry projects each row's
    // `role` and the inbox applies the coordinator → fleet-admin ingress rule
    // from it; with no fleet admin configured no route is refused. A value
    // that loads but is not the `lanes/<board>/<board>--<slug>` trace a Lanes
    // board lane stamps would silently never match, so it is logged here.
    {
        // lanes2 D3 (INT-03): with a `[server.lane_roles]` trust anchor the
        // keys are REPLACED — by the verified role projection read from its
        // `projection_path` (an expired one is kept as the last valid policy
        // and fails closed), or, with none loadable, by no role at all (the
        // message routes answer 503 lane_roles_unavailable until one is
        // delivered). Without an anchor the keys stay in charge. The order
        // of the two installs lives in ONE production function, so the boot
        // and its test cannot drift apart.
        let boot_roles = crate::lane_bus::registry::install_boot_roles(
            &config.server,
            crate::state::now_ms_pub(),
        );
        for warning in boot_roles.shape_warnings {
            tracing::warn!(%warning, "lane bus role names no Lanes board lane");
        }
        for note in boot_roles.projection_notes {
            tracing::warn!(%note, "lane bus role projection");
        }
        // lanes2 D2 (INT-07, plan decision 9): ONE idempotent-custody owner
        // per deployment mode, selected before any listener binds. The
        // production (classic) composition owns custody in its state engine,
        // active only with `[server] lane_message_custody` (INT-11: off until
        // its store-lock cost is qualified); every other composition (the RC
        // agent) defers to the platform's `lanes.messages` (lane E1) and
        // takes no custody here until then.
        let custody = crate::lane_bus::lookup::CustodyOwner::for_identity(
            identity,
            config.server.lane_message_custody,
        );
        if let Err(selected) = crate::lane_bus::lookup::select_custody_owner(custody) {
            tracing::warn!(
                requested = custody.as_str(),
                selected = selected.as_str(),
                "lane message custody owner already selected in this process; kept"
            );
        }
    }

    // ── 0.3.4-B2e (SM1e): host the durable state engine ──────────────────────
    //
    // Actuator state: `state-engine.sqlite` remains on the durable-state
    // allowlist. The attach happens BEFORE any `scoped()`
    // clone so every pool shares the one engine, and it switches decision
    // reads (the `routing_snapshot_with` window-fact source) to the engine's
    // committed projection. The legacy fold stays fully maintained as the
    // differential twin; any engine fault falls reads back to it loudly.
    // Compile-time default-on: there is deliberately no config surface here.
    // Deferred engine work (timer fires, dirty drains, retention, monitor
    // materialization) runs on the guard's dedicated `engine-host` OS thread
    // — never the tokio blocking pool that DNS shares (invariant I4) — and
    // the guard joins it when serve returns.
    #[cfg(feature = "sqlite")]
    let mut state = state;
    #[cfg(feature = "sqlite")]
    let _engine_maintenance_guard = {
        let engine_started_ms = crate::state::now_ms_pub();
        match paths.state_file().parent() {
            Some(dir) => match state.attach_state_engine(
                dir,
                crate::cli::engine_account_labels(&all_accounts),
                format!("inc-{}-{}", engine_started_ms, std::process::id()),
                env!("CARGO_PKG_VERSION").to_owned(),
                engine_started_ms,
                0,
            ) {
                Ok(report) => {
                    tracing::info!(
                        db = %crate::state_engine::state_engine_db_path(dir).display(),
                        imported_accounts = report.imported_accounts,
                        imported_slots = report.imported_slots,
                        twin_repaired_accounts = report.twin_repaired_accounts,
                        masked_accounts = report.masked_accounts,
                        projected_accounts = report.projected_accounts,
                        "state engine hosted; decision reads serve from the engine projection"
                    );
                    // The ONE invocation of the embedding composition's hook,
                    // after a SUCCESSFUL attach and never otherwise. `None`
                    // for the production binary, so this is a no-op there.
                    // Named, so it is drivable by a detector (DEF-807): the
                    // RC agent's fleet exporter waits on the oneshot this
                    // hook sends into, and a hook that is never installed or
                    // never fired leaves the exporter printing "the state
                    // engine never attached" and exporting nothing, with
                    // every fixture still green.
                    fire_engine_attached(on_engine_attached, state.engine_host());
                    // Lane bus (W15 T1): restore the resident address
                    // registry from its write-behind table before any
                    // listener binds. A failure leaves the registry
                    // resident-only (rebuilt from traffic) and never affects
                    // the engine (BEY-6866).
                    if let Some(host) = state.engine_host() {
                        let lane_bus_now_ms = crate::state::now_ms_pub();
                        match crate::lane_bus::registry::LaneRegistry::global()
                            .load(&host, lane_bus_now_ms)
                        {
                            Ok(rows) => {
                                tracing::info!(rows, "lane address registry restored");
                                // A configured role no lane has carried
                                // within the TTL: likely a mis-spelled but
                                // grammatical trace (also exported as
                                // `lanes_registry_roles_unobserved`).
                                let registry = crate::lane_bus::registry::LaneRegistry::global();
                                for trace in registry.unobserved_roles() {
                                    tracing::warn!(
                                        trace = trace.as_str(),
                                        "configured lane role has no registry row: no lane \
                                         has carried this trace in the last 7 days"
                                    );
                                }
                                // With the coordinator rule on, a board with
                                // no coordinator cannot reach the fleet admin
                                // (also `lanes_registry_boards_without_coordinator`
                                // and `throttle doctor`'s `lane-bus-roles`).
                                if registry.roles().fleet_admin().is_some() {
                                    let boards = registry.boards_without_coordinator();
                                    if !boards.is_empty() {
                                        let shown: Vec<&str> =
                                            boards.iter().take(32).map(String::as_str).collect();
                                        tracing::warn!(
                                            count = boards.len(),
                                            boards = %shown.join(","),
                                            "lane boards without a coordinator: their lanes \
                                             cannot message the fleet admin until \
                                             [server.lane_coordinators] names one"
                                        );
                                    }
                                }
                            }
                            Err(error) => tracing::warn!(
                                %error,
                                "lane address registry not restored; it rebuilds from traffic"
                            ),
                        }
                        // Lane bus (W15 T2): the durable inbox opens on the
                        // SAME engine host, through the unlatched store seam.
                        // It can never fail the boot: an absent inbox answers
                        // 503 lane_bus_unavailable.
                        match crate::lane_bus::inbox::EngineInbox::open(
                            host.clone(),
                            lane_bus_now_ms,
                        ) {
                            Ok(inbox) => {
                                let _ = crate::lane_bus::install_inbox_store(Box::new(inbox));
                            }
                            Err(error) => tracing::warn!(
                                %error,
                                "lane inbox not opened; /v1/lanes/messages answers 503"
                            ),
                        }
                    }
                    state.spawn_engine_maintenance()
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "state engine not hosted; decision reads remain on the legacy fold"
                    );
                    None
                }
            },
            None => None,
        }
    };

    // Native Claude, Codex, Kimi, DeepSeek, Muse Code, and Z.ai traffic live in independent
    // pools. API-key lanes join only their matching pool; all other providers
    // remain isolated legacy listeners and are never implicit cross-provider
    // fallback.
    let mut claude_accounts = Vec::new();
    let mut codex_accounts = Vec::new();
    let mut kimi_accounts = Vec::new();
    let mut deepseek_accounts = Vec::new();
    let mut muse_code_accounts = Vec::new();
    let mut zai_accounts = Vec::new();
    let mut legacy_by_provider: HashMap<String, Vec<crate::config::AccountConfig>> = HashMap::new();
    for account in config.accounts.clone() {
        match account.provider {
            Provider::Anthropic | Provider::AnthropicApi => claude_accounts.push(account),
            Provider::OpenAI | Provider::OpenAIApi => codex_accounts.push(account),
            // Kimi is a NATIVE pool, not a legacy listener: without this arm it
            // falls into `legacy_by_provider`, which would hand it
            // `provider.default_port()` instead of its own `[pools.kimi]` port
            // and isolated pool state. Kimi deliberately has no overflow lane.
            Provider::Kimi => kimi_accounts.push(account),
            // DeepSeek is likewise a NATIVE pool (deepseek-integration D3/D4):
            // the legacy fallthrough would bind `Provider::default_port()`
            // instead of `[pools.deepseek]` and mismatch supervised socket
            // adoption by name/port against `planned_listeners`.
            Provider::DeepSeek => deepseek_accounts.push(account),
            // Muse Code and Z.ai are NATIVE subscription pools on their own
            // `[pools.muse-code]` / `[pools.zai]` ports, exactly like Kimi.
            Provider::MuseCode => muse_code_accounts.push(account),
            Provider::Zai => zai_accounts.push(account),
            _ => legacy_by_provider
                .entry(account.provider.to_string())
                .or_default()
                .push(account),
        }
    }

    // Shared level-triggered shutdown signal — cancelled on SIGTERM so actors
    // and Axum tasks observe it even when cancellation precedes their first
    // poll or lands while another select branch is ready. Phase 0.5: the root
    // token is created by the boot constructor and arrives on the `EdgeBoot`,
    // so an embedding caller can cancel the composition it started.
    // Construction can still fail after actors are spawned but before the
    // listener join path. Cancel on every return so those children cannot keep
    // running merely because they own the last token clones.
    let _cancel_children_on_return = shutdown.clone().drop_guard();
    // Construct optional telemetry state now, but admit neither its startup
    // network write nor its maintenance actor until readiness commits below.
    let supabase: Option<std::sync::Arc<crate::telemetry::SupabaseTelemetry>> = if config
        .server
        .telemetry
    {
        let sb = std::sync::Arc::new(
            crate::telemetry::SupabaseTelemetry::from_managed_local_tokens(&managed_local_tokens),
        );
        Some(sb)
    } else {
        None
    };
    let supabase_start_providers: Vec<String> = {
        let mut seen = std::collections::HashSet::new();
        all_accounts
            .iter()
            .map(|account| account.provider.to_string())
            .filter(|provider| seen.insert(provider.clone()))
            .collect()
    };
    // Every handle in this set is cancelled by `shutdown` and joined on both
    // startup rollback and normal shutdown. Provider/global maintenance is
    // staged until the readiness commit.
    let mut background_hosts: Vec<tokio::task::JoinHandle<()>> = Vec::new();
    let request_lifecycle = crate::request_lifecycle::RequestLifecycle::new(
        shutdown.clone(),
        std::time::Duration::from_millis(config.tier_targets.drain_deadline_ms),
        crate::supervisor::daemon_drain_timeout(),
    );
    // The deadline driver is owned separately so a quiet early drain needn't
    // wait until the deadline just to join background actors.
    let deadline_driver = tokio::spawn({
        let lifecycle = request_lifecycle.clone();
        async move { lifecycle.drive_deadline().await }
    });

    // One pool registry for the whole daemon. Besides the legacy per-pool
    // resources it owns the reserved-capacity root tracker and read/write
    // gates, so every provider and the control plane share one lifecycle.
    // BEY-6301: `/status.release` reads the autoupdate run status only for the
    // identity that owns an autoupdater, from this boot's own data root; an
    // RC boot gets an empty source instead of the production product's file.
    let release_status_file = crate::autoupdate::RUN_STATUS_FILE_NAME;
    let release_status = (*identity == throttle_base::product::PRODUCTION_IDENTITY)
        .then(|| paths.data_dir().join(release_status_file));
    let runtime =
        crate::proxy::Runtime::new().with_recorded_account(recorded_account.unwrap_or_default());
    let runtime = std::sync::Arc::new(runtime.with_release_status(release_status));
    // Inventory evidence is product-local metadata, never an ambient classic
    // path or a credential/actuator store. Restore precedes app publication;
    // refresh is admitted only after the same activation barrier as providers.
    let model_catalog_cache_path = paths.data_dir().join("model-catalog-v1.json");

    // Periodic reserved maintenance runs through its dedicated worker thread,
    // but its async submitter shares the daemon's level-triggered shutdown
    // token. Cancellation can therefore neither be missed during a worker call
    // nor race the final recovery pass below.
    let reserved_capacity_lifecycle = if let Some(worker) = &reserved_capacity_worker {
        let maintenance = worker.client();
        let lifecycle_shutdown = shutdown.clone();
        Some(tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(
                crate::cli::RESERVED_CAPACITY_MAINTENANCE_PERIOD_SECS,
            ));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut ticks = 0u64;
            loop {
                tokio::select! {
                    biased;
                    _ = lifecycle_shutdown.cancelled() => break,
                    _ = tick.tick() => {}
                }
                ticks += 1;
                let audit_due = ticks == crate::cli::RESERVED_CAPACITY_AUDIT_PERIOD_TICKS;
                if audit_due {
                    ticks = 0;
                }
                let result = tokio::select! {
                    biased;
                    _ = lifecycle_shutdown.cancelled() => break,
                    result = maintenance.run_maintenance(
                        crate::state::now_ms_pub(),
                        audit_due,
                    ) => result,
                };
                match result {
                    Ok(report) => tracing::debug!(
                        expired = report.expired,
                        epoch_closed = report.epoch_closed,
                        "reserved-capacity bounded maintenance pass"
                    ),
                    Err(error) => {
                        tracing::warn!(
                            code = error.code.as_str(),
                            "reserved-capacity maintenance failed closed"
                        );
                        break;
                    }
                }
            }
        }))
    } else {
        None
    };

    // SIGTERM handler: quiesce listener admission immediately, then finish the
    // synchronous local-state checkpoint. Optional telemetry is finalized once
    // all accepted handlers and background actors have joined.
    {
        #[cfg(unix)]
        let state_s = state.clone();
        #[cfg(unix)]
        let reserved_shutdown = runtime.clone();
        let shutdown_signal = shutdown.clone();
        background_hosts.push(tokio::spawn(async move {
            #[cfg(unix)]
            {
                let Ok(mut sig) =
                    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                else {
                    shutdown_signal.cancelled().await;
                    return;
                };
                tokio::select! {
                    biased;
                    _ = shutdown_signal.cancelled() => {},
                    _ = sig.recv() => {
                        reserved_shutdown.close_reserved_capacity_admission();
                        tracing::info!("SIGTERM received — quiescing listeners and flushing state");
                        crate::cli::begin_sigterm_shutdown(
                            &shutdown_signal,
                            || state_s.flush_sync(),
                            async {},
                        )
                        .await;
                    }
                }
            }
            #[cfg(not(unix))]
            shutdown_signal.cancelled().await;
        }));
    }

    // arch-improvements #5: one typed composition root for the per-provider and
    // control-plane Config views (both inline rebuilds below delegate here).
    let config_builder = crate::cli::ServeConfigBuilder::new(config.clone());

    let startup_cancelled = std::cell::Cell::new(shutdown.is_cancelled());

    let mut handles = Vec::new();
    // A supervised replacement must not accept a single request before it has
    // emitted its readiness byte. Tasks may be spawned while apps/listeners are
    // assembled, but this watch value stays false until every listener exists;
    // unlike `Notify`, the true value cannot be missed by a late-polled task.
    let (serve_activation_tx, serve_activation_rx) = tokio::sync::watch::channel(false);
    // Provider actors are described while apps are assembled, but no refresh,
    // probe, persistence, or maintenance task starts until readiness commits.
    let mut staged_provider_backgrounds = Vec::new();
    let mut model_catalog_sources = Vec::new();
    let mut listeners: Vec<(
        String,
        Provider,
        u16,
        Vec<crate::config::AccountConfig>,
        crate::config::ApiOverflowConfig,
    )> = Vec::new();
    if config.has_claude_listener() {
        listeners.push((
            "claude".into(),
            Provider::Anthropic,
            config.pools.claude.port,
            claude_accounts,
            config.pools.claude.overflow.clone(),
        ));
    }
    if config.has_codex_listener() {
        listeners.push((
            "codex".into(),
            Provider::OpenAI,
            config.pools.codex.port,
            codex_accounts,
            config.pools.codex.overflow.clone(),
        ));
    }
    if !kimi_accounts.is_empty() {
        listeners.push((
            "kimi".into(),
            Provider::Kimi,
            config.pools.kimi.port,
            kimi_accounts,
            // Kimi has no paid-spill authority. `load_config` already rejects
            // enabled Kimi overflow, and the composition root independently
            // keeps this value inert so programmatic Config construction cannot
            // cross the money boundary.
            crate::config::ApiOverflowConfig::default(),
        ));
    }
    if config.has_deepseek_listener() {
        listeners.push((
            "deepseek".into(),
            Provider::DeepSeek,
            config.pools.deepseek.port,
            deepseek_accounts,
            // The DeepSeek pool is itself the paid lane (deepseek-integration
            // D2): `load_config` rejects enabled DeepSeek overflow, and the
            // composition root independently keeps this value inert so
            // programmatic Config construction cannot cross the money
            // boundary.
            crate::config::ApiOverflowConfig::default(),
        ));
    }
    for (pool, provider, port, accounts) in [
        (
            "muse-code",
            Provider::MuseCode,
            config.pools.muse_code.port,
            muse_code_accounts,
        ),
        ("zai", Provider::Zai, config.pools.zai.port, zai_accounts),
    ] {
        if accounts.is_empty() {
            continue;
        }
        listeners.push((
            pool.into(),
            provider,
            port,
            accounts,
            // Neither subscription pool has paid-spill authority. `load_config`
            // rejects enabled overflow on both, and the composition root keeps
            // this value inert so programmatic Config construction cannot
            // cross the money boundary (same doctrine as Kimi above).
            crate::config::ApiOverflowConfig::default(),
        ));
    }
    for (provider_str, accounts) in legacy_by_provider {
        let provider = Provider::from_str(&provider_str);
        listeners.push((
            provider_str,
            provider.clone(),
            provider.default_port(),
            accounts,
            crate::config::ApiOverflowConfig::default(),
        ));
    }

    // DEF-347: one daemon-owned relay actor serves every provider router and
    // the heartbeat producer.  Control-only routes receive no client because
    // they never emit request events.  This root clone retains the actor's
    // JoinHandle through both startup rollback and normal shutdown.
    let relay_telemetry = config.server.telemetry_url.as_deref().map(|url| {
        crate::telemetry::TelemetryClient::new(
            url,
            config.server.telemetry_token.clone(),
            config.server.instance_name.clone(),
        )
    });

    // The tool gateway is a separate, optional serving surface. Registry,
    // capture, or credential setup failure disables this listener only; model
    // pools and their control plane retain independent startup authority.
    // Construct it inside the same fallible setup envelope so its capture
    // writer always reaches one of the retained cleanup arms below.
    //
    // W2/DEF-729: the paths come from THIS boot's identity, not from an
    // ambient `production_paths()` read, so a second product's registry state
    // stays inside its own data root. Handed the production identity the
    // derivation is byte-identical to `from_config_path`.
    let tool_gateway_paths =
        crate::tool_gateway::RegistryPaths::from_runtime_paths(&paths, &config.config_file);
    let integration_source = match &integrations {
        IntegrationCredentialPolicy::None => None,
        IntegrationCredentialPolicy::Platform(source) => Some(std::sync::Arc::clone(source)),
    };
    // A boot that opens no network listener composes no tool gateway
    // (VIBE-3465; the ruling of 24 Nov 2026): the gateway's one transport is
    // its loopback listener, so on such a boot no registry is read, no
    // runtime is built and no program a registry names can be started.
    let compose_tool_gateway = tcp_listeners == TcpListeners::Bind;
    if !compose_tool_gateway && tool_gateway_paths.operator.exists() {
        tracing::warn!(
            "tool gateway disabled (this boot opens no TCP listener; pools unaffected): \
             ignored the tool registry file"
        );
    }
    let tool_gateway_runtime = if !compose_tool_gateway {
        Ok(None)
    } else {
        crate::tool_gateway::GatewayRuntime::load_with_composition(
            tool_gateway_paths,
            config.config_file.clone(),
            managed_local_tokens.clone(),
            crate::tool_gateway::runtime::GatewayComposition {
                reserved_capacity: reserved_capacity_enabled.then(|| reserved_capacity.clone()),
                integrations: integration_source.clone(),
            },
        )
    };
    let tool_gateway_runtime = match tool_gateway_runtime {
        Ok(runtime) => runtime,
        Err(error) => {
            tracing::warn!(
                %error,
                "tool gateway disabled (registry/runtime initialization failed; pools unaffected)"
            );
            None
        }
    };
    // A NON-production boot may not claim a production default port. This is
    // the same posture the rest of the gateway's failures take: warn, disable
    // this listener, leave the model pools untouched. It is applied AFTER the
    // load so the refusal names the listen the registry actually resolved.
    let tool_gateway_runtime = match tool_gateway_runtime {
        Some(runtime) => match gateway_listen_admitted(identity, runtime.listen()) {
            Ok(()) => Some(runtime),
            Err(refusal) => {
                tracing::warn!(
                    %refusal,
                    "tool gateway disabled (listener collides with a production default; \
                     pools unaffected) — regenerate it with this product's `tools init`"
                );
                runtime.shutdown().await;
                None
            }
        },
        None => None,
    };
    // One refresher per composed source, and only when a gateway runtime
    // survived BOTH the load and the listener fence above. The refresher's
    // only consumers — the `google__*` builtin family and the `oauth:`
    // credential provider — live inside `GatewayRuntime`, so without one there
    // is nothing in this process that can read a lease. Spawning it anyway
    // would have an agent with no `tool-registry.toml` (or one whose listener
    // the fence just disabled) mint a LIVE Google access token every refresh
    // margin, write an `integration.lease.issued` event and stamp
    // `last_leased_at` for the whole life of the process, with no consumer for
    // the material.
    //
    // This is the SOURCE, not the task: surviving the load and the fence is a
    // necessary condition, never a sufficient one. The gateway's listener can
    // still fail to bind below (a squatted port — MEASURED on this host, a
    // `coder` reverse forward holding `127.0.0.1:28083`), and that failure is
    // a warn-and-continue, not an exit. So the spawn itself lives in the
    // bind's `Ok` arm: no listener, no `google__*` caller, no refresher, no
    // mint. Keeping the spawn here would have reinstated exactly the defect
    // above one layer down.
    let lease_source = match (&tool_gateway_runtime, integration_source) {
        (Some(_), Some(source)) => Some(source),
        (None, Some(_)) => {
            tracing::warn!(
                "per-user integration leases are composed but no tool gateway survived this \
                 boot; no refresher started and no lease will be minted — generate a registry \
                 with this product's `tools init`"
            );
            None
        }
        (_, None) => None,
    };
    // Assigned by the gateway bind below; cancelled by the boot token and
    // joined in BOTH ordered cleanup arms, so it cannot outlive the daemon
    // that started it and keep minting against a platform `serve` has already
    // stopped talking to.
    let mut lease_refresher: Option<crate::tool_gateway::integration::LeaseRefresher> = None;

    // Every fallible listener/app/readiness construction step lives in this
    // inner result boundary. A `?` or `bail!` therefore reaches the single
    // ordered owner-cleanup arm below instead of returning from
    // this composition and detaching already-spawned actors.
    // DEF-321: FALLIBLE_LISTENER_SETUP_BEGIN
    let listener_setup = async {
        if startup_cancelled.get() || shutdown.is_cancelled() {
            bail!("startup cancelled before listener/background admission");
        }
        if runtime
            .model_catalog
            .restore(&config, &model_catalog_cache_path)
            .await
            .is_err()
        {
            // Cache failures must not block serving or expose untrusted cache
            // content, account identities, credentials, or upstream URLs.
            tracing::warn!("model catalog cache unavailable; continuing with safe static fallback");
        }
        for (provider_str, provider, port, proxy_accounts, overflow) in listeners {
            if shutdown.is_cancelled() {
                bail!("startup cancelled while provider listeners were being assembled");
            }
            let mut proxy_accounts = proxy_accounts;
            if provider == Provider::OpenAI {
                crate::cli::attach_classifier_account(
                    &mut proxy_accounts,
                    &all_accounts,
                    config.server.classifier_account.as_deref(),
                );
            }
            let pool_state = state.scoped(&provider_str);

            let mut provider_config =
                config_builder.provider_config(provider.clone(), proxy_accounts);
            // Runtime-only overrides the typed builder leaves to the caller: the serve
            // host arg, the per-pool listener port, and the per-listener overflow.
            provider_config.server.host = host.to_owned();
            provider_config.server.port = port;
            provider_config.api_overflow = overflow;

            let (app, live_creds) = if reserved_capacity_enabled {
                crate::proxy::create_proxy_app_with_reserved_capacity_telemetry_and_tokens(
                    provider_config.clone(),
                    pool_state.clone(),
                    None,
                    supabase.clone(),
                    relay_telemetry.clone(),
                    &runtime,
                    &managed_local_tokens,
                    Some(reserved_capacity.clone()),
                    usage_sink.clone(),
                    execution_authority.clone(),
                )
            } else {
                crate::proxy::create_proxy_app_with_telemetry_and_tokens(
                    provider_config.clone(),
                    pool_state.clone(),
                    None,
                    supabase.clone(),
                    relay_telemetry.clone(),
                    &runtime,
                    &managed_local_tokens,
                    usage_sink.clone(),
                    execution_authority.clone(),
                )
            }?;
            // hv.inference/1 (BEY-7522 wave 1 PR 3): the Claude listener's
            // app answers the native route on the composition root's socket,
            // through the socket's own admission and gate.
            if provider == Provider::Anthropic && provider_str == "claude" {
                let local_mount = native_inference.take();
                let remote_mount = native_inference_remote.take();
                // One reasoning custody for both mounts: the local mount's
                // store root, else the remote mount's (team wave PR 5).
                let store_root = local_mount
                    .as_ref()
                    .map(|mount| mount.store_root.clone())
                    .or_else(|| remote_mount.as_ref().map(|mount| mount.store_root.clone()));
                if let Some(store_root) = store_root {
                    let custody_path =
                        store_root.join(crate::reasoning_custody::FILE_NAME);
                    let custody = match crate::reasoning_custody::ReasoningCustody::open(
                        &custody_path,
                        config.inference().custody_limits(),
                    ) {
                        Ok(custody) => {
                            if let Err(error) = custody.gc(crate::state::now_ms_pub()) {
                                tracing::warn!(%error, "reasoning custody GC at boot failed");
                            }
                            Some(std::sync::Arc::new(custody))
                        }
                        Err(error) => {
                            // Fail closed: no block reference is issued and
                            // every reasoning part is refused.
                            tracing::warn!(%error, path = %custody_path.display(), "reasoning custody unavailable; the native route issues no block references");
                            None
                        }
                    };
                    let local_usage = local_mount.as_ref().and_then(|mount| mount.usage.clone());
                    let base_services =
                        crate::native_inference::NativeServices::new(config.inference(), custody);
                    let services = std::sync::Arc::new(crate::native_inference::NativeServices {
                        custody: base_services.custody,
                        team_budget: base_services.team_budget,
                        trial_budget: base_services.trial_budget,
                        run_budget: local_usage
                            .clone()
                            .map(|usage| crate::native_inference::run_budget::RunBudgetMount(
                                // VIBE-3660a: the gate reads this home's claim
                                // rows, so a call cut by a stop is counted.
                                std::sync::Arc::new(
                                    crate::native_inference::run_budget::RunBudgetGate::with_claims(
                                        usage,
                                        std::sync::Arc::new(crate::state::StateClaimRows(
                                            state.clone(),
                                        )),
                                    ),
                                ),
                            )),
                        operations: base_services.operations,
                        usage: local_usage,
                        credentials: local_mount
                            .as_ref()
                            .and_then(|mount| mount.credentials.clone()),
                    });
                    if let Some(mount) = local_mount {
                        let crate::native_inference::NativeInferenceMount {
                            listener: native_listener,
                            admission,
                            store_root: _,
                            usage: _,
                            credentials: _,
                            path_lock,
                        } = mount;
                        native_listener
                            .set_nonblocking(true)
                            .context("native inference socket: set non-blocking")?;
                        let native_listener = tokio::net::UnixListener::from_std(native_listener)
                            .context("native inference socket: adopt into the runtime")?;
                        let native_app = app.clone();
                        let services = services.clone();
                        let sd = shutdown.clone();
                        let mut activation = serve_activation_rx.clone();
                        tracing::info!("native inference route (hv.inference/1) serving on its local socket");
                        handles.push(tokio::spawn(async move {
                            // The socket path stays this daemon's while it serves.
                            let _path_lock = path_lock;
                            if !crate::cli::await_serve_activation_or_shutdown(&mut activation, &sd)
                                .await
                            {
                                return Ok(());
                            }
                            crate::native_inference::socket::serve(
                                native_listener,
                                native_app,
                                admission,
                                services,
                                sd,
                            )
                            .await
                        }));
                    }
                    if let Some(mount) = remote_mount {
                        let crate::native_inference::remote::RemoteInferenceMount {
                            listener: remote_listener,
                            forwarder,
                            admission,
                            team_budget,
                            trial_budget,
                            store_root: _,
                            path_lock,
                        } = mount;
                        let services = std::sync::Arc::new(
                            crate::native_inference::NativeServices {
                                custody: services.custody.clone(),
                                team_budget,
                                // VIBE-3730: the trial gate reads this home's
                                // claim rows, so a call cut by a stop refuses
                                // its trial's next call.
                                trial_budget: trial_budget.map(|parts| {
                                    crate::native_inference::trial_budget::TrialBudgetMount(
                                        crate::native_inference::trial_budget::TrialBudgetGate::new(
                                            parts.ledger,
                                            std::sync::Arc::new(crate::state::StateClaimRows(
                                                state.clone(),
                                            )),
                                            parts.cap_micros,
                                        ),
                                    )
                                }),
                                run_budget: services.run_budget.clone(),
                                operations: services.operations.clone(),
                                usage: services.usage.clone(),
                                credentials: services.credentials.clone(),
                            },
                        );
                        remote_listener
                            .set_nonblocking(true)
                            .context("remote inference socket: set non-blocking")?;
                        let remote_listener = tokio::net::UnixListener::from_std(remote_listener)
                            .context("remote inference socket: adopt into the runtime")?;
                        let remote_app = app.clone();
                        let sd = shutdown.clone();
                        let mut activation = serve_activation_rx.clone();
                        tracing::info!("native inference route (hv.inference/1) serving on its remote listener");
                        handles.push(tokio::spawn(async move {
                            let _path_lock = path_lock;
                            if !crate::cli::await_serve_activation_or_shutdown(&mut activation, &sd)
                                .await
                            {
                                return Ok(());
                            }
                            crate::native_inference::remote::serve(
                                remote_listener,
                                remote_app,
                                forwarder,
                                admission,
                                services,
                                sd,
                            )
                            .await
                        }));
                    }
                }
            }
            // The second gateway is a network listener like any other: a
            // boot that opens none ignores its keys.
            let second_gateway_listens = tcp_listeners == TcpListeners::Bind;
            if provider == Provider::Anthropic
                && !second_gateway_listens
                && config.server.shannon_gateway_host.is_some()
            {
                log_ignored_listener_setting("server.shannon_gateway_host");
                log_ignored_listener_setting("server.shannon_gateway_port");
            }
            if provider == Provider::Anthropic && second_gateway_listens {
                if let (Some(gateway_host), Some(gateway_port)) = (
                    config.server.shannon_gateway_host.as_deref(),
                    config.server.shannon_gateway_port,
                ) {
                    let gateway_listener = crate::supervisor::listener_for(
                        "shannon-gateway",
                        &format!("{gateway_host}:{gateway_port}"),
                    )
                    .await
                    .with_context(|| {
                        format!("cannot bind {gateway_host}:{gateway_port} for Shannon gateway")
                    })?;
                    let gateway_app = app.clone().layer(axum::middleware::from_fn_with_state(
                        crate::cli::shannon_gateway_auth_state(&managed_local_tokens)?,
                        crate::cli::shannon_gateway_auth,
                    ));
                    let sd = shutdown.clone();
                    tracing::info!(
                        host = gateway_host,
                        port = gateway_port,
                        "authenticated Shannon container gateway started"
                    );
                    let mut activation = serve_activation_rx.clone();
                    let lifecycle = request_lifecycle.clone();
                    handles.push(tokio::spawn(async move {
                        if !crate::cli::await_serve_activation_or_shutdown(&mut activation, &sd)
                            .await
                        {
                            return Ok(());
                        }
                        crate::request_lifecycle::serve(gateway_listener, gateway_app, lifecycle)
                            .await
                    }));
                }
            }
            // The per-pool proxy socket: adopted from the supervisor's inherited
            // set when LISTEN_FDS is present, bound fresh otherwise. A unix-only
            // boot opens none; the pool's app still serves the native route.
            let listener = match tcp_listeners {
                TcpListeners::Bind => Some(
                    crate::supervisor::listener_for(&provider_str, &format!("{host}:{port}"))
                        .await
                        .with_context(|| {
                            format!("cannot bind {host}:{port} for {provider_str} proxy")
                        })?,
                ),
                TcpListeners::UnixSocketsOnly => None,
            };

            let cfg_arc = std::sync::Arc::new(provider_config);
            // Lanes 2.0 INT-09: this provider listener's accepted-connection
            // bound from `[server.ingress]`, raised so every request the
            // pool would admit or park (max_in_flight + queue_capacity) plus
            // the essential reserve can hold its own HTTP/1 connection (the
            // control plane is unbounded here and keeps its own admission).
            let max_connections = {
                let traffic = crate::proxy::traffic_for_pool(
                    &cfg_arc,
                    crate::proxy::pool_name_for_config(&cfg_arc),
                );
                cfg_arc
                    .server
                    .ingress
                    .connection_bound(traffic.max_in_flight.saturating_add(traffic.queue_capacity))
            };
            let connection_retry_after = cfg_arc.server.ingress.retry_after_secs;
            model_catalog_sources.extend(model_catalog_sources_for_listener(
                &provider_str,
                &cfg_arc,
                &live_creds,
            ));
            staged_provider_backgrounds.push((cfg_arc, pool_state, live_creds));
            let sd = shutdown.clone();
            let mut activation = serve_activation_rx.clone();
            let lifecycle = request_lifecycle
                .clone()
                .with_connection_limit(max_connections, connection_retry_after);
            if let Some(listener) = listener {
                handles.push(tokio::spawn(async move {
                    if !crate::cli::await_serve_activation_or_shutdown(&mut activation, &sd)
                        .await
                    {
                        return Ok(());
                    }
                    crate::request_lifecycle::serve(listener, app, lifecycle).await
                }));
            } else {
                tracing::info!(pool = %provider_str, "no TCP proxy listener: unix sockets only");
            }
        }

        // A unix-only boot (VIBE-3029 C6) opens no control plane: nothing in the
        // personal profile dials it, and its port stays a declared value.
        // The control plane's configuration: management endpoints with
        // visibility into ALL accounts, from the same typed composition root
        // as the provider views; the serve host arg is the sole runtime
        // override. Built on every boot (the heartbeat below reads it); only
        // the listener is a TCP choice.
        let mut control_config = config_builder.control_config();
        control_config.server.host = host.to_owned();
        if tcp_listeners == TcpListeners::Bind {
            // Spawn the control plane.
            // N1 fail-closed: never open a shared (non-loopback) control port without a
            // resolvable auth token. Loopback always boots; a shared bind auto-uses the
            // managed-local token (auto-provisioned), so an already-`share`d daemon still
            // starts. Only an unresolvable token on a shared host aborts start.
            if !crate::cli::control_bind_is_safe(
                host,
                control_config.server.remote_key.is_some(),
                managed_local_tokens.for_pool("claude").is_some(),
            ) {
                bail!(
                    "refusing to open control plane on shared bind {host}:{control_port} with no \
                 resolvable auth token — set THROTTLE_REMOTE_KEY (or run `throttle share`), \
                 or bind host = \"127.0.0.1\""
                );
            }
            let control_app = if reserved_capacity_enabled {
                crate::proxy::create_control_app_with_tokens_and_reserved_capacity(
                    control_config.clone(),
                    state.scoped("claude"),
                    &runtime,
                    &managed_local_tokens,
                    Some(reserved_capacity.clone()),
                )
            } else {
                crate::proxy::create_control_app_with_tokens(
                    control_config.clone(),
                    state.scoped("claude"),
                    &runtime,
                    &managed_local_tokens,
                )
            }?;
            // Lanes 2.0 D1: this boot's RuntimeBinding, threaded into exactly the
            // control app this boot built.
            let control_app = crate::lane_bus::identity::bind_control_app(control_app, runtime_binding);
            let control_listener =
                crate::supervisor::listener_for("control", &format!("{host}:{control_port}"))
                    .await
                    .with_context(|| format!("cannot bind {host}:{control_port} for control plane"))?;
            let sd = shutdown.clone();
            let mut activation = serve_activation_rx.clone();
            let lifecycle = request_lifecycle.clone();
            handles.push(tokio::spawn(async move {
                if !crate::cli::await_serve_activation_or_shutdown(&mut activation, &sd).await {
                    return Ok(());
                }
                crate::request_lifecycle::serve(control_listener, control_app, lifecycle).await
            }));
        } else {
            drop(runtime_binding);
            tracing::info!("no TCP control plane: unix sockets only");
        }

        // The pidfile is written only AFTER every mandatory listener bind above
        // has succeeded (DEF-563). A start attempt that loses a bind race to a
        // live daemon propagates the bind error and exits WITHOUT touching the
        // pidfile; the pre-bind write used to stamp the loser's pid over the
        // winner's, leaving `stop`/`restart` and the next start's preflight
        // kill aimed at a dead pid while the real daemon kept every socket.
        // Under a supervisor the pidfile names the SUPERVISOR — a handoff
        // child's pid is ephemeral and must never overwrite it.
        // DEF-560 lock-anchored write, DEF-563 post-bind placement, now
        // identity-explicit: the pidfile NAME and directory come from the
        // boot's paths, so a second product on this host cannot collide with
        // production's pidfile even by misconfiguration. (The gate body is
        // kept comment-free: `pidfile_is_written_only_after_the_mandatory_binds`
        // compacts whitespace, not comments, and asserts on the exact shape.)
        if !crate::supervisor::is_supervised_child()? {
            throttle_base::write_pid_locked_at(&paths);
        }

        if let Some(tool_runtime) = tool_gateway_runtime.as_ref().cloned() {
            match tokio::net::TcpListener::bind(tool_runtime.listen()).await {
                Ok(listener) => {
                    let address = listener.local_addr()?;
                    // The refresher's consumers are reachable only through a
                    // BOUND listener, so this is the first point at which a
                    // mint has anyone to serve. DEF-1053.
                    if let Some(source) = lease_source.clone() {
                        lease_refresher =
                            Some(crate::tool_gateway::integration::LeaseRefresher::spawn(
                                source,
                                shutdown.clone(),
                            ));
                    }
                    let app = crate::tool_gateway::http::router(tool_runtime);
                    let sd = shutdown.clone();
                    let mut activation = serve_activation_rx.clone();
                    // Gateway failure is isolated from provider listeners: this
                    // owner logs and returns, while model serving stays live.
                    let lifecycle = request_lifecycle.clone();
                    background_hosts.push(tokio::spawn(async move {
                        if !crate::cli::await_serve_activation_or_shutdown(&mut activation, &sd)
                            .await
                        {
                            return;
                        }
                        tracing::info!(%address, "tool gateway started");
                        if let Err(error) =
                            crate::request_lifecycle::serve(listener, app, lifecycle).await
                        {
                            tracing::warn!(
                                %error,
                                "tool gateway stopped unexpectedly (pools remain live)"
                            );
                        }
                    }));
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        listen = tool_runtime.listen(),
                        lease_refresher_started = false,
                        "tool gateway listener unavailable (pools unaffected); no lease \
                         refresher is started without it, so nothing in this process mints"
                    );
                }
            }
        }

        if handles.is_empty() {
            bail!("no serving or control listeners were constructed");
        }

        // This final sticky read linearizes startup against SIGTERM. A signal
        // observed before it prevents the readiness byte; a signal arriving
        // afterward is an ordinary shutdown of a logically committed daemon.
        if shutdown.is_cancelled() {
            bail!("startup cancelled before the readiness commit");
        }

        // Supervised socket handoff (Z2a interim): the supervisor already drained
        // and reaped the prior child while retaining these sockets. One byte proves
        // every replacement listener and app was built (no-op in plain self-bind
        // mode); only after that proof do the spawned Axum tasks begin accepting.
        if !crate::supervisor::notify_ready() {
            bail!("could not notify the supervisor that every listener is ready");
        }
        serve_activation_tx
            .send(true)
            .map_err(|_| anyhow::anyhow!("serve activation receivers vanished before readiness"))?;

        // The readiness byte plus activation publication is the startup commit.
        // Machine-global routing and every provider/global maintenance actor are
        // admitted only beyond this point, so any earlier failure has nothing
        // outside the retained cleanup set to roll back.
        let catalog = runtime.model_catalog.clone();
        let catalog_config = std::sync::Arc::new(config.clone());
        let catalog_cancel = shutdown.clone();
        background_hosts.push(tokio::spawn(async move {
            catalog
                .run(
                    catalog_config,
                    model_catalog_sources,
                    model_catalog_cache_path,
                    catalog_cancel,
                )
                .await;
        }));
        let managed_claude = if client_routing_ownership.claude_attachment {
            let managed_claude_token = managed_local_tokens
                .for_pool("claude")
                .context("managed-token snapshot is missing its Claude pool token")?
                .to_owned();
            let mode = crate::cli::ClaudeAttachmentMode::for_server(&config.server);
            crate::cli::apply_local_routing_silent(primary_port, &managed_claude_token, mode);
            Some(crate::cli::ManagedClaudeAttachment {
                port: primary_port,
                token: managed_claude_token,
                mode,
            })
        } else {
            None
        };
        let managed_kimi =
            client_routing_ownership
                .kimi_attachment
                .then(|| crate::cli::ManagedKimiAttachment {
                    credential_backed: true,
                    port: config.pools.kimi.port,
                    token: managed_local_tokens
                        .for_pool("kimi")
                        .expect("managed-token snapshot always contains Kimi")
                        .to_owned(),
                });
        // The managed ZCode rule (plan D14, amendment I2): owned only by a
        // canonical daemon with a credential-backed Z.ai listener, and only
        // repaired (never created) by the guardian.
        let managed_zai =
            client_routing_ownership
                .zai_attachment
                .then(|| crate::cli::ManagedZaiAttachment {
                    credential_backed: true,
                    port: config.pools.zai.port,
                    token: managed_local_tokens
                        .for_pool("zai")
                        .expect("managed-token snapshot always contains Z.ai")
                        .to_owned(),
                });

        // A canonical daemon owns cleanup of an opted-in stale Kimi profile
        // (and of a managed ZCode rule) even when this configuration no
        // longer has a credential-backed Kimi (Z.ai) listener: removing the
        // last credential removes only Throttle's own entries. Active
        // ownership is repaired here once, then kept healthy by the guardian.
        // Neither branch needs Claude ownership.
        if client_routing_ownership.canonical_daemon {
            if let Some(home) = dirs::home_dir() {
                let inactive_kimi = crate::cli::ManagedKimiAttachment {
                    credential_backed: false,
                    port: config.pools.kimi.port,
                    token: String::new(),
                };
                let initial_kimi = managed_kimi.as_ref().unwrap_or(&inactive_kimi);
                let inactive_zai = crate::cli::ManagedZaiAttachment {
                    credential_backed: false,
                    port: config.pools.zai.port,
                    token: String::new(),
                };
                let initial_zai = managed_zai.as_ref().unwrap_or(&inactive_zai);
                let _ = crate::cli::repair_managed_client_attachments_once(
                    &home,
                    None,
                    Some(initial_kimi),
                    Some(initial_zai),
                    &crate::cli::client_config_receipt_root(),
                );
            }
        }

        if managed_claude.is_some() || managed_kimi.is_some() || managed_zai.is_some() {
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::cli::settings_guardian_loop(
                managed_claude,
                managed_kimi,
                managed_zai,
                sd,
            )));
        }

        // Session-observation ingress (plan §7.2): the single-writer context
        // ingest actor, admitted with the other committed background owners.
        // A store-open failure logs ERROR and disables ingress — the daemon
        // serves without it (adapters fall back to the durable inbox).
        #[cfg(feature = "sqlite")]
        if config.context.enabled {
            let started = crate::proxy::start_context_ingest_if_enabled(&config);
            tracing::info!(started, "context observation ingress composition");
        }

        for (cfg_arc, pool_state, live_creds) in staged_provider_backgrounds.drain(..) {
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::prefetch_rate_limits(
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                runtime.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::codex_resources::run_manager(
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::openai_token_refresh_loop(
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::kimi_token_refresh_loop(
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                runtime.clone(),
                sd,
            )));
            // BEY-7182: proactive Anthropic refresh within 5 minutes of expiry
            // through the single rotation authority.
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(
                crate::provider::anthropic_refresh::anthropic_token_refresh_loop(
                    cfg_arc.clone(),
                    pool_state.clone(),
                    live_creds.clone(),
                    runtime.clone(),
                    sd,
                ),
            ));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(
                crate::provider::kimi_usage::kimi_usage_poller(
                    cfg_arc.clone(),
                    pool_state.clone(),
                    live_creds.clone(),
                    runtime.clone(),
                    sd,
                ),
            ));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::provider::zai_usage::zai_usage_poller(
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                runtime.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(
                crate::provider::anthropic_usage::anthropic_usage_poller(
                    cfg_arc.clone(),
                    pool_state.clone(),
                    live_creds.clone(),
                    sd,
                ),
            ));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::broker_lease_renewal_loop(
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::cooldown_watcher(
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                runtime.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::recovery_watcher(
                identity,
                cfg_arc.clone(),
                pool_state.clone(),
                live_creds.clone(),
                runtime.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::learned_admission_persister(
                cfg_arc.clone(),
                pool_state.clone(),
                runtime.clone(),
                sd,
            )));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(crate::proxy::health_check_loop(
                cfg_arc,
                pool_state,
                live_creds,
                runtime.clone(),
                sd,
            )));
        }

        if let Some(telem) = relay_telemetry.as_ref().cloned() {
            let state_hb = state.clone();
            let config_hb = std::sync::Arc::new(control_config);
            let started = crate::cli::wall_now_ms();
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(30));
                loop {
                    tokio::select! {
                        biased;
                        _ = sd.cancelled() => break,
                        _ = interval.tick() => {},
                    }
                    let snapshot =
                        crate::proxy::build_status_snapshot(&config_hb, &state_hb, started);
                    telem.push_heartbeat(snapshot).await;
                }
            }));
        }

        if let Some(sb) = supabase.as_ref().cloned() {
            let startup_sb = sb.clone();
            let account_count = all_accounts.len();
            let routing_strategy = config.server.routing_strategy.as_str().to_owned();
            let providers = supabase_start_providers.clone();
            let has_custom_domain = config.server.custom_domain.is_some();
            background_hosts.push(tokio::spawn(async move {
                startup_sb
                    .emit_daemon_start(
                        env!("CARGO_PKG_VERSION"),
                        account_count,
                        &routing_strategy,
                        &providers,
                        has_custom_domain,
                    )
                    .await;
            }));
            let sd = shutdown.clone();
            background_hosts.push(tokio::spawn(async move {
                sb.run_flush_loop(sd).await;
            }));
        }
        Ok::<(), anyhow::Error>(())
    }
    .await;
    // DEF-321: FALLIBLE_LISTENER_SETUP_END

    if let Err(error) = listener_setup {
        // DEF-321: STARTUP_FAILURE_OWNER_CLEANUP_BEGIN
        // The activation watch is still false unless the final send succeeded,
        // but cancellation is level-triggered either way. Join every listener
        // that was already spawned before closing the actors they could feed.
        runtime.close_reserved_capacity_admission();
        shutdown.cancel();
        // Drop the last production sender so the context ingest actor (if it
        // was composed) runs its final bounded inbox drain and exits.
        #[cfg(feature = "sqlite")]
        crate::proxy::uninstall_context_ingest();
        crate::cli::join_axum_servers_without_detaching(handles, std::time::Duration::from_secs(3))
            .await;
        crate::cli::join_background_actors_without_detaching(
            background_hosts,
            std::time::Duration::from_secs(3),
        )
        .await;
        request_lifecycle.drain_requests().await;
        deadline_driver.abort();
        let _ = deadline_driver.await;
        // DEF-347: STARTUP_RELAY_JOIN_AFTER_PRODUCERS
        if let Some(telem) = relay_telemetry.as_ref() {
            telem.shutdown_and_join().await;
        }
        if let Some(runtime) = tool_gateway_runtime.as_ref() {
            runtime.shutdown().await;
        }
        // The refresher is cancelled by the boot token above; join it before
        // returning so no mint outlives this composition.
        if let Some(refresher) = lease_refresher {
            refresher
                .join(crate::tool_gateway::integration::REFRESHER_JOIN_WARN_AFTER)
                .await;
        }

        crate::cli::finish_reserved_capacity_shutdown(
            runtime.as_ref(),
            reserved_capacity.as_ref(),
            reserved_capacity_lifecycle,
            &mut reserved_capacity_worker,
        )
        .await;

        // DEF-321: STARTUP_FAILURE_OWNER_CLEANUP_END
        return Err(error);
    }

    // Wait until the first listener stops, then exit (whole daemon restarts on error).
    let (result, _idx, rest) = futures_util::future::select_all(handles).await;
    // A listener error is also a whole-daemon shutdown boundary. Wake every
    // sibling and retain every serve future through its true Axum connection
    // drain before stopping the recorder. Three seconds is a warning threshold,
    // never an abort boundary; the process supervisor owns the hard stop.
    // DEF-331: NORMAL_BACKGROUND_CLEANUP_BEGIN
    runtime.close_reserved_capacity_admission();
    shutdown.cancel();
    // Drop the last production sender so the context ingest actor (if it was
    // composed) runs its final bounded inbox drain and exits.
    #[cfg(feature = "sqlite")]
    crate::proxy::uninstall_context_ingest();
    crate::cli::join_axum_servers_without_detaching(rest, std::time::Duration::from_secs(3)).await;
    // Keep the deadline live until the gateway and provider/background owners
    // join; it may still own a tool-gateway accepted connection.
    crate::cli::join_background_actors_without_detaching(
        background_hosts,
        std::time::Duration::from_secs(3),
    )
    .await;
    request_lifecycle.drain_requests().await;
    deadline_driver.abort();
    let _ = deadline_driver.await;
    // DEF-347: NORMAL_RELAY_JOIN_AFTER_PRODUCERS
    if let Some(telem) = relay_telemetry.as_ref() {
        telem.shutdown_and_join().await;
    }
    if let Some(runtime) = tool_gateway_runtime.as_ref() {
        runtime.shutdown().await;
    }
    if let Some(refresher) = lease_refresher {
        refresher
            .join(crate::tool_gateway::integration::REFRESHER_JOIN_WARN_AFTER)
            .await;
    }
    crate::cli::finish_reserved_capacity_shutdown(
        runtime.as_ref(),
        reserved_capacity.as_ref(),
        reserved_capacity_lifecycle,
        &mut reserved_capacity_worker,
    )
    .await;
    // DEF-331: NORMAL_BACKGROUND_CLEANUP_END
    // Every accepted request and telemetry producer has finished, and the
    // periodic flush actor has relinquished its queue. Emit one final bounded
    // stop event directly under composition-root ownership.
    if let Some(sb) = supabase {
        let savings = state.savings_snapshot();
        sb.emit_daemon_stop(savings.all_time_cost_usd).await;
    }

    // DEF-350: NORMAL_OWNER_FINALIZATION_END

    result??;
    Ok(())
}

// EDGE_RUNTIME_COMPOSITION_END
//
// A stable tail delimiter for the source-shape detectors that split on
// `pub async fn serve(`. Before Phase 0.5 they used the next function in
// src/cli.rs (`fn attach_classifier_account(`) as their end anchor, which made
// the scanned region depend on which helper happened to be declared next.
// Anchoring on an explicit marker instead means anything added below this line
// is deliberately OUTSIDE the composition body — a choice a reviewer can see,
// rather than an accident of declaration order.

/// Bind inventory sources to the REAL listener partition and its returned live
/// credential handle. The control app constructs a separate map, and legacy
/// `pool_name_for_config` falls back to Claude; neither identifies these sources.
fn model_catalog_sources_for_listener(
    pool: &str,
    config: &crate::config::Config,
    live_credentials: &crate::proxy::LiveCredentials,
) -> Vec<crate::model_catalog::DiscoverySource> {
    config
        .accounts
        .iter()
        .filter(|account| {
            // This is the native-family/actual-legacy-name partition used by
            // the listener loop, not a logical catalog vendor identity.
            account.provider.engine_label() == pool
                && crate::model_catalog::ordinary_source(config, account)
        })
        .map(|account| crate::model_catalog::DiscoverySource {
            pool: pool.to_owned(),
            account: account.clone(),
            live_credentials: live_credentials.clone(),
        })
        .collect()
}

#[cfg(test)]
mod model_catalog_source_tests {
    use super::model_catalog_sources_for_listener;
    use crate::config::{AccountConfig, Config};
    use crate::credential::Credential;
    use crate::provider::Provider;
    use std::sync::Arc;

    fn credential(provider: &Provider, token: &str) -> Credential {
        match provider {
            Provider::Anthropic | Provider::OpenAI => {
                Credential::Oauth(crate::oauth::OAuthCredential {
                    access_token: token.to_owned(),
                    refresh_token: "mock-refresh".to_owned(),
                    expires_at: u64::MAX,
                    email: None,
                    id_token: None,
                    chatgpt_account_id: Some("mock-codex-account".into()),
                    chatgpt_account_is_fedramp: false,
                    kimi_device_id: None,
                })
            }
            Provider::Kimi => Credential::KimiApiKey {
                key: token.to_owned(),
                device_id: "mock-kimi-device".to_owned(),
            },
            _ => Credential::Apikey {
                key: token.to_owned(),
            },
        }
    }

    fn account(name: &str, provider: Provider) -> AccountConfig {
        AccountConfig {
            name: name.to_owned(),
            plan_type: "subscription".to_owned(),
            credential: Some(credential(&provider, "initial-mock-token")),
            provider,
            broker_lease: None,
            upstream_url: None,
            model: None,
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
        }
    }

    #[tokio::test]
    async fn catalog_sources_use_normal_listener_accounts_and_the_returned_live_handle() {
        let classifier = account("classifier", Provider::AnthropicApi);
        let mut missing = account("codex/missing", Provider::OpenAI);
        missing.credential = None;
        let mut blank = account("codex/blank", Provider::OpenAIApi);
        blank.credential = Some(credential(&Provider::OpenAIApi, "   "));
        let cases = [
            (
                "claude",
                Provider::Anthropic,
                vec![
                    account("claude/oauth", Provider::Anthropic),
                    account("claude/api", Provider::AnthropicApi),
                    classifier.clone(),
                ],
                vec!["claude/oauth", "claude/api"],
            ),
            (
                "codex",
                Provider::OpenAI,
                vec![
                    account("codex/oauth", Provider::OpenAI),
                    account("codex/api", Provider::OpenAIApi),
                    missing,
                    blank,
                ],
                vec!["codex/oauth", "codex/api"],
            ),
            (
                "kimi",
                Provider::Kimi,
                vec![account("kimi/key", Provider::Kimi)],
                vec!["kimi/key"],
            ),
            (
                "deepseek",
                Provider::DeepSeek,
                vec![account("deepseek/key", Provider::DeepSeek)],
                vec!["deepseek/key"],
            ),
            (
                "groq",
                Provider::Groq,
                vec![account("groq/key", Provider::Groq)],
                vec!["groq/key"],
            ),
        ];
        let all_accounts = cases
            .iter()
            .flat_map(|(_, _, accounts, _)| accounts.clone())
            .collect();
        let config = Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: crate::config::ServerConfig {
                classifier_account: Some(classifier.name.clone()),
                telemetry: false,
                ..Default::default()
            },
            accounts: all_accounts,
            config_file: "/dev/null".into(),
            model_mapping: Default::default(),
            api_overflow: Default::default(),
            pools: Default::default(),
            secrets: Default::default(),
            classifier: Default::default(),
            bridge: Default::default(),
            capacity: Default::default(),
            budgets: Default::default(),
            context: Default::default(),
            tier_targets: Default::default(),
        };
        let scratch = tempfile::tempdir().unwrap();
        let identity = &throttle_base::product::RC_IDENTITY;
        let paths = throttle_base::product::RuntimePaths::from_roots(
            identity,
            scratch.path().join("config"),
            scratch.path().join("data"),
        );
        let tokens =
            throttle_base::ManagedLocalClientTokens::establish_for(identity, &paths).unwrap();
        let builder = crate::cli::ServeConfigBuilder::new(config.clone());
        let runtime = Arc::new(crate::proxy::Runtime::new());
        for (pool, provider, mut accounts, expected) in cases {
            if provider == Provider::OpenAI {
                // Exactly the production Codex shape: an Anthropic API
                // classifier is attached, but is not a Codex discovery source.
                crate::cli::attach_classifier_account(
                    &mut accounts,
                    &config.accounts,
                    Some("classifier"),
                );
            }
            let provider_config = builder.provider_config(provider, accounts);
            let (_app, live) = crate::proxy::create_proxy_app_with_telemetry_and_tokens(
                provider_config.clone(),
                crate::state::StateStore::new_empty(),
                None,
                None,
                None,
                &runtime,
                &tokens,
                None,
                None,
            )
            .unwrap();
            let sources = model_catalog_sources_for_listener(pool, &provider_config, &live);
            assert_eq!(
                sources
                    .iter()
                    .map(|s| s.account.name.as_str())
                    .collect::<Vec<_>>(),
                expected
            );
            for source in &sources {
                assert_eq!(
                    source.pool, pool,
                    "legacy sources must keep their actual listener name"
                );
                assert!(Arc::ptr_eq(&source.live_credentials, &live));
            }
            let source = &sources[0];
            live.write().await.insert(
                source.account.name.clone(),
                credential(&source.account.provider, "rotated-mock-token").into(),
            );
            assert_eq!(
                source.live_credentials.read().await[&source.account.name].bearer_token(),
                "rotated-mock-token",
                "discovery must borrow provider rotation, not a control/config copy"
            );
        }
    }
}

/// Hand the embedding composition the engine host, exactly once, if it asked
/// for it and if there is one.
///
/// Extracted from [`serve`]'s attach-success arm so the seam has a name a
/// detector can drive (DEF-807). It is the whole production path between the
/// RC agent's `compose_boot` — which installs the hook only under
/// `[agent.usage_producer] enabled = true` — and `FleetExporter::run`, which
/// blocks on the oneshot the hook sends into. Every arm of the exporter's own
/// suite builds an `EngineHost` and sends it down that channel itself, so
/// without this detector a `compose_boot` that left the hook `None`, or a
/// `serve` that fired it in the attach-FAILURE arm, stayed green everywhere
/// while the deployed exporter printed "the state engine never attached" and
/// exported nothing.
///
/// `host` is [`crate::state::StateStore::engine_host`]'s answer, so passing
/// `None` (no engine) correctly drops the hook without calling it: the
/// exporter's receiver then resolves `Err` and it returns an empty receipt
/// rather than spinning.
#[cfg(feature = "sqlite")]
pub(crate) fn fire_engine_attached(
    hook: Option<Box<dyn FnOnce(std::sync::Arc<crate::state_engine::host::EngineHost>) + Send>>,
    host: Option<std::sync::Arc<crate::state_engine::host::EngineHost>>,
) {
    if let (Some(hook), Some(host)) = (hook, host) {
        hook(host);
    }
}

#[cfg(all(test, feature = "sqlite"))]
mod engine_attach_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    /// `serve`'s body, from its signature to the composition's tail marker.
    fn serve_body() -> &'static str {
        let source = include_str!("edge_runtime.rs");
        let start = source
            .find("pub async fn serve(boot: EdgeBoot)")
            .expect("`serve` is still spelled this way");
        let rest = &source[start..];
        let end = rest
            .find("// EDGE_RUNTIME_COMPOSITION_END")
            .expect("the composition tail marker still follows `serve`");
        &rest[..end]
    }

    /// The hook fires exactly once, and with the SAME `Arc` the state store
    /// hands out — not a second host opened beside it. A composition that
    /// received a different engine would export a different machine's events.
    ///
    /// SABOTAGE ARM: make [`super::fire_engine_attached`] a no-op → the
    /// counter reads 0 and this goes red.
    #[test]
    fn the_attach_hook_fires_once_with_the_store_s_own_host() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut state = crate::state::StateStore::load(&dir.path().join("state.json"));
        state
            .attach_state_engine(
                dir.path(),
                std::collections::HashMap::new(),
                "inc-detector".to_owned(),
                env!("CARGO_PKG_VERSION").to_owned(),
                crate::state::now_ms_pub(),
                0,
            )
            .expect("the engine attaches in a scratch directory");
        let host = state.engine_host().expect("a hosted engine has a host");

        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::new(Mutex::new(None));
        let (calls_c, seen_c) = (calls.clone(), seen.clone());
        super::fire_engine_attached(
            Some(Box::new(move |h| {
                calls_c.fetch_add(1, Ordering::SeqCst);
                *seen_c.lock().expect("seen") = Some(h);
            })),
            state.engine_host(),
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "the hook must be invoked exactly once on a successful attach"
        );
        let seen = seen
            .lock()
            .expect("seen")
            .clone()
            .expect("the hook got a host");
        assert!(
            Arc::ptr_eq(&seen, &host),
            "the hook must receive the STORE's own engine host, not a second \
             one opened beside it"
        );
    }

    /// No engine, no invocation: the hook is dropped and the embedding
    /// composition's receiver resolves `Err`, which the fleet exporter
    /// answers by returning an empty receipt instead of spinning.
    #[test]
    fn the_attach_hook_is_not_fired_without_a_host() {
        let calls = Arc::new(AtomicUsize::new(0));
        let calls_c = calls.clone();
        super::fire_engine_attached(
            Some(Box::new(move |_| {
                calls_c.fetch_add(1, Ordering::SeqCst);
            })),
            None,
        );
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    /// The seam is wired into the ONE place that may fire it: `serve`'s
    /// attach-SUCCESS arm, after `attach_state_engine` returned `Ok`, and
    /// nowhere else in the composition.
    ///
    /// A source census is the oracle here because the property is a
    /// composition fact — WHERE the call sits — that no return value carries,
    /// and `serve` cannot be run without binding real listeners. The same
    /// oracle `server.rs`'s `the_maintenance_connection_is_separate_from_the_route_client`
    /// uses.
    ///
    /// SABOTAGE ARM: move the call into the `Err(error) =>` arm → the success
    /// window no longer contains it and this goes red.
    #[test]
    fn serve_fires_the_attach_hook_only_on_a_successful_attach() {
        let body = serve_body();
        assert_eq!(
            body.matches("fire_engine_attached(").count(),
            1,
            "the hook has exactly one call site in the composition"
        );
        let ok_arm = body
            .find("Ok(report) => {")
            .expect("the attach-success arm is still spelled this way");
        let err_arm = body
            .find("Err(error) => {\n                    tracing::warn!(")
            .expect("the attach-failure arm is still spelled this way");
        let call = body
            .find("fire_engine_attached(")
            .expect("the call site is present");
        assert!(
            ok_arm < call && call < err_arm,
            "`fire_engine_attached` must sit INSIDE the attach-success arm: a \
             call in the failure arm (or after both) would hand the fleet \
             exporter a host the engine never opened, or none at all, while \
             every fixture that builds its own host stayed green"
        );
    }
}
