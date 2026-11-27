//! Automatic, bounded model inventory with explicit operator overrides. This is
//! a public discovery projection, not entitlement, health or routing authority.
//!
//! Logical provider/model identities deliberately do not use `Provider::from_str`:
//! OpenCode must be able to discover identities its built-in catalog never knew.

use std::collections::{btree_map::Entry, BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use hv_contracts::ports::inference as port;
use hv_inference::catalog::controls::{self, CatalogLimits, LimitsSource};

use crate::config::{AccountConfig, Config};
use crate::provider::{Provider, WireProtocol};

mod discovery;
mod metadata;
pub use discovery::DiscoverySource;

pub const SCHEMA: &str = "throttle.model-catalog.v2";
pub const VERSION: u32 = 2;
pub const MAX_MODELS: usize = 1024;
pub const MAX_DECLARATIONS: usize = 256;
pub const MAX_PUBLIC_BYTES: usize = 1024 * 1024;
/// Public JSON is consumed by JavaScript clients; larger integers lose identity.
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;
/// OpenCode's built-in provider id for the Z.ai GLM Coding Plan
/// (anomalyco/models.dev@70eb4d9). The `zai` pool and metadata surface map to
/// it in both daemon rows and bundled registry metadata.
pub(crate) const ZAI_PROVIDER_ID: &str = "zai-coding-plan";
/// Request header in which a catalog client names the local credential pools
/// (`auth_pool` values) it can bind, as a comma list such as
/// `claude,codex,kimi,deepseek,zai` (BEY-6962). See [`ClientPools`].
pub const CATALOG_POOLS_HEADER: &str = "x-throttle-catalog-pools";
const MAX_CATALOG_POOLS_HEADER_BYTES: usize = 256;
const MAX_CATALOG_POOL_NAME_BYTES: usize = 32;

/// Absence opts into automatic discovery; declarations are exact overrides.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelCatalogConfig {
    #[serde(default = "enabled_by_default")]
    pub automatic: bool,
    /// Opt-in native Codex model-list discovery. The ChatGPT backend's
    /// `/backend-api/codex/models` route is only answered for the Codex CLI's
    /// own `originator`/`user-agent`, so this probe presents that client
    /// identity. It is off by default (operator decision, 2026-10-19): the
    /// `codex` surface then uses the bundled maintained fallback metadata, the
    /// same posture Claude subscription OAuth already has. API-key `/v1/models`
    /// inventories are unaffected because they send no borrowed identity.
    #[serde(default)]
    pub codex_native_inventory: bool,
    #[serde(default = "default_refresh_interval")]
    pub refresh_interval_secs: u64,
    #[serde(default)]
    pub exclude: Vec<ModelExclusion>,
    #[serde(default)]
    pub models: Vec<ModelDeclaration>,
    /// Loader-owned nonsecret attachment-reference fingerprints. Never a TOML
    /// option or public wire field. AccountConfig deliberately omits these raw
    /// source references, but inventory cache binding must not lose them.
    #[serde(skip)]
    pub(crate) source_identities: BTreeMap<String, String>,
}

fn default_refresh_interval() -> u64 {
    300
}

impl Default for ModelCatalogConfig {
    fn default() -> Self {
        Self {
            automatic: true,
            codex_native_inventory: false,
            refresh_interval_secs: default_refresh_interval(),
            exclude: Vec::new(),
            models: Vec::new(),
            source_identities: BTreeMap::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct ModelExclusion {
    pub pool: String,
    pub request_model: String,
}

/// One runtime-owned resident inventory. Snapshot never performs I/O. The only
/// mutable inventory lives in this Arc, not a process-global singleton.
#[derive(Clone, Default)]
pub struct CatalogService {
    state: Arc<parking_lot::RwLock<discovery::Inventory>>,
    /// Serialize boot/replacement/persistence generations without making a
    /// resident snapshot wait for file I/O or sharing an I/O-held state guard.
    persistence: Arc<tokio::sync::Mutex<()>>,
    /// DEF-2078: the last projected public document, keyed by the resident
    /// inventory revision and the identity of the configuration it was
    /// projected from. Control polls serve it without re-planning listeners,
    /// revalidating declarations, serializing or hashing. Never held while the
    /// state lock is taken for writing.
    projection: Arc<parking_lot::Mutex<Option<Arc<CachedCatalog>>>>,
    /// Test-visible count of full projections performed by `cached_snapshot`.
    #[cfg(test)]
    projections: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    persistence_probe: Arc<parking_lot::Mutex<Option<discovery::PersistenceProbe>>>,
}

/// One projected public catalog and its exact serialized JSON body.
pub struct CachedCatalog {
    inventory_revision: u64,
    /// A `Weak` keeps the configuration allocation alive, so a later `Arc`
    /// cannot reuse its address and alias a stale key (no ABA on reload).
    config: std::sync::Weak<Config>,
    snapshot: ModelCatalogSnapshot,
    body: bytes::Bytes,
    /// The [`ClientPools::LEGACY`] view, rendered once per projection. It is
    /// the same `Bytes` as `body` when no row or pool needs an opt-in pool.
    legacy_body: bytes::Bytes,
    /// The inference catalogue document ([`catalog_document`]) of `snapshot`,
    /// rendered once per projection; `None` when it cannot be projected.
    inference_body: Option<bytes::Bytes>,
}

impl CachedCatalog {
    /// The complete projection, as served to a client binding every pool.
    pub fn snapshot(&self) -> &ModelCatalogSnapshot {
        &self.snapshot
    }

    /// The complete `application/json` body; cloning is a reference-count
    /// increment.
    pub fn body(&self) -> bytes::Bytes {
        self.body.clone()
    }

    /// The body for a client that declared `pools` (BEY-6962): a selection
    /// between two bodies rendered at projection time, never per-request work.
    pub fn body_for(&self, pools: ClientPools) -> bytes::Bytes {
        if pools.zai {
            self.body.clone()
        } else {
            self.legacy_body.clone()
        }
    }

    /// The inference catalogue document's exact JSON (hv-contracts'
    /// `CatalogDocument`, BEY-7522 decision 3): what `CatalogReadPort::catalog`
    /// returns to the engine, under this projection's revision. `None` when
    /// the snapshot cannot be projected into the port's bounds (more than
    /// `CATALOG_MODELS_MAX` qualifying rows). The native route serves it (PR
    /// 3); nothing serves it yet.
    pub fn inference_catalog_body(&self) -> Option<bytes::Bytes> {
        self.inference_body.clone()
    }

    fn matches(&self, inventory_revision: u64, config: &Arc<Config>) -> bool {
        self.inventory_revision == inventory_revision
            && std::ptr::eq(self.config.as_ptr(), Arc::as_ptr(config))
    }
}

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelDeclaration {
    pub provider_id: String,
    pub id: String,
    pub name: String,
    #[serde(default = "enabled_by_default")]
    pub enabled: bool,
    /// Native pool id, or the exact name of a configured legacy listener.
    pub pool: String,
    pub request_model: String,
    pub limits: ModelLimits,
    pub capabilities: ModelCapabilities,
}

fn enabled_by_default() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelLimits {
    pub context: u64,
    pub output: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input: Option<u64>,
}

#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelCapabilities {
    pub tools: bool,
    pub input: Vec<Modality>,
    pub output: Vec<Modality>,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Modality {
    Text,
    Image,
    Audio,
    Video,
    Pdf,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Messages,
    Responses,
    Chat,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ModelOrigin {
    Automatic,
    Configured,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CatalogModel {
    pub provider_id: String,
    pub id: String,
    pub name: String,
    /// Operator enabled AND a matching credential-backed normal listener exists.
    /// This says nothing about upstream authorization, expiry, or capacity.
    pub enabled: bool,
    pub request_model: String,
    pub pool: String,
    pub protocol: Protocol,
    pub port: u16,
    pub base_path: &'static str,
    pub auth_pool: &'static str,
    pub limits: ModelLimits,
    pub capabilities: ModelCapabilities,
    pub origin: ModelOrigin,
    /// What the model takes, as the hv-contracts inference port's catalogue
    /// entry declares it (BEY-7522 wave 1 PR 2b): built by
    /// `hv_inference::catalog::controls` for a `claude`-pool Messages row
    /// whose request model resolves to a row of the Claude capability table,
    /// and `None` for every other row, which the engine reads as
    /// catalogue-unknown. Sealing fills it ([`seal`]), and the snapshot
    /// `revision` digests it. It is served in the inference catalogue
    /// document ([`catalog_document`]) and never in the classic
    /// `/v1/model-catalog` body: that body's readers check each row's members
    /// exactly (the OpenCode plugin's `exact` row check rejects the whole
    /// document on an unknown member), so the body keeps its shape.
    #[serde(skip)]
    pub controls: Option<port::ModelControls>,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct CatalogPool {
    pub pool: String,
    pub protocol: Protocol,
    pub port: u16,
    pub base_path: &'static str,
    pub auth_pool: &'static str,
    pub scope: String,
    pub preserve_missing: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ModelCatalogSnapshot {
    pub schema: &'static str,
    pub version: u32,
    /// Lowercase SHA-256 of the canonical public envelope without `revision`,
    /// together with the Claude capability table's `MODEL_CAPS_VERSION` and
    /// every row's controls ([`CatalogModel::controls`]), so a change to the
    /// table or to any entry changes it. The inference catalogue document
    /// carries it as a [`port::CatalogRevision`] ([`catalog_revision`]).
    pub revision: String,
    pub models: Vec<CatalogModel>,
    pub pools: Vec<CatalogPool>,
    pub exclusions: Vec<ModelExclusion>,
    /// The daemon's optional recorded-account model. This is a catalogue
    /// projection field and is excluded from the legacy public snapshot.
    #[serde(skip)]
    pub default_model: Option<hv_contracts::model::ModelRef>,
}

impl ModelCatalogConfig {
    pub(crate) fn remember_source(&mut self, name: &str, reference: &impl Serialize) -> Result<()> {
        self.source_identities.insert(
            name.to_owned(),
            hex::encode(Sha256::digest(serde_json::to_vec(reference)?)),
        );
        Ok(())
    }

    /// Validate the strict public declaration before resolving credentials.
    pub fn validate(&self) -> Result<()> {
        if !(1..=3600).contains(&self.refresh_interval_secs) {
            bail!("model_catalog.refresh_interval_secs must be in 1..3600");
        }
        if self.models.len() > MAX_DECLARATIONS {
            bail!("model_catalog.models must contain at most {MAX_DECLARATIONS} entries");
        }
        if self.exclude.len() > MAX_MODELS {
            bail!("model_catalog.exclude must contain at most {MAX_MODELS} entries");
        }
        let mut exclusions = BTreeSet::new();
        for exclusion in &self.exclude {
            validate_identifier(&exclusion.pool, "model_catalog.exclude.pool")?;
            validate_model_id(
                &exclusion.request_model,
                "model_catalog.exclude.request_model",
            )?;
            if !exclusions.insert(exclusion) {
                bail!("model_catalog.exclude contains a duplicate selector");
            }
        }
        let mut keys = BTreeSet::new();
        for (index, model) in self.models.iter().enumerate() {
            let field = format!("model_catalog.models[{index}]");
            validate_identifier(&model.provider_id, &format!("{field}.provider_id"))?;
            validate_identifier(&model.pool, &format!("{field}.pool"))?;
            validate_model_id(&model.id, &format!("{field}.id"))?;
            validate_model_id(&model.request_model, &format!("{field}.request_model"))?;
            validate_name(&model.name)?;
            if !keys.insert((&model.provider_id, &model.id)) {
                bail!("{field} duplicates a (provider_id, id) declaration");
            }
            validate_metadata(&model.limits, &model.capabilities)?;
        }
        Ok(())
    }
}

fn validate_name(name: &str) -> Result<()> {
    if name.trim().is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        bail!("model name must be nonempty, at most 256 bytes, and contain no controls");
    }
    Ok(())
}

fn validate_metadata(limits: &ModelLimits, capabilities: &ModelCapabilities) -> Result<()> {
    if limits.context == 0
        || limits.output == 0
        || limits.context > MAX_SAFE_INTEGER
        || limits.output > limits.context
        || limits
            .input
            .is_some_and(|input| input == 0 || input > limits.context)
    {
        bail!("model limits require positive safe context/output, output <= context, and optional positive input <= context");
    }
    for modalities in [&capabilities.input, &capabilities.output] {
        let unique: BTreeSet<_> = modalities.iter().collect();
        if modalities.is_empty() || modalities.len() > 5 || unique.len() != modalities.len() {
            bail!("model modalities must be nonempty, distinct text/image/audio/video/pdf values");
        }
    }
    Ok(())
}

fn validate_identifier(value: &str, field: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        bail!("{field} requires 1..128 ASCII alphanumeric/dot/underscore/dash bytes");
    }
    Ok(())
}

fn validate_model_id(value: &str, field: &str) -> Result<()> {
    if value.trim().is_empty()
        || value.len() > 256
        || value.contains('#')
        || value.chars().any(char::is_control)
    {
        bail!("{field} must be nonempty, at most 256 bytes, and contain no controls or #");
    }
    Ok(())
}

/// BEY-6298: whether a client model id is one of the bundled, unpriced ids on a
/// paid-overflow surface (`claude`, `codex`, `openai-api`). The set is fixed at
/// compile time and equals the reviewed price-gate allowlist, so the unpriced-
/// refusal counter may always label these ids without unbounded growth.
pub(crate) fn is_bundled_unpriced_paid_overflow_id(id: &str) -> bool {
    metadata::bundled_unpriced_on_paid_overflow_surface(id)
}

/// The existing forwarding resolver, shared with the serve path so Kimi catalog
/// validation cannot drift from real dispatch. Native Claude/Codex/DeepSeek
/// passthrough does NOT use this value to rewrite the incoming model.
pub(crate) fn resolve_model(
    incoming: &str,
    account: &AccountConfig,
    mapping: &HashMap<String, String>,
) -> String {
    // Muse Code and Z.ai keep their own provider-native model namespace and a
    // tier map for foreign (Claude) ids; every other provider keeps the
    // historical pin → mapping → default resolution byte-for-byte.
    if let Some(target) = crate::proxy::resolve_native_namespace_model(
        &account.provider,
        incoming,
        account.model.as_deref(),
        mapping,
    ) {
        return target;
    }
    if let Some(model) = &account.model {
        return model.clone();
    }
    if let Some(model) = mapping.get(incoming) {
        return model.clone();
    }
    let default = account.provider.default_model();
    if !default.is_empty() {
        return default.to_owned();
    }
    incoming.to_owned()
}

#[derive(Clone, Copy)]
struct Listener {
    protocol: Protocol,
    port: u16,
    base_path: &'static str,
    auth_pool: &'static str,
    planned: bool,
    credential_backed: bool,
}

/// Reuse the production socket plan, not a synthetic generic legacy listener.
/// Native metadata is retained even for absent listeners, to publish disabled
/// ownership/tombstone rows without advertising default pools as enabled.
fn listeners(config: &Config) -> BTreeMap<String, Listener> {
    let planned: BTreeMap<_, _> = crate::supervisor::planned_listeners(config, &config.server.host)
        .into_iter()
        .map(|(name, _, port)| (name, port))
        .collect();
    let mut listeners = BTreeMap::new();
    for (pool, protocol, port, base_path) in [
        (
            "claude",
            Protocol::Messages,
            config.pools.claude.port,
            "/v1",
        ),
        (
            "codex",
            Protocol::Responses,
            config.pools.codex.port,
            "/backend-api/codex",
        ),
        ("kimi", Protocol::Messages, config.pools.kimi.port, "/v1"),
        (
            "deepseek",
            Protocol::Chat,
            config.pools.deepseek.port,
            "/v1",
        ),
        ("zai", Protocol::Messages, config.pools.zai.port, "/v1"),
    ] {
        listeners.insert(
            pool.to_owned(),
            Listener {
                protocol,
                port: planned.get(pool).copied().unwrap_or(port),
                base_path,
                auth_pool: pool,
                planned: planned.contains_key(pool),
                credential_backed: false,
            },
        );
    }
    for account in &config.accounts {
        let pool = account_pool(account);
        let listener = match listeners.entry(pool) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => {
                let Some(port) = planned.get(entry.key()) else {
                    continue;
                };
                let protocol = match account.provider.wire_protocol() {
                    WireProtocol::Anthropic => Protocol::Messages,
                    WireProtocol::OpenAIResponses => Protocol::Responses,
                    WireProtocol::OpenAICompat => Protocol::Chat,
                };
                entry.insert(Listener {
                    protocol,
                    port: *port,
                    base_path: if protocol == Protocol::Responses {
                        "/backend-api/codex"
                    } else {
                        "/v1"
                    },
                    // Legacy requests run through AnthropicDialect::CLAUDE,
                    // including native chat passthrough on /v1/chat/completions.
                    auth_pool: "claude",
                    planned: true,
                    credential_backed: false,
                })
            }
        };
        listener.credential_backed |= ordinary_source(config, account);
    }
    listeners
}

fn account_pool(account: &AccountConfig) -> String {
    match account.provider {
        Provider::Anthropic | Provider::AnthropicApi => "claude".to_owned(),
        Provider::OpenAI | Provider::OpenAIApi => "codex".to_owned(),
        ref provider => provider.to_string(),
    }
}

/// Match the ordinary serve selector: classifier standing is not backing for
/// interactive models, even when it is the only valid configured credential.
pub(crate) fn ordinary_source(config: &Config, account: &AccountConfig) -> bool {
    config.server.classifier_account.as_deref() != Some(account.name.as_str())
        && account
            .credential
            .as_ref()
            .is_some_and(|credential| !credential.bearer_token().trim().is_empty())
}

/// Validate listener bindings and Kimi's existing model-resolution contract.
/// Check EVERY matching configured Kimi account, even a currently uncredentialed
/// one: later credential attachment must not turn one declaration into roulette.
pub fn validate_for_config(config: &Config) -> Result<()> {
    validated_listeners(config).map(|_| ())
}

fn validated_listeners(config: &Config) -> Result<BTreeMap<String, Listener>> {
    config.pools.model_catalog.validate()?;
    let listeners = listeners(config);
    // Inventory bounds belong to the optional reader/worker, not daemon account
    // capacity. Keep startup validation limited to this configuration contract.
    if listeners
        .values()
        .any(|listener| listener.planned && listener.credential_backed && listener.port == 0)
    {
        bail!("model_catalog requires a fixed nonzero listener port; ephemeral port zero cannot be advertised");
    }
    for (index, model) in config.pools.model_catalog.models.iter().enumerate() {
        if !listeners.contains_key(&model.pool) {
            bail!("model_catalog.models[{index}].pool must name claude/codex/kimi/deepseek/zai or an actual configured legacy listener from planned_listeners (not a generic legacy pool)");
        }
        if listeners[&model.pool].port == 0 {
            bail!("model_catalog.models[{index}].pool requires a fixed nonzero listener port; ephemeral port zero cannot be advertised");
        }
        if model.enabled && model.pool == "kimi" {
            for account in config
                .accounts
                .iter()
                .filter(|account| account.provider == Provider::Kimi)
            {
                if resolve_model(&model.request_model, account, &config.model_mapping)
                    != model.request_model
                {
                    bail!("model_catalog.models[{index}].request_model would be rewritten by Kimi; provide an identity model_mapping entry for request_model or a consistent account model pin on every configured Kimi account");
                }
            }
        }
    }
    Ok(listeners)
}

/// Pure bounded configuration projection. No provider I/O, runtime health,
/// credential-store reads, history, money, or account selection is involved.
pub fn snapshot(config: &Config) -> Result<ModelCatalogSnapshot> {
    CatalogService::default().snapshot(config)
}

impl CatalogService {
    /// Uncached projection of the current resident inventory.
    pub fn snapshot(&self, config: &Config) -> Result<ModelCatalogSnapshot> {
        project(config, &self.state.read())
    }

    /// The control-poll path (DEF-2078). The resident inventory changes only on
    /// restore/commit (each advances its revision) and the configuration only
    /// by replacing its `Arc`, so a hit is exact, not time-based staleness. A
    /// miss projects under the state READ lock exactly as `snapshot` does and
    /// serializes after releasing it; the write lock is never held here.
    /// Refusals are not cached: an invalid configuration re-refuses each poll.
    pub fn cached_snapshot(&self, config: &Arc<Config>) -> Result<Arc<CachedCatalog>> {
        let (inventory_revision, snapshot) = {
            let state = self.state.read();
            let inventory_revision = state.revision();
            if let Some(hit) = self
                .projection
                .lock()
                .as_ref()
                .filter(|cached| cached.matches(inventory_revision, config))
            {
                return Ok(Arc::clone(hit));
            }
            #[cfg(test)]
            {
                use std::sync::atomic::Ordering;
                self.projections.fetch_add(1, Ordering::SeqCst);
            }
            (inventory_revision, project(config, &state)?)
        };
        let body = bytes::Bytes::from(serde_json::to_vec(&snapshot)?);
        let legacy_body = match client_view(&snapshot, ClientPools::LEGACY)? {
            Some(legacy) => bytes::Bytes::from(serde_json::to_vec(&legacy)?),
            None => body.clone(),
        };
        // A snapshot the port's bounds cannot hold has no inference document;
        // the classic body is served regardless.
        let inference_body = catalog_document(&snapshot)
            .and_then(|document| serde_json::to_vec(&document).map_err(anyhow::Error::from))
            .map(bytes::Bytes::from)
            .ok();
        let cached = Arc::new(CachedCatalog {
            inventory_revision,
            config: Arc::downgrade(config),
            snapshot,
            body,
            legacy_body,
            inference_body,
        });
        // A racing poll may have stored a different key meanwhile; lookups
        // always compare the key against the live revision, so last-writer-wins
        // here can cost one recomputation but never serve a stale document.
        *self.projection.lock() = Some(Arc::clone(&cached));
        Ok(cached)
    }
}

fn project(config: &Config, inventory: &discovery::Inventory) -> Result<ModelCatalogSnapshot> {
    let mut listeners = validated_listeners(config)?;
    discovery::apply_live_source_backing(config, &mut listeners, inventory)?;
    let (automatic, pools) = discovery::project_inventory(config, &listeners, inventory)?;
    let mut models: BTreeMap<_, _> = automatic
        .into_iter()
        .map(|model| ((model.provider_id.clone(), model.id.clone()), model))
        .collect();
    for model in &config.pools.model_catalog.models {
        let listener = &listeners[&model.pool];
        let mut capabilities = model.capabilities.clone();
        capabilities.input.sort();
        capabilities.output.sort();
        let row = CatalogModel {
            provider_id: model.provider_id.clone(),
            id: model.id.clone(),
            name: model.name.clone(),
            enabled: model.enabled && listener.planned && listener.credential_backed,
            request_model: model.request_model.clone(),
            pool: model.pool.clone(),
            protocol: listener.protocol,
            port: listener.port,
            base_path: listener.base_path,
            auth_pool: listener.auth_pool,
            limits: model.limits.clone(),
            capabilities,
            origin: ModelOrigin::Configured,
            // Sealing fills it ([`seal`]).
            controls: None,
        };
        models.insert((row.provider_id.clone(), row.id.clone()), row);
    }
    if models.len() > MAX_MODELS {
        bail!("combined model inventory exceeds {MAX_MODELS} rows");
    }
    let mut exclusions = config.pools.model_catalog.exclude.clone();
    exclusions.sort();
    let models: Vec<_> = models
        .into_values()
        .map(|mut row| {
            if exclusions.iter().any(|exclude| {
                exclude.pool == row.pool && exclude.request_model == row.request_model
            }) {
                row.enabled = false;
            }
            row
        })
        .collect();
    let mut snapshot = seal(models, pools, exclusions)?;
    snapshot.default_model = default_model_for(config, &snapshot);
    Ok(snapshot)
}

/// The catalogue's `default_model` (VIBE-3155): the recorded account's own
/// model when one is connected; else the connected Claude account's declared
/// provider default (`anthropic-api`, an API key: `claude-haiku-5-5`;
/// `anthropic`, a subscription: its own), and only when that id is an enabled
/// row of the claude pool with controls, so the agent can resolve and send
/// it. Never an invented id; derived here at every seal and stored in no
/// document.
fn default_model_for(
    config: &Config,
    snapshot: &ModelCatalogSnapshot,
) -> Option<hv_contracts::model::ModelRef> {
    let claude = |model: &str| {
        Some(hv_contracts::model::ModelRef {
            pool: hv_contracts::ident::Name::new(CLAUDE_POOL).ok()?,
            model: hv_contracts::ident::Name::new(model).ok()?,
            effort: None,
        })
    };
    if let Some(model) = config
        .accounts
        .iter()
        .find(|account| account.name == "recorded")
        .and_then(|account| account.model.as_deref())
    {
        return claude(model);
    }
    let connected = config.accounts.iter().find(|account| {
        matches!(
            account.provider,
            Provider::Anthropic | Provider::AnthropicApi
        ) && ordinary_source(config, account)
            && !crate::recorded_binding::is_recorded_account(account)
    })?;
    let declared = connected.provider.default_model();
    let listed = snapshot.models.iter().any(|row| {
        row.enabled && row.pool == CLAUDE_POOL && row.id == declared && row.controls.is_some()
    });
    listed.then(|| claude(declared)).flatten()
}

/// The local credential pools a catalog client declared it can bind, from
/// [`CATALOG_POOLS_HEADER`] (BEY-6962). `zai` is the only opt-in pool: a
/// consumer that predates it rejects the whole document on an `auth_pool=zai`
/// row, so such rows and the `zai` pool entry are served only to a client
/// that names `zai`. Every other pool is served to every client unchanged.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientPools {
    zai: bool,
}

impl ClientPools {
    /// An absent, repeated, oversized or malformed header: a legacy client.
    pub const LEGACY: Self = Self { zai: false };

    /// Parse every received value of [`CATALOG_POOLS_HEADER`]. Exactly one
    /// value of at most 256 bytes is accepted: a comma list of 1..=32-byte
    /// `[a-z0-9._-]` pool names, each optionally surrounded by spaces or tabs.
    /// Unknown well-formed names are ignored; anything else is [`Self::LEGACY`].
    /// Bounded work per request, independent of catalog size.
    pub fn from_header_values<V: AsRef<[u8]>>(values: impl IntoIterator<Item = V>) -> Self {
        let mut values = values.into_iter();
        let (Some(value), None) = (values.next(), values.next()) else {
            return Self::LEGACY;
        };
        let value = value.as_ref();
        if value.len() > MAX_CATALOG_POOLS_HEADER_BYTES {
            return Self::LEGACY;
        }
        let mut pools = Self::LEGACY;
        for name in value.split(|byte| *byte == b',') {
            let name = name.trim_ascii();
            if name.is_empty()
                || name.len() > MAX_CATALOG_POOL_NAME_BYTES
                || !name.iter().all(|&byte| {
                    byte.is_ascii_lowercase()
                        || byte.is_ascii_digit()
                        || matches!(byte, b'.' | b'_' | b'-')
                })
            {
                return Self::LEGACY;
            }
            pools.zai |= name == b"zai";
        }
        pools
    }

    fn binds(self, auth_pool: &str) -> bool {
        auth_pool != "zai" || self.zai
    }
}

/// The projection served to a client that declared `pools`: rows and pools
/// bound to an auth pool it did not name are omitted and the revision is
/// recomputed over what remains. Everything else (other rows, other pools,
/// exclusions) is unchanged. `None` when nothing is omitted, so such a client
/// receives the identical document and bytes.
pub fn client_view(
    snapshot: &ModelCatalogSnapshot,
    pools: ClientPools,
) -> Result<Option<ModelCatalogSnapshot>> {
    if snapshot.models.iter().all(|row| pools.binds(row.auth_pool))
        && snapshot
            .pools
            .iter()
            .all(|pool| pools.binds(pool.auth_pool))
    {
        return Ok(None);
    }
    let mut projected = seal(
        snapshot
            .models
            .iter()
            .filter(|row| pools.binds(row.auth_pool))
            .cloned()
            .collect(),
        snapshot
            .pools
            .iter()
            .filter(|pool| pools.binds(pool.auth_pool))
            .cloned()
            .collect(),
        snapshot.exclusions.clone(),
    )?;
    projected.default_model = snapshot.default_model.clone();
    Ok(Some(projected))
}

/// Fill every row's controls, stamp the public revision over the canonical
/// envelope, the capability table's version and the controls, and enforce
/// the public byte bound.
fn seal(
    models: Vec<CatalogModel>,
    pools: Vec<CatalogPool>,
    exclusions: Vec<ModelExclusion>,
) -> Result<ModelCatalogSnapshot> {
    seal_at(
        models,
        pools,
        exclusions,
        crate::model_caps::MODEL_CAPS_VERSION,
    )
}

/// [`seal`] under an explicit capability-table version, so a test can bump it.
fn seal_at(
    mut models: Vec<CatalogModel>,
    pools: Vec<CatalogPool>,
    exclusions: Vec<ModelExclusion>,
    caps_version: &str,
) -> Result<ModelCatalogSnapshot> {
    for row in &mut models {
        row.controls = row_controls(row);
    }
    let revision = revision_of(&models, &pools, &exclusions, caps_version)?;
    let snapshot = ModelCatalogSnapshot {
        schema: SCHEMA,
        version: VERSION,
        revision,
        models,
        pools,
        exclusions,
        default_model: None,
    };
    if serde_json::to_vec(&snapshot)?.len() > MAX_PUBLIC_BYTES {
        bail!("public model inventory exceeds 1 MiB");
    }
    Ok(snapshot)
}

/// The snapshot revision: SHA-256 over the canonical public envelope, the
/// capability table's version and each row's controls. The controls are
/// listed apart from `models` because the public row omits them.
fn revision_of(
    models: &[CatalogModel],
    pools: &[CatalogPool],
    exclusions: &[ModelExclusion],
    caps_version: &str,
) -> Result<String> {
    #[derive(Serialize)]
    struct Contents<'a> {
        schema: &'static str,
        version: u32,
        caps_version: &'a str,
        models: &'a [CatalogModel],
        controls: Vec<RowControls<'a>>,
        pools: &'a [CatalogPool],
        exclusions: &'a [ModelExclusion],
    }
    #[derive(Serialize)]
    struct RowControls<'a> {
        provider_id: &'a str,
        id: &'a str,
        controls: &'a port::ModelControls,
    }
    let controls = models
        .iter()
        .filter_map(|row| {
            row.controls.as_ref().map(|controls| RowControls {
                provider_id: &row.provider_id,
                id: &row.id,
                controls,
            })
        })
        .collect();
    let contents = Contents {
        schema: SCHEMA,
        version: VERSION,
        caps_version,
        models,
        controls,
        pools,
        exclusions,
    };
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(&contents)?)))
}

/// The pool whose Messages rows the Claude capability table describes.
const CLAUDE_POOL: &str = "claude";

/// The controls of `row`, as `hv_inference::catalog::controls` builds them
/// (BEY-7522 wave 1 PR 2b): for a `claude`-pool Messages row whose request
/// model resolves to a capability-table row, with the row's output limit
/// and where that limit was read. `None` for any other row, and for a row
/// the builder refuses (the entry would contradict the table or its limits
/// admit no cited range): the engine then reads the model as
/// catalogue-unknown, never as a guess.
fn row_controls(row: &CatalogModel) -> Option<port::ModelControls> {
    if row.pool != CLAUDE_POOL || row.protocol != Protocol::Messages {
        return None;
    }
    let caps_row = crate::model_caps::caps_row(&row.request_model)?;
    let source = match row.origin {
        ModelOrigin::Configured => LimitsSource::Declaration,
        // Automatic limits are the bundled metadata at its pin, narrowed by
        // discovery, or discovery alone for an id the metadata lacks.
        ModelOrigin::Automatic => match metadata::exact(CLAUDE_POOL, &row.id) {
            Ok(Some(_)) => LimitsSource::Inventory {
                metadata_revision: metadata::pinned_revision().ok()?,
                retrieved_at: metadata::RETRIEVED_AT,
            },
            Ok(None) => LimitsSource::Discovery,
            Err(_) => return None,
        },
    };
    let limits = CatalogLimits {
        output_tokens: row.limits.output,
        source,
    };
    match controls::model_controls(caps_row, &limits) {
        Ok(controls) => Some(controls),
        Err(error) => {
            tracing::warn!(
                model = %row.id,
                %error,
                "catalogue controls refused; the row is served as catalogue-unknown"
            );
            None
        }
    }
}

/// The inference catalogue revision of `snapshot` (BEY-7522 decision 3): the
/// leading 52 bits of its SHA-256 `revision`, an integer JavaScript keeps
/// exactly. It is an opaque content revision, compared only for equality,
/// never for order: equal snapshots have equal revisions, and a change to
/// anything the revision digests (a row, a row's controls, the capability
/// table's version) changes it, but for a 2^-52 collision. `0` means no
/// snapshot (the port's default, the revision of a reader that never read
/// the catalogue), so it is never served: a digest whose leading 52 bits are
/// zero is served as `1`. `None` when `revision` is not a sealed one.
pub fn catalog_revision(snapshot: &ModelCatalogSnapshot) -> Option<port::CatalogRevision> {
    let revision = snapshot.revision.as_str();
    if revision.len() != 64
        || !revision
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return None;
    }
    let leading = u64::from_str_radix(revision.get(..13)?, 16).ok()?;
    Some(port::CatalogRevision(leading.max(1)))
}

/// The inference catalogue document of `snapshot`: hv-contracts'
/// `CatalogDocument`, what `CatalogReadPort::catalog` returns and what the
/// engine validates a request's controls against, under [`catalog_revision`].
/// One model per enabled row that carries controls, named by its pool and
/// catalogue id with no effort. A row whose pool or id is not a port name, or
/// whose (pool, id) pair repeats, is left out: it cannot be named
/// unambiguously. Project it from the complete snapshot, never a
/// [`client_view`]. Errors on an unsealed snapshot or more than
/// `CATALOG_MODELS_MAX` models.
///
/// Each model's other members say only what the daemon knows: `efforts` is
/// the wire spelling of its entry's cited effort levels (empty where the
/// ladder is uncited; `hyperthink` is never listed, it asks for the level
/// marked `family_max`), `context_window` is its catalogue context limit,
/// `output_reserve` is unknown (`None`: the daemon publishes no reserve),
/// `aliases` is empty (the daemon publishes no request alias here), and
/// `admitted` is [`dispatch_admits_client`], the same answer dispatch gives.
///
/// Only a model the daemon can dispatch is listed. A row that is not
/// `enabled` (no credential-backed listener for its pool, disabled by the
/// operator, or excluded) stays out of the document: it is never listed, as
/// admitted or otherwise.
pub fn catalog_document(snapshot: &ModelCatalogSnapshot) -> Result<port::CatalogDocument> {
    let Some(revision) = catalog_revision(snapshot) else {
        bail!("the model catalog snapshot is not sealed");
    };
    let named: Vec<_> = snapshot
        .models
        .iter()
        .filter(|row| row.enabled)
        .filter_map(|row| {
            let controls = row.controls.clone()?;
            let model = hv_contracts::model::ModelRef {
                pool: hv_contracts::ident::Name::new(&row.pool).ok()?,
                model: hv_contracts::ident::Name::new(&row.id).ok()?,
                effort: None,
            };
            let efforts = controls
                .effort_levels
                .as_slice()
                .iter()
                .map(|level| {
                    hv_contracts::ident::Name::new(hv_contracts::model::WireEnum::wire(level.level))
                })
                .collect::<Result<Vec<_>, _>>()
                .ok()?;
            Some(port::CatalogModel {
                model,
                aliases: hv_contracts::ident::BoundedVec::empty(),
                efforts: hv_contracts::ident::BoundedVec::new(efforts).ok()?,
                context_window: Some(row.limits.context),
                output_reserve: None,
                admitted: dispatch_admits_client(row),
                controls,
                replay_rule: None,
                binding_scope: None,
                // Every listed row is a row of the Claude table (it has
                // controls): its provider takes cache marks in the request.
                cache_mechanism: Some(crate::native_inference::cache_marks::mechanism()),
                thinking_modes: None,
                tool_choice_under_thinking: None,
                tariff: None,
                interleaved_field: None,
                reasoning_mode: None,
                tool_style: None,
                strict_schema: None,
                parallel_tools: None,
            })
        })
        .collect();
    let mut seen: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    for entry in &named {
        *seen
            .entry((entry.model.pool.as_str(), entry.model.model.as_str()))
            .or_default() += 1;
    }
    let models: Vec<_> = named
        .iter()
        .filter(|entry| seen[&(entry.model.pool.as_str(), entry.model.model.as_str())] == 1)
        .cloned()
        .collect();
    Ok(port::CatalogDocument {
        revision,
        models: hv_contracts::ident::BoundedVec::new(models).map_err(|_| {
            anyhow::anyhow!(
                "more than {} models qualify for the inference catalogue",
                port::CATALOG_MODELS_MAX
            )
        })?,
        default_model: snapshot.default_model.clone(),
    })
}

/// T9's answer for the engine's client class on `row`: `false` exactly when
/// the native route would refuse the model with `client_not_admitted`. The
/// daemon has no per-client-class model refusal: no dispatch site emits
/// `client_not_admitted` (the test
/// `catalog_document_admitted_matches_what_dispatch_refuses` holds the two
/// equal by reading the dispatch sources, and holds this function the one
/// decision site), so every listed model is admitted. When T9 lands, this
/// answers from the decision dispatch uses, and the document's `admitted`
/// carries it with no schema change. `admitted` answers T9 (the client
/// class) and never peer admission: the native socket's not-admitted
/// refusals (a peer, a credential, a media type, an invalid or oversized
/// request, and PR 5's session refusals) are the socket's, decided before
/// any model, and never change it.
const fn dispatch_admits_client(_row: &CatalogModel) -> bool {
    true
}

/// Whether a request's catalogue revision is `snapshot`'s (BEY-7522 decision
/// 3). The engine validated the request's controls against the catalogue
/// document it read, so a revision other than the current one, stale or never
/// served, is refused with `control_unsupported_by_model`, and the engine
/// reads the catalogue and validates again. Revisions are compared for
/// equality only: a mismatch means "validate again", never older or newer. `snapshot` is the complete
/// projection the document was served from. The native route applies it
/// (PR 3) through [`request_controls_revision_matches`].
pub fn controls_revision_matches(
    request_revision: port::CatalogRevision,
    snapshot: &ModelCatalogSnapshot,
) -> Result<(), port::InferenceRefusal> {
    match catalog_revision(snapshot) {
        Some(current) if current == request_revision => Ok(()),
        _ => Err(port::InferenceRefusal::ControlUnsupportedByModel),
    }
}

/// The port's rule for one request (`InferenceRequest::catalog_revision`): a
/// request that sets no control is not refused for its revision; one that
/// sets any control is held to [`controls_revision_matches`].
pub fn request_controls_revision_matches(
    controls: &port::RequestControls,
    request_revision: port::CatalogRevision,
    snapshot: &ModelCatalogSnapshot,
) -> Result<(), port::InferenceRefusal> {
    if *controls == port::RequestControls::default() {
        return Ok(());
    }
    controls_revision_matches(request_revision, snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::credential::Credential;

    pub(super) fn config(accounts: Vec<AccountConfig>) -> Config {
        let mut config = Config {
            schema_version: crate::config::CONFIG_SCHEMA_VERSION,
            server: Default::default(),
            accounts,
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
        // Existing declaration characterizations intentionally isolate the
        // explicit-only contract; automatic/default behavior has separate tests.
        config.pools.model_catalog.automatic = false;
        config
    }

    pub(super) fn account(provider: Provider) -> AccountConfig {
        AccountConfig {
            name: format!("private-{provider}-account"),
            plan_type: "private-plan".into(),
            provider,
            credential: Some(Credential::Apikey {
                key: "private-upstream-key".into(),
            }),
            broker_lease: None,
            upstream_url: Some("https://private-upstream.example.test".into()),
            model: None,
            fable_subscription_share: crate::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
        }
    }

    pub(super) fn declaration(pool: &str) -> ModelDeclaration {
        ModelDeclaration {
            provider_id: "future.vendor_1-x".into(),
            id: format!("selectable/{pool}-future"),
            name: format!("Future {pool}"),
            enabled: true,
            pool: pool.into(),
            request_model: if pool == "kimi" {
                Provider::Kimi.default_model().into()
            } else {
                format!("wire/{pool}-future")
            },
            limits: ModelLimits {
                context: 200_000,
                output: 32_000,
                input: Some(180_000),
            },
            capabilities: ModelCapabilities {
                tools: true,
                input: vec![Modality::Text, Modality::Image, Modality::Pdf],
                output: vec![Modality::Text],
            },
        }
    }

    #[test]
    fn model_catalog_refuses_ephemeral_listener_ports_instead_of_advertising_zero() {
        let mut config = config(vec![account(Provider::Anthropic)]);
        config.pools.claude.port = 0;
        config.pools.model_catalog.models = vec![declaration("claude")];
        assert!(snapshot(&config)
            .unwrap_err()
            .to_string()
            .contains("fixed nonzero listener port"));
        // Disabled ownership rows must remain parseable by the same consumer.
        config.pools.model_catalog.models[0].enabled = false;
        assert!(snapshot(&config).is_err());
    }

    #[test]
    fn model_catalog_limits_preserve_javascript_integer_identity() {
        let mut catalog = ModelCatalogConfig {
            models: vec![declaration("claude")],
            ..Default::default()
        };
        catalog.models[0].limits = ModelLimits {
            context: MAX_SAFE_INTEGER,
            output: MAX_SAFE_INTEGER,
            input: Some(MAX_SAFE_INTEGER),
        };
        assert!(catalog.validate().is_ok());
        catalog.models[0].limits.context = MAX_SAFE_INTEGER + 1;
        assert!(catalog.validate().is_err());
        catalog.models[0].limits.context = MAX_SAFE_INTEGER;
        catalog.models[0].limits.output = MAX_SAFE_INTEGER + 1;
        assert!(catalog.validate().is_err());
        catalog.models[0].limits.output = 1;
        catalog.models[0].limits.input = Some(MAX_SAFE_INTEGER + 1);
        assert!(catalog.validate().is_err());
    }

    #[test]
    fn empty_catalog_automatically_inventories_credentials_not_default_or_reserved_pools() {
        let mut config = config(Vec::new());
        config.pools.model_catalog = ModelCatalogConfig::default();
        assert!(config.pools.model_catalog.automatic);
        assert!(snapshot(&config).unwrap().models.is_empty());
        assert!(snapshot(&config).unwrap().pools.is_empty());
        config.accounts.push(account(Provider::Anthropic));
        let automatic = snapshot(&config).unwrap();
        assert!(!automatic.models.is_empty());
        assert!(automatic
            .models
            .iter()
            .all(|model| model.enabled && model.origin == ModelOrigin::Automatic));
        assert_eq!(automatic.pools.len(), 1);
        config.accounts[0].credential = None;
        assert!(snapshot(&config).unwrap().models.is_empty());
        assert!(snapshot(&config).unwrap().pools.is_empty());
        config.accounts.clear();
        config.pools.reserved_capacity.enabled = true;
        config.pools.reserved_capacity.anthropic.enabled = true;
        config.pools.reserved_capacity.openai.enabled = true;
        assert!(snapshot(&config).unwrap().models.is_empty());

        config.pools.model_catalog.models = ["claude", "codex", "kimi", "deepseek"]
            .into_iter()
            .map(declaration)
            .collect();
        let projected = snapshot(&config).unwrap();
        assert_eq!(projected.models.len(), 4);
        assert!(projected.models.iter().all(|model| !model.enabled));
    }

    #[test]
    fn native_four_and_real_legacy_listeners_project_unknown_logical_ids_and_metadata() {
        let mut config = config(vec![
            account(Provider::Anthropic),
            account(Provider::AnthropicApi),
            account(Provider::OpenAI),
            account(Provider::OpenAIApi),
            account(Provider::Kimi),
            account(Provider::DeepSeek),
            account(Provider::Groq),
            account(Provider::Mistral),
        ]);
        config.pools.claude.port = 48111;
        config.pools.codex.port = 48112;
        config.pools.kimi.port = 48113;
        config.pools.deepseek.port = 48114;
        config.pools.model_catalog.models =
            ["claude", "codex", "kimi", "deepseek", "groq", "mistral"]
                .into_iter()
                .map(declaration)
                .collect();
        let projected = snapshot(&config).unwrap();
        assert_eq!(projected.schema, SCHEMA);
        assert_eq!(projected.version, 2);
        assert_eq!(projected.models.len(), 6);
        for (pool, protocol, port, base_path, auth_pool) in [
            ("claude", Protocol::Messages, 48111, "/v1", "claude"),
            (
                "codex",
                Protocol::Responses,
                48112,
                "/backend-api/codex",
                "codex",
            ),
            ("kimi", Protocol::Messages, 48113, "/v1", "kimi"),
            ("deepseek", Protocol::Chat, 48114, "/v1", "deepseek"),
            (
                "groq",
                Protocol::Chat,
                Provider::Groq.default_port(),
                "/v1",
                "claude",
            ),
            (
                "mistral",
                Protocol::Chat,
                Provider::Mistral.default_port(),
                "/v1",
                "claude",
            ),
        ] {
            let model = projected
                .models
                .iter()
                .find(|model| model.pool == pool)
                .unwrap();
            assert_eq!(model.provider_id, "future.vendor_1-x");
            assert_eq!(model.id, format!("selectable/{pool}-future"));
            assert_eq!(model.name, format!("Future {pool}"));
            assert_eq!(model.protocol, protocol);
            assert_eq!(model.port, port);
            assert_eq!(model.base_path, base_path);
            assert_eq!(model.auth_pool, auth_pool);
            assert!(model.enabled);
            assert_eq!(model.request_model, declaration(pool).request_model);
            assert_eq!(model.limits.context, 200_000);
            assert_eq!(model.limits.input, Some(180_000));
            assert_eq!(model.limits.output, 32_000);
            assert!(model.capabilities.tools);
            assert_eq!(
                model.capabilities.input,
                [Modality::Text, Modality::Image, Modality::Pdf]
            );
            assert_eq!(model.capabilities.output, [Modality::Text]);
        }
    }

    #[test]
    fn native_passthrough_catalog_does_not_apply_account_pins_or_global_mapping() {
        for (provider, pool, wire, path) in [
            (
                Provider::Anthropic,
                "claude",
                WireProtocol::Anthropic,
                "/v1/messages",
            ),
            (
                Provider::OpenAI,
                "codex",
                WireProtocol::OpenAIResponses,
                "/backend-api/codex/responses",
            ),
            (
                Provider::DeepSeek,
                "deepseek",
                WireProtocol::OpenAICompat,
                "/v1/chat/completions",
            ),
        ] {
            let mut account = account(provider);
            account.model = Some("not-the-incoming-model".into());
            let mut config = config(vec![account]);
            let declaration = declaration(pool);
            config.model_mapping.insert(
                declaration.request_model.clone(),
                "not-the-wire-model".into(),
            );
            config.pools.model_catalog.models.push(declaration.clone());
            let projected = snapshot(&config).unwrap();
            assert_eq!(projected.models[0].request_model, declaration.request_model);
            assert!(projected.models[0].enabled);
            let body = bytes::Bytes::from(
                serde_json::to_vec(&serde_json::json!({"model": declaration.request_model}))
                    .unwrap(),
            );
            let bridge = crate::translate::WireBridge::select(wire, wire);
            let forwarded = bridge
                .translate_request(
                    path,
                    &body,
                    &axum::http::HeaderMap::new(),
                    &declaration.request_model,
                    "not-the-incoming-model",
                )
                .unwrap();
            assert_eq!(
                forwarded.body, body,
                "native passthrough must keep the actual incoming model"
            );
        }
    }

    #[test]
    fn enablement_requires_nonempty_matching_credentials_but_keeps_disabled_rows() {
        for (provider, pool) in [
            (Provider::Anthropic, "claude"),
            (Provider::OpenAI, "codex"),
            (Provider::Kimi, "kimi"),
            (Provider::DeepSeek, "deepseek"),
            (Provider::Groq, "groq"),
        ] {
            let mut config = config(vec![account(provider)]);
            config.pools.model_catalog.models.push(declaration(pool));
            assert!(snapshot(&config).unwrap().models[0].enabled);
            config.accounts[0].credential = None;
            assert!(!snapshot(&config).unwrap().models[0].enabled);
            config.accounts[0].credential = Some(Credential::Apikey { key: String::new() });
            assert!(!snapshot(&config).unwrap().models[0].enabled);
            config.accounts[0].credential = Some(Credential::Apikey {
                key: "replacement-key".into(),
            });
            config.pools.model_catalog.models[0].enabled = false;
            let projected = snapshot(&config).unwrap();
            assert_eq!(projected.models.len(), 1, "a tombstone is not omitted");
            assert!(!projected.models[0].enabled);
        }
        let mut config = config(vec![account(Provider::Anthropic)]);
        config.pools.model_catalog.models.push(declaration("codex"));
        assert!(
            !snapshot(&config).unwrap().models[0].enabled,
            "sibling credentials are not backing"
        );
    }

    #[test]
    fn revision_is_canonical_public_only_and_changes_with_public_contents() {
        let mut config = config(vec![account(Provider::Anthropic)]);
        config.pools.model_catalog.models = vec![declaration("claude"), declaration("codex")];
        let original = snapshot(&config).unwrap();
        assert_eq!(original.revision.len(), 64);
        assert!(original
            .revision
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        config.pools.model_catalog.models.reverse();
        config.pools.model_catalog.models[0]
            .capabilities
            .input
            .reverse();
        config.accounts[0].credential = Some(Credential::Apikey {
            key: "changed-private-key".into(),
        });
        config.server.remote_key = Some("changed-private-control-key".into());
        config.server.telemetry_token = Some("private-telemetry-key".into());
        config.config_file = "/private/config-location".into();
        assert_eq!(snapshot(&config).unwrap(), original);
        // Automatic source identity governs missing-row preservation. Explicit-
        // only mode must not enumerate those sources merely to compute a scope.
        for automatic in [false, true] {
            let mut source_config = config.clone();
            source_config.pools.model_catalog.automatic = automatic;
            let source_original = snapshot(&source_config).unwrap();
            for field in ["account", "target"] {
                let mut changed = source_config.clone();
                match field {
                    "account" => changed.accounts[0].name = "changed-private-account".into(),
                    "target" => {
                        changed.accounts[0].upstream_url =
                            Some("https://changed-private-upstream.example.test".into())
                    }
                    _ => unreachable!(),
                }
                let changed = snapshot(&changed).unwrap();
                if automatic {
                    assert_ne!(
                        changed.pools[0].scope, source_original.pools[0].scope,
                        "nonsecret source identity must change opaque automatic scope"
                    );
                    assert_ne!(changed.revision, source_original.revision);
                } else {
                    assert_eq!(
                        changed, source_original,
                        "explicit-only metadata must not depend on automatic source identity"
                    );
                }
            }
        }
        let public = serde_json::to_string(&original).unwrap();
        for private in [
            "private-upstream-key",
            "private-anthropic-account",
            "private-plan",
            "private-upstream.example.test",
            "credential",
            "upstream_url",
            "remote_key",
            "api_key",
            "headers",
            "package",
        ] {
            assert!(
                !public.contains(private),
                "private material/field {private} escaped"
            );
        }
        for change in [
            "name",
            "port",
            "enabled",
            "limits",
            "capabilities",
            "request_model",
        ] {
            let mut changed = config.clone();
            match change {
                "name" => changed.pools.model_catalog.models[0].name.push('!'),
                "port" => changed.pools.claude.port += 1,
                "enabled" => changed.pools.model_catalog.models[1].enabled = false,
                "limits" => changed.pools.model_catalog.models[0].limits.output += 1,
                "capabilities" => changed.pools.model_catalog.models[0].capabilities.tools = false,
                "request_model" => changed.pools.model_catalog.models[0]
                    .request_model
                    .push('x'),
                _ => unreachable!(),
            }
            assert_ne!(
                snapshot(&changed).unwrap().revision,
                original.revision,
                "{change} must invalidate the revision"
            );
        }
    }

    #[test]
    fn validation_rejects_duplicates_unknown_listener_names_and_more_than_256_entries() {
        let mut config = config(vec![account(Provider::Groq)]);
        let mut model = declaration("groq");
        config.pools.model_catalog.models = vec![model.clone(), model.clone()];
        assert!(validate_for_config(&config)
            .unwrap_err()
            .to_string()
            .contains("duplicates"));
        model.provider_id = "a-different-logical-vendor".into();
        config.pools.model_catalog.models[1] = model;
        assert!(
            validate_for_config(&config).is_ok(),
            "id alone is not the duplicate key"
        );
        for pool in [
            "legacy",
            "control",
            "shannon-gateway",
            "anthropic",
            "not-a-listener",
            "mistral",
        ] {
            config.pools.model_catalog.models = vec![declaration(pool)];
            assert!(
                validate_for_config(&config).is_err(),
                "{pool} is not a configured model listener"
            );
        }
        config.pools.model_catalog.models = (0..MAX_DECLARATIONS)
            .map(|index| {
                let mut model = declaration("groq");
                model.id = format!("m{index}");
                model
            })
            .collect();
        assert!(validate_for_config(&config).is_ok());
        config.pools.model_catalog.models.push(declaration("groq"));
        assert!(validate_for_config(&config)
            .unwrap_err()
            .to_string()
            .contains("at most 256"));
    }

    fn assert_invalid(model: ModelDeclaration) {
        assert!(ModelCatalogConfig {
            models: vec![model],
            ..Default::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn validation_enforces_identifier_byte_bounds_controls_limits_and_modalities() {
        for value in [
            String::new(),
            "a/b".into(),
            "é".into(),
            "a#b".into(),
            "a b".into(),
            "x".repeat(129),
        ] {
            let mut model = declaration("claude");
            model.provider_id = value;
            assert_invalid(model);
        }
        for value in [
            String::new(),
            " ".into(),
            "a#b".into(),
            "a\nb".into(),
            "a\u{007f}b".into(),
            "x".repeat(257),
            "é".repeat(129),
        ] {
            let mut model = declaration("claude");
            model.id = value.clone();
            assert_invalid(model);
            let mut model = declaration("claude");
            model.request_model = value;
            assert_invalid(model);
        }
        for value in [String::new(), " ".into(), "a\nb".into(), "é".repeat(129)] {
            let mut model = declaration("claude");
            model.name = value;
            assert_invalid(model);
        }
        for (context, output, input) in [
            (0, 1, None),
            (1, 0, None),
            (1, 2, None),
            (1, 1, Some(0)),
            (1, 1, Some(2)),
        ] {
            let mut model = declaration("claude");
            model.limits = ModelLimits {
                context,
                output,
                input,
            };
            assert_invalid(model);
        }
        for modalities in [
            vec![],
            vec![Modality::Text, Modality::Text],
            vec![Modality::Text; 6],
        ] {
            let mut model = declaration("claude");
            model.capabilities.input = modalities.clone();
            assert_invalid(model);
            let mut model = declaration("claude");
            model.capabilities.output = modalities;
            assert_invalid(model);
        }
        let mut model = declaration("claude");
        model.provider_id = "x".repeat(128);
        model.id = "é".repeat(128);
        model.request_model = "x".repeat(256);
        model.name = "é".repeat(128);
        model.limits = ModelLimits {
            context: 1,
            output: 1,
            input: Some(1),
        };
        model.capabilities.input = vec![
            Modality::Text,
            Modality::Image,
            Modality::Audio,
            Modality::Video,
            Modality::Pdf,
        ];
        assert!(ModelCatalogConfig {
            models: vec![model],
            ..Default::default()
        }
        .validate()
        .is_ok());
    }

    #[test]
    fn kimi_requires_identity_resolution_for_every_configured_account_without_actuator_changes() {
        let mut config = config(vec![account(Provider::Kimi), account(Provider::Kimi)]);
        config.accounts[1].name = "second-private-kimi-account".into();
        let mut model = declaration("kimi");
        config.pools.model_catalog.models.push(model.clone());
        assert!(
            validate_for_config(&config).is_ok(),
            "provider default is already identity"
        );
        model.request_model = "kimi-unknown-future".into();
        config.pools.model_catalog.models[0] = model.clone();
        let error = validate_for_config(&config).unwrap_err().to_string();
        assert!(error.contains("identity model_mapping"));
        assert!(error.contains("consistent account model pin"));
        config
            .model_mapping
            .insert(model.request_model.clone(), model.request_model.clone());
        assert!(validate_for_config(&config).is_ok());
        config.accounts[1].model = Some("different-model-pin".into());
        config.accounts[1].credential = None;
        assert!(
            validate_for_config(&config).is_err(),
            "pin beats mapping, even before credential attachment"
        );
        config.accounts[1].model = Some(model.request_model.clone());
        assert!(validate_for_config(&config).is_ok());
        config.model_mapping.clear();
        config.accounts[0].model = Some(model.request_model.clone());
        assert!(
            validate_for_config(&config).is_ok(),
            "consistent pins suffice"
        );
        config.accounts[0].model = Some("different-model-pin".into());
        config.pools.model_catalog.models[0].enabled = false;
        assert!(
            validate_for_config(&config).is_ok(),
            "disabled ownership declarations do not route"
        );
    }

    // BEY-7522 wave 1 PR 2b: catalogue controls under the snapshot revision.

    /// A `claude`-pool declaration whose catalogue id is its request model.
    fn claude_declaration(request_model: &str, output: u64) -> ModelDeclaration {
        ModelDeclaration {
            provider_id: "anthropic".into(),
            id: request_model.into(),
            name: format!("Declared {request_model}"),
            enabled: true,
            pool: "claude".into(),
            request_model: request_model.into(),
            limits: ModelLimits {
                context: 1_000_000,
                output,
                input: None,
            },
            capabilities: ModelCapabilities {
                tools: true,
                input: vec![Modality::Text],
                output: vec![Modality::Text],
            },
        }
    }

    /// Two table rows on the claude pool, one claude-pool row the table does
    /// not know, and a disabled codex row.
    fn claude_config() -> Config {
        let mut config = config(vec![account(Provider::Anthropic)]);
        config.pools.model_catalog.models = vec![
            claude_declaration("claude-opus-5", 128_000),
            claude_declaration("claude-haiku-4-5", 64_000),
            declaration("claude"),
            declaration("codex"),
        ];
        config
    }

    fn row<'a>(snapshot: &'a ModelCatalogSnapshot, id: &str) -> &'a CatalogModel {
        snapshot
            .models
            .iter()
            .find(|row| row.id == id)
            .unwrap_or_else(|| panic!("{id} is projected"))
    }

    #[test]
    fn model_catalog_rows_carry_controls_only_for_claude_table_rows() {
        let projected = snapshot(&claude_config()).unwrap();
        let expected = controls::model_controls(
            crate::model_caps::CapsRow::Opus5,
            &CatalogLimits {
                output_tokens: 128_000,
                source: LimitsSource::Declaration,
            },
        )
        .unwrap();
        assert_eq!(
            row(&projected, "claude-opus-5").controls.as_ref(),
            Some(&expected)
        );
        let haiku = row(&projected, "claude-haiku-4-5")
            .controls
            .as_ref()
            .expect("a Haiku table row");
        assert!(haiku.reasoning_forms.as_slice().is_empty());
        assert!(!haiku.supported.as_slice().contains(&port::Control::Effort));
        // A claude-pool row the table does not know, and a codex row.
        assert_eq!(row(&projected, "selectable/claude-future").controls, None);
        assert_eq!(row(&projected, "selectable/codex-future").controls, None);

        // Automatic rows: every claude row the table knows carries controls
        // whose limits cite the metadata pin; nothing else does.
        let mut automatic = config(vec![account(Provider::Anthropic)]);
        automatic.pools.model_catalog = ModelCatalogConfig::default();
        let automatic = snapshot(&automatic).unwrap();
        let pin = metadata::pinned_revision().unwrap();
        assert_eq!(pin.len(), 64);
        let mut with_controls = 0;
        for row in &automatic.models {
            let known = crate::model_caps::caps_row(&row.request_model).is_some();
            assert_eq!(row.controls.is_some(), known, "{}", row.id);
            if let Some(controls) = &row.controls {
                with_controls += 1;
                assert!(
                    controls
                        .source
                        .reference
                        .as_str()
                        .ends_with(&format!(";models.dev@{pin}")),
                    "{}",
                    row.id
                );
            }
        }
        assert!(with_controls > 0, "the automatic claude rows are covered");
    }

    #[test]
    fn model_catalog_revision_changes_with_the_caps_version_and_the_controls() {
        let original = snapshot(&claude_config()).unwrap();
        let reseal = |caps_version: &str| {
            seal_at(
                original.models.clone(),
                original.pools.clone(),
                original.exclusions.clone(),
                caps_version,
            )
            .unwrap()
        };
        assert_eq!(reseal(crate::model_caps::MODEL_CAPS_VERSION), original);
        // Bumping the capability table's version changes the revision, and
        // nothing else.
        let bumped = reseal("2099-01-01");
        assert_eq!(bumped.models, original.models);
        assert_ne!(bumped.revision, original.revision);
        assert_ne!(catalog_revision(&bumped), catalog_revision(&original));
        // The controls are digested on their own: the same public rows with
        // one entry changed give another revision.
        assert_eq!(
            revision_of(
                &original.models,
                &original.pools,
                &original.exclusions,
                crate::model_caps::MODEL_CAPS_VERSION
            )
            .unwrap(),
            original.revision
        );
        let mut models = original.models.clone();
        let opus = models
            .iter_mut()
            .find(|row| row.id == "claude-opus-5")
            .unwrap();
        opus.controls.as_mut().unwrap().ranges.max_output_tokens = None;
        assert_ne!(
            revision_of(
                &models,
                &original.pools,
                &original.exclusions,
                crate::model_caps::MODEL_CAPS_VERSION
            )
            .unwrap(),
            original.revision
        );
    }

    #[test]
    fn model_catalog_classic_body_keeps_the_members_its_strict_reader_accepts() {
        // The OpenCode plugin's row and envelope checks
        // (npm/opencode-throttle/src/catalog.mjs `exact`, bw-tools e39a0c18)
        // reject the whole document on any other member.
        const ROW_MEMBERS: [&str; 13] = [
            "provider_id",
            "id",
            "name",
            "enabled",
            "request_model",
            "pool",
            "protocol",
            "port",
            "base_path",
            "auth_pool",
            "limits",
            "capabilities",
            "origin",
        ];
        let projected = snapshot(&claude_config()).unwrap();
        assert!(
            projected.models.iter().any(|row| row.controls.is_some()),
            "the rows do carry controls; only the body omits them"
        );
        let body = serde_json::to_value(&projected).unwrap();
        let envelope: BTreeSet<&str> = body
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            envelope,
            BTreeSet::from([
                "schema",
                "version",
                "revision",
                "models",
                "pools",
                "exclusions"
            ])
        );
        for row in body["models"].as_array().unwrap() {
            for member in row.as_object().unwrap().keys() {
                assert!(ROW_MEMBERS.contains(&member.as_str()), "{member}");
            }
        }
        assert!(!serde_json::to_string(&projected)
            .unwrap()
            .contains("\"controls\""));
    }

    #[test]
    fn model_catalog_inference_document_round_trips_through_the_port_type() {
        let config = Arc::new(claude_config());
        let service = CatalogService::default();
        let cached = service.cached_snapshot(&config).unwrap();
        let body = cached
            .inference_catalog_body()
            .expect("the document projects");
        // The client decodes exactly what the daemon serves, with the
        // contracts crate's own strict decoder.
        let decoded: port::CatalogDocument = serde_json::from_slice(&body).unwrap();
        assert_eq!(decoded, catalog_document(cached.snapshot()).unwrap());
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), body.to_vec());
        assert_eq!(Some(decoded.revision), catalog_revision(cached.snapshot()));
        let names: Vec<_> = decoded
            .models
            .as_slice()
            .iter()
            .map(|entry| (entry.model.pool.as_str(), entry.model.model.as_str()))
            .collect();
        assert_eq!(
            names,
            [("claude", "claude-haiku-4-5"), ("claude", "claude-opus-5")],
            "only enabled claude table rows, in snapshot order"
        );
        let opus = &decoded.models.as_slice()[1];
        assert_eq!(opus.model.effort, None);
        assert!(opus.admitted);
        assert!(opus.aliases.as_slice().is_empty());
        assert_eq!(opus.context_window, Some(1_000_000));
        assert_eq!(opus.output_reserve, None);
        assert_eq!(
            opus.efforts
                .as_slice()
                .iter()
                .map(|effort| effort.as_str())
                .collect::<Vec<_>>(),
            ["low", "medium", "high", "max"],
            "the cited ladder; hyperthink is never listed"
        );
        let haiku = &decoded.models.as_slice()[0];
        assert!(haiku.efforts.as_slice().is_empty());
        assert_eq!(
            opus.controls
                .effort_levels
                .as_slice()
                .iter()
                .map(|level| (level.level, level.family_max))
                .collect::<Vec<_>>(),
            [
                (port::Effort::Low, false),
                (port::Effort::Medium, false),
                (port::Effort::High, false),
                (port::Effort::Max, true),
            ]
        );
        // A disabled row is not served.
        let mut disabled = claude_config();
        disabled.pools.model_catalog.models[0].enabled = false;
        let document = catalog_document(&snapshot(&disabled).unwrap()).unwrap();
        assert_eq!(document.models.as_slice().len(), 1);
    }

    #[test]
    fn catalog_revision_check_refuses_a_stale_or_unknown_revision() {
        let refused = Err(port::InferenceRefusal::ControlUnsupportedByModel);
        let current = snapshot(&claude_config()).unwrap();
        let revision = catalog_revision(&current).unwrap();
        assert_ne!(revision, port::CatalogRevision::default());
        assert_eq!(controls_revision_matches(revision, &current), Ok(()));

        let mut changed = claude_config();
        changed.pools.model_catalog.models[0].limits.output = 64_000;
        let next = snapshot(&changed).unwrap();
        assert_ne!(catalog_revision(&next), Some(revision));
        assert_eq!(controls_revision_matches(revision, &next), refused, "stale");
        assert_eq!(
            controls_revision_matches(port::CatalogRevision::default(), &current),
            refused,
            "never read"
        );
        assert_eq!(
            controls_revision_matches(port::CatalogRevision(revision.0 ^ 1), &current),
            refused,
            "never served"
        );
        let mut unsealed = current.clone();
        unsealed.revision = "not-a-revision".into();
        assert_eq!(controls_revision_matches(revision, &unsealed), refused);
        assert!(catalog_document(&unsealed).is_err());
        unsealed.revision = current.revision.to_ascii_uppercase();
        assert_eq!(catalog_revision(&unsealed), None);
        // Leading zero bits are served as 1, never as the port's default.
        unsealed.revision = "0".repeat(64);
        assert_eq!(catalog_revision(&unsealed), Some(port::CatalogRevision(1)));
        // A JavaScript-safe integer: 52 bits.
        unsealed.revision = "f".repeat(64);
        assert_eq!(
            catalog_revision(&unsealed),
            Some(port::CatalogRevision((1 << 52) - 1))
        );

        // The request rule: a request that sets no control is not refused
        // for its revision; one that sets any is.
        let unset = port::RequestControls::default();
        assert_eq!(
            request_controls_revision_matches(&unset, port::CatalogRevision::default(), &next),
            Ok(())
        );
        let set = port::RequestControls {
            effort: Some(port::Effort::High),
            ..Default::default()
        };
        assert_eq!(
            request_controls_revision_matches(&set, revision, &next),
            refused
        );
        assert_eq!(
            request_controls_revision_matches(&set, catalog_revision(&next).unwrap(), &next),
            Ok(())
        );
    }

    /// Whether `source` emits T9's client-class refusal: its wire code
    /// `client_not_admitted`. The port's not-admitted variant is not a
    /// needle: the native route's peer refusal (403
    /// `native_peer_not_admitted`), its other transport refusals and PR 5's
    /// session refusals use it legitimately, and none is a client-class
    /// decision, so the catalogue's `admitted` never answers them. The
    /// needle is built at run time so this file does not match itself.
    fn emits_client_not_admitted(source: &str) -> bool {
        let code = ["client", "not", "admitted"].join("_");
        source.contains(&format!("\"{code}\""))
    }

    /// Whether `source` takes the client-class decision: it calls or defines
    /// the one decision site, [`dispatch_admits_client`] (the needle is built
    /// at run time, so this test's own strings never count).
    fn decides_client_class(source: &str) -> bool {
        let site = ["dispatch", "admits", "client"].join("_");
        source.contains(&format!("{site}("))
    }

    fn rust_sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                rust_sources(&path, found);
            } else if path.extension().is_some_and(|extension| extension == "rs") {
                found.push(path);
            }
        }
    }

    // req: THR-FR-22
    #[test]
    fn catalog_document_admitted_matches_what_dispatch_refuses() {
        // Sabotage twins: the detector finds a planted client-class refusal
        // and nothing else; a peer or session refusal through the port's
        // not-admitted variant is not one.
        let code = ["client", "not", "admitted"].join("_");
        let variant = ["Not", "Admitted"].concat();
        assert!(emits_client_not_admitted(&format!(
            "json!({{\"code\": \"{code}\"}})"
        )));
        assert!(!emits_client_not_admitted(&format!(
            "InferenceError::{variant} {{ reason }}"
        )));
        assert!(!emits_client_not_admitted(
            "InferenceRefusal::ControlUnsupportedByModel"
        ));
        let site = ["dispatch", "admits", "client"].join("_");
        assert!(decides_client_class(&format!("admitted: {site}(row),")));
        assert!(!decides_client_class(&format!(
            "/// [`{site}`] answers T9."
        )));
        // The dispatch sources: the daemon and the inference domain.
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
        let src = root.join("src");
        let mut sources = Vec::new();
        rust_sources(&src, &mut sources);
        rust_sources(&root.join("../hv-inference/src"), &mut sources);
        assert!(sources.len() > 100, "the dispatch sources were read");
        fn read(path: &std::path::Path) -> String {
            std::fs::read_to_string(path).unwrap()
        }
        let refused: Vec<_> = sources
            .iter()
            .filter(|path| emits_client_not_admitted(&read(path)))
            .collect();
        // One decision site: only the catalogue calls it.
        let deciders: Vec<_> = sources
            .iter()
            .filter(|path| decides_client_class(&read(path)))
            .collect();
        assert_eq!(deciders, [&src.join("model_catalog.rs")], "{deciders:?}");
        let dispatch_refuses = !refused.is_empty();
        assert!(!dispatch_refuses, "dispatch now refuses: {refused:?}");
        // Every listed model's `admitted` is what dispatch answers.
        let document = catalog_document(&snapshot(&claude_config()).unwrap()).unwrap();
        assert!(!document.models.as_slice().is_empty());
        for entry in document.models.as_slice() {
            assert_eq!(entry.admitted, !dispatch_refuses, "{}", entry.model.model);
        }
    }

    /// THR-FR-17: every model the document lists states how its provider
    /// caches a prompt: marks in the request, at most four, with the
    /// provider's two lifetimes. The native route's entry of the same row
    /// states the same, so the route marks only what the catalogue cites.
    // req: THR-FR-17
    #[test]
    fn a_listed_claude_model_states_the_providers_cache_mechanism() {
        let expected = port::CacheMechanism::ExplicitBreakpoints {
            max: 4,
            ttls: hv_contracts::ident::BoundedVec::new(vec![300, 3600]).unwrap(),
        };
        let snapshot = snapshot(&claude_config()).unwrap();
        let document = catalog_document(&snapshot).unwrap();
        assert!(!document.models.as_slice().is_empty());
        for listed in document.models.as_slice() {
            assert_eq!(
                listed.cache_mechanism,
                Some(expected.clone()),
                "OBSERVED the cache mechanism {:?} on the listed model {}",
                listed.cache_mechanism,
                listed.model.model
            );
            let entry = crate::native_inference::catalog::entry(
                &snapshot,
                listed.model.pool.as_str(),
                listed.model.model.as_str(),
            )
            .expect("a listed model has its entry");
            assert_eq!(
                entry.cache_mechanism,
                Some(expected.clone()),
                "OBSERVED the cache mechanism {:?} on the native entry of {}",
                entry.cache_mechanism,
                listed.model.model
            );
        }
    }

    // req: THR-FR-22
    #[test]
    fn catalog_document_lists_only_models_the_daemon_can_dispatch() {
        let listed = |config: &Config| -> Vec<String> {
            catalog_document(&snapshot(config).unwrap())
                .unwrap()
                .models
                .as_slice()
                .iter()
                .map(|entry| entry.model.model.as_str().to_owned())
                .collect()
        };
        let dispatchable = claude_config();
        assert_eq!(listed(&dispatchable), ["claude-haiku-4-5", "claude-opus-5"]);
        // No credential: the rows stay in the snapshot, with their controls,
        // as rows the daemon cannot dispatch, and the document lists none.
        let mut no_credential = claude_config();
        no_credential.accounts[0].credential = None;
        let projected = snapshot(&no_credential).unwrap();
        let opus = row(&projected, "claude-opus-5");
        assert!(!opus.enabled && opus.controls.is_some());
        assert!(listed(&no_credential).is_empty());
        // No account for the pool at all: no route.
        let mut no_route = claude_config();
        no_route.accounts.clear();
        assert!(listed(&no_route).is_empty());
        // An operator exclusion and an operator-disabled declaration.
        let mut excluded = claude_config();
        excluded.pools.model_catalog.exclude = vec![ModelExclusion {
            pool: "claude".into(),
            request_model: "claude-opus-5".into(),
        }];
        assert_eq!(listed(&excluded), ["claude-haiku-4-5"]);
        let mut disabled = claude_config();
        disabled.pools.model_catalog.models[1].enabled = false;
        assert_eq!(listed(&disabled), ["claude-opus-5"]);
    }

    /// MODEL-CAPS-NEWEST: a claude pool that reads only the bundled list
    /// serves Claude Fable 5.2 and Claude Mythos 5.2, each with the cells of
    /// its own table row: the speed option is among its controls. The
    /// control beside it: Claude Fable 5.1, on the older row of the same
    /// family, is served without that option.
    // req: THR-FR-22
    #[test]
    fn the_served_catalogue_lists_fable_5_2_and_mythos_5_2_with_the_speed_option() {
        let mut automatic = config(vec![account(Provider::Anthropic)]);
        automatic.pools.model_catalog = ModelCatalogConfig::default();
        let document = catalog_document(&snapshot(&automatic).unwrap()).unwrap();
        let entry = |id: &str| {
            document
                .models
                .as_slice()
                .iter()
                .find(|entry| entry.model.model.as_str() == id)
                .unwrap_or_else(|| panic!("{id} is served"))
        };
        let takes_speed = |id: &str| {
            entry(id)
                .controls
                .supported
                .as_slice()
                .contains(&port::Control::FamilyOptions)
        };
        for id in ["claude-fable-5-2", "claude-mythos-5-2"] {
            assert!(entry(id).admitted, "{id}");
            assert_eq!(entry(id).context_window, Some(1_000_000), "{id}");
            assert!(takes_speed(id), "{id} takes the speed option");
        }
        assert!(!takes_speed("claude-fable-5-1"));
    }

    /// MODEL-CAPS-FROM-PAGE: the served catalogue offers the effort control
    /// with the provider's five levels on Claude Opus 5.5, Claude Sonnet 5.5,
    /// Claude Fable 5.2 and Claude Mythos 5.2 (the effort page read on
    /// 2026-11-25 names each for all five). The control beside it: Claude
    /// Fable 5.1, whose row cites no ladder, is served with no level.
    // req: THR-FR-22
    #[test]
    fn the_served_catalogue_offers_all_five_effort_levels_on_the_newest_models() {
        let mut automatic = config(vec![account(Provider::Anthropic)]);
        automatic.pools.model_catalog = ModelCatalogConfig::default();
        let document = catalog_document(&snapshot(&automatic).unwrap()).unwrap();
        let efforts = |id: &str| -> Vec<String> {
            document
                .models
                .as_slice()
                .iter()
                .find(|entry| entry.model.model.as_str() == id)
                .unwrap_or_else(|| panic!("{id} is served"))
                .efforts
                .as_slice()
                .iter()
                .map(|level| level.as_str().to_owned())
                .collect()
        };
        for id in [
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-fable-5-2",
            "claude-mythos-5-2",
        ] {
            assert_eq!(
                efforts(id),
                ["low", "medium", "high", "xhigh", "max"],
                "{id}"
            );
        }
        assert!(efforts("claude-fable-5-1").is_empty());
    }
}
