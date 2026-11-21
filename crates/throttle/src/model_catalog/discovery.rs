//! Read-only inventory worker. Only this run loop contacts providers; control
//! snapshots inspect bounded resident metadata and current configuration only.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use axum::body::{to_bytes, Body};
use axum::http::HeaderMap;
use bytes::Bytes;
use futures_util::{stream::FuturesUnordered, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio_util::sync::CancellationToken;

use super::metadata::{self, ModelMetadata};
use super::{
    account_pool, listeners, resolve_model, validate_metadata, validate_model_id, validate_name,
    CatalogModel, CatalogPool, CatalogService, Listener, Modality, ModelCapabilities, ModelLimits,
    ModelOrigin, MAX_SAFE_INTEGER,
};
use crate::config::{AccountConfig, Config};
use crate::credential::Credential;
use crate::forwarder::Forwarder;
use crate::provider::{KimiDeviceIdentity, Provider};
use crate::proxy::{LiveCredential, LiveCredentials};

const MAX_SOURCES: usize = 128;
const FETCH_CONCURRENCY: usize = 4;
const MAX_PAGE_BYTES: usize = 1024 * 1024;
const MAX_PAGES: usize = 8;
const FETCH_DEADLINE: Duration = Duration::from_secs(10);
const MAX_CACHE_BYTES: usize = 8 * 1024 * 1024;
const MAX_CACHE_RECORDS: usize = 16_384;
const CACHE_SCHEMA: &str = "throttle.model-catalog-cache.v1";
// Native Models discovery is client-version filtered. Keep this independent of
// the context launch floor: every maintained GPT candidate requires >=0.144,
// with the current GPT-6 bundle requiring up to 0.155. This read-only profile is
// qualified against OpenAI's rust-v0.163.0 release (see METADATA.md).
const CODEX_DISCOVERY_CLIENT_VERSION: &str = "0.163.0";
const CODEX_DISCOVERY_ORIGINATOR: &str = "codex_cli_rs";

/// Supplied by the composition root from the actual provider AppState, never
/// the independent control listener credential map. This worker does not renew
/// credentials, lease broker authority, infer models or mutate admission.
pub struct DiscoverySource {
    pub pool: String,
    pub account: AccountConfig,
    pub live_credentials: LiveCredentials,
}

#[derive(Clone)]
pub(super) struct SourceSpec {
    key: String,
    scope: String,
    pool: String,
    surface: String,
}

#[derive(Clone, Default)]
pub(super) struct Inventory {
    generation: u64,
    /// Resident-content revision (DEF-2078). Every resident replacement or
    /// in-place mutation advances it through `replace`/`touch`, so the
    /// service's projection cache can never serve a document derived from an
    /// older inventory. Independent of the worker `generation`, which a commit
    /// deliberately preserves.
    revision: u64,
    contributions: BTreeMap<String, Contribution>,
    /// Negative fail-closed state can publish without writable storage. Retry
    /// its bounded persistence on the normal refresh interval, never a hot loop.
    persistence_dirty: bool,
}

impl Inventory {
    pub(super) fn revision(&self) -> u64 {
        self.revision
    }

    /// Install `next` as the resident inventory with a fresh revision. A
    /// candidate is always cloned from an earlier resident and so carries a
    /// stale revision; it must never be assigned with a bare `*state = next`.
    fn replace(&mut self, mut next: Inventory) {
        next.revision = self.revision.wrapping_add(1);
        *self = next;
    }

    fn touch(&mut self) {
        self.revision = self.revision.wrapping_add(1);
    }
}

/// Only complete successful fetches are stored. An empty `models` is therefore
/// durable evidence of empty inventory, not an absent/uninitialized cache.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Contribution {
    scope: String,
    complete: bool,
    /// A different live principal/lease cannot inherit startup-scoped metadata.
    /// Keep the old evidence in custody but do not advertise it until the
    /// configured nonsecret identity matches again (or configuration reloads).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quarantine: Option<String>,
    models: Vec<InventoryModel>,
    /// Known removals cannot be resurrected by a sibling's uncertain metadata.
    /// These are disabled public rows, not provider entitlement or history.
    removed: Vec<ModelMetadata>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InventoryModel {
    id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    context: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tools: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    input_modalities: Option<Vec<Modality>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    output_modalities: Option<Vec<Modality>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    denied_input: Vec<Modality>,
}

impl InventoryModel {
    fn validate(&self) -> Result<()> {
        validate_model_id(&self.id, "discovered model id")?;
        if let Some(name) = &self.name {
            validate_name(name)?;
        }
        for number in [self.context, self.output, self.input]
            .into_iter()
            .flatten()
        {
            if number == 0 || number > MAX_SAFE_INTEGER {
                bail!("discovered model limits must be positive safe integers");
            }
        }
        if self
            .context
            .zip(self.output)
            .is_some_and(|(context, output)| output > context)
            || self
                .context
                .zip(self.input)
                .is_some_and(|(context, input)| input > context)
        {
            bail!("discovered model limits are inconsistent");
        }
        for modalities in [&self.input_modalities, &self.output_modalities]
            .into_iter()
            .flatten()
        {
            validate_modalities(modalities)?;
        }
        if self.denied_input.len() > 5
            || self.denied_input.iter().collect::<BTreeSet<_>>().len() != self.denied_input.len()
        {
            bail!("invalid native modality restrictions");
        }
        Ok(())
    }

    fn resolve(&self, surface: &str) -> Result<Option<ModelMetadata>> {
        self.validate()?;
        let maintained = metadata::exact(surface, &self.id)?;
        let context = minimum(
            self.context,
            maintained.as_ref().map(|row| row.limits.context),
        );
        let output = minimum(
            self.output,
            maintained.as_ref().map(|row| row.limits.output),
        );
        let tools = match (
            self.tools,
            maintained.as_ref().map(|row| row.capabilities.tools),
        ) {
            (Some(a), Some(b)) => Some(a && b),
            (a, b) => a.or(b),
        };
        let input = common_modalities(
            self.input_modalities.as_deref(),
            maintained
                .as_ref()
                .map(|row| row.capabilities.input.as_slice()),
        );
        let output_modalities = common_modalities(
            self.output_modalities.as_deref(),
            maintained
                .as_ref()
                .map(|row| row.capabilities.output.as_slice()),
        );
        let (
            Some(context),
            Some(output),
            Some(tools),
            Some(mut input_modalities),
            Some(output_modalities),
        ) = (context, output, tools, input, output_modalities)
        else {
            return Ok(None);
        };
        input_modalities.retain(|value| !self.denied_input.contains(value));
        let input = minimum(
            self.input,
            maintained.as_ref().and_then(|row| row.limits.input),
        )
        .map(|input| input.min(context));
        let row = ModelMetadata {
            id: self.id.clone(),
            name: self
                .name
                .clone()
                .or_else(|| maintained.map(|row| row.name))
                .unwrap_or_else(|| self.id.clone()),
            limits: ModelLimits {
                context,
                output: output.min(context),
                input,
            },
            capabilities: ModelCapabilities {
                tools,
                input: input_modalities,
                output: output_modalities,
            },
        };
        // An explicit incompatible capability intersection cannot manufacture
        // metadata. Keep membership unknown/unadvertised instead.
        if validate_metadata(&row.limits, &row.capabilities).is_err() {
            return Ok(None);
        }
        Ok(Some(row))
    }
}

fn minimum(a: Option<u64>, b: Option<u64>) -> Option<u64> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

fn common_modalities(a: Option<&[Modality]>, b: Option<&[Modality]>) -> Option<Vec<Modality>> {
    let mut result = match (a, b) {
        (Some(a), Some(b)) => a
            .iter()
            .filter(|value| b.contains(value))
            .copied()
            .collect(),
        (a, b) => a.or(b)?.to_vec(),
    };
    result.sort();
    Some(result)
}

fn validate_modalities(values: &[Modality]) -> Result<()> {
    if values.is_empty()
        || values.len() > 5
        || values.iter().collect::<BTreeSet<_>>().len() != values.len()
    {
        bail!("discovered modalities must be nonempty and distinct");
    }
    Ok(())
}

fn digest(value: &impl Serialize) -> Result<String> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
}

fn surface(account: &AccountConfig) -> String {
    match account.provider {
        Provider::Anthropic | Provider::AnthropicApi => "claude".into(),
        Provider::OpenAI => "codex".into(),
        ref provider => provider.to_string(),
    }
}

fn upstream(account: &AccountConfig) -> &str {
    // Production ServeConfigBuilder gives each provider its own default target;
    // the control Config deliberately has Anthropic's target even for Codex and
    // legacy accounts. A root/control server URL is not this source's identity.
    account
        .upstream_url
        .as_deref()
        .unwrap_or_else(|| account.provider.default_upstream_url())
        .trim_end_matches('/')
}

/// What a source is reached at, as a member of its identity. A key or OAuth
/// account's target is part of what it is. The recorded account's upstream is
/// the model service's own replay listener, at an address the kernel chooses
/// at every start of that listener (every recorded connect, every start of
/// the service): it names no source, so the identity holds one fixed word in
/// its place and a recorded home's revision is that of its content
/// (VIBE-3561). Where the inventory is fetched from is not read from here.
fn identity_target(account: &AccountConfig) -> &str {
    if crate::recorded_binding::is_recorded_account(account) {
        RECORDED_REPLAY_TARGET
    } else {
        upstream(account)
    }
}

/// The recorded account's target in its source identity. Not a URL, so no
/// account with a real target can share it.
const RECORDED_REPLAY_TARGET: &str = "recorded-replay";

fn source_spec(config: &Config, account: &AccountConfig) -> Result<SourceSpec> {
    let credential = account.credential.as_ref();
    let oauth = credential.and_then(Credential::as_oauth);
    let kind = match credential {
        Some(Credential::Oauth(_)) => "oauth",
        Some(Credential::KimiApiKey { .. }) => "kimi_api_key",
        Some(Credential::Apikey { .. }) => "apikey",
        None => "absent",
    };
    // No token, refresh token, ID token or credential digest contributes to
    // stable scope. Nonsecret source/target/workspace/device/resolver identity
    // does. Rotation alone therefore cannot discard last-good inventory.
    let identity = serde_json::json!({
        "pool": account_pool(account), "provider": account.provider.to_string(),
        "account": account.name, "target": identity_target(account), "kind": kind,
        "reference": config.pools.model_catalog.source_identities.get(&account.name),
        "email": oauth.and_then(|oauth| oauth.email.as_deref()),
        "workspace": oauth.and_then(|oauth| oauth.chatgpt_account_id.as_deref()),
        "fedramp": oauth.is_some_and(|oauth| oauth.chatgpt_account_is_fedramp),
        "device": credential.and_then(Credential::kimi_device_id),
        "team": account.team_id,
        "broker": account.broker_lease.as_ref().map(|lease| serde_json::json!({
            "target": lease.base_url, "credential": lease.credential_id,
            "team": lease.team_id, "actor": lease.actor,
        })),
        "pin": account.model,
    });
    let key = digest(&identity)?;
    let mappings: BTreeMap<_, _> = if account.provider == Provider::Kimi {
        config.model_mapping.iter().collect()
    } else {
        BTreeMap::new()
    };
    let scope = if account.provider == Provider::OpenAI {
        // Membership observed under an obsolete client profile is not evidence
        // for this resource version. Codex itself scopes its model cache by
        // client version. Do not clear another provider's complete-empty state.
        let client = (
            "codex-model-discovery-client.v1",
            CODEX_DISCOVERY_CLIENT_VERSION,
            CODEX_DISCOVERY_ORIGINATOR,
        );
        if config.pools.model_catalog.codex_native_inventory {
            // Opted in: the predecessor cache scope is unchanged, so existing
            // membership/empty/removal evidence observed by this exact client
            // profile stays compatible.
            digest(&(&key, mappings, client))?
        } else {
            // Opted out (default): bind the refusal into the scope so evidence
            // observed by the borrowed-identity probe never projects while the
            // probe is off. Quarantine standing is preserved by `restore`.
            digest(&(&key, mappings, client, "codex-native-inventory-disabled"))?
        }
    } else {
        digest(&(&key, mappings))?
    };
    Ok(SourceSpec {
        key,
        scope,
        pool: account_pool(account),
        surface: surface(account),
    })
}

pub(super) fn source_specs(config: &Config) -> Result<Vec<SourceSpec>> {
    if !config.pools.model_catalog.automatic {
        return Ok(Vec::new());
    }
    let listeners = listeners(config);
    let mut specs = Vec::new();
    let mut keys = BTreeSet::new();
    for account in &config.accounts {
        let pool = account_pool(account);
        if !listeners
            .get(&pool)
            .is_some_and(|listener| listener.planned && listener.credential_backed)
            || !super::ordinary_source(config, account)
        {
            continue;
        }
        let spec = source_spec(config, account)?;
        if !keys.insert(spec.key.clone()) {
            bail!("duplicate model inventory source identity");
        }
        specs.push(spec);
        if specs.len() > MAX_SOURCES {
            bail!("model inventory exceeds {MAX_SOURCES} eligible sources");
        }
    }
    specs.sort_by(|a, b| a.key.cmp(&b.key));
    Ok(specs)
}

pub(super) fn apply_live_source_backing(
    config: &Config,
    listeners: &mut BTreeMap<String, Listener>,
    inventory: &Inventory,
) -> Result<()> {
    if !config.pools.model_catalog.automatic {
        return Ok(());
    }
    let specs = source_specs(config)?;
    for (pool, listener) in listeners.iter_mut() {
        listener.credential_backed &= specs.iter().filter(|spec| &spec.pool == pool).any(|spec| {
            !inventory
                .contributions
                .get(&spec.key)
                .is_some_and(|entry| entry.scope == spec.scope && entry.quarantine.is_some())
        });
    }
    Ok(())
}

fn effective_source_spec(
    config: &Config,
    source: &DiscoverySource,
    live: &LiveCredential,
) -> Result<SourceSpec> {
    let mut account = source.account.clone();
    account.credential = Some((**live).clone());
    if let Some(lease) = account.broker_lease.as_mut() {
        let attribution = live.inventory_attribution();
        lease.team_id = attribution.map(|value| value.team_id.clone());
        lease.actor = attribution.map(|value| value.actor.clone());
        account.team_id = lease.team_id.clone();
    }
    let mut spec = source_spec(config, &account)?;
    if account.broker_lease.is_none() {
        if let Some(attribution) = live.inventory_attribution() {
            spec.key = digest(&(&spec.key, "unexpected-live-lease", attribution))?;
            spec.scope = digest(&(&spec.scope, &spec.key))?;
        }
    }
    Ok(spec)
}

enum InventoryUpdate {
    Models(Vec<InventoryModel>),
    Binding(Option<String>),
}

#[cfg(test)]
pub(super) struct PersistenceProbe {
    entered: Arc<tokio::sync::Notify>,
    release: Arc<tokio::sync::Notify>,
}

async fn observe_source<'a>(
    config: &'a Config,
    index: usize,
    spec: &'a SourceSpec,
    source: &'a DiscoverySource,
    forwarder: &'a Forwarder,
) -> Result<(
    usize,
    Option<LiveCredential>,
    Result<Option<Vec<InventoryModel>>>,
    Option<String>,
)> {
    let live = source
        .live_credentials
        .read()
        .await
        .get(&source.account.name)
        .cloned();
    let identity = live
        .as_ref()
        .map(|live| effective_source_spec(config, source, live))
        .transpose()?;
    let mismatch = identity
        .filter(|identity| identity.key != spec.key || identity.scope != spec.scope)
        .map(|identity| identity.scope);
    let result = match live.as_ref() {
        Some(_) if mismatch.is_some() => Ok(None),
        Some(live) if !live.bearer_token().trim().is_empty() => {
            fetch(config, source, live, forwarder).await
        }
        _ => Err(anyhow::anyhow!("inventory credential unavailable")),
    };
    Ok((index, live, result, mismatch))
}

fn pool_scope(
    config: &Config,
    pool: &str,
    specs: &[&SourceSpec],
    inventory: &Inventory,
) -> Result<String> {
    let sources: Vec<_> = specs.iter().map(|spec| (&spec.key, &spec.scope)).collect();
    // Uncredentialed Kimi pins also constrain the unchanged dispatch resolver.
    let constraints: Vec<_> = if pool == "kimi" {
        let mut constraints: Vec<_> = config
            .accounts
            .iter()
            .filter(|account| account.provider == Provider::Kimi)
            .map(|account| (&account.name, &account.model))
            .collect();
        constraints.sort();
        constraints
    } else {
        Vec::new()
    };
    let quarantined: Vec<_> = specs
        .iter()
        .filter_map(|spec| {
            inventory
                .contributions
                .get(&spec.key)
                .and_then(|entry| entry.quarantine.as_ref())
                .map(|identity| (&spec.key, identity))
        })
        .collect();
    digest(&(
        pool,
        sources,
        constraints,
        quarantined,
        metadata::membership_policy_revision(),
    ))
}

fn kimi_fixed_point(config: &Config, pool: &str, id: &str) -> bool {
    pool != "kimi"
        || config
            .accounts
            .iter()
            .filter(|account| account.provider == Provider::Kimi)
            .all(|account| resolve_model(id, account, &config.model_mapping) == id)
}

pub(super) fn project_inventory(
    config: &Config,
    listeners: &BTreeMap<String, Listener>,
    inventory: &Inventory,
) -> Result<(Vec<CatalogModel>, Vec<CatalogPool>)> {
    let specs = source_specs(config)?;
    let mut pools = Vec::new();
    let mut models = Vec::new();
    for (pool, listener) in listeners
        .iter()
        .filter(|(_, listener)| listener.planned && listener.credential_backed)
    {
        let sources: Vec<_> = specs.iter().filter(|spec| &spec.pool == pool).collect();
        let mut preserve_missing = false;
        let mut active: BTreeMap<String, ModelMetadata> = BTreeMap::new();
        let mut initialization: BTreeMap<String, ModelMetadata> = BTreeMap::new();
        let mut removed = BTreeMap::new();
        if config.pools.model_catalog.automatic {
            for spec in &sources {
                if inventory
                    .contributions
                    .get(&spec.key)
                    .is_some_and(|entry| entry.scope == spec.scope && entry.quarantine.is_some())
                {
                    continue; // custody only, even when another source backs this pool
                }
                if let Some(contribution) = inventory
                    .contributions
                    .get(&spec.key)
                    .filter(|entry| entry.scope == spec.scope && entry.complete)
                {
                    for model in &contribution.models {
                        if !metadata::automatic_eligible(&spec.surface, &model.id) {
                            continue;
                        }
                        if !kimi_fixed_point(config, pool, &model.id) {
                            continue;
                        }
                        match model.resolve(&spec.surface)? {
                            Some(row) => {
                                if let Some(prior) = active.get_mut(&row.id) {
                                    prior.intersect(&row)?;
                                } else {
                                    active.insert(row.id.clone(), row);
                                }
                            }
                            None => preserve_missing = true,
                        }
                    }
                    for row in &contribution.removed {
                        removed.insert(row.id.clone(), row.clone());
                    }
                } else {
                    preserve_missing = true;
                    for row in metadata::fallback(&spec.surface)? {
                        if let Some(prior) = initialization.get_mut(&row.id) {
                            prior.intersect(&row)?;
                        } else {
                            initialization.insert(row.id.clone(), row);
                        }
                    }
                }
            }
            // Fallback is initialization, not a competing membership witness.
            // A sibling with no inventory cannot revive a demonstrated removal.
            for (id, row) in initialization {
                if !removed.contains_key(&id) && !active.contains_key(&id) {
                    active.insert(id, row);
                }
            }
            for (id, row) in removed {
                if preserve_missing
                    && !active.contains_key(&id)
                    && kimi_fixed_point(config, pool, &id)
                {
                    models.push(public_model(pool, listener, row, false));
                }
            }
            for (id, row) in active {
                if kimi_fixed_point(config, pool, &id) {
                    models.push(public_model(pool, listener, row, true));
                }
            }
        }
        pools.push(CatalogPool {
            pool: pool.clone(),
            protocol: listener.protocol,
            port: listener.port,
            base_path: listener.base_path,
            auth_pool: listener.auth_pool,
            scope: pool_scope(config, pool, &sources, inventory)?,
            preserve_missing,
        });
    }
    Ok((models, pools))
}

fn public_model(
    pool: &str,
    listener: &Listener,
    row: ModelMetadata,
    enabled: bool,
) -> CatalogModel {
    let provider_id = match pool {
        "claude" => "anthropic",
        "codex" => "openai",
        "zai" => super::ZAI_PROVIDER_ID,
        other => other,
    };
    CatalogModel {
        provider_id: provider_id.into(),
        id: row.id.clone(),
        name: row.name,
        enabled,
        request_model: row.id,
        pool: pool.into(),
        protocol: listener.protocol,
        port: listener.port,
        base_path: listener.base_path,
        auth_pool: listener.auth_pool,
        limits: row.limits,
        capabilities: row.capabilities,
        origin: ModelOrigin::Automatic,
        // Sealing fills it (`super::seal`).
        controls: None,
    }
}

impl CatalogService {
    pub async fn restore(&self, config: &Config, cache_path: &Path) -> Result<()> {
        if !config.pools.model_catalog.automatic {
            return Ok(());
        }
        let _persistence = self.persistence.lock().await;
        let specs = source_specs(config)?;
        let path = cache_path.to_owned();
        // One bounded boot read, not per-poll work. The blocking pool also hosts
        // DNS; no history scan or request-rate producer is placed on it here.
        let Some(cache) = tokio::task::spawn_blocking(move || read_cache(&path))
            .await
            .map_err(|_| anyhow::anyhow!("model inventory cache reader failed"))??
        else {
            return Ok(());
        };
        let mut candidate = self.state.read().clone();
        candidate.persistence_dirty = false;
        candidate.contributions = cache
            .sources
            .into_iter()
            .filter_map(|(key, mut contribution)| {
                let spec = specs.iter().find(|spec| spec.key == key)?;
                if spec.scope != contribution.scope {
                    if spec.surface != "codex" || contribution.quarantine.is_none() {
                        return None;
                    }
                    // A new model-list client cannot reuse membership, but it
                    // is NOT restoration of a quarantined principal. Keep that
                    // negative standing until the real live-binding check.
                    contribution.scope.clone_from(&spec.scope);
                    contribution.complete = false;
                }
                Some((key, contribution))
            })
            .collect();
        super::project(config, &candidate)?;
        let mut state = self.state.write();
        candidate.generation = state.generation.wrapping_add(1);
        state.replace(candidate);
        Ok(())
    }

    pub async fn run(
        &self,
        config: Arc<Config>,
        sources: Vec<DiscoverySource>,
        cache_path: PathBuf,
        cancel: CancellationToken,
    ) {
        if self
            .run_inner(config, sources, cache_path, cancel)
            .await
            .is_err()
        {
            // Never render transport errors, provider bodies, paths or URLs.
            tracing::warn!("model inventory worker refused configuration or bounded inventory");
        }
    }

    async fn run_inner(
        &self,
        config: Arc<Config>,
        sources: Vec<DiscoverySource>,
        cache_path: PathBuf,
        cancel: CancellationToken,
    ) -> Result<()> {
        config.pools.model_catalog.validate()?;
        if !config.pools.model_catalog.automatic || cancel.is_cancelled() {
            return Ok(());
        }
        let specs = source_specs(&config)?;
        if sources.len() > MAX_SOURCES {
            bail!("too many discovery sources");
        }
        let mut work = Vec::new();
        let mut supplied = BTreeSet::new();
        for source in sources {
            let spec = source_spec(&config, &source.account)?;
            if source.pool != spec.pool
                || !specs
                    .iter()
                    .any(|expected| expected.key == spec.key && expected.scope == spec.scope)
            {
                bail!("discovery source does not match configured listener identity");
            }
            if !supplied.insert(spec.key.clone()) {
                bail!("duplicate live discovery source");
            }
            work.push((spec, source));
        }
        let generation = {
            let _persistence = self.persistence.lock().await;
            let mut state = self.state.write();
            state.generation = state.generation.wrapping_add(1);
            state.contributions.retain(|key, entry| {
                specs
                    .iter()
                    .any(|spec| &spec.key == key && spec.scope == entry.scope)
            });
            state.touch();
            state.generation
        };
        if cancel.is_cancelled() {
            return Ok(());
        }
        let filtered = specs
            .iter()
            .filter(|spec| spec.pool == "kimi")
            .map(|spec| metadata::fallback(&spec.surface))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .flatten()
            .filter(|row| !kimi_fixed_point(&config, "kimi", &row.id))
            .count();
        if filtered != 0 {
            tracing::info!(
                filtered,
                "automatic Kimi aliases filtered by unchanged configured resolver"
            );
        }
        let forwarder = Forwarder::new(10, 10)?;
        loop {
            // Cancellation drops only owned network futures. Every accepted
            // source commits its cache before resident publication and awaits
            // that file task even if shutdown arrives during the commit.
            self.refresh_inner(
                &config,
                &work,
                &forwarder,
                generation,
                Some(&cache_path),
                Some(&cancel),
            )
            .await?;
            if self.state.read().generation != generation {
                return Ok(());
            }
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Ok(()),
                _ = tokio::time::sleep(Duration::from_secs(config.pools.model_catalog.refresh_interval_secs)) => {},
            }
        }
    }

    #[cfg(test)]
    async fn refresh(
        &self,
        config: &Config,
        work: &[(SourceSpec, DiscoverySource)],
        forwarder: &Forwarder,
        generation: u64,
    ) -> Result<()> {
        self.refresh_inner(config, work, forwarder, generation, None, None)
            .await
    }

    async fn refresh_inner(
        &self,
        config: &Config,
        work: &[(SourceSpec, DiscoverySource)],
        forwarder: &Forwarder,
        generation: u64,
        cache_path: Option<&Path>,
        cancel: Option<&CancellationToken>,
    ) -> Result<()> {
        // This is the sole network concurrency pool (four read-only inventory
        // requests, no inference). Futures are owned here, not detached tasks.
        let mut results = FuturesUnordered::new();
        let mut remaining = work.iter().enumerate();
        for _ in 0..FETCH_CONCURRENCY {
            if let Some((index, (spec, source))) = remaining.next() {
                results.push(observe_source(config, index, spec, source, forwarder));
            }
        }
        loop {
            let next = if let Some(cancel) = cancel {
                tokio::select! { biased; _ = cancel.cancelled() => None, next = results.next() => next }
            } else {
                results.next().await
            };
            let Some(next) = next else {
                break;
            };
            let (index, observed, result, mismatch) = next?;
            if let Some((index, (spec, source))) = remaining.next() {
                results.push(observe_source(config, index, spec, source, forwarder));
            }
            let (spec, source) = &work[index];
            if let (Some(observed), Some(identity)) = (&observed, mismatch) {
                self.commit(
                    config,
                    spec,
                    InventoryUpdate::Binding(Some(identity)),
                    generation,
                    cache_path,
                    source,
                    observed,
                )
                .await?;
                continue;
            }
            if let Some(observed) = observed.as_ref() {
                if self
                    .commit(
                        config,
                        spec,
                        InventoryUpdate::Binding(None),
                        generation,
                        cache_path,
                        source,
                        observed,
                    )
                    .await
                    .is_err()
                {
                    tracing::warn!("model inventory binding persistence unavailable; retaining last safe state until refresh");
                    continue;
                }
            }
            match (observed, result) {
                (Some(observed), Ok(Some(models))) => {
                    let filtered = models
                        .iter()
                        .filter(|row| !kimi_fixed_point(config, &spec.pool, &row.id))
                        .count();
                    if filtered != 0 {
                        tracing::info!(
                            filtered,
                            "automatic Kimi aliases filtered by unchanged configured resolver"
                        );
                    }
                    if self
                        .commit(
                            config,
                            spec,
                            InventoryUpdate::Models(models),
                            generation,
                            cache_path,
                            source,
                            &observed,
                        )
                        .await
                        .is_err()
                    {
                        tracing::warn!(
                            "model inventory update refused bounded or incompatible metadata"
                        );
                    }
                }
                (_, Ok(None)) => {} // Unsupported: maintained initialization only.
                _ => tracing::warn!(
                    "model inventory source unavailable; retaining last complete contribution"
                ),
            }
        }
        Ok(())
    }

    #[cfg(test)]
    fn publish(
        &self,
        config: &Config,
        spec: &SourceSpec,
        models: Vec<InventoryModel>,
        generation: u64,
    ) -> Result<()> {
        let mut state = self.state.write();
        if state.generation != generation {
            return Ok(());
        }
        let next = Self::next_models(config, spec, models, &state)?;
        state.replace(next);
        Ok(())
    }

    fn next_models(
        config: &Config,
        spec: &SourceSpec,
        models: Vec<InventoryModel>,
        state: &Inventory,
    ) -> Result<Inventory> {
        let mut removed = BTreeMap::new();
        if let Some(previous) = state
            .contributions
            .get(&spec.key)
            .filter(|entry| entry.scope == spec.scope)
        {
            for row in &previous.removed {
                removed.insert(row.id.clone(), row.clone());
            }
            for row in &previous.models {
                if let Some(row) = row.resolve(&spec.surface)? {
                    removed.insert(row.id.clone(), row);
                }
            }
        } else {
            for row in metadata::fallback(&spec.surface)? {
                removed.insert(row.id.clone(), row);
            }
        }
        let membership: BTreeSet<_> = models.iter().map(|model| model.id.as_str()).collect();
        removed.retain(|id, _| !membership.contains(id.as_str()));
        let mut candidate = state.clone();
        candidate.contributions.insert(
            spec.key.clone(),
            Contribution {
                scope: spec.scope.clone(),
                complete: true,
                quarantine: None,
                models,
                removed: removed.into_values().collect(),
            },
        );
        let cache = Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: candidate.contributions.clone(),
        };
        cache.validate()?;
        if serde_json::to_vec(&cache)?.len() > MAX_CACHE_BYTES {
            bail!("model inventory cache exceeds 8 MiB");
        }
        super::project(config, &candidate)?;
        Ok(candidate)
    }

    #[allow(clippy::too_many_arguments)]
    async fn commit(
        &self,
        config: &Config,
        spec: &SourceSpec,
        update: InventoryUpdate,
        generation: u64,
        cache_path: Option<&Path>,
        source: &DiscoverySource,
        observed: &LiveCredential,
    ) -> Result<()> {
        // This gate owns disk/generation ordering, not the resident read lock.
        // Cancellation never drops this future once an accepted commit starts.
        let _persistence = self.persistence.lock().await;
        let original = self.state.read().clone();
        if original.generation != generation {
            return Ok(());
        }
        let current_matches = |current: &LiveCredential| {
            same_credential(current, observed) && current.same_attribution(observed)
        };
        if !source
            .live_credentials
            .read()
            .await
            .get(&source.account.name)
            .is_some_and(current_matches)
        {
            return Ok(());
        }
        let negative_quarantine = matches!(&update, InventoryUpdate::Binding(Some(_)));
        let mut candidate = match update {
            InventoryUpdate::Models(models) => Self::next_models(config, spec, models, &original)?,
            InventoryUpdate::Binding(binding) => {
                let existing = original
                    .contributions
                    .get(&spec.key)
                    .and_then(|entry| entry.quarantine.as_ref());
                if existing == binding.as_ref() && !original.persistence_dirty {
                    return Ok(());
                }
                let mut candidate = original.clone();
                let entry = candidate
                    .contributions
                    .entry(spec.key.clone())
                    .or_insert_with(|| Contribution {
                        scope: spec.scope.clone(),
                        complete: false,
                        quarantine: None,
                        models: Vec::new(),
                        removed: Vec::new(),
                    });
                entry.quarantine = binding;
                if !entry.complete && entry.quarantine.is_none() {
                    candidate.contributions.remove(&spec.key);
                }
                super::project(config, &candidate)?;
                candidate
            }
        };
        candidate.persistence_dirty = false;
        if let Some(path) = cache_path {
            #[cfg(test)]
            {
                let probe = if negative_quarantine {
                    self.persistence_probe.lock().take()
                } else {
                    None
                };
                if let Some(probe) = probe {
                    probe.entered.notify_one();
                    probe.release.notified().await;
                }
            }
            if let Err(error) = persist_inventory(path, &candidate).await {
                if !negative_quarantine {
                    return Err(error);
                }
                candidate.persistence_dirty = true;
                tracing::warn!("model inventory source quarantined; persistence unavailable, retrying on refresh interval");
            }
        }
        // Never hold provider credential or resident-state guards during file
        // I/O. Recheck the exact live generation after the durable write, then
        // keep the read guard through the synchronous resident assignment.
        let live = source.live_credentials.read().await;
        if negative_quarantine {
            // Token refresh is not an authority restoration. A negative guard
            // remains required while the CURRENT nonsecret identity still
            // differs, even if its bearer rotated during a refused disk write.
            // Never roll this back through another failing persistence attempt.
            let current = live
                .get(&source.account.name)
                .map(|current| effective_source_spec(config, source, current))
                .transpose()?;
            if current
                .as_ref()
                .is_none_or(|current| current.key != spec.key || current.scope != spec.scope)
            {
                if let Some(current) = current {
                    let entry = candidate
                        .contributions
                        .get_mut(&spec.key)
                        .expect("negative update owns its source marker");
                    if entry.quarantine.as_deref() != Some(current.scope.as_str()) {
                        entry.quarantine = Some(current.scope);
                        candidate.persistence_dirty = true;
                    }
                }
                let mut state = self.state.write();
                if state.generation == generation {
                    state.replace(candidate);
                }
            }
            return Ok(());
        }
        if !live.get(&source.account.name).is_some_and(current_matches) {
            drop(live);
            if let Some(path) = cache_path {
                if persist_inventory(path, &original).await.is_err() {
                    tracing::warn!("model inventory stale-write rollback unavailable; retaining resident state and periodic recovery");
                }
            }
            return Ok(());
        }
        let mut state = self.state.write();
        if state.generation == generation {
            state.replace(candidate);
        }
        Ok(())
    }
}

async fn persist_inventory(path: &Path, inventory: &Inventory) -> Result<()> {
    let path = path.to_owned();
    let cache = Cache {
        schema: CACHE_SCHEMA.into(),
        version: 1,
        sources: inventory.contributions.clone(),
    };
    // Owned and awaited by commit. No cache I/O holds a poll/credential lock.
    tokio::task::spawn_blocking(move || write_cache(&path, &cache))
        .await
        .map_err(|_| anyhow::anyhow!("inventory cache writer failed"))?
}

fn same_credential(a: &Credential, b: &Credential) -> bool {
    match (a, b) {
        (Credential::Apikey { key: a }, Credential::Apikey { key: b }) => a == b,
        (
            Credential::KimiApiKey {
                key: a,
                device_id: ad,
            },
            Credential::KimiApiKey {
                key: b,
                device_id: bd,
            },
        ) => a == b && ad == bd,
        (Credential::Oauth(a), Credential::Oauth(b)) => {
            a.access_token == b.access_token
                && a.refresh_token == b.refresh_token
                && a.expires_at == b.expires_at
                && a.email == b.email
                && a.id_token == b.id_token
                && a.chatgpt_account_id == b.chatgpt_account_id
                && a.chatgpt_account_is_fedramp == b.chatgpt_account_is_fedramp
                && a.kimi_device_id == b.kimi_device_id
        }
        _ => false,
    }
}

struct Endpoint {
    base: String,
    path: String,
    codex: bool,
    anthropic: bool,
}

fn endpoint(config: &Config, account: &AccountConfig, live: &Credential) -> Option<Endpoint> {
    let (base, path, codex, anthropic) = match account.provider {
        // Subscription OAuth is NOT documented Models API authority. Never try
        // an undocumented Claude Code models route with that credential.
        Provider::Anthropic | Provider::AnthropicApi if live.as_oauth().is_some() => return None,
        // The native Codex model list answers only to the Codex CLI's own client
        // identity. Presenting it is opt-in; by default the codex surface keeps
        // the bundled maintained fallback, exactly like Claude OAuth above.
        Provider::OpenAI if !config.pools.model_catalog.codex_native_inventory => return None,
        Provider::Anthropic | Provider::AnthropicApi => (
            upstream(account).to_owned(),
            "/v1/models".into(),
            false,
            true,
        ),
        Provider::OpenAI => {
            let models_path = format!(
                "/backend-api/codex/models?client_version={CODEX_DISCOVERY_CLIENT_VERSION}"
            );
            let (base, path) = crate::proxy::codex_upstream(account, &models_path);
            (base, path, true, false)
        }
        Provider::Kimi => (
            upstream(account).to_owned(),
            "/v1/models".into(),
            false,
            false,
        ),
        // Google uses a different models[]/nextPageToken protocol and API-key
        // authentication. Until implemented, keep exact maintained fallback;
        // never parse it as an empty OpenAI inventory or invent tool support.
        Provider::Gemini | Provider::Local => return None,
        _ => (
            upstream(account).to_owned(),
            account.provider.auth_probe_get_path()?.to_owned(),
            false,
            false,
        ),
    };
    Some(Endpoint {
        base,
        path,
        codex,
        anthropic,
    })
}

async fn fetch(
    config: &Config,
    source: &DiscoverySource,
    live: &LiveCredential,
    forwarder: &Forwarder,
) -> Result<Option<Vec<InventoryModel>>> {
    fetch_with_deadline(config, source, live, forwarder, FETCH_DEADLINE).await
}

async fn fetch_with_deadline(
    config: &Config,
    source: &DiscoverySource,
    live: &LiveCredential,
    forwarder: &Forwarder,
    deadline: Duration,
) -> Result<Option<Vec<InventoryModel>>> {
    let Some(endpoint) = endpoint(config, &source.account, live) else {
        return Ok(None);
    };
    tokio::time::timeout(deadline, fetch_pages(source, live, forwarder, &endpoint))
        .await
        .map_err(|_| anyhow::anyhow!("model inventory whole-fetch deadline exceeded"))?
        .map(Some)
}

async fn fetch_pages(
    source: &DiscoverySource,
    live: &LiveCredential,
    forwarder: &Forwarder,
    endpoint: &Endpoint,
) -> Result<Vec<InventoryModel>> {
    let mut models = BTreeMap::new();
    let mut expected_total = None;
    let mut cursors = BTreeSet::new();
    let mut cursor: Option<String> = None;
    let mut headers = HeaderMap::new();
    headers.insert(
        axum::http::header::ACCEPT,
        axum::http::HeaderValue::from_static("application/json"),
    );
    if endpoint.codex {
        headers.insert(
            axum::http::header::USER_AGENT,
            axum::http::HeaderValue::from_str(&format!(
                "{CODEX_DISCOVERY_ORIGINATOR}/{CODEX_DISCOVERY_CLIENT_VERSION}"
            ))
            .context("invalid static Codex discovery user agent")?,
        );
        headers.insert(
            "originator",
            axum::http::HeaderValue::from_static(CODEX_DISCOVERY_ORIGINATOR),
        );
    }
    let device = KimiDeviceIdentity::for_credential(live);
    for page_index in 0..MAX_PAGES {
        let path = match &cursor {
            None => endpoint.path.clone(),
            Some(cursor) => {
                let key = if endpoint.anthropic {
                    "after_id"
                } else {
                    "after"
                };
                let mut serializer = url::form_urlencoded::Serializer::new(String::new());
                serializer.append_pair(key, cursor);
                let encoded = serializer.finish();
                format!(
                    "{}{}{encoded}",
                    endpoint.path,
                    if endpoint.path.contains('?') {
                        "&"
                    } else {
                        "?"
                    }
                )
            }
        };
        let response = if endpoint.codex {
            forwarder
                .forward_codex(
                    &endpoint.base,
                    "GET",
                    &path,
                    Bytes::new(),
                    &headers,
                    &source.account,
                    live,
                )
                .await
        } else {
            forwarder
                .forward(
                    &endpoint.base,
                    "GET",
                    &path,
                    Bytes::new(),
                    &headers,
                    &source.account,
                    live.bearer_token(),
                    device.as_ref(),
                )
                .await
        }
        .map_err(|_| anyhow::anyhow!("model inventory transport failed"))?;
        if response.status() != axum::http::StatusCode::OK {
            bail!("model inventory requires a complete HTTP 200 response");
        }
        if response
            .headers()
            .get(axum::http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| {
                value
                    .parse::<u64>()
                    .map_or(true, |length| length > MAX_PAGE_BYTES as u64)
            })
        {
            bail!("model inventory page exceeds body bound");
        }
        let body = bounded_body(response.into_body()).await?;
        let page = parse_page(&source.account.provider, &body)?;
        if let Some(total) = page.total {
            if expected_total.is_some_and(|expected| expected != total) {
                bail!("model inventory total changed across pages");
            }
            expected_total = Some(total);
        }
        for row in page.models {
            if models.insert(row.id.clone(), row).is_some() {
                bail!("duplicate model across inventory pages");
            }
            if models.len() > MAX_CACHE_RECORDS {
                bail!("model inventory record bound exceeded");
            }
        }
        match page.cursor {
            None => {
                if expected_total.is_some_and(|total| total != models.len() as u64) {
                    bail!("model inventory total proves incomplete membership");
                }
                return Ok(models.into_values().collect());
            }
            Some(next) => {
                if page_index + 1 == MAX_PAGES || !cursors.insert(next.clone()) {
                    bail!("model inventory pagination is incomplete or cyclic");
                }
                cursor = Some(next);
            }
        }
    }
    bail!("model inventory pagination bound exceeded")
}

async fn bounded_body(body: Body) -> Result<Bytes> {
    to_bytes(body, MAX_PAGE_BYTES)
        .await
        .map_err(|_| anyhow::anyhow!("model inventory body incomplete or oversized"))
}

struct Page {
    models: Vec<InventoryModel>,
    cursor: Option<String>,
    total: Option<u64>,
}

fn parse_page(provider: &Provider, bytes: &[u8]) -> Result<Page> {
    if bytes.len() > MAX_PAGE_BYTES {
        bail!("model inventory page exceeds body bound");
    }
    let value: Value = serde_json::from_slice(bytes)
        .map_err(|_| anyhow::anyhow!("invalid model inventory JSON"))?;
    let object = value
        .as_object()
        .context("model inventory must be an object")?;
    if object.contains_key("error")
        || object
            .get("partial")
            .is_some_and(|value| value != &Value::Bool(false))
        || object
            .get("truncated")
            .is_some_and(|value| value != &Value::Bool(false))
        || object
            .get("complete")
            .is_some_and(|value| value != &Value::Bool(true))
    {
        bail!("model inventory is erroneous or explicitly incomplete");
    }
    for key in ["next", "next_url", "next_page_url", "nextPageToken"] {
        if object.get(key).is_some_and(nonempty_value) {
            bail!("unsupported model inventory pagination");
        }
    }
    if object
        .get("links")
        .and_then(|links| links.get("next"))
        .is_some_and(nonempty_value)
    {
        bail!("provider pagination URLs are not authority");
    }
    if object
        .get("pagination")
        .is_some_and(|value| !value.is_null())
    {
        bail!("unsupported model inventory pagination object");
    }
    let total = match object.get("total_count").or_else(|| object.get("total")) {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_u64()
                .filter(|value| *value <= MAX_CACHE_RECORDS as u64)
                .context("invalid or oversized model inventory total")?,
        ),
    };
    let key = if provider == &Provider::OpenAI {
        "models"
    } else {
        "data"
    };
    let rows = object
        .get(key)
        .and_then(Value::as_array)
        .context("missing provider model array")?;
    if rows.len() > MAX_CACHE_RECORDS {
        bail!("model inventory record bound exceeded");
    }
    let mut models = Vec::with_capacity(rows.len());
    let mut ids = BTreeSet::new();
    for value in rows {
        let row = parse_model(provider, value)?;
        if !ids.insert(row.id.clone()) {
            bail!("duplicate provider model id");
        }
        models.push(row);
    }
    let has_more = match object.get("has_more") {
        None => None,
        Some(value) => Some(
            value
                .as_bool()
                .context("invalid model inventory has_more")?,
        ),
    };
    let next = object
        .get("next_cursor")
        .or_else(|| object.get("next_page"));
    let next = match next {
        None | Some(Value::Null) => None,
        Some(Value::String(value)) if value.is_empty() => None,
        Some(Value::String(value)) => Some(value.clone()),
        _ => bail!("invalid model inventory cursor"),
    };
    if has_more == Some(false) && next.is_some() {
        bail!("conflicting model inventory pagination");
    }
    let cursor = if has_more == Some(true) {
        next.or_else(|| {
            object
                .get("last_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .context("incomplete inventory has no safe cursor")?
        .into()
    } else {
        next
    };
    if let Some(cursor) = &cursor {
        if cursor.is_empty()
            || cursor.len() > 256
            || !cursor.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':')
            })
        {
            bail!("unsafe model inventory cursor");
        }
        if models.is_empty() {
            bail!("empty partial model inventory page");
        }
    }
    Ok(Page {
        models,
        cursor,
        total,
    })
}

fn nonempty_value(value: &Value) -> bool {
    !value.is_null() && value.as_str() != Some("") && value != &Value::Bool(false)
}

fn positive(value: Option<&Value>) -> Result<Option<u64>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let number = value
                .as_u64()
                .filter(|number| (1..=MAX_SAFE_INTEGER).contains(number))
                .context("provider model limit is not a positive safe integer")?;
            Ok(Some(number))
        }
    }
}

fn boolean(value: Option<&Value>) -> Result<Option<bool>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => Ok(Some(
            value
                .as_bool()
                .context("provider capability is not boolean")?,
        )),
    }
}

fn modalities(value: Option<&Value>) -> Result<Option<Vec<Modality>>> {
    match value {
        None | Some(Value::Null) => Ok(None),
        Some(value) => {
            let mut values: Vec<Modality> =
                serde_json::from_value(value.clone()).context("unsupported provider modalities")?;
            validate_modalities(&values)?;
            values.sort();
            Ok(Some(values))
        }
    }
}

fn field_object<'a>(
    value: &'a Value,
    key: &str,
) -> Result<Option<&'a serde_json::Map<String, Value>>> {
    match value.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(value) => Ok(Some(
            value
                .as_object()
                .context("invalid provider metadata object")?,
        )),
    }
}

fn parse_model(provider: &Provider, value: &Value) -> Result<InventoryModel> {
    if !value.is_object() {
        bail!("provider model must be an object");
    }
    let id_key = if provider == &Provider::OpenAI {
        "slug"
    } else {
        "id"
    };
    let id = value
        .get(id_key)
        .and_then(Value::as_str)
        .context("provider model id missing")?
        .to_owned();
    let name = match value.get("display_name").or_else(|| value.get("name")) {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            value
                .as_str()
                .context("invalid provider model name")?
                .to_owned(),
        ),
    };
    // Explicit provider extension, NOT a claim that ordinary ID-only native
    // lists contain these fields. Complete limits/capabilities allow future
    // models without a maintained/native OpenCode catalog entry.
    let limits = field_object(value, "limits")?;
    let capabilities = field_object(value, "capabilities")?;
    let mut row = InventoryModel {
        id,
        name,
        context: positive(limits.and_then(|limits| limits.get("context")))?,
        output: positive(limits.and_then(|limits| limits.get("output")))?,
        input: positive(limits.and_then(|limits| limits.get("input")))?,
        tools: boolean(capabilities.and_then(|capabilities| capabilities.get("tools")))?,
        input_modalities: modalities(
            capabilities.and_then(|capabilities| capabilities.get("input")),
        )?,
        output_modalities: modalities(
            capabilities.and_then(|capabilities| capabilities.get("output")),
        )?,
        denied_input: Vec::new(),
    };
    match provider {
        Provider::Anthropic | Provider::AnthropicApi => {
            let input = positive(value.get("max_input_tokens"))?;
            row.context = minimum(row.context, input);
            row.input = minimum(row.input, input);
            row.output = minimum(row.output, positive(value.get("max_tokens"))?);
            for (name, modality) in [
                ("image_input", Modality::Image),
                ("pdf_input", Modality::Pdf),
            ] {
                if let Some(value) = capabilities.and_then(|capabilities| capabilities.get(name)) {
                    let supported = if value.is_object() {
                        boolean(value.get("supported"))?
                    } else {
                        boolean(Some(value))?
                    };
                    if supported == Some(false) {
                        row.denied_input.push(modality);
                    }
                }
            }
        }
        Provider::OpenAI => {
            // The native resource distinguishes the Codex CLI's default window
            // from its supported ceiling. A client-neutral catalog must not
            // impose that CLI preference on other consumers. Validate BOTH
            // fields; an invalid ceiling must not fall back to the valid default.
            // Neither field supplies output/tools or public-API capabilities.
            let default = positive(value.get("context_window"))?;
            let maximum = positive(value.get("max_context_window"))?;
            if default.zip(maximum).is_some_and(|(a, b)| a > b) {
                bail!("native maximum context is below its default window");
            }
            row.context = minimum(row.context, maximum.or(default));
            row.input_modalities = common_modalities(
                row.input_modalities.as_deref(),
                modalities(value.get("input_modalities"))?.as_deref(),
            );
        }
        Provider::Kimi => {
            let native = field_object(value, "limit")?;
            let native_context = positive(native.and_then(|limits| limits.get("context")))?;
            let legacy_context = positive(value.get("context_length"))?;
            if native_context
                .zip(legacy_context)
                .is_some_and(|(a, b)| a != b)
            {
                bail!("conflicting current and legacy Kimi context metadata");
            }
            row.context = minimum(row.context, native_context.or(legacy_context));
            let tools = boolean(value.get("supports_tool_use"))?;
            row.tools = match (row.tools, tools) {
                (Some(a), Some(b)) => Some(a && b),
                (a, b) => a.or(b),
            };
            // Current first-party Kimi Code lists use an object with input and
            // output arrays, not a bare modalities array. The older CLI shape
            // instead uses flat supports_*_in/context_length fields.
            let native_modalities = field_object(value, "modalities")?;
            let native_input = modalities(native_modalities.and_then(|value| value.get("input")))?;
            row.input_modalities =
                common_modalities(row.input_modalities.as_deref(), native_input.as_deref());
            row.output_modalities = common_modalities(
                row.output_modalities.as_deref(),
                modalities(native_modalities.and_then(|value| value.get("output")))?.as_deref(),
            );
            for (name, modality) in [
                ("supports_image_in", Modality::Image),
                ("supports_video_in", Modality::Video),
            ] {
                let legacy = boolean(value.get(name))?;
                if legacy
                    .zip(native_input.as_ref())
                    .is_some_and(|(supported, input)| supported != input.contains(&modality))
                {
                    bail!("conflicting current and legacy Kimi modality metadata");
                }
                if legacy == Some(false) {
                    row.denied_input.push(modality);
                }
            }
        }
        Provider::DeepSeek => {
            row.context = minimum(row.context, positive(value.get("context_window"))?);
            row.output = minimum(row.output, positive(value.get("max_output_tokens"))?);
            row.input_modalities = common_modalities(
                row.input_modalities.as_deref(),
                modalities(value.get("input_modalities"))?.as_deref(),
            );
            row.output_modalities = common_modalities(
                row.output_modalities.as_deref(),
                modalities(value.get("output_modalities"))?.as_deref(),
            );
            // The current list shape promises no generic tool capability.
        }
        _ => {}
    }
    row.validate()?;
    Ok(row)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Cache {
    schema: String,
    version: u32,
    sources: BTreeMap<String, Contribution>,
}

fn hash_shape(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

impl Cache {
    fn validate(&self) -> Result<()> {
        if self.schema != CACHE_SCHEMA || self.version != 1 || self.sources.len() > MAX_SOURCES {
            bail!("incompatible or oversized inventory cache");
        }
        let mut count = 0usize;
        for (key, contribution) in &self.sources {
            if !hash_shape(key)
                || !hash_shape(&contribution.scope)
                || (!contribution.complete && contribution.quarantine.is_none())
                || contribution
                    .quarantine
                    .as_ref()
                    .is_some_and(|identity| !hash_shape(identity))
            {
                bail!("invalid inventory source binding");
            }
            count = count
                .checked_add(contribution.models.len())
                .and_then(|count| count.checked_add(contribution.removed.len()))
                .context("inventory cache record overflow")?;
            if count > MAX_CACHE_RECORDS {
                bail!("inventory cache record bound exceeded");
            }
            let mut ids = BTreeSet::new();
            for row in &contribution.models {
                row.validate()?;
                if !ids.insert(&row.id) {
                    bail!("duplicate cached inventory model");
                }
            }
            for row in &contribution.removed {
                row.validate()?;
                if !ids.insert(&row.id) {
                    bail!("conflicting cached inventory removal");
                }
            }
        }
        Ok(())
    }
}

#[cfg(unix)]
// Existing libc::geteuid/openat/fchmod/renameat/unlinkat and File::from_raw_fd calls
// preserve private cache ownership and descriptor access.
#[allow(unsafe_code)]
mod private_cache {
    use super::{Cache, MAX_CACHE_BYTES};
    use anyhow::{bail, Context, Result};
    use std::ffi::CString;
    use std::fs::{File, OpenOptions};
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Component, Path};

    fn directory(path: &Path) -> Result<(File, CString)> {
        let parent = path
            .parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = CString::new(
            path.file_name()
                .context("inventory cache has no file name")?
                .as_bytes(),
        )?;
        // DEF-2077: resolve ancestor symlinks (macOS `/var` -> `/private/var`,
        // a symlinked home or data volume) exactly once. The injected data
        // directory is trusted configuration; what must never be followed is a
        // symlink planted at the cache file itself (`open_at` keeps O_NOFOLLOW
        // there). The walk below re-opens the canonical, symlink-free path with
        // O_NOFOLLOW per component, so a link swapped in after this resolution
        // refuses instead of redirecting.
        let parent =
            std::fs::canonicalize(parent).context("inventory cache directory unavailable")?;
        let mut directory = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(Path::new("/"))
            .context("inventory cache directory unavailable")?;
        for component in parent.components() {
            match component {
                Component::RootDir => {}
                Component::Normal(name) => {
                    directory = open_at(
                        &directory,
                        &CString::new(name.as_bytes())?,
                        libc::O_RDONLY | libc::O_DIRECTORY,
                    )
                    .context("inventory cache parent is unsafe or unavailable")?;
                }
                _ => bail!("inventory cache path traversal is not supported"),
            }
        }
        let metadata = directory.metadata()?;
        // The injected product directory is trusted, not ambient classic state.
        // Anchor subsequent operations to its fd so a pathname swap cannot
        // redirect the read or atomic replacement to a different directory.
        // Only this FINAL directory is qualified: it must belong to the
        // effective uid and must not be world-writable. Group write (a umask
        // 002 home) is accepted; the cache file itself stays owner-only 0600
        // and single-link, which `check` enforces on every read and write.
        if !metadata.is_dir()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o002 != 0
        {
            bail!("inventory cache directory is not privately controlled");
        }
        Ok((directory, name))
    }

    fn open_at(directory: &File, name: &CString, flags: libc::c_int) -> std::io::Result<File> {
        let fd = unsafe {
            libc::openat(
                directory.as_raw_fd(),
                name.as_ptr(),
                flags | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK,
                // C varargs require integer promotion. Darwin's mode_t is
                // u16, which Rust correctly refuses as a variadic argument.
                0o600 as libc::c_uint,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_fd(fd) })
    }

    fn check(file: &File) -> Result<std::fs::Metadata> {
        let metadata = file.metadata()?;
        if !metadata.is_file()
            || metadata.uid() != unsafe { libc::geteuid() }
            || metadata.mode() & 0o077 != 0
            || metadata.nlink() != 1
        {
            bail!("inventory cache must be an owner-only regular single-link file");
        }
        Ok(metadata)
    }

    pub(super) fn read(path: &Path) -> Result<Option<Cache>> {
        let (directory, name) = directory(path)?;
        let file = match open_at(&directory, &name, libc::O_RDONLY) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            result => result.context("inventory cache unavailable")?,
        };
        if check(&file)?.len() > MAX_CACHE_BYTES as u64 {
            bail!("inventory cache exceeds 8 MiB");
        }
        let mut bytes = Vec::new();
        file.take(MAX_CACHE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        if bytes.len() > MAX_CACHE_BYTES {
            bail!("inventory cache exceeds 8 MiB");
        }
        let cache: Cache = serde_json::from_slice(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid inventory cache JSON"))?;
        cache.validate()?;
        Ok(Some(cache))
    }

    fn check_destination(directory: &File, name: &CString) -> Result<()> {
        match open_at(directory, name, libc::O_RDONLY) {
            Ok(file) => {
                check(&file)?;
                Ok(())
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => bail!("inventory cache destination is unsafe or unavailable"),
        }
    }

    pub(super) fn write(path: &Path, cache: &Cache) -> Result<()> {
        cache.validate()?;
        let bytes = serde_json::to_vec(cache)?;
        if bytes.len() > MAX_CACHE_BYTES {
            bail!("inventory cache exceeds 8 MiB");
        }
        let (directory, name) = directory(path)?;
        check_destination(&directory, &name)?;
        let temporary = CString::new(format!(".model-catalog-{}.tmp", uuid::Uuid::new_v4()))?;
        let mut file = open_at(
            &directory,
            &temporary,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        )?;
        let result = (|| -> Result<()> {
            if unsafe { libc::fchmod(file.as_raw_fd(), 0o600) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            check(&file)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            check_destination(&directory, &name)?;
            if unsafe {
                libc::renameat(
                    directory.as_raw_fd(),
                    temporary.as_ptr(),
                    directory.as_raw_fd(),
                    name.as_ptr(),
                )
            } != 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
            directory.sync_all()?;
            Ok(())
        })();
        // Exact uncommitted temporary name only; never clean a broad directory.
        if result.is_err() {
            unsafe {
                libc::unlinkat(directory.as_raw_fd(), temporary.as_ptr(), 0);
            }
        }
        result
    }
}

fn read_cache(path: &Path) -> Result<Option<Cache>> {
    #[cfg(unix)]
    {
        private_cache::read(path)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        bail!("private inventory cache is unsupported on this platform")
    }
}

fn write_cache(path: &Path, cache: &Cache) -> Result<()> {
    #[cfg(unix)]
    {
        private_cache::write(path, cache)
    }
    #[cfg(not(unix))]
    {
        let _ = (path, cache);
        bail!("private inventory cache is unsupported on this platform")
    }
}

#[cfg(test)]
// Existing libc::geteuid calls select a foreign-owner test case.
#[allow(unsafe_code)]
mod tests {
    use super::*;
    use futures_util::stream;
    use parking_lot::Mutex;
    use serde_json::json;
    use std::collections::{HashMap, VecDeque};
    use tokio::sync::RwLock;

    fn config(providers: &[Provider]) -> Config {
        let accounts = providers
            .iter()
            .enumerate()
            .map(|(index, provider)| {
                let mut account = crate::model_catalog::tests::account(provider.clone());
                account.name = format!("private-fixture-source-{index}");
                if provider == &Provider::Kimi {
                    account.credential = Some(Credential::KimiApiKey {
                        key: "fixture-key".into(),
                        device_id: "fixture-device".into(),
                    });
                }
                account
            })
            .collect();
        let mut config = crate::model_catalog::tests::config(accounts);
        config.pools.model_catalog.automatic = true;
        // The native Codex probe is opt-in; these fixtures qualify the probe
        // itself, so they opt in explicitly. The default is tested separately.
        config.pools.model_catalog.codex_native_inventory = true;
        config
    }

    #[test]
    fn native_codex_inventory_probe_is_opt_in_and_defaults_to_bundled_fallback() {
        let mut config = crate::model_catalog::tests::config(vec![
            crate::model_catalog::tests::account(Provider::OpenAI),
            crate::model_catalog::tests::account(Provider::Anthropic),
        ]);
        config.pools.model_catalog.automatic = true;
        assert!(
            !config.pools.model_catalog.codex_native_inventory,
            "the Codex client-identity probe must be off unless configured"
        );
        let live = config.accounts[0].credential.clone().unwrap();
        assert!(
            endpoint(&config, &config.accounts[0], &live).is_none(),
            "no native Codex model-list request may be built while opted out"
        );
        // API-key inventories carry no borrowed client identity and stay on.
        assert!(endpoint(&config, &config.accounts[1], &live).is_some());
        let off_scope = source_spec(&config, &config.accounts[0]).unwrap().scope;
        config.pools.model_catalog.codex_native_inventory = true;
        let on = endpoint(&config, &config.accounts[0], &live).expect("opted-in probe");
        assert!(on.codex);
        assert_ne!(
            source_spec(&config, &config.accounts[0]).unwrap().scope,
            off_scope,
            "a cached inventory observed by the probe must not project once the probe is off"
        );
        let projected = crate::model_catalog::snapshot(&{
            let mut c = config.clone();
            c.pools.model_catalog.codex_native_inventory = false;
            c
        })
        .unwrap();
        assert!(
            projected
                .models
                .iter()
                .any(|model| model.pool == "codex" && model.enabled),
            "opted-out codex surface must still offer bundled fallback rows"
        );
    }

    fn source(config: &Config, index: usize) -> DiscoverySource {
        let account = config.accounts[index].clone();
        DiscoverySource {
            pool: account_pool(&account),
            live_credentials: Arc::new(RwLock::new(HashMap::from([(
                account.name.clone(),
                LiveCredential::from(account.credential.clone().unwrap()),
            )]))),
            account,
        }
    }

    fn future(id: &str) -> Value {
        // Deliberately opt-in generic complete-metadata extension. Ordinary
        // native provider fixtures below do NOT claim to emit this shape.
        json!({"id":id,"name":format!("Future {id}"),
            "limits":{"context":100_000,"output":16_000,"input":90_000},
            "capabilities":{"tools":false,"input":["text"],"output":["text"]}})
    }

    fn parsed(provider: &Provider, value: Value) -> Vec<InventoryModel> {
        parse_page(provider, &serde_json::to_vec(&value).unwrap())
            .unwrap()
            .models
    }

    fn publish(service: &CatalogService, config: &Config, index: usize, rows: Value) {
        let spec = source_spec(config, &config.accounts[index]).unwrap();
        let generation = service.state.read().generation;
        service
            .publish(
                config,
                &spec,
                parsed(&config.accounts[index].provider, rows),
                generation,
            )
            .unwrap();
    }

    fn enabled(service: &CatalogService, config: &Config) -> Vec<String> {
        service
            .snapshot(config)
            .unwrap()
            .models
            .into_iter()
            .filter(|model| model.enabled)
            .map(|model| model.id)
            .collect()
    }

    struct HttpFixture {
        url: String,
        replies: Arc<Mutex<VecDeque<(u16, String)>>>,
        requests: Arc<Mutex<Vec<(String, HeaderMap)>>>,
        gate: Arc<tokio::sync::Notify>,
        cancel: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl HttpFixture {
        async fn new(status: u16, value: Value, delayed: bool, pending_body: bool) -> Self {
            let replies = Arc::new(Mutex::new(VecDeque::from([(status, value.to_string())])));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let gate = Arc::new(tokio::sync::Notify::new());
            let app = axum::Router::new().fallback({
                let replies = replies.clone();
                let requests = requests.clone();
                let gate = gate.clone();
                move |request: axum::extract::Request| {
                    let replies = replies.clone();
                    let requests = requests.clone();
                    let gate = gate.clone();
                    async move {
                        requests
                            .lock()
                            .push((request.uri().to_string(), request.headers().clone()));
                        if delayed {
                            gate.notified().await;
                        }
                        let (status, body) = {
                            let mut replies = replies.lock();
                            if replies.len() > 1 {
                                replies.pop_front().unwrap()
                            } else {
                                replies.front().unwrap().clone()
                            }
                        };
                        let body = if pending_body {
                            Body::from_stream(stream::pending::<
                                std::result::Result<Bytes, std::io::Error>,
                            >())
                        } else {
                            Body::from(body)
                        };
                        let mut response = axum::http::Response::builder().status(status);
                        if (300..400).contains(&status) {
                            response =
                                response.header(axum::http::header::LOCATION, "/must-not-follow");
                        }
                        response.body(body).unwrap()
                    }
                }
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let cancel = CancellationToken::new();
            let shutdown = cancel.clone();
            let task = tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(shutdown.cancelled_owned())
                    .await
                    .unwrap();
            });
            Self {
                url,
                replies,
                requests,
                gate,
                cancel,
                task,
            }
        }

        fn reply(&self, status: u16, value: Value) {
            *self.replies.lock() = VecDeque::from([(status, value.to_string())]);
        }

        async fn requested(&self) {
            tokio::time::timeout(Duration::from_secs(3), async {
                while self.requests.lock().is_empty() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            })
            .await
            .expect("fixture must receive a real request");
        }

        async fn close(self) {
            self.gate.notify_waiters();
            self.cancel.cancel();
            tokio::time::timeout(Duration::from_secs(3), self.task)
                .await
                .unwrap()
                .unwrap();
        }
    }

    #[test]
    fn native_four_automatic_default_is_usable_without_any_model_declarations() {
        let config = config(&[
            Provider::Anthropic,
            Provider::OpenAI,
            Provider::Kimi,
            Provider::DeepSeek,
        ]);
        assert!(config.pools.model_catalog.models.is_empty());
        let snapshot = super::super::snapshot(&config).unwrap();
        assert_eq!(snapshot.schema, "throttle.model-catalog.v2");
        assert_eq!(snapshot.version, 2);
        assert_eq!(snapshot.pools.len(), 4);
        for pool in ["claude", "codex", "kimi", "deepseek"] {
            let rows: Vec<_> = snapshot
                .models
                .iter()
                .filter(|row| row.pool == pool)
                .collect();
            assert!(
                !rows.is_empty(),
                "{pool} needs a usable maintained initialization"
            );
            assert!(rows
                .iter()
                .all(|row| row.enabled && row.origin == ModelOrigin::Automatic));
        }
        assert!(snapshot
            .models
            .iter()
            .filter(|row| row.pool == "deepseek")
            .all(|row| row.id != "deepseek-chat" && row.id != "deepseek-reasoner"));
        assert!(snapshot
            .models
            .iter()
            .filter(|row| row.pool == "kimi")
            .all(|row| kimi_fixed_point(&config, "kimi", &row.request_model)));
    }

    #[test]
    fn native_zai_automatic_rows_use_coding_plan_provider_and_zai_token_pool() {
        let absent = config(&[Provider::Kimi]);
        let mut config = config(&[Provider::Zai]);
        config.pools.zai.port = 48115;
        assert!(config.pools.model_catalog.automatic);
        assert!(config.pools.model_catalog.models.is_empty());
        // Z.ai has no generic auth probe, so discovery can never build a
        // model-list request for it; the rows below are the exact maintained
        // fallback surface, not live-inventory evidence. (Probe-less pools
        // need no special case: source_specs gates only on a planned,
        // credential-backed listener, and project_inventory falls back when
        // a spec has no complete contribution.)
        let live = config.accounts[0].credential.clone().unwrap();
        assert!(
            endpoint(&config, &config.accounts[0], &live).is_none(),
            "zai must stay fallback-only: no model-list request may be built for it"
        );

        let snapshot = super::super::snapshot(&config).unwrap();
        let ids: BTreeSet<&str> = snapshot
            .models
            .iter()
            .filter(|row| row.pool == "zai")
            .map(|row| row.id.as_str())
            .collect();
        assert_eq!(
            ids,
            BTreeSet::from(["glm-5.3", "glm-5.3-flash"]),
            "zai rows are exactly the maintained zai fallback surface"
        );
        for row in snapshot.models.iter().filter(|row| row.pool == "zai") {
            assert_eq!(row.provider_id, "zai-coding-plan");
            assert_eq!(row.request_model, row.id);
            assert_eq!(row.protocol, super::super::Protocol::Messages);
            assert_eq!(row.port, 48115);
            assert_eq!(row.base_path, "/v1");
            // The 8098-class native listener requires the zai pool token; a
            // legacy projection would wrongly carry the claude token here.
            assert_eq!(row.auth_pool, "zai");
            assert!(row.enabled);
            assert_eq!(row.origin, ModelOrigin::Automatic);
        }
        let pool = snapshot
            .pools
            .iter()
            .find(|pool| pool.pool == "zai")
            .expect("credential-backed zai pool is advertised");
        assert_eq!(pool.protocol, super::super::Protocol::Messages);
        assert_eq!(pool.port, 48115);
        assert_eq!(pool.base_path, "/v1");
        assert_eq!(pool.auth_pool, "zai");

        // Blast-radius bound: without a credential-backed zai account the
        // native seed alone must not advertise the pool or any of its rows,
        // so consumers (e.g. the opencode plugin) see nothing new.
        let snapshot = super::super::snapshot(&absent).unwrap();
        assert!(snapshot.models.iter().all(|row| row.pool != "zai"));
        assert!(snapshot.models.iter().all(|row| row.auth_pool != "zai"));
        assert!(snapshot.pools.iter().all(|pool| pool.pool != "zai"));
        assert!(
            !snapshot.models.is_empty(),
            "the non-zai projection in this leg must be live, not vacuous"
        );
    }

    /// BEY-6962 deploy-order detector. A catalog consumer that predates the
    /// native `zai` binding rejects the WHOLE document on one `auth_pool=zai`
    /// row, so those rows and the `zai` pool entry reach only a client naming
    /// `zai` in `x-throttle-catalog-pools`. An absent or malformed header is
    /// that legacy consumer; the rest of its document is today's projection
    /// byte for byte, and both bodies come from one cached projection.
    #[test]
    fn catalog_pools_header_serves_zai_rows_only_to_clients_naming_zai() {
        use super::super::{client_view, ClientPools};
        use std::sync::atomic::Ordering;
        let parse = |values: &[&[u8]]| ClientPools::from_header_values(values);
        let capable = parse(&[&b"claude,codex,kimi,deepseek,zai"[..]]);
        assert_ne!(capable, ClientPools::LEGACY);
        for accepted in [
            &b"zai"[..],
            b" zai ",
            b"claude,\tzai",
            b"zai,future-pool.v2_x",
        ] {
            assert_eq!(
                parse(&[accepted]),
                capable,
                "{}",
                String::from_utf8_lossy(accepted)
            );
        }
        // Each of these is well formed except for the one rule it breaks.
        let oversized = format!("zai{}", ",a".repeat(127));
        assert_eq!(oversized.len(), 257);
        let long_name = format!("zai,{}", "a".repeat(33));
        let legacy_values: [Vec<&[u8]>; 13] = [
            Vec::new(),
            vec![&b"claude,codex,kimi,deepseek"[..]],
            vec![&b""[..]],
            vec![&b"zai,"[..]],
            vec![&b",zai"[..]],
            vec![&b"zai,,claude"[..]],
            vec![&b"ZAI"[..]],
            vec![&b"zai;q=1"[..]],
            vec![&b"claude zai"[..]],
            vec![&b"zai,\xffclaude"[..]],
            vec![oversized.as_bytes()],
            vec![long_name.as_bytes()],
            vec![&b"zai"[..], &b"zai"[..]],
        ];
        for values in &legacy_values {
            assert_eq!(
                parse(values.as_slice()),
                ClientPools::LEGACY,
                "{:?} must be treated as an absent header",
                values
                    .iter()
                    .map(|value| String::from_utf8_lossy(value).into_owned())
                    .collect::<Vec<_>>()
            );
        }

        let mut both = config(&[Provider::DeepSeek, Provider::Zai]);
        both.pools.zai.port = 48115;
        let both = Arc::new(both);
        let service = CatalogService::default();
        let cached = service.cached_snapshot(&both).unwrap();
        let full = cached.snapshot().clone();
        assert!(full.models.iter().any(|row| row.auth_pool == "zai"));
        assert!(full.pools.iter().any(|pool| pool.auth_pool == "zai"));
        assert_eq!(cached.body(), serde_json::to_vec(&full).unwrap());
        assert_eq!(cached.body_for(capable), cached.body());
        assert!(client_view(&full, capable).unwrap().is_none());

        let legacy = client_view(&full, ClientPools::LEGACY)
            .unwrap()
            .expect("a legacy client must not receive zai rows or the zai pool");
        assert_eq!(
            cached.body_for(ClientPools::LEGACY),
            serde_json::to_vec(&legacy).unwrap()
        );
        assert!(legacy
            .models
            .iter()
            .all(|row| row.pool != "zai" && row.auth_pool != "zai"));
        assert!(legacy
            .pools
            .iter()
            .all(|pool| pool.pool != "zai" && pool.auth_pool != "zai"));
        assert!(
            legacy.models.iter().any(|row| row.pool == "deepseek"),
            "the retained projection must be live, not vacuous"
        );
        assert_eq!(
            legacy.models,
            full.models
                .iter()
                .filter(|row| row.auth_pool != "zai")
                .cloned()
                .collect::<Vec<_>>()
        );
        assert_eq!(
            legacy.pools,
            full.pools
                .iter()
                .filter(|pool| pool.auth_pool != "zai")
                .cloned()
                .collect::<Vec<_>>()
        );
        assert_eq!(legacy.exclusions, full.exclusions);
        assert_ne!(legacy.revision, full.revision);
        // Byte identity with today's document for the other pools: the legacy
        // view equals the projection of the same configuration without zai.
        let without = config(&[Provider::DeepSeek]);
        assert_eq!(
            serde_json::to_vec(&legacy).unwrap(),
            serde_json::to_vec(&super::super::snapshot(&without).unwrap()).unwrap()
        );
        for _ in 0..4 {
            let again = service.cached_snapshot(&both).unwrap();
            assert!(Arc::ptr_eq(&cached, &again));
            assert_eq!(again.body_for(capable), cached.body());
        }
        assert_eq!(
            service.projections.load(Ordering::SeqCst),
            1,
            "the capability selects a pre-rendered body; it never reprojects"
        );

        // Without a zai account nothing is gated: every client gets one body.
        let plain = Arc::new(config(&[Provider::DeepSeek]));
        let cached = CatalogService::default().cached_snapshot(&plain).unwrap();
        assert!(client_view(cached.snapshot(), ClientPools::LEGACY)
            .unwrap()
            .is_none());
        assert_eq!(cached.body_for(ClientPools::LEGACY), cached.body());
        assert_eq!(cached.body_for(capable), cached.body());
    }

    #[test]
    fn incomplete_unknown_is_not_invented_complete_explicit_metadata_is_independent() {
        let config = config(&[Provider::DeepSeek]);
        let service = CatalogService::default();
        assert!(metadata::exact("deepseek", "unknown-incomplete")
            .unwrap()
            .is_none());
        assert!(metadata::exact("deepseek", "unknown-complete")
            .unwrap()
            .is_none());
        publish(
            &service,
            &config,
            0,
            json!({"data":[{"id":"unknown-incomplete","context_window":100000,"max_output_tokens":16000,"input_modalities":["text"],"output_modalities":["text"],"parallel_tool_calls":true,"experimental_tools":true}]}),
        );
        let snapshot = service.snapshot(&config).unwrap();
        assert!(!snapshot
            .models
            .iter()
            .any(|row| row.id == "unknown-incomplete"));
        assert!(snapshot.pools[0].preserve_missing);
        publish(
            &service,
            &config,
            0,
            json!({"data":[future("unknown-complete")]}),
        );
        let snapshot = service.snapshot(&config).unwrap();
        assert_eq!(enabled(&service, &config), ["unknown-complete"]);
        assert!(!snapshot.pools[0].preserve_missing);
        assert!(
            !snapshot
                .models
                .iter()
                .find(|row| row.id == "unknown-complete")
                .unwrap()
                .capabilities
                .tools
        );
    }

    #[test]
    fn native_restrictions_false_and_narrower_context_win_over_exact_metadata() {
        for (provider, surface) in [
            (Provider::AnthropicApi, "claude"),
            (Provider::OpenAI, "codex"),
            (Provider::Kimi, "kimi"),
            (Provider::DeepSeek, "deepseek"),
        ] {
            let maintained = metadata::fallback(surface).unwrap().remove(0);
            let value = match provider {
                Provider::AnthropicApi => {
                    json!({"id":maintained.id,"max_input_tokens":4096,"max_tokens":512,"capabilities":{"tools":false,"image_input":{"supported":false},"pdf_input":{"supported":false}}})
                }
                Provider::OpenAI => {
                    json!({"slug":maintained.id,"context_window":4096,"input_modalities":["text"],"parallel_tool_calls":true})
                }
                Provider::Kimi => {
                    json!({"id":maintained.id,"limit":{"context":4096},"supports_tool_use":false,"modalities":{"input":["text"],"output":["text"]},"supports_image_in":false,"supports_video_in":false})
                }
                _ => {
                    json!({"id":maintained.id,"context_window":4096,"max_output_tokens":512,"input_modalities":["text"],"output_modalities":["text"]})
                }
            };
            let row = parse_model(&provider, &value)
                .unwrap()
                .resolve(surface)
                .unwrap()
                .unwrap();
            assert!(row.limits.context <= 4096);
            assert!(row.limits.output <= row.limits.context);
            if provider != Provider::DeepSeek && provider != Provider::OpenAI {
                assert!(!row.capabilities.tools);
            }
            if provider == Provider::OpenAI {
                assert_eq!(
                    row.capabilities.tools, maintained.capabilities.tools,
                    "parallel tools supplies no capability authority"
                );
            }
            assert!(!row.capabilities.input.contains(&Modality::Image));
        }
    }

    #[test]
    fn malformed_partial_pagination_and_safe_integer_sabotage_never_become_empty_success() {
        let valid = parse_page(&Provider::DeepSeek, br#"{"data":[]}"#).unwrap();
        assert!(valid.models.is_empty() && valid.cursor.is_none());
        for value in [
            json!({}),
            json!({"error":{},"data":[]}),
            json!({"data":null}),
            json!({"data":[],"has_more":true}),
            json!({"data":[],"partial":true}),
            json!({"data":[],"complete":false}),
            json!({"data":[],"truncated":true}),
            json!({"data":[],"next_url":"https://foreign.invalid/models"}),
            json!({"data":[{"id":"x"}],"has_more":true,"next_cursor":"https://foreign.invalid/"}),
            json!({"data":[{"id":"x"}],"has_more":false,"next_cursor":"cursor"}),
            json!({"data":[{"id":"x"},{"id":"x"}]}),
            json!({"data":[{"id":"x","capabilities":{"tools":"true"}}]}),
            json!({"models":[{"name":"models/gemini-fixture"}]}),
        ] {
            assert!(
                parse_page(&Provider::DeepSeek, &value.to_string().into_bytes()).is_err(),
                "accepted malformed/partial: {value}"
            );
        }
        for bad in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!("100"),
            json!(MAX_SAFE_INTEGER + 1),
        ] {
            for field in ["context", "output", "input"] {
                let mut row = future("safe-integer-negative-control");
                row["limits"][field] = bad.clone();
                assert!(parse_model(&Provider::DeepSeek, &row).is_err());
            }
        }
        let mut maximum = future("max-safe");
        maximum["limits"] =
            json!({"context":MAX_SAFE_INTEGER,"output":MAX_SAFE_INTEGER,"input":MAX_SAFE_INTEGER});
        assert!(parse_model(&Provider::DeepSeek, &maximum)
            .unwrap()
            .resolve("deepseek")
            .unwrap()
            .is_some());
        assert!(parse_page(&Provider::DeepSeek, b"{\"data\": [").is_err());
    }

    #[test]
    fn per_source_partial_failure_and_known_removal_do_not_resurrect_from_uncertainty() {
        let config = config(&[Provider::DeepSeek, Provider::DeepSeek]);
        let service = CatalogService::default();
        publish(&service, &config, 0, json!({"data":[future("source-a")]}));
        publish(&service, &config, 1, json!({"data":[future("source-b")]}));
        assert_eq!(enabled(&service, &config), ["source-a", "source-b"]);
        // Sibling failure is no publication, not a replacement with zero rows.
        publish(&service, &config, 0, json!({"data":[]}));
        assert_eq!(enabled(&service, &config), ["source-b"]);
        assert!(!service.snapshot(&config).unwrap().pools[0].preserve_missing);
        publish(
            &service,
            &config,
            1,
            json!({"data":[future("source-b"),{"id":"unknown-incomplete"}]}),
        );
        let snapshot = service.snapshot(&config).unwrap();
        assert!(snapshot.pools[0].preserve_missing);
        assert!(
            !snapshot
                .models
                .iter()
                .find(|model| model.id == "source-a")
                .unwrap()
                .enabled
        );
        assert!(
            snapshot
                .models
                .iter()
                .find(|model| model.id == "source-b")
                .unwrap()
                .enabled
        );

        // A never-discovered sibling's fallback also cannot restore a model
        // explicitly removed by a complete source inventory.
        let service = CatalogService::default();
        let fallback = metadata::fallback("deepseek").unwrap().remove(0);
        publish(&service, &config, 0, json!({"data":[]}));
        let snapshot = service.snapshot(&config).unwrap();
        assert!(snapshot.pools[0].preserve_missing);
        assert!(
            !snapshot
                .models
                .iter()
                .find(|model| model.id == fallback.id)
                .unwrap()
                .enabled
        );
    }

    #[test]
    fn native_codex_supported_context_is_not_the_cli_default_window() {
        // First-party native bundle shape: context_window is the CLI default,
        // max_context_window supplies the supported larger window. No public-API
        // limit or model-name suffix is used to fabricate native capability.
        let value = json!({"slug":"gpt-6.1-sol", "context_window":272000,
            "max_context_window":872000, "input_modalities":["text","image"]});
        let parsed = parse_model(&Provider::OpenAI, &value).unwrap();
        assert_eq!(parsed.context, Some(872_000));
        let resolved = parsed.resolve("codex").unwrap().unwrap();
        assert_eq!(resolved.limits.context, 872_000);
        assert_eq!(resolved.limits.output, 128_000);
        assert_eq!(resolved.limits.input, Some(872_000));
        assert_eq!(
            resolved.capabilities.input,
            [Modality::Text, Modality::Image]
        );

        let mut limited = value.clone();
        limited["limits"] = json!({"context":600000,"input":500000,"output":64000});
        let resolved = parse_model(&Provider::OpenAI, &limited)
            .unwrap()
            .resolve("codex")
            .unwrap()
            .unwrap();
        assert_eq!(
            resolved.limits,
            ModelLimits {
                context: 600_000,
                input: Some(500_000),
                output: 64_000,
            }
        );

        for maximum in [None, Some(Value::Null)] {
            let mut narrow = json!({"slug":"gpt-6.1-sol","context_window":4096});
            if let Some(maximum) = maximum {
                narrow["max_context_window"] = maximum;
            }
            let row = parse_model(&Provider::OpenAI, &narrow)
                .unwrap()
                .resolve("codex")
                .unwrap()
                .unwrap();
            assert_eq!(
                row.limits.context, 4096,
                "omitted maximum cannot ignore a narrower reported window"
            );
            assert_eq!(row.limits.output, 4096);
        }
    }

    #[test]
    fn native_codex_invalid_maximum_cannot_fall_back_to_a_valid_default() {
        for bad in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!("872000"),
            json!(true),
            json!(MAX_SAFE_INTEGER + 1),
            json!(271999),
        ] {
            let wire = json!({"models":[{"slug":"gpt-6.1-sol",
                "context_window":272000,"max_context_window":bad}]});
            assert!(
                parse_page(&Provider::OpenAI, &serde_json::to_vec(&wire).unwrap()).is_err(),
                "malformed/inconsistent native maximum became usable context: {bad}"
            );
        }
        // Maximum evidence is provider-specific; a generic chat list cannot
        // opt into native Codex's interpretation by naming the same field.
        let generic = parse_model(
            &Provider::DeepSeek,
            &json!({"id":"deepseek-flash",
            "context_window":4096,"max_context_window":1000000}),
        )
        .unwrap();
        assert_eq!(generic.context, Some(4096));
    }

    #[tokio::test]
    async fn native_codex_context_repair_preserves_old_cache_negatives_until_valid_refresh() {
        let config = config(&[Provider::OpenAI, Provider::DeepSeek]);
        let spec = source_spec(&config, &config.accounts[0]).unwrap();
        let other = source_spec(&config, &config.accounts[1]).unwrap();
        let expected_scope = digest(&(
            &spec.key,
            BTreeMap::<String, String>::new(),
            ("codex-model-discovery-client.v1", "0.163.0", "codex_cli_rs"),
        ))
        .unwrap();
        assert_eq!(spec.scope, expected_scope,
            "metadata-only correction must not invalidate compatible membership/empty/removal evidence");
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let mut known = metadata::fallback("codex").unwrap();
        for row in &mut known {
            row.limits.context = 272_000;
            row.limits.input = Some(272_000);
        }
        // Physical predecessor-v1 normalized data contains no raw maximum. Do
        // not reinterpret 272k as Unknown and uplift it on a failed refresh.
        let previous = Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: BTreeMap::from([
                (
                    spec.key.clone(),
                    Contribution {
                        scope: spec.scope.clone(),
                        complete: true,
                        quarantine: None,
                        models: vec![InventoryModel {
                            id: "gpt-6.1-sol".into(),
                            context: Some(272_000),
                            input_modalities: Some(vec![Modality::Text, Modality::Image]),
                            ..Default::default()
                        }],
                        removed: known
                            .into_iter()
                            .filter(|row| row.id != "gpt-6.1-sol")
                            .collect(),
                    },
                ),
                (
                    other.key.clone(),
                    Contribution {
                        scope: other.scope.clone(),
                        complete: true,
                        quarantine: None,
                        models: vec![],
                        removed: metadata::fallback("deepseek").unwrap(),
                    },
                ),
            ]),
        };
        write_cache(&path, &previous).unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let service = CatalogService::default();
        service.restore(&config, &path).await.unwrap();
        let old = service.snapshot(&config).unwrap();
        assert_eq!(
            old.models.len(),
            1,
            "removed native/empty unrelated source must not regain fallback membership"
        );
        assert_eq!(old.models[0].id, "gpt-6.1-sol");
        assert_eq!(
            old.models[0].limits.context, 272_000,
            "old normalized evidence expanded without a live maximum"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            bytes,
            "restore rewrote predecessor custody"
        );
        // A malformed response cannot commit new metadata or successful empty.
        assert!(parse_page(&Provider::OpenAI,br#"{"models":[{"slug":"gpt-6.1-sol","context_window":272000,"max_context_window":0}]}"#).is_err());
        assert_eq!(service.snapshot(&config).unwrap(), old);

        let source = source(&config, 0);
        let observed = source.live_credentials.read().await[&source.account.name].clone();
        for maximum in [872_000, 600_000] {
            let rows = parsed(
                &Provider::OpenAI,
                json!({"models":[{"slug":"gpt-6.1-sol",
                "context_window":272000,"max_context_window":maximum,"input_modalities":["text","image"]}]}),
            );
            let generation = service.state.read().generation;
            service
                .commit(
                    &config,
                    &spec,
                    InventoryUpdate::Models(rows),
                    generation,
                    Some(&path),
                    &source,
                    &observed,
                )
                .await
                .unwrap();
            let restarted = CatalogService::default();
            restarted.restore(&config, &path).await.unwrap();
            let now = restarted.snapshot(&config).unwrap();
            assert_eq!(now.models.len(), 1);
            assert_eq!(now.models[0].limits.context, maximum);
            assert_eq!(now.models[0].limits.output, 128_000);
            assert_eq!(now.models[0].limits.input, Some(maximum));
            assert_eq!(
                read_cache(&path).unwrap().expect("existing cache").version,
                1
            );
        }
        let generation = service.state.read().generation;
        service
            .commit(
                &config,
                &spec,
                InventoryUpdate::Models(vec![]),
                generation,
                Some(&path),
                &source,
                &observed,
            )
            .await
            .unwrap();
        let empty = CatalogService::default();
        empty.restore(&config, &path).await.unwrap();
        assert!(
            empty.snapshot(&config).unwrap().models.is_empty(),
            "new registry resurrected current-profile complete-empty membership"
        );

        let mut quarantined = previous;
        quarantined.sources.get_mut(&spec.key).unwrap().quarantine = Some("f".repeat(64));
        write_cache(&path, &quarantined).unwrap();
        let held = CatalogService::default();
        held.restore(&config, &path).await.unwrap();
        assert!(
            !held
                .snapshot(&config)
                .unwrap()
                .pools
                .iter()
                .any(|pool| pool.pool == "codex"),
            "metadata repair cleared principal quarantine"
        );
    }

    #[test]
    fn native_codex_maximum_intersects_across_sources_without_inventing_output_or_membership() {
        let config = config(&[Provider::OpenAI, Provider::OpenAI]);
        let service = CatalogService::default();
        for (index, maximum) in [(0, 872000), (1, 600000)] {
            publish(
                &service,
                &config,
                index,
                json!({"models":[{"slug":"gpt-6.1-sol",
                "context_window":272000,"max_context_window":maximum,
                "input_modalities":["text","image"]}]}),
            );
        }
        let snapshot = service.snapshot(&config).unwrap();
        assert_eq!(snapshot.models.len(), 1);
        assert_eq!(snapshot.models[0].limits.context, 600_000);
        assert_eq!(snapshot.models[0].limits.output, 128_000);
        assert_eq!(snapshot.models[0].limits.input, Some(600_000));
        assert_eq!(snapshot.models[0].origin, ModelOrigin::Automatic);
        publish(
            &service,
            &config,
            1,
            json!({"models":[{"slug":"gpt-6.1-sol","context_window":4096}]}),
        );
        assert_eq!(
            service.snapshot(&config).unwrap().models[0].limits.context,
            4096
        );
        let unknown = parse_model(
            &Provider::OpenAI,
            &json!({"slug":"unknown-future",
            "context_window":272000,"max_context_window":1000000}),
        )
        .unwrap();
        assert!(
            unknown.resolve("codex").unwrap().is_none(),
            "a maximum is not tools/output metadata"
        );
    }

    #[test]
    fn configured_astra_context_tuple_overrides_native_active_window_without_changing_route() {
        let mut config = config(&[Provider::OpenAI]);
        config.accounts[0].credential = Some(
            serde_json::from_value(json!({
                "type":"oauth", "access_token":"synthetic-codex-access",
                "refresh_token":"synthetic-codex-refresh", "expires_at":u64::MAX,
                "chatgpt_account_id":"synthetic-codex-workspace"
            }))
            .unwrap(),
        );
        let service = CatalogService::default();
        publish(
            &service,
            &config,
            0,
            json!({"models":[{
                "slug":"gpt-6-astra", "context_window":272000,
                "max_context_window":1050000, "input_modalities":["text","image"]
            }]}),
        );
        let automatic = service.snapshot(&config).unwrap();
        let original = automatic
            .models
            .iter()
            .find(|row| row.id == "gpt-6-astra")
            .unwrap();
        assert_eq!(original.origin, ModelOrigin::Automatic);
        // The accepted larger native maximum now wins over the CLI default,
        // still bounded by independently qualified native metadata. The later
        // explicit operator assertion retains its separate precedence.
        assert_eq!(original.limits.context, 872_000);
        assert_eq!(original.limits.input, Some(872_000));

        // Exact operator assertion from the user's existing context override,
        // not a discovery entitlement claim or a change to long-context pricing.
        let requested = ModelLimits {
            context: 1_050_000,
            input: Some(922_000),
            output: 128_000,
        };
        config
            .pools
            .model_catalog
            .models
            .push(super::super::ModelDeclaration {
                provider_id: original.provider_id.clone(),
                id: original.id.clone(),
                name: original.name.clone(),
                enabled: true,
                pool: original.pool.clone(),
                request_model: original.request_model.clone(),
                limits: requested.clone(),
                capabilities: original.capabilities.clone(),
            });
        let snapshot = service.snapshot(&config).unwrap();
        assert_eq!(snapshot.models.len(), 1);
        let configured = &snapshot.models[0];
        assert_eq!(configured.origin, ModelOrigin::Configured);
        assert_eq!(configured.limits, requested);
        assert_eq!(configured.capabilities, original.capabilities);
        assert_eq!(configured.request_model, original.request_model);
        assert_eq!(configured.protocol, original.protocol);
        assert_eq!(configured.auth_pool, original.auth_pool);
        assert_eq!(configured.base_path, original.base_path);
        assert_eq!(configured.port, original.port);
        assert_eq!(configured.enabled, original.enabled);
        assert_ne!(snapshot.revision, automatic.revision);
        let wire = serde_json::to_value(&snapshot).unwrap();
        assert_eq!(
            wire["models"][0]["limits"],
            json!({
                "context":1050000, "input":922000, "output":128000
            })
        );

        // Removing the explicit assertion restores the active native default;
        // it must not have inflated discovery or its maintained metadata.
        config.pools.model_catalog.models.clear();
        assert_eq!(service.snapshot(&config).unwrap(), automatic);
    }

    #[test]
    fn configured_overrides_origin_and_exact_exclusions_apply_last_to_all_aliases() {
        let mut config = config(&[Provider::DeepSeek]);
        let service = CatalogService::default();
        publish(
            &service,
            &config,
            0,
            json!({"data":[future("auto-future")]}),
        );
        let mut override_row = crate::model_catalog::tests::declaration("deepseek");
        override_row.provider_id = "deepseek".into();
        override_row.id = "auto-future".into();
        override_row.request_model = "auto-future".into();
        override_row.name = "Configured override".into();
        let mut alias = override_row.clone();
        alias.id = "custom-alias".into();
        config.pools.model_catalog.models = vec![override_row, alias];
        config
            .pools
            .model_catalog
            .exclude
            .push(super::super::ModelExclusion {
                pool: "deepseek".into(),
                request_model: "auto-future".into(),
            });
        let snapshot = service.snapshot(&config).unwrap();
        assert_eq!(snapshot.models.len(), 2);
        assert!(snapshot
            .models
            .iter()
            .all(|row| !row.enabled && row.origin == ModelOrigin::Configured));
        assert_eq!(snapshot.models[0].name, "Configured override");
        assert_eq!(snapshot.exclusions.len(), 1);
        config.pools.model_catalog.automatic = false;
        config.pools.model_catalog.models.clear();
        let snapshot = service.snapshot(&config).unwrap();
        assert!(snapshot.models.is_empty());
        assert!(
            !snapshot.pools[0].preserve_missing,
            "explicit-only does not preserve old automatic omissions"
        );
    }

    /// VIBE-3561: the recorded account's upstream is the service's own replay
    /// listener, bound to a port the kernel chooses at every start of it. That
    /// address is no part of what the account is, so it is no part of the
    /// source's identity: a recorded home's revision is that of its content.
    #[test]
    fn a_recorded_accounts_revision_does_not_move_with_its_replay_listeners_address() {
        let recorded = |address: &str, key: &str, model: &str| {
            let mut config = config(&[Provider::Anthropic]);
            let account = &mut config.accounts[0];
            account.name = "recorded".into();
            account.plan_type = "recorded".into();
            account.credential = Some(Credential::Apikey {
                key: format!("{}{key}", crate::credential::REPLAY_KEY_PREFIX),
            });
            account.upstream_url = Some(address.into());
            account.model = Some(model.into());
            config
        };
        let claude_scope = |snapshot: &super::super::ModelCatalogSnapshot| {
            snapshot
                .pools
                .iter()
                .find(|pool| pool.pool == "claude")
                .map(|pool| pool.scope.clone())
                .expect("OBSERVED no claude pool in the catalogue; EXPECTED one: the account is a source of it")
        };
        let first =
            super::super::snapshot(&recorded("http://127.0.0.1:41001", "a", "claude-haiku-5-5"))
                .unwrap();
        let again =
            super::super::snapshot(&recorded("http://127.0.0.1:41002", "b", "claude-haiku-5-5"))
                .unwrap();
        assert_eq!(
            claude_scope(&again),
            claude_scope(&first),
            "OBSERVED another scope for the same recorded account behind another replay listener address; EXPECTED the same: the address is chosen at every start of the listener and is not the account's identity"
        );
        assert_eq!(
            super::super::catalog_revision(&again),
            super::super::catalog_revision(&first),
            "OBSERVED another catalogue revision for the same recorded account behind another replay listener address; EXPECTED the same revision for the same content"
        );
        // The content still counts: the model a recording answers as.
        let other_model = super::super::snapshot(&recorded(
            "http://127.0.0.1:41001",
            "a",
            "claude-sonnet-5-5",
        ))
        .unwrap();
        assert_ne!(
            claude_scope(&other_model),
            claude_scope(&first),
            "OBSERVED one scope for two recorded models; EXPECTED two: the model is the recorded account's content"
        );
        // Only the recorded account's replay address is left out: a key
        // account's target is its identity, as before.
        let keyed = |target: &str| {
            let mut config = config(&[Provider::Anthropic]);
            config.accounts[0].upstream_url = Some(target.into());
            config
        };
        assert_ne!(
            claude_scope(&super::super::snapshot(&keyed("http://127.0.0.1:41001")).unwrap()),
            claude_scope(&super::super::snapshot(&keyed("http://127.0.0.1:41002")).unwrap()),
            "OBSERVED one scope for a key account under two targets; EXPECTED two: a key account's target is part of its identity"
        );
    }

    #[test]
    fn source_scope_is_opaque_stable_on_rotation_ports_and_health_not_identity_constraints() {
        let mut config = config(&[Provider::Kimi]);
        let original = super::super::snapshot(&config).unwrap();
        let scope = original.pools[0].scope.clone();
        assert!(hash_shape(&scope));
        config.accounts[0].credential = Some(Credential::KimiApiKey {
            key: "rotated-key".into(),
            device_id: "fixture-device".into(),
        });
        assert_eq!(
            super::super::snapshot(&config).unwrap().pools[0].scope,
            scope
        );
        config.pools.kimi.port += 1;
        assert_eq!(
            super::super::snapshot(&config).unwrap().pools[0].scope,
            scope
        );
        for change in [
            "account",
            "target",
            "device",
            "pin",
            "mapping",
            "team",
            "source_reference",
        ] {
            let mut changed = config.clone();
            match change {
                "account" => changed.accounts[0].name.push('x'),
                "target" => {
                    changed.accounts[0].upstream_url =
                        Some("https://different-fixture.invalid/coding".into())
                }
                "device" => {
                    changed.accounts[0].credential = Some(Credential::KimiApiKey {
                        key: "rotated-key".into(),
                        device_id: "replacement-device".into(),
                    })
                }
                "pin" => changed.accounts[0].model = Some("a-pinned-model".into()),
                "mapping" => {
                    changed
                        .model_mapping
                        .insert("a-new-model".into(), "a-new-model".into());
                }
                "team" => changed.accounts[0].team_id = Some("new-team".into()),
                "source_reference" => changed
                    .pools
                    .model_catalog
                    .remember_source(
                        &changed.accounts[0].name,
                        &json!({"source":"local-store","credential_id":"replacement-reference"}),
                    )
                    .unwrap(),
                _ => unreachable!(),
            }
            assert_ne!(
                super::super::snapshot(&changed).unwrap().pools[0].scope,
                scope,
                "{change}"
            );
        }
        let public = serde_json::to_string(&original).unwrap();
        for private in [
            "private-fixture-source",
            "private-upstream",
            "fixture-device",
            "fixture-key",
            "credential",
            "upstream_url",
        ] {
            assert!(!public.contains(private));
        }
    }

    #[test]
    fn native_codex_discovery_profile_versions_only_its_inventory_scope() {
        let config = config(&[
            Provider::OpenAI,
            Provider::OpenAIApi,
            Provider::Anthropic,
            Provider::Kimi,
            Provider::DeepSeek,
        ]);
        assert_eq!(CODEX_DISCOVERY_CLIENT_VERSION, "0.163.0");
        assert_eq!(CODEX_DISCOVERY_ORIGINATOR, "codex_cli_rs");
        for account in &config.accounts {
            let spec = source_spec(&config, account).unwrap();
            let mappings: BTreeMap<_, _> = if account.provider == Provider::Kimi {
                config.model_mapping.iter().collect()
            } else {
                BTreeMap::new()
            };
            let predecessor_scope = digest(&(&spec.key, &mappings)).unwrap();
            if account.provider == Provider::OpenAI {
                assert_ne!(
                    spec.scope, predecessor_scope,
                    "obsolete-client membership must not bind current discovery"
                );
                let old_profile = digest(&(
                    &spec.key,
                    &mappings,
                    ("codex-model-discovery-client.v1", "0.140.0", "codex_cli_rs"),
                ))
                .unwrap();
                assert_ne!(
                    spec.scope, old_profile,
                    "a changed query version must invalidate native model evidence"
                );
            } else {
                assert_eq!(
                    spec.scope, predecessor_scope,
                    "native query repair must not discard another surface's inventory"
                );
            }
        }
    }

    #[tokio::test]
    async fn native_codex_client_profile_rejects_legacy_filtered_cache_and_keeps_current_empty_durable(
    ) {
        let config = config(&[Provider::OpenAI, Provider::OpenAI, Provider::DeepSeek]);
        let specs: Vec<_> = config
            .accounts
            .iter()
            .map(|account| source_spec(&config, account).unwrap())
            .collect();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        // Normalized production observation reconstructed as a native wire
        // fixture: old-client replies carried only this unqualified auxiliary
        // model, and the previous worker wrote all seven GPTs as removed.
        let auxiliary = parsed(
            &Provider::OpenAI,
            json!({"models":[{
                "slug":"codex-auto-review", "display_name":"Codex Auto Review",
                "context_window":272000, "input_modalities":["text","image"]
            }]}),
        );
        assert!(
            auxiliary[0].resolve("codex").unwrap().is_none(),
            "never invent auxiliary-model output/tools facts"
        );
        let known = metadata::fallback("codex").unwrap();
        assert!(known.iter().any(|row| row.id == "gpt-6-astra"));
        assert!(known.iter().any(|row| row.id == "gpt-6.1-sol"));
        let mut cache = Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: BTreeMap::new(),
        };
        for spec in &specs[..2] {
            cache.sources.insert(
                spec.key.clone(),
                Contribution {
                    scope: digest(&(&spec.key, BTreeMap::<String, String>::new())).unwrap(),
                    complete: true,
                    quarantine: None,
                    models: auxiliary.clone(),
                    removed: known.clone(),
                },
            );
        }
        cache.sources.insert(
            specs[2].key.clone(),
            Contribution {
                scope: specs[2].scope.clone(),
                complete: true,
                quarantine: None,
                models: Vec::new(),
                removed: metadata::fallback("deepseek").unwrap(),
            },
        );
        write_cache(&path, &cache).unwrap();
        let old_bytes = std::fs::read(&path).unwrap();
        let service = CatalogService::default();
        service.restore(&config, &path).await.unwrap();
        let current = service.snapshot(&config).unwrap();
        assert_eq!(
            current
                .models
                .iter()
                .filter(|row| row.pool == "codex" && row.enabled)
                .count(),
            known.len(),
            "client-filtered predecessor removals disabled the current Codex profile"
        );
        assert!(
            !current
                .models
                .iter()
                .any(|row| row.pool == "deepseek" && row.enabled),
            "unrelated complete-empty evidence was lost"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            old_bytes,
            "restore must not rewrite or delete predecessor evidence"
        );

        // Negative detector: emulate the missing version fence in an isolated
        // cache by falsely stamping legacy replies with the current profile.
        let mut unfenced = Cache {
            schema: cache.schema.clone(),
            version: cache.version,
            sources: cache.sources.clone(),
        };
        for spec in &specs[..2] {
            unfenced.sources.get_mut(&spec.key).unwrap().scope = spec.scope.clone();
        }
        let bad_path = directory.path().join("unfenced-cache.json");
        write_cache(&bad_path, &unfenced).unwrap();
        let bad = CatalogService::default();
        bad.restore(&config, &bad_path).await.unwrap();
        assert!(
            !bad.snapshot(&config)
                .unwrap()
                .models
                .iter()
                .any(|row| row.pool == "codex" && row.enabled),
            "negative control failed to reproduce the measured disabled inventory"
        );

        // A compatibility-profile change must never restore a quarantined
        // principal merely because its query-scoped membership is obsolete.
        let mut quarantine = Cache {
            schema: cache.schema.clone(),
            version: cache.version,
            sources: cache.sources.clone(),
        };
        for spec in &specs[..2] {
            quarantine.sources.get_mut(&spec.key).unwrap().quarantine = Some("f".repeat(64));
        }
        let quarantine_path = directory.path().join("quarantined-predecessor.json");
        write_cache(&quarantine_path, &quarantine).unwrap();
        let quarantined = CatalogService::default();
        quarantined
            .restore(&config, &quarantine_path)
            .await
            .unwrap();
        assert!(
            !quarantined
                .snapshot(&config)
                .unwrap()
                .pools
                .iter()
                .any(|pool| pool.pool == "codex"),
            "client profile change cleared negative principal standing"
        );
        for spec in &specs[..2] {
            let state = quarantined.state.read();
            let entry = &state.contributions[&spec.key];
            assert!(entry.quarantine.is_some() && !entry.complete);
            assert_eq!(entry.scope, spec.scope);
        }

        // Same-version successful empty is still authoritative and durable,
        // even with an uninitialized sibling. Never weaken genuine removals.
        let source = source(&config, 0);
        let observed = source.live_credentials.read().await[&source.account.name].clone();
        let generation = service.state.read().generation;
        service
            .commit(
                &config,
                &specs[0],
                InventoryUpdate::Models(Vec::new()),
                generation,
                Some(&path),
                &source,
                &observed,
            )
            .await
            .unwrap();
        let restored = CatalogService::default();
        restored.restore(&config, &path).await.unwrap();
        assert!(
            !restored
                .snapshot(&config)
                .unwrap()
                .models
                .iter()
                .any(|row| row.pool == "codex" && row.enabled),
            "current-profile empty inventory was resurrected on restart"
        );

        // Only an explicit positive current-profile source supersedes those
        // tombstones, using the unchanged parser/commit/persistence path.
        let mut wire: Vec<_> = known.iter().map(|row| json!({"slug":row.id,"context_window":272000,"input_modalities":["text","image"]})).collect();
        wire.push(json!({"slug":"codex-auto-review","context_window":272000,"input_modalities":["text","image"]}));
        let models = parsed(&Provider::OpenAI, json!({"models":wire}));
        service
            .commit(
                &config,
                &specs[0],
                InventoryUpdate::Models(models),
                generation,
                Some(&path),
                &source,
                &observed,
            )
            .await
            .unwrap();
        let restored = CatalogService::default();
        restored.restore(&config, &path).await.unwrap();
        let recovered = restored.snapshot(&config).unwrap();
        assert_eq!(
            recovered
                .models
                .iter()
                .filter(|row| row.pool == "codex" && row.enabled)
                .count(),
            known.len()
        );
        assert!(!recovered
            .models
            .iter()
            .any(|row| row.id == "codex-auto-review"));
        assert!(!recovered
            .models
            .iter()
            .any(|row| row.pool == "deepseek" && row.enabled));
    }

    #[test]
    fn kimi_automatic_aliases_are_filtered_against_every_account_without_identity_mapping() {
        let mut config = config(&[Provider::Kimi, Provider::Kimi]);
        let original_mapping = config.model_mapping.clone();
        let service = CatalogService::default();
        publish(
            &service,
            &config,
            0,
            json!({"data":[future("future-kimi"),{"id":"kimi-for-coding"}]}),
        );
        assert!(!enabled(&service, &config).contains(&"future-kimi".into()));
        assert_eq!(config.model_mapping, original_mapping);
        config
            .model_mapping
            .insert("future-kimi".into(), "future-kimi".into());
        publish(
            &service,
            &config,
            0,
            json!({"data":[future("future-kimi")]}),
        );
        assert!(enabled(&service, &config).contains(&"future-kimi".into()));
        config.accounts[1].credential = None;
        config.accounts[1].model = Some("other-pin".into());
        assert!(
            !enabled(&service, &config).contains(&"future-kimi".into()),
            "an uncredentialed configured sibling still constrains resolver fixed points"
        );
    }

    #[tokio::test]
    async fn real_forwarder_fetches_provider_shaped_native_lists_with_live_auth_and_codex_identity()
    {
        // Reduced, reconstructed first-party list shapes, not live captures.
        for provider in [
            Provider::AnthropicApi,
            Provider::OpenAI,
            Provider::OpenAIApi,
            Provider::Kimi,
            Provider::DeepSeek,
            Provider::Groq,
        ] {
            let surface = match provider {
                Provider::AnthropicApi => "claude",
                Provider::OpenAI => "codex",
                Provider::OpenAIApi => "openai-api",
                Provider::Kimi => "kimi",
                Provider::DeepSeek => "deepseek",
                _ => "groq",
            };
            let known = metadata::fallback(surface).unwrap().remove(0);
            let body = match provider {
                Provider::AnthropicApi => {
                    json!({"data":[{"id":known.id,"display_name":"Anthropic fixture","max_input_tokens":100000,"max_tokens":8000,"capabilities":{"image_input":{"supported":false},"pdf_input":{"supported":false}}}],"has_more":false})
                }
                Provider::OpenAI => {
                    json!({"models":[{"slug":known.id,"display_name":"Codex fixture","context_window":100000,"input_modalities":["text"]}]})
                }
                Provider::Kimi => {
                    json!({"data":[{"id":known.id,"display_name":"Kimi fixture","limit":{"context":100000},"modalities":{"input":["text"],"output":["text"]},"supports_tool_use":false}]})
                }
                Provider::DeepSeek => {
                    json!({"data":[{"id":known.id,"name":"DeepSeek fixture","context_window":100000,"max_output_tokens":8000,"input_modalities":["text"],"output_modalities":["text"]}]})
                }
                _ => json!({"object":"list","data":[{"id":known.id,"object":"model"}]}),
            };
            let fixture = HttpFixture::new(200, body, false, false).await;
            let mut config = config(std::slice::from_ref(&provider));
            config.accounts[0].upstream_url = Some(if provider == Provider::OpenAI {
                format!("{}/backend-api/codex", fixture.url)
            } else if provider == Provider::Kimi {
                format!("{}/coding", fixture.url)
            } else {
                fixture.url.clone()
            });
            if provider == Provider::OpenAI {
                config.accounts[0].credential =
                    Some(Credential::Oauth(crate::oauth::OAuthCredential {
                        access_token: "codex-live-fixture-token".into(),
                        refresh_token: String::new(),
                        expires_at: u64::MAX,
                        email: None,
                        id_token: Some("never-the-bearer".into()),
                        chatgpt_account_id: Some("fixture-workspace".into()),
                        chatgpt_account_is_fedramp: true,
                        kimi_device_id: None,
                    }));
            }
            let source = source(&config, 0);
            if provider == Provider::Kimi {
                source.live_credentials.write().await.insert(
                    source.account.name.clone(),
                    Credential::KimiApiKey {
                        key: "live-successor-fixture-key".into(),
                        device_id: "live-successor-device".into(),
                    }
                    .into(),
                );
            }
            let live = source.live_credentials.read().await[&source.account.name].clone();
            let rows = fetch(&config, &source, &live, &Forwarder::new(10, 10).unwrap())
                .await
                .unwrap()
                .unwrap();
            assert_eq!(rows.len(), 1);
            assert!(rows[0].resolve(surface).unwrap().is_some());
            let requests = fixture.requests.lock().clone();
            assert_eq!(requests.len(), 1);
            let expected_path = match provider {
                Provider::OpenAI => "/backend-api/codex/models?client_version=0.163.0",
                Provider::Kimi => "/coding/v1/models",
                Provider::Groq => "/openai/v1/models",
                _ => "/v1/models",
            };
            assert_eq!(requests[0].0, expected_path);
            assert_eq!(
                requests[0].1["authorization"].to_str().unwrap(),
                format!("Bearer {}", live.bearer_token())
            );
            if provider == Provider::OpenAI {
                assert_eq!(requests[0].1["chatgpt-account-id"], "fixture-workspace");
                assert_eq!(requests[0].1["x-openai-fedramp"], "true");
                let current_profile = |path: &str, headers: &HeaderMap| {
                    path == "/backend-api/codex/models?client_version=0.163.0"
                        && headers
                            .get("user-agent")
                            .is_some_and(|value| value == "codex_cli_rs/0.163.0")
                        && headers
                            .get("originator")
                            .is_some_and(|value| value == "codex_cli_rs")
                };
                assert!(
                    current_profile(&requests[0].0, &requests[0].1),
                    "Codex model discovery used an obsolete or incoherent client profile"
                );
                assert!(!current_profile(
                    "/backend-api/codex/models?client_version=0.140.0",
                    &requests[0].1
                ));
                let mut stale_agent = requests[0].1.clone();
                stale_agent.insert(
                    "user-agent",
                    axum::http::HeaderValue::from_static("codex_cli_rs/0.140.0"),
                );
                assert!(!current_profile(&requests[0].0, &stale_agent));
            }
            if provider == Provider::Kimi {
                assert_eq!(requests[0].1["x-msh-device-id"], "live-successor-device");
            }
            fixture.close().await;
        }
    }

    #[test]
    fn kimi_current_object_and_legacy_flat_shapes_preserve_absence_and_reject_contradictions() {
        let current = parse_model(
            &Provider::Kimi,
            &json!({
                "id":"kimi-for-coding", "limit":{"context":262144},
                "modalities":{"input":["text"],"output":["text"]}, "supports_tool_use":false
            }),
        )
        .unwrap()
        .resolve("kimi")
        .unwrap()
        .unwrap();
        assert_eq!(current.limits.context, 262144);
        assert!(!current.capabilities.tools);
        assert_eq!(current.capabilities.input, [Modality::Text]);
        let legacy = parse_model(
            &Provider::Kimi,
            &json!({
                "id":"kimi-for-coding", "context_length":65536,
                "supports_image_in":false, "supports_video_in":true
            }),
        )
        .unwrap()
        .resolve("kimi")
        .unwrap()
        .unwrap();
        assert_eq!(legacy.limits.context, 65536);
        assert_eq!(legacy.capabilities.input, [Modality::Text, Modality::Video]);
        let unknown = parse_model(
            &Provider::Kimi,
            &json!({
                "id":"never-maintained", "limit":{"context":65536},
                "modalities":{"input":["text"],"output":["text"]}
            }),
        )
        .unwrap();
        assert!(
            unknown.resolve("kimi").unwrap().is_none(),
            "omitted tools/output cannot become defaults"
        );
        for contradiction in [
            json!({"id":"kimi-for-coding","limit":{"context":262144},"context_length":65536}),
            json!({"id":"kimi-for-coding","modalities":{"input":["text"]},"supports_image_in":true}),
            json!({"id":"kimi-for-coding","modalities":["text"]}),
        ] {
            assert!(parse_model(&Provider::Kimi, &contradiction).is_err());
        }
    }

    #[tokio::test]
    async fn real_fetch_pagination_redirect_and_failure_preserve_source_contributions() {
        let fixture_a = HttpFixture::new(
            200,
            json!({"data":[future("a-first")],"has_more":true,"last_id":"a-first"}),
            false,
            false,
        )
        .await;
        fixture_a.replies.lock().push_back((
            200,
            json!({"data":[future("a-second")],"has_more":false}).to_string(),
        ));
        let fixture_b =
            HttpFixture::new(200, json!({"data":[future("b-retained")]}), false, false).await;
        let mut config = config(&[Provider::DeepSeek, Provider::DeepSeek]);
        config.accounts[0].upstream_url = Some(fixture_a.url.clone());
        config.accounts[1].upstream_url = Some(fixture_b.url.clone());
        let work: Vec<_> = (0..2)
            .map(|index| {
                (
                    source_spec(&config, &config.accounts[index]).unwrap(),
                    source(&config, index),
                )
            })
            .collect();
        let service = CatalogService::default();
        let forwarder = Forwarder::new(10, 10).unwrap();
        service
            .refresh(&config, &work, &forwarder, 0)
            .await
            .unwrap();
        assert_eq!(
            enabled(&service, &config),
            ["a-first", "a-second", "b-retained"]
        );
        assert_eq!(fixture_a.requests.lock()[1].0, "/v1/models?after=a-first");
        fixture_a.reply(200, json!({"data":[]}));
        fixture_b.reply(503, json!({"error":"private raw error must not be logged"}));
        service
            .refresh(&config, &work, &forwarder, 0)
            .await
            .unwrap();
        assert_eq!(enabled(&service, &config), ["b-retained"]);
        let retained = service.snapshot(&config).unwrap();
        fixture_b.reply(200, json!({"data":[],"has_more":true}));
        service
            .refresh(&config, &work, &forwarder, 0)
            .await
            .unwrap();
        assert_eq!(service.snapshot(&config).unwrap(), retained);
        fixture_b.reply(302, json!({"data":[]}));
        service
            .refresh(&config, &work, &forwarder, 0)
            .await
            .unwrap();
        assert_eq!(service.snapshot(&config).unwrap(), retained);
        assert_eq!(fixture_b.requests.lock().len(), 4, "no redirect/retry loop");
        let before = fixture_a.requests.lock().len() + fixture_b.requests.lock().len();
        for _ in 0..100 {
            assert_eq!(service.snapshot(&config).unwrap(), retained);
        }
        assert_eq!(
            fixture_a.requests.lock().len() + fixture_b.requests.lock().len(),
            before,
            "snapshots perform zero provider calls"
        );
        fixture_a.close().await;
        fixture_b.close().await;
    }

    #[tokio::test]
    async fn whole_fetch_deadline_and_streamed_body_bound_include_response_body_not_just_headers() {
        let fixture = HttpFixture::new(200, json!({"data":[]}), false, true).await;
        let mut config = config(&[Provider::DeepSeek]);
        config.accounts[0].upstream_url = Some(fixture.url.clone());
        let source = source(&config, 0);
        let live = source.live_credentials.read().await[&source.account.name].clone();
        let result = fetch_with_deadline(
            &config,
            &source,
            &live,
            &Forwarder::new(10, 10).unwrap(),
            Duration::from_millis(50),
        )
        .await;
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("whole-fetch deadline"));
        assert_eq!(
            fixture.requests.lock().len(),
            1,
            "headers must have arrived before body deadline"
        );
        assert!(bounded_body(Body::from(vec![b'x'; MAX_PAGE_BYTES + 1]))
            .await
            .is_err());
        assert!(parse_page(&Provider::DeepSeek, &vec![b' '; MAX_PAGE_BYTES + 1]).is_err());
        fixture.close().await;
    }

    #[tokio::test]
    async fn page_bound_duplicate_page_and_declared_total_refuse_partial_authority() {
        let fixture = HttpFixture::new(200, json!({"data":[]}), false, false).await;
        let mut config = config(&[Provider::DeepSeek]);
        config.accounts[0].upstream_url = Some(fixture.url.clone());
        let service = CatalogService::default();
        publish(&service, &config, 0, json!({"data":[future("last-good")]}));
        let original = service.snapshot(&config).unwrap();
        let work = vec![(
            source_spec(&config, &config.accounts[0]).unwrap(),
            source(&config, 0),
        )];
        let forwarder = Forwarder::new(10, 10).unwrap();
        *fixture.replies.lock() = (0..MAX_PAGES).map(|index| (200,json!({"data":[future(&format!("page-{index}"))],"has_more":true,"last_id":format!("page-{index}")}).to_string())).collect();
        service
            .refresh(&config, &work, &forwarder, 0)
            .await
            .unwrap();
        assert_eq!(fixture.requests.lock().len(), MAX_PAGES);
        assert_eq!(
            service.snapshot(&config).unwrap(),
            original,
            "eight partial pages are not a complete inventory"
        );
        *fixture.replies.lock() = VecDeque::from([
            (
                200,
                json!({"data":[future("duplicate")],"has_more":true,"last_id":"cursor-one"})
                    .to_string(),
            ),
            (
                200,
                json!({"data":[future("duplicate")],"has_more":false}).to_string(),
            ),
        ]);
        service
            .refresh(&config, &work, &forwarder, 0)
            .await
            .unwrap();
        assert_eq!(service.snapshot(&config).unwrap(), original);
        fixture.reply(200, json!({"data":[],"total_count":1}));
        service
            .refresh(&config, &work, &forwarder, 0)
            .await
            .unwrap();
        assert_eq!(
            service.snapshot(&config).unwrap(),
            original,
            "a declared nonzero total cannot become successful empty"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn anthropic_subscription_oauth_and_unimplemented_google_lists_use_fallback_without_network(
    ) {
        let fixture = HttpFixture::new(200, json!({"models":[]}), false, false).await;
        for provider in [Provider::Anthropic, Provider::Gemini] {
            let mut config = config(std::slice::from_ref(&provider));
            config.accounts[0].upstream_url = Some(fixture.url.clone());
            if provider == Provider::Anthropic {
                config.accounts[0].credential =
                    Some(Credential::Oauth(crate::oauth::OAuthCredential {
                        access_token: "fixture-oauth".into(),
                        refresh_token: "fixture-refresh".into(),
                        expires_at: u64::MAX,
                        email: None,
                        id_token: None,
                        chatgpt_account_id: None,
                        chatgpt_account_is_fedramp: false,
                        kimi_device_id: None,
                    }));
            }
            let source = source(&config, 0);
            let observed = source.live_credentials.read().await[&source.account.name].clone();
            assert!(fetch(
                &config,
                &source,
                &observed,
                &Forwarder::new(10, 10).unwrap()
            )
            .await
            .unwrap()
            .is_none());
            let snapshot = CatalogService::default().snapshot(&config).unwrap();
            assert!(snapshot.pools[0].preserve_missing);
            assert_eq!(
                fixture.requests.lock().len(),
                0,
                "unsupported discovery must not make an undocumented request"
            );
        }
        fixture.close().await;
    }

    #[tokio::test]
    async fn broker_same_token_attribution_replacement_fences_an_old_model_response() {
        let fixture =
            HttpFixture::new(200, json!({"data":[future("broker-future")]}), true, false).await;
        let mut config = config(&[Provider::Kimi]);
        config.accounts[0].upstream_url = Some(fixture.url.clone());
        let credential = Credential::Oauth(crate::oauth::OAuthCredential {
            access_token: "same-broker-fixture-token".into(),
            refresh_token: String::new(),
            expires_at: u64::MAX,
            email: None,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: Some("broker-fixture-device".into()),
        });
        config.accounts[0].credential = Some(credential.clone());
        config.accounts[0].team_id = Some("fixture-team".into());
        config.accounts[0].broker_lease = Some(crate::config::BrokerLease {
            base_url: "https://fixture-broker.invalid".into(),
            cache_max_secs: None,
            credential_id: "fixture-reference".into(),
            team_id: Some("fixture-team".into()),
            actor: Some(
                hv_inference::admission::identity::LeaseActorIdentity::human("actor-before".into()),
            ),
        });
        config
            .model_mapping
            .insert("broker-future".into(), "broker-future".into());
        let source = source(&config, 0);
        let name = source.account.name.clone();
        let live = source.live_credentials.clone();
        let attributed = |actor: &str| {
            LiveCredential::from(crate::config::ResolvedBrokerCredential {
                credential: credential.clone(),
                attribution: Some(crate::config::BrokerLeaseAttribution {
                    team_id: "fixture-team".into(),
                    actor: hv_inference::admission::identity::LeaseActorIdentity::human(
                        actor.into(),
                    ),
                }),
            })
        };
        live.write()
            .await
            .insert(name.clone(), attributed("actor-before"));
        let service = CatalogService::default();
        let refresh = tokio::spawn({
            let service = service.clone();
            let config = Arc::new(config);
            async move {
                let spec = source_spec(&config, &source.account).unwrap();
                service
                    .refresh(
                        &config,
                        &[(spec, source)],
                        &Forwarder::new(10, 10).unwrap(),
                        0,
                    )
                    .await
                    .unwrap();
            }
        });
        fixture.requested().await;
        live.write().await.insert(name, attributed("actor-after"));
        fixture.gate.notify_waiters();
        refresh.await.unwrap();
        assert!(
            service.state.read().contributions.is_empty(),
            "same credential bytes cannot preserve predecessor broker authority"
        );
        fixture.close().await;
    }

    #[tokio::test]
    async fn same_account_old_credential_response_and_old_service_generation_cannot_publish() {
        for replace_credentials in [true, false] {
            let fixture = HttpFixture::new(
                200,
                json!({"data":[future("must-not-publish")]}),
                true,
                false,
            )
            .await;
            let mut config = config(&[Provider::DeepSeek]);
            config.accounts[0].upstream_url = Some(fixture.url.clone());
            let service = CatalogService::default();
            let source = source(&config, 0);
            let live = source.live_credentials.clone();
            let name = source.account.name.clone();
            let config = Arc::new(config);
            let refresh = tokio::spawn({
                let service = service.clone();
                let config = config.clone();
                async move {
                    let spec = source_spec(&config, &source.account).unwrap();
                    service
                        .refresh(
                            &config,
                            &[(spec, source)],
                            &Forwarder::new(10, 10).unwrap(),
                            0,
                        )
                        .await
                        .unwrap();
                }
            });
            fixture.requested().await;
            if replace_credentials {
                live.write().await.insert(
                    name,
                    Credential::Apikey {
                        key: "same-account-successor".into(),
                    }
                    .into(),
                );
            } else {
                service.state.write().generation += 1;
            }
            fixture.gate.notify_waiters();
            refresh.await.unwrap();
            assert!(!enabled(&service, &config).contains(&"must-not-publish".into()));
            assert!(service.state.read().contributions.is_empty());
            fixture.close().await;
        }
    }

    #[tokio::test]
    async fn worker_cancellation_owns_inflight_body_and_does_not_start_on_cancelled_boot() {
        let fixture = HttpFixture::new(200, json!({"data":[]}), false, true).await;
        let mut config = config(&[Provider::DeepSeek]);
        config.accounts[0].upstream_url = Some(fixture.url.clone());
        let discovery_source = source(&config, 0);
        let service = CatalogService::default();
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let cancel = CancellationToken::new();
        let worker = tokio::spawn({
            let service = service.clone();
            let config = Arc::new(config.clone());
            let cancel = cancel.clone();
            let path = path.clone();
            async move {
                service
                    .run(config, vec![discovery_source], path, cancel)
                    .await;
            }
        });
        fixture.requested().await;
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        assert!(
            !path.exists(),
            "cancelled partial bodies cannot persist successful empty"
        );
        assert!(service.state.read().contributions.is_empty());
        let source = source(&config, 0);
        service
            .run(Arc::new(config), vec![source], path, cancel)
            .await;
        assert_eq!(fixture.requests.lock().len(), 1);
        fixture.close().await;
    }

    #[test]
    fn combined_source_and_cache_bounds_refuse_instead_of_truncating_authority() {
        let mut config = config(&[Provider::DeepSeek]);
        let service = CatalogService::default();
        let spec = source_spec(&config, &config.accounts[0]).unwrap();
        let accepted = (0..super::super::MAX_MODELS)
            .map(|index| {
                parse_model(&Provider::DeepSeek, &future(&format!("future-{index}"))).unwrap()
            })
            .collect();
        service.publish(&config, &spec, accepted, 0).unwrap();
        let last_good = service.snapshot(&config).unwrap();
        assert_eq!(
            last_good.models.len(),
            super::super::MAX_MODELS,
            "combined automatic inventory is not the 256-declaration limit"
        );
        let rows = (0..=super::super::MAX_MODELS)
            .map(|index| {
                parse_model(&Provider::DeepSeek, &future(&format!("future-{index}"))).unwrap()
            })
            .collect();
        assert!(service.publish(&config, &spec, rows, 0).is_err());
        assert_eq!(
            service.snapshot(&config).unwrap(),
            last_good,
            "oversized update must not partially replace last-good"
        );
        for index in 1..=MAX_SOURCES {
            let mut account = config.accounts[0].clone();
            account.name = format!("extra-{index}");
            config.accounts.push(account);
        }
        assert!(
            super::super::validate_for_config(&config).is_ok(),
            "catalog overflow must not acquire daemon startup authority"
        );
        assert!(super::super::snapshot(&config).is_err());
        config.accounts.pop();
        assert_eq!(source_specs(&config).unwrap().len(), MAX_SOURCES);
        let mut contribution = Contribution {
            scope: spec.scope.clone(),
            complete: true,
            quarantine: None,
            models: Vec::new(),
            removed: Vec::new(),
        };
        contribution.models = (0..=MAX_CACHE_RECORDS)
            .map(|index| InventoryModel {
                id: format!("cached-{index}"),
                ..Default::default()
            })
            .collect();
        let cache = Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: BTreeMap::from([(spec.key, contribution)]),
        };
        assert!(cache.validate().is_err());
    }

    #[test]
    fn automatic_catalog_source_bound_is_not_a_daemon_startup_account_cap() {
        let directory = tempfile::tempdir().unwrap();
        let env_path = directory.path().join("synthetic.env");
        let config_path = directory.path().join("config.toml");
        let mut text = format!(
            "schema_version = 5\n[server]\ntelemetry = false\n[classifier]\nenabled = false\n[secrets]\nenv_file = {}\n",
            serde_json::to_string(env_path.to_str().unwrap()).unwrap()
        );
        let mut env = String::new();
        for index in 0..=MAX_SOURCES {
            text.push_str(&format!(
                "\n[[accounts]]\nname = \"catalog-bound-{index}\"\nprovider = \"groq\"\ncredential_source = \"env-file\"\ncredential_id = \"catalog-reference-{index}\"\napi_key_env = \"CATALOG_FIXTURE_KEY_{index}\"\n"
            ));
            env.push_str(&format!(
                "CATALOG_FIXTURE_KEY_{index}=synthetic-private-key-{index}\n"
            ));
        }
        std::fs::write(&env_path, env).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&env_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        for automatic in [true, false] {
            let table = if automatic {
                ""
            } else {
                "\n[model_catalog]\nautomatic = false\n"
            };
            std::fs::write(&config_path, format!("{text}{table}")).unwrap();
            let config = crate::config::load_config(Some(&config_path))
                .expect("the optional catalog's source bound must not prevent a valid daemon configuration from loading");
            assert_eq!(config.accounts.len(), MAX_SOURCES + 1);
            assert!(config
                .accounts
                .iter()
                .all(|account| super::super::ordinary_source(&config, account)));
            assert_eq!(config.pools.model_catalog.automatic, automatic);
            super::super::validate_for_config(&config).unwrap();
            if automatic {
                assert!(source_specs(&config).is_err());
                assert!(
                    CatalogService::default().snapshot(&config).is_err(),
                    "the catalog must refuse, not truncate, an oversized source set"
                );
            } else {
                assert!(source_specs(&config).unwrap().is_empty());
                assert!(CatalogService::default()
                    .snapshot(&config)
                    .unwrap()
                    .models
                    .is_empty());
            }
        }
    }

    #[tokio::test]
    async fn explicit_only_catalog_ignores_automatic_source_limits_cache_and_standing() {
        let mut config = config(&[Provider::Groq]);
        for index in 1..=MAX_SOURCES {
            let mut account = config.accounts[0].clone();
            account.name = format!("extra-{index}");
            config.accounts.push(account);
        }
        config.pools.model_catalog.automatic = false;
        let metadata = metadata::fallback("groq").unwrap().remove(0);
        config
            .pools
            .model_catalog
            .models
            .push(crate::model_catalog::ModelDeclaration {
                provider_id: "custom".into(),
                id: "configured".into(),
                name: "Configured".into(),
                enabled: true,
                pool: "groq".into(),
                request_model: metadata.id,
                limits: metadata.limits,
                capabilities: metadata.capabilities,
            });
        let service = CatalogService::default();
        let spec = source_spec(&config, &config.accounts[0]).unwrap();
        service.state.write().contributions.insert(
            spec.key,
            Contribution {
                scope: spec.scope,
                complete: false,
                quarantine: Some("b".repeat(64)),
                models: Vec::new(),
                removed: Vec::new(),
            },
        );
        let snapshot = service.snapshot(&config)
            .expect("explicit-only advertisement must not enumerate automatic sources or borrow their quarantine");
        assert_eq!(snapshot.models.len(), 1);
        assert!(snapshot.models[0].enabled);
        assert_eq!(snapshot.models[0].origin, ModelOrigin::Configured);
        assert_eq!(snapshot.pools.len(), 1);
        assert!(!snapshot.pools[0].preserve_missing);

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let untouched = b"not a compatible cache; explicit-only mode must not read or rewrite it";
        std::fs::write(&path, untouched).unwrap();
        let generation = service.state.read().generation;
        service
            .restore(&config, &path)
            .await
            .expect("explicit-only restore must not inspect the automatic cache");
        let sources = (0..config.accounts.len())
            .map(|index| source(&config, index))
            .collect();
        tokio::time::timeout(
            Duration::from_secs(2),
            service.run_inner(
                Arc::new(config.clone()),
                sources,
                path.clone(),
                CancellationToken::new(),
            ),
        )
        .await
        .expect("disabled discovery must return, not start a refresh loop")
        .expect("disabled discovery must skip automatic source bounds and identity validation");
        assert_eq!(std::fs::read(path).unwrap(), untouched);
        assert_eq!(service.state.read().generation, generation);
        assert_eq!(service.snapshot(&config).unwrap(), snapshot);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn cache_persists_complete_empty_source_union_and_reprojects_current_listener_policy() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let mut config = config(&[Provider::DeepSeek, Provider::DeepSeek]);
        let service = CatalogService::default();
        publish(&service, &config, 0, json!({"data":[]}));
        publish(
            &service,
            &config,
            1,
            json!({"data":[future("survives-restart")]}),
        );
        let cache = Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: service.state.read().contributions.clone(),
        };
        write_cache(&path, &cache).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        for private in [
            "private-fixture-source",
            "private-upstream",
            "private-upstream-key",
            "http",
            "port",
            "expires",
            "access_token",
            "account",
        ] {
            assert!(!text.contains(private), "cache leaked {private}");
        }
        let restored = CatalogService::default();
        restored.restore(&config, &path).await.unwrap();
        assert_eq!(
            restored.snapshot(&config).unwrap(),
            service.snapshot(&config).unwrap()
        );
        config.pools.deepseek.port += 1;
        let rebased = restored.snapshot(&config).unwrap();
        assert_eq!(enabled(&restored, &config), ["survives-restart"]);
        assert_eq!(rebased.models[0].port, config.pools.deepseek.port);
        config.accounts.remove(1);
        assert!(
            restored.snapshot(&config).unwrap().models.is_empty(),
            "retained complete empty must not reinitialize fallback"
        );
        let empty_restart = CatalogService::default();
        empty_restart.restore(&config, &path).await.unwrap();
        assert!(empty_restart.snapshot(&config).unwrap().models.is_empty());
        config.accounts[0].name = "replacement-source".into();
        assert!(
            !restored.snapshot(&config).unwrap().models.is_empty(),
            "replacement identity initializes its own fallback, not predecessor empty"
        );
    }

    #[cfg(unix)]
    #[test]
    fn cache_private_atomic_regular_file_and_symlink_sabotage() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let empty = Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: BTreeMap::new(),
        };
        write_cache(&path, &empty).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut old_descriptor = std::fs::File::open(&path).unwrap();
        let old = std::fs::read(&path).unwrap();
        let config = config(&[Provider::DeepSeek]);
        let spec = source_spec(&config, &config.accounts[0]).unwrap();
        let next = Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: BTreeMap::from([(
                spec.key,
                Contribution {
                    scope: spec.scope,
                    complete: true,
                    quarantine: None,
                    models: Vec::new(),
                    removed: Vec::new(),
                },
            )]),
        };
        write_cache(&path, &next).unwrap();
        let mut old_bytes = Vec::new();
        std::io::Read::read_to_end(&mut old_descriptor, &mut old_bytes).unwrap();
        assert_eq!(
            old_bytes, old,
            "atomic replacement must not mutate an open predecessor inode"
        );
        assert_eq!(
            read_cache(&path)
                .unwrap()
                .expect("existing cache")
                .sources
                .len(),
            1
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_cache(&path).is_err());
        assert!(write_cache(&path, &empty).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .unwrap()
            .set_len(MAX_CACHE_BYTES as u64 + 1)
            .unwrap();
        assert!(read_cache(&path).is_err());
        write_cache(&path, &empty).unwrap();
        let target = directory.path().join("untouched-target");
        std::fs::write(&target, b"untouched").unwrap();
        std::fs::remove_file(&path).unwrap();
        symlink(&target, &path).unwrap();
        assert!(read_cache(&path).is_err());
        assert!(write_cache(&path, &empty).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        std::fs::remove_file(&path).unwrap();
        std::fs::hard_link(&target, &path).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(read_cache(&path).is_err());
        assert!(write_cache(&path, &empty).is_err());
        std::fs::remove_file(&path).unwrap();
        // DEF-2077 contract: an ANCESTOR symlink is the operator's injected
        // data path (macOS `/var`, a symlinked home), resolved once by
        // canonicalization. Writes through it land on the real directory and
        // never replace the link; only the cache file itself is never followed
        // (asserted above for both read and write).
        let parent_link = directory.path().join("linked-parent");
        symlink(directory.path(), &parent_link).unwrap();
        let nested = directory.path().join("nested");
        std::fs::create_dir(&nested).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
        write_cache(&nested.join("cache"), &empty).unwrap();
        write_cache(&parent_link.join("nested/cache"), &next).unwrap();
        assert_eq!(
            read_cache(&nested.join("cache"))
                .unwrap()
                .expect("existing cache")
                .sources
                .len(),
            1,
            "a write through an ancestor symlink must replace the canonical file"
        );
        assert_eq!(
            read_cache(&parent_link.join("nested/cache"))
                .unwrap()
                .expect("existing cache")
                .sources
                .len(),
            1
        );
        assert!(std::fs::symlink_metadata(&parent_link)
            .unwrap()
            .file_type()
            .is_symlink());
        std::fs::remove_file(nested.join("cache")).unwrap();
        symlink(&target, nested.join("cache")).unwrap();
        assert!(
            read_cache(&parent_link.join("nested/cache")).is_err(),
            "a final-file symlink stays refused even behind a canonicalized ancestor"
        );
        assert!(write_cache(&parent_link.join("nested/cache"), &empty).is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"untouched");
        assert!(
            read_cache(&nested).is_err(),
            "a directory is not a regular cache file"
        );
        assert_eq!(
            std::fs::read_dir(directory.path())
                .unwrap()
                .filter_map(|entry| entry.ok())
                .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
                .count(),
            0,
            "failed writes leave no temporary files"
        );
    }

    #[cfg(unix)]
    fn empty_cache() -> Cache {
        Cache {
            schema: CACHE_SCHEMA.into(),
            version: 1,
            sources: BTreeMap::new(),
        }
    }

    #[cfg(unix)]
    fn private_dir(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// DEF-2077 detector: the pre-fix walker opened every ancestor with
    /// O_NOFOLLOW, so a symlinked ancestor (macOS `/var` -> `/private/var`, a
    /// symlinked home) made restore and every commit fail permanently.
    #[cfg(unix)]
    #[test]
    fn cache_symlinked_ancestor_is_canonicalized_once_and_still_owner_only() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let real = root.path().join("private").join("var");
        private_dir(&real.join("data"), 0o700);
        let alias = root.path().join("var");
        symlink(&real, &alias).unwrap();
        let path = alias.join("data").join("model-catalog-v1.json");
        write_cache(&path, &empty_cache()).unwrap();
        read_cache(&path).unwrap().expect("existing cache");
        let canonical = real.join("data").join("model-catalog-v1.json");
        let metadata = std::fs::symlink_metadata(&canonical).unwrap();
        assert!(metadata.file_type().is_file());
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        // A symlinked FINAL data directory is the same injected-path case.
        let data_alias = root.path().join("data-alias");
        symlink(real.join("data"), &data_alias).unwrap();
        read_cache(&data_alias.join("model-catalog-v1.json"))
            .unwrap()
            .expect("existing cache");
        write_cache(&data_alias.join("model-catalog-v1.json"), &empty_cache()).unwrap();
        assert!(std::fs::symlink_metadata(&data_alias)
            .unwrap()
            .file_type()
            .is_symlink());
        // Canonicalization does not extend to the cache file itself.
        let decoy = root.path().join("decoy.json");
        std::fs::write(&decoy, b"decoy").unwrap();
        std::fs::set_permissions(&decoy, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::remove_file(&canonical).unwrap();
        symlink(&decoy, &canonical).unwrap();
        assert!(read_cache(&path).is_err());
        assert!(write_cache(&path, &empty_cache()).is_err());
        assert_eq!(std::fs::read(&decoy).unwrap(), b"decoy");
    }

    /// DEF-2077 detector: a umask-002 group-writable data directory used to be
    /// refused (`mode & 0o022`). Only the final directory is qualified, and only
    /// world write (or foreign ownership) refuses; the file remains 0600.
    #[cfg(unix)]
    #[test]
    fn cache_group_writable_final_directory_is_accepted_world_writable_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let group = root.path().join("group");
        private_dir(&group, 0o770);
        let path = group.join("model-catalog-v1.json");
        write_cache(&path, &empty_cache()).unwrap();
        read_cache(&path).unwrap().expect("existing cache");
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600,
            "accepting a group-writable directory must not widen the file mode"
        );
        // A world-writable ANCESTOR with a private final directory is not the
        // qualified directory (every tempdir under /tmp already has one).
        let shared = root.path().join("shared");
        private_dir(&shared, 0o777);
        private_dir(&shared.join("owned"), 0o700);
        let nested = shared.join("owned").join("model-catalog-v1.json");
        write_cache(&nested, &empty_cache()).unwrap();
        read_cache(&nested).unwrap().expect("existing cache");
        for mode in [0o777, 0o1777, 0o702] {
            let world = root.path().join(format!("world-{mode:o}"));
            private_dir(&world, mode);
            let path = world.join("model-catalog-v1.json");
            let error = write_cache(&path, &empty_cache()).unwrap_err();
            assert!(
                format!("{error:#}").contains("not privately controlled"),
                "world-writable {mode:o} must refuse by the directory check: {error:#}"
            );
            assert!(
                std::fs::read_dir(&world).unwrap().next().is_none(),
                "a refused directory receives no temporary or cache file"
            );
            // Seed a valid file out of band: reading must refuse as well.
            std::fs::write(&path, serde_json::to_vec(&empty_cache()).unwrap()).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            let error = match read_cache(&path) {
                Err(error) => error,
                Ok(_) => panic!("reading under a refused directory must fail"),
            };
            assert!(format!("{error:#}").contains("not privately controlled"));
        }
    }

    /// DEF-2077 detector: ownership of the final directory still binds. As
    /// non-root this uses `/` (root-owned and not writable here, so only the
    /// ownership check can produce the asserted refusal); as root it chowns a
    /// private tempdir to `nobody` (root bypasses permission checks, so the
    /// ownership check is again the only barrier). Root in a user namespace
    /// where `nobody` is unmapped cannot chown (EINVAL/EPERM); it then falls
    /// back to `/` only when `/` is foreign-owned, and otherwise reports a
    /// visible no-op instead of a false red. Whenever a foreign-owned
    /// directory exists, the refusal asserts below run unweakened.
    #[cfg(unix)]
    #[test]
    fn cache_final_directory_not_owned_by_effective_uid_is_refused() {
        use std::os::unix::fs::MetadataExt;
        let euid = unsafe { libc::geteuid() };
        let root = tempfile::tempdir().unwrap();
        let foreign = if euid == 0 {
            let foreign = root.path().join("foreign");
            private_dir(&foreign, 0o755);
            match std::os::unix::fs::chown(&foreign, Some(65_534), Some(65_534)) {
                Ok(()) => foreign,
                Err(error) if matches!(error.raw_os_error(), Some(libc::EINVAL | libc::EPERM)) => {
                    let slash = std::path::PathBuf::from("/");
                    if std::fs::metadata(&slash).unwrap().uid() != euid {
                        slash
                    } else {
                        eprintln!(
                            "DEF-2077 ownership detector NOT RUN: root cannot chown to an \
                             unmapped uid here ({error}) and `/` is owned by the effective uid"
                        );
                        return;
                    }
                }
                Err(error) => panic!("chown of the foreign fixture failed: {error}"),
            }
        } else {
            std::path::PathBuf::from("/")
        };
        assert_ne!(std::fs::metadata(&foreign).unwrap().uid(), euid);
        let path = foreign.join("model-catalog-def-2077-probe.json");
        let error = write_cache(&path, &empty_cache()).unwrap_err();
        assert!(
            format!("{error:#}").contains("not privately controlled"),
            "foreign-owned directory must refuse by ownership: {error:#}"
        );
        assert!(!path.exists());
        let error = match read_cache(&path) {
            Err(error) => error,
            Ok(_) => panic!("reading under a refused directory must fail"),
        };
        assert!(format!("{error:#}").contains("not privately controlled"));
    }

    /// DEF-2078 detector: `GET /v1/model-catalog` used to re-plan listeners,
    /// revalidate declarations, serialize and SHA-256 on every control poll.
    /// The cached projection is reused until a commit, a restore or a
    /// configuration replacement, and is always equal to a fresh projection.
    /// Unix-only because the restore leg writes the private sidecar.
    #[cfg(unix)]
    #[tokio::test]
    async fn control_poll_projection_is_cached_until_commit_restore_or_config_replacement() {
        use std::sync::atomic::Ordering;
        let config = Arc::new(config(&[Provider::DeepSeek]));
        let service = CatalogService::default();
        let projections = || service.projections.load(Ordering::SeqCst);

        let first = service.cached_snapshot(&config).unwrap();
        assert_eq!(projections(), 1);
        assert!(first
            .snapshot()
            .models
            .iter()
            .any(|model| model.pool == "deepseek" && model.enabled));
        assert_eq!(first.snapshot(), &service.snapshot(&config).unwrap());
        assert_eq!(first.body(), serde_json::to_vec(first.snapshot()).unwrap());
        for _ in 0..16 {
            let again = service.cached_snapshot(&config).unwrap();
            assert!(
                Arc::ptr_eq(&first, &again),
                "an unchanged inventory and config must serve the cached projection"
            );
        }
        assert_eq!(projections(), 1, "unchanged polls must not reproject");

        // Production commit path: accepted complete-empty inventory.
        let spec = source_spec(&config, &config.accounts[0]).unwrap();
        let source = source(&config, 0);
        let observed = source.live_credentials.read().await[&source.account.name].clone();
        let generation = service.state.read().generation;
        service
            .commit(
                &config,
                &spec,
                InventoryUpdate::Models(Vec::new()),
                generation,
                None,
                &source,
                &observed,
            )
            .await
            .unwrap();
        let committed = service.cached_snapshot(&config).unwrap();
        assert_eq!(projections(), 2, "a commit must invalidate");
        assert_ne!(committed.snapshot().revision, first.snapshot().revision);
        assert_eq!(committed.snapshot(), &service.snapshot(&config).unwrap());
        let again = service.cached_snapshot(&config).unwrap();
        assert!(Arc::ptr_eq(&committed, &again));
        assert_eq!(projections(), 2);

        // Restore of an empty sidecar returns the pool to bundled fallback.
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        write_cache(
            &path,
            &Cache {
                schema: CACHE_SCHEMA.into(),
                version: 1,
                sources: BTreeMap::new(),
            },
        )
        .unwrap();
        service.restore(&config, &path).await.unwrap();
        let restored = service.cached_snapshot(&config).unwrap();
        assert_eq!(projections(), 3, "a restore must invalidate");
        assert_eq!(restored.snapshot(), first.snapshot());

        // Configuration replacement: a new Arc is a new key even when equal,
        // and a changed configuration is reflected immediately.
        let equal = Arc::new((*config).clone());
        let reloaded = service.cached_snapshot(&equal).unwrap();
        assert_eq!(projections(), 4, "a replaced config must reproject");
        assert_eq!(reloaded.snapshot(), restored.snapshot());
        let mut excluded = (*config).clone();
        excluded
            .pools
            .model_catalog
            .exclude
            .push(crate::model_catalog::ModelExclusion {
                pool: "deepseek".into(),
                request_model: "deepseek-flash".into(),
            });
        let excluded = Arc::new(excluded);
        let changed = service.cached_snapshot(&excluded).unwrap();
        assert_eq!(projections(), 5);
        assert_eq!(changed.snapshot(), &service.snapshot(&excluded).unwrap());
        assert!(changed
            .snapshot()
            .models
            .iter()
            .any(|row| row.request_model == "deepseek-flash" && !row.enabled));

        // Refusals are never cached.
        let mut broken = (*config).clone();
        broken.pools.deepseek.port = 0;
        let broken = Arc::new(broken);
        assert!(service.cached_snapshot(&broken).is_err());
        assert!(service.cached_snapshot(&broken).is_err());
        assert_eq!(projections(), 7);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fresh_recovery_absent_catalog_cache_needs_no_warning() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let config = config(&[Provider::DeepSeek]);
        let service = CatalogService::default();
        let before = service.snapshot(&config).unwrap();
        let result = service.restore(&config, &path).await;
        assert!(
            result.is_ok(),
            "OBSERVED {result:?}; EXPECTED a missing cache to need no warning"
        );
        assert_eq!(
            service.snapshot(&config).unwrap(),
            before,
            "OBSERVED a changed snapshot; EXPECTED the same fallback after a cache miss"
        );
        assert!(
            !path.exists(),
            "OBSERVED a created cache; EXPECTED restore to leave the file absent"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn fresh_recovery_unreadable_catalog_cache_still_needs_the_warning() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        // A directory cannot be read as a cache, even by a privileged test worker.
        std::fs::create_dir(&path).unwrap();
        let config = config(&[Provider::DeepSeek]);
        let service = CatalogService::default();
        let before = service.snapshot(&config).unwrap();
        let result = service.restore(&config, &path).await;
        assert!(
            result.is_err(),
            "OBSERVED {result:?}; EXPECTED a refused cache to trigger the fallback warning"
        );
        assert_eq!(
            service.snapshot(&config).unwrap(),
            before,
            "OBSERVED a changed snapshot; EXPECTED the same fallback after refusal"
        );
    }

    #[tokio::test]
    async fn cache_missing_corrupt_incompatible_and_wrong_scope_are_non_authority() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let config = config(&[Provider::DeepSeek]);
        let service = CatalogService::default();
        let initial = service.snapshot(&config).unwrap();
        #[cfg(unix)]
        service
            .restore(&config, &path)
            .await
            .expect("a missing cache uses static fallback");
        #[cfg(not(unix))]
        assert!(service.restore(&config, &path).await.is_err());
        assert_eq!(service.snapshot(&config).unwrap(), initial);
        std::fs::write(&path, b"malformed").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert!(service.restore(&config, &path).await.is_err());
        assert_eq!(service.snapshot(&config).unwrap(), initial);
        #[cfg(unix)]
        {
            let spec = source_spec(&config, &config.accounts[0]).unwrap();
            let mut cache = Cache {
                schema: CACHE_SCHEMA.into(),
                version: 1,
                sources: BTreeMap::from([(
                    spec.key,
                    Contribution {
                        scope: "a".repeat(64),
                        complete: true,
                        quarantine: None,
                        models: Vec::new(),
                        removed: Vec::new(),
                    },
                )]),
            };
            write_cache(&path, &cache).unwrap();
            service.restore(&config, &path).await.unwrap();
            assert_eq!(
                service.snapshot(&config).unwrap(),
                initial,
                "wrong source scope must not suppress fallback"
            );
            cache.version = 999;
            assert!(cache.validate().is_err());
        }
    }

    /// NEW-HAIKU detector: on the `claude` surface an automatic id without
    /// an exact strict price row is an exclusion, not an unresolvable
    /// omission. Without the price gate the complete-metadata unknown id
    /// would be advertised and the bare unknown id would raise
    /// `preserve_missing`; with it both are dropped and the flag stays false.
    #[test]
    fn unpriced_claude_ids_are_excluded_without_raising_preserve_missing() {
        let config = config(&[Provider::AnthropicApi]);
        let service = CatalogService::default();
        let priced = metadata::fallback("claude").unwrap().remove(0).id;
        let bare = "claude-unpriced-fixture-9-9";
        let complete = "claude-unpriced-complete-fixture-9-9";
        // A real bundled complete-metadata Claude id with no price row (Haiku
        // 5.5 filled this role until its sourced row landed, BEY-6298).
        let dated = "claude-opus-4-5-20251101";
        for id in [bare, complete, dated] {
            assert!(
                crate::pricing::strict_api_price_rates_at(id, false).is_none(),
                "{id} must be unpriced for this detector to bind"
            );
        }
        assert!(crate::pricing::strict_api_price_rates_at(&priced, false).is_some());
        assert!(metadata::exact("claude", bare).unwrap().is_none());
        publish(
            &service,
            &config,
            0,
            json!({"data":[
                {"id":priced,"display_name":"Priced"},
                {"id":bare,"display_name":"Bare"},
                {"id":dated,"display_name":"Opus 4.5"},
                future(complete),
            ],"has_more":false}),
        );
        let snapshot = service.snapshot(&config).unwrap();
        for id in [bare, complete, dated] {
            assert!(
                !snapshot.models.iter().any(|row| row.id == id),
                "unpriced {id} must not be an automatic claude row"
            );
        }
        assert_eq!(enabled(&service, &config), [priced]);
        assert_eq!(snapshot.pools.len(), 1);
        assert!(
            !snapshot.pools[0].preserve_missing,
            "an unpriced claude id is an exclusion, not an unresolvable omission"
        );
    }

    #[test]
    fn classifier_only_and_reserved_plus_classifier_are_not_ordinary_model_backing() {
        let mut config = config(&[Provider::AnthropicApi]);
        config.server.classifier_account = Some(config.accounts[0].name.clone());
        let metadata = metadata::fallback("claude").unwrap().remove(0);
        config
            .pools
            .model_catalog
            .models
            .push(crate::model_catalog::ModelDeclaration {
                provider_id: "custom".into(),
                id: "configured".into(),
                name: "Configured".into(),
                enabled: true,
                pool: "claude".into(),
                request_model: metadata.id,
                limits: metadata.limits,
                capabilities: metadata.capabilities,
            });
        for reserved in [false, true] {
            config.pools.reserved_capacity.enabled = reserved;
            let snapshot = CatalogService::default().snapshot(&config).unwrap();
            assert!(
                snapshot.pools.is_empty(),
                "classifier standing cannot create an ordinary pool descriptor"
            );
            assert_eq!(snapshot.models.len(), 1);
            assert!(
                !snapshot.models[0].enabled,
                "an explicit row cannot borrow classifier/Reserved credentials"
            );
            assert!(source_specs(&config).unwrap().is_empty());
        }
        let mut normal = config.accounts[0].clone();
        normal.name = "ordinary".into();
        config.accounts.push(normal);
        assert!(CatalogService::default()
            .snapshot(&config)
            .unwrap()
            .models
            .iter()
            .any(|row| row.enabled));
    }

    #[test]
    fn real_legacy_loader_provider_and_control_views_share_effective_source_keys() {
        let text = r#"
[server]
telemetry = false
upstream_url = "https://not-the-effective-provider.invalid"
[[accounts]]
name = "legacy"
provider = "groq"
credential_source = "none"
"#;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("config.toml");
        std::fs::write(&path, text).unwrap();
        let mut config = crate::config::load_config(Some(&path)).unwrap();
        let account = config
            .accounts
            .iter_mut()
            .find(|account| account.provider == Provider::Groq)
            .unwrap();
        account.credential = Some(Credential::Apikey {
            key: "private-fixture-key".into(),
        });
        assert!(account.upstream_url.is_none());
        let builder = crate::cli::ServeConfigBuilder::new(config.clone());
        let provider = builder.provider_config(Provider::Groq, config.accounts.clone());
        let control = builder.control_config();
        let root_spec = source_spec(&config, &config.accounts[0]).unwrap();
        for view in [&provider, &control] {
            let observed = source_spec(view, &config.accounts[0]).unwrap();
            assert_eq!(observed.key, root_spec.key);
            assert_eq!(observed.scope, root_spec.scope);
        }
        assert_eq!(
            upstream(&config.accounts[0]),
            Provider::Groq.default_upstream_url()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn accepted_empty_is_durable_before_publication_even_when_a_sibling_body_stalls_then_shutdown_cancels(
    ) {
        let a = HttpFixture::new(200, json!({"data":[]}), false, false).await;
        let b = HttpFixture::new(200, json!({"data":[]}), false, true).await;
        let mut config = config(&[Provider::DeepSeek, Provider::DeepSeek]);
        config.accounts[0].upstream_url = Some(a.url.clone());
        config.accounts[1].upstream_url = Some(b.url.clone());
        let service = CatalogService::default();
        publish(
            &service,
            &config,
            0,
            json!({"data":[future("a-predecessor")]}),
        );
        publish(
            &service,
            &config,
            1,
            json!({"data":[future("b-last-good")]}),
        );
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("model-catalog-v1.json");
        let initial = service.state.read().clone();
        persist_inventory(&path, &initial).await.unwrap();
        let cancel = CancellationToken::new();
        let worker = tokio::spawn({
            let service = service.clone();
            let config = Arc::new(config.clone());
            let cancel = cancel.clone();
            let path = path.clone();
            async move {
                let sources = vec![source(&config, 0), source(&config, 1)];
                service.run(config, sources, path, cancel).await;
            }
        });
        b.requested().await;
        tokio::time::timeout(Duration::from_secs(5), async {
            while enabled(&service, &config) != ["b-last-good"] {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("A must publish without waiting for B's body");
        cancel.cancel();
        tokio::time::timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap();
        let restored = CatalogService::default();
        restored.restore(&config, &path).await.unwrap();
        assert_eq!(
            enabled(&restored, &config),
            ["b-last-good"],
            "published empty A must not resurrect its predecessor on restart"
        );
        a.close().await;
        b.close().await;
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn prefetch_live_authority_replacement_is_quarantined_and_cannot_inherit_startup_inventory(
    ) {
        for status in [200, 503] {
            let fixture =
                HttpFixture::new(status, json!({"data":[future("successor")] }), false, false)
                    .await;
            let mut config = config(&[Provider::Kimi]);
            config.accounts[0].upstream_url = Some(fixture.url.clone());
            config.accounts[0].team_id = Some("fixture-team".into());
            config.accounts[0].broker_lease = Some(crate::config::BrokerLease {
                base_url: "https://fixture-broker.invalid".into(),
                cache_max_secs: None,
                credential_id: "lease-reference".into(),
                team_id: Some("fixture-team".into()),
                actor: Some(
                    hv_inference::admission::identity::LeaseActorIdentity::human(
                        "actor-before".into(),
                    ),
                ),
            });
            config
                .model_mapping
                .insert("predecessor".into(), "predecessor".into());
            let service = CatalogService::default();
            publish(
                &service,
                &config,
                0,
                json!({"data":[future("predecessor")]}),
            );
            assert_eq!(
                enabled(&service, &config),
                ["predecessor"],
                "the detector requires a real predecessor contribution"
            );
            let source = source(&config, 0);
            source.live_credentials.write().await.insert(
                source.account.name.clone(),
                LiveCredential::from(crate::config::ResolvedBrokerCredential {
                    credential: source.account.credential.clone().unwrap(),
                    attribution: Some(crate::config::BrokerLeaseAttribution {
                        team_id: "fixture-team".into(),
                        actor: hv_inference::admission::identity::LeaseActorIdentity::human(
                            "actor-after".into(),
                        ),
                    }),
                }),
            );
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("model-catalog-v1.json");
            let cancel = CancellationToken::new();
            let worker = tokio::spawn({
                let service = service.clone();
                let config = Arc::new(config.clone());
                let path = path.clone();
                let cancel = cancel.clone();
                async move {
                    service.run(config, vec![source], path, cancel).await;
                }
            });
            tokio::time::timeout(Duration::from_secs(5), async {
                while !service.snapshot(&config).unwrap().pools.is_empty() {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .unwrap();
            cancel.cancel();
            worker.await.unwrap();
            assert!(enabled(&service, &config).is_empty());
            assert_eq!(
                fixture.requests.lock().len(),
                0,
                "a changed nonsecret lease identity is not the configured discovery source"
            );
            let restored = CatalogService::default();
            restored.restore(&config, &path).await.unwrap();
            assert!(
                restored.snapshot(&config).unwrap().pools.is_empty(),
                "restart cannot borrow quarantined predecessor standing"
            );
            let cache = std::fs::read_to_string(&path).unwrap();
            assert!(!cache.contains("actor-before") && !cache.contains("actor-after"));
            fixture.close().await;
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn quarantined_source_stays_custody_only_with_a_healthy_sibling_and_retries_failed_persistence(
    ) {
        use std::os::unix::fs::PermissionsExt;
        for (refuse_writes, rotate_during_write) in [(false, false), (true, false), (true, true)] {
            let fixture =
                HttpFixture::new(200, json!({"data":[future("only-b")]}), false, false).await;
            let mut config = config(&[Provider::Kimi, Provider::Kimi]);
            config.pools.model_catalog.refresh_interval_secs = 1;
            for account in &mut config.accounts {
                account.upstream_url = Some(fixture.url.clone());
            }
            for id in ["only-a", "only-b"] {
                config.model_mapping.insert(id.into(), id.into());
            }
            config.accounts[0].team_id = Some("fixture-team".into());
            config.accounts[0].broker_lease = Some(crate::config::BrokerLease {
                base_url: "https://fixture-broker.invalid".into(),
                cache_max_secs: None,
                credential_id: "fixture-reference".into(),
                team_id: Some("fixture-team".into()),
                actor: Some(
                    hv_inference::admission::identity::LeaseActorIdentity::human("before".into()),
                ),
            });
            let service = CatalogService::default();
            publish(&service, &config, 0, json!({"data":[future("only-a")]}));
            publish(&service, &config, 1, json!({"data":[future("only-b")]}));
            assert_eq!(enabled(&service, &config), ["only-a", "only-b"]);
            let a = source(&config, 0);
            let b = source(&config, 1);
            let rotating_live = a.live_credentials.clone();
            let rotating_name = a.account.name.clone();
            let entered = Arc::new(tokio::sync::Notify::new());
            let release = Arc::new(tokio::sync::Notify::new());
            if rotate_during_write {
                *service.persistence_probe.lock() = Some(PersistenceProbe {
                    entered: entered.clone(),
                    release: release.clone(),
                });
            }
            a.live_credentials.write().await.insert(
                a.account.name.clone(),
                LiveCredential::from(crate::config::ResolvedBrokerCredential {
                    credential: a.account.credential.clone().unwrap(),
                    attribution: Some(crate::config::BrokerLeaseAttribution {
                        team_id: "fixture-team".into(),
                        actor: hv_inference::admission::identity::LeaseActorIdentity::human(
                            "after".into(),
                        ),
                    }),
                }),
            );
            let directory = tempfile::tempdir().unwrap();
            let path = directory.path().join("model-catalog-v1.json");
            let initial = service.state.read().clone();
            persist_inventory(&path, &initial).await.unwrap();
            if refuse_writes {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let cancel = CancellationToken::new();
            let worker = tokio::spawn({
                let service = service.clone();
                let config = Arc::new(config.clone());
                let path = path.clone();
                let cancel = cancel.clone();
                async move {
                    service.run(config, vec![a, b], path, cancel).await;
                }
            });
            if rotate_during_write {
                tokio::time::timeout(Duration::from_secs(2), entered.notified())
                    .await
                    .expect("negative writer barrier was not reached");
                rotating_live.write().await.insert(
                    rotating_name,
                    LiveCredential::from(crate::config::ResolvedBrokerCredential {
                        credential: Credential::KimiApiKey {
                            key: "same-principal-refreshed-bearer".into(),
                            device_id: "fixture-device".into(),
                        },
                        attribution: Some(crate::config::BrokerLeaseAttribution {
                            team_id: "fixture-team".into(),
                            actor: hv_inference::admission::identity::LeaseActorIdentity::human(
                                "after".into(),
                            ),
                        }),
                    }),
                );
                release.notify_one();
            }
            tokio::time::timeout(Duration::from_secs(5), async {
                while enabled(&service, &config) != ["only-b"] {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            })
            .await
            .expect("healthy sibling must not reactivate A's custody metadata");
            assert_eq!(
                service.snapshot(&config).unwrap().pools.len(),
                1,
                "healthy B remains backed"
            );
            assert!(
                !worker.is_finished(),
                "cache write failure must not terminate future bounded refreshes"
            );
            if refuse_writes {
                assert!(
                    service.state.read().persistence_dirty,
                    "negative quarantine must publish despite write refusal"
                );
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
                tokio::time::timeout(Duration::from_secs(5), async {
                    while service.state.read().persistence_dirty {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("normal refresh must retry quarantine persistence after recovery");
            }
            cancel.cancel();
            worker.await.unwrap();
            let restored = CatalogService::default();
            restored.restore(&config, &path).await.unwrap();
            assert_eq!(
                enabled(&restored, &config),
                ["only-b"],
                "restoring a backed pool cannot reactivate its quarantined sibling"
            );
            assert!(!service.state.read().persistence_dirty);
            fixture.close().await;
        }
    }
}
