use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use super::catalog::{PackageSelection, ToolCatalog};

pub const REGISTRY_SCHEMA: &str = "throttle.tools.registry";
pub const WORKSPACE_SCHEMA: &str = "throttle.tools.workspace";
pub const STATE_SCHEMA: &str = "throttle.tools.trust";
pub const REGISTRY_VERSION: u32 = 1;
pub const DEFAULT_LISTEN: &str = "127.0.0.1:18083";
pub const MAX_REGISTRY_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_WORKSPACE_BYTES: u64 = 1024 * 1024;
pub const MAX_STATE_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_SERVERS: usize = 256;
pub const MAX_WORKSPACES: usize = 1_024;
pub const MAX_NAME_BYTES: usize = 64;
pub const MAX_COMPLETE_WIRE_NAME_BYTES: usize = 128;

static STATE_PROCESS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RegistryPaths {
    pub operator: PathBuf,
    pub state: PathBuf,
    pub overlays: PathBuf,
}

impl RegistryPaths {
    /// Derive from a config path alone, resolving STATE against the DEPLOYED
    /// production data directory.
    ///
    /// This is the classic daemon's constructor and the one every `src/cli.rs`
    /// verb keeps using: those verbs exist only under the production identity,
    /// and their bytes must not move. It reads
    /// [`throttle_base::product::production_paths`] ambiently, which is why a
    /// composition that is NOT production must use
    /// [`RegistryPaths::from_runtime_paths`] instead (DEF-729).
    pub fn from_config_path(config_path: &Path) -> Self {
        let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        let data_dir = throttle_base::product::production_paths().data_dir();
        Self {
            operator: config_dir.join("tool-registry.toml"),
            state: data_dir.join("tool-registry-state.json"),
            overlays: config_dir.join("tool-overlays"),
        }
    }

    /// Derive every path from the BOOT'S OWN identity — the DEF-729 repair.
    ///
    /// `from_config_path` above resolves the state file against
    /// `production_paths()` however it was called, so the release candidate
    /// booting through the shared `edge_runtime::serve` seam wrote its
    /// workspace bindings, trust records and operator grants into the
    /// production daemon's `tool-registry-state.json`. Taking the composition's
    /// [`RuntimePaths`](throttle_base::product::RuntimePaths) instead keeps
    /// each product's registry state inside its own data root, with no ambient
    /// read anywhere in the derivation.
    ///
    /// Only `edge_runtime::serve` switches to this constructor. Handed the
    /// production identity it is byte-identical to `from_config_path` — pinned
    /// by `registry_paths_production_identity_byte_identical` — so the deployed
    /// daemon reads and writes exactly the files it always did.
    pub fn from_runtime_paths(
        paths: &throttle_base::product::RuntimePaths,
        config_path: &Path,
    ) -> Self {
        let config_dir = config_path.parent().unwrap_or_else(|| Path::new("."));
        Self {
            operator: config_dir.join("tool-registry.toml"),
            state: paths.data_dir().join("tool-registry-state.json"),
            overlays: config_dir.join("tool-overlays"),
        }
    }

    pub fn with_operator(mut self, operator: PathBuf) -> Self {
        self.operator = operator;
        self
    }

    pub fn overlay_for(&self, workspace_key: &str) -> PathBuf {
        self.overlays.join(format!("{workspace_key}.toml"))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq, Ord, PartialOrd)]
#[serde(rename_all = "lowercase")]
pub enum EffectClass {
    Read,
    #[default]
    Write,
    Exec,
}

impl EffectClass {
    pub fn tighten(self, evidence: EffectClass) -> Self {
        self.max(evidence)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Transport {
    Stdio,
    Http,
    Builtin,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Isolation {
    #[default]
    Shared,
    PerSession,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum DisclosureMode {
    #[default]
    Auto,
    Full,
    Meta,
    Hybrid,
}

fn default_gateway_enabled() -> bool {
    false
}

fn default_listener() -> String {
    DEFAULT_LISTEN.to_owned()
}

fn default_disclosure_threshold() -> usize {
    25
}

fn default_global_child_cap() -> usize {
    32
}

fn default_max_request_bytes() -> usize {
    2 * 1024 * 1024
}

fn default_max_output_bytes() -> usize {
    8 * 1024 * 1024
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct GatewayConfig {
    #[serde(default = "default_gateway_enabled")]
    pub enabled: bool,
    #[serde(default = "default_listener")]
    pub listen: String,
    #[serde(default)]
    pub disclosure: DisclosureMode,
    #[serde(default = "default_disclosure_threshold")]
    pub disclosure_threshold_tools: usize,
    #[serde(default = "default_global_child_cap")]
    pub global_child_cap: usize,
    #[serde(default = "default_max_request_bytes")]
    pub max_request_bytes: usize,
    #[serde(default = "default_max_output_bytes")]
    pub max_output_bytes: usize,
    /// Broker Ed25519 verification key for request-scoped team tool grants.
    /// Absence keeps every team namespace fail-closed.
    #[serde(default)]
    pub team_grant_public_key: Option<String>,
    #[serde(default)]
    pub team_grant_revoked_grants: BTreeSet<String>,
    #[serde(default)]
    pub team_grant_revoked_machines: BTreeSet<String>,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            enabled: default_gateway_enabled(),
            listen: default_listener(),
            disclosure: DisclosureMode::default(),
            disclosure_threshold_tools: default_disclosure_threshold(),
            global_child_cap: default_global_child_cap(),
            max_request_bytes: default_max_request_bytes(),
            max_output_bytes: default_max_output_bytes(),
            team_grant_public_key: None,
            team_grant_revoked_grants: BTreeSet::new(),
            team_grant_revoked_machines: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DefinitionVisibility {
    #[serde(default)]
    pub global: bool,
    #[serde(default)]
    pub workspaces: BTreeSet<String>,
}

fn default_authorities() -> BTreeSet<String> {
    BTreeSet::from(["default".to_owned()])
}

fn default_server_enabled() -> bool {
    true
}

fn default_concurrency() -> usize {
    4
}

fn default_call_timeout_ms() -> u64 {
    120_000
}

fn default_spawn_timeout_ms() -> u64 {
    10_000
}

fn default_idle_reap_ms() -> u64 {
    900_000
}

fn default_protocols() -> Vec<String> {
    vec![
        "2026-07-28".to_owned(),
        "2025-11-25".to_owned(),
        "2025-06-18".to_owned(),
        "2024-11-05".to_owned(),
    ]
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum CredentialRef {
    Environment(String),
    Keychain(String),
    EncryptedLocal(String),
    Oauth(String),
    Broker(String),
}

impl CredentialRef {
    pub fn parse(raw: &str) -> Result<Self> {
        let (kind, value) = raw
            .split_once(':')
            .with_context(|| "credential references use <kind>:<identifier>")?;
        if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
            bail!("credential reference identifier is empty, oversized, or contains control bytes");
        }
        Ok(match kind {
            "env" => Self::Environment(value.to_owned()),
            "keychain" => Self::Keychain(value.to_owned()),
            "encrypted-local" => Self::EncryptedLocal(value.to_owned()),
            "oauth" => Self::Oauth(value.to_owned()),
            "broker" => Self::Broker(value.to_owned()),
            _ => bail!("unsupported credential reference kind '{kind}'"),
        })
    }

    pub fn is_broker(&self) -> bool {
        matches!(self, Self::Broker(_))
    }
}

impl Serialize for CredentialRef {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let value = match self {
            Self::Environment(v) => format!("env:{v}"),
            Self::Keychain(v) => format!("keychain:{v}"),
            Self::EncryptedLocal(v) => format!("encrypted-local:{v}"),
            Self::Oauth(v) => format!("oauth:{v}"),
            Self::Broker(v) => format!("broker:{v}"),
        };
        serializer.serialize_str(&value)
    }
}

impl<'de> Deserialize<'de> for CredentialRef {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolPolicy {
    pub name: String,
    pub effect: EffectClass,
    pub schema_sha256: String,
    #[serde(default)]
    pub annotation_sha256: Option<String>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub always_advertise: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ServerDefinition {
    pub id: String,
    #[serde(default)]
    pub alias: Option<String>,
    pub transport: Transport,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub cwd: Option<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub secret_env: BTreeMap<String, CredentialRef>,
    #[serde(default)]
    pub secret_headers: BTreeMap<String, CredentialRef>,
    #[serde(default)]
    pub oauth: Option<CredentialRef>,
    #[serde(default)]
    pub visibility: DefinitionVisibility,
    #[serde(default = "default_authorities")]
    pub authorities: BTreeSet<String>,
    #[serde(default)]
    pub default_effect: EffectClass,
    #[serde(default)]
    pub allow_exec: bool,
    #[serde(default = "default_server_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub always_advertise: bool,
    #[serde(default)]
    pub allowed_tools: BTreeSet<String>,
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    #[serde(default = "default_call_timeout_ms")]
    pub call_timeout_ms: u64,
    #[serde(default = "default_spawn_timeout_ms")]
    pub spawn_timeout_ms: u64,
    #[serde(default = "default_idle_reap_ms")]
    pub idle_reap_ms: u64,
    #[serde(default)]
    pub isolation: Isolation,
    #[serde(default = "default_protocols")]
    pub protocol_versions: Vec<String>,
    #[serde(default, rename = "tool_policy")]
    pub tool_policies: Vec<ToolPolicy>,
    /// Package catalog source for this definition. Direct definitions leave
    /// this absent; package selections are materialized before validation.
    #[serde(skip)]
    pub catalog_package: Option<String>,
    /// Package-owned descriptors used to invalidate callable state when a
    /// downstream changes schema or description after review.
    #[serde(skip)]
    pub reviewed_tools: Vec<super::catalog::CatalogTool>,
}

impl ServerDefinition {
    pub fn wire_alias(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.id)
    }

    pub fn definition_digest(&self) -> Result<String> {
        digest_json(self)
    }

    pub fn visible_to_workspace(&self, workspace: Option<&str>) -> bool {
        match workspace {
            None => self.visibility.global,
            Some(alias) => self.visibility.global || self.visibility.workspaces.contains(alias),
        }
    }

    pub fn has_only_broker_credentials(&self) -> bool {
        self.secret_env.values().all(CredentialRef::is_broker)
            && self.secret_headers.values().all(CredentialRef::is_broker)
            && self.oauth.as_ref().is_none_or(CredentialRef::is_broker)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CompatibilityView {
    pub attachment: String,
    #[serde(default)]
    pub workspace: Option<String>,
    #[serde(default)]
    pub server_aliases: BTreeMap<String, String>,
    /// One predecessor attachment may have exposed one downstream server's
    /// tools without a server prefix. This is migration-only and can name at
    /// most one current server alias.
    #[serde(default)]
    pub flatten_server: Option<String>,
    #[serde(default)]
    pub deprecated: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct OperatorRegistry {
    pub schema: String,
    pub version: u32,
    #[serde(default)]
    pub gateway: GatewayConfig,
    #[serde(default, rename = "server")]
    pub servers: Vec<ServerDefinition>,
    /// Repositories/configuration select package-owned launch recipes by ID.
    /// They cannot inline or override the package recipe.
    #[serde(default, rename = "package")]
    pub packages: Vec<PackageSelection>,
    #[serde(default, rename = "compatibility")]
    pub compatibility_views: Vec<CompatibilityView>,
}

impl OperatorRegistry {
    pub fn empty() -> Self {
        Self {
            schema: REGISTRY_SCHEMA.to_owned(),
            version: REGISTRY_VERSION,
            gateway: GatewayConfig::default(),
            servers: Vec::new(),
            packages: Vec::new(),
            compatibility_views: Vec::new(),
        }
    }

    pub fn load(path: &Path) -> Result<Option<Self>> {
        let Some(bytes) = read_bounded_regular(path, MAX_REGISTRY_BYTES)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).context("tool registry is not UTF-8")?;
        let mut registry: Self = toml::from_str(text)
            .with_context(|| format!("invalid tool registry {}", path.display()))?;
        registry.materialize_packages()?;
        registry.validate()?;
        Ok(Some(registry))
    }

    /// The default operator registry `throttle tools init` generates: the
    /// gateway enabled on the loopback default listener with no servers — the
    /// minimal safe configuration that turns on the workspace-native tool
    /// families (governance, capacity, and the `credential:lease` family). The
    /// schema, version, and listener are single-sourced from this module so the
    /// generated file always round-trips through [`OperatorRegistry::load`].
    pub fn default_operator_toml() -> String {
        Self::default_operator_toml_with_listen(DEFAULT_LISTEN)
    }

    /// The same generated document with an explicit loopback listener.
    ///
    /// The listen is a parameter because the generated registry is now written
    /// by TWO products. `throttle tools init` keeps emitting [`DEFAULT_LISTEN`]
    /// through the wrapper above; `throttle-rc tools init` passes its own
    /// identity's `default_ports.tool_gateway`. Reusing the production writer
    /// there would generate an RC registry on the PRODUCTION gateway port,
    /// which `edge_runtime::gateway_listen_admitted` then refuses at boot —
    /// a silently disabled gateway rather than a working one.
    pub fn default_operator_toml_with_listen(listen: &str) -> String {
        format!(
            "# Throttle managed MCP tool registry — generated by `tools init`.\n\
             # Enabling the gateway turns on the workspace-native tool families\n\
             # (governance, capacity, credential:lease). Bind a workspace with\n\
             # `tools workspace bind <root>`, then grant the credential\n\
             # lease authority with `tools grant <workspace> credential:lease`.\n\
             schema = \"{REGISTRY_SCHEMA}\"\n\
             version = {REGISTRY_VERSION}\n\
             \n\
             [gateway]\n\
             enabled = true\n\
             listen = \"{listen}\"\n"
        )
    }

    /// Write the default operator registry to `path`, overwriting any existing
    /// file, and return the parsed result. The caller owns the clobber/force
    /// policy; keeping the sole file write here means the `throttle tools init`
    /// verb holds no raw config-adjacent filesystem sink of its own.
    ///
    /// The production-listen wrapper: identical bytes to before the listen
    /// became a parameter, which is what keeps
    /// `write_default_generates_a_loadable_gateway_enabled_registry` unchanged.
    pub fn write_default(path: &Path) -> Result<Self> {
        Self::write_default_with_listen(path, DEFAULT_LISTEN)
    }

    /// [`OperatorRegistry::write_default`] with an explicit listener — the
    /// writer `throttle-rc tools init` calls with the RC gateway port.
    pub fn write_default_with_listen(path: &Path, listen: &str) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).with_context(|| {
                format!("creating tool registry directory {}", parent.display())
            })?;
        }
        std::fs::write(path, Self::default_operator_toml_with_listen(listen))
            .with_context(|| format!("writing tool registry {}", path.display()))?;
        Self::load(path)?.context("generated tool registry did not load")
    }

    fn materialize_packages(&mut self) -> Result<()> {
        if self.packages.is_empty() {
            return Ok(());
        }
        let catalog = ToolCatalog::embedded()?;
        self.servers.extend(catalog.materialize(&self.packages)?);
        Ok(())
    }

    pub fn validate(&self) -> Result<()> {
        validate_schema(&self.schema, self.version, REGISTRY_SCHEMA)?;
        validate_gateway(&self.gateway)?;
        if self.servers.len() > MAX_SERVERS {
            bail!("tool registry contains more than {MAX_SERVERS} server definitions");
        }
        let mut ids = BTreeSet::new();
        let mut team_authorities = BTreeSet::new();
        let mut visible_aliases: BTreeMap<Option<String>, BTreeSet<String>> = BTreeMap::new();
        for server in &self.servers {
            validate_server(server)?;
            team_authorities.extend(
                server
                    .authorities
                    .iter()
                    .filter(|authority| authority.as_str() != "default")
                    .cloned(),
            );
            if !ids.insert(server.id.clone()) {
                bail!("duplicate tool server definition id '{}'", server.id);
            }
            let mut scopes = server
                .visibility
                .workspaces
                .iter()
                .cloned()
                .map(Some)
                .collect::<Vec<_>>();
            if server.visibility.global {
                scopes.push(None);
            }
            for scope in scopes {
                let aliases = visible_aliases.entry(scope.clone()).or_default();
                if !aliases.insert(server.wire_alias().to_owned()) {
                    let label = scope.as_deref().unwrap_or("global");
                    bail!(
                        "duplicate tool server alias '{}' in visibility scope '{label}'",
                        server.wire_alias()
                    );
                }
            }
        }
        validate_team_key_collisions_with(team_authorities.iter(), stable_team_key)?;
        let mut attachments = BTreeSet::new();
        for view in &self.compatibility_views {
            validate_name(&view.attachment, "compatibility attachment")?;
            if view.attachment == "throttle" {
                bail!("compatibility attachment cannot own the permanent 'throttle' root");
            }
            if !attachments.insert(view.attachment.clone()) {
                bail!("duplicate compatibility attachment '{}'", view.attachment);
            }
            for (from, to) in &view.server_aliases {
                validate_name(from, "compatibility current alias")?;
                validate_name(to, "compatibility predecessor alias")?;
                if from == to {
                    bail!("compatibility alias '{from}' does not change the wire name");
                }
            }
            if let Some(server) = &view.flatten_server {
                validate_name(server, "compatibility flattened server alias")?;
                if view.server_aliases.contains_key(server) {
                    bail!("compatibility server '{server}' cannot be both flattened and remapped");
                }
            }
        }
        Ok(())
    }

    pub fn by_id(&self, id: &str) -> Option<&ServerDefinition> {
        self.servers.iter().find(|server| server.id == id)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceSelection {
    pub definition: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default = "default_server_enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub allowed_tools: BTreeSet<String>,
    #[serde(default)]
    pub effect_ceiling: Option<EffectClass>,
    #[serde(default)]
    pub always_advertise: Option<bool>,
}

impl WorkspaceSelection {
    pub fn wire_alias<'a>(&'a self, definition: &'a ServerDefinition) -> &'a str {
        self.alias
            .as_deref()
            .unwrap_or_else(|| definition.wire_alias())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceRequest {
    pub schema: String,
    pub version: u32,
    #[serde(default, rename = "server")]
    pub servers: Vec<WorkspaceSelection>,
}

impl WorkspaceRequest {
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let Some(bytes) = read_bounded_regular(path, MAX_WORKSPACE_BYTES)? else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).context("workspace tool request is not UTF-8")?;
        let request: Self = toml::from_str(text)
            .with_context(|| format!("invalid workspace tool request {}", path.display()))?;
        request.validate()?;
        Ok(Some(request))
    }

    pub fn validate(&self) -> Result<()> {
        validate_schema(&self.schema, self.version, WORKSPACE_SCHEMA)?;
        if self.servers.len() > MAX_SERVERS {
            bail!("workspace requests more than {MAX_SERVERS} tool servers");
        }
        let mut definitions = BTreeSet::new();
        let mut aliases = BTreeSet::new();
        for selection in &self.servers {
            validate_name(&selection.definition, "workspace definition id")?;
            if !definitions.insert(selection.definition.clone()) {
                bail!("duplicate workspace definition '{}'", selection.definition);
            }
            if let Some(alias) = &selection.alias {
                validate_name(alias, "workspace server alias")?;
                if !aliases.insert(alias.clone()) {
                    bail!("duplicate workspace server alias '{alias}'");
                }
            }
            for tool in &selection.allowed_tools {
                validate_tool_name(tool)?;
            }
            if selection.effect_ceiling == Some(EffectClass::Exec) {
                bail!("workspace entries cannot request exec effect authority");
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct TrustedEntry {
    pub digest: String,
    pub trusted_at_ms: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceBinding {
    pub alias: String,
    pub canonical_root: PathBuf,
    pub workspace_key: String,
    #[serde(default)]
    pub device: Option<u64>,
    #[serde(default)]
    pub inode: Option<u64>,
    #[serde(default)]
    pub trusted: BTreeMap<String, TrustedEntry>,
}

impl WorkspaceBinding {
    pub fn from_root(root: &Path, alias: Option<&str>) -> Result<Self> {
        let canonical_root = root
            .canonicalize()
            .with_context(|| format!("cannot canonicalize workspace {}", root.display()))?;
        if !canonical_root.is_dir() {
            bail!(
                "workspace root {} is not a directory",
                canonical_root.display()
            );
        }
        let workspace_key = hex::encode(Sha256::digest(path_bytes(&canonical_root).as_ref()));
        let generated = generated_alias(&workspace_key);
        let alias = alias.unwrap_or(&generated).to_owned();
        validate_name(&alias, "workspace alias")?;
        let (device, inode) = workspace_file_identity(&canonical_root)?;
        Ok(Self {
            alias,
            canonical_root,
            workspace_key,
            device,
            inode,
            trusted: BTreeMap::new(),
        })
    }

    pub fn still_matches(&self) -> Result<bool> {
        let canonical = self.canonical_root.canonicalize().with_context(|| {
            format!("cannot inspect workspace {}", self.canonical_root.display())
        })?;
        if canonical != self.canonical_root {
            return Ok(false);
        }
        let (device, inode) = workspace_file_identity(&canonical)?;
        Ok(device == self.device && inode == self.inode)
    }

    pub fn request_path(&self) -> PathBuf {
        self.canonical_root.join(".throttle").join("tools.toml")
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct RegistryState {
    pub schema: String,
    pub version: u32,
    #[serde(default)]
    pub workspaces: Vec<WorkspaceBinding>,
    #[serde(default)]
    pub disabled_definitions: BTreeSet<String>,
    /// Per-workspace native operations that are safe to expose to agents. A
    /// grant is local operator state; a repository request cannot add one.
    #[serde(default)]
    pub workspace_grants: BTreeMap<String, BTreeSet<String>>,
}

impl Default for RegistryState {
    fn default() -> Self {
        Self {
            schema: STATE_SCHEMA.to_owned(),
            version: REGISTRY_VERSION,
            workspaces: Vec::new(),
            disabled_definitions: BTreeSet::new(),
            workspace_grants: BTreeMap::new(),
        }
    }
}

impl RegistryState {
    pub fn validate(&self) -> Result<()> {
        validate_schema(&self.schema, self.version, STATE_SCHEMA)?;
        if self.workspaces.len() > MAX_WORKSPACES {
            bail!("tool registry state contains more than {MAX_WORKSPACES} workspaces");
        }
        let mut aliases = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for workspace in &self.workspaces {
            validate_name(&workspace.alias, "workspace alias")?;
            validate_digest(&workspace.workspace_key, "workspace key")?;
            if !workspace.canonical_root.is_absolute() {
                bail!("workspace '{}' root is not absolute", workspace.alias);
            }
            if !aliases.insert(workspace.alias.clone()) {
                bail!("duplicate workspace alias '{}'", workspace.alias);
            }
            if !keys.insert(workspace.workspace_key.clone()) {
                bail!("duplicate workspace key '{}'", workspace.workspace_key);
            }
            for (definition, receipt) in &workspace.trusted {
                validate_name(definition, "trusted definition id")?;
                validate_digest(&receipt.digest, "trust digest")?;
            }
        }
        for id in &self.disabled_definitions {
            validate_name(id, "disabled definition id")?;
        }
        for (workspace, operations) in &self.workspace_grants {
            validate_name(workspace, "grant workspace alias")?;
            if !aliases.contains(workspace) {
                bail!("grant refers to unknown workspace alias '{workspace}'");
            }
            for operation in operations {
                if operation.is_empty()
                    || operation.len() > 96
                    || !operation.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b':' | b'_')
                    })
                {
                    bail!("workspace grant operation '{operation}' is invalid");
                }
            }
        }
        Ok(())
    }

    pub fn workspace(&self, alias: &str) -> Option<&WorkspaceBinding> {
        self.workspaces
            .iter()
            .find(|workspace| workspace.alias == alias)
    }

    pub fn workspace_mut(&mut self, alias: &str) -> Option<&mut WorkspaceBinding> {
        self.workspaces
            .iter_mut()
            .find(|workspace| workspace.alias == alias)
    }
}

#[derive(Clone, Debug)]
pub struct RegistryStateStore {
    path: PathBuf,
}

impl RegistryStateStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn load(&self) -> Result<RegistryState> {
        load_state(&self.path)
    }

    pub fn mutate<T>(&self, mutation: impl FnOnce(&mut RegistryState) -> Result<T>) -> Result<T> {
        let _process = STATE_PROCESS_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _file = StateFileLock::acquire(&self.path)?;
        let mut state = load_state(&self.path)?;
        let value = mutation(&mut state)?;
        state.validate()?;
        write_private_json(&self.path, &state)?;
        Ok(value)
    }

    pub fn bind_workspace(&self, root: &Path, alias: Option<&str>) -> Result<WorkspaceBinding> {
        let binding = WorkspaceBinding::from_root(root, alias)?;
        self.mutate(|state| {
            if let Some(existing) = state
                .workspaces
                .iter()
                .find(|existing| existing.alias == binding.alias)
            {
                if existing.workspace_key == binding.workspace_key
                    && existing.device == binding.device
                    && existing.inode == binding.inode
                {
                    return Ok(existing.clone());
                }
                bail!("workspace alias '{}' is already bound", binding.alias);
            }
            if state
                .workspaces
                .iter()
                .any(|existing| existing.workspace_key == binding.workspace_key)
            {
                bail!(
                    "workspace {} is already bound",
                    binding.canonical_root.display()
                );
            }
            state.workspaces.push(binding.clone());
            state.workspaces.sort_by(|a, b| a.alias.cmp(&b.alias));
            Ok(binding.clone())
        })
    }

    pub fn rebind_workspace(&self, alias: &str, root: &Path) -> Result<WorkspaceBinding> {
        let replacement = WorkspaceBinding::from_root(root, Some(alias))?;
        self.mutate(|state| {
            if state.workspaces.iter().any(|existing| {
                existing.alias != alias && existing.workspace_key == replacement.workspace_key
            }) {
                bail!("replacement workspace is already bound to another alias");
            }
            let existing = state
                .workspace_mut(alias)
                .with_context(|| format!("unknown workspace alias '{alias}'"))?;
            *existing = replacement.clone();
            Ok(replacement.clone())
        })
    }

    pub fn set_definition_enabled(&self, definition: &str, enabled: bool) -> Result<()> {
        validate_name(definition, "definition id")?;
        self.mutate(|state| {
            if enabled {
                state.disabled_definitions.remove(definition);
            } else {
                state.disabled_definitions.insert(definition.to_owned());
            }
            Ok(())
        })
    }

    pub fn set_workspace_grant(
        &self,
        workspace: &str,
        operation: &str,
        granted: bool,
    ) -> Result<()> {
        self.mutate(|state| {
            if state.workspace(workspace).is_none() {
                bail!("unknown workspace alias '{workspace}'");
            }
            let operations = state
                .workspace_grants
                .entry(workspace.to_owned())
                .or_default();
            if granted {
                operations.insert(operation.to_owned());
            } else {
                operations.remove(operation);
                if operations.is_empty() {
                    state.workspace_grants.remove(workspace);
                }
            }
            Ok(())
        })
    }

    pub fn trust_workspace_entries(
        &self,
        registry: &OperatorRegistry,
        alias: &str,
        only_definition: Option<&str>,
        now_ms: u64,
    ) -> Result<Vec<String>> {
        let state = self.load()?;
        let binding = state
            .workspace(alias)
            .cloned()
            .with_context(|| format!("unknown workspace alias '{alias}'"))?;
        if !binding.still_matches()? {
            bail!("workspace '{alias}' moved or was replaced; rebind it explicitly");
        }
        let request = WorkspaceRequest::load(&binding.request_path())?
            .with_context(|| format!("workspace '{alias}' has no .throttle/tools.toml"))?;
        let mut receipts = Vec::new();
        for selection in &request.servers {
            if only_definition.is_some_and(|only| only != selection.definition) {
                continue;
            }
            let definition = registry.by_id(&selection.definition).with_context(|| {
                format!(
                    "workspace '{alias}' requests unknown definition '{}'",
                    selection.definition
                )
            })?;
            if !definition.visible_to_workspace(Some(alias)) {
                bail!(
                    "definition '{}' is not operator-visible to workspace '{alias}'",
                    definition.id
                );
            }
            let digest = workspace_selection_digest(&binding, selection, definition)?;
            receipts.push((selection.definition.clone(), digest));
        }
        if let Some(only) = only_definition {
            if !receipts.iter().any(|(definition, _)| definition == only) {
                bail!("workspace '{alias}' does not request definition '{only}'");
            }
        }
        self.mutate(|state| {
            let workspace = state
                .workspace_mut(alias)
                .with_context(|| format!("unknown workspace alias '{alias}'"))?;
            for (definition, digest) in &receipts {
                workspace.trusted.insert(
                    definition.clone(),
                    TrustedEntry {
                        digest: digest.clone(),
                        trusted_at_ms: now_ms,
                    },
                );
            }
            Ok(())
        })?;
        Ok(receipts
            .into_iter()
            .map(|(definition, _)| definition)
            .collect())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ServerScope {
    Global,
    Workspace,
    Overlay,
    Builtin,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResolvedServer {
    pub definition: ServerDefinition,
    pub wire_alias: String,
    pub scope: ServerScope,
    pub shadows: Option<ServerScope>,
    pub definition_digest: String,
    pub workspace_digest: Option<String>,
    pub allowed_tools: BTreeSet<String>,
    pub effect_ceiling: Option<EffectClass>,
    pub always_advertise: bool,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct PendingTrust {
    pub definition: String,
    pub wire_alias: String,
    pub requested_digest: String,
    pub trusted_digest: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct EffectiveRegistry {
    pub workspace: Option<String>,
    pub authority: String,
    pub servers: Vec<ResolvedServer>,
    pub pending_trust: Vec<PendingTrust>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct RegistrySnapshot {
    pub operator_path: PathBuf,
    pub operator: OperatorRegistry,
    pub state: RegistryState,
}

impl RegistrySnapshot {
    pub fn load(paths: &RegistryPaths) -> Result<Option<Self>> {
        let Some(operator) = OperatorRegistry::load(&paths.operator)? else {
            return Ok(None);
        };
        let state = RegistryStateStore::new(paths.state.clone()).load()?;
        Ok(Some(Self {
            operator_path: paths.operator.clone(),
            operator,
            state,
        }))
    }

    pub fn resolve(
        &self,
        paths: &RegistryPaths,
        workspace: Option<&str>,
        authority: &str,
    ) -> Result<EffectiveRegistry> {
        if authority != "default" {
            bail!("team tool resolution requires a verified broker grant");
        }
        self.resolve_verified(paths, workspace, authority)
    }

    /// Resolve an authority that the caller has already authenticated. This
    /// is intentionally crate-private: the ordinary registry API remains
    /// default-only, so a UUID-shaped string cannot become authority by being
    /// passed to a public resolver.
    pub(crate) fn resolve_verified(
        &self,
        paths: &RegistryPaths,
        workspace: Option<&str>,
        authority: &str,
    ) -> Result<EffectiveRegistry> {
        validate_authority(authority)?;
        let mut result = EffectiveRegistry {
            workspace: workspace.map(ToOwned::to_owned),
            authority: authority.to_owned(),
            ..EffectiveRegistry::default()
        };
        let binding = match workspace {
            Some(alias) => Some(
                self.state
                    .workspace(alias)
                    .with_context(|| format!("unknown workspace alias '{alias}'"))?,
            ),
            None => None,
        };
        if let Some(binding) = binding {
            if !binding.still_matches()? {
                bail!(
                    "workspace '{}' moved or was replaced; rebind it explicitly",
                    binding.alias
                );
            }
        }

        let mut winners: BTreeMap<String, ResolvedServer> = BTreeMap::new();
        for definition in &self.operator.servers {
            if !definition.enabled
                || self.state.disabled_definitions.contains(&definition.id)
                || !definition.authorities.contains(authority)
                || !definition.visible_to_workspace(workspace)
            {
                continue;
            }
            let alias = definition.wire_alias().to_owned();
            let digest = definition.definition_digest()?;
            winners.insert(
                alias.clone(),
                ResolvedServer {
                    definition: definition.clone(),
                    wire_alias: alias,
                    scope: ServerScope::Global,
                    shadows: None,
                    definition_digest: digest,
                    workspace_digest: None,
                    allowed_tools: definition.allowed_tools.clone(),
                    effect_ceiling: None,
                    always_advertise: definition.always_advertise,
                },
            );
        }

        if let Some(binding) = binding {
            let workspace_request = match WorkspaceRequest::load(&binding.request_path()) {
                Ok(request) => request,
                Err(error) => {
                    result
                        .errors
                        .push(format!("workspace layer disabled: {error:#}"));
                    None
                }
            };
            if let Some(request) = workspace_request {
                apply_workspace_layer(
                    WorkspaceLayer {
                        operator: &self.operator,
                        binding,
                        authority,
                        scope: ServerScope::Workspace,
                        require_trust: true,
                    },
                    Some(request),
                    &mut winners,
                    &mut result,
                )?;
            }

            let overlay_path = paths.overlay_for(&binding.workspace_key);
            match WorkspaceRequest::load(&overlay_path) {
                Ok(Some(overlay)) => apply_workspace_layer(
                    WorkspaceLayer {
                        operator: &self.operator,
                        binding,
                        authority,
                        scope: ServerScope::Overlay,
                        require_trust: false,
                    },
                    Some(overlay),
                    &mut winners,
                    &mut result,
                )?,
                Ok(None) => {}
                Err(error) => result
                    .errors
                    .push(format!("overlay layer disabled: {error:#}")),
            }
        }

        result.servers = winners.into_values().collect();
        result
            .servers
            .sort_by(|a, b| a.wire_alias.cmp(&b.wire_alias));
        result
            .pending_trust
            .sort_by(|a, b| a.wire_alias.cmp(&b.wire_alias));
        Ok(result)
    }
}

struct WorkspaceLayer<'a> {
    operator: &'a OperatorRegistry,
    binding: &'a WorkspaceBinding,
    authority: &'a str,
    scope: ServerScope,
    require_trust: bool,
}

fn apply_workspace_layer(
    layer: WorkspaceLayer<'_>,
    request: Option<WorkspaceRequest>,
    winners: &mut BTreeMap<String, ResolvedServer>,
    result: &mut EffectiveRegistry,
) -> Result<()> {
    let WorkspaceLayer {
        operator,
        binding,
        authority,
        scope,
        require_trust,
    } = layer;
    let Some(request) = request else {
        return Ok(());
    };
    for selection in request.servers {
        let Some(definition) = operator.by_id(&selection.definition) else {
            result.errors.push(format!(
                "{scope:?} layer requests unknown definition '{}'",
                selection.definition
            ));
            continue;
        };
        if !definition.authorities.contains(authority) {
            result.errors.push(format!(
                "definition '{}' is not authorized for authority '{}'",
                definition.id, authority
            ));
            continue;
        }
        if !definition.visible_to_workspace(Some(&binding.alias)) {
            result.errors.push(format!(
                "definition '{}' is not operator-visible to workspace '{}'",
                definition.id, binding.alias
            ));
            continue;
        }
        let alias = selection.wire_alias(definition).to_owned();
        let requested_digest = workspace_selection_digest(binding, &selection, definition)?;
        let receipt = binding.trusted.get(&selection.definition);
        if require_trust && receipt.is_none_or(|receipt| receipt.digest != requested_digest) {
            result.pending_trust.push(PendingTrust {
                definition: selection.definition,
                wire_alias: alias,
                requested_digest,
                trusted_digest: receipt.map(|receipt| receipt.digest.clone()),
            });
            continue;
        }
        if !selection.enabled {
            winners.remove(&alias);
            continue;
        }
        let shadows = winners.get(&alias).map(|existing| existing.scope);
        let allowed_tools = if selection.allowed_tools.is_empty() {
            definition.allowed_tools.clone()
        } else if definition.allowed_tools.is_empty() {
            selection.allowed_tools.clone()
        } else {
            definition
                .allowed_tools
                .intersection(&selection.allowed_tools)
                .cloned()
                .collect()
        };
        let effect_ceiling = selection.effect_ceiling.map(|ceiling| {
            if ceiling < definition.default_effect {
                ceiling
            } else {
                definition.default_effect
            }
        });
        winners.insert(
            alias.clone(),
            ResolvedServer {
                definition: definition.clone(),
                wire_alias: alias,
                scope,
                shadows,
                definition_digest: definition.definition_digest()?,
                workspace_digest: Some(requested_digest),
                allowed_tools,
                effect_ceiling,
                always_advertise: selection
                    .always_advertise
                    .unwrap_or(definition.always_advertise),
            },
        );
    }
    Ok(())
}

pub fn stable_team_key(team_uuid: &str) -> Result<String> {
    let parsed = uuid::Uuid::parse_str(team_uuid)
        .with_context(|| format!("invalid broker team UUID '{team_uuid}'"))?;
    if parsed.hyphenated().to_string() != team_uuid {
        bail!("broker team UUID '{team_uuid}' is not canonical lowercase form");
    }
    let digest = hex::encode(Sha256::digest(team_uuid.as_bytes()));
    Ok(digest[..20].to_owned())
}

fn validate_team_key_collisions_with<'a, I, F>(authorities: I, key_for: F) -> Result<()>
where
    I: IntoIterator<Item = &'a String>,
    F: Fn(&str) -> Result<String>,
{
    let mut owners = BTreeMap::<String, String>::new();
    for authority in authorities {
        let key = key_for(authority)?;
        if let Some(owner) = owners.get(&key) {
            if owner != authority {
                bail!(
                    "team namespace key collision between broker authorities '{owner}' and '{authority}'"
                );
            }
        } else {
            owners.insert(key, authority.clone());
        }
    }
    Ok(())
}

pub fn default_wire_name(server: &str, tool: &str) -> Result<String> {
    validate_name(server, "server alias")?;
    validate_tool_name(tool)?;
    let value = format!("{}__{}", wire_segment(server), wire_segment(tool));
    validate_complete_wire_name(&value)?;
    Ok(value)
}

pub fn team_wire_name(team_uuid: &str, server: &str, tool: &str) -> Result<String> {
    let value = format!(
        "team__{}__{}",
        stable_team_key(team_uuid)?,
        default_wire_name(server, tool)?
    );
    validate_complete_wire_name(&value)?;
    Ok(value)
}

pub fn policy_effect(
    definition: &ServerDefinition,
    tool_name: &str,
    schema_sha256: &str,
    annotation_sha256: Option<&str>,
    annotation_effect: Option<EffectClass>,
) -> (EffectClass, bool) {
    let mut effect = definition.default_effect;
    let mut matched = false;
    if let Some(policy) = definition.tool_policies.iter().find(|policy| {
        policy.name == tool_name
            && policy.schema_sha256 == schema_sha256
            && policy.annotation_sha256.as_deref() == annotation_sha256
    }) {
        effect = policy.effect;
        matched = true;
    }
    if let Some(annotation_effect) = annotation_effect {
        effect = effect.tighten(annotation_effect);
    }
    (effect, matched)
}

fn validate_gateway(gateway: &GatewayConfig) -> Result<()> {
    let address: SocketAddr = gateway
        .listen
        .parse()
        .with_context(|| format!("invalid tool gateway listener '{}'", gateway.listen))?;
    if !address.ip().is_loopback() {
        bail!("tool gateway listener must be loopback-only");
    }
    if address.port() == 0 {
        bail!("tool gateway listener port cannot be zero");
    }
    // The reserved provider band stays a BAND, not the identity's port set:
    // narrowing it to {claude, codex, kimi} would newly ADMIT 8084..=8090,
    // changing an operator-visible refusal. Only the control port is
    // single-sourced from the product identity here.
    if (8082..=8090).contains(&address.port())
        || address.port()
            == throttle_base::product::PRODUCTION_IDENTITY
                .default_ports
                .control
    {
        bail!(
            "tool gateway listener port {} collides with a provider/control listener",
            address.port()
        );
    }
    if gateway.disclosure_threshold_tools == 0
        || gateway.global_child_cap == 0
        || gateway.global_child_cap > 256
        || gateway.max_request_bytes == 0
        || gateway.max_request_bytes > 16 * 1024 * 1024
        || gateway.max_output_bytes == 0
        || gateway.max_output_bytes > 64 * 1024 * 1024
    {
        bail!("tool gateway bounds are zero or exceed the v1 ceilings");
    }
    if let Some(public_key) = &gateway.team_grant_public_key {
        if public_key.is_empty()
            || public_key.len() > 128
            || !public_key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            bail!("tool gateway team grant public key is not bounded base64url");
        }
    } else if !gateway.team_grant_revoked_grants.is_empty()
        || !gateway.team_grant_revoked_machines.is_empty()
    {
        bail!("tool gateway team revocations require a configured team grant public key");
    }
    for grant in &gateway.team_grant_revoked_grants {
        validate_canonical_team_uuid(grant, "revoked team tool grant id")?;
    }
    for machine in &gateway.team_grant_revoked_machines {
        validate_canonical_team_uuid(machine, "revoked team tool machine id")?;
    }
    Ok(())
}

/// Which field of `server`, if any, names an `oauth:` credential reference.
///
/// Every place a [`ServerDefinition`] can carry one, so a future field cannot
/// quietly open a second door: the two secret maps and the OAuth transport
/// reference. Returns the field name for the refusal message.
fn oauth_credential_field(server: &ServerDefinition) -> Option<&'static str> {
    let is_oauth = |reference: &CredentialRef| matches!(reference, CredentialRef::Oauth(_));
    if server.secret_env.values().any(is_oauth) {
        return Some("secret_env");
    }
    if server.secret_headers.values().any(is_oauth) {
        return Some("secret_headers");
    }
    if server.oauth.as_ref().is_some_and(is_oauth) {
        return Some("oauth");
    }
    None
}

fn validate_server(server: &ServerDefinition) -> Result<()> {
    validate_name(&server.id, "server definition id")?;
    if let Some(alias) = &server.alias {
        validate_name(alias, "server alias")?;
    }
    if !server.enabled && server.allow_exec {
        bail!(
            "disabled definition '{}' cannot retain allow_exec",
            server.id
        );
    }
    if server.default_effect == EffectClass::Exec && !server.allow_exec {
        bail!("exec definition '{}' requires allow_exec = true", server.id);
    }
    if server.concurrency == 0
        || server.concurrency > 64
        || server.call_timeout_ms == 0
        || server.call_timeout_ms > 60 * 60 * 1_000
        || server.spawn_timeout_ms == 0
        || server.spawn_timeout_ms > 120_000
        || server.idle_reap_ms > 24 * 60 * 60 * 1_000
    {
        bail!("definition '{}' has invalid runtime bounds", server.id);
    }
    if server.authorities.is_empty() {
        bail!("definition '{}' has no authority", server.id);
    }
    for authority in &server.authorities {
        validate_authority(authority)?;
    }
    for workspace in &server.visibility.workspaces {
        validate_name(workspace, "workspace visibility alias")?;
    }
    match server.transport {
        Transport::Stdio => {
            let command = server
                .command
                .as_deref()
                .with_context(|| format!("stdio definition '{}' has no command", server.id))?;
            if command.is_empty()
                || command.contains("{workspace_root}")
                || server.url.is_some()
                || !server.secret_headers.is_empty()
                || server.oauth.is_some()
                || command.chars().any(char::is_control)
            {
                bail!(
                    "stdio definition '{}' has an invalid command/url shape",
                    server.id
                );
            }
        }
        Transport::Http => {
            if server.command.is_some()
                || !server.args.is_empty()
                || server.cwd.is_some()
                || !server.env.is_empty()
                || !server.secret_env.is_empty()
            {
                bail!(
                    "http definition '{}' cannot carry process fields",
                    server.id
                );
            }
            let raw = server
                .url
                .as_deref()
                .with_context(|| format!("http definition '{}' has no URL", server.id))?;
            let url = url::Url::parse(raw)
                .with_context(|| format!("http definition '{}' has an invalid URL", server.id))?;
            if !matches!(url.scheme(), "http" | "https")
                || url.username() != ""
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
            {
                bail!(
                    "http definition '{}' URL must be http(s) with no userinfo, query, or fragment",
                    server.id
                );
            }
        }
        Transport::Builtin => bail!(
            "builtin definition '{}' is reserved for compiled-in tools",
            server.id
        ),
    }
    for value in server.args.iter().chain(server.env.values()) {
        validate_template(value)?;
    }
    if let Some(cwd) = &server.cwd {
        validate_template(cwd)?;
    }
    for key in server.env.keys() {
        validate_env_key(key)?;
        if secret_shaped_key(key) {
            bail!("secret-shaped env key '{key}' must use secret_env");
        }
    }
    for key in server.secret_env.keys() {
        validate_env_key(key)?;
    }
    for header in server.secret_headers.keys() {
        validate_header_name(header)?;
    }
    // An `oauth:` reference resolves to a LIVE per-user integration bearer out
    // of the edge lease cache. Every fence that makes that safe — the
    // `integration:write` workspace grant, and the human `actor` / lease
    // `grant_id` stamp that lets the capture ledger answer "whose Google
    // authority did this spend" — lives on the BUILTIN dispatch path in
    // `GatewayRuntime::call`, never on the downstream credential path. So
    // until W7 builds those for catalog packages, an operator-authored
    // definition naming one would forward a human's Google bearer to an
    // operator-chosen downstream, ungranted and unattributable. Refused here,
    // at load, rather than labelled inert (`DEF-1069`): a `tool-registry.toml`
    // is operator configuration, and nothing else stopped it reaching
    // `IntegrationCredentialProvider` on any boot that composed a lease
    // source. The workspace and overlay layers cannot reintroduce it — they
    // only SELECT operator definitions.
    if let Some(field) = oauth_credential_field(server) {
        bail!(
            "definition '{}' names an oauth: credential in {field}; per-user \
             integration credentials are not available to registry definitions \
             before W7, which adds the integration:write grant check and the \
             human actor attribution the downstream path has no way to apply",
            server.id
        );
    }
    let team_visible = server
        .authorities
        .iter()
        .any(|authority| authority != "default");
    if team_visible && !server.has_only_broker_credentials() {
        bail!(
            "team-visible definition '{}' may use broker credential references only",
            server.id
        );
    }
    if team_visible && server.default_effect == EffectClass::Exec {
        bail!(
            "team exec definition '{}' requires future T3 operator activation",
            server.id
        );
    }
    for tool in &server.allowed_tools {
        validate_tool_name(tool)?;
    }
    let mut policy_keys = BTreeSet::new();
    for policy in &server.tool_policies {
        validate_tool_name(&policy.name)?;
        validate_digest(&policy.schema_sha256, "tool schema digest")?;
        if let Some(digest) = &policy.annotation_sha256 {
            validate_digest(digest, "tool annotation digest")?;
        }
        if !policy_keys.insert((
            policy.name.clone(),
            policy.schema_sha256.clone(),
            policy.annotation_sha256.clone(),
        )) {
            bail!(
                "definition '{}' has a duplicate digest-bound policy for '{}'",
                server.id,
                policy.name
            );
        }
        if policy.effect == EffectClass::Exec && !server.allow_exec {
            bail!(
                "definition '{}' tool '{}' requests exec without allow_exec",
                server.id,
                policy.name
            );
        }
        if team_visible && policy.effect == EffectClass::Exec {
            bail!(
                "team exec policy '{}:{}' requires future T3 operator activation",
                server.id,
                policy.name
            );
        }
    }
    if server.protocol_versions.is_empty() || server.protocol_versions.len() > 8 {
        bail!(
            "definition '{}' has no bounded protocol revision set",
            server.id
        );
    }
    for protocol in &server.protocol_versions {
        if protocol.len() != 10
            || protocol.as_bytes().get(4) != Some(&b'-')
            || protocol.as_bytes().get(7) != Some(&b'-')
            || !protocol
                .bytes()
                .enumerate()
                .all(|(index, byte)| matches!(index, 4 | 7) || byte.is_ascii_digit())
        {
            bail!(
                "definition '{}' has invalid protocol revision '{protocol}'",
                server.id
            );
        }
    }
    Ok(())
}

fn validate_schema(schema: &str, version: u32, expected: &str) -> Result<()> {
    if schema != expected || version != REGISTRY_VERSION {
        bail!(
            "unsupported tool schema/version '{schema}' v{version}; expected '{expected}' v{REGISTRY_VERSION}"
        );
    }
    Ok(())
}

fn validate_name(value: &str, field: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_NAME_BYTES
        || value.starts_with('-')
        || value.ends_with('-')
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("{field} '{value}' must match [a-z0-9](?:[a-z0-9-]*[a-z0-9])?");
    }
    Ok(())
}

fn validate_tool_name(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_NAME_BYTES
        || value.contains("__")
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
    {
        bail!("tool name '{value}' is empty, oversized, invalid, or contains reserved '__'");
    }
    Ok(())
}

fn validate_authority(value: &str) -> Result<()> {
    if value == "default" {
        return Ok(());
    }
    validate_canonical_team_uuid(value, "authority")
}

fn validate_canonical_team_uuid(value: &str, label: &str) -> Result<()> {
    let parsed = uuid::Uuid::parse_str(value)
        .with_context(|| format!("{label} '{value}' is not a broker UUID"))?;
    if parsed.hyphenated().to_string() != value {
        bail!("{label} '{value}' is not a canonical lowercase broker UUID");
    }
    Ok(())
}

fn validate_env_key(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 128
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        bail!("environment key '{value}' must match [A-Z0-9_]+");
    }
    Ok(())
}

fn validate_header_name(value: &str) -> Result<()> {
    http::HeaderName::from_bytes(value.as_bytes())
        .with_context(|| format!("invalid secret header name '{value}'"))?;
    Ok(())
}

fn secret_shaped_key(value: &str) -> bool {
    ["TOKEN", "KEY", "SECRET", "PASSWORD", "AUTH", "CREDENTIAL"]
        .iter()
        .any(|needle| value.contains(needle))
}

fn validate_template(value: &str) -> Result<()> {
    if value.len() > 4_096 || value.chars().any(char::is_control) {
        bail!("tool process value is oversized or contains control bytes");
    }
    let mut cursor = 0;
    while let Some(relative) = value[cursor..].find('{') {
        let start = cursor + relative;
        let tail = &value[start..];
        if let Some(remaining) = tail.strip_prefix("{workspace_root}") {
            let prefix = &value[..start];
            let begins_component = prefix.is_empty() || prefix.ends_with(['/', '\\']);
            let ends_component = remaining.is_empty() || remaining.starts_with(['/', '\\']);
            if !begins_component || !ends_component {
                bail!("{{workspace_root}} must occupy a complete path component");
            }
            cursor = start + "{workspace_root}".len();
            continue;
        }
        if let Some(end) = tail.find('}') {
            let candidate = &tail[1..end];
            if !candidate.is_empty()
                && candidate
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                bail!("unsupported tool process placeholder '{{{candidate}}}'");
            }
        }
        // Braces in ordinary values (notably JSON arguments) are literals.
        cursor = start + 1;
    }
    Ok(())
}

pub fn materialize_template(value: &str, workspace_root: Option<&Path>) -> Result<String> {
    validate_template(value)?;
    if !value.contains("{workspace_root}") {
        return Ok(value.to_owned());
    }
    let root = workspace_root.context("tool definition requires a bound workspace_root")?;
    let canonical = root
        .canonicalize()
        .with_context(|| format!("cannot canonicalize workspace root {}", root.display()))?;
    let rendered = value.replace("{workspace_root}", &canonical.to_string_lossy());
    if rendered.split('/').any(|segment| segment == "..") {
        bail!("materialized tool process path contains '..'");
    }
    Ok(rendered)
}

fn wire_segment(value: &str) -> String {
    value.replace(['-', '.'], "_")
}

fn validate_complete_wire_name(value: &str) -> Result<()> {
    if value.len() > MAX_COMPLETE_WIRE_NAME_BYTES {
        bail!("complete MCP tool name exceeds {MAX_COMPLETE_WIRE_NAME_BYTES} bytes");
    }
    Ok(())
}

fn validate_digest(value: &str, field: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("{field} must be a 64-character hexadecimal SHA-256 digest");
    }
    Ok(())
}

fn digest_json(value: &impl Serialize) -> Result<String> {
    let bytes = serde_json::to_vec(value).context("serialize tool registry digest input")?;
    Ok(hex::encode(Sha256::digest(bytes)))
}

fn workspace_selection_digest(
    binding: &WorkspaceBinding,
    selection: &WorkspaceSelection,
    definition: &ServerDefinition,
) -> Result<String> {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        workspace_key: &'a str,
        device: Option<u64>,
        inode: Option<u64>,
        selection: &'a WorkspaceSelection,
        definition_digest: String,
    }
    digest_json(&DigestInput {
        workspace_key: &binding.workspace_key,
        device: binding.device,
        inode: binding.inode,
        selection,
        definition_digest: definition.definition_digest()?,
    })
}

pub(crate) fn read_bounded_regular(path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                bail!("{} is not a regular file", path.display());
            }
            if metadata.len() > max_bytes {
                bail!("{} exceeds the {max_bytes}-byte limit", path.display());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(error).with_context(|| format!("inspect {}", path.display()));
        }
    }

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(path)
            .with_context(|| format!("open {} without following symlinks", path.display()))?
    };
    #[cfg(not(unix))]
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    if !file.metadata()?.is_file() {
        bail!("{} changed away from a regular file", path.display());
    }
    let mut bytes = Vec::new();
    file.by_ref()
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {}", path.display()))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > max_bytes {
        bail!("{} exceeds the {max_bytes}-byte limit", path.display());
    }
    Ok(Some(bytes))
}

fn load_state(path: &Path) -> Result<RegistryState> {
    let Some(bytes) = read_bounded_regular(path, MAX_STATE_BYTES)? else {
        return Ok(RegistryState::default());
    };
    let state: RegistryState = serde_json::from_slice(&bytes)
        .with_context(|| format!("invalid tool registry state {}", path.display()))?;
    state.validate()?;
    Ok(state)
}

struct StateFileLock {
    #[cfg(unix)]
    file: File,
}

impl StateFileLock {
    fn acquire(path: &Path) -> Result<Self> {
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent).with_context(|| {
            format!("create tool registry state directory {}", parent.display())
        })?;
        let lock_path = path.with_extension("json.lock");
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&lock_path)
                .with_context(|| format!("open tool registry lock {}", lock_path.display()))?;
            if !file.metadata()?.is_file() {
                bail!(
                    "tool registry lock {} is not a regular file",
                    lock_path.display()
                );
            }
            file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() != std::io::ErrorKind::Interrupted {
                    return Err(error).context("lock tool registry state");
                }
            }
            Ok(Self { file })
        }
        #[cfg(not(unix))]
        {
            let _ = lock_path;
            Ok(Self {})
        }
    }
}

#[cfg(unix)]
impl Drop for StateFileLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;
        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn write_private_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .with_context(|| format!("create tool registry state directory {}", parent.display()))?;
    let bytes = serde_json::to_vec_pretty(value).context("encode tool registry state")?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_STATE_BYTES {
        bail!("tool registry state exceeds the {MAX_STATE_BYTES}-byte limit");
    }
    // The state lock serializes writers, so one deterministic pending name is
    // sufficient and keeps crash residue bounded. A prior regular pending file
    // is an uncommitted predecessor; odd inodes fail closed rather than being
    // unlinked through an attacker-controlled shape.
    let temp = path.with_extension("json.pending");
    match std::fs::symlink_metadata(&temp) {
        Ok(metadata) if metadata.file_type().is_file() => {
            std::fs::remove_file(&temp)
                .with_context(|| format!("remove stale tool registry state {}", temp.display()))?;
            #[cfg(unix)]
            File::open(parent)?.sync_all()?;
        }
        Ok(_) => bail!(
            "tool registry state pending path {} is not a regular file",
            temp.display()
        ),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("inspect tool registry state pending {}", temp.display()))
        }
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt as _;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
            .open(&temp)
            .with_context(|| format!("create tool registry state temp {}", temp.display()))?
    };
    #[cfg(not(unix))]
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .with_context(|| format!("create tool registry state temp {}", temp.display()))?;
    use std::io::Write as _;
    let write = (|| -> Result<()> {
        file.write_all(&bytes)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    })();
    drop(file);
    let publish = write.and_then(|()| {
        std::fs::rename(&temp, path)
            .with_context(|| format!("publish tool registry state {}", path.display()))?;
        #[cfg(unix)]
        File::open(parent)?.sync_all()?;
        Ok(())
    });
    if publish.is_err() && std::fs::remove_file(&temp).is_ok() {
        #[cfg(unix)]
        let _ = File::open(parent).and_then(|directory| directory.sync_all());
    }
    publish
}

#[cfg(unix)]
fn workspace_file_identity(root: &Path) -> Result<(Option<u64>, Option<u64>)> {
    use std::os::unix::fs::MetadataExt as _;
    let metadata = std::fs::metadata(root)?;
    Ok((Some(metadata.dev()), Some(metadata.ino())))
}

#[cfg(not(unix))]
fn workspace_file_identity(_root: &Path) -> Result<(Option<u64>, Option<u64>)> {
    Ok((None, None))
}

#[cfg(unix)]
fn path_bytes(path: &Path) -> Cow<'_, [u8]> {
    use std::os::unix::ffi::OsStrExt as _;
    Cow::Borrowed(path.as_os_str().as_bytes())
}

#[cfg(not(unix))]
fn path_bytes(path: &Path) -> Cow<'_, [u8]> {
    Cow::Owned(path.to_string_lossy().into_owned().into_bytes())
}

fn generated_alias(workspace_key: &str) -> String {
    const FIRST: [&str; 16] = [
        "amber", "brisk", "calm", "clear", "coral", "crisp", "dawn", "deep", "fair", "fast",
        "green", "kind", "lucid", "quiet", "silver", "swift",
    ];
    const SECOND: [&str; 16] = [
        "arch", "brook", "cloud", "field", "forest", "harbor", "hill", "lake", "meadow", "path",
        "ridge", "river", "stone", "trail", "vale", "wood",
    ];
    const THIRD: [&str; 16] = [
        "ant", "bear", "crane", "deer", "finch", "fox", "heron", "ibis", "lynx", "moth", "otter",
        "owl", "puma", "seal", "tern", "wolf",
    ];
    let bytes = hex::decode(&workspace_key[..6]).unwrap_or_else(|_| vec![0, 0, 0]);
    format!(
        "{}-{}-{}",
        FIRST[usize::from(bytes[0]) % FIRST.len()],
        SECOND[usize::from(bytes[1]) % SECOND.len()],
        THIRD[usize::from(bytes[2]) % THIRD.len()]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn registry_toml(extra: &str) -> String {
        format!(
            "schema = \"{REGISTRY_SCHEMA}\"\nversion = 1\n\n[gateway]\nenabled = false\nlisten = \"127.0.0.1:18083\"\n\n{extra}"
        )
    }

    #[test]
    fn write_default_generates_a_loadable_gateway_enabled_registry() {
        let root =
            std::env::temp_dir().join(format!("tool-registry-default-{}", uuid::Uuid::new_v4()));
        let path = root.join("nested/tool-registry.toml");
        // Creates missing parents and returns a parsed, gateway-enabled registry.
        let registry = OperatorRegistry::write_default(&path).unwrap();
        assert!(registry.gateway.enabled);
        assert!(registry.servers.is_empty());
        assert_eq!(registry.gateway.listen, DEFAULT_LISTEN);
        // The generated bytes round-trip through the real loader.
        let reloaded = OperatorRegistry::load(&path).unwrap().unwrap();
        assert!(reloaded.gateway.enabled);
        // Overwriting is allowed at this layer; the clobber/force policy is the
        // caller's (the `throttle tools init` verb owns it).
        assert!(OperatorRegistry::write_default(&path).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn listener_refuses_shared_and_provider_ports() {
        for listen in ["0.0.0.0:18083", "127.0.0.1:8084", "127.0.0.1:19081"] {
            let mut registry = OperatorRegistry::empty();
            registry.gateway.listen = listen.to_owned();
            assert!(registry.validate().is_err(), "{listen} must fail closed");
        }
        let registry = OperatorRegistry::empty();
        assert!(registry.validate().is_ok());
    }

    /// SABOTAGE-MARKER: an_operator_definition_cannot_name_an_oauth_credential
    ///
    /// `IntegrationCredentialProvider` was labelled "inert until W7 — nothing
    /// reaches this provider today", and the reason given was that no CATALOG
    /// package carries an `oauth:` reference. Operator configuration is the
    /// other door, and it was open: `CredentialRef::parse` admits `oauth:`
    /// unconditionally, `secret_headers`/`secret_env` are operator-authored,
    /// and `GatewayRuntime::load_with_composition` installs the provider on
    /// the downstream `CredentialResolver` on any boot that composed a lease
    /// source. A `tool-registry.toml` naming `Authorization = "oauth:google"`
    /// would therefore forward the human's live Google bearer to an
    /// operator-chosen downstream — with no `integration:write` grant check
    /// and, because the `actor`/`grant_id` stamp lives on the BUILTIN
    /// dispatch path only, with a capture event that cannot say whose Google
    /// authority it spent.
    ///
    /// Every field that can carry one is covered, so adding a fourth without
    /// extending `oauth_credential_field` reds here rather than reopening the
    /// door. `broker:` is untouched — the team path has its own fence.
    ///
    /// Arm: delete the `oauth_credential_field` check in `validate_server` ⇒
    /// all three definitions load ⇒ red.
    #[test]
    fn an_operator_definition_cannot_name_an_oauth_credential() {
        // Scalar keys first, then the sub-tables: `oauth` is a scalar on
        // `[[server]]` and TOML would read it as a member of whatever table
        // preceded it.
        const HTTP: &str = "transport = \"http\"\nurl = \"https://example.test/mcp\"\n";
        const STDIO: &str = "transport = \"stdio\"\ncommand = \"demo\"\n";
        const VISIBILITY: &str = "[server.visibility]\nglobal = true\n";
        for (field, head, line) in [
            (
                "secret_headers",
                HTTP,
                "[server.secret_headers]\nAuthorization = \"oauth:google\"\n",
            ),
            (
                "secret_env",
                STDIO,
                "[server.secret_env]\nTOKEN = \"oauth:google\"\n",
            ),
            ("oauth", HTTP, "oauth = \"oauth:google\"\n"),
        ] {
            let (scalar, table) = if field == "oauth" {
                (line, "")
            } else {
                ("", line)
            };
            let text = registry_toml(&format!(
                "[[server]]\nid = \"demo\"\n{head}{scalar}{VISIBILITY}{table}"
            ));
            let registry: OperatorRegistry = toml::from_str(&text).expect("parses");
            let error = registry
                .validate()
                .expect_err("an oauth: credential must not load before W7");
            let rendered = error.to_string();
            assert!(
                rendered.contains(field) && rendered.contains("W7"),
                "the refusal must name the field and the wave that opens it: \
                 {rendered}"
            );
        }

        // The fence is about `oauth:` only: a broker reference on the same
        // field still loads, so this is not a blanket ban on secret headers.
        let ok = registry_toml(&format!(
            "[[server]]\nid = \"demo\"\n{HTTP}{VISIBILITY}[server.secret_headers]\nAuthorization = \"broker:demo\"\n"
        ));
        let registry: OperatorRegistry = toml::from_str(&ok).expect("parses");
        registry.validate().expect("a broker reference still loads");
    }

    #[test]
    fn team_revocations_require_signature_authority() {
        let mut registry = OperatorRegistry::empty();
        registry
            .gateway
            .team_grant_revoked_grants
            .insert("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee".to_owned());
        let error = registry.validate().unwrap_err();
        assert!(error
            .to_string()
            .contains("revocations require a configured team grant public key"));

        registry.gateway.team_grant_public_key = Some("a".repeat(43));
        registry.validate().unwrap();
    }

    #[test]
    fn workspace_schema_cannot_express_commands_secrets_or_authority() {
        for forbidden in [
            "command = \"sh\"",
            "secret_env = { TOKEN = \"env:TOKEN\" }",
            "authorities = [\"default\"]",
            "env = { SAFE = \"x\" }",
        ] {
            let text = format!(
                "schema = \"{WORKSPACE_SCHEMA}\"\nversion = 1\n[[server]]\ndefinition = \"demo\"\n{forbidden}\n"
            );
            assert!(toml::from_str::<WorkspaceRequest>(&text).is_err());
        }
    }

    #[test]
    fn strict_registry_rejects_inline_secret_shape_and_workspace_exec() {
        let inline = registry_toml(
            "[[server]]\nid = \"demo\"\ntransport = \"stdio\"\ncommand = \"demo\"\n[server.visibility]\nglobal = true\n[server.env]\nAPI_TOKEN = \"secret\"\n",
        );
        let registry: OperatorRegistry = toml::from_str(&inline).unwrap();
        assert!(registry.validate().is_err());

        let request: WorkspaceRequest = toml::from_str(&format!(
            "schema = \"{WORKSPACE_SCHEMA}\"\nversion = 1\n[[server]]\ndefinition = \"demo\"\neffect_ceiling = \"exec\"\n"
        ))
        .unwrap();
        assert!(request.validate().is_err());
    }

    #[test]
    fn registry_refuses_workspace_alias_collisions_and_external_builtins() {
        let collision = registry_toml(
            "[[server]]\nid = \"one\"\nalias = \"shared\"\ntransport = \"stdio\"\ncommand = \"one\"\n[server.visibility]\nworkspaces = [\"calm-river-owl\"]\n\n[[server]]\nid = \"two\"\nalias = \"shared\"\ntransport = \"stdio\"\ncommand = \"two\"\n[server.visibility]\nworkspaces = [\"calm-river-owl\"]\n",
        );
        let registry: OperatorRegistry = toml::from_str(&collision).unwrap();
        assert!(registry.validate().is_err());

        let builtin = registry_toml(
            "[[server]]\nid = \"forged\"\ntransport = \"builtin\"\n[server.visibility]\nglobal = true\n",
        );
        let registry: OperatorRegistry = toml::from_str(&builtin).unwrap();
        assert!(registry.validate().is_err());

        let inline_url_secret = registry_toml(
            "[[server]]\nid = \"remote\"\ntransport = \"http\"\nurl = \"https://example.test/mcp?token=inline\"\n[server.visibility]\nglobal = true\n",
        );
        let registry: OperatorRegistry = toml::from_str(&inline_url_secret).unwrap();
        assert!(registry.validate().is_err());
    }

    #[test]
    fn per_tool_policy_accepts_distinct_schema_revisions_only() {
        let text = registry_toml(
            "[[server]]\nid = \"demo\"\ntransport = \"stdio\"\ncommand = \"demo\"\n[server.visibility]\nglobal = true\n[[server.tool_policy]]\nname = \"read\"\neffect = \"read\"\nschema_sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n[[server.tool_policy]]\nname = \"read\"\neffect = \"read\"\nschema_sha256 = \"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\"\n",
        );
        let registry: OperatorRegistry = toml::from_str(&text).unwrap();
        registry.validate().unwrap();

        let duplicate = text.replace(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        );
        let registry: OperatorRegistry = toml::from_str(&duplicate).unwrap();
        assert!(registry.validate().is_err());
    }

    #[test]
    fn workspace_placeholder_must_be_a_complete_path_component() {
        assert!(validate_template("{workspace_root}/server").is_ok());
        assert!(validate_template("prefix/{workspace_root}/server").is_ok());
        assert!(validate_template("--root={workspace_root}").is_err());
        assert!(validate_template("{workspace_root}-suffix").is_err());
        assert!(validate_template(r#"{"jsonrpc":"2.0"}"#).is_ok());
        assert!(validate_template("${workspaceFolder}/server").is_err());
    }

    #[test]
    fn team_names_are_stable_but_never_authority() {
        let team = "550e8400-e29b-41d4-a716-446655440000";
        assert_eq!(stable_team_key(team).unwrap().len(), 20);
        assert_eq!(
            stable_team_key(team).unwrap(),
            stable_team_key(team).unwrap()
        );
        let name = team_wire_name(team, "linear", "create_issue").unwrap();
        assert!(name.starts_with("team__"));
        assert!(name.ends_with("__linear__create_issue"));
        assert!(stable_team_key(&team.to_ascii_uppercase()).is_err());
    }

    #[test]
    fn team_namespace_collision_detector_can_be_sabotaged() {
        let authorities = [
            "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            "11111111-2222-4333-8444-555555555555".to_owned(),
        ];
        let error = validate_team_key_collisions_with(authorities.iter(), |_| {
            Ok("forced-collision".to_owned())
        })
        .unwrap_err();
        assert!(error.to_string().contains("collision"));
    }

    #[test]
    fn policy_override_is_digest_bound_and_annotations_only_tighten() {
        let mut registry: OperatorRegistry = toml::from_str(&registry_toml(
            "[[server]]\nid = \"demo\"\ntransport = \"stdio\"\ncommand = \"demo\"\ndefault_effect = \"write\"\n[server.visibility]\nglobal = true\n[[server.tool_policy]]\nname = \"read\"\neffect = \"read\"\nschema_sha256 = \"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"\n",
        ))
        .unwrap();
        registry.validate().unwrap();
        let server = registry.servers.pop().unwrap();
        assert_eq!(
            policy_effect(&server, "read", &"a".repeat(64), None, None),
            (EffectClass::Read, true)
        );
        assert_eq!(
            policy_effect(&server, "read", &"b".repeat(64), None, None),
            (EffectClass::Write, false)
        );
        assert_eq!(
            policy_effect(
                &server,
                "read",
                &"a".repeat(64),
                None,
                Some(EffectClass::Exec)
            ),
            (EffectClass::Exec, true)
        );
    }

    #[test]
    fn same_path_replacement_invalidates_workspace_identity() {
        let root =
            std::env::temp_dir().join(format!("tool-registry-workspace-{}", uuid::Uuid::new_v4()));
        let retired = root.with_extension("retired");
        std::fs::create_dir_all(&root).unwrap();
        let binding = WorkspaceBinding::from_root(&root, Some("calm-river-owl")).unwrap();
        assert!(binding.still_matches().unwrap());
        // Keep the original inode live so the filesystem cannot immediately
        // reuse it for the replacement directory and make the sabotage flaky.
        std::fs::rename(&root, &retired).unwrap();
        std::fs::create_dir(&root).unwrap();
        #[cfg(unix)]
        assert!(!binding.still_matches().unwrap());
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(retired);
    }

    #[test]
    fn registry_reader_refuses_symlinks_and_oversized_files() {
        let root =
            std::env::temp_dir().join(format!("tool-registry-read-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let real = root.join("real.toml");
        std::fs::write(&real, registry_toml("")).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&real, root.join("link.toml")).unwrap();
            assert!(OperatorRegistry::load(&root.join("link.toml")).is_err());
        }
        let huge = root.join("huge.toml");
        let file = File::create(&huge).unwrap();
        file.set_len(MAX_REGISTRY_BYTES + 1).unwrap();
        assert!(OperatorRegistry::load(&huge).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn state_writer_reclaims_only_its_bounded_regular_pending_file() {
        let root =
            std::env::temp_dir().join(format!("tool-registry-state-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("tool-registry-state.json");
        let pending = path.with_extension("json.pending");
        std::fs::write(&pending, b"stale").unwrap();
        let store = RegistryStateStore::new(path.clone());
        store.set_definition_enabled("demo", false).unwrap();
        assert!(!pending.exists());
        assert!(store.load().unwrap().disabled_definitions.contains("demo"));

        #[cfg(unix)]
        {
            let target = root.join("target");
            std::fs::write(&target, b"sentinel").unwrap();
            std::os::unix::fs::symlink(&target, &pending).unwrap();
            assert!(store.set_definition_enabled("demo", true).is_err());
            assert_eq!(std::fs::read(&target).unwrap(), b"sentinel");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn trusted_workspace_resolution_is_entry_atomic_and_digest_bound() {
        let root =
            std::env::temp_dir().join(format!("tool-registry-resolve-{}", uuid::Uuid::new_v4()));
        let config_dir = root.join("config");
        let data_dir = root.join("data");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(workspace.join(".throttle")).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();
        let operator_path = config_dir.join("tool-registry.toml");
        std::fs::write(
            &operator_path,
            registry_toml(
                "[[server]]\nid = \"demo\"\nalias = \"shared\"\ntransport = \"stdio\"\ncommand = \"demo\"\n[server.visibility]\nglobal = true\n",
            ),
        )
        .unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"))
            .with_operator(operator_path);
        paths.state = data_dir.join("tool-registry-state.json");
        paths.overlays = config_dir.join("tool-overlays");
        let store = RegistryStateStore::new(paths.state.clone());
        let binding = store
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        std::fs::write(
            binding.request_path(),
            format!(
                "schema = \"{WORKSPACE_SCHEMA}\"\nversion = 1\n[[server]]\ndefinition = \"demo\"\nalias = \"shared\"\nallowed_tools = [\"read_one\"]\n"
            ),
        )
        .unwrap();

        let registry = OperatorRegistry::load(&paths.operator).unwrap().unwrap();
        let snapshot = RegistrySnapshot {
            operator_path: paths.operator.clone(),
            operator: registry.clone(),
            state: store.load().unwrap(),
        };
        let before = snapshot
            .resolve(&paths, Some("calm-river-owl"), "default")
            .unwrap();
        assert_eq!(before.servers.len(), 1, "the global entry remains visible");
        assert_eq!(before.servers[0].scope, ServerScope::Global);
        assert_eq!(before.pending_trust.len(), 1);

        store
            .trust_workspace_entries(&registry, "calm-river-owl", Some("demo"), 1_000)
            .unwrap();
        let trusted = RegistrySnapshot {
            operator_path: paths.operator.clone(),
            operator: registry,
            state: store.load().unwrap(),
        }
        .resolve(&paths, Some("calm-river-owl"), "default")
        .unwrap();
        assert_eq!(trusted.servers.len(), 1);
        assert_eq!(trusted.servers[0].scope, ServerScope::Workspace);
        assert_eq!(trusted.servers[0].shadows, Some(ServerScope::Global));
        assert_eq!(
            trusted.servers[0].allowed_tools,
            BTreeSet::from(["read_one".to_owned()])
        );
        assert!(trusted.pending_trust.is_empty());

        std::fs::write(
            binding.request_path(),
            format!(
                "schema = \"{WORKSPACE_SCHEMA}\"\nversion = 1\n[[server]]\ndefinition = \"demo\"\nalias = \"shared\"\nallowed_tools = [\"changed\"]\n"
            ),
        )
        .unwrap();
        let changed = RegistrySnapshot::load(&paths)
            .unwrap()
            .unwrap()
            .resolve(&paths, Some("calm-river-owl"), "default")
            .unwrap();
        assert_eq!(changed.servers[0].scope, ServerScope::Global);
        assert_eq!(changed.pending_trust.len(), 1);
        assert_ne!(
            changed.pending_trust[0].requested_digest,
            changed.pending_trust[0].trusted_digest.clone().unwrap()
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn malformed_workspace_disables_only_that_layer() {
        let root = std::env::temp_dir().join(format!(
            "tool-registry-broken-layer-{}",
            uuid::Uuid::new_v4()
        ));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(workspace.join(".throttle")).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();
        let operator_path = config_dir.join("tool-registry.toml");
        std::fs::write(
            &operator_path,
            registry_toml(
                "[[server]]\nid = \"demo\"\ntransport = \"stdio\"\ncommand = \"demo\"\n[server.visibility]\nglobal = true\n",
            ),
        )
        .unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"))
            .with_operator(operator_path);
        paths.state = root.join("state.json");
        let binding = RegistryStateStore::new(paths.state.clone())
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        std::fs::write(binding.request_path(), "schema = [").unwrap();
        let effective = RegistrySnapshot::load(&paths)
            .unwrap()
            .unwrap()
            .resolve(&paths, Some("calm-river-owl"), "default")
            .unwrap();
        assert_eq!(effective.servers.len(), 1);
        assert_eq!(effective.servers[0].scope, ServerScope::Global);
        assert_eq!(effective.errors.len(), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    /// SABOTAGE-MARKER: registry_paths_from_runtime_paths_under_rc_data_dir
    ///
    /// DEF-729: `from_config_path` derives its STATE path from
    /// `production_paths()` — an ambient read of the deployed product's data
    /// directory — no matter which product's config path it was handed. A
    /// second product booting through the shared `edge_runtime::serve` seam
    /// therefore wrote its workspace bindings, trust and grants into the
    /// PRODUCTION daemon's state file. `from_runtime_paths` takes the boot's
    /// own [`throttle_base::product::RuntimePaths`] and keeps every path
    /// inside that identity's roots.
    ///
    /// Arm: revert `serve` (or this constructor) to `from_config_path` ⇒ the
    /// state path lands under the production data dir ⇒ red.
    #[test]
    fn registry_paths_from_runtime_paths_under_rc_data_dir() {
        use throttle_base::product::{RuntimePaths, RC_IDENTITY};
        let root = std::env::temp_dir().join(format!("tool-registry-rc-{}", uuid::Uuid::new_v4()));
        let rc = RuntimePaths::from_roots(&RC_IDENTITY, root.join("config"), root.join("data"));
        let config_file = rc.config_file();
        let paths = RegistryPaths::from_runtime_paths(&rc, &config_file);

        assert_eq!(paths.operator, rc.config_dir().join("tool-registry.toml"));
        assert_eq!(paths.overlays, rc.config_dir().join("tool-overlays"));
        assert_eq!(
            paths.state,
            rc.data_dir().join("tool-registry-state.json"),
            "the RC state file belongs under the RC data dir"
        );
        // The sharper property the ambient read broke: nothing this product
        // writes may land under the OTHER product's data root.
        let production = throttle_base::product::production_paths();
        assert!(
            !paths.state.starts_with(production.data_dir()),
            "DEF-729: RC registry state must not live under the production data dir \
             ({} is inside {})",
            paths.state.display(),
            production.data_dir().display()
        );
    }

    /// The deployed daemon's bytes did not move. For the default config path
    /// AND for an operator's explicit `--config` path, resolving through the
    /// production identity must produce exactly what `from_config_path`
    /// produced before this constructor existed — that is what lets the five
    /// classic `src/cli.rs` callers stay on `from_config_path` while only
    /// `serve` switches.
    #[test]
    fn registry_paths_production_identity_byte_identical() {
        let production = throttle_base::product::production_paths();
        for config_path in [
            production.config_file(),
            PathBuf::from("/etc/throttle-operator/config.toml"),
        ] {
            assert_eq!(
                RegistryPaths::from_runtime_paths(&production, &config_path),
                RegistryPaths::from_config_path(&config_path),
                "production paths must be byte-identical for {}",
                config_path.display()
            );
        }
    }

    /// `write_default` keeps emitting the production listen, so the pin above
    /// it is untouched; the parameterised writer is what `throttle-rc tools
    /// init` calls with the RC gateway port.
    ///
    /// Arm: have the parameterised writer ignore its argument and interpolate
    /// `DEFAULT_LISTEN` ⇒ red.
    #[test]
    fn write_default_with_listen_writes_the_given_listen() {
        let root =
            std::env::temp_dir().join(format!("tool-registry-listen-{}", uuid::Uuid::new_v4()));
        let path = root.join("tool-registry.toml");
        // Derived, never written out: `rc-product-isolation` bans a reserved
        // RC port literal anywhere but `product.rs`, and it is right to — a
        // hardcoded 28083 here would be a second place the candidate's port
        // is spelled, free to drift from the identity the RC binary actually
        // uses. (This exact assertion was caught by that gate.)
        let listen = format!(
            "127.0.0.1:{}",
            throttle_base::product::RC_IDENTITY
                .default_ports
                .tool_gateway
        );
        let listen = listen.as_str();
        let registry = OperatorRegistry::write_default_with_listen(&path, listen).unwrap();
        assert_eq!(registry.gateway.listen, listen);
        assert!(registry.gateway.enabled);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.contains(listen),
            "the generated file must carry the requested listen: {text}"
        );
        assert!(
            !text.contains(DEFAULT_LISTEN),
            "and must NOT carry the production default listen: {text}"
        );
        // It round-trips through the real loader, exactly like the production
        // writer's output.
        let reloaded = OperatorRegistry::load(&path).unwrap().unwrap();
        assert_eq!(reloaded.gateway.listen, listen);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn non_default_authority_refuses_before_resolution() {
        let snapshot = RegistrySnapshot {
            operator_path: PathBuf::from("registry.toml"),
            operator: OperatorRegistry::empty(),
            state: RegistryState::default(),
        };
        let paths = RegistryPaths::from_config_path(Path::new("config.toml"));
        assert!(snapshot
            .resolve(&paths, None, "550e8400-e29b-41d4-a716-446655440000")
            .is_err());
    }

    #[test]
    fn workspace_and_overlay_cannot_reintroduce_another_authority() {
        const TEAM: &str = "550e8400-e29b-41d4-a716-446655440000";
        let root = std::env::temp_dir().join(format!(
            "tool-registry-authority-layer-{}",
            uuid::Uuid::new_v4()
        ));
        let config_dir = root.join("config");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(workspace.join(".throttle")).unwrap();
        std::fs::create_dir_all(&config_dir).unwrap();
        let operator_path = config_dir.join("tool-registry.toml");
        std::fs::write(
            &operator_path,
            registry_toml(
                "[[server]]\nid = \"default-only\"\ntransport = \"stdio\"\ncommand = \"demo\"\nauthorities = [\"default\"]\n[server.visibility]\nworkspaces = [\"calm-river-owl\"]\n",
            ),
        )
        .unwrap();
        let mut paths = RegistryPaths::from_config_path(&config_dir.join("config.toml"))
            .with_operator(operator_path);
        paths.state = root.join("state.json");
        paths.overlays = config_dir.join("tool-overlays");
        let store = RegistryStateStore::new(paths.state.clone());
        let binding = store
            .bind_workspace(&workspace, Some("calm-river-owl"))
            .unwrap();
        let request = format!(
            "schema = \"{WORKSPACE_SCHEMA}\"\nversion = 1\n[[server]]\ndefinition = \"default-only\"\n"
        );
        std::fs::write(binding.request_path(), &request).unwrap();
        std::fs::create_dir_all(&paths.overlays).unwrap();
        std::fs::write(paths.overlay_for(&binding.workspace_key), request).unwrap();

        let operator = OperatorRegistry::load(&paths.operator).unwrap().unwrap();
        store
            .trust_workspace_entries(&operator, "calm-river-owl", None, 1_000)
            .unwrap();
        let effective = RegistrySnapshot::load(&paths)
            .unwrap()
            .unwrap()
            .resolve_verified(&paths, Some("calm-river-owl"), TEAM)
            .unwrap();
        assert!(effective.servers.is_empty());
        assert_eq!(effective.errors.len(), 2);
        assert!(effective
            .errors
            .iter()
            .all(|error| error.contains("not authorized")));
        let _ = std::fs::remove_dir_all(root);
    }
}
