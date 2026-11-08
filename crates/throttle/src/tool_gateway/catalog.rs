//! Package-owned workspace tool catalog.
//!
//! Repositories may select these reviewed recipes, but may not contribute a
//! process, URL, credential, schema, effect classification, or authority.  A
//! recipe is callable only while both its launch identity and every advertised
//! tool descriptor still match the package-owned review baseline.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};

use super::protocol::canonical_digest;
use super::registry::{
    CredentialRef, DefinitionVisibility, EffectClass, Isolation, ServerDefinition, ToolPolicy,
    Transport,
};

pub const CATALOG_SCHEMA: &str = "throttle.tools.catalog";
pub const CATALOG_VERSION: u32 = 2;
const EMBEDDED_CATALOG: &str = include_str!("../../catalog/workspace-tools.json");

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum CatalogState {
    Callable,
    Planned,
    Unsupported,
    Internal,
}

impl CatalogState {
    pub fn callable(self) -> bool {
        self == Self::Callable
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CatalogSource {
    pub repository: String,
    pub commit: String,
    pub path: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CatalogTool {
    pub name: String,
    pub description: String,
    pub effect: EffectClass,
    pub state: CatalogState,
    /// Canonical SHA-256 of the reviewed MCP input schema. An absent digest is
    /// honest inventory only and can never be advertised by the gateway.
    #[serde(default)]
    pub schema_sha256: Option<String>,
    /// Canonical SHA-256 of the reviewed annotation object. This binds a
    /// downstream's effect hints as well as its input contract.
    #[serde(default)]
    pub annotation_sha256: Option<String>,
    pub description_sha256: String,
    /// Selectors (`PackageSelection::selector` values such as `sakio-work`)
    /// for which this reviewed tool is retired. The package still
    /// materializes for such a selection, without this tool, and the
    /// selection cannot re-admit it by naming it in `allowed_tools`. Empty
    /// retires nothing. This narrows a selection only; it never widens one.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub retired_for: BTreeSet<String>,
}

impl CatalogTool {
    /// Whether this tool is withheld from a selection made under `selector`.
    /// A selection without a selector sees every callable tool.
    pub fn retired_for_selector(&self, selector: Option<&str>) -> bool {
        selector.is_some_and(|selector| self.retired_for.contains(selector))
    }

    pub fn matches_descriptor(&self, descriptor: &super::protocol::ToolDescriptor) -> Result<bool> {
        if !self.state.callable() || descriptor.name != self.name {
            return Ok(false);
        }
        let Some(expected_schema) = self.schema_sha256.as_deref() else {
            return Ok(false);
        };
        let actual_description = descriptor.description.as_deref().unwrap_or_default();
        Ok(descriptor.schema_digest()? == expected_schema
            && descriptor.annotation_digest()?.as_deref() == self.annotation_sha256.as_deref()
            && sha256(actual_description.as_bytes()) == self.description_sha256)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct CatalogRecipe {
    pub id: String,
    /// Stable product/repository family used by detection and installation
    /// suggestions. It groups recipes only; it grants no launch authority.
    pub family: String,
    pub description: String,
    pub version: String,
    pub state: CatalogState,
    pub source: CatalogSource,
    /// Canonical digest of the complete reviewed `tools/list` descriptor set.
    /// Runtime authority remains the fields below; this digest makes fixture
    /// and source-commit drift independently detectable.
    pub source_descriptor_sha256: String,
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
    pub default_effect: EffectClass,
    #[serde(default)]
    pub allow_exec: bool,
    #[serde(default)]
    pub aliases: BTreeSet<String>,
    #[serde(default)]
    pub replaces: BTreeSet<String>,
    #[serde(default)]
    pub tools: Vec<CatalogTool>,
    /// Skill corpora this package declares (catalog schema v2, per-user
    /// integrations W3). FIRST-PARTY packages only, and only corpora this
    /// build embeds with a matching digest (`validate_bundled_skills`).
    /// Projecting one installs text only — never a tool, grant or widening.
    /// Ships EMPTY in `catalog/workspace-tools.json` (the Google family and
    /// the Sakio Work selector are builtins listed in
    /// `super::skills::FAMILIES`, not catalog recipes); no catalog package
    /// drives it and the pin test is its only consumer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundled_skills: Vec<BundledSkillRef>,
}

/// One declared bundled skill: its name and the digest of the reviewed corpus
/// (`BundledSkill::sha256`).
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BundledSkillRef {
    pub name: String,
    pub sha256: String,
}

/// Repositories whose catalog packages may declare bundled skills: this
/// product's own source. A third-party package can select tools; it cannot
/// ship text into an agent's skill root.
pub const FIRST_PARTY_SKILL_REPOSITORIES: &[&str] = &[
    "https://github.com/bwllaming/bw-tools.git",
    "git@github.com:bwllaming/bw-tools.git",
];

impl CatalogRecipe {
    /// Refuse a `bundled_skills` declaration from a third-party package, or
    /// one naming a corpus this build does not embed at that exact digest.
    pub fn validate_bundled_skills(&self) -> Result<()> {
        if self.bundled_skills.is_empty() {
            return Ok(());
        }
        if !FIRST_PARTY_SKILL_REPOSITORIES.contains(&self.source.repository.as_str()) {
            bail!(
                "catalog package '{}' is not first-party and may not declare bundled skills",
                self.id
            );
        }
        let embedded_families = super::skills::bundled();
        for declared in &self.bundled_skills {
            let embedded = embedded_families
                .iter()
                .find(|skill| skill.name == declared.name)
                .with_context(|| {
                    format!(
                        "catalog package '{}' declares unknown bundled skill '{}'",
                        self.id, declared.name
                    )
                })?;
            if embedded.sha256() != declared.sha256 {
                bail!(
                    "catalog package '{}' pins bundled skill '{}' at a digest this build does not embed",
                    self.id,
                    declared.name
                );
            }
        }
        Ok(())
    }

    pub fn materialize(&self, selection: &PackageSelection) -> Result<ServerDefinition> {
        if !self.state.callable() {
            bail!("catalog package '{}' is not callable", self.id);
        }
        self.validate_bundled_skills()?;
        if self.tools.iter().all(|tool| !tool.state.callable()) {
            bail!(
                "catalog package '{}' has no callable reviewed tools",
                self.id
            );
        }
        let selector = selection.selector.as_deref();
        if let Some(selector) = selector {
            validate_catalog_name(selector, "package selector")?;
        }
        if let Some(retired) = selection
            .allowed_tools
            .iter()
            .find(|name| self.tool_is_retired(name, selector))
        {
            bail!(
                "catalog selection '{}' names tool '{retired}', which is retired for selector '{}'",
                self.id,
                selector.unwrap_or_default()
            );
        }
        let allowed_tools = if selection.allowed_tools.is_empty() {
            self.tools
                .iter()
                .filter(|tool| tool.state.callable() && !tool.retired_for_selector(selector))
                .map(|tool| tool.name.clone())
                .collect()
        } else {
            selection.allowed_tools.clone()
        };
        if allowed_tools.is_empty() {
            bail!(
                "catalog package '{}' has no callable reviewed tools for selector '{}'",
                self.id,
                selector.unwrap_or_default()
            );
        }
        let reviewed = self
            .tools
            .iter()
            .filter(|tool| allowed_tools.contains(&tool.name))
            .cloned()
            .collect::<Vec<_>>();
        if reviewed.len() != allowed_tools.len() {
            bail!(
                "catalog selection '{}' requests an unknown or non-callable tool",
                self.id
            );
        }
        let tool_policies = reviewed
            .iter()
            .map(|tool| {
                let schema_sha256 = tool.schema_sha256.clone().with_context(|| {
                    format!(
                        "catalog tool '{}:{}' has no reviewed schema digest",
                        self.id, tool.name
                    )
                })?;
                Ok(ToolPolicy {
                    name: tool.name.clone(),
                    effect: tool.effect,
                    schema_sha256,
                    annotation_sha256: tool.annotation_sha256.clone(),
                    enabled: Some(true),
                    always_advertise: None,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ServerDefinition {
            id: format!("package-{}", self.id),
            alias: selection.alias.clone().or_else(|| Some(self.id.clone())),
            transport: self.transport,
            command: self.command.clone(),
            args: self.args.clone(),
            url: self.url.clone(),
            cwd: self.cwd.clone(),
            env: self.env.clone(),
            secret_env: self.secret_env.clone(),
            secret_headers: self.secret_headers.clone(),
            oauth: self.oauth.clone(),
            visibility: DefinitionVisibility {
                global: selection.global,
                workspaces: selection.workspaces.clone(),
            },
            authorities: BTreeSet::from(["default".to_owned()]),
            default_effect: self.default_effect,
            allow_exec: self.allow_exec,
            enabled: selection.enabled,
            always_advertise: false,
            allowed_tools,
            concurrency: 4,
            call_timeout_ms: 120_000,
            spawn_timeout_ms: 90_000,
            idle_reap_ms: 900_000,
            isolation: Isolation::Shared,
            protocol_versions: vec!["2024-11-05".to_owned()],
            tool_policies,
            catalog_package: Some(self.id.clone()),
            reviewed_tools: reviewed,
        })
    }

    /// Whether the reviewed tool `name` is withheld from selections made
    /// under `selector`. An unknown name is not retired; it fails later as
    /// unknown.
    fn tool_is_retired(&self, name: &str, selector: Option<&str>) -> bool {
        self.tools
            .iter()
            .any(|tool| tool.name == name && tool.retired_for_selector(selector))
    }

    pub fn launch_identity(&self) -> Result<String> {
        normalized_launch_identity(
            self.transport,
            self.command.as_deref(),
            &self.args,
            self.url.as_deref(),
            self.cwd.as_deref(),
            &self.env,
            &self.secret_env,
            &self.secret_headers,
            self.oauth.as_ref(),
        )
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PackageSelection {
    pub package: String,
    #[serde(default)]
    pub alias: Option<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub global: bool,
    #[serde(default)]
    pub workspaces: BTreeSet<String>,
    #[serde(default)]
    pub allowed_tools: BTreeSet<String>,
    /// The child kind this selection serves, for example `sakio-work`. A
    /// reviewed tool whose `retired_for` names it is withheld from the
    /// materialized definition. Absent means no retirement applies.
    #[serde(default)]
    pub selector: Option<String>,
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ToolCatalog {
    pub schema: String,
    pub version: u32,
    pub generated_from: Vec<CatalogSource>,
    pub packages: Vec<CatalogRecipe>,
}

impl ToolCatalog {
    pub fn embedded() -> Result<Self> {
        let catalog: Self = serde_json::from_str(EMBEDDED_CATALOG)
            .context("decode embedded workspace tool catalog")?;
        catalog.validate()?;
        Ok(catalog)
    }

    pub fn validate(&self) -> Result<()> {
        if self.schema != CATALOG_SCHEMA || self.version != CATALOG_VERSION {
            bail!("unsupported workspace tool catalog schema/version");
        }
        let mut ids = BTreeSet::new();
        let mut semantic_names = BTreeMap::<String, String>::new();
        for recipe in &self.packages {
            validate_catalog_name(&recipe.id, "package id")?;
            validate_catalog_name(&recipe.family, "package family")?;
            if !ids.insert(recipe.id.clone()) {
                bail!("duplicate catalog package '{}'", recipe.id);
            }
            validate_source(&recipe.source)?;
            validate_sha(&recipe.source_descriptor_sha256, "source descriptor digest")?;
            if recipe.transport == Transport::Builtin {
                bail!("catalog package '{}' cannot forge a builtin", recipe.id);
            }
            if recipe.description.trim().len() < 16 || recipe.version.is_empty() {
                bail!(
                    "catalog package '{}' lacks reviewed description/version",
                    recipe.id
                );
            }
            let mut tools = BTreeSet::new();
            for tool in &recipe.tools {
                if !tools.insert(tool.name.clone()) {
                    bail!(
                        "catalog package '{}' repeats tool '{}'",
                        recipe.id,
                        tool.name
                    );
                }
                validate_sha(&tool.description_sha256, "tool description digest")?;
                if sha256(tool.description.as_bytes()) != tool.description_sha256 {
                    bail!(
                        "catalog package '{}:{}' description digest is stale",
                        recipe.id,
                        tool.name
                    );
                }
                if tool.state.callable() {
                    validate_sha(
                        tool.schema_sha256.as_deref().unwrap_or_default(),
                        "callable tool schema digest",
                    )?;
                }
                if let Some(annotation_sha256) = &tool.annotation_sha256 {
                    validate_sha(annotation_sha256, "tool annotation digest")?;
                }
                for selector in &tool.retired_for {
                    validate_catalog_name(selector, "tool retirement selector")?;
                }
            }
            for semantic in recipe
                .aliases
                .iter()
                .chain(recipe.replaces.iter())
                .chain(std::iter::once(&recipe.id))
            {
                validate_catalog_name(semantic, "catalog alias")?;
                if let Some(owner) = semantic_names.insert(semantic.clone(), recipe.id.clone()) {
                    if owner != recipe.id {
                        bail!("catalog semantic name '{semantic}' has two reviewed owners");
                    }
                }
            }
            recipe.validate_bundled_skills()?;
            // This digest is also a structural validation of the launch shape.
            let _ = recipe.launch_identity()?;
        }
        Ok(())
    }

    pub fn recipe(&self, id_or_alias: &str) -> Option<&CatalogRecipe> {
        self.packages.iter().find(|recipe| {
            recipe.id == id_or_alias
                || recipe.aliases.contains(id_or_alias)
                || recipe.replaces.contains(id_or_alias)
        })
    }

    pub fn materialize(&self, selections: &[PackageSelection]) -> Result<Vec<ServerDefinition>> {
        let mut definitions = Vec::new();
        let mut selected = BTreeSet::new();
        for selection in selections {
            let recipe = self
                .recipe(&selection.package)
                .with_context(|| format!("unknown catalog package '{}'", selection.package))?;
            if !selected.insert(recipe.id.clone()) {
                bail!("catalog package '{}' is selected more than once", recipe.id);
            }
            definitions.push(recipe.materialize(selection)?);
        }
        Ok(definitions)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn normalized_launch_identity(
    transport: Transport,
    command: Option<&str>,
    args: &[String],
    url: Option<&str>,
    cwd: Option<&str>,
    env: &BTreeMap<String, String>,
    secret_env: &BTreeMap<String, CredentialRef>,
    secret_headers: &BTreeMap<String, CredentialRef>,
    oauth: Option<&CredentialRef>,
) -> Result<String> {
    let normalized_args = normalize_adapter_argv(command, args);
    let normalized_url = url
        .map(|raw| {
            let mut parsed = url::Url::parse(raw).context("normalize catalog URL")?;
            parsed.set_fragment(None);
            let scheme = parsed.scheme().to_ascii_lowercase();
            let host = parsed.host_str().unwrap_or_default().to_ascii_lowercase();
            let port = parsed.port_or_known_default();
            let path = parsed.path().trim_end_matches('/');
            Ok::<String, anyhow::Error>(format!("{scheme}://{host}:{port:?}{path}"))
        })
        .transpose()?;
    canonical_digest(&serde_json::json!({
        "transport":transport,
        "command":normalized_args.first(),
        "args":normalized_args.get(1..).unwrap_or_default(),
        "url":normalized_url,
        "cwd":cwd.map(normalize_workspace_path),
        "env":env.iter().map(|(key, value)|(key,normalize_workspace_path(value))).collect::<BTreeMap<_,_>>(),
        "secret_env":secret_env,
        "secret_headers":secret_headers,
        "oauth":oauth,
    }))
}

fn normalize_adapter_argv(command: Option<&str>, args: &[String]) -> Vec<String> {
    let mut argv = command
        .into_iter()
        .map(ToOwned::to_owned)
        .chain(args.iter().cloned())
        .collect::<Vec<_>>();
    // The retired Code/Docx harness adapters only translated line framing.
    // Identity follows the implementation after a literal `--`, not the
    // adapter binary, so native and formerly wrapped entries collapse.
    if let Some(separator) = argv.iter().position(|arg| arg == "--") {
        if argv[..separator]
            .iter()
            .any(|arg| arg.ends_with("mcp-stdio-adapter.mjs"))
        {
            argv = argv[separator + 1..].to_vec();
        }
    }
    argv.into_iter()
        .map(|value| normalize_workspace_path(&value))
        .collect()
}

fn normalize_workspace_path(value: &str) -> String {
    value
        .replace("${workspaceFolder}", "{workspace_root}")
        .replace("${workspaceRoot}", "{workspace_root}")
}

fn validate_source(source: &CatalogSource) -> Result<()> {
    if source.repository.is_empty() || source.path.is_empty() {
        bail!("catalog source repository/path cannot be empty");
    }
    if source.commit.len() < 12
        || source.commit.len() > 64
        || !source.commit.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("catalog source commit must be a 12-64 character hexadecimal identity");
    }
    Ok(())
}

fn validate_catalog_name(value: &str, field: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        bail!("{field} '{value}' is invalid");
    }
    Ok(())
}

fn validate_sha(value: &str, field: &str) -> Result<()> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        bail!("{field} must be a 64-character hexadecimal digest");
    }
    Ok(())
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SABOTAGE-MARKER: embedded_catalog_bundled_skills_are_first_party_and_digest_pinned
    ///
    /// The field parses default-empty on every embedded recipe; a third-party
    /// recipe declaring bundled skills is refused by `materialize`; so is a
    /// first-party one naming an unknown corpus or a stale digest; the exact
    /// embedded digest is admitted — for a corpus of EITHER family
    /// (`skills::FAMILIES`), and a digest borrowed from the other family is
    /// stale.
    /// Arms: return `Ok(())` from `validate_bundled_skills` ⇒ red; look the
    /// name up in the Google family alone ⇒ the Sakio arm reds.
    #[test]
    fn embedded_catalog_bundled_skills_are_first_party_and_digest_pinned() {
        let catalog = ToolCatalog::embedded().unwrap();
        assert!(catalog.packages.iter().all(|r| r.bundled_skills.is_empty()));
        let base = catalog
            .packages
            .iter()
            .find(|recipe| {
                recipe.state.callable() && recipe.tools.iter().any(|tool| tool.state.callable())
            })
            .cloned()
            .expect("a callable embedded recipe");
        let hub = &super::super::google::BUNDLED_SKILLS[0];
        let pinned = BundledSkillRef {
            name: hub.name.to_owned(),
            sha256: hub.sha256(),
        };
        let selection = PackageSelection {
            package: base.id.clone(),
            ..PackageSelection::default()
        };

        // Third party: refused even with a correct digest.
        let mut third_party = base.clone();
        third_party.source.repository = "https://github.com/example/tools.git".to_owned();
        third_party.bundled_skills = vec![pinned.clone()];
        let error = third_party.materialize(&selection).unwrap_err();
        assert!(
            format!("{error:#}").contains("not first-party"),
            "{error:#}"
        );

        // First party, unknown name.
        let mut first_party = base.clone();
        first_party.source.repository = FIRST_PARTY_SKILL_REPOSITORIES[0].to_owned();
        first_party.bundled_skills = vec![BundledSkillRef {
            name: "google-unknown".to_owned(),
            sha256: hub.sha256(),
        }];
        assert!(first_party.materialize(&selection).is_err());

        // First party, stale digest.
        first_party.bundled_skills = vec![BundledSkillRef {
            name: hub.name.to_owned(),
            sha256: "0".repeat(64),
        }];
        assert!(first_party.materialize(&selection).is_err());

        // First party, exact digest: admitted.
        first_party.bundled_skills = vec![pinned];
        first_party
            .materialize(&selection)
            .expect("a first-party recipe pinning the embedded digest materializes");

        // The second family pins the same way: the Sakio Work router at its
        // exact embedded digest is admitted; the hub's digest under the
        // router's name is stale.
        let router = &super::super::sakio::BUNDLED_SKILLS[0];
        first_party.bundled_skills = vec![BundledSkillRef {
            name: router.name.to_owned(),
            sha256: router.sha256(),
        }];
        first_party
            .materialize(&selection)
            .expect("a first-party recipe pinning the Sakio Work router materializes");
        first_party.bundled_skills = vec![BundledSkillRef {
            name: router.name.to_owned(),
            sha256: hub.sha256(),
        }];
        assert!(
            first_party.materialize(&selection).is_err(),
            "a digest from the other family is stale"
        );

        // And `deny_unknown_fields` holds on the ref.
        assert!(serde_json::from_str::<BundledSkillRef>(
            r#"{"name":"google-workspace-tools","sha256":"00","path":"x"}"#
        )
        .is_err());
    }

    #[test]
    fn embedded_catalog_is_strict_and_has_no_callable_tool_without_schema() {
        let catalog = ToolCatalog::embedded().unwrap();
        assert!(!catalog.packages.is_empty());
        assert!(catalog.packages.iter().all(|package| package
            .tools
            .iter()
            .all(|tool| !tool.state.callable() || tool.schema_sha256.is_some())));
    }

    #[test]
    fn cadence_world_package_is_http_reviewed_with_read_and_propose_only() {
        let catalog = ToolCatalog::embedded().unwrap();
        let package = catalog
            .packages
            .iter()
            .find(|package| package.id == "cadence-world")
            .expect("cadence-world package is in the reviewed catalog");
        assert_eq!(package.tools.len(), 20);
        let expected_writes: std::collections::BTreeSet<&str> = [
            "world_propose",
            "world_source_register",
            "world_snapshot_request",
            "world_composition_pin",
        ]
        .into_iter()
        .collect();
        let writes: std::collections::BTreeSet<&str> = package
            .tools
            .iter()
            .filter(|tool| tool.effect == EffectClass::Write)
            .map(|tool| tool.name.as_str())
            .collect();
        assert_eq!(
            writes, expected_writes,
            "the write set is pinned by name, not by count"
        );
        assert!(package
            .tools
            .iter()
            .filter(|tool| !expected_writes.contains(tool.name.as_str()))
            .all(|tool| tool.effect == EffectClass::Read));
        assert!(!package.allow_exec);
        assert_eq!(package.transport, Transport::Http);
        assert!(package
            .url
            .as_deref()
            .is_some_and(|url| url.ends_with("/mcp")));
        assert!(
            matches!(
                package.secret_headers.get("Authorization"),
                Some(crate::tool_gateway::registry::CredentialRef::Environment(name))
                    if name == "CADENCE_WORLD_BEARER"
            ),
            "the credential stays an environment reference, never a literal"
        );
        assert!(!package.tools.iter().any(|tool| tool.name == "world_admit"));
    }

    #[test]
    fn retired_stdio_adapter_and_native_argv_have_one_identity() {
        let empty_env = BTreeMap::<String, String>::new();
        let empty_secrets = BTreeMap::<String, CredentialRef>::new();
        let wrapped = normalized_launch_identity(
            Transport::Stdio,
            Some("node"),
            &[
                "/repo/scripts/mcp-stdio-adapter.mjs".to_owned(),
                "--".to_owned(),
                "bash".to_owned(),
                "/repo/scripts/server.sh".to_owned(),
            ],
            None,
            None,
            &empty_env,
            &empty_secrets,
            &empty_secrets,
            None,
        )
        .unwrap();
        let native = normalized_launch_identity(
            Transport::Stdio,
            Some("bash"),
            &["/repo/scripts/server.sh".to_owned()],
            None,
            None,
            &empty_env,
            &empty_secrets,
            &empty_secrets,
            None,
        )
        .unwrap();
        assert_eq!(wrapped, native);
    }

    #[test]
    fn description_schema_or_annotation_drift_makes_a_callable_tool_ineligible() {
        let description = "Read one reviewed record.";
        let schema = serde_json::json!({"type":"object"});
        let annotations = serde_json::json!({"readOnlyHint":true});
        let tool = CatalogTool {
            name: "read_record".to_owned(),
            description: description.to_owned(),
            effect: EffectClass::Read,
            state: CatalogState::Callable,
            schema_sha256: Some(
                super::super::protocol::ToolDescriptor {
                    name: "digest".to_owned(),
                    description: None,
                    input_schema: schema.clone(),
                    output_schema: None,
                    annotations: None,
                }
                .schema_digest()
                .unwrap(),
            ),
            annotation_sha256: super::super::protocol::ToolDescriptor {
                name: "digest".to_owned(),
                description: None,
                input_schema: serde_json::json!({"type":"object"}),
                output_schema: None,
                annotations: Some(annotations.clone()),
            }
            .annotation_digest()
            .unwrap(),
            description_sha256: sha256(description.as_bytes()),
            retired_for: BTreeSet::new(),
        };
        let descriptor = super::super::protocol::ToolDescriptor {
            name: tool.name.clone(),
            description: Some(description.to_owned()),
            input_schema: schema,
            output_schema: None,
            annotations: Some(annotations),
        };
        assert!(tool.matches_descriptor(&descriptor).unwrap());
        let mut drifted = descriptor;
        drifted.description = Some("Changed downstream words".to_owned());
        assert!(!tool.matches_descriptor(&drifted).unwrap());
        drifted.description = Some(description.to_owned());
        drifted.annotations = Some(serde_json::json!({"readOnlyHint":false}));
        assert!(!tool.matches_descriptor(&drifted).unwrap());
    }

    const GUIDE_TOOLS: [&str; 3] = [
        "compose_design_profile",
        "list_guide_flows",
        "get_guide_flow",
    ];

    /// SABOTAGE-MARKER: design_systems_guide_tools_are_retired_for_the_sakio_work_selector
    ///
    /// The three guide tools carry `retired_for: ["sakio-work"]` and nothing
    /// else in the package does; a selection without a selector, or under
    /// another selector, still sees all 34; the `sakio-work` selection sees
    /// 31 and cannot re-admit a guide tool by naming it.
    /// Arm: drop the `retired_for_selector` filter in `materialize` ⇒ red.
    #[test]
    fn design_systems_guide_tools_are_retired_for_the_sakio_work_selector() {
        let catalog = ToolCatalog::embedded().unwrap();
        let package = catalog
            .packages
            .iter()
            .find(|package| package.id == "design-systems")
            .expect("design-systems package is in the reviewed catalog");
        assert_eq!(package.tools.len(), 34);
        for tool in &package.tools {
            let expected = if GUIDE_TOOLS.contains(&tool.name.as_str()) {
                BTreeSet::from(["sakio-work".to_owned()])
            } else {
                BTreeSet::new()
            };
            assert_eq!(tool.retired_for, expected, "{}", tool.name);
        }

        let plain = PackageSelection {
            package: "design-systems".to_owned(),
            ..PackageSelection::default()
        };
        let all = package.materialize(&plain).unwrap();
        assert_eq!(all.allowed_tools.len(), 34);
        assert!(GUIDE_TOOLS
            .iter()
            .all(|name| all.allowed_tools.contains(*name)));

        let other = PackageSelection {
            selector: Some("codex".to_owned()),
            ..plain.clone()
        };
        assert_eq!(package.materialize(&other).unwrap().allowed_tools.len(), 34);

        let sakio_work = PackageSelection {
            selector: Some("sakio-work".to_owned()),
            ..plain.clone()
        };
        let narrowed = package.materialize(&sakio_work).unwrap();
        assert_eq!(narrowed.allowed_tools.len(), 31);
        assert!(GUIDE_TOOLS
            .iter()
            .all(|name| !narrowed.allowed_tools.contains(*name)));
        assert!(narrowed
            .reviewed_tools
            .iter()
            .all(|tool| !GUIDE_TOOLS.contains(&tool.name.as_str())));
        assert!(narrowed.tool_policies.len() == 31);

        let readmit = PackageSelection {
            allowed_tools: BTreeSet::from(["get_guide_flow".to_owned(), "get_system".to_owned()]),
            ..sakio_work.clone()
        };
        let error = package.materialize(&readmit).unwrap_err();
        assert!(format!("{error:#}").contains("retired"), "{error:#}");

        let invalid = PackageSelection {
            selector: Some("Not A Name".to_owned()),
            ..plain
        };
        assert!(package.materialize(&invalid).is_err());

        // The selector parses on a selection and the retirement on a tool.
        let parsed: PackageSelection =
            serde_json::from_str(r#"{"package":"design-systems","selector":"sakio-work"}"#)
                .unwrap();
        assert_eq!(parsed.selector.as_deref(), Some("sakio-work"));
        let mut bad_name = catalog.clone();
        bad_name.packages[0].tools[0].retired_for = BTreeSet::from(["Bad Name".to_owned()]);
        assert!(bad_name.validate().is_err());
    }

    /// SABOTAGE-MARKER: sakio_package_is_a_checkout_bound_stdio_recipe_with_pinned_effects
    ///
    /// The `sakio` package (alias `sakio-work`) is the stdio Work entry of a
    /// Sakio checkout bound as the workspace: `node` over the tracked entry
    /// script, cwd and the resolver shim both under `{workspace_root}`, ten
    /// reviewed tools with the write and exec sets pinned by name, and no
    /// retirement of its own. PLANNED, not callable: the pinned commit is
    /// the Sakio Work integration branch head, not yet on `bwllaming/sakio`
    /// main (manifest `state_reason`), so a selection refuses it until the
    /// branch lands and the pin is refreshed.
    /// Arms: reclassify `work_job` as read in the manifest ⇒ red; drop the
    /// manifest's `state: planned` ⇒ the state and refusal assertions red.
    #[test]
    fn sakio_package_is_a_checkout_bound_stdio_recipe_with_pinned_effects() {
        let catalog = ToolCatalog::embedded().unwrap();
        let package = catalog
            .recipe("sakio-work")
            .expect("the sakio package resolves by its native alias");
        assert_eq!(package.id, "sakio");
        assert_eq!(package.transport, Transport::Stdio);
        assert_eq!(package.command.as_deref(), Some("node"));
        assert_eq!(
            package.args,
            vec!["{workspace_root}/tooling/sakio-mcp/work-stdio.mjs".to_owned()]
        );
        assert_eq!(package.cwd.as_deref(), Some("{workspace_root}"));
        assert_eq!(
            package.env.get("SAKIO_CLI_BINARY").map(String::as_str),
            Some("{workspace_root}/.sakio/bin/sakio")
        );
        assert!(package.secret_env.is_empty() && package.secret_headers.is_empty());
        assert_eq!(
            package.source.commit,
            "4c21c891ae71144892669de84b0eeed9265ea4d1"
        );
        assert!(package.source.repository.ends_with("bwllaming/sakio"));
        assert_eq!(package.state, CatalogState::Planned);
        assert_eq!(package.tools.len(), 10);
        assert!(package.tools.iter().all(|tool| tool.retired_for.is_empty()));
        let by_effect = |effect: EffectClass| {
            package
                .tools
                .iter()
                .filter(|tool| tool.effect == effect)
                .map(|tool| tool.name.as_str())
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            by_effect(EffectClass::Write),
            BTreeSet::from(["work_start", "work_next", "work_submit", "work_control"])
        );
        assert_eq!(
            by_effect(EffectClass::Exec),
            BTreeSet::from(["work_check", "work_job"])
        );
        assert_eq!(
            by_effect(EffectClass::Read),
            BTreeSet::from([
                "work_prepare",
                "work_status",
                "material_resolve",
                "material_read"
            ])
        );
        assert!(package.allow_exec);
        // Planned ⇒ no launch may select it, under any selector.
        let refused = package
            .materialize(&PackageSelection {
                package: "sakio".to_owned(),
                selector: Some("sakio-work".to_owned()),
                ..PackageSelection::default()
            })
            .unwrap_err();
        assert!(
            refused.to_string().contains("is not callable"),
            "{refused:#}"
        );
    }
}
