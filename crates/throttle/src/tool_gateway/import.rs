//! Read-only native MCP configuration inventory.
//!
//! Replacement remains a separate, operator-confirmed operation. This scanner
//! never mutates a harness file and is intentionally useful before adoption.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use super::catalog::{normalized_launch_identity, ToolCatalog};
use super::registry::read_bounded_regular;
use super::registry::{CredentialRef, Transport};

const MAX_NATIVE_CONFIG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_IMPORT_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;
const IMPORT_RECEIPT_SCHEMA: &str = "throttle.tools.native-import";
const IMPORT_RECEIPT_VERSION: u32 = 1;

#[derive(Clone, Debug, Serialize)]
pub struct NativeMcpEntry {
    pub harness: String,
    pub scope: String,
    pub path: PathBuf,
    pub name: String,
    pub definition: Value,
    pub format: NativeConfigFormat,
    pub container: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeImportConflictVariant {
    pub harness: String,
    pub path: PathBuf,
    pub definition_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeImportConflict {
    pub harness: String,
    pub target_scope: String,
    pub name: String,
    pub variants: Vec<NativeImportConflictVariant>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeImportInventory {
    pub entries: Vec<NativeMcpEntry>,
    pub conflicts: Vec<NativeImportConflict>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeAdoptionProposal {
    pub inventory: NativeImportInventory,
    pub proposals: Vec<NativeEntryProposal>,
}

#[derive(Clone, Debug, Serialize)]
pub struct NativeEntryProposal {
    pub harness: String,
    pub scope: String,
    pub path: PathBuf,
    pub name: String,
    pub normalized_identity: Option<String>,
    pub matched_package: Option<String>,
    pub matched_family: Option<String>,
    pub duplicate_of: Option<String>,
    pub disposition: String,
    pub reason: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum NativeConfigFormat {
    Json,
    Toml,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ImportFileState {
    BackedUp,
    Replaced,
    Restored,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ImportRemoval {
    pub name: String,
    pub container: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ImportFileReceipt {
    pub original: PathBuf,
    pub backup: PathBuf,
    pub format: NativeConfigFormat,
    pub before_sha256: String,
    pub after_sha256: Option<String>,
    pub bytes: u64,
    pub mode: Option<u32>,
    pub removals: Vec<ImportRemoval>,
    pub state: ImportFileState,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ImportReceipt {
    pub schema: String,
    pub version: u32,
    pub operation_id: String,
    pub created_at_ms: u64,
    pub complete: bool,
    pub files: Vec<ImportFileReceipt>,
    #[serde(skip)]
    pub receipt_path: PathBuf,
}

pub fn scan(home: &Path, workspace: Option<&Path>) -> Result<Vec<NativeMcpEntry>> {
    let workspace = canonical_workspace(workspace)?;
    scan_canonical(home, workspace.as_deref())
}

fn scan_canonical(home: &Path, workspace: Option<&Path>) -> Result<Vec<NativeMcpEntry>> {
    let mut entries = Vec::new();
    scan_json(
        &home.join(".claude.json"),
        "claude-code",
        "user",
        &["mcpServers"],
        &mut entries,
    )?;
    scan_claude_local(&home.join(".claude.json"), &mut entries)?;
    scan_toml(
        &home.join(".codex/config.toml"),
        "codex",
        "user",
        &["mcp_servers"],
        &mut entries,
    )?;
    for path in [
        home.join(".config/opencode/opencode.json"),
        home.join(".config/opencode/config.json"),
    ] {
        scan_json(&path, "opencode", "user", &["mcp"], &mut entries)?;
    }
    scan_json(
        &home.join(".kimi/mcp.json"),
        "kimi",
        "user",
        &["mcpServers"],
        &mut entries,
    )?;
    if let Some(workspace) = workspace {
        scan_json(
            &workspace.join(".mcp.json"),
            "claude-code",
            "project",
            &["mcpServers"],
            &mut entries,
        )?;
        scan_json(
            &workspace.join(".cursor/mcp.json"),
            "cursor",
            "project",
            &["mcpServers"],
            &mut entries,
        )?;
        scan_toml(
            &workspace.join(".codex/config.toml"),
            "codex",
            "project",
            &["mcp_servers"],
            &mut entries,
        )?;
        scan_json(
            &workspace.join("opencode.json"),
            "opencode",
            "project",
            &["mcp"],
            &mut entries,
        )?;
        scan_json(
            &workspace.join(".vscode/mcp.json"),
            "vscode",
            "project",
            &["servers"],
            &mut entries,
        )?;
    }
    entries.sort_by(|a, b| {
        (&a.harness, &a.scope, &a.path, &a.name).cmp(&(&b.harness, &b.scope, &b.path, &b.name))
    });
    Ok(entries)
}

pub fn analyze(home: &Path, workspace: Option<&Path>) -> Result<NativeImportInventory> {
    let workspace = canonical_workspace(workspace)?;
    let entries = scan_canonical(home, workspace.as_deref())?;
    let workspace_target = workspace
        .map(|root| format!("workspace:{}", root.display()))
        .unwrap_or_else(|| "workspace:unspecified".to_owned());
    let mut groups: BTreeMap<(String, String, String), BTreeMap<String, Vec<&NativeMcpEntry>>> =
        BTreeMap::new();
    for entry in &entries {
        let target_scope = if entry.scope == "user" {
            "global".to_owned()
        } else if let Some(root) = entry.scope.strip_prefix("local:") {
            format!("overlay:{root}")
        } else {
            workspace_target.clone()
        };
        let digest = super::protocol::canonical_digest(&entry.definition)?;
        groups
            // A conflict is meaningful only inside one native consumer. The
            // same semantic name in Claude and Codex is two required client
            // attachments, not one shared configuration slot.
            .entry((entry.harness.clone(), target_scope, entry.name.clone()))
            .or_default()
            .entry(digest)
            .or_default()
            .push(entry);
    }
    let mut conflicts = groups
        .into_iter()
        .filter(|(_, variants)| variants.len() > 1)
        .map(
            |((harness, target_scope, name), variants)| NativeImportConflict {
                harness,
                target_scope,
                name,
                variants: variants
                    .into_iter()
                    .flat_map(|(definition_sha256, entries)| {
                        entries
                            .into_iter()
                            .map(move |entry| NativeImportConflictVariant {
                                harness: entry.harness.clone(),
                                path: entry.path.clone(),
                                definition_sha256: definition_sha256.clone(),
                            })
                    })
                    .collect(),
            },
        )
        .collect::<Vec<_>>();
    conflicts.sort_by(|a, b| {
        (&a.harness, &a.target_scope, &a.name).cmp(&(&b.harness, &b.target_scope, &b.name))
    });
    Ok(NativeImportInventory { entries, conflicts })
}

/// Detect package-owned matches and exact duplicate launch identities without
/// contacting a downstream or mutating native configuration. Unknown recipes
/// stay manual-review proposals; a repository config never becomes registry
/// authority merely because it was discovered here.
pub fn detect(home: &Path, workspace: Option<&Path>) -> Result<NativeAdoptionProposal> {
    let workspace = canonical_workspace(workspace)?;
    let inventory = analyze(home, workspace.as_deref())?;
    let catalog = ToolCatalog::embedded()?;
    let conflicted = inventory
        .conflicts
        .iter()
        .map(|conflict| {
            (
                conflict.harness.clone(),
                conflict.target_scope.clone(),
                conflict.name.clone(),
            )
        })
        .collect::<BTreeSet<_>>();
    let mut first_by_identity = BTreeMap::<(String, String, String), String>::new();
    let mut proposals = Vec::with_capacity(inventory.entries.len());
    for entry in &inventory.entries {
        let target_scope = if entry.scope == "user" {
            "global".to_owned()
        } else if let Some(root) = entry.scope.strip_prefix("local:") {
            format!("overlay:{root}")
        } else {
            workspace
                .as_deref()
                .map(|root| format!("workspace:{}", root.display()))
                .unwrap_or_else(|| "workspace:unspecified".to_owned())
        };
        let conflict = conflicted.contains(&(
            entry.harness.clone(),
            target_scope.clone(),
            entry.name.clone(),
        ));
        let normalized_identity = native_launch_identity(&entry.definition)?;
        let matched_recipe = normalized_identity.as_ref().and_then(|identity| {
            catalog
                .packages
                .iter()
                .find(|package| {
                    package.state.callable()
                        && package
                            .launch_identity()
                            .is_ok_and(|candidate| &candidate == identity)
                })
                .cloned()
        });
        let matched_package = matched_recipe.as_ref().map(|package| package.id.clone());
        let matched_family = matched_recipe
            .as_ref()
            .map(|package| package.family.clone());
        // Duplicate identity is consumer-local. Claude, Codex, Kimi and
        // opencode each need their own attachment; seeing the same launch in
        // two harnesses is not permission to remove either one.
        let duplicate_of = normalized_identity.as_ref().and_then(|identity| {
            first_by_identity.insert(
                (
                    entry.harness.clone(),
                    target_scope.clone(),
                    identity.clone(),
                ),
                entry.name.clone(),
            )
        });
        let (disposition, reason) = if entry.name == "throttle" {
            (
                "preserve".to_owned(),
                "the permanent Throttle attachment is never adopted as its own downstream"
                    .to_owned(),
            )
        } else if conflict {
            (
                "conflict".to_owned(),
                "the same target scope contains different definitions; resolve before adoption"
                    .to_owned(),
            )
        } else if let Some(prior) = duplicate_of.as_deref() {
            (
                "duplicate".to_owned(),
                format!(
                    "the same harness/scope already contains normalized implementation and authority binding '{prior}'"
                ),
            )
        } else if let Some(package) = matched_package.as_deref() {
            (
                "adoptable".to_owned(),
                format!(
                    "matches package-owned recipe '{package}'; schema parity is still required"
                ),
            )
        } else {
            (
                "manual-review".to_owned(),
                "no callable package-owned recipe matches; native bytes cannot define authority"
                    .to_owned(),
            )
        };
        proposals.push(NativeEntryProposal {
            harness: entry.harness.clone(),
            scope: entry.scope.clone(),
            path: entry.path.clone(),
            name: entry.name.clone(),
            normalized_identity,
            matched_package,
            matched_family,
            duplicate_of,
            disposition,
            reason,
        });
    }
    Ok(NativeAdoptionProposal {
        inventory,
        proposals,
    })
}

/// Verify that every selected entry has the permanent Throttle shim in the
/// same harness and scope. This is a pre-removal detector, not an installer:
/// absence or a stale bridge command refuses adoption.
pub fn verify_gateway_attachments(
    proposal: &NativeAdoptionProposal,
    selected: &[NativeMcpEntry],
    workspace_alias: Option<&str>,
) -> Result<()> {
    for entry in selected {
        let attachment = proposal
            .inventory
            .entries
            .iter()
            .find(|candidate| {
                candidate.name == "throttle"
                    && candidate.harness == entry.harness
                    && candidate.scope == entry.scope
            })
            .with_context(|| {
                format!(
                    "{} {} lacks the permanent Throttle attachment; reconcile client configs before adoption",
                    entry.harness, entry.scope
                )
            })?;
        if !is_gateway_attachment(attachment, workspace_alias)? {
            bail!(
                "{} {} has a stale or non-gateway 'throttle' entry; reconcile client configs before adoption",
                entry.harness,
                entry.scope
            );
        }
    }
    Ok(())
}

/// Select only the native scope the operator asked to adopt. Detection is
/// deliberately broader so it can report user/project/local inventory in one
/// view, but a workspace adoption must never sweep user or unrelated Claude
/// local entries, and a global adoption must never sweep project entries.
pub fn entry_in_adoption_scope(entry: &NativeMcpEntry, workspace: Option<&Path>) -> bool {
    match workspace {
        Some(root) => {
            entry.scope == "project"
                && entry
                    .path
                    .strip_prefix(root)
                    .is_ok_and(|relative| !relative.as_os_str().is_empty())
        }
        None => entry.scope == "user",
    }
}

/// Return whether a reported conflict blocks the requested adoption target.
/// Detection includes global and workspace inventory together, so an
/// unrelated global conflict must not prevent a workspace-only adoption (or
/// vice versa).
pub fn conflict_in_adoption_scope(
    conflict: &NativeImportConflict,
    workspace: Option<&Path>,
) -> bool {
    let target = workspace
        .map(|root| format!("workspace:{}", root.display()))
        .unwrap_or_else(|| "global".to_owned());
    conflict.target_scope == target
}

fn canonical_workspace(workspace: Option<&Path>) -> Result<Option<PathBuf>> {
    workspace
        .map(|root| {
            root.canonicalize()
                .with_context(|| format!("canonicalize workspace {}", root.display()))
        })
        .transpose()
}

fn is_gateway_attachment(entry: &NativeMcpEntry, workspace_alias: Option<&str>) -> Result<bool> {
    let mut argv = match entry.definition.get("command") {
        Some(Value::String(command)) => vec![command.clone()],
        Some(Value::Array(values)) => values
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(ToOwned::to_owned)
                    .context("Throttle attachment argv contains a non-string value")
            })
            .collect::<Result<Vec<_>>>()?,
        _ => return Ok(false),
    };
    if let Some(args) = entry.definition.get("args").and_then(Value::as_array) {
        argv.extend(
            args.iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(ToOwned::to_owned)
                        .context("Throttle attachment argv contains a non-string value")
                })
                .collect::<Result<Vec<_>>>()?,
        );
    }
    let Some(shim) = argv.iter().position(|arg| arg == "tool-shim") else {
        return Ok(false);
    };
    let tail = &argv[shim + 1..];
    let expected_attachment = match entry.harness.as_str() {
        "claude-code" => "claude",
        "codex" => "codex",
        "opencode" => "opencode",
        "kimi" => "kimi",
        _ => return Ok(false),
    };
    let attachment_ok = tail
        .windows(2)
        .any(|pair| pair[0] == "--attachment" && pair[1] == expected_attachment);
    let scope_ok = match workspace_alias {
        Some(alias) => tail
            .windows(2)
            .any(|pair| pair[0] == "--workspace" && pair[1] == alias),
        None => tail.iter().any(|arg| arg == "--global"),
    };
    Ok(attachment_ok && scope_ok)
}

fn native_launch_identity(definition: &Value) -> Result<Option<String>> {
    let transport = match definition.get("type").and_then(Value::as_str) {
        Some("http" | "sse") => Transport::Http,
        Some("stdio") | None if definition.get("command").is_some() => Transport::Stdio,
        Some(_) | None => return Ok(None),
    };
    let command = definition.get("command").and_then(Value::as_str);
    let args = definition
        .get("args")
        .and_then(Value::as_array)
        .map(|values| {
            values
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map(ToOwned::to_owned)
                        .context("native MCP argv contains a non-string value")
                })
                .collect::<Result<Vec<_>>>()
        })
        .transpose()?
        .unwrap_or_default();
    let url = definition
        .get("url")
        .or_else(|| definition.get("serverUrl"))
        .and_then(Value::as_str);
    let cwd = definition.get("cwd").and_then(Value::as_str);
    let env = definition
        .get("env")
        .and_then(Value::as_object)
        .map(|values| {
            values
                .iter()
                .filter_map(|(key, value)| {
                    value.as_str().map(|value| (key.clone(), value.to_owned()))
                })
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let no_secrets = BTreeMap::<String, CredentialRef>::new();
    normalized_launch_identity(
        transport,
        command,
        &args,
        url,
        cwd,
        &env,
        &no_secrets,
        &no_secrets,
        None,
    )
    .map(Some)
}

fn scan_json(
    path: &Path,
    harness: &str,
    scope: &str,
    container: &[&str],
    output: &mut Vec<NativeMcpEntry>,
) -> Result<()> {
    let Some(bytes) = read_bounded_regular(path, MAX_NATIVE_CONFIG_BYTES)? else {
        return Ok(());
    };
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("native MCP config {} is not UTF-8", path.display()))?;
    let document: Value = serde_json::from_str(text)
        .with_context(|| format!("parse native MCP config {}", path.display()))?;
    let Some(servers) = json_container(&document, container) else {
        return Ok(());
    };
    output.extend(servers.iter().map(|(name, definition)| NativeMcpEntry {
        harness: harness.to_owned(),
        scope: scope.to_owned(),
        path: path.to_owned(),
        name: name.clone(),
        definition: definition.clone(),
        format: NativeConfigFormat::Json,
        container: container.iter().map(|part| (*part).to_owned()).collect(),
    }));
    Ok(())
}

fn scan_claude_local(path: &Path, output: &mut Vec<NativeMcpEntry>) -> Result<()> {
    let Some(bytes) = read_bounded_regular(path, MAX_NATIVE_CONFIG_BYTES)? else {
        return Ok(());
    };
    let document: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse native MCP config {}", path.display()))?;
    let Some(projects) = document.get("projects").and_then(Value::as_object) else {
        return Ok(());
    };
    for (root, project) in projects {
        let Some(servers) = project.get("mcpServers").and_then(Value::as_object) else {
            continue;
        };
        for (name, definition) in servers {
            output.push(NativeMcpEntry {
                harness: "claude-code".to_owned(),
                scope: format!("local:{root}"),
                path: path.to_owned(),
                name: name.clone(),
                definition: definition.clone(),
                format: NativeConfigFormat::Json,
                container: vec!["projects".to_owned(), root.clone(), "mcpServers".to_owned()],
            });
        }
    }
    Ok(())
}

fn json_container<'a>(
    document: &'a Value,
    container: &[&str],
) -> Option<&'a serde_json::Map<String, Value>> {
    let mut current = document;
    for key in container {
        current = current.get(*key)?;
    }
    current.as_object()
}

fn scan_toml(
    path: &Path,
    harness: &str,
    scope: &str,
    container: &[&str],
    output: &mut Vec<NativeMcpEntry>,
) -> Result<()> {
    let Some(bytes) = read_bounded_regular(path, MAX_NATIVE_CONFIG_BYTES)? else {
        return Ok(());
    };
    let text = std::str::from_utf8(&bytes)
        .with_context(|| format!("native MCP config {} is not UTF-8", path.display()))?;
    let document: toml::Value = toml::from_str(text)
        .with_context(|| format!("parse native MCP config {}", path.display()))?;
    if container.len() != 1 {
        bail!("nested TOML MCP containers are not supported");
    }
    let Some(servers) = document.get(container[0]).and_then(toml::Value::as_table) else {
        return Ok(());
    };
    for (name, definition) in servers {
        output.push(NativeMcpEntry {
            harness: harness.to_owned(),
            scope: scope.to_owned(),
            path: path.to_owned(),
            name: name.clone(),
            definition: serde_json::to_value(definition)
                .context("convert native TOML MCP definition")?,
            format: NativeConfigFormat::Toml,
            container: container.iter().map(|part| (*part).to_owned()).collect(),
        });
    }
    Ok(())
}

/// Remove the scanned native entries only after every affected file has a
/// byte-identical, fsync'd backup and a durable recovery receipt. Registry
/// adoption and attachment parity are caller-owned preconditions; this
/// function is deliberately only the destructive half of the import.
pub fn replace_native_entries(
    entries: &[NativeMcpEntry],
    backup_root: &Path,
) -> Result<ImportReceipt> {
    if entries.is_empty() {
        bail!("native MCP import selected no entries");
    }
    let mut grouped: BTreeMap<PathBuf, Vec<NativeMcpEntry>> = BTreeMap::new();
    let mut locations = BTreeMap::<(PathBuf, Vec<String>, String), Value>::new();
    for entry in entries {
        if entry.name == "throttle" {
            bail!("native MCP import never removes the permanent 'throttle' attachment");
        }
        let key = (
            entry.path.clone(),
            entry.container.clone(),
            entry.name.clone(),
        );
        if let Some(existing) = locations.insert(key, entry.definition.clone()) {
            if existing != entry.definition {
                bail!(
                    "native MCP entry '{}' at {} has conflicting scanned definitions",
                    entry.name,
                    entry.path.display()
                );
            }
            continue;
        }
        grouped
            .entry(entry.path.clone())
            .or_default()
            .push(entry.clone());
    }

    let created_at_ms = crate::state::now_ms_pub();
    let operation_id = format!("{created_at_ms}-{}", uuid::Uuid::new_v4());
    let operation_dir = backup_root.join(&operation_id);
    create_private_directory(&operation_dir)?;
    let receipt_path = operation_dir.join("receipt.json");

    // Back up and verify every preimage before publishing the receipt that
    // authorizes the first removal. A backup failure therefore leaves every
    // native configuration untouched.
    let mut files = Vec::with_capacity(grouped.len());
    for (index, (path, selected)) in grouped.iter().enumerate() {
        let bytes = read_bounded_regular(path, MAX_NATIVE_CONFIG_BYTES)?
            .with_context(|| format!("native MCP config {} disappeared", path.display()))?;
        verify_selected_entries(&bytes, selected)?;
        let backup = operation_dir.join(format!("{index:04}.native"));
        write_new_private_file(&backup, &bytes)?;
        let verified = read_bounded_regular(&backup, MAX_NATIVE_CONFIG_BYTES)?
            .with_context(|| format!("native MCP backup {} disappeared", backup.display()))?;
        if verified != bytes {
            bail!(
                "native MCP backup {} failed byte-identical verification",
                backup.display()
            );
        }
        let format = selected[0].format;
        if selected.iter().any(|entry| entry.format != format) {
            bail!(
                "native MCP config {} was scanned with conflicting formats",
                path.display()
            );
        }
        // Compute and receipt the exact postimage before any native file is
        // touched. If the process crashes after rename but before the state
        // update, restore can still distinguish that planned postimage from a
        // later user edit and refuses to overwrite the latter.
        let replacement = remove_selected_entries(&bytes, selected)?;
        let mut removals = selected
            .iter()
            .map(|entry| ImportRemoval {
                name: entry.name.clone(),
                container: entry.container.clone(),
            })
            .collect::<Vec<_>>();
        removals.sort_by(|a, b| (&a.container, &a.name).cmp(&(&b.container, &b.name)));
        files.push(ImportFileReceipt {
            original: path.clone(),
            backup,
            format,
            before_sha256: sha256(&bytes),
            after_sha256: Some(sha256(&replacement)),
            bytes: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
            mode: file_mode(path)?,
            removals,
            state: ImportFileState::BackedUp,
        });
    }
    let mut receipt = ImportReceipt {
        schema: IMPORT_RECEIPT_SCHEMA.to_owned(),
        version: IMPORT_RECEIPT_VERSION,
        operation_id,
        created_at_ms,
        complete: false,
        files,
        receipt_path,
    };
    write_receipt(&receipt)?;

    for index in 0..receipt.files.len() {
        let selected = grouped
            .get(&receipt.files[index].original)
            .context("native MCP import grouping changed during replacement")?;
        let current =
            read_bounded_regular(&receipt.files[index].original, MAX_NATIVE_CONFIG_BYTES)?
                .with_context(|| {
                    format!(
                        "native MCP config {} disappeared after backup; restore with {}",
                        receipt.files[index].original.display(),
                        receipt.receipt_path.display()
                    )
                })?;
        if sha256(&current) != receipt.files[index].before_sha256 {
            bail!(
                "native MCP config {} changed after backup; no removal performed for it; restore prior prefixes with {}",
                receipt.files[index].original.display(),
                receipt.receipt_path.display()
            );
        }
        let replacement = remove_selected_entries(&current, selected)?;
        atomic_replace(
            &receipt.files[index].original,
            &replacement,
            receipt.files[index].mode,
        )?;
        verify_entries_absent(&replacement, selected)?;
        let persisted =
            read_bounded_regular(&receipt.files[index].original, MAX_NATIVE_CONFIG_BYTES)?
                .context("native MCP replacement disappeared after publication")?;
        if persisted != replacement {
            bail!(
                "native MCP replacement verification failed for {}; restore with {}",
                receipt.files[index].original.display(),
                receipt.receipt_path.display()
            );
        }
        let replacement_sha256 = sha256(&replacement);
        if receipt.files[index].after_sha256.as_deref() != Some(replacement_sha256.as_str()) {
            bail!(
                "native MCP replacement for {} does not match its pre-removal receipt",
                receipt.files[index].original.display()
            );
        }
        receipt.files[index].state = ImportFileState::Replaced;
        write_receipt(&receipt)?;
    }
    receipt.complete = true;
    write_receipt(&receipt)?;
    Ok(receipt)
}

/// Restore every preimage named by an import receipt. Once a replacement was
/// durably receipted, restore refuses to overwrite later user edits. A crash
/// before the per-file state update is recoverable because both the verified
/// preimage and planned postimage digest were durable before removal; the
/// `backed-up` spelling alone never authorizes an overwrite.
pub fn restore_native_entries(receipt_path: &Path) -> Result<ImportReceipt> {
    let mut receipt = load_receipt(receipt_path)?;
    for index in 0..receipt.files.len() {
        let file = &receipt.files[index];
        let backup = read_bounded_regular(&file.backup, MAX_NATIVE_CONFIG_BYTES)?
            .with_context(|| format!("native MCP backup {} is missing", file.backup.display()))?;
        if u64::try_from(backup.len()).unwrap_or(u64::MAX) != file.bytes
            || sha256(&backup) != file.before_sha256
        {
            bail!(
                "native MCP backup {} does not match its recovery receipt",
                file.backup.display()
            );
        }
        let current = read_bounded_regular(&file.original, MAX_NATIVE_CONFIG_BYTES)?;
        if current
            .as_deref()
            .is_some_and(|bytes| sha256(bytes) == file.before_sha256)
        {
            receipt.files[index].state = ImportFileState::Restored;
            write_receipt(&receipt)?;
            continue;
        }
        let expected = file
            .after_sha256
            .as_deref()
            .context("native MCP recovery receipt lacks its planned postimage digest")?;
        if current
            .as_deref()
            .is_none_or(|bytes| sha256(bytes) != expected)
        {
            bail!(
                "native MCP config {} changed after import; refusing to overwrite later edits",
                file.original.display()
            );
        }
        atomic_replace(&file.original, &backup, file.mode)?;
        let restored = read_bounded_regular(&file.original, MAX_NATIVE_CONFIG_BYTES)?
            .context("restored native MCP config disappeared")?;
        if restored != backup {
            bail!(
                "native MCP restore verification failed for {}",
                file.original.display()
            );
        }
        receipt.files[index].state = ImportFileState::Restored;
        write_receipt(&receipt)?;
    }
    receipt.complete = true;
    write_receipt(&receipt)?;
    Ok(receipt)
}

fn verify_selected_entries(bytes: &[u8], selected: &[NativeMcpEntry]) -> Result<()> {
    if selected.is_empty() {
        bail!("native MCP replacement selected an empty file group");
    }
    match selected[0].format {
        NativeConfigFormat::Json => {
            let document: Value = serde_json::from_slice(bytes).context("parse native MCP JSON")?;
            for entry in selected {
                let actual = json_value_at(&document, &entry.container, &entry.name)
                    .with_context(|| format!("native MCP entry '{}' disappeared", entry.name))?;
                if actual != &entry.definition {
                    bail!(
                        "native MCP entry '{}' changed since scan; rescan before import",
                        entry.name
                    );
                }
            }
        }
        NativeConfigFormat::Toml => {
            let document: toml::Value = std::str::from_utf8(bytes)
                .context("native MCP TOML is not UTF-8")?
                .parse()
                .context("parse native MCP TOML")?;
            for entry in selected {
                let actual = toml_value_at(&document, &entry.container, &entry.name)
                    .with_context(|| format!("native MCP entry '{}' disappeared", entry.name))?;
                if serde_json::to_value(actual)? != entry.definition {
                    bail!(
                        "native MCP entry '{}' changed since scan; rescan before import",
                        entry.name
                    );
                }
            }
        }
    }
    Ok(())
}

fn remove_selected_entries(bytes: &[u8], selected: &[NativeMcpEntry]) -> Result<Vec<u8>> {
    verify_selected_entries(bytes, selected)?;
    match selected[0].format {
        NativeConfigFormat::Json => {
            let mut document: Value = serde_json::from_slice(bytes)?;
            for entry in selected {
                let container =
                    json_container_mut(&mut document, &entry.container).with_context(|| {
                        format!("native MCP entry '{}' container disappeared", entry.name)
                    })?;
                if container.remove(&entry.name).is_none() {
                    bail!("native MCP entry '{}' disappeared", entry.name);
                }
            }
            let mut encoded = serde_json::to_vec_pretty(&document)?;
            encoded.push(b'\n');
            Ok(encoded)
        }
        NativeConfigFormat::Toml => {
            let text = std::str::from_utf8(bytes).context("native MCP TOML is not UTF-8")?;
            let mut document = text
                .parse::<toml_edit::DocumentMut>()
                .context("parse editable native MCP TOML")?;
            for entry in selected {
                let container = toml_edit_container_mut(&mut document, &entry.container)?;
                if container.remove(&entry.name).is_none() {
                    bail!("native MCP entry '{}' disappeared", entry.name);
                }
            }
            Ok(document.to_string().into_bytes())
        }
    }
}

fn verify_entries_absent(bytes: &[u8], selected: &[NativeMcpEntry]) -> Result<()> {
    match selected[0].format {
        NativeConfigFormat::Json => {
            let document: Value = serde_json::from_slice(bytes)?;
            for entry in selected {
                if json_value_at(&document, &entry.container, &entry.name).is_some() {
                    bail!("native MCP entry '{}' survived replacement", entry.name);
                }
            }
        }
        NativeConfigFormat::Toml => {
            let document: toml::Value = std::str::from_utf8(bytes)?.parse()?;
            for entry in selected {
                if toml_value_at(&document, &entry.container, &entry.name).is_some() {
                    bail!("native MCP entry '{}' survived replacement", entry.name);
                }
            }
        }
    }
    Ok(())
}

fn json_value_at<'a>(document: &'a Value, container: &[String], name: &str) -> Option<&'a Value> {
    let mut current = document;
    for key in container {
        current = current.get(key)?;
    }
    current.get(name)
}

fn json_container_mut<'a>(
    document: &'a mut Value,
    container: &[String],
) -> Option<&'a mut serde_json::Map<String, Value>> {
    let mut current = document;
    for key in container {
        current = current.get_mut(key)?;
    }
    current.as_object_mut()
}

fn toml_value_at<'a>(
    document: &'a toml::Value,
    container: &[String],
    name: &str,
) -> Option<&'a toml::Value> {
    let mut current = document;
    for key in container {
        current = current.get(key)?;
    }
    current.get(name)
}

fn toml_edit_container_mut<'a>(
    document: &'a mut toml_edit::DocumentMut,
    container: &[String],
) -> Result<&'a mut toml_edit::Table> {
    let mut table = document.as_table_mut();
    for key in container {
        table = table
            .get_mut(key)
            .and_then(toml_edit::Item::as_table_mut)
            .with_context(|| format!("native MCP TOML container '{}' disappeared", key))?;
    }
    Ok(table)
}

fn load_receipt(path: &Path) -> Result<ImportReceipt> {
    let bytes = read_bounded_regular(path, MAX_IMPORT_RECEIPT_BYTES)?
        .with_context(|| format!("native MCP import receipt {} is missing", path.display()))?;
    let mut receipt: ImportReceipt = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse native MCP import receipt {}", path.display()))?;
    if receipt.schema != IMPORT_RECEIPT_SCHEMA || receipt.version != IMPORT_RECEIPT_VERSION {
        bail!(
            "unsupported native MCP import receipt '{}', version {}",
            receipt.schema,
            receipt.version
        );
    }
    if receipt.files.is_empty() || receipt.files.len() > 256 {
        bail!("native MCP import receipt has an invalid file count");
    }
    receipt.receipt_path = path.to_owned();
    Ok(receipt)
}

fn write_receipt(receipt: &ImportReceipt) -> Result<()> {
    let mut bytes =
        serde_json::to_vec_pretty(receipt).context("encode native MCP import receipt")?;
    bytes.push(b'\n');
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_IMPORT_RECEIPT_BYTES {
        bail!("native MCP import receipt exceeds its bounded size");
    }
    atomic_private_replace(&receipt.receipt_path, &bytes)
}

fn create_private_directory(path: &Path) -> Result<()> {
    std::fs::create_dir_all(path)
        .with_context(|| format!("create native MCP import directory {}", path.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options
            .mode(0o600)
            .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("create native MCP backup {}", path.display()))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

fn atomic_private_replace(path: &Path, bytes: &[u8]) -> Result<()> {
    atomic_replace(path, bytes, Some(0o600))
}

fn atomic_replace(path: &Path, bytes: &[u8], mode: Option<u32>) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("native-mcp-config");
    let temp = parent.join(format!(
        ".{file_name}.throttle-import-{}.pending",
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(mode.unwrap_or(0o600))
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = options
            .open(&temp)
            .with_context(|| format!("create native MCP pending file {}", temp.display()))?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)
            .with_context(|| format!("publish native MCP config {}", path.display()))?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result
}

fn file_mode(path: &Path) -> Result<Option<u32>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        Ok(Some(
            std::fs::symlink_metadata(path)?.permissions().mode() & 0o777,
        ))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn test_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("tool-import-{label}-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn scanner_is_read_only_and_preserves_native_definitions() {
        let root = test_root("scan");
        let home = root.join("home");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::create_dir_all(workspace.join(".vscode")).unwrap();
        let codex = home.join(".codex/config.toml");
        let bytes = b"[mcp_servers.demo]\ncommand = \"demo\"\nargs = [\"serve\"]\n";
        std::fs::write(&codex, bytes).unwrap();
        std::fs::write(
            workspace.join(".mcp.json"),
            r#"{"mcpServers":{"other":{"type":"http","url":"https://example.test/mcp"}}}"#,
        )
        .unwrap();
        std::fs::write(
            workspace.join(".vscode/mcp.json"),
            r#"{"servers":{"editor":{"type":"stdio","command":"editor"}}}"#,
        )
        .unwrap();
        let entries = scan(&home, Some(&workspace)).unwrap();
        assert_eq!(entries.len(), 3);
        assert_eq!(std::fs::read(&codex).unwrap(), bytes);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn scanner_uses_verified_kimi_store_and_claude_local_projects() {
        let root = test_root("locations");
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".kimi")).unwrap();
        std::fs::create_dir_all(home.join(".kimi-code")).unwrap();
        std::fs::write(
            home.join(".kimi/mcp.json"),
            r#"{"mcpServers":{"current":{"command":"current"}}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".kimi-code/mcp.json"),
            r#"{"mcpServers":{"stale":{"command":"stale"}}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".claude.json"),
            r#"{"projects":{"/repo":{"mcpServers":{"local":{"command":"local"}}}}}"#,
        )
        .unwrap();

        let entries = scan(&home, None).unwrap();
        assert!(entries
            .iter()
            .any(|entry| entry.harness == "kimi" && entry.name == "current"));
        assert!(entries.iter().any(|entry| {
            entry.harness == "claude-code" && entry.scope == "local:/repo" && entry.name == "local"
        }));
        assert!(!entries.iter().any(|entry| entry.name == "stale"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn inventory_surfaces_same_harness_scope_definition_conflicts() {
        let root = test_root("conflicts");
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".config/opencode")).unwrap();
        std::fs::write(
            home.join(".config/opencode/opencode.json"),
            r#"{"mcp":{"shared":{"command":"one"}}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".config/opencode/config.json"),
            r#"{"mcp":{"shared":{"command":"two"}}}"#,
        )
        .unwrap();
        let inventory = analyze(&home, None).unwrap();
        assert_eq!(inventory.entries.len(), 2);
        assert_eq!(inventory.conflicts.len(), 1);
        assert_eq!(inventory.conflicts[0].harness, "opencode");
        assert_eq!(inventory.conflicts[0].target_scope, "global");
        assert_eq!(inventory.conflicts[0].name, "shared");
        assert_eq!(inventory.conflicts[0].variants.len(), 2);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn duplicate_detection_is_harness_local_and_throttle_is_never_adopted() {
        let root = test_root("duplicate-scope");
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers":{"throttle":{"command":"throttle","args":["tool-shim","--attachment","claude","--global"]},"shared":{"command":"same","args":["serve"]}}}"#,
        )
        .unwrap();
        std::fs::write(
            home.join(".codex/config.toml"),
            "[mcp_servers.throttle]\ncommand = \"throttle\"\nargs = [\"tool-shim\", \"--attachment\", \"codex\", \"--global\"]\n\n[mcp_servers.shared]\ncommand = \"same\"\nargs = [\"serve\"]\n",
        )
        .unwrap();

        let detected = detect(&home, None).unwrap();
        assert!(
            detected.inventory.conflicts.is_empty(),
            "different harnesses must not be collapsed into one conflict scope"
        );
        assert!(detected
            .proposals
            .iter()
            .filter(|proposal| proposal.name == "shared")
            .all(|proposal| proposal.disposition == "manual-review"));
        assert!(detected
            .proposals
            .iter()
            .filter(|proposal| proposal.name == "throttle")
            .all(|proposal| proposal.disposition == "preserve"));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn adoption_scope_never_mixes_user_project_or_claude_local_entries() {
        let root = test_root("adoption-scope");
        let workspace = root.join("workspace");
        let other = root.join("other");
        let user = NativeMcpEntry {
            harness: "codex".to_owned(),
            scope: "user".to_owned(),
            path: root.join("home/.codex/config.toml"),
            name: "user-tool".to_owned(),
            definition: json!({"command":"user-tool"}),
            format: NativeConfigFormat::Toml,
            container: vec!["mcp_servers".to_owned()],
        };
        let project = NativeMcpEntry {
            scope: "project".to_owned(),
            path: workspace.join(".codex/config.toml"),
            name: "project-tool".to_owned(),
            ..user.clone()
        };
        let other_project = NativeMcpEntry {
            path: other.join(".codex/config.toml"),
            name: "other-project-tool".to_owned(),
            ..project.clone()
        };
        let local = NativeMcpEntry {
            harness: "claude-code".to_owned(),
            scope: format!("local:{}", workspace.display()),
            path: root.join("home/.claude.json"),
            name: "local-tool".to_owned(),
            definition: json!({"command":"local-tool"}),
            format: NativeConfigFormat::Json,
            container: vec!["projects".to_owned()],
        };

        assert!(entry_in_adoption_scope(&user, None));
        assert!(!entry_in_adoption_scope(&project, None));
        assert!(entry_in_adoption_scope(&project, Some(&workspace)));
        assert!(!entry_in_adoption_scope(&user, Some(&workspace)));
        assert!(!entry_in_adoption_scope(&other_project, Some(&workspace)));
        assert!(!entry_in_adoption_scope(&local, Some(&workspace)));

        let global_conflict = NativeImportConflict {
            harness: "codex".to_owned(),
            target_scope: "global".to_owned(),
            name: "shared".to_owned(),
            variants: Vec::new(),
        };
        let workspace_conflict = NativeImportConflict {
            target_scope: format!("workspace:{}", workspace.display()),
            ..global_conflict.clone()
        };
        assert!(conflict_in_adoption_scope(&global_conflict, None));
        assert!(!conflict_in_adoption_scope(
            &global_conflict,
            Some(&workspace)
        ));
        assert!(conflict_in_adoption_scope(
            &workspace_conflict,
            Some(&workspace)
        ));
    }

    #[test]
    fn attachment_detector_refuses_bridge_or_cross_harness_sabotage() {
        let root = test_root("attachment-parity");
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers":{"throttle":{"command":"throttle","args":["tool-shim","--attachment","claude","--global"]},"demo":{"command":"demo"}}}"#,
        )
        .unwrap();
        let proposal = detect(&home, None).unwrap();
        let selected = proposal
            .inventory
            .entries
            .iter()
            .filter(|entry| entry.name == "demo")
            .cloned()
            .collect::<Vec<_>>();
        verify_gateway_attachments(&proposal, &selected, None).unwrap();

        std::fs::write(
            home.join(".claude.json"),
            r#"{"mcpServers":{"throttle":{"command":"throttle","args":["bridge","mcp","--caller","claude"]},"demo":{"command":"demo"}}}"#,
        )
        .unwrap();
        let sabotaged = detect(&home, None).unwrap();
        let selected = sabotaged
            .inventory
            .entries
            .iter()
            .filter(|entry| entry.name == "demo")
            .cloned()
            .collect::<Vec<_>>();
        assert!(verify_gateway_attachments(&sabotaged, &selected, None).is_err());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn import_replace_and_restore_are_byte_identical_across_json_and_toml() {
        let root = test_root("roundtrip");
        let home = root.join("home");
        let workspace = root.join("workspace");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        std::fs::create_dir_all(&workspace).unwrap();
        let codex = home.join(".codex/config.toml");
        let claude = workspace.join(".mcp.json");
        let codex_before = b"title = \"preserve\"\n\n[mcp_servers.keep]\ncommand = \"keep\"\n\n[mcp_servers.remove]\ncommand = \"remove\"\nargs = [\"serve\"]\n";
        let claude_before = br#"{
  "custom": "preserve",
  "mcpServers": {
    "keep": {"command": "keep"},
    "remove": {"command": "remove", "args": ["serve"]}
  }
}
"#;
        std::fs::write(&codex, codex_before).unwrap();
        std::fs::write(&claude, claude_before).unwrap();
        let entries = scan(&home, Some(&workspace)).unwrap();
        let selected = entries
            .into_iter()
            .filter(|entry| entry.name == "remove")
            .collect::<Vec<_>>();
        assert_eq!(selected.len(), 2);

        let receipt = replace_native_entries(&selected, &root.join("backups")).unwrap();
        assert!(receipt.complete);
        assert!(receipt
            .files
            .iter()
            .all(|file| file.state == ImportFileState::Replaced));
        assert!(!std::fs::read_to_string(&codex)
            .unwrap()
            .contains("mcp_servers.remove"));
        assert!(
            serde_json::from_slice::<Value>(&std::fs::read(&claude).unwrap()).unwrap()
                ["mcpServers"]
                .get("remove")
                .is_none()
        );

        let restored = restore_native_entries(&receipt.receipt_path).unwrap();
        assert!(restored
            .files
            .iter()
            .all(|file| file.state == ImportFileState::Restored));
        assert_eq!(std::fs::read(&codex).unwrap(), codex_before);
        assert_eq!(std::fs::read(&claude).unwrap(), claude_before);
        // Restore is idempotent and still verifies every retained backup.
        restore_native_entries(&receipt.receipt_path).unwrap();
        assert_eq!(std::fs::read(&codex).unwrap(), codex_before);
        assert_eq!(std::fs::read(&claude).unwrap(), claude_before);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn backup_failure_or_scan_drift_cannot_remove_a_native_entry() {
        let root = test_root("refusal");
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let codex = home.join(".codex/config.toml");
        let before = b"[mcp_servers.demo]\ncommand = \"demo\"\n";
        std::fs::write(&codex, before).unwrap();
        let entries = scan(&home, None).unwrap();

        let blocked = root.join("not-a-directory");
        std::fs::write(&blocked, b"blocked").unwrap();
        assert!(replace_native_entries(&entries, &blocked).is_err());
        assert_eq!(std::fs::read(&codex).unwrap(), before);

        let changed = b"[mcp_servers.demo]\ncommand = \"changed\"\n";
        std::fs::write(&codex, changed).unwrap();
        assert!(replace_native_entries(&entries, &root.join("backups")).is_err());
        assert_eq!(std::fs::read(&codex).unwrap(), changed);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn restore_refuses_to_overwrite_post_import_user_edits() {
        let root = test_root("later-edit");
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let codex = home.join(".codex/config.toml");
        std::fs::write(&codex, "[mcp_servers.demo]\ncommand = \"demo\"\n").unwrap();
        let entries = scan(&home, None).unwrap();
        let receipt = replace_native_entries(&entries, &root.join("backups")).unwrap();
        std::fs::write(&codex, "custom = \"later\"\n").unwrap();
        let error = restore_native_entries(&receipt.receipt_path)
            .unwrap_err()
            .to_string();
        assert!(error.contains("refusing to overwrite later edits"));
        assert_eq!(
            std::fs::read_to_string(&codex).unwrap(),
            "custom = \"later\"\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn pre_removal_postimage_receipt_protects_the_crash_prefix_from_later_edits() {
        let root = test_root("crash-prefix-edit");
        let home = root.join("home");
        std::fs::create_dir_all(home.join(".codex")).unwrap();
        let codex = home.join(".codex/config.toml");
        std::fs::write(&codex, "[mcp_servers.demo]\ncommand = \"demo\"\n").unwrap();
        let entries = scan(&home, None).unwrap();
        let mut receipt = replace_native_entries(&entries, &root.join("backups")).unwrap();

        // Recreate the exact crash window: rename completed but the file-state
        // receipt did not advance from BackedUp. The planned postimage digest
        // was already durable before rename and remains the only safe restore
        // predecessor.
        receipt.complete = false;
        receipt.files[0].state = ImportFileState::BackedUp;
        write_receipt(&receipt).unwrap();
        std::fs::write(&codex, "custom = \"later\"\n").unwrap();

        let error = restore_native_entries(&receipt.receipt_path)
            .unwrap_err()
            .to_string();
        assert!(error.contains("refusing to overwrite later edits"));
        assert_eq!(
            std::fs::read_to_string(&codex).unwrap(),
            "custom = \"later\"\n"
        );
        let _ = std::fs::remove_dir_all(root);
    }
}
