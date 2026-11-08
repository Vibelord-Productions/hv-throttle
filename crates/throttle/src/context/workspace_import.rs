//! Workspace terminal-manifest import coordinator (SR2/Wave 7, plan
//! `docs/plans/workspace-session-registry-native-resume.md` §6.2, receipt
//! model `docs/master-datamodel.md` §8.2.3 DM-WORKSPACE-IMPORT-RECEIPT v1).
//!
//! The coordinator composes existing machinery and owns none of it:
//!
//! - workspace identity comes from `tool_gateway::registry::WorkspaceBinding`
//!   (`bind_workspace` for a new root; a replacement clone at the same path
//!   fails `still_matches` and REFUSES with the rebind pointer);
//! - the annotated manifest comes from `crate::context::manifest`
//!   (`read_manifest`; every schema/field refusal propagates typed; a
//!   missing or unannotated manifest is a "nothing to import" success);
//! - native MCP inventory is `tool_gateway::import::analyze` — REPORT ONLY,
//!   adoption stays with `tools adopt` (§6.2 step 4);
//! - managed observer/adapter reconciliation reuses the existing adapter
//!   plans plus the `client_config` receipt engine, gated exactly like
//!   setup on `[context] enabled`;
//! - terminal-binding rows land through
//!   `ContextStore::apply_terminal_manifest`, and the run journal through
//!   `ContextStore::record_import_run` (`started` before the first store
//!   mutation, terminal `completed`/`failed` after);
//! - tmux liveness is a projection built from `tmux_topology` enumeration
//!   versus the DECLARED socket/session names — import succeeds with no
//!   tmux server running and writes nothing daemon-side (§6.2 step 9).
//!
//! **Store-write exception (the second documented bounded CLI write).** The
//! CLI process never holds the context store's write connection, with two
//! documented exceptions: `sessions rename`, and THIS coordinator's apply
//! phase, which opens the full store read-write for terminal-binding rows.
//! Import is an explicit, rare operator action; WAL serializes the write
//! with the daemon's ingest actor and `busy_timeout=5000` bounds the wait
//! (the same discipline `ContextStore::open` applies for the daemon).
//! Dry-run and the read verbs never open the write connection.
//!
//! SQLite, registry JSON, and client-config files cannot share one atomic
//! transaction (§6.2 closing note). The composite receipt is therefore
//! written BEFORE the first mutation with every step `planned`, rewritten
//! atomically (temp + rename + parent sync) as steps land, and completed
//! only after the last step — resumable two-phase repair, never a claimed
//! global atomicity.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use rusqlite::OptionalExtension as _;
use serde::{Deserialize, Serialize};

use crate::context::manifest::{
    self, ManifestAnnotations, ManifestError, ParsedManifest, MANIFEST_RELPATH,
};
use crate::context::store::{ContextStore, ImportRunRecord, ImportRunState, StoreError};
use crate::tool_gateway::registry::{read_bounded_regular, RegistryStateStore, WorkspaceBinding};

/// Receipt identity (`receipt.json` inside `<receipt_root>/<import_id>/`).
pub const WORKSPACE_IMPORT_RECEIPT_SCHEMA: &str = "throttle.workspace-import";
pub const WORKSPACE_IMPORT_RECEIPT_VERSION: u32 = 1;
/// Directory name under the per-user data dir holding one directory per
/// import operation (mirrors `client-config-receipts`).
pub const WORKSPACE_IMPORT_RECEIPT_DIR: &str = "workspace-import-receipts";

const MAX_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;

/// Receipt step names, in apply order. They double as
/// `workspace_import_runs.error_code` values on a failed run, so they stay
/// inside the store's `[a-z0-9._-]` error-code charset.
pub const STEP_WORKSPACE_BINDING: &str = "workspace-binding";
pub const STEP_TERMINAL_MANIFEST: &str = "terminal-manifest";
pub const STEP_CLIENT_CONFIG: &str = "client-config";
pub const STEP_IMPORT_RUN: &str = "import-run";

/// Coordinator failure taxonomy. `Refusal` is exit-3 material (the CLI maps
/// it onto `InvariantRefusal`); `Failure` is an ordinary operational error.
#[derive(Debug)]
pub enum ImportError {
    Refusal(String),
    Failure(anyhow::Error),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Refusal(msg) => f.write_str(msg),
            Self::Failure(error) => write!(f, "{error:#}"),
        }
    }
}

impl std::error::Error for ImportError {}

/// Store errors during apply: `InvalidInput` is the store refusing an
/// invariant (tombstone repurpose and friends) and maps to exit 3; every
/// other shape is operational.
fn map_store_error(error: StoreError) -> ImportError {
    match error {
        StoreError::InvalidInput(msg) => ImportError::Refusal(msg),
        other => ImportError::Failure(anyhow::anyhow!("{other}")),
    }
}

fn failure(error: impl std::fmt::Display) -> ImportError {
    ImportError::Failure(anyhow::anyhow!("{error}"))
}

// ---------------------------------------------------------------------------
// DM-WORKSPACE-IMPORT-RECEIPT v1
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum StepState {
    Planned,
    Applied,
    Failed,
    Skipped,
}

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ReceiptStep {
    pub name: String,
    pub state: StepState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// The composite import receipt. Written with every step `planned` BEFORE
/// the first mutation, rewritten atomically as steps land, completed only
/// after the final step (plan §6.2 steps 7/10).
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ImportReceipt {
    pub schema: String,
    pub version: u32,
    pub import_id: String,
    pub workspace_key: String,
    pub manifest_sha256: String,
    pub steps: Vec<ReceiptStep>,
    /// Operation id of the nested `throttle.client-config` receipt, when the
    /// managed-config step applied anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_config_receipt: Option<String>,
    pub started_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub completed_ms: Option<u64>,
    #[serde(skip, default)]
    pub receipt_path: PathBuf,
}

// ---------------------------------------------------------------------------
// Plan and report shapes
// ---------------------------------------------------------------------------

/// Digest-derived terminal-binding plan (§6.2 step 3): manifest entries
/// versus the store's current rows and tombstones. Mirrors the store's
/// `ManifestApplyReport` classification, computed read-only so dry-run can
/// render it without a write connection.
#[derive(Clone, Debug, Default, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BindingPlan {
    pub adds: Vec<String>,
    pub updates: Vec<String>,
    /// Retired ids re-added with the SAME entry digest: an explicit
    /// restoration, the one permitted tombstone re-activation (plan §4.2).
    pub restores: Vec<String>,
    pub retires: Vec<String>,
    pub unchanged: Vec<String>,
}

impl BindingPlan {
    pub fn is_empty(&self) -> bool {
        self.adds.is_empty()
            && self.updates.is_empty()
            && self.restores.is_empty()
            && self.retires.is_empty()
    }

    fn summary(&self) -> String {
        format!(
            "{} add, {} update, {} restore, {} retire, {} unchanged",
            self.adds.len(),
            self.updates.len(),
            self.restores.len(),
            self.retires.len(),
            self.unchanged.len()
        )
    }
}

/// One declared terminal for the liveness projection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeclaredTerminal {
    pub binding_id: String,
    pub socket_name: String,
    pub session_name: String,
}

/// Liveness of one declared binding against the live tmux enumeration.
/// Purely a projection: absence of tmux is a report line, never a failure.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct BindingLiveness {
    pub binding_id: String,
    pub socket_name: String,
    pub session_name: String,
    pub socket_live: bool,
    pub session_present: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceInfo {
    pub alias: String,
    pub workspace_key: String,
    pub root: PathBuf,
    pub newly_bound: bool,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestInfo {
    pub annotated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_relpath: Option<String>,
    /// Terminals present in the extension's array without an annotation.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub unannotated_terminals: Vec<String>,
    /// True when any binding still uses the deprecated per-terminal form.
    pub deprecated_inplace: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Read-only native MCP inventory summary (§6.2 step 4). Counts only:
/// the full inventory stays with `tools import`, adoption with `tools adopt`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct McpInventorySummary {
    pub entries: usize,
    pub conflicts: usize,
    pub note: &'static str,
}

/// The complete typed import report — the dry-run output is exactly this
/// with `applied: false` and no receipt (§6.2 step 6).
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ImportReport {
    pub workspace: WorkspaceInfo,
    pub manifest: ManifestInfo,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_manifest_sha256: Option<String>,
    pub plan: BindingPlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mcp_inventory: Option<McpInventorySummary>,
    pub client_config_planned: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_config_receipt: Option<String>,
    pub tmux: Vec<BindingLiveness>,
    pub dry_run: bool,
    pub applied: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub import_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub receipt_path: Option<PathBuf>,
    pub steps: Vec<ReceiptStep>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Everything the coordinator needs from its caller. All roots are explicit
/// so tests inject temp dirs; the CLI wrapper is the only place real dirs
/// resolve. The clock and the live-tmux projection are injected for the same
/// reason (clock rule: wall time is read once at the CLI edge).
pub struct ImportEnv<'a> {
    pub registry: &'a RegistryStateStore,
    /// Per-user context-store directory (`<state-dir>/context/<user>`).
    pub context_dir: PathBuf,
    /// `<data-dir>/workspace-import-receipts`.
    pub receipt_root: PathBuf,
    /// `<data-dir>/client-config-receipts` (the nested receipt's root).
    pub client_config_root: PathBuf,
    pub home: PathBuf,
    /// Managed observer binary for the adapter plans.
    pub observer_bin: PathBuf,
    /// Mirror of setup's gating: observer/adapter reconciliation is staged
    /// only when `[context] enabled` is set.
    pub context_enabled: bool,
    /// Live tmux projection: socket name to the session names present on it.
    pub live_tmux: BTreeMap<String, BTreeSet<String>>,
    pub now_ms: u64,
}

/// Options of one `tools workspace import` invocation.
pub struct ImportOptions {
    pub root: PathBuf,
    pub alias: Option<String>,
    pub dry_run: bool,
}

// ---------------------------------------------------------------------------
// Entry points
// ---------------------------------------------------------------------------

/// Run the staged import transaction (plan §6.2 steps 1-10). `rng` feeds the
/// import-id ULID only; the caller probes entropy first (ingest discipline).
pub fn import(
    env: &ImportEnv<'_>,
    opts: &ImportOptions,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<ImportReport, ImportError> {
    let resolved = resolve_workspace(env, opts)?;
    // Step 2: bounded manifest read. Refusals propagate typed; a missing or
    // unannotated manifest is "nothing to import", and the reader never
    // rewrites the file (annotation is the separate offline tool).
    let source = match manifest::read_manifest(&resolved.binding.canonical_root) {
        Ok(ParsedManifest::Annotated(annotations)) => ImportSource::Annotated(annotations),
        Ok(ParsedManifest::Unannotated) => ImportSource::Nothing(format!(
            "nothing to import: {MANIFEST_RELPATH} carries no throttle annotation — propose \
             one with `scripts/propose-terminal-annotations.py`, review it (plan §4.3), then \
             re-run import"
        )),
        Err(ManifestError::Missing(path)) => ImportSource::Nothing(format!(
            "nothing to import: {} does not exist",
            path.display()
        )),
        Err(error) => return Err(ImportError::Refusal(error.to_string())),
    };
    execute(env, opts, resolved, source, rng, None)
}

/// Restore report for `tools workspace restore`.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WorkspaceRestoreReport {
    pub import_id: String,
    pub workspace_key: String,
    /// Nested client-config restore outcome (`None` when the import applied
    /// no managed-config step).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_config: Option<crate::client_config::RestoreReport>,
    /// DB-side changes are REPORTED, not auto-reverted: terminal-binding
    /// restoration is retire/re-activate through a fresh import of the prior
    /// manifest revision (§6.2 step 8).
    pub database: Vec<String>,
}

/// Restore the nested client-config receipt of one completed import and
/// report (never auto-revert) the DB-side binding changes. An incomplete
/// receipt refuses: its steps are repair material for a re-run import, not
/// a restorable postimage set.
pub fn restore(
    receipt_path: &Path,
    client_config_root: &Path,
) -> Result<WorkspaceRestoreReport, ImportError> {
    let receipt = load_receipt(receipt_path)?;
    if receipt.completed_ms.is_none() {
        return Err(ImportError::Refusal(format!(
            "workspace-import receipt {} is incomplete; restore refuses — repair by re-running \
             `throttle tools workspace import`",
            receipt_path.display()
        )));
    }
    let client_config = match &receipt.client_config_receipt {
        Some(operation_id) => {
            let nested = client_config_root.join(operation_id).join("receipt.json");
            Some(crate::client_config::restore(&nested).map_err(failure)?)
        }
        None => None,
    };
    let mut database = vec![
        "terminal-binding rows are not auto-reverted; restore DB state by re-importing the \
         prior manifest revision (retire/re-activate, plan §6.2 step 8)"
            .to_owned(),
    ];
    for step in &receipt.steps {
        let state = match step.state {
            StepState::Planned => "planned",
            StepState::Applied => "applied",
            StepState::Failed => "failed",
            StepState::Skipped => "skipped",
        };
        match &step.detail {
            Some(detail) => database.push(format!("step {}: {state} ({detail})", step.name)),
            None => database.push(format!("step {}: {state}", step.name)),
        }
    }
    Ok(WorkspaceRestoreReport {
        import_id: receipt.import_id,
        workspace_key: receipt.workspace_key,
        client_config,
        database,
    })
}

/// Load and validate one workspace-import receipt.
pub fn load_receipt(path: &Path) -> Result<ImportReceipt, ImportError> {
    let bytes = read_bounded_regular(path, MAX_RECEIPT_BYTES)
        .map_err(ImportError::Failure)?
        .ok_or_else(|| {
            ImportError::Failure(anyhow::anyhow!(
                "workspace-import receipt {} does not exist",
                path.display()
            ))
        })?;
    let mut receipt: ImportReceipt = serde_json::from_slice(&bytes).map_err(|error| {
        ImportError::Failure(anyhow::anyhow!(
            "parse workspace-import receipt {}: {error}",
            path.display()
        ))
    })?;
    if receipt.schema != WORKSPACE_IMPORT_RECEIPT_SCHEMA
        || receipt.version != WORKSPACE_IMPORT_RECEIPT_VERSION
    {
        return Err(ImportError::Failure(anyhow::anyhow!(
            "unsupported workspace-import receipt '{}', version {}",
            receipt.schema,
            receipt.version
        )));
    }
    receipt.receipt_path = path.to_owned();
    Ok(receipt)
}

// ---------------------------------------------------------------------------
// tmux liveness projection (§6.2 step 9)
// ---------------------------------------------------------------------------

/// ONE bounded enumeration of this uid's live tmux servers: socket name to
/// the set of session names present. Reuses `tmux_topology`'s 500 ms-bounded
/// per-socket runner; dead sockets vanish silently (liveness is best-effort
/// projection, never authority).
pub fn live_tmux_sessions() -> BTreeMap<String, BTreeSet<String>> {
    let mut live = BTreeMap::new();
    let Some(dir) = crate::tmux_topology::tmux_socket_dir() else {
        return live;
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return live;
    };
    for entry in entries.flatten() {
        #[cfg(unix)]
        let is_socket = entry
            .file_type()
            .map(|t| std::os::unix::fs::FileTypeExt::is_socket(&t))
            .unwrap_or(false);
        #[cfg(not(unix))]
        let is_socket = false;
        if !is_socket {
            continue;
        }
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()).map(str::to_owned) else {
            continue;
        };
        if let Some(out) = crate::tmux_topology::run_tmux_list_panes(&path) {
            let sessions = out
                .lines()
                .filter_map(|line| line.split('\t').next())
                .filter(|session| !session.is_empty())
                .map(str::to_owned)
                .collect::<BTreeSet<String>>();
            live.insert(name, sessions);
        }
    }
    live
}

/// Match declared `(socketName, sessionName)` pairs against the live
/// enumeration. Pure so the report is table-testable without tmux.
pub fn binding_liveness(
    declared: &[DeclaredTerminal],
    live: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<BindingLiveness> {
    declared
        .iter()
        .map(|terminal| {
            let sessions = live.get(&terminal.socket_name);
            BindingLiveness {
                binding_id: terminal.binding_id.clone(),
                socket_name: terminal.socket_name.clone(),
                session_name: terminal.session_name.clone(),
                socket_live: sessions.is_some(),
                session_present: sessions.is_some_and(|s| s.contains(&terminal.session_name)),
            }
        })
        .collect()
}

// ---------------------------------------------------------------------------
// Internals
// ---------------------------------------------------------------------------

enum ImportSource {
    /// Missing or unannotated manifest: "nothing to import" success.
    Nothing(String),
    Annotated(ManifestAnnotations),
}

#[derive(Debug)]
struct ResolvedWorkspace {
    binding: WorkspaceBinding,
    newly_bound: bool,
}

/// §6.2 step 1: canonicalize the root and resolve or PREPARE (never persist
/// here) its workspace binding. A replacement clone at the same path fails
/// `still_matches` and refuses with the rebind pointer.
fn resolve_workspace(
    env: &ImportEnv<'_>,
    opts: &ImportOptions,
) -> Result<ResolvedWorkspace, ImportError> {
    let state = env.registry.load().map_err(ImportError::Failure)?;
    let prospective = WorkspaceBinding::from_root(&opts.root, opts.alias.as_deref())
        .map_err(ImportError::Failure)?;
    if let Some(existing) = state
        .workspaces
        .iter()
        .find(|workspace| workspace.workspace_key == prospective.workspace_key)
    {
        let matches = existing.still_matches().map_err(ImportError::Failure)?;
        if !matches {
            return Err(ImportError::Refusal(format!(
                "workspace '{}' at {} was replaced (file identity changed); import does not \
                 inherit identity or trust — inspect the clone, then run `throttle tools \
                 workspace rebind {} {}` to accept the replacement",
                existing.alias,
                existing.canonical_root.display(),
                existing.alias,
                existing.canonical_root.display()
            )));
        }
        if let Some(alias) = opts.alias.as_deref() {
            if alias != existing.alias {
                return Err(ImportError::Refusal(format!(
                    "workspace {} is already bound as '{}'; import keeps existing aliases \
                     (rebinding is `throttle tools workspace rebind`)",
                    existing.canonical_root.display(),
                    existing.alias
                )));
            }
        }
        return Ok(ResolvedWorkspace {
            binding: existing.clone(),
            newly_bound: false,
        });
    }
    if state
        .workspaces
        .iter()
        .any(|workspace| workspace.alias == prospective.alias)
    {
        return Err(ImportError::Refusal(format!(
            "workspace alias '{}' is already bound to a different root",
            prospective.alias
        )));
    }
    Ok(ResolvedWorkspace {
        binding: prospective,
        newly_bound: true,
    })
}

struct StoredBindingRow {
    binding_id: String,
    entry_sha256: String,
    active: bool,
}

struct StoredWorkspaceState {
    previous_run: Option<(String, String)>,
    rows: Vec<StoredBindingRow>,
    tombstones: BTreeMap<String, String>,
}

/// Read the store's current view of one workspace through a READ-ONLY
/// projection connection. An absent database is an empty view — the store
/// is only created in the apply phase (dry-run must create nothing).
fn read_stored_state(
    context_dir: &Path,
    workspace_key: &str,
) -> Result<StoredWorkspaceState, ImportError> {
    if !context_dir.join("context.sqlite").exists() {
        return Ok(StoredWorkspaceState {
            previous_run: None,
            rows: Vec::new(),
            tombstones: BTreeMap::new(),
        });
    }
    let conn = ContextStore::open_read_only(context_dir).map_err(failure)?;
    let previous_run: Option<(String, String)> = conn
        .query_row(
            "SELECT import_id, manifest_sha256 FROM workspace_import_runs \
             WHERE workspace_key = ?1 AND state = 'completed' \
             ORDER BY started_ms DESC, import_id DESC LIMIT 1",
            [workspace_key],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()
        .map_err(failure)?;
    let mut rows = Vec::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT binding_id, entry_sha256, state FROM workspace_terminal_bindings \
                 WHERE workspace_key = ?1 ORDER BY binding_id",
            )
            .map_err(failure)?;
        let mapped = stmt
            .query_map([workspace_key], |row| {
                Ok(StoredBindingRow {
                    binding_id: row.get(0)?,
                    entry_sha256: row.get(1)?,
                    active: row.get::<_, String>(2)? == "active",
                })
            })
            .map_err(failure)?;
        for row in mapped {
            rows.push(row.map_err(failure)?);
        }
    }
    let mut tombstones = BTreeMap::new();
    {
        let mut stmt = conn
            .prepare(
                "SELECT binding_id, entry_sha256 FROM terminal_binding_tombstones \
                 WHERE workspace_key = ?1",
            )
            .map_err(failure)?;
        let mapped = stmt
            .query_map([workspace_key], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })
            .map_err(failure)?;
        for row in mapped {
            let (id, digest) = row.map_err(failure)?;
            tombstones.insert(id, digest);
        }
    }
    Ok(StoredWorkspaceState {
        previous_run,
        rows,
        tombstones,
    })
}

/// §6.2 step 3: digest comparison, mirroring the store's classifier read-only.
/// Tombstone repurpose (same id, different entry digest) refuses HERE, before
/// any mutation; `apply_terminal_manifest` re-checks authoritatively.
fn compute_plan(
    annotations: &ManifestAnnotations,
    stored: &StoredWorkspaceState,
) -> Result<BindingPlan, ImportError> {
    let mut plan = BindingPlan::default();
    let mut by_id: BTreeMap<&str, &StoredBindingRow> = BTreeMap::new();
    for row in &stored.rows {
        by_id.insert(row.binding_id.as_str(), row);
    }
    for binding in &annotations.bindings {
        let id = binding.binding_id.as_str();
        match by_id.get(id) {
            Some(row) if row.active => {
                if row.entry_sha256 == binding.entry_sha256 {
                    plan.unchanged.push(binding.binding_id.clone());
                } else {
                    plan.updates.push(binding.binding_id.clone());
                }
            }
            row => {
                // Retired or absent: a tombstone (or the retired row's own
                // digest) is the repurpose authority (plan §4.2 — ids are
                // never repurposed).
                let authority = stored
                    .tombstones
                    .get(id)
                    .map(String::as_str)
                    .or(row.map(|r| r.entry_sha256.as_str()));
                match authority {
                    Some(digest) if digest != binding.entry_sha256 => {
                        return Err(ImportError::Refusal(format!(
                            "binding id '{id}' is tombstoned with a different entry digest; \
                             binding ids are never repurposed (re-add the identical entry or \
                             choose a new id)"
                        )));
                    }
                    Some(_) => plan.restores.push(binding.binding_id.clone()),
                    None => plan.adds.push(binding.binding_id.clone()),
                }
            }
        }
    }
    let declared: BTreeSet<&str> = annotations
        .bindings
        .iter()
        .map(|binding| binding.binding_id.as_str())
        .collect();
    for row in &stored.rows {
        if row.active && !declared.contains(row.binding_id.as_str()) {
            plan.retires.push(row.binding_id.clone());
        }
    }
    Ok(plan)
}

fn declared_terminals(annotations: &ManifestAnnotations) -> Vec<DeclaredTerminal> {
    annotations
        .bindings
        .iter()
        .map(|binding| DeclaredTerminal {
            binding_id: binding.binding_id.clone(),
            socket_name: binding.socket_name.clone(),
            session_name: binding.session_name.clone(),
        })
        .collect()
}

/// The staged transaction body. `sabotage` is a test-only failure injector
/// naming the step that must fail mid-apply; production passes `None`.
fn execute(
    env: &ImportEnv<'_>,
    opts: &ImportOptions,
    resolved: ResolvedWorkspace,
    source: ImportSource,
    rng: &mut dyn FnMut(&mut [u8]),
    sabotage: Option<&str>,
) -> Result<ImportReport, ImportError> {
    let ResolvedWorkspace {
        binding,
        newly_bound,
    } = resolved;
    let workspace = WorkspaceInfo {
        alias: binding.alias.clone(),
        workspace_key: binding.workspace_key.clone(),
        root: binding.canonical_root.clone(),
        newly_bound,
    };

    // §6.2 step 4: read-only MCP inventory for the same canonical root.
    // Report only — native removal still requires explicit `tools adopt`.
    let inventory = crate::tool_gateway::import::analyze(&env.home, Some(&binding.canonical_root))
        .map_err(ImportError::Failure)?;
    let mcp_inventory = Some(McpInventorySummary {
        entries: inventory.entries.len(),
        conflicts: inventory.conflicts.len(),
        note: "read-only inventory; adoption stays with `throttle tools adopt`",
    });

    let annotations = match source {
        ImportSource::Annotated(annotations) => annotations,
        ImportSource::Nothing(note) => {
            // Nothing to import is SUCCESS, and it mutates nothing — not
            // even a fresh workspace binding.
            return Ok(ImportReport {
                workspace,
                manifest: ManifestInfo {
                    annotated: false,
                    manifest_sha256: None,
                    manifest_relpath: None,
                    unannotated_terminals: Vec::new(),
                    deprecated_inplace: false,
                    note: Some(note),
                },
                previous_manifest_sha256: None,
                plan: BindingPlan::default(),
                mcp_inventory,
                client_config_planned: 0,
                client_config_receipt: None,
                tmux: Vec::new(),
                dry_run: opts.dry_run,
                applied: false,
                import_id: None,
                receipt_path: None,
                steps: Vec::new(),
                note: Some("nothing to import".to_owned()),
            });
        }
    };

    // §6.2 step 3: digests versus the previous import.
    let stored = read_stored_state(&env.context_dir, &binding.workspace_key)?;
    let plan = compute_plan(&annotations, &stored)?;
    let previous_manifest_sha256 = stored.previous_run.as_ref().map(|(_, sha)| sha.clone());

    // §6.2 step 5: managed observer/adapter reconciliation, gated exactly
    // like setup on `[context] enabled`. Staging is read-only planning.
    let mut changes = crate::client_config::ChangeSet::new();
    let mut absences: Vec<(PathBuf, Vec<u8>)> = Vec::new();
    if env.context_enabled {
        absences = crate::cli::stage_context_adapter_plans(
            &mut changes,
            &env.home,
            &env.observer_bin,
            true,
        )
        .map_err(ImportError::Failure)?;
    }
    let client_config_planned = changes.edits().len();

    // §6.2 step 9 input: liveness projection against DECLARED names.
    let tmux = binding_liveness(&declared_terminals(&annotations), &env.live_tmux);

    let planned_steps = vec![
        ReceiptStep {
            name: STEP_WORKSPACE_BINDING.to_owned(),
            state: StepState::Planned,
            detail: Some(if newly_bound {
                format!("bind alias '{}'", binding.alias)
            } else {
                "already bound".to_owned()
            }),
        },
        ReceiptStep {
            name: STEP_TERMINAL_MANIFEST.to_owned(),
            state: StepState::Planned,
            detail: Some(plan.summary()),
        },
        ReceiptStep {
            name: STEP_CLIENT_CONFIG.to_owned(),
            state: StepState::Planned,
            detail: Some(if env.context_enabled {
                format!("{client_config_planned} managed file(s)")
            } else {
                "[context] disabled; no managed-config reconciliation".to_owned()
            }),
        },
        ReceiptStep {
            name: STEP_IMPORT_RUN.to_owned(),
            state: StepState::Planned,
            detail: None,
        },
    ];

    let manifest_info = ManifestInfo {
        annotated: true,
        manifest_sha256: Some(annotations.digests.manifest_sha256.clone()),
        manifest_relpath: Some(MANIFEST_RELPATH.to_owned()),
        unannotated_terminals: annotations.unannotated_terminals.clone(),
        deprecated_inplace: annotations.deprecated_inplace,
        note: None,
    };

    // §6.2 step 6: dry-run emits the complete typed plan and mutates
    // NOTHING — no receipt directory entry, no database file, no bind.
    if opts.dry_run {
        return Ok(ImportReport {
            workspace,
            manifest: manifest_info,
            previous_manifest_sha256,
            plan,
            mcp_inventory,
            client_config_planned,
            client_config_receipt: None,
            tmux,
            dry_run: true,
            applied: false,
            import_id: None,
            receipt_path: None,
            steps: planned_steps,
            note: None,
        });
    }

    // Repeated import is byte/state idempotent: a manifest whose digest,
    // rows, and managed configs are all current changes nothing — no new
    // receipt, no run row, no store open.
    let digest_current =
        previous_manifest_sha256.as_deref() == Some(annotations.digests.manifest_sha256.as_str());
    if !newly_bound && plan.is_empty() && changes.is_empty() && digest_current {
        return Ok(ImportReport {
            workspace,
            manifest: manifest_info,
            previous_manifest_sha256,
            plan,
            mcp_inventory,
            client_config_planned: 0,
            client_config_receipt: None,
            tmux,
            dry_run: false,
            applied: false,
            import_id: None,
            receipt_path: None,
            steps: Vec::new(),
            note: Some("no changes; import is idempotent".to_owned()),
        });
    }

    // §6.2 step 7: composite receipt FIRST, then the mutations in step
    // order, rewriting the receipt as each step lands.
    let import_id = crate::context::ulid::new_ulid(env.now_ms, rng);
    let operation_dir = env.receipt_root.join(&import_id);
    create_private_dir(&operation_dir)?;
    let mut receipt = ImportReceipt {
        schema: WORKSPACE_IMPORT_RECEIPT_SCHEMA.to_owned(),
        version: WORKSPACE_IMPORT_RECEIPT_VERSION,
        import_id: import_id.clone(),
        workspace_key: binding.workspace_key.clone(),
        manifest_sha256: annotations.digests.manifest_sha256.clone(),
        steps: planned_steps,
        client_config_receipt: None,
        started_ms: env.now_ms,
        completed_ms: None,
        receipt_path: operation_dir.join("receipt.json"),
    };
    write_receipt(&receipt)?;

    // The documented read-write exception: open the full store for the
    // terminal-binding rows and the run journal (see module docs). WAL plus
    // the shared busy timeout serialize this rare operator action with the
    // daemon's ingest writer.
    let store = match ContextStore::open(&env.context_dir, env.now_ms) {
        Ok(store) => store,
        Err(error) => return Err(fail_step(&mut receipt, 1, failure(error))),
    };
    let run_identity = ImportRunRecord {
        import_id: import_id.clone(),
        workspace_key: binding.workspace_key.clone(),
        manifest_sha256: annotations.digests.manifest_sha256.clone(),
        composite_receipt_path: receipt.receipt_path.display().to_string(),
        started_ms: env.now_ms,
        completed_ms: None,
        state: ImportRunState::Started,
        error_code: None,
    };
    if let Err(error) = store.record_import_run(&run_identity) {
        return Err(fail_step(&mut receipt, 3, map_store_error(error)));
    }

    // Step: workspace binding (registry state, not the context store).
    let step = 0;
    if let Err(error) = run_step(sabotage, STEP_WORKSPACE_BINDING, || {
        if newly_bound {
            env.registry
                .bind_workspace(&opts.root, opts.alias.as_deref())
                .map(|_| ())
                .map_err(ImportError::Failure)
        } else {
            Ok(())
        }
    }) {
        journal_failed(&store, &run_identity, STEP_WORKSPACE_BINDING, env.now_ms);
        return Err(fail_step(&mut receipt, step, error));
    }
    receipt.steps[step].state = if newly_bound {
        StepState::Applied
    } else {
        StepState::Skipped
    };
    write_receipt(&receipt)?;

    // Step: terminal-binding rows (adds/updates/restores plus §6.2 step 8
    // retires — omitted bindings retire and tombstone, never delete).
    let step = 1;
    if plan.is_empty() {
        receipt.steps[step].state = StepState::Skipped;
    } else if let Err(error) = run_step(sabotage, STEP_TERMINAL_MANIFEST, || {
        store
            .apply_terminal_manifest(
                &binding.workspace_key,
                MANIFEST_RELPATH,
                &annotations.digests,
                &annotations.bindings,
                env.now_ms,
            )
            .map(|_| ())
            .map_err(map_store_error)
    }) {
        journal_failed(&store, &run_identity, STEP_TERMINAL_MANIFEST, env.now_ms);
        return Err(fail_step(&mut receipt, step, error));
    } else {
        receipt.steps[step].state = StepState::Applied;
    }
    write_receipt(&receipt)?;

    // Step: managed client configuration through the receipt engine; the
    // nested operation id lands in this composite receipt.
    let step = 2;
    let mut client_config_receipt = None;
    if changes.is_empty() {
        receipt.steps[step].state = StepState::Skipped;
    } else {
        let apply_result = run_step(sabotage, STEP_CLIENT_CONFIG, || {
            let applied = crate::client_config::apply(
                &changes.into_edits(),
                &env.client_config_root,
                env.now_ms,
            )
            .map_err(failure)?;
            crate::cli::remove_context_adapter_absences(&absences).map_err(ImportError::Failure)?;
            Ok(applied.operation_id)
        });
        match apply_result {
            Ok(operation_id) => {
                receipt.steps[step].detail = Some(format!(
                    "{client_config_planned} file(s); operation {operation_id}"
                ));
                receipt.client_config_receipt = Some(operation_id.clone());
                client_config_receipt = Some(operation_id);
                receipt.steps[step].state = StepState::Applied;
            }
            Err(error) => {
                journal_failed(&store, &run_identity, STEP_CLIENT_CONFIG, env.now_ms);
                return Err(fail_step(&mut receipt, step, error));
            }
        }
    }
    write_receipt(&receipt)?;

    // Step: advance the run journal to its terminal completed state.
    let step = 3;
    if let Err(error) = run_step(sabotage, STEP_IMPORT_RUN, || {
        store
            .record_import_run(&ImportRunRecord {
                completed_ms: Some(env.now_ms),
                state: ImportRunState::Completed,
                error_code: None,
                ..run_identity.clone()
            })
            .map_err(map_store_error)
    }) {
        return Err(fail_step(&mut receipt, step, error));
    }
    receipt.steps[step].state = StepState::Applied;
    // §6.2 step 10: completion only after every step landed.
    receipt.completed_ms = Some(env.now_ms);
    write_receipt(&receipt)?;

    Ok(ImportReport {
        workspace,
        manifest: manifest_info,
        previous_manifest_sha256,
        plan,
        mcp_inventory,
        client_config_planned,
        client_config_receipt,
        tmux,
        dry_run: false,
        applied: true,
        import_id: Some(import_id),
        receipt_path: Some(receipt.receipt_path.clone()),
        steps: receipt.steps.clone(),
        note: None,
    })
}

/// Best-effort terminal `failed` journal row. The receipt (already rewritten
/// by the caller) is the recovery authority; a journal error here must not
/// mask the step's own failure.
fn journal_failed(store: &ContextStore, identity: &ImportRunRecord, step: &str, now_ms: u64) {
    let _ = store.record_import_run(&ImportRunRecord {
        completed_ms: Some(now_ms),
        state: ImportRunState::Failed,
        error_code: Some(step.to_owned()),
        ..identity.clone()
    });
}

/// Run one step body unless the test sabotage names it.
fn run_step<T>(
    sabotage: Option<&str>,
    name: &str,
    body: impl FnOnce() -> Result<T, ImportError>,
) -> Result<T, ImportError> {
    if sabotage == Some(name) {
        return Err(ImportError::Failure(anyhow::anyhow!(
            "injected {name} failure"
        )));
    }
    body()
}

/// Mark one step failed and persist the receipt best-effort: the failure
/// path must never mask the original error with a receipt-write error.
fn fail_step(receipt: &mut ImportReceipt, index: usize, error: ImportError) -> ImportError {
    receipt.steps[index].state = StepState::Failed;
    receipt.steps[index].detail = Some(error.to_string());
    let _ = write_receipt(receipt);
    error
}

fn create_private_dir(path: &Path) -> Result<(), ImportError> {
    std::fs::create_dir_all(path)
        .map_err(|error| failure(format!("create {}: {error}", path.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|error| failure(format!("chmod {}: {error}", path.display())))?;
    }
    Ok(())
}

/// Atomic temp+rename receipt publication with parent sync — the same
/// custody semantics as the client-config engine's private writer.
fn write_receipt(receipt: &ImportReceipt) -> Result<(), ImportError> {
    let mut bytes = serde_json::to_vec_pretty(receipt)
        .map_err(|error| failure(format!("encode workspace-import receipt: {error}")))?;
    bytes.push(b'\n');
    let path = &receipt.receipt_path;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temp = parent.join(format!(
        ".receipt.json.throttle-workspace-import-{}.pending",
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temp)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(|error| failure(format!("install {}: {error}", path.display())))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::context::manifest::{ManifestDigests, ValidatedBinding};
    use std::sync::atomic::{AtomicU64, Ordering};

    fn test_root(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "throttle_ws_import_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create test root");
        dir
    }

    /// Deterministic injected randomness (the store-test discipline).
    fn seeded_rng(seed: u64) -> impl FnMut(&mut [u8]) {
        let mut state = seed | 1;
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state >> 32) as u8;
            }
        }
    }

    /// 64 lowercase hex chars derived from one seed byte — a shape-valid
    /// sha256 stand-in for digest fixtures.
    fn hex64(seed: u8) -> String {
        format!("{seed:02x}").repeat(32)
    }

    fn entry(id: &str, digest_seed: u8) -> ValidatedBinding {
        ValidatedBinding {
            terminal_name: format!("Terminal {id}"),
            binding_id: id.to_owned(),
            role: None,
            expected_harnesses: Vec::new(),
            working_directory: None,
            socket_name: "seta-workers".to_owned(),
            session_name: id.to_owned(),
            entry_sha256: hex64(digest_seed),
            deprecated: false,
        }
    }

    fn annotated(manifest_seed: u8, bindings: Vec<ValidatedBinding>) -> ImportSource {
        let entries = bindings
            .iter()
            .map(|binding| (binding.binding_id.clone(), binding.entry_sha256.clone()))
            .collect::<BTreeMap<_, _>>();
        ImportSource::Annotated(ManifestAnnotations {
            digests: ManifestDigests {
                manifest_sha256: hex64(manifest_seed),
                entries,
            },
            bindings,
            unannotated_terminals: Vec::new(),
            deprecated_inplace: false,
        })
    }

    struct Rig {
        root: PathBuf,
        registry: RegistryStateStore,
        workspace_root: PathBuf,
    }

    impl Rig {
        fn new(tag: &str) -> Self {
            let root = test_root(tag);
            let workspace_root = root.join("workspace");
            std::fs::create_dir_all(&workspace_root).expect("workspace root");
            std::fs::create_dir_all(root.join("home")).expect("home");
            let registry = RegistryStateStore::new(root.join("tool-registry-state.json"));
            Self {
                root,
                registry,
                workspace_root,
            }
        }

        fn env(&self) -> ImportEnv<'_> {
            ImportEnv {
                registry: &self.registry,
                context_dir: self.root.join("context"),
                receipt_root: self.root.join(WORKSPACE_IMPORT_RECEIPT_DIR),
                client_config_root: self.root.join("client-config-receipts"),
                home: self.root.join("home"),
                observer_bin: PathBuf::from("/usr/bin/true"),
                context_enabled: false,
                live_tmux: BTreeMap::new(),
                now_ms: 1_700_000_000_000,
            }
        }

        fn opts(&self, dry_run: bool) -> ImportOptions {
            ImportOptions {
                root: self.workspace_root.clone(),
                alias: Some("rig".to_owned()),
                dry_run,
            }
        }

        fn resolved(&self, opts: &ImportOptions) -> ResolvedWorkspace {
            resolve_workspace(&self.env(), opts).expect("resolve workspace")
        }

        fn receipt_entries(&self) -> Vec<PathBuf> {
            match std::fs::read_dir(self.root.join(WORKSPACE_IMPORT_RECEIPT_DIR)) {
                Ok(entries) => {
                    let mut paths = entries
                        .flatten()
                        .map(|entry| entry.path())
                        .collect::<Vec<_>>();
                    paths.sort();
                    paths
                }
                Err(_) => Vec::new(),
            }
        }

        fn client_config_entries(&self) -> usize {
            std::fs::read_dir(self.root.join("client-config-receipts"))
                .map(|entries| entries.flatten().count())
                .unwrap_or(0)
        }
    }

    fn snapshot_bytes(path: &Path) -> Vec<(PathBuf, Vec<u8>)> {
        let mut out = Vec::new();
        let Ok(entries) = std::fs::read_dir(path) else {
            return out;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                out.extend(snapshot_bytes(&p));
            } else {
                out.push((p.clone(), std::fs::read(&p).expect("read snapshot file")));
            }
        }
        out.sort();
        out
    }

    #[test]
    fn receipt_lifecycle_planned_to_applied() {
        let rig = Rig::new("lifecycle");
        let env = rig.env();
        let opts = rig.opts(false);
        let mut rng = seeded_rng(1);
        let resolved = rig.resolved(&opts);
        let report = execute(
            &env,
            &opts,
            resolved,
            annotated(0xaa, vec![entry("worker-1", 0xd1), entry("worker-2", 0xd2)]),
            &mut rng,
            None,
        )
        .expect("import applies");
        assert!(report.applied);
        assert_eq!(report.plan.adds, vec!["worker-1", "worker-2"]);
        let receipt_path = report.receipt_path.clone().expect("receipt path");
        let receipt = load_receipt(&receipt_path).expect("load receipt");
        assert_eq!(receipt.schema, WORKSPACE_IMPORT_RECEIPT_SCHEMA);
        assert!(receipt.completed_ms.is_some(), "completed after all steps");
        let states: Vec<(&str, StepState)> = receipt
            .steps
            .iter()
            .map(|step| (step.name.as_str(), step.state))
            .collect();
        assert_eq!(
            states,
            vec![
                (STEP_WORKSPACE_BINDING, StepState::Applied),
                (STEP_TERMINAL_MANIFEST, StepState::Applied),
                (STEP_CLIENT_CONFIG, StepState::Skipped),
                (STEP_IMPORT_RUN, StepState::Applied),
            ]
        );
        // The registry binding, the store rows, and the completed run row
        // all landed.
        let state = rig.registry.load().expect("registry state");
        assert_eq!(state.workspaces.len(), 1);
        let conn = ContextStore::open_read_only(&rig.root.join("context")).expect("read conn");
        let rows: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspace_terminal_bindings WHERE state = 'active'",
                [],
                |r| r.get(0),
            )
            .expect("count");
        assert_eq!(rows, 2);
        let runs: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM workspace_import_runs WHERE state = 'completed'",
                [],
                |r| r.get(0),
            )
            .expect("runs");
        assert_eq!(runs, 1);
        let _ = std::fs::remove_dir_all(&rig.root);
    }

    #[test]
    fn midstep_failure_leaves_later_steps_planned_and_completion_absent() {
        let rig = Rig::new("midstep");
        let env = rig.env();
        let opts = rig.opts(false);
        let mut rng = seeded_rng(2);
        let resolved = rig.resolved(&opts);
        let error = execute(
            &env,
            &opts,
            resolved,
            annotated(0xab, vec![entry("worker-1", 0xd1)]),
            &mut rng,
            Some(STEP_TERMINAL_MANIFEST),
        )
        .expect_err("sabotaged step must fail");
        assert!(matches!(error, ImportError::Failure(_)));
        let receipts = rig.receipt_entries();
        assert_eq!(receipts.len(), 1, "the receipt preceded the mutation");
        let receipt = load_receipt(&receipts[0].join("receipt.json")).expect("load receipt");
        assert!(receipt.completed_ms.is_none(), "no completion on failure");
        let states: Vec<(&str, StepState)> = receipt
            .steps
            .iter()
            .map(|step| (step.name.as_str(), step.state))
            .collect();
        assert_eq!(
            states,
            vec![
                (STEP_WORKSPACE_BINDING, StepState::Applied),
                (STEP_TERMINAL_MANIFEST, StepState::Failed),
                (STEP_CLIENT_CONFIG, StepState::Planned),
                (STEP_IMPORT_RUN, StepState::Planned),
            ]
        );
        // The run journal carries the terminal failed state with the step
        // name as its error code.
        let conn = ContextStore::open_read_only(&rig.root.join("context")).expect("read conn");
        let (state, code): (String, Option<String>) = conn
            .query_row(
                "SELECT state, error_code FROM workspace_import_runs WHERE import_id = ?1",
                [&receipt.import_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .expect("run row");
        assert_eq!(state, "failed");
        assert_eq!(code.as_deref(), Some(STEP_TERMINAL_MANIFEST));
        let _ = std::fs::remove_dir_all(&rig.root);
    }

    #[test]
    fn dry_run_mutates_nothing() {
        let rig = Rig::new("dryrun");
        let registry_file = rig.root.join("tool-registry-state.json");
        let before_registry = std::fs::read(&registry_file).ok();
        let before_receipts = snapshot_bytes(&rig.root.join(WORKSPACE_IMPORT_RECEIPT_DIR));
        let before_context = snapshot_bytes(&rig.root.join("context"));

        let env = rig.env();
        let opts = rig.opts(true);
        let mut rng = seeded_rng(3);
        let resolved = rig.resolved(&opts);
        let report = execute(
            &env,
            &opts,
            resolved,
            annotated(0xac, vec![entry("worker-1", 0xd1)]),
            &mut rng,
            None,
        )
        .expect("dry run");
        assert!(report.dry_run);
        assert!(!report.applied);
        assert!(report.receipt_path.is_none());
        assert_eq!(report.plan.adds, vec!["worker-1"]);
        assert!(report
            .steps
            .iter()
            .all(|step| step.state == StepState::Planned));

        // Byte-compare every surface a real apply would touch.
        assert_eq!(std::fs::read(&registry_file).ok(), before_registry);
        assert_eq!(
            snapshot_bytes(&rig.root.join(WORKSPACE_IMPORT_RECEIPT_DIR)),
            before_receipts
        );
        assert_eq!(snapshot_bytes(&rig.root.join("context")), before_context);
        assert!(
            !rig.root.join("context").join("context.sqlite").exists(),
            "dry run must not create the store"
        );
        let _ = std::fs::remove_dir_all(&rig.root);
    }

    #[test]
    fn duplicate_import_is_idempotent() {
        let rig = Rig::new("idempotent");
        let env = rig.env();
        let opts = rig.opts(false);
        let mut rng = seeded_rng(4);
        let outcome = || annotated(0xad, vec![entry("worker-1", 0xd1)]);

        let resolved = rig.resolved(&opts);
        let first =
            execute(&env, &opts, resolved, outcome(), &mut rng, None).expect("first import");
        assert!(first.applied);
        let receipts_after_first = rig.receipt_entries();
        assert_eq!(receipts_after_first.len(), 1);
        let client_config_after_first = rig.client_config_entries();

        let resolved = rig.resolved(&opts);
        let second =
            execute(&env, &opts, resolved, outcome(), &mut rng, None).expect("second import");
        assert!(!second.applied, "second run reports zero changes");
        assert!(second.plan.is_empty());
        assert_eq!(
            second.note.as_deref(),
            Some("no changes; import is idempotent")
        );
        assert_eq!(rig.receipt_entries(), receipts_after_first);
        assert_eq!(
            rig.client_config_entries(),
            client_config_after_first,
            "no new client-config receipt"
        );
        let _ = std::fs::remove_dir_all(&rig.root);
    }

    #[test]
    fn replacement_clone_at_same_path_refuses_with_rebind_pointer() {
        let rig = Rig::new("clone");
        // Bind the original root for real, then age the STORED file identity
        // through the registry's own mutation path. (Deleting and recreating
        // the directory is the production scenario, but filesystems reuse
        // inode numbers, so the tampered stored identity is the
        // deterministic equivalent: stored (device, inode) no longer match
        // the live root.)
        rig.registry
            .bind_workspace(&rig.workspace_root, Some("rig"))
            .expect("bind");
        rig.registry
            .mutate(|state| {
                let workspace = state.workspace_mut("rig").expect("bound workspace");
                workspace.inode = workspace.inode.map(|inode| inode.wrapping_add(1));
                Ok(())
            })
            .expect("age stored identity");
        let error = resolve_workspace(&rig.env(), &rig.opts(false))
            .expect_err("replacement clone must refuse");
        match error {
            ImportError::Refusal(msg) => {
                assert!(
                    msg.contains("rebind"),
                    "refusal names the rebind path: {msg}"
                );
            }
            other => panic!("expected refusal, got {other:?}"),
        }
        let _ = std::fs::remove_dir_all(&rig.root);
    }

    #[test]
    fn tombstone_repurpose_refuses_before_mutation() {
        let rig = Rig::new("tombstone");
        let env = rig.env();
        let opts = rig.opts(false);
        let mut rng = seeded_rng(5);

        // Import v1, then retire the binding by importing without it.
        let resolved = rig.resolved(&opts);
        execute(
            &env,
            &opts,
            resolved,
            annotated(0xa1, vec![entry("worker-1", 0xd1)]),
            &mut rng,
            None,
        )
        .expect("first import");
        let resolved = rig.resolved(&opts);
        let retired = execute(
            &env,
            &opts,
            resolved,
            annotated(0xa2, Vec::new()),
            &mut rng,
            None,
        )
        .expect("retiring import");
        assert_eq!(retired.plan.retires, vec!["worker-1"]);

        // Re-adding the same id with a DIFFERENT digest is a repurpose.
        let resolved = rig.resolved(&opts);
        let error = execute(
            &env,
            &opts,
            resolved,
            annotated(0xa3, vec![entry("worker-1", 0xee)]),
            &mut rng,
            None,
        )
        .expect_err("repurpose must refuse");
        assert!(matches!(error, ImportError::Refusal(_)), "{error:?}");
        // The refusal happened during planning: no third receipt landed.
        assert_eq!(rig.receipt_entries().len(), 2);

        // Re-adding the identical digest is the permitted restoration.
        let resolved = rig.resolved(&opts);
        let restored = execute(
            &env,
            &opts,
            resolved,
            annotated(0xa4, vec![entry("worker-1", 0xd1)]),
            &mut rng,
            None,
        )
        .expect("identical re-add restores");
        assert_eq!(restored.plan.restores, vec!["worker-1"]);
        let _ = std::fs::remove_dir_all(&rig.root);
    }

    #[test]
    fn binding_liveness_is_a_pure_projection() {
        let declared = vec![
            DeclaredTerminal {
                binding_id: "worker-1".to_owned(),
                socket_name: "seta-workers".to_owned(),
                session_name: "worker-1".to_owned(),
            },
            DeclaredTerminal {
                binding_id: "worker-2".to_owned(),
                socket_name: "seta-workers".to_owned(),
                session_name: "worker-2".to_owned(),
            },
            DeclaredTerminal {
                binding_id: "shell".to_owned(),
                socket_name: "other".to_owned(),
                session_name: "shell".to_owned(),
            },
        ];
        let mut live = BTreeMap::new();
        live.insert(
            "seta-workers".to_owned(),
            ["worker-1".to_owned()].into_iter().collect::<BTreeSet<_>>(),
        );
        let rows = binding_liveness(&declared, &live);
        assert_eq!(rows.len(), 3);
        assert!(rows[0].socket_live && rows[0].session_present);
        assert!(rows[1].socket_live && !rows[1].session_present);
        assert!(!rows[2].socket_live && !rows[2].session_present);
    }

    #[test]
    fn incomplete_receipt_refuses_restore() {
        let rig = Rig::new("restore-incomplete");
        let dir = rig.root.join(WORKSPACE_IMPORT_RECEIPT_DIR).join("op-1");
        std::fs::create_dir_all(&dir).expect("dir");
        let receipt = ImportReceipt {
            schema: WORKSPACE_IMPORT_RECEIPT_SCHEMA.to_owned(),
            version: WORKSPACE_IMPORT_RECEIPT_VERSION,
            import_id: "op-1".to_owned(),
            workspace_key: "ws".to_owned(),
            manifest_sha256: hex64(0xaa),
            steps: vec![ReceiptStep {
                name: STEP_WORKSPACE_BINDING.to_owned(),
                state: StepState::Planned,
                detail: None,
            }],
            client_config_receipt: None,
            started_ms: 1,
            completed_ms: None,
            receipt_path: dir.join("receipt.json"),
        };
        write_receipt(&receipt).expect("write");
        let error = restore(
            &receipt.receipt_path,
            &rig.root.join("client-config-receipts"),
        )
        .expect_err("incomplete refuses");
        assert!(matches!(error, ImportError::Refusal(_)), "{error:?}");
        let _ = std::fs::remove_dir_all(&rig.root);
    }
}
