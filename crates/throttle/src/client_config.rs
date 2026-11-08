//! Receipt-grade managed client-configuration write engine.
//!
//! Generalizes the custody discipline of `src/tool_gateway/import.rs`
//! (byte-identical fsync'd backups, a durable operation receipt, planned
//! postimages receipted before the first mutation, restore that refuses to
//! overwrite later user edits) for every user-level client file Throttle
//! manages: `~/.claude.json`, `~/.codex/config.toml`,
//! `~/.kimi-code/config.toml`, opencode configs, workspace `.mcp.json`, and
//! future hook/plugin drop-ins (plan
//! `docs/plans/workspace-session-registry-native-resume.md` SR4).
//!
//! The engine owns custody only: bounded no-follow preimage reads, sha256
//! digests, backups into the operation directory, atomic temp+rename writes
//! with preserved mode, postimage verification after write, and the durable
//! receipt. Entry-shape decisions (which entries are managed, what they
//! contain) stay with the caller, which hands the engine a planned postimage
//! per file through a `plan_edit`/[`ChangeSet::stage`] closure.
//!
//! TOML and JSON surfaces are planned by their callers with lossless editors
//! (`toml_edit`, `serde_json`). YAML surfaces ([`EditFormat::Yaml`], e.g. the
//! dsh `settings.yaml` managed route) are planned with
//! [`yaml_read_modify_write`]: a `serde_yaml` round-trip whose foreign KEYS
//! and VALUES survive byte-meaningfully (insertion order included —
//! `serde_yaml::Mapping` is index-ordered). KNOWN LIMITATION, recorded here
//! deliberately: comments, anchors/aliases (parse-expanded), and
//! scalar/layout styling do NOT survive a rewrite — no maintained YAML crate
//! offers a `toml_edit`-grade lossless document model. The helper confines
//! that loss to writes that genuinely change the document: a semantically
//! no-op reconciliation returns `None`, stages nothing, mints no receipt,
//! and leaves the foreign bytes (comments included) untouched, and
//! [`restore`] still returns the exact pre-edit bytes from the receipted
//! backup.
//!
//! This module is deliberately ungated: managed client configuration exists
//! in every build. All functions take explicit roots; nothing here resolves
//! the real home or data directory.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use crate::tool_gateway::registry::read_bounded_regular;

/// Receipt identity (`receipt.json` inside the operation directory).
pub const CLIENT_CONFIG_RECEIPT_SCHEMA: &str = "throttle.client-config";
pub const CLIENT_CONFIG_RECEIPT_VERSION: u32 = 1;

const MAX_CLIENT_CONFIG_BYTES: u64 = 8 * 1024 * 1024;
const MAX_RECEIPT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OPERATION_FILES: usize = 256;

/// Engine failure taxonomy. `Plan` carries the caller closure's error
/// unchanged so config-shape diagnostics ("cannot parse …") survive to the
/// operator; the other variants are custody failures owned by the engine.
#[derive(Debug)]
pub enum ClientConfigError {
    /// Preimage read, backup, write, or receipt custody failed.
    Custody(anyhow::Error),
    /// A file changed between planning and application; the unverified write
    /// was refused. When `receipt` is set, earlier files of the same
    /// operation were already replaced and remain restorable from it.
    Drifted {
        path: PathBuf,
        receipt: Option<PathBuf>,
    },
    /// The caller's planning closure failed.
    Plan {
        path: PathBuf,
        source: anyhow::Error,
    },
    /// The planned operation itself is malformed (empty, duplicate paths,
    /// too many files, oversized postimage).
    InvalidPlan(String),
    /// A receipt failed schema, bounds, or decode verification.
    InvalidReceipt(String),
}

impl std::fmt::Display for ClientConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Custody(source) => write!(f, "client-config custody failed: {source:#}"),
            Self::Drifted { path, receipt } => {
                write!(
                    f,
                    "{} changed since its edit was planned; refusing the unverified write",
                    path.display()
                )?;
                if let Some(receipt) = receipt {
                    write!(
                        f,
                        "; earlier files of this operation restore with {}",
                        receipt.display()
                    )?;
                }
                Ok(())
            }
            Self::Plan { path, source } => {
                write!(
                    f,
                    "planning managed edit for {}: {source:#}",
                    path.display()
                )
            }
            Self::InvalidPlan(message) | Self::InvalidReceipt(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for ClientConfigError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Custody(source) | Self::Plan { source, .. } => {
                Some(source.as_ref() as &(dyn std::error::Error + 'static))
            }
            _ => None,
        }
    }
}

type EngineResult<T> = Result<T, ClientConfigError>;

/// Serialization format of a managed file, recorded for operators reading a
/// receipt; the engine treats every payload as bytes.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum EditFormat {
    Json,
    Toml,
    Yaml,
    Raw,
}

/// Mirror of `ImportFileState` in `src/tool_gateway/import.rs`.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum ClientFileState {
    BackedUp,
    Replaced,
    Restored,
}

/// One fully planned file edit: the preimage digest observed at planning time
/// and the exact postimage to install. Produced by [`plan_edit`] or
/// [`ChangeSet::stage`]; consumed by [`apply`].
#[derive(Clone, Debug)]
pub struct PlannedEdit {
    pub path: PathBuf,
    pub format: EditFormat,
    pub description: &'static str,
    /// sha256 of the preimage at planning time; `None` records a creation.
    before_sha256: Option<String>,
    before_len: u64,
    postimage: Vec<u8>,
    /// `None` preserves the existing mode (0600 for a created file);
    /// `Some(mode)` forces it at write time.
    mode_override: Option<u32>,
}

impl PlannedEdit {
    pub fn postimage(&self) -> &[u8] {
        &self.postimage
    }

    pub fn creates_file(&self) -> bool {
        self.before_sha256.is_none()
    }
}

/// Plan one edit: the engine performs the bounded no-follow preimage read and
/// hands the bytes (`None` = file absent) to `mutate`, which returns the
/// planned postimage — or `None` to leave the file exactly as it is. A
/// postimage byte-identical to the preimage is also dropped, so a no-op
/// reconciliation stages nothing and mints no receipt.
pub fn plan_edit(
    path: &Path,
    format: EditFormat,
    description: &'static str,
    mutate: impl FnOnce(Option<&[u8]>) -> anyhow::Result<Option<Vec<u8>>>,
) -> EngineResult<Option<PlannedEdit>> {
    plan_edit_with_mode(path, format, description, None, mutate)
}

fn plan_edit_with_mode(
    path: &Path,
    format: EditFormat,
    description: &'static str,
    mode_override: Option<u32>,
    mutate: impl FnOnce(Option<&[u8]>) -> anyhow::Result<Option<Vec<u8>>>,
) -> EngineResult<Option<PlannedEdit>> {
    let preimage = read_client_file(path)?;
    let Some(postimage) = run_plan(path, preimage.as_deref(), mutate)? else {
        return Ok(None);
    };
    if preimage.as_deref() == Some(postimage.as_slice()) {
        return Ok(None);
    }
    Ok(Some(PlannedEdit {
        path: path.to_owned(),
        format,
        description,
        before_sha256: preimage.as_deref().map(sha256_hex),
        before_len: preimage
            .as_deref()
            .map(|bytes| u64::try_from(bytes.len()).unwrap_or(u64::MAX))
            .unwrap_or(0),
        postimage,
        mode_override,
    }))
}

fn run_plan(
    path: &Path,
    current: Option<&[u8]>,
    mutate: impl FnOnce(Option<&[u8]>) -> anyhow::Result<Option<Vec<u8>>>,
) -> EngineResult<Option<Vec<u8>>> {
    let planned = mutate(current).map_err(|source| ClientConfigError::Plan {
        path: path.to_owned(),
        source,
    })?;
    if let Some(bytes) = planned.as_deref() {
        if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_CLIENT_CONFIG_BYTES {
            return Err(ClientConfigError::InvalidPlan(format!(
                "planned postimage for {} exceeds the {MAX_CLIENT_CONFIG_BYTES}-byte limit",
                path.display()
            )));
        }
    }
    Ok(planned)
}

/// Parse a YAML config surface for editing from its current bytes (`None` =
/// missing file yields an empty mapping, as does an empty or null document).
/// Bytes that fail to parse, or whose top level is not a mapping, refuse
/// with a path-naming diagnostic — a foreign non-mapping layer is never
/// clobbered. Twin of `parse_toml_config`/`parse_json_config` in
/// `src/cli.rs`, living here because the YAML round-trip rules (module doc)
/// are the engine's to own.
pub fn parse_yaml_config(path: &Path, bytes: Option<&[u8]>) -> anyhow::Result<serde_yaml::Mapping> {
    use anyhow::Context as _;
    let Some(bytes) = bytes else {
        return Ok(serde_yaml::Mapping::new());
    };
    let text =
        std::str::from_utf8(bytes).with_context(|| format!("cannot read {}", path.display()))?;
    if text.trim().is_empty() {
        return Ok(serde_yaml::Mapping::new());
    }
    let value: serde_yaml::Value = serde_yaml::from_str(text).with_context(|| {
        format!(
            "cannot parse {} — fix (or move aside) the file, then re-run",
            path.display()
        )
    })?;
    match value {
        serde_yaml::Value::Mapping(mapping) => Ok(mapping),
        serde_yaml::Value::Null => Ok(serde_yaml::Mapping::new()),
        _ => anyhow::bail!(
            "{} does not contain a YAML mapping at the top level — fix (or move aside) the file, then re-run",
            path.display()
        ),
    }
}

/// Render a YAML config document for installation: canonical
/// newline-terminated `serde_yaml` serialization.
pub fn render_yaml_config(document: &serde_yaml::Mapping) -> anyhow::Result<Vec<u8>> {
    use anyhow::Context as _;
    let text = serde_yaml::to_string(document).context("encode YAML client config")?;
    Ok(text.into_bytes())
}

/// One value/key-preserving YAML read-modify-write, shaped as the body of a
/// [`plan_edit`]/[`ChangeSet::stage`] closure: parse `current` (`None` =
/// absent file = empty mapping, so `mutate` populating it plans a creation),
/// hand the mapping to `mutate`, and render the result — or return `None`
/// when the mutation left the document semantically unchanged, so an
/// already-converged file keeps its exact foreign bytes (comments included)
/// and no receipt is minted. Callers with creation policy (guardian
/// `create=false`) decline on `current.is_none()` before calling this.
pub fn yaml_read_modify_write(
    path: &Path,
    current: Option<&[u8]>,
    mutate: impl FnOnce(&mut serde_yaml::Mapping) -> anyhow::Result<()>,
) -> anyhow::Result<Option<Vec<u8>>> {
    let before = parse_yaml_config(path, current)?;
    let mut next = before.clone();
    mutate(&mut next)?;
    if next == before {
        return Ok(None);
    }
    Ok(Some(render_yaml_config(&next)?))
}

/// Accumulator for one reconciliation run: every staged file lands in a
/// single [`apply`] operation with one receipt. Staging the same path twice
/// chains the second mutation onto the pending postimage, so a run that
/// touches one file from two decision sites still yields exactly one
/// receipted before/after pair for it.
#[derive(Debug, Default)]
pub struct ChangeSet {
    edits: Vec<PlannedEdit>,
}

impl ChangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.edits.is_empty()
    }

    pub fn edits(&self) -> &[PlannedEdit] {
        &self.edits
    }

    pub fn into_edits(self) -> Vec<PlannedEdit> {
        self.edits
    }

    /// Stage one edit, preserving the file's existing mode. Returns whether
    /// this call recorded a change.
    pub fn stage(
        &mut self,
        path: &Path,
        format: EditFormat,
        description: &'static str,
        mutate: impl FnOnce(Option<&[u8]>) -> anyhow::Result<Option<Vec<u8>>>,
    ) -> EngineResult<bool> {
        self.stage_inner(path, format, description, None, mutate)
    }

    /// Stage one edit that must land with an exact mode (e.g. 0o600 for a
    /// credential-bearing file), regardless of the preimage's mode.
    pub fn stage_with_mode(
        &mut self,
        path: &Path,
        format: EditFormat,
        description: &'static str,
        mode: u32,
        mutate: impl FnOnce(Option<&[u8]>) -> anyhow::Result<Option<Vec<u8>>>,
    ) -> EngineResult<bool> {
        self.stage_inner(path, format, description, Some(mode), mutate)
    }

    fn stage_inner(
        &mut self,
        path: &Path,
        format: EditFormat,
        description: &'static str,
        mode_override: Option<u32>,
        mutate: impl FnOnce(Option<&[u8]>) -> anyhow::Result<Option<Vec<u8>>>,
    ) -> EngineResult<bool> {
        if let Some(index) = self.edits.iter().position(|edit| edit.path == path) {
            let pending = self.edits[index].postimage.clone();
            let Some(next) = run_plan(path, Some(&pending), mutate)? else {
                return Ok(false);
            };
            if next == pending {
                return Ok(false);
            }
            let edit = &mut self.edits[index];
            edit.postimage = next;
            if mode_override.is_some() {
                edit.mode_override = mode_override;
            }
            return Ok(true);
        }
        match plan_edit_with_mode(path, format, description, mode_override, mutate)? {
            Some(edit) => {
                self.edits.push(edit);
                Ok(true)
            }
            None => Ok(false),
        }
    }
}

/// Mirror of `ImportFileReceipt` in `src/tool_gateway/import.rs`, with
/// `before_sha256`/`backup` optional so a recorded creation restores by
/// deletion instead of by preimage copy.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ClientFileReceipt {
    pub original: PathBuf,
    pub backup: Option<PathBuf>,
    pub format: EditFormat,
    pub description: String,
    pub before_sha256: Option<String>,
    pub after_sha256: String,
    /// Preimage length in bytes; 0 for a creation.
    pub bytes: u64,
    pub mode: Option<u32>,
    pub state: ClientFileState,
}

/// The durable operation receipt, written to
/// `<receipt_root>/<operation_id>/receipt.json` with numbered `.pre` backups
/// beside it. Shape mirrors `ImportReceipt` in `src/tool_gateway/import.rs`.
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct AppliedReceipt {
    pub schema: String,
    pub version: u32,
    pub operation_id: String,
    pub created_at_ms: u64,
    pub complete: bool,
    pub files: Vec<ClientFileReceipt>,
    #[serde(skip)]
    pub receipt_path: PathBuf,
}

/// Per-file outcome of a [`restore`] run.
#[derive(Clone, Debug, Serialize, Eq, PartialEq)]
pub struct RefusedRestore {
    pub path: PathBuf,
    pub reason: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct RestoreReport {
    pub operation_id: String,
    /// Files whose live bytes now equal the receipted preimage (including
    /// files that already did — restore is idempotent).
    pub restored: Vec<PathBuf>,
    pub refused: Vec<RefusedRestore>,
}

/// Apply a planned operation under full custody: every file is backed up and
/// byte-verified, and every planned before/after digest is durable in the
/// receipt, before the first mutation — a backup failure therefore leaves
/// all files untouched. At write time each file is re-verified against its
/// planned preimage digest; drift refuses the write.
pub fn apply(
    ops: &[PlannedEdit],
    receipt_root: &Path,
    now_ms: u64,
) -> EngineResult<AppliedReceipt> {
    if ops.is_empty() {
        return Err(ClientConfigError::InvalidPlan(
            "client-config apply received no planned edits".to_owned(),
        ));
    }
    if ops.len() > MAX_OPERATION_FILES {
        return Err(ClientConfigError::InvalidPlan(format!(
            "client-config apply received {} planned edits; the limit is {MAX_OPERATION_FILES}",
            ops.len()
        )));
    }
    let mut seen = BTreeSet::new();
    for op in ops {
        if !seen.insert(op.path.as_path()) {
            return Err(ClientConfigError::InvalidPlan(format!(
                "client-config apply received duplicate planned edits for {}",
                op.path.display()
            )));
        }
    }

    let operation_id = format!("{now_ms}-{}", uuid::Uuid::new_v4());
    let operation_dir = receipt_root.join(&operation_id);
    create_private_directory(&operation_dir)?;
    let receipt_path = operation_dir.join("receipt.json");

    // Phase 1: back up and digest-verify every preimage, and record every
    // planned postimage digest, before any managed file is touched. If the
    // process crashes after a rename but before the per-file state update,
    // restore can still distinguish the planned postimage from a later user
    // edit and refuses to overwrite the latter (same crash-prefix contract
    // as `replace_native_entries`).
    let mut files = Vec::with_capacity(ops.len());
    for (index, op) in ops.iter().enumerate() {
        let current = read_client_file(&op.path)?;
        if current.as_deref().map(sha256_hex) != op.before_sha256 {
            return Err(ClientConfigError::Drifted {
                path: op.path.clone(),
                receipt: None,
            });
        }
        let backup = match current.as_deref() {
            Some(bytes) => {
                let backup = operation_dir.join(format!("{index:04}.pre"));
                write_new_private_file(&backup, bytes)?;
                let verified = read_client_file(&backup)?.ok_or_else(|| {
                    ClientConfigError::Custody(anyhow::anyhow!(
                        "client-config backup {} disappeared",
                        backup.display()
                    ))
                })?;
                if verified != bytes {
                    return Err(ClientConfigError::Custody(anyhow::anyhow!(
                        "client-config backup {} failed byte-identical verification",
                        backup.display()
                    )));
                }
                Some(backup)
            }
            None => None,
        };
        let mode = match op.mode_override {
            Some(mode) => Some(mode),
            None if current.is_some() => file_mode(&op.path)?,
            None => None,
        };
        files.push(ClientFileReceipt {
            original: op.path.clone(),
            backup,
            format: op.format,
            description: op.description.to_owned(),
            before_sha256: op.before_sha256.clone(),
            after_sha256: sha256_hex(&op.postimage),
            bytes: op.before_len,
            mode,
            state: ClientFileState::BackedUp,
        });
    }
    let mut receipt = AppliedReceipt {
        schema: CLIENT_CONFIG_RECEIPT_SCHEMA.to_owned(),
        version: CLIENT_CONFIG_RECEIPT_VERSION,
        operation_id,
        created_at_ms: now_ms,
        complete: false,
        files,
        receipt_path,
    };
    write_receipt(&receipt)?;

    // Phase 2: install each postimage, re-verifying the preimage digest at
    // write time and the postimage digest after the rename.
    for (index, op) in ops.iter().enumerate() {
        let current = read_client_file(&op.path)?;
        if current.as_deref().map(sha256_hex) != receipt.files[index].before_sha256 {
            return Err(ClientConfigError::Drifted {
                path: op.path.clone(),
                receipt: Some(receipt.receipt_path.clone()),
            });
        }
        atomic_replace(&op.path, &op.postimage, receipt.files[index].mode)?;
        let persisted = read_client_file(&op.path)?.ok_or_else(|| {
            ClientConfigError::Custody(anyhow::anyhow!(
                "client-config replacement for {} disappeared; restore with {}",
                op.path.display(),
                receipt.receipt_path.display()
            ))
        })?;
        if sha256_hex(&persisted) != receipt.files[index].after_sha256 {
            return Err(ClientConfigError::Custody(anyhow::anyhow!(
                "client-config replacement verification failed for {}; restore with {}",
                op.path.display(),
                receipt.receipt_path.display()
            )));
        }
        receipt.files[index].state = ClientFileState::Replaced;
        write_receipt(&receipt)?;
    }
    receipt.complete = true;
    write_receipt(&receipt)?;
    Ok(receipt)
}

/// Restore the preimages named by an operation receipt. Per file: live bytes
/// equal to the preimage mean it is already restored; live bytes equal to the
/// receipted postimage restore the byte-verified backup (or delete a recorded
/// creation); anything else is a later user edit and is refused — while the
/// rest of the receipt still restores. Files the receipt does not cover are
/// never touched.
pub fn restore(receipt_path: &Path) -> EngineResult<RestoreReport> {
    let mut receipt = load_receipt(receipt_path)?;
    let mut restored = Vec::new();
    let mut refused = Vec::new();
    for index in 0..receipt.files.len() {
        let file = receipt.files[index].clone();
        let backup = match &file.backup {
            Some(path) => {
                let Some(bytes) = read_client_file(path)? else {
                    refused.push(RefusedRestore {
                        path: file.original.clone(),
                        reason: format!("backup {} is missing", path.display()),
                    });
                    continue;
                };
                let matches = u64::try_from(bytes.len()).unwrap_or(u64::MAX) == file.bytes
                    && Some(sha256_hex(&bytes)) == file.before_sha256;
                if !matches {
                    refused.push(RefusedRestore {
                        path: file.original.clone(),
                        reason: format!(
                            "backup {} does not match its receipt; refusing to restore from it",
                            path.display()
                        ),
                    });
                    continue;
                }
                Some(bytes)
            }
            None => None,
        };
        let current = read_client_file(&file.original)?;
        let current_sha256 = current.as_deref().map(sha256_hex);
        if current_sha256 == file.before_sha256 {
            receipt.files[index].state = ClientFileState::Restored;
            write_receipt(&receipt)?;
            restored.push(file.original);
            continue;
        }
        if current_sha256.as_deref() != Some(file.after_sha256.as_str()) {
            refused.push(RefusedRestore {
                path: file.original,
                reason: "changed after apply; refusing to overwrite later edits".to_owned(),
            });
            continue;
        }
        match backup {
            Some(bytes) => {
                atomic_replace(&file.original, &bytes, file.mode)?;
                let live = read_client_file(&file.original)?;
                if live.as_deref() != Some(bytes.as_slice()) {
                    return Err(ClientConfigError::Custody(anyhow::anyhow!(
                        "client-config restore verification failed for {}",
                        file.original.display()
                    )));
                }
            }
            None => remove_file_durably(&file.original)?,
        }
        receipt.files[index].state = ClientFileState::Restored;
        write_receipt(&receipt)?;
        restored.push(file.original);
    }
    if refused.is_empty() {
        receipt.complete = true;
        write_receipt(&receipt)?;
    }
    Ok(RestoreReport {
        operation_id: receipt.operation_id,
        restored,
        refused,
    })
}

fn load_receipt(path: &Path) -> EngineResult<AppliedReceipt> {
    let bytes = read_bounded_receipt(path)?.ok_or_else(|| {
        ClientConfigError::InvalidReceipt(format!(
            "client-config receipt {} is missing",
            path.display()
        ))
    })?;
    let mut receipt: AppliedReceipt = serde_json::from_slice(&bytes).map_err(|error| {
        ClientConfigError::InvalidReceipt(format!(
            "parse client-config receipt {}: {error}",
            path.display()
        ))
    })?;
    if receipt.schema != CLIENT_CONFIG_RECEIPT_SCHEMA
        || receipt.version != CLIENT_CONFIG_RECEIPT_VERSION
    {
        return Err(ClientConfigError::InvalidReceipt(format!(
            "unsupported client-config receipt '{}', version {}",
            receipt.schema, receipt.version
        )));
    }
    if receipt.files.is_empty() || receipt.files.len() > MAX_OPERATION_FILES {
        return Err(ClientConfigError::InvalidReceipt(
            "client-config receipt has an invalid file count".to_owned(),
        ));
    }
    receipt.receipt_path = path.to_owned();
    Ok(receipt)
}

fn write_receipt(receipt: &AppliedReceipt) -> EngineResult<()> {
    let mut bytes = serde_json::to_vec_pretty(receipt).map_err(|error| {
        ClientConfigError::Custody(anyhow::anyhow!("encode client-config receipt: {error}"))
    })?;
    bytes.push(b'\n');
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > MAX_RECEIPT_BYTES {
        return Err(ClientConfigError::Custody(anyhow::anyhow!(
            "client-config receipt exceeds its bounded size"
        )));
    }
    atomic_replace(&receipt.receipt_path, &bytes, Some(0o600))
}

fn read_client_file(path: &Path) -> EngineResult<Option<Vec<u8>>> {
    read_bounded_regular(path, MAX_CLIENT_CONFIG_BYTES).map_err(ClientConfigError::Custody)
}

fn read_bounded_receipt(path: &Path) -> EngineResult<Option<Vec<u8>>> {
    read_bounded_regular(path, MAX_RECEIPT_BYTES).map_err(ClientConfigError::Custody)
}

// The filesystem primitives below are lifted from `src/tool_gateway/import.rs`
// (where they are private), with error plumbing adapted to
// `ClientConfigError`. Keep their semantics in lockstep: create-new 0600
// no-follow backups, fsync-then-rename publication with parent sync, and
// symlink-refusing metadata reads.

fn create_private_directory(path: &Path) -> EngineResult<()> {
    let result = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))?;
        }
        Ok(())
    })();
    result.map_err(|error| {
        ClientConfigError::Custody(anyhow::anyhow!(
            "create client-config operation directory {}: {error}",
            path.display()
        ))
    })
}

fn write_new_private_file(path: &Path, bytes: &[u8]) -> EngineResult<()> {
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
        let mut file = options.open(path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        if let Some(parent) = path.parent() {
            File::open(parent)?.sync_all()?;
        }
        Ok(())
    })();
    result.map_err(|error| {
        ClientConfigError::Custody(anyhow::anyhow!(
            "create client-config backup {}: {error}",
            path.display()
        ))
    })
}

fn atomic_replace(path: &Path, bytes: &[u8], mode: Option<u32>) -> EngineResult<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("client-config");
    let temp = parent.join(format!(
        ".{file_name}.throttle-client-config-{}.pending",
        uuid::Uuid::new_v4()
    ));
    let result = (|| -> std::io::Result<()> {
        std::fs::create_dir_all(parent)?;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options
                .mode(mode.unwrap_or(0o600))
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW);
        }
        let mut file = options.open(&temp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        // A create-new open honors the umask, so a preserved preimage mode
        // wider than the mask (e.g. 0644) must be restated explicitly.
        #[cfg(unix)]
        if let Some(mode) = mode {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&temp, std::fs::Permissions::from_mode(mode))?;
        }
        std::fs::rename(&temp, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    result.map_err(|error| {
        ClientConfigError::Custody(anyhow::anyhow!(
            "install client-config file {}: {error}",
            path.display()
        ))
    })
}

fn remove_file_durably(path: &Path) -> EngineResult<()> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => {
            return Err(ClientConfigError::Custody(anyhow::anyhow!(
                "remove created client-config file {}: {error}",
                path.display()
            )))
        }
    }
    if let Some(parent) = path.parent() {
        let result = File::open(parent).and_then(|dir| dir.sync_all());
        if let Err(error) = result {
            return Err(ClientConfigError::Custody(anyhow::anyhow!(
                "sync client-config parent {}: {error}",
                parent.display()
            )));
        }
    }
    Ok(())
}

fn file_mode(path: &Path) -> EngineResult<Option<u32>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        match std::fs::symlink_metadata(path) {
            Ok(metadata) => Ok(Some(metadata.permissions().mode() & 0o777)),
            Err(error) => Err(ClientConfigError::Custody(anyhow::anyhow!(
                "inspect client-config file {}: {error}",
                path.display()
            ))),
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_root(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!("client-config-{label}-{}", uuid::Uuid::new_v4()))
    }

    fn stage_replace(changes: &mut ChangeSet, path: &Path, format: EditFormat, next: &[u8]) {
        let next = next.to_vec();
        changes
            .stage(path, format, "test edit", move |_| Ok(Some(next)))
            .unwrap();
    }

    #[test]
    fn apply_and_restore_round_trip_covers_replacement_and_creation() {
        let root = test_root("roundtrip");
        let home = root.join("home");
        std::fs::create_dir_all(&home).unwrap();
        let json = home.join(".claude.json");
        let toml = home.join(".codex/config.toml");
        std::fs::create_dir_all(toml.parent().unwrap()).unwrap();
        let json_before = br#"{"custom":"keep"}"#;
        let toml_before = b"custom_key = \"keep\"\n";
        std::fs::write(&json, json_before).unwrap();
        std::fs::write(&toml, toml_before).unwrap();
        let created = home.join(".config/opencode/opencode.json");

        let mut changes = ChangeSet::new();
        stage_replace(&mut changes, &json, EditFormat::Json, br#"{"managed":1}"#);
        stage_replace(&mut changes, &toml, EditFormat::Toml, b"managed = 1\n");
        stage_replace(&mut changes, &created, EditFormat::Json, br#"{"new":1}"#);
        let receipt = apply(&changes.into_edits(), &root.join("receipts"), 7).unwrap();
        assert!(receipt.complete);
        assert_eq!(receipt.files.len(), 3);
        assert!(receipt
            .files
            .iter()
            .all(|file| file.state == ClientFileState::Replaced));
        let created_receipt = receipt
            .files
            .iter()
            .find(|file| file.original == created)
            .unwrap();
        assert!(created_receipt.before_sha256.is_none());
        assert!(created_receipt.backup.is_none());
        assert_eq!(created_receipt.bytes, 0);
        assert_eq!(std::fs::read(&json).unwrap(), br#"{"managed":1}"#);
        assert_eq!(std::fs::read(&created).unwrap(), br#"{"new":1}"#);
        // Every replaced preimage has a byte-identical backup in the
        // operation directory.
        for file in receipt.files.iter().filter(|file| file.backup.is_some()) {
            let backup = std::fs::read(file.backup.as_ref().unwrap()).unwrap();
            assert_eq!(sha256_hex(&backup), *file.before_sha256.as_ref().unwrap());
        }

        let report = restore(&receipt.receipt_path).unwrap();
        assert!(report.refused.is_empty());
        assert_eq!(report.restored.len(), 3);
        assert_eq!(std::fs::read(&json).unwrap(), json_before);
        assert_eq!(std::fs::read(&toml).unwrap(), toml_before);
        assert!(!created.exists(), "restore removes a recorded creation");

        // Restore is idempotent: a second run reports the same files as
        // restored and changes nothing.
        let again = restore(&receipt.receipt_path).unwrap();
        assert!(again.refused.is_empty());
        assert_eq!(again.restored.len(), 3);
        assert_eq!(std::fs::read(&json).unwrap(), json_before);
        assert!(!created.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn restore_refuses_later_edits_per_file_while_restoring_the_rest() {
        let root = test_root("later-edit");
        let edited = root.join("edited.toml");
        let clean = root.join("clean.toml");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&edited, b"a = 1\n").unwrap();
        std::fs::write(&clean, b"b = 1\n").unwrap();

        let mut changes = ChangeSet::new();
        stage_replace(&mut changes, &edited, EditFormat::Toml, b"a = 2\n");
        stage_replace(&mut changes, &clean, EditFormat::Toml, b"b = 2\n");
        let receipt = apply(&changes.into_edits(), &root.join("receipts"), 9).unwrap();

        std::fs::write(&edited, b"user = \"later\"\n").unwrap();
        let report = restore(&receipt.receipt_path).unwrap();
        assert_eq!(report.restored, vec![clean.clone()]);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].path, edited);
        assert!(report.refused[0]
            .reason
            .contains("refusing to overwrite later edits"));
        assert_eq!(std::fs::read(&edited).unwrap(), b"user = \"later\"\n");
        assert_eq!(std::fs::read(&clean).unwrap(), b"b = 1\n");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn restore_deletes_a_created_file_only_when_live_equals_the_postimage() {
        let root = test_root("created-edit");
        let created = root.join("nested/created.json");
        let mut changes = ChangeSet::new();
        stage_replace(&mut changes, &created, EditFormat::Json, br#"{"new":1}"#);
        let receipt = apply(&changes.into_edits(), &root.join("receipts"), 11).unwrap();

        std::fs::write(&created, br#"{"user":"kept"}"#).unwrap();
        let report = restore(&receipt.receipt_path).unwrap();
        assert_eq!(report.refused.len(), 1);
        assert_eq!(std::fs::read(&created).unwrap(), br#"{"user":"kept"}"#);

        std::fs::write(&created, br#"{"new":1}"#).unwrap();
        let report = restore(&receipt.receipt_path).unwrap();
        assert!(report.refused.is_empty());
        assert!(!created.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn backup_failure_leaves_every_original_untouched() {
        let root = test_root("backup-failure");
        let a = root.join("a.json");
        let b = root.join("b.json");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&a, b"{}").unwrap();
        std::fs::write(&b, b"{}").unwrap();
        let mut changes = ChangeSet::new();
        stage_replace(&mut changes, &a, EditFormat::Json, br#"{"a":1}"#);
        stage_replace(&mut changes, &b, EditFormat::Json, br#"{"b":1}"#);

        // The receipt root path is occupied by a regular file, so the
        // operation directory cannot be created.
        let blocked = root.join("blocked");
        std::fs::write(&blocked, b"blocked").unwrap();
        assert!(apply(changes.edits(), &blocked, 13).is_err());
        assert_eq!(std::fs::read(&a).unwrap(), b"{}");
        assert_eq!(std::fs::read(&b).unwrap(), b"{}");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn drift_between_planning_and_apply_refuses_the_whole_operation() {
        let root = test_root("drift");
        let target = root.join("target.toml");
        let sibling = root.join("sibling.toml");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&target, b"a = 1\n").unwrap();
        std::fs::write(&sibling, b"b = 1\n").unwrap();
        let mut changes = ChangeSet::new();
        stage_replace(&mut changes, &target, EditFormat::Toml, b"a = 2\n");
        stage_replace(&mut changes, &sibling, EditFormat::Toml, b"b = 2\n");

        std::fs::write(&target, b"a = \"changed\"\n").unwrap();
        let error = apply(changes.edits(), &root.join("receipts"), 17).unwrap_err();
        assert!(matches!(error, ClientConfigError::Drifted { .. }));
        assert_eq!(std::fs::read(&target).unwrap(), b"a = \"changed\"\n");
        assert_eq!(
            std::fs::read(&sibling).unwrap(),
            b"b = 1\n",
            "phase-1 drift must refuse before any file is written"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn modes_are_preserved_forced_and_defaulted() {
        use std::os::unix::fs::PermissionsExt as _;
        let root = test_root("modes");
        std::fs::create_dir_all(&root).unwrap();
        let preserved = root.join("preserved.toml");
        let forced = root.join("forced.toml");
        let created = root.join("created.toml");
        std::fs::write(&preserved, b"a = 1\n").unwrap();
        std::fs::write(&forced, b"b = 1\n").unwrap();
        std::fs::set_permissions(&preserved, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::fs::set_permissions(&forced, std::fs::Permissions::from_mode(0o644)).unwrap();

        let mut changes = ChangeSet::new();
        stage_replace(&mut changes, &preserved, EditFormat::Toml, b"a = 2\n");
        changes
            .stage_with_mode(&forced, EditFormat::Toml, "test edit", 0o600, |_| {
                Ok(Some(b"b = 2\n".to_vec()))
            })
            .unwrap();
        stage_replace(&mut changes, &created, EditFormat::Toml, b"c = 2\n");
        apply(&changes.into_edits(), &root.join("receipts"), 19).unwrap();

        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&preserved), 0o644, "existing mode must be preserved");
        assert_eq!(mode(&forced), 0o600, "stage_with_mode must force the mode");
        assert_eq!(mode(&created), 0o600, "a created file defaults to 0600");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn staging_is_read_through_and_drops_no_ops() {
        let root = test_root("staging");
        std::fs::create_dir_all(&root).unwrap();
        let target = root.join("shared.json");
        std::fs::write(&target, br#"{"keep":1}"#).unwrap();

        let mut changes = ChangeSet::new();
        // A closure that declines leaves nothing staged.
        assert!(!changes
            .stage(&target, EditFormat::Json, "decline", |_| Ok(None))
            .unwrap());
        // A byte-identical postimage is dropped as a no-op.
        assert!(!changes
            .stage(&target, EditFormat::Json, "no-op", |current| Ok(Some(
                current.unwrap().to_vec()
            )))
            .unwrap());
        assert!(changes.is_empty());

        // Two stages of one path chain: the second sees the first's pending
        // postimage, and the receipt gets one before/after pair.
        assert!(changes
            .stage(&target, EditFormat::Json, "first", |_| Ok(Some(
                br#"{"keep":1,"a":1}"#.to_vec()
            )))
            .unwrap());
        assert!(changes
            .stage(&target, EditFormat::Json, "second", |current| {
                assert_eq!(current.unwrap(), br#"{"keep":1,"a":1}"#);
                Ok(Some(br#"{"keep":1,"a":1,"b":1}"#.to_vec()))
            })
            .unwrap());
        let edits = changes.into_edits();
        assert_eq!(edits.len(), 1);
        let receipt = apply(&edits, &root.join("receipts"), 23).unwrap();
        assert_eq!(receipt.files.len(), 1);
        assert_eq!(
            std::fs::read(&target).unwrap(),
            br#"{"keep":1,"a":1,"b":1}"#
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn receipt_rewrites_are_idempotent_and_survive_reload() {
        let root = test_root("receipt-reload");
        let target = root.join("target.raw");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(&target, b"before").unwrap();
        let mut changes = ChangeSet::new();
        stage_replace(&mut changes, &target, EditFormat::Raw, b"after");
        let receipt = apply(&changes.into_edits(), &root.join("receipts"), 29).unwrap();

        let reloaded = load_receipt(&receipt.receipt_path).unwrap();
        assert_eq!(reloaded, receipt);
        write_receipt(&reloaded).unwrap();
        assert_eq!(load_receipt(&receipt.receipt_path).unwrap(), receipt);

        // The crash prefix: state stuck at BackedUp after the rename. The
        // durable planned postimage digest still authorizes the restore, and
        // a later edit is still refused.
        let mut crashed = receipt.clone();
        crashed.complete = false;
        crashed.files[0].state = ClientFileState::BackedUp;
        write_receipt(&crashed).unwrap();
        let report = restore(&receipt.receipt_path).unwrap();
        assert!(report.refused.is_empty());
        assert_eq!(std::fs::read(&target).unwrap(), b"before");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn apply_rejects_empty_and_duplicate_plans() {
        let root = test_root("invalid-plan");
        std::fs::create_dir_all(&root).unwrap();
        let error = apply(&[], &root.join("receipts"), 31).unwrap_err();
        assert!(matches!(error, ClientConfigError::InvalidPlan(_)));

        let target = root.join("dup.raw");
        let edit = plan_edit(&target, EditFormat::Raw, "dup", |_| Ok(Some(b"x".to_vec())))
            .unwrap()
            .unwrap();
        let error = apply(&[edit.clone(), edit], &root.join("receipts"), 37).unwrap_err();
        assert!(matches!(error, ClientConfigError::InvalidPlan(_)));
        assert!(!target.exists());
        let _ = std::fs::remove_dir_all(root);
    }

    /// Foreign, operator-authored YAML: comments, quoting styles, nesting,
    /// a sequence, and non-string scalars.
    const FOREIGN_YAML: &str = "# operator note: hand-tuned — keep
theme: dark
editor:
  command: nvim
  args:
    - --clean
retries: 3
telemetry: false
paths:
  - /a
  - /b
";

    /// The managed dsh route this module's first consumer writes (interface
    /// contract: `llm-deepseek` section, env indirection, never a literal
    /// secret).
    fn insert_managed_route(doc: &mut serde_yaml::Mapping, port: u16) {
        let mut route = serde_yaml::Mapping::new();
        route.insert("baseURL".into(), format!("http://127.0.0.1:{port}").into());
        route.insert("apiKeyEnv".into(), "THROTTLE_DEEPSEEK_CLIENT_TOKEN".into());
        doc.insert("llm-deepseek".into(), serde_yaml::Value::Mapping(route));
    }

    #[test]
    fn yaml_create_new_file_lands_at_the_staged_mode() {
        let root = test_root("yaml-create");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(".dsh/settings.yaml");

        let mut changes = ChangeSet::new();
        let staged = changes
            .stage_with_mode(
                &path,
                EditFormat::Yaml,
                "test yaml create",
                0o600,
                |current| {
                    assert!(current.is_none());
                    yaml_read_modify_write(&path, current, |doc| {
                        insert_managed_route(doc, 8090);
                        Ok(())
                    })
                },
            )
            .unwrap();
        assert!(staged);
        let receipt = apply(&changes.into_edits(), &root.join("receipts"), 41).unwrap();
        assert!(receipt.complete);
        assert_eq!(receipt.files.len(), 1);
        assert_eq!(receipt.files[0].format, EditFormat::Yaml);
        assert!(receipt.files[0].before_sha256.is_none(), "a creation");

        let written = std::fs::read(&path).unwrap();
        let parsed = parse_yaml_config(&path, Some(&written)).unwrap();
        let route = parsed
            .get("llm-deepseek")
            .and_then(|value| value.as_mapping())
            .expect("managed section present");
        assert_eq!(
            route.get("baseURL").and_then(|value| value.as_str()),
            Some("http://127.0.0.1:8090")
        );
        assert_eq!(
            route.get("apiKeyEnv").and_then(|value| value.as_str()),
            Some("THROTTLE_DEEPSEEK_CLIENT_TOKEN")
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "stage_with_mode must land a 0600 creation");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn yaml_edit_preserves_foreign_keys_and_values() {
        let root = test_root("yaml-foreign");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("settings.yaml");
        std::fs::write(&path, FOREIGN_YAML).unwrap();

        let mut changes = ChangeSet::new();
        assert!(changes
            .stage(&path, EditFormat::Yaml, "test yaml edit", |current| {
                yaml_read_modify_write(&path, current, |doc| {
                    insert_managed_route(doc, 8090);
                    Ok(())
                })
            })
            .unwrap());
        apply(&changes.into_edits(), &root.join("receipts"), 43).unwrap();

        let written = std::fs::read(&path).unwrap();
        let reparsed = parse_yaml_config(&path, Some(&written)).unwrap();
        let original = parse_yaml_config(&path, Some(FOREIGN_YAML.as_bytes())).unwrap();
        // Every foreign key and value survives the round-trip
        // byte-meaningfully: semantically identical after re-parse …
        for (key, value) in &original {
            assert_eq!(
                reparsed.get(key),
                Some(value),
                "foreign entry {key:?} must survive the managed edit"
            );
        }
        // … in its original order, with the managed section appended.
        let keys: Vec<&str> = reparsed.keys().filter_map(|key| key.as_str()).collect();
        assert_eq!(
            keys,
            [
                "theme",
                "editor",
                "retries",
                "telemetry",
                "paths",
                "llm-deepseek"
            ],
            "foreign key order must be preserved"
        );
        // KNOWN LIMITATION, pinned deliberately (module doc): the serde
        // round-trip drops comments on a genuine rewrite. If a lossless YAML
        // editor ever replaces it, relax this assert in the same change that
        // documents the upgrade.
        let text = String::from_utf8(written).unwrap();
        assert!(
            !text.contains("operator note"),
            "a genuine rewrite currently normalizes comments away; \
             lossless preservation would be an upgrade to document, not a silent drift"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn yaml_restore_returns_the_exact_foreign_bytes() {
        let root = test_root("yaml-restore");
        std::fs::create_dir_all(&root).unwrap();
        let edited = root.join("settings.yaml");
        std::fs::write(&edited, FOREIGN_YAML).unwrap();
        let created = root.join(".dsh/settings.yaml");

        let mut changes = ChangeSet::new();
        for path in [&edited, &created] {
            assert!(changes
                .stage_with_mode(
                    path,
                    EditFormat::Yaml,
                    "test yaml restore",
                    0o600,
                    |current| {
                        yaml_read_modify_write(path, current, |doc| {
                            insert_managed_route(doc, 8090);
                            Ok(())
                        })
                    },
                )
                .unwrap());
        }
        let receipt = apply(&changes.into_edits(), &root.join("receipts"), 47).unwrap();
        assert_ne!(
            std::fs::read(&edited).unwrap(),
            FOREIGN_YAML.as_bytes(),
            "the rewrite really replaced the file"
        );

        let report = restore(&receipt.receipt_path).unwrap();
        assert!(report.refused.is_empty());
        assert_eq!(report.restored.len(), 2);
        assert_eq!(
            std::fs::read(&edited).unwrap(),
            FOREIGN_YAML.as_bytes(),
            "restore must return the byte-exact preimage, comments included"
        );
        assert!(
            !created.exists(),
            "restore removes a recorded YAML creation"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn yaml_receipt_is_minted_only_on_semantic_change() {
        let root = test_root("yaml-noop");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("settings.yaml");
        // Already-converged managed route, in foreign styling a serde
        // rewrite would normalize (comment, single quotes): only the
        // semantic no-op guard keeps this run receipt-free.
        let converged = "# keep me
llm-deepseek:
  baseURL: 'http://127.0.0.1:8090'
  apiKeyEnv: \"THROTTLE_DEEPSEEK_CLIENT_TOKEN\"
foo: 1
";
        std::fs::write(&path, converged).unwrap();
        let receipts = root.join("receipts");

        let mut changes = ChangeSet::new();
        assert!(!changes
            .stage_with_mode(&path, EditFormat::Yaml, "no-op", 0o600, |current| {
                yaml_read_modify_write(&path, current, |doc| {
                    insert_managed_route(doc, 8090);
                    Ok(())
                })
            })
            .unwrap());
        assert!(changes.is_empty(), "a converged file stages nothing");
        assert_eq!(
            std::fs::read(&path).unwrap(),
            converged.as_bytes(),
            "a no-op run leaves the foreign bytes (comment, quoting) untouched"
        );
        assert!(
            !receipts.exists(),
            "no receipt may be minted without a change"
        );

        // A genuine change (different port) stages and mints exactly one
        // receipt …
        let mut changes = ChangeSet::new();
        assert!(changes
            .stage_with_mode(&path, EditFormat::Yaml, "real change", 0o600, |current| {
                yaml_read_modify_write(&path, current, |doc| {
                    insert_managed_route(doc, 10090);
                    Ok(())
                })
            })
            .unwrap());
        let receipt = apply(&changes.into_edits(), &receipts, 53).unwrap();
        assert!(receipt.complete);
        assert_eq!(std::fs::read_dir(&receipts).unwrap().count(), 1);

        // … after which the same reconciliation is a no-op again.
        let mut changes = ChangeSet::new();
        assert!(!changes
            .stage_with_mode(&path, EditFormat::Yaml, "converged", 0o600, |current| {
                yaml_read_modify_write(&path, current, |doc| {
                    insert_managed_route(doc, 10090);
                    Ok(())
                })
            })
            .unwrap());
        assert!(changes.is_empty());
        assert_eq!(std::fs::read_dir(&receipts).unwrap().count(), 1);
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn yaml_parse_refuses_non_mapping_roots_and_accepts_empty_documents() {
        let root = test_root("yaml-parse");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("settings.yaml");

        assert!(parse_yaml_config(&path, None).unwrap().is_empty());
        assert!(parse_yaml_config(&path, Some(b"")).unwrap().is_empty());
        assert!(parse_yaml_config(&path, Some(b"\n  \n"))
            .unwrap()
            .is_empty());
        assert!(parse_yaml_config(&path, Some(b"---\n")).unwrap().is_empty());

        let error = parse_yaml_config(&path, Some(b"- 1\n- 2\n")).unwrap_err();
        assert!(error.to_string().contains("top level"));
        assert!(parse_yaml_config(&path, Some(b"a: [unclosed\n")).is_err());

        // The refusal reaches operators through the engine's Plan variant
        // with the path attached, and stages nothing.
        std::fs::write(&path, b"- 1\n- 2\n").unwrap();
        let mut changes = ChangeSet::new();
        let error = changes
            .stage(&path, EditFormat::Yaml, "foreign layer", |current| {
                yaml_read_modify_write(&path, current, |doc| {
                    insert_managed_route(doc, 8090);
                    Ok(())
                })
            })
            .unwrap_err();
        assert!(matches!(error, ClientConfigError::Plan { .. }));
        assert!(error.to_string().contains("settings.yaml"));
        assert!(changes.is_empty());
        assert_eq!(std::fs::read(&path).unwrap(), b"- 1\n- 2\n");
        let _ = std::fs::remove_dir_all(root);
    }
}
