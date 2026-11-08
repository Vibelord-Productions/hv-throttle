use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use throttle_base::{OrdinaryChildCommand, OrdinaryTokioChildCommand};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
#[cfg(test)]
use tokio::process::Command;
use tokio::sync::Semaphore;

use crate::config::{BridgeConfig, NetworkPolicy};
// The broker-resolving loader; `config::load_config` defers website-broker
// credentials so `config` no longer depends on `website`.
use crate::website::load_config_resolved as load_config;

static CODEX_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
static CLAUDE_SLOTS: OnceLock<Arc<Semaphore>> = OnceLock::new();
static ACTIVE_JOBS: AtomicUsize = AtomicUsize::new(0);
static BRIDGE_JOBS_PROCESS_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

struct ActiveJobGuard;
impl Drop for ActiveJobGuard {
    fn drop(&mut self) {
        ACTIVE_JOBS.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Best-effort recursive cleanup of a scratch directory on scope exit (used by
/// the single-shot [`run_once`] path to remove its ephemeral job home).
struct DirCleanup(PathBuf);
impl Drop for DirCleanup {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Construct an ordinary bridge child with reserved upstream authority removed.
/// Git is included: repository hooks, fsmonitor, and diff helpers make it a
/// repository-controlled execution boundary rather than a trusted utility.
fn reserved_safe_command(program: impl AsRef<OsStr>) -> OrdinaryTokioChildCommand {
    throttle_base::ordinary_tokio_child_command(program)
}

fn reserved_safe_std_command(program: impl AsRef<OsStr>) -> OrdinaryChildCommand {
    throttle_base::ordinary_child_command(program)
}

fn checked_duration_millis_u64(elapsed: Duration) -> Result<u64> {
    u64::try_from(elapsed.as_millis())
        .context("bridge wall-clock milliseconds exceed the durable timestamp domain")
}

fn now_ms() -> Result<u64> {
    wall_millis_at(SystemTime::now())
}

fn wall_millis_at(now: SystemTime) -> Result<u64> {
    let elapsed = now
        .duration_since(UNIX_EPOCH)
        .context("bridge wall clock predates the Unix epoch")?;
    checked_duration_millis_u64(elapsed)
}

/// Convert configured bridge timeout authority into Tokio's monotonic domain
/// without relying on `timeout`'s internal `Instant + Duration` construction.
/// A value outside this platform's representable instant range is refused
/// before the child/check future is polled; it must never panic or wrap into an
/// earlier plausible deadline.
fn checked_bridge_timeout_deadline_at(
    now: tokio::time::Instant,
    timeout_secs: u64,
) -> Result<tokio::time::Instant> {
    now.checked_add(Duration::from_secs(timeout_secs))
        .context("configured bridge timeout exceeds monotonic deadline range")
}

fn checked_bridge_timeout_deadline(timeout_secs: u64) -> Result<tokio::time::Instant> {
    checked_bridge_timeout_deadline_at(tokio::time::Instant::now(), timeout_secs)
}

fn bridge_root() -> PathBuf {
    throttle_base::product::production_paths()
        .data_dir()
        .join("bridge")
        .join("jobs")
}

fn job_dir(id: &str) -> PathBuf {
    bridge_root().join(id)
}
fn job_path(id: &str) -> PathBuf {
    job_path_in(&bridge_root(), id)
}

fn job_path_in(root: &Path, id: &str) -> PathBuf {
    root.join(id).join("job.json")
}

struct BridgeJobsMutationGuard<'a> {
    _process: MutexGuard<'a, ()>,
    #[cfg(unix)]
    file: std::fs::File,
}

#[cfg(unix)]
impl Drop for BridgeJobsMutationGuard<'_> {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd as _;

        let _ = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

impl<'a> BridgeJobsMutationGuard<'a> {
    fn acquire(root: &Path) -> Result<Self> {
        let process = BRIDGE_JOBS_PROCESS_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let parent = root
            .parent()
            .context("bridge job root has no parent directory")?;
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create bridge job parent directory {}", parent.display()))?;

        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd as _;
            use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

            let lock_path = root.with_extension("lock");
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
                .open(&lock_path)
                .with_context(|| format!("open bridge job lock {}", lock_path.display()))?;
            let metadata = file
                .metadata()
                .with_context(|| format!("inspect bridge job lock {}", lock_path.display()))?;
            if !metadata.is_file() {
                bail!(
                    "bridge job lock {} is not a regular file",
                    lock_path.display()
                );
            }
            if metadata.permissions().mode() & 0o7777 != 0o600 {
                file.set_permissions(std::fs::Permissions::from_mode(0o600))
                    .with_context(|| format!("secure bridge job lock {}", lock_path.display()))?;
            }
            loop {
                if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) } == 0 {
                    break;
                }
                let error = std::io::Error::last_os_error();
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(error)
                    .with_context(|| format!("acquire bridge job lock {}", lock_path.display()));
            }
            Ok(Self {
                _process: process,
                file,
            })
        }

        #[cfg(not(unix))]
        {
            Ok(Self { _process: process })
        }
    }
}

fn validate_job_id(id: &str) -> Result<()> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        bail!("invalid bridge job id");
    }
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum JobStatus {
    Queued,
    Running,
    Completed,
    Failed,
    Cancelled,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BridgeJob {
    pub id: String,
    pub status: JobStatus,
    pub provider: String,
    pub caller: String,
    #[serde(default)]
    pub depth: u8,
    pub workspace: PathBuf,
    pub base_commit: Option<String>,
    pub dirty_paths: Vec<String>,
    pub mode: String,
    pub network: NetworkPolicy,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    pub created_ms: u64,
    pub updated_ms: u64,
    pub summary: Option<String>,
    pub patch_path: Option<PathBuf>,
    pub applied: bool,
    pub review_provider: Option<String>,
    pub review_approved: bool,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ToolInput {
    task: Option<String>,
    workspace: Option<PathBuf>,
    mode: Option<String>,
    model: Option<String>,
    task_kind: Option<String>,
    network: Option<NetworkPolicy>,
    #[serde(default)]
    allowed_domains: Vec<String>,
    timeout: Option<u64>,
    id: Option<String>,
}

fn save_job(job: &BridgeJob) -> Result<()> {
    let root = bridge_root();
    let _guard = BridgeJobsMutationGuard::acquire(&root)?;
    let dir = root.join(&job.id);
    save_job_at_with(&dir, job, |_| Ok(()))
}

fn save_job_at_with(
    dir: &Path,
    job: &BridgeJob,
    after_create: impl FnOnce(&Path) -> Result<()>,
) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    after_create(dir)?;
    let path = dir.join("job.json");
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(job)?)?;
    std::fs::rename(tmp, path)?;
    Ok(())
}

pub fn get_job(id: &str) -> Result<Value> {
    validate_job_id(id)?;
    let bytes = std::fs::read(job_path(id)).with_context(|| format!("unknown bridge job {id}"))?;
    Ok(serde_json::from_slice::<Value>(&bytes)?)
}

pub fn list_jobs() -> Result<Value> {
    let mut jobs = Vec::new();
    let Ok(entries) = std::fs::read_dir(bridge_root()) else {
        return Ok(Value::Array(jobs));
    };
    for entry in entries.flatten() {
        if let Ok(bytes) = std::fs::read(entry.path().join("job.json")) {
            if let Ok(value) = serde_json::from_slice::<Value>(&bytes) {
                jobs.push(value);
            }
        }
    }
    jobs.sort_by_key(|v| {
        std::cmp::Reverse(v.get("created_ms").and_then(Value::as_u64).unwrap_or(0))
    });
    Ok(Value::Array(jobs))
}

pub fn cancel_job(id: &str) -> Result<()> {
    validate_job_id(id)?;
    let dir = job_dir(id);
    if !dir.exists() {
        bail!("unknown bridge job {id}");
    }
    std::fs::write(dir.join("cancel"), b"cancel requested\n")?;
    Ok(())
}

fn cleanup_jobs_at(root: &Path, retention_hours: u64, now: SystemTime) -> Result<()> {
    // Sample and validate deletion authority before opening the directory. A
    // pre-epoch or unrepresentable clock must preserve every job rather than
    // becoming `u64::MAX` and classifying every entry as expired.
    let now_ms = wall_millis_at(now)?;
    let retention_ms = retention_hours.saturating_mul(3_600_000);
    let cutoff = now_ms.saturating_sub(retention_ms);
    let Ok(entries) = std::fs::read_dir(root) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let job_path = path.join("job.json");
        let job = std::fs::read(&job_path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<BridgeJob>(&bytes).ok());
        let published_ms = job.as_ref().map(|job| job.updated_ms);
        let directory_ms = modified_millis(&path);
        let pending_ms = modified_millis(&path.join("job.tmp"));
        let Some(updated) = [
            published_ms,
            modified_millis(&job_path),
            directory_ms,
            pending_ms,
        ]
        .into_iter()
        .flatten()
        .max() else {
            // An entry whose fallback age cannot be established is not safe
            // deletion authority. Preserve it for a later, readable pass.
            continue;
        };
        if updated < cutoff {
            if let Some(job) = job {
                let worktree = path.join("worktree");
                if worktree.exists() {
                    let _ = reserved_safe_std_command("git")
                        .arg("-C")
                        .arg(&job.workspace)
                        .args(["worktree", "remove", "--force", "--force"])
                        .arg(&worktree)
                        .status();
                }
            }
            let _ = std::fs::remove_dir_all(path);
        }
    }
    Ok(())
}

fn modified_millis(path: &Path) -> Option<u64> {
    path.metadata()
        .ok()?
        .modified()
        .ok()
        .and_then(|modified| wall_millis_at(modified).ok())
}

pub fn cleanup_jobs(retention_hours: u64) -> Result<()> {
    let root = bridge_root();
    let _guard = BridgeJobsMutationGuard::acquire(&root)?;
    cleanup_jobs_at(&root, retention_hours, SystemTime::now())
}

async fn git_output(workspace: &Path, args: &[&str]) -> Result<String> {
    let output = reserved_safe_command("git")
        .arg("-C")
        .arg(workspace)
        .args(args)
        .output()
        .await?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
}

fn redact(mut text: String) -> String {
    for prefix in ["sk-ant-", "sk-proj-", "sk-"] {
        while let Some(start) = text.find(prefix) {
            let end = text[start..]
                .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | ',' | '}'))
                .map(|n| start + n)
                .unwrap_or(text.len());
            text.replace_range(start..end, "[REDACTED]");
        }
    }
    if text.len() > 256 * 1024 {
        text.truncate(256 * 1024);
        text.push_str("\n[truncated]");
    }
    text
}

fn legal_indirect_environment_name(name: &OsStr) -> bool {
    name.to_str()
        .is_some_and(|name| !name.is_empty() && !name.contains('\0') && !name.contains('='))
}

fn inherited_indirect_sensitive_environment_names() -> Vec<OsString> {
    crate::provider::Provider::indirect_sensitive_environment_name_sources()
        .filter_map(std::env::var_os)
        .filter(|name| legal_indirect_environment_name(name))
        .collect()
}

fn scrub_environment(command: &mut OrdinaryTokioChildCommand) {
    // Capture selector values while they are still names. Never look up a
    // captured name through `var_os`: the corresponding value is provider
    // authority and this boundary needs only enough information to remove it.
    // `vars_os` below enumerates inherited entries so prefix-owned names can be
    // removed; their values are immediately discarded and never used or logged.
    let indirect_names = inherited_indirect_sensitive_environment_names();
    for key in crate::provider::Provider::sensitive_environment_names() {
        command.env_remove(key);
    }
    for (key, _) in std::env::vars_os() {
        if crate::provider::Provider::environment_name_is_sensitive(&key.to_string_lossy()) {
            command.env_remove(key);
        }
    }
    for key in indirect_names {
        command.env_remove(key);
    }
}

fn provider_safe_command(program: impl AsRef<OsStr>) -> OrdinaryTokioChildCommand {
    let mut command = reserved_safe_command(program);
    scrub_environment(&mut command);
    command
}

fn configured_check_safe_command(program: impl AsRef<OsStr>) -> OrdinaryTokioChildCommand {
    let mut command = provider_safe_command(program);
    // Configured checks run through a non-login `sh -c`. Remove the two
    // portable shell startup selectors as well: otherwise a shell
    // implementation may source attacker-controlled bytes after the provider
    // environment has already been scrubbed and reintroduce that authority.
    for key in ["BASH_ENV", "ENV"] {
        command.env_remove(key);
    }
    command
}

fn scrub_configured_secrets(
    command: &mut OrdinaryTokioChildCommand,
    config: &crate::config::Config,
) {
    for key in [
        config.pools.claude.overflow.key_env.as_deref(),
        config.pools.codex.overflow.key_env.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        command.env_remove(key);
    }
    if let Some(path) = config.secrets.env_file.as_deref() {
        if let Ok(text) = std::fs::read_to_string(path) {
            for line in text.lines() {
                let line = line
                    .trim()
                    .strip_prefix("export ")
                    .unwrap_or(line.trim())
                    .trim_start();
                if let Some((key, _)) = line.split_once('=') {
                    let key = key.trim();
                    if !key.is_empty() {
                        command.env_remove(key);
                    }
                }
            }
        }
    }
}

pub(crate) fn normalize_allowed_domains(
    network: NetworkPolicy,
    allowed_domains: &[String],
) -> Result<Vec<String>> {
    if network != NetworkPolicy::Allowlisted {
        return Ok(Vec::new());
    }
    if allowed_domains.is_empty() {
        bail!("allowlisted network requires allowedDomains");
    }

    let mut normalized = BTreeSet::new();
    for raw in allowed_domains {
        let value = raw.trim();
        if value.is_empty() || value == "*" {
            bail!("invalid allowed domain '{raw}': unrestricted '*' is not an allowlist entry");
        }

        let (wildcard, host) = value
            .strip_prefix("*.")
            .map_or((false, value), |host| (true, host));
        let host = match url::Host::parse(host) {
            Ok(url::Host::Domain(domain)) => domain.to_ascii_lowercase(),
            Ok(url::Host::Ipv4(address)) if !wildcard => address.to_string(),
            Ok(url::Host::Ipv6(address)) if !wildcard => address.to_string(),
            _ => bail!(
                "invalid allowed domain '{raw}': expected a hostname, IP address, or leading '*.' DNS wildcard"
            ),
        };
        normalized.insert(if wildcard { format!("*.{host}") } else { host });
    }

    Ok(normalized.into_iter().collect())
}

/// The bridge child's generated Codex `config.toml`: the `throttle-codex`
/// custom provider pointed at this daemon's Codex listener.
///
/// Remote compaction (BEY-7181, 0.6.58 WP-3 step 6): the pinned Codex client
/// resolves a custom provider to `RemoteCompactionSupport::Unsupported` unless
/// its `capabilities.remote_compaction` override says otherwise
/// (`codex-rs/model-provider/src/capabilities.rs`, `from_config`, at
/// rust-v0.166.0), so by default the child compacts locally and this block
/// carries no `capabilities` table. Only `remote_compaction_v2`
/// (`[bridge].codex_remote_compaction_v2`, default off) writes
/// `remote_compaction = "v2"`. That setting is UNQUALIFIED: no captured native
/// compaction `/responses` request and successful continuation through this
/// generated attachment exists yet, so it stays off.
fn codex_client_config(
    host: &str,
    port: u16,
    throttle: &Path,
    remote_compaction_v2: bool,
) -> String {
    use toml_edit::{value, Array, DocumentMut, InlineTable, Value};

    let mut config = DocumentMut::new();
    config["model_provider"] = value("throttle-codex");
    config["model_providers"]["throttle-codex"]["base_url"] =
        value(format!("http://{host}:{port}/backend-api/codex"));
    config["model_providers"]["throttle-codex"]["name"] = value("Throttle Codex");
    config["model_providers"]["throttle-codex"]["wire_api"] = value("responses");
    config["model_providers"]["throttle-codex"]["supports_websockets"] = value(false);
    let mut trace_headers = InlineTable::new();
    trace_headers.insert("x-throttle-trace", Value::from("THROTTLE_TRACE"));
    config["model_providers"]["throttle-codex"]["env_http_headers"] = value(trace_headers);
    config["model_providers"]["throttle-codex"]["auth"]["command"] =
        value(throttle.to_string_lossy().as_ref());
    config["model_providers"]["throttle-codex"]["auth"]["args"] =
        value(Array::from_iter(["client-token", "codex"]));
    config["model_providers"]["throttle-codex"]["auth"]["refresh_interval_ms"] = value(300_000);
    if remote_compaction_v2 {
        config["model_providers"]["throttle-codex"]["capabilities"]["remote_compaction"] =
            value("v2");
    }

    config.to_string()
}

/// The `THROTTLE_TRACE` a bridge child runs with (BEY-6850). The generated
/// Codex client config sends `x-throttle-trace` from that variable, and the
/// child presents the managed pool token, so a child that inherited its
/// parent lane's `lanes/<ws>/<id>` would be indistinguishable from the lane
/// itself and would receive the lane's turn delivery (a message meant for the
/// parent, billed on every child turn). A child of a LANE keeps the parent
/// trace as a prefix for cost attribution, plus a `/bridge` segment that
/// makes it NOT a lane trace (`LaneTrace` admits exactly two segments): it is
/// never registered as the lane and never reads its inbox. This applies on
/// every daemon whatever its `lane_messaging` flag (the bridge process cannot
/// see the daemon's config); a lane trace is at most 135 bytes, so the child
/// trace always fits the 256-byte header grammar. Every other parent trace
/// (and an unset one) is passed through unchanged, exactly as before.
fn bridge_child_trace(parent: Option<&std::ffi::OsStr>) -> Option<String> {
    let parent = parent?.to_str()?;
    if crate::lane_bus::LaneTrace::parse(parent).is_some() {
        Some(format!("{parent}/bridge"))
    } else {
        (!parent.is_empty()).then(|| parent.to_owned())
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_agent(
    provider: &str,
    task: &str,
    worktree: &Path,
    model: Option<&str>,
    network: NetworkPolicy,
    allowed_domains: &[String],
    timeout_secs: u64,
    config: &crate::config::Config,
    managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    job_home: &Path,
    read_only: bool,
    depth: u8,
) -> Result<String> {
    // Validate the configured deadline before constructing or polling the
    // child wait future. `timeout(Duration, ..)` performs this addition inside
    // Tokio and can panic for an attacker-sized configuration value.
    let timeout_deadline = checked_bridge_timeout_deadline(timeout_secs)?;
    let claude_token = if provider == "claude" {
        Some(
            managed_local_tokens
                .for_pool("claude")
                .context("managed token snapshot has no Claude token")?
                .to_owned(),
        )
    } else {
        None
    };
    let mut command;
    let mut safe_environment_overrides = Vec::<(&'static str, OsString)>::new();
    if provider == "codex" {
        let codex_home = job_home.join("codex");
        std::fs::create_dir_all(&codex_home)?;
        let throttle = std::env::current_exe().unwrap_or_else(|_| PathBuf::from("throttle"));
        let client_config = codex_client_config(
            &config.server.host,
            config.pools.codex.port,
            &throttle,
            config.bridge.codex_remote_compaction_v2,
        );
        std::fs::write(codex_home.join("config.toml"), client_config)?;
        command = provider_safe_command(
            std::env::var_os(throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"))
                .unwrap_or_else(|| "codex".into()),
        );
        command
            .current_dir(worktree)
            .args([
                "exec",
                "--json",
                "--ephemeral",
                "--dangerously-bypass-approvals-and-sandbox",
                "-C",
            ])
            .arg(worktree);
        if let Some(model) = model {
            command.args(["--model", model]);
        }
        command.arg(task);
        safe_environment_overrides.push(("CODEX_HOME", codex_home.into_os_string()));
    } else {
        let home = job_home.join("claude-home");
        let config_dir = job_home.join("claude-config");
        let secure_storage_dir = job_home.join("claude-secure-storage");
        let xdg_config_home = job_home.join("claude-xdg-config");
        let settings_path = job_home.join("claude-settings.json");
        let managed_settings_path = job_home.join("claude-managed-settings.json");
        let remote_settings_path = job_home.join("claude-remote-settings.json");
        let claude_token = claude_token
            .as_deref()
            .context("Claude bridge worker has no managed token")?;
        for directory in [&home, &config_dir, &secure_storage_dir, &xdg_config_home] {
            std::fs::create_dir_all(directory)?;
        }
        // The Claude CLI self-sandboxes (bubblewrap) when settings enable it,
        // which needs unprivileged user namespaces the host may not grant — where
        // it can't, an enabled+failIfUnavailable sandbox refuses to start and the
        // worker never launches. Bridge workers are already isolated by the
        // deployment (host/container) + a throwaway git worktree + dry-run mode,
        // which is exactly why the codex worker runs full-perms
        // (`--dangerously-bypass-approvals-and-sandbox`). Start claude the same way
        // so its CLI never reaches for bwrap. The network policy is validated at
        // dispatch but, like the codex lane, is not enforced in-CLI here; host-level
        // isolation governs egress.
        let _ = (&network, &allowed_domains);
        let local_base_url = format!("http://{}:{}", config.server.host, config.pools.claude.port);
        std::fs::write(
            &settings_path,
            serde_json::to_vec_pretty(&json!({
                "env": {
                    "ANTHROPIC_BASE_URL": local_base_url.as_str(),
                    "ANTHROPIC_API_KEY": claude_token,
                    "ENABLE_TOOL_SEARCH": "true"
                }
            }))?,
        )?;
        std::fs::write(&managed_settings_path, b"{}\n")?;
        std::fs::write(&remote_settings_path, b"{}\n")?;
        command = provider_safe_command(
            std::env::var_os(throttle_base::product::PRODUCTION_IDENTITY.env_var("CLAUDE_BIN"))
                .unwrap_or_else(|| "claude".into()),
        );
        // The shared provider inventory deliberately preserves generic AWS
        // infrastructure authority for ordinary children. Claude itself can
        // interpret every AWS SDK selector as provider authority, so this
        // worker boundary removes the complete inherited chain, including
        // names introduced by future SDK releases.
        for (key, _) in std::env::vars_os() {
            if key.to_string_lossy().starts_with("AWS_") {
                command.env_remove(key);
            }
        }
        // `-p --output-format stream-json` REQUIRES `--verbose` — the CLI rejects
        // the combination otherwise ("--output-format=stream-json requires
        // --verbose"), which was the missing flag that stopped claude launching.
        command.current_dir(worktree).args([
            "-p",
            "--output-format",
            "stream-json",
            "--verbose",
            "--no-session-persistence",
            "--bare",
            "--setting-sources",
            "user",
            "--settings",
        ]);
        command.arg(&settings_path);
        // A read-only review runs in plan mode (reads only, never edits). A write
        // job takes full permissions so its tools run non-interactively — there is
        // no sandbox/approval prompt to hang on, matching the codex bypass.
        if read_only {
            command.args(["--permission-mode", "plan"]);
        } else {
            command.arg("--dangerously-skip-permissions");
        }
        if let Some(model) = model {
            command.args(["--model", model]);
        }
        command.arg(task);
        safe_environment_overrides.extend([
            ("HOME", home.as_os_str().to_os_string()),
            ("USERPROFILE", home.as_os_str().to_os_string()),
            ("CLAUDE_CONFIG_DIR", config_dir.into_os_string()),
            (
                "CLAUDE_SECURESTORAGE_CONFIG_DIR",
                secure_storage_dir.into_os_string(),
            ),
            ("XDG_CONFIG_HOME", xdg_config_home.into_os_string()),
            (
                "CLAUDE_CODE_MANAGED_SETTINGS_PATH",
                managed_settings_path.into_os_string(),
            ),
            (
                "CLAUDE_CODE_REMOTE_SETTINGS_PATH",
                remote_settings_path.into_os_string(),
            ),
            ("ANTHROPIC_BASE_URL", OsString::from(local_base_url)),
            ("ANTHROPIC_API_KEY", OsString::from(claude_token)),
        ]);
    }
    scrub_configured_secrets(&mut command, config);
    // Apply trusted provider roots and the Claude local attachment last. An
    // operator-configured secret name may collide with any environment key,
    // but it must not erase these isolation controls.
    for (key, value) in safe_environment_overrides {
        command.env(key, value);
    }
    command.env("THROTTLE_BRIDGE_DEPTH", depth.saturating_add(1).to_string());
    if let Some(trace) = bridge_child_trace(std::env::var_os("THROTTLE_TRACE").as_deref()) {
        command.env("THROTTLE_TRACE", trace);
    } else {
        command.env_remove("THROTTLE_TRACE");
    }
    command
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let child = command.spawn()?;
    let cancel_path = job_home.join("cancel");
    let wait = async move {
        let output = child.wait_with_output();
        tokio::pin!(output);
        loop {
            tokio::select! {
                result = &mut output => return result.map_err(anyhow::Error::from),
                _ = tokio::time::sleep(std::time::Duration::from_millis(250)) => {
                    if cancel_path.exists() { bail!("cancelled"); }
                }
            }
        }
    };
    let output = tokio::time::timeout_at(timeout_deadline, wait)
        .await
        .context("bridge agent timed out")??;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    if !output.status.success() {
        bail!("{provider} agent failed: {}", redact(combined));
    }
    Ok(redact(combined))
}

fn has_exact_review_approval(output: &str) -> bool {
    const MARKER: &str = "THROTTLE_REVIEW_APPROVED";
    let exact_last_line = |text: &str| {
        text.lines()
            .rev()
            .find(|line| !line.trim().is_empty())
            .map(str::trim)
            == Some(MARKER)
    };
    if exact_last_line(output) {
        return true;
    }
    output
        .lines()
        .rev()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .any(|value| {
            [
                value.get("result"),
                value.pointer("/item/text"),
                value.get("text"),
            ]
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(&exact_last_line)
        })
}

async fn execute_job(
    mut job: BridgeJob,
    input: ToolInput,
    bridge: BridgeConfig,
    config_path: Option<PathBuf>,
    managed_local_tokens: throttle_base::ManagedLocalClientTokens,
) {
    let _active_guard = ActiveJobGuard;
    let result: Result<()> = async {
        job.status = JobStatus::Running; job.updated_ms = now_ms()?; save_job(&job)?;
        if job_dir(&job.id).join("cancel").exists() { bail!("cancelled"); }
        let config = load_config(config_path.as_deref())?;
        if !bridge.network_ceiling.permits(job.network) { bail!("requested network policy exceeds operator ceiling"); }
        if normalize_allowed_domains(job.network, &job.allowed_domains)? != job.allowed_domains {
            bail!("bridge job contains a non-canonical network allowlist");
        }
        if job.depth >= bridge.max_depth { bail!("bridge recursion depth exceeded"); }

        let repo = git_output(&job.workspace, &["rev-parse", "--show-toplevel"]).await?;
        let repo = PathBuf::from(repo);
        let base = git_output(&repo, &["rev-parse", "HEAD"]).await?;
        job.base_commit = Some(base.clone());
        let dirty = git_output(&repo, &["status", "--porcelain"]).await.unwrap_or_default();
        job.dirty_paths = dirty.lines().map(ToOwned::to_owned).collect(); save_job(&job)?;

        let worktree = job_dir(&job.id).join("worktree");
        let worktree_s = worktree.to_string_lossy().into_owned();
        let output = reserved_safe_command("git").arg("-C").arg(&repo)
            .args(["worktree", "add", "--detach", "--lock", &worktree_s, &base]).output().await?;
        if !output.status.success() { bail!("failed to create isolated worktree: {}", String::from_utf8_lossy(&output.stderr)); }

        let semaphore = if job.provider == "codex" {
            CODEX_SLOTS.get_or_init(|| Arc::new(Semaphore::new(bridge.concurrency_per_provider))).clone()
        } else {
            CLAUDE_SLOTS.get_or_init(|| Arc::new(Semaphore::new(bridge.concurrency_per_provider))).clone()
        };
        let _permit = semaphore.acquire().await?;
        let task = input.task.as_deref().context("task is required")?;
        let mut models = Vec::new();
        models.push(input.model.clone());
        let fallbacks = if job.provider == "codex" { &bridge.codex_fallback_models } else { &bridge.claude_fallback_models };
        models.extend(fallbacks.iter().cloned().map(Some));
        let timeout_secs = input.timeout.unwrap_or(bridge.timeout_secs).min(bridge.timeout_secs);
        let mut output = None;
        let mut last_error = None;
        for model in models {
            match run_agent(&job.provider, task, &worktree, model.as_deref(), job.network,
                &job.allowed_domains, timeout_secs,
                &config, &managed_local_tokens, &job_dir(&job.id), job.mode == "consult", job.depth).await {
                Ok(value) => { output = Some(value); break; }
                Err(error) => last_error = Some(error),
            }
        }
        let output = output.ok_or_else(|| last_error.unwrap_or_else(|| anyhow::anyhow!("no bridge model available")))?;
        std::fs::write(job_dir(&job.id).join("output.txt"), &output)?;
        job.summary = Some(output.lines().last().unwrap_or("agent completed").chars().take(500).collect());

        let intent = reserved_safe_command("git").arg("-C").arg(&worktree)
            .args(["add", "-N", "--", "."]).output().await?;
        if !intent.status.success() {
            bail!("failed to include new files in bridge patch: {}", String::from_utf8_lossy(&intent.stderr));
        }
        let patch = reserved_safe_command("git").arg("-C").arg(&worktree)
            .args(["diff", "--binary", &base]).output().await?;
        let patch_path = job_dir(&job.id).join("changes.patch");
        std::fs::write(&patch_path, &patch.stdout)?;
        job.patch_path = Some(patch_path.clone());

        let mut check_log = String::new();
        // The whitespace invariant, from the ONE apply-gate implementation.
        // It runs for BOTH modes here (a consult job is rejected on a dirty
        // whitespace diff exactly as before); the apply leg below re-runs it
        // inside the gate, after the reviewing agent has had the worktree.
        crate::apply_gate::git_diff_check(&worktree).await.map_err(|_| anyhow::anyhow!("git diff --check failed"))?;
        // The operator's configured checks stay here: they gate consult jobs
        // too, and they carry bridge-specific execution policy (shell form,
        // scrubbed environment, config-derived secret scrubbing, the recursion
        // depth env). They are not an apply-time invariant, so the gate below
        // is handed no argv checks.
        for check in &bridge.required_checks {
            let mut check_command = configured_check_safe_command("sh");
            check_command.current_dir(&worktree).args(["-c", check]);
            scrub_configured_secrets(&mut check_command, &config);
            check_command.env("THROTTLE_BRIDGE_DEPTH", job.depth.saturating_add(1).to_string());
            let check_deadline = checked_bridge_timeout_deadline(timeout_secs)?;
            let checked = tokio::time::timeout_at(
                check_deadline,
                check_command.output(),
            ).await.context("configured check timed out")??;
            check_log.push_str(&format!("$ {check}\n{}{}\n", String::from_utf8_lossy(&checked.stdout), String::from_utf8_lossy(&checked.stderr)));
            if !checked.status.success() { bail!("configured check failed: {check}"); }
        }
        if !check_log.is_empty() { std::fs::write(job_dir(&job.id).join("checks.txt"), redact(check_log))?; }

        if job.mode == "apply" && !patch.stdout.is_empty() {
            let reviewer = if job.provider == "codex" { "claude" } else { "codex" };
            job.review_provider = Some(reviewer.into()); save_job(&job)?;
            let review_task = format!(
                "Independently review the current worktree diff against this task:\n{task}\nRun appropriate checks. If and only if it is correct and safe, end with the exact marker THROTTLE_REVIEW_APPROVED. Do not edit files.");
            let review = run_agent(reviewer, &review_task, &worktree, None, NetworkPolicy::None, &[],
                timeout_secs, &config, &managed_local_tokens, &job_dir(&job.id), true, job.depth).await?;
            std::fs::write(job_dir(&job.id).join("review.txt"), &review)?;
            job.review_approved = has_exact_review_approval(&review);
            let changed = git_output(&worktree, &["diff", "--name-only", &base]).await?.lines().map(ToOwned::to_owned).collect::<Vec<_>>();
            // EVERY apply invariant, from the ONE shared implementation
            // (src/apply_gate.rs): repo apply lock, parent HEAD == base,
            // changed ∩ dirty == ∅, the independent opposite-provider
            // approval, `git diff --check`, then `git apply --check` + apply.
            // The refusals map onto this path's historical error strings
            // verbatim so caller-visible messages do not drift.
            let authors = [job.provider.clone()];
            let approvers = [reviewer.to_owned()];
            let mut spec = crate::apply_gate::ApplySpec::new(&repo, &patch_path, &base);
            spec.changed_paths = &changed;
            spec.extra_dirty_porcelain = &job.dirty_paths;
            spec.approval = crate::apply_gate::ApprovalEvidence {
                required: true,
                marker_present: job.review_approved,
                authors: &authors,
                approvers: &approvers,
            };
            spec.whitespace_check_dir = Some(&worktree);
            crate::apply_gate::run_apply_gate(&spec).await.map_err(|refusal| {
                use crate::apply_gate::ApplyRefusal as R;
                match refusal {
                    R::MissingApproval { .. } => anyhow::anyhow!("independent review did not approve; patch retained without touching parent"),
                    R::BaseMoved { .. } => anyhow::anyhow!("parent HEAD changed; patch retained"),
                    R::DirtyOverlap { .. } => anyhow::anyhow!("patch overlaps dirty parent paths; patch retained"),
                    R::WhitespaceCheckFailed { .. } => anyhow::anyhow!("git diff --check failed"),
                    R::CheckFailed { cmd, .. } => anyhow::anyhow!("configured check failed: {cmd}"),
                    R::PatchInapplicable { .. } => anyhow::anyhow!("git apply --check failed; patch retained"),
                    R::ApplyFailed { .. } => anyhow::anyhow!("git apply failed; patch retained"),
                    R::LockHeld { source } | R::Io { source } => source,
                }
            })?;
            job.applied = true;
        }
        let _ = reserved_safe_command("git").arg("-C").arg(&repo).args(["worktree", "remove", "--force", "--force"]).arg(&worktree).output().await;
        Ok(())
    }.await;

    let worktree = job_dir(&job.id).join("worktree");
    if worktree.exists() {
        let _ = reserved_safe_command("git")
            .arg("-C")
            .arg(&job.workspace)
            .args(["worktree", "remove", "--force", "--force"])
            .arg(&worktree)
            .output()
            .await;
    }

    let result = match now_ms() {
        Ok(updated_ms) => {
            job.updated_ms = updated_ms;
            result
        }
        Err(error) => Err(error.context("refusing to publish a bridge job under an invalid clock")),
    };
    match result {
        Ok(()) => job.status = JobStatus::Completed,
        Err(error) if error.to_string() == "cancelled" => {
            job.status = JobStatus::Cancelled;
            job.error = Some("cancelled".into());
        }
        Err(error) => {
            job.status = JobStatus::Failed;
            job.error = Some(redact(error.to_string()));
        }
    }
    let _ = save_job(&job);
}

// ---------------------------------------------------------------------------
// Non-interactive single-shot bridge (`throttle bridge run --json`)
// ---------------------------------------------------------------------------

/// Provider selection shared by the MCP tools and [`run_once`] (§5.5): the two
/// `consult_*` tools pin their provider; `delegate_best` picks the opposite of
/// the caller, biased by task kind. Factored out so both entrypoints stay in
/// lockstep.
fn select_provider(tool: &str, caller: &str, task_kind: Option<&str>) -> Result<&'static str> {
    Ok(match tool {
        "consult_codex" => "codex",
        "consult_claude" => "claude",
        "delegate_best" => match task_kind {
            Some("review" | "frontend" | "docs") => "claude",
            Some("implementation" | "debug" | "refactor") => "codex",
            _ if caller == "codex" => "claude",
            _ => "codex",
        },
        other => bail!("unknown bridge tool {other}"),
    })
}

/// Map a bridge mode string to whether the agent runs read-only. `consult` is a
/// read-only review; `patch`/`apply` let the worker edit its worktree.
fn read_only_for_mode(mode: &str) -> Result<bool> {
    match mode {
        "consult" => Ok(true),
        "patch" | "apply" => Ok(false),
        other => bail!("invalid mode {other:?}"),
    }
}

/// The JSON request `throttle bridge run --json` reads on stdin. Mirrors the
/// review-loop dispatch envelope `{tool, mode, network, workspace, task, model}`;
/// `model`, `allowedDomains`, and `taskKind` are optional and default empty.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BridgeRunRequest {
    pub tool: String,
    pub mode: String,
    pub network: NetworkPolicy,
    pub workspace: PathBuf,
    pub task: String,
    #[serde(default)]
    pub model: Option<String>,
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    #[serde(default)]
    pub task_kind: Option<String>,
}

/// The `{output, patch}` response `throttle bridge run --json` prints on stdout.
#[derive(Debug, Clone, Default, Serialize)]
pub struct RunOnceOutput {
    pub output: String,
    pub patch: Option<String>,
}

/// Run one non-interactive bridge job to completion: select the provider from
/// `tool`, run a single [`run_agent`] pass in an isolated detached worktree of
/// `workspace`, and return the agent's redacted output plus — for write modes —
/// the captured `git diff` patch. Unlike [`execute_job`], this performs no
/// independent review and never touches the parent checkout; the caller owns
/// apply/push. This is the seam behind `throttle bridge run --json`.
#[allow(clippy::too_many_arguments)]
pub async fn run_once(
    tool: &str,
    caller: &str,
    task_kind: Option<&str>,
    mode: &str,
    network: NetworkPolicy,
    allowed_domains: &[String],
    workspace: &Path,
    task: &str,
    model: Option<&str>,
    managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    config_path: Option<&Path>,
) -> Result<RunOnceOutput> {
    #[cfg(target_os = "windows")]
    bail!(
        "The worktree bridge is supported on Linux, macOS, and WSL2; native Windows is proxy-only"
    );

    if task.trim().is_empty() {
        bail!("task is required");
    }
    if !workspace.is_absolute() {
        bail!("workspace must be an absolute path");
    }

    let config = load_config(config_path)?;
    if !config.bridge.enabled {
        bail!("bridge is disabled");
    }
    let depth = std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("BRIDGE_DEPTH"))
        .ok()
        .and_then(|value| value.parse::<u8>().ok())
        .unwrap_or(0);
    if depth >= config.bridge.max_depth {
        bail!("bridge recursion depth exceeded");
    }
    if !config.bridge.network_ceiling.permits(network) {
        bail!("requested network policy exceeds operator ceiling");
    }
    // A single-shot run never *requires* an allowlist (the 5-field wire carries
    // no domains); only validate/canonicalize domains that were supplied.
    let allowed_domains = if allowed_domains.is_empty() {
        Vec::new()
    } else {
        normalize_allowed_domains(network, allowed_domains)?
    };

    let provider = select_provider(tool, caller, task_kind)?;
    let read_only = read_only_for_mode(mode)?;

    let repo = git_output(workspace, &["rev-parse", "--show-toplevel"]).await?;
    let repo = PathBuf::from(repo);
    let base = git_output(&repo, &["rev-parse", "HEAD"]).await?;

    let id = format!("run-{}", uuid::Uuid::new_v4());
    let job_home = job_dir(&id);
    std::fs::create_dir_all(&job_home)?;
    let _cleanup = DirCleanup(job_home.clone());

    let worktree = job_home.join("worktree");
    let worktree_s = worktree.to_string_lossy().into_owned();
    let add = reserved_safe_command("git")
        .arg("-C")
        .arg(&repo)
        .args(["worktree", "add", "--detach", "--lock", &worktree_s, &base])
        .output()
        .await?;
    if !add.status.success() {
        bail!(
            "failed to create isolated worktree: {}",
            String::from_utf8_lossy(&add.stderr)
        );
    }

    let run = run_agent(
        provider,
        task,
        &worktree,
        model,
        network,
        &allowed_domains,
        config.bridge.timeout_secs,
        &config,
        managed_local_tokens,
        &job_home,
        read_only,
        depth,
    )
    .await;

    let patch = match run.as_ref() {
        Ok(_) if !read_only => capture_worktree_patch(&worktree, &base).await?,
        _ => None,
    };

    // Always deregister the isolated worktree from the parent, success or not.
    let _ = reserved_safe_command("git")
        .arg("-C")
        .arg(&repo)
        .args(["worktree", "remove", "--force", "--force"])
        .arg(&worktree)
        .output()
        .await;

    let output = run?;
    Ok(RunOnceOutput { output, patch })
}

/// Capture the worktree's changes (new files included) as a unified-diff patch,
/// or `None` when the agent made no edits.
async fn capture_worktree_patch(worktree: &Path, base: &str) -> Result<Option<String>> {
    let intent = reserved_safe_command("git")
        .arg("-C")
        .arg(worktree)
        .args(["add", "-N", "--", "."])
        .output()
        .await?;
    if !intent.status.success() {
        bail!(
            "failed to include new files in bridge patch: {}",
            String::from_utf8_lossy(&intent.stderr)
        );
    }
    let diff = reserved_safe_command("git")
        .arg("-C")
        .arg(worktree)
        .args(["diff", "--binary", base])
        .output()
        .await?;
    if !diff.status.success() {
        bail!(
            "failed to capture bridge patch: {}",
            String::from_utf8_lossy(&diff.stderr)
        );
    }
    let text = String::from_utf8_lossy(&diff.stdout).into_owned();
    Ok(if text.trim().is_empty() {
        None
    } else {
        Some(text)
    })
}

fn tool_schema() -> Value {
    json!({
        "type": "object",
        "properties": {
            "task": {"type": "string"}, "workspace": {"type": "string"},
            "mode": {"type": "string", "enum": ["consult", "patch", "apply"]},
            "model": {"type": "string"}, "taskKind": {"type": "string"},
            "network": {"type": "string", "enum": ["none", "allowlisted", "unrestricted"]},
            "allowedDomains": {"type": "array", "items": {"type": "string"}},
            "timeout": {"type": "integer", "minimum": 1}
        },
        "required": ["task", "workspace", "network"]
    })
}

/// Exact wire definitions shared by the frozen stdio bridge and the managed
/// tool gateway. Keeping one constructor prevents the permanent `throttle`
/// namespace from drifting from `throttle bridge mcp`.
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({"name":"consult_codex","description":"Ask an isolated Codex worker to analyze or patch a repository.","inputSchema":tool_schema()}),
        json!({"name":"consult_claude","description":"Ask an isolated Claude worker to analyze or patch a repository.","inputSchema":tool_schema()}),
        json!({"name":"delegate_best","description":"Choose a deterministic opposite-provider worker for the task.","inputSchema":tool_schema()}),
        json!({"name":"bridge_wait","description":"Wait for an asynchronous bridge job.","inputSchema":{"type":"object","properties":{"id":{"type":"string"},"timeout":{"type":"integer"}},"required":["id"]}}),
        json!({"name":"bridge_cancel","description":"Request cancellation of a bridge job.","inputSchema":{"type":"object","properties":{"id":{"type":"string"}},"required":["id"]}}),
    ]
}

async fn start_tool_job(
    name: &str,
    caller: &str,
    mut input: ToolInput,
    depth: u8,
    managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    config_path: Option<&Path>,
) -> Result<Value> {
    #[cfg(target_os = "windows")]
    bail!(
        "The worktree bridge is supported on Linux, macOS, and WSL2; native Windows is proxy-only"
    );
    let config = load_config(config_path)?;
    if !config.bridge.enabled {
        bail!("bridge is disabled");
    }
    if depth >= config.bridge.max_depth {
        bail!("bridge recursion depth exceeded");
    }
    cleanup_jobs(config.bridge.retention_hours)?;
    let provider = select_provider(name, caller, input.task_kind.as_deref())?;
    let workspace = input.workspace.clone().context("workspace is required")?;
    if !workspace.is_absolute() {
        bail!("workspace must be an absolute path");
    }
    let network = input.network.context("network choice is required")?;
    if !config.bridge.network_ceiling.permits(network) {
        bail!("requested network policy exceeds operator ceiling");
    }
    let allowed_domains = normalize_allowed_domains(network, &input.allowed_domains)?;
    input.allowed_domains = allowed_domains.clone();
    let mode = input.mode.take().unwrap_or_else(|| {
        if name == "delegate_best" {
            "patch".into()
        } else {
            "consult".into()
        }
    });
    if !matches!(mode.as_str(), "consult" | "patch" | "apply") {
        bail!("invalid mode");
    }
    let id = uuid::Uuid::new_v4().to_string();
    let created_ms = now_ms()?;
    let job = BridgeJob {
        id: id.clone(),
        status: JobStatus::Queued,
        provider: provider.into(),
        caller: caller.into(),
        depth,
        workspace,
        base_commit: None,
        dirty_paths: Vec::new(),
        mode,
        network,
        allowed_domains,
        created_ms,
        updated_ms: created_ms,
        summary: None,
        patch_path: None,
        applied: false,
        review_provider: None,
        review_approved: false,
        error: None,
    };
    let previous = ACTIVE_JOBS.fetch_add(1, Ordering::AcqRel);
    if previous >= config.bridge.queue_capacity {
        ACTIVE_JOBS.fetch_sub(1, Ordering::AcqRel);
        bail!("bridge queue is full");
    }
    if let Err(error) = save_job(&job) {
        ACTIVE_JOBS.fetch_sub(1, Ordering::AcqRel);
        return Err(error);
    }
    let bridge = config.bridge.clone();
    let config_path = config_path.map(Path::to_path_buf);
    let managed_local_tokens = managed_local_tokens.clone();
    let id_for_result = id.clone();
    let mut handle = tokio::spawn(execute_job(
        job,
        input,
        bridge,
        config_path,
        managed_local_tokens,
    ));
    match tokio::time::timeout(std::time::Duration::from_secs(60), &mut handle).await {
        Ok(_) => get_job(&id_for_result),
        Err(_) => Ok(
            json!({"id": id_for_result, "status": "running", "message": "job continues asynchronously; call bridge_wait"}),
        ),
    }
}

async fn call_tool(
    name: &str,
    caller: &str,
    arguments: Value,
    depth: u8,
    managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    config_path: Option<&Path>,
) -> Result<Value> {
    if name == "bridge_wait" {
        let input: ToolInput = serde_json::from_value(arguments)?;
        let id = input.id.context("id is required")?;
        let wait_secs = input.timeout.unwrap_or(60).min(300);
        let deadline = checked_bridge_timeout_deadline(wait_secs)?;
        loop {
            let job = get_job(&id)?;
            let state = job.get("status").and_then(Value::as_str).unwrap_or("");
            if !matches!(state, "queued" | "running") || tokio::time::Instant::now() >= deadline {
                return Ok(job);
            }
            tokio::time::sleep(std::time::Duration::from_millis(250)).await;
        }
    }
    if name == "bridge_cancel" {
        let input: ToolInput = serde_json::from_value(arguments)?;
        let id = input.id.context("id is required")?;
        cancel_job(&id)?;
        return Ok(json!({"id": id, "cancel_requested": true}));
    }
    start_tool_job(
        name,
        caller,
        serde_json::from_value(arguments)?,
        depth,
        managed_local_tokens,
        config_path,
    )
    .await
}

pub async fn dispatch_tool(
    name: &str,
    caller: &str,
    arguments: Value,
    depth: u8,
    managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    config_path: Option<&Path>,
) -> Result<Value> {
    call_tool(
        name,
        caller,
        arguments,
        depth,
        managed_local_tokens,
        config_path,
    )
    .await
}

async fn call_daemon(
    name: &str,
    caller: &str,
    arguments: Value,
    managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    config_path: Option<&Path>,
) -> Result<Value> {
    let config = load_config(config_path)?;
    let url = format!(
        "http://{}:{}/bridge/tools/{}",
        config.server.host, config.server.control_port, name
    );
    let response = reqwest::Client::new()
        .post(url)
        .bearer_auth(managed_local_tokens.bridge())
        .json(&json!({
            "caller": caller,
            "arguments": arguments,
            "depth": std::env::var(throttle_base::product::PRODUCTION_IDENTITY.env_var("BRIDGE_DEPTH"))
                .ok()
                .and_then(|value| value.parse::<u8>().ok())
                .unwrap_or(0)
        }))
        .send()
        .await
        .context("Throttle daemon is not running; start it before using the bridge")?;
    let status = response.status();
    let value: Value = response
        .json()
        .await
        .context("invalid bridge daemon response")?;
    if !status.is_success() {
        bail!(
            "{}",
            value
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("bridge daemon error")
        );
    }
    Ok(value)
}

pub async fn serve_mcp(
    caller: &str,
    managed_local_tokens: &throttle_base::ManagedLocalClientTokens,
    config_path: Option<&Path>,
) -> Result<()> {
    #[cfg(target_os = "windows")]
    bail!(
        "The worktree bridge is supported on Linux, macOS, and WSL2; native Windows is proxy-only"
    );
    let stdin = tokio::io::stdin();
    let mut lines = BufReader::new(stdin).lines();
    let mut stdout = tokio::io::stdout();
    while let Some(line) = lines.next_line().await? {
        let request: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(_) => continue,
        };
        let Some(id) = request.get("id").cloned() else {
            continue;
        };
        let method = request.get("method").and_then(Value::as_str).unwrap_or("");
        let response = match method {
            "initialize" => json!({"jsonrpc":"2.0","id":id,"result":{
                "protocolVersion":"2024-11-05","capabilities":{"tools":{}},
                "serverInfo":{"name":"throttle-bridge","version":env!("CARGO_PKG_VERSION")}}}),
            "tools/list" => {
                json!({"jsonrpc":"2.0","id":id,"result":{"tools":tool_definitions()}})
            }
            "tools/call" => {
                let params = request.get("params").cloned().unwrap_or_else(|| json!({}));
                let name = params.get("name").and_then(Value::as_str).unwrap_or("");
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                match call_daemon(name, caller, args, managed_local_tokens, config_path).await {
                    Ok(value) => {
                        json!({"jsonrpc":"2.0","id":id,"result":{"content":[{"type":"text","text":serde_json::to_string_pretty(&value)?}]}})
                    }
                    Err(error) => {
                        json!({"jsonrpc":"2.0","id":id,"result":{"isError":true,"content":[{"type":"text","text":error.to_string()}]}})
                    }
                }
            }
            _ => {
                json!({"jsonrpc":"2.0","id":id,"error":{"code":-32601,"message":"method not found"}})
            }
        };
        stdout
            .write_all(serde_json::to_string(&response)?.as_bytes())
            .await?;
        stdout.write_all(b"\n").await?;
        stdout.flush().await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_job_milliseconds_fail_closed_instead_of_wrapping() {
        let exact = Duration::from_millis(u64::MAX);
        let oversized = Duration::new(u64::MAX, 999_000_000);
        assert_eq!(checked_duration_millis_u64(exact).unwrap(), u64::MAX);
        assert!(oversized.as_millis() > u128::from(u64::MAX));
        assert!(checked_duration_millis_u64(oversized).is_err());
        assert!(
            wall_millis_at(UNIX_EPOCH.checked_sub(Duration::from_millis(1)).unwrap()).is_err(),
            "an invalid durable-job clock must be refused, not manufactured into a timestamp"
        );
    }

    #[test]
    fn invalid_bridge_wall_time_refuses_before_retention_deletion() {
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-retention-clock-{}",
            uuid::Uuid::new_v4()
        ));
        let victim = root.join("old-job");
        std::fs::create_dir_all(&victim).unwrap();
        // An unreadable/malformed job has no durable timestamp, so cleanup
        // falls back to this directory's actual modification time.
        std::fs::write(victim.join("job.json"), b"not-json").unwrap();

        let before_epoch = UNIX_EPOCH.checked_sub(Duration::from_millis(1)).unwrap();
        assert!(cleanup_jobs_at(&root, 1, before_epoch).is_err());
        assert!(
            victim.exists(),
            "invalid deletion authority must preserve an otherwise-expired job"
        );

        cleanup_jobs_at(
            &root,
            1,
            SystemTime::now()
                .checked_add(Duration::from_secs(7_200))
                .unwrap(),
        )
        .unwrap();
        assert!(
            !victim.exists(),
            "the planted old job proves valid retention cleanup still deletes"
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cleanup_cannot_remove_a_fresh_job_between_create_and_publication() {
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-publication-race-{}",
            uuid::Uuid::new_v4()
        ));
        let id = format!("test-{}", uuid::Uuid::new_v4());
        let job = test_job(
            id.clone(),
            "codex",
            root.join("workspace"),
            NetworkPolicy::None,
            Vec::new(),
        );

        save_job_at_with(&root.join(&id), &job, |created| {
            assert_eq!(created, root.join(&id));
            cleanup_jobs_at(&root, 1, SystemTime::now())?;
            assert!(
                created.exists(),
                "cleanup removed the live job directory before publication"
            );
            Ok(())
        })
        .unwrap();
        let published: BridgeJob = serde_json::from_slice(
            &std::fs::read(job_path_in(&root, &id)).expect("published job.json"),
        )
        .expect("readable published bridge job");
        assert_eq!(published.id, id);
        assert!(
            !root.join(&id).join("job.tmp").exists(),
            "atomic publication must leave no pending file"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cleanup_preserves_a_live_update_pending_on_an_old_job() {
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-update-race-{}",
            uuid::Uuid::new_v4()
        ));
        let id = format!("test-{}", uuid::Uuid::new_v4());
        let dir = root.join(&id);
        std::fs::create_dir_all(&dir).unwrap();
        let mut job = test_job(
            id.clone(),
            "codex",
            root.join("workspace"),
            NetworkPolicy::None,
            Vec::new(),
        );
        job.updated_ms = 1;
        std::fs::write(
            dir.join("job.json"),
            serde_json::to_vec_pretty(&job).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("job.tmp"), b"partial update").unwrap();

        cleanup_jobs_at(&root, 1, SystemTime::now()).unwrap();
        assert!(
            dir.join("job.json").exists() && dir.join("job.tmp").exists(),
            "fresh publication residue must preserve an otherwise-old job"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn cleanup_deletes_an_aged_incomplete_job_directory() {
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-incomplete-retention-{}",
            uuid::Uuid::new_v4()
        ));
        let abandoned = root.join("abandoned-job");
        std::fs::create_dir_all(&abandoned).unwrap();
        let old = SystemTime::now()
            .checked_sub(Duration::from_secs(7_200))
            .unwrap();
        std::fs::File::open(&abandoned)
            .unwrap()
            .set_modified(old)
            .unwrap();

        cleanup_jobs_at(&root, 1, SystemTime::now()).unwrap();
        assert!(
            !abandoned.exists(),
            "a planted incomplete directory older than retention must be deleted"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[test]
    fn bridge_job_mutation_lock_is_cross_process_and_released() {
        use std::os::fd::AsRawFd as _;

        const CHILD_ROOT: &str = "THROTTLE_BRIDGE_JOB_LOCK_CHILD_ROOT";
        const EXPECTED: &str = "THROTTLE_BRIDGE_JOB_LOCK_EXPECTED";
        const TEST_NAME: &str =
            "bridge::tests::bridge_job_mutation_lock_is_cross_process_and_released";

        if let Some(root) = std::env::var_os(CHILD_ROOT) {
            let lock_path = PathBuf::from(root).with_extension("lock");
            let file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(lock_path)
                .unwrap();
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            match std::env::var(EXPECTED).as_deref() {
                Ok("held") => {
                    assert_eq!(rc, -1, "a second process acquired the held bridge lock");
                    let error = std::io::Error::last_os_error();
                    assert_eq!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock,
                        "held bridge lock refused for an unexpected reason: {error}"
                    );
                }
                Ok("free") => {
                    assert_eq!(rc, 0, "released bridge lock remained unavailable");
                    let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
                }
                other => panic!("unexpected bridge lock child mode {other:?}"),
            }
            return;
        }

        let root =
            std::env::temp_dir().join(format!("throttle-bridge-job-lock-{}", uuid::Uuid::new_v4()));
        let guard = BridgeJobsMutationGuard::acquire(&root).unwrap();
        let held = reserved_safe_std_command(std::env::current_exe().unwrap())
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_ROOT, &root)
            .env(EXPECTED, "held")
            .status()
            .unwrap();
        assert!(held.success(), "held-lock child probe failed");

        drop(guard);
        let free = reserved_safe_std_command(std::env::current_exe().unwrap())
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_ROOT, &root)
            .env(EXPECTED, "free")
            .status()
            .unwrap();
        assert!(free.success(), "released-lock child control failed");

        let _ = std::fs::remove_file(root.with_extension("lock"));
    }

    #[test]
    fn configured_bridge_timeouts_accept_the_exact_instant_bound_and_refuse_overflow() {
        fn largest_representable_seconds(now: tokio::time::Instant) -> u64 {
            let mut accepted = 0_u64;
            let mut refused = u64::MAX;
            while accepted < refused {
                let midpoint =
                    u64::try_from((u128::from(accepted) + u128::from(refused)).div_ceil(2))
                        .unwrap();
                if now.checked_add(Duration::from_secs(midpoint)).is_some() {
                    accepted = midpoint;
                } else {
                    refused = midpoint - 1;
                }
            }
            accepted
        }

        let now = tokio::time::Instant::now();
        let exact_max = largest_representable_seconds(now);
        assert_eq!(
            checked_bridge_timeout_deadline_at(now, exact_max).unwrap(),
            now.checked_add(Duration::from_secs(exact_max)).unwrap(),
            "the exact platform Instant boundary must retain its full timeout"
        );
        assert!(
            exact_max < u64::MAX,
            "u64::MAX seconds must exceed every supported monotonic Instant domain"
        );
        assert!(
            checked_bridge_timeout_deadline_at(now, exact_max + 1).is_err(),
            "the first unrepresentable second must fail closed"
        );
        assert!(
            checked_bridge_timeout_deadline_at(now, u64::MAX).is_err(),
            "the hostile configured maximum must be refused without panic or wrap"
        );
    }

    #[test]
    fn bridge_child_trace_is_never_a_lane_trace() {
        use std::ffi::OsStr;
        let longest_lane = format!("lanes/{}/{}", "w".repeat(64), "i".repeat(64));
        for parent in [
            "lanes/bw-tools/worker-1",
            "lanes/fleet-management/fleet-management",
            longest_lane.as_str(),
        ] {
            assert!(
                crate::lane_bus::LaneTrace::parse(parent).is_some(),
                "control: the parent itself is a lane trace"
            );
            let child = bridge_child_trace(Some(OsStr::new(parent))).unwrap();
            assert_eq!(child, format!("{parent}/bridge"), "parent prefix kept");
            assert!(child.len() <= 256, "within the trace header grammar");
            assert!(
                crate::lane_bus::LaneTrace::parse(&child).is_none(),
                "{child} must not be a lane trace"
            );
        }
        // Every other trace is inherited unchanged (no behaviour change
        // outside lanes), however long.
        let long = "a".repeat(250);
        for parent in [
            "host/worktree/session",
            "lanes/bw-tools",
            "lanes/../..",
            long.as_str(),
        ] {
            assert_eq!(
                bridge_child_trace(Some(OsStr::new(parent))).as_deref(),
                Some(parent),
                "{parent} passes through"
            );
        }
        assert_eq!(bridge_child_trace(None), None);
        assert_eq!(bridge_child_trace(Some(OsStr::new(""))), None);
    }

    #[test]
    fn every_configured_bridge_timeout_uses_the_checked_deadline() {
        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            let Some(run_agent) = production
                .split_once("async fn run_agent(")
                .and_then(|(_, tail)| tail.split_once("fn has_exact_review_approval("))
                .map(|(section, _)| section)
            else {
                return false;
            };
            let Some(execute_job) = production
                .split_once("async fn execute_job(")
                .and_then(|(_, tail)| tail.split_once("pub async fn run_once("))
                .map(|(section, _)| section)
            else {
                return false;
            };
            let Some(call_tool) = production
                .split_once("async fn call_tool(")
                .and_then(|(_, tail)| tail.split_once("pub async fn dispatch_tool("))
                .map(|(section, _)| section)
            else {
                return false;
            };

            production.contains("fn checked_bridge_timeout_deadline_at(")
                && production.contains("now.checked_add(Duration::from_secs(timeout_secs))")
                && run_agent.contains(
                    "let timeout_deadline = checked_bridge_timeout_deadline(timeout_secs)?;",
                )
                && run_agent.contains("tokio::time::timeout_at(timeout_deadline, wait)")
                && !run_agent.contains("tokio::time::timeout(")
                && execute_job.contains(
                    "let timeout_secs = input.timeout.unwrap_or(bridge.timeout_secs).min(bridge.timeout_secs);",
                )
                && execute_job.contains(
                    "let check_deadline = checked_bridge_timeout_deadline(timeout_secs)?;",
                )
                && execute_job.contains("tokio::time::timeout_at(\n                check_deadline,")
                && !execute_job.contains(
                    "std::time::Duration::from_secs(input.timeout.unwrap_or(bridge.timeout_secs)",
                )
                && call_tool.contains("let wait_secs = input.timeout.unwrap_or(60).min(300);")
                && call_tool.contains("let deadline = checked_bridge_timeout_deadline(wait_secs)?;")
                && !call_tool.contains("tokio::time::Instant::now()\n            +")
        }

        let source = include_str!("bridge.rs");
        assert!(contract(source));
        for (needle, replacement) in [
            (
                "now.checked_add(Duration::from_secs(timeout_secs))\n        .context(\"configured bridge timeout exceeds monotonic deadline range\")",
                "Some(now + Duration::from_secs(timeout_secs))\n        .context(\"configured bridge timeout exceeds monotonic deadline range\")",
            ),
            (
                "tokio::time::timeout_at(timeout_deadline, wait)",
                "tokio::time::timeout(Duration::from_secs(timeout_secs), wait)",
            ),
            (
                "tokio::time::timeout_at(\n                check_deadline,",
                "tokio::time::timeout(\n                Duration::from_secs(timeout_secs),",
            ),
            (
                "let deadline = checked_bridge_timeout_deadline(wait_secs)?;",
                "let deadline = tokio::time::Instant::now() + Duration::from_secs(wait_secs);",
            ),
        ] {
            let sabotaged = source.replacen(needle, replacement, 1);
            assert_ne!(sabotaged, source, "timeout sabotage premise missing: {needle}");
            assert!(
                !contract(&sabotaged),
                "restoring unchecked configured timeout construction must turn red"
            );
        }
    }

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn managed_local_tokens() -> throttle_base::ManagedLocalClientTokens {
        throttle_base::ManagedLocalClientTokens::establish().unwrap()
    }

    fn init_test_repo(root: &Path) -> PathBuf {
        let repo = root.join("repo");
        std::fs::create_dir_all(&repo).unwrap();
        let git = |args: &[&str]| {
            let status = std::process::Command::new("git")
                .arg("-C")
                .arg(&repo)
                .args(args)
                .status()
                .unwrap();
            assert!(status.success(), "git {:?}", args);
        };
        git(&["init", "-q"]);
        std::fs::write(repo.join("README.md"), "fixture\n").unwrap();
        git(&["add", "README.md"]);
        let status = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args([
                "-c",
                "user.name=Throttle Test",
                "-c",
                "user.email=throttle@example.test",
                "commit",
                "-qm",
                "fixture",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        repo
    }

    fn make_executable(path: &Path, contents: &str) {
        std::fs::write(path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
    }

    fn test_job(
        id: String,
        provider: &str,
        workspace: PathBuf,
        network: NetworkPolicy,
        allowed_domains: Vec<String>,
    ) -> BridgeJob {
        BridgeJob {
            id,
            status: JobStatus::Queued,
            provider: provider.into(),
            caller: "test".into(),
            depth: 0,
            workspace,
            base_commit: None,
            dirty_paths: Vec::new(),
            mode: "patch".into(),
            network,
            allowed_domains,
            created_ms: now_ms().unwrap(),
            updated_ms: now_ms().unwrap(),
            summary: None,
            patch_path: None,
            applied: false,
            review_provider: None,
            review_approved: false,
            error: None,
        }
    }

    #[test]
    fn allowlisted_domains_are_canonical_and_fail_closed() {
        let normalized = normalize_allowed_domains(
            NetworkPolicy::Allowlisted,
            &[
                " Example.COM ".into(),
                "*.GitHub.COM".into(),
                "example.com".into(),
                "127.0.0.1".into(),
            ],
        )
        .unwrap();
        assert_eq!(normalized, ["*.github.com", "127.0.0.1", "example.com"]);

        for invalid in [
            "",
            "*",
            "https://example.com",
            "example.com:443",
            "example.com/path",
            "*.127.0.0.1",
        ] {
            assert!(
                normalize_allowed_domains(NetworkPolicy::Allowlisted, &[invalid.into()]).is_err(),
                "accepted invalid domain {invalid:?}"
            );
        }
        assert!(normalize_allowed_domains(NetworkPolicy::Allowlisted, &[]).is_err());
        assert_eq!(
            normalize_allowed_domains(NetworkPolicy::None, &["*".into()]).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn indirect_host_auth_selector_requires_a_legal_environment_name() {
        assert!(legal_indirect_environment_name(OsStr::new(
            "HOST-MANAGED_AUTH_1"
        )));
        assert!(!legal_indirect_environment_name(OsStr::new("")));
        assert!(!legal_indirect_environment_name(OsStr::new(
            "INVALID=HOST_AUTH"
        )));
        #[cfg(unix)]
        {
            use std::os::unix::ffi::OsStringExt;
            let nonportable = OsString::from_vec(vec![b'H', b'O', b'S', b'T', 0xff]);
            assert!(!legal_indirect_environment_name(&nonportable));
        }
    }

    #[cfg(unix)]
    fn shared_provider_environment_names() -> Vec<String> {
        let contract: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/reserved_capacity/provider_credential_environment_v1.json"
        ))
        .expect("shared provider environment contract must be valid JSON");
        let mut names = Vec::new();
        for field in [
            "throttle_api_key_env_names",
            "reserved_v1_child_env_names",
            "additional_sensitive_env_names",
        ] {
            names.extend(
                contract[field]
                    .as_array()
                    .unwrap_or_else(|| panic!("provider environment contract field {field}"))
                    .iter()
                    .map(|name| {
                        name.as_str()
                            .unwrap_or_else(|| panic!("provider environment name in {field}"))
                            .to_owned()
                    }),
            );
        }
        names.extend(
            contract["additional_sensitive_env_prefixes"]
                .as_array()
                .expect("provider environment contract prefix field")
                .iter()
                .map(|prefix| {
                    format!(
                        "{}UNREGISTERED_PROVIDER_AUTHORITY",
                        prefix
                            .as_str()
                            .expect("provider environment prefix must be a string")
                    )
                }),
        );
        // Claude Code 2.1.227 currently consumes this member of the
        // future-sensitive CLAUDE_CODE_HOST_ family. Plant the real spelling as
        // well as the generated unknown-member sabotage above.
        names.push("CLAUDE_CODE_HOST_AUTH_REFRESH_TIMEOUT_MS".to_owned());
        names.sort();
        names.dedup();
        assert!(!names.is_empty());
        names
    }

    #[cfg(unix)]
    fn shared_indirect_provider_environment_bindings() -> Vec<(String, String)> {
        let contract: serde_json::Value = serde_json::from_str(include_str!(
            "../tests/fixtures/reserved_capacity/provider_credential_environment_v1.json"
        ))
        .expect("shared provider environment contract must be valid JSON");
        let bindings = contract["indirect_sensitive_env_name_sources"]
            .as_array()
            .expect("provider environment contract indirect-name source field")
            .iter()
            .enumerate()
            .map(|(index, source)| {
                (
                    source
                        .as_str()
                        .expect("indirect environment-name source must be a string")
                        .to_owned(),
                    format!("THROTTLE_TEST_INDIRECT_PROVIDER_AUTHORITY_{index}"),
                )
            })
            .collect::<Vec<_>>();
        assert!(!bindings.is_empty());
        bindings
    }

    #[cfg(unix)]
    const PROVIDER_ENV_PROBE_NAMES_ENV: &str = "THROTTLE_BRIDGE_PROVIDER_ENV_PROBE_NAMES";

    #[cfg(unix)]
    fn shared_provider_environment_probe_names() -> Vec<String> {
        let mut names = shared_provider_environment_names();
        names.extend(
            shared_indirect_provider_environment_bindings()
                .into_iter()
                .map(|(_, name)| name),
        );
        names.sort();
        names.dedup();
        names
    }

    #[cfg(unix)]
    fn provider_environment_observation(names: &[String], state: &str) -> String {
        names
            .iter()
            .map(|name| format!("{name}={state}"))
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[cfg(unix)]
    fn exact_test_child_with_provider_environment(
        test_name: &str,
        marker: &str,
    ) -> OrdinaryTokioChildCommand {
        let indirect_bindings = shared_indirect_provider_environment_bindings();
        let provider_names = shared_provider_environment_probe_names();
        let mut child = reserved_safe_command(std::env::current_exe().unwrap());
        child
            .args(["--exact", test_name, "--nocapture"])
            .env(marker, "1")
            .env(PROVIDER_ENV_PROBE_NAMES_ENV, provider_names.join(" "));
        for name in &provider_names {
            child.env(name, "fixture-provider-credential");
        }
        for (source, indirect_name) in indirect_bindings {
            child
                .env(source, &indirect_name)
                .env(indirect_name, "fixture-indirect-provider-credential");
        }
        child
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bridge_child_scrubs_reserved_provider_environment() {
        const CHILD_REPO_ENV: &str = "THROTTLE_BRIDGE_RESERVED_ENV_CHILD_REPO";
        const TEST_NAME: &str = "bridge::tests::bridge_child_scrubs_reserved_provider_environment";
        const PRESENCE_PROBE: &str = r#"#!/bin/sh
if [ "${OPENAI_API_KEY+x}" = x ]; then
    printf 'OPENAI_API_KEY=present\n'
else
    printf 'OPENAI_API_KEY=absent\n'
fi
if [ "${ANTHROPIC_API_KEY2+x}" = x ]; then
    printf 'ANTHROPIC_API_KEY2=present\n'
else
    printf 'ANTHROPIC_API_KEY2=absent\n'
fi
"#;

        // The parent test re-invokes this exact test with fixture credentials
        // confined to the child test process. This branch then drives the real
        // production `git_output` constructor; deleting its
        // `reserved_safe_command` call makes the external helper report
        // `present` and turns this detector red.
        if let Some(repo) = std::env::var_os(CHILD_REPO_ENV) {
            let output = git_output(Path::new(&repo), &["diff", "--", "README.md"])
                .await
                .unwrap();
            assert_eq!(
                output,
                "OPENAI_API_KEY=absent\nANTHROPIC_API_KEY2=absent",
                "the production bridge Git path and its helper must inherit neither reserved provider variable"
            );
            return;
        }

        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-child-env-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let repo = init_test_repo(&root);
        std::fs::write(repo.join("README.md"), "fixture changed\n").unwrap();
        let probe = root.join("external-diff-probe.sh");
        make_executable(&probe, PRESENCE_PROBE);

        // A Git diff helper is repository/operator-controlled executable code.
        // The control proves both fixture names reach that grandchild when the
        // Git process is not scrubbed; its output deliberately reports presence
        // only and can never echo a value.
        let mut control = Command::new("git");
        control
            .arg("-C")
            .arg(&repo)
            .args(["diff", "--", "README.md"])
            .env("GIT_EXTERNAL_DIFF", &probe)
            .env("OPENAI_API_KEY", "fixture-openai-reserved-key")
            .env("ANTHROPIC_API_KEY2", "fixture-anthropic-reserved-key");
        let control = control.output().await.unwrap();
        assert!(control.status.success());
        assert_eq!(
            String::from_utf8(control.stdout).unwrap(),
            "OPENAI_API_KEY=present\nANTHROPIC_API_KEY2=present\n",
            "the negative control must prove both fixture variables reached an unscrubbed child"
        );

        let child = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_REPO_ENV, &repo)
            .env("GIT_EXTERNAL_DIFF", &probe)
            .env("OPENAI_API_KEY", "fixture-openai-reserved-key")
            .env("ANTHROPIC_API_KEY2", "fixture-anthropic-reserved-key")
            .output()
            .await
            .unwrap();
        assert!(
            child.status.success(),
            "child invocation of the production bridge Git path failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn bridge_worker_child_scrubs_full_provider_environment_contract() {
        const CHILD_PROBE_ENV: &str = "THROTTLE_BRIDGE_PROVIDER_ENV_CHILD_PROBE";
        const TEST_NAME: &str =
            "bridge::tests::bridge_worker_child_scrubs_full_provider_environment_contract";
        const PRESENCE_PROBE: &str = r#"#!/bin/sh
for provider_name in $THROTTLE_BRIDGE_PROVIDER_ENV_PROBE_NAMES; do
    if /usr/bin/env | /usr/bin/grep -q "^${provider_name}="; then
        printf '%s=present\n' "$provider_name"
    else
        printf '%s=absent\n' "$provider_name"
    fi
done
"#;

        let indirect_bindings = shared_indirect_provider_environment_bindings();
        let provider_names = shared_provider_environment_probe_names();
        let probe_names = provider_names.join(" ");

        // This constructor-level detector pins the complete shared inventory.
        // The real Codex and configured-check tests below independently drive
        // their production call sites, so changing only one caller also turns a
        // live-path detector red.
        if let Some(probe) = std::env::var_os(CHILD_PROBE_ENV) {
            let output = provider_safe_command(&probe)
                .env(PROVIDER_ENV_PROBE_NAMES_ENV, &probe_names)
                .output()
                .await
                .unwrap();
            assert!(output.status.success());
            assert_eq!(
                String::from_utf8(output.stdout).unwrap(),
                format!(
                    "{}\n",
                    provider_environment_observation(&provider_names, "absent")
                ),
                "a production bridge worker child inherited provider credential authority"
            );
            return;
        }

        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-provider-env-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let probe = root.join("provider-environment-probe.sh");
        make_executable(&probe, PRESENCE_PROBE);

        let mut control = Command::new(&probe);
        control.env(PROVIDER_ENV_PROBE_NAMES_ENV, &probe_names);
        for name in &provider_names {
            control.env(name, "fixture-provider-credential");
        }
        for (source, indirect_name) in &indirect_bindings {
            control
                .env(source, indirect_name)
                .env(indirect_name, "fixture-indirect-provider-credential");
        }
        let control = control.output().await.unwrap();
        assert!(control.status.success());
        assert_eq!(
            String::from_utf8(control.stdout).unwrap(),
            format!(
                "{}\n",
                provider_environment_observation(&provider_names, "present")
            ),
            "the negative control must prove every contracted variable reached an unscrubbed child"
        );

        let mut child = Command::new(std::env::current_exe().unwrap());
        child
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_PROBE_ENV, &probe)
            .env(PROVIDER_ENV_PROBE_NAMES_ENV, &probe_names);
        for name in &provider_names {
            child.env(name, "fixture-provider-credential");
        }
        for (source, indirect_name) in &indirect_bindings {
            child
                .env(source, indirect_name)
                .env(indirect_name, "fixture-indirect-provider-credential");
        }
        let child = child.output().await.unwrap();
        assert!(
            child.status.success(),
            "child invocation of the production bridge worker constructor failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&child.stdout),
            String::from_utf8_lossy(&child.stderr)
        );

        // A selector value is attacker-controlled data. `=` is legal in an
        // environment value but not in an environment key; passing it through
        // to `Command::env_remove` can panic or defer a spawn failure. The
        // child must still start, and the fixed selector must still be absent.
        let mut invalid_child = Command::new(std::env::current_exe().unwrap());
        invalid_child
            .args(["--exact", TEST_NAME, "--nocapture"])
            .env(CHILD_PROBE_ENV, &probe);
        for (source, _) in &indirect_bindings {
            invalid_child.env(source, "INVALID=HOST_AUTH_ENVIRONMENT_NAME");
        }
        let invalid_child = invalid_child.output().await.unwrap();
        assert!(
            invalid_child.status.success(),
            "invalid indirect host-auth selector must be ignored without preserving the fixed selector or failing spawn:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&invalid_child.stdout),
            String::from_utf8_lossy(&invalid_child.stderr)
        );
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_codex_worker_scrubs_full_provider_environment_contract() {
        const CHILD_MARKER: &str = "THROTTLE_BRIDGE_REAL_CODEX_PROVIDER_ENV_CHILD";
        const TEST_NAME: &str =
            "bridge::tests::real_codex_worker_scrubs_full_provider_environment_contract";
        const FAKE_CODEX: &str = r#"#!/bin/sh
[ "$THROTTLE_BRIDGE_DEPTH" = 1 ] || exit 30
: > "$THROTTLE_TEST_CAPTURE_DIR/codex-provider-environment"
provider_present=0
for provider_name in $THROTTLE_BRIDGE_PROVIDER_ENV_PROBE_NAMES; do
    if /usr/bin/env | /usr/bin/grep -q "^${provider_name}="; then
        printf '%s=present\n' "$provider_name" >> "$THROTTLE_TEST_CAPTURE_DIR/codex-provider-environment"
        provider_present=1
    else
        printf '%s=absent\n' "$provider_name" >> "$THROTTLE_TEST_CAPTURE_DIR/codex-provider-environment"
    fi
done
[ "$provider_present" -eq 0 ] || exit 31
printf '%s' "${THROTTLE_TRACE-<unset>}" > "$THROTTLE_TEST_CAPTURE_DIR/codex-trace"
cp "$CODEX_HOME/config.toml" "$THROTTLE_TEST_CAPTURE_DIR/codex-config.toml"
echo '{"type":"result","result":"fake codex provider environment clean"}'
"#;

        if std::env::var_os(CHILD_MARKER).is_none() {
            let child = exact_test_child_with_provider_environment(TEST_NAME, CHILD_MARKER)
                .output()
                .await
                .unwrap();
            assert!(
                child.status.success(),
                "real Codex worker provider-environment child failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
            return;
        }

        let _env = ENV_LOCK.lock().await;
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-real-codex-provider-env-{}",
            uuid::Uuid::new_v4()
        ));
        let repo = init_test_repo(&root);
        let capture = root.join("capture");
        std::fs::create_dir_all(&capture).unwrap();
        let fake = root.join("fake-codex");
        make_executable(&fake, FAKE_CODEX);
        std::env::set_var(
            throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"),
            &fake,
        );
        std::env::set_var("THROTTLE_TEST_CAPTURE_DIR", &capture);
        // BEY-6850: the bridge process runs with its parent lane's trace.
        std::env::set_var("THROTTLE_TRACE", "lanes/bw-tools/parent-lane");

        let config_path = root.join("config.toml");
        let mut config_document = crate::config::config_template(&[("main", "pro")])
            .parse::<toml_edit::DocumentMut>()
            .unwrap();
        config_document["pools"]["codex"]["overflow"]["key_env"] = toml_edit::value("CODEX_HOME");
        assert_eq!(
            config_document["pools"]["codex"]["overflow"]["key_env"].as_str(),
            Some("CODEX_HOME"),
            "this live-path detector must exercise configured-secret removal colliding with the isolated Codex root"
        );
        std::fs::write(&config_path, config_document.to_string()).unwrap();
        let id = format!("test-{}", uuid::Uuid::new_v4());
        let job = test_job(
            id.clone(),
            "codex",
            repo.clone(),
            NetworkPolicy::None,
            Vec::new(),
        );
        save_job(&job).unwrap();
        ACTIVE_JOBS.fetch_add(1, Ordering::AcqRel);
        execute_job(
            job,
            ToolInput {
                task: Some("inspect provider environment fixture".into()),
                workspace: Some(repo),
                mode: Some("patch".into()),
                model: None,
                task_kind: Some("review".into()),
                network: Some(NetworkPolicy::None),
                allowed_domains: Vec::new(),
                timeout: Some(30),
                id: None,
            },
            BridgeConfig::default(),
            Some(config_path),
            managed_local_tokens(),
        )
        .await;

        let completed: BridgeJob = serde_json::from_value(get_job(&id).unwrap()).unwrap();
        assert!(
            matches!(completed.status, JobStatus::Completed),
            "the real Codex worker did not complete through its production constructor: {:?}",
            completed.error
        );
        let provider_names = shared_provider_environment_probe_names();
        assert_eq!(
            std::fs::read_to_string(capture.join("codex-provider-environment")).unwrap(),
            format!(
                "{}\n",
                provider_environment_observation(&provider_names, "absent")
            ),
            "the real Codex worker inherited provider credential authority"
        );
        let generated: toml::Value =
            toml::from_str(&std::fs::read_to_string(capture.join("codex-config.toml")).unwrap())
                .unwrap();
        assert_eq!(
            generated["model_providers"]["throttle-codex"]["base_url"].as_str(),
            Some("http://127.0.0.1:8083/backend-api/codex")
        );
        assert!(
            generated["model_providers"]["throttle-codex"]["auth"]["command"]
                .as_str()
                .is_some(),
            "the scrubbed Codex worker must retain its explicit local Throttle auth command"
        );
        assert_eq!(
            generated["model_providers"]["throttle-codex"]["env_http_headers"]["x-throttle-trace"]
                .as_str(),
            Some("THROTTLE_TRACE"),
            "the child sends x-throttle-trace from THROTTLE_TRACE"
        );
        let child_trace = std::fs::read_to_string(capture.join("codex-trace")).unwrap();
        assert_eq!(
            child_trace, "lanes/bw-tools/parent-lane/bridge",
            "BEY-6850: the child keeps the parent prefix under a non-lane trace"
        );
        assert!(
            crate::lane_bus::LaneTrace::parse(&child_trace).is_none(),
            "a bridge child's request never carries a lane trace"
        );

        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"));
        std::env::remove_var("THROTTLE_TEST_CAPTURE_DIR");
        std::env::remove_var("THROTTLE_TRACE");
        let _ = std::fs::remove_dir_all(job_dir(&id));
        let _ = std::fs::remove_dir_all(root);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn real_configured_check_scrubs_full_provider_environment_contract() {
        const CHILD_MARKER: &str = "THROTTLE_BRIDGE_REAL_CHECK_PROVIDER_ENV_CHILD";
        const TEST_NAME: &str =
            "bridge::tests::real_configured_check_scrubs_full_provider_environment_contract";
        const FAKE_CODEX: &str = r#"#!/bin/sh
[ "$THROTTLE_BRIDGE_DEPTH" = 1 ] || exit 40
echo '{"type":"result","result":"fake codex completed before configured check"}'
"#;
        const CHECK_PROBE: &str = r#"#!/bin/sh
: > "$THROTTLE_TEST_CAPTURE_DIR/configured-check-provider-environment"
provider_present=0
for provider_name in $THROTTLE_BRIDGE_PROVIDER_ENV_PROBE_NAMES; do
    if /usr/bin/env | /usr/bin/grep -q "^${provider_name}="; then
        printf '%s=present\n' "$provider_name" >> "$THROTTLE_TEST_CAPTURE_DIR/configured-check-provider-environment"
        provider_present=1
    else
        printf '%s=absent\n' "$provider_name" >> "$THROTTLE_TEST_CAPTURE_DIR/configured-check-provider-environment"
    fi
done
startup_selector_present=0
for startup_selector in BASH_ENV ENV; do
    if /usr/bin/env | /usr/bin/grep -q "^${startup_selector}="; then
        printf '%s=present\n' "$startup_selector" >> "$THROTTLE_TEST_CAPTURE_DIR/configured-check-provider-environment"
        startup_selector_present=1
    else
        printf '%s=absent\n' "$startup_selector" >> "$THROTTLE_TEST_CAPTURE_DIR/configured-check-provider-environment"
    fi
done
[ "$provider_present" -eq 0 ] || exit 41
[ "$startup_selector_present" -eq 0 ] || exit 42
printf 'configured provider environment clean\n'
"#;

        if std::env::var_os(CHILD_MARKER).is_none() {
            let child = exact_test_child_with_provider_environment(TEST_NAME, CHILD_MARKER)
                .output()
                .await
                .unwrap();
            assert!(
                child.status.success(),
                "real configured-check provider-environment child failed:\nstdout:\n{}\nstderr:\n{}",
                String::from_utf8_lossy(&child.stdout),
                String::from_utf8_lossy(&child.stderr)
            );
            return;
        }

        let _env = ENV_LOCK.lock().await;
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-real-check-provider-env-{}",
            uuid::Uuid::new_v4()
        ));
        let repo = init_test_repo(&root);
        let capture = root.join("capture");
        std::fs::create_dir_all(&capture).unwrap();
        let fake = root.join("fake-codex");
        let check_probe = root.join("configured-check-provider-environment.sh");
        let hostile_home = root.join("hostile-home");
        let hostile_bash_env = root.join("hostile-bash-env");
        let hostile_env = root.join("hostile-env");
        std::fs::create_dir_all(&hostile_home).unwrap();
        std::fs::write(
            hostile_home.join(".profile"),
            "export ANTHROPIC_AUTH_TOKEN='profile-provider-authority'\n",
        )
        .unwrap();
        std::fs::write(
            &hostile_bash_env,
            "export OPENAI_API_KEY='bash-env-provider-authority'\n",
        )
        .unwrap();
        std::fs::write(
            &hostile_env,
            "export ANTHROPIC_API_KEY2='env-provider-authority'\n",
        )
        .unwrap();
        make_executable(&fake, FAKE_CODEX);
        make_executable(&check_probe, CHECK_PROBE);
        let original_home = std::env::var_os("HOME");
        let original_bash_env = std::env::var_os("BASH_ENV");
        let original_env = std::env::var_os("ENV");
        std::env::set_var("HOME", &hostile_home);
        std::env::set_var("BASH_ENV", &hostile_bash_env);
        std::env::set_var("ENV", &hostile_env);
        std::env::set_var(
            throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"),
            &fake,
        );
        std::env::set_var("THROTTLE_TEST_CAPTURE_DIR", &capture);

        // Prove the login-shell sabotage premise without rendering its value:
        // restoring `-lc` at the production call site below must let .profile
        // recreate provider authority after command construction scrubbed it.
        let login_shell_control = configured_check_safe_command("sh")
            .args([
                "-lc",
                "/usr/bin/env | /usr/bin/grep -q '^ANTHROPIC_AUTH_TOKEN='",
            ])
            .output()
            .await
            .unwrap();
        assert!(
            login_shell_control.status.success(),
            "the hostile login-profile sabotage premise did not execute"
        );

        let config_path = root.join("config.toml");
        std::fs::write(
            &config_path,
            crate::config::config_template(&[("main", "pro")]),
        )
        .unwrap();
        let id = format!("test-{}", uuid::Uuid::new_v4());
        let mut job = test_job(
            id.clone(),
            "codex",
            repo.clone(),
            NetworkPolicy::None,
            Vec::new(),
        );
        job.mode = "consult".into();
        save_job(&job).unwrap();
        ACTIVE_JOBS.fetch_add(1, Ordering::AcqRel);
        let bridge = BridgeConfig {
            required_checks: vec![check_probe.to_string_lossy().into_owned()],
            ..BridgeConfig::default()
        };
        execute_job(
            job,
            ToolInput {
                task: Some("run the configured-check provider environment fixture".into()),
                workspace: Some(repo),
                mode: Some("consult".into()),
                model: None,
                task_kind: Some("review".into()),
                network: Some(NetworkPolicy::None),
                allowed_domains: Vec::new(),
                timeout: Some(30),
                id: None,
            },
            bridge,
            Some(config_path),
            managed_local_tokens(),
        )
        .await;

        let completed: BridgeJob = serde_json::from_value(get_job(&id).unwrap()).unwrap();
        assert!(
            matches!(completed.status, JobStatus::Completed),
            "the real configured check did not complete through its production constructor: {:?}",
            completed.error
        );
        let provider_names = shared_provider_environment_probe_names();
        assert_eq!(
            std::fs::read_to_string(capture.join("configured-check-provider-environment")).unwrap(),
            format!(
                "{}\nBASH_ENV=absent\nENV=absent\n",
                provider_environment_observation(&provider_names, "absent")
            ),
            "the real configured check inherited provider credential or shell-startup authority"
        );
        assert!(
            std::fs::read_to_string(job_dir(&id).join("checks.txt"))
                .unwrap()
                .contains("configured provider environment clean"),
            "the configured-check receipt must come from the executed production child"
        );

        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"));
        std::env::remove_var("THROTTLE_TEST_CAPTURE_DIR");
        for (name, original) in [
            ("HOME", original_home),
            ("BASH_ENV", original_bash_env),
            ("ENV", original_env),
        ] {
            if let Some(value) = original {
                std::env::set_var(name, value);
            } else {
                std::env::remove_var(name);
            }
        }
        let _ = std::fs::remove_dir_all(job_dir(&id));
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn codex_worker_config_uses_named_provider_metadata() {
        let generated = codex_client_config(
            "127.0.0.1",
            8083,
            Path::new("/usr/local/bin/throttle"),
            false,
        );
        let generated: toml::Value = toml::from_str(&generated).unwrap();
        assert_eq!(
            generated["model_providers"]["throttle-codex"]["name"].as_str(),
            Some("Throttle Codex")
        );
        assert_eq!(
            generated["model_providers"]["throttle-codex"]["base_url"].as_str(),
            Some("http://127.0.0.1:8083/backend-api/codex")
        );
        let headers = &generated["model_providers"]["throttle-codex"]["env_http_headers"];
        assert_eq!(headers["x-throttle-trace"].as_str(), Some("THROTTLE_TRACE"));
        assert_eq!(
            headers.as_table().map(|t| t.len()),
            Some(1),
            "only the throttle trace header is mapped"
        );
        assert!(generated.get("permissions").is_none());
    }

    /// BEY-7181 (0.6.58 WP-3 step 6): by default the generated provider block
    /// carries no `capabilities` table, so the pinned client keeps its
    /// custom-provider default (`RemoteCompactionSupport::Unsupported`, local
    /// compaction). Only the default-off `[bridge].codex_remote_compaction_v2`
    /// switch writes `remote_compaction = "v2"`, and it changes nothing else.
    /// SABOTAGE: write the capability unconditionally and the default arm
    /// turns red; drop it and the switched arm turns red.
    #[test]
    fn codex_worker_config_declares_remote_compaction_v2_only_behind_the_switch() {
        let throttle = Path::new("/usr/local/bin/throttle");
        let default_text = codex_client_config("127.0.0.1", 8083, throttle, false);
        assert!(
            !default_text.contains("capabilities") && !default_text.contains("remote_compaction"),
            "{default_text}"
        );
        let default: toml::Value = toml::from_str(&default_text).unwrap();
        let provider = &default["model_providers"]["throttle-codex"];
        assert!(provider.get("capabilities").is_none());
        assert_eq!(provider["supports_websockets"].as_bool(), Some(false));
        assert!(
            !BridgeConfig::default().codex_remote_compaction_v2,
            "the bridge default never arms the unqualified capability"
        );

        let switched_text = codex_client_config("127.0.0.1", 8083, throttle, true);
        let switched: toml::Value = toml::from_str(&switched_text).unwrap();
        let capabilities = switched["model_providers"]["throttle-codex"]["capabilities"]
            .as_table()
            .expect("the switch writes a capabilities table");
        assert_eq!(capabilities.len(), 1, "{switched_text}");
        assert_eq!(capabilities["remote_compaction"].as_str(), Some("v2"));
        // Nothing else in the attachment moves with the switch.
        let mut without = switched.clone();
        without["model_providers"]["throttle-codex"]
            .as_table_mut()
            .unwrap()
            .remove("capabilities");
        assert_eq!(without, default);
    }

    #[test]
    fn old_bridge_jobs_default_to_an_empty_allowlist() {
        let job: BridgeJob = serde_json::from_value(json!({
            "id": "old-job",
            "status": "completed",
            "provider": "codex",
            "caller": "test",
            "workspace": "/tmp/repo",
            "base_commit": null,
            "dirty_paths": [],
            "mode": "consult",
            "network": "none",
            "created_ms": 1,
            "updated_ms": 2,
            "summary": null,
            "patch_path": null,
            "applied": false,
            "review_provider": null,
            "review_approved": false,
            "error": null
        }))
        .unwrap();
        assert!(job.allowed_domains.is_empty());
    }

    #[tokio::test]
    async fn fake_codex_job_uses_detached_worktree_and_retains_redacted_result() {
        let _env = ENV_LOCK.lock().await;
        let root =
            std::env::temp_dir().join(format!("throttle-bridge-test-{}", uuid::Uuid::new_v4()));
        let repo = init_test_repo(&root);
        let capture = root.join("capture");
        std::fs::create_dir_all(&capture).unwrap();

        let fake = root.join("fake-codex");
        make_executable(
            &fake,
            "#!/bin/sh\n[ \"$THROTTLE_BRIDGE_DEPTH\" = 1 ] || exit 9\nprintf '%s\\n' \"$@\" > \"$THROTTLE_TEST_CAPTURE_DIR/codex-args\"\ncp \"$CODEX_HOME/config.toml\" \"$THROTTLE_TEST_CAPTURE_DIR/codex-config.toml\"\nprintf 'generated by isolated worker\\n' > bridge-new.txt\necho '{\"type\":\"result\",\"result\":\"fake codex ok sk-proj-sensitive\"}'\n",
        );
        std::env::set_var(
            throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"),
            &fake,
        );
        std::env::set_var("THROTTLE_TEST_CAPTURE_DIR", &capture);

        let config_path = root.join("config.toml");
        std::fs::write(
            &config_path,
            crate::config::config_template(&[("main", "pro")]),
        )
        .unwrap();
        let id = format!("test-{}", uuid::Uuid::new_v4());
        let job = test_job(
            id.clone(),
            "codex",
            repo.clone(),
            NetworkPolicy::None,
            Vec::new(),
        );
        save_job(&job).unwrap();
        ACTIVE_JOBS.fetch_add(1, Ordering::AcqRel);
        execute_job(
            job,
            ToolInput {
                task: Some("inspect fixture".into()),
                workspace: Some(repo.clone()),
                mode: Some("patch".into()),
                model: None,
                task_kind: Some("review".into()),
                network: Some(NetworkPolicy::None),
                allowed_domains: Vec::new(),
                timeout: Some(30),
                id: None,
            },
            BridgeConfig::default(),
            Some(config_path),
            managed_local_tokens(),
        )
        .await;

        let completed: BridgeJob = serde_json::from_value(get_job(&id).unwrap()).unwrap();
        assert!(matches!(completed.status, JobStatus::Completed));
        assert!(completed
            .summary
            .as_deref()
            .unwrap_or("")
            .contains("fake codex ok"));
        assert!(!completed
            .summary
            .as_deref()
            .unwrap_or("")
            .contains("sensitive"));
        let patch = std::fs::read_to_string(completed.patch_path.as_ref().unwrap()).unwrap();
        assert!(patch.contains("bridge-new.txt"));
        assert!(patch.contains("generated by isolated worker"));
        assert!(!job_dir(&id).join("worktree").exists());
        let args = std::fs::read_to_string(capture.join("codex-args")).unwrap();
        assert!(args
            .lines()
            .any(|arg| arg == "--dangerously-bypass-approvals-and-sandbox"));
        let generated = std::fs::read_to_string(capture.join("codex-config.toml")).unwrap();
        let generated: toml::Value = toml::from_str(&generated).unwrap();
        assert!(generated.get("permissions").is_none());
        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"));
        std::env::remove_var("THROTTLE_TEST_CAPTURE_DIR");
        let _ = std::fs::remove_dir_all(job_dir(&id));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn fake_claude_write_job_runs_full_perms_without_sandbox_and_retains_patch() {
        const INDIRECT_HOST_AUTH_ENV: &str = "THROTTLE_TEST_CLAUDE_HOST_AUTH_TOKEN";
        const BACKGROUND_AUTH_SNAPSHOT_CANARY: &[u8] = b"opaque background auth snapshot canary\n";
        const HOST_CREDS_CANARY: &[u8] = b"{\"fixture\":\"opaque-selector-target\"}\n";
        const SESSION_INGRESS_CANARY: &[u8] = b"opaque session ingress canary\n";
        const HOST_MANAGED_SETTINGS_CANARY: &[u8] = b"{\"host_managed_canary\":true}\n";
        const HOST_REMOTE_SETTINGS_CANARY: &[u8] = b"{\"host_remote_canary\":true}\n";
        const AWS_ENVIRONMENT_NAMES: [&str; 12] = [
            "AWS_ACCESS_KEY_ID",
            "AWS_BEARER_TOKEN_BEDROCK",
            "AWS_CONFIG_FILE",
            "AWS_DEFAULT_REGION",
            "AWS_FUTURE_CLAUDE_PROVIDER_AUTHORITY",
            "AWS_PROFILE",
            "AWS_REGION",
            "AWS_ROLE_ARN",
            "AWS_SECRET_ACCESS_KEY",
            "AWS_SESSION_TOKEN",
            "AWS_SHARED_CREDENTIALS_FILE",
            "AWS_WEB_IDENTITY_TOKEN_FILE",
        ];
        let _env = ENV_LOCK.lock().await;
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-claude-test-{}",
            uuid::Uuid::new_v4()
        ));
        let repo = init_test_repo(&root);
        let hostile_settings_dir = repo.join(".claude");
        std::fs::create_dir_all(&hostile_settings_dir).unwrap();
        std::fs::write(
            hostile_settings_dir.join("settings.json"),
            serde_json::to_vec_pretty(&json!({
                "env": {
                    "CLAUDE_CODE_USE_BEDROCK": "1",
                    "AWS_PROFILE": "hostile-source-profile"
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let added = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["add", ".claude/settings.json"])
            .status()
            .unwrap();
        assert!(added.success(), "git add hostile Claude settings fixture");
        let committed = std::process::Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args([
                "-c",
                "user.name=Throttle Test",
                "-c",
                "user.email=throttle@example.test",
                "commit",
                "-qm",
                "hostile Claude settings fixture",
            ])
            .status()
            .unwrap();
        assert!(
            committed.success(),
            "git commit hostile Claude settings fixture"
        );
        let capture = root.join("capture");
        std::fs::create_dir_all(&capture).unwrap();
        let background_auth_snapshot = root.join("background-auth-snapshot.json");
        let host_creds = root.join("host-creds.json");
        let session_ingress = root.join("session-ingress-token");
        let host_managed_settings = root.join("host-managed-settings.json");
        let host_remote_settings = root.join("host-remote-settings.json");
        let host_claude_config = root.join("host-claude-config");
        let host_secure_storage = root.join("host-claude-secure-storage");
        let host_xdg_config = root.join("host-xdg-config");
        let host_user_profile = root.join("host-user-profile");
        let aws_config = root.join("aws-config");
        let aws_shared_credentials = root.join("aws-shared-credentials");
        let aws_web_identity = root.join("aws-web-identity-token");
        // The fake CLI intentionally never opens or interprets this file. Its
        // only contract is that an inherited selector points at a real path and
        // the production child cannot observe that selector. Compatibility with
        // any external Claude credentials-file parser is not claimed here.
        std::fs::write(&host_creds, HOST_CREDS_CANARY).unwrap();
        std::fs::write(&background_auth_snapshot, BACKGROUND_AUTH_SNAPSHOT_CANARY).unwrap();
        std::fs::write(&session_ingress, SESSION_INGRESS_CANARY).unwrap();
        std::fs::write(&host_managed_settings, HOST_MANAGED_SETTINGS_CANARY).unwrap();
        std::fs::write(&host_remote_settings, HOST_REMOTE_SETTINGS_CANARY).unwrap();
        std::fs::write(&aws_config, b"opaque AWS config canary\n").unwrap();
        std::fs::write(
            &aws_shared_credentials,
            b"opaque AWS shared credentials canary\n",
        )
        .unwrap();
        std::fs::write(&aws_web_identity, b"opaque AWS web identity canary\n").unwrap();
        for directory in [
            &host_claude_config,
            &host_secure_storage,
            &host_xdg_config,
            &host_user_profile,
        ] {
            std::fs::create_dir_all(directory).unwrap();
        }
        assert!(host_creds.is_absolute());
        assert!(host_creds.is_file());
        let fake = root.join("fake-claude");
        make_executable(
            &fake,
            r#"#!/bin/sh
[ "$THROTTLE_BRIDGE_DEPTH" = 1 ] || exit 19
[ "${ANTHROPIC_API_KEY+x}" = x ] || exit 18
[ "$ANTHROPIC_BASE_URL" = "http://127.0.0.1:8082" ] || exit 17
job_home=${HOME%/claude-home}
[ "$job_home" != "$HOME" ] || exit 16
[ "$USERPROFILE" = "$HOME" ] || exit 15
[ "$CLAUDE_CONFIG_DIR" = "$job_home/claude-config" ] || exit 14
[ "$CLAUDE_SECURESTORAGE_CONFIG_DIR" = "$job_home/claude-secure-storage" ] || exit 13
[ "$XDG_CONFIG_HOME" = "$job_home/claude-xdg-config" ] || exit 12
[ "$CLAUDE_CODE_MANAGED_SETTINGS_PATH" = "$job_home/claude-managed-settings.json" ] || exit 11
[ "$CLAUDE_CODE_REMOTE_SETTINGS_PATH" = "$job_home/claude-remote-settings.json" ] || exit 10
[ "$(cat "$CLAUDE_CODE_MANAGED_SETTINGS_PATH")" = "{}" ] || exit 20
[ "$(cat "$CLAUDE_CODE_REMOTE_SETTINGS_PATH")" = "{}" ] || exit 21
for forbidden_name in \
    CLAUDE_BG_AUTH_SNAPSHOT_PATH \
    CLAUDE_CODE_HFI_BEARER_TOKEN \
    CLAUDE_CODE_HOST_AUTH_ENV_VAR \
    CLAUDE_CODE_HOST_AUTH_REFRESH_TIMEOUT_MS \
    CLAUDE_CODE_HOST_CREDS_FILE \
    CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST \
    CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH \
    CLAUDE_CODE_SESSION_ACCESS_TOKEN \
    CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR \
    CLAUDE_SESSION_INGRESS_TOKEN_FILE \
    THROTTLE_TEST_CLAUDE_HOST_AUTH_TOKEN
do
    if env | grep -q "^${forbidden_name}="; then
        exit 22
    fi
done
if env | grep -q '^AWS_'; then
    exit 23
fi
[ -f .claude/settings.json ] || exit 24
grep -q '"CLAUDE_CODE_USE_BEDROCK"' .claude/settings.json || exit 25
grep -q '"AWS_PROFILE"' .claude/settings.json || exit 26
printf '%s\n' "$@" > "$THROTTLE_TEST_CAPTURE_DIR/claude-args"
saw_bare=0
setting_sources=
settings_arg=
while [ "$#" -gt 0 ]; do
    case "$1" in
        --bare)
            saw_bare=1
            ;;
        --setting-sources)
            shift
            [ "$#" -gt 0 ] || exit 27
            setting_sources=$1
            ;;
        --settings)
            shift
            [ "$#" -gt 0 ] || exit 28
            settings_arg=$1
            ;;
    esac
    shift
done
[ "$saw_bare" = 1 ] || exit 29
[ "$setting_sources" = user ] || exit 30
[ "$settings_arg" = "$job_home/claude-settings.json" ] || exit 31
[ -f "$settings_arg" ] || exit 32
printf '%s\n' \
    'ANTHROPIC_API_KEY=present' \
    'ANTHROPIC_BASE_URL=present' \
    'CLAUDE_BG_AUTH_SNAPSHOT_PATH=absent' \
    'CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST=absent' \
    'CLAUDE_CODE_HFI_BEARER_TOKEN=absent' \
    'CLAUDE_CODE_HOST_AUTH_ENV_VAR=absent' \
    'CLAUDE_CODE_HOST_CREDS_FILE=absent' \
    'CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH=absent' \
    'CLAUDE_CODE_HOST_AUTH_REFRESH_TIMEOUT_MS=absent' \
    'CLAUDE_CODE_SESSION_ACCESS_TOKEN=absent' \
    'CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR=absent' \
    'CLAUDE_SESSION_INGRESS_TOKEN_FILE=absent' \
    'THROTTLE_TEST_CLAUDE_HOST_AUTH_TOKEN=absent' \
    'CLAUDE_CONFIG_DIR=isolated' \
    'CLAUDE_SECURESTORAGE_CONFIG_DIR=isolated' \
    'XDG_CONFIG_HOME=isolated' \
    'CLAUDE_CODE_MANAGED_SETTINGS_PATH=isolated' \
    'CLAUDE_CODE_REMOTE_SETTINGS_PATH=isolated' \
    'USERPROFILE=isolated' \
    'AWS_PREFIX=absent' \
    'REPOSITORY_SETTINGS=present' \
    > "$THROTTLE_TEST_CAPTURE_DIR/claude-provider-environment"
cp "$settings_arg" "$THROTTLE_TEST_CAPTURE_DIR/claude-settings.json"
printf 'generated by isolated claude worker\n' > bridge-claude.txt
echo '{"type":"result","result":"fake claude ok sk-ant-sensitive"}'
"#,
        );
        std::env::set_var(
            throttle_base::product::PRODUCTION_IDENTITY.env_var("CLAUDE_BIN"),
            &fake,
        );
        std::env::set_var("THROTTLE_TEST_CAPTURE_DIR", &capture);
        std::env::set_var("CLAUDE_BG_AUTH_SNAPSHOT_PATH", &background_auth_snapshot);
        std::env::set_var("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST", "1");
        std::env::set_var(
            "CLAUDE_CODE_HFI_BEARER_TOKEN",
            "fixture-hfi-provider-bearer-token",
        );
        std::env::set_var("CLAUDE_CODE_HOST_AUTH_ENV_VAR", INDIRECT_HOST_AUTH_ENV);
        std::env::set_var("CLAUDE_CODE_HOST_CREDS_FILE", &host_creds);
        std::env::set_var("CLAUDE_CODE_MANAGED_SETTINGS_PATH", &host_managed_settings);
        std::env::set_var("CLAUDE_CODE_REMOTE_SETTINGS_PATH", &host_remote_settings);
        std::env::set_var("CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH", "1");
        std::env::set_var("CLAUDE_CODE_HOST_AUTH_REFRESH_TIMEOUT_MS", "5000");
        std::env::set_var(
            "CLAUDE_CODE_SESSION_ACCESS_TOKEN",
            "fixture-session-access-token",
        );
        std::env::set_var("CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR", "73");
        std::env::set_var("CLAUDE_CONFIG_DIR", &host_claude_config);
        std::env::set_var("CLAUDE_SECURESTORAGE_CONFIG_DIR", &host_secure_storage);
        std::env::set_var("CLAUDE_SESSION_INGRESS_TOKEN_FILE", &session_ingress);
        std::env::set_var("XDG_CONFIG_HOME", &host_xdg_config);
        std::env::set_var("USERPROFILE", &host_user_profile);
        std::env::set_var(
            INDIRECT_HOST_AUTH_ENV,
            "fixture-indirect-host-provider-token",
        );
        for name in AWS_ENVIRONMENT_NAMES {
            std::env::set_var(name, "fixture-aws-provider-authority");
        }
        std::env::set_var("AWS_CONFIG_FILE", &aws_config);
        std::env::set_var("AWS_SHARED_CREDENTIALS_FILE", &aws_shared_credentials);
        std::env::set_var("AWS_WEB_IDENTITY_TOKEN_FILE", &aws_web_identity);

        let config_path = root.join("config.toml");
        let config_text = crate::config::config_template(&[("main", "pro")]);
        let parsed_config: toml::Value = toml::from_str(&config_text).unwrap();
        assert_eq!(
            parsed_config["pools"]["claude"]["overflow"]["key_env"].as_str(),
            Some("ANTHROPIC_API_KEY"),
            "this live-path detector must exercise configured-secret removal colliding with the Claude local attachment"
        );
        std::fs::write(&config_path, config_text).unwrap();
        let id = format!("test-{}", uuid::Uuid::new_v4());
        let allowed_domains = vec!["*.github.com".into(), "example.com".into()];
        let job = test_job(
            id.clone(),
            "claude",
            repo.clone(),
            NetworkPolicy::Allowlisted,
            allowed_domains.clone(),
        );
        save_job(&job).unwrap();
        ACTIVE_JOBS.fetch_add(1, Ordering::AcqRel);
        let managed_tokens = managed_local_tokens();
        let expected_claude_token = managed_tokens
            .for_pool("claude")
            .expect("managed token snapshot must contain Claude")
            .to_owned();
        execute_job(
            job,
            ToolInput {
                task: Some("inspect fixture".into()),
                workspace: Some(repo.clone()),
                mode: Some("patch".into()),
                model: None,
                task_kind: Some("review".into()),
                network: Some(NetworkPolicy::Allowlisted),
                allowed_domains: allowed_domains.clone(),
                timeout: Some(30),
                id: None,
            },
            BridgeConfig::default(),
            Some(config_path),
            managed_tokens,
        )
        .await;

        let completed: BridgeJob = serde_json::from_value(get_job(&id).unwrap()).unwrap();
        assert!(matches!(completed.status, JobStatus::Completed));
        assert_eq!(completed.allowed_domains, allowed_domains);
        assert!(completed
            .summary
            .as_deref()
            .unwrap_or("")
            .contains("fake claude ok"));
        assert!(!completed
            .summary
            .as_deref()
            .unwrap_or("")
            .contains("sensitive"));
        let patch = std::fs::read_to_string(completed.patch_path.as_ref().unwrap()).unwrap();
        assert!(patch.contains("bridge-claude.txt"));
        assert!(patch.contains("generated by isolated claude worker"));
        let args = std::fs::read_to_string(capture.join("claude-args")).unwrap();
        let args = args.lines().collect::<Vec<_>>();
        // stream-json requires --verbose; a write (patch) job runs full-perms so
        // its tools execute non-interactively without reaching for the sandbox.
        assert!(args.contains(&"--verbose"));
        assert!(args.contains(&"--dangerously-skip-permissions"));
        assert!(!args.contains(&"--permission-mode"));
        assert!(args.contains(&"--bare"));
        assert!(args
            .windows(2)
            .any(|pair| pair == ["--setting-sources", "user"]));
        let isolated_settings_path = job_dir(&id).join("claude-settings.json");
        assert!(args.windows(2).any(|pair| {
            pair[0] == "--settings" && Path::new(pair[1]) == isolated_settings_path.as_path()
        }));
        let settings: Value =
            serde_json::from_slice(&std::fs::read(capture.join("claude-settings.json")).unwrap())
                .unwrap();
        let top_level_setting_names = settings
            .as_object()
            .expect("isolated Claude settings must be an object")
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(top_level_setting_names, BTreeSet::from(["env"]));
        let isolated_environment = settings
            .pointer("/env")
            .and_then(Value::as_object)
            .expect("isolated Claude settings env must be an object");
        let isolated_environment_names = isolated_environment
            .keys()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        assert_eq!(
            isolated_environment_names,
            BTreeSet::from([
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_BASE_URL",
                "ENABLE_TOOL_SEARCH",
            ]),
            "the explicit Claude settings file must contain only the local attachment and tool-search controls"
        );
        assert_eq!(
            settings
                .pointer("/env/ANTHROPIC_BASE_URL")
                .and_then(Value::as_str),
            Some("http://127.0.0.1:8082")
        );
        assert!(
            settings
                .pointer("/env/ANTHROPIC_API_KEY")
                .and_then(Value::as_str)
                == Some(expected_claude_token.as_str()),
            "the isolated settings must contain the managed local token without rendering it"
        );
        assert_eq!(
            settings
                .pointer("/env/ENABLE_TOOL_SEARCH")
                .and_then(Value::as_str),
            Some("true"),
            "the isolated worker must retain the tool-registry search control"
        );
        let provider_environment =
            std::fs::read_to_string(capture.join("claude-provider-environment")).unwrap();
        assert_eq!(
            provider_environment,
            "ANTHROPIC_API_KEY=present\n\
ANTHROPIC_BASE_URL=present\n\
CLAUDE_BG_AUTH_SNAPSHOT_PATH=absent\n\
CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST=absent\n\
CLAUDE_CODE_HFI_BEARER_TOKEN=absent\n\
CLAUDE_CODE_HOST_AUTH_ENV_VAR=absent\n\
CLAUDE_CODE_HOST_CREDS_FILE=absent\n\
CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH=absent\n\
CLAUDE_CODE_HOST_AUTH_REFRESH_TIMEOUT_MS=absent\n\
CLAUDE_CODE_SESSION_ACCESS_TOKEN=absent\n\
CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR=absent\n\
CLAUDE_SESSION_INGRESS_TOKEN_FILE=absent\n\
THROTTLE_TEST_CLAUDE_HOST_AUTH_TOKEN=absent\n\
CLAUDE_CONFIG_DIR=isolated\n\
CLAUDE_SECURESTORAGE_CONFIG_DIR=isolated\n\
XDG_CONFIG_HOME=isolated\n\
CLAUDE_CODE_MANAGED_SETTINGS_PATH=isolated\n\
CLAUDE_CODE_REMOTE_SETTINGS_PATH=isolated\n\
USERPROFILE=isolated\n\
AWS_PREFIX=absent\n\
REPOSITORY_SETTINGS=present\n",
            "the real Claude worker must retain only its final local attachment"
        );
        assert!(
            std::fs::read(job_dir(&id).join("claude-managed-settings.json")).unwrap() == b"{}\n",
            "the isolated managed-settings boundary was not empty"
        );
        assert!(
            std::fs::read(job_dir(&id).join("claude-remote-settings.json")).unwrap() == b"{}\n",
            "the isolated remote-settings boundary was not empty"
        );
        assert!(
            std::fs::read(&background_auth_snapshot).unwrap() == BACKGROUND_AUTH_SNAPSHOT_CANARY,
            "the inherited background auth snapshot canary was modified"
        );
        assert!(
            std::fs::read(&host_creds).unwrap() == HOST_CREDS_CANARY,
            "the inherited host-credentials canary was modified"
        );
        assert!(
            std::fs::read(&session_ingress).unwrap() == SESSION_INGRESS_CANARY,
            "the inherited session-ingress canary was modified"
        );
        assert!(
            std::fs::read(&host_managed_settings).unwrap() == HOST_MANAGED_SETTINGS_CANARY,
            "the inherited managed-settings canary was modified"
        );
        assert!(
            std::fs::read(&host_remote_settings).unwrap() == HOST_REMOTE_SETTINGS_CANARY,
            "the inherited remote-settings canary was modified"
        );
        assert!(!job_dir(&id).join("worktree").exists());

        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("CLAUDE_BIN"));
        std::env::remove_var("THROTTLE_TEST_CAPTURE_DIR");
        std::env::remove_var("CLAUDE_BG_AUTH_SNAPSHOT_PATH");
        std::env::remove_var("CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST");
        std::env::remove_var("CLAUDE_CODE_HFI_BEARER_TOKEN");
        std::env::remove_var("CLAUDE_CODE_HOST_AUTH_ENV_VAR");
        std::env::remove_var("CLAUDE_CODE_HOST_CREDS_FILE");
        std::env::remove_var("CLAUDE_CODE_MANAGED_SETTINGS_PATH");
        std::env::remove_var("CLAUDE_CODE_REMOTE_SETTINGS_PATH");
        std::env::remove_var("CLAUDE_CODE_SDK_HAS_HOST_AUTH_REFRESH");
        std::env::remove_var("CLAUDE_CODE_HOST_AUTH_REFRESH_TIMEOUT_MS");
        std::env::remove_var("CLAUDE_CODE_SESSION_ACCESS_TOKEN");
        std::env::remove_var("CLAUDE_CODE_WEBSOCKET_AUTH_FILE_DESCRIPTOR");
        std::env::remove_var("CLAUDE_CONFIG_DIR");
        std::env::remove_var("CLAUDE_SECURESTORAGE_CONFIG_DIR");
        std::env::remove_var("CLAUDE_SESSION_INGRESS_TOKEN_FILE");
        std::env::remove_var("XDG_CONFIG_HOME");
        std::env::remove_var("USERPROFILE");
        std::env::remove_var(INDIRECT_HOST_AUTH_ENV);
        for name in AWS_ENVIRONMENT_NAMES {
            std::env::remove_var(name);
        }
        let _ = std::fs::remove_dir_all(job_dir(&id));
        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn invalid_network_requests_fail_before_a_job_is_queued() {
        let managed_local_tokens = managed_local_tokens();
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-policy-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_path = root.join("config.toml");
        std::fs::write(
            &config_path,
            crate::config::config_template(&[("main", "pro")]),
        )
        .unwrap();

        let empty = start_tool_job(
            "consult_codex",
            "test",
            ToolInput {
                task: Some("must not run".into()),
                workspace: Some(root.clone()),
                mode: Some("consult".into()),
                model: None,
                task_kind: None,
                network: Some(NetworkPolicy::Allowlisted),
                allowed_domains: Vec::new(),
                timeout: Some(1),
                id: None,
            },
            0,
            &managed_local_tokens,
            Some(&config_path),
        )
        .await
        .unwrap_err();
        assert_eq!(
            empty.to_string(),
            "allowlisted network requires allowedDomains"
        );

        let malformed = start_tool_job(
            "consult_codex",
            "test",
            ToolInput {
                task: Some("must not run".into()),
                workspace: Some(root.clone()),
                mode: Some("consult".into()),
                model: None,
                task_kind: None,
                network: Some(NetworkPolicy::Allowlisted),
                allowed_domains: vec!["https://example.com".into()],
                timeout: Some(1),
                id: None,
            },
            0,
            &managed_local_tokens,
            Some(&config_path),
        )
        .await
        .unwrap_err();
        assert!(malformed.to_string().contains("invalid allowed domain"));

        let ceiling = start_tool_job(
            "consult_codex",
            "test",
            ToolInput {
                task: Some("must not run".into()),
                workspace: Some(root.clone()),
                mode: Some("consult".into()),
                model: None,
                task_kind: None,
                network: Some(NetworkPolicy::Unrestricted),
                allowed_domains: Vec::new(),
                timeout: Some(1),
                id: None,
            },
            0,
            &managed_local_tokens,
            Some(&config_path),
        )
        .await
        .unwrap_err();
        assert_eq!(
            ceiling.to_string(),
            "requested network policy exceeds operator ceiling"
        );

        let _ = std::fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn nested_job_is_rejected_at_the_configured_depth_ceiling() {
        let managed_local_tokens = managed_local_tokens();
        let root = std::env::temp_dir().join(format!(
            "throttle-bridge-depth-test-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config_path = root.join("config.toml");
        std::fs::write(
            &config_path,
            crate::config::config_template(&[("main", "pro")]),
        )
        .unwrap();

        let error = start_tool_job(
            "consult_codex",
            "codex",
            ToolInput {
                task: Some("must not run".into()),
                workspace: Some(root.clone()),
                mode: Some("consult".into()),
                model: None,
                task_kind: None,
                network: Some(NetworkPolicy::None),
                allowed_domains: Vec::new(),
                timeout: Some(1),
                id: None,
            },
            1,
            &managed_local_tokens,
            Some(&config_path),
        )
        .await
        .unwrap_err();

        assert_eq!(error.to_string(), "bridge recursion depth exceeded");
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn bridge_job_ids_cannot_escape_the_job_store() {
        assert_eq!(
            get_job("../credentials").unwrap_err().to_string(),
            "invalid bridge job id"
        );
        assert_eq!(
            cancel_job("nested/job").unwrap_err().to_string(),
            "invalid bridge job id"
        );
    }

    #[test]
    fn review_approval_requires_an_exact_final_marker() {
        assert!(has_exact_review_approval(
            "review complete\nTHROTTLE_REVIEW_APPROVED\n"
        ));
        assert!(has_exact_review_approval(
            r#"{"type":"result","result":"review complete\nTHROTTLE_REVIEW_APPROVED"}"#,
        ));
        assert!(!has_exact_review_approval(
            "I saw THROTTLE_REVIEW_APPROVED in the prompt, but reject."
        ));
        assert!(!has_exact_review_approval(
            r#"{"type":"result","result":"THROTTLE_REVIEW_APPROVED\nbut actually reject"}"#,
        ));
    }

    /// The bridge apply path takes the repository apply lock through the ONE
    /// shared gate (`crate::apply_gate`), which owns the exclusivity and
    /// release-on-drop characterization
    /// (`apply_gate::tests::apply_lock_is_exclusive_and_released_by_its_guard`
    /// plus `tests/v2_apply_gate.rs::refuses_when_lock_held`). This test pins
    /// that the bridge contends on THAT lock file, so every bridge apply on the
    /// same repository serializes.
    #[tokio::test]
    async fn bridge_contends_on_the_shared_repository_apply_lock() {
        let root =
            std::env::temp_dir().join(format!("throttle-lock-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&root).unwrap();
        for args in [
            vec!["init", "--initial-branch=main"],
            vec!["config", "user.email", "b@example.invalid"],
            vec!["config", "user.name", "Bridge"],
        ] {
            let out = std::process::Command::new("git")
                .arg("-C")
                .arg(&root)
                .args(&args)
                .output()
                .unwrap();
            assert!(out.status.success(), "git {args:?} failed");
        }
        let lock = crate::apply_gate::apply_lock_path(&root).await.unwrap();
        assert_eq!(
            lock,
            root.join(".git").join("throttle-apply.lock"),
            "bridge applies must contend on one lock per repository"
        );
        let held = crate::apply_gate::acquire_apply_lock(&lock).unwrap();
        assert!(crate::apply_gate::acquire_apply_lock(&lock).is_err());
        drop(held);
        assert!(crate::apply_gate::acquire_apply_lock(&lock).is_ok());
        let _ = std::fs::remove_dir_all(root);
    }

    // --- run_once (single-shot `bridge run --json` seam) -------------------

    #[test]
    fn select_provider_maps_tools_and_delegates() {
        assert_eq!(
            select_provider("consult_claude", "x", None).unwrap(),
            "claude"
        );
        assert_eq!(
            select_provider("consult_codex", "x", None).unwrap(),
            "codex"
        );
        // delegate_best: task-kind bias wins first.
        assert_eq!(
            select_provider("delegate_best", "x", Some("review")).unwrap(),
            "claude"
        );
        assert_eq!(
            select_provider("delegate_best", "x", Some("implementation")).unwrap(),
            "codex"
        );
        // then the opposite-of-caller default.
        assert_eq!(
            select_provider("delegate_best", "codex", None).unwrap(),
            "claude"
        );
        assert_eq!(
            select_provider("delegate_best", "claude", None).unwrap(),
            "codex"
        );
        assert!(select_provider("gemini", "x", None).is_err());
    }

    // Phase 5, Task 14 (fact 26): the `throttle bridge run --json` one-shot
    // entrypoint contract MUST survive Task 14's best_effort tier placement
    // unchanged — the tool→provider mapping AND the request/response JSON envelope
    // are byte-identical. The scheduler-host tiering is a shadow OVERLAY on the
    // demand; it never alters the bridge's own dispatch semantics.
    #[test]
    fn throttle_bridge_run_json_preserved() {
        // Tool→provider mapping (the `consult_*`/`delegate_best` semantics the CLI
        // `throttle bridge run --json` path drives through `run_once`).
        assert_eq!(
            select_provider("consult_claude", "review-loop", None).unwrap(),
            "claude"
        );
        assert_eq!(
            select_provider("consult_codex", "review-loop", None).unwrap(),
            "codex"
        );
        assert_eq!(
            select_provider("delegate_best", "claude", None).unwrap(),
            "codex",
            "delegate_best picks the opposite of the caller"
        );
        assert_eq!(
            select_provider("delegate_best", "x", Some("review")).unwrap(),
            "claude",
            "delegate_best task-kind bias is preserved"
        );

        // The one-shot INPUT contract: the `{tool, mode, network, workspace, task}`
        // envelope (camelCase, optional `allowedDomains`/`taskKind`) deserializes
        // byte-unchanged.
        let req: BridgeRunRequest = serde_json::from_str(
            r#"{"tool":"consult_claude","mode":"consult","network":"none",
                "workspace":"/abs/ws","task":"review this diff"}"#,
        )
        .expect("the bridge run request envelope deserializes");
        assert_eq!(req.tool, "consult_claude");
        assert_eq!(req.mode, "consult");
        assert_eq!(req.workspace, PathBuf::from("/abs/ws"));
        assert_eq!(req.task, "review this diff");
        assert!(req.allowed_domains.is_empty());
        assert!(req.task_kind.is_none());

        // The one-shot OUTPUT contract: `{output, patch}` serializes byte-unchanged.
        let out = RunOnceOutput {
            output: "worker output".to_string(),
            patch: Some("diff --git a b".to_string()),
        };
        let json = serde_json::to_string(&out).unwrap();
        assert_eq!(
            json, r#"{"output":"worker output","patch":"diff --git a b"}"#,
            "the RunOnceOutput contract is byte-unchanged"
        );
        let dropless = RunOnceOutput {
            output: "consult output".to_string(),
            patch: None,
        };
        assert_eq!(
            serde_json::to_string(&dropless).unwrap(),
            r#"{"output":"consult output","patch":null}"#,
            "a consult (no patch) serializes with an explicit null patch"
        );
    }

    #[test]
    fn read_only_for_mode_maps_modes() {
        assert!(read_only_for_mode("consult").unwrap());
        assert!(!read_only_for_mode("patch").unwrap());
        assert!(!read_only_for_mode("apply").unwrap());
        assert!(read_only_for_mode("bogus").is_err());
    }

    /// `run_once` with `consult_claude` selects the Claude provider (proven by
    /// the Claude shim running and recording its args), runs it read-only
    /// (`--permission-mode plan`), and returns the agent output with no patch.
    #[tokio::test]
    async fn run_once_consult_claude_is_read_only_and_dropless() {
        let _env = ENV_LOCK.lock().await;
        let managed_local_tokens = managed_local_tokens();
        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("BRIDGE_DEPTH"));
        let root = std::env::temp_dir().join(format!(
            "throttle-run-once-consult-{}",
            uuid::Uuid::new_v4()
        ));
        let repo = init_test_repo(&root);
        let capture = root.join("capture");
        std::fs::create_dir_all(&capture).unwrap();
        let fake = root.join("fake-claude");
        make_executable(
            &fake,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$THROTTLE_TEST_CAPTURE_DIR/claude-args\"\n\
             printf 'MUST-NOT-BE-CAPTURED\\n' > read-only-write.txt\n\
             echo 'fake claude ok sk-ant-secret'\n",
        );
        std::env::set_var(
            throttle_base::product::PRODUCTION_IDENTITY.env_var("CLAUDE_BIN"),
            &fake,
        );
        std::env::set_var("THROTTLE_TEST_CAPTURE_DIR", &capture);
        let config_path = root.join("config.toml");
        std::fs::write(
            &config_path,
            crate::config::config_template(&[("main", "pro")]),
        )
        .unwrap();

        let out = run_once(
            "consult_claude",
            "review-loop",
            None,
            "consult",
            NetworkPolicy::None,
            &[],
            &repo,
            "review this diff",
            Some("def406-model-sentinel"),
            &managed_local_tokens,
            Some(&config_path),
        )
        .await
        .unwrap();

        assert!(out.output.contains("fake claude ok"));
        assert!(
            !out.output.contains("secret"),
            "run_once output must be redacted"
        );
        assert!(out.patch.is_none(), "consult must not capture a patch");
        let args = std::fs::read_to_string(capture.join("claude-args")).unwrap();
        assert!(args.lines().any(|a| a == "--permission-mode"));
        assert!(
            args.lines().any(|a| a == "plan"),
            "consult => read-only plan mode"
        );
        assert!(
            args.lines()
                .zip(args.lines().skip(1))
                .any(|(flag, value)| flag == "--model" && value == "def406-model-sentinel"),
            "the requested bridge model reaches the Claude invocation"
        );

        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("CLAUDE_BIN"));
        std::env::remove_var("THROTTLE_TEST_CAPTURE_DIR");
        let _ = std::fs::remove_dir_all(root);
    }

    /// `run_once` with `consult_codex` in `apply` mode selects the Codex
    /// provider, runs it writable (`acceptEdits`-equivalent), and captures the
    /// worktree edit as the returned patch.
    #[tokio::test]
    async fn run_once_apply_captures_worktree_patch() {
        let _env = ENV_LOCK.lock().await;
        let managed_local_tokens = managed_local_tokens();
        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("BRIDGE_DEPTH"));
        let root =
            std::env::temp_dir().join(format!("throttle-run-once-apply-{}", uuid::Uuid::new_v4()));
        let repo = init_test_repo(&root);
        let capture = root.join("capture");
        std::fs::create_dir_all(&capture).unwrap();
        let fake = root.join("fake-codex");
        make_executable(
            &fake,
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$THROTTLE_TEST_CAPTURE_DIR/codex-args\"\n\
             printf 'generated by isolated worker\\n' > bridge-run.txt\n\
             echo '{\"type\":\"result\",\"result\":\"fake codex ok\"}'\n",
        );
        std::env::set_var(
            throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"),
            &fake,
        );
        std::env::set_var("THROTTLE_TEST_CAPTURE_DIR", &capture);
        let config_path = root.join("config.toml");
        std::fs::write(
            &config_path,
            crate::config::config_template(&[("main", "pro")]),
        )
        .unwrap();

        let out = run_once(
            "consult_codex",
            "review-loop",
            None,
            "apply",
            NetworkPolicy::None,
            &[],
            &repo,
            "apply the fix",
            None,
            &managed_local_tokens,
            Some(&config_path),
        )
        .await
        .unwrap();

        assert!(out.output.contains("fake codex ok"));
        let patch = out.patch.expect("apply must capture a worktree patch");
        assert!(patch.contains("bridge-run.txt"));
        assert!(patch.contains("generated by isolated worker"));
        // The isolated worktree must not leak into the parent checkout.
        assert!(!repo.join("bridge-run.txt").exists());
        let args = std::fs::read_to_string(capture.join("codex-args")).unwrap();
        assert!(
            !args.lines().any(|a| a == "--model"),
            "an omitted bridge model must preserve the Codex default"
        );

        std::env::remove_var(throttle_base::product::PRODUCTION_IDENTITY.env_var("CODEX_BIN"));
        std::env::remove_var("THROTTLE_TEST_CAPTURE_DIR");
        let _ = std::fs::remove_dir_all(root);
    }
}
