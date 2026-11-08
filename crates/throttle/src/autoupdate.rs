//! Per-user release authority for Throttle.
//!
//! Repositories and worktrees do not receive private binary copies. They all
//! inherit the user's absolute Throttle path through the managed Codex/Claude
//! configuration, while this module schedules the checksum-verified npm
//! installer that owns that one path.

use anyhow::{bail, Context as _, Result};
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fs::{self, OpenOptions};
use std::io::Write as _;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
#[cfg(target_os = "linux")]
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const CONFIG_SCHEMA_VERSION: u32 = 1;
const STATUS_SCHEMA_VERSION: u32 = 1;
const PACKAGE: &str = "@vibelord/throttle";
const STABLE_DIST_TAG: &str = "latest";
const SYSTEMD_SERVICE: &str = "throttle-autoupdate.service";
const SYSTEMD_TIMER: &str = "throttle-autoupdate.timer";
#[cfg(target_os = "linux")]
const PORTABLE_INITIAL_DELAY_SECONDS: u64 = 5 * 60;
const SCHEDULER_JITTER_SECONDS: u64 = 30 * 60;
/// The interval every installed scheduler renders: the systemd timer's
/// `OnUnitActiveSec`, the LaunchAgent's `StartInterval`, and the portable
/// supervisor's sleep between scheduled runs. One constant, so the
/// release-currency staleness horizon below cannot drift from the units.
pub const SCHEDULER_INTERVAL_SECONDS: u64 = 6 * 60 * 60;
/// A latest-release observation older than two scheduler intervals says nothing
/// current about the channel: `release-currency` reports it `unknown` (BEY-6301).
pub const RELEASE_OBSERVATION_STALE_AFTER_SECONDS: u64 = 2 * SCHEDULER_INTERVAL_SECONDS;
/// `/status.release` reuses one read of the run-status file and install sidecar
/// for this long, however many pollers or pool apps compose a status body.
pub const RELEASE_CURRENCY_CACHE_TTL: Duration = Duration::from_secs(60);
/// File name of the run status inside the production data directory.
pub const RUN_STATUS_FILE_NAME: &str = "autoupdate-status.toml";

#[cfg(target_os = "linux")]
fn process_id_i32(pid: u32) -> Option<libc::pid_t> {
    if pid == 0 {
        None
    } else {
        libc::pid_t::try_from(pid).ok()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SchedulerBackend {
    Systemd,
    Launchd,
    Portable,
    Unavailable,
}

impl SchedulerBackend {
    pub fn label(self) -> &'static str {
        match self {
            Self::Systemd => "systemd user timer",
            Self::Launchd => "LaunchAgent",
            Self::Portable => "portable supervisor",
            Self::Unavailable => "unavailable",
        }
    }

    fn is_active(self) -> bool {
        self != Self::Unavailable
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoUpdateConfig {
    pub schema_version: u32,
    pub channel: String,
    pub package: String,
    pub npx_path: PathBuf,
    pub executable: PathBuf,
    pub install_dir: PathBuf,
    pub command_path: String,
    pub enabled_at_unix: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AutoUpdateRunStatus {
    pub schema_version: u32,
    pub last_attempt_unix: Option<u64>,
    pub last_success_unix: Option<u64>,
    pub last_exit_code: Option<i32>,
    pub last_error: Option<String>,
    pub last_installed_version: Option<String>,
    /// The version `npm view @vibelord/throttle@latest` named at the most
    /// recent successful observation (enablement or a scheduled run), BEY-6301.
    /// Additive within status schema 1: an older writer omits it and every
    /// reader treats absence as "never observed".
    pub latest_seen_version: Option<String>,
    /// Unix seconds of that observation.
    pub latest_seen_unix: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct EnableOutcome {
    pub config_path: PathBuf,
    pub scheduler_paths: Vec<PathBuf>,
    pub scheduler_activated: bool,
    pub scheduler_backend: SchedulerBackend,
    pub package_version: String,
    pub executable: PathBuf,
}

#[derive(Debug, Clone)]
pub struct AutoUpdateStatus {
    pub enabled: bool,
    pub scheduler_active: bool,
    pub scheduler_backend: SchedulerBackend,
    pub config_path: PathBuf,
    pub scheduler_paths: Vec<PathBuf>,
    pub config: Option<AutoUpdateConfig>,
    pub run: Option<AutoUpdateRunStatus>,
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn config_path() -> PathBuf {
    dirs::config_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join(".config")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(throttle_base::product::PRODUCTION_IDENTITY.app_name)
        .join("autoupdate.toml")
}

pub fn run_status_path() -> PathBuf {
    dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(throttle_base::product::PRODUCTION_IDENTITY.app_name)
        .join(RUN_STATUS_FILE_NAME)
}

#[cfg(target_os = "linux")]
fn portable_scheduler_pid_path() -> PathBuf {
    dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(throttle_base::product::PRODUCTION_IDENTITY.app_name)
        .join("autoupdate-supervisor.pid")
}

#[cfg(target_os = "linux")]
fn portable_scheduler_log_path() -> PathBuf {
    dirs::data_local_dir()
        .or_else(|| dirs::home_dir().map(|home| home.join(".local/share")))
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(throttle_base::product::PRODUCTION_IDENTITY.app_name)
        .join("autoupdate-supervisor.log")
}

#[cfg(target_os = "linux")]
fn scheduler_paths() -> Vec<PathBuf> {
    let root = dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join(".config/systemd/user");
    vec![
        root.join(SYSTEMD_SERVICE),
        root.join(SYSTEMD_TIMER),
        root.join("timers.target.wants").join(SYSTEMD_TIMER),
    ]
}

#[cfg(target_os = "macos")]
fn scheduler_paths() -> Vec<PathBuf> {
    vec![dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("/tmp"))
        .join("Library/LaunchAgents/sh.throttle.autoupdate.plist")]
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn scheduler_paths() -> Vec<PathBuf> {
    Vec::new()
}

fn validate_channel(channel: &str) -> Result<()> {
    if channel != "stable" {
        bail!("unsupported update channel '{channel}'; expected stable");
    }
    Ok(())
}

fn validate_regular_absolute(path: &Path, label: &str) -> Result<()> {
    if !path.is_absolute() {
        bail!("{label} must be an absolute path: {}", path.display());
    }
    let metadata =
        fs::metadata(path).with_context(|| format!("cannot inspect {label} {}", path.display()))?;
    if !metadata.is_file() {
        bail!("{label} is not a regular file: {}", path.display());
    }
    Ok(())
}

fn find_on_path(command: &str) -> Result<PathBuf> {
    let path = std::env::var_os("PATH").context("PATH is not set")?;
    for directory in std::env::split_paths(&path) {
        if directory.as_os_str().is_empty() || !directory.is_absolute() {
            continue;
        }
        let candidate = directory.join(command);
        if fs::metadata(&candidate)
            .map(|metadata| metadata.is_file())
            .unwrap_or(false)
        {
            return Ok(candidate);
        }
    }
    bail!("{command} was not found on PATH")
}

fn resolve_npx() -> Result<PathBuf> {
    if let Some(path) =
        std::env::var_os(throttle_base::product::PRODUCTION_IDENTITY.env_var("NPX_PATH"))
    {
        let path = PathBuf::from(path);
        validate_regular_absolute(&path, "THROTTLE_NPX_PATH")?;
        return Ok(path);
    }
    find_on_path(if cfg!(windows) { "npx.cmd" } else { "npx" })
}

fn resolve_npm(npx: &Path) -> Result<PathBuf> {
    let sibling = npx.with_file_name(if cfg!(windows) { "npm.cmd" } else { "npm" });
    if fs::metadata(&sibling)
        .map(|metadata| metadata.is_file())
        .unwrap_or(false)
    {
        return Ok(sibling);
    }
    find_on_path(if cfg!(windows) { "npm.cmd" } else { "npm" })
}

fn release_version(value: &str) -> Result<(u64, u64, u64)> {
    let core = value
        .trim()
        .trim_start_matches('v')
        .split(['-', '+'])
        .next()
        .unwrap_or_default();
    let mut components = core.split('.');
    let major = components.next().and_then(|part| part.parse().ok());
    let minor = components.next().and_then(|part| part.parse().ok());
    let patch = components.next().and_then(|part| part.parse().ok());
    if components.next().is_some() {
        bail!("invalid release version '{value}'");
    }
    match (major, minor, patch) {
        (Some(major), Some(minor), Some(patch)) => Ok((major, minor, patch)),
        _ => bail!("invalid release version '{value}'"),
    }
}

fn build_command_path(npx: &Path, executable: &Path) -> Result<String> {
    let mut directories = Vec::new();
    for directory in [executable.parent(), npx.parent()].into_iter().flatten() {
        if directory.is_absolute() && !directories.iter().any(|known| known == directory) {
            directories.push(directory.to_path_buf());
        }
    }
    if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            if directory.is_absolute() && !directories.contains(&directory) {
                directories.push(directory);
            }
        }
    }
    std::env::join_paths(directories)
        .context("failed to construct the autoupdate command PATH")?
        .into_string()
        .map_err(|_| anyhow::anyhow!("autoupdate command PATH is not valid UTF-8"))
}

/// One `npm view` of the stable dist-tag. `path_env` pins the child `PATH` for
/// scheduled runs, whose service-manager `PATH` may not reach `node`.
fn npm_view_latest(npm: &Path, path_env: Option<&str>) -> Result<std::process::Output> {
    let mut command = throttle_base::ordinary_child_command(npm);
    command
        .args(["view", "@vibelord/throttle@latest", "version", "--json"])
        .stdin(Stdio::null());
    if let Some(path) = path_env {
        command.env("PATH", path);
    }
    command
        .output()
        .with_context(|| format!("failed to run {}", npm.display()))
}

/// A version token safe to persist and to echo on `/status`: release-shaped
/// characters only, bounded length.
fn plausible_version_token(value: &str) -> bool {
    let release_char = |ch: char| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '+');
    !value.is_empty() && value.len() <= 64 && value.chars().all(release_char)
}

/// Parse the stdout of `npm view <package> version --json` (a JSON string).
fn parse_npm_view_version(stdout: &[u8]) -> Result<String> {
    let version = String::from_utf8_lossy(stdout)
        .trim()
        .trim_matches('"')
        .to_owned();
    if version.is_empty() {
        bail!("npm returned an empty version for private package {PACKAGE}");
    }
    if !plausible_version_token(&version) {
        bail!("npm returned an invalid version for private package {PACKAGE}");
    }
    release_version(&version)?;
    Ok(version)
}

/// Observe the version the stable channel names now, for a scheduled run.
fn observe_latest_version(config: &AutoUpdateConfig) -> Result<String> {
    let npm = resolve_npm(&config.npx_path)?;
    let output = npm_view_latest(&npm, Some(config.command_path.as_str()))?;
    if !output.status.success() {
        bail!(
            "npm view {PACKAGE}@{STABLE_DIST_TAG} exited with {}; refresh this user's npm login",
            output.status
        );
    }
    parse_npm_view_version(&output.stdout)
}

fn verify_package_authority(npx: &Path) -> Result<String> {
    let npm = resolve_npm(npx)?;
    let output = npm_view_latest(&npm, None)?;
    if !output.status.success() {
        bail!(
            "npm cannot read private package {PACKAGE}; refresh this user's npm login before enabling autoupdate"
        );
    }
    let version = parse_npm_view_version(&output.stdout)?;
    let package_release = release_version(&version)?;
    let binary_release = release_version(env!("CARGO_PKG_VERSION"))?;
    if package_release < binary_release {
        bail!(
            "npm {PACKAGE}@latest is {version}, older than this Throttle {}; publish the matching npm release before enabling autoupdate",
            env!("CARGO_PKG_VERSION")
        );
    }
    Ok(version)
}

fn write_atomic(path: &Path, contents: &str, mode: u32) -> Result<()> {
    write_atomic_bytes(path, contents.as_bytes(), mode)
}

fn write_atomic_bytes(path: &Path, contents: &[u8], mode: u32) -> Result<()> {
    let parent = path
        .parent()
        .with_context(|| format!("{} has no parent directory", path.display()))?;
    fs::create_dir_all(parent).with_context(|| format!("failed to create {}", parent.display()))?;
    let temporary = parent.join(format!(
        ".{}.tmp-{}-{}",
        path.file_name()
            .and_then(OsStr::to_str)
            .unwrap_or("throttle"),
        std::process::id(),
        now_unix()
    ));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(mode);
    let mut file = options
        .open(&temporary)
        .with_context(|| format!("failed to create {}", temporary.display()))?;
    let result = (|| -> Result<()> {
        file.write_all(contents)?;
        file.sync_all()?;
        fs::rename(&temporary, path)
            .with_context(|| format!("failed to replace {}", path.display()))?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[derive(Debug)]
enum PathState {
    Missing,
    File {
        contents: Vec<u8>,
        permissions: fs::Permissions,
    },
}

#[derive(Debug)]
struct PathSnapshot {
    path: PathBuf,
    state: PathState,
}

impl PathSnapshot {
    fn capture(path: &Path) -> Result<Self> {
        let state = match fs::symlink_metadata(path) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_file() {
                    bail!("refusing unsafe autoupdate path {}", path.display());
                }
                if metadata.len() > 1024 * 1024 {
                    bail!("refusing oversized autoupdate path {}", path.display());
                }
                PathState::File {
                    contents: fs::read(path)
                        .with_context(|| format!("failed to snapshot {}", path.display()))?,
                    permissions: metadata.permissions(),
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => PathState::Missing,
            Err(error) => {
                return Err(error).with_context(|| format!("failed to inspect {}", path.display()))
            }
        };
        Ok(Self {
            path: path.to_path_buf(),
            state,
        })
    }

    fn restore(&self) -> Result<()> {
        match fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
                bail!(
                    "refusing unsafe autoupdate rollback path {}",
                    self.path.display()
                );
            }
            Ok(_) => fs::remove_file(&self.path)
                .with_context(|| format!("failed to remove {}", self.path.display()))?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("failed to inspect {}", self.path.display()))
            }
        }
        if let PathState::File {
            contents,
            permissions,
        } = &self.state
        {
            let parent = self
                .path
                .parent()
                .with_context(|| format!("{} has no parent directory", self.path.display()))?;
            fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
            write_atomic_bytes(&self.path, contents, 0o600)
                .with_context(|| format!("failed to restore {}", self.path.display()))?;
            fs::set_permissions(&self.path, permissions.clone())
                .with_context(|| format!("failed to restore mode for {}", self.path.display()))?;
        }
        Ok(())
    }
}

fn write_config(config: &AutoUpdateConfig) -> Result<()> {
    let contents = toml::to_string_pretty(config).context("failed to encode autoupdate config")?;
    write_atomic(&config_path(), &contents, 0o600)
}

fn read_config() -> Result<AutoUpdateConfig> {
    let path = config_path();
    let metadata = fs::symlink_metadata(&path)
        .with_context(|| format!("autoupdate is not enabled ({})", path.display()))?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 64 * 1024 {
        bail!("unsafe autoupdate config: {}", path.display());
    }
    let config: AutoUpdateConfig =
        toml::from_str(&fs::read_to_string(&path)?).context("invalid autoupdate config")?;
    if config.schema_version != CONFIG_SCHEMA_VERSION {
        bail!(
            "unsupported autoupdate schema {}; expected {}",
            config.schema_version,
            CONFIG_SCHEMA_VERSION
        );
    }
    validate_channel(&config.channel)?;
    if config.package != PACKAGE {
        bail!("unsupported autoupdate package '{}'", config.package);
    }
    validate_regular_absolute(&config.npx_path, "configured npx")?;
    if !config.executable.is_absolute() || !config.install_dir.is_absolute() {
        bail!("autoupdate executable and install directory must be absolute");
    }
    if config.executable
        != config
            .install_dir
            .join(throttle_base::product::PRODUCTION_IDENTITY.process_name)
    {
        bail!("autoupdate executable is outside its configured install authority");
    }
    if config.command_path.is_empty() || config.command_path.contains(['\n', '\r', '\0']) {
        bail!("autoupdate command PATH is invalid");
    }
    Ok(config)
}

fn read_run_status() -> Option<AutoUpdateRunStatus> {
    read_run_status_at(&run_status_path())
}

/// Read a run-status file under the custody rules every reader shares: no
/// symlink, a regular file of at most 64 KiB, and the exact status schema.
fn read_run_status_at(path: &Path) -> Option<AutoUpdateRunStatus> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 64 * 1024 {
        return None;
    }
    let status: AutoUpdateRunStatus = toml::from_str(&fs::read_to_string(path).ok()?).ok()?;
    (status.schema_version == STATUS_SCHEMA_VERSION).then_some(status)
}

fn write_run_status(status: &AutoUpdateRunStatus) -> Result<()> {
    write_run_status_at(&run_status_path(), status)
}

fn write_run_status_at(path: &Path, status: &AutoUpdateRunStatus) -> Result<()> {
    let contents = toml::to_string_pretty(status).context("failed to encode update status")?;
    write_atomic(path, &contents, 0o600)
}

/// Persist one latest-release observation into the run status at `path`,
/// preserving every other field (BEY-6301). The enable path and the scheduled
/// run both record through here, so the reader sees exactly what they write.
pub(crate) fn record_latest_seen_at(path: &Path, version: &str, observed_unix: u64) -> Result<()> {
    let mut run = read_run_status_at(path).unwrap_or(AutoUpdateRunStatus {
        schema_version: STATUS_SCHEMA_VERSION,
        ..AutoUpdateRunStatus::default()
    });
    run.latest_seen_version = Some(version.to_owned());
    run.latest_seen_unix = Some(observed_unix);
    write_run_status_at(path, &run)
}

fn systemd_quote(path: &Path) -> Result<String> {
    let value = path
        .to_str()
        .with_context(|| format!("systemd path is not UTF-8: {}", path.display()))?;
    if value.contains(['\n', '\r', '\0']) {
        bail!("systemd path contains a control character");
    }
    let escaped = value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%")
        .replace('$', "$$");
    Ok(format!("\"{escaped}\""))
}

#[cfg(target_os = "linux")]
fn render_scheduler(executable: &Path) -> Result<Vec<(PathBuf, String)>> {
    let paths = scheduler_paths();
    let service = format!(
        "[Unit]\nDescription=Update the per-user Throttle authority\nAfter=network-online.target\n\n\
         [Service]\nType=oneshot\nExecStart={} autoupdate run --scheduled\n",
        systemd_quote(executable)?
    );
    let timer = format!(
        "[Unit]\nDescription=Check the stable Throttle channel\n\n\
         [Timer]\nOnBootSec=5m\nOnUnitActiveSec={}h\nRandomizedDelaySec=30m\nAccuracySec=1m\nPersistent=true\n\n\
         [Install]\nWantedBy=timers.target\n",
        SCHEDULER_INTERVAL_SECONDS / 3600
    );
    Ok(vec![(paths[0].clone(), service), (paths[1].clone(), timer)])
}

#[cfg(target_os = "linux")]
fn ensure_scheduler_enablement_at(link: &Path) -> Result<bool> {
    use std::os::unix::fs::symlink;

    let expected = PathBuf::from("../throttle-autoupdate.timer");
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::symlink_metadata(link) {
        Ok(metadata) => {
            if !metadata.file_type().is_symlink() || fs::read_link(link)? != expected {
                bail!(
                    "refusing to replace unmanaged timer enablement path {}",
                    link.display()
                );
            }
            Ok(false)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            symlink(&expected, link)
                .with_context(|| format!("failed to enable {}", link.display()))?;
            Ok(true)
        }
        Err(error) => Err(error).with_context(|| format!("cannot inspect {}", link.display())),
    }
}

#[cfg(target_os = "linux")]
fn ensure_scheduler_enablement() -> Result<bool> {
    ensure_scheduler_enablement_at(&scheduler_paths()[2])
}

#[cfg(not(target_os = "linux"))]
fn ensure_scheduler_enablement() -> Result<bool> {
    Ok(false)
}

#[cfg(target_os = "linux")]
fn remove_created_enablement() -> Result<()> {
    let link = &scheduler_paths()[2];
    let expected = PathBuf::from("../throttle-autoupdate.timer");
    let metadata = fs::symlink_metadata(link)
        .with_context(|| format!("failed to inspect {}", link.display()))?;
    if !metadata.file_type().is_symlink() || fs::read_link(link)? != expected {
        bail!(
            "refusing to remove changed timer enablement path {}",
            link.display()
        );
    }
    fs::remove_file(link).with_context(|| format!("failed to remove {}", link.display()))
}

#[cfg(not(target_os = "linux"))]
fn remove_created_enablement() -> Result<()> {
    Ok(())
}

fn rollback_enable(snapshots: &[PathSnapshot], enablement_created: bool) -> Result<()> {
    let mut failures = Vec::new();
    if enablement_created {
        if let Err(error) = remove_created_enablement() {
            failures.push(error.to_string());
        }
    }
    for snapshot in snapshots.iter().rev() {
        if let Err(error) = snapshot.restore() {
            failures.push(error.to_string());
        }
    }
    if failures.is_empty() {
        Ok(())
    } else {
        bail!("{}", failures.join("; "))
    }
}

#[cfg(target_os = "macos")]
fn xml_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

#[cfg(target_os = "macos")]
fn render_scheduler(executable: &Path) -> Result<Vec<(PathBuf, String)>> {
    let path = scheduler_paths().remove(0);
    let executable = executable
        .to_str()
        .with_context(|| format!("launchd path is not UTF-8: {}", executable.display()))?;
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("/tmp"));
    let interval = SCHEDULER_INTERVAL_SECONDS;
    let log = xml_escape(
        &home
            .join("Library/Logs/throttle-autoupdate.log")
            .display()
            .to_string(),
    );
    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>sh.throttle.autoupdate</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string><string>autoupdate</string><string>run</string><string>--scheduled</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>{interval}</integer>
  <key>StandardOutPath</key><string>{log}</string>
  <key>StandardErrorPath</key><string>{log}</string>
</dict>
</plist>
"#,
        xml_escape(executable)
    );
    Ok(vec![(path, plist)])
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn render_scheduler(_executable: &Path) -> Result<Vec<(PathBuf, String)>> {
    bail!("autoupdate scheduling is supported only on Linux and macOS")
}

#[cfg(target_os = "linux")]
fn systemd_scheduler_active() -> bool {
    throttle_base::ordinary_child_command("systemctl")
        .args(["--user", "is-active", "--quiet", SYSTEMD_TIMER])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn activate_systemd_scheduler() -> bool {
    let _ = throttle_base::ordinary_child_command("systemctl")
        .args(["--user", "daemon-reload"])
        .output();
    throttle_base::ordinary_child_command("systemctl")
        .args(["--user", "enable", "--now", SYSTEMD_TIMER])
        .output()
        .map(|output| output.status.success())
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn portable_scheduler_command(cmdline: &[u8]) -> bool {
    let arguments: Vec<&[u8]> = cmdline
        .split(|byte| *byte == 0)
        .filter(|argument| !argument.is_empty())
        .collect();
    let throttle = arguments
        .first()
        .and_then(|argument| argument.rsplit(|byte| *byte == b'/').next())
        == Some(b"throttle".as_slice());
    throttle
        && arguments
            .windows(2)
            .any(|pair| pair[0] == b"autoupdate" && pair[1] == b"supervise")
}

#[cfg(target_os = "linux")]
fn read_portable_scheduler_pid() -> Option<u32> {
    let path = portable_scheduler_pid_path();
    let metadata = fs::symlink_metadata(&path).ok()?;
    if metadata.file_type().is_symlink() || !metadata.is_file() || metadata.len() > 32 {
        return None;
    }
    fs::read_to_string(path).ok()?.trim().parse().ok()
}

#[cfg(target_os = "linux")]
fn portable_scheduler_process(pid: u32) -> bool {
    if pid <= 1 {
        return false;
    }
    let Some(pid) = process_id_i32(pid) else {
        return false;
    };
    if unsafe { libc::kill(pid, 0) } != 0 {
        return false;
    }
    fs::read(format!("/proc/{pid}/cmdline"))
        .map(|cmdline| portable_scheduler_command(&cmdline))
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn portable_scheduler_active() -> bool {
    read_portable_scheduler_pid()
        .map(portable_scheduler_process)
        .unwrap_or(false)
}

#[cfg(target_os = "linux")]
fn remove_portable_scheduler_pid() -> Result<()> {
    let path = portable_scheduler_pid_path();
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!(
                "refusing unsafe portable scheduler pid path {}",
                path.display()
            )
        }
        Ok(_) => {
            fs::remove_file(&path).with_context(|| format!("failed to remove {}", path.display()))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error).with_context(|| format!("failed to inspect {}", path.display())),
    }
}

#[cfg(target_os = "linux")]
struct PortableStartLock(PathBuf);

#[cfg(target_os = "linux")]
impl Drop for PortableStartLock {
    fn drop(&mut self) {
        let _ = fs::remove_dir(&self.0);
    }
}

#[cfg(target_os = "linux")]
fn acquire_portable_start_lock() -> Result<PortableStartLock> {
    let path = portable_scheduler_pid_path().with_extension("start.lock");
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    for attempt in 0..2 {
        match fs::create_dir(&path) {
            Ok(()) => return Ok(PortableStartLock(path)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                let metadata = fs::symlink_metadata(&path)
                    .with_context(|| format!("failed to inspect {}", path.display()))?;
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    bail!("refusing unsafe portable scheduler lock {}", path.display());
                }
                let stale = metadata
                    .modified()
                    .ok()
                    .and_then(|modified| modified.elapsed().ok())
                    .map(|age| age > Duration::from_secs(30))
                    .unwrap_or(false);
                if attempt == 0 && stale {
                    fs::remove_dir(&path)
                        .with_context(|| format!("failed to remove stale {}", path.display()))?;
                    continue;
                }
                bail!("portable scheduler activation is already in progress");
            }
            Err(error) => {
                return Err(error).with_context(|| format!("failed to create {}", path.display()))
            }
        }
    }
    bail!("failed to acquire portable scheduler activation lock")
}

#[cfg(target_os = "linux")]
fn open_portable_scheduler_log() -> Result<(fs::File, fs::File)> {
    let path = portable_scheduler_log_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("refusing unsafe portable scheduler log {}", path.display())
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to inspect {}", path.display()))
        }
    }
    let mut options = OpenOptions::new();
    options.create(true).append(true).mode(0o600);
    let stdout = options
        .open(&path)
        .with_context(|| format!("failed to open {}", path.display()))?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600))
        .with_context(|| format!("failed to secure {}", path.display()))?;
    let stderr = stdout
        .try_clone()
        .context("failed to clone portable scheduler log handle")?;
    Ok((stdout, stderr))
}

#[cfg(target_os = "linux")]
fn start_portable_scheduler(executable: &Path) -> Result<()> {
    if portable_scheduler_active() {
        return Ok(());
    }
    let _lock = acquire_portable_start_lock()?;
    if portable_scheduler_active() {
        return Ok(());
    }
    remove_portable_scheduler_pid()?;
    let (stdout, stderr) = open_portable_scheduler_log()?;
    let mut command = throttle_base::ordinary_child_command(executable);
    command
        .args(["autoupdate", "supervise"])
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr));
    command.create_new_session();
    let mut child = command
        .spawn()
        .context("failed to start the portable autoupdate supervisor")?;
    let pid = child.id();
    if let Err(error) = write_atomic(&portable_scheduler_pid_path(), &format!("{pid}\n"), 0o600) {
        let _ = child.kill();
        return Err(error);
    }
    for attempt in 0..40 {
        if child.try_wait()?.is_some() {
            remove_portable_scheduler_pid()?;
            bail!("portable autoupdate supervisor exited during startup");
        }
        if attempt >= 4 && portable_scheduler_process(pid) {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    let _ = child.kill();
    remove_portable_scheduler_pid()?;
    bail!("portable autoupdate supervisor did not become ready")
}

#[cfg(target_os = "linux")]
fn stop_portable_scheduler() -> Result<()> {
    if let Some(pid) = read_portable_scheduler_pid().filter(|pid| portable_scheduler_process(*pid))
    {
        let Some(signal_pid) = process_id_i32(pid) else {
            return remove_portable_scheduler_pid();
        };
        unsafe { libc::kill(signal_pid, libc::SIGTERM) };
        for _ in 0..40 {
            if !portable_scheduler_process(pid) {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        if portable_scheduler_process(pid) {
            unsafe { libc::kill(signal_pid, libc::SIGKILL) };
        }
    }
    remove_portable_scheduler_pid()
}

#[cfg(target_os = "linux")]
fn activate_scheduler(executable: &Path) -> SchedulerBackend {
    if systemd_scheduler_active() || activate_systemd_scheduler() {
        let _ = stop_portable_scheduler();
        return SchedulerBackend::Systemd;
    }
    match start_portable_scheduler(executable) {
        Ok(()) => SchedulerBackend::Portable,
        Err(error) => {
            eprintln!("Warning: could not start portable autoupdate supervisor: {error:#}");
            SchedulerBackend::Unavailable
        }
    }
}

#[cfg(target_os = "macos")]
fn launchctl_with_timeout(args: Vec<String>) -> bool {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let ok = throttle_base::ordinary_child_command("launchctl")
            .args(args)
            .output()
            .map(|output| output.status.success())
            .unwrap_or(false);
        let _ = tx.send(ok);
    });
    rx.recv_timeout(std::time::Duration::from_secs(4))
        .unwrap_or(false)
}

#[cfg(target_os = "macos")]
fn activate_scheduler(_executable: &Path) -> SchedulerBackend {
    let Some(path) = scheduler_paths().into_iter().next() else {
        return SchedulerBackend::Unavailable;
    };
    let path = path.display().to_string();
    let _ = launchctl_with_timeout(vec!["unload".into(), path.clone()]);
    if launchctl_with_timeout(vec!["load".into(), "-w".into(), path]) {
        SchedulerBackend::Launchd
    } else {
        SchedulerBackend::Unavailable
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn activate_scheduler(_executable: &Path) -> SchedulerBackend {
    SchedulerBackend::Unavailable
}

pub fn enable(channel: &str) -> Result<EnableOutcome> {
    validate_channel(channel)?;
    let npx = resolve_npx()?;
    let package_version = verify_package_authority(&npx)?;
    // BEY-6301: the enablement `npm view` is the first latest-release
    // observation. Recording it is best-effort and never fails enablement.
    if let Err(error) = record_latest_seen_at(&run_status_path(), &package_version, now_unix()) {
        eprintln!("warning: release observation not recorded: {error:#}");
    }
    let executable =
        std::env::current_exe().context("cannot locate current Throttle executable")?;
    validate_regular_absolute(&executable, "Throttle executable")?;
    let install_dir = executable
        .parent()
        .context("Throttle executable has no install directory")?
        .to_path_buf();
    if install_dir.parent().is_none() {
        bail!("refusing a filesystem-root Throttle install directory");
    }
    if executable.file_name() != Some(OsStr::new("throttle")) {
        bail!("autoupdate must be enabled from the installed throttle executable");
    }
    let command_path = build_command_path(&npx, &executable)?;
    let config = AutoUpdateConfig {
        schema_version: CONFIG_SCHEMA_VERSION,
        channel: channel.to_owned(),
        package: PACKAGE.to_owned(),
        npx_path: npx,
        executable: executable.clone(),
        install_dir,
        command_path,
        enabled_at_unix: now_unix(),
    };
    let rendered = render_scheduler(&executable)?;
    let mut snapshots = Vec::with_capacity(rendered.len() + 1);
    snapshots.push(PathSnapshot::capture(&config_path())?);
    for (path, _) in &rendered {
        snapshots.push(PathSnapshot::capture(path)?);
    }

    let mut enablement_created = false;
    let install_result = (|| -> Result<()> {
        write_config(&config)?;
        for (path, contents) in &rendered {
            write_atomic(path, contents, 0o644)?;
        }
        enablement_created = ensure_scheduler_enablement()?;
        Ok(())
    })();
    if let Err(error) = install_result {
        return match rollback_enable(&snapshots, enablement_created) {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(error.context(format!(
                "autoupdate enablement also failed to roll back: {rollback_error:#}"
            ))),
        };
    }
    let scheduler_backend = activate_scheduler(&executable);
    Ok(EnableOutcome {
        config_path: config_path(),
        scheduler_paths: scheduler_paths(),
        scheduler_activated: scheduler_backend.is_active(),
        scheduler_backend,
        package_version,
        executable,
    })
}

#[cfg(target_os = "linux")]
fn deactivate_scheduler() -> Result<()> {
    let _ = throttle_base::ordinary_child_command("systemctl")
        .args(["--user", "disable", "--now", SYSTEMD_TIMER])
        .output();
    stop_portable_scheduler()
}

#[cfg(target_os = "macos")]
fn deactivate_scheduler() -> Result<()> {
    if let Some(path) = scheduler_paths().into_iter().next() {
        let _ = launchctl_with_timeout(vec!["unload".into(), path.display().to_string()]);
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn deactivate_scheduler() -> Result<()> {
    Ok(())
}

pub fn disable() -> Result<Vec<PathBuf>> {
    deactivate_scheduler()?;
    #[cfg(target_os = "linux")]
    let paths = {
        let mut paths = scheduler_paths();
        paths.push(portable_scheduler_pid_path());
        paths
    };
    #[cfg(not(target_os = "linux"))]
    let paths = scheduler_paths();
    for path in paths.iter().rev() {
        match fs::remove_file(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| format!("failed to remove {}", path.display()))
            }
        }
    }
    let config = config_path();
    match fs::remove_file(&config) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("failed to remove {}", config.display()))
        }
    }
    #[cfg(target_os = "linux")]
    {
        let _ = throttle_base::ordinary_child_command("systemctl")
            .args(["--user", "daemon-reload"])
            .output();
    }
    Ok(paths)
}

#[cfg(target_os = "linux")]
fn scheduler_backend() -> SchedulerBackend {
    if systemd_scheduler_active() {
        SchedulerBackend::Systemd
    } else if portable_scheduler_active() {
        SchedulerBackend::Portable
    } else {
        SchedulerBackend::Unavailable
    }
}

#[cfg(target_os = "macos")]
fn scheduler_backend() -> SchedulerBackend {
    if launchctl_with_timeout(vec!["list".into(), "sh.throttle.autoupdate".into()]) {
        SchedulerBackend::Launchd
    } else {
        SchedulerBackend::Unavailable
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn scheduler_backend() -> SchedulerBackend {
    SchedulerBackend::Unavailable
}

/// Re-establish the configured scheduler when a supervisorless Linux host
/// restarts the Throttle daemon from its shell/login hook.
pub fn ensure_scheduler_active() -> Result<Option<SchedulerBackend>> {
    if !config_path().exists() {
        return Ok(None);
    }
    let config = read_config()?;
    let active = scheduler_backend();
    if active.is_active() {
        #[cfg(target_os = "linux")]
        if active == SchedulerBackend::Systemd {
            stop_portable_scheduler()?;
        }
        return Ok(Some(active));
    }
    let activated = activate_scheduler(&config.executable);
    if !activated.is_active() {
        bail!("no supported autoupdate scheduler could be activated");
    }
    Ok(Some(activated))
}

pub fn status() -> AutoUpdateStatus {
    let path = config_path();
    let config = read_config().ok();
    let paths = scheduler_paths();
    let enabled = config.is_some() && paths.iter().all(|path| path.is_file());
    let scheduler_backend = scheduler_backend();
    AutoUpdateStatus {
        enabled,
        scheduler_active: scheduler_backend.is_active(),
        scheduler_backend,
        config_path: path,
        scheduler_paths: paths,
        config,
        run: read_run_status(),
    }
}

/// Where the running build stands against the newest stable release the
/// autoupdater last observed (BEY-6301, fleet rule THR-01). Detection only: no
/// state changes readiness, schedules work, or calls npm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseCurrencyState {
    /// The running release equals (or is newer than) the last observation.
    Current,
    /// The running release is older than the last observation.
    Behind,
    /// No observation, an unparseable one, or one further than
    /// [`RELEASE_OBSERVATION_STALE_AFTER_SECONDS`] from now.
    Unknown,
    /// The binary has no installed-release sidecar (`"source build"`), so there
    /// is no published release to compare it with.
    SourceBuild,
}

impl ReleaseCurrencyState {
    /// The stable machine spelling used by `doctor` and `/status.release.state`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "ok",
            Self::Behind => "behind",
            Self::Unknown => "unknown",
            Self::SourceBuild => "source_build",
        }
    }
}

/// One release-currency verdict with the facts it was derived from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseCurrency {
    /// The running build's `CARGO_PKG_VERSION`.
    pub installed: String,
    /// The last observed stable version, when one was recorded.
    pub latest_seen: Option<String>,
    /// Unix seconds of that observation.
    pub observed_at_unix: Option<u64>,
    /// Seconds between the observation and the evaluation (0 when the
    /// observation is dated in the future).
    pub observation_age_secs: Option<u64>,
    /// An observation exists but lies outside the freshness window.
    pub observation_stale: bool,
    pub state: ReleaseCurrencyState,
}

impl ReleaseCurrency {
    /// The additive `/status.release` object.
    pub fn status_json(&self) -> serde_json::Value {
        serde_json::json!({
            "installed": self.installed,
            "latest_seen": self.latest_seen,
            "observed_at": self.observed_at_unix,
            "state": self.state.as_str(),
        })
    }

    /// The human detail of the `release-currency` doctor row.
    pub fn detail(&self) -> String {
        let interval_hours = SCHEDULER_INTERVAL_SECONDS / 3600;
        let horizon_hours = RELEASE_OBSERVATION_STALE_AFTER_SECONDS / 3600;
        let seen = match (&self.latest_seen, self.observation_age_secs) {
            (Some(latest), Some(age)) => format!("latest seen {latest}, {} ago", human_age(age)),
            _ => "no stable release observed yet".to_owned(),
        };
        match self.state {
            ReleaseCurrencyState::Current => {
                format!("installed {} is current; {seen}", self.installed)
            }
            ReleaseCurrencyState::Behind => format!(
                "installed {} is behind; {seen}; run `throttle self update`",
                self.installed
            ),
            ReleaseCurrencyState::SourceBuild => format!(
                "source build {} has no installed release to compare; {seen}",
                self.installed
            ),
            ReleaseCurrencyState::Unknown if self.latest_seen.is_none() => format!(
                "installed {}; {seen} (`throttle self autoupdate enable` observes the stable \
                 channel every {interval_hours}h)",
                self.installed
            ),
            ReleaseCurrencyState::Unknown if self.observation_stale => format!(
                "installed {}; {seen}, outside the {horizon_hours}h freshness window (2 x the \
                 {interval_hours}h autoupdate interval)",
                self.installed
            ),
            ReleaseCurrencyState::Unknown => format!(
                "installed {}; {seen}, which is not a comparable release",
                self.installed
            ),
        }
    }
}

fn human_age(seconds: u64) -> String {
    if seconds >= 3600 {
        format!("{}h{}m", seconds / 3600, (seconds % 3600) / 60)
    } else {
        format!("{}m", seconds / 60)
    }
}

/// Classify the running build against the last observation. Pure: the caller
/// supplies every input, so `doctor`, `/status`, and the tests share one rule.
/// Versions compare as `major.minor.patch`, ignoring pre-release and build
/// metadata, exactly as enablement's backwards-publish refusal does.
pub fn classify_release_currency(
    installed: &str,
    install_identity: &serde_json::Value,
    run: Option<&AutoUpdateRunStatus>,
    now_unix: u64,
) -> ReleaseCurrency {
    let latest_seen = run
        .and_then(|run| run.latest_seen_version.clone())
        .filter(|latest| plausible_version_token(latest.as_str()));
    // An observation time without a usable version is not an observation.
    let observed_at_unix = run.and_then(|run| run.latest_seen_unix);
    let observed_at_unix = observed_at_unix.filter(|_| latest_seen.is_some());
    let observation_age_secs = observed_at_unix.map(|at| now_unix.saturating_sub(at));
    let horizon = RELEASE_OBSERVATION_STALE_AFTER_SECONDS;
    // `abs_diff`: an observation dated far in the future is as unusable as a stale one.
    let fresh = matches!(observed_at_unix, Some(at) if now_unix.abs_diff(at) <= horizon);
    let state = if install_identity.as_str() == Some("source build") {
        ReleaseCurrencyState::SourceBuild
    } else if !fresh {
        ReleaseCurrencyState::Unknown
    } else {
        let latest = latest_seen.as_deref().map(release_version);
        match (release_version(installed), latest) {
            (Ok(have), Some(Ok(seen))) if have < seen => ReleaseCurrencyState::Behind,
            (Ok(_), Some(Ok(_))) => ReleaseCurrencyState::Current,
            _ => ReleaseCurrencyState::Unknown,
        }
    };
    ReleaseCurrency {
        installed: installed.to_owned(),
        latest_seen,
        observed_at_unix,
        observation_age_secs,
        observation_stale: observed_at_unix.is_some() && !fresh,
        state,
    }
}

/// Release currency from the run-status file at `status_path`. `None` means
/// the product owns no autoupdater (the RC candidate, embedded test apps):
/// nothing is read and nothing was observed.
pub fn release_currency_at(
    status_path: Option<&Path>,
    installed: &str,
    install_identity: &serde_json::Value,
    now_unix: u64,
) -> ReleaseCurrency {
    let run = status_path.and_then(read_run_status_at);
    classify_release_currency(installed, install_identity, run.as_ref(), now_unix)
}

/// This process's release currency as `doctor` reads it: offline and O(1) —
/// one bounded read of the run-status file plus the install sidecar, never npm.
pub fn release_currency() -> ReleaseCurrency {
    release_currency_at(
        Some(&run_status_path()),
        env!("CARGO_PKG_VERSION"),
        &crate::provenance::install_identity(),
        now_unix(),
    )
}

/// The daemon-wide `/status.release` source: reads the run-status file and the
/// install sidecar at most once per [`RELEASE_CURRENCY_CACHE_TTL`], however
/// many pollers or pool apps compose a status body. Never calls npm.
pub struct ReleaseCurrencyCache {
    status_path: Option<PathBuf>,
    cell: parking_lot::Mutex<Option<(Instant, ReleaseCurrency)>>,
}

impl ReleaseCurrencyCache {
    pub fn new(status_path: Option<PathBuf>) -> Self {
        Self {
            status_path,
            cell: parking_lot::Mutex::new(None),
        }
    }

    pub fn current(&self) -> ReleaseCurrency {
        self.current_at(Instant::now())
    }

    fn current_at(&self, now: Instant) -> ReleaseCurrency {
        let mut cell = self.cell.lock();
        if let Some((read_at, currency)) = cell.as_ref() {
            if now.saturating_duration_since(*read_at) < RELEASE_CURRENCY_CACHE_TTL {
                return currency.clone();
            }
        }
        let currency = release_currency_at(
            self.status_path.as_deref(),
            env!("CARGO_PKG_VERSION"),
            &crate::provenance::install_identity(),
            now_unix(),
        );
        *cell = Some((now, currency.clone()));
        currency
    }
}

#[cfg(target_os = "linux")]
struct PortablePidGuard(u32);

#[cfg(target_os = "linux")]
impl Drop for PortablePidGuard {
    fn drop(&mut self) {
        if read_portable_scheduler_pid() == Some(self.0) {
            let _ = remove_portable_scheduler_pid();
        }
    }
}

#[cfg(target_os = "linux")]
fn portable_supervisor_owns_pid(pid: u32) -> bool {
    read_portable_scheduler_pid() == Some(pid) && portable_scheduler_process(pid)
}

#[cfg(target_os = "linux")]
fn sleep_while_portable_owner(pid: u32, seconds: u64) -> bool {
    let started = std::time::Instant::now();
    let duration = Duration::from_secs(seconds);
    loop {
        if !portable_supervisor_owns_pid(pid) || !config_path().is_file() {
            return false;
        }
        let remaining = duration.saturating_sub(started.elapsed());
        if remaining.is_zero() {
            return true;
        }
        std::thread::sleep(remaining.min(Duration::from_secs(60)));
    }
}

/// Internal detached scheduler used only when a Linux user service manager is
/// unavailable (for example, a supervisorless Coder workspace container).
#[cfg(target_os = "linux")]
pub fn supervise() -> Result<()> {
    let pid = std::process::id();
    for _ in 0..100 {
        if read_portable_scheduler_pid() == Some(pid) {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    if !portable_supervisor_owns_pid(pid) {
        bail!("portable autoupdate supervisor does not own its pid file");
    }
    let _pid_guard = PortablePidGuard(pid);
    let config = read_config()?;
    let initial_delay = PORTABLE_INITIAL_DELAY_SECONDS + scheduled_jitter_seconds(&config);
    if !sleep_while_portable_owner(pid, initial_delay) {
        return Ok(());
    }
    loop {
        let config = match read_config() {
            Ok(config) => config,
            Err(error) => {
                eprintln!("Throttle autoupdate supervisor stopped: {error:#}");
                return Ok(());
            }
        };
        match throttle_base::ordinary_child_command(&config.executable)
            .args(["autoupdate", "run", "--scheduled"])
            .env("PATH", &config.command_path)
            .stdin(Stdio::null())
            .status()
        {
            Ok(exit) if exit.success() => {}
            Ok(exit) => eprintln!("Throttle scheduled update exited with status {exit}"),
            Err(error) => eprintln!("Throttle scheduled update could not start: {error}"),
        }
        let delay = SCHEDULER_INTERVAL_SECONDS + scheduled_jitter_seconds(&config);
        if !sleep_while_portable_owner(pid, delay) {
            return Ok(());
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn supervise() -> Result<()> {
    bail!("portable autoupdate supervision is supported only on Linux")
}

fn update_args(config: &AutoUpdateConfig) -> Vec<String> {
    let package = format!("{}@{}", config.package, STABLE_DIST_TAG);
    vec![
        "--yes".to_owned(),
        package,
        "--yes".to_owned(),
        "--update-only".to_owned(),
        "--install-dir".to_owned(),
        config.install_dir.display().to_string(),
        "--service".to_owned(),
    ]
}

fn observed_installed_version(executable: &Path) -> Option<String> {
    let output = throttle_base::ordinary_child_command(executable)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    parse_version_banner(&text)
}

/// Extract the semver from a `throttle --version` banner. The banner now spans
/// two lines (version line + build-identity line); the version is the leftmost
/// `X.Y.Z` match, and the identity line carries no such token, so the extracted
/// version is unchanged by the added line.
fn parse_version_banner(text: &str) -> Option<String> {
    let pattern = regex::Regex::new(r"v?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)").ok()?;
    pattern
        .captures(text)
        .and_then(|captures| captures.get(1))
        .map(|version| version.as_str().to_owned())
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn scheduled_jitter_seconds(config: &AutoUpdateConfig) -> u64 {
    let mut hash = 1469598103934665603u64;
    for byte in config.executable.as_os_str().as_encoded_bytes() {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(1099511628211);
    }
    hash % (SCHEDULER_JITTER_SECONDS + 1)
}

pub fn run_once(scheduled: bool) -> Result<()> {
    let config = read_config()?;
    #[cfg(target_os = "macos")]
    if scheduled {
        std::thread::sleep(std::time::Duration::from_secs(scheduled_jitter_seconds(
            &config,
        )));
    }
    #[cfg(not(target_os = "macos"))]
    let _ = scheduled;

    let mut run = read_run_status().unwrap_or(AutoUpdateRunStatus {
        schema_version: STATUS_SCHEMA_VERSION,
        ..AutoUpdateRunStatus::default()
    });
    run.schema_version = STATUS_SCHEMA_VERSION;
    run.last_attempt_unix = Some(now_unix());
    run.last_exit_code = None;
    run.last_error = None;
    write_run_status(&run)?;

    // BEY-6301: observe what the stable channel names BEFORE installing it, so
    // a failed install still leaves `installed < latest_seen` visible to
    // `doctor` and `/status`. An observation failure never blocks the update;
    // the previous observation simply ages toward `unknown`.
    match observe_latest_version(&config) {
        Ok(version) => {
            run.latest_seen_version = Some(version);
            run.latest_seen_unix = Some(now_unix());
            // Best-effort here too; the post-install write persists it again.
            if let Err(error) = write_run_status(&run) {
                eprintln!("Throttle could not record the stable release: {error:#}");
            }
        }
        Err(error) => eprintln!("Throttle could not observe the stable release: {error:#}"),
    }

    let status = throttle_base::ordinary_child_command(&config.npx_path)
        .args(update_args(&config))
        .env("PATH", &config.command_path)
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();
    match status {
        Ok(exit) if exit.success() => {
            run.last_success_unix = Some(now_unix());
            run.last_exit_code = exit.code();
            run.last_installed_version = observed_installed_version(&config.executable);
            write_run_status(&run)?;
            Ok(())
        }
        Ok(exit) => {
            run.last_exit_code = exit.code();
            run.last_error = Some(format!("npm updater exited with status {exit}"));
            write_run_status(&run)?;
            bail!("Throttle autoupdate failed with status {exit}")
        }
        Err(error) => {
            run.last_error = Some(format!("failed to launch npm updater: {error}"));
            write_run_status(&run)?;
            Err(error).context("failed to launch Throttle npm updater")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn portable_scheduler_refuses_pid_outside_signed_kernel_authority() {
        assert_eq!(process_id_i32(0), None);
        assert_eq!(process_id_i32(i32::MAX as u32), Some(i32::MAX));
        assert_eq!(process_id_i32(i32::MAX as u32 + 1), None);

        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("let Some(pid) = process_id_i32(pid) else {")
                && production.contains("libc::kill(pid, 0)")
                && production.contains("let Some(signal_pid) = process_id_i32(pid) else {")
                && production.contains("libc::kill(signal_pid, libc::SIGTERM)")
                && production.contains("libc::kill(signal_pid, libc::SIGKILL)")
                && !production.contains("pid as i32")
        }

        let source = include_str!("autoupdate.rs");
        assert!(contract(source));
        for (needle, sabotage) in [
            (
                "let Some(pid) = process_id_i32(pid) else {\n        return false;\n    };",
                "let pid = pid as i32;",
            ),
            (
                "libc::kill(signal_pid, libc::SIGTERM)",
                "libc::kill(pid as i32, libc::SIGTERM)",
            ),
            (
                "libc::kill(signal_pid, libc::SIGKILL)",
                "libc::kill(pid as i32, libc::SIGKILL)",
            ),
        ] {
            let sabotaged = source.replacen(needle, sabotage, 1);
            assert_ne!(
                sabotaged, source,
                "scheduler pid sabotage missing: {needle}"
            );
            assert!(
                !contract(&sabotaged),
                "bypassing a real scheduler signal conversion must turn the detector red: {needle}"
            );
        }
    }

    #[test]
    fn observed_version_parser_survives_multiline_identity_banner() {
        // The --version banner is two lines now: version line + build-identity
        // line. The installer's version extraction must still return the semver.
        let banner = format!(
            "  ◆  throttle  v{}\n  commit ad3989c12345 · control-schema v1 · state-schema v1\n",
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(
            parse_version_banner(&banner).as_deref(),
            Some(env!("CARGO_PKG_VERSION"))
        );
        // Identity-only text carries no X.Y.Z token, so it must not yield a version.
        assert_eq!(
            parse_version_banner("commit ad3989c12345 · control-schema v1 · state-schema v1"),
            None
        );
    }

    #[test]
    fn update_command_is_scoped_to_the_single_install_directory() {
        let config = AutoUpdateConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            channel: "stable".into(),
            package: PACKAGE.into(),
            npx_path: "/usr/bin/npx".into(),
            executable: "/home/user/.local/bin/throttle".into(),
            install_dir: "/home/user/.local/bin".into(),
            command_path: "/home/user/.local/bin:/usr/bin:/bin".into(),
            enabled_at_unix: 1,
        };
        assert_eq!(
            update_args(&config),
            vec![
                "--yes",
                "@vibelord/throttle@latest",
                "--yes",
                "--update-only",
                "--install-dir",
                "/home/user/.local/bin",
                "--service",
            ]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_scheduler_has_persistence_jitter_and_an_absolute_authority() {
        let units = render_scheduler(Path::new("/home/user/bin with space/throttle")).unwrap();
        assert_eq!(units.len(), 2);
        assert!(units[0].1.contains(
            "ExecStart=\"/home/user/bin with space/throttle\" autoupdate run --scheduled"
        ));
        assert!(units[1].1.contains("OnUnitActiveSec=6h"));
        assert!(units[1].1.contains("RandomizedDelaySec=30m"));
        assert!(units[1].1.contains("Persistent=true"));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn portable_scheduler_identity_is_exact() {
        assert!(portable_scheduler_command(
            b"/home/user/.local/bin/throttle\0autoupdate\0supervise\0"
        ));
        assert!(!portable_scheduler_command(
            b"/home/user/.local/bin/throttle\0start\0--daemon\0"
        ));
        assert!(!portable_scheduler_command(
            b"/tmp/not-throttle\0autoupdate\0supervise\0"
        ));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn portable_scheduler_jitter_is_stable_and_bounded() {
        let config = AutoUpdateConfig {
            schema_version: CONFIG_SCHEMA_VERSION,
            channel: "stable".into(),
            package: PACKAGE.into(),
            npx_path: "/usr/bin/npx".into(),
            executable: "/home/user/.local/bin/throttle".into(),
            install_dir: "/home/user/.local/bin".into(),
            command_path: "/home/user/.local/bin:/usr/bin:/bin".into(),
            enabled_at_unix: 1,
        };
        let jitter = scheduled_jitter_seconds(&config);
        assert_eq!(jitter, scheduled_jitter_seconds(&config));
        assert!(jitter <= SCHEDULER_JITTER_SECONDS);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_enablement_link_is_idempotent_and_relative() {
        let root = std::env::temp_dir().join(format!(
            "throttle-autoupdate-link-test-{}",
            uuid::Uuid::new_v4()
        ));
        let link = root
            .join("timers.target.wants")
            .join("throttle-autoupdate.timer");
        assert!(ensure_scheduler_enablement_at(&link).unwrap());
        assert!(!ensure_scheduler_enablement_at(&link).unwrap());
        assert_eq!(
            fs::read_link(&link).unwrap(),
            PathBuf::from("../throttle-autoupdate.timer")
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn enablement_snapshots_restore_files_and_remove_new_paths() {
        let root = std::env::temp_dir().join(format!(
            "throttle-autoupdate-rollback-test-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&root).unwrap();
        let existing = root.join("existing");
        let created = root.join("created");
        fs::write(&existing, b"before").unwrap();
        let snapshots = vec![
            PathSnapshot::capture(&existing).unwrap(),
            PathSnapshot::capture(&created).unwrap(),
        ];
        fs::write(&existing, b"after").unwrap();
        fs::write(&created, b"new").unwrap();

        rollback_enable(&snapshots, false).unwrap();

        assert_eq!(fs::read(&existing).unwrap(), b"before");
        assert!(!created.exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn only_the_stable_channel_is_accepted() {
        assert!(validate_channel("stable").is_ok());
        assert!(validate_channel("nightly").is_err());
    }

    #[test]
    fn release_versions_compare_without_prerelease_or_build_metadata() {
        assert_eq!(release_version("v0.6.5").unwrap(), (0, 6, 5));
        assert_eq!(release_version("1.2.3+codex.release").unwrap(), (1, 2, 3));
        assert!(release_version("1.2").is_err());
        assert!(release_version("latest").is_err());
    }

    fn observed(version: &str, at: u64) -> AutoUpdateRunStatus {
        AutoUpdateRunStatus {
            schema_version: STATUS_SCHEMA_VERSION,
            latest_seen_version: Some(version.to_owned()),
            latest_seen_unix: Some(at),
            ..AutoUpdateRunStatus::default()
        }
    }

    #[test]
    fn run_status_round_trips_the_latest_release_observation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RUN_STATUS_FILE_NAME);
        // A status the pre-BEY-6301 writer produced: no observation keys at all.
        let legacy = AutoUpdateRunStatus {
            schema_version: STATUS_SCHEMA_VERSION,
            last_attempt_unix: Some(10),
            last_success_unix: Some(11),
            last_exit_code: Some(0),
            last_installed_version: Some("0.6.47".to_owned()),
            ..AutoUpdateRunStatus::default()
        };
        write_run_status_at(&path, &legacy).unwrap();
        let text = fs::read_to_string(&path).unwrap();
        assert!(!text.contains("latest_seen"), "{text}");
        assert_eq!(read_run_status_at(&path).as_ref(), Some(&legacy));

        // The recorder adds the observation and preserves every other field.
        record_latest_seen_at(&path, "0.6.52", 1_000).unwrap();
        let read = read_run_status_at(&path).unwrap();
        assert_eq!(read.latest_seen_version.as_deref(), Some("0.6.52"));
        assert_eq!(read.latest_seen_unix, Some(1_000));
        assert_eq!(read.last_attempt_unix, legacy.last_attempt_unix);
        assert_eq!(read.last_success_unix, legacy.last_success_unix);
        assert_eq!(read.last_exit_code, legacy.last_exit_code);
        assert_eq!(read.last_installed_version, legacy.last_installed_version);

        // A reader of this schema tolerates a key a later writer may add.
        let mut text = fs::read_to_string(&path).unwrap();
        text.push_str("future_field = 7\n");
        fs::write(&path, text).unwrap();
        assert_eq!(read_run_status_at(&path), Some(read));

        // A missing file is created with the current schema.
        let fresh = dir.path().join("fresh-status.toml");
        record_latest_seen_at(&fresh, "0.6.53", 2_000).unwrap();
        let expected = observed("0.6.53", 2_000);
        assert_eq!(read_run_status_at(&fresh), Some(expected));
    }

    #[test]
    fn release_currency_states_follow_the_last_observation() {
        use super::ReleaseCurrencyState::{Behind, Current, SourceBuild, Unknown};
        let now = 1_800_000_000;
        let hour = 3_600;
        let horizon = RELEASE_OBSERVATION_STALE_AFTER_SECONDS;
        let package = serde_json::json!({"package": PACKAGE, "version": "0.6.47", "valid": true});
        let state = |installed: &str, run: Option<&AutoUpdateRunStatus>| {
            classify_release_currency(installed, &package, run, now).state
        };
        let recent = observed("0.6.52", now - hour);

        // The verdicts the fleet rule needs, compared numerically per field.
        let tenth = observed("0.6.10", now);
        assert_eq!(state("0.6.47", Some(&recent)), Behind);
        assert_eq!(state("0.6.9", Some(&tenth)), Behind);
        assert_eq!(state("0.6.52", Some(&recent)), Current);
        assert_eq!(state("0.6.53", Some(&recent)), Current);
        assert_eq!(state("0.6.52-rc.1", Some(&recent)), Current);

        // No observation, a legacy file, a stale one, or one from the future.
        let legacy = AutoUpdateRunStatus::default();
        let edge = observed("0.6.52", now - horizon);
        let stale = observed("0.6.52", now - horizon - 1);
        let future = observed("0.6.52", now + horizon + 1);
        assert_eq!(state("0.6.47", None), Unknown);
        assert_eq!(state("0.6.47", Some(&legacy)), Unknown);
        assert_eq!(state("0.6.47", Some(&edge)), Behind);
        assert_eq!(state("0.6.47", Some(&stale)), Unknown);
        assert_eq!(state("0.6.47", Some(&future)), Unknown);

        // An unusable recorded version is never compared or echoed.
        let hostile = observed("0.6.52\u{1b}[31m", now);
        let currency = classify_release_currency("0.6.47", &package, Some(&hostile), now);
        assert_eq!((currency.state, currency.latest_seen), (Unknown, None));
        let word = observed("latest", now);
        assert_eq!(state("0.6.47", Some(&word)), Unknown);

        // A source build has no release to compare, whatever was observed.
        let source = serde_json::json!("source build");
        let currency = classify_release_currency("0.6.47", &source, Some(&recent), now);
        assert_eq!(currency.state, SourceBuild);
        assert_eq!(currency.latest_seen.as_deref(), Some("0.6.52"));
    }

    #[test]
    fn release_currency_reports_the_status_object_and_a_named_interval() {
        let now = 1_800_000_000;
        let horizon = RELEASE_OBSERVATION_STALE_AFTER_SECONDS;
        let package = serde_json::json!({"package": PACKAGE, "version": "0.6.47", "valid": true});
        let run = observed("0.6.52", now - 7_260);
        let behind = classify_release_currency("0.6.47", &package, Some(&run), now);
        assert_eq!(
            behind.status_json(),
            serde_json::json!({
                "installed": "0.6.47",
                "latest_seen": "0.6.52",
                "observed_at": now - 7_260,
                "state": "behind",
            })
        );
        let detail = behind.detail();
        assert!(detail.contains("0.6.47 is behind"), "{detail}");
        assert!(detail.contains("0.6.52, 2h1m ago"), "{detail}");
        assert!(detail.contains("throttle self update"), "{detail}");

        let stale = observed("0.6.52", now - horizon - 1);
        let unknown = classify_release_currency("0.6.47", &package, Some(&stale), now);
        assert!(unknown.observation_stale);
        let detail = unknown.detail();
        assert!(detail.contains("12h freshness window"), "{detail}");
        assert!(detail.contains("6h autoupdate interval"), "{detail}");

        let never = classify_release_currency("0.6.47", &package, None, now);
        let json = never.status_json();
        assert!(json["latest_seen"].is_null(), "{json}");
        assert!(json["observed_at"].is_null(), "{json}");
        assert_eq!(json["state"], "unknown");
        let detail = never.detail();
        assert!(detail.contains("throttle self autoupdate enable"));
    }

    #[test]
    fn release_currency_cache_reads_the_status_file_at_most_once_per_ttl() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(RUN_STATUS_FILE_NAME);
        record_latest_seen_at(&path, "1.0.0", now_unix()).unwrap();
        let cache = ReleaseCurrencyCache::new(Some(path.clone()));
        let seen = |at: Instant| cache.current_at(at).latest_seen;
        let start = Instant::now();
        assert_eq!(seen(start).as_deref(), Some("1.0.0"));

        // A newer observation lands; polls inside the window keep the one read.
        record_latest_seen_at(&path, "2.0.0", now_unix()).unwrap();
        for offset in [0, 1, 30, 59] {
            let at = start + Duration::from_secs(offset);
            assert_eq!(seen(at).as_deref(), Some("1.0.0"));
        }
        // The first poll at the end of the window reads the file again.
        let end = start + RELEASE_CURRENCY_CACHE_TTL;
        assert_eq!(seen(end).as_deref(), Some("2.0.0"));

        // No source: nothing is read and nothing was observed.
        let empty = ReleaseCurrencyCache::new(None);
        assert_eq!(empty.current().latest_seen, None);
        assert_eq!(empty.current().observed_at_unix, None);
    }

    #[test]
    fn npm_view_answers_are_validated_before_they_are_recorded() {
        let quoted = parse_npm_view_version(b"\"0.6.53\"\n").unwrap();
        assert_eq!(quoted, "0.6.53");
        let bare = parse_npm_view_version(b"0.6.53").unwrap();
        assert_eq!(bare, "0.6.53");
        let refused: [&[u8]; 4] = [b"", b"\"latest\"", b"\"0.6.53 <x>\"", b"{}"];
        for answer in refused {
            assert!(parse_npm_view_version(answer).is_err(), "{answer:?}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn release_staleness_horizon_is_two_rendered_scheduler_intervals() {
        let units = render_scheduler(Path::new("/home/user/.local/bin/throttle")).unwrap();
        let hours = SCHEDULER_INTERVAL_SECONDS / 3600;
        let rendered = format!("OnUnitActiveSec={hours}h");
        assert!(units[1].1.contains(&rendered), "{}", units[1].1);
        assert_eq!(rendered, "OnUnitActiveSec=6h");
        assert_eq!(RELEASE_OBSERVATION_STALE_AFTER_SECONDS, 12 * 60 * 60);
    }
}
