//! Stable command-line contracts shared by the synchronous process preflight
//! and the async Clap dispatcher.
//!
//! Keep this module free of runtime and handler dependencies. The daemon start
//! path consults it before it can probe or replace an existing process, while
//! `cli` uses the same parsed global configuration value for normal dispatch.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

static RECONCILER_NONE_WARNING_ACTIVE: AtomicBool = AtomicBool::new(false);

/// Register the one-release `reconciler = none` warning for this invocation.
/// The process renderer and every versioned JSON envelope consume the same
/// flag, so machine mode never needs a second output document.
pub fn register_reconciler_none_warning() {
    RECONCILER_NONE_WARNING_ACTIVE.store(true, Ordering::Relaxed);
}

fn invocation_warnings() -> Vec<&'static str> {
    RECONCILER_NONE_WARNING_ACTIVE
        .load(Ordering::Relaxed)
        .then_some(crate::plane_mode::NONE_DEPRECATION_WARNING)
        .into_iter()
        .collect()
}

/// Uniform machine-output selection. `--json` means the versioned v1 envelope;
/// `--json=legacy` is the two-publish compatibility escape hatch.
#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
pub enum JsonMode {
    V1,
    Legacy,
}

/// A refusal caused by a safety or ownership invariant, not an operational
/// failure. The binary renderer maps this typed error to exit status 3.
#[derive(Debug)]
pub struct InvariantRefusal(pub String);

impl fmt::Display for InvariantRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for InvariantRefusal {}

/// A Clap/command-shape refusal which must keep exit status 2 even though the
/// async dispatcher returns through `anyhow` to the process renderer.
#[derive(Debug)]
pub struct CliUsage(pub String);

impl CliUsage {
    pub fn from_clap(error: &clap::Error) -> Self {
        let rendered = error.to_string();
        Self(
            rendered
                .strip_prefix("error: ")
                .unwrap_or(&rendered)
                .to_owned(),
        )
    }
}

impl fmt::Display for CliUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for CliUsage {}

/// An operational failure whose complete machine response has already been
/// written by the command handler. The process renderer must retain the exit
/// status and stderr diagnostic without appending a second JSON document.
#[derive(Debug)]
pub struct MachineOutputError(pub String);

impl fmt::Display for MachineOutputError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for MachineOutputError {}

/// The only information the pre-runtime path needs from argv.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StartPreflight {
    pub is_start: bool,
    pub foreground: bool,
    pub daemon: bool,
    pub force: bool,
    pub supervised: bool,
    pub config: Option<PathBuf>,
    pub reconciler: Option<crate::plane_mode::ReconcilerMode>,
}

/// Usage failure found before Clap can safely run. These are always exit 2.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PreflightUsage(pub String);

impl fmt::Display for PreflightUsage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Parse only root globals and the two real daemon-start spellings. Tokens that
/// are values of known options never become commands, closing the old
/// `args.any("start")` false-positive class.
pub fn parse_start_preflight(args: &[String]) -> Result<StartPreflight, PreflightUsage> {
    // Shannon is an exec-style passthrough. Its raw tail may intentionally use
    // any of the same option names as daemon start, so preflight must not parse
    // or validate those tokens before Shannon receives them.
    if args.get(1).map(String::as_str) == Some("shannon") {
        return Ok(StartPreflight::default());
    }
    let mut out = StartPreflight::default();
    let mut positionals = Vec::<String>::new();
    let mut invalid_or_nonexecuting = false;
    let mut index = 1usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--config" {
            let value = args
                .get(index + 1)
                .filter(|value| !value.starts_with('-'))
                .ok_or_else(|| PreflightUsage("--config requires a path".to_owned()))?;
            set_config(&mut out.config, PathBuf::from(value))?;
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--config=") {
            if value.is_empty() {
                return Err(PreflightUsage("--config requires a path".to_owned()));
            }
            set_config(&mut out.config, PathBuf::from(value))?;
            index += 1;
            continue;
        }
        if arg == "--reconciler" {
            let value = args
                .get(index + 1)
                .filter(|value| !value.starts_with('-'))
                .ok_or_else(|| PreflightUsage("--reconciler requires a mode".to_owned()))?;
            out.reconciler =
                Some(crate::plane_mode::ReconcilerMode::parse(value).map_err(PreflightUsage)?);
            index += 2;
            continue;
        }
        if let Some(value) = arg.strip_prefix("--reconciler=") {
            out.reconciler =
                Some(crate::plane_mode::ReconcilerMode::parse(value).map_err(PreflightUsage)?);
            index += 1;
            continue;
        }
        if matches!(arg.as_str(), "--host" | "--port") {
            if args
                .get(index + 1)
                .filter(|value| !value.starts_with('-'))
                .is_none()
            {
                invalid_or_nonexecuting = true;
            }
            index += 2;
            continue;
        }
        if arg.starts_with("--host=") || arg.starts_with("--port=") {
            index += 1;
            continue;
        }
        match arg.as_str() {
            "--foreground" => out.foreground = true,
            "--daemon" => out.daemon = true,
            "--force" => out.force = true,
            "--supervised" => out.supervised = true,
            // Known root switches which take no separate value.
            "--verbose" | "-y" | "--yes" => {}
            // Optional-value global: an inline value is consumed here; bare
            // `--json` consumes nothing.
            "--json" => {}
            _ if arg.starts_with("--json=") => {}
            "--help" | "-h" | "--version" | "-V" => invalid_or_nonexecuting = true,
            _ if arg.starts_with('-') => invalid_or_nonexecuting = true,
            _ => positionals.push(arg.clone()),
        }
        index += 1;
    }

    out.is_start = !invalid_or_nonexecuting
        && (matches!(positionals.as_slice(), [first] if first == "start")
            || matches!(positionals.as_slice(), [noun, verb] if noun == "daemon" && verb == "start"));
    Ok(out)
}

fn set_config(slot: &mut Option<PathBuf>, value: PathBuf) -> Result<(), PreflightUsage> {
    if let Some(existing) = slot {
        if existing != &value {
            return Err(PreflightUsage(format!(
                "conflicting --config values: {} and {}",
                existing.display(),
                value.display()
            )));
        }
    }
    *slot = Some(value);
    Ok(())
}

/// Read a persisted compatibility selector without performing config mutation.
pub fn persisted_reconciler_mode(
    config: Option<&Path>,
) -> Option<crate::plane_mode::ReconcilerMode> {
    let path = config
        .map(PathBuf::from)
        .unwrap_or_else(crate::config::config_path);
    let Ok(text) = std::fs::read_to_string(&path) else {
        return None;
    };
    let Ok(table) = text.parse::<toml::Table>() else {
        return None;
    };
    let raw = table
        .get("server")
        .and_then(toml::Value::as_table)
        .and_then(|server| server.get("reconciler"))
        .and_then(toml::Value::as_str)?;
    crate::plane_mode::ReconcilerMode::parse(raw).ok()
}

/// Refuse a persisted retired mode before any daemon probe or replacement.
pub fn ensure_persisted_mode_startable(config: Option<&Path>) -> Result<(), InvariantRefusal> {
    let Some(mode) = persisted_reconciler_mode(config) else {
        return Ok(());
    };
    crate::plane_mode::ensure_startable(mode).map_err(InvariantRefusal)
}

/// On-disk compatibility telemetry. It contains counts only: never argv,
/// values, paths, secrets, or user identifiers.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct DeprecationCounters {
    pub schema: String,
    pub version: u32,
    pub updated_at_unix_ms: u128,
    pub aliases: std::collections::BTreeMap<String, u64>,
}

pub fn deprecation_counter_path(config: Option<&Path>) -> PathBuf {
    config
        .map(PathBuf::from)
        .unwrap_or_else(crate::config::config_path)
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("cli-deprecations-v1.json")
}

pub fn record_deprecation(config: Option<&Path>, alias: &str) {
    let path = deprecation_counter_path(config);
    let mut counters = std::fs::read_to_string(&path)
        .ok()
        .and_then(|text| serde_json::from_str::<DeprecationCounters>(&text).ok())
        .unwrap_or_default();
    counters.schema = "throttle.cli-deprecations".to_owned();
    counters.version = 1;
    counters.updated_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    *counters.aliases.entry(alias.to_owned()).or_default() += 1;
    let Some(parent) = path.parent() else { return };
    if std::fs::create_dir_all(parent).is_err() {
        return;
    }
    let tmp = path.with_extension("json.tmp");
    let Ok(bytes) = serde_json::to_vec_pretty(&counters) else {
        return;
    };
    if std::fs::write(&tmp, bytes).is_ok() {
        let _ = std::fs::rename(tmp, path);
    }
}

pub fn load_deprecations(config: Option<&Path>) -> DeprecationCounters {
    std::fs::read_to_string(deprecation_counter_path(config))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_else(|| DeprecationCounters {
            schema: "throttle.cli-deprecations".to_owned(),
            version: 1,
            ..DeprecationCounters::default()
        })
}

pub fn json_envelope(command: &str, data: serde_json::Value) -> serde_json::Value {
    serde_json::json!({
        "schema": "throttle.cli",
        "version": 1,
        "command": command,
        "ok": true,
        "data": data,
        "warnings": invocation_warnings(),
        "identity": {
            "binary_version": env!("CARGO_PKG_VERSION"),
            "commit": crate::provenance::BUILD_COMMIT,
        },
    })
}

pub fn json_error_envelope(
    command: &str,
    kind: &str,
    message: &str,
    data: Option<serde_json::Value>,
) -> serde_json::Value {
    let mut envelope = serde_json::json!({
        "schema": "throttle.cli",
        "version": 1,
        "command": command,
        "ok": false,
        "error": {
            "kind": kind,
            "message": message,
        },
        "warnings": invocation_warnings(),
        "identity": {
            "binary_version": env!("CARGO_PKG_VERSION"),
            "commit": crate::provenance::BUILD_COMMIT,
        },
    });
    if let Some(data) = data {
        envelope
            .as_object_mut()
            .expect("CLI JSON envelope is always an object")
            .insert("data".to_owned(), data);
    }
    envelope
}

pub fn requested_json_mode(args: &[String]) -> Option<JsonMode> {
    if raw_shannon_args(args).is_some() {
        return None;
    }
    args.iter().skip(1).find_map(|arg| match arg.as_str() {
        "--json" | "--json=v1" => Some(JsonMode::V1),
        "--json=legacy" => Some(JsonMode::Legacy),
        _ => None,
    })
}

/// Shannon owns every token after its command name. This check runs before
/// Clap so root globals introduced by Milestone A cannot consume flags such as
/// `--json`, `--config`, `--verbose`, or `--yes` that belong to Shannon.
pub fn raw_shannon_args(args: &[String]) -> Option<Vec<std::ffi::OsString>> {
    let command = root_command_index(args)?;
    (args.get(command).map(String::as_str) == Some("shannon")).then(|| {
        args.iter()
            .skip(command + 1)
            .map(std::ffi::OsString::from)
            .collect()
    })
}

/// The bridge-run JSON stream predates the uniform CLI envelope and is frozen
/// byte-for-byte for harness callers, including its error-channel behavior.
pub fn is_frozen_bridge_run(args: &[String]) -> bool {
    let Some(command) = root_command_index(args) else {
        return false;
    };
    args.get(command).map(String::as_str) == Some("bridge")
        && args.get(command + 1).map(String::as_str) == Some("run")
}

/// Return a stable, redacted command discriminator for machine errors. Option
/// values and resource arguments are never copied into the envelope.
pub fn requested_command_label(args: &[String]) -> String {
    let Some(command) = root_command_index(args) else {
        return "throttle".to_owned();
    };
    let first = args[command].as_str();
    let tail = &args[command + 1..];
    let action = |allowed: &[&str]| {
        tail.iter()
            .map(String::as_str)
            .find(|word| allowed.contains(word))
    };
    match first {
        "start" => "daemon start".to_owned(),
        "supervisor" => "daemon supervisor".to_owned(),
        "stop" => "daemon stop".to_owned(),
        "restart" => "daemon restart".to_owned(),
        "logs" => "daemon logs".to_owned(),
        "refresh" | "refresh-accounts" => "accounts refresh".to_owned(),
        "add" | "add-account" => "accounts add".to_owned(),
        "migrate" => "config migrate".to_owned(),
        "client-token" => "accounts token".to_owned(),
        "website" => match action(&["login", "logout", "inventory", "add-key"]) {
            Some("login") => "auth login".to_owned(),
            Some("logout") => "auth logout".to_owned(),
            Some("inventory") => "accounts list".to_owned(),
            Some("add-key") => "accounts add".to_owned(),
            _ => "auth".to_owned(),
        },
        "team" | "teams" => nested_label("teams", tail),
        "remove" | "remove-account" => "accounts remove".to_owned(),
        "inventory" => "accounts list".to_owned(),
        "delete-credential" => "accounts purge".to_owned(),
        "logout" => "accounts logout".to_owned(),
        "use" => "accounts use".to_owned(),
        "share" => "remote share".to_owned(),
        "connect" => "remote join".to_owned(),
        "disconnect" => "remote leave".to_owned(),
        "update" => "self update".to_owned(),
        "autoupdate" => match action(&["enable", "disable", "status", "run", "supervise"]) {
            Some("run") => "self update".to_owned(),
            Some(value) => format!("self autoupdate {value}"),
            None => "self autoupdate".to_owned(),
        },
        "uninstall" => "self uninstall".to_owned(),
        "service" => match action(&["install", "uninstall", "status"]) {
            Some("uninstall") => "self service remove".to_owned(),
            Some(value) => format!("self service {value}"),
            None => "self service".to_owned(),
        },
        "report" => "debug report".to_owned(),
        "live" => "remote tunnel".to_owned(),
        "relay" => "remote relay".to_owned(),
        "ledger" => "debug ledger".to_owned(),
        // Promoted `sessions` verbs are canonical top-level spellings in the
        // session-registry early slice; their labels are deliberate, not
        // fall-through.
        "resume" => "resume".to_owned(),
        "ps" => "ps".to_owned(),
        "daemon" | "accounts" | "auth" | "remote" | "config" | "self" | "debug" | "bridge"
        | "override" | "sessions" | "tools" => nested_label(first, tail),
        _ => first.to_owned(),
    }
}

fn nested_label(noun: &str, tail: &[String]) -> String {
    let first_actions: &[&str] = match noun {
        "daemon" => &["start", "stop", "restart", "status", "logs", "supervisor"],
        "accounts" => &[
            "list", "add", "refresh", "remove", "use", "token", "purge", "logout",
        ],
        "auth" => &["login", "logout", "status"],
        "teams" => &[
            "list", "create", "show", "delete", "member", "account", "budget", "machine",
        ],
        "remote" => &["share", "unshare", "join", "leave", "tunnel", "relay"],
        "config" => &["show", "get", "set", "edit", "migrate", "deprecations"],
        "self" => &["update", "autoupdate", "service", "uninstall", "version"],
        "debug" => &["ledger", "report"],
        "bridge" => &[
            "serve", "mcp", "run", "jobs", "show", "status", "cancel", "cleanup",
        ],
        "override" => &["get", "set", "clear", "list"],
        "sessions" => &["start", "list", "show", "rename", "reconcile", "observe"],
        // Only the workspace sub-noun labels at leaf depth; other `tools`
        // leaves keep their historical bare-noun error label.
        "tools" => &["workspace"],
        _ => &[],
    };
    let Some((index, action)) = tail
        .iter()
        .enumerate()
        .find(|(_, word)| first_actions.contains(&word.as_str()))
    else {
        return noun.to_owned();
    };
    let action = match (noun, action.as_str()) {
        ("bridge", "mcp") => "serve",
        ("bridge", "status") => "show",
        _ => action,
    };
    if matches!(
        (noun, action),
        ("teams", "member" | "account" | "budget" | "machine")
            | ("self", "autoupdate" | "service")
            | ("tools", "workspace")
    ) {
        let second = tail[index + 1..].iter().map(String::as_str).find(|word| {
            matches!(
                (noun, action, *word),
                ("teams", "member", "add" | "remove" | "role")
                    | (
                        "teams",
                        "account",
                        "add" | "move" | "remove" | "enable" | "disable"
                    )
                    | ("teams", "budget", "set")
                    | ("teams", "machine", "register" | "revoke")
                    | (
                        "self",
                        "autoupdate",
                        "enable" | "disable" | "status" | "supervise"
                    )
                    | ("self", "service", "install" | "remove" | "status")
                    | (
                        "tools",
                        "workspace",
                        "import" | "status" | "reconcile" | "restore" | "bind" | "rebind" | "list"
                    )
            )
        });
        if let Some(second) = second {
            return format!("{noun} {action} {second}");
        }
    }
    format!("{noun} {action}")
}

fn root_command_index(args: &[String]) -> Option<usize> {
    let mut index = 1usize;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--config" {
            index += 2;
            continue;
        }
        if arg.starts_with("--config=")
            || matches!(arg.as_str(), "--verbose" | "--json" | "-y" | "--yes")
            || arg.starts_with("--json=")
        {
            index += 1;
            continue;
        }
        if arg.starts_with('-') {
            return None;
        }
        return Some(index);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    #[test]
    fn recognizes_both_start_spellings_but_not_option_values() {
        assert!(
            parse_start_preflight(&args(&["throttle", "start"]))
                .unwrap()
                .is_start
        );
        assert!(
            parse_start_preflight(&args(&["throttle", "daemon", "start"]))
                .unwrap()
                .is_start
        );
        assert!(
            !parse_start_preflight(&args(&["throttle", "accounts", "add", "start"]))
                .unwrap()
                .is_start
        );
    }

    #[test]
    fn config_is_global_and_conflicts_fail_usage() {
        let parsed =
            parse_start_preflight(&args(&["throttle", "--config", "/a", "daemon", "start"]))
                .unwrap();
        assert_eq!(parsed.config, Some(PathBuf::from("/a")));
        assert!(parse_start_preflight(&args(&[
            "throttle",
            "--config=/a",
            "start",
            "--config",
            "/b"
        ]))
        .is_err());
    }

    #[test]
    fn nonexecuting_or_invalid_start_syntax_never_activates_preflight() {
        for values in [
            &["throttle", "start", "--help"][..],
            &["throttle", "start", "--unknown"][..],
            &["throttle", "start", "extra"][..],
            &["throttle", "daemon", "start", "--port"][..],
        ] {
            assert!(!parse_start_preflight(&args(values)).unwrap().is_start);
        }
    }

    #[test]
    fn valid_start_option_values_remain_executable() {
        for values in [
            &["throttle", "start", "--host", "127.0.0.1", "--port", "8082"][..],
            &[
                "throttle",
                "daemon",
                "start",
                "--host=127.0.0.1",
                "--port=8082",
            ][..],
        ] {
            assert!(parse_start_preflight(&args(values)).unwrap().is_start);
        }
    }

    #[test]
    fn machine_error_command_labels_never_copy_values() {
        let argv = args(&[
            "throttle",
            "--config",
            "/private/operator.toml",
            "accounts",
            "purge",
            "claude/secret-name",
            "--json",
        ]);
        assert_eq!(requested_command_label(&argv), "accounts purge");
        assert!(!requested_command_label(&argv).contains("private"));
        assert!(!requested_command_label(&argv).contains("secret-name"));
    }

    #[test]
    fn session_registry_labels_use_canonical_words_only() {
        assert_eq!(
            requested_command_label(&args(&["throttle", "sessions"])),
            "sessions"
        );
        assert_eq!(
            requested_command_label(&args(&["throttle", "sessions", "start", "--claude"])),
            "sessions start"
        );
        assert_eq!(
            requested_command_label(&args(&["throttle", "sessions", "list", "--json"])),
            "sessions list"
        );
        // Session refs and names are resource arguments: never copied.
        let show = args(&["throttle", "sessions", "show", "gold-fish-tank", "--json"]);
        assert_eq!(requested_command_label(&show), "sessions show");
        assert!(!requested_command_label(&show).contains("gold"));
        assert_eq!(
            requested_command_label(&args(&[
                "throttle",
                "sessions",
                "rename",
                "gold-fish-tank",
                "milestone-f"
            ])),
            "sessions rename"
        );
        assert_eq!(
            requested_command_label(&args(&["throttle", "sessions", "reconcile"])),
            "sessions reconcile"
        );
        // The hidden hook leaf keeps its frozen machine spelling; the harness
        // value is an option value and is never copied into the label.
        let observe = args(&["throttle", "sessions", "observe", "--harness", "claude"]);
        assert_eq!(requested_command_label(&observe), "sessions observe");
        let resume = args(&["throttle", "resume", "gold-fish-tank", "--codex"]);
        assert_eq!(requested_command_label(&resume), "resume");
        assert!(!requested_command_label(&resume).contains("gold"));
        assert_eq!(
            requested_command_label(&args(&["throttle", "ps", "--json"])),
            "ps"
        );
    }

    #[test]
    fn workspace_importer_labels_use_canonical_words_only() {
        // The Wave-7 coordinator labels at leaf depth beneath the workspace
        // sub-noun; every other `tools` leaf keeps its historical bare-noun
        // error label unchanged.
        assert_eq!(
            requested_command_label(&args(&["throttle", "tools"])),
            "tools"
        );
        assert_eq!(
            requested_command_label(&args(&["throttle", "tools", "import", "--json"])),
            "tools"
        );
        assert_eq!(
            requested_command_label(&args(&["throttle", "tools", "workspace"])),
            "tools workspace"
        );
        assert_eq!(
            requested_command_label(&args(&[
                "throttle",
                "tools",
                "workspace",
                "bind",
                "/repo",
                "--alias",
                "proj"
            ])),
            "tools workspace bind"
        );
        // Roots, aliases, and receipt paths are resource arguments: never
        // copied into the label.
        let import = args(&[
            "throttle",
            "tools",
            "workspace",
            "import",
            "/private/repo-root",
            "--alias",
            "secret-alias",
            "--dry-run",
            "--json",
        ]);
        assert_eq!(requested_command_label(&import), "tools workspace import");
        assert!(!requested_command_label(&import).contains("private"));
        assert!(!requested_command_label(&import).contains("secret-alias"));
        assert_eq!(
            requested_command_label(&args(&["throttle", "tools", "workspace", "status", "proj"])),
            "tools workspace status"
        );
        assert_eq!(
            requested_command_label(&args(&["throttle", "tools", "workspace", "reconcile"])),
            "tools workspace reconcile"
        );
        let restore = args(&[
            "throttle",
            "tools",
            "workspace",
            "restore",
            "/private/receipt.json",
            "--yes",
            "--json",
        ]);
        assert_eq!(requested_command_label(&restore), "tools workspace restore");
        assert!(!requested_command_label(&restore).contains("private"));
    }

    #[test]
    fn shannon_owns_root_global_spellings_after_its_command() {
        let argv = args(&[
            "throttle",
            "--config",
            "/throttle.toml",
            "shannon",
            "scan",
            "--json",
            "--config",
            "job.toml",
            "--yes",
        ]);
        let raw = raw_shannon_args(&argv).unwrap();
        assert_eq!(
            raw,
            ["scan", "--json", "--config", "job.toml", "--yes"].map(std::ffi::OsString::from)
        );
        assert_eq!(requested_json_mode(&argv), None);
        assert_eq!(
            parse_start_preflight(&args(&[
                "throttle",
                "shannon",
                "--config",
                "--reconciler",
                "invalid",
                "start",
            ]))
            .unwrap(),
            StartPreflight::default()
        );
    }
}
