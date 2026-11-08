//! Workblock Factory installation flow (`throttle setup --with-workblock-factory`).
//!
//! **DEPRECATED (2026-08-20) — unmaintained.** Workblock Factory is retired as
//! this repository's Beyond Work platform tool; **Author** (`npm/authord`,
//! published as `@vibelord/authord`) replaces it. The package sources
//! (`npm/workblock-factory/`) and its CI lane were removed in the same change.
//!
//! This module is deliberately still here and still wired. Two reasons, both
//! about machines that already exist:
//!
//!   1. `workblock-factory` remains published on the public npm registry, so
//!      this flow still works; deleting it would break an opt-in users already
//!      have and that nothing has migrated off yet.
//!   2. `MCP_BIN_NAME` is what `is_workblock_factory_command` in `cli.rs`
//!      matches to recognise — and, on uninstall, to *remove* — the managed
//!      `workblock_factory` MCP entries this flow wrote into user Claude and
//!      Codex configs. Deleting the constant would strand those entries on
//!      every machine that ever ran the opt-in.
//!
//! Removal is therefore a published-contract decision with its own migration,
//! not a side effect of retiring the package. See
//! `docs/authord/plans/port-to-bw-tools.md` §7 and the defect ledger.
//!
//! Installs the `workblock-factory` npm package globally (the TypeScript
//! Workblock runtime, >= 0.2.0), runs `workblock setup` in the target
//! workspace, and exposes helpers for locating the `beyondwork-agent` MCP
//! binary so managed client entries can be installed/removed alongside
//! throttle's own entries. The launchers it installs (`bw-claude`, `bw-codex`)
//! run off the throttle backend automatically: they inherit the
//! `ANTHROPIC_BASE_URL` and `throttle-codex` model-provider config that
//! `install_client_configs` writes into the user-level Claude/Codex configs.
//!
//! Non-interactive throughout: child processes inherit the caller's
//! environment (so `npm_config_prefix` sandboxing works in tests) and their
//! stdout/stderr stream straight through to the terminal.

use anyhow::{bail, Context as _, Result};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use throttle_base::OrdinaryChildCommand;

/// Environment variable that overrides the npm package spec to install.
/// May also be a local tarball path.
pub const PKG_SPEC_ENV: &str = "WORKBLOCK_FACTORY_PKG_SPEC";
/// Default npm package spec when `WORKBLOCK_FACTORY_PKG_SPEC` is unset.
pub const DEFAULT_PKG_SPEC: &str = "workblock-factory@latest";
/// Minimum supported Node.js version (workblock-factory's `engines` field
/// requires >= 22.5.0).
pub const MIN_NODE: (u32, u32) = (22, 5);
/// Name of the MCP server binary shipped by the workblock-factory package.
pub const MCP_BIN_NAME: &str = "beyondwork-agent";

/// Resolve the npm package spec to install (env override wins).
pub fn pkg_spec() -> String {
    pkg_spec_from(std::env::var(PKG_SPEC_ENV).ok())
}

/// Pure core of [`pkg_spec`]: a non-empty env override wins over the default.
fn pkg_spec_from(env_value: Option<String>) -> String {
    env_value
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_PKG_SPEC.to_string())
}

/// Parse the (major, minor) version out of `node --version` output
/// (e.g. "v22.5.1" -> (22, 5)). A missing minor component parses as 0.
pub fn parse_node_version(version_output: &str) -> Option<(u32, u32)> {
    let trimmed = version_output.trim();
    let no_prefix = trimmed.strip_prefix('v').unwrap_or(trimmed);
    let mut parts = no_prefix.split('.');
    let major: String = parts
        .next()?
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    if major.is_empty() {
        return None;
    }
    let minor: u32 = parts
        .next()
        .map(|p| {
            p.chars()
                .take_while(|c| c.is_ascii_digit())
                .collect::<String>()
        })
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Some((major.parse().ok()?, minor))
}

/// Hard preflight: node must be present and >= MIN_NODE.
fn check_node() -> Result<()> {
    let output = throttle_base::ordinary_child_command("node")
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .context(
            "node not found on PATH. Workblock Factory requires Node.js >= 22.5.\n\
             Install it from https://nodejs.org or via your package manager\n\
             (e.g. `brew install node`, `apt install nodejs`, or nvm), then re-run.",
        )?;
    let version = String::from_utf8_lossy(&output.stdout);
    let (min_major, min_minor) = MIN_NODE;
    match parse_node_version(&version) {
        Some(v) if v >= MIN_NODE => Ok(()),
        Some(_) => bail!(
            "Node.js {} is too old (need >= {}.{}).\n\
             Upgrade via https://nodejs.org or nvm (`nvm install {}`), then re-run.",
            version.trim(),
            min_major,
            min_minor,
            min_major
        ),
        None => bail!(
            "Could not parse `node --version` output ({:?}). Node.js >= {}.{} is required.",
            version.trim(),
            min_major,
            min_minor
        ),
    }
}

/// Soft preflight: warn (only) when docker is missing.
fn check_docker_warn() {
    let ok = throttle_base::ordinary_child_command("docker")
        .arg("--version")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    if !ok {
        eprintln!(
            "  ! docker not found (or not runnable). Workblock Factory sandboxes need Docker at runtime; \
             install it before running workloads."
        );
    }
}

/// Resolve the npm global bin directory via `npm prefix -g`.
/// On Unix that is `<prefix>/bin`; on Windows binaries live in the prefix itself.
pub fn npm_global_bin_dir() -> Result<PathBuf> {
    let output = throttle_base::ordinary_child_command("npm")
        .args(["prefix", "-g"])
        .stdin(Stdio::null())
        .output()
        .context("npm not found on PATH (it ships with Node.js)")?;
    if !output.status.success() {
        bail!(
            "`npm prefix -g` failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        );
    }
    let prefix = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if prefix.is_empty() {
        bail!("`npm prefix -g` returned an empty prefix");
    }
    let prefix = PathBuf::from(prefix);
    let unix_bin = prefix.join("bin");
    if cfg!(windows) && !unix_bin.is_dir() {
        Ok(prefix)
    } else {
        Ok(unix_bin)
    }
}

/// Locate `beyondwork-agent` in the npm global bin dir, if installed.
pub fn find_workblock_factory_mcp() -> Option<PathBuf> {
    let bin_dir = npm_global_bin_dir().ok()?;
    resolve_in_bin_dir(&bin_dir, MCP_BIN_NAME)
}

fn resolve_in_bin_dir(bin_dir: &Path, name: &str) -> Option<PathBuf> {
    let candidates: &[PathBuf] = if cfg!(windows) {
        &[bin_dir.join(format!("{name}.cmd")), bin_dir.join(name)]
    } else {
        &[bin_dir.join(name)]
    };
    candidates.iter().find(|p| p.exists()).cloned()
}

/// Run a child command with streamed stdout/stderr, failing on non-zero exit.
fn run_streaming(cmd: &mut OrdinaryChildCommand, what: &str) -> Result<()> {
    let status = cmd
        .stdin(Stdio::null())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
        .with_context(|| format!("failed to spawn {what}"))?;
    if !status.success() {
        bail!("{what} exited with status {status}");
    }
    Ok(())
}

/// Full install flow:
/// 1. preflight node >= 22.5 (hard) and docker (warn only)
/// 2. `npm install -g <spec>` (spec from WORKBLOCK_FACTORY_PKG_SPEC, inheriting caller env)
/// 3. `<npm-global-bin>/workblock setup --profile claude-codex --non-interactive --yes`
///    with cwd = `dir` (installs the headless bridge, the bw-claude/bw-codex
///    launchers, and the Docker sandbox config; image pulls are a separate
///    `workblock images pull`)
/// 4. `<npm-global-bin>/workblock agents install` with cwd = `dir` (generates
///    the bw-claude/bw-codex launcher configs setup delegates as a next step)
///
/// Returns the npm global bin directory so callers can wire up managed
/// MCP client entries for `beyondwork-agent`.
pub fn install_workblock_factory(dir: &Path) -> Result<PathBuf> {
    let dir = if dir.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        dir.to_path_buf()
    };
    let dir = dir
        .canonicalize()
        .or_else(|_| std::env::current_dir().map(|cwd| cwd.join(&dir)))
        .with_context(|| format!("cannot resolve workspace directory {}", dir.display()))?;
    if !dir.is_dir() {
        bail!("workspace directory does not exist: {}", dir.display());
    }

    println!();
    println!("  Workblock Factory install");

    check_node()?;
    check_docker_warn();

    let spec = pkg_spec();
    if spec.starts_with('-') {
        bail!(
            "invalid npm package spec {spec:?} (from ${PKG_SPEC_ENV}): \
             a package spec must not start with '-'"
        );
    }
    println!("  · npm install -g {spec}");
    run_streaming(
        // `--` stops npm option parsing so a malformed spec can never be
        // interpreted as an npm flag (e.g. `--registry=...`).
        throttle_base::ordinary_child_command("npm").args(["install", "-g", "--", &spec]),
        &format!("npm install -g {spec}"),
    )?;

    let bin_dir = npm_global_bin_dir()?;
    let workblock = resolve_in_bin_dir(&bin_dir, "workblock").with_context(|| {
        format!(
            "workblock not found in npm global bin dir {} after installing {spec}",
            bin_dir.display()
        )
    })?;

    let setup_args = [
        "setup",
        "--profile",
        "claude-codex",
        "--non-interactive",
        "--yes",
    ];
    println!(
        "  · {} {}  (in {})",
        workblock.display(),
        setup_args.join(" "),
        dir.display()
    );
    run_streaming(
        throttle_base::ordinary_child_command(&workblock)
            .args(setup_args)
            .current_dir(&dir),
        "workblock setup --profile claude-codex --non-interactive --yes",
    )?;

    let agents_args = ["agents", "install"];
    println!(
        "  · {} {}  (in {})",
        workblock.display(),
        agents_args.join(" "),
        dir.display()
    );
    run_streaming(
        throttle_base::ordinary_child_command(&workblock)
            .args(agents_args)
            .current_dir(&dir),
        "workblock agents install",
    )?;

    Ok(bin_dir)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_node_version_handles_common_formats() {
        assert_eq!(parse_node_version("v22.5.1\n"), Some((22, 5)));
        assert_eq!(parse_node_version("v18.19.0"), Some((18, 19)));
        assert_eq!(parse_node_version("22.1.0"), Some((22, 1)));
        assert_eq!(parse_node_version("  v23.0.0-nightly  "), Some((23, 0)));
        assert_eq!(parse_node_version("v24"), Some((24, 0)));
    }

    #[test]
    fn parse_node_version_rejects_garbage() {
        assert_eq!(parse_node_version(""), None);
        assert_eq!(parse_node_version("node: command not found"), None);
        assert_eq!(parse_node_version("vX.Y.Z"), None);
    }

    #[test]
    fn min_node_comparison_includes_minor() {
        assert!(parse_node_version("v22.5.0").unwrap() >= MIN_NODE);
        assert!(parse_node_version("v23.0.0").unwrap() >= MIN_NODE);
        assert!(parse_node_version("v22.4.9").unwrap() < MIN_NODE);
        assert!(parse_node_version("v20.11.1").unwrap() < MIN_NODE);
    }

    #[test]
    fn pkg_spec_env_override_wins_and_blank_falls_back() {
        // Test the pure core rather than mutating the process env (other
        // tests run in parallel).
        assert_eq!(pkg_spec_from(None), DEFAULT_PKG_SPEC);
        assert_eq!(pkg_spec_from(Some(String::new())), DEFAULT_PKG_SPEC);
        assert_eq!(pkg_spec_from(Some("   ".to_string())), DEFAULT_PKG_SPEC);
        assert_eq!(
            pkg_spec_from(Some("workblock-factory@0.2.1".to_string())),
            "workblock-factory@0.2.1"
        );
        assert_eq!(
            pkg_spec_from(Some("/tmp/workblock-factory-0.2.1.tgz".to_string())),
            "/tmp/workblock-factory-0.2.1.tgz"
        );
    }

    #[test]
    fn resolve_in_bin_dir_finds_existing_and_rejects_missing() {
        let dir = std::env::temp_dir().join(format!("throttle-factory-bin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(MCP_BIN_NAME), "#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_in_bin_dir(&dir, MCP_BIN_NAME),
            Some(dir.join(MCP_BIN_NAME))
        );
        assert_eq!(resolve_in_bin_dir(&dir, "no-such-binary"), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn resolve_in_bin_dir_prefers_cmd_shim_on_windows() {
        let dir = std::env::temp_dir().join(format!("throttle-factory-cmd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(format!("{MCP_BIN_NAME}.cmd")), "@echo off\n").unwrap();
        assert_eq!(
            resolve_in_bin_dir(&dir, MCP_BIN_NAME),
            Some(dir.join(format!("{MCP_BIN_NAME}.cmd")))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
