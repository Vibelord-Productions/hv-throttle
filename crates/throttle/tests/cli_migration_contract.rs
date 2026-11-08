use std::process::Command;

const PUBLISHED_PATHS: &str = include_str!("fixtures/cli_paths_a0.txt");

fn published_paths() -> Vec<Vec<&'static str>> {
    PUBLISHED_PATHS
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_ascii_whitespace().collect())
        .collect()
}

fn scratch(name: &str) -> std::path::PathBuf {
    let unique = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("throttle-cli-{name}-{unique}"));
    std::fs::create_dir_all(&path).unwrap();
    path
}

#[test]
fn governance_plan_migrate_and_validate_each_emit_one_json_document() {
    let root = scratch("governance-json");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    assert!(Command::new("git")
        .args(["init", "-q"])
        .current_dir(&root)
        .status()
        .unwrap()
        .success());
    // `docs/capability-ledger.md` here is the input path of the product's
    // `markdown-ledgers/v1` governance adapter inside a scratch workspace, not
    // this repository's frozen ledger; nothing below reads the repository's
    // docs.
    std::fs::write(
        root.join("docs/capability-ledger.md"),
        "| ID | Capability | Operational |\n| --- | --- | --- |\n| CAP-001 | One | available |\n",
    )
    .unwrap();

    let invoke = |args: &[&str]| {
        let output = Command::new(cargo_bin_exe_throttle())
            .args(args)
            .env("XDG_CONFIG_HOME", root.join("config"))
            .env("XDG_DATA_HOME", root.join("data"))
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap_or_else(|error| {
            panic!(
                "{args:?} did not emit exactly one JSON document: {error}: {}",
                String::from_utf8_lossy(&output.stdout)
            )
        })
    };

    let workspace = root.to_str().unwrap();
    let plan = invoke(&[
        "tools",
        "governance",
        "plan",
        "--workspace",
        workspace,
        "--json",
    ]);
    assert_eq!(plan["command"], "tools governance plan");
    let source = plan["data"]["sourceDigest"].as_str().unwrap();
    let preview = plan["data"]["previewDigest"].as_str().unwrap();
    let migrated = invoke(&[
        "tools",
        "governance",
        "migrate",
        "--workspace",
        workspace,
        "--source-digest",
        source,
        "--preview-digest",
        preview,
        "--yes",
        "--json",
    ]);
    assert_eq!(migrated["command"], "tools governance migrate");
    let validated = invoke(&[
        "tools",
        "governance",
        "validate",
        "--workspace",
        workspace,
        "--json",
    ]);
    assert_eq!(validated["command"], "tools governance validate");
    assert_eq!(validated["data"]["ok"], true);
    std::fs::remove_file(root.join("docs/capability-ledger.md")).unwrap();
    let restored = invoke(&[
        "tools",
        "governance",
        "restore",
        "--workspace",
        workspace,
        "--source-digest",
        source,
        "--expected-revision",
        "1",
        "--yes",
        "--json",
    ]);
    assert_eq!(restored["command"], "tools governance restore");
    assert_eq!(restored["data"]["restored"], 1);
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn all_68_published_paths_remain_executable() {
    let paths = published_paths();
    assert_eq!(
        paths.len(),
        68,
        "the A0 oracle must be changed deliberately"
    );
    for path in paths {
        let output = Command::new(cargo_bin_exe_throttle())
            .arg("help")
            .args(&path)
            .output()
            .unwrap_or_else(|error| panic!("executing help for {path:?}: {error}"));
        assert!(
            output.status.success(),
            "published path {path:?} disappeared:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
    }
}

#[test]
fn canonical_paths_are_visible_and_window_aliases_are_hidden() {
    let output = Command::new(cargo_bin_exe_throttle())
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8_lossy(&output.stdout);
    for noun in [
        "daemon", "accounts", "auth", "teams", "remote", "config", "self", "debug",
    ] {
        assert!(help.contains(noun), "missing canonical noun {noun}: {help}");
    }
    for legacy in [
        "add-account",
        "refresh-accounts",
        "migrate",
        "website",
        "team ",
        "inventory",
        "delete-credential",
        "disconnect",
        "update ",
        "autoupdate",
        "uninstall",
        "service ",
        "report ",
        "live ",
        "relay ",
        "ledger ",
    ] {
        assert!(
            !help.contains(&format!("\n  {legacy}")),
            "window alias leaked into help: {legacy}"
        );
    }
}

#[test]
fn retired_reconciler_modes_refuse_with_exit_three_on_both_start_spellings() {
    for retired in ["shadow", "live"] {
        for args in [
            vec!["start", "--reconciler", retired, "--foreground"],
            vec!["daemon", "start", "--reconciler", retired, "--foreground"],
        ] {
            let output = Command::new(cargo_bin_exe_throttle())
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(3), "{args:?}");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(stderr.contains("retired"), "{args:?}: {stderr}");
            assert!(stderr.contains(retired), "{args:?}: {stderr}");
        }
    }
}

#[test]
fn reconciler_live_refusal_uses_the_versioned_error_envelope() {
    let output = Command::new(cargo_bin_exe_throttle())
        .args(["daemon", "start", "--reconciler", "live", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "daemon start");
    assert_eq!(value["error"]["kind"], "refused_by_invariant");
    assert!(String::from_utf8_lossy(&output.stderr).contains("retired"));
}

#[test]
fn reconciler_none_warns_once_and_stays_inside_one_json_document() {
    let root = scratch("reconciler-none-warning");
    let config = root.join("config.toml");
    std::fs::write(&config, "not = [valid toml\n").unwrap();

    let invoke = |json: bool| {
        let mut command = Command::new(cargo_bin_exe_throttle());
        command.args([
            "daemon",
            "start",
            "--foreground",
            "--reconciler",
            "none",
            "--config",
            config.to_str().unwrap(),
        ]);
        // A private state dir: `start` reaches `preflight_kill`, which SIGKILLs
        // every throttle process of its state dir — a concurrently running
        // test's `start` included (and any real daemon of the default one).
        command.env("XDG_DATA_HOME", &root);
        if json {
            command.arg("--json");
        }
        command.output().unwrap()
    };

    let text = invoke(false);
    assert_eq!(text.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&text.stderr);
    assert_eq!(
        stderr.matches("deprecated compatibility aliases").count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains("remove the option or config key"),
        "{stderr}"
    );

    let machine = invoke(true);
    assert_eq!(machine.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&machine.stdout)
        .unwrap_or_else(|error| panic!("one JSON document: {error}"));
    assert_eq!(value["command"], "daemon start");
    let warnings = value["warnings"].as_array().expect("warnings array");
    assert_eq!(warnings.len(), 1, "{value}");
    assert!(warnings[0]
        .as_str()
        .unwrap()
        .contains("deprecated compatibility aliases"));
    assert!(
        !String::from_utf8_lossy(&machine.stderr).contains("warning:"),
        "machine warning must stay in the one JSON document"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn persisted_reconciler_none_warns_before_config_tombstone_refusal() {
    let root = scratch("persisted-reconciler-none-warning");
    let config = root.join("config.toml");
    std::fs::write(
        &config,
        "schema_version = 5\n[server]\nreconciler = \"none\"\nfleet_emergency_ceiling_usd = 0\n",
    )
    .unwrap();
    let output = Command::new(cargo_bin_exe_throttle())
        .args([
            "start",
            "--foreground",
            "--config",
            config.to_str().unwrap(),
        ])
        // A private state dir, as above: this `start` reaches `preflight_kill`
        // before the config refusal.
        .env("XDG_DATA_HOME", &root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        stderr.matches("deprecated compatibility aliases").count(),
        1,
        "{stderr}"
    );
    assert!(stderr.contains("fleet_emergency_ceiling_usd"), "{stderr}");
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn help_and_invalid_start_syntax_cannot_replace_a_daemon() {
    use std::process::Stdio;

    let root = scratch("preflight-sabotage");
    let data = root.join("throttle");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("proxy.log"), "{}\n").unwrap();
    let mut sentinel = Command::new(cargo_bin_exe_throttle())
        .args(["logs", "--follow"])
        .env("XDG_DATA_HOME", &root)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::fs::write(data.join("throttle.pid"), sentinel.id().to_string()).unwrap();

    for args in [
        &["start", "--help"][..],
        &["daemon", "start", "--definitely-unknown"][..],
        &["start", "--port", "not-a-port"][..],
        &["daemon", "start", "--json=not-a-schema"][..],
    ] {
        let output = Command::new(cargo_bin_exe_throttle())
            .args(args)
            .env("XDG_DATA_HOME", &root)
            .output()
            .unwrap();
        assert!(matches!(output.status.code(), Some(0 | 2)), "{args:?}");
        assert!(
            sentinel.try_wait().unwrap().is_none(),
            "nonexecuting start syntax killed the sentinel: {args:?}"
        );
    }

    sentinel.kill().unwrap();
    sentinel.wait().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn json_v1_and_legacy_escape_have_stable_shapes() {
    let root = scratch("json");
    let config = root.join("config.toml");
    let output = Command::new(cargo_bin_exe_throttle())
        .args([
            "--config",
            config.to_str().unwrap(),
            "config",
            "deprecations",
            "--json",
        ])
        .env("XDG_CONFIG_HOME", &root)
        .env("XDG_DATA_HOME", &root)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["schema"], "throttle.cli");
    assert_eq!(value["version"], 1);
    assert_eq!(value["command"], "config deprecations");
    assert_eq!(value["ok"], true);
    assert!(value["identity"]["binary_version"].is_string());
    let aliases = value["data"]["aliases"].as_array().unwrap();
    for published_alias in ["throttle refresh", "throttle share"] {
        assert!(
            aliases.iter().any(|row| row["alias"] == published_alias),
            "missing deprecation row for {published_alias}"
        );
    }

    let legacy = Command::new(cargo_bin_exe_throttle())
        .args([
            "--config",
            config.to_str().unwrap(),
            "config",
            "deprecations",
            "--json=legacy",
        ])
        .env("XDG_CONFIG_HOME", &root)
        .env("XDG_DATA_HOME", &root)
        .output()
        .unwrap();
    assert!(legacy.status.success());
    let legacy: serde_json::Value = serde_json::from_slice(&legacy.stdout).unwrap();
    assert!(legacy.get("aliases").is_some());
    assert!(legacy.get("schema").is_none());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn machine_errors_use_canonical_labels_without_copying_config_paths() {
    let root = scratch("json-error");
    let config = root.join("operator-private.toml");
    let output = Command::new(cargo_bin_exe_throttle())
        .args([
            "--config",
            config.to_str().unwrap(),
            "config",
            "show",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "config show");
    assert_eq!(value["error"]["kind"], "operational_failure");
    assert!(!value["command"]
        .as_str()
        .unwrap()
        .contains("operator-private"));
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn machine_usage_errors_keep_exit_two_and_the_versioned_envelope() {
    let output = Command::new(cargo_bin_exe_throttle())
        .args(["accounts", "list", "--definitely-unknown", "--json"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "accounts list");
    assert_eq!(value["error"]["kind"], "usage");
    assert!(String::from_utf8_lossy(&output.stderr).contains("unexpected argument"));
}

#[test]
fn secret_shaped_config_keys_are_typed_invariant_refusals() {
    let root = scratch("config-secret-refusal");
    let config = root.join("config.toml");
    std::fs::write(&config, "schema_version = 4\n").unwrap();
    let output = Command::new(cargo_bin_exe_throttle())
        .args([
            "--config",
            config.to_str().unwrap(),
            "config",
            "get",
            "server.api_key",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["command"], "config get");
    assert_eq!(value["error"]["kind"], "refused_by_invariant");
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn frozen_bridge_run_errors_remain_off_the_versioned_stdout_channel() {
    use std::io::Write as _;
    use std::process::Stdio;

    let mut child = Command::new(cargo_bin_exe_throttle())
        .args(["bridge", "run", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"{").unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(output.stdout.is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("invalid bridge run request"));
}

#[test]
fn verbose_identity_detail_stays_on_stderr() {
    let root = scratch("verbose");
    let config = root.join("config.toml");
    let output = Command::new(cargo_bin_exe_throttle())
        .args([
            "--verbose",
            "--config",
            config.to_str().unwrap(),
            "config",
            "deprecations",
        ])
        .output()
        .unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("throttle"));
    assert!(!String::from_utf8_lossy(&output.stdout).contains("binary_version"));
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn followed_v1_logs_are_envelope_per_line_ndjson() {
    use std::io::BufRead as _;
    use std::process::Stdio;

    let root = scratch("log-ndjson");
    let data = root.join("throttle");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(
        data.join("proxy.log"),
        "{\"event\":\"one\"}\n{\"event\":\"two\"}\n",
    )
    .unwrap();
    let mut child = Command::new(cargo_bin_exe_throttle())
        .args(["logs", "--follow", "--json"])
        .env("XDG_DATA_HOME", &root)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = std::io::BufReader::new(child.stdout.take().unwrap());
    for expected in ["one", "two"] {
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        let value: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(value["schema"], "throttle.cli");
        assert_eq!(value["command"], "daemon logs");
        assert_eq!(value["data"]["event"], expected);
    }
    child.kill().unwrap();
    child.wait().unwrap();
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn window_alias_warns_and_counts_without_polluting_stdout() {
    let root = scratch("alias");
    let config = root.join("config.toml");
    let output = Command::new(cargo_bin_exe_throttle())
        .args([
            "--config",
            config.to_str().unwrap(),
            "inventory",
            "--json=legacy",
        ])
        .env("XDG_CONFIG_HOME", &root)
        .env("XDG_DATA_HOME", &root)
        .output()
        .unwrap();
    assert!(output.status.success());
    let stdout: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(stdout.get("attachments").is_some());
    assert!(String::from_utf8_lossy(&output.stderr).contains("moved to `throttle accounts list`"));
    let counters: serde_json::Value =
        serde_json::from_slice(&std::fs::read(root.join("cli-deprecations-v1.json")).unwrap())
            .unwrap();
    assert_eq!(counters["schema"], "throttle.cli-deprecations");
    assert_eq!(counters["version"], 1);
    assert_eq!(counters["aliases"]["throttle inventory"], 1);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(unix)]
#[test]
fn failed_config_editor_restores_the_original_bytes() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = scratch("config-edit-rollback");
    let config = root.join("config.toml");
    let original = b"schema_version = 4\n";
    std::fs::write(&config, original).unwrap();
    let editor = root.join("failing-editor.sh");
    std::fs::write(&editor, "#!/bin/sh\nprintf 'corrupt = ' > \"$1\"\nexit 9\n").unwrap();
    std::fs::set_permissions(&editor, std::fs::Permissions::from_mode(0o700)).unwrap();

    let output = Command::new(cargo_bin_exe_throttle())
        .args(["--config", config.to_str().unwrap(), "config", "edit"])
        .env("VISUAL", &editor)
        .env_remove("EDITOR")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(std::fs::read(&config).unwrap(), original);
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(target_os = "linux")]
#[test]
fn declining_uninstall_preserves_the_autoupdate_authority() {
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::process::Stdio;

    let root = scratch("uninstall-cancel");
    let config_home = root.join("config-home");
    let data_home = root.join("data-home");
    let home = root.join("home");
    let bin = root.join("bin");
    std::fs::create_dir_all(config_home.join("throttle")).unwrap();
    std::fs::create_dir_all(&data_home).unwrap();
    std::fs::create_dir_all(&home).unwrap();
    std::fs::create_dir_all(&bin).unwrap();
    let authority = config_home.join("throttle/autoupdate.toml");
    std::fs::write(
        &authority,
        "scheduler authority must survive cancellation\n",
    )
    .unwrap();
    let systemctl = bin.join("systemctl");
    std::fs::write(&systemctl, "#!/bin/sh\nexit 0\n").unwrap();
    std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o700)).unwrap();

    let mut child = Command::new(cargo_bin_exe_throttle())
        .args(["self", "uninstall"])
        .env("XDG_CONFIG_HOME", &config_home)
        .env("XDG_DATA_HOME", &data_home)
        .env("HOME", &home)
        .env("PATH", &bin)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(b"n\n").unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("Cancelled"));
    assert_eq!(
        std::fs::read_to_string(&authority).unwrap(),
        "scheduler authority must survive cancellation\n"
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn published_refresh_alias_still_parses() {
    let output = Command::new(cargo_bin_exe_throttle())
        .args(["help", "refresh"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn attached_credential_purge_is_an_invariant_refusal() {
    let root = scratch("purge");
    let config = root.join("config.toml");
    std::fs::write(
        &config,
        r#"schema_version = 4
[pools.claude]
[[pools.claude.accounts]]
name = "work"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/work"
"#,
    )
    .unwrap();
    let output = Command::new(cargo_bin_exe_throttle())
        .args([
            "--config",
            config.to_str().unwrap(),
            "accounts",
            "purge",
            "claude/work",
            "--yes",
            "--json",
        ])
        .env("XDG_CONFIG_HOME", &root)
        .env("XDG_DATA_HOME", &root)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["kind"], "refused_by_invariant");
    assert!(String::from_utf8_lossy(&output.stderr).contains("still attached"));
    std::fs::remove_dir_all(root).unwrap();
}

/// `CARGO_BIN_EXE_throttle` resolved once to an absolute path. Cargo already
/// hands an absolute path (this is then a no-op); Bazel hands one relative to
/// the runfiles root the test starts in (tools/bazel/rust_tests.bzl), which a
/// child spawned with `current_dir(...)` would resolve against its own
/// directory.
#[allow(dead_code)]
fn cargo_bin_exe_throttle() -> &'static str {
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        std::fs::canonicalize(env!("CARGO_BIN_EXE_throttle"))
            .expect("CARGO_BIN_EXE_throttle names the built binary")
            .into_os_string()
            .into_string()
            .expect("the binary's path is UTF-8")
    })
}
