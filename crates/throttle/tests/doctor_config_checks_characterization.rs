#![cfg(target_os = "linux")]

use std::path::{Path, PathBuf};

use serde_json::Value;

struct Fixture {
    root: tempfile::TempDir,
    config: PathBuf,
}

fn cargo_bin_exe_throttle() -> &'static str {
    env!("CARGO_BIN_EXE_throttle")
}

fn fixture(name: &str, host: &str, overflow: bool) -> Fixture {
    let root = tempfile::Builder::new()
        .prefix(&format!("throttle-doctor-{name}-"))
        .tempdir()
        .expect("create doctor fixture root");
    let config_dir = root.path().join("config");
    let data_dir = root.path().join("data");
    let runtime_dir = root.path().join("run");
    let home_dir = root.path().join("home");
    for path in [&config_dir, &data_dir, &runtime_dir, &home_dir] {
        std::fs::create_dir_all(path).expect("create isolated doctor directory");
    }
    let config = config_dir.join("config.toml");
    let overflow_toml = if overflow {
        "\n[pools.claude.overflow]\nenabled = true\ndaily_budget_usd = 42.0\n"
    } else {
        ""
    };
    let text = format!(
        r#"schema_version = 5

[server]
host = "{host}"
control_port = 1
telemetry = false
health_check_enabled = false

[classifier]
# The loadable configuration exercises the disabled classifier-isolation branch.
enabled = false

[pools.claude]
port = 2
{overflow_toml}
[[pools.claude.accounts]]
name = "fixture"
provider = "anthropic"
credential_source = "none"
credential_id = "none:fixture"
"#
    );
    std::fs::write(&config, text).expect("write doctor fixture config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600))
            .expect("secure doctor fixture config");
    }
    if host != "127.0.0.1" {
        // `local_client_token` creates this identity when it is absent. An
        // invalid identity makes the shared-bind check take its no-token row
        // without letting the fixture mutate a fresh install identity.
        let install_id = data_dir.join("throttle").join("install_id");
        std::fs::create_dir_all(install_id.parent().expect("install-id parent"))
            .expect("create install-id parent");
        std::fs::write(install_id, b"invalid-install-id").expect("write invalid install identity");
    }
    Fixture { root, config }
}

fn doctor_json(fixture: &Fixture) -> Value {
    let root = fixture.root.path();
    let output = throttle::throttle_base::ordinary_child_command(cargo_bin_exe_throttle())
        .env_clear()
        .args(["doctor", "--json", "--config"])
        .arg(&fixture.config)
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_RUNTIME_DIR", root.join("run"))
        .env("HOME", root.join("home"))
        .env("THROTTLE_NO_TELEMETRY", "1")
        .output()
        .expect("run doctor fixture");
    assert!(
        output.status.success(),
        "doctor failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "doctor did not emit JSON ({error}): {}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}

fn phase_rows(document: &Value) -> Vec<(String, bool, String)> {
    let rows = document["checks"]
        .as_array()
        .expect("doctor report checks array");
    let boundary = rows
        .iter()
        .position(|row| row["name"] == "daemon-health")
        .expect("configuration phase boundary");
    assert_eq!(rows[boundary]["name"], "daemon-health");
    rows[..boundary]
        .iter()
        .map(|row| {
            (
                row["name"].as_str().expect("check id").to_owned(),
                row["ok"].as_bool().expect("check status"),
                row["detail"].as_str().expect("check message").to_owned(),
            )
        })
        .collect()
}

fn expected_rows(config: &Path, host: &str, overflow: bool) -> Vec<(String, bool, String)> {
    let mut rows = vec![
        (
            "schema".to_owned(),
            true,
            "configured v5; supported v5".to_owned(),
        ),
        (
            "credential-separation".to_owned(),
            true,
            "provider credentials are outside config.toml".to_owned(),
        ),
        (
            "config-permissions".to_owned(),
            true,
            format!("{} mode 600", config.display()),
        ),
        (
            "tool-gateway-registry".to_owned(),
            true,
            "not configured (optional listener absent)".to_owned(),
        ),
        (
            "claude-traffic-control".to_owned(),
            true,
            "queue=256/90000ms attempts=8 in_flight=64/trace16 overflow=16 account=4..16 rpm=20..60"
                .to_owned(),
        ),
        (
            "codex-traffic-control".to_owned(),
            true,
            "queue=256/90000ms attempts=8 in_flight=64/trace16 overflow=16 account=4..16 rpm=20..60"
                .to_owned(),
        ),
        (
            "classifier-isolation".to_owned(),
            true,
            "model= account=none account_ready=false timeout=3000ms budget=$100.00 concurrency=2 rpm=30 payload=8192B mode=advisory-only"
                .to_owned(),
        ),
    ];
    if overflow {
        rows.push((
            "claude-overflow-authorization".to_owned(),
            true,
            "paid lane authorized: explicit daily_budget_usd = $42.00".to_owned(),
        ));
    }
    let (ok, detail) = if host == "127.0.0.1" {
        (
            true,
            "host=127.0.0.1; control plane authenticated: loopback bind (local-only)".to_owned(),
        )
    } else {
        (
            false,
            format!(
                "host={host} is a shared bind with no resolvable control token — set THROTTLE_REMOTE_KEY (or run `throttle share`), or bind host = \"127.0.0.1\""
            ),
        )
    };
    rows.push(("control-bind-auth".to_owned(), ok, detail));
    rows
}

#[test]
fn doctor_configuration_phase_pins_three_loadable_branches() {
    let minimal = fixture("minimal", "127.0.0.1", false);
    assert_eq!(
        phase_rows(&doctor_json(&minimal)),
        expected_rows(&minimal.config, "127.0.0.1", false)
    );

    // The explicit budget makes the overflow-authorization branch loadable and
    // emits its ok=true row. The classifier-isolation branch is the disabled
    // classifier branch because a safe enabled classifier needs an API account.
    let overflow = fixture("overflow", "127.0.0.1", true);
    assert_eq!(
        phase_rows(&doctor_json(&overflow)),
        expected_rows(&overflow.config, "127.0.0.1", true)
    );

    // A shared bind with the prepared invalid install identity reaches N1 and
    // reports the unauthenticated control plane without later-phase rows.
    let shared = fixture("shared-bind", "0.0.0.0", false);
    assert_eq!(
        phase_rows(&doctor_json(&shared)),
        expected_rows(&shared.config, "0.0.0.0", false)
    );
}
