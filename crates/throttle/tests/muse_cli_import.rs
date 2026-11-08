//! Plan D10(b): `throttle accounts add <name> --from-muse-cli` attaches a
//! Muse Code account whose key stays in the Muse CLI store.
//!
//! Each case runs the real binary in an isolated HOME/XDG tree with a temp
//! `MUSE_AUTH_PATH` that holds a fake key. The test asserts the written
//! attachment (`credential_source = "provider-cli"`, `credential_id =
//! "muse-code/<name>"`), that no Throttle credential-store entry is written,
//! that the key never reaches stdout or stderr, and the refusals.

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FAKE_KEY: &str = "LLM|fake-import-id|fake-import-secret";

struct Sandbox {
    root: PathBuf,
    config: PathBuf,
    auth: PathBuf,
}

impl Sandbox {
    fn new(label: &str) -> Self {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!(
            "throttle-muse-import-{label}-{}-{unique}",
            std::process::id()
        ));
        for directory in ["home", "config", "data", "state", "cache"] {
            std::fs::create_dir_all(root.join(directory)).unwrap();
        }
        let config = root.join("config.toml");
        // A closed loopback port: `offer_restart` must find no daemon.
        let control_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        std::fs::write(
            &config,
            format!(
                "schema_version = 5\n\n[server]\nhost = \"127.0.0.1\"\ncontrol_port = {control_port}\n\n\
                 [pools.muse-code]\nport = 18097\n"
            ),
        )
        .unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let auth = root.join("muse-auth.json");
        Self { root, config, auth }
    }

    fn write_store(&self, api_key: Option<&str>) {
        let meta = match api_key {
            Some(key) => serde_json::json!({"api_key": key, "access_token": "fake-oauth"}),
            None => serde_json::json!({"access_token": "fake-oauth"}),
        };
        std::fs::write(
            &self.auth,
            serde_json::json!({"schema_version": 1, "providers": {"meta": meta}}).to_string(),
        )
        .unwrap();
    }

    fn credentials_file(&self) -> PathBuf {
        self.root
            .join("config")
            .join("throttle")
            .join("credentials.json")
    }

    fn run(&self, args: &[&str]) -> Output {
        let mut command = Command::new(cargo_bin_exe_throttle());
        command
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .env("HOME", self.root.join("home"))
            .env("XDG_CONFIG_HOME", self.root.join("config"))
            .env("XDG_DATA_HOME", self.root.join("data"))
            .env("XDG_STATE_HOME", self.root.join("state"))
            .env("XDG_CACHE_HOME", self.root.join("cache"))
            .env("MUSE_AUTH_PATH", &self.auth)
            .env_remove("META_API_KEY")
            .env_remove("HTTP_PROXY")
            .env_remove("HTTPS_PROXY")
            .env_remove("http_proxy")
            .env_remove("https_proxy")
            .stdin(std::process::Stdio::null());
        command.output().unwrap()
    }

    fn config_text(&self) -> String {
        std::fs::read_to_string(&self.config).unwrap()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn combined(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn stored_muse_entry(credentials: &Path, name: &str) -> bool {
    let Ok(text) = std::fs::read_to_string(credentials) else {
        return false;
    };
    let value: serde_json::Value = serde_json::from_str(&text).unwrap();
    !value["pools"]["muse-code"][name].is_null() || !value["accounts"][name].is_null()
}

#[test]
fn from_muse_cli_writes_a_provider_cli_attachment_and_no_store_entry() {
    let sandbox = Sandbox::new("attach");
    sandbox.write_store(Some(FAKE_KEY));

    // `--from-muse-cli` implies the muse-code provider and pool.
    let output = sandbox.run(&["accounts", "add", "main", "--from-muse-cli"]);
    let text = combined(&output);
    assert!(output.status.success(), "attach failed: {text}");
    assert!(
        !text.contains("fake-import-secret"),
        "the key must never be echoed"
    );

    let config: toml::Value = toml::from_str(&sandbox.config_text()).unwrap();
    let accounts = config["pools"]["muse-code"]["accounts"]
        .as_array()
        .expect("the account lands under [pools.muse-code]");
    assert_eq!(accounts.len(), 1);
    let account = &accounts[0];
    assert_eq!(account["name"].as_str(), Some("main"));
    assert_eq!(account["provider"].as_str(), Some("muse-code"));
    assert_eq!(account["credential_source"].as_str(), Some("provider-cli"));
    assert_eq!(account["credential_id"].as_str(), Some("muse-code/main"));
    assert!(account.get("api_key").is_none());
    assert!(
        !sandbox.config_text().contains("fake-import-secret"),
        "the key must not be copied into config.toml"
    );
    assert!(
        !stored_muse_entry(&sandbox.credentials_file(), "main"),
        "--from-muse-cli must write no Throttle credential-store entry"
    );

    // A second run is idempotent: no duplicate block, still no store entry.
    let before = sandbox.config_text();
    let output = sandbox.run(&["accounts", "add", "main", "--from-muse-cli"]);
    assert!(
        output.status.success(),
        "rerun failed: {}",
        combined(&output)
    );
    assert!(combined(&output).contains("already connected"));
    assert_eq!(sandbox.config_text(), before);
    assert!(!stored_muse_entry(&sandbox.credentials_file(), "main"));
}

#[test]
fn from_muse_cli_refuses_an_empty_muse_store_and_wrong_combinations() {
    let sandbox = Sandbox::new("refusals");
    let original = sandbox.config_text();

    // No key in the Muse CLI store: refuse with the `muse login` hint.
    sandbox.write_store(None);
    let output = sandbox.run(&["accounts", "add", "main", "--from-muse-cli"]);
    assert!(!output.status.success());
    let text = combined(&output);
    assert!(text.contains("muse login"), "missing hint: {text}");

    // Valid only for muse-code.
    sandbox.write_store(Some(FAKE_KEY));
    let output = sandbox.run(&[
        "accounts",
        "add",
        "main",
        "--provider",
        "zai",
        "--from-muse-cli",
    ]);
    assert!(!output.status.success());
    assert!(
        combined(&output).contains("only valid with --provider muse-code"),
        "{}",
        combined(&output)
    );

    // Conflicts with --api-key at parse time.
    let output = sandbox.run(&[
        "accounts",
        "add",
        "main",
        "--provider",
        "muse-code",
        "--api-key",
        "--from-muse-cli",
    ]);
    assert!(!output.status.success());
    assert!(
        combined(&output).contains("cannot be used with"),
        "{}",
        combined(&output)
    );

    assert_eq!(
        sandbox.config_text(),
        original,
        "every refusal writes nothing"
    );
    assert!(!sandbox.credentials_file().exists());
}

#[test]
fn from_muse_cli_refuses_when_the_throttle_store_already_holds_the_account() {
    let sandbox = Sandbox::new("shadowed");
    sandbox.write_store(Some(FAKE_KEY));
    let credentials = sandbox.credentials_file();
    std::fs::create_dir_all(credentials.parent().unwrap()).unwrap();
    std::fs::write(
        &credentials,
        serde_json::json!({
            "schema": 1,
            "accounts": {},
            "pools": {"muse-code": {"main": {"type": "apikey", "key": "fake-pasted-key"}}}
        })
        .to_string(),
    )
    .unwrap();
    std::fs::set_permissions(&credentials, std::fs::Permissions::from_mode(0o600)).unwrap();
    let original = sandbox.config_text();

    let output = sandbox.run(&["accounts", "add", "main", "--from-muse-cli"]);
    assert!(!output.status.success());
    let text = combined(&output);
    assert!(
        text.contains("already has a credential in the Throttle store"),
        "{text}"
    );
    assert!(!text.contains("fake-pasted-key") && !text.contains("fake-import-secret"));
    assert_eq!(sandbox.config_text(), original);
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
