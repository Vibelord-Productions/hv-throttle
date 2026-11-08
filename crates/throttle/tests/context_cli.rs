//! Session-launcher CLI end-to-end (plan
//! `docs/plans/workspace-session-registry-native-resume.md` §8; restore
//! design `docs/design/context-restore-and-resume.md` §1/§5.1): the REAL
//! built binary against STUB client executables — tiny shell scripts wired in
//! through the `[context]` `*_bin` config keys that echo their argv to a file
//! — so no real harness client ever launches. Covers the measured per-harness
//! start/resume argv, the live-endpoint identity commit, the endpoint-less
//! durable-inbox degrade, exit-3 invariant refusals, rename/tombstone flow,
//! `throttle.cli` v1 envelopes, native-id redaction, and the
//! generation-aware fail-open duplicate-live probe (via its injected
//! liveness seam — no tmux server is ever required).
//!
//! Isolation: every spawned CLI gets its own scratch `XDG_DATA_HOME` /
//! `XDG_CONFIG_HOME` and an explicit `--config` whose `control_port` is
//! either an in-test ephemeral listener or port 1 (nothing listens there);
//! `TMUX`/`TMUX_PANE` are stripped. Nothing contacts the operator's
//! 19081/8082/8083 or `~/.local/share/throttle`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use throttle::config::{AccountConfig, Config, ContextConfig, ServerConfig};
use throttle::context::inbox::{InboxBounds, INBOX_DIRNAME};
use throttle::context::ingest::spawn_ingest_with;
use throttle::context::store::ContextStore;
use throttle::context::types::{EventKind, Harness, NativeObservation, ObservationOrigin};
use throttle::credential::Credential;
use throttle::oauth::OAuthCredential;
use throttle::provider::Provider;
use throttle::proxy::{create_control_app_with_context_ingest, Runtime};
use throttle::state::StateStore;

const KEY: &str = "context-cli-test-key";

const CLAUDE_ID: &str = "208e8ce9-0ba5-4064-b52a-1eafd3c316c6";
const CODEX_ID: &str = "5b906905-a34b-42d5-b2f6-56b0a3eb7b53";
const KIMI_ID: &str = "session_81986afc-9d98-4e78-9d6b-70425ebf1615";
const OC_ID: &str = "ses_ffeaa737cffeefu7i1zyvlhy2p";
const DEEPSEEK_ID: &str = "session-3f2a9c04-71d2-4b8e-a5c6-0d9e8f7a6b5c";

/// Fresh private scratch dir for one test; removed on success paths.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "throttle_context_cli_{tag}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            std::fs::remove_dir_all(&self.0).ok();
        }
    }
}

/// The context-store dir the spawned CLI derives from its `XDG_DATA_HOME`
/// (`config::user_context_dir`): `<data>/throttle/context/<uid component>`.
/// The uid component is env-independent, so test and CLI agree.
fn cli_user_dir(data_home: &Path) -> PathBuf {
    data_home
        .join("throttle")
        .join("context")
        .join(throttle::config::context_user_component())
}

/// One stub client executable: `--version` prints the injected line; any
/// other invocation records its argv one-arg-per-line and exits 0. The argv
/// file is created empty first so a bare launch is distinguishable from a
/// launch that never happened.
fn write_stub(dir: &Path, name: &str, version_line: &str, argv_file: &Path) -> PathBuf {
    let path = dir.join(name);
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf '%s\\n' '{version_line}'\n  exit 0\nfi\n: > '{argv}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{argv}'; done\nexit 0\n",
        argv = argv_file.display()
    );
    std::fs::write(&path, script).expect("write stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755))
            .expect("chmod stub");
    }
    path
}

/// The SR0 measured `--version` output per harness (the exact pinned lines).
fn pinned_version_line(harness: Harness) -> &'static str {
    match harness {
        Harness::Claude => "2.1.232 (Claude Code)",
        Harness::Codex => "codex-cli 0.147.0",
        Harness::Kimi => "0.36.0",
        Harness::Opencode => "1.2.27",
        // Measured dsh output (tests/fixtures/rc/deepseek/pinned-cli-facts
        // `binary.version_line`).
        Harness::Deepseek => "0.1.0-rc.8",
    }
}

struct StubSet {
    argv_files: [PathBuf; 5],
    bins: [PathBuf; 5],
}

const HARNESSES: [Harness; 5] = [
    Harness::Claude,
    Harness::Codex,
    Harness::Kimi,
    Harness::Opencode,
    Harness::Deepseek,
];

/// Stubs for all five harnesses with their pinned version lines.
fn write_stub_set(root: &Path) -> StubSet {
    let dir = root.join("stubs");
    std::fs::create_dir_all(&dir).expect("create stub dir");
    let argv_files: [PathBuf; 5] = HARNESSES.map(|h| dir.join(format!("{}-argv.txt", h.as_str())));
    let bins: [PathBuf; 5] = [0, 1, 2, 3, 4].map(|i| {
        let h = HARNESSES[i];
        write_stub(
            &dir,
            &format!("{}-stub", h.as_str()),
            pinned_version_line(h),
            &argv_files[i],
        )
    });
    StubSet { argv_files, bins }
}

impl StubSet {
    fn argv_file(&self, harness: Harness) -> &Path {
        &self.argv_files[HARNESSES.iter().position(|h| *h == harness).unwrap()]
    }

    fn bin(&self, harness: Harness) -> &Path {
        &self.bins[HARNESSES.iter().position(|h| *h == harness).unwrap()]
    }

    /// Recorded argv, one arg per line; the empty file is a bare launch.
    fn recorded_argv(&self, harness: Harness) -> Vec<String> {
        let text = std::fs::read_to_string(self.argv_file(harness)).expect("stub argv file exists");
        text.lines().map(str::to_owned).collect()
    }
}

/// Write the CLI-side config: the five stub bins, an explicit control port,
/// the shared control auth key, and one self-contained `local` fixture
/// account (config loading fails closed with no serving authority at all).
fn write_cli_config(root: &Path, stubs: &StubSet, control_port: u16) -> PathBuf {
    let path = root.join("config.toml");
    let toml = format!(
        r#"schema_version = 3

[server]
host = "127.0.0.1"
control_port = {control_port}
remote_key = "{KEY}"

[context]
enabled = true
claude_bin = "{claude}"
codex_bin = "{codex}"
kimi_bin = "{kimi}"
opencode_bin = "{opencode}"
deepseek_bin = "{deepseek}"

[[accounts]]
name = "fixture"
provider = "local"
upstream_url = "http://127.0.0.1:9"
model = "fixture"
credential_source = "none"
credential_id = "none:fixture"
"#,
        claude = stubs.bin(Harness::Claude).display(),
        codex = stubs.bin(Harness::Codex).display(),
        kimi = stubs.bin(Harness::Kimi).display(),
        opencode = stubs.bin(Harness::Opencode).display(),
        deepseek = stubs.bin(Harness::Deepseek).display(),
    );
    std::fs::write(&path, toml).expect("write cli config");
    path
}

/// Spawn the real built binary with scratch-isolated env. `TMUX`/`TMUX_PANE`
/// are stripped so the launcher records no pane and projects no options.
fn run_cli(root: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(cargo_bin_exe_throttle())
        .arg("--config")
        .arg(config)
        .args(args)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .current_dir(root)
        .output()
        .expect("spawn throttle binary")
}

fn stdout_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_str(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Parse machine stdout as exactly one JSON document.
fn one_json(output: &Output) -> serde_json::Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "expected exactly one JSON document: {error}: {}",
            stdout_str(output)
        )
    })
}

/// Assert the canonical `throttle.cli` v1 envelope shape.
fn assert_envelope(value: &serde_json::Value, command: &str) {
    assert_eq!(value["schema"], "throttle.cli", "{value}");
    assert_eq!(value["version"], 1, "{value}");
    assert_eq!(value["command"], command, "{value}");
    assert_eq!(value["ok"], true, "{value}");
}

/// A valid 26-char Crockford ULID event id, unique per index.
fn evt(i: u64) -> String {
    format!("{i:026}")
}

fn observation(
    harness: Harness,
    native_id: &str,
    event_id: &str,
    observed_ms: u64,
) -> NativeObservation {
    NativeObservation {
        event_id: event_id.to_owned(),
        harness,
        native_id: native_id.to_owned(),
        event_kind: EventKind::Startup,
        origin: ObservationOrigin::Hook,
        cwd: Some("/tmp/throttle-context-cli/project".to_owned()),
        client_version: Some(
            pinned_version_line(harness)
                .split_whitespace()
                .find(|t| t.chars().next().is_some_and(|c| c.is_ascii_digit()))
                .unwrap()
                .to_owned(),
        ),
        observed_ms,
        metadata_json: None,
    }
}

fn os_rng() -> impl FnMut(&mut [u8]) {
    |buf: &mut [u8]| getrandom::getrandom(buf).expect("test rng")
}

/// Seed one session per harness into the CLI's own store dir and return
/// `(harness, native_id, alias)` in seeding order. Later `observed_ms` per
/// index makes the opencode session `@last` (deepseek deliberately seeds
/// BEFORE opencode so the `@last` grammar case stays stable).
fn seed_all_harnesses(user_dir: &Path) -> Vec<(Harness, &'static str, String)> {
    std::fs::create_dir_all(user_dir.parent().expect("context parent")).expect("create parents");
    let store = ContextStore::open(user_dir, 1_755_200_000_000).expect("open store");
    let mut rng = os_rng();
    let ids: [(Harness, &'static str); 5] = [
        (Harness::Claude, CLAUDE_ID),
        (Harness::Codex, CODEX_ID),
        (Harness::Kimi, KIMI_ID),
        (Harness::Deepseek, DEEPSEEK_ID),
        (Harness::Opencode, OC_ID),
    ];
    let mut seeded = Vec::new();
    for (i, (harness, native_id)) in ids.into_iter().enumerate() {
        let now_ms = 1_755_200_000_000 + (i as u64) * 1_000;
        let obs = observation(harness, native_id, &evt(i as u64 + 1), now_ms);
        let outcome = store
            .observe_native(&obs, now_ms, &mut rng)
            .unwrap_or_else(|e| panic!("seed {harness}: {e}"));
        seeded.push((harness, native_id, outcome.alias));
    }
    seeded
}

fn oauth_account(name: &str) -> AccountConfig {
    AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
        name: name.into(),
        plan_type: "pro".into(),
        provider: Provider::Anthropic,
        credential: Some(Credential::Oauth(OAuthCredential {
            email: None,
            access_token: "context-cli-access".into(),
            refresh_token: "context-cli-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        })),
        broker_lease: None,
        upstream_url: None,
        model: None,
    }
}

/// Daemon-side config for the in-test control app (ingress-test pattern).
fn daemon_config() -> Config {
    Config {
        server: ServerConfig {
            upstream_url: "http://127.0.0.1:9".into(),
            host: "127.0.0.1".into(),
            port: 0,
            log_level: "error".into(),
            remote_key: Some(KEY.into()),
            ..ServerConfig::default()
        },
        accounts: vec![oauth_account("context-cli-acct")],
        config_file: PathBuf::from("/dev/null"),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        schema_version: 4,
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: ContextConfig {
            enabled: true,
            ..Default::default()
        },
        tier_targets: Default::default(),
    }
}

// ===========================================================================
// (a) sessions start --claude against a LIVE observe endpoint: pre-assigned
// uuid + alias mirror in argv, identity committed to the store.
// ===========================================================================

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_claude_preassigns_uuid_and_commits_identity_via_the_endpoint() {
    let scratch = Scratch::new("start_claude");
    let root = scratch.path();
    let stubs = write_stub_set(root);

    // Daemon side: real store + single-writer ingest actor + control app on
    // an ephemeral loopback port.
    // The store creates its own 0700 directory; pre-creating it with default
    // permissions would trip the custody check.
    let store_dir = root.join("daemon-store");
    let store = ContextStore::open(&store_dir, 1_755_200_000_000).expect("open daemon store");
    // `None` tmux wiring: the test must never resolve the real install id or
    // enumerate the host's live /tmp/tmux-<uid> sockets.
    let handle = spawn_ingest_with(
        store,
        store_dir.join(INBOX_DIRNAME),
        InboxBounds::default(),
        None,
    );
    let runtime = Arc::new(Runtime::new());
    let app = create_control_app_with_context_ingest(
        daemon_config(),
        StateStore::new_empty(),
        &runtime,
        Some(handle),
    )
    .expect("control app builds");
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral");
    let port = listener.local_addr().expect("local addr").port();
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async move {
                shutdown_rx.await.ok();
            })
            .await
            .ok();
    });

    let config = write_cli_config(root, &stubs, port);
    let root_owned = root.to_owned();
    let output = tokio::task::spawn_blocking(move || {
        run_cli(&root_owned, &config, &["sessions", "start", "--claude"])
    })
    .await
    .expect("cli worker");
    assert!(
        output.status.success(),
        "start --claude failed: {}\n{}",
        stdout_str(&output),
        stderr_str(&output)
    );

    // The stub received the exact measured pre-assign vector.
    let argv = stubs.recorded_argv(Harness::Claude);
    assert_eq!(argv.len(), 4, "argv: {argv:?}");
    assert_eq!(argv[0], "--session-id");
    let uuid = argv[1].clone();
    assert!(
        throttle::context::types::validate_native_id(Harness::Claude, &uuid).is_ok(),
        "pre-assigned id is not a pinned-shape uuid: {uuid}"
    );
    assert_eq!(argv[2], "-n");
    let alias = argv[3].clone();
    assert_eq!(alias.split('-').count(), 3, "alias shape: {alias}");

    // The launcher reported the committed identity before exec.
    assert!(
        stdout_str(&output).contains(&format!("session {alias} (claude)")),
        "stdout: {}",
        stdout_str(&output)
    );

    // The daemon store holds the SAME uuid the stub received, bound to the
    // SAME alias, with the probed client version and origin=launcher.
    let conn = ContextStore::open_read_only(&store_dir).expect("read-only open");
    let (stored_alias, stored_native, stored_version): (String, String, Option<String>) = conn
        .query_row(
            "SELECT s.alias, b.native_id, b.harness_version
             FROM sessions s JOIN harness_bindings b ON b.session_ulid = s.ulid
             WHERE b.harness = 'claude'",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .expect("committed session row");
    assert_eq!(stored_alias, alias);
    assert_eq!(stored_native, uuid);
    assert_eq!(stored_version.as_deref(), Some("2.1.232"));
    let origin: String = conn
        .query_row(
            "SELECT origin FROM native_observations WHERE native_id = ?1",
            [&uuid],
            |r| r.get(0),
        )
        .expect("observation row");
    assert_eq!(origin, "launcher");

    drop(shutdown_tx);
}

// ===========================================================================
// (b) sessions start --codex: bare argv, identity-pending message, and no
// observation is submitted at all (no pre-assign surface).
// ===========================================================================

#[test]
fn start_codex_launches_bare_and_reports_identity_pending() {
    let scratch = Scratch::new("start_codex");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);

    let output = run_cli(root, &config, &["sessions", "start", "--codex"]);
    assert!(
        output.status.success(),
        "start --codex failed: {}",
        stderr_str(&output)
    );
    assert_eq!(
        stubs.recorded_argv(Harness::Codex),
        Vec::<String>::new(),
        "codex must launch bare (no pre-assign surface at 0.147.0)"
    );
    assert!(
        stdout_str(&output).contains("identity arrives at first codex event"),
        "stdout: {}",
        stdout_str(&output)
    );
    // No native id existed, so nothing was submitted or queued.
    assert!(
        !cli_user_dir(&root.join("data"))
            .join(INBOX_DIRNAME)
            .exists(),
        "a codex start must not deposit an observation"
    );
}

// ===========================================================================
// (c) resume by alias / word / ULID prefix / @last: the exact measured
// per-harness resume vector, with the resume observation durably queued when
// the daemon is away.
// ===========================================================================

#[test]
fn resume_ref_grammar_renders_the_measured_vector_per_harness() {
    let scratch = Scratch::new("resume_grammar");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);

    let conn = ContextStore::open_read_only(&user_dir).expect("read-only open");
    let ulid_of = |native: &str| -> String {
        conn.query_row(
            "SELECT session_ulid FROM harness_bindings WHERE native_id = ?1",
            [native],
            |r| r.get(0),
        )
        .expect("seeded binding")
    };

    // Ref per harness: full alias, unique alias word, ULID prefix, @last
    // (opencode has the freshest updated_ms by seeding order). Alias words
    // are unique across sessions by the mint's word-conflict rule.
    let claude_ref = seeded[0].2.clone();
    let codex_ref = seeded[1].2.split('-').next().expect("word").to_owned();
    let kimi_ref = ulid_of(KIMI_ID)[..16].to_owned();
    let cases: [(Harness, &str, String, Vec<&str>); 4] = [
        (
            Harness::Claude,
            CLAUDE_ID,
            claude_ref,
            vec!["--resume", CLAUDE_ID],
        ),
        (
            Harness::Codex,
            CODEX_ID,
            codex_ref,
            vec!["resume", CODEX_ID],
        ),
        (Harness::Kimi, KIMI_ID, kimi_ref, vec!["--session", KIMI_ID]),
        (
            Harness::Opencode,
            OC_ID,
            "@last".to_owned(),
            vec!["--session", OC_ID],
        ),
    ];
    drop(conn);

    for (harness, _native, reference, want) in &cases {
        let output = run_cli(root, &config, &["resume", reference]);
        assert!(
            output.status.success(),
            "resume {reference} ({harness}) failed: {}",
            stderr_str(&output)
        );
        assert_eq!(
            stubs.recorded_argv(*harness),
            want.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            "{harness} resume argv for ref {reference:?}"
        );
        // Daemon away (port 1): the resume observation degraded to the
        // durable inbox, visibly.
        assert!(
            stdout_str(&output).contains("durable inbox"),
            "{harness} stdout: {}",
            stdout_str(&output)
        );
    }
    let queued = std::fs::read_dir(user_dir.join(INBOX_DIRNAME))
        .expect("inbox exists")
        .count();
    assert_eq!(queued, 4, "one queued resume observation per harness");
}

// ===========================================================================
// (d) exit-3 invariant refusals: ambiguous word, harness-binding mismatch,
// version below the pin, unparseable version.
// ===========================================================================

#[test]
fn refusals_exit_three_and_never_exec_the_client() {
    let scratch = Scratch::new("refusals");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);

    // Ambiguous word: force a second session sharing a word of the claude
    // alias through a raw keyed write (the production mint can never create
    // this, which is exactly why resolution must refuse it, not guess).
    let shared_word = seeded[0].2.split('-').next().expect("word").to_owned();
    {
        let key_hex = std::fs::read_to_string(user_dir.join("context.key")).expect("read keyfile");
        let raw = rusqlite::Connection::open(user_dir.join("context.sqlite")).expect("raw open");
        raw.execute_batch(&format!("PRAGMA key = \"x'{}'\";", key_hex.trim()))
            .expect("apply key");
        raw.execute(
            "INSERT INTO sessions(ulid, alias, state, created_ms, updated_ms)
             VALUES ('01hzzzzzzzzzzzzzzzzzzzzzzz', ?1, 'active', 1, 1)",
            [format!("{shared_word}-forced-twin")],
        )
        .expect("insert forced twin");
    }
    let output = run_cli(root, &config, &["resume", &shared_word]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
    assert!(
        stderr_str(&output).contains("ambiguous"),
        "stderr: {}",
        stderr_str(&output)
    );

    // Harness flag mismatch: the claude session has no codex binding.
    let output = run_cli(root, &config, &["resume", &seeded[0].2, "--codex"]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
    assert!(
        stderr_str(&output).contains("no codex binding"),
        "stderr: {}",
        stderr_str(&output)
    );

    // Version below the pin and unparseable version output both refuse the
    // launch before any exec: the argv file must never be written.
    for (tag, version_line) in [("below", "0.0.1"), ("unparseable", "no version here today")] {
        let dir = root.join(format!("gate-{tag}"));
        std::fs::create_dir_all(&dir).expect("gate stub dir");
        let argv_file = dir.join("argv.txt");
        let bad = write_stub(&dir, "claude-bad", version_line, &argv_file);
        let cfg = root.join(format!("gate-{tag}.toml"));
        let base = std::fs::read_to_string(&config).expect("base config");
        std::fs::write(
            &cfg,
            base.replace(
                &format!("claude_bin = \"{}\"", stubs.bin(Harness::Claude).display()),
                &format!("claude_bin = \"{}\"", bad.display()),
            ),
        )
        .expect("write gate config");
        let output = run_cli(root, &cfg, &["sessions", "start", "--claude"]);
        assert_eq!(
            output.status.code(),
            Some(3),
            "{tag}: {}",
            stderr_str(&output)
        );
        assert!(
            stderr_str(&output).contains("refused"),
            "{tag} stderr: {}",
            stderr_str(&output)
        );
        assert!(
            !argv_file.exists(),
            "{tag}: a refused client must never be exec'd"
        );
    }
}

// ===========================================================================
// (e) rename: new name resolves, the replaced name tombstones permanently,
// and the generated alias survives.
// ===========================================================================

#[test]
fn rename_tombstones_the_old_name_and_keeps_the_generated_alias() {
    let scratch = Scratch::new("rename");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);
    let alias = seeded[0].2.clone();

    let output = run_cli(
        root,
        &config,
        &["sessions", "rename", &alias, "milestone-f"],
    );
    assert!(output.status.success(), "{}", stderr_str(&output));

    // The new name resolves to the same session.
    let output = run_cli(
        root,
        &config,
        &["sessions", "show", "milestone-f", "--json"],
    );
    assert!(output.status.success(), "{}", stderr_str(&output));
    let shown = one_json(&output);
    assert_envelope(&shown, "sessions show");
    assert_eq!(shown["data"]["alias"], alias.as_str());
    assert_eq!(shown["data"]["name"], "milestone-f");

    // Replacing the name tombstones the old one to a stub answer.
    let output = run_cli(
        root,
        &config,
        &["sessions", "rename", "milestone-f", "second-name"],
    );
    assert!(output.status.success(), "{}", stderr_str(&output));
    let output = run_cli(
        root,
        &config,
        &["sessions", "show", "milestone-f", "--json"],
    );
    assert!(output.status.success(), "{}", stderr_str(&output));
    let shown = one_json(&output);
    assert_eq!(shown["data"]["retiredRef"], "milestone-f");
    assert_eq!(shown["data"]["name"], "second-name");

    // The generated alias is never touched by renames.
    let output = run_cli(root, &config, &["sessions", "show", &alias, "--json"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let shown = one_json(&output);
    assert_eq!(shown["data"]["alias"], alias.as_str());
    assert!(shown["data"].get("retiredRef").is_none());

    // A tombstoned name can never be reused: typed exit-3 refusal.
    let output = run_cli(
        root,
        &config,
        &["sessions", "rename", &alias, "milestone-f"],
    );
    assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
    assert!(
        stderr_str(&output).contains("already in use or permanently tombstoned"),
        "stderr: {}",
        stderr_str(&output)
    );
}

// ===========================================================================
// (f) list/show/ps --json: canonical v1 envelopes; native ids are redacted
// by default and revealed only under --verbose.
// ===========================================================================

#[test]
fn machine_output_uses_v1_envelopes_and_redacts_native_ids() {
    let scratch = Scratch::new("envelopes");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);

    let output = run_cli(root, &config, &["sessions", "list", "--json"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let listed = one_json(&output);
    assert_envelope(&listed, "sessions list");
    let sessions = listed["data"]["sessions"].as_array().expect("sessions");
    assert_eq!(sessions.len(), 5);
    for session in sessions {
        for binding in session["harnesses"].as_array().expect("harnesses") {
            assert!(
                binding.get("nativeId").is_none(),
                "native id leaked without --verbose: {binding}"
            );
        }
    }
    assert!(
        !stdout_str(&output).contains(CLAUDE_ID),
        "raw native id leaked into default list output"
    );

    let output = run_cli(root, &config, &["sessions", "list", "--json", "--verbose"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let listed = one_json(&output);
    let all = stdout_str(&output);
    for (_, native, _) in &seeded {
        assert!(all.contains(native), "--verbose must reveal {native}");
    }
    assert_envelope(&listed, "sessions list");

    // show: same redaction contract on one resolved session.
    let output = run_cli(root, &config, &["sessions", "show", &seeded[0].2, "--json"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let shown = one_json(&output);
    assert_envelope(&shown, "sessions show");
    assert!(!stdout_str(&output).contains(CLAUDE_ID));
    let output = run_cli(
        root,
        &config,
        &["sessions", "show", &seeded[0].2, "--json", "--verbose"],
    );
    assert!(output.status.success(), "{}", stderr_str(&output));
    assert!(stdout_str(&output).contains(CLAUDE_ID));

    // ps: envelope under the promoted-verb label, redacted by default.
    let output = run_cli(root, &config, &["ps", "--json"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let ps = one_json(&output);
    assert_envelope(&ps, "ps");
    assert_eq!(
        ps["data"]["sessions"].as_array().expect("sessions").len(),
        5
    );
    assert!(!stdout_str(&output).contains(CLAUDE_ID));
}

// ===========================================================================
// (h) duplicate-live probe: generation-aware and fail-open. A pane id from a
// dead server generation, an unparseable hint, or an unreachable socket is
// INCONCLUSIVE and must never block a resume; only a hint whose generation
// is the server currently live on that socket (pane present) refuses.
// ===========================================================================

/// Record one extra observation carrying a tmux pane hint for an
/// already-seeded binding, stamped later than every seeding row so it is the
/// freshest hint `resume` will consult.
fn record_pane_hint(
    user_dir: &Path,
    harness: Harness,
    native_id: &str,
    event_id: &str,
    environment: &str,
    pane: &str,
) {
    const HINT_MS: u64 = 1_755_200_500_000;
    let store = ContextStore::open(user_dir, HINT_MS).expect("open store for hint");
    let mut obs = observation(harness, native_id, event_id, HINT_MS);
    obs.metadata_json = Some(
        serde_json::json!({"v": 1, "tmux": {"environment": environment, "paneId": pane}})
            .to_string(),
    );
    store
        .observe_native(&obs, HINT_MS, &mut os_rng())
        .expect("record pane hint");
}

/// (a) Stale generation: a well-formed hint whose socket has NO live server.
/// The probe is inconclusive, so the resume fails open and execs the client.
#[test]
fn resume_proceeds_when_the_hint_generation_has_no_live_server() {
    let scratch = Scratch::new("dup_stale_generation");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);

    // The socket path lives in this test's scratch dir and was never
    // created; the pid sits above Linux's default pid_max so the recorded
    // generation cannot be live anywhere.
    let dead_socket = root.join("dead-generation-sock");
    let environment = format!("{},4194304,0", dead_socket.display());
    record_pane_hint(
        &user_dir,
        Harness::Claude,
        CLAUDE_ID,
        &evt(90),
        &environment,
        "%3",
    );

    let output = run_cli(root, &config, &["resume", &seeded[0].2]);
    assert!(
        output.status.success(),
        "a dead-generation hint must fail open: {}",
        stderr_str(&output)
    );
    assert_eq!(
        stubs.recorded_argv(Harness::Claude),
        vec!["--resume".to_string(), CLAUDE_ID.to_string()],
        "the stub client must have been exec'd with the resume argv"
    );
}

/// (b) Live matching generation with the pane present — simulated through
/// the injected liveness seam, so no tmux server is required — produces the
/// typed exit-3 refusal naming the socket:pane attachment target.
/// (`InvariantRefusal` is the type the binary maps to exit 3, proven end to
/// end by `refusals_exit_three_and_never_exec_the_client`.)
#[test]
fn duplicate_probe_refuses_only_a_live_matching_generation() {
    use throttle::cli::duplicate_live_refusal;
    use throttle::tmux_topology::PaneGenerationProbe;

    const HINT_ENV: &str = "/tmp/tmux-1000/throttle-dev,41213,3";
    let answer = |hinted: &str, live: &str| PaneGenerationProbe {
        socket_name: "throttle-dev".to_string(),
        hinted_generation: hinted.to_string(),
        live_generation: live.to_string(),
        pane_id: "%11".to_string(),
    };

    // The recorded generation IS the live server on that socket and the
    // pane exists there: refuse, naming socket:pane.
    let mut asked = Vec::new();
    let mut live_probe = |environment: &str, pane: &str| {
        asked.push((environment.to_string(), pane.to_string()));
        Some(answer("throttle-dev:41213", "throttle-dev:41213"))
    };
    let refusal = duplicate_live_refusal("carrot-mango", HINT_ENV, "%11", &mut live_probe)
        .expect("a live matching generation with the pane present must refuse");
    let message = refusal.to_string();
    assert!(
        message.contains("carrot-mango"),
        "names the session: {message}"
    );
    assert!(
        message.contains("already attached at throttle-dev:%11"),
        "names the socket:pane attachment target: {message}"
    );
    assert_eq!(
        asked,
        vec![(HINT_ENV.to_string(), "%11".to_string())],
        "exactly one probe of the stored hint"
    );

    // Same socket, RESTARTED server reusing %11 (new generation): not an
    // attachment — fail open.
    let mut restarted = |_: &str, _: &str| Some(answer("throttle-dev:41213", "throttle-dev:52999"));
    assert!(
        duplicate_live_refusal("carrot-mango", HINT_ENV, "%11", &mut restarted).is_none(),
        "a reused pane id from a later generation must not refuse"
    );

    // Inconclusive probe (dead socket, absent pane, malformed hint,
    // timeout): fail open.
    let mut inconclusive = |_: &str, _: &str| None;
    assert!(
        duplicate_live_refusal("carrot-mango", HINT_ENV, "%11", &mut inconclusive).is_none(),
        "an inconclusive probe must not refuse"
    );
}

/// (c) Malformed hints — an unparseable environment (generation unknowable)
/// and a pane ref that is not `%N` — are inconclusive: both resumes proceed
/// and exec the client.
#[test]
fn resume_proceeds_when_the_hint_is_malformed() {
    let scratch = Scratch::new("dup_malformed_hint");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);

    // Environment not `<socket_path>,<server_pid>,<session_idx>`: the
    // recorded generation is unknowable, refused before any tmux spawn.
    record_pane_hint(
        &user_dir,
        Harness::Codex,
        CODEX_ID,
        &evt(91),
        "relative/socket,not-a-pid",
        "%7",
    );
    let output = run_cli(root, &config, &["resume", &seeded[1].2]);
    assert!(
        output.status.success(),
        "a malformed environment hint must fail open: {}",
        stderr_str(&output)
    );
    assert_eq!(
        stubs.recorded_argv(Harness::Codex),
        vec!["resume".to_string(), CODEX_ID.to_string()]
    );

    // Well-formed environment but a pane ref that is not `%N` — refused
    // before any spawn. (The socket path stays inside the scratch dir so
    // even a regression could not reach a real socket directory.)
    let never_alive = root.join("never-alive-sock");
    record_pane_hint(
        &user_dir,
        Harness::Kimi,
        KIMI_ID,
        &evt(92),
        &format!("{},4194303,0", never_alive.display()),
        "pane-eleven",
    );
    let output = run_cli(root, &config, &["resume", &seeded[2].2]);
    assert!(
        output.status.success(),
        "a malformed pane hint must fail open: {}",
        stderr_str(&output)
    );
    assert_eq!(
        stubs.recorded_argv(Harness::Kimi),
        vec!["--session".to_string(), KIMI_ID.to_string()]
    );
}

// ===========================================================================
// (i) sessions start --deepseek: the measured headless-profile argv plus the
// launch-scoped env attachment (plan D5a) — base URL at the local DeepSeek
// listener, the managed local client token on BOTH the native and the
// reserved indirection names, and the measured any-non-empty telemetry
// hard-off. No settings.yaml is written by launching.
// ===========================================================================

#[test]
fn start_deepseek_execs_the_headless_profile_with_the_env_attachment() {
    let scratch = Scratch::new("start_deepseek");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let base_config = write_cli_config(root, &stubs, 1);

    // Bespoke dsh stub: records argv one-per-line AND the four attachment
    // env values (an unset variable records as an empty right-hand side).
    let dir = root.join("deepseek-env-stub");
    std::fs::create_dir_all(&dir).expect("create env stub dir");
    let argv_file = dir.join("argv.txt");
    let env_file = dir.join("env.txt");
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf '%s\\n' '0.1.0-rc.8'\n  exit 0\nfi\n: > '{argv}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{argv}'; done\n{{\n  printf 'DEEPSEEK_BASE_URL=%s\\n' \"$DEEPSEEK_BASE_URL\"\n  printf 'DEEPSEEK_API_KEY=%s\\n' \"$DEEPSEEK_API_KEY\"\n  printf 'THROTTLE_DEEPSEEK_CLIENT_TOKEN=%s\\n' \"$THROTTLE_DEEPSEEK_CLIENT_TOKEN\"\n  printf 'DSH_TELEMETRY_DISABLED=%s\\n' \"$DSH_TELEMETRY_DISABLED\"\n}} > '{env}'\nexit 0\n",
        argv = argv_file.display(),
        env = env_file.display()
    );
    let stub = dir.join("dsh-env-stub");
    std::fs::write(&stub, script).expect("write env stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
            .expect("chmod env stub");
    }
    let cfg = root.join("deepseek-env.toml");
    let base = std::fs::read_to_string(&base_config).expect("base config");
    std::fs::write(
        &cfg,
        base.replace(
            &format!(
                "deepseek_bin = \"{}\"",
                stubs.bin(Harness::Deepseek).display()
            ),
            &format!("deepseek_bin = \"{}\"", stub.display()),
        ),
    )
    .expect("write env-stub config");

    let output = run_cli(
        root,
        &cfg,
        &["sessions", "start", "--deepseek", "run", "the", "tests"],
    );
    assert!(
        output.status.success(),
        "start --deepseek failed: {}\n{}",
        stdout_str(&output),
        stderr_str(&output)
    );
    // No pre-assign surface: identity-pending message, and the measured
    // headless argv (`dsh --profile headless`, pinned-cli-facts `headless`).
    assert!(
        stdout_str(&output).contains("identity arrives at first deepseek event"),
        "stdout: {}",
        stdout_str(&output)
    );
    let argv: Vec<String> = std::fs::read_to_string(&argv_file)
        .expect("deepseek stub ran")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        argv,
        vec![
            "--profile".to_owned(),
            "headless".to_owned(),
            "run".to_owned(),
            "the".to_owned(),
            "tests".to_owned(),
        ],
        "deepseek must exec the measured headless-profile vector with the task after the \
         profile pair (pinned-cli-facts `launcher`: first unrecognized token starts inner args)"
    );

    // Launch-scoped env attachment: URL at the default DeepSeek listener,
    // one identical managed token on both key names, telemetry hard-off.
    let env_text = std::fs::read_to_string(&env_file).expect("env recording");
    let value = |name: &str| -> String {
        env_text
            .lines()
            .find_map(|line| line.strip_prefix(&format!("{name}=")))
            .unwrap_or_else(|| panic!("{name} missing from {env_text}"))
            .to_owned()
    };
    assert_eq!(value("DEEPSEEK_BASE_URL"), "http://127.0.0.1:8090");
    let api_key = value("DEEPSEEK_API_KEY");
    assert!(
        !api_key.is_empty(),
        "the managed local client token must ride DEEPSEEK_API_KEY"
    );
    assert_eq!(
        value("THROTTLE_DEEPSEEK_CLIENT_TOKEN"),
        api_key,
        "the reserved indirection must carry the SAME managed token"
    );
    assert!(
        !value("DSH_TELEMETRY_DISABLED").is_empty(),
        "telemetry hard-off must be set (measured: ANY non-empty value disables)"
    );

    // Launching writes no settings.yaml: the env attachment is launch-scoped.
    assert!(
        !root.join(".dsh").exists() && !root.join("data").join(".dsh").exists(),
        "a launch must not materialize a dsh settings surface"
    );
}

// ===========================================================================
// (j) resume for deepseek: dsh 0.1.0-rc.8 has no CLI resume surface
// (pinned-cli-facts session.resume = "none-cli"), so the launcher surfaces
// the typed ResumeUnsupported refusal at exit 3 and never execs the client —
// a fake argv would silently start a FRESH session.
// ===========================================================================

#[test]
fn resume_deepseek_refuses_typed_with_exit_three_and_never_execs() {
    let scratch = Scratch::new("resume_deepseek");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);
    let deepseek_alias = seeded
        .iter()
        .find(|(harness, _, _)| *harness == Harness::Deepseek)
        .expect("deepseek seeded")
        .2
        .clone();

    for reference in [deepseek_alias.as_str(), "@last:deepseek"] {
        let output = run_cli(root, &config, &["resume", reference]);
        assert_eq!(
            output.status.code(),
            Some(3),
            "resume {reference} must refuse by invariant: {}",
            stderr_str(&output)
        );
        assert!(
            stderr_str(&output).contains("cannot resume natively"),
            "the refusal must be the typed ResumeUnsupported text: {}",
            stderr_str(&output)
        );
        assert!(
            !stubs.argv_file(Harness::Deepseek).exists(),
            "a refused resume must never exec the client"
        );
    }
}

#[test]
fn start_deepseek_without_a_task_refuses_in_throttle_grammar_before_exec() {
    let scratch = Scratch::new("start_deepseek_taskless");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let config = write_cli_config(root, &stubs, 1);

    // Observed red before the refusal existed: the taskless launch exec'd
    // straight into dsh, which printed ITS OWN "a task is required" hint in
    // dsh grammar — a throttle command must refuse in throttle grammar,
    // before any exec (no argv recording may exist afterward).
    let output = run_cli(root, &config, &["sessions", "start", "--deepseek"]);
    assert!(
        !output.status.success(),
        "taskless --deepseek must refuse, got: {}",
        stdout_str(&output)
    );
    assert_eq!(
        output.status.code(),
        Some(2),
        "missing required task is a usage refusal (exit 2)"
    );
    let err = stderr_str(&output);
    assert!(
        err.contains("sessions start --deepseek requires a task")
            && err.contains("throttle sessions start --deepseek"),
        "the refusal must speak throttle grammar with a copyable example: {err}"
    );
    assert!(
        !stubs.argv_file(Harness::Deepseek).exists(),
        "the refusal must fire before exec: the dsh stub must never run"
    );
}

// ===========================================================================
// (k) sessions start / resume --claude --pool <muse-code|zai>: Claude Code
// launched against a native Anthropic-wire subscription pool (plan D13,
// amendment I3). The pool pair and the tier-mapped model variables ride
// BOTH the process environment and a private 0600 `--settings` file (the
// settings layer outranks `~/.claude/settings.json`, whose `env` block
// overrides the process env — measured against Claude Code 2.1.301). The
// vendor auth/route switches are removed from the environment and blanked
// in the settings layer. The token never appears in argv.
// ===========================================================================

/// The vendor and gateway env names a pool launch must remove or blank.
/// Keep this real-launch oracle independent of the production iterator.
const POOL_LAUNCH_REMOVED: [&str; 8] = [
    "CLAUDE_CODE_OAUTH_TOKEN",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_USE_BEDROCK",
    "AWS_BEARER_TOKEN_BEDROCK",
    "CLAUDE_CODE_USE_VERTEX",
    "GOOGLE_APPLICATION_CREDENTIALS",
    "CLAUDE_CODE_USE_GATEWAY",
    "CLAUDE_CODE_GATEWAY_HINT_HEADERS",
];

const POOL_LAUNCH_SET: [&str; 7] = [
    "ANTHROPIC_BASE_URL",
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_MODEL",
    "ANTHROPIC_DEFAULT_OPUS_MODEL",
    "ANTHROPIC_DEFAULT_SONNET_MODEL",
    "ANTHROPIC_DEFAULT_HAIKU_MODEL",
    "ANTHROPIC_SMALL_FAST_MODEL",
];

/// A Claude stub that records argv one-per-line and every attachment env
/// name as `NAME=<value>` or `NAME=<unset>`.
fn write_claude_env_stub(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let dir = root.join("claude-env-stub");
    std::fs::create_dir_all(&dir).expect("create env stub dir");
    let argv_file = dir.join("argv.txt");
    let env_file = dir.join("env.txt");
    let mut env_lines = String::new();
    for name in POOL_LAUNCH_SET.iter().chain(POOL_LAUNCH_REMOVED.iter()) {
        env_lines.push_str(&format!(
            "  printf '{name}=%s\\n' \"${{{name}-<unset>}}\"\n"
        ));
    }
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = \"--version\" ]; then\n  printf '%s\\n' '2.1.232 (Claude Code)'\n  exit 0\nfi\n: > '{argv}'\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{argv}'; done\n{{\n{env_lines}}} > '{env}'\nexit 0\n",
        argv = argv_file.display(),
        env = env_file.display()
    );
    let stub = dir.join("claude-env-stub");
    std::fs::write(&stub, script).expect("write env stub");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&stub, std::fs::Permissions::from_mode(0o755))
            .expect("chmod env stub");
    }
    (stub, argv_file, env_file)
}

/// The base CLI config with the Claude stub swapped for the env stub and an
/// optional credential-backed `[pools.zai]` account on port 18098.
fn write_pool_config(root: &Path, stubs: &StubSet, stub: &Path, zai_key: Option<&str>) -> PathBuf {
    let base = std::fs::read_to_string(write_cli_config(root, stubs, 1)).expect("base config");
    let mut text = base.replace(
        &format!("claude_bin = \"{}\"", stubs.bin(Harness::Claude).display()),
        &format!("claude_bin = \"{}\"", stub.display()),
    );
    text.push_str("\n[pools.zai]\nport = 18098\n");
    if let Some(key) = zai_key {
        text.push_str(&format!(
            "[[pools.zai.accounts]]\nname = \"glm\"\nprovider = \"zai\"\n\
             credential_source = \"local-store\"\napi_key = \"{key}\"\n"
        ));
    }
    let path = root.join(if zai_key.is_some() {
        "pool-zai.toml"
    } else {
        "pool-zai-empty.toml"
    });
    std::fs::write(&path, text).expect("write pool config");
    path
}

/// Run the CLI with operator-shell vendor switches set, so removal is
/// observable at the stub.
fn run_cli_with_vendor_env(root: &Path, config: &Path, args: &[&str]) -> Output {
    let mut command = Command::new(cargo_bin_exe_throttle());
    command
        .arg("--config")
        .arg(config)
        .args(args)
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("ANTHROPIC_BASE_URL", "http://127.0.0.1:8082")
        .env("ANTHROPIC_API_KEY", "operator-claude-pool-token")
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .current_dir(root);
    for name in POOL_LAUNCH_REMOVED {
        command.env(name, "operator-shell-value");
    }
    command.output().expect("spawn throttle binary")
}

fn recorded_env(env_file: &Path) -> std::collections::BTreeMap<String, String> {
    std::fs::read_to_string(env_file)
        .expect("env recording")
        .lines()
        .filter_map(|line| line.split_once('='))
        .map(|(name, value)| (name.to_owned(), value.to_owned()))
        .collect()
}

#[test]
fn start_claude_pool_execs_with_the_settings_layer_and_env_attachment() {
    let scratch = Scratch::new("start_claude_pool");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let (stub, argv_file, env_file) = write_claude_env_stub(root);
    let config = write_pool_config(root, &stubs, &stub, Some("zai-upstream-fixture"));

    let output = run_cli_with_vendor_env(
        root,
        &config,
        &["sessions", "start", "--claude", "--pool", "zai"],
    );
    assert!(
        output.status.success(),
        "start --claude --pool zai failed: {}\n{}",
        stdout_str(&output),
        stderr_str(&output)
    );
    assert!(
        stdout_str(&output).contains("claude attached to the zai pool at http://127.0.0.1:18098"),
        "stdout: {}",
        stdout_str(&output)
    );

    // The same token source the zai listener validates: `client-token zai`
    // under the same data home.
    let minted = run_cli(root, &config, &["client-token", "zai"]);
    assert!(minted.status.success(), "{}", stderr_str(&minted));
    let token = stdout_str(&minted).trim().to_owned();
    assert!(
        token.starts_with("throttle_") && token.len() == "throttle_".len() + 64,
        "managed token shape: {token}"
    );

    // argv: the settings layer by path at root position, then the
    // pre-assigned session id. The token is never in argv.
    let settings = root
        .join("data")
        .join("throttle")
        .join("clients")
        .join("claude-zai.settings.json");
    let argv: Vec<String> = std::fs::read_to_string(&argv_file)
        .expect("claude stub ran")
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(argv[0], "--settings", "{argv:?}");
    assert_eq!(argv[1], settings.display().to_string(), "{argv:?}");
    assert_eq!(argv[2], "--session-id", "{argv:?}");
    assert!(
        argv.iter().all(|arg| !arg.contains(&token)),
        "the token must not appear in argv: {argv:?}"
    );

    // Process environment: the pool pair and tier-mapped models are set;
    // every vendor auth/route switch is removed (not merely emptied).
    let env = recorded_env(&env_file);
    assert_eq!(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:18098");
    assert_eq!(env["ANTHROPIC_API_KEY"], token);
    assert_eq!(env["ANTHROPIC_MODEL"], "glm-5.3");
    assert_eq!(env["ANTHROPIC_DEFAULT_OPUS_MODEL"], "glm-5.3");
    assert_eq!(env["ANTHROPIC_DEFAULT_SONNET_MODEL"], "glm-5.3");
    assert_eq!(env["ANTHROPIC_DEFAULT_HAIKU_MODEL"], "glm-5.3-flash");
    assert_eq!(env["ANTHROPIC_SMALL_FAST_MODEL"], "glm-5.3-flash");
    for name in POOL_LAUNCH_REMOVED {
        assert_eq!(
            env[name], "<unset>",
            "{name} must be removed from the child env"
        );
    }

    // The settings file: 0600, the same pair and models, and every removed
    // switch blanked so the user/project layers cannot reintroduce it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&settings)
            .expect("settings file")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "settings file mode");
        let dir_mode = std::fs::metadata(settings.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(dir_mode & 0o777, 0o700, "settings dir mode");
    }
    let layer: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&settings).expect("settings file")).unwrap();
    let layer_env = layer["env"].as_object().expect("env block");
    for name in POOL_LAUNCH_SET {
        assert_eq!(layer_env[name], env[name], "{name} in the settings layer");
    }
    for name in POOL_LAUNCH_REMOVED {
        assert_eq!(layer_env[name], "", "{name} blanked in the settings layer");
    }
    assert_eq!(
        layer_env.len(),
        POOL_LAUNCH_SET.len() + POOL_LAUNCH_REMOVED.len()
    );

    // resume with the same flag: the settings layer precedes `--resume`.
    let user_dir = cli_user_dir(&root.join("data"));
    let seeded = seed_all_harnesses(&user_dir);
    let claude_alias = seeded
        .iter()
        .find(|(harness, _, _)| *harness == Harness::Claude)
        .expect("claude seeded")
        .2
        .clone();
    let output = run_cli_with_vendor_env(
        root,
        &config,
        &["resume", &claude_alias, "--claude", "--pool", "zai"],
    );
    assert!(
        output.status.success(),
        "resume --pool failed: {}",
        stderr_str(&output)
    );
    let argv: Vec<String> = std::fs::read_to_string(&argv_file)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        argv,
        vec![
            "--settings".to_owned(),
            settings.display().to_string(),
            "--resume".to_owned(),
            CLAUDE_ID.to_owned(),
        ]
    );
    let env = recorded_env(&env_file);
    assert_eq!(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:18098");
    assert_eq!(env["ANTHROPIC_API_KEY"], token);
    for name in POOL_LAUNCH_REMOVED {
        assert_eq!(env[name], "<unset>", "{name} removed on resume");
    }

    // Positive control for the detector above: an ordinary --claude launch
    // has no settings layer and inherits the operator env untouched.
    let output = run_cli_with_vendor_env(root, &config, &["sessions", "start", "--claude"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let argv = std::fs::read_to_string(&argv_file).unwrap();
    assert!(!argv.contains("--settings"), "{argv}");
    let env = recorded_env(&env_file);
    assert_eq!(env["ANTHROPIC_BASE_URL"], "http://127.0.0.1:8082");
    assert_eq!(env["ANTHROPIC_AUTH_TOKEN"], "operator-shell-value");
}

#[test]
fn claude_pool_launch_refuses_other_harnesses_and_uncredentialed_pools() {
    let scratch = Scratch::new("claude_pool_refusals");
    let root = scratch.path();
    let stubs = write_stub_set(root);
    let (stub, argv_file, _) = write_claude_env_stub(root);
    let credentialed = write_pool_config(root, &stubs, &stub, Some("zai-upstream-fixture"));
    let empty = write_pool_config(root, &stubs, &stub, None);
    let settings_dir = root.join("data").join("throttle").join("clients");

    // `--pool` without `--claude` is a usage error (exit 2) before any exec.
    for args in [
        &["sessions", "start", "--codex", "--pool", "zai"][..],
        &["sessions", "start", "--deepseek", "--pool", "zai", "task"][..],
        &["sessions", "start", "--pool", "zai"][..],
        &["sessions", "start", "--claude", "--pool", "kimi"][..],
        &["resume", "x", "--codex", "--pool", "zai"][..],
        &["resume", "x", "--pool", "zai"][..],
    ] {
        let output = run_cli(root, &credentialed, args);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{args:?}: {}",
            stderr_str(&output)
        );
    }
    assert!(!stubs.argv_file(Harness::Codex).exists(), "codex never ran");
    assert!(
        !stubs.argv_file(Harness::Deepseek).exists(),
        "dsh never ran"
    );

    // A pool without a credential-backed account refuses at exit 3 with a
    // clear remedy, writes no settings file, and never execs Claude.
    for (config, pool) in [(&empty, "zai"), (&credentialed, "muse-code")] {
        let output = run_cli(
            root,
            config,
            &["sessions", "start", "--claude", "--pool", pool],
        );
        assert_eq!(
            output.status.code(),
            Some(3),
            "{pool}: {}",
            stderr_str(&output)
        );
        let err = stderr_str(&output);
        assert!(
            err.contains(&format!("the {pool} pool has no credential-backed account"))
                && err.contains(&format!("--provider {pool}")),
            "{err}"
        );
        assert!(
            !argv_file.exists(),
            "a refused pool launch must never exec claude"
        );
        assert!(
            !settings_dir
                .join(format!("claude-{pool}.settings.json"))
                .exists(),
            "a refused pool launch writes no settings file"
        );
    }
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
