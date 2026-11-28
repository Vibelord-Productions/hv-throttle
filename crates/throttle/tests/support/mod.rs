//! Shared daemon-spawn test harness (Phase 0 Task 5).
//!
//! Compiled into each spawn-based test crate via `mod support;` — it is NOT its
//! own test crate. `#![allow(dead_code)]` because three consumers
//! (daemon lifecycle, reserved capacity, and supervisor gates) each use a different subset and
//! the battery runs clippy `-D warnings`.
//!
//! LINUX-ONLY, BY DESIGN. Every consuming file is gated `#![cfg(target_os =
//! "linux")]`: on macOS `dirs::` ignores `XDG_*`, so a spawned binary would
//! resolve the OPERATOR'S real data dir and `preflight_kill()` (src/main.rs)
//! could SIGKILL the live daemon. CI is ubuntu.
//!
//! ISOLATION CONTRACT (why this can never touch the operator's production
//! daemon on control 19081 / data 8082 / 8083):
//!   * Every spawned daemon runs with `--config <scratch path>` ALWAYS passed.
//!     `daemon_healthy` (src/main.rs) only probes 19081 when config load fails
//!     AND no `--config` was given (`Err(_) if config_override.is_some() =>
//!     return false` is the protective arm). Passing `--config` disarms it.
//!   * `spawn_from` asserts every generated port `!= 19081/8082/8083` before it
//!     starts the child. (Recorded here so a future `daemon_healthy` refactor is
//!     caught in review.)
//!   * `XDG_CONFIG_HOME` / `XDG_DATA_HOME` / `XDG_RUNTIME_DIR` / `HOME` are set
//!     to per-test scratch dirs on the child env, so its pid file, state, and
//!     credentials live only under the scratch tree — `preflight_kill` can only
//!     ever see this test's own daemon.
//!   * The upstream is an in-process loopback mock; the child is pointed at it
//!     with the debug-only `THROTTLE_TEST_UPSTREAM` seam (src/config.rs). No real
//!     provider, no real spend, no production deploy/restart anywhere.
//!   * EGRESS GUARD (Phase-7 C2/L21), the sibling of `FORBIDDEN_PORTS` on the
//!     OUTBOUND side: `spawn_child` refuses to run under a release build at all,
//!     and then reads the child's OWN resolved egress set out of its log
//!     (`throttle-test-egress-audit`, src/config.rs) and refuses to let the test
//!     proceed unless EVERY account — declared or synthesized — resolves a
//!     loopback host. The previous guarantee was a prose comment in one fixture.
#![allow(dead_code)]

/// The recording upstream double for the attempt-carrier proofs (card P2.3).
pub mod recording_upstream;

use std::net::TcpListener as StdTcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::Duration;

use axum::routing::post;
use axum::Router;
use sha2::{Digest, Sha256};

/// Ports the operator's production daemon owns — a spawned test daemon must
/// never bind any of these.
const FORBIDDEN_PORTS: [u16; 3] = [19081, 8082, 8083];

/// How long `spawn_child` waits for the child to publish its egress audit.
/// Config load is the FIRST thing the daemon does and the audit is one atomic
/// `write_all` to an O_APPEND handle, so this is a generous outer bound, not a
/// tuning knob — and it is only ever reached when the audit is truly absent.
const EGRESS_AUDIT_TIMEOUT: Duration = Duration::from_secs(20);

/// Fresh-port bring-up attempts in `spawn_from` before giving up. Cross-binary
/// ephemeral-port steals are rare one-offs; eight independent re-allocations is
/// far beyond any plausible collision streak.
const SPAWN_ATTEMPTS: usize = 8;

/// Health-retry attempts in `respawn`. Respawn reuses the SAME ports by
/// contract (persisted state + config.toml are keyed to them), so it can only
/// retry patiently — it must never re-allocate.
const RESPAWN_ATTEMPTS: usize = 3;

/// How long one bring-up attempt may take to answer `/health`.
const HEALTH_TIMEOUT: Duration = Duration::from_secs(15);

/// Serializes real-daemon bring-up within one test binary.
///
/// The whole port set stays reserved until the child is ready to bind. A
/// concurrent test can still steal a released child port, or CPU-starve boot
/// past the health deadline. Hold this gate through the first `/health` to
/// remove the in-binary hazards; the bounded retry loop absorbs cross-binary
/// steals, with a fresh config/state root for each attempt (BEY-7368).
static SPAWN_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Spawn-time options for [`SpawnedDaemon::spawn_with_opts`].
#[derive(Clone, Default)]
pub struct SpawnOptions {
    /// Point the daemon at an EXTERNAL (test-owned) upstream base URL instead
    /// of starting the built-in in-process mock. No built-in-mock port is
    /// allocated and no built-in mock is started when this is set — the
    /// external upstream (e.g. [`shaped_upstream::shaped_upstream`]) is owned
    /// by the test and survives daemon kill9/respawn.
    pub upstream_url: Option<String>,
    /// Additionally host a SECOND provider family: a `[pools.codex]` pool (one
    /// `openai`-provider account) on its own ephemeral port, pointed at THIS
    /// external test-owned upstream via the debug-only
    /// `THROTTLE_TEST_UPSTREAM_CODEX` seam (src/config.rs) — so a scripted
    /// incident on the claude upstream can never touch the codex control
    /// group's upstream (Phase-7 Task 3).
    pub codex_upstream_url: Option<String>,
    /// Extra TOML spliced into the generated config directly after
    /// `[pools.claude] port = …` and before the account table — e.g. a
    /// `[pools.claude.overflow]` section. Used by the Phase-7 C2 egress
    /// regression to spawn the exact hazardous shape (overflow ENABLED with the
    /// overflow account NOT declared, so config load synthesizes it).
    pub extra_claude_pool_toml: Option<String>,
    /// Extra startup arguments for a real daemon. Tests should normally leave
    /// this empty so they exercise the production default topology.
    pub extra_args: Vec<String>,
    /// Extra environment variables for the child ONLY. Preferred over
    /// `std::env::set_var` in the parent: a process-wide env var is inherited by
    /// every concurrently-spawning daemon in the same test binary, so setting it
    /// in the parent forces the whole file into a single serialized `#[test]`.
    pub extra_env: Vec<(String, String)>,
    /// Start the child from an empty environment before installing the isolated
    /// XDG/HOME, loopback-upstream, audit, telemetry, and `extra_env` values.
    /// Measurement fixtures use this to prevent ambient operator/test settings
    /// from changing runtime topology or work without appearing in the receipt.
    pub clear_env: bool,
    /// Generate a schema-v5 daemon with no generic accounts and one enabled
    /// Anthropic reserved-capacity authority. This is deliberately a narrow
    /// production-topology fixture rather than arbitrary TOML injection: the
    /// common harness still owns every port, HOME/XDG boundary, and child-side
    /// loopback-egress verdict.
    pub reserved_anthropic_only: bool,
    /// Override the reserved-only fixture's booking epoch. `None` preserves
    /// the production-shaped 86,400-second default. This seam is deliberately
    /// rejected for every generic schema-v4 fixture so an expiry test cannot
    /// silently change unrelated daemon topology.
    pub reserved_booking_epoch_secs: Option<u64>,
    /// Test-only collision injection for the first startup attempt. The caller
    /// holds a loopback listener on this port; later attempts use fresh ports.
    /// The normal production-port refusal still applies (BEY-7368).
    pub first_attempt_control_port: Option<u16>,
    /// Seed test-owned files in each attempt's actual isolated config dir.
    /// Reserved's custody fixture uses this instead of guessing a scratch path.
    /// No production credential or ambient config directory is passed here.
    pub prepare_config_dir: Option<fn(&Path)>,
}

/// A real `throttle` daemon running under full XDG + HOME isolation against an
/// in-process mock upstream. `Drop` SIGKILLs the child and removes the scratch.
pub struct SpawnedDaemon {
    name: String,
    child: Child,
    /// The binary THIS instance spawned (default `CARGO_BIN_EXE_throttle`, or a
    /// copied binary with an adjacent `throttle-install.json` sidecar).
    executable: PathBuf,
    scratch: PathBuf,
    // Own every attempted root until Drop; `scratch` names only the accepted
    // attempt, so respawn retains that attempt's config and durable state.
    scratch_owner: tempfile::TempDir,
    config_path: PathBuf,
    log_path: PathBuf,
    control_port: u16,
    claude_port: u16,
    /// The codex (second-family) pool port; 0 when no codex pool was spawned.
    codex_port: u16,
    /// 0 when an external upstream was supplied (no built-in mock allocated).
    mock_port: u16,
    /// The upstream base the child was pointed at (`THROTTLE_TEST_UPSTREAM`):
    /// the built-in mock, or the external upstream from `SpawnOptions`.
    mock_url: String,
    /// The codex pool's OWN external upstream base
    /// (`THROTTLE_TEST_UPSTREAM_CODEX`), when a codex pool was spawned.
    codex_mock_url: Option<String>,
    /// The built-in mock's serve task; `None` for external-upstream spawns.
    #[allow(dead_code)]
    mock: Option<tokio::task::JoinHandle<()>>,
    client: reqwest::Client,
    /// Per-child startup flags / env from [`SpawnOptions`], retained so
    /// `respawn` brings the daemon back up in the SAME configuration.
    extra_args: Vec<String>,
    extra_env: Vec<(String, String)>,
    clear_env: bool,
}

impl SpawnedDaemon {
    /// Spawn the freshly-built binary under the production-default topology.
    pub async fn spawn(name: &str) -> SpawnedDaemon {
        Self::spawn_from(name, Path::new(cargo_bin_exe_throttle())).await
    }

    /// Spawn a GIVEN binary (used to boot a copy with a `throttle-install.json`
    /// sidecar beside it — Task 7's install-identity gate).
    pub async fn spawn_from(name: &str, executable: &Path) -> SpawnedDaemon {
        Self::spawn_with_opts(
            name,
            executable,
            SpawnOptions {
                ..SpawnOptions::default()
            },
        )
        .await
    }

    /// Spawn the binary under test against an EXTERNAL test-owned upstream
    /// (e.g. the Phase-7 shaped mock): sets `THROTTLE_TEST_UPSTREAM` to
    /// `upstream_base`, allocates NO built-in-mock port and starts NO built-in
    /// mock.
    pub async fn spawn_with_upstream(upstream_base: &str) -> SpawnedDaemon {
        // Unique per-call scratch name: several external-upstream daemons can
        // coexist inside one test binary (same pid), so a fixed name would
        // collide on the scratch dir.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self::spawn_with_opts(
            &format!("shaped-{n}"),
            Path::new(cargo_bin_exe_throttle()),
            SpawnOptions {
                upstream_url: Some(upstream_base.to_owned()),
                ..SpawnOptions::default()
            },
        )
        .await
    }

    /// Spawn the binary under test hosting TWO provider-family pools — a
    /// `claude` pool (anthropic) and a `codex` pool (openai) — each on its own
    /// ephemeral port and each pointed at its OWN external test-owned upstream
    /// (Phase-7 Task 3: the codex family is the non-vacuous isolation control
    /// group for the correlated-incident shapes; the Task-13 overflow-only
    /// codex spawn variant generalizes from this).
    pub async fn spawn_two_family_pools(
        claude_upstream: &str,
        codex_upstream: &str,
    ) -> SpawnedDaemon {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Self::spawn_with_opts(
            &format!("two-family-{n}"),
            Path::new(cargo_bin_exe_throttle()),
            SpawnOptions {
                upstream_url: Some(claude_upstream.to_owned()),
                codex_upstream_url: Some(codex_upstream.to_owned()),
                ..SpawnOptions::default()
            },
        )
        .await
    }

    /// Spawn a GIVEN binary with explicit [`SpawnOptions`]. Empty `extra_args`
    /// is deliberately flagless and therefore exercises the compiled default.
    pub async fn spawn_with_opts(
        name: &str,
        executable: &Path,
        opts: SpawnOptions,
    ) -> SpawnedDaemon {
        assert!(
            !opts.reserved_anthropic_only || opts.codex_upstream_url.is_none(),
            "the reserved-Anthropic-only fixture cannot also synthesize a Codex account"
        );
        assert!(
            !opts.reserved_anthropic_only || opts.extra_claude_pool_toml.is_none(),
            "the reserved-Anthropic-only fixture owns its exact Claude pool shape"
        );
        assert!(
            opts.reserved_booking_epoch_secs.is_none() || opts.reserved_anthropic_only,
            "a booking-epoch override is scoped to the reserved-only fixture"
        );
        let reserved_booking_epoch_secs = opts.reserved_booking_epoch_secs.unwrap_or(86_400);
        assert!(
            reserved_booking_epoch_secs > 0,
            "the reserved-only booking epoch must be positive"
        );
        // Serialize bring-up (see SPAWN_GATE): held through the first healthy
        // `/health` so no other in-binary test can race our ephemeral ports or
        // CPU-starve the booting child.
        let _gate = SPAWN_GATE.lock().await;

        // A retry must never rewrite a migrated config beside another
        // attempt's immutable backup. Keep all attempt roots for diagnostics
        // until this daemon drops, and isolate repeated names too (BEY-7368).
        let scratch_owner = tempfile::Builder::new()
            .prefix(&format!("throttle-hx-{name}-"))
            .tempdir()
            .expect("isolated daemon scratch root");

        // Synthetic schema-v2 credential store: ONE oauth credential with a
        // far-future expiry so no refresh path can ever fire (+ a codex-pool
        // twin — distinct bearer, so the shaped upstream's per-bearer attempt
        // counters discriminate families — when a second family is hosted).
        let mut credentials = serde_json::json!({
            "pools": {
                "claude": {
                    "test-a": {
                        "type": "oauth",
                        "access_token": "test-access-token",
                        "refresh_token": "test-refresh-token",
                        "expires_at": 1_900_000_000_000u64
                    }
                }
            }
        });
        if opts.codex_upstream_url.is_some() {
            credentials["pools"]["codex"] = serde_json::json!({
                "codex-a": {
                    "type": "oauth",
                    "access_token": "codex-access-token",
                    "refresh_token": "codex-refresh-token",
                    "expires_at": 1_900_000_000_000u64
                }
            });
        }
        let log_path = scratch_owner.path().join("daemon.log");
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(3))
            .build()
            .unwrap();

        // Only the release-to-child-bind window remains. A retry gets fresh
        // ports AND a fresh config/data/runtime/home root, while respawn below
        // deliberately retains the successful root and ports.
        let mut last_failure = String::from("(no attempt recorded)");
        for attempt in 1..=SPAWN_ATTEMPTS {
            let scratch = scratch_owner.path().join(format!("attempt-{attempt}"));
            let config_dir = scratch.join("config").join("throttle");
            let data_dir = scratch.join("data");
            let runtime_dir = scratch.join("run");
            let home_dir = scratch.join("home");
            for d in [&config_dir, &data_dir, &runtime_dir, &home_dir] {
                std::fs::create_dir_all(d).unwrap();
            }
            if let Some(prepare) = opts.prepare_config_dir {
                prepare(&config_dir);
            }
            let cred_path = config_dir.join("credentials.json");
            std::fs::write(&cred_path, serde_json::to_vec_pretty(&credentials).unwrap()).unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&cred_path, std::fs::Permissions::from_mode(0o600))
                    .unwrap();
            }
            let config_path = config_dir.join("config.toml");

            let has_codex = opts.codex_upstream_url.is_some();
            let builtin_mock = opts.upstream_url.is_none();
            let mut reservations =
                PortReservations::new(2 + usize::from(has_codex) + usize::from(builtin_mock));
            let control_port = if attempt == 1 {
                opts.first_attempt_control_port
                    .unwrap_or(reservations.ports()[0])
            } else {
                reservations.ports()[0]
            };
            let claude_port = reservations.ports()[1];
            let codex_port = if has_codex {
                reservations.ports()[2]
            } else {
                0
            };
            let (mock_port, mock_url) = match &opts.upstream_url {
                Some(u) => (0u16, u.clone()),
                None => {
                    let p = *reservations.ports().last().unwrap();
                    (p, format!("http://127.0.0.1:{p}"))
                }
            };
            for p in [control_port, claude_port, codex_port, mock_port] {
                assert!(
                    p == 0 || !FORBIDDEN_PORTS.contains(&p),
                    "refusing to bind a production port {p} (production owns {FORBIDDEN_PORTS:?})"
                );
            }

            let codex_pool_toml = if codex_port != 0 {
                format!(
                    r#"
[pools.codex]
port = {codex_port}

[[pools.codex.accounts]]
name = "codex-a"
provider = "openai"
credential_source = "local-store"
credential_id = "codex/codex-a"
"#
                )
            } else {
                String::new()
            };
            let extra_claude_pool_toml = opts.extra_claude_pool_toml.clone().unwrap_or_default();
            let config_toml = if opts.reserved_anthropic_only {
                format!(
                    r#"schema_version = 5
[server]
host = "127.0.0.1"
control_port = {control_port}
telemetry = false
health_check_enabled = false

[pools.claude]
port = {claude_port}

[reserved_capacity]
enabled = true
booking_epoch_secs = {reserved_booking_epoch_secs}
max_future_epochs = 2
booking_table_limit = 200
event_limit = 200
burn_bucket_secs = 300
burn_bucket_limit = 288

[reserved_capacity.anthropic]
enabled = true
generation = 1
daily_authorized_micros = 25000000
concurrency_slots = 4
starts_per_epoch = 60
max_output_tokens = 64
allowed_models = ["claude-sonnet-5"]

[reserved_capacity.openai]
enabled = false
generation = 1
daily_authorized_micros = 25000000
concurrency_slots = 4
starts_per_epoch = 60
max_output_tokens = 64
allowed_models = ["gpt-5.4"]
"#
                )
            } else {
                format!(
                    r#"schema_version = 4
[server]
host = "127.0.0.1"
control_port = {control_port}
telemetry = false
health_check_enabled = false

[pools.claude]
port = {claude_port}

{extra_claude_pool_toml}
[[pools.claude.accounts]]
name = "test-a"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/test-a"
{codex_pool_toml}"#
                )
            };
            std::fs::write(&config_path, config_toml).unwrap();

            // Transfer the already-bound mock socket instead of dropping and
            // rebinding it. Child ports stay reserved through config writing.
            let mock: Option<tokio::task::JoinHandle<()>> = if builtin_mock {
                let listener = reservations.listeners.pop().expect("mock reservation");
                listener.set_nonblocking(true).expect("nonblocking mock");
                let mock_listener = tokio::net::TcpListener::from_std(listener)
                    .expect("transfer reserved mock listener");
                Some(tokio::spawn(async move {
                    let _ = axum::serve(mock_listener, make_mock_upstream()).await;
                }))
            } else {
                None
            };
            drop(reservations);

            let mut child = spawn_child(
                executable,
                &config_path,
                &scratch,
                &config_dir,
                &data_dir,
                &runtime_dir,
                &home_dir,
                &mock_url,
                opts.codex_upstream_url.as_deref(),
                &log_path,
                &opts.extra_args,
                &opts.extra_env,
                opts.clear_env,
            );

            if try_await_health(&client, control_port, HEALTH_TIMEOUT).await {
                return SpawnedDaemon {
                    name: name.to_owned(),
                    child,
                    executable: executable.to_owned(),
                    scratch,
                    scratch_owner,
                    config_path,
                    log_path,
                    control_port,
                    claude_port,
                    codex_port,
                    mock_port,
                    mock_url,
                    codex_mock_url: opts.codex_upstream_url.clone(),
                    mock,
                    client,
                    extra_args: opts.extra_args.clone(),
                    extra_env: opts.extra_env.clone(),
                    clear_env: opts.clear_env,
                };
            }

            // Health timeout: most likely the child lost control_port (or
            // claude_port) to another process before it could bind. Tear this
            // attempt down fully — kill+reap the child, abort the mock — and
            // go again with fresh ports.
            let _ = child.kill();
            let _ = child.wait();
            if let Some(m) = mock {
                m.abort();
            }
            last_failure = format!(
                "attempt {attempt}: daemon never became healthy on control port {control_port}"
            );
        }

        let log = std::fs::read_to_string(&log_path)
            .map(|s| format!("--- daemon log ---\n{s}"))
            .unwrap_or_else(|e| format!("(no daemon log: {e})"));
        panic!(
            "daemon '{name}' bring-up failed after {SPAWN_ATTEMPTS} attempts ({last_failure})\n{log}"
        );
    }

    /// Control-plane base URL for this daemon (never 19081).
    pub fn control_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.control_port)
    }

    /// The claude data-plane (pool) port allocated at spawn — never 8082/8083.
    pub fn pool_port(&self) -> u16 {
        self.claude_port
    }

    /// Base URL of the claude data-plane (pool) listener — the ONLY sanctioned
    /// live-path load driver for the Phase-7 gates.
    pub fn pool_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.claude_port)
    }

    /// The codex (second-family) data-plane port — never 8082/8083. Panics on
    /// a daemon spawned without a codex pool.
    pub fn codex_pool_port(&self) -> u16 {
        assert!(
            self.codex_port != 0,
            "daemon '{}' hosts no codex pool (use spawn_two_family_pools)",
            self.name
        );
        self.codex_port
    }

    /// Base URL of the codex data-plane (pool) listener — the second-family
    /// live-path driver for the Task-3 isolation gates.
    pub fn codex_pool_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.codex_pool_port())
    }

    /// Resolve the POOL NAME serving `pool_url` from this daemon's known pool
    /// ports (claude always; codex when a two-family fixture was spawned).
    fn pool_name_for_url(&self, pool_url: &str) -> &'static str {
        if pool_url.ends_with(&format!(":{}", self.claude_port)) {
            "claude"
        } else if self.codex_port != 0 && pool_url.ends_with(&format!(":{}", self.codex_port)) {
            "codex"
        } else {
            panic!(
                "pool_url {pool_url} does not match any pool port of daemon '{}' (claude={}, codex={})",
                self.name, self.claude_port, self.codex_port
            )
        }
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// This daemon child's OS process id. `spawn_child` execs the binary
    /// DIRECTLY (`throttle start --foreground`, no shell, no re-exec), so this
    /// is the pid that owns every listening socket the daemon binds — which is
    /// what the Phase-7 Task-21 A10 listener-enumeration gate resolves
    /// `/proc/<pid>/fd` → socket inodes → `/proc/net/tcp{,6}` against.
    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    /// The control port this daemon actually bound (never 19081 — the spawn
    /// path asserts against `FORBIDDEN_PORTS`). Exposed so a listener-set gate
    /// can compare the OBSERVED bind set against the CONFIGURED one.
    pub fn control_port(&self) -> u16 {
        self.control_port
    }

    /// This daemon's captured stdout+stderr log — the file the Phase-7 egress
    /// guard reads the child's own resolved upstream set out of.
    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    /// The directory holding this daemon's shadow `ledger.sqlite`
    /// (`<XDG_DATA_HOME>/throttle`, the same dir `state_path().parent()` resolves
    /// to inside the isolated child). `Ledger::open` on this dir opens the SAME
    /// `ledger.sqlite` the hosted reconciler writes.
    pub fn data_dir(&self) -> PathBuf {
        self.scratch.join("data").join("throttle")
    }

    /// Historical reconciler artifact path used only by absence/custody tests.
    /// Runtime code must never open, create, or delete this path.
    pub fn retired_reconciler_ledger_path(&self) -> PathBuf {
        self.data_dir().join("ledger.sqlite")
    }

    /// The independent local reserved-capacity authority. Its detectors assert
    /// this file exists while
    /// [`retired_reconciler_ledger_path`](Self::retired_reconciler_ledger_path)
    /// stays absent.
    pub fn reserved_capacity_path(&self) -> PathBuf {
        self.data_dir().join("reserved-capacity.sqlite")
    }

    /// This daemon's managed-local control bearer, derived exactly as the CLI
    /// and `ControlAuth` derive it, under THIS daemon's scratch XDG dirs.
    #[allow(dead_code)]
    pub fn control_token(&self) -> String {
        let mut cmd = Command::new(&self.executable);
        if self.clear_env {
            cmd.env_clear();
        }
        let out = cmd
            .args(["client-token", "claude"])
            .env("XDG_CONFIG_HOME", self.scratch.join("config"))
            .env("XDG_DATA_HOME", self.scratch.join("data"))
            .env("XDG_RUNTIME_DIR", self.scratch.join("run"))
            .env("HOME", self.scratch.join("home"))
            .env("THROTTLE_NO_TELEMETRY", "1")
            .output()
            .expect("run throttle client-token claude");
        assert!(
            out.status.success(),
            "client-token failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let token = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        assert!(!token.is_empty(), "client-token printed nothing");
        token
    }

    /// VIBE-3916: the managed local client token `pool`'s data port accepts,
    /// derived exactly as the CLI derives it, under THIS daemon's scratch XDG
    /// dirs. A pool listener without a remote key serves only this token.
    #[allow(dead_code)]
    pub fn pool_token(&self, pool: &str) -> String {
        let mut cmd = hv_sys::command::child_command(&self.executable);
        if self.clear_env {
            cmd.env_clear();
        }
        let out = cmd
            .args(["client-token", pool])
            .env("XDG_CONFIG_HOME", self.scratch.join("config"))
            .env("XDG_DATA_HOME", self.scratch.join("data"))
            .env("XDG_RUNTIME_DIR", self.scratch.join("run"))
            .env("HOME", self.scratch.join("home"))
            .env("THROTTLE_NO_TELEMETRY", "1")
            .output()
            .unwrap_or_else(|e| panic!("run throttle client-token {pool}: {e}"));
        assert!(
            out.status.success(),
            "client-token {pool} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let token = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        assert!(!token.is_empty(), "client-token printed nothing");
        token
    }

    /// Authenticated GET against this daemon's control port, parsed as JSON.
    #[allow(dead_code)]
    pub async fn control_json(&self, path: &str) -> serde_json::Value {
        let resp = self
            .client
            .get(format!("{}{path}", self.control_url()))
            .header("x-api-key", self.control_token())
            .send()
            .await
            .unwrap_or_else(|e| panic!("GET {path} failed: {e}"));
        let status = resp.status();
        let text = resp.text().await.unwrap_or_default();
        assert!(status.is_success(), "GET {path} -> {status}: {text}");
        serde_json::from_str(&text).unwrap_or_else(|e| panic!("GET {path} not JSON ({e}): {text}"))
    }

    /// Parsed `/health` payload from the control port.
    pub async fn health(&self) -> serde_json::Value {
        let url = format!("{}/health", self.control_url());
        let resp = self
            .client
            .get(&url)
            .send()
            .await
            .expect("GET /health failed");
        resp.json().await.expect("/health body not JSON")
    }

    /// `<this exact binary> doctor --json --config <scratch config>` — the
    /// control fetch inside doctor targets the scratch control port, never 19081.
    pub async fn doctor_json(&self) -> serde_json::Value {
        let mut cmd = Command::new(&self.executable);
        if self.clear_env {
            cmd.env_clear();
        }
        cmd.args(["doctor", "--json", "--config"])
            .arg(&self.config_path)
            .env("XDG_CONFIG_HOME", self.scratch.join("config"))
            .env("XDG_DATA_HOME", self.scratch.join("data"))
            .env("XDG_RUNTIME_DIR", self.scratch.join("run"))
            .env("HOME", self.scratch.join("home"))
            .env("THROTTLE_TEST_UPSTREAM", &self.mock_url)
            .env("THROTTLE_NO_TELEMETRY", "1");
        if let Some(codex) = &self.codex_mock_url {
            cmd.env("THROTTLE_TEST_UPSTREAM_CODEX", codex);
        }
        let output = cmd.output().expect("failed to run doctor");
        serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!(
                "doctor --json output not parseable ({e}):\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    /// Disable the LEGACY per-account client-side burst bench through the
    /// operator-sanctioned runtime override (`throttle override set
    /// burst_limit 0` — "0 disables pacing"; a `[server] burst_rpm_limit` TOML
    /// key would be silently STRIPPED by the schema-4 loader's
    /// `upgrade_v4_traffic_control` migration, so the runtime override is the
    /// only knob that sticks). The Task-3 incident gates script their incident
    /// at the SHAPED UPSTREAM and must observe the plane's reaction to REAL
    /// 429s — with the default 10-requests-per-rolling-minute bench on, a
    /// closed-loop cohort exhausts the single fixture account's window
    /// instantly and the bench (not the scripted window) freezes the pool for
    /// the rest of the run, masking every recovery dynamic under test.
    pub async fn disable_burst_pacing(&self) {
        let mut cmd = Command::new(&self.executable);
        if self.clear_env {
            cmd.env_clear();
        }
        cmd.args(["override", "--config"])
            .arg(&self.config_path)
            .args(["set", "burst_limit", "0"])
            .env("XDG_CONFIG_HOME", self.scratch.join("config"))
            .env("XDG_DATA_HOME", self.scratch.join("data"))
            .env("XDG_RUNTIME_DIR", self.scratch.join("run"))
            .env("HOME", self.scratch.join("home"))
            .env("THROTTLE_TEST_UPSTREAM", &self.mock_url)
            .env("THROTTLE_NO_TELEMETRY", "1");
        if let Some(codex) = &self.codex_mock_url {
            cmd.env("THROTTLE_TEST_UPSTREAM_CODEX", codex);
        }
        let output = cmd
            .output()
            .expect("failed to run override set burst_limit");
        assert!(
            output.status.success(),
            "override set burst_limit 0 failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    /// SIGKILL the daemon and reap it (no graceful drain).
    pub fn kill9(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    /// Send SIGTERM (graceful drain path).
    pub fn sigterm(&self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
    }

    /// Re-run the spawn command against the SAME scratch dirs + same binary, so
    /// persisted state carries across the restart. Respawn reuses the SAME
    /// ports by contract (persisted state + config.toml are keyed to them), so
    /// on a health timeout it retries the re-spawn patiently a bounded number
    /// of times — it must never re-allocate ports.
    pub async fn respawn(&mut self) {
        // Same serialization as spawn_from: don't let a concurrent bring-up
        // starve the restarting child past the health deadline.
        let _gate = SPAWN_GATE.lock().await;
        for attempt in 1..=RESPAWN_ATTEMPTS {
            // Reap any still-tracked child first so we don't leak a zombie.
            let _ = self.child.try_wait();
            self.child = spawn_child(
                &self.executable,
                &self.config_path,
                &self.scratch,
                &self.scratch.join("config").join("throttle"),
                &self.scratch.join("data"),
                &self.scratch.join("run"),
                &self.scratch.join("home"),
                &self.mock_url,
                self.codex_mock_url.as_deref(),
                &self.log_path,
                &self.extra_args,
                &self.extra_env,
                self.clear_env,
            );
            if try_await_health(&self.client, self.control_port, HEALTH_TIMEOUT).await {
                return;
            }
            // Kill+reap the failed child before the next attempt (or panic).
            let _ = self.child.kill();
            let _ = self.child.wait();
            if attempt == RESPAWN_ATTEMPTS {
                panic!(
                    "daemon '{}' never became healthy after {RESPAWN_ATTEMPTS} respawn attempts on {}/health\n{}",
                    self.name,
                    self.control_url(),
                    self.log_tail()
                );
            }
        }
    }

    /// Async poll `try_wait` until the child exits or `timeout` elapses.
    pub async fn wait_exit(&mut self, timeout: Duration) -> ExitStatus {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => return status,
                Ok(None) => {
                    if std::time::Instant::now() >= deadline {
                        panic!(
                            "daemon '{}' did not exit within {timeout:?}\n{}",
                            self.name,
                            self.log_tail()
                        );
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                Err(e) => panic!("try_wait failed: {e}"),
            }
        }
    }

    /// Poll `/health` up to `HEALTH_TIMEOUT`; panic with captured log on
    /// timeout. Thin panicking wrapper over `try_await_health` for direct
    /// callers outside the spawn/respawn retry loops.
    async fn await_health(&self) {
        if !try_await_health(&self.client, self.control_port, HEALTH_TIMEOUT).await {
            panic!(
                "daemon '{}' never became healthy on {}/health\n{}",
                self.name,
                self.control_url(),
                self.log_tail()
            );
        }
    }

    fn log_tail(&self) -> String {
        match std::fs::read_to_string(&self.log_path) {
            Ok(s) => format!("--- daemon log ---\n{s}"),
            Err(e) => format!("(no daemon log: {e})"),
        }
    }
}

impl Drop for SpawnedDaemon {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        if let Some(m) = &self.mock {
            m.abort();
        }
        // `scratch_owner` drops after the child is reaped and removes every
        // failed attempt as well as the accepted root and shared diagnostics.
    }
}

/// Build + spawn the isolated child process. All XDG + HOME dirs point at the
/// per-test scratch; the debug test-upstream seam points at the mock.
#[allow(clippy::too_many_arguments)]
fn spawn_child(
    executable: &Path,
    config_path: &Path,
    _scratch: &Path,
    config_root_parent: &Path,
    data_dir: &Path,
    runtime_dir: &Path,
    home_dir: &Path,
    mock_url: &str,
    codex_mock_url: Option<&str>,
    log_path: &Path,
    extra_args: &[String],
    extra_env: &[(String, String)],
    clear_env: bool,
) -> Child {
    // EGRESS GUARD, half 1 (L21): refuse a release build outright, before any
    // process is started (see `assert_spawn_build_mode`).
    assert_spawn_build_mode();

    // XDG_CONFIG_HOME is the parent of `throttle/`, so config_path's grandparent.
    let xdg_config_home = config_root_parent
        .parent()
        .expect("config dir has a parent")
        .to_owned();
    // Byte offset of the END of the log as it stands: the audit wait below only
    // scans what THIS child writes (the log is appended across spawn attempts
    // and respawns).
    let log_offset = std::fs::metadata(log_path).map(|m| m.len()).unwrap_or(0);
    let log = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)
        .expect("open daemon log");
    let log_err = log.try_clone().expect("clone daemon log handle");
    let mut cmd = Command::new(executable);
    if clear_env {
        cmd.env_clear();
    }
    cmd.args(["start", "--foreground", "--config"])
        .arg(config_path)
        .env("XDG_CONFIG_HOME", &xdg_config_home)
        .env("XDG_DATA_HOME", data_dir)
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .env("HOME", home_dir)
        .env("THROTTLE_TEST_UPSTREAM", mock_url)
        // EGRESS GUARD, half 2: make the child publish its OWN resolved egress
        // set to stderr (never stdout — `doctor --json` parses stdout).
        .env("THROTTLE_TEST_EGRESS_AUDIT", "1")
        .env("THROTTLE_NO_TELEMETRY", "1");
    if let Some(codex) = codex_mock_url {
        // Second-family seam: the codex pool's accounts resolve THIS upstream
        // (debug-only THROTTLE_TEST_UPSTREAM_CODEX, src/config.rs).
        cmd.env("THROTTLE_TEST_UPSTREAM_CODEX", codex);
    }
    // Per-child startup flags and env (SpawnOptions). Scoped to THIS child so
    // two daemons in one test binary can disagree about them.
    cmd.args(extra_args);
    for (key, value) in extra_env {
        cmd.env(key, value);
    }
    let mut child = cmd
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .expect("failed to spawn throttle daemon");

    // Verify the child's ACTUAL resolution before it can serve a single
    // request. Panics (naming account + host) on any non-loopback upstream, and
    // on a missing audit block — the release-build / compiled-out-seam case.
    assert_no_real_provider_egress(
        &config_path.display().to_string(),
        &mut child,
        log_path,
        log_offset,
    );
    child
}

/// Poll the control `/health` URL every 100ms until it answers 2xx or
/// `timeout` elapses. Non-panicking so the spawn/respawn retry loops can treat
/// a timeout as a retryable symptom (stolen port / slow boot) instead of an
/// immediate test failure.
async fn try_await_health(client: &reqwest::Client, control_port: u16, timeout: Duration) -> bool {
    let url = format!("http://127.0.0.1:{control_port}/health");
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Ok(resp) = client.get(&url).send().await {
            if resp.status().is_success() {
                return true;
            }
        }
        if std::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ---------------------------------------------------------------------------
// EGRESS GUARD (Phase-7 C2 + L21) — the outbound sibling of `FORBIDDEN_PORTS`.
//
// `FORBIDDEN_PORTS` protects the LISTEN side (never bind the operator's ports).
// This protects the EGRESS side: a spawned daemon must never resolve an
// upstream that is not a loopback mock this harness owns. It is the one hazard
// class where a false negative costs real money or contacts a real provider,
// so it is checked against the CHILD'S OWN resolution — not against the config
// text the harness wrote, and not against a prose comment.
// ---------------------------------------------------------------------------

/// One resolved egress target of a spawned daemon: the account (or the
/// `<server.upstream_url>` / `<classifier.upstream_url>` pseudo-accounts) and
/// the upstream base it resolved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressTarget {
    pub account: String,
    pub upstream: String,
}

/// Host of an upstream base URL, lowercased, port and userinfo stripped
/// (`http://[::1]:8080/v1` → `::1`). `None` when the value is not a URL with an
/// authority — which the verdict treats as a REFUSAL, never as "fine".
fn upstream_host(upstream: &str) -> Option<String> {
    let rest = upstream.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_, host)| host);
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split_once(']')?.0
    } else {
        authority.split(':').next()?
    };
    (!host.is_empty()).then(|| host.to_ascii_lowercase())
}

/// The ONLY egress a spawned test daemon may resolve: a loopback host this
/// harness (or the test) owns a listener on.
fn is_loopback_upstream(upstream: &str) -> bool {
    match upstream_host(upstream) {
        Some(h) => h == "localhost" || h == "::1" || h.starts_with("127."),
        None => false,
    }
}

/// Pure verdict over a resolved egress set: `Ok(())` only when EVERY target is
/// loopback; otherwise an error NAMING each offending account and host.
pub fn egress_verdict(targets: &[EgressTarget]) -> Result<(), String> {
    let bad: Vec<String> = targets
        .iter()
        .filter(|t| !is_loopback_upstream(&t.upstream))
        .map(|t| {
            format!(
                "  account '{}' resolves upstream '{}' (host {})",
                t.account,
                t.upstream,
                upstream_host(&t.upstream).unwrap_or_else(|| "<unparseable>".into())
            )
        })
        .collect();
    if bad.is_empty() {
        return Ok(());
    }
    Err(format!(
        "EGRESS GUARD: a spawned test daemon resolved {} NON-LOOPBACK upstream(s) — \
         this would send fixture traffic at a REAL provider (real money, real contact):\n{}\n\
         Every account a spawned daemon can use must resolve the harness's loopback mock \
         via the debug-only THROTTLE_TEST_UPSTREAM seam (src/config.rs), INCLUDING accounts \
         config load SYNTHESIZES (e.g. an enabled [pools.<p>.overflow] whose account is not \
         declared).",
        bad.len(),
        bad.join("\n")
    ))
}

/// Must equal `throttle::config::TEST_EGRESS_AUDIT_PREFIX`. Duplicated as a
/// literal on purpose: that const — like the seam it reports on — is
/// `#[cfg(debug_assertions)]`, and this harness must still COMPILE under
/// `cargo test --release` so the release run fails with the guard's
/// EXPLANATION rather than an unresolved-import error. `v2_egress_safety.rs`
/// asserts the two never drift.
pub const EGRESS_AUDIT_PREFIX: &str = "throttle-test-egress-audit ";

/// EGRESS GUARD, half 1 (L21). The upstream seam is `#[cfg(debug_assertions)]`,
/// so a release child resolves api.anthropic.com / api.openai.com for EVERY
/// account and the whole battery would drive production-length load shapes at a
/// real provider. Cargo builds this test binary and `CARGO_BIN_EXE_throttle`
/// with the same profile, so refusing here refuses the child — before a single
/// process is started. Half 2 (`assert_no_real_provider_egress`) then proves
/// the child's ACTUAL resolution regardless.
///
/// Deliberately a RUNTIME panic (not `const { assert!(…) }`, which clippy
/// suggests for a constant condition): a compile-time failure would make the
/// whole workspace unbuildable under `--release` and could not be observed by
/// `v2_egress_safety::spawn_harness_refuses_a_release_build`, which proves this
/// guard actually fires.
pub fn assert_spawn_build_mode() {
    if !cfg!(debug_assertions) {
        panic!(
            "EGRESS GUARD: refusing to spawn a daemon from a release build — the \
             THROTTLE_TEST_UPSTREAM seam (src/config.rs) is #[cfg(debug_assertions)] and a \
             release child resolves the REAL provider upstream for every account. Run the \
             spawn-based batteries without --release."
        );
    }
}

/// Extract every egress target the child published in `log`, across ALL audit
/// lines it emitted (config can be loaded more than once per process, and the
/// log is appended across spawn attempts / respawns). `None` when the child
/// published no COMPLETE audit block at all.
///
/// Only NEWLINE-TERMINATED lines are considered: the harness polls the log
/// while the child is still writing it, so an unterminated trailing line is
/// "not published yet", never a corrupt audit. A terminated line that does not
/// parse IS corruption and panics — this guard must never shrug.
pub fn parse_egress_audit(log: &str) -> Option<Vec<EgressTarget>> {
    let mut out: Vec<EgressTarget> = Vec::new();
    let mut saw_block = false;
    for chunk in log.split_inclusive('\n') {
        let Some(line) = chunk.strip_suffix('\n') else {
            continue; // still being written
        };
        let Some(idx) = line.find(EGRESS_AUDIT_PREFIX) else {
            continue;
        };
        let json = &line[idx + EGRESS_AUDIT_PREFIX.len()..];
        let parsed: serde_json::Value = serde_json::from_str(json.trim())
            .unwrap_or_else(|e| panic!("egress audit line is not JSON ({e}): {json}"));
        let arr = parsed
            .as_array()
            .unwrap_or_else(|| panic!("egress audit payload is not an array: {json}"));
        saw_block = true;
        for t in arr {
            out.push(EgressTarget {
                account: t["account"]
                    .as_str()
                    .unwrap_or_else(|| panic!("egress audit entry has no account: {t}"))
                    .to_owned(),
                upstream: t["upstream"]
                    .as_str()
                    .unwrap_or_else(|| panic!("egress audit entry has no upstream: {t}"))
                    .to_owned(),
            });
        }
    }
    saw_block.then_some(out)
}

/// Parse + verdict over a raw child log. An ABSENT audit block is a refusal in
/// its own right (L21): the audit is `#[cfg(debug_assertions)]`, so its absence
/// means the child's upstream seam was compiled out too and every account
/// resolves the REAL provider.
pub fn egress_audit_verdict(log: &str) -> Result<(), String> {
    match parse_egress_audit(log) {
        None => Err(
            "EGRESS GUARD: the spawned child published NO egress audit. Both the audit and the \
             THROTTLE_TEST_UPSTREAM seam are #[cfg(debug_assertions)], so a child without the \
             audit resolves REAL provider endpoints for every account. Refusing to run the \
             harness against a release build (do not use `cargo test --release` for the \
             spawn-based batteries)."
                .to_owned(),
        ),
        Some(targets) => egress_verdict(&targets),
    }
}

/// Block until the child publishes its egress audit into `log_path` past
/// `from_offset`, then apply [`egress_audit_verdict`] and PANIC on refusal.
///
/// Placed in `spawn_child` — the one choke point every fixture in this harness
/// (`spawn_with_opts`, `respawn`, `scenario_fixture`, `overflow_fixture`) funnels
/// through — so no fixture can opt out. It runs BEFORE the first `/health`
/// poll, so no test can have driven a single request past it.
///
/// A child that has already EXITED is left to the caller's bring-up retry loop:
/// its real failure (bad config, stolen port) is the useful diagnostic, and a
/// dead child egresses nothing.
fn assert_no_real_provider_egress(
    name: &str,
    child: &mut Child,
    log_path: &Path,
    from_offset: u64,
) {
    let tail = || -> String {
        let all = std::fs::read_to_string(log_path).unwrap_or_default();
        let start = usize::try_from(from_offset).unwrap_or(0).min(all.len());
        all[start..].to_owned()
    };
    let deadline = std::time::Instant::now() + EGRESS_AUDIT_TIMEOUT;
    loop {
        let text = tail();
        if parse_egress_audit(&text).is_some() {
            if let Err(e) = egress_audit_verdict(&text) {
                // Kill+reap the refused child BEFORE panicking: the panic
                // unwinds out of the spawn path with no Drop to clean the
                // process up (the B1 rehearsal harness's live non-loopback
                // sabotage leg depends on this).
                let _ = child.kill();
                let _ = child.wait();
                panic!("daemon '{name}': {e}");
            }
            return;
        }
        // Child already gone: the spawn/respawn retry loop owns this failure.
        if matches!(child.try_wait(), Ok(Some(_))) {
            let text = tail();
            if parse_egress_audit(&text).is_some() {
                if let Err(e) = egress_audit_verdict(&text) {
                    panic!("daemon '{name}': {e}");
                }
            }
            return;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!(
                "daemon '{name}': {}\n--- child log tail ---\n{}",
                egress_audit_verdict(&text).unwrap_err(),
                text
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Reserve a complete port set simultaneously. Keeping the sockets alive
/// prevents a later allocation in this same attempt from returning the same
/// port (BEY-7368); the caller releases only when the actual owner can bind.
pub struct PortReservations {
    ports: Vec<u16>,
    listeners: Vec<StdTcpListener>,
}

impl PortReservations {
    pub fn new(count: usize) -> Self {
        let mut listeners = Vec::with_capacity(count);
        let mut ports = Vec::with_capacity(count);
        for _ in 0..count {
            let listener = StdTcpListener::bind("127.0.0.1:0").expect("reserve ephemeral port");
            let port = listener.local_addr().expect("read reserved port").port();
            assert!(!FORBIDDEN_PORTS.contains(&port), "production port {port}");
            ports.push(port);
            listeners.push(listener);
        }
        Self { ports, listeners }
    }

    pub fn ports(&self) -> &[u16] {
        &self.ports
    }
}

/// Minimal Anthropic-shaped mock upstream: a fixed non-stream completion plus
/// `anthropic-ratelimit-unified-*` headers. Same spirit as
/// `make_mock_upstream` (tests/load_harness.rs).
fn make_mock_upstream() -> Router {
    Router::new()
        .route("/v1/messages", post(mock_messages))
        .route(
            "/v1/messages/count_tokens",
            post(|| async { axum::Json(serde_json::json!({ "input_tokens": 42 })) }),
        )
}

async fn mock_messages() -> impl axum::response::IntoResponse {
    (
        [
            ("content-type", "application/json"),
            ("anthropic-ratelimit-unified-status", "allowed"),
            // NB: no `-5h-remaining` header — Anthropic sends NO remaining
            // header of any kind (the §3.1.4 trap literal used to live here,
            // unread by every parser). The provenance-carrying real header set
            // is tests/fixtures/provider/anthropic/unified-200-allowed.json.
        ],
        axum::Json(serde_json::json!({
            "id": "msg_test",
            "type": "message",
            "role": "assistant",
            "model": "claude-test",
            "content": [{ "type": "text", "text": "ok" }],
            "stop_reason": "end_turn",
            "usage": { "input_tokens": 1, "output_tokens": 1 }
        })),
    )
}

/// SHA-256 of ONLY the managed `env.ANTHROPIC_BASE_URL` value in the REAL
/// `$HOME/.claude/settings.json` (never the whole file or its mtime), so an
/// unrelated editor/tool writing settings during a test cannot flake the
/// no-global-routing gate. `None` if the file or field is absent.
pub fn managed_base_url_hash() -> Option<[u8; 32]> {
    let home = std::env::var_os("HOME")?;
    let path = PathBuf::from(home).join(".claude").join("settings.json");
    let text = std::fs::read_to_string(&path).ok()?;
    let root: serde_json::Value = serde_json::from_str(&text).ok()?;
    let base_url = root
        .get("env")
        .and_then(|e| e.get("ANTHROPIC_BASE_URL"))
        .and_then(|v| v.as_str())?;
    let mut hasher = Sha256::new();
    hasher.update(base_url.as_bytes());
    Some(hasher.finalize().into())
}

/// Synchronous 50 ms poll loop: returns `Some(v)` the first time `f` yields a
/// value, `None` on timeout (the `shadow_lease_live_path.rs` `wait_for_leases`
/// pattern generalized). Blocking-sleeps the calling thread — callers run on
/// `multi_thread` tokio tests where that is safe.
pub fn wait_for<T>(mut f: impl FnMut() -> Option<T>, timeout: Duration) -> Option<T> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(v) = f() {
            return Some(v);
        }
        if std::time::Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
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
