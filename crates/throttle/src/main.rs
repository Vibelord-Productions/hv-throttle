#![cfg_attr(not(test), deny(clippy::disallowed_methods))]

use std::path::Path;
use throttle::term::{bold_white, brand_green, cyan, dim};

fn process_id_i32(pid: u32) -> Option<libc::pid_t> {
    if pid == 0 {
        None
    } else {
        libc::pid_t::try_from(pid).ok()
    }
}

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    match try_main() {
        Ok(()) => {}
        Err(error) => {
            let machine_output_written = error
                .downcast_ref::<throttle::cli_contract::MachineOutputError>()
                .is_some();
            let refused = error
                .downcast_ref::<throttle::cli_contract::InvariantRefusal>()
                .is_some();
            let usage = error
                .downcast_ref::<throttle::cli_contract::CliUsage>()
                .is_some();
            let code = if refused {
                3
            } else if usage {
                2
            } else {
                1
            };
            let message = format!("{error:#}");
            render_error_and_exit(
                &args,
                &message,
                if refused {
                    "refused_by_invariant"
                } else if usage {
                    "usage"
                } else {
                    "operational_failure"
                },
                code,
                !machine_output_written,
            );
        }
    }
}

fn render_error_and_exit(
    args: &[String],
    message: &str,
    kind: &str,
    code: i32,
    emit_machine_output: bool,
) -> ! {
    let versioned_json = throttle::cli_contract::requested_json_mode(args)
        == Some(throttle::cli_contract::JsonMode::V1);
    if emit_machine_output && versioned_json && !throttle::cli_contract::is_frozen_bridge_run(args)
    {
        println!(
            "{}",
            throttle::cli_contract::json_error_envelope(
                &throttle::cli_contract::requested_command_label(args),
                kind,
                message,
                None,
            )
        );
    }
    eprintln!("error: {message}");
    std::process::exit(code);
}

fn try_main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(result) = throttle::cli::run_local_token_if_requested(&args) {
        return result;
    }
    let preflight = match throttle::cli_contract::parse_start_preflight(&args) {
        Ok(preflight) => preflight,
        Err(error) => {
            render_error_and_exit(&args, &error.to_string(), "usage", 2, true);
        }
    };
    let config_override = preflight.config.as_deref();

    if preflight.is_start {
        // The raw parser recognizes only a possible start. Let the canonical
        // Clap grammar validate typed values and duplicate/occurrence rules
        // before any policy check, daemon probe, signal, or replacement.
        if let Err(error) = throttle::cli::validate_start_syntax(&args) {
            return Err(anyhow::Error::new(
                throttle::cli_contract::CliUsage::from_clap(&error),
            ));
        }

        // FAIL CLOSED on an unhonourable `--reconciler` BEFORE anything else.
        //
        // This must precede both the idempotency probe and `preflight_kill()`:
        // clap parses far too late, so without this a `--reconciler live` typo
        // would kill the operator's healthy daemon and only THEN refuse to
        // replace it — a refusal that costs you your proxy is not a refusal.
        // `cmd_start` and the serve composition root re-check the resolved
        // value (including one that came from `[server] reconciler`).
        if let Some(mode) = preflight.reconciler {
            if let Err(refusal) = throttle::plane_mode::ensure_startable(mode) {
                render_error_and_exit(&args, &refusal, "refused_by_invariant", 3, true);
            }
        } else if let Err(refusal) =
            throttle::cli_contract::ensure_persisted_mode_startable(config_override)
        {
            render_error_and_exit(&args, &refusal.to_string(), "refused_by_invariant", 3, true);
        }

        let explicit_mode = preflight
            .reconciler
            .or_else(|| throttle::cli_contract::persisted_reconciler_mode(config_override));
        if explicit_mode == Some(throttle::plane_mode::ReconcilerMode::None) && !preflight.daemon {
            throttle::cli_contract::register_reconciler_none_warning();
            if throttle::cli_contract::requested_json_mode(&args)
                != Some(throttle::cli_contract::JsonMode::V1)
            {
                eprintln!(
                    "warning: {}",
                    throttle::plane_mode::NONE_DEPRECATION_WARNING
                );
            }
        }
    }

    if preflight.is_start && !preflight.daemon {
        // Idempotency guard: if a healthy daemon is already serving, do NOT kill
        // and respawn it. A plain `throttle start` (e.g. from shell startup) must be
        // a no-op when the proxy is up — otherwise every new shell tears down the
        // listener for a moment and Claude Code sees ConnectionRefused mid-request.
        // Use `--force` (or `throttle restart`) to deliberately replace a running daemon.
        if !preflight.force && daemon_healthy(config_override) {
            print_already_running(config_override);
            return Ok(());
        }

        // Kill any existing instance BEFORE doing anything else.
        // Must be synchronous — no runtime, no async, no hangs possible.
        preflight_kill()?;

        if !preflight.foreground && !preflight.supervised {
            // Re-exec through the socket-owning supervisor (avoids fork() issues
            // on macOS). The supervisor keeps the listener and pidfile anchored
            // while its daemon child is replaced during upgrades.
            spawn_daemon(config_override);
            // spawn_daemon() exits — we never reach here unless spawn failed.
        }
    }

    // BOUND THE BLOCKING POOL while leaving headroom for DNS: reqwest is built
    // WITHOUT hickory-dns, so hyper resolves names via `tokio::net::lookup_host`,
    // which itself uses `spawn_blocking` on THIS pool. Exhaustion therefore
    // starves every outbound CONNECT of its DNS task — the v0.6.11 production
    // wedge, where ~10 Fleet monitors polling the retired whole-history snapshot
    // ~1/s kept all 16 threads decoding the full observation table (~129k rows /
    // ~470 MB of JSON per poll) and every api.anthropic.com connect died at the
    // client timeout without ever sending a SYN. Fleet v1 now reads bounded
    // resident state; the 64-thread cap remains a second line of defence.
    //
    // The cap alone is not a DNS/control reservation (TI INT-10): the shared
    // edge policy, which the RC agent builds from too, also reserves 48 of the
    // 64 threads against every bounded work class (lane-bus store work, the
    // ingress parse workers): `throttle::executor_policy::EDGE_EXECUTOR_POLICY`.
    //
    // The pool's other tenants are not classed yet and share that reserve:
    // SQLite reads AND writes, lane-bus delivery marks, context ingest, config
    // and credential-store saves, and more; the R-035 census in
    // docs/architecture/throttle-scaling-and-restarts.md is the complete list
    // of `spawn_blocking` sites. A bounded pool can deadlock only if a pool
    // task waits on another pool task; that has not been re-checked against
    // every census site.
    throttle::executor_policy::build_edge_runtime()?.block_on(throttle::cli::run())
}

fn preflight_kill() -> anyhow::Result<()> {
    // The guardian remains the retry owner while the inner supervisor's
    // pidfile is stale or absent. Stop it first so a forced start cannot race
    // its next spawn. Kernel lock ownership plus product/argv verification
    // supplies authority; mere port occupancy never does.
    let guardian = throttle::supervisor::guardian_pid()?.filter(|pid| pid_is_supervisor(*pid));
    // Capture orphan identities before stopping the retry owner. A crashed
    // supervisor leaves a stale pidfile while its setsid'd child keeps serving.
    let orphans = throttle::cli::discover_scoped_daemon_pids(true);
    if let Some(pid) = guardian {
        preflight_stop_pid(pid);
    }
    let pid_path = throttle::config::pid_path();
    let pid = throttle::throttle_base::pidfile_lock_owner().or_else(|| {
        std::fs::read_to_string(&pid_path)
            .ok()?
            .trim()
            .parse::<u32>()
            .ok()
    });
    if let Some(pid) = pid {
        preflight_stop_pid(pid);
    }
    for orphan in orphans {
        if Some(orphan) != guardian && Some(orphan) != pid {
            preflight_stop_pid(orphan);
        }
    }
    Ok(())
}

fn preflight_stop_pid(old_pid: u32) {
    if old_pid == std::process::id() {
        return;
    }

    // Safety check: verify the PID actually belongs to a throttle process before
    // killing it. If the daemon died and the OS recycled its PID to something
    // else (e.g. the user's shell), we must not kill it.
    if !pid_is_throttle(old_pid) {
        return;
    }

    // A supervised pid is the socket owner and has a child in its own session;
    // SIGKILLing only the parent would orphan that child on every forced start.
    // Give a supervised owner its full child-drain bound before escalation.
    // A guardian needs an extra interval to observe/reap the inner owner.
    let Some(old_pid) = process_id_i32(old_pid) else {
        return;
    };
    let supervised = pid_is_supervisor(old_pid as u32);
    let signal = if supervised {
        libc::SIGTERM
    } else {
        libc::SIGKILL
    };
    unsafe { libc::kill(old_pid, signal) };
    let grace =
        throttle::supervisor::shutdown_grace().saturating_add(std::time::Duration::from_secs(2));
    let started = std::time::Instant::now();
    while supervised && started.elapsed() < grace && pid_is_throttle(old_pid as u32) {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if supervised && pid_is_throttle(old_pid as u32) {
        unsafe { libc::kill(old_pid, libc::SIGKILL) };
    }
    // Give the OS 400ms to reclaim the port.
    std::thread::sleep(std::time::Duration::from_millis(400));
}

/// Synchronous liveness probe for an already-running daemon. Speaks a minimal
/// HTTP/1.0 request to the control port's `/health` endpoint using blocking std
/// sockets with tight timeouts. Runs BEFORE the tokio runtime and before any
/// kill, so it must not depend on async and must never hang.
fn daemon_healthy(config_override: Option<&Path>) -> bool {
    let (control_host, control_port) =
        match throttle::website::load_config_resolved(config_override) {
            Ok(config) => (config.server.host, config.server.control_port),
            Err(_) if config_override.is_some() => return false,
            Err(_) => (
                "127.0.0.1".to_owned(),
                throttle::throttle_base::product::PRODUCTION_IDENTITY
                    .default_ports
                    .control,
            ),
        };
    matches!(
        throttle::supervisor::control_health_verdict(
            &control_host,
            control_port,
            throttle::provenance::BUILD_COMMIT,
        ),
        throttle::supervisor::HealthVerdict::Ours
    )
}

/// Status line printed when `throttle start` finds the daemon already healthy.
fn print_already_running(config_override: Option<&Path>) {
    let addrs = load_addrs(config_override);
    if throttle::cli_contract::requested_json_mode(&std::env::args().collect::<Vec<_>>())
        == Some(throttle::cli_contract::JsonMode::V1)
    {
        println!(
            "{}",
            throttle::cli_contract::json_envelope(
                "daemon start",
                serde_json::json!({"state": "already_running", "addresses": addrs}),
            )
        );
        return;
    }
    println!();
    println!(
        "  {}  {}  {}",
        brand_green("◆"),
        bold_white("throttle"),
        bold_white("already running")
    );
    for (provider, addr) in &addrs {
        let label = format!("{provider:<12}");
        println!("  {}  {}  {}", dim("·"), dim(&label), cyan(addr));
    }
    println!(
        "  {}  use {} to replace it",
        dim("·"),
        cyan("throttle restart")
    );
    println!();
}

/// Returns true if the given PID is a throttle process.
/// Uses `ps` to check the command name — cross-platform enough for macOS/Linux.
///
/// Admission is the product identity's own matcher, shared with
/// `comm_is_throttle` in `src/cli.rs` rather than reimplemented beside it:
/// this preflight kill path and `stop` must never disagree about what counts
/// as our process (DEF-598, Phase 0.4).
fn pid_is_throttle(pid: u32) -> bool {
    let Ok(out) = throttle::throttle_base::ordinary_child_command("ps")
        .args(["-p", &pid.to_string(), "-o", "comm="])
        .output()
    else {
        return false;
    };
    throttle::throttle_base::product::PRODUCTION_IDENTITY
        .process_comm_matches(&String::from_utf8_lossy(&out.stdout))
}

/// True when a pidfile owner is the socket-owning supervisor rather than a
/// self-binding daemon. Supervisors intentionally run in their own process
/// session, so killing one with SIGKILL would leave its serving child alive and
/// make the next start lose the bind race.
fn pid_is_supervisor(pid: u32) -> bool {
    let Ok(out) = throttle::throttle_base::ordinary_child_command("ps")
        .args(["-p", &pid.to_string(), "-o", "comm=,args="])
        .output()
    else {
        return false;
    };
    let output_text = String::from_utf8_lossy(&out.stdout);
    let mut fields = output_text.split_whitespace();
    let Some(comm) = fields.next() else {
        return false;
    };
    if !throttle::throttle_base::product::PRODUCTION_IDENTITY.process_comm_matches(comm) {
        return false;
    }
    fields.any(|arg| arg == "supervisor")
}

/// Re-exec self through `start --supervised` so the detached supervisor owns
/// the sockets and pidfile. The supervisor later re-execs its serving child
/// with the hidden `--daemon` flag after inheriting those sockets.
/// Opens the log file for the child's stdout/stderr, prints a brief status
/// line to the terminal, then exits so the shell prompt returns.
fn spawn_daemon(config_override: Option<&Path>) {
    let exe = match std::env::current_exe() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Warning: cannot locate executable ({e}), starting in foreground");
            return; // fall through to foreground
        }
    };

    // Collect original args and opt the detached re-exec into supervision.
    // `spawn_daemon` is reached only for a plain background start, so the
    // original argv cannot already contain either internal mode flag.
    let mut child_args: Vec<String> = std::env::args()
        .skip(1) // skip argv[0]
        .collect();
    if !child_args.iter().any(|a| a == "--supervised") {
        child_args.push("--supervised".into());
    }

    // Replacement-daemon handoff: this child is the socket-owning supervisor,
    // not the serving daemon itself. It preserves the operator environment for
    // service variables and generic overflow env sources; reserved credentials
    // are file-custody and never travel via the environment. RC11 owns the
    // exact allowlist for this named constructor call.
    let mut command = throttle::throttle_base::replacement_daemon_command(&exe);
    command.args(&child_args);
    if let Err(e) =
        throttle::cli::prepare_detached_daemon(&mut command, &throttle::config::log_path())
    {
        eprintln!("Warning: cannot prepare background daemon ({e}), starting in foreground");
        return;
    }
    let result = command.spawn();

    match result {
        Ok(_child) => {
            let addrs = load_addrs(config_override);
            if throttle::cli_contract::requested_json_mode(&std::env::args().collect::<Vec<_>>())
                == Some(throttle::cli_contract::JsonMode::V1)
            {
                println!(
                    "{}",
                    throttle::cli_contract::json_envelope(
                        "daemon start",
                        serde_json::json!({"state": "started", "addresses": addrs}),
                    )
                );
                std::process::exit(0);
            }
            println!();
            println!(
                "  {}  {}  {}",
                brand_green("◆"),
                bold_white("throttle"),
                bold_white("started")
            );
            for (provider, addr) in &addrs {
                let label = format!("{provider:<12}");
                println!("  {}  {}  {}", dim("·"), dim(&label), cyan(addr));
            }
            println!(
                "  {}  run {} for account details",
                dim("·"),
                cyan("throttle status")
            );
            println!();
            std::process::exit(0);
        }
        Err(e) => {
            eprintln!("Warning: could not daemonize ({e}), starting in foreground");
            // fall through — tokio will start and run normally
        }
    }
}

/// Returns `(provider_label, url)` for each provider found in the config.
/// Falls back to just the Anthropic default if the config can't be loaded.
fn load_addrs(config_override: Option<&Path>) -> Vec<(String, String)> {
    let Ok(cfg) = throttle::website::load_config_resolved(config_override) else {
        return vec![("anthropic".into(), "http://127.0.0.1:8082".into())];
    };
    // One owner for the listener display: this banner used to keep its own
    // copy that printed every non-Claude/Codex pool (Kimi, Muse Code, Z.ai)
    // at its matrix default port instead of the configured pool port.
    throttle::cli::listener_addrs(&cfg, &cfg.server.host)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn preflight_kill_refuses_pid_outside_signed_kernel_authority() {
        assert_eq!(process_id_i32(0), None);
        assert_eq!(process_id_i32(i32::MAX as u32), Some(i32::MAX));
        assert_eq!(process_id_i32(i32::MAX as u32 + 1), None);

        fn contract(source: &str) -> bool {
            let production = source
                .split_once("#[cfg(test)]\nmod tests {")
                .map_or(source, |(production, _)| production);
            production.contains("let Some(old_pid) = process_id_i32(old_pid) else {")
                && production.contains("libc::kill(old_pid, libc::SIGKILL)")
                && !production.contains("old_pid as i32")
        }

        let source = include_str!("main.rs");
        assert!(contract(source));
        let sabotaged = source.replacen(
            "let Some(old_pid) = process_id_i32(old_pid) else {\n        return;\n    };",
            "let old_pid = old_pid as i32;",
            1,
        );
        assert_ne!(sabotaged, source, "preflight pid sabotage premise exists");
        assert!(
            !contract(&sabotaged),
            "bypassing the checked conversion at the real SIGKILL site must turn the detector red"
        );
    }

    #[test]
    fn plain_background_start_reexecs_through_the_supervisor() {
        let source = include_str!("main.rs");
        let production = source
            .split_once("#[cfg(test)]\nmod tests {")
            .map(|(production, _)| production)
            .expect("main production region exists");
        assert!(
            production.contains("if !child_args.iter().any(|a| a == \"--supervised\")"),
            "background re-exec must opt into the socket-owning supervisor"
        );
        assert!(
            production.contains("child_args.push(\"--supervised\".into())"),
            "plain start must hand the supervisor topology to the re-exec"
        );
        assert!(
            !production.contains("child_args.push(\"--daemon\".into())"),
            "plain background start must not bypass the supervisor"
        );
    }

    #[test]
    fn config_override_supports_separate_and_inline_values() {
        let separate = vec![
            "throttle".to_owned(),
            "start".to_owned(),
            "--config".to_owned(),
            "/tmp/separate.toml".to_owned(),
        ];
        assert_eq!(
            throttle::cli_contract::parse_start_preflight(&separate)
                .unwrap()
                .config,
            Some(PathBuf::from("/tmp/separate.toml")),
        );

        let inline = vec![
            "throttle".to_owned(),
            "start".to_owned(),
            "--config=/tmp/inline.toml".to_owned(),
        ];
        assert_eq!(
            throttle::cli_contract::parse_start_preflight(&inline)
                .unwrap()
                .config,
            Some(PathBuf::from("/tmp/inline.toml")),
        );
    }

    #[test]
    fn config_override_rejects_missing_values() {
        let missing = vec![
            "throttle".to_owned(),
            "start".to_owned(),
            "--config".to_owned(),
        ];
        assert!(throttle::cli_contract::parse_start_preflight(&missing).is_err());

        let empty = vec![
            "throttle".to_owned(),
            "start".to_owned(),
            "--config=".to_owned(),
        ];
        assert!(throttle::cli_contract::parse_start_preflight(&empty).is_err());
    }

    #[test]
    fn address_discovery_uses_the_requested_config() {
        let unique = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("throttle-main-config-{unique}"));
        std::fs::create_dir_all(&root).unwrap();
        let config = root.join("config.toml");
        std::fs::write(
            &config,
            r#"
schema_version = 2
[server]
host = "127.0.0.1"
control_port = 29181
[pools.claude]
port = 28182
[[pools.claude.accounts]]
name = "smoke"
provider = "anthropic-api"
api_key = "test-only"
"#,
        )
        .unwrap();

        assert_eq!(
            load_addrs(Some(&config)),
            vec![("claude".to_owned(), "http://127.0.0.1:28182".to_owned())],
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn address_discovery_reports_reserved_only_provider_listeners() {
        let root = std::env::temp_dir().join(format!(
            "throttle-main-reserved-config-{}",
            uuid::Uuid::new_v4()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let config = root.join("config.toml");
        std::fs::write(
            &config,
            r#"
schema_version = 5
[server]
host = "127.0.0.2"
[pools.claude]
port = 28184
[pools.codex]
port = 28185

[reserved_capacity]
enabled = true
booking_epoch_secs = 3600
max_future_epochs = 24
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
max_output_tokens = 8192
allowed_models = ["claude-sonnet-5"]

[reserved_capacity.openai]
enabled = true
generation = 1
daily_authorized_micros = 25000000
concurrency_slots = 4
starts_per_epoch = 60
max_output_tokens = 8192
allowed_models = ["gpt-5.4"]
"#,
        )
        .unwrap();

        assert_eq!(
            load_addrs(Some(&config)),
            vec![
                ("claude".to_owned(), "http://127.0.0.2:28184".to_owned()),
                ("codex".to_owned(), "http://127.0.0.2:28185".to_owned()),
            ],
        );
        std::fs::remove_dir_all(root).unwrap();
    }
}
