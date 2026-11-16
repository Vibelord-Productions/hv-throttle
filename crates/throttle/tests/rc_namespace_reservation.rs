//! 0.3.5 item 1 — the `throttle-rc` namespace reservation proof (DEF-598).
//!
//! The Phase 0.4 RC candidate runs as a SIBLING PRODUCT on the same host as
//! the production daemon: binary/package `throttle-rc`, control port `39081`,
//! data ports `10082`/`10083`, and its own config/data roots
//! (`docs/v1/plans/03-release-candidate-slice.md`). That co-tenancy is only
//! safe if production process discovery can never admit the RC namespace.
//! Both production comm verifiers were SUBSTRING matches
//! (`comm.contains("throttle")` — `src/cli.rs` `comm_is_throttle`,
//! `src/main.rs` `pid_is_throttle`), and `"throttle-rc"` contains
//! `"throttle"`, so `throttle stop --all` — the explicit whole-host escape —
//! would kill a future RC daemon (DEF-598; observed red at `17d1c35a`).
//!
//! Like `daemon_stop_scope.rs` (whose world-bounding helpers this file
//! deliberately mirrors), every discovery/`ps` read here runs behind a
//! PATH-shimmed bounded process table, so a REGRESSED substring
//! implementation can kill nothing on a shared host beyond this test's own
//! child daemons.
//!
//! Scope note: today's binary derives its state dir as
//! `<data_local_dir>/throttle`; the `throttle-rc`-NAMED subdirectories are
//! Phase 0.4's `product.rs` work. Root disjointness is proven here with
//! disjoint XDG roots per daemon — the invariant Phase 0.4 inherits is
//! "distinct roots, distinct ports, distinct comm, and production discovery
//! blind to the RC comm".
#![cfg(all(unix, target_os = "linux"))]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

/// The reserved RC namespace port tuple
/// (`docs/v1/plans/03-release-candidate-slice.md`): control, claude data,
/// codex data — and, since per-user integrations W2, the RC tool-gateway
/// listen `28083` (`RC_IDENTITY.default_ports.tool_gateway`), reserved
/// disjoint from the production gateway's `18083`.
const RC_CONTROL_PORT: u16 = 39081;
const RC_CLAUDE_PORT: u16 = 10082;
const RC_CODEX_PORT: u16 = 10083;
const RC_TOOL_GATEWAY_PORT: u16 = 28083;
/// The PRODUCTION tool-gateway listen (`tool_gateway::registry::DEFAULT_LISTEN`,
/// projected as `PRODUCTION_IDENTITY.default_ports.tool_gateway`). Reserved
/// here so the RC namespace can never be pointed at the socket the deployed
/// daemon's gateway owns.
const PRODUCTION_TOOL_GATEWAY_PORT: u16 = 18083;

fn throttle_bin() -> &'static str {
    cargo_bin_exe_throttle()
}

struct DaemonEnv {
    home: PathBuf,
    data: PathBuf,
    config: PathBuf,
}

fn free_ports(n: usize) -> Vec<u16> {
    let listeners: Vec<std::net::TcpListener> = (0..n)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("probe port"))
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().expect("addr").port())
        .collect()
}

fn write_config(base: &Path, ports: [u16; 3]) -> PathBuf {
    let config = base.join("config.toml");
    std::fs::write(
        &config,
        format!(
            r#"schema_version = 4
[server]
host = "127.0.0.1"
control_port = {}
[pools.claude]
port = {}
[[pools.claude.accounts]]
name = "rc-reservation-test"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/rc-reservation-test"
[pools.codex]
port = {}
"#,
            ports[0], ports[1], ports[2]
        ),
    )
    .expect("config");
    config
}

fn make_env(root: &Path, tag: &str, ports: Option<[u16; 3]>) -> DaemonEnv {
    let base = root.join(tag);
    let home = base.join("home");
    let data = base.join("data");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&data).expect("data");
    let ports = ports.unwrap_or_else(|| {
        let p = free_ports(3);
        [p[0], p[1], p[2]]
    });
    let config = write_config(&base, ports);
    DaemonEnv { home, data, config }
}

fn pid_file(env: &DaemonEnv) -> PathBuf {
    env.data.join("throttle").join("throttle.pid")
}

/// Where a spawned daemon's stderr goes: beside its configuration file,
/// outside its data and home folders, so no assertion over those sees it.
fn daemon_stderr(env: &DaemonEnv) -> PathBuf {
    env.config.with_extension("stderr")
}

/// The last lines of a spawned daemon's stderr, for a failure message.
fn daemon_stderr_tail(env: &DaemonEnv) -> String {
    let text = String::from_utf8_lossy(&std::fs::read(daemon_stderr(env)).unwrap_or_default())
        .into_owned();
    let lines: Vec<&str> = text.lines().collect();
    let tail = lines[lines.len().saturating_sub(20)..].join("\n");
    if tail.is_empty() {
        "(nothing)".to_owned()
    } else {
        tail
    }
}

fn spawn_daemon_from(bin: &Path, env: &DaemonEnv) -> (Child, u32) {
    let child = Command::new(bin)
        .args([
            "--config",
            env.config.to_str().unwrap(),
            "start",
            "--foreground",
        ])
        .env("HOME", &env.home)
        .env("XDG_DATA_HOME", &env.data)
        .env("XDG_CONFIG_HOME", env.home.join(".config"))
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .stdout(Stdio::null())
        .stderr(std::fs::File::create(daemon_stderr(env)).expect("the daemon's stderr file"))
        .spawn()
        .expect("spawn daemon");
    let mut child = child;
    let deadline = Instant::now() + Duration::from_secs(20);
    let pf = pid_file(env);
    while Instant::now() < deadline {
        if let Ok(content) = std::fs::read_to_string(&pf) {
            if let Ok(pid) = content.trim().parse::<u32>() {
                return (child, pid);
            }
        }
        // VIBE-3304: a daemon that has exited will never write the file.
        // Say so at once, with its status and what it said, in place of
        // waiting out the bound beside a dead process.
        if let Ok(Some(status)) = child.try_wait() {
            panic!(
                "daemon exited ({status}) before it wrote its pid file at {}; its stderr \
                 ended with:\n{}",
                pf.display(),
                daemon_stderr_tail(env)
            );
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!(
        "daemon was still running after 20 seconds and never wrote its pid file at {}; its \
         stderr ended with:\n{}",
        pf.display(),
        daemon_stderr_tail(env)
    );
}

/// Copy the built binary under the RC product name so the child's kernel comm
/// really is `throttle-rc` (comm is the executable basename; 11 chars, within
/// the 15-char Linux comm bound).
fn rc_binary(root: &Path) -> PathBuf {
    let dir = root.join("rc-bin");
    std::fs::create_dir_all(&dir).expect("rc-bin dir");
    let rc = dir.join("throttle-rc");
    std::fs::copy(throttle_bin(), &rc).expect("copy rc binary");
    rc
}

fn child_alive(child: &mut Child) -> bool {
    matches!(child.try_wait(), Ok(None))
}

fn wait_child_dead(child: &mut Child, budget: Duration) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if !child_alive(child) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    !child_alive(child)
}

/// The bounded-world `ps` (same shim contract as `daemon_stop_scope.rs`):
/// passes through to the real binary, then narrows visibility to the
/// allowlisted pids.
fn write_ps_shim(root: &Path, allow: &[u32]) -> (PathBuf, PathBuf) {
    let shim_dir = root.join("shim");
    std::fs::create_dir_all(&shim_dir).expect("shim dir");
    let allow_file = root.join("ps-allow");
    let mut f = std::fs::File::create(&allow_file).expect("allow file");
    for pid in allow {
        writeln!(f, "{pid}").expect("write allow");
    }
    let shim = shim_dir.join("ps");
    std::fs::write(
        &shim,
        r#"#!/bin/bash
# RC-reservation test shim: the real ps, narrowed to the allowlisted pids.
allow=" $(tr '\n' ' ' < "$DEF560_PS_ALLOW") "
for arg in "$@"; do
  if [ "$prev" = "-p" ]; then
    case "$allow" in *" $arg "*) exec /usr/bin/ps "$@";; *) exit 0;; esac
  fi
  prev="$arg"
done
/usr/bin/ps "$@" | while IFS= read -r line; do
  pid="${line%%[!0-9 ]*}"; pid="${pid// /}"
  case "$allow" in *" $pid "*) printf '%s\n' "$line";; esac
done
exit 0
"#,
    )
    .expect("shim body");
    let mut perms = std::fs::metadata(&shim).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(&shim, perms).expect("chmod");
    (shim_dir, allow_file)
}

fn run_stop(env: &DaemonEnv, shim_dir: &Path, allow_file: &Path, all: bool) -> Output {
    let path = format!(
        "{}:{}",
        shim_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let mut args = vec!["--config", env.config.to_str().unwrap(), "stop"];
    if all {
        args.push("--all");
    }
    Command::new(throttle_bin())
        .args(&args)
        .env("HOME", &env.home)
        .env("XDG_DATA_HOME", &env.data)
        .env("XDG_CONFIG_HOME", env.home.join(".config"))
        .env("PATH", path)
        .env("DEF560_PS_ALLOW", allow_file)
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .output()
        .expect("run stop")
}

struct Reaper(Vec<Child>);
impl Drop for Reaper {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

/// D2 then D1 in one sequential body (the two legs share the fixed RC port
/// tuple, so they must not run concurrently in the test binary):
///
/// * **D2 (regression pin):** a production-scoped `stop` — pidfile gone, so
///   the discovery fallback runs — leaves the RC daemon untouched.
/// * **D1 (the DEF-598 detector):** production `stop --all`, the explicit
///   whole-host escape, stops every PRODUCTION daemon and still leaves the
///   RC daemon running. Red before the exact-comm admission fix: the
///   substring match admitted `throttle-rc` and killed it.
#[test]
fn rc_namespace_survives_production_stop_and_stop_all() {
    let root = std::env::temp_dir().join(format!("rc-namespace-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");

    // The RC daemon on its reserved tuple, from a binary really named
    // `throttle-rc`, under its own disjoint roots.
    let rc_bin = rc_binary(&root);
    let rc_env = make_env(
        &root,
        "throttle-rc",
        Some([RC_CONTROL_PORT, RC_CLAUDE_PORT, RC_CODEX_PORT]),
    );
    let (rc_child, rc_pid) = spawn_daemon_from(&rc_bin, &rc_env);

    // A production-shaped sibling on ephemeral ports.
    let prod_env = make_env(&root, "prod", None);
    let (prod_child, prod_pid) = spawn_daemon_from(Path::new(throttle_bin()), &prod_env);

    let mut reaper = Reaper(vec![rc_child, prod_child]);
    let (rc, prod) = (0usize, 1usize);
    let (shim_dir, allow_file) = write_ps_shim(&root, &[rc_pid, prod_pid]);

    // D2 — scoped stop with the pidfile removed exercises the discovery
    // fallback; it must not admit (or signal) the RC namespace.
    std::fs::remove_file(pid_file(&prod_env)).expect("orphan prod");
    let out = run_stop(&prod_env, &shim_dir, &allow_file, false);
    assert!(out.status.success(), "scoped stop failed: {out:?}");
    assert!(
        wait_child_dead(&mut reaper.0[prod], Duration::from_secs(10)),
        "orphaned production daemon was not recovered by the scoped fallback"
    );
    assert!(
        child_alive(&mut reaper.0[rc]),
        "RC DAEMON WAS KILLED by a production-SCOPED stop: discovery admitted \
         the foreign `throttle-rc` namespace"
    );

    // D1 — the whole-host escape. Respawn a production daemon first so the
    // escape has a legitimate target and the "stop works at all" direction
    // stays pinned.
    let (prod_child2, prod_pid2) = spawn_daemon_from(Path::new(throttle_bin()), &prod_env);
    reaper.0.push(prod_child2);
    let prod2 = 2usize;
    std::fs::write(&allow_file, format!("{rc_pid}\n{prod_pid2}\n")).expect("allow update");
    let out = run_stop(&prod_env, &shim_dir, &allow_file, true);
    assert!(out.status.success(), "stop --all failed: {out:?}");
    assert!(
        wait_child_dead(&mut reaper.0[prod2], Duration::from_secs(10)),
        "stop --all left the production daemon running"
    );
    assert!(
        child_alive(&mut reaper.0[rc]),
        "RC DAEMON WAS KILLED: production `stop --all` admitted a foreign \
         product namespace through the substring comm match (DEF-598)"
    );

    // The RC daemon still owns its namespace after both production stops:
    // its pidfile still names it.
    let rc_pf = std::fs::read_to_string(pid_file(&rc_env)).expect("rc pidfile");
    assert_eq!(
        rc_pf.trim().parse::<u32>().ok(),
        Some(rc_pid),
        "the RC daemon's pidfile no longer names it after production stops"
    );

    drop(reaper);
    let _ = std::fs::remove_dir_all(&root);
}

/// D3 — the reserved RC port tuple is disjoint from every compiled
/// production default. The production set is collected from the REAL
/// sources — `ServerConfig::default()` and the emitted `config_template`
/// — plus the two compiled defaults that have no public accessor
/// (`PoolConfig::kimi_default` port 8095, `PoolConfig::deepseek_default`
/// port 8090, `PoolConfig::muse_code_default` port 8097,
/// `PoolConfig::zai_default` port 8098, and the shannon gateway's documented
/// default 18082, all
/// `src/config.rs`), plus the tool-gateway listen port `18083`
/// (`tool_gateway::registry::DEFAULT_LISTEN`, projected as
/// `PRODUCTION_IDENTITY.default_ports.tool_gateway`), pinned here with
/// their anchors so a collision introduced there still fails this test.
#[test]
fn rc_port_tuple_reserved() {
    let production = production_default_ports();
    // The defaults this test exists to guard must actually be in the set —
    // an accessor change that silently emptied the collection would
    // otherwise make the disjointness below vacuous.
    for expected in [19081u16, 8082, 8083, 8095, 8090, 8097, 8098, 18082, 18083] {
        assert!(
            production.contains(&expected),
            "production default port {expected} missing from the collected set \
             {production:?} — the collection went vacuous"
        );
    }
    // The RC namespace now reserves a FOURTH port: its tool-gateway listen
    // (`RC_IDENTITY.default_ports.tool_gateway`). `throttle-rc tools init`
    // generates a `[gateway]` block from it, so an RC gateway and the
    // production gateway must never be able to claim the same socket.
    let rc_tuple = [
        RC_CONTROL_PORT,
        RC_CLAUDE_PORT,
        RC_CODEX_PORT,
        RC_TOOL_GATEWAY_PORT,
        // The Muse Code and Z.ai pool listeners (10097/10098).
        throttle_base::product::RC_IDENTITY.default_ports.muse_code,
        throttle_base::product::RC_IDENTITY.default_ports.zai,
    ];
    assert_eq!(
        tuple_disjoint(&rc_tuple, &production),
        Ok(()),
        "the reserved RC tuple collides with a compiled production default"
    );

    // Negative arm: the helper itself must reject a colliding tuple, or the
    // assertion above proves nothing. Both the historical collision (the
    // production control port) and the new one (the production tool-gateway
    // listen) must be caught.
    let colliding = [19081u16, RC_CLAUDE_PORT, RC_CODEX_PORT];
    assert!(
        tuple_disjoint(&colliding, &production).is_err(),
        "the disjointness helper accepted a tuple that reuses production \
         control port 19081"
    );
    let gateway_colliding = [
        RC_CONTROL_PORT,
        RC_CLAUDE_PORT,
        RC_CODEX_PORT,
        PRODUCTION_TOOL_GATEWAY_PORT,
    ];
    assert!(
        tuple_disjoint(&gateway_colliding, &production).is_err(),
        "the disjointness helper accepted an RC tuple whose tool gateway reuses the \
         production tool-gateway listen {PRODUCTION_TOOL_GATEWAY_PORT} — two products \
         would race for one socket"
    );
}

/// The compiled identity projections must agree with the literals this file
/// reserves. Without this arm the reservation above pins numbers that no
/// production code path actually uses.
#[test]
fn rc_reserved_tuple_matches_the_compiled_identities() {
    use throttle_base::product::{PRODUCTION_IDENTITY, RC_IDENTITY};

    assert_eq!(
        RC_IDENTITY.default_ports.claude, RC_CLAUDE_PORT,
        "the RC identity's claude port drifted from the reserved namespace"
    );
    assert_eq!(
        RC_IDENTITY.default_ports.codex, RC_CODEX_PORT,
        "the RC identity's codex port drifted from the reserved namespace"
    );
    assert_eq!(
        RC_IDENTITY.default_ports.tool_gateway, RC_TOOL_GATEWAY_PORT,
        "the RC identity's tool-gateway port drifted from the reserved namespace"
    );
    assert_eq!(
        PRODUCTION_IDENTITY.default_ports.tool_gateway, PRODUCTION_TOOL_GATEWAY_PORT,
        "the production identity's tool-gateway port drifted from the reserved literal"
    );
    // ...and the production projection is the port the operator registry
    // writer actually emits, which is what an RC listener would collide with.
    assert_eq!(
        throttle::tool_gateway::registry::DEFAULT_LISTEN,
        format!("127.0.0.1:{PRODUCTION_TOOL_GATEWAY_PORT}"),
        "`tools init` no longer emits the reserved production tool-gateway listen"
    );
}

fn production_default_ports() -> std::collections::BTreeSet<u16> {
    let mut ports = std::collections::BTreeSet::new();
    let server = throttle::config::ServerConfig::default();
    ports.insert(server.port);
    ports.insert(server.control_port);
    // Compiled pool defaults without a public accessor, pinned with anchors:
    // src/config.rs PoolConfig::{claude,codex,kimi,deepseek,muse_code,zai}_default
    // and the documented shannon gateway default 0.0.0.0:18082.
    ports.insert(8082);
    ports.insert(8083);
    ports.insert(8095);
    ports.insert(8090);
    ports.insert(8097);
    ports.insert(8098);
    ports.insert(18082);
    // The tool-gateway listen `throttle tools init` generates. Taken from the
    // REAL source (`tool_gateway::registry::DEFAULT_LISTEN`) rather than a
    // literal, so moving that default moves this reservation with it instead
    // of silently un-reserving the old port.
    ports.insert(
        throttle::tool_gateway::registry::DEFAULT_LISTEN
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .expect("the operator registry default listen carries a parsable port"),
    );
    // Every port literal the emitted config template writes.
    let template = throttle::config::config_template(&[]);
    for line in template.lines() {
        let line = line.trim();
        for key in ["port = ", "control_port = "] {
            if let Some(rest) = line.strip_prefix(key) {
                if let Ok(p) = rest.trim().parse::<u16>() {
                    ports.insert(p);
                }
            }
        }
    }
    ports
}

fn tuple_disjoint(
    tuple: &[u16],
    production: &std::collections::BTreeSet<u16>,
) -> Result<(), String> {
    let collisions: Vec<u16> = tuple
        .iter()
        .copied()
        .filter(|p| production.contains(p))
        .collect();
    if collisions.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "RC tuple ports {collisions:?} collide with production defaults"
        ))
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
