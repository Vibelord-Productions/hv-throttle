//! DEF-560 end-to-end: `throttle stop` is scoped to the resolved state
//! directory and never signals another installation's daemon.
//!
//! The world is bounded by a PATH-shimmed `ps` that filters the real process
//! table to this test's own daemons (allowlist via `DEF560_PS_ALLOW`), so the
//! REAL discovery, `/proc/<pid>/environ` scoping, and signalling code all run
//! while a regressed union-scan implementation can harm nothing on a shared
//! host — including the production daemon this defect could otherwise kill.
//! The load-bearing sabotage direction is leg 1/2's "sibling B SURVIVES";
//! a return to the pre-fix union scan turns both legs red.
#![cfg(all(unix, target_os = "linux"))]

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

fn throttle_bin() -> &'static str {
    cargo_bin_exe_throttle()
}

struct DaemonEnv {
    home: PathBuf,
    data: PathBuf,
    config: PathBuf,
}

fn free_ports(n: usize) -> Vec<u16> {
    // Bind-to-zero probes; listeners drop before the daemons start. The
    // window is small and a collision fails loudly, never silently.
    let listeners: Vec<std::net::TcpListener> = (0..n)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("probe port"))
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().expect("addr").port())
        .collect()
}

fn make_env(root: &Path, tag: &str) -> DaemonEnv {
    let base = root.join(tag);
    let home = base.join("home");
    let data = base.join("data");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&data).expect("data");
    let ports = free_ports(3);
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
name = "scope-test"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/scope-test"
[pools.codex]
port = {}
"#,
            ports[0], ports[1], ports[2]
        ),
    )
    .expect("config");
    DaemonEnv { home, data, config }
}

fn pid_file(env: &DaemonEnv) -> PathBuf {
    env.data.join("throttle").join("throttle.pid")
}

/// F_GETLK probe from the test process: the daemon must HOLD the write lock
/// for its lifetime (kernel-truth ownership; DEF-560 lock anchor).
fn lock_owner(env: &DaemonEnv) -> Option<u32> {
    use std::os::unix::io::AsRawFd as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pid_file(env))
        .ok()?;
    let mut probe = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    };
    let rc = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut probe) };
    if rc != 0 || probe.l_type == libc::F_UNLCK as libc::c_short {
        return None;
    }
    u32::try_from(probe.l_pid).ok()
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

fn spawn_daemon(env: &DaemonEnv) -> (Child, u32) {
    let child = Command::new(throttle_bin())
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
    // Reap on the failure path too — no zombie escapes this function.
    let _ = child.kill();
    let _ = child.wait();
    panic!(
        "daemon was still running after 20 seconds and never wrote its pid file at {}; its \
         stderr ended with:\n{}",
        pf.display(),
        daemon_stderr_tail(env)
    );
}

/// Child-handle liveness is the only authoritative probe here: the daemons
/// are this test's own children, so a killed one becomes a zombie until
/// reaped and `kill(pid, 0)` would report it alive forever — in BOTH
/// directions that zombie ambiguity could fake a verdict (a dead sibling
/// still "surviving", a stopped daemon still "running").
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

/// The bounded-world `ps`: passes through to the real binary, then narrows
/// visibility to the allowlisted pids. `-p <pid>` queries for pids outside
/// the allowlist print nothing (the process is "not visible").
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
# DEF-560 test shim: the real ps, narrowed to the allowlisted pids.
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

/// Owns every spawned daemon: kill + wait on EVERY path (drop included), so
/// no child escapes unreaped regardless of which assertion fires first.
struct Reaper(Vec<Child>);
impl Drop for Reaper {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

#[test]
fn stop_is_scoped_to_its_state_dir_and_all_is_the_explicit_escape() {
    let root = std::env::temp_dir().join(format!("def560-scope-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");

    let env_a = make_env(&root, "a");
    let env_b = make_env(&root, "b");
    let (child_a, pid_a) = spawn_daemon(&env_a);
    let (child_b, pid_b) = spawn_daemon(&env_b);
    let mut reaper = Reaper(vec![child_a, child_b]);
    let (a, b) = (0usize, 1usize);
    let (shim_dir, allow_file) = write_ps_shim(&root, &[pid_a, pid_b]);

    // Lock anchor: both daemons hold their pidfile write locks (kernel
    // truth observable from another process).
    assert_eq!(lock_owner(&env_a), Some(pid_a), "A does not hold its lock");
    assert_eq!(lock_owner(&env_b), Some(pid_b), "B does not hold its lock");

    // Leg 1 — lock-primacy: poison A's pidfile CONTENT with a bogus pid;
    // the held lock still identifies the true owner and stop kills exactly A.
    std::fs::write(pid_file(&env_a), "4000000\n").expect("poison content");
    let out = run_stop(&env_a, &shim_dir, &allow_file, false);
    assert!(out.status.success(), "scoped stop failed: {out:?}");
    assert!(
        wait_child_dead(&mut reaper.0[a], Duration::from_secs(10)),
        "daemon A survived its own scoped stop (lock-owner discovery failed)"
    );
    assert!(
        child_alive(&mut reaper.0[b]),
        "SIBLING DAEMON B WAS KILLED: the scoped stop regressed to the \
         pre-DEF-560 union scan"
    );
    assert!(!pid_file(&env_a).exists(), "A's pid file survives its stop");

    // Leg 2 — orphan fallback: a daemon in A whose pid file is deleted is
    // recovered via the environ-scoped scan; B is listed as foreign, alive.
    let (child_a2, pid_a2) = spawn_daemon(&env_a);
    reaper.0.push(child_a2);
    let a2 = 2usize;
    std::fs::write(&allow_file, format!("{pid_a2}\n{pid_b}\n")).expect("allow update");
    std::fs::remove_file(pid_file(&env_a)).expect("orphan A2");
    let out = run_stop(&env_a, &shim_dir, &allow_file, false);
    assert!(out.status.success(), "orphan-fallback stop failed: {out:?}");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        wait_child_dead(&mut reaper.0[a2], Duration::from_secs(10)),
        "orphaned daemon A2 was not recovered by the environ-scoped fallback"
    );
    assert!(
        child_alive(&mut reaper.0[b]),
        "SIBLING DAEMON B WAS KILLED in the orphan fallback"
    );
    assert!(
        stdout.contains("leaving daemon pid") && stdout.contains(&pid_b.to_string()),
        "foreign daemon was not listed for the operator: {stdout}"
    );

    // Leg 3 — the explicit escape: --all stops the remaining sibling too.
    let out = run_stop(&env_a, &shim_dir, &allow_file, true);
    assert!(out.status.success(), "stop --all failed: {out:?}");
    assert!(
        wait_child_dead(&mut reaper.0[b], Duration::from_secs(10)),
        "stop --all left daemon B running"
    );

    drop(reaper);
    let _ = std::fs::remove_dir_all(&root);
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
