//! 0.3.5 item 1 — the two-daemon overwrite/lock matrix (D4).
//!
//! Composes the DEF-560 lock scoping and the DEF-563 post-bind pidfile stamp
//! into the one matrix no integration test pinned before: two CURRENT daemons
//! with DISTINCT state dirs cannot stop, discover, lock, or overwrite each
//! other —
//!
//! * **same ports:** the second daemon loses the bind race and dies WITHOUT
//!   disturbing the winner's pidfile content, fcntl lock ownership, state-dir
//!   file set, or listening socket (DEF-563 means the loser never stamps a
//!   pidfile at all — not into its own state dir, and never into the
//!   winner's);
//! * **distinct ports:** both run concurrently, and each is stoppable ONLY by
//!   its own environment's scoped `stop` (DEF-560).
//!
//! World-bounding mirrors `daemon_stop_scope.rs`: every `stop` runs behind
//! the PATH-shimmed bounded `ps` table so a regressed union-scan build can
//! harm nothing on a shared host.
//!
//! Deliberate non-assertion: byte- or set-equality over state files daemon A
//! itself writes on its own cadence (state.json appeared mid-test in the
//! base run) would turn A's LEGITIMATE writes into false reds. The isolation
//! claim is "B writes nothing into and removes nothing from A's root",
//! pinned by the distinct-root layout plus the pidfile-bytes, lock-owner,
//! and no-file-lost assertions below.
#![cfg(all(unix, target_os = "linux"))]

use std::collections::BTreeSet;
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
    let listeners: Vec<std::net::TcpListener> = (0..n)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("probe port"))
        .collect();
    listeners
        .iter()
        .map(|l| l.local_addr().expect("addr").port())
        .collect()
}

fn make_env(root: &Path, tag: &str, ports: Option<[u16; 3]>) -> (DaemonEnv, [u16; 3]) {
    let base = root.join(tag);
    let home = base.join("home");
    let data = base.join("data");
    std::fs::create_dir_all(&home).expect("home");
    std::fs::create_dir_all(&data).expect("data");
    let ports = ports.unwrap_or_else(|| {
        let p = free_ports(3);
        [p[0], p[1], p[2]]
    });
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
name = "two-instance-test"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/two-instance-test"
[pools.codex]
port = {}
"#,
            ports[0], ports[1], ports[2]
        ),
    )
    .expect("config");
    (DaemonEnv { home, data, config }, ports)
}

fn pid_file(env: &DaemonEnv) -> PathBuf {
    env.data.join("throttle").join("throttle.pid")
}

/// F_GETLK probe from the test process (same anchor as `daemon_stop_scope`).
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

fn spawn_child(env: &DaemonEnv) -> Child {
    Command::new(throttle_bin())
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
        .expect("spawn daemon")
}

fn spawn_daemon(env: &DaemonEnv) -> (Child, u32) {
    let mut child = spawn_child(env);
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
# Two-instance test shim: the real ps, narrowed to the allowlisted pids.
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

fn run_stop(env: &DaemonEnv, shim_dir: &Path, allow_file: &Path) -> Output {
    let path = format!(
        "{}:{}",
        shim_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(throttle_bin())
        .args(["--config", env.config.to_str().unwrap(), "stop"])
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

/// Recursive file listing of a state root (relative paths, no contents).
fn file_set(root: &Path) -> BTreeSet<PathBuf> {
    fn walk(dir: &Path, base: &Path, out: &mut BTreeSet<PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                walk(&p, base, out);
            } else if let Ok(rel) = p.strip_prefix(base) {
                out.insert(rel.to_path_buf());
            }
        }
    }
    let mut out = BTreeSet::new();
    walk(root, root, &mut out);
    out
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

#[test]
fn two_daemons_cannot_stop_lock_or_overwrite_each_other() {
    let root = std::env::temp_dir().join(format!("two-instance-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");

    // ── Leg 1: same ports, distinct state dirs — B loses the bind race. ──
    let (env_a, ports_a) = make_env(&root, "a", None);
    let (child_a, pid_a) = spawn_daemon(&env_a);
    let mut reaper = Reaper(vec![child_a]);
    let a = 0usize;

    assert_eq!(lock_owner(&env_a), Some(pid_a), "A does not hold its lock");
    let pidfile_a_before = std::fs::read(pid_file(&env_a)).expect("A pidfile");
    let files_a_before = file_set(&env_a.data);

    let (env_b, _) = make_env(&root, "b-same-ports", Some(ports_a));
    let mut child_b = spawn_child(&env_b);
    let b_died = wait_child_dead(&mut child_b, Duration::from_secs(20));
    let b_status = child_b.try_wait().ok().flatten();
    assert!(
        b_died,
        "daemon B survived a bind race it must lose (ports {ports_a:?} are A's); \
         two daemons are serving the same ports"
    );
    // DEF-563 post-bind stamp: the loser never wrote a pidfile — its own
    // state dir has none, and A's is untouched.
    assert!(
        !pid_file(&env_b).exists(),
        "the bind-race loser stamped a pidfile before binding (DEF-563 regression); \
         loser exit status: {b_status:?}"
    );
    assert!(
        child_alive(&mut reaper.0[a]),
        "daemon A died when B lost the bind race"
    );
    assert_eq!(
        std::fs::read(pid_file(&env_a)).expect("A pidfile after"),
        pidfile_a_before,
        "A's pidfile bytes changed while B lost the bind race"
    );
    assert_eq!(
        lock_owner(&env_a),
        Some(pid_a),
        "A no longer holds its own pidfile lock after B's bind-race loss"
    );
    // A's own daemon legitimately ADDS files on its own cadence (state.json
    // appeared here in the base run), so the destruction direction is the
    // isolation pin: nothing B did may REMOVE a file from A's root.
    let files_a_after = file_set(&env_a.data);
    let lost: Vec<_> = files_a_before.difference(&files_a_after).collect();
    assert!(
        lost.is_empty(),
        "files vanished from A's state dir while B lost the bind race: {lost:?}"
    );
    // A still owns its sockets: a fresh connect to A's control port succeeds.
    assert!(
        std::net::TcpStream::connect(("127.0.0.1", ports_a[0])).is_ok(),
        "A's control port {} no longer accepts connections",
        ports_a[0]
    );

    // ── Leg 2: distinct ports — concurrent daemons, each stoppable only by
    // its own environment. ──
    let (env_c, _ports_c) = make_env(&root, "c-distinct-ports", None);
    let (child_c, pid_c) = spawn_daemon(&env_c);
    reaper.0.push(child_c);
    let c = 1usize;
    assert_eq!(lock_owner(&env_c), Some(pid_c), "C does not hold its lock");
    assert!(
        child_alive(&mut reaper.0[a]) && child_alive(&mut reaper.0[c]),
        "concurrent distinct-port daemons did not coexist"
    );

    let (shim_dir, allow_file) = write_ps_shim(&root, &[pid_a, pid_c]);

    // C's scoped stop kills exactly C.
    let out = run_stop(&env_c, &shim_dir, &allow_file);
    assert!(out.status.success(), "C's scoped stop failed: {out:?}");
    assert!(
        wait_child_dead(&mut reaper.0[c], Duration::from_secs(10)),
        "daemon C survived its own scoped stop"
    );
    assert!(
        child_alive(&mut reaper.0[a]),
        "DAEMON A WAS KILLED by C's scoped stop: stop crossed a state-dir \
         boundary (DEF-560 regression)"
    );
    assert_eq!(
        lock_owner(&env_a),
        Some(pid_a),
        "A lost its lock across C's stop"
    );

    // A's scoped stop kills exactly A.
    let out = run_stop(&env_a, &shim_dir, &allow_file);
    assert!(out.status.success(), "A's scoped stop failed: {out:?}");
    assert!(
        wait_child_dead(&mut reaper.0[a], Duration::from_secs(10)),
        "daemon A survived its own scoped stop"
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
