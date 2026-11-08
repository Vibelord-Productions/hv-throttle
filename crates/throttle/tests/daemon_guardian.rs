//! Detached recovery uses real background startup and scoped CLI replacement.
//! Every process, listener, config and lock belongs to a temporary installation.
//! The ps shim limits even a regressed host-wide stop to this test's processes.
#![cfg(target_os = "linux")]

use std::os::unix::{fs::PermissionsExt, io::AsRawFd};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use throttle::supervisor::{control_health_verdict, HealthVerdict};

struct Installation {
    root: tempfile::TempDir,
    control_port: u16,
}

impl Installation {
    fn new() -> Self {
        const {
            assert!(
                cfg!(debug_assertions),
                "test upstream requires a debug build"
            );
        }
        let root = tempfile::tempdir().unwrap();
        for dir in ["home", "data", "config", "run", "shim"] {
            std::fs::create_dir(root.path().join(dir)).unwrap();
        }
        let control = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let pool = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let control_port = control.local_addr().unwrap().port();
        let pool_port = pool.local_addr().unwrap().port();
        std::fs::write(
            root.path().join("config.toml"),
            format!(
                r#"schema_version = 5
[server]
host = "127.0.0.1"
control_port = {control_port}
telemetry = false
health_check_enabled = false
[pools.claude]
port = {pool_port}
[[pools.claude.accounts]]
name = "guardian-test"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/guardian-test"
"#
            ),
        )
        .unwrap();
        let shim = root.path().join("shim/ps");
        std::fs::write(
            &shim,
            r#"#!/bin/bash
allow=" $(tr '\n' ' ' < "$GUARDIAN_TEST_PS_ALLOW") "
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
"#,
        )
        .unwrap();
        std::fs::set_permissions(shim, std::fs::Permissions::from_mode(0o755)).unwrap();
        Self { root, control_port }
    }

    fn state(&self) -> PathBuf {
        self.root.path().join("data/throttle")
    }

    fn log(&self) -> String {
        std::fs::read_to_string(self.state().join("proxy.log")).unwrap_or_default()
    }

    fn pids(&self) -> Vec<u32> {
        let expected = format!("XDG_DATA_HOME={}", self.root.path().join("data").display());
        std::fs::read_dir("/proc")
            .unwrap()
            .filter_map(|entry| {
                let entry = entry.ok()?;
                let pid = entry.file_name().to_str()?.parse().ok()?;
                let env = std::fs::read(entry.path().join("environ")).ok()?;
                env.split(|b| *b == 0)
                    .any(|item| item == expected.as_bytes())
                    .then_some(pid)
            })
            .collect()
    }

    fn cli(&self, args: &[&str]) -> Output {
        let allow = self.root.path().join("ps-allow");
        std::fs::write(
            &allow,
            self.pids()
                .iter()
                .map(|pid| format!("{pid}\n"))
                .collect::<String>(),
        )
        .unwrap();
        let out = Command::new(cargo_bin_exe_throttle())
            .env_clear()
            .env("HOME", self.root.path().join("home"))
            .env("XDG_DATA_HOME", self.root.path().join("data"))
            .env("XDG_CONFIG_HOME", self.root.path().join("config"))
            .env("XDG_RUNTIME_DIR", self.root.path().join("run"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.path().join("shim").display()),
            )
            .env("GUARDIAN_TEST_PS_ALLOW", allow)
            .env("THROTTLE_NO_TELEMETRY", "1")
            .env("THROTTLE_TEST_UPSTREAM", "http://127.0.0.1:9")
            .env("THROTTLE_SUPERVISOR_DRAIN_TIMEOUT_MS", "1000")
            .args(["--config"])
            .arg(self.root.path().join("config.toml"))
            .args(args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "CLI {args:?}: {out:?}\n{}",
            self.log()
        );
        out
    }

    fn healthy(&self) -> bool {
        control_health_verdict(
            "127.0.0.1",
            self.control_port,
            throttle::provenance::BUILD_COMMIT,
        ) == HealthVerdict::Ours
    }

    fn owner(&self, name: &str) -> Option<u32> {
        lock_owner(&self.state().join(name))
    }

    fn wait<T>(&self, description: &str, mut probe: impl FnMut() -> Option<T>) -> T {
        let start = Instant::now();
        loop {
            if let Some(value) = probe() {
                return value;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{description}\n{}",
                self.log()
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for Installation {
    fn drop(&mut self) {
        // Exact private-root authority, never the production process table or
        // a broad name/group kill. Stop retry owners before the final sweep.
        if let Some(pid) = self.owner("throttle.guardian.lock") {
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
        for pid in self.pids() {
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) };
        }
    }
}

fn lock_owner(path: &Path) -> Option<u32> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .ok()?;
    let mut probe = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 0,
        l_len: 0,
        l_pid: 0,
    };
    let result = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETLK, &mut probe) };
    if result == 0 && probe.l_type != libc::F_UNLCK as libc::c_short {
        u32::try_from(probe.l_pid).ok()
    } else {
        None
    }
}

fn daemon_child(pid: u32) -> Option<u32> {
    let children = std::fs::read_to_string(format!("/proc/{pid}/task/{pid}/children")).ok()?;
    let children: Vec<u32> = children
        .split_whitespace()
        .filter_map(|s| s.parse().ok())
        .collect();
    match children.as_slice() {
        [only] => Some(*only),
        _ => None,
    }
}

fn kill(pid: u32) {
    assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGKILL) }, 0);
}

#[test]
fn background_guardian_preserves_orphans_recovers_and_honors_scoped_replacement() {
    let install = Installation::new();
    install.cli(&["start"]);
    let guardian = install.wait("background start did not launch guardian", || {
        install.owner("throttle.guardian.lock")
    });
    let supervisor = install.wait("missing socket owner", || install.owner("throttle.pid"));
    let daemon = install.wait("missing serving child", || daemon_child(supervisor));
    install.wait("initial daemon not healthy", || {
        install.healthy().then_some(())
    });
    assert_ne!(guardian, supervisor);

    kill(supervisor);
    install.wait("guardian did not preserve the healthy orphan", || {
        install
            .log()
            .contains("detached daemon remains healthy")
            .then_some(())
    });
    assert!(install.healthy());
    assert!(install.pids().contains(&daemon));
    assert_eq!(install.owner("throttle.pid"), None);
    assert_eq!(install.owner("throttle.guardian.lock"), Some(guardian));

    kill(daemon);
    let recovered = install.wait("guardian failed to replace crashed socket owner", || {
        install
            .owner("throttle.pid")
            .filter(|pid| *pid != supervisor)
    });
    install.wait("replacement did not serve", || {
        install.healthy().then_some(())
    });
    let orphan = install.wait("replacement child missing", || daemon_child(recovered));

    // Leave a healthy orphan and a stale supervisor pidfile again. Force-start
    // must stop the guardian and discover the same-root orphan before rebinding.
    kill(recovered);
    install.wait("socket owner did not exit", || {
        install.owner("throttle.pid").is_none().then_some(())
    });
    install.cli(&["start", "--force", "--supervised"]);
    let successor = install.wait("force-start lost guardianship", || {
        install
            .owner("throttle.guardian.lock")
            .filter(|pid| *pid != guardian)
    });
    install.wait("forced replacement did not serve", || {
        install.healthy().then_some(())
    });
    assert!(
        !install.pids().contains(&orphan),
        "forced start left the orphan alive"
    );

    let socket_owner = install.owner("throttle.pid").unwrap();
    kill(socket_owner);
    install.wait("second socket owner did not exit", || {
        install.owner("throttle.pid").is_none().then_some(())
    });
    install.cli(&["restart"]);
    install.wait("restart lost background supervision", || {
        install
            .owner("throttle.guardian.lock")
            .filter(|pid| *pid != successor)
    });
    install.wait("restart did not serve", || install.healthy().then_some(()));
    install.cli(&["stop"]);
    install.wait("stop left a recovery owner or serving process", || {
        (install.owner("throttle.guardian.lock").is_none()
            && install.owner("throttle.pid").is_none()
            && install.pids().is_empty())
        .then_some(())
    });
    assert!(!install.healthy());
    assert!(
        install.state().join("throttle.guardian.lock").is_file(),
        "stop unlinked the stable lock inode"
    );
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
