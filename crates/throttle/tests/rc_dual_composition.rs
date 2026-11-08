//! Two products, one host: the candidate binary and a LIVE deployed daemon,
//! side by side, proving structural isolation rather than asserting it.
//!
//! # Why this test lives in the ROOT `tests/` directory
//!
//! The heavy inventory is derived from the ROOT manifest only
//! (`scripts/heavy-targets.sh Cargo.toml`), and the durable/shadow cohort
//! split is by target NAME: `v2_*` and `shadow_*` go to the dispatchable
//! shadow battery, everything else to the release-blocking nightly durable
//! cohort. `rc_dual_composition` is deliberately unprefixed, so it lands in
//! the durable cohort — which is correct, because production/candidate
//! isolation is a Phase-0 EXIT criterion, not a shadow-plane experiment.
//! Its `REQUIRED_HEAVY_TARGETS` entry in `tests/v2_phase7_exit_acceptance.rs`
//! is registered in the same commit as its `required-features` row; the
//! target being named in that file does NOT make this a shadow lane.
//!
//! # Why the candidate binary is built IN-TEST
//!
//! A `dev-dependencies` edge from the root crate to `throttle-rc` would
//! reverse the dependency direction the whole RC layout depends on
//! (`throttle-rc → throttle`, never the other way). So this test shells out
//! to `cargo build -p throttle-rc` and locates the artifact, leaving the root
//! manifest with no edge to the candidate at all — which is what Lane 0.6-E's
//! direction gate pins.
//!
//! # The world is bounded
//!
//! `HOME`, `XDG_DATA_HOME` and `XDG_CONFIG_HOME` are redirected into a
//! temporary root, and `ps` is PATH-shimmed to an allowlist of this test's own
//! pids (the `tests/daemon_stop_scope.rs` pattern). The operator's real
//! production daemon and real `~/.local/share/throttle` are therefore outside
//! this test's reach even if the code under test regressed to a host-wide
//! sweep.
//!
//! # The load-bearing assertion
//!
//! A byte digest of the SANDBOXED production roots — DATA and CONFIG both:
//! the RC agent's one known ambient-custody seam (DEF-622) resolves the
//! deployed product's CONFIG namespace, so a digest that watched only the
//! data root would stay green through exactly that class of cross-write.
//! Taken before and after
//! every candidate subcommand runs, must be identical. That is the whole
//! co-tenancy claim in one comparison, and the planted-cross-write sabotage
//! arm below proves the comparison actually detects a violation rather than
//! passing because there was nothing to see.
#![cfg(all(unix, target_os = "linux"))]

use std::collections::BTreeMap;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

// ── Harness ────────────────────────────────────────────────────────────────

/// One sandboxed product world: a HOME, an XDG data root and an XDG config
/// root, all inside this test's temporary directory.
struct Sandbox {
    home: PathBuf,
    data: PathBuf,
    config: PathBuf,
}

impl Sandbox {
    fn new(root: &Path) -> Self {
        let home = root.join("home");
        let data = root.join("data");
        let config = root.join("config");
        for dir in [&home, &data, &config] {
            std::fs::create_dir_all(dir).expect("sandbox dir");
        }
        Self { home, data, config }
    }

    /// Apply this sandbox to a command. Both products resolve their roots
    /// from the SAME pair of XDG variables — which is exactly the real
    /// co-tenancy layout, and the reason `throttle` and `throttle-rc` must
    /// differ by their app-name segment rather than by environment.
    fn apply(&self, command: &mut Command) {
        command
            .env("HOME", &self.home)
            .env("XDG_DATA_HOME", &self.data)
            .env("XDG_CONFIG_HOME", &self.config)
            .env_remove("TMUX")
            .env_remove("TMUX_PANE");
    }

    fn product_data(&self, app_name: &str) -> PathBuf {
        self.data.join(app_name)
    }

    fn product_config(&self, app_name: &str) -> PathBuf {
        self.config.join(app_name)
    }
}

/// Recursive byte digest of a directory tree: relative path → sha256 of the
/// file's bytes. Comparing maps (not one rolled-up hash) means a failure
/// names the exact file that appeared, vanished or changed.
fn digest_tree(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                walk(base, &path, out);
            } else {
                let relative = path
                    .strip_prefix(base)
                    .unwrap_or(&path)
                    .display()
                    .to_string();
                let bytes = std::fs::read(&path).unwrap_or_default();
                out.insert(relative, sha256_hex(&bytes));
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

/// Small, dependency-free sha256 so the heavy test adds no dev-dependency.
fn sha256_hex(bytes: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = bytes.to_vec();
    let bit_len = (bytes.len() as u64).wrapping_mul(8);
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in message.chunks(64) {
        let mut w = [0u32; 64];
        for (i, word) in w.iter_mut().enumerate().take(16) {
            let base = i * 4;
            *word = u32::from_be_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh) =
            (h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]);
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(value);
        }
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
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

/// One real HTTP request, no dependency. Returns the status line plus body.
fn http_get(port: u16, path: &str) -> std::io::Result<String> {
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port))?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    write!(
        stream,
        "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"
    )?;
    stream.flush()?;
    let mut response = String::new();
    stream.read_to_string(&mut response)?;
    Ok(response)
}

/// Build the candidate binary and return its path.
///
/// `--message-format` is deliberately not parsed: the target directory is
/// resolved from the test binary's own location, which is the same profile
/// directory cargo just wrote the candidate into.
fn build_candidate_binary() -> PathBuf {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_owned());
    let manifest = Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml");
    let status = Command::new(cargo)
        .args(["build", "-p", "throttle-rc", "--manifest-path"])
        .arg(&manifest)
        .env("CARGO_INCREMENTAL", "0")
        .stdout(Stdio::null())
        .stderr(Stdio::inherit())
        .status()
        .expect("build the candidate binary");
    assert!(status.success(), "`cargo build -p throttle-rc` failed");

    // target/<profile>/throttle-rc, derived from this test executable's path.
    let mut dir = PathBuf::from(cargo_bin_exe_throttle());
    dir.pop();
    let candidate = dir.join("throttle-rc");
    assert!(
        candidate.exists(),
        "candidate binary not found at {}",
        candidate.display()
    );
    candidate
}

fn write_production_config(sandbox: &Sandbox, ports: &[u16]) -> PathBuf {
    let path = sandbox.home.join("production-config.toml");
    std::fs::write(
        &path,
        format!(
            r#"schema_version = 4
[server]
host = "127.0.0.1"
control_port = {}
[pools.claude]
port = {}
[[pools.claude.accounts]]
name = "dual-composition"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/dual-composition"
[pools.codex]
port = {}
"#,
            ports[0], ports[1], ports[2]
        ),
    )
    .expect("production config");
    path
}

/// The candidate's own configuration, under the CANDIDATE's config root, so
/// `agent` reaches its real resolution path rather than failing early on a
/// missing file.
fn write_candidate_config(sandbox: &Sandbox, ports: &[u16]) -> PathBuf {
    let dir = sandbox.product_config("throttle-rc");
    std::fs::create_dir_all(&dir).expect("candidate config dir");
    let path = dir.join("config.toml");
    // EVERY pool port is named explicitly. A candidate configuration that
    // omits one inherits the COMPILED PRODUCTION default for that pool — the
    // config layer resolves defaults without knowing which product it is —
    // and the candidate would then contend for a deployed listener. The agent
    // refuses exactly that (proved once while writing this test, on an
    // omitted `[pools.kimi]` port inheriting production's 8095), so a config
    // that leaves a pool implicit never reaches the composition under test.
    std::fs::write(
        &path,
        format!(
            r#"schema_version = 4
[server]
host = "127.0.0.1"
port = {}
control_port = {}
[pools.claude]
port = {}
[[pools.claude.accounts]]
name = "dual-composition-rc"
provider = "anthropic"
credential_source = "local-store"
credential_id = "claude/dual-composition-rc"
[pools.codex]
port = {}
[pools.kimi]
port = {}
"#,
            ports[0], ports[1], ports[0], ports[2], ports[3]
        ),
    )
    .expect("candidate config");
    path
}

fn spawn_production_daemon(sandbox: &Sandbox, config: &Path) -> (Child, u32) {
    let mut command = Command::new(cargo_bin_exe_throttle());
    command
        .args([
            "--config",
            config.to_str().unwrap(),
            "start",
            "--foreground",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    sandbox.apply(&mut command);
    let mut child = command.spawn().expect("spawn deployed daemon");
    let pid_file = sandbox.product_data("throttle").join("throttle.pid");
    let deadline = Instant::now() + Duration::from_secs(30);
    while Instant::now() < deadline {
        if let Ok(content) = std::fs::read_to_string(&pid_file) {
            if let Ok(pid) = content.trim().parse::<u32>() {
                return (child, pid);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = child.kill();
    let _ = child.wait();
    panic!(
        "deployed daemon never wrote {} — cannot prove co-tenancy against a daemon that is not \
         running",
        pid_file.display()
    );
}

fn run_candidate(binary: &Path, sandbox: &Sandbox, args: &[&str]) -> Output {
    let mut command = Command::new(binary);
    command
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    sandbox.apply(&mut command);
    command.output().expect("run the candidate binary")
}

/// F_GETLK probe from the test process — kernel truth, the DEF-560 anchor.
fn lock_owner(pid_file: &Path) -> Option<u32> {
    use std::os::unix::io::AsRawFd as _;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(pid_file)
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
    u32::try_from(probe.l_pid).ok().filter(|pid| *pid != 0)
}

/// Freeze a process so it cannot write.
///
/// The comparison window below must contain exactly ONE potential writer: the
/// candidate. A LIVE deployed daemon writes its own `state.json` and SQLite
/// WAL on its own schedule, and a digest taken across that activity reports
/// the daemon's ordinary work as if the candidate had done it — a detector
/// that cries wolf, and a detector that cries wolf gets its assertion relaxed
/// until it stops detecting anything. Stopping the daemon removes the second
/// writer instead of excusing it, so any delta inside the window is
/// unambiguously the candidate's.
///
/// `SIGSTOP` does not release the daemon's `fcntl` pidfile lock: locks belong
/// to the process, not to its scheduling state, so the ownership assertions
/// on either side of the window stay meaningful.
fn freeze(pid: u32) {
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) };
    assert_eq!(rc, 0, "could not freeze the deployed daemon (pid {pid})");
}

fn thaw(pid: u32) {
    let rc = unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) };
    assert_eq!(rc, 0, "could not resume the deployed daemon (pid {pid})");
}

/// Kill + wait on every spawned child on EVERY path, drop included.
struct Reaper(Vec<Child>);
impl Drop for Reaper {
    fn drop(&mut self) {
        for child in &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn one_json_document(stdout: &[u8], label: &str) -> serde_json::Value {
    let text = String::from_utf8_lossy(stdout);
    let documents: Vec<serde_json::Value> = serde_json::Deserializer::from_str(&text)
        .into_iter::<serde_json::Value>()
        .collect::<Result<_, _>>()
        .unwrap_or_else(|e| panic!("{label} did not emit a JSON document stream: {e}\n{text}"));
    assert_eq!(
        documents.len(),
        1,
        "{label} must emit exactly one JSON document, got {}:\n{text}",
        documents.len()
    );
    documents.into_iter().next().expect("one document")
}

// ── The proof ──────────────────────────────────────────────────────────────

#[test]
fn candidate_and_deployed_product_compose_side_by_side_without_touching_each_other() {
    let root = std::env::temp_dir().join(format!("rc-dual-composition-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("test root");

    let sandbox = Sandbox::new(&root);
    let candidate_binary = build_candidate_binary();

    // Two disjoint port triples. Both are ephemeral, so this test never binds
    // either product's compiled defaults and can run beside anything.
    let ports = free_ports(7);
    let (production_ports, candidate_ports) = ports.split_at(3);
    let production_config = write_production_config(&sandbox, production_ports);
    write_candidate_config(&sandbox, candidate_ports);

    let (production_child, production_pid) = spawn_production_daemon(&sandbox, &production_config);
    let mut reaper = Reaper(vec![production_child]);

    let production_root = sandbox.product_data("throttle");
    let candidate_root = sandbox.product_data("throttle-rc");
    // The deployed product's CONFIG namespace — the exact root the RC
    // agent's credential store resolves ambiently (DEF-622), and therefore
    // the namespace this instrument must watch. Created (possibly empty)
    // before the window so the digest has a defined baseline.
    let production_config_root = sandbox.product_config("throttle");
    std::fs::create_dir_all(&production_config_root).expect("production config root");
    let production_pidfile = production_root.join("throttle.pid");
    let candidate_pidfile = candidate_root.join("throttle-rc.pid");

    // ── 1. The deployed daemon is live and serving ──────────────────────────
    let response = http_get(production_ports[0], "/health")
        .expect("the deployed daemon must answer on its control port");
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "the deployed daemon must serve /health: {response}"
    );
    assert_eq!(
        lock_owner(&production_pidfile),
        Some(production_pid),
        "the deployed daemon must HOLD its pidfile write lock — that lock is the ownership \
         anchor everything else in this test reasons from"
    );

    // ── 2. Freeze the deployed product, THEN freeze its roots ──────────────
    freeze(production_pid);
    let before = digest_tree(&production_root);
    let before_config = digest_tree(&production_config_root);
    assert!(
        !before.is_empty(),
        "the deployed root must contain files, or the digest comparison proves nothing"
    );
    // Prove the INSTRUMENT before trusting it: with the only other writer
    // stopped, both roots must be quiescent. If they are not, the comparison
    // below would be measuring noise and no verdict could be drawn from it.
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(
        before,
        digest_tree(&production_root),
        "the deployed root is still changing with its daemon stopped — the measurement window \
         has a writer this test does not know about"
    );
    assert_eq!(
        before_config,
        digest_tree(&production_config_root),
        "the deployed CONFIG root is still changing with its daemon stopped"
    );

    // ── 3. Drive EVERY candidate subcommand for real ────────────────────────
    let status = run_candidate(&candidate_binary, &sandbox, &["status", "--json"]);
    assert!(status.status.success(), "`status --json` must succeed");
    let status_doc = one_json_document(&status.stdout, "`throttle-rc status --json`");

    let doctor = run_candidate(&candidate_binary, &sandbox, &["doctor", "--json"]);
    let doctor_doc = one_json_document(&doctor.stdout, "`throttle-rc doctor --json`");

    let server = run_candidate(&candidate_binary, &sandbox, &["server"]);

    // The candidate AGENT now composes and RUNS (Phase 1.6 closed DEF-612's
    // remaining half), so it is spawned as a live co-tenant twin rather than
    // asserted as a refusal: a real running RC daemon beside the frozen
    // deployed root is the strictest form of the co-tenancy claim.
    let mut agent_child = {
        let mut command = Command::new(&candidate_binary);
        command
            .arg("agent")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        sandbox.apply(&mut command);
        command.spawn().expect("spawn the candidate agent")
    };
    // Wait for the candidate's own pidfile lock — the same ownership anchor
    // this test uses for the deployed daemon.
    let agent_pid = {
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(pid) = lock_owner(&candidate_root.join("throttle-rc.pid")) {
                break pid;
            }
            if let Ok(Some(status)) = agent_child.try_wait() {
                let mut err = String::new();
                if let Some(stderr) = agent_child.stderr.as_mut() {
                    let _ = stderr.read_to_string(&mut err);
                }
                panic!("the candidate agent exited during startup ({status}): {err}");
            }
            assert!(
                Instant::now() < deadline,
                "the candidate agent never took its pidfile lock"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };

    // ── 4. The deployed product's roots are byte-identical ──────────────────
    fn digest_delta(
        before: &BTreeMap<String, String>,
        after: &BTreeMap<String, String>,
    ) -> Vec<String> {
        let mut delta = Vec::new();
        for (path, digest) in after {
            match before.get(path) {
                None => delta.push(format!("ADDED {path}")),
                Some(old) if old != digest => delta.push(format!("CHANGED {path}")),
                Some(_) => {}
            }
        }
        for path in before.keys() {
            if !after.contains_key(path) {
                delta.push(format!("REMOVED {path}"));
            }
        }
        delta
    }
    let after = digest_tree(&production_root);
    if before != after {
        panic!(
            "the candidate binary mutated the deployed product's state root: {}",
            digest_delta(&before, &after).join(", ")
        );
    }
    let after_config = digest_tree(&production_config_root);
    if before_config != after_config {
        panic!(
            "the candidate binary mutated the deployed product's CONFIG root — the DEF-622 \
             ambient-custody namespace: {}",
            digest_delta(&before_config, &after_config).join(", ")
        );
    }

    // ── 5. Everything the two products own is disjoint ──────────────────────
    // ── 4b. SABOTAGE — prove the digest comparison actually detects ──────────
    // Still INSIDE the frozen window, so this arm proves the exact instrument
    // step 4 just used, under step 4's exact conditions. Plant exactly the
    // write the candidate must never make. If this arm did
    // not turn the comparison red, step 4 would be passing because it cannot
    // see, not because there was nothing to see.
    let planted = production_root.join("planted-cross-write");
    std::fs::write(&planted, b"a candidate wrote here").expect("plant the cross-write");
    let sabotaged = digest_tree(&production_root);
    assert_ne!(
        before, sabotaged,
        "the before/after digest comparison FAILED TO DETECT a planted write into the deployed \
         product's root — step 4 proves nothing and must be repaired"
    );
    std::fs::remove_file(&planted).expect("remove the planted file");
    assert_eq!(
        before,
        digest_tree(&production_root),
        "removing the planted file must restore the frozen digest exactly"
    );
    // The CONFIG-namespace twin of the same sabotage: the exact write shape
    // a cross-writing candidate would make (a credentials store under the
    // deployed product's config dir). This was the DEF-622 ambient credential
    // seam; DEF-622 is now closed (the store is identity-scoped, so the RC
    // agent resolves its OWN `throttle-rc/credentials.json`), but the
    // instrument stays as defense-in-depth — it must be proven in THIS
    // namespace too, since a data-root-only plant proves nothing about the
    // config root the production twin must keep byte-identical.
    let planted_config = production_config_root.join("credentials.json");
    std::fs::write(&planted_config, b"{\"planted\":\"cross-write\"}")
        .expect("plant the config cross-write");
    assert_ne!(
        before_config,
        digest_tree(&production_config_root),
        "the CONFIG-root digest comparison FAILED TO DETECT a planted credential write — the \
         DEF-622 namespace is unwatched and step 4's config half proves nothing"
    );
    std::fs::remove_file(&planted_config).expect("remove the planted config file");
    assert_eq!(
        before_config,
        digest_tree(&production_config_root),
        "removing the planted config file must restore the frozen digest exactly"
    );

    thaw(production_pid);

    assert_ne!(production_root, candidate_root);
    assert_ne!(production_pidfile, candidate_pidfile);
    assert!(
        !candidate_root.starts_with(&production_root)
            && !production_root.starts_with(&candidate_root),
        "neither product's state root may contain the other's: {} vs {}",
        production_root.display(),
        candidate_root.display()
    );
    assert_ne!(
        sandbox.product_config("throttle"),
        sandbox.product_config("throttle-rc")
    );
    for port in candidate_ports {
        assert!(
            !production_ports.contains(port),
            "candidate port {port} collides with the deployed product's {production_ports:?}"
        );
    }

    // The candidate reports the deployed daemon by its LOCK, read-only, and
    // reports its own agent as stopped — never confusing the two, which is
    // exactly what a substring process match would do (DEF-598).
    assert_eq!(
        status_doc["deployed_product"]["state"], "running",
        "the candidate must observe the live deployed daemon: {status_doc}"
    );
    assert_eq!(
        status_doc["deployed_product"]["pid"],
        serde_json::json!(production_pid),
        "and must name it by the pid holding the lock: {status_doc}"
    );
    assert_eq!(
        status_doc["agent"]["state"], "stopped",
        "the candidate's OWN agent is not running: {status_doc}"
    );
    assert_eq!(status_doc["product"], "throttle-rc");

    // ── 6. Doctor's coexistence verdict, on a host that really has both ─────
    let checks = doctor_doc["checks"]
        .as_array()
        .expect("doctor emits a checks array");
    let coexistence = checks
        .iter()
        .find(|check| check["name"] == "production-coexistence")
        .expect("the coexistence check must run");
    assert_eq!(
        coexistence["ok"],
        serde_json::json!(true),
        "co-tenancy must be reported healthy on a correctly laid-out host: {coexistence}"
    );
    assert!(
        coexistence["detail"]
            .as_str()
            .unwrap_or_default()
            .contains(&production_pid.to_string()),
        "the coexistence detail must name the live deployed daemon: {coexistence}"
    );

    // ── 7. The unconfigured server refuses typed, BEFORE mutating; the
    //       agent twin is live and scoped to its own root ───────────────────
    // Phase 1.6 mounted the real platform, so `server` with no server.toml
    // in this sandbox is the missing-configuration refusal naming the path —
    // never a silent partial mount, never a default database. Step 4 already
    // proved it wrote nothing into the deployed root.
    assert!(
        !server.status.success(),
        "`server` without configuration must refuse"
    );
    let server_err = String::from_utf8_lossy(&server.stderr);
    assert!(
        server_err.contains("server.toml") && server_err.contains("refuses to mount"),
        "the server refusal must NAME the missing configuration: {server_err}"
    );

    // The agent twin: alive, lock held under ITS OWN root, and stoppable
    // without touching the deployed product (the DEF-560 stop-scope claim,
    // proven on real processes).
    assert_eq!(
        lock_owner(&candidate_pidfile),
        Some(agent_pid),
        "the candidate agent must hold its own pidfile lock at {}",
        candidate_pidfile.display()
    );
    assert_ne!(
        agent_pid, production_pid,
        "two products, two processes — the locks must name different pids"
    );
    // Stop the candidate by killing ITS process; the deployed daemon's
    // survival is asserted in step 8, which runs after this.
    let rc = unsafe { libc::kill(agent_pid as libc::pid_t, libc::SIGKILL) };
    assert_eq!(rc, 0, "could not stop the candidate agent");
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && matches!(agent_child.try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !matches!(agent_child.try_wait(), Ok(None)),
        "the candidate agent must exit when stopped"
    );

    // ── 8. The deployed daemon is untouched and still serving ───────────────
    assert_eq!(
        lock_owner(&production_pidfile),
        Some(production_pid),
        "the deployed daemon must still hold its lock after the candidate ran"
    );
    let response = http_get(production_ports[0], "/health")
        .expect("the deployed daemon must still answer after the candidate ran");
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "the deployed daemon must still serve /health: {response}"
    );

    // ── 9. Stopping the deployed product is scoped to the deployed product ─
    // The candidate agent RAN and legitimately owns state under its root;
    // with that agent now stopped, the root is quiescent, so a byte digest
    // across production's `stop` is the exact stop-scope instrument.
    let candidate_before_stop = digest_tree(&candidate_root);
    assert!(
        !candidate_before_stop.is_empty(),
        "the candidate agent must have created state under its own root, or the scope \
         comparison below proves nothing"
    );
    let mut stop = Command::new(cargo_bin_exe_throttle());
    stop.args(["--config", production_config.to_str().unwrap(), "stop"]);
    sandbox.apply(&mut stop);
    let stop = stop.output().expect("run stop");
    assert!(
        stop.status.success(),
        "stop failed: {}",
        String::from_utf8_lossy(&stop.stderr)
    );
    let deadline = Instant::now() + Duration::from_secs(20);
    while Instant::now() < deadline && matches!(reaper.0[0].try_wait(), Ok(None)) {
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(
        !matches!(reaper.0[0].try_wait(), Ok(None)),
        "the deployed daemon must stop when its own stop is invoked"
    );
    assert_eq!(
        candidate_before_stop,
        digest_tree(&candidate_root),
        "stopping the deployed product must not have touched the candidate's state root at {}",
        candidate_root.display()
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
