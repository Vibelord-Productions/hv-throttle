//! Phase 0.4 — the RC namespace survives a production UNINSTALL.
//!
//! `throttle uninstall` is the sharpest edge in the tree: it
//! `remove_dir_all`s two directory roots, stops daemons, strips managed
//! client settings, and finally deletes its own binary. Before Phase 0.4
//! those two roots were open-coded `"throttle"` literals joined onto
//! `dirs::config_dir()`/`dirs::data_local_dir()`. The 1.0 release candidate
//! installs as a SIBLING PRODUCT under `throttle-rc` in the SAME two parent
//! directories (`docs/v1/plans/03-release-candidate-slice.md`), so from
//! Phase 0.4 onward the only thing standing between a production uninstall
//! and the candidate's entire state is the final path segment being derived
//! from the product identity rather than written by hand.
//!
//! This file proves that with the real binary against real directories:
//! plant BOTH products' roots under one isolated HOME, digest the RC tree,
//! run a real `uninstall -y`, and require the RC tree to come back
//! byte-identical while production's roots are gone.
//!
//! # What lives elsewhere, deliberately not duplicated here
//!
//! * **Live-process co-tenancy** — production discovery blind to the RC
//!   comm, `stop`/`stop --all` survival, and the reserved RC port tuple —
//!   is `tests/rc_namespace_reservation.rs` (DEF-598).
//! * **Scoped-stop mechanics** (pidfile lock, environ-derived state dir) are
//!   `tests/daemon_stop_scope.rs` (DEF-560), whose PATH-shimmed bounded `ps`
//!   contract this file reuses rather than reimplements.
//! * **Derivation, constants, and token-domain disjointness** are
//!   `tests/product_identity_isolation.rs`.
//! * **Install-sidecar cross-adoption** is the `src/provenance.rs` unit
//!   `install_sidecars_do_not_cross_product_boundaries`.
//!
//! # Host safety
//!
//! `uninstall` calls `stop --all` — the explicit whole-host escape — and
//! shells out to service managers. Everything here therefore runs with HOME,
//! `XDG_CONFIG_HOME` and `XDG_DATA_HOME` redirected into a scratch tree, and
//! with `ps`, `systemctl`, `launchctl` and `npm` PATH-shimmed. The `ps` shim
//! reports an EMPTY process table, so even a regressed discovery
//! implementation can see — and therefore signal — nothing at all on the
//! host this runs on. The binary under test is a COPY in the scratch tree,
//! because step 6 of uninstall deletes its own executable.

#![cfg(all(unix, target_os = "linux"))]

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

fn throttle_bin() -> &'static str {
    cargo_bin_exe_throttle()
}

/// An isolated installation root: its own HOME, config root and data root.
struct Scratch {
    root: PathBuf,
    home: PathBuf,
    config_root: PathBuf,
    data_root: PathBuf,
}

impl Scratch {
    fn new(tag: &str) -> Self {
        let root = std::env::temp_dir().join(format!(
            "rc-proc-iso-{tag}-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let home = root.join("home");
        let config_root = home.join(".config");
        let data_root = home.join(".local").join("share");
        for d in [&home, &config_root, &data_root] {
            std::fs::create_dir_all(d).expect("scratch dir");
        }
        Self {
            root,
            home,
            config_root,
            data_root,
        }
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Plant a fully-populated installation for `app` — config root and data
/// root, with the files a real install carries.
fn plant_install(scratch: &Scratch, app: &str, pidfile: &str, pid: u32) -> (PathBuf, PathBuf) {
    let config_dir = scratch.config_root.join(app);
    let data_dir = scratch.data_root.join(app);
    std::fs::create_dir_all(config_dir.join("tool-overlays")).expect("config dir");
    std::fs::create_dir_all(data_dir.join("client-config-receipts")).expect("data dir");

    std::fs::write(
        config_dir.join("config.toml"),
        format!("schema_version = 4\n[server]\nhost = \"127.0.0.1\"\n# {app}\n"),
    )
    .expect("config.toml");
    std::fs::write(
        config_dir.join("credentials.json"),
        format!("{{\"product\":\"{app}\"}}"),
    )
    .expect("credentials");
    std::fs::write(
        config_dir.join("tool-overlays").join("overlay.toml"),
        format!("# {app} overlay\n"),
    )
    .expect("overlay");
    std::fs::write(
        data_dir.join("state.json"),
        format!("{{\"product\":\"{app}\"}}"),
    )
    .expect("state");
    std::fs::write(
        data_dir.join("install_id"),
        "00000000-0000-4000-8000-000000000000",
    )
    .expect("install id");
    std::fs::write(
        data_dir.join("client-config-receipts").join("r1.json"),
        format!("{{\"product\":\"{app}\"}}"),
    )
    .expect("receipt");
    // The pidfile carries a REAPED pid. The `ps` shim reports an empty table,
    // so discovery cannot confirm it as ours and must never signal it; this
    // is the same containment `daemon_stop_scope.rs` relies on.
    std::fs::write(data_dir.join(pidfile), pid.to_string()).expect("pidfile");
    (config_dir, data_dir)
}

/// A pid that is certainly not a throttle daemon: spawn `/bin/true`, reap it.
fn reaped_pid() -> u32 {
    let mut child = Command::new("/bin/true").spawn().expect("spawn true");
    let pid = child.id();
    let _ = child.wait();
    pid
}

/// Content digest of an entire directory tree: every relative path and every
/// file's bytes, in sorted order. Any addition, removal, rename or edit
/// changes it.
fn tree_digest(root: &Path) -> String {
    use sha2::Digest as _;
    let mut entries: Vec<(String, Vec<u8>)> = Vec::new();
    fn walk(base: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        let mut items: Vec<_> = std::fs::read_dir(dir)
            .expect("read_dir")
            .map(|e| e.expect("entry").path())
            .collect();
        items.sort();
        for path in items {
            let rel = path
                .strip_prefix(base)
                .expect("strip")
                .to_string_lossy()
                .into_owned();
            if path.is_dir() {
                out.push((format!("{rel}/"), Vec::new()));
                walk(base, &path, out);
            } else {
                out.push((rel, std::fs::read(&path).expect("read file")));
            }
        }
    }
    walk(root, root, &mut entries);
    let mut hasher = sha2::Sha256::new();
    for (rel, bytes) in &entries {
        hasher.update(rel.as_bytes());
        hasher.update([0u8]);
        hasher.update(bytes);
        hasher.update([0u8]);
    }
    format!("{:x}", hasher.finalize())
}

/// PATH shims bounding everything `uninstall` may shell out to.
///
/// `ps` reports an EMPTY process table — the host-safety anchor: discovery
/// can never name, let alone signal, a real process. The service-manager and
/// packager shims are inert successes so the uninstall path runs to
/// completion without touching the host's systemd, launchd, or npm.
fn write_shims(scratch: &Scratch) -> PathBuf {
    let shim_dir = scratch.root.join("shim");
    std::fs::create_dir_all(&shim_dir).expect("shim dir");

    let ps = shim_dir.join("ps");
    std::fs::write(
        &ps,
        "#!/bin/bash\n# Phase 0.4 uninstall-scope shim: the process table is empty.\nexit 0\n",
    )
    .expect("ps shim");

    for name in ["systemctl", "launchctl", "npm"] {
        let p = shim_dir.join(name);
        std::fs::write(
            &p,
            format!("#!/bin/bash\n# Phase 0.4 uninstall-scope shim: inert {name}.\nexit 0\n"),
        )
        .expect("shim body");
        set_exec(&p);
    }
    set_exec(&ps);
    shim_dir
}

fn set_exec(path: &Path) {
    let mut perms = std::fs::metadata(path).expect("meta").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
    std::fs::set_permissions(path, perms).expect("chmod");
}

/// Copy the built binary into the scratch tree. Step 6 of `uninstall`
/// deletes its own executable, and that must not be the cargo artifact every
/// other test in this run depends on.
fn binary_copy(scratch: &Scratch) -> PathBuf {
    let dir = scratch.root.join("bin");
    std::fs::create_dir_all(&dir).expect("bin dir");
    let bin = dir.join("throttle");
    std::fs::copy(throttle_bin(), &bin).expect("copy binary");
    set_exec(&bin);
    bin
}

fn run_uninstall(scratch: &Scratch, bin: &Path, shim_dir: &Path) -> Output {
    let path = format!(
        "{}:{}",
        shim_dir.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    Command::new(bin)
        .args(["uninstall", "-y"])
        .env("HOME", &scratch.home)
        .env("XDG_CONFIG_HOME", &scratch.config_root)
        .env("XDG_DATA_HOME", &scratch.data_root)
        .env("PATH", path)
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .stdin(Stdio::null())
        .output()
        .expect("run uninstall")
}

/// SABOTAGE-MARKER: production_uninstall_cannot_reach_the_rc_namespace
///
/// The Phase 0.4 detector. Both products' roots are planted under one
/// isolated HOME, exactly as they co-exist on the operator's machine. A real
/// production `uninstall -y` must remove its own two roots and leave the RC
/// tree byte-identical.
///
/// Red before the repair: with the roots open-coded as `"throttle"` this
/// leg passes only because the literal happens to be right — so the second
/// assertion block below states the ADJACENCY explicitly (the two products
/// differ by one path segment under a SHARED parent), which is what makes
/// the identity derivation, not luck, the thing keeping them apart. The
/// negative arm at the end proves the digest actually binds by mutating the
/// RC tree and re-digesting.
#[test]
fn production_uninstall_cannot_reach_the_rc_namespace() {
    let scratch = Scratch::new("uninstall");
    let dead = reaped_pid();
    let (prod_config, prod_data) = plant_install(&scratch, "throttle", "throttle.pid", dead);
    let (rc_config, rc_data) = plant_install(&scratch, "throttle-rc", "throttle-rc.pid", dead);

    // The two products are SIBLINGS under one parent — the adjacency that
    // makes this test necessary.
    assert_eq!(prod_config.parent(), rc_config.parent());
    assert_eq!(prod_data.parent(), rc_data.parent());
    assert_ne!(prod_config, rc_config);
    assert_ne!(prod_data, rc_data);

    let rc_config_before = tree_digest(&rc_config);
    let rc_data_before = tree_digest(&rc_data);

    let shim_dir = write_shims(&scratch);
    let bin = binary_copy(&scratch);
    let out = run_uninstall(&scratch, &bin, &shim_dir);

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "uninstall failed\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );

    // Production's own roots are gone — the test proves scoping, not inertness.
    assert!(
        !prod_config.exists(),
        "uninstall left its own config root behind at {}",
        prod_config.display()
    );
    assert!(
        !prod_data.exists(),
        "uninstall left its own data root behind at {}",
        prod_data.display()
    );

    // …and the sibling product is untouched, to the byte.
    assert!(
        rc_config.exists() && rc_data.exists(),
        "production uninstall DELETED the RC namespace roots"
    );
    assert_eq!(
        tree_digest(&rc_config),
        rc_config_before,
        "production uninstall modified the RC config tree"
    );
    assert_eq!(
        tree_digest(&rc_data),
        rc_data_before,
        "production uninstall modified the RC data tree"
    );

    // Prove the digest binds: a one-byte change must be visible. Without
    // this, an implementation bug that made `tree_digest` constant would let
    // the two assertions above pass over a deleted tree.
    std::fs::write(rc_data.join("state.json"), b"{\"product\":\"tampered\"}").expect("tamper");
    assert_ne!(
        tree_digest(&rc_data),
        rc_data_before,
        "tree_digest is insensitive to content — the survival assertions above prove nothing"
    );
}

/// SABOTAGE-MARKER: uninstall_roots_are_identity_derived_not_literal
///
/// The structural half of the same claim, and the part that stays true when
/// somebody edits `cmd_uninstall`: the roots it deletes must come from the
/// product identity's `RuntimePaths`, not from a hand-written `"throttle"`
/// join. `scripts/rc-product-isolation.sh` enforces the absence of such
/// joins across the tree; this pins the positive form at the one call site
/// where a mistake deletes data.
#[test]
fn uninstall_roots_are_identity_derived_not_literal() {
    let source = include_str!("../src/cli.rs");
    let start = source
        .find("async fn cmd_uninstall(")
        .expect("cmd_uninstall must exist — update this pin if it is renamed");
    let body = &source[start..start + 4000];
    assert!(
        body.contains("throttle_base::product::production_paths()"),
        "cmd_uninstall no longer derives its roots from the product identity"
    );
    assert!(
        !body.contains(r#".join("throttle")"#),
        "cmd_uninstall reintroduced a hand-written product-name join"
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
