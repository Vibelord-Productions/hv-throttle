//! Workspace terminal-manifest importer end-to-end (plan
//! `docs/plans/workspace-session-registry-native-resume.md` §4/§6.2, receipts
//! `docs/master-datamodel.md` §8.2.1/§8.2.3): the REAL built binary against
//! temp workspaces, a scratch HOME, and scratch XDG dirs — the annotated
//! JSONC manifest import end-to-end, byte/state idempotence, dry-run purity,
//! the one-field sabotage refusal matrix (exit 3 before any mutation),
//! retire/tombstone/restore semantics, the replacement-clone rebind refusal,
//! receipted client-config restore with a later-edit refusal, the
//! status/reconcile v1 envelopes, and the offline python annotator run
//! against a real-estate-shaped manifest copy.
//!
//! Isolation: every spawned CLI gets its own scratch `HOME`,
//! `XDG_DATA_HOME`, and `XDG_CONFIG_HOME` plus an explicit `--config` whose
//! `control_port` is 1 (nothing listens there); `TMUX`/`TMUX_PANE` are
//! stripped. Socket names are minted per-process so no live tmux server can
//! collide with a declared binding. Nothing contacts the operator's
//! 19081/8082/8083 or writes `~/.local/share/throttle`.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU64, Ordering};

use throttle::context::store::ContextStore;

const KEY: &str = "workspace-import-test-key";

/// Fresh private scratch dir for one test; removed on success paths.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "throttle_ws_import_cli_{tag}_{}_{}",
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

/// One rig: scratch root with `home/`, `data/`, `xdg-config/`, a config with
/// `[context] enabled`, and a canonical workspace root under `ws/`.
struct Rig {
    scratch: Scratch,
    config: PathBuf,
    ws_root: PathBuf,
}

impl Rig {
    fn new(tag: &str) -> Self {
        let scratch = Scratch::new(tag);
        let root = scratch.path();
        for sub in ["home", "data", "xdg-config"] {
            std::fs::create_dir_all(root.join(sub)).expect("create scratch subdir");
        }
        let ws_root = root.join("ws");
        std::fs::create_dir_all(ws_root.join(".vscode")).expect("create workspace .vscode");
        let config = root.join("config.toml");
        std::fs::write(
            &config,
            format!(
                r#"schema_version = 3

[server]
host = "127.0.0.1"
control_port = 1
remote_key = "{KEY}"

[context]
enabled = true

[[accounts]]
name = "fixture"
provider = "local"
upstream_url = "http://127.0.0.1:9"
model = "fixture"
credential_source = "none"
credential_id = "none:fixture"
"#
            ),
        )
        .expect("write cli config");
        let ws_root = ws_root.canonicalize().expect("canonicalize workspace root");
        Self {
            scratch,
            config,
            ws_root,
        }
    }

    fn root(&self) -> &Path {
        self.scratch.path()
    }

    fn home(&self) -> PathBuf {
        self.root().join("home")
    }

    /// The context-store dir the spawned CLI derives from `XDG_DATA_HOME`
    /// (`config::user_context_dir`); the uid component is env-independent.
    fn user_dir(&self) -> PathBuf {
        self.root()
            .join("data")
            .join("throttle")
            .join("context")
            .join(throttle::config::context_user_component())
    }

    fn receipt_root(&self) -> PathBuf {
        self.root()
            .join("data")
            .join("throttle")
            .join("workspace-import-receipts")
    }

    fn registry_state_path(&self) -> PathBuf {
        self.root()
            .join("data")
            .join("throttle")
            .join("tool-registry-state.json")
    }

    fn write_manifest(&self, text: &str) {
        std::fs::write(self.ws_root.join(".vscode/terminals.json"), text)
            .expect("write terminals.json");
    }

    /// Spawn the real built binary with scratch-isolated HOME/XDG env.
    fn run(&self, args: &[&str]) -> Output {
        Command::new(cargo_bin_exe_throttle())
            .arg("--config")
            .arg(&self.config)
            .args(args)
            .env("HOME", self.home())
            .env("XDG_DATA_HOME", self.root().join("data"))
            .env("XDG_CONFIG_HOME", self.root().join("xdg-config"))
            .env_remove("TMUX")
            .env_remove("TMUX_PANE")
            .current_dir(self.root())
            .output()
            .expect("spawn throttle binary")
    }

    fn ws_arg(&self) -> String {
        self.ws_root.display().to_string()
    }

    /// Sorted receipt-directory entries (one dir per import operation).
    fn receipt_entries(&self) -> Vec<PathBuf> {
        match std::fs::read_dir(self.receipt_root()) {
            Ok(entries) => {
                let mut paths = entries.flatten().map(|e| e.path()).collect::<Vec<_>>();
                paths.sort();
                paths
            }
            Err(_) => Vec::new(),
        }
    }

    fn assert_unmutated(&self, case: &str) {
        assert!(
            self.receipt_entries().is_empty(),
            "{case}: refusal must not mint a receipt"
        );
        assert!(
            !self.user_dir().join("context.sqlite").exists(),
            "{case}: refusal must not create the context store"
        );
        assert!(
            !self.registry_state_path().exists(),
            "{case}: refusal must not persist a workspace binding"
        );
        assert!(
            !self.home().join(".claude").exists(),
            "{case}: refusal must not stage managed client configs"
        );
    }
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

fn ok_json(output: &Output, command: &str) -> serde_json::Value {
    assert!(
        output.status.success(),
        "{command} failed: {}\n{}",
        stdout_str(output),
        stderr_str(output)
    );
    let value = one_json(output);
    assert_envelope(&value, command);
    value["data"].clone()
}

/// Per-process socket name so no live tmux server can match a declared
/// binding (§6.2 step 9: import must succeed with no tmux behind it).
fn sock() -> String {
    format!("wsimp-{}", std::process::id())
}

const WORKER2_ENTRY: &str = r#""Worker 2": {
        "bindingId": "worker-2",
        "tmux": { "socketName": "@SOCK@", "sessionName": "worker-2" }
      }"#;

/// The plan §4.1 shape, JSONC comments and a trailing comma included.
/// `worker2` is the exact optional second entry so restoration tests can
/// re-add the byte-identical annotation object.
fn manifest_text(worker2: Option<&str>) -> String {
    let worker2 = match worker2 {
        Some(entry) => format!(",\n      {}", entry.replace("@SOCK@", &sock())),
        None => String::new(),
    };
    format!(
        r#"{{
  // JSONC line comment: the tolerant reader must strip this
  "autorun": true,
  /* block comment survives too */
  "throttle": {{
    "terminalBindingsVersion": 1,
    "terminals": {{
      "Worker 1": {{
        "bindingId": "worker-1",
        "role": "agent",
        "expectedHarnesses": ["codex"],
        "workingDirectory": ".",
        "tmux": {{ "socketName": "{sock}", "sessionName": "worker-1" }}
      }}{worker2}
    }}
  }},
  "terminals": [
    {{ "name": "Worker 1", "command": "opaque // never parsed" }},
    {{ "name": "Worker 2" }},
    {{ "name": "Plain shell" }},
  ],
}}
"#,
        sock = sock()
    )
}

fn count(conn: &rusqlite::Connection, sql: &str) -> i64 {
    conn.query_row(sql, [], |row| row.get(0))
        .expect("count query")
}

// ===========================================================================
// (a) annotate + bind + import: bindings land in the store, the composite
// receipt completes, exit 0 — with no tmux server behind the declared socket.
// ===========================================================================

#[test]
fn annotated_import_lands_bindings_and_completes_the_receipt() {
    let rig = Rig::new("apply");
    rig.write_manifest(&manifest_text(Some(WORKER2_ENTRY)));

    // Explicit lower-level bind first (§6.1: import composes it, never owns it).
    let bound = ok_json(
        &rig.run(&[
            "tools",
            "workspace",
            "bind",
            &rig.ws_arg(),
            "--alias",
            "wsone",
            "--json",
        ]),
        "tools workspace",
    );
    assert_eq!(bound["alias"], "wsone");

    let data = ok_json(
        &rig.run(&[
            "tools",
            "workspace",
            "import",
            &rig.ws_arg(),
            "--alias",
            "wsone",
            "--json",
        ]),
        "tools workspace import",
    );
    assert_eq!(data["applied"], true, "{data}");
    assert_eq!(data["workspace"]["alias"], "wsone");
    assert_eq!(data["workspace"]["newlyBound"], false);
    assert_eq!(data["manifest"]["annotated"], true);
    assert_eq!(
        data["manifest"]["unannotatedTerminals"],
        serde_json::json!(["Plain shell"]),
        "terminals without annotations are listed, never refused"
    );
    assert_eq!(
        data["plan"]["adds"],
        serde_json::json!(["worker-1", "worker-2"])
    );

    // §6.2 step 9: no tmux server backs the minted socket name, and the
    // import still applied — liveness is a projection, not a gate.
    let tmux = data["tmux"].as_array().expect("tmux rows");
    assert_eq!(tmux.len(), 2);
    for row in tmux {
        assert_eq!(row["socketLive"], false, "{row}");
        assert_eq!(row["sessionPresent"], false, "{row}");
    }

    // The receipt is complete with every step terminal.
    let receipt_path = PathBuf::from(data["receiptPath"].as_str().expect("receipt path"));
    let receipt: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&receipt_path).expect("read receipt"))
            .expect("parse receipt");
    assert_eq!(receipt["schema"], "throttle.workspace-import");
    assert_eq!(receipt["version"], 1);
    assert!(receipt["completed_ms"].is_u64(), "{receipt}");
    let step_states: Vec<(&str, &str)> = receipt["steps"]
        .as_array()
        .expect("steps")
        .iter()
        .map(|s| {
            (
                s["name"].as_str().expect("step name"),
                s["state"].as_str().expect("step state"),
            )
        })
        .collect();
    assert_eq!(
        step_states,
        vec![
            ("workspace-binding", "skipped"),
            ("terminal-manifest", "applied"),
            ("client-config", "applied"),
            ("import-run", "applied"),
        ],
        "{receipt}"
    );

    // The store carries both active rows with the declared tmux coordinates,
    // and exactly one completed run.
    let conn = ContextStore::open_read_only(&rig.user_dir()).expect("read-only store");
    let (socket, session): (String, String) = conn
        .query_row(
            "SELECT declared_socket_name, declared_session_name \
             FROM workspace_terminal_bindings WHERE binding_id = 'worker-1'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("worker-1 row");
    assert_eq!(socket, sock());
    assert_eq!(session, "worker-1");
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM workspace_terminal_bindings WHERE state = 'active'"
        ),
        2
    );
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM workspace_import_runs WHERE state = 'completed'"
        ),
        1
    );

    // The managed observer configs landed in the SCRATCH home only.
    assert!(rig.home().join(".claude/settings.json").exists());
    assert!(data["clientConfigReceipt"].is_string(), "{data}");
}

// ===========================================================================
// (b) repeated import is byte/state idempotent: same digests, zero changes,
// no new receipt, no new run row, and the manifest file itself is untouched.
// ===========================================================================

#[test]
fn repeated_import_is_idempotent() {
    let rig = Rig::new("idempotent");
    let manifest = manifest_text(Some(WORKER2_ENTRY));
    rig.write_manifest(&manifest);
    let manifest_path = rig.ws_root.join(".vscode/terminals.json");

    let first = ok_json(
        &rig.run(&["tools", "workspace", "import", &rig.ws_arg(), "--json"]),
        "tools workspace import",
    );
    assert_eq!(first["applied"], true);
    assert_eq!(first["workspace"]["newlyBound"], true);
    let receipts_after_first = rig.receipt_entries();
    assert_eq!(receipts_after_first.len(), 1);

    let second = ok_json(
        &rig.run(&["tools", "workspace", "import", &rig.ws_arg(), "--json"]),
        "tools workspace import",
    );
    assert_eq!(second["applied"], false, "{second}");
    assert_eq!(second["note"], "no changes; import is idempotent");
    assert!(second["plan"]["adds"].as_array().expect("adds").is_empty());
    assert_eq!(
        second["plan"]["unchanged"],
        serde_json::json!(["worker-1", "worker-2"])
    );
    assert_eq!(
        rig.receipt_entries(),
        receipts_after_first,
        "no new receipt"
    );

    let conn = ContextStore::open_read_only(&rig.user_dir()).expect("read-only store");
    assert_eq!(
        count(&conn, "SELECT COUNT(*) FROM workspace_import_runs"),
        1,
        "the idempotent re-run records no run row"
    );

    // The reader never rewrites the manifest (annotation is the offline tool).
    assert_eq!(
        std::fs::read(&manifest_path).expect("re-read manifest"),
        manifest.as_bytes(),
        "import must never rewrite terminals.json"
    );
}

// ===========================================================================
// (c) dry-run mutates nothing: no receipt, no store, no binding, no managed
// client config — while still emitting the complete typed plan.
// ===========================================================================

#[test]
fn dry_run_emits_the_plan_and_mutates_nothing() {
    let rig = Rig::new("dryrun");
    rig.write_manifest(&manifest_text(Some(WORKER2_ENTRY)));

    let data = ok_json(
        &rig.run(&[
            "tools",
            "workspace",
            "import",
            &rig.ws_arg(),
            "--dry-run",
            "--json",
        ]),
        "tools workspace import",
    );
    assert_eq!(data["dryRun"], true);
    assert_eq!(data["applied"], false);
    assert!(data.get("receiptPath").is_none(), "{data}");
    assert!(data.get("importId").is_none(), "{data}");
    assert_eq!(
        data["plan"]["adds"],
        serde_json::json!(["worker-1", "worker-2"])
    );
    for step in data["steps"].as_array().expect("steps") {
        assert_eq!(step["state"], "planned", "{step}");
    }

    rig.assert_unmutated("dry-run");
}

// ===========================================================================
// (d) one-field sabotage matrix (plan §6.2 step 2 / SR2 exit): every schema,
// containment, and identity violation refuses with exit 3 BEFORE any
// mutation — no receipt, no store, no binding, no managed config, per case.
// ===========================================================================

#[test]
fn sabotage_matrix_refuses_exit_three_before_any_mutation() {
    let base = manifest_text(Some(WORKER2_ENTRY));
    let cases: Vec<(&str, String, &str)> = vec![
        (
            "unknown-version",
            base.replace(
                "\"terminalBindingsVersion\": 1",
                "\"terminalBindingsVersion\": 2",
            ),
            "not supported",
        ),
        (
            "duplicate-binding-id",
            base.replace("\"bindingId\": \"worker-2\"", "\"bindingId\": \"worker-1\""),
            "not unique",
        ),
        (
            "absolute-working-directory",
            base.replace(
                "\"workingDirectory\": \".\"",
                "\"workingDirectory\": \"/etc\"",
            ),
            "absolute",
        ),
        (
            "dotdot-escape",
            base.replace(
                "\"workingDirectory\": \".\"",
                "\"workingDirectory\": \"../sibling\"",
            ),
            "escapes",
        ),
        (
            "invalid-socket-charset",
            base.replace(
                &format!(
                    "\"socketName\": \"{}\", \"sessionName\": \"worker-1\"",
                    sock()
                ),
                "\"socketName\": \"has space\", \"sessionName\": \"worker-1\"",
            ),
            "socketName",
        ),
        (
            "annotation-names-no-terminal",
            base.replace("\"Worker 1\": {", "\"Ghost Terminal\": {"),
            "names no terminal",
        ),
    ];

    for (case, manifest, needle) in &cases {
        let rig = Rig::new(case);
        assert_ne!(manifest, &base, "{case}: sabotage replacement missed");
        rig.write_manifest(manifest);
        let output = rig.run(&["tools", "workspace", "import", &rig.ws_arg()]);
        assert_eq!(
            output.status.code(),
            Some(3),
            "{case}: expected exit 3, stderr: {}",
            stderr_str(&output)
        );
        assert!(
            stderr_str(&output).contains(needle),
            "{case}: stderr {:?} lacks {needle:?}",
            stderr_str(&output)
        );
        rig.assert_unmutated(case);
    }

    // Symlinked terminals.json: manifest reads never follow links.
    #[cfg(unix)]
    {
        let rig = Rig::new("symlink");
        let target = rig.root().join("elsewhere.json");
        std::fs::write(&target, &base).expect("write link target");
        std::os::unix::fs::symlink(&target, rig.ws_root.join(".vscode/terminals.json"))
            .expect("symlink manifest");
        let output = rig.run(&["tools", "workspace", "import", &rig.ws_arg()]);
        assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
        assert!(
            stderr_str(&output).contains("symlink"),
            "stderr: {}",
            stderr_str(&output)
        );
        rig.assert_unmutated("symlink");
    }

    // Oversize manifest: refused on size BEFORE parsing.
    let rig = Rig::new("oversize");
    let mut big = String::from("{ \"terminals\": [], \"pad\": \"");
    big.push_str(&"x".repeat(256 * 1024));
    big.push_str("\" }");
    rig.write_manifest(&big);
    let output = rig.run(&["tools", "workspace", "import", &rig.ws_arg()]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
    assert!(
        stderr_str(&output).contains("bound is"),
        "stderr: {}",
        stderr_str(&output)
    );
    rig.assert_unmutated("oversize");
}

// ===========================================================================
// (e) removal retires (never deletes): the dropped binding tombstones with
// session history intact; re-adding the same id with a DIFFERENT digest
// refuses; the identical digest restores and lifts the tombstone.
// ===========================================================================

#[test]
fn removal_retires_and_only_the_identical_digest_restores() {
    let rig = Rig::new("retire");
    rig.write_manifest(&manifest_text(Some(WORKER2_ENTRY)));
    let import = |rig: &Rig| rig.run(&["tools", "workspace", "import", &rig.ws_arg(), "--json"]);
    let first = ok_json(&import(&rig), "tools workspace import");
    assert_eq!(
        first["plan"]["adds"],
        serde_json::json!(["worker-1", "worker-2"])
    );

    // Give worker-2 session history through the store's own substrate (the
    // raw keyed write context tests use for rows production would only mint
    // through the daemon).
    let user_dir = rig.user_dir();
    let workspace_key = {
        let key_hex = std::fs::read_to_string(user_dir.join("context.key")).expect("read keyfile");
        let raw = rusqlite::Connection::open(user_dir.join("context.sqlite")).expect("raw open");
        raw.execute_batch(&format!("PRAGMA key = \"x'{}'\";", key_hex.trim()))
            .expect("apply key");
        let workspace_key: String = raw
            .query_row(
                "SELECT workspace_key FROM workspace_terminal_bindings \
                 WHERE binding_id = 'worker-2'",
                [],
                |row| row.get(0),
            )
            .expect("worker-2 workspace key");
        raw.execute(
            "INSERT INTO sessions(ulid, alias, state, created_ms, updated_ms)
             VALUES ('01hzzzzzzzzzzzzzzzzzzzzzzz', 'history-anchor', 'active', 1, 1)",
            [],
        )
        .expect("insert session");
        raw.execute(
            "INSERT INTO session_terminal_links(
                 link_id, session_ulid, workspace_key, binding_id, source, linked_ms)
             VALUES ('link-1', '01hzzzzzzzzzzzzzzzzzzzzzzz', ?1, 'worker-2', 'test', 1)",
            [&workspace_key],
        )
        .expect("insert link");
        workspace_key
    };

    // Drop worker-2: it retires and tombstones; history survives.
    rig.write_manifest(&manifest_text(None));
    let retired = ok_json(&import(&rig), "tools workspace import");
    assert_eq!(retired["plan"]["retires"], serde_json::json!(["worker-2"]));
    {
        let conn = ContextStore::open_read_only(&user_dir).expect("read-only store");
        let state: String = conn
            .query_row(
                "SELECT state FROM workspace_terminal_bindings WHERE binding_id = 'worker-2'",
                [],
                |row| row.get(0),
            )
            .expect("retired row survives");
        assert_eq!(state, "retired", "retire keeps the row, never deletes");
        assert_eq!(
            count(
                &conn,
                "SELECT COUNT(*) FROM terminal_binding_tombstones WHERE binding_id = 'worker-2'"
            ),
            1
        );
        assert_eq!(
            count(
                &conn,
                "SELECT COUNT(*) FROM session_terminal_links WHERE binding_id = 'worker-2'"
            ),
            1,
            "session history must survive retirement"
        );
    }

    // Re-adding the same id with a DIFFERENT entry digest is a repurpose:
    // typed exit-3 refusal, and the tombstone stays.
    rig.write_manifest(&manifest_text(Some(&WORKER2_ENTRY.replace(
        "\"sessionName\": \"worker-2\"",
        "\"sessionName\": \"other\"",
    ))));
    let output = rig.run(&["tools", "workspace", "import", &rig.ws_arg()]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
    assert!(
        stderr_str(&output).contains("never repurposed"),
        "stderr: {}",
        stderr_str(&output)
    );

    // The byte-identical annotation restores: active again, tombstone lifted.
    rig.write_manifest(&manifest_text(Some(WORKER2_ENTRY)));
    let restored = ok_json(&import(&rig), "tools workspace import");
    assert_eq!(
        restored["plan"]["restores"],
        serde_json::json!(["worker-2"])
    );
    let conn = ContextStore::open_read_only(&user_dir).expect("read-only store");
    let state: String = conn
        .query_row(
            "SELECT state FROM workspace_terminal_bindings \
             WHERE workspace_key = ?1 AND binding_id = 'worker-2'",
            [&workspace_key],
            |row| row.get(0),
        )
        .expect("restored row");
    assert_eq!(state, "active");
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM terminal_binding_tombstones WHERE binding_id = 'worker-2'"
        ),
        0,
        "restoration lifts the tombstone"
    );
}

// ===========================================================================
// (f) replacement clone at the same path: stored file identity no longer
// matches, so import refuses with the rebind pointer and mutates nothing new.
// ===========================================================================

#[test]
fn replacement_clone_at_same_path_refuses_with_rebind_pointer() {
    let rig = Rig::new("clone");
    rig.write_manifest(&manifest_text(None));
    ok_json(
        &rig.run(&[
            "tools",
            "workspace",
            "import",
            &rig.ws_arg(),
            "--alias",
            "cloned",
            "--json",
        ]),
        "tools workspace import",
    );

    // Replace the clone physically, then pin the stored identity to an
    // impossible inode: temp filesystems reuse inode numbers, so the
    // recreate alone is nondeterministic — the aged stored identity is the
    // deterministic equivalent of a replacement clone.
    std::fs::remove_dir_all(&rig.ws_root).expect("remove workspace root");
    std::fs::create_dir_all(rig.ws_root.join(".vscode")).expect("recreate workspace root");
    rig.write_manifest(&manifest_text(None));
    let state_path = rig.registry_state_path();
    let mut state: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&state_path).expect("read registry state"))
            .expect("parse registry state");
    state["workspaces"][0]["inode"] = serde_json::json!(u64::MAX);
    std::fs::write(
        &state_path,
        serde_json::to_vec_pretty(&state).expect("encode registry state"),
    )
    .expect("write aged registry state");

    let receipts_before = rig.receipt_entries();
    let output = rig.run(&["tools", "workspace", "import", &rig.ws_arg()]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
    let stderr = stderr_str(&output);
    assert!(
        stderr.contains("tools workspace rebind"),
        "refusal must point at the rebind path: {stderr}"
    );
    assert!(
        stderr.contains("does not inherit identity or trust"),
        "stderr: {stderr}"
    );
    assert_eq!(rig.receipt_entries(), receipts_before, "no new receipt");
}

// ===========================================================================
// (g) restore: the receipted client-config step restores, a hand-edited
// managed file is refused per-file, and the rest still restores.
// ===========================================================================

#[test]
fn restore_refuses_the_hand_edited_file_and_restores_the_rest() {
    let rig = Rig::new("restore");
    rig.write_manifest(&manifest_text(None));
    let data = ok_json(
        &rig.run(&["tools", "workspace", "import", &rig.ws_arg(), "--json"]),
        "tools workspace import",
    );
    assert!(
        data["clientConfigReceipt"].is_string(),
        "context is enabled, so the managed-config step must have applied: {data}"
    );
    let receipt_path = data["receiptPath"]
        .as_str()
        .expect("receipt path")
        .to_owned();

    // Hand-edit one managed file after the import; leave the others alone.
    let edited = rig.home().join(".claude/settings.json");
    let codex_hooks = rig.home().join(".codex/hooks.json");
    assert!(edited.exists(), "managed Claude settings must exist");
    assert!(codex_hooks.exists(), "managed Codex hooks must exist");
    std::fs::write(&edited, b"{ \"user\": \"edited after import\" }\n")
        .expect("hand-edit managed file");

    let report = ok_json(
        &rig.run(&[
            "tools",
            "workspace",
            "restore",
            &receipt_path,
            "--yes",
            "--json",
        ]),
        "tools workspace restore",
    );
    let refused = report["clientConfig"]["refused"]
        .as_array()
        .expect("refused list");
    assert_eq!(refused.len(), 1, "{report}");
    assert_eq!(
        refused[0]["path"].as_str().expect("refused path"),
        edited.to_str().expect("utf-8 path")
    );
    assert!(
        refused[0]["reason"]
            .as_str()
            .expect("reason")
            .contains("later edits"),
        "{report}"
    );
    let restored = report["clientConfig"]["restored"]
        .as_array()
        .expect("restored list");
    assert!(
        !restored.is_empty(),
        "the rest must still restore: {report}"
    );

    // The edit survives; a restored creation is deleted back to its absent
    // preimage; DB-side changes are reported, never auto-reverted.
    assert_eq!(
        std::fs::read(&edited).expect("re-read edited file"),
        b"{ \"user\": \"edited after import\" }\n"
    );
    assert!(
        !codex_hooks.exists(),
        "a created managed file restores by deletion"
    );
    assert!(
        report["database"]
            .as_array()
            .expect("database report")
            .iter()
            .any(|line| line.as_str().unwrap_or("").contains("not auto-reverted")),
        "{report}"
    );
    let conn = ContextStore::open_read_only(&rig.user_dir()).expect("read-only store");
    assert_eq!(
        count(
            &conn,
            "SELECT COUNT(*) FROM workspace_terminal_bindings WHERE state = 'active'"
        ),
        1,
        "restore must not touch terminal-binding rows"
    );
}

// ===========================================================================
// (h) status/reconcile: canonical v1 envelopes, truthful liveness projection
// with no tmux server behind the declared socket.
// ===========================================================================

#[test]
fn status_and_reconcile_emit_v1_envelopes_without_tmux() {
    let rig = Rig::new("status");
    rig.write_manifest(&manifest_text(Some(WORKER2_ENTRY)));
    let data = ok_json(
        &rig.run(&[
            "tools",
            "workspace",
            "import",
            &rig.ws_arg(),
            "--alias",
            "wsst",
            "--json",
        ]),
        "tools workspace import",
    );
    assert_eq!(data["applied"], true, "import succeeds without tmux");

    let status = ok_json(
        &rig.run(&["tools", "workspace", "status", "wsst", "--json"]),
        "tools workspace status",
    );
    let rows = status["workspaces"].as_array().expect("workspaces");
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row["alias"], "wsst");
    assert_eq!(row["identityCurrent"], true);
    assert_eq!(row["manifest"]["annotated"], true);
    assert_eq!(row["manifestDrift"], false, "just imported: no drift");
    assert_eq!(row["activeBindings"], 2);
    assert_eq!(row["retiredBindings"], 0);
    for terminal in row["tmux"].as_array().expect("tmux rows") {
        assert_eq!(terminal["socketLive"], false, "{terminal}");
        assert_eq!(terminal["sessionPresent"], false, "{terminal}");
    }

    let reconcile = ok_json(
        &rig.run(&["tools", "workspace", "reconcile", "wsst", "--json"]),
        "tools workspace reconcile",
    );
    assert_eq!(reconcile["readOnly"], true, "{reconcile}");
    let rows = reconcile["workspaces"].as_array().expect("workspaces");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0]["sessionsMissing"],
        serde_json::json!(["worker-1", "worker-2"]),
        "no tmux server: every declared session is reported missing"
    );

    // Drift becomes visible after a manifest edit without re-import.
    rig.write_manifest(&manifest_text(None));
    let status = ok_json(
        &rig.run(&["tools", "workspace", "status", "wsst", "--json"]),
        "tools workspace status",
    );
    assert_eq!(status["workspaces"][0]["manifestDrift"], true);
}

// ===========================================================================
// (i) the offline python annotator against a real-estate-shaped manifest:
// surgical --write (bytes outside the splice preserved, comments survive),
// --check semantics, and the TODO gate that keeps half-annotated proposals
// unimportable by the Rust reader.
// ===========================================================================

/// Structure copied from the maintained estate's real
/// `/home/coder/bw-tools/.vscode/terminals.json` (read read-only when
/// present): `tmux -L <socket> ... new -ADs <session>` launcher commands the
/// annotator can extract a socket from but NOT a session (no `new-session
/// -s` form), plus presentation fields and a JSONC comment.
const ESTATE_REPLICA: &str = r#"{
  // estate-shaped JSONC: this comment must survive the splice byte-for-byte
  "autorun": true,
  "env": {},
  "terminals": [
    {
      "name": "codex 1",
      "icon": "hubot",
      "color": "terminal.ansiBrightBlue",
      "focus": true,
      "command": "WORKTREE=/tmp/wt-codex-1; exec tmux -L estate_agents set-option -g status-right '' \\; new -ADs estate_codex_1 -c \"$WORKTREE\""
    },
    {
      "name": "kimi 1",
      "icon": "rocket",
      "color": "terminal.ansiBrightGreen",
      "command": "exec tmux -L estate_agents set-option -g status-right '' \\; new -ADs estate_kimi_1 -c /tmp/estate '/usr/bin/env kimi; exec bash'"
    }
  ]
}
"#;

fn python3() -> Option<PathBuf> {
    let probe = Command::new("python3").arg("--version").output();
    match probe {
        Ok(out) if out.status.success() => Some(PathBuf::from("python3")),
        _ => {
            eprintln!("skipping python annotator assertions: python3 is not runnable here");
            None
        }
    }
}

fn run_annotator(python: &Path, ws: &Path, args: &[&str]) -> Output {
    let script = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/donor/scripts")
        .join("propose-terminal-annotations.py");
    Command::new(python)
        .arg(script)
        .arg(ws)
        .args(args)
        .output()
        .expect("spawn python3 annotator")
}

#[test]
fn python_annotator_writes_surgically_and_gates_incomplete_proposals() {
    let Some(python) = python3() else { return };
    let rig = Rig::new("annotator");
    rig.write_manifest(ESTATE_REPLICA);
    let manifest_path = rig.ws_root.join(".vscode/terminals.json");

    // Default mode proposes without writing: diff on stdout, file untouched.
    let output = run_annotator(&python, &rig.ws_root, &[]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let proposal = stdout_str(&output);
    assert!(
        proposal.contains("\"terminalBindingsVersion\": 1"),
        "{proposal}"
    );
    assert!(
        proposal.contains("+++"),
        "propose mode prints a diff: {proposal}"
    );
    assert_eq!(
        std::fs::read(&manifest_path).expect("manifest"),
        ESTATE_REPLICA.as_bytes(),
        "propose mode must not write"
    );

    // --write splices the annotation in as the first root key; every byte
    // outside the splice survives, comments included.
    let output = run_annotator(&python, &rig.ws_root, &["--write"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    let annotated = std::fs::read_to_string(&manifest_path).expect("annotated manifest");
    let brace = ESTATE_REPLICA.find('{').expect("root brace");
    assert!(
        annotated.ends_with(&ESTATE_REPLICA[brace + 1..]),
        "all original bytes after the root brace must survive the splice"
    );
    assert!(
        annotated.contains("// estate-shaped JSONC"),
        "the JSONC comment must survive"
    );
    // The spliced result parses with the same tolerant strip the extension
    // (and the Rust reader) apply; the extracted socket landed, the missing
    // session left the TODO marker.
    let stripped = throttle::context::manifest::strip_jsonc_comments(&annotated);
    let value: serde_json::Value = serde_json::from_str(
        &throttle::context::manifest::strip_trailing_commas(&stripped),
    )
    .expect("annotated manifest parses tolerantly");
    let entry = &value["throttle"]["terminals"]["codex 1"];
    assert_eq!(entry["bindingId"], "codex-1");
    assert_eq!(entry["expectedHarnesses"], serde_json::json!(["codex"]));
    assert_eq!(entry["tmux"]["socketName"], "estate_agents");
    assert_eq!(entry["tmux"]["sessionName"], serde_json::Value::Null);
    assert!(entry["tmux"]["TODO"].is_string(), "{entry}");

    // --check refuses the half-annotated proposal...
    let output = run_annotator(&python, &rig.ws_root, &["--check"]);
    assert_eq!(output.status.code(), Some(1), "{}", stdout_str(&output));
    assert!(
        stdout_str(&output).contains("incomplete"),
        "{}",
        stdout_str(&output)
    );

    // ...and so does the Rust importer: TODO-marked entries are
    // unimportable-by-construction until a human completes them.
    let output = rig.run(&["tools", "workspace", "import", &rig.ws_arg()]);
    assert_eq!(output.status.code(), Some(3), "{}", stderr_str(&output));
    rig.assert_unmutated("todo-gated proposal");

    // Re-running without --force is a no-op on an annotated manifest.
    let output = run_annotator(&python, &rig.ws_root, &["--write"]);
    assert!(output.status.success(), "{}", stderr_str(&output));
    assert!(stdout_str(&output).contains("already annotated"));
    assert_eq!(
        std::fs::read_to_string(&manifest_path).expect("manifest"),
        annotated,
        "a second --write without --force must not touch the file"
    );

    // --check passes a complete annotation (the §4.1 fixture).
    let complete = Rig::new("annotator-complete");
    complete.write_manifest(&manifest_text(Some(WORKER2_ENTRY)));
    let output = run_annotator(&python, &complete.ws_root, &["--check"]);
    assert_eq!(output.status.code(), Some(0), "{}", stdout_str(&output));
    assert!(stdout_str(&output).contains("annotated: 2 terminal(s)"));

    // Realism smoke check against the REAL estate manifest when this host
    // has it (read-only; a scratch copy receives the propose run).
    let real = Path::new("/home/coder/bw-tools/.vscode/terminals.json");
    if let Ok(bytes) = std::fs::read(real) {
        let scratch = Rig::new("annotator-real");
        std::fs::write(scratch.ws_root.join(".vscode/terminals.json"), &bytes)
            .expect("copy real manifest");
        let output = run_annotator(&python, &scratch.ws_root, &[]);
        assert!(
            output.status.success(),
            "annotator must handle the real estate manifest: {}",
            stderr_str(&output)
        );
        assert_eq!(
            std::fs::read(scratch.ws_root.join(".vscode/terminals.json")).expect("scratch copy"),
            bytes,
            "propose mode must not modify the scratch copy"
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
