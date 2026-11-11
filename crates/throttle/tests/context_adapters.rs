//! Managed session-observer adapters end-to-end (plan
//! `docs/plans/workspace-session-registry-native-resume.md` §7.1/SR4, Wave 6).
//!
//! Two halves:
//!   * the five adapter plans (claude settings.json hooks, codex hooks.json +
//!     config.toml trust entry, kimi `[[hooks]]`, the opencode plugin
//!     drop-in, and the deepseek hooks file + cordis mount row) applied
//!     through the receipt engine via the SAME staging glue
//!     `throttle setup --install-clients` uses — creation, idempotence,
//!     byte-exact foreign preservation, disable-removes-only-ours, restore
//!     that refuses a later manual edit, and the measured Codex trusted-hash
//!     algorithm vector;
//!   * the REAL built binary's hidden `sessions observe --harness <h>` leaf
//!     fed the frozen fixture payloads on stdin: silent stdout, exit 0 for
//!     every outcome, durable-inbox deposit with the daemon away, commit into
//!     the context store through a deterministic drain tick, and
//!     kind-only diagnostics for malformed/oversize payloads.
//!
//! Isolation: every temp home/config/data dir is scratch-private; the CLI
//! control port is 1 (nothing listens), so nothing contacts the operator's
//! production daemon or `~/.local/share/throttle`. No test touches a real
//! user config directory.

use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use sha2::{Digest, Sha256};

#[test]
fn hv_trr_07_planted_failure() {
    panic!("HV_TRR_07_PLANTED_FAILURE");
}

use throttle::cli::{remove_context_adapter_absences, stage_context_adapter_plans};
use throttle::client_config::{apply, restore, AppliedReceipt, ChangeSet, ClientFileState};
use throttle::context::adapters::{
    codex_state_key, deepseek_plan, AdapterPlan, DEEPSEEK_CORDIS_PATCH_MARKER,
    OBSERVE_COMMAND_MARKER, OPENCODE_PLUGIN_MARKER,
};
use throttle::context::inbox::{InboxBounds, INBOX_DIRNAME};
use throttle::context::ingest::run_drain_tick;
use throttle::context::store::ContextStore;

const NOW_MS: u64 = 1_755_200_000_000;
const BIN: &str = "/opt/throttle/bin/throttle";

/// Fresh private scratch dir for one test; removed on success paths.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "throttle_context_adapters_{tag}_{}_{}",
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

/// One reconciliation run through the REAL setup glue: stage the five plans,
/// apply under one receipt when anything changed, then execute the recorded
/// desired-absences. Returns the receipt when one was minted.
fn reconcile(
    home: &Path,
    bin: &Path,
    enabled: bool,
    receipt_root: &Path,
    now_ms: u64,
) -> Option<AppliedReceipt> {
    let mut changes = ChangeSet::new();
    let absences =
        stage_context_adapter_plans(&mut changes, home, bin, enabled).expect("stage adapter plans");
    let receipt = if changes.is_empty() {
        None
    } else {
        Some(apply(&changes.into_edits(), receipt_root, now_ms).expect("apply adapter plans"))
    };
    remove_context_adapter_absences(&absences).expect("execute desired absences");
    receipt
}

/// The seven managed adapter files under one home, in plan order.
fn managed_paths(home: &Path) -> [PathBuf; 7] {
    [
        home.join(".claude/settings.json"),
        home.join(".codex/hooks.json"),
        home.join(".codex/config.toml"),
        home.join(".kimi-code/config.toml"),
        home.join(".config/opencode/plugin/throttle-observe.ts"),
        home.join(".dsh/throttle-hooks.json"),
        home.join(".dsh/profiles/headless/cordis.patch.yml"),
    ]
}

fn read_text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()))
}

// ===========================================================================
// (a) + (g): creation on empty homes, receipt custody, idempotence, and the
// Codex trusted-hash algorithm vector.
// ===========================================================================

#[test]
fn adapters_apply_is_receipted_idempotent_and_pins_the_codex_trust_vector() {
    let scratch = Scratch::new("apply");
    let home = scratch.path().join("home");
    std::fs::create_dir_all(&home).expect("create home");
    let receipt_root = scratch.path().join("receipts");
    let bin = PathBuf::from(BIN);

    let receipt =
        reconcile(&home, &bin, true, &receipt_root, NOW_MS).expect("first apply mints a receipt");
    assert!(receipt.complete);
    assert_eq!(receipt.files.len(), 7, "one edit per managed file");
    for file in &receipt.files {
        assert_eq!(
            file.state,
            ClientFileState::Replaced,
            "{}",
            file.description
        );
        assert!(
            file.before_sha256.is_none() && file.backup.is_none(),
            "an empty home records only creations: {}",
            file.original.display()
        );
    }
    // The Codex pair applies hooks.json BEFORE the trust entry that binds it.
    let hooks_index = receipt
        .files
        .iter()
        .position(|f| f.original.ends_with(".codex/hooks.json"))
        .expect("hooks.json receipted");
    let trust_index = receipt
        .files
        .iter()
        .position(|f| f.original.ends_with(".codex/config.toml"))
        .expect("codex config.toml receipted");
    assert!(
        hooks_index < trust_index,
        "hooks.json must precede the trust entry in the applied order"
    );
    // The DeepSeek pair applies the hooks file BEFORE the row mounting it.
    let ds_hooks_index = receipt
        .files
        .iter()
        .position(|f| f.original.ends_with(".dsh/throttle-hooks.json"))
        .expect("deepseek hooks file receipted");
    let ds_patch_index = receipt
        .files
        .iter()
        .position(|f| f.original.ends_with("cordis.patch.yml"))
        .expect("deepseek mount row receipted");
    assert!(
        ds_hooks_index < ds_patch_index,
        "the deepseek hooks file must precede the cordis row that mounts it"
    );

    let paths = managed_paths(&home);
    let before: Vec<Vec<u8>> = paths
        .iter()
        .map(|p| std::fs::read(p).unwrap_or_else(|e| panic!("{}: {e}", p.display())))
        .collect();

    // Managed content spot checks.
    let settings: serde_json::Value =
        serde_json::from_str(&read_text(&paths[0])).expect("settings.json parses");
    for event in ["SessionStart", "SessionEnd"] {
        let groups = settings["hooks"][event].as_array().expect("event array");
        assert_eq!(groups.len(), 1, "{event}");
        assert_eq!(
            groups[0]["hooks"][0]["command"],
            format!("{BIN} sessions observe --harness claude"),
            "{event}"
        );
    }
    let kimi_doc: toml_edit::DocumentMut =
        read_text(&paths[3]).parse().expect("kimi config parses");
    assert_eq!(
        kimi_doc["hooks"]
            .as_array_of_tables()
            .expect("[[hooks]]")
            .len(),
        2
    );
    assert_eq!(
        read_text(&paths[4]).lines().next(),
        Some(OPENCODE_PLUGIN_MARKER)
    );
    let deepseek_doc: serde_json::Value =
        serde_json::from_str(&read_text(&paths[5])).expect("deepseek hooks document parses");
    assert_eq!(
        deepseek_doc.as_object().expect("bare event map").len(),
        7,
        "the full measured dsh bridge event surface is mounted \
         (deepseek_plan_applies_the_widened_document_* owns the deep checks)"
    );
    assert_eq!(
        read_text(&paths[6]).lines().next(),
        Some(DEEPSEEK_CORDIS_PATCH_MARKER)
    );

    // (g) The trusted hash in config.toml IS the measured algorithm: sha256
    // over the compact sorted-key JSON of the normalized handler group,
    // constructed here independently from a hand-written literal.
    let command = format!("{BIN} sessions observe --harness codex");
    // `"async":false` is measured, not stylistic: codex 0.147.0 discovery
    // logs "skipping async hook ...: async hooks are not supported yet" and
    // discards the handler, and the async flag is bound into the hash.
    let identity = format!(
        r#"{{"event_name":"session_start","hooks":[{{"async":false,"command":"{command}","timeout":10,"type":"command"}}]}}"#
    );
    let expected_hash = format!(
        "sha256:{}",
        hex::encode(Sha256::digest(identity.as_bytes()))
    );
    let codex_doc: toml_edit::DocumentMut =
        read_text(&paths[2]).parse().expect("codex config parses");
    let key = codex_state_key(&home.join(".codex/hooks.json"));
    assert_eq!(
        codex_doc["hooks"]["state"][&key]["trusted_hash"].as_str(),
        Some(expected_hash.as_str()),
        "trust entry must carry the measured-algorithm hash under the pinned state key"
    );
    let hooks_json: serde_json::Value =
        serde_json::from_str(&read_text(&paths[1])).expect("hooks.json parses");
    // codex 0.147.0 refused the pre-repair shape with "failed to parse hooks
    // config .../hooks.json: unknown field `SessionStart`, expected
    // `description` or `hooks`" — the event map must live under "hooks".
    assert_eq!(
        hooks_json
            .as_object()
            .expect("hooks.json root object")
            .keys()
            .collect::<Vec<_>>(),
        vec!["hooks"],
        "top level must be exactly the HooksFile wrapper"
    );
    assert_eq!(
        hooks_json["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        command.as_str(),
        "the hashed command and the written handler come from one construction"
    );
    assert_eq!(
        hooks_json["hooks"]["SessionStart"][0]["hooks"][0]["async"],
        serde_json::json!(false),
        "an async handler is skipped by codex 0.147.0 and would never fire"
    );

    // Idempotent: a second reconciliation stages nothing, mints no receipt,
    // and leaves every byte identical.
    assert!(
        reconcile(&home, &bin, true, &receipt_root, NOW_MS + 1).is_none(),
        "an unchanged reconciliation must mint no receipt"
    );
    let after: Vec<Vec<u8>> = paths
        .iter()
        .map(|p| std::fs::read(p).expect("managed file"))
        .collect();
    assert_eq!(before, after, "re-apply must be byte-identical");
    let operations = std::fs::read_dir(&receipt_root)
        .expect("receipt root")
        .count();
    assert_eq!(operations, 1, "exactly one operation directory");
}

// ===========================================================================
// (b) + (c): foreign entries planted first survive byte-for-byte, and
// disable removes only ours.
// ===========================================================================

#[test]
fn foreign_entries_survive_enable_and_disable_removes_only_ours() {
    let scratch = Scratch::new("foreign");
    let home = scratch.path().join("home");
    let receipt_root = scratch.path().join("receipts");
    let bin = PathBuf::from(BIN);
    let paths = managed_paths(&home);
    for path in &paths {
        std::fs::create_dir_all(path.parent().expect("parent")).expect("create parents");
    }

    // Foreign JSON is planted through the same canonical serializer the
    // renderers re-emit (JSON preservation is value-exact); TOML text is
    // arbitrary bytes (preservation is byte-exact via toml_edit).
    let planted_settings_value = serde_json::json!({
        "model": "opus",
        "hooks": {
            "SessionStart": [
                {"matcher": "startup", "hooks": [{"type": "command", "command": "/usr/local/bin/notify start"}]}
            ],
            "PreToolUse": [
                {"hooks": [{"type": "command", "command": "/usr/local/bin/guard"}]}
            ]
        }
    });
    let planted_settings = format!(
        "{}\n",
        serde_json::to_string_pretty(&planted_settings_value).expect("plant")
    );
    let planted_hooks_value = serde_json::json!({
        "hooks": {
            "PreToolUse": [
                {"hooks": [{"type": "command", "command": "/usr/local/bin/audit"}]}
            ]
        }
    });
    let planted_hooks = format!(
        "{}\n",
        serde_json::to_string_pretty(&planted_hooks_value).expect("plant")
    );
    let planted_codex_toml = "# operator codex config\nmodel_provider = \"throttle-codex\"\n\n[hooks.state.\"/home/u/x/hooks.json:pre_tool_use:0:0\"]\ntrusted_hash = \"sha256:aaaa\"\n";
    let planted_kimi_toml = "# operator kimi notes\n[provider]\nname = \"kimi\" # inline\n\n[[hooks]]\nevent = \"PreToolUse\"\ncommand = \"/usr/local/bin/my-guard --strict\"\n";
    std::fs::write(&paths[0], &planted_settings).expect("plant settings");
    std::fs::write(&paths[1], &planted_hooks).expect("plant hooks.json");
    std::fs::write(&paths[2], planted_codex_toml).expect("plant codex toml");
    std::fs::write(&paths[3], planted_kimi_toml).expect("plant kimi toml");

    reconcile(&home, &bin, true, &receipt_root, NOW_MS).expect("enable mints a receipt");

    // (b) Foreign content survives: TOML byte-exact fragments, JSON
    // value-exact entries, ours added beside them.
    let enabled_settings: serde_json::Value =
        serde_json::from_str(&read_text(&paths[0])).expect("settings parse");
    assert_eq!(enabled_settings["model"], "opus");
    assert_eq!(
        enabled_settings["hooks"]["PreToolUse"],
        planted_settings_value["hooks"]["PreToolUse"]
    );
    let starts = enabled_settings["hooks"]["SessionStart"]
        .as_array()
        .expect("array");
    assert_eq!(starts.len(), 2, "foreign group plus ours");
    assert_eq!(
        starts[0],
        planted_settings_value["hooks"]["SessionStart"][0]
    );

    let enabled_hooks: serde_json::Value =
        serde_json::from_str(&read_text(&paths[1])).expect("hooks parse");
    assert_eq!(
        enabled_hooks["hooks"]["PreToolUse"],
        planted_hooks_value["hooks"]["PreToolUse"]
    );
    assert_eq!(
        enabled_hooks["hooks"]["SessionStart"][0]["hooks"][0]["command"],
        format!("{BIN} sessions observe --harness codex"),
        "ours pinned at hooks.SessionStart[0] (the trust key binds index 0)"
    );

    let enabled_codex = read_text(&paths[2]);
    assert!(enabled_codex.contains("# operator codex config"));
    assert!(enabled_codex.contains("pre_tool_use:0:0"));
    assert!(enabled_codex.contains("session_start:0:0"));
    let enabled_kimi = read_text(&paths[3]);
    assert!(enabled_kimi.contains("# operator kimi notes"));
    assert!(enabled_kimi.contains("/usr/local/bin/my-guard --strict"));
    assert_eq!(
        read_text(&paths[4]).lines().next(),
        Some(OPENCODE_PLUGIN_MARKER)
    );

    // (c) Disable removes ONLY ours: every planted file returns to its exact
    // planted bytes; the plugin (created by enable, proven ours by marker)
    // is deleted.
    reconcile(&home, &bin, false, &receipt_root, NOW_MS + 5).expect("disable mints a receipt");
    assert_eq!(read_text(&paths[0]), planted_settings);
    assert_eq!(read_text(&paths[1]), planted_hooks);
    assert_eq!(read_text(&paths[2]), planted_codex_toml);
    assert_eq!(read_text(&paths[3]), planted_kimi_toml);
    assert!(
        !paths[4].exists(),
        "disable must remove the marker-proven plugin"
    );
    for path in [&paths[5], &paths[6]] {
        assert!(
            !path.exists(),
            "disable must remove the marker-proven deepseek file: {}",
            path.display()
        );
    }

    // Disable is idempotent from here: nothing left to change.
    assert!(reconcile(&home, &bin, false, &receipt_root, NOW_MS + 6).is_none());
}

// ===========================================================================
// (d) restore refuses the later-edited file while restoring the rest.
// ===========================================================================

#[test]
fn restore_refuses_the_later_edited_file_and_restores_the_rest() {
    let scratch = Scratch::new("restore");
    let home = scratch.path().join("home");
    std::fs::create_dir_all(&home).expect("create home");
    let receipt_root = scratch.path().join("receipts");
    let bin = PathBuf::from(BIN);

    let receipt = reconcile(&home, &bin, true, &receipt_root, NOW_MS).expect("receipt");
    let paths = managed_paths(&home);

    // A later manual edit on exactly one applied file.
    let edited = &paths[2];
    let mut text = read_text(edited);
    text.push_str("\n# operator hand edit\n");
    std::fs::write(edited, &text).expect("hand edit");

    let report = restore(&receipt.receipt_path).expect("restore runs");
    assert_eq!(report.refused.len(), 1, "exactly the edited file refuses");
    assert_eq!(&report.refused[0].path, edited);
    assert!(
        report.refused[0]
            .reason
            .contains("refusing to overwrite later edits"),
        "reason: {}",
        report.refused[0].reason
    );
    assert_eq!(report.restored.len(), 6, "the untouched rest restores");
    // These were recorded creations, so restore removes them again.
    for path in [
        &paths[0], &paths[1], &paths[3], &paths[4], &paths[5], &paths[6],
    ] {
        assert!(
            !path.exists(),
            "restored creation must be absent: {}",
            path.display()
        );
    }
    assert_eq!(read_text(edited), text, "the hand edit survives untouched");
}

// ===========================================================================
// DeepSeek plan (deepseek-integration DS-1a): the widened managed hooks
// document applied through the SAME receipt engine — creation against the
// frozen measured event surface, idempotence, vendor-empty-layer
// replaceability, and disable-removes-ours.
// ===========================================================================

/// Stage one adapter plan's edits through the engine's format-mapping glue,
/// recording desired absences (the `stage_context_adapter_plans` shape, one
/// plan at a time).
fn stage_plan(
    changes: &mut ChangeSet,
    plan: &AdapterPlan,
    description: &'static str,
    absences: &mut Vec<(PathBuf, Vec<u8>)>,
) {
    use throttle::client_config::EditFormat as EngineFormat;
    use throttle::context::adapters::EditFormat as PlanFormat;
    for edit in &plan.edits {
        let path = edit.path.clone();
        let format = match edit.format {
            PlanFormat::Json => EngineFormat::Json,
            PlanFormat::Toml => EngineFormat::Toml,
            PlanFormat::Text => EngineFormat::Raw,
        };
        let absences = &mut *absences;
        changes
            .stage(&path, format, description, |current| {
                let text = current.map(|bytes| {
                    std::str::from_utf8(bytes).expect("managed file must be valid UTF-8")
                });
                match (edit.render)(text) {
                    Ok(Some(desired)) => Ok(Some(desired.into_bytes())),
                    Ok(None) => {
                        if let Some(bytes) = current {
                            absences.push((path.clone(), bytes.to_vec()));
                        }
                        Ok(None)
                    }
                    Err(error) => Err(anyhow::Error::new(error)),
                }
            })
            .expect("stage adapter edit");
    }
}

/// Apply one plan through the receipt engine; `None` when nothing changed.
fn reconcile_plan(
    plan: &AdapterPlan,
    description: &'static str,
    receipt_root: &Path,
    now_ms: u64,
) -> Option<AppliedReceipt> {
    let mut changes = ChangeSet::new();
    let mut absences = Vec::new();
    stage_plan(&mut changes, plan, description, &mut absences);
    let receipt = if changes.is_empty() {
        None
    } else {
        Some(apply(&changes.into_edits(), receipt_root, now_ms).expect("apply plan"))
    };
    remove_context_adapter_absences(&absences).expect("execute desired absences");
    receipt
}

/// The frozen measured dsh bridge event surface, read from the DS-1a
/// fixture (itself quoted from pinned-cli-facts `hooks.events`) so the
/// rendered document is checked against frozen bytes, not a copy of the
/// implementation's own constant.
fn frozen_deepseek_bridge_events() -> Vec<String> {
    let path = format!(
        "{}/tests/fixtures/context/deepseek/hooks-config-location.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let raw = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let fixture: serde_json::Value =
        serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {path}: {e}"));
    fixture["events"]
        .as_array()
        .expect("fixture events array")
        .iter()
        .map(|e| e.as_str().expect("event name").to_owned())
        .collect()
}

#[test]
fn deepseek_plan_applies_the_widened_document_receipted_and_disable_removes_ours() {
    let scratch = Scratch::new("deepseek_plan");
    let dsh_home = scratch.path().join("home").join(".dsh");
    let receipt_root = scratch.path().join("receipts");
    let bin = PathBuf::from(BIN);
    let hooks_path = dsh_home.join("throttle-hooks.json");
    let patch_path = dsh_home.join("profiles/headless/cordis.patch.yml");

    // The vendor auto-initializes an EMPTY patch layer on first boot
    // (pinned-cli-facts home.layout); enabling over it must replace it.
    std::fs::create_dir_all(patch_path.parent().expect("parent")).expect("create profile dir");
    std::fs::write(&patch_path, "[]\n").expect("plant vendor-empty layer");

    let plan = deepseek_plan(&dsh_home, &bin, true);
    let receipt = reconcile_plan(
        &plan,
        "managed DeepSeek session-observer hooks and mount row",
        &receipt_root,
        NOW_MS,
    )
    .expect("enable mints a receipt");
    assert!(receipt.complete);
    assert_eq!(receipt.files.len(), 2, "hooks file and its mount row");
    // The mount must never land before its target.
    let hooks_index = receipt
        .files
        .iter()
        .position(|f| f.original == hooks_path)
        .expect("hooks file receipted");
    let patch_index = receipt
        .files
        .iter()
        .position(|f| f.original == patch_path)
        .expect("patch row receipted");
    assert!(
        hooks_index < patch_index,
        "the hooks file must precede the cordis row that mounts it"
    );

    // The widened managed document: EVERY event of the frozen measured
    // bridge surface (fixture `events`, 7 measured), nothing more, each a
    // single matcher-less group whose one command handler is the observer.
    let events = frozen_deepseek_bridge_events();
    assert_eq!(events.len(), 7, "the measured bridge surface is 7 events");
    let document: serde_json::Value =
        serde_json::from_str(&read_text(&hooks_path)).expect("hooks document parses");
    let map = document.as_object().expect("bare event map");
    assert_eq!(
        map.keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        events
            .iter()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        "the document mounts exactly the frozen measured event surface"
    );
    for event in &events {
        let groups = document[event].as_array().expect("event array");
        assert_eq!(groups.len(), 1, "{event}: exactly one managed group");
        assert!(
            groups[0].get("matcher").is_none(),
            "{event}: matcher-less group"
        );
        let handlers = groups[0]["hooks"].as_array().expect("handlers");
        assert_eq!(handlers.len(), 1, "{event}");
        assert_eq!(handlers[0]["type"], "command", "{event}");
        assert_eq!(
            handlers[0]["command"],
            format!("{BIN} sessions observe --harness deepseek"),
            "{event}"
        );
    }
    let patch = read_text(&patch_path);
    assert_eq!(patch.lines().next(), Some(DEEPSEEK_CORDIS_PATCH_MARKER));
    assert!(
        patch.contains("name: '@deepseek-ai/dsh-hooks-claude-code'"),
        "{patch}"
    );
    assert!(
        patch.contains(&format!("configPath: '{}'", hooks_path.display())),
        "configPath must be absolute (relative resolves against launch cwd): {patch}"
    );
    assert!(read_text(&hooks_path).contains(OBSERVE_COMMAND_MARKER));

    // Idempotent: nothing staged, bytes identical.
    let before = (read_text(&hooks_path), read_text(&patch_path));
    assert!(
        reconcile_plan(
            &deepseek_plan(&dsh_home, &bin, true),
            "managed DeepSeek session-observer hooks and mount row",
            &receipt_root,
            NOW_MS + 1,
        )
        .is_none(),
        "an unchanged reconciliation must mint no receipt"
    );
    assert_eq!(before, (read_text(&hooks_path), read_text(&patch_path)));

    // Disable removes both managed files (ownership proven by marker; the
    // vendor re-initializes its empty layer on next boot, so the planted
    // `[]` is desired-absent rather than restored).
    assert!(reconcile_plan(
        &deepseek_plan(&dsh_home, &bin, false),
        "managed DeepSeek session-observer hooks and mount row",
        &receipt_root,
        NOW_MS + 2,
    )
    .is_none());
    assert!(
        !hooks_path.exists(),
        "disable must remove the managed hooks file"
    );
    assert!(
        !patch_path.exists(),
        "disable must remove the managed mount row"
    );
}

// ===========================================================================
// The hidden `sessions observe` leaf through the REAL binary.
// ===========================================================================

fn write_observe_config(root: &Path) -> PathBuf {
    let path = root.join("config.toml");
    std::fs::write(
        &path,
        r#"schema_version = 3

[server]
host = "127.0.0.1"
control_port = 1
remote_key = "context-adapters-test-key"

[context]
enabled = true

[[accounts]]
name = "fixture"
provider = "local"
upstream_url = "http://127.0.0.1:9"
model = "fixture"
credential_source = "none"
credential_id = "none:fixture"
"#,
    )
    .expect("write observe config");
    path
}

/// Run `throttle sessions observe` with `stdin_bytes` piped in, fully
/// scratch-isolated (nothing listens on control port 1).
fn run_observe(root: &Path, config: &Path, harness: &str, stdin_bytes: &[u8]) -> Output {
    use std::io::Write as _;
    let mut child = Command::new(cargo_bin_exe_throttle())
        .arg("--config")
        .arg(config)
        .args(["sessions", "observe", "--harness", harness])
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .env("HOME", root.join("home"))
        .env_remove("TMUX")
        .env_remove("TMUX_PANE")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .current_dir(root)
        .spawn()
        .expect("spawn throttle binary");
    child
        .stdin
        .as_mut()
        .expect("piped stdin")
        .write_all(stdin_bytes)
        .expect("write stdin");
    child.wait_with_output().expect("observe leaf exits")
}

/// The context-store dir the spawned CLI derives from its `XDG_DATA_HOME`.
fn cli_user_dir(data_home: &Path) -> PathBuf {
    data_home
        .join("throttle")
        .join("context")
        .join(throttle::config::context_user_component())
}

/// Every frozen `session-*.json` fixture event for the three hook-shaped
/// harnesses whose fixture sets are all-positive (deepseek is exercised by
/// its dedicated leaf/e2e tests instead: its frozen set contains a deliberate
/// NEGATIVE — the measured dsh bridge has no SessionEnd, so `session-end`
/// must discard, which the "every fixture deposits" invariant below cannot
/// express), with its harness name and the fixture's `session_id`.
fn hook_fixture_events() -> Vec<(&'static str, String, serde_json::Value)> {
    let mut out = Vec::new();
    for dir in ["claude", "codex", "kimi"] {
        let dir_path = format!(
            "{}/tests/fixtures/context/{dir}",
            env!("CARGO_MANIFEST_DIR")
        );
        let mut names: Vec<String> = std::fs::read_dir(&dir_path)
            .unwrap_or_else(|e| panic!("read {dir_path}: {e}"))
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .filter(|n| n.starts_with("session-") && n.ends_with(".json"))
            .collect();
        names.sort();
        for name in names {
            let raw = std::fs::read_to_string(format!("{dir_path}/{name}"))
                .unwrap_or_else(|e| panic!("read {name}: {e}"));
            let fixture: serde_json::Value =
                serde_json::from_str(&raw).unwrap_or_else(|e| panic!("parse {name}: {e}"));
            let event = fixture["event"].clone();
            let session_id = event["session_id"]
                .as_str()
                .unwrap_or_else(|| panic!("{name}: fixture lost session_id"))
                .to_owned();
            out.push((dir, session_id, event));
        }
    }
    out
}

// (e) every frozen fixture lands in the store via the inbox drain; stdout
// stays empty and the exit status is 0 throughout.
#[test]
fn observe_leaf_commits_every_frozen_fixture_through_the_inbox_drain() {
    let scratch = Scratch::new("observe");
    let root = scratch.path();
    let config = write_observe_config(root);
    let fixtures = hook_fixture_events();
    assert!(
        fixtures.len() >= 10,
        "the frozen fixture set must not silently shrink: {}",
        fixtures.len()
    );

    for (harness, _, event) in &fixtures {
        let stdin = serde_json::to_vec(event).expect("event bytes");
        let output = run_observe(root, &config, harness, &stdin);
        assert_eq!(output.status.code(), Some(0), "{harness}: exit 0 always");
        assert!(
            output.stdout.is_empty(),
            "{harness}: the observe leaf must write NO stdout byte: {}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
    // The opencode plugin envelope goes through the same leaf.
    let oc_id = "ses_ffeaa737cffeefu7i1zyvlhy2p";
    let envelope = serde_json::json!({
        "opencodeEvent": {
            "type": "session.created",
            "sessionId": oc_id,
            "directory": root.to_str().expect("utf8 root")
        }
    });
    let output = run_observe(root, &config, "opencode", envelope.to_string().as_bytes());
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());

    // With the daemon away (port 1), every record deposited durably.
    let user_dir = cli_user_dir(&root.join("data"));
    let inbox = user_dir.join(INBOX_DIRNAME);
    let queued = std::fs::read_dir(&inbox).expect("inbox exists").count();
    assert_eq!(queued, fixtures.len() + 1, "one deposit per accepted event");

    // One deterministic drain tick commits them all into the store.
    let store = ContextStore::open(&user_dir, NOW_MS).expect("open store");
    let report = run_drain_tick(&store, &inbox, &InboxBounds::default(), NOW_MS);
    assert_eq!(report.committed, (fixtures.len() + 1) as u32, "{report:?}");
    assert_eq!(report.gaps, 0, "{report:?}");
    drop(store);

    let conn = ContextStore::open_read_only(&user_dir).expect("read-only open");
    for (harness, session_id, _) in &fixtures {
        let bound: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM harness_bindings WHERE harness = ?1 AND native_id = ?2",
                [harness, session_id.as_str()],
                |r| r.get(0),
            )
            .expect("binding query");
        assert_eq!(
            bound, 1,
            "{harness}/{session_id} must be bound exactly once"
        );
    }
    let oc_bound: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM harness_bindings WHERE harness = 'opencode' AND native_id = ?1",
            [oc_id],
            |r| r.get(0),
        )
        .expect("opencode binding query");
    assert_eq!(oc_bound, 1);

    // Diagnostics recorded outcome kinds only.
    let log = read_text(&user_dir.join("observe-diagnostics.log"));
    assert!(log.contains("outcome=deposited"), "log: {log}");
    assert!(
        !log.contains("session_id") && !log.contains("transcript"),
        "diagnostics must never carry payload bytes: {log}"
    );
}

// (f) malformed and oversize stdin: exit 0, empty stdout, nothing persisted,
// one kind-only diagnostics line each.
#[test]
fn observe_leaf_discards_malformed_and_oversize_stdin_without_persisting() {
    let scratch = Scratch::new("discard");
    let root = scratch.path();
    let config = write_observe_config(root);
    let user_dir = cli_user_dir(&root.join("data"));

    let malformed = run_observe(root, &config, "claude", b"not json at all");
    assert_eq!(malformed.status.code(), Some(0));
    assert!(malformed.stdout.is_empty());

    let oversize = vec![b'x'; 64 * 1024 + 1];
    let output = run_observe(root, &config, "claude", &oversize);
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());

    // Nothing persisted: no inbox deposit, no context database.
    assert!(
        !user_dir.join(INBOX_DIRNAME).exists(),
        "a discarded payload must never touch the inbox"
    );
    assert!(!user_dir.join("context.sqlite").exists());

    // Both discards left a kind-only diagnostics line.
    let log = read_text(&user_dir.join("observe-diagnostics.log"));
    assert!(
        log.contains("outcome=discarded:malformed-json"),
        "log: {log}"
    );
    assert!(log.contains("outcome=discarded:oversize"), "log: {log}");
    assert!(!log.contains("not json at all"), "payload leaked: {log}");
}

// Exit taxonomy: only the clap layer's usage errors exit 2.
#[test]
fn observe_leaf_missing_harness_is_a_usage_error() {
    let scratch = Scratch::new("usage");
    let root = scratch.path();
    let config = write_observe_config(root);
    let output = Command::new(cargo_bin_exe_throttle())
        .arg("--config")
        .arg(&config)
        .args(["sessions", "observe"])
        .env("XDG_DATA_HOME", root.join("data"))
        .env("XDG_CONFIG_HOME", root.join("xdg-config"))
        .stdin(Stdio::null())
        .output()
        .expect("spawn throttle binary");
    assert_eq!(
        output.status.code(),
        Some(2),
        "a missing --harness is a clap usage error: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A drained observation store never resulted from this run.
    assert!(!cli_user_dir(&root.join("data")).exists());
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
