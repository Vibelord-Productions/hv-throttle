//! Phase DS-0.1 — the pinned DeepSeek-harness CLI facts and their drift
//! detector (docs/plans/deepseek-integration.md §4).
//!
//! Ground truth is `tests/fixtures/rc/deepseek/pinned-cli-facts.json`, a
//! provenance-carrying fixture in the CAP-038 envelope style whose values
//! were MEASURED against the real `@deepseek-ai/dsh@0.1.0-rc.8` binary
//! (isolated `DSH_HOME`, no credential, no network capture) and the vendored
//! source at `vendors/deepseek-harness` tag `dsh-v0.1.0-rc.8`. When the
//! submodule is checked out the fixture is cross-checked against it — every
//! recorded quote must appear byte-for-byte in the pinned file and the
//! submodule HEAD must equal the recorded commit — and a mismatch REFUSES
//! (panics with the mechanism). When the submodule is absent (every
//! GitHub-hosted CI runner — no job requests `submodules:`) the fixture
//! stands alone and the test says so out loud. It never silently skips.
//!
//! Renderer seams landed in phase DS-1/W3 (plan §5): the identity-neutral
//! `DeepseekProviderSpec`/`render_deepseek_settings_yaml`/
//! `deepseek_provider_plan` surface in `src/context/adapters.rs`, proven
//! below the way `tests/rc_codex_attachment.rs` proves the codex seams —
//! byte-exact rendering from a fixed spec, foreign-content preservation
//! through the real `client_config` engine, and token derivation that stays
//! in the candidate's own domain. The facts sections above remain the ground
//! truth those assertions consume.

use std::path::PathBuf;
use std::process::Command;

use throttle::client_config::{self, ChangeSet, EditFormat as EngineFormat};
use throttle::context::adapters::{
    deepseek_provider_plan, render_deepseek_settings_yaml, DeepseekObserverWiring,
    DeepseekProviderSpec, EditFormat, DEEPSEEK_SETTINGS_FILENAME, DEEPSEEK_SETTINGS_MARKER,
};
use throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY, RC_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn facts() -> serde_json::Value {
    let path = repo_root().join("tests/fixtures/rc/deepseek/pinned-cli-facts.json");
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("pinned-cli fixture {} unreadable: {err}", path.display()));
    serde_json::from_slice(&bytes).expect("pinned-cli fixture is not valid JSON")
}

fn s<'a>(v: &'a serde_json::Value, path: &str) -> &'a str {
    let mut cur = v;
    for seg in path.split('.') {
        cur = &cur[seg];
    }
    cur.as_str()
        .unwrap_or_else(|| panic!("fixture leg `{path}` must be a string, found: {cur}"))
}

/// Every object anywhere in the fixture that claims `needs_operator_capture:
/// true` must carry a non-empty `reason` — an unobtainable leg without a
/// stated reason is indistinguishable from a forgotten one.
fn assert_operator_capture_legs_carry_reasons(v: &serde_json::Value, at: &str) {
    if let Some(map) = v.as_object() {
        if map.get("needs_operator_capture").and_then(|b| b.as_bool()) == Some(true)
            && at != "provenance"
        {
            let reason = map.get("reason").and_then(|r| r.as_str()).unwrap_or("");
            assert!(
                !reason.is_empty(),
                "fixture leg `{at}` sets needs_operator_capture:true without a reason string"
            );
        }
        for (k, child) in map {
            assert_operator_capture_legs_carry_reasons(child, &format!("{at}.{k}"));
        }
    } else if let Some(arr) = v.as_array() {
        for (i, child) in arr.iter().enumerate() {
            assert_operator_capture_legs_carry_reasons(child, &format!("{at}[{i}]"));
        }
    }
}

/// The CAP-038 envelope completeness contract. Runs in BOTH modes — with and
/// without the submodule — so fixture-only CI still validates everything the
/// fixture itself can prove.
fn assert_envelope_complete(facts: &serde_json::Value) {
    // provenance — the envelope proper.
    assert_eq!(s(facts, "provenance.harness"), "deepseek");
    assert_eq!(s(facts, "provenance.fidelity"), "real-values");
    assert!(
        s(facts, "provenance.capture").len() > 100,
        "the capture narrative must actually describe HOW the values were obtained"
    );
    let captured_at = s(facts, "provenance.captured_at");
    assert!(
        captured_at.len() == 10 && captured_at.chars().filter(|c| *c == '-').count() == 2,
        "captured_at must be a YYYY-MM-DD date, found {captured_at}"
    );
    assert!(
        facts["provenance"]["needs_operator_capture"].is_boolean(),
        "provenance.needs_operator_capture must be a bool"
    );
    assert_operator_capture_legs_carry_reasons(facts, "$");

    // vendor — the submodule pin and the quotes the detector cross-checks.
    assert_eq!(s(facts, "vendor.submodule"), "vendors/deepseek-harness");
    let commit = s(facts, "vendor.commit");
    assert!(
        commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit()),
        "vendor.commit must be a full 40-hex sha, found {commit}"
    );
    let quotes = facts["vendor"]["quotes"]
        .as_array()
        .expect("vendor.quotes must be an array");
    assert!(
        quotes.len() >= 3,
        "at least three vendor quotes are required (baseURL/env fallback, apiKeyEnv default, \
         auth header)"
    );
    for q in quotes {
        let file = q["file"].as_str().expect("quote.file");
        assert!(
            !file.is_empty() && !file.starts_with('/'),
            "quote.file must be a non-empty submodule-relative path: {file}"
        );
        assert!(
            q["line"].as_u64().unwrap_or(0) > 0,
            "quote.line must be a positive line number in {file}"
        );
        assert!(
            !q["text"].as_str().expect("quote.text").is_empty(),
            "quote.text must be non-empty for {file}"
        );
    }
    // The three mandatory seams must each be covered by at least one quote.
    let any_quote = |needle: &str| {
        quotes
            .iter()
            .any(|q| q["text"].as_str().unwrap_or("").contains(needle))
    };
    assert!(
        any_quote("DEEPSEEK_BASE_URL") && any_quote("PUBLIC_BASE_URL"),
        "a quote must pin the baseURL/env fallback chain"
    );
    assert!(
        any_quote("DEEPSEEK_API_KEY"),
        "a quote must pin the apiKeyEnv default"
    );
    assert!(
        any_quote("authorization"),
        "a quote must pin the auth header carrier"
    );

    // binary — byte-exact version surface.
    assert_eq!(s(facts, "binary.pin"), "0.1.0-rc.8");
    assert_eq!(
        s(facts, "binary.version_line"),
        s(facts, "binary.pin"),
        "dsh --version prints the bare semver — version_line IS the pin at this generation"
    );
    assert_eq!(s(facts, "binary.npm_package"), "@deepseek-ai/dsh");

    // home — resolution env, default, and the measured first-boot layout.
    assert_eq!(s(facts, "home.env"), "DSH_HOME");
    assert_eq!(s(facts, "home.default"), "~/.dsh");
    let layout = facts["home"]["layout"].as_array().expect("home.layout");
    assert!(
        layout
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("session.jsonl.zstd")),
        "the layout must record the sessions tree"
    );
    assert!(
        layout
            .iter()
            .any(|e| e.as_str().unwrap_or("").contains("profiles/")),
        "the layout must record the auto-initialized profile template"
    );

    // credentials — layering order, file, mode.
    assert_eq!(s(facts, "credentials.file"), ".credentials.yaml");
    assert_eq!(s(facts, "credentials.mode"), "0600");
    let layers = facts["credentials"]["layering"]
        .as_array()
        .expect("credentials.layering");
    assert_eq!(
        layers.len(),
        4,
        "the credential provider layers four sources"
    );
    assert!(
        layers[0]
            .as_str()
            .unwrap()
            .contains("inherited process environment"),
        "the inherited environment wins — the measured precedence head"
    );
    assert_eq!(
        facts["credentials"]["process_env_beats_credentials_file"],
        serde_json::Value::Bool(true)
    );

    // settings — the deepseek route keys the attachment will write.
    assert_eq!(s(facts, "settings.file"), "settings.yaml");
    assert_eq!(s(facts, "settings.section"), "llm-deepseek");
    assert_eq!(
        s(facts, "settings.deepseek_route_keys.apiKeyEnv"),
        "DEEPSEEK_API_KEY"
    );
    assert_eq!(
        s(facts, "settings.deepseek_route_keys.base_url_env"),
        "DEEPSEEK_BASE_URL"
    );
    assert_eq!(
        s(facts, "settings.deepseek_route_keys.public_base_url"),
        "https://api.deepseek.com"
    );

    // hooks — the Claude-Code bridge, as measured: per-row configPath, not a
    // fixed $DSH_HOME file, and not mounted by any shipped bundle.
    assert_eq!(
        facts["hooks"]["mounted_by_default"],
        serde_json::Value::Bool(false)
    );
    assert!(
        s(facts, "hooks.config_location").contains("configPath"),
        "the hook config location is the plugin-row configPath"
    );
    let events = facts["hooks"]["events"].as_array().expect("hooks.events");
    assert_eq!(events.len(), 7, "seven Claude events are bridged");
    for ev in ["PreToolUse", "PostToolUse", "Stop", "SessionStart"] {
        assert!(
            events.iter().any(|e| e.as_str() == Some(ev)),
            "hook event {ev} must be recorded"
        );
    }

    // mcp — one plugin row per server, both transports.
    assert_eq!(
        facts["mcp"]["mounted_by_default"],
        serde_json::Value::Bool(false)
    );
    let transports = facts["mcp"]["transports"].as_array().expect("transports");
    assert!(transports.iter().any(|t| t.as_str() == Some("stdio")));
    assert!(
        s(facts, "mcp.tool_name_shape").starts_with("mcp__"),
        "the server-qualified tool-name shape Claude Code and Codex use"
    );

    // session — encoding, pre-assignability, and the resume surface.
    assert_eq!(
        facts["session"]["id_encoding"]["uuid_id_is_verbatim"],
        serde_json::Value::Bool(true),
        "a uuid session id is all-safe characters, so its directory name is the id verbatim — \
         the fact validate_native_id will be built on"
    );
    assert!(s(facts, "session.on_disk_path").ends_with("session.jsonl.zstd"));
    assert_eq!(
        facts["session"]["preassign"],
        serde_json::Value::Bool(true),
        "SessionStore.create(id?) and the session.create RPC accept an explicit id — measured"
    );
    assert_eq!(
        s(facts, "session.resume"),
        "none-cli",
        "at 0.1.0-rc.8 there is NO in-box resume/session-selection CLI; resume is a cordis \
         config row or the session.create-with-known-id RPC"
    );
    assert_eq!(
        s(facts, "session.minted_shapes.headless_bundle"),
        "session-<uuid>"
    );

    // headless — the one-shot contract and the no-credential behaviour.
    let argv = facts["headless"]["argv"].as_array().expect("headless.argv");
    assert_eq!(
        argv.iter().map(|v| v.as_str().unwrap()).collect::<Vec<_>>()[..3],
        ["dsh", "--profile", "headless"],
        "the headless invocation shape"
    );
    assert_eq!(
        facts["headless"]["no_credential_behavior"]["exit_code"].as_u64(),
        Some(1)
    );
    assert_eq!(
        s(facts, "headless.no_credential_behavior.error_code"),
        "MISSING_CREDENTIAL"
    );
    let stderr = s(facts, "headless.no_credential_behavior.stderr");
    assert!(
        stderr.contains("MISSING_CREDENTIAL")
            && stderr.contains("deepseek-official")
            && stderr.contains("DEEPSEEK_API_KEY"),
        "the measured stderr line names the error, the provider route and the remedy"
    );
    assert_eq!(
        facts["headless"]["no_task_behavior"]["exit_code"].as_u64(),
        Some(1)
    );

    // telemetry — mounted but DISABLED by default, with the two env switches.
    assert_eq!(s(facts, "telemetry.mode_env"), "DSH_TELEMETRY_MODE");
    assert_eq!(s(facts, "telemetry.hard_off"), "DSH_TELEMETRY_DISABLED");
    assert_eq!(s(facts, "telemetry.default_mode"), "DISABLED");
    assert_eq!(
        facts["telemetry"]["mounted_but_disabled_by_default"],
        serde_json::Value::Bool(true)
    );
    assert!(
        s(facts, "telemetry.hard_off_semantics").contains("non-empty"),
        "ANY non-empty DSH_TELEMETRY_DISABLED value disables — including '0'/'false'"
    );
}

/// (a) — the fixture parses and its provenance envelope is complete.
#[test]
fn deepseek_fixture_parses_and_the_envelope_is_complete() {
    assert_envelope_complete(&facts());
}

/// (b)/(c) — the vendored cross-check. With `vendors/deepseek-harness`
/// checked out, the recorded commit must equal the submodule HEAD and every
/// recorded quote must appear byte-for-byte in its pinned file; any
/// disagreement REFUSES with the mechanism. Without the submodule, the test
/// states fixture-only mode out loud and still validates the envelope — it
/// never silently skips.
#[test]
fn deepseek_vendor_quotes_match_the_pinned_submodule_or_the_fixture_stands_alone() {
    let facts = facts();
    // Fixture-only mode still validates everything the fixture can prove.
    assert_envelope_complete(&facts);

    let submodule = repo_root().join(s(&facts, "vendor.submodule"));
    if !submodule.join("package.json").is_file() {
        println!(
            "vendor cross-check not available: {} is not checked out (no CI job requests \
             submodules) — the fixture is the ground truth for this run; the envelope was \
             validated, the vendored quotes were NOT cross-checked",
            submodule.display()
        );
        return;
    }

    // The submodule HEAD must be the recorded pin. A moved pin with a stale
    // fixture is exactly the drift this detector exists to refuse.
    let output = Command::new("git")
        .args([
            "-C",
            submodule.to_str().expect("utf-8 path"),
            "rev-parse",
            "HEAD",
        ])
        .output()
        .expect("git rev-parse on the checked-out submodule must run");
    assert!(
        output.status.success(),
        "REFUSING: `git -C {} rev-parse HEAD` failed ({}): {} — a checked-out submodule whose \
         commit cannot be read cannot be cross-checked, and skipping would fake the check",
        submodule.display(),
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    let head = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let pinned = s(&facts, "vendor.commit");
    assert_eq!(
        head, pinned,
        "REFUSING: vendors/deepseek-harness HEAD is {head} but the fixture pins {pinned} — the \
         submodule moved (or the fixture went stale); re-measure the facts against the new tree \
         before changing either side"
    );

    // Every quote, byte-for-byte, in the file the fixture names.
    for q in facts["vendor"]["quotes"].as_array().expect("quotes") {
        let rel = q["file"].as_str().expect("quote.file");
        let quote = q["text"].as_str().expect("quote.text");
        let path = submodule.join(rel);
        let text = std::fs::read_to_string(&path).unwrap_or_else(|err| {
            panic!(
                "REFUSING: quoted file {} is unreadable in the checked-out submodule: {err} — \
                 the fixture names a file the pin no longer carries",
                path.display()
            )
        });
        assert!(
            text.contains(quote),
            "REFUSING: vendored {} no longer contains the pinned quote (byte-for-byte):\n\
             ---\n{quote}\n---\n\
             the fixture and the vendor disagree; re-measure before changing either",
            path.display()
        );
    }
}

// ---------------------------------------------------------------------------
// DS-1/W3 — the identity-neutral renderer seams (codex-attachment doctrine)
// ---------------------------------------------------------------------------

/// A private scratch root for one test — the same idiom
/// `tests/rc_codex_attachment.rs` uses; no new dependency.
fn scratch_dir(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "{label}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("scratch root");
    root
}

/// A spec whose every field is a caller-supplied value. The point of the
/// exercise: this test file may spell RC strings (tests are where identity
/// literals are pinned), while `src/context/adapters.rs` may not.
fn rc_spec() -> DeepseekProviderSpec {
    DeepseekProviderSpec {
        provider_id: "throttle-rc-deepseek".to_string(),
        display_name: "Throttle RC DeepSeek".to_string(),
        base_url: "http://127.0.0.1:10090".to_string(),
        api_key_env: "THROTTLE_RC_DEEPSEEK_CLIENT_TOKEN".to_string(),
    }
}

// SABOTAGE-MARKER: rc_deepseek_settings_yaml_is_byte_exact_from_a_fixed_spec
/// The whole-file settings render is EXACT bytes from a fixed spec — the
/// managed marker first, the provenance comment, the measured `llm-deepseek`
/// route (fixture `settings.section`) with `baseURL` + `apiKeyEnv` and
/// nothing else, and the telemetry row pinned DISABLED. The bearer is an env
/// NAME, never a value (fixture `settings.api_key_is_a_reference_never_a
/// _literal`).
#[test]
fn rc_deepseek_settings_yaml_is_byte_exact_from_a_fixed_spec() {
    let facts = facts();
    let spec = rc_spec();

    let rendered = render_deepseek_settings_yaml(&spec, true, None);
    let expected = format!(
        "{DEEPSEEK_SETTINGS_MARKER}\n\
         # route: throttle-rc-deepseek (Throttle RC DeepSeek)\n\
         llm-deepseek:\n\
         \x20\x20baseURL: 'http://127.0.0.1:10090'\n\
         \x20\x20apiKeyEnv: 'THROTTLE_RC_DEEPSEEK_CLIENT_TOKEN'\n\
         session-telemetry-otel:\n\
         \x20\x20mode: 'DISABLED'\n"
    );
    assert_eq!(
        rendered, expected,
        "the managed settings document must be byte-exact from the spec"
    );

    // The rendered section and filename are the MEASURED ones, so the render
    // cannot drift from the fixture without this failing.
    let section = format!("{}:", s(&facts, "settings.section"));
    assert!(
        rendered.contains(&section),
        "the route section must be the measured `{section}`"
    );
    assert_eq!(
        DEEPSEEK_SETTINGS_FILENAME,
        s(&facts, "settings.file"),
        "the managed filename must be the measured settings document"
    );
    assert_eq!(
        facts["settings"]["api_key_is_a_reference_never_a_literal"],
        serde_json::Value::Bool(true),
        "the measured contract this render leans on: apiKeyEnv is a NAME"
    );
    assert_eq!(
        s(&facts, "telemetry.row_id"),
        "session-telemetry-otel",
        "the telemetry row the render pins is the measured one"
    );

    // Identity-neutrality, proven the negative way: a different product's
    // values produce a different document with NO trace of the RC's.
    let other = DeepseekProviderSpec {
        provider_id: "acme-deepseek".to_string(),
        display_name: "Acme DeepSeek".to_string(),
        base_url: "http://127.0.0.1:1".to_string(),
        api_key_env: "ACME_DEEPSEEK_CLIENT_TOKEN".to_string(),
    };
    let other_rendered = render_deepseek_settings_yaml(&other, true, None);
    assert!(
        !other_rendered.contains("throttle"),
        "no RC identity may leak from the renderer itself: {other_rendered}"
    );

    // Telemetry off is a render-time pin, not an implicit default: the
    // `false` arm omits the row entirely (absent means vendor default).
    let noisy = render_deepseek_settings_yaml(&spec, false, None);
    assert!(
        !noisy.contains("session-telemetry-otel"),
        "telemetry_off=false must omit the row, never render an ON mode"
    );
}

// SABOTAGE-MARKER: rc_deepseek_attachment_refuses_a_foreign_settings_document
/// Foreign-content preservation through the REAL `client_config` engine: a
/// user-authored `settings.yaml` refuses (whole-file custody never merges or
/// clobbers foreign YAML), our own document reconciles idempotently with no
/// second receipt, and the applied bytes are digest-verified on disk.
#[test]
fn rc_deepseek_attachment_refuses_a_foreign_settings_document() {
    let dir = scratch_dir("rc-deepseek-foreign");
    let home = dir.join("home");
    std::fs::create_dir_all(&home).expect("home");
    let receipts = dir.join("receipts");
    let spec = rc_spec();
    let bin = PathBuf::from("/opt/throttle-rc/bin/throttle-rc");

    let stage_all = |changes: &mut ChangeSet| -> Result<(), String> {
        let plan = deepseek_provider_plan(&home, &bin, &spec, DeepseekObserverWiring::Withheld);
        for edit in plan.edits {
            let format = match edit.format {
                EditFormat::Json => EngineFormat::Json,
                EditFormat::Toml => EngineFormat::Toml,
                EditFormat::Text => EngineFormat::Raw,
            };
            let render = edit.render;
            changes
                .stage(&edit.path, format, "test deepseek attachment", |current| {
                    let text = current.map(|bytes| String::from_utf8_lossy(bytes).into_owned());
                    let rendered =
                        render(text.as_deref()).map_err(|err| anyhow::anyhow!("{err}"))?;
                    Ok(rendered.map(String::into_bytes))
                })
                .map_err(|err| err.to_string())?;
        }
        Ok(())
    };

    // Arm 1 — a FOREIGN document refuses, and its bytes survive untouched.
    let settings_path = home.join(DEEPSEEK_SETTINGS_FILENAME);
    let foreign = "llm-deepseek:\n  baseURL: 'https://the-user-own-choice.invalid'\n";
    std::fs::write(&settings_path, foreign).expect("plant foreign settings");
    let mut changes = ChangeSet::new();
    let err = stage_all(&mut changes).expect_err("a foreign settings document must refuse");
    assert!(
        err.contains("lacks the managed marker"),
        "the refusal must name the ownership mechanism: {err}"
    );
    assert_eq!(
        std::fs::read_to_string(&settings_path).expect("foreign file still readable"),
        foreign,
        "a refused write must leave the foreign bytes byte-identical"
    );

    // Arm 2 — from a clean home the whole set lands in ONE engine apply with
    // a receipt, and the on-disk bytes are the exact render.
    std::fs::remove_file(&settings_path).expect("clear the foreign plant");
    let mut changes = ChangeSet::new();
    stage_all(&mut changes).expect("staging a clean home succeeds");
    assert!(!changes.is_empty(), "a first materialization stages work");
    let applied =
        client_config::apply(&changes.into_edits(), &receipts, 1_755_000_000_000).expect("apply");
    assert!(applied.receipt_path.is_file(), "the receipt is durable");
    assert_eq!(
        std::fs::read_to_string(&settings_path).expect("settings on disk"),
        render_deepseek_settings_yaml(&spec, true, None),
        "the engine-applied bytes are the renderer's exact output"
    );

    // Arm 3 — reconciliation is idempotent: over our own document nothing
    // stages, so no second receipt can exist.
    let mut changes = ChangeSet::new();
    stage_all(&mut changes).expect("re-staging our own document succeeds");
    assert!(
        changes.is_empty(),
        "an unchanged reconciliation stages nothing and mints no receipt"
    );
}

// SABOTAGE-MARKER: rc_deepseek_tokens_stay_in_the_candidates_own_domain
/// Token derivation stays in the RC domain: the deepseek pool bearer minted
/// under the candidate's identity differs from the deployed product's for the
/// SAME install id, and establishing it writes nothing into the other
/// product's state (the DEF-612 property, extended to the new pool).
#[test]
fn rc_deepseek_tokens_stay_in_the_candidates_own_domain() {
    let dir = scratch_dir("rc-deepseek-tokens");
    let rc_paths = RuntimePaths::from_roots(&RC_IDENTITY, dir.join("cfg"), dir.join("rc-data"));
    let prod_paths =
        RuntimePaths::from_roots(&PRODUCTION_IDENTITY, dir.join("cfg"), dir.join("prod-data"));

    let rc = ManagedLocalClientTokens::establish_for(&RC_IDENTITY, &rc_paths)
        .expect("the candidate establishes its own tokens");
    assert!(
        rc.for_pool("deepseek").is_some(),
        "the managed token set carries the deepseek pool"
    );
    assert!(
        !prod_paths.install_id_file().exists(),
        "establishing the candidate's tokens must not create anything under the deployed \
         product's state root"
    );

    let prod = ManagedLocalClientTokens::establish_for(&PRODUCTION_IDENTITY, &prod_paths)
        .expect("production establishes its own tokens");
    assert_ne!(
        rc.for_pool("deepseek"),
        prod.for_pool("deepseek"),
        "the two products' deepseek bearers must be disjoint even on one host"
    );

    // Same install id, different domain ⇒ still disjoint — the property the
    // token domain exists for, proven directly.
    let id = "11111111-2222-4333-8444-555555555555";
    let same_id_rc =
        throttle_base::local_client_token_from_install_id_for(&RC_IDENTITY, id, "deepseek");
    let same_id_prod =
        throttle_base::local_client_token_from_install_id_for(&PRODUCTION_IDENTITY, id, "deepseek");
    assert_ne!(same_id_rc, same_id_prod);
    assert_eq!(
        rc.for_pool("deepseek"),
        Some(
            throttle_base::local_client_token_from_install_id_for(
                &RC_IDENTITY,
                rc.install_id(),
                "deepseek"
            )
            .as_str()
        ),
        "the aggregate constructor and the identity-explicit leaf must agree exactly"
    );
}
