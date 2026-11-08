//! Phase 1.3 — the identity-neutral Codex attachment seams.
//!
//! Every assertion here is about RENDERING and TOKEN DERIVATION, which is the
//! whole of what root `src/` owns in this lane: the RC wrapper composition
//! that consumes these seams lives in `apps/throttle-rc` and is proven by
//! `apps/throttle-rc/tests/rc_codex_launch.rs`. Nothing in this file starts a
//! daemon, opens a socket, actuates capacity, or writes outside its own
//! temporary directory.
//!
//! Ground truth for the vendored-CLI facts is
//! `tests/fixtures/rc/codex/pinned-cli-facts.json`, a provenance-carrying
//! fixture in the CAP-038 envelope style whose values were MEASURED against
//! the real `codex-cli 0.147.0` binary and the vendored source. When the
//! `vendors/codex` submodule is checked out the fixture is cross-checked
//! against it and a mismatch REFUSES; when it is absent (every GitHub-hosted
//! CI runner — no job requests `submodules:`) the fixture stands alone and
//! the test says so out loud. It never silently skips.

use std::path::{Path, PathBuf};

use throttle::context::adapters::{
    codex_profile_v2_filename, codex_provider_plan, render_codex_provider_toml, CodexMcpServer,
    CodexObserverWiring, CodexProviderSpec, EditFormat,
};
use throttle::context::client::ClientSpec;
use throttle::context::launch::{render_resume, render_resume_ext, render_start, render_start_ext};
use throttle::context::types::Harness;
use throttle_base::product::{ProductIdentity, RuntimePaths, RC_IDENTITY};
use throttle_base::ManagedLocalClientTokens;

/// A private scratch root for one test. Deliberately not a crate dependency:
/// this lane adds no dependency to the root manifest, and the repository's own
/// integration tests already use this idiom.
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

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn facts() -> serde_json::Value {
    let path = repo_root().join("tests/fixtures/rc/codex/pinned-cli-facts.json");
    let bytes = std::fs::read(&path)
        .unwrap_or_else(|err| panic!("pinned-cli fixture {} unreadable: {err}", path.display()));
    serde_json::from_slice(&bytes).expect("pinned-cli fixture is not valid JSON")
}

/// A spec whose every field is a caller-supplied value. The point of the
/// exercise: this test file may spell RC strings (tests are where identity
/// literals are pinned), while `src/context/adapters.rs` may not.
fn spec() -> CodexProviderSpec {
    CodexProviderSpec {
        provider_id: "throttle-rc-codex".to_string(),
        display_name: "Throttle RC Codex".to_string(),
        base_url: "http://127.0.0.1:10083/backend-api/codex".to_string(),
        wire_api: "responses".to_string(),
        supports_websockets: false,
        trace_header: Some((
            "x-throttle-trace".to_string(),
            "THROTTLE_RC_TRACE".to_string(),
        )),
        auth_command: PathBuf::from("/opt/throttle-rc/bin/throttle-rc"),
        auth_args: vec!["client-token".to_string(), "codex".to_string()],
        refresh_interval_ms: 300_000,
        select_as_default: true,
        mcp_servers: vec![CodexMcpServer {
            id: "throttle".to_string(),
            command: PathBuf::from("/opt/throttle-rc/bin/throttle-rc"),
            args: vec![
                "tools".to_string(),
                "shim".to_string(),
                "--attachment".to_string(),
                "codex".to_string(),
            ],
            env: Vec::new(),
            // This file exercises the PRESENT shape. The withheld shape
            // (`false`), and the flip between the two, are pinned by
            // `attach::codex`'s own unit tests and by
            // `apps/throttle-rc/tests/rc_codex_launch.rs`, which owns the
            // condition's real driver (`tool_registry::shim_can_serve`).
            present: true,
        }],
    }
}

// SABOTAGE-MARKER: codex_profile_and_home_shape_matches_the_pinned_cli
/// D1 — the generated profile filename is the vendored CLI's, not ours.
#[test]
fn codex_profile_and_home_shape_matches_the_pinned_cli() {
    let facts = facts();
    let suffix = facts["profile_v2"]["suffix"]
        .as_str()
        .expect("fixture carries the profile-v2 suffix");
    let profile = facts["profile_v2"]["example_profile"].as_str().unwrap();
    let expected = facts["profile_v2"]["example_filename"].as_str().unwrap();

    assert_eq!(
        codex_profile_v2_filename(profile),
        expected,
        "the rendered profile-v2 filename must equal the vendored CLI's resolution"
    );
    assert_eq!(
        codex_profile_v2_filename(profile),
        format!("{profile}{suffix}"),
        "the filename must be the profile name plus the pinned suffix, nothing else"
    );

    // Cross-check against the live submodule when it is present. A mismatch
    // is a REFUSAL, not a skip: a vendored bump that moves the suffix must
    // turn this red on the dev host, which is the intended drift signal.
    let vendored = repo_root().join("vendors/codex/codex-rs/core/src/config/mod.rs");
    if vendored.is_file() {
        let text = std::fs::read_to_string(&vendored).expect("vendored config source readable");
        let quoted = format!("const CONFIG_PROFILE_V2_SUFFIX: &str = \"{suffix}\";");
        assert!(
            text.contains(&quoted),
            "vendored {} no longer contains [{quoted}] — the fixture and the vendor disagree; \
             re-measure before changing either",
            vendored.display()
        );
        assert!(
            text.contains("pub fn resolve_profile_v2_config_path("),
            "vendored source lost resolve_profile_v2_config_path; the profile file location is \
             no longer the one this fixture pins"
        );
    } else {
        println!(
            "vendor cross-check not available: {} is absent (submodule not checked out) — the \
             fixture is the ground truth for this run",
            vendored.display()
        );
    }

    // The applicability list is measured, not inferred (plan risk R11). The
    // two commands the RC actually renders must both be in it.
    let applicable: Vec<&str> = facts["profile_flag"]["applicable_commands"]
        .as_array()
        .expect("fixture carries the measured applicability list")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(
        applicable.contains(&"codex"),
        "bare `codex` must accept --profile"
    );
    assert!(
        applicable.contains(&"codex resume"),
        "`codex resume` must accept --profile — the RC resume path renders it"
    );
    assert!(
        facts["profile_flag"]["root_position_accepted"]
            .as_bool()
            .unwrap(),
        "the RC renders --profile at ROOT position; the fixture must record that it parses there"
    );
    assert!(
        facts["profile_v2"]["missing_profile_file_is_silent"]
            .as_bool()
            .unwrap(),
        "a missing profile file is silently ignored by the CLI — the doctor check that verifies \
         its PRESENCE exists because of this measured fact"
    );
}

// SABOTAGE-MARKER: rc_codex_provider_toml_is_byte_exact_and_preserves_foreign_keys
/// D2 — the provider render is exact, additive, idempotent, and reversible.
#[test]
fn rc_codex_provider_toml_is_byte_exact_and_preserves_foreign_keys() {
    let spec = spec();
    let path = Path::new("/tmp/does-not-need-to-exist/config.toml");
    let preimage = concat!(
        "# operator's own comment\n",
        "model = \"gpt-5.6-sol\"\n",
        "\n",
        "[foo]\n",
        "bar = 1\n",
        "\n",
        "[model_providers.mine]\n",
        "name = \"Mine\"\n",
        "base_url = \"https://example.invalid/v1\"\n",
        "\n",
        "[mcp_servers.mine]\n",
        "command = \"mine\"\n",
        "args = [\"serve\"]\n",
    );

    let rendered = render_codex_provider_toml(Some(preimage), path, &spec, true)
        .expect("render succeeds")
        .expect("an enabled render always yields a document");

    let doc: toml::Value = toml::from_str(&rendered).expect("rendered document parses");
    let provider = doc
        .get("model_providers")
        .and_then(|p| p.get("throttle-rc-codex"))
        .expect("the managed provider table exists");

    // (a) every field asserted individually — the production shape.
    assert_eq!(provider["base_url"].as_str(), Some(spec.base_url.as_str()));
    assert_eq!(provider["name"].as_str(), Some(spec.display_name.as_str()));
    assert_eq!(provider["wire_api"].as_str(), Some("responses"));
    assert_eq!(provider["supports_websockets"].as_bool(), Some(false));
    assert_eq!(
        provider["env_http_headers"]["x-throttle-trace"].as_str(),
        Some("THROTTLE_RC_TRACE"),
        "the trace header env NAME is a spec value, so the RC's prefix never appears in src/"
    );
    assert_eq!(
        provider["auth"]["command"].as_str(),
        Some("/opt/throttle-rc/bin/throttle-rc")
    );
    assert_eq!(
        provider["auth"]["args"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect::<Vec<_>>()),
        Some(vec!["client-token", "codex"]),
        "without auth.args the CLI cannot obtain a bearer — the URL-without-token shape"
    );
    assert_eq!(
        provider["auth"]["refresh_interval_ms"].as_integer(),
        Some(300_000)
    );

    // (b) the default selection is set, and only because the spec asked.
    assert_eq!(doc["model_provider"].as_str(), Some("throttle-rc-codex"));

    // (b2) the managed MCP server lands in the SAME render as the provider.
    // A Codex home that has the product's base_url but not its tool server is
    // the half-attached shape: the CLI talks to the product for completions
    // and has no governed tool surface at all. They are written as one unit
    // for the same reason `auth` is written with `base_url`.
    let managed_mcp = doc
        .get("mcp_servers")
        .and_then(|s| s.get("throttle"))
        .expect("the managed mcp_servers entry exists");
    assert_eq!(
        managed_mcp["command"].as_str(),
        Some("/opt/throttle-rc/bin/throttle-rc"),
        "the shim command is a spec VALUE, so no product path is spelled in src/"
    );
    assert_eq!(
        managed_mcp["args"]
            .as_array()
            .map(|a| a.iter().map(|v| v.as_str().unwrap()).collect::<Vec<_>>()),
        Some(vec!["tools", "shim", "--attachment", "codex"]),
        "the shim argv is a spec VALUE and must survive the render verbatim"
    );

    // (c) foreign content survives byte-exact.
    assert!(
        rendered.contains("# operator's own comment"),
        "toml_edit must preserve the operator's comments byte-exact"
    );
    assert!(
        rendered.contains("[foo]\nbar = 1"),
        "foreign tables survive"
    );
    assert_eq!(
        doc["model_providers"]["mine"]["base_url"].as_str(),
        Some("https://example.invalid/v1"),
        "a foreign provider is never touched"
    );
    assert_eq!(
        doc["mcp_servers"]["mine"]["command"].as_str(),
        Some("mine"),
        "a foreign MCP server is never touched"
    );

    // (d) a second render over our own output is a no-op.
    let second = render_codex_provider_toml(Some(&rendered), path, &spec, true)
        .expect("second render succeeds")
        .expect("enabled render yields a document");
    assert_eq!(second, rendered, "the render must be idempotent");

    // (e) the disabled render removes exactly ours and prunes only what our
    //     removal emptied.
    let disabled = render_codex_provider_toml(Some(&rendered), path, &spec, false)
        .expect("disable render succeeds")
        .expect("an existing file is edited, never deleted");
    let after: toml::Value = toml::from_str(&disabled).expect("disabled document parses");
    assert!(
        after.get("model_provider").is_none(),
        "the managed default selection is withdrawn"
    );
    assert!(
        after["model_providers"].get("throttle-rc-codex").is_none(),
        "the managed provider table is removed"
    );
    assert!(
        after["model_providers"].get("mine").is_some(),
        "the foreign provider survives the disable — the container is NOT pruned because our \
         removal did not empty it"
    );
    assert!(
        after["mcp_servers"].get("throttle").is_none(),
        "the managed MCP server is removed with the provider it serves"
    );
    assert!(
        after["mcp_servers"].get("mine").is_some(),
        "the foreign MCP server survives the disable"
    );
    assert!(disabled.contains("# operator's own comment"));

    // An absent file with the render disabled stays absent.
    assert!(
        render_codex_provider_toml(None, path, &spec, false)
            .expect("disable on an absent file succeeds")
            .is_none(),
        "a disabled render must never CREATE a file"
    );

    // Pruning when our removal DID empty the container.
    let only_ours = render_codex_provider_toml(None, path, &spec, true)
        .expect("render from absent succeeds")
        .expect("enabled render yields a document");
    let pruned = render_codex_provider_toml(Some(&only_ours), path, &spec, false)
        .expect("disable succeeds")
        .expect("document returned");
    let pruned_doc: toml::Value = toml::from_str(&pruned).expect("parses");
    assert!(
        pruned_doc.get("model_providers").is_none(),
        "an emptied model_providers container is pruned"
    );
    assert!(
        pruned_doc.get("mcp_servers").is_none(),
        "an emptied mcp_servers container is pruned"
    );
}

// SABOTAGE-MARKER: rc_codex_provider_toml_never_invents_an_mcp_container
/// D2a — a spec that asks for NO MCP server must leave the document's
/// `mcp_servers` shape exactly as it found it: nothing created on enable,
/// nothing pruned on disable, and — the arm with teeth — no REFUSAL over a
/// container it was never going to write into.
///
/// That last arm is what keeps the empty-list guard honest. An unguarded
/// renderer reaches for `mcp_servers` as a table on every enabled render, so
/// an operator whose `config.toml` carries `mcp_servers = "junk"` could no
/// longer attach at all, even though this spec manages no server there. It is
/// also the only observable difference: `toml_edit` does not emit an implicit
/// empty table, so an invented-but-empty container is invisible in the bytes.
#[test]
fn rc_codex_provider_toml_never_invents_an_mcp_container() {
    let path = Path::new("/tmp/does-not-need-to-exist/config.toml");
    let mut bare = spec();
    bare.mcp_servers.clear();

    let from_absent = render_codex_provider_toml(None, path, &bare, true)
        .expect("render succeeds")
        .expect("enabled render yields a document");
    assert!(
        !from_absent.contains("mcp_servers"),
        "a spec with no MCP servers emitted an mcp_servers container:\n{from_absent}"
    );

    // A foreign container is preserved on enable and NOT pruned on disable,
    // because our removal is not what emptied it — we removed nothing.
    let preimage = "[mcp_servers.mine]\ncommand = \"mine\"\n";
    let rendered = render_codex_provider_toml(Some(preimage), path, &bare, true)
        .expect("render succeeds")
        .expect("enabled render yields a document");
    let doc: toml::Value = toml::from_str(&rendered).expect("parses");
    assert_eq!(
        doc["mcp_servers"]["mine"]["command"].as_str(),
        Some("mine"),
        "a foreign MCP server must survive a render that manages none"
    );
    let disabled = render_codex_provider_toml(Some(&rendered), path, &bare, false)
        .expect("disable succeeds")
        .expect("document returned");
    let after: toml::Value = toml::from_str(&disabled).expect("parses");
    assert_eq!(
        after["mcp_servers"]["mine"]["command"].as_str(),
        Some("mine"),
        "the disabled render pruned a container it never wrote into"
    );

    // The arm with teeth: a malformed user `mcp_servers` is none of this
    // spec's business, so neither direction may refuse over it.
    let malformed = "mcp_servers = \"junk\"\n";
    let tolerated = render_codex_provider_toml(Some(malformed), path, &bare, true)
        .expect("a spec managing no MCP server must not refuse over a malformed container")
        .expect("enabled render yields a document");
    assert!(
        tolerated.contains("mcp_servers = \"junk\""),
        "the operator's malformed value must survive untouched:\n{tolerated}"
    );
    render_codex_provider_toml(Some(malformed), path, &bare, false)
        .expect("the disabled render must not refuse over a malformed container either");

    // The second arm with teeth: an operator's own EMPTY `[mcp_servers]`
    // table is not ours to prune. Pruning is licensed only by OUR removal
    // having emptied the container, and a spec that manages nothing removes
    // nothing.
    let empty_container = "title = \"keep\"\n\n[mcp_servers]\n";
    let kept = render_codex_provider_toml(Some(empty_container), path, &bare, false)
        .expect("disable succeeds")
        .expect("document returned");
    assert!(
        kept.contains("[mcp_servers]"),
        "the disabled render pruned an empty container the operator wrote and this spec never \
         touched:\n{kept}"
    );

    // ...and the SAME malformed document is a hard refusal when the spec DOES
    // manage a server, because then the renderer really must write there.
    let managing = spec();
    assert!(
        !managing.mcp_servers.is_empty(),
        "the fixture spec must manage a server, or the refusal arm below is vacuous"
    );
    assert!(
        render_codex_provider_toml(Some(malformed), path, &managing, true).is_err(),
        "a spec that manages an MCP server must REFUSE a document whose mcp_servers is not a \
         table, rather than silently dropping the server"
    );
}

// SABOTAGE-MARKER: rc_codex_provider_plan_orders_trust_before_selection
/// D2b — plan ORDER, in both observer wirings. The trust entry must land
/// with the group it binds, the profile file after the base config it layers
/// over — and a WITHHELD observer renders removal, never a hook.
#[test]
fn rc_codex_provider_plan_orders_trust_before_selection() {
    let home = Path::new("/tmp/rc-codex-home");
    let bin = Path::new("/opt/throttle-rc/bin/throttle-rc");
    let plan = codex_provider_plan(
        home,
        bin,
        &spec(),
        Some("throttle-rc"),
        CodexObserverWiring::Managed,
        true,
    );

    assert_eq!(plan.harness, Harness::Codex);
    let paths: Vec<PathBuf> = plan.edits.iter().map(|e| e.path.clone()).collect();
    assert_eq!(
        paths,
        vec![
            home.join("hooks.json"),
            home.join("config.toml"),
            home.join("throttle-rc.config.toml"),
        ],
        "hooks.json before config.toml before the profile file — the ordering contract"
    );
    assert_eq!(plan.edits[0].format, EditFormat::Json);
    assert_eq!(plan.edits[1].format, EditFormat::Toml);
    assert_eq!(plan.edits[2].format, EditFormat::Toml);

    // Under MANAGED wiring the base config carries BOTH the managed hook
    // trust entry (unchanged production render) and the provider — so a
    // bare `codex` inside the home is bound to the product's edge and
    // cannot silently reach the vendor.
    let base = (plan.edits[1].render)(None)
        .expect("base render succeeds")
        .expect("document produced");
    assert!(
        base.contains("trusted_hash"),
        "the hook trust entry is present"
    );
    assert!(
        base.contains("[model_providers.throttle-rc-codex]"),
        "the base config also carries the provider, so a profile-less `codex` in this home has \
         no vendor fallback"
    );
    let profile = (plan.edits[2].render)(None)
        .expect("profile render succeeds")
        .expect("document produced");
    assert!(profile.contains("[model_providers.throttle-rc-codex]"));
    assert!(profile.contains("model_provider = \"throttle-rc-codex\""));

    // No profile requested: exactly two edits, and no profile file.
    let no_profile =
        codex_provider_plan(home, bin, &spec(), None, CodexObserverWiring::Managed, true);
    assert_eq!(no_profile.edits.len(), 2);

    // WITHHELD wiring (the RC's, until it grows a `sessions` surface): the
    // hooks.json edit renders REMOVAL — from an absent file it stages
    // nothing, and from a hooked file it strips the managed group — and the
    // base config carries the provider WITHOUT any trust entry.
    let withheld = codex_provider_plan(
        home,
        bin,
        &spec(),
        Some("throttle-rc"),
        CodexObserverWiring::Withheld,
        true,
    );
    let withheld_paths: Vec<PathBuf> = withheld.edits.iter().map(|e| e.path.clone()).collect();
    assert_eq!(
        withheld_paths,
        vec![
            home.join("hooks.json"),
            home.join("config.toml"),
            home.join("throttle-rc.config.toml"),
        ],
        "the plan still covers all three paths — hooks.json as a removal render"
    );
    assert_eq!(
        (withheld.edits[0].render)(None).expect("hooks render succeeds"),
        None,
        "no hook file is created just to be empty"
    );
    let managed_hooks = (plan.edits[0].render)(None)
        .expect("managed hooks render succeeds")
        .expect("managed wiring writes a hook file");
    let healed = (withheld.edits[0].render)(Some(&managed_hooks)).expect("healing render succeeds");
    assert_eq!(
        healed, None,
        "a home an earlier build hooked has the managed group stripped"
    );
    let withheld_base = (withheld.edits[1].render)(None)
        .expect("withheld base render succeeds")
        .expect("document produced");
    assert!(
        !withheld_base.contains("trusted_hash"),
        "no trust entry may arm a hook that cannot run: {withheld_base}"
    );
    assert!(
        !withheld_base.contains("sessions observe"),
        "no observe command may appear anywhere in the withheld base config"
    );
    assert!(
        withheld_base.contains("[model_providers.throttle-rc-codex]")
            && withheld_base.contains("model_provider = \"throttle-rc-codex\""),
        "the provider binding is unaffected by withholding the observer: {withheld_base}"
    );
    // And a stale trust entry from an earlier managed render is REMOVED.
    let stripped = (withheld.edits[1].render)(Some(&base))
        .expect("re-render succeeds")
        .expect("document produced");
    assert!(
        !stripped.contains("trusted_hash"),
        "a stale trust entry must be stripped, so the stale hook never fires: {stripped}"
    );
}

// SABOTAGE-MARKER: launch_ext_inserts_harness_args_at_root_position
/// D3 — the launch seams. `*_ext` inserts at ROOT position (measured to parse
/// at the pinned generation); the pre-existing spellings are `&[]` wrappers
/// so no existing call site changes.
#[test]
fn launch_ext_inserts_harness_args_at_root_position() {
    let spec = ClientSpec {
        harness: Harness::Codex,
        bin: PathBuf::from("/usr/bin/codex"),
        version: None,
    };
    let args = vec!["--profile".to_string(), "throttle-rc".to_string()];

    let start = render_start_ext(&spec, None, None, &args);
    assert_eq!(
        start.argv,
        vec!["/usr/bin/codex", "--profile", "throttle-rc"],
        "harness args follow argv[0] immediately"
    );
    assert!(start.preassigned_native_id.is_none());

    let resume = render_resume_ext(&spec, "0d6c5e2a-1111-4222-8333-444455556666", &args)
        .expect("codex resume is a measured CLI surface");
    assert_eq!(
        resume.argv,
        vec![
            "/usr/bin/codex",
            "--profile",
            "throttle-rc",
            "resume",
            "0d6c5e2a-1111-4222-8333-444455556666",
        ],
        "ROOT position: the flag precedes the subcommand, which the pinned CLI accepts"
    );

    // The wrappers are exactly the empty-args case.
    assert_eq!(
        render_start(&spec, None, None).argv,
        render_start_ext(&spec, None, None, &[]).argv
    );
    let claude = ClientSpec {
        harness: Harness::Claude,
        bin: PathBuf::from("/usr/bin/claude"),
        version: None,
    };
    assert_eq!(
        render_start(&claude, Some("alias"), Some("uuid")).argv,
        render_start_ext(&claude, Some("alias"), Some("uuid"), &[]).argv,
        "every harness's pre-existing argv is byte-identical through the wrapper"
    );
    assert_eq!(
        render_resume(&claude, "abc").expect("claude resumes").argv,
        render_resume_ext(&claude, "abc", &[])
            .expect("claude resumes")
            .argv
    );
}

// SABOTAGE-MARKER: identity_scoped_tokens_never_touch_the_other_products_state
/// DEF-612 — the identity-scoped token constructor. Two products on one host
/// derive from their OWN install-identity file and mint under their OWN
/// domain, so neither can authenticate against the other.
#[test]
fn identity_scoped_tokens_never_touch_the_other_products_state() {
    let dir = scratch_dir("rc-codex-tokens");
    let rc_paths = RuntimePaths::from_roots(&RC_IDENTITY, dir.join("cfg"), dir.join("rc-data"));
    let prod_paths = RuntimePaths::from_roots(
        &throttle_base::product::PRODUCTION_IDENTITY,
        dir.join("cfg"),
        dir.join("prod-data"),
    );

    let rc = ManagedLocalClientTokens::establish_for(&RC_IDENTITY, &rc_paths)
        .expect("the candidate establishes its own tokens");
    assert!(
        rc_paths.install_id_file().is_file(),
        "the candidate's install identity is created under the CANDIDATE's data root"
    );
    assert!(
        !prod_paths.install_id_file().exists(),
        "establishing the candidate's tokens must not create anything under the deployed \
         product's state root — that cross-write is the whole reason DEF-612 stayed open"
    );

    let prod = ManagedLocalClientTokens::establish_for(
        &throttle_base::product::PRODUCTION_IDENTITY,
        &prod_paths,
    )
    .expect("production establishes its own tokens");

    for pool in ["claude", "codex", "kimi", "deepseek", "muse-code", "zai"] {
        let a = rc.for_pool(pool).expect("pool token");
        let b = prod.for_pool(pool).expect("pool token");
        assert_ne!(
            a, b,
            "pool `{pool}`: the two products' tokens must be disjoint even on one host"
        );
    }

    // Same install id, different domain ⇒ still disjoint. This is the
    // property the token domain exists for; prove it directly rather than
    // relying on the two random uuids differing.
    let id = "11111111-2222-4333-8444-555555555555";
    let same_id_rc =
        throttle_base::local_client_token_from_install_id_for(&RC_IDENTITY, id, "codex");
    let same_id_prod = throttle_base::local_client_token_from_install_id_for(
        &throttle_base::product::PRODUCTION_IDENTITY,
        id,
        "codex",
    );
    assert_ne!(same_id_rc, same_id_prod);
    assert_eq!(
        rc.for_pool("codex"),
        Some(
            throttle_base::local_client_token_from_install_id_for(
                &RC_IDENTITY,
                rc.install_id(),
                "codex"
            )
            .as_str()
        ),
        "the aggregate constructor and the identity-explicit leaf must agree exactly"
    );

    // A second establish is stable, not a re-mint.
    let again = ManagedLocalClientTokens::establish_for(&RC_IDENTITY, &rc_paths)
        .expect("re-establish succeeds");
    assert_eq!(again.install_id(), rc.install_id());
    let _: &'static ProductIdentity = &RC_IDENTITY;
}
