//! Phase 0.5 — the ONE typed edge boot seam.
//!
//! The daemon composition root used to be `cli::serve_all_providers`: a
//! private function inside the CLI, reading its identity AMBIENTLY from
//! process-global path helpers. Two facts made that untenable for the 1.0
//! release candidate. First, a second product (`throttle-rc`) has to compose
//! the SAME binary logic under a DIFFERENT identity, and a private CLI
//! function cannot be called by anything else. Second, a composition that
//! reads ambient globals cannot be told which product it is — it would find
//! production's directories no matter who booted it.
//!
//! Phase 0.5 therefore moves the composition into `src/edge_runtime.rs`
//! behind `pub async fn serve(EdgeBoot)`, where `EdgeBoot` carries the
//! product identity and runtime paths as INPUTS. This file is the gate that
//! keeps that true. It is deliberately a SOURCE-TEXT contract, not a
//! behavioural one: the property being defended is "there is exactly one
//! composition root and no second one may appear", which no runtime assertion
//! can observe — a second composition root is invisible until someone boots
//! it.
//!
//! Every clause below was observed RED before the move (clauses 1-3 and 6-7
//! could not hold: `src/edge_runtime.rs` did not exist and
//! `async fn serve_all_providers(` was at `src/cli.rs:17482`).

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// The three daemon-composition constructors. Calling one of these IS
/// composing a daemon; the gate's whole purpose is that only the seam may.
///
/// `create_app_with_state*` is deliberately absent: it is the single-port
/// test/embedding surface, not a daemon composition, and proxy.rs's own unit
/// tests call it.
const DAEMON_CONSTRUCTORS: [&str; 3] = [
    "create_proxy_app_with_reserved_capacity_telemetry_and_tokens(",
    "create_proxy_app_with_telemetry_and_tokens(",
    "create_control_app_with_tokens_and_reserved_capacity(",
];

/// Frozen, ORDERED inventory of every app constructor `src/proxy.rs`
/// publishes. A new one cannot appear silently: an RC-only
/// `create_rc_proxy_app` would be exactly the parallel composition path this
/// lane exists to forbid, and it would otherwise be invisible to clause 3
/// (which only knows the four names above).
///
/// Admitted 2026-10-29 (Lanes 2.0 plan lane D4, BEY-6988):
/// `create_app_with_state_tokens_runtime_and_execution_authority` is another
/// member of the single-port `create_app_with_state*` test/embedding surface
/// (caller-owned `Runtime` and injected execution authority for the
/// QI-02/QI-03/QI-08 proofs), not a daemon composition path.
const FROZEN_PROXY_CONSTRUCTORS: [&str; 14] = [
    "create_proxy_app",
    "create_proxy_app_with_reserved_capacity",
    "create_proxy_app_with_telemetry_and_tokens",
    "create_proxy_app_with_reserved_capacity_telemetry_and_tokens",
    "create_control_app",
    "create_control_app_with_tokens",
    "create_control_app_with_reserved_capacity",
    "create_control_app_with_tokens_and_reserved_capacity",
    "create_control_app_with_context_ingest",
    "create_app_with_state_and_reserved_capacity",
    "create_app_with_state",
    "create_app_with_state_and_tokens",
    "create_app_with_state_tokens_runtime_and_execution_authority",
    "create_app_with_state_tokens_and_reserved_capacity",
];

/// Ambient identity reads. Each of these resolves the PRODUCTION product's
/// directories from process-global state. Inside the boot seam they are
/// exactly the bug: a seam that calls one of them ignores the identity it was
/// handed and writes into production's namespace regardless of who booted it.
///
/// Every entry is a NO-ARGUMENT spelling; the identity-explicit `_at`/`_for`
/// forms that take `&RuntimePaths` are the supported replacements and are not
/// banned.
const AMBIENT_IDENTITY_READS: [&str; 10] = [
    "crate::config::state_path()",
    "throttle_base::state_path()",
    "throttle_base::config_path()",
    "throttle_base::credentials_path()",
    "throttle_base::pid_path()",
    "throttle_base::log_path()",
    "throttle_base::write_pid_locked()",
    "throttle_base::production_paths()",
    "dirs::data_local_dir(",
    "dirs::config_dir(",
];

/// One scanned Rust source file: repo-relative path plus contents.
type SourceFile = (String, String);

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// Comment-stripped view: doc prose naming a banned spelling is not a
/// violation, only code is.
fn code_only(source: &str) -> String {
    source
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            !(trimmed.starts_with("//") || trimmed.starts_with('*'))
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn count(haystack: &str, needle: &str) -> usize {
    haystack.matches(needle).count()
}

/// Count occurrences that are CALLS, not string literals naming the symbol.
///
/// `src/cli.rs`'s own test module quotes these constructor names as parser
/// needles (`"pub fn create_control_app_with_tokens("`), and a source-text gate
/// that counted those would be permanently, unfixably red — which in practice
/// means someone deletes the clause rather than fixes it. An occurrence is a
/// call only when it is not inside a string literal, decided by counting the
/// unescaped double quotes before it on its own line. Every literal in this
/// tree that names a constructor is single-line, so a line-local count is
/// exact here and cannot silently swallow a real call site: a call written
/// inside a multi-line raw string would not compile as a call anyway.
fn call_sites(haystack: &str, needle: &str) -> usize {
    haystack
        .lines()
        .map(|line| {
            line.match_indices(needle)
                .filter(|(at, _)| {
                    let mut quotes = 0usize;
                    let mut escaped = false;
                    for character in line[..*at].chars() {
                        match character {
                            _ if escaped => escaped = false,
                            '\\' => escaped = true,
                            '"' => quotes += 1,
                            _ => {}
                        }
                    }
                    quotes.is_multiple_of(2)
                })
                .count()
        })
        .sum()
}

/// Every `.rs` file under `src/`, sorted — the same FULL-SCAN shape
/// A denylist over a full walk closes the "someone adds a second composition file later" hole
/// that an allowlist of known filenames cannot.
fn walk_src() -> Vec<SourceFile> {
    fn recurse(dir: &Path, root: &Path, out: &mut Vec<SourceFile>) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap_or_else(|error| panic!("read_dir {}: {error}", dir.display()))
            .map(|entry| entry.expect("dir entry").path())
            .collect();
        entries.sort();
        for path in entries {
            if path.is_dir() {
                recurse(&path, root, out);
            } else if path.extension().is_some_and(|ext| ext == "rs") {
                let rel = path
                    .strip_prefix(root)
                    .expect("path under repo root")
                    .to_string_lossy()
                    .replace('\\', "/");
                let body = std::fs::read_to_string(&path)
                    .unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
                out.push((rel, body));
            }
        }
    }
    let root = repo_root();
    let mut out = Vec::new();
    recurse(&root.join("src"), &root, &mut out);
    out
}

/// The contract. Returns `Ok(())` or the FIRST violated clause, named — a
/// failing clause has to say which property broke, or the sabotage arms
/// cannot tell "red for the right reason" from "red for any reason".
fn shared_entry_contract(
    cli_src: &str,
    edge_src: Option<&str>,
    proxy_src: &str,
    src_inventory: &[SourceFile],
) -> Result<(), String> {
    // ── Clause 1: the composition genuinely LIVES in the seam ────────────────
    // A shim that re-exports a body still living in cli.rs would satisfy a
    // naive "the module exists" check. The DEF-321 marker pair is load-bearing
    // composition (every fallible listener/app/bind/readiness step routes
    // through one result whose failure arm joins already-spawned owners), so
    // requiring it INSIDE `serve` proves the real thing moved.
    let Some(edge_src) = edge_src else {
        return Err("clause 1: src/edge_runtime.rs does not exist".to_owned());
    };
    let edge_code = code_only(edge_src);
    // `call_sites`, not `count`, for the reason that helper documents: the
    // module's own test helper quotes this signature as a parser needle
    // (`.find("pub async fn serve(boot: EdgeBoot)")` in `serve_body()`), and
    // counting string literals made clause 1 read TWO definitions where there
    // is one. That is how it was found: the clause — and, through it, all
    // three sabotage arms, which report whichever clause fails FIRST — was
    // already red at this wave's base commit `e48282d7` with the base source
    // AND the base test file, measured. Clause 2 below has always used
    // `call_sites` for exactly this hazard; clause 1 was the one that was
    // left behind.
    //
    // This does not weaken the clause. A second real `pub async fn serve(`
    // DEFINITION is still counted — only occurrences inside string literals
    // are excluded, and a definition written inside a string literal is not a
    // definition.
    if call_sites(&edge_code, "pub async fn serve(") != 1 {
        return Err(format!(
            "clause 1: src/edge_runtime.rs must define exactly one `pub async fn serve(`, found {}",
            call_sites(&edge_code, "pub async fn serve(")
        ));
    }
    // The DEF markers are COMMENTS, so this half reads the raw source. That is
    // deliberate, not a loophole: those markers are the anchors the DEF-318 /
    // DEF-321 / DEF-345 / DEF-350 detectors split on, so a marker surviving in
    // prose after its code left would break those detectors loudly rather than
    // let anything through here.
    let (_, serve_body) = edge_src
        .split_once("pub async fn serve(")
        .expect("checked above");
    if !serve_body.contains("DEF-321: FALLIBLE_LISTENER_SETUP_BEGIN")
        || !serve_body.contains("DEF-321: FALLIBLE_LISTENER_SETUP_END")
    {
        return Err(
            "clause 1: the DEF-321 fallible-listener-setup boundary is not inside \
             `edge_runtime::serve` — the composition did not move, only its name did"
                .to_owned(),
        );
    }

    // ── Clause 2: the CLI is a CALLER, not a composition root ────────────────
    let cli_code = code_only(cli_src);
    if cli_code.contains("async fn serve_all_providers(") {
        return Err(
            "clause 2: src/cli.rs still defines `async fn serve_all_providers(` — the old \
             composition root survived the move"
                .to_owned(),
        );
    }
    for constructor in DAEMON_CONSTRUCTORS {
        if call_sites(&cli_code, constructor) > 0 {
            return Err(format!(
                "clause 2: src/cli.rs calls the daemon constructor `{constructor}` — only the \
                 boot seam may compose a daemon"
            ));
        }
    }
    let start_paths = count(&cli_code, "edge_runtime::serve(");
    if start_paths != 2 {
        return Err(format!(
            "clause 2: expected exactly 2 `edge_runtime::serve(` start paths in src/cli.rs \
             (foreground-with-config and foreground-unsupervised), found {start_paths}"
        ));
    }

    // ── Clause 3: no SECOND composition anywhere under src/ ──────────────────
    // Full walk, not a filename allowlist: an `src/rc_boot.rs` added by a
    // later lane is precisely the failure this clause exists for.
    for (path, body) in src_inventory {
        if path == "src/edge_runtime.rs" || path == "src/proxy.rs" {
            continue;
        }
        let body = code_only(body);
        for constructor in DAEMON_CONSTRUCTORS {
            if call_sites(&body, constructor) > 0 {
                return Err(format!(
                    "clause 3: {path} calls the daemon constructor `{constructor}` — a second \
                     composition root outside src/edge_runtime.rs"
                ));
            }
        }
    }

    // ── Clause 4: the constructor inventory is frozen ────────────────────────
    let published: Vec<&str> = proxy_src
        .lines()
        .filter_map(|line| line.strip_prefix("pub fn create_"))
        .filter_map(|rest| rest.split_once('('))
        .map(|(name, _)| name)
        .collect();
    let expected: Vec<String> = FROZEN_PROXY_CONSTRUCTORS
        .iter()
        .map(|name| name.trim_start_matches("create_").to_owned())
        .collect();
    let published_owned: Vec<String> = published.iter().map(|name| (*name).to_owned()).collect();
    if published_owned != expected {
        let added: BTreeSet<_> = published_owned
            .iter()
            .filter(|name| !expected.contains(name))
            .collect();
        let removed: BTreeSet<_> = expected
            .iter()
            .filter(|name| !published_owned.contains(name))
            .collect();
        return Err(format!(
            "clause 4: src/proxy.rs app-constructor inventory moved (added {added:?}, removed \
             {removed:?}) — a new constructor is a new composition path and must be admitted \
             here deliberately"
        ));
    }

    // ── Clause 5: the seam is PUBLIC — a second caller needs no new plumbing ─
    if !edge_code.contains("pub struct EdgeBoot") {
        return Err("clause 5: `pub struct EdgeBoot` is not published".to_owned());
    }

    // ── Clause 6: the seam reads NO ambient identity ─────────────────────────
    // This is the property that makes one binary composable under two
    // identities. A single surviving `crate::config::state_path()` would make
    // an RC boot write into production's state directory.
    for banned in AMBIENT_IDENTITY_READS {
        if edge_code.contains(banned) {
            return Err(format!(
                "clause 6: src/edge_runtime.rs reads ambient production identity via `{banned}` \
                 — the boot seam must derive every path from the `EdgeBoot` it was handed"
            ));
        }
    }

    // ── Clause 7: and it POSITIVELY derives from the boot ────────────────────
    // Clause 6 alone is satisfiable by deleting the path reads entirely, which
    // would be a different bug. These pin the replacements that must be there.
    if !edge_code.contains("let EdgeBoot {") {
        return Err(
            "clause 7: `serve` must destructure the `EdgeBoot` it was handed — every path it \
             writes has to be traceable to a caller-supplied input"
                .to_owned(),
        );
    }
    // Reconciler retirement removed the other two consumers that existed when
    // this seam landed. The state-engine host is now the one surviving
    // state-file consumer, so pin that exact inventory: zero would lose the
    // boot derivation and two would require this contract to admit a new owner.
    if count(&edge_code, "paths.state_file()") != 1 {
        return Err(format!(
            "clause 7: expected the one surviving state-engine path read to derive from the boot's \
             `paths.state_file()`, found {}",
            count(&edge_code, "paths.state_file()")
        ));
    }
    if !edge_code.contains("write_pid_locked_at(") {
        return Err(
            "clause 7: the pidfile write must use the identity-explicit \
             `write_pid_locked_at(&paths)` form"
                .to_owned(),
        );
    }
    Ok(())
}

fn read_edge() -> Option<String> {
    std::fs::read_to_string(repo_root().join("src/edge_runtime.rs")).ok()
}

/// Inventory is a single boot-owned reader, not another constructor, polling
/// transport, credential copy, or detached task. Pin the data flow and ordering
/// that a helper-only test cannot observe without booting a real daemon.
fn catalog_runtime_contract(edge_src: &str, proxy_src: &str) -> Result<(), String> {
    fn compact(source: &str) -> String {
        code_only(source).split_whitespace().collect()
    }
    let serve = edge_src
        .split_once("pub async fn serve(")
        .and_then(|(_, rest)| rest.split_once("// EDGE_RUNTIME_COMPOSITION_END"))
        .map(|(body, _)| body)
        .ok_or("catalog: missing serve body")?;
    let body = compact(serve);
    let proxy = compact(proxy_src);
    if !proxy.contains("pub(crate)model_catalog:CatalogService,")
        || !proxy.contains("model_catalog:CatalogService::default(),")
    {
        return Err("catalog: Runtime must own its resident service".into());
    }
    if !body
        .contains("letmodel_catalog_cache_path=paths.data_dir().join(\"model-catalog-v1.json\");")
    {
        return Err("catalog: cache must derive from the injected data root".into());
    }
    let restore = compact(
        r#"
        if runtime.model_catalog.restore(&config, &model_catalog_cache_path).await.is_err() {
            tracing::warn!("model catalog cache unavailable; continuing with safe static fallback");
        }
    "#,
    );
    let restore_at = body
        .find(&restore)
        .ok_or("catalog: restore must warn without raw errors and continue fallback")?;
    let providers_at = body
        .find("for(provider_str,provider,port,proxy_accounts,overflow)inlisteners{")
        .ok_or("catalog: missing provider loop")?;
    if restore_at >= providers_at || body.matches(".restore(&config,").count() != 1 {
        return Err("catalog: restore must occur once before listener construction".into());
    }
    let collect = compact(
        r#"
        model_catalog_sources.extend(model_catalog_sources_for_listener(
            &provider_str, &cfg_arc, &live_creds,
        ));
        staged_provider_backgrounds.push((cfg_arc, pool_state, live_creds));
    "#,
    );
    if !body.contains(&collect) || body.matches("model_catalog_sources_for_listener(").count() != 1
    {
        return Err("catalog: collect actual provider handles beside their staged owners".into());
    }
    let launch = compact(
        r#"
        let catalog = runtime.model_catalog.clone();
        let catalog_config = std::sync::Arc::new(config.clone());
        let catalog_cancel = shutdown.clone();
        background_hosts.push(tokio::spawn(async move {
            catalog.run(catalog_config, model_catalog_sources, model_catalog_cache_path, catalog_cancel,).await;
        }));
    "#,
    );
    let launch_at = body
        .find(&launch)
        .ok_or("catalog: run must retain its handle and boot cancellation")?;
    let activation_at = body
        .find("serve_activation_tx.send(true)")
        .ok_or("catalog: missing activation barrier")?;
    let setup_end = body
        .find("ifletErr(error)=listener_setup{")
        .ok_or("catalog: missing setup failure boundary")?;
    if launch_at <= activation_at
        || launch_at >= setup_end
        || body.matches("catalog.run(").count() != 1
    {
        return Err("catalog: exactly one run may start, only after activation".into());
    }
    for (begin, end) in [
        (
            "STARTUP_FAILURE_OWNER_CLEANUP_BEGIN",
            "STARTUP_FAILURE_OWNER_CLEANUP_END",
        ),
        (
            "NORMAL_BACKGROUND_CLEANUP_BEGIN",
            "NORMAL_BACKGROUND_CLEANUP_END",
        ),
    ] {
        let cleanup = serve
            .split_once(begin)
            .and_then(|(_, tail)| tail.split_once(end))
            .map(|(cleanup, _)| compact(cleanup))
            .ok_or("catalog: missing cleanup owner")?;
        let cancel = cleanup
            .find("shutdown.cancel();")
            .ok_or("catalog: cleanup must cancel")?;
        let join = cleanup.find("crate::cli::join_background_actors_without_detaching(background_hosts,std::time::Duration::from_secs(3),).await;")
            .ok_or("catalog: both cleanup arms must await the retained background set")?;
        if cancel >= join {
            return Err("catalog: cleanup must cancel before joining discovery".into());
        }
    }
    let handler = proxy_src
        .split_once("async fn model_catalog_handler(")
        .and_then(|(_, rest)| rest.split_once("\n}"))
        .map(|(handler, _)| compact(handler))
        .ok_or("catalog: missing handler")?;
    // DEF-2078: the poll serves the resident projection cached per inventory
    // revision and config identity, never a per-poll re-projection.
    if !handler.contains("matchs.runtime.model_catalog.cached_snapshot(&s.config){")
        || handler.contains("crate::model_catalog::snapshot(")
        || handler.contains("model_catalog.snapshot(")
        || handler.contains(".await")
    {
        return Err(
            "catalog: control getter must read the shared resident's cached projection \
             synchronously"
                .into(),
        );
    }
    Ok(())
}

#[test]
fn model_catalog_has_one_identity_scoped_post_activation_owner_and_resident_control_reader() {
    catalog_runtime_contract(
        include_str!("../src/edge_runtime.rs"),
        include_str!("../src/proxy.rs"),
    )
    .unwrap();
}

#[test]
fn catalog_owner_detector_refuses_wrong_handles_early_spawn_detach_and_lost_cleanup() {
    let edge = include_str!("../src/edge_runtime.rs");
    let proxy = include_str!("../src/proxy.rs");
    catalog_runtime_contract(edge, proxy).expect("positive source must pass before sabotage");
    let refuse = |label: &str, changed_edge: &str, changed_proxy: &str| {
        assert!(
            changed_edge != edge || changed_proxy != proxy,
            "{label}: sabotage did not change source"
        );
        let expected = match label {
            "wrong live map" => "collect actual provider handles",
            "ambient cache" => "cache must derive",
            "lost restore" => "restore must warn",
            "wrong cancellation" | "detached worker" => "run must retain",
            "config-only getter" | "uncached getter" => "control getter",
            "before activation" | "two owners" => "exactly one run",
            "STARTUP_FAILURE_OWNER_CLEANUP_BEGIN" | "NORMAL_BACKGROUND_CLEANUP_BEGIN" => {
                "both cleanup arms"
            }
            _ => panic!("unknown sabotage {label}"),
        };
        let violation = catalog_runtime_contract(changed_edge, changed_proxy)
            .expect_err("detector must reject sabotage");
        assert!(
            violation.contains(expected),
            "{label}: wrong detector fired: {violation}"
        );
    };
    refuse(
        "wrong live map",
        &edge.replacen("&live_creds,", "&control_live_creds,", 1),
        proxy,
    );
    refuse(
        "ambient cache",
        &edge.replacen(
            "paths.data_dir().join(\"model-catalog-v1.json\")",
            "ambient_paths().join(\"model-catalog-v1.json\")",
            1,
        ),
        proxy,
    );
    refuse(
        "lost restore",
        &edge.replacen(
            ".restore(&config, &model_catalog_cache_path)",
            ".restore(&config, &wrong_cache_path)",
            1,
        ),
        proxy,
    );
    refuse(
        "wrong cancellation",
        &edge.replacen(
            "let catalog_cancel = shutdown.clone();",
            "let catalog_cancel = CancellationToken::new();",
            1,
        ),
        proxy,
    );
    refuse(
        "config-only getter",
        edge,
        &proxy.replacen(
            "s.runtime.model_catalog.cached_snapshot(&s.config)",
            "crate::model_catalog::snapshot(&s.config)",
            1,
        ),
    );
    refuse(
        "uncached getter",
        edge,
        &proxy.replacen(
            "s.runtime.model_catalog.cached_snapshot(&s.config)",
            "s.runtime.model_catalog.snapshot(&s.config)",
            1,
        ),
    );

    let start = edge
        .find("let catalog = runtime.model_catalog.clone();")
        .unwrap();
    let end = start + edge[start..].find("let managed_claude =").unwrap();
    let launch = &edge[start..end];
    let without_launch = edge.replacen(launch, "", 1);
    let early = without_launch.replacen(
        "let listener_setup = async {",
        &format!("{launch}\nlet listener_setup = async {{"),
        1,
    );
    refuse("before activation", &early, proxy);
    refuse(
        "two owners",
        &edge.replacen(launch, &format!("{launch}{launch}"), 1),
        proxy,
    );
    let detached = launch
        .replacen("background_hosts.push(tokio::spawn(", "tokio::spawn(", 1)
        .replacen("}));", "});", 1);
    refuse(
        "detached worker",
        &edge.replacen(launch, &detached, 1),
        proxy,
    );
    for marker in [
        "STARTUP_FAILURE_OWNER_CLEANUP_BEGIN",
        "NORMAL_BACKGROUND_CLEANUP_BEGIN",
    ] {
        let (_, cleanup) = edge.split_once(marker).unwrap();
        let changed = cleanup.replacen("background_hosts,", "Vec::new(),", 1);
        refuse(marker, &edge.replacen(cleanup, &changed, 1), proxy);
    }
}

#[test]
fn one_shared_typed_boot_seam_composes_every_daemon() {
    let cli = include_str!("../src/cli.rs");
    let proxy = include_str!("../src/proxy.rs");
    let edge = read_edge();
    let inventory = walk_src();
    if let Err(violation) = shared_entry_contract(cli, edge.as_deref(), proxy, &inventory) {
        panic!("edge boot seam contract violated — {violation}");
    }
}

/// Sabotage arm A — a start path that bypasses the seam.
///
/// The regression this guards is the cheapest possible one: someone adds a
/// third start path, or "temporarily" calls a constructor from the CLI again.
/// Both are invisible without this arm.
#[test]
fn sabotage_a_direct_bypass_of_the_seam_is_refused() {
    let cli = include_str!("../src/cli.rs");
    let proxy = include_str!("../src/proxy.rs");
    let edge = read_edge().expect("src/edge_runtime.rs exists");
    let inventory = walk_src();

    // (i) one start path stops going through the seam.
    let patched = cli.replacen("edge_runtime::serve(", "local_bypass_serve(", 1);
    assert_ne!(patched, cli, "sabotage A(i) did not patch anything");
    let verdict = shared_entry_contract(&patched, Some(&edge), proxy, &inventory);
    assert!(
        verdict
            .as_ref()
            .is_err_and(|violation| violation.starts_with("clause 2")),
        "a start path bypassing edge_runtime::serve must be refused by clause 2, got {verdict:?}"
    );

    // (ii) the CLI composes a daemon itself again.
    let patched = cli.replacen(
        "fn write_pid() {",
        "fn write_pid() {\n    let _ = \
         crate::proxy::create_control_app_with_tokens_and_reserved_capacity(0);",
        1,
    );
    assert_ne!(patched, cli, "sabotage A(ii) did not patch anything");
    let verdict = shared_entry_contract(&patched, Some(&edge), proxy, &inventory);
    assert!(
        verdict
            .as_ref()
            .is_err_and(|violation| violation.starts_with("clause 2")),
        "a daemon constructor called from src/cli.rs must be refused by clause 2, got {verdict:?}"
    );
}

/// Sabotage arm B — an RC-only parallel composition.
///
/// This is the specific Phase 0.6 hazard: rather than calling the shared seam
/// under `RC_IDENTITY`, an RC lane adds its own constructor and its own boot
/// file. Both halves must be refused.
#[test]
fn sabotage_b_rc_only_composition_path_is_refused() {
    let cli = include_str!("../src/cli.rs");
    let proxy = include_str!("../src/proxy.rs");
    let edge = read_edge().expect("src/edge_runtime.rs exists");
    let inventory = walk_src();

    // (i) a new RC-only proxy constructor.
    let patched_proxy = proxy.replacen(
        "pub fn create_control_app(",
        "pub fn create_rc_proxy_app(cfg: u8) -> u8 {\n    cfg\n}\n\npub fn create_control_app(",
        1,
    );
    assert_ne!(patched_proxy, proxy, "sabotage B(i) did not patch anything");
    let verdict = shared_entry_contract(cli, Some(&edge), &patched_proxy, &inventory);
    assert!(
        verdict
            .as_ref()
            .is_err_and(|violation| violation.starts_with("clause 4")),
        "a new proxy app constructor must be refused by clause 4, got {verdict:?}"
    );

    // (ii) a second composition file that calls a daemon constructor.
    let mut patched_inventory = inventory.clone();
    patched_inventory.push((
        "src/rc_boot.rs".to_owned(),
        "pub async fn rc_serve() {\n    let _ = \
         crate::proxy::create_control_app_with_tokens_and_reserved_capacity(0);\n}\n"
            .to_owned(),
    ));
    let verdict = shared_entry_contract(cli, Some(&edge), proxy, &patched_inventory);
    assert!(
        verdict
            .as_ref()
            .is_err_and(|violation| violation.starts_with("clause 3")),
        "a second composition file must be refused by clause 3, got {verdict:?}"
    );
}

/// Sabotage arm C — the seam quietly goes back to ambient identity.
///
/// Clause 6 is the one that makes the seam usable by a SECOND product, and it
/// is the easiest to lose: pasting `crate::config::state_path()` back in
/// compiles, passes every behavioural test (production paths are what it
/// returns), and silently makes an RC boot write into production's directory.
#[test]
fn sabotage_c_ambient_identity_read_in_the_seam_is_refused() {
    let cli = include_str!("../src/cli.rs");
    let proxy = include_str!("../src/proxy.rs");
    let edge = read_edge().expect("src/edge_runtime.rs exists");
    let inventory = walk_src();

    let patched = edge.replacen(
        "match paths.state_file().parent() {",
        "match crate::config::state_path().parent() {",
        1,
    );
    assert_ne!(patched, edge, "sabotage C did not patch anything");
    let verdict = shared_entry_contract(cli, Some(&patched), proxy, &inventory);
    assert!(
        verdict
            .as_ref()
            .is_err_and(|violation| violation.starts_with("clause 6")),
        "an ambient identity read inside the seam must be refused by clause 6, got {verdict:?}"
    );

    // And the positive half: deleting the derivation instead of replacing it
    // must not read as compliance.
    let patched = edge.replacen(
        "match paths.state_file().parent() {",
        "match std::path::Path::new(\"\").parent() {",
        1,
    );
    assert_ne!(patched, edge, "sabotage C(ii) did not patch anything");
    let verdict = shared_entry_contract(cli, Some(&patched), proxy, &inventory);
    assert!(
        verdict
            .as_ref()
            .is_err_and(|violation| violation.starts_with("clause 7")),
        "removing a boot-derived path must be refused by clause 7, got {verdict:?}"
    );
}

/// The RC composition boots DISJOINTLY.
///
/// No RC binary exists until Phase 0.6, so this is proven where it is
/// decidable today: the seam's inputs. `EdgeBoot` carries `identity` and
/// `paths`; `serve` derives every path from them (clauses 6 and 7). Therefore
/// the disjointness of a production boot and an RC boot reduces to the
/// disjointness of the two identities' derived surfaces — which is what this
/// asserts, using Phase 0.4's produced types exactly as published.
#[test]
fn an_rc_boot_and_a_production_boot_share_no_surface() {
    use throttle::throttle_base::product::{RuntimePaths, PRODUCTION_IDENTITY, RC_IDENTITY};

    let production = RuntimePaths::for_identity(&PRODUCTION_IDENTITY);
    let rc = RuntimePaths::for_identity(&RC_IDENTITY);

    // Every path the seam writes through, pairwise distinct and neither
    // nested under the other's roots.
    let production_paths = [
        production.config_dir(),
        production.data_dir(),
        production.state_file(),
        production.pid_file(),
        production.log_file(),
        production.install_id_file(),
    ];
    let rc_paths = [
        rc.config_dir(),
        rc.data_dir(),
        rc.state_file(),
        rc.pid_file(),
        rc.log_file(),
        rc.install_id_file(),
    ];
    for left in &production_paths {
        for right in &rc_paths {
            assert_ne!(left, right, "a production path equals an RC path");
        }
        assert!(
            !left.starts_with(rc.data_dir()) && !left.starts_with(rc.config_dir()),
            "production path {} sits under an RC root",
            left.display()
        );
    }
    for right in &rc_paths {
        assert!(
            !right.starts_with(production.data_dir())
                && !right.starts_with(production.config_dir()),
            "RC path {} sits under a production root",
            right.display()
        );
    }

    // Listener ports: a shared port is a boot failure for whichever product
    // starts second, which is the co-tenancy failure this seam exists to
    // avoid.
    let production_ports: BTreeSet<u16> = PRODUCTION_IDENTITY
        .default_ports
        .all()
        .into_iter()
        .collect();
    let rc_ports: BTreeSet<u16> = RC_IDENTITY.default_ports.all().into_iter().collect();
    assert!(
        production_ports.is_disjoint(&rc_ports),
        "production and RC default ports overlap: {production_ports:?} vs {rc_ports:?}"
    );

    // And the credential domain, so an RC boot deriving from the SAME install
    // identity cannot mint a token production would accept.
    assert_ne!(
        PRODUCTION_IDENTITY.client_token_input("claude", "fixed-install-id"),
        RC_IDENTITY.client_token_input("claude", "fixed-install-id"),
    );
}

// ---------------------------------------------------------------------------
// W2 — the integration policy and the gateway listener fence
// ---------------------------------------------------------------------------

/// SABOTAGE-MARKER: establish_production_composes_no_integration_source
///
/// A SOURCE-TEXT pin, for the same reason the clauses above are: the property
/// is "the shipped binary composes no per-user integration source", and no
/// runtime assertion in this process can observe what the production
/// constructor will do on an operator's host. If `establish_production` ever
/// grew a `Platform(..)`, the deployed daemon would start minting per-user
/// Google leases and advertising a `google__*` family to every attached agent
/// — with no operator ever having asked for it.
///
/// It also pins the two `serve` substitutions this wave made, because both are
/// invisible in behaviour on a production boot (they are byte-identical there,
/// which is exactly what makes a text pin the right instrument):
/// `from_runtime_paths(` (DEF-729) and `gateway_listen_admitted(`.
#[test]
fn establish_production_composes_no_integration_source() {
    let source = std::fs::read_to_string("src/edge_runtime.rs").expect("read edge_runtime.rs");

    let (_, constructor) = source
        .split_once("pub fn establish_production(")
        .expect("establish_production must exist");
    let constructor = constructor
        .split_once("\n}\n")
        .map_or(constructor, |(body, _)| body);
    assert!(
        constructor.contains("integrations: IntegrationCredentialPolicy::None"),
        "establish_production must compose NO integration lease source; the \
         deployed daemon's google__* family is absent by construction"
    );
    assert!(
        !constructor.contains("IntegrationCredentialPolicy::Platform"),
        "the production constructor must never name the Platform variant"
    );

    let (_, serve_body) = source
        .split_once("pub async fn serve(")
        .expect("serve must exist");
    assert!(
        serve_body.contains("from_runtime_paths("),
        "DEF-729: serve must derive registry paths from THIS boot's identity, \
         not from the ambient production data dir"
    );
    assert!(
        !serve_body.contains("RegistryPaths::from_config_path("),
        "and must not fall back to the ambient constructor"
    );
    assert!(
        serve_body.contains("gateway_listen_admitted("),
        "serve must apply the non-production gateway listener fence"
    );
}

/// SABOTAGE-MARKER: the_lease_refresher_is_spawned_only_beside_a_tool_gateway
///
/// The refresher's ONLY consumers — the `google__*` builtin family and the
/// `oauth:` credential provider — live inside `GatewayRuntime`, and they are
/// reachable only through its BOUND listener. Spawned without one, it mints a
/// LIVE Google access token every refresh margin, writes an
/// `integration.lease.issued` event and stamps `last_leased_at` for the whole
/// life of the process, with nothing in the process able to read the material.
///
/// Two shapes have now had that defect. The lane shipped the spawn reading
/// `integration_source` alone, after the fence had possibly set the runtime to
/// `None`. Review cycle 1 conditioned it on `tool_gateway_runtime` — which is
/// necessary and NOT sufficient, because the gateway's `TcpListener::bind` can
/// still fail (a squatted `127.0.0.1:28083`, MEASURED on this host) and that
/// failure is a warn-and-continue, not an exit. So the spawn must sit inside
/// the bind's `Ok` arm, which this test is what requires.
///
/// It is a SOURCE-TEXT clause for the same reason the rest of this file is:
/// the property is "the spawn is downstream of a bound listener", and the only
/// behavioural instrument that could observe it is a full `serve` boot with a
/// real platform behind it and a squatted gateway port — which is precisely
/// what W2 does not have.
///
/// Arm: hoist the spawn back above the inner setup boundary (or into the bind
/// `Err` arm) ⇒ the spawn is no longer preceded by a `TcpListener::bind` whose
/// `Ok(listener)` arm is still open ⇒ red.
#[test]
fn the_lease_refresher_is_spawned_only_beside_a_tool_gateway() {
    let source = std::fs::read_to_string("src/edge_runtime.rs").expect("read edge_runtime.rs");
    let (_, serve_body) = source
        .split_once("pub async fn serve(")
        .expect("serve must exist");
    let (before_spawn, _) = serve_body
        .split_once("LeaseRefresher::spawn(")
        .expect("serve must spawn the refresher somewhere");

    // 1. The gateway runtime is still the gate on the whole block: the bind
    //    the spawn hangs off is inside `if let Some(tool_runtime) =
    //    tool_gateway_runtime…`, so a boot with no surviving runtime reaches
    //    neither the bind nor the spawn.
    let guard = before_spawn
        .rfind("tool_gateway_runtime")
        .expect("the spawn must be downstream of a tool_gateway_runtime guard");
    let bind = before_spawn
        .rfind("TcpListener::bind(tool_runtime.listen())")
        .expect(
            "the refresher must be spawned downstream of the tool gateway's own \
             TcpListener::bind — without a bound listener nothing in this process \
             can read a lease",
        );
    assert!(
        guard < bind,
        "the gateway bind the refresher hangs off must itself be guarded by \
         `tool_gateway_runtime`"
    );

    // 2. …and the spawn is in that bind's SUCCESS arm. Between the bind and
    //    the spawn the `Ok(listener)` arm must have opened and the
    //    `Err(error)` arm must not have: a failed bind leaves no listener, no
    //    `google__*` caller and therefore must leave no refresher.
    let after_bind = &before_spawn[bind..];
    assert!(
        after_bind.contains("Ok(listener) =>"),
        "the refresher spawn must sit inside the bind's `Ok(listener)` arm. \
         The text between the bind and the spawn reads: {after_bind}"
    );
    assert!(
        !after_bind.contains("Err(error) =>"),
        "the refresher spawn must not sit in (or after) the bind's `Err` arm — \
         a failed bind must mint nothing. The text between the bind and the \
         spawn reads: {after_bind}"
    );
}

/// SABOTAGE-MARKER: rc_gateway_listener_never_collides_with_production
///
/// A non-production boot may not bind a production default port. Without this,
/// an RC `tools init` that generated `127.0.0.1:18083` — which reusing the
/// production writer would do — would have the RC agent bind the DEPLOYED
/// daemon's tool-gateway port, and whichever started second would fail or,
/// worse, the RC would answer tool calls addressed to production.
#[test]
fn rc_gateway_listener_never_collides_with_production() {
    use throttle::throttle_base::product::{PRODUCTION_IDENTITY, RC_IDENTITY};

    for port in PRODUCTION_IDENTITY.default_ports.all() {
        let listen = format!("127.0.0.1:{port}");
        let refusal = throttle::edge_runtime::gateway_listen_admitted(&RC_IDENTITY, &listen)
            .expect_err("an RC boot must not claim a production default port");
        assert_eq!(refusal.port, port);
        assert_eq!(refusal.identity, "throttle-rc");
    }

    // Its own ports are fine, which is what keeps the fence from being a
    // blanket "no RC gateway" rule.
    for port in RC_IDENTITY.default_ports.all() {
        throttle::edge_runtime::gateway_listen_admitted(&RC_IDENTITY, &format!("127.0.0.1:{port}"))
            .expect("an RC boot may bind its own identity ports");
    }
}

/// SABOTAGE-MARKER: classic_gateway_on_production_default_listen_is_not_refused
///
/// The pin that keeps the shared `serve` seam from disabling the DEPLOYED
/// daemon's own tool gateway. `serve` is the one boot path for both binaries
/// and the classic daemon's only registry writer emits `DEFAULT_LISTEN`, so an
/// unconditional port rule would switch off the tool gateway on every
/// installed host — a silent production regression with no error anywhere.
///
/// Arm: drop the `boot.identity` compare from `gateway_listen_admitted` so the
/// refusal fires for every identity ⇒ red.
#[test]
fn classic_gateway_on_production_default_listen_is_not_refused() {
    use throttle::throttle_base::product::PRODUCTION_IDENTITY;

    throttle::edge_runtime::gateway_listen_admitted(
        &PRODUCTION_IDENTITY,
        throttle::tool_gateway::registry::DEFAULT_LISTEN,
    )
    .expect(
        "the deployed daemon must keep its gateway on its own default listen; \
         this is the production-regression pin, not a formality",
    );

    // And on every one of its own ports, not just the gateway one.
    for port in PRODUCTION_IDENTITY.default_ports.all() {
        throttle::edge_runtime::gateway_listen_admitted(
            &PRODUCTION_IDENTITY,
            &format!("127.0.0.1:{port}"),
        )
        .expect("production may bind its own ports");
    }
}

/// The policy's `Debug` is hand-written, so a boot log that formats an
/// `EdgeBoot` renders `Platform(..)` and never the source's innards — the
/// same rule `UsageSinkPolicy` follows.
#[test]
fn integration_policy_debug_is_opaque() {
    assert_eq!(
        format!(
            "{:?}",
            throttle::edge_runtime::IntegrationCredentialPolicy::None
        ),
        "None"
    );
}
