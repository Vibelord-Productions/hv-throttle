//! Phase 0.4 D1 — the RC product-identity contract package.
//!
//! `crates/throttle-base/src/product.rs` is the ONE place this tree spells
//! what a "product" is: directory name, process name, environment prefix,
//! pidfile, install sidecar, npm package, client-token domain, database, and
//! the default port tuple. Phase 0.5 (edge boot seam) and Phase 0.6
//! (`apps/throttle-rc`, npm, ports, PostgreSQL) generate against these
//! constants, so this file pins them as a CONTRACT — a silent edit to any RC
//! constant is a cross-phase interface break, not a refactor.
//!
//! Three obligations, all load-bearing:
//!
//! 1. **The RC constants are exactly what the commission fixed**
//!    (`docs/v1/plans/03-release-candidate-slice.md` §0.4,
//!    `docs/v1/design/runtime-and-cli.md` §1/§1.1/§7).
//! 2. **Production bytes did not move.** Phase 0.4 parameterized every path,
//!    token and pid helper by identity and left the historic no-arg spellings
//!    as `PRODUCTION_IDENTITY` wrappers. Every wrapper is pinned against its
//!    identity-explicit twin, and the token derivation is pinned against
//!    GOLDEN LITERAL digests computed from a fixed install-id fixture — so a
//!    future refactor cannot silently re-key every deployed install.
//! 3. **Production ∩ RC = ∅** across the whole surface, and no RC path lives
//!    under a production root.
//!
//! Scope note: the RC *process* co-tenancy proof (production discovery blind
//! to the RC comm, `stop --all` survival, reserved port tuple) already lives
//! in `tests/rc_namespace_reservation.rs` (DEF-598) and is deliberately not
//! duplicated here. This file owns the derivation contract; that file owns
//! the live-process behaviour.

use throttle::throttle_base::product::{
    ProductIdentity, RuntimePaths, PRODUCTION_IDENTITY, RC_IDENTITY,
};
use throttle::throttle_base::{self};

/// Fixed install-id fixture. `get_or_create_install_id` mints a 36-byte UUID;
/// this is a valid one, held constant so the golden token digests below are
/// reproducible by hand:
///
/// ```text
/// printf 'throttle-client:claude:%s' 00000000-0000-4000-8000-000000000000 | sha256sum
/// ```
const FIXED_INSTALL_ID: &str = "00000000-0000-4000-8000-000000000000";

/// GOLDEN production token bytes. These are what every deployed install
/// already derives. If an edit moves them, that edit invalidates every
/// managed client credential on every host — this assertion is the stop.
const GOLDEN_PRODUCTION_CLAUDE_TOKEN: &str =
    "throttle_4bfdeb3d78a1fb31fd2cd6b7d027ded40cb431d9d93c972ecd7bd69b387dc011";
const GOLDEN_PRODUCTION_CODEX_TOKEN: &str =
    "throttle_e08dfc60f33e3a8aa25e1cfc2b74927938c85b25aad250cc93abaf1ed88eda7d";
/// GOLDEN RC token bytes — a DIFFERENT digest for the same install id and the
/// same pool, because the domain string differs.
const GOLDEN_RC_CLAUDE_TOKEN: &str =
    "throttle_6ee2f0a1f8c8a7fc6055375a60e4e52695535d85fa3b76080ff439cade555d7c";

// ---------------------------------------------------------------------------
// D1(a) — the RC constants, exactly as the commission fixed them
// ---------------------------------------------------------------------------

/// SABOTAGE-MARKER: rc_constants_are_the_commission_fixed_values
///
/// Every value here is quoted from the commission. Phase 0.5/0.6 generate
/// against them; changing one without changing the plan is the interface
/// break this test exists to catch.
#[test]
fn rc_constants_are_the_commission_fixed_values() {
    let rc = &RC_IDENTITY;
    assert_eq!(rc.app_name, "throttle-rc", "RC directory/package name");
    assert_eq!(rc.process_name, "throttle-rc", "RC process basename");
    assert_eq!(rc.env_prefix, "THROTTLE_RC_", "RC environment prefix");
    assert_eq!(rc.pidfile_name, "throttle-rc.pid", "RC pidfile");
    assert_eq!(
        rc.install_sidecar_name, "throttle-rc-install.json",
        "RC npm install sidecar"
    );
    assert_eq!(rc.npm_package, "@vibelord/throttle-rc", "RC npm package");
    assert_eq!(
        rc.client_token_domain, "throttle-rc-client",
        "RC client-token domain"
    );
    assert_eq!(
        rc.postgres_database,
        Some("throttle_rc"),
        "RC PostgreSQL database (carried for Phase 0.6)"
    );
    assert_eq!(rc.default_ports.claude, 10082, "RC claude data port");
    assert_eq!(rc.default_ports.codex, 10083, "RC codex data port");
    assert_eq!(rc.default_ports.kimi, 10095, "RC kimi data port");
    assert_eq!(rc.default_ports.deepseek, 10090, "RC deepseek data port");
    assert_eq!(rc.default_ports.muse_code, 10097, "RC muse-code data port");
    assert_eq!(rc.default_ports.zai, 10098, "RC zai data port");
    assert_eq!(rc.default_ports.control, 39081, "RC control port");
    assert_eq!(
        rc.default_ports.tool_gateway, 28083,
        "RC tool-gateway listen port (W2: `throttle-rc tools init` derives its \
         generated listen from identity, and `agent.rs::resolve` puts it in the \
         production collision set)"
    );
}

/// SABOTAGE-MARKER: default_ports_tool_gateway_matches_registry_default_listen
///
/// The production `tool_gateway` port is not a new number — it is the port the
/// tool registry's `DEFAULT_LISTEN` has always interpolated into the `[gateway]`
/// block every `throttle tools init` generates. Promoting it into
/// [`DefaultPorts`] is only safe while the two agree, because W2's
/// `gateway_listen_admitted` fence refuses a NON-production boot whose gateway
/// listens on a production default: if this constant drifted below
/// `DEFAULT_LISTEN`, the deployed daemon's own listen port would fall outside
/// the guarded set and the RC binary could quietly bind it.
///
/// Arm: set `PRODUCTION_IDENTITY.default_ports.tool_gateway` to anything but
/// the `DEFAULT_LISTEN` port ⇒ red.
#[test]
fn default_ports_tool_gateway_matches_registry_default_listen() {
    let listen: std::net::SocketAddr = throttle::tool_gateway::registry::DEFAULT_LISTEN
        .parse()
        .expect("DEFAULT_LISTEN is a socket address");
    assert_eq!(
        PRODUCTION_IDENTITY.default_ports.tool_gateway,
        listen.port(),
        "the production tool-gateway identity port must BE the registry default \
         listen port ({}), or the non-production boot fence guards the wrong number",
        throttle::tool_gateway::registry::DEFAULT_LISTEN
    );
}

/// The production identity is equally a contract: these are the values the
/// installed fleet already runs on.
#[test]
fn production_constants_are_the_deployed_values() {
    let p = &PRODUCTION_IDENTITY;
    assert_eq!(p.app_name, "throttle");
    assert_eq!(p.process_name, "throttle");
    assert_eq!(p.env_prefix, "THROTTLE_");
    assert_eq!(p.pidfile_name, "throttle.pid");
    assert_eq!(p.install_sidecar_name, "throttle-install.json");
    assert_eq!(p.npm_package, "@vibelord/throttle");
    assert_eq!(p.client_token_domain, "throttle-client");
    assert_eq!(
        p.postgres_database, None,
        "production is local-first; it has no PostgreSQL database of its own"
    );
    assert_eq!(p.default_ports.claude, 8082);
    assert_eq!(p.default_ports.codex, 8083);
    assert_eq!(p.default_ports.kimi, 8095);
    assert_eq!(p.default_ports.deepseek, 8090);
    assert_eq!(p.default_ports.muse_code, 8097);
    assert_eq!(p.default_ports.zai, 8098);
    assert_eq!(p.default_ports.control, 19081);
    assert_eq!(p.default_ports.tool_gateway, 18083);
    assert_eq!(
        p.app_name,
        throttle_base::APP_NAME,
        "the historic APP_NAME constant and the production identity must not diverge"
    );
}

// ---------------------------------------------------------------------------
// D1(b) — production bytes did not move
// ---------------------------------------------------------------------------

/// SABOTAGE-MARKER: production_wrappers_equal_their_identity_explicit_twins
///
/// Every historic no-arg helper must be exactly its `PRODUCTION_IDENTITY`
/// twin. This is the assertion that makes "identity-parameterized" safe: the
/// refactor is only allowed to add a parameter, never to move a byte.
#[test]
fn production_wrappers_equal_their_identity_explicit_twins() {
    let paths = RuntimePaths::for_identity(&PRODUCTION_IDENTITY);
    assert_eq!(throttle_base::config_path(), paths.config_file());
    assert_eq!(throttle_base::credentials_path(), paths.credentials_file());
    assert_eq!(
        throttle_base::reserved_credentials_path(),
        paths.reserved_credentials_file()
    );
    assert_eq!(throttle_base::state_path(), paths.state_file());
    assert_eq!(throttle_base::log_path(), paths.log_file());
    assert_eq!(throttle_base::notify_log_path(), paths.notify_log_file());
    assert_eq!(throttle_base::install_id_path(), paths.install_id_file());
    assert_eq!(throttle_base::pid_path(), paths.pid_file());
}

/// The production path SHAPES, pinned literally. `for_identity` reads
/// `dirs::config_dir()`/`dirs::data_local_dir()`, which vary per platform and
/// per environment — so the golden is asserted through `from_roots`, which is
/// the same derivation with the roots supplied explicitly. That keeps the
/// assertion deterministic without touching process environment.
#[test]
fn production_path_shapes_are_golden() {
    let paths = RuntimePaths::from_roots(
        &PRODUCTION_IDENTITY,
        std::path::PathBuf::from("/cfg"),
        std::path::PathBuf::from("/dat"),
    );
    assert_eq!(
        paths.config_file(),
        std::path::Path::new("/cfg/throttle/config.toml")
    );
    assert_eq!(
        paths.credentials_file(),
        std::path::Path::new("/cfg/throttle/credentials.json")
    );
    assert_eq!(
        paths.reserved_credentials_file(),
        std::path::Path::new("/cfg/throttle/reserved-credentials.json")
    );
    assert_eq!(
        paths.state_file(),
        std::path::Path::new("/dat/throttle/state.json")
    );
    assert_eq!(
        paths.log_file(),
        std::path::Path::new("/dat/throttle/proxy.log")
    );
    assert_eq!(
        paths.notify_log_file(),
        std::path::Path::new("/dat/throttle/notify.log")
    );
    assert_eq!(
        paths.install_id_file(),
        std::path::Path::new("/dat/throttle/install_id")
    );
    assert_eq!(
        paths.pid_file(),
        std::path::Path::new("/dat/throttle/throttle.pid")
    );
}

/// The RC path shapes, same derivation, disjoint directory segment.
#[test]
fn rc_path_shapes_are_golden() {
    let paths = RuntimePaths::from_roots(
        &RC_IDENTITY,
        std::path::PathBuf::from("/cfg"),
        std::path::PathBuf::from("/dat"),
    );
    assert_eq!(
        paths.config_file(),
        std::path::Path::new("/cfg/throttle-rc/config.toml")
    );
    assert_eq!(
        paths.state_file(),
        std::path::Path::new("/dat/throttle-rc/state.json")
    );
    assert_eq!(
        paths.pid_file(),
        std::path::Path::new("/dat/throttle-rc/throttle-rc.pid")
    );
}

/// SABOTAGE-MARKER: production_token_derivation_is_golden
///
/// The token bytes every deployed managed client already holds.
#[test]
fn production_token_derivation_is_golden() {
    assert_eq!(
        throttle_base::local_client_token_from_install_id_for(
            &PRODUCTION_IDENTITY,
            FIXED_INSTALL_ID,
            "claude"
        ),
        GOLDEN_PRODUCTION_CLAUDE_TOKEN
    );
    assert_eq!(
        throttle_base::local_client_token_from_install_id_for(
            &PRODUCTION_IDENTITY,
            FIXED_INSTALL_ID,
            "codex"
        ),
        GOLDEN_PRODUCTION_CODEX_TOKEN
    );
    assert_eq!(
        PRODUCTION_IDENTITY.client_token_input("claude", FIXED_INSTALL_ID),
        format!("throttle-client:claude:{FIXED_INSTALL_ID}"),
        "the hashed preimage is the byte-level contract"
    );
}

// ---------------------------------------------------------------------------
// D1(c) — full-surface disjointness
// ---------------------------------------------------------------------------

/// SABOTAGE-MARKER: production_and_rc_surfaces_are_disjoint
#[test]
fn production_and_rc_surfaces_are_disjoint() {
    let p = &PRODUCTION_IDENTITY;
    let rc = &RC_IDENTITY;

    assert_ne!(p.app_name, rc.app_name);
    assert_ne!(p.process_name, rc.process_name);
    assert_ne!(p.env_prefix, rc.env_prefix);
    assert_ne!(p.pidfile_name, rc.pidfile_name);
    assert_ne!(p.install_sidecar_name, rc.install_sidecar_name);
    assert_ne!(p.npm_package, rc.npm_package);
    assert_ne!(p.client_token_domain, rc.client_token_domain);
    assert_ne!(p.postgres_database, rc.postgres_database);

    // Ports: every one of the eight differs, and the two tuples share nothing.
    // W2 grew the tuple from five to six with `tool_gateway` (production
    // 18083 = `registry::DEFAULT_LISTEN`, RC 28083); the Muse Code and Z.ai
    // pools grew it to eight (production 8097/8098, RC 10097/10098). The
    // COUNT assertion is the sabotage arm: leave one identity's new port
    // equal to an existing port of its own tuple and the `BTreeSet`
    // collapses, so a "reuse an existing port" mistake cannot pass by looking
    // disjoint across products.
    let pp: std::collections::BTreeSet<u16> = p.default_ports.all().into_iter().collect();
    let rp: std::collections::BTreeSet<u16> = rc.default_ports.all().into_iter().collect();
    assert_eq!(
        pp.len(),
        8,
        "production ports must be eight distinct values"
    );
    assert_eq!(rp.len(), 8, "RC ports must be eight distinct values");
    assert!(
        pp.is_disjoint(&rp),
        "production and RC default ports overlap: {pp:?} vs {rp:?}"
    );

    // Paths: disjoint, and — the sharper property — neither identity's root is
    // a PREFIX of the other's. A nested root would let an RC uninstall or a
    // production `remove_dir_all` reach across the boundary.
    let prod = RuntimePaths::from_roots(p, "/cfg".into(), "/dat".into());
    let rcp = RuntimePaths::from_roots(rc, "/cfg".into(), "/dat".into());
    assert_ne!(prod.config_dir(), rcp.config_dir());
    assert_ne!(prod.data_dir(), rcp.data_dir());
    for (a, b) in [
        (prod.config_dir(), rcp.config_dir()),
        (prod.data_dir(), rcp.data_dir()),
    ] {
        assert!(
            !a.starts_with(&b) && !b.starts_with(&a),
            "one product root is nested inside the other: {a:?} / {b:?}"
        );
    }
}

/// The environment prefixes are the one place where "disjoint" is NOT enough:
/// `"THROTTLE_"` is a proper PREFIX of `"THROTTLE_RC_"`, so no prefix scan can
/// ever separate the two namespaces. This test states that hazard as an
/// executable fact so nobody re-derives a prefix scan and believes it works;
/// `scripts/rc-product-isolation.sh` bans introducing one.
#[test]
fn env_prefixes_cannot_be_separated_by_a_prefix_scan() {
    assert!(
        RC_IDENTITY
            .env_prefix
            .starts_with(PRODUCTION_IDENTITY.env_prefix),
        "documented hazard: the RC prefix begins with the production prefix"
    );
    // Fully-qualified names, however, are disjoint — which is why lookup must
    // go through `env_var`, never through a scan over the environment.
    assert_eq!(
        PRODUCTION_IDENTITY.env_var("WEBSITE_URL"),
        "THROTTLE_WEBSITE_URL"
    );
    assert_eq!(
        RC_IDENTITY.env_var("WEBSITE_URL"),
        "THROTTLE_RC_WEBSITE_URL"
    );
    assert_ne!(
        PRODUCTION_IDENTITY.env_var("WEBSITE_URL"),
        RC_IDENTITY.env_var("WEBSITE_URL")
    );
    // The production name is NOT a prefix of the RC name once the suffix is
    // appended, so an exact-name lookup is unambiguous in both directions.
    assert!(!RC_IDENTITY
        .env_var("WEBSITE_URL")
        .starts_with(&PRODUCTION_IDENTITY.env_var("WEBSITE_URL")));
}

// ---------------------------------------------------------------------------
// D1(d) — token-domain separation
// ---------------------------------------------------------------------------

/// SABOTAGE-MARKER: same_install_id_yields_disjoint_tokens_per_identity
///
/// The RC candidate runs beside production on one host and, sharing the host,
/// could share an install id. A token minted under one identity must never
/// authenticate against the other.
#[test]
fn same_install_id_yields_disjoint_tokens_per_identity() {
    for pool in ["claude", "codex", "kimi", "deepseek", "muse-code", "zai"] {
        let prod = throttle_base::local_client_token_from_install_id_for(
            &PRODUCTION_IDENTITY,
            FIXED_INSTALL_ID,
            pool,
        );
        let rc = throttle_base::local_client_token_from_install_id_for(
            &RC_IDENTITY,
            FIXED_INSTALL_ID,
            pool,
        );
        assert_ne!(
            prod, rc,
            "identical install id and pool ({pool}) produced a shared token across products"
        );
    }
    assert_eq!(
        throttle_base::local_client_token_from_install_id_for(
            &RC_IDENTITY,
            FIXED_INSTALL_ID,
            "claude"
        ),
        GOLDEN_RC_CLAUDE_TOKEN
    );
    assert_eq!(
        RC_IDENTITY.client_token_input("claude", FIXED_INSTALL_ID),
        format!("throttle-rc-client:claude:{FIXED_INSTALL_ID}")
    );
}

/// The display prefix is DELIBERATELY shared. Isolation lives in the hashed
/// domain, not in the visible prefix: `src/proxy.rs` and `src/cli.rs` parse
/// managed bearers by `strip_prefix("throttle_")`, so giving RC its own
/// visible prefix would have forced a change to the serve-path bearer parser
/// for no security gain. Two different SHA-256 preimages already make the
/// tokens unforgeable across products. Recorded here so the shared prefix
/// reads as a decision rather than an oversight.
#[test]
fn token_display_prefix_is_shared_by_design_while_domains_are_not() {
    let prod = throttle_base::local_client_token_from_install_id_for(
        &PRODUCTION_IDENTITY,
        FIXED_INSTALL_ID,
        "claude",
    );
    let rc = throttle_base::local_client_token_from_install_id_for(
        &RC_IDENTITY,
        FIXED_INSTALL_ID,
        "claude",
    );
    assert!(prod.starts_with("throttle_"));
    assert!(rc.starts_with("throttle_"));
    assert_ne!(prod, rc);
    assert_ne!(
        PRODUCTION_IDENTITY.client_token_input("claude", FIXED_INSTALL_ID),
        RC_IDENTITY.client_token_input("claude", FIXED_INSTALL_ID)
    );
}

// ---------------------------------------------------------------------------
// D1(e) — the process matcher truth table
// ---------------------------------------------------------------------------

/// SABOTAGE-MARKER: process_matcher_admits_only_its_own_exact_basename
///
/// The DEF-598 fix made both production comm verifiers exact-basename. Phase
/// 0.4 collapses them onto this ONE implementation so the two can never drift
/// apart again. The table below is the whole contract, in both directions.
#[test]
fn process_matcher_admits_only_its_own_exact_basename() {
    // Production admits its own name — bare (Linux `ps -o comm=`) and as a
    // full path (macOS can yield one).
    assert!(PRODUCTION_IDENTITY.process_comm_matches("throttle"));
    assert!(PRODUCTION_IDENTITY.process_comm_matches("/usr/local/bin/throttle"));
    assert!(
        PRODUCTION_IDENTITY.process_comm_matches("  throttle\n"),
        "ps output carries surrounding whitespace"
    );

    // Production REFUSES the RC namespace. This is the DEF-598 property: a
    // substring match would admit it and `stop --all` would kill it.
    assert!(!PRODUCTION_IDENTITY.process_comm_matches("throttle-rc"));
    assert!(!PRODUCTION_IDENTITY.process_comm_matches("/usr/local/bin/throttle-rc"));
    assert!(!PRODUCTION_IDENTITY.process_comm_matches("throttled"));
    assert!(!PRODUCTION_IDENTITY.process_comm_matches("my-throttle"));
    assert!(!PRODUCTION_IDENTITY.process_comm_matches(""));

    // Symmetric: RC refuses production.
    assert!(RC_IDENTITY.process_comm_matches("throttle-rc"));
    assert!(RC_IDENTITY.process_comm_matches("/opt/rc/bin/throttle-rc"));
    assert!(!RC_IDENTITY.process_comm_matches("throttle"));
    assert!(!RC_IDENTITY.process_comm_matches("/usr/local/bin/throttle"));

    // The regression this replaced, stated explicitly: a substring matcher
    // WOULD have admitted the RC comm. If this ever stops being true the
    // fix has been reverted.
    assert!(
        "throttle-rc".contains(PRODUCTION_IDENTITY.process_name),
        "documented hazard: the discarded substring matcher admitted the RC comm"
    );
}

/// Identity values are `'static` and comparable, so call sites can pass them
/// around without cloning and compare them for equality.
#[test]
fn identities_are_distinguishable_values() {
    let a: &'static ProductIdentity = &PRODUCTION_IDENTITY;
    let b: &'static ProductIdentity = &RC_IDENTITY;
    assert_ne!(a, b);
    assert_eq!(a, &PRODUCTION_IDENTITY);
}
