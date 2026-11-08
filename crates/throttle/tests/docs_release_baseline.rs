//! Release-baseline documentation gates for the reconciler-free runtime.
//!
//! These checks pin only current operator and architecture surfaces. Historical
//! receipts remain historical evidence and are deliberately not rewritten.

use std::path::PathBuf;

use throttle::plane_mode::{ReconcilerMode, MODE_FLAG, MODE_VALUES};

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn read(rel: &str) -> String {
    let path = repo_root().join(rel);
    std::fs::read_to_string(&path)
        .unwrap_or_else(|error| panic!("read {}: {error}", path.display()))
}

#[test]
fn reconciler_selector_is_only_a_one_release_compatibility_tombstone() {
    assert_eq!(MODE_FLAG, "--reconciler");
    assert_eq!(MODE_VALUES, ["live", "shadow", "none"]);
    assert_eq!(ReconcilerMode::default(), ReconcilerMode::None);
    assert!(throttle::plane_mode::ensure_startable(ReconcilerMode::None).is_ok());

    for mode in [ReconcilerMode::Shadow, ReconcilerMode::Live] {
        let error = throttle::plane_mode::ensure_startable(mode)
            .expect_err("retired active spelling must fail before mutation");
        assert!(error.contains("retired"), "{error}");
        assert!(error.contains("one durable actuator"), "{error}");
        assert!(error.contains("remove the option"), "{error}");
    }
}

#[test]
fn current_operator_docs_describe_retirement_and_the_fleet_v1_replacement() {
    for doc in [
        "README.md",
        "docs/README.md",
        "docs/architecture/README.md",
        "docs/architecture/throttle-overview.md",
        "docs/architecture/throttle-control-plane.md",
        "docs/architecture/throttle-operations.md",
        "docs/plans/master-build.md",
    ] {
        let body = read(doc);
        let lower = body.to_ascii_lowercase();
        assert!(
            lower.contains("reconciler") && lower.contains("retired"),
            "{doc} does not state that the reconciler is retired"
        );
        assert!(
            body.contains("/v1/fleet/snapshot") || body.contains("throttle.fleet.v1"),
            "{doc} does not name the reconciler-free Fleet projection"
        );
        assert!(
            !lower.contains("--reconciler shadow` enables")
                && !lower.contains("--reconciler live` enables")
                && !lower.contains("build `/capacity/advisory`"),
            "{doc} restores an active reconciler or an unrequested advisory API"
        );
    }
}

/// `body` with every whitespace run collapsed to one space and ASCII
/// lowercased, so a pinned sentence survives re-wrapping.
fn normalized_lower(body: &str) -> String {
    body.split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase()
}

/// The retirement boundary is pinned on the plan that owns it. The capability
/// ledger's CAP-E01 row used to carry this pin, but the governance ledgers were
/// frozen on 2026-10-25 when work management moved to Linear
/// (`docs/governance/linear-migration-2026-10-25.md`), so no living claim may
/// depend on a frozen row.
#[test]
fn retirement_plan_records_retirement_without_claiming_migration_or_data_cleanup() {
    let plan = normalized_lower(&read("docs/plans/reconciler-retirement.md"));
    for required in [
        "no publication, deployment, operational activation, historical-data cleanup, or auto swarm migration is claimed",
        "does **not** authorize deletion of historical operator data",
        "no auto swarm migration and no new `/capacity/advisory` route are part of this plan",
        "no destructive cleanup of old `ledger.sqlite`",
        "source implementation alone advances no build, proof, published, or operational capability axis",
        "[legacy-actuating]",
        "live `state-engine.sqlite`",
        "reserved capacity v1",
    ] {
        assert!(
            plan.contains(required),
            "reconciler-retirement plan omits {required:?}"
        );
    }
    assert!(!plan.contains("autoswarm migration"));
}

#[test]
fn retirement_plan_preserves_live_boundaries_and_orders_every_wave() {
    let plan = read("docs/plans/reconciler-retirement.md");
    let ordered = [
        "### R0 — freeze authority, census, and an absence detector",
        "### R1 — add the reconciler-free Fleet snapshot",
        "### R2 — cut Fleet to v1 and remove reconciler screens",
        "### R3 — ship the compatibility/deprecation shell",
        "### R4 — remove serve-path observation, lifecycle, and recorder code",
        "### R5 — collapse shared composition and shutdown ownership",
        "### R6 — remove only the unused state-engine monitor materializer",
        "### R7 — extract live neutral primitives and delete the cores",
        "### R8 — replace the proving suite, do not merely delete it",
        "### R9 — living docs, governance, compatibility removal, and publication",
    ];
    let mut cursor = 0;
    for marker in ordered {
        let offset = plan[cursor..]
            .find(marker)
            .unwrap_or_else(|| panic!("missing or misordered retirement wave {marker:?}"));
        cursor += offset + marker.len();
    }
    for required in [
        "`throttle.fleet.v1`",
        "No `/capacity/advisory` route",
        "Historical files remain untouched",
        "`StateStore::routing_snapshot_with`",
        "Reserved Capacity V1",
        "Build, Proof, Published, or Operational capability axis",
    ] {
        assert!(
            plan.contains(required),
            "retirement plan omits {required:?}"
        );
    }
}

#[test]
fn every_measured_figure_in_the_readme_remains_present_in_its_analysis() {
    let analysis =
        read("docs/archive/2026-08-consolidation/plans/execution/shadow-backfill-analysis.md");
    let readme = read("README.md");
    for figure in [
        "17,835",
        "16.5 s",
        "82 account-hours",
        "32.9%",
        "288",
        "0.988",
        "81,283",
        "46.0%",
        "57.4%",
        "1.6%",
        "52.9%",
        "v0.6.8",
    ] {
        assert!(
            analysis.contains(figure),
            "analysis no longer contains {figure:?}"
        );
        assert!(
            readme.contains(figure),
            "README no longer contains {figure:?}"
        );
    }
}

/// The value of `pub const {name}: {type} = {value};` in `source`, with Rust's
/// digit separators removed. Panics when the constant is missing, so a rename
/// can never turn the documentation pin below into a vacuous pass.
fn const_value(source: &str, file: &str, name: &str) -> u64 {
    let prefix = format!("pub const {name}: ");
    let line = source
        .lines()
        .map(str::trim)
        .find(|line| line.starts_with(&prefix))
        .unwrap_or_else(|| panic!("{file} no longer defines `{name}`"));
    let value = line
        .split_once(" = ")
        .and_then(|(_, rest)| rest.strip_suffix(';'))
        .unwrap_or_else(|| panic!("{file}: `{name}` is not a one-line literal: {line}"));
    value
        .replace('_', "")
        .parse()
        .unwrap_or_else(|error| panic!("{file}: `{name}` = {value:?} is not an integer: {error}"))
}

/// Subscription economics E6: every `[platform.economics]` default and bound
/// the RC user guide quotes (§5b) is the code constant it names, and the TOML
/// keys it shows are exactly the composed parser's fields. AGENTS.md §5.0: a
/// documented value comes from a code symbol, never from memory. The guide
/// was first written from the lane plans before the lanes were composed, and
/// it then called `queued_cap_per_org` a tunable default, while the composed
/// parser accepts only the platform's own value.
///
/// The root crate does not depend on the platform crate, so the constants
/// are read from source text, like `docs_console_routes`.
///
/// SABOTAGE ARM: change `(default 20, `JOB_SLICE_SECS`)` in the guide to any
/// other number, or add a key to the guide's TOML block that
/// `EconomicsSection` does not declare → red.
#[test]
fn the_rc_user_guide_quotes_the_platform_economics_defaults_from_their_constants() {
    const JOBS: &str = "crates/throttle-platform/src/economics/jobs.rs";
    const SERVER: &str = "apps/throttle-rc/src/server.rs";
    let jobs = read(JOBS);
    let guide = read("docs/throttle-rc-userguide.md");
    let start = guide
        .find("## 5b. Economics jobs")
        .expect("the user guide still documents [platform.economics] in §5b");
    let section = &guide[start..];
    let section = &section[..section
        .find("\n## 6.")
        .expect("§5b still ends where §6 begins")];
    let flat = section.split_whitespace().collect::<Vec<_>>().join(" ");

    let cap = const_value(&jobs, JOBS, "JOBS_QUEUED_CAP_PER_ORG");
    let slice = const_value(&jobs, JOBS, "JOB_SLICE_SECS");
    let lease = const_value(&jobs, JOBS, "LEASE_SECS");
    let deadline_default = const_value(&jobs, JOBS, "JOB_DEADLINE_DEFAULT_SECS");
    let deadline_max = const_value(&jobs, JOBS, "JOB_DEADLINE_MAX_SECS");
    for pinned in [
        format!("job_slice_secs = {slice} # default: JOB_SLICE_SECS"),
        format!("# queued_cap_per_org = {cap} # fixed at JOBS_QUEUED_CAP_PER_ORG"),
        format!("(default {slice}, `JOB_SLICE_SECS`)"),
        format!("(fixed at {cap}, `JOBS_QUEUED_CAP_PER_ORG`)"),
        format!("`queued_cap_per_org` other than {cap}"),
        format!("(`JOB_DEADLINE_DEFAULT_SECS`, {deadline_default} s)"),
        format!("(`JOB_DEADLINE_MAX_SECS`, {deadline_max} s)"),
        format!("{lease} s lease"),
        format!("{} minutes after its request", deadline_default / 60),
    ] {
        assert!(
            flat.contains(&pinned),
            "the user guide's §5b does not quote {pinned:?} from {JOBS}"
        );
    }
    assert_eq!(deadline_max, 3_600, "§5b calls the deadline bound one hour");

    // The keys the guide's TOML block shows, commented or not, are the
    // composed parser's `EconomicsSection` fields, both ways.
    let fence = section
        .find("```toml\n[platform.economics]\n")
        .expect("§5b still shows the [platform.economics] table");
    let block = &section[fence + "```toml\n".len()..];
    let block = &block[..block.find("```").expect("the TOML block closes")];
    let shown: std::collections::BTreeSet<&str> = block
        .lines()
        .skip(1)
        .filter_map(|line| line.trim().trim_start_matches('#').trim().split_once(" = "))
        .map(|(key, _)| key.trim())
        .collect();
    let server = read(SERVER);
    let start = server
        .find("pub struct EconomicsSection {")
        .unwrap_or_else(|| panic!("{SERVER} no longer declares `EconomicsSection`"));
    // The fields only: from the line after the struct's opening brace to
    // its closing one, so the `pub struct` header is never read as a field.
    let body = &server[start + "pub struct EconomicsSection {".len()..];
    let body = &body[..body.find("\n}").expect("the struct closes")];
    let fields: std::collections::BTreeSet<&str> = body
        .lines()
        .filter_map(|line| line.trim().strip_prefix("pub "))
        .filter_map(|rest| rest.split(':').next())
        .filter(|name| !name.is_empty() && !name.contains(' '))
        .collect();
    assert!(
        fields.len() >= 3,
        "the field scrape found only {fields:?}; the struct's shape moved and this pin would go vacuous"
    );
    assert_eq!(
        shown, fields,
        "the guide's [platform.economics] keys differ from {SERVER}'s EconomicsSection"
    );
}
