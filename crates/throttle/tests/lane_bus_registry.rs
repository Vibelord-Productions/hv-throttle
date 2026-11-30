//! Lane messaging bus — registry integration contracts (Lanes W15 T1).
//!
//! Drives the REAL production seams: `EngineHost::open` (the composition-root
//! attach path, including engine migration 5 on predecessor stores),
//! `LaneRegistry::flush_dirty` (the maintenance-thread write-behind) and
//! `LaneRegistry::load` (the boot restore), against real `state-engine.sqlite`
//! files. Raw SQLite connections are used only to OBSERVE the durable state
//! and, in the error arm, to poison it.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use throttle::lane_bus::registry::{
    LaneRegistry, StoreWork, CODEX_LANE_METADATA_ENV, LANE_HOST_MAX_BYTES,
};
use throttle::lane_bus::{
    AddressRow, AddressesOutcome, AddressesQuery, Harness, LaneTrace, RegistryObservation,
    ADDRESSES_MAX_LIMIT, ADDRESSES_MAX_SINCE_S, LANE_ADDRESS_MAX_BYTES, REGISTRY_CAP,
    REGISTRY_FLUSH_PAGE, REGISTRY_TTL_MS,
};
use throttle::state_engine::host::{EngineHost, HostError};
use throttle::state_engine::store::{
    StateEngineStore, StoreOpenError, STATE_ENGINE_SCHEMA_VERSION,
};
use throttle::state_engine::{state_engine_db_path, STATE_ENGINE_DB_FILE};

const INSTALL: &str = "local-install:ffeeddccbbaa99887766554433221100";
/// 2026-10-25T00:00:00Z.
const DAY0: u64 = 1_792_886_400_000;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "throttle-lane-bus-registry-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn open_host(dir: &Path, now_ms: u64) -> EngineHost {
    match EngineHost::open(
        dir,
        HashMap::new(),
        format!("inc-lane-bus-{now_ms}"),
        "test".into(),
        now_ms,
        0,
    ) {
        Ok(host) => host,
        Err(error) => panic!("engine host must open: {error}"),
    }
}

fn raw(dir: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(state_engine_db_path(dir)).unwrap()
}

fn schema_version(dir: &Path) -> String {
    raw(dir)
        .query_row(
            "SELECT value FROM engine_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

fn object_exists(dir: &Path, kind: &str, name: &str) -> bool {
    raw(dir)
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = ?1 AND name = ?2",
            [kind, name],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
        == 1
}

fn durable_rows(dir: &Path) -> i64 {
    raw(dir)
        .query_row("SELECT COUNT(*) FROM lane_addresses", [], |row| row.get(0))
        .unwrap()
}

fn trace(id: &str) -> LaneTrace {
    LaneTrace::parse(&format!("lanes/it/{id}")).unwrap()
}

#[allow(clippy::too_many_arguments)]
fn observe_full(
    registry: &LaneRegistry,
    lane: &LaneTrace,
    pool: &str,
    harness: Harness,
    model: &str,
    address: Option<&str>,
    host: Option<&str>,
    now_ms: u64,
) {
    registry.observe(RegistryObservation {
        trace: lane,
        pool,
        install_authority: INSTALL,
        harness,
        model,
        address,
        host,
        now_ms,
    });
}

fn observe(registry: &LaneRegistry, lane: &LaneTrace, now_ms: u64) {
    observe_full(
        registry,
        lane,
        "claude",
        Harness::Claude,
        "claude-opus-5",
        None,
        None,
        now_ms,
    );
}

fn all_rows(registry: &LaneRegistry, now_ms: u64) -> Vec<AddressRow> {
    match registry.snapshot(
        &AddressesQuery {
            since_s: ADDRESSES_MAX_SINCE_S,
            limit: ADDRESSES_MAX_LIMIT,
            after: None,
            if_none_match: None,
        },
        now_ms,
    ) {
        AddressesOutcome::Page(page) => page.addresses,
        AddressesOutcome::NotModified { .. } => panic!("unconditional snapshot answered 304"),
    }
}

fn drain(registry: &LaneRegistry, host: &EngineHost, now_ms: u64) -> usize {
    let mut total = 0;
    for _ in 0..1_000 {
        let written = registry.flush_dirty(host, now_ms).unwrap();
        if written == 0 {
            return total;
        }
        total += written;
    }
    panic!("the write-behind never drained");
}

#[test]
fn flush_then_load_round_trips_rows_through_the_engine_store() {
    let dir = temp_dir("round-trip");
    let now = DAY0 + 10 * 3_600_000;
    let host = open_host(&dir, now);
    let writer = LaneRegistry::new();
    observe_full(
        &writer,
        &trace("claude-lane"),
        "claude",
        Harness::Claude,
        "claude-opus-5",
        Some("@it.claude-lane"),
        Some("rd-work"),
        now - 3_000,
    );
    observe_full(
        &writer,
        &trace("claude-lane"),
        "claude",
        Harness::Claude,
        "claude-opus-5",
        None,
        None,
        now - 2_500,
    );
    observe_full(
        &writer,
        &trace("codex-lane"),
        "codex",
        Harness::Codex,
        "gpt-5.5",
        Some("it.codex-lane"),
        None,
        now - 2_000,
    );
    observe_full(
        &writer,
        &trace("kimi-lane"),
        "kimi",
        Harness::Kimi,
        "kimi-for-coding",
        None,
        Some("rd-personal"),
        now - 1_000,
    );
    assert_eq!(writer.flush_dirty(&host, now).unwrap(), 3);
    assert_eq!(writer.pending_writes(), (0, 0));
    assert_eq!(durable_rows(&dir), 3);
    let stored: (String, String, i64, i64) = raw(&dir)
        .query_row(
            "SELECT harness, client_id, requests_24h, client_last_seen_ms
               FROM lane_addresses WHERE trace = ?1",
            ["lanes/it/claude-lane"],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .unwrap();
    assert_eq!(
        stored,
        (
            "claude".to_owned(),
            format!("claude@{INSTALL}"),
            2,
            (now - 2_500) as i64
        ),
        "the primary's own sighting is persisted"
    );
    drop(host);

    // A restarted daemon restores the identical projection, clean.
    let host = open_host(&dir, now);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, now).unwrap(), 3);
    assert_eq!(reader.pending_writes(), (0, 0), "loaded rows are not dirty");
    let restored = all_rows(&reader, now);
    assert_eq!(restored, all_rows(&writer, now));
    assert_eq!(
        restored
            .iter()
            .map(|row| row.trace.as_str())
            .collect::<Vec<_>>(),
        [
            "lanes/it/kimi-lane",
            "lanes/it/codex-lane",
            "lanes/it/claude-lane"
        ]
    );
    assert_eq!(restored[2].address.as_deref(), Some("it.claude-lane"));
    assert_eq!(restored[2].host.as_deref(), Some("rd-work"));
    assert_eq!(restored[1].harness, Harness::Codex);
    assert_eq!(restored[0].host.as_deref(), Some("rd-personal"));
    assert_eq!(reader.flush_dirty(&host, now).unwrap(), 0);
    assert!(!host.faulted());
}

#[test]
fn flush_page_is_bounded_and_drains_across_ticks() {
    let dir = temp_dir("page");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    let registry = LaneRegistry::new();
    let total = 2 * REGISTRY_FLUSH_PAGE + 88;
    for index in 0..total {
        observe(
            &registry,
            &trace(&format!("page-{index}")),
            now + index as u64,
        );
    }
    let tick = now + total as u64;
    for (written, durable) in [
        (REGISTRY_FLUSH_PAGE, REGISTRY_FLUSH_PAGE),
        (REGISTRY_FLUSH_PAGE, 2 * REGISTRY_FLUSH_PAGE),
        (88, total),
        (0, total),
    ] {
        assert_eq!(registry.flush_dirty(&host, tick).unwrap(), written);
        assert_eq!(durable_rows(&dir), durable as i64);
    }
    assert_eq!(registry.pending_writes(), (0, 0));

    // TTL expiry is a durable DELETE in the next flush, not only a resident drop.
    let expired_at = now + total as u64 + REGISTRY_TTL_MS;
    let keep = trace("page-keeper");
    observe(&registry, &keep, expired_at);
    let mut written = 0;
    let mut ticks = 0;
    loop {
        let page = registry.flush_dirty(&host, expired_at + 1).unwrap();
        if page == 0 {
            break;
        }
        // One tick writes at most one delete page plus one upsert page.
        assert!(
            page <= 2 * REGISTRY_FLUSH_PAGE,
            "unbounded flush page: {page}"
        );
        written += page;
        ticks += 1;
    }
    assert!(
        ticks >= total.div_ceil(REGISTRY_FLUSH_PAGE),
        "{total} deletes drained in {ticks} ticks"
    );
    assert_eq!(registry.metrics().expired, total as u64);
    assert_eq!(registry.metrics().rows, 1);
    assert_eq!(
        written,
        total + 1,
        "every expired row deleted, the keeper upserted"
    );
    assert_eq!(durable_rows(&dir), 1);
    assert!(!host.faulted());
}

#[test]
fn flush_error_counts_but_does_not_latch_the_engine() {
    let dir = temp_dir("poison");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    let registry = LaneRegistry::new();
    for index in 0..5 {
        observe(&registry, &trace(&format!("poison-{index}")), now + index);
    }
    raw(&dir)
        .execute_batch(
            "CREATE TRIGGER lane_poison BEFORE INSERT ON lane_addresses
             BEGIN SELECT RAISE(ABORT, 'lane registry poisoned'); END;",
        )
        .unwrap();
    let error = registry.flush_dirty(&host, now + 10).unwrap_err();
    assert!(error.contains("poisoned"), "{error}");
    assert_eq!(registry.metrics().flush_errors, 1);
    assert!(!host.faulted(), "a lane-bus store error latched the engine");
    assert_eq!(registry.pending_writes().0, 5, "the page is re-queued");
    assert_eq!(durable_rows(&dir), 0, "the failed page rolled back");
    // The engine keeps doing its own work on the same store.
    host.maintenance(now + 20, 1_000, true, |_| {}).unwrap();
    assert!(!host.faulted());

    raw(&dir)
        .execute_batch("DROP TRIGGER lane_poison;")
        .unwrap();
    assert_eq!(registry.flush_dirty(&host, now + 30).unwrap(), 5);
    assert_eq!(durable_rows(&dir), 5, "nothing was lost across the failure");
    assert_eq!(registry.metrics().flush_errors, 1);

    // A boot load against a broken table counts the same way and also never
    // latches. (A merely missing index is repaired by the load instead:
    // `a_missing_lane_bus_index_never_detaches_the_engine_and_the_load_repairs_it`.)
    // The table is swapped for one the repair cannot fix, keeping the five
    // durable rows aside.
    raw(&dir)
        .execute_batch(
            "ALTER TABLE lane_addresses RENAME TO lane_addresses_kept;
             CREATE TABLE lane_addresses (trace TEXT PRIMARY KEY) WITHOUT ROWID;",
        )
        .unwrap();
    let reader = LaneRegistry::new();
    assert!(reader.load(&host, now + 40).is_err());
    assert_eq!(reader.metrics().flush_errors, 1);
    assert!(!host.faulted());
    // The durable rows are now unaccounted, so the write-behind is
    // suspended (resident-only until restart) rather than writing rows the
    // cap cannot see: it does not even attempt the (broken) table.
    observe(&reader, &trace("suspended"), now + 41);
    assert_eq!(reader.flush_dirty(&host, now + 42).unwrap(), 0);
    assert_eq!(reader.metrics().flush_errors, 1, "no write was attempted");
    assert_eq!(reader.pending_writes().0, 1);
    assert_eq!(durable_rows(&dir), 0);
    assert!(
        reader.get(&trace("suspended")).is_some(),
        "still serves resident"
    );
}

#[test]
fn boot_load_prunes_expired_rows_and_keeps_live_ones() {
    let dir = temp_dir("boot-prune");
    let start = DAY0;
    let host = open_host(&dir, start);
    let writer = LaneRegistry::new();
    observe(&writer, &trace("stale"), start);
    observe(&writer, &trace("live"), start + REGISTRY_TTL_MS);
    assert_eq!(
        writer.flush_dirty(&host, start + REGISTRY_TTL_MS).unwrap(),
        2
    );
    assert_eq!(durable_rows(&dir), 2);
    drop(host);

    let boot = start + REGISTRY_TTL_MS + 10;
    let host = open_host(&dir, boot);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, boot).unwrap(), 1);
    assert_eq!(durable_rows(&dir), 1, "the expired row never comes back");
    assert!(reader.get(&trace("live")).is_some());
    assert!(reader.get(&trace("stale")).is_none());
    // Live traffic that beat the load keeps its row; the durable first
    // sighting still wins.
    let racer = LaneRegistry::new();
    observe(&racer, &trace("live"), boot + 5);
    assert_eq!(racer.load(&host, boot + 6).unwrap(), 0);
    let row = racer.get(&trace("live")).unwrap();
    assert_eq!(row.first_seen, start + REGISTRY_TTL_MS);
    assert_eq!(row.last_seen, boot + 5);
}

/// The primary client's sender authority ends 7 d after ITS OWN last
/// request, across a restart too: the durable row carries the primary's own
/// sighting (`client_last_seen_ms`), not only the trace-level `last_seen`
/// another client kept alive.
#[test]
fn a_restart_never_extends_the_primary_clients_own_ttl() {
    const DAY: u64 = 86_400_000;
    let dir = temp_dir("primary-ttl");
    let t0 = DAY0;
    let lane = trace("primary-ttl");
    let claude = format!("claude@{INSTALL}");
    let codex = format!("codex@{INSTALL}");
    let host = open_host(&dir, t0);
    let writer = LaneRegistry::new();
    observe(&writer, &lane, t0);
    // A second client keeps the trace alive until T0+6d.
    for day in 1..=6u64 {
        observe_full(
            &writer,
            &lane,
            "codex",
            Harness::Codex,
            "gpt-5.5",
            None,
            None,
            t0 + day * DAY,
        );
    }
    assert_eq!(
        writer.get(&lane).unwrap().client_id,
        claude,
        "sticky primary"
    );
    drain(&writer, &host, t0 + 6 * DAY);
    let persisted: (i64, i64) = raw(&dir)
        .query_row(
            "SELECT last_seen_ms, client_last_seen_ms FROM lane_addresses WHERE trace = ?1",
            [lane.as_str()],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(persisted, ((t0 + 6 * DAY) as i64, t0 as i64));
    // Without a restart claude lapses at T0+7d.
    assert!(!writer.serves(&lane, &claude, t0 + 8 * DAY));
    drop(host);

    // Restart at T0+6.5d.
    let boot = t0 + 6 * DAY + DAY / 2;
    let host = open_host(&dir, boot);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, boot).unwrap(), 1);
    assert!(
        reader.serves(&lane, &claude, boot),
        "inside its own 7 d the primary still serves"
    );
    assert!(
        !reader.serves(&lane, &claude, t0 + 8 * DAY),
        "a restart extended the primary's authority past its own TTL"
    );
    assert!(
        !reader.serves(&lane, &codex, boot),
        "only the primary is durable; codex re-joins on its next request"
    );
    assert!(!host.faulted());
}

/// The lane-bus indexes are not on the engine's fail-closed open probe: a
/// missing one never refuses the open (which would detach the WHOLE actuator
/// engine to the legacy fold), and the registry's boot load repairs it.
#[test]
fn a_missing_lane_bus_index_never_detaches_the_engine_and_the_load_repairs_it() {
    use throttle::state_engine::store::{
        LANE_BUS_INDEXED_STATEMENTS, LANE_BUS_INDEXES, REQUIRED_EVENT_INDEXES,
        REQUIRED_INDEXED_STATEMENTS,
    };
    // Static half: disjoint lists, and every lane-bus INDEXED BY names a
    // lane-bus index.
    for index in LANE_BUS_INDEXES {
        assert!(
            !REQUIRED_EVENT_INDEXES.contains(index),
            "{index} is back on the engine's fail-closed open probe"
        );
    }
    for statement in REQUIRED_INDEXED_STATEMENTS {
        assert!(!statement.contains("lane_"), "{statement}");
    }
    for statement in LANE_BUS_INDEXED_STATEMENTS {
        let named: Vec<&str> = statement
            .split("INDEXED BY")
            .skip(1)
            .map(|rest| rest.split_whitespace().next().unwrap())
            .collect();
        assert!(!named.is_empty(), "{statement}");
        assert!(named.iter().all(|name| LANE_BUS_INDEXES.contains(name)));
    }

    let dir = temp_dir("index-repair");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    let writer = LaneRegistry::new();
    observe(&writer, &trace("index-repair"), now);
    assert_eq!(writer.flush_dirty(&host, now).unwrap(), 1);
    drop(host);
    raw(&dir)
        .execute_batch(
            "DROP INDEX lane_addresses_last_seen;
             DROP INDEX lane_messages_expires;
             DROP INDEX lane_messages_to_state;
             DROP INDEX lane_messages_metadata_expires;
             DROP INDEX lane_messages_live_to;",
        )
        .unwrap();
    for index in LANE_BUS_INDEXES {
        assert!(
            !object_exists(&dir, "index", index),
            "{index} still present"
        );
    }
    // The composition-root attach path opens and stays unlatched.
    let host = open_host(&dir, now + 1);
    assert!(!host.faulted());
    // The boot load repairs every lane-bus index and restores the row.
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, now + 2).unwrap(), 1);
    for index in LANE_BUS_INDEXES {
        assert!(object_exists(&dir, "index", index), "{index} not repaired");
    }
    assert!(reader.get(&trace("index-repair")).is_some());
    assert!(!host.faulted());
    // Positive control: an actuator index IS still fail-closed.
    drop(host);
    raw(&dir)
        .execute_batch("DROP INDEX idx_engine_events_source_state_sequence;")
        .unwrap();
    match StateEngineStore::open(&state_engine_db_path(&dir)) {
        Err(StoreOpenError::MissingIndex(name)) => {
            assert_eq!(name, "idx_engine_events_source_state_sequence")
        }
        Err(other) => panic!("unexpected refusal: {other}"),
        Ok(_) => panic!("a missing actuator index opened"),
    }
}

#[test]
fn v4_fixture_upgrades_to_v5_with_both_tables_and_indexes() {
    let now = DAY0;
    let lane_objects = [
        ("table", "lane_addresses"),
        ("table", "lane_messages"),
        ("index", "lane_addresses_last_seen"),
        ("index", "lane_messages_to_state"),
        ("index", "lane_messages_expires"),
        ("index", "lane_messages_metadata_expires"),
        ("index", "lane_messages_live_to"),
    ];

    // (a) The REAL v3 predecessor (minted by the unmodified v3 binary; see
    // its README) climbs migrations 4 and 5 in one open.
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/migration/state-engine-v3")
        .join(STATE_ENGINE_DB_FILE);
    let dir = temp_dir("v3-ladder");
    std::fs::copy(&fixture, state_engine_db_path(&dir)).unwrap();
    assert_eq!(
        schema_version(&dir),
        "3",
        "physical predecessor before upgrade"
    );
    for (kind, name) in lane_objects {
        assert!(
            !object_exists(&dir, kind, name),
            "{name} predates migration 5"
        );
    }
    let host = open_host(&dir, now);
    assert_eq!(
        schema_version(&dir),
        STATE_ENGINE_SCHEMA_VERSION.to_string()
    );
    for (kind, name) in lane_objects {
        assert!(
            object_exists(&dir, kind, name),
            "{kind} {name} missing after upgrade"
        );
    }
    let ddl: String = raw(&dir)
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'lane_addresses'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(
        ddl.contains("PRIMARY KEY") && ddl.contains("WITHOUT ROWID"),
        "{ddl}"
    );
    let registry = LaneRegistry::new();
    assert_eq!(
        registry.load(&host, now).unwrap(),
        0,
        "no backfill: starts empty"
    );
    observe(&registry, &trace("upgraded"), now + 1);
    assert_eq!(registry.flush_dirty(&host, now + 2).unwrap(), 1);
    drop(host);
    // Re-opening the upgraded store is a no-op migration.
    let host = open_host(&dir, now + 3);
    assert_eq!(LaneRegistry::new().load(&host, now + 3).unwrap(), 1);
    drop(host);

    // (b) The REAL v4 predecessor, minted by the unmodified schema-4 binary
    // at tools-e2e@07ac5d8860 (the base this candidate was cut from, the
    // same schema as v0.6.53/v0.6.54; see its README) through the production
    // `StateEngineStore::open` + `apply` path: it climbs migration 5 alone and
    // keeps every engine row. Its physical shape is asserted before the
    // upgrade (defect class §3.1.16).
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/migration/state-engine-v4")
        .join(STATE_ENGINE_DB_FILE);
    let dir = temp_dir("v4-ladder");
    std::fs::copy(&fixture, state_engine_db_path(&dir)).unwrap();
    assert_eq!(
        schema_version(&dir),
        "4",
        "physical predecessor before upgrade"
    );
    for (kind, name) in lane_objects {
        assert!(
            !object_exists(&dir, kind, name),
            "the real v4 store already has {name}"
        );
    }
    let events = |dir: &Path| -> i64 {
        raw(dir)
            .query_row("SELECT COUNT(*) FROM engine_events", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(events(&dir), 3, "the fixture's three applied events");
    let host = open_host(&dir, now);
    assert_eq!(
        schema_version(&dir),
        STATE_ENGINE_SCHEMA_VERSION.to_string()
    );
    for (kind, name) in lane_objects {
        assert!(
            object_exists(&dir, kind, name),
            "{kind} {name} missing after v4 upgrade"
        );
    }
    assert_eq!(events(&dir), 3, "migration 5 touched engine rows");
    assert!(!host.faulted());
    let registry = LaneRegistry::new();
    assert_eq!(registry.load(&host, now).unwrap(), 0, "no backfill");
    observe(&registry, &trace("upgraded-from-v4"), now + 1);
    assert_eq!(registry.flush_dirty(&host, now + 2).unwrap(), 1);
    assert!(!host.faulted());
}

/// Write-behind cost at 10× rows: one page of 64 NEW traces costs one
/// prepared upsert, no full scan, and a VM-step count that does not grow
/// with the retained table. The per-poll half of I3 (a `GET
/// /v1/lanes/addresses` snapshot executes ZERO SQLite VM steps) is not
/// measurable from here — the step observer needs the engine connection —
/// and is proven by the unit detectors
/// `lane_bus::registry::tests::snapshot_polls_execute_zero_vm_steps_on_the_hosts_connection_as_rows_grow_10x`
/// (the same 256/2 560 rows) and
/// `addresses_route_executes_zero_vm_steps_on_the_attached_engine_connection`
/// (the real control router), each with a positive control.
#[test]
fn flush_vm_steps_stay_flat_as_rows_grow_10x() {
    fn measure(label: &str, resident: usize) -> StoreWork {
        let dir = temp_dir(label);
        let now = DAY0 + 3_600_000;
        let host = open_host(&dir, now);
        let registry = LaneRegistry::new();
        for index in 0..resident {
            observe(
                &registry,
                &trace(&format!("{label}-{index}")),
                now + index as u64,
            );
        }
        let tick = now + resident as u64 + 1;
        assert_eq!(drain(&registry, &host, tick), resident);
        assert_eq!(durable_rows(&dir), resident as i64);

        // One write-behind page of 64 NEW traces over a table of `resident`.
        for index in 0..64u64 {
            observe(
                &registry,
                &trace(&format!("{label}-new-{index}")),
                tick + 200 + index,
            );
        }
        let before = registry.store_work();
        assert_eq!(registry.flush_dirty(&host, tick + 300).unwrap(), 64);
        let after = registry.store_work();
        assert!(!host.faulted());
        StoreWork {
            statements: after.statements - before.statements,
            vm_steps: after.vm_steps - before.vm_steps,
            fullscan_steps: after.fullscan_steps - before.fullscan_steps,
        }
    }

    let small = measure("vm-small", 256);
    let large = measure("vm-large", 2_560);
    assert_eq!(small.statements, 1, "one prepared upsert per page");
    assert_eq!(large.statements, 1);
    assert!(small.vm_steps > 0, "the VM-step probe observed real work");
    assert_eq!(small.fullscan_steps, 0);
    assert_eq!(large.fullscan_steps, 0);
    assert!(
        large.vm_steps <= small.vm_steps.saturating_mul(3),
        "flush cost grew with retained rows: {small:?} -> {large:?}"
    );
}

/// The durable bound is unconditional: under a storm of never-seen traces
/// arriving ~4× faster than one flush page, `lane_addresses` never holds
/// more than `REGISTRY_CAP` rows at ANY tick, and the registry's own count
/// of durable rows matches the table exactly (no orphan, no lost delete).
#[test]
fn durable_table_never_exceeds_the_cap_under_a_new_trace_storm() {
    let dir = temp_dir("storm");
    let start = DAY0 + 3_600_000;
    let host = open_host(&dir, start);
    let registry = LaneRegistry::new();
    for index in 0..REGISTRY_CAP {
        observe(
            &registry,
            &trace(&format!("base-{index}")),
            start + index as u64,
        );
    }
    let mut now = start + REGISTRY_CAP as u64;
    assert_eq!(drain(&registry, &host, now), REGISTRY_CAP);
    assert_eq!(durable_rows(&dir), REGISTRY_CAP as i64);
    assert_eq!(registry.durable_rows(), REGISTRY_CAP);

    let mut storm = 0usize;
    for tick in 0..60 {
        for _ in 0..1_000 {
            now += 1;
            observe(&registry, &trace(&format!("storm-{storm}")), now);
            storm += 1;
        }
        now += 1;
        registry.flush_dirty(&host, now).unwrap();
        let on_disk = durable_rows(&dir);
        assert!(
            on_disk <= REGISTRY_CAP as i64,
            "tick {tick}: {on_disk} durable rows over the cap"
        );
        assert_eq!(
            on_disk as usize,
            registry.durable_rows(),
            "tick {tick}: the registry's durable accounting drifted from the table"
        );
        assert!(registry.pending_writes().1 <= REGISTRY_CAP);
    }
    assert_eq!(registry.metrics().evicted, 60_000);

    // The storm ends: the backlog drains to exactly the resident rows.
    now += 1;
    drain(&registry, &host, now);
    assert_eq!(registry.pending_writes(), (0, 0));
    assert_eq!(durable_rows(&dir), REGISTRY_CAP as i64);
    assert_eq!(registry.durable_rows(), REGISTRY_CAP);
    drop(host);
    let host = open_host(&dir, now);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, now).unwrap(), REGISTRY_CAP);
    assert_eq!(durable_rows(&dir), REGISTRY_CAP as i64);
    assert!(!host.faulted());
}

/// A row re-dirtied every tick keeps its first-dirtied position, so more
/// rewritten rows than one page still all reach the table (no hash-order
/// starvation).
#[test]
fn rewritten_rows_flush_first_dirtied_first_without_starvation() {
    let dir = temp_dir("fifo");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    let registry = LaneRegistry::new();
    let lanes = REGISTRY_FLUSH_PAGE + 44;
    for tick in 0..3u64 {
        let address = if tick % 2 == 0 { "ws.even" } else { "ws.odd" };
        for index in 0..lanes {
            observe_full(
                &registry,
                &trace(&format!("fifo-{index}")),
                "claude",
                Harness::Claude,
                "claude-opus-5",
                Some(address),
                None,
                now + tick * 1_000 + index as u64,
            );
        }
        assert!(
            registry
                .flush_dirty(&host, now + tick * 1_000 + 999)
                .unwrap()
                > 0
        );
        if tick >= 1 {
            assert_eq!(
                durable_rows(&dir),
                lanes as i64,
                "tick {tick}: a rewritten row starved behind the page"
            );
        }
    }
    drain(&registry, &host, now + 5_000);
    let odd_or_even: i64 = raw(&dir)
        .query_row(
            "SELECT COUNT(*) FROM lane_addresses WHERE address = 'ws.even'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        odd_or_even, lanes as i64,
        "the last write of every row landed"
    );
}

/// Rows no current reader can represent (a grammar a wider earlier build
/// admitted, an empty client) are deleted at boot, never loaded and never
/// left as unaccounted rows.
#[test]
fn boot_load_deletes_rows_no_reader_can_represent() {
    let dir = temp_dir("unusable");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    let writer = LaneRegistry::new();
    observe(&writer, &trace("good"), now);
    assert_eq!(writer.flush_dirty(&host, now).unwrap(), 1);
    raw(&dir)
        .execute_batch(&format!(
            "INSERT INTO lane_addresses (trace, harness, client_id, first_seen_ms, last_seen_ms)
             VALUES ('lanes/../..', 'claude', 'claude@x', {now}, {now}),
                    ('lanes/-a/b', 'claude', 'claude@x', {now}, {now}),
                    ('lanes/it/empty-client', 'claude', '', {now}, {now}),
                    ('lanes/it/remote-key', 'unknown', 'remote-key@local-install:00', {now}, {now});"
        ))
        .unwrap();
    assert_eq!(durable_rows(&dir), 5);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, now + 1).unwrap(), 1);
    assert!(
        reader.get(&trace("remote-key")).is_none(),
        "the remote key is never a lane identity, not even from a durable row"
    );
    assert_eq!(durable_rows(&dir), 1, "unusable rows deleted at boot");
    assert_eq!(reader.durable_rows(), 1);
    assert!(reader.get(&trace("good")).is_some());
    assert!(!host.faulted());
}

/// The boot over-cap prune keeps EXACTLY `REGISTRY_CAP` rows, even when
/// every row shares one `last_seen_ms` (a `<` floor alone would keep them
/// all).
#[test]
fn boot_load_over_cap_keeps_exactly_the_cap_even_on_ties() {
    let dir = temp_dir("over-cap");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    {
        let mut conn = raw(&dir);
        let tx = conn.transaction().unwrap();
        {
            let mut insert = tx
                .prepare(
                    "INSERT INTO lane_addresses (trace, harness, client_id, first_seen_ms,
                     last_seen_ms) VALUES (?1, 'claude', 'claude@x', ?2, ?2)",
                )
                .unwrap();
            for index in 0..(REGISTRY_CAP + 5) {
                insert
                    .execute(rusqlite::params![
                        format!("lanes/it/tie-{index:05}"),
                        now as i64
                    ])
                    .unwrap();
            }
        }
        tx.commit().unwrap();
    }
    assert_eq!(durable_rows(&dir), (REGISTRY_CAP + 5) as i64);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, now + 1).unwrap(), REGISTRY_CAP);
    assert_eq!(durable_rows(&dir), REGISTRY_CAP as i64);
    assert_eq!(reader.durable_rows(), REGISTRY_CAP);
    // The kept set is exactly the loaded set (trace DESC breaks the tie).
    assert!(reader
        .get(&trace(&format!("tie-{:05}", REGISTRY_CAP + 4)))
        .is_some());
    assert!(reader.get(&trace("tie-00000")).is_none());
    let kept_lowest: i64 = raw(&dir)
        .query_row(
            "SELECT COUNT(*) FROM lane_addresses WHERE trace = 'lanes/it/tie-00000'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept_lowest, 0);
    assert!(!host.faulted());
}

/// The ONE lane-message metadata prune (S0 decision (b)) is the inbox's own
/// unlatched step over the shared state-guarded statements: it is not part
/// of the engine's latching retention transaction (a poisoned
/// `lane_messages` leaves the engine's retention cycle green and unlatched,
/// the twin of `flush_error_counts_but_does_not_latch_the_engine`), and it
/// walks and deletes only ACKED/EXPIRED metadata past the retention horizon
/// — a live row however far past its expiry, and a recent acked row, are
/// never pruned.
#[test]
fn lane_message_prune_is_state_guarded_and_outside_the_latching_retention() {
    use throttle::lane_bus::INBOX_METADATA_RETENTION_MS;
    use throttle::state_engine::store::{
        LANE_MESSAGES_METADATA_DELETE_STATEMENT, LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT,
    };
    use throttle::state_engine::timers::RETENTION_DELETE_STATEMENTS;

    assert!(
        RETENTION_DELETE_STATEMENTS
            .iter()
            .all(|statement| !statement.contains("lane_messages")),
        "a lane-message DELETE is back inside the latching retention transaction"
    );
    let dir = temp_dir("lane-messages-prune");
    let now = DAY0 + 30 * 86_400_000;
    let host = open_host(&dir, now);
    let cutoff = now - INBOX_METADATA_RETENTION_MS;
    let old = cutoff - 86_400_000;
    let row = |id: u8, state: &str, expires: u64| {
        format!(
            "INSERT INTO lane_messages
                 (id, from_trace, to_trace, state, text, text_bytes, queued_ms, expires_ms)
             VALUES ('{id:032}', 'lanes/it/it--a', 'lanes/it/it--b', '{state}', \
                     {text}, 1, {queued}, {expires});",
            text = if matches!(state, "queued" | "delivered") {
                "'x'"
            } else {
                "NULL"
            },
            queued = expires - 1_000,
        )
    };
    raw(&dir)
        .execute_batch(
            &[
                row(1, "expired", old),
                row(2, "acked", old),
                // Live rows far past their expiry: the inbox's TTL step owns them.
                row(3, "queued", old),
                row(4, "delivered", old),
                // Acked, but inside the 7-day metadata horizon.
                row(5, "acked", cutoff + 1_000),
            ]
            .concat(),
        )
        .unwrap();
    raw(&dir)
        .execute_batch(
            "CREATE TRIGGER lane_messages_poison BEFORE DELETE ON lane_messages
             BEGIN SELECT RAISE(ABORT, 'lane messages poisoned'); END;",
        )
        .unwrap();
    host.maintenance(now, 1_000, true, |_| {}).unwrap();
    assert!(
        !host.faulted(),
        "a lane-bus table failure latched the engine's retention"
    );

    let as_i64 = |value: u64| i64::try_from(value).unwrap();
    let walk = |conn: &rusqlite::Connection| -> Vec<String> {
        let mut ids: Vec<String> = conn
            .prepare(LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT)
            .unwrap()
            .query_map(rusqlite::params![as_i64(cutoff), 256_i64], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        ids.sort();
        ids
    };
    let conn = raw(&dir);
    assert_eq!(
        walk(&conn),
        [format!("{:032}", 1), format!("{:032}", 2)],
        "only acked/expired metadata past the horizon is walked"
    );
    // The walk's guard is bound by SQLite itself: `INDEXED BY` a partial
    // index requires the query to imply the index's WHERE, so a walk that
    // drops (or widens) the state guard cannot even be prepared (MEASURED
    // by managed job f67beb57: that sabotage failed with "no query
    // solution").
    let unguarded = LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT
        .replace("state IN ('acked', 'expired') AND ", "");
    assert_ne!(unguarded, LANE_MESSAGES_METADATA_PRUNE_WALK_STATEMENT);
    let error = conn.prepare(&unguarded).map(|_| ()).unwrap_err();
    assert!(error.to_string().contains("no query solution"), "{error}");
    // Positive control: the poison is live for the lane-bus prune itself,
    // which reports the error to its (unlatched) caller.
    let error = conn
        .execute(
            LANE_MESSAGES_METADATA_DELETE_STATEMENT,
            [format!("{:032}", 1)],
        )
        .unwrap_err();
    assert!(error.to_string().contains("poisoned"), "{error}");
    conn.execute_batch("DROP TRIGGER lane_messages_poison;")
        .unwrap();
    // The state guard holds even when a walk names a live row.
    for (id, deleted) in [(1, 1), (2, 1), (3, 0), (4, 0)] {
        assert_eq!(
            conn.execute(
                LANE_MESSAGES_METADATA_DELETE_STATEMENT,
                [format!("{id:032}")]
            )
            .unwrap(),
            deleted,
            "row {id}"
        );
    }
    let left: i64 = conn
        .query_row("SELECT COUNT(*) FROM lane_messages", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 3, "both live rows and the recent acked row remain");
    assert!(walk(&conn).is_empty());
    assert!(!host.faulted());
}

#[test]
fn older_binary_schema_ahead_is_loud_not_silent() {
    let dir = temp_dir("schema-ahead");
    let now = DAY0;
    let host = open_host(&dir, now);
    let registry = LaneRegistry::new();
    observe(&registry, &trace("kept"), now + 1);
    assert_eq!(registry.flush_dirty(&host, now + 2).unwrap(), 1);
    drop(host);

    // A newer binary's stamp, as an older (this) binary would meet it after a
    // rollback.
    let ahead = STATE_ENGINE_SCHEMA_VERSION + 1;
    raw(&dir)
        .execute(
            "UPDATE engine_meta SET value = ?1 WHERE key = 'schema_version'",
            [ahead.to_string()],
        )
        .unwrap();
    match StateEngineStore::open(&state_engine_db_path(&dir)) {
        Err(StoreOpenError::SchemaAhead { on_disk, supported }) => {
            assert_eq!(on_disk, ahead);
            assert_eq!(supported, STATE_ENGINE_SCHEMA_VERSION);
        }
        Err(other) => panic!("wrong refusal: {other}"),
        Ok(_) => panic!("an ahead schema opened silently"),
    }
    match EngineHost::open(&dir, HashMap::new(), "inc".into(), "test".into(), now, 0) {
        Err(error @ HostError::Open(StoreOpenError::SchemaAhead { .. })) => {
            assert!(error.to_string().contains("ahead of supported"), "{error}");
        }
        Err(other) => panic!("wrong host refusal: {other}"),
        Ok(_) => panic!("the composition root attached an ahead schema"),
    }
    // Nothing was rewritten: stamp and durable rows are untouched.
    assert_eq!(schema_version(&dir), ahead.to_string());
    assert_eq!(durable_rows(&dir), 1);

    // BEY-6866: with the engine unattached the registry is resident-only but
    // still serves; its rows simply stay pending.
    let resident = LaneRegistry::new();
    observe(&resident, &trace("resident"), now + 10);
    assert_eq!(all_rows(&resident, now + 11).len(), 1);
    assert_eq!(resident.pending_writes(), (1, 0));
}

// ── Data-plane shape (H1 + H4) ──────────────────────────────────────────────
//
// Lives here, not in the registry's unit tests: the provider-router daemon
// constructor may be called from `src/` only by the boot seam
// (`tests/edge_runtime_shared_entry.rs` clause 3); an integration test is
// outside that inventory.

fn test_tokens() -> (tempfile::TempDir, throttle_base::ManagedLocalClientTokens) {
    let scratch = tempfile::tempdir().unwrap();
    let paths = throttle_base::product::RuntimePaths::from_roots(
        &throttle_base::product::PRODUCTION_IDENTITY,
        scratch.path().join("config"),
        scratch.path().join("data"),
    );
    // The install-identity mutation lock is process-wide with a 2 s deadline,
    // so several tests of this binary establishing at once on a loaded host
    // can time out with "install-identity lock busy" (managed job
    // 4727d918377b450aa76ae867284cc0b6). Retry that one transient refusal,
    // bounded, as `lane_bus::inbox::tests::router::tokens` does; every other
    // error still fails the test.
    let mut attempts = 0;
    let tokens = loop {
        match throttle_base::ManagedLocalClientTokens::establish_for(
            &throttle_base::product::PRODUCTION_IDENTITY,
            &paths,
        ) {
            Ok(tokens) => break tokens,
            Err(error) if attempts < 20 && format!("{error:#}").contains("lock busy") => {
                attempts += 1;
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(error) => panic!("establish the test install identity: {error:#}"),
        }
    };
    (scratch, tokens)
}

fn test_account(
    name: &str,
    provider: throttle::provider::Provider,
    upstream: &str,
) -> throttle::config::AccountConfig {
    throttle::config::AccountConfig {
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        name: name.to_owned(),
        plan_type: "subscription".to_owned(),
        provider,
        credential: Some(throttle::credential::Credential::Apikey {
            key: format!("{name}-upstream-secret"),
        }),
        broker_lease: None,
        upstream_url: Some(upstream.to_owned()),
        model: None,
        team_id: None,
    }
}

fn test_config(accounts: Vec<throttle::config::AccountConfig>) -> throttle::config::Config {
    let mut config = throttle::config::Config {
        schema_version: throttle::config::CONFIG_SCHEMA_VERSION,
        server: Default::default(),
        accounts,
        config_file: "/dev/null".into(),
        model_mapping: Default::default(),
        api_overflow: Default::default(),
        pools: Default::default(),
        secrets: Default::default(),
        classifier: Default::default(),
        bridge: Default::default(),
        capacity: Default::default(),
        budgets: Default::default(),
        context: Default::default(),
        tier_targets: Default::default(),
    };
    config.server.upstream_url = "http://127.0.0.1:9".into();
    config.server.telemetry = false;
    config
}

async fn serve(
    app: axum::Router,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        axum::serve(listener, app)
            .with_graceful_shutdown(async {
                let _ = stopped.await;
            })
            .await
            .unwrap();
    });
    (addr, stop, handle)
}

fn client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap()
}

/// A mock provider that counts every request it receives: `/v1/messages`
/// answers a minimal Anthropic message, a Codex `…/responses` path a minimal
/// Responses event stream, anything else is counted as a forward.
async fn counting_upstream() -> (
    std::net::SocketAddr,
    Arc<std::sync::atomic::AtomicUsize>,
    tokio::sync::oneshot::Sender<()>,
    tokio::task::JoinHandle<()>,
) {
    use axum::routing::post as post_route;

    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let message_hits = hits.clone();
    let fallback_hits = hits.clone();
    let upstream = axum::Router::new()
        .route(
            "/v1/messages",
            post_route(move |body: bytes::Bytes| {
                let hits = message_hits.clone();
                async move {
                    hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let value: serde_json::Value =
                        serde_json::from_slice(&body).unwrap_or_default();
                    axum::Json(serde_json::json!({
                        "id": "msg_lane_bus",
                        "type": "message",
                        "role": "assistant",
                        "model": value["model"],
                        "content": [{"type": "text", "text": "ok"}],
                        "stop_reason": "end_turn",
                        "usage": {"input_tokens": 1, "output_tokens": 1}
                    }))
                }
            }),
        )
        .fallback(move |uri: axum::http::Uri| {
            let hits = fallback_hits.clone();
            async move {
                use axum::response::IntoResponse;
                hits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if uri.path().ends_with("/responses") {
                    (
                        [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
                        CODEX_SSE,
                    )
                        .into_response()
                } else {
                    "forwarded".into_response()
                }
            }
        });
    let (addr, stop, handle) = serve(upstream).await;
    (addr, hits, stop, handle)
}

const CODEX_SSE: &str = "event: response.created\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_d8\"}}\n\n\
event: response.output_item.done\ndata: {\"type\":\"response.output_item.done\",\"item\":{\"type\":\"message\",\"role\":\"assistant\",\"id\":\"msg_d8\",\"content\":[{\"type\":\"output_text\",\"text\":\"ok\"}]}}\n\n\
event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_d8\",\"usage\":{\"input_tokens\":4,\"output_tokens\":1,\"total_tokens\":5}}}\n\n";

fn hits_now(hits: &std::sync::atomic::AtomicUsize) -> usize {
    hits.load(std::sync::atomic::Ordering::SeqCst)
}

/// One lane-traced model request; `api_key` None sends no credential.
async fn model_request(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    api_key: Option<&str>,
    lane: &str,
    model: &str,
) -> u16 {
    let mut request = client
        .post(format!("http://{addr}/v1/messages"))
        .header("anthropic-version", "2023-06-01")
        .header("x-throttle-trace", lane)
        .header("x-throttle-lane-address", "@ws.data-plane")
        .header("x-throttle-lane-host", "rd-work")
        .json(&serde_json::json!({
            "model": model,
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hi"}]
        }));
    if let Some(api_key) = api_key {
        request = request.header("x-api-key", api_key);
    }
    request.send().await.unwrap().status().as_u16()
}

/// Every spelling of the lane bus a provider-side router must refuse with
/// `404 lane_bus_control_only` and never forward: the exact routes, the
/// trailing slash `/v1/lanes/*rest` cannot match, a doubled slash, a
/// percent-encoded segment and a typo'd route carrying message text.
const LANE_BUS_PROBES: &[(&str, &str)] = &[
    ("GET", "/v1/lanes/addresses"),
    ("GET", "/v1/lanes"),
    ("POST", "/v1/lanes/"),
    ("POST", "/v1/lanes/messages"),
    ("POST", "/v1/lanes/message"),
    ("GET", "/v1/lanes/messages/0123"),
    ("POST", "/v1/lanes/messages/0123/ack"),
    ("DELETE", "/v1/lanes/anything/else"),
    ("POST", "//v1/lanes/messages"),
    ("POST", "/v1//lanes/messages"),
    ("POST", "/v1/%6Canes/messages"),
];

async fn assert_lane_bus_refused(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    api_key: &str,
    shape: &str,
) {
    for (method, path) in LANE_BUS_PROBES {
        let response = client
            .request(method.parse().unwrap(), format!("http://{addr}{path}"))
            .header("x-api-key", api_key)
            .header("content-type", "application/json")
            .body(r#"{"to":"lanes/ws/x","from":"lanes/ws/y","text":"secret message text"}"#)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), 404, "{shape}: {method} {path}");
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(
            body["error"]["code"], "lane_bus_control_only",
            "{shape}: {path}"
        );
        assert_eq!(body["error"]["type"], "lane_bus");
    }
}

/// Dot-segment spellings that reqwest/url (WHATWG) resolve to `/v1/lanes/…`
/// on the way OUT of the forwarder (`format!("{upstream}{path}")`). A reqwest
/// client would normalize them before sending, so they are written as a raw
/// HTTP/1.1 request line.
const RAW_DOT_SEGMENT_PROBES: &[&str] = &[
    "/v1/./lanes/messages",
    "/v1/%2e/lanes/messages",
    "/v1/%2E%2E/v1/lanes/messages",
    "/v1/x/../lanes/messages",
    "/v1/x/%2e%2e/lanes/messages",
    "/./v1/lanes/addresses",
];

/// One raw HTTP/1.1 POST; returns (status, body).
async fn raw_post(addr: std::net::SocketAddr, path: &str, api_key: &str) -> (u16, String) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let body = r#"{"to":"lanes/ws/x","from":"lanes/ws/y","text":"secret message text"}"#;
    let request = format!(
        "POST {path} HTTP/1.1\r\nhost: {addr}\r\nx-api-key: {api_key}\r\n\
         anthropic-version: 2023-06-01\r\ncontent-type: application/json\r\n\
         content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    tokio::time::timeout(
        std::time::Duration::from_secs(10),
        stream.read_to_end(&mut response),
    )
    .await
    .expect("raw response within 10 s")
    .unwrap();
    let response = String::from_utf8_lossy(&response).into_owned();
    let status = response
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .unwrap_or(0);
    let body = response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body.to_owned())
        .unwrap_or_default();
    (status, body)
}

async fn assert_raw_lane_bus_refused(addr: std::net::SocketAddr, api_key: &str, shape: &str) {
    for path in RAW_DOT_SEGMENT_PROBES {
        let (status, body) = raw_post(addr, path, api_key).await;
        assert_eq!(status, 404, "{shape}: raw POST {path}: {body}");
        assert!(
            body.contains("\"lane_bus_control_only\""),
            "{shape}: raw POST {path}: {body}"
        );
    }
}

#[tokio::test]
async fn data_plane_get_v1_lanes_addresses_is_404_lane_bus_control_only_and_never_reaches_the_mock_upstream(
) {
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let zai_token = tokens.for_pool("zai").unwrap().to_owned();
    let install = tokens
        .reserved_capacity_install_authority()
        .local_authority_id()
        .to_owned();
    let remote_key = "lane-bus-data-plane-remote";
    let data_plane = |remote: Option<&str>| {
        let mut config = test_config(vec![test_account(
            "zai/main",
            throttle::provider::Provider::Zai,
            &format!("http://{upstream_addr}"),
        )]);
        config.server.remote_key = remote.map(str::to_owned);
        throttle::proxy::create_proxy_app_with_telemetry_and_tokens(
            config,
            throttle::state::StateStore::new_empty(),
            None,
            None,
            None,
            &Arc::new(throttle::proxy::Runtime::new()),
            &tokens,
            None,
            None,
        )
        .unwrap()
        .0
    };
    let (addr, stop, handle) = serve(data_plane(Some(remote_key))).await;
    let client = client();

    // Positive leg (H1 wiring through the REAL serve path): a lane-traced
    // model request with this listener's token reaches the mock upstream AND
    // lands in the registry under that token's client.
    let lane = trace(&format!("dp-{}", uuid::Uuid::new_v4().simple()));
    assert_eq!(
        model_request(&client, addr, Some(&zai_token), lane.as_str(), "glm-5.3").await,
        200
    );
    assert_eq!(hits_now(&hits), 1, "positive leg reached upstream");
    let row = LaneRegistry::global()
        .get(&lane)
        .expect("the serve path observed the lane trace");
    assert_eq!(row.harness, Harness::Zai);
    assert_eq!(row.address.as_deref(), Some("ws.data-plane"));
    assert_eq!(row.host.as_deref(), Some("rd-work"));
    assert_eq!(row.last_model.as_deref(), Some("glm-5.3"));
    let zai_client = format!("zai@{install}");
    let remote_client = format!("remote-key@{install}");
    assert_eq!(row.client_id, zai_client);
    let now = throttle::state::now_ms_pub();
    assert!(LaneRegistry::global().serves(&lane, &zai_client, now));
    assert!(
        !LaneRegistry::global().serves(&lane, &remote_client, now),
        "the remote key has not served this trace"
    );
    // Plan condition 2: the sender is the install-derived client token of
    // the requesting harness. A remote-key request carrying the SAME trace is
    // served upstream but joins no serving set and moves nothing; a trace
    // carried ONLY by the remote key is never registered.
    assert_eq!(
        model_request(&client, addr, Some(remote_key), lane.as_str(), "glm-5.3").await,
        200
    );
    let remote_only = trace(&format!("dp-remote-{}", uuid::Uuid::new_v4().simple()));
    assert_eq!(
        model_request(
            &client,
            addr,
            Some(remote_key),
            remote_only.as_str(),
            "glm-5.3"
        )
        .await,
        200
    );
    assert_eq!(hits_now(&hits), 3, "both remote-key requests were served");
    let row = LaneRegistry::global().get(&lane).unwrap();
    assert_eq!(
        row.client_id, zai_client,
        "a cross-client request moved the binding"
    );
    let now = throttle::state::now_ms_pub();
    assert!(
        !LaneRegistry::global().serves(&lane, &remote_client, now),
        "the remote key joined a serving set"
    );
    assert!(LaneRegistry::global().serves(&lane, &zai_client, now));
    assert!(
        LaneRegistry::global().get(&remote_only).is_none(),
        "a remote-key-only trace was registered"
    );
    // A non-lane trace is ignored (never refused, never registered).
    assert_eq!(
        model_request(&client, addr, Some(&zai_token), "lanes/ws/a/b", "glm-5.3").await,
        200
    );
    assert_eq!(hits_now(&hits), 4);

    // The data plane never serves or forwards the lane bus — including the
    // dot-segment spellings the forwarder's URL parser would resolve, sent
    // over a raw socket so no client normalizes them first.
    assert_lane_bus_refused(&client, addr, &zai_token, "split data plane").await;
    assert_raw_lane_bus_refused(addr, &zai_token, "split data plane").await;
    assert_eq!(
        hits_now(&hits),
        4,
        "no /v1/lanes request reached the provider"
    );
    let _ = stop.send(());
    handle.await.unwrap();

    // A default data plane (no remote key) serves only THIS listener's
    // managed token (VIBE-3916; before, it admitted token-less requests
    // `local_open` and served them): a token-less request, another pool's
    // token and an unknown key are refused 401, reach no upstream and
    // register no trace; the listener's own token is served and registers.
    let (addr, stop, handle) = serve(data_plane(None)).await;
    let claude_token = tokens.for_pool("claude").unwrap().to_owned();
    let tokenless = trace(&format!("dp-tokenless-{}", uuid::Uuid::new_v4().simple()));
    let foreign = trace(&format!("dp-foreign-{}", uuid::Uuid::new_v4().simple()));
    let owned = trace(&format!("dp-owned-{}", uuid::Uuid::new_v4().simple()));
    assert_eq!(
        model_request(&client, addr, None, tokenless.as_str(), "glm-5.3").await,
        401
    );
    assert_eq!(
        model_request(
            &client,
            addr,
            Some(&claude_token),
            foreign.as_str(),
            "glm-5.3"
        )
        .await,
        401
    );
    assert_eq!(
        model_request(
            &client,
            addr,
            Some("not-a-token"),
            foreign.as_str(),
            "glm-5.3"
        )
        .await,
        401
    );
    assert_eq!(hits_now(&hits), 4, "none of the three reached the upstream");
    assert!(
        LaneRegistry::global().get(&tokenless).is_none(),
        "a token-less request registered a trace"
    );
    assert!(
        LaneRegistry::global().get(&foreign).is_none(),
        "another pool's (or no managed) token registered a trace"
    );
    assert_eq!(
        model_request(&client, addr, Some(&zai_token), owned.as_str(), "glm-5.3").await,
        200
    );
    assert_eq!(
        LaneRegistry::global().get(&owned).unwrap().client_id,
        zai_client,
        "positive control: the managed token registers on the default data plane"
    );
    assert_lane_bus_refused(&client, addr, &zai_token, "default data plane").await;
    assert_raw_lane_bus_refused(addr, &zai_token, "default data plane").await;
    assert_eq!(hits_now(&hits), 5);
    let _ = stop.send(());
    handle.await.unwrap();

    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();
}

/// The combined single-port app keeps only the three exact control routes;
/// every other `/v1/lanes*` spelling falls to its provider fallback, which
/// must refuse it too.
#[tokio::test]
async fn combined_app_refuses_unrouted_lane_bus_paths_and_never_reaches_the_mock_upstream() {
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let claude_token = tokens.for_pool("claude").unwrap().to_owned();
    // The serve-loop characterization shape: a subscription OAuth account
    // whose upstream is the counting mock.
    let mut account = test_account(
        "claude-combined",
        throttle::provider::Provider::Anthropic,
        &format!("http://{upstream_addr}"),
    );
    account.plan_type = "pro".to_owned();
    account.credential = Some(throttle::credential::Credential::Oauth(
        throttle::oauth::OAuthCredential {
            email: None,
            access_token: "lane-bus-combined-oauth".into(),
            refresh_token: "lane-bus-combined-refresh".into(),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        },
    ));
    let mut config = test_config(vec![account]);
    config.server.upstream_url = format!("http://{upstream_addr}");
    config.server.host = "127.0.0.1".into();
    let (app, _credentials, _telemetry) = throttle::proxy::create_app_with_state_and_tokens(
        config,
        throttle::state::StateStore::new_empty(),
        None,
        &tokens,
    )
    .unwrap();
    let (addr, stop, handle) = serve(app).await;
    let client = client();
    // Positive control: the combined app's provider fallback really reaches
    // this upstream.
    let lane = trace(&format!("combined-{}", uuid::Uuid::new_v4().simple()));
    assert_eq!(
        model_request(
            &client,
            addr,
            Some(&claude_token),
            lane.as_str(),
            "claude-opus-5"
        )
        .await,
        200
    );
    assert_eq!(hits_now(&hits), 1, "positive control reached upstream");
    // Unrouted lane-bus spellings: refused, never forwarded. (The three
    // routed control paths answer through the lane-bus auth instead.)
    for (method, path) in LANE_BUS_PROBES {
        let routed = matches!(
            (*method, *path),
            ("GET", "/v1/lanes/addresses")
                | ("POST", "/v1/lanes/messages")
                | ("POST", "/v1/lanes/messages/0123/ack")
        );
        let response = client
            .request(method.parse().unwrap(), format!("http://{addr}{path}"))
            .header("x-api-key", &claude_token)
            .header("content-type", "application/json")
            .body(r#"{"to":"lanes/ws/x","from":"lanes/ws/y","text":"secret message text"}"#)
            .send()
            .await
            .unwrap();
        let status = response.status().as_u16();
        if routed {
            assert_ne!(status, 404, "combined: routed {method} {path}");
            continue;
        }
        assert_eq!(status, 404, "combined: {method} {path}");
        let body: serde_json::Value = response.json().await.unwrap();
        assert_eq!(
            body["error"]["code"], "lane_bus_control_only",
            "combined: {path}"
        );
    }
    assert_raw_lane_bus_refused(addr, &claude_token, "combined app").await;
    assert_eq!(
        hits_now(&hits),
        1,
        "no /v1/lanes request reached the provider"
    );
    let _ = stop.send(());
    handle.await.unwrap();
    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();
}

// ── Coordinator → fleet-admin routing at bus ingress (plan L2b) ─────────────

/// An inbox that accepts every message, so that on a tree whose inbox is
/// real the only refusals left are the routing and sender rules under test.
struct AcceptingInbox;

impl throttle::lane_bus::LaneMessageStore for AcceptingInbox {
    fn queue(
        &self,
        req: throttle::lane_bus::QueueRequest<'_>,
    ) -> Result<throttle::lane_bus::MessageMeta, throttle::lane_bus::InboxError> {
        Ok(throttle::lane_bus::MessageMeta {
            id: throttle::lane_bus::MessageId::mint(),
            from: req.from.as_str().to_owned(),
            to: req.to.as_str().to_owned(),
            state: throttle::lane_bus::MessageState::Queued,
            queued_at: req.now_ms,
            expires_at: req.now_ms + req.ttl_s * 1_000,
            delivered_at: None,
            acked_at: None,
            text_bytes: req.text.len(),
            text: None,
        })
    }

    fn list(
        &self,
        _to: &LaneTrace,
        _include_text: bool,
        _limit: usize,
        _now_ms: u64,
    ) -> Result<Vec<throttle::lane_bus::MessageMeta>, throttle::lane_bus::InboxError> {
        Ok(Vec::new())
    }

    fn pending(
        &self,
        _to: &LaneTrace,
        _max_messages: usize,
        _max_bytes: usize,
        _now_ms: u64,
    ) -> Result<throttle::lane_bus::PendingBatch, throttle::lane_bus::InboxError> {
        Ok(throttle::lane_bus::PendingBatch::default())
    }

    fn has_pending(&self, _to: &LaneTrace) -> bool {
        false
    }

    fn mark_delivered(
        &self,
        _ids: &[throttle::lane_bus::MessageId],
        _now_ms: u64,
    ) -> Result<usize, throttle::lane_bus::InboxError> {
        Ok(0)
    }

    fn ack(
        &self,
        _id: &throttle::lane_bus::MessageId,
        _caller: &LaneTrace,
        _now_ms: u64,
    ) -> Result<throttle::lane_bus::MessageMeta, throttle::lane_bus::InboxError> {
        Err(throttle::lane_bus::InboxError::NotFound)
    }

    fn expire(&self, _now_ms: u64) -> Result<usize, throttle::lane_bus::InboxError> {
        Ok(0)
    }

    fn metrics(&self) -> throttle::lane_bus::InboxMetrics {
        throttle::lane_bus::InboxMetrics::default()
    }
}

/// Plan L2b and its ingress correction ("Coordinator/fleet policy must also
/// hold at direct bus ingress"): a lane that bypasses Lanes and POSTs to the
/// fleet admin's trace with its OWN trace is refused `403
/// lane_use_coordinator` naming its board's coordinator; the coordinator
/// itself, and every other route, pass the rule. Through the REAL control
/// router and lane-bus auth. On the composed tree (lane B's inbox) this test
/// stays red until `post_message` applies `LaneRegistry::routing_refusal`
/// after its sender rule.
/// Tests that install the process-wide role authority on
/// `LaneRegistry::global()` take this lock so they never see each other's
/// roles.
async fn roles_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static ROLES: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    ROLES
        .get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

/// Resets the process-wide role authority (no trust anchor) and the global
/// registry's roles (none) when dropped — also when the holding test panics.
/// `roles_lock` is a tokio mutex, which a panic does not poison, so without
/// this a failed assertion while the authority is anchored would hand the
/// next holder `503 lane_roles_unavailable` on every message route and hide
/// the original failure. Take it right after `roles_lock()`: locals drop in
/// reverse order, so the reset runs while the lock is still held.
struct GlobalRolesReset;

impl Drop for GlobalRolesReset {
    fn drop(&mut self) {
        let _ = throttle::lane_bus::roles::authority().configure(
            LaneRegistry::global(),
            None,
            None,
            throttle::state::now_ms_pub(),
        );
        LaneRegistry::global().set_roles(throttle::lane_bus::registry::LaneRoles::default());
    }
}

/// A fresh board name, and the trace Lanes stamps for its lane `<slug>`:
/// `lanes/<board>/<board>--<slug>` (lane ids keep their board prefix, so the
/// lane Lanes addresses as `@<board>.<slug>` carries this trace).
fn fresh_board(label: &str) -> String {
    format!(
        "{label}-{}",
        &uuid::Uuid::new_v4().simple().to_string()[..12]
    )
}

fn board_lane(board: &str, slug: &str) -> LaneTrace {
    LaneTrace::parse(&format!("lanes/{board}/{board}--{slug}")).unwrap()
}

#[tokio::test]
async fn coordinator_routing_is_enforced_at_bus_ingress() {
    use throttle::lane_bus::registry::LaneRoles;

    let _roles = roles_lock().await;
    let _ = throttle::lane_bus::install_inbox_store(Box::new(AcceptingInbox));
    let (_scratch, tokens) = test_tokens();
    let install = tokens
        .reserved_capacity_install_authority()
        .local_authority_id()
        .to_owned();
    let claude = tokens.for_pool("claude").unwrap().to_owned();
    let board = fresh_board("ingress");
    let fleet_board = format!("{board}-fleet");
    let lane = |slug: &str| board_lane(&board, slug);
    let admin = board_lane(&fleet_board, "fleet");
    let (coordinator, worker, unserved) = (lane("coordinator"), lane("worker"), lane("unserved"));
    let registry = LaneRegistry::global();
    let roles = LaneRoles::parse(
        Some(admin.as_str()),
        &[(board.clone(), coordinator.as_str().to_owned())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    assert!(
        roles.shape_warnings().is_empty(),
        "the traces Lanes stamps raise no warning: {:?}",
        roles.shape_warnings()
    );
    registry.set_roles(roles);
    let now = throttle::state::now_ms_pub();
    let coordinator_address = format!("@{board}.coordinator");
    for (trace, address) in [
        (&admin, None),
        (&coordinator, Some(coordinator_address.as_str())),
        (&worker, None),
    ] {
        registry.observe(RegistryObservation {
            trace,
            pool: "claude",
            install_authority: &install,
            harness: Harness::Claude,
            model: "claude-opus-5",
            address,
            host: None,
            now_ms: now,
        });
    }
    let app = throttle::proxy::create_control_app_with_tokens(
        test_config(vec![test_account(
            "lane-bus-ingress-account",
            throttle::provider::Provider::Anthropic,
            "http://127.0.0.1:9",
        )]),
        throttle::state::StateStore::new_empty(),
        &Arc::new(throttle::proxy::Runtime::new()),
        &tokens,
    )
    .unwrap();
    let (addr, stop, handle) = serve(app).await;
    let client = client();
    let post = |from: &LaneTrace, to: &LaneTrace| {
        let request = client
            .post(format!("http://{addr}/v1/lanes/messages"))
            .header("x-api-key", &claude)
            .json(&serde_json::json!({
                "from": from.as_str(),
                "to": to.as_str(),
                "text": "fleet/infra need",
            }));
        async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            let body: serde_json::Value = response.json().await.unwrap_or_default();
            (status, body)
        }
    };

    // A worker straight to the fleet admin: refused at ingress.
    let (status, body) = post(&worker, &admin).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(body["error"]["type"], "lane_bus");
    assert_eq!(body["error"]["code"], "lane_use_coordinator");
    let message = body["error"]["message"].as_str().unwrap();
    assert!(
        message.contains(coordinator.as_str()) && message.contains(&coordinator_address),
        "the refusal names the board's coordinator: {message}"
    );
    // The coordinator to the fleet admin, and a worker to its coordinator:
    // the routing rule admits both (the inbox answers what it answers).
    for (from, to) in [(&coordinator, &admin), (&worker, &coordinator)] {
        let (status, body) = post(from, to).await;
        assert_ne!(
            body["error"]["code"],
            "lane_use_coordinator",
            "{} -> {} refused by the routing rule",
            from.as_str(),
            to.as_str()
        );
        assert!(status == 202 || status == 503, "{status} {body}");
    }
    // A `from` this client never served is the sender rule's to refuse, never
    // a routing answer that would leak the board's coordinator.
    let (_, body) = post(&unserved, &admin).await;
    assert_ne!(body["error"]["code"], "lane_use_coordinator", "{body}");

    // The registry projects each lane's role.
    let response = client
        .get(format!(
            "http://{addr}/v1/lanes/addresses?since=600&limit=2000"
        ))
        .header("x-api-key", &claude)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let page: serde_json::Value = response.json().await.unwrap();
    let role_of = |trace: &LaneTrace| {
        page["addresses"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["trace"] == trace.as_str())
            .map(|row| row["role"].clone())
            .unwrap_or_else(|| panic!("{} missing from the page", trace.as_str()))
    };
    assert_eq!(role_of(&admin), "fleet-admin");
    assert_eq!(role_of(&coordinator), "coordinator");
    assert!(role_of(&worker).is_null());
    registry.set_roles(LaneRoles::default());
    let _ = stop.send(());
    handle.await.unwrap();
}

/// The exact request Lanes' T2 client sends today (`lane_core.bus_post` on
/// `wave/lanes-w15-part2`, PR #544): `POST <ANTHROPIC_BASE_URL>/v1/lanes/messages`
/// with `authorization: Bearer <ANTHROPIC_API_KEY>` (the Claude token, for
/// every lane), the sender only in `x-throttle-trace`, and the body
/// `{to, text, ttl_s}`. Pinned against both halves of Throttle's contract so
/// neither side can drift silently (cross-lane obligation BEY-6869):
///
/// 1. `ANTHROPIC_BASE_URL` is the Claude DATA plane, which answers every
///    `/v1/lanes*` with `404 lane_bus_control_only` and forwards nothing.
/// 2. On the control listener the sender is the body's `from`, never a
///    header: the request as sent is not admitted, and the coordinator rule
///    never sees it.
/// 3. With `from` added AND the sending lane's own harness token, the sender
///    rule admits it (the coordinator rule then refuses a worker → fleet
///    admin). A Codex lane presenting the Claude token — what `bus_post`
///    sends for every lane — is not a sender of its own trace.
#[tokio::test]
async fn lanes_bus_post_needs_the_control_listener_a_body_from_and_its_own_harness_token() {
    use throttle::lane_bus::registry::LaneRoles;

    let _roles = roles_lock().await;
    let _ = throttle::lane_bus::install_inbox_store(Box::new(AcceptingInbox));
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let install = tokens
        .reserved_capacity_install_authority()
        .local_authority_id()
        .to_owned();
    let claude = tokens.for_pool("claude").unwrap().to_owned();
    let codex = tokens.for_pool("codex").unwrap().to_owned();
    let board = fresh_board("buspost");
    let admin = board_lane(&format!("{board}-fleet"), "fleet");
    let coordinator = board_lane(&board, "coordinator");
    let worker = board_lane(&board, "worker");
    let codex_worker = board_lane(&board, "codex-worker");
    let registry = LaneRegistry::global();
    registry.set_roles(
        LaneRoles::parse(
            Some(admin.as_str()),
            &[(board.clone(), coordinator.as_str().to_owned())]
                .into_iter()
                .collect(),
        )
        .unwrap(),
    );
    let now = throttle::state::now_ms_pub();
    for (trace, pool, harness) in [
        (&admin, "claude", Harness::Claude),
        (&coordinator, "claude", Harness::Claude),
        (&worker, "claude", Harness::Claude),
        (&codex_worker, "codex", Harness::Codex),
    ] {
        registry.observe(RegistryObservation {
            trace,
            pool,
            install_authority: &install,
            harness,
            model: "m",
            address: None,
            host: None,
            now_ms: now,
        });
    }
    let client = client();
    // `bus_post` verbatim: headers, body keys and their order.
    let bus_post = |base: String, token: &str, sender: &LaneTrace, body: serde_json::Value| {
        let request = client
            .post(format!("{}/v1/lanes/messages", base.trim_end_matches('/')))
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("x-throttle-trace", sender.as_str())
            .body(body.to_string());
        async move {
            let response = request.send().await.unwrap();
            let status = response.status().as_u16();
            let body: serde_json::Value = response.json().await.unwrap_or_default();
            (status, body)
        }
    };
    let as_sent = |to: &LaneTrace| serde_json::json!({"to": to.as_str(), "text": "fleet/infra need", "ttl_s": 3600});
    let with_from = |from: &LaneTrace, to: &LaneTrace| {
        let mut body = as_sent(to);
        body["from"] = serde_json::Value::from(from.as_str());
        body
    };

    // 1. The Claude data plane (what ANTHROPIC_BASE_URL names).
    let data_plane = throttle::proxy::create_proxy_app_with_telemetry_and_tokens(
        test_config(vec![test_account(
            "lane-bus-post-claude",
            throttle::provider::Provider::Anthropic,
            &format!("http://{upstream_addr}"),
        )]),
        throttle::state::StateStore::new_empty(),
        None,
        None,
        None,
        &Arc::new(throttle::proxy::Runtime::new()),
        &tokens,
        None,
        None,
    )
    .unwrap()
    .0;
    let (data_addr, data_stop, data_handle) = serve(data_plane).await;
    for body in [as_sent(&admin), with_from(&worker, &admin)] {
        let (status, answer) =
            bus_post(format!("http://{data_addr}"), &claude, &worker, body).await;
        assert_eq!(status, 404, "the data plane is not the bus: {answer}");
        assert_eq!(answer["error"]["code"], "lane_bus_control_only");
    }
    assert_eq!(hits_now(&hits), 0, "a lane message reached the provider");

    // 2./3. The control listener.
    let control = throttle::proxy::create_control_app_with_tokens(
        test_config(vec![test_account(
            "lane-bus-post-control",
            throttle::provider::Provider::Anthropic,
            "http://127.0.0.1:9",
        )]),
        throttle::state::StateStore::new_empty(),
        &Arc::new(throttle::proxy::Runtime::new()),
        &tokens,
    )
    .unwrap();
    let (addr, stop, handle) = serve(control).await;
    let base = format!("http://{addr}");
    // As sent (no `from`): the trace header names no sender.
    let (status, answer) = bus_post(base.clone(), &claude, &worker, as_sent(&admin)).await;
    assert_ne!(status, 202, "a header-only sender was admitted: {answer}");
    assert_eq!(answer["error"]["type"], "lane_bus", "{answer}");
    assert_ne!(
        answer["error"]["code"], "lane_use_coordinator",
        "the routing rule ran on a sender the bus never authenticated: {answer}"
    );
    // `from` in the body + the lane's own token: admitted, so the
    // coordinator rule runs.
    let (status, answer) =
        bus_post(base.clone(), &claude, &worker, with_from(&worker, &admin)).await;
    assert_eq!(status, 403, "{answer}");
    assert_eq!(answer["error"]["code"], "lane_use_coordinator");
    let (status, answer) = bus_post(
        base.clone(),
        &claude,
        &coordinator,
        with_from(&coordinator, &admin),
    )
    .await;
    assert_ne!(answer["error"]["code"], "lane_use_coordinator", "{answer}");
    assert!(status == 202 || status == 503, "{status} {answer}");
    // A Codex lane: its own token is its sender identity ...
    let (status, answer) = bus_post(
        base.clone(),
        &codex,
        &codex_worker,
        with_from(&codex_worker, &admin),
    )
    .await;
    assert_eq!(status, 403, "{answer}");
    assert_eq!(answer["error"]["code"], "lane_use_coordinator");
    // ... and the Claude token `bus_post` presents for it is not.
    let (status, answer) = bus_post(
        base.clone(),
        &claude,
        &codex_worker,
        with_from(&codex_worker, &admin),
    )
    .await;
    assert_ne!(status, 202, "{answer}");
    assert_ne!(
        answer["error"]["code"], "lane_use_coordinator",
        "a Codex trace was admitted for the Claude token: {answer}"
    );

    registry.set_roles(LaneRoles::default());
    let _ = stop.send(());
    handle.await.unwrap();
    let _ = data_stop.send(());
    data_handle.await.unwrap();
    assert_eq!(hits_now(&hits), 0, "a lane message reached the provider");
    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();
}

// ── T1 recipe metadata: address and host on the wire (lanes2 D8, BEY-6870) ──

/// The lines a Lanes recipe exports in Claude Code's
/// `ANTHROPIC_CUSTOM_HEADERS`: one `Name: value` per line, the trace first,
/// then the display metadata the recipe stamps. That Kimi Code's
/// `KIMI_CODE_CUSTOM_HEADERS` and Muse Code's `MUSE_CUSTOM_HEADERS` accept
/// several lines the same way is INFERRED from Claude Code's format, not
/// measured: only a single `x-throttle-trace` line is measured for either.
fn recipe_lines(lane: &LaneTrace, address: Option<&str>, host: Option<&str>) -> String {
    let mut lines = vec![format!("x-throttle-trace: {}", lane.as_str())];
    if let Some(address) = address {
        lines.push(format!("x-throttle-lane-address: {address}"));
    }
    if let Some(host) = host {
        lines.push(format!("x-throttle-lane-host: {host}"));
    }
    lines.join("\n")
}

/// The HTTP headers a harness sends for one custom-header variable: one
/// header per `Name: value` line, name and value trimmed.
fn recipe_headers(custom_headers: &str) -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();
    for line in custom_headers.lines() {
        let (name, value) = line
            .split_once(':')
            .expect("a recipe header line is `Name: value`");
        headers.insert(
            reqwest::header::HeaderName::from_bytes(name.trim().as_bytes()).unwrap(),
            reqwest::header::HeaderValue::from_str(value.trim()).unwrap(),
        );
    }
    headers
}

/// The combined single-port app over one subscription OAuth account whose
/// upstream is the counting mock (the serve-loop characterization shape of
/// `combined_app_refuses_unrouted_lane_bus_paths_and_never_reaches_the_mock_upstream`):
/// its Claude listener runs the REAL serve-path observation and its control
/// routes answer the REAL `GET /v1/lanes/addresses`, both over
/// `LaneRegistry::global()`.
fn claude_combined_app(
    upstream: std::net::SocketAddr,
    tokens: &throttle_base::ManagedLocalClientTokens,
    name: &str,
) -> axum::Router {
    let mut account = test_account(
        name,
        throttle::provider::Provider::Anthropic,
        &format!("http://{upstream}"),
    );
    account.plan_type = "pro".to_owned();
    account.credential = Some(throttle::credential::Credential::Oauth(
        throttle::oauth::OAuthCredential {
            email: None,
            access_token: format!("{name}-oauth"),
            refresh_token: format!("{name}-refresh"),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: None,
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        },
    ));
    let mut config = test_config(vec![account]);
    config.server.upstream_url = format!("http://{upstream}");
    config.server.host = "127.0.0.1".into();
    let (app, _credentials, _telemetry) = throttle::proxy::create_app_with_state_and_tokens(
        config,
        throttle::state::StateStore::new_empty(),
        None,
        tokens,
    )
    .unwrap();
    app
}

/// One Claude Code model request carrying exactly the headers of
/// `custom_headers` (plus the session header Claude Code always sends).
async fn recipe_request(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    token: &str,
    custom_headers: &str,
) -> u16 {
    client
        .post(format!("http://{addr}/v1/messages"))
        .header("anthropic-version", "2023-06-01")
        .header("x-api-key", token)
        .header("x-claude-code-session-id", "d8-recipe-session")
        .headers(recipe_headers(custom_headers))
        .json(&serde_json::json!({
            "model": "claude-opus-5",
            "max_tokens": 8,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// Every row `GET /v1/lanes/addresses` returns (the last ten minutes, one
/// full page), as wire JSON objects.
async fn wire_rows(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    token: &str,
) -> Vec<serde_json::Map<String, serde_json::Value>> {
    let response = client
        .get(format!(
            "http://{addr}/v1/lanes/addresses?since=600&limit={ADDRESSES_MAX_LIMIT}"
        ))
        .header("x-api-key", token)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    let page: serde_json::Value = response.json().await.unwrap();
    assert!(
        page["next_after"].is_null(),
        "the page holds every recent row"
    );
    page["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row.as_object().unwrap().clone())
        .collect()
}

fn wire_row<'a>(
    rows: &'a [serde_json::Map<String, serde_json::Value>],
    lane: &LaneTrace,
) -> &'a serde_json::Map<String, serde_json::Value> {
    rows.iter()
        .find(|row| row["trace"] == lane.as_str())
        .unwrap_or_else(|| panic!("{} missing from GET /v1/lanes/addresses", lane.as_str()))
}

/// The T1 recipe contract, Throttle's half (BEY-6870): a Lanes recipe stamps
/// `x-throttle-lane-address: @<board>.<slug>` and `x-throttle-lane-host:
/// <host>` beside its trace, and the lane's `GET /v1/lanes/addresses` row
/// carries both — through the REAL serve-path observation and the REAL
/// control route of one combined app. A later request without the headers
/// never clears them, a changed value replaces the old one, and the address
/// stays display metadata: a second lane stamping the same address is its
/// own row.
#[tokio::test]
async fn recipe_stamped_address_and_host_reach_get_v1_lanes_addresses() {
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let claude = tokens.for_pool("claude").unwrap().to_owned();
    let (addr, stop, handle) = serve(claude_combined_app(
        upstream_addr,
        &tokens,
        "lane-bus-d8-recipe",
    ))
    .await;
    let client = client();
    let board = fresh_board("recipe");
    let lane = board_lane(&board, "worker");
    let address = format!("@{board}.worker");

    let stamped = recipe_lines(&lane, Some(&address), Some("rd-work"));
    assert_eq!(recipe_request(&client, addr, &claude, &stamped).await, 200);
    assert_eq!(hits_now(&hits), 1, "the recipe request reached upstream");
    let rows = wire_rows(&client, addr, &claude).await;
    let row = wire_row(&rows, &lane);
    assert_eq!(
        row["address"],
        format!("{board}.worker"),
        "the recipe's x-throttle-lane-address did not reach the row: {row:?}"
    );
    assert_eq!(
        row["host"], "rd-work",
        "the recipe's x-throttle-lane-host did not reach the row: {row:?}"
    );
    assert_eq!(row["harness"], "claude");

    // A request that carries the trace alone (an older recipe, a harness
    // that cannot stamp the metadata) never clears what was stamped.
    let trace_only = recipe_lines(&lane, None, None);
    assert_eq!(
        recipe_request(&client, addr, &claude, &trace_only).await,
        200
    );
    let rows = wire_rows(&client, addr, &claude).await;
    let row = wire_row(&rows, &lane);
    assert_eq!(row["address"], format!("{board}.worker"), "{row:?}");
    assert_eq!(row["host"], "rd-work", "{row:?}");

    // A re-stamped address (a board-manifest alias) and a moved host replace
    // the old values on the first request that carries them.
    let alias = format!("@{board}.reviewer");
    let moved = recipe_lines(&lane, Some(&alias), Some("rd-personal"));
    assert_eq!(recipe_request(&client, addr, &claude, &moved).await, 200);
    let rows = wire_rows(&client, addr, &claude).await;
    let row = wire_row(&rows, &lane);
    assert_eq!(row["address"], format!("{board}.reviewer"), "{row:?}");
    assert_eq!(row["host"], "rd-personal", "{row:?}");

    // Display metadata, never identity: a second trace stamping the same
    // address is a second row, and the first keeps its own.
    let twin = board_lane(&board, "twin");
    let twin_lines = recipe_lines(&twin, Some(&alias), Some("rd-work"));
    assert_eq!(
        recipe_request(&client, addr, &claude, &twin_lines).await,
        200
    );
    let rows = wire_rows(&client, addr, &claude).await;
    assert_eq!(
        wire_row(&rows, &twin)["address"],
        format!("{board}.reviewer")
    );
    assert_eq!(wire_row(&rows, &twin)["host"], "rd-work");
    assert_eq!(wire_row(&rows, &lane)["host"], "rd-personal");
    assert_eq!(
        rows.iter()
            .filter(|row| row["address"] == format!("{board}.reviewer"))
            .count(),
        2,
        "two traces, one address, two rows"
    );
    assert_eq!(hits_now(&hits), 4);

    let _ = stop.send(());
    handle.await.unwrap();
    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();
}

/// A lane whose recipe stamps neither header (every Lanes recipe on
/// tools-e2e today) reads `"address": null` and `"host": null` on the wire —
/// the keys present, the values null — and keeps them null: Throttle never
/// derives an address from the trace or borrows a neighbour's, and an
/// invalid or over-long value is dropped, not stored. The durable copy
/// writes SQL NULL and a restarted registry restores null.
#[tokio::test]
async fn a_lane_that_stamps_no_address_or_host_stays_null_on_the_wire_and_across_a_restart() {
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let claude = tokens.for_pool("claude").unwrap().to_owned();
    let (addr, stop, handle) = serve(claude_combined_app(
        upstream_addr,
        &tokens,
        "lane-bus-d8-null",
    ))
    .await;
    let client = client();
    let board = fresh_board("nullmeta");
    let bare = board_lane(&board, "bare");
    let invalid = board_lane(&board, "invalid");
    let sibling = board_lane(&board, "sibling");
    let too_long = format!("@{}", "a".repeat(LANE_ADDRESS_MAX_BYTES + 1));
    let too_long_host = "h".repeat(LANE_HOST_MAX_BYTES + 1);
    let sibling_address = format!("@{board}.sibling");
    for lines in [
        recipe_lines(&sibling, Some(&sibling_address), Some("rd-work")),
        recipe_lines(&bare, None, None),
        recipe_lines(&bare, None, None),
        recipe_lines(
            &invalid,
            Some(&format!("@{board}/../bare")),
            Some("rd work"),
        ),
        recipe_lines(&invalid, Some(&too_long), Some(&too_long_host)),
    ] {
        assert_eq!(recipe_request(&client, addr, &claude, &lines).await, 200);
    }
    assert_eq!(hits_now(&hits), 5, "every request was served");
    let rows = wire_rows(&client, addr, &claude).await;
    for lane in [&bare, &invalid] {
        let row = wire_row(&rows, lane);
        assert!(
            row.get("address").is_some_and(serde_json::Value::is_null),
            "{}: a lane that stamped no valid address must read null, never one derived \
             from its trace: {row:?}",
            lane.as_str()
        );
        assert!(
            row.get("host").is_some_and(serde_json::Value::is_null),
            "{}: a lane that stamped no valid host must read null: {row:?}",
            lane.as_str()
        );
    }
    // Positive control: the same serve path does carry a stamped value.
    let row = wire_row(&rows, &sibling);
    assert_eq!(row["address"], format!("{board}.sibling"), "{row:?}");
    assert_eq!(row["host"], "rd-work", "{row:?}");
    let _ = stop.send(());
    handle.await.unwrap();
    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();

    // The durable copy: a null row is written as SQL NULL (not '' and not a
    // derived address) and a restarted registry restores it as null.
    let dir = temp_dir("null-metadata");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    let writer = LaneRegistry::new();
    let (bare, stamped) = (trace("it--bare"), trace("it--stamped"));
    observe_full(
        &writer,
        &bare,
        "claude",
        Harness::Claude,
        "claude-opus-5",
        None,
        None,
        now - 2,
    );
    observe_full(
        &writer,
        &stamped,
        "claude",
        Harness::Claude,
        "claude-opus-5",
        Some("@it.stamped"),
        Some("rd-work"),
        now - 1,
    );
    assert_eq!(drain(&writer, &host, now), 2);
    let stored = |lane: &LaneTrace| -> (Option<String>, Option<String>) {
        raw(&dir)
            .query_row(
                "SELECT address, host FROM lane_addresses WHERE trace = ?1",
                [lane.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    };
    assert_eq!(stored(&bare), (None, None), "null is stored as SQL NULL");
    assert_eq!(
        stored(&stamped),
        (Some("it.stamped".to_owned()), Some("rd-work".to_owned()))
    );
    drop(host);
    let host = open_host(&dir, now);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, now).unwrap(), 2);
    let restored = reader.get(&bare).unwrap();
    assert_eq!((restored.address, restored.host), (None, None));
    let restored = reader.get(&stamped).unwrap();
    assert_eq!(restored.address.as_deref(), Some("it.stamped"));
    assert_eq!(restored.host.as_deref(), Some("rd-work"));
    assert!(!host.faulted());
}

/// Carrying address and host leaves every registry bound as it was: at most
/// `REGISTRY_CAP` (10 000) rows, least recently seen evicted first; a row
/// unseen for `REGISTRY_TTL_MS` (7 d) expires; the resident projection pages
/// at most `ADDRESSES_MAX_LIMIT` rows; the ETag moves only on a wire-visible
/// change; and each display value is kept whole up to 64 bytes and dropped
/// beyond, never truncated. Every trace stamps the SAME address and host, so
/// a registry that keyed or deduplicated on them would show here too.
#[test]
fn address_and_host_metadata_leave_the_registry_bounds_unchanged() {
    assert_eq!(
        (
            REGISTRY_CAP,
            REGISTRY_TTL_MS,
            LANE_ADDRESS_MAX_BYTES,
            LANE_HOST_MAX_BYTES,
            ADDRESSES_MAX_LIMIT,
            ADDRESSES_MAX_SINCE_S,
        ),
        (10_000, 7 * 86_400_000, 64, 64, 2_000, 604_800),
        "a registry bound moved"
    );
    const OVER: usize = 64;
    let stamp = |registry: &LaneRegistry, lane: &LaneTrace, address: &str, now_ms: u64| {
        observe_full(
            registry,
            lane,
            "claude",
            Harness::Claude,
            "claude-opus-5",
            Some(address),
            Some("rd-work"),
            now_ms,
        );
    };
    let registry = LaneRegistry::new();
    for index in 0..REGISTRY_CAP + OVER {
        stamp(
            &registry,
            &trace(&format!("bound-{index}")),
            "@it.shared",
            DAY0 + index as u64,
        );
    }
    let metrics = registry.metrics();
    assert_eq!(
        metrics.rows as usize,
        REGISTRY_CAP,
        "unbounded registry: {} rows resident after {} distinct stamped traces (cap {REGISTRY_CAP})",
        metrics.rows,
        REGISTRY_CAP + OVER
    );
    assert_eq!(metrics.evicted as usize, OVER);
    for index in 0..OVER {
        assert!(
            registry.get(&trace(&format!("bound-{index}"))).is_none(),
            "LRU: the least recently seen row bound-{index} was kept"
        );
    }
    let newest = registry
        .get(&trace(&format!("bound-{}", REGISTRY_CAP + OVER - 1)))
        .unwrap();
    assert_eq!(newest.address.as_deref(), Some("it.shared"));
    assert_eq!(newest.host.as_deref(), Some("rd-work"));

    // The resident projection pages exactly the cap, ≤ 2 000 rows a page,
    // every row carrying its metadata.
    let now = DAY0 + (REGISTRY_CAP + OVER) as u64;
    let (mut after, mut seen, mut pages) = (None::<String>, 0usize, 0usize);
    loop {
        let page = match registry.snapshot(
            &AddressesQuery {
                since_s: ADDRESSES_MAX_SINCE_S,
                limit: ADDRESSES_MAX_LIMIT,
                after: after.clone(),
                if_none_match: None,
            },
            now,
        ) {
            AddressesOutcome::Page(page) => page,
            AddressesOutcome::NotModified { .. } => panic!("unconditional page answered 304"),
        };
        assert!(page.addresses.len() <= ADDRESSES_MAX_LIMIT);
        assert!(page.addresses.iter().all(|row| {
            row.address.as_deref() == Some("it.shared") && row.host.as_deref() == Some("rd-work")
        }));
        seen += page.addresses.len();
        pages += 1;
        assert!(pages <= REGISTRY_CAP.div_ceil(ADDRESSES_MAX_LIMIT));
        match page.next_after {
            Some(next) => after = Some(next),
            None => break,
        }
    }
    assert_eq!(seen, REGISTRY_CAP);
    assert_eq!(pages, REGISTRY_CAP.div_ceil(ADDRESSES_MAX_LIMIT));

    // ETag: re-stamping the same values is no wire-visible change (304); a
    // new address is (200, carrying it).
    let newest_trace = trace(&format!("bound-{}", REGISTRY_CAP + OVER - 1));
    let conditional = |if_none_match: Option<String>, now_ms: u64| {
        registry.snapshot(
            &AddressesQuery {
                since_s: ADDRESSES_MAX_SINCE_S,
                limit: 1,
                after: None,
                if_none_match,
            },
            now_ms,
        )
    };
    let tag = match conditional(None, now) {
        AddressesOutcome::Page(page) => page.etag,
        AddressesOutcome::NotModified { .. } => panic!("unconditional page answered 304"),
    };
    stamp(&registry, &newest_trace, "@it.shared", now + 1);
    assert!(
        matches!(
            conditional(Some(tag.clone()), now + 1),
            AddressesOutcome::NotModified { .. }
        ),
        "an unchanged re-stamp moved the ETag"
    );
    stamp(&registry, &newest_trace, "@it.moved", now + 2);
    match conditional(Some(tag), now + 2) {
        AddressesOutcome::Page(page) => {
            assert_eq!(page.addresses[0].trace, newest_trace.as_str());
            assert_eq!(page.addresses[0].address.as_deref(), Some("it.moved"));
        }
        AddressesOutcome::NotModified { .. } => panic!("a changed address answered 304"),
    }
    assert_eq!(registry.metrics().rows as usize, REGISTRY_CAP);

    // Each display value: whole up to 64 bytes, dropped (null) beyond.
    let small = LaneRegistry::new();
    let exact = "a".repeat(LANE_ADDRESS_MAX_BYTES);
    let exact_host = "h".repeat(LANE_HOST_MAX_BYTES);
    let long = "a".repeat(LANE_ADDRESS_MAX_BYTES + 1);
    let long_host = "h".repeat(LANE_HOST_MAX_BYTES + 1);
    for (lane, address, host) in [
        ("exact", exact.as_str(), exact_host.as_str()),
        ("long", long.as_str(), long_host.as_str()),
    ] {
        observe_full(
            &small,
            &trace(lane),
            "claude",
            Harness::Claude,
            "claude-opus-5",
            Some(address),
            Some(host),
            DAY0,
        );
    }
    let row = small.get(&trace("exact")).unwrap();
    assert_eq!(row.address.as_deref(), Some(exact.as_str()));
    assert_eq!(row.host.as_deref(), Some(exact_host.as_str()));
    let row = small.get(&trace("long")).unwrap();
    assert_eq!((row.address, row.host), (None, None), "never truncated");

    // TTL: a stamped row unseen for 7 days leaves at the next observation.
    let ttl = LaneRegistry::new();
    stamp(&ttl, &trace("ttl-silent"), "@it.silent", DAY0);
    stamp(&ttl, &trace("ttl-busy"), "@it.busy", DAY0 + 1);
    stamp(
        &ttl,
        &trace("ttl-busy"),
        "@it.busy",
        DAY0 + REGISTRY_TTL_MS + 1,
    );
    assert!(ttl.get(&trace("ttl-silent")).is_none());
    assert_eq!(ttl.metrics().expired, 1);
    assert_eq!(ttl.metrics().rows, 1);
}

// ── T1 recipe metadata on the Codex carrier, and the `null` stamp (D8 fix) ──

/// The managed Codex trace entry, `x-throttle-trace` = `THROTTLE_TRACE`.
const CODEX_TRACE_ENV: (&str, &str) = ("x-throttle-trace", "THROTTLE_TRACE");

/// A Codex model request body (the Responses dialect).
const CODEX_REQUEST: &[u8] = b"{\"model\":\"gpt-6-astra\",\"stream\":true,\"input\":[{\"type\":\"message\",\"role\":\"user\",\"content\":[{\"type\":\"input_text\",\"text\":\"hi\"}]}]}";

/// The headers Codex sends for the managed provider's `env_http_headers`:
/// [`CODEX_TRACE_ENV`] (the writer's test pins that literal) and
/// [`CODEX_LANE_METADATA_ENV`], the entries the managed writer adds beside it.
/// Each entry is sent only when its variable is set and not blank, with the
/// variable's value as is: `ModelProviderInfo::build_header_map` at the
/// pinned `vendors/codex@4ef836f8`, read from source (not run here).
fn codex_env_headers(env: &[(&str, &str)]) -> reqwest::header::HeaderMap {
    let mut headers = reqwest::header::HeaderMap::new();
    let mapping = std::iter::once(&CODEX_TRACE_ENV).chain(CODEX_LANE_METADATA_ENV);
    for &(header, variable) in mapping {
        let set = env.iter().find(|(name, _)| *name == variable);
        let Some(&(_, value)) = set else {
            continue;
        };
        if value.trim().is_empty() {
            continue;
        }
        headers.insert(
            reqwest::header::HeaderName::from_bytes(header.as_bytes()).unwrap(),
            reqwest::header::HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

/// The combined single-port app over one ChatGPT account whose upstream is
/// the counting mock: its Codex listener runs the REAL serve-path
/// observation and its control routes answer the REAL
/// `GET /v1/lanes/addresses`, both over `LaneRegistry::global()`.
fn codex_combined_app(
    upstream: std::net::SocketAddr,
    tokens: &throttle_base::ManagedLocalClientTokens,
    name: &str,
) -> axum::Router {
    let mut account = test_account(
        name,
        throttle::provider::Provider::OpenAI,
        &format!("http://{upstream}"),
    );
    account.plan_type = "plus".to_owned();
    account.credential = Some(throttle::credential::Credential::Oauth(
        throttle::oauth::OAuthCredential {
            email: None,
            access_token: format!("{name}-oauth"),
            refresh_token: format!("{name}-refresh"),
            expires_at: u64::MAX / 2,
            id_token: None,
            chatgpt_account_id: Some(format!("{name}-account")),
            chatgpt_account_is_fedramp: false,
            kimi_device_id: None,
        },
    ));
    let mut config = test_config(vec![account]);
    config.server.upstream_url = format!("http://{upstream}");
    config.server.host = "127.0.0.1".into();
    let (app, _credentials, _telemetry) = throttle::proxy::create_app_with_state_and_tokens(
        config,
        throttle::state::StateStore::new_empty(),
        None,
        tokens,
    )
    .unwrap();
    app
}

/// One Codex model request from a process whose environment is `env`:
/// the managed client token as its bearer, and the headers the managed
/// `env_http_headers` make of that environment.
async fn codex_request(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    token: &str,
    env: &[(&str, &str)],
) -> u16 {
    let response = client
        .post(format!("http://{addr}/backend-api/codex/responses"))
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .header("session_id", "d8-codex-session")
        .headers(codex_env_headers(env))
        .body(CODEX_REQUEST)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    let _ = response.bytes().await;
    status
}

/// The body of the `403 lane_use_coordinator` refusal for `from` → `to`.
async fn refusal_text(registry: &LaneRegistry, from: &LaneTrace, to: &LaneTrace) -> String {
    let response = registry
        .routing_refusal(from, to)
        .expect("a worker's message to the fleet admin is refused");
    assert_eq!(response.status().as_u16(), 403);
    let body = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

/// Asserts a wire row's display metadata, with both keys present.
fn assert_metadata(
    row: &serde_json::Map<String, serde_json::Value>,
    address: Option<&str>,
    host: Option<&str>,
    context: &str,
) {
    assert_eq!(
        row.get("address"),
        Some(&serde_json::Value::from(address)),
        "{context}: address: {row:?}"
    );
    assert_eq!(
        row.get("host"),
        Some(&serde_json::Value::from(host)),
        "{context}: host: {row:?}"
    );
}

/// The T1 recipe contract on the Codex carrier (BEY-6870). Codex sends a
/// custom header only from the managed `env_http_headers`, so a Codex lane
/// carries its address and host only when that table maps them
/// ([`CODEX_LANE_METADATA_ENV`], pinned as literals by the writer's own test
/// in `cli.rs`). Through the REAL Codex listener and the REAL control route:
/// today's recipe (only `THROTTLE_TRACE` set) registers the lane with
/// `null` metadata, so the mapping is backward-compatible; a recipe that
/// exports both variables fills the row; a blank variable sends nothing and
/// so never clears it.
#[tokio::test]
async fn codex_env_mapped_lane_metadata_reaches_get_v1_lanes_addresses() {
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let codex = tokens.for_pool("codex").unwrap().to_owned();
    let (addr, stop, handle) = serve(codex_combined_app(
        upstream_addr,
        &tokens,
        "lane-bus-d8-codex",
    ))
    .await;
    let client = client();
    let board = fresh_board("codex");
    let lane = board_lane(&board, "worker");
    let address = format!("@{board}.worker");
    let shown = format!("{board}.worker");
    let address_var = CODEX_LANE_METADATA_ENV[0].1;
    let host_var = CODEX_LANE_METADATA_ENV[1].1;

    let trace_only = [("THROTTLE_TRACE", lane.as_str())];
    let status = codex_request(&client, addr, &codex, &trace_only).await;
    assert_eq!(status, 200);
    let rows = wire_rows(&client, addr, &codex).await;
    let row = wire_row(&rows, &lane);
    assert_eq!(row["harness"], "codex", "{row:?}");
    assert_metadata(row, None, None, "only THROTTLE_TRACE exported");

    let exported = [
        ("THROTTLE_TRACE", lane.as_str()),
        (address_var, address.as_str()),
        (host_var, "rd-work"),
    ];
    let status = codex_request(&client, addr, &codex, &exported).await;
    assert_eq!(status, 200);
    let rows = wire_rows(&client, addr, &codex).await;
    assert_metadata(
        wire_row(&rows, &lane),
        Some(shown.as_str()),
        Some("rd-work"),
        "a Codex lane's env-mapped x-throttle-lane-address/-host did not reach the row",
    );

    let blank = [
        ("THROTTLE_TRACE", lane.as_str()),
        (address_var, "  "),
        (host_var, ""),
    ];
    let status = codex_request(&client, addr, &codex, &blank).await;
    assert_eq!(status, 200);
    let rows = wire_rows(&client, addr, &codex).await;
    assert_metadata(
        wire_row(&rows, &lane),
        Some(shown.as_str()),
        Some("rd-work"),
        "a blank variable sends no header, so it never clears",
    );
    assert_eq!(hits_now(&hits), 3, "every request was served");

    let _ = stop.send(());
    handle.await.unwrap();
    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();
}

/// A header that is present but invalid is a stamp of `null`, not a no-op.
/// The case it exists for: a lane first stamps its derived `@<board>.<slug>`,
/// then the operator gives it a board-manifest alias of 65–128 characters
/// (Lanes allows 128, Throttle keeps 64 bytes). The row must stop showing the
/// old address — on the wire, in the durable copy, after a restart and in a
/// `403 lane_use_coordinator` naming it — rather than keep it forever. An
/// absent header still never clears, and address and host are independent.
#[tokio::test]
async fn a_present_but_invalid_stamp_clears_the_stored_address_and_host() {
    use throttle::lane_bus::registry::LaneRoles;

    let alias = format!("@{}", "a".repeat(LANE_ADDRESS_MAX_BYTES + 1));
    assert!(alias.len() - 1 <= 128, "Lanes accepts this alias");

    // The wire, through the real serve path and control route.
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let claude = tokens.for_pool("claude").unwrap().to_owned();
    let (addr, stop, handle) = serve(claude_combined_app(
        upstream_addr,
        &tokens,
        "lane-bus-d8-clear",
    ))
    .await;
    let client = client();
    let board = fresh_board("clear");
    let lane = board_lane(&board, "worker");
    let derived = format!("@{board}.worker");
    let shown = format!("{board}.worker");
    let steps: [(String, Option<&str>, Option<&str>, &str); 5] = [
        (
            recipe_lines(&lane, Some(&derived), Some("rd-work")),
            Some(shown.as_str()),
            Some("rd-work"),
            "the derived address is stamped",
        ),
        (
            recipe_lines(&lane, None, None),
            Some(shown.as_str()),
            Some("rd-work"),
            "an absent header never clears",
        ),
        (
            recipe_lines(&lane, Some(&alias), Some("rd work")),
            None,
            None,
            "an over-long alias and an invalid host must clear the stale values",
        ),
        (
            recipe_lines(&lane, Some(&derived), Some("rd-work")),
            Some(shown.as_str()),
            Some("rd-work"),
            "a valid stamp fills the row again",
        ),
        (
            recipe_lines(&lane, Some(&derived), Some("-bad")),
            Some(shown.as_str()),
            None,
            "address and host are independent",
        ),
    ];
    for (lines, address, host, context) in &steps {
        let status = recipe_request(&client, addr, &claude, lines).await;
        assert_eq!(status, 200);
        let rows = wire_rows(&client, addr, &claude).await;
        assert_metadata(wire_row(&rows, &lane), *address, *host, context);
    }
    assert_eq!(hits_now(&hits), steps.len());
    let _ = stop.send(());
    handle.await.unwrap();
    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();

    // The durable copy, a restart and the coordinator refusal, on a private
    // registry over the real state engine.
    let dir = temp_dir("clear-metadata");
    let now = DAY0 + 3_600_000;
    let host = open_host(&dir, now);
    let writer = LaneRegistry::new();
    let (coordinator, worker) = (trace("it--coord"), trace("it--worker"));
    let admin = LaneTrace::parse("lanes/it-fleet/it-fleet--admin").unwrap();
    let roles = LaneRoles::parse(
        Some(admin.as_str()),
        &[("it".to_owned(), coordinator.as_str().to_owned())]
            .into_iter()
            .collect(),
    )
    .unwrap();
    writer.set_roles(roles);
    let stamp = |address: &str, host_name: &str, now_ms: u64| {
        observe_full(
            &writer,
            &coordinator,
            "claude",
            Harness::Claude,
            "claude-opus-5",
            Some(address),
            Some(host_name),
            now_ms,
        );
    };
    let stored = |lane: &LaneTrace| -> (Option<String>, Option<String>) {
        raw(&dir)
            .query_row(
                "SELECT address, host FROM lane_addresses WHERE trace = ?1",
                [lane.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
    };

    stamp("@it.coord", "rd-work", now - 3);
    assert_eq!(drain(&writer, &host, now), 1);
    assert_eq!(
        stored(&coordinator),
        (Some("it.coord".to_owned()), Some("rd-work".to_owned()))
    );
    let before = refusal_text(&writer, &worker, &admin).await;
    assert!(before.contains("(@it.coord)"), "{before}");

    stamp(&alias, "rd work", now - 2);
    let row = writer.get(&coordinator).unwrap();
    assert_eq!(
        (row.address, row.host),
        (None, None),
        "a present but invalid stamp left the stale values"
    );
    let after = refusal_text(&writer, &worker, &admin).await;
    assert!(after.contains(coordinator.as_str()), "{after}");
    assert!(
        !after.contains("(@"),
        "the refusal still names an address the lane no longer stamps: {after}"
    );
    assert_eq!(drain(&writer, &host, now), 1);
    assert_eq!(stored(&coordinator), (None, None), "cleared is SQL NULL");
    drop(host);
    let host = open_host(&dir, now);
    let reader = LaneRegistry::new();
    assert_eq!(reader.load(&host, now).unwrap(), 1);
    let restored = reader.get(&coordinator).unwrap();
    assert_eq!((restored.address, restored.host), (None, None));
    assert!(!host.faulted());
}

// ── Role metadata on the address rows after lanes2 D3 (D8 bus contract) ────

/// The origin of the role projections these tests sign.
const ROLE_ORIGIN: &str = "platform:org-lanes-d8";

/// The signing key of the role authority these tests trust (`seed` 31), or
/// any other key (a forger).
fn role_key(seed: u8) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[seed; 32])
}

/// The configured `[server.lane_roles] public_key`: the trusted key, hex.
fn role_anchor_hex() -> String {
    hex::encode(role_key(31).verifying_key().to_bytes())
}

/// A role projection naming `fleet_admin` and one coordinator per
/// `(board, trace)`, issued at `issued_at_ms` and valid for one hour.
fn role_projection(
    revision: u64,
    fleet_admin: &LaneTrace,
    coordinators: &[(&str, &LaneTrace)],
    issued_at_ms: u64,
) -> throttle::lane_bus::roles::RolesProjectionPayload {
    throttle::lane_bus::roles::RolesProjectionPayload {
        kind: throttle::lane_bus::roles::PROJECTION_KIND.into(),
        v: throttle::lane_bus::roles::PROJECTION_VERSION,
        origin: ROLE_ORIGIN.into(),
        revision,
        issued_at_ms,
        valid_until_ms: issued_at_ms + 3_600_000,
        fleet_admin: Some(fleet_admin.as_str().to_owned()),
        coordinators: coordinators
            .iter()
            .map(|(board, lane)| ((*board).to_owned(), lane.as_str().to_owned()))
            .collect(),
    }
}

/// lanes2 D3 made each row's `role` a projection of whichever role authority
/// is INSTALLED: the `[server]` keys, or — once `[server.lane_roles]` names a
/// trust anchor — only a verified, revisioned role projection (no role at
/// all until one loads). Every change of the installed roles is wire-visible,
/// so it moves the query-scoped ETag: a poller holding the old tag never gets
/// a `304` that hides a new coordinator. A refused, stale or identical
/// delivery changes nothing and keeps the `304`. Roles are metadata on rows
/// the serve path created: a projection never adds a row, a role lane — the
/// fleet admin or a coordinator, from the projection or from the `[server]`
/// keys — is still evicted by the LRU at the cap, and the registry bounds
/// stay put. On a private registry and a private authority (the production
/// types, the caller's clock), so no other test can move its generation:
/// this is the ONE binding pin of the role/ETag contract (the wire test
/// below shares the process-wide registry, whose generation every
/// concurrent sighting in this binary also moves).
#[test]
fn installed_role_changes_move_the_address_etag_and_leave_the_registry_bounds_unchanged() {
    use std::collections::BTreeMap;
    use throttle::lane_bus::registry::LaneRoles;
    use throttle::lane_bus::roles::{
        sign_projection, RoleAuthority, RolesTrust, PROJECTION_MAX_COORDINATORS,
    };
    use throttle::lane_bus::{AddressesPage, LaneRole};

    let lane = |raw: &str| LaneTrace::parse(raw).unwrap();
    let admin = lane("lanes/fleet/fleet--admin");
    let legacy = lane("lanes/fleet/fleet--legacy");
    let coordinator = lane("lanes/granite/granite--coordinator");
    let worker = lane("lanes/granite/granite--worker");
    let stamped = [
        (&admin, "fleet.admin"),
        (&legacy, "fleet.legacy"),
        (&coordinator, "granite.coordinator"),
        (&worker, "granite.worker"),
    ];
    let registry = LaneRegistry::new();
    for (index, (lane, address)) in stamped.iter().enumerate() {
        observe_full(
            &registry,
            lane,
            "claude",
            Harness::Claude,
            "claude-opus-5",
            Some(&format!("@{address}")),
            Some("rd-work"),
            DAY0 + index as u64,
        );
    }
    // One clock sample for every read, so no 60 s republish can move a tag.
    let now = DAY0 + 10;
    let read = |if_none_match: Option<&str>| {
        registry.snapshot(
            &AddressesQuery {
                since_s: ADDRESSES_MAX_SINCE_S,
                limit: ADDRESSES_MAX_LIMIT,
                after: None,
                if_none_match: if_none_match.map(str::to_owned),
            },
            now,
        )
    };
    let page = |if_none_match: Option<&str>, context: &str| -> AddressesPage {
        match read(if_none_match) {
            AddressesOutcome::Page(page) => page,
            AddressesOutcome::NotModified { .. } => panic!(
                "{context}: the installed roles changed but the ETag did not move, so a \
                 poller holding the old tag got 304 over a changed role"
            ),
        }
    };
    let not_modified = |tag: &str, context: &str| {
        assert!(
            matches!(read(Some(tag)), AddressesOutcome::NotModified { .. }),
            "{context}: nothing wire-visible changed, yet the ETag moved"
        );
    };
    let roles =
        |page: &AddressesPage, expected: [(&LaneTrace, Option<LaneRole>); 4], context: &str| {
            assert_eq!(
                page.addresses.len(),
                stamped.len(),
                "{context}: a role added or dropped a row"
            );
            for (lane, role) in expected {
                let row = page
                    .addresses
                    .iter()
                    .find(|row| row.trace == lane.as_str())
                    .unwrap_or_else(|| panic!("{context}: {} has no row", lane.as_str()));
                assert_eq!(row.role, role, "{context}: role of {}", lane.as_str());
            }
            for (lane, address) in stamped {
                let row = page
                    .addresses
                    .iter()
                    .find(|row| row.trace == lane.as_str())
                    .unwrap();
                assert_eq!(
                    (row.address.as_deref(), row.host.as_deref()),
                    (Some(address), Some("rd-work")),
                    "{context}: a role change touched {}'s display metadata",
                    lane.as_str()
                );
            }
        };

    // 1. The [server] keys (no trust anchor): the legacy admin is the role.
    registry.set_roles(LaneRoles::parse(Some(legacy.as_str()), &BTreeMap::new()).unwrap());
    let config_page = page(None, "config keys");
    roles(
        &config_page,
        [
            (&legacy, Some(LaneRole::FleetAdmin)),
            (&admin, None),
            (&coordinator, None),
            (&worker, None),
        ],
        "config keys",
    );
    // Positive control for every 304 below: an unchanged registry answers it.
    not_modified(config_page.etag.as_str(), "config keys, re-read");

    // 2. A trust anchor and no projection yet: the keys are gone at once and
    //    every row reads `role: null`.
    let dir = tempfile::tempdir().unwrap();
    let authority = RoleAuthority::new();
    let trust = RolesTrust::new(ROLE_ORIGIN, &role_anchor_hex()).unwrap();
    let _ = authority.configure(
        &registry,
        Some(trust),
        Some(dir.path().join("lane-roles.projection")),
        now,
    );
    let anchored = page(Some(config_page.etag.as_str()), "anchor, no projection");
    roles(
        &anchored,
        [
            (&legacy, None),
            (&admin, None),
            (&coordinator, None),
            (&worker, None),
        ],
        "anchor, no projection",
    );
    not_modified(anchored.etag.as_str(), "anchor, re-read");

    // 3. A forged projection (another key names the worker fleet admin) is
    //    refused and changes nothing on the wire.
    let forged = sign_projection(
        &role_projection(9, &worker, &[("granite", &worker)], DAY0),
        &role_key(32),
    );
    assert!(authority.apply(&registry, &forged, now).is_err());
    not_modified(anchored.etag.as_str(), "forged projection");

    // 4. The verified projection becomes the rows' roles.
    let revision_9 = sign_projection(
        &role_projection(9, &admin, &[("granite", &coordinator)], DAY0),
        &role_key(31),
    );
    assert_eq!(
        authority
            .apply(&registry, &revision_9, now)
            .unwrap()
            .revision,
        Some(9)
    );
    let projected = page(Some(anchored.etag.as_str()), "verified projection");
    roles(
        &projected,
        [
            (&admin, Some(LaneRole::FleetAdmin)),
            (&coordinator, Some(LaneRole::Coordinator)),
            (&worker, None),
            (&legacy, None),
        ],
        "verified projection",
    );

    // 5. The identical re-delivery is a no-op; an older revision is stale.
    assert!(authority.apply(&registry, &revision_9, now).is_ok());
    not_modified(projected.etag.as_str(), "identical re-delivery");
    let revision_8 = sign_projection(
        &role_projection(8, &legacy, &[("granite", &worker)], DAY0),
        &role_key(31),
    );
    assert!(authority.apply(&registry, &revision_8, now).is_err());
    not_modified(projected.etag.as_str(), "stale revision");

    // 6. A newer revision moves the board's coordinator, and the tag.
    let revision_10 = sign_projection(
        &role_projection(10, &admin, &[("granite", &worker)], DAY0),
        &role_key(31),
    );
    assert!(authority.apply(&registry, &revision_10, now).is_ok());
    let moved = page(Some(projected.etag.as_str()), "coordinator moved");
    roles(
        &moved,
        [
            (&admin, Some(LaneRole::FleetAdmin)),
            (&worker, Some(LaneRole::Coordinator)),
            (&coordinator, None),
            (&legacy, None),
        ],
        "coordinator moved",
    );

    // 7. Bounds. A projection naming the most boards it may — 127 boards
    //    whose coordinators no lane carried, plus `granite`, whose
    //    coordinator is the resident worker — adds no row.
    let boards: Vec<(String, LaneTrace)> = (0..PROJECTION_MAX_COORDINATORS - 1)
        .map(|index| {
            let board = format!("b{index}");
            let coordinator = lane(format!("lanes/{board}/{board}--coordinator").as_str());
            (board, coordinator)
        })
        .collect();
    let widest: Vec<(&str, &LaneTrace)> = boards
        .iter()
        .map(|(board, coordinator)| (board.as_str(), coordinator))
        .chain(std::iter::once(("granite", &worker)))
        .collect();
    assert_eq!(widest.len(), PROJECTION_MAX_COORDINATORS);
    let revision_11 = sign_projection(&role_projection(11, &admin, &widest, DAY0), &role_key(31));
    assert!(authority.apply(&registry, &revision_11, now).is_ok());
    assert_eq!(
        registry.metrics().rows as usize,
        stamped.len(),
        "a role projection created rows"
    );
    assert_eq!(
        registry.unobserved_roles().len(),
        PROJECTION_MAX_COORDINATORS - 1
    );
    //    Both kinds of role sit on resident rows when the eviction starts.
    assert_eq!(registry.roles().role_of(&admin), Some(LaneRole::FleetAdmin));
    assert_eq!(
        registry.roles().role_of(&worker),
        Some(LaneRole::Coordinator)
    );

    //    A role pins no row: REGISTRY_CAP newer lanes evict the four least
    //    recently seen (the fleet admin and the granite coordinator among
    //    them), and the registry never holds more than the cap.
    for index in 0..REGISTRY_CAP {
        observe(
            &registry,
            &trace(&format!("cap-{index}")),
            DAY0 + 100 + index as u64,
        );
    }
    let metrics = registry.metrics();
    assert_eq!(
        metrics.rows as usize,
        REGISTRY_CAP,
        "unbounded registry: {} rows resident after {} distinct traces under a role \
         projection (cap {REGISTRY_CAP})",
        metrics.rows,
        REGISTRY_CAP + stamped.len()
    );
    assert_eq!(metrics.evicted as usize, stamped.len());
    for (lane, _) in stamped {
        assert!(
            registry.get(lane).is_none(),
            "LRU: the least recently seen lane {} was kept because it holds the role {:?}",
            lane.as_str(),
            registry.roles().role_of(lane)
        );
    }
    assert_eq!(
        registry.roles().fleet_admin(),
        Some(&admin),
        "eviction left the roles alone"
    );
    assert_eq!(
        registry.unobserved_roles().len(),
        PROJECTION_MAX_COORDINATORS + 1
    );
    //    A projection applied at the cap still adds nothing.
    let revision_12 = sign_projection(&role_projection(12, &legacy, &widest, DAY0), &role_key(31));
    assert!(authority.apply(&registry, &revision_12, now).is_ok());
    assert_eq!(registry.metrics().rows as usize, REGISTRY_CAP);

    // 8. The same bound under the other authority, the [server] keys: on a
    //    fresh registry the keys' fleet admin (`legacy`) and granite
    //    coordinator (`coordinator`) are resident rows, and REGISTRY_CAP
    //    newer lanes still evict both.
    let keyed = LaneRegistry::new();
    keyed.set_roles(
        LaneRoles::parse(
            Some(legacy.as_str()),
            &[("granite".to_owned(), coordinator.as_str().to_owned())]
                .into_iter()
                .collect(),
        )
        .unwrap(),
    );
    for (index, (lane, address)) in stamped.iter().enumerate() {
        observe_full(
            &keyed,
            lane,
            "claude",
            Harness::Claude,
            "claude-opus-5",
            Some(&format!("@{address}")),
            Some("rd-work"),
            DAY0 + index as u64,
        );
    }
    assert_eq!(keyed.roles().role_of(&legacy), Some(LaneRole::FleetAdmin));
    assert_eq!(
        keyed.roles().role_of(&coordinator),
        Some(LaneRole::Coordinator)
    );
    for index in 0..REGISTRY_CAP {
        observe(
            &keyed,
            &trace(&format!("keyed-cap-{index}")),
            DAY0 + 100 + index as u64,
        );
    }
    let metrics = keyed.metrics();
    assert_eq!(
        metrics.rows as usize,
        REGISTRY_CAP,
        "unbounded registry: {} rows resident after {} distinct traces under the \
         [server] keys (cap {REGISTRY_CAP})",
        metrics.rows,
        REGISTRY_CAP + stamped.len()
    );
    assert_eq!(metrics.evicted as usize, stamped.len());
    for lane in [&legacy, &coordinator] {
        assert!(
            keyed.get(lane).is_none(),
            "LRU under the [server] keys: the least recently seen lane {} was kept \
             because it holds the role {:?}",
            lane.as_str(),
            keyed.roles().role_of(lane)
        );
    }
}

/// `GET /v1/lanes/addresses` over the last ten minutes: the status, the
/// `ETag` and, on a `200`, every row as a wire JSON object.
async fn conditional_wire_rows(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    token: &str,
    if_none_match: Option<&str>,
) -> (u16, String, Vec<serde_json::Map<String, serde_json::Value>>) {
    let mut request = client
        .get(format!(
            "http://{addr}/v1/lanes/addresses?since=600&limit={ADDRESSES_MAX_LIMIT}"
        ))
        .header("x-api-key", token);
    if let Some(tag) = if_none_match {
        request = request.header("if-none-match", tag);
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    let etag = response
        .headers()
        .get("etag")
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    if status != 200 {
        return (status, etag, Vec::new());
    }
    let page: serde_json::Value = response.json().await.unwrap();
    assert!(
        page["next_after"].is_null(),
        "the page holds every recent row"
    );
    let rows = page["addresses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row.as_object().unwrap().clone())
        .collect();
    (status, etag, rows)
}

/// `PUT /v1/lanes/roles` with `token` as the body: the status and the JSON body.
async fn put_roles(
    client: &reqwest::Client,
    addr: std::net::SocketAddr,
    api_key: &str,
    token: String,
) -> (u16, serde_json::Value) {
    let response = client
        .put(format!("http://{addr}/v1/lanes/roles"))
        .header("x-api-key", api_key)
        .body(token)
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.json().await.unwrap_or_default())
}

/// The wire `role` of each lane, with the key present, and its display
/// metadata untouched.
fn assert_wire_roles(
    rows: &[serde_json::Map<String, serde_json::Value>],
    expected: &[(&LaneTrace, &str, Option<&str>)],
    context: &str,
) {
    for (lane, address, role) in expected {
        let row = wire_row(rows, lane);
        assert_eq!(
            row.get("role"),
            Some(&serde_json::Value::from(*role)),
            "{context}: role of {}: {row:?}",
            lane.as_str()
        );
        assert_metadata(row, Some(*address), Some("rd-work"), context);
    }
}

/// The same contract end to end: through the REAL serve-path observation,
/// the REAL boot role wiring (`registry::install_boot_roles`, the one
/// function `edge_runtime::serve` calls) and the REAL control routes
/// `PUT /v1/lanes/roles` and `GET /v1/lanes/addresses` of one combined app.
/// The `[server]` keys give the legacy admin its role; a trust anchor
/// without a projection clears every role on the wire; a forged delivery is
/// `403` and changes nothing; a verified projection delivered at runtime —
/// no restart — gives the projected lanes their roles; a newer revision
/// moves the coordinator; a reboot resumes the persisted projection over the
/// conflicting `[server]` key. Address and host never change with a role.
/// The `200`-not-`304` checks on an old `ETag` here are best-effort: the
/// generation is process-wide and every concurrent first sighting in this
/// binary moves it too, so a `200` does not by itself prove that the role
/// change moved it. The binding ETag pin is the private-registry test above.
#[tokio::test]
async fn a_role_projection_delivered_at_runtime_reaches_get_v1_lanes_addresses_rows() {
    use throttle::lane_bus::registry::install_boot_roles;
    use throttle::lane_bus::roles::sign_projection;

    let _roles = roles_lock().await;
    let _reset = GlobalRolesReset;
    let (upstream_addr, hits, upstream_stop, upstream_handle) = counting_upstream().await;
    let (_scratch, tokens) = test_tokens();
    let claude = tokens.for_pool("claude").unwrap().to_owned();
    let (addr, stop, handle) = serve(claude_combined_app(
        upstream_addr,
        &tokens,
        "lane-bus-d8-roles",
    ))
    .await;
    let client = client();
    let board = fresh_board("roles");
    let fleet = fresh_board("fleet");
    let admin = board_lane(&fleet, "admin");
    let legacy = board_lane(&fleet, "legacy");
    let coordinator = board_lane(&board, "coordinator");
    let worker = board_lane(&board, "worker");
    let addresses = [
        format!("{fleet}.admin"),
        format!("{fleet}.legacy"),
        format!("{board}.coordinator"),
        format!("{board}.worker"),
    ];
    for (lane, address) in [&admin, &legacy, &coordinator, &worker]
        .into_iter()
        .zip(&addresses)
    {
        let lines = recipe_lines(lane, Some(&format!("@{address}")), Some("rd-work"));
        assert_eq!(recipe_request(&client, addr, &claude, &lines).await, 200);
    }
    assert_eq!(hits_now(&hits), 4);
    let expect = |roles: [Option<&'static str>; 4]| {
        [&admin, &legacy, &coordinator, &worker]
            .into_iter()
            .zip(&addresses)
            .zip(roles)
            .map(|((lane, address), role)| (lane, address.as_str(), role))
            .collect::<Vec<_>>()
    };
    let boot = |server: &throttle::config::ServerConfig| {
        install_boot_roles(server, throttle::state::now_ms_pub())
    };

    // The [server] keys, no trust anchor.
    let mut server = test_config(Vec::new()).server;
    server.lane_fleet_admin = Some(legacy.as_str().to_owned());
    boot(&server);
    let (status, config_tag, rows) = conditional_wire_rows(&client, addr, &claude, None).await;
    assert_eq!(status, 200);
    assert_wire_roles(
        &rows,
        &expect([None, Some("fleet-admin"), None, None]),
        "config keys",
    );

    // A trust anchor whose projection file does not exist yet.
    let dir = tempfile::tempdir().unwrap();
    server.lane_roles = Some(throttle::config::LaneRolesConfig {
        origin: ROLE_ORIGIN.into(),
        public_key: role_anchor_hex(),
        projection_path: dir
            .path()
            .join("lane-roles.projection")
            .display()
            .to_string(),
    });
    boot(&server);
    let (status, _, rows) =
        conditional_wire_rows(&client, addr, &claude, Some(config_tag.as_str())).await;
    // Best-effort under concurrency (see the doc comment); the role
    // assertions below bind.
    assert_eq!(
        status, 200,
        "the trust anchor cleared the roles but the old ETag still answered {status}"
    );
    assert_wire_roles(
        &rows,
        &expect([None, None, None, None]),
        "anchor, no projection",
    );

    // A forged projection: refused, nothing changes.
    let now = throttle::state::now_ms_pub();
    let forged = sign_projection(
        &role_projection(1, &worker, &[(board.as_str(), &worker)], now),
        &role_key(32),
    );
    let (status, body) = put_roles(&client, addr, &claude, forged).await;
    assert_eq!(
        (status, body["error"]["code"].as_str()),
        (403, Some("lane_roles_unverified"))
    );
    let (_, anchored_tag, rows) = conditional_wire_rows(&client, addr, &claude, None).await;
    assert_wire_roles(
        &rows,
        &expect([None, None, None, None]),
        "forged projection",
    );

    // A verified projection delivered at runtime.
    let revision_1 = sign_projection(
        &role_projection(1, &admin, &[(board.as_str(), &coordinator)], now),
        &role_key(31),
    );
    let (status, body) = put_roles(&client, addr, &claude, revision_1).await;
    assert_eq!(status, 200, "{body}");
    assert_eq!(
        (body["source"].as_str(), body["revision"].as_u64()),
        (Some("projection"), Some(1))
    );
    let (status, _, rows) =
        conditional_wire_rows(&client, addr, &claude, Some(anchored_tag.as_str())).await;
    // Best-effort under concurrency (see the doc comment); the role
    // assertions below bind.
    assert_eq!(status, 200, "the projection's roles hid behind a 304");
    assert_wire_roles(
        &rows,
        &expect([Some("fleet-admin"), None, Some("coordinator"), None]),
        "verified projection",
    );

    // A newer revision moves the board's coordinator.
    let revision_2 = sign_projection(
        &role_projection(2, &admin, &[(board.as_str(), &worker)], now),
        &role_key(31),
    );
    let (status, body) = put_roles(&client, addr, &claude, revision_2).await;
    assert_eq!(status, 200, "{body}");
    let (_, _, rows) = conditional_wire_rows(&client, addr, &claude, None).await;
    assert_wire_roles(
        &rows,
        &expect([Some("fleet-admin"), None, None, Some("coordinator")]),
        "coordinator moved",
    );

    // A reboot with the same config — the anchor AND the conflicting
    // `lane_fleet_admin = legacy` — resumes the persisted revision 2: the
    // keys never come back over a verified projection.
    let notes = boot(&server);
    let (_, _, rows) = conditional_wire_rows(&client, addr, &claude, None).await;
    assert_wire_roles(
        &rows,
        &expect([Some("fleet-admin"), None, None, Some("coordinator")]),
        &format!("reboot over the persisted projection ({notes:?})"),
    );
    assert_eq!(
        hits_now(&hits),
        4,
        "no /v1/lanes request reached the provider"
    );

    // `_reset` leaves the process-wide authority as the other tests expect
    // it, on success and on panic alike.
    let _ = stop.send(());
    handle.await.unwrap();
    let _ = upstream_stop.send(());
    upstream_handle.await.unwrap();
}

/// The boot ORDER of the role authority, through the one production
/// function `edge_runtime::serve` calls (`registry::install_boot_roles`):
/// with a `[server.lane_roles]` trust anchor and a verified projection
/// already on disk, the projection's roles are the ones installed, even when
/// the `[server]` keys name OTHER lanes for both roles. Installing the keys
/// after the projection authority (the order inverted) would serve them over
/// the verified projection on every boot — against lanes2 D3 (INT-03),
/// "never from `[server] lane_*` config once present". Positive control:
/// without the anchor the same keys ARE the authority.
#[tokio::test]
async fn boot_with_a_trust_anchor_installs_the_projection_on_disk_over_conflicting_server_keys() {
    use throttle::lane_bus::registry::install_boot_roles;
    use throttle::lane_bus::roles::{authority, sign_projection};
    use throttle::lane_bus::LaneRole;

    let _roles = roles_lock().await;
    let _reset = GlobalRolesReset;
    let board = fresh_board("bootorder");
    let fleet = fresh_board("bootfleet");
    let admin = board_lane(&fleet, "admin");
    let legacy = board_lane(&fleet, "legacy");
    let coordinator = board_lane(&board, "coordinator");
    let worker = board_lane(&board, "worker");
    let now = throttle::state::now_ms_pub();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("lane-roles.projection");
    std::fs::write(
        &path,
        sign_projection(
            &role_projection(3, &admin, &[(board.as_str(), &worker)], now),
            &role_key(31),
        ),
    )
    .unwrap();
    // The [server] keys name the OTHER lane of each role.
    let mut server = test_config(Vec::new()).server;
    server.lane_fleet_admin = Some(legacy.as_str().to_owned());
    server.lane_coordinators = [(board.clone(), coordinator.as_str().to_owned())]
        .into_iter()
        .collect();
    let role_of = |lane: &LaneTrace| LaneRegistry::global().roles().role_of(lane);

    // Positive control: no anchor, so the keys are the authority.
    let notes = install_boot_roles(&server, now);
    assert_eq!(
        (role_of(&legacy), role_of(&coordinator)),
        (Some(LaneRole::FleetAdmin), Some(LaneRole::Coordinator)),
        "without an anchor the [server] keys are the role authority: {notes:?}"
    );
    assert_eq!(authority().status(now).source, "config");

    // The anchor, with the verified projection on disk.
    server.lane_roles = Some(throttle::config::LaneRolesConfig {
        origin: ROLE_ORIGIN.into(),
        public_key: role_anchor_hex(),
        projection_path: path.display().to_string(),
    });
    let notes = install_boot_roles(&server, now);
    assert_eq!(
        [
            role_of(&admin),
            role_of(&worker),
            role_of(&legacy),
            role_of(&coordinator)
        ],
        [
            Some(LaneRole::FleetAdmin),
            Some(LaneRole::Coordinator),
            None,
            None
        ],
        "boot order: the [server] keys were installed over the verified projection on disk \
         ({notes:?})"
    );
    let status = authority().status(now);
    assert_eq!(
        (status.source, status.revision),
        ("projection", Some(3)),
        "{notes:?}"
    );
    assert!(
        notes.projection_notes.is_empty(),
        "a valid projection on disk leaves no boot note: {notes:?}"
    );
}
