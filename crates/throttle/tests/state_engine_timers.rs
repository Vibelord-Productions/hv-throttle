//! 0.3.4-B2c (SM1c) — durable timers and retention for the actuator's state
//! engine.
//!
//! Four properties are red gates, never tolerances:
//!
//! 1. **Due-set correctness and fire-once.** Semantic timers derived from
//!    accepted events (`window-reset` from a provider-declared reset,
//!    `cooldown-expiry` from a benched model family, `retry-eligibility`
//!    from an account-wide bench) are armed ATOMICALLY with acceptance,
//!    claimed strictly in due order through the named partial index (never a
//!    scan wakeup), and fire exactly once — firing emits the corresponding
//!    write-once `window-roll`/`cooldown-expiry` engine event in the SAME
//!    transaction as the pending→fired transition, so a crash refires at
//!    most the uncommitted attempt and a replayed fire is impossible.
//! 2. **Restart persistence.** Kill/reopen preserves pending and fired
//!    timers byte-for-byte; a reopened store fires a due timer once and only
//!    once.
//! 3. **History-independent retention** (SM1c.2): the three-cycle
//!    production-cadence reentry matrix from the continuity plan, reused
//!    verbatim in shape — three consecutive 300 s-cadence cycles with
//!    interior, dormant-lane, and just-outside-window deletions, each cycle
//!    O(deleted hot contributions + affected keys) (zero full-scan steps,
//!    VM steps flat under 10× retained history), reducer state BYTE-identical
//!    across every prune, and the consumer cursor untouched. A skipped prune
//!    delta (an out-of-band deletion, or a watermark advanced without its
//!    deletions) turns the consistency detector red and retention refuses,
//!    retaining last-good state.
//! 4. **Retention-completeness triage.** Every table in the migrated engine
//!    store is classified in exactly one of PRUNED_BY_RETENTION /
//!    PRUNED_BY_LANE_BUS / DRAINED_BY_CONSUMER / BOUNDED_BY_DESIGN — the ledger's
//!    `v2_retention_completeness` mechanism mirrored onto the engine store
//!    the moment its first retention path landed. A new engine table fails
//!    until someone triages it; there is deliberately NO unbounded-debt
//!    register here — a fresh substrate starts with zero retention debt.
//!
//! Deliberately durable-cohort named (no `v2_`/`shadow_` prefix): the engine
//! is actuator substrate; this suite proves it in nightly's release-blocking
//! sqlite tier. sqlite-gated via `[[test]]` `required-features`; NOT heavy —
//! every leg is deterministic fixture-store work. Clocks are inputs (A11):
//! every `now` below is a literal.

#![cfg(feature = "sqlite")]

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use throttle::state_engine::dirty::{drain, GlobalWorkTokenBucket};
use throttle::state_engine::events::{
    AffectedKey, BenchEdgeKind, BenchEdgePayload, EngineEvent, EnginePayload, EventSource,
    EventTimes, ObservedU64, ProviderObservationPayload, WindowKind, WindowStatus,
};
use throttle::state_engine::reducers::KeyedReducerState;
use throttle::state_engine::store::{
    EventDisposition, StateEngineStore, StoreOpenError, DELETE_WORK_PAGE_STATEMENT,
    LANE_BUS_PRUNE_DELETE_STATEMENTS, STATE_ENGINE_SCHEMA_VERSION,
};
use throttle::state_engine::timers::{
    fire_one, for_event, pending_timers, run_retention, verify_retention_consistency,
    RetentionError, RetentionStop, RETENTION_DELETE_STATEMENTS, TIMER_EVENT_SOURCE_ROLE,
    TIMER_KIND_COOLDOWN_EXPIRY, TIMER_KIND_RETRY_ELIGIBILITY, TIMER_KIND_WINDOW_RESET,
};
use throttle::state_engine::{state_engine_db_path, STATE_ENGINE_DB_FILE};

// ---------------------------------------------------------------------------
// THE RETENTION TRIAGE. Every table in the migrated engine schema must appear
// in EXACTLY ONE of these four lists (gate 4 above).
// ---------------------------------------------------------------------------

/// Tables the B2c retention transaction issues a `DELETE` against, by age
/// under the caller-supplied horizon. Membership is a claim about the DELETE
/// existing (mechanically checked against `RETENTION_DELETE_STATEMENTS`);
/// row-shape reachability is proven by the retention tests below.
const PRUNED_BY_RETENTION: &[(&str, &str)] = &[
    (
        "engine_events",
        "consumed accepted-ordinal PREFIX at or below every required consumer cursor and below \
         the min unconsumed work ordinal, older than the horizon; quarantined rows (bounded at \
         64/source) and unconsumed rows are NEVER pruned",
    ),
    (
        "engine_affected_keys",
        "deleted per pruned event cursor in the same retention transaction (O(keys per event))",
    ),
    (
        "engine_apply_receipts",
        "deleted with the pruned event; beyond the horizon a replay resolves as the typed \
         PrunedDuplicate via the never-pruned per-source watermark instead of the original receipt",
    ),
    (
        "engine_timers",
        "FIRED rows prune by fired_ms age; PENDING rows are live state and are never pruned \
         (a pending timer is deduplicated per semantic identity by its UNIQUE constraint)",
    ),
    (
        "engine_event_gaps",
        "CLOSED rows prune by closed_ms age; OPEN rows are live repair state, bounded by the \
         per-source quarantine ceiling",
    ),
];

/// Engine migration 5 lane-bus tables pruned by age by the lane bus's OWN
/// unlatched maintenance step (`LaneMessageStore::expire` under
/// `EngineHost::with_store_unlatched`), never by the B2c retention
/// transaction, whose failure latches the engine. Membership is a claim about
/// a DELETE in `store::LANE_BUS_PRUNE_DELETE_STATEMENTS` that carries the
/// live-row state guard and is ABSENT from `RETENTION_DELETE_STATEMENTS`
/// (mechanically checked); the statement semantics are proven by
/// `tests/lane_bus_registry.rs::lane_message_prune_is_state_guarded_and_outside_the_latching_retention`.
const PRUNED_BY_LANE_BUS: &[(&str, &str)] = &[
    // Engine migration 5 (Lanes W15 T2).
    (
        "lane_messages",
        "ACKED/EXPIRED metadata rows prune one bounded page (INBOX_EXPIRE_PAGE) per maintenance \
         tick once expires_ms is older than INBOX_METADATA_RETENTION_MS: walked through the \
         partial index lane_messages_metadata_expires, deleted by primary key with the state \
         guard, inside the inbox's expire step; a live row is never pruned (the inbox's TTL \
         expiry drops its text first); live rows are further capped by INBOX_MAX_ROWS / \
         INBOX_MAX_PENDING_PER_TRACE at queue by the EngineInbox",
    ),
    // Lane-bus custody migration inside engine schema 5 (lanes2 D2, INT-07).
    (
        "lane_message_operations",
        "custody records of idempotent lane-message creates: a receipt becomes a tombstone one \
         OPERATION_PAGE per maintenance tick past OPERATION_RETRY_HORIZON_MS (receipt-only \
         partial index), and TOMBSTONES prune one OPERATION_PAGE per tick past \
         OPERATION_TOMBSTONE_RETENTION_MS through the tombstone-only partial index, deleted by \
         key with the state guard inside the inbox's expire step; a receipt inside its retry \
         horizon is never deleted (anti-replay evidence); the table is capped at \
         OPERATION_MAX_ROWS, a create at the cap evicting one OPERATION_EVICT_PAGE of the oldest \
         tombstones or refusing",
    ),
];

/// Tables whose rows are deleted in the normal consumption path — steady-state
/// bounded by backlog, not by retention age.
const DRAINED_BY_CONSUMER: &[(&str, &str)] = &[(
    "engine_key_work",
    "dirty::run_one deletes each consumed page in the fold transaction \
     (DELETE_WORK_PAGE_STATEMENT); rows exist only while a key has unfolded backlog",
)];

/// Tables whose row count is capped by a KEY DOMAIN rather than by the event
/// count. The mechanical check below requires a non-AUTOINCREMENT primary key
/// or an explicit UNIQUE index; the exactly-one-list rule stops a per-event
/// table from hiding here.
const BOUNDED_BY_DESIGN: &[(&str, &str)] = &[
    (
        "engine_meta",
        "`key TEXT PRIMARY KEY` — a fixed set of named meta slots (schema_version, ordinal head)",
    ),
    (
        "engine_event_sources",
        "UNIQUE(source_role, source_incarnation) — one row per producer identity (per producer \
         process lifetime, NOT per event). Retained durably: accepted_through is the write-once \
         watermark that keeps pruned-region replays refusable, so this table must outlive the \
         events it fences",
    ),
    (
        "engine_dirty_keys",
        "UNIQUE(reducer_kind, canonical_id) — one level-triggered mark per keyed reducer, \
         deleted when its backlog drains",
    ),
    (
        "engine_reducer_states",
        "UNIQUE(reducer_kind, canonical_id) — one materialized state per key; this is also the \
         durable presence registry that keeps a dormant lane discoverable after its raw events \
         prune (continuity P1.6)",
    ),
    (
        "engine_consumer_cursors",
        "`consumer TEXT PRIMARY KEY` — one durable MAX-upsert cursor per named consumer \
         (DEF-537 idiom)",
    ),
    (
        "engine_retention",
        "single slot: `slot INTEGER PRIMARY KEY CHECK(slot = 0)` — the retention watermark \
         receipt, upserted in the SAME transaction as its deletions",
    ),
    (
        "sqlite_sequence",
        "SQLite-INTERNAL: one row per AUTOINCREMENT table, maintained by SQLite itself",
    ),
    // Engine migration 4 historical residue. Retirement deliberately leaves
    // these tables readable for predecessor binaries but no current writer
    // updates them.
    (
        "engine_monitor_records",
        "retained historical compact records; current maintenance does not update them",
    ),
    (
        "engine_monitor_deltas",
        "retained historical delta rows; current maintenance does not append or prune them",
    ),
    (
        "engine_monitor_artifacts",
        "retained historical artifacts; current Fleet v1 does not read them",
    ),
    (
        "engine_monitor_authority",
        "retained historical authority row; current maintenance does not claim it",
    ),
    // Engine migration 5 (Lanes W15 T1).
    (
        "lane_addresses",
        "`trace TEXT PRIMARY KEY` — one row per exact lanes/<ws>/<id> trace; the registry \
         accounts for every durable row (persisted entries + owed deletes of evicted/expired \
         ones) and its flush inserts a NEW row only into room left under REGISTRY_CAP after \
         that tick's deletes, so the table never exceeds REGISTRY_CAP rows at any tick \
         (tests/lane_bus_registry.rs::durable_table_never_exceeds_the_cap_under_a_new_trace_storm); \
         the boot load deletes expired, over-cap and unparsable rows",
    ),
];

// ---------------------------------------------------------------------------
// Harness plumbing
// ---------------------------------------------------------------------------

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "throttle-engine-timers-{label}-{}",
        uuid::Uuid::new_v4()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn temp_store(label: &str) -> (PathBuf, StateEngineStore) {
    let dir = temp_dir(label);
    let path = state_engine_db_path(&dir);
    let store = StateEngineStore::open(&path).expect("fresh store opens");
    (path, store)
}

fn source() -> EventSource {
    EventSource {
        role: "actuator".into(),
        incarnation: "timers-incarnation-1".into(),
        binary_version: "test".into(),
    }
}

fn times_at(ingest_wall_ms: u64) -> EventTimes {
    EventTimes {
        event_wall_ms: Some(ingest_wall_ms.saturating_sub(100)),
        event_mono_ms: None,
        ingest_wall_ms,
    }
}

fn obs_event(
    seq: u64,
    ingest_wall_ms: u64,
    account: &str,
    window: WindowKind,
    utilization: f64,
    reset_wall_ms: Option<u64>,
) -> EngineEvent {
    EngineEvent::new(
        source(),
        seq,
        times_at(ingest_wall_ms),
        vec![AffectedKey {
            kind: "account".into(),
            canonical_id: format!("claude/{account}"),
        }],
        EnginePayload::ProviderObservation(ProviderObservationPayload {
            account: account.into(),
            provider: "claude".into(),
            window,
            utilization: Some(utilization),
            reset_wall_ms,
            status: WindowStatus::Allowed,
            quota_units: ObservedU64::uninspected(),
            observed_wall_ms: ingest_wall_ms.max(1),
        }),
    )
    .expect("well-formed observation event")
}

fn bench_event(
    seq: u64,
    ingest_wall_ms: u64,
    account: &str,
    family: Option<&str>,
    edge: BenchEdgeKind,
    reset_wall_ms: Option<u64>,
) -> EngineEvent {
    EngineEvent::new(
        source(),
        seq,
        times_at(ingest_wall_ms),
        vec![AffectedKey {
            kind: "account".into(),
            canonical_id: format!("claude/{account}"),
        }],
        EnginePayload::BenchEdge(BenchEdgePayload {
            account: account.into(),
            provider: "claude".into(),
            family: family.map(str::to_owned),
            window: WindowKind::FiveHour,
            edge,
            reset_wall_ms,
        }),
    )
    .expect("well-formed bench event")
}

fn drain_all(store: &mut StateEngineStore, wall_ms: u64) {
    loop {
        let mut bucket = GlobalWorkTokenBucket::new(0);
        let receipt = drain(store, &mut bucket, u64::MAX, wall_ms).expect("drain");
        if !receipt.throttled {
            return;
        }
    }
}

fn raw_conn(path: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(path).expect("raw connection")
}

fn count(conn: &rusqlite::Connection, table: &str) -> i64 {
    conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn events_of_kind(conn: &rusqlite::Connection, kind: &str) -> i64 {
    conn.query_row(
        "SELECT COUNT(*) FROM engine_events WHERE event_kind = ?1",
        [kind],
        |row| row.get(0),
    )
    .unwrap()
}

fn decode_state(bytes: &[u8]) -> KeyedReducerState {
    serde_json::from_slice(bytes).expect("stored reducer state decodes")
}

// ---------------------------------------------------------------------------
// Gate 4 — retention-completeness triage for the engine store
// ---------------------------------------------------------------------------

/// Classify every table; `Err` names the first violation. Kept as a helper so
/// the sabotage arm below can assert the detector itself bites.
fn triage(conn: &rusqlite::Connection) -> Result<(), String> {
    triage_with(
        conn,
        RETENTION_DELETE_STATEMENTS,
        LANE_BUS_PRUNE_DELETE_STATEMENTS,
    )
}

/// [`triage`] over explicit DELETE lists: the seam the permanent sabotage
/// arms below use to plant a latching or an unguarded lane-bus prune.
fn triage_with(
    conn: &rusqlite::Connection,
    retention_deletes: &[&str],
    lane_bus_deletes: &[&str],
) -> Result<(), String> {
    let mut tables = BTreeSet::new();
    let mut statement = conn
        .prepare(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_stat%'",
        )
        .unwrap();
    let mut rows = statement.query([]).unwrap();
    while let Some(row) = rows.next().unwrap() {
        tables.insert(row.get::<_, String>(0).unwrap());
    }
    if tables.is_empty() {
        return Err("no tables — the fixture never migrated".into());
    }

    let mut classified = BTreeSet::new();
    for (name, _) in PRUNED_BY_RETENTION
        .iter()
        .chain(PRUNED_BY_LANE_BUS)
        .chain(DRAINED_BY_CONSUMER)
        .chain(BOUNDED_BY_DESIGN)
    {
        if !classified.insert(*name) {
            return Err(format!("table `{name}` classified more than once"));
        }
        if !tables.contains(*name) {
            return Err(format!("classified table `{name}` is not in the schema"));
        }
    }
    for table in &tables {
        if !classified.contains(table.as_str()) {
            return Err(format!(
                "table `{table}` has NO retention triage — classify it in \
                 tests/state_engine_timers.rs in the same commit that creates it"
            ));
        }
    }

    // PRUNED claims must be backed by an actual DELETE in the retention path.
    for (name, _) in PRUNED_BY_RETENTION {
        let delete = format!("DELETE FROM {name}");
        if !retention_deletes
            .iter()
            .any(|statement| statement.contains(&delete))
        {
            return Err(format!(
                "`{name}` claims PRUNED_BY_RETENTION but retention has no DELETE"
            ));
        }
    }
    // Lane-bus PRUNED claims: a state-guarded DELETE in the lane-bus prune
    // list, and NONE in the latching retention transaction.
    for (name, _) in PRUNED_BY_LANE_BUS {
        let delete = format!("DELETE FROM {name}");
        if !lane_bus_deletes
            .iter()
            .any(|statement| statement.contains(&delete) && statement.contains("AND state IN"))
        {
            return Err(format!(
                "`{name}` claims PRUNED_BY_LANE_BUS but the lane-bus prune has no state-guarded \
                 DELETE"
            ));
        }
        if retention_deletes
            .iter()
            .any(|statement| statement.contains(&delete))
        {
            return Err(format!(
                "`{name}` is pruned inside the latching retention transaction"
            ));
        }
    }
    // DRAINED claims must be backed by the consumer's DELETE.
    for (name, _) in DRAINED_BY_CONSUMER {
        let delete = format!("DELETE FROM {name}");
        if !DELETE_WORK_PAGE_STATEMENT.contains(&delete) {
            return Err(format!(
                "`{name}` claims DRAINED_BY_CONSUMER but the consumer has no DELETE"
            ));
        }
    }
    // BOUNDED claims are not merely comments: require a non-AUTOINCREMENT
    // primary key or an explicit UNIQUE index.
    for (name, _) in BOUNDED_BY_DESIGN {
        if *name == "sqlite_sequence" {
            continue;
        }
        let ddl: String = conn
            .query_row(
                "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = ?1",
                [name],
                |row| row.get(0),
            )
            .map_err(|_| format!("no DDL for bounded table `{name}`"))?;
        let key_domain_pk = ddl.contains("PRIMARY KEY") && !ddl.contains("AUTOINCREMENT");
        let unique_indexes: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master
                  WHERE type = 'index' AND tbl_name = ?1 AND sql LIKE 'CREATE UNIQUE INDEX%'",
                [name],
                |row| row.get(0),
            )
            .unwrap();
        if !key_domain_pk && unique_indexes == 0 {
            return Err(format!(
                "`{name}` claims BOUNDED_BY_DESIGN but its DDL carries no key-domain constraint"
            ));
        }
    }
    Ok(())
}

#[test]
fn every_engine_table_is_triaged_for_retention() {
    let (path, store) = temp_store("triage");
    drop(store);
    let conn = raw_conn(&path);
    triage(&conn).expect("every engine table is triaged");

    // Sabotage arm (permanent): an untriaged table must turn the gate red.
    conn.execute_batch(
        "CREATE TABLE engine_untriaged_probe (id INTEGER PRIMARY KEY AUTOINCREMENT, note TEXT);",
    )
    .unwrap();
    let refusal = triage(&conn).expect_err("an untriaged table must fail the gate");
    assert!(
        refusal.contains("engine_untriaged_probe"),
        "the refusal must name the untriaged table: {refusal}"
    );
    conn.execute_batch("DROP TABLE engine_untriaged_probe;")
        .unwrap();
    triage(&conn).expect("green again once the stray table is gone");

    // Sabotage arms (permanent) for the lane-bus prune claim: a lane-message
    // DELETE inside the latching retention transaction, and a lane-bus
    // prune that lost its live-row state guard, each turn the gate red.
    let mut latching = RETENTION_DELETE_STATEMENTS.to_vec();
    latching.push("DELETE FROM lane_messages WHERE id = ?1");
    let refusal = triage_with(&conn, &latching, LANE_BUS_PRUNE_DELETE_STATEMENTS)
        .expect_err("a latching lane-message prune must fail the gate");
    assert!(refusal.contains("latching"), "{refusal}");
    let refusal = triage_with(
        &conn,
        RETENTION_DELETE_STATEMENTS,
        &["DELETE FROM lane_messages WHERE id = ?1"],
    )
    .expect_err("an unguarded lane-message prune must fail the gate");
    assert!(refusal.contains("state-guarded"), "{refusal}");
}

// ---------------------------------------------------------------------------
// Timer derivation (pure)
// ---------------------------------------------------------------------------

#[test]
fn for_event_derives_the_exact_semantic_timer_set() {
    // A provider-declared reset arms exactly one window-reset timer with the
    // wall-clock semantic key.
    let obs = obs_event(
        1,
        1_000_000,
        "acct-a",
        WindowKind::FiveHour,
        0.4,
        Some(7_000_000),
    );
    let specs = for_event(&obs);
    assert_eq!(specs.len(), 1);
    let spec = &specs[0];
    assert_eq!(spec.timer_kind, TIMER_KIND_WINDOW_RESET);
    assert_eq!(spec.semantic_key, "5h:7000000");
    assert_eq!(spec.idempotency_key, spec.semantic_key);
    assert_eq!(spec.due_wall_ms, 7_000_000);
    assert_eq!(spec.owner.kind, "account");
    assert_eq!(spec.owner.canonical_id, "claude/acct-a");
    assert_eq!(spec.provider, "claude");
    assert_eq!(spec.account, "acct-a");
    assert_eq!(spec.family, None);
    assert_eq!(spec.timer_id.len(), 64);
    assert!(spec
        .timer_id
        .bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    assert_eq!(for_event(&obs), specs, "derivation is deterministic");

    // An omitted or degenerate (epoch-zero) reset is not a boundary.
    assert!(for_event(&obs_event(
        2,
        1_000_000,
        "acct-a",
        WindowKind::FiveHour,
        0.4,
        None
    ))
    .is_empty());
    assert!(for_event(&obs_event(
        3,
        1_000_000,
        "acct-a",
        WindowKind::FiveHour,
        0.4,
        Some(0)
    ))
    .is_empty());

    // A benched model family arms a cooldown-expiry timer; an account-wide
    // bench arms retry-eligibility; an unbench arms nothing.
    let cooldown = for_event(&bench_event(
        4,
        1_000_000,
        "acct-a",
        Some("opus"),
        BenchEdgeKind::Benched,
        Some(9_000_000),
    ));
    assert_eq!(cooldown.len(), 1);
    assert_eq!(cooldown[0].timer_kind, TIMER_KIND_COOLDOWN_EXPIRY);
    assert_eq!(cooldown[0].semantic_key, "5h/opus:9000000");
    assert_eq!(cooldown[0].family.as_deref(), Some("opus"));

    let retry = for_event(&bench_event(
        5,
        1_000_000,
        "acct-b",
        None,
        BenchEdgeKind::Benched,
        Some(8_000_000),
    ));
    assert_eq!(retry.len(), 1);
    assert_eq!(retry[0].timer_kind, TIMER_KIND_RETRY_ELIGIBILITY);
    assert_eq!(retry[0].semantic_key, "5h:8000000");
    assert_eq!(retry[0].family, None);

    assert!(for_event(&bench_event(
        6,
        1_000_000,
        "acct-a",
        None,
        BenchEdgeKind::Unbenched,
        Some(8_000_000),
    ))
    .is_empty());

    // Identities are distinct across kinds and owners.
    let ids: BTreeSet<_> = [&specs[0], &cooldown[0], &retry[0]]
        .iter()
        .map(|spec| spec.timer_id.clone())
        .collect();
    assert_eq!(ids.len(), 3);

    // The events a FIRED timer emits derive no timers of their own — the
    // due-set cannot self-perpetuate.
    let roll = EngineEvent::new(
        source(),
        7,
        times_at(1_000_000),
        vec![AffectedKey {
            kind: "account".into(),
            canonical_id: "claude/acct-a".into(),
        }],
        EnginePayload::WindowRoll(throttle::state_engine::events::WindowRollPayload {
            account: "acct-a".into(),
            provider: "claude".into(),
            window: WindowKind::FiveHour,
            reset_wall_ms: 7_000_000,
        }),
    )
    .unwrap();
    assert!(for_event(&roll).is_empty());
    let expiry = EngineEvent::new(
        source(),
        8,
        times_at(1_000_000),
        vec![AffectedKey {
            kind: "account".into(),
            canonical_id: "claude/acct-a".into(),
        }],
        EnginePayload::CooldownExpiry(throttle::state_engine::events::CooldownExpiryPayload {
            account: "acct-a".into(),
            provider: "claude".into(),
            family: Some("opus".into()),
            expires_wall_ms: 9_000_000,
        }),
    )
    .unwrap();
    assert!(for_event(&expiry).is_empty());
}

// ---------------------------------------------------------------------------
// Arming: atomic with acceptance, idempotent, promotion-aware
// ---------------------------------------------------------------------------

#[test]
fn arming_is_atomic_with_acceptance_and_idempotent() {
    let (_path, mut store) = temp_store("arming");
    let reset_a = 5_000_000_000u64;
    let event = obs_event(
        1,
        1_000_000,
        "acct-a",
        WindowKind::FiveHour,
        0.3,
        Some(reset_a),
    );
    store.apply(&event).unwrap();
    assert_eq!(pending_timers(&mut store).unwrap().len(), 1);

    // A replayed event writes ZERO rows — timers included.
    let rows_before = store.row_counts().unwrap();
    let replay = store.apply(&event).unwrap();
    assert!(replay.replayed);
    assert_eq!(store.row_counts().unwrap(), rows_before);

    // A NEW event re-declaring the SAME reset dedupes onto one timer row.
    store
        .apply(&obs_event(
            2,
            1_001_000,
            "acct-a",
            WindowKind::FiveHour,
            0.5,
            Some(reset_a),
        ))
        .unwrap();
    assert_eq!(pending_timers(&mut store).unwrap().len(), 1);

    // A different reset is a different semantic identity.
    store
        .apply(&obs_event(
            3,
            1_002_000,
            "acct-a",
            WindowKind::FiveHour,
            0.6,
            Some(reset_a + 1),
        ))
        .unwrap();
    assert_eq!(pending_timers(&mut store).unwrap().len(), 2);

    // A QUARANTINED event arms nothing; its PROMOTION arms it, in the same
    // apply transaction that promotes it.
    let quarantined = store
        .apply(&obs_event(
            5,
            1_004_000,
            "acct-b",
            WindowKind::SevenDay,
            0.2,
            Some(reset_a + 2),
        ))
        .unwrap();
    assert_eq!(quarantined.disposition, EventDisposition::Quarantined);
    assert_eq!(pending_timers(&mut store).unwrap().len(), 2);
    let fill = store
        .apply(&obs_event(
            4,
            1_003_000,
            "acct-b",
            WindowKind::FiveHour,
            0.1,
            None,
        ))
        .unwrap();
    assert_eq!(fill.promoted_cursors.len(), 1);
    let pending = pending_timers(&mut store).unwrap();
    assert_eq!(
        pending.len(),
        3,
        "promotion armed the quarantined event's timer"
    );
    assert!(pending
        .iter()
        .any(|timer| timer.owner_canonical_id == "claude/acct-b"
            && timer.semantic_key == format!("7d:{}", reset_a + 2)));
}

// ---------------------------------------------------------------------------
// Due-set correctness, fire-once, and the emitted write-once event
// ---------------------------------------------------------------------------

#[test]
fn due_set_fires_in_order_only_when_due_exactly_once() {
    let (path, mut store) = temp_store("due-order");
    let base = 2_000_000_000_000u64;
    let (r1, r2, r3) = (base + 1_000, base + 2_000, base + 3_000);
    store
        .apply(&obs_event(
            1,
            base - 3_000,
            "acct-a",
            WindowKind::FiveHour,
            0.3,
            Some(r1),
        ))
        .unwrap();
    store
        .apply(&obs_event(
            2,
            base - 2_000,
            "acct-a",
            WindowKind::FiveHour,
            0.4,
            Some(r2),
        ))
        .unwrap();
    store
        .apply(&obs_event(
            3,
            base - 1_000,
            "acct-a",
            WindowKind::FiveHour,
            0.5,
            Some(r3),
        ))
        .unwrap();
    drain_all(&mut store, base);
    let folded_before = store.reducer_state_rows().unwrap();
    let state_before =
        decode_state(&folded_before[&("account".to_string(), "claude/acct-a".to_string())].1);
    let view_before = state_before.routing_view(base / 1_000);

    // Nothing is due before its wall boundary.
    assert!(fire_one(&mut store, r1 - 1, "host-1", "test")
        .unwrap()
        .is_none());

    // Firing r1 emits exactly one write-once window-roll event and moves the
    // timer to fired — atomically.
    let fired = fire_one(&mut store, r1, "host-1", "test")
        .unwrap()
        .expect("r1 due");
    assert_eq!(fired.timer_kind, TIMER_KIND_WINDOW_RESET);
    assert_eq!(fired.due_wall_ms, r1);
    for statement in &fired.statement_work {
        assert_eq!(
            statement.fullscan_steps, 0,
            "due-set statement {} performed a full scan",
            statement.label
        );
    }
    {
        let conn = raw_conn(&path);
        assert_eq!(events_of_kind(&conn, "window-roll"), 1);
    }
    assert!(
        fire_one(&mut store, r1, "host-1", "test")
            .unwrap()
            .is_none(),
        "r1 fired once; r2 is not yet due"
    );

    // At r3, the due-set drains strictly in due order: r2 first, then r3.
    let second = fire_one(&mut store, r3, "host-1", "test")
        .unwrap()
        .expect("r2 due");
    assert_eq!(second.due_wall_ms, r2);
    let third = fire_one(&mut store, r3, "host-1", "test")
        .unwrap()
        .expect("r3 due");
    assert_eq!(third.due_wall_ms, r3);
    assert!(fire_one(&mut store, r3, "host-1", "test")
        .unwrap()
        .is_none());
    assert!(pending_timers(&mut store).unwrap().is_empty());

    // The emitted events fold through the ordinary reducer path and record
    // the boundary — WITHOUT perturbing the routing decision projection.
    drain_all(&mut store, base + 10_000);
    let folded_after = store.reducer_state_rows().unwrap();
    let state_after =
        decode_state(&folded_after[&("account".to_string(), "claude/acct-a".to_string())].1);
    assert_eq!(state_after.rolls["5h"].count, 3);
    assert_eq!(state_after.rolls["5h"].last_reset_wall_ms, r3);
    assert_eq!(
        state_after.routing_view(base / 1_000),
        view_before,
        "a fired window-reset records the boundary; it never changes a decision"
    );
}

#[test]
fn timers_survive_restart_and_fire_once_across_reopen() {
    let (path, mut store) = temp_store("restart");
    let due = 3_000_000_000_000u64;
    store
        .apply(&obs_event(
            1,
            due - 500_000,
            "acct-a",
            WindowKind::SevenDay,
            0.7,
            Some(due),
        ))
        .unwrap();
    let pending_before = pending_timers(&mut store).unwrap();
    assert_eq!(pending_before.len(), 1);
    drop(store);

    // Kill/reopen: the pending timer survives byte-for-byte.
    let mut reopened = StateEngineStore::open(&path).expect("reopen");
    assert_eq!(pending_timers(&mut reopened).unwrap(), pending_before);

    let fired = fire_one(&mut reopened, due, "host-2", "test")
        .unwrap()
        .expect("due after restart");
    assert_eq!(fired.due_wall_ms, due);
    drop(reopened);

    // Reopen again: fired state persists; a refire is impossible.
    let mut reopened = StateEngineStore::open(&path).expect("second reopen");
    assert!(pending_timers(&mut reopened).unwrap().is_empty());
    assert!(fire_one(&mut reopened, due + 1_000, "host-2", "test")
        .unwrap()
        .is_none());
    let conn = raw_conn(&path);
    assert_eq!(
        events_of_kind(&conn, "window-roll"),
        1,
        "fired exactly once across restarts"
    );
}

#[test]
fn fired_cooldown_and_retry_events_fold_without_declaring_health() {
    let (_path, mut store) = temp_store("cooldown-fold");
    let base = 4_000_000_000_000u64;
    store
        .apply(&bench_event(
            1,
            base - 2_000,
            "acct-a",
            Some("opus"),
            BenchEdgeKind::Benched,
            Some(base + 1_000),
        ))
        .unwrap();
    store
        .apply(&bench_event(
            2,
            base - 1_000,
            "acct-b",
            None,
            BenchEdgeKind::Benched,
            Some(base + 2_000),
        ))
        .unwrap();
    drain_all(&mut store, base);

    let first = fire_one(&mut store, base + 2_000, "host-3", "test")
        .unwrap()
        .expect("cooldown due");
    assert_eq!(first.timer_kind, TIMER_KIND_COOLDOWN_EXPIRY);
    let second = fire_one(&mut store, base + 2_000, "host-3", "test")
        .unwrap()
        .expect("retry due");
    assert_eq!(second.timer_kind, TIMER_KIND_RETRY_ELIGIBILITY);
    drain_all(&mut store, base + 3_000);

    let rows = store.reducer_state_rows().unwrap();
    let state_a = decode_state(&rows[&("account".to_string(), "claude/acct-a".to_string())].1);
    assert_eq!(state_a.cooldowns["opus"].expiry_count, 1);
    assert_eq!(state_a.cooldowns["opus"].last_expires_wall_ms, base + 1_000);
    assert!(
        state_a.bench["5h/opus"].benched,
        "expiry grants retry eligibility; it never declares the family healthy by itself"
    );
    let state_b = decode_state(&rows[&("account".to_string(), "claude/acct-b".to_string())].1);
    assert_eq!(state_b.cooldowns[""].expiry_count, 1);
    assert!(
        state_b.bench["5h"].benched,
        "account-wide bench latch survives eligibility"
    );
}

// ---------------------------------------------------------------------------
// Gate 3 — the three-cycle production-cadence reentry matrix (SM1c.2)
// ---------------------------------------------------------------------------

const CADENCE_MS: u64 = 300_000;
const HORIZON_MS: u64 = 3_600_000;

#[test]
fn three_cycle_production_cadence_reentry_matrix() {
    let (_path, mut store) = temp_store("reentry");
    let now1 = 5_000_000_000_000u64;
    let cutoff1 = now1 - HORIZON_MS;
    let cutoff2 = cutoff1 + CADENCE_MS;
    let cutoff3 = cutoff1 + 2 * CADENCE_MS;

    // Interior (A/B interleaved), dormant-lane (C's ONLY events are ancient),
    // and just-outside-window (event 6, one ms inside cycle-2's cutoff)
    // deletions, exactly as the continuity-plan matrix prescribes.
    let seeds = [
        obs_event(
            1,
            cutoff1 - 500_000,
            "acct-c",
            WindowKind::FiveHour,
            0.2,
            Some(now1 + 10_000),
        ),
        bench_event(
            2,
            cutoff1 - 400_000,
            "acct-a",
            None,
            BenchEdgeKind::Benched,
            Some(now1 + 20_000),
        ),
        obs_event(
            3,
            cutoff1 - 300_000,
            "acct-b",
            WindowKind::FiveHour,
            0.4,
            Some(now1 + 30_000),
        ),
        obs_event(
            4,
            cutoff1 - 200_000,
            "acct-a",
            WindowKind::SevenDay,
            0.5,
            Some(now1 + 40_000),
        ),
        obs_event(
            5,
            cutoff1 - 100_000,
            "acct-c",
            WindowKind::SevenDay,
            0.3,
            Some(now1 + 50_000),
        ),
        bench_event(
            6,
            cutoff2 - 1,
            "acct-b",
            Some("opus"),
            BenchEdgeKind::Benched,
            Some(now1 + 60_000),
        ),
        obs_event(
            7,
            cutoff2,
            "acct-a",
            WindowKind::FiveHour,
            0.6,
            Some(now1 + 70_000),
        ),
        obs_event(
            8,
            cutoff3 + 50_000,
            "acct-a",
            WindowKind::FiveHour,
            0.7,
            Some(now1 + 80_000),
        ),
        obs_event(
            9,
            cutoff3 + 100_000,
            "acct-b",
            WindowKind::SevenDay,
            0.8,
            Some(now1 + 90_000),
        ),
    ];
    for event in &seeds {
        store.apply(event).unwrap();
    }
    drain_all(&mut store, now1 - 1_000);
    let cursor_before = store.consumer_cursor("keyed-reducers").unwrap();
    assert_eq!(cursor_before, 9);

    // (cycle now, expected victims, expected watermark after)
    let cycles = [
        (now1, 5u64, 5u64),
        (now1 + CADENCE_MS, 1, 6),
        (now1 + 2 * CADENCE_MS, 1, 7),
    ];
    for (cycle_now, expected_pruned, expected_watermark) in cycles {
        let states_before = store.reducer_state_rows().unwrap();
        let receipt = run_retention(&mut store, cycle_now, HORIZON_MS, 64).unwrap();
        assert_eq!(
            receipt.events_pruned, expected_pruned,
            "cycle at {cycle_now}"
        );
        assert_eq!(receipt.affected_key_rows_pruned, expected_pruned);
        assert_eq!(receipt.receipts_pruned, expected_pruned);
        assert_eq!(receipt.pruned_through_ordinal, expected_watermark);
        assert_eq!(receipt.stopped, RetentionStop::InsideWindow);
        assert_eq!(receipt.timers_pruned, 0, "pending timers are live state");
        for statement in &receipt.statement_work {
            assert_eq!(
                statement.fullscan_steps, 0,
                "retention statement {} performed a full scan",
                statement.label
            );
        }
        // History-independence: an ordinary prune leaves every materialized
        // reducer state BYTE-identical — including dormant lane C, whose raw
        // events are now entirely gone (durable presence, continuity P1.6).
        assert_eq!(store.reducer_state_rows().unwrap(), states_before);
        // Cursors: the consumer cursor is untouched; the watermark caught up.
        assert_eq!(
            store.consumer_cursor("keyed-reducers").unwrap(),
            cursor_before
        );
        let watermarks = verify_retention_consistency(&mut store).unwrap();
        assert_eq!(watermarks.pruned_through_ordinal, expected_watermark);
    }

    // Dormant lane C's state is still discoverable and fact-complete.
    let rows = store.reducer_state_rows().unwrap();
    let state_c = decode_state(&rows[&("account".to_string(), "claude/acct-c".to_string())].1);
    assert_eq!(state_c.input_event_count, 2);
    assert!(state_c.window_5h.observation_count == 1 && state_c.window_7d.observation_count == 1);

    // Reentry: the store keeps accepting and folding after every cycle.
    store
        .apply(&obs_event(
            10,
            now1 + 2 * CADENCE_MS,
            "acct-a",
            WindowKind::FiveHour,
            0.9,
            None,
        ))
        .unwrap();
    drain_all(&mut store, now1 + 2 * CADENCE_MS + 1_000);
    assert_eq!(store.consumer_cursor("keyed-reducers").unwrap(), 10);
    verify_retention_consistency(&mut store).unwrap();
}

#[test]
fn prune_cost_scales_with_deleted_rows_not_retained_history() {
    let now = 6_000_000_000_000u64;
    let cutoff = now - HORIZON_MS;
    let build = |label: &str, retained: u64| -> (PathBuf, StateEngineStore) {
        let (path, mut store) = temp_store(label);
        let mut seq = 0u64;
        // 20 prunable ancient events, then `retained` young ones.
        for _ in 0..20 {
            seq += 1;
            store
                .apply(&obs_event(
                    seq,
                    cutoff - 100_000 + seq,
                    "acct-vm",
                    WindowKind::FiveHour,
                    0.4,
                    None,
                ))
                .unwrap();
        }
        for _ in 0..retained {
            seq += 1;
            store
                .apply(&obs_event(
                    seq,
                    cutoff + 100_000 + seq,
                    "acct-vm",
                    WindowKind::FiveHour,
                    0.5,
                    None,
                ))
                .unwrap();
        }
        drain_all(&mut store, now - 1_000);
        (path, store)
    };

    let (_small_path, mut small_store) = build("vm-small", 20);
    let small = run_retention(&mut small_store, now, HORIZON_MS, 32).unwrap();
    assert_eq!(small.events_pruned, 20);

    let (_large_path, mut large_store) = build("vm-large", 200);
    let large = run_retention(&mut large_store, now, HORIZON_MS, 32).unwrap();
    assert_eq!(large.events_pruned, 20);

    for receipt in [&small, &large] {
        for statement in &receipt.statement_work {
            assert_eq!(
                statement.fullscan_steps, 0,
                "retention statement {} performed a full scan",
                statement.label
            );
        }
    }
    let small_steps: i64 = small
        .statement_work
        .iter()
        .map(|w| i64::from(w.vm_steps))
        .sum();
    let large_steps: i64 = large
        .statement_work
        .iter()
        .map(|w| i64::from(w.vm_steps))
        .sum();
    assert!(
        small_steps > 0,
        "the VM-step probe must observe real statement work"
    );
    assert!(
        large_steps <= small_steps.saturating_mul(3),
        "prune cost grew with retained history: {small_steps} -> {large_steps} VM steps \
         ({:?} -> {:?})",
        small.statement_work,
        large.statement_work
    );
}

#[test]
fn fired_timers_and_closed_gaps_prune_by_age() {
    let (path, mut store) = temp_store("fired-prune");
    let ancient = 7_000_000_000_000u64 - 2 * HORIZON_MS;
    // Event 1 arms a timer that fires (ancient); events 3-then-2 open and
    // close a durable gap.
    store
        .apply(&obs_event(
            1,
            ancient,
            "acct-a",
            WindowKind::FiveHour,
            0.4,
            Some(ancient + 1_000),
        ))
        .unwrap();
    store
        .apply(&obs_event(
            3,
            ancient + 2_000,
            "acct-a",
            WindowKind::FiveHour,
            0.5,
            None,
        ))
        .unwrap();
    store
        .apply(&obs_event(
            2,
            ancient + 3_000,
            "acct-a",
            WindowKind::FiveHour,
            0.6,
            None,
        ))
        .unwrap();
    let fired = fire_one(&mut store, ancient + 4_000, "host-4", "test")
        .unwrap()
        .expect("due");
    assert_eq!(fired.due_wall_ms, ancient + 1_000);
    drain_all(&mut store, ancient + 5_000);

    let now = 7_000_000_000_000u64;
    let receipt = run_retention(&mut store, now, HORIZON_MS, 64).unwrap();
    assert_eq!(
        receipt.events_pruned, 4,
        "three seeds + the fired window-roll event"
    );
    assert_eq!(
        receipt.timers_pruned, 1,
        "the FIRED timer row prunes by age"
    );
    assert_eq!(receipt.gaps_pruned, 1, "the CLOSED gap row prunes by age");
    let conn = raw_conn(&path);
    assert_eq!(count(&conn, "engine_timers"), 0);
    assert_eq!(count(&conn, "engine_event_gaps"), 0);
    assert_eq!(count(&conn, "engine_events"), 0);
    drop(conn);
    verify_retention_consistency(&mut store).unwrap();
}

#[test]
fn unconsumed_or_quarantined_events_are_never_pruned() {
    let (path, mut store) = temp_store("unconsumed");
    let now = 8_000_000_000_000u64;
    let ancient = now - 2 * HORIZON_MS;
    store
        .apply(&obs_event(
            1,
            ancient,
            "acct-a",
            WindowKind::FiveHour,
            0.4,
            None,
        ))
        .unwrap();
    store
        .apply(&obs_event(
            2,
            ancient + 1_000,
            "acct-a",
            WindowKind::FiveHour,
            0.5,
            None,
        ))
        .unwrap();

    // Unfolded backlog floors the walk: NOTHING prunes, however ancient.
    let receipt = run_retention(&mut store, now, HORIZON_MS, 64).unwrap();
    assert_eq!(receipt.events_pruned, 0);
    assert_eq!(receipt.stopped, RetentionStop::Unconsumed);

    // Folding unlocks exactly the consumed prefix.
    drain_all(&mut store, now - 1_000);
    let receipt = run_retention(&mut store, now, HORIZON_MS, 64).unwrap();
    assert_eq!(receipt.events_pruned, 2);

    // A quarantined event has no acceptance ordinal and never prunes.
    store
        .apply(&obs_event(
            4,
            ancient + 2_000,
            "acct-a",
            WindowKind::FiveHour,
            0.6,
            None,
        ))
        .unwrap();
    let receipt = run_retention(&mut store, now, HORIZON_MS, 64).unwrap();
    assert_eq!(receipt.events_pruned, 0);
    let conn = raw_conn(&path);
    assert_eq!(
        count(&conn, "engine_events"),
        1,
        "the quarantined row is retained"
    );
    drop(conn);
    verify_retention_consistency(&mut store).unwrap();
}

// ---------------------------------------------------------------------------
// The skipped-prune-delta detector (permanent sabotage arms)
// ---------------------------------------------------------------------------

#[test]
fn retention_detector_bites_on_a_skipped_prune_delta() {
    // Arm A: a deletion OUTSIDE the retention transaction (a "prune" that
    // never wrote its delta) must turn the gate red, and retention must
    // refuse while retaining last-good state.
    let (path, mut store) = temp_store("sabotage-delete");
    let now = 9_000_000_000_000u64;
    let ancient = now - 2 * HORIZON_MS;
    for seq in 1..=4u64 {
        store
            .apply(&obs_event(
                seq,
                ancient + seq * 1_000,
                "acct-a",
                WindowKind::FiveHour,
                0.4,
                None,
            ))
            .unwrap();
    }
    drain_all(&mut store, now - 1_000);
    let receipt = run_retention(&mut store, now, HORIZON_MS, 2).unwrap();
    assert_eq!(receipt.events_pruned, 2);
    assert_eq!(receipt.stopped, RetentionStop::Batch);
    verify_retention_consistency(&mut store).unwrap();
    drop(store);

    {
        let conn = raw_conn(&path);
        conn.execute("DELETE FROM engine_events WHERE accepted_ordinal = 3", [])
            .unwrap();
    }
    let mut store = StateEngineStore::open(&path).unwrap();
    match verify_retention_consistency(&mut store) {
        Err(RetentionError::Inconsistent {
            pruned_through_ordinal: 2,
            min_remaining_accepted: Some(4),
            ..
        }) => {}
        other => panic!("an out-of-band deletion must be a typed inconsistency, got {other:?}"),
    }
    let rows_before = store.row_counts().unwrap();
    match run_retention(&mut store, now, HORIZON_MS, 64) {
        Err(RetentionError::Inconsistent { .. }) => {}
        other => panic!("retention must refuse on a torn prefix, got {other:?}"),
    }
    assert_eq!(
        store.row_counts().unwrap(),
        rows_before,
        "a refused retention run must retain last-good state and delete NOTHING"
    );

    // Arm B: a watermark advanced WITHOUT its deletions (the receipt written
    // outside the deleting transaction) is the same torn state, other side.
    let (path_b, mut store_b) = temp_store("sabotage-receipt");
    for seq in 1..=2u64 {
        store_b
            .apply(&obs_event(
                seq,
                ancient + seq * 1_000,
                "acct-a",
                WindowKind::FiveHour,
                0.4,
                None,
            ))
            .unwrap();
    }
    drain_all(&mut store_b, now - 1_000);
    drop(store_b);
    {
        let conn = raw_conn(&path_b);
        conn.execute(
            "UPDATE engine_retention SET pruned_through_ordinal = 1 WHERE slot = 0",
            [],
        )
        .unwrap();
    }
    let mut store_b = StateEngineStore::open(&path_b).unwrap();
    match verify_retention_consistency(&mut store_b) {
        Err(RetentionError::Inconsistent {
            pruned_through_ordinal: 1,
            min_remaining_accepted: Some(1),
            ..
        }) => {}
        other => panic!("a receipt without deletions must be a typed inconsistency, got {other:?}"),
    }
    assert!(run_retention(&mut store_b, now, HORIZON_MS, 64).is_err());
}

// ---------------------------------------------------------------------------
// Write-once beyond the audit window
// ---------------------------------------------------------------------------

#[test]
fn replay_of_a_pruned_event_stays_write_once() {
    let (_path, mut store) = temp_store("pruned-replay");
    let now = 9_500_000_000_000u64;
    let ancient = now - 2 * HORIZON_MS;
    let originals: Vec<_> = (1..=3u64)
        .map(|seq| {
            obs_event(
                seq,
                ancient + seq * 1_000,
                "acct-a",
                WindowKind::FiveHour,
                0.4,
                None,
            )
        })
        .collect();
    for event in &originals {
        store.apply(event).unwrap();
    }
    drain_all(&mut store, now - 1_000);
    let receipt = run_retention(&mut store, now, HORIZON_MS, 64).unwrap();
    assert_eq!(receipt.events_pruned, 3);

    // An identical replay of a pruned event is recognized by the never-pruned
    // per-source watermark: typed as PrunedDuplicate, zero rows written, no
    // second fold.
    let rows_before = store.row_counts().unwrap();
    let replay = store.apply(&originals[1]).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.disposition, EventDisposition::PrunedDuplicate);
    assert!(replay.published_ordinals.is_empty());
    assert_eq!(store.row_counts().unwrap(), rows_before);

    // Beyond the audit window a MUTATED replay is indistinguishable from an
    // identical one (the original digest is gone) — the guarantee that
    // survives retention is no-second-fold, and this arm pins that it holds:
    // still zero rows, still no fold.
    let mutated = obs_event(
        2,
        ancient + 2_000,
        "acct-a",
        WindowKind::FiveHour,
        0.9,
        None,
    );
    let mutated_replay = store.apply(&mutated).unwrap();
    assert_eq!(
        mutated_replay.disposition,
        EventDisposition::PrunedDuplicate
    );
    assert_eq!(store.row_counts().unwrap(), rows_before);

    // The source keeps accepting genuinely new sequences.
    let next = store
        .apply(&obs_event(
            4,
            now,
            "acct-a",
            WindowKind::FiveHour,
            0.5,
            None,
        ))
        .unwrap();
    assert_eq!(next.disposition, EventDisposition::Accepted);
    verify_retention_consistency(&mut store).unwrap();
}

// ---------------------------------------------------------------------------
// Migration 3: REAL v2 predecessor upgrade
// ---------------------------------------------------------------------------

/// Reconstruct the fixture's mint events (fixed constants; see the fixture
/// README).
fn fixture_source() -> EventSource {
    EventSource {
        role: "actuator".into(),
        incarnation: "fixture-incarnation-2".into(),
        binary_version: "v2-fixture".into(),
    }
}

fn fixture_times(seq: u64) -> EventTimes {
    EventTimes {
        event_wall_ms: Some(1_755_600_000_000 + seq * 1_000),
        event_mono_ms: Some(60_000 + seq * 1_000),
        ingest_wall_ms: 1_755_600_000_100 + seq * 1_000,
    }
}

fn fixture_obs(account: &str, window: WindowKind, util: f64, reset: u64, seq: u64) -> EngineEvent {
    EngineEvent::new(
        fixture_source(),
        seq,
        fixture_times(seq),
        vec![AffectedKey {
            kind: "account".into(),
            canonical_id: format!("claude/{account}"),
        }],
        EnginePayload::ProviderObservation(ProviderObservationPayload {
            account: account.into(),
            provider: "claude".into(),
            window,
            utilization: Some(util),
            reset_wall_ms: Some(reset),
            status: WindowStatus::Allowed,
            quota_units: ObservedU64::uninspected(),
            observed_wall_ms: 1_755_600_000_000 + seq * 1_000,
        }),
    )
    .unwrap()
}

fn fixture_bench(account: &str, family: Option<&str>, reset: u64, seq: u64) -> EngineEvent {
    EngineEvent::new(
        fixture_source(),
        seq,
        fixture_times(seq),
        vec![AffectedKey {
            kind: "account".into(),
            canonical_id: format!("claude/{account}"),
        }],
        EnginePayload::BenchEdge(BenchEdgePayload {
            account: account.into(),
            provider: "claude".into(),
            family: family.map(str::to_owned),
            window: WindowKind::FiveHour,
            edge: BenchEdgeKind::Benched,
            reset_wall_ms: Some(reset),
        }),
    )
    .unwrap()
}

#[test]
fn v2_predecessor_upgrade_arms_exactly_the_accepted_timers() {
    let fixture_db = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/migration/state-engine-v2")
        .join(STATE_ENGINE_DB_FILE);
    let dir = temp_dir("v2-upgrade");
    let upgraded_path = state_engine_db_path(&dir);
    std::fs::copy(&fixture_db, &upgraded_path).expect("fixture copies");

    // Opening with the v3 binary runs engine migration 3: the timer backfill
    // arms exactly the three ACCEPTED events' timers, in acceptance order —
    // the quarantined sequence-5 event arms nothing until its gap repairs.
    let mut upgraded = StateEngineStore::open(&upgraded_path).expect("v2 store upgrades");
    {
        let conn = raw_conn(&upgraded_path);
        let version: String = conn
            .query_row(
                "SELECT value FROM engine_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        // The upgrade runs every later engine migration in the same open
        // (engine migration 5 added the Lanes W15 lane-bus tables).
        assert_eq!(version, STATE_ENGINE_SCHEMA_VERSION.to_string());
    }
    let pending = pending_timers(&mut upgraded).unwrap();
    assert_eq!(pending.len(), 3);
    assert_eq!(pending[0].timer_kind, TIMER_KIND_WINDOW_RESET);
    assert_eq!(pending[0].owner_canonical_id, "claude/acct-g5-a");
    assert_eq!(pending[0].due_wall_ms, 1_755_603_600_000);
    assert_eq!(pending[1].timer_kind, TIMER_KIND_RETRY_ELIGIBILITY);
    assert_eq!(pending[1].owner_canonical_id, "claude/acct-g5-b");
    assert_eq!(pending[1].due_wall_ms, 1_755_604_000_000);
    assert_eq!(pending[2].timer_kind, TIMER_KIND_COOLDOWN_EXPIRY);
    assert_eq!(pending[2].semantic_key, "5h/opus:1755605000000");
    assert!(
        !pending
            .iter()
            .any(|timer| timer.due_wall_ms == 1_756_000_000_000),
        "the QUARANTINED event must not arm a timer during backfill"
    );
    assert_eq!(
        upgraded
            .open_gaps("actuator", "fixture-incarnation-2")
            .unwrap(),
        vec![(4, 4)],
        "the durable gap survived the migration"
    );
    assert_eq!(upgraded.acceptance_ordinal_head().unwrap(), 3);

    // Reopening at version 3 must not double-arm (the backfill runs once).
    drop(upgraded);
    let mut upgraded = StateEngineStore::open(&upgraded_path).expect("reopen at v3");
    assert_eq!(pending_timers(&mut upgraded).unwrap().len(), 3);

    // A fresh v3 store replaying the same events arms the IDENTICAL timer
    // set — the upgraded predecessor lost nothing and invented nothing.
    let (_fresh_path, mut fresh) = temp_store("v2-fresh-twin");
    for event in [
        fixture_obs(
            "acct-g5-a",
            WindowKind::FiveHour,
            0.42,
            1_755_603_600_000,
            1,
        ),
        fixture_bench("acct-g5-a", Some("opus"), 1_755_605_000_000, 2),
        fixture_bench("acct-g5-b", None, 1_755_604_000_000, 3),
        fixture_obs("acct-g5-b", WindowKind::SevenDay, 0.2, 1_756_000_000_000, 5),
    ] {
        fresh.apply(&event).unwrap();
    }
    drain_all(&mut fresh, 1_755_600_010_000);
    assert_eq!(
        pending_timers(&mut fresh).unwrap(),
        pending_timers(&mut upgraded).unwrap(),
        "upgraded predecessor and fresh replay must arm identical timers"
    );

    // Filling the gap promotes sequence 5 AND arms its timer.
    let fill = upgraded
        .apply(&fixture_obs(
            "acct-g5-b",
            WindowKind::FiveHour,
            0.5,
            1_755_610_000_000,
            4,
        ))
        .unwrap();
    assert_eq!(fill.promoted_cursors.len(), 1);
    let pending = pending_timers(&mut upgraded).unwrap();
    assert_eq!(
        pending.len(),
        5,
        "the gap-filling event and the promoted event both armed"
    );
    assert!(pending
        .iter()
        .any(|timer| timer.due_wall_ms == 1_756_000_000_000));
}

// ---------------------------------------------------------------------------
// Fail-closed index posture for the new due-set index
// ---------------------------------------------------------------------------

#[test]
fn dropped_due_index_fails_closed_on_open() {
    let (path, store) = temp_store("due-index");
    drop(store);
    {
        let conn = raw_conn(&path);
        conn.execute_batch("DROP INDEX idx_engine_timers_due;")
            .unwrap();
    }
    match StateEngineStore::open(&path) {
        Err(StoreOpenError::MissingIndex(name)) => assert_eq!(name, "idx_engine_timers_due"),
        Ok(_) => panic!("open() accepted a store with the due-set index dropped"),
        Err(other) => panic!("unexpected open refusal: {other}"),
    }
}

// ---------------------------------------------------------------------------
// Retention bound validation
// ---------------------------------------------------------------------------

#[test]
fn retention_refuses_degenerate_bounds() {
    let (_path, mut store) = temp_store("bounds");
    for (now, horizon, batch) in [(0u64, 1u64, 1u64), (1, 0, 1), (1, 1, 0)] {
        match run_retention(&mut store, now, horizon, batch) {
            Err(RetentionError::InvalidBounds(_)) => {}
            other => panic!("degenerate retention bounds must refuse, got {other:?}"),
        }
    }
    // The timer-event source role is pinned: a fired event's provenance is
    // recognizable in the journal.
    assert_eq!(TIMER_EVENT_SOURCE_ROLE, "engine-timer");
}
