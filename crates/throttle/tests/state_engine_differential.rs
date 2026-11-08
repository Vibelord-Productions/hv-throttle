//! 0.3.4-B2b (SM1b) differential replay gate for the keyed reducers and the
//! durable dirty-work queue.
//!
//! Three properties are red gates, never tolerances:
//!
//! 1. **Key-for-key legacy equality** (SM1b.2): replaying one recorded
//!    provider-evidence corpus (0.3.2-A fixture corpus — real captured header
//!    names, resets re-anchored per the loader's documented pattern) through
//!    (a) the legacy `StateStore` fold and (b) the engine reducers yields the
//!    same materialized routing facts and the same decisions under the
//!    production exhaustion predicate. The migration changes cost, not
//!    decisions.
//! 2. **Cold-vs-incremental byte identity**: replaying the same event
//!    sequence cold (apply all, then materialize) and incrementally
//!    (materialize after every apply), and across a mid-drain restart, must
//!    produce BYTE-IDENTICAL reducer state rows.
//! 3. **Bounded apply cost**: with fixed key cardinality, growing retained
//!    event history 10× must leave the per-claim SQLite VM-step cost flat
//!    (`StatementStatus::VmStep` precedent, `reserved_capacity/store/
//!    snapshot.rs`) with zero full-scan steps — the DEF-553 defect line's
//!    O(history) shape must be unrepresentable here.
//!
//! Deliberately durable-cohort named (no `v2_`/`shadow_` prefix): the engine
//! is actuator substrate; this suite proves it in nightly's release-blocking
//! tier. sqlite+heavy gated via `[[test]]` `required-features`.

#![cfg(feature = "sqlite")]

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::{HeaderMap, HeaderName, HeaderValue};

use throttle::provider::Provider;
use throttle::state::{RateLimitInfo, StateStore};
use throttle::state_engine::dirty::{
    drain, run_one, DrainReceipt, GlobalWorkTokenBucket, GLOBAL_WORK_BUCKET_CAPACITY,
};
use throttle::state_engine::events::{
    AffectedKey, EngineEvent, EnginePayload, EventSource, EventTimes,
};
use throttle::state_engine::reducers::{
    account_key, normalize_window_status, provider_window_payloads, KeyedReducerState,
    ACCOUNT_KEY_KIND, KEYED_REDUCER_CONSUMER,
};
use throttle::state_engine::store::StateEngineStore;
use throttle::state_engine::{state_engine_db_path, STATE_ENGINE_DB_FILE};

#[path = "support/provider_fixtures.rs"]
mod provider_fixtures;

// ---------------------------------------------------------------------------
// Harness plumbing
// ---------------------------------------------------------------------------

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "throttle-engine-diff-{label}-{}",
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
        incarnation: "diff-incarnation-1".into(),
        binary_version: "test".into(),
    }
}

/// Deterministic event times: the corpus anchor plus the event's position.
fn times(step: u64) -> EventTimes {
    EventTimes {
        event_wall_ms: Some(1_755_400_000_000 + step * 1_000),
        event_mono_ms: Some(50_000 + step * 1_000),
        ingest_wall_ms: 1_755_400_000_100 + step * 1_000,
    }
}

fn fixture(path: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read_to_string(root.join(path)).expect("fixture envelope readable")
}

fn header_map(pairs: &[(String, String)]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for (name, value) in pairs {
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

/// Fully drain a store's durable queue (fresh full bucket per call).
fn drain_all(store: &mut StateEngineStore, wall_ms: u64) -> DrainReceipt {
    let mut bucket = GlobalWorkTokenBucket::new(0);
    let mut total = DrainReceipt::default();
    loop {
        let receipt = drain(store, &mut bucket, u64::MAX, wall_ms).expect("drain");
        total.pages_completed += receipt.pages_completed;
        total.events_folded += receipt.events_folded;
        if !receipt.throttled {
            return total;
        }
        bucket = GlobalWorkTokenBucket::new(0);
    }
}

// ---------------------------------------------------------------------------
// The recorded evidence corpus (0.3.2-A fixture corpus; resets re-anchored)
// ---------------------------------------------------------------------------

/// One corpus step: a named account observed one parsed provider record.
struct CorpusStep {
    provider_label: &'static str,
    account: &'static str,
    info: RateLimitInfo,
}

/// Parse the fixture corpus into the SAME `RateLimitInfo` records both folds
/// consume, through the PRODUCTION parsers (`Provider::parse_rate_limits`) —
/// never a hand-built record (defect class §3.1: the corpus must be
/// production-shaped bytes, not what the test wishes production sent).
fn recorded_corpus(anchor_secs: u64) -> Vec<CorpusStep> {
    let reset_5h = (anchor_secs + 3_600).to_string();
    let reset_7d = (anchor_secs + 7 * 86_400).to_string();
    let reset_7d_rejected = (anchor_secs + 6 * 86_400).to_string();
    let codex_primary_reset = (anchor_secs + 2 * 3_600).to_string();
    let codex_secondary_reset = (anchor_secs + 3 * 86_400).to_string();
    let codex_weekly_reset = (anchor_secs + 6 * 86_400 + 3_600).to_string();

    let allowed = provider_fixtures::corpus_header_pairs(
        &fixture("tests/fixtures/provider/anthropic/unified-200-allowed.json"),
        &[
            ("anthropic-ratelimit-unified-5h-reset", reset_5h.clone()),
            ("anthropic-ratelimit-unified-7d-reset", reset_7d.clone()),
        ],
    );
    let rejected = provider_fixtures::corpus_header_pairs(
        &fixture("tests/fixtures/provider/anthropic/unified-429-rejected.json"),
        &[
            (
                "anthropic-ratelimit-unified-7d-reset",
                reset_7d_rejected.clone(),
            ),
            // DEF-604 production exhaustion envelope: status=rejected with a
            // finite utilization AT OR ABOVE 1.0 (`window_is_exhausted`
            // contract; `parse_anthropic` surfaces the header verbatim, no
            // clamping). The fixture's 1.0 sits exactly on the pre-repair
            // refusal boundary; 1.01 is the documented over-full production
            // value (`rejected_full_window_blocks_all_account_availability_
            // surfaces`), so the corpus now carries the shape that latched
            // the engine fault.
            (
                "anthropic-ratelimit-unified-7d-utilization",
                "1.01".to_string(),
            ),
        ],
    );
    let codex_both = provider_fixtures::corpus_header_pairs(
        &fixture("tests/fixtures/provider/codex/headers-both-windows.json"),
        &[
            ("x-codex-primary-reset-at", codex_primary_reset.clone()),
            ("x-codex-secondary-reset-at", codex_secondary_reset.clone()),
        ],
    );
    let codex_weekly = provider_fixtures::corpus_header_pairs(
        &fixture("tests/fixtures/provider/codex/headers-weekly-primary.json"),
        &[("x-codex-primary-reset-at", codex_weekly_reset.clone())],
    );

    let parse = |provider: Provider, pairs: &[(String, String)]| -> RateLimitInfo {
        provider
            .parse_rate_limits(&header_map(pairs))
            .expect("production parser recognizes the fixture corpus")
    };

    vec![
        // Two Anthropic accounts progress allowed -> rejected (the second
        // account stops at allowed, so final states differ per key).
        CorpusStep {
            provider_label: "claude",
            account: "diff-acct-a",
            info: parse(Provider::Anthropic, &allowed),
        },
        CorpusStep {
            provider_label: "claude",
            account: "diff-acct-b",
            info: parse(Provider::Anthropic, &allowed),
        },
        CorpusStep {
            provider_label: "claude",
            account: "diff-acct-a",
            info: parse(Provider::Anthropic, &rejected),
        },
        // Codex: both windows reported, then a weekly-primary-only report —
        // the structurally omitted slot must CARRY FORWARD in both folds
        // (0.3.2-A D4 slot semantics).
        CorpusStep {
            provider_label: "codex",
            account: "diff-acct-cx",
            info: parse(Provider::OpenAI, &codex_both),
        },
        CorpusStep {
            provider_label: "codex",
            account: "diff-acct-cx",
            info: parse(Provider::OpenAI, &codex_weekly),
        },
    ]
}

/// The corpus as engine events (one per reported window slot), deterministic
/// times, canonical account keys.
fn corpus_events(steps: &[CorpusStep]) -> Vec<EngineEvent> {
    let mut events = Vec::new();
    let mut sequence = 0u64;
    for (index, step) in steps.iter().enumerate() {
        for payload in provider_window_payloads(step.provider_label, step.account, &step.info) {
            sequence += 1;
            events.push(
                EngineEvent::new(
                    source(),
                    sequence,
                    times(index as u64),
                    vec![account_key(step.provider_label, step.account)],
                    EnginePayload::ProviderObservation(payload),
                )
                .expect("corpus event is valid"),
            );
        }
    }
    events
}

fn decode_state(bytes: &[u8]) -> KeyedReducerState {
    serde_json::from_slice(bytes).expect("stored reducer state decodes")
}

// ---------------------------------------------------------------------------
// Gate 1 — key-for-key equality against the legacy fold (SM1b.2)
// ---------------------------------------------------------------------------

#[test]
fn differential_legacy_fold_and_engine_agree_key_for_key() {
    let anchor_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let steps = recorded_corpus(anchor_secs);

    // Legacy twin: the production fold, unchanged.
    let legacy = StateStore::new_empty();
    for step in &steps {
        legacy.update_rate_limits(step.account, step.info.clone());
    }

    // Engine: the same corpus as events, applied and drained.
    let (_path, mut store) = temp_store("legacy-diff");
    for event in corpus_events(&steps) {
        store.apply(&event).expect("corpus applies");
    }
    drain_all(&mut store, 1);

    let legacy_records = legacy.rate_limit_snapshot();
    let legacy_routing = legacy.routing_snapshot();
    let engine_rows = store.reducer_state_rows().expect("reducer rows");

    let mut accounts: Vec<(&str, &str)> = steps
        .iter()
        .map(|step| (step.provider_label, step.account))
        .collect();
    accounts.sort_unstable();
    accounts.dedup();
    assert_eq!(
        engine_rows.len(),
        accounts.len(),
        "exactly one materialized reducer state per observed account key"
    );

    for (provider_label, account) in accounts {
        let key = (
            ACCOUNT_KEY_KIND.to_owned(),
            format!("{provider_label}/{account}"),
        );
        let (_sha, bytes) = engine_rows
            .get(&key)
            .unwrap_or_else(|| panic!("engine materialized state for {key:?}"));
        let state = decode_state(bytes);
        let engine_info = state.as_rate_limit_info();
        let legacy_info = legacy_records
            .get(account)
            .unwrap_or_else(|| panic!("legacy record for {account}"));

        // Key-for-key FACT equality: the stored window facts must agree
        // field-for-field. Statuses compare under the engine's declared
        // normalization (the legacy fold keeps verbatim spellings; the
        // production predicate is case-insensitive over exactly this
        // vocabulary). Freshness stamps compare by PRESENCE: the legacy fold
        // stamps with its live wall clock while engine stamps are event
        // inputs (A11), so value equality would compare two different clocks.
        assert_eq!(
            engine_info.utilization_5h, legacy_info.utilization_5h,
            "{account}: 5h utilization diverged"
        );
        assert_eq!(
            engine_info.utilization_7d, legacy_info.utilization_7d,
            "{account}: 7d utilization diverged"
        );
        assert_eq!(
            engine_info.reset_5h, legacy_info.reset_5h,
            "{account}: 5h reset diverged"
        );
        assert_eq!(
            engine_info.reset_7d, legacy_info.reset_7d,
            "{account}: 7d reset diverged"
        );
        assert_eq!(
            normalize_window_status(engine_info.status_5h.as_deref()),
            normalize_window_status(legacy_info.status_5h.as_deref()),
            "{account}: 5h status diverged"
        );
        assert_eq!(
            normalize_window_status(engine_info.status_7d.as_deref()),
            normalize_window_status(legacy_info.status_7d.as_deref()),
            "{account}: 7d status diverged"
        );
        assert_eq!(
            engine_info.window_5h_updated_ms.is_some(),
            legacy_info.window_5h_updated_ms.is_some(),
            "{account}: 5h freshness presence diverged"
        );
        assert_eq!(
            engine_info.window_7d_updated_ms.is_some(),
            legacy_info.window_7d_updated_ms.is_some(),
            "{account}: 7d freshness presence diverged"
        );

        // DECISION equality under the production predicate, clock as input:
        // the engine's projection must decide exactly what the legacy record
        // decides, at the same instant.
        let view = state.routing_view(anchor_secs);
        assert_eq!(
            view.exhausted,
            legacy_info.is_exhausted_at(anchor_secs),
            "{account}: exhaustion decision diverged"
        );

        // And against the live routing snapshot (anchored resets are hours
        // away, so the seconds between the two clock samples cannot flip a
        // boundary).
        let routed = legacy_routing
            .accounts
            .get(account)
            .unwrap_or_else(|| panic!("routing snapshot row for {account}"));
        assert_eq!(
            view.util_5h, routed.util_5h,
            "{account}: routed 5h utilization diverged"
        );
        assert_eq!(
            view.util_7d, routed.util_7d,
            "{account}: routed 7d utilization diverged"
        );
        assert_eq!(
            view.reset_5h_secs, routed.reset_5h_secs,
            "{account}: routed 5h reset diverged"
        );
        assert_eq!(
            view.reset_7d_secs, routed.reset_7d_secs,
            "{account}: routed 7d reset diverged"
        );
        assert_eq!(
            view.exhausted, routed.exhausted,
            "{account}: routed exhaustion diverged"
        );
    }

    // The corpus genuinely exercised both decisions: at least one exhausted
    // key and one serving key (a corpus that cannot distinguish the two would
    // green a fold that hardcodes either answer).
    let decisions: Vec<bool> = legacy_records
        .values()
        .map(|record| record.is_exhausted_at(anchor_secs))
        .collect();
    assert!(
        decisions.iter().any(|&exhausted| exhausted),
        "corpus must contain an exhausted account"
    );
    assert!(
        decisions.iter().any(|&exhausted| !exhausted),
        "corpus must contain a serving account"
    );
}

// ---------------------------------------------------------------------------
// Gate 2 — cold vs incremental vs restart byte identity
// ---------------------------------------------------------------------------

#[test]
fn cold_incremental_and_restart_replays_materialize_identical_bytes() {
    let anchor_secs = 2_000_000_000; // fixed: this gate needs no live clock at all
    let steps = recorded_corpus(anchor_secs);
    let events = corpus_events(&steps);
    assert!(
        events.len() >= 8,
        "corpus must be large enough to split across pages and restarts"
    );

    // Cold: apply the whole sequence, then materialize once.
    let (_cold_path, mut cold) = temp_store("cold");
    for event in &events {
        cold.apply(event).expect("cold apply");
    }
    drain_all(&mut cold, 1);

    // Incremental: materialize after every single apply.
    let (_incr_path, mut incremental) = temp_store("incremental");
    for event in &events {
        incremental.apply(event).expect("incremental apply");
        drain_all(&mut incremental, 1);
    }

    // Restart: apply everything, materialize a strict prefix of the queue,
    // drop the store mid-backlog, reopen, finish.
    let (restart_path, mut restart) = temp_store("restart");
    for event in &events {
        restart.apply(event).expect("restart apply");
    }
    run_one(&mut restart, 1)
        .expect("first page")
        .expect("queue has work");
    drop(restart);
    let mut reopened = StateEngineStore::open(&restart_path).expect("reopen mid-drain");
    drain_all(&mut reopened, 1);

    let cold_rows = cold.reducer_state_rows().unwrap();
    let incremental_rows = incremental.reducer_state_rows().unwrap();
    let restart_rows = reopened.reducer_state_rows().unwrap();
    assert!(
        !cold_rows.is_empty(),
        "corpus materialized at least one key"
    );
    assert_eq!(
        cold_rows, incremental_rows,
        "cold and incremental replays must be BYTE-identical"
    );
    assert_eq!(
        cold_rows, restart_rows,
        "a mid-drain restart must resume to BYTE-identical state"
    );

    // The consumer cursor converged to the same watermark everywhere.
    let head = cold.acceptance_ordinal_head().unwrap();
    for store in [&cold, &incremental, &reopened] {
        assert_eq!(store.consumer_cursor(KEYED_REDUCER_CONSUMER).unwrap(), head);
    }
}

// ---------------------------------------------------------------------------
// Gate 3 — apply cost stays flat as retained history grows 10×
// ---------------------------------------------------------------------------

fn bench_event(sequence: u64, account: &str) -> EngineEvent {
    EngineEvent::new(
        source(),
        sequence,
        times(sequence),
        vec![account_key("claude", account)],
        EnginePayload::BenchEdge(throttle::state_engine::events::BenchEdgePayload {
            account: account.into(),
            provider: "claude".into(),
            family: None,
            window: throttle::state_engine::events::WindowKind::FiveHour,
            edge: if sequence.is_multiple_of(2) {
                throttle::state_engine::events::BenchEdgeKind::Benched
            } else {
                throttle::state_engine::events::BenchEdgeKind::Unbenched
            },
            reset_wall_ms: Some(1_755_500_000_000),
        }),
    )
    .expect("bench event")
}

#[test]
fn per_claim_cost_stays_flat_as_retained_history_grows_10x() {
    let (_path, mut store) = temp_store("vm-steps");
    let account = "vm-acct";
    let mut sequence = 0u64;
    let mut seed = |store: &mut StateEngineStore, count: u64| {
        for _ in 0..count {
            sequence += 1;
            store.apply(&bench_event(sequence, account)).unwrap();
        }
    };

    // Small history: 32 folded events, then measure ONE single-event claim.
    seed(&mut store, 32);
    drain_all(&mut store, 1);
    seed(&mut store, 1);
    let small = run_one(&mut store, 1).unwrap().expect("small claim");
    assert_eq!(small.events_folded, 1);

    // Grow retained history 10× at fixed key cardinality, fold it all, then
    // measure the same one-event claim again.
    seed(&mut store, 297); // total retained: 330 = 10 × 33
    drain_all(&mut store, 1);
    seed(&mut store, 1);
    let large = run_one(&mut store, 1).unwrap().expect("large claim");
    assert_eq!(large.events_folded, 1);

    for receipt in [&small, &large] {
        for statement in &receipt.statement_work {
            assert_eq!(
                statement.fullscan_steps, 0,
                "hot statement {} performed a full scan",
                statement.label
            );
        }
    }
    let (small_steps, large_steps) = (small.total_vm_steps(), large.total_vm_steps());
    assert!(
        small_steps > 0,
        "the VM-step probe must observe real statement work"
    );
    // Flat within a small constant factor: an O(retained-history) refold
    // (the DEF-553 shape) costs ~10× here and MUST fail this bound.
    assert!(
        large_steps <= small_steps.saturating_mul(3),
        "per-claim cost grew with retained history: {small_steps} -> {large_steps} VM steps \
         ({:?} -> {:?})",
        small.statement_work,
        large.statement_work
    );
}

// ---------------------------------------------------------------------------
// Durable queue semantics: crash-safe marks, oldest-first claims, bucket
// ---------------------------------------------------------------------------

#[test]
fn dirty_marks_survive_restart_and_claims_run_oldest_first() {
    let (path, mut store) = temp_store("durable-queue");
    // Key A gets a two-page backlog, then key B a small one: claims must
    // consume in global oldest-pending order (A, A, B) — a key's oldest work
    // bounds its wait; no mark is ever lost to a restart.
    let mut sequence = 0u64;
    for _ in 0..150 {
        sequence += 1;
        store.apply(&bench_event(sequence, "queue-a")).unwrap();
    }
    for _ in 0..5 {
        sequence += 1;
        store.apply(&bench_event(sequence, "queue-b")).unwrap();
    }
    let marks = store.dirty_keys().unwrap();
    assert_eq!(marks.len(), 2);
    assert_eq!(marks[0].1, "claude/queue-a", "oldest mark claims first");
    drop(store);

    // The marks are durable — a restart resumes the SAME queue.
    let mut reopened = StateEngineStore::open(&path).expect("reopen");
    let marks = reopened.dirty_keys().unwrap();
    assert_eq!(marks.len(), 2, "dirty marks survived the restart");

    let first = run_one(&mut reopened, 1).unwrap().expect("claim 1");
    assert_eq!(first.canonical_id, "claude/queue-a");
    assert_eq!(
        first.events_folded, 128,
        "one bounded page, not the backlog"
    );
    let second = run_one(&mut reopened, 1).unwrap().expect("claim 2");
    assert_eq!(second.canonical_id, "claude/queue-a");
    assert_eq!(second.events_folded, 22);
    let third = run_one(&mut reopened, 1).unwrap().expect("claim 3");
    assert_eq!(third.canonical_id, "claude/queue-b");
    assert_eq!(third.events_folded, 5);
    assert!(
        run_one(&mut reopened, 1).unwrap().is_none(),
        "queue drained"
    );
    assert!(reopened.dirty_keys().unwrap().is_empty());
    assert_eq!(
        reopened.consumer_cursor(KEYED_REDUCER_CONSUMER).unwrap(),
        155
    );
}

#[test]
fn drain_is_bounded_by_the_global_token_bucket() {
    let (_path, mut store) = temp_store("bucket-bound");
    let mut sequence = 0u64;
    // Ten keys, one event each: ten pages of pending work.
    for key in 0..10 {
        sequence += 1;
        store
            .apply(&bench_event(sequence, &format!("bucket-{key}")))
            .unwrap();
    }
    // A bucket holding three tokens at a frozen instant completes exactly
    // three pages, reports throttled, and leaves the rest durable.
    let mut bucket = GlobalWorkTokenBucket::new(1_000);
    for _ in 0..(GLOBAL_WORK_BUCKET_CAPACITY - 3) {
        assert!(bucket.take(1_000));
    }
    let receipt = drain(&mut store, &mut bucket, 1_000, 1).unwrap();
    assert!(receipt.throttled, "an empty bucket stops the turn");
    assert_eq!(receipt.pages_completed, 3);
    assert_eq!(
        store.dirty_keys().unwrap().len(),
        7,
        "the rest stayed durable"
    );
}

// ---------------------------------------------------------------------------
// Engine migration 2: the REAL v1 predecessor upgrades and materializes
// identically to a fresh replay
// ---------------------------------------------------------------------------

/// Reconstruct the exact events the v1 fixture was minted from (constants
/// documented in `tests/fixtures/migration/state-engine-v1/README.md`).
fn v1_fixture_event(account: &str, window: &str, utilization: f64, seq: u64) -> EngineEvent {
    use throttle::state_engine::events::{
        ObservedU64, ProviderObservationPayload, WindowKind, WindowStatus,
    };
    EngineEvent::new(
        EventSource {
            role: "actuator".into(),
            incarnation: "fixture-incarnation-1".into(),
            binary_version: "v1-fixture".into(),
        },
        seq,
        EventTimes {
            event_wall_ms: Some(1_755_300_000_000 + seq * 1_000),
            event_mono_ms: Some(10_000 + seq * 1_000),
            ingest_wall_ms: 1_755_300_000_100 + seq * 1_000,
        },
        vec![AffectedKey {
            kind: "account".into(),
            canonical_id: format!("claude/{account}"),
        }],
        EnginePayload::ProviderObservation(ProviderObservationPayload {
            account: account.into(),
            provider: "claude".into(),
            window: if window == "5h" {
                WindowKind::FiveHour
            } else {
                WindowKind::SevenDay
            },
            utilization: Some(utilization),
            reset_wall_ms: Some(1_755_303_600_000),
            status: WindowStatus::Allowed,
            quota_units: ObservedU64::uninspected(),
            observed_wall_ms: 1_755_300_000_000 + seq * 1_000,
        }),
    )
    .expect("fixture event reconstructs")
}

#[test]
fn v1_predecessor_upgrade_backfills_and_materializes_identically() {
    // Copy the checked-in REAL v1 store (never mutate the fixture itself).
    let fixture_db = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/migration/state-engine-v1")
        .join(STATE_ENGINE_DB_FILE);
    let dir = temp_dir("v1-upgrade");
    let upgraded_path = state_engine_db_path(&dir);
    std::fs::copy(&fixture_db, &upgraded_path).expect("fixture copies");

    // Opening with the v2 binary runs engine migration 2: ordinals/work/dirty
    // backfill for the two ACCEPTED events; the quarantined sequence-4 event
    // stays unpublished until its gap repairs.
    let mut upgraded = StateEngineStore::open(&upgraded_path).expect("v1 store upgrades");
    assert_eq!(upgraded.acceptance_ordinal_head().unwrap(), 2);
    let marks = upgraded.dirty_keys().unwrap();
    assert_eq!(marks.len(), 1, "only the accepted key is dirty");
    assert_eq!(marks[0].1, "claude/acct-fx-a");
    assert_eq!(
        upgraded
            .open_gaps("actuator", "fixture-incarnation-1")
            .unwrap(),
        vec![(3, 3)],
        "the durable gap survived the migration"
    );

    // Idempotency survives the upgrade: replaying a backfilled event returns
    // its ORIGINAL receipt and publishes nothing new.
    let replay = upgraded
        .apply(&v1_fixture_event("acct-fx-a", "5h", 0.32, 1))
        .unwrap();
    assert!(replay.replayed);
    assert!(replay.published_ordinals.is_empty());

    // Filling the gap promotes sequence 4 and publishes ordinals 3 and 4.
    let fill = upgraded
        .apply(&v1_fixture_event("acct-fx-a", "5h", 0.4, 3))
        .unwrap();
    assert_eq!(fill.published_ordinals, vec![3, 4]);
    drain_all(&mut upgraded, 1);

    // A fresh v2 store replaying the same four events cold materializes
    // BYTE-identical reducer state — the upgraded predecessor lost nothing
    // and invented nothing.
    let (_fresh_path, mut fresh) = temp_store("v1-fresh-twin");
    for event in [
        v1_fixture_event("acct-fx-a", "5h", 0.32, 1),
        v1_fixture_event("acct-fx-a", "7d", 0.11, 2),
        v1_fixture_event("acct-fx-b", "5h", 0.5, 4),
        v1_fixture_event("acct-fx-a", "5h", 0.4, 3),
    ] {
        fresh.apply(&event).unwrap();
    }
    drain_all(&mut fresh, 1);
    assert_eq!(
        upgraded.reducer_state_rows().unwrap(),
        fresh.reducer_state_rows().unwrap(),
        "upgraded predecessor and fresh replay must materialize identically"
    );
}

// ---------------------------------------------------------------------------
// 0.3.4-B2e (SM1e) — the REAL seam, driven both ways
// ---------------------------------------------------------------------------
//
// Gates 1-3 above prove the reducers against the legacy fold at the module
// boundary. The gates below drive the PRODUCTION seam: two `StateStore`s fed
// the same recorded corpus through the real write path
// (`update_rate_limits` / `clear_rate_limits`), one with the engine attached
// (decision reads = the engine's committed projection, the serve daemon's
// compile-time default), one bare (decision reads = the legacy fold, the
// pre-B2e shape). Divergence anywhere — snapshot facts, exhaustion, or an
// actual `pick_account` decision — is a red gate, never a tolerance.

use std::collections::HashSet;

use throttle::config::{AccountConfig, RoutingStrategy};
use throttle::router::pick_account;
use throttle::state::{CodexLimitSignal, RoutingSnapshot};
use throttle::state_engine::host::{EngineHost, ObservationIngest};
use throttle::state_engine::store::StateEngineStore as RawEngineStore;

fn seam_labels() -> std::collections::HashMap<String, String> {
    [
        ("diff-acct-a", "claude"),
        ("diff-acct-b", "claude"),
        ("diff-acct-cx", "codex"),
        // DEF-605 clear-then-single-slot re-observation subject.
        ("diff-acct-rs", "codex"),
        // DEF-606 windowless-observation subject.
        ("diff-acct-wl", "codex"),
    ]
    .into_iter()
    .map(|(account, label)| (account.to_owned(), label.to_owned()))
    .collect()
}

fn seam_account(name: &str) -> AccountConfig {
    AccountConfig {
        name: name.into(),
        plan_type: "max".into(),
        provider: Provider::Anthropic,
        credential: None,
        broker_lease: None,
        upstream_url: None,
        model: None,
        fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
        billing_target: Default::default(),
        fable_credit_budget_usd: None,
        on_credit_cap: Default::default(),
        team_id: None,
    }
}

/// Load a real `StateStore` rooted in `dir` and (optionally) attach the real
/// engine — the exact construction `edge_runtime::serve` performs.
fn seam_store(dir: &Path, attach_engine: bool, incarnation: &str) -> throttle::state::StateStore {
    let mut store = throttle::state::StateStore::load(&dir.join("state.json"));
    if attach_engine {
        let anchor_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;
        store
            .attach_state_engine(
                dir,
                seam_labels(),
                incarnation.to_owned(),
                "b2e-test".to_owned(),
                anchor_ms,
                0,
            )
            .expect("engine attaches at the real composition seam");
        assert!(
            store.engine_reads_active(),
            "attached store must serve decision reads from the engine"
        );
    } else {
        assert!(
            !store.engine_reads_active(),
            "bare store must keep legacy-fold reads"
        );
    }
    store
}

/// Field-for-field decision-input equality of two routing snapshots (only
/// `now_secs` — two separate clock samples — is exempt; the corpus anchors
/// every reset hours away so the sampling gap cannot flip a boundary).
fn assert_snapshots_identical(engine: &RoutingSnapshot, legacy: &RoutingSnapshot, context: &str) {
    let mut engine_names: Vec<&String> = engine.accounts.keys().collect();
    let mut legacy_names: Vec<&String> = legacy.accounts.keys().collect();
    engine_names.sort();
    legacy_names.sort();
    assert_eq!(
        engine_names, legacy_names,
        "{context}: account key sets diverged"
    );
    for (name, engine_row) in &engine.accounts {
        let legacy_row = &legacy.accounts[name];
        assert_eq!(
            engine_row.available, legacy_row.available,
            "{context}/{name}: available"
        );
        assert_eq!(
            engine_row.exhausted, legacy_row.exhausted,
            "{context}/{name}: exhausted"
        );
        assert_eq!(
            engine_row.health_check_failed, legacy_row.health_check_failed,
            "{context}/{name}: health_check_failed"
        );
        assert_eq!(
            engine_row.cooldown_until_ms, legacy_row.cooldown_until_ms,
            "{context}/{name}: cooldown_until_ms"
        );
        assert_eq!(
            engine_row.util_5h, legacy_row.util_5h,
            "{context}/{name}: util_5h"
        );
        assert_eq!(
            engine_row.util_7d, legacy_row.util_7d,
            "{context}/{name}: util_7d"
        );
        assert_eq!(
            engine_row.reset_5h_secs, legacy_row.reset_5h_secs,
            "{context}/{name}: reset_5h"
        );
        assert_eq!(
            engine_row.reset_7d_secs, legacy_row.reset_7d_secs,
            "{context}/{name}: reset_7d"
        );
        assert_eq!(
            engine_row.burst_request_count, legacy_row.burst_request_count,
            "{context}/{name}: burst_request_count"
        );
    }
}

#[test]
fn real_seam_decisions_identical_engine_and_legacy() {
    let anchor_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let steps = recorded_corpus(anchor_secs);

    let engine_dir = temp_dir("seam-engine");
    let legacy_dir = temp_dir("seam-legacy");
    let engine_store = seam_store(&engine_dir, true, "seam-inc-1");
    let legacy_store = seam_store(&legacy_dir, false, "unused");

    // The same recorded corpus through the REAL production write path on
    // both stores, including a mid-corpus clear + re-observation so the
    // removal/re-add seam is exercised, not just the observation seam.
    for (index, step) in steps.iter().enumerate() {
        engine_store.update_rate_limits(step.account, step.info.clone());
        legacy_store.update_rate_limits(step.account, step.info.clone());
        if index == 1 {
            assert!(engine_store.clear_rate_limits("diff-acct-b"));
            assert!(legacy_store.clear_rate_limits("diff-acct-b"));
            let reobserve = steps
                .iter()
                .find(|s| s.account == "diff-acct-b")
                .expect("corpus has diff-acct-b");
            engine_store.update_rate_limits("diff-acct-b", reobserve.info.clone());
            legacy_store.update_rate_limits("diff-acct-b", reobserve.info.clone());
        }
    }

    // The two production shapes the B2e panel found the corpus missing
    // (DEF-605, DEF-606), driven through the SAME real write path on both
    // substrates:
    //
    // DEF-605 — a durable clear followed by a SINGLE-slot re-observation
    // (ChatGPT Pro reports a weekly primary with `secondary: null`; Kimi
    // re-observes after its own `clear_rate_limits` calls in
    // `src/provider/kimi_usage.rs`). The masked engine key's unreported slot
    // must not resurrect pre-clear facts into the decision projection.
    let cx_both = steps
        .iter()
        .find(|s| s.account == "diff-acct-cx")
        .expect("corpus has the codex both-windows step");
    let cx_weekly = steps
        .iter()
        .filter(|s| s.account == "diff-acct-cx")
        .nth(1)
        .expect("corpus has the codex weekly-primary step");
    for store in [&engine_store, &legacy_store] {
        store.update_rate_limits("diff-acct-rs", cx_both.info.clone());
        assert!(store.clear_rate_limits("diff-acct-rs"));
        store.update_rate_limits("diff-acct-rs", cx_weekly.info.clone());
    }
    // DEF-606 — a windowless observation: both window slots structurally
    // absent, the record carrying only the Codex limit-signal field (the
    // shape `quota.rs::maybe_emit_codex_rate` emits when neither window has a
    // used_percent and `proxy.rs::codex_stream_rate_limit_info` then builds).
    // It must still enter the read projection so the substrates' account key
    // sets stay identical and the twin-convergence oracle stays quiet.
    let windowless = RateLimitInfo {
        codex_limit_signal: Some(CodexLimitSignal::Unknown),
        ..RateLimitInfo::default()
    };
    engine_store.update_rate_limits("diff-acct-wl", windowless.clone());
    legacy_store.update_rate_limits("diff-acct-wl", windowless);

    // DEF-607 (the gate's own vacuity): every comparison below is only
    // evidence if the engine leg is GENUINELY engine-serving. A fault latched
    // anywhere in the corpus silently flips `routing_snapshot` back to the
    // legacy fold and the gate compares legacy to legacy — green whether the
    // engine substrate is right, wrong, or broken. Bind the leg: fault-free
    // after the corpus, fault-free after the compared snapshot, and the
    // snapshot provably SERVED from the projection (the marker moved).
    assert!(
        engine_store.engine_reads_active(),
        "engine leg latched a fault during the corpus — the comparisons below \
         would be legacy-vs-legacy"
    );
    let projection_reads_before = engine_store.engine_projection_reads();
    let engine_snap = engine_store.routing_snapshot();
    let legacy_snap = legacy_store.routing_snapshot();
    assert!(
        engine_store.engine_projection_reads() > projection_reads_before,
        "positive marker: the compared snapshot must have been served from the \
         engine projection, not the legacy fallback"
    );
    assert!(
        engine_store.engine_reads_active(),
        "engine leg must remain fault-free through the compared snapshot"
    );
    assert_snapshots_identical(&engine_snap, &legacy_snap, "post-corpus");

    // DEF-605's explicit tell, independent of the twin comparison: the
    // cleared, unreported short window must be GONE from the engine substrate
    // (the weekly re-observation reported only the long slot).
    assert_eq!(
        engine_snap.accounts["diff-acct-rs"].reset_5h_secs, None,
        "pre-clear 5h facts resurrected into the decision projection"
    );

    // Non-vacuity: the corpus must exercise BOTH decisions on the seam.
    assert!(
        engine_snap.accounts.values().any(|row| row.exhausted),
        "corpus must produce an exhausted account through the real seam"
    );
    assert!(
        engine_snap.accounts.values().any(|row| !row.exhausted),
        "corpus must keep a serving account through the real seam"
    );

    // IDENTICAL DECISIONS: the production router picks the same account from
    // both substrates under every strategy the config can select here.
    let candidates: Vec<AccountConfig> = ["diff-acct-a", "diff-acct-b"]
        .iter()
        .map(|name| seam_account(name))
        .collect();
    for strategy in [
        RoutingStrategy::Maximus,
        RoutingStrategy::Optimal,
        RoutingStrategy::Carousel,
        RoutingStrategy::Cushion,
        RoutingStrategy::Stagger,
    ] {
        let engine_pick = pick_account(
            &candidates,
            &engine_store,
            &engine_snap,
            None,
            &HashSet::new(),
            0,
            600,
            strategy,
            60,
            None,
        )
        .map(|account| account.name.clone());
        let legacy_pick = pick_account(
            &candidates,
            &legacy_store,
            &legacy_snap,
            None,
            &HashSet::new(),
            0,
            600,
            strategy,
            60,
            None,
        )
        .map(|account| account.name.clone());
        assert_eq!(
            engine_pick, legacy_pick,
            "pick_account diverged under {strategy:?}"
        );
        assert!(
            engine_pick.is_some(),
            "the corpus leaves a routable candidate under {strategy:?}"
        );
    }

    // Twin comparability (SM1e: the legacy fold is retained AND comparable):
    // the attached store's own legacy twin must carry the same facts the
    // engine projection served.
    let twin = engine_store.rate_limit_snapshot();
    for (name, engine_row) in &engine_snap.accounts {
        let record = twin
            .get(name)
            .unwrap_or_else(|| panic!("twin record for {name}"));
        let now_secs = engine_snap.now_secs;
        assert_eq!(
            record.is_exhausted_at(now_secs),
            engine_row.exhausted,
            "{name}: twin exhaustion diverged from engine projection"
        );
    }

    // The convergence oracle the maintenance cycle runs (the SAME production
    // code path) must be QUIET on this healthy corpus: zero cumulative twin
    // divergences. A nonzero count here is DEF-606's noise tell — a twin key
    // the projection cannot back, warn-spamming every 300 s in production.
    assert_eq!(
        engine_store.verify_engine_twin_convergence(),
        Some(0),
        "healthy corpus must leave the twin and the projection converged"
    );
    assert!(
        engine_store.engine_reads_active(),
        "engine leg fault-free at gate exit"
    );

    let _ = std::fs::remove_dir_all(&engine_dir);
    let _ = std::fs::remove_dir_all(&legacy_dir);
}

// ---------------------------------------------------------------------------
// Gate: attach-time reconciliation (the restart contract, fast legs)
// ---------------------------------------------------------------------------

fn simple_record(util_5h: f64, reset_secs: u64, stamp_ms: u64) -> RateLimitInfo {
    RateLimitInfo {
        utilization_5h: Some(util_5h),
        reset_5h: Some(reset_secs),
        status_5h: Some("allowed".into()),
        window_5h_updated_ms: Some(stamp_ms),
        updated_ms: stamp_ms,
        ..RateLimitInfo::default()
    }
}

#[test]
fn attach_reconciliation_converges_engine_and_legacy() {
    let anchor_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let anchor_ms = anchor_secs * 1_000;
    let reset = anchor_secs + 3_600;

    // (a) Legacy-only records import into the engine at attach.
    let dir = temp_dir("reconcile-import");
    let legacy_stamp_ms = {
        let bare = throttle::state::StateStore::load(&dir.join("state.json"));
        bare.update_rate_limits("diff-acct-a", simple_record(0.41, reset, 0));
        bare.flush_sync();
        // The production write path RESTAMPS updated_ms/window_5h_updated_ms
        // with wall-now, ignoring the fixture's 0. Read the PERSISTED stamp
        // back so leg (b)'s engine observation can be made strictly fresher
        // by construction: deriving it from anchor_ms races wall time on a
        // starved runner (latent #185), where the legacy record ends up
        // strictly fresher and legacy_slot_wins CORRECTLY imports 0.41.
        let persisted = bare.rate_limit_snapshot();
        let record = &persisted["diff-acct-a"];
        record
            .window_5h_updated_ms
            .unwrap_or(0)
            .max(record.updated_ms)
    };
    // The engine stamp legs (b) and (c) pivot on: strictly fresher than the
    // persisted legacy record regardless of scheduler delay.
    let engine_stamp_ms = legacy_stamp_ms + 1_500;
    {
        let attached = seam_store(&dir, true, "reconcile-inc-1");
        let snap = attached.routing_snapshot();
        assert_eq!(
            snap.accounts["diff-acct-a"].util_5h, 0.41,
            "imported fact serves"
        );
        drop(attached);
        let mut raw = RawEngineStore::open(&dir.join(STATE_ENGINE_DB_FILE)).unwrap();
        let state = raw
            .reducer_state("account", "claude/diff-acct-a")
            .unwrap()
            .expect("legacy-only record was durably imported");
        assert_eq!(state.as_rate_limit_info().utilization_5h, Some(0.41));
    }

    // (b) An engine-fresher slot wins at attach and REPAIRS the legacy twin
    // (the kill9/debounce recovery this store exists for).
    {
        let host = EngineHost::open(
            &dir,
            seam_labels(),
            "reconcile-inc-2".into(),
            "b2e-test".into(),
            anchor_ms,
            0,
        )
        .unwrap();
        let fresher = simple_record(0.93, reset, engine_stamp_ms);
        host.ingest_observation(
            ObservationIngest {
                provider_label: "claude",
                account: "diff-acct-a",
                record: &fresher,
                reported_5h: true,
                reported_7d: false,
                edges: &[],
                ingest_wall_ms: engine_stamp_ms,
            },
            |_| {},
        )
        .unwrap();
    }
    {
        let attached = seam_store(&dir, true, "reconcile-inc-3");
        let snap = attached.routing_snapshot();
        assert_eq!(
            snap.accounts["diff-acct-a"].util_5h, 0.93,
            "engine-fresher slot serves after restart"
        );
        let twin = attached.rate_limit_snapshot();
        assert_eq!(
            twin["diff-acct-a"].utilization_5h,
            Some(0.93),
            "legacy twin repaired from the fresher engine slot"
        );
    }

    // (c) A legacy-fresher write while the engine was down wins and is
    // imported over the stale engine slot.
    {
        // The legacy write must be STRICTLY fresher than the engine's
        // engine_stamp_ms stamp for this leg to test the legacy-wins arm.
        loop {
            let now_ms = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64;
            if now_ms > engine_stamp_ms + 100 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        let bare = throttle::state::StateStore::load(&dir.join("state.json"));
        bare.update_rate_limits("diff-acct-a", simple_record(0.55, reset, 0));
        bare.flush_sync();
    }
    {
        let attached = seam_store(&dir, true, "reconcile-inc-4");
        let snap = attached.routing_snapshot();
        assert_eq!(
            snap.accounts["diff-acct-a"].util_5h, 0.55,
            "legacy-fresher slot wins reconciliation"
        );
        drop(attached);
        let mut raw = RawEngineStore::open(&dir.join(STATE_ENGINE_DB_FILE)).unwrap();
        let state = raw
            .reducer_state("account", "claude/diff-acct-a")
            .unwrap()
            .expect("account stays durably backed");
        assert_eq!(
            state.as_rate_limit_info().utilization_5h,
            Some(0.55),
            "legacy-fresher fact imported into the engine"
        );
    }

    // (d) A clear while the daemon was down masks the engine key at attach —
    // the cleared account must NOT resurrect from the engine store.
    {
        let bare = throttle::state::StateStore::load(&dir.join("state.json"));
        assert!(bare.clear_rate_limits("diff-acct-a"));
        bare.flush_sync();
    }
    {
        let attached = seam_store(&dir, true, "reconcile-inc-5");
        let snap = attached.routing_snapshot();
        assert!(
            !snap.accounts.contains_key("diff-acct-a"),
            "cleared account must not resurrect from the engine store"
        );
        // And a NEW observation after the clear unmasks it again.
        attached.update_rate_limits("diff-acct-a", simple_record(0.11, reset, 0));
        // DEF-607/F6: this leg writes through the engine AFTER the attach-time
        // health assert, so the 0.11 read alone is satisfiable by the legacy
        // fallback (an ingest error on the masked key latches the fault and
        // the snapshot serves the legacy fold). Bind the DURABLE unmask
        // specifically: fault-free after the write, and the engine's own
        // reducer state re-added and carrying the re-observed fact.
        assert!(
            attached.engine_reads_active(),
            "post-clear re-observation faulted the engine — the unmask read \
             below would be served by the legacy fallback"
        );
        let snap = attached.routing_snapshot();
        assert_eq!(
            snap.accounts["diff-acct-a"].util_5h, 0.11,
            "re-observed account serves fresh facts after a durable clear"
        );
        drop(attached);
        let mut raw = RawEngineStore::open(&dir.join(STATE_ENGINE_DB_FILE)).unwrap();
        let state = raw
            .reducer_state("account", "claude/diff-acct-a")
            .unwrap()
            .expect("re-observed account is durably backed");
        assert!(
            state.present,
            "the durable engine key must be UNMASKED by the re-observation"
        );
        assert_eq!(
            state.as_rate_limit_info().utilization_5h,
            Some(0.11),
            "the durable engine facts must carry the re-observed value"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// DEF-604 regression pin — attach and hosting are TOTAL over the documented
// production exhaustion envelope (status=rejected, utilization >= 1.0)
// ---------------------------------------------------------------------------
//
// Unrepaired B2e refused `utilization > 1.0` at event validation; the record
// persists in state.json, so EVERY restart re-hit `InvalidUtilization` in the
// attach reconciliation's Phase A import and `attach_state_engine` returned
// Err — the engine was never hosted for as long as any account held an
// over-full slot, i.e. exactly during the exhaustion episodes the decision
// substrate exists to arbitrate.

#[test]
fn attach_hosts_engine_over_persisted_production_exhaustion_envelope() {
    let anchor_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let dir = temp_dir("exhaustion-attach");
    {
        let bare = throttle::state::StateStore::load(&dir.join("state.json"));
        bare.update_rate_limits(
            "diff-acct-a",
            RateLimitInfo {
                utilization_5h: Some(0.5),
                reset_5h: Some(anchor_secs + 3_600),
                status_5h: Some("allowed".into()),
                // The production envelope: rejected with a finite utilization
                // AT OR ABOVE 1.0 and a future reset (`window_is_exhausted`;
                // `parse_anthropic` surfaces the header verbatim).
                utilization_7d: Some(1.01),
                reset_7d: Some(anchor_secs + 6 * 86_400),
                status_7d: Some("rejected".into()),
                ..RateLimitInfo::default()
            },
        );
        bare.flush_sync();
    }
    // `seam_store` asserts `engine_reads_active` right after attach, so an
    // attach refusal or an import fault is red HERE, not merely quiet.
    let attached = seam_store(&dir, true, "exhaustion-inc-1");
    let projection_reads_before = attached.engine_projection_reads();
    let snap = attached.routing_snapshot();
    assert!(
        attached.engine_reads_active(),
        "the engine must stay hosted through an exhaustion episode"
    );
    assert!(
        attached.engine_projection_reads() > projection_reads_before,
        "the exhaustion decision must be served from the engine projection"
    );
    let row = &snap.accounts["diff-acct-a"];
    assert!(
        row.exhausted,
        "the over-full rejected envelope must decide exhausted"
    );
    assert_eq!(
        row.util_7d, 1.01,
        "over-full utilization serves verbatim, never clamped"
    );
    assert_eq!(
        attached.verify_engine_twin_convergence(),
        Some(0),
        "the imported exhaustion record must converge twin and projection"
    );
    // Durably: the engine store itself carries the over-full fact.
    drop(attached);
    let mut raw = RawEngineStore::open(&dir.join(STATE_ENGINE_DB_FILE)).unwrap();
    let state = raw
        .reducer_state("account", "claude/diff-acct-a")
        .unwrap()
        .expect("the exhaustion record was durably imported");
    assert_eq!(state.as_rate_limit_info().utilization_7d, Some(1.01));
    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// Gate: restart equivalence — kill -9 under a live write storm
// ---------------------------------------------------------------------------
//
// The child branch of this test IS the load generator: a real StateStore with
// the engine attached (the serve construction), storming observations across
// four accounts through the production write path until the parent SIGKILLs
// it mid-storm. The parent then proves the SM1e restart contract:
//   1. nothing the child CONFIRMED (progress line flushed after the write
//      returned) is below the engine's surviving watermark — synchronous
//      apply means kill9 loses no confirmed observation;
//   2. catch-up is bounded by the unfolded suffix: reopening folds exactly
//      the pending pages, and attach-time reconciliation invents no events
//      on top of the surviving watermark;
//   3. the rebuilt decision state — durable rows, read projection, and the
//      repaired legacy twin — is one converged fact set at that watermark.

const KILL9_CHILD_ENV: &str = "STATE_ENGINE_B2E_KILL9_CHILD";
const KILL9_DIR_ENV: &str = "STATE_ENGINE_B2E_KILL9_DIR";
const KILL9_TEST_NAME: &str = "restart_equivalence_kill9_under_load";
const KILL9_ACCOUNTS: [&str; 4] = ["diff-acct-a", "diff-acct-b", "diff-acct-cx", "kill9-acct-d"];

/// The engine canonical key for one stormed account (diff-acct-cx keeps its
/// codex label from `seam_labels`; the rest are claude).
fn kill9_canonical(account: &str) -> String {
    if account == "diff-acct-cx" {
        format!("codex/{account}")
    } else {
        format!("claude/{account}")
    }
}
/// Rounds the parent waits for before killing (the storm is much faster than
/// the parent's reader, so the kill lands mid-write in practice).
const KILL9_MIN_ROUNDS: u64 = 120;

/// util_5h encodes the round number exactly (integer / 2^20 is float-exact),
/// so the parent can decode which observation each folded fact came from.
fn kill9_round_util(round: u64) -> f64 {
    (round as f64) / 1_048_576.0
}

fn kill9_round_of(util: f64) -> u64 {
    (util * 1_048_576.0).round() as u64
}

#[test]
fn restart_equivalence_kill9_under_load() {
    use std::io::BufRead as _;

    if std::env::var_os(KILL9_CHILD_ENV).is_some() {
        // ── CHILD: the write storm on the real seam ──────────────────────
        let dir = PathBuf::from(std::env::var_os(KILL9_DIR_ENV).expect("kill9 dir env"));
        let anchor_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let reset = anchor_secs + 3_600;
        let mut labels = seam_labels();
        labels.insert("kill9-acct-d".into(), "claude".into());
        let mut store = throttle::state::StateStore::load(&dir.join("state.json"));
        store
            .attach_state_engine(
                &dir,
                labels,
                "kill9-child-inc".into(),
                "b2e-test".into(),
                anchor_secs * 1_000,
                0,
            )
            .expect("child attaches the engine");
        assert!(store.engine_reads_active());
        let mut round: u64 = 0;
        loop {
            round += 1;
            for account in KILL9_ACCOUNTS {
                store.update_rate_limits(account, simple_record(kill9_round_util(round), reset, 0));
            }
            // Confirmed AFTER every write of the round returned: the parent
            // may only rely on rounds it saw confirmed here.
            println!("kill9-round-complete {round}");
            use std::io::Write as _;
            std::io::stdout().flush().expect("child stdout flush");
        }
    }

    // ── PARENT ───────────────────────────────────────────────────────────
    let dir = temp_dir("kill9");
    let mut child = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args(["--exact", KILL9_TEST_NAME, "--nocapture"])
        .env(KILL9_CHILD_ENV, "1")
        .env(KILL9_DIR_ENV, &dir)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        .spawn()
        .expect("spawn kill9 writer child");
    let stdout = child.stdout.take().expect("child stdout");
    let mut reader = std::io::BufReader::new(stdout);
    let mut confirmed_round: u64 = 0;
    let mut line = String::new();
    while confirmed_round < KILL9_MIN_ROUNDS {
        line.clear();
        let read = reader.read_line(&mut line).expect("read child progress");
        assert_ne!(
            read, 0,
            "kill9 child exited before reaching the kill window"
        );
        if let Some(rest) = line.trim().strip_prefix("kill9-round-complete ") {
            confirmed_round = rest.parse().expect("child round number");
        }
    }
    // SIGKILL mid-storm — no drain, no shutdown path.
    child.kill().expect("SIGKILL the writer child");
    let _ = child.wait();

    // 1. The surviving durable state, BEFORE anything refolds: raw open does
    //    not fold (only `EngineHost::open` drains), so this is the exact
    //    kill-instant watermark.
    let engine_db = dir.join(STATE_ENGINE_DB_FILE);
    let (pre_head, pre_cursor, pre_pending, pre_facts) = {
        let mut raw = RawEngineStore::open(&engine_db).expect("surviving store opens");
        let head = raw.acceptance_ordinal_head().unwrap();
        let cursor = raw.consumer_cursor(KEYED_REDUCER_CONSUMER).unwrap();
        let pending: u64 = raw
            .dirty_keys()
            .unwrap()
            .iter()
            .map(|(_, _, pending, _)| *pending)
            .sum();
        let mut facts: Vec<(String, u64)> = Vec::new();
        for account in KILL9_ACCOUNTS {
            if let Some(state) = raw
                .reducer_state("account", &kill9_canonical(account))
                .unwrap()
            {
                let util = state
                    .as_rate_limit_info()
                    .utilization_5h
                    .expect("storm always reports 5h");
                facts.push((account.to_owned(), kill9_round_of(util)));
            }
        }
        (head, cursor, pending, facts)
    };
    assert!(pre_head > 0, "the storm reached the durable store");
    assert!(
        pre_cursor <= pre_head,
        "consumer cursor cannot pass the acceptance head"
    );
    // Catch-up is bounded by the suffix the kill left unfolded.
    assert_eq!(
        pre_pending,
        pre_head - pre_cursor,
        "pending dirty work must be exactly the unfolded acceptance suffix"
    );

    // 2. Rebuild through the REAL serve construction (EngineHost::open drains
    //    the suffix; attach reconciles; reads switch to the projection).
    let mut labels = seam_labels();
    labels.insert("kill9-acct-d".into(), "claude".into());
    let mut rebuilt = throttle::state::StateStore::load(&dir.join("state.json"));
    let report = rebuilt
        .attach_state_engine(
            &dir,
            labels,
            "kill9-parent-inc".into(),
            "b2e-test".into(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis() as u64,
            0,
        )
        .expect("rebuild attaches");
    assert!(rebuilt.engine_reads_active());
    // Reconciliation neutrality in the kill9 case: the engine was written
    // synchronously FIRST on every observation, so the debounced state.json
    // can never be fresher and attach must import and mask nothing.
    assert_eq!(
        report.imported_accounts, 0,
        "kill9 rebuild must import nothing"
    );
    assert_eq!(report.masked_accounts, 0, "kill9 rebuild must mask nothing");

    // 3. Same-watermark equality and durability floor.
    let snap = rebuilt.routing_snapshot();
    let twin = rebuilt.rate_limit_snapshot();
    let mut post_facts: Vec<(String, u64)> = Vec::new();
    for account in KILL9_ACCOUNTS {
        let row = snap
            .accounts
            .get(account)
            .unwrap_or_else(|| panic!("rebuilt snapshot row for {account}"));
        let served_round = kill9_round_of(row.util_5h);
        // Durability: nothing the child CONFIRMED is lost. (The kill can land
        // after unconfirmed writes, so served_round may EXCEED the last
        // confirmed round — that is durability working, never a failure.)
        assert!(
            served_round >= confirmed_round,
            "{account}: rebuilt round {served_round} lost confirmed round {confirmed_round}"
        );
        // The repaired twin agrees with the projection at the same watermark
        // (state.json's 100 ms debounce may have lost the tail; attach must
        // have repaired it from the engine).
        let twin_round = kill9_round_of(
            twin[account]
                .utilization_5h
                .expect("twin repaired with 5h fact"),
        );
        assert_eq!(
            twin_round, served_round,
            "{account}: twin and projection must agree at the rebuilt watermark"
        );
        post_facts.push((account.to_owned(), served_round));
    }
    // And the rebuilt facts equal the surviving durable state at the SAME
    // watermark: folded prefix facts + exactly the pending suffix, nothing
    // else (attach invents no events on top of the surviving watermark).
    {
        drop(rebuilt);
        let mut raw = RawEngineStore::open(&engine_db).expect("post-attach reopen");
        assert_eq!(
            raw.acceptance_ordinal_head().unwrap(),
            pre_head,
            "attach must not invent events beyond the surviving watermark"
        );
        assert_eq!(
            raw.consumer_cursor(KEYED_REDUCER_CONSUMER).unwrap(),
            pre_head,
            "catch-up must consume exactly the surviving suffix"
        );
        assert!(
            raw.dirty_keys().unwrap().is_empty(),
            "no pending work survives the rebuild"
        );
        for (account, served_round) in &post_facts {
            let state = raw
                .reducer_state("account", &kill9_canonical(account))
                .unwrap()
                .expect("durable state for every stormed account");
            assert_eq!(
                kill9_round_of(state.as_rate_limit_info().utilization_5h.unwrap()),
                *served_round,
                "{account}: durable rows and served projection diverged"
            );
        }
        for (account, pre_round) in &pre_facts {
            let (_, post_round) = post_facts
                .iter()
                .find(|(name, _)| name == account)
                .expect("account persists across rebuild");
            assert!(
                post_round >= pre_round,
                "{account}: rebuild moved a fact backwards ({pre_round} -> {post_round})"
            );
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------------------------------------------------------------------------
// DEF-603 regression pin — engine event bytes are float-round-trip stable
// ---------------------------------------------------------------------------
//
// The kill9 restart gate above found this defect on its first watched-red
// run: serde_json's DEFAULT float parse is lossy in the last ulp, so a stored
// provider observation whose utilization was not parse-exact (e.g. 95/2^20,
// bits ...048 reparsed as ...049) failed `decode_event`'s re-seal Checksum
// and permanently wedged its dirty page (`Reduce(Decode)`) at reopen. The
// `float_roundtrip` serde_json feature is the fix; this pin holds the exact
// reproducer plus a sweep so the feature can never silently drop out of
// Cargo.toml (removing it turns this red before any restart gate has to).
#[test]
fn engine_event_bytes_are_float_roundtrip_stable() {
    use throttle::state_engine::events::{decode_event, encode_event};

    let observation = |sequence: u64, utilization: f64| {
        EngineEvent::new(
            source(),
            sequence,
            times(sequence),
            vec![account_key("claude", "roundtrip-acct")],
            EnginePayload::ProviderObservation(
                throttle::state_engine::events::ProviderObservationPayload {
                    account: "roundtrip-acct".into(),
                    provider: "claude".into(),
                    window: throttle::state_engine::events::WindowKind::FiveHour,
                    utilization: Some(utilization),
                    reset_wall_ms: Some(1_786_943_597_000),
                    status: throttle::state_engine::events::WindowStatus::Allowed,
                    quota_units: throttle::state_engine::events::ObservedU64::uninspected(),
                    observed_wall_ms: 1_786_939_998_548,
                },
            ),
        )
        .expect("observation constructs")
    };

    // The exact first-caught value, then a dense sweep of the same family.
    let mut sequence = 0;
    for round in [95u64, 1, 7, 33, 127, 511, 1_000, 65_535, 1_048_575] {
        sequence += 1;
        let event = observation(sequence, round as f64 / 1_048_576.0);
        let bytes = encode_event(&event).expect("event encodes");
        let decoded = decode_event(&bytes).unwrap_or_else(|error| {
            panic!("round {round}: stored bytes must decode+re-seal cleanly, got {error:?}")
        });
        assert_eq!(
            encode_event(&decoded).expect("decoded event re-encodes"),
            bytes,
            "round {round}: decode/encode must be BYTE-stable"
        );
    }
}
