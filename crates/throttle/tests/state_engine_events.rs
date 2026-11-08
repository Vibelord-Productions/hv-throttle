//! 0.3.4-B2a (SM1a) detectors for the durable-actuator state-engine event
//! spine: write-once idempotency, provenance-conflict refusal, frozen
//! size/cardinality bounds, per-source gap quarantine at the ported ceiling,
//! contiguous promotion on gap repair, the `REQUIRED_EVENT_INDEXES` /
//! `INDEXED BY` probe, frame-codec refusals, omitted-vs-zero evidence, and
//! reopen durability.
//!
//! Deliberately durable-cohort named (no `v2_`/`shadow_` prefix): the engine
//! is actuator substrate. sqlite-gated via `[[test]]` `required-features`.

#![cfg(feature = "sqlite")]

use std::path::PathBuf;

use throttle::state_engine::events::{
    decode_frame, encode_event, encode_frame, AccountChange, AccountLifecyclePayload, AffectedKey,
    BenchEdgeKind, BenchEdgePayload, CooldownExpiryPayload, EngineEvent, EnginePayload, EventError,
    EventSource, EventTimes, EvidenceState, FrameError, FrameHeader, ObservedU64,
    ProviderObservationPayload, TeamPermitKind, TeamPermitPayload, WindowKind, WindowRollPayload,
    WindowStatus, ENGINE_PROTOCOL_VERSION, MAX_AFFECTED_KEYS_PER_EVENT, MAX_EVENT_BYTES,
    MAX_FRAME_BYTES, MAX_ID_BYTES, MAX_QUARANTINED_EVENTS_PER_SOURCE,
};
use throttle::state_engine::store::{
    ApplyError, EventDisposition, StateEngineStore, StoreOpenError, REQUIRED_EVENT_INDEXES,
    REQUIRED_INDEXED_STATEMENTS, STATE_ENGINE_SCHEMA_VERSION,
};
use throttle::state_engine::{state_engine_db_path, STATE_ENGINE_DB_FILE};

// The event ceiling must leave frame headroom or the arm below is vacuous.
const _: () = assert!(MAX_EVENT_BYTES < MAX_FRAME_BYTES);

fn temp_store(label: &str) -> (PathBuf, StateEngineStore) {
    let dir =
        std::env::temp_dir().join(format!("throttle-engine-{label}-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = state_engine_db_path(&dir);
    let store = StateEngineStore::open(&path).expect("fresh store opens");
    (path, store)
}

fn source() -> EventSource {
    EventSource {
        role: "actuator".into(),
        incarnation: "incarnation-1".into(),
        binary_version: "test".into(),
    }
}

fn times() -> EventTimes {
    EventTimes {
        event_wall_ms: Some(1_755_300_000_000),
        event_mono_ms: Some(10_000),
        ingest_wall_ms: 1_755_300_000_100,
    }
}

fn keys(label: &str) -> Vec<AffectedKey> {
    vec![AffectedKey {
        kind: "account-window".into(),
        canonical_id: label.into(),
    }]
}

fn bench_payload() -> EnginePayload {
    EnginePayload::BenchEdge(BenchEdgePayload {
        account: "acct-a".into(),
        provider: "claude".into(),
        family: None,
        window: WindowKind::FiveHour,
        edge: BenchEdgeKind::Benched,
        reset_wall_ms: Some(1_755_303_600_000),
    })
}

fn event_at(sequence: u64) -> EngineEvent {
    EngineEvent::new(
        source(),
        sequence,
        times(),
        keys("acct-a/5h"),
        bench_payload(),
    )
    .expect("valid event")
}

fn provider_observation(quota: ObservedU64) -> EnginePayload {
    EnginePayload::ProviderObservation(ProviderObservationPayload {
        account: "acct-a".into(),
        provider: "claude".into(),
        window: WindowKind::SevenDay,
        utilization: Some(0.5),
        reset_wall_ms: Some(1_755_303_600_000),
        status: WindowStatus::Allowed,
        quota_units: quota,
        observed_wall_ms: 1_755_300_000_000,
    })
}

// ---------------------------------------------------------------------------
// Write-once idempotency and provenance conflicts
// ---------------------------------------------------------------------------

#[test]
fn replay_returns_the_original_receipt_with_zero_new_rows() {
    let (_path, mut store) = temp_store("replay");
    let event = event_at(1);
    let first = store.apply(&event).expect("first apply");
    assert!(!first.replayed);
    assert_eq!(first.disposition, EventDisposition::Accepted);
    assert_eq!(first.accepted_through_sequence, 1);
    let rows_before = store.row_counts().unwrap();

    let replay = store.apply(&event).expect("replay is a no-op");
    assert!(
        replay.replayed,
        "second apply of the same event is a replay"
    );
    assert_eq!(
        replay.cursor, first.cursor,
        "replay returns the ORIGINAL cursor"
    );
    assert_eq!(replay.result_sha256, first.result_sha256);
    assert_eq!(replay.applied_ms, first.applied_ms);
    assert_eq!(replay.disposition, first.disposition);
    assert!(replay.promoted_cursors.is_empty());

    let rows_after = store.row_counts().unwrap();
    assert_eq!(
        rows_before, rows_after,
        "a replayed event must write ZERO new rows"
    );
}

#[test]
fn mutated_payload_under_the_same_sequence_is_a_typed_provenance_conflict() {
    let (_path, mut store) = temp_store("conflict");
    store.apply(&event_at(1)).expect("original apply");
    let rows_before = store.row_counts().unwrap();

    // Same (source, sequence), different content: EngineEvent::new re-seals,
    // so this carries a DIFFERENT content-derived event id — the conflict
    // shape a crashed-and-rebuilt producer would emit.
    let mutated = EngineEvent::new(
        source(),
        1,
        times(),
        keys("acct-a/5h"),
        EnginePayload::BenchEdge(BenchEdgePayload {
            account: "acct-a".into(),
            provider: "claude".into(),
            family: None,
            window: WindowKind::FiveHour,
            edge: BenchEdgeKind::Unbenched, // mutated fact
            reset_wall_ms: None,
        }),
    )
    .expect("well-formed event");
    assert_ne!(mutated.event_id, event_at(1).event_id);

    match store.apply(&mutated) {
        Err(ApplyError::ProvenanceConflict { source_sequence: 1 }) => {}
        other => panic!("mutated replay must be a typed provenance conflict, got {other:?}"),
    }
    assert_eq!(
        store.row_counts().unwrap(),
        rows_before,
        "a refused conflict must write nothing"
    );

    // The refusal must bind on QUARANTINED sequences too — above the accepted
    // watermark, where no other guard overlaps the conflict check (a sabotage
    // that only the accepted-region tests exercised stayed green here once).
    store.apply(&event_at(3)).expect("quarantined original");
    let rows_with_quarantine = store.row_counts().unwrap();
    let mutated_quarantined = EngineEvent::new(
        source(),
        3,
        times(),
        keys("acct-a/7d"),
        provider_observation(ObservedU64::observed(7, "unified-headers")),
    )
    .unwrap();
    match store.apply(&mutated_quarantined) {
        Err(ApplyError::ProvenanceConflict { source_sequence: 3 }) => {}
        other => panic!(
            "mutated replay of a QUARANTINED sequence must be a typed provenance \
             conflict, got {other:?}"
        ),
    }
    assert_eq!(store.row_counts().unwrap(), rows_with_quarantine);

    // A hand-mutated payload under the RETAINED event id cannot even reach
    // the store: the checksum validation refuses it first.
    let mut forged = event_at(1);
    if let EnginePayload::BenchEdge(edge) = &mut forged.payload {
        edge.edge = BenchEdgeKind::Unbenched;
    }
    // (no re-seal: the forger keeps the original id)
    match store.apply(&forged) {
        Err(ApplyError::Event(EventError::Checksum)) => {}
        other => panic!("digest-forged payload must fail the checksum, got {other:?}"),
    }
}

#[test]
fn a_sequence_at_or_below_the_accepted_watermark_is_refused() {
    let (_path, mut store) = temp_store("regress");
    store.apply(&event_at(1)).unwrap();
    store.apply(&event_at(2)).unwrap();

    // A *different* event claiming an already-accepted sequence.
    let regressed = EngineEvent::new(
        source(),
        2,
        times(),
        keys("acct-a/7d"),
        provider_observation(ObservedU64::observed(10, "unified-headers")),
    )
    .unwrap();
    match store.apply(&regressed) {
        Err(ApplyError::ProvenanceConflict { source_sequence: 2 }) => {}
        other => panic!("regressed sequence must conflict, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Bounds refusals
// ---------------------------------------------------------------------------

#[test]
fn oversize_identifier_and_oversize_event_are_refused() {
    // Identifier bound.
    let oversize_account = "a".repeat(MAX_ID_BYTES + 1);
    let result = EngineEvent::new(
        source(),
        1,
        times(),
        keys("k"),
        EnginePayload::AccountLifecycle(AccountLifecyclePayload {
            account: oversize_account,
            provider: "claude".into(),
            change: AccountChange::Added,
        }),
    );
    assert!(
        matches!(
            result,
            Err(EventError::TooLong("account_lifecycle.account"))
        ),
        "oversize identifier must refuse: {result:?}"
    );

    // Whole-event byte ceiling at the decode boundary: a buffer past
    // MAX_EVENT_BYTES refuses BEFORE any parse. (Field bounds compose so a
    // field-legal event cannot reach this ceiling — the ceiling guards the
    // decode path against bytes that never came from our encoder.)
    let oversize_buffer = vec![b'x'; MAX_EVENT_BYTES + 1];
    assert!(matches!(
        throttle::state_engine::events::decode_event(&oversize_buffer),
        Err(EventError::Oversized { .. })
    ));

    // A frame whose declared length passes the FRAME bound but exceeds the
    // EVENT bound refuses from the header, before payload allocation.
    // (MAX_EVENT_BYTES < MAX_FRAME_BYTES is pinned at compile time below.)
    let mut frame = Vec::new();
    frame.extend_from_slice(&((MAX_EVENT_BYTES + 1) as u32).to_be_bytes());
    frame.extend_from_slice(&vec![b'x'; MAX_EVENT_BYTES + 1]);
    assert!(matches!(
        decode_frame(&frame),
        Err(FrameError::Oversized { .. })
    ));
}

#[test]
fn affected_key_cardinality_ceiling_and_duplicates_are_refused() {
    let too_many: Vec<AffectedKey> = (0..=MAX_AFFECTED_KEYS_PER_EVENT)
        .map(|i| AffectedKey {
            kind: "account-window".into(),
            canonical_id: format!("k{i}"),
        })
        .collect();
    let result = EngineEvent::new(source(), 1, times(), too_many, bench_payload());
    assert!(
        matches!(result, Err(EventError::TooMany("affected_keys"))),
        "cardinality ceiling must refuse: {result:?}"
    );

    let duplicated = vec![
        AffectedKey {
            kind: "account-window".into(),
            canonical_id: "same".into(),
        },
        AffectedKey {
            kind: "account-window".into(),
            canonical_id: "same".into(),
        },
    ];
    let result = EngineEvent::new(source(), 1, times(), duplicated, bench_payload());
    assert!(
        matches!(
            result,
            Err(EventError::InvalidObservedValue("duplicate_affected_key"))
        ),
        "duplicate affected key must refuse: {result:?}"
    );

    let empty = EngineEvent::new(source(), 1, times(), Vec::new(), bench_payload());
    assert!(matches!(empty, Err(EventError::Missing("affected_keys"))));
}

#[test]
fn structural_bounds_refuse_zero_sequence_missing_times_and_bad_utilization() {
    assert!(matches!(
        EngineEvent::new(source(), 0, times(), keys("k"), bench_payload()),
        Err(EventError::Missing("source_sequence"))
    ));
    assert!(matches!(
        EngineEvent::new(
            source(),
            1,
            EventTimes {
                event_wall_ms: None,
                event_mono_ms: None,
                ingest_wall_ms: 1,
            },
            keys("k"),
            bench_payload(),
        ),
        Err(EventError::Missing("event_time"))
    ));
    assert!(matches!(
        EngineEvent::new(
            source(),
            1,
            EventTimes {
                event_wall_ms: Some(1),
                event_mono_ms: None,
                ingest_wall_ms: 0,
            },
            keys("k"),
            bench_payload(),
        ),
        Err(EventError::Missing("ingest_wall_ms"))
    ));

    // DEF-604: the engine must accept EXACTLY what the legacy fold stores.
    // Anthropic's production exhaustion envelope is status=rejected with a
    // finite utilization AT OR ABOVE 1.0 (`RateLimitInfo::window_is_exhausted`;
    // `parse_anthropic` surfaces the header verbatim, no clamping), so any
    // FINITE utilization — over-full included — is a valid event.
    for legal in [1.01_f64, 1.5, 0.0, 12.0, -0.25] {
        let mut observation = provider_observation(ObservedU64::observed(1, "unified-headers"));
        if let EnginePayload::ProviderObservation(value) = &mut observation {
            value.utilization = Some(legal);
        }
        let result = EngineEvent::new(source(), 1, times(), keys("k"), observation);
        assert!(
            result.is_ok(),
            "finite utilization {legal} is what the legacy fold stores and must validate: {result:?}"
        );
    }
    // Non-finite stays refused: serde_json cannot round-trip it (the sealed
    // checksum would break at decode), and the shared upstream scrub
    // (`update_rate_limits_at_inner`) maps it to structural absence before
    // either substrate stores it.
    for illegal in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        let mut observation = provider_observation(ObservedU64::observed(1, "unified-headers"));
        if let EnginePayload::ProviderObservation(value) = &mut observation {
            value.utilization = Some(illegal);
        }
        assert!(matches!(
            EngineEvent::new(source(), 1, times(), keys("k"), observation),
            Err(EventError::InvalidUtilization)
        ));
    }
}

#[test]
fn omitted_evidence_is_structurally_distinct_from_observed_zero() {
    // An observed real zero is valid evidence.
    let observed_zero = EngineEvent::new(
        source(),
        1,
        times(),
        keys("k"),
        provider_observation(ObservedU64::observed(0, "unified-headers")),
    );
    assert!(
        observed_zero.is_ok(),
        "observed zero is legal: {observed_zero:?}"
    );

    // Provider omission carries NO value...
    let omitted = ObservedU64::provider_omitted("unified-headers");
    assert_eq!(omitted.state, EvidenceState::ProviderOmitted);
    assert_eq!(omitted.value, None);

    // ...and an omitted state smuggling a numeric value is refused.
    let mut smuggled = provider_observation(ObservedU64::provider_omitted("unified-headers"));
    if let EnginePayload::ProviderObservation(value) = &mut smuggled {
        value.quota_units.value = Some(0);
    }
    assert!(matches!(
        EngineEvent::new(source(), 1, times(), keys("k"), smuggled),
        Err(EventError::InvalidObservedValue(
            "provider_observation.quota_units"
        ))
    ));

    // Observed with no value is equally refused.
    let mut valueless = provider_observation(ObservedU64::observed(1, "unified-headers"));
    if let EnginePayload::ProviderObservation(value) = &mut valueless {
        value.quota_units.value = None;
    }
    assert!(matches!(
        EngineEvent::new(source(), 1, times(), keys("k"), valueless),
        Err(EventError::InvalidObservedValue(
            "provider_observation.quota_units"
        ))
    ));
}

// ---------------------------------------------------------------------------
// Per-source ordering: gaps, quarantine ceiling, promotion
// ---------------------------------------------------------------------------

#[test]
fn a_gap_quarantines_and_the_late_fill_promotes_the_contiguous_tail() {
    let (_path, mut store) = temp_store("gap");
    let first = store.apply(&event_at(1)).unwrap();
    assert_eq!(first.disposition, EventDisposition::Accepted);

    // Sequence 3 leaps over 2: quarantined behind a durable [2,2] gap.
    let leaped = store.apply(&event_at(3)).unwrap();
    assert_eq!(leaped.disposition, EventDisposition::Quarantined);
    assert_eq!(leaped.accepted_through_sequence, 1);
    assert_eq!(
        store.open_gaps("actuator", "incarnation-1").unwrap(),
        vec![(2, 2)]
    );
    assert_eq!(
        store
            .quarantined_count("actuator", "incarnation-1")
            .unwrap(),
        1
    );

    // The late 2 lands, closes the gap, and promotes 3 in the SAME apply.
    let filled = store.apply(&event_at(2)).unwrap();
    assert_eq!(filled.disposition, EventDisposition::Accepted);
    assert_eq!(
        filled.accepted_through_sequence, 3,
        "contiguous tail promoted"
    );
    assert_eq!(filled.promoted_cursors.len(), 1);
    assert!(store
        .open_gaps("actuator", "incarnation-1")
        .unwrap()
        .is_empty());
    assert_eq!(
        store
            .quarantined_count("actuator", "incarnation-1")
            .unwrap(),
        0
    );
    assert_eq!(
        store.accepted_through("actuator", "incarnation-1").unwrap(),
        3
    );
}

#[test]
fn an_interior_fill_splits_the_gap_and_keeps_both_sides_durable() {
    let (_path, mut store) = temp_store("split");
    store.apply(&event_at(1)).unwrap();
    // 6 leaps over 2..=5.
    store.apply(&event_at(6)).unwrap();
    assert_eq!(
        store.open_gaps("actuator", "incarnation-1").unwrap(),
        vec![(2, 5)]
    );

    // Interior 4: gap splits into [2,3] and [5,5]; 4 itself stays quarantined
    // (it is not accepted_through+1).
    let interior = store.apply(&event_at(4)).unwrap();
    assert_eq!(interior.disposition, EventDisposition::Quarantined);
    assert_eq!(
        store.open_gaps("actuator", "incarnation-1").unwrap(),
        vec![(2, 3), (5, 5)]
    );

    // Fill 2 -> accepted; promotion stops at the still-missing 3.
    let two = store.apply(&event_at(2)).unwrap();
    assert_eq!(two.accepted_through_sequence, 2);
    // Fill 3 -> promotes 4; stops at missing 5.
    let three = store.apply(&event_at(3)).unwrap();
    assert_eq!(three.accepted_through_sequence, 4);
    // Fill 5 -> promotes 6; everything contiguous.
    let five = store.apply(&event_at(5)).unwrap();
    assert_eq!(five.accepted_through_sequence, 6);
    assert!(store
        .open_gaps("actuator", "incarnation-1")
        .unwrap()
        .is_empty());
}

#[test]
fn the_quarantine_ceiling_is_the_ported_bound_and_refuses_the_next_event() {
    let (_path, mut store) = temp_store("ceiling");
    store.apply(&event_at(1)).unwrap();
    // Quarantine exactly the ceiling: sequences 3, 5, 7, ... (every leap
    // opens its own single-sequence gap; none is contiguous).
    for i in 0..MAX_QUARANTINED_EVENTS_PER_SOURCE as u64 {
        let receipt = store.apply(&event_at(3 + 2 * i)).unwrap();
        assert_eq!(receipt.disposition, EventDisposition::Quarantined);
    }
    assert_eq!(
        store
            .quarantined_count("actuator", "incarnation-1")
            .unwrap(),
        MAX_QUARANTINED_EVENTS_PER_SOURCE as u64
    );

    // One more out-of-order event refuses at the ported ceiling.
    let over = 3 + 2 * MAX_QUARANTINED_EVENTS_PER_SOURCE as u64;
    match store.apply(&event_at(over)) {
        Err(ApplyError::QuarantineCeiling { ceiling }) => {
            assert_eq!(ceiling, MAX_QUARANTINED_EVENTS_PER_SOURCE);
        }
        other => panic!("quarantine ceiling must refuse, got {other:?}"),
    }

    // The CONTIGUOUS next sequence still lands: the ceiling parks disorder,
    // never progress.
    let two = store.apply(&event_at(2)).unwrap();
    assert_eq!(two.disposition, EventDisposition::Accepted);
    assert_eq!(
        two.accepted_through_sequence, 3,
        "and promotes the filled 3"
    );
}

// ---------------------------------------------------------------------------
// Index probes
// ---------------------------------------------------------------------------

#[test]
fn required_indexes_exist_and_every_indexed_statement_prepares() {
    let (path, store) = temp_store("probe");
    drop(store);

    // Reopen proves the probe runs on EVERY open, not only on fresh mint.
    let store = StateEngineStore::open(&path).expect("reopen probes indexes");
    drop(store);

    // Now drop one required index out-of-band and prove open() fails closed —
    // the runtime half of the sabotage arm (the source-patch half is the
    // recorded red run in the PR body).
    let conn = rusqlite::Connection::open(&path).unwrap();
    conn.execute_batch("DROP INDEX idx_engine_events_source_state_sequence;")
        .unwrap();
    drop(conn);
    match StateEngineStore::open(&path) {
        Err(StoreOpenError::MissingIndex(name)) => {
            assert_eq!(name, "idx_engine_events_source_state_sequence");
        }
        Ok(_) => panic!("open() accepted a store with a dropped required index"),
        Err(other) => panic!("unexpected open refusal: {other}"),
    }

    // Static halves: every INDEXED BY name in the hot statements is on the
    // required list, and the required list carries no orphan.
    for statement in REQUIRED_INDEXED_STATEMENTS {
        let named = statement
            .split("INDEXED BY")
            .skip(1)
            .map(|rest| rest.split_whitespace().next().unwrap())
            .collect::<Vec<_>>();
        assert!(
            !named.is_empty(),
            "hot statement without INDEXED BY: {statement}"
        );
        for name in named {
            assert!(
                REQUIRED_EVENT_INDEXES.contains(&name),
                "statement names unlisted index {name}: {statement}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Frame codec
// ---------------------------------------------------------------------------

#[test]
fn frame_roundtrip_and_truncation_and_length_mismatch_refusals() {
    let event = event_at(1);
    let frame = encode_frame(&event).expect("frame encodes");
    let decoded = decode_frame(&frame).expect("frame decodes");
    assert_eq!(decoded, event, "frame round-trip is identity");

    // Truncated header.
    assert!(matches!(
        decode_frame(&frame[..3]),
        Err(FrameError::TruncatedHeader)
    ));
    // Truncated payload (length mismatch).
    assert!(matches!(
        decode_frame(&frame[..frame.len() - 1]),
        Err(FrameError::LengthMismatch { .. })
    ));
    // Trailing garbage (length mismatch the other way).
    let mut padded = frame.clone();
    padded.push(0);
    assert!(matches!(
        decode_frame(&padded),
        Err(FrameError::LengthMismatch { .. })
    ));
    // Empty frame.
    assert!(matches!(
        decode_frame(&0u32.to_be_bytes()),
        Err(FrameError::Empty)
    ));
    // Oversized declared length refuses BEFORE any payload handling.
    let oversized = ((MAX_FRAME_BYTES + 1) as u32).to_be_bytes();
    assert!(matches!(
        FrameHeader::parse(oversized),
        Err(FrameError::Oversized { .. })
    ));
    // Undecodable payload bytes.
    let mut garbage = Vec::new();
    garbage.extend_from_slice(&4u32.to_be_bytes());
    garbage.extend_from_slice(b"!!!!");
    assert!(matches!(decode_frame(&garbage), Err(FrameError::Decode)));

    // encode refuses an unsealed (tampered) event outright.
    let mut tampered = event_at(1);
    tampered.source_sequence = 9;
    assert!(matches!(encode_event(&tampered), Err(EventError::Checksum)));
}

// ---------------------------------------------------------------------------
// Vocabulary round-trip and reopen durability
// ---------------------------------------------------------------------------

#[test]
fn every_actuator_event_kind_roundtrips_through_the_store() {
    let (_path, mut store) = temp_store("vocab");
    let payloads: Vec<EnginePayload> = vec![
        provider_observation(ObservedU64::observed(1_234, "unified-headers")),
        bench_payload(),
        EnginePayload::WindowRoll(WindowRollPayload {
            account: "acct-a".into(),
            provider: "claude".into(),
            window: WindowKind::FiveHour,
            reset_wall_ms: 1_755_303_600_000,
        }),
        EnginePayload::CooldownExpiry(CooldownExpiryPayload {
            account: "acct-a".into(),
            provider: "codex".into(),
            family: Some("gpt-5".into()),
            expires_wall_ms: 1_755_303_700_000,
        }),
        EnginePayload::AccountLifecycle(AccountLifecyclePayload {
            account: "acct-b".into(),
            provider: "kimi".into(),
            change: AccountChange::Removed,
        }),
        EnginePayload::TeamPermit(TeamPermitPayload {
            team: "team-1".into(),
            actor: "actor-1".into(),
            permit: TeamPermitKind::Granted,
        }),
    ];
    let expected_kinds = [
        "provider-observation",
        "bench-edge",
        "window-roll",
        "cooldown-expiry",
        "account-lifecycle",
        "team-permit",
    ];
    for (i, (payload, expected_kind)) in payloads.into_iter().zip(expected_kinds).enumerate() {
        assert_eq!(payload.kind(), expected_kind);
        let event = EngineEvent::new(
            source(),
            (i + 1) as u64,
            times(),
            keys(&format!("key-{i}")),
            payload,
        )
        .expect("vocabulary event validates");
        assert_eq!(event.protocol_version, ENGINE_PROTOCOL_VERSION);
        let receipt = store.apply(&event).expect("vocabulary event applies");
        assert_eq!(receipt.disposition, EventDisposition::Accepted);
        let stored = store
            .event_by_id(&event.event_id)
            .expect("read back")
            .expect("stored");
        assert_eq!(stored, event, "durable bytes round-trip to the same event");
    }
    assert_eq!(
        store.accepted_through("actuator", "incarnation-1").unwrap(),
        6
    );
}

#[test]
fn reopen_preserves_watermark_dedupe_and_quarantine() {
    let (path, mut store) = temp_store("reopen");
    let first = store.apply(&event_at(1)).unwrap();
    store.apply(&event_at(3)).unwrap(); // quarantined behind [2,2]
    drop(store);

    let mut reopened = StateEngineStore::open(&path).expect("reopen");
    assert_eq!(
        reopened
            .accepted_through("actuator", "incarnation-1")
            .unwrap(),
        1
    );
    assert_eq!(
        reopened
            .quarantined_count("actuator", "incarnation-1")
            .unwrap(),
        1
    );
    assert_eq!(
        reopened.open_gaps("actuator", "incarnation-1").unwrap(),
        vec![(2, 2)]
    );

    // Write-once survives restart: the replay still returns the ORIGINAL
    // receipt and writes nothing.
    let rows_before = reopened.row_counts().unwrap();
    let replay = reopened.apply(&event_at(1)).unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.cursor, first.cursor);
    assert_eq!(replay.result_sha256, first.result_sha256);
    assert_eq!(reopened.row_counts().unwrap(), rows_before);

    // And the gap repair still works post-restart.
    let filled = reopened.apply(&event_at(2)).unwrap();
    assert_eq!(filled.accepted_through_sequence, 3);
    // Version pin: engine migration 5 (Lanes W15 lane-bus tables) is
    // current; the REAL v1→current predecessor upgrade is proven in
    // tests/state_engine_differential.rs against the checked-in v1 fixture,
    // the v2→v3 upgrade in tests/state_engine_timers.rs against the checked-in
    // v2 fixture, and the v3→v5 and v4→v5 upgrades in tests/lane_bus_registry.rs
    // against the checked-in v3 and v4 fixtures (v4 minted by the schema-4
    // binary at tools-e2e@07ac5d8860).
    assert_eq!(STATE_ENGINE_SCHEMA_VERSION, 5);
    assert!(path.ends_with(STATE_ENGINE_DB_FILE));
}
