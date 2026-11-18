//! Lane-bus idempotent message custody on the state engine (lanes2 Round 1
//! D2; Lanes–Throttle integration INT-07, TI §6; QI-05; Linear BEY-6988).
//!
//! Every create here goes through the production `EngineInbox` on a real
//! `state-engine.sqlite` file, and the "kill after commit" arms drop the
//! inbox AND the engine host before the retry, so the retry is answered from
//! the durable custody record alone.
//!
//! 1. QI-05: a create whose response is lost, followed by a daemon restart
//!    and an identical retry, returns the SAME message id; exactly one
//!    message exists; the lookup returns the same id.
//! 2. QI-05: the same operation id with a changed payload is a conflict and
//!    creates nothing.
//! 3. An identical retry replays even when the sender's quota is now full
//!    (recovery never competes with admission).
//! 4. Concurrent identical creates commit once.
//! 5. The scope binds the principal: another principal's equal id is its own
//!    operation.
//! 6. Receipts become tombstones past the retry horizon (a create of the id
//!    is then `Expired`, never new work) and tombstones prune past their
//!    retention.
//! 7. The custody bound evicts only tombstones; with none, a new create is
//!    refused and writes nothing.
//! 8. Shares (defect class 6): one sender lane, and one principal, stop at
//!    their custody share while another sender or principal still commits;
//!    the shares are rebuilt from the table at open.
//! 9. A create whose routing rules refused new work (`admits_new_work`
//!    false) answers `Refused` and writes nothing when no record exists, and
//!    its original result when one does.
//! 10. Durability (D08): the custody commit runs under `synchronous = FULL`
//!     and the engine connection is back at its own level afterwards.
//! 11. Shape: a store written by an earlier custody shape (no
//!     `source_revision`, scope without the lane) is migrated at open and
//!     keeps its anti-replay rows; a drifted table, a broken custody index or
//!     a newer shape marker suspends custody ALONE, loudly — the registry's
//!     boot load and the W15 inbox are unaffected.
//! 12. The single-flight wait has ONE deadline: a create waiting behind a
//!     parked holder of its key answers `Unavailable` within
//!     `LANE_BUS_STORE_WAIT_MS` while other keys keep completing.
//! 13. INT-11 / QI-09 store isolation: the custody path never holds the
//!     engine store mutex across its single-flight wait or reservation (a
//!     parked create does not delay provider-observation ingest), and the
//!     ingest wait under W15 and custody load is MEASURED and printed for
//!     the receipt (the qualification evidence custody activation needs).
//!
//! SABOTAGE ARMS (run in the managed job, recorded in the receipt):
//! `EngineInbox::queue_operation` calling `queue_custody(req, None)` (every
//! retry mints) turns arms 1, 2, 3, 4 and 7 red; dropping the share check
//! turns arm 8 red; dropping the `durable` wrapper turns arm 10 red; dropping
//! the rescope `UPDATE` turns arm 11 red; a per-wakeup `wait_for` turns arm
//! 12 red; running the reservation hook inside `with_store_unlatched` turns
//! arm 13 red.

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use throttle::lane_bus::auth::Principal;
use throttle::lane_bus::inbox::{EngineInbox, Limits, OperationLimits};
use throttle::lane_bus::lookup::{
    OperationId, OperationIdExt, OperationOutcome, OperationRecord, OperationRequest,
    OperationScope, PayloadDigest, OPERATION_RETRY_HORIZON_MS, OPERATION_TOMBSTONE_RETENTION_MS,
};
use throttle::lane_bus::registry::LaneRegistry;
use throttle::lane_bus::{InboxError, LaneBusCaller, LaneMessageStore, LaneTrace, QueueRequest};
use throttle::state::RateLimitInfo;
use throttle::state_engine::host::{EngineHost, ObservationIngest};
use throttle::state_engine::state_engine_db_path;
use throttle::state_engine::store::{LANE_BUS_CUSTODY_SHAPE, LANE_BUS_CUSTODY_SHAPE_KEY};

const NOW: u64 = 1_800_000_000_000;
const AUTHORITY: &str = "local-install:00112233445566778899aabbccddeeff";
const FROM: &str = "lanes/custody/custody--sender";
const TO: &str = "lanes/custody/custody--recipient";

fn open_host(dir: &Path, incarnation: &str) -> Arc<EngineHost> {
    Arc::new(
        EngineHost::open(
            dir,
            HashMap::new(),
            incarnation.to_owned(),
            "lane-bus-custody-test".to_owned(),
            NOW,
            0,
        )
        .expect("engine host opens"),
    )
}

fn trace(raw: &str) -> LaneTrace {
    LaneTrace::parse(raw).expect("a lane trace")
}

/// One principal (a managed client token's pool on this install); its
/// custody scope also names the acting lane (`Sender::scope`).
struct Sender(Principal);

impl Sender {
    fn scope(&self, from: &str) -> OperationScope {
        OperationScope::lane_message_create(&self.0, &trace(from))
    }
}

fn scope(pool: &str) -> Sender {
    let caller = LaneBusCaller {
        pool: Some(pool.to_owned()),
        install_authority: AUTHORITY.to_owned(),
        via_remote_key: false,
    };
    Sender(Principal::of(&caller).expect("a principal"))
}

fn create(
    inbox: &EngineInbox,
    sender: &Sender,
    id: &OperationId,
    text: &str,
    now_ms: u64,
) -> Result<OperationOutcome, InboxError> {
    create_from(inbox, sender, FROM, id, text, now_ms, true)
}

fn create_from(
    inbox: &EngineInbox,
    sender: &Sender,
    from: &str,
    id: &OperationId,
    text: &str,
    now_ms: u64,
    admits_new_work: bool,
) -> Result<OperationOutcome, InboxError> {
    let scope = sender.scope(from);
    let (from, to) = (trace(from), trace(TO));
    let digest = PayloadDigest::of_lane_message(&from, &to, 3_600, text);
    inbox.queue_operation(
        QueueRequest {
            from: &from,
            to: &to,
            text,
            ttl_s: 3_600,
            now_ms,
        },
        &OperationRequest {
            scope: &scope,
            id,
            digest: &digest,
            admits_new_work,
        },
    )
}

fn committed(outcome: Result<OperationOutcome, InboxError>) -> OperationRecord {
    match outcome {
        Ok(OperationOutcome::Committed(record)) => record,
        other => panic!("expected a commit, got {other:?}"),
    }
}

fn replayed(outcome: Result<OperationOutcome, InboxError>) -> OperationRecord {
    match outcome {
        Ok(OperationOutcome::Replayed(record)) => record,
        other => panic!("expected the original result, got {other:?}"),
    }
}

fn messages(inbox: &EngineInbox, now_ms: u64) -> usize {
    inbox.list(&trace(TO), false, 200, now_ms).unwrap().len()
}

#[test]
fn qi05_a_lost_response_then_a_restart_and_retry_returns_the_same_message_id() {
    let dir = tempfile::tempdir().unwrap();
    let id = OperationId::compose(NOW, 0xA11CE);
    let sender = scope("claude");
    let original = {
        let host = open_host(dir.path(), "inc-qi05-first");
        let inbox = EngineInbox::open(host, NOW).unwrap();
        let record = committed(create(&inbox, &sender, &id, "deploy is green", NOW));
        assert_eq!(record.operation_id, id.as_str());
        assert!(record.payload_digest.starts_with("sha256:"));
        // The response is lost here: the inbox and its engine host are
        // dropped (the daemon dies after the owner commit).
        record
    };
    let host = open_host(dir.path(), "inc-qi05-restart");
    let inbox = EngineInbox::open(host, NOW + 10).unwrap();
    assert_eq!(
        inbox.operation_rows(),
        1,
        "the open census counts the record"
    );
    let retry = replayed(create(&inbox, &sender, &id, "deploy is green", NOW + 10));
    assert_eq!(
        retry.message_id, original.message_id,
        "a retry after the lost response returns the ORIGINAL id, never a new one"
    );
    assert_eq!(retry.expires_ms, original.expires_ms);
    assert_eq!(retry.committed_ms, original.committed_ms);
    assert_eq!(
        messages(&inbox, NOW + 11),
        1,
        "exactly one message in custody"
    );
    let looked_up = inbox
        .lookup_operation(&sender.scope(FROM), &id)
        .unwrap()
        .expect("the record is retained");
    assert_eq!(looked_up.message_id, original.message_id);
    assert!(!looked_up.tombstone);
    assert_eq!(inbox.operation_rows(), 1);
}

#[test]
fn qi05_the_same_operation_id_with_a_changed_payload_conflicts_and_creates_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-conflict"), NOW).unwrap();
    let id = OperationId::compose(NOW, 0xC0);
    let sender = scope("claude");
    committed(create(&inbox, &sender, &id, "first", NOW));
    assert_eq!(
        create(&inbox, &sender, &id, "changed", NOW + 1).unwrap(),
        OperationOutcome::Conflict
    );
    assert_eq!(messages(&inbox, NOW + 2), 1);
    assert_eq!(inbox.operation_rows(), 1);
}

#[test]
fn an_identical_retry_replays_even_when_the_senders_quota_is_full() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-full"), NOW)
        .unwrap()
        .with_limits(Limits {
            per_pair: 1,
            ..Limits::PRODUCTION
        });
    let sender = scope("claude");
    let id = OperationId::compose(NOW, 1);
    let first = committed(create(&inbox, &sender, &id, "only one fits", NOW));
    // The sender's share of this inbox is now full: a NEW operation is
    // refused, the retry of the committed one is not.
    assert_eq!(
        create(
            &inbox,
            &sender,
            &OperationId::compose(NOW, 2),
            "a second",
            NOW + 1
        ),
        Err(InboxError::InboxFull)
    );
    let retry = replayed(create(&inbox, &sender, &id, "only one fits", NOW + 2));
    assert_eq!(retry.message_id, first.message_id);
    assert_eq!(messages(&inbox, NOW + 3), 1);
}

#[test]
fn concurrent_identical_creates_commit_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-race"), NOW).unwrap();
    let sender = scope("claude");
    let id = OperationId::compose(NOW, 0xBEEF);
    let outcomes: Vec<OperationOutcome> = std::thread::scope(|threads| {
        let workers: Vec<_> = (0..4)
            .map(|_| threads.spawn(|| create(&inbox, &sender, &id, "once", NOW).unwrap()))
            .collect();
        workers
            .into_iter()
            .map(|worker| worker.join().unwrap())
            .collect()
    });
    let mut ids = std::collections::BTreeSet::new();
    let mut commits = 0;
    for outcome in outcomes {
        match outcome {
            OperationOutcome::Committed(record) => {
                commits += 1;
                ids.insert(record.message_id.0);
            }
            OperationOutcome::Replayed(record) => {
                ids.insert(record.message_id.0);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
    assert_eq!(commits, 1, "one create committed");
    assert_eq!(ids.len(), 1, "every caller saw the same message id");
    assert_eq!(messages(&inbox, NOW + 1), 1);
    assert_eq!(inbox.operation_rows(), 1);
}

/// The scope binds the principal AND the acting lane: another principal's
/// equal id, and another lane of the SAME principal with an equal id, are
/// each their own operation — never a replay of, a conflict with, or a
/// lookup hit on the first (QI-13: one lane has no observable custody state
/// of another).
#[test]
fn the_scope_binds_the_principal_and_the_lane_so_an_equal_id_elsewhere_is_its_own_operation() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-scope"), NOW).unwrap();
    let id = OperationId::compose(NOW, 0x5C0);
    let claude = committed(create(&inbox, &scope("claude"), &id, "same", NOW));
    let codex = committed(create(&inbox, &scope("codex"), &id, "same", NOW + 1));
    assert_ne!(claude.message_id, codex.message_id);
    let other = "lanes/custody/custody--other";
    let sibling = committed(create_from(
        &inbox,
        &scope("claude"),
        other,
        &id,
        "same",
        NOW + 2,
        true,
    ));
    assert_ne!(sibling.message_id, claude.message_id);
    assert_eq!(
        inbox
            .lookup_operation(&scope("claude").scope(other), &id)
            .unwrap()
            .map(|record| record.message_id),
        Some(sibling.message_id)
    );
    assert!(inbox
        .lookup_operation(&scope("kimi").scope(FROM), &id)
        .unwrap()
        .is_none());
    assert_eq!(inbox.operation_rows(), 3);
}

#[test]
fn receipts_tombstone_past_the_horizon_and_never_start_new_work_then_prune() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-horizon"), NOW).unwrap();
    let sender = scope("claude");
    let id = OperationId::compose(NOW, 0x70);
    let original = committed(create(&inbox, &sender, &id, "old", NOW));

    // Inside the horizon the maintenance step leaves the receipt alone.
    inbox.expire(NOW + OPERATION_RETRY_HORIZON_MS).unwrap();
    assert!(
        !inbox
            .lookup_operation(&sender.scope(FROM), &id)
            .unwrap()
            .unwrap()
            .tombstone
    );

    // Past it, the receipt becomes a tombstone: sender, id and digest kept.
    let after = NOW + OPERATION_RETRY_HORIZON_MS + 1;
    inbox.expire(after).unwrap();
    let tombstone = inbox
        .lookup_operation(&sender.scope(FROM), &id)
        .unwrap()
        .unwrap();
    assert!(tombstone.tombstone);
    assert_eq!(tombstone.message_id, original.message_id);
    assert_eq!(tombstone.payload_digest, original.payload_digest);
    assert_eq!(tombstone.from, FROM);
    assert_eq!(tombstone.to, None);
    assert_eq!(tombstone.expires_ms, None);
    // A create of the tombstoned id is never new work.
    assert_eq!(
        create(&inbox, &sender, &id, "old", after).unwrap(),
        OperationOutcome::Expired
    );
    assert_eq!(messages(&inbox, after), 1);

    // Past the tombstone retention it is pruned (state-guarded delete).
    inbox
        .expire(NOW + OPERATION_TOMBSTONE_RETENTION_MS + 1)
        .unwrap();
    assert!(inbox
        .lookup_operation(&sender.scope(FROM), &id)
        .unwrap()
        .is_none());
    assert_eq!(inbox.operation_rows(), 0);
    assert_eq!(inbox.operation_retention_counts(), (0, 1));
}

#[test]
fn the_custody_bound_evicts_only_tombstones_and_refuses_when_none_remain() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-bound"), NOW)
        .unwrap()
        .with_operation_bound(2);
    let sender = scope("claude");
    let first = OperationId::compose(NOW, 1);
    let second = OperationId::compose(NOW, 2);
    committed(create(&inbox, &sender, &first, "one", NOW));
    committed(create(&inbox, &sender, &second, "two", NOW));
    // Both records are receipts inside their horizon: never evicted, so a
    // third create is refused and writes nothing.
    assert_eq!(
        create(
            &inbox,
            &sender,
            &OperationId::compose(NOW, 3),
            "three",
            NOW + 1
        ),
        Err(InboxError::InboxFull)
    );
    assert_eq!(messages(&inbox, NOW + 1), 2);
    assert_eq!(inbox.operation_rows(), 2);
    // Both receipts are still replayable at the bound.
    replayed(create(&inbox, &sender, &first, "one", NOW + 2));

    // Past the horizon they are tombstones, and the bound evicts them.
    let later = NOW + OPERATION_RETRY_HORIZON_MS + 1;
    inbox.expire(later).unwrap();
    let fourth = OperationId::compose(later, 4);
    committed(create(&inbox, &sender, &fourth, "four", later));
    assert_eq!(inbox.operation_rows(), 1);
    assert_eq!(inbox.operation_retention_counts().0, 2);
    assert!(inbox
        .lookup_operation(&sender.scope(FROM), &first)
        .unwrap()
        .is_none());
    assert!(
        !first.within_retry_horizon(later),
        "and its id refuses by time"
    );
}

#[test]
fn one_sender_stops_at_its_custody_share_and_another_sender_still_commits() {
    let dir = tempfile::tempdir().unwrap();
    let limits = OperationLimits {
        max_rows: 64,
        per_scope: 64,
        per_sender: 2,
    };
    let other = "lanes/custody/custody--other";
    let sender = scope("claude");
    {
        let inbox = EngineInbox::open(open_host(dir.path(), "inc-share-sender"), NOW)
            .unwrap()
            .with_operation_limits(limits);
        for entropy in 0..2 {
            committed(create(
                &inbox,
                &sender,
                &OperationId::compose(NOW, entropy),
                &format!("flood {entropy}"),
                NOW,
            ));
        }
        // The flooding lane is at its share: its NEW operation is refused
        // and counted ...
        assert_eq!(
            create(&inbox, &sender, &OperationId::compose(NOW, 9), "more", NOW),
            Err(InboxError::InboxFull)
        );
        assert_eq!(inbox.operations_refused(), 1);
        // ... its committed operation still replays ...
        replayed(create(
            &inbox,
            &sender,
            &OperationId::compose(NOW, 0),
            "flood 0",
            NOW + 1,
        ));
        // ... and another lane of the SAME principal still commits.
        committed(create_from(
            &inbox,
            &sender,
            other,
            &OperationId::compose(NOW, 10),
            "unaffected",
            NOW + 2,
            true,
        ));
    }
    // The shares are rebuilt from the table at open.
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-share-sender-restart"), NOW + 3)
        .unwrap()
        .with_operation_limits(limits);
    assert_eq!(
        create(
            &inbox,
            &sender,
            &OperationId::compose(NOW, 11),
            "still",
            NOW + 3
        ),
        Err(InboxError::InboxFull)
    );
    committed(create_from(
        &inbox,
        &sender,
        other,
        &OperationId::compose(NOW, 12),
        "still fine",
        NOW + 3,
        true,
    ));
    // Past the retry horizon the receipts become tombstones and the share
    // frees.
    let later = NOW + OPERATION_RETRY_HORIZON_MS + 1;
    inbox.expire(later).unwrap();
    committed(create(
        &inbox,
        &sender,
        &OperationId::compose(later, 13),
        "again",
        later,
    ));
}

#[test]
fn one_principal_stops_at_its_custody_share_and_another_principal_still_commits() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-share-scope"), NOW)
        .unwrap()
        .with_operation_limits(OperationLimits {
            max_rows: 64,
            per_scope: 3,
            per_sender: 64,
        });
    let claude = scope("claude");
    for (entropy, lane) in ["a", "b", "c"].iter().enumerate() {
        committed(create_from(
            &inbox,
            &claude,
            &format!("lanes/custody/custody--{lane}"),
            &OperationId::compose(NOW, entropy as u128),
            "fill",
            NOW,
            true,
        ));
    }
    assert_eq!(
        create_from(
            &inbox,
            &claude,
            "lanes/custody/custody--d",
            &OperationId::compose(NOW, 9),
            "fill",
            NOW,
            true,
        ),
        Err(InboxError::InboxFull),
        "one principal never holds more than its share"
    );
    committed(create(
        &inbox,
        &scope("codex"),
        &OperationId::compose(NOW, 10),
        "another principal",
        NOW + 1,
    ));
}

#[test]
fn a_routing_refusal_applies_only_when_no_record_exists() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-refused"), NOW).unwrap();
    let sender = scope("claude");
    let id = OperationId::compose(NOW, 0x5EF);
    // No record: refused, nothing written, nothing counted.
    assert_eq!(
        create_from(&inbox, &sender, FROM, &id, "x", NOW, false),
        Ok(OperationOutcome::Refused)
    );
    assert_eq!(messages(&inbox, NOW), 0);
    assert_eq!(inbox.operation_rows(), 0);
    assert!(inbox
        .lookup_operation(&sender.scope(FROM), &id)
        .unwrap()
        .is_none());
    // A committed record answers first, whatever the routing says now.
    let original = committed(create(&inbox, &sender, &id, "x", NOW + 1));
    let retry = match create_from(&inbox, &sender, FROM, &id, "x", NOW + 2, false) {
        Ok(OperationOutcome::Replayed(record)) => record,
        other => panic!("expected the original result, got {other:?}"),
    };
    assert_eq!(retry.message_id, original.message_id);
    assert_eq!(
        create_from(&inbox, &sender, FROM, &id, "changed", NOW + 3, false),
        Ok(OperationOutcome::Conflict)
    );
    assert_eq!(messages(&inbox, NOW + 4), 1);
}

#[test]
fn the_custody_commit_is_synchronous_full_and_the_engine_keeps_its_own_level() {
    let dir = tempfile::tempdir().unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-durable"), NOW).unwrap();
    let (inside, engine) = inbox.custody_durability().unwrap();
    assert_eq!(inside, None, "no custody commit yet");
    assert_eq!(engine, 1, "the engine connection runs synchronous=NORMAL");
    let record = committed(create(
        &inbox,
        &scope("claude"),
        &OperationId::compose(NOW, 0xF5),
        "durable",
        NOW,
    ));
    assert!(record.source_revision.starts_with("throttle/"));
    let (inside, engine) = inbox.custody_durability().unwrap();
    assert_eq!(
        inside,
        Some(2),
        "the custody commit ran under synchronous=FULL (D08)"
    );
    assert_eq!(engine, 1, "the engine's own writes keep NORMAL");
}

fn raw(dir: &Path) -> rusqlite::Connection {
    rusqlite::Connection::open(state_engine_db_path(dir)).unwrap()
}

/// The custody table as the unpublished builds before the shape marker
/// wrote it: `scope` without the acting lane, and (`with_revision` false)
/// no `source_revision` column.
fn plant_earlier_shape(dir: &Path, with_revision: bool, digest: &str, id: &OperationId) {
    drop(open_host(dir, "inc-plant"));
    let conn = raw(dir);
    let revision_column = if with_revision {
        ",\n    source_revision TEXT NOT NULL"
    } else {
        ""
    };
    conn.execute_batch(&format!(
        "DROP TABLE lane_message_operations;
         DELETE FROM engine_meta WHERE key = '{LANE_BUS_CUSTODY_SHAPE_KEY}';
         CREATE TABLE lane_message_operations (
             scope          TEXT NOT NULL,
             operation_id   TEXT NOT NULL,
             payload_digest TEXT NOT NULL,
             message_id     TEXT NOT NULL,
             state          TEXT NOT NULL,
             issued_ms      INTEGER NOT NULL,
             committed_ms   INTEGER NOT NULL,
             from_trace     TEXT NOT NULL,
             to_trace       TEXT,
             expires_ms     INTEGER{revision_column},
             PRIMARY KEY (scope, operation_id)
         ) WITHOUT ROWID;
         CREATE INDEX lane_message_operations_receipts
             ON lane_message_operations(issued_ms) WHERE state = 'receipt';
         CREATE INDEX lane_message_operations_tombstones
             ON lane_message_operations(issued_ms) WHERE state = 'tombstone';"
    ))
    .unwrap();
    let old_scope = format!("claude@{AUTHORITY}|lane-message.create");
    let issued = i64::try_from(id.issued_ms()).unwrap();
    if with_revision {
        conn.execute(
            "INSERT INTO lane_message_operations VALUES
                 (?1, ?2, ?3, ?4, 'receipt', ?5, ?5, ?6, ?7, ?8, 'throttle/0.0.0+old')",
            rusqlite::params![
                old_scope,
                id.as_str(),
                digest,
                "e".repeat(32),
                issued,
                FROM,
                TO,
                issued + 3_600_000
            ],
        )
        .unwrap();
    } else {
        conn.execute(
            "INSERT INTO lane_message_operations VALUES
                 (?1, ?2, ?3, ?4, 'receipt', ?5, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                old_scope,
                id.as_str(),
                digest,
                "e".repeat(32),
                issued,
                FROM,
                TO,
                issued + 3_600_000
            ],
        )
        .unwrap();
    }
}

fn custody_shape(dir: &Path) -> Option<String> {
    use rusqlite::OptionalExtension as _;
    raw(dir)
        .query_row(
            "SELECT value FROM engine_meta WHERE key = ?1",
            [LANE_BUS_CUSTODY_SHAPE_KEY],
            |row| row.get(0),
        )
        .optional()
        .unwrap()
}

/// Arm 11a: both earlier unpublished shapes are brought to the current one
/// at open, in one transaction, and a committed operation keeps answering
/// its original result under the lane-scoped key (anti-replay survives the
/// migration); the old row's missing revision reads `unrecorded`.
#[test]
fn an_earlier_custody_shape_is_migrated_at_open_and_keeps_its_anti_replay_rows() {
    for with_revision in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let id = OperationId::compose(NOW, 0x01D);
        let digest = PayloadDigest::of_lane_message(&trace(FROM), &trace(TO), 3_600, "old build");
        plant_earlier_shape(dir.path(), with_revision, digest.as_str(), &id);
        assert_eq!(custody_shape(dir.path()), None);

        let inbox = EngineInbox::open(open_host(dir.path(), "inc-migrate"), NOW + 1).unwrap();
        assert_eq!(inbox.custody_fault(), None, "the earlier shape migrates");
        assert!(inbox.custody_available());
        assert_eq!(
            custody_shape(dir.path()),
            Some(LANE_BUS_CUSTODY_SHAPE.to_string())
        );
        assert_eq!(inbox.operation_rows(), 1);
        let sender = scope("claude");
        let retry = replayed(create(&inbox, &sender, &id, "old build", NOW + 2));
        assert_eq!(retry.message_id.0, "e".repeat(32), "never a new message id");
        assert_eq!(
            retry.source_revision,
            if with_revision {
                "throttle/0.0.0+old"
            } else {
                "unrecorded"
            }
        );
        assert_eq!(
            create(&inbox, &sender, &id, "changed", NOW + 3).unwrap(),
            OperationOutcome::Conflict
        );
        assert!(inbox
            .lookup_operation(&sender.scope(FROM), &id)
            .unwrap()
            .is_some());
        // A reopen is a no-op: the marker is current and nothing re-scopes.
        drop(inbox);
        let inbox = EngineInbox::open(open_host(dir.path(), "inc-migrate-2"), NOW + 4).unwrap();
        replayed(create(&inbox, &sender, &id, "old build", NOW + 5));
    }
}

/// Arm 11b (F8/F9 of the D2+D3 review): a custody table whose columns
/// drifted, with a broken custody index planted, fails the custody probe at
/// open — custody is suspended, loudly (`custody_fault`, the gauge reads 0,
/// creates and lookups `Unavailable`) — while the registry's boot load and
/// the W15 inbox are unaffected. A shape marker above this build's is
/// refused the same way. SABOTAGE: call the custody probe from
/// `ensure_lane_bus_schema` again and the registry load goes red.
#[test]
fn a_drifted_custody_table_suspends_custody_alone_never_the_registry_or_the_w15_inbox() {
    let dir = tempfile::tempdir().unwrap();
    drop(open_host(dir.path(), "inc-drift-mint"));
    raw(dir.path())
        .execute_batch(
            "DROP TABLE lane_message_operations;
             CREATE TABLE lane_message_operations (
                 scope        TEXT NOT NULL,
                 operation_id TEXT NOT NULL,
                 state        TEXT NOT NULL,
                 issued_ms    INTEGER NOT NULL,
                 PRIMARY KEY (scope, operation_id)
             ) WITHOUT ROWID;
             CREATE INDEX lane_message_operations_receipts
                 ON lane_message_operations(scope);",
        )
        .unwrap();
    let host = open_host(dir.path(), "inc-drift");
    let registry = LaneRegistry::new();
    assert!(
        registry.load(&host, NOW).is_ok(),
        "a custody fault never suspends the registry write-behind"
    );
    let inbox = EngineInbox::open(host, NOW).expect("the W15 inbox still opens");
    let fault = inbox.custody_fault().expect("custody is suspended");
    assert!(fault.contains("custody"), "{fault}");
    assert!(!inbox.custody_available());
    let sender = scope("claude");
    let id = OperationId::compose(NOW, 0xD1);
    assert_eq!(
        create(&inbox, &sender, &id, "x", NOW),
        Err(InboxError::Unavailable)
    );
    assert_eq!(
        inbox.lookup_operation(&sender.scope(FROM), &id),
        Err(InboxError::Unavailable)
    );
    let (from, to) = (trace(FROM), trace(TO));
    inbox
        .queue(QueueRequest {
            from: &from,
            to: &to,
            text: "the W15 create still works",
            ttl_s: 60,
            now_ms: NOW,
        })
        .expect("W15 queue");
    assert_eq!(messages(&inbox, NOW + 1), 1);
    drop(inbox);

    // A newer build's marker on a well-formed table: refused, not misread.
    let dir = tempfile::tempdir().unwrap();
    drop(EngineInbox::open(open_host(dir.path(), "inc-ahead-mint"), NOW).unwrap());
    raw(dir.path())
        .execute(
            "UPDATE engine_meta SET value = ?1 WHERE key = ?2",
            rusqlite::params![
                (LANE_BUS_CUSTODY_SHAPE + 1).to_string(),
                LANE_BUS_CUSTODY_SHAPE_KEY
            ],
        )
        .unwrap();
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-ahead"), NOW).unwrap();
    assert!(inbox
        .custody_fault()
        .is_some_and(|fault| fault.contains("shape")));
    assert_eq!(
        create(
            &inbox,
            &scope("claude"),
            &OperationId::compose(NOW, 1),
            "x",
            NOW
        ),
        Err(InboxError::Unavailable)
    );
}

/// Arm 12: the single-flight wait is bounded by ONE deadline. A first create
/// of key K parks after taking K's flight; a second create of K waits; other
/// keys keep completing every 100 ms (each completion wakes every waiter).
/// The waiter answers `Unavailable` within the bound, not after the churn
/// stops. SABOTAGE: a fresh `wait_for(LANE_BUS_STORE_WAIT_MS)` per wakeup
/// and the waiter outlives the churn (red).
#[test]
fn a_create_waiting_on_its_key_answers_unavailable_within_one_deadline() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let parked = Arc::new(AtomicBool::new(false));
    let release = Arc::new(AtomicBool::new(false));
    let first = Arc::new(AtomicBool::new(true));
    let hook = {
        let (parked, release, first) = (parked.clone(), release.clone(), first.clone());
        Arc::new(move || {
            if first.swap(false, Ordering::SeqCst) {
                parked.store(true, Ordering::SeqCst);
                while !release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        })
    };
    let inbox = EngineInbox::open(open_host(dir.path(), "inc-deadline"), NOW)
        .unwrap()
        .with_limits(Limits {
            per_trace: 10_000,
            per_pair: 10_000,
            ..Limits::PRODUCTION
        })
        .with_reservation_hook(hook);
    let sender = scope("claude");
    let key = OperationId::compose(NOW, 0xDEAD);
    let bound = Duration::from_millis(throttle::lane_bus::inbox::LANE_BUS_STORE_WAIT_MS);
    std::thread::scope(|threads| {
        let holder = threads.spawn(|| create(&inbox, &sender, &key, "held", NOW));
        while !parked.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(1));
        }
        let waiter = threads.spawn(|| {
            let started = Instant::now();
            let outcome = create(&inbox, &sender, &key, "held", NOW);
            (outcome, started.elapsed())
        });
        // Churn for twice the bound: other keys complete every 100 ms.
        let churn_until = Instant::now() + 2 * bound;
        let mut entropy = 0x1000u128;
        while Instant::now() < churn_until {
            entropy += 1;
            committed(create_from(
                &inbox,
                &sender,
                &format!("lanes/custody/custody--churn{entropy}"),
                &OperationId::compose(NOW, entropy),
                "churn",
                NOW,
                true,
            ));
            std::thread::sleep(Duration::from_millis(100));
        }
        let (outcome, waited) = waiter.join().unwrap();
        release.store(true, Ordering::SeqCst);
        assert_eq!(outcome, Err(InboxError::Unavailable));
        assert!(
            waited < bound + Duration::from_millis(750),
            "the waiter answered after {waited:?}, beyond its {bound:?} deadline"
        );
        committed(holder.join().unwrap());
    });
}

fn ingest(host: &EngineHost, n: u64) -> std::time::Duration {
    let stamp = NOW + n;
    let record = RateLimitInfo {
        utilization_5h: Some(0.1 + (n % 50) as f64 / 100.0),
        reset_5h: Some(NOW / 1_000 + 3_600),
        status_5h: Some("allowed".into()),
        window_5h_updated_ms: Some(stamp),
        updated_ms: stamp,
        ..RateLimitInfo::default()
    };
    let started = std::time::Instant::now();
    host.ingest_observation(
        ObservationIngest {
            provider_label: "claude",
            account: "custody-probe",
            record: &record,
            reported_5h: true,
            reported_7d: false,
            edges: &[],
            ingest_wall_ms: stamp,
        },
        |_| {},
    )
    .expect("provider observation ingests");
    started.elapsed()
}

fn summary(mut samples: Vec<std::time::Duration>) -> String {
    samples.sort();
    if samples.is_empty() {
        return "n=0".into();
    }
    let at = |q: f64| samples[((samples.len() - 1) as f64 * q).round() as usize];
    format!(
        "n={} p50={:?} p99={:?} max={:?}",
        samples.len(),
        at(0.5),
        at(0.99),
        samples[samples.len() - 1]
    )
}

/// Arm 13 (INT-11, QI-09 shape). Part 1 is the binding gate: a custody
/// create parked in its reservation step (outside the engine store mutex)
/// throughout a 400 ms observation interval delays no provider-observation
/// ingest — the custody path holds the mutex only for its own bounded
/// SQLite work, never across its
/// single-flight wait or reservation. Part 2 MEASURES the ingest duration
/// (mutex wait plus its own work) under two concurrent writers of W15
/// creates (`NORMAL`) and of idempotent creates (`FULL`, one WAL fsync each
/// under the mutex), plus the creates' own latency and this disk's raw
/// fsync, and prints them for the receipt: the evidence the
/// `[server] lane_message_custody` activation needs (the qualification
/// budget itself is the D6/M0 open item). Its only assertion is the
/// route's own wait bound (`LANE_BUS_STORE_WAIT_MS`). SABOTAGE: run the
/// reservation hook inside `with_store_unlatched` and part 1 goes red.
#[test]
#[ignore = "QI-09 ingest-cost measurement: measured tier only (scripts/verify.sh qi09, recipe qi09-measured, fleet/qi09-measured); a shared hosted runner is not a quiet host (BEY-7203, BEY-7031)"]
fn custody_never_holds_the_engine_store_across_a_wait_and_its_ingest_cost_is_measured() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    let host = open_host(dir.path(), "inc-qi09");
    let parked = Arc::new(AtomicBool::new(false));
    let first = Arc::new(AtomicBool::new(true));
    let watchdog_expired = Arc::new(AtomicBool::new(false));
    let (release, released) = std::sync::mpsc::channel();
    let released = std::sync::Mutex::new(released);
    let hook = {
        let (parked, first) = (parked.clone(), first.clone());
        let watchdog_expired = watchdog_expired.clone();
        Arc::new(move || {
            if first.swap(false, Ordering::SeqCst) {
                parked.store(true, Ordering::SeqCst);
                // Keep the reservation parked until EVERY measured ingest
                // finishes. A timed sleep let the following FULL commit enter
                // the sample window (BEY-7063). The watchdog only prevents a
                // sabotaged in-mutex hook from deadlocking the detector; it is
                // not the acceptance bound, which remains 200 ms below.
                if released
                    .lock()
                    .unwrap()
                    .recv_timeout(Duration::from_secs(5))
                    .is_err()
                {
                    watchdog_expired.store(true, Ordering::SeqCst);
                }
            }
        })
    };
    let inbox = EngineInbox::open(host.clone(), NOW)
        .unwrap()
        .with_limits(Limits {
            per_trace: 100_000,
            per_pair: 100_000,
            ..Limits::PRODUCTION
        })
        .with_reservation_hook(hook);
    let sender = scope("claude");
    // Part 1: the binding gate.
    let mut probe = 0u64;
    let parked_ingests = std::thread::scope(|threads| {
        let create_thread = threads.spawn(|| {
            create(
                &inbox,
                &sender,
                &OperationId::compose(NOW, 0x09),
                "parked",
                NOW,
            )
        });
        let started = Instant::now();
        while !parked.load(Ordering::SeqCst) {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "custody create never reached its reservation hook"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        let mut samples = Vec::new();
        let started = Instant::now();
        while started.elapsed() < Duration::from_millis(400) {
            probe += 1;
            samples.push(ingest(&host, probe));
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = release.send(());
        committed(create_thread.join().unwrap());
        samples
    });
    let worst = parked_ingests
        .iter()
        .max()
        .copied()
        .expect("parked ingests");
    eprintln!(
        "QI-09 measured [reservation parked]: ingest {}",
        summary(parked_ingests)
    );
    assert!(
        worst < Duration::from_millis(200),
        "a custody create parked outside the store mutex delayed an ingest by {worst:?}"
    );
    assert!(
        !watchdog_expired.load(Ordering::SeqCst),
        "reservation hook escaped before all measured ingests completed"
    );

    // Part 2: measured, printed for the receipt.
    let writers = 2;
    let per_writer = 40u64;
    let measure = |label: &str, custody: bool, probe: &mut u64| {
        let done = AtomicBool::new(false);
        let start = *probe;
        let (ingests, creates, last) = std::thread::scope(|threads| {
            let workers: Vec<_> = (0..writers)
                .map(|writer| {
                    let (inbox, sender) = (&inbox, &sender);
                    threads.spawn(move || {
                        let mut latencies = Vec::new();
                        for n in 0..per_writer {
                            let from = format!("lanes/custody/custody--{label}{writer}x{n}");
                            let started = Instant::now();
                            if custody {
                                committed(create_from(
                                    inbox,
                                    sender,
                                    &from,
                                    &OperationId::compose(
                                        NOW,
                                        u128::from(writer * 1_000 + n) + 0x10_000,
                                    ),
                                    "measured",
                                    NOW,
                                    true,
                                ));
                            } else {
                                let (from, to) = (trace(&from), trace(TO));
                                inbox
                                    .queue(QueueRequest {
                                        from: &from,
                                        to: &to,
                                        text: "measured",
                                        ttl_s: 3_600,
                                        now_ms: NOW,
                                    })
                                    .unwrap();
                            }
                            latencies.push(started.elapsed());
                        }
                        latencies
                    })
                })
                .collect();
            let (done, host) = (&done, &host);
            let prober = threads.spawn(move || {
                let mut samples = Vec::new();
                let mut n = start;
                while !done.load(Ordering::SeqCst) {
                    n += 1;
                    samples.push(ingest(host, n));
                }
                (samples, n)
            });
            let creates: Vec<Duration> = workers
                .into_iter()
                .flat_map(|worker| worker.join().unwrap())
                .collect();
            done.store(true, Ordering::SeqCst);
            let (samples, n) = prober.join().unwrap();
            (samples, creates, n)
        });
        *probe = last;
        let worst = ingests.iter().max().copied().unwrap_or_default();
        eprintln!(
            "QI-09 measured [{label}]: ingest {} | create {}",
            summary(ingests),
            summary(creates)
        );
        worst
    };
    let baseline: Vec<Duration> = (0..50)
        .map(|_| {
            probe += 1;
            ingest(&host, probe)
        })
        .collect();
    eprintln!("QI-09 measured [idle]: ingest {}", summary(baseline));
    let w15 = measure("w15-normal", false, &mut probe);
    let custody = measure("custody-full", true, &mut probe);
    let fsyncs: Vec<Duration> = (0..20)
        .map(|n| {
            use std::io::Write as _;
            let path = dir.path().join(format!("fsync-{n}"));
            let mut file = std::fs::File::create(&path).unwrap();
            file.write_all(&[0u8; 4096]).unwrap();
            let started = Instant::now();
            file.sync_all().unwrap();
            started.elapsed()
        })
        .collect();
    eprintln!("QI-09 measured [raw fsync, this disk]: {}", summary(fsyncs));
    let bound = Duration::from_millis(throttle::lane_bus::inbox::LANE_BUS_STORE_WAIT_MS);
    assert!(w15 < bound, "W15 load stalled an ingest for {w15:?}");
    assert!(
        custody < bound,
        "custody load stalled an ingest for {custody:?}, beyond the route's {bound:?} wait bound"
    );
}
