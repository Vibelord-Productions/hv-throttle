//! Lane inbox on the state engine (Lanes W15 T2, lane B): durability and the
//! bounded-cost contract of `lane_messages` (engine migration 5).
//!
//! Every statement measured here is the exact constant `EngineInbox`
//! executes (`throttle::lane_bus::inbox::*_STATEMENT`), and the open-time
//! walk is measured from the real `EngineInbox::open` (`open_work`), so a
//! probe cannot green a statement the inbox does not run.
//!
//! 1. Rows survive a reopen and the resident pending index is rebuilt from
//!    them; the rebuild walk's cost does not grow with retained metadata,
//!    nor with how many recipients hold only metadata.
//! 2. The turn-delivery read (`pending`) and the recipient view (`list`) stay
//!    flat as the table grows 10x and never full-scan.
//! 3. The inbox's own maintenance step (the one lane-message prune) deletes
//!    inbox metadata older than `INBOX_METADATA_RETENTION_MS` past
//!    `expires_ms`, keeps newer expired metadata, and never deletes a LIVE row
//!    however far past its expiry; the engine's latching retention cycle never
//!    touches `lane_messages`.
//! 4. An inbox write failure never latches the engine fault flag.
//! 5. A kill -9 style reopen mid-queue leaves no orphan index entry.
//! 6. A LATCHED engine never stops the inbox: TTL expiry drops the text,
//!    the pending index drains, and the inbox's own metadata retention
//!    prunes past 7 days with no engine retention cycle at all, while the
//!    row count stays exact.
//! 7. Live rows never hide evictable metadata from the at-bound eviction
//!    page (the METADATA-only partial index), and that page's cost does not
//!    grow with the live rows that expire before the metadata.
//! 8. Acknowledged and expired text leaves the database file
//!    (`secure_delete`, switched on for the inbox's own transactions only),
//!    freed overflow pages included; live text stays; the engine
//!    connection's `secure_delete` is back at its prior value afterwards.
//! 9. The serve-path calls (`pending`, `mark_delivered`) never park behind a
//!    held engine store mutex: bounded wait, then `Unavailable`.
//! 10. Dropped text leaves `state-engine.sqlite-wal` through the production
//!     path alone — SQLite's auto-checkpoint and WAL restart plus the
//!     inbox's `journal_size_limit = 0` — with a sabotage arm (no limit)
//!     that keeps it.
//! 11. The REAL v4 predecessor store (minted by the schema-4 binary) climbs
//!     engine migration 5 and the inbox works on it.
//! 12. A data plane (a pool listener, and the combined single-port app) never
//!     serves or forwards any `/v1/lanes*` spelling: `404
//!     lane_bus_control_only`, and the message text never reaches the
//!     provider (positive control: an ordinary turn is forwarded).

use std::collections::HashMap;
use std::path::Path;
use std::sync::Arc;

use rusqlite::{params, Connection, StatementStatus};

use throttle::lane_bus::inbox::{
    EngineInbox, Limits, ENGINE_WAL_SIZE_LIMIT_BYTES, EVICT_PAGE_STATEMENT, INBOX_EVICT_PAGE,
    LIST_STATEMENT, PENDING_STATEMENT,
};
use throttle::lane_bus::{
    InboxError, LaneMessageStore, LaneTrace, MessageId, MessageMeta, MessageState, QueueRequest,
    INBOX_METADATA_RETENTION_MS,
};
use throttle::state_engine::host::{EngineHost, HostError};
use throttle::state_engine::store::{StateEngineStore, STATE_ENGINE_SCHEMA_VERSION};
use throttle::state_engine::{state_engine_db_path, STATE_ENGINE_DB_FILE};

const NOW: u64 = 1_800_000_000_000;
const DAY_MS: u64 = 86_400_000;

fn open_host(dir: &Path, incarnation: &str) -> Arc<EngineHost> {
    Arc::new(
        EngineHost::open(
            dir,
            HashMap::new(),
            incarnation.to_owned(),
            "lane-bus-inbox-test".to_owned(),
            NOW,
            0,
        )
        .expect("engine host opens"),
    )
}

fn trace(raw: &str) -> LaneTrace {
    LaneTrace::parse(raw).expect("a lane trace")
}

fn queue_at(
    inbox: &EngineInbox,
    from: &str,
    to: &str,
    text: &str,
    ttl_s: u64,
    now_ms: u64,
) -> MessageMeta {
    inbox
        .queue(QueueRequest {
            from: &trace(from),
            to: &trace(to),
            text,
            ttl_s,
            now_ms,
        })
        .expect("queue accepts")
}

fn side_connection(dir: &Path) -> Connection {
    Connection::open(state_engine_db_path(dir)).expect("side connection opens")
}

fn ids(batch: &[throttle::lane_bus::Envelope]) -> Vec<MessageId> {
    batch.iter().map(|envelope| envelope.id.clone()).collect()
}

/// Plant `pending` queued rows and `retained` acked rows for each of
/// `recipients`, plus `others` rows for unrelated recipients, in one
/// transaction (a 10x fixture through `queue` would be slow, and the caps
/// would refuse it by design).
fn plant(dir: &Path, recipients: usize, pending: usize, retained: usize, others: usize) {
    let mut conn = side_connection(dir);
    let tx = conn.transaction().unwrap();
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO lane_messages
                   (id, from_trace, to_trace, state, text, text_bytes, queued_ms, expires_ms,
                    acked_ms)
                 VALUES (?1, 'lanes/plant/s', ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            )
            .unwrap();
        let mut serial = 0u64;
        let mut row = |to: &str, acked: bool| {
            serial += 1;
            let id = format!("{serial:032x}");
            let queued = i64::try_from(NOW + serial).unwrap();
            let expires = i64::try_from(NOW + DAY_MS).unwrap();
            let (state, text, acked_ms) = if acked {
                ("acked", None, Some(queued + 1))
            } else {
                ("queued", Some("planted text"), None)
            };
            insert
                .execute(params![id, to, state, text, 12, queued, expires, acked_ms])
                .unwrap();
        };
        for r in 0..recipients {
            let to = format!("lanes/plant/r{r}");
            for _ in 0..pending {
                row(&to, false);
            }
            for _ in 0..retained {
                row(&to, true);
            }
        }
        for n in 0..others {
            row(&format!("lanes/plant/other{}", n % 7), true);
        }
    }
    tx.commit().unwrap();
}

#[derive(Debug, Default)]
struct Work {
    vm_steps: i64,
    fullscan_steps: i64,
}

/// Execute one hot statement exactly as the inbox does and read its cost.
fn measure(conn: &Connection, sql: &str, args: &[&dyn rusqlite::ToSql], work: &mut Work) -> usize {
    let mut statement = conn.prepare(sql).unwrap();
    let rows = statement
        .query_map(args, |_| Ok(()))
        .unwrap()
        .collect::<rusqlite::Result<Vec<_>>>()
        .unwrap()
        .len();
    work.vm_steps += i64::from(statement.get_status(StatementStatus::VmStep));
    work.fullscan_steps += i64::from(statement.get_status(StatementStatus::FullscanStep));
    rows
}

#[test]
fn rows_survive_reopen_and_pending_index_rebuild_is_limit_bounded() {
    // Durability: queue, ack, deliver; then a fresh host + inbox on the file.
    let dir = tempfile::tempdir().unwrap();
    let mut expected: HashMap<&str, Vec<MessageId>> = HashMap::new();
    {
        let host = open_host(dir.path(), "inc-durable-1");
        let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
        for n in 0..10u64 {
            let to = ["lanes/d/a", "lanes/d/b", "lanes/d/c"][usize::try_from(n % 3).unwrap()];
            let meta = queue_at(&inbox, "lanes/d/s", to, &format!("m{n}"), 600, NOW + n);
            expected.entry(to).or_default().push(meta.id);
        }
        // Ack every message to c; deliver the oldest message to a.
        for id in expected.remove("lanes/d/c").unwrap() {
            inbox.ack(&id, &trace("lanes/d/c"), NOW + 20).unwrap();
        }
        let first_a = expected["lanes/d/a"][0].clone();
        assert_eq!(inbox.mark_delivered(&[first_a], NOW + 21).unwrap(), 1);
    }
    let host = open_host(dir.path(), "inc-durable-2");
    let inbox = EngineInbox::open(host, NOW + 30).unwrap();
    assert_eq!(inbox.metrics().rows, 10, "every row, pending or metadata");
    assert!(!inbox.has_pending(&trace("lanes/d/c")));
    for to in ["lanes/d/a", "lanes/d/b"] {
        assert!(inbox.has_pending(&trace(to)));
        let batch = inbox.pending(&trace(to), 5, 4_096, NOW + 30).unwrap();
        assert_eq!(ids(&batch.envelopes), expected[to], "{to} oldest first");
    }
    let open = inbox.open_work();
    // `lanes/d/c` holds only acked metadata, so the LIVE-only walk never
    // visits it: two recipients, seven live ids.
    assert_eq!((open.indexed, open.recipients), (7, 2));

    // Bounded rebuild: 10x the retained acked metadata for the SAME
    // recipients leaves the walk's cost flat and never full-scans.
    let small_dir = tempfile::tempdir().unwrap();
    let large_dir = tempfile::tempdir().unwrap();
    let small_host = open_host(small_dir.path(), "inc-small");
    let large_host = open_host(large_dir.path(), "inc-large");
    plant(small_dir.path(), 4, 4, 20, 0);
    plant(large_dir.path(), 4, 4, 200, 0);
    let small = EngineInbox::open(small_host, NOW).unwrap().open_work();
    let large = EngineInbox::open(large_host, NOW).unwrap().open_work();
    assert_eq!((small.indexed, large.indexed), (16, 16));
    assert_eq!((small.recipients, large.recipients), (4, 4));
    assert_eq!(small.walk_fullscan_steps, 0, "{small:?}");
    assert_eq!(large.walk_fullscan_steps, 0, "{large:?}");
    assert!(small.walk_vm_steps > 0, "the probe observes real work");
    assert!(
        large.walk_vm_steps <= small.walk_vm_steps * 3,
        "rebuild cost grew with retained metadata: {small:?} -> {large:?}"
    );

    // Metadata-only RECIPIENTS: 10x the metadata spread over 10x as many
    // recipients that hold no live row. The walk visits only the four
    // recipients with live rows (the LIVE-only index), so its cost stays
    // flat. SABOTAGE ARM: walk `lane_messages_to_state` again (every
    // distinct recipient) ⇒ `recipients` is 24 / 204 and the cost grows ⇒
    // red.
    let few_dir = tempfile::tempdir().unwrap();
    let many_dir = tempfile::tempdir().unwrap();
    let few_host = open_host(few_dir.path(), "inc-few-recipients");
    let many_host = open_host(many_dir.path(), "inc-many-recipients");
    plant(few_dir.path(), 4, 4, 0, 0);
    plant_metadata_recipients(few_dir.path(), 20, 5);
    plant(many_dir.path(), 4, 4, 0, 0);
    plant_metadata_recipients(many_dir.path(), 200, 5);
    let few = EngineInbox::open(few_host, NOW).unwrap().open_work();
    let many = EngineInbox::open(many_host, NOW).unwrap().open_work();
    assert_eq!((few.indexed, many.indexed), (16, 16));
    assert_eq!(
        (few.recipients, many.recipients),
        (4, 4),
        "metadata-only recipients are never visited"
    );
    assert_eq!(many.walk_fullscan_steps, 0, "{many:?}");
    assert!(
        many.walk_vm_steps <= few.walk_vm_steps * 2,
        "rebuild cost grew with metadata-only recipients: {few:?} -> {many:?}"
    );
}

/// Plant `recipients` recipients that hold ONLY acked metadata, `each`
/// rows apiece (what a burst of acknowledged traffic to lanes that are now
/// quiet leaves behind).
fn plant_metadata_recipients(dir: &Path, recipients: usize, each: usize) {
    let mut conn = side_connection(dir);
    let tx = conn.transaction().unwrap();
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO lane_messages
                   (id, from_trace, to_trace, state, text, text_bytes, queued_ms, expires_ms,
                    acked_ms)
                 VALUES (?1, 'lanes/plant/s', ?2, 'acked', NULL, 4, ?3, ?4, ?3)",
            )
            .unwrap();
        let mut serial = 1u64 << 40;
        for r in 0..recipients {
            for _ in 0..each {
                serial += 1;
                let queued = i64::try_from(NOW + serial % 1_000_000).unwrap();
                insert
                    .execute(params![
                        format!("{serial:032x}"),
                        format!("lanes/quiet/q{r:04}"),
                        queued,
                        queued + 600_000
                    ])
                    .unwrap();
            }
        }
    }
    tx.commit().unwrap();
}

#[test]
fn pending_and_list_vm_steps_stay_flat_as_rows_grow_10x_and_never_fullscan() {
    let measure_fixture = |retained: usize, others: usize| {
        let dir = tempfile::tempdir().unwrap();
        let host = open_host(dir.path(), "inc-flat");
        plant(dir.path(), 3, 5, retained, others);
        // The real inbox answers correctly on the fixture...
        let inbox = EngineInbox::open(host, NOW).unwrap();
        let to = trace("lanes/plant/r1");
        let batch = inbox.pending(&to, 5, 4_096, NOW + 1).unwrap();
        assert_eq!(batch.envelopes.len(), 5);
        let listed = inbox.list(&to, true, 10, NOW + 1).unwrap();
        assert_eq!(listed.len(), 10);
        assert!(listed
            .windows(2)
            .all(|pair| pair[0].queued_at >= pair[1].queued_at));
        // ...and its exact statements are measured with its parameters.
        let conn = side_connection(dir.path());
        let mut work = Work::default();
        let now = i64::try_from(NOW + 1).unwrap();
        for state in ["queued", "delivered"] {
            measure(
                &conn,
                PENDING_STATEMENT,
                &[&"lanes/plant/r1", &state, &now, &5i64],
                &mut work,
            );
        }
        for state in ["queued", "delivered", "acked", "expired"] {
            measure(
                &conn,
                LIST_STATEMENT,
                &[&"lanes/plant/r1", &state, &10i64],
                &mut work,
            );
        }
        work
    };
    let small = measure_fixture(20, 100);
    let large = measure_fixture(200, 1_000);
    assert_eq!(small.fullscan_steps, 0, "{small:?}");
    assert_eq!(large.fullscan_steps, 0, "{large:?}");
    assert!(small.vm_steps > 0);
    assert!(
        large.vm_steps <= small.vm_steps * 3,
        "pending/list cost grew with the table: {small:?} -> {large:?}"
    );
}

#[test]
fn retention_tick_deletes_metadata_older_than_7d_past_expiry_and_keeps_newer_expired_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let host = open_host(dir.path(), "inc-retention");
    let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
    let old = queue_at(&inbox, "lanes/r/s", "lanes/r/a", "old", 1, NOW);
    let old_acked = queue_at(&inbox, "lanes/r/s", "lanes/r/a", "acked", 1, NOW);
    inbox
        .ack(&old_acked.id, &trace("lanes/r/a"), NOW + 10)
        .unwrap();
    let newer = queue_at(
        &inbox,
        "lanes/r/s",
        "lanes/r/b",
        "newer",
        1,
        NOW + 2 * DAY_MS,
    );
    assert_eq!(inbox.expire(NOW + 2 * DAY_MS + 1_000).unwrap(), 2);

    let present = |id: &MessageId| -> bool {
        side_connection(dir.path())
            .query_row(
                "SELECT COUNT(*) FROM lane_messages WHERE id = ?1",
                [&id.0],
                |row| row.get::<_, i64>(0),
            )
            .unwrap()
            == 1
    };
    let tick = NOW + 1_000 + INBOX_METADATA_RETENTION_MS + 1;
    // The engine's own maintenance never touches `lane_messages`, with or
    // without its latching retention cycle: the ONE lane-message prune is the
    // inbox's own unlatched expire step (composition decision (b)), so a
    // lane-bus prune fault can never latch the actuator engine. This is also
    // the negative control: the deletion below is the inbox step's.
    host.maintenance(tick, 0, false, |_| {}).unwrap();
    host.maintenance(tick, 0, true, |_| {}).unwrap();
    assert!(present(&old.id) && present(&old_acked.id) && present(&newer.id));

    // The step `spawn_engine_maintenance` runs on every tick (one expiry
    // page plus one metadata prune page).
    inbox.expire(tick).unwrap();
    assert!(
        !present(&old.id),
        "expired metadata 7 d past expiry is pruned"
    );
    assert!(
        !present(&old_acked.id),
        "acked metadata 7 d past expiry is pruned"
    );
    assert!(present(&newer.id), "newer expired metadata is kept");
    let listed = inbox.list(&trace("lanes/r/b"), true, 10, tick).unwrap();
    assert_eq!(listed.len(), 1);

    // A LIVE row 8 days past its expiry (one the inbox has not expired yet,
    // e.g. its open failed on a boot) is never deleted, neither by the engine
    // cycle nor by the inbox's metadata prune: its text leaves only through
    // the inbox's expiry page, which counts it.
    // SABOTAGE ARM: walk `lane_messages_expires` with no state filter and
    // delete by id alone (the former statements) ⇒ the row is gone ⇒ red.
    let live_id = "f".repeat(32);
    side_connection(dir.path())
        .execute(
            "INSERT INTO lane_messages
               (id, from_trace, to_trace, state, text, text_bytes, queued_ms, expires_ms)
             VALUES (?1, 'lanes/r/s', 'lanes/r/c', 'queued', 'still live', 10, ?2, ?3)",
            params![
                live_id,
                i64::try_from(NOW).unwrap(),
                i64::try_from(NOW + 1_000).unwrap()
            ],
        )
        .unwrap();
    let eight_days_on = NOW + 1_000 + 8 * DAY_MS;
    host.maintenance(eight_days_on, 0, true, |_| {}).unwrap();
    inbox.expire(eight_days_on).unwrap();
    let text: Option<String> = side_connection(dir.path())
        .query_row(
            "SELECT text FROM lane_messages WHERE id = ?1",
            [&live_id],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(
        text.as_deref(),
        Some("still live"),
        "neither the engine cycle nor the inbox's metadata prune deletes a live row"
    );
    let listed = inbox.list(&trace("lanes/r/b"), true, 10, tick).unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].state, MessageState::Expired);
    assert_eq!(listed[0].text, None);
    assert!(!host.faulted());
}

#[test]
fn store_write_failure_does_not_latch_the_engine_faulted_flag() {
    let dir = tempfile::tempdir().unwrap();
    let host = open_host(dir.path(), "inc-unlatched");
    let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
    let to = trace("lanes/u/r");
    let side = side_connection(dir.path());

    side.execute_batch(
        "CREATE TRIGGER lane_messages_sabotage_insert BEFORE INSERT ON lane_messages
         BEGIN SELECT RAISE(ABORT, 'sabotage'); END;",
    )
    .unwrap();
    let refused = inbox.queue(QueueRequest {
        from: &trace("lanes/u/s"),
        to: &to,
        text: "never stored",
        ttl_s: 60,
        now_ms: NOW,
    });
    assert!(matches!(refused, Err(InboxError::Store(_))), "{refused:?}");
    assert!(!host.faulted(), "an inbox write failure never latches");
    assert_eq!(inbox.metrics().store_errors, 1);
    assert_eq!(inbox.metrics().rows, 0, "the reservation was released");
    assert!(!inbox.has_pending(&to), "no orphan index entry");
    host.maintenance(NOW, 0, false, |_| {})
        .expect("the engine keeps serving its own maintenance");

    side.execute_batch("DROP TRIGGER lane_messages_sabotage_insert;")
        .unwrap();
    queue_at(&inbox, "lanes/u/s", "lanes/u/r", "stored", 1, NOW);
    side.execute_batch(
        "CREATE TRIGGER lane_messages_sabotage_update BEFORE UPDATE ON lane_messages
         BEGIN SELECT RAISE(ABORT, 'sabotage'); END;",
    )
    .unwrap();
    assert!(matches!(
        inbox.expire(NOW + 1_000),
        Err(InboxError::Store(_))
    ));
    assert!(!host.faulted(), "an inbox expiry failure never latches");
    assert!(
        inbox.has_pending(&to),
        "a failed page is retried, not dropped"
    );
    side.execute_batch("DROP TRIGGER lane_messages_sabotage_update;")
        .unwrap();
    assert_eq!(inbox.expire(NOW + 1_000).unwrap(), 1);
    assert!(!inbox.has_pending(&to));

    // The detector can see a latch: the engine's own fault path sets it.
    host.latch_fault("lane-bus test probe", &HostError::Corrupt("probe"));
    assert!(host.faulted(), "the faulted flag is observable");
}

#[test]
fn kill9_style_reopen_mid_queue_leaves_no_orphan_index_entries() {
    let dir = tempfile::tempdir().unwrap();
    let first_host = open_host(dir.path(), "inc-before-crash");
    let first = EngineInbox::open(first_host.clone(), NOW).unwrap();
    let to = trace("lanes/k/r");
    let stored: Vec<MessageId> = (0..3u64)
        .map(|n| queue_at(&first, "lanes/k/s", "lanes/k/r", "durable", 600, NOW + n).id)
        .collect();
    let side = side_connection(dir.path());
    side.execute_batch(
        "CREATE TRIGGER lane_messages_crash BEFORE INSERT ON lane_messages
         BEGIN SELECT RAISE(ABORT, 'crash mid-queue'); END;",
    )
    .unwrap();
    assert!(first
        .queue(QueueRequest {
            from: &trace("lanes/k/s"),
            to: &to,
            text: "lost",
            ttl_s: 600,
            now_ms: NOW + 5,
        })
        .is_err());
    side.execute_batch("DROP TRIGGER lane_messages_crash;")
        .unwrap();
    let count: i64 = side
        .query_row("SELECT COUNT(*) FROM lane_messages", [], |row| row.get(0))
        .unwrap();
    assert_eq!(count, 3, "the failed queue left no row");
    let before = first.pending(&to, 10, 4_096, NOW + 6).unwrap();
    assert_eq!(ids(&before.envelopes), stored);

    // No clean shutdown: the first incarnation is still alive (as after a
    // kill -9 its handles would simply vanish) when the next one opens.
    let second_host = open_host(dir.path(), "inc-after-crash");
    let second = EngineInbox::open(second_host, NOW + 7).unwrap();
    assert_eq!(second.open_work().indexed, 3, "exactly the durable rows");
    assert_eq!(second.metrics().rows, 3);
    let after = second.pending(&to, 10, 4_096, NOW + 7).unwrap();
    assert_eq!(ids(&after.envelopes), stored);
    assert!(second.has_pending(&to));
    assert!(!second.has_pending(&trace("lanes/k/s")));
    drop(first);
    drop(first_host);
}

#[test]
fn a_latched_engine_never_stops_inbox_expiry_or_its_own_metadata_retention() {
    let dir = tempfile::tempdir().unwrap();
    let host = open_host(dir.path(), "inc-latched");
    let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
    let to = trace("lanes/l/r");
    let short = queue_at(&inbox, "lanes/l/s", "lanes/l/r", "short-lived text", 1, NOW);
    let acked = queue_at(&inbox, "lanes/l/s", "lanes/l/r", "acked text", 600, NOW);
    inbox.ack(&acked.id, &to, NOW + 5).unwrap();
    host.latch_fault("lane-bus latch probe", &HostError::Corrupt("probe"));
    assert!(
        host.faulted(),
        "the engine is latched for the rest of the test"
    );

    // TTL: the text leaves at expiry and the pending index drains.
    assert_eq!(inbox.expire(NOW + 1_000).unwrap(), 1);
    let text: Option<String> = side_connection(dir.path())
        .query_row(
            "SELECT text FROM lane_messages WHERE id = ?1",
            [&short.id.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(text, None, "expired text is dropped while latched");
    assert!(!inbox.has_pending(&to));
    assert_eq!(inbox.metrics().rows, 2);

    // Retention: 7 d past expiry the inbox prunes its own metadata — no
    // `host.maintenance` call, no engine retention cycle, still latched.
    let past = NOW + 600_000 + INBOX_METADATA_RETENTION_MS + 1;
    assert_eq!(inbox.expire(past).unwrap(), 0);
    let left: i64 = side_connection(dir.path())
        .query_row("SELECT COUNT(*) FROM lane_messages", [], |row| row.get(0))
        .unwrap();
    assert_eq!(left, 0, "both metadata rows pruned by the inbox itself");
    assert_eq!(inbox.metrics().rows, 0, "the row count followed exactly");
    assert_eq!(inbox.retention_counts().pruned, 2);
    assert!(
        host.faulted(),
        "the inbox neither needed nor cleared the latch"
    );

    // Negative control: metadata younger than the horizon is kept.
    let fresh = queue_at(&inbox, "lanes/l/s", "lanes/l/r", "fresh", 1, past);
    assert_eq!(inbox.expire(past + 1_000).unwrap(), 1);
    assert_eq!(inbox.expire(past + 2_000).unwrap(), 0);
    let kept: i64 = side_connection(dir.path())
        .query_row(
            "SELECT COUNT(*) FROM lane_messages WHERE id = ?1",
            [&fresh.id.0],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 1);
}

/// Plant `live` queued rows that expire in 60 s and `metadata` acked rows
/// that keep their original day-long `expires_ms` (what an ack leaves), so
/// every live row sorts BEFORE every metadata row by expiry.
fn plant_live_then_metadata(dir: &Path, live: usize, metadata: usize) {
    let mut conn = side_connection(dir);
    let tx = conn.transaction().unwrap();
    {
        let mut insert = tx
            .prepare(
                "INSERT INTO lane_messages
                   (id, from_trace, to_trace, state, text, text_bytes, queued_ms, expires_ms,
                    acked_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, 4, ?6, ?7, ?8)",
            )
            .unwrap();
        let queued = i64::try_from(NOW).unwrap();
        for n in 0..live + metadata {
            let id = format!("{:032x}", n + 1);
            let lane = n % 20;
            let (state, text, expires, acked) = if n < live {
                ("queued", Some("live"), queued + 60_000, None)
            } else {
                (
                    "acked",
                    None,
                    queued + i64::try_from(DAY_MS).unwrap(),
                    Some(queued),
                )
            };
            insert
                .execute(params![
                    id,
                    format!("lanes/e/s{lane}"),
                    format!("lanes/e/r{lane}"),
                    state,
                    text,
                    queued,
                    expires,
                    acked
                ])
                .unwrap();
        }
    }
    tx.commit().unwrap();
}

#[test]
fn at_bound_eviction_reaches_metadata_behind_more_live_rows_than_any_walk() {
    // The former walk inspected the 1,024 rows with the earliest expiry,
    // live or not; 1,100 live rows ahead of the metadata defeated it.
    let (live, metadata) = (1_100usize, 10usize);
    let bound = live + metadata;
    let dir = tempfile::tempdir().unwrap();
    let host = open_host(dir.path(), "inc-evict");
    plant_live_then_metadata(dir.path(), live, metadata);
    let inbox = EngineInbox::open(host, NOW).unwrap().with_limits(Limits {
        max_rows: bound,
        per_trace: bound,
        per_sender_live: bound,
        per_pair: bound,
        per_sender_admissions: 10,
    });
    assert_eq!(
        inbox.metrics().rows,
        bound as u64,
        "the table is at its bound"
    );
    queue_at(
        &inbox,
        "lanes/e/fresh",
        "lanes/e/r0",
        "admitted",
        60,
        NOW + 1,
    );
    assert_eq!(
        inbox.retention_counts().evicted,
        metadata as u64,
        "the page reached the metadata behind every live row"
    );
    let (live_rows, metadata_rows): (i64, i64) = side_connection(dir.path())
        .query_row(
            "SELECT COUNT(*) FILTER (WHERE state IN ('queued', 'delivered')),
                    COUNT(*) FILTER (WHERE state IN ('acked', 'expired'))
               FROM lane_messages",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!(live_rows, live as i64 + 1, "no live row was evicted");
    assert_eq!(metadata_rows, 0);
    assert!(inbox.metrics().rows <= bound as u64);

    // The page's own cost: flat whether 100 or 1,100 live rows expire
    // before the metadata, and never a full scan.
    let page_cost = |live: usize| {
        let dir = tempfile::tempdir().unwrap();
        let _host = open_host(dir.path(), "inc-evict-cost");
        plant_live_then_metadata(dir.path(), live, 2 * INBOX_EVICT_PAGE);
        let mut work = Work::default();
        let page = i64::try_from(INBOX_EVICT_PAGE).unwrap();
        let found = measure(
            &side_connection(dir.path()),
            EVICT_PAGE_STATEMENT,
            &[&page],
            &mut work,
        );
        assert_eq!(found, INBOX_EVICT_PAGE);
        work
    };
    let small = page_cost(100);
    let large = page_cost(1_100);
    assert_eq!(small.fullscan_steps, 0, "{small:?}");
    assert_eq!(large.fullscan_steps, 0, "{large:?}");
    assert!(small.vm_steps > 0);
    assert!(
        large.vm_steps <= small.vm_steps * 2,
        "the eviction page walked the live rows: {small:?} -> {large:?}"
    );
}

/// SQLite's own `secure_delete` default (a fresh connection of the same
/// library): what the engine connection keeps outside the inbox's writes.
fn sqlite_secure_delete_default(dir: &Path) -> i64 {
    side_connection(dir)
        .pragma_query_value(None, "secure_delete", |row| row.get(0))
        .unwrap()
}

/// `true` when the file at `path` (absent = empty) holds `needle`.
fn file_holds(path: &Path, needle: &str) -> bool {
    let bytes = std::fs::read(path).unwrap_or_default();
    bytes
        .windows(needle.len())
        .any(|window| window == needle.as_bytes())
}

/// The database FILE after a full checkpoint (a side-connection TRUNCATE
/// checkpoint stands in for SQLite's auto-checkpoint here; the WAL itself
/// is proven through the production path by the next test): acked and
/// expired text — including the copy a first-delivery rewrite frees, and
/// the tail of a text that spilled to an overflow page — is gone, live
/// text stays (positive control). `secure_delete` is ON only inside the
/// inbox's own write transactions: the engine connection reads its prior
/// value back after every inbox operation, so the actuator's own writes
/// keep the connection's setting.
#[test]
fn acked_and_expired_text_leaves_no_bytes_in_the_database_file() {
    let dir = tempfile::tempdir().unwrap();
    let host = open_host(dir.path(), "inc-secure-delete");
    let prior = sqlite_secure_delete_default(dir.path());
    let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
    assert_eq!(
        inbox.engine_erasure_settings().unwrap(),
        (prior, ENGINE_WAL_SIZE_LIMIT_BYTES),
        "open leaves secure_delete alone and caps the WAL"
    );
    let to = trace("lanes/sd/r");
    // A ~3 KiB text spills past the b-tree page's local payload into
    // overflow pages: its tail lives on a page an ack FREES, which only
    // `secure_delete = ON` (not FAST) zeroes.
    let (head, tail) = ("LANE-SD-ACKED-HEAD-MARKER", "LANE-SD-ACKED-TAIL-MARKER");
    let large = format!("{head}{}{tail}", "a".repeat(3_000));
    let small = "LANE-SD-EXPIRED-SMALL-MARKER";
    let live = "LANE-SD-LIVE-CONTROL-MARKER";
    let acked = queue_at(&inbox, "lanes/sd/s", "lanes/sd/r", &large, 600, NOW);
    queue_at(&inbox, "lanes/sd/s", "lanes/sd/r", small, 1, NOW);
    queue_at(&inbox, "lanes/sd/s", "lanes/sd/r", live, 600, NOW);
    // First delivery rewrites the row (it grows by `delivered_ms`), freeing
    // the cell and overflow chain that held the text.
    assert_eq!(
        inbox
            .mark_delivered(std::slice::from_ref(&acked.id), NOW + 1)
            .unwrap(),
        1
    );
    inbox.ack(&acked.id, &to, NOW + 1).unwrap();
    assert_eq!(inbox.expire(NOW + 1_000).unwrap(), 1);
    assert_eq!(
        inbox.engine_erasure_settings().unwrap().0,
        prior,
        "the inbox restores the connection's secure_delete after its writes"
    );

    let side = side_connection(dir.path());
    let busy: i64 = side
        .query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |row| row.get(0))
        .unwrap();
    assert_eq!(busy, 0, "the checkpoint completed");
    let db = state_engine_db_path(dir.path());
    assert!(
        file_holds(&db, live),
        "positive control: live text is in the file"
    );
    for gone in [head, tail, small] {
        assert!(
            !file_holds(&db, gone),
            "{gone} survived in the database file"
        );
    }
}

/// Dropped text leaves `state-engine.sqlite-wal` through the PRODUCTION
/// path alone: no manual checkpoint. A reader pinned on a side connection
/// (as any long read would) keeps SQLite from restarting the WAL, so it
/// grows past the 1,000-frame auto-checkpoint and the message's frames land
/// late in the file. Once the reader ends, the next inbox commit runs the
/// auto-checkpoint (PASSIVE, now complete), the inbox commit after it
/// restarts the WAL, and with the inbox's `journal_size_limit = 0` that
/// commit truncates the file to its own frames: the text's page images are
/// gone from the WAL and from the database file.
///
/// SABOTAGE ARM (permanent, the second pass): the same steps with the
/// engine connection's `journal_size_limit` back at SQLite's default (-1,
/// what the inbox set before this repair) leave the late frames — and the
/// text — in the WAL. The detector therefore proves the limit, not chance
/// overwriting.
#[test]
fn dropped_text_leaves_the_wal_through_the_production_checkpoint_and_restart() {
    for with_limit in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let host = open_host(dir.path(), "inc-wal");
        let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
        let inbox = if with_limit {
            inbox
        } else {
            inbox.with_engine_wal_size_limit(-1).unwrap()
        };
        let (_, limit) = inbox.engine_erasure_settings().unwrap();
        assert_eq!(
            limit,
            if with_limit {
                ENGINE_WAL_SIZE_LIMIT_BYTES
            } else {
                -1
            }
        );
        let wal = dir.path().join(format!("{STATE_ENGINE_DB_FILE}-wal"));

        // A long reader pins the WAL; other writers (a side connection here)
        // grow it past the auto-checkpoint threshold.
        let reader = side_connection(dir.path());
        reader.execute_batch("BEGIN").unwrap();
        let _: i64 = reader
            .query_row("SELECT COUNT(*) FROM lane_messages", [], |row| row.get(0))
            .unwrap();
        let writer = side_connection(dir.path());
        // Durability of the growth rows is irrelevant; skip their fsyncs.
        writer.pragma_update(None, "synchronous", "OFF").unwrap();
        writer
            .execute_batch("CREATE TABLE wal_growth (payload BLOB NOT NULL)")
            .unwrap();
        for _ in 0..1_200 {
            writer
                .execute("INSERT INTO wal_growth VALUES (zeroblob(3000))", [])
                .unwrap();
        }

        // The message goes in and out late in the WAL.
        let marker = format!("LANE-WAL-MARKER-{with_limit}");
        let message = queue_at(&inbox, "lanes/wal/s", "lanes/wal/r", &marker, 600, NOW);
        inbox
            .ack(&message.id, &trace("lanes/wal/r"), NOW + 1)
            .unwrap();
        assert!(
            file_holds(&wal, &marker),
            "positive control: the WAL holds the text's page image"
        );

        // The reader ends; the inbox's own next two commits checkpoint and
        // restart the WAL.
        reader.execute_batch("COMMIT").unwrap();
        drop(reader);
        drop(writer);
        for n in 0..2u64 {
            let next = queue_at(
                &inbox,
                "lanes/wal/s",
                "lanes/wal/r",
                "next",
                600,
                NOW + 2 + n,
            );
            inbox
                .ack(&next.id, &trace("lanes/wal/r"), NOW + 2 + n)
                .unwrap();
        }
        let db = state_engine_db_path(dir.path());
        if with_limit {
            assert!(
                !file_holds(&wal, &marker),
                "the dropped text survived in the WAL"
            );
            assert!(
                std::fs::metadata(&wal).map_or(0, |meta| meta.len()) < 256 * 1024,
                "the WAL was truncated at its restart"
            );
        } else {
            assert!(
                file_holds(&wal, &marker),
                "sabotage: without the limit the late frame keeps the text"
            );
        }
        assert!(
            !file_holds(&db, &marker),
            "the database file never keeps the dropped text"
        );
        assert!(!host.faulted());
    }
}

/// Engine migration 5 on the REAL predecessor every installed daemon
/// upgrades from: the schema-4 store minted by the unmodified schema-4
/// binary at `tools-e2e@07ac5d8860` (the published v0.6.53/v0.6.54
/// schema; `tests/fixtures/migration/state-engine-v4/README.md`, the same
/// bytes lane A's `tests/lane_bus_registry.rs` consumes). Its physical shape
/// is asserted BEFORE the upgrade (no lane-bus table or index, version 4),
/// so a fixture made from the current schema could not pass. After
/// `StateEngineStore::open` the store is version 5 with both lane-bus tables
/// and every inbox index, the three engine events are untouched, and the
/// inbox queues, rebuilds and acknowledges on it.
///
/// SABOTAGE ARM: drop `V5_MIGRATION_DDL` from the `Some(4)` arm of
/// `StateEngineStore::open` ⇒ the open-time index probe refuses
/// (`MissingIndex`) ⇒ red.
#[test]
fn v4_predecessor_upgrade_adds_the_lane_bus_tables_and_stamps_5() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/migration/state-engine-v4")
        .join(STATE_ENGINE_DB_FILE);
    let dir = tempfile::tempdir().unwrap();
    std::fs::copy(&fixture, state_engine_db_path(dir.path())).unwrap();
    let objects: [(&str, &str); 7] = [
        ("table", "lane_addresses"),
        ("table", "lane_messages"),
        ("index", "lane_addresses_last_seen"),
        ("index", "lane_messages_to_state"),
        ("index", "lane_messages_expires"),
        ("index", "lane_messages_metadata_expires"),
        ("index", "lane_messages_live_to"),
    ];
    let inspect = |dir: &Path| -> (String, Vec<bool>, i64) {
        let conn = side_connection(dir);
        let version: String = conn
            .query_row(
                "SELECT value FROM engine_meta WHERE key = 'schema_version'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        let present = objects
            .iter()
            .map(|(kind, name)| {
                conn.query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = ?1 AND name = ?2",
                    params![kind, name],
                    |row| row.get::<_, i64>(0),
                )
                .unwrap()
                    == 1
            })
            .collect();
        let events: i64 = conn
            .query_row("SELECT COUNT(*) FROM engine_events", [], |row| row.get(0))
            .unwrap();
        (version, present, events)
    };
    let (version, present, events) = inspect(dir.path());
    assert_eq!(version, "4", "the physical predecessor is schema 4");
    assert!(
        present.iter().all(|exists| !exists),
        "the real v4 store has no lane-bus object: {present:?}"
    );
    assert_eq!(events, 3, "the fixture's three applied events");

    drop(StateEngineStore::open(&state_engine_db_path(dir.path())).expect("v4 -> v5 opens"));
    let (version, present, events) = inspect(dir.path());
    assert_eq!(version, STATE_ENGINE_SCHEMA_VERSION.to_string());
    assert_eq!(STATE_ENGINE_SCHEMA_VERSION, 5);
    for ((kind, name), exists) in objects.iter().zip(&present) {
        assert!(*exists, "{kind} {name} missing after the v4 upgrade");
    }
    assert_eq!(events, 3, "migration 5 touched no engine row");

    let host = open_host(dir.path(), "inc-v4-upgrade");
    let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
    assert_eq!(inbox.metrics().rows, 0, "no backfill");
    let meta = queue_at(
        &inbox,
        "lanes/v4/s",
        "lanes/v4/r",
        "after upgrade",
        600,
        NOW,
    );
    let reopened = EngineInbox::open(host.clone(), NOW + 1).unwrap();
    assert!(reopened.has_pending(&trace("lanes/v4/r")));
    reopened
        .ack(&meta.id, &trace("lanes/v4/r"), NOW + 2)
        .unwrap();
    assert!(!reopened.has_pending(&trace("lanes/v4/r")));
    assert!(!host.faulted());
}

#[test]
fn serve_path_calls_never_park_behind_a_held_store_mutex() {
    let dir = tempfile::tempdir().unwrap();
    let host = open_host(dir.path(), "inc-serve-path");
    let inbox = EngineInbox::open(host.clone(), NOW).unwrap();
    let to = trace("lanes/sp/r");
    let meta = queue_at(&inbox, "lanes/sp/s", "lanes/sp/r", "deliver me", 600, NOW);
    // Hold the engine store mutex (as an inbox census or an engine
    // maintenance step would) and make both serve-path calls under it.
    let (pending, delivered, waited) = host
        .with_store_unlatched(|_store| {
            let started = std::time::Instant::now();
            let pending = inbox.pending(&to, 5, 4_096, NOW + 1);
            let delivered = inbox.mark_delivered(std::slice::from_ref(&meta.id), NOW + 1);
            Ok((pending, delivered, started.elapsed()))
        })
        .unwrap();
    assert!(matches!(pending, Err(InboxError::Unavailable)));
    assert!(matches!(delivered, Err(InboxError::Unavailable)));
    assert!(
        waited < std::time::Duration::from_secs(1),
        "bounded wait, not a park: {waited:?}"
    );
    assert_eq!(inbox.serve_path_contended(), 2);
    assert_eq!(
        inbox.metrics().store_errors,
        0,
        "contention is not a store error"
    );
    assert!(!host.faulted());
    // Released: the same calls succeed.
    let batch = inbox.pending(&to, 5, 4_096, NOW + 2).unwrap();
    assert_eq!(ids(&batch.envelopes), vec![meta.id.clone()]);
    assert_eq!(
        inbox
            .mark_delivered(std::slice::from_ref(&meta.id), NOW + 2)
            .unwrap(),
        1
    );
}

/// Router helpers for the data-plane detector (12). It lives here, not in the
/// inbox's unit tests, because `tests/edge_runtime_shared_entry.rs` clause 3
/// forbids any `src/` caller of the daemon constructor
/// `create_proxy_app_with_telemetry_and_tokens`.
mod data_plane {
    use std::net::SocketAddr;
    use std::sync::Arc;

    use parking_lot::Mutex as ParkingMutex;

    use throttle::config::{AccountConfig, Config, ServerConfig};
    use throttle::credential::Credential;
    use throttle::oauth::OAuthCredential;
    use throttle::provider::Provider;
    use throttle::proxy::Runtime;
    use throttle::state::StateStore;

    /// One install identity for the binary, established once (the
    /// install-identity mutation lock is process-wide with a 2 s deadline;
    /// a bounded retry absorbs that one transient refusal).
    pub(super) fn tokens() -> throttle_base::ManagedLocalClientTokens {
        static SHARED: std::sync::OnceLock<(
            tempfile::TempDir,
            throttle_base::ManagedLocalClientTokens,
        )> = std::sync::OnceLock::new();
        SHARED
            .get_or_init(|| {
                let scratch = tempfile::tempdir().unwrap();
                let paths = throttle_base::product::RuntimePaths::from_roots(
                    &throttle_base::product::PRODUCTION_IDENTITY,
                    scratch.path().join("config"),
                    scratch.path().join("data"),
                );
                let mut attempts = 0;
                let tokens = loop {
                    match throttle_base::ManagedLocalClientTokens::establish_for(
                        &throttle_base::product::PRODUCTION_IDENTITY,
                        &paths,
                    ) {
                        Ok(tokens) => break tokens,
                        Err(error)
                            if attempts < 20 && format!("{error:#}").contains("lock busy") =>
                        {
                            attempts += 1;
                            std::thread::sleep(std::time::Duration::from_millis(100));
                        }
                        Err(error) => panic!("establish the test install identity: {error:#}"),
                    }
                };
                (scratch, tokens)
            })
            .1
            .clone()
    }

    fn config(upstream_url: &str) -> Config {
        Config {
            server: ServerConfig {
                upstream_url: upstream_url.to_owned(),
                host: "127.0.0.1".into(),
                port: 0,
                log_level: "error".into(),
                telemetry: false,
                ..ServerConfig::default()
            },
            accounts: vec![AccountConfig {
                name: "lane-bus-acct".into(),
                plan_type: "pro".into(),
                provider: Provider::Anthropic,
                credential: Some(Credential::Oauth(OAuthCredential {
                    email: None,
                    access_token: "lane-bus-oauth-token".into(),
                    refresh_token: "lane-bus-refresh".into(),
                    expires_at: u64::MAX / 2,
                    id_token: None,
                    chatgpt_account_id: None,
                    chatgpt_account_is_fedramp: false,
                    kimi_device_id: None,
                })),
                broker_lease: None,
                upstream_url: None,
                model: None,
                fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
                billing_target: Default::default(),
                fable_credit_budget_usd: None,
                on_credit_cap: Default::default(),
                team_id: None,
            }],
            config_file: std::path::PathBuf::from("/dev/null"),
            model_mapping: Default::default(),
            api_overflow: Default::default(),
            schema_version: throttle::config::CONFIG_SCHEMA_VERSION,
            pools: Default::default(),
            secrets: Default::default(),
            classifier: Default::default(),
            bridge: Default::default(),
            capacity: Default::default(),
            budgets: Default::default(),
            context: Default::default(),
            tier_targets: Default::default(),
        }
    }

    /// The combined single-port app (tests and embedders) pointed at a
    /// capturing upstream: its proxy fallback carries the same lane-bus guard
    /// as a pool listener.
    pub(super) fn combined_app(
        tokens: &throttle_base::ManagedLocalClientTokens,
        upstream_url: &str,
    ) -> axum::Router {
        throttle::proxy::create_app_with_state_and_tokens(
            config(upstream_url),
            StateStore::new_empty(),
            None,
            tokens,
        )
        .unwrap()
        .0
    }

    /// A pool (data-plane) listener exactly as the daemon composes it.
    pub(super) fn data_plane_app(
        tokens: &throttle_base::ManagedLocalClientTokens,
        upstream_url: &str,
    ) -> axum::Router {
        throttle::proxy::create_proxy_app_with_telemetry_and_tokens(
            config(upstream_url),
            StateStore::new_empty(),
            None,
            None,
            None,
            &Arc::new(Runtime::new()),
            tokens,
            None,
            None,
        )
        .unwrap()
        .0
    }

    pub(super) async fn serve(app: axum::Router) -> (SocketAddr, tokio::sync::oneshot::Sender<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async {
                    let _ = stopped.await;
                })
                .await;
        });
        (addr, stop)
    }

    pub(super) type Captured = Arc<ParkingMutex<Vec<(String, bytes::Bytes)>>>;

    /// A provider stand-in that records every request it receives and
    /// answers like a minimal Anthropic Messages response.
    pub(super) async fn capturing_upstream() -> (SocketAddr, Captured) {
        let captured: Captured = Arc::default();
        let sink = captured.clone();
        let app = axum::Router::new().fallback(move |request: axum::extract::Request| {
            let sink = sink.clone();
            async move {
                let path = request.uri().path().to_owned();
                let body = axum::body::to_bytes(request.into_body(), 1 << 20)
                    .await
                    .unwrap_or_default();
                sink.lock().push((path, body));
                axum::Json(serde_json::json!({
                    "id": "msg_lane_bus",
                    "type": "message",
                    "role": "assistant",
                    "model": "claude-fable-5",
                    "content": [{"type": "text", "text": "ok"}],
                    "stop_reason": "end_turn",
                    "usage": {"input_tokens": 3, "output_tokens": 1}
                }))
            }
        });
        let (addr, stop) = serve(app).await;
        std::mem::forget(stop);
        (addr, captured)
    }

    pub(super) async fn send(
        client: &reqwest::Client,
        method: reqwest::Method,
        url: &str,
        body: &str,
        api_key: Option<String>,
        bearer: Option<String>,
    ) -> (u16, Option<String>) {
        let mut request = client.request(method.clone(), url);
        if method == reqwest::Method::POST {
            request = request
                .header("content-type", "application/json")
                .body(body.to_owned());
        }
        if let Some(api_key) = api_key {
            request = request.header("x-api-key", api_key);
        }
        if let Some(bearer) = bearer {
            request = request.bearer_auth(bearer);
        }
        let response = request.send().await.unwrap();
        let status = response.status().as_u16();
        let json: serde_json::Value = response.json().await.unwrap_or_default();
        (status, json["error"]["code"].as_str().map(str::to_owned))
    }
}

/// A data plane never serves the lane bus and never forwards it: a
/// misaddressed `POST /v1/lanes/messages` on a pool port is
/// `404 lane_bus_control_only`, and the text never reaches the provider.
/// The arms cover every spelling an upstream server could normalize to
/// the bus — a trailing slash, a doubled leading slash (a base URL ending
/// in `/`), case-folded, percent-escaped and doubled-base spellings —
/// on the split pool listener AND on the combined single-port app, whose
/// three control routes are excluded (they are the bus itself, behind
/// its auth layer). The positive control proves the mock upstream
/// observes forwarded traffic on each shape, so the absence assertion is
/// not vacuous.
#[tokio::test]
async fn data_plane_post_v1_lanes_messages_is_404_and_the_text_never_reaches_the_mock_upstream() {
    let (upstream, captured) = data_plane::capturing_upstream().await;
    let tokens = data_plane::tokens();
    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap();
    let claude = tokens.for_pool("claude").unwrap().to_owned();
    let secret = r#"{"to":"lanes/ws/r","from":"lanes/ws/s","text":"LANE-SECRET-TEXT"}"#;
    let exact = [
        (reqwest::Method::POST, "/v1/lanes/messages"),
        (reqwest::Method::GET, "/v1/lanes/messages?to=lanes/ws/r"),
        (
            reqwest::Method::POST,
            "/v1/lanes/messages/0123456789abcdef0123456789abcdef/ack",
        ),
        (reqwest::Method::GET, "/v1/lanes/addresses"),
    ];
    let normalized = [
        (reqwest::Method::POST, "/v1/lanes"),
        (reqwest::Method::POST, "/v1/lanes/"),
        (reqwest::Method::POST, "/v1/lanes/messages/"),
        (reqwest::Method::POST, "//v1/lanes/messages"),
        (reqwest::Method::POST, "/V1/Lanes/messages"),
        (reqwest::Method::POST, "/v1/%6Canes/messages"),
        (reqwest::Method::POST, "/v1/v1/lanes/messages"),
    ];
    for combined in [false, true] {
        let app = if combined {
            data_plane::combined_app(&tokens, &format!("http://{upstream}"))
        } else {
            data_plane::data_plane_app(&tokens, &format!("http://{upstream}"))
        };
        let (addr, _stop) = data_plane::serve(app).await;
        let arms: Vec<_> = if combined {
            normalized.iter().collect()
        } else {
            exact.iter().chain(normalized.iter()).collect()
        };
        for (method, path) in arms {
            let url = format!("http://{addr}{path}");
            let response = data_plane::send(
                &client,
                method.clone(),
                &url,
                secret,
                None,
                Some(claude.clone()),
            )
            .await;
            assert_eq!(response.0, 404, "{method} {path} combined={combined}");
            assert_eq!(
                response.1.as_deref(),
                Some("lane_bus_control_only"),
                "{method} {path} combined={combined}"
            );
        }
        // Positive control: an ordinary model turn IS forwarded. It presents
        // the claude pool's managed token, as a managed client does
        // (VIBE-3916: a pool port without a remote key serves only that).
        let marker = format!("POSITIVE-CONTROL-{combined}");
        let _ = client
            .post(format!("http://{addr}/v1/messages"))
            .header("x-api-key", &claude)
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .body(format!(
                r#"{{"model":"claude-fable-5","max_tokens":8,"messages":[{{"role":"user","content":"{marker}"}}]}}"#
            ))
            .send()
            .await
            .unwrap()
            .bytes()
            .await;
        let seen = captured.lock().clone();
        assert!(
            seen.iter()
                .any(|(path, body)| path.starts_with("/v1/messages")
                    && String::from_utf8_lossy(body).contains(&marker)),
            "the mock upstream must observe forwarded traffic (combined={combined}): {:?}",
            seen.iter().map(|(path, _)| path).collect::<Vec<_>>()
        );
    }
    for (path, body) in captured.lock().iter() {
        assert!(
            !path.to_ascii_lowercase().contains("lanes"),
            "forwarded {path}"
        );
        assert!(
            !String::from_utf8_lossy(body).contains("LANE-SECRET-TEXT"),
            "lane message text reached the provider via {path}"
        );
    }
}
