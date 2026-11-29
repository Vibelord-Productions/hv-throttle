//! Pre-dispatch durability qualification, first tier: PROCESS LOSS
//! (BEY-7562, acceptance requirement HV-RB-12; the declared failure model is
//! `docs/architecture/pre-dispatch-durability.md`).
//!
//! Every "kill" here is a real SIGKILL of a separate writer process: the test
//! binary re-executes itself (`current_exe() --exact <test>`) as the child,
//! the child commits through the production store and then parks on its
//! stdin, and the parent kills it (`Child::kill`, SIGKILL on Unix). No
//! destructor, no connection close and no checkpoint runs in the child, so
//! the parent reopens what an abrupt process loss leaves behind (the SQLite
//! WAL included), unlike an in-process drop-and-reopen. The child also exits
//! on its own when its stdin closes, so a dead parent never leaves it behind.
//!
//! This tier does NOT simulate host power loss or storage failure: the page
//! cache survives a process kill, so nothing here says whether an `fsync`
//! happened. Those classes are declared UNQUALIFIED in the document.
//!
//! Routes and what each test observes, independently:
//!
//! * Lane-bus delivery (`lane_bus::inbox::EngineInbox` on a real
//!   `state-engine.sqlite`, the production delivery-evidence types):
//!   1. `lane_bus_custody_commit_survives_sigkill_before_any_delivery`:
//!      commitment before dispatch. The idempotent create commits, the
//!      writer dies before any delivery; the reopened store recovers the
//!      ORIGINAL operation (same message id by custody lookup), keeps it
//!      pending with its text, and an identical retry replays instead of
//!      minting a second message.
//!   2. `lane_bus_acceptance_mark_survives_sigkill_and_withholds_blind_replay`:
//!      external acceptance, then acknowledgment loss. The provider's 2xx was
//!      observed and the durable delivery mark written; the recipient never
//!      acknowledged; the writer dies. After reopen the receipt stays at
//!      `native_acceptance_observed` (never acknowledged, never failed), the
//!      text (the outstanding obligation) is retained, and a fresh process's
//!      evidence ledger withholds the message from every generation. The TTL
//!      then passes: expiry is recorded beside the ladder and never lowers it.
//!   3. `limit_lane_bus_uncertain_attempt_is_process_resident_and_reoffered_after_restart`:
//!      an EXPLICIT LIMIT, pinned. A shaped attempt released with no
//!      definite outcome is uncertain only in process memory; after the kill
//!      the store shows the message as never attempted and a fresh ledger
//!      offers it to any generation. The liability (the queued message and
//!      its text) survives; the uncertainty does not. When durable attempt
//!      evidence lands this test must flip, with the document.
//!   4. `lane_bus_cancellation_expiry_or_a_dropped_request_never_clears_an_uncertain_attempt`:
//!      in process, a timeout, expiry, cancellation or dropped request after
//!      the send leaves the attempt uncertain and pinned to its generation.
//!
//! * Inference upstream send, paid overflow lane (`proxy` serve loop with a
//!   real `StateStore` on `state.sqlite`; the upstream destination runs in
//!   the PARENT so it outlives the proxy process):
//!
//!   5. `inference_paid_hold_is_committed_before_send_and_survives_sigkill_after_acceptance`:
//!      the destination itself reads the durable store at the instant the
//!      request arrives and finds the attempt's hold with its request id;
//!      it accepts (200 and `message_start`) and the proxy process is killed
//!      before any terminal. The reopened store books the orphaned hold at
//!      its full amount (the unknown liability is kept, never released), and
//!      exactly one dispatch reached the destination.
//!   6. `inference_client_cancellation_after_acceptance_books_the_full_hold`:
//!      in process, the client disconnects after the provider accepted: the
//!      hold is booked in full, never released as a failure (a short
//!      stream-idle timeout is the backstop; neither event proves a stop).
//!
//! SABOTAGE TWINS (each runs the SAME checker the qualification uses over a
//! sabotaged arrangement, and asserts the checker refuses it):
//! * `twin_lane_bus_ack_before_commit_is_detected`: the child announces the
//!   operation before committing it and dies; the commitment checker refuses.
//! * `twin_lane_bus_unknown_collapsed_to_failed_is_detected`: a rejection
//!   applied in place of the timeout; the uncertainty checker refuses.
//! * `twin_inference_subscription_send_has_no_pre_dispatch_commitment`: the
//!   OAuth subscription route reaches the destination with no durable hold;
//!   the commitment checker refuses it (also the measured limit of that
//!   route).
//! * `twin_inference_unknown_collapsed_to_failed_is_detected`: a recovery
//!   that releases the orphaned hold; the liability checker refuses.

use std::collections::HashMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use throttle::lane_bus::auth::Principal;
use throttle::lane_bus::delivery::{
    compose_receipt, CarriedCustody, DeliveryEvent, DeliveryReceipt, DeliveryRung,
    DeliveryTerminal, DeliveryWitness, EvidenceLedger, EvidenceRefusal, TargetGeneration,
};
use throttle::lane_bus::inbox::EngineInbox;
use throttle::lane_bus::lookup::{
    OperationId, OperationIdExt, OperationOutcome, OperationRequest, OperationScope, PayloadDigest,
};
use throttle::lane_bus::{
    LaneBusCaller, LaneMessageStore, LaneTrace, MessageId, MessageMeta, MessageState, QueueRequest,
};
use throttle::state_engine::host::EngineHost;
use throttle::state_engine::state_engine_db_path;

// ---------------------------------------------------------------------------
// Process-loss harness: the test binary re-executed as the writer child.
// ---------------------------------------------------------------------------

/// Set in the child: which test body to run as the writer.
const CHILD_MODE_ENV: &str = "PRE_DISPATCH_DURABILITY_CHILD";
/// Set in the child: the state directory the writer commits into.
const CHILD_DIR_ENV: &str = "PRE_DISPATCH_DURABILITY_DIR";
/// Set in the inference child: the destination the proxy dispatches to.
const CHILD_UPSTREAM_ENV: &str = "PRE_DISPATCH_DURABILITY_UPSTREAM";
/// How long the parent waits for a child's marker line.
const MARKER_WAIT: Duration = Duration::from_secs(60);

fn child_mode() -> Option<String> {
    std::env::var(CHILD_MODE_ENV).ok()
}

fn child_dir() -> PathBuf {
    PathBuf::from(std::env::var_os(CHILD_DIR_ENV).expect("child state dir"))
}

/// Print one marker line for the parent and flush it: the parent acts only
/// on what the child confirmed AFTER the production call returned.
fn announce(line: &str) {
    let mut out = std::io::stdout().lock();
    writeln!(out, "{line}").expect("child stdout");
    out.flush().expect("child stdout flush");
}

/// Block until the parent closes this process's stdin (it never does while
/// it lives; it kills the process instead).
fn wait_for_kill() {
    let mut sink = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut sink);
}

/// Park until the parent kills this process. A closed stdin (the parent is
/// gone) ends the child, so it can never outlive its parent.
fn park_until_killed() -> ! {
    wait_for_kill();
    std::process::exit(86);
}

/// The writer child of `test`, running `mode` against `dir`.
struct Writer {
    child: Child,
    // Held open until the kill: closing it would let the child exit cleanly.
    _stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Writer {
    fn spawn(test: &str, mode: &str, dir: &Path, extra: &[(&str, String)]) -> Writer {
        let mut command = Command::new(std::env::current_exe().expect("test binary"));
        command
            .args(["--exact", test, "--nocapture"])
            .env(CHILD_MODE_ENV, mode)
            .env(CHILD_DIR_ENV, dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        for (key, value) in extra {
            command.env(key, value);
        }
        let mut child = command.spawn().expect("spawn the writer child");
        let stdin = child.stdin.take().expect("child stdin");
        let stdout = BufReader::new(child.stdout.take().expect("child stdout"));
        Writer {
            child,
            _stdin: stdin,
            stdout,
        }
    }

    /// The words after the first `prefix` the child printed. The harness
    /// may print `test <name> ... ` on the same line first, so the prefix is
    /// found anywhere in a line; lines without it are skipped.
    fn marker(&mut self, prefix: &str) -> Vec<String> {
        let deadline = std::time::Instant::now() + MARKER_WAIT;
        let mut line = String::new();
        loop {
            assert!(
                std::time::Instant::now() < deadline,
                "no `{prefix}` marker from the writer child"
            );
            line.clear();
            let read = self.stdout.read_line(&mut line).expect("read child stdout");
            assert_ne!(read, 0, "the writer child exited before `{prefix}`");
            if let Some(at) = line.find(prefix) {
                return line[at + prefix.len()..]
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect();
            }
        }
    }

    /// Whether the child already exited on its own (a failed child).
    fn exited(&mut self) -> bool {
        self.child
            .try_wait()
            .expect("poll the writer child")
            .is_some()
    }

    /// SIGKILL the child and reap it. Returns the signal that ended it.
    fn kill(mut self) -> Option<i32> {
        self.child.kill().expect("SIGKILL the writer child");
        let status = self.child.wait().expect("reap the writer child");
        assert!(!status.success(), "the writer was killed, not shut down");
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            status.signal()
        }
        #[cfg(not(unix))]
        {
            None
        }
    }
}

/// SIGKILL on Unix: the process ended without any shutdown path.
const SIGKILL: i32 = 9;

fn assert_killed(signal: Option<i32>) {
    if cfg!(unix) {
        assert_eq!(signal, Some(SIGKILL), "the writer died by SIGKILL");
    }
}

/// A file's length, 0 when it is absent.
fn file_len(path: &Path) -> u64 {
    std::fs::metadata(path).map(|m| m.len()).unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Lane-bus route: the production inbox and delivery-evidence types.
// ---------------------------------------------------------------------------

/// A fixed clock: every lane-bus call is clock-free (the caller passes it).
const NOW: u64 = 1_800_000_000_000;
const AUTHORITY: &str = "local-install:00112233445566778899aabbccddeeff";
const FROM: &str = "lanes/durability/durability--sender";
const TO: &str = "lanes/durability/durability--recipient";
const TEXT: &str = "pre-dispatch durability probe";
const TTL_S: u64 = 3_600;
/// The operation every lane-bus child creates (the parent knows it too).
const OPERATION_ENTROPY: u128 = 0x7562;

fn trace(raw: &str) -> LaneTrace {
    LaneTrace::parse(raw).expect("a lane trace")
}

fn open_host(dir: &Path, incarnation: &str) -> Arc<EngineHost> {
    Arc::new(
        EngineHost::open(
            dir,
            HashMap::new(),
            incarnation.to_owned(),
            "pre-dispatch-durability-test".to_owned(),
            NOW,
            0,
        )
        .expect("engine host opens"),
    )
}

fn open_inbox(dir: &Path, incarnation: &str, now_ms: u64) -> EngineInbox {
    EngineInbox::open(open_host(dir, incarnation), now_ms).expect("inbox opens")
}

fn operation_id() -> OperationId {
    OperationId::compose(NOW, OPERATION_ENTROPY)
}

fn sender_scope() -> OperationScope {
    let caller = LaneBusCaller {
        pool: Some("claude".to_owned()),
        install_authority: AUTHORITY.to_owned(),
        via_remote_key: false,
    };
    let principal = Principal::of(&caller).expect("a principal");
    OperationScope::lane_message_create(&principal, &trace(FROM))
}

/// The idempotent create (`PUT /v1/lanes/message-operations/<id>`'s store
/// call): the message row and its custody record in ONE IMMEDIATE
/// transaction under `synchronous = FULL`.
fn create(inbox: &EngineInbox, now_ms: u64) -> OperationOutcome {
    let (from, to) = (trace(FROM), trace(TO));
    let scope = sender_scope();
    let id = operation_id();
    let digest = PayloadDigest::of_lane_message(&from, &to, TTL_S, TEXT);
    inbox
        .queue_operation(
            QueueRequest {
                from: &from,
                to: &to,
                text: TEXT,
                ttl_s: TTL_S,
                now_ms,
            },
            &OperationRequest {
                scope: &scope,
                id: &id,
                digest: &digest,
                admits_new_work: true,
            },
        )
        .expect("the create is answered")
}

fn committed_message(outcome: OperationOutcome) -> MessageId {
    match outcome {
        OperationOutcome::Committed(record) => record.message_id,
        other => panic!("expected a commit, got {other:?}"),
    }
}

/// The recipient's one message, as the store reports it now.
fn only_message(inbox: &EngineInbox, now_ms: u64) -> MessageMeta {
    let rows = inbox.list(&trace(TO), true, 200, now_ms).expect("list");
    assert_eq!(rows.len(), 1, "exactly one message in custody: {rows:?}");
    rows.into_iter().next().expect("one row")
}

/// The generation a turn presents (client plus native session).
fn generation(session: &str) -> TargetGeneration {
    TargetGeneration {
        client_id: format!("claude@{AUTHORITY}"),
        native_session: Some(session.to_owned()),
    }
}

/// A fresh process's resident evidence ledger: what a restarted daemon has.
fn fresh_ledger() -> EvidenceLedger {
    EvidenceLedger::with_bounds(1_024, 64)
}

/// The pending envelope of `id`, read through the turn-delivery read.
fn pending_envelope(
    inbox: &EngineInbox,
    id: &MessageId,
    now_ms: u64,
) -> Option<throttle::lane_bus::Envelope> {
    inbox
        .pending(&trace(TO), 64, 64 * 4_096, now_ms)
        .expect("pending read")
        .envelopes
        .into_iter()
        .find(|envelope| &envelope.id == id)
}

/// CHECKER (commitment before dispatch): the operation the writer
/// acknowledged is recoverable after the process loss, as the ORIGINAL
/// logical operation, still pending with its text.
fn check_commitment_recovered(
    inbox: &EngineInbox,
    acknowledged: &MessageId,
    now_ms: u64,
) -> Result<(), String> {
    let record = inbox
        .lookup_operation(&sender_scope(), &operation_id())
        .map_err(|error| format!("custody lookup failed: {error:?}"))?
        .ok_or_else(|| {
            "the acknowledged operation has no durable custody record: it was \
             acknowledged before it was committed"
                .to_owned()
        })?;
    if &record.message_id != acknowledged {
        return Err(format!(
            "custody names {:?}, the writer acknowledged {acknowledged:?}",
            record.message_id
        ));
    }
    let rows = inbox
        .list(&trace(TO), true, 200, now_ms)
        .map_err(|error| format!("list failed: {error:?}"))?;
    let row = rows
        .iter()
        .find(|row| &row.id == acknowledged)
        .ok_or_else(|| "the acknowledged message is missing from the inbox".to_owned())?;
    if !matches!(row.state, MessageState::Queued | MessageState::Delivered) {
        return Err(format!("the message is {:?}, not pending", row.state));
    }
    if row.text.as_deref() != Some(TEXT) {
        return Err("the message text (the delivery obligation) was not retained".to_owned());
    }
    Ok(())
}

/// CHECKER (unknown is preserved): an attempt whose outcome no definite
/// witness answered stays uncertain, at `delivery_attempted`, and pinned to
/// the generation it was offered to.
fn check_unknown_preserved(
    receipt: &DeliveryReceipt,
    replacement: &TargetGeneration,
) -> Result<(), String> {
    if !receipt.uncertain() {
        return Err(format!(
            "the attempt is no longer uncertain (open attempts {}, rung {})",
            receipt.open_attempts,
            receipt.rung.as_str()
        ));
    }
    if receipt.rung != DeliveryRung::DeliveryAttempted {
        return Err(format!(
            "the rung moved to {} without a witness",
            receipt.rung.as_str()
        ));
    }
    if receipt.admits(replacement).is_ok() {
        return Err("a replacement generation may be offered the message: blind replay".to_owned());
    }
    Ok(())
}

/// Record a released shaped attempt for `id` to `generation` in `ledger`
/// (the serve path's `record_attempt` before the shaped body leaves).
fn record_attempt(
    ledger: &mut EvidenceLedger,
    id: &MessageId,
    generation: &TargetGeneration,
    now_ms: u64,
) -> DeliveryReceipt {
    let custody = [CarriedCustody {
        id: id.clone(),
        queued_at: NOW,
        expires_at: NOW + TTL_S * 1_000,
    }];
    ledger
        .record_attempt(
            TO,
            &custody,
            generation,
            "req-durability",
            "anthropic",
            now_ms,
        )
        .expect("the attempt is admitted")
        .expect("the ledger has room");
    ledger.get(id).cloned().expect("the resident receipt")
}

#[test]
fn lane_bus_custody_commit_survives_sigkill_before_any_delivery() {
    const TEST: &str = "lane_bus_custody_commit_survives_sigkill_before_any_delivery";
    if child_mode().as_deref() == Some("commit") {
        let inbox = open_inbox(&child_dir(), "durability-commit-child", NOW);
        let message = committed_message(create(&inbox, NOW));
        // The owner commit returned: only now is the create acknowledged.
        announce(&format!("committed {}", message.0));
        park_until_killed();
    }

    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::spawn(TEST, "commit", dir.path(), &[]);
    let acknowledged = MessageId(writer.marker("committed ")[0].clone());
    assert_killed(writer.kill());

    // Process loss, not a clean close: the WAL the writer never checkpointed
    // or closed is still beside the database.
    let wal = PathBuf::from(format!(
        "{}-wal",
        state_engine_db_path(dir.path()).display()
    ));
    assert!(
        file_len(&wal) > 0,
        "an abrupt kill leaves the engine WAL in place for recovery"
    );

    let inbox = open_inbox(dir.path(), "durability-commit-restart", NOW + 10);
    check_commitment_recovered(&inbox, &acknowledged, NOW + 10)
        .expect("the acknowledged create survives the process loss");
    let meta = only_message(&inbox, NOW + 10);
    assert_eq!(meta.state, MessageState::Queued, "recovered as pending");
    assert_eq!(meta.delivered_at, None, "never delivered");
    assert!(inbox.has_pending(&trace(TO)), "the resident index has it");
    let envelope = pending_envelope(&inbox, &acknowledged, NOW + 10)
        .expect("the turn-delivery read offers the pending message");
    assert_eq!(envelope.delivered_at, None);

    // The original logical operation, not a new one: an identical retry
    // replays the committed record and creates nothing.
    match create(&inbox, NOW + 20) {
        OperationOutcome::Replayed(record) => assert_eq!(record.message_id, acknowledged),
        other => panic!("a retry after the process loss must replay, got {other:?}"),
    }
    assert_eq!(only_message(&inbox, NOW + 21).id, acknowledged);

    // Nothing was attempted before the kill, so a fresh process may offer it.
    let receipt = compose_receipt(&meta, None, NOW + 10);
    assert_eq!(receipt.rung, DeliveryRung::AcceptedIntoCustody);
    assert!(!receipt.uncertain());
}

#[test]
fn twin_lane_bus_ack_before_commit_is_detected() {
    const TEST: &str = "twin_lane_bus_ack_before_commit_is_detected";
    if child_mode().as_deref() == Some("ack-first") {
        let _inbox = open_inbox(&child_dir(), "durability-twin-child", NOW);
        // SABOTAGE: the create is acknowledged with a minted id BEFORE the
        // owner commit, and the process dies before committing.
        announce(&format!("committed {}", MessageId::mint().0));
        park_until_killed();
    }

    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::spawn(TEST, "ack-first", dir.path(), &[]);
    let acknowledged = MessageId(writer.marker("committed ")[0].clone());
    assert_killed(writer.kill());

    let inbox = open_inbox(dir.path(), "durability-twin-restart", NOW + 10);
    let verdict = check_commitment_recovered(&inbox, &acknowledged, NOW + 10);
    assert!(
        verdict.is_err(),
        "the commitment checker must refuse an acknowledgement with no prior commit"
    );
    assert!(inbox
        .list(&trace(TO), false, 200, NOW + 10)
        .unwrap()
        .is_empty());
}

#[test]
fn lane_bus_acceptance_mark_survives_sigkill_and_withholds_blind_replay() {
    const TEST: &str = "lane_bus_acceptance_mark_survives_sigkill_and_withholds_blind_replay";
    if child_mode().as_deref() == Some("accepted") {
        let inbox = open_inbox(&child_dir(), "durability-accepted-child", NOW);
        let message = committed_message(create(&inbox, NOW));
        // The serve path: the attempt is recorded before the shaped body
        // leaves, the provider answers 2xx (native acceptance), and the
        // inbox's durable delivery mark is written (`record_delivered` ->
        // `mark_delivered`). The recipient never acknowledges.
        let mut ledger = fresh_ledger();
        let first = generation("session-1");
        record_attempt(&mut ledger, &message, &first, NOW + 1);
        ledger.apply(
            &message,
            DeliveryEvent::Accepted {
                request_id: "req-durability".to_owned(),
                at_ms: NOW + 2,
            },
        );
        let marked = inbox
            .mark_delivered(std::slice::from_ref(&message), NOW + 2)
            .expect("the delivery mark commits");
        assert_eq!(marked, 1);
        let resident = ledger.get(&message).expect("resident receipt");
        assert_eq!(resident.rung, DeliveryRung::NativeAcceptanceObserved);
        announce(&format!("marked {}", message.0));
        park_until_killed();
    }

    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::spawn(TEST, "accepted", dir.path(), &[]);
    let message = MessageId(writer.marker("marked ")[0].clone());
    assert_killed(writer.kill());

    let inbox = open_inbox(dir.path(), "durability-accepted-restart", NOW + 10);
    let meta = only_message(&inbox, NOW + 10);
    assert_eq!(meta.id, message);
    assert_eq!(meta.state, MessageState::Delivered);
    assert_eq!(meta.delivered_at, Some(NOW + 2), "the mark survived");
    assert_eq!(meta.acked_at, None, "the acknowledgment never arrived");
    assert_eq!(
        meta.text.as_deref(),
        Some(TEXT),
        "the outstanding obligation keeps its text until ack or TTL"
    );

    // The restarted daemon composes its receipt from the durable facts
    // alone: acceptance observed, not acknowledged, not failed.
    let receipt = compose_receipt(&meta, None, NOW + 10);
    assert_eq!(receipt.rung, DeliveryRung::NativeAcceptanceObserved);
    assert!(matches!(
        receipt.witness,
        DeliveryWitness::InboxDeliveredMark {
            delivered_at_ms
        } if delivered_at_ms == NOW + 2
    ));
    assert_eq!(receipt.terminal, None);
    assert_eq!(
        receipt.target_generation, None,
        "the generation it went to is not durable; the receipt says so"
    );

    // No blind replay: a fresh process withholds it from EVERY generation,
    // the original session included, because which one accepted it is
    // unrecorded.
    let envelope = pending_envelope(&inbox, &message, NOW + 10).expect("still live");
    assert_eq!(envelope.delivered_at, Some(NOW + 2));
    let mut ledger = fresh_ledger();
    for session in ["session-1", "session-2"] {
        let (verdict, _) = ledger.admit_envelope(&envelope, &generation(session), NOW + 10);
        assert!(
            matches!(
                verdict,
                Err(EvidenceRefusal::RecipientGenerationChanged { bound: None, .. })
            ),
            "{session}: a delivered, unacknowledged message is withheld after restart"
        );
    }

    // The TTL passes. Expiry drops the text and is recorded BESIDE the
    // ladder: it never claims the delivery did not happen.
    let after_ttl = NOW + TTL_S * 1_000 + 1;
    assert_eq!(inbox.expire(after_ttl).expect("expiry page"), 1);
    let expired = only_message(&inbox, after_ttl);
    assert_eq!(expired.state, MessageState::Expired);
    assert_eq!(expired.text, None);
    assert_eq!(expired.delivered_at, Some(NOW + 2));
    let receipt = compose_receipt(&expired, None, after_ttl);
    assert_eq!(
        receipt.rung,
        DeliveryRung::NativeAcceptanceObserved,
        "expiry never lowers the ladder"
    );
    assert!(matches!(
        receipt.terminal,
        Some(DeliveryTerminal::Expired { .. })
    ));
}

#[test]
fn limit_lane_bus_uncertain_attempt_is_process_resident_and_reoffered_after_restart() {
    const TEST: &str =
        "limit_lane_bus_uncertain_attempt_is_process_resident_and_reoffered_after_restart";
    if child_mode().as_deref() == Some("attempted") {
        let inbox = open_inbox(&child_dir(), "durability-attempted-child", NOW);
        let message = committed_message(create(&inbox, NOW));
        // A shaped attempt is released; the provider's answer never comes
        // back (no 2xx, no definite rejection) before the process dies.
        let mut ledger = fresh_ledger();
        let receipt = record_attempt(&mut ledger, &message, &generation("session-1"), NOW + 1);
        check_unknown_preserved(&receipt, &generation("session-2"))
            .expect("in process, the attempt is uncertain and pinned");
        announce(&format!("attempted {} uncertain", message.0));
        park_until_killed();
    }

    let dir = tempfile::tempdir().unwrap();
    let mut writer = Writer::spawn(TEST, "attempted", dir.path(), &[]);
    let marker = writer.marker("attempted ");
    assert_eq!(
        marker[1], "uncertain",
        "the child held an uncertain attempt"
    );
    let message = MessageId(marker[0].clone());
    assert_killed(writer.kill());

    let inbox = open_inbox(dir.path(), "durability-attempted-restart", NOW + 10);
    // The liability survives: the message and its text are in custody.
    check_commitment_recovered(&inbox, &message, NOW + 10)
        .expect("the queued message survives the process loss");
    let meta = only_message(&inbox, NOW + 10);
    assert_eq!(meta.state, MessageState::Queued);
    assert_eq!(meta.delivered_at, None);

    // LIMIT (measured): the uncertainty does not survive. The durable store
    // has no attempt record, so the restarted daemon's receipt reads "never
    // attempted" and a fresh ledger offers the message to a generation the
    // pre-kill attempt never named: a possible second delivery. The
    // provider has no lookup by Throttle's attempt id to reconcile it.
    let receipt = compose_receipt(&meta, None, NOW + 10);
    assert_eq!(receipt.rung, DeliveryRung::AcceptedIntoCustody);
    assert_eq!(receipt.open_attempts, 0);
    assert!(!receipt.uncertain());
    let envelope = pending_envelope(&inbox, &message, NOW + 10).expect("still pending");
    let (verdict, _) = fresh_ledger().admit_envelope(&envelope, &generation("session-2"), NOW + 10);
    assert_eq!(
        verdict,
        Ok(()),
        "LIMIT: after process loss the message is offered again (see the document)"
    );
}

#[test]
fn lane_bus_cancellation_expiry_or_a_dropped_request_never_clears_an_uncertain_attempt() {
    let message = MessageId::mint();
    let first = generation("session-1");
    let replacement = generation("session-2");
    let mut ledger = fresh_ledger();
    let attempted = record_attempt(&mut ledger, &message, &first, NOW + 1);
    check_unknown_preserved(&attempted, &replacement).expect("uncertain after the send");

    // A dropped request or a client timeout produces no event at all.
    let dropped = ledger.get(&message).cloned().expect("resident receipt");
    check_unknown_preserved(&dropped, &replacement).expect("a dropped request is no witness");

    // The TTL passing and a cancellation are terminal facts beside the
    // ladder: they do not establish that the effect stopped.
    for terminal in [
        DeliveryTerminal::Expired {
            at_ms: NOW + TTL_S * 1_000,
        },
        DeliveryTerminal::Cancelled { at_ms: NOW + 5 },
    ] {
        let mut receipt = dropped.clone();
        let rose = receipt
            .apply(DeliveryEvent::Terminated(terminal))
            .expect("a terminal fact applies");
        assert!(!rose);
        assert_eq!(receipt.terminal, Some(terminal));
        check_unknown_preserved(&receipt, &replacement)
            .expect("a terminal fact never clears the uncertainty");
        assert_eq!(
            receipt.admits(&first),
            Err(EvidenceRefusal::Terminal),
            "and the terminal message is offered to no one"
        );
    }

    // The original generation may still be offered it (a turn of the same
    // session repeats the block), so the pin is to the generation, not a
    // refusal of all delivery.
    assert_eq!(dropped.admits(&first), Ok(()));
}

#[test]
fn twin_lane_bus_unknown_collapsed_to_failed_is_detected() {
    let message = MessageId::mint();
    let replacement = generation("session-2");
    let mut ledger = fresh_ledger();
    let attempted = record_attempt(&mut ledger, &message, &generation("session-1"), NOW + 1);
    // SABOTAGE: the timeout is recorded as a definite rejection, i.e. the
    // unknown outcome is collapsed to "failed, never delivered".
    let mut collapsed = attempted;
    collapsed
        .apply(DeliveryEvent::Rejected { at_ms: NOW + 2 })
        .expect("a rejection applies");
    assert!(
        check_unknown_preserved(&collapsed, &replacement).is_err(),
        "the uncertainty checker must refuse an unknown collapsed to failed"
    );
}

// ---------------------------------------------------------------------------
// Inference route: the real serve loop, the paid overflow lane, a durable
// `StateStore` and a destination that outlives the proxy process.
// ---------------------------------------------------------------------------

#[path = "support/isolated_install_identity.rs"]
mod isolated_install_identity;

mod inference {
    use super::*;

    use axum::body::Body;
    use axum::extract::Request;
    use axum::response::Response;
    use axum::routing::post;
    use axum::Router;
    use bytes::Bytes;
    use serde_json::{json, Value};
    use tokio::net::TcpListener;

    use super::isolated_install_identity::create_app_with_state;
    use throttle::config::{
        AccountConfig, ApiOverflowConfig, Config, PoolsConfig, RoutingStrategy, ServerConfig,
    };
    use throttle::credential::Credential;
    use throttle::oauth::OAuthCredential;
    use throttle::provider::Provider;
    use throttle::state::StateStore;

    const MODEL: &str = "claude-sonnet-4-6";
    const PAID_ACCOUNT: &str = "api-overflow";
    const OAUTH_TOKEN: &str = "durability-oauth-token";

    /// What a stream carries before any content: the provider accepted the
    /// request (200, `message_start`), and nothing has executed visibly yet.
    const ACCEPTED_PREFIX: &str = "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_durability\",\"type\":\"message\",\"role\":\"assistant\",\"model\":\"claude-sonnet-4-6\",\"content\":[],\"usage\":{\"input_tokens\":3,\"output_tokens\":1}}}\n\n\
event: ping\ndata: {\"type\": \"ping\"}\n\n";

    struct TestServer {
        addr: std::net::SocketAddr,
        _shutdown: tokio::sync::oneshot::Sender<()>,
    }

    impl TestServer {
        async fn start(app: Router) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let (shutdown, stopped) = tokio::sync::oneshot::channel::<()>();
            tokio::spawn(async move {
                axum::serve(listener, app)
                    .with_graceful_shutdown(async move {
                        stopped.await.ok();
                    })
                    .await
                    .ok();
            });
            Self {
                addr,
                _shutdown: shutdown,
            }
        }

        fn url(&self) -> String {
            format!("http://{}", self.addr)
        }
    }

    /// One paid hold as the DURABLE store holds it (`state.sqlite`, kv key
    /// `budget_reservations`), read by a separate connection.
    #[derive(Clone, Debug, PartialEq)]
    struct DurableHold {
        id: String,
        account: String,
        usd: f64,
        request_id: Option<String>,
        attempt: Option<u64>,
    }

    /// The durable holds under `state_dir` now. A store that does not exist
    /// yet holds none.
    fn durable_holds(state_dir: &Path) -> Vec<DurableHold> {
        let path = state_dir.join("state.sqlite");
        let Ok(conn) = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) else {
            return Vec::new();
        };
        let _ = conn.busy_timeout(Duration::from_secs(5));
        let raw: Option<Vec<u8>> = conn
            .query_row(
                "SELECT value FROM kv WHERE key = 'budget_reservations'",
                [],
                |row| row.get(0),
            )
            .ok();
        let Some(raw) = raw else {
            return Vec::new();
        };
        let map: serde_json::Map<String, Value> =
            serde_json::from_slice(&raw).expect("budget_reservations decodes");
        let mut holds: Vec<DurableHold> = map
            .into_iter()
            .map(|(id, hold)| DurableHold {
                id,
                account: hold["account"].as_str().unwrap_or_default().to_owned(),
                usd: hold["usd"].as_f64().unwrap_or(0.0),
                request_id: hold["attempt"]["request_id"].as_str().map(str::to_owned),
                attempt: hold["attempt"]["attempt"].as_u64(),
            })
            .collect();
        holds.sort_by(|a, b| a.id.cmp(&b.id));
        holds
    }

    /// What the destination itself observed when a request arrived: the
    /// durable holds at that instant, and every header and byte it received.
    #[derive(Clone, Debug)]
    struct Arrival {
        holds: Vec<DurableHold>,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    }

    /// CHECKER (commitment before dispatch): when the request reached the
    /// destination, the durable store already held exactly one paid hold
    /// for it, carrying its attempt identity.
    fn check_dispatch_committed(arrival: &Arrival) -> Result<DurableHold, String> {
        let paid: Vec<&DurableHold> = arrival
            .holds
            .iter()
            .filter(|hold| hold.account == PAID_ACCOUNT)
            .collect();
        let [hold] = paid.as_slice() else {
            return Err(format!(
                "the request reached the destination with {} durable paid holds, not one: \
                 no pre-dispatch commitment",
                paid.len()
            ));
        };
        if hold.usd <= 0.0 {
            return Err("the durable hold is not positive".to_owned());
        }
        if hold.request_id.as_deref().unwrap_or_default().is_empty() || hold.attempt.is_none() {
            return Err("the durable hold does not name its attempt".to_owned());
        }
        Ok((*hold).clone())
    }

    /// CHECKER (unknown liability preserved): after recovery the hold is
    /// booked as spend at its FULL amount and nothing is left open or
    /// released.
    fn check_liability_preserved(
        hold_usd: f64,
        spend_after: f64,
        reserved_after: f64,
    ) -> Result<(), String> {
        if reserved_after != 0.0 {
            return Err(format!("{reserved_after} is still reserved after recovery"));
        }
        if (spend_after - hold_usd).abs() >= 1e-9 {
            return Err(format!(
                "the unknown liability was not kept at its full hold {hold_usd}: spend {spend_after}"
            ));
        }
        Ok(())
    }

    /// The destination: records each arrival (reading the durable store at
    /// that instant), signals it, and answers 200 with the accepted prefix
    /// and then nothing more, ever (`complete`: a full JSON reply instead).
    fn destination(
        state_dir: PathBuf,
        arrivals: Arc<std::sync::Mutex<Vec<Arrival>>>,
        signal: tokio::sync::mpsc::UnboundedSender<()>,
        complete: bool,
    ) -> Router {
        Router::new().route(
            "/v1/messages",
            post(move |req: Request| {
                let state_dir = state_dir.clone();
                let arrivals = arrivals.clone();
                let signal = signal.clone();
                async move {
                    let (parts, body) = req.into_parts();
                    let holds = durable_holds(&state_dir);
                    let headers = parts
                        .headers
                        .iter()
                        .map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned()))
                        .collect();
                    let body = axum::body::to_bytes(body, usize::MAX).await.unwrap();
                    arrivals.lock().unwrap().push(Arrival {
                        holds,
                        headers,
                        body: body.to_vec(),
                    });
                    let _ = signal.send(());
                    if complete {
                        return Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .body(Body::from(
                                json!({
                                    "id": "msg_durability",
                                    "type": "message",
                                    "role": "assistant",
                                    "model": MODEL,
                                    "content": [{"type": "text", "text": "ok"}],
                                    "stop_reason": "end_turn",
                                    "usage": {"input_tokens": 3, "output_tokens": 1}
                                })
                                .to_string(),
                            ))
                            .unwrap();
                    }
                    Response::builder()
                        .status(200)
                        .header("content-type", "text/event-stream")
                        .header("request-id", "req_destination_accepted")
                        .body(Body::from_stream(async_stream::stream! {
                            yield Ok::<_, std::io::Error>(Bytes::from_static(ACCEPTED_PREFIX.as_bytes()));
                            // Accepted, and no terminal ever follows.
                            std::future::pending::<()>().await;
                        }))
                        .unwrap()
                }
            }),
        )
    }

    fn oauth_account(name: &str, token: &str) -> AccountConfig {
        AccountConfig {
            fable_subscription_share: throttle::config::DEFAULT_FABLE_SUBSCRIPTION_SHARE,
            billing_target: Default::default(),
            fable_credit_budget_usd: None,
            on_credit_cap: Default::default(),
            team_id: None,
            name: name.into(),
            plan_type: "max".into(),
            provider: Provider::Anthropic,
            credential: Some(Credential::Oauth(OAuthCredential {
                email: None,
                access_token: token.into(),
                refresh_token: "durability-refresh".into(),
                expires_at: u64::MAX / 2,
                id_token: None,
                chatgpt_account_id: None,
                chatgpt_account_is_fedramp: false,
                kimi_device_id: None,
            })),
            broker_lease: None,
            upstream_url: None,
            model: None,
        }
    }

    fn paid_account(upstream_url: String) -> AccountConfig {
        AccountConfig {
            provider: Provider::AnthropicApi,
            plan_type: "api-overflow".into(),
            credential: Some(Credential::Apikey {
                key: "sk-durability-overflow".into(),
            }),
            upstream_url: Some(upstream_url),
            ..oauth_account(PAID_ACCOUNT, "sk-durability-overflow")
        }
    }

    fn config(upstream_url: String, accounts: Vec<AccountConfig>, paid: bool) -> Config {
        let mut pools = PoolsConfig::default();
        pools.claude.traffic_control.queue_wait_ms = 3_000;
        Config {
            server: ServerConfig {
                upstream_url,
                host: "127.0.0.1".into(),
                port: 0,
                log_level: "error".into(),
                routing_strategy: RoutingStrategy::Carousel,
                max_startup_wait_ms: 0,
                ..ServerConfig::default()
            },
            accounts,
            config_file: "/dev/null".into(),
            model_mapping: Default::default(),
            api_overflow: if paid {
                ApiOverflowConfig {
                    enabled: true,
                    account: Some(PAID_ACCOUNT.into()),
                    daily_budget_usd: 100.0,
                    warmup_requests: 0,
                    warmup_ms: 0,
                    ..ApiOverflowConfig::default()
                }
            } else {
                Default::default()
            },
            schema_version: 1,
            pools,
            secrets: Default::default(),
            classifier: Default::default(),
            bridge: Default::default(),
            capacity: Default::default(),
            budgets: Default::default(),
            context: Default::default(),
            tier_targets: Default::default(),
        }
    }

    /// The paid overflow lane alone: every request is a paid dispatch.
    fn paid_config(destination: &str) -> Config {
        config(
            destination.to_owned(),
            vec![paid_account(destination.to_owned())],
            true,
        )
    }

    async fn start_proxy(cfg: Config, state: StateStore) -> TestServer {
        let (app, _, _) = create_app_with_state(cfg, state, None).unwrap();
        TestServer::start(app).await
    }

    fn stream_request() -> Value {
        json!({
            "model": MODEL,
            "max_tokens": 64,
            "stream": true,
            "messages": [{"role": "user", "content": "pre-dispatch durability"}]
        })
    }

    /// Send one streamed request through the proxy and read whatever comes.
    async fn send_and_read(proxy_url: String, body: Value) {
        let Ok(mut response) = super::isolated_install_identity::managed_client()
            .post(format!("{proxy_url}/v1/messages"))
            .header("content-type", "application/json")
            .header("anthropic-version", "2023-06-01")
            .json(&body)
            .send()
            .await
        else {
            return;
        };
        while let Ok(Some(_)) = response.chunk().await {}
    }

    /// Wait for the destination's next arrival.
    async fn next_arrival(signal: &mut tokio::sync::mpsc::UnboundedReceiver<()>) {
        tokio::time::timeout(MARKER_WAIT, signal.recv())
            .await
            .expect("the request reached the destination")
            .expect("the destination is alive");
    }

    fn arrivals_of(arrivals: &Arc<std::sync::Mutex<Vec<Arrival>>>) -> Vec<Arrival> {
        arrivals.lock().unwrap().clone()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inference_paid_hold_is_committed_before_send_and_survives_sigkill_after_acceptance() {
        const TEST: &str = "inference::inference_paid_hold_is_committed_before_send_and_survives_sigkill_after_acceptance";
        if child_mode().as_deref() == Some("paid-dispatch") {
            // The proxy process: a durable StateStore, the real serve loop,
            // one streamed request to the paid lane, then parked.
            let destination = std::env::var(CHILD_UPSTREAM_ENV).expect("destination url");
            let state = StateStore::load(&child_dir().join("state.json"));
            let proxy = start_proxy(paid_config(&destination), state).await;
            tokio::spawn(send_and_read(proxy.url(), stream_request()));
            let _ = tokio::task::spawn_blocking(wait_for_kill).await;
            std::process::exit(86);
        }

        let dir = tempfile::tempdir().unwrap();
        let arrivals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (signal, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        let server = TestServer::start(destination(
            dir.path().to_owned(),
            arrivals.clone(),
            signal,
            false,
        ))
        .await;
        let mut writer = Writer::spawn(
            TEST,
            "paid-dispatch",
            dir.path(),
            &[(CHILD_UPSTREAM_ENV, server.url())],
        );
        let deadline = tokio::time::Instant::now() + MARKER_WAIT;
        loop {
            if accepted.try_recv().is_ok() {
                break;
            }
            assert!(!writer.exited(), "the proxy child exited before dispatch");
            assert!(
                tokio::time::Instant::now() < deadline,
                "the paid request never reached the destination"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        // External acceptance happened (200 and `message_start` are on the
        // wire); the proxy process now dies before any terminal.
        assert_killed(writer.kill());

        // 1. Independent witness: the destination read the durable store at
        //    the instant the request arrived, and the hold was already there.
        let seen = arrivals_of(&arrivals);
        assert_eq!(
            seen.len(),
            1,
            "exactly one dispatch reached the destination"
        );
        let hold = check_dispatch_committed(&seen[0])
            .expect("the paid hold was durable before the request was sent");
        assert_eq!(hold.attempt, Some(0));
        let request_id = hold.request_id.clone().expect("attempt identity");

        // LIMIT (measured): the destination received no Throttle operation
        // identity it could be asked about later, so nothing can look the
        // dispatch up there by Throttle's request id.
        assert!(
            seen[0]
                .headers
                .iter()
                .all(|(_, value)| !value.contains(&request_id)),
            "no forwarded header carries the request id"
        );
        assert!(
            !String::from_utf8_lossy(&seen[0].body).contains(&request_id),
            "the forwarded body does not carry the request id"
        );

        // 2. After the process loss and before any recovery, the durable
        //    store still holds the same hold with its original attempt
        //    identity: the unknown liability and its logical operation.
        assert!(
            file_len(&dir.path().join("state.sqlite-wal")) > 0,
            "an abrupt kill leaves the state WAL in place for recovery"
        );
        assert_eq!(durable_holds(dir.path()), vec![hold.clone()]);

        // 3. Recovery (`StateStore::load`) books the orphan at its full hold:
        //    unknown is kept as a liability, never released as a failure.
        let restarted = StateStore::load(&dir.path().join("state.json"));
        check_liability_preserved(
            hold.usd,
            restarted.account_spend_today_usd(PAID_ACCOUNT),
            restarted.reserved_today_usd(PAID_ACCOUNT),
        )
        .expect("the unknown liability survives the process loss at its full hold");
        drop(restarted);

        // 4. A second restart books nothing twice, and recovery dispatched
        //    nothing: the destination still saw exactly one request.
        let again = StateStore::load(&dir.path().join("state.json"));
        check_liability_preserved(
            hold.usd,
            again.account_spend_today_usd(PAID_ACCOUNT),
            again.reserved_today_usd(PAID_ACCOUNT),
        )
        .expect("recovery is idempotent");
        assert!(durable_holds(dir.path()).is_empty(), "no hold left open");
        assert_eq!(
            arrivals_of(&arrivals).len(),
            1,
            "recovery never re-dispatches"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn inference_client_cancellation_after_acceptance_books_the_full_hold() {
        let dir = tempfile::tempdir().unwrap();
        let arrivals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (signal, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        let server = TestServer::start(destination(
            dir.path().to_owned(),
            arrivals.clone(),
            signal,
            false,
        ))
        .await;
        let state = StateStore::load(&dir.path().join("state.json"));
        // The stream-idle timeout is a backstop only: whichever of the
        // client's cancellation or the timeout ends the attempt, neither is
        // evidence that the provider stopped, and the assertion is the same.
        let mut cfg = paid_config(&server.url());
        cfg.server.stream_idle_timeout_secs = Some(5);
        let proxy = start_proxy(cfg, state.clone()).await;
        let client = tokio::spawn(send_and_read(proxy.url(), stream_request()));
        next_arrival(&mut accepted).await;
        let hold = state.reserved_today_usd(PAID_ACCOUNT);
        assert!(hold > 0.0, "the accepted attempt is held");
        check_dispatch_committed(&arrivals_of(&arrivals)[0]).expect("committed before the send");

        // The client cancels after the provider accepted. Cancellation is a
        // request, not evidence that the effect stopped: the hold is booked
        // in full, never released.
        client.abort();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while state.reserved_today_usd(PAID_ACCOUNT) > 0.0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the cancelled attempt's hold was never settled"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        check_liability_preserved(
            hold,
            state.account_spend_today_usd(PAID_ACCOUNT),
            state.reserved_today_usd(PAID_ACCOUNT),
        )
        .expect("a cancelled attempt keeps its full liability");
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            arrivals_of(&arrivals).len(),
            1,
            "no re-dispatch after cancel"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn twin_inference_subscription_send_has_no_pre_dispatch_commitment() {
        let dir = tempfile::tempdir().unwrap();
        let arrivals = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (signal, mut accepted) = tokio::sync::mpsc::unbounded_channel();
        let server = TestServer::start(destination(
            dir.path().to_owned(),
            arrivals.clone(),
            signal,
            true,
        ))
        .await;
        // The OAuth subscription route, with the SAME durable StateStore.
        let cfg = config(
            server.url(),
            vec![oauth_account("durability-sub", OAUTH_TOKEN)],
            false,
        );
        let state = StateStore::load(&dir.path().join("state.json"));
        let proxy = start_proxy(cfg, state).await;
        let mut plain = stream_request();
        plain["stream"] = json!(false);
        let client = tokio::spawn(send_and_read(proxy.url(), plain));
        next_arrival(&mut accepted).await;
        let _ = client.await;
        let seen = arrivals_of(&arrivals);
        assert_eq!(seen.len(), 1);
        // The commitment checker refuses this dispatch: the route sends with
        // no durable pre-dispatch record at all (the measured limit of the
        // subscription route, and the twin proving the checker binds).
        assert!(
            check_dispatch_committed(&seen[0]).is_err(),
            "the commitment checker must refuse a dispatch with no durable hold"
        );
    }

    #[test]
    fn twin_inference_unknown_collapsed_to_failed_is_detected() {
        // SABOTAGE: a recovery that treats the orphaned hold of an accepted
        // attempt as a definite failure and releases it.
        let hold = 0.25;
        assert!(
            check_liability_preserved(hold, 0.0, 0.0).is_err(),
            "the liability checker must refuse a released unknown"
        );
        // And one that leaves it open forever is not recovery either.
        assert!(check_liability_preserved(hold, 0.0, hold).is_err());
        // The production outcome passes.
        assert!(check_liability_preserved(hold, hold, 0.0).is_ok());
    }
}
