//! Spawned-daemon acceptance for the independent local reserved-capacity v1
//! authority.
//!
//! This suite starts real reserved-only daemons from schema-v5 configs. It
//! drives the authenticated control and provider sockets, kills the process
//! at both durable dispatch prefixes, and reopens the same database.
//! The shared harness supplies scratch HOME/XDG roots, forbidden-port checks,
//! fixture credentials, and a child-observed loopback-egress verdict.

#![cfg(target_os = "linux")]

mod support;

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use bytes::Bytes;
use reqwest::{Client, Response, StatusCode};
use rusqlite::{Connection, OpenFlags, OptionalExtension};
use serde_json::{json, Value};
use throttle::reserved_capacity::{
    unix_ms_to_rfc3339, BookingResource, BookingState, CreateBookingRequest, DispatchResource,
    DispatchState, RequestDigest, ReservedProvider, BOOKING_SCHEMA_V1,
};

const RESERVED_KEY_FIXTURE: &str = "reserved-daemon-anthropic-fixture-key";
const ACQUIRED_PAUSE_ENV: &str = "THROTTLE_HEAVY_TEST_RESERVED_ACQUIRED_PAUSE_MS";
const DEFAULT_BOOKING_EPOCH_SECS: u64 = 86_400;
const EXPIRY_BOOKING_EPOCH_SECS: u64 = 8;
const BOOKING_HOLD_MICROS: i64 = 10_000_000;
const POOL_AUTHORIZED_MICROS: i64 = 25_000_000;

#[derive(Clone)]
struct BlockingUpstreamState {
    attempts: Arc<AtomicUsize>,
    release: Arc<tokio::sync::Semaphore>,
}

struct BlockingUpstream {
    url: String,
    state: BlockingUpstreamState,
    task: tokio::task::JoinHandle<()>,
}

impl BlockingUpstream {
    async fn start() -> Self {
        async fn messages(State(state): State<BlockingUpstreamState>, body: Bytes) -> Json<Value> {
            assert!(!body.is_empty(), "provider attempt carried no request body");
            state.attempts.fetch_add(1, Ordering::SeqCst);
            let permit = state
                .release
                .acquire()
                .await
                .expect("blocking upstream release gate closed");
            permit.forget();
            Json(json!({
                "type": "message",
                "usage": {"input_tokens": 1, "output_tokens": 1}
            }))
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind reserved daemon loopback upstream");
        let address = listener.local_addr().expect("read upstream address");
        let state = BlockingUpstreamState {
            attempts: Arc::new(AtomicUsize::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        let app = Router::new()
            .route("/v1/messages", post(messages))
            .with_state(state.clone());
        let task = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        Self {
            url: format!("http://{address}"),
            state,
            task,
        }
    }

    fn attempts(&self) -> usize {
        self.state.attempts.load(Ordering::SeqCst)
    }

    fn release_one(&self) {
        self.state.release.add_permits(1);
    }

    async fn stop(self) {
        self.state.release.add_permits(8);
        self.task.abort();
        let _ = self.task.await;
    }
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time precedes Unix epoch")
        .as_millis() as u64
}

fn current_epoch_start(epoch_secs: u64) -> String {
    let epoch_ms = epoch_secs * 1_000;
    unix_ms_to_rfc3339(now_ms() / epoch_ms * epoch_ms)
}

fn digest(body: &[u8]) -> String {
    RequestDigest::from_exact_body(body).canonical_header()
}

fn booking_body(epoch_secs: u64) -> Vec<u8> {
    serde_json::to_vec(&CreateBookingRequest {
        schema: BOOKING_SCHEMA_V1.to_owned(),
        provider: ReservedProvider::Anthropic,
        model: "claude-sonnet-5".to_owned(),
        epoch_start: current_epoch_start(epoch_secs),
        hold_micros: BOOKING_HOLD_MICROS as u64,
        concurrency_slots: 1,
        starts: 1,
    })
    .expect("serialize daemon booking")
}

fn dispatch_body() -> Vec<u8> {
    serde_json::to_vec(&json!({
        "model": "claude-sonnet-5",
        "max_tokens": 8,
        "messages": [{"role": "user", "content": "reserved daemon boundary"}]
    }))
    .expect("serialize daemon dispatch")
}

async fn booking_request(
    client: Client,
    control_url: String,
    control_token: String,
    idempotency_key: String,
    body: Vec<u8>,
) -> Result<Response, reqwest::Error> {
    client
        .post(format!("{control_url}/v1/capacity-bookings"))
        .header("x-api-key", control_token)
        .header("idempotency-key", idempotency_key)
        .header("content-digest", digest(&body))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
}

async fn create_booking(
    client: &Client,
    daemon: &support::SpawnedDaemon,
    idempotency_key: &str,
    body: &[u8],
) -> BookingResource {
    let response = booking_request(
        client.clone(),
        daemon.control_url(),
        daemon.control_token(),
        idempotency_key.to_owned(),
        body.to_vec(),
    )
    .await
    .expect("create daemon capacity booking");
    let status = response.status();
    let bytes = response.bytes().await.expect("read booking response");
    assert_eq!(
        status,
        StatusCode::CREATED,
        "booking creation failed: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).expect("decode daemon booking")
}

async fn release_booking(
    client: &Client,
    daemon: &support::SpawnedDaemon,
    booking_id: &str,
    idempotency_key: &str,
    body: &[u8],
) -> BookingResource {
    let response = client
        .post(format!(
            "{}/v1/capacity-bookings/{booking_id}:release",
            daemon.control_url()
        ))
        .header("x-api-key", daemon.control_token())
        .header("idempotency-key", idempotency_key)
        .header("content-digest", digest(body))
        .header("content-type", "application/json")
        .body(body.to_vec())
        .send()
        .await
        .expect("release daemon capacity booking");
    let status = response.status();
    let bytes = response.bytes().await.expect("read release response");
    assert_eq!(
        status,
        StatusCode::OK,
        "booking release failed: {}",
        String::from_utf8_lossy(&bytes)
    );
    serde_json::from_slice(&bytes).expect("decode released daemon booking")
}

async fn dispatch(
    client: Client,
    daemon_url: String,
    control_token: String,
    booking_id: String,
    idempotency_key: String,
    body: Vec<u8>,
) -> Result<Response, reqwest::Error> {
    client
        .post(format!("{daemon_url}/v1/messages"))
        .header("x-api-key", control_token)
        .header("authorization", "Bearer caller-fixture-must-be-replaced")
        .header("x-throttle-capacity-booking", booking_id)
        .header("idempotency-key", idempotency_key)
        .header("content-digest", digest(&body))
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct BookingFacts {
    state: String,
    original_hold_micros: i64,
    remaining_micros: i64,
    active_dispatch_holds_micros: i64,
    committed_final_micros: i64,
    provisional_consumed_micros: i64,
    released_micros: i64,
    concurrency_slots: i64,
    starts_reserved: i64,
    starts_held: i64,
    starts_consumed: i64,
    active_dispatches: i64,
    epoch_closed: bool,
    terminal: bool,
    authorized_micros: i64,
    unbooked_available_micros: i64,
    pool_committed_final_micros: i64,
    pool_provisional_consumed_micros: i64,
    slot_ceiling: i64,
    booked_slots: i64,
    start_ceiling: i64,
    booked_starts: i64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct DispatchFacts {
    dispatch_id: String,
    booking_id: String,
    state: String,
    held_micros: i64,
    final_micros: i64,
    provisional_micros: i64,
    start_held: bool,
    start_consumed: bool,
    transport_handoff: bool,
    terminal: bool,
    terminal_kind: Option<String>,
    usage_completeness: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct UsageFacts {
    kind: String,
    held_micros: i64,
    final_micros: i64,
    provisional_micros: i64,
    released_micros: i64,
}

fn open_read_only(database: &Path) -> Connection {
    let connection = Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY)
        .expect("open reserved authority read-only");
    connection
        .execute_batch("PRAGMA query_only=ON;")
        .expect("make reserved authority reader query-only");
    connection
}

fn read_booking_facts(database: &Path, booking_id: &str) -> Option<BookingFacts> {
    let connection = open_read_only(database);
    connection
        .query_row(
            "SELECT b.state,b.original_hold_micros,b.remaining_micros,
                    b.active_dispatch_holds_micros,b.committed_final_micros,
                    b.provisional_consumed_micros,b.released_micros,
                    b.concurrency_slots,b.starts_reserved,b.starts_held,
                    b.starts_consumed,b.active_dispatches,b.epoch_closed,
                    b.terminal_ms IS NOT NULL,
                    d.authorized_micros,d.unbooked_available_micros,
                    d.committed_final_micros,d.provisional_consumed_micros,
                    e.slot_ceiling,e.booked_slots,e.start_ceiling,e.booked_starts
             FROM capacity_bookings b
             JOIN reserved_pool_days d
               ON d.pool_id=b.pool_id AND d.day_key=b.day_key
             JOIN reserved_pool_epochs e
               ON e.pool_id=b.pool_id AND e.epoch_start_ms=b.epoch_start_ms
             WHERE b.booking_id=?1",
            [booking_id],
            |row| {
                Ok(BookingFacts {
                    state: row.get(0)?,
                    original_hold_micros: row.get(1)?,
                    remaining_micros: row.get(2)?,
                    active_dispatch_holds_micros: row.get(3)?,
                    committed_final_micros: row.get(4)?,
                    provisional_consumed_micros: row.get(5)?,
                    released_micros: row.get(6)?,
                    concurrency_slots: row.get(7)?,
                    starts_reserved: row.get(8)?,
                    starts_held: row.get(9)?,
                    starts_consumed: row.get(10)?,
                    active_dispatches: row.get(11)?,
                    epoch_closed: row.get::<_, i64>(12)? != 0,
                    terminal: row.get::<_, i64>(13)? != 0,
                    authorized_micros: row.get(14)?,
                    unbooked_available_micros: row.get(15)?,
                    pool_committed_final_micros: row.get(16)?,
                    pool_provisional_consumed_micros: row.get(17)?,
                    slot_ceiling: row.get(18)?,
                    booked_slots: row.get(19)?,
                    start_ceiling: row.get(20)?,
                    booked_starts: row.get(21)?,
                })
            },
        )
        .optional()
        .expect("read booking facts")
}

fn read_dispatch_facts(database: &Path, idempotency_key: &str) -> Option<DispatchFacts> {
    let connection = open_read_only(database);
    connection
        .query_row(
            "SELECT dispatch_id,booking_id,state,held_micros,final_micros,
                    provisional_micros,start_held,start_consumed,
                    transport_handoff_ms IS NOT NULL,terminal_ms IS NOT NULL,
                    terminal_kind,usage_completeness
             FROM capacity_dispatches WHERE idempotency_key=?1",
            [idempotency_key],
            |row| {
                Ok(DispatchFacts {
                    dispatch_id: row.get(0)?,
                    booking_id: row.get(1)?,
                    state: row.get(2)?,
                    held_micros: row.get(3)?,
                    final_micros: row.get(4)?,
                    provisional_micros: row.get(5)?,
                    start_held: row.get::<_, i64>(6)? != 0,
                    start_consumed: row.get::<_, i64>(7)? != 0,
                    transport_handoff: row.get::<_, i64>(8)? != 0,
                    terminal: row.get::<_, i64>(9)? != 0,
                    terminal_kind: row.get(10)?,
                    usage_completeness: row.get(11)?,
                })
            },
        )
        .optional()
        .expect("read dispatch facts")
}

fn read_usage_facts(database: &Path, dispatch_id: &str) -> UsageFacts {
    let connection = open_read_only(database);
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM capacity_usage_entries WHERE dispatch_id=?1",
            [dispatch_id],
            |row| row.get(0),
        )
        .expect("count dispatch usage entries");
    assert_eq!(
        count, 1,
        "dispatch must have exactly one terminal usage row"
    );
    connection
        .query_row(
            "SELECT kind,held_micros,final_micros,provisional_micros,released_micros
             FROM capacity_usage_entries WHERE dispatch_id=?1",
            [dispatch_id],
            |row| {
                Ok(UsageFacts {
                    kind: row.get(0)?,
                    held_micros: row.get(1)?,
                    final_micros: row.get(2)?,
                    provisional_micros: row.get(3)?,
                    released_micros: row.get(4)?,
                })
            },
        )
        .expect("read dispatch usage entry")
}

fn count_rows(database: &Path, sql: &str, parameter: &str) -> i64 {
    open_read_only(database)
        .query_row(sql, [parameter], |row| row.get(0))
        .expect("count reserved authority rows")
}

fn count_all(database: &Path, table: &str) -> i64 {
    let sql = format!("SELECT COUNT(*) FROM {table}");
    open_read_only(database)
        .query_row(&sql, [], |row| row.get(0))
        .expect("count all reserved authority rows")
}

/// Independent direct-SQL conservation oracle. It does not call the service's
/// audit or read its trigger-maintained `capacity_booking_day_totals` table.
fn assert_sql_conservation(database: &Path) {
    let connection = open_read_only(database);
    let integrity: String = connection
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .expect("run SQLite integrity check");
    assert_eq!(integrity, "ok", "SQLite integrity check failed");

    let booking_violations: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM capacity_bookings
             WHERE original_hold_micros != remaining_micros
                   + active_dispatch_holds_micros + committed_final_micros
                   + provisional_consumed_micros + released_micros
                OR active_dispatches > concurrency_slots
                OR starts_held + starts_consumed > starts_reserved",
            [],
            |row| row.get(0),
        )
        .expect("audit booking equations");
    assert_eq!(booking_violations, 0, "booking conservation drifted");

    let day_violations: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM reserved_pool_days d
             WHERE d.authorized_micros != d.unbooked_available_micros
                    + COALESCE((
                        SELECT SUM(b.remaining_micros
                                   + b.active_dispatch_holds_micros
                                   + b.committed_final_micros
                                   + b.provisional_consumed_micros)
                        FROM capacity_bookings b
                        WHERE b.pool_id=d.pool_id AND b.day_key=d.day_key
                      ),0)
                OR d.committed_final_micros != COALESCE((
                        SELECT SUM(b.committed_final_micros)
                        FROM capacity_bookings b
                        WHERE b.pool_id=d.pool_id AND b.day_key=d.day_key
                      ),0)
                OR d.provisional_consumed_micros != COALESCE((
                        SELECT SUM(b.provisional_consumed_micros)
                        FROM capacity_bookings b
                        WHERE b.pool_id=d.pool_id AND b.day_key=d.day_key
                      ),0)",
            [],
            |row| row.get(0),
        )
        .expect("audit pool-day equations");
    assert_eq!(day_violations, 0, "pool-day conservation drifted");

    let epoch_violations: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM reserved_pool_epochs e
             WHERE e.booked_slots != COALESCE((
                       SELECT SUM(CASE WHEN b.state IN ('RELEASED','EXPIRED')
                                       THEN 0 ELSE b.concurrency_slots END)
                       FROM capacity_bookings b
                       WHERE b.pool_id=e.pool_id
                         AND b.epoch_start_ms=e.epoch_start_ms
                     ),0)
                OR e.booked_starts != COALESCE((
                       SELECT SUM(CASE WHEN b.state IN ('RELEASED','EXPIRED')
                                       THEN b.starts_consumed ELSE b.starts_reserved END)
                       FROM capacity_bookings b
                       WHERE b.pool_id=e.pool_id
                         AND b.epoch_start_ms=e.epoch_start_ms
                     ),0)",
            [],
            |row| row.get(0),
        )
        .expect("audit pool-epoch equations");
    assert_eq!(epoch_violations, 0, "pool-epoch conservation drifted");
}

fn assert_no_booking_effects(database: &Path, idempotency_key: &str) {
    assert_eq!(count_all(database, "capacity_bookings"), 0);
    assert_eq!(
        count_rows(
            database,
            "SELECT COUNT(*) FROM capacity_idempotency
             WHERE operation='create_booking' AND idempotency_key=?1",
            idempotency_key,
        ),
        0
    );
    assert_eq!(count_all(database, "reserved_pool_days"), 0);
    assert_eq!(count_all(database, "reserved_pool_epochs"), 0);
    assert_sql_conservation(database);
}

fn read_dispatch_state(database: &Path, idempotency_key: &str) -> Option<String> {
    let connection =
        Connection::open_with_flags(database, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
    connection
        .query_row(
            "SELECT state FROM capacity_dispatches WHERE idempotency_key=?1",
            [idempotency_key],
            |row| row.get(0),
        )
        .optional()
        .ok()
        .flatten()
}

async fn wait_for_dispatch_state(database: &Path, idempotency_key: &str, expected: &str) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if read_dispatch_state(database, idempotency_key).as_deref() == Some(expected) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "dispatch {idempotency_key} never reached {expected}; latest={:?}",
            read_dispatch_state(database, idempotency_key)
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_booking_facts(
    database: &Path,
    booking_id: &str,
    expected: &str,
    predicate: impl Fn(&BookingFacts) -> bool,
) -> BookingFacts {
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        if let Some(facts) = read_booking_facts(database, booking_id) {
            if predicate(&facts) {
                return facts;
            }
        }
        assert!(
            Instant::now() < deadline,
            "booking {booking_id} never reached {expected}; latest={:?}",
            read_booking_facts(database, booking_id)
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn wait_for_fresh_epoch(epoch_secs: u64) {
    let epoch_ms = epoch_secs * 1_000;
    // Pure wall-clock alignment: a 1 s-wide window opens every `epoch_secs`.
    // Cover TWO windows plus slack, so missing one entire window (a >1 s
    // scheduler stall of this test process at exactly the wrong second on a
    // loaded host — observed once locally during the DEF-574 investigation)
    // does not fail the run; failing still requires two independent >1 s
    // stalls. This waits on the host clock only — no product behavior is
    // asserted here, so the wider bound weakens nothing.
    let deadline = Instant::now() + Duration::from_secs(epoch_secs * 2 + 2);
    while now_ms() % epoch_ms > 1_000 {
        assert!(
            Instant::now() < deadline,
            "no fresh {epoch_secs}-second booking epoch arrived"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn wait_for_attempts(upstream: &BlockingUpstream, expected: usize) {
    let deadline = Instant::now() + Duration::from_secs(8);
    loop {
        if upstream.attempts() == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "upstream attempts never reached {expected}; latest={}",
            upstream.attempts()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn assert_reserved_only_none_topology(daemon: &support::SpawnedDaemon) {
    let read_config = |path: &Path| -> toml::Table {
        toml::from_str(&std::fs::read_to_string(path).expect("read daemon config"))
            .expect("parse daemon config")
    };
    let path = daemon.config_path();
    let config = read_config(path);
    let predecessor = read_config(&path.with_extension("toml.bak-pre-v6"));
    assert_eq!(predecessor["schema_version"].as_integer(), Some(5));
    assert_eq!(
        config["schema_version"].as_integer(),
        Some(i64::from(throttle::config::CONFIG_SCHEMA_VERSION))
    );
    assert_eq!(
        config["reserved_capacity"],
        predecessor["reserved_capacity"]
    );
    assert!(
        config["pools"].as_table().unwrap().values().all(|pool| pool
            .get("accounts")
            .is_none_or(|accounts| accounts.as_array().unwrap().is_empty())),
        "fixture unexpectedly gained a generic account"
    );
    assert!(
        daemon.reserved_capacity_path().is_file(),
        "reserved authority database was not created"
    );
    assert!(
        !daemon.retired_reconciler_ledger_path().exists(),
        "default startup recreated the retired reconciler ledger"
    );
}

/// DEF-574 regression detector: the live daemon must HOLD SQLite's WAL
/// dead-man-switch shared lock (byte 128 of `reserved-capacity.sqlite-shm`,
/// `UNIX_SHM_DMS` — asserted `==128` inside the SQLite amalgamation).
///
/// `Store::open` used to re-verify sidecar custody by opening and closing a
/// descriptor on the live `-shm`; POSIX releases EVERY record lock a process
/// holds on an inode when ANY of its descriptors for that inode closes, so
/// the daemon silently lost its DMS lock at startup. The next attaching
/// process (this suite's direct-SQL pollers; in production any read-only
/// observer) then found the DMS byte unlocked and ran SQLite's first-attach
/// `ftruncate(-shm, 3)` re-initialization under the daemon's live wal-index
/// mapping — killing the daemon with SIGBUS mid-test (measured: fault address
/// inside the daemon's `reserved-capacity.sqlite-shm` mapping, stack in
/// `walIndexReadHdr`/`walIndexRecover`).
///
/// `F_GETLK` reports only OTHER processes' locks, and this probe runs from
/// the test process before any of this suite's own SQLite connections exist
/// for the database, so the probe's own open/close can drop nothing. With the
/// lock held this deterministically reads `F_RDLCK`; with the defect it
/// deterministically reads `F_UNLCK` — no race, no timing.
fn assert_daemon_holds_wal_dms(daemon: &support::SpawnedDaemon) {
    use std::os::unix::io::AsRawFd as _;

    let mut shm = daemon.reserved_capacity_path().into_os_string();
    shm.push("-shm");
    let shm = std::fs::OpenOptions::new()
        .read(true)
        .open(&shm)
        .expect("open the live daemon's reserved-capacity WAL -shm sidecar");
    let mut probe = libc::flock {
        l_type: libc::F_WRLCK as libc::c_short,
        l_whence: libc::SEEK_SET as libc::c_short,
        l_start: 128,
        l_len: 1,
        l_pid: 0,
    };
    let rc = unsafe { libc::fcntl(shm.as_raw_fd(), libc::F_GETLK, &mut probe) };
    assert_eq!(rc, 0, "F_GETLK on the WAL dead-man-switch byte failed");
    assert_eq!(
        i32::from(probe.l_type),
        libc::F_RDLCK,
        "the daemon does not hold its WAL dead-man-switch shared lock; the \
         next external attacher would truncate the live -shm and SIGBUS the \
         daemon (DEF-574)"
    );
}

async fn assert_replay(
    client: &Client,
    daemon: &support::SpawnedDaemon,
    booking_id: &str,
    idempotency_key: &str,
    body: &[u8],
    expected_state: DispatchState,
    expected_terminal_kind: &str,
) {
    let response = dispatch(
        client.clone(),
        daemon.pool_url(),
        daemon.control_token(),
        booking_id.to_owned(),
        idempotency_key.to_owned(),
        body.to_vec(),
    )
    .await
    .expect("replay reserved dispatch");
    assert_eq!(response.status(), StatusCode::CONFLICT);
    let payload: Value = response.json().await.expect("decode duplicate response");
    assert_eq!(payload["code"], "duplicate_dispatch");
    let dispatch: DispatchResource =
        serde_json::from_value(payload["dispatch"].clone()).expect("decode replay receipt");
    assert_eq!(dispatch.state, expected_state);
    assert_eq!(
        dispatch.terminal_kind.as_deref(),
        Some(expected_terminal_kind)
    );
}

/// DEF-504 custody-file delivery: the daemon reads reserved credentials only
/// from the schema-pinned custody document in its isolated config directory.
/// The harness calls this before each child starts, with that attempt's actual
/// isolated config directory (BEY-7368). The production custody schema, file
/// mode and refusal behaviour are unchanged.
fn write_reserved_custody_file(config_dir: &Path) {
    use std::os::unix::fs::PermissionsExt as _;

    let path = config_dir.join("reserved-credentials.json");
    std::fs::write(
        &path,
        format!(
            "{{\"schema\":\"throttle-reserved-credentials-v1\",\"anthropic\":\"{RESERVED_KEY_FIXTURE}\"}}"
        ),
    )
    .expect("write reserved custody fixture");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
        .expect("owner-only custody fixture mode");
}

/// DEF-504 runtime denial receipt: the reserved-enabled daemon runs with
/// dumpable=0, so a same-UID (non-root) reader is denied its `/proc` environ.
/// The booking flow continuing to pass alongside this is the end-to-end
/// custody-file delivery receipt.
fn assert_daemon_environ_is_denied(daemon: &support::SpawnedDaemon) {
    let pid = daemon.pid();
    let error = std::fs::read(format!("/proc/{pid}/environ")).expect_err(
        "a same-UID reader could inspect the reserved-enabled daemon's environ; \
         dumpable=0 denial is not in effect (DEF-504). Note this probe requires a \
         non-root test user: root bypasses the dumpable check by design.",
    );
    assert_eq!(
        error.kind(),
        std::io::ErrorKind::PermissionDenied,
        "environ denial must surface as EACCES/EPERM"
    );
}

async fn spawn_reserved_daemon(
    name: &str,
    upstream: &BlockingUpstream,
    acquired_pause: bool,
    booking_epoch_secs: Option<u64>,
) -> support::SpawnedDaemon {
    let mut extra_env = Vec::new();
    if acquired_pause {
        extra_env.push((ACQUIRED_PAUSE_ENV.to_owned(), "20000".to_owned()));
    }
    let daemon = support::SpawnedDaemon::spawn_with_opts(
        name,
        Path::new(cargo_bin_exe_throttle()),
        support::SpawnOptions {
            upstream_url: Some(upstream.url.clone()),
            // The real reconciler-free startup shape carries no compatibility
            // selector. Every daemon/reopen in this heavy suite must bind and
            // recover without an injected `--reconciler none` dependency.
            extra_args: Vec::new(),
            extra_env,
            reserved_anthropic_only: true,
            reserved_booking_epoch_secs: booking_epoch_secs,
            prepare_config_dir: Some(write_reserved_custody_file),
            ..support::SpawnOptions::default()
        },
    )
    .await;
    assert_reserved_only_none_topology(&daemon);
    assert_daemon_holds_wal_dms(&daemon);
    assert_daemon_environ_is_denied(&daemon);
    let health = daemon.health().await;
    assert!(
        health.get("reconciler").is_none(),
        "health must not expose the retired reconciler selector"
    );
    let expected_epoch = booking_epoch_secs.unwrap_or(DEFAULT_BOOKING_EPOCH_SECS);
    let config = std::fs::read_to_string(daemon.config_path()).expect("read daemon config");
    assert!(
        config.contains(&format!("booking_epoch_secs = {expected_epoch}")),
        "reserved-only fixture did not render the selected booking epoch"
    );
    daemon
}

async fn await_killed_request(request: tokio::task::JoinHandle<Result<Response, reqwest::Error>>) {
    let result = tokio::time::timeout(Duration::from_secs(5), request)
        .await
        .expect("killed request remained pending")
        .expect("join killed request");
    assert!(
        result.is_err(),
        "killing a daemon at a durable prefix unexpectedly produced an HTTP response"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reconciler_free_daemon_starts_without_compat_selector() {
    let upstream = BlockingUpstream::start().await;
    let daemon = spawn_reserved_daemon("reconciler-free-startup", &upstream, false, None).await;

    assert_eq!(daemon.health().await["status"], "ok");
    assert!(
        !daemon.retired_reconciler_ledger_path().exists(),
        "selector-free startup recreated a retired reconciler artifact"
    );

    drop(daemon);
    upstream.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserved_booking_and_release_are_crash_atomic_across_reopen() {
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("build daemon test client");
    let upstream = BlockingUpstream::start().await;
    let mut daemon =
        spawn_reserved_daemon("reserved-booking-release", &upstream, false, None).await;
    let database = daemon.reserved_capacity_path();
    let booking_key = "booking-crash-atomic-0001";
    let body = booking_body(DEFAULT_BOOKING_EPOCH_SECS);

    // Hold an external SQLite writer before the HTTP operation can begin its
    // BEGIN IMMEDIATE transaction. The pending request plus a responsive
    // health route is the non-vacuous control that the real daemon accepted
    // the request and blocked at the authority rather than failing to connect.
    let blocker = Connection::open(&database).expect("open booking pre-commit blocker");
    blocker
        .busy_timeout(Duration::from_secs(5))
        .expect("configure booking blocker timeout");
    blocker
        .execute_batch("BEGIN IMMEDIATE;")
        .expect("hold booking authority write lock");
    let blocked_request = tokio::spawn(booking_request(
        client.clone(),
        daemon.control_url(),
        daemon.control_token(),
        booking_key.to_owned(),
        body.clone(),
    ));
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !blocked_request.is_finished(),
        "write-locked booking request did not remain pending before commit"
    );
    assert_eq!(daemon.health().await["status"], "ok");
    daemon.kill9();
    await_killed_request(blocked_request).await;
    blocker
        .execute_batch("ROLLBACK;")
        .expect("release booking pre-commit blocker");
    drop(blocker);
    assert_no_booking_effects(&database, booking_key);

    // The same exact production request is the positive control: after reopen
    // it commits once, debits one pool-day hold and one epoch slot/start, then
    // replays from its durable receipt without a second debit.
    daemon.respawn().await;
    let booking = create_booking(&client, &daemon, booking_key, &body).await;
    let reserved = read_booking_facts(&database, &booking.booking_id)
        .expect("read committed booking after pre-commit kill");
    assert_eq!(reserved.state, "RESERVED");
    assert_eq!(reserved.original_hold_micros, BOOKING_HOLD_MICROS);
    assert_eq!(reserved.remaining_micros, BOOKING_HOLD_MICROS);
    assert_eq!(reserved.active_dispatch_holds_micros, 0);
    assert_eq!(reserved.committed_final_micros, 0);
    assert_eq!(reserved.provisional_consumed_micros, 0);
    assert_eq!(reserved.released_micros, 0);
    assert_eq!(reserved.concurrency_slots, 1);
    assert_eq!(reserved.starts_reserved, 1);
    assert_eq!(reserved.starts_held, 0);
    assert_eq!(reserved.starts_consumed, 0);
    assert_eq!(reserved.active_dispatches, 0);
    assert!(!reserved.epoch_closed);
    assert!(!reserved.terminal);
    assert_eq!(reserved.authorized_micros, POOL_AUTHORIZED_MICROS);
    assert_eq!(
        reserved.unbooked_available_micros,
        POOL_AUTHORIZED_MICROS - BOOKING_HOLD_MICROS
    );
    assert_eq!(reserved.slot_ceiling, 4);
    assert_eq!(reserved.booked_slots, 1);
    assert_eq!(reserved.start_ceiling, 60);
    assert_eq!(reserved.booked_starts, 1);
    assert_sql_conservation(&database);

    daemon.kill9();
    daemon.respawn().await;
    let booking_replay = create_booking(&client, &daemon, booking_key, &body).await;
    assert_eq!(booking_replay, booking, "create replay changed its receipt");
    assert_eq!(
        read_booking_facts(&database, &booking.booking_id),
        Some(reserved.clone()),
        "create replay debited booking capacity twice"
    );
    assert_eq!(count_all(&database, "capacity_bookings"), 1);
    assert_eq!(
        count_rows(
            &database,
            "SELECT COUNT(*) FROM capacity_idempotency
             WHERE operation='create_booking' AND idempotency_key=?1",
            booking_key,
        ),
        1
    );
    assert_sql_conservation(&database);

    // Explicit release is another all-or-nothing authority transaction. Its
    // committed receipt survives SIGKILL and its replay cannot credit the pool
    // day or epoch a second time.
    let release_key = "release-crash-atomic-0001";
    let release_body = b"{}";
    let released_resource = release_booking(
        &client,
        &daemon,
        &booking.booking_id,
        release_key,
        release_body,
    )
    .await;
    assert_eq!(released_resource.state, BookingState::Released);
    let released = read_booking_facts(&database, &booking.booking_id)
        .expect("read explicitly released booking");
    assert_eq!(released.state, "RELEASED");
    assert_eq!(released.remaining_micros, 0);
    assert_eq!(released.released_micros, BOOKING_HOLD_MICROS);
    assert_eq!(released.active_dispatches, 0);
    assert!(released.terminal);
    assert_eq!(released.unbooked_available_micros, POOL_AUTHORIZED_MICROS);
    assert_eq!(released.booked_slots, 0);
    assert_eq!(released.booked_starts, 0);
    assert_sql_conservation(&database);

    daemon.kill9();
    daemon.respawn().await;
    let release_replay = release_booking(
        &client,
        &daemon,
        &booking.booking_id,
        release_key,
        release_body,
    )
    .await;
    assert_eq!(
        release_replay, released_resource,
        "release replay changed its receipt"
    );
    assert_eq!(
        read_booking_facts(&database, &booking.booking_id),
        Some(released),
        "release replay credited capacity twice"
    );
    assert_eq!(
        count_rows(
            &database,
            "SELECT COUNT(*) FROM capacity_idempotency
             WHERE operation LIKE 'release_booking:%' AND idempotency_key=?1",
            release_key,
        ),
        1
    );
    assert_eq!(upstream.attempts(), 0, "booking control path sent upstream");
    assert_sql_conservation(&database);
    upstream.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserved_only_none_daemon_recovers_real_acquired_and_submitting_prefixes_and_bounds_sigterm(
) {
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("build daemon test client");

    // ACQUIRED: the heavy-only pause begins only after the real claim
    // transaction commits and releases SQLite. No upstream attempt may exist.
    let acquired_upstream = BlockingUpstream::start().await;
    let mut acquired =
        spawn_reserved_daemon("reserved-acquired", &acquired_upstream, true, None).await;
    let acquired_booking_body = booking_body(DEFAULT_BOOKING_EPOCH_SECS);
    let acquired_booking = create_booking(
        &client,
        &acquired,
        "booking-acquired-0001",
        &acquired_booking_body,
    )
    .await;
    let acquired_key = "dispatch-acquired-0001";
    let acquired_body = dispatch_body();
    let acquired_request = tokio::spawn(dispatch(
        client.clone(),
        acquired.pool_url(),
        acquired.control_token(),
        acquired_booking.booking_id.clone(),
        acquired_key.to_owned(),
        acquired_body.clone(),
    ));
    let acquired_database = acquired.reserved_capacity_path();
    wait_for_dispatch_state(&acquired_database, acquired_key, "ACQUIRED").await;
    let acquired_dispatch = read_dispatch_facts(&acquired_database, acquired_key)
        .expect("read committed ACQUIRED dispatch");
    assert_eq!(acquired_dispatch.state, "ACQUIRED");
    assert!(acquired_dispatch.held_micros > 0);
    assert!(acquired_dispatch.held_micros < BOOKING_HOLD_MICROS);
    assert!(acquired_dispatch.start_held);
    assert!(!acquired_dispatch.start_consumed);
    assert!(!acquired_dispatch.transport_handoff);
    assert!(!acquired_dispatch.terminal);
    let acquired_booking_facts =
        read_booking_facts(&acquired_database, &acquired_booking.booking_id)
            .expect("read booking at ACQUIRED");
    assert_eq!(
        acquired_booking_facts.remaining_micros,
        BOOKING_HOLD_MICROS - acquired_dispatch.held_micros
    );
    assert_eq!(
        acquired_booking_facts.active_dispatch_holds_micros,
        acquired_dispatch.held_micros
    );
    assert_eq!(acquired_booking_facts.starts_held, 1);
    assert_eq!(acquired_booking_facts.starts_consumed, 0);
    assert_eq!(acquired_booking_facts.active_dispatches, 1);
    assert_sql_conservation(&acquired_database);
    assert_eq!(
        acquired_upstream.attempts(),
        0,
        "ACQUIRED crossed the provider handoff"
    );
    acquired.kill9();
    await_killed_request(acquired_request).await;
    acquired.respawn().await;
    assert_reserved_only_none_topology(&acquired);
    wait_for_dispatch_state(&acquired_database, acquired_key, "RECOVERED_ACQUIRED").await;
    let recovered_acquired = read_dispatch_facts(&acquired_database, acquired_key)
        .expect("read recovered ACQUIRED dispatch");
    assert_eq!(recovered_acquired.state, "RECOVERED_ACQUIRED");
    assert_eq!(
        recovered_acquired.held_micros,
        acquired_dispatch.held_micros
    );
    assert!(!recovered_acquired.start_held);
    assert!(!recovered_acquired.start_consumed);
    assert!(!recovered_acquired.transport_handoff);
    assert!(recovered_acquired.terminal);
    assert_eq!(
        recovered_acquired.terminal_kind.as_deref(),
        Some("restart_recovered_acquired")
    );
    let recovered_acquired_booking =
        read_booking_facts(&acquired_database, &acquired_booking.booking_id)
            .expect("read booking after ACQUIRED recovery");
    assert_eq!(
        recovered_acquired_booking.remaining_micros,
        BOOKING_HOLD_MICROS
    );
    assert_eq!(recovered_acquired_booking.active_dispatch_holds_micros, 0);
    assert_eq!(recovered_acquired_booking.starts_held, 0);
    assert_eq!(recovered_acquired_booking.starts_consumed, 0);
    assert_eq!(recovered_acquired_booking.active_dispatches, 0);
    assert_eq!(
        read_usage_facts(&acquired_database, &recovered_acquired.dispatch_id),
        UsageFacts {
            kind: "recovered_acquired".to_owned(),
            held_micros: acquired_dispatch.held_micros,
            final_micros: 0,
            provisional_micros: 0,
            released_micros: acquired_dispatch.held_micros,
        }
    );
    assert_sql_conservation(&acquired_database);
    assert_replay(
        &client,
        &acquired,
        &acquired_booking.booking_id,
        acquired_key,
        &acquired_body,
        DispatchState::RecoveredAcquired,
        "restart_recovered_acquired",
    )
    .await;
    assert_eq!(acquired_upstream.attempts(), 0);
    acquired.sigterm();
    let status = acquired.wait_exit(Duration::from_secs(20)).await;
    assert!(status.success(), "ACQUIRED recovery daemon exited {status}");
    acquired_upstream.stop().await;

    // SUBMITTING: an ordinary loopback provider accepts the request and holds
    // its response. Provider arrival plus the direct SQLite state prove the
    // real transport boundary, while exact replay after reopen proves no retry.
    let submitting_upstream = BlockingUpstream::start().await;
    let mut submitting =
        spawn_reserved_daemon("reserved-submitting", &submitting_upstream, false, None).await;
    let submitting_booking_body = booking_body(DEFAULT_BOOKING_EPOCH_SECS);
    let submitting_booking = create_booking(
        &client,
        &submitting,
        "booking-submitting-0001",
        &submitting_booking_body,
    )
    .await;
    let submitting_key = "dispatch-submitting-0001";
    let submitting_body = dispatch_body();
    let submitting_request = tokio::spawn(dispatch(
        client.clone(),
        submitting.pool_url(),
        submitting.control_token(),
        submitting_booking.booking_id.clone(),
        submitting_key.to_owned(),
        submitting_body.clone(),
    ));
    wait_for_attempts(&submitting_upstream, 1).await;
    let submitting_database = submitting.reserved_capacity_path();
    wait_for_dispatch_state(&submitting_database, submitting_key, "SUBMITTING").await;
    let submitting_dispatch = read_dispatch_facts(&submitting_database, submitting_key)
        .expect("read committed SUBMITTING dispatch");
    assert_eq!(submitting_dispatch.state, "SUBMITTING");
    assert!(submitting_dispatch.held_micros > 0);
    assert!(!submitting_dispatch.start_held);
    assert!(submitting_dispatch.start_consumed);
    assert!(submitting_dispatch.transport_handoff);
    assert!(!submitting_dispatch.terminal);
    let submitting_booking_facts =
        read_booking_facts(&submitting_database, &submitting_booking.booking_id)
            .expect("read booking at SUBMITTING");
    assert_eq!(
        submitting_booking_facts.remaining_micros,
        BOOKING_HOLD_MICROS - submitting_dispatch.held_micros
    );
    assert_eq!(
        submitting_booking_facts.active_dispatch_holds_micros,
        submitting_dispatch.held_micros
    );
    assert_eq!(submitting_booking_facts.starts_held, 0);
    assert_eq!(submitting_booking_facts.starts_consumed, 1);
    assert_eq!(submitting_booking_facts.active_dispatches, 1);
    assert_sql_conservation(&submitting_database);
    submitting.kill9();
    await_killed_request(submitting_request).await;
    submitting.respawn().await;
    assert_reserved_only_none_topology(&submitting);
    wait_for_dispatch_state(&submitting_database, submitting_key, "PROVISIONAL").await;
    let recovered_submitting = read_dispatch_facts(&submitting_database, submitting_key)
        .expect("read recovered SUBMITTING dispatch");
    assert_eq!(recovered_submitting.state, "PROVISIONAL");
    assert_eq!(
        recovered_submitting.provisional_micros,
        submitting_dispatch.held_micros
    );
    assert!(recovered_submitting.start_consumed);
    assert!(recovered_submitting.transport_handoff);
    assert!(recovered_submitting.terminal);
    assert_eq!(
        recovered_submitting.terminal_kind.as_deref(),
        Some("restart_recovered_submitting")
    );
    let recovered_submitting_booking =
        read_booking_facts(&submitting_database, &submitting_booking.booking_id)
            .expect("read booking after SUBMITTING recovery");
    assert_eq!(recovered_submitting_booking.active_dispatch_holds_micros, 0);
    assert_eq!(
        recovered_submitting_booking.provisional_consumed_micros,
        submitting_dispatch.held_micros
    );
    assert_eq!(recovered_submitting_booking.active_dispatches, 0);
    assert_eq!(
        recovered_submitting_booking.pool_provisional_consumed_micros,
        submitting_dispatch.held_micros
    );
    assert_eq!(
        read_usage_facts(&submitting_database, &recovered_submitting.dispatch_id),
        UsageFacts {
            kind: "provisional".to_owned(),
            held_micros: submitting_dispatch.held_micros,
            final_micros: 0,
            provisional_micros: submitting_dispatch.held_micros,
            released_micros: 0,
        }
    );
    assert_sql_conservation(&submitting_database);
    assert_replay(
        &client,
        &submitting,
        &submitting_booking.booking_id,
        submitting_key,
        &submitting_body,
        DispatchState::Provisional,
        "restart_recovered_submitting",
    )
    .await;
    assert_eq!(
        submitting_upstream.attempts(),
        1,
        "reopen replay sent a second provider request"
    );

    let shutdown_started = Instant::now();
    submitting.sigterm();
    let status = submitting.wait_exit(Duration::from_secs(20)).await;
    assert!(
        status.success(),
        "reserved daemon exited {status} on SIGTERM"
    );
    assert!(
        shutdown_started.elapsed() <= Duration::from_secs(20),
        "reserved daemon exceeded the composition-root SIGTERM bound"
    );
    assert!(
        !submitting.retired_reconciler_ledger_path().exists(),
        "shutdown recreated the retired reconciler ledger"
    );
    submitting_upstream.stop().await;

    // FINAL: provider terminal evidence, actual commitment, and the unused
    // portion of the hard hold are one durable transaction. Reopen must retain
    // the exact final/return split and replay without another provider attempt.
    let final_upstream = BlockingUpstream::start().await;
    let mut final_daemon =
        spawn_reserved_daemon("reserved-final", &final_upstream, false, None).await;
    let final_booking_body = booking_body(DEFAULT_BOOKING_EPOCH_SECS);
    let final_booking = create_booking(
        &client,
        &final_daemon,
        "booking-final-0001",
        &final_booking_body,
    )
    .await;
    let final_key = "dispatch-final-0001";
    let final_body = dispatch_body();
    let final_request = tokio::spawn(dispatch(
        client.clone(),
        final_daemon.pool_url(),
        final_daemon.control_token(),
        final_booking.booking_id.clone(),
        final_key.to_owned(),
        final_body.clone(),
    ));
    wait_for_attempts(&final_upstream, 1).await;
    wait_for_dispatch_state(
        &final_daemon.reserved_capacity_path(),
        final_key,
        "SUBMITTING",
    )
    .await;
    final_upstream.release_one();
    let final_response = tokio::time::timeout(Duration::from_secs(8), final_request)
        .await
        .expect("final provider response remained pending")
        .expect("join final provider request")
        .expect("final provider request failed");
    assert_eq!(final_response.status(), StatusCode::OK);
    let _ = final_response
        .bytes()
        .await
        .expect("read final provider response");
    let final_database = final_daemon.reserved_capacity_path();
    wait_for_dispatch_state(&final_database, final_key, "FINAL").await;
    let final_dispatch = read_dispatch_facts(&final_database, final_key)
        .expect("read definitive dispatch after provider terminal");
    assert_eq!(final_dispatch.state, "FINAL");
    assert!(final_dispatch.held_micros > 0);
    assert!(final_dispatch.final_micros > 0);
    assert!(final_dispatch.final_micros < final_dispatch.held_micros);
    assert_eq!(final_dispatch.provisional_micros, 0);
    assert!(final_dispatch.start_consumed);
    assert!(final_dispatch.transport_handoff);
    assert!(final_dispatch.terminal);
    assert_eq!(
        final_dispatch.terminal_kind.as_deref(),
        Some("definitive_usage")
    );
    assert_eq!(
        final_dispatch.usage_completeness.as_deref(),
        Some("definitive")
    );
    let final_booking_facts = read_booking_facts(&final_database, &final_booking.booking_id)
        .expect("read booking after definitive settlement");
    assert_eq!(
        final_booking_facts.remaining_micros,
        BOOKING_HOLD_MICROS - final_dispatch.final_micros
    );
    assert_eq!(final_booking_facts.active_dispatch_holds_micros, 0);
    assert_eq!(
        final_booking_facts.committed_final_micros,
        final_dispatch.final_micros
    );
    assert_eq!(final_booking_facts.provisional_consumed_micros, 0);
    assert_eq!(final_booking_facts.active_dispatches, 0);
    assert_eq!(
        final_booking_facts.pool_committed_final_micros,
        final_dispatch.final_micros
    );
    let final_usage = read_usage_facts(&final_database, &final_dispatch.dispatch_id);
    assert_eq!(final_usage.kind, "final");
    assert_eq!(final_usage.held_micros, final_dispatch.held_micros);
    assert_eq!(final_usage.final_micros, final_dispatch.final_micros);
    assert_eq!(final_usage.provisional_micros, 0);
    assert_eq!(
        final_usage.released_micros,
        final_dispatch.held_micros - final_dispatch.final_micros
    );
    assert_sql_conservation(&final_database);

    final_daemon.kill9();
    final_daemon.respawn().await;
    assert_eq!(
        read_dispatch_facts(&final_database, final_key),
        Some(final_dispatch.clone()),
        "reopen changed definitive dispatch accounting"
    );
    assert_eq!(
        read_booking_facts(&final_database, &final_booking.booking_id),
        Some(final_booking_facts),
        "reopen changed actual commitment or unused-hold return"
    );
    assert_replay(
        &client,
        &final_daemon,
        &final_booking.booking_id,
        final_key,
        &final_body,
        DispatchState::Final,
        "definitive_usage",
    )
    .await;
    assert_eq!(
        final_upstream.attempts(),
        1,
        "FINAL replay sent a second provider request"
    );
    assert_sql_conservation(&final_database);
    final_daemon.sigterm();
    let status = final_daemon.wait_exit(Duration::from_secs(20)).await;
    assert!(status.success(), "FINAL recovery daemon exited {status}");
    final_upstream.stop().await;

    // Cancellation after the durable handoff is conservative consumption, not
    // a refund. Aborting the real request drops the production guard; its
    // provisional receipt must survive a subsequent process kill and replay.
    let cancelled_upstream = BlockingUpstream::start().await;
    let mut cancelled =
        spawn_reserved_daemon("reserved-cancelled", &cancelled_upstream, false, None).await;
    let cancelled_booking_body = booking_body(DEFAULT_BOOKING_EPOCH_SECS);
    let cancelled_booking = create_booking(
        &client,
        &cancelled,
        "booking-cancelled-0001",
        &cancelled_booking_body,
    )
    .await;
    let cancelled_key = "dispatch-cancelled-0001";
    let cancelled_body = dispatch_body();
    let cancelled_request = tokio::spawn(dispatch(
        client.clone(),
        cancelled.pool_url(),
        cancelled.control_token(),
        cancelled_booking.booking_id.clone(),
        cancelled_key.to_owned(),
        cancelled_body.clone(),
    ));
    wait_for_attempts(&cancelled_upstream, 1).await;
    let cancelled_database = cancelled.reserved_capacity_path();
    wait_for_dispatch_state(&cancelled_database, cancelled_key, "SUBMITTING").await;
    cancelled_request.abort();
    let cancellation = cancelled_request
        .await
        .expect_err("aborted reserved request unexpectedly completed");
    assert!(
        cancellation.is_cancelled(),
        "request abort was not observed"
    );
    wait_for_dispatch_state(&cancelled_database, cancelled_key, "PROVISIONAL").await;
    let cancelled_dispatch = read_dispatch_facts(&cancelled_database, cancelled_key)
        .expect("read cancelled dispatch terminal");
    assert_eq!(cancelled_dispatch.state, "PROVISIONAL");
    assert_eq!(
        cancelled_dispatch.provisional_micros,
        cancelled_dispatch.held_micros
    );
    assert!(cancelled_dispatch.start_consumed);
    assert!(cancelled_dispatch.transport_handoff);
    assert!(cancelled_dispatch.terminal);
    assert_eq!(
        cancelled_dispatch.terminal_kind.as_deref(),
        Some("request_cancelled_after_handoff")
    );
    assert_eq!(
        cancelled_dispatch.usage_completeness.as_deref(),
        Some("client_disconnect")
    );
    let cancelled_booking_facts =
        read_booking_facts(&cancelled_database, &cancelled_booking.booking_id)
            .expect("read booking after request cancellation");
    assert_eq!(cancelled_booking_facts.active_dispatch_holds_micros, 0);
    assert_eq!(
        cancelled_booking_facts.provisional_consumed_micros,
        cancelled_dispatch.held_micros
    );
    assert_eq!(cancelled_booking_facts.active_dispatches, 0);
    assert_eq!(
        cancelled_booking_facts.pool_provisional_consumed_micros,
        cancelled_dispatch.held_micros
    );
    assert_eq!(
        read_usage_facts(&cancelled_database, &cancelled_dispatch.dispatch_id),
        UsageFacts {
            kind: "provisional".to_owned(),
            held_micros: cancelled_dispatch.held_micros,
            final_micros: 0,
            provisional_micros: cancelled_dispatch.held_micros,
            released_micros: 0,
        }
    );
    assert_sql_conservation(&cancelled_database);

    cancelled.kill9();
    cancelled.respawn().await;
    assert_eq!(
        read_dispatch_facts(&cancelled_database, cancelled_key),
        Some(cancelled_dispatch),
        "reopen changed cancelled provisional accounting"
    );
    assert_replay(
        &client,
        &cancelled,
        &cancelled_booking.booking_id,
        cancelled_key,
        &cancelled_body,
        DispatchState::Provisional,
        "request_cancelled_after_handoff",
    )
    .await;
    assert_eq!(
        cancelled_upstream.attempts(),
        1,
        "cancelled replay sent a second provider request"
    );
    assert_sql_conservation(&cancelled_database);
    cancelled.sigterm();
    let status = cancelled.wait_exit(Duration::from_secs(20)).await;
    assert!(
        status.success(),
        "cancelled recovery daemon exited {status}"
    );
    cancelled_upstream.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reserved_idle_and_active_expiry_converge_conservatively_after_kill_and_reopen() {
    let client = Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .expect("build expiry daemon test client");
    let upstream = BlockingUpstream::start().await;
    let mut daemon = spawn_reserved_daemon(
        "reserved-expiry",
        &upstream,
        false,
        Some(EXPIRY_BOOKING_EPOCH_SECS),
    )
    .await;
    wait_for_fresh_epoch(EXPIRY_BOOKING_EPOCH_SECS).await;
    let booking_body = booking_body(EXPIRY_BOOKING_EPOCH_SECS);
    let idle_booking =
        create_booking(&client, &daemon, "booking-expiry-idle-0001", &booking_body).await;
    let active_booking = create_booking(
        &client,
        &daemon,
        "booking-expiry-active-0001",
        &booking_body,
    )
    .await;
    assert_eq!(
        idle_booking.epoch_start, active_booking.epoch_start,
        "expiry fixtures landed in different epochs"
    );

    let dispatch_key = "dispatch-expiry-active-0001";
    let dispatch_body = dispatch_body();
    let active_request = tokio::spawn(dispatch(
        client.clone(),
        daemon.pool_url(),
        daemon.control_token(),
        active_booking.booking_id.clone(),
        dispatch_key.to_owned(),
        dispatch_body.clone(),
    ));
    wait_for_attempts(&upstream, 1).await;
    let database = daemon.reserved_capacity_path();
    wait_for_dispatch_state(&database, dispatch_key, "SUBMITTING").await;

    // The same maintenance pass has two distinct durable outcomes: an idle
    // booking releases immediately, while an in-flight booking closes its
    // epoch without optimistically returning the active hold or slot.
    let idle_expired = wait_for_booking_facts(
        &database,
        &idle_booking.booking_id,
        "idle EXPIRED",
        |facts| facts.state == "EXPIRED",
    )
    .await;
    let active_closed = wait_for_booking_facts(
        &database,
        &active_booking.booking_id,
        "active epoch_closed",
        |facts| facts.epoch_closed && facts.active_dispatches == 1,
    )
    .await;
    let submitting =
        read_dispatch_facts(&database, dispatch_key).expect("read expiry SUBMITTING dispatch");
    assert_eq!(submitting.state, "SUBMITTING");
    assert!(submitting.held_micros > 0);
    assert!(submitting.transport_handoff);
    assert!(!submitting.terminal);

    assert_eq!(idle_expired.state, "EXPIRED");
    assert!(idle_expired.epoch_closed);
    assert!(idle_expired.terminal);
    assert_eq!(idle_expired.remaining_micros, 0);
    assert_eq!(idle_expired.released_micros, BOOKING_HOLD_MICROS);
    assert_eq!(idle_expired.active_dispatches, 0);
    assert_eq!(idle_expired.booked_slots, 1);
    assert_eq!(idle_expired.booked_starts, 1);
    assert_eq!(
        idle_expired.unbooked_available_micros,
        POOL_AUTHORIZED_MICROS - BOOKING_HOLD_MICROS
    );

    assert!(!active_closed.terminal);
    assert!(active_closed.epoch_closed);
    assert_eq!(active_closed.active_dispatches, 1);
    assert_eq!(
        active_closed.remaining_micros,
        BOOKING_HOLD_MICROS - submitting.held_micros
    );
    assert_eq!(
        active_closed.active_dispatch_holds_micros,
        submitting.held_micros
    );
    assert_eq!(active_closed.starts_consumed, 1);
    assert_eq!(
        count_rows(
            &database,
            "SELECT COUNT(*) FROM capacity_events
             WHERE booking_id=?1 AND kind='booking_expired'",
            &idle_booking.booking_id,
        ),
        1
    );
    assert_eq!(
        count_rows(
            &database,
            "SELECT COUNT(*) FROM capacity_events
             WHERE booking_id=?1 AND kind='booking_epoch_closed'",
            &active_booking.booking_id,
        ),
        1
    );
    assert_sql_conservation(&database);

    daemon.kill9();
    await_killed_request(active_request).await;
    daemon.respawn().await;
    wait_for_dispatch_state(&database, dispatch_key, "PROVISIONAL").await;
    let recovered =
        read_dispatch_facts(&database, dispatch_key).expect("read expiry recovery dispatch");
    assert_eq!(recovered.state, "PROVISIONAL");
    assert_eq!(recovered.held_micros, submitting.held_micros);
    assert_eq!(recovered.provisional_micros, submitting.held_micros);
    assert!(recovered.start_consumed);
    assert!(recovered.transport_handoff);
    assert!(recovered.terminal);
    assert_eq!(
        recovered.terminal_kind.as_deref(),
        Some("restart_recovered_submitting")
    );

    let active_expired = wait_for_booking_facts(
        &database,
        &active_booking.booking_id,
        "active EXPIRED after recovery",
        |facts| facts.state == "EXPIRED" && facts.active_dispatches == 0,
    )
    .await;
    assert!(active_expired.epoch_closed);
    assert!(active_expired.terminal);
    assert_eq!(active_expired.remaining_micros, 0);
    assert_eq!(
        active_expired.released_micros,
        BOOKING_HOLD_MICROS - submitting.held_micros
    );
    assert_eq!(active_expired.active_dispatch_holds_micros, 0);
    assert_eq!(
        active_expired.provisional_consumed_micros,
        submitting.held_micros
    );
    assert_eq!(active_expired.booked_slots, 0);
    assert_eq!(active_expired.booked_starts, 1);
    assert_eq!(
        active_expired.unbooked_available_micros,
        POOL_AUTHORIZED_MICROS - submitting.held_micros
    );
    assert_eq!(
        active_expired.pool_provisional_consumed_micros,
        submitting.held_micros
    );
    assert_eq!(
        read_usage_facts(&database, &recovered.dispatch_id),
        UsageFacts {
            kind: "provisional".to_owned(),
            held_micros: submitting.held_micros,
            final_micros: 0,
            provisional_micros: submitting.held_micros,
            released_micros: 0,
        }
    );
    assert_eq!(
        count_rows(
            &database,
            "SELECT COUNT(*) FROM capacity_events
             WHERE booking_id=?1 AND kind='booking_expired'",
            &idle_booking.booking_id,
        ),
        1,
        "idle expiry duplicated across reopen"
    );
    assert_eq!(
        count_rows(
            &database,
            "SELECT COUNT(*) FROM capacity_events
             WHERE booking_id=?1 AND kind='booking_epoch_closed'",
            &active_booking.booking_id,
        ),
        1,
        "active epoch closure duplicated across reopen"
    );
    assert_replay(
        &client,
        &daemon,
        &active_booking.booking_id,
        dispatch_key,
        &dispatch_body,
        DispatchState::Provisional,
        "restart_recovered_submitting",
    )
    .await;
    assert_eq!(
        upstream.attempts(),
        1,
        "expired dispatch replay sent a second provider request"
    );
    assert_sql_conservation(&database);

    daemon.sigterm();
    let status = daemon.wait_exit(Duration::from_secs(20)).await;
    assert!(status.success(), "expiry recovery daemon exited {status}");
    upstream.stop().await;
}

/// `CARGO_BIN_EXE_throttle` resolved once to an absolute path. Cargo already
/// hands an absolute path (this is then a no-op); Bazel hands one relative to
/// the runfiles root the test starts in (tools/bazel/rust_tests.bzl), which a
/// child spawned with `current_dir(...)` would resolve against its own
/// directory.
#[allow(dead_code)]
fn cargo_bin_exe_throttle() -> &'static str {
    static PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PATH.get_or_init(|| {
        std::fs::canonicalize(env!("CARGO_BIN_EXE_throttle"))
            .expect("CARGO_BIN_EXE_throttle names the built binary")
            .into_os_string()
            .into_string()
            .expect("the binary's path is UTF-8")
    })
}
