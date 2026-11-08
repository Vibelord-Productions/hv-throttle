//! Store-lock wait/hold instrumentation and the QI-09 store-isolation
//! witness (Lanes 2.0 Round 1 lane D6; TI INT-11, QI-09; Linear BEY-6988).
//!
//! The state engine has ONE store mutex. Lane-bus work (`with_store_unlatched`:
//! inbox routes, registry flush) avoids the engine fault latch but shares that
//! mutex with the actuator's synchronous provider-observation ingest, which a
//! model response makes on its header path (`StateStore::update_rate_limits`
//! -> `EngineHost::ingest_observation`) INLINE on an async runtime worker: a
//! parked ingest parks the worker. The serve-path turn delivery takes the
//! mutex only through a 5 ms bounded wait.
//!
//! 1. Deterministic attribution (manual instrumentation clock, read-count
//!    sequenced): a slow lane-bus transaction that also runs a real WAL
//!    checkpoint under the mutex is recorded as a 400 ms `lane_bus` hold, the
//!    model-stream ingest queued behind it as a 400 ms `actuator_ingest`
//!    wait, a serve-path probe as one `lane_bus_serve` give-up; the open hold
//!    and its holder are visible BEFORE it ends (to any thread that can read
//!    them); the Prometheus text carries exactly those values once per series.
//! 2. Publication: only the composition root (`StateStore::attach_state_engine`)
//!    publishes a host's metrics to `/metrics`; opening or dropping another
//!    host never replaces them, and the family leaves with the attached host.
//! 3. QI-09 shape, faithful to production: an edge-shaped runtime (the edge
//!    policy with TWO workers), model streams as tasks on it calling the real
//!    `StateStore::update_rate_limits` with an attached engine plus the real
//!    T3 `pending`, and an independent healthy lane on the same runtime that
//!    never touches the store (a 1 ms ticker whose worst lateness is the
//!    latency any other task, `/metrics` included, would see). Two arms:
//!    - Arm a, lane-bus burst depth bounded: 32 slow (40 ms) lane-bus
//!      transactions plus 4 real inbox queues admitted through the production
//!      `lane_bus_store` gate keep both the stream ingests and the ticker
//!      within 500 ms, because the class admits 2 at a time and
//!      40 ms x (2 + 1) < 500 ms (a stated precondition, not a general
//!      latency claim). The same burst through a class bounded only by the
//!      64-thread cap must now also stay inside both budgets: the single
//!      capped park slot and fair release protect the ingest even then.
//!      The ordering negative control removes that slot restriction in the
//!      host unit detector; the production class still bounds admission.
//!    - Arm b, QI-09 NOT MET (measured, expected-negative arm): ONE lane-bus
//!      hold at twice the budget, whatever the class cap, becomes the stream
//!      ingests' wait and, with both workers parked behind it, the ticker's
//!      lateness. Healthy-lane latency is therefore NOT retained; INT-11's
//!      "separate worker/store boundaries" is required (open, BEY-7031).
//!      When that lands this arm goes red and becomes the green QI-09.
//!
//! File-level `sqlite` gate: the default build compiles this to an empty
//! target (the engine host is sqlite-gated).
#![cfg(feature = "sqlite")]

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use throttle::executor_policy::{
    lane_bus_work, ExecutorPolicy, PolicyRefusal, WorkClass, WorkClassLedger, WorkClassPolicy,
    EDGE_EXECUTOR_POLICY, LANE_BUS_STORE,
};
use throttle::lane_bus::inbox::{EngineInbox, INBOX_SERVE_PATH_LOCK_WAIT_MS};
use throttle::lane_bus::{InboxError, LaneMessageStore, LaneTrace, QueueRequest};
use throttle::state::{RateLimitInfo, StateStore};
use throttle::state_engine::host::{
    published_store_lock_metrics, EngineHost, ObservationIngest, StoreLockClass, StoreLockClock,
    StoreLockMetrics, StoreLockSnapshot, STORE_LOCK_SLOW_US,
};
use throttle::state_engine::state_engine_db_path;

const NOW: u64 = 1_800_000_000_000;

/// Every test here that attaches an engine through the composition root
/// (which publishes its store-lock metrics process-wide) holds this guard, so
/// the publication each one observes is its own.
static ATTACH: Mutex<()> = Mutex::new(());

fn attach_guard() -> MutexGuard<'static, ()> {
    ATTACH
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// A manual instrumentation clock that counts its reads, so a test can wait
/// until a waiter has taken its wait-start stamp before moving time.
#[derive(Default)]
struct ManualClock {
    now_us: AtomicU64,
    reads: AtomicU64,
}

impl ManualClock {
    fn clock(self: &Arc<Self>) -> StoreLockClock {
        let me = Arc::clone(self);
        Arc::new(move || {
            me.reads.fetch_add(1, Ordering::SeqCst);
            me.now_us.load(Ordering::SeqCst)
        })
    }
    fn reads(&self) -> u64 {
        self.reads.load(Ordering::SeqCst)
    }
    fn advance(&self, us: u64) {
        self.now_us.fetch_add(us, Ordering::SeqCst);
    }
}

fn open_host(dir: &Path, metrics: Arc<StoreLockMetrics>) -> Arc<EngineHost> {
    Arc::new(
        EngineHost::open_instrumented(
            dir,
            HashMap::new(),
            "store-lock-metrics".to_owned(),
            "store-lock-metrics-test".to_owned(),
            NOW,
            0,
            metrics,
        )
        .expect("engine host opens"),
    )
}

fn wall_ms() -> u64 {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("wall clock after the epoch")
            .as_millis(),
    )
    .expect("wall ms fits u64")
}

/// A real `StateStore` with the real engine attached: the exact construction
/// `edge_runtime::serve` performs (and the only path that publishes).
fn attached_store(dir: &Path, accounts: &[String]) -> StateStore {
    let mut store = StateStore::load(&dir.join("state.json"));
    let labels = accounts
        .iter()
        .map(|account| (account.clone(), "claude".to_owned()))
        .collect();
    store
        .attach_state_engine(
            dir,
            labels,
            "store-lock-metrics".to_owned(),
            "store-lock-metrics-test".to_owned(),
            wall_ms(),
            0,
        )
        .expect("engine attaches at the composition root");
    assert!(store.engine_reads_active(), "decision reads use the engine");
    store
}

/// One provider observation as a model response's headers report it.
fn observation(at_ms: u64) -> RateLimitInfo {
    RateLimitInfo {
        utilization_5h: Some(0.25),
        status_5h: Some("allowed".to_owned()),
        reset_5h: Some(at_ms / 1_000 + 3_600),
        updated_ms: at_ms,
        ..Default::default()
    }
}

/// One provider observation written straight into a host (the deterministic
/// attribution test's ingest).
fn observe(host: &EngineHost, account: &str, at_ms: u64) {
    host.ingest_observation(
        ObservationIngest {
            provider_label: "anthropic",
            account,
            record: &RateLimitInfo {
                utilization_5h: Some(0.25),
                status_5h: Some("allowed".to_owned()),
                reset_5h: Some(2_000_000),
                updated_ms: at_ms,
                ..Default::default()
            },
            reported_5h: true,
            reported_7d: false,
            edges: &[],
            ingest_wall_ms: at_ms,
        },
        |_| {},
    )
    .expect("observation ingests");
}

fn trace(raw: &str) -> LaneTrace {
    LaneTrace::parse(raw).expect("a lane trace")
}

fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_slow_lane_bus_transaction_is_recorded_as_its_hold_and_the_actuator_wait_it_imposes() {
    const SLOW_US: u64 = 400_000;
    let dir = tempfile::tempdir().unwrap();
    let clock = Arc::new(ManualClock::default());
    let host = open_host(dir.path(), Arc::new(StoreLockMetrics::new(clock.clock())));
    let metrics = Arc::clone(host.store_lock_metrics());
    let db = state_engine_db_path(dir.path());
    let base = clock.reads();

    let (held_tx, held_rx) = mpsc::channel();
    let (go_tx, go_rx) = mpsc::channel::<()>();
    let (advanced_tx, advanced_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    // The deterministic slow-transaction injector: a lane-bus closure that
    // runs a REAL WAL checkpoint under the store mutex, then holds for
    // exactly SLOW_US of instrumentation time.
    let slow = {
        let host = Arc::clone(&host);
        let clock = Arc::clone(&clock);
        std::thread::spawn(move || {
            host.with_store_unlatched(|_store| {
                held_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                let side = rusqlite::Connection::open(&db)?;
                side.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
                clock.advance(SLOW_US);
                advanced_tx.send(()).unwrap();
                release_rx.recv().unwrap();
                Ok(())
            })
            .expect("slow lane-bus transaction")
        })
    };
    held_rx.recv().unwrap();
    assert_eq!(clock.reads(), base + 2, "lane-bus wait start + acquisition");
    let open = metrics.snapshot();
    assert_eq!(open.holder, Some(StoreLockClass::LaneBus));
    assert_eq!(open.current_hold_us, 0);

    // The serve path (T3 turn delivery) never parks behind it.
    let started = Instant::now();
    let probe = host
        .try_with_store_unlatched(Duration::from_millis(INBOX_SERVE_PATH_LOCK_WAIT_MS), |_| {
            Ok(())
        })
        .expect("bounded probe");
    assert!(
        probe.is_none(),
        "the probe gives up while the lane bus holds the mutex"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "bounded, not parked"
    );

    // A model stream's header-path ingest queues behind the transaction.
    let reads_before_ingest = clock.reads();
    let stream = {
        let host = Arc::clone(&host);
        std::thread::spawn(move || observe(&host, "acct-healthy", NOW + 1))
    };
    wait_until("the ingest's wait-start stamp", || {
        clock.reads() > reads_before_ingest
    });
    go_tx.send(()).unwrap();
    advanced_rx.recv().unwrap();
    // The open hold is visible while it is still open.
    let open = metrics.snapshot();
    assert_eq!(open.holder, Some(StoreLockClass::LaneBus));
    assert_eq!(open.current_hold_us, SLOW_US);
    let rendered = metrics.render(false);
    assert!(
        rendered.contains("throttle_store_lock_lane_bus_holding 1\n"),
        "{rendered}"
    );
    assert!(rendered.contains(&format!("throttle_store_lock_current_hold_us {SLOW_US}\n")));
    release_tx.send(()).unwrap();
    slow.join().unwrap();
    stream.join().unwrap();

    let snapshot = metrics.snapshot();
    assert_eq!(snapshot.holder, None);
    assert_eq!(snapshot.current_hold_us, 0);
    let lane_bus = snapshot.class(StoreLockClass::LaneBus);
    assert_eq!(lane_bus.acquisitions, 1);
    assert_eq!(lane_bus.wait_us_max, 0);
    assert_eq!(lane_bus.hold_us_total, SLOW_US);
    assert_eq!(lane_bus.hold_us_max, SLOW_US);
    assert_eq!(lane_bus.slow_holds, 1);
    let ingest = snapshot.class(StoreLockClass::ActuatorIngest);
    assert_eq!(ingest.acquisitions, 1);
    assert_eq!(
        ingest.wait_us_total, SLOW_US,
        "the hold became the stream's wait"
    );
    assert_eq!(ingest.wait_us_max, SLOW_US);
    assert_eq!(ingest.slow_waits, 1);
    assert_eq!(ingest.hold_us_max, 0);
    let serve = snapshot.class(StoreLockClass::LaneBusServe);
    assert_eq!(serve.acquisitions, 0);
    assert_eq!(serve.gave_up, 1);
    for quiet in [
        StoreLockClass::Maintenance,
        StoreLockClass::Export,
        StoreLockClass::WarmLoad,
    ] {
        assert_eq!(snapshot.class(quiet), Default::default(), "{quiet:?}");
    }

    let text = metrics.render(true);
    for line in [
        format!("throttle_store_lock_lane_bus_hold_us_max {SLOW_US}\n"),
        format!("throttle_store_lock_lane_bus_hold_us_total {SLOW_US}\n"),
        "throttle_store_lock_lane_bus_slow_holds_total 1\n".to_owned(),
        format!("throttle_store_lock_actuator_ingest_wait_us_max {SLOW_US}\n"),
        format!("throttle_store_lock_actuator_ingest_wait_us_total {SLOW_US}\n"),
        "throttle_store_lock_actuator_ingest_slow_waits_total 1\n".to_owned(),
        "throttle_store_lock_lane_bus_serve_gave_up_total 1\n".to_owned(),
        "throttle_store_lock_lane_bus_holding 0\n".to_owned(),
        "throttle_store_lock_current_hold_us 0\n".to_owned(),
    ] {
        assert!(text.contains(&line), "missing {line:?} in\n{text}");
    }
    let series: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("# TYPE "))
        .collect();
    assert_eq!(series.len(), StoreLockClass::ALL.len() * 9 + 1);
    for name in &series {
        assert_eq!(
            text.matches(&format!("# TYPE {name}\n")).count(),
            1,
            "{name} rendered once"
        );
    }
    drop(host);
}

#[test]
fn only_the_composition_root_publishes_store_lock_metrics_and_they_leave_with_its_host() {
    let _guard = attach_guard();
    let dir = tempfile::tempdir().unwrap();
    let store = attached_store(dir.path(), &["publication-acct".to_owned()]);
    let host = store.engine_host().expect("attached host");
    let published = published_store_lock_metrics().expect("the attached host is published");
    assert!(
        Arc::ptr_eq(&published, host.store_lock_metrics()),
        "/metrics renders the attached host's metrics"
    );
    // Opening another host (test-instrumented here) never replaces them...
    let other_dir = tempfile::tempdir().unwrap();
    let other = open_host(other_dir.path(), Arc::new(StoreLockMetrics::monotonic()));
    assert!(
        Arc::ptr_eq(
            &published_store_lock_metrics().expect("still published"),
            host.store_lock_metrics()
        ),
        "opening a host must not publish its metrics"
    );
    // ...and dropping it does not unpublish them.
    drop(other);
    assert!(
        Arc::ptr_eq(
            &published_store_lock_metrics().expect("still published after a foreign drop"),
            host.store_lock_metrics()
        ),
        "dropping a foreign host must not unpublish the attached one"
    );
    // The control listener's aggregate surface carries the family once.
    let surface = throttle::executor_policy::render_metrics(true);
    assert_eq!(
        surface
            .matches("# TYPE throttle_store_lock_current_hold_us gauge\n")
            .count(),
        1,
        "{surface}"
    );
    assert!(surface.contains("# TYPE throttle_executor_lane_bus_store_in_flight gauge\n"));
    drop(published);
    drop(host);
    drop(store);
    assert!(
        published_store_lock_metrics().is_none(),
        "the family leaves /metrics with the attached host"
    );
    assert!(!throttle::executor_policy::render_metrics(true).contains("throttle_store_lock_"));
}

/// The edge policy with TWO workers: the production envelope shape, small
/// enough that two parked ingests park every worker (production has one
/// worker per core; the hazard is the same once that many ingests park).
const QI09_RUNTIME: ExecutorPolicy = ExecutorPolicy {
    name: "edge-qi09",
    worker_threads: Some(2),
    ..EDGE_EXECUTOR_POLICY
};
const STREAMS: usize = 4;
/// Pause between one stream's model responses.
const STREAM_PAUSE: Duration = Duration::from_millis(20);
/// The independent healthy lane's period.
const TICK: Duration = Duration::from_millis(1);
const WARM_UP: Duration = Duration::from_millis(150);
const COOL_DOWN: Duration = Duration::from_millis(100);
/// INT-11 healthy-lane budget while the lane bus is slow.
const HEALTHY_LANE_BUDGET: Duration = Duration::from_millis(500);
/// Scheduling slack on top of the serve path's 5 ms bounded wait.
const SERVE_PATH_SLACK: Duration = Duration::from_millis(150);
/// One burst transaction's hold (deterministic injector).
const SLOW_HOLD: Duration = Duration::from_millis(40);
/// Slow lane-bus transactions in the burst.
const BURST: usize = 32;
/// Real inbox queue operations admitted beside the burst.
const REAL_QUEUES: usize = 4;
/// The single slow transaction: twice the budget.
const SINGLE_SLOW_HOLD: Duration = Duration::from_millis(1_000);

#[derive(Default)]
struct StreamOutcome {
    ingest: Vec<Duration>,
    pending: Vec<Duration>,
    unavailable: u64,
}

struct Qi09Run {
    ingest_worst: Duration,
    ticker_worst: Duration,
    pending: Vec<Duration>,
    ingest_calls: u64,
    pending_unavailable: u64,
    snapshot: StoreLockSnapshot,
}

impl Qi09Run {
    fn report(&self, arm: &str) {
        let ingest = self.snapshot.class(StoreLockClass::ActuatorIngest);
        let lane_bus = self.snapshot.class(StoreLockClass::LaneBus);
        eprintln!(
            "QI-09 [{arm}]: stream ingest worst {:?}; independent ticker worst lateness {:?}; \
             ingests {}; actuator_ingest wait_us_max {} hold_us_max {} slow_waits {}; lane_bus \
             hold_us_max {} slow_holds {}; serve-path give-ups {}",
            self.ingest_worst,
            self.ticker_worst,
            self.ingest_calls,
            ingest.wait_us_max,
            ingest.hold_us_max,
            ingest.slow_waits,
            lane_bus.hold_us_max,
            lane_bus.slow_holds,
            self.pending_unavailable,
        );
    }
}

/// The independent healthy lane: a task on the same runtime that never
/// touches the store. Returns its worst lateness.
async fn ticker(stop: Arc<AtomicBool>) -> Duration {
    let mut worst = Duration::ZERO;
    while !stop.load(Ordering::Acquire) {
        let due = tokio::time::Instant::now() + TICK;
        tokio::time::sleep_until(due).await;
        worst = worst.max(tokio::time::Instant::now().saturating_duration_since(due));
    }
    worst
}

/// One healthy model stream, inline on its runtime worker exactly as the
/// proxy pipeline makes these calls: the T3 serve-path `pending` (5 ms
/// bounded wait), then the header-path `update_rate_limits`.
async fn stream(
    store: StateStore,
    inbox: Arc<EngineInbox>,
    index: usize,
    stop: Arc<AtomicBool>,
) -> StreamOutcome {
    let account = format!("qi09-acct-{index}");
    let to = trace(&format!("lanes/qi09/healthy-{index}"));
    let mut outcome = StreamOutcome::default();
    while !stop.load(Ordering::Acquire) {
        let started = Instant::now();
        match inbox.pending(&to, 5, 4_096, wall_ms()) {
            Ok(_) => {}
            Err(InboxError::Unavailable) => outcome.unavailable += 1,
            Err(other) => panic!("serve-path pending failed: {other:?}"),
        }
        outcome.pending.push(started.elapsed());
        let started = Instant::now();
        store.update_rate_limits(&account, observation(wall_ms()));
        outcome.ingest.push(started.elapsed());
        tokio::time::sleep(STREAM_PAUSE).await;
    }
    outcome
}

/// Run the QI-09 shape: healthy streams and the ticker run, then `holds`
/// slow lane-bus transactions (plus [`REAL_QUEUES`] real inbox queues) are
/// admitted through `class` of `ledger`, then everything stops.
fn qi09_run(ledger: &'static WorkClassLedger, class: WorkClass, holds: &[Duration]) -> Qi09Run {
    let dir = tempfile::tempdir().unwrap();
    let accounts: Vec<String> = (0..STREAMS)
        .map(|index| format!("qi09-acct-{index}"))
        .collect();
    let store = attached_store(dir.path(), &accounts);
    let host = store.engine_host().expect("attached host");
    let inbox: Arc<EngineInbox> =
        Arc::new(EngineInbox::open(Arc::clone(&host), wall_ms()).expect("inbox opens"));
    // Each healthy lane has mail, so every stream runs the real T3 `pending`.
    for index in 0..STREAMS {
        inbox
            .queue(QueueRequest {
                from: &trace("lanes/qi09/sender"),
                to: &trace(&format!("lanes/qi09/healthy-{index}")),
                text: "deliver me",
                ttl_s: 3_600,
                now_ms: wall_ms(),
            })
            .expect("queue accepts");
    }
    let runtime = QI09_RUNTIME.build_runtime().expect("edge-shaped runtime");
    let stop = Arc::new(AtomicBool::new(false));
    let ticker_task = runtime.spawn(ticker(Arc::clone(&stop)));
    let streams: Vec<_> = (0..STREAMS)
        .map(|index| {
            runtime.spawn(stream(
                store.clone(),
                Arc::clone(&inbox),
                index,
                Arc::clone(&stop),
            ))
        })
        .collect();
    std::thread::sleep(WARM_UP);

    let mut load = Vec::new();
    for hold in holds.iter().copied() {
        let host = Arc::clone(&host);
        load.push(runtime.spawn(async move {
            ledger
                .run_blocking(class, Duration::from_secs(60), move || {
                    // The deterministic slow-transaction injector.
                    host.with_store_unlatched(|_store| {
                        std::thread::sleep(hold);
                        Ok(())
                    })
                    .map(|_| ())
                    .map_err(|error| error.to_string())
                })
                .await
        }));
    }
    for _ in 0..REAL_QUEUES {
        let inbox = Arc::clone(&inbox);
        load.push(runtime.spawn(async move {
            ledger
                .run_blocking(class, Duration::from_secs(60), move || {
                    inbox
                        .queue(QueueRequest {
                            from: &trace("lanes/qi09/sender"),
                            to: &trace("lanes/qi09/noisy"),
                            text: "noise",
                            ttl_s: 3_600,
                            now_ms: wall_ms(),
                        })
                        .map(|_| ())
                        .map_err(|error| format!("{error:?}"))
                })
                .await
        }));
    }
    runtime.block_on(async {
        for task in load {
            assert_eq!(task.await.expect("lane-bus task"), Ok(Ok(())));
        }
    });
    std::thread::sleep(COOL_DOWN);
    stop.store(true, Ordering::Release);
    let (ticker_worst, outcomes) = runtime.block_on(async {
        let ticker_worst = ticker_task.await.expect("ticker task");
        let mut outcomes = Vec::new();
        for task in streams {
            outcomes.push(task.await.expect("stream task"));
        }
        (ticker_worst, outcomes)
    });
    assert_eq!(ledger.in_flight(class), Some(0), "every permit released");
    let snapshot = host.store_lock_metrics().snapshot();
    let mut run = Qi09Run {
        ingest_worst: Duration::ZERO,
        ticker_worst,
        pending: Vec::new(),
        ingest_calls: 0,
        pending_unavailable: 0,
        snapshot,
    };
    for outcome in outcomes {
        run.ingest_calls += outcome.ingest.len() as u64;
        if let Some(worst) = outcome.ingest.iter().max() {
            run.ingest_worst = run.ingest_worst.max(*worst);
        }
        run.pending.extend(outcome.pending);
        run.pending_unavailable += outcome.unavailable;
    }
    runtime.shutdown_timeout(Duration::from_secs(5));
    drop(inbox);
    drop(host);
    drop(store);
    run
}

fn assert_serve_path_bounded(run: &Qi09Run) {
    let bound = Duration::from_millis(INBOX_SERVE_PATH_LOCK_WAIT_MS) + SERVE_PATH_SLACK;
    for latency in &run.pending {
        assert!(
            *latency <= bound,
            "serve-path pending took {latency:?} > {bound:?}"
        );
    }
    let serve = run.snapshot.class(StoreLockClass::LaneBusServe);
    assert_eq!(
        serve.acquisitions + serve.gave_up,
        run.pending.len() as u64,
        "every serve-path call is either an acquisition or a recorded give-up"
    );
    assert_eq!(serve.gave_up, run.pending_unavailable);
}

fn budget_us() -> u64 {
    u64::try_from(HEALTHY_LANE_BUDGET.as_micros()).expect("budget fits u64")
}

/// Additional precondition of the latency verdicts: an ingest's elapsed store
/// hold must stay within half the budget. This is wall time, including any
/// descheduling; it cannot identify I/O as the cause or exclude a simultaneous
/// ordering defect. The original BEY-7203 hosted sample omitted ingest hold,
/// so its 731 ms wait remains unattributed. Keep both hold and wait evidence.
/// A long hold fails this stricter gate and also exposes the shared-store
/// isolation debt in BEY-7031 (INT-11); it never skips the run.
fn assert_ingest_holds_are_short(run: &Qi09Run) {
    let ingest = run.snapshot.class(StoreLockClass::ActuatorIngest);
    assert!(
        ingest.hold_us_max <= budget_us() / 2,
        "precondition: an ingest held the store for {} us (over half the {:?} budget); \
         long store hold, cause unclassified (BEY-7031 store isolation, INT-11): {ingest:?}",
        ingest.hold_us_max,
        HEALTHY_LANE_BUDGET
    );
}

#[test]
#[ignore = "QI-09 wall-clock budget: measured tier only (scripts/verify.sh qi09, recipe qi09-measured, fleet/qi09-measured); a shared hosted runner is not a quiet host (BEY-7203, BEY-7031)"]
fn qi09_lane_bus_burst_depth_is_bounded_by_the_lane_bus_store_class() {
    let _guard = attach_guard();
    // The bound this arm shows rests on a stated precondition: the class
    // admits `cap` transactions at a time, so a stream waits at most
    // `cap + 1` holds. It is a depth bound, not a general latency claim.
    let depth_bound = SLOW_HOLD * (LANE_BUS_STORE.max_in_flight as u32 + 1);
    assert!(depth_bound < HEALTHY_LANE_BUDGET);
    assert!(
        SLOW_HOLD * (BURST as u32) > HEALTHY_LANE_BUDGET * 2,
        "the unbounded burst must be able to blow the budget"
    );
    let holds = vec![SLOW_HOLD; BURST];
    // Through the PRODUCTION gate: the process ledger adopts the inbox's own
    // store gate (`inbox::store_gate`).
    let run = qi09_run(lane_bus_work(), LANE_BUS_STORE, &holds);
    run.report("burst through the production lane_bus_store gate");
    assert_ingest_holds_are_short(&run);
    assert!(
        run.ingest_worst <= HEALTHY_LANE_BUDGET,
        "stream ingest {:?} exceeded {HEALTHY_LANE_BUDGET:?} under a bounded lane-bus burst",
        run.ingest_worst
    );
    assert!(
        run.ticker_worst <= HEALTHY_LANE_BUDGET,
        "independent lane lateness {:?} exceeded {HEALTHY_LANE_BUDGET:?} under a bounded burst",
        run.ticker_worst
    );
    assert_serve_path_bounded(&run);
    let lane_bus = run.snapshot.class(StoreLockClass::LaneBus);
    assert!(lane_bus.slow_holds >= BURST as u64, "{lane_bus:?}");
    let ingest = run.snapshot.class(StoreLockClass::ActuatorIngest);
    assert!(run.ingest_calls > 0);
    assert_eq!(
        ingest.acquisitions, run.ingest_calls,
        "every stream ingest went through the engine host"
    );
    assert!(
        ingest.slow_waits >= 1,
        "non-vacuous: the streams really waited behind the slow lane bus ({ingest:?})"
    );
    assert!(ingest.wait_us_max >= STORE_LOCK_SLOW_US);
    assert!(ingest.wait_us_max <= budget_us());

    // SABOTAGE POLICY: share the thread cap as the control reservation — the
    // lane-bus class bounded only by the edge's 64 blocking threads — and
    // require the executor policy to refuse it (the class gate's remaining
    // contract: the concurrency it admits).
    const SHARED_CAP: &[WorkClass] = &[WorkClass {
        name: "lane_bus_store",
        max_in_flight: 64,
    }];
    const SHARED_CAP_LANE_BUS: WorkClassPolicy = WorkClassPolicy {
        name: "lane_bus",
        max_threads: 64,
        classes: SHARED_CAP,
    };
    let shared_edge = ExecutorPolicy {
        work: &[SHARED_CAP_LANE_BUS],
        ..EDGE_EXECUTOR_POLICY
    };
    assert!(
        matches!(
            shared_edge.validate(),
            Err(PolicyRefusal::ReserveSharedWithWork { .. })
        ),
        "the shared-cap lane-bus policy is refused"
    );
    // Preserve main's measured latency and hold checks as well as the new
    // accounting checks (BEY-7203). The proposed condvar-herd explanation of
    // a long wall-clock hold does not distinguish scheduler delay from store
    // work. The classification and equivalent-coverage obligations remain
    // open; a later pass cannot close the original adverse sample. This arm
    // still exceeds the production class limit deliberately: it exercises
    // the engine host's capped-park and priority hand-off defense. The unit
    // mutant of `a_priority_waiter_is_never_queued_behind_a_capped_lane_bus_burst`
    // proves its ordering separately from these end-to-end measurements.
    let shared_ledger: &'static WorkClassLedger =
        Box::leak(Box::new(WorkClassLedger::new(SHARED_CAP_LANE_BUS)));
    let sabotaged = qi09_run(shared_ledger, SHARED_CAP[0], &holds);
    sabotaged.report("unbounded burst: lane-bus class bounded only by the 64-thread cap");
    assert_ingest_holds_are_short(&sabotaged);
    assert!(
        sabotaged.ingest_worst <= HEALTHY_LANE_BUDGET,
        "the engine host bounds the ingest even with the whole burst on the mutex (worst {:?})",
        sabotaged.ingest_worst
    );
    assert!(
        sabotaged.ticker_worst <= HEALTHY_LANE_BUDGET,
        "the independent lane stays inside the budget under the unbounded burst (worst {:?})",
        sabotaged.ticker_worst
    );
    assert_serve_path_bounded(&sabotaged);
    let ingest = sabotaged.snapshot.class(StoreLockClass::ActuatorIngest);
    assert!(
        ingest.wait_us_max <= budget_us(),
        "the recorded actuator_ingest wait stays inside the budget under the unbounded burst"
    );
    assert!(sabotaged.ingest_calls > 0);
    assert_eq!(
        ingest.acquisitions, sabotaged.ingest_calls,
        "every stream ingest went through the engine host under the unbounded burst"
    );
    let lane_bus = sabotaged.snapshot.class(StoreLockClass::LaneBus);
    assert!(
        lane_bus.slow_holds >= BURST as u64,
        "the whole burst was admitted and held: {lane_bus:?}"
    );
    let serve = sabotaged.snapshot.class(StoreLockClass::LaneBusServe);
    assert_eq!(
        serve.acquisitions + serve.gave_up,
        sabotaged.pending.len() as u64,
        "every serve-path call is either an acquisition or a recorded give-up"
    );
    assert_eq!(serve.gave_up, sabotaged.pending_unavailable);
}

/// QI-09 is NOT met (measured; the expected-negative arm TI §11 asks to
/// record). One lane-bus transaction at twice the budget, admitted through
/// the production class (its cap is irrelevant to a single hold), becomes
/// the wait of every model-stream ingest that arrives during it, and because
/// that ingest runs inline on an async worker, two parked ingests park both
/// workers: the independent ticker (and with it `/metrics`, any request
/// task, any timer) stalls for the hold. Separating the worker/store
/// boundary (INT-11, open under BEY-6988) is what turns this red; then this
/// arm is rewritten as the green QI-09 assertion.
#[test]
#[ignore = "QI-09 wall-clock budget: measured tier only (scripts/verify.sh qi09, recipe qi09-measured, fleet/qi09-measured); a shared hosted runner is not a quiet host (BEY-7203, BEY-7031)"]
fn qi09_not_met_one_lane_bus_hold_at_the_budget_stalls_ingests_and_the_independent_lane() {
    let _guard = attach_guard();
    assert!(SINGLE_SLOW_HOLD >= HEALTHY_LANE_BUDGET * 2);
    let run = qi09_run(lane_bus_work(), LANE_BUS_STORE, &[SINGLE_SLOW_HOLD]);
    run.report("one slow lane-bus transaction at twice the budget");
    assert!(
        run.ingest_worst > HEALTHY_LANE_BUDGET,
        "measured QI-09 failure no longer reproduces (stream ingest worst {:?}): if the \
         store boundary was separated, rewrite this arm as the green QI-09 witness",
        run.ingest_worst
    );
    assert!(
        run.ticker_worst > HEALTHY_LANE_BUDGET,
        "measured worker stall no longer reproduces (independent lane worst {:?}): if \
         ingest left the async worker, rewrite this arm as the green QI-09 witness",
        run.ticker_worst
    );
    let ingest = run.snapshot.class(StoreLockClass::ActuatorIngest);
    assert!(
        ingest.wait_us_max >= budget_us(),
        "the stall is visible in the recorded actuator_ingest wait ({ingest:?})"
    );
    let lane_bus = run.snapshot.class(StoreLockClass::LaneBus);
    assert!(
        lane_bus.hold_us_max >= u64::try_from(SINGLE_SLOW_HOLD.as_micros()).expect("hold fits u64"),
        "{lane_bus:?}"
    );
    assert_serve_path_bounded(&run);
}
