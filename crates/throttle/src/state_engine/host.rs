//! Composition-root host for the durable state engine (0.3.4-B2e / SM1e).
//!
//! B2a-B2d landed the substrate deliberately unhosted; this module is the one
//! production owner of a [`StateEngineStore`] handle. It exists so the SM1e
//! read cutover has a single, lock-disciplined seam:
//!
//! - **Event emission.** The legacy fold's two `rate_limits` mutators
//!   (`StateStore::update_rate_limits_at_inner`, `StateStore::clear_rate_limits`)
//!   feed the engine synchronously through [`EngineHost::ingest_observation`] /
//!   [`EngineHost::ingest_removal`]: apply, fold the affected key to idle, and
//!   hand the COMMITTED reducer facts back to the caller while the store lock
//!   is still held, so the legacy twin map and the engine read projection can
//!   never interleave out of order. The DEF-572 bench/unbench edges ride along
//!   as `bench-edge` events, which is what arms the B2c cooldown-expiry /
//!   retry-eligibility timers in production.
//! - **Deferred work.** [`EngineHost::maintenance`] is driven from one
//!   dedicated OS thread (`StateStore::spawn_engine_maintenance` — deliberately
//!   NOT `spawn_blocking`: invariant I4 forbids colocating deferrable bulk work
//!   with the DNS/accept blocking pool). It fires due timers
//!   ([`timers::fire_one`]), drains dirty pages under the ported
//!   [`GlobalWorkTokenBucket`], and runs bounded retention
//!   ([`timers::run_retention`]) on the production 300 s cadence.
//! - **Clock discipline (A11).** No decision input here reads a clock. Every
//!   wall or monotonic stamp is a parameter supplied by the caller (the write
//!   path's one `sampled_now_ms`, the maintenance thread's per-tick samples,
//!   the reconciliation's record stamps). The one clock this module holds is
//!   the injectable [`StoreLockClock`] of the store-lock instrumentation
//!   below; it measures wait/hold durations for metrics only and never feeds
//!   an event, timer, fold or decision.
//! - **Store-lock instrumentation (Lanes 2.0 D6; TI INT-11).** Every
//!   acquisition of the ONE store mutex names its [`StoreLockClass`] and
//!   records its wait and its hold in [`StoreLockMetrics`]; the serve-path
//!   bounded wait records a give-up. Inbox `with_store_unlatched` avoids the
//!   fault latch but shares this mutex with the synchronous provider-
//!   observation ingest that runs on a model response's header path, so a
//!   slow lane-bus transaction or checkpoint shows up twice: as a `lane_bus`
//!   hold and as the `actuator_ingest` wait it imposed. The current holder
//!   and its hold age are readable while the hold is still open. The ingest
//!   waits INLINE on an async runtime worker, though: once a long hold has
//!   parked every worker, the control listener cannot serve `/metrics` until
//!   it ends, and every other task on the runtime stalls with it (QI-09
//!   measured NOT met; separating the worker/store boundary per INT-11 is
//!   open, BEY-6988). Only the composition root publishes a host's metrics
//!   ([`publish_store_lock_metrics`]). Series names are documented on
//!   [`StoreLockMetrics::render`].
//! - **Fail-safe degrade.** Any engine write failure latches [`EngineHost`]
//!   `faulted`; `StateStore` then routes decision reads back to the retained
//!   legacy fold (the differential twin), which the write path keeps
//!   maintaining unconditionally. Decisions degrade to the PROVEN pre-B2e
//!   substrate, never to a stale projection. The latch clears only with a
//!   restart — the same posture as the B2d resource trip.
//!
//! Second-actuator authority remains rejected: this host emits state events
//! and serves state reads. It publishes no plan, no permit, and never touches
//! admission, cooldown, or spill decisions — those stay on the proxy/router
//! actuator, which now READS window facts materialized here.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use std::time::Instant;

use parking_lot::{Condvar, Mutex, MutexGuard};

use crate::state::{ExhaustionEdge, RateLimitInfo};

use super::dirty::{run_one, DirtyWorkError, GlobalWorkTokenBucket, ReduceReceipt};
use super::events::{
    AccountChange, AccountLifecyclePayload, BenchEdgeKind, BenchEdgePayload, EngineEvent,
    EnginePayload, EventError, EventSource, EventTimes, ObservedU64, ProviderObservationPayload,
    WindowKind, WindowStatus,
};
use super::reducers::{account_key, provider_window_payloads, KeyedReducerState, ACCOUNT_KEY_KIND};
use super::store::{ApplyError, StateEngineStore, StoreOpenError};
use super::timers::{self, RetentionError, TimerError};

/// The actuator write path's durable event-source role. The engine's timer
/// producer keeps its own role (`timers::TIMER_EVENT_SOURCE_ROLE`), so the two
/// sequence lineages never collide.
pub const ACTUATOR_EVENT_SOURCE_ROLE: &str = "actuator";

/// Maintenance thread tick (timer fires + dirty drain are level-triggered and
/// cheap when idle: one indexed due-probe and one indexed claim-probe).
pub const ENGINE_MAINTENANCE_TICK_MS: u64 = 1_000;

/// Ticks per bounded retention/monitor cycle: 300 s, the production GC-cadence
/// precedent the B2c three-cycle reentry matrix was proven at.
pub const ENGINE_MAINTENANCE_CYCLE_TICKS: u64 = 300;

/// Retention horizon for the consumed accepted prefix: the longest
/// decision-relevant provider window (7 d), so the durable suffix always
/// covers every window the routing predicate can still evaluate.
pub const ENGINE_RETENTION_HORIZON_MS: u64 = 7 * 86_400_000;

/// Rows per bounded retention cycle (B2c contract: retention is bounded per
/// cycle, never a full-history instruction).
pub const ENGINE_RETENTION_MAX_ROWS: u64 = 512;

/// Hard cap on fold pages per synchronous ingest. One observation publishes at
/// most a handful of events; anything approaching this cap is a wedged queue
/// and must fault rather than block a response tail indefinitely.
const INGEST_FOLD_PAGE_CAP: u64 = 10_000;

/// Timers fired per maintenance tick before yielding to the next tick.
const TIMER_FIRE_TICK_CAP: u64 = 4_096;

/// One engine-write failure context, latched into the host fault state.
#[derive(Debug)]
pub enum HostError {
    Open(StoreOpenError),
    Event(EventError),
    Apply(ApplyError),
    Fold(DirtyWorkError),
    Timer(TimerError),
    Retention(RetentionError),
    /// The synchronous ingest fold exceeded [`INGEST_FOLD_PAGE_CAP`].
    FoldBudgetExhausted {
        pages: u64,
    },
    /// A durable reducer row failed its identity/decode discipline.
    Corrupt(&'static str),
}

impl std::fmt::Display for HostError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open(error) => write!(formatter, "engine store open: {error}"),
            Self::Event(error) => write!(formatter, "engine event construction: {error:?}"),
            Self::Apply(error) => write!(formatter, "engine apply: {error:?}"),
            Self::Fold(error) => write!(formatter, "engine fold: {error}"),
            Self::Timer(error) => write!(formatter, "engine timer fire: {error:?}"),
            Self::Retention(error) => write!(formatter, "engine retention: {error:?}"),
            Self::FoldBudgetExhausted { pages } => {
                write!(formatter, "engine ingest fold exceeded {pages} pages")
            }
            Self::Corrupt(what) => write!(formatter, "engine host corrupt row: {what}"),
        }
    }
}

impl std::error::Error for HostError {}

impl From<EventError> for HostError {
    fn from(value: EventError) -> Self {
        Self::Event(value)
    }
}
impl From<ApplyError> for HostError {
    fn from(value: ApplyError) -> Self {
        Self::Apply(value)
    }
}
impl From<DirtyWorkError> for HostError {
    fn from(value: DirtyWorkError) -> Self {
        Self::Fold(value)
    }
}

// -- store-lock instrumentation (Lanes 2.0 D6; TI INT-11) ---------------------

/// The caller class holding or waiting for the engine store mutex. Every
/// acquisition in this module names exactly one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StoreLockClass {
    /// [`EngineHost::ingest_observation`] / [`EngineHost::ingest_removal`]:
    /// the synchronous provider-observation write a model response's header
    /// path makes (`StateStore::update_rate_limits`), plus reconciliation.
    ActuatorIngest,
    /// [`EngineHost::with_store_unlatched`]: lane inbox routes and its
    /// maintenance step, the lane registry's boot load and write-behind flush.
    LaneBus,
    /// [`EngineHost::try_with_store_unlatched`]: T3 turn delivery on the
    /// model-request path; its bounded wait expiring counts as `gave_up`.
    LaneBusServe,
    /// [`EngineHost::maintenance`]: timer fires, dirty drains, retention.
    Maintenance,
    /// [`EngineHost::export_page`] / [`EngineHost::advance_export_cursor`]:
    /// the RC fleet exporter.
    Export,
    /// [`EngineHost::warm_snapshot`]: attach-time reconciliation.
    WarmLoad,
}

impl StoreLockClass {
    pub const ALL: [Self; 6] = [
        Self::ActuatorIngest,
        Self::LaneBus,
        Self::LaneBusServe,
        Self::Maintenance,
        Self::Export,
        Self::WarmLoad,
    ];

    /// The stable metric-name segment.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ActuatorIngest => "actuator_ingest",
            Self::LaneBus => "lane_bus",
            Self::LaneBusServe => "lane_bus_serve",
            Self::Maintenance => "maintenance",
            Self::Export => "export",
            Self::WarmLoad => "warm_load",
        }
    }

    fn index(self) -> usize {
        self as usize
    }
}

/// A wait or a hold at least this long also counts in `slow_waits` /
/// `slow_holds` (10 ms: twice the serve path's 5 ms bounded wait).
pub const STORE_LOCK_SLOW_US: u64 = 10_000;

/// The longest a lane-bus caller yields to priority waiters before it takes
/// the store mutex regardless (BEY-7203): half the QI-09 healthy-lane
/// budget, so the bus is bounded-starvable but never starved.
pub const LANE_BUS_YIELD_CAP: std::time::Duration = std::time::Duration::from_millis(250);

/// The instrumentation clock: monotonic microseconds since an arbitrary
/// process anchor. It measures lock wait/hold durations for metrics only.
pub type StoreLockClock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The production [`StoreLockClock`] (`Instant`, anchored once per process).
pub fn monotonic_store_lock_clock() -> StoreLockClock {
    static ANCHOR: OnceLock<Instant> = OnceLock::new();
    Arc::new(|| {
        let anchor = *ANCHOR.get_or_init(Instant::now);
        u64::try_from(anchor.elapsed().as_micros()).unwrap_or(u64::MAX)
    })
}

#[derive(Default)]
struct LockClassCounters {
    acquisitions: AtomicU64,
    wait_us_total: AtomicU64,
    wait_us_max: AtomicU64,
    hold_us_total: AtomicU64,
    hold_us_max: AtomicU64,
    slow_waits: AtomicU64,
    slow_holds: AtomicU64,
    gave_up: AtomicU64,
}

/// One class's cumulative store-lock counters (microseconds).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StoreLockClassSnapshot {
    /// Completed acquisitions (a give-up is not an acquisition).
    pub acquisitions: u64,
    /// Every wait for the mutex, including waits that ended in a give-up.
    pub wait_us_total: u64,
    /// The longest wait, including a wait that ended in a give-up.
    pub wait_us_max: u64,
    /// Sum of FINISHED holds; an open hold is `StoreLockSnapshot::current_hold_us`.
    pub hold_us_total: u64,
    pub hold_us_max: u64,
    pub slow_waits: u64,
    pub slow_holds: u64,
    /// Bounded-wait acquisitions that expired without the lock.
    pub gave_up: u64,
}

/// A point-in-time copy of [`StoreLockMetrics`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreLockSnapshot {
    pub classes: [(StoreLockClass, StoreLockClassSnapshot); 6],
    /// The class holding the mutex at snapshot time, if any.
    pub holder: Option<StoreLockClass>,
    /// Age of the open hold (0 when free).
    pub current_hold_us: u64,
}

impl StoreLockSnapshot {
    pub fn class(&self, class: StoreLockClass) -> StoreLockClassSnapshot {
        self.classes[class.index()].1
    }
}

/// Process-visible wait/hold accounting for the engine store mutex.
pub struct StoreLockMetrics {
    clock: StoreLockClock,
    classes: [LockClassCounters; 6],
    /// 0 when free, else the holder's class index + 1.
    holder: AtomicUsize,
    held_since_us: AtomicU64,
}

impl StoreLockMetrics {
    pub fn new(clock: StoreLockClock) -> Self {
        Self {
            clock,
            classes: Default::default(),
            holder: AtomicUsize::new(0),
            held_since_us: AtomicU64::new(0),
        }
    }

    /// Metrics on the production monotonic clock.
    pub fn monotonic() -> Self {
        Self::new(monotonic_store_lock_clock())
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    fn record_acquired(&self, class: StoreLockClass, wait_start_us: u64, acquired_us: u64) {
        let counters = &self.classes[class.index()];
        let wait = acquired_us.saturating_sub(wait_start_us);
        counters.acquisitions.fetch_add(1, Ordering::Relaxed);
        counters.wait_us_total.fetch_add(wait, Ordering::Relaxed);
        counters.wait_us_max.fetch_max(wait, Ordering::Relaxed);
        if wait >= STORE_LOCK_SLOW_US {
            counters.slow_waits.fetch_add(1, Ordering::Relaxed);
        }
        self.held_since_us.store(acquired_us, Ordering::Relaxed);
        self.holder.store(class.index() + 1, Ordering::Release);
    }

    fn record_released(&self, class: StoreLockClass, acquired_us: u64, released_us: u64) {
        let counters = &self.classes[class.index()];
        let hold = released_us.saturating_sub(acquired_us);
        counters.hold_us_total.fetch_add(hold, Ordering::Relaxed);
        counters.hold_us_max.fetch_max(hold, Ordering::Relaxed);
        if hold >= STORE_LOCK_SLOW_US {
            counters.slow_holds.fetch_add(1, Ordering::Relaxed);
        }
        self.holder.store(0, Ordering::Release);
    }

    /// A bounded wait that expired: counted as a give-up AND as wait time
    /// (the caller really waited; under contention that is exactly the wait
    /// INT-11 asks to see), never as an acquisition.
    fn record_gave_up(&self, class: StoreLockClass, wait_start_us: u64, gave_up_us: u64) {
        let counters = &self.classes[class.index()];
        let wait = gave_up_us.saturating_sub(wait_start_us);
        counters.gave_up.fetch_add(1, Ordering::Relaxed);
        counters.wait_us_total.fetch_add(wait, Ordering::Relaxed);
        counters.wait_us_max.fetch_max(wait, Ordering::Relaxed);
        if wait >= STORE_LOCK_SLOW_US {
            counters.slow_waits.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub fn snapshot(&self) -> StoreLockSnapshot {
        let classes = StoreLockClass::ALL.map(|class| {
            let counters = &self.classes[class.index()];
            (
                class,
                StoreLockClassSnapshot {
                    acquisitions: counters.acquisitions.load(Ordering::Relaxed),
                    wait_us_total: counters.wait_us_total.load(Ordering::Relaxed),
                    wait_us_max: counters.wait_us_max.load(Ordering::Relaxed),
                    hold_us_total: counters.hold_us_total.load(Ordering::Relaxed),
                    hold_us_max: counters.hold_us_max.load(Ordering::Relaxed),
                    slow_waits: counters.slow_waits.load(Ordering::Relaxed),
                    slow_holds: counters.slow_holds.load(Ordering::Relaxed),
                    gave_up: counters.gave_up.load(Ordering::Relaxed),
                },
            )
        });
        let holder = match self.holder.load(Ordering::Acquire) {
            0 => None,
            code => StoreLockClass::ALL.get(code - 1).copied(),
        };
        let current_hold_us = match holder {
            None => 0,
            Some(_) => self
                .now()
                .saturating_sub(self.held_since_us.load(Ordering::Relaxed)),
        };
        StoreLockSnapshot {
            classes,
            holder,
            current_hold_us,
        }
    }

    /// Prometheus text: process-wide and unlabelled (the lane-bus
    /// convention), appended once on the control listener's aggregate
    /// `/metrics` through `executor_policy::render_metrics` while this host
    /// is the published one ([`publish_store_lock_metrics`]).
    ///
    /// Per class `<c>` in `actuator_ingest`, `lane_bus`, `lane_bus_serve`,
    /// `maintenance`, `export`, `warm_load` (counters):
    /// `throttle_store_lock_<c>_acquisitions_total`,
    /// `throttle_store_lock_<c>_wait_us_total`,
    /// `throttle_store_lock_<c>_hold_us_total`,
    /// `throttle_store_lock_<c>_slow_waits_total`,
    /// `throttle_store_lock_<c>_slow_holds_total`,
    /// `throttle_store_lock_<c>_gave_up_total`; and (gauges, maxima since
    /// the host opened) `throttle_store_lock_<c>_wait_us_max`,
    /// `throttle_store_lock_<c>_hold_us_max`, plus the open-hold gauges
    /// `throttle_store_lock_<c>_holding` (0/1) and
    /// `throttle_store_lock_current_hold_us`.
    pub fn render(&self, include_help: bool) -> String {
        use std::fmt::Write as _;
        let snapshot = self.snapshot();
        let mut out = String::new();
        let mut row = |name: String, kind: &str, help: String, value: u64| {
            if include_help {
                let _ = writeln!(out, "# HELP {name} {help}");
                let _ = writeln!(out, "# TYPE {name} {kind}");
            }
            let _ = writeln!(out, "{name} {value}");
        };
        for (class, counters) in snapshot.classes {
            let c = class.as_str();
            for (suffix, kind, what, value) in [
                (
                    "acquisitions_total",
                    "counter",
                    "completed engine store mutex acquisitions",
                    counters.acquisitions,
                ),
                (
                    "wait_us_total",
                    "counter",
                    "microseconds spent waiting for the engine store mutex, including waits that ended in a give-up",
                    counters.wait_us_total,
                ),
                (
                    "wait_us_max",
                    "gauge",
                    "longest engine store mutex wait in microseconds since the host opened",
                    counters.wait_us_max,
                ),
                (
                    "hold_us_total",
                    "counter",
                    "microseconds the engine store mutex was held (finished holds)",
                    counters.hold_us_total,
                ),
                (
                    "hold_us_max",
                    "gauge",
                    "longest finished engine store mutex hold in microseconds since the host opened",
                    counters.hold_us_max,
                ),
                (
                    "slow_waits_total",
                    "counter",
                    "engine store mutex waits of at least 10 ms",
                    counters.slow_waits,
                ),
                (
                    "slow_holds_total",
                    "counter",
                    "engine store mutex holds of at least 10 ms",
                    counters.slow_holds,
                ),
                (
                    "gave_up_total",
                    "counter",
                    "bounded-wait engine store mutex acquisitions that expired without the lock",
                    counters.gave_up,
                ),
            ] {
                row(
                    format!("throttle_store_lock_{c}_{suffix}"),
                    kind,
                    format!("{c}: {what}."),
                    value,
                );
            }
            row(
                format!("throttle_store_lock_{c}_holding"),
                "gauge",
                format!("{c}: 1 while this class holds the engine store mutex."),
                u64::from(snapshot.holder == Some(class)),
            );
        }
        row(
            "throttle_store_lock_current_hold_us".to_owned(),
            "gauge",
            "Age in microseconds of the open engine store mutex hold (0 when free).".to_owned(),
            snapshot.current_hold_us,
        );
        out
    }
}

/// The engine store guard: records its hold when released. The release is
/// recorded in `drop` BEFORE the inner `MutexGuard` field unlocks, so the
/// next holder's acquisition is always recorded after this release.
struct TimedStoreGuard<'a> {
    /// `Some` until `Drop` releases it before signalling yielding lane-bus
    /// callers (BEY-7203).
    guard: Option<MutexGuard<'a, StateEngineStore>>,
    metrics: &'a StoreLockMetrics,
    class: StoreLockClass,
    acquired_us: u64,
    turn: &'a (Mutex<()>, Condvar),
    /// Registered priority waiters (BEY-7203): a release while any is
    /// registered hands the mutex off in arrival order instead of racing it.
    priority: &'a std::sync::atomic::AtomicUsize,
}

impl std::ops::Deref for TimedStoreGuard<'_> {
    type Target = StateEngineStore;
    fn deref(&self) -> &StateEngineStore {
        self.guard.as_ref().expect("held until drop")
    }
}

impl std::ops::DerefMut for TimedStoreGuard<'_> {
    fn deref_mut(&mut self) -> &mut StateEngineStore {
        self.guard.as_mut().expect("held until drop")
    }
}

impl Drop for TimedStoreGuard<'_> {
    fn drop(&mut self) {
        let released_us = self.metrics.now();
        self.metrics
            .record_released(self.class, self.acquired_us, released_us);
        // Release first, then signal under the turn lock so a yielding
        // lane-bus caller's re-check cannot miss this release. While a
        // priority waiter is registered the release is a FAIR hand-off: the
        // mutex goes to the first parked thread (a priority waiter, or the
        // one capped lane-bus caller allowed to park) and no running try_lock
        // can barge it (BEY-7203, 2026-11-04 burst recurrence).
        if let Some(guard) = self.guard.take() {
            if self.priority.load(Ordering::Acquire) > 0 {
                MutexGuard::unlock_fair(guard);
            } else {
                drop(guard);
            }
        }
        let _turn = self.turn.0.lock();
        self.turn.1.notify_all();
    }
}

/// The store-lock metrics of the host the serve composition root attached:
/// written ONLY by [`publish_store_lock_metrics`], which
/// `StateStore::attach_state_engine` calls after a successful reconcile (a
/// daemon attaches exactly one host). Opening a host never publishes, so a
/// second or test-instrumented host cannot replace the daemon's metrics.
/// Weak: the family disappears from `/metrics` when the attached host drops.
static PUBLISHED_LOCK_METRICS: Mutex<Weak<StoreLockMetrics>> = Mutex::new(Weak::new());

/// Make `host`'s store-lock metrics the ones `/metrics` renders. Called by
/// the composition root (`StateStore::attach_state_engine`) only.
pub fn publish_store_lock_metrics(host: &EngineHost) {
    *PUBLISHED_LOCK_METRICS.lock() = Arc::downgrade(host.store_lock_metrics());
}

/// The store-lock metrics `/metrics` renders, while the attached host lives.
pub fn published_store_lock_metrics() -> Option<Arc<StoreLockMetrics>> {
    PUBLISHED_LOCK_METRICS.lock().upgrade()
}

/// One committed account-key fact set handed back to the `StateStore` while
/// the engine store lock is held. `facts: None` means the key is masked (its
/// last lifecycle fold is an explicit removal), so the projection entry must
/// be dropped rather than updated.
#[derive(Clone, Debug)]
pub struct RefreshedFact {
    pub account: String,
    pub facts: Option<RateLimitInfo>,
}

/// One durable account key as seen at warm-load/reconciliation time.
#[derive(Clone, Debug)]
pub struct WarmEntry {
    pub label: String,
    pub account: String,
    /// `None` = masked (explicitly removed and not re-observed since).
    pub facts: Option<RateLimitInfo>,
    /// Newest window observation stamp — the reconciliation freshness input.
    pub newest_slot_stamp_ms: u64,
}

/// One observation ingest: the FINAL stored legacy record (post carry-forward,
/// post Codex-authority preservation) plus which window slots the incoming
/// transport structurally REPORTED. Only reported slots emit events — the
/// engine reducer's carry-forward of an omitted slot is the same retention the
/// legacy fold performs (0.3.2-A D4 slot semantics).
pub struct ObservationIngest<'a> {
    pub provider_label: &'a str,
    pub account: &'a str,
    pub record: &'a RateLimitInfo,
    pub reported_5h: bool,
    pub reported_7d: bool,
    /// DEF-572 edge-triggered bench/unbench transitions from the same fold.
    pub edges: &'a [ExhaustionEdge],
    /// The write path's one wall sample (clock as input; 0 falls back to the
    /// record stamp so an unevaluable clock still yields a valid event).
    pub ingest_wall_ms: u64,
}

/// The durable state-engine host: one per daemon, shared by every scoped
/// `StateStore` clone.
pub struct EngineHost {
    store: Mutex<StateEngineStore>,
    /// Wait/hold accounting for `store` (INT-11); every acquisition goes
    /// through [`Self::lock_store`] or [`Self::try_lock_store`].
    lock_metrics: Arc<StoreLockMetrics>,
    source: EventSource,
    /// Config-derived account -> pool/provider label (the same partition the
    /// serve pool split uses), so every scoped clone emits one stable
    /// canonical key per account regardless of which pool namespace wrote.
    labels: HashMap<String, String>,
    /// Latched on any engine write failure; decision reads then fall back to
    /// the retained legacy fold until restart.
    faulted: AtomicBool,
    /// Divergences observed by the twin-convergence comparability check.
    twin_divergences: AtomicU64,
    /// Decision snapshots served from the engine read projection. The
    /// positive marker the differential seam gate binds (DEF-607): a
    /// legacy-fallback run cannot masquerade as an engine-serving one.
    projection_reads: AtomicU64,
    /// The ported global work-rate bound for deferred (maintenance) folds.
    /// Synchronous ingest folds deliberately bypass it: decision equality
    /// requires the written key folded before the write returns.
    bucket: Mutex<GlobalWorkTokenBucket>,
    /// Callers of every class except [`StoreLockClass::LaneBus`] currently
    /// waiting for `store`. A lane-bus caller never touches the mutex while
    /// this is non-zero (BEY-7203): the QI-09 bound "a stream waits at most
    /// `cap + 1` lane-bus holds" assumed the mutex hands off in park order,
    /// which `parking_lot::Mutex` does not promise; on a loaded hosted
    /// runner an actuator ingest waited 684 ms behind a cap-2 gate of 40 ms
    /// holds. Priority is explicit now, not a property of the mutex.
    priority_waiters: std::sync::atomic::AtomicUsize,
    /// Wake-up for yielding lane-bus callers: signalled under its mutex
    /// after every store release and every priority-waiter departure, so a
    /// re-check and a wait cannot interleave with a lost signal.
    lane_bus_turn: (Mutex<()>, Condvar),
    /// Lane-bus callers that reached the yield cap and took the mutex anyway
    /// (the bus is bounded-starvable, never starved).
    lane_bus_yield_caps: AtomicU64,
    /// Lane-bus callers currently inside the yield wait (a proof seam).
    lane_bus_yielding: AtomicUsize,
    /// Whether a capped lane-bus caller is parked on the store mutex. At most
    /// ONE capped caller parks at a time; the rest keep waiting on the turn
    /// condvar, so the mutex's park queue never holds a capped burst ahead
    /// of a priority waiter (BEY-7203).
    lane_bus_capped_parked: std::sync::atomic::AtomicBool,
    /// The yield cap in milliseconds: [`LANE_BUS_YIELD_CAP`] in production;
    /// an instrumented host may widen it so a proof on a slow runner cannot
    /// cross it while establishing its seams.
    lane_bus_yield_cap_ms: AtomicU64,
}

impl EngineHost {
    /// Open (or create) the durable store and fold any backlog left by the
    /// previous incarnation so warm reads see fully-materialized state.
    /// `now_wall_ms`/`now_mono_ms` are clock inputs sampled by the caller.
    pub fn open(
        state_dir: &Path,
        labels: HashMap<String, String>,
        incarnation: String,
        binary_version: String,
        now_wall_ms: u64,
        now_mono_ms: u64,
    ) -> Result<Self, HostError> {
        Self::open_instrumented(
            state_dir,
            labels,
            incarnation,
            binary_version,
            now_wall_ms,
            now_mono_ms,
            Arc::new(StoreLockMetrics::monotonic()),
        )
    }

    /// [`Self::open`] with caller-supplied store-lock metrics (a test injects
    /// a manual [`StoreLockClock`] here). Opening never publishes the metrics
    /// to `/metrics`; only the composition root does
    /// ([`publish_store_lock_metrics`]).
    pub fn open_instrumented(
        state_dir: &Path,
        labels: HashMap<String, String>,
        incarnation: String,
        binary_version: String,
        now_wall_ms: u64,
        now_mono_ms: u64,
        lock_metrics: Arc<StoreLockMetrics>,
    ) -> Result<Self, HostError> {
        let path = super::state_engine_db_path(state_dir);
        let mut store = StateEngineStore::open(&path).map_err(HostError::Open)?;
        // Restart catch-up is bounded by the unfolded suffix: drain it now.
        let mut pages = 0u64;
        while run_one(&mut store, now_wall_ms.max(1))?.is_some() {
            pages += 1;
            if pages > INGEST_FOLD_PAGE_CAP {
                return Err(HostError::FoldBudgetExhausted { pages });
            }
        }
        Ok(Self {
            store: Mutex::new(store),
            lock_metrics,
            source: EventSource {
                role: ACTUATOR_EVENT_SOURCE_ROLE.to_owned(),
                incarnation,
                binary_version,
            },
            labels,
            faulted: AtomicBool::new(false),
            twin_divergences: AtomicU64::new(0),
            projection_reads: AtomicU64::new(0),
            bucket: Mutex::new(GlobalWorkTokenBucket::new(now_mono_ms)),
            priority_waiters: std::sync::atomic::AtomicUsize::new(0),
            lane_bus_turn: (Mutex::new(()), Condvar::new()),
            lane_bus_yield_caps: AtomicU64::new(0),
            lane_bus_yielding: AtomicUsize::new(0),
            lane_bus_yield_cap_ms: AtomicU64::new(LANE_BUS_YIELD_CAP.as_millis() as u64),
            lane_bus_capped_parked: std::sync::atomic::AtomicBool::new(false),
        })
    }

    /// Run `f` against the store under its mutex WITHOUT the fault latch:
    /// an error is returned to the caller and `faulted` is never set. The
    /// lane-messaging bus (engine migration 5 tables) uses only this seam, so
    /// a lane-bus failure cannot degrade actuator decision reads to the
    /// legacy fold. The closure must keep its work bounded: it holds the same
    /// lock as the actuator write path.
    pub fn with_store_unlatched<R>(
        &self,
        f: impl FnOnce(&mut StateEngineStore) -> rusqlite::Result<R>,
    ) -> Result<R, HostError> {
        let mut store = self.lock_store(StoreLockClass::LaneBus);
        f(&mut store).map_err(|error| HostError::Apply(ApplyError::Storage(error)))
    }

    /// The host's store-lock wait/hold accounting.
    pub fn store_lock_metrics(&self) -> &Arc<StoreLockMetrics> {
        &self.lock_metrics
    }

    /// Take the store mutex for `class`, recording the wait now and the hold
    /// when the guard drops. A [`StoreLockClass::LaneBus`] caller yields to
    /// every registered waiter of another class first (BEY-7203); every
    /// other class registers as a priority waiter while it waits.
    fn lock_store(&self, class: StoreLockClass) -> TimedStoreGuard<'_> {
        let wait_start_us = self.lock_metrics.now();
        let guard = if class == StoreLockClass::LaneBus {
            self.lock_store_yielding()
        } else {
            self.lock_store_priority()
        };
        let acquired_us = self.lock_metrics.now();
        self.lock_metrics
            .record_acquired(class, wait_start_us, acquired_us);
        TimedStoreGuard {
            guard: Some(guard),
            metrics: &self.lock_metrics,
            class,
            acquired_us,
            turn: &self.lane_bus_turn,
            priority: &self.priority_waiters,
        }
    }

    /// [`Self::lock_store`] waiting at most `wait`; an expired wait is
    /// recorded as a give-up (with the time it waited) and answers `None`.
    fn try_lock_store(
        &self,
        class: StoreLockClass,
        wait: std::time::Duration,
    ) -> Option<TimedStoreGuard<'_>> {
        let wait_start_us = self.lock_metrics.now();
        self.enter_priority_wait();
        let attempt = self.store.try_lock_for(wait);
        self.leave_priority_wait();
        let Some(guard) = attempt else {
            let gave_up_us = self.lock_metrics.now();
            self.lock_metrics
                .record_gave_up(class, wait_start_us, gave_up_us);
            return None;
        };
        let acquired_us = self.lock_metrics.now();
        self.lock_metrics
            .record_acquired(class, wait_start_us, acquired_us);
        Some(TimedStoreGuard {
            guard: Some(guard),
            metrics: &self.lock_metrics,
            class,
            acquired_us,
            turn: &self.lane_bus_turn,
            priority: &self.priority_waiters,
        })
    }

    /// The blocking acquisition of every class except lane bus: registered
    /// as a priority waiter for the duration of the wait.
    fn lock_store_priority(&self) -> MutexGuard<'_, StateEngineStore> {
        self.enter_priority_wait();
        let guard = self.store.lock();
        self.leave_priority_wait();
        guard
    }

    /// Register as a priority waiter UNDER the turn lock: a lane-bus caller
    /// checks the count and tries the store under that same lock, so a
    /// registration can never fall between its check and its try.
    fn enter_priority_wait(&self) {
        self.enter_priority_wait_observed(|| {});
    }

    // The observer runs at the actual registration boundary. Production
    // supplies a no-op; the exclusion detector needs no assumed schedule.
    fn enter_priority_wait_observed(&self, registered: impl FnOnce()) {
        let _turn = self.lane_bus_turn.0.lock();
        self.priority_waiters.fetch_add(1, Ordering::AcqRel);
        registered();
    }

    fn leave_priority_wait(&self) {
        let _turn = self.lane_bus_turn.0.lock();
        if self.priority_waiters.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.lane_bus_turn.1.notify_all();
        }
    }

    /// The lane-bus acquisition: never park inside the store mutex while a
    /// priority waiter is registered or the mutex is held; wait on the turn
    /// condvar instead and re-check on every release and every priority
    /// departure. Past [`LANE_BUS_YIELD_CAP`] the caller takes the mutex
    /// regardless of priority waiters so a continuous priority stream
    /// bounds, never starves, the bus — but at most ONE capped caller at a
    /// time parks on the mutex (`lane_bus_capped_parked`); the others keep
    /// waiting on the turn condvar. A capped burst therefore never forms a
    /// queue on the mutex ahead of a priority waiter: with the fair hand-off
    /// in [`TimedStoreGuard`]'s drop, a priority waiter waits behind at most
    /// one capped hold. This hardens the adversarial uncapped-caller shape
    /// under BEY-7203; the production gate admits only two lane-bus callers,
    /// so it does not attribute the hosted 731 ms wait to such a queue.
    fn lock_store_yielding(&self) -> MutexGuard<'_, StateEngineStore> {
        let cap =
            std::time::Duration::from_millis(self.lane_bus_yield_cap_ms.load(Ordering::Relaxed));
        let deadline = std::time::Instant::now() + cap;
        // The check and the try happen under the turn lock, the same lock
        // priority registration and departure and every store release
        // signal under, so no registration can fall between them and no
        // signal can fall between a failed try and the wait.
        let mut turn = self.lane_bus_turn.0.lock();
        loop {
            if self.priority_waiters.load(Ordering::Acquire) == 0 {
                if let Some(guard) = self.store.try_lock() {
                    return guard;
                }
            }
            let now = std::time::Instant::now();
            if now >= deadline {
                if !self.lane_bus_capped_parked.swap(true, Ordering::AcqRel) {
                    drop(turn);
                    self.lane_bus_yield_caps.fetch_add(1, Ordering::Relaxed);
                    let guard = self.store.lock();
                    // The slot frees here; the next release's signal (this
                    // caller's own, at the latest) wakes the other capped
                    // callers to contend for it.
                    self.lane_bus_capped_parked.store(false, Ordering::Release);
                    return guard;
                }
                // Another capped caller is parked: wait for the next release
                // signal rather than queueing on the mutex behind it.
                self.lane_bus_yielding.fetch_add(1, Ordering::AcqRel);
                self.lane_bus_turn.1.wait(&mut turn);
                self.lane_bus_yielding.fetch_sub(1, Ordering::AcqRel);
                continue;
            }
            self.lane_bus_yielding.fetch_add(1, Ordering::AcqRel);
            self.lane_bus_turn.1.wait_for(&mut turn, deadline - now);
            self.lane_bus_yielding.fetch_sub(1, Ordering::AcqRel);
        }
    }

    /// Callers of a non-lane-bus class registered as waiting for the store.
    pub fn priority_waiters(&self) -> usize {
        self.priority_waiters.load(Ordering::Acquire)
    }

    /// Lane-bus callers currently parked in the yield wait.
    pub fn lane_bus_yielding(&self) -> usize {
        self.lane_bus_yielding.load(Ordering::Acquire)
    }

    /// Widen or narrow the lane-bus yield cap (proofs only; production keeps
    /// [`LANE_BUS_YIELD_CAP`]).
    #[cfg(test)]
    fn set_lane_bus_yield_cap(&self, cap: std::time::Duration) {
        self.lane_bus_yield_cap_ms
            .store(cap.as_millis() as u64, Ordering::Relaxed);
    }

    /// How often a lane-bus caller exhausted [`LANE_BUS_YIELD_CAP`] and took
    /// the store mutex while priority waiters were still registered.
    pub fn lane_bus_yield_caps(&self) -> u64 {
        self.lane_bus_yield_caps.load(Ordering::Relaxed)
    }

    pub fn faulted(&self) -> bool {
        self.faulted.load(Ordering::Acquire)
    }

    /// [`Self::with_store_unlatched`] for a SERVE-PATH caller (lane-bus turn
    /// delivery, Lanes W15 T3): waits at most `wait` for the store mutex and
    /// answers `Ok(None)` when it stays held longer, so a model request never
    /// parks a runtime worker behind control-plane store work (an inbox
    /// census or eviction page). Never sets `faulted`.
    pub fn try_with_store_unlatched<R>(
        &self,
        wait: std::time::Duration,
        f: impl FnOnce(&mut StateEngineStore) -> rusqlite::Result<R>,
    ) -> Result<Option<R>, HostError> {
        let Some(mut store) = self.try_lock_store(StoreLockClass::LaneBusServe, wait) else {
            return Ok(None);
        };
        f(&mut store)
            .map(Some)
            .map_err(|error| HostError::Apply(ApplyError::Storage(error)))
    }

    /// Latch the fail-safe degrade: reads fall back to the legacy twin.
    pub fn latch_fault(&self, context: &str, error: &HostError) {
        self.faulted.store(true, Ordering::Release);
        tracing::warn!(
            %error,
            context,
            "state engine faulted; decision reads fell back to the legacy fold until restart"
        );
    }

    pub fn note_twin_divergences(&self, count: u64) {
        self.twin_divergences.fetch_add(count, Ordering::Relaxed);
    }

    pub fn twin_divergences(&self) -> u64 {
        self.twin_divergences.load(Ordering::Relaxed)
    }

    /// Record that one decision snapshot sourced its window facts from the
    /// engine read projection (called by `routing_snapshot_with` exactly when
    /// it selects the projection as the source map).
    pub fn note_projection_read(&self) {
        self.projection_reads.fetch_add(1, Ordering::Relaxed);
    }

    /// Cumulative decision snapshots served from the engine projection since
    /// attach.
    pub fn projection_reads(&self) -> u64 {
        self.projection_reads.load(Ordering::Relaxed)
    }

    /// The stable provider label for an account: the config partition first,
    /// then the writing store's pool namespace for accounts (aliases) that are
    /// not in the config account set.
    pub fn label_for(&self, account: &str, fallback_namespace: &str) -> String {
        self.labels
            .get(account)
            .cloned()
            .unwrap_or_else(|| fallback_namespace.to_owned())
    }

    /// Ingest one provider observation synchronously: emit the reported-slot
    /// events (+ bench edges), fold the affected key to idle, and hand every
    /// refolded account key's COMMITTED facts to `finish` while the store lock
    /// is held. The caller updates its legacy twin and read projection inside
    /// `finish`, which is what keeps the two substrates ordered identically.
    pub fn ingest_observation(
        &self,
        ingest: ObservationIngest<'_>,
        finish: impl FnOnce(&[RefreshedFact]),
    ) -> Result<(), HostError> {
        let mut store = self.lock_store(StoreLockClass::ActuatorIngest);
        let ingest_wall_ms = ingest.ingest_wall_ms.max(ingest.record.updated_ms).max(1);
        let key = account_key(ingest.provider_label, ingest.account);

        // Reported slots only: mask the record down to what the transport
        // actually sent, then reuse the PROVEN slot mapping (never a parallel
        // payload builder).
        let mut masked = ingest.record.clone();
        if !ingest.reported_5h {
            masked.utilization_5h = None;
            masked.reset_5h = None;
            masked.status_5h = None;
            masked.window_5h_updated_ms = None;
        }
        if !ingest.reported_7d {
            masked.utilization_7d = None;
            masked.reset_7d = None;
            masked.status_7d = None;
            masked.window_7d_updated_ms = None;
        }
        let mut receipts: Vec<ReduceReceipt> = Vec::new();
        for payload in provider_window_payloads(ingest.provider_label, ingest.account, &masked) {
            let stamp = payload.observed_wall_ms;
            self.apply_payload(
                &mut store,
                EnginePayload::ProviderObservation(payload),
                key.clone(),
                stamp,
                ingest_wall_ms,
            )?;
        }
        for edge in ingest.edges {
            let payload = match edge {
                ExhaustionEdge::Benched { window, reset_secs } => BenchEdgePayload {
                    account: ingest.account.to_owned(),
                    provider: ingest.provider_label.to_owned(),
                    family: None,
                    window: window_kind(window)?,
                    edge: BenchEdgeKind::Benched,
                    reset_wall_ms: (*reset_secs > 0).then(|| reset_secs.saturating_mul(1_000)),
                },
                ExhaustionEdge::Unbenched { window } => BenchEdgePayload {
                    account: ingest.account.to_owned(),
                    provider: ingest.provider_label.to_owned(),
                    family: None,
                    window: window_kind(window)?,
                    edge: BenchEdgeKind::Unbenched,
                    reset_wall_ms: None,
                },
            };
            self.apply_payload(
                &mut store,
                EnginePayload::BenchEdge(payload),
                key.clone(),
                ingest_wall_ms,
                ingest_wall_ms,
            )?;
        }
        receipts.extend(self.fold_key_to_idle(&mut store, &key.canonical_id, ingest_wall_ms)?);

        // A previously-removed account that is observed again is live again:
        // re-add it so the warm-load mask cannot hide fresh evidence. The
        // mask was a durable removal — the legacy fold DELETED the record —
        // so any window slot this re-adding observation does NOT report gets
        // an explicit EMPTY replacing observation first (DEF-605): without
        // it, the reducer's slot carry-forward would resurrect PRE-CLEAR
        // facts across the lifecycle mask into the decision projection while
        // the legacy twin holds no evidence for that slot at all. This is a
        // deliberate deviation from `provider_window_payloads` (which cannot
        // express slot absence, by design — carry-forward IS its contract for
        // live keys); it is documented in
        // `docs/design/decisions/state-engine-store.md`.
        if let Some(state) = self.read_state(&mut store, &key.canonical_id)? {
            if masked_state(&state) {
                let slot_absent = |util: Option<f64>, reset: Option<u64>, status: Option<&str>| {
                    util.is_none() && reset.is_none() && status.is_none()
                };
                let mut empty_slots: Vec<WindowKind> = Vec::new();
                if slot_absent(
                    masked.utilization_5h,
                    masked.reset_5h,
                    masked.status_5h.as_deref(),
                ) {
                    empty_slots.push(WindowKind::FiveHour);
                }
                if slot_absent(
                    masked.utilization_7d,
                    masked.reset_7d,
                    masked.status_7d.as_deref(),
                ) {
                    empty_slots.push(WindowKind::SevenDay);
                }
                for window in empty_slots {
                    self.apply_payload(
                        &mut store,
                        EnginePayload::ProviderObservation(ProviderObservationPayload {
                            account: ingest.account.to_owned(),
                            provider: ingest.provider_label.to_owned(),
                            window,
                            utilization: None,
                            reset_wall_ms: None,
                            status: WindowStatus::Unknown,
                            quota_units: ObservedU64::uninspected(),
                            observed_wall_ms: ingest_wall_ms,
                        }),
                        key.clone(),
                        ingest_wall_ms,
                        ingest_wall_ms,
                    )?;
                }
                self.apply_payload(
                    &mut store,
                    EnginePayload::AccountLifecycle(AccountLifecyclePayload {
                        account: ingest.account.to_owned(),
                        provider: ingest.provider_label.to_owned(),
                        change: AccountChange::Added,
                    }),
                    key.clone(),
                    ingest_wall_ms,
                    ingest_wall_ms,
                )?;
                receipts.extend(self.fold_key_to_idle(
                    &mut store,
                    &key.canonical_id,
                    ingest_wall_ms,
                )?);
            }
        }

        let refreshed = self.refreshed_from_receipts(&mut store, &receipts)?;
        finish(&refreshed);
        Ok(())
    }

    /// Ingest one explicit rate-limit clear as an account removal: the key's
    /// facts are masked out of the read projection and stay masked across
    /// restarts until the account is observed again.
    pub fn ingest_removal(
        &self,
        provider_label: &str,
        account: &str,
        ingest_wall_ms: u64,
        finish: impl FnOnce(&[RefreshedFact]),
    ) -> Result<(), HostError> {
        let mut store = self.lock_store(StoreLockClass::ActuatorIngest);
        let ingest_wall_ms = ingest_wall_ms.max(1);
        let key = account_key(provider_label, account);
        self.apply_payload(
            &mut store,
            EnginePayload::AccountLifecycle(AccountLifecyclePayload {
                account: account.to_owned(),
                provider: provider_label.to_owned(),
                change: AccountChange::Removed,
            }),
            key.clone(),
            ingest_wall_ms,
            ingest_wall_ms,
        )?;
        let receipts = self.fold_key_to_idle(&mut store, &key.canonical_id, ingest_wall_ms)?;
        let refreshed = self.refreshed_from_receipts(&mut store, &receipts)?;
        finish(&refreshed);
        Ok(())
    }

    /// Every durable account key with its committed facts and mask state —
    /// the warm-load/reconciliation input. One bounded pass over the
    /// materialized rows (never the event history).
    pub fn warm_snapshot(&self) -> Result<Vec<WarmEntry>, HostError> {
        let store = self.lock_store(StoreLockClass::WarmLoad);
        let rows = store.reducer_state_rows()?;
        let mut entries = Vec::new();
        for ((kind, canonical_id), (_sha, bytes)) in rows {
            if kind != ACCOUNT_KEY_KIND {
                continue;
            }
            let state: KeyedReducerState = serde_json::from_slice(&bytes)
                .map_err(|_| HostError::Corrupt("engine_reducer_states.state_bytes"))?;
            if state.reducer_kind != kind || state.canonical_id != canonical_id {
                return Err(HostError::Corrupt("engine_reducer_states identity"));
            }
            let Some((label, account)) = canonical_id.split_once('/') else {
                return Err(HostError::Corrupt("account canonical_id shape"));
            };
            let newest_slot_stamp_ms = state
                .window_5h
                .observed_wall_ms
                .max(state.window_7d.observed_wall_ms);
            let facts = (!masked_state(&state)).then(|| state.as_rate_limit_info());
            entries.push(WarmEntry {
                label: label.to_owned(),
                account: account.to_owned(),
                facts,
                newest_slot_stamp_ms,
            });
        }
        Ok(entries)
    }

    /// One maintenance pass: fire due timers, drain dirty pages under the
    /// global work bucket, and (each production cycle) run bounded retention.
    /// Committed facts for every refolded account key reach `finish` under
    /// the store lock, exactly like the ingest path.
    pub fn maintenance(
        &self,
        now_wall_ms: u64,
        now_mono_ms: u64,
        retention_due: bool,
        finish: impl FnOnce(&[RefreshedFact]),
    ) -> Result<(), HostError> {
        let mut store = self.lock_store(StoreLockClass::Maintenance);
        let now_wall_ms = now_wall_ms.max(1);
        let mut fired = 0u64;
        while timers::fire_one(
            &mut store,
            now_wall_ms,
            &self.source.incarnation,
            &self.source.binary_version,
        )
        .map_err(HostError::Timer)?
        .is_some()
        {
            fired += 1;
            if fired >= TIMER_FIRE_TICK_CAP {
                break;
            }
        }
        let mut receipts = Vec::new();
        {
            let mut bucket = self.bucket.lock();
            while bucket.take(now_mono_ms) {
                match run_one(&mut store, now_wall_ms)? {
                    None => break,
                    Some(receipt) => receipts.push(receipt),
                }
            }
        }
        if retention_due {
            timers::run_retention(
                &mut store,
                now_wall_ms,
                ENGINE_RETENTION_HORIZON_MS,
                ENGINE_RETENTION_MAX_ROWS,
            )
            .map_err(HostError::Retention)?;
        }
        let refreshed = self.refreshed_from_receipts(&mut store, &receipts)?;
        finish(&refreshed);
        Ok(())
    }

    // -- internals ----------------------------------------------------------

    /// Build, sequence, and apply one event under the held store lock. The
    /// durable per-source sequence continues monotonically; the counter only
    /// advances when the store accepted the event, so a refused apply cannot
    /// burn a sequence into a permanent quarantine gap.
    fn apply_payload(
        &self,
        store: &mut StateEngineStore,
        payload: EnginePayload,
        key: super::events::AffectedKey,
        event_wall_ms: u64,
        ingest_wall_ms: u64,
    ) -> Result<(), HostError> {
        let next_sequence = store
            .highest_seen_sequence(&self.source.role, &self.source.incarnation)?
            .checked_add(1)
            .ok_or(HostError::Corrupt("actuator source sequence overflow"))?;
        let event = EngineEvent::new(
            self.source.clone(),
            next_sequence,
            EventTimes {
                event_wall_ms: Some(event_wall_ms.max(1)),
                event_mono_ms: None,
                ingest_wall_ms: ingest_wall_ms.max(1),
            },
            vec![key],
            payload,
        )?;
        store.apply(&event)?;
        Ok(())
    }

    /// Fold pages until the named key has no pending work (other keys' older
    /// pages fold first — the queue is globally oldest-first by design).
    fn fold_key_to_idle(
        &self,
        store: &mut StateEngineStore,
        canonical_id: &str,
        now_wall_ms: u64,
    ) -> Result<Vec<ReduceReceipt>, HostError> {
        let mut receipts = Vec::new();
        let mut pages = 0u64;
        loop {
            match run_one(store, now_wall_ms)? {
                None => break,
                Some(receipt) => {
                    let done =
                        receipt.canonical_id == canonical_id && receipt.remaining_pending == 0;
                    receipts.push(receipt);
                    if done {
                        break;
                    }
                }
            }
            pages += 1;
            if pages > INGEST_FOLD_PAGE_CAP {
                return Err(HostError::FoldBudgetExhausted { pages });
            }
        }
        Ok(receipts)
    }

    /// Read back the committed state for every distinct account key named in
    /// the fold receipts (bounded per-key indexed reads, B2b decode
    /// discipline).
    fn refreshed_from_receipts(
        &self,
        store: &mut StateEngineStore,
        receipts: &[ReduceReceipt],
    ) -> Result<Vec<RefreshedFact>, HostError> {
        let mut seen: Vec<(String, String)> = Vec::new();
        for receipt in receipts {
            if receipt.reducer_kind != ACCOUNT_KEY_KIND {
                continue;
            }
            let pair = (receipt.reducer_kind.clone(), receipt.canonical_id.clone());
            if !seen.contains(&pair) {
                seen.push(pair);
            }
        }
        let mut refreshed = Vec::new();
        for (_, canonical_id) in seen {
            let Some(state) = self.read_state(store, &canonical_id)? else {
                continue;
            };
            let Some((_, account)) = canonical_id.split_once('/') else {
                return Err(HostError::Corrupt("account canonical_id shape"));
            };
            let facts = (!masked_state(&state)).then(|| state.as_rate_limit_info());
            refreshed.push(RefreshedFact {
                account: account.to_owned(),
                facts,
            });
        }
        Ok(refreshed)
    }

    fn read_state(
        &self,
        store: &mut StateEngineStore,
        canonical_id: &str,
    ) -> Result<Option<KeyedReducerState>, HostError> {
        Ok(store.reducer_state(ACCOUNT_KEY_KIND, canonical_id)?)
    }
}

/// One page of accepted engine events for an external consumer, read under
/// the store lock in ONE scope with the two watermarks that make a loss
/// visible.
///
/// `cursor` is the consumer's durable position BEFORE this page;
/// `pruned_through` is the retention watermark at the same instant. A
/// consumer whose `cursor < pruned_through` has lost `cursor+1 ..=
/// pruned_through` and must say so (the `export-gap` event of analytics
/// design D6) rather than skip silently. Reading the two separately could
/// observe a retention cycle between them and under- or over-state the gap,
/// which is why they arrive together.
#[derive(Clone, Debug)]
pub struct ExportPage {
    /// The consumer's durable cursor as read for this page.
    pub cursor: u64,
    /// The retention watermark as read for this page.
    pub pruned_through: u64,
    /// Accepted events strictly above `cursor`, in acceptance order, at most
    /// `limit` (itself clamped by the store to `FLEET_EXPORT_PAGE_MAX`).
    pub events: Vec<(u64, EngineEvent)>,
}

impl EngineHost {
    /// Read one [`ExportPage`] for `consumer`.
    ///
    /// This and [`Self::advance_export_cursor`] are the ONLY store exposure
    /// an external consumer gets: the `store` mutex stays private, and both
    /// take it for the whole read/write so no caller can interleave a
    /// retention cycle between the cursor, the watermark and the page.
    ///
    /// Inert on this tree — no root-crate caller. Driver: the RC agent's
    /// `fleet_export::FleetExporter` (W2), armed only under
    /// `[agent.usage_producer] enabled = true`.
    pub fn export_page(&self, consumer: &str, limit: usize) -> Result<ExportPage, HostError> {
        let store = self.lock_store(StoreLockClass::Export);
        let cursor = store.consumer_cursor(consumer)?;
        let pruned_through = store.retention_pruned_through()?;
        let events = store.accepted_events_after(cursor.max(pruned_through), limit)?;
        Ok(ExportPage {
            cursor,
            pruned_through,
            events,
        })
    }

    /// Advance `consumer`'s durable cursor (monotonic MAX-upsert). Called
    /// only after the consumer has durably accepted the page — for the fleet
    /// exporter, only after a 2xx from the platform.
    pub fn advance_export_cursor(&self, consumer: &str, ordinal: u64) -> Result<(), HostError> {
        let mut store = self.lock_store(StoreLockClass::Export);
        store.advance_consumer_cursor(consumer, ordinal)?;
        Ok(())
    }
}

/// A key whose LAST lifecycle fold is an explicit removal (and that has not
/// been re-added by a later observation) is masked out of decision reads.
/// Keys that never saw a lifecycle event (`lifecycle_transitions == 0`) are
/// live by construction.
fn masked_state(state: &KeyedReducerState) -> bool {
    !state.present && state.lifecycle_transitions > 0
}

fn window_kind(label: &str) -> Result<WindowKind, HostError> {
    match label {
        "5h" => Ok(WindowKind::FiveHour),
        "7d" => Ok(WindowKind::SevenDay),
        _ => Err(HostError::Corrupt("exhaustion edge window label")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_engine::store::{FLEET_EXPORT_CONSUMER, FLEET_EXPORT_PAGE_MAX};

    fn host(dir: &std::path::Path) -> EngineHost {
        EngineHost::open(
            dir,
            std::collections::HashMap::new(),
            "export-page-incarnation-1".to_owned(),
            "test".to_owned(),
            1_000_000,
            0,
        )
        .expect("engine host opens")
    }

    #[test]
    fn export_page_reports_pruned_through_so_a_gap_is_visible() {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = host(dir.path());

        // Plant accepted events through the production ingest path.
        for slot in 1..=40u64 {
            host.ingest_observation(
                ObservationIngest {
                    provider_label: "claude",
                    account: "acct-a",
                    record: &crate::state::RateLimitInfo {
                        utilization_5h: Some(
                            f64::from(u32::try_from(slot).expect("small")) / 100.0,
                        ),
                        status_5h: Some("allowed".to_owned()),
                        updated_ms: 1_000_000 + slot,
                        ..Default::default()
                    },
                    reported_5h: true,
                    reported_7d: false,
                    edges: &[],
                    ingest_wall_ms: 1_000_000 + slot,
                },
                |_| {},
            )
            .expect("observation ingests");
        }

        let before = host
            .export_page(FLEET_EXPORT_CONSUMER, FLEET_EXPORT_PAGE_MAX)
            .expect("page reads");
        assert_eq!(before.cursor, 0, "a consumer never seen sits at 0");
        assert_eq!(
            before.pruned_through, 0,
            "nothing has been pruned before retention runs"
        );
        assert!(
            !before.events.is_empty(),
            "the accepted prefix is exportable"
        );

        // The exporter settles only the first ordinal, then retention runs
        // past it. Clocks are inputs (A11): `now` is a literal one retention
        // horizon beyond the planted events, so every accepted event but the
        // consumption floor is outside the window.
        host.advance_export_cursor(FLEET_EXPORT_CONSUMER, 1)
            .expect("cursor advances");
        let after_horizon = 1_000_000 + ENGINE_RETENTION_HORIZON_MS + 100_000;
        // Drain the REQUIRED consumer first, so the export cursor is the only
        // lag retention could have followed.
        for tick in 1..=8u64 {
            host.maintenance(after_horizon, tick * 1_000, false, |_| {})
                .expect("maintenance drains the dirty queue");
        }
        host.maintenance(after_horizon, 9_000, true, |_| {})
            .expect("maintenance with retention");

        let after = host
            .export_page(FLEET_EXPORT_CONSUMER, FLEET_EXPORT_PAGE_MAX)
            .expect("page reads after retention");
        assert_eq!(after.cursor, 1, "the durable cursor is unchanged");
        assert!(
            after.pruned_through > after.cursor,
            "retention passed the lagging cursor, so the page must report the \
             gap: cursor {} pruned_through {}",
            after.cursor,
            after.pruned_through
        );
        // And the page itself resumes ABOVE the watermark — the pruned range
        // is gone, never silently re-read as if it had been exported.
        if let Some((first, _)) = after.events.first() {
            assert!(
                *first > after.pruned_through,
                "the page resumes above the retention watermark (first {first}, \
                 pruned_through {})",
                after.pruned_through
            );
        }
    }

    /// A manual instrumentation clock for the store-lock tests.
    fn manual_clock() -> (Arc<AtomicU64>, StoreLockClock) {
        let now = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&now);
        (now, Arc::new(move || read.load(Ordering::SeqCst)))
    }

    #[test]
    fn store_lock_metrics_attribute_wait_and_hold_per_class_and_render_each_series_once() {
        let (now, clock) = manual_clock();
        let metrics = StoreLockMetrics::new(clock);
        // A 30 ms lane-bus hold that made an actuator ingest wait 25 ms.
        metrics.record_acquired(StoreLockClass::LaneBus, 0, 0);
        now.store(30_000, Ordering::SeqCst);
        let open = metrics.snapshot();
        assert_eq!(open.holder, Some(StoreLockClass::LaneBus));
        assert_eq!(open.current_hold_us, 30_000, "an open hold is visible");
        metrics.record_released(StoreLockClass::LaneBus, 0, 30_000);
        metrics.record_acquired(StoreLockClass::ActuatorIngest, 5_000, 30_000);
        metrics.record_released(StoreLockClass::ActuatorIngest, 30_000, 30_100);
        // A serve-path bounded wait that expired after 5 ms.
        metrics.record_gave_up(StoreLockClass::LaneBusServe, 30_100, 35_100);
        let snapshot = metrics.snapshot();
        assert_eq!(snapshot.holder, None);
        assert_eq!(snapshot.current_hold_us, 0);
        let lane_bus = snapshot.class(StoreLockClass::LaneBus);
        assert_eq!(
            (
                lane_bus.acquisitions,
                lane_bus.hold_us_max,
                lane_bus.slow_holds
            ),
            (1, 30_000, 1)
        );
        assert_eq!((lane_bus.wait_us_max, lane_bus.slow_waits), (0, 0));
        let ingest = snapshot.class(StoreLockClass::ActuatorIngest);
        assert_eq!(
            (ingest.acquisitions, ingest.wait_us_total, ingest.slow_waits),
            (1, 25_000, 1)
        );
        assert_eq!((ingest.hold_us_total, ingest.slow_holds), (100, 0));
        let serve = snapshot.class(StoreLockClass::LaneBusServe);
        assert_eq!((serve.gave_up, serve.acquisitions), (1, 0));
        assert_eq!(
            (serve.wait_us_total, serve.wait_us_max, serve.slow_waits),
            (5_000, 5_000, 0),
            "a give-up's wait is wait time"
        );
        let text = metrics.render(true);
        for line in [
            "throttle_store_lock_lane_bus_hold_us_max 30000\n",
            "throttle_store_lock_actuator_ingest_wait_us_total 25000\n",
            "throttle_store_lock_lane_bus_serve_gave_up_total 1\n",
            "throttle_store_lock_lane_bus_serve_wait_us_total 5000\n",
            "throttle_store_lock_current_hold_us 0\n",
        ] {
            assert!(text.contains(line), "missing {line:?}");
        }
        let types: Vec<&str> = text
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .collect();
        assert_eq!(types.len(), StoreLockClass::ALL.len() * 9 + 1);
        for name in &types {
            assert_eq!(
                text.matches(&format!("# TYPE {name}\n")).count(),
                1,
                "{name}"
            );
        }
        assert!(!metrics.render(false).contains("# HELP"));
    }

    #[test]
    fn every_store_acquisition_is_recorded_under_its_own_class() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_now, clock) = manual_clock();
        let host = EngineHost::open_instrumented(
            dir.path(),
            std::collections::HashMap::new(),
            "store-lock-classes".to_owned(),
            "test".to_owned(),
            1_000_000,
            0,
            Arc::new(StoreLockMetrics::new(clock)),
        )
        .expect("engine host opens");
        let acquisitions = |class| {
            host.store_lock_metrics()
                .snapshot()
                .class(class)
                .acquisitions
        };
        host.with_store_unlatched(|_| Ok(())).expect("lane bus");
        assert_eq!(acquisitions(StoreLockClass::LaneBus), 1);
        host.try_with_store_unlatched(std::time::Duration::from_millis(5), |_| Ok(()))
            .expect("serve path")
            .expect("uncontended");
        assert_eq!(acquisitions(StoreLockClass::LaneBusServe), 1);
        host.ingest_removal("claude", "acct-a", 1_000_001, |_| {})
            .expect("removal");
        assert_eq!(acquisitions(StoreLockClass::ActuatorIngest), 1);
        host.warm_snapshot().expect("warm");
        assert_eq!(acquisitions(StoreLockClass::WarmLoad), 1);
        host.maintenance(1_000_002, 1, false, |_| {})
            .expect("maintenance");
        assert_eq!(acquisitions(StoreLockClass::Maintenance), 1);
        host.export_page(FLEET_EXPORT_CONSUMER, 1).expect("export");
        host.advance_export_cursor(FLEET_EXPORT_CONSUMER, 0)
            .expect("cursor");
        assert_eq!(acquisitions(StoreLockClass::Export), 2);
        // A held mutex turns the serve path into a recorded give-up.
        host.with_store_unlatched(|_| {
            assert!(host
                .try_with_store_unlatched(std::time::Duration::from_millis(5), |_| Ok(()))
                .expect("bounded")
                .is_none());
            Ok(())
        })
        .expect("held");
        let snapshot = host.store_lock_metrics().snapshot();
        assert_eq!(snapshot.class(StoreLockClass::LaneBusServe).gave_up, 1);
        assert_eq!(snapshot.class(StoreLockClass::LaneBus).acquisitions, 2);
    }

    /// Spin on a real seam until `ready`, bounded; a proof never sleeps for
    /// an assumed schedule.
    fn wait_seam(what: &str, ready: impl Fn() -> bool) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready() {
            assert!(
                std::time::Instant::now() < deadline,
                "seam `{what}` not reached within 10 s"
            );
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    fn priority_proof_host(label: &str) -> Arc<EngineHost> {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = EngineHost::open_instrumented(
            dir.path(),
            std::collections::HashMap::new(),
            label.to_owned(),
            "test".to_owned(),
            1_000_000,
            0,
            Arc::new(StoreLockMetrics::monotonic()),
        )
        .expect("engine host opens");
        // A proof establishes its seams at scheduler pace; the production
        // cap must not fire while it does.
        host.set_lane_bus_yield_cap(std::time::Duration::from_secs(30));
        // Keep the temp dir alive for the host's lifetime.
        std::mem::forget(dir);
        Arc::new(host)
    }

    /// BEY-7203: registration excludes the bus's check/try critical section.
    /// The existing held-store ordering test cannot detect removal of just
    /// the registration turn lock: it releases the store after registration.
    #[test]
    fn priority_registration_excludes_a_lane_bus_turn_at_the_count_change() {
        let dir = tempfile::tempdir().expect("tempdir");
        let host = host(dir.path());
        assert_eq!(host.priority_waiters(), 0);
        assert!(host.lane_bus_turn.0.try_lock().is_some());
        let mut observed = false;
        host.enter_priority_wait_observed(|| {
            observed = true;
            assert_eq!(host.priority_waiters(), 1);
            assert!(
                host.lane_bus_turn.0.try_lock().is_none(),
                "registration must exclude the lane-bus check/try critical section"
            );
        });
        assert!(observed, "the real registration boundary was observed");
        assert!(host.lane_bus_turn.0.try_lock().is_some());
        host.leave_priority_wait();
        assert_eq!(host.priority_waiters(), 0);
    }

    /// BEY-7203, the interleaving the review named: a lane-bus caller asks
    /// for the store while it is held and reads zero priority waiters; an
    /// actuator ingest then registers and waits behind the same holder; the
    /// holder releases. The ingest must acquire first. Every step waits on
    /// the real seam (holder class, yield count, registration count), never
    /// on a sleep, and the holder releases only once both are established.
    /// On the unrepaired host the earlier-parked lane-bus caller won.
    #[test]
    fn a_registered_actuator_ingest_outranks_a_lane_bus_caller_that_read_zero_first() {
        let host = priority_proof_host("store-lock-priority");
        let order: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let release = Arc::new(AtomicBool::new(false));
        let (holder_host, holder_release) = (Arc::clone(&host), Arc::clone(&release));
        let holder = std::thread::spawn(move || {
            holder_host
                .with_store_unlatched(|_| {
                    while !holder_release.load(Ordering::Acquire) {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Ok(())
                })
                .expect("holder");
        });
        wait_seam("holder owns the store", || {
            host.store_lock_metrics().snapshot().holder == Some(StoreLockClass::LaneBus)
        });
        let (bus_host, bus_order) = (Arc::clone(&host), Arc::clone(&order));
        let lane_bus = std::thread::spawn(move || {
            bus_host
                .with_store_unlatched(|_| {
                    bus_order.lock().push("lane_bus");
                    Ok(())
                })
                .expect("lane bus");
        });
        // The bus read zero priority waiters, found the store held, and is
        // parked in the yield wait.
        wait_seam("lane-bus caller is yielding", || {
            host.lane_bus_yielding() == 1
        });
        assert_eq!(host.priority_waiters(), 0);
        let (ingest_host, ingest_order) = (Arc::clone(&host), Arc::clone(&order));
        let ingest = std::thread::spawn(move || {
            let guard = ingest_host.lock_store(StoreLockClass::ActuatorIngest);
            ingest_order.lock().push("ingest");
            drop(guard);
        });
        // The ingest is registered (under the turn lock) and waiting.
        wait_seam("ingest registered", || host.priority_waiters() == 1);
        assert_eq!(host.lane_bus_yielding(), 1, "the bus is still yielding");
        release.store(true, Ordering::Release);
        holder.join().expect("holder thread");
        ingest.join().expect("ingest thread");
        lane_bus.join().expect("lane-bus thread");
        assert_eq!(
            *order.lock(),
            vec!["ingest", "lane_bus"],
            "the registered ingest outranks the lane-bus caller that read zero first"
        );
        assert_eq!(host.lane_bus_yield_caps(), 0, "no yield cap was needed");
        assert_eq!(host.priority_waiters(), 0);
        assert_eq!(host.lane_bus_yielding(), 0);
        let snapshot = host.store_lock_metrics().snapshot();
        assert_eq!(
            snapshot.class(StoreLockClass::ActuatorIngest).acquisitions,
            1
        );
        assert_eq!(snapshot.class(StoreLockClass::LaneBus).acquisitions, 2);
        assert_eq!(snapshot.holder, None);
    }

    /// Control: with no priority waiter, a yielding lane-bus caller takes the
    /// store as soon as the holder releases (the yield is not a delay).
    #[test]
    fn a_yielding_lane_bus_caller_acquires_on_release_when_nobody_outranks_it() {
        let host = priority_proof_host("store-lock-control");
        let release = Arc::new(AtomicBool::new(false));
        let (holder_host, holder_release) = (Arc::clone(&host), Arc::clone(&release));
        let holder = std::thread::spawn(move || {
            holder_host
                .with_store_unlatched(|_| {
                    while !holder_release.load(Ordering::Acquire) {
                        std::thread::sleep(std::time::Duration::from_millis(1));
                    }
                    Ok(())
                })
                .expect("holder");
        });
        wait_seam("holder owns the store", || {
            host.store_lock_metrics().snapshot().holder == Some(StoreLockClass::LaneBus)
        });
        let acquired = Arc::new(AtomicBool::new(false));
        let (bus_host, bus_acquired) = (Arc::clone(&host), Arc::clone(&acquired));
        let lane_bus = std::thread::spawn(move || {
            bus_host
                .with_store_unlatched(|_| {
                    bus_acquired.store(true, Ordering::Release);
                    Ok(())
                })
                .expect("lane bus");
        });
        wait_seam("lane-bus caller is yielding", || {
            host.lane_bus_yielding() == 1
        });
        assert!(!acquired.load(Ordering::Acquire));
        release.store(true, Ordering::Release);
        holder.join().expect("holder thread");
        wait_seam("lane-bus caller acquired after the release", || {
            acquired.load(Ordering::Acquire)
        });
        lane_bus.join().expect("lane-bus thread");
        assert_eq!(
            host.lane_bus_yield_caps(),
            0,
            "the control never hit the cap"
        );
        assert_eq!(host.lane_bus_yielding(), 0);
    }

    /// BEY-7203 adversarial ordering detector: once the yield cap expired,
    /// every capped lane-bus caller parked on the store mutex, forming a FIFO queue that a
    /// later priority waiter could only join at the back. Now at most one
    /// capped caller parks at a time and a release with a registered priority
    /// waiter is a fair hand-off, so the ingest waits behind at most the one
    /// parked capped caller. A zero cap makes every lane-bus caller capped at
    /// once; eight of them contend while the store is held, then an ingest
    /// registers, then the holder releases. Under the previous code the
    /// ingest acquired ninth. This shape deliberately exceeds the production
    /// gate's two-call limit and does not explain the retained hosted 731 ms
    /// sample, whose cause remains unclassified. A position past two (the
    /// slot holder, plus one capped caller that may reach the mutex in the same instant as the
    /// ingest) turns this red.
    #[test]
    fn a_priority_waiter_is_never_queued_behind_a_capped_lane_bus_burst() {
        let host = priority_proof_host("store-lock-capped-burst");
        host.set_lane_bus_yield_cap(std::time::Duration::ZERO);
        let order: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let burst = 8;
        let mut threads = Vec::new();
        host.with_store_unlatched(|_| {
            for _ in 0..burst {
                let host = Arc::clone(&host);
                let order = Arc::clone(&order);
                threads.push(std::thread::spawn(move || {
                    host.with_store_unlatched(|_| {
                        order.lock().push("lane_bus");
                        std::thread::sleep(std::time::Duration::from_millis(2));
                        Ok(())
                    })
                    .expect("lane bus");
                }));
            }
            // Every caller has reached the capped state: one parked on the
            // mutex and the rest yielding (the mutant that lets every capped
            // caller park reaches this seam too, with eight parked).
            wait_seam("all eight lane-bus callers capped", || {
                host.lane_bus_yield_caps() as usize + host.lane_bus_yielding() == burst
            });
            {
                let host = Arc::clone(&host);
                let order = Arc::clone(&order);
                threads.push(std::thread::spawn(move || {
                    let guard = host.lock_store(StoreLockClass::ActuatorIngest);
                    order.lock().push("ingest");
                    drop(guard);
                }));
            }
            wait_seam("the ingest is registered", || host.priority_waiters() == 1);
            // Let it reach the mutex and park before the release below.
            std::thread::sleep(std::time::Duration::from_millis(20));
            Ok(())
        })
        .expect("holder");
        for thread in threads {
            thread.join().expect("a contender");
        }
        let order = order.lock().clone();
        let ingest_at = order
            .iter()
            .position(|who| *who == "ingest")
            .expect("the ingest acquired");
        assert!(
            ingest_at <= 2,
            "the ingest waited behind {ingest_at} lane-bus holds: {order:?}"
        );
        assert_eq!(order.len(), burst + 1);
        // Capped callers take the slot one at a time; once the ingest has
        // left, the rest may acquire through the priority-free try instead.
        let caps = host.lane_bus_yield_caps();
        assert!(
            (1..=burst as u64).contains(&caps),
            "between one and every capped caller took the store through the slot: {caps}"
        );
        assert_eq!(host.priority_waiters(), 0);
    }

    /// The yield is bounded: with a priority waiter that never leaves (a
    /// registered waiter blocked on something else), a lane-bus caller still
    /// gets the store after the cap and the cap is counted.
    #[test]
    fn a_lane_bus_caller_takes_the_store_after_the_yield_cap() {
        let host = priority_proof_host("store-lock-yield-cap");
        let cap = std::time::Duration::from_millis(50);
        host.set_lane_bus_yield_cap(cap);
        // A priority waiter that is registered but never acquires.
        host.enter_priority_wait();
        let started = std::time::Instant::now();
        host.with_store_unlatched(|_| Ok(())).expect("lane bus");
        let waited = started.elapsed();
        assert!(waited >= cap, "yielded for the cap: {waited:?}");
        assert_eq!(host.lane_bus_yield_caps(), 1);
        host.leave_priority_wait();
        let started = std::time::Instant::now();
        host.with_store_unlatched(|_| Ok(())).expect("lane bus");
        assert!(started.elapsed() < cap, "no priority waiter: no yield");
        assert_eq!(host.lane_bus_yield_caps(), 1);
    }

    /// The serve path's bounded wait that expires is recorded as the time it
    /// really waited (a stepping clock: consecutive reads differ by `STEP`),
    /// so contention never under-reports the serve path's lock wait.
    #[test]
    fn a_serve_path_give_up_records_the_time_it_waited() {
        const STEP: u64 = 7_000;
        let ticks = Arc::new(AtomicU64::new(0));
        let read = Arc::clone(&ticks);
        let clock: StoreLockClock = Arc::new(move || read.fetch_add(STEP, Ordering::SeqCst));
        let dir = tempfile::tempdir().expect("tempdir");
        let host = EngineHost::open_instrumented(
            dir.path(),
            std::collections::HashMap::new(),
            "store-lock-give-up".to_owned(),
            "test".to_owned(),
            1_000_000,
            0,
            Arc::new(StoreLockMetrics::new(clock)),
        )
        .expect("engine host opens");
        host.with_store_unlatched(|_| {
            assert!(host
                .try_with_store_unlatched(std::time::Duration::from_millis(5), |_| Ok(()))
                .expect("bounded")
                .is_none());
            Ok(())
        })
        .expect("held");
        let serve = host
            .store_lock_metrics()
            .snapshot()
            .class(StoreLockClass::LaneBusServe);
        assert_eq!((serve.acquisitions, serve.gave_up), (0, 1));
        assert_eq!(serve.wait_us_total, STEP, "the expired wait is recorded");
        assert_eq!(serve.wait_us_max, STEP);
        assert_eq!(serve.slow_waits, 0, "7 ms is under the 10 ms slow mark");
        assert!(host.store_lock_metrics().render(false).contains(&format!(
            "throttle_store_lock_lane_bus_serve_wait_us_total {STEP}\n"
        )));
    }
}
