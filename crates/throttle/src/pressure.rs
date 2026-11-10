//! Pool-wide adaptive admission: a parking fair queue and a continuous
//! pressure signal with proportional paid-overflow spill.
//!
//! The previous design combined a fail-fast bounded queue (2s timeout), a hard
//! per-trace cap, and a binary open/half-open 429 circuit. Under parallel
//! coding agents that architecture manufactured client-visible "capacity"
//! errors while the subscription accounts sat idle, and the circuit could get
//! stuck diverting all traffic to the paid lane. This module replaces it:
//!
//! - Requests PARK instead of bouncing: a waiter stays queued until the
//!   caller-supplied wait budget expires. Load is shed only when the queue
//!   itself overflows (`queue_capacity` waiters), which is a real overload.
//! - Fairness is round-robin across traces at slot handoff, not a hard cap:
//!   a session that fans out into many subagents is served in turn, never
//!   rejected. The bucket is the request's [`fairness_key`]: its trace, except
//!   that each session under a lane-stable Lanes trace is its own (DEF-1560).
//! - Pressure is a continuous 0..1 signal fed by real upstream 429s (weighted
//!   by distinct accounts) that decays with a wall-clock half-life and drains
//!   on success. Overflow spill is proportional to pressure and capped below
//!   1.0, so subscription traffic always keeps probing and recovery is
//!   automatic — there are no latched states.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::sync::{oneshot, Notify};

use crate::config::TrafficControlConfig;

/// Hard ceiling for the live paid-lane stream count (`set_overflow_limit`,
/// the `overflow_streams` override); doctor applies the same bound to config.
pub const MAX_OVERFLOW_STREAMS: usize = 64;
/// Window for counting distinct accounts contributing recent 429s.
const DISTINCT_WINDOW: Duration = Duration::from_secs(5);
/// Wall-clock half-life of the pressure signal.
const PRESSURE_HALF_LIFE_SECS: f64 = 30.0;
/// Pressure added by an isolated 429 / by a multi-account 429 burst.
const PRESSURE_STEP_SINGLE: f64 = 0.15;
const PRESSURE_STEP_DISTINCT: f64 = 0.35;
/// Success drains pressure multiplicatively — recovery is traffic-driven.
const PRESSURE_SUCCESS_FACTOR: f64 = 0.85;
/// Spill starts above this pressure and ramps linearly.
const SPILL_THRESHOLD: f64 = 0.15;
/// Spill never reaches 1.0: subscriptions always receive some traffic so the
/// pool can prove recovery without a probe protocol.
const SPILL_MAX: f64 = 0.90;
/// Pressure floor applied when the whole pool is genuinely exhausted.
const EXHAUSTED_PRESSURE: f64 = 0.80;

/// Legacy priority vocabulary retained for control-wire compatibility.
///
/// Since the whole-pool fairness cutover these values do not affect admission,
/// routing, or parked-slot handoff. Every eligible flow shares one round-robin
/// queue. New serving code should call [`PoolController::acquire`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PriorityClass {
    /// Historical build-bootstrap label.
    Bootstrap,
    /// Historical interactive label.
    Interactive,
    #[default]
    /// Neutral compatibility value.
    Normal,
    /// Historical background label.
    Background,
}

impl PriorityClass {
    /// Stable string form used on the wire and by the control API / monitor.
    /// Mirrors `RoutingStrategy::as_str` — the class is serialized via this
    /// string rather than a serde derive so the JSON stays stable and small.
    pub fn as_str(self) -> &'static str {
        match self {
            PriorityClass::Bootstrap => "bootstrap",
            PriorityClass::Interactive => "interactive",
            PriorityClass::Normal => "normal",
            PriorityClass::Background => "background",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(value: &str) -> Option<Self> {
        match value {
            "bootstrap" => Some(PriorityClass::Bootstrap),
            "interactive" => Some(PriorityClass::Interactive),
            "normal" => Some(PriorityClass::Normal),
            "background" => Some(PriorityClass::Background),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireError {
    /// The parking queue itself overflowed — real overload, shed load.
    QueueFull,
    /// The caller's wait budget expired before a slot freed.
    QueueTimeout,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct PressureSnapshot {
    /// Coarse label derived from the continuous signal (kept for dashboards):
    /// "closed" (calm), "elevated", "spilling".
    pub phase: &'static str,
    /// Continuous 0..1 pressure signal.
    pub pressure: f64,
    /// Fraction of new requests currently routed to the paid overflow lane.
    pub spill_fraction: f64,
    pub admission_outstanding: usize,
    pub admission_capacity: usize,
    pub overflow_adaptive_limit: f64,
    pub queue_depth: usize,
    pub queue_capacity: usize,
    pub in_flight: usize,
    pub max_in_flight: usize,
    pub max_in_flight_per_trace: usize,
    pub overflow_in_flight: usize,
    pub overflow_max_in_flight: usize,
    /// Requests parked for a paid stream, served round-robin by fairness key.
    pub overflow_queue_depth: usize,
    pub overflow_queue_timeout_total: u64,
    pub overflow_waits_total: u64,
    pub overflow_wait_ms_total: u64,
    pub overflow_wait_ms_max: u64,
    pub queue_rejected_total: u64,
    pub queue_timeout_total: u64,
    pub upstream_attempts_total: u64,
    pub upstream_429_total: u64,
    /// Number of times pressure crossed into the spilling range (kept under
    /// the historical counter name for metric continuity).
    pub circuit_open_total: u64,
    pub open_remaining_ms: u64,
}

/// Prefix of the lane-stable trace the Lanes canonical recipe stamps on every
/// request a lane makes (`x-throttle-trace: lanes/<ws>/<id>`).
pub const LANE_TRACE_PREFIX: &str = "lanes/";

/// True for a lane-stable Lanes trace (DEF-1560).
pub fn is_lane_trace(trace: &str) -> bool {
    trace.starts_with(LANE_TRACE_PREFIX)
}

/// DEF-1560: the parking-queue bucket for one request, given its attribution
/// trace and the session flow its client headers name (`cc-session/<id>[/<agent>]`
/// or `codex-session/<id>`). One lane trace spans the lane's main session,
/// every subagent and every workflow fan-out; keyed by the trace alone they
/// would share one round-robin turn, while unstamped sessions each get their
/// own. A lane trace with a session flow therefore parks as
/// `<trace>/<session flow>`; a lane trace without one, and every other trace,
/// parks as the trace itself, unchanged. The trace stays the attribution
/// identity; only the parking bucket uses this key.
pub fn fairness_key(trace: Option<&str>, session_flow: Option<&str>) -> Option<String> {
    let trace = trace?;
    Some(match session_flow.filter(|flow| !flow.is_empty()) {
        Some(flow) if is_lane_trace(trace) => format!("{trace}/{flow}"),
        _ => trace.to_owned(),
    })
}

/// One parked waiter. The releaser hands the slot over by completing the
/// oneshot (with the payload the bank carries: nothing for the subscription
/// bank, the adaptive permit for the paid bank); a dead receiver (timed
/// out) is detected synchronously because `send` fails, and the releaser
/// moves on to the next waiter.
struct Waiter<T = ()> {
    id: u64,
    tx: oneshot::Sender<T>,
}

/// The pool's single per-trace round-robin parking bank.
struct ClassBank<T = ()> {
    /// Round-robin order of trace keys that currently have waiters.
    rr: VecDeque<String>,
    waiters: HashMap<String, VecDeque<Waiter<T>>>,
}

impl<T> Default for ClassBank<T> {
    fn default() -> Self {
        Self {
            rr: VecDeque::new(),
            waiters: HashMap::new(),
        }
    }
}

impl<T> ClassBank<T> {
    fn enqueue(&mut self, trace: &str, waiter: Waiter<T>) {
        let queue = self.waiters.entry(trace.to_owned()).or_default();
        if queue.is_empty() && !self.rr.iter().any(|t| t == trace) {
            self.rr.push_back(trace.to_owned());
        }
        queue.push_back(waiter);
    }

    /// Remove a specific waiter (timeout path). Returns true if it was still
    /// queued (i.e. no slot was handed to it).
    fn remove(&mut self, trace: &str, id: u64) -> bool {
        let Some(queue) = self.waiters.get_mut(trace) else {
            return false;
        };
        let before = queue.len();
        queue.retain(|w| w.id != id);
        let removed = queue.len() < before;
        if queue.is_empty() {
            self.waiters.remove(trace);
            self.rr.retain(|t| t != trace);
        }
        removed
    }

    /// Hand the freed slot (carrying `payload`) to the next live waiter,
    /// round-robin across traces. Returns how many waiters were dequeued
    /// (dead ones included) and the payload back when no live waiter took
    /// it.
    fn handoff_with(&mut self, payload: T) -> (usize, Option<T>) {
        let mut payload = Some(payload);
        let mut dequeued = 0;
        while let Some(trace) = self.rr.pop_front() {
            let Some(queue) = self.waiters.get_mut(&trace) else {
                continue;
            };
            // Skip dead waiters (timed out) within this trace without
            // counting them as service.
            let mut handed = false;
            while let Some(waiter) = queue.pop_front() {
                dequeued += 1;
                match waiter
                    .tx
                    .send(payload.take().expect("payload carried until handed"))
                {
                    Ok(()) => {
                        handed = true;
                        break;
                    }
                    Err(returned) => payload = Some(returned),
                }
            }
            let empty = queue.is_empty();
            if empty {
                self.waiters.remove(&trace);
            } else {
                // Served (or drained dead waiters); rotate to the back.
                self.rr.push_back(trace);
            }
            if handed {
                return (dequeued, None);
            }
        }
        (dequeued, payload)
    }
}

/// A fair bank with its in-flight count: `T` is what a release hands over.
struct FairQueueOf<T = ()> {
    in_flight: usize,
    /// Every eligible flow shares this bank. No workload label can reserve or
    /// jump capacity.
    bank: ClassBank<T>,
    waiting_total: usize,
}

/// The subscription bank.
type FairQueue = FairQueueOf<()>;

impl<T> Default for FairQueueOf<T> {
    fn default() -> Self {
        Self {
            in_flight: 0,
            bank: ClassBank::default(),
            waiting_total: 0,
        }
    }
}

impl<T> FairQueueOf<T> {
    fn enqueue(&mut self, trace: &str, waiter: Waiter<T>) {
        self.bank.enqueue(trace, waiter);
        self.waiting_total += 1;
    }

    fn remove(&mut self, trace: &str, id: u64) -> bool {
        let removed = self.bank.remove(trace, id);
        if removed {
            self.waiting_total -= 1;
        }
        removed
    }

    /// Hand the freed slot and `payload` to the next live waiter, round-robin
    /// across every parked trace. `None` when handed (in_flight unchanged),
    /// else the payload back.
    fn handoff_with(&mut self, payload: T) -> Option<T> {
        let (dequeued, unhanded) = self.bank.handoff_with(payload);
        self.waiting_total -= dequeued;
        unhanded
    }
}

impl FairQueueOf<()> {
    /// Hand the freed slot to the next live waiter. Returns true if the slot
    /// was handed off (in_flight unchanged).
    fn handoff(&mut self) -> bool {
        self.handoff_with(()).is_none()
    }
}

#[derive(Debug)]
struct PressureState {
    value: f64,
    updated: Instant,
    recent_429: VecDeque<(Instant, String)>,
    spill_events: u64,
}

impl Default for PressureState {
    fn default() -> Self {
        Self {
            value: 0.0,
            updated: Instant::now(),
            recent_429: VecDeque::new(),
            spill_events: 0,
        }
    }
}

impl PressureState {
    fn decay(&mut self) {
        let elapsed = self.updated.elapsed().as_secs_f64();
        if elapsed > 0.0 {
            self.value *= 2f64.powf(-elapsed / PRESSURE_HALF_LIFE_SECS);
            self.updated = Instant::now();
        }
    }

    fn spill_fraction(&self) -> f64 {
        if self.value <= SPILL_THRESHOLD {
            0.0
        } else {
            ((self.value - SPILL_THRESHOLD) / (1.0 - SPILL_THRESHOLD) * SPILL_MAX).min(SPILL_MAX)
        }
    }
}

struct Inner {
    config: TrafficControlConfig,
    /// Live paid-lane stream ceiling: the configured `max_overflow_in_flight`
    /// until `set_overflow_limit` (the `overflow_streams` override) moves it.
    overflow_limit: std::sync::atomic::AtomicUsize,
    queue: Mutex<FairQueue>,
    /// The paid lane's own fair bank: `in_flight` paid streams plus the
    /// waiters parked for one, round-robin across fairness keys exactly like
    /// the subscription bank, so a late arrival never overtakes a parked
    /// request. Before 2026-11-03 waiters polled every `subscription_wait_ms`
    /// with no order: 50-57 outstanding, 16 running, 1,069 parking deadlines
    /// while the displayed queue read zero (relay latency analysis).
    overflow_queue: Mutex<FairQueueOf<crate::limiter::ConcurrencyPermit>>,
    tickets: std::sync::atomic::AtomicUsize,
    availability: Arc<Notify>,
    overflow_admission: crate::limiter::ConcurrencyLimiter,
    pressure: Mutex<PressureState>,
    waiter_seq: AtomicU64,
    overflow_queue_timeout: AtomicU64,
    overflow_waits: AtomicU64,
    overflow_wait_us_total: AtomicU64,
    overflow_wait_us_max: AtomicU64,
    queue_rejected: AtomicU64,
    queue_timeout: AtomicU64,
    upstream_attempts: AtomicU64,
    upstream_429: AtomicU64,
}

#[derive(Clone)]
pub struct PoolController {
    inner: Arc<Inner>,
}

/// One bounded request owner, retained while it parks and across retries.
#[derive(Clone)]
pub struct AdmissionTicket {
    inner: Arc<Inner>,
    lease: Arc<TicketLease>,
}

struct TicketLease(Arc<Inner>);
impl Drop for TicketLease {
    fn drop(&mut self) {
        self.0.tickets.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct PoolPermit {
    inner: Arc<Inner>,
    _ticket: AdmissionTicket,
}

pub struct OverflowPermit {
    inner: Arc<Inner>,
    adaptive: Option<crate::limiter::ConcurrencyPermit>,
}

/// Cheap process-entropy random in [0,1) — no extra dependency; good enough
/// to randomize proportional spill decisions.
fn entropy_unit() -> f64 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64)
        .unwrap_or(0);
    // xorshift to decorrelate consecutive sub-second calls.
    let mut x = nanos.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    (x % 10_000) as f64 / 10_000.0
}

impl PoolController {
    pub fn new(config: TrafficControlConfig) -> Self {
        // Paid continuity is isolated from subscription work. Its stream
        // count is `max_overflow_in_flight`: derived from the pool ceiling
        // (`/ 4`, floor 4, cap 16) when the config does not set it, so an
        // unchanged config keeps what this constructor used to compile in,
        // and configurable above that since the 2026-11-03 relay incident.
        // Spend is bounded by the budget reservations, not by the count.
        let overflow_limit = config.max_overflow_in_flight.max(1);
        Self {
            inner: Arc::new(Inner {
                overflow_limit: std::sync::atomic::AtomicUsize::new(overflow_limit),
                overflow_queue: Mutex::new(FairQueueOf::default()),
                tickets: std::sync::atomic::AtomicUsize::new(0),
                availability: Arc::new(Notify::new()),
                overflow_admission: crate::limiter::ConcurrencyLimiter::new(overflow_limit as u32),
                queue: Mutex::new(FairQueue::default()),
                pressure: Mutex::new(PressureState::default()),
                waiter_seq: AtomicU64::new(0),
                overflow_queue_timeout: AtomicU64::new(0),
                overflow_waits: AtomicU64::new(0),
                overflow_wait_us_total: AtomicU64::new(0),
                overflow_wait_us_max: AtomicU64::new(0),
                queue_rejected: AtomicU64::new(0),
                queue_timeout: AtomicU64::new(0),
                upstream_attempts: AtomicU64::new(0),
                upstream_429: AtomicU64::new(0),
                config,
            }),
        }
    }

    pub fn config(&self) -> &TrafficControlConfig {
        &self.inner.config
    }

    /// Park until a pool slot frees, up to `wait`. Requests are admitted
    /// immediately while the pool has headroom and no one is queued ahead;
    /// otherwise they join a per-trace fair queue and are served round-robin.
    pub async fn acquire(
        &self,
        trace: Option<&str>,
        wait: Duration,
    ) -> Result<PoolPermit, AcquireError> {
        let ticket = self.admit()?;
        self.acquire_admitted(&ticket, trace, wait).await
    }

    /// Compatibility wrapper for callers compiled against the former classed
    /// queue. `class` is intentionally ignored: all flows use one fair bank.
    pub async fn acquire_classed(
        &self,
        trace: Option<&str>,
        _class: PriorityClass,
        wait: Duration,
    ) -> Result<PoolPermit, AcquireError> {
        let ticket = self.admit()?;
        self.acquire_admitted(&ticket, trace, wait).await
    }

    pub fn admit(&self) -> Result<AdmissionTicket, AcquireError> {
        let capacity = self
            .inner
            .config
            .max_in_flight
            .saturating_add(self.inner.config.queue_capacity);
        let mut count = self.inner.tickets.load(Ordering::Acquire);
        loop {
            if count >= capacity {
                self.inner.queue_rejected.fetch_add(1, Ordering::Relaxed);
                return Err(AcquireError::QueueFull);
            }
            match self.inner.tickets.compare_exchange_weak(
                count,
                count + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => count = actual,
            }
        }
        Ok(AdmissionTicket {
            inner: self.inner.clone(),
            lease: Arc::new(TicketLease(self.inner.clone())),
        })
    }

    pub fn availability(&self) -> Arc<Notify> {
        self.inner.availability.clone()
    }

    /// An accepted request re-enters the same fair bank without new admission.
    pub async fn acquire_admitted(
        &self,
        ticket: &AdmissionTicket,
        trace: Option<&str>,
        wait: Duration,
    ) -> Result<PoolPermit, AcquireError> {
        let deadline = tokio::time::Instant::now()
            .checked_add(wait)
            .ok_or_else(|| {
                self.inner.queue_timeout.fetch_add(1, Ordering::Relaxed);
                AcquireError::QueueTimeout
            })?;
        self.acquire_admitted_until(ticket, trace, deadline).await
    }

    pub async fn acquire_admitted_until(
        &self,
        ticket: &AdmissionTicket,
        trace: Option<&str>,
        deadline: tokio::time::Instant,
    ) -> Result<PoolPermit, AcquireError> {
        assert!(Arc::ptr_eq(&self.inner, &ticket.inner));
        let _ = &ticket.lease; // lease remains owned across every scheduling visit
        let trace_key = trace.filter(|v| !v.is_empty()).unwrap_or("").to_owned();
        let rx = {
            let mut queue = self.inner.queue.lock();
            if queue.in_flight < self.inner.config.max_in_flight && queue.waiting_total == 0 {
                queue.in_flight += 1;
                return Ok(PoolPermit {
                    inner: self.inner.clone(),
                    _ticket: ticket.clone(),
                });
            }
            let id = self.inner.waiter_seq.fetch_add(1, Ordering::Relaxed);
            let (tx, rx) = oneshot::channel();
            queue.enqueue(&trace_key, Waiter { id, tx });
            (id, rx)
        };
        let (id, mut rx) = rx;
        // Cancellation reconciliation: if this future is dropped (client
        // disconnect — routine) rather than reaching a match arm, no arm runs.
        // A concurrent `PoolPermit::drop → handoff()` may have already sent a
        // slot into our parked `rx` (oneshot buffers the send), leaving
        // `in_flight` elevated to transfer the slot — but no `PoolPermit` is
        // ever constructed here, so the slot would leak (ratchet-to-zero). This
        // guard reclaims a handed-but-unconstructed slot ONLY on cancellation;
        // every reached arm disarms it first, so non-cancelled paths are
        // unchanged and the timeout reconciliation below stays authoritative.
        struct ParkedSlot {
            inner: Arc<Inner>,
            trace_key: String,
            id: u64,
            armed: bool,
        }
        impl ParkedSlot {
            fn disarm(&mut self) {
                self.armed = false;
            }
        }
        impl Drop for ParkedSlot {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let mut q = self.inner.queue.lock();
                // If we can still remove ourselves, we were never handed a slot
                // — nothing to reclaim. If remove() fails, a handoff already
                // transferred a slot to us (in_flight elevated); we are being
                // cancelled and will never build a PoolPermit, so return that
                // slot: re-hand it to the next waiter, else drop in_flight.
                // `handoff()` is reached only when `remove` fails (short-circuit
                // `&&`), identical to the nested form: we re-hand exactly when a
                // slot was already transferred to us.
                if !q.remove(&self.trace_key, self.id) && !q.handoff() {
                    q.in_flight = q.in_flight.saturating_sub(1);
                }
            }
        }
        let mut guard = ParkedSlot {
            inner: self.inner.clone(),
            trace_key: trace_key.clone(),
            id,
            armed: true,
        };
        match tokio::time::timeout_at(deadline, &mut rx).await {
            Ok(Ok(())) => {
                guard.disarm();
                Ok(PoolPermit {
                    inner: self.inner.clone(),
                    _ticket: ticket.clone(),
                })
            }
            // Sender dropped without handoff — cannot happen while the pool
            // is alive, but fail safe as a timeout.
            Ok(Err(_)) => {
                guard.disarm();
                self.inner.queue_timeout.fetch_add(1, Ordering::Relaxed);
                Err(AcquireError::QueueTimeout)
            }
            Err(_) => {
                guard.disarm();
                // Deadline expired. Remove ourselves; if a releaser handed us
                // the slot in the race window, keep it — completed work beats
                // an error at the deadline edge.
                let removed = self.inner.queue.lock().remove(&trace_key, id);
                if !removed {
                    if let Ok(()) = rx.try_recv() {
                        return Ok(PoolPermit {
                            inner: self.inner.clone(),
                            _ticket: ticket.clone(),
                        });
                    }
                }
                self.inner.queue_timeout.fetch_add(1, Ordering::Relaxed);
                Err(AcquireError::QueueTimeout)
            }
        }
    }

    pub fn try_acquire_overflow(&self) -> Option<OverflowPermit> {
        let mut queue = self.inner.overflow_queue.lock();
        refill_overflow_queue(&self.inner, &mut queue);
        // Parked waiters go first: a newcomer never overtakes the bank, and
        // nobody is ever outside the bank while still waiting for the
        // adaptive gate (a release hands its permit along with the stream).
        if queue.waiting_total > 0 || queue.in_flight >= self.overflow_limit() {
            return None;
        }
        let adaptive = self.inner.overflow_admission.try_acquire()?;
        queue.in_flight += 1;
        Some(OverflowPermit {
            inner: self.inner.clone(),
            adaptive: Some(adaptive),
        })
    }

    /// The live paid-lane stream ceiling.
    pub fn overflow_limit(&self) -> usize {
        self.inner.overflow_limit.load(Ordering::Acquire)
    }

    /// Move the live paid-lane stream ceiling (the `overflow_streams`
    /// override), bounded to `1..=MAX_OVERFLOW_STREAMS`. One critical section
    /// moves the published limit, the adaptive ceiling and any hand-outs
    /// together, so concurrent set/clear cannot publish a mismatched pair. A
    /// raise hands new streams (each with an adaptive permit) to parked
    /// waiters in bank order; a cut retires streams as they are released,
    /// queued waiters or not. Returns the applied value.
    pub fn set_overflow_limit(&self, streams: usize) -> usize {
        let streams = streams.clamp(1, MAX_OVERFLOW_STREAMS);
        let mut queue = self.inner.overflow_queue.lock();
        self.inner.overflow_limit.store(streams, Ordering::Release);
        self.inner.overflow_admission.set_ceiling(streams as u32);
        refill_overflow_queue(&self.inner, &mut queue);
        streams
    }

    /// Park for a paid stream in bank order until `deadline`. The stream
    /// arrives together with its adaptive permit (handed by a release, raise
    /// or adaptive recovery), so a served waiter dispatches at once. Only the deadline
    /// fails this call.
    pub async fn acquire_overflow_until(
        &self,
        trace: Option<&str>,
        deadline: tokio::time::Instant,
    ) -> Result<OverflowPermit, AcquireError> {
        let started = Instant::now();
        let trace_key = trace.filter(|v| !v.is_empty()).unwrap_or("").to_owned();
        let permit = wait_for_overflow_stream(&self.inner, &trace_key, deadline).await?;
        let waited = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.inner.overflow_waits.fetch_add(1, Ordering::Relaxed);
        self.inner
            .overflow_wait_us_total
            .fetch_add(waited, Ordering::Relaxed);
        self.inner
            .overflow_wait_us_max
            .fetch_max(waited, Ordering::Relaxed);
        Ok(permit)
    }

    pub fn record_overflow_burst_429(&self) {
        // Serialize feedback with refills and live ceiling changes. A cut
        // never races a handout based on the preceding adaptive limit.
        let _queue = self.inner.overflow_queue.lock();
        self.inner.overflow_admission.on_burst_429();
    }

    pub fn record_overflow_success(&self) {
        {
            let mut queue = self.inner.overflow_queue.lock();
            self.inner.overflow_admission.on_success();
            refill_overflow_queue(&self.inner, &mut queue);
        }
        self.inner.availability.notify_waiters();
    }

    pub fn record_attempt(&self) {
        self.inner.upstream_attempts.fetch_add(1, Ordering::Relaxed);
    }

    /// A real upstream 429 on a subscription account. Adds pressure, weighted
    /// up when several distinct accounts are rate-limited close together
    /// (that is a pool-wide signal, not one hot account).
    pub fn record_429(&self, account: &str) {
        self.inner.upstream_429.fetch_add(1, Ordering::Relaxed);
        let mut state = self.inner.pressure.lock();
        state.decay();
        let now = Instant::now();
        state.recent_429.push_back((now, account.to_owned()));
        while state
            .recent_429
            .front()
            .is_some_and(|(seen, _)| now.duration_since(*seen) > DISTINCT_WINDOW)
        {
            state.recent_429.pop_front();
        }
        let distinct = state
            .recent_429
            .iter()
            .map(|(_, name)| name.as_str())
            .collect::<HashSet<_>>()
            .len();
        let step = if distinct >= 2 {
            PRESSURE_STEP_DISTINCT
        } else {
            PRESSURE_STEP_SINGLE
        };
        let was_spilling = state.spill_fraction() > 0.0;
        state.value = (state.value + step).min(1.0);
        if !was_spilling && state.spill_fraction() > 0.0 {
            state.spill_events += 1;
        }
    }

    /// A successful subscription response drains pressure so recovery is
    /// traffic-driven — no probe protocol, no latched states.
    pub fn record_success(&self) {
        let mut state = self.inner.pressure.lock();
        state.decay();
        state.value *= PRESSURE_SUCCESS_FACTOR;
    }

    /// The whole subscription pool is genuinely unusable past the request
    /// deadline (exhausted windows / disabled accounts) — not a transient
    /// burst bench. Raises pressure so spill kicks in immediately.
    pub fn record_pool_exhausted(&self) {
        let mut state = self.inner.pressure.lock();
        state.decay();
        let was_spilling = state.spill_fraction() > 0.0;
        state.value = state.value.max(EXHAUSTED_PRESSURE);
        if !was_spilling && state.spill_fraction() > 0.0 {
            state.spill_events += 1;
        }
    }

    /// Current spill fraction in [0, SPILL_MAX].
    pub fn spill_fraction(&self) -> f64 {
        let mut state = self.inner.pressure.lock();
        state.decay();
        state.spill_fraction()
    }

    /// Proportional spill decision: route this request to the paid overflow
    /// lane with probability equal to the current spill fraction. Always
    /// leaves at least (1 - SPILL_MAX) of traffic on subscriptions.
    pub fn prefer_overflow(&self) -> bool {
        let fraction = self.spill_fraction();
        fraction > 0.0 && entropy_unit() < fraction
    }

    pub fn snapshot(&self) -> PressureSnapshot {
        let (pressure, spill, spill_events) = {
            let mut state = self.inner.pressure.lock();
            state.decay();
            (state.value, state.spill_fraction(), state.spill_events)
        };
        let (queue_depth, in_flight) = {
            let queue = self.inner.queue.lock();
            (queue.waiting_total, queue.in_flight)
        };
        let (overflow_queue_depth, overflow_in_flight) = {
            let queue = self.inner.overflow_queue.lock();
            (queue.waiting_total, queue.in_flight)
        };
        PressureSnapshot {
            phase: if spill > 0.0 {
                "spilling"
            } else if pressure > SPILL_THRESHOLD / 2.0 {
                "elevated"
            } else {
                "closed"
            },
            pressure,
            spill_fraction: spill,
            admission_outstanding: self.inner.tickets.load(Ordering::Acquire),
            admission_capacity: self
                .inner
                .config
                .max_in_flight
                .saturating_add(self.inner.config.queue_capacity),
            overflow_adaptive_limit: self.inner.overflow_admission.snapshot().1,
            queue_depth,
            queue_capacity: self.inner.config.queue_capacity,
            in_flight,
            max_in_flight: self.inner.config.max_in_flight,
            max_in_flight_per_trace: self.inner.config.max_in_flight_per_trace,
            overflow_in_flight,
            overflow_max_in_flight: self.overflow_limit(),
            overflow_queue_depth,
            overflow_queue_timeout_total: self.inner.overflow_queue_timeout.load(Ordering::Relaxed),
            overflow_waits_total: self.inner.overflow_waits.load(Ordering::Relaxed),
            overflow_wait_ms_total: self.inner.overflow_wait_us_total.load(Ordering::Relaxed)
                / 1_000,
            overflow_wait_ms_max: self.inner.overflow_wait_us_max.load(Ordering::Relaxed) / 1_000,
            queue_rejected_total: self.inner.queue_rejected.load(Ordering::Relaxed),
            queue_timeout_total: self.inner.queue_timeout.load(Ordering::Relaxed),
            upstream_attempts_total: self.inner.upstream_attempts.load(Ordering::Relaxed),
            upstream_429_total: self.inner.upstream_429.load(Ordering::Relaxed),
            circuit_open_total: spill_events,
            open_remaining_ms: 0,
        }
    }
}

impl Drop for PoolPermit {
    fn drop(&mut self) {
        let mut queue = self.inner.queue.lock();
        if !queue.handoff() {
            queue.in_flight = queue.in_flight.saturating_sub(1);
        }
        // The fair bank already hands off the serving slot. Capacity waiters
        // must wake on an account/overflow release, not their own pool release.
    }
}

/// Fill every eligible paid slot in bank order while holding the queue lock.
/// The adaptive owner applies drift and burst backoff; the live stream ceiling
/// is a second bound. A general availability notification cannot serve this
/// bank: its waiters need the actual adaptive permit in their oneshot.
fn refill_overflow_queue(
    inner: &Inner,
    queue: &mut FairQueueOf<crate::limiter::ConcurrencyPermit>,
) {
    let limit = inner.overflow_limit.load(Ordering::Acquire);
    while queue.in_flight < limit && queue.waiting_total > 0 {
        let Some(adaptive) = inner.overflow_admission.try_acquire() else {
            break;
        };
        if queue.handoff_with(adaptive).is_some() {
            // Every receiver was closed; the unused adaptive permit drops.
            break;
        }
        queue.in_flight += 1;
    }
}

/// Return both counts before refilling under the same queue lock. A cut
/// drains excess streams even with parked waiters; recovery fills all newly
/// available slots, including capacity regained by the limiter's time drift.
fn release_overflow_stream(inner: &Inner, adaptive: Option<crate::limiter::ConcurrencyPermit>) {
    let mut queue = inner.overflow_queue.lock();
    drop(adaptive);
    queue.in_flight = queue.in_flight.saturating_sub(1);
    refill_overflow_queue(inner, &mut queue);
}

/// Own a paid stream and its adaptive permit: immediately when a stream and a
/// permit are free and nobody is parked, else park in the bank until a
/// refill hands both over or `deadline` passes. Cancellation
/// reconciliation mirrors the subscription bank's `ParkedSlot`: a stream
/// handed to a future that never builds its owner is returned through the
/// same refill path, even when no running stream remains to release a slot.
async fn wait_for_overflow_stream(
    inner: &Arc<Inner>,
    trace_key: &str,
    deadline: tokio::time::Instant,
) -> Result<OverflowPermit, AcquireError> {
    let (id, rx) = {
        let mut queue = inner.overflow_queue.lock();
        if queue.waiting_total == 0
            && queue.in_flight < inner.overflow_limit.load(Ordering::Acquire)
        {
            if let Some(adaptive) = inner.overflow_admission.try_acquire() {
                queue.in_flight += 1;
                return Ok(OverflowPermit {
                    inner: inner.clone(),
                    adaptive: Some(adaptive),
                });
            }
        }
        let id = inner.waiter_seq.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        queue.enqueue(trace_key, Waiter { id, tx });
        refill_overflow_queue(inner, &mut queue);
        (id, rx)
    };
    struct Parked<'a> {
        inner: &'a Arc<Inner>,
        trace_key: &'a str,
        id: u64,
        armed: bool,
        rx: oneshot::Receiver<crate::limiter::ConcurrencyPermit>,
    }
    impl Drop for Parked<'_> {
        fn drop(&mut self) {
            if !self.armed {
                return;
            }
            let removed = {
                let mut q = self.inner.overflow_queue.lock();
                self.rx.close();
                q.remove(self.trace_key, self.id)
            };
            if !removed {
                // A handoff won the race. Take its permit before dropping the
                // receiver, then return both counts and serve the next waiter.
                release_overflow_stream(self.inner, self.rx.try_recv().ok());
                self.inner.availability.notify_waiters();
            }
        }
    }
    let mut parked = Parked {
        inner,
        trace_key,
        id,
        armed: true,
        rx,
    };
    match tokio::time::timeout_at(deadline, &mut parked.rx).await {
        Ok(Ok(adaptive)) => {
            parked.armed = false;
            Ok(OverflowPermit {
                inner: inner.clone(),
                adaptive: Some(adaptive),
            })
        }
        Ok(Err(_)) => {
            parked.armed = false;
            inner.overflow_queue_timeout.fetch_add(1, Ordering::Relaxed);
            Err(AcquireError::QueueTimeout)
        }
        Err(_) => {
            parked.armed = false;
            let removed = inner.overflow_queue.lock().remove(trace_key, id);
            if !removed {
                // A releaser handed us the stream in the race window: keep
                // it, completed work beats an error at the deadline edge.
                if let Ok(adaptive) = parked.rx.try_recv() {
                    return Ok(OverflowPermit {
                        inner: inner.clone(),
                        adaptive: Some(adaptive),
                    });
                }
                release_overflow_stream(inner, None);
            }
            inner.overflow_queue_timeout.fetch_add(1, Ordering::Relaxed);
            Err(AcquireError::QueueTimeout)
        }
    }
}

impl Drop for OverflowPermit {
    fn drop(&mut self) {
        release_overflow_stream(&self.inner, self.adaptive.take());
        self.inner.availability.notify_waiters();
    }
}

/// Pool-wide, per-model-family token bucket that paces total forwards on a
/// subscription-capacity-constrained family (Fable). Structurally identical to
/// `AccountLimit::refill_rpm` in the AIMD limiter — one `parking_lot::Mutex`,
/// no allocation — so it is cheap enough to consult on the forward path. It is
/// NOT on the AIMD hot path (`try_acquire`); the serve loop consults it only
/// for the governed family when the feature flag is on.
///
/// The refill rate is sized off the summed per-account learned Fable RPM by a
/// background task (see the learned-admission persister). A cold governor
/// starts with a full burst so the first requests flow immediately, and the
/// refill floor (`>= 1.0`) guarantees the bucket always drips — it can never
/// deadlock the pool.
pub struct RateGovernor {
    inner: Mutex<GovState>,
}

struct GovState {
    tokens: f64,
    updated: Instant,
    refill_rpm: f64,
    burst: f64,
}

impl RateGovernor {
    pub fn new(burst: f64, initial_rpm: f64) -> Self {
        let burst = burst.max(1.0);
        Self {
            inner: Mutex::new(GovState {
                tokens: burst,
                updated: Instant::now(),
                refill_rpm: initial_rpm.max(1.0),
                burst,
            }),
        }
    }

    /// Build the governor for a pool from its traffic-control config. Always
    /// constructed (and kept sized by the background task) so the runtime
    /// on/off toggle (#24) can arm it live without a restart; whether it is
    /// CONSULTED is decided per request from the config flag / state override.
    /// The initial refill rate is the pool's per-account initial RPM (a safe
    /// non-zero floor until the sizing task learns the summed Fable capacity).
    pub fn from_traffic(cfg: &TrafficControlConfig) -> Arc<Self> {
        Arc::new(Self::new(
            cfg.fable_governor_burst as f64,
            cfg.initial_rpm_per_account as f64,
        ))
    }

    /// Try to consume one token. Refills lazily by elapsed wall-clock time at
    /// `refill_rpm` per minute, capped at `burst`.
    pub fn try_take(&self) -> bool {
        let mut g = self.inner.lock();
        let elapsed = g.updated.elapsed().as_secs_f64();
        g.updated = Instant::now();
        let (refill, burst) = (g.refill_rpm, g.burst);
        g.tokens = (g.tokens + elapsed * refill / 60.0).min(burst);
        if g.tokens >= 1.0 {
            g.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    /// Resize the refill rate (RPM). Floored at 1.0 so the bucket always drips
    /// — a zero rate would let a transient no-history reading deadlock Fable.
    pub fn set_refill_rpm(&self, rpm: f64) {
        self.inner.lock().refill_rpm = rpm.max(1.0);
    }

    /// Current refill rate (RPM) — for diagnostics/tests.
    pub fn refill_rpm(&self) -> f64 {
        self.inner.lock().refill_rpm
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn admission_ticket_survives_parking_when_new_admission_is_full() {
        let controller = PoolController::new(test_config(1, 2));
        let ticket = controller.admit().unwrap();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
        let pool = controller
            .acquire_admitted_until(&ticket, Some("first"), deadline)
            .await
            .unwrap();
        let other = [controller.admit().unwrap(), controller.admit().unwrap()];
        assert!(matches!(controller.admit(), Err(AcquireError::QueueFull)));
        drop(pool); // parking releases capacity, but keeps the accepted owner
        assert_eq!(controller.snapshot().in_flight, 0);
        assert_eq!(controller.snapshot().admission_outstanding, 3);
        let pool = controller
            .acquire_admitted_until(&ticket, Some("first"), deadline)
            .await
            .unwrap();
        assert_eq!(controller.snapshot().in_flight, 1);
        drop(pool);
        drop(ticket);
        drop(other);
        assert_eq!(controller.snapshot().admission_outstanding, 0);
    }

    #[tokio::test]
    async fn overflow_burst_feedback_reduces_real_dispatch_capacity() {
        let controller = PoolController::new(test_config(64, 256));
        controller.record_overflow_burst_429();
        let mut running = Vec::new();
        while let Some(permit) = controller.try_acquire_overflow() {
            running.push(permit);
        }
        assert_eq!(running.len(), 11, "16 * .7 admits only whole slots");
        controller.record_overflow_success();
        controller.record_overflow_success();
        assert!(
            controller.try_acquire_overflow().is_some(),
            "additive success restores dispatch headroom"
        );
        drop(running);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
    }

    #[tokio::test]
    async fn configured_overflow_streams_bound_the_paid_lane() {
        // The 2026-11-03 relay incident: 50-57 outstanding, 16 running. The
        // stream count is now the configured value, not `max_in_flight / 4`
        // clamped to 16.
        let config = TrafficControlConfig {
            max_overflow_in_flight: 32,
            ..test_config(64, 256)
        };
        let controller = PoolController::new(config);
        assert_eq!(controller.snapshot().overflow_max_in_flight, 32);
        let mut running = Vec::new();
        while let Some(permit) = controller.try_acquire_overflow() {
            running.push(permit);
        }
        assert_eq!(running.len(), 32, "every configured paid stream admits");
        assert_eq!(controller.snapshot().overflow_in_flight, 32);
        drop(running);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
        let legacy = PoolController::new(test_config(64, 256));
        assert_eq!(legacy.snapshot().overflow_max_in_flight, 16);
    }

    fn one_stream(max_overflow_in_flight: usize) -> PoolController {
        PoolController::new(TrafficControlConfig {
            max_overflow_in_flight,
            subscription_wait_ms: 20,
            ..test_config(64, 256)
        })
    }

    #[tokio::test]
    async fn paid_lane_waiters_are_served_in_bank_order_and_never_overtaken() {
        let controller = one_stream(1);
        let held = controller.try_acquire_overflow().expect("the one stream");
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let first = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire_overflow_until(Some("lanes/a"), far).await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        let second = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire_overflow_until(Some("lanes/b"), far).await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        let parked = controller.snapshot();
        assert_eq!(parked.overflow_queue_depth, 2, "both waiters are visible");
        assert_eq!(parked.overflow_in_flight, 1);
        assert!(
            controller.try_acquire_overflow().is_none(),
            "a newcomer cannot overtake the bank even if a stream were free"
        );
        drop(held);
        let first = first
            .await
            .unwrap()
            .expect("first parked waiter is served first");
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            controller.snapshot().overflow_queue_depth,
            1,
            "second still parked"
        );
        assert!(controller.try_acquire_overflow().is_none());
        drop(first);
        let second = second.await.unwrap().expect("second served next");
        let served = controller.snapshot();
        assert_eq!(served.overflow_queue_depth, 0);
        assert_eq!(served.overflow_in_flight, 1);
        assert_eq!(served.overflow_waits_total, 2);
        assert!(served.overflow_wait_ms_max >= 30, "{served:?}");
        assert_eq!(served.overflow_queue_timeout_total, 0);
        drop(second);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
    }

    #[tokio::test]
    async fn raising_the_live_ceiling_serves_parked_waiters_and_a_cut_drains() {
        let controller = one_stream(1);
        let held = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let waiter = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire_overflow_until(Some("lanes/a"), far).await })
        };
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(controller.snapshot().overflow_queue_depth, 1);
        assert_eq!(controller.set_overflow_limit(2), 2);
        let served = waiter
            .await
            .unwrap()
            .expect("the raise hands the waiter a stream");
        let snap = controller.snapshot();
        assert_eq!(
            (snap.overflow_in_flight, snap.overflow_max_in_flight),
            (2, 2)
        );
        assert_eq!(
            controller.set_overflow_limit(1),
            1,
            "a cut is accepted while over it"
        );
        assert!(
            controller.try_acquire_overflow().is_none(),
            "nothing admits above the cut"
        );
        drop(served);
        drop(held);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
        assert!(
            controller.try_acquire_overflow().is_some(),
            "one stream again"
        );
        assert_eq!(controller.set_overflow_limit(0), 1, "floor");
        assert_eq!(
            controller.set_overflow_limit(10_000),
            MAX_OVERFLOW_STREAMS,
            "ceiling"
        );
    }

    #[tokio::test]
    async fn a_parked_paid_waiter_times_out_at_its_deadline_and_is_counted() {
        let controller = one_stream(1);
        let held = controller.try_acquire_overflow().unwrap();
        let soon = tokio::time::Instant::now() + Duration::from_millis(60);
        let result = controller
            .acquire_overflow_until(Some("lanes/a"), soon)
            .await;
        assert!(
            matches!(result, Err(AcquireError::QueueTimeout)),
            "a parked waiter past its deadline reports a queue timeout"
        );
        let snap = controller.snapshot();
        assert_eq!(snap.overflow_queue_timeout_total, 1);
        assert_eq!(
            snap.overflow_queue_depth, 0,
            "the dead waiter left the bank"
        );
        assert_eq!(snap.overflow_in_flight, 1);
        drop(held);
        assert!(
            controller.try_acquire_overflow().is_some(),
            "the stream was not leaked"
        );
    }

    fn spawn_wait(
        controller: &PoolController,
        key: &'static str,
        deadline: tokio::time::Instant,
    ) -> tokio::task::JoinHandle<Result<OverflowPermit, AcquireError>> {
        let c = controller.clone();
        tokio::spawn(async move { c.acquire_overflow_until(Some(key), deadline).await })
    }

    async fn settle() {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }

    /// BEY-7767: exercise the serving queue, not a model of the limiter.
    /// Polling each future once fixes bank order without scheduler sleeps.
    #[tokio::test]
    async fn bey_7767_adaptive_recovery_fills_waiters_in_round_robin_order() {
        let controller = one_stream(4);
        for _ in 0..3 {
            controller.record_overflow_burst_429();
        }
        let held = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut a1 = Box::pin(controller.acquire_overflow_until(Some("a"), far));
        let mut a2 = Box::pin(controller.acquire_overflow_until(Some("a"), far));
        let mut b = Box::pin(controller.acquire_overflow_until(Some("b"), far));
        assert!(futures_util::poll!(&mut a1).is_pending());
        assert!(futures_util::poll!(&mut a2).is_pending());
        assert!(futures_util::poll!(&mut b).is_pending());
        assert_eq!(controller.snapshot().overflow_adaptive_limit, 1.0);

        controller.record_overflow_success();
        assert_eq!(controller.snapshot().overflow_in_flight, 1);
        controller.record_overflow_success();
        let recovered = controller.snapshot();
        assert_eq!(recovered.overflow_adaptive_limit, 2.0);
        assert_eq!(
            (recovered.overflow_in_flight, recovered.overflow_queue_depth),
            (2, 2),
            "recovery must hand newly available capacity to parked requests"
        );
        assert!(controller.try_acquire_overflow().is_none());
        let a1 = a1.await.unwrap();
        assert!(futures_util::poll!(&mut a2).is_pending());
        assert!(futures_util::poll!(&mut b).is_pending());

        controller.record_overflow_success();
        controller.record_overflow_success();
        assert!(futures_util::poll!(&mut a2).is_pending());
        let b = b.await.unwrap();
        controller.record_overflow_success();
        controller.record_overflow_success();
        let a2 = a2.await.unwrap();
        for _ in 0..10 {
            controller.record_overflow_success();
        }
        assert_eq!(controller.snapshot().overflow_adaptive_limit, 4.0);
        assert!(controller.try_acquire_overflow().is_none());
        drop((held, a1, b, a2));
        assert_eq!(controller.snapshot().overflow_queue_depth, 0);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 0);
    }

    #[tokio::test]
    async fn bey_7767_cancelled_handoff_keeps_zero_active_queue_moving() {
        let controller = one_stream(1);
        let held = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut cancelled = Box::pin(controller.acquire_overflow_until(Some("a"), far));
        let mut next = Box::pin(controller.acquire_overflow_until(Some("b"), far));
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(held); // The oneshot owns the last permit; no request is running.
        drop(cancelled); // Cancel before the future accepts its handoff.
        let recovered = controller.snapshot();
        assert_eq!(
            (recovered.overflow_in_flight, recovered.overflow_queue_depth),
            (1, 0),
            "cancellation must return the handed permit through the fair bank"
        );
        let next = next.await.unwrap();
        drop(next);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 0);
    }

    #[tokio::test]
    async fn bey_7767_cancelled_recovery_handoff_returns_both_permits() {
        let controller = one_stream(2);
        controller.record_overflow_burst_429();
        let held = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut cancelled = Box::pin(controller.acquire_overflow_until(Some("a"), far));
        let mut next = Box::pin(controller.acquire_overflow_until(Some("b"), far));
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert!(futures_util::poll!(&mut next).is_pending());
        controller.record_overflow_success();
        controller.record_overflow_success();
        assert_eq!(controller.snapshot().overflow_in_flight, 2);
        drop(cancelled);
        assert_eq!(controller.snapshot().overflow_queue_depth, 0);
        let next = next.await.unwrap();
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 2);
        drop((held, next));
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 0);
    }

    #[tokio::test]
    async fn bey_7767_cancellation_before_handoff_preserves_live_waiters() {
        let controller = one_stream(1);
        let held = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut cancelled = Box::pin(controller.acquire_overflow_until(Some("a"), far));
        let mut next = Box::pin(controller.acquire_overflow_until(Some("b"), far));
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(cancelled);
        assert_eq!(controller.snapshot().overflow_queue_depth, 1);
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 1);
        drop(held);
        drop(next.await.unwrap());
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 0);
    }

    #[tokio::test]
    async fn bey_7767_cancelled_handoff_respects_a_cut_with_waiters() {
        let controller = one_stream(2);
        let held = controller.try_acquire_overflow().unwrap();
        let other = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut cancelled = Box::pin(controller.acquire_overflow_until(Some("a"), far));
        let mut next = Box::pin(controller.acquire_overflow_until(Some("b"), far));
        assert!(futures_util::poll!(&mut cancelled).is_pending());
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(held);
        controller.set_overflow_limit(1);
        drop(cancelled);
        controller.record_overflow_success();
        assert_eq!(controller.snapshot().overflow_in_flight, 1);
        assert_eq!(controller.snapshot().overflow_queue_depth, 1);
        assert!(futures_util::poll!(&mut next).is_pending());
        drop(other);
        drop(next.await.unwrap());
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 0);
    }

    #[tokio::test]
    async fn bey_7767_recovery_does_not_extend_a_parked_deadline() {
        let controller = one_stream(2);
        controller.record_overflow_burst_429();
        let held = controller.try_acquire_overflow().unwrap();
        let soon = tokio::time::Instant::now() + Duration::from_millis(10);
        let mut expired = Box::pin(controller.acquire_overflow_until(Some("a"), soon));
        assert!(futures_util::poll!(&mut expired).is_pending());
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert!(matches!(expired.await, Err(AcquireError::QueueTimeout)));
        controller.record_overflow_success();
        controller.record_overflow_success();
        assert_eq!(controller.snapshot().overflow_queue_depth, 0);
        assert_eq!(controller.snapshot().overflow_queue_timeout_total, 1);
        drop(held);
        assert_eq!(controller.inner.overflow_admission.snapshot().0, 0);
    }

    /// BEY-7216 (2): a waiter stays in the bank until it owns both the
    /// stream and the adaptive permit, which the releaser hands over in bank
    /// order; a newcomer never takes a permit ahead of it, and every waiter
    /// is visible in `overflow_queue_depth`.
    #[tokio::test]
    async fn a_release_hands_its_adaptive_permit_to_the_next_waiter_in_bank_order() {
        let controller = one_stream(2);
        // One burst 429 on a ceiling of 2 leaves 1.4 -> one adaptive slot.
        controller.record_overflow_burst_429();
        let held = controller
            .try_acquire_overflow()
            .expect("the single adaptive slot");
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let first = spawn_wait(&controller, "lanes/a", far);
        settle().await;
        let second = spawn_wait(&controller, "lanes/b", far);
        settle().await;
        let parked = controller.snapshot();
        assert_eq!(
            (parked.overflow_in_flight, parked.overflow_queue_depth),
            (1, 2),
            "waiters stay in the bank until they own stream and permit"
        );
        assert!(
            controller.try_acquire_overflow().is_none(),
            "a newcomer never overtakes parked waiters, gate open or shut"
        );
        drop(held);
        let first = first
            .await
            .unwrap()
            .expect("handed the permit with the stream");
        settle().await;
        let served = controller.snapshot();
        assert_eq!(
            (served.overflow_in_flight, served.overflow_queue_depth),
            (1, 1)
        );
        assert!(controller.try_acquire_overflow().is_none());
        drop(first);
        let second = second.await.unwrap().expect("second served next");
        assert_eq!(controller.snapshot().overflow_queue_depth, 0);
        drop(second);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
    }

    /// A burst of upstream 429s shrinks the adaptive gate below what is out:
    /// the next release retires its permit instead of handing it on, and the
    /// waiter is served by the first release that fits the gate.
    #[tokio::test]
    async fn an_adaptive_shrink_retires_the_released_permit_until_the_gate_fits() {
        let controller = one_stream(2);
        let a = controller.try_acquire_overflow().unwrap();
        let b = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let waiter = spawn_wait(&controller, "lanes/a", far);
        settle().await;
        assert_eq!(controller.snapshot().overflow_queue_depth, 1);
        controller.record_overflow_burst_429();
        drop(a);
        settle().await;
        let shrunk = controller.snapshot();
        assert_eq!(
            (shrunk.overflow_in_flight, shrunk.overflow_queue_depth),
            (1, 1),
            "the released permit retired; the waiter stays parked"
        );
        drop(b);
        let served = waiter
            .await
            .unwrap()
            .expect("the next release fits the gate and hands over");
        assert_eq!(controller.snapshot().overflow_in_flight, 1);
        drop(served);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
    }

    /// BEY-7216 (1): a live cut retires streams as they are released even
    /// while waiters are queued; hand-off resumes once the bank is within the
    /// new limit.
    #[tokio::test]
    async fn a_cut_retires_streams_on_release_even_with_queued_waiters() {
        let controller = one_stream(2);
        let a = controller.try_acquire_overflow().unwrap();
        let b = controller.try_acquire_overflow().unwrap();
        let far = tokio::time::Instant::now() + Duration::from_secs(5);
        let waiter = spawn_wait(&controller, "lanes/a", far);
        settle().await;
        assert_eq!(controller.set_overflow_limit(1), 1);
        drop(a);
        settle().await;
        let cut = controller.snapshot();
        assert_eq!(
            (
                cut.overflow_in_flight,
                cut.overflow_max_in_flight,
                cut.overflow_queue_depth
            ),
            (1, 1, 1),
            "the excess stream retired instead of being handed on"
        );
        drop(b);
        let served = waiter
            .await
            .unwrap()
            .expect("within the cut, the next release hands over");
        assert_eq!(controller.snapshot().overflow_in_flight, 1);
        assert!(controller.try_acquire_overflow().is_none());
        drop(served);
        assert_eq!(controller.snapshot().overflow_in_flight, 0);
    }

    /// BEY-7216 (3): limit changes are one critical section, so interleaved
    /// set/clear calls always leave the published limit and the adaptive
    /// ceiling matching the last call.
    #[test]
    fn concurrent_limit_changes_publish_a_coherent_ceiling() {
        let controller = PoolController::new(test_config(64, 256));
        let threads: Vec<_> = (0..8)
            .map(|lane| {
                let c = controller.clone();
                std::thread::spawn(move || {
                    for step in 0..200 {
                        c.set_overflow_limit(if (lane + step) % 2 == 0 { 1 } else { 64 });
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        let last = controller.set_overflow_limit(32);
        let snap = controller.snapshot();
        assert_eq!(snap.overflow_max_in_flight, last);
        assert_eq!(
            snap.overflow_adaptive_limit as usize, 32,
            "the adaptive ceiling moved with the limit under the same lock"
        );
    }

    fn test_config(max_in_flight: usize, queue_capacity: usize) -> TrafficControlConfig {
        TrafficControlConfig {
            max_in_flight,
            queue_capacity,
            // What config loading derives when the key is absent.
            max_overflow_in_flight: crate::config::derived_overflow_streams(max_in_flight),
            ..TrafficControlConfig::default()
        }
    }

    #[tokio::test]
    async fn parks_until_slot_frees_instead_of_bouncing() {
        let controller = PoolController::new(test_config(1, 8));
        let first = controller
            .acquire(Some("a"), Duration::from_secs(5))
            .await
            .unwrap();
        let second = {
            let controller = controller.clone();
            tokio::spawn(async move { controller.acquire(Some("b"), Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(first); // hand off to the parked waiter
        let permit = second.await.unwrap();
        assert!(permit.is_ok(), "parked waiter must receive the freed slot");
        assert_eq!(controller.snapshot().queue_timeout_total, 0);
    }

    #[tokio::test]
    async fn wait_budget_expiry_returns_timeout() {
        let controller = PoolController::new(test_config(1, 8));
        let _held = controller
            .acquire(Some("a"), Duration::from_secs(5))
            .await
            .unwrap();
        let result = controller
            .acquire(Some("b"), Duration::from_millis(30))
            .await;
        assert!(matches!(result, Err(AcquireError::QueueTimeout)));
    }

    #[tokio::test]
    async fn duration_max_wait_refuses_without_panicking_or_leaking_the_slot() {
        let controller = PoolController::new(test_config(1, 8));
        let held = controller
            .acquire(Some("holder"), Duration::from_secs(5))
            .await
            .unwrap();

        let refused = controller.acquire(Some("hostile"), Duration::MAX).await;
        assert!(matches!(refused, Err(AcquireError::QueueTimeout)));
        let snapshot = controller.snapshot();
        assert_eq!(snapshot.queue_depth, 0, "the refused waiter is reconciled");
        assert_eq!(snapshot.queue_timeout_total, 1);
        assert_eq!(snapshot.in_flight, 1, "the held permit remains accounted");

        drop(held);
        let later = controller
            .acquire(Some("later"), Duration::from_secs(1))
            .await
            .expect("an ordinary acquire must still receive the sole slot");
        drop(later);
        assert_eq!(controller.snapshot().in_flight, 0);
    }

    #[tokio::test]
    async fn queue_overflow_sheds_load() {
        let controller = PoolController::new(test_config(1, 1));
        let _held = controller
            .acquire(Some("a"), Duration::from_secs(5))
            .await
            .unwrap();
        let parked = {
            let controller = controller.clone();
            tokio::spawn(async move { controller.acquire(Some("b"), Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        // Queue capacity is 1 and one waiter is parked — the next arrival is shed.
        let result = controller.acquire(Some("c"), Duration::from_secs(5)).await;
        assert!(matches!(result, Err(AcquireError::QueueFull)));
        drop(_held);
        assert!(parked.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn handoff_is_round_robin_across_traces() {
        let controller = PoolController::new(test_config(1, 16));
        let held = controller
            .acquire(Some("a"), Duration::from_secs(5))
            .await
            .unwrap();
        // Trace "a" parks two more waiters; trace "b" parks one after them.
        let a1 = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire(Some("a"), Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let a2 = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire(Some("a"), Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let b1 = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire(Some("b"), Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Free the slot: "a" (first in rr) is served first.
        drop(held);
        let first = a1.await.unwrap().unwrap();
        // Free again: round-robin means "b" is served before a's second waiter.
        drop(first);
        let second = b1.await.unwrap().unwrap();
        drop(second);
        assert!(a2.await.unwrap().is_ok());
    }

    /// Park one waiter per key, in order, behind the held sole slot; then free
    /// one slot at a time and return the arrival indices in service order.
    async fn served_order(keys: [&str; 3]) -> Vec<usize> {
        use futures_util::FutureExt;
        let controller = PoolController::new(test_config(1, 16));
        let mut permit = controller
            .acquire(Some("holder"), Duration::from_secs(5))
            .await
            .unwrap();
        let mut parked: Vec<_> = keys
            .iter()
            .map(|&key| Box::pin(controller.acquire(Some(key), Duration::from_secs(5))))
            .collect();
        for waiter in &mut parked {
            assert!(waiter.as_mut().now_or_never().is_none(), "must park");
        }
        let mut served = Vec::new();
        for _ in 0..keys.len() {
            // Fresh cooperative budget for this round's synchronous polls.
            tokio::task::yield_now().await;
            drop(permit);
            let mut next = None;
            for (index, waiter) in parked.iter_mut().enumerate() {
                if served.contains(&index) {
                    continue;
                }
                if let Some(result) = waiter.as_mut().now_or_never() {
                    assert!(next.is_none(), "one freed slot serves one waiter");
                    next = Some((index, result.expect("the handed slot is a permit")));
                }
            }
            let (index, handed) = next.expect("a freed slot reaches a parked waiter");
            served.push(index);
            permit = handed;
        }
        drop(permit);
        served
    }

    #[tokio::test]
    async fn lane_sessions_park_as_separate_buckets_def_1560() {
        let lane = "lanes/bw-tools/bw-tools--throttle-service";
        let main = fairness_key(Some(lane), Some("cc-session/s1")).unwrap();
        let subagent = fairness_key(Some(lane), Some("cc-session/s1/sub7")).unwrap();
        let other = fairness_key(Some(lane), Some("cc-session/s2")).unwrap();
        assert_eq!(main, format!("{lane}/cc-session/s1"));

        // Control, the pre-DEF-1560 key: the lane trace alone is ONE bucket, so
        // the lane's second session waits behind every earlier lane waiter.
        assert_eq!(served_order([lane, lane, lane]).await, [0, 1, 2]);
        // Two sessions under one lane trace are two round-robin buckets: s2 is
        // served before s1's second waiter.
        assert_eq!(served_order([&main, &main, &other]).await, [0, 2, 1]);
        // A subagent of the lane's session is its own bucket too.
        assert_eq!(served_order([&main, &main, &subagent]).await, [0, 2, 1]);
    }

    #[test]
    fn fairness_key_changes_only_lane_traces_with_a_session_def_1560() {
        let lane = "lanes/ws/ws--main";
        assert_eq!(
            fairness_key(Some(lane), Some("codex-session/cx")).as_deref(),
            Some("lanes/ws/ws--main/codex-session/cx")
        );
        // A lane with no session flow keeps the lane bucket.
        assert_eq!(fairness_key(Some(lane), None).as_deref(), Some(lane));
        assert_eq!(fairness_key(Some(lane), Some("")).as_deref(), Some(lane));
        // Every other trace keeps today's bucket byte for byte.
        for trace in ["host/wt/s1", "lanes", "lanesx/a/b", "ws/lanes/id", ""] {
            assert_eq!(
                fairness_key(Some(trace), Some("cc-session/s1")).as_deref(),
                Some(trace)
            );
        }
        assert_eq!(fairness_key(None, Some("cc-session/s1")), None);
        assert_eq!(fairness_key(None, None), None);
    }

    #[test]
    fn rate_governor_bursts_then_paces_at_refill_rate() {
        // Burst of 3 admits three immediately; the 4th is denied until refill.
        let gov = RateGovernor::new(3.0, 60.0);
        assert!(gov.try_take());
        assert!(gov.try_take());
        assert!(gov.try_take());
        assert!(!gov.try_take(), "burst exhausted");
        // Rewind the internal clock by 1s: at 60 rpm that refills exactly 1
        // token, so one more take succeeds and the next is denied again.
        {
            let mut g = gov.inner.lock();
            g.updated = Instant::now() - Duration::from_secs(1);
        }
        assert!(gov.try_take(), "1s @ 60rpm refills one token");
        assert!(!gov.try_take(), "only one token refilled");
    }

    #[test]
    fn rate_governor_refill_rate_is_floored_not_zero() {
        let gov = RateGovernor::new(1.0, 60.0);
        gov.set_refill_rpm(0.0);
        assert!(
            gov.refill_rpm() >= 1.0,
            "refill floored so it can't deadlock"
        );
    }

    #[test]
    fn rate_governor_always_built_sized_from_traffic() {
        // The governor instance always exists (the runtime toggle, #24, decides
        // whether it is consulted); config supplies its initial sizing.
        let cfg = TrafficControlConfig::default();
        assert!(!cfg.fable_governor_enabled, "dormant by default");
        let gov = RateGovernor::from_traffic(&cfg);
        assert!((gov.refill_rpm() - cfg.initial_rpm_per_account as f64).abs() < f64::EPSILON);
    }

    #[test]
    fn priority_class_string_round_trip() {
        for c in [
            PriorityClass::Bootstrap,
            PriorityClass::Interactive,
            PriorityClass::Normal,
            PriorityClass::Background,
        ] {
            assert_eq!(PriorityClass::from_str(c.as_str()), Some(c));
        }
        assert_eq!(PriorityClass::from_str("bogus"), None);
    }

    #[test]
    fn pressure_snapshot_reports_one_whole_pool_queue_depth() {
        let controller = PoolController::new(test_config(1, 64));
        {
            let mut queue = controller.inner.queue.lock();
            for id in 0..3 {
                let (tx, _rx) = oneshot::channel();
                queue.enqueue(&format!("flow-{id}"), Waiter { id, tx });
            }
        }

        let snapshot = controller.snapshot();
        assert_eq!(snapshot.queue_depth, 3);
    }

    #[test]
    fn pressure_decays_and_success_drains() {
        let controller = PoolController::new(TrafficControlConfig::default());
        controller.record_429("a");
        controller.record_429("b");
        let spilling = controller.spill_fraction();
        assert!(spilling > 0.0, "distinct-account 429s must start spill");
        for _ in 0..30 {
            controller.record_success();
        }
        assert_eq!(
            controller.spill_fraction(),
            0.0,
            "successes must drain pressure back to zero spill"
        );
    }

    #[test]
    fn spill_never_reaches_one() {
        let controller = PoolController::new(TrafficControlConfig::default());
        for i in 0..50 {
            controller.record_429(&format!("acct-{i}"));
        }
        let snapshot = controller.snapshot();
        assert!(snapshot.pressure >= 0.99);
        assert!(snapshot.spill_fraction <= SPILL_MAX + f64::EPSILON);
    }

    #[test]
    fn pool_exhausted_raises_pressure_floor() {
        let controller = PoolController::new(TrafficControlConfig::default());
        controller.record_pool_exhausted();
        assert!(controller.spill_fraction() > 0.5);
        // And it decays back on its own — nothing is latched.
        let mut state = controller.inner.pressure.lock();
        state.updated = Instant::now() - Duration::from_secs(300);
        drop(state);
        assert_eq!(controller.spill_fraction(), 0.0);
    }

    #[test]
    fn single_account_429_is_gentler_than_distinct_burst() {
        let single = PoolController::new(TrafficControlConfig::default());
        single.record_429("a");
        let multi = PoolController::new(TrafficControlConfig::default());
        multi.record_429("a");
        multi.record_429("b");
        assert!(multi.snapshot().pressure > single.snapshot().pressure);
    }

    #[tokio::test]
    async fn legacy_class_labels_do_not_reorder_parked_flows() {
        let controller = PoolController::new(test_config(1, 16));
        let held = controller
            .acquire(Some("holder"), Duration::from_secs(5))
            .await
            .unwrap();
        // Arrival order is deliberate; the historical labels are mixed.
        let bg = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(
                    Some("bg"),
                    PriorityClass::Background,
                    Duration::from_secs(5),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let normal = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(Some("n"), PriorityClass::Normal, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let interactive = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(
                    Some("i"),
                    PriorityClass::Interactive,
                    Duration::from_secs(5),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Class labels are compatibility metadata: arrival order across these
        // distinct flows remains the fair-bank order.
        drop(held);
        let first = bg.await.unwrap().unwrap();
        drop(first);
        let second = normal.await.unwrap().unwrap();
        drop(second);
        assert!(
            interactive.await.unwrap().is_ok(),
            "the last parked flow is served after the earlier fair turns"
        );
        assert_eq!(controller.snapshot().queue_timeout_total, 0);
    }

    #[tokio::test]
    async fn round_robin_spans_all_legacy_class_labels() {
        let controller = PoolController::new(test_config(1, 16));
        let held = controller
            .acquire_classed(
                Some("a"),
                PriorityClass::Interactive,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        // Trace "a" parks two differently-labelled waiters; trace "b" parks
        // one after them. One global bank must still yield a1, b1, a2.
        let a1 = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(Some("a"), PriorityClass::Background, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let a2 = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(Some("a"), PriorityClass::Bootstrap, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let b1 = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(Some("b"), PriorityClass::Normal, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        drop(held);
        let first = a1.await.unwrap().unwrap();
        drop(first);
        let second = b1.await.unwrap().unwrap();
        drop(second);
        assert!(a2.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn bootstrap_labels_cannot_jump_an_earlier_ordinary_flow() {
        let controller = PoolController::new(test_config(1, 16));
        let held = controller
            .acquire(Some("holder"), Duration::from_secs(5))
            .await
            .unwrap();

        let ordinary = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(
                    Some("ordinary"),
                    PriorityClass::Interactive,
                    Duration::from_secs(5),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let a = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(
                    Some("claude-priority/a"),
                    PriorityClass::Bootstrap,
                    Duration::from_secs(5),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let b = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(
                    Some("claude-priority/b"),
                    PriorityClass::Bootstrap,
                    Duration::from_secs(5),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let c = {
            let controller = controller.clone();
            tokio::spawn(async move {
                controller
                    .acquire_classed(
                        Some("claude-priority/c"),
                        PriorityClass::Bootstrap,
                        Duration::from_secs(5),
                    )
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        drop(held);
        let ordinary_permit = ordinary.await.unwrap().unwrap();
        assert!(
            !a.is_finished() && !b.is_finished() && !c.is_finished(),
            "later bootstrap labels must not jump the earlier fair turn"
        );
        drop(ordinary_permit);
        let a_permit = a.await.unwrap().unwrap();
        drop(a_permit);
        let b_permit = b.await.unwrap().unwrap();
        drop(b_permit);
        let c_permit = c.await.unwrap().unwrap();
        drop(c_permit);
    }

    #[tokio::test]
    async fn legacy_class_labels_have_identical_admission() {
        // Compatibility labels cannot change immediate admission or handoff.
        for class in [PriorityClass::Normal, PriorityClass::Background] {
            let controller = PoolController::new(test_config(1, 8));
            // Immediate admission with headroom, regardless of class.
            let held = controller
                .acquire_classed(Some("a"), class, Duration::from_secs(5))
                .await
                .unwrap();
            let parked = {
                let c = controller.clone();
                tokio::spawn(async move {
                    c.acquire_classed(Some("b"), class, Duration::from_secs(5))
                        .await
                })
            };
            tokio::time::sleep(Duration::from_millis(20)).await;
            drop(held);
            assert!(
                parked.await.unwrap().is_ok(),
                "{class:?} waiter must receive the freed slot"
            );
            let snapshot = controller.snapshot();
            assert_eq!(snapshot.queue_timeout_total, 0);
            assert_eq!(snapshot.queue_rejected_total, 0);
        }
    }

    #[tokio::test]
    async fn compatibility_acquire_shares_the_global_round_robin() {
        // A plain waiter and a compatibility-labelled waiter share one bank.
        let controller = PoolController::new(test_config(1, 16));
        let held = controller
            .acquire(Some("a"), Duration::from_secs(5))
            .await
            .unwrap();
        let plain_a = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire(Some("a"), Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let plain_a2 = {
            let c = controller.clone();
            tokio::spawn(async move { c.acquire(Some("a"), Duration::from_secs(5)).await })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let classed_b = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(Some("b"), PriorityClass::Normal, Duration::from_secs(5))
                    .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;

        drop(held);
        let first = plain_a.await.unwrap().unwrap();
        // Round-robin across the shared bank: "b" beats a's second waiter.
        drop(first);
        let second = classed_b.await.unwrap().unwrap();
        drop(second);
        assert!(plain_a2.await.unwrap().is_ok());
    }

    #[tokio::test]
    async fn dead_labelled_waiter_falls_through_to_next_flow() {
        // A cancelled (aborted) Interactive waiter never runs its timeout
        // cleanup, so a dead entry sits in the highest bank. A freed slot
        // must drain it and fall through to the parked Background waiter —
        // the slot is never lost and waiting_total never underflows.
        let controller = PoolController::new(test_config(1, 16));
        let held = controller
            .acquire(Some("holder"), Duration::from_secs(5))
            .await
            .unwrap();
        let doomed = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(
                    Some("i"),
                    PriorityClass::Interactive,
                    Duration::from_secs(5),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        let bg = {
            let c = controller.clone();
            tokio::spawn(async move {
                c.acquire_classed(
                    Some("bg"),
                    PriorityClass::Background,
                    Duration::from_secs(5),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(20)).await;
        doomed.abort();
        let _ = doomed.await;

        drop(held);
        let permit = bg.await.unwrap();
        assert!(
            permit.is_ok(),
            "freed slot must skip the dead waiter and reach the next flow"
        );
        drop(permit);
        assert_eq!(controller.snapshot().queue_depth, 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn cancelled_parked_waiter_returns_the_slot() {
        let ctrl = PoolController::new(test_config(1, 64)); // max_in_flight = 1
        for _ in 0..200 {
            let held = ctrl
                .acquire_classed(
                    Some("a"),
                    PriorityClass::Interactive,
                    Duration::from_secs(5),
                )
                .await
                .unwrap();
            // Park a second waiter, then drop its future (simulate disconnect) while freeing the permit.
            let parked = ctrl.acquire_classed(
                Some("b"),
                PriorityClass::Interactive,
                Duration::from_secs(5),
            );
            tokio::pin!(parked);
            // poll once to enqueue, then drop the future and the held permit together
            let _ = futures_util::poll!(&mut parked);
            drop(held); // triggers handoff → send() into the parked rx
                        // Cancellation: `tokio::pin!` rebound `parked` to a `Pin<&mut _>`,
                        // so this `drop` releases the borrow while the pinned future itself
                        // is dropped (never completed) at end of scope each iteration — the
                        // guard reclaims the handed slot there. The explicit drop documents
                        // the cancellation point.
            #[allow(clippy::drop_non_drop)]
            drop(parked);
        }
        // If the slot leaked even once, this acquire would block past the deadline.
        let ok = ctrl
            .acquire_classed(
                Some("c"),
                PriorityClass::Interactive,
                Duration::from_millis(500),
            )
            .await;
        assert!(
            ok.is_ok(),
            "pool ratcheted: a fresh acquire could not get the single slot back"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn bootstrap_label_does_not_jump_earlier_waiter() {
        let ctrl = PoolController::new(test_config(1, 64));
        let held = ctrl
            .acquire_classed(
                Some("x"),
                PriorityClass::Interactive,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        // Interactive parks first and therefore keeps the next fair turn.
        let inter = ctrl.acquire_classed(
            Some("i"),
            PriorityClass::Interactive,
            Duration::from_secs(5),
        );
        let boot =
            ctrl.acquire_classed(Some("b"), PriorityClass::Bootstrap, Duration::from_secs(5));
        tokio::pin!(inter);
        tokio::pin!(boot);
        let _ = futures_util::poll!(&mut inter);
        let _ = futures_util::poll!(&mut boot);
        drop(held);
        let winner = tokio::select! {
            _ = &mut boot => "boot",
            _ = &mut inter => "inter",
        };
        assert_eq!(
            winner, "inter",
            "a bootstrap compatibility label must not jump an earlier waiter"
        );
    }
}
