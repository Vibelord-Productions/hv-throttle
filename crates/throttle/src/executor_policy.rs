//! Explicit executor policies and bounded work classes (Lanes 2.0 Round 1
//! lane D6; TI INT-10; Linear BEY-6988).
//!
//! Classic `throttle` and the RC agent serve through the same
//! `edge_runtime::serve`. Before this module the classic binary capped
//! Tokio's blocking pool at 64 threads while the RC agent called
//! `Runtime::new()` (Tokio's default, 512): equal serving code with unequal
//! resource envelopes. Both edges now build their runtime from the ONE
//! [`EDGE_EXECUTOR_POLICY`]. RC's worker commands build theirs from
//! [`RC_COMMAND_EXECUTOR_POLICY`], which states Tokio's defaults explicitly
//! instead of inheriting them silently: that covers the one-shot
//! `worker probe|qualify` AND the long-running `worker run` supervisor (a
//! claim-poll loop until SIGTERM that owns and reaps job containers). The
//! supervisor therefore still runs on Tokio's unbounded default with no work
//! class for owned-child reaping (INT-10's "permits until ... owned-child
//! reaping actually finish"); that is open, recorded in the bounds table.
//!
//! **A thread cap is not a control reservation.** `reqwest` resolves names
//! through `tokio::net::lookup_host`, which is itself `spawn_blocking` on
//! the runtime's blocking pool, so every outbound CONNECT needs a free
//! blocking thread (the v0.6.11 wedge, where Fleet monitor decodes held every
//! thread). Capping the pool bounds how many threads exist; it does not say
//! that any of them stay free for DNS, the accept path's credential saves or
//! essential control. A policy therefore names a [`ExecutorPolicy::control_reserve`]:
//! blocking threads that no bounded work class may occupy.
//! [`ExecutorPolicy::validate`] refuses a policy whose class budgets plus the
//! reserve exceed the cap, i.e. one where the cap would be standing in for
//! the reservation, and [`ExecutorPolicy::build_runtime`] refuses to build
//! such a runtime.
//!
//! **Work classes inside the edge.** Bulk or tenant work admitted onto the
//! blocking pool belongs to a named [`WorkClass`] with its own permit cap,
//! grouped into a [`WorkClassPolicy`] with a thread budget carved out of the
//! edge envelope beside the reserve. The edge carries two groups today:
//!
//! - [`LANE_BUS_WORK_POLICY`]: lane-bus work inside the edge. Its
//!   `lane_bus_store` class IS the lane inbox's own store gate
//!   (`lane_bus::inbox::store_gate`, adopted unchanged by [`lane_bus_work`]):
//!   the message and operation-custody routes and the role-projection apply.
//! - [`INGRESS_WORK_POLICY`]: bulk request-body parsing (`ingress_parse`, TI
//!   INT-09/INT-10). The D4 ingress governor admits its blocking-pool parses
//!   through its own `Semaphore::new(parse_workers)`, and config validation
//!   refuses a `[server.ingress] parse_workers` above this class's cap
//!   (`ingress_manifest`'s `MAX_PARSE_WORKERS` IS
//!   [`INGRESS_PARSE`]`.max_in_flight`), so no accepted configuration lets
//!   bulk parsing reach the reserve. There is one governor per
//!   `proxy::Runtime` and one such runtime per serving process.
//!
//! This is NOT the Lanes runtime host's executor policy. TI INT-10's
//! "separately qualified Lanes policy" is the Lanes runtime's own executor
//! and admission envelope (RT §5.2 defaults, §14.2 manifest), owned by Group
//! B and the Z5 manifests; it is not delivered here.
//!
//! **Process-wide accounting.** [`WorkClassLedger`] holds ONE gate per class
//! for the whole process; every caller of a class shares it, so its
//! in-flight count is the host bound, not a per-connection one
//! ([`lane_bus_work`] is the process ledger of the lane-bus group). A permit
//! is owned by the admitted work ([`WorkClassLedger::run_blocking`] moves it
//! into the blocking task), so a dropped or timed-out waiter never frees
//! capacity for work that is still queued for, or running on, a blocking
//! thread (RT §5.2/§5.4).
//!
//! What this module does NOT yet bound (measured 2026-10-29 by the R-035
//! census on the composed tree: 67 production `spawn_blocking` sites, one of
//! them [`WorkClassLedger::run_blocking`]): every other unclassified blocking
//! tenant still draws from the reserve, so the reserve is a floor guaranteed
//! against the bounded classes, not an exclusive DNS pool. Moving those
//! tenants into classes is open work recorded in
//! `docs/architecture/throttle-scaling-and-restarts.md`.

use std::sync::OnceLock;
use std::time::Duration;

use tokio::sync::Semaphore;

/// One bounded work class admitted onto a runtime's blocking pool.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkClass {
    /// Stable snake_case name; also the metric-name segment.
    pub name: &'static str,
    /// Permits the class may hold at once, process-wide.
    pub max_in_flight: usize,
}

/// A named group of work classes with one thread budget inside an
/// [`ExecutorPolicy`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WorkClassPolicy {
    /// Stable snake_case name; also the metric-name segment.
    pub name: &'static str,
    /// Blocking threads the group's classes may occupy together.
    pub max_threads: usize,
    pub classes: &'static [WorkClass],
}

impl WorkClassPolicy {
    /// The sum of the classes' permit caps (saturating).
    pub fn classes_total(&self) -> usize {
        self.classes.iter().fold(0usize, |total, class| {
            total.saturating_add(class.max_in_flight)
        })
    }
}

/// One runtime's explicit executor policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecutorPolicy {
    pub name: &'static str,
    /// Tokio worker threads; `None` keeps Tokio's default (one per core).
    pub worker_threads: Option<usize>,
    /// Hard cap on the Tokio blocking pool (`max_blocking_threads`).
    pub max_blocking_threads: usize,
    /// Blocking threads no bounded work class may occupy: DNS resolution,
    /// the accept path's credential saves and every still-unclassified
    /// blocking tenant share them. It is a floor guaranteed AGAINST the
    /// classes, not an exclusive DNS pool.
    pub control_reserve: usize,
    /// The bounded work-class groups admitted onto this runtime's pool.
    pub work: &'static [WorkClassPolicy],
}

/// Why a policy is refused. Every arm is a configuration defect: the
/// runtime is never built from a refused policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PolicyRefusal {
    NoBlockingThreads,
    ZeroWorkerThreads,
    NoControlReserve,
    /// A class with no permits (a class that admits nothing is a typo, not a
    /// bound).
    EmptyClass(&'static str),
    /// Two classes (in any group) share a name, so their metrics and gates
    /// would alias.
    DuplicateClass(&'static str),
    /// A group's classes can hold more permits than its thread budget.
    GroupOverBudget {
        group: &'static str,
        classes_total: usize,
        max_threads: usize,
    },
    /// The group budgets plus the control reserve exceed the blocking cap:
    /// bounded work could occupy the reserve, so the cap would be standing
    /// in for the control reservation.
    ReserveSharedWithWork {
        work_total: usize,
        control_reserve: usize,
        max_blocking_threads: usize,
    },
}

impl std::fmt::Display for PolicyRefusal {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoBlockingThreads => write!(formatter, "max_blocking_threads is 0"),
            Self::ZeroWorkerThreads => write!(formatter, "worker_threads is Some(0)"),
            Self::NoControlReserve => write!(formatter, "control_reserve is 0"),
            Self::EmptyClass(name) => write!(formatter, "work class {name} has no permits"),
            Self::DuplicateClass(name) => write!(formatter, "work class {name} is declared twice"),
            Self::GroupOverBudget {
                group,
                classes_total,
                max_threads,
            } => write!(
                formatter,
                "work group {group} classes hold {classes_total} permits over its {max_threads}-thread budget"
            ),
            Self::ReserveSharedWithWork {
                work_total,
                control_reserve,
                max_blocking_threads,
            } => write!(
                formatter,
                "work budgets {work_total} + control reserve {control_reserve} exceed \
                 max_blocking_threads {max_blocking_threads}: the thread cap would stand in \
                 for the control reservation"
            ),
        }
    }
}

impl std::error::Error for PolicyRefusal {}

impl ExecutorPolicy {
    /// The sum of the work groups' thread budgets (saturating).
    pub fn work_total(&self) -> usize {
        self.work.iter().fold(0usize, |total, group| {
            total.saturating_add(group.max_threads)
        })
    }

    /// Blocking threads not claimed by the reserve nor by any work group:
    /// headroom for a future class.
    pub fn unassigned_threads(&self) -> usize {
        self.max_blocking_threads
            .saturating_sub(self.control_reserve)
            .saturating_sub(self.work_total())
    }

    /// Refuse a policy whose bounded work could occupy the control reserve,
    /// or whose classes/groups are malformed.
    pub fn validate(&self) -> Result<(), PolicyRefusal> {
        if self.max_blocking_threads == 0 {
            return Err(PolicyRefusal::NoBlockingThreads);
        }
        if self.worker_threads == Some(0) {
            return Err(PolicyRefusal::ZeroWorkerThreads);
        }
        if self.control_reserve == 0 {
            return Err(PolicyRefusal::NoControlReserve);
        }
        let mut seen: Vec<&'static str> = Vec::new();
        for group in self.work {
            for class in group.classes {
                if class.max_in_flight == 0 {
                    return Err(PolicyRefusal::EmptyClass(class.name));
                }
                if seen.contains(&class.name) {
                    return Err(PolicyRefusal::DuplicateClass(class.name));
                }
                seen.push(class.name);
            }
            let classes_total = group.classes_total();
            if classes_total > group.max_threads {
                return Err(PolicyRefusal::GroupOverBudget {
                    group: group.name,
                    classes_total,
                    max_threads: group.max_threads,
                });
            }
        }
        let work_total = self.work_total();
        if work_total.saturating_add(self.control_reserve) > self.max_blocking_threads {
            return Err(PolicyRefusal::ReserveSharedWithWork {
                work_total,
                control_reserve: self.control_reserve,
                max_blocking_threads: self.max_blocking_threads,
            });
        }
        Ok(())
    }

    /// Build the multi-thread Tokio runtime this policy describes (all
    /// drivers enabled). A refused policy is an `InvalidInput` error and no
    /// runtime is built.
    pub fn build_runtime(&self) -> std::io::Result<tokio::runtime::Runtime> {
        self.validate().map_err(|refusal| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("executor policy {}: {refusal}", self.name),
            )
        })?;
        let mut builder = tokio::runtime::Builder::new_multi_thread();
        builder
            .enable_all()
            .max_blocking_threads(self.max_blocking_threads);
        if let Some(workers) = self.worker_threads {
            builder.worker_threads(workers);
        }
        builder.build()
    }
}

/// The lane-bus store class: lane inbox route work on the blocking pool
/// (`lane_bus::inbox::store_gate`: the message and operation-custody routes,
/// and the role-projection apply of `lane_bus::roles`). Its permits are the
/// inbox's own `LANE_BUS_STORE_CONCURRENCY`, so the inbox and the policy
/// cannot disagree.
pub const LANE_BUS_WORK_CLASSES: &[WorkClass] = &[WorkClass {
    name: "lane_bus_store",
    max_in_flight: crate::lane_bus::inbox::LANE_BUS_STORE_CONCURRENCY,
}];

/// [`LANE_BUS_WORK_CLASSES`]`[0]`.
pub const LANE_BUS_STORE: WorkClass = LANE_BUS_WORK_CLASSES[0];

/// Lane-bus work inside the edge process. The 4-thread budget leaves room
/// for one more lane-bus class of 2 (turn-delivery reads are the named
/// candidate) without touching the reserve. Not the Lanes runtime host's
/// executor policy (see the module docs).
pub const LANE_BUS_WORK_POLICY: WorkClassPolicy = WorkClassPolicy {
    name: "lane_bus",
    max_threads: 4,
    classes: LANE_BUS_WORK_CLASSES,
};

/// The bulk-parsing class: the ingress governor's blocking-pool parse
/// workers (bodies above `inline_parse_max_bytes`). Its cap IS the ceiling
/// config validation allows for `[server.ingress] parse_workers`.
pub const INGRESS_WORK_CLASSES: &[WorkClass] = &[WorkClass {
    name: "ingress_parse",
    max_in_flight: 8,
}];

/// [`INGRESS_WORK_CLASSES`]`[0]`.
pub const INGRESS_PARSE: WorkClass = INGRESS_WORK_CLASSES[0];

/// Bulk request parsing inside the edge process (TI INT-09/INT-10).
pub const INGRESS_WORK_POLICY: WorkClassPolicy = WorkClassPolicy {
    name: "ingress",
    max_threads: 8,
    classes: INGRESS_WORK_CLASSES,
};

/// The ONE shared edge policy (classic `throttle` daemon and RC agent).
///
/// 64 blocking threads is classic's long-standing cap (the v0.6.11 DNS wedge
/// rationale in `src/main.rs`); 48 of them are reserved against every bounded
/// class, the lane-bus group may occupy 4, the ingress group 8, and 4 stay
/// unassigned for the next edge class. Worker threads keep Tokio's per-core
/// default, as before.
pub const EDGE_EXECUTOR_POLICY: ExecutorPolicy = ExecutorPolicy {
    name: "edge",
    worker_threads: None,
    max_blocking_threads: 64,
    control_reserve: 48,
    work: &[LANE_BUS_WORK_POLICY, INGRESS_WORK_POLICY],
};

/// RC's worker commands: the one-shot `worker probe|qualify` and the
/// long-running `worker run` supervisor (claim-poll loop until SIGTERM; it
/// owns and reaps job containers). Not an edge and no bounded classes:
/// Tokio's defaults (per-core workers, 512 blocking threads) stated
/// explicitly so a change is a reviewed diff. The supervisor's owned-child
/// reaping has no work class yet (open; see the module docs).
pub const RC_COMMAND_EXECUTOR_POLICY: ExecutorPolicy = ExecutorPolicy {
    name: "rc-command",
    worker_threads: None,
    max_blocking_threads: 512,
    control_reserve: 512,
    work: &[],
};

/// The edge runtime (classic daemon and RC agent).
pub fn build_edge_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    EDGE_EXECUTOR_POLICY.build_runtime()
}

/// Why [`WorkClassLedger::run_blocking`] did not run the work.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WorkRefusal {
    /// The class is not part of this ledger's policy.
    UnknownClass(&'static str),
    /// No permit within the caller's wait: the class is at its cap.
    Busy(&'static str),
    /// The blocking task ended without a result (it panicked or the runtime
    /// is shutting down). Its permit was released when it ended.
    Stopped(&'static str),
}

/// One class's process-wide usage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassUsage {
    pub class: WorkClass,
    /// Permits held right now by admitted work: executing on a blocking
    /// thread, or queued on the blocking pool for one (a saturated pool
    /// leaves an admitted task holding its permit before it runs). Waiters
    /// that have not been admitted hold none.
    pub in_flight: usize,
}

/// The process-wide permit ledger of one [`WorkClassPolicy`]: one gate per
/// class, in policy order. Gates live for the whole process.
pub struct WorkClassLedger {
    policy: WorkClassPolicy,
    gates: Box<[&'static Semaphore]>,
}

impl WorkClassLedger {
    /// A ledger with one fresh gate per class. The gates are leaked on
    /// purpose: a ledger is built once per process (or once per test) and
    /// its gates must outlive every permit moved into a blocking task.
    pub fn new(policy: WorkClassPolicy) -> Self {
        let gates = policy
            .classes
            .iter()
            .map(|class| -> &'static Semaphore {
                Box::leak(Box::new(Semaphore::new(class.max_in_flight)))
            })
            .collect();
        Self { policy, gates }
    }

    pub fn policy(&self) -> &WorkClassPolicy {
        &self.policy
    }

    fn index(&self, class: WorkClass) -> Option<usize> {
        self.policy
            .classes
            .iter()
            .position(|candidate| *candidate == class)
    }

    /// The class's process-wide gate. Callers that admit work themselves
    /// must move the permit into the executing closure.
    pub fn gate(&self, class: WorkClass) -> Option<&'static Semaphore> {
        self.index(class).map(|index| self.gates[index])
    }

    /// Permits of `class` held right now by admitted work; `None` for a
    /// foreign class.
    pub fn in_flight(&self, class: WorkClass) -> Option<usize> {
        self.index(class).map(|index| {
            class
                .max_in_flight
                .saturating_sub(self.gates[index].available_permits())
        })
    }

    /// Every class's current usage, in policy order.
    pub fn usage(&self) -> Vec<ClassUsage> {
        self.policy
            .classes
            .iter()
            .zip(self.gates.iter())
            .map(|(class, gate)| ClassUsage {
                class: *class,
                in_flight: class.max_in_flight.saturating_sub(gate.available_permits()),
            })
            .collect()
    }

    /// Run `work` on the blocking pool under one permit of `class`, waiting
    /// at most `wait` for the permit. The permit moves into the blocking
    /// closure and is released only when `work` returns (or unwinds), so a
    /// caller that stops awaiting never frees capacity for admitted work.
    pub async fn run_blocking<F, R>(
        &self,
        class: WorkClass,
        wait: Duration,
        work: F,
    ) -> Result<R, WorkRefusal>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let index = self
            .index(class)
            .ok_or(WorkRefusal::UnknownClass(class.name))?;
        let gate = self.gates[index];
        let permit = match tokio::time::timeout(wait, gate.acquire()).await {
            Ok(Ok(permit)) => permit,
            _ => return Err(WorkRefusal::Busy(class.name)),
        };
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            work()
        })
        .await
        .map_err(|_| WorkRefusal::Stopped(class.name))
    }
}

/// The process ledger of [`LANE_BUS_WORK_POLICY`]. It ADOPTS the lane
/// inbox's own process-wide store gate (`lane_bus::inbox::store_gate`, which
/// every production lane-bus store admission goes through via
/// `inbox::gated`), so the ledger counts exactly the permits the inbox
/// admits; it never builds a second gate for the class.
pub fn lane_bus_work() -> &'static WorkClassLedger {
    static LEDGER: OnceLock<WorkClassLedger> = OnceLock::new();
    LEDGER.get_or_init(|| WorkClassLedger {
        policy: LANE_BUS_WORK_POLICY,
        gates: Box::new([crate::lane_bus::inbox::store_gate()]),
    })
}

/// The process-wide [`LANE_BUS_STORE`] gate (the lane inbox's store gate).
pub fn lane_bus_store_gate() -> &'static Semaphore {
    lane_bus_work().gates[0]
}

/// Prometheus text for the edge policy, the lane-bus ledger and (while the
/// composition root has published an attached state-engine host) the engine
/// store-lock family. Process-wide and unlabelled; the control listener's
/// aggregate `/metrics` appends it exactly once. Reads atomics only: no
/// store, no lock wait, O(classes).
///
/// Executor series (all gauges): `throttle_executor_edge_max_blocking_threads`,
/// `throttle_executor_edge_control_reserve`,
/// `throttle_executor_edge_unassigned_threads`, per edge group `<g>`
/// (`lane_bus`, `ingress`) `throttle_executor_<g>_max_threads`, per edge
/// class `<c>` (`lane_bus_store`, `ingress_parse`)
/// `throttle_executor_<c>_permits`, and per ledger-admitted class
/// (`lane_bus_store`) `throttle_executor_<c>_in_flight`. `ingress_parse` has
/// no `in_flight` series: its permits are the ingress governor's own
/// semaphore, not a ledger gate. The store-lock series are documented on
/// `state_engine::host::StoreLockMetrics::render`.
pub fn render_metrics(include_help: bool) -> String {
    use std::fmt::Write as _;
    let ledger = lane_bus_work();
    let policy = EDGE_EXECUTOR_POLICY;
    let mut rows: Vec<(String, String, u64)> = vec![
        (
            "throttle_executor_edge_max_blocking_threads".into(),
            "Tokio blocking-pool cap of the shared edge executor policy.".into(),
            policy.max_blocking_threads as u64,
        ),
        (
            "throttle_executor_edge_control_reserve".into(),
            "Edge blocking threads no bounded work class may occupy (DNS, accept path, unclassified tenants).".into(),
            policy.control_reserve as u64,
        ),
        (
            "throttle_executor_edge_unassigned_threads".into(),
            "Edge blocking threads claimed by neither the reserve nor a work group.".into(),
            policy.unassigned_threads() as u64,
        ),
    ];
    for group in policy.work {
        rows.push((
            format!("throttle_executor_{}_max_threads", group.name),
            format!(
                "Blocking-thread budget of the {} work-class group inside the edge.",
                group.name
            ),
            group.max_threads as u64,
        ));
        for class in group.classes {
            rows.push((
                format!("throttle_executor_{}_permits", class.name),
                format!("Process-wide permit cap of the {} work class.", class.name),
                class.max_in_flight as u64,
            ));
        }
    }
    for usage in ledger.usage() {
        rows.push((
            format!("throttle_executor_{}_in_flight", usage.class.name),
            format!(
                "Permits of the {} work class held by admitted work right now (executing, or queued on the blocking pool).",
                usage.class.name
            ),
            usage.in_flight as u64,
        ));
    }
    let mut out = String::new();
    for (name, help, value) in rows {
        if include_help {
            let _ = writeln!(out, "# HELP {name} {help}");
            let _ = writeln!(out, "# TYPE {name} gauge");
        }
        let _ = writeln!(out, "{name} {value}");
    }
    #[cfg(feature = "sqlite")]
    if let Some(metrics) = crate::state_engine::host::published_store_lock_metrics() {
        out.push_str(&metrics.render(include_help));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::response::IntoResponse as _;

    #[test]
    fn shipped_policies_validate_and_keep_a_reserve_the_work_cannot_reach() {
        for policy in [EDGE_EXECUTOR_POLICY, RC_COMMAND_EXECUTOR_POLICY] {
            policy.validate().unwrap_or_else(|refusal| {
                panic!("{} refused: {refusal}", policy.name);
            });
            assert!(policy.control_reserve > 0, "{}", policy.name);
            assert!(
                policy.work_total() + policy.control_reserve <= policy.max_blocking_threads,
                "{}",
                policy.name
            );
        }
        // The edge envelope is classic's measured 64-thread cap, and the
        // reserve is a strict part of it: bounded work exists beside it.
        assert_eq!(EDGE_EXECUTOR_POLICY.max_blocking_threads, 64);
        assert_eq!(EDGE_EXECUTOR_POLICY.control_reserve, 48);
        assert_eq!(
            EDGE_EXECUTOR_POLICY.work,
            &[LANE_BUS_WORK_POLICY, INGRESS_WORK_POLICY]
        );
        assert_eq!(EDGE_EXECUTOR_POLICY.unassigned_threads(), 4);
        assert_eq!(
            LANE_BUS_STORE.max_in_flight,
            crate::lane_bus::inbox::LANE_BUS_STORE_CONCURRENCY
        );
    }

    #[test]
    fn a_policy_that_shares_the_thread_cap_as_the_control_reservation_is_refused() {
        // The INT-10 defect: "the 64-thread cap is our DNS reserve" while
        // bounded work draws from the same 64 threads.
        let shared = ExecutorPolicy {
            control_reserve: EDGE_EXECUTOR_POLICY.max_blocking_threads,
            ..EDGE_EXECUTOR_POLICY
        };
        assert_eq!(
            shared.validate(),
            Err(PolicyRefusal::ReserveSharedWithWork {
                work_total: LANE_BUS_WORK_POLICY.max_threads + INGRESS_WORK_POLICY.max_threads,
                control_reserve: 64,
                max_blocking_threads: 64,
            })
        );
        let Err(error) = shared.build_runtime() else {
            panic!("a refused policy builds no runtime");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn malformed_policies_are_refused_with_their_reason() {
        const EMPTY: &[WorkClass] = &[WorkClass {
            name: "empty",
            max_in_flight: 0,
        }];
        const DUP: &[WorkClass] = &[
            WorkClass {
                name: "twice",
                max_in_flight: 1,
            },
            WorkClass {
                name: "twice",
                max_in_flight: 1,
            },
        ];
        const WIDE: &[WorkClass] = &[WorkClass {
            name: "wide",
            max_in_flight: 9,
        }];
        let base = EDGE_EXECUTOR_POLICY;
        let group = |classes| WorkClassPolicy {
            name: "g",
            max_threads: 8,
            classes,
        };
        let cases: Vec<(ExecutorPolicy, PolicyRefusal)> = vec![
            (
                ExecutorPolicy {
                    max_blocking_threads: 0,
                    ..base
                },
                PolicyRefusal::NoBlockingThreads,
            ),
            (
                ExecutorPolicy {
                    worker_threads: Some(0),
                    ..base
                },
                PolicyRefusal::ZeroWorkerThreads,
            ),
            (
                ExecutorPolicy {
                    control_reserve: 0,
                    ..base
                },
                PolicyRefusal::NoControlReserve,
            ),
            (
                ExecutorPolicy {
                    work: Box::leak(Box::new([group(EMPTY)])),
                    ..base
                },
                PolicyRefusal::EmptyClass("empty"),
            ),
            (
                ExecutorPolicy {
                    work: Box::leak(Box::new([group(DUP)])),
                    ..base
                },
                PolicyRefusal::DuplicateClass("twice"),
            ),
            (
                ExecutorPolicy {
                    work: Box::leak(Box::new([group(WIDE)])),
                    ..base
                },
                PolicyRefusal::GroupOverBudget {
                    group: "g",
                    classes_total: 9,
                    max_threads: 8,
                },
            ),
        ];
        for (policy, expected) in cases {
            assert_eq!(policy.validate(), Err(expected));
        }
    }

    /// The configured bulk-parsing tenant cannot reach the reserve: every
    /// `[server.ingress] parse_workers` that config validation accepts fits
    /// the edge's `ingress_parse` class, and the former ceiling of 64 (the
    /// whole edge pool) is refused at load.
    #[test]
    fn the_configured_ingress_parse_workers_cannot_exceed_the_edge_ingress_class() {
        use crate::ingress_manifest::IngressManifest;
        assert!(EDGE_EXECUTOR_POLICY.work.contains(&INGRESS_WORK_POLICY));
        const { assert!(INGRESS_PARSE.max_in_flight <= INGRESS_WORK_POLICY.max_threads) };
        let default = IngressManifest::default();
        assert!(default.parse_workers <= INGRESS_PARSE.max_in_flight);
        assert_eq!(default.validate(), Ok(()), "the dev profile validates");
        let at_cap = IngressManifest {
            parse_workers: INGRESS_PARSE.max_in_flight,
            ..IngressManifest::default()
        };
        assert_eq!(at_cap.validate(), Ok(()), "the class cap itself is valid");
        for over in [
            INGRESS_PARSE.max_in_flight + 1,
            EDGE_EXECUTOR_POLICY.max_blocking_threads - EDGE_EXECUTOR_POLICY.control_reserve + 1,
            EDGE_EXECUTOR_POLICY.max_blocking_threads,
        ] {
            let manifest = IngressManifest {
                parse_workers: over,
                ..IngressManifest::default()
            };
            let Err(refusal) = manifest.validate() else {
                panic!("parse_workers {over} above the ingress class must refuse to load");
            };
            assert!(refusal.contains("parse_workers"), "{refusal}");
        }
    }

    /// The production lane-bus admission (`inbox::gated` over
    /// `inbox::store_gate`, the route wrapper every lane-bus store route
    /// uses) is what the ledger counts: same gate, and a real admission shows
    /// in the ledger's in-flight figure while its work runs.
    #[test]
    fn the_lane_bus_ledger_counts_the_inbox_store_gates_production_admissions() {
        assert!(std::ptr::eq(lane_bus_work(), lane_bus_work()));
        assert!(
            std::ptr::eq(crate::lane_bus::inbox::store_gate(), lane_bus_store_gate()),
            "the ledger's lane_bus_store gate must be the inbox's own store gate"
        );
        assert!(std::ptr::eq(
            lane_bus_store_gate(),
            lane_bus_work()
                .gate(LANE_BUS_STORE)
                .expect("lane-bus class")
        ));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .expect("runtime");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let admitted = runtime.spawn(crate::lane_bus::inbox::gated(
            crate::lane_bus::inbox::store_gate(),
            Duration::from_secs(10),
            move || {
                entered_tx.send(()).expect("test alive");
                release_rx
                    .recv_timeout(Duration::from_secs(10))
                    .expect("released");
                axum::http::StatusCode::NO_CONTENT.into_response()
            },
        ));
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the gated work runs");
        // Other lib tests may hold a permit of the same process-wide gate
        // concurrently; this admission alone guarantees at least one.
        let in_flight = lane_bus_work()
            .in_flight(LANE_BUS_STORE)
            .expect("known class");
        assert!(
            in_flight >= 1,
            "a running inbox admission must be counted (in_flight {in_flight})"
        );
        let body = render_metrics(false);
        let rendered: usize = body
            .lines()
            .find_map(|line| line.strip_prefix("throttle_executor_lane_bus_store_in_flight "))
            .and_then(|value| value.parse().ok())
            .expect("the in_flight series is rendered");
        assert!(rendered >= 1, "{body}");
        release_tx.send(()).expect("work alive");
        let response = runtime.block_on(admitted).expect("gated task");
        assert_eq!(response.status(), axum::http::StatusCode::NO_CONTENT);
    }

    #[test]
    fn a_permit_outlives_its_cancelled_waiter() {
        const ONE: &[WorkClass] = &[WorkClass {
            name: "one",
            max_in_flight: 1,
        }];
        let ledger: &'static WorkClassLedger =
            Box::leak(Box::new(WorkClassLedger::new(WorkClassPolicy {
                name: "one_group",
                max_threads: 1,
                classes: ONE,
            })));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(4)
            .enable_all()
            .build()
            .expect("runtime");
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        // The timer must be created inside the runtime context.
        let waited = runtime.block_on(async move {
            tokio::time::timeout(
                Duration::from_millis(200),
                ledger.run_blocking(ONE[0], Duration::from_secs(5), move || {
                    entered_tx.send(()).expect("test alive");
                    release_rx
                        .recv_timeout(Duration::from_secs(10))
                        .expect("released");
                }),
            )
            .await
        });
        assert!(waited.is_err(), "the caller stopped waiting");
        entered_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the job is running");
        assert_eq!(
            ledger.in_flight(ONE[0]),
            Some(1),
            "a dropped waiter must not release the running job's permit"
        );
        assert_eq!(
            runtime.block_on(ledger.run_blocking(ONE[0], Duration::from_millis(100), || ())),
            Err(WorkRefusal::Busy("one")),
            "the class stays at its cap while the job runs"
        );
        release_tx.send(()).expect("job alive");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        while ledger.in_flight(ONE[0]) != Some(0) {
            assert!(
                std::time::Instant::now() < deadline,
                "the permit is released when the job ends"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(
            runtime.block_on(ledger.run_blocking(ONE[0], Duration::from_secs(1), || 7)),
            Ok(7)
        );
        assert_eq!(
            runtime.block_on(ledger.run_blocking(LANE_BUS_STORE, Duration::from_secs(1), || ())),
            Err(WorkRefusal::UnknownClass("lane_bus_store"))
        );
    }

    /// Production text of a Rust file (everything before its unit-test module).
    fn production(source: &str) -> &str {
        source
            .split_once("#[cfg(test)]\nmod tests {")
            .map_or(source, |(production, _)| production)
    }

    fn classic_contract(source: &str) -> bool {
        let text = production(source);
        text.contains("throttle::executor_policy::build_edge_runtime()?")
            && !text.contains("max_blocking_threads(")
            && !text.contains("Builder::new_multi_thread")
            && !text.contains("Runtime::new()")
    }

    fn rc_contract(source: &str) -> bool {
        let text = production(source);
        text.matches("throttle::executor_policy::build_edge_runtime()")
            .count()
            == 1
            && text
                .matches("throttle::executor_policy::RC_COMMAND_EXECUTOR_POLICY.build_runtime()")
                .count()
                == 3
            && !text.contains("tokio::runtime::Runtime::new()")
            && !text.contains("Builder::new_multi_thread")
    }

    /// Classic and the RC agent build their serving runtime from the ONE edge
    /// policy (structural pin over both binaries' production text, bound in
    /// `verify.sh unit` through `--lib`), with in-test sabotage that reverts
    /// each to its former runtime.
    #[test]
    fn classic_and_rc_build_their_runtimes_from_the_explicit_policies() {
        let classic = include_str!("main.rs");
        let rc = include_str!("../tests/fixtures/donor/apps/throttle-rc/src/main.rs");
        assert!(
            classic_contract(classic),
            "classic builds the shared edge runtime"
        );
        assert!(
            rc_contract(rc),
            "the RC agent builds the shared edge runtime"
        );
        // In-test sabotage: revert the RC agent to Tokio's default runtime.
        let sabotaged = rc.replacen(
            "throttle::executor_policy::build_edge_runtime()",
            "tokio::runtime::Runtime::new()",
            1,
        );
        assert_ne!(sabotaged, rc, "RC sabotage premise exists");
        assert!(
            !rc_contract(&sabotaged),
            "an RC agent on Runtime::new() must turn the pin red"
        );
        let classic_sabotaged = classic.replacen(
            "throttle::executor_policy::build_edge_runtime()?",
            "tokio::runtime::Builder::new_multi_thread().max_blocking_threads(64).build()?",
            1,
        );
        assert_ne!(
            classic_sabotaged, classic,
            "classic sabotage premise exists"
        );
        assert!(!classic_contract(&classic_sabotaged));
    }

    #[test]
    fn the_edge_signals_render_each_executor_series_once() {
        let body = render_metrics(true);
        for name in [
            "throttle_executor_edge_max_blocking_threads",
            "throttle_executor_edge_control_reserve",
            "throttle_executor_edge_unassigned_threads",
            "throttle_executor_lane_bus_max_threads",
            "throttle_executor_ingress_max_threads",
            "throttle_executor_lane_bus_store_permits",
            "throttle_executor_ingress_parse_permits",
            "throttle_executor_lane_bus_store_in_flight",
        ] {
            assert_eq!(
                body.matches(&format!("# TYPE {name} gauge\n")).count(),
                1,
                "{name}"
            );
        }
        for line in [
            "throttle_executor_edge_max_blocking_threads 64\n",
            "throttle_executor_edge_control_reserve 48\n",
            "throttle_executor_edge_unassigned_threads 4\n",
            "throttle_executor_lane_bus_max_threads 4\n",
            "throttle_executor_ingress_max_threads 8\n",
            "throttle_executor_lane_bus_store_permits 2\n",
            "throttle_executor_ingress_parse_permits 8\n",
        ] {
            assert!(body.contains(line), "missing {line:?}");
        }
        assert!(
            !body.contains("throttle_executor_ingress_parse_in_flight"),
            "no in_flight series for a class the ledger does not admit"
        );
        let types: Vec<&str> = body
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .collect();
        for name in &types {
            assert_eq!(
                body.matches(&format!("# TYPE {name}\n")).count(),
                1,
                "{name}"
            );
        }
        assert!(!render_metrics(false).contains("# HELP"));
    }
}
