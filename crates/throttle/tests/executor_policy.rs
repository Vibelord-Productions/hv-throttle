//! Explicit executor policies (Lanes 2.0 Round 1 lane D6; TI INT-10; Linear
//! BEY-6988). Runtime witnesses on REAL Tokio runtimes built from the
//! policies, not on the policy structs alone:
//!
//! 1. The shared edge runtime enforces its 64-thread blocking cap (the RC
//!    agent no longer inherits Tokio's 512): the 65th blocking task waits
//!    while 64 are busy. Negative control: the RC command policy (512) runs
//!    it at once, so the probe discriminates.
//! 2. A thread cap is not a control reservation, on the REAL edge envelope
//!    (64 threads, 48 reserved): a bounded class holding every one of the 16
//!    non-reserved threads (and more of its work queued) still leaves a real
//!    `lookup_host` (the DNS path every outbound CONNECT takes through
//!    `spawn_blocking`) its thread. SABOTAGE ARM (in-test, named "share the
//!    thread cap as the control reservation"): the class bounded only by the
//!    64-thread cap is refused by `validate`, and the runtime built around the
//!    validator starves the lookup.
//! 3. The same mechanism on a small 6/2 policy (a fast, low-thread-count
//!    variant of 2 with the same sabotage arm).
//!
//! What these do NOT show: production's unclassified blocking tenants (the
//! R-035 census) share the 48-thread reserve; only the bounded classes are
//! kept out of it. The ledger's production wiring (the inbox store gate),
//! the cancelled-waiter rule and the classic/RC structural pin are lib unit
//! tests in `executor_policy::tests`, so `verify.sh unit` binds them through
//! `--lib`; this target is registered in the same lane.

use std::sync::mpsc;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use throttle::executor_policy::{
    ExecutorPolicy, PolicyRefusal, WorkClass, WorkClassLedger, WorkClassPolicy,
    EDGE_EXECUTOR_POLICY, RC_COMMAND_EXECUTOR_POLICY,
};

/// Occupy `count` blocking threads of `runtime` until the returned write
/// guard drops; returns once every task has entered its thread.
fn occupy_blocking_threads(
    runtime: &tokio::runtime::Runtime,
    gate: &Arc<RwLock<()>>,
    count: usize,
) -> Vec<tokio::task::JoinHandle<()>> {
    let (entered_tx, entered_rx) = mpsc::channel();
    let handles = (0..count)
        .map(|_| {
            let gate = Arc::clone(gate);
            let entered_tx = entered_tx.clone();
            runtime.spawn_blocking(move || {
                entered_tx.send(()).expect("test alive");
                drop(gate.read().expect("gate"));
            })
        })
        .collect();
    for index in 0..count {
        entered_rx
            .recv_timeout(Duration::from_secs(20))
            .unwrap_or_else(|_| panic!("blocking task {index} of {count} never started"));
    }
    handles
}

/// Does one more blocking task start within `within` while `busy` threads
/// are held? Releases everything before returning.
fn extra_blocking_task_starts(policy: ExecutorPolicy, busy: usize, within: Duration) -> bool {
    let runtime = policy.build_runtime().expect("policy builds");
    let gate = Arc::new(RwLock::new(()));
    let held = gate.write().expect("gate");
    let handles = occupy_blocking_threads(&runtime, &gate, busy);
    let (started_tx, started_rx) = mpsc::channel();
    let extra = runtime.spawn_blocking(move || {
        let _ = started_tx.send(());
    });
    let started = started_rx.recv_timeout(within).is_ok();
    drop(held);
    runtime.block_on(async {
        for handle in handles {
            handle.await.expect("blocking task completes");
        }
        extra.await.expect("extra task completes");
    });
    started
}

#[test]
fn the_edge_runtime_enforces_the_shared_64_thread_blocking_cap() {
    let busy = EDGE_EXECUTOR_POLICY.max_blocking_threads;
    assert_eq!(busy, 64);
    assert!(
        !extra_blocking_task_starts(EDGE_EXECUTOR_POLICY, busy, Duration::from_millis(400)),
        "the 65th blocking task must wait while the edge's 64 threads are busy"
    );
    // Negative control: Tokio's default (the RC agent's former envelope)
    // starts it immediately, so the probe above is not vacuous.
    assert!(RC_COMMAND_EXECUTOR_POLICY.max_blocking_threads > busy);
    assert!(
        extra_blocking_task_starts(RC_COMMAND_EXECUTOR_POLICY, busy, Duration::from_secs(10)),
        "a 512-thread pool must start the 65th blocking task"
    );
}

const BULK_CLASSES: &[WorkClass] = &[WorkClass {
    name: "bulk",
    max_in_flight: 4,
}];
const BULK: WorkClass = BULK_CLASSES[0];
const BULK_GROUP: WorkClassPolicy = WorkClassPolicy {
    name: "bulk-group",
    max_threads: 4,
    classes: BULK_CLASSES,
};
/// 6 blocking threads: 4 for the bulk group, 2 reserved.
const SMALL_POLICY: ExecutorPolicy = ExecutorPolicy {
    name: "small",
    worker_threads: Some(2),
    max_blocking_threads: 6,
    control_reserve: 2,
    work: &[BULK_GROUP],
};

/// The thread cap shared as the control reservation: the class may hold as
/// many permits as the pool has threads.
const SHARED_CAP_CLASSES: &[WorkClass] = &[WorkClass {
    name: "bulk",
    max_in_flight: 6,
}];
const SHARED_CAP_GROUP: WorkClassPolicy = WorkClassPolicy {
    name: "bulk-group",
    max_threads: 6,
    classes: SHARED_CAP_CLASSES,
};
const SHARED_CAP_POLICY: ExecutorPolicy = ExecutorPolicy {
    control_reserve: 6,
    work: &[SHARED_CAP_GROUP],
    ..SMALL_POLICY
};

/// Saturate `class` of `ledger` on `runtime` with `jobs` blocked jobs, then
/// time a real DNS lookup. Releases the jobs and returns whether the lookup
/// finished within `within`, plus the peak in-flight count observed.
fn lookup_while_saturated(
    runtime: &tokio::runtime::Runtime,
    ledger: &'static WorkClassLedger,
    class: WorkClass,
    jobs: usize,
    within: Duration,
) -> (bool, usize) {
    let gate = Arc::new(RwLock::new(()));
    let held = gate.write().expect("gate");
    let submitted: Vec<_> = (0..jobs)
        .map(|_| {
            let gate = Arc::clone(&gate);
            runtime.spawn(async move {
                ledger
                    .run_blocking(class, Duration::from_secs(30), move || {
                        drop(gate.read().expect("gate"));
                    })
                    .await
            })
        })
        .collect();
    let deadline = Instant::now() + Duration::from_secs(20);
    while ledger.in_flight(class) != Some(class.max_in_flight) {
        assert!(Instant::now() < deadline, "class never saturated");
        std::thread::sleep(Duration::from_millis(5));
    }
    // Give queued submissions every chance to (wrongly) take a thread.
    std::thread::sleep(Duration::from_millis(50));
    let peak = ledger.in_flight(class).expect("known class");
    let finished = runtime.block_on(async {
        tokio::time::timeout(within, tokio::net::lookup_host("localhost:80"))
            .await
            .is_ok()
    });
    drop(held);
    runtime.block_on(async {
        for job in submitted {
            assert_eq!(job.await.expect("job task"), Ok(()));
        }
    });
    assert_eq!(ledger.in_flight(class), Some(0), "every permit released");
    (finished, peak)
}

#[test]
fn a_saturated_work_class_cannot_take_the_dns_control_reserve() {
    SMALL_POLICY.validate().expect("the small policy is valid");
    let runtime = SMALL_POLICY.build_runtime().expect("small runtime");
    let ledger: &'static WorkClassLedger = Box::leak(Box::new(WorkClassLedger::new(BULK_GROUP)));
    let (finished, peak) =
        lookup_while_saturated(&runtime, ledger, BULK, 12, Duration::from_secs(5));
    assert_eq!(peak, BULK.max_in_flight, "the class never exceeds its cap");
    assert!(
        finished,
        "DNS must resolve while the bounded class is saturated: the reserve is the class's to never reach"
    );

    // SABOTAGE ARM: share the thread cap as the control reservation.
    assert_eq!(
        SHARED_CAP_POLICY.validate(),
        Err(PolicyRefusal::ReserveSharedWithWork {
            work_total: 6,
            control_reserve: 6,
            max_blocking_threads: 6,
        }),
        "a policy whose cap stands in for the reservation is refused"
    );
    assert!(SHARED_CAP_POLICY.build_runtime().is_err());
    // Built AROUND the validator, that policy starves DNS: this is the
    // failure the refusal prevents, observed rather than assumed.
    let unchecked = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(SHARED_CAP_POLICY.max_blocking_threads)
        .enable_all()
        .build()
        .expect("unchecked runtime");
    let shared_ledger: &'static WorkClassLedger =
        Box::leak(Box::new(WorkClassLedger::new(SHARED_CAP_GROUP)));
    let (starved_finished, starved_peak) = lookup_while_saturated(
        &unchecked,
        shared_ledger,
        SHARED_CAP_CLASSES[0],
        12,
        Duration::from_millis(500),
    );
    assert_eq!(starved_peak, 6);
    assert!(
        !starved_finished,
        "with the class bounded only by the thread cap, DNS must starve (negative control)"
    );
}

/// Every edge thread the reserve does not hold (64 - 48 = 16), as ONE
/// bounded class: the most bounded work the edge envelope can admit.
const EDGE_ENVELOPE_CLASSES: &[WorkClass] = &[WorkClass {
    name: "edge_envelope",
    max_in_flight: 16,
}];
const EDGE_ENVELOPE_GROUP: WorkClassPolicy = WorkClassPolicy {
    name: "edge_envelope_group",
    max_threads: 16,
    classes: EDGE_ENVELOPE_CLASSES,
};
/// The same class bounded only by the edge's 64-thread cap.
const EDGE_SHARED_CAP_CLASSES: &[WorkClass] = &[WorkClass {
    name: "edge_envelope",
    max_in_flight: 64,
}];
const EDGE_SHARED_CAP_GROUP: WorkClassPolicy = WorkClassPolicy {
    name: "edge_envelope_group",
    max_threads: 64,
    classes: EDGE_SHARED_CAP_CLASSES,
};

#[test]
fn the_edge_envelope_leaves_its_48_thread_reserve_to_dns_with_every_class_thread_busy() {
    let envelope = ExecutorPolicy {
        work: &[EDGE_ENVELOPE_GROUP],
        ..EDGE_EXECUTOR_POLICY
    };
    assert_eq!(
        envelope.max_blocking_threads - envelope.control_reserve,
        EDGE_ENVELOPE_CLASSES[0].max_in_flight,
        "the class holds every non-reserved edge thread"
    );
    envelope
        .validate()
        .expect("the full edge envelope is valid");
    assert_eq!(envelope.unassigned_threads(), 0);
    let runtime = envelope.build_runtime().expect("edge runtime");
    let ledger: &'static WorkClassLedger =
        Box::leak(Box::new(WorkClassLedger::new(EDGE_ENVELOPE_GROUP)));
    let (finished, peak) = lookup_while_saturated(
        &runtime,
        ledger,
        EDGE_ENVELOPE_CLASSES[0],
        40,
        Duration::from_secs(5),
    );
    assert_eq!(peak, 16, "the class never exceeds its cap");
    assert!(
        finished,
        "DNS must resolve on the edge runtime while 16 class threads are busy"
    );

    // SABOTAGE ARM: share the thread cap as the control reservation.
    let shared = ExecutorPolicy {
        work: &[EDGE_SHARED_CAP_GROUP],
        ..EDGE_EXECUTOR_POLICY
    };
    assert_eq!(
        shared.validate(),
        Err(PolicyRefusal::ReserveSharedWithWork {
            work_total: 64,
            control_reserve: 48,
            max_blocking_threads: 64,
        })
    );
    assert!(shared.build_runtime().is_err());
    let unchecked = tokio::runtime::Builder::new_multi_thread()
        .max_blocking_threads(EDGE_EXECUTOR_POLICY.max_blocking_threads)
        .enable_all()
        .build()
        .expect("unchecked runtime");
    let shared_ledger: &'static WorkClassLedger =
        Box::leak(Box::new(WorkClassLedger::new(EDGE_SHARED_CAP_GROUP)));
    let (starved_finished, starved_peak) = lookup_while_saturated(
        &unchecked,
        shared_ledger,
        EDGE_SHARED_CAP_CLASSES[0],
        80,
        Duration::from_millis(500),
    );
    assert_eq!(starved_peak, 64);
    assert!(
        !starved_finished,
        "with the class bounded only by the 64-thread cap, DNS must starve (negative control)"
    );
}
