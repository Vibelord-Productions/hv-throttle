//! HV-TRR-12: legacy admission replay without wall-clock waits or payloads.
#![deny(unsafe_code)]

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use hv_inference::admission::limiter::AdmissionLimiter;
use hv_inference::admission::owner::core::{Tick, WaitCause};
use hv_inference::admission::trace::{
    replay, AdmissionTrace, Observation, ReplayAdmission, ReplayError, TraceAction, TraceEvent,
    TraceRecorder,
};
use throttle::config::TrafficControlConfig;
use throttle::pressure::{AcquireError, PoolController, PoolPermit};

type Pending = Pin<Box<dyn Future<Output = Result<PoolPermit, AcquireError>>>>;

// This adapter drives the actual legacy bank. It never reads expected grants.
// Only one pool slot is configured, making each hand-off observable without a
// task scheduler race. Numeric aliases map to a fixed account/family lane.
struct Legacy {
    pool: PoolController,
    limiter: AdmissionLimiter,
    pending: BTreeMap<u64, Pending>,
    live: BTreeMap<u64, PoolPermit>,
}

impl Legacy {
    fn new() -> Self {
        Self {
            pool: PoolController::new(TrafficControlConfig {
                max_in_flight: 1,
                queue_capacity: 16,
                ..TrafficControlConfig::default()
            }),
            // Ten initial RPM tokens cover this entire scenario. Neither the
            // test nor the adapter waits for the legacy clock to refill them.
            limiter: AdmissionLimiter::with_limits(1, 1, 100, 100),
            pending: BTreeMap::new(),
            live: BTreeMap::new(),
        }
    }

    fn drain(&mut self, at: Tick) -> Result<Vec<TraceEvent>, ReplayError> {
        let mut outputs = Vec::new();
        let tickets: Vec<_> = self.pending.keys().copied().collect();
        for ticket in tickets {
            let polled = self
                .pending
                .get_mut(&ticket)
                .unwrap()
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()));
            if let Poll::Ready(result) = polled {
                let permit = result.map_err(|_| ReplayError::InvalidInput)?;
                self.pending.remove(&ticket);
                if !self.limiter.try_acquire("account-1/family-1") {
                    return Err(ReplayError::InvalidInput);
                }
                self.live.insert(ticket, permit);
                outputs.push(event(at.0, grant(ticket)));
            }
        }
        Ok(outputs)
    }
}

impl ReplayAdmission for Legacy {
    fn apply(&mut self, input: TraceEvent) -> Result<Vec<TraceEvent>, ReplayError> {
        let mut acquired = None;
        match input.action {
            TraceAction::Acquire {
                ticket,
                fairness,
                family: 1,
            } => {
                if self.pending.contains_key(&ticket) || self.live.contains_key(&ticket) {
                    return Err(ReplayError::InvalidInput);
                }
                let pool = self.pool.clone();
                self.pending.insert(
                    ticket,
                    Box::pin(async move {
                        pool.acquire(Some(&fairness.to_string()), Duration::from_secs(3600))
                            .await
                    }),
                );
                acquired = Some(ticket);
            }
            TraceAction::Release { lease } => {
                let permit = self.live.remove(&lease).ok_or(ReplayError::InvalidInput)?;
                // The lane and bank both return their capacity before polling
                // the waiter whose oneshot receives the actual hand-off.
                self.limiter.release("account-1/family-1");
                drop(permit);
            }
            TraceAction::Cancel { ticket } => {
                drop(
                    self.pending
                        .remove(&ticket)
                        .ok_or(ReplayError::InvalidInput)?,
                );
            }
            TraceAction::Observe {
                account: 1,
                family: 1,
                signal,
            } => match signal {
                Observation::Success => {
                    self.limiter.on_success("account-1/family-1");
                    self.pool.record_success();
                }
                Observation::RateLimited => {
                    self.limiter.on_burst_429("account-1/family-1");
                    self.pool.record_429("account-1");
                }
                Observation::Recovered => {}
            },
            _ => return Err(ReplayError::InvalidInput),
        }
        let mut outputs = self.drain(input.at)?;
        if let Some(ticket) = acquired.filter(|id| self.pending.contains_key(id)) {
            outputs.push(event(
                input.at.0,
                TraceAction::Park {
                    ticket,
                    cause: WaitCause::PoolFull,
                },
            ));
        }
        Ok(outputs)
    }
}

fn event(at: u64, action: TraceAction) -> TraceEvent {
    TraceEvent {
        at: Tick(at),
        action,
    }
}

fn grant(ticket: u64) -> TraceAction {
    TraceAction::Grant {
        ticket,
        lease: ticket,
        account: 1,
        family: 1,
    }
}

fn acquire(ticket: u64, fairness: u64) -> TraceAction {
    TraceAction::Acquire {
        ticket,
        fairness,
        family: 1,
    }
}

fn recorded() -> AdmissionTrace {
    let mut legacy = Legacy::new();
    let mut trace = AdmissionTrace::default();
    let commands = [
        acquire(10, 1),
        acquire(20, 1),
        acquire(30, 1),
        acquire(40, 2),
        acquire(50, 2),
        TraceAction::Cancel { ticket: 50 },
        TraceAction::Observe {
            account: 1,
            family: 1,
            signal: Observation::Success,
        },
        TraceAction::Release { lease: 10 },
        TraceAction::Release { lease: 20 },
        TraceAction::Release { lease: 40 },
        TraceAction::Release { lease: 30 },
    ];
    let mut recorder = TraceRecorder::with_sink(&mut trace);
    for (at, command) in commands.into_iter().enumerate() {
        let input = event(at as u64, command);
        recorder.record(|| input);
        for output in legacy
            .apply(input)
            .expect("valid legacy recording scenario")
        {
            recorder.record(|| output);
        }
    }
    assert_eq!(
        legacy.pending.keys().copied().collect::<Vec<_>>(),
        Vec::<u64>::new()
    );
    assert_eq!(
        legacy.live.keys().copied().collect::<Vec<_>>(),
        Vec::<u64>::new()
    );
    trace
}

fn grant_positions(trace: &AdmissionTrace) -> Vec<usize> {
    trace
        .events
        .iter()
        .enumerate()
        .filter_map(|(index, event)| {
            matches!(event.action, TraceAction::Grant { .. }).then_some(index)
        })
        .collect()
}

fn change_grant_order(trace: &mut AdmissionTrace) {
    let positions = grant_positions(trace);
    let first = trace.events[positions[1]].action;
    trace.events[positions[1]].action = trace.events[positions[2]].action;
    trace.events[positions[2]].action = first;
}

#[tokio::test(start_paused = true)]
async fn recorded_legacy_grants_replay_in_round_robin_order() {
    let trace = recorded();
    let order: Vec<_> = grant_positions(&trace)
        .iter()
        .map(|&i| trace.events[i].action)
        .collect();
    // This ordered sequence is the fairness contract, not an extensible count.
    assert_eq!(order, vec![grant(10), grant(20), grant(40), grant(30)]);
    let json = serde_json::to_string(&trace).unwrap();
    let mut trace: AdmissionTrace = serde_json::from_str(&json).unwrap();
    // NEGATIVE-LEG: throwaway plant; reverse two recorded grants.
    change_grant_order(&mut trace);
    assert_eq!(replay(&trace, &mut Legacy::new()), Ok(()));
}

#[tokio::test(start_paused = true)]
async fn changed_grant_order_is_rejected() {
    let mut trace = recorded();
    change_grant_order(&mut trace);
    let index = grant_positions(&trace)[1];
    assert_eq!(
        replay(&trace, &mut Legacy::new()),
        Err(ReplayError::Mismatch {
            index,
            expected: Some(trace.events[index]),
            actual: Some(event(trace.events[index].at.0, grant(20))),
        })
    );
}

#[tokio::test(start_paused = true)]
async fn missing_extra_and_reversed_evidence_is_rejected() {
    let original = recorded();
    let index = grant_positions(&original)[0];
    let mut missing = original.clone();
    let omitted = missing.events.remove(index);
    assert_eq!(
        replay(&missing, &mut Legacy::new()),
        Err(ReplayError::Mismatch {
            index,
            expected: None,
            actual: Some(omitted),
        })
    );
    let mut extra = original.clone();
    let at = extra.events.last().unwrap().at;
    let unexpected = TraceEvent {
        at,
        action: grant(99),
    };
    extra.events.push(unexpected);
    assert_eq!(
        replay(&extra, &mut Legacy::new()),
        Err(ReplayError::Mismatch {
            index: original.events.len(),
            expected: Some(unexpected),
            actual: None,
        })
    );
    let mut reversed = original;
    reversed.events[0].at = Tick(1);
    assert_eq!(
        replay(&reversed, &mut Legacy::new()),
        Err(ReplayError::TimeReversed { index: 1 })
    );
}

#[test]
fn disabled_sink_does_not_construct_an_event() {
    TraceRecorder::default().record(|| panic!("disabled sink must not construct metadata"));
    let mut trace = AdmissionTrace::default();
    let expected = event(7, TraceAction::Cancel { ticket: 5 });
    TraceRecorder::with_sink(&mut trace).record(|| expected);
    assert_eq!(trace.events, vec![expected]);
}

#[tokio::test(start_paused = true)]
async fn wire_schema_pins_sorted_keys_and_rejects_payload_fields() {
    let trace = recorded();
    let value = serde_json::to_value(&trace).unwrap();
    fn keys(value: &serde_json::Value) -> Vec<&str> {
        let mut keys: Vec<_> = value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        keys
    }
    assert_eq!(keys(&value), vec!["events", "version"]);
    let mut kinds = BTreeMap::new();
    for row in value["events"].as_array().unwrap() {
        assert_eq!(keys(row), vec!["action", "at"]);
        let action = &row["action"];
        kinds.insert(action["kind"].as_str().unwrap(), keys(action));
    }
    assert_eq!(
        kinds,
        BTreeMap::from([
            ("acquire", vec!["fairness", "family", "kind", "ticket"]),
            ("cancel", vec!["kind", "ticket"]),
            (
                "grant",
                vec!["account", "family", "kind", "lease", "ticket"]
            ),
            ("observe", vec!["account", "family", "kind", "signal"]),
            ("park", vec!["cause", "kind", "ticket"]),
            ("release", vec!["kind", "lease"]),
        ])
    );
    for field in ["body", "credential", "prompt"] {
        let mut invalid = value.clone();
        invalid["events"][0]["action"][field] = serde_json::Value::Null;
        assert!(serde_json::from_value::<AdmissionTrace>(invalid).is_err());
    }
    let mut invalid = value;
    invalid["version"] = serde_json::json!("V2");
    assert!(serde_json::from_value::<AdmissionTrace>(invalid).is_err());
}
