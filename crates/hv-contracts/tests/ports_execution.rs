//! `hv-contracts::ports::execution`: the one executor port under Work. A toy
//! executor that keeps the module's guarantees shows the contract is
//! expressible, and the trait is usable shared behind an `Arc`.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use hv_contracts::ident::{Generation, OperationId};
use hv_contracts::ports::identity::NativeSessionId;
use hv_contracts::ports::work::{
    AttemptControl, AttemptId, AttemptSpec, AttemptStatus, DispatchError, ExecutionError,
    ExecutionPort, ExecutorId, Observation, Taken, WorkScope,
};
use hv_contracts::tools::effect::IsolationMechanism;

/// One ledger record: the spec it was dispatched with and whether it settled.
#[derive(Clone)]
struct Record {
    spec: AttemptSpec,
    settled: Option<AttemptStatus>,
}

/// A toy executor whose ledger survives a "restart" (it is shared state).
#[derive(Default)]
struct Toy {
    ledger: Mutex<BTreeMap<AttemptId, Record>>,
    runs: Mutex<u32>,
}

impl ExecutionPort for Toy {
    fn dispatch(&self, attempt: &AttemptId, spec: &AttemptSpec) -> Result<Taken, DispatchError> {
        let mut ledger = self.ledger.lock().expect("ledger");
        if let Some(record) = ledger.get(attempt) {
            return if record.spec == *spec {
                Ok(Taken {
                    isolation: IsolationMechanism::None,
                })
            } else {
                Err(DispatchError::Conflicting)
            };
        }
        // Recorded before any effect runs.
        ledger.insert(
            attempt.clone(),
            Record {
                spec: spec.clone(),
                settled: None,
            },
        );
        *self.runs.lock().expect("runs") += 1;
        Ok(Taken {
            isolation: IsolationMechanism::None,
        })
    }

    fn control(
        &self,
        attempt: &AttemptId,
        _control: &AttemptControl,
    ) -> Result<(), ExecutionError> {
        if self.ledger.lock().expect("ledger").contains_key(attempt) {
            Ok(())
        } else {
            Err(ExecutionError::Refused {
                reason: "not held".into(),
            })
        }
    }

    fn observe(&self, attempt: &AttemptId) -> Result<Observation, ExecutionError> {
        Ok(match self.ledger.lock().expect("ledger").get(attempt) {
            None => Observation::NotHeld,
            // Taken but never settled (for example across a restart).
            Some(Record { settled: None, .. }) => Observation::Status(AttemptStatus::Unknown),
            Some(Record {
                settled: Some(status),
                ..
            }) => Observation::Status(status.clone()),
        })
    }
}

fn spec(command: &str) -> AttemptSpec {
    AttemptSpec {
        operation_id: OperationId::new("0193f1c2-7a4e-7d10-9b2c-3f5e6a7b8c9d").expect("id"),
        scope: WorkScope {
            principal: "owner".into(),
            session: NativeSessionId::parse("rk_01ARZ3NDEKTSV4RRFFQ69G5FAV").expect("session"),
        },
        generation: Generation(1),
        thread: "t-1".into(),
        turn: "u-1".into(),
        call_id: "c-1".into(),
        tool: "shell".into(),
        command: command.into(),
        cwd: None,
        descriptor: None,
        payload: None,
        footprint: None,
        arguments_digest: None,
        context: None,
        env_refs: Vec::new(),
        credential_refs: Vec::new(),
        effect_digest: None,
        approval: None,
        policy_revision: None,
        inline_output_max_bytes: None,
    }
}

#[test]
fn dispatch_is_idempotent_by_attempt_id_and_refuses_another_spec() {
    let executor = Toy::default();
    let attempt = AttemptId("a-1".into());
    let taken = executor.dispatch(&attempt, &spec("ls")).expect("taken");
    assert_eq!(taken.isolation, IsolationMechanism::None);
    assert_eq!(
        executor.dispatch(&attempt, &spec("ls")),
        Ok(Taken {
            isolation: IsolationMechanism::None
        }),
        "a repeat answers Ok again"
    );
    assert_eq!(
        *executor.runs.lock().expect("runs"),
        1,
        "and runs nothing new"
    );
    assert_eq!(
        executor.dispatch(&attempt, &spec("rm -rf /")),
        Err(DispatchError::Conflicting)
    );
    assert_eq!(*executor.runs.lock().expect("runs"), 1);
}

#[test]
fn a_taken_attempt_never_settled_observes_unknown_and_an_unknown_one_is_not_held() {
    let executor = Toy::default();
    let attempt = AttemptId("a-2".into());
    assert_eq!(executor.observe(&attempt), Ok(Observation::NotHeld));
    executor.dispatch(&attempt, &spec("ls")).expect("taken");
    assert_eq!(
        executor.observe(&attempt),
        Ok(Observation::Status(AttemptStatus::Unknown))
    );
    assert_eq!(executor.control(&attempt, &AttemptControl::Cancel), Ok(()));
}

#[test]
fn the_port_is_shared_behind_an_arc_across_threads() {
    let executor: Arc<dyn ExecutionPort> = Arc::new(Toy::default());
    let worker = Arc::clone(&executor);
    std::thread::spawn(move || {
        worker
            .dispatch(&AttemptId("a-3".into()), &spec("ls"))
            .expect("taken");
    })
    .join()
    .expect("thread");
    assert_eq!(
        executor.observe(&AttemptId("a-3".into())),
        Ok(Observation::Status(AttemptStatus::Unknown))
    );
}

/// A ledger id as the node executor writes it: 32 hex characters.
const LEDGER: &str = "6f1c2a9e4b7d40e8a3c5f0d2b9e81c47";

#[test]
fn executor_ids_are_short_tokens() {
    assert_eq!(
        ExecutorId::new(LEDGER).expect("a ledger id").as_str(),
        LEDGER
    );
    assert!(ExecutorId::new(&"f".repeat(64)).is_ok());
    for refused in [String::new(), "f".repeat(65), "node 1".to_owned()] {
        assert!(ExecutorId::new(&refused).is_err(), "{refused:?} accepted");
    }
}

#[test]
fn the_executor_id_is_one_type_at_both_paths() {
    let id: hv_contracts::ports::execution::ExecutorId = ExecutorId::new(LEDGER).expect("an id");
    assert_eq!(id, ExecutorId::new(LEDGER).expect("an id"));
}

#[test]
fn the_executor_id_keeps_works_persisted_string_form() {
    let id = ExecutorId::new(LEDGER).expect("an id");
    let encoded = format!("\"{LEDGER}\"");
    assert_eq!(serde_json::to_string(&id).expect("encoded"), encoded);
    assert_eq!(
        serde_json::from_str::<ExecutorId>(&encoded).expect("decoded"),
        id
    );
    for refused in ["\"\"", "\"node 1\"", "{\"id\":\"ledger\"}"] {
        assert!(serde_json::from_str::<ExecutorId>(refused).is_err());
    }
}
