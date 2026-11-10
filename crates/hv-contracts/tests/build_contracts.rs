//! `hv_contracts::build` (HV-REACTOR-03, BEY-7489).
//!
//! * The full corpus round-trips: every document `tests/oracle/build_corpus.py`
//!   recorded from the BuildCTL oracle (bw-tools `e39a0c18`) decodes into its
//!   type and encodes back to the identical JSON value, including the worker
//!   receipt's unknown additive keys. The committed corpus
//!   `tests/fixtures/build/corpus.jsonl` always runs; the gate regenerates one
//!   with `python3 -I` and passes it in `HV_CONTRACTS_BUILD_CORPUS`.
//! * No state collapses into a generic finished flag: each of the shared states
//!   keeps its own spelling, and the terminal and undispatched predicates
//!   equal the oracle's sets.
//! * Refused shapes are refused.
//! * The module stays free of tokio and sockets.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::build::{
    AdmissionRefusal, AdmissionRefusalReason, CancelOutcome, CancelReceipt, EventCursor, EventKind,
    EventPage, JobIdentity, JobReceipt, JobState, PriorityOutcome, PriorityReceipt,
    ReconcileObservation, SavedFence, StopWitness, StoreToken,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const ORACLE: &str = "bw-tools e39a0c18 tools/buildctl/agent_build";

/// Explicit departures from the pinned corpus, each with its owner and ruling.
fn state_amendments() -> BTreeSet<String> {
    let document: Value =
        serde_json::from_str(include_str!("fixtures/build/job-state-amendments.json"))
            .expect("state amendments");
    assert_eq!(document["source"], ORACLE);
    let mut states = BTreeSet::new();
    for row in document["amendments"].as_array().expect("amendment rows") {
        for key in ["state", "owner", "authority", "tracking"] {
            assert!(!row[key].as_str().expect("amendment text").is_empty());
        }
        assert!(states.insert(row["state"].as_str().unwrap().to_owned()));
    }
    states
}

fn corpora() -> Vec<PathBuf> {
    let mut files =
        vec![Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/build/corpus.jsonl")];
    if let Ok(path) = std::env::var("HV_CONTRACTS_BUILD_CORPUS") {
        files.push(PathBuf::from(path));
    }
    files
}

fn round_trip<T: DeserializeOwned + Serialize>(kind: &str, value: &Value) -> T {
    let decoded: T = serde_json::from_value(value.clone())
        .unwrap_or_else(|error| panic!("{kind} does not decode: {error}\n{value}"));
    let encoded = serde_json::to_value(&decoded).expect("encode");
    assert_eq!(&encoded, value, "{kind} does not round-trip");
    decoded
}

#[derive(Default)]
struct Seen {
    kinds: BTreeSet<String>,
    states: BTreeSet<&'static str>,
    outcomes: BTreeSet<String>,
    witnesses: BTreeSet<String>,
    priority: BTreeSet<String>,
    reasons: BTreeSet<String>,
    events: BTreeSet<String>,
    preserved_extra: usize,
}

#[test]
fn the_full_corpus_round_trips() {
    for path in corpora() {
        let text =
            fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
        let mut lines = text.lines();
        let header: Value = serde_json::from_str(lines.next().expect("header")).expect("header");
        assert_eq!(header["oracle"], ORACLE);
        let mut seen = Seen::default();
        let mut documents = 0;
        for line in lines {
            let item: Value = serde_json::from_str(line).expect("a corpus line");
            let kind = item["kind"].as_str().expect("kind").to_owned();
            let value = &item["value"];
            documents += 1;
            match kind.as_str() {
                "sets" => {
                    let names = |key: &str| -> BTreeSet<String> {
                        value[key]
                            .as_array()
                            .expect("a list")
                            .iter()
                            .map(|v| v.as_str().expect("a state").to_owned())
                            .collect()
                    };
                    let all: Vec<&str> = JobState::ALL.iter().map(|s| s.as_str()).collect();
                    let pinned = names("states");
                    let amendments = state_amendments();
                    assert!(pinned.is_disjoint(&amendments), "retire landed amendments");
                    let listed: Vec<String> = pinned.union(&amendments).cloned().collect();
                    let mut ours: Vec<String> = all.iter().map(|s| (*s).to_owned()).collect();
                    ours.sort();
                    assert_eq!(ours, listed, "the state union is the oracle's");
                    let terminal: BTreeSet<String> = JobState::ALL
                        .iter()
                        .filter(|s| s.is_terminal())
                        .map(|s| s.as_str().to_owned())
                        .collect();
                    assert_eq!(terminal, names("terminal"), "common.TERMINAL");
                    let undispatched: BTreeSet<String> = JobState::ALL
                        .iter()
                        .filter(|s| s.is_undispatched())
                        .map(|s| s.as_str().to_owned())
                        .collect();
                    assert_eq!(undispatched, names("undispatched"), "events.UNDISPATCHED");
                }
                "state" => {
                    let state: JobState = round_trip(&kind, value);
                    seen.states.insert(state.as_str());
                }
                "identity" => {
                    round_trip::<JobIdentity>(&kind, value);
                }
                "job_receipt" => {
                    let receipt: JobReceipt = round_trip(&kind, value);
                    seen.preserved_extra += receipt.extra.len();
                }
                "cancel_receipt" => {
                    let receipt: CancelReceipt = round_trip(&kind, value);
                    seen.outcomes.insert(format!("{:?}", receipt.outcome));
                    if let Some(witness) = receipt.witness {
                        seen.witnesses.insert(format!("{witness:?}"));
                    }
                }
                "priority_receipt" => {
                    let receipt: PriorityReceipt = round_trip(&kind, value);
                    seen.priority.insert(format!("{:?}", receipt.outcome));
                }
                "admission_refusal" => {
                    let refusal: AdmissionRefusal = round_trip(&kind, value);
                    seen.reasons.insert(format!("{:?}", refusal.reason));
                }
                "saved_fence" => {
                    round_trip::<SavedFence>(&kind, value);
                }
                "event_page" => {
                    let page: EventPage = round_trip(&kind, value);
                    for event in &page.events {
                        seen.events.insert(format!("{:?}", event.kind));
                    }
                }
                "observation" => {
                    let observation: ReconcileObservation = round_trip(&kind, value);
                    if let Some(receipt) = &observation.receipt {
                        seen.preserved_extra += receipt.extra.len();
                    }
                }
                "event_cursor" => {
                    round_trip::<EventCursor>(&kind, value);
                }
                "store_token" => {
                    let token: StoreToken = round_trip(&kind, value);
                    assert!(!token.store_id().is_empty() && !token.epoch().is_empty());
                }
                other => panic!("{}: unknown corpus kind {other}", path.display()),
            }
            seen.kinds.insert(kind);
        }
        assert_eq!(
            header["documents"].as_u64(),
            Some(documents),
            "{}: document count",
            path.display()
        );
        let expected_kinds = [
            "sets",
            "state",
            "identity",
            "job_receipt",
            "cancel_receipt",
            "priority_receipt",
            "admission_refusal",
            "saved_fence",
            "event_page",
            "observation",
            "event_cursor",
            "store_token",
        ];
        assert_eq!(
            seen.kinds,
            expected_kinds
                .iter()
                .map(|k| (*k).to_owned())
                .collect::<BTreeSet<String>>(),
            "{}: corpus kinds",
            path.display()
        );
        assert_eq!(
            seen.states.len() + state_amendments().len(),
            JobState::ALL.len(),
            "every pinned state appears, with explicit amendments"
        );
        assert_eq!(
            seen.outcomes.len(),
            3,
            "every cancel outcome appears: {:?}",
            seen.outcomes
        );
        assert_eq!(
            seen.witnesses.len(),
            4,
            "every stop witness appears: {:?}",
            seen.witnesses
        );
        assert_eq!(seen.priority.len(), 2, "both priority outcomes appear");
        assert_eq!(seen.reasons.len(), 5, "every refusal reason appears");
        assert_eq!(seen.events.len(), 2, "state and priority events appear");
        assert!(seen.preserved_extra > 0, "no receipt carried additive keys");
        eprintln!(
            "build corpus {}: {documents} documents round-trip",
            path.display()
        );
    }
}

#[test]
fn no_state_collapses_into_a_finished_flag() {
    let spellings: BTreeSet<&str> = JobState::ALL.iter().map(|s| s.as_str()).collect();
    assert_eq!(spellings.len(), 19, "each state keeps its own spelling");
    for state in JobState::ALL {
        assert_eq!(serde_json::to_value(state).unwrap(), json!(state.as_str()));
        assert_eq!(
            serde_json::from_value::<JobState>(json!(state.as_str())).unwrap(),
            state
        );
        // Exactly one of: undispatched, holding an allocation, terminal.
        let classes = [
            state.is_undispatched(),
            state.holds_allocation(),
            state.is_terminal(),
        ];
        assert_eq!(classes.iter().filter(|c| **c).count(), 1, "{state}");
    }
    assert!(!JobState::IntegrityError.is_terminal() && JobState::IntegrityError.holds_allocation());
    assert!(JobState::Inspected.is_terminal() && !JobState::Inspected.is_pass());
    assert_eq!(
        JobState::ALL
            .iter()
            .filter(|s| s.is_pass())
            .collect::<Vec<_>>(),
        vec![&JobState::Passed]
    );
    for refused in [
        "finished",
        "done",
        "complete",
        "absent",
        "finishing",
        "Passed",
        "",
    ] {
        assert!(
            serde_json::from_value::<JobState>(json!(refused)).is_err(),
            "{refused}"
        );
    }
}

#[test]
fn every_job_state_has_one_independent_golden() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/build/job-state");
    let files: BTreeSet<String> = fs::read_dir(&dir)
        .expect("state golden directory")
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    let expected: BTreeSet<String> = JobState::ALL
        .iter()
        .map(|state| format!("{}.json", state.as_str()))
        .collect();
    assert_eq!(files, expected, "one golden per state");
    for state in JobState::ALL {
        let text = fs::read_to_string(dir.join(format!("{}.json", state.as_str()))).unwrap();
        let value: Value = serde_json::from_str(&text).unwrap();
        let decoded: hv_contracts::run_receipt::JobState = round_trip("job state", &value);
        assert_eq!(decoded, state, "receipt re-exports the job definition");
        assert_eq!(
            format!("{}\n", serde_json::to_string(&decoded).unwrap()),
            text
        );
    }
}

fn refused<T: DeserializeOwned + std::fmt::Debug>(label: &str, value: Value) {
    let result = serde_json::from_value::<T>(value.clone());
    assert!(result.is_err(), "{label} decoded: {result:?}\n{value}");
}

fn identity() -> Value {
    json!({"id": "j1", "snapshot": "s1", "lane": "lane-a", "worker": "w-a",
           "attempt_id": "a1", "lease_generation": 1})
}

fn with(base: Value, key: &str, value: Value) -> Value {
    let mut object = base;
    object[key] = value;
    object
}

fn without(base: Value, key: &str) -> Value {
    let mut object = base;
    object.as_object_mut().unwrap().remove(key);
    object
}

#[test]
fn refused_shapes_are_refused() {
    // Identity.
    refused::<JobIdentity>("missing worker key", without(identity(), "worker"));
    refused::<JobIdentity>("unknown key", with(identity(), "extra", json!(1)));
    refused::<JobIdentity>("job id with a space", with(identity(), "id", json!("a b")));
    refused::<JobIdentity>(
        "job id over 96 bytes",
        with(identity(), "id", json!("a".repeat(97))),
    );
    refused::<JobIdentity>(
        "lane with a control character",
        with(identity(), "lane", json!("a\u{7}")),
    );
    refused::<JobIdentity>(
        "lease generation 0",
        with(identity(), "lease_generation", json!(0)),
    );
    refused::<JobIdentity>(
        "lease generation true",
        with(identity(), "lease_generation", json!(true)),
    );
    serde_json::from_value::<JobIdentity>(with(identity(), "worker", Value::Null))
        .expect("null worker");

    // Cancel receipt.
    let cancel = json!({"schema": "buildctl.cancel-receipt/1", "id": "j1", "snapshot": "s1",
                        "lane": "lane-a", "worker": null, "state": "cancelled", "outcome": "stopped",
                        "witness": "coordinator-before-dispatch", "reason": null,
                        "requested_at": 1.5, "exit_code": null});
    serde_json::from_value::<CancelReceipt>(cancel.clone()).expect("the base receipt");
    refused::<CancelReceipt>("unknown key", with(cancel.clone(), "released", json!(true)));
    refused::<CancelReceipt>(
        "another schema",
        with(cancel.clone(), "schema", json!("buildctl.cancel-receipt/2")),
    );
    refused::<CancelReceipt>(
        "an inferred witness",
        with(cancel.clone(), "witness", json!("timeout")),
    );
    refused::<CancelReceipt>("missing exit_code", without(cancel.clone(), "exit_code"));
    refused::<CancelReceipt>("a finished state", with(cancel, "state", json!("finished")));

    // Priority receipt.
    let priority = json!({"schema": "buildctl.priority-receipt/1", "id": "j1", "snapshot": "s1",
                          "lane": "lane-a", "worker": null, "state": "queued", "priority": 3,
                          "previous_priority": 0, "revision": 1, "outcome": "applied",
                          "actor": "operator", "principal": null, "explanation": []});
    serde_json::from_value::<PriorityReceipt>(priority.clone()).expect("the base receipt");
    refused::<PriorityReceipt>("priority 11", with(priority.clone(), "priority", json!(11)));
    refused::<PriorityReceipt>(
        "priority -11",
        with(priority.clone(), "priority", json!(-11)),
    );
    refused::<PriorityReceipt>(
        "priority 1.0",
        with(priority.clone(), "priority", json!(1.0)),
    );
    refused::<PriorityReceipt>(
        "a blank actor",
        with(priority.clone(), "actor", json!("   ")),
    );
    refused::<PriorityReceipt>(
        "an actor over 200",
        with(priority.clone(), "actor", json!("a".repeat(201))),
    );
    refused::<PriorityReceipt>(
        "a tab in the actor",
        with(priority.clone(), "actor", json!("a\tb")),
    );
    refused::<PriorityReceipt>(
        "another outcome",
        with(priority, "outcome", json!("preempted")),
    );

    // Admission refusal and saved fence.
    let refusal = json!({"schema": "buildctl.admission-refusal.v1", "id": "j1", "snapshot": "s1",
                         "lane": "lane-a", "worker": "w-a", "attempt_id": "a1", "lease_generation": 1,
                         "reason": "host_pressure", "execution_started": false, "fenced": true});
    serde_json::from_value::<AdmissionRefusal>(refusal.clone()).expect("the base refusal");
    refused::<AdmissionRefusal>(
        "execution started",
        with(refusal.clone(), "execution_started", json!(true)),
    );
    refused::<AdmissionRefusal>("not fenced", with(refusal.clone(), "fenced", json!(false)));
    refused::<AdmissionRefusal>(
        "an empty attempt",
        with(refusal.clone(), "attempt_id", json!("")),
    );
    refused::<AdmissionRefusal>(
        "an unknown reason",
        with(refusal.clone(), "reason", json!("bogus")),
    );
    refused::<AdmissionRefusal>("no worker", with(refusal.clone(), "worker", Value::Null));
    refused::<AdmissionRefusal>(
        "an unknown key",
        with(refusal.clone(), "retry_at", json!(5.0)),
    );
    let fence = json!({"spec_sha256": "a".repeat(64), "refusal": refusal});
    serde_json::from_value::<SavedFence>(fence.clone()).expect("the base fence");
    refused::<SavedFence>(
        "an uppercase fingerprint",
        with(fence.clone(), "spec_sha256", json!("A".repeat(64))),
    );
    refused::<SavedFence>(
        "a short fingerprint",
        with(fence, "spec_sha256", json!("a".repeat(63))),
    );
    assert_eq!(
        serde_json::from_value::<AdmissionRefusalReason>(json!("worker_capacity")).unwrap(),
        AdmissionRefusalReason::WorkerCapacity
    );

    // Events, cursors and observations.
    let event = json!({"seq": 3, "store": "s:e", "kind": "state", "id": "j1", "snapshot": "s1",
                       "lane": "lane-a", "worker": "w-a", "attempt_id": null, "lease_generation": null,
                       "revision": 2, "state": "running", "previous_state": "starting",
                       "terminal": false, "at": 2.5, "detail": null});
    let page = |events: Vec<Value>| {
        json!({"schema": "buildctl.events/1", "store": "s:e", "after": 0, "events": events,
               "next": 3, "head": 3, "more": false})
    };
    serde_json::from_value::<EventPage>(page(vec![event.clone()])).expect("the base page");
    refused::<EventPage>(
        "a terminal flag on running",
        page(vec![with(event.clone(), "terminal", json!(true))]),
    );
    refused::<EventPage>(
        "no terminal flag on passed",
        page(vec![with(event.clone(), "state", json!("passed"))]),
    );
    refused::<EventPage>(
        "a priority event without detail",
        page(vec![with(event.clone(), "kind", json!("priority"))]),
    );
    refused::<EventPage>(
        "a state event with detail",
        page(vec![with(
            event.clone(),
            "detail",
            json!({"priority": 1, "previous_priority": 0, "policy_revision": 1,
                   "actor": "a", "reason": "r", "principal": null}),
        )]),
    );
    refused::<EventPage>(
        "an unknown event key",
        page(vec![with(event.clone(), "unresolved", json!([]))]),
    );
    refused::<EventPage>(
        "a reconcile kind",
        page(vec![with(event, "kind", json!("reconcile"))]),
    );
    refused::<EventCursor>(
        "a nonzero cursor without its store",
        json!({"after": 5, "store": null}),
    );
    refused::<EventCursor>("a cursor without the store key", json!({"after": 0}));
    assert_eq!(
        EventCursor::new(5, None),
        Err(hv_contracts::build::BuildValueError::StoreRequired)
    );
    for token in ["nocolon", ":epoch", "store:", "s:e\n", ""] {
        refused::<StoreToken>(token, json!(token));
    }
    let token = StoreToken::new("abc:def:ghi").expect("a token");
    assert_eq!((token.store_id(), token.epoch()), ("abc", "def:ghi"));
    let observation = json!({"seq": 1, "store": "s:e", "kind": "reconcile", "id": "j1", "snapshot": "s1",
                             "lane": "lane-a", "worker": null, "attempt_id": null, "lease_generation": null,
                             "state": "queued", "terminal": false, "receipt": null});
    serde_json::from_value::<ReconcileObservation>(observation.clone())
        .expect("the base observation");
    refused::<ReconcileObservation>(
        "a state kind",
        with(observation.clone(), "kind", json!("state")),
    );
    refused::<ReconcileObservation>(
        "a terminal flag on queued",
        with(observation, "terminal", json!(true)),
    );

    // A receipt keeps unknown keys but still types its state.
    refused::<JobReceipt>("an absent answer", json!({"id": "j1", "state": "absent"}));
    let receipt: JobReceipt =
        serde_json::from_value(json!({"id": "j1", "state": "running", "exit_code": null,
                                                            "phase": "x", "memory.peak": "1"}))
        .expect("a receipt");
    assert_eq!(receipt.extra.len(), 2);
    assert_eq!(receipt.exit_code, hv_contracts::build::Field::Null);
    assert!(receipt.worker.is_absent());

    // Every other enum keeps its exact spellings.
    for (value, expected) in [
        (CancelOutcome::Stopped, "stopped"),
        (CancelOutcome::Finished, "finished"),
        (CancelOutcome::Uncertain, "uncertain"),
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(expected));
    }
    for (value, expected) in [
        (
            StopWitness::CoordinatorBeforeDispatch,
            "coordinator-before-dispatch",
        ),
        (StopWitness::WorkerAdmissionFence, "worker-admission-fence"),
        (StopWitness::WorkerReceipt, "worker-receipt"),
        (StopWitness::CoordinatorState, "coordinator-state"),
    ] {
        assert_eq!(serde_json::to_value(value).unwrap(), json!(expected));
    }
    assert_eq!(
        serde_json::to_value(PriorityOutcome::AlreadyApplied).unwrap(),
        json!("already-applied")
    );
    assert_eq!(
        serde_json::to_value(EventKind::Priority).unwrap(),
        json!("priority")
    );
}

/// Paths the build contracts never name.
const SOCKETS_AND_RUNTIMES: &[&str] = &[
    "tokio",
    "mio",
    "socket2",
    "std::net",
    "std::os::unix::net",
    "UnixStream",
    "TcpStream",
    "std::fs",
    "std::process",
    "std::thread",
];

fn named(text: &str) -> Vec<&'static str> {
    let code: String = text
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");
    SOCKETS_AND_RUNTIMES
        .iter()
        .copied()
        .filter(|name| code.contains(name))
        .collect()
}

#[test]
fn the_build_contracts_stay_free_of_tokio_and_sockets() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("read the manifest");
    let dependencies: String = manifest
        .split("\n[")
        .filter(|table| table.starts_with("dependencies]"))
        .collect();
    assert!(
        !dependencies.is_empty(),
        "the detector found no [dependencies] table"
    );
    for name in ["tokio", "mio", "socket2"] {
        assert!(
            !dependencies.contains(name),
            "hv-contracts depends on {name}"
        );
    }
    let dir = root.join("src/build");
    let mut files = 0;
    for entry in fs::read_dir(&dir).expect("read src/build") {
        let path = entry.expect("an entry").path();
        let found = named(&fs::read_to_string(&path).expect("read a source"));
        assert!(found.is_empty(), "{} names {found:?}", path.display());
        files += 1;
    }
    assert!(files >= 4, "the detector read too few sources");
    // Sabotage: the detector catches a planted line, not a comment.
    assert_eq!(named("use tokio::net::UnixListener;\n"), vec!["tokio"]);
    assert_eq!(
        named("let s = std::os::unix::net::UnixStream::connect(p);\n"),
        vec!["std::os::unix::net", "UnixStream"]
    );
    assert!(named("// tokio in a comment\n").is_empty());
}
