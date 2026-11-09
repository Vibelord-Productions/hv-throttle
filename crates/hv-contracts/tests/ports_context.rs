//! Spec B section 1.5: the context store port's values. A session-level
//! record, one that belongs to no thread (an operation answer, an
//! instruction edit, an inbox delivery held before the first thread
//! starts), carries the empty `thread`. That value is part of the contract,
//! so a store that follows the port must take, list and read it.

use hv_contracts::ports::context::{RecordOrigin, SESSION_THREAD, StoreError, StoreRecord};

fn session_record() -> StoreRecord {
    StoreRecord {
        seq: 0,
        thread: SESSION_THREAD.to_owned(),
        origin: RecordOrigin::Engine,
        opaque: false,
        kind: "operation_recorded".to_owned(),
        payload: b"{}".to_vec(),
        digest: format!("sha256:{}", "0".repeat(64)),
        recorded_at_unix_ms: 1,
    }
}

#[test]
fn the_session_thread_is_the_empty_string() {
    assert_eq!(SESSION_THREAD, String::new());
}

#[test]
fn a_session_level_record_round_trips_with_the_empty_thread() {
    let record = session_record();
    let json = serde_json::to_string(&record).expect("a record encodes");
    assert!(json.contains(r#""thread":"""#), "{json}");
    let back: StoreRecord = serde_json::from_str(&json).expect("a record decodes");
    assert_eq!(back, record);
    assert_eq!(back.thread, SESSION_THREAD);
}

#[test]
fn record_origins_are_spelled_as_the_port_names_them() {
    let names: Vec<String> = [
        RecordOrigin::Engine,
        RecordOrigin::Inbox,
        RecordOrigin::Recovery,
    ]
    .iter()
    .map(|origin| serde_json::to_string(origin).expect("an origin encodes"))
    .collect();
    assert_eq!(names, [r#""engine""#, r#""inbox""#, r#""recovery""#]);
}

#[test]
fn the_fence_and_the_unknown_outcome_are_typed_refusals() {
    // A lost compare-and-set on a thread's head is the single-writer fence.
    let conflict = StoreError::Conflict {
        thread: "t-1".to_owned(),
        expected: Some(1),
        current: Some(2),
    };
    let json = serde_json::to_string(&conflict).expect("a refusal encodes");
    assert_eq!(
        json,
        r#"{"conflict":{"thread":"t-1","expected":1,"current":2}}"#
    );
    let back: StoreError = serde_json::from_str(&json).expect("a refusal decodes");
    assert_eq!(back, conflict);
    // The fence of the session thread names the empty thread.
    let session = StoreError::Conflict {
        thread: SESSION_THREAD.to_owned(),
        expected: None,
        current: Some(1),
    };
    assert_eq!(
        serde_json::to_string(&session).expect("a refusal encodes"),
        r#"{"conflict":{"thread":"","expected":null,"current":1}}"#
    );
    let unknown = StoreError::Unknown {
        reason: "the lookup failed".to_owned(),
    };
    assert_eq!(
        serde_json::to_string(&unknown).expect("a refusal encodes"),
        r#"{"unknown":{"reason":"the lookup failed"}}"#
    );
    let extra = r#"{"conflict":{"thread":"t-1","expected":1,"current":2,"writer":"x"}}"#;
    assert!(serde_json::from_str::<StoreError>(extra).is_err());
}
