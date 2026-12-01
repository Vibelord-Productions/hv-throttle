//! The cancel row's contract (C2a; integration's review a5dc8c6009cefe59):
//! the request, the receipt and its one rule, `already` pinned, and the task
//! list's `last_run`, the fact every surface draws beside the stage
//! ("Last run cancelled · nothing running", the coordinator's ruling).

use hv_contracts::ports::work::task_view::TOOL_ATTEMPTS_SHOWN_MAX;
use hv_contracts::ports::work::{
    ATTEMPTS_MORE_BESIDE_ROOM, RunAttemptEnding, RunCancelReceipt, TaskSummary, WorkCancelRequest,
};
use serde_json::{Value, json};

fn attempt(n: usize) -> Value {
    json!({ "attempt": format!("attempt-{n}"), "state": "running" })
}

fn receipt(shown: usize, more: u32, already: bool) -> Value {
    json!({
        "commission": "commission-1",
        "run": 2,
        "ending": if already { "completed" } else { "cancelled" },
        "already": already,
        "attempts": (0..shown).map(attempt).collect::<Vec<_>>(),
        "attempts_more": more,
        "remaining": u32::try_from(shown).expect("small") + more,
    })
}

#[test]
fn a_count_of_more_attempts_beside_a_list_with_room_is_refused_by_name() {
    // Mutation that must make this red (integration's change 1): the reader
    // admits "3 shown, 5 more" when the writer could have shown all 8.
    let refused = serde_json::from_value::<RunCancelReceipt>(receipt(3, 5, false))
        .map(|_| ())
        .map_err(|error| error.to_string());
    assert!(
        refused
            .as_ref()
            .is_err_and(|error| error.contains(ATTEMPTS_MORE_BESIDE_ROOM)),
        "OBSERVED {refused:?}; EXPECTED the receipt refused by name"
    );
}

#[test]
fn a_full_list_with_a_count_and_a_short_list_without_one_decode() {
    for (shown, more) in [(TOOL_ATTEMPTS_SHOWN_MAX, 5), (3, 0), (0, 0)] {
        let decoded = serde_json::from_value::<RunCancelReceipt>(receipt(shown, more, false));
        assert!(
            decoded.is_ok(),
            "OBSERVED {decoded:?} for {shown} shown and {more} more"
        );
    }
}

#[test]
fn an_already_ended_run_answers_its_ending_with_its_attempts_and_remaining_effects() {
    // integration's change 5: already pins nothing written, the attempts as
    // they stand and the remaining effects still counted.
    let value = receipt(2, 0, true);
    let decoded: RunCancelReceipt = serde_json::from_value(value.clone()).expect("decodes");
    assert!(decoded.already);
    assert_eq!(decoded.ending, RunAttemptEnding::Completed);
    assert_eq!(decoded.remaining, 2);
    assert_eq!(serde_json::to_value(&decoded).expect("encodes"), value);
}

#[test]
fn the_request_names_a_commission_and_a_run_or_none_and_never_null() {
    let one: WorkCancelRequest =
        serde_json::from_value(json!({ "commission": "commission-1", "run": 2 })).expect("decodes");
    assert_eq!(one.run, Some(2));
    let running: WorkCancelRequest =
        serde_json::from_value(json!({ "commission": "commission-1" })).expect("decodes");
    assert_eq!(running.run, None);
    assert!(
        serde_json::to_value(&running)
            .expect("encodes")
            .get("run")
            .is_none(),
        "absent, never null"
    );
    for refused in [
        json!({ "commission": "commission-1", "run": null }),
        json!({ "commission": "commission-1", "number": 2 }),
    ] {
        assert!(
            serde_json::from_value::<WorkCancelRequest>(refused.clone()).is_err(),
            "OBSERVED {refused} decoded"
        );
    }
}

#[test]
fn a_task_summary_carries_the_last_runs_ending_and_never_null() {
    // The coordinator's ruling: the stage stays, and the run fact stands
    // beside it on every surface, read from this member.
    let summary = json!({
        "task": "task-1",
        "scope": "ws-1",
        "revision": 1,
        "outcome": "an outcome",
        "last_run": "cancelled",
    });
    let decoded = match serde_json::from_value::<TaskSummary>(summary.clone()) {
        Ok(decoded) => decoded,
        Err(error) => {
            panic!("OBSERVED {error}; EXPECTED a task summary with its last run's ending")
        }
    };
    assert_eq!(serde_json::to_value(&decoded).expect("encodes"), summary);
    let mut null = summary;
    null["last_run"] = Value::Null;
    assert!(
        serde_json::from_value::<TaskSummary>(null).is_err(),
        "an explicit null is refused"
    );
}
