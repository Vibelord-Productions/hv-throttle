//! SPEC-TOOLS section 10.2, `ports_hooks.rs`: the hook port (section 6.2;
//! decision D-T6; PRD RKT-SF-1, RKT-PL-7).
//!
//! The class words are the registry's `hooks.classes`; the event words are
//! the proposed `hooks.events`; a record, a run and every outcome
//! round-trip; a run's event is its input's; the port is usable as a trait
//! object, driven like Work.

mod contract_values;

use std::collections::BTreeMap;

use contract_values::{list, variant_name};
use hv_contracts::ident::OperationId;
use hv_contracts::model::WireEnum;
use hv_contracts::ports::hooks::{
    CompactionInput, CompactionReason, HookClass, HookError, HookEvent, HookHandle, HookInput,
    HookOutcome, HookPort, HookRecord, HookRun,
};
use hv_contracts::ports::policy::Layer;

fn run(input: HookInput) -> HookRun {
    HookRun {
        operation_id: OperationId::new("018f6b1e-7c3a-7d4e-9f00-0000000000c1").unwrap(),
        record: "redact".to_owned(),
        input,
        timeout_ms: 5_000,
    }
}

fn pre_tool_use() -> HookInput {
    HookInput::PreToolUse {
        tool: "shell".to_owned(),
        arguments: r#"{"command":"cat .env"}"#.to_owned(),
        call_id: "call-1".to_owned(),
        thread: "t-1".to_owned(),
        turn: "turn-1".to_owned(),
    }
}

/// A hook port that answers each run with the outcome scripted for its
/// record, once polled.
#[derive(Default)]
struct ScriptedHooks {
    outcomes: BTreeMap<String, HookOutcome>,
    runs: Vec<HookRun>,
    cancelled: Vec<HookHandle>,
}

impl HookPort for ScriptedHooks {
    fn run(&mut self, run: HookRun) -> Result<HookHandle, HookError> {
        if !self.outcomes.contains_key(&run.record) {
            return Err(HookError::Refused {
                reason: format!("no hook {}", run.record),
            });
        }
        self.runs.push(run);
        Ok(HookHandle(format!("hook-{}", self.runs.len())))
    }

    fn poll(&mut self, handle: &HookHandle) -> Result<Option<HookOutcome>, HookError> {
        let index: usize = handle
            .0
            .trim_start_matches("hook-")
            .parse()
            .map_err(|_| HookError::NotFound)?;
        let run = index
            .checked_sub(1)
            .and_then(|at| self.runs.get(at))
            .ok_or(HookError::NotFound)?;
        Ok(self.outcomes.get(&run.record).cloned())
    }

    fn cancel(&mut self, handle: &HookHandle) -> Result<(), HookError> {
        self.cancelled.push(handle.clone());
        Ok(())
    }
}

#[test]
fn class_and_event_words() {
    let classes: Vec<&str> = HookClass::ALL.iter().map(|class| class.wire()).collect();
    assert_eq!(classes, list("hooks.classes", "values"));
    let events: Vec<&str> = HookEvent::ALL.iter().map(|event| event.wire()).collect();
    assert_eq!(
        events,
        [
            "pre_tool_use",
            "post_tool_use",
            "user_prompt_submit",
            "stop",
            "pre_compaction",
            "post_compaction"
        ]
    );
}

#[test]
fn a_record_and_a_run_round_trip_and_a_runs_event_is_its_inputs() {
    let record = HookRecord {
        id: "redact".to_owned(),
        event: HookEvent::PreToolUse,
        matcher: Some("shell".to_owned()),
        command: "hyper-redact --check".to_owned(),
        class: HookClass::Security,
        timeout_ms: 5_000,
        layer: Layer::Org,
    };
    let text = serde_json::to_string(&record).unwrap();
    assert_eq!(serde_json::from_str::<HookRecord>(&text).unwrap(), record);
    let inputs = [
        pre_tool_use(),
        HookInput::PostToolUse {
            tool: "shell".to_owned(),
            arguments: "{}".to_owned(),
            call_id: "call-1".to_owned(),
            result_text: "ok".to_owned(),
            exit_code: Some(0),
        },
        HookInput::UserPromptSubmit {
            text: "Fix the build".to_owned(),
            thread: "t-1".to_owned(),
        },
        HookInput::Stop {
            thread: "t-1".to_owned(),
            turn: "turn-1".to_owned(),
            stop_count: 2,
        },
        HookInput::PreCompaction(compaction_input()),
        HookInput::PostCompaction(compaction_input()),
    ];
    assert_eq!(inputs.len(), HookEvent::ALL.len());
    for (input, event) in inputs.into_iter().zip(HookEvent::ALL) {
        let run = run(input);
        assert_eq!(run.event(), *event);
        let value = serde_json::to_value(&run).unwrap();
        assert_eq!(value["input"]["event"], event.wire());
        assert_eq!(serde_json::from_value::<HookRun>(value).unwrap(), run);
    }
}

#[test]
fn every_outcome_round_trips_with_its_word() {
    let outcomes = [
        HookOutcome::Continue,
        HookOutcome::Allow {
            note: Some("checked".to_owned()),
        },
        HookOutcome::Deny {
            reason: "reads a secret".to_owned(),
        },
        HookOutcome::Rewrite {
            arguments: r#"{"command":"cat README.md"}"#.to_owned(),
        },
        HookOutcome::Block {
            reason: "the tests are not run yet".to_owned(),
        },
        HookOutcome::Warn {
            message: "large output".to_owned(),
        },
        HookOutcome::Failed {
            reason: "exit 1".to_owned(),
        },
        HookOutcome::TimedOut,
        HookOutcome::Steer {
            instructions: hv_contracts::ident::ShortText::new("Keep the constraints").unwrap(),
        },
    ];
    let words: Vec<String> = outcomes.iter().map(variant_name).collect();
    assert_eq!(
        words,
        [
            "continue",
            "allow",
            "deny",
            "rewrite",
            "block",
            "warn",
            "failed",
            "timed_out",
            "steer"
        ]
    );
    for outcome in outcomes {
        let text = serde_json::to_string(&outcome).unwrap();
        assert_eq!(serde_json::from_str::<HookOutcome>(&text).unwrap(), outcome);
    }
}

fn compaction_input() -> CompactionInput {
    CompactionInput {
        reason: CompactionReason::ContextLimit,
        thread: hv_contracts::ident::Id::new("t-1").unwrap(),
        pre_compaction_head: hv_contracts::ident::Id::new("head-1").unwrap(),
        item_count: 30,
        byte_count: 80_000,
        pinned_constraints: hv_contracts::ident::BoundedVec::new(vec![
            hv_contracts::ident::Id::new("constraint-1").unwrap(),
        ])
        .unwrap(),
    }
}

#[test]
fn compaction_metadata_is_bounded_and_carries_no_span_or_summary_text() {
    use hv_contracts::ident::{BoundedVec, ID_MAX_BYTES, Id, LIST_MAX};
    let mut input = compaction_input();
    input.thread = Id::new(&"t".repeat(ID_MAX_BYTES)).unwrap();
    input.pre_compaction_head = Id::new(&"h".repeat(ID_MAX_BYTES)).unwrap();
    input.pinned_constraints =
        BoundedVec::new(vec![Id::new(&"p".repeat(ID_MAX_BYTES)).unwrap(); LIST_MAX]).unwrap();
    let value = serde_json::to_value(&input).unwrap();
    assert_eq!(
        serde_json::from_value::<CompactionInput>(value.clone()).unwrap(),
        input
    );
    for field in ["span", "summary", "text", "payload"] {
        let mut invalid = value.clone();
        invalid[field] = serde_json::json!("private content");
        assert!(serde_json::from_value::<CompactionInput>(invalid).is_err());
    }
    let mut invalid = value.clone();
    invalid["pinned_constraints"] = serde_json::json!(vec!["p"; LIST_MAX + 1]);
    assert!(serde_json::from_value::<CompactionInput>(invalid).is_err());
    for word in ["auto", "resume", "overflow"] {
        let mut invalid = value.clone();
        invalid["reason"] = serde_json::json!(word);
        assert!(serde_json::from_value::<CompactionInput>(invalid).is_err());
    }
    for reason in CompactionReason::ALL {
        let mut input = compaction_input();
        input.reason = *reason;
        let bytes = serde_json::to_vec(&input).unwrap();
        assert_eq!(
            serde_json::from_slice::<CompactionInput>(&bytes).unwrap(),
            input
        );
    }
}

#[test]
fn the_port_is_driven_like_work_through_a_trait_object() {
    let mut double = ScriptedHooks::default();
    double.outcomes.insert(
        "redact".to_owned(),
        HookOutcome::Deny {
            reason: "reads a secret".to_owned(),
        },
    );
    let port: &mut dyn HookPort = &mut double;
    let handle = port.run(run(pre_tool_use())).unwrap();
    assert_eq!(
        port.poll(&handle).unwrap(),
        Some(HookOutcome::Deny {
            reason: "reads a secret".to_owned()
        })
    );
    port.cancel(&handle).unwrap();
    let unknown = HookRun {
        record: "missing".to_owned(),
        ..run(pre_tool_use())
    };
    assert!(matches!(port.run(unknown), Err(HookError::Refused { .. })));
    assert_eq!(
        port.poll(&HookHandle("hook-9".to_owned())),
        Err(HookError::NotFound)
    );
    assert_eq!(double.cancelled, [handle]);
    assert_eq!(HookError::NotFound.to_string(), "hook run not found");
}
