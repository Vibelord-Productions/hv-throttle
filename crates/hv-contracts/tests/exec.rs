//! The `rocket exec` contract (PRD RKT-RT-8, section 5B.17; Rocket!
//! interface spec, part A, section 2): the exit-code table as data, the
//! registry's words with the amendments overlay, the stream rules and the
//! result's consistency, each with a sabotage case.
#![cfg(feature = "conv-rocket-app")]

mod common;
mod contract_values;

use std::collections::BTreeSet;

use common::{BODY_MAX, success, thread_id};
use hv_contracts::conversation::rocket_app::codec::{
    DecodeError, decode_document, encode_document,
};
use hv_contracts::conversation::rocket_app::*;
use serde_json::Value;

/// One row of the table: a reason, its code and the axis it dirties.
type Row = (ExitReason, i32, Axis);

/// PRD section 5B.17 and the contract values `exec.exit_codes` and
/// `exec.outcome_exits`, as data. The five codes marked proposed have no
/// source yet (owner rocket-cli, and Rocket!'s PRD RKT-OD-38 for
/// `tool_call_too_large`); the one marked ruled has the coordinator's ruling
/// of 9 November 2026 as its source.
const TABLE: &[Row] = &[
    (ExitReason::ThrottleUnreachable, 75, Axis::Execution),
    (ExitReason::PoolRefused, 75, Axis::Execution),
    (ExitReason::PinnedRouteUnavailable, 75, Axis::Execution),
    (ExitReason::StreamInterrupted, 75, Axis::Execution),
    (ExitReason::BindingRefused, 77, Axis::Execution),
    (ExitReason::ClientNotAdmitted, 77, Axis::Execution),
    (ExitReason::CompositionRefused, 77, Axis::Execution),
    (ExitReason::OutputSchemaUnsatisfiable, 78, Axis::Execution),
    (ExitReason::ConfigInvalid, 78, Axis::Execution),
    (ExitReason::RegistryDisabled, 78, Axis::Execution),
    (ExitReason::ValidationFailed, 1, Axis::Validation),
    (ExitReason::DurabilityFailed, 74, Axis::Durability),
    (ExitReason::OutputFailed, 74, Axis::Delivery),
    (ExitReason::RunActive, 75, Axis::Execution),
    (ExitReason::SessionLive, 75, Axis::Execution),
    (ExitReason::WriterFenced, 75, Axis::Execution),
    (ExitReason::Cancelled, 130, Axis::Execution),
    // Ruled: a capacity refusal whose cause is `budget`.
    (ExitReason::BudgetRefused, 77, Axis::Execution),
    // Proposed.
    (ExitReason::UnresolvedEffects, 77, Axis::Effects),
    (ExitReason::SessionNameTaken, 77, Axis::Execution),
    (ExitReason::InferenceRefused, 77, Axis::Execution),
    (ExitReason::OutputSchemaUnmet, 1, Axis::Validation),
    (ExitReason::MessagesTooMany, 1, Axis::Execution),
    (ExitReason::ToolsTooMany, 1, Axis::Execution),
    (ExitReason::ToolSpecTooLarge, 1, Axis::Execution),
    (ExitReason::EventTooLarge, 1, Axis::Execution),
    (ExitReason::ToolCallTooLarge, 77, Axis::Execution),
];

/// The reasons whose code is proposed, not registered.
const PROPOSED: [ExitReason; 5] = [
    ExitReason::UnresolvedEffects,
    ExitReason::SessionNameTaken,
    ExitReason::OutputSchemaUnmet,
    ExitReason::InferenceRefused,
    ExitReason::ToolCallTooLarge,
];

/// The reasons whose code is ruled, not registered: the word comes from the
/// amendments overlay and the code from the ruling.
const RULED: &[ExitReason] = &[
    ExitReason::BudgetRefused,
    ExitReason::MessagesTooMany,
    ExitReason::ToolsTooMany,
    ExitReason::ToolSpecTooLarge,
    ExitReason::EventTooLarge,
];

/// An outcome whose `axis` is unclean and every other axis clean.
fn outcome_dirtying(axis: Axis, reason: ExitReason) -> TurnOutcome {
    let mut outcome = success();
    match axis {
        Axis::Execution => {
            outcome.execution = match reason {
                ExitReason::StreamInterrupted => Execution::Interrupted,
                ExitReason::Cancelled => Execution::Cancelled,
                _ => Execution::Failed,
            }
        }
        Axis::Validation => outcome.validation = Validation::Failed,
        Axis::Durability => outcome.durability = Durability::Failed,
        Axis::Delivery => outcome.delivery = Delivery::Failed,
        Axis::Effects => outcome.effects = Effects::Unresolved,
    }
    outcome.reason = Some(Name::new(reason.wire()).expect("a reason is a name"));
    outcome
}

/// Every way `table` disagrees with `axis_of` and `exit_code`, or fails to
/// list every reason exactly once.
fn table_problems(table: &[Row]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    for (reason, code, axis) in table {
        if !seen.insert(reason.wire()) {
            problems.push(format!("{reason} is listed twice"));
        }
        if axis_of(*reason) != *axis {
            problems.push(format!("{reason}: axis_of gives {:?}", axis_of(*reason)));
        }
        let outcome = outcome_dirtying(*axis, *reason);
        let found = exit_code(&outcome, Some(*reason));
        if found != *code {
            problems.push(format!(
                "{reason}: exit_code gives {found}, the table {code}"
            ));
        }
        if *code == 0 {
            problems.push(format!("{reason}: a failure never exits 0"));
        }
    }
    for reason in ExitReason::ALL {
        if !seen.contains(reason.wire()) {
            problems.push(format!("{reason} is not in the table"));
        }
    }
    problems
}

#[test]
fn every_reason_has_one_row_and_the_row_holds() {
    assert_eq!(
        ExitReason::ALL
            .iter()
            .map(|reason| reason.wire())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "binding_refused",
            "budget_refused",
            "cancelled",
            "client_not_admitted",
            "composition_refused",
            "config_invalid",
            "durability_failed",
            "event_too_large",
            "inference_refused",
            "messages_too_many",
            "output_failed",
            "output_schema_unmet",
            "output_schema_unsatisfiable",
            "pinned_route_unavailable",
            "pool_refused",
            "registry_disabled",
            "run_active",
            "session_live",
            "session_name_taken",
            "stream_interrupted",
            "throttle_unreachable",
            "tool_call_too_large",
            "tool_spec_too_large",
            "tools_too_many",
            "unresolved_effects",
            "validation_failed",
            "writer_fenced",
        ])
    );
    assert_eq!(table_problems(TABLE), Vec::<String>::new());
}

#[test]
fn a_sabotaged_row_is_caught() {
    let mut sabotaged = TABLE.to_vec();
    sabotaged[3] = (ExitReason::StreamInterrupted, 0, Axis::Execution);
    let problems = table_problems(&sabotaged);
    assert!(
        problems.contains(&"stream_interrupted: exit_code gives 75, the table 0".to_owned()),
        "{problems:?}"
    );
    assert!(
        problems.contains(&"stream_interrupted: a failure never exits 0".to_owned()),
        "{problems:?}"
    );
    sabotaged.pop();
    assert!(
        table_problems(&sabotaged).contains(&"tool_call_too_large is not in the table".to_owned())
    );
}

#[test]
fn success_exits_zero_and_a_reasonless_failure_is_refused() {
    assert_eq!(exit_code(&success(), None), 0);
    assert_eq!(exit_code(&success(), Some(ExitReason::Cancelled)), 0);
    let failed = outcome_dirtying(Axis::Execution, ExitReason::BindingRefused);
    assert_eq!(exit_code(&failed, None), EXIT_TEMPFAIL);
    assert_eq!(
        ExecResult::new(failed, None, thread_id(), 1),
        Err(ExecInvariant::ReasonPresence)
    );
}

/// The registry copy the drift tests read: verbatim, with the amendments
/// overlay applied.
fn registry() -> Value {
    contract_values::registry()
}

/// The words of `exec.exit_reasons` in `values`.
fn exit_reasons(values: &Value) -> Vec<String> {
    contract_values::strings(&values["exec.exit_reasons"]["values"])
}

/// Both pinned copies' `values`, verbatim, by file.
fn pinned_copies() -> [(&'static str, Value); 2] {
    [
        (
            "rocket-contract-values.json",
            contract_values::pinned_values(),
        ),
        (
            "settings-registry.contract.json",
            contract_values::pinned_registry()["values"].clone(),
        ),
    ]
}

#[test]
fn each_pinned_copy_is_verbatim_without_the_overlay_words() {
    let amendments = contract_values::amendments();
    let words: Vec<&str> = amendments.iter().map(|row| row.add.as_str()).collect();
    let overlay = contract_values::overlay();
    let expected: Vec<&str> = overlay["amendments"]
        .as_array()
        .expect("amendment rows")
        .iter()
        .map(|row| row["add"].as_str().expect("an added word"))
        .collect();
    assert_eq!(words, expected);
    for (file, values) in pinned_copies() {
        for (index, amendment) in amendments.iter().enumerate() {
            let full_copy = contract_values::pinned_values();
            let row = values.get(&amendment.value).unwrap_or_else(|| {
                assert_eq!(file, "settings-registry.contract.json");
                assert_eq!(amendment.value, "hooks.classes");
                &full_copy[&amendment.value]
            });
            let list = contract_values::strings(&row[&amendment.member]);
            assert!(
                !list.contains(&amendment.add),
                "{file} carries `{}` before the overlay: retire the amendment",
                amendment.add
            );
            // The word a row follows is the copy's, or an earlier row's:
            // `tool_call_too_large` follows `inference_refused`, which the
            // overlay adds first.
            let earlier = amendments[..index].iter().any(|row| {
                row.value == amendment.value
                    && row.member == amendment.member
                    && row.add == amendment.after
            });
            assert!(
                list.contains(&amendment.after) || earlier,
                "{file}: {}",
                amendment.after
            );
        }
    }
}

#[test]
fn the_overlay_reads_pool_budget_inference_tool_call_over_both_pinned_copies() {
    for (file, mut values) in pinned_copies() {
        contract_values::try_amend(&mut values).expect("the overlay applies");
        let amended = exit_reasons(&values);
        let pool = amended
            .iter()
            .position(|word| word == "pool_refused")
            .expect("pool_refused");
        assert_eq!(
            amended[pool..pool + 8],
            [
                "pool_refused",
                "budget_refused",
                "inference_refused",
                "tool_call_too_large",
                "messages_too_many",
                "tools_too_many",
                "tool_spec_too_large",
                "event_too_large"
            ],
            "{file}"
        );
        // The pinned word after them still follows them.
        assert_eq!(amended[pool + 8], "client_not_admitted", "{file}");
        // The order agrees with `ExitReason`'s declaration order.
        let declared: Vec<&str> = ExitReason::ALL
            .iter()
            .map(|reason| reason.wire())
            .filter(|word| amended.iter().any(|listed| listed == word))
            .collect();
        assert_eq!(declared, amended, "{file}");

        // Sabotage: a copy that already carries the words, as a re-pinned
        // registry would, refuses the overlay, so the amendment is retired
        // instead of doubled.
        let stale = contract_values::try_amend(&mut values).expect_err("stale");
        assert!(
            stale.contains("already carries `inference_refused`: retire the amendment"),
            "{stale}"
        );
    }
    // The drift tests' readers apply it.
    assert!(exit_reasons(&contract_values::values()).contains(&"budget_refused".to_owned()));
    assert!(exit_reasons(&registry()["values"]).contains(&"budget_refused".to_owned()));
    assert!(exit_reasons(&contract_values::values()).contains(&"tool_call_too_large".to_owned()));
    // A copy without the word an amendment follows refuses too.
    let mut moved = contract_values::pinned_registry();
    moved["values"]["exec.exit_reasons"]["values"] = serde_json::json!(["cancelled"]);
    let unanchored = contract_values::try_amend(&mut moved["values"]).expect_err("no anchor");
    assert!(
        unanchored.contains("has no `pool_refused` to follow"),
        "{unanchored}"
    );
}

#[test]
fn compaction_class_amendment_applies_to_both_copy_shapes_and_refuses_drift() {
    let amendments = contract_values::amendments();
    let compaction = amendments
        .iter()
        .find(|row| {
            row.value == "hooks.classes" && row.member == "values" && row.add == "compaction"
        })
        .expect("the compaction class amendment");
    let rows = std::slice::from_ref(compaction);
    for (file, mut values) in pinned_copies() {
        contract_values::try_amend_with(&mut values, rows).unwrap();
        assert_eq!(
            contract_values::strings(&values["hooks.classes"]["values"]),
            ["security", "privacy", "advisory", "compaction"],
            "{file}"
        );
        let error = contract_values::try_amend_with(&mut values, rows).unwrap_err();
        assert!(
            error.contains("already carries `compaction`: retire the amendment"),
            "{file}: {error}"
        );
        values["hooks.classes"]["values"] = serde_json::json!(["security", "privacy"]);
        assert!(
            contract_values::try_amend_with(&mut values, rows)
                .unwrap_err()
                .contains("has no `advisory` to follow")
        );
    }
}

#[test]
fn a_row_may_follow_an_earlier_rows_word_and_never_a_later_ones() {
    // The overlay applies in order, so `tool_call_too_large` follows
    // `inference_refused`, which an earlier row adds.
    let amendments = contract_values::amendments();
    let mut values = contract_values::pinned_values();
    contract_values::try_amend_with(&mut values, &amendments).expect("in order");
    let amended = exit_reasons(&values);
    let inference = amended
        .iter()
        .position(|word| word == "inference_refused")
        .expect("inference_refused");
    assert_eq!(amended[inference + 1], "tool_call_too_large");
    // Sabotage: the same rows with the anchor's row last. The row that
    // follows `inference_refused` now comes before the row that adds it,
    // and the overlay refuses it instead of guessing a place.
    let mut reordered = amendments.clone();
    let first = reordered.remove(0);
    reordered.push(first);
    let mut values = contract_values::pinned_values();
    let refused = contract_values::try_amend_with(&mut values, &reordered).expect_err("order");
    assert!(
        refused.contains("has no `inference_refused` to follow"),
        "{refused}"
    );
}

#[test]
fn a_tool_call_too_large_needs_permission_on_the_execution_axis() {
    // PRD RKT-OD-38: a tool call past the inference port's arguments bound
    // ends the stream before the call runs, so the execution axis is
    // unclean, and the run needs permission at once: no wait changes what
    // the model wrote.
    let reason = ExitReason::ToolCallTooLarge;
    assert_eq!(reason.wire(), "tool_call_too_large");
    assert_eq!(axis_of(reason), Axis::Execution);
    let failed = outcome_dirtying(Axis::Execution, reason);
    let result = ExecResult::new(failed, Some(reason), thread_id(), 77).expect("consistent");
    assert_eq!(result.exit_code, EXIT_NO_PERMISSION);
    assert_eq!(EXIT_NO_PERMISSION, 77);
    // Its word is in `exec.exit_reasons` as the drift tests read it.
    assert!(exit_reasons(&registry()["values"]).contains(&"tool_call_too_large".to_owned()));
    // Sabotage: a failed validation is not spelled as it, though both
    // exit 1.
    let validation = outcome_dirtying(Axis::Validation, ExitReason::ValidationFailed);
    assert_eq!(
        ExecResult::new(validation, Some(reason), thread_id(), 1),
        Err(ExecInvariant::ReasonAxis(reason))
    );
}

#[test]
fn a_malformed_amendment_is_refused() {
    let overlay = contract_values::overlay();
    let amendments = contract_values::parse_amendments(&overlay).expect("the overlay parses");
    let parsed: BTreeSet<_> = amendments
        .iter()
        .map(|row| (row.value.as_str(), row.member.as_str(), row.add.as_str()))
        .collect();
    let expected: BTreeSet<_> = overlay["amendments"]
        .as_array()
        .expect("amendment rows")
        .iter()
        .map(|row| {
            (
                row["value"].as_str().expect("a contract value"),
                row["member"].as_str().expect("a member"),
                row["add"].as_str().expect("an added word"),
            )
        })
        .collect();
    assert!(parsed.contains(&("hooks.classes", "values", "compaction")));
    assert_eq!(parsed, expected);
    // A row without a ticket.
    let mut untracked = overlay.clone();
    let removed = untracked["amendments"][1]
        .as_object_mut()
        .expect("a row")
        .remove("tracking");
    assert!(removed.is_some(), "the row had a ticket");
    let error = contract_values::parse_amendments(&untracked).expect_err("no tracking");
    assert_eq!(error, "amendment 1 names no `tracking`");
    // A row with an empty authority.
    let mut unauthorized = overlay.clone();
    unauthorized["amendments"][0]["authority"] = Value::from("");
    let error = contract_values::parse_amendments(&unauthorized).expect_err("empty authority");
    assert_eq!(error, "amendment 0 names no `authority`");
    // A misspelled key in a row, and in the document.
    let mut misspelled = overlay.clone();
    let row = misspelled["amendments"][0].as_object_mut().expect("a row");
    let ticket = row.remove("tracking").expect("tracking");
    assert!(row.insert("trackng".to_owned(), ticket).is_none());
    let error = contract_values::parse_amendments(&misspelled).expect_err("a misspelled key");
    assert_eq!(error, "amendment 0 has the unknown key `trackng`");
    let mut extra = overlay;
    extra["notes"] = Value::from("a second note");
    let error = contract_values::parse_amendments(&extra).expect_err("an unknown key");
    assert_eq!(error, "the overlay has the unknown key `notes`");
}

#[test]
fn every_registry_reason_and_code_has_a_variant() {
    let registry = registry();
    let values = &registry["values"];
    let reasons: Vec<&str> = values["exec.exit_reasons"]["values"]
        .as_array()
        .expect("exit reasons")
        .iter()
        .map(|word| word.as_str().expect("word"))
        .collect();
    assert_eq!(
        reasons.iter().copied().collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "binding_refused",
            "budget_refused",
            "client_not_admitted",
            "composition_refused",
            "event_too_large",
            "inference_refused",
            "messages_too_many",
            "output_schema_unmet",
            "output_schema_unsatisfiable",
            "pinned_route_unavailable",
            "pool_refused",
            "session_name_taken",
            "stream_interrupted",
            "throttle_unreachable",
            "tool_call_too_large",
            "tool_spec_too_large",
            "tools_too_many",
            "unresolved_effects",
        ])
    );
    let outcome_exits = values["exec.outcome_exits"]["values"]
        .as_object()
        .expect("outcome exits");
    assert_eq!(outcome_exits.len(), 8);
    let mut sourced = BTreeSet::new();
    for word in &reasons {
        assert!(
            ExitReason::from_wire(word).is_some(),
            "{word} has no variant"
        );
        sourced.insert((*word).to_owned());
    }
    for (word, code) in outcome_exits {
        let reason = ExitReason::from_wire(word).unwrap_or_else(|| panic!("{word}"));
        let code = i32::try_from(code.as_i64().expect("code")).expect("small");
        let row = TABLE.iter().find(|row| row.0 == reason).expect("a row");
        assert_eq!(row.1, code, "{word}: the registry says {code}");
        sourced.insert(word.clone());
    }
    let codes = &values["exec.exit_codes"]["values"];
    assert_eq!(codes["tempfail"].as_i64(), Some(i64::from(EXIT_TEMPFAIL)));
    assert_eq!(
        codes["no_permission"].as_i64(),
        Some(i64::from(EXIT_NO_PERMISSION))
    );
    assert_eq!(codes["cancelled"].as_i64(), Some(i64::from(EXIT_CANCELLED)));
    sourced.insert("cancelled".to_owned());
    for reason in ExitReason::ALL {
        assert!(sourced.contains(reason.wire()), "{reason} has no source");
    }
    // The proposed and ruled codes belong to reasons the registry names,
    // without a code.
    for reason in PROPOSED.iter().chain(RULED) {
        assert!(reasons.contains(&reason.wire()), "{reason}");
        assert!(!outcome_exits.contains_key(reason.wire()), "{reason}");
    }
}

#[test]
fn a_budget_refusal_needs_a_person_and_a_pool_refusal_waits() {
    // Coordinator ruling, 9 November 2026: the capacity causes `pool` and
    // `concurrency` are `pool_refused` (75), `budget` is `budget_refused`
    // (77), each with its own reason word in the result.
    for (reason, code) in [
        (ExitReason::PoolRefused, EXIT_TEMPFAIL),
        (ExitReason::BudgetRefused, EXIT_NO_PERMISSION),
    ] {
        let failed = outcome_dirtying(Axis::Execution, reason);
        let result = ExecResult::new(failed, Some(reason), thread_id(), 1).expect("consistent");
        assert_eq!(result.exit_code, code, "{reason}");
        assert_eq!(result.reason, Some(reason));
    }
    assert_eq!((EXIT_TEMPFAIL, EXIT_NO_PERMISSION), (75, 77));
    // A budget refusal is never spelled as a pool refusal.
    let budget = outcome_dirtying(Axis::Execution, ExitReason::BudgetRefused);
    assert_eq!(
        ExecResult::new(budget, Some(ExitReason::PoolRefused), thread_id(), 1),
        Err(ExecInvariant::ReasonWord(ExitReason::PoolRefused))
    );
}

#[test]
fn a_result_is_consistent_by_construction() {
    let interrupted = outcome_dirtying(Axis::Execution, ExitReason::StreamInterrupted);
    let result = ExecResult::new(
        interrupted.clone(),
        Some(ExitReason::StreamInterrupted),
        thread_id(),
        1,
    )
    .expect("consistent");
    assert_eq!(result.exit_code, EXIT_TEMPFAIL);
    assert_eq!(
        ExecResult::new(success(), Some(ExitReason::Cancelled), thread_id(), 1),
        Err(ExecInvariant::ReasonPresence)
    );
    // A reason whose axis the outcome reports clean.
    assert_eq!(
        ExecResult::new(
            interrupted.clone(),
            Some(ExitReason::DurabilityFailed),
            thread_id(),
            1
        ),
        Err(ExecInvariant::ReasonAxis(ExitReason::DurabilityFailed))
    );
    // A reason the outcome's own reason does not spell: the axis is right
    // (both are execution) but the word is another.
    assert_eq!(
        ExecResult::new(
            interrupted.clone(),
            Some(ExitReason::PoolRefused),
            thread_id(),
            1
        ),
        Err(ExecInvariant::ReasonWord(ExitReason::PoolRefused))
    );
    let unspelled = TurnOutcome {
        reason: None,
        ..interrupted.clone()
    };
    assert_eq!(
        ExecResult::new(
            unspelled,
            Some(ExitReason::StreamInterrupted),
            thread_id(),
            1
        ),
        Err(ExecInvariant::ReasonWord(ExitReason::StreamInterrupted))
    );
    // A planted exit code.
    let planted = ExecResult {
        exit_code: 0,
        ..result.clone()
    };
    assert_eq!(
        planted.checked(),
        Err(ExecInvariant::ExitCode {
            found: 0,
            expected: EXIT_TEMPFAIL
        })
    );
    // Unknown effects under a settled effects axis.
    let unresolved = ExecResult {
        unresolved_effects: BoundedVec::new(vec![common::op(2)]).expect("ops"),
        ..result
    };
    assert_eq!(
        unresolved.checked(),
        Err(ExecInvariant::UnresolvedButSettled)
    );
}

#[test]
fn a_stream_has_one_started_line_first_and_one_result_line_last() {
    let lines = common::exec_lines();
    assert_eq!(check_stream(&lines), Ok(()));
    assert_eq!(lines.first().map(|line| line.seq), Some(0));
    assert!(matches!(
        lines.last().map(|line| &line.payload),
        Some(ExecPayload::Result { .. })
    ));

    let mut stream = ExecStream::new();
    let started = lines[0].payload.clone();
    let result = lines[lines.len() - 1].payload.clone();
    assert_eq!(
        stream.line(1, result.clone()),
        Err(ExecInvariant::Started),
        "a result first"
    );
    stream.line(1, started.clone()).expect("started");
    assert_eq!(stream.line(2, started), Err(ExecInvariant::Started));
    stream.line(3, result.clone()).expect("result");
    assert!(stream.is_finished());
    assert_eq!(
        stream.line(4, result),
        Err(ExecInvariant::Finished),
        "a result after the result"
    );

    // A lost line, a missing result and a second result.
    let mut gap = lines.clone();
    gap.remove(2);
    assert_eq!(
        check_stream(&gap),
        Err(ExecInvariant::Sequence {
            found: 3,
            expected: 2
        })
    );
    let unfinished = &lines[..lines.len() - 1];
    assert_eq!(check_stream(unfinished), Err(ExecInvariant::Finished));
    let mut twice = lines.clone();
    let mut extra = lines[lines.len() - 1].clone();
    extra.seq = lines.len() as u64;
    twice.push(extra);
    assert_eq!(check_stream(&twice), Err(ExecInvariant::Finished));
}

#[test]
fn every_line_round_trips_under_the_body_bound() {
    for line in common::exec_lines() {
        // CONVERSATION_BODY_MAX_BYTES fixture, HC-3 item 4
        let bytes = encode_document(&line, BODY_MAX).expect("encode");
        assert!(!bytes.contains(&b'\n'), "a line is one line");
        let back: ExecLine = decode_document(&bytes, BODY_MAX).expect("decode");
        assert_eq!(back, line);
    }
}

#[test]
fn decoding_refuses_another_version_and_an_inconsistent_result() {
    let lines = common::exec_lines();
    let started =
        String::from_utf8(encode_document(&lines[0], BODY_MAX).expect("encode")).expect("utf8");
    let other = common::mutate(&started, r#"{"v":1,"#, r#"{"v":2,"#);
    match decode_document::<ExecLine>(&other, BODY_MAX) {
        Err(DecodeError::Invalid { pointer, message }) => {
            assert_eq!(pointer, "");
            assert!(message.starts_with("exec line version 2"), "{message}");
        }
        other => panic!("another version decoded: {other:?}"),
    }
    let last = lines.last().expect("result line");
    let result = String::from_utf8(encode_document(last, BODY_MAX).expect("encode")).expect("utf8");
    let planted = common::mutate(&result, r#""exit_code":0"#, r#""exit_code":75"#);
    match decode_document::<ExecLine>(&planted, BODY_MAX) {
        Err(DecodeError::Invalid { pointer, message }) => {
            assert_eq!(pointer, "/payload/body/result");
            assert!(message.starts_with("exit code 75 disagrees"), "{message}");
        }
        other => panic!("a planted exit code decoded: {other:?}"),
    }
    let over = encode_document(last, BODY_MAX).expect("encode");
    assert_eq!(
        decode_document::<ExecLine>(&over, over.len() - 1),
        Err(DecodeError::BodyTooLarge {
            len: over.len(),
            max: over.len() - 1
        })
    );
}
