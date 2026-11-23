//! The run receipt, `hypervibe.run-receipt/1` (BEY-7611, HV-06): an unknown
//! cost is never zero, every attempt is present, orphans are kept, the
//! totals keep settled, estimated and unknown apart, the join is
//! deterministic, the bounds hold, the error cause follows the BEY-7534 map,
//! the decoder refuses a forged receipt, and a run attempt id reads back as
//! the run and number it was built from.

mod run_receipt_fixtures;

use std::num::NonZeroU32;

use hv_contracts::eval::{Disposition, Outcome, RejectCategory, RejectReason};
use hv_contracts::ident::{
    BoundError, BoundedVec, ID_MAX_BYTES, NAME_MAX_BYTES, Name, OperationId, ShortText,
    TEXT_MAX_BYTES,
};
use hv_contracts::identity::{PrincipalKind, PrincipalRef};
use hv_contracts::model::{RequestClass, WireEnum};
use hv_contracts::money::MicroDollars;
use hv_contracts::ports::inference::Usage;
use hv_contracts::ports::work::{AttemptStatus, RunAttemptId, RunAttemptIdError};
use hv_contracts::run_receipt::*;
use hv_contracts::tools::result::McpElicitationRequest;
use run_receipt_fixtures::*;
use serde_json::{Value, json};

fn assembled(run: RunRecord, facts: Vec<UsageRecord>, jobs: Vec<JobRecord>) -> RunReceipt {
    join(run, facts, jobs).expect("the records assemble")
}

fn built(records: Records) -> RunReceipt {
    records.assemble().expect("the records assemble")
}

fn lines(attempt: &AttemptCost) -> &[CostLine] {
    attempt.lines.as_slice()
}

fn unknown(reason: UnknownReason) -> LineCost {
    LineCost::Unknown { reason }
}

fn settled(micros: u64) -> LineCost {
    LineCost::Settled {
        micros: MicroDollars(micros),
    }
}

fn estimated(micros: u64, basis: EstimateBasis) -> LineCost {
    LineCost::Estimated {
        micros: MicroDollars(micros),
        basis,
    }
}

fn to_value<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).expect("serialize")
}

/// The token count of one fixture usage fact ([`tokens`]): input, output,
/// cache read and cache write.
const FIXTURE_TOKENS: u64 = 1_200 + 340 + 48_000 + 2_100;

// ------------------------------------------------------------ unknown is never zero

/// An attempt that no usage fact names shows an inference line whose cost
/// is unknown: no amount, no `micros` on the wire, and no sum.
// req: EXP-FR-56, INT-FR-21
#[test]
fn an_attempt_without_usage_shows_an_unknown_inference_cost() {
    let receipt = assembled(run(vec![attempt(1, &[])]), Vec::new(), Vec::new());
    let only = &receipt.attempts[0];
    assert_eq!(only.lines.len(), 1);
    let CostLine::Inference {
        operation_id,
        request_id,
        fact_seq,
        sent,
        tokens,
        cost,
        ..
    } = &only.lines[0]
    else {
        panic!("an inference line");
    };
    assert_eq!(*operation_id, None, "a stand-in line names no call");
    assert_eq!((request_id, fact_seq, sent), (&None, &None, &None));
    assert_eq!(*tokens, Usage::default(), "unknown tokens stay null");
    assert_eq!(*cost, unknown(UnknownReason::NoUsageFact));
    assert_eq!(cost.amount(), None);
    assert_eq!(
        to_value(cost),
        json!({ "state": "unknown", "reason": "no_usage_fact" })
    );
    let expected = json!({
        "settled_micros": null,
        "settled_lines": 0,
        "estimated_micros": null,
        "estimated_lines": 0,
        "unknown_lines": 1,
        "complete": false,
        "tokens": null
    });
    assert_eq!(to_value(&only.totals), expected);
    assert_eq!(to_value(&receipt.totals), expected);
}

/// Every source of an unknown cost stays unknown, and only a reported
/// figure carries an amount: a settlement wins, then the estimate.
#[test]
fn each_record_maps_to_exactly_one_cost() {
    let usage = [
        (None, None, unknown(UnknownReason::NotPriced)),
        (Some(0), None, settled(0)),
        (None, Some(0), estimated(0, EstimateBasis::ListPrice)),
        (Some(5), Some(7), settled(5)),
        (None, Some(7), estimated(7, EstimateBasis::ListPrice)),
    ];
    for (settled_micros, list_micros, expected) in usage {
        let record = fact(1, 1, settled_micros, list_micros);
        assert_eq!(
            record.cost(),
            expected,
            "{settled_micros:?} {list_micros:?}"
        );
        assert_eq!(record.cost().is_unknown(), record.cost().amount().is_none());
    }
    let jobs = [
        (
            JobState::Pending,
            None,
            None,
            unknown(UnknownReason::Pending),
        ),
        (
            JobState::Reconciling,
            None,
            None,
            unknown(UnknownReason::Pending),
        ),
        (
            JobState::Passed,
            None,
            None,
            unknown(UnknownReason::NotRated),
        ),
        (
            JobState::Failed,
            None,
            None,
            unknown(UnknownReason::NotRated),
        ),
        (
            JobState::Cancelled,
            None,
            None,
            unknown(UnknownReason::NotRated),
        ),
        (
            JobState::Failed,
            None,
            Some(9),
            estimated(9, EstimateBasis::ResourceRate),
        ),
        (
            JobState::Pending,
            None,
            Some(9),
            estimated(9, EstimateBasis::ResourceRate),
        ),
        (JobState::Passed, Some(4), Some(9), settled(4)),
    ];
    for (state, settled_micros, rated_micros, expected) in jobs {
        let record = job("job-1", state, None, settled_micros, rated_micros);
        assert_eq!(record.cost(), expected, "{state}");
        assert_eq!(record.cost().is_unknown(), record.cost().amount().is_none());
    }
}

#[test]
fn line_cost_mapping_agrees_with_the_join_for_every_usage_state() {
    let cases = [
        fact(1, 1, Some(7), None),
        fact(1, 1, None, Some(8)),
        fact(1, 1, None, None),
    ];
    for record in cases {
        assert_eq!(
            hv_contracts::run_receipt::join::line_cost(&record),
            record.cost(),
            "the producer mapping and join mapping must agree"
        );
    }
}

#[test]
fn every_nonterminal_job_keeps_unpriced_cost_unknown_without_inventing_an_error() {
    for state in JobState::ALL {
        if state.is_terminal() {
            continue;
        }
        let record = job("held-job", state, Some(137), None, None);
        assert_eq!(record.cost(), unknown(UnknownReason::Pending), "{state}");
        assert_eq!(
            derive_error(state, Some(137), Some(true), None),
            (None, None)
        );
    }
}

/// A settled zero is a reported zero and the only way a sum reads zero.
#[test]
fn a_settled_zero_is_a_reported_zero() {
    let receipt = assembled(
        run(vec![calls(attempt(1, &[]), [1])]),
        vec![fact(1, 1, Some(0), None)],
        Vec::new(),
    );
    assert_eq!(receipt.totals.settled_micros, Some(MicroDollars(0)));
    assert_eq!(receipt.totals.settled_lines, 1);
    assert_eq!(receipt.totals.estimated_micros, None);
    assert!(receipt.totals.complete);
}

/// Over every mix of settled, estimated, unknown and zero costs on three
/// usage facts and one job, the sums hold only the lines of their state,
/// a sum with no line behind it is `null`, and a total is complete exactly
/// when no line is unknown.
// req: EXP-FR-52, EXP-FR-56, INT-FR-21
#[test]
fn the_totals_never_turn_unknown_into_zero() {
    let fact_costs = [
        (None, None),
        (Some(0), None),
        (Some(30), Some(31)),
        (None, Some(17)),
    ];
    let job_costs = [(None, None), (Some(0), None), (None, Some(11))];
    let mut completeness = Vec::new();
    for a in fact_costs {
        for b in fact_costs {
            for c in fact_costs {
                for j in job_costs {
                    let usage = vec![
                        fact(1, 1, a.0, a.1),
                        fact(2, 2, b.0, b.1),
                        fact(3, 3, c.0, c.1),
                    ];
                    let jobs = vec![job("job-1", JobState::Passed, Some(0), j.0, j.1)];
                    let receipt = assembled(
                        run(vec![calls(
                            attempt(1, &[("job-1", JobPurpose::Build)]),
                            [1, 2],
                        )]),
                        usage,
                        jobs,
                    );
                    let costs: Vec<LineCost> = receipt.lines().map(|line| *line.cost()).collect();
                    assert_eq!(costs.len(), 4);
                    let sum = |pick: fn(&LineCost) -> bool| {
                        let picked: Vec<u64> = costs
                            .iter()
                            .filter(|cost| pick(cost))
                            .filter_map(|cost| cost.amount().map(|m| m.0))
                            .collect();
                        (!picked.is_empty()).then(|| MicroDollars(picked.iter().sum()))
                    };
                    let totals = receipt.totals;
                    assert_eq!(
                        totals.settled_micros,
                        sum(|cost| matches!(cost, LineCost::Settled { .. }))
                    );
                    assert_eq!(
                        totals.estimated_micros,
                        sum(|cost| matches!(cost, LineCost::Estimated { .. }))
                    );
                    let unknowns = costs.iter().filter(|cost| cost.is_unknown()).count();
                    assert_eq!(totals.unknown_lines as usize, unknowns);
                    assert_eq!(totals.complete, unknowns == 0);
                    assert_eq!(
                        (totals.settled_lines + totals.estimated_lines + totals.unknown_lines)
                            as usize,
                        costs.len()
                    );
                    if unknowns == costs.len() {
                        assert_eq!(totals.settled_micros, None);
                        assert_eq!(totals.estimated_micros, None);
                    }
                    let encoded = to_value(&receipt);
                    for line in encoded["attempts"][0]["lines"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .chain(encoded["orphans"].as_array().into_iter().flatten())
                    {
                        let cost = &line["cost"];
                        assert_eq!(
                            cost["state"] == "unknown",
                            cost.get("micros").is_none(),
                            "{cost}"
                        );
                    }
                    completeness.push(totals.complete);
                }
            }
        }
    }
    assert_eq!(completeness.len(), 192);
    assert!(completeness.contains(&true) && completeness.contains(&false));
}

// ------------------------------------------------------------ the token total

/// Token counts with the four the total adds and a reasoning count.
fn counts(input: u64, output: u64, cache_read: u64, cache_write: u64, reasoning: u64) -> Usage {
    Usage {
        input_tokens: Some(input),
        output_tokens: Some(output),
        cache_read_tokens: Some(cache_read),
        cache_write_tokens: Some(cache_write),
        reasoning_tokens: Some(reasoning),
    }
}

/// An inference line with a usage fact for call `k`, settled at one
/// microdollar, carrying `tokens`. [`CostTotals::of`] reads only the cost
/// and the counts.
fn counted_line(k: u32, tokens: Usage) -> CostLine {
    CostLine::Inference {
        operation_id: Some(call(k)),
        request_id: Some(id(&format!("req-{k:04}"))),
        fact_seq: Some(u64::from(k)),
        sent: None,
        sent_at_us: None,
        request_class: None,
        model: None,
        valuation: None,
        settlement: None,
        catalog_revision: None,
        capacity_basis: None,
        holder: None,
        tokens,
        cost: settled(1),
    }
}

/// The token total is, over every line, input + output + cache read +
/// cache write, the sum `money::TokenSpend::total_tokens` gives; reasoning,
/// already inside output, is left out, and a job line adds nothing
/// (CMP-FR-40).
#[test]
fn the_token_total_sums_the_four_known_counts() {
    let mut first = fact(1, 1, Some(100), None);
    first.tokens = counts(1_000, 200, 30_000, 4, 150);
    let mut second = fact(2, 2, None, Some(50));
    second.tokens = counts(7, 0, 0, 2_500, 9_999);
    let receipt = assembled(
        run(vec![calls(
            attempt(1, &[("job-1", JobPurpose::Build)]),
            [1, 2],
        )]),
        vec![first.clone(), second.clone()],
        vec![job("job-1", JobState::Passed, Some(0), None, Some(8))],
    );
    assert_eq!(receipt.lines().count(), 3, "two inference lines and a job");
    let expected = 1_000 + 200 + 30_000 + 4 + 7 + 2_500;
    assert_eq!(receipt.attempts[0].totals.tokens, Some(expected));
    assert_eq!(receipt.totals.tokens, Some(expected));

    let spend = |usage: &Usage| {
        hv_contracts::money::TokenSpend {
            input: usage.input_tokens.expect("input"),
            cache_read: usage.cache_read_tokens.expect("cache read"),
            cache_creation: usage.cache_write_tokens.expect("cache write"),
            cache_creation_1h: 0,
            output: usage.output_tokens.expect("output"),
        }
        .total_tokens()
    };
    assert_eq!(spend(&first.tokens) + spend(&second.tokens), expected);

    // An orphan fact counts in the run's total, not in the attempt's.
    let mut orphan = fact(3, 3, Some(1), None);
    orphan.tokens = counts(5, 5, 5, 5, 5);
    let receipt = assembled(
        run(vec![calls(attempt(1, &[]), [1, 2])]),
        vec![first, second, orphan],
        Vec::new(),
    );
    assert_eq!(receipt.orphans.len(), 1);
    assert_eq!(receipt.attempts[0].totals.tokens, Some(expected));
    assert_eq!(receipt.totals.tokens, Some(expected + 20));
}

/// A line whose four counts are not all known makes the token total
/// `null`, never a partial sum, even when every cost is known.
#[test]
fn a_line_missing_a_count_makes_the_token_total_null() {
    let mut partial = fact(2, 2, Some(10), None);
    partial.tokens.cache_write_tokens = None;
    let receipt = assembled(
        run(vec![
            calls(attempt(1, &[]), [1]),
            calls(attempt(2, &[]), [2]),
        ]),
        vec![fact(1, 1, Some(10), None), partial],
        Vec::new(),
    );
    assert!(receipt.totals.complete, "every cost is known");
    assert_eq!(receipt.attempts[0].totals.tokens, Some(FIXTURE_TOKENS));
    assert_eq!(receipt.attempts[1].totals.tokens, None);
    assert_eq!(receipt.totals.tokens, None);
}

/// An inference line with no usage fact yet makes the token total `null`:
/// a pending request, and a call or attempt no fact names. A read at a
/// higher watermark gives the number.
#[test]
fn a_call_without_a_usage_fact_makes_the_token_total_null() {
    let records = run(vec![calls(attempt(1, &[]), [1, 2])]);
    let journal = vec![sent(2, None, SentOutcome::InFlight)];
    let early = assemble(
        records.clone(),
        read(vec![fact(1, 1, Some(10), None)]),
        journal.clone(),
        Vec::new(),
    )
    .expect("the early read assembles");
    assert_eq!(
        *early.attempts[0].lines[1].cost(),
        unknown(UnknownReason::PendingFact)
    );
    assert_eq!(early.attempts[0].totals.tokens, None);
    assert_eq!(early.totals.tokens, None);

    let later = assemble(
        records.clone(),
        read(vec![fact(1, 1, Some(10), None), fact(2, 2, None, Some(40))]),
        journal,
        Vec::new(),
    )
    .expect("the later read assembles");
    assert_eq!(later.totals.tokens, Some(2 * FIXTURE_TOKENS));

    let never_seen = assembled(records, vec![fact(1, 1, Some(10), None)], Vec::new());
    assert_eq!(
        *never_seen.attempts[0].lines[1].cost(),
        unknown(UnknownReason::NoUsageFact)
    );
    assert_eq!(never_seen.totals.tokens, None);
    let stand_in = assembled(run(vec![attempt(1, &[])]), Vec::new(), Vec::new());
    assert_eq!(stand_in.totals.tokens, None);
}

/// Lines without a model call total `0` tokens: a job line never carries
/// tokens, and no line adds nothing.
#[test]
fn no_model_call_totals_zero_tokens() {
    let receipt = assemble(
        run(Vec::new()),
        read(Vec::new()),
        Vec::new(),
        vec![job("job-x", JobState::Passed, Some(0), None, Some(7))],
    )
    .expect("a run with only an orphan job assembles");
    assert_eq!(receipt.lines().count(), 1);
    assert!(matches!(receipt.orphans[0], CostLine::Job { .. }));
    assert_eq!(receipt.totals.tokens, Some(0));
    assert_eq!(to_value(&receipt.totals)["tokens"], json!(0));

    let none: [CostLine; 0] = [];
    assert_eq!(CostTotals::of(&none).expect("totals").tokens, Some(0));
}

/// A token total beyond `u64` is [`ReceiptError::Overflow`], never
/// saturated, in any line order and beside a line that makes the total
/// `null`; so is one line whose four counts overflow.
#[test]
fn a_token_total_beyond_u64_is_refused() {
    let near = counts(u64::MAX - 1, 0, 0, 0, 0);
    let mut first = fact(1, 1, Some(1), None);
    first.tokens = near.clone();
    let mut second = fact(2, 2, Some(1), None);
    second.tokens = near.clone();
    assert_eq!(
        join(
            run(vec![calls(attempt(1, &[]), [1, 2])]),
            vec![first, second],
            Vec::new(),
        ),
        Err(ReceiptError::Overflow)
    );

    let mut partial = near.clone();
    partial.cache_write_tokens = None;
    let lines = [
        counted_line(1, partial),
        counted_line(2, near.clone()),
        counted_line(3, near.clone()),
    ];
    assert_eq!(CostTotals::of(&lines), Err(ReceiptError::Overflow));
    assert_eq!(
        CostTotals::of(lines.iter().rev()),
        Err(ReceiptError::Overflow)
    );
    assert_eq!(
        CostTotals::of(&[counted_line(1, counts(u64::MAX, 1, 0, 0, 0))]),
        Err(ReceiptError::Overflow)
    );
    assert_eq!(
        CostTotals::of(&[counted_line(1, counts(u64::MAX, 0, 0, 0, u64::MAX))])
            .expect("reasoning is not added")
            .tokens,
        Some(u64::MAX)
    );
}

/// `tokens` is always on the wire, as a number or as `null`; a document
/// without it, or with a forged or negative count, is refused.
#[test]
fn the_token_total_is_always_on_the_wire() {
    let complete = built(complete_run());
    let value = to_value(&complete);
    assert_eq!(value["totals"]["tokens"], json!(2 * FIXTURE_TOKENS));
    assert_eq!(
        value["attempts"][0]["totals"]["tokens"],
        json!(2 * FIXTURE_TOKENS)
    );
    let incomplete = built(incomplete_run());
    let value = to_value(&incomplete);
    assert_eq!(value["totals"].get("tokens"), Some(&Value::Null));
    for attempt in value["attempts"].as_array().expect("attempts") {
        assert_eq!(attempt["totals"].get("tokens"), Some(&Value::Null));
    }
    for receipt in [complete.clone(), incomplete] {
        let bytes = encode(&receipt).expect("encode");
        assert_eq!(decode(&bytes).expect("decode"), receipt);
    }
    for tokens in [Value::Null, json!(0), json!(u64::MAX)] {
        let wire = json!({ "settled_micros": null, "settled_lines": 0, "estimated_micros": null,
                           "estimated_lines": 0, "unknown_lines": 0, "complete": true,
                           "tokens": tokens });
        let totals: CostTotals = serde_json::from_value(wire.clone()).expect("totals decode");
        assert_eq!(totals.tokens, tokens.as_u64());
        assert_eq!(to_value(&totals), wire);
    }

    // Absent, renamed or not a count: refused before any check.
    assert!(is_undecodable(forged(|v| {
        v["totals"]
            .as_object_mut()
            .expect("totals")
            .remove("tokens");
    })));
    assert!(is_undecodable(forged(|v| {
        v["attempts"][0]["totals"]
            .as_object_mut()
            .expect("totals")
            .remove("tokens");
    })));
    assert!(is_undecodable(forged(|v| {
        v["totals"]["token_total"] = json!(0);
    })));
    assert!(is_undecodable(
        forged(|v| v["totals"]["tokens"] = json!(-1))
    ));
    // A count the lines do not give: refused by the check.
    assert!(is_invalid(forged(|v| v["totals"]["tokens"] = json!(0))));
    assert!(is_invalid(forged(|v| {
        v["attempts"][1]["totals"]["tokens"] = json!(0);
    })));
    let mut value = to_value(&complete);
    value["totals"]["tokens"] = json!(2 * FIXTURE_TOKENS + 1);
    assert!(is_invalid(decode(
        &serde_json::to_vec(&value).expect("bytes")
    )));
    let mut value = to_value(&complete);
    value["totals"]["tokens"] = Value::Null;
    assert!(is_invalid(decode(
        &serde_json::to_vec(&value).expect("bytes")
    )));
}

// ------------------------------------------------------------ attempts and orphans

/// Every attempt appears, by number, whatever order Work returned them in;
/// each shows an inference line, and a job with no receipt shows an
/// unknown job line.
// req: INT-FR-20
#[test]
fn every_attempt_is_present_in_number_order() {
    let attempts = vec![
        attempt(3, &[("job-3", JobPurpose::Build)]),
        attempt(1, &[]),
        calls(attempt(2, &[("job-2", JobPurpose::Verification)]), [1]),
    ];
    let receipt = assembled(
        run(attempts),
        vec![fact(1, 1, Some(50), None)],
        vec![job("job-3", JobState::Passed, Some(0), None, Some(8))],
    );
    let numbers: Vec<u32> = receipt.attempts.iter().map(|a| a.number).collect();
    assert_eq!(numbers, [1, 2, 3]);
    for attempt in receipt.attempts.iter() {
        assert!(
            lines(attempt)
                .iter()
                .any(|line| matches!(line, CostLine::Inference { .. })),
            "attempt {} shows its inference cost",
            attempt.number
        );
    }
    assert_eq!(
        *lines(&receipt.attempts[0])[0].cost(),
        unknown(UnknownReason::NoUsageFact)
    );
    let second = lines(&receipt.attempts[1]);
    assert_eq!(*second[0].cost(), settled(50));
    assert_eq!(
        second[1],
        CostLine::Job {
            job: id("job-2"),
            purpose: Some(JobPurpose::Verification),
            outcome: None,
            cost: unknown(UnknownReason::NoJobReceipt),
        }
    );
    let third = lines(&receipt.attempts[2]);
    assert_eq!(*third[0].cost(), unknown(UnknownReason::NoUsageFact));
    assert_eq!(*third[1].cost(), estimated(8, EstimateBasis::ResourceRate));
    assert!(receipt.orphans.is_empty());
    assert_eq!(receipt.totals.unknown_lines, 3);
}

/// A usage fact whose operation no attempt lists, a sent request whose
/// operation no attempt lists, and a job receipt no attempt admitted are
/// kept as orphans and counted in the run's totals.
// req: INT-FR-20
#[test]
fn orphans_are_kept_and_counted() {
    let receipt = assemble(
        run(vec![calls(attempt(1, &[]), [1])]),
        read(vec![
            fact(1, 1, Some(100), None),
            fact(2, 2, Some(10), None),
            fact(3, 3, None, Some(5)),
        ]),
        vec![sent(4, None, SentOutcome::InFlight)],
        vec![job("job-x", JobState::Passed, Some(0), None, Some(7))],
    )
    .expect("the records assemble");
    assert_eq!(receipt.attempts[0].lines.len(), 1);
    let orphans = receipt.orphans.as_slice();
    assert_eq!(orphans.len(), 4);
    let operations: Vec<Option<OperationId>> = orphans
        .iter()
        .filter_map(|line| match line {
            CostLine::Inference { operation_id, .. } => Some(operation_id.clone()),
            CostLine::Job { .. } => None,
        })
        .collect();
    assert_eq!(operations, [Some(call(2)), Some(call(3)), Some(call(4))]);
    let CostLine::Inference {
        request_id,
        fact_seq,
        sent: outcome,
        cost,
        ..
    } = &orphans[2]
    else {
        panic!("a pending orphan");
    };
    assert_eq!((request_id, fact_seq), (&None, &None));
    assert_eq!(*outcome, Some(SentOutcome::InFlight));
    assert_eq!(*cost, unknown(UnknownReason::PendingFact));
    let CostLine::Job {
        job,
        purpose,
        outcome,
        ..
    } = &orphans[3]
    else {
        panic!("a job orphan");
    };
    assert_eq!(job.as_str(), "job-x");
    assert_eq!(*purpose, None);
    assert!(outcome.is_some());
    assert_eq!(receipt.totals.settled_micros, Some(MicroDollars(110)));
    assert_eq!(receipt.totals.estimated_micros, Some(MicroDollars(12)));
    assert_eq!(receipt.totals.unknown_lines, 1);
    assert!(!receipt.totals.complete);
    assert_eq!(
        receipt.attempts[0].totals.settled_micros,
        Some(MicroDollars(100))
    );
}

/// The fixture runs' totals, attempt by attempt and for the run.
// req: EXP-FR-56
#[test]
fn the_totals_of_a_mixed_run() {
    let receipt = built(incomplete_run());
    assert_eq!(receipt.facts_through.seq, 40);
    assert_eq!(receipt.facts_through.scope, name("local"));
    let totals: Vec<Value> = receipt
        .attempts
        .iter()
        .map(|attempt| to_value(&attempt.totals))
        .collect();
    assert_eq!(
        totals,
        [
            json!({ "settled_micros": 96_000, "settled_lines": 1, "estimated_micros": 7_200,
                    "estimated_lines": 1, "unknown_lines": 1, "complete": false,
                    "tokens": null }),
            json!({ "settled_micros": null, "settled_lines": 0, "estimated_micros": null,
                    "estimated_lines": 0, "unknown_lines": 3, "complete": false,
                    "tokens": null }),
            json!({ "settled_micros": null, "settled_lines": 0, "estimated_micros": 20_500,
                    "estimated_lines": 1, "unknown_lines": 3, "complete": false,
                    "tokens": null }),
        ]
    );
    assert_eq!(
        to_value(&receipt.totals),
        json!({ "settled_micros": 108_000, "settled_lines": 2, "estimated_micros": 27_700,
                "estimated_lines": 2, "unknown_lines": 7, "complete": false, "tokens": null })
    );
    let reasons: Vec<UnknownReason> = receipt
        .lines()
        .filter_map(|line| match line.cost() {
            LineCost::Unknown { reason } => Some(*reason),
            _ => None,
        })
        .collect();
    assert_eq!(
        reasons,
        [
            UnknownReason::NotPriced,
            UnknownReason::NoUsageFact,
            UnknownReason::NotRated,
            UnknownReason::NoJobReceipt,
            UnknownReason::PendingFact,
            UnknownReason::NoUsageFact,
            UnknownReason::Pending,
        ]
    );

    let receipt = built(complete_run());
    assert_eq!(
        to_value(&receipt.totals),
        json!({ "settled_micros": 182_400, "settled_lines": 1, "estimated_micros": 55_650,
                "estimated_lines": 3, "unknown_lines": 0, "complete": true,
                "tokens": 2 * FIXTURE_TOKENS })
    );
}

/// Work's attempt status maps to the receipt's attempt state.
#[test]
fn the_attempt_state_follows_the_work_status() {
    let cases = [
        (AttemptStatus::Queued, AttemptState::Queued),
        (AttemptStatus::Running, AttemptState::Running),
        // Waiting for an answer is still running: live, not settled.
        (
            AttemptStatus::AwaitingInput(McpElicitationRequest {
                server: "issues".to_owned(),
                message: "Which project?".to_owned(),
                fields: Vec::new(),
            }),
            AttemptState::Running,
        ),
        (
            AttemptStatus::Completed {
                exit_code: 0,
                output: String::new(),
                truncated: false,
                duration_ms: 1,
                structured: None,
                artifact: None,
                preimage: None,
                postimage: None,
            },
            AttemptState::Completed,
        ),
        (
            AttemptStatus::Failed {
                reason: "no worker".to_owned(),
                code: None,
            },
            AttemptState::Failed,
        ),
        (AttemptStatus::Cancelled, AttemptState::Cancelled),
        (AttemptStatus::Unknown, AttemptState::Unknown),
    ];
    for (status, state) in cases {
        assert_eq!(AttemptState::from(&status), state);
    }
}

// ------------------------------------------------------------ call order

/// Rule 6, run-receipt/1 revision 2 (the coordinator's call-order ruling, 14
/// Nov 2026): inference lines follow `fact_seq` whatever their operation ids
/// say, and the lines without a fact follow by the journal row's send time.
/// testing's S18 sighting (ahead ff90284f6: fact 2 printed before fact 1,
/// because the second call drew the smaller operation id) is this case.
// req: EXP-FR-56, INT-FR-21
#[test]
fn inference_lines_follow_call_order_whatever_the_operation_ids() {
    // Call 2 ran first (fact 1) and call 1 second (fact 2): their operation
    // ids sort opposite to the call order. Calls 3 and 4 are sent with no
    // fact yet, 4's journal row listed first.
    let records = run(vec![calls(attempt(1, &[]), [1, 2, 3, 4])]);
    let receipt = assemble(
        records,
        read(vec![fact(2, 1, Some(20), None), fact(1, 2, Some(10), None)]),
        vec![
            sent(4, None, SentOutcome::InFlight),
            sent(3, None, SentOutcome::InFlight),
        ],
        Vec::new(),
    )
    .expect("the records assemble");
    let order: Vec<(Option<u64>, Option<i64>)> = receipt.attempts[0]
        .lines
        .iter()
        .map(|line| match line {
            CostLine::Inference {
                fact_seq,
                sent_at_us,
                ..
            } => (*fact_seq, *sent_at_us),
            CostLine::Job { .. } => (None, None),
        })
        .collect();
    assert_eq!(
        order,
        [
            (Some(1), None),
            (Some(2), None),
            (None, Some(3)),
            (None, Some(4))
        ],
        "OBSERVED lines (fact_seq, sent_at_us) {order:?}; EXPECTED call order: facts by fact_seq, then sent requests by send time (rule 6, run-receipt/1 r2)"
    );
    // The receipt's own check accepts the order it was built in.
    let bytes = encode(&receipt).expect("encode");
    decode(&bytes).expect("the call-ordered receipt decodes and checks");
}

/// VIBE-3097: `coverage.attribution` is attribution coverage, never
/// completeness. A fact the owner attributed to the run but that carries no
/// token counts and no price gives attribution `complete`, while the totals
/// read incomplete and the line is unknown with a reason, never an amount
/// (the smoke run at job 58c4865f read `usage: complete` with every count
/// null).
// req: EXP-FR-56, INT-FR-21
#[test]
fn attribution_coverage_never_reads_as_complete_usage() {
    let mut bare = fact(1, 1, None, None);
    bare.tokens = Usage {
        input_tokens: None,
        output_tokens: None,
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
    };
    let receipt = assembled(
        run(vec![calls(attempt(1, &[]), [1])]),
        vec![bare],
        Vec::new(),
    );
    assert_eq!(
        receipt.coverage.attribution,
        AttributionCoverage::Complete,
        "OBSERVED attribution {:?}; EXPECTED complete: the one fact is attributed to the run",
        receipt.coverage.attribution
    );
    assert!(
        !receipt.totals.complete,
        "OBSERVED totals.complete true with no token count and no price; EXPECTED false"
    );
    let line = &receipt.attempts[0].lines[0];
    assert!(
        matches!(line.cost(), LineCost::Unknown { .. }),
        "OBSERVED line cost {:?}; EXPECTED unknown with a reason, never an amount",
        line.cost()
    );
    let wire = to_value(&receipt);
    assert_eq!(wire["coverage"]["attribution"], json!("complete"));
    assert!(
        wire["coverage"].get("usage").is_none(),
        "the r2 member `usage` is gone (renamed in r3)"
    );
    assert!(
        wire["attempts"][0]["lines"][0]["cost"]
            .get("micros")
            .is_none()
    );
}

// ------------------------------------------------------------ determinism

/// The same records in any order give the same receipt and the same bytes.
// req: INT-FR-20
#[test]
fn the_join_is_deterministic() {
    for records in [complete_run(), incomplete_run()] {
        let expected = encode(&built(records.clone())).expect("encode");
        for turn in 0..4 {
            let mut records = records.clone();
            let (attempts, facts, rows, receipts) = (
                records.run.attempts.len().max(1),
                records.usage.facts.len().max(1),
                records.journal.len().max(1),
                records.jobs.len().max(1),
            );
            records.run.attempts.reverse();
            records.run.attempts.rotate_left(turn % attempts);
            for attempt in &mut records.run.attempts {
                attempt.jobs.reverse();
                attempt.operations.reverse();
            }
            records.usage.facts.reverse();
            records.usage.facts.rotate_left(turn % facts);
            records.journal.rotate_left(turn % rows);
            records.jobs.rotate_right(turn % receipts);
            let bytes = encode(&built(records)).expect("encode");
            assert_eq!(bytes, expected, "turn {turn}");
        }
    }
}

/// The receipt encodes and decodes to itself.
#[test]
fn a_receipt_round_trips() {
    for records in [
        complete_run(),
        incomplete_run(),
        rejected_run(),
        reconciling_run(),
    ] {
        let receipt = built(records);
        let bytes = encode(&receipt).expect("encode");
        assert_eq!(decode(&bytes).expect("decode"), receipt);
    }
}

/// run-receipt/1 r2: `facts_through` is the scoped watermark `{scope, seq}`,
/// `scope` exactly the owner's `UsageRead.facts_scope` word (`local` on a
/// personal store, else the organization id) and `seq` exactly its
/// `facts_through`; `usage_generation` stays beside it unchanged.
// req: THR-FR-44
#[test]
fn r2_facts_through_is_the_owners_scoped_watermark() {
    let receipt = built(incomplete_run());
    let value: Value = serde_json::from_slice(&encode(&receipt).expect("encode")).unwrap();
    assert_eq!(
        value["facts_through"],
        json!({ "scope": "local", "seq": 40 }),
        "OBSERVED facts_through {}; EXPECTED the object {{scope, seq}} of the owner's read",
        value["facts_through"]
    );
    assert_eq!(value["usage_generation"], json!(0));
    let back = decode(&serde_json::to_vec(&value).unwrap()).expect("decode");
    assert_eq!(
        back.facts_through,
        FactsThrough {
            scope: name("local"),
            seq: 40
        }
    );
}

/// A pre-r2 document, whose `facts_through` is a bare integer, is refused by
/// the member's name, never read as a scope-less watermark.
// req: THR-FR-44
#[test]
fn r2_a_bare_integer_facts_through_is_refused_by_name() {
    let receipt = built(incomplete_run());
    let mut value: Value = serde_json::from_slice(&encode(&receipt).expect("encode")).unwrap();
    value["facts_through"] = json!(40);
    let refused = decode(&serde_json::to_vec(&value).unwrap());
    match refused {
        Err(ReceiptError::Decode { detail }) => assert!(
            detail.contains("facts_through") && detail.contains("scope"),
            "OBSERVED refusal {detail:?}; EXPECTED it to name facts_through and the {{scope, seq}} form"
        ),
        other => panic!("OBSERVED {other:?}; EXPECTED a decode refusal naming facts_through"),
    }
}

/// Watermarks count within one scope: a receipt read from another scope
/// neither supersedes nor is superseded, it is refused by name.
// req: THR-FR-44
#[test]
fn r2_a_receipt_from_another_scope_never_supersedes() {
    let first = assembled(run(vec![attempt(1, &[])]), Vec::new(), Vec::new());
    let mut elsewhere = first.clone();
    elsewhere.facts_through.scope = name("org-0123456789abcdef");
    elsewhere.facts_through.seq += 1;
    assert!(matches!(
        elsewhere.supersedes(&first),
        Err(ReceiptError::WatermarkScopeChanged { .. })
    ));
    assert!(matches!(
        first.supersedes(&elsewhere),
        Err(ReceiptError::WatermarkScopeChanged { .. })
    ));
}

// ------------------------------------------------------------ refusals

/// A candidate other than the fixture's [`CANDIDATE`].
const ELSEWHERE: &str = "0123456789abcdef0123456789abcdef01234567";

/// A record that would count twice, or that two attempts claim, is refused.
// req: INT-FR-20
#[test]
fn duplicates_are_refused() {
    let one = || run(vec![attempt(1, &[("job-1", JobPurpose::Build)])]);
    assert_eq!(
        join(
            one(),
            vec![fact(1, 1, Some(1), None), fact(1, 2, Some(1), None)],
            Vec::new(),
        ),
        Err(ReceiptError::DuplicateFact { fact_seq: 1 })
    );
    assert!(matches!(
        join(
            run(vec![
                calls(attempt(1, &[]), [1]),
                calls(attempt(2, &[]), [1])
            ]),
            Vec::new(),
            Vec::new(),
        ),
        Err(ReceiptError::DuplicateOperation { .. })
    ));
    assert!(matches!(
        assemble(
            one(),
            read(Vec::new()),
            vec![
                sent(1, Some("req-0001"), SentOutcome::Completed),
                sent(1, Some("req-0001"), SentOutcome::Failed),
            ],
            Vec::new(),
        ),
        Err(ReceiptError::DuplicateJournalEntry { .. })
    ));
    assert!(matches!(
        join(
            one(),
            Vec::new(),
            vec![
                job("job-1", JobState::Passed, Some(0), None, None),
                job("job-1", JobState::Failed, Some(1), None, None),
            ],
        ),
        Err(ReceiptError::DuplicateJob { job }) if job == "job-1"
    ));
    assert!(matches!(
        join(
            run(vec![
                attempt(1, &[("job-1", JobPurpose::Build)]),
                attempt(2, &[("job-1", JobPurpose::Verification)]),
            ]),
            Vec::new(),
            Vec::new(),
        ),
        Err(ReceiptError::DuplicateJob { job }) if job == "job-1"
    ));
    // Two records of one run attempt: the same run and number, so the same
    // derived id, refused as one repeated number.
    let mut twin = calls(attempt(2, &[("job-2", JobPurpose::Build)]), [7]);
    twin.attempt = attempt_id(1);
    assert_eq!(attempt_id(1), attempt(1, &[]).attempt);
    assert_eq!(
        join(run(vec![attempt(1, &[]), twin]), Vec::new(), Vec::new()),
        Err(ReceiptError::DuplicateAttemptNumber { number: 1 })
    );
    assert_eq!(
        join(
            run(vec![attempt(3, &[]), attempt(1, &[]), attempt(3, &[])]),
            Vec::new(),
            Vec::new()
        ),
        Err(ReceiptError::DuplicateAttemptNumber { number: 3 })
    );
}

/// Every attempt names the receipt's run: an attempt of another run is
/// refused, never joined, and the receipt's attempt id is the run attempt's
/// text form.
// req: INT-FR-20
#[test]
fn an_attempt_names_the_receipts_run() {
    let receipt = assembled(run(vec![attempt(2, &[])]), Vec::new(), Vec::new());
    assert_eq!(receipt.attempts[0].attempt.as_str(), "run-1#2");
    assert_eq!(receipt.attempts[0].number, 2);

    let mut stranger = attempt(2, &[]);
    stranger.attempt = run_attempt("run-2", 2);
    assert!(matches!(
        join(run(vec![attempt(1, &[]), stranger]), Vec::new(), Vec::new()),
        Err(ReceiptError::Invalid { .. })
    ));
    let mut stranger = attempt(1, &[]);
    stranger.attempt = run_attempt("run-2", 1);
    assert!(
        matches!(
            join(run(vec![attempt(1, &[]), stranger]), Vec::new(), Vec::new()),
            Err(ReceiptError::Invalid { .. })
        ),
        "the same number under another run is another run's attempt, not a repeat"
    );
}

/// A disposition decides on the receipt's exact candidate, and a verdict
/// is given on one. The receipt writes the disposition's `answered_via`
/// always, `null` when Work recorded none (FC-T1; HV-12, CMP-FR-41).
// req: INT-FR-20
#[test]
fn a_disposition_names_the_receipts_candidate() {
    let mut records = run(vec![attempt(1, &[])]);
    let receipt = assembled(records.clone(), Vec::new(), Vec::new());
    assert!(
        receipt
            .disposition
            .as_ref()
            .is_some_and(Disposition::is_accepted)
    );
    assert_eq!(
        receipt.disposition.as_ref().map(|d| d.receiver()),
        Some(&receiver())
    );

    records.disposition = Some(rejected(RejectCategory::Other, None));
    let receipt = assembled(records.clone(), Vec::new(), Vec::new());
    assert_eq!(
        to_value(&receipt)["disposition"],
        json!({
            "kind": "rejected",
            "receiver": { "kind": "person", "id": "p-7611", "org": "org-1" },
            "candidate": CANDIDATE,
            "reason": { "category": "other", "text": null },
            "answered_via": null
        })
    );
    assert_eq!(
        to_value(&assembled(
            run(vec![attempt(1, &[])]),
            Vec::new(),
            Vec::new()
        ))["disposition"],
        json!({
            "kind": "accepted",
            "receiver": { "kind": "person", "id": "p-7611", "org": "org-1" },
            "candidate": CANDIDATE,
            "answered_via": null
        })
    );

    let mut elsewhere = rejected(RejectCategory::WrongTarget, None);
    if let Disposition::Rejected { candidate, .. } = &mut elsewhere {
        *candidate = git(ELSEWHERE);
    }
    records.disposition = Some(elsewhere);
    assert_eq!(
        join(records.clone(), Vec::new(), Vec::new()),
        Err(ReceiptError::DispositionCandidateMismatch)
    );

    records.candidate_revision = None;
    records.disposition = Some(accepted());
    assert_eq!(
        join(records.clone(), Vec::new(), Vec::new()),
        Err(ReceiptError::DispositionCandidateMismatch)
    );
    records.disposition = None;
    assert_eq!(
        join(records.clone(), Vec::new(), Vec::new()),
        Err(ReceiptError::VerdictWithoutCandidate),
        "a verdict is given on a candidate"
    );
    records.verdict = None;
    let receipt = assembled(records, Vec::new(), Vec::new());
    assert_eq!(
        receipt.unverified_reason,
        Some(UnverifiedReason::NoCandidate)
    );
    assert_eq!(receipt.disposition, None);
}

/// Not checked is not a pass: only a `pass` verdict passes, and a missing
/// verdict is `null` on the wire, a member the decoder requires.
// req: HV-07
#[test]
fn not_checked_is_not_a_pass() {
    let mut records = run(vec![attempt(1, &[])]);
    records.verdict = None;
    let receipt = assembled(records.clone(), Vec::new(), Vec::new());
    assert!(!receipt.passed());
    assert_eq!(to_value(&receipt)["verdict"], Value::Null);
    assert_eq!(
        to_value(&receipt)["unverified_reason"],
        json!("not_verified"),
        "a candidate without a verdict says so"
    );
    for verdict in Outcome::ALL {
        records.verdict = Some(verdict);
        let receipt = assembled(records.clone(), Vec::new(), Vec::new());
        assert_eq!(receipt.passed(), verdict == Outcome::Pass, "{verdict}");
        assert_eq!(receipt.unverified_reason, None, "{verdict}");
        assert_eq!(to_value(&receipt)["verdict"], json!(verdict.as_str()));
    }
    let mut value = to_value(&assembled(
        run(vec![attempt(1, &[])]),
        Vec::new(),
        Vec::new(),
    ));
    value.as_object_mut().expect("object").remove("verdict");
    let bytes = serde_json::to_vec(&value).expect("bytes");
    assert!(matches!(decode(&bytes), Err(ReceiptError::Decode { .. })));
}

// ------------------------------------------------------------ bounds

/// The bounds refuse instead of truncating: an over-long attempt id, one
/// line too many, a total outside the microdollar range and an over-size
/// document.
// req: INT-FR-63
#[test]
fn the_bounds_refuse() {
    let longest = "a".repeat(ID_MAX_BYTES);
    let mut long = attempt(1, &[]);
    long.attempt = run_attempt(&longest, 1);
    let mut records = run(vec![long]);
    records.run = id(&longest);
    assert!(matches!(
        join(records, Vec::new(), Vec::new()),
        Err(ReceiptError::Bound {
            field: "attempt",
            error: BoundError::TooLong { .. }
        })
    ));

    let facts = |n: u32| {
        (1..=n)
            .map(|k| fact(u64::from(k), k, Some(1), None))
            .collect::<Vec<_>>()
    };
    let listing = |n: u32| run(vec![calls(attempt(1, &[]), 1..=n)]);
    let most = RUN_RECEIPT_LINES_MAX as u32;
    let full = join(listing(most), facts(most), Vec::new()).expect("the bound itself is accepted");
    assert_eq!(full.lines().count(), RUN_RECEIPT_LINES_MAX);
    assert_eq!(
        join(listing(most + 1), facts(most + 1), Vec::new()),
        Err(ReceiptError::TooManyLines {
            lines: RUN_RECEIPT_LINES_MAX + 1
        })
    );

    assert_eq!(
        join(
            listing(2),
            vec![fact(1, 1, Some(u64::MAX), None), fact(2, 2, Some(1), None)],
            Vec::new(),
        ),
        Err(ReceiptError::Overflow)
    );

    let oversize = vec![b' '; RUN_RECEIPT_MAX_BYTES + 1];
    assert_eq!(
        decode(&oversize),
        Err(ReceiptError::TooLarge {
            len: RUN_RECEIPT_MAX_BYTES + 1
        })
    );
}

/// A sent request with no fact at or below the watermark is `pending_fact`,
/// never zero and never omitted; a read at a higher watermark completes it
/// and supersedes the earlier receipt; a watermark that moves back, a fact
/// above the read's watermark and a request that names two operations are
/// refused.
#[test]
fn a_sent_request_stays_pending_until_a_higher_watermark() {
    let records = run(vec![calls(attempt(1, &[]), [1, 2])]);
    let journal = vec![
        sent(1, Some("req-0001"), SentOutcome::Completed),
        sent(2, None, SentOutcome::InFlight),
    ];
    let early = assemble(
        records.clone(),
        UsageRead {
            usage_generation: hv_contracts::ident::Generation(0),
            facts_through: 5,
            facts_scope: name("local"),
            facts: vec![fact(5, 1, Some(100), None)],
        },
        journal.clone(),
        Vec::new(),
    )
    .expect("the early read assembles");
    assert_eq!(early.facts_through.seq, 5);
    let pending = &early.attempts[0].lines[1];
    assert_eq!(
        *pending,
        CostLine::Inference {
            operation_id: Some(call(2)),
            request_id: None,
            fact_seq: None,
            sent: Some(SentOutcome::InFlight),
            sent_at_us: Some(2),
            request_class: None,
            model: None,
            valuation: None,
            settlement: None,
            catalog_revision: None,
            capacity_basis: None,
            holder: None,
            tokens: Usage::default(),
            cost: unknown(UnknownReason::PendingFact),
        }
    );
    assert_eq!(early.totals.settled_micros, Some(MicroDollars(100)));
    assert_eq!(early.totals.unknown_lines, 1);
    assert!(!early.totals.complete);

    let later = assemble(
        records.clone(),
        UsageRead {
            usage_generation: hv_contracts::ident::Generation(0),
            facts_through: 9,
            facts_scope: name("local"),
            facts: vec![fact(5, 1, Some(100), None), fact(9, 2, None, Some(40))],
        },
        journal.clone(),
        Vec::new(),
    )
    .expect("the later read assembles");
    assert!(later.totals.complete, "the later read completes it");
    assert_eq!(later.supersedes(&early), Ok(true));
    assert_eq!(later.supersedes(&later), Ok(false));
    assert_eq!(
        early.supersedes(&later),
        Err(ReceiptError::WatermarkBehind {
            previous: 9,
            next: 5
        })
    );
    let mut other = later.clone();
    other.run.run = id("run-2");
    assert_eq!(other.supersedes(&later), Err(ReceiptError::NotTheSameRun));

    // A retry of call 1 with its own request id has no fact yet.
    let mut retried = journal.clone();
    let mut retry = sent(1, Some("req-retry"), SentOutcome::Completed);
    retry.started_at_us = 3;
    retried.push(retry);
    let receipt = assemble(
        records.clone(),
        read(vec![fact(5, 1, Some(100), None)]),
        retried,
        Vec::new(),
    )
    .expect("a retry assembles");
    let reasons: Vec<Option<UnknownReason>> = receipt.attempts[0]
        .lines
        .iter()
        .map(|line| match line.cost() {
            LineCost::Unknown { reason } => Some(*reason),
            _ => None,
        })
        .collect();
    assert_eq!(
        reasons,
        [
            None,
            Some(UnknownReason::PendingFact),
            Some(UnknownReason::PendingFact)
        ]
    );

    assert_eq!(
        assemble(
            records.clone(),
            UsageRead {
                usage_generation: hv_contracts::ident::Generation(0),
                facts_through: 4,
                facts_scope: name("local"),
                facts: vec![fact(5, 1, Some(100), None)],
            },
            Vec::new(),
            Vec::new(),
        ),
        Err(ReceiptError::FactAboveWatermark {
            fact_seq: 5,
            facts_through: 4
        })
    );
    assert!(matches!(
        assemble(
            records,
            read(vec![fact(5, 1, Some(100), None)]),
            vec![JournalRecord {
                operation_id: call(2),
                request_id: Some(id("req-0001")),
                outcome: SentOutcome::Completed,
                started_at_us: 2,
            }],
            Vec::new(),
        ),
        Err(ReceiptError::JournalFactMismatch { request_id }) if request_id == "req-0001"
    ));
}

/// The largest receipt fits [`RUN_RECEIPT_MAX_BYTES`]: the most attempts,
/// the most lines as inference lines (the largest kind) with every string at
/// its bound. The run is the longest that keeps the last attempt's id
/// (`<run>#500`) within its bound. The amounts, and the four token counts
/// the token total adds, are as large as a sum of them allows; the
/// reasoning count, which the total leaves out, is at its largest.
#[test]
fn the_largest_receipt_fits_its_bound() {
    let width =
        |prefix: &str, n: usize, max: usize| format!("{prefix}{n:0>w$}", w = max - prefix.len());
    let longest_run = "r".repeat(ID_MAX_BYTES - format!("#{RUN_RECEIPT_ATTEMPTS_MAX}").len());
    let listed = RUN_RECEIPT_LINES_MAX - 96;
    let per_attempt = listed / RUN_RECEIPT_ATTEMPTS_MAX;
    let attempts: Vec<AttemptRecord> = (1..=RUN_RECEIPT_ATTEMPTS_MAX)
        .map(|n| {
            let first = (n - 1) * per_attempt;
            let mut record = calls(
                attempt(n as u32, &[]),
                (first..first + per_attempt).map(|k| k as u32),
            );
            record.attempt = run_attempt(&longest_run, n as u32);
            record.state = AttemptState::Cancelled;
            record
        })
        .collect();
    let amount = u64::MAX / RUN_RECEIPT_LINES_MAX as u64;
    let counted = u64::MAX / (4 * RUN_RECEIPT_LINES_MAX as u64);
    let usage: Vec<UsageRecord> = (0..RUN_RECEIPT_LINES_MAX)
        .map(|i| UsageRecord {
            fact_seq: u64::MAX - i as u64,
            operation_id: Some(call(i as u32)),
            request_id: Some(id(&width("r", i, ID_MAX_BYTES))),
            request_class: Some(RequestClass::SideQuestion),
            model: Some(name(&width("m", i, NAME_MAX_BYTES))),
            tokens: Usage {
                input_tokens: Some(counted),
                output_tokens: Some(counted),
                cache_read_tokens: Some(counted),
                cache_write_tokens: Some(counted),
                reasoning_tokens: Some(u64::MAX),
            },
            settled_micros: None,
            list_micros: Some(MicroDollars(amount)),
            valuation: Some(Valuation::ListPrice),
            settlement: Some(Settlement::Pending),
            catalog_revision: Some(name("pre-catalog")),
            capacity_basis: Some(CapacityBasis::Subscription),
            holder: Some(id("holder")),
        })
        .collect();
    let mut records = run(attempts);
    records.base_revision = Some(name(&"b".repeat(NAME_MAX_BYTES)));
    records.candidate_revision = Some(name(&"c".repeat(NAME_MAX_BYTES)));
    records.disposition = Some(Disposition::Rejected {
        receiver: PrincipalRef::new(
            PrincipalKind::LaneAgent,
            &"p".repeat(ID_MAX_BYTES),
            &"o".repeat(ID_MAX_BYTES),
        )
        .expect("receiver"),
        candidate: git(&"c".repeat(NAME_MAX_BYTES)),
        reason: RejectReason {
            category: RejectCategory::InsufficientEvidence,
            text: Some(ShortText::new(&"t".repeat(TEXT_MAX_BYTES)).expect("text")),
        },
        answered_via: None,
    });
    records.task = id(&"t".repeat(ID_MAX_BYTES));
    records.run = id(&longest_run);
    let receipt = assembled(records, usage, Vec::new());
    assert_eq!(receipt.attempts.len(), RUN_RECEIPT_ATTEMPTS_MAX);
    assert_eq!(receipt.lines().count(), RUN_RECEIPT_LINES_MAX);
    assert_eq!(receipt.orphans.len(), RUN_RECEIPT_LINES_MAX - listed);
    assert_eq!(receipt.facts_through.seq, u64::MAX);
    assert_eq!(
        receipt.totals.tokens,
        Some(4 * RUN_RECEIPT_LINES_MAX as u64 * counted)
    );
    let bytes = encode(&receipt).expect("the largest receipt encodes");
    assert!(
        bytes.len() <= RUN_RECEIPT_MAX_BYTES,
        "{} bytes exceed {RUN_RECEIPT_MAX_BYTES}",
        bytes.len()
    );
    assert_eq!(decode(&bytes).expect("decode"), receipt);
}

// ------------------------------------------------------------ error class and cause

/// Every cause refines exactly the class BEY-7534's R1 map gives it.
#[test]
fn every_cause_refines_one_class() {
    let map = [
        (ErrorCause::DeadStart, ErrorClass::DeadStart),
        (ErrorCause::Timeout, ErrorClass::Timeout),
        (ErrorCause::Exit, ErrorClass::Exit),
        (ErrorCause::Lost, ErrorClass::Lost),
        (ErrorCause::Infra, ErrorClass::Infra),
        (ErrorCause::ImageUnavailable, ErrorClass::DeadStart),
        (ErrorCause::SourceRestoreFailed, ErrorClass::DeadStart),
        (ErrorCause::ContainerCreateFailed, ErrorClass::DeadStart),
        (ErrorCause::GpuUnavailable, ErrorClass::DeadStart),
        (ErrorCause::PrepareTimeout, ErrorClass::Timeout),
        (ErrorCause::ExecTimeout, ErrorClass::Timeout),
        (ErrorCause::TestFailure, ErrorClass::Exit),
        (ErrorCause::Oom, ErrorClass::Exit),
        (ErrorCause::CredentialHelperFailed, ErrorClass::Exit),
        (ErrorCause::BuildFailure, ErrorClass::Exit),
        (ErrorCause::InfraDownload, ErrorClass::Exit),
        (ErrorCause::PlacementUnacknowledged, ErrorClass::Infra),
        (ErrorCause::WorkerInternal, ErrorClass::Infra),
    ];
    assert_eq!(map.len(), ErrorCause::ALL.len());
    for (cause, class) in map {
        assert_eq!(cause.class(), class, "{cause}");
    }
    assert_eq!(
        ErrorClass::ALL.iter().map(|c| c.wire()).collect::<Vec<_>>(),
        ["dead_start", "timeout", "exit", "lost", "infra"]
    );
}

/// A reported class and cause are kept when they agree, and refused when
/// the cause refines another class or has no class.
#[test]
fn a_reported_cause_must_refine_its_class() {
    let mut record = job("job-1", JobState::Failed, Some(3), None, None);
    record.oom_killed = Some(true);
    record.error_class = Some(ErrorClass::Exit);
    record.error_cause = Some(ErrorCause::TestFailure);
    let outcome = record.outcome().expect("a consistent report");
    assert_eq!(outcome.error_class, Some(ErrorClass::Exit));
    assert_eq!(
        outcome.error_cause,
        Some(ErrorCause::TestFailure),
        "the worker's report wins over the derivation"
    );

    record.error_class = Some(ErrorClass::DeadStart);
    assert_eq!(
        record.outcome(),
        Err(ReceiptError::CauseContradictsClass {
            class: ErrorClass::DeadStart,
            cause: ErrorCause::TestFailure
        })
    );
    record.error_class = None;
    assert_eq!(
        record.outcome(),
        Err(ReceiptError::CauseWithoutClass {
            cause: ErrorCause::TestFailure
        })
    );
    let run_records = run(vec![attempt(1, &[("job-1", JobPurpose::Build)])]);
    assert!(matches!(
        join(run_records, Vec::new(), vec![record]),
        Err(ReceiptError::CauseWithoutClass { .. })
    ));

    let mut timeout = job("job-2", JobState::Timeout, None, None, None);
    timeout.error_class = Some(ErrorClass::Timeout);
    let outcome = timeout.outcome().expect("a class without a cause");
    assert_eq!(outcome.error_cause, None);
}

/// bw-tools `tools/buildctl/agent_build/error_class.py` at `41f65476ab`
/// (bw-tools PR 984, BEY-7534 R1): `CAUSES`, copied word for word and in its
/// order, each cause with the one class it refines.
const PR_984_CAUSES: [(&str, &str); 18] = [
    ("dead_start", "dead_start"),
    ("gpu_unavailable", "dead_start"),
    ("image_unavailable", "dead_start"),
    ("source_restore_failed", "dead_start"),
    ("container_create_failed", "dead_start"),
    ("timeout", "timeout"),
    ("prepare_timeout", "timeout"),
    ("exec_timeout", "timeout"),
    ("exit", "exit"),
    ("oom", "exit"),
    ("test_failure", "exit"),
    ("build_failure", "exit"),
    ("infra_download", "exit"),
    ("credential_helper_failed", "exit"),
    ("lost", "lost"),
    ("infra", "infra"),
    ("placement_unacknowledged", "infra"),
    ("worker_internal", "infra"),
];

/// The same file's `CLASSES`.
const PR_984_CLASSES: [&str; 5] = ["dead_start", "timeout", "exit", "lost", "infra"];

/// A cause word in no vocabulary: a bounded token this reader does not know.
const UNKNOWN_CAUSE: &str = "segfault";

/// The outcome of the incomplete receipt's first job line, job-build-1
/// (failed, class `exit`, cause `oom`), which the cause tests edit.
fn first_outcome(receipt: &RunReceipt) -> &JobOutcome {
    match &receipt.attempts[0].lines[2] {
        CostLine::Job {
            outcome: Some(outcome),
            ..
        } => outcome,
        other => panic!("not a job line with an outcome: {other:?}"),
    }
}

/// The incomplete receipt with job-build-1's class and cause set, decoded.
fn with_cause(class: Value, cause: Value) -> Result<RunReceipt, ReceiptError> {
    forged(|v| {
        v["attempts"][0]["lines"][2]["outcome"]["error_class"] = class;
        v["attempts"][0]["lines"][2]["outcome"]["error_cause"] = cause;
    })
}

/// Every word of PR 984's `CAUSES` is a cause here, refines the class PR
/// 984 gives it and no other, and round-trips on a receipt as the same wire
/// word. The vocabulary holds no other word.
#[test]
fn every_pr_984_cause_round_trips_with_its_class() {
    assert_eq!(
        ErrorCause::ALL
            .iter()
            .map(|cause| cause.wire())
            .collect::<Vec<_>>(),
        PR_984_CAUSES.map(|(cause, _)| cause),
        "ErrorCause is PR 984's vocabulary, word for word and in its order"
    );
    assert_eq!(
        ErrorClass::ALL
            .iter()
            .map(|class| class.wire())
            .collect::<Vec<_>>(),
        PR_984_CLASSES
    );
    for (word, class) in PR_984_CAUSES {
        let cause = ErrorCause::from_wire(word).unwrap_or_else(|| panic!("{word} is not a cause"));
        assert_eq!(cause.class().wire(), class, "{word}");
        assert_eq!(ErrorCause::read(name(word)), Ok(cause), "{word}");
        let receipt =
            with_cause(json!(class), json!(word)).unwrap_or_else(|e| panic!("{word}: {e}"));
        let outcome = first_outcome(&receipt);
        assert_eq!(
            outcome.error_class.map(|found| found.wire()),
            Some(class),
            "{word}"
        );
        assert_eq!(outcome.error_cause, Some(cause), "{word}");
        assert_eq!(outcome.error_cause_raw, None, "{word}");
        let encoded = encode(&receipt).expect("encode receipt");
        let value: Value = serde_json::from_slice(&encoded).expect("JSON");
        assert_eq!(
            value["attempts"][0]["lines"][2]["outcome"]["error_cause"],
            json!(word),
            "{word} encodes to the same wire word"
        );
        assert_eq!(decode(&encoded).expect("decode again"), receipt, "{word}");
        for other in ErrorClass::ALL.iter().filter(|other| other.wire() != class) {
            assert_eq!(
                with_cause(json!(other.wire()), json!(word)),
                Err(ReceiptError::CauseContradictsClass {
                    class: *other,
                    cause
                }),
                "{word} under {other}"
            );
        }
    }
}

/// What BEY-7738 asks of a decoder, as problems: a receipt whose job names a
/// bounded cause word this reader does not know decodes, with no cause, the
/// class kept and the word kept raw, and encodes back to the same document.
/// Empty when the decoder keeps the rule.
fn unknown_cause_problems(
    decoder: impl Fn(&[u8]) -> Result<RunReceipt, ReceiptError>,
) -> Vec<String> {
    let mut value = to_value(&built(incomplete_run()));
    value["attempts"][0]["lines"][2]["outcome"]["error_cause"] = json!(UNKNOWN_CAUSE);
    let bytes = serde_json::to_vec(&value).expect("bytes");
    let receipt = match decoder(&bytes) {
        Ok(receipt) => receipt,
        Err(error) => return vec![format!("the receipt does not decode: {error}")],
    };
    let outcome = first_outcome(&receipt);
    let mut problems = Vec::new();
    if outcome.error_cause.is_some() {
        problems.push(format!("the cause reads {:?}", outcome.error_cause));
    }
    if outcome.error_class != Some(ErrorClass::Exit) {
        problems.push(format!("the class reads {:?}", outcome.error_class));
    }
    if outcome.error_cause_raw.as_ref().map(Name::as_str) != Some(UNKNOWN_CAUSE) {
        problems.push(format!("the raw word reads {:?}", outcome.error_cause_raw));
    }
    match encode(&receipt) {
        Ok(encoded)
            if serde_json::from_slice::<Value>(&encoded).is_ok_and(|found| found == value) => {}
        Ok(_) => problems.push("the receipt does not encode back to its document".to_owned()),
        Err(error) => problems.push(format!("the receipt does not encode: {error}")),
    }
    problems
}

/// The sabotage twin of [`decode`]: the decoder as it was before BEY-7738,
/// with the strict visitor back on every `error_cause` member.
/// `ErrorCause`'s own deserializer is that visitor
/// (`every_vocabulary_is_closed` pins it).
fn strict_decode(bytes: &[u8]) -> Result<RunReceipt, ReceiptError> {
    let undecodable = |error: serde_json::Error| ReceiptError::Decode {
        detail: error.to_string(),
    };
    let value: Value = serde_json::from_slice(bytes).map_err(undecodable)?;
    let lines = value["attempts"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|attempt| attempt["lines"].as_array().into_iter().flatten())
        .chain(value["orphans"].as_array().into_iter().flatten());
    for line in lines {
        serde_json::from_value::<Option<ErrorCause>>(line["outcome"]["error_cause"].clone())
            .map_err(undecodable)?;
    }
    decode(bytes)
}

/// BEY-7738: a cause word this reader does not know is kept, not fatal. The
/// receipt decodes with no cause, the class kept and the word kept raw, and
/// encodes back to the same document.
#[test]
fn an_unknown_cause_falls_back_to_the_class() {
    assert_eq!(unknown_cause_problems(decode), Vec::<String>::new());
    assert_eq!(
        ErrorCause::read(name(UNKNOWN_CAUSE)),
        Err(name(UNKNOWN_CAUSE))
    );
}

/// The sabotage twin: with the strict visitor restored on `error_cause`,
/// the unknown-cause check fails, so it is not vacuous.
#[test]
fn the_unknown_cause_check_catches_a_strict_decoder() {
    assert!(
        strict_decode(&serde_json::to_vec(&to_value(&built(incomplete_run()))).expect("bytes"))
            .is_ok(),
        "the twin decodes a receipt whose causes it knows"
    );
    let problems = unknown_cause_problems(strict_decode);
    assert!(
        problems
            .iter()
            .any(|problem| problem.contains("does not decode")
                && problem.contains(&format!("unknown variant `{UNKNOWN_CAUSE}`"))),
        "{problems:?}"
    );
}

/// An unknown cause does not relax the other outcome members or enums.
#[test]
fn an_unknown_cause_keeps_the_rest_of_the_outcome_strict() {
    let with_outcome = |edit: &dyn Fn(&mut Value)| {
        forged(|value| {
            let outcome = &mut value["attempts"][0]["lines"][2]["outcome"];
            outcome["error_cause"] = json!(UNKNOWN_CAUSE);
            edit(outcome);
        })
    };
    for member in [
        "state",
        "exit_code",
        "oom_killed",
        "memory_events",
        "error_class",
        "error_cause",
    ] {
        assert!(
            is_undecodable(with_outcome(&|outcome| {
                outcome.as_object_mut().expect("outcome").remove(member);
            })),
            "a missing {member} must fail"
        );
    }
    for (member, value) in [
        ("state", json!("crashed")),
        ("error_class", json!("crash")),
        ("exit_code", json!("1")),
        ("oom_killed", json!(1)),
        ("memory_events", json!({ "unexpected": 1 })),
        ("extra", Value::Null),
        ("error_cause_raw", json!(UNKNOWN_CAUSE)),
    ] {
        assert!(
            is_undecodable(with_outcome(&|outcome| {
                outcome[member] = value.clone();
            })),
            "{member}: {value} must fail"
        );
    }
}

/// A raw cause word needs a class to fall back to, is never a word this
/// reader knows, and never stands beside a known cause; a value that is not
/// a bounded word is refused on decode. The join keeps a reported raw word
/// beside its class, and the receipt round-trips it.
#[test]
fn a_raw_cause_needs_a_class_and_an_unknown_word() {
    assert_eq!(
        with_cause(Value::Null, json!(UNKNOWN_CAUSE)),
        Err(ReceiptError::UnknownCauseWithoutClass {
            cause: UNKNOWN_CAUSE.to_owned()
        })
    );
    for word in [
        json!("seg fault"),
        json!(""),
        json!("x".repeat(NAME_MAX_BYTES + 1)),
        json!(7),
    ] {
        assert!(
            is_undecodable(with_cause(json!("exit"), word.clone())),
            "{word}"
        );
    }
    let longest = "x".repeat(NAME_MAX_BYTES);
    let receipt = with_cause(json!("lost"), json!(longest)).expect("a word at its bound");
    assert_eq!(
        first_outcome(&receipt)
            .error_cause_raw
            .as_ref()
            .map(Name::as_str),
        Some(longest.as_str())
    );

    let mut record = job("job-1", JobState::Failed, Some(1), None, None);
    record.error_class = Some(ErrorClass::Exit);
    record.error_cause_raw = Some(name(UNKNOWN_CAUSE));
    let outcome = record.outcome().expect("a raw word beside its class");
    assert_eq!(outcome.error_class, Some(ErrorClass::Exit));
    assert_eq!(outcome.error_cause, None);
    assert_eq!(outcome.error_cause_raw, Some(name(UNKNOWN_CAUSE)));
    let receipt = assembled(
        run(vec![attempt(1, &[("job-1", JobPurpose::Build)])]),
        Vec::new(),
        vec![record.clone()],
    );
    let bytes = encode(&receipt).expect("encode");
    assert_eq!(decode(&bytes).expect("decode"), receipt);

    record.error_class = None;
    assert_eq!(
        record.outcome(),
        Err(ReceiptError::UnknownCauseWithoutClass {
            cause: UNKNOWN_CAUSE.to_owned()
        }),
        "a raw word is not derived away"
    );
    record.error_class = Some(ErrorClass::Exit);
    record.error_cause_raw = Some(name("oom"));
    assert_eq!(
        record.outcome(),
        Err(ReceiptError::RawCauseMisplaced {
            cause: "oom".to_owned()
        })
    );
    record.error_cause_raw = Some(name(UNKNOWN_CAUSE));
    record.error_cause = Some(ErrorCause::Oom);
    assert_eq!(
        record.outcome(),
        Err(ReceiptError::RawCauseMisplaced {
            cause: UNKNOWN_CAUSE.to_owned()
        })
    );
}

/// With no reported class, the receipt names only what `state`,
/// `exit_code`, `oom_killed` and `memory.events` prove.
#[test]
fn the_error_is_derived_conservatively() {
    let quiet = events(QUIET);
    let killed = events(OOM_KILLED);
    let cases = [
        (
            JobState::Failed,
            Some(137),
            Some(true),
            Some(&killed),
            (Some(ErrorClass::Exit), Some(ErrorCause::Oom)),
        ),
        (
            JobState::Failed,
            Some(137),
            Some(true),
            None,
            (Some(ErrorClass::Exit), Some(ErrorCause::Oom)),
        ),
        (
            JobState::Failed,
            Some(1),
            Some(false),
            Some(&killed),
            (Some(ErrorClass::Exit), Some(ErrorCause::Oom)),
        ),
        (
            JobState::Failed,
            None,
            None,
            Some(&killed),
            (Some(ErrorClass::Exit), Some(ErrorCause::Oom)),
        ),
        (
            JobState::Failed,
            Some(101),
            Some(false),
            Some(&quiet),
            (Some(ErrorClass::Exit), None),
        ),
        (
            JobState::Failed,
            Some(3),
            None,
            None,
            (Some(ErrorClass::Exit), None),
        ),
        (JobState::Failed, None, None, None, (None, None)),
        (
            JobState::Failed,
            Some(0),
            Some(false),
            Some(&quiet),
            (None, None),
        ),
        (
            JobState::Timeout,
            Some(124),
            Some(true),
            Some(&killed),
            (Some(ErrorClass::Timeout), None),
        ),
        (
            JobState::Lost,
            None,
            None,
            None,
            (Some(ErrorClass::Lost), None),
        ),
        (
            JobState::Passed,
            Some(0),
            Some(false),
            Some(&killed),
            (None, None),
        ),
        (JobState::Cancelled, Some(143), None, None, (None, None)),
        (JobState::Rejected, None, None, None, (None, None)),
        (JobState::Pending, None, None, None, (None, None)),
        (JobState::Reconciling, None, None, None, (None, None)),
    ];
    for (state, exit_code, oom_killed, memory_events, expected) in cases {
        assert_eq!(
            derive_error(state, exit_code, oom_killed, memory_events),
            expected,
            "{state} {exit_code:?} {oom_killed:?}"
        );
    }
}

// ------------------------------------------------------------ memory.events

/// The `memory.events` reader takes the six counters, ignores other keys,
/// and refuses a malformed line, a repeated counter or an over-long text.
#[test]
fn memory_events_are_read_strictly_and_bounded() {
    let quiet = events(QUIET);
    assert_eq!(
        to_value(&quiet),
        json!({ "low": 0, "high": 0, "max": 0, "oom": 0, "oom_kill": 0, "oom_group_kill": 0 })
    );
    assert!(!quiet.shows_oom_kill());
    assert!(events(OOM_KILLED).shows_oom_kill());
    assert!(events("oom_group_kill 2").shows_oom_kill());
    assert_eq!(
        to_value(&events("oom 3\nsock_throttled 9\n\n")),
        json!({ "low": null, "high": null, "max": null, "oom": 3, "oom_kill": null, "oom_group_kill": null })
    );
    assert_eq!(MemoryEvents::parse(""), Ok(MemoryEvents::default()));
    for (text, line) in [
        ("oom", 1),
        ("low 0\noom x", 2),
        ("oom 1 2", 1),
        ("oom -1", 1),
        ("oom +1", 1),
        ("oom 18446744073709551616", 1),
    ] {
        assert_eq!(
            MemoryEvents::parse(text),
            Err(MemoryEventsError::Malformed { line }),
            "{text:?}"
        );
    }
    assert_eq!(
        MemoryEvents::parse("oom 1\noom 1"),
        Err(MemoryEventsError::Duplicate { line: 2 })
    );
    let long = "x".repeat(MEMORY_EVENTS_MAX_BYTES + 1);
    assert_eq!(
        MemoryEvents::parse(&long),
        Err(MemoryEventsError::TooLong {
            len: MEMORY_EVENTS_MAX_BYTES + 1
        })
    );
}

// ------------------------------------------------------------ forged receipts

fn forged(edit: impl FnOnce(&mut Value)) -> Result<RunReceipt, ReceiptError> {
    let mut value = to_value(&built(incomplete_run()));
    edit(&mut value);
    decode(&serde_json::to_vec(&value).expect("bytes"))
}

fn is_invalid(result: Result<RunReceipt, ReceiptError>) -> bool {
    matches!(result, Err(ReceiptError::Invalid { .. }))
}

fn is_undecodable(result: Result<RunReceipt, ReceiptError>) -> bool {
    matches!(result, Err(ReceiptError::Decode { .. }))
}

/// A decoded receipt is checked: it cannot hide an unknown line, claim a
/// complete or a different total, reorder, drop or duplicate lines, or
/// carry an unknown member or spelling.
#[test]
fn the_decoder_refuses_a_forged_receipt() {
    assert!(forged(|_| {}).is_ok(), "the unmodified receipt decodes");

    // Wire refusals.
    assert!(is_undecodable(forged(|v| v["extra"] = json!(1))));
    assert!(is_undecodable(forged(|v| {
        v["attempts"][1]["lines"][0]["cost"]["micros"] = json!(0);
    })));
    assert!(is_undecodable(forged(|v| v["verdict"] = json!("passed"))));
    assert!(is_undecodable(forged(|v| {
        v.as_object_mut().expect("object").remove("disposition");
    })));
    // A cause that is not a bounded word. An unknown bounded word is kept
    // (an_unknown_cause_falls_back_to_the_class).
    assert!(is_undecodable(forged(|v| {
        v["attempts"][0]["lines"][2]["outcome"]["error_cause"] = json!("seg fault");
    })));
    assert!(matches!(
        forged(|v| v["schema"] = json!("hypervibe.run-receipt/2")),
        Err(ReceiptError::Schema { .. })
    ));

    // The verdict and its absence.
    assert!(is_invalid(forged(|v| v["unverified_reason"] = Value::Null)));
    assert!(is_invalid(forged(|v| {
        v["unverified_reason"] = json!("not_verified");
    })));
    assert_eq!(
        forged(|v| v["verdict"] = json!("pass")),
        Err(ReceiptError::VerdictWithoutCandidate)
    );
    assert!(is_invalid(forged(|v| {
        v["candidate_revision"] = json!("9f3e5a1b");
        v["verdict"] = json!("fail");
    })));

    // Totals.
    assert!(is_invalid(
        forged(|v| v["totals"]["complete"] = json!(true))
    ));
    assert!(is_invalid(forged(
        |v| v["totals"]["unknown_lines"] = json!(0)
    )));
    assert!(is_invalid(forged(|v| {
        v["attempts"][1]["totals"]["settled_micros"] = json!(0);
    })));
    assert!(is_invalid(forged(
        |v| v["totals"]["settled_micros"] = json!(1)
    )));

    // An unknown line turned into a known one, or dropped.
    assert!(is_invalid(forged(|v| {
        v["attempts"][1]["lines"][0]["cost"] = json!({ "state": "settled", "micros": 0 });
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][1]["lines"][2]["cost"] = json!({ "state": "settled", "micros": 0 });
    })));
    assert!(is_invalid(forged(|v| {
        let lines = v["attempts"][1]["lines"].as_array_mut().expect("lines");
        lines.remove(0);
    })));

    // Order, identity and kind rules.
    assert!(is_invalid(forged(|v| {
        v["attempts"][0]["lines"]
            .as_array_mut()
            .expect("lines")
            .reverse();
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"].as_array_mut().expect("attempts").reverse();
    })));
    assert!(is_invalid(forged(|v| {
        v["orphans"][0]["operation_id"] = json!(call(11).as_str());
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][0]["lines"][1]["operation_id"] = json!(call(31).as_str());
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["lines"][0]["cost"] =
            json!({ "state": "estimated", "micros": 1, "basis": "resource_rate" });
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["lines"][3]["cost"] =
            json!({ "state": "unknown", "reason": "not_priced" });
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][0]["lines"][2]["purpose"] = Value::Null;
    })));
    assert!(matches!(
        forged(|v| v["orphans"][0]["fact_seq"] = json!(11)),
        Err(ReceiptError::DuplicateFact { fact_seq: 11 })
    ));

    // Operations, pending facts and the watermark.
    assert!(matches!(
        forged(|v| v["facts_through"]["seq"] = json!(5)),
        Err(ReceiptError::FactAboveWatermark { .. })
    ));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["lines"][1]["cost"] = json!({ "state": "settled", "micros": 0 });
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["lines"][1]["sent"] = Value::Null;
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["lines"][1]["tokens"]["input_tokens"] = json!(5);
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["lines"][2]["request_id"] = json!("req-0033");
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["lines"]
            .as_array_mut()
            .expect("lines")
            .remove(2);
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][2]["operations"]
            .as_array_mut()
            .expect("operations")
            .remove(1);
    })));
    assert!(matches!(
        forged(|v| {
            let listed = v["attempts"][0]["operations"][0].clone();
            v["attempts"][2]["operations"]
                .as_array_mut()
                .expect("operations")
                .insert(0, listed);
        }),
        Err(ReceiptError::DuplicateOperation { .. })
    ));
    assert!(matches!(
        forged(|v| {
            v["attempts"][0]["lines"][2]["outcome"]["error_class"] = json!("dead_start");
            v["attempts"][0]["lines"][2]["outcome"]["error_cause"] = json!("oom");
        }),
        Err(ReceiptError::CauseContradictsClass { .. })
    ));

    // Attempt ids: each is its run attempt's text under the receipt's run,
    // so a repeated id is a repeated number.
    assert!(is_invalid(forged(|v| {
        v["attempts"][0]["attempt"] = json!("run-1#2");
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][0]["attempt"] = json!("run-2#1");
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][0]["attempt"] = json!("att-1");
    })));
    assert!(is_invalid(forged(|v| {
        v["attempts"][0]["attempt"] = json!("run-1#0");
        v["attempts"][0]["number"] = json!(0);
    })));
    assert_eq!(
        forged(|v| {
            v["attempts"][1]["attempt"] = json!("run-1#1");
            v["attempts"][1]["number"] = json!(1);
        }),
        Err(ReceiptError::DuplicateAttemptNumber { number: 1 })
    );
}

fn forged_rejection(edit: impl FnOnce(&mut Value)) -> Result<RunReceipt, ReceiptError> {
    let mut value = to_value(&built(rejected_run()));
    edit(&mut value);
    decode(&serde_json::to_vec(&value).expect("bytes"))
}

/// A rejection's reason is one of the six categories and its text a
/// bounded `ShortText`: an unknown category, an over-bound, empty or
/// control-character text, an unknown member and a missing member are
/// refused, as is a rejection of another candidate.
#[test]
fn a_rejection_is_refused_outside_its_bounds() {
    assert!(
        forged_rejection(|_| {}).is_ok(),
        "the unmodified rejection decodes"
    );
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["reason"]["category"] = json!("too_slow");
    })));
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["reason"] = json!("needs_revision");
    })));
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["reason"]["text"] = json!("a".repeat(TEXT_MAX_BYTES + 1));
    })));
    assert!(
        forged_rejection(|v| {
            v["disposition"]["reason"]["text"] = json!("a".repeat(TEXT_MAX_BYTES));
        })
        .is_ok(),
        "text at its bound is accepted"
    );
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["reason"]["text"] = json!("");
    })));
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["reason"]["text"] = json!("bell\u{7}");
    })));
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["severity"] = json!("high");
    })));
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["reason"]
            .as_object_mut()
            .expect("object")
            .remove("text");
    })));
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["kind"] = json!("rework");
    })));
    assert!(is_undecodable(forged_rejection(|v| {
        v["disposition"]["kind"] = json!("accepted");
    })));
    assert!(
        is_undecodable(forged_rejection(|v| {
            let kind = v["disposition"]["kind"].take();
            let object = v["disposition"].as_object_mut().expect("object");
            object.remove("kind");
            object.insert("decision".to_owned(), kind);
        })),
        "the disposition is tagged by kind, not by the old decision"
    );
    assert!(
        is_undecodable(forged_rejection(|v| {
            v["disposition"]["candidate"] = json!("9f3e5a1b");
        })),
        "a candidate is a full git object id"
    );
    assert_eq!(
        forged_rejection(|v| v["disposition"]["candidate"] = json!(ELSEWHERE)),
        Err(ReceiptError::DispositionCandidateMismatch)
    );
}

/// Every closed vocabulary reads and writes exactly its wire spellings and
/// refuses any other.
#[test]
fn every_vocabulary_is_closed() {
    fn closed<E>()
    where
        E: WireEnum + std::fmt::Debug + serde::Serialize + serde::de::DeserializeOwned,
    {
        for value in E::ALL {
            assert_eq!(to_value(value), json!(value.wire()));
            let back: E = serde_json::from_value(json!(value.wire())).expect("decode");
            assert_eq!(back, *value);
        }
        assert!(serde_json::from_value::<E>(json!("not-a-value")).is_err());
    }
    closed::<UnverifiedReason>();
    closed::<AttemptState>();
    closed::<JobPurpose>();
    closed::<JobState>();
    closed::<ErrorClass>();
    closed::<ErrorCause>();
    closed::<EstimateBasis>();
    closed::<UnknownReason>();
    closed::<SentOutcome>();
}

// ------------------------------------------------------------ display

/// `tokens/glyphs.json`, read from the repository root.
fn glyph_tokens() -> Value {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tokens/glyphs.json");
    let text = std::fs::read_to_string(&path).expect("read tokens/glyphs.json");
    serde_json::from_str(&text).expect("tokens/glyphs.json is JSON")
}

/// The `word`, `glyph` and `ascii` of `set[key]`.
fn token_shown(tokens: &Value, set: &str, key: &str) -> [String; 3] {
    ["word", "glyph", "ascii"].map(|field| {
        tokens[set][key][field]
            .as_str()
            .unwrap_or_else(|| panic!("{set}.{key}.{field} is a string"))
            .to_owned()
    })
}

/// The word, glyph and ASCII fallback a display map gives.
fn parts(shown: Shown) -> [String; 3] {
    [shown.word, shown.glyph, shown.ascii].map(str::to_owned)
}

/// The keys of a token set other than its `note`.
fn token_keys(tokens: &Value, set: &str) -> Vec<String> {
    let mut keys: Vec<String> = tokens[set]
        .as_object()
        .unwrap_or_else(|| panic!("{set} is an object"))
        .keys()
        .filter(|key| *key != "note")
        .cloned()
        .collect();
    keys.sort();
    keys
}

/// The verdict display map is `tokens/glyphs.json`'s `verdict` set: each
/// outcome by its spelling, and no verdict by `none` ("not checked"). Every
/// state of the set is mapped, so the two cannot drift.
#[test]
fn the_verdict_display_follows_the_glyph_tokens() {
    let tokens = glyph_tokens();
    for outcome in Outcome::ALL {
        assert_eq!(
            parts(verdict_shown(Some(outcome))),
            token_shown(&tokens, "verdict", outcome.as_str()),
            "{outcome}"
        );
    }
    let none = verdict_shown(None);
    assert_eq!(parts(none), token_shown(&tokens, "verdict", "none"));
    assert_eq!(none.word, "not checked");
    assert_ne!(
        none,
        verdict_shown(Some(Outcome::Pass)),
        "not checked is never a pass"
    );
    let mut mapped: Vec<String> = Outcome::ALL
        .iter()
        .map(|outcome| outcome.as_str().to_owned())
        .chain(["none".to_owned()])
        .collect();
    mapped.sort();
    assert_eq!(token_keys(&tokens, "verdict"), mapped);
}

/// The disposition display map is `tokens/glyphs.json`'s `disposition` set:
/// accepted, rejected, and `awaiting` ("awaiting acceptance") for none.
#[test]
fn the_disposition_display_follows_the_glyph_tokens() {
    let tokens = glyph_tokens();
    let verdicts = [
        None,
        Some(Outcome::Pass),
        Some(Outcome::Fail),
        Some(Outcome::Inconclusive),
        Some(Outcome::Error),
    ];
    // A recorded disposition shows as itself, whatever the verdict.
    for verdict in verdicts {
        assert_eq!(
            parts(disposition_shown(Some(&accepted()), verdict)),
            token_shown(&tokens, "disposition", "accepted"),
            "{verdict:?}"
        );
        for category in RejectCategory::ALL {
            assert_eq!(
                parts(disposition_shown(Some(&rejected(category, None)), verdict)),
                token_shown(&tokens, "disposition", "rejected"),
                "{category} {verdict:?}"
            );
        }
    }
    // With none recorded, only a pass waits for the receiver.
    let awaiting = disposition_shown(None, Some(Outcome::Pass));
    assert_eq!(
        parts(awaiting),
        token_shown(&tokens, "disposition", "awaiting")
    );
    assert_eq!(awaiting.word, "awaiting acceptance");
    // Any other verdict, and no verdict, shows `none`: "no decision yet".
    for verdict in [
        None,
        Some(Outcome::Fail),
        Some(Outcome::Inconclusive),
        Some(Outcome::Error),
    ] {
        let none = disposition_shown(None, verdict);
        assert_eq!(
            parts(none),
            token_shown(&tokens, "disposition", "none"),
            "{verdict:?}"
        );
        assert_eq!(none.word, "no decision yet", "{verdict:?}");
    }
    // Every disposition token is one this display can show, or is named in
    // DISPOSITION_DESIGN_ONLY with the reason no 0.7 surface produces it; no
    // other token is in the set: a new one fails here until it has a reading
    // or its own named reason.
    let mut shown: Vec<String> = token_keys(&tokens, "disposition")
        .into_iter()
        .filter(|key| {
            !DISPOSITION_DESIGN_ONLY
                .iter()
                .any(|(token, _)| token == key)
        })
        .collect();
    shown.sort();
    assert_eq!(shown, ["accepted", "awaiting", "none", "rejected"]);
    for (token, reason) in DISPOSITION_DESIGN_ONLY {
        assert!(
            tokens["disposition"].get(token).is_some(),
            "OBSERVED no disposition.{token} in the tokens; EXPECTED a design-only name to stand in the design ({reason})"
        );
        assert!(!reason.is_empty(), "{token} names no reason");
    }
}

/// The disposition tokens the design defines that no 0.7 surface produces,
/// each with its reason, so the display never draws a word it cannot be
/// true about (the coordinator's ruling on the 9.0.2 reading, 22 November
/// 2026). An entry leaves this list, and gains a reading in
/// `disposition_shown`, in the member that makes its fact true.
const DISPOSITION_DESIGN_ONLY: [(&str, &str); 2] = [
    (
        "timedOut",
        "it reads a recorded timeout of the decision (HVS-AC-06); Work records no decision timeout in 0.7",
    ),
    (
        "unconfirmed",
        "it reads the view's own fact, an accept or reject sent and its reply not read; no surface sends that act until the service's one disposition admission lands",
    ),
];

// ------------------------------------------------------------ run attempt ids

fn number(n: u32) -> NonZeroU32 {
    NonZeroU32::new(n).expect("a non-zero number")
}

fn read_attempt(text: &str) -> Result<RunAttemptId, String> {
    serde_json::from_value::<RunAttemptId>(json!(text)).map_err(|error| error.to_string())
}

/// A run attempt id is its run and number; its text form `<run>#<number>`
/// is what serde writes, what `Display` prints and what reads back to the
/// same run and number.
#[test]
fn a_run_attempt_id_round_trips() {
    let attempt = RunAttemptId::new(id("run-1"), number(2)).expect("run attempt");
    assert_eq!(attempt.run().as_str(), "run-1");
    assert_eq!(attempt.number().get(), 2);
    assert_eq!(attempt.to_string(), "run-1#2");
    assert_eq!(to_value(&attempt), json!("run-1#2"));
    assert_eq!(read_attempt("run-1#2"), Ok(attempt.clone()));
    assert_eq!(RunAttemptId::parse("run-1#2"), Ok(attempt));

    let longest = "x".repeat(ID_MAX_BYTES);
    for (run, n) in [
        ("r", 1),
        ("commission-7611", 10),
        ("a.b-c_d", u32::MAX),
        (longest.as_str(), 7),
    ] {
        let attempt = RunAttemptId::new(id(run), number(n)).expect("run attempt");
        let text = format!("{run}#{n}");
        assert_eq!(attempt.to_string(), text);
        let back: RunAttemptId =
            serde_json::from_value(to_value(&attempt)).expect("the text reads back");
        assert_eq!(back, attempt, "{text}");
        assert_eq!((back.run().as_str(), back.number().get()), (run, n));
    }
}

/// A run that holds `#`, the separator, is refused when the id is built,
/// since its text would not read back as the same run and number.
#[test]
fn a_run_attempt_id_refuses_a_run_that_holds_the_separator() {
    assert_eq!(
        RunAttemptId::new(id("run#1"), number(2)),
        Err(RunAttemptIdError::RunHoldsSeparator)
    );
    assert_eq!(
        RunAttemptId::new(id("#"), number(1)),
        Err(RunAttemptIdError::RunHoldsSeparator)
    );
}

/// Reading the text form splits at the last `#` and refuses a missing `#`,
/// a number of 0, a number that is not plain decimal (a sign, another
/// character or a leading zero), a number above `u32::MAX`, a run that is
/// not a valid id, and a run that holds `#`.
#[test]
fn a_run_attempt_id_refuses_a_malformed_text() {
    let refusals: [(&str, RunAttemptIdError); 15] = [
        ("run-1", RunAttemptIdError::MissingSeparator),
        ("", RunAttemptIdError::MissingSeparator),
        ("run-1#0", RunAttemptIdError::ZeroNumber),
        ("run-1#", RunAttemptIdError::NotDecimal),
        ("run-1#+2", RunAttemptIdError::NotDecimal),
        ("run-1#-2", RunAttemptIdError::NotDecimal),
        ("run-1#02", RunAttemptIdError::NotDecimal),
        ("run-1#00", RunAttemptIdError::NotDecimal),
        ("run-1#2a", RunAttemptIdError::NotDecimal),
        ("run-1# 2", RunAttemptIdError::NotDecimal),
        ("run-1#\u{0662}", RunAttemptIdError::NotDecimal),
        ("run-1#4294967296", RunAttemptIdError::NumberTooLarge),
        (
            "#2",
            RunAttemptIdError::Run {
                error: BoundError::Empty,
            },
        ),
        (
            "run 1#2",
            RunAttemptIdError::Run {
                error: BoundError::Alphabet {
                    alphabet: "token",
                    byte_or_char: "U+0020".to_owned(),
                },
            },
        ),
        ("run#1#2", RunAttemptIdError::RunHoldsSeparator),
    ];
    for (text, expected) in refusals {
        assert_eq!(RunAttemptId::parse(text), Err(expected.clone()), "{text:?}");
        assert_eq!(
            read_attempt(text),
            Err(expected.to_string()),
            "serde refuses {text:?} for the same reason"
        );
    }
    let over_long = format!("{}#1", "a".repeat(ID_MAX_BYTES + 1));
    assert!(matches!(
        RunAttemptId::parse(&over_long),
        Err(RunAttemptIdError::Run {
            error: BoundError::TooLong { .. }
        })
    ));
    assert!(
        serde_json::from_value::<RunAttemptId>(json!(2)).is_err(),
        "the wire form is a string"
    );
}

#[test]
fn usage_evidence_round_trips_strictly() {
    let evidence = UsageEvidence {
        usage_generation: hv_contracts::ident::Generation(7),
        facts_through: 12,
        facts: Vec::new(),
        journal: JournalEvidence {
            state: JournalState::Absent,
            rows: Vec::new(),
        },
        coverage: UsageCoverage {
            attribution: AttributionCoverage::Complete,
            hidden_operations: 0,
        },
        next: Some(hv_contracts::ident::Opaque::new("next-1").unwrap()),
    };
    let bytes = serde_json::to_vec(&evidence).unwrap();
    assert_eq!(
        serde_json::from_slice::<UsageEvidence>(&bytes).unwrap(),
        evidence
    );
    let mut value: Value = serde_json::from_slice(&bytes).unwrap();
    value
        .as_object_mut()
        .unwrap()
        .insert("extra".into(), json!(true));
    assert!(serde_json::from_value::<UsageEvidence>(value).is_err());
    let mut fact_value = serde_json::to_value(fact(1, 1, None, None)).unwrap();
    fact_value["extra"] = json!(true);
    assert!(serde_json::from_value::<UsageRecord>(fact_value).is_err());
    let mut row_value = serde_json::to_value(sent(1, None, SentOutcome::Unknown)).unwrap();
    row_value["extra"] = json!(true);
    assert!(serde_json::from_value::<JournalRecord>(row_value).is_err());
}

#[test]
fn usage_evidence_pages_share_one_watermark() {
    let first = UsageEvidence {
        usage_generation: hv_contracts::ident::Generation(3),
        facts_through: 18,
        facts: Vec::new(),
        journal: JournalEvidence {
            state: JournalState::Present,
            rows: Vec::new(),
        },
        coverage: UsageCoverage {
            attribution: AttributionCoverage::Complete,
            hidden_operations: 0,
        },
        next: Some(hv_contracts::ident::Opaque::new("cursor-2").unwrap()),
    };
    let second = UsageEvidence {
        usage_generation: first.usage_generation,
        facts_through: first.facts_through,
        next: None,
        ..first.clone()
    };
    let cursor = hv_contracts::run_receipt::UsageEvidenceCursor::from_page(&first).unwrap();
    cursor.check_page(&second).unwrap();
    let mut changed = second.clone();
    changed.facts_through += 1;
    assert!(cursor.check_page(&changed).is_err());
    changed = second.clone();
    changed.usage_generation.0 += 1;
    assert!(cursor.check_page(&changed).is_err());
    changed = second;
    changed.facts.push(fact(19, 1, Some(1), None));
    assert!(matches!(
        cursor.check_page(&changed),
        Err(ReceiptError::FactAboveWatermark { .. })
    ));
}

#[test]
fn orphan_fact_without_operation_stays_an_orphan_line() {
    let mut orphan = fact(1, 1, Some(4), None);
    orphan.operation_id = None;
    orphan.request_id = None;
    let receipt = join(run(vec![attempt(1, &[])]), vec![orphan], Vec::new()).unwrap();
    assert_eq!(receipt.orphans.len(), 1);
    assert!(matches!(
        receipt.orphans[0],
        CostLine::Inference {
            operation_id: None,
            fact_seq: Some(1),
            ..
        }
    ));
    assert_eq!(receipt.coverage.attribution, AttributionCoverage::Partial);
    assert!(!receipt.totals.complete);
}

#[test]
fn unechoed_sends_of_one_operation_stay_separate_pending_lines() {
    let operation = call(1);
    let mut attempt = attempt(1, &[]);
    attempt.operations = vec![operation.clone()];
    let rows = vec![
        JournalRecord {
            operation_id: operation.clone(),
            request_id: None,
            started_at_us: 10,
            outcome: SentOutcome::InFlight,
        },
        JournalRecord {
            operation_id: operation,
            request_id: None,
            started_at_us: 20,
            outcome: SentOutcome::Interrupted,
        },
    ];
    let receipt = assemble(run(vec![attempt]), read(Vec::new()), rows, Vec::new()).unwrap();
    let lines = &receipt.attempts[0].lines;
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|line| matches!(
        line,
        CostLine::Inference {
            cost: LineCost::Unknown {
                reason: UnknownReason::PendingFact
            },
            ..
        }
    )));
}

#[test]
fn journal_row_without_request_claims_one_fact() {
    let operation = call(1);
    let mut attempt = attempt(1, &[]);
    attempt.operations = vec![operation.clone()];
    let usage_fact = fact(1, 1, Some(9), None);
    let row = JournalRecord {
        operation_id: operation,
        request_id: None,
        started_at_us: 10,
        outcome: SentOutcome::Completed,
    };
    let receipt = assemble(
        run(vec![attempt]),
        read(vec![usage_fact]),
        vec![row],
        Vec::new(),
    )
    .unwrap();
    assert_eq!(receipt.attempts[0].lines.len(), 1);
    assert!(matches!(
        receipt.attempts[0].lines[0],
        CostLine::Inference {
            fact_seq: Some(1),
            ..
        }
    ));
}

#[test]
fn malformed_journal_outcome_reads_unknown_never_zero() {
    let mut attempt = attempt(1, &[]);
    attempt.operations = vec![call(1)];
    let row = sent(1, None, SentOutcome::Unknown);
    let receipt = assemble(run(vec![attempt]), read(Vec::new()), vec![row], Vec::new()).unwrap();
    let CostLine::Inference { sent, cost, .. } = &receipt.attempts[0].lines[0] else {
        panic!("inference")
    };
    assert_eq!(*sent, Some(SentOutcome::Unknown));
    assert_eq!(
        *cost,
        LineCost::Unknown {
            reason: UnknownReason::PendingFact
        }
    );
    assert_eq!(cost.amount(), None);
}

#[test]
fn listed_operation_without_evidence_stays_unknown() {
    let receipt = assembled(
        run(vec![calls(attempt(1, &[]), [1])]),
        Vec::new(),
        Vec::new(),
    );
    assert!(matches!(
        receipt.attempts[0].lines[0].cost(),
        LineCost::Unknown {
            reason: UnknownReason::NoUsageFact
        }
    ));
    assert!(!receipt.totals.complete);
}

#[test]
fn unrated_job_is_never_zero() {
    let record = job("job-unrated", JobState::Passed, None, None, None);
    assert!(matches!(
        record.cost(),
        LineCost::Unknown {
            reason: UnknownReason::NotRated
        }
    ));
    assert_eq!(record.cost().amount(), None);
}

#[test]
fn r5_cost_basis_and_coverage_round_trip() {
    let receipt = assembled(
        run(vec![calls(attempt(1, &[]), [1])]),
        vec![fact(1, 1, None, Some(5))],
        Vec::new(),
    );
    let CostLine::Inference {
        valuation,
        settlement,
        catalog_revision,
        capacity_basis,
        holder,
        ..
    } = &receipt.attempts[0].lines[0]
    else {
        panic!("inference")
    };
    assert_eq!(*valuation, Some(Valuation::ListPrice));
    assert_eq!(*settlement, Some(Settlement::Pending));
    assert_eq!(
        catalog_revision.as_ref().map(Name::as_str),
        Some("pre-catalog")
    );
    assert_eq!(*capacity_basis, Some(CapacityBasis::Subscription));
    assert!(holder.is_some());
    let bytes = serde_json::to_vec(&receipt).unwrap();
    assert_eq!(decode(&bytes).unwrap(), receipt);
    let mut pending = fact(1, 1, None, None);
    pending.settlement = Some(Settlement::Pending);
    assert_eq!(pending.cost(), unknown(UnknownReason::PendingSettlement));
    pending.list_micros = Some(MicroDollars(50));
    pending.valuation = Some(Valuation::AllocatedFee);
    assert_eq!(pending.cost(), unknown(UnknownReason::PendingSettlement));
    pending.settlement = Some(Settlement::Unknown);
    assert_eq!(pending.cost(), unknown(UnknownReason::NotPriced));
}

#[test]
fn r5_refresh_tracks_each_owner_cut() {
    let first = assembled(run(vec![attempt(1, &[])]), Vec::new(), Vec::new());
    let mut later = first.clone();
    later.work_cut.commit = hv_contracts::ident::Revision(2);
    assert!(later.supersedes(&first).unwrap());
    let mut behind = later.clone();
    behind.work_cut.commit = hv_contracts::ident::Revision(1);
    assert!(matches!(
        behind.supersedes(&later),
        Err(ReceiptError::WorkCutBehind { .. })
    ));
    assert!(!first.supersedes(&first).unwrap());
    let mut changed = first.clone();
    changed.coverage.journal = JournalState::Unavailable;
    assert!(changed.supersedes(&first).unwrap());
    changed = first.clone();
    changed.verdict = Some(Outcome::Fail);
    assert!(changed.supersedes(&first).unwrap());
    changed = first.clone();
    changed.work_cut.generation.0 += 1;
    changed.work_cut.commit = hv_contracts::ident::Revision(0);
    assert!(changed.supersedes(&first).unwrap());
    assert!(matches!(
        first.supersedes(&changed),
        Err(ReceiptError::WorkCutBehind { .. })
    ));
    changed.facts_through.seq = 1;
    assert!(matches!(
        first.supersedes(&changed),
        Err(ReceiptError::WatermarkBehind { .. })
    ));
}

#[test]
fn partial_coverage_is_never_complete() {
    let mut receipt = assembled(run(vec![attempt(1, &[])]), Vec::new(), Vec::new());
    receipt.coverage.attribution = AttributionCoverage::Partial;
    receipt.totals.complete = false;
    receipt.check().unwrap();
    assert!(!receipt.totals.complete);
}

#[test]
fn a_fact_counts_once_whatever_its_settlement() {
    let receipt = assembled(
        run(vec![calls(attempt(1, &[]), [1])]),
        vec![fact(1, 1, None, Some(5))],
        Vec::new(),
    );
    assert_eq!(receipt.totals.estimated_lines, 1);
    assert_eq!(receipt.totals.unknown_lines, 0);
    let settled_receipt = assembled(
        run(vec![calls(attempt(1, &[]), [1])]),
        vec![fact(1, 1, Some(7), Some(5))],
        Vec::new(),
    );
    assert!(settled_receipt.supersedes(&receipt).unwrap());
    assert_eq!(settled_receipt.totals.settled_lines, 1);
    assert_eq!(settled_receipt.totals.estimated_lines, 0);
    assert_eq!(settled_receipt.lines().count(), 1);
    assert!(matches!(
        join(
            run(vec![calls(attempt(1, &[]), [1])]),
            vec![fact(1, 1, Some(7), None), fact(1, 1, None, Some(5))],
            Vec::new()
        ),
        Err(ReceiptError::DuplicateFact { fact_seq: 1 })
    ));
}

// ------------------------------------------------------------ row 5b-4 and "not sent"

/// Row 5b-4: four more reasons say why an inference cost is unknown, as
/// closed words beside `not_priced`, which stays for older facts.
#[test]
fn the_four_unpriced_reasons_are_closed_words_of_an_unknown_cost() {
    for word in [
        "call_not_completed",
        "usage_not_reported",
        "rate_not_listed",
        "amount_out_of_range",
    ] {
        let wire = json!({"state": "unknown", "reason": word});
        let cost: LineCost = serde_json::from_value(wire.clone())
            .unwrap_or_else(|e| panic!("{word} must be a reason: {e}"));
        assert!(cost.is_unknown(), "{word}");
        assert_eq!(cost.amount(), None, "{word}: an unknown cost has no amount");
        assert_eq!(to_value(&cost), wire, "{word}");
    }
}

/// `receipt` with its first attempt's first line costed `cost`, and the
/// totals recomputed as [`RunReceipt::check`] computes them, so a refusal
/// can only come from the line itself (R14-03's whole-receipt fixtures).
fn recosted(mut receipt: RunReceipt, cost: LineCost) -> RunReceipt {
    let mut attempts: Vec<AttemptCost> = receipt.attempts.as_slice().to_vec();
    let mut lines: Vec<CostLine> = attempts[0].lines.as_slice().to_vec();
    match &mut lines[0] {
        CostLine::Inference {
            cost: line_cost, ..
        } => *line_cost = cost,
        CostLine::Job { .. } => panic!("an inference line first"),
    }
    attempts[0].lines = BoundedVec::new(lines).expect("the lines stay bounded");
    attempts[0].totals = CostTotals::of(attempts[0].lines.iter()).expect("attempt totals");
    receipt.attempts = BoundedVec::new(attempts).expect("the attempts stay bounded");
    let mut totals = CostTotals::of(receipt.lines()).expect("receipt totals");
    if !matches!(receipt.coverage.attribution, AttributionCoverage::Complete)
        || matches!(receipt.coverage.journal, JournalState::Unavailable)
    {
        totals.complete = false;
    }
    receipt.totals = totals;
    receipt
}

/// R14-03, the two directions in whole receipts. A call the head refused
/// before any byte reached the provider has no usage fact, so a `not_sent`
/// line WITHOUT a usage fact is a valid receipt; a `not_sent` line that
/// carries a usage fact contradicts itself and is refused.
// req: INT-FR-21
#[test]
fn a_not_sent_line_has_no_usage_fact_and_one_with_a_fact_is_refused() {
    let not_sent = LineCost::NotSent {
        cause: NotSentCause::CommissionBudget,
    };
    let without = recosted(
        assembled(
            run(vec![calls(attempt(1, &[]), [1])]),
            Vec::new(),
            Vec::new(),
        ),
        not_sent,
    );
    without
        .check()
        .expect("a not_sent line with no usage fact is a valid receipt");
    let with = recosted(
        assembled(
            run(vec![calls(attempt(1, &[]), [1])]),
            vec![fact(1, 1, Some(30), None)],
            Vec::new(),
        ),
        not_sent,
    );
    let refused = with
        .check()
        .expect_err("a not_sent line carrying a usage fact is refused");
    assert!(
        refused.to_string().contains("not sent"),
        "OBSERVED {refused}; EXPECTED the refusal to name the call as not sent"
    );
}

/// Row 5b-9's follow-up: a call the engine refused before anything was sent
/// reads `not_sent`, a known cost of zero with the refusal's cause word,
/// never an unknown cost and never a bare zero. Its cause is a closed word,
/// and it carries no amount on the wire.
#[test]
fn a_call_refused_before_sending_reads_not_sent_with_its_cause() {
    let wire = json!({"state": "not_sent", "cause": "commission_budget"});
    let cost: LineCost = serde_json::from_value(wire.clone()).expect("not_sent decodes");
    assert!(!cost.is_unknown());
    assert_eq!(cost.amount(), Some(MicroDollars(0)));
    assert_eq!(to_value(&cost), wire);
    for refused in [
        json!({"state": "not_sent"}),
        json!({"state": "not_sent", "cause": "guessed"}),
        json!({"state": "not_sent", "cause": "commission_budget", "micros": 0}),
        json!({"state": "not_sent", "cause": "commission_budget", "reason": "not_priced"}),
    ] {
        assert!(
            serde_json::from_value::<LineCost>(refused.clone()).is_err(),
            "{refused} must be refused"
        );
    }
}

/// A line not sent is a known zero: it adds nothing to a sum and keeps the
/// total complete; the totals carry no count of their own for it.
#[test]
fn a_line_not_sent_keeps_the_total_complete_and_is_counted_apart() {
    let not_sent = LineCost::NotSent {
        cause: NotSentCause::CommissionBudget,
    };
    let lines = [(settled(30), None), (not_sent, None)];
    let totals =
        CostTotals::of_costs(lines.iter().map(|(cost, usage)| (cost, *usage))).expect("totals");
    assert!(totals.complete);
    assert_eq!(totals.settled_micros, Some(MicroDollars(30)));
    assert_eq!(totals.unknown_lines, 0);
    assert!(to_value(&totals).get("not_sent_lines").is_none());
    assert_eq!(
        NotSentCause::ALL,
        [NotSentCause::CommissionBudget, NotSentCause::Budget]
    );
}
