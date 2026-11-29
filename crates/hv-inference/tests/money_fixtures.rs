//! The money slice of the 1.0 emulator corpus (VIBE-3861 section 3 item 8).
//!
//! A frontend draws usage and money from Throttle's and the model service's
//! own records, never from `rocket.app`. Each file under
//! `tests/fixtures/money/` is one of those record forms, written by the
//! form's own encoder: the usage read document and its usage facts, the line
//! cost a receipt draws for a fact (`UsageRecord::cost`, the mapping Throttle
//! and the receipt join share), the commission budget's figures, the
//! per-commission budget a dispatch carries, and the capacity refusal the
//! model service answers when the call's model has no price.
//!
//! `index.json` (schema `hypervibe.emulator-fixtures/1`) is the manifest.
//! Every listed file is held to its reader: a file the index says is `ok`
//! decodes and is byte for byte what its encoder writes; a file under
//! `refused/` is refused whole. Every JSON file under the root is listed.
//!
//! The files are never typed by hand. `bless_money_fixtures_into_the_artifact_folder`
//! writes them, from the real decoders and encoders, only inside a managed
//! job that sets `HV_BLESS_MONEY_FIXTURES=1`; they are copied from that job's
//! artifact unchanged.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use hv_contracts::ports::inference::{
    InferenceError, RunBudget, RunBudgetState, RunUnpriced, COMMISSION_BUDGET_UNPRICED_DETAIL,
};
use hv_contracts::run_receipt::{LineCost, UnknownReason, UsageReadDocument};
use serde_json::{json, Value};

const ROOT_IN_REPOSITORY: &str = "crates/hv-inference/tests/fixtures/money";
const SCHEMA: &str = "hypervibe.emulator-fixtures/1";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/money")
}

/// The text an encoder writes for one document: pretty JSON and one newline.
fn text<T: serde::Serialize>(value: &T) -> String {
    let mut out = serde_json::to_string_pretty(value).expect("the document encodes");
    out.push('\n');
    out
}

/// The closed set of readers this corpus names in its index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reader {
    UsageRead,
    LineCost,
    RunBudgetState,
    RunBudget,
    InferenceError,
}

impl Reader {
    fn named(name: &str) -> Option<Self> {
        match name {
            "hv_contracts::run_receipt#UsageReadDocument" => Some(Self::UsageRead),
            "hv_contracts::run_receipt#LineCost" => Some(Self::LineCost),
            "hv_contracts::ports::inference#RunBudgetState" => Some(Self::RunBudgetState),
            "hv_contracts::ports::inference#RunBudget" => Some(Self::RunBudget),
            "hv_contracts::ports::inference#InferenceError" => Some(Self::InferenceError),
            _ => None,
        }
    }

    /// Decode with the real reader, then give the text its encoder writes.
    fn canonical(self, bytes: &[u8]) -> Result<String, String> {
        match self {
            Self::UsageRead => serde_json::from_slice::<UsageReadDocument>(bytes)
                .map(|document| text(&document))
                .map_err(|error| error.to_string()),
            Self::LineCost => serde_json::from_slice::<LineCost>(bytes)
                .map(|document| text(&document))
                .map_err(|error| error.to_string()),
            Self::RunBudgetState => serde_json::from_slice::<RunBudgetState>(bytes)
                .map(|document| text(&document))
                .map_err(|error| error.to_string()),
            Self::RunBudget => serde_json::from_slice::<RunBudget>(bytes)
                .map(|document| text(&document))
                .map_err(|error| error.to_string()),
            Self::InferenceError => serde_json::from_slice::<InferenceError>(bytes)
                .map(|document| text(&document))
                .map_err(|error| error.to_string()),
        }
    }
}

/// One file of the index.
struct Entry {
    row: String,
    case: String,
    file: String,
    reader: Reader,
    expect_ok: bool,
}

fn entries() -> Vec<Entry> {
    let path = root().join("index.json");
    let index = fs::read_to_string(&path).unwrap_or_else(|error| {
        panic!(
            "OBSERVED {}: {error}; EXPECTED the money fixture index",
            path.display()
        )
    });
    let index: Value = serde_json::from_str(&index).expect("the index is JSON");
    assert_eq!(index["schema"], SCHEMA, "the index names its schema");
    assert_eq!(
        index["root"], ROOT_IN_REPOSITORY,
        "the index names its root"
    );
    let mut out = Vec::new();
    for row in index["rows"].as_array().expect("the index has rows") {
        let id = row["id"].as_str().expect("a row has an id");
        for case in ["positive", "partial", "unknown", "refused"] {
            let cases = &row["cases"][case];
            let Some(list) = cases.as_array() else {
                assert!(
                    cases["not_applicable"].is_string(),
                    "OBSERVED {id}/{case}: {cases}; EXPECTED a list of files or a not_applicable reason"
                );
                continue;
            };
            for entry in list {
                let reader_name = entry["reader"].as_str().expect("an entry names its reader");
                let reader = Reader::named(reader_name).unwrap_or_else(|| {
                    panic!(
                        "OBSERVED reader {reader_name:?} in {id}/{case}; EXPECTED one of this corpus's readers"
                    )
                });
                let expect = entry["expect"]
                    .as_str()
                    .expect("an entry says what to expect");
                assert!(
                    matches!(expect, "ok" | "refused"),
                    "OBSERVED expect {expect:?} in {id}/{case}; EXPECTED ok or refused"
                );
                assert_eq!(
                    expect == "refused",
                    case == "refused",
                    "OBSERVED expect {expect:?} under {id}/{case}; EXPECTED refused files only under refused"
                );
                out.push(Entry {
                    row: id.to_owned(),
                    case: case.to_owned(),
                    file: entry["file"]
                        .as_str()
                        .expect("an entry names its file")
                        .to_owned(),
                    reader,
                    expect_ok: expect == "ok",
                });
            }
        }
    }
    out
}

fn json_files(base: &Path, directory: &Path, out: &mut BTreeSet<String>) {
    let Ok(read) = fs::read_dir(directory) else {
        return;
    };
    for entry in read.flatten() {
        let path = entry.path();
        if path.is_dir() {
            json_files(base, &path, out);
        } else if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            let relative = path
                .strip_prefix(base)
                .expect("a fixture stays under the root");
            out.insert(relative.to_string_lossy().replace('\\', "/"));
        }
    }
}

fn read(file: &str) -> Vec<u8> {
    let path = root().join(file);
    fs::read(&path).unwrap_or_else(|error| {
        panic!(
            "OBSERVED {}: {error}; EXPECTED the money fixture",
            path.display()
        )
    })
}

fn usage_read(file: &str) -> UsageReadDocument {
    serde_json::from_slice(&read(file))
        .unwrap_or_else(|error| panic!("OBSERVED {file}: {error}; EXPECTED a usage read document"))
}

fn line_cost(file: &str) -> LineCost {
    serde_json::from_slice(&read(file))
        .unwrap_or_else(|error| panic!("OBSERVED {file}: {error}; EXPECTED a line cost"))
}

fn budget_state(file: &str) -> RunBudgetState {
    serde_json::from_slice(&read(file))
        .unwrap_or_else(|error| panic!("OBSERVED {file}: {error}; EXPECTED the budget figures"))
}

/// What a client asks to draw "at least": the figures say so themselves.
/// While a call of the run has no known price, the money figures are a lower
/// bound of what the run cost (`RunBudgetState`'s own rule).
fn is_a_lower_bound(state: &RunBudgetState) -> bool {
    state.unpriced_calls != 0
}

#[test]
fn every_money_fixture_is_held_to_its_reader() {
    let entries = entries();
    let mut problems = Vec::new();
    let mut listed = BTreeSet::new();
    for entry in &entries {
        listed.insert(entry.file.clone());
        let name = format!("{}/{} {}", entry.row, entry.case, entry.file);
        let bytes = match fs::read(root().join(&entry.file)) {
            Ok(bytes) => bytes,
            Err(error) => {
                problems.push(format!("{name}: not readable ({error})"));
                continue;
            }
        };
        match (entry.reader.canonical(&bytes), entry.expect_ok) {
            (Ok(canonical), true) => {
                if canonical.as_bytes() != bytes.as_slice() {
                    problems.push(format!("{name}: the file is not what its encoder writes"));
                }
            }
            (Err(error), true) => problems.push(format!("{name}: refused by its reader: {error}")),
            (Ok(_), false) => {
                problems.push(format!("{name}: decoded, and the index says it is refused"));
            }
            (Err(_), false) => {}
        }
    }
    assert_eq!(
        listed.len(),
        entries.len(),
        "OBSERVED a file listed more than once in the index; EXPECTED each file once"
    );
    let mut on_disk = BTreeSet::new();
    json_files(&root(), &root(), &mut on_disk);
    on_disk.remove("index.json");
    for file in on_disk.difference(&listed) {
        problems.push(format!("{file}: under the root and not in the index"));
    }
    assert!(
        !entries.is_empty(),
        "OBSERVED an index with no file; EXPECTED the money corpus"
    );
    assert!(
        problems.is_empty(),
        "OBSERVED {} problem(s): {problems:#?}; EXPECTED every listed money fixture held to its reader",
        problems.len()
    );
    println!("money_fixture_files={}", entries.len());
}

#[test]
fn a_known_cost_and_an_unknown_cost_never_read_alike() {
    let known = usage_read("usage-read-known.json");
    let fact = known
        .facts
        .iter()
        .next()
        .expect("the known read holds one fact");
    let cost = fact.cost();
    assert_eq!(
        cost,
        line_cost("line-cost-settled.json"),
        "OBSERVED another line cost for the settled fact; EXPECTED the fixture the mapping wrote"
    );
    assert!(
        matches!(cost, LineCost::Settled { .. }) && cost.amount().is_some() && !cost.is_unknown(),
        "OBSERVED {cost:?}; EXPECTED a settled amount"
    );

    let mut cases = 1usize;
    for (read, line, reason) in [
        (
            "usage-read-unknown.json",
            "line-cost-unknown.json",
            "not_priced",
        ),
        (
            "usage-read-pending.json",
            "line-cost-pending-settlement.json",
            "pending_settlement",
        ),
    ] {
        let document = usage_read(read);
        let fact = document
            .facts
            .iter()
            .next()
            .expect("the read holds one fact");
        let cost = fact.cost();
        assert_eq!(
            cost,
            line_cost(line),
            "OBSERVED another line cost for {read}; EXPECTED the fixture the mapping wrote"
        );
        assert!(
            cost.is_unknown(),
            "OBSERVED {cost:?} for {read}; EXPECTED unknown"
        );
        assert_eq!(
            cost.amount(),
            None,
            "OBSERVED an amount for an unknown cost in {read}; EXPECTED none: unknown is never zero"
        );
        let wire = serde_json::to_value(cost).expect("the line cost encodes");
        assert_eq!(wire["reason"], reason, "OBSERVED {wire} for {read}");
        assert!(
            wire.get("micros").is_none(),
            "OBSERVED {wire}; EXPECTED no amount member on an unknown cost"
        );
        cases += 1;
    }
    println!("money_known_and_unknown_cases={cases}");
}

#[test]
fn an_incomplete_sum_reads_at_least_and_a_complete_one_does_not() {
    let incomplete = budget_state("run-budget-state-at-least.json");
    assert!(
        is_a_lower_bound(&incomplete),
        "OBSERVED {incomplete:?}; EXPECTED figures a client draws as at least"
    );
    let complete = budget_state("run-budget-state-complete.json");
    assert!(
        !is_a_lower_bound(&complete),
        "OBSERVED {complete:?}; EXPECTED figures a client draws as the whole sum"
    );
    println!("money_at_least_cases=2");
}

#[test]
fn an_unpriced_route_is_refused_by_the_commission_budget_word() {
    let budget: RunBudget = serde_json::from_slice(&read("run-budget-refuse-unpriced.json"))
        .unwrap_or_else(|error| panic!("OBSERVED {error}; EXPECTED the commission budget"));
    assert!(
        budget.unpriced == RunUnpriced::Refuse,
        "OBSERVED a budget that admits an unpriced route; EXPECTED refuse"
    );
    let refusal: InferenceError = serde_json::from_slice(&read("refusal-unpriced.json"))
        .unwrap_or_else(|error| panic!("OBSERVED {error}; EXPECTED the capacity refusal"));
    let wire = serde_json::to_value(&refusal).expect("the refusal encodes");
    assert_eq!(
        wire["capacity"]["cause"], "commission_budget",
        "OBSERVED {wire}"
    );
    assert_eq!(
        wire["capacity"]["detail"], COMMISSION_BUDGET_UNPRICED_DETAIL,
        "OBSERVED {wire}; EXPECTED the model service's word for a call whose model has no price"
    );
    assert!(
        matches!(
            refusal,
            InferenceError::Capacity {
                run_budget: Some(_),
                ..
            }
        ),
        "OBSERVED a refusal without its figures; EXPECTED the commission's figures beside it"
    );
    println!("money_refused_unpriced_cases=2");
}

fn usage_fact(settled: Value, list: Value, valuation: &str, settlement: &str) -> Value {
    json!({
        "fact_seq": 1,
        "operation_id": "01890a5d-ac96-774b-bcce-b302099a8057",
        "request_id": "01890a5d-ac96-774b-bcce-b302099a8058",
        "request_class": "main",
        "model": "claude-sonnet-4-6",
        "tokens": {
            "input_tokens": 1200,
            "output_tokens": 350,
            "cache_read_tokens": null,
            "cache_write_tokens": null,
            "reasoning_tokens": null
        },
        "settled_micros": settled,
        "list_micros": list,
        "valuation": valuation,
        "settlement": settlement,
        "catalog_revision": "0123456789abc",
        "capacity_basis": "api_key",
        "holder": null
    })
}

fn usage_read_seed(fact: Value) -> Value {
    json!({
        "usage_generation": 0,
        "facts_through": 1,
        "facts_scope": "local",
        "facts": [fact]
    })
}

/// Hold a seed to its real reader and give the text its encoder writes.
fn encoded(reader: Reader, seed: &Value) -> String {
    let bytes = serde_json::to_vec(seed).expect("the seed encodes");
    reader.canonical(&bytes).unwrap_or_else(|error| {
        panic!("OBSERVED the seed {seed} refused by its reader: {error}; EXPECTED a valid document")
    })
}

/// A document its reader must refuse, as the text written to a file.
fn refused(reader: Reader, document: &Value) -> String {
    let bytes = serde_json::to_vec(document).expect("the document encodes");
    assert!(
        reader.canonical(&bytes).is_err(),
        "OBSERVED {document} accepted by its reader; EXPECTED it refused whole"
    );
    text(document)
}

/// The corpus: every file's name and the text its record form writes, built
/// from the real decoders and encoders. The bless test writes it and the
/// equality test holds the committed files to it.
fn corpus() -> Vec<(&'static str, String)> {
    let mut files: Vec<(&'static str, String)> = Vec::new();

    let known = usage_read_seed(usage_fact(json!(1250), json!(1250), "list_price", "known"));
    let unknown = usage_read_seed(usage_fact(Value::Null, Value::Null, "unknown", "unknown"));
    let pending = usage_read_seed(usage_fact(Value::Null, Value::Null, "unknown", "pending"));
    for (read_file, line_file, seed) in [
        ("usage-read-known.json", "line-cost-settled.json", &known),
        (
            "usage-read-unknown.json",
            "line-cost-unknown.json",
            &unknown,
        ),
        (
            "usage-read-pending.json",
            "line-cost-pending-settlement.json",
            &pending,
        ),
    ] {
        files.push((read_file, encoded(Reader::UsageRead, seed)));
        let document: UsageReadDocument =
            serde_json::from_value(seed.clone()).expect("the seed is a usage read document");
        let fact = document
            .facts
            .iter()
            .next()
            .expect("the seed holds one fact");
        files.push((line_file, text(&fact.cost())));
    }

    // An unknown cost that also carries a zero amount. It keeps its reason, so
    // the amount member alone is what its reader refuses.
    let unknown_twin = serde_json::to_value(LineCost::Unknown {
        reason: UnknownReason::NotPriced,
    })
    .expect("the unknown line cost encodes");
    // The twin without the amount decodes: the amount is the one fault.
    let _ = encoded(Reader::LineCost, &unknown_twin);
    let mut zero_for_unknown = unknown_twin.clone();
    zero_for_unknown["micros"] = json!(0);
    files.push((
        "refused/line-cost-unknown-as-zero.json",
        refused(Reader::LineCost, &zero_for_unknown),
    ));
    let mut settled_absent = known.clone();
    settled_absent["facts"][0]
        .as_object_mut()
        .expect("the fact is an object")
        .remove("settled_micros");
    files.push((
        "refused/usage-read-settled-member-absent.json",
        refused(Reader::UsageRead, &settled_absent),
    ));

    let complete = json!({
        "ceiling_micro_usd": 5_000_000,
        "settled_micro_usd": 1250,
        "estimated_micro_usd": 0,
        "reserved_micro_usd": 0,
        "unpriced_calls": 0,
        "priced_calls": 1,
        "unpriced_unheld_calls": 0
    });
    let at_least = json!({
        "ceiling_micro_usd": 5_000_000,
        "settled_micro_usd": 1250,
        "estimated_micro_usd": 800,
        "reserved_micro_usd": 0,
        "unpriced_calls": 2,
        "priced_calls": 2,
        "unpriced_unheld_calls": 0
    });
    files.push((
        "run-budget-state-complete.json",
        encoded(Reader::RunBudgetState, &complete),
    ));
    files.push((
        "run-budget-state-at-least.json",
        encoded(Reader::RunBudgetState, &at_least),
    ));
    let mut unheld_over_unpriced = at_least.clone();
    unheld_over_unpriced["unpriced_unheld_calls"] = json!(3);
    files.push((
        "refused/run-budget-state-unheld-over-unpriced.json",
        refused(Reader::RunBudgetState, &unheld_over_unpriced),
    ));
    let mut member_absent = at_least.clone();
    member_absent
        .as_object_mut()
        .expect("the figures are an object")
        .remove("estimated_micro_usd");
    files.push((
        "refused/run-budget-state-member-absent.json",
        refused(Reader::RunBudgetState, &member_absent),
    ));

    let budget = json!({ "ceiling_micro_usd": 5_000_000, "unpriced": "refuse" });
    files.push((
        "run-budget-refuse-unpriced.json",
        encoded(Reader::RunBudget, &budget),
    ));
    let mut zero_ceiling = budget.clone();
    zero_ceiling["ceiling_micro_usd"] = json!(0);
    files.push((
        "refused/run-budget-zero-ceiling.json",
        refused(Reader::RunBudget, &zero_ceiling),
    ));
    // Throttle asks first whether an earlier call ended with no amount and no
    // hold (it then answers `commission_call_no_amount`); only a run with no
    // such call is refused by the word for a model with no price
    // (crates/throttle/src/native_inference/run_budget.rs). So the figures
    // beside this refusal carry no unheld call.
    assert_eq!(
        at_least["unpriced_unheld_calls"], 0,
        "OBSERVED {at_least}; EXPECTED no unheld call beside the unpriced refusal"
    );
    let refusal = json!({
        "capacity": {
            "cause": "commission_budget",
            "scope": "person",
            "retry_after_ms": null,
            "detail": COMMISSION_BUDGET_UNPRICED_DETAIL,
            "run_budget": at_least
        }
    });
    files.push((
        "refusal-unpriced.json",
        encoded(Reader::InferenceError, &refusal),
    ));

    files
}

/// Writes the corpus, only inside a managed job that asks for it. It never
/// writes into the source tree.
#[test]
fn bless_money_fixtures_into_the_artifact_folder() {
    let (Some(_), Some(artifacts)) = (
        std::env::var_os("HV_BLESS_MONEY_FIXTURES"),
        std::env::var_os("BUILD_ARTIFACT_DIR"),
    ) else {
        println!("money_fixtures_bless=off");
        return;
    };
    let files = corpus();
    let out = PathBuf::from(artifacts).join("money-fixtures");
    fs::create_dir_all(out.join("refused")).expect("the artifact folder is writable");
    for (file, body) in &files {
        fs::write(out.join(file), body).unwrap_or_else(|error| panic!("{file}: {error}"));
    }
    println!("money_fixtures_blessed={}", files.len());
}

/// The committed files are exactly what the record forms write for this
/// corpus. A file edited by hand, or left behind when a seed changes, fails
/// here by name even when it is still a valid document of its form.
#[test]
fn every_money_fixture_is_what_its_record_form_writes() {
    let files = corpus();
    let mut problems = Vec::new();
    for (file, body) in &files {
        match fs::read_to_string(root().join(file)) {
            Ok(on_disk) if on_disk == *body => {}
            Ok(_) => problems.push(format!("{file}: differs from what its record form writes")),
            Err(error) => problems.push(format!("{file}: not readable ({error})")),
        }
    }
    let written: BTreeSet<String> = files.iter().map(|(file, _)| (*file).to_owned()).collect();
    let listed: BTreeSet<String> = entries().into_iter().map(|entry| entry.file).collect();
    assert_eq!(
        written, listed,
        "OBSERVED an index that lists other files than the corpus writes; EXPECTED the same set"
    );
    assert!(
        problems.is_empty(),
        "OBSERVED {} problem(s): {problems:#?}; EXPECTED every committed money fixture to be what its record form writes",
        problems.len()
    );
    println!("money_fixture_files_equal_to_the_corpus={}", files.len());
}
