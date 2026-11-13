//! The GraphStore conformance suite against the in-memory backend, in the
//! crate that holds both since C2 (BEY-7715). Every case must pass; the case
//! names and their order are frozen, and the PostgreSQL store runs the same
//! cases (`crates/throttle-platform/tests/pg_observatory_graph.rs`).
#![cfg(feature = "conformance")]

use hv_contracts::graph::store::conformance::{self, CASES, CaseOutcome};
use hv_contracts::graph::store::mem::MemGraphStore;

#[test]
fn mem_graph_store_passes_every_conformance_case() {
    let mut store = MemGraphStore::new();
    let report = conformance::run(&mut store);
    assert_eq!(report.results.len(), CASES.len());
    for (result, case) in report.results.iter().zip(CASES) {
        assert_eq!(
            result.name, case.name,
            "the cases run in their frozen order"
        );
        assert_eq!(
            result.outcome,
            CaseOutcome::Passed,
            "case {} failed",
            case.name
        );
    }
}
