#![cfg(feature = "conformance")]

use hv_contracts::eval::Outcome;
use hv_contracts::graph::fact::{GraphFact, Sequence};
use hv_contracts::graph::feed::conformance::{Harness, MemFactFeed, run};
use hv_contracts::graph::feed::{FactFeed, FeedError, SnapshotCursor, SnapshotPage};
use hv_contracts::ident::{BoundedVec, Revision};
use hv_contracts::ports::store::{OutboxCursor, OutboxPage, StoreError};

#[test]
fn reference_passes_in_frozen_case_order() {
    let report = run(|| Ok(MemFactFeed::default()));
    assert_eq!(
        report.cases.each_ref().map(|case| case.name),
        [
            "tail-order",
            "paging-continuity",
            "idempotent-fact-id",
            "body-matches-fact-id",
            "retention-floor",
            "incarnation-change",
            "snapshot-then-tail",
            "identity-stable",
            "bounds-refused",
        ]
    );
    for case in &report.cases {
        println!("c3 {} {:?}", case.name, case.outcome);
    }
    assert!(report.passed(), "{report:#?}");
}

struct DroppingFeed(MemFactFeed);

impl FactFeed for DroppingFeed {
    fn read(&self, after: Option<&OutboxCursor>, limit: u32) -> Result<OutboxPage, FeedError> {
        let mut page = self.0.read(after, limit)?;
        // Keep a valid envelope and advance past the missing fact. A checker
        // that only validates page shape will miss this production failure.
        if limit == 2 && page.facts.len() == 2 {
            page.facts = BoundedVec::new(page.facts[1..].to_vec()).unwrap();
        }
        Ok(page)
    }

    fn snapshot(
        &self,
        after: Option<&SnapshotCursor>,
        limit: u32,
    ) -> Result<SnapshotPage, FeedError> {
        self.0.snapshot(after, limit)
    }
}

impl Harness for DroppingFeed {
    type Feed = Self;
    fn feed(&self) -> &Self {
        self
    }
    fn fixture(&self, record: u32, sequence: Sequence) -> GraphFact {
        self.0.fixture(record, sequence)
    }
    fn append(&mut self, fact: &GraphFact) -> Result<(), StoreError> {
        self.0.append(fact)
    }
    fn prune(&mut self, floor: &OutboxCursor) -> Result<(), StoreError> {
        self.0.prune(floor)
    }
    fn restore(&mut self) -> Result<(), StoreError> {
        self.0.restore()
    }
}

#[test]
fn sabotage_detects_a_gap_in_otherwise_valid_pages() {
    let report = run(|| Ok(DroppingFeed(MemFactFeed::default())));
    let paging = report
        .cases
        .iter()
        .find(|case| case.name == "paging-continuity")
        .unwrap();
    assert_eq!(paging.outcome, Outcome::Fail, "{report:#?}");
    assert_eq!(
        paging.detail.as_ref().unwrap().as_str(),
        "paging lost, reordered, or changed a committed fact"
    );
    println!(
        "c3 sabotage {} {:?}: {}",
        paging.name,
        paging.outcome,
        paging.detail.as_ref().unwrap()
    );
    assert_eq!(
        report.cases[8].outcome,
        Outcome::Pass,
        "later cases still execute"
    );
}

#[test]
fn pruning_and_restore_preserve_idempotency_and_current_records() {
    let mut feed = MemFactFeed::default();
    let fact = feed.fixture(1, Sequence::Revision(Revision(1)));
    feed.append(&fact).unwrap();
    let floor = feed.read(None, 1).unwrap().head;
    feed.prune(&floor).unwrap();
    feed.append(&fact).unwrap();
    assert!(feed.read(None, 1).unwrap().facts.is_empty());
    feed.restore().unwrap();
    feed.append(&fact).unwrap();
    assert!(feed.read(None, 1).unwrap().facts.is_empty());
    let page = feed.snapshot(None, 1).unwrap();
    assert!(page.complete);
    assert_eq!(page.facts[0].fact_id, fact.fact_id);
}

#[test]
fn factory_errors_are_reported_for_every_case() {
    let report = run::<MemFactFeed>(|| {
        Err(StoreError::Unavailable {
            reason: "fixture unavailable".into(),
        })
    });
    assert!(!report.passed());
    assert!(
        report
            .cases
            .iter()
            .all(|case| case.outcome == Outcome::Error)
    );
}
