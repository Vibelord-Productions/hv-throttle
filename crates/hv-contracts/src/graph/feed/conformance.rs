//! Qualification shared by every producer feed: the service store outbox,
//! Throttle, the Lanes host, Reactor, and the Rocket! session journal.
//! Every producer must pass this suite before it claims GraphLake coverage.
//!
//! Enable `hv-contracts/conformance` in the adapter's test dependencies.
//! Implement [`Harness`](crate::graph::feed::conformance::Harness) over the real producer and call [`run`](crate::graph::feed::conformance::run) with a
//! factory that creates an isolated, empty store for each case. Fixtures use
//! the producer's own vocabulary; append must commit through its real write
//! path. Prune and restore must exercise its real retention and recovery paths.
//! The report preserves [`CASE_NAMES`](crate::graph::feed::conformance::CASE_NAMES) order and uses the existing [`Outcome`](crate::eval::Outcome).
//! A failed case does not prevent later cases from running.
//!
//! [`MemFactFeed`](crate::graph::feed::conformance::MemFactFeed) is a pure, bounded reference, not durable storage. It keeps
//! authoritative records separately from the prunable tail. A snapshot freezes
//! those records and a tail read point; interleaved writes remain in the tail.
//! Production adapters still need their own crash and installed-path tests.
//!
//! Every page of one snapshot reports the same read point (`resume_after`
//! and store), taken when the snapshot starts, never the moving tail head.
//! An exporter store (SPEC-GL's post-commit exporter) advances its source
//! position past a source record that maps to no fact, so it never rereads
//! it; that advance takes no feed position and is never a gap.
//!
//! ```
//! use hv_contracts::graph::feed::conformance::{run, MemFactFeed};
//! let report = run(|| Ok(MemFactFeed::default()));
//! assert!(report.passed(), "{report:?}");
//! ```

use std::collections::HashSet;

use super::{FactFeed, FeedError, SnapshotPage, check_tail};
use crate::eval::Outcome;
use crate::graph::fact::{GraphFact, ObservedFact, Sequence, encode};
use crate::ident::{Revision, ShortText};
use crate::ports::store::{
    OUTBOX_PAGE_MAX_FACTS, OutboxCursor, OutboxFact, OutboxPage, StoreError,
};

mod memory;
pub use memory::MemFactFeed;

/// Frozen case names, in execution and report order.
pub const CASE_NAMES: [&str; 9] = [
    "tail-order",
    "paging-continuity",
    "idempotent-fact-id",
    "body-matches-fact-id",
    "retention-floor",
    "incarnation-change",
    "snapshot-then-tail",
    "identity-stable",
    "bounds-refused",
];

/// The producer hooks needed to exercise a real feed without transport code.
pub trait Harness {
    /// The producer's feed implementation.
    type Feed: FactFeed + ?Sized;

    /// Return the feed for this isolated store.
    fn feed(&self) -> &Self::Feed;

    /// Build a valid fact in this producer's vocabulary. Equal arguments give
    /// identical bodies. Different record numbers name different subjects.
    /// Revisions describe live mutable records; occurrences are retained
    /// immutable observations. The suite asks for both: `snapshot-then-tail`
    /// needs `Sequence::Occurrence` fixtures, so build one of the producer's
    /// own occurrence kinds for them. The suite uses record numbers 1
    /// through 20.
    fn fixture(&self, record: u32, sequence: Sequence) -> GraphFact;

    /// Commit this fact's kind, subject, sequence and canonical body together
    /// with the authoritative record. Identical retries succeed without a new
    /// tail entry; a different body for the same id returns `FactConflict`.
    fn append(&mut self, fact: &GraphFact) -> Result<(), StoreError>;

    /// Release and prune through `floor`, retaining every fact after it.
    /// Authoritative records and immutable observations remain available.
    fn prune(&mut self, floor: &OutboxCursor) -> Result<(), StoreError>;

    /// Restore the authoritative records into a new incarnation of the same
    /// store: the same store id and the same `creation`, a moved-on
    /// incarnation, and an owner epoch that never decreases. Only a recreate
    /// mints a new `creation`.
    fn restore(&mut self) -> Result<(), StoreError>;
}

/// One named case's result. This is test evidence, not a wire contract.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Case {
    /// The frozen name from [`CASE_NAMES`].
    pub name: &'static str,
    /// The existing verification vocabulary; setup errors use `Error`.
    pub outcome: Outcome,
    /// The first failed check, bounded for display.
    pub detail: Option<ShortText>,
}

/// All nine cases, including failures, in their frozen order.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    /// One result per case; no case is skipped.
    pub cases: [Case; 9],
}

impl Report {
    /// Whether every case passed.
    pub fn passed(&self) -> bool {
        self.cases.iter().all(|case| case.outcome == Outcome::Pass)
    }
}

type Check = Result<(), &'static str>;

/// Run the suite with a fresh, empty harness for each case.
pub fn run<H: Harness>(mut factory: impl FnMut() -> Result<H, StoreError>) -> Report {
    let checks: [fn(&mut H) -> Check; 9] = [
        tail_order,
        paging_continuity,
        idempotent_fact_id,
        body_matches_fact_id,
        retention_floor,
        incarnation_change,
        snapshot_then_tail,
        identity_stable,
        bounds_refused,
    ];
    Report {
        cases: std::array::from_fn(|index| {
            let (outcome, detail) = match factory() {
                Err(_) => (Outcome::Error, Some("the harness factory failed")),
                Ok(mut harness) => match checks[index](&mut harness) {
                    Ok(()) => (Outcome::Pass, None),
                    Err(detail) => (Outcome::Fail, Some(detail)),
                },
            };
            Case {
                name: CASE_NAMES[index],
                outcome,
                detail: detail.map(|text| ShortText::new(text).expect("bounded suite diagnostic")),
            }
        }),
    }
}

fn require(condition: bool, detail: &'static str) -> Check {
    if condition { Ok(()) } else { Err(detail) }
}

fn append<H: Harness>(
    h: &mut H,
    record: u32,
    sequence: Sequence,
) -> Result<GraphFact, &'static str> {
    let fact = h.fixture(record, sequence);
    require(
        fact.sequence == sequence,
        "fixture changed the requested sequence",
    )?;
    require(
        fact.check().is_ok() && fact.validate().is_valid(),
        "fixture is not a valid graph fact",
    )?;
    h.append(&fact).map_err(|_| "committing a fixture failed")?;
    Ok(fact)
}

fn seed<H: Harness>(h: &mut H) -> Result<Vec<GraphFact>, &'static str> {
    [8, 2, 7, 1, 6, 3, 5]
        .into_iter()
        .map(|record| append(h, record, Sequence::Revision(Revision(1))))
        .collect()
}

fn read<H: Harness>(
    h: &H,
    after: Option<&OutboxCursor>,
    limit: u32,
) -> Result<OutboxPage, &'static str> {
    let page = h
        .feed()
        .read(after, limit)
        .map_err(|_| "tail read failed")?;
    check_tail(&page, limit).map_err(|_| "tail page is inconsistent")?;
    Ok(page)
}

fn observed(
    facts: &[OutboxFact],
    store: &crate::ports::store::StoreIdentity,
) -> Result<Vec<GraphFact>, &'static str> {
    facts
        .iter()
        .map(|fact| {
            ObservedFact::from_outbox(fact, store, 1)
                .map(|observed| observed.fact)
                .map_err(|_| "body is not canonical or does not match fact_id")
        })
        .collect()
}

fn tail<H: Harness>(
    h: &H,
    after: Option<&OutboxCursor>,
    limit: u32,
) -> Result<Vec<GraphFact>, &'static str> {
    let mut cursor = after.cloned();
    let mut facts = Vec::new();
    let mut seen = HashSet::new();
    let mut identity = None;
    // Work bound, not a time bound. Every fixture fits within these pages.
    for _ in 0..64 {
        let page = read(h, cursor.as_ref(), limit)?;
        require(
            !page.resync_required,
            "unexpected resync during tail paging",
        )?;
        if let Some(previous) = &identity {
            require(
                previous == &page.store,
                "identity changed during tail paging",
            )?;
        }
        identity = Some(page.store.clone());
        for fact in observed(&page.facts, &page.store)? {
            require(
                seen.insert(fact.fact_id.clone()),
                "duplicate fact across tail pages",
            )?;
            facts.push(fact);
        }
        if page.next == page.head {
            let empty = read(h, Some(&page.next), limit)?;
            require(
                !empty.resync_required
                    && empty.facts.is_empty()
                    && empty.next == empty.head
                    && empty.next == page.next,
                "reading at the head did not return a stable empty page",
            )?;
            return Ok(facts);
        }
        require(
            !page.facts.is_empty() && cursor.as_ref() != Some(&page.next),
            "tail paging made no progress",
        )?;
        cursor = Some(page.next);
    }
    Err("tail exceeded the suite's page bound")
}

fn tail_order<H: Harness>(h: &mut H) -> Check {
    let empty = read(h, None, 1)?;
    require(
        empty.facts.is_empty() && empty.next == empty.head && !empty.resync_required,
        "new feed is not empty at its head",
    )?;
    let expected = seed(h)?;
    let page = read(h, Some(&empty.next), 2)?;
    require(
        page.next != empty.next && page.next != page.head,
        "next did not advance toward the head",
    )?;
    require(
        observed(&page.facts, &page.store)? == expected[..2],
        "tail is not in commit order",
    )?;
    require(
        tail(h, Some(&empty.next), 2)? == expected,
        "tail differs from committed facts",
    )
}

fn paging_continuity<H: Harness>(h: &mut H) -> Check {
    let expected = seed(h)?;
    for limit in [1, 2, 3] {
        require(
            tail(h, None, limit)? == expected,
            "paging lost, reordered, or changed a committed fact",
        )?;
    }
    Ok(())
}

fn idempotent_fact_id<H: Harness>(h: &mut H) -> Check {
    let fact = append(h, 1, Sequence::Revision(Revision(1)))?;
    let head = read(h, None, 1)?.head;
    h.append(&fact)
        .map_err(|_| "identical fact retry was refused")?;
    let mut changed = fact.clone();
    changed.source_at_unix_ms ^= 1;
    require(
        matches!(h.append(&changed), Err(StoreError::FactConflict { fact_id }) if fact_id == fact.fact_id),
        "different body for the same fact_id was not refused as FactConflict",
    )?;
    require(
        read(h, None, 1)?.head == head,
        "retry or refused conflict advanced the head",
    )?;
    require(
        tail(h, None, 1)? == [fact],
        "retry duplicated or replaced a fact",
    )
}

fn body_matches_fact_id<H: Harness>(h: &mut H) -> Check {
    let expected = seed(h)?;
    require(
        tail(h, None, 2)? == expected,
        "observed bodies differ from committed bodies",
    )?;
    let snapshot = h
        .feed()
        .snapshot(None, 32)
        .map_err(|_| "snapshot read failed")?;
    snapshot
        .check(32)
        .map_err(|_| "snapshot page is inconsistent")?;
    let actual = observed(&snapshot.facts, &snapshot.store)?;
    same_facts(&actual, &expected)
}

fn retention_floor<H: Harness>(h: &mut H) -> Check {
    let start = read(h, None, 1)?.next;
    let expected = seed(h)?;
    let floor = read(h, None, 3)?.next;
    h.prune(&floor).map_err(|_| "pruning failed")?;
    let page = read(h, Some(&start), 2)?;
    require(
        page.resync_required && page.facts.is_empty() && page.next == floor,
        "expired cursor did not resync at the retained floor",
    )?;
    require(
        tail(h, Some(&floor), 2)? == expected[3..],
        "pruning lost retained facts",
    )?;
    require(
        tail(h, None, 2)? == expected[3..],
        "None did not start at the retained floor",
    )
}

fn incarnation_change<H: Harness>(h: &mut H) -> Check {
    seed(h)?;
    let old = read(h, None, 1)?;
    let snapshot = h
        .feed()
        .snapshot(None, 1)
        .map_err(|_| "snapshot read failed")?;
    let next = snapshot
        .next
        .ok_or("snapshot completed before all fixture records")?;
    h.restore().map_err(|_| "restore failed")?;
    let page = read(h, Some(&old.next), 1)?;
    require(
        page.resync_required && page.facts.is_empty(),
        "old incarnation cursor did not resync",
    )?;
    require(
        page.store.store_id == old.store.store_id
            && page.store.incarnation != old.store.incarnation
            && page.store.owner_epoch >= old.store.owner_epoch,
        "restore did not preserve store identity and advance incarnation",
    )?;
    require(
        matches!(
            h.feed().snapshot(Some(&next), 1),
            Err(FeedError::SnapshotRestart)
        ),
        "old snapshot cursor did not require restart",
    )
}

fn same_facts(actual: &[GraphFact], expected: &[GraphFact]) -> Check {
    require(
        actual.len() == expected.len() && expected.iter().all(|fact| actual.contains(fact)),
        "snapshot facts differ from current authoritative records",
    )
}

fn snapshot_page(page: &SnapshotPage, limit: u32) -> Result<Vec<GraphFact>, &'static str> {
    page.check(limit)
        .map_err(|_| "snapshot page is inconsistent")?;
    observed(&page.facts, &page.store)
}

fn snapshot_then_tail<H: Harness>(h: &mut H) -> Check {
    append(h, 1, Sequence::Revision(Revision(1)))?;
    let b = append(h, 2, Sequence::Revision(Revision(1)))?;
    let c = append(h, 3, Sequence::Revision(Revision(1)))?;
    let a2 = append(h, 1, Sequence::Revision(Revision(2)))?;
    let o1 = append(h, 20, Sequence::Occurrence(1))?;
    let o2 = append(h, 20, Sequence::Occurrence(2))?;
    let head = read(h, None, 1)?.head;
    h.prune(&head)
        .map_err(|_| "pruning before snapshot failed")?;
    let first = h
        .feed()
        .snapshot(None, 1)
        .map_err(|_| "snapshot start failed")?;
    require(
        !first.complete && first.resume_after == head,
        "snapshot did not start at the captured head",
    )?;
    let mut snapshot = snapshot_page(&first, 1)?;
    let mut next = first.next.clone();
    let a3 = append(h, 1, Sequence::Revision(Revision(3)))?;
    let d = append(h, 4, Sequence::Revision(Revision(1)))?;
    for _ in 0..64 {
        let Some(cursor) = next.as_ref() else { break };
        let page = h
            .feed()
            .snapshot(Some(cursor), 1)
            .map_err(|_| "snapshot continuation failed")?;
        require(
            page.resume_after == first.resume_after && page.store == first.store,
            "snapshot read point changed across pages",
        )?;
        require(
            page.next.as_ref() != Some(cursor),
            "snapshot paging made no progress",
        )?;
        require(
            page.facts.iter().all(|fact| {
                first
                    .facts
                    .first()
                    .is_none_or(|initial| fact.commit == initial.commit)
            }),
            "snapshot facts have different read-point commits",
        )?;
        snapshot.extend(snapshot_page(&page, 1)?);
        next = page.next;
    }
    require(next.is_none(), "snapshot never completed")?;
    same_facts(
        &snapshot,
        &[a2, b.clone(), c.clone(), o1.clone(), o2.clone()],
    )?;
    let e = append(h, 5, Sequence::Revision(Revision(1)))?;
    let following = tail(h, Some(&first.resume_after), 1)?;
    require(
        following == [a3.clone(), d.clone(), e.clone()],
        "tail lost a commit made during or after snapshot",
    )?;
    // Replay both sources through a fact-id set, as a projector does. A retry
    // must preserve bodies and leave the set unchanged.
    let mut projected = Vec::new();
    for fact in snapshot
        .iter()
        .chain(following.iter())
        .chain(snapshot.iter())
        .chain(tail(h, Some(&first.resume_after), 2)?.iter())
    {
        if let Some(previous) = projected
            .iter()
            .find(|previous: &&GraphFact| previous.fact_id == fact.fact_id)
        {
            require(previous == fact, "replayed fact_id changed its body")?;
        } else {
            projected.push(fact.clone());
        }
    }
    require(
        projected.len() == snapshot.len() + following.len(),
        "replay did not deduplicate by fact_id",
    )?;
    for current in [a3, b, c, d, e, o1, o2] {
        require(
            projected.contains(&current),
            "snapshot plus tail lost current state",
        )?;
    }
    Ok(())
}

fn identity_stable<H: Harness>(h: &mut H) -> Check {
    let initial = read(h, None, 1)?.store;
    let mut epoch = initial.owner_epoch;
    for record in 1..=3 {
        append(h, record, Sequence::Revision(Revision(1)))?;
        let tail = read(h, None, 1)?;
        let snapshot = h
            .feed()
            .snapshot(None, 1)
            .map_err(|_| "snapshot read failed")?;
        for identity in [tail.store, snapshot.store] {
            require(
                identity.store_id == initial.store_id
                    && identity.incarnation == initial.incarnation
                    && identity.owner_epoch >= epoch,
                "store identity changed or owner_epoch decreased",
            )?;
            epoch = identity.owner_epoch;
        }
    }
    Ok(())
}

fn bounds_refused<H: Harness>(h: &mut H) -> Check {
    for limit in [0, OUTBOX_PAGE_MAX_FACTS as u32 + 1] {
        require(
            matches!(h.feed().read(None, limit), Err(FeedError::InvalidLimit { limit: refused }) if refused == limit),
            "tail did not return typed InvalidLimit",
        )?;
        require(
            matches!(h.feed().snapshot(None, limit), Err(FeedError::InvalidLimit { limit: refused }) if refused == limit),
            "snapshot did not return typed InvalidLimit",
        )?;
    }
    read(h, None, OUTBOX_PAGE_MAX_FACTS as u32)?;
    h.feed()
        .snapshot(None, OUTBOX_PAGE_MAX_FACTS as u32)
        .map_err(|_| "maximum legal snapshot limit was refused")?;
    Ok(())
}
