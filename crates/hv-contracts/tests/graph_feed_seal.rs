//! The `FactFeed` port and the `ProjectionSeal` (`hv-contracts::graph::feed`
//! and `seal`, L23, HV-47): the tail reuses the store port's outbox page,
//! a resync names the owner's floor as its `next`, snapshot pages refuse
//! what contradicts them, snapshot facts keep the tail's `fact_id` and body,
//! the module documents that a snapshot is generated from records and is
//! not an outbox replay, and a seal tells a complete snapshot from a tail
//! read through a cursor and refuses a forged digest.

mod graph_fixtures;

use std::cmp::Ordering;
use std::fs;
use std::path::Path;

use graph_fixtures::*;
use hv_contracts::graph::fact::{
    FEED_GAP_FAMILIES_MAX, FactSource, GRAPH_FACT_MAX_BYTES, ObservedFact,
};
use hv_contracts::graph::feed::*;
use hv_contracts::graph::read::{CoverageGap, CoverageState, SourceCoverage};
use hv_contracts::graph::seal::*;
use hv_contracts::graph::vocab::{Authority, FactKind, GRAPH_VOCAB_REVISION, RecordFamily};
use hv_contracts::ident::{BoundError, BoundedVec, Generation, Revision};
use hv_contracts::model::WireEnum;
use hv_contracts::ports::store::{
    Generation as StoreGeneration, OUTBOX_CURSOR_MAX_BYTES, OUTBOX_PAGE_MAX_FACTS, OutboxCursor,
    OutboxFact, OutboxPage, OwnerEpoch,
};

type Facts = BoundedVec<OutboxFact, OUTBOX_PAGE_MAX_FACTS>;

fn bounded(facts: Vec<OutboxFact>) -> Facts {
    BoundedVec::new(facts).expect("a page of facts")
}

/// `facts` with fact `index` changed by `change`.
fn edited(facts: &Facts, index: usize, change: impl FnOnce(&mut OutboxFact)) -> Facts {
    let mut facts = facts.clone().into_inner();
    change(&mut facts[index]);
    bounded(facts)
}

fn tail_page() -> OutboxPage {
    OutboxPage {
        facts: bounded(vec![
            outbox(&fact(FactKind::WorkCommissionAdmitted), "000041"),
            outbox(&fact(FactKind::WorkRunAttemptStarted), "000042"),
        ]),
        next: cursor("000042"),
        head: cursor("000050"),
        store: store(),
        resync_required: false,
    }
}

fn snapshot_page(complete: bool) -> SnapshotPage {
    SnapshotPage {
        facts: bounded(vec![
            outbox(&fact(FactKind::WorkCommissionAdmitted), "000050"),
            outbox(&fact(FactKind::PrincipalUpdated), "000050"),
        ]),
        next: if complete {
            None
        } else {
            Some(SnapshotCursor::new("snap-page-2").unwrap())
        },
        complete,
        resume_after: cursor("000050"),
        store: store(),
    }
}

/// The module docs of `src/graph/<file>`, one line, whitespace collapsed.
fn module_docs(file: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/graph")
        .join(file);
    let text = fs::read_to_string(path).expect("the module source");
    let docs: Vec<&str> = text
        .lines()
        .filter_map(|line| line.strip_prefix("//!"))
        .collect();
    docs.join(" ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

// ------------------------------------------------------------ the tail

#[test]
fn a_tail_page_is_consistent_or_refused() {
    let page = tail_page();
    assert_eq!(check_tail(&page, 10), Ok(()));
    assert!(!tail_at_head(&page));
    assert!(check_tail(&page, 1).is_err(), "more facts than the limit");

    let mut wrong = tail_page();
    wrong.next = cursor("000041");
    assert!(
        check_tail(&wrong, 10).is_err(),
        "next is not the last cursor"
    );

    let mut wrong = tail_page();
    wrong.facts = edited(&wrong.facts, 0, |fact| {
        fact.body = vec![b' '; GRAPH_FACT_MAX_BYTES + 1]
    });
    assert!(check_tail(&wrong, 10).is_err(), "a body over the bound");

    // Every fact reads as its typed body at its cursor in the page's store.
    for outbox_fact in &page.facts {
        let observed = ObservedFact::from_outbox(outbox_fact, &page.store, T0).unwrap();
        assert_eq!(observed.source.cursor, outbox_fact.cursor);
        assert!(observed.fact.validate().is_valid());
    }

    // A quiet source at its head is covered, not empty.
    let quiet = OutboxPage {
        facts: BoundedVec::empty(),
        next: cursor("000050"),
        head: cursor("000050"),
        store: store(),
        resync_required: false,
    };
    assert_eq!(check_tail(&quiet, 10), Ok(()));
    assert!(tail_at_head(&quiet));
}

#[test]
fn a_resync_names_the_floor_and_carries_nothing() {
    let resync = OutboxPage {
        facts: BoundedVec::empty(),
        next: cursor("000030"),
        head: cursor("000050"),
        store: store(),
        resync_required: true,
    };
    assert_eq!(check_tail(&resync, 10), Ok(()));
    assert!(!tail_at_head(&resync));
    let mut at_head = resync.clone();
    at_head.next = at_head.head.clone();
    assert!(!tail_at_head(&at_head), "a resync is never at the head");

    let mut wrong = tail_page();
    wrong.resync_required = true;
    assert!(check_tail(&wrong, 10).is_err(), "a resync with facts");

    let json = serde_json::to_string(&resync).unwrap();
    assert!(json.contains(r#""next":"000030""#), "{json}");
    assert_eq!(serde_json::from_str::<OutboxPage>(&json).unwrap(), resync);
}

// ------------------------------------------------------------ the snapshot

#[test]
fn a_snapshot_page_is_consistent_or_refused() {
    assert_eq!(snapshot_page(false).check(10), Ok(()));
    assert_eq!(snapshot_page(true).check(10), Ok(()));
    assert!(snapshot_page(true).check(1).is_err(), "over the limit");

    let mut page = snapshot_page(true);
    page.next = Some(SnapshotCursor::new("more").unwrap());
    assert!(page.check(10).is_err(), "complete with a next position");
    let mut page = snapshot_page(false);
    page.next = None;
    assert!(page.check(10).is_err(), "incomplete without a next");

    let mut page = snapshot_page(true);
    page.facts = edited(&page.facts, 1, |fact| fact.cursor = cursor("000049"));
    assert!(
        page.check(10).is_err(),
        "a snapshot fact off the read point"
    );

    let mut page = snapshot_page(true);
    page.facts = edited(&page.facts, 0, |fact| {
        fact.body = vec![b' '; GRAPH_FACT_MAX_BYTES + 1]
    });
    assert!(page.check(10).is_err(), "a body over the bound");

    // An empty snapshot is complete and still names its read point.
    let empty = SnapshotPage {
        facts: BoundedVec::empty(),
        next: None,
        complete: true,
        resume_after: cursor("000000"),
        store: store(),
    };
    assert_eq!(empty.check(10), Ok(()));

    let page = snapshot_page(false);
    let json = serde_json::to_string(&page).unwrap();
    assert!(json.contains(r#""next":"snap-page-2""#), "{json}");
    assert!(json.contains(r#""resume_after":"000050""#), "{json}");
    assert_eq!(serde_json::from_str::<SnapshotPage>(&json).unwrap(), page);
    let mut value: serde_json::Value = serde_json::from_str(&json).unwrap();
    value.as_object_mut().unwrap().remove("next");
    assert!(
        serde_json::from_value::<SnapshotPage>(value).is_err(),
        "next is always present"
    );
}

#[test]
fn snapshot_facts_keep_the_tail_fact_id_and_body() {
    let tail = tail_page();
    let snapshot = snapshot_page(true);
    assert_ne!(tail.facts[0].cursor, snapshot.facts[0].cursor);
    assert_eq!(
        tail.facts[0].fact_id, snapshot.facts[0].fact_id,
        "a replay is idempotent"
    );
    assert_eq!(
        tail.facts[0].body, snapshot.facts[0].body,
        "one fact_id has one body"
    );
}

#[test]
fn a_snapshot_cursor_is_bounded() {
    assert!(SnapshotCursor::new(&"s".repeat(OUTBOX_CURSOR_MAX_BYTES)).is_ok());
    assert_eq!(
        SnapshotCursor::new(&"s".repeat(OUTBOX_CURSOR_MAX_BYTES + 1)),
        Err(BoundError::TooLong {
            max: 1024,
            len: 1025
        })
    );
    assert_eq!(SnapshotCursor::new(""), Err(BoundError::Empty));
    let over = format!("\"{}\"", "s".repeat(OUTBOX_CURSOR_MAX_BYTES + 1));
    assert!(serde_json::from_str::<SnapshotCursor>(&over).is_err());
    assert_eq!(SnapshotCursor::new("p-1").unwrap().as_str(), "p-1");
}

/// A feed that is not `StorePort`-backed, over one fact, to show the port is
/// object-safe, needs no runtime and uses the store port's types.
struct OneFact;

impl FactFeed for OneFact {
    fn read(&self, after: Option<&OutboxCursor>, _limit: u32) -> Result<OutboxPage, FeedError> {
        let head = cursor("000001");
        let facts = match after {
            None => bounded(vec![outbox(&fact(FactKind::PrincipalCreated), "000001")]),
            Some(_) => BoundedVec::empty(),
        };
        Ok(OutboxPage {
            facts,
            next: head.clone(),
            head,
            store: store(),
            resync_required: false,
        })
    }

    fn snapshot(
        &self,
        _after: Option<&SnapshotCursor>,
        _limit: u32,
    ) -> Result<SnapshotPage, FeedError> {
        Ok(SnapshotPage {
            facts: bounded(vec![outbox(&fact(FactKind::PrincipalCreated), "000001")]),
            next: None,
            complete: true,
            resume_after: cursor("000001"),
            store: store(),
        })
    }
}

#[test]
fn a_rebuild_snapshots_then_resumes_the_tail() {
    let feed: &dyn FactFeed = &OneFact;
    let snapshot = feed.snapshot(None, 100).unwrap();
    assert_eq!(snapshot.check(100), Ok(()));
    assert!(snapshot.complete);
    let tail = feed.read(Some(&snapshot.resume_after), 100).unwrap();
    assert_eq!(check_tail(&tail, 100), Ok(()));
    assert!(tail.facts.is_empty());
    assert!(tail_at_head(&tail));
    let first = feed.read(None, 100).unwrap();
    assert_eq!(first.facts[0].fact_id, snapshot.facts[0].fact_id);
    let observed = ObservedFact::from_outbox(&snapshot.facts[0], &snapshot.store, T0).unwrap();
    assert_eq!(observed.source.cursor, snapshot.resume_after);
}

#[test]
fn the_feed_docs_state_the_snapshot_rules() {
    let docs = module_docs("feed.rs");
    for rule in [
        "Its facts and pages are the store port's",
        "this port defines none of its own.",
        "When the requested cursor is below the owner's retained floor, or belongs to another incarnation, the page says `resync_required`, carries no facts, and its `next` is the floor",
        "A snapshot is not an outbox replay: the owner generates it from its authoritative records, at one consistent owner read point.",
        "It holds one fact per live mutable record at its current revision, plus the immutable observations the owner retains,",
        "every page names the same `resume_after`: the tail cursor that read point covers.",
        "Snapshot facts use the same kinds and the same `fact_id` rule as tail facts, so a fact seen in both is one fact and replaying either is idempotent.",
        "the projector continues the tail with `read(Some(resume_after), …)`.",
        "`snapshot_complete` until the tail moves past it, then as `tail_through`",
        "Coverage is stated by cursor, never by time",
    ] {
        assert!(docs.contains(rule), "feed.rs docs lack: {rule}");
    }
    let seal_docs = module_docs("seal.rs");
    assert!(
        seal_docs.contains("a complete snapshot (`snapshot_complete`) is told apart from a tail read through a cursor (`tail_through`)"),
        "seal.rs docs lack the snapshot and tail distinction"
    );
    let fact_docs = module_docs("fact.rs");
    assert!(
        fact_docs.contains("A [`GraphFact`] is the typed contents of an outbox fact's body"),
        "fact.rs docs lack the body contract"
    );
}

// ------------------------------------------------------------ the seal

#[test]
fn a_seal_digest_is_deterministic_and_covers_every_member() {
    let seal = seal();
    assert_eq!(seal.check(), Ok(()));
    assert_eq!(
        seal.compute_digest(),
        graph_fixtures::seal().compute_digest()
    );
    let json = serde_json::to_string(&seal).unwrap();
    assert_eq!(serde_json::from_str::<ProjectionSeal>(&json).unwrap(), seal);

    let mut changes: Vec<ProjectionSeal> = Vec::new();
    let mut changed = seal.clone();
    changed.read_token = ReadToken::new("glt1.0000000000000002").unwrap();
    changes.push(changed);
    let mut changed = seal.clone();
    changed.purge_generation = Generation(1);
    changes.push(changed);
    let mut changed = seal.clone();
    changed.domain.id = id("install-2");
    changes.push(changed);
    let mut changed = seal.clone();
    changed.authorization_revision = Revision(6);
    changes.push(changed);
    let mut changed = seal.clone();
    changed.projector_revision = name("projector-2");
    changes.push(changed);
    let mut changed = seal.clone();
    let mut marks = changed.watermarks.clone().into_inner();
    marks[2].completeness = Completeness::TailThrough;
    changed.watermarks = BoundedVec::new(marks).unwrap();
    changes.push(changed);
    let mut changed = seal.clone();
    let mut marks = changed.watermarks.clone().into_inner();
    marks[0].store.as_mut().unwrap().owner_epoch = OwnerEpoch(2);
    changed.watermarks = BoundedVec::new(marks).unwrap();
    changes.push(changed);
    for changed in changes {
        assert_ne!(changed.compute_digest(), seal.digest);
        assert_eq!(
            changed.check(),
            Err(SealError::Digest {
                expected: changed.compute_digest()
            }),
            "the old digest no longer holds"
        );
    }
}

#[test]
fn a_seal_tells_a_snapshot_from_a_tail() {
    assert_eq!(Completeness::SnapshotComplete.wire(), "snapshot_complete");
    assert_eq!(Completeness::TailThrough.wire(), "tail_through");
    assert!(Completeness::SnapshotComplete.is_covered());
    assert!(Completeness::TailThrough.is_covered());
    for other in [
        Completeness::Gapped,
        Completeness::SnapshotInProgress,
        Completeness::NotStarted,
        Completeness::Unavailable,
    ] {
        assert!(!other.is_covered(), "{other}");
    }
    let json = serde_json::to_string(&seal()).unwrap();
    assert!(json.contains(r#""completeness":"tail_through""#), "{json}");
    assert!(
        json.contains(r#""completeness":"snapshot_complete""#),
        "{json}"
    );
}

fn resealed(mut seal: ProjectionSeal) -> ProjectionSeal {
    seal.digest = seal.compute_digest();
    seal
}

#[test]
fn a_seal_that_contradicts_itself_is_refused() {
    let mut seal = graph_fixtures::seal();
    seal.schema_revision = GRAPH_VOCAB_REVISION + 1;
    assert_eq!(
        resealed(seal).check(),
        Err(SealError::Schema {
            found: GRAPH_VOCAB_REVISION + 1
        })
    );

    let mut seal = graph_fixtures::seal();
    let mut marks = seal.watermarks.clone().into_inner();
    marks.push(marks[0].clone());
    seal.watermarks = BoundedVec::new(marks).unwrap();
    assert!(matches!(
        resealed(seal).check(),
        Err(SealError::DuplicateSource { .. })
    ));
    // Another creation of the same store is another source too.
    let mut seal = graph_fixtures::seal();
    let mut marks = seal.watermarks.clone().into_inner();
    let mut next = marks[0].clone();
    next.store.as_mut().unwrap().creation =
        hv_contracts::ports::store::StoreCreation::new("fedcba9876543210fedcba9876543210").unwrap();
    marks.push(next);
    seal.watermarks = BoundedVec::new(marks).unwrap();
    assert_eq!(resealed(seal).check(), Ok(()));
    // Another incarnation of the same store is another source.
    let mut seal = graph_fixtures::seal();
    let mut marks = seal.watermarks.clone().into_inner();
    let mut next = marks[0].clone();
    next.store.as_mut().unwrap().incarnation = StoreGeneration(2);
    marks.push(next);
    seal.watermarks = BoundedVec::new(marks).unwrap();
    assert_eq!(resealed(seal).check(), Ok(()));

    let mut seal = graph_fixtures::seal();
    let mut versions = seal.content_versions.clone().into_inner();
    versions.push(versions[0].clone());
    seal.content_versions = BoundedVec::new(versions).unwrap();
    assert!(matches!(
        resealed(seal).check(),
        Err(SealError::DuplicatePartition { .. })
    ));

    for (completeness, cursor_present) in [
        (Completeness::SnapshotComplete, false),
        (Completeness::TailThrough, false),
        (Completeness::Gapped, false),
        (Completeness::SnapshotInProgress, true),
        (Completeness::NotStarted, true),
    ] {
        let mut seal = graph_fixtures::seal();
        let mut marks = seal.watermarks.clone().into_inner();
        marks[0].completeness = completeness;
        marks[0].cursor = cursor_present.then(|| cursor("000001"));
        seal.watermarks = BoundedVec::new(marks).unwrap();
        assert!(
            matches!(resealed(seal).check(), Err(SealError::Watermark { .. })),
            "{completeness} with a cursor: {cursor_present}"
        );
    }

    // The read token and the provider version are bounded.
    assert!(ReadToken::new(&"t".repeat(READ_TOKEN_MAX_BYTES + 1)).is_err());
    assert!(ProviderVersion::new(&"v".repeat(PROVIDER_VERSION_MAX_BYTES + 1)).is_err());
}

#[test]
fn the_worst_case_seal_fits_one_store_record() {
    let widest_store = hv_contracts::ports::store::StoreIdentity {
        creation: hv_contracts::ports::store::StoreCreation::new(
            "0123456789abcdef0123456789abcdef",
        )
        .unwrap(),
        store_id: hv_contracts::ports::store::StoreId::new(&"s".repeat(128)).unwrap(),
        incarnation: StoreGeneration(u64::MAX),
        owner_epoch: OwnerEpoch(u64::MAX),
    };
    // The widest lost-family list: every family of the authority with the
    // most families, `service`.
    let service: Vec<RecordFamily> = RecordFamily::ALL
        .iter()
        .copied()
        .filter(|family| family.authority() == Some(Authority::Service))
        .collect();
    for authority in Authority::ALL.iter().copied() {
        let families = RecordFamily::ALL
            .iter()
            .filter(|family| family.authority() == Some(authority))
            .count();
        assert!(families <= service.len(), "{authority}");
    }
    assert!(service.len() <= FEED_GAP_FAMILIES_MAX);
    let mark = Watermark {
        authority: Authority::Service,
        store: Some(widest_store),
        cursor: Some(cursor(&"c".repeat(OUTBOX_CURSOR_MAX_BYTES))),
        completeness: Completeness::SnapshotComplete,
        lost_families: BoundedVec::new(service).unwrap(),
    };
    let marks: Vec<Watermark> = (0..SEAL_SOURCES_MAX)
        .map(|index| {
            let mut mark = mark.clone();
            mark.store.as_mut().unwrap().incarnation = StoreGeneration(u64::MAX - index as u64);
            mark
        })
        .collect();
    let versions: Vec<ContentVersion> = (0..SEAL_CONTENT_VERSIONS_MAX)
        .map(|index| ContentVersion {
            provider: hv_contracts::ident::Id::new(&format!("{index:0>128}")).unwrap(),
            partition: hv_contracts::ident::Id::new(&"q".repeat(128)).unwrap(),
            version: ProviderVersion::new(&"v".repeat(PROVIDER_VERSION_MAX_BYTES)).unwrap(),
        })
        .collect();
    let mut worst = seal();
    worst.domain.id = hv_contracts::ident::Id::new(&"d".repeat(128)).unwrap();
    worst.watermarks = BoundedVec::new(marks).unwrap();
    worst.content_versions = BoundedVec::new(versions).unwrap();
    worst.projector_revision = name(&"n".repeat(64));
    worst.deployment.service_id = hv_contracts::ident::Id::new(&"v".repeat(128)).unwrap();
    worst.read_token = ReadToken::new(&"t".repeat(READ_TOKEN_MAX_BYTES)).unwrap();
    worst.purge_generation = Generation(u64::MAX);
    worst.authorization_revision = Revision(u64::MAX);
    worst.sealed_at_unix_ms = Some(u64::MAX);
    worst.digest = worst.compute_digest();
    let bytes = worst.encode().expect("the worst-case seal encodes");
    assert!(
        bytes.len() <= SEAL_MAX_BYTES,
        "the worst seal is {} bytes",
        bytes.len()
    );
    assert_eq!(
        SEAL_MAX_BYTES,
        hv_contracts::ports::store::RECORD_MAX_BYTES_DEFAULT
    );
    // One more content version is refused on decode.
    let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let extra = value["content_versions"][0].clone();
    value["content_versions"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    assert!(serde_json::from_value::<ProjectionSeal>(value).is_err());
    // A provider version is a token: no escapes, so its size is its bytes.
    assert!(ProviderVersion::new("v\n1").is_err());
    assert!(ProviderVersion::new("v 1").is_err());
}

// ------------------------------------------------- never-read sources (C4)

#[test]
fn a_never_read_source_names_no_store_and_only_as_not_started() {
    let seal = seal();
    assert_eq!(seal.check(), Ok(()));
    let throttle = &seal.watermarks[1];
    assert_eq!(throttle.store, None);
    assert_eq!(throttle.completeness, Completeness::NotStarted);
    let json = serde_json::to_value(&seal).unwrap();
    assert_eq!(json["watermarks"][1]["store"], serde_json::Value::Null);
    assert_eq!(
        serde_json::from_value::<ProjectionSeal>(json.clone()).unwrap(),
        seal
    );
    // The member is present on the wire, as null; an absent one is refused.
    let mut absent = json;
    absent["watermarks"][1]
        .as_object_mut()
        .unwrap()
        .remove("store");
    assert!(serde_json::from_value::<ProjectionSeal>(absent).is_err());

    // Every other completeness needs a store.
    for completeness in [
        Completeness::SnapshotComplete,
        Completeness::TailThrough,
        Completeness::Gapped,
        Completeness::SnapshotInProgress,
        Completeness::Unavailable,
    ] {
        let mut seal = graph_fixtures::seal();
        let mut marks = seal.watermarks.clone().into_inner();
        marks[1].completeness = completeness;
        marks[1].cursor = matches!(
            completeness,
            Completeness::SnapshotComplete | Completeness::TailThrough | Completeness::Gapped
        )
        .then(|| cursor("000001"));
        seal.watermarks = BoundedVec::new(marks).unwrap();
        assert_eq!(
            resealed(seal).check(),
            Err(SealError::Watermark {
                authority: Authority::Throttle,
                store_id: None
            }),
            "{completeness} with no store"
        );
    }
    // Not started still has no cursor, with or without a store.
    let mut seal = graph_fixtures::seal();
    let mut marks = seal.watermarks.clone().into_inner();
    marks[1].cursor = Some(cursor("000001"));
    seal.watermarks = BoundedVec::new(marks).unwrap();
    assert!(matches!(
        resealed(seal).check(),
        Err(SealError::Watermark { store_id: None, .. })
    ));
    // Two never-read sources are not one source listed twice.
    let mut seal = graph_fixtures::seal();
    let mut marks = seal.watermarks.clone().into_inner();
    let mut other = marks[1].clone();
    other.authority = Authority::Lanes;
    marks.push(other);
    seal.watermarks = BoundedVec::new(marks).unwrap();
    assert_eq!(resealed(seal).check(), Ok(()));
}

// ------------------------------------------------------ cursor order (C4)

/// A feed whose owner orders its cursors as decimal numbers, the way an
/// owner with a numeric commit order would.
struct Numbered;

impl FactFeed for Numbered {
    fn read(&self, _after: Option<&OutboxCursor>, _limit: u32) -> Result<OutboxPage, FeedError> {
        Err(FeedError::NotAuthorized)
    }

    fn snapshot(
        &self,
        _after: Option<&SnapshotCursor>,
        _limit: u32,
    ) -> Result<SnapshotPage, FeedError> {
        Err(FeedError::NotAuthorized)
    }

    fn cursor_order(&self, a: &OutboxCursor, b: &OutboxCursor) -> Option<Ordering> {
        let a: u64 = a.as_str().parse().ok()?;
        let b: u64 = b.as_str().parse().ok()?;
        Some(a.cmp(&b))
    }
}

fn cut(at: &str) -> FactSource {
    FactSource {
        store: store(),
        cursor: cursor(at),
    }
}

#[test]
fn a_seal_covers_a_cut_only_by_the_owners_order() {
    let seal = seal();
    // The service watermark is tail_through 000042 of store().
    assert_eq!(seal.watermarks[0].cursor, Some(cursor("000042")));
    let unordered: &dyn FactFeed = &OneFact;
    assert_eq!(
        unordered.cursor_order(&cursor("000001"), &cursor("000002")),
        None,
        "the default order compares nothing"
    );

    // An equal cursor is covered without asking the owner.
    for feed in [unordered, &Numbered as &dyn FactFeed] {
        assert_eq!(
            seal.cut_coverage(&cut("000042"), feed),
            CutCoverage::Covered
        );
    }
    // A cut the owner orders at or below the seal's cursor is covered, one
    // after it is not, and one it cannot order is unknown, never covered.
    assert_eq!(
        seal.cut_coverage(&cut("000041"), &Numbered),
        CutCoverage::Covered
    );
    assert_eq!(
        seal.cut_coverage(&cut("000043"), &Numbered),
        CutCoverage::NotCovered
    );
    assert_eq!(
        seal.cut_coverage(&cut("000041"), unordered),
        CutCoverage::Unknown
    );
    assert_eq!(
        seal.cut_coverage(&cut("c-41"), &Numbered),
        CutCoverage::Unknown
    );
    assert!(!CutCoverage::Unknown.is_covered());
    assert!(!CutCoverage::NotCovered.is_covered());
    assert!(CutCoverage::Covered.is_covered());

    // Another incarnation of the store, or a store the seal does not name,
    // is not covered.
    let mut other = cut("000041");
    other.store.incarnation = StoreGeneration(2);
    assert_eq!(
        seal.cut_coverage(&other, &Numbered),
        CutCoverage::NotCovered
    );
    // Another creation of the same store id and incarnation is another
    // source, so the seal's watermark does not cover it.
    let mut recreated = cut("000041");
    recreated.store.creation =
        hv_contracts::ports::store::StoreCreation::new("fedcba9876543210fedcba9876543210").unwrap();
    let observed = seal.cut_coverage(&recreated, &Numbered);
    println!("cut from another creation of the sealed store: {observed:?}");
    assert_eq!(observed, CutCoverage::NotCovered);
    let mut unnamed = cut("000041");
    unnamed.store.store_id = hv_contracts::ports::store::StoreId::new("hv-inference-1").unwrap();
    assert_eq!(
        seal.cut_coverage(&unnamed, &Numbered),
        CutCoverage::NotCovered
    );
    // The owner epoch is not compared.
    let mut epoch = cut("000041");
    epoch.store.owner_epoch = OwnerEpoch(9);
    assert_eq!(seal.cut_coverage(&epoch, &Numbered), CutCoverage::Covered);

    // A watermark that claims no complete coverage covers no cut, even
    // past it.
    for completeness in [Completeness::Gapped, Completeness::Unavailable] {
        let mut gapped = graph_fixtures::seal();
        let mut marks = gapped.watermarks.clone().into_inner();
        marks[0].completeness = completeness;
        gapped.watermarks = BoundedVec::new(marks).unwrap();
        let gapped = resealed(gapped);
        assert_eq!(gapped.check(), Ok(()));
        assert_eq!(
            gapped.cut_coverage(&cut("000041"), &Numbered),
            CutCoverage::NotCovered,
            "{completeness}"
        );
    }

    let docs = module_docs("feed.rs");
    assert!(
        docs.contains(
            "Seals and read bases treat `None` as \"coverage unknown\", never as covered"
        ),
        "feed.rs docs lack the unknown-order rule"
    );
}

// ------------------------------------------------- lost source records (C5)

/// The fixture seal with Reactor's watermark listing `families` as lost.
fn with_lost(families: Vec<RecordFamily>) -> ProjectionSeal {
    let mut seal = graph_fixtures::seal();
    let mut marks = seal.watermarks.clone().into_inner();
    marks[2].lost_families = BoundedVec::new(families).unwrap();
    seal.watermarks = BoundedVec::new(marks).unwrap();
    resealed(seal)
}

#[test]
fn a_watermark_lists_its_lost_families_under_its_own_authority() {
    let seal = graph_fixtures::seal();
    let json = serde_json::to_value(&seal).unwrap();
    assert_eq!(
        json["watermarks"][0]["lost_families"],
        serde_json::json!([])
    );
    // The member is present on the wire; an absent one is refused.
    let mut absent = json;
    absent["watermarks"][0]
        .as_object_mut()
        .unwrap()
        .remove("lost_families");
    assert!(serde_json::from_value::<ProjectionSeal>(absent).is_err());

    // Reactor's watermark lists a Reactor family: valid, and digested.
    let lost = with_lost(vec![RecordFamily::BuildArtifact]);
    assert_eq!(lost.check(), Ok(()));
    assert_ne!(lost.digest, seal.digest);
    let json = serde_json::to_value(&lost).unwrap();
    assert_eq!(
        json["watermarks"][2]["lost_families"],
        serde_json::json!(["build.artifact"])
    );
    assert_eq!(
        serde_json::from_value::<ProjectionSeal>(json).unwrap(),
        lost
    );

    // A family of another authority, the feed gap family itself, or a family
    // listed twice is refused.
    for (families, family) in [
        (
            vec![RecordFamily::WorkCommission],
            RecordFamily::WorkCommission,
        ),
        (vec![RecordFamily::FeedGap], RecordFamily::FeedGap),
        (
            vec![RecordFamily::BuildJob, RecordFamily::BuildJob],
            RecordFamily::BuildJob,
        ),
    ] {
        assert_eq!(
            with_lost(families).check(),
            Err(SealError::LostFamily {
                authority: Authority::Reactor,
                family,
            }),
            "{family}"
        );
    }
}

#[test]
fn a_read_of_a_lost_family_is_source_records_lost_and_only_that_family() {
    let seal = with_lost(vec![RecordFamily::BuildArtifact]);
    let mark = &seal.watermarks[2];
    assert_eq!(mark.completeness, Completeness::SnapshotComplete);
    assert!(mark.lost_any(&[RecordFamily::BuildJob, RecordFamily::BuildArtifact]));
    assert!(!mark.lost_any(&[RecordFamily::BuildJob]));

    let lost =
        SourceCoverage::of_watermark(mark, &[RecordFamily::BuildJob, RecordFamily::BuildArtifact]);
    assert_eq!(lost.authority, Authority::Reactor);
    assert_eq!(lost.store, mark.store);
    assert_eq!(lost.through, mark.cursor);
    assert_eq!(lost.state, CoverageState::Gapped);
    assert_eq!(lost.gap, Some(CoverageGap::SourceRecordsLost));

    // A read that needs only the store's other families is covered.
    let other = SourceCoverage::of_watermark(mark, &[RecordFamily::BuildJob]);
    assert_eq!(other.state, CoverageState::Covered);
    assert_eq!(other.gap, None);

    // The loss outranks every other reason, and never makes a source
    // covered.
    for (completeness, cursor_present, state, gap) in [
        (
            Completeness::TailThrough,
            true,
            CoverageState::Covered,
            CoverageGap::Quarantined,
        ),
        (
            Completeness::Gapped,
            true,
            CoverageState::Gapped,
            CoverageGap::Quarantined,
        ),
        (
            Completeness::SnapshotInProgress,
            false,
            CoverageState::NotCovered,
            CoverageGap::NotProjected,
        ),
        (
            Completeness::Unavailable,
            false,
            CoverageState::NotCovered,
            CoverageGap::SourceUnavailable,
        ),
    ] {
        let mut mark = mark.clone();
        mark.completeness = completeness;
        mark.cursor = cursor_present.then(|| cursor("reactor-seq:77"));
        let needed = SourceCoverage::of_watermark(&mark, &[RecordFamily::BuildArtifact]);
        let lost_state = if state == CoverageState::Covered {
            CoverageState::Gapped
        } else {
            state
        };
        assert_eq!(needed.state, lost_state, "{completeness}");
        assert_eq!(
            needed.gap,
            Some(CoverageGap::SourceRecordsLost),
            "{completeness}"
        );
        let unneeded = SourceCoverage::of_watermark(&mark, &[RecordFamily::BuildJob]);
        assert_eq!(unneeded.state, state, "{completeness}");
        let unneeded_gap = (state != CoverageState::Covered).then_some(gap);
        assert_eq!(unneeded.gap, unneeded_gap, "{completeness}");
    }
    assert_eq!(CoverageGap::SourceRecordsLost.wire(), "source_records_lost");
}

// ------------------------------------------------------- the seal's time

/// The seal's time (`sealed_at_unix_ms`): absent on a seal written before it
/// existed, with no member at all; a time where there is one, inside the
/// digest; never `null` and never 0.
#[test]
fn a_seal_time_is_absent_or_a_time_and_is_inside_the_digest() {
    let before = seal();
    assert_eq!(before.sealed_at_unix_ms, None);
    let json = serde_json::to_string(&before).unwrap();
    assert!(
        !json.contains("sealed_at_unix_ms"),
        "OBSERVED {json}; EXPECTED no member on a seal with no time"
    );

    let mut timed = before.clone();
    timed.sealed_at_unix_ms = Some(1_800_000_000_000);
    let timed = resealed(timed);
    assert_eq!(timed.check(), Ok(()));
    assert_ne!(
        timed.digest, before.digest,
        "OBSERVED one digest with and without a time; EXPECTED the time inside the digest"
    );
    let json = serde_json::to_string(&timed).unwrap();
    assert!(
        json.contains(r#""authorization_revision":5,"sealed_at_unix_ms":1800000000000,"digest":"#),
        "OBSERVED {json}; EXPECTED the time after the authorization revision"
    );
    assert_eq!(
        serde_json::from_str::<ProjectionSeal>(&json).unwrap(),
        timed
    );

    let mut moved = timed.clone();
    moved.sealed_at_unix_ms = Some(1_800_000_000_001);
    assert_eq!(
        moved.check(),
        Err(SealError::Digest {
            expected: moved.compute_digest()
        }),
        "OBSERVED a moved time under the old digest; EXPECTED a digest mismatch"
    );

    let mut zero = before.clone();
    zero.sealed_at_unix_ms = Some(0);
    let zero = resealed(zero);
    assert!(
        zero.check().is_err(),
        "OBSERVED a seal timed 0 accepted; EXPECTED refused: 0 is no time"
    );
    for word in ["null", "0"] {
        let text = serde_json::to_string(&before).unwrap().replace(
            r#","digest":"#,
            &format!(r#","sealed_at_unix_ms":{word},"digest":"#),
        );
        assert!(
            serde_json::from_str::<ProjectionSeal>(&text).is_err(),
            "OBSERVED a time of {word} read; EXPECTED refused: absent, never null or 0"
        );
    }
}
