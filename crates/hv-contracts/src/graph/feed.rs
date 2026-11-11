//! The `FactFeed` port: how the projector reads one owner store's outbox,
//! and how it rebuilds from the owner's records when the outbox no longer
//! holds what it needs (SPEC-GL "Publication and recovery"; the peer
//! agreements of L23).
//!
//! Each owner store has one outbox, written in the same transaction as the
//! record it describes. Its facts and pages are the store port's
//! ([`OutboxFact`], [`OutboxPage`], [`OutboxCursor`] and [`StoreIdentity`] in
//! [`crate::ports::store`]); this port defines none of its own. A fact's body
//! is the canonical encoding of a [`crate::graph::fact::GraphFact`], read
//! with [`crate::graph::fact::ObservedFact::from_outbox`]. The projector
//! reads every owner through this port: it never reads an owner's tables
//! and never writes an owner's store, and an owner's commit never waits on
//! the graph. A `StorePort`-backed owner forwards
//! [`StorePort::read_outbox`](crate::ports::store::StorePort::read_outbox);
//! an owner that is not (hv-inference, the Lanes host, Reactor) implements
//! the same two methods with the same types.
//!
//! **Cursors.** A cursor is opaque to the graph, and a producer's cursor
//! must be a total order per store: a later commit has a later cursor, so
//! "every fact up to C" means one thing. A per-tenant counter is not one.
//! hv-inference's per-organization `fact_seq` therefore is not its cursor;
//! it will use its commit order (`ingest_xid8`). Its producer is not wired
//! yet: hv-inference has no outbox and no incarnation, so nothing here
//! claims Throttle coverage until it has both.
//!
//! **Cursor order.** The order is the owner's, never a number's or a
//! string's, so only the owner's feed can compare two cursors:
//! [`FactFeed::cursor_order`]. Its default answers `None`, incomparable,
//! for every pair. Seals and read bases treat `None` as "coverage unknown",
//! never as covered: a seal whose cursor is not equal to a required cut, and
//! that the owner cannot order against it, does not cover the cut
//! ([`crate::graph::seal::ProjectionSeal::cut_coverage`]).
//!
//! **The tail.** [`FactFeed::read`] returns at most `limit` facts after a
//! cursor, as one [`OutboxPage`]: the facts, the cursor to read after next,
//! the store's head and the store's identity. Coverage is stated by cursor,
//! never by time: a page whose `next` equals its `head` has read every fact
//! the store committed up to that cursor, so a quiet source reads as
//! covered, not as empty.
//!
//! **Resync.** An owner prunes its outbox below the projector's released
//! checkpoint, so the tail cannot serve a rebuild from the start. When the
//! requested cursor is below the owner's retained floor, or belongs to
//! another incarnation, the page says `resync_required`, carries no facts,
//! and its `next` is the floor: the oldest position the store still holds
//! every fact after. It is never an error and never a silent restart.
//!
//! **The snapshot.** The projector then rebuilds with
//! [`FactFeed::snapshot`]. A snapshot is not an outbox replay: the owner
//! generates it from its authoritative records, at one consistent owner read
//! point. It holds one fact per live mutable record at its current revision,
//! plus the immutable observations the owner retains, and every page names
//! the same `resume_after`: the tail cursor that read point covers. Snapshot
//! facts use the same kinds and the same `fact_id` rule as tail facts, so a
//! fact seen in both is one fact and replaying either is idempotent. After a
//! page that says `complete`, the projector continues the tail with
//! `read(Some(resume_after), …)`. A seal records that coverage as
//! `snapshot_complete` until the tail moves past it, then as `tail_through`
//! ([`crate::graph::seal::Completeness`]). Rebuild never refuses: it
//! snapshots and resumes.
//!
//! The port is synchronous and transport-free, as every port in
//! [`crate::ports`] is: an adapter may sit on SQLite, PostgreSQL or a
//! remote feed, and none of that enters this crate.

use core::cmp::Ordering;

/// Producer qualification and the in-memory reference, enabled for adapter tests.
#[cfg(feature = "conformance")]
pub mod conformance;

/// The owner-socket transport's wire, `hv.graph.feed/1`, sans IO.
pub mod wire;

use serde::{Deserialize, Serialize};

use crate::graph::fact::GRAPH_FACT_MAX_BYTES;
use crate::ident::{BoundError, BoundedVec, ShortText, Token};
use crate::ports::store::{
    OUTBOX_CURSOR_MAX_BYTES, OUTBOX_PAGE_MAX_FACTS, OutboxCursor, OutboxFact, OutboxPage,
    StoreIdentity,
};

/// A position inside one snapshot: opaque, bounded like an outbox cursor,
/// and never interchangeable with one. It is valid only for the snapshot
/// read point that issued it.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SnapshotCursor(Token<OUTBOX_CURSOR_MAX_BYTES>);

impl SnapshotCursor {
    /// Validate and wrap `value`.
    pub fn new(value: &str) -> Result<Self, BoundError> {
        Token::new(value).map(Self)
    }

    /// The cursor text.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// One page of a snapshot: current-state facts the owner generated from its
/// records at one consistent read point.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotPage {
    /// The facts: one per live mutable record at its current revision, and
    /// the retained immutable observations. Each is an [`OutboxFact`] whose
    /// `cursor` is `resume_after`, whose `commit` is the read point's, and
    /// whose body is a canonical [`crate::graph::fact::GraphFact`].
    pub facts: BoundedVec<OutboxFact, OUTBOX_PAGE_MAX_FACTS>,
    /// The snapshot position to continue after; `null` exactly when the
    /// snapshot is complete.
    #[serde(deserialize_with = "crate::ident::nullable")]
    pub next: Option<SnapshotCursor>,
    /// Whether this page ends the snapshot.
    pub complete: bool,
    /// The tail cursor the snapshot's read point covers, the same on every
    /// page of one snapshot. After a complete snapshot the projector
    /// continues with `read(Some(resume_after), …)`.
    pub resume_after: OutboxCursor,
    /// The store that served the page.
    pub store: StoreIdentity,
}

impl SnapshotPage {
    /// Refuse a page that contradicts itself: more facts than `limit`, a
    /// body over [`GRAPH_FACT_MAX_BYTES`], a fact whose cursor is not
    /// `resume_after`, or a `next` that disagrees with `complete`.
    pub fn check(&self, limit: u32) -> Result<(), FeedError> {
        check_facts(&self.facts, limit)?;
        if self.complete == self.next.is_some() {
            return Err(inconsistent(
                "a snapshot page names a next position exactly when it is not complete",
            ));
        }
        if self
            .facts
            .iter()
            .any(|fact| fact.cursor != self.resume_after)
        {
            return Err(inconsistent(
                "a snapshot fact's cursor is not the snapshot's resume_after",
            ));
        }
        Ok(())
    }
}

/// Refuse a tail page that contradicts itself: more facts than `limit`, a
/// body over [`GRAPH_FACT_MAX_BYTES`], a resync page with facts, or a `next`
/// that is not the last fact's cursor.
pub fn check_tail(page: &OutboxPage, limit: u32) -> Result<(), FeedError> {
    check_facts(&page.facts, limit)?;
    if page.resync_required && !page.facts.is_empty() {
        return Err(inconsistent("a resync page holds facts"));
    }
    if let Some(last) = page.facts.last()
        && page.next != last.cursor
    {
        return Err(inconsistent("next is not the last fact's cursor"));
    }
    Ok(())
}

/// Whether a tail page reached the store's head: every committed fact up to
/// `head` has been read.
pub fn tail_at_head(page: &OutboxPage) -> bool {
    !page.resync_required && page.next == page.head
}

fn inconsistent(reason: &'static str) -> FeedError {
    FeedError::Inconsistent { reason }
}

fn check_facts(facts: &[OutboxFact], limit: u32) -> Result<(), FeedError> {
    if u64::try_from(facts.len()).unwrap_or(u64::MAX) > u64::from(limit) {
        return Err(inconsistent("the page holds more facts than the limit"));
    }
    if facts
        .iter()
        .any(|fact| fact.body.len() > GRAPH_FACT_MAX_BYTES)
    {
        return Err(inconsistent("a fact body is over the fact bound"));
    }
    Ok(())
}

/// Why a feed read failed.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum FeedError {
    /// The requested page limit is outside `1..=OUTBOX_PAGE_MAX_FACTS`.
    #[error("fact feed: invalid page limit {limit}")]
    InvalidLimit {
        /// The refused limit.
        limit: u32,
    },
    /// The store cannot serve a read now. The reader retries later; nothing
    /// is read as empty.
    #[error("fact feed unavailable: {reason}")]
    Unavailable {
        /// Why, for a person.
        reason: ShortText,
    },
    /// The reader is not authorized to read this store's feed. The feed is a
    /// store-scope internal exposure granted only to the projector's
    /// workload identity.
    #[error("fact feed refused: not authorized")]
    NotAuthorized,
    /// The snapshot's read point is no longer held (the owner restarted, or
    /// its incarnation changed). The projector starts the snapshot again
    /// from `None`; nothing it projected from the snapshot counts as
    /// complete.
    #[error("fact feed: the snapshot read point is gone; restart the snapshot")]
    SnapshotRestart,
    /// The page the store served contradicts itself ([`check_tail`],
    /// [`SnapshotPage::check`]).
    #[error("fact feed: inconsistent page: {reason}")]
    Inconsistent {
        /// What is wrong.
        reason: &'static str,
    },
}

/// One owner store's outbox, read by cursor, and its snapshot.
pub trait FactFeed {
    /// The tail: at most `limit` facts after `after`, from the first
    /// retained fact of the current incarnation when `None`. A cursor below
    /// the retained floor, or of another incarnation, answers a page with
    /// `resync_required` whose `next` is the floor.
    /// A zero limit or one above [`OUTBOX_PAGE_MAX_FACTS`] is
    /// [`FeedError::InvalidLimit`].
    fn read(&self, after: Option<&OutboxCursor>, limit: u32) -> Result<OutboxPage, FeedError>;

    /// The snapshot: at most `limit` current-state facts after `after`, from
    /// the start of a new snapshot at a new consistent read point when
    /// `None`. The owner generates the facts from its records; it does not
    /// replay its outbox.
    /// A zero limit or one above [`OUTBOX_PAGE_MAX_FACTS`] is
    /// [`FeedError::InvalidLimit`].
    fn snapshot(
        &self,
        after: Option<&SnapshotCursor>,
        limit: u32,
    ) -> Result<SnapshotPage, FeedError>;

    /// The owner's order of two tail cursors of the store's current
    /// incarnation: `Some(Less)` when `a` was committed before `b`,
    /// `Some(Equal)` when they are one position, `Some(Greater)` when after.
    /// `None` means incomparable: the owner defines no order, or cannot
    /// compare these two (for example a cursor it does not recognize, or
    /// one of another incarnation). The default answers `None` for every
    /// pair.
    ///
    /// An owner that answers must answer as its commit order does, and
    /// consistently: `Equal` exactly for equal cursors, and the reverse
    /// order for the reversed pair. A seal or a read basis treats `None` as
    /// "coverage unknown", never as covered
    /// ([`crate::graph::seal::CutCoverage::Unknown`]).
    fn cursor_order(&self, a: &OutboxCursor, b: &OutboxCursor) -> Option<Ordering> {
        let _ = (a, b);
        None
    }
}
